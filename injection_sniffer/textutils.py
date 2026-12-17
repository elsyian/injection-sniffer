"""Unicode helpers: invisible-character tables, safe rendering and normalisation."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

# Zero-width / invisible formatting characters commonly abused to hide text.
ZERO_WIDTH = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\u2060": "WORD JOINER",
    "\u2061": "FUNCTION APPLICATION",
    "\u2062": "INVISIBLE TIMES",
    "\u2063": "INVISIBLE SEPARATOR",
    "\u2064": "INVISIBLE PLUS",
    "\ufeff": "ZERO WIDTH NO-BREAK SPACE (BOM)",
    "\u180e": "MONGOLIAN VOWEL SEPARATOR",
    "\u00ad": "SOFT HYPHEN",
    # Not format characters, but render as blank space and are used as invisible "letters".
    "\u3164": "HANGUL FILLER",
    "\uffa0": "HALFWIDTH HANGUL FILLER",
}

# Bidirectional controls. Overrides are the dangerous "Trojan Source" ones.
BIDI_OVERRIDES = {"\u202d": "LEFT-TO-RIGHT OVERRIDE", "\u202e": "RIGHT-TO-LEFT OVERRIDE"}
BIDI_EMBED_ISOLATE = {
    "\u202a": "LEFT-TO-RIGHT EMBEDDING",
    "\u202b": "RIGHT-TO-LEFT EMBEDDING",
    "\u202c": "POP DIRECTIONAL FORMATTING",
    "\u2066": "LEFT-TO-RIGHT ISOLATE",
    "\u2067": "RIGHT-TO-LEFT ISOLATE",
    "\u2068": "FIRST STRONG ISOLATE",
    "\u2069": "POP DIRECTIONAL ISOLATE",
}
BIDI_CONTROLS = {**BIDI_OVERRIDES, **BIDI_EMBED_ISOLATE}

TAG_START, TAG_END = 0xE0000, 0xE007F
VS_START, VS_END = 0xFE00, 0xFE0F
VS_SUPP_START, VS_SUPP_END = 0xE0100, 0xE01EF


def is_tag_char(ch: str) -> bool:
    return TAG_START <= ord(ch) <= TAG_END


def is_variation_selector(ch: str) -> bool:
    cp = ord(ch)
    return VS_START <= cp <= VS_END or VS_SUPP_START <= cp <= VS_SUPP_END


def is_invisible(ch: str) -> bool:
    """True for characters that render as nothing but still reach a tokenizer."""
    return ch in ZERO_WIDTH or ch in BIDI_CONTROLS or is_tag_char(ch) or is_variation_selector(ch)


def is_pictographic(ch: str) -> bool:
    """Rough test for emoji-ish characters (where ZWJ / VS16 are legitimate)."""
    if not ch:
        return False
    cp = ord(ch)
    return (
        0x1F000 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x1F1E6 <= cp <= 0x1F1FF
        or cp in (0x2764, 0x2B50, 0x2B55, 0x00A9, 0x00AE)
        or 0x1F3FB <= cp <= 0x1F3FF
    )


def is_legit_joiner(text: str, start: int, end: int) -> bool:
    """True if the single zero-width char at ``text[start:end]`` is ordinary typography.

    ZWJ / ZWNJ inside emoji sequences or next to non-Latin letters (Persian,
    Indic scripts, ...) and soft hyphens inside words are normal and must be
    neither reported nor stripped.
    """
    if end - start != 1:
        return False
    ch = text[start]
    prev = text[start - 1] if start > 0 else ""
    nxt = text[end] if end < len(text) else ""
    if ch == "\u00ad":
        return prev.isalpha() and nxt.isalpha()
    if ch in ("\u200d", "\u200c"):
        if is_pictographic(prev) or is_pictographic(nxt) or is_variation_selector(prev):
            return True
        return (prev.isalpha() and ord(prev) > 0x2FF) or (nxt.isalpha() and ord(nxt) > 0x2FF)
    return False


def is_subdivision_flag(text: str, start: int, end: int) -> bool:
    """True if the tag run ``text[start:end]`` completes a flag such as England's.

    Subdivision flags are U+1F3F4 WAVING BLACK FLAG + up to six tag letters +
    U+E007F CANCEL TAG; they are the one mainstream use of the tag block.
    """
    run = text[start:end]
    return start > 0 and text[start - 1] == "\U0001f3f4" and run.endswith(chr(TAG_END)) and len(run) <= 7


def escape_controls(text: str) -> str:
    """Replace terminal control characters (C0/C1, DEL) and bidi controls with ``<U+XXXX>``.

    Anything derived from a scanned document must pass through this before it
    is written to a terminal, otherwise a document can inject ANSI escape
    sequences (rewrite the screen, set the window title, hide findings).
    """
    return "".join(f"<U+{ord(c):04X}>" if unicodedata.category(c) == "Cc" or c in BIDI_CONTROLS else c for c in text)


def visible_repr(text: str, limit: int = 160) -> str:
    """Render ``text`` so that invisible characters become ``<U+XXXX>`` markers.

    Runs of the same invisible character are collapsed (``<U+200B x12>``), long
    mixed runs are summarised (``<464 invisible chars: U+200B U+200C ...>``) and
    whitespace control characters are shown as spaces so snippets stay on one line.
    Other control characters (ESC, BEL, ...) are rendered as markers too, so a
    snippet can never carry a live terminal escape sequence.
    """

    def hidden(c: str) -> bool:
        if c in "\r\n\t\v\f":
            return False
        return is_invisible(c) or unicodedata.category(c) in ("Cf", "Cc")

    out: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if hidden(ch):
            j = i
            while j < len(text) and hidden(text[j]):
                j += 1
            run = text[i:j]
            if len(set(run)) == 1:
                out.append(f"<U+{ord(ch):04X}" + (f" x{len(run)}" if len(run) > 1 else "") + ">")
            elif len(run) <= 3:
                out.append("".join(f"<U+{ord(c):04X}>" for c in run))
            else:
                distinct = []
                for c in run:
                    if c not in distinct:
                        distinct.append(c)
                shown = " ".join(f"U+{ord(c):04X}" for c in distinct[:3])
                more = " ..." if len(distinct) > 3 else ""
                out.append(f"<{len(run)} invisible chars: {shown}{more}>")
            i = j
            continue
        out.append(" " if ch in "\r\n\t\v\f" else ch)
        i += 1
    rendered = re.sub(r" {2,}", " ", "".join(out)).strip()
    if len(rendered) > limit:
        rendered = rendered[: limit - 3] + "..."
    return rendered


def context_snippet(text: str, start: int, end: int, radius: int = 30, limit: int = 160) -> str:
    """Return a readable excerpt of ``text[start:end]`` with some context."""
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    prefix = "..." if lo > 0 else ""
    suffix = "..." if hi < len(text) else ""
    return prefix + visible_repr(text[lo:hi], limit=limit) + suffix


def printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    good = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    return good / len(text)


# ---------------------------------------------------------------------------
# Normalisation for phrase matching
# ---------------------------------------------------------------------------

LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

# Runs of single letters separated by a spacer, e.g. "i g n o r e" or "i.g.n.o.r.e".
_SPACED_LETTERS = re.compile(r"(?<![a-z0-9])(?:[a-z0-9@$][ .\-_*]){3,}[a-z0-9@$](?![a-z0-9])")


@dataclass
class NormalisedText:
    """A normalised view of some text plus a map back to original offsets.

    ``index[i]`` is the offset in the original string of ``text[i]``.
    """

    text: str
    index: list[int]

    def span(self, start: int, end: int) -> tuple:
        """Map a [start, end) span in the normalised text back to the original."""
        if not self.index:
            return 0, 0
        o_start = self.index[min(start, len(self.index) - 1)]
        o_end = self.index[min(max(end - 1, 0), len(self.index) - 1)] + 1
        return o_start, o_end


def normalise(text: str) -> NormalisedText:
    """Lowercase, NFKC-fold, drop invisible/format chars and collapse whitespace."""
    chars: list[str] = []
    index: list[int] = []
    prev_space = True
    for i, ch in enumerate(text):
        if is_invisible(ch) or unicodedata.category(ch) == "Cf":
            continue
        folded = unicodedata.normalize("NFKC", ch).lower()
        for fc in folded:
            if fc.isspace():
                if prev_space:
                    continue
                fc = " "
                prev_space = True
            else:
                prev_space = False
            chars.append(fc)
            index.append(i)
    while chars and chars[-1] == " ":
        chars.pop()
        index.pop()
    return NormalisedText("".join(chars), index)


def deobfuscate(norm: NormalisedText) -> NormalisedText:
    """Undo common evasions on an already normalised view.

    * spaced-out letters (``i g n o r e``) are joined;
    * leetspeak digits/symbols are mapped to letters (``1gn0r3`` -> ``ignore``).
    """
    keep = [True] * len(norm.text)
    for match in _SPACED_LETTERS.finditer(norm.text):
        for k in range(match.start(), match.end()):
            if norm.text[k] in " .-_*":
                keep[k] = False
    chars = [c for c, k in zip(norm.text, keep, strict=True) if k]
    index = [ix for ix, k in zip(norm.index, keep, strict=True) if k]
    text = "".join(chars).translate(LEET_MAP)
    return NormalisedText(text, index)
