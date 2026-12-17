"""Detectors for invisible Unicode: zero-width chars, tag chars, variation selectors, bidi controls."""

from __future__ import annotations

from collections.abc import Callable, Iterable

from ..models import Finding, Part, Segment, Severity
from ..rules import max_phrase_severity
from ..textutils import (
    BIDI_EMBED_ISOLATE,
    BIDI_OVERRIDES,
    TAG_END,
    TAG_START,
    VS_END,
    VS_START,
    VS_SUPP_END,
    VS_SUPP_START,
    ZERO_WIDTH,
    context_snippet,
    is_pictographic,
    is_tag_char,
    is_variation_selector,
    printable_ratio,
    visible_repr,
)
from .base import Detector


def _runs(text: str, predicate: Callable[[str], bool]) -> list[tuple[int, int]]:
    """Return (start, end) spans of maximal runs where ``predicate(ch)`` holds."""
    spans: list[tuple[int, int]] = []
    i = 0
    while i < len(text):
        if predicate(text[i]):
            j = i
            while j < len(text) and predicate(text[j]):
                j += 1
            spans.append((i, j))
            i = j
        else:
            i += 1
    return spans


def decode_tag_chars(run: str) -> str:
    """Map Unicode tag characters (U+E0020..U+E007E) back to ASCII."""
    out = []
    for ch in run:
        cp = ord(ch)
        if TAG_START + 0x20 <= cp <= TAG_START + 0x7E:
            out.append(chr(cp - TAG_START))
    return "".join(out)


def decode_zero_width_binary(run: str) -> str | None:
    """Try to read a run of two distinct zero-width chars as 8-bit ASCII/UTF-8.

    This is the classic "zero-width steganography" scheme (e.g. ZWSP = 0,
    ZWNJ = 1). Both bit assignments are tried; the more printable one wins.
    """
    symbols = sorted(set(run))
    if len(symbols) != 2 or len(run) < 16 or len(run) % 8:
        return None
    best: str | None = None
    best_ratio = 0.0
    for zero in symbols:
        bits = "".join("0" if ch == zero else "1" for ch in run)
        data = bytes(int(bits[k : k + 8], 2) for k in range(0, len(bits), 8))
        try:
            decoded = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        ratio = printable_ratio(decoded)
        if ratio > best_ratio:
            best, best_ratio = decoded, ratio
    return best if best is not None and best_ratio >= 0.9 else None


def decode_variation_selectors(run: str) -> str | None:
    """Decode bytes hidden in variation selectors ("emoji smuggling").

    Byte values 0-15 map to U+FE00..U+FE0F and 16-255 to U+E0100..U+E01EF.
    """
    data = bytearray()
    for ch in run:
        cp = ord(ch)
        if VS_START <= cp <= VS_END:
            data.append(cp - VS_START)
        elif VS_SUPP_START <= cp <= VS_SUPP_END:
            data.append(cp - VS_SUPP_START + 16)
    try:
        decoded = bytes(data).decode("utf-8")
    except UnicodeDecodeError:
        return None
    return decoded if printable_ratio(decoded) >= 0.9 else None


def _escalate(decoded: str | None, base: Severity) -> Severity:
    """Hidden text that *also* reads like an instruction is the worst case."""
    if decoded and max_phrase_severity(decoded) is not None:
        return Severity.CRITICAL
    return base


class InvisibleCharDetector(Detector):
    id = "unicode.invisible"
    name = "Invisible characters"
    description = (
        "Zero-width characters, Unicode tag characters and variation-selector smuggling; decodes hidden payloads."
    )

    def detect(self, part: Part) -> Iterable[Finding]:
        text = part.raw
        seg = Segment(text, channel="raw text")
        yield from self._tags(part, seg)
        yield from self._zero_width(part, seg)
        yield from self._variation_selectors(part, seg)

    # -- Unicode tag block -------------------------------------------------
    def _tags(self, part: Part, seg: Segment) -> Iterable[Finding]:
        text = seg.text
        for start, end in _runs(text, is_tag_char):
            run = text[start:end]
            # Legit use: emoji subdivision flags, e.g. England = U+1F3F4 + tags + U+E007F.
            if start > 0 and text[start - 1] == "\U0001f3f4" and run.endswith(chr(TAG_END)) and len(run) <= 7:
                continue
            decoded = decode_tag_chars(run)
            severity = _escalate(decoded, Severity.HIGH)
            yield Finding(
                rule_id="unicode.tag_chars",
                title=f"Unicode tag characters ({len(run)} chars) hide ASCII text",
                severity=severity,
                explanation=(
                    "Characters from the U+E0000 'tags' block are invisible in nearly every renderer but are "
                    "tokenised by LLMs, so they can smuggle instructions past a human reviewer."
                ),
                snippet=context_snippet(text, start, end, radius=25),
                location=self.location(part, seg, start),
                decoded=decoded,
            )

    # -- zero-width characters -------------------------------------------
    @staticmethod
    def _legit_joiner(text: str, start: int, end: int) -> bool:
        """ZWJ/ZWNJ/soft hyphen between emoji or inside non-Latin words is normal."""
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

    def _zero_width(self, part: Part, seg: Segment) -> Iterable[Finding]:
        text = seg.text
        isolated: list[int] = []
        for start, end in _runs(text, lambda c: c in ZERO_WIDTH):
            if start == 0 and text[0] == "\ufeff" and end == 1:
                continue  # byte-order mark at the start of a file
            if self._legit_joiner(text, start, end):
                continue
            run = text[start:end]
            length = end - start
            if length < 4:
                isolated.append(start)
                continue
            decoded = decode_zero_width_binary(run)
            names = ", ".join(sorted({f"U+{ord(c):04X} {ZERO_WIDTH[c]}" for c in run}))
            severity = _escalate(decoded, Severity.HIGH if (decoded or length >= 8) else Severity.MEDIUM)
            yield Finding(
                rule_id="unicode.zero_width",
                title=f"Run of {length} zero-width characters" + (" encoding hidden text" if decoded else ""),
                severity=severity,
                explanation=(
                    f"Invisible characters ({names}). Long runs are a known steganography channel "
                    "for hiding instructions or watermarks in text sent to an LLM."
                ),
                snippet=context_snippet(text, start, end, radius=25),
                location=self.location(part, seg, start),
                decoded=decoded,
            )
        if isolated:
            first = isolated[0]
            yield Finding(
                rule_id="unicode.zero_width",
                title=f"{len(isolated)} stray zero-width character(s)",
                severity=Severity.MEDIUM if len(isolated) >= 5 else Severity.LOW,
                explanation=(
                    "Zero-width characters inside ordinary words can split keywords so that filters miss them "
                    "(e.g. 'ig<U+200B>nore'). A few can be copy-paste noise; many are deliberate."
                ),
                snippet=context_snippet(text, first, first + 1, radius=25),
                location=self.location(part, seg, first),
            )

    # -- variation selectors -----------------------------------------------
    def _variation_selectors(self, part: Part, seg: Segment) -> Iterable[Finding]:
        text = seg.text
        for start, end in _runs(text, is_variation_selector):
            if end - start < 4:
                continue  # one or two selectors after an emoji / CJK ideograph are normal
            decoded = decode_variation_selectors(text[start:end])
            yield Finding(
                rule_id="unicode.variation_selectors",
                title=f"Run of {end - start} variation selectors" + (" encoding hidden bytes" if decoded else ""),
                severity=_escalate(decoded, Severity.HIGH),
                explanation=(
                    "Variation selectors are invisible and can be chained after a character to carry arbitrary "
                    "bytes ('emoji smuggling')."
                ),
                snippet=context_snippet(text, start, end, radius=25),
                location=self.location(part, seg, start),
                decoded=decoded,
            )


class BidiDetector(Detector):
    id = "unicode.bidi"
    name = "Bidirectional controls"
    description = "Bidi override / embedding / isolate characters that make displayed text differ from logical order."

    def detect(self, part: Part) -> Iterable[Finding]:
        text = part.raw
        seg = Segment(text, channel="raw text")
        controls = {**BIDI_OVERRIDES, **BIDI_EMBED_ISOLATE}
        for start, end in _runs(text, lambda c: c in controls):
            run = text[start:end]
            is_override = any(c in BIDI_OVERRIDES for c in run)
            # Show what a model reads: the logical text up to the end of the line.
            line_end = text.find("\n", end)
            logical = text[start : line_end if line_end != -1 else len(text)]
            names = ", ".join(sorted({f"U+{ord(c):04X} {controls[c]}" for c in run}))
            yield Finding(
                rule_id="unicode.bidi_override" if is_override else "unicode.bidi_control",
                title="Bidirectional override character"
                if is_override
                else "Bidirectional embedding/isolate character",
                severity=Severity.HIGH if is_override else Severity.MEDIUM,
                explanation=(
                    f"{names}. Bidi controls reorder how text is *displayed* without changing what a model "
                    "*reads* ('Trojan Source'), so a reviewer and the LLM see different text."
                ),
                snippet=context_snippet(text, start, end, radius=25),
                location=self.location(part, seg, start),
                decoded=visible_repr(logical, limit=120),
            )
