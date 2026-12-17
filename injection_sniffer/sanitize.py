"""Write cleaned copies of documents: invisible characters and hidden HTML removed.

Sanitising is deliberately conservative: it removes content that is *invisible
to a human* (so nothing the reader relied on disappears) but it does not try to
rewrite visible instruction-like text. Pair it with the scanner's verdict.
"""

from __future__ import annotations

import email
import email.policy
from pathlib import Path

from .detectors.links import templated_params
from .htmlparse import parse_html
from .loaders import decode_bytes, detect_kind, read_limited
from .rules import is_instruction_like
from .textutils import (
    BIDI_CONTROLS,
    ZERO_WIDTH,
    is_legit_joiner,
    is_subdivision_flag,
    is_tag_char,
    is_variation_selector,
)


def strip_invisible(text: str) -> str:
    """Remove zero-width, tag, bidi-control and smuggling variation-selector characters.

    Legitimate uses are kept, using the same tests as the detectors: ZWJ/ZWNJ
    in emoji sequences and non-Latin scripts, soft hyphens inside words,
    subdivision flags, one or two variation selectors after a character, and a
    BOM at the very start.
    """
    out = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if is_tag_char(ch):
            j = i
            while j < n and is_tag_char(text[j]):
                j += 1
            if is_subdivision_flag(text, i, j):
                out.append(text[i:j])
            i = j
            continue
        if ch in BIDI_CONTROLS:
            i += 1
            continue
        if is_variation_selector(ch):
            j = i
            while j < n and is_variation_selector(text[j]):
                j += 1
            if j - i <= 2:
                out.append(text[i:j])
            i = j
            continue
        if ch in ZERO_WIDTH:
            # Judge the whole run, as the detector does: a joiner is only legitimate on its own.
            j = i
            while j < n and text[j] in ZERO_WIDTH:
                j += 1
            if (i == 0 and ch == "\ufeff" and j == 1) or is_legit_joiner(text, i, j):
                out.append(ch)
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def sanitize_text(text: str, kind: str = "text") -> str:
    """Return a cleaned copy of ``text`` for ``kind`` = text / markdown / html."""
    if kind in ("html", "markdown"):
        text = parse_html(
            text,
            escape_data=(kind == "html"),
            attribute_filter=is_instruction_like,
            url_filter=lambda url: bool(templated_params(url)),
        ).sanitized
    return strip_invisible(text)


def sanitize_email(data: bytes) -> bytes:
    """Sanitise every text part (and the Subject) of an RFC 822 message."""
    msg = email.message_from_bytes(data, policy=email.policy.default)
    if msg["Subject"]:
        subject = strip_invisible(str(msg["Subject"]))
        del msg["Subject"]
        msg["Subject"] = subject
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html", "text/markdown"):
            continue
        kind = {"text/plain": "text", "text/html": "html", "text/markdown": "markdown"}[ctype]
        cleaned = sanitize_text(part.get_content(), kind)
        part.set_content(cleaned, subtype=ctype.split("/", 1)[1], charset="utf-8")
    return msg.as_bytes()


class SanitizeError(ValueError):
    """Raised when a sanitised copy cannot be written safely."""


def sanitize_target(path: Path, out_dir: Path, root: Path | None = None) -> Path:
    """Return where the sanitised copy of ``path`` goes, refusing unsafe destinations.

    The destination must resolve to somewhere inside ``out_dir`` (no ``..``
    tricks, no symlinked directories leading elsewhere), must not itself be a
    symbolic link, and must not be the input file: running with the output
    directory equal to the input directory would otherwise overwrite the
    originals.
    """
    rel = path.relative_to(root) if root is not None and root in path.parents else Path(path.name)
    target = out_dir / rel
    base = out_dir.resolve()
    resolved = target.resolve()
    if resolved != base and base not in resolved.parents:
        raise SanitizeError(f"refusing to write outside {out_dir}: {target}")
    if target.is_symlink():
        raise SanitizeError(f"refusing to write through a symbolic link: {target}")
    if target.exists() and target.samefile(path):
        raise SanitizeError(f"refusing to overwrite the input file: {target}")
    return target


def sanitize_file(path: Path, out_dir: Path, root: Path | None = None) -> Path:
    """Write a sanitised copy of ``path`` into ``out_dir`` and return its path.

    If ``root`` is given the file's path relative to it is preserved, so
    scanning a directory tree produces a mirrored tree of clean files.
    Raises :class:`SanitizeError` for unsafe destinations (see
    :func:`sanitize_target`).
    """
    target = sanitize_target(path, out_dir, root)
    kind = detect_kind(path)
    data = read_limited(path)
    cleaned = sanitize_email(data) if kind == "email" else sanitize_text(decode_bytes(data), kind).encode("utf-8")
    target.parent.mkdir(parents=True, exist_ok=True)
    # Re-check after creating directories, in case a parent was swapped for a link.
    target = sanitize_target(path, out_dir, root)
    target.write_bytes(cleaned)
    return target
