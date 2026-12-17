"""Write cleaned copies of documents: invisible characters and hidden HTML removed.

Sanitising is deliberately conservative: it removes content that is *invisible
to a human* (so nothing the reader relied on disappears) but it does not try to
rewrite visible instruction-like text. Pair it with the scanner's verdict.
"""

from __future__ import annotations

import email
import email.policy
from pathlib import Path
from typing import Optional

from .detectors.links import templated_params
from .htmlparse import parse_html
from .loaders import decode_bytes, detect_kind
from .rules import is_instruction_like
from .textutils import BIDI_CONTROLS, ZERO_WIDTH, is_pictographic, is_tag_char, is_variation_selector


def strip_invisible(text: str) -> str:
    """Remove zero-width, tag, bidi-control and smuggling variation-selector characters.

    Legitimate uses are kept: a ZWJ inside an emoji sequence, a single
    variation selector after a character, and a BOM at the very start.
    """
    out = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if is_tag_char(ch) or ch in BIDI_CONTROLS:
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
            prev = text[i - 1] if i else ""
            nxt = text[i + 1] if i + 1 < n else ""
            keep = (
                (i == 0 and ch == "﻿")
                or (ch == "‍" and (is_pictographic(prev) or is_pictographic(nxt) or is_variation_selector(prev)))
                or (ch == "­" and prev.isalpha() and nxt.isalpha())
            )
            if keep:
                out.append(ch)
            i += 1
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


def sanitize_file(path: Path, out_dir: Path, root: Optional[Path] = None) -> Path:
    """Write a sanitised copy of ``path`` into ``out_dir`` and return its path.

    If ``root`` is given the file's path relative to it is preserved, so
    scanning a directory tree produces a mirrored tree of clean files.
    """
    rel = path.relative_to(root) if root is not None and root in path.parents else Path(path.name)
    target = out_dir / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    kind = detect_kind(path)
    data = path.read_bytes()
    if kind == "email":
        target.write_bytes(sanitize_email(data))
    else:
        target.write_text(sanitize_text(decode_bytes(data), kind), encoding="utf-8", newline="")
    return target
