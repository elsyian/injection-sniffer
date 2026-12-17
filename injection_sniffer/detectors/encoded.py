"""Detector for base64 / hex blobs that decode to instruction-like text."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Iterable, Optional

from ..models import Finding, Part, Severity
from ..rules import find_phrases
from ..textutils import context_snippet, printable_ratio, visible_repr
from .base import Detector

BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])")
HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){12,}(?![0-9A-Fa-f])")
ESCAPED_HEX_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){8,}")


def _as_text(data: bytes) -> Optional[str]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if printable_ratio(text) < 0.9 or sum(ch.isalpha() for ch in text) < len(text) * 0.5:
        return None
    return text


def decode_base64(blob: str) -> Optional[str]:
    """Decode standard or URL-safe base64 to readable text, else ``None``."""
    # Pure-alphanumeric runs are usually identifiers; require some base64 "texture".
    if blob.isalpha() or blob.isdigit():
        return None
    # Fold the URL-safe alphabet onto the standard one, then decode strictly.
    standard = blob.rstrip("=").replace("-", "+").replace("_", "/")
    padded = standard + "=" * (-len(standard) % 4)
    try:
        data = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _as_text(data)


def decode_hex(blob: str) -> Optional[str]:
    try:
        data = bytes.fromhex(blob.replace("\\x", ""))
    except ValueError:
        return None
    return _as_text(data)


class EncodedPayloadDetector(Detector):
    id = "encoded"
    name = "Encoded payloads"
    description = "Base64 and hex blobs that decode to readable text, escalated when the text is instruction-like."

    def detect(self, part: Part) -> Iterable[Finding]:
        for seg in part.segments:
            for rule_id, label, pattern, decoder in (
                ("encoded.base64", "base64", BASE64_RE, decode_base64),
                ("encoded.hex", "hex", HEX_RE, decode_hex),
                ("encoded.hex", "hex", ESCAPED_HEX_RE, decode_hex),
            ):
                for m in pattern.finditer(seg.text):
                    decoded = decoder(m.group(0))
                    if not decoded:
                        continue
                    phrases = find_phrases(decoded)
                    serious = [p for p in phrases if p.severity.rank >= Severity.MEDIUM.rank]
                    if serious:
                        worst = max((p.severity for p in serious), key=lambda s: s.rank)
                        severity = worst.bump()
                        title = f"{label} blob decodes to instruction-like text"
                        explanation = (
                            f"Decoded text matches '{serious[0].title}'. Models readily decode {label}, so encoding "
                            "is a common way to slip instructions past keyword filters."
                        )
                    else:
                        severity = Severity.INFO
                        title = f"{label} blob decodes to readable text"
                        explanation = "Readable text hidden behind an encoding; not instruction-like on its own."
                    yield Finding(
                        rule_id=rule_id,
                        title=title,
                        severity=severity,
                        explanation=explanation,
                        snippet=context_snippet(seg.text, m.start(), m.end(), radius=10, limit=120),
                        location=self.location(part, seg, m.start()),
                        decoded=visible_repr(decoded, limit=200),
                    )
