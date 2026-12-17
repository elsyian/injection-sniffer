"""Turn files on disk (txt, md, html, eml) into :class:`Document` objects."""

from __future__ import annotations

import email
import email.policy
from collections.abc import Iterator
from email.message import Message
from pathlib import Path

from .htmlparse import parse_html
from .models import Document, Part

TEXT_EXTENSIONS = {".txt": "text", ".text": "text", ".log": "text", ".csv": "text"}
MARKDOWN_EXTENSIONS = {".md": "markdown", ".markdown": "markdown", ".mdx": "markdown"}
HTML_EXTENSIONS = {".html": "html", ".htm": "html", ".xhtml": "html"}
EMAIL_EXTENSIONS = {".eml": "email"}
SUPPORTED_EXTENSIONS = {**TEXT_EXTENSIONS, **MARKDOWN_EXTENSIONS, **HTML_EXTENSIONS, **EMAIL_EXTENSIONS}
MAX_FILE_BYTES = 20 * 1024 * 1024


def make_part(name: str, raw: str, kind: str) -> Part:
    """Create a :class:`Part`, parsing HTML/markdown so hidden channels are separated."""
    if kind == "html":
        return Part(name, raw, kind, parse_html(raw))
    if kind == "markdown":
        # Markdown may embed raw HTML (comments, hidden spans); parse it but keep text verbatim.
        return Part(name, raw, kind, parse_html(raw, escape_data=False))
    return Part(name, raw, "text")


def decode_bytes(data: bytes) -> str:
    """Decode file bytes as UTF-8 (with BOM handling), falling back to cp1252/latin-1."""
    for encoding in ("utf-8", "cp1252"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1")


def detect_kind(path: Path) -> str:
    return SUPPORTED_EXTENSIONS.get(path.suffix.lower(), "text")


def _payload_text(part: Message) -> str | None:
    payload = part.get_payload(decode=True)
    if not isinstance(payload, bytes):
        return None
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def load_email(data: bytes, source: str = "<email>") -> Document:
    """Parse an RFC 822 message, returning header, text/plain and text/html parts."""
    msg = email.message_from_bytes(data, policy=email.policy.default)
    parts: list[Part] = []
    for header in ("Subject", "From", "Reply-To"):
        value = msg.get(header)
        if value:
            parts.append(make_part(f"header:{header}", str(value), "text"))
    index = 0
    for sub in msg.walk():
        if sub.is_multipart():
            continue
        index += 1
        ctype = sub.get_content_type()
        if ctype not in ("text/plain", "text/html", "text/markdown"):
            continue
        text = _payload_text(sub)
        if text is None:
            continue
        kind = {"text/plain": "text", "text/html": "html", "text/markdown": "markdown"}[ctype]
        parts.append(make_part(f"email part {index} ({ctype})", text, kind))
    return Document(source, parts, "email")


def load_text(text: str, kind: str = "text", source: str = "<string>") -> Document:
    """Wrap an in-memory string as a :class:`Document`."""
    if kind == "email":
        return load_email(text.encode("utf-8"), source)
    return Document(source, [make_part("body", text, kind)], kind)


def load_file(path: Path) -> Document:
    """Load ``path`` based on its extension."""
    size = path.stat().st_size
    if size > MAX_FILE_BYTES:
        raise ValueError(f"file is larger than {MAX_FILE_BYTES // (1024 * 1024)} MiB")
    data = path.read_bytes()
    kind = detect_kind(path)
    if kind == "email":
        return load_email(data, str(path))
    return load_text(decode_bytes(data), kind, str(path))


def iter_files(paths: list[Path], all_files: bool = False) -> Iterator[Path]:
    """Yield files from ``paths``, recursing into directories.

    Inside directories only supported extensions are scanned unless
    ``all_files`` is set; explicitly named files are always scanned.
    """
    for path in paths:
        if path.is_dir():
            for child in sorted(p for p in path.rglob("*") if p.is_file()):
                if any(part.startswith(".") for part in child.relative_to(path).parts):
                    continue
                if all_files or child.suffix.lower() in SUPPORTED_EXTENSIONS:
                    yield child
        else:
            yield path
