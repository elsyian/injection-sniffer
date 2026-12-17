"""Turn files on disk (txt, md, html, eml) into :class:`Document` objects."""

from __future__ import annotations

import codecs
import email
import email.policy
import os
import stat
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


_BOMS = (
    # UTF-32 first: its little-endian BOM starts with the UTF-16 one.
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def decode_bytes(data: bytes) -> str:
    """Decode file bytes.

    UTF-16/32 files with a byte-order mark (Windows Notepad's "Unicode") are
    decoded as such; everything else is tried as UTF-8, then cp1252, then
    latin-1, which never fails. A UTF-8 BOM is kept as U+FEFF and ignored by
    the detectors.
    """
    for bom, encoding in _BOMS:
        if data.startswith(bom):
            try:
                return data.decode(encoding)
            except UnicodeDecodeError:
                break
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


def read_limited(path: Path, limit: int = MAX_FILE_BYTES) -> bytes:
    """Read a regular file, refusing anything larger than ``limit`` bytes.

    The size is enforced while reading, not just from ``stat()``, so a file
    that grows after the check, or a FIFO / device that reports size 0 but
    never ends, cannot exhaust memory.
    """
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("not a regular file")
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"file is larger than {limit // (1024 * 1024)} MiB")
    return data


def load_file(path: Path) -> Document:
    """Load ``path`` based on its extension."""
    data = read_limited(path)
    kind = detect_kind(path)
    if kind == "email":
        return load_email(data, str(path))
    return load_text(decode_bytes(data), kind, str(path))


def iter_files(paths: list[Path], all_files: bool = False) -> Iterator[Path]:
    """Yield files from ``paths``, recursing into directories.

    Inside directories only supported extensions are scanned unless
    ``all_files`` is set; explicitly named files are always scanned.

    While walking a directory, hidden entries (``.git``, ``.env``...) and
    symbolic links are skipped. Following links would let a scanned tree
    (for example a pull request in CI) point the scanner at files outside it,
    such as credentials, whose contents could then appear in snippets, logs
    or uploaded SARIF. Each file is yielded at most once.
    """
    seen: set[Path] = set()

    def once(candidate: Path) -> bool:
        key = Path(os.path.normcase(os.path.abspath(candidate)))
        if key in seen:
            return False
        seen.add(key)
        return True

    for path in paths:
        if not path.is_dir():
            if once(path):
                yield path
            continue
        found: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
            base = Path(dirpath)
            dirnames[:] = [d for d in dirnames if not d.startswith(".") and not (base / d).is_symlink()]
            for name in filenames:
                child = base / name
                if name.startswith(".") or child.is_symlink() or not child.is_file():
                    continue
                if all_files or child.suffix.lower() in SUPPORTED_EXTENSIONS:
                    found.append(child)
        for child in sorted(found):
            if once(child):
                yield child
