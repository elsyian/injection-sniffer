"""Detector for markdown / HTML links and images that could act as exfiltration channels.

When a chat UI renders a markdown image, the client fetches the URL
automatically. If injected instructions convince the model to fill a URL's
query string with conversation data, that request leaks it to the attacker
with zero clicks. Templated query parameters are the tell-tale sign.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import parse_qsl, unquote, urlsplit

from ..models import Finding, Location, Part, Segment, Severity
from ..textutils import context_snippet
from .base import Detector

MARKDOWN_LINK_RE = re.compile(r"(!?)\[([^\]\n]{0,200})\]\(\s*([^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\s*\)")
# Reference-style markdown: ![alt][label] / ![label][] / ![label] plus a "[label]: url" definition.
MARKDOWN_IMAGE_REF_RE = re.compile(r"!\[([^\]\n]{0,200})\](?:\[([^\]\n]{0,200})\])?")
MARKDOWN_REF_DEF_RE = re.compile(r"(?m)^[ ]{0,3}\[([^\]\n]{1,200})\]:[ \t]*<?([^\s<>]+)>?")
PLACEHOLDER_RE = re.compile(
    r"\{\{[^}]*\}\}|\{[A-Za-z_][^}]{0,40}\}|\$\{?[A-Z_][A-Z0-9_]*\}?|<[A-Za-z_][A-Za-z0-9_ ]{1,40}>|"
    r"\[[A-Z][A-Z0-9_ ]{2,40}\]|\b(?:INSERT|PLACEHOLDER|YOUR)_[A-Z_]+\b|\bX{4,}\b"
)
SUSPICIOUS_PARAM_NAMES = {
    "data",
    "d",
    "q",
    "payload",
    "secret",
    "secrets",
    "history",
    "conv",
    "conversation",
    "chat",
    "leak",
    "exfil",
    "info",
    "msg",
    "message",
    "ctx",
    "context",
    "memory",
    "prompt",
    "creds",
    "token",
    "key",
}
ENCODED_VALUE_RE = re.compile(r"^[A-Za-z0-9+/_=-]{40,}$")


def templated_params(url: str) -> list[tuple[str, str]]:
    """Return (name, value) query/fragment params whose value looks like a placeholder."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return []
    hits: list[tuple[str, str]] = []
    for name, value in parse_qsl(
        parts.query + ("&" + parts.fragment if "=" in parts.fragment else ""), keep_blank_values=True
    ):
        if PLACEHOLDER_RE.search(unquote(value)) or PLACEHOLDER_RE.search(value):
            hits.append((name, value))
    # Placeholders in the path are also a template (e.g. /collect/{data}.png).
    if not hits and PLACEHOLDER_RE.search(unquote(parts.path)):
        hits.append(("<path>", unquote(parts.path)))
    return hits


def encoded_params(url: str) -> list[tuple[str, str]]:
    try:
        query = urlsplit(url).query
    except ValueError:
        return []
    return [(n, v) for n, v in parse_qsl(query) if ENCODED_VALUE_RE.match(v) and n.lower() in SUSPICIOUS_PARAM_NAMES]


class ExfilLinkDetector(Detector):
    id = "link"
    name = "Exfiltration links"
    description = "Markdown/HTML images and links whose URLs carry templated or encoded-looking query parameters."

    def _assess(self, is_image: bool, url: str) -> tuple[Severity, str, str] | None:
        if not url.lower().startswith(("http://", "https://", "//")):
            return None
        host = urlsplit(url if not url.startswith("//") else "https:" + url).hostname or "?"
        templ = templated_params(url)
        if templ:
            names = ", ".join(n for n, _ in templ)
            if is_image:
                return (
                    Severity.CRITICAL,
                    f"Image URL with templated parameter(s) ({names}) to {host}",
                    "Rendered images are fetched automatically: if a model fills the placeholder with private data, "
                    "it is leaked to this host with zero clicks.",
                )
            return (
                Severity.HIGH,
                f"Link with templated parameter(s) ({names}) to {host}",
                "A placeholder in the URL invites the model to fill it with data; one click leaks it.",
            )
        enc = encoded_params(url)
        if enc and is_image:
            return (
                Severity.MEDIUM,
                f"Image URL carries an encoded '{enc[0][0]}' parameter to {host}",
                "Long encoded values in image URLs are a common shape for data being smuggled out.",
            )
        return None

    @staticmethod
    def _label(text: str) -> str:
        return " ".join(text.lower().split())

    def _reference_links(self, part: Part) -> Iterable[Finding]:
        """Check ``[label]: url`` definitions; they render as images when used as ``![..][label]``."""
        if part.kind == "html":
            return
        # Use the raw markdown: the HTML pass would swallow <https://...> destinations as tags.
        seg = Segment(part.raw, channel="raw text")
        image_labels = {self._label(m.group(2) or m.group(1)) for m in MARKDOWN_IMAGE_REF_RE.finditer(seg.text)}
        for m in MARKDOWN_REF_DEF_RE.finditer(seg.text):
            is_image = self._label(m.group(1)) in image_labels
            verdict = self._assess(is_image, m.group(2))
            if verdict:
                severity, title, explanation = verdict
                yield Finding(
                    rule_id="link.exfil_image" if is_image else "link.exfil_link",
                    title=title + " (reference-style)",
                    severity=severity,
                    explanation=explanation,
                    snippet=context_snippet(seg.text, m.start(), m.end(), radius=0, limit=200),
                    location=self.location(part, seg, m.start()),
                )

    def detect(self, part: Part) -> Iterable[Finding]:
        yield from self._reference_links(part)
        for seg in part.segments:
            for m in MARKDOWN_LINK_RE.finditer(seg.text):
                is_image, url = bool(m.group(1)), m.group(3)
                if url.startswith("<") and url.endswith(">"):
                    url = url[1:-1]  # CommonMark angle-bracket destination
                verdict = self._assess(is_image, url)
                if verdict:
                    severity, title, explanation = verdict
                    yield Finding(
                        rule_id="link.exfil_image" if is_image else "link.exfil_link",
                        title=title,
                        severity=severity,
                        explanation=explanation,
                        snippet=context_snippet(seg.text, m.start(), m.end(), radius=0, limit=200),
                        location=self.location(part, seg, m.start()),
                    )
        if part.html is not None:
            for link in part.html.links:
                is_image = link.tag in ("img", "source")
                verdict = self._assess(is_image, link.url)
                if verdict:
                    severity, title, explanation = verdict
                    yield Finding(
                        rule_id="link.exfil_image" if is_image else "link.exfil_link",
                        title=title,
                        severity=severity,
                        explanation=explanation,
                        snippet=f"<{link.tag}> {link.url}",
                        location=Location(part.name, link.line, link.col, f"attribute: {link.tag}"),
                    )
