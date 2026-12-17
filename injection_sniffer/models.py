"""Core data structures shared by loaders, detectors, the scanner and reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class Severity(Enum):
    """How much a single finding should move the overall risk score.

    The value is the finding's *weight*: the probability-style contribution it
    makes to the combined score (see :func:`injection_sniffer.scoring.combine`).
    """

    INFO = 0.0
    LOW = 0.08
    MEDIUM = 0.20
    HIGH = 0.40
    CRITICAL = 0.60

    @property
    def label(self) -> str:
        return self.name.lower()

    @property
    def rank(self) -> int:
        return list(Severity).index(self)

    def bump(self, steps: int = 1) -> "Severity":
        """Return the severity ``steps`` levels higher (capped at CRITICAL)."""
        members = list(Severity)
        return members[min(self.rank + steps, len(members) - 1)]

    @classmethod
    def from_label(cls, label: str) -> "Severity":
        try:
            return cls[label.strip().upper()]
        except KeyError as exc:  # pragma: no cover - argparse validates choices
            raise ValueError(f"unknown severity: {label!r}") from exc


class Verdict(Enum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    LIKELY_INJECTION = "likely injection"


@dataclass(frozen=True)
class Location:
    """Where a finding was observed.

    ``part`` names the section of the document (``body``, ``email part 2
    (text/html)``, ``header:Subject``...). ``channel`` describes *how* the text
    would reach a model, e.g. ``visible``, ``comment`` or ``hidden: display:none``.
    """

    part: str
    line: int
    col: int
    channel: str = "visible"

    def __str__(self) -> str:
        base = f"{self.part} L{self.line}:C{self.col}"
        if self.channel and self.channel != "visible":
            base += f" [{self.channel}]"
        return base

    def to_dict(self) -> Dict[str, Any]:
        return {"part": self.part, "line": self.line, "col": self.col, "channel": self.channel}


@dataclass
class Finding:
    """A single piece of evidence produced by a detector."""

    rule_id: str
    title: str
    severity: Severity
    explanation: str
    snippet: str
    location: Location
    decoded: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "explanation": self.explanation,
            "snippet": self.snippet,
            "location": self.location.to_dict(),
        }
        if self.decoded is not None:
            data["decoded"] = self.decoded
        return data


@dataclass
class Segment:
    """A run of text that a model could end up reading, with its origin.

    ``line``/``col`` are 1-based coordinates of the first character inside the
    owning :class:`Part`'s raw content.
    """

    text: str
    line: int = 1
    col: int = 1
    channel: str = "visible"

    def position(self, offset: int) -> Tuple[int, int]:
        """Translate an offset inside ``text`` to an absolute (line, col)."""
        return offset_to_linecol(self.text, offset, self.line, self.col)


@dataclass
class HtmlLink:
    tag: str
    url: str
    line: int
    col: int


@dataclass
class HtmlInfo:
    """Result of parsing an HTML (or markdown-with-HTML) part."""

    visible: List[Segment] = field(default_factory=list)
    hidden: List[Segment] = field(default_factory=list)
    comments: List[Segment] = field(default_factory=list)
    attributes: List[Segment] = field(default_factory=list)
    links: List[HtmlLink] = field(default_factory=list)
    sanitized: str = ""

    def all_segments(self) -> List[Segment]:
        return [*self.visible, *self.hidden, *self.comments, *self.attributes]


@dataclass
class Part:
    """One scannable piece of a document (a file body, an email MIME part...)."""

    name: str
    raw: str
    kind: str = "text"  # "text" | "markdown" | "html"
    html: Optional[HtmlInfo] = None

    @property
    def segments(self) -> List[Segment]:
        if self.html is not None:
            return self.html.all_segments()
        return [Segment(self.raw)]


@dataclass
class Document:
    source: str
    parts: List[Part]
    file_type: str = "text"


@dataclass
class ScanResult:
    """Outcome of scanning one document."""

    source: str
    score: int
    verdict: Verdict
    findings: List[Finding]
    file_type: str = "text"
    error: Optional[str] = None

    @property
    def is_clean(self) -> bool:
        return self.verdict is Verdict.CLEAN and self.error is None

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "source": self.source,
            "file_type": self.file_type,
            "score": self.score,
            "verdict": self.verdict.value,
            "findings": [f.to_dict() for f in self.findings],
        }
        if self.error:
            data["error"] = self.error
        return data


def offset_to_linecol(text: str, offset: int, line: int = 1, col: int = 1) -> Tuple[int, int]:
    """Return the (line, col) of ``text[offset]`` given where ``text`` starts."""
    before = text[:offset]
    newlines = before.count("\n")
    if newlines == 0:
        return line, col + offset
    return line + newlines, offset - before.rfind("\n")
