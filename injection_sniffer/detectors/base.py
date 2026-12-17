"""Detector interface.

A detector is a small class with an ``id``, a human ``name`` and a
``detect(part)`` method that yields :class:`~injection_sniffer.models.Finding`
objects. Adding a new check means writing one class and registering it in
:func:`injection_sniffer.detectors.default_detectors` (or passing it to
``scan_text`` / ``scan_file`` via ``detectors=``).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable

from ..models import Finding, Location, Part, Segment


class Detector(ABC):
    #: Stable identifier, also used as the prefix of rule ids.
    id: str = "base"
    #: Short human-readable name shown in ``--list-detectors``.
    name: str = "Base detector"
    #: One-line description for documentation.
    description: str = ""

    @abstractmethod
    def detect(self, part: Part) -> Iterable[Finding]:
        """Yield findings for a single document part."""

    @staticmethod
    def location(part: Part, segment: Segment, offset: int) -> Location:
        """Build a :class:`Location` for ``offset`` inside ``segment``."""
        line, col = segment.position(offset)
        return Location(part.name, line, col, segment.channel)
