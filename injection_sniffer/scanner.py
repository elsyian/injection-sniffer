"""Run detectors over documents and produce :class:`ScanResult` objects."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Sequence, Union

from .detectors import Detector, default_detectors
from .loaders import iter_files, load_file, load_text
from .models import Document, ScanResult, Verdict
from .scoring import combine, verdict_for


def scan_document(document: Document, detectors: Optional[Sequence[Detector]] = None) -> ScanResult:
    """Run every detector over every part of ``document``."""
    active = list(detectors) if detectors is not None else default_detectors()
    findings = []
    for part in document.parts:
        for detector in active:
            findings.extend(detector.detect(part))
    findings.sort(key=lambda f: (-f.severity.rank, f.location.part, f.location.line, f.location.col))
    score = combine(findings)
    return ScanResult(document.source, score, verdict_for(score), findings, document.file_type)


def scan_text(
    text: str,
    kind: str = "text",
    source: str = "<string>",
    detectors: Optional[Sequence[Detector]] = None,
) -> ScanResult:
    """Scan an in-memory string.

    ``kind`` is one of ``"text"``, ``"markdown"``, ``"html"`` or ``"email"``
    (raw RFC 822 source). Use this as a guard before content enters a prompt::

        result = scan_text(page_html, kind="html")
        if not result.is_clean:
            ...  # drop, quarantine or sanitise the document
    """
    return scan_document(load_text(text, kind, source), detectors)


def scan_file(path: Union[str, Path], detectors: Optional[Sequence[Detector]] = None) -> ScanResult:
    """Scan one file; errors are reported on the result rather than raised."""
    p = Path(path)
    try:
        document = load_file(p)
    except (OSError, ValueError) as exc:
        return ScanResult(str(p), 0, Verdict.CLEAN, [], error=str(exc))
    return scan_document(document, detectors)


def scan_paths(paths: List[Path], all_files: bool = False) -> List[ScanResult]:
    """Scan files and directories (recursively), returning one result per file."""
    return [scan_file(p) for p in iter_files(paths, all_files=all_files)]
