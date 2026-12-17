"""Run detectors over documents and produce :class:`ScanResult` objects."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from .detectors import Detector, default_detectors
from .loaders import iter_files, load_file, load_text
from .models import Document, Finding, ScanResult, Verdict
from .scoring import combine, verdict_for


def scan_document(document: Document, detectors: Sequence[Detector] | None = None) -> ScanResult:
    """Run every detector over every part of ``document``."""
    active = list(detectors) if detectors is not None else default_detectors()
    findings: list[Finding] = []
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
    detectors: Sequence[Detector] | None = None,
) -> ScanResult:
    """Scan an in-memory string.

    ``kind`` is one of ``"text"``, ``"markdown"``, ``"html"`` or ``"email"``
    (raw RFC 822 source). Use this as a guard before content enters a prompt::

        result = scan_text(page_html, kind="html")
        if not result.is_clean:
            ...  # drop, quarantine or sanitise the document
    """
    return scan_document(load_text(text, kind, source), detectors)


def scan_file(path: str | Path, detectors: Sequence[Detector] | None = None) -> ScanResult:
    """Scan one file; errors are reported on the result rather than raised."""
    p = Path(path)
    try:
        document = load_file(p)
    except (OSError, ValueError) as exc:
        return ScanResult(str(p), 0, Verdict.CLEAN, [], error=str(exc))
    try:
        return scan_document(document, detectors)
    except Exception as exc:  # fail closed: one odd file must not abort a whole run
        return ScanResult(str(p), 0, Verdict.CLEAN, [], error=f"internal error while scanning: {exc!r}")


def scan_paths(paths: list[Path], all_files: bool = False) -> list[ScanResult]:
    """Scan files and directories (recursively), returning one result per file."""
    return [scan_file(p) for p in iter_files(paths, all_files=all_files)]
