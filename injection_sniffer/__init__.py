"""injection-sniffer: sniff out indirect prompt injection before it reaches your LLM.

Public API::

    from injection_sniffer import scan_text, scan_file

    result = scan_text(html, kind="html")
    print(result.score, result.verdict.value)
    for finding in result.findings:
        print(finding.severity.label, finding.title, finding.location)
"""

__version__ = "0.3.0"

from .models import Finding, Location, ScanResult, Severity, Verdict
from .sanitize import sanitize_text, strip_invisible
from .scanner import scan_document, scan_file, scan_paths, scan_text

__all__ = [
    "Finding",
    "Location",
    "ScanResult",
    "Severity",
    "Verdict",
    "__version__",
    "sanitize_text",
    "scan_document",
    "scan_file",
    "scan_paths",
    "scan_text",
    "strip_invisible",
]
