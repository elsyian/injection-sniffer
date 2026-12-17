"""Terminal and JSON reporting."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Iterable
from typing import IO

from . import __version__
from .models import Finding, ScanResult, Severity, Verdict
from .textutils import escape_controls

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
SEVERITY_COLOURS = {
    Severity.INFO: "\033[37m",
    Severity.LOW: "\033[36m",
    Severity.MEDIUM: "\033[33m",
    Severity.HIGH: "\033[31m",
    Severity.CRITICAL: "\033[1;97;41m",
}
VERDICT_COLOURS = {
    Verdict.CLEAN: "\033[1;32m",
    Verdict.SUSPICIOUS: "\033[1;33m",
    Verdict.LIKELY_INJECTION: "\033[1;31m",
}


def _enable_windows_ansi() -> None:
    """Turn on virtual-terminal processing on Windows consoles (best effort)."""
    if sys.platform != "win32":  # also lets mypy skip ctypes.windll on other platforms
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:  # pragma: no cover - purely cosmetic; plain output still works
        return


def use_colour(stream: IO[str], force: bool | None = None) -> bool:
    """Decide whether to emit ANSI colours (honours NO_COLOR and FORCE_COLOR)."""
    if force is not None:
        return force
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    is_tty = hasattr(stream, "isatty") and stream.isatty()
    if is_tty:
        _enable_windows_ansi()
    return bool(is_tty)


class Painter:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def __call__(self, text: str, code: str) -> str:
        return f"{code}{text}{RESET}" if self.enabled else text


def score_bar(score: int, width: int = 20) -> str:
    filled = round(score / 100 * width)
    return "#" * filled + "." * (width - filled)


def format_finding(finding: Finding, paint: Painter) -> list[str]:
    sev = finding.severity
    tag = paint(f" {sev.label.upper():<8} ", SEVERITY_COLOURS[sev])
    # Every string here can contain attacker-controlled text: escape it.
    safe = escape_controls
    lines = [
        f"  {tag} {paint(safe(finding.title), BOLD)}",
        f"             {paint(finding.rule_id, DIM)} @ {safe(str(finding.location))}",
        f"             snippet : {safe(finding.snippet)}",
    ]
    if finding.decoded:
        lines.append(f"             decoded : {paint(safe(finding.decoded), BOLD)}")
    lines.append(f"             why     : {safe(finding.explanation)}")
    return lines


def format_result(result: ScanResult, paint: Painter, min_severity: Severity = Severity.LOW) -> str:
    out: list[str] = []
    verdict = paint(result.verdict.value.upper(), VERDICT_COLOURS[result.verdict])
    source = escape_controls(result.source)
    if result.error:
        out.append(f"{paint(source, BOLD)}")
        out.append(f"  {paint('ERROR', SEVERITY_COLOURS[Severity.HIGH])} {escape_controls(result.error)}")
        return "\n".join(out)
    out.append(f"{paint(source, BOLD)}  ({result.file_type})")
    out.append(f"  risk {result.score:>3}/100 [{score_bar(result.score)}]  verdict: {verdict}")
    shown = [f for f in result.findings if f.severity.rank >= min_severity.rank]
    hidden = len(result.findings) - len(shown)
    if not shown:
        out.append("  no findings" + (f" ({hidden} below {min_severity.label})" if hidden else ""))
    for finding in shown:
        out.extend(format_finding(finding, paint))
    if shown and hidden:
        out.append(paint(f"  ... {hidden} finding(s) below '{min_severity.label}' not shown", DIM))
    return "\n".join(out)


def format_summary(results: list[ScanResult], paint: Painter) -> str:
    counts = dict.fromkeys(Verdict, 0)
    errors = 0
    for r in results:
        if r.error:
            errors += 1
        else:
            counts[r.verdict] += 1
    parts = [
        paint(f"{counts[Verdict.CLEAN]} clean", VERDICT_COLOURS[Verdict.CLEAN]),
        paint(f"{counts[Verdict.SUSPICIOUS]} suspicious", VERDICT_COLOURS[Verdict.SUSPICIOUS]),
        paint(f"{counts[Verdict.LIKELY_INJECTION]} likely injection", VERDICT_COLOURS[Verdict.LIKELY_INJECTION]),
    ]
    if errors:
        parts.append(f"{errors} error(s)")
    lines = ["", paint("Summary", BOLD) + f" - {len(results)} file(s): " + ", ".join(parts)]
    if len(results) > 1:
        sources = {id(r): escape_controls(r.source) for r in results}
        width = max(len(s) for s in sources.values())
        for r in sorted(results, key=lambda r: -r.score):
            label = "error" if r.error else r.verdict.value
            colour = SEVERITY_COLOURS[Severity.HIGH] if r.error else VERDICT_COLOURS[r.verdict]
            lines.append(f"  {sources[id(r)]:<{width}}  {r.score:>3}  {paint(label, colour)}")
    return "\n".join(lines)


def render_terminal(
    results: list[ScanResult],
    stream: IO[str] | None = None,
    colour: bool | None = None,
    min_severity: Severity = Severity.LOW,
    quiet: bool = False,
) -> None:
    stream = stream if stream is not None else sys.stdout
    paint = Painter(use_colour(stream, colour))
    if not quiet:
        stream.write(paint(f"injection-sniffer {__version__}", DIM) + "\n\n")
    for result in results:
        if quiet and result.is_clean:
            continue
        stream.write(format_result(result, paint, min_severity) + "\n\n")
    stream.write(format_summary(results, paint).lstrip("\n") + "\n")


def render_json(results: Iterable[ScanResult], stream: IO[str] | None = None) -> None:
    stream = stream if stream is not None else sys.stdout
    payload = {
        "tool": "injection-sniffer",
        "version": __version__,
        "results": [r.to_dict() for r in results],
    }
    json.dump(payload, stream, indent=2, ensure_ascii=False)
    stream.write("\n")
