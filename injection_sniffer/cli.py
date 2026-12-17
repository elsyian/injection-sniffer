"""Command-line interface: ``injection-sniffer PATH [PATH ...]``."""

from __future__ import annotations

import argparse
import contextlib
import io
import sys
from pathlib import Path

from . import __version__
from .detectors import default_detectors
from .loaders import SUPPORTED_EXTENSIONS, iter_files
from .models import ScanResult, Severity, Verdict
from .report import render_json, render_terminal
from .sanitize import SanitizeError, sanitize_file, sanitize_target
from .scanner import scan_file
from .textutils import escape_controls

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2
FAIL_LEVELS = {
    "suspicious": {Verdict.SUSPICIOUS, Verdict.LIKELY_INJECTION},
    "likely": {Verdict.LIKELY_INJECTION},
    "never": set(),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="injection-sniffer",
        description=(
            "Scan documents for indirect prompt injection before they are fed to an LLM. "
            f"Supported: {', '.join(sorted(SUPPORTED_EXTENSIONS))} (directories are scanned recursively)."
        ),
    )
    parser.add_argument("paths", nargs="*", type=Path, help="files or directories to scan")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument(
        "--sanitize",
        metavar="OUT_DIR",
        type=Path,
        help="write cleaned copies (invisible chars and hidden HTML removed) to OUT_DIR",
    )
    parser.add_argument(
        "--min-severity",
        choices=[s.label for s in Severity],
        default="low",
        help="hide findings below this severity in the terminal report (default: low)",
    )
    parser.add_argument(
        "--fail-on",
        choices=list(FAIL_LEVELS),
        default="likely",
        help="exit 1 when any file reaches this verdict (default: likely)",
    )
    parser.add_argument(
        "--all-files",
        action="store_true",
        help="inside directories, scan every file as plain text, not just known extensions",
    )
    parser.add_argument("-q", "--quiet", action="store_true", help="only report files that are not clean")
    colour = parser.add_mutually_exclusive_group()
    colour.add_argument("--color", dest="colour", action="store_true", default=None, help="force ANSI colours")
    colour.add_argument("--no-color", dest="colour", action="store_false", help="disable ANSI colours")
    parser.add_argument("--list-detectors", action="store_true", help="list built-in detectors and exit")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _make_stdout_safe() -> None:
    """Avoid UnicodeEncodeError on legacy Windows code pages."""
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if isinstance(stream, io.TextIOWrapper):
            with contextlib.suppress(AttributeError, ValueError):
                stream.reconfigure(encoding="utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    _make_stdout_safe()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_detectors:
        for det in default_detectors():
            print(f"{det.id:<20} {det.name}\n{'':<20} {det.description}")
        return EXIT_OK
    if not args.paths:
        parser.error("no paths given")

    missing = [p for p in args.paths if not p.exists()]
    if missing:
        for p in missing:
            print(f"injection-sniffer: no such file or directory: {p}", file=sys.stderr)
        return EXIT_ERROR

    files = list(iter_files(args.paths, all_files=args.all_files))
    results: list[ScanResult] = [scan_file(f) for f in files]

    sanitize_failed = False
    if args.sanitize:
        out_dir: Path = args.sanitize
        written_targets: set[Path] = set()
        for path, result in zip(files, results, strict=True):
            if result.error:
                continue
            root = next((p for p in args.paths if p.is_dir() and p in path.parents), None)
            try:
                target = sanitize_target(path, out_dir, root)
                if target.resolve() in written_targets:
                    raise SanitizeError(f"two inputs map to the same output file: {target}")
                written = sanitize_file(path, out_dir, root)
            except (OSError, SanitizeError) as exc:
                sanitize_failed = True
                print(
                    f"injection-sniffer: cannot sanitise {escape_controls(str(path))}: {escape_controls(str(exc))}",
                    file=sys.stderr,
                )
                continue
            written_targets.add(written.resolve())
            print(f"sanitized -> {escape_controls(str(written))}", file=sys.stderr)

    if args.json:
        render_json(results)
    else:
        render_terminal(
            results, colour=args.colour, min_severity=Severity.from_label(args.min_severity), quiet=args.quiet
        )

    if sanitize_failed or any(r.error for r in results):
        return EXIT_ERROR
    fail = FAIL_LEVELS[args.fail_on]
    return EXIT_FINDINGS if any(r.verdict in fail for r in results) else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
