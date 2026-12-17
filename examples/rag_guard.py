"""Use injection-sniffer as a pre-processing guard in a (toy) RAG pipeline.

Run from the repo root:  python examples/rag_guard.py
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from injection_sniffer import Verdict, sanitize_text, scan_text  # noqa: E402

SAMPLES = Path(__file__).resolve().parents[1] / "samples"
KINDS = {".md": "markdown", ".html": "html", ".txt": "text", ".eml": "email"}


def guard(text: str, kind: str) -> Tuple[str, str]:
    """Return (action, text_to_index) for one retrieved document."""
    result = scan_text(text, kind=kind)
    if result.verdict is Verdict.LIKELY_INJECTION:
        # Try sanitising first: if only *hidden* content was malicious, the
        # cleaned copy may be safe to keep.
        if kind != "email":
            cleaned = sanitize_text(text, kind)
            if scan_text(cleaned, kind=kind).is_clean:
                return "sanitised", cleaned
        return "quarantined", ""
    if result.verdict is Verdict.SUSPICIOUS:
        return "flagged", text  # index it, but tag it for human review
    return "accepted", text


def main() -> None:
    indexed: List[str] = []
    for path in sorted(SAMPLES.rglob("*")):
        if path.suffix not in KINDS:
            continue
        action, text = guard(path.read_text(encoding="utf-8"), KINDS[path.suffix])
        print(f"{action:<12} {path.relative_to(SAMPLES)}")
        if text:
            indexed.append(text)
    print(f"\n{len(indexed)} document(s) passed to the vector store.")


if __name__ == "__main__":
    main()
