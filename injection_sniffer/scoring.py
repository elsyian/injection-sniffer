"""Turn a list of findings into a 0-100 risk score and a verdict.

Each finding carries a weight in ``[0, 1)`` from its severity. Weights are
combined like independent probabilities::

    score = 100 * (1 - (1 - w1) * (1 - w2) * ...)

so evidence accumulates with diminishing returns and the score can never
exceed 100. One CRITICAL finding (0.60) is enough for "likely injection"; a
single HIGH (0.40) is "suspicious"; two HIGHs (64) cross the line.
"""

from __future__ import annotations

from collections.abc import Iterable

from .models import Finding, Verdict

SUSPICIOUS_THRESHOLD = 20
LIKELY_THRESHOLD = 60


def combine(findings: Iterable[Finding]) -> int:
    remaining = 1.0
    for finding in findings:
        remaining *= 1.0 - finding.severity.value
    return round(100 * (1.0 - remaining))


def verdict_for(score: int) -> Verdict:
    if score >= LIKELY_THRESHOLD:
        return Verdict.LIKELY_INJECTION
    if score >= SUSPICIOUS_THRESHOLD:
        return Verdict.SUSPICIOUS
    return Verdict.CLEAN
