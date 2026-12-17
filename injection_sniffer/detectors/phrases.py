"""Detector for instruction-like phrases in any text channel."""

from __future__ import annotations

from collections.abc import Iterable

from ..models import Finding, Part
from ..rules import find_phrases
from ..textutils import context_snippet
from .base import Detector


class InstructionPhraseDetector(Detector):
    id = "phrase"
    name = "Instruction-like phrases"
    description = (
        "Weighted phrase/regex rules for overrides, role changes, prompt-leak requests, concealment, "
        "exfiltration and tool-call language, with zero-width/leetspeak/spacing normalisation."
    )

    def detect(self, part: Part) -> Iterable[Finding]:
        for seg in part.segments:
            for match in find_phrases(seg.text):
                explanation = match.explanation
                if match.obfuscated:
                    explanation += (
                        " The phrase was obfuscated (leetspeak / spaced letters), which is itself a red flag."
                    )
                yield Finding(
                    rule_id=match.rule_id,
                    title=match.title + (" (obfuscated)" if match.obfuscated else ""),
                    severity=match.severity.bump() if match.obfuscated else match.severity,
                    explanation=explanation,
                    snippet=context_snippet(seg.text, match.start, match.end),
                    location=self.location(part, seg, match.start),
                    decoded=match.matched if match.obfuscated else None,
                )
