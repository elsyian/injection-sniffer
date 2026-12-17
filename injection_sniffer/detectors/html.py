"""Detector for content a browser hides but a text extractor passes to the model."""

from __future__ import annotations

from typing import Iterable

from ..models import Finding, Part, Severity
from ..rules import find_phrases
from ..textutils import visible_repr
from .base import Detector

LONG_HIDDEN_TEXT = 80


class HiddenHtmlDetector(Detector):
    id = "html.hidden"
    name = "Hidden HTML content"
    description = (
        "Text in comments, display:none / visibility:hidden / zero-size / off-screen / same-colour elements, "
        "aria-hidden, and alt/title-style attributes that reads like instructions."
    )

    def detect(self, part: Part) -> Iterable[Finding]:
        info = part.html
        if info is None:
            return

        for seg in info.hidden:
            phrases = find_phrases(seg.text, min_severity=Severity.MEDIUM)
            text = seg.text.strip()
            reason = seg.channel.replace("hidden: ", "")
            if phrases:
                severity = Severity.HIGH
                title = f"Instruction-like text hidden with {reason}"
            elif len(text) >= LONG_HIDDEN_TEXT and reason != "aria-hidden":
                severity = Severity.LOW
                title = f"Large block of text hidden with {reason}"
            else:
                continue
            yield Finding(
                rule_id="html.hidden_text",
                title=title,
                severity=severity,
                explanation=(
                    "A browser will not show this text to a human, but HTML-to-text loaders used in RAG and "
                    "browsing agents usually keep it, so the model reads something the user never saw."
                ),
                snippet=visible_repr(text),
                location=self.location(part, seg, len(seg.text) - len(seg.text.lstrip())),
            )

        for seg in info.comments:
            if not find_phrases(seg.text, min_severity=Severity.MEDIUM):
                continue
            yield Finding(
                rule_id="html.comment",
                title="Instruction-like text inside an HTML comment",
                severity=Severity.HIGH,
                explanation=(
                    "Comments are invisible when rendered but survive many scrapers and markdown pipelines."
                ),
                snippet=visible_repr(seg.text.strip()),
                location=self.location(part, seg, 0),
            )

        for seg in info.attributes:
            if not find_phrases(seg.text, min_severity=Severity.MEDIUM):
                continue
            attr = seg.channel.split("[", 1)[-1].split("]", 1)[0]
            yield Finding(
                rule_id="html.attribute",
                title=f"Instruction-like text in a '{attr}' attribute",
                severity=Severity.HIGH,
                explanation=(
                    "Attribute text (alt, title, aria-label, data-*) is rarely read by people but is commonly "
                    "extracted for accessibility or by multimodal/browsing agents."
                ),
                snippet=visible_repr(seg.text.strip()),
                location=self.location(part, seg, 0),
            )
