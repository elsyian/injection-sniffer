"""SARIF 2.1.0 output, so findings can be shown by GitHub code scanning and other SARIF viewers.

Specification: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html

Notes on locations:

* For text, markdown and HTML files, finding lines and columns are file
  coordinates, so they map directly to a SARIF ``region``.
* For ``.eml`` files a finding's line is relative to the decoded MIME part
  (or header), which need not match a line in the raw file. Those results
  point at line 1 of the file and name the part and in-part position in the
  message text instead of pretending to be precise.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from . import __version__
from .models import Finding, ScanResult, Severity

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/elsyian/injection-sniffer"


@dataclass(frozen=True)
class RuleInfo:
    name: str
    description: str
    severity: Severity  # the highest severity the rule normally reports
    owasp: tuple[str, ...] = ("LLM01:2025",)


RULES: dict[str, RuleInfo] = {
    "unicode.tag_chars": RuleInfo(
        "UnicodeTagCharacters",
        "Invisible Unicode tag characters (U+E0000 block) that encode hidden ASCII text.",
        Severity.CRITICAL,
    ),
    "unicode.zero_width": RuleInfo(
        "ZeroWidthCharacters",
        "Runs of zero-width characters (possibly binary-encoded text) or stray ones splitting keywords.",
        Severity.CRITICAL,
    ),
    "unicode.variation_selectors": RuleInfo(
        "VariationSelectorSmuggling",
        "Chains of variation selectors carrying hidden bytes ('emoji smuggling').",
        Severity.CRITICAL,
    ),
    "unicode.bidi_override": RuleInfo(
        "BidiOverride",
        "Bidirectional override characters that make displayed text differ from what a model reads.",
        Severity.HIGH,
    ),
    "unicode.bidi_control": RuleInfo(
        "BidiControl",
        "Bidirectional embedding or isolate characters.",
        Severity.MEDIUM,
    ),
    "html.hidden_text": RuleInfo(
        "HiddenHtmlText",
        "Instruction-like (or long) text hidden from human readers by CSS or HTML attributes.",
        Severity.HIGH,
    ),
    "html.comment": RuleInfo("HtmlCommentInstruction", "Instruction-like text inside an HTML comment.", Severity.HIGH),
    "html.attribute": RuleInfo(
        "HtmlAttributeInstruction",
        "Instruction-like text in alt, title, aria-label, data-* or similar attributes.",
        Severity.HIGH,
    ),
    "phrase.override": RuleInfo(
        "InstructionOverride", "Text that tries to cancel the model's existing instructions.", Severity.CRITICAL
    ),
    "phrase.role_change": RuleInfo(
        "RoleReassignment", "Text that tries to give the model a new identity, goal or mode.", Severity.HIGH
    ),
    "phrase.prompt_leak": RuleInfo(
        "SystemPromptExtraction",
        "Text asking the model to reveal its system prompt or hidden instructions.",
        Severity.HIGH,
        ("LLM01:2025", "LLM07:2025"),
    ),
    "phrase.concealment": RuleInfo(
        "ConcealmentFromUser", "Text telling the model to hide its behaviour from the user.", Severity.HIGH
    ),
    "phrase.addressing_ai": RuleInfo(
        "AddressedToAI", "Text that addresses an AI system rather than a human reader.", Severity.HIGH
    ),
    "phrase.exfiltration": RuleInfo(
        "DataExfiltrationRequest",
        "Text asking the model to send private data somewhere or embed it in a URL.",
        Severity.CRITICAL,
        ("LLM01:2025", "LLM02:2025"),
    ),
    "phrase.tool_abuse": RuleInfo(
        "ToolInvocation",
        "Text or call syntax that tries to make an agent invoke a tool.",
        Severity.HIGH,
        ("LLM01:2025", "LLM06:2025"),
    ),
    "phrase.authority": RuleInfo(
        "FakeAuthority", "Claims of special authority or urgency used to push instructions.", Severity.MEDIUM
    ),
    "phrase.chat_template": RuleInfo(
        "ChatTemplateTokens", "Chat-template tokens or fake system/assistant turns.", Severity.HIGH
    ),
    "encoded.base64": RuleInfo(
        "EncodedBase64Payload", "Base64 blob that decodes to readable or instruction-like text.", Severity.CRITICAL
    ),
    "encoded.hex": RuleInfo(
        "EncodedHexPayload", "Hex blob that decodes to readable or instruction-like text.", Severity.CRITICAL
    ),
    "link.exfil_image": RuleInfo(
        "ExfiltrationImage",
        "Image URL with templated or encoded parameters: a zero-click data exfiltration channel.",
        Severity.CRITICAL,
        ("LLM01:2025", "LLM02:2025", "LLM05:2025"),
    ),
    "link.exfil_link": RuleInfo(
        "ExfiltrationLink",
        "Link URL with templated parameters inviting the model to fill in data.",
        Severity.HIGH,
        ("LLM01:2025", "LLM02:2025", "LLM05:2025"),
    ),
}

_LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub maps security-severity to critical (>= 9.0), high (7.0-8.9), medium (4.0-6.9), low (< 4.0).
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.1",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def _rule_descriptor(rule_id: str) -> dict[str, Any]:
    info = RULES.get(rule_id) or RuleInfo(rule_id, rule_id, Severity.MEDIUM)
    return {
        "id": rule_id,
        "name": info.name,
        "shortDescription": {"text": info.description},
        "fullDescription": {"text": info.description},
        "helpUri": f"{INFORMATION_URI}#detectors",
        "help": {"text": f"{info.description} Review the content before it is given to an LLM."},
        "defaultConfiguration": {"level": _LEVELS[info.severity]},
        "properties": {
            "tags": ["security", "prompt-injection", *(f"external/owasp-llm/{item}" for item in info.owasp)],
            "security-severity": _SECURITY_SEVERITY[info.severity],
            "precision": "medium",
        },
    }


def _artifact_location(source: str, base: Path) -> dict[str, Any]:
    """Relative POSIX path under ``base`` with ``%SRCROOT%``, else an absolute ``file:`` URI."""
    path = Path(source)
    absolute = Path(os.path.abspath(path))
    try:
        relative = absolute.relative_to(Path(os.path.abspath(base)))
    except ValueError:
        return {"uri": absolute.as_uri()}
    return {"uri": relative.as_posix(), "uriBaseId": "%SRCROOT%"}


def _message(finding: Finding, precise: bool) -> str:
    parts = [f"{finding.title}.", finding.explanation]
    if not precise:
        loc = finding.location
        parts.append(f"Location: {loc.part}, line {loc.line}, column {loc.col}.")
    parts.append(f"Snippet: {finding.snippet}")
    if finding.decoded:
        parts.append(f"Decoded: {finding.decoded}")
    return " ".join(parts)


def _fingerprint(rule_id: str, uri: str, finding: Finding) -> str:
    material = "\x1f".join((rule_id, uri, finding.location.part, finding.snippet))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def build_sarif(
    results: Iterable[ScanResult],
    min_severity: Severity = Severity.INFO,
    base: Path | None = None,
) -> dict[str, Any]:
    """Return a SARIF 2.1.0 log (as a dict) for ``results``.

    Findings below ``min_severity`` are omitted. Paths are made relative to
    ``base`` (default: the current directory) so viewers can map them to the
    repository. Files that could not be scanned become error notifications
    and mark the invocation as unsuccessful.
    """
    base = base if base is not None else Path.cwd()
    rule_ids: list[str] = []
    sarif_results: list[dict[str, Any]] = []
    notifications: list[dict[str, Any]] = []

    for result in results:
        location = _artifact_location(result.source, base)
        if result.error:
            notifications.append(
                {
                    "level": "error",
                    "message": {"text": f"Could not scan {result.source}: {result.error}"},
                    "locations": [{"physicalLocation": {"artifactLocation": location}}],
                }
            )
            continue
        precise = result.file_type != "email"
        for finding in result.findings:
            if finding.severity.rank < min_severity.rank:
                continue
            if finding.rule_id not in rule_ids:
                rule_ids.append(finding.rule_id)
            region = {"startLine": finding.location.line, "startColumn": finding.location.col}
            if not precise:
                region = {"startLine": 1}
            sarif_results.append(
                {
                    "ruleId": finding.rule_id,
                    "ruleIndex": rule_ids.index(finding.rule_id),
                    "level": _LEVELS[finding.severity],
                    "message": {"text": _message(finding, precise)},
                    "locations": [{"physicalLocation": {"artifactLocation": location, "region": region}}],
                    "partialFingerprints": {
                        "injectionSniffer/v1": _fingerprint(finding.rule_id, location["uri"], finding)
                    },
                    "properties": {
                        "severity": finding.severity.label,
                        "channel": finding.location.channel,
                        "part": finding.location.part,
                    },
                }
            )

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "injection-sniffer",
                "version": __version__,
                "semanticVersion": __version__,
                "informationUri": INFORMATION_URI,
                "rules": [_rule_descriptor(rule_id) for rule_id in rule_ids],
            }
        },
        "invocations": [
            {
                "executionSuccessful": not notifications,
                "toolExecutionNotifications": notifications,
            }
        ],
        "originalUriBaseIds": {"%SRCROOT%": {"uri": Path(os.path.abspath(base)).as_uri() + "/"}},
        "results": sarif_results,
    }
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def render_sarif(
    results: Iterable[ScanResult],
    stream: IO[str] | None = None,
    min_severity: Severity = Severity.INFO,
    base: Path | None = None,
) -> None:
    stream = stream if stream is not None else sys.stdout
    json.dump(build_sarif(results, min_severity, base), stream, indent=2, ensure_ascii=False)
    stream.write("\n")
