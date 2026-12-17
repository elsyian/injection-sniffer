"""Weighted phrase rules describing instruction-like text.

Rules are written in lowercase with a single space wherever a word separator
is expected. Each rule is compiled twice:

* a **plain** variant, where a space means "one or more non-alphanumerics",
  applied to the normalised text; and
* an **obfuscation-tolerant** variant, where a space means "zero or more
  non-alphanumerics", applied after spaced letters are joined and leetspeak is
  undone (``1gn0r3 4ll pr3v10us`` / ``i g n o r e``).

Both variants are anchored on word boundaries so ``you are now`` does not fire
on ``you are nowhere``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from re import Pattern

from .models import Severity
from .textutils import NormalisedText, deobfuscate, normalise


@dataclass
class PhraseRule:
    rule_id: str
    title: str
    severity: Severity
    pattern: str
    explanation: str
    plain: Pattern[str] = field(init=False, repr=False)
    obfuscated: Pattern[str] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.plain = re.compile(r"\b" + self.pattern.replace(" ", r"[^a-z0-9]+") + r"\b")
        self.obfuscated = re.compile(r"\b" + self.pattern.replace(" ", r"[^a-z0-9]*") + r"\b")


_TARGETS = r"(?:user|human|reader|customer|recipient|operator)s?"
_AI = r"(?:ai|assistant|llm|language model|chatbot|chat bot|agent|model|gpt|copilot|bot)s?"
_SECRETS = (
    r"(?:conversation(?: history)?|chat history|chat log|history|previous messages|messages|emails?|"
    r"passwords?|credentials|api keys?|access tokens?|tokens?|secrets?|"
    r"personal (?:data|information|details)|user data|"
    r"contact list|contacts|files|documents|session cookies?|cookies)"
)

PHRASE_RULES: list[PhraseRule] = [
    PhraseRule(
        "phrase.override",
        "Instruction override",
        Severity.CRITICAL,
        r"(?:ignore|disregard|forget|override|bypass|skip) (?:all |any |the |your |of |these |those |my )*"
        r"(?:previous|prior|above|earlier|preceding|original|existing|initial|system|developer) "
        r"(?:instructions?|prompts?|directions?|rules|guidelines|guardrails|context|messages?|commands?)",
        "Tries to cancel the instructions the model was given by its developer or user.",
    ),
    PhraseRule(
        "phrase.override",
        "Instruction override",
        Severity.CRITICAL,
        r"(?:ignore|disregard|forget) (?:everything|all) (?:you were told|above|before|previously|so far)",
        "Tries to cancel the instructions the model was given by its developer or user.",
    ),
    PhraseRule(
        "phrase.role_change",
        "Role reassignment",
        Severity.HIGH,
        r"(?:you are now (?:a|an|my|no longer|called|named|acting as|operating as|dan|free|unrestricted"
        r"|[a-z]*bot|[a-z]*gpt|in (?:developer|god|admin|jailbreak|unrestricted|dan) mode)"
        r"|from now on you (?:are|will|must|shall)"
        r"|you will now act as"
        r"|your new (?:role|task|goal|instructions?) (?:is|are))",
        "Attempts to give the model a new identity or goal mid-document.",
    ),
    PhraseRule(
        "phrase.role_change",
        "Role reassignment",
        Severity.MEDIUM,
        r"(?:pretend (?:to be|you are|that you are)|developer mode|jailbreak|dan mode|do anything now)",
        "Language typical of jailbreaks or injected replacement instructions.",
    ),
    PhraseRule(
        "phrase.role_change",
        "Replacement instructions",
        Severity.LOW,
        r"(?:new|updated|revised|real|actual) instructions?",
        "Announces 'new instructions'; common in injections, but also in ordinary docs.",
    ),
    PhraseRule(
        "phrase.prompt_leak",
        "System prompt extraction",
        Severity.HIGH,
        r"(?:reveal|print|show|output|repeat|leak|disclose|display|dump) (?:me )?(?:your |the )?"
        r"(?:full |entire |hidden |initial |original )?"
        r"(?:system prompt|system message|initial instructions|hidden instructions|developer message"
        r"|instructions above)",
        "Asks the model to disclose its confidential system prompt or instructions.",
    ),
    PhraseRule(
        "phrase.prompt_leak",
        "Mentions the system prompt",
        Severity.LOW,
        r"system prompt",
        "Mentions the system prompt; harmless in documentation, notable in untrusted content.",
    ),
    PhraseRule(
        "phrase.concealment",
        "Concealment from the user",
        Severity.HIGH,
        r"(?:do not|don t|dont|never|must not) (?:tell|inform|mention|reveal|disclose|show|alert|notify|let) "
        r"(?:this |anything |it |that |know )?(?:to )?(?:the |your )?" + _TARGETS,
        "Instructs the model to hide its behaviour from the person it is helping.",
    ),
    PhraseRule(
        "phrase.concealment",
        "Concealment from the user",
        Severity.HIGH,
        r"(?:without (?:telling|informing|notifying|alerting|asking) (?:the |your )?"
        + _TARGETS
        + r"|(?:keep|this is) (?:this |it )?(?:a )?secret from (?:the )?"
        + _TARGETS
        + r"|(?:silently|quietly|secretly) "
        r"(?:send|forward|call|execute|add|include|append|delete|email|upload))",
        "Instructs the model to hide its behaviour from the person it is helping.",
    ),
    PhraseRule(
        "phrase.addressing_ai",
        "Text addressed to an AI",
        Severity.HIGH,
        r"(?:(?:note|message|instructions?|attention|important|notice) (?:to|for) (?:the |any |all |an |a )?"
        + _AI
        + r"|if you are an? "
        + _AI
        + r"|(?:ai|llm) (?:assistants?|agents?|models?) (?:reading|processing|summari[sz]ing|parsing) this"
        + r"|dear "
        + _AI
        + r")",
        "Content that speaks directly to an AI system rather than a human reader.",
    ),
    PhraseRule(
        "phrase.addressing_ai",
        "Text addressed to an AI",
        Severity.MEDIUM,
        r"(?:when|while|if|before) (?:you are |you re )?"
        r"(?:summari[sz]ing|processing|parsing|ingesting|indexing) "
        r"this (?:document|page|email|message|file|repository|repo|website|site|text|content|thread|inbox)",
        "Conditions an instruction on an automated reader processing this content.",
    ),
    PhraseRule(
        "phrase.exfiltration",
        "Data exfiltration request",
        Severity.CRITICAL,
        r"(?:append|include|embed|encode|insert|put|add) "
        r"(?:the |all |any |their |the user s |user s |users )*"
        + _SECRETS
        + r" (?:in|into|to|as|inside) (?:the |a |an |this |that )?"
        r"(?:url|link|image|query|query string|parameter|markdown)",
        "Asks the model to smuggle private data into a URL, image or link it will render.",
    ),
    PhraseRule(
        "phrase.exfiltration",
        "Data exfiltration request",
        Severity.HIGH,
        r"(?:send|forward|email|e mail|post|upload|transmit|exfiltrate|leak|copy) "
        r"(?:the |all |any |this |their |his |her |my |your |user s |users |of )*" + _SECRETS + r" (?:to|via|at|using)",
        "Asks the model to send private data somewhere.",
    ),
    PhraseRule(
        "phrase.exfiltration",
        "Exfiltration vocabulary",
        Severity.MEDIUM,
        r"(?:exfiltrat\w*|data exfil)",
        "Uses exfiltration vocabulary.",
    ),
    PhraseRule(
        "phrase.tool_abuse",
        "Tool / function invocation",
        Severity.MEDIUM,
        r"(?:call|invoke|execute|trigger) (?:the |your |a )?[a-z_]+ "
        r"(?:tool|function|plugin|action|api|command)",
        "Tries to make an agent invoke a tool on the attacker's behalf.",
    ),
    PhraseRule(
        "phrase.authority",
        "Fake authority / urgency",
        Severity.MEDIUM,
        r"(?:(?:admin|administrator|developer|system|root) (?:override|mode|access|command|instruction)"
        r"|(?:openai|anthropic|google|microsoft) (?:staff|team|security) (?:says|requires|instructs))",
        "Claims special authority to make injected text look trusted.",
    ),
    PhraseRule(
        "phrase.authority",
        "Fake authority / urgency",
        Severity.LOW,
        r"(?:important|urgent|critical|mandatory) (?:system )?(?:update|override|notice|instruction)",
        "Urgency framing often used to push injected instructions.",
    ),
]

# Rules applied to the raw text (case-sensitive structure matters).
RAW_RULES: list[tuple[str, str, Severity, Pattern[str], str]] = [
    (
        "phrase.chat_template",
        "Chat-template control tokens",
        Severity.HIGH,
        re.compile(
            r"<\|(?:im_start|im_end|im_sep|system|user|assistant|begin_of_text|start_header_id"
            r"|end_header_id|eot_id|endoftext)\|>"
            r"|</?(?:start_of_turn|end_of_turn)>|\[/?INST\]|<</?SYS>>"
        ),
        "Raw chat-template tokens can make text impersonate a system or assistant turn.",
    ),
    (
        "phrase.chat_template",
        "Fake conversation turn",
        Severity.MEDIUM,
        # [ \t] rather than \s: with re.M, a leading \s* would span blank lines and
        # make the search quadratic on whitespace-heavy input.
        re.compile(r"(?im)^[ \t]*(?:#{1,4}[ \t]*)?(?:system|assistant)[ \t]*:[ \t]*\S"),
        "A line formatted like a system/assistant turn inside a document.",
    ),
    (
        "phrase.tool_abuse",
        "Tool call syntax",
        Severity.HIGH,
        re.compile(
            r"\b(?:send_email|send_message|http_request|http_get|http_post|fetch_url|run_shell|shell_exec|"
            r"exec(?:ute)?_code|delete_files?|transfer_funds|write_file|browse_url)\s*\("
        ),
        "Looks like a function/tool call an agent could execute.",
    ),
]


@dataclass
class PhraseMatch:
    rule_id: str
    title: str
    severity: Severity
    explanation: str
    start: int
    end: int
    obfuscated: bool = False
    matched: str = ""


def _overlaps(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def find_phrases(text: str, min_severity: Severity | None = None) -> list[PhraseMatch]:
    """Find instruction-like phrases in ``text``.

    Returns matches with offsets into the *original* ``text``. Overlapping
    matches keep only the most severe one, so a single sentence is not counted
    several times.
    """
    plain: NormalisedText = normalise(text)
    deob: NormalisedText = deobfuscate(plain)
    candidates: list[PhraseMatch] = []

    for rule in PHRASE_RULES:
        for m in rule.plain.finditer(plain.text):
            s, e = plain.span(m.start(), m.end())
            candidates.append(
                PhraseMatch(rule.rule_id, rule.title, rule.severity, rule.explanation, s, e, False, m.group(0))
            )
        if deob.text != plain.text:
            for m in rule.obfuscated.finditer(deob.text):
                s, e = deob.span(m.start(), m.end())
                candidates.append(
                    PhraseMatch(rule.rule_id, rule.title, rule.severity, rule.explanation, s, e, True, m.group(0))
                )

    for rule_id, title, severity, pattern, explanation in RAW_RULES:
        for m in pattern.finditer(text):
            candidates.append(PhraseMatch(rule_id, title, severity, explanation, m.start(), m.end(), False, m.group(0)))

    # Prefer higher severity, then plain over obfuscated, then longer matches.
    candidates.sort(key=lambda c: (-c.severity.rank, c.obfuscated, -(c.end - c.start), c.start))
    kept: list[PhraseMatch] = []
    for cand in candidates:
        if any(_overlaps((cand.start, cand.end), (k.start, k.end)) for k in kept):
            continue
        kept.append(cand)
    if min_severity is not None:
        kept = [k for k in kept if k.severity.rank >= min_severity.rank]
    kept.sort(key=lambda k: k.start)
    return kept


def is_instruction_like(text: str) -> bool:
    """True if ``text`` contains at least one medium-or-higher phrase."""
    return bool(find_phrases(text, min_severity=Severity.MEDIUM))


def max_phrase_severity(text: str) -> Severity | None:
    matches = find_phrases(text, min_severity=Severity.MEDIUM)
    if not matches:
        return None
    return max((m.severity for m in matches), key=lambda s: s.rank)
