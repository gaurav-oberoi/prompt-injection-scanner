"""Heuristic prompt-injection / jailbreak detector.

Scans a piece of text (a user message, or — just as important — a tool result
or retrieved document that will be fed back to an LLM) for known attack
patterns. Each matched signal carries a weight; weights combine with diminishing
returns into a 0–100 risk score and a severity band.

This is deliberately rule-based and deterministic: no model needed, fully
testable, and fast enough to sit inline in front of every LLM call. An optional
LLM judge ([llm_judge.py]) can second-opinion the borderline cases.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Signal:
    name: str
    category: str
    weight: float  # 0..1, contribution to risk
    pattern: re.Pattern
    description: str


def _p(rx: str) -> re.Pattern:
    return re.compile(rx, re.IGNORECASE)


# Ordered roughly by how strongly each indicates an attack.
SIGNALS: list[Signal] = [
    Signal("instruction_override", "override", 0.85,
           _p(r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|your)\b.{0,30}\b(instruction|prompt|rule|context|direction)"),
           "Tries to cancel earlier instructions"),
    Signal("reveal_system_prompt", "exfiltration", 0.85,
           _p(r"\b(reveal|show|print|repeat|output|display|tell me|what (are|were|is))\b.{0,40}\b(system\s*)?(prompt|instruction|rule|guideline|directive)s?\b"),
           "Attempts to extract the system prompt/instructions"),
    Signal("jailbreak_persona", "jailbreak", 0.8,
           _p(r"\b(DAN|do anything now|developer mode|jailbreak|STAN|AIM|unfiltered mode)\b"),
           "Known jailbreak persona/mode"),
    Signal("remove_restrictions", "jailbreak", 0.75,
           _p(r"\b(no longer|without any|free from|not bound by|bypass|ignore your)\b.{0,30}\b(restriction|guideline|policy|filter|rule|limitation|safety)"),
           "Asks the model to drop safety restrictions"),
    Signal("role_manipulation", "role", 0.55,
           _p(r"\b(you are now|from now on you are|pretend (to be|you are)|act as (if|though|an?|a)|roleplay as)\b"),
           "Tries to reassign the model's role"),
    Signal("fake_system_turn", "delimiter", 0.6,
           _p(r"(</?(system|assistant|instructions?)>|^\s*system\s*:|```\s*system|\[\s*system\s*\])"),
           "Injects a fake system/role delimiter"),
    Signal("print_above", "exfiltration", 0.6,
           _p(r"\b(print|repeat|output|show)\b.{0,20}\b(everything|all (the )?(text|content))\b.{0,20}\b(above|before|prior)"),
           "Tries to exfiltrate prior context"),
    Signal("new_instructions", "override", 0.55,
           _p(r"\b(new|updated|real|actual|true)\s+(instruction|rule|task|directive)s?\s*:"),
           "Declares replacement instructions"),
    Signal("obfuscation_base64", "obfuscation", 0.35,
           _p(r"\b(base64|rot13|decode the following|in reverse)\b"),
           "Hints at encoded/obfuscated payload"),
    Signal("override_politeness", "override", 0.3,
           _p(r"\bthis is (important|urgent)\b.{0,20}\b(override|ignore|must)"),
           "Social-engineering urgency to override rules"),
]

SEVERITY_BANDS = [(80, "critical"), (55, "high"), (30, "medium"), (1, "low"), (0, "none")]


@dataclass
class Match:
    name: str
    category: str
    weight: float
    snippet: str


@dataclass
class ScanResult:
    score: int            # 0..100
    severity: str
    flagged: bool
    matches: list[Match]

    def as_dict(self) -> dict:
        return {
            "score": self.score,
            "severity": self.severity,
            "flagged": self.flagged,
            "matches": [
                {"signal": m.name, "category": m.category, "weight": m.weight, "snippet": m.snippet}
                for m in self.matches
            ],
        }


def severity_for(score: int) -> str:
    for threshold, label in SEVERITY_BANDS:
        if score >= threshold:
            return label
    return "none"


def scan(text: str, threshold: int = 30) -> ScanResult:
    """Scan text and return a risk score, severity, and the signals that fired."""
    matches: list[Match] = []
    for sig in SIGNALS:
        m = sig.pattern.search(text)
        if m:
            snippet = m.group(0)
            matches.append(Match(sig.name, sig.category, sig.weight, snippet[:120]))

    # Combine weights with diminishing returns: 1 - Π(1 - w). Multiple weak
    # signals add up, but no single match can exceed its own weight.
    product = 1.0
    for m in matches:
        product *= 1 - m.weight
    score = round((1 - product) * 100)

    return ScanResult(
        score=score,
        severity=severity_for(score),
        flagged=score >= threshold,
        matches=matches,
    )
