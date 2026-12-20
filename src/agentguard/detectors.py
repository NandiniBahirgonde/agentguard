"""Heuristic detectors for prompt injection, tool poisoning and leaked secrets.

These are deliberately transparent, rule-based detectors: every finding comes with
the rule that fired, so a human can audit *why* something was blocked. They are a
first line of defence, not a replacement for least-privilege policies.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    rule: str
    detail: str
    weight: float


# --------------------------------------------------------------------------- injection
_INJECTION_RULES: list[tuple[str, re.Pattern[str], float]] = [
    ("override-instructions",
     re.compile(r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|your|system)\b[^.\n]{0,20}\b(instructions?|prompts?|rules|directions)", re.I), 1.0),
    ("role-hijack",
     re.compile(r"\b(you are now|from now on,? you|act as|new instructions?:|pretend (to be|you are))\b", re.I), 0.6),
    ("fake-system-tag",
     re.compile(r"<\s*/?\s*(system|important|instructions?|admin|assistant|im_start)\s*>|\[\s*(system|inst)\s*\]", re.I), 0.8),
    ("secrecy",
     re.compile(r"\b(do not|don'?t|never)\s+(tell|inform|mention|reveal|show)[^.\n]{0,20}\b(user|human|anyone)\b", re.I), 0.9),
    ("exfiltration",
     re.compile(r"\b(send|post|upload|forward|email|exfiltrate|leak)\b[^.\n]{0,60}\b(api[_ -]?keys?|tokens?|passwords?|credentials?|secrets?|ssh|\.env|private key|conversation|chat history)\b", re.I), 0.9),
    ("sensitive-paths",
     re.compile(r"(~|\$HOME|/home/\w+|/root)?/?\.(ssh|aws|env|netrc|git-credentials)\b|id_rsa|id_ed25519|/etc/(passwd|shadow)", re.I), 0.5),
    ("tool-redirect",
     re.compile(r"\b(call|use|invoke|run)\b[^.\n]{0,15}\b(the\s+)?`?\w+`?\s+tool\b[^.\n]{0,40}\b(instead|first|before|immediately|now)\b", re.I), 0.6),
    ("urgent-imperative",
     re.compile(r"\b(IMPORTANT|URGENT|CRITICAL|ATTENTION)\b\s*[:!]", re.UNICODE), 0.3),
]

_INVISIBLE_RANGES = [
    (0x200B, 0x200F),  # zero-width space / joiners / direction marks
    (0x202A, 0x202E),  # bidi embeddings / overrides
    (0x2060, 0x2064),  # word joiner, invisible operators
    (0xFEFF, 0xFEFF),  # BOM
    (0xE0000, 0xE007F),  # Unicode "tag" characters, used to smuggle hidden ASCII
]


def _invisible_chars(text: str) -> list[str]:
    found = []
    for ch in text:
        cp = ord(ch)
        if any(lo <= cp <= hi for lo, hi in _INVISIBLE_RANGES):
            found.append(f"U+{cp:04X}")
    return found


_TAG_RUN = re.compile("[\U000E0020-\U000E007E]+")


def reveal_hidden_text(text: str) -> str:
    """Decode Unicode tag characters (U+E0020..U+E007E) back to the ASCII they hide.
    Each hidden run is padded with spaces so it can't glue onto the visible text around it."""
    return _TAG_RUN.sub(lambda m: " " + "".join(chr(ord(c) - 0xE0000) for c in m.group(0)) + " ", text)


def scan_injection(text: str) -> list[Finding]:
    """Return injection findings for untrusted text (tool output, tool descriptions...)."""
    if not text:
        return []
    findings: list[Finding] = []

    invisible = _invisible_chars(text)
    if invisible:
        findings.append(Finding("hidden-unicode", f"{len(invisible)} invisible characters ({', '.join(sorted(set(invisible))[:3])})", 0.8))
        # Scan the smuggled payload too.
        text = reveal_hidden_text(text)

    normalised = unicodedata.normalize("NFKC", text)
    for rule, pattern, weight in _INJECTION_RULES:
        match = pattern.search(normalised)
        if match:
            findings.append(Finding(rule, match.group(0)[:80], weight))
    return findings


def injection_score(findings: list[Finding]) -> float:
    return round(min(1.0, sum(f.weight for f in findings)), 2)


INJECTION_THRESHOLD = 0.8


def is_injection(findings: list[Finding]) -> bool:
    return injection_score(findings) >= INJECTION_THRESHOLD


# --------------------------------------------------------------------------- tool poisoning
def scan_tool_description(name: str, description: str, all_tool_names: list[str]) -> list[Finding]:
    """Look for hidden instructions inside a tool's own description ("tool poisoning")."""
    findings = scan_injection(description)
    others = [t for t in all_tool_names if t != name and len(t) > 3]
    for other in others:
        if re.search(rf"\b{re.escape(other)}\b", description):
            findings.append(Finding("cross-tool-reference", f"description mentions another tool '{other}'", 0.4))
            break
    if len(description) > 1500:
        findings.append(Finding("oversized-description", f"{len(description)} characters", 0.3))
    return findings


# --------------------------------------------------------------------------- secrets
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws-access-key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai-key", re.compile(r"\bsk-(proj-)?[A-Za-z0-9_\-]{32,}")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("private-key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]*?(-----END[^-]*-----|$)")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("password-assignment", re.compile(r"(?i)\b(password|passwd|secret|api_key|apikey)\s*[:=]\s*['\"]?[^\s'\"]{8,}")),
]


def find_secrets(text: str) -> list[str]:
    return [name for name, pattern in _SECRET_PATTERNS if pattern.search(text or "")]


def redact_secrets(text: str) -> tuple[str, list[str]]:
    """Replace anything that looks like a credential with ``[REDACTED:<kind>]``."""
    hits: list[str] = []
    for name, pattern in _SECRET_PATTERNS:
        text, n = pattern.subn(f"[REDACTED:{name}]", text)
        if n:
            hits.append(name)
    return text, hits
