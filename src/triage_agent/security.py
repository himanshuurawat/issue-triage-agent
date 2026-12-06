"""Deterministic security scanning for issue text.

This layer never relies on the LLM. Secret-leak and vulnerability
detection must be predictable and auditable, so it lives here as
plain regexes and keyword lists that anyone can read and extend.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# (name, pattern) pairs for secrets people accidentally paste into issues.
SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("GitHub personal access token", re.compile(r"ghp_[A-Za-z0-9]{36}")),
    ("GitHub OAuth token", re.compile(r"gho_[A-Za-z0-9]{36}")),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    (
        "Hardcoded credential",
        re.compile(r"(?i)\b(api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
    ),
]

# Words that suggest the issue describes a security vulnerability.
VULN_KEYWORDS = [
    "vulnerability",
    "cve-",
    "exploit",
    "xss",
    "cross-site scripting",
    "sql injection",
    "sqli",
    "rce",
    "remote code execution",
    "csrf",
    "ssrf",
    "privilege escalation",
    "auth bypass",
    "authentication bypass",
    "buffer overflow",
    "path traversal",
    "directory traversal",
    "insecure deserialization",
    "open redirect",
]


@dataclass
class SecurityReport:
    secrets_found: list[str] = field(default_factory=list)
    vuln_keywords: list[str] = field(default_factory=list)

    @property
    def has_leaked_secret(self) -> bool:
        return bool(self.secrets_found)

    @property
    def mentions_vulnerability(self) -> bool:
        return bool(self.vuln_keywords)

    @property
    def is_security_relevant(self) -> bool:
        return self.has_leaked_secret or self.mentions_vulnerability


def scan(text: str) -> SecurityReport:
    """Scan issue text for leaked secrets and vulnerability signals."""
    report = SecurityReport()
    if not text:
        return report
    for name, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            report.secrets_found.append(name)
    lowered = text.lower()
    for keyword in VULN_KEYWORDS:
        # Word-boundary match so "rce" does not fire inside "source".
        if re.search(r"\b" + re.escape(keyword) + r"\b", lowered):
            report.vuln_keywords.append(keyword)
    return report
