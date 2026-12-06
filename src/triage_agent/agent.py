"""The triage brain: issue text in, decision out.

Pipeline (Sense -> Think -> Act):
  1. Sense: an issue's title + body arrives from the GitHub client.
  2. Think: the security scan runs first (deterministic), then the
     classifier (LLM when a token is configured, else local rules)
     decides category and urgency. Security findings can only raise
     urgency, never lower it.
  3. Act: the caller applies the decision as labels and a comment.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .security import SecurityReport, scan

CATEGORIES = ["bug", "feature", "question", "docs", "security"]
URGENCIES = ["low", "medium", "high", "critical"]

BUG_WORDS = ["bug", "error", "crash", "fails", "failed", "broken", "exception", "traceback", "regression", "not working"]
FEATURE_WORDS = ["feature", "add support", "would be nice", "request", "enhancement", "could you add"]
DOCS_WORDS = ["docs", "documentation", "readme", "typo", "example"]
QUESTION_WORDS = ["how do i", "how can i", "question", "help", "is it possible"]


@dataclass
class Issue:
    number: int
    title: str
    body: str = ""
    url: str = ""

    @property
    def text(self) -> str:
        return f"{self.title}\n\n{self.body or ''}".strip()


@dataclass
class TriageDecision:
    issue_number: int
    category: str
    urgency: str
    labels: list[str] = field(default_factory=list)
    summary: str = ""
    security: SecurityReport = field(default_factory=SecurityReport)
    used_llm: bool = False

    def comment_body(self) -> str:
        lines = [
            "**Issue Triage Agent** (automated summary)",
            "",
            f"- Category: `{self.category}`",
            f"- Urgency: `{self.urgency}`",
            f"- Summary: {self.summary}",
        ]
        if self.security.has_leaked_secret:
            lines += [
                "",
                ":rotating_light: **Security warning:** this issue appears to contain a leaked "
                f"credential ({', '.join(self.security.secrets_found)}). Please rotate/revoke it "
                "immediately and edit the issue to remove it - deleting the comment is not enough, "
                "because the value is still in the edit history.",
            ]
        elif self.security.mentions_vulnerability:
            lines += [
                "",
                ":shield: This issue mentions a possible vulnerability "
                f"({', '.join(self.security.vuln_keywords)}). Consider moving details to a private "
                "security advisory instead of a public issue.",
            ]
        return "\n".join(lines)


def rule_based_classify(text: str) -> tuple[str, str]:
    """Offline fallback classifier. Returns (category, urgency)."""
    lowered = text.lower()

    def hits(words: list[str]) -> int:
        return sum(1 for w in words if w in lowered)

    scores = {
        "bug": hits(BUG_WORDS),
        "feature": hits(FEATURE_WORDS),
        "docs": hits(DOCS_WORDS),
        "question": hits(QUESTION_WORDS),
    }
    category = max(scores, key=scores.get) if max(scores.values()) > 0 else "question"

    urgency = "medium"
    if any(w in lowered for w in ["crash", "data loss", "traceback", "regression", "cannot", "can't"]):
        urgency = "high"
    if category in ("docs", "question"):
        urgency = "low"
    return category, urgency


def apply_security_floor(decision_urgency: str, report: SecurityReport) -> str:
    """Security findings raise urgency; they never lower it."""
    floor = "critical" if report.has_leaked_secret else ("high" if report.mentions_vulnerability else "low")
    return URGENCIES[max(URGENCIES.index(decision_urgency), URGENCIES.index(floor))]


def triage(issue: Issue, llm=None) -> TriageDecision:
    """Triage one issue. `llm` is an optional callable text -> dict | None."""
    report = scan(issue.text)

    used_llm = False
    if llm is not None:
        result = llm(issue.text)
        if result:
            used_llm = True
            category = result.get("category", "question")
            if category not in CATEGORIES:
                category = "question"
            urgency = result.get("urgency", "medium")
            if urgency not in URGENCIES:
                urgency = "medium"
            summary = result.get("summary", "")
        else:
            category, urgency = rule_based_classify(issue.text)
            summary = ""
    else:
        category, urgency = rule_based_classify(issue.text)
        summary = ""

    if report.mentions_vulnerability and category != "security":
        # A bug/feature that is really a vulnerability report belongs in security.
        category = "security"

    urgency = apply_security_floor(urgency, report)

    if not summary:
        first_line = (issue.body or issue.title).strip().splitlines()[0]
        summary = first_line[:140] + ("..." if len(first_line) > 140 else "")

    labels = [category, f"urgency:{urgency}"]
    if report.is_security_relevant and "security" not in labels:
        labels.append("security")

    return TriageDecision(
        issue_number=issue.number,
        category=category,
        urgency=urgency,
        labels=labels,
        summary=summary,
        security=report,
        used_llm=used_llm,
    )
