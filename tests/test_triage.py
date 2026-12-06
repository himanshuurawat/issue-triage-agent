"""Offline tests: no network, no token, no LLM needed."""

from triage_agent.agent import Issue, apply_security_floor, rule_based_classify, triage
from triage_agent.security import scan


def issue(title, body=""):
    return Issue(number=1, title=title, body=body)


# --- security scan ---

def test_detects_aws_key():
    report = scan("My config stopped working, here it is: AKIAIOSFODNN7EXAMPLE in prod.yml")
    assert "AWS access key" in report.secrets_found
    assert report.has_leaked_secret


def test_detects_github_token():
    report = scan("I committed my token by mistake: ghp_" + "a" * 36)
    assert "GitHub personal access token" in report.secrets_found


def test_detects_private_key_block():
    report = scan("Logs below.\n-----BEGIN RSA PRIVATE KEY-----\nMII...")
    assert "Private key block" in report.secrets_found


def test_detects_hardcoded_password():
    report = scan('Found this in settings.py: password = "hunter2supersecret"')
    assert "Hardcoded credential" in report.secrets_found


def test_detects_vulnerability_keywords():
    report = scan("Possible SQL injection in the login form, also an XSS in search")
    assert "sql injection" in report.vuln_keywords
    assert "xss" in report.vuln_keywords
    assert report.mentions_vulnerability


def test_clean_issue_has_no_security_hits():
    report = scan("The settings page loads slowly on mobile Safari")
    assert not report.is_security_relevant


# --- rule-based classifier ---

def test_classifies_bug():
    category, _ = rule_based_classify("App crash on startup with traceback attached")
    assert category == "bug"


def test_classifies_feature():
    category, _ = rule_based_classify("Feature request: could you add dark mode support")
    assert category == "feature"


def test_classifies_docs():
    category, _ = rule_based_classify("Typo in the README installation docs")
    assert category == "docs"


# --- triage pipeline ---

def test_leaked_secret_escalates_to_critical_and_security_label():
    decision = triage(issue("Login not working", f"Here is my config: AKIAIOSFODNN7EXAMPLE"))
    assert decision.urgency == "critical"
    assert "security" in decision.labels


def test_vulnerability_mention_routes_to_security_category():
    decision = triage(issue("Found an XSS in the comment box"))
    assert decision.category == "security"
    assert decision.urgency in ("high", "critical")


def test_security_floor_never_lowers_urgency():
    report = scan("harmless text")
    assert apply_security_floor("high", report) == "high"


def test_security_floor_raises_urgency():
    report = scan("AKIAIOSFODNN7EXAMPLE")
    assert apply_security_floor("low", report) == "critical"


def test_plain_bug_gets_bug_labels():
    decision = triage(issue("Crash when I press save", "The app throws an exception and fails."))
    assert "bug" in decision.labels
    assert any(label.startswith("urgency:") for label in decision.labels)
    assert "security" not in decision.labels


def test_llm_failure_falls_back_to_rules():
    decision = triage(issue("App crash on startup"), llm=lambda text: None)
    assert decision.category == "bug"
    assert not decision.used_llm


def test_llm_result_is_used_when_valid():
    decision = triage(
        issue("whatever"),
        llm=lambda text: {"category": "feature", "urgency": "medium", "summary": "Wants dark mode."},
    )
    assert decision.used_llm
    assert decision.category == "feature"
    assert decision.summary == "Wants dark mode."


def test_llm_cannot_downgrade_a_secret_leak():
    decision = triage(
        issue("please help", "my key AKIAIOSFODNN7EXAMPLE stopped working"),
        llm=lambda text: {"category": "question", "urgency": "low", "summary": "Key question."},
    )
    assert decision.urgency == "critical"
    assert "security" in decision.labels


def test_comment_body_warns_on_secret_leak():
    decision = triage(issue("bug", f"token AKIAIOSFODNN7EXAMPLE leaked"))
    comment = decision.comment_body()
    assert "Security warning" in comment
    assert "rotate" in comment.lower()
