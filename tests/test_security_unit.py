"""Unit tests for the comment renderer and CLI plumbing (offline)."""

from triage_agent.agent import Issue, triage
from triage_agent.main import main


def test_comment_body_contains_category_and_urgency():
    decision = triage(Issue(number=7, title="Crash on save", body="It throws an exception."))
    comment = decision.comment_body()
    assert "Category" in comment
    assert "Urgency" in comment
    assert "Summary" in comment


def test_vulnerability_comment_suggests_private_advisory():
    decision = triage(Issue(number=8, title="Possible CSRF on the settings form"))
    assert "security advisory" in decision.comment_body()


def test_main_rejects_apply_without_token(monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    code = main(["--repo", "owner/name", "--apply"])
    assert code == 2
    assert "GITHUB_TOKEN" in capsys.readouterr().err


def test_main_rejects_bad_repo_format():
    try:
        main(["--repo", "noslash"])
    except ValueError:
        return
    raise AssertionError("expected ValueError for repo without owner/name")
