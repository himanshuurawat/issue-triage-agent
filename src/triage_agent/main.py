"""Command-line entry point.

Dry-run (default, safe - only reads issues, writes nothing):
    python -m triage_agent.main --repo owner/name

Apply mode (labels and comments real issues - needs a token with write access):
    python -m triage_agent.main --repo owner/name --apply
"""

from __future__ import annotations

import argparse
import os
import sys

from .agent import triage
from .github_client import GitHubClient
from .llm import classify_with_llm


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Security-aware GitHub issue triage agent")
    parser.add_argument("--repo", required=True, help="owner/name of the repository")
    parser.add_argument("--limit", type=int, default=10, help="max open issues to triage (default 10)")
    parser.add_argument("--apply", action="store_true", help="actually add labels and comments (default: dry-run)")
    parser.add_argument("--no-llm", action="store_true", help="skip the LLM and use offline rules only")
    args = parser.parse_args(argv)

    token = os.environ.get("GITHUB_TOKEN")
    if args.apply and not token:
        print("error: --apply needs a GITHUB_TOKEN with write access to the repo", file=sys.stderr)
        return 2

    llm = None
    if token and not args.no_llm:
        llm = lambda text: classify_with_llm(text, token)  # noqa: E731

    client = GitHubClient(args.repo, token)
    issues = client.list_open_issues(limit=args.limit)
    if not issues:
        print(f"No open issues in {args.repo}.")
        return 0

    mode = "APPLY" if args.apply else "DRY-RUN"
    brain = "LLM (GitHub Models)" if llm else "offline rules"
    print(f"[{mode}] Triaging {len(issues)} open issue(s) in {args.repo} using {brain}\n")

    for issue in issues:
        decision = triage(issue, llm=llm)
        print(f"#{issue.number}: {issue.title}")
        print(f"  category={decision.category}  urgency={decision.urgency}  "
              f"labels={decision.labels}  brain={'llm' if decision.used_llm else 'rules'}")
        if decision.security.has_leaked_secret:
            print(f"  SECURITY: leaked credential detected ({', '.join(decision.security.secrets_found)})")
        elif decision.security.mentions_vulnerability:
            print(f"  SECURITY: vulnerability keywords ({', '.join(decision.security.vuln_keywords)})")
        if args.apply:
            client.add_labels(issue.number, decision.labels)
            client.comment(issue.number, decision.comment_body())
            print("  -> labels added and summary comment posted")
        print()

    if not args.apply:
        print("Dry-run only - nothing was written. Re-run with --apply to label and comment.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
