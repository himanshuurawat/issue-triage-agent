"""Thin GitHub REST API client - only what the agent needs."""

from __future__ import annotations

import requests

from .agent import Issue

API = "https://api.github.com"


class GitHubClient:
    def __init__(self, repo: str, token: str | None = None):
        """repo is 'owner/name'. Token is optional for public read-only repos."""
        if "/" not in repo:
            raise ValueError("repo must look like 'owner/name'")
        self.repo = repo
        self.session = requests.Session()
        self.session.headers.update({"Accept": "application/vnd.github+json"})
        if token:
            self.session.headers["Authorization"] = f"Bearer {token}"

    def list_open_issues(self, limit: int = 10) -> list[Issue]:
        """Open issues, newest first. Pull requests are filtered out."""
        response = self.session.get(
            f"{API}/repos/{self.repo}/issues",
            params={"state": "open", "per_page": min(limit, 100), "sort": "created", "direction": "desc"},
            timeout=30,
        )
        response.raise_for_status()
        issues = []
        for raw in response.json():
            if "pull_request" in raw:  # the issues endpoint also returns PRs
                continue
            issues.append(
                Issue(
                    number=raw["number"],
                    title=raw["title"],
                    body=raw.get("body") or "",
                    url=raw.get("html_url", ""),
                )
            )
            if len(issues) >= limit:
                break
        return issues

    def add_labels(self, issue_number: int, labels: list[str]) -> None:
        response = self.session.post(
            f"{API}/repos/{self.repo}/issues/{issue_number}/labels",
            json={"labels": labels},
            timeout=30,
        )
        response.raise_for_status()

    def comment(self, issue_number: int, body: str) -> None:
        response = self.session.post(
            f"{API}/repos/{self.repo}/issues/{issue_number}/comments",
            json={"body": body},
            timeout=30,
        )
        response.raise_for_status()
