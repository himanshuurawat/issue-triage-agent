"""LLM classification via the GitHub Models free inference API.

GitHub Models (https://github.com/marketplace/models) gives free,
rate-limited access to hosted models using a GitHub personal access
token - no card, no separate account. If the call fails for any reason
the agent falls back to its offline rule-based classifier.
"""

from __future__ import annotations

import json

import requests

ENDPOINT = "https://models.github.ai/inference/chat/completions"
DEFAULT_MODEL = "openai/gpt-4o-mini"

SYSTEM_PROMPT = """You are the classifier inside a GitHub issue triage agent.
Given an issue's title and body, reply with ONLY a JSON object:
{
  "category": one of "bug", "feature", "question", "docs", "security",
  "urgency": one of "low", "medium", "high", "critical",
  "summary": one sentence, max 140 characters, describing what the issue needs
}
Urgency guide: critical = security incident / data loss / active exploit,
high = crash or broken core flow, medium = normal bug or feature, low = docs or question.
No markdown fences, no explanation, just the JSON object."""


def classify_with_llm(text: str, token: str, model: str = DEFAULT_MODEL, timeout: int = 30) -> dict | None:
    """Return {category, urgency, summary} or None on any failure."""
    try:
        response = requests.post(
            ENDPOINT,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            json={
                "model": model,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": text[:6000]},
                ],
                "temperature": 0.2,
                "max_tokens": 200,
            },
            timeout=timeout,
        )
        response.raise_for_status()
        content = response.json()["choices"][0]["message"]["content"].strip()
        # Tolerate a model that wraps the JSON in markdown fences anyway.
        if content.startswith("```"):
            content = content.strip("`").removeprefix("json").strip()
        parsed = json.loads(content)
        if not isinstance(parsed, dict):
            return None
        return parsed
    except Exception:
        return None
