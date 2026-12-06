# Issue Triage Agent (Security-Aware)

An agentic AI tool that reads a GitHub repository's open issues, decides what each
one is (bug / feature / question / docs / security), how urgent it is, and whether
it leaks a secret or describes a vulnerability, then labels the issue and posts a
short summary comment.

Built in Python against the GitHub REST API. The "thinking" step uses the free
GitHub Models API when a token is available, and falls back to an offline
rule-based classifier when it is not, so the agent always works.

## Why "agentic"?

It does not just answer a prompt. It runs a Sense -> Think -> Act loop:

1. **Sense** - pulls the newest open issues from a repo through the GitHub REST API.
2. **Think** - classifies category and urgency (LLM or offline rules) and runs a
   deterministic security scan that can only *raise* urgency, never lower it.
3. **Act** - applies labels (`bug`, `security`, `urgency:high`, ...) and posts a
   structured summary comment on each issue. Dry-run by default; nothing is
   written unless you pass `--apply`.

## The security layer (the differentiator)

Security checks live in `src/triage_agent/security.py` and never depend on the
LLM, because secret detection must be predictable and auditable:

- **Leaked credentials**: AWS access keys, GitHub PAT/OAuth tokens, Slack tokens,
  private key blocks, JWTs, and hardcoded `password = "..."` style assignments.
  A leak escalates the issue to **critical** and the posted comment tells the
  reporter to rotate the credential and scrub the edit history.
- **Vulnerability reports**: keyword scan with word boundaries (CVE, XSS, SQL
  injection, RCE, CSRF, SSRF, privilege escalation, ...). These route to the
  `security` category, floor the urgency at **high**, and the comment suggests
  moving details to a private GitHub Security Advisory.

## Tech stack

- Python 3.10+ (single dependency: `requests`)
- GitHub REST API (issues, labels, comments)
- GitHub Models free inference API (`openai/gpt-4o-mini`) for classification
- pytest (22 offline tests) + GitHub Actions CI

## Setup

```bash
git clone https://github.com/himanshuurawat/issue-triage-agent.git
cd issue-triage-agent
pip install -r requirements.txt
```

Try it immediately against any public repo, no token needed (offline rules):

```bash
PYTHONPATH=src python -m triage_agent.main --repo psf/requests --limit 5
```

### Unlock the full agent (free, no card)

Create a GitHub personal access token
(**Settings -> Developer settings -> Personal access tokens**):

- To triage **your own** repo with labels/comments: fine-grained token with
  **Issues: read and write** on that repo.
- The same token unlocks the **GitHub Models** LLM brain (free tier, rate-limited).

```bash
export GITHUB_TOKEN=ghp_your_token_here
PYTHONPATH=src python -m triage_agent.main --repo you/your-repo          # dry-run, LLM on
PYTHONPATH=src python -m triage_agent.main --repo you/your-repo --apply  # writes labels + comments
```

## Sample output (real run, dry-run, offline rules)

```
[DRY-RUN] Triaging 5 open issue(s) in psf/requests using offline rules

#7659: Incorrect Content-Length for typed memoryview request bodies
  category=bug  urgency=high  labels=['bug', 'urgency:high']  brain=rules
#7658: SIGSEGV under concurrent use with verify=True on requests 2.34.2
  category=bug  urgency=high  labels=['bug', 'urgency:high']  brain=rules
#7657: `prepare_url` silently drops port 0 from the URL
  category=bug  urgency=medium  labels=['bug', 'urgency:medium']  brain=rules
#7656: [DX] `Session.get(verify=...)` should probably accept pathlib objects
  category=feature  urgency=medium  labels=['feature', 'urgency:medium']  brain=rules

Dry-run only - nothing was written. Re-run with --apply to label and comment.
```

## Testing

```bash
pip install -r requirements-dev.txt
pytest          # 22 tests, fully offline (no network, no token, no LLM)
```

CI runs the same suite on every push via `.github/workflows/tests.yml`.

## Project structure

```
src/triage_agent/
  main.py           CLI entry point (dry-run by default, --apply to write)
  agent.py          triage pipeline: Sense -> Think -> Act, decision model
  security.py       deterministic secret-leak + vulnerability scanning
  llm.py            GitHub Models client with automatic offline fallback
  github_client.py  minimal GitHub REST API wrapper
tests/              offline pytest suite
```

## Design decisions

- **Dry-run first.** Reading is always safe; writing labels/comments requires an
  explicit `--apply` flag and a write-scoped token.
- **Security is deterministic.** The LLM can classify, but it can never talk the
  urgency down from a leaked-secret finding.
- **Graceful degradation.** No token, rate limit, or bad LLM output silently
  falls back to the rule-based classifier, so the agent never hard-fails.

## Roadmap

- [ ] GitHub Action that triages new issues on `issues: opened` events
- [ ] Duplicate-issue detection with embeddings
- [ ] Weekly maintainer digest comment

## License

MIT - see [LICENSE](LICENSE).
