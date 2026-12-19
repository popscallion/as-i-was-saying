# AGENTS

This file defines development rules and architectural choices for this repo. It is authoritative for contributors and automated agents.

## Doc Boundary

- Root-level Markdown files are limited to `README.md` and `AGENTS.md`.
- User-facing guidance belongs in `README.md`.
- Developer policies, architectural decisions, and workflow mandates belong here.
- Agent Skills (procedural guides for agents) belong in `skills/`.
- If behavior changes, update both docs in a coordinated way:
  - `README.md` for user-facing changes.
  - `AGENTS.md` for policy or architecture changes.

## Language and Tooling

- Python only. No JS or Node tooling.
- Use `uv` for environments, installs, and test runs. Do not use `pip` directly.
- Target Python `>=3.7`. Avoid 3.10+ syntax like `X | None`.
- Always use explicit `encoding="utf-8"` for file I/O.

## Architecture (Authoritative)

- Single renderer with backend normalization.
- Backends:
  - Claude is default.
  - Codex is selected with `--backend codex`.
  - Backend inference from file paths is allowed but explicit flags are preferred in docs and tests.
- Discovery and retrieval:
  - Interactive discovery is unified across available implemented backends by default.
  - Interactive discovery requires `fzf`.
  - Backend presence is self-discovered on each run (no required setup/config file).
  - Missing backend storage roots are skipped silently in unified discovery.
  - MVP retrieval remains session-level (full transcript output), not turn-level extraction.
  - Date horizon is supported for discovery/search (`--since`, `--all-time`).
  - Search ranking is deterministic: match count, then recency.
  - Scan-per-run is preferred for now; avoid persistent indexing/caching in MVP.
- Normalization rules:
  - Claude events map from `user`/`assistant` message blocks.
  - Codex events map from `response_item` and `event_msg` lines.
  - Codex `session_meta` and `turn_context` render as `meta` blocks.
- Unknown or unhandled blocks must never be silently dropped:
  - Render as a JSON block (or `meta` block) so data is preserved.
- Rendering modes remain consistent across backends:
  - `chat`: text only.
  - `thoughts`: include thinking and tool usage; omit tool outputs.
  - `verbose`: include full tool outputs.

## Fixtures

- Fixtures live in `tests/fixtures/`.
- Fixtures are invented, never copied from a real session, not even anonymized:
  - No real names, home paths, repo or folder names, session titles, ids, hashes or text from a real log.
  - Write them by hand from the backend's schema, as small as the case needs.
  - Invented ids use a fourth group starting 0 to 7 (see Pre-Commit Hook).
  - Write keys sorted for stable diffs.
- `metadata.json` beside a fixture describes the invented raw file, with `"source": "invented"`.
- `tools/anonymize_fixture.py` is for a user's own logs, not for making fixtures.
- Keep `tests/fixtures/manifest.json` up to date.
- Regenerate expected outputs with:
  - `uv run python tools/regenerate_fixtures.py`

## Testing

- Use `pytest` and run via `uv`:
  - `uv venv`
  - `uv pip install -e '.[dev]'`
  - `uv run python -m pytest -q`
- If you change parsing or rendering, update fixtures and expected outputs.

## Pre-Commit Hook

- The repo uses `.githooks/pre-commit` and `.githooks/commit-msg`, and expects `core.hooksPath` to be set to `.githooks`.
- If hooks are missing, run:
  - `git config core.hooksPath .githooks`
- The pre-commit hook runs:
  - the fixture privacy scans (emails, URLs, IPs, tokens in `tests/fixtures`)
  - `uv run python tools/privacy_scan.py` (every tracked file: plain and encoded home paths, real-shaped session ids, long hex digests)
  - `uv lock --check`
  - `uv run python -m pytest -q`
- The commit-msg hook runs `tools/privacy_scan.py --message` on the commit message.
- Test ids are invented with a fourth group starting 0 to 7 (`c0dec0de-0000-7000-0000-00000000c0de`); the scan refuses the RFC 4122 variant (8, 9, a, b) that every real id carries.
- `tests/test_privacy_scan.py` plants each kind of hit and must keep failing on it; extend it with any new check.

## Change Discipline

- Do not silently change output formatting.
- If you must change output or behavior:
  - Update fixtures and expected outputs.
  - Update `README.md` for user-facing effects.
  - Update this file for architectural or workflow changes.
- For interaction-heavy UX changes (list/search/selection flows):
  - Implement in small stages.
  - Stop after each stage for manual UX validation.
  - Explicitly document decision points and tradeoffs before advancing complexity.

## Session Handoff

- Before concluding a session, reflect briefly on what was done and whether any improvements are available.
- Be proactive about next steps (e.g., offer to commit/push or update docs/tests when appropriate), rather than waiting for the user to ask.
