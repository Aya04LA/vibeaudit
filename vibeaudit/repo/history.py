"""Secrets and .env files that were removed from the code but live on in git history."""

from __future__ import annotations

from ..findings import Finding, make
from .code_checks import SKIP_SECRET_SCAN, env_line, env_value_is_secret, find_secrets, is_env_file, secret_finding
from .git import Repo

MAX_COMMITS = 5000
MAX_DIFF_BYTES = 100 * 1024 * 1024


async def check(repo: Repo, head_paths: set[str], head_secrets: set[str]) -> tuple[list[Finding], list[str], list[str], int]:
    """Returns (findings, passed, notes, lines scanned)."""
    findings: list[Finding] = []
    seen_values: set[str] = set(head_secrets)  # already reported as "in code"
    seen_env: set[str] = set()
    lines = 0

    async for commit, path, line in repo.added_lines(max_commits=MAX_COMMITS, max_bytes=MAX_DIFF_BYTES):
        lines += 1
        # Old .env files only matter if they held real values, not placeholders.
        if is_env_file(path) and path not in head_paths and path not in seen_env:
            kv = env_line(line)
            if kv and env_value_is_secret(*kv):
                seen_env.add(path)
                findings.append(make("repo.env_in_history", location=f"{path} @ {commit[:10]}", path=path,
                                     commit=commit[:10], evidence={"commit": commit, "key": kv[0]}))
        if SKIP_SECRET_SCAN.search(path):
            continue
        for rule_id, value, _, _ in find_secrets(line):
            if value in seen_values:
                continue
            seen_values.add(value)
            findings.append(secret_finding(rule_id, value, f"{path} @ {commit[:10]}", history_commit=commit, path=path))

    notes = []
    if repo.history_truncated:
        notes.append(f"Git history is very large; only the most recent ~{MAX_DIFF_BYTES // 2**20} MB of changes were scanned.")
    passed = [] if any(f.id == "repo.secret_in_history" for f in findings) else ["No secrets found in git history"]
    return findings, passed, notes, lines
