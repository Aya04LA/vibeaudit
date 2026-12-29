"""Secrets and .env files that were removed from the code but live on in git history."""

from __future__ import annotations

from ..findings import Finding, make
from .code_checks import (
    KEY_MATERIAL_RE,
    SKIP_SECRET_SCAN,
    env_line,
    env_value_is_secret,
    find_secrets,
    is_env_file,
    secret_finding,
)
from .git import Repo

MAX_COMMITS = 5000
MAX_DIFF_BYTES = 100 * 1024 * 1024


async def secrets_added(repo: Repo, *, revs: tuple[str, ...] = ("--all",)):
    """Yield (commit, path, rule_id, value) for secrets on added lines, and (commit, path, None, KEY)
    for real values in .env files. Ends each (commit, path) run of lines with rule_id ""."""
    header = None  # (commit, path, lines): a private key's first lines, read together to tell keys apart
    async for commit, path, line in repo.added_lines(max_commits=MAX_COMMITS, max_bytes=MAX_DIFF_BYTES, revs=revs):
        yield commit, path, "", ""
        if is_env_file(path):
            kv = env_line(line)
            if kv and env_value_is_secret(*kv):
                yield commit, path, None, kv[0]
        if SKIP_SECRET_SCAN.search(path):
            continue
        if header:
            if header[:2] == (commit, path):
                header[2].append(line)
            if header[:2] != (commit, path) or len(header[2]) > 4 or KEY_MATERIAL_RE.search(line):
                for rule_id, value, _, _ in find_secrets("\n".join(header[2])):
                    yield header[0], header[1], rule_id, value
                header = None
        for rule_id, value, _, _ in find_secrets(line):
            if rule_id == "secret.private_key" and "\n" not in value:
                header = (commit, path, [line])
            else:
                yield commit, path, rule_id, value
    if header:
        for rule_id, value, _, _ in find_secrets("\n".join(header[2])):
            yield header[0], header[1], rule_id, value


async def check(repo: Repo, head_paths: set[str], head_secrets: set[str]) -> tuple[list[Finding], list[str], list[str], int]:
    """Returns (findings, passed, notes, lines scanned)."""
    findings: list[Finding] = []
    seen_values: set[str] = set(head_secrets)  # already reported as "in code"
    seen_env: set[str] = set()
    lines = 0

    async for commit, path, rule_id, value in secrets_added(repo):
        if rule_id == "":
            lines += 1
        elif rule_id is None:
            # Old .env files only matter if they held real values, not placeholders.
            if path not in head_paths and path not in seen_env:
                seen_env.add(path)
                findings.append(make("repo.env_in_history", location=f"{path} @ {commit[:10]}", path=path,
                                     commit=commit[:10], evidence={"commit": commit, "key": value}))
        elif value not in seen_values:
            seen_values.add(value)
            findings.append(secret_finding(rule_id, value, f"{path} @ {commit[:10]}", history_commit=commit, path=path))

    notes = []
    if repo.history_truncated:
        notes.append(f"Git history is very large, so only its most recent part was checked "
                     f"(up to {MAX_COMMITS:,} commits and {MAX_DIFF_BYTES // 2**20} MB of changes).")
    found = any(f.id in ("repo.secret_in_history", "repo.env_in_history") for f in findings)
    passed = [] if found or repo.history_truncated else ["No secrets found in git history"]
    return findings, passed, notes, lines
