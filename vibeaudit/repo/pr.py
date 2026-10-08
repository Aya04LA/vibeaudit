"""Scan only what a pull request changes.

Everything is computed as "findings at head that weren't there at the merge
base", so a PR is never blamed for problems that already existed. The PR's code
is only ever read as git blobs; nothing from it is executed.
"""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone

from .. import __version__
from ..findings import SEVERITIES, Finding, make
from ..scanner import ScanError
from . import backend_rules, deps
from .code_checks import (
    PUBLIC_ENV_OK_RE,
    PUBLIC_ENV_SECRET_RE,
    SKIP_SECRET_SCAN,
    env_line,
    env_value_is_secret,
    find_secrets,
    is_env_file,
    secret_finding,
)
from .git import GitError, Repo
from .registry import Registry

MANIFEST_RE = re.compile(
    r"(^|/)(package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|"
    r"requirements[\w.-]*\.txt|pyproject\.toml|poetry\.lock|uv\.lock|Pipfile\.lock|pdm\.lock)$"
)


async def _read(repo: Repo, ref: str, want) -> tuple[dict[str, str], list[str]]:
    """(path -> text for paths matching `want`, all paths) at `ref`."""
    tree = await repo.tree(ref)
    entries = [e for e in tree if want(e.path) and e.size <= 2 * 1024 * 1024]
    blobs = await repo.read_blobs([e.sha for e in entries])
    files = {e.path: blobs[e.sha].decode("utf-8", "replace") for e in entries if e.sha in blobs}
    return files, [e.path for e in tree]


def _line_of(text: str, needle: str) -> int | None:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else None


def _locate_rule(text: str, f: Finding) -> int | None:
    """Line of the SQL statement / rule a backend finding is about (not just any mention)."""
    names = re.findall(r"'([^']+)'", f.title)
    if f.id == "repo.supabase_rls_missing" and names:
        pattern = rf"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:\"?public\"?\.)?\"?{re.escape(names[0])}\"?\b"
    elif f.id == "repo.supabase_policy_open" and names:
        pattern = rf"create\s+policy\s+\"?{re.escape(names[0])}\"?"
    else:  # Firebase rules
        pattern = r"allow\s+[\w\s,]+(:\s*if\s+true)?\s*;|\"\.(read|write)\"\s*:\s*\"?true"
    m = re.search(pattern, text, re.I)
    return text.count("\n", 0, m.start()) + 1 if m else None


def _key(f: Finding) -> tuple[str, str]:
    return f.id, f.title


async def scan_pr(git_dir: str, base: str, head: str, *, registry: Registry, ai=None) -> dict:
    """`ai`: an optional `vibeaudit.ai.review.AIReviewer` (paid tier)."""
    started = datetime.now(timezone.utc)
    repo = Repo(git_dir)
    try:
        head_sha = await repo.resolve(head)
        base_sha = await repo.merge_base(base, head_sha)
        changed = await repo.changed_files(base_sha, head_sha)
        added = await repo.added_lines_between(base_sha, head_sha)
    except GitError as exc:
        raise ScanError(f"Couldn't diff {base}...{head}: {exc}") from None

    changed_paths = {p for status, p in changed if status != "D"}
    findings: list[Finding] = []
    # Lines GitHub will accept inline comments on: only lines this PR adds.
    commentable = {(path, n) for path, lines in added.items() for n, _ in lines}

    # 1. Secrets and secret-looking public env vars on added lines.
    seen: set[str] = set()
    for path, lines in added.items():
        if SKIP_SECRET_SCAN.search(path):
            continue
        env_file = is_env_file(path)
        for n, text in lines:
            for rule_id, value, _, _ in find_secrets(text):
                if value not in seen:
                    seen.add(value)
                    findings.append(secret_finding(rule_id, value, f"{path}:{n}", path=path))
            for m in PUBLIC_ENV_SECRET_RE.finditer(text):
                var = m.group(1)
                if var not in seen and not PUBLIC_ENV_OK_RE.search(var):
                    seen.add(var)
                    findings.append(make("repo.public_env_secret", location=f"{path}:{n}", var=var))
            if env_file and path not in seen:
                kv = env_line(text)
                if kv and env_value_is_secret(*kv):
                    seen.add(path)
                    f = make("repo.env_committed", location=f"{path}:{n}", path=path, evidence={"keys": [kv[0]]})
                    f.severity = "critical"
                    findings.append(f)

    # 2. Dependencies the PR adds.
    notes: list[str] = []
    if any(MANIFEST_RE.search(p) for p in changed_paths):
        want = lambda p: bool(MANIFEST_RE.search(p)) and "node_modules/" not in p  # noqa: E731
        head_files, head_paths = await _read(repo, head_sha, want)
        base_files, base_paths = await _read(repo, base_sha, want)
        head_deps, base_deps = deps.parse(head_files, head_paths), deps.parse(base_files, base_paths)
        new_direct = {k: v for k, v in head_deps.direct.items() if k not in base_deps.direct}
        new_locked = {k: v for k, v in head_deps.locked.items() if k not in base_deps.locked}
        pkg_f, vuln_f, n = await deps.check_packages(registry, new_direct, new_locked)
        notes += n
        # Point package findings at the manifest line that adds the package.
        for f in pkg_f:
            manifest = f.location or ""
            name = re.search(r"'([^']+)'", f.title)
            line = _line_of(head_files.get(manifest, ""), f'"{name.group(1)}"' if name else "") if name else None
            if line is None and name:
                line = _line_of(head_files.get(manifest, ""), name.group(1))
            if line:
                f.location = f"{manifest}:{line}"
        base_keys = {_key(f) for f in base_deps.findings}
        findings += [f for f in head_deps.findings if _key(f) not in base_keys]  # e.g. new app without lockfile
        findings += pkg_f + vuln_f

    # 3. Supabase / Firebase rules: new problems only.
    rules_want = lambda p: backend_rules.is_supabase_sql(p) or backend_rules.is_firebase_rules(p)  # noqa: E731
    if any(rules_want(p) for p in changed_paths):
        head_files, _ = await _read(repo, head_sha, rules_want)
        base_files, _ = await _read(repo, base_sha, rules_want)
        for checker, pick in (
            (backend_rules.check_supabase, backend_rules.is_supabase_sql),
            (backend_rules.check_firebase, backend_rules.is_firebase_rules),
        ):
            head_f, _ = checker({p: t for p, t in head_files.items() if pick(p)})
            base_f, _ = checker({p: t for p, t in base_files.items() if pick(p)})
            base_keys = {_key(f) for f in base_f}
            for f in head_f:
                if _key(f) in base_keys:
                    continue
                path = f.location or ""
                line = _locate_rule(head_files.get(path, ""), f)
                if line:
                    f.location = f"{path}:{line}"
                findings.append(f)

    # 4. Optional AI review: what pattern checks can't see (authorization, IDOR...).
    ai_usage = None
    if ai is not None:
        ai_result = await ai.review_pr(repo, head_sha, added, changed_paths, findings)
        findings += ai_result.findings
        notes += ai_result.notes
        ai_usage = ai_result.usage

    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.category, f.id))
    out = []
    for f in findings:
        d = f.to_dict()
        path, _, line = (f.location or "").rpartition(":")
        if line.isdigit() and (path, int(line)) in commentable:
            d["pr_path"], d["pr_line"] = path, int(line)
        out.append(d)

    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    return {
        "scan_type": "pr",
        "base": base_sha,
        "head": head_sha,
        "scanned_at": started.isoformat(timespec="seconds"),
        "duration_s": round((datetime.now(timezone.utc) - started).total_seconds(), 1),
        "tool_version": __version__,
        "counts": counts,
        "findings": out,
        "coverage": {
            "files_changed": len(changed),
            "lines_added": sum(len(v) for v in added.values()),
        },
        "notes": list(dict.fromkeys(notes)),
        "ai": ai_usage,
    }


def fails(report: dict, threshold: str) -> bool:
    """Does the report contain a finding at or above `threshold` ('none' never fails)?"""
    if threshold == "none":
        return False
    limit = SEVERITIES.index(threshold)
    return any(SEVERITIES.index(f["severity"]) <= limit for f in report["findings"])


def git_dir_for(path: str) -> str:
    """A checkout's .git (dir, or the file actions/checkout may create), else assume a bare repo."""
    dot_git = os.path.join(path, ".git")
    return dot_git if os.path.exists(dot_git) else path
