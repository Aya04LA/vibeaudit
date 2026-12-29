"""Scan only what a pull request changes.

Everything is computed as "findings at head that weren't there at the merge
base", so a PR is never blamed for problems that already existed. The PR's code
is only ever read as git blobs; nothing from it is executed.
"""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from datetime import datetime, timezone

from .. import __version__
from ..findings import SEVERITIES, Finding, make
from ..scanner import ScanError
from . import backend_rules, deps, history
from .code_checks import (
    SKIP_SECRET_SCAN,
    env_line,
    env_value_is_secret,
    find_secrets,
    is_env_file,
    public_env_secret_uses,
    secret_finding,
)
from .git import Diff, GitError, Repo, decode_text, find_git_dir
from .registry import Registry

MANIFEST_RE = re.compile(
    r"(^|/)(package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|"
    r"requirements[\w.-]*\.txt|requirements/[\w.-]+\.txt|pyproject\.toml|poetry\.lock|uv\.lock|Pipfile\.lock|pdm\.lock)$"
)
MAX_FILE_BYTES = 20 * 1024 * 1024  # lockfiles of big apps reach several MB


async def _read(repo: Repo, ref: str, want) -> tuple[dict[str, str], list[str], list[str]]:
    """(path -> text for paths matching `want`, all paths, paths too big to read) at `ref`."""
    tree = await repo.tree(ref)
    entries = [e for e in tree if want(e.path)]
    too_big = [e.path for e in entries if e.size > MAX_FILE_BYTES]
    entries = [e for e in entries if e.size <= MAX_FILE_BYTES]
    blobs = await repo.read_blobs([e.sha for e in entries])
    files = {e.path: decode_text(blobs[e.sha]) for e in entries if e.sha in blobs}
    return files, [e.path for e in tree], too_big


def _line_of(text: str, needle: str) -> int | None:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else None


def _locate_rule(text: str, f: Finding) -> int | None:
    """Line of the SQL statement a Supabase finding is about (not just any mention)."""
    names = re.findall(r"'([^']+)'", f.title)
    if not names:
        return None
    if f.id == "repo.supabase_rls_missing":
        pattern = rf"create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?(?:\"?public\"?\s*\.\s*)?\"?{re.escape(names[0])}\"?(?!\w)"
    else:
        pattern = rf"create\s+policy\s+\"?{re.escape(names[0])}\"?(?!\w)"
    m = None
    for m in re.finditer(pattern, text, re.I):
        pass  # the last one wins, as it does in the database
    return text.count("\n", 0, m.start()) + 1 if m else None


def _key(f: Finding) -> tuple[str, str, str]:
    return f.id, f.title, str(sorted((k, str(v)) for k, v in f.evidence.items()))


def _new_only(head: list[Finding], base: list[Finding]) -> list[Finding]:
    """Findings at head that the base doesn't have. Counted, so a second opening just like an old one still shows."""
    known = Counter(_key(f) for f in base)
    out = []
    for f in reversed(head):  # new rules are usually added after the old ones
        if known[_key(f)] > 0:
            known[_key(f)] -= 1
        else:
            out.append(f)
    return out[::-1]


async def _new_secrets(repo: Repo, base_sha: str, head_sha: str, diff: Diff) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    seen: set[str] = set()

    async def is_new(value: str) -> bool:
        """Not reported yet, and not just moved or renamed: the base doesn't contain it anywhere."""
        if value in seen:
            return False
        seen.add(value)
        return not await repo.contains(base_sha, value)

    moved = "\n".join(text for lines in diff.removed.values() for _, text in lines)
    for path, lines in diff.added.items():
        if SKIP_SECRET_SCAN.search(path):
            continue
        for rule_id, value, index, _ in find_secrets("\n".join(text for _, text in lines)):
            if await is_new(value):
                findings.append(secret_finding(rule_id, value, f"{path}:{lines[index - 1][0]}", path=path))
        env_file, env_seen = is_env_file(path), False
        for n, text in lines:
            for var, _ in public_env_secret_uses(text, path):
                if var not in seen and var not in moved:
                    seen.add(var)
                    findings.append(make("repo.public_env_secret", location=f"{path}:{n}", var=var))
            if env_file and not env_seen:
                kv = env_line(text)
                if kv and env_value_is_secret(*kv) and not await repo.contains(base_sha, kv[1]):
                    env_seen = True
                    f = make("repo.env_committed", location=f"{path}:{n}", path=path, evidence={"keys": [kv[0]]})
                    f.severity = "critical"
                    findings.append(f)

    # A key added in one commit and deleted in the next isn't in the diff, but it is in the
    # branch's history, and gets published with it.
    async for commit, path, rule_id, value in history.secrets_added(repo, revs=(head_sha, f"^{base_sha}")):
        if rule_id and await is_new(value):
            findings.append(secret_finding(rule_id, value, f"{path} @ {commit[:10]}", history_commit=commit, path=path))
    notes = [] if not repo.history_truncated else [
        "This pull request has too much history to read in full: keys added and deleted again may be missed."]
    return findings, notes


async def scan_pr(git_dir: str, base: str, head: str, *, registry: Registry, ai=None) -> dict:
    """`ai`: an optional `vibeaudit.ai.review.AIReviewer` ."""
    started = datetime.now(timezone.utc)
    repo = Repo(git_dir)
    try:
        head_sha = await repo.resolve(head)
        base_sha = await repo.merge_base(base, head_sha)
        changed = await repo.changed_files(base_sha, head_sha)
        diff = await repo.diff_lines(base_sha, head_sha)
        added = diff.added
    except GitError as exc:
        raise ScanError(f"Couldn't diff {base}...{head}: {exc}") from None

    changed_paths = {p for status, p in changed if status != "D"}
    findings: list[Finding] = []
    # Lines GitHub will accept inline comments on: only lines this PR adds.
    commentable = {(path, n) for path, lines in added.items() for n, _ in lines}

    # 1. Secrets and secret-looking public env vars on added lines.
    secret_f, notes = await _new_secrets(repo, base_sha, head_sha, diff)
    findings += secret_f

    # 2. Dependencies the PR adds.
    if any(MANIFEST_RE.search(p) for p in changed_paths):
        want = lambda p: bool(MANIFEST_RE.search(p)) and "node_modules/" not in p  # noqa: E731
        head_files, head_paths, too_big = await _read(repo, head_sha, want)
        base_files, base_paths, _ = await _read(repo, base_sha, want)
        head_deps, base_deps = deps.parse(head_files, head_paths), deps.parse(base_files, base_paths)
        new_direct = {k: v for k, v in head_deps.direct.items() if k not in base_deps.direct}
        new_locked = {k: v for k, v in head_deps.locked.items() if k not in base_deps.locked}
        pkg_f, vuln_f, n = await deps.check_packages(registry, new_direct, new_locked)
        notes += n
        if unread := [p for p in dict.fromkeys(head_deps.unread_locks + too_big) if p in changed_paths]:
            notes.append(deps.unread_note(unread))
        # Point package findings at the manifest line that adds the package.
        for f in pkg_f:
            manifest = f.location or ""
            name = re.search(r"'([^']+)'", f.title)
            line = _line_of(head_files.get(manifest, ""), f'"{name.group(1)}"' if name else "") if name else None
            if line is None and name:
                line = _line_of(head_files.get(manifest, ""), name.group(1))
            if line:
                f.location = f"{manifest}:{line}"
        findings += _new_only(head_deps.findings, base_deps.findings)  # e.g. new app without lockfile
        findings += pkg_f + vuln_f

    # 3. Supabase / Firebase rules: new problems only.
    rules_want = lambda p: backend_rules.is_supabase_sql(p) or backend_rules.is_firebase_rules(p)  # noqa: E731
    if any(rules_want(p) for p in changed_paths) or any(rules_want(p) for status, p in changed if status == "D"):
        want = lambda p: rules_want(p) or posixpath.basename(p) == "package.json"  # noqa: E731
        head_files, head_paths, too_big = await _read(repo, head_sha, want)
        base_files, _, _ = await _read(repo, base_sha, want)
        uses_supabase = any("@supabase/" in t for p, t in head_files.items() if p.endswith("package.json"))
        sql = [backend_rules.supabase_sql(files, uses_supabase=uses_supabase) for files in (head_files, base_files)]
        rules = [{p: t for p, t in files.items() if backend_rules.is_firebase_rules(p)} for files in (head_files, base_files)]
        new = _new_only(backend_rules.check_supabase(sql[0])[0], backend_rules.check_supabase(sql[1])[0])
        for f in new:
            path = f.location or ""
            if line := _locate_rule(head_files.get(path, ""), f):
                f.location = f"{path}:{line}"
        findings += new + _new_only(backend_rules.check_firebase(rules[0])[0], backend_rules.check_firebase(rules[1])[0])
        if skipped := [p for p in too_big if p in changed_paths]:
            notes.append(f"Too large to check: {', '.join(skipped[:3])}.")

    # 4. Optional AI review: what pattern checks can't see (authorization, IDOR...).
    ai_usage = None
    if ai is not None:
        ai_result = await ai.review_pr(repo, head_sha, diff, changed_paths, findings)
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


def git_dir_for(path: str) -> str:
    """The repository `path` is in: a checkout, a folder inside one, a worktree or a bare repository."""
    return find_git_dir(path) or path
