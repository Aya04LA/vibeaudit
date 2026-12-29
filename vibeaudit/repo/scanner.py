"""Scan a public GitHub repository (or a local one) and build the report."""

from __future__ import annotations

import os
import posixpath
import re
from datetime import datetime, timezone

from .. import __version__
from ..findings import SEVERITIES, Finding, make
from ..netguard import BlockedTarget
from ..safefetch import SafeClient
from ..scanner import ScanError
from ..scoring import score
from ..secretpatterns import SUPABASE_URL_RE
from . import backend_rules, code_checks, deps, history
from .git import GitError, Repo, TempDir, clone, decode_text, dir_size, find_git_dir, parse_github_url, uncommitted_files
from .github import RepoUnavailable, repo_metadata
from .registry import Registry

MAX_FILE_BYTES = 1024 * 1024
MAX_LOCK_BYTES = 20 * 1024 * 1024  # lockfiles of big apps reach several MB
MAX_TOTAL_BYTES = 60 * 1024 * 1024
MAX_FILES = 8000
MAX_CLONE_BYTES = 600 * 1024 * 1024
BINARY_EXT = re.compile(
    r"\.(png|jpe?g|gif|webp|ico|bmp|tiff?|pdf|zip|gz|tgz|bz2|xz|7z|rar|jar|war|woff2?|ttf|otf|eot|mp[34]|mov|avi|"
    r"webm|wav|ogg|flac|exe|dll|so|dylib|bin|class|pyc|o|a|wasm|sqlite3?|db|psd|ai|sketch|fig)$",
    re.I,
)


def _wanted(path: str, size: int) -> bool:
    if size > (MAX_LOCK_BYTES if posixpath.basename(path) in deps.LOCK_PARSERS else MAX_FILE_BYTES) or BINARY_EXT.search(path):
        return False
    # Committed dependency folders are counted (code_checks) but not read.
    return not re.search(r"(^|/)(node_modules|\.?venv|__pycache__)/", path)


def _stack(files: dict[str, str], paths: list[str], parsed: deps.Deps) -> dict[str, list[str]]:
    all_names = {n for _, n in parsed.direct}
    # Dev-only packages (test servers, tooling) don't describe the app, except build tools.
    names = {name for key in parsed.direct if key not in parsed.dev_only for name in key[1:]}
    names |= all_names & {"vite", "next", "nuxt", "astro", "@sveltejs/kit", "lovable-tagger", "prisma"}
    pathset = set(paths)
    framework = [label for label, hit in (
        ("Next.js", "next" in names), ("Vite", "vite" in names), ("Nuxt", "nuxt" in names),
        ("SvelteKit", "@sveltejs/kit" in names), ("Astro", "astro" in names), ("Express", "express" in names),
        ("React", "react" in names), ("Vue", "vue" in names), ("FastAPI", "fastapi" in names),
        ("Flask", "flask" in names), ("Django", "django" in names),
    ) if hit]
    backend = [label for label, hit in (
        ("Supabase", "@supabase/supabase-js" in names or "supabase" in names
         or any(p.startswith("supabase/") for p in pathset)),
        ("Firebase", "firebase" in names or "firebase-admin" in names or "firebase.json" in pathset),
        ("Clerk", any(n.startswith("@clerk/") for n in names)),
        ("Stripe", "stripe" in names or "@stripe/stripe-js" in names),
        ("Prisma", "prisma" in names or "@prisma/client" in names),
    ) if hit]
    builder = [label for label, hit in (
        ("Lovable", "lovable-tagger" in names),
        ("Bolt", any(p.startswith(".bolt/") for p in pathset)),
        ("Replit", ".replit" in pathset or "replit.nix" in pathset),
    ) if hit]
    return {"builder": builder, "framework": framework, "backend": backend}


async def scan_git_dir(git_dir: str, *, target: str, client: SafeClient, meta: dict | None = None,
                       registry: Registry | None = None) -> dict:
    started = datetime.now(timezone.utc)
    repo = Repo(git_dir)
    if not await repo.has_commits():
        raise ScanError("The repository is empty")

    tree = await repo.head_tree()
    all_paths = [e.path for e in tree]
    notes: list[str] = []
    wanted = [e for e in tree if _wanted(e.path, e.size)]
    skipped = [e.path for e in tree if e.size > MAX_FILE_BYTES and not _wanted(e.path, e.size)
               and not BINARY_EXT.search(e.path) and "node_modules/" not in e.path]
    if skipped:
        notes.append(f"{len(skipped)} file(s) over 1 MB were not scanned, e.g. {skipped[0]}.")
    budget, chosen = 0, []
    for e in sorted(wanted, key=lambda e: e.size):
        if len(chosen) >= MAX_FILES or budget + e.size > MAX_TOTAL_BYTES:
            notes.append("Repository has many large files; some files were not scanned.")
            break
        chosen.append(e)
        budget += e.size
    blobs = await repo.read_blobs([e.sha for e in chosen])
    files: dict[str, str] = {}
    for e in chosen:
        data = blobs.get(e.sha)
        if data is not None:
            files[e.path] = decode_text(data)

    findings: list[Finding] = []
    passed: list[str] = []

    f, p, head_secrets = code_checks.check(files, all_paths)
    findings += f
    passed += p

    parsed = deps.parse(files, all_paths)
    stack = _stack(files, all_paths, parsed)

    # Backend access rules
    uses_supabase = "Supabase" in stack["backend"] or any(
        SUPABASE_URL_RE.search(t) for p, t in files.items() if not code_checks.TEST_OR_DOC_RE.search(p)
    )
    sql = backend_rules.supabase_sql(files, uses_supabase=uses_supabase)
    if sql:
        f, p = backend_rules.check_supabase(sql)
        findings += f
        passed += p
    if uses_supabase and not any(backend_rules.CREATE_TABLE_RE.search(t) for t in sql.values()):
        findings.append(make("repo.supabase_unverified"))
    fb = {p: t for p, t in files.items() if backend_rules.is_firebase_rules(p)}
    if fb:
        f, p = backend_rules.check_firebase(fb)
        findings += f
        passed += p

    # Dependencies
    f, p, n = await deps.check(parsed, registry or Registry(client))
    findings += f
    passed += p
    notes += n

    # History
    f, p, n, history_lines = await history.check(repo, set(all_paths), head_secrets)
    findings += f
    passed += p
    notes += n
    commits = await repo.commit_count()

    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.category, f.id))
    return {
        "target": target,
        "final_url": target,
        "scan_type": "repo",
        "scanned_at": started.isoformat(timespec="seconds"),
        "duration_s": round((datetime.now(timezone.utc) - started).total_seconds(), 1),
        "tool_version": __version__,
        **score(findings),
        "repo": meta or {},
        "stack": stack,
        "findings": [f.to_dict() for f in findings],
        "passed": passed,
        "coverage": {
            "files_in_repo": len(all_paths),
            "files_scanned": len(files),
            "commits_in_history": commits,
            "history_lines_scanned": history_lines,
            "dependencies": len(parsed.direct),
            "locked_versions_checked": len(parsed.locked),
        },
        "notes": list(dict.fromkeys(notes)),
    }


async def scan_repo(url: str, *, registry: Registry | None = None) -> dict:
    parsed = parse_github_url(url)
    if not parsed:
        raise ScanError("Only public GitHub repositories are supported (https://github.com/owner/repo)")
    owner, name = parsed
    target = f"https://github.com/{owner}/{name}"

    async with SafeClient() as client:
        try:
            meta = await repo_metadata(client, owner, name)
        except (RepoUnavailable, BlockedTarget) as exc:
            raise ScanError(str(exc)) from None
        with TempDir() as tmp:
            dest = os.path.join(tmp, "repo.git")
            try:
                # The URL is rebuilt from the validated owner/name; user input is
                # never passed to git directly.
                await clone(f"https://github.com/{owner}/{name}.git", dest)
            except GitError as exc:
                raise ScanError(f"Couldn't clone the repository: {exc}") from None
            if dir_size(dest) > MAX_CLONE_BYTES:
                raise ScanError("Repository is too large to scan")
            return await scan_git_dir(dest, target=target, client=client, meta=meta, registry=registry)


async def scan_local(path: str, *, registry: Registry | None = None) -> dict:
    """Scan a repository on this machine (what's committed, not uncommitted changes)."""
    path = os.path.abspath(path)
    if not os.path.isdir(path):
        raise ScanError(f"The folder {path} doesn't exist")
    git_dir = find_git_dir(path)
    if not git_dir:
        raise ScanError(f"{path} is not a git repository")
    async with SafeClient() as client:
        report = await scan_git_dir(git_dir, target=posixpath.basename(path.replace("\\", "/")), client=client,
                                    registry=registry)
    if note := uncommitted_note(path):
        report["notes"].append(note)
    return report


def uncommitted_note(path: str) -> str | None:
    """Say so when the working copy holds changes the scan can't see: only commits are read."""
    changed = uncommitted_files(path)
    if not changed:
        return None
    return f"{changed} file(s) have changes you haven't committed. Those changes weren't checked: commit them, then run this again."
