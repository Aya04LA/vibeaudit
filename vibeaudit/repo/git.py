"""Read an untrusted git repository without executing or checking out anything.

- Repos are cloned `--bare`: there's no working tree, so a malicious repo can't
  plant symlinks, Windows-reserved filenames or over-long paths on our disk.
  Files are read as blobs through `git cat-file`.
- Git runs with system/global config ignored, hooks pointed at nothing, only
  the https protocol allowed, and LFS smudging off.
- Every git call has a timeout.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import stat
import tempfile
from collections.abc import AsyncIterator
from dataclasses import dataclass

GIT_TIMEOUT_S = 60
CLONE_TIMEOUT_S = 180

_SAFE_CONFIG = [
    "-c", "protocol.allow=never",
    "-c", "protocol.https.allow=always",
    "-c", "protocol.file.allow=always",  # local repos (tests, --local); clone URLs are always https
    "-c", f"core.hooksPath={os.devnull}",
    "-c", "core.fsmonitor=false",
    "-c", "credential.helper=",
    "-c", "core.quotePath=false",
    "-c", "safe.directory=*",
]


def _env() -> dict[str, str]:
    keep = ("PATH", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE", "LANG")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.update({
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_ASKPASS": "",
    })
    return env


class GitError(Exception):
    pass


@dataclass
class TreeEntry:
    path: str
    sha: str
    size: int


async def _run(args: list[str], *, timeout: float = GIT_TIMEOUT_S, stdin: bytes | None = None) -> bytes:
    proc = await asyncio.create_subprocess_exec(
        "git", *_SAFE_CONFIG, *args,
        stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=_env(),
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(stdin), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise GitError(f"git {args[0]} timed out") from None
    if proc.returncode != 0:
        raise GitError(err.decode(errors="replace").strip() or f"git {args[0]} failed")
    return out


async def clone(url: str, dest: str) -> None:
    if not url.startswith(("https://", "file://")) and not os.path.isdir(url):
        raise GitError("Only https clone URLs are allowed")
    await _run(["clone", "--bare", "--no-tags", "--quiet", "--", url, dest], timeout=CLONE_TIMEOUT_S)


def dir_size(path: str) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


def remove_tree(path: str) -> None:
    # Git marks pack files read-only, which makes rmtree fail on Windows.
    def onexc(func, p, _exc):
        os.chmod(p, stat.S_IWRITE)
        func(p)

    shutil.rmtree(path, onexc=onexc)


class TempDir:
    def __enter__(self) -> str:
        self.path = tempfile.mkdtemp(prefix="vibeaudit-")
        return self.path

    def __exit__(self, *exc) -> None:
        remove_tree(self.path)


class Repo:
    def __init__(self, git_dir: str) -> None:
        self.git_dir = git_dir

    async def git(self, *args: str, timeout: float = GIT_TIMEOUT_S, stdin: bytes | None = None) -> bytes:
        return await _run(["--git-dir", self.git_dir, *args], timeout=timeout, stdin=stdin)

    async def has_commits(self) -> bool:
        try:
            await self.git("rev-parse", "--verify", "--quiet", "HEAD")
            return True
        except GitError:
            return False

    async def head_tree(self) -> list[TreeEntry]:
        return await self.tree("HEAD")

    async def tree(self, ref: str) -> list[TreeEntry]:
        out = await self.git("ls-tree", "-r", "-l", "-z", "--full-tree", self._commit(ref))
        entries = []
        for rec in out.split(b"\0"):
            if not rec:
                continue
            meta, path = rec.split(b"\t", 1)
            mode, typ, sha, size = meta.split()
            if typ != b"blob" or mode == b"120000":  # skip submodules and symlinks
                continue
            entries.append(TreeEntry(path.decode("utf-8", "replace"), sha.decode(), int(size)))
        return entries

    async def read_blobs(self, shas: list[str]) -> dict[str, bytes]:
        if not shas:
            return {}
        out = await self.git("cat-file", "--batch", stdin=("\n".join(shas) + "\n").encode())
        blobs: dict[str, bytes] = {}
        pos = 0
        while pos < len(out):
            nl = out.index(b"\n", pos)
            header = out[pos:nl].split()
            pos = nl + 1
            if len(header) < 3 or header[1] == b"missing":
                continue
            size = int(header[2])
            blobs[header[0].decode()] = out[pos : pos + size]
            pos += size + 1  # content is followed by a newline
        return blobs

    async def added_lines(self, *, max_commits: int, max_bytes: int) -> AsyncIterator[tuple[str, str, str]]:
        """Yield (commit, path, line) for every line ever added on any branch.

        Streams `git log -p` so huge histories don't sit in memory. Stops early
        at `max_bytes` of diff output; callers report partial coverage.
        """
        proc = await asyncio.create_subprocess_exec(
            "git", *_SAFE_CONFIG, "--git-dir", self.git_dir,
            "log", "--all", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv",
            "--format=%x00COMMIT %H", f"--max-count={max_commits}",
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL, env=_env(), limit=4 * 1024 * 1024,
        )
        commit, path, read = "", "", 0
        try:
            assert proc.stdout is not None
            while True:
                try:
                    raw = await asyncio.wait_for(proc.stdout.readline(), timeout=GIT_TIMEOUT_S)
                except (asyncio.TimeoutError, ValueError):  # ValueError: a single line over `limit`
                    break
                if not raw:
                    break
                read += len(raw)
                if read > max_bytes:
                    self.history_truncated = True
                    break
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if line.startswith("\0COMMIT "):
                    commit = line[8:]
                elif line.startswith("+++ "):
                    path = line[6:] if line.startswith("+++ b/") else ""
                elif line.startswith("+") and path:
                    yield commit, path, line[1:]
        finally:
            if proc.returncode is None:
                proc.kill()
            await proc.wait()

    history_truncated = False

    @staticmethod
    def _commit(ref: str) -> str:
        # Refs come from CI env vars; refuse anything that git could parse as an option.
        if not re.fullmatch(r"[A-Za-z0-9._/~^@{}-]{1,200}", ref) or ref.startswith("-"):
            raise GitError(f"Invalid git ref: {ref!r}")
        return ref

    async def resolve(self, ref: str) -> str:
        return (await self.git("rev-parse", "--verify", "--end-of-options", self._commit(ref) + "^{commit}")).decode().strip()

    async def merge_base(self, a: str, b: str) -> str:
        return (await self.git("merge-base", "--end-of-options", self._commit(a), self._commit(b))).decode().strip()

    async def changed_files(self, base: str, head: str) -> list[tuple[str, str]]:
        """(status, path) for files changed between two commits. Status: A/M/D/R..."""
        out = await self.git("diff", "--name-status", "-z", "--no-renames", "--end-of-options",
                             self._commit(base), self._commit(head))
        parts = [p.decode("utf-8", "replace") for p in out.split(b"\0") if p]
        return [(parts[i][0], parts[i + 1]) for i in range(0, len(parts) - 1, 2)]

    async def added_lines_between(self, base: str, head: str) -> dict[str, list[tuple[int, str]]]:
        """path -> [(line number in head, text)] for lines the diff adds."""
        out = await self.git("diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames",
                             "--end-of-options", self._commit(base), self._commit(head), timeout=GIT_TIMEOUT_S * 2)
        return parse_added_lines(out.decode("utf-8", "replace"))

    async def commit_count(self) -> int:
        out = await self.git("rev-list", "--all", "--count")
        return int(out.strip() or 0)


HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def parse_added_lines(diff: str) -> dict[str, list[tuple[int, str]]]:
    added: dict[str, list[tuple[int, str]]] = {}
    path, line_no = "", 0
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("@@"):
            m = HUNK_RE.match(line)
            line_no = int(m.group(1)) if m else 0
        elif line.startswith("+") and path:
            added.setdefault(path, []).append((line_no, line[1:]))
            line_no += 1
        elif line.startswith(" "):
            line_no += 1
    return added


GITHUB_RE = re.compile(r"^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?(?:[#?].*)?$")


def parse_github_url(url: str) -> tuple[str, str] | None:
    """'https://github.com/owner/repo(.git)' -> ('owner', 'repo'). Anything else -> None."""
    m = GITHUB_RE.match(url.strip())
    if not m:
        # Also accept deep links like github.com/owner/repo/tree/main/src
        m2 = re.match(r"^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100})/", url.strip())
        if not m2:
            return None
        m = m2
    owner, name = m.group(1), m.group(2)
    if name in (".", "..") or name.endswith(".git") and name[:-4] in (".", ".."):
        return None
    return owner, name.removesuffix(".git")
