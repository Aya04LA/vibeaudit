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
import subprocess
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


def _subcommand(args: list[str]) -> str:
    return args[2] if args[0] == "--git-dir" else args[0]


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
        raise GitError(f"git {_subcommand(args)} timed out") from None
    finally:
        if proc.returncode is None:  # timed out, or the scan was cancelled: don't leave git running
            proc.kill()
            await proc.wait()
    if proc.returncode != 0:
        raise GitError(err.decode(errors="replace").strip() or f"git {_subcommand(args)} failed")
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

    async def added_lines(self, *, max_commits: int, max_bytes: int, revs: tuple[str, ...] = ("--all",)
                          ) -> AsyncIterator[tuple[str, str, str]]:
        """Yield (commit, path, line) for every line ever added on any branch (or in `revs`).

        Streams `git log -p` so huge histories don't sit in memory. Stops early at
        `max_bytes` of diff output or `max_commits`, and sets `history_truncated`
        whenever anything was left out, so callers can report partial coverage.
        """
        count = int((await self.git("rev-list", "--count", *revs)).strip() or 0)
        self.history_truncated = count > max_commits
        proc = await asyncio.create_subprocess_exec(
            "git", *_SAFE_CONFIG, "--git-dir", self.git_dir,
            # remerge: what a merge commit itself changed, compared with git's own automatic merge.
            "log", "-p", *DIFF_ARGS, "--diff-merges=remerge", "--format=%x00COMMIT %H",
            f"--max-count={max_commits}", *revs, *NOT_BINARY,
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL, env=_env(),
        )
        parser, commit, read = DiffParser(), "", 0
        try:
            assert proc.stdout is not None
            async for raw in _lines(proc.stdout):
                if raw is None:
                    self.history_truncated = True
                    break
                read += len(raw)
                if read > max_bytes:
                    self.history_truncated = True
                    break
                if not parser.in_hunk and raw.startswith(b"\0COMMIT "):
                    commit = raw[8:].decode().strip()
                    parser.path = ""
                    continue
                hit = parser.feed(raw)
                if hit and hit[0] == "+":
                    yield commit, parser.path, hit[2]
            else:
                if await proc.wait() != 0:
                    self.history_truncated = True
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

    async def diff_lines(self, base: str, head: str) -> Diff:
        """The lines a diff adds and removes, with their line numbers."""
        out = await self.git("diff", *DIFF_ARGS, "--end-of-options", self._commit(base), self._commit(head),
                             *NOT_BINARY, timeout=GIT_TIMEOUT_S * 2)
        return parse_diff(out)

    async def contains(self, ref: str, text: str) -> bool:
        """Is `text` anywhere in the files at `ref`? Passed on stdin, so a key never shows up in `ps`."""
        needle = text.rsplit("\n", 1)[-1]  # a private key's header is the same for every key: look for its content
        if not needle.strip():
            return False
        try:
            await self.git("grep", "-a", "-q", "-F", "-f", "-", self._commit(ref), stdin=needle.encode() + b"\n")
            return True
        except GitError:  # exit code 1: no match
            return False

    async def commit_count(self) -> int:
        out = await self.git("rev-list", "--all", "--count")
        return int(out.strip() or 0)


MAX_LINE_BYTES = 8 * 1024 * 1024


async def _lines(stream: asyncio.StreamReader) -> AsyncIterator[bytes | None]:
    """Lines of any length, split on \\n only; the tail of a line over MAX_LINE_BYTES is dropped.
    Yields None if git stops answering."""
    parts: list[bytes] = []
    size = 0
    while True:
        try:
            chunk = await asyncio.wait_for(stream.read(1 << 18), timeout=GIT_TIMEOUT_S)
        except asyncio.TimeoutError:
            yield None
            return
        if not chunk:
            if parts:
                yield b"".join(parts)
            return
        first, *others = chunk.split(b"\n")
        if size < MAX_LINE_BYTES:
            parts.append(first)
            size += len(first)
        if others:
            yield b"".join(parts)
            for line in others[:-1]:
                yield line
            parts, size = [others[-1]], len(others[-1])


# --text: a `.gitattributes` in the scanned repo ("* -diff", "*.sql binary") must not be able to hide lines.
DIFF_ARGS = ("--text", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames",
             "--src-prefix=a/", "--dst-prefix=b/")
_BINARY = ("png jpg jpeg gif webp ico bmp tif tiff pdf zip gz tgz bz2 xz 7z rar jar war woff woff2 ttf otf eot mp3 mp4 "
           "mov avi webm wav ogg flac exe dll so dylib class pyc wasm psd").split()
NOT_BINARY = ("--", ".", *(f":(exclude,icase)*.{ext}" for ext in _BINARY))
HUNK_RE = re.compile(rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


@dataclass
class Diff:
    added: dict[str, list[tuple[int, str]]]  # path -> [(line number in the new file, text)]
    removed: dict[str, list[tuple[int, str]]]  # path -> [(line number in the old file, text)]


def decode_text(data: bytes) -> str:
    """File content as text. A byte order mark or stray zero bytes must not make a file look 'binary' and go unread."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    return data.replace(b"\0", b"").decode("utf-8", "replace").lstrip("\ufeff")


def _decode(raw: bytes) -> str:
    # UTF-16 files (PowerShell's `>` writes them) are ASCII with zero bytes in between.
    return raw.replace(b"\0", b"").decode("utf-8", "replace").lstrip("\ufeff\ufffd").rstrip("\r")


def _diff_path(raw: bytes) -> str:
    """'b/src/my file.ts\\t' or '"b/quo\\"te.ts"' -> the real path. Empty for /dev/null."""
    if raw.startswith(b'"'):
        body = raw[1 : raw.rindex(b'"')].decode("utf-8", "surrogateescape")
        raw = b"".join(
            bytes([int(m[1], 8)]) if m[1] else bytes([_ESCAPES[m[2]]]) if m[2] else m[0].encode("utf-8", "surrogateescape")
            for m in re.finditer(r'\\([0-7]{3})|\\([abtnvfr"\\])|[^\\]+', body))
    else:
        raw = raw.rstrip(b"\r").removesuffix(b"\t")  # git marks the end of a name with spaces with a tab
    return raw[2:].decode("utf-8", "replace") if raw[:2] in (b"a/", b"b/") else ""


class DiffParser:
    """Reads a -U0 diff line by line. Counting the lines each hunk announces (instead of
    looking at prefixes) means file content such as '++ b/x' can't pass for a file header."""

    def __init__(self) -> None:
        self.path, self._old_path = "", ""
        self._minus = self._plus = self._old_no = self._new_no = 0

    @property
    def in_hunk(self) -> bool:
        return bool(self._minus or self._plus)

    def feed(self, raw: bytes) -> tuple[str, int, str] | None:
        """('+' or '-', line number, text) for a changed line, else None."""
        if self._minus and raw.startswith(b"-"):
            self._minus -= 1
            self._old_no += 1
            return "-", self._old_no - 1, _decode(raw[1:])
        if self._plus and raw.startswith(b"+"):
            self._plus -= 1
            self._new_no += 1
            return "+", self._new_no - 1, _decode(raw[1:])
        if raw.startswith(b"\\"):  # "\\ No newline at end of file"
            return None
        if m := HUNK_RE.match(raw):
            self._old_no, self._new_no = int(m[1]), int(m[3])
            self._minus, self._plus = int(m[2] or 1), int(m[4] or 1)
        elif raw.startswith(b"--- "):
            self._old_path = _diff_path(raw[4:])
        elif raw.startswith(b"+++ "):
            self.path = _diff_path(raw[4:]) or self._old_path
        return None


def parse_diff(diff: bytes) -> Diff:
    out, parser = Diff({}, {}), DiffParser()
    for raw in diff.split(b"\n"):
        if hit := parser.feed(raw):
            side = out.added if hit[0] == "+" else out.removed
            side.setdefault(parser.path, []).append(hit[1:])
    return out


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


def find_git_dir(path: str) -> str | None:
    """The git folder of a checkout, of any folder inside it, of a worktree, or of a bare repository."""
    path = os.path.abspath(path)
    try:
        out = subprocess.run(["git", *_SAFE_CONFIG, "-C", path, "rev-parse", "--absolute-git-dir"],
                             capture_output=True, env=_env(), timeout=GIT_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout.decode(errors="replace").strip() or None if out.returncode == 0 else None


def uncommitted_files(path: str) -> int:
    """How many files in this checkout differ from the last commit (new files included)."""
    try:
        out = subprocess.run(["git", *_SAFE_CONFIG, "--no-optional-locks", "-C", path, "status", "--porcelain", "--ignore-submodules=all"],
                             capture_output=True, env=_env(), timeout=GIT_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired):
        return 0
    return len(out.stdout.splitlines()) if out.returncode == 0 else 0
