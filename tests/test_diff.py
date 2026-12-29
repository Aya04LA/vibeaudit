"""Reading diffs: whoever writes the pull request must not be able to hide a line from the scan."""

import json
import subprocess

import pytest

from vibeaudit.repo.git import Repo, find_git_dir, parse_diff
from vibeaudit.repo.pr import scan_pr
from vibeaudit.repo.scanner import scan_local, scan_repo
from vibeaudit.scanner import ScanError

from .conftest import STRIPE_LIVE, fake
from .test_repo import FakeRegistry, by_id, git, ids, make_repo

LINE = f'const k = "{STRIPE_LIVE}";\n'.encode()


def branch(tmp_path, files: dict[str, bytes], base: dict[str, str] | None = None):
    d = make_repo(tmp_path, [base or {"README.md": "hi\n"}])
    git(d, "checkout", "-q", "-b", "feature")
    commit(d, files)
    return d


def commit(d, files: dict[str, bytes | None]):
    for path, data in files.items():
        p = d / path
        if data is None:
            p.unlink()
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
    git(d, "add", "-A", "-f")
    git(d, "commit", "-q", "-m", "change")


async def pr(d, base="main"):
    return await scan_pr(str(d / ".git"), base, "feature", registry=FakeRegistry())


@pytest.mark.parametrize("files", [
    {".gitattributes": b"* -diff\n", "a.ts": LINE},
    {".gitattributes": b"*.ts binary\n", "a.ts": LINE},
    {"a.ts": b"// \0\n" + LINE},
    {"a.ts": LINE.decode().encode("utf-16")},
    {"a.ts": b"++ b/fake.md\n" + LINE},
    {"a.ts": b"-- a/fake.md\n++ b/fake.md\n" + LINE},
    {"a.ts": "x = '\u2028'\n".encode() + LINE},
    {"a.ts": b"x = '\x0c'\n" + LINE},
    {"my folder/a file.ts": LINE},
    {'quo"te.ts': LINE},
    {"tab\there.ts": LINE},
    {"\u00e9t\u00e9.ts": LINE},
], ids=["attr-diff", "attr-binary", "nul", "utf16", "plus-header", "both-headers", "u2028", "formfeed", "space",
        "quote", "tab", "accent"])
async def test_a_key_cannot_be_hidden(tmp_path, files):
    d = branch(tmp_path, files)
    [f] = by_id(await pr(d), "repo.secret_in_code")
    path = next(p for p in files if p.endswith(".ts"))
    content = files[path]
    text = content.decode("utf-16") if content.startswith(b"\xff\xfe") else content.decode()
    assert f["pr_path"] == path
    assert f["pr_line"] == next(n for n, line in enumerate(text.split("\n"), 1) if STRIPE_LIVE in line)


def test_line_numbers_and_both_sides():
    diff = parse_diff(b"--- a/x.py\t\n+++ b/x.py\t\n@@ -3,2 +3 @@ def f():\n-old 1\n-old 2\n+new\n\\ No newline at end of file\n"
                      b"--- a/gone.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-bye\n")
    assert diff.added == {"x.py": [(3, "new")]}
    assert diff.removed == {"x.py": [(3, "old 1"), (4, "old 2")], "gone.py": [(1, "bye")]}


async def test_key_added_then_deleted_inside_the_pr_is_reported(tmp_path):
    d = branch(tmp_path, {"a.ts": LINE})
    commit(d, {"a.ts": b"const k = process.env.KEY;\n"})
    report = await pr(d)
    [f] = by_id(report, "repo.secret_in_history")
    assert f["severity"] == "critical" and f["location"].startswith("a.ts @ ")
    assert STRIPE_LIVE not in json.dumps(report)


async def test_moving_a_file_blames_nobody(tmp_path):
    env = "const k = import.meta.env.VITE_OPENAI_API_KEY;\n"
    d = branch(tmp_path, {"new/a.ts": LINE + env.encode(), "old/a.ts": None}, base={"old/a.ts": LINE.decode() + env})
    assert (await pr(d))["findings"] == []


async def test_compares_with_the_merge_base_not_with_the_tip_of_main(tmp_path):
    d = branch(tmp_path, {"b.ts": b"ok\n"}, base={"a.ts": LINE.decode()})
    git(d, "checkout", "-q", "main")
    commit(d, {"a.ts": b"clean\n"})  # main moved on: the PR still has the old line, but didn't add it
    git(d, "checkout", "-q", "feature")
    assert (await pr(d))["findings"] == []


def rsa(seed: str) -> str:
    return fake("-----BEGIN RSA ", "PRIVATE KEY-----\n") + seed * 16 + "\n-----END RSA PRIVATE KEY-----\n"


async def test_a_second_private_key_is_not_mistaken_for_the_first(tmp_path):
    d = branch(tmp_path, {"b.pem": rsa("Xy9z").encode()}, base={"a.pem": rsa("Ab1c")})
    report = await pr(d)
    [f] = by_id(report, "repo.secret_in_code")
    assert f["location"] == "b.pem:1" and "Xy9z" not in json.dumps(report)


async def test_history_tells_private_keys_apart_too(tmp_path):
    d = make_repo(tmp_path, [{"a.pem": rsa("Ab1c"), "b.pem": rsa("Xy9z")}, {"a.pem": None}])
    report = await scan_local(str(d), registry=FakeRegistry())
    assert ids(report).count("repo.secret_in_code") == 1 and ids(report).count("repo.secret_in_history") == 1


async def test_history_survives_a_huge_line(tmp_path):
    d = make_repo(tmp_path, [{"a.ts": LINE.decode()}, {"a.ts": None, "big.json": "x" * (5 * 2**20) + "\n"}])
    assert "repo.secret_in_history" in ids(await scan_local(str(d), registry=FakeRegistry()))


async def test_history_reads_what_a_merge_commit_added(tmp_path):
    d = make_repo(tmp_path, [{"a.txt": "1\n"}])
    git(d, "checkout", "-q", "-b", "side")
    commit(d, {"b.txt": b"2\n"})
    git(d, "checkout", "-q", "main")
    commit(d, {"c.txt": b"3\n"})
    git(d, "merge", "-q", "--no-commit", "--no-ff", "side")
    commit(d, {"evil.ts": LINE})  # concludes the merge, with an extra file in it
    assert len(git(d, "log", "-1", "--format=%P").split()) == 2
    commit(d, {"evil.ts": None})
    assert "repo.secret_in_history" in ids(await scan_local(str(d), registry=FakeRegistry()))


async def test_partial_history_is_never_an_all_clear(tmp_path, monkeypatch):
    monkeypatch.setattr("vibeaudit.repo.history.MAX_COMMITS", 1)
    d = make_repo(tmp_path, [{"a.ts": "1\n"}, {"a.ts": "2\n"}])
    report = await scan_local(str(d), registry=FakeRegistry())
    assert "No secrets found in git history" not in report["passed"]
    assert any("only its most recent part" in n for n in report["notes"])


async def test_cancelled_scan_does_not_leave_git_running(tmp_path):
    d = make_repo(tmp_path, [{"a.ts": "1\n" * 1000}])
    lines = Repo(str(d / ".git")).added_lines(max_commits=10, max_bytes=10**6)
    await anext(lines)
    await lines.aclose()
    out = subprocess.run(["ps", "-eo", "args"], capture_output=True, text=True).stdout
    assert not [line for line in out.splitlines() if str(d) in line and " log " in line]


async def test_subfolder_worktree_and_wrong_paths(tmp_path):
    d = make_repo(tmp_path, [{"src/a.ts": "1\n"}])
    git(d, "worktree", "add", "-q", str(tmp_path / "wt"), "-b", "wt")
    for path in (d / "src", tmp_path / "wt"):
        assert find_git_dir(str(path))
        assert (await scan_local(str(path), registry=FakeRegistry()))["coverage"]["files_in_repo"] == 1
    with pytest.raises(Exception, match="doesn't exist"):
        await scan_local(str(tmp_path / "nope"))


async def test_uncommitted_changes_are_mentioned(tmp_path):
    d = make_repo(tmp_path, [{"a.ts": "1\n"}])
    (d / "a.ts").write_text(LINE.decode())
    assert any("haven't committed" in n for n in (await scan_local(str(d), registry=FakeRegistry()))["notes"])


async def test_a_diff_driver_set_up_in_the_checkout_is_not_run(tmp_path):
    d = branch(tmp_path, {".gitattributes": b"*.ts diff=evil\n", "a.ts": LINE})
    for key in ("diff.evil.textconv", "diff.evil.command"):
        git(d, "config", key, f"touch {tmp_path}/PWNED; echo")
    assert by_id(await pr(d), "repo.secret_in_code") and not (tmp_path / "PWNED").exists()


async def test_repositories_that_are_too_big_are_refused_after_cloning(tmp_path, monkeypatch):
    async def fake_clone(url, dest):
        git(tmp_path, "clone", "-q", "--bare", str(make_repo(tmp_path, [{"a": "1"}])), dest)

    async def no_meta(*args):
        return None

    monkeypatch.setattr("vibeaudit.repo.scanner.clone", fake_clone)
    monkeypatch.setattr("vibeaudit.repo.scanner.repo_metadata", no_meta)
    monkeypatch.setattr("vibeaudit.repo.scanner.MAX_CLONE_BYTES", 10)
    with pytest.raises(ScanError, match="too large"):
        await scan_repo("https://github.com/a/b")
