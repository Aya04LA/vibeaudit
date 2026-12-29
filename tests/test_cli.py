"""What people meet first: the terminal output, wrong arguments and the GitHub Action's own steps."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from vibeaudit import __version__, cli

from .conftest import STRIPE_LIVE
from .test_repo import FakeRegistry, git, make_repo

ROOT = Path(__file__).parent.parent


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr("vibeaudit.repo.scanner.Registry", lambda client: FakeRegistry())


@pytest.fixture
def leaky(tmp_path):
    other = STRIPE_LIVE[:-4] + "zZ9q"
    return make_repo(tmp_path, [{"a.ts": f'"{STRIPE_LIVE}"\n"{other}"\n'}])


def test_a_folder_works_as_the_only_argument(leaky, monkeypatch, capsys):
    monkeypatch.chdir(leaky)
    assert cli.main(["."]) == 0
    out = capsys.readouterr().out
    assert "Fix first: 2 critical." in out and "why:" in out and "same as number 1" in out
    assert STRIPE_LIVE not in out


def test_fail_on_for_scans(leaky):
    assert cli.main([str(leaky), "--fail-on", "critical"]) == 1


@pytest.mark.parametrize("argv,text", [
    (["--local", "/no/such/folder"], "doesn't exist"),
    (["http://[bad"], "Invalid URL"),
    ([".", "--out", "/no/such/folder/x.json"], "Can't write"),
])
def test_mistakes_get_one_clear_line(argv, text, capsys):
    assert cli.main(argv) == 2
    err = capsys.readouterr().err
    assert text in err and "Traceback" not in err


def test_ctrl_c(leaky, monkeypatch, capsys):
    def stop(*args, **kw):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "scan_local", stop)
    assert cli.main([str(leaky)]) == 130 and "Cancelled" in capsys.readouterr().err


def test_version_is_the_same_everywhere(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert __version__ in capsys.readouterr().out
    assert f'version = "{__version__}"' in (ROOT / "pyproject.toml").read_text()
    assert f"## {__version__}" in (ROOT / "CHANGELOG.md").read_text()


def test_json_stays_parseable_in_github_mode(leaky, monkeypatch, capsys):
    monkeypatch.setattr("vibeaudit.repo.registry.Registry", lambda client: FakeRegistry())
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    git(leaky, "commit", "-q", "--allow-empty", "-m", "x")
    git(leaky, "checkout", "-q", "-b", "f")
    (leaky / "b.ts").write_text("const url = import.meta.env.VITE_OPENAI_API_KEY\n")
    git(leaky, "add", "b.ts")
    git(leaky, "commit", "-q", "-m", "y")
    assert cli.main(["pr", "--repo", str(leaky), "--base", "main", "--json", "--github"]) == 1
    out = capsys.readouterr()
    assert json.loads(out.out)["findings"] and "::error" in out.err


def test_the_action_never_runs_python_files_from_the_pull_request(tmp_path):
    """The action runs inside the PR's checkout: a file there called httpx.py must stay a file."""
    steps = (ROOT / "action.yml").read_text().split("\n    - name: ")[1:]
    python_steps = [s for s in steps if "python -m" in s]
    assert len(python_steps) == 2 and all('PYTHONSAFEPATH: "1"' in s for s in python_steps)
    command = re.search(r"python -m vibeaudit", python_steps[-1])
    assert command

    d = make_repo(tmp_path, [{"README.md": "hi\n"}])
    git(d, "checkout", "-q", "-b", "f")
    for name in ("httpx.py", "pip.py", "json.py", "vibeaudit.py", "sitecustomize.py"):
        (d / name).write_text("open('PWNED', 'w').close()\n")
    git(d, "add", "-A")
    git(d, "commit", "-q", "-m", "evil")
    env = {**os.environ, "PYTHONSAFEPATH": "1"}
    run = subprocess.run([sys.executable, "-m", "vibeaudit", "pr", "--base", "main"], cwd=d, env=env, capture_output=True, text=True)
    assert run.returncode == 0 and "0 new issues" in run.stdout, run.stderr
    assert not (d / "PWNED").exists()
