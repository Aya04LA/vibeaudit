"""Manifests, lockfiles and registry lookups."""

import json

import httpx
import pytest

from vibeaudit.repo import deps
from vibeaudit.repo.popular import closest_popular, is_popular
from vibeaudit.repo.pr import scan_pr
from vibeaudit.repo.registry import LookupFailed, PackageInfo, Registry, Vuln
from vibeaudit.repo.scanner import scan_local
from vibeaudit.safefetch import FetchResult

from .test_repo import FakeRegistry, days_ago, git, ids, make_repo

PKG = json.dumps({"dependencies": {"left-pad": "^1.0.0"}})

YARN1 = '''# yarn lockfile v1


"@babel/core@^7.0.0", "@babel/core@^7.1.0":
  version "7.1.0"
  resolved "https://registry.yarnpkg.com/x"

lodash@^4.17.0:
  version "4.17.15"

alias@npm:real-name@^1.0.0:
  version "1.2.3"
'''
YARN2 = '''__metadata:
  version: 8

"lodash@npm:^4.17.0":
  version: 4.17.15
  resolution: "lodash@npm:4.17.15"

"app@workspace:.":
  version: 0.0.0-use.local
'''
PNPM = {
    5: "lockfileVersion: 5.4\npackages:\n\n  /@babel/core/7.1.0:\n    dev: true\n\n  /lodash/4.17.15:\n    dev: false\n",
    6: "lockfileVersion: '6.0'\npackages:\n\n  /@babel/core@7.1.0(x@1.0.0):\n    dev: true\n\n  /lodash@4.17.15:\n    dev: false\n",
    9: "lockfileVersion: '9.0'\npackages:\n\n  '@babel/core@7.1.0':\n    engines: {}\n\n  lodash@4.17.15:\n    engines: {}\n\nsnapshots:\n\n  other@1.0.0: {}\n",
}
BUN = '''{
  "lockfileVersion": 1,
  "workspaces": {"": {"name": "app"}},
  "packages": {
    "@babel/core": ["@babel/core@7.1.0", "", {}, "sha512-x"],
    "lodash": ["lodash@4.17.15", "", {}, "sha512-x"],
    "ui": ["ui@workspace:packages/ui"],
  },
}
'''


@pytest.mark.parametrize("name,text", [("yarn.lock", YARN1), ("yarn.lock", YARN2), ("bun.lock", BUN),
                                       *(("pnpm-lock.yaml", t) for t in PNPM.values())])
def test_js_lockfiles(name, text):
    locked = deps.parse({name: text}, [name]).locked
    assert ("npm", "lodash", "4.17.15") in locked
    if "@babel" in text:
        assert ("npm", "@babel/core", "7.1.0") in locked
    assert not {n for _, n, _ in locked} & {"app", "ui", "other", "alias", "__metadata"}


def test_python_lockfiles():
    pdm = '[[package]]\nname = "flask"\nversion = "2.0.0"\n'
    pipfile = json.dumps({"default": {"flask": {"version": "==2.0.0"}}, "develop": {"pytest": {"version": "==7.0.0"}}})
    assert set(deps.parse({"pdm.lock": pdm}, []).locked) == {("PyPI", "flask", "2.0.0")}
    assert deps.parse({"Pipfile.lock": pipfile}, []).locked == {("PyPI", "flask", "2.0.0"): False, ("PyPI", "pytest", "7.0.0"): True}


def test_requirements_formats():
    text = ("\ufeffflask==2.0.0 \\\n    --hash=sha256:aaa \\\n    --hash=sha256:bbb\nuvicorn[standard]>=0.30 ; python_version > '3'\n"
            "-r other.txt\ngit+https://x.y/z.git\n# note\n")
    parsed = deps.parse({"requirements/base.txt": text}, ["requirements/base.txt"])
    assert {n for _, n in parsed.direct} == {"flask", "uvicorn"}
    assert ("PyPI", "flask", "2.0.0") in parsed.locked


def test_pyproject_groups_are_read_and_the_project_itself_is_not_a_dependency():
    text = '''
[project]
name = "my-app"
dependencies = ["flask"]
[project.optional-dependencies]
all = ["my-app[x]", "rich"]
[dependency-groups]
dev = ["pytest", {include-group = "x"}]
[tool.poetry.group.lint.dependencies]
ruff = "*"
local = {path = "../local"}
'''
    assert {n for _, n in deps.parse({"pyproject.toml": text}, []).direct} == {"flask", "rich", "pytest", "ruff"}


def test_workspace_packages_are_not_looked_up():
    files = {"package.json": json.dumps({"dependencies": {"@acme/ui": "1.0.0", "react": "18"}}),
             "packages/ui/package.json": json.dumps({"name": "@acme/ui"})}
    assert set(deps.parse(files, list(files)).direct) == {("npm", "react")}


@pytest.mark.parametrize("path,text", [("yarn.lock", "garbage\n" * 100), ("package-lock.json", "{"), ("bun.lockb", None)])
async def test_an_unreadable_lockfile_is_said_out_loud(path, text):
    files = {"package.json": PKG} | ({path: text} if text else {})
    _, passed, notes = await deps.check(deps.parse(files, ["package.json", path]), FakeRegistry())
    assert any(path in n and "weren't checked" in n for n in notes)
    assert not any("vulnerab" in p for p in passed)


class DownRegistry(FakeRegistry):
    async def npm(self, name):
        raise LookupFailed("503")


async def test_a_registry_outage_is_not_an_all_clear(tmp_path):
    d = make_repo(tmp_path, [{"package.json": PKG}])
    report = await scan_local(str(d), registry=DownRegistry())
    assert not any("exist" in p for p in report["passed"])
    assert any("didn't answer for 1 package," in n for n in report["notes"])
    git(d, "checkout", "-q", "-b", "feature")
    (d / "package.json").write_text(json.dumps({"dependencies": {"left-pad": "^1.0.0", "newer": "1"}}))
    git(d, "commit", "-q", "-am", "x")
    pr = await scan_pr(str(d / ".git"), "main", "feature", registry=DownRegistry())
    assert any("didn't answer" in n for n in pr["notes"])


class Fetch:
    def __init__(self, status, body):
        self.status, self.body = status, body

    async def fetch(self, url, **kw):
        return FetchResult(url, url, self.status, httpx.Headers(), self.body)


@pytest.mark.parametrize("status,body", [(500, b""), (429, b"{}"), (403, b"{}"), (200, b"<html>login</html>"), (200, b"[]")])
@pytest.mark.parametrize("ecosystem", ["npm", "pypi"])
async def test_only_a_404_means_the_package_does_not_exist(status, body, ecosystem):
    with pytest.raises(LookupFailed):
        await getattr(Registry(Fetch(status, body)), ecosystem)("some-package-xyz")
    assert await getattr(Registry(Fetch(404, b"{}")), ecosystem)("some-package-xyz") is None


async def test_the_upgrade_suggested_is_the_newest_needed_not_the_last_in_the_alphabet():
    vulns = [Vuln("A", "a", "high", ["9.0.1", "10.0.2"]), Vuln("B", "b", "high", ["3.0.0", "9.1.0"])]
    lock = json.dumps({"packages": {"node_modules/x": {"version": "9.0.0"}}})
    registry = FakeRegistry(vulns={("npm", "x", "9.0.0"): vulns})
    findings, _, _ = await deps.check(deps.parse({"package-lock.json": lock}, []), registry)
    [f] = [f for f in findings if f.id == "dep.vulnerable"]
    assert "9.1.0" in f.fix and "10.0.2" not in f.fix


def test_typos_of_popular_packages():
    assert not is_popular("socket-io", "npm") and closest_popular("socket-io", "npm") == "socket.io"
    assert is_popular("Python_Dotenv", "pypi") and closest_popular("Python_Dotenv", "pypi") is None


async def test_unpopular_new_package_without_typo_is_only_new(tmp_path):
    d = make_repo(tmp_path, [{"package.json": PKG}])
    report = await scan_local(str(d), registry=FakeRegistry(npm={"left-pad": PackageInfo(days_ago(3), 5)}))
    assert "dep.too_new" in ids(report) and "dep.not_found" not in ids(report)


async def test_a_vulnerability_in_a_development_tool_counts_for_less():
    vulns = {("npm", "x", "1.0.0"): [Vuln("A", "a", "high", ["1.0.1"])]}
    for dev, severity in ((True, "medium"), (False, "high")):
        lock = json.dumps({"packages": {"node_modules/x": {"version": "1.0.0", "dev": dev}}})
        findings, _, _ = await deps.check(deps.parse({"package-lock.json": lock}, []), FakeRegistry(vulns=vulns))
        assert [f.severity for f in findings if f.id == "dep.vulnerable"] == [severity]
