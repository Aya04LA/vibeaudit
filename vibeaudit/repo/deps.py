"""Dependency checks: slopsquatting, typosquats, brand-new packages, known CVEs, lockfiles."""

from __future__ import annotations

import asyncio
import json
import posixpath
import re
import tomllib
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..findings import SEVERITIES, Finding, make
from .popular import closest_popular, is_popular
from .registry import LookupFailed, PackageInfo, Registry, Vuln

MAX_REGISTRY_LOOKUPS = 150
MAX_VULN_DETAILS = 60
MAX_VULN_FINDINGS = 25
NEW_PACKAGE_DAYS = 30
WEAK_DOWNLOADS = 1000
WEAK_AGE_DAYS = 90
OSV_UNAVAILABLE = "Vulnerability database (OSV) unavailable; dependency CVEs not checked."

LOOKUP_NOTE = "The package registry didn't answer for"
LOOKUPS_CAPPED = "Checked the first"

NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock")
PY_LOCKS = ("poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock")
REQ_LINE_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


@dataclass
class Deps:
    direct: dict[tuple[str, str], str] = field(default_factory=dict)  # (ecosystem, name) -> manifest path
    dev_only: set[tuple[str, str]] = field(default_factory=set)  # direct deps used only in development
    locked: dict[tuple[str, str, str], bool] = field(default_factory=dict)  # (eco, name, version) -> dev only
    findings: list[Finding] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    own: set[tuple[str, str]] = field(default_factory=set)  # packages this repository defines itself (workspaces)
    unread_locks: list[str] = field(default_factory=list)  # lockfiles whose versions we couldn't read


def _npm_target(name: str, spec: str) -> str | None:
    """Return the registry package a package.json entry installs, or None for non-registry specs."""
    spec = str(spec).strip()
    if spec.startswith("npm:"):  # alias: "foo": "npm:real-pkg@^1"
        target = spec[4:]
        return target.rsplit("@", 1)[0] if target.count("@") > (1 if target.startswith("@") else 0) else target
    if re.match(r"(file|link|workspace|portal|git|git\+\w+|github|gitlab|bitbucket|https?):", spec) or "/" in spec and not spec.startswith("@"):
        return None
    return name


def _parse_package_lock(text: str) -> dict[tuple[str, str, str], bool]:
    doc = json.loads(text)
    out = {}
    if "packages" in doc:  # lockfile v2/v3
        for path, meta in doc["packages"].items():
            if not path or "node_modules/" not in path or meta.get("link") or "version" not in meta:
                continue
            name = meta.get("name") or path.rsplit("node_modules/", 1)[1]
            out[("npm", name, meta["version"])] = bool(meta.get("dev"))
    else:  # v1
        def walk(deps):
            for name, meta in (deps or {}).items():
                if "version" in meta and not str(meta["version"]).startswith(("file:", "git")):
                    out[("npm", name, meta["version"])] = bool(meta.get("dev"))
                walk(meta.get("dependencies"))
        walk(doc.get("dependencies"))
    return out


def _parse_toml_lock(text: str) -> dict[tuple[str, str, str], bool]:
    doc = tomllib.loads(text)
    return {("PyPI", p["name"], p["version"]): False for p in doc.get("package", []) if "name" in p and "version" in p}


def _parse_pipfile_lock(text: str) -> dict[tuple[str, str, str], bool]:
    doc = json.loads(text)
    return {("PyPI", name, meta["version"].lstrip("=")): section == "develop"
            for section in ("develop", "default") for name, meta in doc.get(section, {}).items() if "version" in meta}


def _split_spec(spec: str) -> tuple[str, str]:
    """'@scope/name@1.2.3' -> ('@scope/name', '1.2.3')."""
    name, _, version = spec[1:].partition("@") if spec.startswith("@") else spec.partition("@")
    return ("@" + name if spec.startswith("@") else name), version


def _parse_yarn_lock(text: str) -> dict[tuple[str, str, str], bool]:
    """Yarn 1 and Yarn 2+ lockfiles."""
    out, name = {}, None
    for line in text.splitlines():
        if line and not line.startswith((" ", "#")):
            first = line.rstrip(":").split(",")[0].strip().strip('"')  # `"a@^1", a@^1.2:` or `"a@npm:^1":`
            name, wanted = _split_spec(first)
            if wanted.startswith("npm:") and re.search(r"[a-z]", wanted[4:]):  # alias: foo@npm:real@^1
                name = _split_spec(wanted[4:])[0] or name
            if name == "__metadata" or re.match(r"(workspace|file|link|portal|patch):", wanted):
                name = None
        elif name and (m := re.match(r"  version:? \"?([^\"\s]+)", line)):
            out["npm", name, m.group(1)] = False
    return out


def _parse_pnpm_lock(text: str) -> dict[tuple[str, str, str], bool]:
    """The keys of `packages:`: `/a/1.0.0`, `/a@1.0.0(peer@2)` or `a@1.0.0`, depending on the pnpm version."""
    out, inside, key = {}, False, None
    for line in text.splitlines():
        if line and not line.startswith(" "):
            inside = line.startswith("packages:")
        elif inside and (m := re.match(r"  ['\"]?/?((?:@[\w.-]+/)?[\w.-]+)[@/](\d[^\s'\":(_]*)", line)):
            key = ("npm", m.group(1), m.group(2))
            out[key] = False
        elif inside and key and re.match(r"    dev: true", line):
            out[key] = True
    return out


def _parse_bun_lock(text: str) -> dict[tuple[str, str, str], bool]:
    """bun.lock is JSON with trailing commas: "name": ["name@1.2.3", ...]."""
    packages = text[text.index('"packages"'):] if '"packages"' in text else ""
    out = {}
    for m in re.finditer(r'^\s+"[^"\n]+":\s*\["([^"\n]+)"', packages, re.M):
        name, version = _split_spec(m.group(1))
        if version[:1].isdigit():
            out["npm", name, version] = False
    return out


LOCK_PARSERS = {
    "package-lock.json": _parse_package_lock, "npm-shrinkwrap.json": _parse_package_lock,
    "yarn.lock": _parse_yarn_lock, "pnpm-lock.yaml": _parse_pnpm_lock, "bun.lock": _parse_bun_lock,
    "poetry.lock": _parse_toml_lock, "uv.lock": _parse_toml_lock, "pdm.lock": _parse_toml_lock,
    "Pipfile.lock": _parse_pipfile_lock,
}
REQUIREMENTS_RE = re.compile(r"(^|/)(requirements[\w.-]*|requirements/[\w.-]+)\.txt$")


def _parse_requirements(text: str) -> tuple[list[str], dict[str, str], int]:
    """Returns (names, pinned name->version, unpinned count)."""
    names, pinned, unpinned = [], {}, 0
    for raw in re.sub(r"\\\r?\n", " ", text).splitlines():  # pip-compile puts hashes on continuation lines
        line = re.split(r"(?:^|\s)#|\s--", raw, maxsplit=1)[0].strip()
        if not line or line.startswith("-") or "://" in line or line.startswith((".", "/")):
            continue
        line = line.split(";", 1)[0].strip()  # environment markers
        m = REQ_LINE_RE.match(line)
        if not m:
            continue
        name, spec = m.group(1), m.group(3).strip()
        names.append(name)
        exact = re.fullmatch(r"===?\s*([\w.!+-]+)", spec)
        if exact and "*" not in exact.group(1):
            pinned[name] = exact.group(1)
        else:
            unpinned += 1
    return names, pinned, unpinned


def parse(files: dict[str, str], all_paths: list[str]) -> Deps:
    deps = Deps()
    path_set = set(all_paths)

    def has_lock(manifest: str, locks: tuple[str, ...]) -> bool:
        """Lockfile next to the manifest or in any parent (monorepo workspaces lock at the root)."""
        d = posixpath.dirname(manifest)
        while True:
            if any((posixpath.join(d, lock) if d else lock) in path_set for lock in locks):
                return True
            if not d:
                return False
            d = posixpath.dirname(d)

    for path in sorted(files):
        if "node_modules/" in path:
            continue
        base = posixpath.basename(path)
        text = files[path].lstrip("\ufeff")
        try:
            if base == "package.json":
                doc = json.loads(text)
                if isinstance(doc.get("name"), str):
                    deps.own.add(("npm", doc["name"]))
                prod = {**doc.get("dependencies", {}), **doc.get("optionalDependencies", {})}
                entries = {**doc.get("devDependencies", {}), **prod}
                if not isinstance(entries, dict) or not entries:
                    continue
                deps.manifests.append(path)
                for name, spec in entries.items():
                    target = _npm_target(name, spec)
                    if target:
                        deps.direct.setdefault(("npm", target), path)
                        if name not in prod:
                            deps.dev_only.add(("npm", target))
                # Published libraries deliberately don't commit lockfiles; apps should.
                is_library = not doc.get("private") and any(k in doc for k in ("exports", "main", "module", "files"))
                if not is_library and not has_lock(path, NPM_LOCKS):
                    deps.findings.append(make("repo.no_lockfile", location=path, path=path))
                    # No lockfile: exact versions in package.json are the best we have for OSV.
                    for name, spec in entries.items():
                        if re.fullmatch(r"\d+\.\d+\.\d+", str(spec)):
                            deps.locked[("npm", name, spec)] = name in doc.get("devDependencies", {})
            elif base in LOCK_PARSERS:
                found = LOCK_PARSERS[base](text)
                deps.locked.update(found)
                if not found and len(text) > 500:
                    deps.unread_locks.append(path)
            elif REQUIREMENTS_RE.search(path):
                names, pinned, unpinned = _parse_requirements(text)
                if not names:
                    continue
                deps.manifests.append(path)
                for n in names:
                    deps.direct.setdefault(("PyPI", n), path)
                for n, v in pinned.items():
                    deps.locked.setdefault(("PyPI", n, v), "dev" in base)
                if unpinned and not has_lock(path, PY_LOCKS):
                    deps.findings.append(make("repo.unpinned_python", location=path, path=path, count=unpinned))
            elif base == "pyproject.toml":
                doc = tomllib.loads(text)
                project = doc.get("project", {})
                if isinstance(project.get("name"), str):
                    deps.own.add(("PyPI", project["name"]))
                reqs = list(project.get("dependencies", []))
                for group in (*project.get("optional-dependencies", {}).values(), *doc.get("dependency-groups", {}).values()):
                    reqs += [q for q in group if isinstance(q, str)]
                poetry_tool = doc.get("tool", {}).get("poetry", {})
                poetry = {**poetry_tool.get("dependencies", {}), **poetry_tool.get("dev-dependencies", {})}
                for group in poetry_tool.get("group", {}).values():
                    poetry.update(group.get("dependencies", {}))
                poetry = {n: v for n, v in poetry.items() if not (isinstance(v, dict) and ("path" in v or "git" in v))}
                names = [m.group(1) for r in reqs if (m := REQ_LINE_RE.match(r.strip()))]
                names += [n for n in poetry if n.lower() != "python"]
                if names:
                    deps.manifests.append(path)
                for n in names:
                    deps.direct.setdefault(("PyPI", n), path)
        except (ValueError, tomllib.TOMLDecodeError, AttributeError, TypeError):
            if base in LOCK_PARSERS:
                deps.unread_locks.append(path)
            continue  # malformed manifest: skip rather than crash the scan
    deps.unread_locks += [p for p in all_paths if "node_modules/" not in p and p not in files
                          and posixpath.basename(p) in (*LOCK_PARSERS, "bun.lockb")]
    for key in deps.own:  # a workspace package isn't on the registry, and isn't meant to be
        deps.direct.pop(key, None)
    return deps


def _age_days(info: PackageInfo) -> int | None:
    if info.created is None:
        return None
    return (datetime.now(timezone.utc) - info.created).days


async def _check_package(registry: Registry, eco: str, name: str, manifest: str) -> list[Finding] | None:
    """None: the registry didn't answer, so nothing is known about this package."""
    try:
        info = await (registry.npm(name) if eco == "npm" else registry.pypi(name))
    except LookupFailed:
        return None
    reg_name = "npm" if eco == "npm" else "PyPI"
    popular = closest_popular(name, eco)
    if info is None:
        suggestion = f" (did you mean `{popular}`?)" if popular else ""
        return [make("dep.not_found", location=manifest, name=name, registry=reg_name, suggestion=suggestion,
                     evidence={"ecosystem": eco})]

    age = _age_days(info)
    weak_reasons = []
    if age is not None and age < WEAK_AGE_DAYS:
        weak_reasons.append(f"was first published {age} days ago")
    if info.weekly_downloads is not None and info.weekly_downloads < WEAK_DOWNLOADS:
        weak_reasons.append(f"has only {info.weekly_downloads} downloads a week")
    evidence = {"ecosystem": eco, "age_days": age, "weekly_downloads": info.weekly_downloads,
                "install_script": info.install_script}

    if popular and weak_reasons:
        return [make("dep.typosquat", location=manifest, name=name, popular=popular,
                     weak=" and ".join(weak_reasons), evidence=evidence)]
    if age is not None and age < NEW_PACKAGE_DAYS:
        f = make("dep.too_new", location=manifest, name=name, days=age, evidence=evidence)
        if info.install_script:
            f.severity = "high"
            f.explanation += " It also runs a script automatically when installed."
        return [f]
    return []


def _version_key(version: str) -> tuple:
    """Orders 9.0.1 < 10.0.0 and 2.0.0-rc.1 < 2.0.0. Good enough to pick an upgrade."""
    release, _, pre = version.lstrip("v").split("+", 1)[0].partition("-")
    numbers = tuple(int(n) for n in re.findall(r"\d+", release))
    return numbers + (0,) * (6 - len(numbers)), not (pre or re.search(r"\d(a|b|rc|dev)\d", release)), pre


def _downgrade(sev: str) -> str:
    return SEVERITIES[min(SEVERITIES.index(sev) + 1, SEVERITIES.index("low"))]


async def _check_vulns(registry: Registry, locked: dict[tuple[str, str, str], bool]) -> tuple[list[Finding], list[str]]:
    notes: list[str] = []
    try:
        hits = await registry.osv(list(locked))
    except LookupFailed:
        return [], [OSV_UNAVAILABLE]

    pairs = [(q, vid) for q, ids in hits.items() for vid in ids]
    unique = list(dict.fromkeys((vid, q[0], q[1]) for q, vid in pairs))[:MAX_VULN_DETAILS]
    details: dict[str, Vuln] = {}
    results = await asyncio.gather(*(registry.vuln(v, e, n) for v, e, n in unique), return_exceptions=True)
    for (vid, _, _), res in zip(unique, results):
        if isinstance(res, Vuln):
            details[vid] = res

    findings = []
    for (eco, name, version), ids in hits.items():
        vulns = [details[i] for i in ids if i in details] or [Vuln(i, i, "medium", []) for i in ids]
        worst = min((v.severity for v in vulns), key=SEVERITIES.index)
        dev = locked[(eco, name, version)]
        # The first release that fixes each problem and is newer than this one; then the newest of those.
        now = _version_key(version)
        fixed = sorted((min(newer, key=_version_key) for v in vulns
                        if (newer := [f for f in v.fixed if _version_key(f) > now])), key=_version_key)
        summary = "; ".join(f"{v.id}: {v.summary}" for v in vulns[:3])
        if len(vulns) > 3:
            summary += f"; and {len(vulns) - 3} more"
        if dev:
            summary += " (development dependency: not shipped to users, so lower risk)"
        f = make("dep.vulnerable", location=f"{name}@{version}", name=name, version=version, count=len(ids),
                 plural="y" if len(ids) == 1 else "ies", summary=summary,
                 fixed=f" to {fixed[-1]} or later" if fixed else " to the latest version",
                 evidence={"ecosystem": eco, "ids": ids, "dev": dev})
        f.severity = _downgrade(worst) if dev else worst
        findings.append(f)

    findings.sort(key=lambda f: SEVERITIES.index(f.severity))
    if len(findings) > MAX_VULN_FINDINGS:
        notes.append(f"{len(findings) - MAX_VULN_FINDINGS} more vulnerable dependencies not listed.")
        findings = findings[:MAX_VULN_FINDINGS]
    return findings, notes


async def check_packages(
    registry: Registry,
    direct: dict[tuple[str, str], str],
    locked: dict[tuple[str, str, str], bool],
) -> tuple[list[Finding], list[Finding], list[str]]:
    """Registry checks on `direct` deps and CVE checks on `locked` versions.

    Returns (package findings, vulnerability findings, notes). Used for whole
    repos and, with only the newly added packages, for pull requests.
    """
    notes: list[str] = []
    to_lookup = [(eco, name, m) for (eco, name), m in direct.items() if not is_popular(name, eco)]
    if len(to_lookup) > MAX_REGISTRY_LOOKUPS:
        notes.append(f"{LOOKUPS_CAPPED} {MAX_REGISTRY_LOOKUPS} of {len(to_lookup)} less-common dependencies.")
        to_lookup = to_lookup[:MAX_REGISTRY_LOOKUPS]

    pkg_results, (vuln_findings, vuln_notes) = await asyncio.gather(
        asyncio.gather(*(_check_package(registry, eco, name, m) for eco, name, m in to_lookup)),
        _check_vulns(registry, locked) if locked else asyncio.sleep(0, result=([], [])),
    )
    failed = sum(1 for fs in pkg_results if fs is None)
    if failed:
        notes.append(f"{LOOKUP_NOTE} {failed} package{'s' if failed != 1 else ''}, so fake or misspelled names may be missed.")
    return [f for fs in pkg_results for f in fs or []], vuln_findings, notes + vuln_notes


def unread_note(paths: list[str]) -> str:
    return f"Couldn't read the versions in {', '.join(paths[:3])}, so known vulnerabilities there weren't checked."


async def check(deps: Deps, registry: Registry) -> tuple[list[Finding], list[str], list[str]]:
    """Returns (findings, passed, notes)."""
    findings = list(deps.findings)
    pkg_findings, vuln_findings, notes = await check_packages(registry, deps.direct, deps.locked)
    findings += pkg_findings + vuln_findings

    passed = []
    unsure = any(n.startswith((LOOKUP_NOTE, LOOKUPS_CAPPED)) for n in notes)
    if deps.direct and not unsure and not any(f.id in ("dep.not_found", "dep.typosquat") for f in findings):
        passed.append(f"All {len(deps.direct)} dependencies exist on their registries (no slopsquatting)")
    if deps.locked and not vuln_findings and OSV_UNAVAILABLE not in notes and not deps.unread_locks:
        passed.append(f"No known vulnerabilities in {len(deps.locked)} locked dependency versions")
    if deps.unread_locks:
        notes.append(unread_note(deps.unread_locks))
    elif deps.manifests and not deps.locked:
        notes.append("No lockfile with exact versions found, so known-vulnerability (CVE) checks were limited.")
    return findings, passed, notes
