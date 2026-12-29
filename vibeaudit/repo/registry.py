"""Package registry + OSV lookups. Swappable so tests run without the network."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote

import httpx

from ..netguard import BlockedTarget
from ..safefetch import SafeClient

MAX_PACKUMENT_BYTES = 8 * 1024 * 1024
OSV_BATCH = 1000


@dataclass
class PackageInfo:
    created: datetime | None = None  # None = unknown (treated as established)
    weekly_downloads: int | None = None
    install_script: bool = False


@dataclass
class Vuln:
    id: str
    summary: str
    severity: str  # critical/high/medium/low
    fixed: list[str]


class LookupFailed(Exception):
    """Registry didn't answer; never report 'package doesn't exist' on this."""


def _parse_time(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


_GHSA_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}


class Registry:
    def __init__(self, client: SafeClient, concurrency: int = 8) -> None:
        self.client = client
        self._sem = asyncio.Semaphore(concurrency)

    async def _get(self, url: str, max_bytes: int = 2 * 1024 * 1024, **kw):
        async with self._sem:
            try:
                return await self.client.fetch(url, max_bytes=max_bytes, **kw)
            except (httpx.HTTPError, BlockedTarget) as exc:
                raise LookupFailed(str(exc)) from None

    @staticmethod
    def _json(body: bytes) -> dict:
        try:
            doc = json.loads(body)
        except ValueError:
            doc = None
        if not isinstance(doc, dict):  # e.g. a proxy's login page with status 200
            raise LookupFailed("unreadable answer")
        return doc

    async def npm(self, name: str) -> PackageInfo | None:
        """None if the package doesn't exist."""
        res = await self._get(f"https://registry.npmjs.org/{quote(name, safe='@')}", max_bytes=MAX_PACKUMENT_BYTES)
        if res.status == 404:
            return None
        if res.status != 200:
            raise LookupFailed(f"npm returned {res.status}")
        info = PackageInfo()
        if not res.truncated:  # a packument this big belongs to a long-established package
            doc = self._json(res.body)
            info.created = _parse_time(doc.get("time", {}).get("created"))
            latest = doc.get("dist-tags", {}).get("latest")
            scripts = doc.get("versions", {}).get(latest, {}).get("scripts", {}) if latest else {}
            info.install_script = any(k in scripts for k in ("preinstall", "install", "postinstall"))
        try:
            dl = await self._get(f"https://api.npmjs.org/downloads/point/last-week/{quote(name, safe='@/')}")
            if dl.status == 200:
                info.weekly_downloads = self._json(dl.body).get("downloads")
        except LookupFailed:
            pass
        return info

    async def pypi(self, name: str) -> PackageInfo | None:
        res = await self._get(f"https://pypi.org/pypi/{quote(name)}/json", max_bytes=MAX_PACKUMENT_BYTES)
        if res.status == 404:
            return None
        if res.status != 200:
            raise LookupFailed(f"PyPI returned {res.status}")
        info = PackageInfo()
        if not res.truncated:
            doc = self._json(res.body)
            times = [
                t for files in doc.get("releases", {}).values() for f in files
                if (t := _parse_time(f.get("upload_time_iso_8601")))
            ]
            info.created = min(times) if times else None
        return info

    async def osv(self, queries: list[tuple[str, str, str]]) -> dict[tuple[str, str, str], list[str]]:
        """(ecosystem, name, version) -> vulnerability IDs."""
        out: dict[tuple[str, str, str], list[str]] = {}
        for i in range(0, len(queries), OSV_BATCH):
            batch = queries[i : i + OSV_BATCH]
            body = json.dumps({"queries": [
                {"package": {"ecosystem": eco, "name": name}, "version": ver} for eco, name, ver in batch
            ]}).encode()
            res = await self._get("https://api.osv.dev/v1/querybatch", method="POST", content=body,
                                  headers={"Content-Type": "application/json"}, max_bytes=16 * 1024 * 1024)
            if res.status != 200:
                raise LookupFailed(f"OSV returned {res.status}")
            for q, result in zip(batch, self._json(res.body).get("results", [])):
                ids = [v["id"] for v in result.get("vulns", [])]
                if ids:
                    out[q] = ids
        return out

    async def vuln(self, vuln_id: str, ecosystem: str, name: str) -> Vuln:
        res = await self._get(f"https://api.osv.dev/v1/vulns/{quote(vuln_id)}")
        doc = self._json(res.body) if res.status == 200 else {}
        sev = _GHSA_SEVERITY.get(str(doc.get("database_specific", {}).get("severity", "")).upper(), "medium")
        fixed = []
        for aff in doc.get("affected", []):
            pkg = aff.get("package", {})
            if pkg.get("ecosystem") != ecosystem or pkg.get("name", "").lower() != name.lower():
                continue
            for rng in aff.get("ranges", []):
                if rng.get("type") == "GIT":  # commit hashes, not versions anyone can install
                    continue
                fixed += [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
        summary = doc.get("summary") or (doc.get("details") or "")[:200] or vuln_id
        return Vuln(vuln_id, summary, sev, fixed)
