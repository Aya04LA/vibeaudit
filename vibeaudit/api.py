"""HTTP API: `uvicorn vibeaudit.api:app`.

Abuse controls (in-memory, so per-process; move to Redis when you run more
than one instance):
- per-client rate limit, so one person can't burn your compute;
- per-target cooldown that serves the cached report, so nobody can use this
  service to hammer a third-party site;
- a global concurrency cap, because each scan may launch a browser.
"""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from . import __version__
from .repo.git import parse_github_url
from .repo.scanner import scan_repo
from .scanner import ScanError, normalize_url, scan

SCANS_PER_CLIENT = 5
CLIENT_WINDOW_S = 600
TARGET_COOLDOWN_S = 300
MAX_CONCURRENT_SCANS = 3
MAX_CONCURRENT_REPO_SCANS = 2  # clones are disk- and CPU-heavy
SCAN_TIMEOUT_S = 90
REPO_SCAN_TIMEOUT_S = 300

app = FastAPI(title="VibeAudit", version=__version__)

_client_hits: dict[str, deque[float]] = defaultdict(deque)
_target_cache: dict[str, tuple[float, dict]] = {}
_target_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
_scan_slots = asyncio.Semaphore(MAX_CONCURRENT_SCANS)
_repo_slots = asyncio.Semaphore(MAX_CONCURRENT_REPO_SCANS)


class ScanRequest(BaseModel):
    url: str = Field(..., max_length=2048, examples=["https://example.com"])


def _rate_limit(client_id: str) -> None:
    now = time.monotonic()
    hits = _client_hits[client_id]
    while hits and now - hits[0] > CLIENT_WINDOW_S:
        hits.popleft()
    if len(hits) >= SCANS_PER_CLIENT:
        retry = int(CLIENT_WINDOW_S - (now - hits[0])) + 1
        raise HTTPException(429, "Scan limit reached, try again later", headers={"Retry-After": str(retry)})
    hits.append(now)


@app.get("/health")
async def health() -> dict:
    return {"ok": True, "version": __version__}


@app.post("/api/scan")
async def scan_endpoint(body: ScanRequest, request: Request) -> dict:
    url = normalize_url(body.url)
    target = (urlsplit(url).hostname or "").lower()
    if not target:
        raise HTTPException(422, "Invalid URL")

    # Serialize scans of the same host so concurrent requests share one scan.
    async with _target_locks[target]:
        cached = _target_cache.get(target)
        if cached and time.monotonic() - cached[0] < TARGET_COOLDOWN_S:
            return {**cached[1], "cached": True}

        _rate_limit(request.client.host if request.client else "unknown")
        try:
            async with _scan_slots:
                report = await asyncio.wait_for(scan(url), timeout=SCAN_TIMEOUT_S)
        except ScanError as exc:
            raise HTTPException(422, str(exc)) from None
        except asyncio.TimeoutError:
            raise HTTPException(504, "Scan timed out") from None

        _target_cache[target] = (time.monotonic(), report)
        return {**report, "cached": False}


@app.post("/api/scan-repo")
async def scan_repo_endpoint(body: ScanRequest, request: Request) -> dict:
    parsed = parse_github_url(body.url)
    if not parsed:
        raise HTTPException(422, "Only public GitHub repositories are supported (https://github.com/owner/repo)")
    key = "repo:" + "/".join(parsed).lower()

    async with _target_locks[key]:
        cached = _target_cache.get(key)
        if cached and time.monotonic() - cached[0] < TARGET_COOLDOWN_S:
            return {**cached[1], "cached": True}

        _rate_limit(request.client.host if request.client else "unknown")
        try:
            async with _repo_slots:
                report = await asyncio.wait_for(scan_repo(body.url), timeout=REPO_SCAN_TIMEOUT_S)
        except ScanError as exc:
            raise HTTPException(422, str(exc)) from None
        except asyncio.TimeoutError:
            raise HTTPException(504, "Scan timed out") from None

        _target_cache[key] = (time.monotonic(), report)
        return {**report, "cached": False}
