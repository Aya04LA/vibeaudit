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
import os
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
PAGES_PER_HOST = 3  # different pages of one site within the cooldown
MAX_CONCURRENT_SCANS = 3
MAX_CONCURRENT_REPO_SCANS = 2  # clones are disk- and CPU-heavy
SCAN_TIMEOUT_S = 90
REPO_SCAN_TIMEOUT_S = 300
# How many proxies of yours sit in front of this service. Without it, everyone behind a load
# balancer shares one address and one rate limit. Leave it at 0 when there's no proxy:
# visitors can write anything into X-Forwarded-For themselves.
TRUSTED_PROXIES = int(os.environ.get("VIBEAUDIT_TRUSTED_PROXIES", "0"))

app = FastAPI(title="VibeAudit", version=__version__)

_client_hits: dict[str, deque[float]] = defaultdict(deque)
_target_cache: dict[str, tuple[float, dict]] = {}
_target_locks: dict[str, asyncio.Lock] = {}
_scan_slots = asyncio.Semaphore(MAX_CONCURRENT_SCANS)
_repo_slots = asyncio.Semaphore(MAX_CONCURRENT_REPO_SCANS)


class ScanRequest(BaseModel):
    url: str = Field(..., max_length=2048, examples=["https://example.com"])


def _client_id(request: Request) -> str:
    if TRUSTED_PROXIES:
        hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
        if len(hops) >= TRUSTED_PROXIES:
            return hops[-TRUSTED_PROXIES]  # written by our own outermost proxy, not by the visitor
    return request.client.host if request.client else "unknown"


def _forget_old() -> None:
    """Drop what has expired, so memory doesn't grow with every site and visitor ever seen."""
    now = time.monotonic()
    for key in [k for k, (at, _) in _target_cache.items() if now - at >= TARGET_COOLDOWN_S]:
        del _target_cache[key]
    for key in [k for k, hits in _client_hits.items() if not hits or now - hits[-1] > CLIENT_WINDOW_S]:
        del _client_hits[key]
    for key in [k for k, lock in _target_locks.items() if not lock.locked() and k not in _target_cache]:
        del _target_locks[key]


def _rate_limit(client_id: str) -> None:
    now = time.monotonic()
    hits = _client_hits[client_id]
    while hits and now - hits[0] > CLIENT_WINDOW_S:
        hits.popleft()
    if len(hits) >= SCANS_PER_CLIENT:
        retry = int(CLIENT_WINDOW_S - (now - hits[0])) + 1
        raise HTTPException(429, "Scan limit reached, try again later", headers={"Retry-After": str(retry)})
    hits.append(now)


async def _scan_once(lock_key: str, cache_key: str, request: Request, slots: asyncio.Semaphore, timeout: int, run,
                     max_reports: int = 1) -> dict:
    """One scan of a target at a time, and none if there's a fresh report."""
    _forget_old()
    async with _target_locks.setdefault(lock_key, asyncio.Lock()):
        cached = _target_cache.get(cache_key)
        if cached and time.monotonic() - cached[0] < TARGET_COOLDOWN_S:
            return {**cached[1], "cached": True}
        if sum(k == lock_key or k.startswith(lock_key + " ") for k in _target_cache) >= max_reports:
            raise HTTPException(429, "This site was scanned several times just now, try again in a few minutes",
                                headers={"Retry-After": str(TARGET_COOLDOWN_S)})
        _rate_limit(_client_id(request))
        try:
            async with slots:
                report = await asyncio.wait_for(run(), timeout=timeout)
        except ScanError as exc:
            raise HTTPException(422, str(exc)) from None
        except asyncio.TimeoutError:
            raise HTTPException(504, "Scan timed out") from None
        _target_cache[cache_key] = (time.monotonic(), report)
        return {**report, "cached": False}


@app.get("/health")
async def health() -> dict:
    return {"ok": True, "version": __version__}


@app.post("/api/scan")
async def scan_endpoint(body: ScanRequest, request: Request) -> dict:
    try:
        url = normalize_url(body.url)
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except (ScanError, ValueError):
        raise HTTPException(422, "Invalid URL") from None
    if not host:
        raise HTTPException(422, "Invalid URL")
    page = f"{host} {parts.scheme}:{port or ''}{parts.path or '/'}?{parts.query}"
    return await _scan_once(host, page, request, _scan_slots, SCAN_TIMEOUT_S, lambda: scan(url), PAGES_PER_HOST)


@app.post("/api/scan-repo")
async def scan_repo_endpoint(body: ScanRequest, request: Request) -> dict:
    parsed = parse_github_url(body.url)
    if not parsed:
        raise HTTPException(422, "Only public GitHub repositories are supported (https://github.com/owner/repo)")
    key = "repo:" + "/".join(parsed).lower()
    return await _scan_once(key, key, request, _repo_slots, REPO_SCAN_TIMEOUT_S, lambda: scan_repo(body.url))
