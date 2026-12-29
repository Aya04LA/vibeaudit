"""HTTP API: rate limits, cache and input errors. Scans are faked."""

import asyncio

import httpx
import pytest

from vibeaudit import api


@pytest.fixture
def scans(monkeypatch):
    done = []

    async def fake_scan(url):
        done.append(url)
        return {"url": url}

    monkeypatch.setattr(api, "scan", fake_scan)
    monkeypatch.setattr(api, "scan_repo", fake_scan)
    for store in (api._client_hits, api._target_cache, api._target_locks):
        store.clear()
    return done


def client(ip="203.0.113.5"):
    return httpx.AsyncClient(transport=httpx.ASGITransport(api.app, client=(ip, 1)), base_url="http://x")


async def post(c, url, path="/api/scan", **headers):
    return await c.post(path, json={"url": url}, headers=headers)


@pytest.mark.parametrize("url", ["http://[bad", "http://x:99999", "http://", ""])
async def test_bad_urls_are_422(scans, url):
    async with client() as c:
        assert (await post(c, url)).status_code == 422
        assert (await post(c, url, "/api/scan-repo")).status_code == 422
    assert scans == []


async def test_each_page_gets_its_own_report_and_repeats_are_cached(scans):
    async with client() as c:
        a, b, again = [(await post(c, u)).json() for u in ("https://a.com/x", "https://a.com/y", "https://a.com/x")]
        assert a["url"].endswith("/x") and b["url"].endswith("/y") and again["cached"]
        assert len(scans) == 2
        await post(c, "https://a.com/z")
        assert (await post(c, "https://a.com/w")).status_code == 429  # nobody may use us to hammer a site


async def test_rate_limit_per_client(scans):
    async with client() as c, client("203.0.113.6") as other:
        for i in range(api.SCANS_PER_CLIENT):
            assert (await post(c, f"https://s{i}.com")).status_code == 200
        blocked = await post(c, "https://more.com", **{"X-Forwarded-For": "1.2.3.4"})  # spoofing doesn't help
        assert blocked.status_code == 429 and int(blocked.headers["retry-after"]) > 0
        assert (await post(other, "https://more.com")).status_code == 200


async def test_visitors_behind_our_own_proxy_are_told_apart(scans, monkeypatch):
    monkeypatch.setattr(api, "TRUSTED_PROXIES", 1)
    async with client() as c:
        for i in range(api.SCANS_PER_CLIENT):
            await post(c, f"https://s{i}.com", **{"X-Forwarded-For": f"9.9.9.{i}, 1.1.1.1"})  # first part is the visitor's own claim
        assert (await post(c, "https://more.com", **{"X-Forwarded-For": "1.1.1.1"})).status_code == 429
        assert (await post(c, "https://more.com", **{"X-Forwarded-For": "2.2.2.2"})).status_code == 200


async def test_expired_entries_are_forgotten(scans, monkeypatch):
    async with client() as c:
        await post(c, "https://a.com")
        monkeypatch.setattr(api, "TARGET_COOLDOWN_S", 0)
        monkeypatch.setattr(api, "CLIENT_WINDOW_S", -1)
        api._forget_old()
    assert not api._target_cache and not api._client_hits and not api._target_locks


async def test_only_a_few_scans_run_at_the_same_time(scans, monkeypatch):
    running, most = 0, 0

    async def slow(url):
        nonlocal running, most
        running += 1
        most = max(most, running)
        await asyncio.sleep(0.02)
        running -= 1
        return {}

    monkeypatch.setattr(api, "scan", slow)
    async with client() as c:
        await asyncio.gather(*(post(c, f"https://s{i}.com") for i in range(api.SCANS_PER_CLIENT)))
    assert most == api.MAX_CONCURRENT_SCANS
