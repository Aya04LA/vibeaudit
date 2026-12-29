"""Collect everything a normal visitor's browser would receive from a site.

Two passes:
1. Static: fetch the HTML, then the scripts it references (plus lazily-loaded
   chunks those scripts reference), without executing anything.
2. Rendered (optional): load the page in headless Chromium so single-page apps
   build their DOM. Every request Chromium makes is intercepted and re-issued
   through `SafeClient`, so the browser itself never opens a network connection
   and the SSRF guard applies to it too.
"""

from __future__ import annotations

import asyncio
import os
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from .netguard import BlockedTarget
from .safefetch import USER_AGENT, FetchResult, SafeClient
from .signatures import TRACKERS
from .sites import host_matches, host_of, is_first_party

MAX_SCRIPTS = 60
MAX_SCRIPT_BYTES = 5 * 1024 * 1024
MAX_TOTAL_SCRIPT_BYTES = 40 * 1024 * 1024
MAX_BROWSER_REQUESTS = 200
RENDER_TIMEOUT_S = 25
SETTLE_MS = 2500
BROWSER_TIMEOUT_S = 45  # the whole pass, whatever Chromium is stuck on
DEAD_PORT = 9  # "discard": nothing listens there

# Quoted relative/absolute paths ending in .js inside a JS bundle (lazy chunks).
_CHUNK_RE = re.compile(r"""["'`]((?:\.{1,2}/|/)?[\w\-./]{1,200}?\.m?js)["'`]""")


@dataclass
class Script:
    url: str  # "inline:<page url>#<n>" for inline scripts
    text: str
    first_party: bool


@dataclass
class Snapshot:
    target: str
    document: FetchResult
    site_host: str
    html_static: str
    html_rendered: str | None = None
    scripts: dict[str, Script] = field(default_factory=dict)
    request_urls: list[str] = field(default_factory=list)  # everything the page tried to load
    browser_cookies: list[dict] = field(default_factory=list)
    rendered: bool = False
    notes: list[str] = field(default_factory=list)
    _bytes: int = 0

    @property
    def html(self) -> str:
        return self.html_rendered or self.html_static

    def add_script(self, url: str, text: str, first_party: bool) -> bool:
        if url in self.scripts or len(self.scripts) >= MAX_SCRIPTS:
            return False
        if self._bytes + len(text) > MAX_TOTAL_SCRIPT_BYTES:
            return False
        self._bytes += len(text)
        self.scripts[url] = Script(url, text, first_party)
        return True


def _is_js(res: FetchResult) -> bool:
    ct = res.content_type
    return "javascript" in ct or ct in ("text/plain", "application/octet-stream", "")


def _script_refs(html: str, base_url: str) -> tuple[list[str], list[str]]:
    """Return (external script URLs, inline script bodies) from an HTML page."""
    soup = BeautifulSoup(html, "html.parser")
    external, inline = [], []
    for tag in soup.find_all("script"):
        src = tag.get("src")
        if src:
            external.append(_join(base_url, src))
        elif tag.string and tag.string.strip():
            inline.append(tag.string)
    for tag in soup.find_all("link", href=True):
        rel = {r.lower() for r in (tag.get("rel") or [])}
        if "modulepreload" in rel or ("preload" in rel and tag.get("as") == "script"):
            external.append(_join(base_url, tag["href"]))
    return [u for u in external if u], inline


def _join(base: str, ref: str) -> str:
    try:
        url = urljoin(base, ref)
        urlsplit(url).port  # raises on `http://[bad` and `http://x:99999`
        return url
    except ValueError:
        return ""


def _chunk_refs(js: str, script_url: str) -> list[str]:
    origin = "{0.scheme}://{0.netloc}".format(urlsplit(script_url))
    out = []
    for m in _CHUNK_RE.finditer(js):
        path = m.group(1)
        if path.startswith("static/chunks/"):  # Next.js build manifest paths
            url = urljoin(origin, "/_next/" + path)
        elif path.startswith(("./", "../", "/")):
            url = urljoin(script_url, path)
        else:
            continue
        if url.startswith(origin):
            out.append(url)
    return out


def _add_inline(snap: Snapshot, html: str, page_url: str, label: str) -> None:
    _, inline = _script_refs(html, page_url)
    for i, body in enumerate(inline):
        snap.add_script(f"inline:{label}:{page_url}#{i}", body, True)


async def _fetch_script(client: SafeClient, url: str) -> FetchResult | None:
    try:
        res = await client.fetch(url, max_bytes=MAX_SCRIPT_BYTES)
    except (httpx.HTTPError, BlockedTarget):
        return None
    if res.status != 200 or not _is_js(res):
        return None
    return res


async def collect_static(snap: Snapshot, client: SafeClient) -> None:
    page_url = snap.document.final_url
    external, _ = _script_refs(snap.html_static, page_url)
    _add_inline(snap, snap.html_static, page_url, "static")

    for url in external:
        if url not in snap.request_urls:
            snap.request_urls.append(url)

    # Breadth-first over first-party scripts and the chunks they reference.
    queue = [u for u in external if is_first_party(u, snap.site_host)]
    seen: set[str] = set()
    depth = 0
    while queue and depth < 3 and len(snap.scripts) < MAX_SCRIPTS:
        batch = [u for u in dict.fromkeys(queue) if u not in seen][: MAX_SCRIPTS - len(snap.scripts)]
        seen.update(batch)
        results = await asyncio.gather(*(_fetch_script(client, u) for u in batch))
        queue = []
        for url, res in zip(batch, results):
            if res is None:
                continue
            if snap.add_script(url, res.text, True):
                queue.extend(u for u in _chunk_refs(res.text, url) if u not in seen)
        depth += 1


# --- Headless browser pass ---------------------------------------------------------

_DROP_REQ_HEADERS = {"host", "content-length", "connection", "accept-encoding"}
_DROP_RESP_HEADERS = {"content-encoding", "content-length", "transfer-encoding", "connection"}


async def collect_rendered(snap: Snapshot, client: SafeClient) -> None:
    try:
        await asyncio.wait_for(_render(snap, client), timeout=BROWSER_TIMEOUT_S)
    except asyncio.TimeoutError:
        snap.notes.append("The browser took too long on this page; analysed static HTML only.")


async def _render(snap: Snapshot, client: SafeClient) -> None:
    try:
        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import TimeoutError as PlaywrightTimeout
        from playwright.async_api import async_playwright
    except ImportError:
        snap.notes.append("Headless browser not installed; analysed static HTML only.")
        return

    count = 0

    async def handle(route):
        nonlocal count
        req = route.request
        url = req.url
        if not url.startswith(("http://", "https://")):
            await route.abort()
            return
        if url not in snap.request_urls:
            snap.request_urls.append(url)
        count += 1
        # Don't actually send analytics/ads beacons or any non-GET request: we
        # only need to know the page *tried*, and we shouldn't write to the
        # site's backend or pollute its analytics.
        if (
            count > MAX_BROWSER_REQUESTS
            or req.method not in ("GET", "HEAD")
            or req.resource_type in ("image", "media", "font")
            or host_matches(host_of(url), TRACKERS)
        ):
            await route.abort()
            return
        headers = {k: v for k, v in req.headers.items() if k.lower() not in _DROP_REQ_HEADERS}
        try:
            res = await client.fetch(
                url, method=req.method, headers=headers, follow_redirects=False, max_bytes=MAX_SCRIPT_BYTES
            )
        except BlockedTarget:
            snap.notes.append(f"Blocked request to non-public address: {host_of(url)}")
            await route.abort("blockedbyclient")
            return
        except httpx.HTTPError:
            await route.abort()
            return
        resp_headers: dict[str, str] = {}
        for k, v in res.headers.multi_items():
            k = k.lower()
            if k in _DROP_RESP_HEADERS:
                continue
            # Chromium hangs on "\n" in a header, except in set-cookie, which can't be joined with commas.
            sep = "\n" if k == "set-cookie" else ", "
            resp_headers[k] = f"{resp_headers[k]}{sep}{v}" if k in resp_headers else v
        if req.resource_type == "script" and res.status == 200:
            snap.add_script(url, res.text, is_first_party(url, snap.site_host))
        await route.fulfill(status=res.status, headers=resp_headers, body=res.body)

    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(
                executable_path=os.environ.get("VIBEAUDIT_CHROMIUM") or None,  # use a Chromium that's already there
                args=["--dns-prefetch-disable", "--disable-background-networking", "--no-pings",
                      # WebRTC doesn't go through page routing. Allow it only through a proxy, and give
                      # the browser a proxy that isn't there: nothing can leave except through us.
                      # (Full Chrome and the headless shell each read their own spelling of this switch.)
                      "--webrtc-ip-handling-policy=disable_non_proxied_udp",
                      "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                      f"--proxy-server=http://127.0.0.1:{DEAD_PORT}", "--proxy-bypass-list=<-loopback>"]
            )
            try:
                context = await browser.new_context(
                    service_workers="block",  # SW requests would bypass page routing
                    accept_downloads=False,
                    user_agent=USER_AGENT,
                )
                await context.route("**/*", handle)
                # Mocked WebSockets never connect to a server unless we call
                # connect_to_server(), so this blocks them all.
                await context.route_web_socket("**/*", lambda ws: None)
                page = await context.new_page()
                page.on("dialog", lambda d: asyncio.ensure_future(d.dismiss()))
                try:
                    await page.goto(snap.document.final_url, wait_until="load", timeout=RENDER_TIMEOUT_S * 1000)
                except PlaywrightTimeout:
                    # Slow third-party assets often stall 'load'; the DOM we
                    # have by now is still worth analysing.
                    snap.notes.append("Page did not finish loading in time; analysed what had rendered.")
                await page.wait_for_timeout(SETTLE_MS)
                snap.html_rendered = await page.content()
                snap.browser_cookies = await context.cookies()
                snap.rendered = True
            finally:
                await browser.close()
    except PlaywrightError as exc:
        msg = str(exc).splitlines()[0]
        snap.notes.append(f"Browser rendering failed ({msg}); analysed static HTML only.")
        return

    _add_inline(snap, snap.html_rendered, snap.document.final_url, "rendered")
