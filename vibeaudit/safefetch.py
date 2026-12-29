"""HTTP client that can only reach public addresses.

The guard lives in the network backend (`SafeBackend.connect_tcp`), not in a
pre-flight check, so it applies to every connection httpx opens: the first
request, every redirect hop, and keep-alive reconnects. TLS still uses the
original hostname for SNI and certificate verification, because httpcore passes
the origin host to `start_tls` separately from the address we connect to.
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpcore
import httpx

from . import __version__, netguard
from .netguard import BlockedTarget

USER_AGENT = f"VibeAudit/{__version__} (passive security scan; reads only public content)"
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_TIMEOUT = httpx.Timeout(10.0, connect=5.0)


class SafeBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, allow_private: bool = False) -> None:
        self._inner = httpcore.AnyIOBackend()
        self._allow_private = allow_private

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        ips = await netguard.resolve_public(host, port, allow_private=self._allow_private)
        last_exc: Exception | None = None
        for ip in ips:
            try:
                return await self._inner.connect_tcp(
                    ip, port, timeout=timeout, local_address=local_address, socket_options=socket_options
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last_exc = exc
        assert last_exc is not None
        raise last_exc

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise BlockedTarget("Unix sockets are not allowed")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


@dataclass
class FetchResult:
    url: str  # URL originally requested
    final_url: str  # URL after redirects
    status: int
    headers: httpx.Headers
    body: bytes
    truncated: bool = False
    redirects: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";", 1)[0].strip().lower()


def _make_client(*, verify: bool, allow_private: bool) -> httpx.AsyncClient:
    if verify:
        ctx = httpx.create_ssl_context()
    else:
        # Only used to keep analysing a site whose certificate is already broken
        # (that breakage is reported as its own finding).
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    transport = httpx.AsyncHTTPTransport(verify=ctx, trust_env=False)
    # httpx doesn't expose the network backend, so swap in a pool that uses ours.
    # Fail loudly if httpx internals ever change shape rather than silently
    # running without the guard.
    if not isinstance(getattr(transport, "_pool", None), httpcore.AsyncConnectionPool):
        raise RuntimeError("Unsupported httpx version: cannot install SSRF-safe backend")
    transport._pool = httpcore.AsyncConnectionPool(
        ssl_context=ctx,
        max_connections=20,
        network_backend=SafeBackend(allow_private=allow_private),
    )
    return httpx.AsyncClient(
        transport=transport,
        # trust_env=False: an HTTP(S)_PROXY env var would make the *proxy* resolve
        # hostnames, bypassing our backend entirely.
        trust_env=False,
        follow_redirects=False,
        timeout=DEFAULT_TIMEOUT,
        headers={"User-Agent": USER_AGENT},
    )


class SafeClient:
    """Async HTTP client for scanning. Use as `async with SafeClient() as c:`."""

    def __init__(self, *, allow_private: bool = False, verify_tls: bool = True) -> None:
        self.allow_private = allow_private
        self.verify_tls = verify_tls
        self._client = _make_client(verify=verify_tls, allow_private=allow_private)

    async def __aenter__(self) -> "SafeClient":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        max_bytes: int = DEFAULT_MAX_BYTES,
        follow_redirects: bool = True,
        max_redirects: int = 5,
    ) -> FetchResult:
        original = url
        redirects: list[str] = []
        while True:
            netguard.check_url(url, allow_private=self.allow_private)
            async with self._client.stream(method, url, headers=headers, content=content) as resp:
                if follow_redirects and resp.is_redirect and "location" in resp.headers:
                    if len(redirects) >= max_redirects:
                        raise httpx.TooManyRedirects(f"More than {max_redirects} redirects", request=resp.request)
                    redirects.append(url)
                    url = urljoin(url, resp.headers["location"])
                    if resp.status_code in (301, 302, 303):
                        method, content = "GET", None
                    continue

                chunks: list[bytes] = []
                size = 0
                truncated = False
                async for chunk in resp.aiter_bytes():
                    chunks.append(chunk)
                    size += len(chunk)
                    if size >= max_bytes:
                        truncated = True
                        break
                body = b"".join(chunks)[:max_bytes]
                return FetchResult(
                    url=original,
                    final_url=str(resp.url),
                    status=resp.status_code,
                    headers=resp.headers,
                    body=body,
                    truncated=truncated,
                    redirects=redirects,
                )
