"""Certificate validity/expiry and HTTP→HTTPS redirect."""

from __future__ import annotations

import asyncio
import ssl
import time
from urllib.parse import urlsplit

import httpx

from .. import netguard
from ..findings import Finding, make
from ..netguard import BlockedTarget
from ..safefetch import SafeClient


async def check_certificate(host: str, port: int = 443, *, allow_private: bool = False) -> tuple[list[Finding], list[str]]:
    try:
        ips = await netguard.resolve_public(host, port, allow_private=allow_private)
    except BlockedTarget:
        return [], []  # DNS changed mid-scan; never connect, never crash the scan
    ctx = ssl.create_default_context()
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ips[0], port, ssl=ctx, server_hostname=host), timeout=8
        )
    except ssl.SSLCertVerificationError as exc:
        reason = exc.verify_message or "verification failed"
        return [make("tls.invalid_cert", location=f"https://{host}", reason=reason)], []
    except (OSError, asyncio.TimeoutError) as exc:
        return [], []  # unreachable on 443: the main fetch reports reachability

    try:
        ssl_obj = writer.get_extra_info("ssl_object")
        cert = ssl_obj.getpeercert()
        version = ssl_obj.version()
    finally:
        writer.close()

    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    evidence = {"expires_in_days": days, "issuer": issuer.get("organizationName"), "protocol": version}
    if days < 7:
        return [make("tls.expiring_soon", location=f"https://{host}", days=days, evidence=evidence)], []
    if days < 14:
        return [make("tls.expiring", location=f"https://{host}", days=days, evidence=evidence)], []
    return [], [f"Valid HTTPS certificate ({version}, expires in {days} days)"]


async def check_http_redirect(client: SafeClient, https_url: str) -> tuple[list[Finding], list[str]]:
    """Does http://host/ send visitors to HTTPS?"""
    host = urlsplit(https_url).hostname
    try:
        res = await client.fetch(f"http://{host}/", max_bytes=1024, max_redirects=3)
    except (httpx.HTTPError, BlockedTarget):
        return [], []  # nothing listening on :80 is fine
    if res.final_url.startswith("https://"):
        return [], ["HTTP redirects to HTTPS"]
    return [make("tls.no_http_redirect", location=f"http://{host}/")], []
