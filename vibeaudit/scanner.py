"""Run a passive scan of a URL and build the report."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx
from bs4 import BeautifulSoup

from . import __version__, netguard
from .checks import fingerprint, headers, privacy, secrets, sourcemaps, tls
from .collect import Snapshot, collect_rendered, collect_static
from .findings import SEVERITIES, Finding, make
from .safefetch import FetchResult, SafeClient
from .scoring import score


class ScanError(Exception):
    """The target couldn't be scanned (unreachable, not HTML, blocked...)."""


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise ScanError(f"Invalid URL: {exc}") from None
    return parts._replace(fragment="").geturl()


def _is_cert_error(exc: Exception) -> bool:
    return "CERTIFICATE_VERIFY_FAILED" in str(exc) or "certificate verify failed" in str(exc).lower()


async def _fetch_document(url: str, client: SafeClient, allow_private: bool) -> tuple[FetchResult, SafeClient | None, list[str]]:
    """Fetch the page. Returns (result, insecure client if one was needed, notes)."""
    notes: list[str] = []
    try:
        return await client.fetch(url), None, notes
    except httpx.ConnectError as exc:
        if _is_cert_error(exc):
            # The broken certificate gets reported by the TLS check; keep
            # analysing the site with verification off so the user still
            # gets the rest of the report.
            insecure = SafeClient(allow_private=allow_private, verify_tls=False)
            notes.append("The HTTPS certificate is invalid; the rest of the site was analysed anyway.")
            try:
                return await insecure.fetch(url), insecure, notes
            except BaseException:
                await insecure.aclose()
                raise
        if url.startswith("https://"):
            http_url = "http://" + url[len("https://"):]
            try:
                res = await client.fetch(http_url)
                notes.append("Site isn't reachable over HTTPS; analysed the HTTP version.")
                return res, None, notes
            except httpx.HTTPError:
                pass
        raise ScanError(f"Couldn't connect to {urlsplit(url).hostname}") from exc
    except httpx.TimeoutException as exc:
        raise ScanError(f"{urlsplit(url).hostname} took too long to respond") from exc
    except httpx.TooManyRedirects as exc:
        raise ScanError("Too many redirects") from exc
    except httpx.HTTPError as exc:
        raise ScanError(f"Request failed: {exc}") from exc


def _meta_csp(html: str) -> str | None:
    soup = BeautifulSoup(html, "html.parser")
    for meta in soup.find_all("meta"):
        if (meta.get("http-equiv") or "").lower() == "content-security-policy":
            return meta.get("content")
    return None


def _sort_key(f: Finding):
    return (SEVERITIES.index(f.severity), f.category, f.id)


async def scan(raw_url: str, *, use_browser: bool = True, allow_private: bool = False) -> dict:
    url = normalize_url(raw_url)
    try:
        netguard.check_url(url, allow_private=allow_private)
    except netguard.BlockedTarget as exc:
        raise ScanError(str(exc)) from None

    started = datetime.now(timezone.utc)
    client = SafeClient(allow_private=allow_private)
    insecure: SafeClient | None = None
    try:
        try:
            doc, insecure, notes = await _fetch_document(url, client, allow_private)
        except netguard.BlockedTarget as exc:
            raise ScanError(str(exc)) from None
        if "html" not in doc.content_type:
            raise ScanError(f"Expected an HTML page but got '{doc.content_type or 'unknown'}' (HTTP {doc.status})")

        work = insecure or client
        final = urlsplit(doc.final_url)
        is_https = final.scheme == "https"
        snap = Snapshot(target=url, document=doc, site_host=final.hostname or "", html_static=doc.text, notes=notes)
        if doc.status >= 400:
            snap.notes.append(f"The page answered with an error (HTTP {doc.status}), so there is no grade: "
                              "these results are about that error page, not the site.")

        async def transport_checks():
            if not is_https:
                return [make("tls.no_https", location=doc.final_url)], []
            port = final.port or 443
            cert, redirect = await asyncio.gather(
                tls.check_certificate(final.hostname, port, allow_private=allow_private),
                tls.check_http_redirect(client, doc.final_url),
            )
            return cert[0] + redirect[0], cert[1] + redirect[1]

        async def collection():
            await collect_static(snap, work)
            if use_browser:
                await collect_rendered(snap, work)

        (transport_f, transport_p), _ = await asyncio.gather(transport_checks(), collection())

        findings: list[Finding] = list(transport_f)
        passed: list[str] = list(transport_p)

        f, p = headers.check_headers(doc.headers, is_https=is_https, url=doc.final_url, meta_csp=_meta_csp(doc.text))
        findings += f
        passed += p
        findings += headers.check_cookies(doc.headers, is_https=is_https, url=doc.final_url)

        f, p = secrets.check(snap)
        findings += f
        passed += p

        f, p = await sourcemaps.check(snap, work)
        findings += f
        passed += p

        f, p, privacy_notes = privacy.check(snap)
        findings += f
        passed += p
        snap.notes += privacy_notes

        stack = fingerprint.detect(snap)
    finally:
        await client.aclose()
        if insecure:
            await insecure.aclose()

    findings.sort(key=_sort_key)
    scores = score(findings, not_checked=["privacy"] if any("inconclusive" in n for n in privacy_notes) else [])
    if doc.status >= 400:
        # An error or "are you a robot?" page says little about the real site: no grade, no all-clear.
        scores.update(overall_score=None, grade=None)
        passed = []
    return {
        "target": url,
        "final_url": doc.final_url,
        "scan_type": "passive",
        "scanned_at": started.isoformat(timespec="seconds"),
        "duration_s": round((datetime.now(timezone.utc) - started).total_seconds(), 1),
        "tool_version": __version__,
        **scores,
        "stack": stack,
        "findings": [f.to_dict() for f in findings],
        "passed": passed,
        "coverage": {
            "rendered_in_browser": snap.rendered,
            "scripts_analyzed": sum(1 for s in snap.scripts.values() if s.first_party),
            "requests_observed": len(snap.request_urls),
        },
        "notes": list(dict.fromkeys(snap.notes)),
    }
