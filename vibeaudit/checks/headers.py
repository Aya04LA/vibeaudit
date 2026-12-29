"""Security headers and cookie flags on the main HTML document."""

from __future__ import annotations

import re
from http.cookies import SimpleCookie

import httpx

from ..findings import Finding, make

SESSION_COOKIE_RE = re.compile(r"sess|auth|token|sid\b|jwt|login|user", re.I)
VERSION_RE = re.compile(r"/\d+(\.\d+)+")


def _csp_directives(csp: str) -> dict[str, str]:
    out = {}
    for part in csp.split(";"):
        bits = part.strip().split(None, 1)
        if bits:
            out[bits[0].lower()] = bits[1] if len(bits) > 1 else ""
    return out


def check_headers(
    headers: httpx.Headers, *, is_https: bool, url: str, meta_csp: str | None = None
) -> tuple[list[Finding], list[str]]:
    """`meta_csp` is a CSP set via <meta http-equiv>, which hosts that don't allow
    custom headers still support. It counts for script rules but not for
    frame-ancestors, which browsers ignore in meta tags."""
    f: list[Finding] = []
    passed: list[str] = []

    # HSTS
    if is_https:
        hsts = headers.get("strict-transport-security")
        if not hsts:
            f.append(make("header.hsts_missing", location=url))
        else:
            m = re.search(r"max-age=(\d+)", hsts, re.I)
            max_age = int(m.group(1)) if m else 0
            if max_age < 15_768_000:
                f.append(make("header.hsts_short", location=url, max_age=max_age, evidence={"value": hsts}))
            else:
                passed.append("HSTS enabled")

    # CSP
    header_csp = headers.get("content-security-policy")
    csp = header_csp or meta_csp
    csp_ro = headers.get("content-security-policy-report-only")
    directives = _csp_directives(csp) if csp else {}
    if not csp or not ({"script-src", "default-src"} & directives.keys()):  # e.g. only `upgrade-insecure-requests`
        f.append(make("header.csp_report_only" if csp_ro else "header.csp_missing", location=url))
    else:
        script_src = directives.get("script-src", directives.get("default-src", ""))
        if "'unsafe-inline'" in script_src and "'nonce-" not in script_src and "'sha" not in script_src:
            f.append(make("header.csp_unsafe_inline", location=url, evidence={"script-src": script_src}))
        else:
            passed.append("Content-Security-Policy set")

    # Clickjacking
    header_directives = _csp_directives(header_csp) if header_csp else {}
    if "frame-ancestors" not in header_directives and not re.match(
            r"\s*(deny|sameorigin)\b", headers.get("x-frame-options", ""), re.I):
        f.append(make("header.clickjacking", location=url))
    else:
        passed.append("Clickjacking protection set")

    if headers.get("x-content-type-options", "").lower() != "nosniff":
        f.append(make("header.nosniff_missing", location=url))
    if not headers.get("referrer-policy"):
        f.append(make("header.referrer_policy_missing", location=url))
    if not headers.get("permissions-policy"):
        f.append(make("header.permissions_policy_missing", location=url))

    server = headers.get("server", "")
    if VERSION_RE.search(server):
        f.append(make("header.server_version", location=url, value=server))
    powered = headers.get("x-powered-by")
    if powered:
        f.append(make("header.x_powered_by", location=url, value=powered))

    if headers.get("access-control-allow-origin") == "*":
        f.append(make("header.cors_wildcard", location=url))

    return f, passed


def check_cookies(headers: httpx.Headers, *, is_https: bool, url: str) -> list[Finding]:
    f: list[Finding] = []
    for raw in headers.get_list("set-cookie"):
        attrs = {a.strip().split("=", 1)[0].lower() for a in raw.split(";")[1:]}
        jar = SimpleCookie()
        try:
            jar.load(raw.split(";", 1)[0])
        except Exception:
            continue
        for name in jar:
            # A CSRF cookie is copied into a header by the page's own JavaScript, so it can't be HttpOnly.
            session_like = bool(SESSION_COOKIE_RE.search(name)) and not re.search(r"[xc]srf", name, re.I)
            if is_https and "secure" not in attrs:
                finding = make("cookie.no_secure", location=url, name=name)
                if not session_like:
                    finding.severity = "low"
                f.append(finding)
            if session_like and "httponly" not in attrs:
                f.append(make("cookie.no_httponly", location=url, name=name))
            if "samesite" not in attrs:
                f.append(make("cookie.no_samesite", location=url, name=name))
    return f
