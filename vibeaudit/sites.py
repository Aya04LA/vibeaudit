"""Helpers for deciding what counts as 'the site' vs third parties."""

from __future__ import annotations

from urllib.parse import urlsplit

# Shared hosting domains: every customer gets a subdomain, so `a.vercel.app` and
# `b.vercel.app` are different sites and must never be treated as first-party.
SHARED_SUFFIXES = (
    "lovable.app", "lovableproject.com", "vercel.app", "netlify.app", "replit.app", "repl.co",
    "replit.dev", "web.app", "firebaseapp.com", "github.io", "pages.dev", "workers.dev",
    "onrender.com", "up.railway.app", "fly.dev", "herokuapp.com", "glitch.me",
    "azurewebsites.net", "appspot.com", "surge.sh", "bolt.host",
)


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def site_key(host: str) -> str:
    """Approximate the registrable domain ('example.co.uk', 'myapp.lovable.app')."""
    host = host.lower().rstrip(".")
    for suffix in SHARED_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    # Heuristic for two-part public suffixes like co.uk / com.au / co.ma.
    if len(labels[-1]) == 2 and len(labels[-2]) <= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_first_party(url: str, site_host: str) -> bool:
    return site_key(host_of(url)) == site_key(site_host)


def host_matches(host: str, domains) -> str | None:
    """Return the domain in `domains` that `host` equals or is a subdomain of."""
    for d in domains:
        if host == d or host.endswith("." + d):
            return d
    return None
