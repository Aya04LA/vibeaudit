"""SSRF guard: decide which hosts/IPs the scanner is allowed to connect to.

Every outbound connection the scanner makes (HTTP fetches, TLS probes, and every
request the headless browser issues) goes through `resolve_public`, which resolves
the hostname once and rejects it if *any* resolved address is non-public. The
caller then connects to the exact IPs returned here, so a second DNS lookup can't
swap in an internal address after the check (DNS rebinding).
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from urllib.parse import urlsplit

# Ports a public website plausibly serves HTTP(S) on. Restricting ports stops the
# scanner from being used to poke at databases/admin daemons on public IPs.
ALLOWED_PORTS = {80, 443, 8080, 8443}


class BlockedTarget(Exception):
    """Raised when a URL/host is not allowed to be scanned."""


_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_AZURE_HOST = ipaddress.ip_address("168.63.129.16")  # public range, but it's the VM's own host


def is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        # ::ffff:127.0.0.1 and friends must be judged as the IPv4 address they wrap.
        if ip.ipv4_mapped is not None:
            return is_public_ip(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            return is_public_ip(ip.sixtofour)
        if ip.teredo is not None:
            return is_public_ip(ip.teredo[1])
        # NAT64 and the old "IPv4-compatible" form also carry an IPv4 address in their last 32 bits.
        if ip in _NAT64 or int(ip) >> 32 == 0:
            return is_public_ip(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if ip.is_site_local:
            return False
    elif ip == _AZURE_HOST:
        return False
    return ip.is_global and not ip.is_multicast


def check_url(url: str, *, allow_private: bool = False) -> tuple[str, str, int]:
    """Validate scheme/credentials/port. Returns (scheme, host, port)."""
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise BlockedTarget(f"Invalid URL: {exc}") from None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise BlockedTarget(f"Only http/https URLs can be scanned (got {scheme or 'none'!r})")
    if parts.username or parts.password:
        raise BlockedTarget("URLs with embedded credentials are not allowed")
    host = parts.hostname
    if not host:
        raise BlockedTarget("URL has no host")
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise BlockedTarget(f"Invalid port: {exc}") from None
    if not allow_private and port not in ALLOWED_PORTS:
        raise BlockedTarget(f"Port {port} is not allowed (allowed: {sorted(ALLOWED_PORTS)})")
    return scheme, host, port


async def resolve_public(host: str, port: int, *, allow_private: bool = False) -> list[str]:
    """Resolve `host` and return its IPs, refusing if any of them is non-public."""
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise BlockedTarget(f"Could not resolve {host!r}: {exc.strerror}") from None
    except UnicodeError:  # an empty label or one over 63 characters
        raise BlockedTarget(f"{host!r} is not a valid host name") from None

    ips: list[str] = []
    for family, _, _, _, sockaddr in infos:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        ip_str = sockaddr[0].split("%", 1)[0]  # strip IPv6 zone id
        ip = ipaddress.ip_address(ip_str)
        if not allow_private and not is_public_ip(ip):
            # Reject the whole host, not just this record: mixing a public and a
            # private A record is a classic way to slip past per-record checks.
            raise BlockedTarget(f"{host!r} resolves to a non-public address ({ip})")
        if ip_str not in ips:
            ips.append(ip_str)
    if not ips:
        raise BlockedTarget(f"{host!r} has no usable IP addresses")
    return ips
