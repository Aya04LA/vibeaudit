"""The SSRF guard is the one part of the scanner that must never regress."""

import ipaddress

import pytest

from vibeaudit import netguard
from vibeaudit.netguard import BlockedTarget
from vibeaudit.safefetch import SafeClient


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254",  # cloud metadata
        "100.64.0.1", "0.0.0.0", "::1", "fc00::1", "fe80::1",
        "::ffff:127.0.0.1", "::ffff:169.254.169.254",  # IPv4-mapped IPv6
        "2002:7f00:0001::",  # 6to4 wrapping 127.0.0.1
        "224.0.0.1",
    ],
)
def test_private_ips_blocked(ip):
    assert not netguard.is_public_ip(ipaddress.ip_address(ip))


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
def test_public_ips_allowed(ip):
    assert netguard.is_public_ip(ipaddress.ip_address(ip))


@pytest.mark.parametrize(
    "url",
    ["ftp://example.com/", "file:///etc/passwd", "http://user:pw@example.com/", "http://example.com:22/", "gopher://x"],
)
def test_bad_urls_rejected(url):
    with pytest.raises(BlockedTarget):
        netguard.check_url(url)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "2130706433", "0x7f000001"])
async def test_loopback_hostnames_rejected(host):
    with pytest.raises(BlockedTarget):
        await netguard.resolve_public(host, 80)


async def test_fetch_to_local_server_blocked(serve, monkeypatch):
    base = serve({"index.html": "<p>hi</p>"})
    monkeypatch.setattr(netguard, "ALLOWED_PORTS", {int(base.rsplit(":", 1)[1])})
    async with SafeClient() as c:
        with pytest.raises(BlockedTarget):
            await c.fetch(base + "/")


async def test_redirect_to_private_address_blocked(serve, loopback_is_public):
    # The first hop is "public" (127.0.0.1 under the fixture); the redirect
    # points at the cloud metadata address and must be refused at connect time.
    base = serve({"index.html": "x"}, redirects={"/go": "http://169.254.169.254/latest/meta-data/"})
    async with SafeClient() as c:
        assert (await c.fetch(base + "/")).status == 200
        with pytest.raises(BlockedTarget):
            await c.fetch(base + "/go")


async def test_proxy_env_vars_ignored(serve, monkeypatch):
    # A proxy would resolve hostnames itself and bypass the guard.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    base = serve({"index.html": "ok"})
    async with SafeClient(allow_private=True) as c:
        assert (await c.fetch(base + "/")).status == 200


async def test_body_size_capped(serve):
    base = serve({"big.txt": "a" * 100_000})
    async with SafeClient(allow_private=True) as c:
        res = await c.fetch(base + "/big.txt", max_bytes=1000)
    assert res.truncated and len(res.body) == 1000


@pytest.mark.parametrize("ip", ["64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "::7f00:1", "fec0::1", "168.63.129.16"])
def test_more_ways_to_write_an_internal_address(ip):
    assert not netguard.is_public_ip(ipaddress.ip_address(ip))


def test_nat64_of_a_public_address_is_public():
    assert netguard.is_public_ip(ipaddress.ip_address("64:ff9b::808:808"))
