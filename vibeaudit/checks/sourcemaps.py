"""Detect source maps the site publishes alongside its bundles.

Only maps the site itself references (via a `sourceMappingURL` comment) are
fetched. We don't guess `<bundle>.js.map` URLs: probing
for files nobody links to belongs in the verified, active tier.
"""

from __future__ import annotations

import asyncio
import re
from urllib.parse import urljoin

import httpx

from ..collect import Snapshot
from ..findings import Finding, make
from ..netguard import BlockedTarget
from ..safefetch import SafeClient

SOURCEMAP_RE = re.compile(r"[#@]\s*sourceMappingURL=([^\s'\"*]+)")
MAX_MAPS_CHECKED = 5


async def _is_real_map(client: SafeClient, url: str) -> int | None:
    """Return the number of source files a map exposes (0 if unknown), or None if not a map."""
    try:
        res = await client.fetch(url, max_bytes=256 * 1024)
    except (httpx.HTTPError, BlockedTarget):
        return None
    head = res.text.lstrip()
    # Look for the keys every map starts with. `mappings` comes last in the ones Vite writes,
    # past the part we download.
    is_map = '"version"' in head and ('"sources"' in head or '"sections"' in head) or '"mappings"' in head
    if res.status != 200 or not head.startswith("{") or not is_map:
        return None
    m = re.search(r'"sources"\s*:\s*\[(.*?)\]', head, re.S)
    return len(re.findall(r'"(?:[^"\\]|\\.)*"', m.group(1))) if m else 0


async def check(snap: Snapshot, client: SafeClient) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    candidates: list[tuple[str, str]] = []  # (bundle url, map url)
    inline_bundles: list[str] = []

    for script in snap.scripts.values():
        if not script.first_party or script.url.startswith("inline:"):
            continue
        m = SOURCEMAP_RE.search(script.text[-2048:])  # the comment is always at the end
        if not m:
            continue
        ref = m.group(1)
        if ref.startswith("data:"):
            inline_bundles.append(script.url)
        else:
            candidates.append((script.url, urljoin(script.url, ref)))

    if inline_bundles:
        findings.append(make("sourcemap.inline", location=inline_bundles[0], evidence={"bundles": inline_bundles[:10]}))

    candidates = list(dict.fromkeys(candidates))[:MAX_MAPS_CHECKED]
    results = await asyncio.gather(*(_is_real_map(client, map_url) for _, map_url in candidates))
    exposed = [(b, m, n) for (b, m), n in zip(candidates, results) if n is not None]
    if exposed:
        _, map_url, n = exposed[0]
        findings.append(
            make(
                "sourcemap.exposed",
                location=map_url,
                evidence={"maps": [m for _, m, _ in exposed], "source_files_in_first_map": n},
            )
        )

    passed = [] if findings else ["No public source maps found"]
    return findings, passed
