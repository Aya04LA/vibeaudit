"""GitHub metadata (size, visibility) used to decide whether to clone at all."""

from __future__ import annotations

import json
import os

import httpx

from ..safefetch import SafeClient

MAX_REPO_KB = 300 * 1024  # GitHub reports size in KB


class RepoUnavailable(Exception):
    pass


async def repo_metadata(client: SafeClient, owner: str, name: str) -> dict | None:
    """Return repo metadata, or None if the API is unavailable (e.g. rate-limited).

    Unauthenticated requests get 60/hour; set GITHUB_TOKEN for 5,000/hour.
    """
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        res = await client.fetch(f"https://api.github.com/repos/{owner}/{name}", headers=headers, max_bytes=512 * 1024)
    except httpx.HTTPError:
        return None
    if res.status == 404:
        raise RepoUnavailable(f"github.com/{owner}/{name} doesn't exist or is private")
    if res.status != 200:
        return None
    data = json.loads(res.body)
    if data.get("private"):
        raise RepoUnavailable("This repository is private: clone it and run `vibeaudit path/to/it` instead")
    if data.get("size", 0) > MAX_REPO_KB:
        raise RepoUnavailable(f"Repository is too large to scan ({data['size'] // 1024} MB)")
    return {
        "full_name": data.get("full_name"),
        "default_branch": data.get("default_branch"),
        "stars": data.get("stargazers_count"),
        "size_kb": data.get("size"),
        "pushed_at": data.get("pushed_at"),
        "archived": data.get("archived"),
        "language": data.get("language"),
    }
