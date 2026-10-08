"""Publish a PR scan to GitHub: summary comment, inline review comments, annotations.

Runs inside GitHub Actions with the workflow's GITHUB_TOKEN. Everything posted is
built from findings whose user-controlled parts (paths, package and table names)
come from the PR itself, so text is sanitized before it reaches GitHub, and
secrets are only ever shown masked (Actions logs on public repos are public).
"""

from __future__ import annotations

import hashlib
import json
import os
import re

import httpx

MARKER = "<!-- vibeaudit:summary -->"
FP_RE = re.compile(r"<!-- vibeaudit:fp=([0-9a-f]{12}) -->")
BADGE = {"critical": "🔴 Critical", "high": "🟠 High", "medium": "🟡 Medium", "low": "🔵 Low", "info": "⚪ Info"}
ANNOTATION_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "notice", "info": "notice"}
MAX_INLINE = 30


def sanitize(text: str, limit: int = 3000) -> str:
    """Neutralize HTML and @mentions so PR-controlled names can't ping people or hide content."""
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"@(?=[A-Za-z0-9-])", "@​", text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def fingerprint(f: dict) -> str:
    key = f"{f['id']}|{f.get('pr_path') or f.get('location')}|{f['evidence'].get('match') or f['title']}"
    return hashlib.sha1(key.encode()).hexdigest()[:12]


def _source_label(f: dict) -> str:
    if f["evidence"].get("source") == "ai":
        confidence = sanitize(str(f["evidence"].get("confidence") or "medium"), 20)
        return f"VibeAudit AI review (confidence: {confidence}). Double-check before acting"
    return "VibeAudit"


def inline_body(f: dict) -> str:
    return (
        f"**{BADGE[f['severity']]}: {sanitize(f['title'])}**\n\n{sanitize(f['explanation'])}\n\n"
        f"**How to fix:** {sanitize(f['fix'])}\n\n<sub>{_source_label(f)}</sub>\n<!-- vibeaudit:fp={fingerprint(f)} -->"
    )


def summary_markdown(report: dict) -> str:
    findings = report["findings"]
    if not findings:
        body = "✅ **No new security issues in this pull request.**"
    else:
        counts = ", ".join(f"{n} {s}" for s, n in report["counts"].items() if n)
        rows = "\n".join(
            f"| {BADGE[f['severity']]} | {sanitize(f['title'], 300)} | "
            f"`{sanitize(f.get('location') or '-', 200).replace('`', '')}` |"
            for f in findings
        )
        body = (
            f"**VibeAudit found {len(findings)} new issue{'s' if len(findings) != 1 else ''} in this PR** ({counts}).\n\n"
            f"| Severity | Issue | Where |\n|---|---|---|\n{rows}\n\n"
            "Issues on changed lines are explained in the inline comments."
        )
        details = "\n\n".join(
            f"<details><summary>{BADGE[f['severity']]}: {sanitize(f['title'], 300)}</summary>\n\n"
            f"{sanitize(f['explanation'])}\n\n**How to fix:** {sanitize(f['fix'])}\n</details>"
            for f in findings if "pr_path" not in f
        )
        if details:
            body += "\n\n" + details
    notes = "".join(f"\n> {sanitize(n, 500)}" for n in report.get("notes", []))
    return (
        f"{MARKER}\n### 🛡️ VibeAudit security check\n\n{body}\n{notes}\n\n"
        f"<sub>Checks only what this PR changes: leaked keys, public env vars, fake/typo packages, "
        f"vulnerable dependencies, Supabase RLS and Firebase rules"
        f"{', plus an AI review for authorization and access-control bugs' if report.get('ai') else ''}. "
        f"Commit {report['head'][:7]}.</sub>"
    )


def _escape_data(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_prop(s: str) -> str:
    return _escape_data(s).replace(":", "%3A").replace(",", "%2C")


def annotations(report: dict) -> list[str]:
    """GitHub workflow commands: shown on the PR's 'Files changed' tab even when the
    token can't comment (PRs from forks). Escaping stops a crafted file name from
    injecting extra workflow commands."""
    out = []
    for f in report["findings"]:
        level = ANNOTATION_LEVEL[f["severity"]]
        props = [f"title={_escape_prop('VibeAudit: ' + f['title'])}"]
        if "pr_path" in f:
            props = [f"file={_escape_prop(f['pr_path'])}", f"line={f['pr_line']}"] + props
        out.append(f"::{level} {','.join(props)}::{_escape_data(f['explanation'] + ' Fix: ' + f['fix'])}")
    return out


class GitHub:
    def __init__(self, token: str, repo: str, api_url: str = "https://api.github.com",
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.repo = repo
        self.client = httpx.AsyncClient(
            base_url=api_url.rstrip("/"),
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "vibeaudit"},
            timeout=20, transport=transport,
        )

    async def aclose(self) -> None:
        await self.client.aclose()

    async def _paged(self, path: str) -> list[dict]:
        items, page = [], 1
        while page <= 10:
            res = await self.client.get(path, params={"per_page": 100, "page": page})
            res.raise_for_status()
            batch = res.json()
            items += batch
            if len(batch) < 100:
                break
            page += 1
        return items

    async def upsert_summary(self, pr: int, body: str) -> None:
        for c in await self._paged(f"/repos/{self.repo}/issues/{pr}/comments"):
            if MARKER in (c.get("body") or ""):
                res = await self.client.patch(f"/repos/{self.repo}/issues/comments/{c['id']}", json={"body": body})
                res.raise_for_status()
                return
        res = await self.client.post(f"/repos/{self.repo}/issues/{pr}/comments", json={"body": body})
        res.raise_for_status()

    async def post_inline(self, pr: int, head_sha: str, findings: list[dict]) -> int:
        """Post review comments for findings not already commented on. Returns how many were posted."""
        existing = {
            m.group(1)
            for c in await self._paged(f"/repos/{self.repo}/pulls/{pr}/comments")
            if (m := FP_RE.search(c.get("body") or ""))
        }
        new = [f for f in findings if "pr_path" in f and fingerprint(f) not in existing][:MAX_INLINE]
        if not new:
            return 0
        res = await self.client.post(f"/repos/{self.repo}/pulls/{pr}/reviews", json={
            "commit_id": head_sha,
            "event": "COMMENT",
            "body": f"VibeAudit flagged {len(new)} line{'s' if len(new) != 1 else ''} in this PR.",
            "comments": [{"path": f["pr_path"], "line": f["pr_line"], "side": "RIGHT", "body": inline_body(f)}
                         for f in new],
        })
        res.raise_for_status()
        return len(new)


def pr_number_from_event(event_path: str | None) -> int | None:
    if not event_path or not os.path.exists(event_path):
        return None
    with open(event_path, encoding="utf-8") as fh:
        event = json.load(fh)
    pr = event.get("pull_request") or {}
    return pr.get("number")


async def publish(report: dict, *, env: dict[str, str] | None = None,
                  transport: httpx.AsyncBaseTransport | None = None) -> list[str]:
    """Post results using the Actions environment. Returns status messages; never raises
    on GitHub API errors, because a failed comment must not hide the scan result."""
    env = env if env is not None else dict(os.environ)
    messages: list[str] = []

    summary = summary_markdown(report)
    if env.get("GITHUB_STEP_SUMMARY"):
        with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(summary + "\n")

    token, repo = env.get("GITHUB_TOKEN"), env.get("GITHUB_REPOSITORY")
    pr = pr_number_from_event(env.get("GITHUB_EVENT_PATH"))
    if not (token and repo and pr):
        messages.append("Not running on a pull_request event with a token: skipped PR comments.")
        return messages

    gh = GitHub(token, repo, env.get("GITHUB_API_URL", "https://api.github.com"), transport=transport)
    try:
        await gh.upsert_summary(pr, summary)
        posted = await gh.post_inline(pr, report["head"], report["findings"])
        messages.append(f"Updated summary comment; posted {posted} new inline comment(s).")
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in (403, 404):
            messages.append(
                "No permission to comment (PRs from forks get a read-only token, or the workflow is missing "
                "`permissions: pull-requests: write`). Results are in the job summary and annotations."
            )
        else:
            messages.append(f"GitHub API error {exc.response.status_code}; results are in the job summary.")
    except httpx.HTTPError as exc:
        messages.append(f"Couldn't reach the GitHub API ({exc.__class__.__name__}); results are in the job summary.")
    finally:
        await gh.aclose()
    return messages
