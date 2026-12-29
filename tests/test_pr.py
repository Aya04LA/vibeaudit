"""PR bot: diff-only findings, line mapping, GitHub publishing (mocked API)."""

import json
import re

import httpx
import pytest

from vibeaudit import cli
from vibeaudit.github_pr import MARKER, annotations, fingerprint, inline_body, publish, sanitize, summary_markdown
from vibeaudit.repo.git import GitError, Repo
from vibeaudit.findings import fails
from vibeaudit.repo.pr import scan_pr
from vibeaudit.repo.registry import PackageInfo

from .conftest import STRIPE_LIVE, fake
from .test_repo import FakeRegistry, days_ago, git

OTHER_STRIPE = fake("sk_" + "live_", "9zY8xW7vU6tS5rQ4pO3nNEWKEY")

BASE_FILES = {
    "src/old.ts": f'export const legacy = "{STRIPE_LIVE}";\n',  # pre-existing problem
    "package.json": json.dumps({"dependencies": {"react": "^18.3.1", "lodahs": "^1.0.0"}}, indent=2),
    "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {"": {}}}),
    "supabase/migrations/001_profiles.sql": "create table profiles (id uuid);\n",  # pre-existing: no RLS
    "src/app.ts": "console.log('hi');\n",
}


def build(tmp_path):
    d = tmp_path / "repo"
    d.mkdir()
    git(d, "init", "-q", "-b", "main")

    def write(files):
        for path, content in files.items():
            p = d / path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8", newline="\n")
            git(d, "add", "-f", path)

    write(BASE_FILES)
    git(d, "commit", "-q", "-m", "base")
    git(d, "checkout", "-q", "-b", "feature")
    write({
        "src/pay.ts": f'import Stripe from "stripe";\nconst stripe = new Stripe("{OTHER_STRIPE}");\n',
        "src/ai.ts": "// ask the model\nconst k = import.meta.env.VITE_OPENAI_API_KEY;\n",
        "src/app.ts": "console.log('hi');\nconsole.log('more');\n",  # harmless change
        "package.json": json.dumps({"dependencies": {"react": "^18.3.1", "lodahs": "^1.0.0",
                                                     "react-router-domm": "^6.0.0"}}, indent=2),
        "supabase/migrations/002_orders.sql": "-- orders\n\ncreate table public.orders (id serial, user_id uuid);\n",
        ".env": "VITE_SUPABASE_URL=https://abcdefghijklmnopqrst.supabase.co\nSTRIPE_SECRET_KEY=whsec_9f8e7d6c5b4a\n",
    })
    git(d, "commit", "-q", "-m", "feature")
    return d


REGISTRY = dict(npm={"react-router-domm": None, "lodahs": PackageInfo(days_ago(10), 12)})


@pytest.fixture
async def pr_report(tmp_path):
    repo = build(tmp_path)
    return await scan_pr(str(repo / ".git"), "main", "feature", registry=FakeRegistry(**REGISTRY))


def by_id(report, fid):
    return [f for f in report["findings"] if f["id"] == fid]


async def test_only_new_problems_are_reported(pr_report):
    titles = " | ".join(f["title"] for f in pr_report["findings"])
    assert "lodahs" not in titles  # typosquat already on main
    assert "'profiles'" not in titles  # RLS problem already on main
    secrets = by_id(pr_report, "repo.secret_in_code")
    assert len(secrets) == 1 and secrets[0]["evidence"]["match"].endswith(OTHER_STRIPE[-4:])


async def test_findings_point_at_the_added_lines(pr_report):
    [secret] = by_id(pr_report, "repo.secret_in_code")
    assert (secret["pr_path"], secret["pr_line"]) == ("src/pay.ts", 2)
    [env_var] = by_id(pr_report, "repo.public_env_secret")
    assert (env_var["pr_path"], env_var["pr_line"]) == ("src/ai.ts", 2)
    [dep] = by_id(pr_report, "dep.not_found")
    assert dep["pr_path"] == "package.json" and dep["pr_line"] == 5
    [rls] = by_id(pr_report, "repo.supabase_rls_missing")
    assert "'orders'" in rls["title"] and (rls["pr_path"], rls["pr_line"]) == ("supabase/migrations/002_orders.sql", 3)
    [env] = by_id(pr_report, "repo.env_committed")
    assert env["pr_line"] == 2 and env["evidence"]["keys"] == ["STRIPE_SECRET_KEY"]


async def test_clean_pr_has_no_findings(tmp_path):
    d = build(tmp_path)
    git(d, "checkout", "-q", "main")
    git(d, "checkout", "-q", "-b", "docs")
    (d / "README.md").write_text("# Docs\n", encoding="utf-8")
    git(d, "add", "README.md")
    git(d, "commit", "-q", "-m", "docs")
    report = await scan_pr(str(d / ".git"), "main", "docs", registry=FakeRegistry())
    assert report["findings"] == [] and not fails(report, "low")
    assert "No new security issues" in summary_markdown(report)


def test_fail_threshold():
    report = {"findings": [{"severity": "medium"}]}
    assert fails(report, "medium") and fails(report, "low")
    assert not fails(report, "high") and not fails(report, "none")


@pytest.mark.parametrize("ref", ["--output=/tmp/x", "-c", "a b", "x;rm -rf /", "$(id)"])
def test_refs_that_look_like_options_are_rejected(ref):
    with pytest.raises(GitError):
        Repo._commit(ref)


# --- GitHub output -------------------------------------------------------------------

def test_sanitize_blocks_mentions_and_html():
    out = sanitize("ping @octocat <img src=x onerror=alert(1)>")
    assert "@octocat" not in out and "<img" not in out


def test_annotations_cannot_inject_workflow_commands():
    evil = {"id": "x", "severity": "high", "title": "t", "fix": "f", "evidence": {},
            "explanation": "line1\n::set-output name=x::pwned", "pr_path": "a,b:c\n::error::x.ts", "pr_line": 3}
    [line] = annotations({"findings": [evil]})
    # Workflow commands are only parsed at the start of a line, so the whole
    # defence is: no raw line breaks, and properties can't break out of key=value.
    assert "\n" not in line and "\r" not in line and line.startswith("::error ")
    assert "file=a%2Cb%3Ac%0A%3A%3Aerror%3A%3Ax.ts" in line
    assert "line1%0A::set-output" in line


async def test_secrets_never_appear_in_any_output(pr_report):
    everything = json.dumps(pr_report) + summary_markdown(pr_report) + "\n".join(annotations(pr_report))
    assert OTHER_STRIPE not in everything


class FakeGitHub:
    """Records API calls; serves canned existing comments."""

    def __init__(self, issue_comments=(), review_comments=(), status=200):
        self.issue_comments, self.review_comments, self.status = list(issue_comments), list(review_comments), status
        self.calls = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.calls.append((request.method, request.url.path, body))
        if self.status != 200:
            return httpx.Response(self.status, json={"message": "Resource not accessible by integration"})
        if request.method == "GET" and request.url.path.endswith("/issues/7/comments"):
            return httpx.Response(200, json=self.issue_comments)
        if request.method == "GET" and request.url.path.endswith("/pulls/7/comments"):
            return httpx.Response(200, json=self.review_comments)
        return httpx.Response(201, json={})


def actions_env(tmp_path):
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"number": 7}}))
    return {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "aya/app", "GITHUB_EVENT_PATH": str(event),
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md")}


async def test_publish_creates_summary_and_inline_review(pr_report, tmp_path):
    gh = FakeGitHub()
    msgs = await publish(pr_report, env=actions_env(tmp_path), transport=httpx.MockTransport(gh.handler))
    posts = {path: body for method, path, body in gh.calls if method == "POST"}
    assert MARKER in posts["/repos/aya/app/issues/7/comments"]["body"]
    review = posts["/repos/aya/app/pulls/7/reviews"]
    assert review["commit_id"] == pr_report["head"] and review["event"] == "COMMENT"
    assert {(c["path"], c["line"]) for c in review["comments"]} >= {("src/pay.ts", 2), ("package.json", 5)}
    assert "posted" in msgs[0]
    assert MARKER in (tmp_path / "summary.md").read_text(encoding="utf-8")


async def test_republish_updates_summary_and_skips_already_posted_lines(pr_report, tmp_path):
    inline = [f for f in pr_report["findings"] if "pr_path" in f]
    already = inline[0]
    gh = FakeGitHub(
        issue_comments=[{"id": 99, "body": MARKER + " old", "user": {"login": "github-actions[bot]", "type": "Bot"}}],
        review_comments=[{"body": f"x <!-- vibeaudit:fp={fingerprint(already)} -->"}],
    )
    await publish(pr_report, env=actions_env(tmp_path), transport=httpx.MockTransport(gh.handler))
    methods = [(m, p) for m, p, _ in gh.calls]
    assert ("PATCH", "/repos/aya/app/issues/comments/99") in methods
    assert ("POST", "/repos/aya/app/issues/7/comments") not in methods
    review = next(b for m, p, b in gh.calls if p.endswith("/reviews"))
    assert len(review["comments"]) == len(inline) - 1


async def test_fork_pr_without_permission_falls_back_to_job_summary(pr_report, tmp_path):
    gh = FakeGitHub(status=403)
    msgs = await publish(pr_report, env=actions_env(tmp_path), transport=httpx.MockTransport(gh.handler))
    assert "No permission to comment" in msgs[0]
    assert MARKER in (tmp_path / "summary.md").read_text(encoding="utf-8")


def test_cli_exit_codes(tmp_path, monkeypatch):
    d = build(tmp_path)
    monkeypatch.setattr("vibeaudit.repo.registry.Registry", lambda client: FakeRegistry(**REGISTRY))
    assert cli.main(["pr", "--repo", str(d), "--base", "main", "--head", "feature"]) == 1
    assert cli.main(["pr", "--repo", str(d), "--base", "main", "--head", "feature", "--fail-on", "none"]) == 0
    assert cli.main(["pr", "--repo", str(d), "--base", "nope", "--head", "feature"]) == 2


def finding(n=0, **kw):
    return {"id": "x", "severity": "high", "title": f"Problem {n}", "explanation": "why", "fix": "how", "evidence": {},
            "location": f"a{n}.ts:1", **kw}


def report_of(*findings):
    return {"findings": list(findings), "counts": {"high": len(findings)}, "notes": [], "head": "abc1234def"}


def test_names_from_the_pr_cannot_add_links_images_or_columns():
    evil = finding(title="a | b ![x](https://evil.example/i.png) [click](https://evil.example)\n| fake | row |", location="x|y`.ts:1")
    table = [line for line in summary_markdown(report_of(evil)).splitlines() if line.startswith("| ")]
    assert len(table) == 2  # header and one row
    assert len(re.findall(r"(?<!\\)\|", table[1])) == 4
    assert "](" not in summary_markdown(report_of(evil)) + inline_body(evil)


def test_summary_always_fits_in_a_github_comment():
    big = report_of(*(finding(n, explanation="e" * 2900, fix="f" * 2900) for n in range(200)))
    text = summary_markdown(big, explain_all=True)
    assert len(text) < 65_536 and "150 more" in text


def test_ai_findings_are_labelled_everywhere():
    f = finding(evidence={"source": "ai", "confidence": "high", "snippet": "a  b"})
    assert "🤖 AI: Problem" in summary_markdown(report_of(f)) and "AI review" in annotations(report_of(f))[0]
    assert fingerprint(f) == fingerprint({**f, "title": "Worded differently"})
    assert fingerprint(f) != fingerprint({**f, "evidence": {**f["evidence"], "snippet": "c"}})


async def test_job_summary_explains_what_inline_comments_would(pr_report, tmp_path):
    await publish(pr_report, env=actions_env(tmp_path), transport=httpx.MockTransport(FakeGitHub(status=403).handler))
    assert (tmp_path / "summary.md").read_text(encoding="utf-8").count("How to fix") == len(pr_report["findings"])


async def test_somebody_elses_comment_with_our_marker_is_left_alone(pr_report, tmp_path):
    theirs = {"id": 5, "body": MARKER + " hi", "user": {"login": "mallory", "type": "User"}}
    quoted = {"id": 6, "body": "> " + MARKER, "user": {"login": "github-actions[bot]", "type": "Bot"}}
    gh = FakeGitHub(issue_comments=[theirs, quoted])
    await publish(pr_report, env=actions_env(tmp_path), transport=httpx.MockTransport(gh.handler))
    assert not [c for c in gh.calls if c[0] == "PATCH"]


async def test_one_refused_line_does_not_lose_the_other_comments(pr_report, tmp_path):
    class Picky(FakeGitHub):
        def handler(self, request):
            body = json.loads(request.content) if request.content else {}
            if request.url.path.endswith("/reviews") or body.get("path") == "src/ai.ts":
                self.calls.append((request.method, request.url.path, body))
                return httpx.Response(422, json={})
            return super().handler(request)

    gh = Picky()
    [message] = await publish(pr_report, env=actions_env(tmp_path), transport=httpx.MockTransport(gh.handler))
    inline = sum("pr_path" in f for f in pr_report["findings"])
    assert f"posted {inline - 1} new" in message


async def test_github_being_down_does_not_hide_the_result(pr_report, tmp_path):
    def down(request):
        raise httpx.ConnectError("no")

    [message] = await publish(pr_report, env=actions_env(tmp_path), transport=httpx.MockTransport(down))
    assert "Couldn't reach" in message


async def test_at_most_30_inline_comments_at_a_time(tmp_path):
    many = report_of(*(finding(n, pr_path=f"a{n}.ts", pr_line=1) for n in range(40)))
    gh = FakeGitHub()
    await publish(many, env=actions_env(tmp_path), transport=httpx.MockTransport(gh.handler))
    assert len(next(b for m, p, b in gh.calls if p.endswith("/reviews"))["comments"]) == 30
