"""Repository scanner tests: real git repos built on the fly, fake package registry."""

import json
import subprocess
from datetime import datetime, timedelta, timezone

import pytest

from vibeaudit.repo import deps
from vibeaudit.repo.git import GitError, Repo, clone, parse_github_url
from vibeaudit.repo.registry import PackageInfo, Vuln
from vibeaudit.repo.scanner import scan_local
from vibeaudit.scanner import ScanError

from .conftest import STRIPE_LIVE, SUPABASE_URL, jwt

GIT_ENV_ARGS = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false"]


def git(cwd, *args, stdin=None):
    return subprocess.run(["git", *GIT_ENV_ARGS, *args], cwd=cwd, check=True, capture_output=True, input=stdin).stdout


def make_repo(tmp_path, commits: list[dict[str, str | None]]):
    d = tmp_path / "repo"
    d.mkdir()
    git(d, "init", "-q", "-b", "main")
    for files in commits:
        for path, content in files.items():
            p = d / path
            if content is None:
                git(d, "rm", "-q", path)
                continue
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content.encode())
            git(d, "add", "-f", path)
        git(d, "commit", "-q", "--allow-empty", "-m", "change")
    return d


def days_ago(n):
    return datetime.now(timezone.utc) - timedelta(days=n)


class FakeRegistry:
    """Packages not listed exist and are old and popular."""

    def __init__(self, npm=None, pypi=None, vulns=None):
        self.npm_pkgs, self.pypi_pkgs, self.vulns = npm or {}, pypi or {}, vulns or {}
        self.osv_queries = []

    async def npm(self, name):
        return self.npm_pkgs.get(name, PackageInfo(days_ago(2000), 10**6))

    async def pypi(self, name):
        return self.pypi_pkgs.get(name, PackageInfo(days_ago(2000)))

    async def osv(self, queries):
        self.osv_queries = queries
        return {q: [v.id for v in self.vulns[q]] for q in queries if q in self.vulns}

    async def vuln(self, vid, eco, name):
        return next(v for vs in self.vulns.values() for v in vs if v.id == vid)


def ids(report):
    return [f["id"] for f in report["findings"]]


def by_id(report, fid):
    return [f for f in report["findings"] if f["id"] == fid]


# --- A typical vibe-coded repo -----------------------------------------------------

SERVICE_ROLE = jwt({"iss": "supabase", "role": "service_role"})
ANON = jwt({"iss": "supabase", "role": "anon"})

MIGRATION = """
-- profiles: created by the AI, RLS forgotten
create table public.profiles (id uuid primary key, email text);

create table if not exists "posts" (id serial primary key, body text);
alter table posts enable row level security;
create policy "Anyone can read posts" on posts for select using (true);

create table todos (id serial, user_id uuid);
alter table public.todos enable row level security;
create policy "todos_all" on public.todos for all to authenticated using (true) with check (true);

create table auth_audit (id serial);  /* RLS enabled in a later migration */
"""

VIBE_COMMITS = [
    # Commit 1: the AI writes a .env with the service role key and commits it.
    {".env.production": f"SUPABASE_SERVICE_ROLE_KEY={SERVICE_ROLE}\nSTRIPE_KEY={STRIPE_LIVE}x\n"},
    # Commit 2: someone notices and deletes it (still in history).
    {".env.production": None},
    # Commit 3: the app as it is today.
    {
        "package.json": json.dumps({
            "dependencies": {"react": "^18.3.1", "@supabase/supabase-js": "^2.45.0", "lodash": "4.17.15",
                             "react-router-domm": "^6.0.0", "lodahs": "^1.0.0", "brand-new-lib": "^0.0.1",
                             "local-ui": "file:../ui", "alias": "npm:left-pad@^1.3.0"},
            "devDependencies": {"vite": "^5.4.0", "lovable-tagger": "^1.1.0"},
        }),
        ".gitignore": "node_modules\ndist\n",
        ".env": f"VITE_SUPABASE_URL={SUPABASE_URL}\nVITE_SUPABASE_PUBLISHABLE_KEY={ANON}\n",
        "src/lib/ai.ts": "const key = import.meta.env.VITE_OPENAI_API_KEY;\n",
        "src/lib/pay.ts": f'\n\nexport const stripe = "{STRIPE_LIVE}";\n',
        "supabase/migrations/20250101000000_init.sql": MIGRATION,
        "supabase/migrations/20250102000000_more.sql": "alter table auth_audit enable row level security;",
        "firestore.rules": "service cloud.firestore {\n match /{doc=**} {\n  allow read, write: if true;\n }\n}\n",
        "requirements.txt": "flask\nreqeusts==2.0.0\n",
        "node_modules/leftover/index.js": f'"{STRIPE_LIVE}"',
    },
]

VIBE_REGISTRY = dict(
    npm={
        "react-router-domm": None,
        "lodahs": PackageInfo(days_ago(10), 12),
        "brand-new-lib": PackageInfo(days_ago(5), 40, install_script=True),
    },
    pypi={"reqeusts": None},
    vulns={("npm", "lodash", "4.17.15"): [Vuln("GHSA-35jh-r3h4-6jhm", "Command injection in lodash", "high", ["4.17.21"])]},
)


@pytest.fixture
def vibe_report(tmp_path):
    import asyncio

    repo = make_repo(tmp_path, VIBE_COMMITS)
    registry = FakeRegistry(**VIBE_REGISTRY)
    report = asyncio.run(scan_local(str(repo), registry=registry))
    report["_registry"] = registry
    return report


def test_secret_in_current_code_with_line_number(vibe_report):
    [f] = [f for f in by_id(vibe_report, "repo.secret_in_code") if f["evidence"]["type"] == "secret.stripe_live"]
    assert f["severity"] == "critical" and f["location"] == "src/lib/pay.ts:3"
    assert STRIPE_LIVE not in json.dumps({k: v for k, v in vibe_report.items() if k != "_registry"})


def test_deleted_env_file_and_its_secrets_found_in_history(vibe_report):
    assert by_id(vibe_report, "repo.env_in_history")[0]["evidence"]["commit"]
    hist = by_id(vibe_report, "repo.secret_in_history")
    assert any(f["evidence"]["type"] == "secret.supabase_service_role" and f["severity"] == "critical" for f in hist)
    # The Stripe key that's still in the code is reported once, as "in code", not again as history.
    assert not any(f["evidence"]["type"] == "secret.stripe_live" and f["evidence"]["match"].endswith(STRIPE_LIVE[-4:])
                   for f in hist)


def test_lovable_style_public_env_is_not_flagged(vibe_report):
    assert "repo.env_committed" not in ids(vibe_report)
    assert "repo.gitignore_env_missing" in ids(vibe_report)


def test_public_env_var_secret(vibe_report):
    [f] = by_id(vibe_report, "repo.public_env_secret")
    assert "VITE_OPENAI_API_KEY" in f["title"] and f["location"] == "src/lib/ai.ts:1"


def test_supabase_rls_and_open_policies(vibe_report):
    missing = {f["title"] for f in by_id(vibe_report, "repo.supabase_rls_missing")}
    assert missing == {"No Row Level Security found for table 'profiles'"}  # auth_audit fixed in a later migration
    policies = {f["evidence"]["command"]: f for f in by_id(vibe_report, "repo.supabase_policy_open")}
    assert policies["select"]["severity"] == "medium"
    assert policies["all"]["severity"] == "high" and "any logged-in user" in policies["all"]["title"]


def test_firebase_open_rules(vibe_report):
    assert by_id(vibe_report, "repo.firebase_rules_open")[0]["severity"] == "critical"


def test_dependency_risks(vibe_report):
    [nf_npm] = [f for f in by_id(vibe_report, "dep.not_found") if "react-router-domm" in f["title"]]
    assert "react-router-dom" in nf_npm["fix"]
    [nf_py] = [f for f in by_id(vibe_report, "dep.not_found") if "reqeusts" in f["title"]]
    assert "requests" in nf_py["fix"]
    [typo] = by_id(vibe_report, "dep.typosquat")
    assert "'lodahs'" in typo["title"] and "'lodash'" in typo["title"]
    [new] = by_id(vibe_report, "dep.too_new")
    assert new["severity"] == "high"  # brand new + install script
    [vuln] = by_id(vibe_report, "dep.vulnerable")
    assert vuln["severity"] == "high" and "4.17.21" in vuln["fix"]
    assert {"repo.no_lockfile", "repo.unpinned_python"} <= set(ids(vibe_report))


def test_non_registry_specs_skipped_and_aliases_resolved(vibe_report):
    queried = {n for _, n, _ in vibe_report["_registry"].osv_queries}
    assert "local-ui" not in queried
    looked_up = deps.parse({"package.json": json.dumps({"dependencies": {"a": "npm:left-pad@^1.3.0", "b": "file:x",
                                                                         "c": "github:o/r", "d": "workspace:*"}})}, [])
    assert set(looked_up.direct) == {("npm", "left-pad")}


def test_committed_node_modules_counted_not_scanned(vibe_report):
    [junk] = by_id(vibe_report, "repo.committed_junk")
    assert "node_modules" in junk["title"]
    assert not any("node_modules" in (f["location"] or "") for f in by_id(vibe_report, "repo.secret_in_code"))


def test_vibe_repo_scores_f_and_detects_stack(vibe_report):
    assert vibe_report["grade"] == "F"
    assert "Lovable" in vibe_report["stack"]["builder"]
    assert "Supabase" in vibe_report["stack"]["backend"] and "Vite" in vibe_report["stack"]["framework"]
    assert vibe_report["coverage"]["commits_in_history"] == 3


# --- A well-maintained repo: should come out clean ----------------------------------

async def test_clean_repo_has_no_security_findings(tmp_path):
    repo = make_repo(tmp_path, [{
        "package.json": json.dumps({"dependencies": {"react": "^18.3.1", "@supabase/supabase-js": "^2.45.0"}}),
        "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
            "": {"name": "app"}, "node_modules/react": {"version": "18.3.1"},
            "node_modules/@supabase/supabase-js": {"version": "2.45.0"}}}),
        ".gitignore": "node_modules\n.env\n.env.*\n!.env.example\n",
        ".env.example": "VITE_SUPABASE_URL=\nOPENAI_API_KEY=your-key-here\n",
        "supabase/migrations/001.sql": "create table notes (id serial, user_id uuid);\n"
                                       "alter table notes enable row level security;\n"
                                       'create policy "own" on notes for all using (auth.uid() = user_id);\n',
        "src/App.tsx": "export default function App() { return null }\n",
    }])
    registry = FakeRegistry()
    report = await scan_local(str(repo), registry=registry)
    assert [f for f in report["findings"] if f["category"] == "security"] == []
    assert report["grade"] == "A"
    assert "Row Level Security enabled on all 1 tables in migrations" in report["passed"]
    assert ("npm", "@supabase/supabase-js", "2.45.0") in registry.osv_queries  # lockfile versions used for CVEs


# --- Git safety ---------------------------------------------------------------------

async def test_symlinks_in_repo_are_never_followed(tmp_path):
    repo = make_repo(tmp_path, [{"README.md": "hi\n"}])
    # Craft a symlink entry pointing outside the repo without needing OS symlink support.
    sha = git(repo, "hash-object", "-w", "--stdin", stdin=b"/etc/passwd").decode().strip()
    git(repo, "update-index", "--add", "--cacheinfo", f"120000,{sha},leak")
    git(repo, "commit", "-q", "-m", "symlink")
    tree = await Repo(str(repo / ".git")).head_tree()
    assert [e.path for e in tree] == ["README.md"]


@pytest.mark.parametrize("url", ["ext::sh -c touch% /tmp/pwned", "ssh://git@github.com/a/b.git",
                                 "git://github.com/a/b.git", "--upload-pack=touch /tmp/x"])
async def test_clone_refuses_dangerous_urls(url, tmp_path):
    with pytest.raises(GitError):
        await clone(url, str(tmp_path / "x"))


@pytest.mark.parametrize("url,expected", [
    ("https://github.com/owner/repo", ("owner", "repo")),
    ("github.com/owner/repo.git", ("owner", "repo")),
    ("https://github.com/owner/my.repo/tree/main/src", ("owner", "my.repo")),
    ("https://github.com.evil.com/owner/repo", None),
    ("https://gitlab.com/owner/repo", None),
    ("https://github.com/owner/..", None),
    ("https://github.com/owner/repo@evil.com", None),
    ("https://github.com/-owner/repo;rm -rf /", None),
])
def test_parse_github_url(url, expected):
    assert parse_github_url(url) == expected


async def test_not_a_repo(tmp_path):
    with pytest.raises(ScanError):
        await scan_local(str(tmp_path))


# --- .env value classification (cases taken from real repos) ------------------------

@pytest.mark.parametrize("key,value,secret", [
    # config, however long: not secrets
    ("SMTP_HOST", "smtp.mailprovider.com", False),
    ("FIRST_SUPERUSER", "admin@example.com", False),
    ("STACK_NAME", "full-stack-fastapi-project", False),
    ("VITE_SUPABASE_URL", SUPABASE_URL, False),
    ("VITE_SUPABASE_PUBLISHABLE_KEY", ANON, False),
    ("NODE_ENV", "production", False),
    # placeholders: not secrets
    ("SECRET_KEY", "changethis", False),
    ("OPENAI_API_KEY", "your-key-here", False),
    ("DATABASE_URL", "postgresql://postgres:changethis@db:5432/app", False),
    ("JWT_SECRET", "${JWT_SECRET}", False),
    # real secrets
    ("SECRET_KEY", "f8a7c1d93b2e4a6f", True),
    ("DATABASE_URL", "postgresql://postgres:Xk29!pq7@db.example.com:5432/app", True),
    ("VITE_OPENAI_API_KEY", "sk-proj-abcdefghijkl", True),
    ("STRIPE", STRIPE_LIVE, True),  # recognised by format even under a vague name
])
def test_env_value_classification(key, value, secret):
    from vibeaudit.repo.code_checks import env_value_is_secret
    assert env_value_is_secret(key, value) is secret


# --- public env var secrets: real uses only ---------------------------------------------

@pytest.mark.parametrize("path,text,expected", [
    # read as env vars in app code: caught
    ("src/ai.ts", "const k = import.meta.env.VITE_OPENAI_API_KEY;", ["VITE_OPENAI_API_KEY"]),
    ("app/page.tsx", "fetch(url, {headers: {key: process.env.NEXT_PUBLIC_STRIPE_SECRET}})", ["NEXT_PUBLIC_STRIPE_SECRET"]),
    # assigned in env / CI / container files: caught
    (".env.production", "VITE_GEMINI_API_KEY=abc", ["VITE_GEMINI_API_KEY"]),
    (".github/workflows/deploy.yml", "    VITE_OPENAI_API_KEY: ${{ secrets.OPENAI }}", ["VITE_OPENAI_API_KEY"]),
    ("Dockerfile", "ENV NEXT_PUBLIC_DATABASE_URL=postgres://x", ["NEXT_PUBLIC_DATABASE_URL"]),
    # not env var uses: ignored
    ("scanner/rules.py", "PUBLIC_ENV_SECRET_RE = re.compile(...)", []),
    ("src/config.ts", "// remember: never use VITE_OPENAI_API_KEY in the browser", []),
    ("tests/test_x.py", "x = import.meta.env.VITE_OPENAI_API_KEY", []),
    ("README.md", "Set `import.meta.env.VITE_OPENAI_API_KEY`", []),
    ("src/sb.ts", "createClient(url, import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY)", []),
])
def test_public_env_secret_uses(path, text, expected):
    from vibeaudit.repo.code_checks import public_env_secret_uses
    assert [v for v, _ in public_env_secret_uses(text, path)] == expected


def test_ignore_marker_also_covers_public_variables():
    from vibeaudit.repo import code_checks

    line = "const k = import.meta.env.VITE_OPENAI_API_KEY;"
    for text, flagged in ((line, True), (line + " // vibeaudit:ignore", False)):
        found = code_checks.check({"src/a.ts": text}, ["src/a.ts"])[0]
        assert any(f.id == "repo.public_env_secret" for f in found) is flagged
