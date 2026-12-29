"""Labelled examples: what must be reported and what must not.

Every case is a tiny repository. Keys are made up while the benchmark runs (with a fixed seed),
so no key-shaped text is stored here.
"""

from __future__ import annotations

import base64
import json
import random
import string
from dataclasses import dataclass

ALNUM, HEX, UPPER = string.ascii_letters + string.digits, "0123456789abcdef", string.ascii_uppercase + "234567"
_random = random.Random(2026)


@dataclass(frozen=True)
class Case:
    group: str
    name: str
    files: dict[str, str]
    problem: bool  # should the scan report something from this group?


def _chars(n: int, alphabet: str = ALNUM) -> str:
    return "".join(_random.choice(alphabet) for _ in range(n))


def jwt(claims: dict) -> str:
    parts = ({"alg": "HS256", "typ": "JWT"}, claims)
    return ".".join([*(base64.urlsafe_b64encode(json.dumps(p).encode()).rstrip(b"=").decode() for p in parts), _chars(43)])


KEYS = {
    "Stripe live": lambda: "sk_" + "live_" + _chars(24), "Stripe restricted": lambda: "rk_" + "live_" + _chars(24),
    "Stripe webhook": lambda: "whsec_" + _chars(32), "OpenAI": lambda: "sk-proj-" + _chars(74) + "T3BlbkFJ" + _chars(74),
    "Anthropic": lambda: "sk-ant-" + "api03-" + _chars(93) + "AA", "OpenRouter": lambda: "sk-or-" + "v1-" + _chars(64, HEX),
    "Groq": lambda: "gsk_" + _chars(52), "Hugging Face": lambda: "hf_" + _chars(34), "Replicate": lambda: "r8_" + _chars(37),
    "GitHub": lambda: "ghp_" + _chars(36), "GitHub fine-grained": lambda: "github_pat_" + _chars(22) + "_" + _chars(59),
    "GitLab": lambda: "glpat-" + _chars(20), "npm": lambda: "npm_" + _chars(36), "AWS key ID": lambda: "AKIA" + _chars(16, UPPER),
    "Slack": lambda: "xoxb-" + _chars(12, string.digits) + "-" + _chars(24),
    "SendGrid": lambda: "SG." + _chars(22) + "." + _chars(43), "Resend": lambda: "re_" + _chars(8) + "_" + _chars(24),
    "Mailgun": lambda: "key-" + _chars(32, HEX), "Supabase secret": lambda: "sb_secret_" + _chars(31),
    "Supabase access token": lambda: "sbp_" + _chars(40, HEX), "Google OAuth": lambda: "GOCSPX-" + _chars(28),
    "Supabase service_role": lambda: jwt({"iss": "supabase", "role": "service_role"}),
    "Postgres URL": lambda: f"postgresql://app:{_chars(16)}@db.{_chars(8, HEX)}.example-host.net:5432/app",
    "MongoDB URL": lambda: f"mongodb+srv://app:{_chars(16)}@cluster0.{_chars(5, HEX)}.mongodb.net/app",
    "Private key": lambda: "-----BEGIN " + "PRIVATE KEY-----\\n" + _chars(64) + "\\n-----END PRIVATE KEY-----",
}
PLACES = {
    "TypeScript": ("src/lib/client.ts", 'export const client = create("{}");\n'),
    "Python": ("app/settings.py", "KEY = '{}'\n"),
    "JSON": ("config/production.json", '{{"credentials": {{"value": "{}"}}}}\n'),
    "YAML": ("deploy/values.yaml", 'service:\n  credential: "{}"\n'),
}


def _secrets():
    for key, make in KEYS.items():
        for place, (path, template) in PLACES.items():
            yield Case("Leaked keys", f"{key} in {place}", {path: template.format(make())}, True)
    hidden = KEYS["Stripe live"]()
    # Real leaks that key formats can't show. They're here so the number below is honest about them.
    for name, text in {
        "password with no known format": f'const password = "{_chars(14)}";\n',
        "own signing secret": f'const JWT_SECRET = "{_chars(40)}";\n',
        "basic auth in a header": f'headers = {{"Authorization": "Basic {base64.b64encode(("admin:" + _chars(12)).encode()).decode()}"}}\n',
        "key split in two": f'const k = "{hidden[:15]}" + "{hidden[15:]}";\n',
        "key in base64": f'const k = atob("{base64.b64encode(hidden.encode()).decode()}");\n',
        "AWS secret under another name": f'const s = "{_chars(40)}";\n',
        "database password in separate fields": f'connect({{host: "db.example-host.net", user: "app", password: "{_chars(14)}"}});\n',
        "Azure storage key": f'AccountKey={base64.b64encode(_chars(64).encode()).decode()}\n',
    }.items():
        yield Case("Leaked keys", name, {"src/config.ts": text}, True)
    for name, (path, text) in {
        "Stripe placeholder": ("src/a.ts", 'const k = "sk_' + 'live_' + "x" * 24 + '";'),
        "Stripe placeholder in words": ("README.md", "STRIPE_KEY=sk_" + "live_your_key_goes_here_please"),
        "Stripe publishable key": ("src/a.ts", f'loadStripe("pk_live_{_chars(24)}");'),
        "AWS documentation key": ("README.md", "AKIA" + "IOSFODNN7EXAMPLE"),
        "OpenAI placeholder": ("src/a.ts", 'const k = "sk-...";'),
        "read from the environment": ("src/a.ts", "const k = process.env.STRIPE_SECRET_KEY;"),
        "Supabase anon key": ("src/a.ts", f'createClient(url, "{jwt({"iss": "supabase", "role": "anon"})}");'),
        "Supabase publishable key": ("src/a.ts", f'const k = "sb_publishable_{_chars(31)}";'),
        "local database URL": ("docker-compose.yml", "postgres://postgres:postgres@localhost:5432/app"),
        "compose service URL": ("docker-compose.yml", f"postgres://app:{_chars(12)}@db:5432/app"),
        "database URL template": ("README.md", "postgresql://user:password@host.example.com:5432/db"),
        "database URL from variables": ("src/a.ts", "`postgres://${user}:${password}@${host}/db`"),
        "private key header in a check": ("src/a.ts", 'if (k.startsWith("-----BEGIN ' + 'PRIVATE KEY-----")) load(k);'),
        "public key": ("src/a.pem", "-----BEGIN PUBLIC KEY-----\n" + _chars(64) + "\n-----END PUBLIC KEY-----"),
        "git commit hash": ("src/a.ts", f'const commit = "{_chars(40, HEX)}";'),
        "sha256 checksum": ("src/a.ts", f'const sum = "{_chars(64, HEX)}";'),
        "subresource integrity": ("index.html", f'<script integrity="sha384-{_chars(64)}"></script>'),
        "UUID": ("src/a.ts", 'const id = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";'),
        "base64 image": ("src/a.ts", f'const img = "data:image/png;base64,{_chars(400)}";'),
        "minified code": ("src/a.min.js", f"!function(e,t){{{_chars(500)}}}();"),
        "names that start like keys": ("src/a.py", "re_exported = sk_test_helper = npm_run = hf_hub_download"),
        "CSS class": ("src/a.css", ".sk-loading-spinner-with-a-very-long-class-name-here {}"),
        "GitHub placeholder": ("README.md", "GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"),
        "Slack placeholder": ("README.md", "SLACK_TOKEN=xoxb-your-token-here"),
        "marked as a fixture": ("tests/a.ts", f'const k = "{KEYS["Stripe live"]()}"; // vibeaudit:ignore'),
    }.items():
        yield Case("Leaked keys", name, {path: text + "\n"}, False)


def _env():
    for name, line, problem in (
        ("random secret", f"SECRET_KEY={_chars(32)}", True), ("password", f"DB_PASSWORD={_chars(12)}", True),
        ("database URL", f"DATABASE_URL=postgres://app:{_chars(12)}@db.example-host.net/app", True),
        ("quoted", f'JWT_SECRET="{_chars(32)}"', True), ("export", f"export API_TOKEN={_chars(24)}", True),
        ("secret behind VITE_", f"VITE_OPENAI_API_KEY={_chars(40)}", True),  # vibeaudit:ignore
        ("unknown name", f"MY_THING={_chars(32)}", True),
        ("placeholder", "SECRET_KEY=changeme", False), ("template", "API_KEY=<your key>", False),
        ("from another variable", "API_KEY=${OTHER_KEY}", False), ("empty", "API_KEY=", False),
        ("local database", "DATABASE_URL=postgres://postgres:postgres@localhost/app", False),
        ("Supabase URL", "VITE_SUPABASE_URL=https://abcdefghijklmnopqrst.supabase.co", False),
        ("Supabase anon key", f"VITE_SUPABASE_ANON_KEY={jwt({'role': 'anon'})}", False),  # vibeaudit:ignore
        ("model setting", "TOKENIZER_MODEL=cl100k_base", False), ("number", "TOKEN_LIMIT=100000000", False),
        ("mail host", "SMTP_HOST=smtp.example-host.net", False), ("comment", f"# SECRET_KEY={_chars(32)}", False),
    ):
        yield Case("Committed .env files", name, {".env": line + "\n", ".gitignore": ".env\n"}, problem)
    yield Case("Committed .env files", "example file", {".env.example": f"SECRET_KEY={_chars(32)}\n"}, False)


def _public_env():
    # The names below are the examples themselves, so our own check on pull requests skips these lines.
    for name, path, text, problem in (
        ("Vite", "src/a.ts", "import.meta.env.VITE_OPENAI_API_KEY", True),  # vibeaudit:ignore
        ("Next.js", "app/page.tsx", "process.env.NEXT_PUBLIC_STRIPE_SECRET", True),  # vibeaudit:ignore
        ("Create React App", "src/a.js", "process.env.REACT_APP_DB_PASSWORD", True),  # vibeaudit:ignore
        ("Expo", "App.tsx", "process.env.EXPO_PUBLIC_ANTHROPIC_API_KEY", True),  # vibeaudit:ignore
        ("Dockerfile", "Dockerfile", "ENV NEXT_PUBLIC_DATABASE_URL=x", True),  # vibeaudit:ignore
        ("workflow", ".github/workflows/a.yml", "    VITE_SERVICE_ROLE_KEY: x", True),  # vibeaudit:ignore
        ("destructured", "src/a.ts", "const { VITE_OPENAI_API_KEY } = import.meta.env;", True),  # vibeaudit:ignore
        ("server only", "src/a.ts", "process.env.OPENAI_API_KEY", False),
        ("anon key", "src/a.ts", "import.meta.env.VITE_SUPABASE_ANON_KEY", False),  # vibeaudit:ignore
        ("publishable key", "src/a.ts", "import.meta.env.VITE_STRIPE_PUBLISHABLE_KEY", False),  # vibeaudit:ignore
        ("URL", "src/a.ts", "import.meta.env.VITE_API_URL", False),
        ("advice in a comment", "src/a.ts", "// never use VITE_OPENAI_API_KEY", False),  # vibeaudit:ignore
        ("documentation", "README.md", "import.meta.env.VITE_OPENAI_API_KEY", False),  # vibeaudit:ignore
    ):
        yield Case("Secrets in public variables", name, {path: text + "\n"}, problem)


T, ON = "create table notes (id serial, user_id uuid);\n", "alter table notes enable row level security;\n"


def _supabase():
    own = "create policy p on notes for all using (auth.uid() = user_id);"
    for name, sql, problem in (
        ("no RLS", T, True), ("quoted name with a space", 'create table "my notes" (id int);', True),
        ("switched off again", T + ON + "alter table notes disable row level security;", True),
        ("one of two tables", T + ON + "create table other (id int);", True),
        ("dropped and recreated", T + ON + "drop table notes;" + T, True),
        ("inside a DO block", "do $$ begin create table notes (id int); end $$;", True),
        ("everyone can write", T + ON + "create policy p on notes for all using (true);", True),
        ("everyone can read", T + ON + "create policy p on notes for select using (true);", True),
        ("any user can write", T + ON + "create policy p on notes to authenticated using (true);", True),
        ("1=1", T + ON + "create policy p on notes using (1 = 1);", True),
        ("or true", T + ON + "create policy p on notes using (auth.uid() = user_id or true);", True),
        ("with check true", T + ON + "create policy p on notes for insert with check (true);", True),
        ("opened later", T + ON + own + "alter policy p on notes using (true);", True),
        ("checks login, not owner", T + ON + "create policy p on notes for all using (auth.uid() is not null);", True),
        ("compares a column with itself", T + ON + "create policy p on notes for all using (user_id = user_id);", True),
        ("owner only", T + ON + own, False), ("RLS and no policy", T + ON, False),
        ("upper case", (T + ON).upper(), False), ("RLS inside a DO block", T + f"do $$ begin {ON} end $$;", False),
        ("several actions", T + "alter table notes add x int, enable row level security;", False),
        ("server role only", T + ON + "create policy p on notes to service_role using (true);", False),
        ("closed later", T + ON + "create policy p on notes using (true); drop policy p on notes;", False),
        ("renamed", T + "alter table notes rename to n; alter table n enable row level security;", False),
        ("dropped", T + "drop table notes;", False), ("private schema", "create table private.x (id int);", False),
        ("commented out", "-- " + T, False), ("in a string", "insert into docs values ('create table a (id int);');", False),
        ("storage policy", "create policy p on storage.objects using (bucket_id = 'a' and auth.uid() = owner);", False),
    ):
        yield Case("Supabase access rules", name, {"supabase/migrations/1.sql": sql}, problem)
    for path in ("db/schema.sql", "prisma/migrations/1/migration.sql", "migrations/0001_init.sql"):
        yield Case("Supabase access rules", f"ordinary Postgres app: {path}", {path: T}, False)


def _firebase():
    def rules(allow: str) -> dict[str, str]:
        return {"firestore.rules": "service cloud.firestore {\n match /databases/{d}/documents {\n  match /p/{id} {\n   %s\n  }\n }\n}\n" % allow}

    for name, files, problem in (
        ("everything open", rules("allow read, write: if true;"), True), ("no condition", rules("allow write;"), True),
        ("brackets", rules("allow write: if (true);"), True), ("or true", rules("allow write: if a() || true;"), True),
        ("test mode", rules("allow read, write: if request.time < timestamp.date(2030, 1, 1);"), True),
        ("public read", rules("allow read: if true;"), True),
        ("Realtime Database", {"database.rules.json": '{"rules": {".read": true, ".write": true}}'}, True),
        ("Realtime Database test mode", {"database.rules.json": '{"rules": {".write": "now < 1893456000000"}}'}, True),
        ("a function that returns true", rules("function ok() { return true; }\n allow write: if ok();"), True),
        ("owner only", rules("allow read, write: if request.auth.uid == id;"), False),
        ("any user", rules("allow read: if request.auth != null;"), False), ("closed", rules("allow read, write: if false;"), False),
        ("commented out", rules("// allow write: if true;"), False),
        ("time in a real check", rules("allow read: if request.auth != null && request.time < resource.data.end;"), False),
        ("Realtime Database login", {"database.rules.json": '{"rules": {".read": "auth != null"}}'}, False),
    ):
        yield Case("Firebase access rules", name, files, problem)


CASES = [*_secrets(), *_env(), *_public_env(), *_supabase(), *_firebase()]
