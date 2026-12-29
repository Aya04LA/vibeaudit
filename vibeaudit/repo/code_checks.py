"""Checks on the files at HEAD."""

from __future__ import annotations

import fnmatch
import posixpath
import re

from ..findings import RULES, Finding, make, secret_name
from ..secretpatterns import JWT_RE, jwt_claims, mask, matches

ENV_FILE_RE = re.compile(r"(^|/)\.env(\.[\w.-]+)?$")
ENV_TEMPLATE_RE = re.compile(r"\.(example|sample|template|dist|defaults?)$|\.env\.(test|ci)$", re.I)
_PUBLIC_SECRET_NAME = (
    r"((?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_[A-Z0-9_]*?"
    r"(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|OPENAI|ANTHROPIC|CLAUDE|GROQ|GEMINI|MISTRAL|REPLICATE|STRIPE_SK|"
    r"SENDGRID|RESEND|TWILIO_AUTH|DATABASE_URL|DB_PASSWORD|ADMIN_PASSWORD)[A-Z0-9_]*)\b"
)
PUBLIC_ENV_SECRET_RE = re.compile(r"\b" + _PUBLIC_SECRET_NAME)
# In code, only count the name when it's read as an env var...
PUBLIC_ENV_READ_RE = re.compile(
    r"(?:import\.meta\.env\.|process\.env\.|\benv\.|\benv\[\s*['\"]|getenv\(\s*['\"]|Deno\.env\.get\(\s*['\"])"
    + _PUBLIC_SECRET_NAME
)
# ...and in env/CI/shell files, when it's assigned at the start of a line.
PUBLIC_ENV_ASSIGN_RE = re.compile(r"^[ \t]*(?:export[ \t]+|ENV[ \t]+|-[ \t]+)?" + _PUBLIC_SECRET_NAME + r"[ \t]*[=:]", re.M)
ENV_LIKE_FILE_RE = re.compile(r"(^|/)(\.env[\w.-]*|Dockerfile[\w.-]*|[\w.-]+\.(ya?ml|sh|toml))$", re.I)
PUBLIC_PREFIX_RE = re.compile(r"(VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_")
# Publishable/anon keys are meant to be public even when the name looks scary.
PUBLIC_ENV_OK_RE = re.compile(r"PUBLISHABLE|ANON|_PK_|PUBLIC_KEY$|SITE_KEY|CLIENT_ID")

ENV_USAGE_RE = re.compile(
    r"import\.meta\.env\.|process\.env\.[A-Z]|os\.environ|os\.getenv\(|load_dotenv|require\(['\"]dotenv|from ['\"]dotenv|"
    r"Deno\.env\.get|env\(['\"][A-Z]"
)
# Env vars read in tests (CI settings) or shown in docs don't imply a secrets file.
TEST_OR_DOC_RE = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|docs?|examples?)/|\.(test|spec)\.\w+$|\.(md|mdx|rst|txt)$", re.I)
JUNK_DIRS = {
    "node_modules": re.compile(r"(^|/)node_modules/"),
    "virtualenv": re.compile(r"(^|/)(\.?venv|env)/(lib|Lib|bin|Scripts)/"),
    "__pycache__": re.compile(r"(^|/)__pycache__/"),
}
SKIP_SECRET_SCAN = re.compile(
    r"(^|/)(node_modules|\.?venv|vendor|dist|build)/|(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock|"
    r"\.min\.js|\.map|\.svg)$"
)
MAX_SCAN_BYTES = 1024 * 1024


def is_env_file(path: str) -> bool:
    return bool(ENV_FILE_RE.search(path)) and not ENV_TEMPLATE_RE.search(path)


SECRET_KEY_NAME_RE = re.compile(
    r"SECRET|PASSWORD|PASSWD|_PASS$|^PASS$|TOKEN(?!IZ|S$|S?_(?:LIMIT|COUNT|MODEL|TTL|EXP))|API_?KEY|PRIVATE|CREDENTIAL|SALT|SIGNING|_KEY$|^KEY$", re.I
)
LOCAL_URL_RE = re.compile(r"@(localhost|127\.[\d.]+|0\.0\.0\.0|host\.docker\.internal)(:|/|$)", re.I)
URL_CREDENTIALS_RE = re.compile(r"^[a-z][\w+.-]*://[^:/@\s]*:([^@\s]+)@", re.I)

PLACEHOLDER_RE = re.compile(
    r"^(change[-_]?(this|me|it)|your[-_]|xx+|\*+|<.*>|\$\{.*\}|\{\{.*\}\}|replace[-_]?(me|with)|placeholder|example|"
    r"dummy|todo|insert[-_]|enter[-_]|put[-_]|sk_test_x+|"
    r"(my[-_]?)?(super[-_]?)?(test|secret|password|none|null|undefined)([-_]?(key|token|value))?\d{0,4}$)|[-_]here$",
    re.I,
)


def env_line(line: str) -> tuple[str, str] | None:
    m = re.match(r"\s*(?:export\s+)?([A-Za-z0-9_]+)\s*=\s*['\"]?([^'\"\s#]*)", line)
    return (m.group(1), m.group(2)) if m else None


def env_value_is_secret(key: str, value: str) -> bool:
    """Would this .env value be a real secret (not config, not a placeholder)?

    Secret if the value matches a known key format, is a connection string with a
    real password, or the key's *name* says it's sensitive. Hostnames, emails,
    project names etc. are config, however long they are.
    """
    if not value or PLACEHOLDER_RE.match(value):
        return False
    if find_secrets(value):
        return True
    creds = URL_CREDENTIALS_RE.match(value)
    if creds:
        password = creds.group(1)
        if LOCAL_URL_RE.search(value):
            return False
        return len(password) >= 4 and not PLACEHOLDER_RE.match(password)
    if len(value) < 8 or re.fullmatch(r"true|false|\d+(\.\d+)?", value, re.I) or re.match(r"https?://", value):
        return False
    if PUBLIC_ENV_OK_RE.search(key):  # anon / publishable keys
        return False
    if PUBLIC_PREFIX_RE.match(key):
        return bool(PUBLIC_ENV_SECRET_RE.search(key))  # e.g. VITE_OPENAI_API_KEY
    return bool(SECRET_KEY_NAME_RE.search(key))


def public_env_secret_uses(text: str, path: str):
    """Yield (variable, offset) where a secret-looking public env var is read or set.

    Tests and docs are skipped: they mention these names as examples.
    """
    if SKIP_SECRET_SCAN.search(path) or TEST_OR_DOC_RE.search(path):
        return
    pattern = PUBLIC_ENV_ASSIGN_RE if ENV_LIKE_FILE_RE.search(path) else PUBLIC_ENV_READ_RE
    for m in pattern.finditer(text):
        var = m.group(1)
        if not PUBLIC_ENV_OK_RE.search(var) and not _ignored(text, m.start(1)):
            yield var, m.start(1)


def secret_severity(secret_rule_id: str) -> str:
    return RULES[secret_rule_id].severity


KEY_MATERIAL_RE = re.compile(r"[A-Za-z0-9+/=]{20,64}")
IGNORE_MARK = "vibeaudit:ignore"


def _ignored(text: str, pos: int) -> bool:
    """A comment with `vibeaudit:ignore` on the same line marks a key as known and harmless (a test fixture)."""
    end = text.find("\n", pos)
    return IGNORE_MARK in text[text.rfind("\n", 0, pos) + 1 : end if end >= 0 else len(text)]


def find_secrets(text: str) -> list[tuple[str, str, int, dict]]:
    """Return (rule_id, value, line_no, extra) for every secret in `text`."""
    hits = []
    for rule_id, value, pos in matches(text):
        if _ignored(text, pos):
            continue
        if rule_id == "secret.private_key":  # the header is the same for every key: tell them apart by what follows
            if material := KEY_MATERIAL_RE.search(text, pos + len(value), pos + len(value) + 300):
                value += "\n" + material.group(0)
        hits.append((rule_id, value, text.count("\n", 0, pos) + 1, {}))
    for m in JWT_RE.finditer(text):
        claims = jwt_claims(m.group(0))
        if claims and claims.get("role") == "service_role" and not _ignored(text, m.start()):
            hits.append(("secret.supabase_service_role", m.group(0), text.count("\n", 0, m.start()) + 1, {}))
    return hits


def secret_finding(rule_id: str, value: str, location: str, *, history_commit: str | None = None, path: str = "") -> Finding:
    name = secret_name(rule_id)
    if history_commit:
        f = make("repo.secret_in_history", location=location, name=name, commit=history_commit[:10], path=path,
                 evidence={"match": mask(value), "type": rule_id, "commit": history_commit})
    else:
        f = make("repo.secret_in_code", location=location, name=name, path=path,
                 evidence={"match": mask(value), "type": rule_id})
    f.severity = secret_severity(rule_id)
    if rule_id in ("secret.google_api_key", "secret.twilio"):  # often public on purpose: "rotate it now" would be wrong
        f.explanation, f.fix = RULES[rule_id].explanation, RULES[rule_id].fix
    return f


def _gitignore_covers_env(gitignore: str) -> bool:
    for raw in gitignore.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "!")):
            continue
        pat = line.lstrip("/").rstrip("/")
        # Either convention keeps secrets out: ignoring .env, or (Vite's default)
        # ignoring *.local and keeping secrets in .env.local.
        if fnmatch.fnmatch(".env", pat) or fnmatch.fnmatch(".env.local", pat):
            return True
    return False


def check(files: dict[str, str], all_paths: list[str]) -> tuple[list[Finding], list[str], set[str]]:
    """`files`: path -> text for scannable text files. Returns (findings, passed, secret values found)."""
    findings: list[Finding] = []
    passed: list[str] = []
    secret_values: set[str] = set()

    # Secrets in current code
    seen: set[tuple[str, str]] = set()
    for path, text in files.items():
        if SKIP_SECRET_SCAN.search(path):
            continue
        for rule_id, value, line, _ in find_secrets(text):
            secret_values.add(value)
            if (rule_id, value) in seen:
                continue
            seen.add((rule_id, value))
            findings.append(secret_finding(rule_id, value, f"{path}:{line}", path=path))
    if not any(f.severity in ("critical", "high") for f in findings):
        passed.append("No high-risk secrets in the current code")

    # Committed .env files. Lovable and Vite projects often commit a .env that
    # only holds public values (Supabase URL + anon key); that's not a leak.
    flagged_env = False
    for path in (p for p in all_paths if is_env_file(p) and not SKIP_SECRET_SCAN.search(p)):
        secret_keys = []
        for ln in files.get(path, "").splitlines():
            kv = env_line(ln)
            if kv and env_value_is_secret(*kv):
                secret_keys.append(kv[0])
        if secret_keys:
            flagged_env = True
            findings.append(make("repo.env_committed", location=path, path=path, evidence={"keys": secret_keys[:20]}))
            findings[-1].severity = "critical"
    if not flagged_env:
        passed.append("No secrets in committed .env files")

    # .gitignore: only matters for projects that actually use environment variables.
    gitignore = files.get(".gitignore")
    uses_env = any(".env" in posixpath.basename(p) for p in all_paths) or any(
        ENV_USAGE_RE.search(t) for p, t in files.items()
        if not SKIP_SECRET_SCAN.search(p) and not TEST_OR_DOC_RE.search(p)
    )
    if uses_env:
        if gitignore is None or not _gitignore_covers_env(gitignore):
            findings.append(make("repo.gitignore_env_missing", location=".gitignore",
                                 evidence={"gitignore_exists": gitignore is not None}))
        else:
            passed.append(".gitignore excludes .env files")

    # Secrets routed through public env vars (VITE_OPENAI_API_KEY, ...)
    seen_vars: set[str] = set()
    for path, text in files.items():
        for var, pos in public_env_secret_uses(text, path):
            if var in seen_vars:
                continue
            seen_vars.add(var)
            line = text.count("\n", 0, pos) + 1
            findings.append(make("repo.public_env_secret", location=f"{path}:{line}", var=var))

    # Committed dependency/cache folders
    for what, pattern in JUNK_DIRS.items():
        count = sum(1 for p in all_paths if pattern.search(p))
        if count:
            findings.append(make("repo.committed_junk", what=what, count=count, evidence={"files": count}))

    return findings, passed, secret_values
