"""Supabase Row Level Security (from SQL migrations) and Firebase Security Rules.

This is where most vibe-coded data leaks actually come from: the database is
reachable from the browser by design, and the only protection is these rules.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..findings import Finding, make

_NAME = r'(?:"(?:[^"]|"")+"|[A-Za-z_][\w$]*)'
_IDENT = rf"(?:{_NAME}\s*\.\s*)?{_NAME}"
CREATE_TABLE_RE = re.compile(rf"\bcreate\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?({_IDENT})", re.I)
DROP_TABLE_RE = re.compile(rf"\bdrop\s+table\s+(?:if\s+exists\s+)?({_IDENT}(?:\s*,\s*{_IDENT})*)", re.I)
ALTER_TABLE_RE = re.compile(rf"\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?({_IDENT})\s+(.*)", re.I | re.S)
RLS_RE = re.compile(r"\b(enable|disable)\s+row\s+level\s+security", re.I)
RENAME_RE = re.compile(rf"^rename\s+to\s+({_NAME})", re.I)
SET_SCHEMA_RE = re.compile(rf"^set\s+schema\s+({_NAME})", re.I)
POLICY_RE = re.compile(rf"\bcreate\s+policy\s+({_NAME})\s+on\s+({_IDENT})(.*)", re.I | re.S)
ALTER_POLICY_RE = re.compile(rf"\balter\s+policy\s+({_NAME})\s+on\s+({_IDENT})(.*)", re.I | re.S)
DROP_POLICY_RE = re.compile(rf"\bdrop\s+policy\s+(?:if\s+exists\s+)?({_NAME})\s+on\s+({_IDENT})", re.I)
_TRUE = r"(?:true|1\s*=\s*1|'1'\s*=\s*'1')"
ALWAYS_TRUE = re.compile(
    rf"\b(using|with\s+check)\s*\((?:\s*\()*\s*{_TRUE}\s*(?:\)|or\b)|\b(using|with\s+check)\s*\([^;]*\bor\s+{_TRUE}\s*\)", re.I)
# Roles only the server (or the database itself) uses: "true" is normal in their policies.
SERVER_ROLES = {"service_role", "postgres", "supabase_admin", "supabase_auth_admin", "dashboard_user"}
# Text that only appears in SQL written for Supabase (plain Postgres apps have no `anon` role, `auth.uid()`...).
SUPABASE_SQL_RE = re.compile(
    r"\bauth\s*\.\s*(?:uid|jwt|role|users|email)\b|\bstorage\s*\.\s*(?:buckets|objects)\b|\b(?:to|from)\s+(?:anon|authenticated|service_role)\b",
    re.I)


def _names(raw: str) -> list[str]:
    return [n[1:-1].replace('""', '"') if n.startswith('"') else n for n in re.findall(_NAME, raw)]


def _table(name: str) -> str | None:
    """Normalize to 'table' for the public schema; None for other schemas (auth, storage...)."""
    parts = _names(name)
    if len(parts) == 2 and parts[0].lower() != "public":
        return None
    return parts[-1].lower()


_SQL_TOKEN_RE = re.compile(r"""--[^\n]*|/\*|'(?:[^']|'')*'|"(?:[^"]|"")*"|\$(\w*)\$|;""")


def split_sql(sql: str) -> list[tuple[str, int, list[str]]]:
    """[(statement without comments, offset, bodies of its $$...$$ blocks)].

    Quotes are respected, so a `;`, `--` or `/*` inside a string or a name (`'image/*'`) is just text.
    """
    out: list[tuple[str, int, list[str]]] = []
    text, bodies, pos, start = [], [], 0, 0

    def close(end: int) -> None:
        nonlocal text, bodies
        statement = "".join(text)
        if statement.strip():
            out.append((statement.strip(), start + len(statement) - len(statement.lstrip()), bodies))
        text, bodies = [], []

    while m := _SQL_TOKEN_RE.search(sql, pos):
        text.append(sql[pos : m.start()])
        token, pos = m.group(0), m.end()
        if token == ";":
            close(m.start())
            start = pos
        elif token.startswith("--"):
            text.append(" " * len(token))
        elif token == "/*":
            depth = 1  # Postgres comments nest
            while depth and (c := re.compile(r"/\*|\*/").search(sql, pos)):
                depth += 1 if c.group(0) == "/*" else -1
                pos = c.end()
            if depth:
                pos = len(sql)
            text.append(" " * (pos - m.start()))
        elif token.startswith("$"):
            end = sql.find(token, pos)
            end = len(sql) if end < 0 else end
            bodies.append(sql[pos:end])
            pos = min(len(sql), end + len(token))
            text.append(" " * (pos - m.start()))
        else:
            text.append(token)
    text.append(sql[pos:])
    close(len(sql))
    return out


@dataclass
class _State:
    created: dict[str, str] = field(default_factory=dict)  # table -> file that created it
    rls: dict[str, bool] = field(default_factory=dict)
    policies: dict[tuple[str, str], tuple[str, str]] = field(default_factory=dict)  # (table, policy) -> (body, path)
    dynamic_rls: bool = False  # RLS is switched on by code we can't evaluate


def _apply(sql: str, path: str, state: _State) -> None:
    for statement, _, bodies in split_sql(sql):
        if re.match(r"do\b", statement, re.I):
            for body in bodies:
                if re.search(r"\bexecute\b", body, re.I) and RLS_RE.search(body):
                    state.dynamic_rls = True  # e.g. a loop over every table
                _apply(re.sub(r"\b(?:begin|then|loop|else)\b", ";", body, flags=re.I), path, state)
        elif m := CREATE_TABLE_RE.match(statement):
            if (table := _table(m.group(1))) is not None:
                state.created.setdefault(table, path)
                state.rls.setdefault(table, False)
        elif m := DROP_TABLE_RE.match(statement):
            for raw in re.findall(_IDENT, m.group(1)):
                table = _table(raw)
                state.created.pop(table, None)
                state.rls.pop(table, None)
                state.policies = {k: v for k, v in state.policies.items() if k[0] != table}
        elif m := ALTER_TABLE_RE.match(statement):
            table, action = _table(m.group(1)), m.group(2)
            if table is None:
                continue
            for switch in RLS_RE.finditer(action):
                state.rls[table] = switch.group(1).lower() == "enable"
            new = RENAME_RE.match(action)
            schema = SET_SCHEMA_RE.match(action)
            if new or (schema and _names(schema.group(1))[0].lower() != "public"):
                target = _names(new.group(1))[0].lower() if new else None
                for store in (state.created, state.rls):
                    if table in store:
                        value = store.pop(table)
                        if target:
                            store[target] = value
                state.policies = {(target if t == table else t, n): v for (t, n), v in state.policies.items()
                                  if t != table or target}
        elif m := DROP_POLICY_RE.match(statement):
            state.policies.pop((_table(m.group(2)), _names(m.group(1))[0]), None)
        elif m := (POLICY_RE.match(statement) or ALTER_POLICY_RE.match(statement)):
            table, name = _table(m.group(2)), _names(m.group(1))[0]
            if table is None:
                continue
            body = m.group(3)
            if re.match(r"alter", statement, re.I) and (table, name) in state.policies:
                old = state.policies[table, name][0]
                if not re.search(r"\b(?:using|with\s+check)\b", body, re.I):
                    body = old + body  # only the role or the name changed
                else:
                    body = "".join(re.findall(r"\bfor\s+\w+\s|\bto\s+[\w, ]+?(?=\s+using|\s+with|$)", old, re.I)) + " " + body
            state.policies[table, name] = (body, path)


def check_supabase(sql_files: dict[str, str]) -> tuple[list[Finding], list[str]]:
    """`sql_files`: path -> SQL. Applied in path order (migrations are timestamp-named)."""
    state = _State()
    for path in sorted(sql_files):
        _apply(sql_files[path], path, state)
    created, rls = state.created, state.rls

    open_policies: list[tuple[str, str, str, str, bool]] = []  # (policy, table, action, path, logged_in_only)
    for (table, name), (body, path) in state.policies.items():
        if not ALWAYS_TRUE.search(body):
            continue
        to = re.search(r"\bto\s+([\w\s,\"]+?)(?=\s+using\b|\s+with\s+check\b|\s*$)", body, re.I)
        roles = {n.lower() for n in _names(to.group(1))} if to else {"public"}
        if roles <= SERVER_ROLES:
            continue
        cmd = re.search(r"\bfor\s+(select|insert|update|delete|all)\b", body, re.I)
        open_policies.append((name, table, cmd.group(1).lower() if cmd else "all", path,
                              roles - SERVER_ROLES == {"authenticated"}))

    findings: list[Finding] = []
    for table, path in created.items():
        if not rls.get(table):
            f = make("repo.supabase_rls_missing", location=path, table=table)
            if state.dynamic_rls:
                f.severity = "low"
                f.explanation += (" A migration also switches security on from inside a script, which this check can't "
                                  "follow, so this table may be covered already: confirm it in the dashboard.")
            findings.append(f)
    for name, table, action, path, logged_in_only in open_policies:
        if table not in created and table not in rls:
            continue
        verb = {"select": "read every row of", "insert": "insert into", "update": "update every row of",
                "delete": "delete every row of", "all": "read and change every row of"}[action]
        f = make("repo.supabase_policy_open", location=path, policy=name, table=table, action=verb,
                 who="any logged-in user" if logged_in_only else "anyone",
                 who_detail=("every logged-in user, not just the row's owner" if logged_in_only
                             else "everyone, including people who aren't logged in"),
                 evidence={"command": action, "role": "authenticated" if logged_in_only else "public"})
        if action == "select":
            # Public read can be intentional (blog posts, product listings).
            f.severity = "medium"
            f.explanation += " If this table only holds public content, this is fine."
        findings.append(f)

    passed = []
    if created and not findings:
        passed.append(f"Row Level Security enabled on all {len(created)} tables in migrations")
    return findings, passed


ALLOW_RE = re.compile(r"\ballow\s+([a-z, \t\r\n]{1,80}?)\s{0,20}(?::\s{0,20}if\b([^;]{1,4000}))?;", re.I)
MATCH_RE = re.compile(r"\bmatch\s+(/[^\n]{1,300}?)\s*\{\s*$", re.M)
TEST_MODE_RE = re.compile(r"^request\.time\s*<\s*timestamp\.date\([^)]*\)$", re.I)
RTDB_RULE_RE = re.compile(r'"\.(read|write)"\s{0,20}:\s{0,20}(true|"[^"\n]{1,2000}")')


def _condition(raw: str) -> str:
    """'open', 'test' (open until a date) or 'checked'."""
    cond = re.sub(r"\s+", " ", raw).strip()
    while cond.startswith("(") and cond.endswith(")") and ")" not in cond[1:-1].split("(")[0]:
        cond = cond[1:-1].strip()
    if cond == "true" or re.match(r"true\s*\|\|", cond) or re.search(r"\|\|\s*true$", cond):
        return "open"
    return "test" if TEST_MODE_RE.match(cond) or re.fullmatch(r"now\s*<\s*\d+", cond) else "checked"


def check_firebase(rule_files: dict[str, str]) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    for path, text in sorted(rule_files.items()):
        # Blank comments out without moving anything, so offsets still give the right line. The
        # lookbehinds keep `https://` and the `/{path=**}/x` of a wildcard match.
        clean = re.sub(r"(?<![:*])/\*.*?\*/|(?<![:\w])//[^\n]*", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
        rules: list[tuple[str, str, bool, bool, int]] = []  # (state, what, reads, writes, offset)
        if path.endswith(".json"):
            for m in RTDB_RULE_RE.finditer(clean):
                rules.append((_condition(m.group(2).strip('"')), m.group(1), m.group(1) == "read", m.group(1) == "write", m.start()))
        else:
            places = [(m.start(), m.group(1)) for m in MATCH_RE.finditer(clean)]
            for m in ALLOW_RE.finditer(clean):
                verbs = set(re.findall(r"[a-z]+", m.group(1).lower()))
                where = next((name for pos, name in reversed(places) if pos < m.start()), "")
                rules.append(("open" if m.group(2) is None else _condition(m.group(2)), where,
                              bool(verbs & {"read", "get", "list"}), bool(verbs & {"write", "create", "update", "delete"}), m.start()))
        for state, what, reads, writes, pos in rules:
            if state == "checked":
                continue
            line = text.count("\n", 0, pos) + 1
            f = make("repo.firebase_rules_open" if state == "open" else "repo.firebase_rules_test_mode",
                     location=f"{path}:{line}", path=path, evidence={"rule": what, "reads": reads, "writes": writes})
            if state == "open" and not writes:
                # Public reads can be intentional (blog posts, product listings), like Supabase's `for select`.
                f.severity = "medium"
                f.title = f"Firebase rules let anyone read {what or 'your data'}"
                f.explanation = ("Everyone can read this data without logging in. If it only holds public content, "
                                 "this is fine; if it holds anything about your users, it's a leak.")
            elif what.startswith("/"):
                f.title += f": {what}"
            findings.append(f)
    passed = ["Firebase rules require conditions"] if rule_files and not findings else []
    return findings, passed


def is_supabase_sql(path: str) -> bool:
    return path.endswith(".sql")


def supabase_sql(files: dict[str, str], *, uses_supabase: bool = False) -> dict[str, str]:
    """The SQL files that describe a Supabase database. A plain Postgres app has no Row Level
    Security and doesn't need it: only its own server can reach the database."""
    sql = {p: t for p, t in files.items() if is_supabase_sql(p)}
    if uses_supabase or any(re.search(r"(^|/)supabase/", p) or SUPABASE_SQL_RE.search(t) for p, t in sql.items()):
        return sql
    return {}


def is_firebase_rules(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name in ("firestore.rules", "storage.rules", "database.rules.json") or name.endswith(".rules")
