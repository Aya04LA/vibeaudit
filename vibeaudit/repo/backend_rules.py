"""Supabase Row Level Security (from SQL migrations) and Firebase Security Rules.

This is where most vibe-coded data leaks actually come from: the database is
reachable from the browser by design, and the only protection is these rules.
"""

from __future__ import annotations

import re

from ..findings import Finding, make

_IDENT = r'(?:"?[A-Za-z_][\w$]*"?\.)?"?[A-Za-z_][\w$]*"?'
CREATE_TABLE_RE = re.compile(rf"\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?({_IDENT})", re.I)
DROP_TABLE_RE = re.compile(rf"\bdrop\s+table\s+(?:if\s+exists\s+)?({_IDENT})", re.I)
RLS_RE = re.compile(
    rf"\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?({_IDENT})\s+(enable|disable)\s+row\s+level\s+security", re.I
)
POLICY_RE = re.compile(rf"\bcreate\s+policy\s+(\"[^\"]+\"|\w+)\s+on\s+({_IDENT})(.*?);", re.I | re.S)
ALWAYS_TRUE = re.compile(r"\b(using|with\s+check)\s*\(\s*\(?\s*true\s*\)?\s*\)", re.I)


def _table(name: str) -> str | None:
    """Normalize to 'table' for the public schema; None for other schemas (auth, storage...)."""
    parts = [p.strip('"') for p in name.split(".")]
    if len(parts) == 2:
        schema, table = parts
        return table.lower() if schema.lower() == "public" else None
    return parts[0].lower()


def _strip_sql_comments(sql: str) -> str:
    sql = re.sub(r"/\*.*?\*/", " ", sql, flags=re.S)
    return re.sub(r"--[^\n]*", " ", sql)


def check_supabase(sql_files: dict[str, str]) -> tuple[list[Finding], list[str]]:
    """`sql_files`: path -> SQL. Applied in path order (migrations are timestamp-named)."""
    created: dict[str, str] = {}  # table -> file that created it
    rls: dict[str, bool] = {}
    open_policies: list[tuple[str, str, str, str, bool]] = []  # (policy, table, action, path, logged_in_only)

    for path in sorted(sql_files):
        sql = _strip_sql_comments(sql_files[path])
        events = []
        for m in CREATE_TABLE_RE.finditer(sql):
            events.append((m.start(), "create", m.group(1), None))
        for m in DROP_TABLE_RE.finditer(sql):
            events.append((m.start(), "drop", m.group(1), None))
        for m in RLS_RE.finditer(sql):
            events.append((m.start(), "rls", m.group(1), m.group(2).lower() == "enable"))
        for m in POLICY_RE.finditer(sql):
            events.append((m.start(), "policy", m.group(2), (m.group(1).strip('"'), m.group(3))))

        for _, kind, raw_name, data in sorted(events, key=lambda e: e[0]):
            table = _table(raw_name)
            if table is None:
                continue
            if kind == "create":
                created.setdefault(table, path)
                rls.setdefault(table, False)
            elif kind == "drop":
                created.pop(table, None)
                rls.pop(table, None)
            elif kind == "rls":
                rls[table] = data
            elif kind == "policy":
                name, body = data
                if not ALWAYS_TRUE.search(body):
                    continue
                cmd = re.search(r"\bfor\s+(select|insert|update|delete|all)\b", body, re.I)
                action = cmd.group(1).lower() if cmd else "all"
                logged_in_only = bool(re.search(r"\bto\s+authenticated\b", body, re.I))
                open_policies.append((name, table, action, path, logged_in_only))

    findings: list[Finding] = []
    for table, path in created.items():
        if not rls.get(table):
            findings.append(make("repo.supabase_rls_missing", location=path, table=table))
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


FIRESTORE_OPEN_RE = re.compile(r"allow\s+[\w\s,]+:\s*if\s+true\s*;|allow\s+[\w\s,]+;", re.I)
FIRESTORE_TEST_MODE_RE = re.compile(r"request\.time\s*<\s*timestamp\.date\(", re.I)
RTDB_OPEN_RE = re.compile(r'"\.(read|write)"\s*:\s*(true|"true")')


def check_firebase(rule_files: dict[str, str]) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    for path, text in sorted(rule_files.items()):
        clean = re.sub(r"//[^\n]*", "", text)
        if path.endswith(".json"):
            if RTDB_OPEN_RE.search(clean):
                findings.append(make("repo.firebase_rules_open", location=path, path=path))
        elif FIRESTORE_OPEN_RE.search(clean):
            findings.append(make("repo.firebase_rules_open", location=path, path=path))
        elif FIRESTORE_TEST_MODE_RE.search(clean):
            findings.append(make("repo.firebase_rules_test_mode", location=path, path=path))
    passed = ["Firebase rules require conditions"] if rule_files and not findings else []
    return findings, passed


def is_supabase_sql(path: str) -> bool:
    return path.endswith(".sql")


def is_firebase_rules(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name in ("firestore.rules", "storage.rules", "database.rules.json") or name.endswith(".rules")
