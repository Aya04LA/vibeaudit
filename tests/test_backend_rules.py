"""Supabase migrations and Firebase rules: what's open, and what only looks open."""

import time

import pytest

from vibeaudit.repo.backend_rules import check_firebase, check_supabase, supabase_sql
from vibeaudit.repo.pr import scan_pr

from .test_repo import FakeRegistry, by_id, git, make_repo

T = "create table notes (id serial, user_id uuid);\n"
ON = "alter table notes enable row level security;\n"


def supabase(*files: str) -> list[tuple[str, str]]:
    findings, _ = check_supabase({f"supabase/migrations/{i:03}.sql": f for i, f in enumerate(files)})
    return [(f.id.removeprefix("repo.supabase_"), f.severity) for f in findings]


@pytest.mark.parametrize("sql", [
    T + ON,
    T + "ALTER TABLE ONLY public.notes ENABLE ROW LEVEL SECURITY;",
    T + "alter table notes add column x int, enable row level security;",
    T + "drop table if exists other, notes;",
    T + "alter table notes rename to memos; alter table memos enable row level security;",
    T + "alter table notes set schema private;",
    T + "do $$ begin alter table notes enable row level security; end $$;",
    T + ON + "create policy p on notes for select using (true);\ndrop policy p on notes;",
    T + ON + "create policy p on notes to service_role using (true);",
    T + ON + "create policy p on notes using (true);\nalter policy p on notes using (auth.uid() = user_id);",
    T + ON + "create policy p on notes using (auth.uid() = user_id); -- using (true)",
    "create table private.x (id int);",
    "/* create table a (id int); /* nested */ create table b (id int); */ select 1;",
    "select 'create table a (id int);';",
], ids=range(14))
def test_nothing_to_report(sql):
    assert supabase(sql) == []


@pytest.mark.parametrize("sql,expected", [
    (T, [("rls_missing", "high")]),
    ('create table "user data" (id int);', [("rls_missing", "high")]),
    (T + ON + "alter table notes disable row level security;", [("rls_missing", "high")]),
    (T + "drop table notes;\n" + T, [("rls_missing", "high")]),
    ("insert into x values ('image/*');\n" + T + "/* c */", [("rls_missing", "high")]),
    (T + "do $$ declare t text; begin for t in select tablename from pg_tables loop execute "
         "format('alter table %I enable row level security', t); end loop; end $$;", [("rls_missing", "low")]),
    (T + ON + "create policy p on notes for select using (true);", [("policy_open", "medium")]),
    (T + ON + "create policy p on notes using (1=1);", [("policy_open", "high")]),
    (T + ON + "create policy p on notes using ((true));", [("policy_open", "high")]),
    (T + ON + "create policy p on notes using (auth.uid() = user_id or true);", [("policy_open", "high")]),
    (T + ON + "create policy p on notes for insert with check (true);", [("policy_open", "high")]),
    (T + ON + "create policy p on notes to anon, service_role using (true);", [("policy_open", "high")]),
    (T + ON + "create policy p on notes using (auth.uid() = user_id);\nalter policy p on notes using (true);",
     [("policy_open", "high")]),
], ids=range(13))
def test_problems(sql, expected):
    assert supabase(sql) == expected


def test_later_files_win():
    assert supabase(T, ON) == []
    assert supabase(T, ON, "alter table notes disable row level security;") != []


def test_plain_postgres_apps_are_left_alone():
    plain = {"db/schema.sql": T, "prisma/migrations/1/migration.sql": T}
    assert supabase_sql(plain) == {}
    assert supabase_sql(plain, uses_supabase=True) == plain
    for path, sql in (("supabase/schema.sql", T), ("db/a.sql", T + "create policy p on notes using (auth.uid() = id);")):
        assert supabase_sql({path: sql})


def firestore(allow: str) -> list[tuple[str, str]]:
    rules = ("rules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents {\n"
             "    match /posts/{id} {\n      %s\n    }\n  }\n}\n" % allow)
    return [(f.id.removeprefix("repo.firebase_rules_"), f.severity, f.location) for f in check_firebase({"firestore.rules": rules})[0]]


@pytest.mark.parametrize("allow,expected", [
    ("allow read, write: if true;", [("open", "critical", "firestore.rules:5")]),
    ("allow write: if (true);", [("open", "critical", "firestore.rules:5")]),
    ("allow write: if true || request.auth != null;", [("open", "critical", "firestore.rules:5")]),
    ("allow write;", [("open", "critical", "firestore.rules:5")]),
    ("allow read: if true;\n      allow write: if request.auth.uid == id;", [("open", "medium", "firestore.rules:5")]),
    ("allow read, write: if request.time < timestamp.date(2030, 1, 1);", [("test_mode", "high", "firestore.rules:5")]),
    ("// allow write: if true;\n      allow read: if request.auth != null;", []),
    ("allow read: if request.auth != null && resource.data.end > request.time;", []),
    ("allow read: if isTrue(resource);", []),
])
def test_firestore(allow, expected):
    assert firestore(allow) == expected


@pytest.mark.parametrize("rule,expected", [
    ('".write": true', "open"), ('".write": "true"', "open"), ('".read": "now < 1767225600000"', "test_mode"),
    ('".read": "auth != null"', None), ('".write": false', None),
])
def test_realtime_database(rule, expected):
    found = [f.id.rsplit("rules_")[-1] for f in check_firebase({"database.rules.json": '{"rules": {%s}}' % rule})[0]]
    assert found == ([expected] if expected else [])


async def test_pr_reports_a_second_opening_next_to_an_old_one(tmp_path):
    head = "service cloud.firestore {\n match /a/{x} {\n  allow write: if true;\n }\n"
    d = make_repo(tmp_path, [{"firestore.rules": head + "}\n"}])
    git(d, "checkout", "-q", "-b", "feature")
    (d / "firestore.rules").write_text(head + " match /b/{x} {\n  allow write: if true;\n }\n}\n")
    git(d, "commit", "-q", "-am", "x")
    report = await scan_pr(str(d / ".git"), "main", "feature", registry=FakeRegistry())
    [f] = by_id(report, "repo.firebase_rules_open")
    assert f["pr_line"] == 6 and "/b/{x}" in f["title"]


async def test_pr_that_deletes_the_migration_that_switched_rls_on(tmp_path):
    d = make_repo(tmp_path, [{"supabase/migrations/1.sql": T, "supabase/migrations/2.sql": ON}])
    git(d, "checkout", "-q", "-b", "feature")
    git(d, "rm", "-q", "supabase/migrations/2.sql")
    git(d, "commit", "-q", "-m", "x")
    report = await scan_pr(str(d / ".git"), "main", "feature", registry=FakeRegistry())
    assert by_id(report, "repo.supabase_rls_missing")


@pytest.mark.parametrize("path,text", [
    ("a.sql", "create policy " * 8000), ("a.sql", "/*" * 50_000), ("a.sql", "create policy p on t using (" + "(" * 50_000),
    ("a.sql", "using (" * 20_000), ("firestore.rules", "allow read," * 10_000), ("firestore.rules", "match /a" * 10_000),
])
def test_hostile_files_do_not_stall_the_scan(path, text):
    start = time.monotonic()
    (check_supabase if path.endswith(".sql") else check_firebase)({path: text})
    assert time.monotonic() - start < 3


def test_migrations_apply_in_name_order_whatever_order_they_are_read_in():
    files = {"2.sql": ON, "3.sql": "alter table notes disable row level security;", "1.sql": T}
    assert len(check_supabase(files)[0]) == 1
    assert check_supabase({"3.sql": ON, "2.sql": "alter table notes disable row level security;", "1.sql": T})[0] == []
