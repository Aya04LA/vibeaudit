"""Run the benchmark: `python -m bench`. It needs no network and takes under a second.

    python -m bench            print the table and every mistake
    python -m bench --write    also save results.json and update the table in the README
    python -m bench --check    fail if any case that used to be right is now wrong (CI)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from vibeaudit.findings import Finding
from vibeaudit.repo import backend_rules, code_checks

from .cases import CASES, Case

HERE = Path(__file__).parent
README, RESULTS = HERE.parent / "README.md", HERE / "results.json"
START, END = "<!-- bench:start -->", "<!-- bench:end -->"
RULES = {
    "Leaked keys": {"repo.secret_in_code"},
    "Committed .env files": {"repo.env_committed"},
    "Secrets in public variables": {"repo.public_env_secret"},
    "Supabase access rules": {"repo.supabase_rls_missing", "repo.supabase_policy_open"},
    "Firebase access rules": {"repo.firebase_rules_open", "repo.firebase_rules_test_mode"},
}


def reported(case: Case) -> bool:
    """The same functions a real scan calls, on the case's files."""
    findings: list[Finding] = code_checks.check(case.files, list(case.files))[0]
    findings += backend_rules.check_supabase(backend_rules.supabase_sql(case.files))[0]
    findings += backend_rules.check_firebase({p: t for p, t in case.files.items() if backend_rules.is_firebase_rules(p)})[0]
    return any(f.id in RULES[case.group] for f in findings)


def main(argv: list[str]) -> int:
    wrong = [c for c in CASES if reported(c) != c.problem]
    rows = ["| What | Problems caught | False alarms on safe code |", "|---|---|---|"]
    for group in (*RULES, "All"):
        cases = [c for c in CASES if group in (c.group, "All")]
        bad = [c for c in cases if c.problem]
        good = [c for c in cases if not c.problem]
        caught, alarms = sum(c not in wrong for c in bad), sum(c in wrong for c in good)
        name = "**All**" if group == "All" else group
        rows.append(f"| {name} | {caught} of {len(bad)} | {alarms} of {len(good)} |")
    table = "\n".join(rows)
    print(table + "\n")
    names = sorted(f"{'missed' if c.problem else 'false alarm'}: {c.group}: {c.name}" for c in wrong)
    print("\n".join(names) or "No mistakes.")

    if "--write" in argv:
        RESULTS.write_text(json.dumps({"cases": len(CASES), "mistakes": names}, indent=2) + "\n", encoding="utf-8")
        text = README.read_text(encoding="utf-8")
        head, _, rest = text.partition(START)
        README.write_text(head + START + "\n" + table + "\n" + END + rest.partition(END)[2], encoding="utf-8")
    if "--check" in argv:
        new = sorted(set(names) - set(json.loads(RESULTS.read_text(encoding="utf-8"))["mistakes"]))
        if new or table not in README.read_text(encoding="utf-8"):
            print("\nNew mistakes:\n" + "\n".join(new) if new else "\nThe README table is out of date: run `python -m bench --write`.")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
