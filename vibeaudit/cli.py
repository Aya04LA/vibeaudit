"""Command line: `python -m vibeaudit https://example.com`."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

from .repo.git import parse_github_url
from .repo.scanner import scan_local, scan_repo
from .scanner import ScanError, scan

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
RESET = "\033[0m"


def _c(text: str, sev: str, enabled: bool) -> str:
    return f"{COLORS[sev]}{text}{RESET}" if enabled else text


def print_report(report: dict, color: bool) -> None:
    print(f"\n{report['final_url']}")
    print(f"Score: {report['overall_score']}/100  (grade {report['grade']})")
    for cat, data in report["categories"].items():
        print(f"  {cat:<9} {data['score']:>3}")
    stack = {k: v for k, v in report["stack"].items() if v}
    if stack:
        print("Stack: " + "; ".join(f"{k}: {', '.join(v)}" for k, v in stack.items()))

    print(f"\nFindings ({len(report['findings'])})")
    for f in report["findings"]:
        print(" " + _c(f"[{f['severity'].upper():<8}]", f["severity"], color) + f" {f['title']}")
        if f.get("location"):
            print(f"   where: {f['location']}")
        if f["evidence"].get("match"):
            print(f"   found: {f['evidence']['match']}")
        print(f"   fix:   {f['fix']}")
    if report["passed"]:
        print("\nPassed")
        for p in report["passed"]:
            print(f"  ✓ {p}")
    for n in report["notes"]:
        print(f"\nNote: {n}")
    cov = ", ".join(f"{k.replace('_', ' ')}: {v}" for k, v in report["coverage"].items())
    print(f"\n{cov} ({report['duration_s']}s)")


def print_pr_report(report: dict, color: bool) -> None:
    findings = report["findings"]
    print(f"\nPR check {report['base'][:7]}...{report['head'][:7]}: "
          f"{len(findings)} new issue{'s' if len(findings) != 1 else ''}")
    for f in findings:
        print(" " + _c(f"[{f['severity'].upper():<8}]", f["severity"], color) + f" {f['title']}")
        print(f"   where: {f.get('location') or '-'}")
        print(f"   fix:   {f['fix']}")
    for n in report["notes"]:
        print(f"Note: {n}")
    ai = report.get("ai")
    if ai:
        cost = f", ~${ai['estimated_cost_usd']:.2f}" if ai.get("estimated_cost_usd") is not None else ""
        print(f"AI review: {ai['model']}, {ai['turns']} step(s), "
              f"{ai['input_tokens'] + ai['cache_read_input_tokens']:,} input / {ai['output_tokens']:,} output tokens{cost}")


def _make_ai_reviewer(args):
    """Returns (reviewer or None, note explaining why it's off)."""
    if not args.ai:
        return None, None
    if not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")):
        return None, "AI review skipped: no ANTHROPIC_API_KEY (normal on pull requests from forks, which get no secrets)."
    try:
        from .ai.review import AIReviewer
    except ImportError:
        return None, 'AI review skipped: install it with pip install "vibeaudit[ai]".'
    return AIReviewer(model=args.ai_model, effort=args.ai_effort), None


async def _run_pr(args) -> tuple[dict, list[str]]:
    from .repo.pr import git_dir_for, scan_pr
    from .repo.registry import Registry
    from .safefetch import SafeClient

    ai, ai_note = _make_ai_reviewer(args)
    async with SafeClient() as client:
        report = await scan_pr(git_dir_for(args.repo), args.base, args.head, registry=Registry(client), ai=ai)
    if ai_note:
        report["notes"].append(ai_note)
    messages: list[str] = []
    if args.github:
        from .github_pr import annotations, publish

        for line in annotations(report):
            print(line)
        messages = await publish(report)
    return report, messages


def pr_main(argv: list[str]) -> int:
    from .repo.pr import fails

    parser = argparse.ArgumentParser(prog="vibeaudit pr", description="Check only what a pull request changes.")
    parser.add_argument("--base", required=True, help="base branch/commit (e.g. origin/main)")
    parser.add_argument("--head", default="HEAD", help="PR head commit (default: HEAD)")
    parser.add_argument("--repo", default=".", help="path to the git checkout (default: .)")
    parser.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "low", "none"],
                        help="exit with code 1 if a finding at this severity or above is found (default: high)")
    parser.add_argument("--github", action="store_true",
                        help="running in GitHub Actions: comment on the PR, annotate lines, write the job summary")
    parser.add_argument("--json", action="store_true", help="print the JSON report")
    parser.add_argument("--ai", action="store_true",
                        help="also run the Claude review for authorization/IDOR and similar issues (needs ANTHROPIC_API_KEY)")
    parser.add_argument("--ai-model", help="Claude model for --ai (default: claude-opus-5-5, or $VIBEAUDIT_AI_MODEL)")
    parser.add_argument("--ai-effort", choices=["low", "medium", "high", "xhigh", "max"],
                        help="reasoning effort for --ai (default: high, or $VIBEAUDIT_AI_EFFORT)")
    args = parser.parse_args(argv)

    if sys.platform == "win32":
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        report, messages = asyncio.run(_run_pr(args))
    except ScanError as exc:
        print(f"PR check failed: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_pr_report(report, color=sys.stdout.isatty())
    for m in messages:
        print(m)
    if fails(report, args.fail_on):
        print(f"Failing the check: found issues at '{args.fail_on}' severity or above.", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["pr"]:
        return pr_main(argv[1:])
    parser = argparse.ArgumentParser(
        prog="vibeaudit",
        description="Security scan of a website (passive) or a public GitHub repository.",
    )
    parser.add_argument("url", nargs="?", help="site URL or https://github.com/owner/repo")
    parser.add_argument("--local", metavar="PATH", help="scan a git repository on this machine instead")
    parser.add_argument("--json", action="store_true", help="print the JSON report")
    parser.add_argument("--out", help="also write the JSON report to this file")
    parser.add_argument("--no-browser", action="store_true", help="skip headless-browser rendering")
    args = parser.parse_args(argv)
    if not args.url and not args.local:
        parser.error("give a URL or --local PATH")

    # Dev-only escape hatch for scanning sites on localhost. Never set in production.
    allow_private = os.environ.get("VIBEAUDIT_ALLOW_PRIVATE") == "1"
    if sys.platform == "win32":
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        if args.local:
            report = asyncio.run(scan_local(args.local))
        elif parse_github_url(args.url):
            report = asyncio.run(scan_repo(args.url))
        else:
            report = asyncio.run(scan(args.url, use_browser=not args.no_browser, allow_private=allow_private))
    except ScanError as exc:
        print(f"Scan failed: {exc}", file=sys.stderr)
        return 2

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report, color=sys.stdout.isatty())
    return 0
