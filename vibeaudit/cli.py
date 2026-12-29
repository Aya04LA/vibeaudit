"""Command line: `vibeaudit https://example.com`, `vibeaudit --local .`, `vibeaudit pr --base main`."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys

from . import __version__
from .findings import fails
from .repo.git import parse_github_url
from .repo.scanner import scan_local, scan_repo, uncommitted_note
from .scanner import ScanError, scan

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
RESET = "\033[0m"


def _c(text: str, sev: str, enabled: bool) -> str:
    return f"{COLORS[sev]}{text}{RESET}" if enabled else text


def _print_findings(findings: list[dict], color: bool) -> None:
    """Every finding with why it matters. A fix that several findings share is printed once."""
    fixed: dict[str, int] = {}
    for i, f in enumerate(findings, 1):
        print(f"\n{i:>2}. " + _c(f"[{f['severity'].upper()}]", f["severity"], color) + f" {f['title']}")
        if f["evidence"].get("source") == "ai":
            print("    from:  AI review, double-check it before acting")
        if f.get("location"):
            print(f"    where: {f['location']}")
        if f["evidence"].get("match"):
            print(f"    found: {f['evidence']['match']}")
        print(f"    why:   {f['explanation']}")
        if f["fix"] in fixed:
            print(f"    fix:   same as number {fixed[f['fix']]}")
        else:
            fixed[f["fix"]] = i
            print(f"    fix:   {f['fix']}")


def _print_first(findings: list[dict]) -> None:
    urgent = [f"{n} {s}" for s in ("critical", "high") if (n := sum(f["severity"] == s for f in findings))]
    if urgent:
        print(f"Fix first: {' and '.join(urgent)}.")


def print_report(report: dict, color: bool) -> None:
    print(f"\n{report['final_url']}")
    if report["overall_score"] is None:
        print("Score: none, see the note below")
    else:
        print(f"Score: {report['overall_score']}/100  (grade {report['grade']})")
        for cat, data in report["categories"].items():
            print(f"  {cat:<9} {data['score'] if data['score'] is not None else 'not checked':>3}")
    stack = {k: v for k, v in report["stack"].items() if v}
    if stack:
        print("Stack: " + "; ".join(f"{k}: {', '.join(v)}" for k, v in stack.items()))

    print(f"\nFindings: {len(report['findings'])}")
    _print_first(report["findings"])
    _print_findings(report["findings"], color)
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
    _print_first(findings)
    _print_findings(findings, color)
    for n in report["notes"]:
        print(f"\nNote: {n}")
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
        return None, 'AI review skipped: run pip install "vibeaudit[ai] @ git+https://github.com/Aya04LA/vibeaudit" first.'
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
    if note := uncommitted_note(args.repo) if args.head == "HEAD" and not args.github else None:
        report["notes"].append(note)
    messages: list[str] = []
    if args.github:
        from .github_pr import annotations, publish

        for line in annotations(report):
            print(line, file=sys.stderr if args.json else sys.stdout)  # GitHub reads them from either
        messages = await publish(report)
    return report, messages


def pr_main(argv: list[str]) -> int:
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

    _progress("Checking what changed")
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
        print(m, file=sys.stderr if args.json else sys.stdout)
    if fails(report, args.fail_on):
        print(f"Failing the check: found issues at '{args.fail_on}' severity or above.", file=sys.stderr)
        return 1
    return 0


def _progress(text: str) -> None:
    if sys.stderr.isatty():
        print(f"{text}…", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    if sys.platform == "win32":
        sys.stdout.reconfigure(encoding="utf-8")
    try:
        return _main(sys.argv[1:] if argv is None else argv)
    except KeyboardInterrupt:
        print("Cancelled.", file=sys.stderr)
        return 130


def _main(argv: list[str]) -> int:
    if argv[:1] == ["pr"]:
        return pr_main(argv[1:])
    parser = argparse.ArgumentParser(
        prog="vibeaudit",
        description="Security scan of a website (it only looks, like a visitor would) or of a git repository.",
        epilog="To check only what a branch or pull request changes: vibeaudit pr --base main  (vibeaudit pr --help). "
               "Exit codes: 0 fine, 1 --fail-on found something, 2 the scan couldn't run.",
    )
    parser.add_argument("url", nargs="?", help="site URL, https://github.com/owner/repo, or a folder on this machine")
    parser.add_argument("--local", metavar="PATH", help="scan a git repository on this machine")
    parser.add_argument("--json", action="store_true", help="print the JSON report")
    parser.add_argument("--out", help="also write the JSON report to this file")
    parser.add_argument("--no-browser", action="store_true", help="skip headless-browser rendering")
    parser.add_argument("--fail-on", default="none", choices=["critical", "high", "medium", "low", "none"],
                        help="exit with code 1 if a finding at this severity or above is found (default: none)")
    parser.add_argument("--version", action="version", version=f"vibeaudit {__version__}")
    args = parser.parse_args(argv)
    if not args.url and not args.local:
        parser.error("give a URL or a folder")
    if not args.local and os.path.isdir(args.url):  # `vibeaudit .`
        args.local = args.url
    if args.out:
        try:  # before a scan that takes a minute, not after
            open(args.out, "a", encoding="utf-8").close()
        except OSError as exc:
            print(f"Can't write to {args.out}: {exc.strerror}", file=sys.stderr)
            return 2

    # Dev-only escape hatch for scanning sites on localhost. Never set in production.
    allow_private = os.environ.get("VIBEAUDIT_ALLOW_PRIVATE") == "1"
    _progress(f"Scanning {args.local or args.url}")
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
    return 1 if fails(report, args.fail_on) else 0
