# Decisions & roadmap

The planning documents (unified plan, M1/M2/M3 plans) describe intent; this file records what was actually decided and built. When they disagree, this file wins. Add a line whenever a decision changes.

## Decision log

| Date | Decision | Why |
|---|---|---|
| 2026-10-05 | Python (FastAPI) stack | Confirmed by building on it |
| 2026-10-05 | Free passive site tier includes JS-bundle secrets, source maps, Supabase/Firebase detection and the privacy check, not only headers/TLS | Headers alone duplicate free tools (securityheaders.com); bundle leaks are what vibe-coded sites actually ship. All of it is what any visitor's browser downloads, so it stays passive |
| 2026-10-05 | Headless browser (Playwright) for site scans, with every browser request routed through the SSRF guard | Most vibe-coded sites are SPAs whose forms and bundles only exist after JS runs |
| 2026-10-06 | Own deterministic engine instead of Semgrep/Bandit/detect-secrets for now | Tuned on real repos for low false positives; fewer dependencies. Semgrep's registry rules have their own license: check it before using them in a commercial product |
| 2026-10-06 | Full git history for repo scans, not `--depth=1` | Deleted secrets are still leaked; history is where they hide |
| 2026-10-06 | Repos read as bare clones / git blobs only; nothing from a scanned repo is ever executed | Untrusted code |
| 2026-10-08 | Repo analyzer and PR bot share one engine (`vibeaudit/repo/`) | Unified plan's "build it once" |
| 2026-10-08 | PR bot ships first as a GitHub Action (free, public repos); GitHub App later for private repos + billing | Action needs no hosting and is distributable today; the App is needed for revenue |
| 2026-10-08 | PR checks report only what the PR introduces (head vs merge base) | Never blame a PR for existing problems: the main noise complaint about PR bots |
| 2026-10-08 | AI review layer: Claude with read-only tools over git blobs; every finding must cite file + line + exact code, verified before posting; off unless an API key is provided | Delivers the IDOR/missing-authorization pitch, which pattern checks can't; guardrails against prompt injection from PR content and hallucinated findings |
| 2026-10-08 | Lead positioning with "security for AI-written code"; local (MENA) pricing is a bonus, not the wedge | Price alone doesn't make developers switch tools |
| 2026-10-08 | M3 (chatbot red-team) parked until after R2 | Different buyer; demand unvalidated |

## Open decisions

- **Payment route.** Stripe doesn't onboard Moroccan merchants. Options: a foreign entity + Stripe (e.g. Stripe Atlas); a merchant of record (Paddle, Lemon Squeezy), which also handles global VAT/sales tax (check that they pay out to Morocco); Moroccan gateways (CMI-based, Payzone) for local customers. Decide before R3.
- **Product name / branding.**
- **Default AI model for the paid tier.** Opus 5.5 is the default; Sonnet 5.5 costs half. Decide from measured cost per review and quality on the validation set.

## Facts to verify before they appear in a pitch

- Veracode's "45% of AI-generated code contains an OWASP Top 10 vulnerability": believed to be the **2025** report, not 2026.
- CodeRabbit funding/valuation/usage numbers, "Greptile has no free tier", "PR-Agent donated to the community": unverified.

## Release status

| Release | Contents | Status |
|---|---|---|
| R1 | Site scan (passive), repo scan, PR bot (GitHub Action, deterministic) | **Built.** Next: publish the action, then run it on 10–15 real repos/PRs to measure false positives |
| R1b | AI review layer (IDOR, missing authorization, unsafe queries…) | **Built, not yet run against the real API** |
| R2 | Fix-PR + re-scan loop | Planned |
| R3 | GitHub App, private repos, billing | Planned (needs the payment route) |
| Later | Site ownership verification + active scan; M3 red-team; unified dashboard | Planned |
