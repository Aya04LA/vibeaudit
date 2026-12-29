# Design decisions

Why VibeAudit works the way it does. Add a line when a decision changes.

| Date | Decision | Why |
|---|---|---|
| 2026-10-05 | Python (FastAPI) stack | Confirmed by building on it |
| 2026-10-05 | The site scan is passive and includes JS-bundle secrets, source maps, Supabase/Firebase detection and the privacy check, not only headers/TLS | Headers alone duplicate free tools (securityheaders.com); bundle leaks are what vibe-coded sites actually ship. All of it is what any visitor's browser downloads, so it stays passive |
| 2026-10-05 | Headless browser (Playwright) for site scans, with every browser request routed through the SSRF guard | Most vibe-coded sites are SPAs whose forms and bundles only exist after JS runs |
| 2026-10-06 | Own deterministic engine instead of Semgrep/Bandit/detect-secrets for now | Tuned on real repos for low false positives; fewer dependencies |
| 2026-10-06 | Full git history for repo scans, not `--depth=1` | Deleted secrets are still leaked; history is where they hide |
| 2026-10-06 | Repos read as bare clones / git blobs only; nothing from a scanned repo is ever executed | Untrusted code |
| 2026-10-08 | Repo analyzer and PR bot share one engine (`vibeaudit/repo/`) | One engine to test and improve |
| 2026-10-08 | The PR bot is a GitHub Action, not a hosted app | Nothing to host, and code stays in the repository's own workflow (unless the AI review is on) |
| 2026-10-08 | PR checks report only what the PR introduces (head vs merge base) | Never blame a PR for existing problems: the main noise complaint about PR bots |
| 2026-10-08 | AI review layer: Claude with read-only tools over git blobs; every finding must cite file + line + exact code, verified before posting; off unless an API key is provided | It sees missing authorization, which pattern checks can't; guardrails against prompt injection from PR content and hallucinated findings |
| 2026-12-29 | Lines are read from raw `git diff --text` output by counting hunk lines | The pull request's author controls file names, attributes and content, and could hide lines from a simpler parser |
| 2026-12-29 | Row Level Security is only expected when there is a sign of Supabase | Plain Postgres apps don't need it, and a false "high" fails their check |
| 2026-12-29 | A check that couldn't run is a note, never a pass | "All packages exist" during a registry outage is worse than no answer |
| 2026-12-29 | Regression benchmark with known misses listed | The number should show what isn't caught, and CI should notice when a fix breaks something |
