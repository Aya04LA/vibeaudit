# VibeAudit

Finds the security and privacy mistakes AI-built apps typically ship with, in two free scans:

- **Site scan** (phase 1): looks at a live website the way a visitor's browser sees it.
- **Repo scan** (phase 2): reads a public GitHub repository, including its full git history.
- **PR bot**: a GitHub Action that checks every pull request and comments on the exact lines that add a problem.

## Site scan: what it checks (passive only)

| Area | Checks |
|---|---|
| **Secrets in public JS** | Stripe, OpenAI, Anthropic, Groq, Hugging Face, GitHub, AWS, Slack, SendGrid, Twilio, Mailgun keys, private keys, **Supabase `service_role` / `sb_secret_` keys**, Google API keys, hardcoded JWTs |
| **Backend exposure** | Supabase / Firebase detected → RLS / Security Rules advisory |
| **Source maps** | Referenced `.map` files that expose original source; inline source maps |
| **TLS** | Certificate validity, expiry, HTTP→HTTPS redirect |
| **Headers** | HSTS, CSP (header or `<meta>`), clickjacking, nosniff, Referrer-Policy, Permissions-Policy, version leaks, wildcard CORS |
| **Cookies** | Secure / HttpOnly / SameSite on session-like cookies |
| **Privacy** | Collects personal data (forms, auth SDKs, trackers) but no privacy-policy link; trackers without a consent banner |
| **Stack** | Hosting, AI builder (Lovable, Bolt, Replit, v0), framework, backend |

"Passive" means the scanner only requests what the page itself loads or references. It doesn't guess paths (`/.env`, `/admin`) or send anything but GET/HEAD; that's for the verified tier. In the browser pass, analytics beacons are recorded but **not sent**, so scans don't pollute the site's analytics.

## Repo scan: what it checks

| Area | Checks |
|---|---|
| **Secrets** | Same patterns as the site scan, in the current code (with file:line) **and in every commit of every branch**: a deleted key is still a leaked key |
| **.env files** | Committed `.env` files with real values (placeholders like `changethis` and public config like `VITE_SUPABASE_URL` are ignored); `.env` files deleted but still in history; `.gitignore` not excluding `.env` (only for projects that use env vars) |
| **Public env vars** | Secrets routed through `VITE_*`, `NEXT_PUBLIC_*`, `REACT_APP_*`, `EXPO_PUBLIC_*`, `PUBLIC_*`, which get shipped to the browser |
| **Supabase** | Tables created in migrations without Row Level Security; policies with `using (true)`; Supabase used with no migrations to verify |
| **Firebase** | Rules that allow everything, or are still in test mode |
| **Dependencies** | Packages that don't exist (**slopsquatting**), typosquats of popular packages, brand-new packages (with install scripts), known CVEs via OSV (from lockfiles), missing lockfiles in apps, unpinned Python deps |
| **Hygiene** | Committed `node_modules` / virtualenvs / `__pycache__` |

### Safety when handling untrusted repos

- **Only `github.com/owner/repo` is accepted.** The clone URL is rebuilt from the validated owner/name pair, so user input never reaches `git` (no `ext::` or `ssh://` transports, no option injection).
- **Clones are bare:** there's no working tree, so a malicious repo can't plant symlinks, reserved filenames or long paths. Files are read as git blobs, and symlink entries are skipped.
- **Git runs locked down:** system/global config ignored, hooks disabled, https only, LFS off, no credential helpers, and timeouts on every call.
- **Size limits:** GitHub's API size check runs before cloning, the clone size is checked after, and file count, bytes read and history scanned are all capped.

## PR bot (GitHub Action)

Copy [`examples/vibeaudit-pr.yml`](examples/vibeaudit-pr.yml) to `.github/workflows/` in any repo. On every pull request it:

- checks **only what the PR adds**: leaked keys, `.env` secrets, secrets behind `VITE_*`/`NEXT_PUBLIC_*` vars, new packages that don't exist or are typos of popular ones, new vulnerable versions, new Supabase tables without RLS, open policies and Firebase rules. Problems already on the base branch are never blamed on the PR;
- posts **one summary comment** (updated in place on each push) and **inline comments on the exact lines**, deduplicated across pushes;
- adds line **annotations** and a **job summary**, which still work on PRs from forks (where GitHub gives a read-only token);
- **fails the check** at the severity you choose (`fail-on: high` by default).

Security of the bot itself:
- It never runs code from the PR; files are read as git blobs.
- Event values reach the shell only through env vars, never `${{ }}` inside `run:`.
- Git refs are validated so they can't be read as options.
- Comment text is sanitized (no HTML, no @mentions from PR-controlled names), and workflow-command output is escaped.
- Secrets are always masked, because Actions logs on public repos are public.

### AI review (optional)

Pattern checks can't see the bug the pitch is about: an endpoint that never checks whether the user may touch *that* record (IDOR / missing authorization). With an Anthropic API key, the bot adds a Claude review of the PR focused on authorization, authentication gaps, injection, unverified webhooks, risky CORS, missing rate limits and privileged keys used without user checks.

- **Read-only, no execution:** Claude can only `read_file`, `search` and `list_files` on the PR's commit (git blobs). There's no shell, filesystem or network, so instructions planted in a PR have nothing to act on, and PR content is marked as untrusted data in the prompt.
- **Verified findings only:** every finding must cite a file, line and the exact code. The citation is checked against the real file before posting; anything that doesn't match, or sits in a file the PR doesn't touch, is dropped.
- **Labelled:** AI comments are marked "AI review (confidence: …)" so people know to double-check them.
- **Bounded:** capped turns, tokens and tool output. Each run reports tokens and an estimated cost (`report["ai"]`), the numbers you need to price credits.
- **Safe failure:** off without a key (PRs from forks never get secrets), and refusals or API errors fall back to the standard checks.

Enable it in the workflow with `anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}`. Default model is `claude-opus-5-5` at `high` effort; set `ai-model: claude-sonnet-5-5` for about half the cost.

Run the same check locally before pushing:

```bash
python -m vibeaudit pr --base origin/main          # exit code 1 if it finds high/critical issues
python -m vibeaudit pr --base origin/main --ai     # plus the AI review (needs ANTHROPIC_API_KEY and the `ai` extra)
```

## Run it

```bash
python -m venv .venv
.venv/Scripts/pip install -e ".[dev,site,api,ai]"   # macOS/Linux: .venv/bin/pip
# core install (repo scans, PR checks) needs no extras; `site` adds the headless browser, `api` the web server, `ai` the Claude review
.venv/Scripts/python -m playwright install chromium
```

```bash
python -m vibeaudit example.com              # site scan
python -m vibeaudit github.com/owner/repo    # repo scan (public GitHub)
python -m vibeaudit --local path/to/repo     # repo scan of a repo on your machine
python -m vibeaudit example.com --json       # JSON report
python -m vibeaudit example.com --no-browser # static HTML only (faster)
uvicorn vibeaudit.api:app                    # POST /api/scan and /api/scan-repo {"url": "..."}
pytest                                       # 116 tests
```

Set `GITHUB_TOKEN` to raise GitHub's API limit from 60 to 5,000 requests/hour. To scan a site on your own machine during development, set `VIBEAUDIT_ALLOW_PRIVATE=1`. **Never set this in production.**

## SSRF protection: read before changing networking code

The scanner fetches user-supplied URLs from your server, so it must not be usable to reach internal services (cloud metadata at `169.254.169.254`, `localhost`, private networks).

- **Every connection is checked at connect time** (`safefetch.SafeBackend`), not in a pre-flight check. That covers redirects, keep-alive reconnects, and DNS rebinding: we connect to the exact IPs we validated.
- **A host is refused if *any* of its IPs is private.** IPv4-mapped, 6to4 and Teredo IPv6 forms are unwrapped first.
- **Only ports 80, 443, 8080 and 8443 are allowed.** URLs with credentials and non-HTTP schemes are rejected. Proxy env vars are ignored, since a proxy would resolve DNS itself.
- **The headless browser never touches the network directly.** Every request it makes is intercepted and re-issued through the same safe client. WebSockets and service workers are blocked.
- **Responses are size-capped, and the API rate-limits** per client and applies a per-target cooldown, so nobody can use the service to hammer a site.

`tests/test_ssrf.py` and `test_browser_requests_go_through_ssrf_guard` fail if the guard is disabled (verified).

## Layout

```
vibeaudit/
  netguard.py      SSRF policy (which IPs/ports are allowed)
  safefetch.py     HTTP client with the guard in its network backend
  collect.py       static HTML/script collection + headless-browser pass
  findings.py      catalog of every finding: title, plain-language explanation, fix
  scoring.py       per-category scores, overall score, grade (critical caps at 40)
  scanner.py       orchestrates a scan → JSON report
  secretpatterns.py  secret regexes shared by both scanners
  checks/          site checks: secrets, sourcemaps, headers, tls, privacy, fingerprint
  repo/            repo scanner
    git.py           locked-down bare clone + blob/history reading
    code_checks.py   secrets, .env, .gitignore, public env vars, junk
    history.py       secrets and .env files in past commits
    backend_rules.py Supabase RLS from migrations, Firebase rules
    deps.py          manifests/lockfiles, slopsquatting, typosquats, CVEs
    registry.py      npm / PyPI / OSV clients
    pr.py            diff-only PR scan with line mapping
  ai/review.py     Claude review layer: read-only tools, verified citations, cost tracking
  github_pr.py     PR comments, inline review, annotations, job summary
  cli.py, api.py
action.yml         the GitHub Action
```

## Roadmap

See [docs/DECISIONS.md](docs/DECISIONS.md) for the decision log, open decisions and release status.

## License

[Apache-2.0](LICENSE)
