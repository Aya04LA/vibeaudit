# VibeAudit

[![CI](https://github.com/Aya04LA/vibeaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/Aya04LA/vibeaudit/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Catches the security mistakes AI coding tools make, before you merge them:** leaked keys, secrets
shipped to the browser, packages that don't exist, and Supabase or Firebase data left open to everyone.
It explains each one in plain language, with what to do about it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/pr-check-dark.png">
  <img src="docs/pr-check-light.png" alt="An example pull request comment by VibeAudit. It found 4 new issues: a Stripe live key in src/pay.ts, a package called react-router-domm that doesn't exist, an OpenAI key in a public variable, and an orders table without Row Level Security. Below it, the explanation of the first one and how to fix it.">
</picture>

## Check every pull request

Save this as `.github/workflows/vibeaudit.yml`:

```yaml
name: VibeAudit
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  security-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: Aya04LA/vibeaudit@v1
```

You get one summary comment, a comment on each line that adds a problem, and a failed check for
anything high or critical (change it with `fail-on:`). Problems that were already there are never
blamed on the pull request. On pull requests from forks, where GitHub doesn't allow comments, the
results are in the job summary.

## Check a project or a website from your computer

You need Python 3.12 or newer, and git.

```bash
pip install "vibeaudit @ git+https://github.com/Aya04LA/vibeaudit"
```

```bash
vibeaudit .                          # this project, with its git history
vibeaudit github.com/owner/repo      # a public GitHub repository
vibeaudit example.com --no-browser   # a live website, the way a visitor's browser gets it
vibeaudit pr --base main             # only what your branch changes
```

Don't run `pip install vibeaudit` on its own: that name on PyPI belongs to somebody else's project.

Websites built with JavaScript need a real browser to be checked properly:

```bash
pip install "vibeaudit[site] @ git+https://github.com/Aya04LA/vibeaudit"
playwright install chromium
vibeaudit example.com
```

Add `--json` for a machine-readable report and `--fail-on high` to use a scan in a script. `vibeaudit
--help` has the rest.

## How well does it work?

On its own set of examples, which runs on every change:

<!-- bench:start -->
| What | Problems caught | False alarms on safe code |
|---|---|---|
| Leaked keys | 100 of 108 | 0 of 25 |
| Committed .env files | 6 of 7 | 0 of 12 |
| Secrets in public variables | 6 of 7 | 0 of 6 |
| Supabase access rules | 13 of 15 | 0 of 16 |
| Firebase access rules | 8 of 9 | 0 of 6 |
| **All** | 133 of 146 | 0 of 65 |
<!-- bench:end -->

These are small made-up examples, written by the same person as the checks, so they show what's covered
and catch anything that breaks. They **don't** tell you how often it's right on real projects. The ones it
misses are listed in [`bench/results.json`](bench/results.json): for example a password with no known
format, or a key split in two. Run it yourself with `python -m bench`.

If it flags a key that's only a test value, add a comment with `vibeaudit:ignore` on that line.

## What it checks

| | |
|---|---|
| **Leaked keys** | Stripe, OpenAI, Anthropic, OpenRouter, Groq, xAI, Replicate, Hugging Face, GitHub, GitLab, npm, AWS, Slack, SendGrid, Resend, Twilio, Mailgun, Supabase, Google, database URLs with a password, private keys. In the code, in `.env` files, in a website's JavaScript, and in git history (the latest 5,000 commits or 100 MB of changes, and it says so when there's more) |
| **Secrets sent to the browser** | Secret-looking names behind `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_` or `PUBLIC_` |
| **Supabase** | Tables without Row Level Security and policies open to everyone, read from your migrations |
| **Firebase** | Security rules that are open, or still in test mode |
| **Packages** | Names that don't exist (AI tools invent them, and anyone can register them), typos of popular ones, brand-new ones, known vulnerabilities, missing lockfiles. For npm, yarn, pnpm, bun, pip, Poetry, uv, PDM and Pipenv |
| **Live websites** | Keys in the JavaScript, source maps, HTTPS, security headers, cookies, a missing privacy policy or cookie banner. It only requests what the page itself uses, plus the `http://` version of the address to see if it redirects. It never guesses paths like `/admin` |

**What it doesn't do:** without the AI review it doesn't read your code's logic, so it won't notice SQL
injection or an endpoint that forgets to check who's asking. A clean result means "none of these known
mistakes", not "secure".

**Compared with other tools:** gitleaks and TruffleHog know far more kinds of keys (and TruffleHog checks
if they still work), Semgrep analyses code properly, and securityheaders.com grades headers. VibeAudit is
a small tool that puts the few checks AI-built apps most often fail in one place, explained for people who
don't do security for a living.

## Optional: AI review

Some mistakes don't have a pattern, like an endpoint that shows any order to any user. With an Anthropic
API key, Claude also reads the pull request and looks for missing permission checks, injection,
unverified webhooks and similar problems.

```yaml
      - uses: Aya04LA/vibeaudit@v1
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
          # ai-model: claude-sonnet-5-5   # about half the price
```

The changed code, and files needed to understand it, are then **sent to Anthropic**, with the keys
VibeAudit recognises masked first. It's billed to your key, and each run prints an estimated cost.
Every finding has to quote real code or it's dropped, and they're marked as AI so you know to
double-check them. On your computer: `vibeaudit pr --base main --ai`.

This part is tested against Anthropic's own library with recorded answers. How good its findings are
hasn't been measured yet.

## More

- [How it protects itself](docs/SECURITY_DESIGN.md) from the code and websites it reads, and what each file does
- [Design decisions](docs/DECISIONS.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Report a security problem](SECURITY.md)
- To run it as a web service: install the `api` and `site` extras, then `uvicorn vibeaudit.api:app`. It has
  `POST /api/scan` and `/api/scan-repo`, both taking `{"url": "..."}`. Behind a proxy, set
  `VIBEAUDIT_TRUSTED_PROXIES=1` so that visitors don't share one rate limit
- `GITHUB_TOKEN` raises GitHub's limit from 60 to 5,000 requests an hour. `VIBEAUDIT_ALLOW_PRIVATE=1` lets you
  scan a site on your own machine; never set it on a server

[Apache-2.0](LICENSE)
