# Security design

VibeAudit reads things strangers control: websites, repositories and pull requests. This is what stops
them from turning it against you.

## Pull requests and repositories are never executed

- **Files are read as git objects.** Repositories from GitHub are cloned "bare", without a working copy, so there are no symlinks, odd file names or hooks to trip over.
- **The action doesn't import from the checkout.** It runs inside the pull request's folder, where Python would normally pick up a file called `httpx.py`. `PYTHONSAFEPATH` turns that off, and a test plants such files to prove it.
- **Git runs locked down:** no system or global config, no hooks, https only, no LFS, no credential helpers, a timeout on every call. References are validated, so a branch name can't be read as an option.
- **Only `github.com/owner/repo` can be cloned**, and the address is rebuilt from the validated names.
- **Nothing in the diff can hide.** `.gitattributes` can't mark files as binary, lines are counted the way git counts them, and zero bytes or UTF-16 don't make a file unreadable.
- **Values from the event reach the shell only through variables**, never `${{ }}` inside `run:`.

## What gets published

- **Recognised keys are masked** in reports, comments and logs, including in text written by the AI review. A key in a format VibeAudit doesn't know can't be masked, because it isn't noticed.
- **Names from the pull request are neutralised** before they go into a comment: no HTML, mentions, links, images or extra table columns, and no extra workflow commands in the log.
- **Only our own comment is updated.** Someone else's comment with the same marker is left alone.

## The AI review

- **It's off until you add an Anthropic API key.** Then the lines the pull request changes, and the files the model asks to read, are sent to Anthropic, with recognised keys masked first.
- **It can only read, search and list files** of that one commit. There is no shell, disk or network behind it, so an instruction hidden in the code has nothing to use.
- **Pull request text is marked as untrusted**, inside a tag with a random name that it can't close.
- **Every finding must quote the code**, and the quote is checked against the file. Findings that don't match, or are about files the pull request doesn't touch, are dropped.
- **Turns, tokens and tool output are capped.** If anything goes wrong, the standard checks are still reported.

## The website scanner must not reach private networks

The scanner fetches user-supplied URLs from your server, so it must not be usable to reach internal services (cloud metadata at `169.254.169.254`, `localhost`, private networks).

- **Every connection is checked at connect time** (`safefetch.SafeBackend`), not in a pre-flight check. That covers redirects, keep-alive reconnects, and DNS rebinding: we connect to the exact IPs we validated.
- **A host is refused if *any* of its IPs is private.** IPv4 addresses wrapped in IPv6 (mapped, 6to4, Teredo, NAT64) are unwrapped first.
- **Only ports 80, 443, 8080 and 8443 are allowed.** URLs with credentials and non-HTTP schemes are rejected. Proxy env vars are ignored, since a proxy would resolve DNS itself.
- **The headless browser never touches the network directly.** Every request it makes is intercepted and re-issued through the same safe client. WebSockets and service workers are blocked, and WebRTC, which ignores request interception, is only allowed through a proxy that doesn't exist.
- **Responses are size-capped, and the API rate-limits** per client and applies a per-target cooldown, so nobody can use the service to hammer a site.

`tests/test_ssrf.py` and the browser tests in `tests/test_scan_e2e.py` fail if the guard is switched off. Read this before changing networking code.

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
bench/             labelled examples and the score in the README
action.yml         the GitHub Action
```
