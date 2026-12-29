# Changelog

## 1.0.2

**Security: please update if you use the GitHub Action.** Up to 1.0.1, a pull request could make the
action run its code: a file named like one of our Python modules (for example `httpx.py`) in the pull
request was imported and ran with the workflow's token and, if set, your Anthropic key. Pull requests
from forks were less exposed, because GitHub gives them a read-only token and no secrets. The action
no longer imports anything from the checked-out code.

Other fixes:

- The AI review works again (the SDK refused every request before sending it), and no crash in it can
  hide the standard checks.
- A pull request can't hide lines from the check any more: `.gitattributes`, zero bytes, UTF-16 files,
  unusual line breaks and unusual file names are all read. Keys added in one commit and deleted in the
  next are reported.
- Nothing is called fine when it wasn't checked: registry outages, unreadable lockfiles, very long
  histories and error pages are said out loud.
- Fewer false alarms: ordinary Postgres apps aren't asked for Row Level Security, dropped policies and
  server-only policies are understood, public read rules are "medium", and documentation keys,
  placeholders and local databases are ignored. `vibeaudit:ignore` on a line marks a test key.
- More found: yarn, pnpm, bun, PDM and Pipenv lockfiles; OpenRouter, GitLab, npm, xAI, Replicate,
  Resend, Stripe webhook, Supabase access, Google OAuth and AWS secret keys; database passwords in code.
- Website scans no longer hang on pages that repeat a response header, and WebRTC can't reach private
  addresses.
- Comments: one refused line no longer loses the others, long summaries fit, AI findings are labelled
  everywhere, and forks get full explanations in the job summary.
- Command line: `vibeaudit .` works, results say why each problem matters, and there are `--fail-on`
  and `--version`.

## 1.0.1

- `actions/setup-python` v7.

## 1.0.0

- First release: pull request check, repository scan, website scan.
