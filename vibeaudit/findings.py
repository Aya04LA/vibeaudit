"""Finding model and the catalog of every finding the passive scan can emit.

Keeping titles/explanations/fixes in one catalog (instead of scattered through
the checks) means the report wording is reviewable in one place, and the same
IDs can later drive the repo scanner.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
CATEGORIES = ("security", "privacy", "hygiene")


@dataclass
class Finding:
    id: str
    severity: str
    category: str
    title: str
    explanation: str
    fix: str
    location: str | None = None
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Rule:
    severity: str
    category: str
    title: str
    explanation: str
    fix: str


_ROTATE = (
    "Rotate this key now in the provider's dashboard: it is already public, so deleting it "
    "from your code is not enough. Then move the code that uses it into a server-side "
    "function (e.g. a Supabase Edge Function or a Vercel/Netlify function) so the key never "
    "ships to the browser. Never put secrets in VITE_* or NEXT_PUBLIC_* environment variables: "
    "those are copied into your public JavaScript."
)


def _secret(name: str, severity: str, impact: str) -> Rule:
    return Rule(
        severity=severity,
        category="security",
        title=f"{name} exposed in public JavaScript",
        explanation=(
            f"Anyone who opens your site can read this {name} from the browser's developer tools. "
            f"{impact} AI builders often do this when you ask them to 'connect' a service from the frontend."
        ),
        fix=_ROTATE,
    )


RULES: dict[str, Rule] = {
    # --- Secrets in client-side code -------------------------------------------------
    "secret.stripe_live": _secret(
        "Stripe live secret key", "critical",
        "It allows refunds, payouts, reading customer data and creating charges on your account.",
    ),
    "secret.stripe_test": _secret(
        "Stripe test secret key", "medium",
        "It can't move real money, but it exposes your test data and signals that a live key may follow the same path.",
    ),
    "secret.openai": _secret("OpenAI API key", "critical", "People can run up your bill using your account; leaked keys are harvested by bots within minutes."),
    "secret.anthropic": _secret("Anthropic API key", "critical", "People can run up your bill using your account; leaked keys are harvested by bots within minutes."),
    "secret.groq": _secret("Groq API key", "high", "People can use your account and quota."),
    "secret.huggingface": _secret("Hugging Face token", "high", "Depending on its scope it can read or write your models, datasets and Spaces."),
    "secret.github_token": _secret("GitHub token", "critical", "It can give access to your repositories, including private code and settings."),
    "secret.aws_key_id": _secret("AWS access key ID", "high", "On its own it identifies an AWS credential; if the matching secret key is also in the bundle, your AWS account is exposed."),
    "secret.slack_token": _secret("Slack token", "high", "It can read or post messages in your Slack workspace."),
    "secret.slack_webhook": _secret("Slack webhook URL", "medium", "Anyone can post messages into your Slack channel."),
    "secret.sendgrid": _secret("SendGrid API key", "critical", "It can send email as your domain, which is a gift to phishers and will get your domain blocklisted."),
    "secret.twilio": _secret(
        "Twilio API key ID", "low",
        "It only identifies a key: it does nothing without the matching secret, so check that the secret isn't nearby."),
    "secret.mailgun": _secret("Mailgun API key", "high", "It can send email as your domain."),
    "secret.private_key": _secret("private key", "critical", "Private keys are meant to never leave your server; whatever it signs or decrypts is compromised."),
    "secret.supabase_service_role": _secret(
        "Supabase service_role key", "critical",
        "This key bypasses Row Level Security entirely: anyone can read, change or delete every row in your database.",
    ),
    "secret.supabase_secret_key": _secret(
        "Supabase secret key", "critical",
        "Supabase secret keys bypass Row Level Security: anyone can read, change or delete every row in your database.",
    ),
    "secret.stripe_webhook": _secret("Stripe webhook secret", "high", "Anyone can forge payment events that your app will believe."),
    "secret.openrouter": _secret("OpenRouter API key", "critical", "People can run up your bill using your account; leaked keys are harvested by bots within minutes."),
    "secret.xai": _secret("xAI API key", "critical", "People can run up your bill using your account."),
    "secret.replicate": _secret("Replicate API token", "high", "People can run models billed to your account."),
    "secret.gitlab_token": _secret("GitLab token", "critical", "It can give access to your repositories, including private code."),
    "secret.npm_token": _secret("npm token", "critical", "It can publish new versions of your packages, which then run on other people's machines."),
    "secret.aws_secret_key": _secret("AWS secret access key", "critical", "Together with its key ID, it gives access to your AWS account."),
    "secret.resend": _secret("Resend API key", "high", "It can send email as your domain."),
    "secret.supabase_access_token": _secret("Supabase access token", "critical", "It manages your Supabase projects: settings, keys and databases."),
    "secret.google_oauth": _secret("Google OAuth client secret", "high", "It lets others pretend to be your app when people sign in with Google."),
    "secret.database_url": _secret("database password", "critical", "Anyone who can reach the database can read and change everything in it."),
    "secret.google_api_key": Rule(
        severity="low",
        category="security",
        title="Google API key in public JavaScript",
        explanation=(
            "Google keys for Firebase and Maps are designed to be public, so this is often fine. "
            "But an unrestricted key can be used by anyone, on your bill, for any Google API it's enabled for."
        ),
        fix=(
            "In Google Cloud Console → APIs & Services → Credentials, restrict this key to your site's "
            "domain (HTTP referrer restriction) and to only the APIs it actually needs."
        ),
    ),
    "secret.jwt_hardcoded": Rule(
        severity="low",
        category="security",
        title="Hardcoded token (JWT) in public JavaScript",
        explanation=(
            "A signed token is embedded in your frontend code. If it grants anything beyond public "
            "access (an admin session, a long-lived API token), anyone can reuse it."
        ),
        fix="Check what this token grants. If it isn't meant to be public, revoke it and fetch tokens at runtime after login instead.",
    ),
    # --- Backend advisories ---------------------------------------------------------
    "backend.supabase": Rule(
        severity="info",
        category="security",
        title="Supabase detected: your data is only as safe as your Row Level Security",
        explanation=(
            "Your site talks to Supabase directly from the browser using the public 'anon' key. That's normal, "
            "but it means anyone can query your database with that same key. The only thing stopping them "
            "is Row Level Security (RLS). AI builders frequently create tables with RLS off or with policies "
            "that allow everything, which is how most vibe-coded data leaks happen."
        ),
        fix=(
            "In the Supabase dashboard, open Table Editor and confirm RLS is enabled on every table, and that "
            "each policy restricts rows to their owner (e.g. `auth.uid() = user_id`)."
        ),
    ),
    "backend.firebase": Rule(
        severity="info",
        category="security",
        title="Firebase detected: your data is only as safe as your Security Rules",
        explanation=(
            "Your site talks to Firebase directly from the browser. The config in your bundle is public by design, "
            "so your Firestore/Storage Security Rules are the only thing protecting your data. Rules left in "
            "'test mode' (allow read, write: if true) expose everything; the 2025 Tea app leak was an open Firebase storage bucket."
        ),
        fix="In the Firebase console, review Firestore and Storage rules and make sure every read/write requires `request.auth` and checks ownership.",
    ),
    # --- Source maps ----------------------------------------------------------------
    "sourcemap.exposed": Rule(
        severity="medium",
        category="security",
        title="Source maps are publicly downloadable",
        explanation=(
            "Source maps let anyone reconstruct your original, readable source code (comments, file structure, "
            "internal API routes and sometimes secrets) from your minified bundle."
        ),
        fix="Disable production source maps (Vite: `build.sourcemap: false`; Next.js: `productionBrowserSourceMaps: false`), or upload them privately to your error tracker instead of deploying them.",
    ),
    "sourcemap.inline": Rule(
        severity="medium",
        category="security",
        title="Source maps are embedded inline in your JavaScript",
        explanation="Your bundle carries its own source map, so your original source code is readable by anyone.",
        fix="Turn off inline source maps for production builds (Vite: `build.sourcemap: false`).",
    ),
    # --- Transport / TLS ------------------------------------------------------------
    "tls.no_https": Rule(
        severity="high",
        category="security",
        title="Site is served over plain HTTP",
        explanation="Without HTTPS, anyone on the same network (public Wi-Fi, ISP) can read and modify what your visitors send and receive, including passwords.",
        fix="Enable HTTPS on your host (most hosts do this for free with one click) and redirect all HTTP traffic to HTTPS.",
    ),
    "tls.invalid_cert": Rule(
        severity="critical",
        category="security",
        title="HTTPS certificate is invalid: {reason}",
        explanation="Browsers show a full-page security warning to your visitors, and the connection can't be trusted.",
        fix="Renew or reissue the certificate on your host. If you use a custom domain, check that it's correctly connected in your hosting dashboard.",
    ),
    "tls.expiring_soon": Rule(
        severity="high",
        category="security",
        title="HTTPS certificate expires in {days} days",
        explanation="When it expires, every visitor gets a full-page security warning. Auto-renewal may be failing.",
        fix="Check your host's certificate/auto-renewal settings now.",
    ),
    "tls.expiring": Rule(
        severity="medium",
        category="security",
        title="HTTPS certificate expires in {days} days",
        explanation="Certificates normally auto-renew around 30 days before expiry; one this close may mean auto-renewal is failing.",
        fix="Check your host's certificate/auto-renewal settings.",
    ),
    "tls.no_http_redirect": Rule(
        severity="medium",
        category="security",
        title="HTTP version of the site doesn't redirect to HTTPS",
        explanation="Visitors who type your address without https:// get an unencrypted connection.",
        fix="Turn on 'Force HTTPS' / 'HTTPS redirect' in your hosting settings.",
    ),
    # --- Security headers -----------------------------------------------------------
    "header.hsts_missing": Rule(
        severity="medium",
        category="security",
        title="Missing Strict-Transport-Security (HSTS) header",
        explanation="Without HSTS, a visitor's first connection can be downgraded to HTTP by an attacker on their network.",
        fix="Add the header `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
    ),
    "header.hsts_short": Rule(
        severity="low",
        category="security",
        title="HSTS max-age is short ({max_age}s)",
        explanation="Browsers only remember to force HTTPS for this long; under 6 months gives weak protection.",
        fix="Use `max-age=31536000` (one year).",
    ),
    "header.csp_missing": Rule(
        severity="medium",
        category="security",
        title="Missing Content-Security-Policy header",
        explanation="A CSP limits which scripts can run on your page. Without one, any injected script (XSS) runs with full access to your users' sessions.",
        fix="Start with `Content-Security-Policy: default-src 'self'` plus the domains you actually load from (e.g. your Supabase URL), then tighten.",
    ),
    "header.csp_report_only": Rule(
        severity="low",
        category="security",
        title="Content-Security-Policy is in report-only mode",
        explanation="A report-only CSP logs violations but doesn't block anything.",
        fix="Once violations are fixed, switch the header name to `Content-Security-Policy` to enforce it.",
    ),
    "header.csp_unsafe_inline": Rule(
        severity="low",
        category="security",
        title="Content-Security-Policy allows 'unsafe-inline' scripts",
        explanation="Allowing inline scripts removes most of the protection a CSP gives against XSS.",
        fix="Replace 'unsafe-inline' in script-src with nonces or hashes.",
    ),
    "header.clickjacking": Rule(
        severity="medium",
        category="security",
        title="Page can be embedded in other sites (clickjacking)",
        explanation="Another site can load your page in an invisible frame and trick users into clicking buttons on it (e.g. 'delete account').",
        fix="Add `Content-Security-Policy: frame-ancestors 'self'` (or `X-Frame-Options: DENY`).",
    ),
    "header.nosniff_missing": Rule(
        severity="low",
        category="security",
        title="Missing X-Content-Type-Options header",
        explanation="Browsers may guess ('sniff') file types, which can turn an uploaded file into executable script.",
        fix="Add `X-Content-Type-Options: nosniff`.",
    ),
    "header.cors_wildcard": Rule(
        severity="low",
        category="security",
        title="Page allows cross-origin reads from any site (Access-Control-Allow-Origin: *)",
        explanation="Any website can read this response from a visitor's browser. It's harmless for public pages, but it's often copy-pasted onto API routes, where it isn't.",
        fix="Only send CORS headers on routes that need them, and list specific allowed origins instead of '*'.",
    ),
    "header.referrer_policy_missing": Rule(
        severity="low",
        category="hygiene",
        title="Missing Referrer-Policy header",
        explanation="Full URLs of your pages (which can include tokens or IDs) may be sent to every third-party site your page links to or loads from.",
        fix="Add `Referrer-Policy: strict-origin-when-cross-origin`.",
    ),
    "header.permissions_policy_missing": Rule(
        severity="low",
        category="hygiene",
        title="Missing Permissions-Policy header",
        explanation="You aren't restricting which browser features (camera, microphone, location) your page and embedded third parties may request.",
        fix="Add e.g. `Permissions-Policy: camera=(), microphone=(), geolocation=()` for features you don't use.",
    ),
    "header.server_version": Rule(
        severity="low",
        category="hygiene",
        title="Server software version disclosed ({value})",
        explanation="Advertising exact versions helps attackers look up known vulnerabilities for your server.",
        fix="Configure your server to omit version numbers (e.g. nginx `server_tokens off;`).",
    ),
    "header.x_powered_by": Rule(
        severity="low",
        category="hygiene",
        title="X-Powered-By header discloses your stack ({value})",
        explanation="It tells attackers exactly which framework to target.",
        fix="Remove the header (Express: `app.disable('x-powered-by')`; Next.js: `poweredByHeader: false`).",
    ),
    # --- Cookies --------------------------------------------------------------------
    "cookie.no_secure": Rule(
        severity="medium",
        category="security",
        title="Cookie '{name}' is missing the Secure flag",
        explanation="It can be sent over unencrypted HTTP, where it can be intercepted.",
        fix="Set the cookie with `Secure`.",
    ),
    "cookie.no_httponly": Rule(
        severity="medium",
        category="security",
        title="Session-like cookie '{name}' is readable by JavaScript",
        explanation="Without HttpOnly, any injected script (XSS) can steal this cookie and hijack the user's session.",
        fix="Set the cookie with `HttpOnly`.",
    ),
    "cookie.no_samesite": Rule(
        severity="low",
        category="security",
        title="Cookie '{name}' has no SameSite attribute",
        explanation="Explicit SameSite protects against cross-site request forgery (CSRF).",
        fix="Set `SameSite=Lax` (or `Strict`).",
    ),
    # --- Privacy --------------------------------------------------------------------
    "privacy.policy_missing": Rule(
        severity="high",
        category="privacy",
        title="Collects personal data but no privacy policy was found",
        explanation=(
            "Your site appears to collect personal data ({signals}), but we couldn't find a link to a privacy policy. "
            "Most privacy laws (GDPR, CCPA and others) require one, and so do Google sign-in, Apple/Google app stores and Stripe."
        ),
        fix="Publish a privacy policy page that says what you collect, why, who you share it with (e.g. Supabase, analytics), and how users can request deletion. Link it in your footer and next to every signup form.",
    ),
    "privacy.no_consent_banner": Rule(
        severity="medium",
        category="privacy",
        title="Tracking scripts load without a visible cookie consent banner",
        explanation="Your site loads tracking/analytics ({trackers}). For visitors in the EU/UK you generally need consent before these run.",
        fix="Add a consent banner (e.g. a CMP like Cookiebot, CookieYes or a simple custom one) and only load trackers after the visitor accepts, or switch to cookieless analytics.",
    ),
}


_ROTATE_REPO = (
    "Rotate this key now in the provider's dashboard: rotating is the only real fix, because anyone may "
    "already have copied it (bots scan GitHub for new keys within minutes). Then load it from an "
    "environment variable or your host's secret settings, and make sure `.env` is in your `.gitignore`."
)

RULES.update({
    # --- Repository: secrets ----------------------------------------------------------
    "repo.secret_in_code": Rule(
        severity="high",  # overridden per secret type, see secret_severity()
        category="security",
        title="{name} committed to the repository",
        explanation="It's in `{path}`. Anyone who can see this repository can copy it and use it as you.",
        fix=_ROTATE_REPO,
    ),
    "repo.secret_in_history": Rule(
        severity="high",
        category="security",
        title="{name} is still in your git history",
        explanation=(
            "It's no longer in your current code, but it is in commit {commit} (`{path}`). Deleting a file "
            "doesn't remove it from git: anyone can browse old commits and copy it."
        ),
        fix=(
            "Rotate the key: that's the only fix that works once it has been public. Rewriting history "
            "(git filter-repo) afterwards is optional cleanup, not a substitute."
        ),
    ),
    "repo.env_committed": Rule(
        severity="high",
        category="security",
        title=".env file committed: {path}",
        explanation=(
            "`.env` files hold your passwords and API keys. This one is in the repository, so everyone who "
            "can see the repo can read every value in it."
        ),
        fix=(
            "Rotate every secret in this file, delete it from the repo (`git rm --cached {path}`), add `.env*` "
            "to `.gitignore`, and commit a `.env.example` with empty values instead."
        ),
    ),
    "repo.env_in_history": Rule(
        severity="medium",
        category="security",
        title=".env file was committed in the past: {path}",
        explanation="It's deleted now, but its contents are still readable in commit {commit}.",
        fix="Assume every value that was in that file is leaked and rotate them.",
    ),
    "repo.gitignore_env_missing": Rule(
        severity="medium",
        category="security",
        title=".gitignore doesn't exclude .env files",
        explanation=(
            "Nothing stops your `.env` file (with all your keys) from being committed by the next `git add .`, "
            "which is exactly what AI agents and beginners run."
        ),
        fix="Add these lines to `.gitignore`:\n.env\n.env.*\n!.env.example",
    ),
    "repo.public_env_secret": Rule(
        severity="high",
        category="security",
        title="Secret exposed through a public environment variable: {var}",
        explanation=(
            "Variables starting with VITE_, NEXT_PUBLIC_, REACT_APP_, EXPO_PUBLIC_ or PUBLIC_ are copied into the "
            "JavaScript sent to every visitor's browser. `{var}` looks like a secret, so it's readable by anyone "
            "who opens your site. AI builders do this whenever you ask them to call an API 'from the app'."
        ),
        fix=(
            "Move the code that uses this key into a server-side function (Supabase Edge Function, Vercel/Netlify "
            "function, API route), rename the variable without the public prefix, and rotate the key."
        ),
    ),
    # --- Repository: backend rules --------------------------------------------------
    "repo.supabase_rls_missing": Rule(
        severity="high",
        category="security",
        title="No Row Level Security found for table '{table}'",
        explanation=(
            "Your migrations create `{table}` but never enable Row Level Security on it. Unless RLS was turned "
            "on in the dashboard, anyone with your public anon key (it's in your site's JavaScript) can read, "
            "change and delete every row. This is the #1 cause of data leaks in Supabase apps."
        ),
        fix=(
            "Add a migration with `alter table {table} enable row level security;` and policies that restrict rows "
            "to their owner, e.g. `create policy \"own rows\" on {table} for all using (auth.uid() = user_id);`"
        ),
    ),
    "repo.supabase_policy_open": Rule(
        severity="high",
        category="security",
        title="Policy '{policy}' lets {who} {action} table '{table}'",
        explanation=(
            "This policy's condition is `true`, so it applies to {who_detail}. RLS is on, but it isn't "
            "protecting anything for this operation."
        ),
        fix="Replace `true` with an ownership check such as `auth.uid() = user_id`.",
    ),
    "repo.supabase_unverified": Rule(
        severity="info",
        category="security",
        title="Supabase used, but no migrations to check Row Level Security",
        explanation=(
            "Your tables were probably created in the Supabase dashboard, so we can't see from the code whether "
            "RLS is on. That's where most Supabase data leaks come from."
        ),
        fix="In the Supabase dashboard, open each table and confirm RLS is enabled with owner-only policies.",
    ),
    "repo.firebase_rules_open": Rule(
        severity="critical",
        category="security",
        title="Firebase rules allow anyone to read/write: {path}",
        explanation=(
            "These Security Rules don't check who's asking, so anyone can read or overwrite your data directly. "
            "The 2025 Tea app breach, an exposed Firebase storage bucket, is this failure mode."
        ),
        fix="Require `request.auth != null` and check ownership (e.g. `request.auth.uid == userId`) in every `allow` rule.",
    ),
    "repo.firebase_rules_test_mode": Rule(
        severity="high",
        category="security",
        title="Firebase rules are still in 'test mode': {path}",
        explanation="Test-mode rules let anyone read and write everything until a date, then lock everyone out.",
        fix="Replace them with rules that check `request.auth` and ownership.",
    ),
    # --- Repository: dependencies ---------------------------------------------------
    "dep.not_found": Rule(
        severity="high",
        category="security",
        title="Dependency '{name}' doesn't exist on {registry}",
        explanation=(
            "AI assistants sometimes invent package names. Installing currently fails, but anyone can register "
            "this name, and your next install would run their code ('slopsquatting'). If it's a private package "
            "from your own registry, you can ignore this."
        ),
        fix="Remove it or replace it with the real package you meant{suggestion}.",
    ),
    "dep.typosquat": Rule(
        severity="high",
        category="security",
        title="'{name}' looks like a typo of popular package '{popular}'",
        explanation=(
            "Its name is one character away from `{popular}`, and it {weak}. Attackers publish look-alike names "
            "to catch typos, and AI assistants make the same typos."
        ),
        fix="Check this is really the package you want. If you meant `{popular}`, switch to it.",
    ),
    "dep.too_new": Rule(
        severity="medium",
        category="security",
        title="'{name}' was first published {days} days ago",
        explanation=(
            "Brand-new packages with few users are where malware and hijacked names show up. That doesn't mean "
            "this one is bad, but it deserves a look before you trust it."
        ),
        fix="Check the package's repository and author. Prefer established alternatives where possible.",
    ),
    "dep.vulnerable": Rule(
        severity="medium",  # overridden from the advisory severity
        category="security",
        title="{name}@{version} has {count} known vulnerabilit{plural}",
        explanation="{summary}",
        fix="Upgrade {name}{fixed}.",
    ),
    "repo.no_lockfile": Rule(
        severity="medium",
        category="hygiene",
        title="No lockfile for {path}",
        explanation=(
            "Without a lockfile, every install can pull different versions, including a freshly compromised "
            "release (like the 2025 hijacks of popular npm packages)."
        ),
        fix="Run your package manager's install once and commit the lockfile it creates (e.g. package-lock.json).",
    ),
    "repo.unpinned_python": Rule(
        severity="low",
        category="hygiene",
        title="Python dependencies aren't pinned in {path}",
        explanation="Unpinned packages ({count} here) can silently change on the next install.",
        fix="Pin exact versions (`pip freeze > requirements.txt`) or use a lockfile (uv.lock / poetry.lock).",
    ),
    "repo.committed_junk": Rule(
        severity="low",
        category="hygiene",
        title="{what} committed to the repository",
        explanation="{count} files from `{what}` are in git. They bloat the repo and can hide modified or malicious code.",
        fix="Remove them with `git rm -r --cached` and add the folder to `.gitignore`.",
    ),
})


def fails(report: dict, threshold: str) -> bool:
    """Does the report contain a finding at or above `threshold` ('none' never fails)?"""
    if threshold == "none":
        return False
    limit = SEVERITIES.index(threshold)
    return any(SEVERITIES.index(f["severity"]) <= limit for f in report["findings"])


def secret_name(secret_rule_id: str) -> str:
    """'secret.stripe_live' -> 'Stripe live secret key' (from the site-scan catalog)."""
    title = RULES[secret_rule_id].title
    return title.split(" exposed in ")[0].split(" in public ")[0]


def make(rule_id: str, *, location: str | None = None, evidence: dict | None = None, **fmt) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        id=rule_id,
        severity=rule.severity,
        category=rule.category,
        title=rule.title.format(**fmt),
        explanation=rule.explanation.format(**fmt),
        fix=rule.fix.format(**fmt),
        location=location,
        evidence=evidence or {},
    )
