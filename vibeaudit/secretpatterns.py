"""Secret patterns shared by the site scanner and the repo scanner."""

from __future__ import annotations

import base64
import json
import re

# Patterns are anchored on vendor-specific prefixes so minified JS doesn't
# produce entropy-based false positives.
_END = r"(?![A-Za-z0-9_-])"
PATTERNS: list[tuple[str, re.Pattern]] = [
    ("secret.stripe_live", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b")),
    ("secret.stripe_test", re.compile(r"\b[sr]k_test_[0-9a-zA-Z]{20,}\b")),
    ("secret.stripe_webhook", re.compile(r"\bwhsec_[A-Za-z0-9+/=]{32,}")),
    # Every OpenAI key format contains "T3BlbkFJ" (base64 of "OpenAI").
    ("secret.openai", re.compile(r"\bsk-[A-Za-z0-9_-]{0,200}T3BlbkFJ[A-Za-z0-9_-]{10,}")),
    ("secret.anthropic", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}")),
    ("secret.openrouter", re.compile(r"\bsk-or-v1-[0-9a-f]{64}\b")),
    ("secret.groq", re.compile(r"\bgsk_[A-Za-z0-9]{48,}\b")),
    ("secret.xai", re.compile(r"\bxai-[A-Za-z0-9]{70,}\b")),
    ("secret.replicate", re.compile(r"\br8_[A-Za-z0-9]{37}\b")),
    ("secret.huggingface", re.compile(r"\bhf_[A-Za-z0-9]{34,}\b")),
    ("secret.github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("secret.gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("secret.npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("secret.aws_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("secret.aws_secret_key", re.compile(
        r"(?i:aws_?secret_?(?:access_?)?key)['\"]?\s{0,5}[:=]\s{0,5}['\"]?(?P<value>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])")),
    ("secret.slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("secret.slack_webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+")),
    ("secret.sendgrid", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}" + _END)),
    ("secret.resend", re.compile(r"\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}\b")),
    ("secret.twilio", re.compile(r"\bSK[0-9a-f]{32}\b")),
    ("secret.mailgun", re.compile(r"\bkey-[0-9a-f]{32}\b")),
    ("secret.supabase_secret_key", re.compile(r"\bsb_secret_[A-Za-z0-9_-]{20,}")),
    ("secret.supabase_access_token", re.compile(r"\bsbp_[0-9a-f]{40}\b")),
    ("secret.google_oauth", re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{28}" + _END)),
    # The header alone, as in `startsWith("-----BEGIN PRIVATE KEY-----")`, is not a key: the
    # line has to end there, or key material has to follow.
    ("secret.private_key", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
        r"(?=[ \t]*\r?$(?!\s*\.\.\.)|(?:\\r)?(?:\\n|\s)\s{0,5}[A-Za-z0-9+/=]{20})", re.M)),
    ("secret.database_url", re.compile(
        r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)(?:\+\w{1,20})?://"
        r"[^\s:/@'\"`<>]{0,100}:(?P<password>[^\s@/'\"`<>]{4,200})@(?P<host>[\w.-]{1,200})")),
    ("secret.google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}" + _END)),
]

# Keys printed in vendors' own documentation, and made-up ones: long runs of one character,
# or words no random key contains.
_NOT_REAL_RE = re.compile(r"(.)\1{7,}|EXAMPLE|x{6,}|your[-_]?|placeholder|change[-_]?(?:me|this)|\.\.\.", re.I)
_PLACEHOLDER_PASSWORD_RE = re.compile(
    r"^(?:pass(?:word|wd)?|secret|test|example|admin|root|postgres|mysql|mongo|redis|user|db)\d{0,4}$|^[\[<{$%*]|\$\{|\{\{|\*{3}", re.I)
_LOCAL_HOST_RE = re.compile(r"^(?:localhost|127\.[\d.]+|0\.0\.0\.0|host\.docker\.internal|[\w-]+|(?:.*\.)?example\.(?:com|org|net))$", re.I)


def matches(text: str):
    """Yield (rule_id, value, offset) for every key-shaped string in `text` that isn't an obvious placeholder."""
    for rule_id, pattern in PATTERNS:
        for m in pattern.finditer(text):
            groups = m.groupdict()
            value = groups.get("value") or m.group(0)
            if rule_id == "secret.database_url":
                # `db` or `localhost` with a password is every docker-compose file, not a leak.
                if _LOCAL_HOST_RE.match(groups["host"]) or _PLACEHOLDER_PASSWORD_RE.search(groups["password"]):
                    continue
                if _NOT_REAL_RE.search(groups["password"]):
                    continue
            elif rule_id != "secret.private_key" and _NOT_REAL_RE.search(value):
                continue
            yield rule_id, value, m.start()

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
SUPABASE_URL_RE = re.compile(r"https://([a-z0-9]{20})\.supabase\.co")
FIREBASE_RE = re.compile(r"(?<![a-z0-9-])([a-z0-9-]{1,63})\.(?:firebaseapp\.com|firebaseio\.com)\b")


def mask(value: str) -> str:
    if value.startswith("-----BEGIN"):
        return value[: value.index("-----", 10) + 5]  # never any key material that follows
    if "://" in value:
        return re.sub(r"://.*@", "://…@", value)
    if len(value) <= 12:
        return value[:3] + "…"
    return f"{value[:8]}…{value[-4:]}"


def redact(text: str) -> str:
    """`text` with every recognised secret masked: for anything sent to, or written by, an AI model."""
    for rule_id, value, _ in list(matches(text)):
        if rule_id not in ("secret.private_key", "secret.google_api_key"):
            text = text.replace(value, mask(value))
    text = JWT_RE.sub(lambda m: mask(m.group(0)), text)
    # Keep the line breaks: whoever reads this may refer to line numbers.
    return re.sub(r"(-----BEGIN [A-Z ]*PRIVATE KEY[A-Z ]*-----)((?:(?!-----)[\s\S]){20,}?)(?=-----END|\Z)",
                  lambda m: m.group(1) + "[key removed]" + "\n" * m.group(2).count("\n"), text)


def jwt_claims(token: str) -> dict | None:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
        return claims if isinstance(claims, dict) else None
    except (ValueError, IndexError):
        return None
