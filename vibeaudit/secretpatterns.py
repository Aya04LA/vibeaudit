"""Secret patterns shared by the site scanner and the repo scanner."""

from __future__ import annotations

import base64
import json
import re

# Patterns are anchored on vendor-specific prefixes so minified JS doesn't
# produce entropy-based false positives.
PATTERNS: list[tuple[str, re.Pattern]] = [
    ("secret.stripe_live", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b")),
    ("secret.stripe_test", re.compile(r"\b[sr]k_test_[0-9a-zA-Z]{20,}\b")),
    # Every OpenAI key format contains "T3BlbkFJ" (base64 of "OpenAI").
    ("secret.openai", re.compile(r"\bsk-[A-Za-z0-9_-]{0,200}T3BlbkFJ[A-Za-z0-9_-]{10,}")),
    ("secret.anthropic", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}")),
    ("secret.groq", re.compile(r"\bgsk_[A-Za-z0-9]{48,}\b")),
    ("secret.huggingface", re.compile(r"\bhf_[A-Za-z0-9]{34,}\b")),
    ("secret.github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("secret.aws_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("secret.slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("secret.slack_webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+")),
    ("secret.sendgrid", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
    ("secret.twilio", re.compile(r"\bSK[0-9a-f]{32}\b")),
    ("secret.mailgun", re.compile(r"\bkey-[0-9a-f]{32}\b")),
    ("secret.supabase_secret_key", re.compile(r"\bsb_secret_[A-Za-z0-9_-]{20,}")),
    ("secret.private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("secret.google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
]

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
SUPABASE_URL_RE = re.compile(r"https://([a-z0-9]{20})\.supabase\.co")
FIREBASE_RE = re.compile(r"\b([a-z0-9-]+)\.(?:firebaseapp\.com|firebaseio\.com)\b")


def mask(value: str) -> str:
    if value.startswith("-----BEGIN"):
        return value
    if len(value) <= 12:
        return value[:3] + "…"
    return f"{value[:8]}…{value[-4:]}"


def jwt_claims(token: str) -> dict | None:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
        return claims if isinstance(claims, dict) else None
    except (ValueError, IndexError):
        return None
