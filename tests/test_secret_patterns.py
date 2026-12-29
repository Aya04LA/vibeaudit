"""Which strings count as a leaked key, and which only look like one."""

import time

import pytest

from vibeaudit.repo.code_checks import env_value_is_secret, find_secrets, secret_finding
from vibeaudit.secretpatterns import SUPABASE_URL_RE, mask, matches, redact

from .conftest import STRIPE_LIVE, fake, jwt

A = "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xYzC3dF5gH7jK9mP1qR3sT5vX7zA2bD4fG6hJ8kM0nP2rS4tV6xZ8"
HEX = "9f8e7d6c5b4a39281706f5e4d3c2b1a0918273645546372819a0b1c2d3e4f506"

REAL = {
    "stripe_live": STRIPE_LIVE,
    "stripe_webhook": fake("whsec_", A[:32]),
    "openrouter": fake("sk-or-", "v1-" + HEX),
    "gitlab_token": fake("glpat-", A[:20]),
    "npm_token": fake("npm_", A[:36]),
    "resend": fake("re_", A[:8] + "_" + A[8:32]),
    "supabase_access_token": fake("sbp_", HEX[:40]),
    "replicate": fake("r8_", A[:37]),
    "xai": fake("xai-", A[:80]),
    "google_oauth": fake("GOCSPX-", A[:27] + "-"),
    "google_api_key": fake("AIza", A[:34] + "-"),
    "sendgrid": fake("SG.", A[:22] + "." + A[22:64] + "-"),
    "aws_key_id": fake("AKIA", "Q7RT2WXYPLMN3KJH"),
    "aws_secret_key": 'AWS_SECRET_ACCESS_KEY = "' + A[:40] + '"',
    "database_url": fake("postgres://", "admin:Xk29vpq7@db.acme.io:5432/app"),
}


@pytest.mark.parametrize("name", REAL)
def test_recognised_and_masked(name):
    text = f"const x = '{REAL[name]}';"
    [(rule_id, value, _, _)] = find_secrets(text)
    assert rule_id == f"secret.{name}"
    f = secret_finding(rule_id, value, "a.ts:1", path="a.ts")
    assert value not in str(f.to_dict())
    if name != "google_api_key":
        assert value not in redact(text)


@pytest.mark.parametrize("text", [
    fake("sk_" + "live_", "x" * 24),
    fake("AKIA", "IOSFODNN7EXAMPLE"),
    fake("postgres://", "postgres:postgres@localhost:5432/app"),
    fake("postgres://", "user:Xk29vpq7@db:5432/app"),
    fake("postgres://", "user:password@db.acme.io/app"),
    fake("postgres://", "user:${DB_PASSWORD}@db.acme.io/app"),
    fake("mongodb+srv://", "<user>:<password>@cluster.mongodb.net"),
    'if (key.startsWith("' + fake("-----BEGIN ", 'PRIVATE KEY-----")) ok();'),
    fake("-----BEGIN ", "PRIVATE KEY-----\\n...\\n"),
    f'"{STRIPE_LIVE}" // test fixture, vibeaudit:ignore',
    "re_exported_name re_render sbp_ npm_config_registry",
], ids=range(11))
def test_placeholders_and_mentions_are_ignored(text):
    assert find_secrets(text) == []


@pytest.mark.parametrize("key,value,secret", [
    ("TOKENIZER_MODEL", "cl100k_base", False),
    ("MAX_TOKENS", "100000000", False),
    ("DATABASE_URL", "postgresql://postgres:postgres@localhost:5432/app", False),
    ("API_KEY", "replace_with_yours", False),
    # words that placeholders use, at the start of a real value
    ("API_KEY", "secret_9f8e7d6c5b4a", True),
    ("JWT_SECRET", "nonesuch9f8e7d6c", True),
    ("DB_PASSWORD", "testarossa-9f8e", True),
])
def test_env_values(key, value, secret):
    assert env_value_is_secret(key, value) is secret


def test_private_key_is_found_masked_and_redacted_without_moving_lines():
    pem = fake("-----BEGIN ", "PRIVATE KEY-----\n") + (A[:64] + "\n") * 3 + "-----END PRIVATE KEY-----"
    [(_, value, line, _)] = find_secrets("\n" + pem)
    assert line == 2 and A[:20] not in mask(value)
    red = redact(pem + "\nnext")
    assert A[:20] not in red and red.count("\n") == pem.count("\n") + 1 and red.endswith("\nnext")


def test_redact_masks_service_role_tokens():
    token = jwt({"role": "service_role"})
    assert token not in redact(f"key = {token}")


@pytest.mark.parametrize("text", ["a" * 100_000, "a-" * 50_000, "sk-" * 40_000, "postgres://" * 9_000, "A" * 100_000 + ".x",
                                  fake("-----BEGIN ", "PRIVATE KEY-----") * 3000])
def test_patterns_stay_fast_on_hostile_input(text):
    from vibeaudit.secretpatterns import FIREBASE_RE

    start = time.monotonic()
    list(matches(text))
    redact(text)
    FIREBASE_RE.search(text)
    SUPABASE_URL_RE.search(text)
    assert time.monotonic() - start < 3
