import httpx

from vibeaudit.checks import headers, privacy, secrets, sourcemaps
from vibeaudit.collect import Snapshot
from vibeaudit.findings import make
from vibeaudit.safefetch import FetchResult
from vibeaudit.scoring import score

from .conftest import STRIPE_LIVE, SUPABASE_URL, fake, jwt

URL = "https://myapp.lovable.app/"


def snapshot(html: str = "<html><body></body></html>", scripts: dict | None = None, rendered=True, requests=()):
    doc = FetchResult(url=URL, final_url=URL, status=200, headers=httpx.Headers({"content-type": "text/html"}), body=html.encode())
    snap = Snapshot(target=URL, document=doc, site_host="myapp.lovable.app", html_static=html, rendered=rendered)
    for url, text in (scripts or {}).items():
        snap.add_script(url, text, first_party=True)
    snap.request_urls = list(requests)
    return snap


def ids(findings):
    return {f.id for f in findings}


# --- secrets ---------------------------------------------------------------------

def test_detects_and_masks_stripe_live_key():
    snap = snapshot(scripts={URL + "assets/index.js": f'const s="{STRIPE_LIVE}";'})
    findings, passed = secrets.check(snap)
    f = next(f for f in findings if f.id == "secret.stripe_live")
    assert f.severity == "critical" and f.location.endswith("assets/index.js")
    assert STRIPE_LIVE not in f.evidence["match"]  # never echo the full secret
    assert not passed


def test_supabase_service_role_is_critical_but_anon_is_advisory():
    service = jwt({"iss": "supabase", "role": "service_role"})
    anon = jwt({"iss": "supabase", "role": "anon"})
    js = f'createClient("{SUPABASE_URL}","{anon}"); const admin="{service}";'
    findings, _ = secrets.check(snapshot(scripts={URL + "a.js": js}))
    assert "secret.supabase_service_role" in ids(findings)
    assert "backend.supabase" in ids(findings)
    assert "secret.jwt_hardcoded" not in ids(findings)  # the anon key is public by design


def test_openai_key_detected_via_marker():
    key = fake("sk-proj-", "abcDEF123456" + "T3BlbkFJ" + "xyzXYZ7890abcdEFGH")
    findings, _ = secrets.check(snapshot(scripts={URL + "a.js": f"k='{key}'"}))
    assert "secret.openai" in ids(findings)


def test_ignores_secrets_in_third_party_scripts():
    snap = snapshot()
    snap.add_script("https://cdn.example.net/lib.js", f'"{STRIPE_LIVE}"', first_party=False)
    findings, passed = secrets.check(snap)
    assert not findings and passed


def test_minified_noise_is_not_a_secret():
    js = "var a='sk_live_';function sk_test_x(){};const AKIAshort=1;" + "x" * 5000
    findings, _ = secrets.check(snapshot(scripts={URL + "a.js": js}))
    assert not findings


# --- headers -----------------------------------------------------------------------

def test_missing_headers_flagged():
    findings, _ = headers.check_headers(httpx.Headers({"server": "nginx/1.18.0"}), is_https=True, url=URL)
    assert {"header.hsts_missing", "header.csp_missing", "header.clickjacking", "header.server_version"} <= ids(findings)


def test_good_headers_pass():
    h = httpx.Headers({
        "strict-transport-security": "max-age=63072000; includeSubDomains",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=()",
        "server": "cloudflare",
    })
    findings, passed = headers.check_headers(h, is_https=True, url=URL)
    assert findings == [] and "HSTS enabled" in passed


def test_meta_csp_counts_but_not_for_frame_ancestors():
    findings, _ = headers.check_headers(httpx.Headers({}), is_https=True, url=URL, meta_csp="default-src 'self'; frame-ancestors 'none'")
    assert "header.csp_missing" not in ids(findings)
    assert "header.clickjacking" in ids(findings)


def test_session_cookie_flags():
    h = httpx.Headers([("set-cookie", "session_id=abc; Path=/"), ("set-cookie", "theme=dark; Secure; SameSite=Lax")])
    findings = headers.check_cookies(h, is_https=True, url=URL)
    by_id = {(f.id, f.evidence.get("name") or f.title) for f in findings}
    assert any(i == "cookie.no_httponly" for i, _ in by_id)
    assert all("theme" not in t for _, t in by_id)


# --- privacy -----------------------------------------------------------------------

SIGNUP = '<form><input type="email" name="email"><button>Join</button></form>'


def test_signup_without_policy_flagged():
    findings, _, notes = privacy.check(snapshot(f"<html><body>{SIGNUP}</body></html>"))
    f = next(f for f in findings if f.id == "privacy.policy_missing")
    assert "email field" in f.explanation and not notes


def test_policy_link_in_any_language_passes():
    html = f'<html><body>{SIGNUP}<footer><a href="/legal">Politique de confidentialité</a></footer></body></html>'
    findings, passed, _ = privacy.check(snapshot(html))
    assert "privacy.policy_missing" not in ids(findings) and passed


def test_trackers_without_consent_flagged_and_banner_detected():
    reqs = ["https://www.googletagmanager.com/gtag/js?id=G-1"]
    html = '<html><body><a href="/privacy">Privacy</a></body></html>'
    findings, _, _ = privacy.check(snapshot(html, requests=reqs))
    assert "privacy.no_consent_banner" in ids(findings)

    banner = '<div>We use cookies to improve your experience. <button>Accept all</button></div>'
    findings, passed, _ = privacy.check(snapshot(html.replace("</body>", banner + "</body>"), requests=reqs))
    assert "privacy.no_consent_banner" not in ids(findings) and "Cookie consent banner found" in passed


def test_unrendered_spa_is_inconclusive_not_a_false_alarm():
    findings, _, notes = privacy.check(snapshot('<html><body><div id="root"></div></body></html>', rendered=False))
    assert findings == [] and "inconclusive" in notes[0]


# --- scoring -----------------------------------------------------------------------

def test_critical_caps_overall_score():
    result = score([make("secret.stripe_live")])
    assert result["overall_score"] <= 40 and result["grade"] == "F"
    assert score([])["overall_score"] == 100


def test_csp_without_a_script_rule_protects_nothing():
    h = httpx.Headers({"content-security-policy": "upgrade-insecure-requests"})
    assert "header.csp_missing" in ids(headers.check_headers(h, is_https=True, url=URL)[0])


def test_only_real_x_frame_options_values_count():
    for value, safe in (("DENY", True), ("SAMEORIGIN", True), ("ALLOWALL", False)):
        found = ids(headers.check_headers(httpx.Headers({"x-frame-options": value}), is_https=True, url=URL)[0])
        assert ("header.clickjacking" not in found) is safe


def test_csrf_cookies_may_be_readable_by_scripts():
    h = httpx.Headers([("set-cookie", "XSRF-TOKEN=abc; Secure; SameSite=Lax")])
    assert "cookie.no_httponly" not in ids(headers.check_cookies(h, is_https=True, url=URL))


def test_a_mobile_menu_is_not_a_phone_field():
    findings, _, _ = privacy.check(snapshot('<body><input type="checkbox" id="mobile-menu-toggle"></body>'))
    assert findings == []


class _Files:
    def __init__(self, body: bytes):
        self.body = body

    async def fetch(self, url, max_bytes=10**9, **kw):
        return FetchResult(url, url, 200, httpx.Headers(), self.body[:max_bytes])


async def test_big_source_maps_are_recognised_from_their_first_part():
    big = b'{"version":3,"file":"a.js","sources":["src/App.tsx"],"sourcesContent":["' + b"x" * 600_000 + b'"],"mappings":"AAAA"}'
    js = URL + "a.js"
    snap = snapshot(scripts={js: "x\n//# sourceMappingURL=a.js.map"})
    findings, _ = await sourcemaps.check(snap, _Files(big))
    assert ids(findings) == {"sourcemap.exposed"}
    findings, _ = await sourcemaps.check(snap, _Files(b'{"error": "not found"}'))
    assert ids(findings) == set()


def test_a_category_that_was_not_checked_has_no_score():
    result = score([], not_checked=["privacy"])
    assert result["categories"]["privacy"]["score"] is None and result["overall_score"] == 100


def test_short_hsts_is_reported():
    for age, short in ((300, True), (31_536_000, False)):
        h = httpx.Headers({"strict-transport-security": f"max-age={age}"})
        assert ("header.hsts_short" in ids(headers.check_headers(h, is_https=True, url=URL)[0])) is short
