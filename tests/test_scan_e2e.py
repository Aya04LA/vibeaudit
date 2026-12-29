"""End-to-end scans of a deliberately vulnerable 'vibe-coded' site served locally."""

import asyncio
import os
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest

from vibeaudit.scanner import ScanError, scan

from .conftest import STRIPE_LIVE, SUPABASE_URL, jwt


def vulnerable_site() -> dict[str, str]:
    anon = jwt({"iss": "supabase", "role": "anon"})
    return {
        "index.html": """<!doctype html><html><head>
            <script async src="https://www.googletagmanager.com/gtag/js?id=G-TEST"></script>
            <script type="module" src="/assets/index-abc123.js"></script>
            </head><body><div id="root"></div></body></html>""",
        # Main bundle: leaks a key, talks to Supabase, lazy-loads a chunk, ships a source map.
        "assets/index-abc123.js": f"""
            const createClient = (url, key) => ({{ auth: {{}} }});
            const supabase = createClient("{SUPABASE_URL}", "{anon}");
            const stripe = "{STRIPE_LIVE}";
            const Signup = () => import("./Signup-def456.js");
            document.getElementById("root").innerHTML =
              '<h1>Welcome</h1><form><input type="email" placeholder="Your email"><button>Join waitlist</button></form>';
            //# sourceMappingURL=index-abc123.js.map""",
        "assets/Signup-def456.js": "supabase.auth.signInWithPassword({email, password});",
        "assets/index-abc123.js.map": '{"version":3,"sources":["src/App.tsx","src/lib/supabase.ts"],"mappings":"AAAA"}',
    }


def ids(report):
    return {f["id"] for f in report["findings"]}


async def test_static_scan_finds_the_vibe_code_classics(serve):
    base = serve(vulnerable_site())
    report = await scan(base + "/", use_browser=False, allow_private=True)

    found = ids(report)
    assert {"secret.stripe_live", "backend.supabase", "sourcemap.exposed", "tls.no_https"} <= found
    assert report["grade"] == "F"
    assert report["coverage"]["scripts_analyzed"] == 2  # main bundle + lazy chunk
    assert "Supabase" in report["stack"]["backend"] and "Vite" in report["stack"]["framework"]
    # Form is injected by JS, so without a browser the privacy check must say so
    # rather than guess.
    assert "privacy.policy_missing" not in found
    assert any("inconclusive" in n for n in report["notes"])
    assert STRIPE_LIVE not in str(report)  # secrets never echoed in full


def _chromium_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            p.chromium.launch(executable_path=os.environ.get("VIBEAUDIT_CHROMIUM") or None).close()
        return True
    except Exception:
        return False


needs_browser = pytest.mark.skipif(not _chromium_available(), reason="Playwright Chromium not installed")


@needs_browser
async def test_rendered_scan_sees_js_built_forms(serve):
    base = serve(vulnerable_site())
    report = await scan(base + "/", use_browser=True, allow_private=True)

    assert report["coverage"]["rendered_in_browser"]
    found = ids(report)
    assert {"privacy.policy_missing", "privacy.no_consent_banner", "secret.stripe_live"} <= found
    policy = next(f for f in report["findings"] if f["id"] == "privacy.policy_missing")
    assert "email field" in policy["explanation"] and "Supabase Auth" in policy["explanation"]


@needs_browser
async def test_browser_requests_go_through_ssrf_guard(serve, loopback_is_public):
    # A malicious page tries to make the scanner's browser load cloud metadata.
    base = serve({
        "index.html": '<html><body><p>hello</p>'
                      '<script src="http://169.254.169.254/latest/meta-data/iam.js"></script>'
                      '<script>fetch("http://10.0.0.1/admin")</script></body></html>'
    })
    report = await scan(base + "/", use_browser=True)
    blocked = " ".join(n for n in report["notes"] if n.startswith("Blocked request"))
    assert "169.254.169.254" in blocked and "10.0.0.1" in blocked


async def test_non_html_target_rejected(serve):
    base = serve({"data.json": "{}"})
    with pytest.raises(ScanError, match="Expected an HTML page"):
        await scan(base + "/data.json", use_browser=False, allow_private=True)


async def test_private_target_rejected_without_dev_flag():
    with pytest.raises(ScanError):
        await scan("http://127.0.0.1/", use_browser=False)


class _Page(BaseHTTPRequestHandler):
    status, headers_out, body = 200, (), "<html><body><p>hello there</p></body></html>"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(self.status)
        self.send_header("Content-Type", "text/html")
        for k, v in self.headers_out:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(self.body.encode())


@pytest.fixture
def page():
    servers = []

    def start(**attrs) -> str:
        srv = HTTPServer(("127.0.0.1", 0), type("P", (_Page,), attrs))
        Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}/"

    yield start
    for srv in servers:
        srv.shutdown()


@needs_browser
async def test_repeated_response_headers_do_not_hang_the_browser(page):
    url = page(headers_out=[("Vary", "Accept"), ("Vary", "Cookie"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")])
    report = await asyncio.wait_for(scan(url, allow_private=True), timeout=30)
    assert report["coverage"]["rendered_in_browser"]


@needs_browser
async def test_webrtc_cannot_send_packets_to_private_addresses(page):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(0.1)
    port = udp.getsockname()[1]
    url = page(body=f"""<html><body><p>hello</p><script>
        const pc = new RTCPeerConnection({{iceServers: [{{urls: "stun:127.0.0.1:{port}"}}]}});
        pc.createDataChannel("x");
        pc.createOffer().then((o) => pc.setLocalDescription(o));
    </script></body></html>""")
    await scan(url, allow_private=True)
    with pytest.raises(TimeoutError):
        udp.recvfrom(100)
    udp.close()


async def test_an_error_page_gets_no_grade(page):
    report = await scan(page(status=403), use_browser=False, allow_private=True)
    assert report["overall_score"] is None and report["grade"] is None and report["passed"] == []
    assert any("HTTP 403" in n for n in report["notes"])


async def test_unusable_script_urls_are_skipped(page):
    url = page(body='<html><body><script src="http://[bad"></script><script src="http://x:99999/a.js"></script>ok</body></html>')
    assert await scan(url, use_browser=False, allow_private=True)


@pytest.mark.parametrize("url", ["http://[bad", ".", "http://" + "a" * 64 + ".com", "http://a..b"])
async def test_malformed_urls_are_a_clear_error(url):
    with pytest.raises(ScanError):
        await scan(url, use_browser=False)
