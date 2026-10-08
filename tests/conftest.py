import base64
import json
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from vibeaudit import netguard


def fake(prefix: str, body: str) -> str:
    """Build fake credentials at runtime so no key-shaped strings live in the repo."""
    return prefix + body


STRIPE_LIVE = fake("sk_" + "live_", "4eC39HqLyjWDarjtT1zdp7dcFAKE")
SUPABASE_URL = "https://abcdefghijklmnopqrst.supabase.co"


def jwt(claims: dict) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(claims)}.c2lnbmF0dXJlLWZha2UtZmFrZQ"


class _Handler(SimpleHTTPRequestHandler):
    redirects: dict[str, str] = {}

    def log_message(self, *args):  # keep test output quiet
        pass

    def do_GET(self):
        target = self.redirects.get(self.path)
        if target:
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()
            return
        super().do_GET()


@pytest.fixture
def serve(tmp_path: Path):
    """serve({"index.html": "...", ...}, redirects={...}) -> base URL on 127.0.0.1."""
    servers = []

    def start(files: dict[str, str], redirects: dict[str, str] | None = None) -> str:
        for name, content in files.items():
            p = tmp_path / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        handler = type("H", (_Handler,), {"redirects": redirects or {}})
        srv = ThreadingHTTPServer(("127.0.0.1", 0), partial(handler, directory=str(tmp_path)))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_address[1]}"

    yield start
    for srv in servers:
        srv.shutdown()


@pytest.fixture
def loopback_is_public(monkeypatch):
    """Treat 127.0.0.1 (only) as public and allow any port, so the real guard can
    be exercised against a local server while every other private range stays blocked."""
    real = netguard.is_public_ip
    monkeypatch.setattr(netguard, "is_public_ip", lambda ip: str(ip) == "127.0.0.1" or real(ip))
    monkeypatch.setattr(netguard, "ALLOWED_PORTS", _AnyPort())


class _AnyPort:
    def __contains__(self, port):
        return True
