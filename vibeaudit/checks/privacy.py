"""Does a site that collects personal data link to a privacy policy / ask for consent?

Heuristic by design: it reports "likely missing", never "non-compliant".
"""

from __future__ import annotations

import re

from bs4 import BeautifulSoup

from ..collect import Snapshot
from ..findings import Finding, make
from ..signatures import AUTH_MARKERS, CMP_DOMAINS, TRACKERS
from ..sites import host_matches, host_of

PRIVACY_RE = re.compile(
    r"privacy|privacidad|privacidade|confidentialit|donn[ée]es personnelles|datenschutz|privacybeleid|"
    r"informativa|الخصوصية|プライバシー|隐私",
    re.I,
)
PERSONAL_FIELD_RE = re.compile(
    r"e-?mail|courriel|phone|t[ée]l[ée]phone|\btel\b|\bmobile(?![-_ ]?(?:menu|nav|toggle|view))|password|mot de passe|passwort|contrase",
    re.I,
)
PERSONAL_AUTOCOMPLETE = {
    "email", "name", "given-name", "family-name", "tel", "street-address", "postal-code",
    "address-line1", "cc-number", "bday", "username", "current-password", "new-password",
}
ACCEPT_RE = re.compile(r"accept|agree|allow all|got it|j'accepte|accepter|aceptar|akzeptieren|aceitar|\bok\b", re.I)


def _form_signals(soup: BeautifulSoup) -> list[str]:
    signals: set[str] = set()
    for inp in soup.find_all(["input", "textarea", "select"]):
        typ = (inp.get("type") or "").lower()
        if typ in ("email", "password", "tel"):
            signals.add(f"{typ} field")
            continue
        if (inp.get("autocomplete") or "").lower() in PERSONAL_AUTOCOMPLETE:
            signals.add(f"{inp.get('autocomplete').lower()} field")
            continue
        label = " ".join(str(inp.get(a) or "") for a in ("name", "id", "placeholder", "aria-label"))
        if PERSONAL_FIELD_RE.search(label):
            signals.add("contact/login form")
    return sorted(signals)


def _has_policy_link(soup: BeautifulSoup) -> bool:
    for a in soup.find_all("a"):
        if PRIVACY_RE.search(a.get_text(" ", strip=True)) or PRIVACY_RE.search(a.get("href") or ""):
            return True
    return False


def _has_consent_ui(soup: BeautifulSoup, request_hosts: list[str]) -> bool:
    if any(host_matches(h, CMP_DOMAINS) for h in request_hosts):
        return True
    for el in soup.find_all(["div", "section", "aside", "dialog", "form"]):
        text = el.get_text(" ", strip=True)
        if len(text) > 1500 or not re.search(r"cookie", text, re.I):
            continue
        for btn in el.find_all(["button", "a"]):
            if ACCEPT_RE.search(btn.get_text(" ", strip=True)):
                return True
    return False


def _looks_like_empty_spa_shell(soup: BeautifulSoup) -> bool:
    body = soup.body
    return body is not None and len(body.get_text(" ", strip=True)) < 200


def check(snap: Snapshot) -> tuple[list[Finding], list[str], list[str]]:
    """Returns (findings, passed, notes)."""
    soup = BeautifulSoup(snap.html, "html.parser")
    request_hosts = [host_of(u) for u in snap.request_urls]

    if not snap.rendered and _looks_like_empty_spa_shell(soup):
        return [], [], [
            "Privacy check inconclusive: this is a JavaScript app and the page couldn't be rendered, "
            "so its forms and footer links weren't visible."
        ]

    trackers = sorted({TRACKERS[d] for h in request_hosts if (d := host_matches(h, TRACKERS))})
    first_party_js = "\n".join(s.text for s in snap.scripts.values() if s.first_party)
    auth = sorted(name for name, markers in AUTH_MARKERS.items() if any(m in first_party_js for m in markers))

    signals = _form_signals(soup)
    if auth:
        signals.append("user accounts via " + ", ".join(auth))
    if trackers:
        signals.append("analytics/tracking (" + ", ".join(trackers) + ")")

    findings: list[Finding] = []
    passed: list[str] = []
    has_policy = _has_policy_link(soup)
    if has_policy:
        passed.append("Privacy policy link found")
    elif signals:
        findings.append(
            make("privacy.policy_missing", location=snap.document.final_url,
                 signals="; ".join(signals), evidence={"signals": signals})
        )

    if trackers:
        if _has_consent_ui(soup, request_hosts):
            passed.append("Cookie consent banner found")
        else:
            findings.append(
                make("privacy.no_consent_banner", location=snap.document.final_url,
                     trackers=", ".join(trackers), evidence={"trackers": trackers})
            )
    return findings, passed, []
