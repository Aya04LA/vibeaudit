"""Find secrets and backend config in the site's public JavaScript and HTML."""

from __future__ import annotations

from ..collect import Snapshot
from ..findings import Finding, make
from ..secretpatterns import FIREBASE_RE, JWT_RE, PATTERNS, SUPABASE_URL_RE, jwt_claims, mask


def _location(script_url: str) -> str:
    # inline:<label>:<page url>#n -> page url (inline <script> on that page)
    if script_url.startswith("inline:"):
        return script_url.split(":", 2)[2].rsplit("#", 1)[0] + " (inline <script>)"
    return script_url


def check(snap: Snapshot) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    supabase_projects: set[str] = set()
    firebase_projects: set[str] = set()
    anon_key_seen = False

    sources = [(s.url, s.text) for s in snap.scripts.values() if s.first_party]
    sources.append((snap.document.final_url + " (HTML)", snap.html))

    def add(rule_id: str, value: str, where: str, **extra) -> None:
        if (rule_id, value) in seen:
            return
        seen.add((rule_id, value))
        findings.append(make(rule_id, location=_location(where), evidence={"match": mask(value), **extra}))

    for where, text in sources:
        for rule_id, pattern in PATTERNS:
            for m in pattern.finditer(text):
                add(rule_id, m.group(0), where)

        for m in JWT_RE.finditer(text):
            token = m.group(0)
            claims = jwt_claims(token)
            if claims is None:
                continue
            role = claims.get("role")
            if role == "service_role":
                add("secret.supabase_service_role", token, where, role=role)
            elif role == "anon" or claims.get("iss") == "supabase":
                anon_key_seen = True  # public by design; covered by the Supabase advisory
            else:
                add("secret.jwt_hardcoded", token, where, claims=sorted(claims)[:10])

        supabase_projects.update(SUPABASE_URL_RE.findall(text))
        firebase_projects.update(FIREBASE_RE.findall(text))

    for url in snap.request_urls:
        supabase_projects.update(SUPABASE_URL_RE.findall(url))

    if supabase_projects:
        findings.append(
            make("backend.supabase", evidence={"projects": sorted(supabase_projects), "anon_key_in_bundle": anon_key_seen})
        )
    if firebase_projects:
        findings.append(make("backend.firebase", evidence={"projects": sorted(firebase_projects)}))

    passed = []
    if not any(f.id.startswith("secret.") and f.severity in ("critical", "high") for f in findings):
        passed.append("No high-risk secrets found in public JavaScript")
    return findings, passed
