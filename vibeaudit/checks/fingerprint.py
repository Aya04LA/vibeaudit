"""Identify the hosting platform, AI builder, framework and backend.

Used to tailor fix instructions ("in vercel.json…") and, later, to segment
results by builder (how do Lovable apps compare to Bolt apps?).
"""

from __future__ import annotations

from ..collect import Snapshot
from ..sites import host_of
from ..secretpatterns import FIREBASE_RE, SUPABASE_URL_RE


def detect(snap: Snapshot) -> dict[str, list[str]]:
    host = snap.site_host
    h = snap.document.headers
    server = h.get("server", "").lower()
    html = snap.html
    js = "\n".join(s.text for s in snap.scripts.values() if s.first_party)
    script_urls = " ".join(snap.scripts) + " " + " ".join(snap.request_urls)
    request_hosts = {host_of(u) for u in snap.request_urls}

    hosting = []
    if "x-vercel-id" in h or server == "vercel" or host.endswith(".vercel.app"):
        hosting.append("Vercel")
    if "x-nf-request-id" in h or server == "netlify" or host.endswith(".netlify.app"):
        hosting.append("Netlify")
    if "cf-ray" in h or server == "cloudflare":
        hosting.append("Cloudflare")
    if host.endswith((".web.app", ".firebaseapp.com")):
        hosting.append("Firebase Hosting")
    if host.endswith(".github.io") or (server == "github.com" and not host.endswith("github.com")):
        hosting.append("GitHub Pages")
    if "x-render-origin-server" in h or host.endswith(".onrender.com"):
        hosting.append("Render")
    if "fly-request-id" in h or host.endswith(".fly.dev"):
        hosting.append("Fly.io")
    if host.endswith(".up.railway.app") or "x-railway-edge" in h:
        hosting.append("Railway")

    builder = []
    if host.endswith((".lovable.app", ".lovableproject.com")) or any(
        m in html for m in ("gptengineer", "gpteng.co", 'content="Lovable')
    ):
        builder.append("Lovable")
    if host.endswith((".replit.app", ".repl.co", ".replit.dev")) or "replit" in server:
        builder.append("Replit")
    if "bolt.new" in html or host.endswith(".bolt.host"):
        builder.append("Bolt")
    if "v0.dev" in html or "v0.app" in html:
        builder.append("v0")

    framework = []
    if "/_next/" in script_urls or "__NEXT_DATA__" in html:
        framework.append("Next.js")
    if "/_nuxt/" in script_urls:
        framework.append("Nuxt")
    if "/_app/immutable/" in script_urls:
        framework.append("SvelteKit")
    if "astro-island" in html:
        framework.append("Astro")
    if "/assets/index-" in script_urls or "/@vite/" in script_urls:
        framework.append("Vite")
    if "/static/js/main." in script_urls:
        framework.append("Create React App")

    backend = []
    if SUPABASE_URL_RE.search(js + html) or any(h_.endswith(".supabase.co") for h_ in request_hosts):
        backend.append("Supabase")
    if FIREBASE_RE.search(js + html) or any("firestore.googleapis.com" in h_ for h_ in request_hosts):
        backend.append("Firebase")
    if "clerk.accounts.dev" in js or any(h_.endswith(".clerk.accounts.dev") for h_ in request_hosts):
        backend.append("Clerk")
    if "js.stripe.com" in script_urls:
        backend.append("Stripe")

    return {"hosting": hosting, "builder": builder, "framework": framework, "backend": backend}
