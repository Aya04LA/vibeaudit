"""Known third-party services, matched by request host or script content."""

# Analytics / advertising / session-recording services that set cookies or
# collect personal data, i.e. the ones that need consent in the EU/UK.
TRACKERS = {
    "google-analytics.com": "Google Analytics",
    "googletagmanager.com": "Google Tag Manager",
    "doubleclick.net": "Google Ads",
    "googleadservices.com": "Google Ads",
    "connect.facebook.net": "Meta Pixel",
    "static.hotjar.com": "Hotjar",
    "script.hotjar.com": "Hotjar",
    "clarity.ms": "Microsoft Clarity",
    "mixpanel.com": "Mixpanel",
    "cdn.segment.com": "Segment",
    "api.segment.io": "Segment",
    "posthog.com": "PostHog",
    "i.posthog.com": "PostHog",
    "amplitude.com": "Amplitude",
    "analytics.tiktok.com": "TikTok Pixel",
    "snap.licdn.com": "LinkedIn Insight",
    "px.ads.linkedin.com": "LinkedIn Insight",
    "bat.bing.com": "Microsoft Ads",
    "fullstory.com": "FullStory",
    "heapanalytics.com": "Heap",
    "intercom.io": "Intercom",
    "widget.intercom.io": "Intercom",
    "js.hs-scripts.com": "HubSpot",
    "js.hs-analytics.net": "HubSpot",
}

# Consent-management platforms: if one of these loads, assume a banner exists.
CMP_DOMAINS = (
    "cookiebot.com", "cookielaw.org", "onetrust.com", "cookieyes.com", "iubenda.com", "termly.io",
    "osano.com", "usercentrics.eu", "consentmanager.net", "didomi.io", "quantcast.com",
    "privacy-center.org", "cookie-script.com", "cookiefirst.com", "complianz.io",
)

# Strings in bundles that mean "this app has user accounts".
AUTH_MARKERS = {
    "Supabase Auth": ("signInWithPassword", "signInWithOtp", "signInWithOAuth", "auth.signUp"),
    "Firebase Auth": ("signInWithEmailAndPassword", "createUserWithEmailAndPassword", "signInWithPopup"),
    "Clerk": ("clerk.accounts.dev", "@clerk/", "__clerk"),
    "Auth0": (".auth0.com", "auth0-spa-js", "@auth0/"),
    "NextAuth": ("/api/auth/signin", "next-auth"),
}
