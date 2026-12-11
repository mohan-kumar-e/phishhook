"""
URL threat analysis: lexical + brand-impersonation checks that need no
network access (works offline, fast enough for every link in every email).
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

from .signals import Signal

# Brands most impersonated in phishing (APWG / Cloudflare reports) + Indian banks & services
BRANDS = {
    "paypal": ["paypal.com"], "apple": ["apple.com", "icloud.com"], "microsoft": ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"],
    "google": ["google.com", "gmail.com", "youtube.com"], "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"],
    "netflix": ["netflix.com"], "facebook": ["facebook.com", "fb.com"], "instagram": ["instagram.com"], "whatsapp": ["whatsapp.com"],
    "linkedin": ["linkedin.com"], "dhl": ["dhl.com"], "fedex": ["fedex.com"], "chase": ["chase.com"], "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"], "hsbc": ["hsbc.com", "hsbc.co.in"], "dropbox": ["dropbox.com"], "docusign": ["docusign.com", "docusign.net"],
    "adobe": ["adobe.com"], "steam": ["steampowered.com", "steamcommunity.com"], "coinbase": ["coinbase.com"], "binance": ["binance.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"], "hdfc": ["hdfcbank.com"], "icici": ["icicibank.com"], "axis": ["axisbank.com"],
    "paytm": ["paytm.com"], "phonepe": ["phonepe.com"], "flipkart": ["flipkart.com"], "irctc": ["irctc.co.in"],
    "incometax": ["incometax.gov.in"], "indiapost": ["indiapost.gov.in"], "github": ["github.com"],
}
BRAND_DOMAINS = {d for ds in BRANDS.values() for d in ds}

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly", "buff.ly",
              "shorturl.at", "rb.gy", "tiny.cc", "s.id", "t.ly", "v.gd", "qrco.de", "bl.ink", "lnkd.in"}
SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country", "work", "support",
                   "rest", "fit", "loan", "men", "date", "review", "kim", "icu", "buzz", "monster", "cam", "live",
                   "online", "site", "website", "space", "shop", "cyou", "sbs", "lol", "quest"}
MULTI_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.in", "net.in", "org.in", "ac.in",
                  "gov.in", "edu.in", "res.in", "co.jp", "com.br", "com.cn", "co.za", "com.sg", "com.my", "co.nz"}
LOGIN_WORDS = re.compile(r"(log-?in|sign-?in|verify|verification|secure|account|update|confirm|unlock|webscr|"
                         r"wallet|banking|password|credential|auth|validate|recover|billing|suspend)", re.I)
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a",
                            "$": "s", "|": "l", "!": "i"})


def registered_domain(host: str) -> str:
    host = host.lower().strip(".")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    parts = host.split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike_brand(domain: str) -> str | None:
    """Return the brand a domain imitates (typosquat / homoglyph), or None."""
    reg = registered_domain(domain)
    if reg in BRAND_DOMAINS:
        return None
    label = reg.split(".")[0]
    normal = label.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
    for brand, domains in BRANDS.items():
        for d in domains:
            target = d.split(".")[0]
            if len(target) < 4:
                continue
            if normal == target and label != target:
                return brand                                   # paypa1 -> paypal
            if abs(len(label) - len(target)) <= 2 and 0 < levenshtein(label, target) <= (1 if len(target) <= 6 else 2):
                return brand                                   # paypall, micros0ft
    return None


def brand_mentioned(text: str) -> str | None:
    t = re.sub(r"[^a-z0-9]", "", text.lower().translate(HOMOGLYPHS))
    for brand in BRANDS:
        if len(brand) >= 4 and brand in t:
            return brand
    return None


@dataclass
class UrlReport:
    url: str
    host: str = ""
    registered: str = ""
    signals: list[Signal] = field(default_factory=list)

    @property
    def risk(self) -> float:
        p = 1.0
        for s in self.signals:
            p *= 1 - s.weight
        return round(1 - p, 3)

    def to_dict(self) -> dict:
        return {"url": self.url, "host": self.host, "registered_domain": self.registered,
                "risk": self.risk, "signals": [s.to_dict() for s in self.signals]}


def analyze_url(url: str) -> UrlReport:
    raw = url.strip()
    rep = UrlReport(raw)
    add = lambda name, w, detail: rep.signals.append(Signal("url", name, w, detail))

    low = raw.lower()
    if low.startswith(("javascript:", "data:", "vbscript:")):
        add("script_scheme", 0.9, f"Link uses a dangerous '{low.split(':')[0]}:' scheme")
        return rep
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower()
    except ValueError:
        add("malformed", 0.4, "URL could not be parsed")
        return rep
    rep.host, rep.registered = host, registered_domain(host)
    path = unquote(parts.path + ("?" + parts.query if parts.query else ""))

    try:
        ipaddress.ip_address(host)
        add("ip_host", 0.55, f"Link points to a raw IP address ({host}) instead of a domain")
    except ValueError:
        pass
    if "@" in parts.netloc:
        add("userinfo_at", 0.6, "URL contains '@': the browser ignores everything before it (classic disguise)")
    if host.startswith("xn--") or ".xn--" in host:
        add("punycode", 0.5, "Internationalised (punycode) domain, often used for look-alike characters")
    elif any(ord(ch) > 127 for ch in host):
        add("unicode_host", 0.55, "Domain contains non-ASCII characters (homoglyph risk)")
    if host in SHORTENERS or rep.registered in SHORTENERS:
        add("shortener", 0.3, f"URL shortener ({rep.registered}) hides the real destination")
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        add("suspicious_tld", 0.3, f"Top-level domain '.{tld}' is heavily abused for phishing")
    if host.count(".") >= 4:
        add("deep_subdomains", 0.25, f"Unusually many sub-domains ({host.count('.')} dots)")
    if rep.registered.split(".")[0].count("-") >= 2:
        add("hyphenated_domain", 0.2, "Domain contains several hyphens (e.g. secure-login-verify)")
    if parts.port and parts.port not in (80, 443):
        add("odd_port", 0.25, f"Non-standard port {parts.port}")
    if len(raw) > 120:
        add("long_url", 0.15, f"Very long URL ({len(raw)} characters)")

    look = lookalike_brand(host)
    if look:
        add("typosquat", 0.75, f"Domain '{rep.registered}' imitates {look} (look-alike spelling)")
    else:
        sub_and_path = host[: -len(rep.registered)] + path if rep.registered else path
        b = brand_mentioned(sub_and_path)
        if b and rep.registered not in BRAND_DOMAINS:
            add("brand_in_subdomain_or_path", 0.65,
                f"Mentions '{b}' but the real domain is '{rep.registered}' (not owned by {b})")
    official = rep.registered in BRAND_DOMAINS
    subdomain = host[: -len(rep.registered)] if rep.registered else ""
    if not official and (LOGIN_WORDS.search(path) or LOGIN_WORDS.search(subdomain)):
        w = 0.25 if parts.scheme == "https" else 0.35
        add("credential_keywords", w, "URL contains credential-harvesting words (login/verify/account…)")
    if parts.scheme == "http" and LOGIN_WORDS.search(path) and not official:
        add("no_tls_login", 0.2, "Login-style page served over plain HTTP")
    if re.search(r"\.(exe|scr|js|vbs|bat|cmd|msi|apk|iso|hta|ps1|jar)(\?|$)", path, re.I):
        add("executable_download", 0.6, "Link downloads an executable file")
    if official and not rep.signals:
        rep.signals.append(Signal("url", "known_brand_domain", 0.0, f"Official {rep.registered} domain"))
    return rep


def normalize_display(s: str) -> str:
    return unicodedata.normalize("NFKC", s)
