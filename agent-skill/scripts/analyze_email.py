#!/usr/bin/env python3
"""
PhisHook email analyzer.

Reads a raw email (.eml / "Show original" source) or plain pasted text and
reports phishing signals with a 0-100 risk score.

Fully offline: it never opens links, loads images or makes network requests.
Uses only the Python standard library.

Usage:
    python analyze_email.py message.eml
    python analyze_email.py --text pasted.txt
    cat message.eml | python analyze_email.py -
    python analyze_email.py message.eml --format text
"""
import argparse
import ipaddress
import json
import re
import sys
from email import message_from_string, policy
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from urllib.parse import urlsplit

# --------------------------------------------------------------------------
# Reference data
# --------------------------------------------------------------------------

# Brand -> domains that brand really sends from / links to.
BRANDS = {
    "paypal": {"paypal.com", "paypal.me"},
    "apple": {"apple.com", "icloud.com", "me.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com",
                  "office365.com", "microsoftonline.com", "sharepoint.com"},
    "google": {"google.com", "gmail.com", "googlemail.com", "youtube.com",
               "google.co.in"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "facebookmail.com", "meta.com"},
    "instagram": {"instagram.com", "facebookmail.com"},
    "whatsapp": {"whatsapp.com"},
    "linkedin": {"linkedin.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com"},
    "fedex": {"fedex.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "icici": {"icicibank.com"},
    "hdfc": {"hdfcbank.com", "hdfcbank.net"},
    "irctc": {"irctc.co.in"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "github": {"github.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbi.bank.in"},
}

NICE = {"paypal": "PayPal", "linkedin": "LinkedIn", "docusign": "DocuSign",
        "phonepe": "PhonePe", "github": "GitHub", "whatsapp": "WhatsApp",
        "fedex": "FedEx", "sbi": "SBI", "hdfc": "HDFC", "icici": "ICICI",
        "irctc": "IRCTC"}


def nice(brand):
    return NICE.get(brand, brand.title())

FREE_MAIL = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "outlook.com",
    "hotmail.com", "live.com", "aol.com", "icloud.com", "proton.me",
    "protonmail.com", "yandex.com", "mail.ru", "gmx.com", "zoho.com",
    "rediffmail.com",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly",
    "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "buff.ly", "s.id",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf",
    "ga", "work", "rest", "fit", "cam", "buzz", "icu", "sbs", "cfd", "lol",
    "quest", "monster", "cyou",
}

SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu", "gen", "firm",
                "ind", "nic", "res"}

RISKY_EXT = {"exe", "scr", "js", "jse", "vbs", "vbe", "bat", "cmd", "ps1",
             "msi", "hta", "lnk", "jar", "wsf", "com", "pif", "cpl"}
MACRO_EXT = {"docm", "xlsm", "pptm", "xlam", "dotm"}
HTML_EXT = {"html", "htm", "shtml", "svg"}
ARCHIVE_EXT = {"zip", "rar", "7z", "iso", "img", "gz", "tar", "cab"}

ROLE_WORDS = ("bank", "support", "security", "billing", "helpdesk",
              "help desk", "admin", "it department", "account team",
              "customer care", "service team")

URGENCY = ("urgent", "immediately", "within 24 hours", "within 48 hours",
           "will be suspended", "suspended", "locked", "final notice",
           "final warning", "act now", "expire", "unusual activity",
           "unauthorized", "last chance", "deactivated")

CREDENTIAL = ("verify your account", "confirm your identity",
              "update your payment", "update your billing", "log in to",
              "login to", "sign in to", "reset your password",
              "your password", "one-time password", "otp", "enter your pin",
              "kyc", "validate your", "confirm your account")

MONEY = ("gift card", "wire transfer", "bitcoin", "crypto wallet", "refund",
         "you have won", "lottery", "prize", "claim your reward",
         "payment failed", "outstanding invoice", "tax refund")

GENERIC_GREETING = ("dear customer", "dear user", "dear account holder",
                    "dear valued", "dear member", "dear client")

URL_RE = re.compile(r"""(?:https?://|www\.)[^\s<>"'\)\]]+""", re.I)
DOMAIN_RE = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", re.I)
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)

# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def registrable(host):
    """Very small approximation of the registrable domain (eTLD+1)."""
    host = (host or "").lower().strip().strip(".").split(":")[0]
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return host
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def domain_of(address):
    addr = parseaddr(address or "")[1]
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""


def normalize_homoglyphs(label):
    label = label.lower().replace("rn", "m").replace("vv", "w")
    return label.translate(str.maketrans("0134578@", "oleastba"))


def levenshtein(a, b):
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def legit_for(brand, reg):
    return reg in BRANDS.get(brand, set())


def lookalike_brand(reg):
    """Return the brand a domain imitates by spelling, or None."""
    label = reg.split(".")[0]
    pieces = [label] + [p for p in label.split("-") if p]
    for brand in BRANDS:
        if len(brand) < 5 or legit_for(brand, reg):
            continue
        for piece in pieces:
            if piece == brand:
                continue  # exact brand name, handled by brand_in_host
            if normalize_homoglyphs(piece) == brand:
                return brand
            if abs(len(piece) - len(brand)) <= 1 and levenshtein(piece, brand) == 1:
                return brand
    return None


def brand_in_host(host):
    """Brand named in a hostname that does not belong to that brand."""
    reg = registrable(host)
    tokens = set(re.split(r"[-_.0-9]+", host.lower()))
    label = reg.split(".")[0]
    for brand in BRANDS:
        if legit_for(brand, reg):
            continue
        if brand in tokens or (len(brand) >= 5 and label.startswith(brand)):
            return brand
    return None


def brand_in_text(text):
    low = (text or "").lower()
    for brand in BRANDS:
        if re.search(r"\b" + re.escape(brand) + r"\b", low):
            return brand
    return None


def extension(name):
    parts = (name or "").lower().rsplit(".", 2)
    return parts[1:] if len(parts) > 1 else []


class _HTMLScan(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.text = [], []
        self.forms = self.password_inputs = 0
        self._href, self._anchor, self._skip = None, [], 0

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a" and a.get("href"):
            self._href, self._anchor = a["href"].strip(), []
        elif tag == "form":
            self.forms += 1
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.password_inputs += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._href is not None:
            self.links.append((self._href, " ".join(self._anchor).strip()))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._anchor.append(data)


# --------------------------------------------------------------------------
# Analyzer
# --------------------------------------------------------------------------


class Report:
    def __init__(self):
        self.signals = {}

    def add(self, kind, weight, detail, evidence=None):
        s = self.signals.get(kind)
        if s is None:
            s = self.signals[kind] = {"signal": kind, "weight": weight,
                                      "detail": detail, "evidence": []}
        s["weight"] = max(s["weight"], weight)
        if evidence and evidence not in s["evidence"] and len(s["evidence"]) < 3:
            s["evidence"].append(evidence)


def parse_input(raw, force_text):
    if not force_text:
        msg = message_from_string(raw, policy=policy.default)
        if msg.get("From") or msg.get("Subject") or msg.get("Received"):
            return msg
    return None


def collect_parts(msg):
    plain, html_scans, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        ctype = part.get_content_type()
        disp = (part.get_content_disposition() or "").lower()
        if filename or disp == "attachment":
            attachments.append(filename or "(unnamed)")
            continue
        try:
            content = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            content = payload.decode("utf-8", "replace")
        if not isinstance(content, str):
            continue
        if ctype == "text/html":
            scan = _HTMLScan()
            try:
                scan.feed(content)
            except Exception:
                pass
            html_scans.append(scan)
        elif ctype.startswith("text/"):
            plain.append(content)
    return plain, html_scans, attachments


def check_headers(msg, r):
    from_raw = str(msg.get("From", ""))
    display, from_addr = parseaddr(from_raw)
    from_dom = domain_of(from_raw)
    from_reg = registrable(from_dom)

    # Authentication results
    auth_text = " ".join(str(h) for h in (msg.get_all("Authentication-Results") or []))
    auth_text += " " + " ".join("spf=" + str(h).split()[0]
                                for h in (msg.get_all("Received-SPF") or []) if str(h).strip())
    results = {}
    for mech, res in AUTH_RE.findall(auth_text):
        results.setdefault(mech.lower(), set()).add(res.lower())
    if results.get("dmarc", set()) & {"fail"}:
        r.add("dmarc_fail", 30, "DMARC failed: the sender domain did not authorise this message.")
    if results.get("spf", set()) & {"fail"}:
        r.add("spf_fail", 20, "SPF failed: sent from a server the domain does not allow.")
    elif results.get("spf", set()) & {"softfail"}:
        r.add("spf_softfail", 10, "SPF softfail: sending server is not clearly allowed.")
    if results.get("dkim", set()) & {"fail"}:
        r.add("dkim_fail", 15, "DKIM signature failed: message may have been altered or forged.")
    if results and all(v <= {"none", "neutral", "temperror", "permerror"}
                       for v in results.values()):
        r.add("no_authentication", 10, "No passing SPF, DKIM or DMARC result.")

    # Display-name tricks
    if display:
        inner = DOMAIN_RE.search(display)
        if "@" in display and inner and registrable(inner.group(1)) != from_reg:
            r.add("display_name_address_spoof", 25,
                  "Display name shows a different email address than the real sender.",
                  f"{display} <{from_addr}>")
        brand = brand_in_text(display)
        if brand and not legit_for(brand, from_reg):
            r.add("display_name_brand_spoof", 25,
                  f"Display name claims to be {nice(brand)} but the sender domain is not theirs.",
                  f"{display} <{from_addr}>")
        if from_reg in FREE_MAIL and any(w in display.lower() for w in ROLE_WORDS):
            r.add("role_from_free_mail", 15,
                  "Claims to be a bank, support or security team but uses a free mailbox.",
                  f"{display} <{from_addr}>")

    # Lookalike / brand-in-domain sender
    if from_reg:
        look = lookalike_brand(from_reg)
        if look:
            r.add("lookalike_sender_domain", 30,
                  f"Sender domain imitates {nice(look)} by spelling.", from_dom)
        elif brand_in_host(from_dom):
            b = brand_in_host(from_dom)
            r.add("brand_in_sender_domain", 20,
                  f"Sender domain contains '{b}' but is not an official {nice(b)} domain.", from_dom)
        if "xn--" in from_dom:
            r.add("punycode_sender_domain", 20, "Sender domain uses punycode (possible look-alike characters).", from_dom)

    # Reply-To and Return-Path
    for _, addr in getaddresses([str(h) for h in (msg.get_all("Reply-To") or [])]):
        rdom = registrable(addr.rsplit("@", 1)[-1]) if "@" in addr else ""
        if rdom and from_reg and rdom != from_reg:
            weight = 20 if rdom in FREE_MAIL else 15
            r.add("reply_to_mismatch", weight,
                  "Replies would go to a different domain than the sender.", f"From {from_reg} -> Reply-To {rdom}")
    rp = domain_of(str(msg.get("Return-Path", "")))
    if rp and from_reg and registrable(rp) != from_reg:
        r.add("return_path_mismatch", 5,
              "Bounce address domain differs from sender (common with mailing services; weak signal).",
              f"From {from_reg} -> Return-Path {registrable(rp)}")
    return bool(results)


def check_url(url, anchor, r):
    if url.lower().startswith(("mailto:", "tel:", "#", "cid:")):
        return
    url = url.rstrip(".,;:!?")
    full = url if re.match(r"^[a-z][a-z0-9+.-]*://", url, re.I) else "http://" + url
    try:
        parts = urlsplit(full)
    except ValueError:
        return
    host = (parts.hostname or "").lower()
    if not host:
        return
    reg = registrable(host)
    short = url if len(url) <= 90 else url[:87] + "..."

    try:
        ipaddress.ip_address(host)
        r.add("ip_address_link", 20, "Link goes to a raw IP address instead of a domain.", short)
    except ValueError:
        pass
    if "@" in parts.netloc:
        r.add("userinfo_in_link", 20, "Link hides the real host after an '@' sign.", short)
    if "xn--" in host:
        r.add("punycode_link", 20, "Link uses punycode (possible look-alike characters).", short)
    if reg in SHORTENERS:
        r.add("shortened_link", 8, "Link uses a URL shortener that hides the destination.", short)
    if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
        r.add("suspicious_tld", 10, "Link uses a domain ending often seen in phishing.", short)
    if host.count(".") - reg.count(".") >= 3:
        r.add("deep_subdomain", 8, "Link has an unusually long chain of subdomains.", short)
    if parts.scheme == "http":
        r.add("insecure_link", 4, "Link is plain http, not https.", short)

    look = lookalike_brand(reg)
    if look:
        r.add("lookalike_link_domain", 30, f"Link domain imitates {nice(look)} by spelling.", short)
    else:
        b = brand_in_host(host)
        if b:
            r.add("brand_in_link_domain", 25,
                  f"Link mentions '{b}' but does not go to an official {nice(b)} domain.", short)

    if anchor:
        m = DOMAIN_RE.search(anchor)
        if m and registrable(m.group(1)) != reg:
            r.add("link_text_mismatch", 25,
                  "Visible link text shows one site but the link goes to another.",
                  f"text '{anchor[:60]}' -> {reg}")


def check_text(text, r):
    low = text.lower()
    hits = sorted({p for p in URGENCY if re.search(r"\b" + re.escape(p), low)})
    if hits:
        r.add("urgency_language", 15 if len(hits) >= 3 else 10,
              "Pressure or threat language.", ", ".join(hits[:5]))
    hits = sorted({p for p in CREDENTIAL if re.search(r"\b" + re.escape(p) + r"\b", low)})
    if hits:
        r.add("credential_request", 15, "Asks you to log in, verify or give a password/OTP.", ", ".join(hits[:5]))
    hits = sorted({p for p in MONEY if p in low})
    if hits:
        r.add("money_lure", 10, "Money, prize or payment lure.", ", ".join(hits[:5]))
    hits = [p for p in GENERIC_GREETING if p in low]
    if hits:
        r.add("generic_greeting", 5, "Generic greeting instead of your name.", hits[0])


def check_attachments(names, r):
    for name in names:
        exts = extension(name)
        if not exts:
            continue
        last = exts[-1]
        if len(exts) == 2 and exts[0] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"} \
                and last in RISKY_EXT | HTML_EXT | ARCHIVE_EXT:
            r.add("double_extension_attachment", 30, "Attachment hides its real type behind a double extension.", name)
        if last in RISKY_EXT:
            r.add("executable_attachment", 25, "Attachment is a program or script.", name)
        elif last in MACRO_EXT:
            r.add("macro_attachment", 20, "Office file that can contain macros.", name)
        elif last in HTML_EXT:
            r.add("html_attachment", 20, "HTML/SVG attachment, often used for fake login pages.", name)
        elif last in ARCHIVE_EXT:
            r.add("archive_attachment", 10, "Archive or disk image attachment.", name)


def analyze(raw, force_text=False):
    r = Report()
    msg = parse_input(raw, force_text)
    has_auth = False
    links = []

    if msg is not None:
        mode = "email"
        has_auth = check_headers(msg, r)
        plain, scans, attachments = collect_parts(msg)
        body = "\n".join(plain)
        for s in scans:
            links.extend(s.links)
            body += "\n" + " ".join(s.text)
            if s.password_inputs:
                r.add("password_form_in_email", 30, "Email body contains a password form.")
            elif s.forms:
                r.add("form_in_email", 15, "Email body contains a form.")
        check_attachments(attachments, r)
        subject = str(msg.get("Subject", ""))
        sender = str(msg.get("From", ""))
    else:
        mode = "text"
        body, subject, sender, attachments = raw, "", "", []

    seen = {u for u, _ in links}
    for u in URL_RE.findall(body):
        if u not in seen:
            links.append((u, ""))
            seen.add(u)
    for url, anchor in links:
        check_url(url, anchor, r)
    check_text(subject + "\n" + body, r)

    signals = sorted(r.signals.values(), key=lambda s: -s["weight"])
    score = min(100, sum(s["weight"] for s in signals))
    if score >= 55:
        verdict = "likely phishing"
    elif score >= 25:
        verdict = "suspicious"
    else:
        verdict = "no strong phishing signs"
    if mode == "text":
        confidence = "low (no headers: sender checks skipped)"
    elif has_auth:
        confidence = "high"
    else:
        confidence = "medium (no authentication results in headers)"

    return {
        "tool": "phishook",
        "mode": mode,
        "score": score,
        "verdict": verdict,
        "confidence": confidence,
        "subject": subject,
        "from": sender,
        "links_checked": len(links),
        "attachments": attachments,
        "signals": signals,
        "note": "Heuristic result. No links were opened. Never enter passwords via links in a suspicious email.",
    }


def as_text(rep):
    lines = [f"PhisHook verdict: {rep['verdict'].upper()}  (score {rep['score']}/100, confidence: {rep['confidence']})"]
    if rep["subject"]:
        lines.append(f"Subject: {rep['subject']}")
    if rep["from"]:
        lines.append(f"From:    {rep['from']}")
    lines.append(f"Links checked: {rep['links_checked']}   Attachments: {len(rep['attachments'])}")
    if rep["signals"]:
        lines.append("\nSignals:")
        for s in rep["signals"]:
            lines.append(f"  [+{s['weight']:>2}] {s['detail']}")
            for e in s["evidence"]:
                lines.append(f"         - {e}")
    else:
        lines.append("\nNo phishing signals found.")
    lines.append("\n" + rep["note"])
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Offline phishing analysis of an email.")
    ap.add_argument("path", help="Path to .eml / text file, or '-' for stdin")
    ap.add_argument("--text", action="store_true", help="Treat input as plain body text (no headers)")
    ap.add_argument("--format", choices=["json", "text"], default="json")
    args = ap.parse_args()

    if args.path == "-":
        raw = sys.stdin.read()
    else:
        with open(args.path, "r", encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
    if not raw.strip():
        sys.exit("Input is empty.")

    rep = analyze(raw, force_text=args.text)
    print(as_text(rep) if args.format == "text" else json.dumps(rep, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
