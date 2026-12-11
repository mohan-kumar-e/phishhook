"""Rule-based analysers for headers, content and attachments. Every rule explains itself."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from .parser import ParsedEmail
from .signals import Signal
from .urls import BRAND_DOMAINS, BRANDS, brand_mentioned, lookalike_brand, registered_domain

FREE_MAIL = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com", "aol.com", "icloud.com",
             "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com", "zoho.com", "rediffmail.com"}

PATTERNS = [
    # (name, weight, regex, explanation)
    ("urgency", 0.25, r"\b(urgent(ly)?|immediately|right away|asap|act now|final (notice|warning)|last chance|"
                      r"within (\d+|twenty[- ]four|24|48) ?(hours|hrs|h)\b|expires? (today|soon|in)|today only)",
     "Creates time pressure"),
    ("threat", 0.3, r"\b(suspend(ed|ion)?|locked|terminat(e|ed|ion)|deactivat(e|ed|ion)|closed|blocked|penalt(y|ies)|"
                    r"legal action|arrest|disabled|restricted|unusual (activity|sign[- ]?in)|unauthori[sz]ed)",
     "Threatens account loss / penalties"),
    ("credential_request", 0.4, r"\b(verify|confirm|validate|update|re-?enter|provide)\b.{0,40}\b(password|login|"
                                r"credentials?|identity|account|details|ssn|pan|aadhaar|card|cvv|pin|otp|bank)",
     "Asks you to verify or enter credentials / personal data"),
    ("sensitive_data", 0.45, r"\b(cvv|otp|one[- ]time password|social security|aadhaar|pan card|card number|"
                             r"atm pin|net ?banking password|seed phrase|recovery phrase)\b",
     "Mentions highly sensitive data (OTP, CVV, Aadhaar, seed phrase…)"),
    ("reward_lure", 0.35, r"\b(you('ve| have)? won|winner|lottery|prize|reward|free gift ?card|gift ?card (worth|of rs)|cash ?back|claim (your|now)|"
                          r"free (iphone|gift)|bonus|refund (is )?(pending|available))",
     "Too-good-to-be-true reward or refund"),
    ("payment_pressure", 0.25, r"\b(overdue|unpaid|outstanding (balance|invoice)|payment (failed|declined)|"
                               r"pay now|wire transfer|gift cards?|crypto(currency)? (payment|wallet)|bitcoin)",
     "Payment pressure or unusual payment method"),
    ("generic_greeting", 0.12, r"^\s*(dear (customer|user|client|member|valued|account holder|sir/madam)|hello user)",
     "Generic greeting instead of your name"),
    ("click_cta", 0.15, r"\b(click (here|the link|below)|tap (here|below)|follow the link|open the attachment|"
                        r"log ?in (here|now|below)|download (now|the attachment))",
     "Pushes you to click / open something"),
    ("qr_lure", 0.35, r"\b(scan (the|this) qr|qr code (below|attached)|scan to (verify|login|pay))",
     "QR-code lure (quishing): moves the link to your phone, away from filters"),
    ("secrecy", 0.25, r"\b(do not (share|tell|discuss)|keep (this )?confidential|don'?t tell anyone)\b",
     "Asks for secrecy (common in CEO-fraud / BEC)"),
]
COMPILED = [(n, w, re.compile(p, re.I | re.M), e) for n, w, p, e in PATTERNS]

RISKY_EXT = {"exe": .8, "scr": .85, "js": .7, "jse": .75, "vbs": .8, "vbe": .8, "wsf": .75, "bat": .75, "cmd": .75,
             "ps1": .75, "hta": .85, "lnk": .75, "iso": .6, "img": .6, "msi": .6, "jar": .6, "apk": .6,
             "html": .5, "htm": .5, "svg": .45, "docm": .55, "xlsm": .55, "pptm": .5, "one": .55, "zip": .2, "rar": .25,
             "7z": .25}


def _domain_of(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""


def header_signals(pe: ParsedEmail) -> list[Signal]:
    out: list[Signal] = []
    add = lambda n, w, d: out.append(Signal("header", n, w, d))
    fd = pe.from_domain
    freg = registered_domain(fd) if fd else ""

    ar = pe.auth_results.lower()
    for mech, w in (("spf", 0.35), ("dkim", 0.35), ("dmarc", 0.5)):
        m = re.search(rf"{mech}=(\w+)", ar)
        if m and m.group(1) in ("fail", "softfail", "permerror", "none") and not (mech == "spf" and m.group(1) == "none"):
            add(f"{mech}_{m.group(1)}", w if m.group(1) != "softfail" else w * 0.6,
                f"{mech.upper()} check = {m.group(1)}: sender domain could not be authenticated")
    if re.search(r"dmarc=pass", ar) and re.search(r"dkim=pass", ar):
        add("auth_pass", 0.0, "SPF/DKIM/DMARC passed (the domain is authentic, but authentic ≠ safe)")

    if fd:
        look = lookalike_brand(fd)
        if look:
            add("sender_typosquat", 0.7, f"Sender domain '{fd}' imitates {look}")
        name_brand = brand_mentioned(pe.from_name) if pe.from_name else None
        if name_brand and freg not in BRANDS.get(name_brand, []) and freg not in BRAND_DOMAINS:
            add("display_name_spoof", 0.6, f"Display name says '{pe.from_name}' but the address is @{fd}")
        if freg in FREE_MAIL and (name_brand or re.search(r"\b(support|security|billing|admin|helpdesk|team|bank|"
                                                          r"service|it dept|hr)\b", pe.from_name, re.I)):
            add("freemail_official", 0.4, f"Claims to be an organisation but sends from free mail ({freg})")
        elif freg in FREE_MAIL and re.search(r"\b(ceo|cfo|coo|cto|md|managing director|director|president|chairman|"
                                            r"principal|dean|vice[- ]chancellor|registrar|finance (head|manager))\b",
                                            f"{pe.from_name} {pe.from_addr.split('@')[0].replace('.', ' ')}", re.I):
            add("freemail_executive", 0.45, f"Executive title ('{pe.from_name or pe.from_addr}') on a free-mail account ({freg}): classic CEO-fraud / BEC")
        if not look and not name_brand:
            local_brand = brand_mentioned(fd.split(".")[0])
            if local_brand and freg not in BRAND_DOMAINS:
                add("brand_in_sender_domain", 0.5, f"Sender domain '{fd}' contains '{local_brand}' but isn't an official {local_brand} domain")
    if pe.reply_to and fd and registered_domain(_domain_of(pe.reply_to)) != freg:
        add("reply_to_mismatch", 0.35, f"Replies would go to {pe.reply_to}, not to the sender's domain {fd}")
    if pe.return_path and fd and registered_domain(_domain_of(pe.return_path)) != freg:
        add("return_path_mismatch", 0.15, f"Return-Path ({pe.return_path}) differs from From domain")
    return out


def content_signals(pe: ParsedEmail) -> list[Signal]:
    out: list[Signal] = []
    text = f"{pe.subject}\n{pe.body_text}"
    for name, w, rx, expl in COMPILED:
        m = rx.search(text)
        if m:
            out.append(Signal("content", name, w, f'{expl}: "{m.group(0).strip()[:60]}"'))

    # link text says one domain, href goes elsewhere -> one of the strongest phishing tells
    for l in pe.links:
        shown = l.get("text", "")
        dom = re.search(r"([a-z0-9-]+\.)+[a-z]{2,}", shown.lower())
        try:
            real = registered_domain(urlsplit(l["href"] if "://" in l["href"] else "http://" + l["href"]).hostname or "")
        except ValueError:
            continue
        if dom and real and registered_domain(dom.group(0)) != real:
            out.append(Signal("content", "link_text_mismatch", 0.7,
                              f"Link text shows '{dom.group(0)}' but actually goes to '{real}'"))
            break
    if pe.html_forms:
        out.append(Signal("content", "html_form", 0.55, "Email contains an HTML form (credentials submitted from inside the mail)"))
    if pe.hidden_elements >= 2:
        out.append(Signal("content", "hidden_text", 0.3, f"{pe.hidden_elements} hidden HTML elements (filter-evasion trick)"))
    if pe.body_html and not pe.body_text.strip() and pe.links:
        out.append(Signal("content", "image_only", 0.2, "HTML with almost no text (image-based lure)"))
    return out


def attachment_signals(pe: ParsedEmail) -> list[Signal]:
    out = []
    for a in pe.attachments:
        name = a["filename"].lower()
        parts = name.rsplit(".", 2)
        ext = parts[-1] if len(parts) > 1 else ""
        if ext in RISKY_EXT and RISKY_EXT[ext] > 0.2:
            out.append(Signal("attachment", f"risky_{ext}", RISKY_EXT[ext], f"Attachment '{a['filename']}' is a high-risk type (.{ext})"))
        elif ext in RISKY_EXT:
            out.append(Signal("attachment", f"archive_{ext}", RISKY_EXT[ext], f"Archive '{a['filename']}' may hide malware"))
        if len(parts) == 3 and parts[1] in ("pdf", "doc", "docx", "jpg", "png", "xls", "xlsx", "txt") and ext in RISKY_EXT:
            out.append(Signal("attachment", "double_extension", 0.8, f"Double extension '{a['filename']}' disguises the real file type"))
    return out
