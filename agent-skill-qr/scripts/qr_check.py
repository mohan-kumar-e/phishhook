#!/usr/bin/env python3
"""
QR Check: decode QR codes and say where they really lead, before anyone scans them.

Reads images (PNG, JPEG, GIF, BMP, WebP), screenshots, photos of posters, or
email files (.eml) with QR images inside. Every QR code found is decoded and its
content analysed:

  * web links: look-alike brand domains, brand names on unrelated domains, raw IP
    addresses, punycode, URL shorteners, risky domain endings, hidden '@' tricks,
    login/verify pages, direct app or program downloads
  * UPI payment codes: payee, amount and the "scan to receive money" scam
  * crypto wallet addresses, Wi-Fi logins, 2FA (otpauth) secrets, phone/SMS/email
    actions, app deep links and plain text

Offline: the links are never opened. Needs opencv-python-headless and numpy
(Pillow is used for GIF/WebP if available).

Usage:
    python qr_check.py poster.jpg
    python qr_check.py screenshot.png --format text
    python qr_check.py suspicious.eml --format text
    python qr_check.py folder/ --format text
    python qr_check.py --text "upi://pay?pa=someone@okbank&am=5000"   # analyse a payload you already have
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from email import message_from_bytes, policy
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff"}

BRANDS = {
    "paypal": {"paypal.com", "paypal.me"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com", "sharepoint.com"},
    "google": {"google.com", "google.co.in", "youtube.com", "goo.gl", "g.co"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amzn.to", "amzn.in"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "fb.me", "meta.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "wa.me"},
    "linkedin": {"linkedin.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com"},
    "fedex": {"fedex.com"},
    "paytm": {"paytm.com", "paytm.in"},
    "phonepe": {"phonepe.com"},
    "icici": {"icicibank.com"},
    "hdfc": {"hdfcbank.com", "hdfcbank.net"},
    "irctc": {"irctc.co.in"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "github": {"github.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbi.bank.in"},
    "incometax": {"incometax.gov.in"},
    "fastag": {"npci.org.in", "ihmcl.co.in"},
}
NICE = {"paypal": "PayPal", "linkedin": "LinkedIn", "docusign": "DocuSign", "phonepe": "PhonePe", "github": "GitHub",
        "whatsapp": "WhatsApp", "fedex": "FedEx", "sbi": "SBI", "hdfc": "HDFC", "icici": "ICICI", "irctc": "IRCTC",
        "incometax": "Income Tax", "fastag": "FASTag"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc",
              "rebrand.ly", "buff.ly", "s.id", "qrco.de", "qr.link", "bl.ink", "t.ly", "v.gd"}
SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "ga", "work", "rest",
                   "fit", "cam", "buzz", "icu", "sbs", "cfd", "lol", "quest", "monster", "cyou", "support", "live"}
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu", "gen", "firm", "ind", "nic", "res"}
LOGIN_WORDS = ("login", "log-in", "signin", "sign-in", "verify", "verification", "account", "update", "secure",
               "kyc", "password", "wallet", "unlock", "confirm", "billing", "refund", "reward", "claim")
DOWNLOAD_EXT = {"apk": "Android app", "exe": "Windows program", "msi": "Windows installer", "scr": "Windows program",
                "bat": "Windows script", "ps1": "PowerShell script", "dmg": "macOS installer", "pkg": "macOS installer",
                "ipa": "iPhone app", "jar": "Java program", "js": "script", "vbs": "script", "zip": "archive",
                "rar": "archive", "hta": "HTML application"}
UPI_HANDLES = {"okaxis", "okhdfcbank", "okicici", "oksbi", "ybl", "ibl", "axl", "paytm", "ptyes", "ptaxis", "pthdfc",
               "ptsbi", "upi", "apl", "yapl", "rapl", "abfspay", "axisbank", "icici", "hdfcbank", "sbi", "kotak",
               "indus", "federal", "freecharge", "jupiteraxis", "fbl", "airtel", "jio", "pingpay", "waaxis",
               "wahdfcbank", "waicici", "wasbi", "superyes", "naviaxis", "kmbl", "idfcbank", "barodampay", "pnb",
               "unionbank", "cnrb", "boi", "aubank", "rbl", "yesbank", "dbs", "okbizaxis", "timecosmos", "slice"}


# ----------------------------------------------------------------------------- decoding
def _load_bgr(data: bytes):
    import cv2
    import numpy as np
    img = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_COLOR)
    if img is None:
        try:
            import io
            from PIL import Image
            img = cv2.cvtColor(np.array(Image.open(io.BytesIO(data)).convert("RGB")), cv2.COLOR_RGB2BGR)
        except Exception:
            return None
    return img


def decode_qr(data: bytes) -> list[str]:
    """Every QR payload in an image, trying a few clean-ups for photos and small codes."""
    try:
        import cv2
    except ImportError:
        sys.exit("QR Check needs OpenCV:  pip install opencv-python-headless numpy")
    img = _load_bgr(data)
    if img is None:
        return []
    h, w = img.shape[:2]
    if max(h, w) > 2400:
        s = 2400 / max(h, w)
        img = cv2.resize(img, (int(w * s), int(h * s)), interpolation=cv2.INTER_AREA)
        h, w = img.shape[:2]
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    variants = [img, gray,
                cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)[1],
                cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 5),
                255 - gray]  # light-on-dark codes
    if max(h, w) < 600:
        variants.append(cv2.resize(gray, None, fx=3, fy=3, interpolation=cv2.INTER_NEAREST))
    if max(h, w) > 1200:
        variants.append(cv2.resize(gray, None, fx=0.5, fy=0.5, interpolation=cv2.INTER_AREA))
    detectors = [cv2.QRCodeDetector()]
    if hasattr(cv2, "QRCodeDetectorAruco"):  # second detector (OpenCV 4.8+) reads codes the first misses
        detectors.append(cv2.QRCodeDetectorAruco())
    found: list[str] = []
    for det in detectors:
        for v in variants:
            try:
                ok, texts, _, _ = det.detectAndDecodeMulti(v)
                if ok:
                    found += [t for t in texts if t]
            except cv2.error:
                pass
            try:
                t, _, _ = det.detectAndDecode(v)
                if t:
                    found.append(t)
            except cv2.error:
                pass
        if found:
            break
    return list(dict.fromkeys(found))


def images_from_eml(raw: bytes) -> list[tuple[str, bytes]]:
    msg = message_from_bytes(raw, policy=policy.default)
    out = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        name = part.get_filename() or part.get("Content-ID", "") or ctype
        if ctype.startswith("image/"):
            payload = part.get_payload(decode=True)
            if payload:
                out.append((f"{name}", payload))
        elif ctype == "text/html":
            import base64
            html = part.get_content() if isinstance(part.get_content(), str) else ""
            for i, m in enumerate(re.finditer(r"data:image/[a-z+]+;base64,([A-Za-z0-9+/=\s]+)", html)):
                try:
                    out.append((f"inline data image {i + 1}", base64.b64decode(m.group(1))))
                except Exception:
                    pass
    return out


# ----------------------------------------------------------------------------- URL analysis
def registrable(host: str) -> str:
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) < 2:
        return host.lower()
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def nice(b: str) -> str:
    return NICE.get(b, b.title())


def _lev(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _norm(label: str) -> str:
    return label.lower().replace("rn", "m").replace("vv", "w").translate(str.maketrans("0134578@", "oleastba"))


def lookalike(reg: str) -> str | None:
    label = reg.split(".")[0]
    for brand in BRANDS:
        if len(brand) < 5 or reg in BRANDS[brand]:
            continue
        for piece in [label] + label.split("-"):
            if piece and piece != brand and (_norm(piece) == brand or
                                             (abs(len(piece) - len(brand)) <= 1 and _lev(piece, brand) == 1)):
                return brand
    return None


def brand_in_host(host: str) -> str | None:
    reg = registrable(host)
    tokens = set(re.split(r"[-_.0-9]+", host.lower()))
    for brand, legit in BRANDS.items():
        if reg in legit:
            continue
        if brand in tokens or (len(brand) >= 5 and reg.split(".")[0].startswith(brand)):
            return brand
    return None


class Findings:
    def __init__(self):
        self.items: list[dict] = []

    def add(self, weight: int, detail: str, evidence: str | None = None):
        self.items.append({"weight": weight, "detail": detail, **({"evidence": evidence} if evidence else {})})

    @property
    def score(self) -> int:
        return min(100, sum(i["weight"] for i in self.items))


def analyze_url(url: str, f: Findings) -> dict:
    full = url if re.match(r"^[a-z][a-z0-9+.-]*://", url, re.I) else "http://" + url
    parts = urlsplit(full)
    host = (parts.hostname or "").lower()
    reg = registrable(host) if host else ""
    info = {"host": host, "domain": reg, "scheme": parts.scheme}
    if not host:
        f.add(20, "Link has no readable website address.", url[:120])
        return info
    try:
        ipaddress.ip_address(host)
        f.add(25, "Link goes to a raw IP address instead of a website name.", host)
    except ValueError:
        pass
    if "@" in parts.netloc:
        f.add(30, "Link hides the real website after an '@' sign.", parts.netloc)
    if "xn--" in host:
        f.add(25, "Website name uses punycode, which can disguise look-alike letters.", host)
    official = any(reg in legit for legit in BRANDS.values())
    disguise = next((d for legit in BRANDS.values() for d in legit
                     if reg != d and (host.startswith(d + ".") or ("." + d + ".") in host)), None)
    look = lookalike(reg)
    if disguise:
        f.add(45, f"Address starts with '{disguise}' but the real website is {reg}. The official name is only "
                  f"a decoy at the front.", host)
    elif look:
        f.add(40, f"Website name imitates {nice(look)} by spelling.", reg)
    else:
        b = brand_in_host(host)
        if b:
            f.add(35, f"Link mentions '{b}' but does not go to an official {nice(b)} website.", host)
    if reg in SHORTENERS:
        f.add(20, "Link uses a URL shortener, which hides the real destination. Expand it safely before opening "
                  "(for example with a link-expander site, not by scanning).", reg)
    if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
        f.add(15, "Website ending is often used by scam sites.", host)
    if host.count(".") - reg.count(".") >= 3:
        f.add(10, "Unusually long chain of subdomains.", host)
    if parts.scheme == "http":
        f.add(8, "Plain http link (not encrypted).", None)
    path = unquote(parts.path + "?" + parts.query).lower()
    words = sorted({w for w in LOGIN_WORDS if w in path or w in host})
    if words and not official:
        f.add(15, "Link points to a login, verification or payment-style page.", ", ".join(words[:5]))
    ext = parts.path.lower().rsplit(".", 1)[-1] if "." in parts.path.rsplit("/", 1)[-1] else ""
    if ext in DOWNLOAD_EXT:
        f.add(40, f"Link downloads a file directly: {DOWNLOAD_EXT[ext]} (.{ext}). Apps should only come from the "
                  f"official app store.", parts.path.rsplit("/", 1)[-1])
    if re.search(r"(?:^|[?&])(?:url|redirect|next|goto|target|dest|continue)=https?", parts.query, re.I):
        f.add(15, "Link redirects to another website inside its address.", parts.query[:120])
    return info


# ----------------------------------------------------------------------------- payload analysis
def analyze_payload(text: str) -> dict:
    f = Findings()
    t = text.strip()
    low = t.lower()
    kind, details = "text", {}

    if low.startswith("upi://") or low.startswith("upi:/"):
        kind = "UPI payment"
        q = {k.lower(): v[0] for k, v in parse_qs(urlsplit(t).query).items()}
        pa, pn, am, tn = q.get("pa", ""), q.get("pn", ""), q.get("am", ""), q.get("tn", "")
        details = {"payee_upi_id": pa, "payee_name": unquote(pn), "amount": am, "note": unquote(tn),
                   "currency": q.get("cu", "INR")}
        f.add(10, "Scanning this code opens a payment FROM your account. A UPI QR code can never be used to "
                  "receive money: if someone says 'scan to receive', it is a scam.")
        if am:
            try:
                amount = float(am)
                f.add(15 if amount >= 2000 else 5, f"Amount is already filled in: {details['currency']} {am}. "
                                                   f"Check it before entering your PIN.")
            except ValueError:
                f.add(10, "Amount field is not a valid number.", am)
        handle = pa.split("@")[-1].lower() if "@" in pa else ""
        if not pa or "@" not in pa:
            f.add(30, "No valid UPI ID in the code.", pa or None)
        elif handle not in UPI_HANDLES:
            f.add(5, f"UPI handle '@{handle}' is not one of the common bank/app handles; check the payee name "
                     f"your app shows.")
        name_brand = next((b for b in BRANDS if b in (pn + " " + tn).lower()), None)
        if name_brand and name_brand not in pa.lower():
            f.add(25, f"Payee name or note mentions {nice(name_brand)} but the UPI ID does not.", f"{pn} / {pa}")
        if re.search(r"refund|cashback|prize|reward|lottery|kyc|verify|electricity|bill|penalty|customs|refundable",
                     (pn + " " + tn).lower()):
            f.add(20, "Payee name or note uses refund, prize, KYC or penalty wording common in payment scams.",
                  unquote(tn or pn))
    elif low.startswith(("bitcoin:", "ethereum:", "litecoin:", "dogecoin:", "solana:", "tron:", "usdt:")) or \
            re.fullmatch(r"(?:bc1|[13])[a-km-zA-HJ-NP-Z1-9]{25,62}|0x[a-fA-F0-9]{40}|T[A-Za-z1-9]{33}", t):
        kind = "crypto payment"
        details = {"address": t.split(":", 1)[-1].split("?")[0]}
        f.add(30, "This sends cryptocurrency. Crypto payments cannot be reversed; only pay addresses you have "
                  "confirmed through another channel.")
        if "amount=" in low or "value=" in low:
            f.add(10, "Amount is already filled in.", t.split("?", 1)[-1][:80])
    elif low.startswith("otpauth://"):
        kind = "2FA setup secret"
        parts = urlsplit(t)
        details = {"account": unquote(parts.path.lstrip("/")), "issuer": parse_qs(parts.query).get("issuer", [""])[0]}
        f.add(30, "This adds a two-factor login code to an authenticator app. Only scan it on the official site "
                  "of the account you are securing; never share or photograph it.")
    elif low.startswith("wifi:"):
        kind = "Wi-Fi network"
        fields = dict(re.findall(r"([STPH]):((?:\\.|[^;])*)", t[5:]))
        details = {"network": fields.get("S", ""), "security": fields.get("T", "nopass") or "nopass"}
        if details["security"].lower() in ("nopass", ""):
            f.add(15, "Open Wi-Fi network with no password; traffic on it can be watched.")
        f.add(5, "Joining unknown Wi-Fi from a public QR code can put you on an attacker's network. Avoid logging "
                 "in to accounts or banking on it.")
    elif low.startswith(("tel:", "sms:", "smsto:", "mailto:", "matmsg:")):
        kind = {"tel": "phone call", "sms": "text message", "smsto": "text message", "mailto": "email",
                "matmsg": "email"}[low.split(":", 1)[0]]
        details = {"target": unquote(t.split(":", 1)[1][:120])}
        if kind == "text message" and re.search(r":\s*[^:]+:.+", t):
            f.add(10, "Pre-written text message; check the number and wording before sending (premium-rate "
                      "or subscription traps use this).")
        if kind == "phone call":
            f.add(5, "Starts a phone call; check the number is the organisation's official one.")
    elif low.startswith("begin:vcard") or low.startswith("mecard:"):
        kind = "contact card"
        m = re.search(r"(?:FN|N):([^\r\n;]+)", t)
        details = {"name": m.group(1) if m else ""}
        if re.search(r"https?://", t):
            u = re.search(r"https?://[^\s;]+", t).group()
            details["link"] = u
            analyze_url(u, f)
    elif low.startswith(("http://", "https://", "www.")) or re.match(r"^[a-z0-9.-]+\.[a-z]{2,}(/|$)", low):
        kind = "web link"
        details = analyze_url(t, f)
        details["url"] = t
    elif low.startswith(("intent://", "market://", "itms-services://", "itms-apps://")):
        kind = "app link"
        details = {"target": t[:200]}
        if low.startswith("itms-services://"):
            f.add(40, "Installs an iPhone app from outside the App Store (enterprise install). This is a common "
                      "malware trick.")
        else:
            f.add(10, "Opens an app or app store page; check it is the real app before installing.")
    elif low.startswith(("javascript:", "data:", "file:")):
        kind = "script or local data"
        details = {"content": t[:150]}
        f.add(40, "Runs code or loads local data instead of a normal website.")
    else:
        details = {"text": t[:300]}
        if re.search(r"https?://", t):
            u = re.search(r"https?://\S+", t).group()
            details["link"] = u
            analyze_url(u, f)

    score = f.score
    verdict = "dangerous" if score >= 50 else "be careful" if score >= 20 else "looks safe"
    return {"type": kind, "content": t[:500], "details": details, "score": score, "verdict": verdict,
            "signals": sorted(f.items, key=lambda i: -i["weight"])}


# ----------------------------------------------------------------------------- driver
def check_file(path: Path) -> dict:
    data = path.read_bytes()
    sources = images_from_eml(data) if path.suffix.lower() == ".eml" else [(path.name, data)]
    codes = []
    for name, blob in sources:
        for payload in decode_qr(blob):
            res = analyze_payload(payload)
            res["found_in"] = name
            codes.append(res)
    worst = max((c["score"] for c in codes), default=0)
    return {"tool": "qr-check", "file": str(path), "images_checked": len(sources), "qr_codes_found": len(codes),
            "overall": ("dangerous" if worst >= 50 else "be careful" if worst >= 20 else "looks safe") if codes
            else "no QR code found", "codes": codes,
            "note": "Offline check: links were not opened. A 'looks safe' result means no warning signs were "
                    "found, not that the destination is guaranteed safe."}


def as_text(rep: dict) -> str:
    lines = [f"QR Check: {rep.get('file', 'text input')}  ->  {rep['overall'].upper()}"]
    if rep.get("images_checked", 1) > 1:
        lines.append(f"  {rep['images_checked']} images checked, {rep['qr_codes_found']} QR code(s) found")
    for i, c in enumerate(rep["codes"], 1):
        lines.append(f"  Code {i}: {c['type']}  (risk {c['score']}/100, {c['verdict']})")
        lines.append(f"    content: {c['content'][:200]}")
        for k, v in c["details"].items():
            if v and k not in ("url", "text", "content"):
                lines.append(f"    {k}: {v}")
        for s in c["signals"]:
            lines.append(f"    [+{s['weight']:>2}] {s['detail']}" + (f"  ({s['evidence']})" if s.get("evidence") else ""))
    if not rep["codes"]:
        lines.append("  No QR code could be read. Try a sharper, closer or uncropped image.")
    lines.append("  " + rep["note"])
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Decode QR codes and check where they lead (offline).")
    ap.add_argument("path", nargs="?", help="image, .eml email, or folder")
    ap.add_argument("--text", help="analyse a QR payload you already have instead of an image")
    ap.add_argument("--format", choices=["json", "text"], default="json")
    args = ap.parse_args()

    if args.text:
        res = analyze_payload(args.text)
        rep = {"tool": "qr-check", "file": "text input", "qr_codes_found": 1, "overall": res["verdict"],
               "codes": [res], "note": "Offline check: links were not opened."}
        print(as_text(rep) if args.format == "text" else json.dumps(rep, indent=2, ensure_ascii=False))
        return
    if not args.path:
        ap.error("give an image, .eml or folder, or use --text")
    p = Path(args.path)
    if p.is_dir():
        files = sorted(x for x in p.iterdir() if x.suffix.lower() in IMAGE_SUFFIXES | {".eml"})
        reps = [check_file(x) for x in files]
        order = {"dangerous": 0, "be careful": 1, "looks safe": 2, "no QR code found": 3}
        reps.sort(key=lambda r: order[r["overall"]])
        print("\n\n".join(as_text(r) for r in reps) if args.format == "text" else json.dumps(reps, indent=2, ensure_ascii=False))
        return
    if not p.is_file():
        sys.exit(f"Not found: {p}")
    rep = check_file(p)
    print(as_text(rep) if args.format == "text" else json.dumps(rep, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
