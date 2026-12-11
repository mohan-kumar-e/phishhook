"""Parse a raw RFC 5322 email (.eml), or loose pasted text, into a normalised structure."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser, Parser
from email.utils import getaddresses
from html.parser import HTMLParser

URL_RE = re.compile(r"""(?:(?:https?|hxxps?)://|www\.)[^\s<>"'\])]+""", re.I)
HEADER_LINE = re.compile(r"^(from|to|subject|date|received|return-path|message-id|reply-to|mime-version|delivered-to|authentication-results)\s*:", re.I)


class _LinkExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[dict] = []
        self.text: list[str] = []
        self.forms = 0
        self.hidden_text = 0
        self._a: dict | None = None
        self._skip = 0
        self.data_images: list[bytes] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "a" and a.get("href"):
            self._a = {"href": a["href"].strip(), "text": ""}
        if tag == "form":
            self.forms += 1
        if tag == "img" and (a.get("src") or "").startswith("data:image") and len(self.data_images) < 10:
            try:
                import base64
                self.data_images.append(base64.b64decode(a["src"].split(",", 1)[1], validate=False))
            except Exception:
                pass
        style = (a.get("style") or "").replace(" ", "").lower()
        if "display:none" in style or "font-size:0" in style or "visibility:hidden" in style:
            self.hidden_text += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        if tag == "a" and self._a is not None:
            self._a["text"] = self._a["text"].strip()
            self.links.append(self._a)
            self._a = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._a is not None:
            self._a["text"] += data


@dataclass
class ParsedEmail:
    subject: str = ""
    from_name: str = ""
    from_addr: str = ""
    reply_to: str = ""
    return_path: str = ""
    to: str = ""
    auth_results: str = ""
    received_count: int = 0
    body_text: str = ""
    body_html: str = ""
    links: list[dict] = field(default_factory=list)      # {href, text}
    attachments: list[dict] = field(default_factory=list)  # {filename, content_type, size}
    images: list[dict] = field(default_factory=list)       # {source, data}: for QR-code decoding
    html_forms: int = 0
    hidden_elements: int = 0
    is_raw: bool = False
    headers: dict = field(default_factory=dict)

    @property
    def from_domain(self) -> str:
        return self.from_addr.rsplit("@", 1)[-1].lower() if "@" in self.from_addr else ""

    @property
    def text_for_model(self) -> str:
        return f"{self.subject} {self.from_name} {self.from_addr} {self.body_text}".strip()

    def to_dict(self) -> dict:
        return {"subject": self.subject, "from_name": self.from_name, "from_addr": self.from_addr,
                "reply_to": self.reply_to, "return_path": self.return_path, "links": self.links,
                "attachments": self.attachments, "is_raw_email": self.is_raw}


def _addr(value: str) -> tuple[str, str]:
    pairs = getaddresses([value or ""])
    return pairs[0] if pairs else ("", "")


def _from_html(html: str, pe: ParsedEmail) -> str:
    lx = _LinkExtractor()
    try:
        lx.feed(html)
    except Exception:
        pass
    pe.links.extend(lx.links)
    pe.images.extend({"source": "inline data: image", "data": d} for d in lx.data_images)
    pe.html_forms += lx.forms
    pe.hidden_elements += lx.hidden_text
    return re.sub(r"\s+", " ", " ".join(lx.text)).strip()


def _finish(pe: ParsedEmail) -> ParsedEmail:
    known = {l["href"] for l in pe.links}
    for u in URL_RE.findall(pe.body_text):
        u = u.rstrip(".,;:!?")
        if u not in known:
            pe.links.append({"href": u, "text": ""})
            known.add(u)
    pe.links = pe.links[:100]
    return pe


def parse_raw_email(data: bytes | str) -> ParsedEmail:
    msg = (BytesParser(policy=policy.default).parsebytes(data) if isinstance(data, bytes)
           else Parser(policy=policy.default).parsestr(data))
    pe = ParsedEmail(is_raw=True)
    pe.subject = str(msg.get("Subject", "") or "")
    pe.from_name, pe.from_addr = _addr(str(msg.get("From", "")))
    pe.reply_to = _addr(str(msg.get("Reply-To", "")))[1]
    pe.return_path = _addr(str(msg.get("Return-Path", "")))[1]
    pe.to = str(msg.get("To", "") or "")
    pe.auth_results = " ".join(str(v) for v in msg.get_all("Authentication-Results", []) or [])
    pe.received_count = len(msg.get_all("Received", []) or [])
    pe.headers = {k: str(v)[:300] for k, v in list(msg.items())[:40]}

    texts, htmls = [], []
    for part in msg.walk() if msg.is_multipart() else [msg]:
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        fname = part.get_filename()
        disp = (part.get_content_disposition() or "").lower()
        if ctype.startswith("image/") and len(pe.images) < 10:
            img = part.get_payload(decode=True) or b""
            pe.images.append({"source": fname or ("inline image " + str(part.get("Content-ID", "")).strip("<>")), "data": img})
            if not fname and disp != "attachment":
                continue
        if fname or disp == "attachment":
            payload = part.get_payload(decode=True) or b""
            pe.attachments.append({"filename": fname or "(unnamed)", "content_type": ctype, "size": len(payload)})
            continue
        try:
            content = part.get_content()
        except Exception:
            content = (part.get_payload(decode=True) or b"").decode("utf-8", "ignore")
        if ctype == "text/plain":
            texts.append(str(content))
        elif ctype == "text/html":
            htmls.append(str(content))
    pe.body_html = "\n".join(htmls)
    html_text = _from_html(pe.body_html, pe) if pe.body_html else ""
    pe.body_text = ("\n".join(texts) or html_text).strip()
    return _finish(pe)


def parse_input(raw: str = "", subject: str = "", sender: str = "", body: str = "") -> ParsedEmail:
    """Accepts a raw .eml, or pasted text, or separate fields (API / CSV rows)."""
    raw = (raw or "").lstrip()
    head = raw[:2000].splitlines()[:8]
    if raw and sum(bool(HEADER_LINE.match(l)) for l in head) >= 2:
        return parse_raw_email(raw)
    pe = ParsedEmail(subject=subject or "")
    pe.from_name, pe.from_addr = _addr(sender) if sender else ("", "")
    text = body or raw
    if re.search(r"<(html|body|a\s|div|table|p)[\s>]", text, re.I):
        pe.body_html = text
        pe.body_text = _from_html(text, pe)
    else:
        pe.body_text = text.strip()
    return _finish(pe)
