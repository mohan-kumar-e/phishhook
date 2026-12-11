"""PhisHook tests:  python -m pytest -q"""
from pathlib import Path

import pytest

from phishhook.analyzers import attachment_signals, content_signals, header_signals
from phishhook.engine import PhishHook
from phishhook.parser import parse_input, parse_raw_email
from phishhook.urls import analyze_url, lookalike_brand, registered_domain
from phishhook.webapp import create_app

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


@pytest.fixture(scope="module")
def eng():
    return PhishHook()


def names(sigs):
    return {s.name for s in sigs}


# ------------------------------------------------------------------ URLs
@pytest.mark.parametrize("domain,brand", [("paypa1.com", "paypal"), ("micros0ft.com", "microsoft"),
                                          ("arnazon.com", "amazon"), ("netflixx.com", "netflix"), ("hdfcbankk.com", "hdfc")])
def test_typosquats_detected(domain, brand):
    assert lookalike_brand(domain) == brand


@pytest.mark.parametrize("domain", ["paypal.com", "www.amazon.in", "github.com", "mail.google.com", "example.org"])
def test_no_false_typosquat(domain):
    assert lookalike_brand(domain) is None


def test_registered_domain():
    assert registered_domain("a.b.example.co.uk") == "example.co.uk"
    assert registered_domain("login.paypal.com.evil.xyz") == "evil.xyz"
    assert registered_domain("185.1.2.3") == "185.1.2.3"


@pytest.mark.parametrize("url,expected", [
    ("http://192.168.1.5/login", "ip_host"),
    ("https://paypal.com.secure-login.xyz/verify", "brand_in_subdomain_or_path"),
    ("https://bit.ly/abc", "shortener"),
    ("https://xn--pple-43d.com", "punycode"),
    ("https://google.com@evil.example/", "userinfo_at"),
    ("javascript:alert(1)", "script_scheme"),
    ("https://files.example/invoice.exe", "executable_download"),
])
def test_url_signals(url, expected):
    assert expected in names(analyze_url(url).signals)


@pytest.mark.parametrize("url", ["https://www.paypal.com/signin", "https://www.amazon.in/gp/your-account/order-history",
                                 "https://github.com/user/repo", "https://login.microsoftonline.com/common"])
def test_official_urls_clean(eng, url):
    assert eng.analyze_url(url)["verdict"] == "safe"


# ------------------------------------------------------------------ parser
def test_parse_raw_email_extracts_everything():
    pe = parse_raw_email((SAMPLES / "01_paypal_spoof.eml").read_bytes())
    assert pe.from_addr == "service@paypa1-security.com"
    assert pe.reply_to == "resolution.center@protonmail.com"
    assert pe.attachments[0]["filename"] == "Account_Statement.pdf.exe"
    assert pe.links and pe.links[0]["text"] == "https://www.paypal.com/myaccount"
    assert pe.hidden_elements >= 2


def test_parse_plain_text_and_html_snippets():
    assert parse_input(body="hello visit https://x.example/a").links[0]["href"] == "https://x.example/a"
    pe = parse_input(raw='<p>Hi <a href="http://evil.top/x">amazon.in</a></p>')
    assert pe.links[0]["text"] == "amazon.in"


# ------------------------------------------------------------------ analysers
def test_header_rules():
    pe = parse_raw_email((SAMPLES / "01_paypal_spoof.eml").read_text())
    n = names(header_signals(pe))
    assert {"spf_fail", "dmarc_fail", "display_name_spoof", "reply_to_mismatch"} <= n


def test_content_rules():
    pe = parse_input(subject="URGENT", body="Dear Customer, verify your password within 24 hours or your account will be suspended. Share the OTP.")
    n = names(content_signals(pe))
    assert {"urgency", "threat", "credential_request", "sensitive_data", "generic_greeting"} <= n


def test_link_text_mismatch():
    pe = parse_input(raw='<html><body><a href="http://login-check.top/x">www.sbi.co.in</a></body></html>')
    assert "link_text_mismatch" in names(content_signals(pe))


def test_attachment_rules():
    pe = parse_input(body="x")
    pe.attachments = [{"filename": "invoice.pdf.exe", "content_type": "application/x", "size": 1}]
    assert {"risky_exe", "double_extension"} <= names(attachment_signals(pe))


# ------------------------------------------------------------------ end to end
@pytest.mark.parametrize("sample,verdict", [
    ("01_paypal_spoof.eml", "phishing"), ("02_github_legit.eml", "safe"), ("03_ceo_fraud.eml", "phishing"),
    ("04_quishing_mfa.eml", "phishing"), ("05_amazon_shipping_legit.eml", "safe"),
])
def test_samples(eng, sample, verdict):
    assert eng.analyze((SAMPLES / sample).read_text()).verdict == verdict


def test_model_holdout_quality(eng):
    if not eng.model.ready:
        pytest.skip("model not trained")
    h = eng.model.card["holdout_original_emails"]
    assert h["accuracy"] >= 0.85 and h["roc_auc"] >= 0.9


def test_every_signal_explained(eng):
    r = eng.analyze((SAMPLES / "01_paypal_spoof.eml").read_text()).to_dict()
    assert r["score"] >= 90
    assert all(s["detail"] for s in r["signals"])
    assert r["advice"]


# ------------------------------------------------------------------ web
def test_web_and_api(tmp_path, eng):
    app = create_app(tmp_path / "h.db", eng)
    c = app.test_client()
    assert c.get("/").status_code == 200
    assert c.post("/analyze", data={"raw": "x"}).status_code == 400          # CSRF enforced
    r = c.post("/api/v1/analyze", json={"subject": "Verify account", "sender": "a@paypa1.com",
                                        "body": "Your account is suspended, verify your password now at http://paypa1.com/login"})
    assert r.get_json()["verdict"] == "phishing"
    assert c.post("/api/v1/url", json={"url": "https://github.com"}).get_json()["verdict"] == "safe"
    with c.session_transaction() as s:
        s["csrf"] = "t"
    r = c.post("/analyze", data={"csrf": "t", "sample": "03_ceo_fraud.eml"})
    assert r.status_code == 302
    page = c.get(r.headers["Location"]).get_data(as_text=True)
    assert "PHISHING" in page and "secrecy" in page
    assert c.get("/history").status_code == 200
    assert c.get("/about").status_code == 200
    assert c.get("/gmail").status_code == 200


# ------------------------------------------------------------------ QR codes (quishing)
cv2 = pytest.importorskip("cv2")


def _qr_png(text: str) -> bytes:
    img = cv2.QRCodeEncoder.create().encode(text)
    img = cv2.resize(img, (img.shape[1] * 6, img.shape[0] * 6), interpolation=cv2.INTER_NEAREST)
    img = cv2.copyMakeBorder(img, 24, 24, 24, 24, cv2.BORDER_CONSTANT, value=255)
    return cv2.imencode(".png", img)[1].tobytes()


def test_qr_decoder_roundtrip():
    from phishhook.qr import decode_qr
    assert decode_qr(_qr_png("https://example.com/x")) == ["https://example.com/x"]
    assert decode_qr(b"not an image") == []


def test_quishing_sample_detected(eng):
    r = eng.analyze((SAMPLES / "06_quishing_qr_image.eml").read_text()).to_dict()
    assert r["verdict"] == "phishing"
    assert r["email"]["qr_codes"][0]["data"].startswith("https://docusign.secure-review.click")
    assert any(s["name"] == "qr_brand_in_subdomain_or_path" for s in r["signals"])


def test_quishing_from_compromised_account_needs_qr(eng, monkeypatch):
    raw = (SAMPLES / "07_quishing_compromised_account.eml").read_text()
    assert eng.analyze(raw).verdict == "phishing"
    import phishhook.engine as E
    monkeypatch.setattr(E.qr, "available", lambda: False)
    assert eng.analyze(raw).verdict == "safe"          # text-only analysis is blind to it


def test_qr_in_data_uri_and_upi(eng):
    import base64
    html = ('<html><body><p>Pay the pending fine now.</p><img src="data:image/png;base64,'
            + base64.b64encode(_qr_png("upi://pay?pa=fine.collect@okaxis&am=4999")).decode() + '"></body></html>')
    r = eng.analyze(raw=html).to_dict()
    assert any(s["name"] == "qr_payment_or_config" for s in r["signals"])


def test_benign_qr_low_weight(eng):
    import base64
    html = ('<html><body><p>Your event ticket is attached.</p><img src="data:image/png;base64,'
            + base64.b64encode(_qr_png("https://github.com/events/ticket/123")).decode() + '"></body></html>')
    r = eng.analyze(raw=html).to_dict()
    assert r["verdict"] in ("safe", "suspicious") and r["score"] < 40


def test_bec_executive_on_freemail():
    pe = parse_raw_email((SAMPLES / "03_ceo_fraud.eml").read_text())
    assert "freemail_executive" in names(header_signals(pe))
    pe2 = parse_input(sender='"Dr. Ravi Shankar, Dean" <dean.office.hits@gmail.com>', body="Please call me.")
    assert "freemail_executive" in names(header_signals(pe2))
    pe3 = parse_input(sender='"Ravi" <ravi1990@gmail.com>', body="Dinner tonight?")
    assert "freemail_executive" not in names(header_signals(pe3))
