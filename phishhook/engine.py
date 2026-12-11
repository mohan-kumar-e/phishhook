"""
PhisHook decision engine.

    ┌ URL analyser ─────┐
    ├ Header analyser ──┤
    ├ Content analyser ─┼──► evidence signals (w ∈ [0,1], each with a reason) ──► noisy-OR ──► risk 0-100 ──► verdict
    ├ Attachment rules ─┤
    └ ML text model ────┘

Noisy-OR treats each signal as independent evidence: risk = 1 − Π(1 − wᵢ).
A single strong signal is enough; several weak ones add up; and every point
of the final score can be traced back to a human-readable reason.
"""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field

from . import qr
from .analyzers import attachment_signals, content_signals, header_signals
from .model import TextModel
from .parser import ParsedEmail, parse_input
from .signals import Signal, noisy_or
from .urls import analyze_url, registered_domain

THRESHOLDS = {"suspicious": 25, "phishing": 55}
ML_MAX_WEIGHT = 0.75


@dataclass
class Report:
    score: int
    verdict: str
    signals: list[Signal]
    links: list[dict]
    ml: dict
    email: dict
    elapsed_ms: float
    sha256: str
    advice: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"score": self.score, "verdict": self.verdict, "elapsed_ms": self.elapsed_ms, "sha256": self.sha256,
                "signals": [s.to_dict() for s in sorted(self.signals, key=lambda s: -s.weight)],
                "links": self.links, "ml": self.ml, "email": self.email, "advice": self.advice,
                "thresholds": THRESHOLDS}


class PhishHook:
    def __init__(self, model: TextModel | None = None):
        self.model = model if model is not None else TextModel()

    # ------------------------------------------------------------------
    def analyze(self, raw: str = "", subject: str = "", sender: str = "", body: str = "") -> Report:
        t0 = time.perf_counter()
        pe = parse_input(raw, subject, sender, body)
        return self._score(pe, t0, raw or f"{subject}\n{sender}\n{body}")

    def analyze_parsed(self, pe: ParsedEmail) -> Report:
        return self._score(pe, time.perf_counter(), pe.text_for_model)

    def analyze_url(self, url: str) -> dict:
        rep = analyze_url(url)
        score = round(rep.risk * 100)
        return {**rep.to_dict(), "score": score, "verdict": self._verdict(score)}

    # ------------------------------------------------------------------
    @staticmethod
    def _verdict(score: int) -> str:
        return "phishing" if score >= THRESHOLDS["phishing"] else "suspicious" if score >= THRESHOLDS["suspicious"] else "safe"

    def _score(self, pe: ParsedEmail, t0: float, raw_for_hash: str) -> Report:
        signals: list[Signal] = []
        signals += header_signals(pe)
        signals += content_signals(pe)
        signals += attachment_signals(pe)

        links = []
        seen_url_signals: set[str] = set()
        authenticated = "dmarc=pass" in pe.auth_results.lower()
        sender_reg = registered_domain(pe.from_domain) if pe.from_domain else ""
        for l in pe.links[:30]:
            r = analyze_url(l["href"])
            if authenticated and sender_reg and r.registered == sender_reg:
                # link to the sender's own DMARC-authenticated domain: drop weak lexical hints
                r.signals = [s for s in r.signals if s.weight >= 0.3]
            links.append({**r.to_dict(), "text": l.get("text", "")})
            for s in r.signals:
                if s.weight > 0 and s.name not in seen_url_signals:
                    seen_url_signals.add(s.name)
                    signals.append(s)
        qr_found = []
        if pe.images:
            if qr.available():
                for im in pe.images:
                    for payload in qr.decode_qr(im["data"]):
                        qr_found.append({"source": im["source"], "data": payload[:500]})
            else:
                signals.append(Signal("qr", "qr_decoder_missing", 0.0,
                                      "Images present but QR decoding is off (pip install opencv-python-headless)"))
        for q in qr_found:
            is_url = bool(re.match(r"(?i)^(https?://|www\.)", q["data"]))
            if is_url:
                r = analyze_url(q["data"])
                bad = [s for s in r.signals if s.weight > 0]
                signals.append(Signal("qr", "qr_code_link", 0.3 if bad else 0.15,
                                      f"QR code in '{q['source']}' hides a link to {r.registered or r.host}. "
                                      "Quishing moves the link to your phone, past email filters"))
                for s in bad:
                    signals.append(Signal("qr", "qr_" + s.name, s.weight, "[QR] " + s.detail))
                links.append({**r.to_dict(), "text": f"[QR code in {q['source']}]"})
            elif re.match(r"(?i)^(WIFI:|upi://|bitcoin:|ethereum:|tel:|smsto:)", q["data"]):
                kind = q["data"].split(":", 1)[0].upper()
                signals.append(Signal("qr", "qr_payment_or_config", 0.4 if kind in ("UPI", "BITCOIN", "ETHEREUM") else 0.2,
                                      f"QR code encodes a {kind} action ({q['data'][:60]}): payment/config requests by QR are a common scam"))
        links.sort(key=lambda d: -d["risk"])

        ml = {"available": False}
        text = pe.text_for_model
        if self.model.ready and text.strip():
            p = self.model.predict(text)
            ml = {"available": True, "probability": round(p, 4), "top_terms": self.model.explain(text)}
            if p >= 0.5:
                signals.append(Signal("ml", "text_model", (p - 0.5) * 2 * ML_MAX_WEIGHT,
                                      f"ML text model: {p:.0%} probability of phishing language"))

        risk = noisy_or(s.weight for s in signals)
        if ml.get("available") and ml["probability"] < 0.15 and not any(s.weight >= 0.55 for s in signals):
            risk *= 0.7
            signals.append(Signal("ml", "text_model_legit", 0.0,
                                  f"ML text model: only {ml['probability']:.0%} phishing probability, score damped by 30%"))
        score = int(round(risk * 100))
        verdict = self._verdict(score)
        email = pe.to_dict()
        email["qr_codes"] = qr_found
        return Report(score=score, verdict=verdict, signals=signals, links=links[:15], ml=ml, email=email,
                      elapsed_ms=round((time.perf_counter() - t0) * 1000, 1),
                      sha256=hashlib.sha256(raw_for_hash.encode("utf-8", "ignore")).hexdigest(),
                      advice=self._advice(verdict, signals))

    @staticmethod
    def _advice(verdict: str, signals: list[Signal]) -> list[str]:
        names = {s.name for s in signals}
        tips = []
        if verdict == "safe":
            return ["No strong phishing indicators found. Still, never share OTPs or passwords over email."]
        tips.append("Do not click links or open attachments in this email.")
        if names & {"credential_request", "sensitive_data", "credential_keywords"}:
            tips.append("Never enter passwords, OTPs, card or Aadhaar details from an email link. Open the official app or type the address yourself.")
        if any(n.startswith("qr_") for n in names):
            tips.append("Do not scan QR codes from unexpected emails. Real services do not ask you to log in via QR from an email.")
        if names & {"typosquat", "sender_typosquat", "brand_in_subdomain_or_path", "display_name_spoof", "brand_in_sender_domain"}:
            tips.append("The sender is impersonating a known brand. Contact the brand through its official website or app.")
        if any(n.startswith("risky_") or n == "double_extension" for n in names):
            tips.append("The attachment can run code on your computer. Delete it.")
        if "secrecy" in names or "payment_pressure" in names:
            tips.append("Verify payment or gift-card requests by phone with the person, using a number you already know.")
        tips.append("Report it: forward to your IT/security team (or report.phishing@cert-in.org.in in India), then delete it.")
        return tips
