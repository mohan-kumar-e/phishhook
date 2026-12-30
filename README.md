# PhisHook: Explainable Multi-Signal Phishing Email Detector

PhisHook analyses an email the way a security analyst would. It combines **five independent detectors** and
explains every point of the final risk score.


Every verdict comes with the evidence behind it:

![phishhook dashboard](docs/screenshots/report.png)

<p>
  <img src="docs/screenshots/home.png" width="49%">
  <img src="docs/screenshots/history.png" width="49%">
</p>

The dashboard uses a clean white glass design with a light / dark toggle.

```
 raw .eml / pasted text / Gmail
            │
            ▼
   ┌─────────────────┐   ┌─────────────────────────────────────────────────────────────┐
   │                  │   │ QR decoder        quishing: links hidden in image QR codes   │
   │  RFC 5322 parser │──▶│ URL analyser      typosquats, homoglyphs, brand-in-subdomain, │
   │  headers, HTML,  │   │                   IP hosts, punycode, shorteners, risky TLDs  │
   │  links, attach.  │   │ Header analyser   SPF/DKIM/DMARC, display-name spoof,        │
   └─────────────────┘   │                   Reply-To / Return-Path mismatch             │
                         │ Content analyser  urgency, threats, OTP/Aadhaar requests,    │
                         │                   link-text ≠ target, QR lures, BEC secrecy   │
                         │ Attachment rules  .exe/.js/.hta/.iso, macro docs, x.pdf.exe  │
                         │ ML text model     TF-IDF (word + char n-grams) → LogReg      │
                         └──────────────┬──────────────────────────────────────────────┘
                                        ▼
                     noisy-OR fusion: risk = 1 − Π(1 − wᵢ)  →  0–100 score
                     < 25 safe · 25–54 suspicious · ≥ 55 phishing   +  reasons + advice
```

## What changed from the original PHISH-HOOK

| Area | Original | PhisHook v2 |
|---|---|---|
| Detection | Text-only RandomForest | 5 detectors + ML, fused with noisy-OR |
| Training data | 48 emails, evaluated on ~10 of them | 1,600-email seed corpus; **original 48 kept as an untouched hold-out test** |
| Hold-out result | n/a | **95.8 % accuracy, ROC-AUC 0.997, 4.2 % FPR** on the original 48 |
| Explainability | probability only | Every signal has a reason; ML shows the words that drove it |
| URLs | ignored | Full lexical + brand-impersonation analysis |
| Headers | ignored | SPF/DKIM/DMARC, spoofing, Reply-To tricks |
| Attachments, HTML | ignored (text/plain part only) | Parsed: forms, hidden text, link mismatches, risky files |
| QR codes (quishing) | ignored | Every image (attachment, inline `cid:`, `data:` URI) is QR-decoded with OpenCV, and the decoded links / UPI / crypto payloads are analysed |
| Input | Gmail only | Paste, `.eml` upload, URL check, REST API, CLI, Gmail |
| Paths | absolute Windows paths hard-coded | Relative paths and env vars |
| Secrets | `credentials.json` / `token.json` inside the project | `secrets/` folder, git-ignored, env-configurable |
| Web security | `debug=True`, static secret key | CSRF tokens, CSP, random secret, debug off |
| Bugs | `/emails` route had no decorator; template referenced missing vars | Fixed |
| Tests | none | 42 automated tests |

## Quick start (Windows)

```bat
cd PhisHook
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m phishhook train                 :: first run only (~10 s): builds the model for your scikit-learn version
run.bat                                   :: or: python -m phishhook serve
```

Open **http://127.0.0.1:5000**. Click a sample (PayPal spoof, CEO fraud, quishing…) to see a full report.

### Command line
```bat
python -m phishhook scan samples\01_paypal_spoof.eml      :: colour report in the terminal
python -m phishhook url https://paypa1.com/login           :: check one link
python -m phishhook eval                                   :: score all samples
python -m phishhook train                                  :: retrain (prints the model card)
python -m pytest -q                                        :: 42 tests
```

### REST API
```bash
curl -X POST http://127.0.0.1:5000/api/v1/analyze -H "Content-Type: application/json" \
     -d "{\"subject\":\"Verify account\",\"sender\":\"a@paypa1.com\",\"body\":\"Your account is suspended...\"}"
curl -X POST http://127.0.0.1:5000/api/v1/url -H "Content-Type: application/json" -d "{\"url\":\"http://paypa1.com\"}"
```
Send `{"raw": "<full .eml text>"}` for the best results, since headers enable SPF/DKIM/DMARC checks.

### Gmail inbox scanning (optional, read-only)
1. Google Cloud Console: enable **Gmail API**, then create an OAuth client of type **Web application** with redirect URI `http://127.0.0.1:5000/gmail/callback`.
2. Save the JSON as `secrets/credentials.json`.
3. Run `pip install -r requirements-gmail.txt`, open the **Gmail** tab and connect.

> **Note:** never commit `credentials.json` or `token.json`. Both are git-ignored and belong in `secrets/`.
> If a token is ever exposed, revoke it at https://myaccount.google.com/permissions and rotate the client secret.

## Quishing: why QR decoding matters
`samples/07_quishing_compromised_account.eml` is sent from a **real, compromised colleague account**: SPF, DKIM and DMARC
all pass, and there is no link or suspicious word in the text. The only payload is a QR image.

| Analysis | Score | Verdict |
|---|---|---|
| Text, headers and links only (what most filters do) | 0 | safe |
| **With PhisHook QR decoding** | **83** | **phishing**: the QR hides `docusign.secure-review.click` |

## Improving the model with real data
The bundled corpus is **synthetic** (generated from templates in `phishhook/dataset.py`, with every row tagged `source=synthetic`).
That's why cross-validation on it reads 100 %. That number is meaningless. **The hold-out score on the original 48 emails is the honest one.**
For publication-grade results, retrain on public corpora:

| Dataset | Content |
|---|---|
| Nazario phishing corpus | real phishing emails |
| Enron / SpamAssassin ham | real legitimate emails |
| Kaggle "Phishing Email Detection" (~18k) | labelled `Email Text` / `Email Type` |

```bat
python -m phishhook train --csv Phishing_Email.csv --text-col "Email Text" --label-col "Email Type"
python -m phishhook train --csv my_data.csv --no-synthetic      :: real data only
```
Labels accepted: `phishing/legit`, `1/0`, `spam/ham`, `Phishing Email/Safe Email` (map them first if needed).

## Project layout
```
phishhook/
  parser.py      RFC 5322 / HTML parsing → links, attachments, headers
  urls.py        URL analyser (typosquat, homoglyph, brand impersonation…)
  analyzers.py   header, content and attachment rules
  model.py       TF-IDF + logistic regression, metrics, explanations
  qr.py          QR-code extraction from images (quishing)
  engine.py      noisy-OR fusion, verdict, advice
  dataset.py     synthetic seed-corpus generator
  webapp.py      Flask dashboard + REST API
  gmail.py       optional Gmail integration
  data/          original_emails.csv (hold-out), synthetic_seed.csv
  model/         trained model + model_card.json
samples/         7 demo .eml files (incl. 2 quishing)
agent-skill/     offline SKILL.md version for AI agents
agent-skill-qr/  QR Check: offline QR code checker skill
tests/           pytest suite
legacy/          original code for comparison (secrets removed)
```

## Agent skill version
`agent-skill/` is a lightweight, dependency-free version of PhisHook packaged as a SKILL.md skill for AI coding agents.
It runs fully offline (no Gmail login, no network calls, no model file) and reuses the same rule ideas: SPF/DKIM/DMARC,
look-alike and brand-in-domain senders, link-text mismatches, urgency and OTP/KYC requests, and risky attachments.

```bat
python agent-skill\scripts\analyze_email.py agent-skill\examples\phishing_sample.eml --format text
```

See `agent-skill/SKILL.md` for how an agent uses it. It is also listed on Agensi: https://www.agensi.io/skills/phishook-phishing-email-checker

## Agent skill: QR Check
`agent-skill-qr/` turns the quishing decoder into a separate skill: give it a photo, screenshot, poster or .eml and it decodes
every QR code and explains what scanning it would do. It checks web links (look-alike and decoy domains, shorteners,
app downloads), UPI payment codes (prefilled amounts, brand names that do not match the UPI ID, the "scan to receive"
scam), crypto, Wi-Fi and 2FA codes. Offline; links are never opened.
Listed on agensi: https://www.agensi.io/skills/qr-check-is-this-qr-code-safe-to-scan


```bat
python agent-skill-qr\scripts\qr_check.py agent-skill-qr\examples --format text
```

## Limitations and future work
- URL checks are offline/lexical. Adding live reputation (Google Safe Browsing, PhishTank, VirusTotal) and domain age (WHOIS) would raise recall.
- QR codes are decoded, but text rendered *inside* images (image-only lures) is not OCR'd yet. Tesseract OCR would close that gap.
- A transformer model (DistilBERT) fine-tuned on real corpora would beat TF-IDF on paraphrased lures.
- The joblib model file is a pickle: only load models you trained yourself.
