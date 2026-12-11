# PhisHook: Viva Notes

## 30-second pitch
PhisHook detects phishing emails the way a SOC analyst would. It combines **six detectors** (URL analysis,
SPF/DKIM/DMARC header checks, content rules, attachment rules, QR-code decoding and an explainable ML text model) using
**noisy-OR** fusion. Every verdict comes with the exact reasons and what to do. It runs as a web dashboard, REST API,
CLI or Gmail inbox scanner.

## Demo script (5 minutes)
1. `run.bat`, then open http://127.0.0.1:5000.
2. Click **paypal spoof**. Score 100: SPF/DMARC fail, display-name spoof, link text shows paypal.com but goes to an IP,
   hidden text, `Account_Statement.pdf.exe`.
3. Click **ceo fraud**. Authentication *passes* (it's a real Gmail account), yet it's still caught: an executive title on a free-mail account, secrecy, gift cards
   and urgency (score 94). This is the point that **authentic ≠ safe**.
4. Click **quishing compromised account**. There's no link and no bad words, and DMARC passes. The QR image hides
   `docusign.secure-review.click`. **Without QR decoding the score is 0 (safe). With it, 83 (phishing).**
5. Click **github legit** and **amazon shipping legit**. Both score 0, so no false positives on real brand mail.
6. Paste `https://hdfcbank.com.kyc-update.online/verify` into **Check a link**: brand in subdomain plus an abused TLD.
7. Run `python -m pytest -q` to show the 42 tests passing.

## Numbers to remember
| Item | Value |
|---|---|
| Hold-out accuracy (original 48 emails, never trained on) | **95.8 %** |
| Hold-out ROC-AUC | **0.997** |
| Hold-out false-positive rate | 4.2 % (1 of 24 legit) |
| Training corpus | 1,600 synthetic templated emails (honestly labelled) |
| Verdict thresholds | < 25 safe · 25–54 suspicious · ≥ 55 phishing |
| Analysis time | ~5–80 ms per email (QR decoding is the slowest part) |

## Likely questions and answers

**Q: Why combine rules and ML instead of using one big model?**
Each catches what the other misses. Rules catch structure ML can't see in text (look-alike domains, failed DMARC, `.pdf.exe`,
QR codes) and are fully explainable. ML catches phrasing patterns that rules never list. Combined, the system is both robust
and explainable, which analysts need to trust and act on a verdict.

**Q: What is noisy-OR, and why use it?**
`risk = 1 − Π(1 − wᵢ)`. Each signal is treated as an independent chance the email is malicious. One strong signal (a
typosquat, w = 0.75) is enough on its own, several weak signals add up, and a signal can never *lower* the score.
Every point is traceable to a reason. The one exception is a deliberate 30 % damping when the ML model is very confident
the email is legitimate and no strong rule fired.

**Q: Your cross-validation says 100 %. Isn't that overfitting?**
Yes. Cross-validation on a templated synthetic corpus is meaningless, and the README says so. The honest number is the
**hold-out**: the original 48 hand-written emails, never used for training, give 95.8 % accuracy. For publication-grade
numbers, retrain on Nazario + Enron or the Kaggle phishing corpus (`python -m phishhook train --csv …`).

**Q: Why logistic regression and not a random forest or BERT?**
TF-IDF plus logistic regression is the standard strong baseline for text. It's fast, gives calibrated probabilities and is
explainable (coefficient × tf-idf = each word's contribution, shown in the UI). Character n-grams catch obfuscation like
"verlfy" and "p@ypal". SMOTE (used in v1) produces nonsense documents in sparse TF-IDF space. DistilBERT is future work once a
real corpus is available.

**Q: How do you detect typosquats?**
Normalise homoglyphs (0→o, 1→l, rn→m, vv→w), then check Levenshtein distance ≤ 1–2 against about 40 commonly
impersonated brands, including Indian banks, UPI apps, IRCTC and Income Tax. Brand names in subdomains or paths
(`paypal.com.evil.xyz`) are a separate rule. Official domains are whitelisted to avoid false positives.

**Q: SPF vs DKIM vs DMARC?**
SPF: is the sending server allowed to send for this domain? DKIM: is the message cryptographically signed by the domain?
DMARC: does the visible From: domain align with SPF/DKIM, and what should happen on failure? PhisHook reads the receiving
server's `Authentication-Results` header. A pass only means the domain is genuine, not that the email is safe (see CEO fraud).

**Q: What is quishing, and why is it hard?**
QR-code phishing. The link is pixels, not text, so URL filters and text classifiers never see it. The victim scans it on
their phone, outside corporate security. PhisHook decodes every image (attachments, inline `cid:` images, `data:` URIs) with
OpenCV's QR detector and sends the decoded link through the URL analyser. It also flags UPI and crypto payment QRs.

**Q: Privacy of the Gmail integration?**
Read-only scope (`gmail.readonly`), OAuth with state verification, tokens stored locally in a git-ignored `secrets/` folder,
and nothing is sent to third parties. All analysis is local.

**Q: Limitations?**
No live reputation lookups (Safe Browsing, WHOIS domain age), no OCR of text rendered inside images, and a synthetic training
corpus. Adversarial phrasing can evade ML, but rules still catch the infrastructure (domains, headers).

## Viva demo checklist
- [ ] `python -m phishhook train` run once beforehand (about 10 s)
- [ ] `pip install opencv-python-headless` done (for the QR demo)
- [ ] Delete `phishhook_history.db` for a clean History page
