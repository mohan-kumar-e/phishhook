# PhishHook — Gmail-Integrated Phishing Email Detector

PhishHook connects to a Gmail inbox through Google OAuth (read-only) and scores each email with a machine-learning model trained to separate **phishing** from **legitimate** messages.

## Features

* **Gmail OAuth 2.0 integration** with the least-privilege `gmail.readonly` scope
* **TF-IDF + Random Forest classifier** trained on subject, sender and body text
* **Class balancing with SMOTE** and a tuned decision threshold (0.7) to cut false positives
* **REST endpoints** that return phishing probability and verdict as JSON

## How it works

```
Gmail API ──▶ extract subject / from / body ──▶ TF-IDF vectorizer ──▶ Random Forest ──▶ phishing probability
```

## Endpoints

| Route | Description |
|---|---|
| `/` | Landing page / auth status |
| `/authorize` | Starts the Google OAuth flow |
| `/callback` | OAuth redirect handler |
| `/emails` | Latest inbox emails with phishing score |
| `/classify/<message_id>` | Scores a single Gmail message |

## Setup

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python train_model.py          # builds model/phishing_model.pkl and model/vectorizer.pkl
```

### Google OAuth

1. In Google Cloud Console, enable the **Gmail API**.
2. Create an OAuth client of type **Web application** with redirect URI `http://127.0.0.1:5000/callback`.
3. Download the JSON as `credentials.json` into the project root (see `credentials.example.json`).

```bash
export FLASK_SECRET_KEY="change-me"
python app.py                  # open http://127.0.0.1:5000
```

`credentials.json` and `token.json` are git-ignored. **Never commit OAuth secrets or tokens.**

## Limitations and next steps

* The bundled `emails.csv` is a small sample dataset (~50 emails) for demonstration. Retrain on a public corpus (e.g. Nazario, Enron, SpamAssassin) for real-world accuracy.
* Add URL and header features (SPF/DKIM/DMARC results, lookalike domains, link-text mismatch).
* Add Gmail labelling of flagged messages (`gmail.modify`) and a dashboard UI.

## Tech stack

Python · Flask · Google Gmail API · OAuth 2.0 · scikit-learn · imbalanced-learn · pandas

---
Built by **E. Mohan Kumar**, B.Tech CSE (Cyber Security), Hindustan Institute of Technology and Science, Chennai.
