# PhishSentry — Gmail-Integrated Flask App (Fixed)

This bundle fixes the previous `app.py` and adds a working **Gmail OAuth** flow plus endpoints to list and classify emails.

## Prereqs

- Python 3.10+
- A Google Cloud OAuth 2.0 Client ID for a **Web application**
- `credentials.json` placed in the project root (already included here as a placeholder).

## Setup

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Train the model (toy example)

```bash
python train_model.py
```

This creates `model/phishing_model.pkl` and `model/vectorizer.pkl`.

## Configure OAuth

In Google Cloud Console > APIs & Services > Credentials:

- App type: **Web application**
- Authorized redirect URI: `http://127.0.0.1:5000/callback`
- Download JSON and save as `credentials.json` in the project root.

> If your `credentials.json` uses a different redirect URI, either update this app's route or set env var `OAUTH_REDIRECT_URI`.

Enable the Gmail API in **APIs & Services > Library**.

## Run

```bash
export FLASK_SECRET_KEY="change-me"  # Windows: set FLASK_SECRET_KEY=change-me
python app.py
```

Open `http://127.0.0.1:5000/` and click **Authorize with Google**.

### Endpoints

- `/` — Landing page
- `/authorize` — Starts OAuth
- `/callback` — OAuth redirect handler
- `/emails` — Returns last 10 inbox emails as JSON with `id`, `from`, `subject`, `date`
- `/classify/<message_id>` — Scores a Gmail message using the trained model

## Notes

- Tokens are stored locally in `token.json`. Delete it to force re-consent.
- Scope used: `gmail.readonly`. Change to `gmail.modify` if you plan to label/alter messages.
- This is a demo. For production, store secrets securely, add CSRF protection, and handle errors robustly.
