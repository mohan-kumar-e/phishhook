from flask import Flask, redirect, url_for, session, request, jsonify, render_template
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
import os
import joblib
import base64
from email.mime.text import MIMEText

# ---------------------------
# Flask Setup
# ---------------------------
app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "change-me")

# ---------------------------
# Gmail API Setup
# ---------------------------
SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]
CLIENT_SECRETS_FILE = r"C:\Users\mohan\OneDrive\Desktop\PHISH-HOOK\credentials.json"
REDIRECT_URI = os.getenv("OAUTH_REDIRECT_URI", "http://127.0.0.1:5000/callback")
TOKEN_FILE = r"C:\Users\mohan\OneDrive\Desktop\PHISH-HOOK\token.json"

# ---------------------------
# Load Model & Vectorizer
# ---------------------------
model, vectorizer = None, None
try:
    model = joblib.load("model/phishing_model.pkl")
    vectorizer = joblib.load("model/vectorizer.pkl")
    print("Model loaded successfully.")
except Exception as e:
    print(f"Warning: Model not found or failed to load: {e}")

# ---------------------------
# Helper Functions
# ---------------------------
def get_gmail_service():
    creds = None
    if os.path.exists(TOKEN_FILE):
        creds = Credentials.from_authorized_user_file(TOKEN_FILE, SCOPES)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            return None
    return build("gmail", "v1", credentials=creds)

def extract_message_text(message):
    """Extracts the text content from Gmail API message payload."""
    if "data" in message.get("payload", {}).get("body", {}):
        return base64.urlsafe_b64decode(message["payload"]["body"]["data"]).decode("utf-8", errors="ignore")
    parts = message.get("payload", {}).get("parts", [])
    for part in parts:
        if part["mimeType"] == "text/plain" and "data" in part["body"]:
            return base64.urlsafe_b64decode(part["body"]["data"]).decode("utf-8", errors="ignore")
    return ""

# ---------------------------
# Routes
# ---------------------------
@app.route("/")
def index():
    creds = None
    if os.path.exists(TOKEN_FILE):
        try:
            creds = Credentials.from_authorized_user_file(TOKEN_FILE, SCOPES)
            if creds and creds.valid:
                return """
                    <h2>PhishSentry — Gmail Integration</h2>
                    <p>Authenticated.</p>
                    <a href='/emails'>List recent emails (JSON)</a>
                """
            elif creds and creds.expired and creds.refresh_token:
                creds.refresh(Request())
                with open(TOKEN_FILE, "w") as token:
                    token.write(creds.to_json())
                return """
                    <h2>PhishSentry — Gmail Integration</h2>
                    <p>Token refreshed successfully.</p>
                    <a href='/emails'>List recent emails (JSON)</a>
                """
        except Exception as e:
            print(f"Error reading token: {e}")

    return """
        <h2>PhishHook — Gmail Integration</h2>
        <p>Connect your Google account to fetch emails.</p>
        <a href='/authorize'>Authorize with Google</a>
    """


@app.route("/authorize")
def authorize():
    flow = Flow.from_client_secrets_file(
        CLIENT_SECRETS_FILE, scopes=SCOPES, redirect_uri=REDIRECT_URI
    )
    auth_url, state = flow.authorization_url(
        access_type="offline",
        include_granted_scopes="true",
        prompt="consent"
    )
    session["state"] = state
    return redirect(auth_url)

@app.route("/callback")
def oauth2callback():
    try:
        state = session.get("state")
        flow = Flow.from_client_secrets_file(
            CLIENT_SECRETS_FILE,
            scopes=SCOPES,
            state=state,
            redirect_uri=REDIRECT_URI
        )

        # Fetch token using the authorization response URL
        flow.fetch_token(authorization_response=request.url)

        creds = flow.credentials

        # Ensure directory exists
        os.makedirs(os.path.dirname(TOKEN_FILE), exist_ok=True)

        # Save token securely
        with open(TOKEN_FILE, "w") as token:
            token.write(creds.to_json())

        print(f"Token saved to: {TOKEN_FILE}")
        return redirect(url_for("index"))

    except Exception as e:
        print(f"Error during OAuth callback: {e}")
        return "OAuth Callback Failed", 500
def list_emails():
    service = get_gmail_service()
    if not service:
        return jsonify({"error": "Not authenticated with Gmail"}), 401

    results = service.users().messages().list(userId="me", labelIds=["INBOX"], maxResults=5).execute()
    messages = results.get("messages", [])

    email_list = []
    for msg in messages:
        msg_data = service.users().messages().get(userId="me", id=msg["id"]).execute()
        headers = {h["name"]: h["value"] for h in msg_data["payload"]["headers"]}
        text = extract_message_text(msg_data)

        phishing_result = {}
        if model and vectorizer and text.strip():
            X_vec = vectorizer.transform([text])
            prob = model.predict_proba(X_vec)[0][1]
            pred = int(model.predict(X_vec)[0])
            phishing_result = {
                "phishing_probability": round(prob, 3),
                "prediction": "phishing" if pred == 1 else "legit"
            }

        email_list.append({
            "id": msg["id"],
            "from": headers.get("From"),
            "subject": headers.get("Subject"),
            "date": headers.get("Date"),
            **phishing_result
        })

    return jsonify(email_list)


@app.route("/emails")
def emails():
    return list_emails()
@app.route("/classify/<message_id>")
def classify_email(message_id):
    if model is None or vectorizer is None:
        return jsonify({"error": "Model not found. Run train_model.py first."}), 500

    service = get_gmail_service()
    if not service:
        return jsonify({"error": "Not authenticated with Gmail"}), 401

    msg_data = service.users().messages().get(userId="me", id=message_id).execute()
    text = extract_message_text(msg_data)

    if not text.strip():
        return jsonify({"error": "Email has no readable text."}), 400

    X_vec = vectorizer.transform([text])
    prob = model.predict_proba(X_vec)[0][1]  # probability of phishing
    pred = int(model.predict(X_vec)[0])

    return jsonify({
        "message_id": message_id,
        "phishing_probability": round(prob, 3),
        "prediction": "phishing" if pred == 1 else "legit"
    })

# ---------------------------
# Run Flask App
# ---------------------------
if __name__ == "__main__":
    # Allow HTTP for local development
    os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"
    app.run(debug=True)
