import os
import pickle
import joblib
from flask import Flask, request, render_template, redirect, url_for, session
from google_auth_oauthlib.flow import Flow
from googleapiclient.discovery import build
from google.auth.transport.requests import Request

# Flask app setup
app = Flask(__name__)
app.secret_key = "supersecretkey"  # change this in production

# Paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "model", "phishing_model.pkl")
VECTORIZER_PATH = os.path.join(BASE_DIR, "model", "vectorizer.pkl")
CREDENTIALS_FILE = os.path.join(BASE_DIR, "credentials.json")

# Load ML model + vectorizer
model = joblib.load(MODEL_PATH)
vectorizer = joblib.load(VECTORIZER_PATH)


@app.route("/")
def index():
    return render_template("index.html")


# ---------------- Gmail OAuth ---------------- #
@app.route("/authorize")
def authorize():
    flow = Flow.from_client_secrets_file(
        CREDENTIALS_FILE,
        scopes=["https://www.googleapis.com/auth/gmail.readonly"],
        redirect_uri="http://127.0.0.1:5000/callback"
    )

    authorization_url, state = flow.authorization_url(
        access_type="offline",
        include_granted_scopes="true"
    )

    session["state"] = state  # ✅ Only save state, not flow
    return redirect(authorization_url)


@app.route("/callback")
def callback():
    state = session["state"]

    flow = Flow.from_client_secrets_file(
        CREDENTIALS_FILE,
        scopes=["https://www.googleapis.com/auth/gmail.readonly"],
        redirect_uri="http://127.0.0.1:5000/callback"
    )
    flow.fetch_token(authorization_response=request.url)

    credentials = flow.credentials

    # Save credentials safely in session
    session["credentials"] = {
        "token": credentials.token,
        "refresh_token": credentials.refresh_token,
        "token_uri": credentials.token_uri,
        "client_id": credentials.client_id,
        "client_secret": credentials.client_secret,
        "scopes": credentials.scopes
    }

    return redirect(url_for("inbox"))


@app.route("/inbox")
def inbox():
    if "credentials" not in session:
        return redirect(url_for("authorize"))

    creds_data = session["credentials"]

    # Rebuild credentials object
    from google.oauth2.credentials import Credentials
    credentials = Credentials(
        token=creds_data["token"],
        refresh_token=creds_data.get("refresh_token"),
        token_uri=creds_data["token_uri"],
        client_id=creds_data["client_id"],
        client_secret=creds_data["client_secret"],
        scopes=creds_data["scopes"],
    )

    service = build("gmail", "v1", credentials=credentials)
    results = service.users().messages().list(userId="me", maxResults=5).execute()
    messages = results.get("messages", [])

    email_texts = []
    for msg in messages:
        msg_data = service.users().messages().get(userId="me", id=msg["id"]).execute()
        snippet = msg_data.get("snippet", "")
        email_texts.append(snippet)

    return render_template("inbox.html", emails=email_texts)


# ---------------- Prediction ---------------- #
@app.route("/predict", methods=["POST"])
def predict():
    text = request.form["email_text"]

    text_vec = vectorizer.transform([text])
    prediction = model.predict(text_vec)[0]

    label = "Phishing 🚨" if prediction == 1 else "Legit ✅"
    return render_template("result.html", text=text, label=label)


if __name__ == "__main__":
    app.run(debug=True)
