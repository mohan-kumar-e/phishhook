"""
Optional Gmail inbox scanner (read-only scope).

Setup (one time):
  1. Google Cloud Console -> enable "Gmail API".
  2. Create an OAuth client of type "Web application" with redirect URI
     http://127.0.0.1:5000/gmail/callback
  3. Save the downloaded JSON as  secrets/credentials.json  (or set PHISHHOOK_GMAIL_CREDENTIALS).
  4. pip install -r requirements-gmail.txt

Fixes vs. the original app.py: no hard-coded C:\\Users paths, the OAuth state is
verified, tokens live in secrets/ (git-ignored), the /emails route actually
exists, and the FULL raw message is analysed (headers + HTML + attachments),
not just the text/plain part.
"""
from __future__ import annotations

import base64
import os
from pathlib import Path

SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]
BASE = Path(__file__).resolve().parent.parent
CREDENTIALS = Path(os.getenv("PHISHHOOK_GMAIL_CREDENTIALS", BASE / "secrets" / "credentials.json"))
TOKEN = Path(os.getenv("PHISHHOOK_GMAIL_TOKEN", BASE / "secrets" / "token.json"))


def available() -> tuple[bool, str]:
    try:
        import google_auth_oauthlib  # noqa: F401
        import googleapiclient  # noqa: F401
    except ImportError:
        return False, "Gmail libraries not installed. Run: pip install -r requirements-gmail.txt"
    if not CREDENTIALS.exists():
        return False, f"OAuth client file not found at {CREDENTIALS}"
    return True, "ok"


def _flow(redirect_uri: str, state: str | None = None):
    from google_auth_oauthlib.flow import Flow
    return Flow.from_client_secrets_file(str(CREDENTIALS), scopes=SCOPES, redirect_uri=redirect_uri, state=state)


def authorization_url(redirect_uri: str) -> tuple[str, str]:
    return _flow(redirect_uri).authorization_url(access_type="offline", include_granted_scopes="true", prompt="consent")


def finish_authorization(redirect_uri: str, state: str, response_url: str) -> None:
    flow = _flow(redirect_uri, state)
    flow.fetch_token(authorization_response=response_url)
    TOKEN.parent.mkdir(parents=True, exist_ok=True)
    TOKEN.write_text(flow.credentials.to_json())


def _service():
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials
    from googleapiclient.discovery import build
    if not TOKEN.exists():
        return None
    creds = Credentials.from_authorized_user_file(str(TOKEN), SCOPES)
    if not creds.valid:
        if creds.expired and creds.refresh_token:
            creds.refresh(Request())
            TOKEN.write_text(creds.to_json())
        else:
            return None
    return build("gmail", "v1", credentials=creds, cache_discovery=False)


def fetch_raw_messages(limit: int = 15) -> list[tuple[str, bytes]] | None:
    svc = _service()
    if svc is None:
        return None
    ids = svc.users().messages().list(userId="me", labelIds=["INBOX"], maxResults=limit).execute().get("messages", [])
    out = []
    for m in ids:
        raw = svc.users().messages().get(userId="me", id=m["id"], format="raw").execute()["raw"]
        out.append((m["id"], base64.urlsafe_b64decode(raw.encode())))
    return out
