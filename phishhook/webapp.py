"""PhisHook web dashboard + REST API."""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import time
from pathlib import Path

from flask import Flask, abort, flash, jsonify, redirect, render_template, request, session, url_for

from . import gmail
from .engine import PhishHook
from .parser import parse_raw_email

BASE = Path(__file__).resolve().parent.parent
MAX_UPLOAD = 5 * 1024 * 1024


def create_app(db_path: str | Path = BASE / "phishhook_history.db", engine: PhishHook | None = None) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD
    app.secret_key = os.getenv("PHISHHOOK_SECRET") or secrets.token_hex(32)
    eng = engine or PhishHook()
    db_path = str(db_path)

    with sqlite3.connect(db_path) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, ts INTEGER, kind TEXT, subject TEXT,
                     sender TEXT, score INTEGER, verdict TEXT, sha256 TEXT, report TEXT)""")

    def save(kind: str, rep: dict) -> int:
        with sqlite3.connect(db_path) as c:
            em = rep.get("email", {})
            cur = c.execute("INSERT INTO scans(ts,kind,subject,sender,score,verdict,sha256,report) VALUES (?,?,?,?,?,?,?,?)",
                            (int(time.time()), kind, (em.get("subject") or rep.get("url", ""))[:200],
                             em.get("from_addr", "")[:200], rep["score"], rep["verdict"], rep.get("sha256", ""),
                             json.dumps(rep)))
            return cur.lastrowid

    def csrf_token() -> str:
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(24)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def check_csrf():
        if request.method == "POST" and not request.path.startswith("/api/"):
            if request.form.get("csrf") != session.get("csrf"):
                abort(400, "CSRF token missing or invalid")

    @app.after_request
    def headers(r):
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["X-Frame-Options"] = "DENY"
        r.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:"
        return r

    @app.template_filter("ago")
    def ago(ts):
        d = int(time.time()) - int(ts)
        return f"{d}s ago" if d < 60 else f"{d // 60}m ago" if d < 3600 else f"{d // 3600}h ago" if d < 86400 else time.strftime("%d %b %Y", time.localtime(ts))

    # ------------------------------------------------------------------ pages
    @app.get("/")
    def index():
        samples = sorted(p.name for p in (BASE / "samples").glob("*.eml")) if (BASE / "samples").exists() else []
        return render_template("index.html", model=eng.model.card, model_ready=eng.model.ready, samples=samples,
                               gmail_ok=gmail.available()[0])

    @app.post("/analyze")
    def analyze():
        raw = request.form.get("raw", "")
        up = request.files.get("eml")
        sample = request.form.get("sample")
        if up and up.filename:
            rep = eng.analyze_parsed(parse_raw_email(up.read())).to_dict()
        elif sample:
            path = (BASE / "samples" / Path(sample).name)
            if not path.exists():
                abort(404)
            rep = eng.analyze(path.read_text(encoding="utf-8")).to_dict()
        elif raw.strip():
            rep = eng.analyze(raw=raw).to_dict()
        else:
            flash("Paste an email, upload a .eml file or pick a sample.")
            return redirect(url_for("index"))
        return redirect(url_for("report", scan_id=save("email", rep)))

    @app.post("/check-url")
    def check_url():
        url = request.form.get("url", "").strip()
        if not url:
            return redirect(url_for("index"))
        rep = eng.analyze_url(url)
        return redirect(url_for("report", scan_id=save("url", rep)))

    @app.get("/report/<int:scan_id>")
    def report(scan_id):
        with sqlite3.connect(db_path) as c:
            row = c.execute("SELECT kind, report, ts FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not row:
            abort(404)
        return render_template("report.html", kind=row[0], r=json.loads(row[1]), ts=row[2], scan_id=scan_id)

    @app.get("/history")
    def history():
        with sqlite3.connect(db_path) as c:
            rows = c.execute("SELECT id, ts, kind, subject, sender, score, verdict FROM scans ORDER BY id DESC LIMIT 200").fetchall()
            stats = dict(c.execute("SELECT verdict, COUNT(*) FROM scans GROUP BY verdict").fetchall())
        return render_template("history.html", rows=rows, stats=stats)

    @app.get("/about")
    def about():
        return render_template("about.html", model=eng.model.card)

    # ------------------------------------------------------------------ gmail
    def redirect_uri():
        return url_for("gmail_callback", _external=True)

    @app.get("/gmail")
    def gmail_page():
        ok, why = gmail.available()
        results = None
        if ok and request.args.get("scan"):
            msgs = gmail.fetch_raw_messages(int(request.args.get("n", 15)))
            if msgs is None:
                return redirect(url_for("gmail_connect"))
            results = []
            for mid, raw in msgs:
                rep = eng.analyze_parsed(parse_raw_email(raw)).to_dict()
                results.append({"id": save("gmail", rep), **rep})
        return render_template("gmail.html", ok=ok, why=why, results=results, connected=gmail.TOKEN.exists())

    @app.get("/gmail/connect")
    def gmail_connect():
        if os.getenv("OAUTHLIB_INSECURE_TRANSPORT") is None and request.host.startswith(("127.0.0.1", "localhost")):
            os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"    # local development over http only
        url, state = gmail.authorization_url(redirect_uri())
        session["oauth_state"] = state
        return redirect(url)

    @app.get("/gmail/callback")
    def gmail_callback():
        state = session.pop("oauth_state", None)
        if not state or request.args.get("state") != state:
            abort(400, "OAuth state mismatch")
        gmail.finish_authorization(redirect_uri(), state, request.url)
        return redirect(url_for("gmail_page", scan=1))

    # ------------------------------------------------------------------ REST API
    @app.get("/api/v1/health")
    def api_health():
        return jsonify({"ok": True, "model_ready": eng.model.ready, "model": eng.model.card.get("trained_at")})

    @app.post("/api/v1/analyze")
    def api_analyze():
        d = request.get_json(silent=True) or {}
        if not any(d.get(k) for k in ("raw", "body", "subject")):
            return jsonify({"ok": False, "error": "provide 'raw' (full email) or 'subject'/'sender'/'body'"}), 400
        rep = eng.analyze(raw=d.get("raw", ""), subject=d.get("subject", ""), sender=d.get("sender", ""),
                          body=d.get("body", "")).to_dict()
        if d.get("save"):
            rep["scan_id"] = save("api", rep)
        return jsonify({"ok": True, **rep})

    @app.post("/api/v1/url")
    def api_url():
        url = (request.get_json(silent=True) or {}).get("url", "")
        if not url:
            return jsonify({"ok": False, "error": "provide 'url'"}), 400
        return jsonify({"ok": True, **eng.analyze_url(url)})

    return app


def main(host: str = "127.0.0.1", port: int = 5000) -> None:
    app = create_app()
    print(f"[phishhook] dashboard on http://{host}:{port}")
    app.run(host=host, port=port, debug=False)
