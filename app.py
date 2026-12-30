import argparse
import getpass
import hmac
import logging
import os
import secrets
import sqlite3
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from flask import Flask, abort, redirect, render_template, request, session, url_for

from storage import Store, USERNAME, import_legacy, record, validate, verifier


def create_app(store):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=store.cookie_key, MAX_CONTENT_LENGTH=8192,
        MAX_FORM_MEMORY_SIZE=8192, MAX_FORM_PARTS=8,
        SESSION_COOKIE_NAME="__Host-rollbook", SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
        TRUSTED_HOSTS=["127.0.0.1", "localhost"],
    )

    @app.before_request
    def check_request():
        if not request.is_secure:
            abort(400)
        if request.method == "POST":
            supplied = request.form.get("csrf", "")
            expected = session.get("csrf")
            if not expected or not supplied.isascii() or not hmac.compare_digest(supplied, expected):
                abort(403)

    @app.context_processor
    def form_context():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return {"csrf": session["csrf"]}

    @app.after_request
    def protect(response):
        response.headers.update({
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        })
        return response

    @app.errorhandler(InvalidTag)
    def unreadable_profile(_error):
        with store.transaction() as db:
            record(db, "profile.integrity_error")
        return render_template("error.html", message="This profile could not be opened."), 503

    @app.get("/")
    def home():
        return render_template("home.html")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "GET":
            return render_template("register.html")
        name, email, password, confirmation = (
            request.form.get(field, "") for field in ("username", "email", "password", "confirm_password"))
        try:
            validate(name, email, password, confirmation)
        except ValueError as exc:
            return render_template("register.html", error=str(exc)), 400
        if not store.admit("register"):
            abort(429)
        encoded = verifier(password)
        try:
            with store.transaction() as db:
                store.add(db, name, email, encoded)
        except sqlite3.IntegrityError:
            with store.transaction() as db:
                record(db, "registration.duplicate")
        # Give new and duplicate submissions the same outward result.
        return redirect(url_for("login", registered=1), code=303)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return render_template("login.html")
        name = request.form.get("username", "")
        password = request.form.get("password", "")
        token = None
        if USERNAME.fullmatch(name) and 1 <= len(password) <= 128:
            if not store.admit("login", name):
                abort(429)
            token = store.authenticate(name, password)
        if token is None:
            return render_template("login.html", error="Username or passphrase was incorrect."), 401
        store.current(session.get("token"), logout=True)
        session.clear()
        session["token"] = token
        return redirect(url_for("dashboard"), code=303)

    @app.get("/dashboard")
    def dashboard():
        user = store.current(session.get("token"))
        if user is None:
            session.clear()
            return redirect(url_for("login"), code=303)
        return render_template("dashboard.html",
                               username=store.reveal(user["id"], "username", user["username"]),
                               email=store.reveal(user["id"], "email", user["email"]))

    @app.post("/logout")
    def logout():
        store.current(session.get("token"), logout=True)
        session.clear()
        return render_template("logout.html")

    @app.errorhandler(429)
    def busy(_error):
        return render_template("error.html", message="Too many attempts. Try again in five minutes."), 429, {"Retry-After": "300"}

    @app.errorhandler(sqlite3.OperationalError)
    def storage_busy(_error):
        return render_template("error.html", message="Storage is unavailable. Try again later."), 503

    return app


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", type=Path, default=Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Rollbook")
    commands = parser.add_subparsers(dest="action")
    serve = commands.add_parser("serve")
    serve.add_argument("--cert", type=Path)
    serve.add_argument("--key", type=Path)
    commands.add_parser("audit")
    commands.add_parser("import-legacy").add_argument("source", type=Path)
    args = parser.parse_args()
    if args.action == "serve" and bool(args.cert) != bool(args.key):
        parser.error("Supply both TLS files.")
    args.data.mkdir(parents=True, mode=0o700, exist_ok=True)
    file = args.data / "accounts.sqlite3"
    new = not file.exists() or file.stat().st_size == 0
    if new and args.action == "audit":
        parser.exit(1, "No database exists in that directory.\n")
    secret = bytearray(getpass.getpass("New operator passphrase: " if new else "Operator passphrase: ").encode())
    try:
        if len(secret.decode()) < 15 or (new and secret != getpass.getpass("Confirm operator passphrase: ").encode()):
            parser.exit(1, "Use a matching passphrase of at least 15 characters.\n")
        store = Store(file, secret)
    except (ValueError, sqlite3.Error) as exc:
        parser.exit(1, f"Startup stopped: {exc}\n")
    finally:
        secret[:] = bytes(len(secret))
    if args.action == "import-legacy":
        try:
            print(f"Imported {import_legacy(store, args.source)} accounts.")
        except (OSError, sqlite3.Error, ValueError) as exc:
            parser.exit(1, f"Import stopped: {exc}\n")
    elif args.action == "audit":
        with store.transaction() as db:
            for stamp, event, actor in db.execute("SELECT stamp,event,actor FROM audit ORDER BY seq DESC LIMIT 50"):
                print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stamp)), event, actor or "-")
    else:
        tls = (str(args.cert), str(args.key)) if getattr(args, "cert", None) else "adhoc"
        logging.getLogger("werkzeug").disabled = True
        print("Open https://127.0.0.1:5443/  (Ctrl+C to stop)", flush=True)
        create_app(store).run(host="127.0.0.1", port=5443, ssl_context=tls,
                              debug=False, use_reloader=False, threaded=False)


if __name__ == "__main__":
    main()

