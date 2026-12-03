"""IAS 101 - Secure Login System (Flask). Run locally:  python app.py"""
import hmac
import os
import secrets
import time
from datetime import datetime, timedelta
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request, session, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix

import mailer as mailer_module
from auth_service import SESSION_IDLE_SECONDS, AuthService
from security import COMMON_PASSWORDS, MIN_LENGTH

RATE_WINDOW, RATE_MAX = 300, 40   # max POSTs per IP per 5 min (per process)


def resolve_db_path(path: str) -> str:
    """Create the database folder if needed. If it can't be created/written (e.g. a Render
    persistent disk that isn't attached), fall back to a local file and warn loudly."""
    folder = os.path.dirname(os.path.abspath(path))
    try:
        os.makedirs(folder, exist_ok=True)
        probe = os.path.join(folder, ".write_test")
        with open(probe, "w") as f:
            f.write("ok")
        os.remove(probe)
        return path
    except OSError as exc:
        fallback = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secure_auth.db")
        print(f"WARNING: cannot use database folder {folder!r} ({exc}). Falling back to {fallback}. "
              f"Data will be LOST on restart unless you attach a persistent disk.", flush=True)
        return fallback


def create_app(db_path=None, mailer=None, test_config=None):
    app = Flask(__name__)
    prod = os.environ.get("APP_ENV", "development") == "production"
    secret = os.environ.get("SECRET_KEY")
    if prod and not secret:
        raise RuntimeError("Set SECRET_KEY in production.")
    if mailer is None:
        if prod and not mailer_module.is_configured():
            raise RuntimeError("Set SMTP_HOST/SMTP_USER/SMTP_PASSWORD in production.")
        mailer = mailer_module.send_email
    app.config.update(
        SECRET_KEY=secret or secrets.token_hex(32),
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=prod,
        PERMANENT_SESSION_LIFETIME=timedelta(seconds=SESSION_IDLE_SECONDS),
        RATE_MAX=RATE_MAX,
    )
    if test_config:
        app.config.update(test_config)
    if os.environ.get("TRUST_PROXY") == "1":          # behind Render/Heroku/nginx
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    db_file = resolve_db_path(db_path or os.environ.get("DATABASE_PATH", "secure_auth.db"))
    auth = AuthService(db_file, mailer,
                       base_url=os.environ.get("APP_BASE_URL", "http://127.0.0.1:5000"))
    hits: dict[str, list[float]] = {}

    # ---------- helpers ----------
    def current_user():
        return auth.session_user(session.get("sid"))

    def login_required(view):
        @wraps(view)
        def wrapper(*a, **kw):
            user = current_user()
            if not user:
                session.pop("sid", None)
                flash("Please log in.", "error")
                return redirect(url_for("login"))
            g.user = user
            return view(*a, **kw)
        return wrapper

    @app.context_processor
    def inject():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return {"csrf_token": session["csrf"], "min_length": MIN_LENGTH,
                "common_json": sorted(COMMON_PASSWORDS), "nav_user": g.get("user")}

    @app.before_request
    def protect():
        if request.method == "POST":
            ip, now = request.remote_addr or "?", time.time()
            recent = [t for t in hits.get(ip, []) if now - t < RATE_WINDOW]
            recent.append(now)
            hits[ip] = recent
            if len(recent) > app.config["RATE_MAX"]:
                abort(429)
            sent = request.form.get("csrf_token", "")
            expected = session.get("csrf", "")
            if not expected or not hmac.compare_digest(sent, expected):
                abort(400, "Invalid or missing CSRF token.")

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self'; script-src 'self'; "
                                                   "frame-ancestors 'none'; form-action 'self'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        if prod:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    def fmt(ts):
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "-"
    app.jinja_env.filters["ts"] = fmt

    # ---------- routes ----------
    @app.route("/")
    def index():
        return redirect(url_for("dashboard" if current_user() else "login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            f = request.form
            res = auth.register(f.get("username", ""), f.get("email", ""), f.get("password", ""),
                                f.get("confirm", ""))
            if res.ok:
                flash(res.message, "ok")
                return redirect(url_for("login"))
            flash(res.message, "error")
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "")
            res = auth.login_password(username, request.form.get("password", ""))
            if res.ok:
                session.clear()                     # new session: prevents fixation
                session.permanent = True
                session["pending"] = username.strip().lower()
                flash(res.message, "ok")
                return redirect(url_for("verify"))
            flash(res.message, "error")
        return render_template("login.html")

    @app.route("/verify", methods=["GET", "POST"])
    def verify():
        pending = session.get("pending")
        if not pending:
            return redirect(url_for("login"))
        if request.method == "POST":
            if request.form.get("action") == "resend":
                res = auth.resend_otp(pending)
                flash(res.message, "ok" if res.ok else "error")
                return redirect(url_for("verify"))
            res = auth.verify_login_otp(pending, request.form.get("code", ""))
            if res.ok:
                session.clear()
                session.permanent = True
                session["sid"] = res.data
                return redirect(url_for("dashboard"))
            flash(res.message, "error")
            if res.data == "RESTART":
                session.clear()
                return redirect(url_for("login"))
        return render_template("verify.html", username=pending)

    @app.route("/forgot", methods=["GET", "POST"])
    def forgot():
        if request.method == "POST":
            res = auth.request_password_reset(request.form.get("email", ""))
            flash(res.message, "ok")
            return redirect(url_for("login"))
        return render_template("forgot.html")

    @app.route("/reset/<token>", methods=["GET", "POST"])
    def reset(token):
        username = auth.reset_token_user(token)
        if not username:
            flash("This reset link is invalid or has expired.", "error")
            return redirect(url_for("forgot"))
        if request.method == "POST":
            res = auth.reset_password(token, request.form.get("password", ""), request.form.get("confirm", ""))
            if res.ok:
                session.clear()
                flash(res.message, "ok")
                return redirect(url_for("login"))
            flash(res.message, "error")
        return render_template("reset.html", username=username, token=token)

    @app.route("/dashboard")
    @login_required
    def dashboard():
        user = auth.get_user(g.user)
        return render_template("dashboard.html", me=user, events=auth.get_audit_log(g.user, 10))

    @app.route("/account/change-password", methods=["POST"])
    @login_required
    def change_password():
        res = auth.request_password_reset(auth.get_user(g.user)["email"])
        flash("We emailed you a link to change your password.", "ok")
        return redirect(url_for("dashboard"))

    @app.route("/logout", methods=["POST"])
    def logout():
        auth.logout(session.get("sid"))
        session.clear()
        flash("You have been signed out.", "ok")
        return redirect(url_for("login"))

    @app.route("/healthz")
    def healthz():
        return "ok"

    app.auth = auth
    return app


if __name__ == "__main__":
    create_app().run(debug=False)
