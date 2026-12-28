"""Sessions, CSRF protection, lockout and security headers."""
import functools
import hmac
import secrets
import time

from flask import abort, current_app, flash, g, redirect, request, session, url_for

from markupsafe import Markup

from database import one, run


# ------------------------------------------------------------ sessions
def start_session(user):
    session.clear()  # a fresh session stops session fixation
    session["uid"] = user["id"]
    session["version"] = user["session_version"]
    session["seen"] = int(time.time())


def load_user():
    """Runs before every page: work out who is logged in."""
    g.user = None
    if "uid" not in session:
        return
    user = one("SELECT * FROM users WHERE id = ?", session["uid"])
    idle = time.time() - session.get("seen", 0) > current_app.config["IDLE_SECONDS"]
    if not user or user["session_version"] != session.get("version") or idle:
        session.clear()
        if idle:
            flash("You were logged out because you were inactive.", "info")
        return
    session["seen"] = int(time.time())
    g.user = user


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            if request.accept_mimetypes.best == "application/json":
                abort(401)
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapped


# ---------------------------------------------------------------- CSRF
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def csrf_field():
    return Markup('<input type="hidden" name="csrf_token" value="{}">').format(csrf_token())


def check_csrf():
    """Every POST must carry the secret token from our own page."""
    if request.method == "POST":
        sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        if not hmac.compare_digest(sent.encode(), session.get("csrf", "").encode()) or not sent:
            abort(400, "This form expired. Go back, reload the page and try again.")


# ------------------------------------------------------------- lockout
def count_attempts(key, seconds):
    return one("SELECT COUNT(*) AS n FROM attempts WHERE key = ? AND at > ?",
               key, time.time() - seconds)["n"]


def add_attempt(key):
    run("DELETE FROM attempts WHERE at < ?", time.time() - 24 * 3600)
    run("INSERT INTO attempts (key, at) VALUES (?, ?)", key, time.time())


def clear_attempts(*keys):
    for key in keys:
        run("DELETE FROM attempts WHERE key = ?", key)


def tries_left(key):
    cfg = current_app.config
    return max(0, cfg["MAX_FAILED_TRIES"] - count_attempts(key, cfg["LOCKOUT_SECONDS"]))


# ------------------------------------------------------------- headers
def add_headers(response):
    h = response.headers
    # Only our own scripts and styles may run. This limits XSS attacks.
    h["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; object-src 'none'; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    h["X-Frame-Options"] = "DENY"
    h["X-Content-Type-Options"] = "nosniff"
    h["Referrer-Policy"] = "no-referrer"
    if request.endpoint != "static":
        h["Cache-Control"] = "no-store"
    if current_app.config["LIVE"]:
        h["Strict-Transport-Security"] = "max-age=31536000"
    return response
