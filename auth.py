"""Sign up, log in, two-factor authentication and account settings."""
import functools
import hashlib
import hmac
import re
import secrets
import sqlite3
import time

import pyotp
import qrcode
from flask import (Blueprint, abort, current_app, flash, g, redirect,
                   render_template, request, session, url_for)

import crypto_utils as crypto
from audit import record
from database import many, one, run
from security import (add_attempt, clear_attempts, count_attempts, login_required,
                      start_session, tries_left)

bp = Blueprint("auth", __name__)

MIN_PASSWORD = 12
COMMON = {"password1234", "password12345", "123456789012", "qwertyuiop12", "qwerty123456",
          "iloveyou1234", "administrator", "pakistan1234", "pakistan12345", "abcdefghijkl"}
# Checked when a username does not exist, so both cases take the same time.
DUMMY_HASH = crypto.hash_password(secrets.token_hex(16))


def username_problem(username):
    if not re.fullmatch(r"[a-z][a-z0-9_]{2,19}", username):
        return "Usernames need 3 to 20 letters, numbers or _ and must start with a letter."
    return None


def password_problem(password, username):
    if len(password) < MIN_PASSWORD:
        return f"Use at least {MIN_PASSWORD} characters."
    if len(password.encode()) > 72:
        return "Use 72 characters or fewer."
    if password.lower() in COMMON or len(set(password)) < 5:
        return "That password is too easy to guess."
    if username and username in password.lower():
        return "Don't use your username in your password."
    return None


# ------------------------------------------------------------- sign up
@bp.route("/register", methods=["GET", "POST"])
def register():
    if not current_app.config["ALLOW_REGISTRATION"]:
        abort(403, "New sign-ups are closed.")
    username, error = "", None
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        signup_key = "signup:" + (request.remote_addr or "?")
        if count_attempts(signup_key, 3600) >= current_app.config["MAX_SIGNUPS_PER_HOUR"]:
            error = "Too many sign-ups from this network. Try again later."
        else:
            error = username_problem(username) or password_problem(password, username)
        if not error:
            try:
                # A random id is never reused, even after an account is deleted.
                run("INSERT INTO users (id, username, password_hash, created_at) VALUES (?,?,?,?)",
                    secrets.randbelow(2 ** 53), username, crypto.hash_password(password), int(time.time()))
            except sqlite3.IntegrityError:
                error = "That username is taken."
            else:
                add_attempt(signup_key)
                user = one("SELECT * FROM users WHERE username = ?", username)
                record(username, "Created an account", owner_id=user["id"])
                begin_second_step(user)
                return redirect(url_for("auth.setup_2fa"))
    return render_template("register.html", username=username, error=error), 400 if error else 200


# -------------------------------------------------------------- log in
@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("files.index"))
    username, error = "", None
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()[:20]
        password = request.form.get("password", "")
        key = "login:" + username
        user = one("SELECT * FROM users WHERE username = ?", username)
        if tries_left(key) == 0:
            error = "Too many wrong tries. This account is locked for 15 minutes."
        elif not crypto.check_password(password, user["password_hash"] if user else DUMMY_HASH) or not user:
            add_attempt(key)
            left = tries_left(key)
            error = (f"Wrong username or password. {left} {'try' if left == 1 else 'tries'} left before lockout."
                     if left else "Too many wrong tries. This account is locked for 15 minutes.")
            if user:
                record("Unknown person", f"Wrong password for {username}" + ("" if left else ", account locked"),
                       "Failed" if left else "Locked", user["id"])
        else:
            begin_second_step(user)
            return redirect(url_for("auth.verify" if user["totp_enabled"] else "auth.setup_2fa"))
    return render_template("login.html", username=username, error=error), 401 if error else 200


def begin_second_step(user):
    """Password was right, but the person is NOT logged in yet."""
    session.clear()
    session["pending_uid"] = user["id"]
    session["pending_at"] = int(time.time())


def pending_required(view):
    @functools.wraps(view)
    def wrapped():
        fresh = time.time() - session.get("pending_at", 0) < 600
        user = one("SELECT * FROM users WHERE id = ?", session.get("pending_uid")) if fresh else None
        if not user:
            return redirect(url_for("auth.login"))
        return view(user)
    return wrapped


# ----------------------------------------------------- 6-digit codes
def _totp_label(user):
    return f"totp:{user['id']}"


def _totp_key():
    return crypto.derive_key(current_app.config["MASTER_KEY"], "totp-secrets")


def code_is_right(user, secret, code):
    """Accept the current code, or one either side in case a clock is slow."""
    code = re.sub(r"\s", "", code)
    if not re.fullmatch(r"[0-9]{6}", code):
        return False
    totp, now = pyotp.TOTP(secret), int(time.time()) // 30
    for step in (now - 1, now, now + 1):
        if hmac.compare_digest(totp.at(step * 30), code):
            # The WHERE clause makes sure each code works only once.
            return run("UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?",
                       step, user["id"], step).rowcount == 1
    return False


def qr_path(text):
    """Draw a QR code as an SVG path, so no image library is needed."""
    qr = qrcode.QRCode(border=0)
    qr.add_data(text)
    rows = qr.get_matrix()
    return len(rows), "".join(f"M{x} {y}h1v1h-1z" for y, r in enumerate(rows) for x, on in enumerate(r) if on)


@bp.route("/setup-2fa", methods=["GET", "POST"])
@pending_required
def setup_2fa(user):
    if user["totp_enabled"]:
        return redirect(url_for("auth.verify"))
    if user["totp_secret"] is None:
        secret = pyotp.random_base32()
        run("UPDATE users SET totp_secret = ? WHERE id = ?",
            crypto.encrypt(_totp_key(), secret.encode(), _totp_label(user)), user["id"])
    else:
        secret = crypto.decrypt(_totp_key(), user["totp_secret"], _totp_label(user)).decode()
    error, key = None, f"code:{user['id']}"
    if request.method == "POST":
        if tries_left(key) == 0:
            error = "Too many wrong codes. Try again in 15 minutes."
        elif code_is_right(user, secret, request.form.get("code", "")):
            run("UPDATE users SET totp_enabled = 1 WHERE id = ?", user["id"])
            clear_attempts(key, "login:" + user["username"])
            codes = new_recovery_codes(user["id"])
            start_session(one("SELECT * FROM users WHERE id = ?", user["id"]))
            record(user["username"], "Turned on two-factor login", owner_id=user["id"])
            return render_template("recovery.html", codes=codes)
        else:
            add_attempt(key)
            error = "That code isn't right. Wait for a new one and try again."
    uri = pyotp.TOTP(secret).provisioning_uri(user["username"], issuer_name="Secure File Vault")
    size, path = qr_path(uri)
    return render_template("setup_2fa.html", size=size, path=path, error=error,
                           secret=" ".join(secret[i:i + 4] for i in range(0, 32, 4))), 400 if error else 200


@bp.route("/verify", methods=["GET", "POST"])
@pending_required
def verify(user):
    if not user["totp_enabled"]:
        return redirect(url_for("auth.setup_2fa"))
    error, key = None, f"code:{user['id']}"
    recovery = request.values.get("method") == "recovery"
    if request.method == "POST":
        code = request.form.get("code", "")
        secret = crypto.decrypt(_totp_key(), user["totp_secret"], _totp_label(user)).decode()
        if tries_left(key) == 0:
            error = "Too many wrong codes. Try again in 15 minutes."
        elif use_recovery_code(user["id"], code) if recovery else code_is_right(user, secret, code):
            clear_attempts(key, "login:" + user["username"])
            start_session(user)
            record(user["username"], "Logged in with a recovery code" if recovery else "Logged in with 2FA",
                   owner_id=user["id"])
            return redirect(url_for("files.index"))
        else:
            add_attempt(key)
            record("Unknown person", f"Wrong 2FA code for {user['username']}", "Failed", user["id"])
            error = "That code isn't right, or it was already used."
    return render_template("verify.html", error=error, recovery=recovery), 401 if error else 200


# ------------------------------------------------------ recovery codes
def _hash_code(code):
    return hashlib.sha256(re.sub(r"[^a-z0-9]", "", code.lower()).encode()).hexdigest()


def new_recovery_codes(user_id):
    codes = [f"{secrets.token_hex(4)}-{secrets.token_hex(4)}" for _ in range(8)]
    run("DELETE FROM recovery_codes WHERE user_id = ?", user_id)
    for code in codes:
        run("INSERT INTO recovery_codes VALUES (?, ?)", user_id, _hash_code(code))
    return codes


def use_recovery_code(user_id, code):
    """Deleting the code as we check it means it works only once."""
    return run("DELETE FROM recovery_codes WHERE user_id = ? AND code_hash = ?",
               user_id, _hash_code(code)).rowcount == 1


# ------------------------------------------------------------- account
def account_page(form=None, error=None):
    """Show the account page, with an error beside the form it belongs to."""
    left = len(many("SELECT 1 FROM recovery_codes WHERE user_id = ?", g.user["id"]))
    return render_template("account.html", form=form, error=error, codes_left=left), 400 if error else 200


def current_password_problem():
    """Important changes ask for the password again, in case someone else
    is using a computer that was left logged in."""
    key = f"change:{g.user['id']}"
    if tries_left(key) == 0:
        return "Too many wrong tries. Try again in 15 minutes."
    if not crypto.check_password(request.form.get("password", ""), g.user["password_hash"]):
        add_attempt(key)
        return "Your current password isn't right."
    return None


@bp.get("/account")
@login_required
def account():
    return account_page()


@bp.post("/account/username")
@login_required
def change_username():
    old, new = g.user["username"], request.form.get("username", "").strip().lower()
    if new == old:
        return account_page("username", "That is already your username.")
    error = username_problem(new) or current_password_problem()
    if not error:
        try:
            run("UPDATE users SET username = ? WHERE id = ?", new, g.user["id"])
        except sqlite3.IntegrityError:
            error = "That username is taken."
    if error:
        return account_page("username", error)
    record(new, f"Changed username from {old} to {new}", owner_id=g.user["id"])
    flash(f"Your username is now {new}. Use it the next time you log in.", "good")
    return redirect(url_for("auth.account"))


@bp.post("/account/password")
@login_required
def change_password():
    new = request.form.get("new_password", "")
    error = current_password_problem() or password_problem(new, g.user["username"])
    if error:
        return account_page("password", error)
    # A new session_version logs out every other device.
    run("UPDATE users SET password_hash = ?, session_version = session_version + 1 WHERE id = ?",
        crypto.hash_password(new), g.user["id"])
    record(g.user["username"], "Changed password", owner_id=g.user["id"])
    start_session(one("SELECT * FROM users WHERE id = ?", g.user["id"]))
    flash("Password changed. Your other devices were logged out.", "good")
    return redirect(url_for("auth.account"))


@bp.post("/account/recovery-codes")
@login_required
def replace_recovery_codes():
    error = current_password_problem()
    if error:
        return account_page("recovery", error)
    codes = new_recovery_codes(g.user["id"])
    record(g.user["username"], "Made new recovery codes", owner_id=g.user["id"])
    return render_template("recovery.html", codes=codes)


@bp.post("/account/delete")
@login_required
def delete_account():
    """Needs the password AND a phone or recovery code, as it can't be undone."""
    user, key = g.user, f"code:{g.user['id']}"
    error = current_password_problem()
    if not error and tries_left(key) == 0:
        error = "Too many wrong codes. Try again in 15 minutes."
    if not error:
        code = request.form.get("code", "")
        secret = crypto.decrypt(_totp_key(), user["totp_secret"], _totp_label(user)).decode()
        if not (code_is_right(user, secret, code) or use_recovery_code(user["id"], code)):
            add_attempt(key)
            error = "That code isn't right, or it was already used. Wait for a new one and try again."
    if error:
        return account_page("delete", error)
    file_ids = [f["id"] for f in many("SELECT id FROM files WHERE owner_id = ?", user["id"])]
    record(user["username"], "Deleted their account", owner_id=user["id"])
    # The database also removes this user's files, shares and recovery codes.
    run("DELETE FROM users WHERE id = ?", user["id"])
    for file_id in file_ids:
        (current_app.config["DATA_DIR"] / "storage" / f"{file_id}.enc").unlink(missing_ok=True)
    session.clear()
    flash("Your account and files were deleted.", "good")
    return redirect(url_for("auth.login"))


@bp.post("/logout")
def logout():
    if g.user:
        record(g.user["username"], "Logged out", owner_id=g.user["id"])
    session.clear()
    return redirect(url_for("auth.login"))
