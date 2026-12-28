"""Upload, download, share, delete and inspect files."""
import io
import secrets
import time
import unicodedata

from flask import (Blueprint, abort, current_app, flash, g, jsonify, redirect,
                   render_template, request, send_file, url_for)

import crypto_utils as crypto
from audit import record
from database import many, one, run
from security import login_required

bp = Blueprint("files", __name__)
TEXT_TYPES = (".txt", ".md", ".csv", ".py", ".json", ".log")


def stored_path(file_id):
    return current_app.config["DATA_DIR"] / "storage" / f"{file_id}.enc"


def clean_name(name):
    """Keep only a safe display name. It is never used as a path."""
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(c for c in name if unicodedata.category(c)[0] != "C").strip()
    if len(name) > 100:
        stem, dot, ext = name.rpartition(".")
        name = (stem[:90] + "." + ext[:9]) if dot else name[:100]
    return name or "file"


def get_file(file_id, owner_only=False):
    """The access check used by every file page.

    The owner is allowed. Someone the file was shared with is allowed to
    download. Everyone else is refused and the attempt is recorded.
    """
    f = one("SELECT f.*, u.username AS owner FROM files f JOIN users u ON u.id = f.owner_id WHERE f.id = ?",
            file_id)
    if not f:
        abort(404)
    if f["owner_id"] == g.user["id"]:
        return f
    shared = one("SELECT 1 FROM shares WHERE file_id = ? AND user_id = ?", file_id, g.user["id"])
    if shared and not owner_only:
        return f
    record(g.user["username"], f"Tried to open {f['name']}", "Denied", f["owner_id"])
    abort(403, "You don't have permission to open this file. This attempt was recorded in the audit log.")


def open_file(f):
    """Check and decrypt a stored file, recording any tampering."""
    try:
        blob = stored_path(f["id"]).read_bytes()
        return crypto.decrypt_file(current_app.config["MASTER_KEY"], blob, f["wrapped_key"],
                                   f["id"], f["fingerprint"])
    except (crypto.TamperedError, FileNotFoundError):
        record(g.user["username"], f"{f['name']} failed its integrity check", "Tampered", f["owner_id"])
        raise crypto.TamperedError


# --------------------------------------------------------------- lists
@bp.get("/")
@login_required
def index():
    rows = many("""SELECT f.*, (SELECT GROUP_CONCAT(u.username, ', ') FROM shares s
                     JOIN users u ON u.id = s.user_id WHERE s.file_id = f.id) AS shared_with
                   FROM files f WHERE owner_id = ? ORDER BY created_at DESC, rowid DESC""", g.user["id"])
    return render_template("files.html", files=rows, used=sum(r["size"] for r in rows))


@bp.get("/shared")
@login_required
def shared():
    rows = many("""SELECT f.*, u.username AS owner FROM shares s JOIN files f ON f.id = s.file_id
                   JOIN users u ON u.id = f.owner_id WHERE s.user_id = ? ORDER BY s.created_at DESC""",
                g.user["id"])
    return render_template("shared.html", files=rows)


# -------------------------------------------------------------- upload
@bp.post("/upload")
@login_required
def upload():
    wants_json = request.accept_mimetypes.best == "application/json"

    def refuse(message):
        if wants_json:
            return jsonify(error=message), 400
        flash(message, "bad")
        return redirect(url_for("files.index"))

    cfg, item = current_app.config, request.files.get("file")
    if not item or not item.filename:
        return refuse("Choose a file first.")
    data = item.read(cfg["MAX_FILE_BYTES"] + 1)
    if not data:
        return refuse("That file is empty.")
    if len(data) > cfg["MAX_FILE_BYTES"]:
        return refuse("That file is larger than 10 MB.")
    used = one("SELECT COALESCE(SUM(size), 0) AS total, "
               "COALESCE(SUM(CASE WHEN owner_id = ? THEN size END), 0) AS mine FROM files", g.user["id"])
    if used["mine"] + len(data) > cfg["USER_QUOTA_BYTES"]:
        return refuse("You have used your 50 MB of space. Delete a file first.")
    if used["total"] + len(data) > cfg["TOTAL_QUOTA_BYTES"]:
        return refuse("The vault is full right now.")

    file_id, name = secrets.token_hex(16), clean_name(item.filename)
    blob, wrapped_key, print_ = crypto.encrypt_file(cfg["MASTER_KEY"], data, file_id)
    path = stored_path(file_id)
    path.write_bytes(blob)  # only the encrypted copy ever reaches the disk
    try:
        run("INSERT INTO files (id, owner_id, name, size, wrapped_key, fingerprint, created_at) "
            "VALUES (?,?,?,?,?,?,?)", file_id, g.user["id"], name, len(data), wrapped_key, print_,
            int(time.time()))
    except Exception:
        path.unlink(missing_ok=True)
        raise
    record(g.user["username"], f"Uploaded {name}", owner_id=g.user["id"])
    if wants_json:
        return jsonify(name=name)
    flash(f"{name} is encrypted and saved.", "good")
    return redirect(url_for("files.index"))


# ------------------------------------------------------------ download
@bp.get("/files/<file_id>/download")
@login_required
def download(file_id):
    f = get_file(file_id)
    try:
        data = open_file(f)
    except crypto.TamperedError:
        if request.accept_mimetypes.best == "application/json":
            return jsonify(name=f["name"]), 409
        return render_template("blocked.html", name=f["name"]), 409
    record(g.user["username"], f"Downloaded {f['name']}", owner_id=f["owner_id"])
    # Always sent as a download, so an uploaded web page can never run here.
    return send_file(io.BytesIO(data), mimetype="application/octet-stream",
                     as_attachment=True, download_name=f["name"])


@bp.post("/files/<file_id>/delete")
@login_required
def delete(file_id):
    f = get_file(file_id, owner_only=True)
    run("DELETE FROM files WHERE id = ?", file_id)
    stored_path(file_id).unlink(missing_ok=True)
    record(g.user["username"], f"Deleted {f['name']}", owner_id=g.user["id"])
    flash(f"{f['name']} was deleted.", "good")
    return redirect(url_for("files.index"))


# ------------------------------------------------------------- sharing
@bp.route("/files/<file_id>/share", methods=["GET", "POST"])
@login_required
def share(file_id):
    f, error = get_file(file_id, owner_only=True), None
    if request.method == "POST":
        name = request.form.get("username", "").strip().lower()
        person = one("SELECT * FROM users WHERE username = ?", name)
        if not person:
            error = "No one here has that username."
        elif person["id"] == g.user["id"]:
            error = "You already own this file."
        else:
            run("INSERT OR IGNORE INTO shares VALUES (?,?,?)", file_id, person["id"], int(time.time()))
            record(g.user["username"], f"Shared {f['name']} with {name}", owner_id=g.user["id"])
            flash(f"Shared with {name}.", "good")
            return redirect(url_for("files.share", file_id=file_id))
    people = many("SELECT u.id, u.username FROM shares s JOIN users u ON u.id = s.user_id "
                  "WHERE s.file_id = ? ORDER BY u.username", file_id)
    return render_template("share.html", f=f, people=people, error=error), 400 if error else 200


@bp.post("/files/<file_id>/unshare/<int:user_id>")
@login_required
def unshare(file_id, user_id):
    f = get_file(file_id, owner_only=True)
    person = one("SELECT username FROM users WHERE id = ?", user_id)
    if person and run("DELETE FROM shares WHERE file_id = ? AND user_id = ?", file_id, user_id).rowcount:
        record(g.user["username"], f"Removed {person['username']} from {f['name']}", owner_id=g.user["id"])
        flash(f"{person['username']} can no longer open this file.", "good")
    return redirect(url_for("files.share", file_id=file_id))


# ------------------------------------- what the server really stores
@bp.get("/files/<file_id>/inspect")
@login_required
def inspect(file_id):
    f = get_file(file_id, owner_only=True)
    try:
        blob = stored_path(file_id).read_bytes()
    except FileNotFoundError:
        blob = b""
    changed = crypto.fingerprint(blob) != f["fingerprint"]
    preview = None
    if not changed and f["name"].lower().endswith(TEXT_TYPES):
        preview = open_file(f)[:900].decode("utf-8", "replace")
    return render_template("inspect.html", f=f, changed=changed, preview=preview,
                           hex_bytes=[f"{b:02X}" for b in blob[:120]], attacked=ATTACK_POSITION % max(len(blob), 1),
                           demo=current_app.config["DEMO_TOOLS"])


ATTACK_POSITION = 54  # which stored byte the demo changes


@bp.post("/files/<file_id>/attack")
@login_required
def attack(file_id):
    """Classroom demo: change one stored byte, or change it back.

    Only the owner can do this, and only to their own file.
    """
    if not current_app.config["DEMO_TOOLS"]:
        abort(404)
    f = get_file(file_id, owner_only=True)
    path = stored_path(file_id)
    blob = bytearray(path.read_bytes())
    blob[ATTACK_POSITION % len(blob)] ^= 0xFF  # flipping twice restores the byte
    path.write_bytes(blob)
    changed = crypto.fingerprint(bytes(blob)) != f["fingerprint"]
    record(g.user["username"], ("Demo: changed" if changed else "Demo: restored") + f" one byte of {f['name']}",
           "Demo", g.user["id"])
    return redirect(url_for("files.inspect", file_id=file_id))
