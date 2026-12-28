"""Audit log. Rows are chained together so edits can be detected.

Each row stores an HMAC of its own contents plus the previous row's HMAC.
Changing, reordering or removing a row in the middle breaks the chain.
"""
import hashlib
import hmac
import json
import time

from flask import Blueprint, current_app, g, render_template

from crypto_utils import derive_key
from database import db, many
from security import login_required

bp = Blueprint("audit", __name__)


def _mac(previous, at, actor, owner_id, action, result, actor_id):
    key = derive_key(current_app.config["MASTER_KEY"], "audit-log")
    parts = [previous, at, actor, owner_id, action, result]
    if actor_id is not None:  # empty in rows made by the first version
        parts.append(actor_id)
    row = json.dumps(parts)
    return hmac.new(key, row.encode(), hashlib.sha256).hexdigest()


def record(actor, action, result="OK", owner_id=None):
    now = int(time.time())
    actor_id = g.user["id"] if g.get("user") else None
    with db() as con:
        con.execute("BEGIN IMMEDIATE")  # two events can never share a link
        last = con.execute("SELECT mac FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        mac = _mac(last["mac"] if last else "start", now, actor, owner_id, action, result, actor_id)
        con.execute(
            "INSERT INTO audit_log (at, actor, owner_id, action, result, mac, actor_id) VALUES (?,?,?,?,?,?,?)",
            (now, actor, owner_id, action, result, mac, actor_id))


def chain_is_valid():
    previous = "start"
    for r in db().execute("SELECT * FROM audit_log ORDER BY id"):
        expected = _mac(previous, r["at"], r["actor"], r["owner_id"], r["action"], r["result"],
                        r["actor_id"])
        if not hmac.compare_digest(expected, r["mac"]):
            return False
        previous = r["mac"]
    return True


@bp.get("/audit")
@login_required
def log():
    rows = many("SELECT * FROM audit_log WHERE owner_id = ? OR actor_id = ? ORDER BY id DESC LIMIT 200",
                g.user["id"], g.user["id"])
    return render_template("audit.html", rows=rows, valid=chain_is_valid())
