"""SQLite database. Every query uses ? placeholders to stop SQL injection."""
import sqlite3

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    totp_secret     BLOB,                         -- encrypted
    totp_enabled    INTEGER NOT NULL DEFAULT 0,
    totp_last_step  INTEGER NOT NULL DEFAULT 0,   -- stops a code being used twice
    session_version INTEGER NOT NULL DEFAULT 1,   -- changing it ends old sessions
    created_at      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_codes (
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);
CREATE TABLE IF NOT EXISTS files (
    id          TEXT PRIMARY KEY,                 -- random, cannot be guessed
    owner_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    size        INTEGER NOT NULL,
    wrapped_key BLOB NOT NULL,                    -- file key, encrypted
    fingerprint TEXT NOT NULL,                    -- SHA-256 of the encrypted file
    created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS shares (
    file_id    TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (file_id, user_id)
);
CREATE TABLE IF NOT EXISTS attempts (
    key TEXT NOT NULL,
    at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS attempts_key ON attempts(key, at);
CREATE TABLE IF NOT EXISTS audit_log (
    id       INTEGER PRIMARY KEY,
    at       INTEGER NOT NULL,
    actor    TEXT NOT NULL,
    owner_id INTEGER,                             -- whose file or account it concerns
    action   TEXT NOT NULL,
    result   TEXT NOT NULL,
    mac      TEXT NOT NULL,                       -- links to the previous row
    actor_id INTEGER,                             -- stays the same if a username changes
    device   TEXT                                 -- for example: Chrome on Android phone
);
"""


def connect():
    con = sqlite3.connect(current_app.config["DATA_DIR"] / "vault.db", timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def db():
    """One database connection per page request."""
    if "db" not in g:
        g.db = connect()
    return g.db


def one(sql, *args):
    return db().execute(sql, args).fetchone()


def many(sql, *args):
    return db().execute(sql, args).fetchall()


def run(sql, *args):
    with db() as con:  # commits, or rolls back on an error
        return con.execute(sql, args)


def init_app(app):
    with app.app_context():
        con = connect()
        con.executescript(SCHEMA)
        # Databases made by earlier versions do not have these columns yet.
        existing = [c["name"] for c in con.execute("PRAGMA table_info(audit_log)")]
        for name, kind in (("actor_id", "INTEGER"), ("device", "TEXT")):
            if name not in existing:
                con.execute(f"ALTER TABLE audit_log ADD COLUMN {name} {kind}")
        con.commit()
        con.close()

    @app.teardown_appcontext
    def close(_error):
        con = g.pop("db", None)
        if con is not None:
            con.close()
