"""Settings for the Secure File Vault.

Every setting can be changed with an environment variable, so nothing
secret is ever written in the source code.
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _flag(name, default):
    return os.environ.get(name, default).lower() in ("1", "true", "yes", "on")


class Config:
    # Private data (database, keys, encrypted files). Never upload this folder.
    DATA_DIR = Path(os.environ.get("VAULT_DATA_DIR", BASE_DIR / "data"))

    # Turn this on only when the site is live behind HTTPS.
    LIVE = _flag("VAULT_LIVE", "0")

    ALLOW_REGISTRATION = _flag("VAULT_ALLOW_REGISTRATION", "1")
    DEMO_TOOLS = _flag("VAULT_DEMO_TOOLS", "1")  # the "simulate an attack" button

    MB = 1024 * 1024
    MAX_FILE_BYTES = 10 * MB
    USER_QUOTA_BYTES = 50 * MB
    TOTAL_QUOTA_BYTES = 300 * MB

    MAX_FAILED_TRIES = 5
    LOCKOUT_SECONDS = 15 * 60
    IDLE_SECONDS = 20 * 60       # log out after 20 minutes without activity
    MAX_SIGNUPS_PER_HOUR = 30    # per network address

    # Session cookie protection
    SESSION_COOKIE_NAME = "vault_session"
    SESSION_COOKIE_HTTPONLY = True   # JavaScript cannot read the cookie
    SESSION_COOKIE_SAMESITE = "Lax"  # not sent with POSTs from other sites
    SESSION_COOKIE_SECURE = LIVE     # HTTPS only when live
