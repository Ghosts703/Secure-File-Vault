"""All cryptography used by the vault lives in this file.

How a file is protected ("envelope encryption"):
  1. Every file gets its own new random 256-bit key.
  2. The file is encrypted with that key using AES-256-GCM.
  3. The file key is itself encrypted with a key made from the master key.
  4. Only the encrypted file and the encrypted key are stored.

AES-GCM also adds an authentication tag. If even one byte of the stored
file changes, the tag no longer matches and decryption is refused.
"""
import hashlib
import hmac
import os
from pathlib import Path

import bcrypt
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12  # bytes; the standard size for AES-GCM


class TamperedError(Exception):
    """The stored data is not exactly what the vault saved."""


# ---------------------------------------------------------------- keys
def load_or_create_key(path: Path) -> bytes:
    """Read a 32-byte key from disk, creating it the first time."""
    try:
        # "x" fails if the file exists, so an old key is never overwritten.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        key = bytes.fromhex(path.read_text().strip())
        if len(key) != 32:
            raise RuntimeError(f"{path.name} is damaged")
        return key
    key = os.urandom(32)
    with os.fdopen(fd, "w") as f:
        f.write(key.hex())
    return key


def derive_key(master: bytes, purpose: str) -> bytes:
    """Make a separate key for each job, so one key is never reused."""
    return hmac.new(master, purpose.encode(), hashlib.sha256).digest()


# ---------------------------------------------------------- AES-256-GCM
def encrypt(key: bytes, data: bytes, label: str) -> bytes:
    """Encrypt data. The label ties the result to one record."""
    nonce = os.urandom(NONCE_SIZE)  # must be new every time
    return nonce + AESGCM(key).encrypt(nonce, data, label.encode())


def decrypt(key: bytes, blob: bytes, label: str) -> bytes:
    try:
        return AESGCM(key).decrypt(blob[:NONCE_SIZE], blob[NONCE_SIZE:], label.encode())
    except (InvalidTag, ValueError) as exc:
        raise TamperedError("Integrity check failed") from exc


def encrypt_file(master: bytes, data: bytes, file_id: str):
    """Return (encrypted file, encrypted file key, SHA-256 fingerprint)."""
    file_key = AESGCM.generate_key(bit_length=256)
    blob = encrypt(file_key, data, "file:" + file_id)
    wrapped_key = encrypt(derive_key(master, "file-keys"), file_key, "key:" + file_id)
    return blob, wrapped_key, fingerprint(blob)


def decrypt_file(master: bytes, blob: bytes, wrapped_key: bytes, file_id: str,
                 expected_fingerprint: str) -> bytes:
    """Check the file is unchanged, then decrypt it."""
    if not hmac.compare_digest(fingerprint(blob), expected_fingerprint):
        raise TamperedError("Fingerprint does not match")
    file_key = decrypt(derive_key(master, "file-keys"), wrapped_key, "key:" + file_id)
    return decrypt(file_key, blob, "file:" + file_id)


def fingerprint(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


# ----------------------------------------------------------- passwords
def hash_password(password: str) -> str:
    """bcrypt adds a random salt and is slow on purpose."""
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()


def check_password(password: str, password_hash: str) -> bool:
    raw = password.encode()
    return len(raw) <= 72 and bcrypt.checkpw(raw, password_hash.encode())
