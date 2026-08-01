"""Encryption-at-rest for stored secrets.

Secret fields (Strato passwords, TOTP seeds, SSH private keys, SSH passwords,
PKCS#12 passwords) are encrypted with Fernet (AES-128-CBC + HMAC-SHA256)
before they touch the disk and decrypted only in memory when needed.

Key material
------------
* If the add-on option ``secret_key`` (passphrase) is set, the Fernet key is
  derived from it with PBKDF2-HMAC-SHA256 (salt persisted in /data/.salt).
  The passphrase then lives in the add-on options, *not* in the data volume,
  so a leaked ``config.json`` cannot be decrypted on its own.
* Otherwise a random 32-byte key is generated once and stored in
  /data/.keyfile with mode 0600.

Threat model: this protects secrets in backups, snapshots and exported config
files. It does NOT protect against an attacker who already has read access to
the running add-on/container (they can reach the key just like the add-on
does). That limitation is inherent to unattended, scheduled operation.
"""

import base64
import logging
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

log = logging.getLogger("crypto")

DATA_DIR = os.environ.get("DATA_DIR", "/data")
KEYFILE = os.path.join(DATA_DIR, ".keyfile")
SALTFILE = os.path.join(DATA_DIR, ".salt")
PREFIX = "enc::"

_fernet = None


def _write_private(path, data: bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def _derive_from_passphrase(passphrase: str) -> bytes:
    if os.path.exists(SALTFILE):
        with open(SALTFILE, "rb") as fh:
            salt = fh.read()
    else:
        salt = os.urandom(16)
        _write_private(SALTFILE, salt)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=200_000)
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


def _load_key() -> bytes:
    passphrase = os.environ.get("SECRET_KEY", "").strip()
    if passphrase:
        return _derive_from_passphrase(passphrase)
    if os.path.exists(KEYFILE):
        with open(KEYFILE, "rb") as fh:
            return fh.read()
    key = Fernet.generate_key()
    _write_private(KEYFILE, key)
    log.info("Generated new encryption key at %s", KEYFILE)
    return key


def _get():
    global _fernet
    if _fernet is None:
        _fernet = Fernet(_load_key())
    return _fernet


def is_encrypted(value) -> bool:
    return isinstance(value, str) and value.startswith(PREFIX)


def encrypt(value) -> str:
    """Encrypt a non-empty string; pass through empty values and existing tokens."""
    if not value or is_encrypted(value):
        return value
    token = _get().encrypt(str(value).encode("utf-8")).decode("ascii")
    return PREFIX + token


def decrypt(value):
    """Decrypt a token; pass through plaintext/empty values."""
    if not is_encrypted(value):
        return value
    try:
        return _get().decrypt(value[len(PREFIX):].encode("ascii")).decode("utf-8")
    except InvalidToken:
        log.error("Could not decrypt a stored secret (wrong/changed key?).")
        return ""
