"""Security helpers: password hashing and Fernet encryption of device credentials."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

from cryptography.fernet import Fernet

from . import config

_fernet: Fernet | None = None

# PBKDF2-HMAC-SHA256. 600k iterations follows OWASP's 2023+ recommendation for
# this KDF. The iteration count is stored in the hash so it can be raised later
# without invalidating existing passwords (see password_needs_rehash).
PASSWORD_ITERATIONS = 600_000
PASSWORD_SCHEME = "pbkdf2_sha256"


def _write_private(path, text: str) -> None:
    """Write a small secret file and restrict it to the owner where possible."""
    path.write_text(text)
    try:
        path.chmod(0o600)
    except OSError:  # pragma: no cover - Windows ACLs, best effort
        pass


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is None:
        key_file = config.CREDENTIAL_KEY_FILE
        if key_file.exists():
            key = key_file.read_text().strip().encode()
        else:
            key = Fernet.generate_key()
            _write_private(key_file, key.decode())
        _fernet = Fernet(key)
    return _fernet


# --- password hashing (PBKDF2-SHA256) ------------------------------------- #

def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def hash_password(raw: str) -> str:
    """Hash a password with a fresh random salt.

    Format: ``pbkdf2_sha256$<iterations>$<salt_b64>$<digest_b64>``.
    """
    if not raw:
        raise ValueError("password must not be empty")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", raw.encode("utf-8"), salt, PASSWORD_ITERATIONS)
    return f"{PASSWORD_SCHEME}${PASSWORD_ITERATIONS}${_b64(salt)}${_b64(digest)}"


def _verify_legacy(raw: str, stored: str) -> bool:
    """Verify the pre-2026 format: ``pbkdf2$<salt>$<hex digest>``.

    The old salt was derived from the password itself; those hashes are upgraded
    on the next successful login.
    """
    try:
        _prefix, salt, digest_hex = stored.split("$", 2)
    except ValueError:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", raw.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return hmac.compare_digest(digest.hex(), digest_hex)


def verify_password(raw: str, stored: str) -> bool:
    if not raw or not stored:
        return False
    parts = stored.split("$")
    if len(parts) == 4 and parts[0] == PASSWORD_SCHEME:
        try:
            iterations = int(parts[1])
            salt = base64.b64decode(parts[2].encode(), validate=True)
            expected = base64.b64decode(parts[3].encode(), validate=True)
        except (ValueError, TypeError):
            return False
        if iterations <= 0 or iterations > 10_000_000:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", raw.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    if stored.startswith("pbkdf2$"):
        return _verify_legacy(raw, stored)
    return False


def password_needs_rehash(stored: str) -> bool:
    """True when a stored hash uses the legacy format or a lower cost."""
    if not stored:
        return True
    parts = stored.split("$")
    if len(parts) != 4 or parts[0] != PASSWORD_SCHEME:
        return True
    try:
        return int(parts[1]) < PASSWORD_ITERATIONS
    except ValueError:
        return True


# --- credential encryption ------------------------------------------------ #

def encrypt_secret(raw: str) -> str:
    return _get_fernet().encrypt(raw.encode()).decode()


def decrypt_secret(token: str) -> str:
    return _get_fernet().decrypt(token.encode()).decode()
