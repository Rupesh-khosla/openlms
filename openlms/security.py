"""Security helpers: password hashing and Fernet encryption of device credentials."""
from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet

from . import config

_fernet: Fernet | None = None


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is None:
        key_file = config.CREDENTIAL_KEY_FILE
        if key_file.exists():
            key = key_file.read_text().strip().encode()
        else:
            key = Fernet.generate_key()
            key_file.write_text(key.decode())
        _fernet = Fernet(key)
    return _fernet


# --- password hashing (PBKDF2-SHA256) ------------------------------------- #

def hash_password(raw: str) -> str:
    salt = base64.b64encode(hashlib.sha256(raw.encode() + b"openlms").digest()[:16]).decode()
    digest = hashlib.pbkdf2_hmac("sha256", raw.encode(), salt.encode(), 100_000)
    return f"pbkdf2${salt}${digest.hex()}"


def verify_password(raw: str, stored: str) -> bool:
    try:
        _, salt, digest_hex = stored.split("$", 2)
    except ValueError:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", raw.encode(), salt.encode(), 100_000)
    return digest.hex() == digest_hex


# --- credential encryption ------------------------------------------------ #

def encrypt_secret(raw: str) -> str:
    return _get_fernet().encrypt(raw.encode()).decode()


def decrypt_secret(token: str) -> str:
    return _get_fernet().decrypt(token.encode()).decode()
