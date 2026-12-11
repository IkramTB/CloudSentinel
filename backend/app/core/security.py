"""Primitives standard de stockage des mots de passe et des sessions opaques."""

import hashlib
import hmac
import secrets
from threading import BoundedSemaphore

_SCRYPT = {"n": 2**15, "r": 8, "p": 3, "maxmem": 64 * 1024**2, "dklen": 32}
_KDF_SLOTS = BoundedSemaphore(2)
DUMMY_PASSWORD_HASH = "scrypt-v1:" + "00" * 16 + ":" + "00" * 32


class PasswordCapacityExceeded(RuntimeError):
    """Budget de calcul des mots de passe saturé."""


def _derive(password: str, salt: bytes) -> bytes:
    if not _KDF_SLOTS.acquire(blocking=False):
        raise PasswordCapacityExceeded
    try:
        return hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT)
    finally:
        _KDF_SLOTS.release()


def hash_password(password: str) -> str:
    if not 12 <= len(password) <= 128:
        raise ValueError("Longueur de mot de passe invalide.")
    salt = secrets.token_bytes(16)
    return f"scrypt-v1:{salt.hex()}:{_derive(password, salt).hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        version, salt, digest = encoded.split(":")
        salt_bytes = bytes.fromhex(salt)
        expected = bytes.fromhex(digest)
    except ValueError:
        return False
    if version != "scrypt-v1" or len(salt_bytes) != 16 or len(expected) != 32:
        return False
    return hmac.compare_digest(_derive(password, salt_bytes), expected)


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()
