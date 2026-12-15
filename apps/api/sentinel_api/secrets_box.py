"""Encryption for device credentials stored in PostgreSQL.

The key comes from SENTINEL_SECRET_KEY (a Fernet key: 32 random bytes,
URL-safe base64). Generate one with:

    python -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
"""

import os

from cryptography.fernet import Fernet, InvalidToken


class SecretsUnavailable(RuntimeError):
    pass


def _box() -> Fernet:
    key = os.getenv("SENTINEL_SECRET_KEY", "").strip()
    if not key:
        raise SecretsUnavailable("SENTINEL_SECRET_KEY is not configured")
    try:
        return Fernet(key.encode())
    except (ValueError, TypeError) as error:
        raise SecretsUnavailable("SENTINEL_SECRET_KEY is not a valid key") from error


def available() -> bool:
    try:
        _box()
    except SecretsUnavailable:
        return False
    return True


def seal(value: str) -> bytes:
    return _box().encrypt(value.encode())


def unseal(value: bytes | memoryview | None) -> str | None:
    if value is None:
        return None
    try:
        return _box().decrypt(bytes(value)).decode()
    except InvalidToken as error:
        raise SecretsUnavailable("Stored secret cannot be decrypted") from error
