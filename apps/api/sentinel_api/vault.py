"""Encryption of stored credentials. Without NAZAR_SECRET_KEY nothing secret can be saved at all."""

from __future__ import annotations

import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class VaultError(RuntimeError):
    """`code`: secret_key_missing | secret_unreadable."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _key() -> bytes:
    value = os.getenv("NAZAR_SECRET_KEY", "")
    if len(value) < 32:
        raise VaultError("secret_key_missing")
    return HKDF(SHA256(), 32, None, b"nazar.data-sources.v1").derive(value.encode())


def ready() -> bool:
    return len(os.getenv("NAZAR_SECRET_KEY", "")) >= 32


def seal(text: str, context: str) -> bytes:
    """`context` (organization and row) is bound in, so a ciphertext copied to another row does not open."""
    nonce = secrets.token_bytes(12)
    return (
        b"\x01" + nonce + AESGCM(_key()).encrypt(nonce, text.encode(), context.encode())
    )


def unseal(blob: bytes, context: str) -> str:
    try:
        return AESGCM(_key()).decrypt(blob[1:13], blob[13:], context.encode()).decode()
    except (InvalidTag, ValueError) as error:
        raise VaultError("secret_unreadable") from error
