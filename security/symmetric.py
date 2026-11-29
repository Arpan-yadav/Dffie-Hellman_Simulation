"""Symmetric encryption helper (AES-GCM) derived from Diffie-Hellman shared secrets.

Used as an optional extension to demonstrate real ciphertext interception
and modification during MITM attacks, and confidential communication after
authenticated Diffie-Hellman key agreement.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def derive_aes_key(shared_secret: int) -> bytes:
    """Derive a 256-bit AES key from an integer Diffie-Hellman shared secret using SHA-256."""
    secret_bytes = str(shared_secret).encode("utf-8")
    return hashlib.sha256(secret_bytes).digest()


@dataclass
class EncryptedMessage:
    """Container for AES-GCM encrypted payload."""

    nonce: bytes
    ciphertext: bytes

    def to_hex(self) -> str:
        """Return compact hex representation for display in transcripts."""
        return (self.nonce + self.ciphertext).hex()


def encrypt_message(shared_secret: int, plaintext: str) -> EncryptedMessage:
    """Encrypt plaintext using AES-256-GCM with a key derived from shared_secret."""
    key = derive_aes_key(shared_secret)
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return EncryptedMessage(nonce=nonce, ciphertext=ciphertext)


def decrypt_message(shared_secret: int, encrypted: EncryptedMessage) -> str:
    """Decrypt an EncryptedMessage using AES-256-GCM."""
    key = derive_aes_key(shared_secret)
    aesgcm = AESGCM(key)
    plaintext_bytes = aesgcm.decrypt(encrypted.nonce, encrypted.ciphertext, None)
    return plaintext_bytes.decode("utf-8")
