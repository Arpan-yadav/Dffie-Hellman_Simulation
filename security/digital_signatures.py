"""RSA Digital Signatures (SHA-256 + RSA-PSS) for Diffie-Hellman authentication."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


@dataclass
class SigningKeyPair:
    """Holds an entity's RSA private signing key and public verification key."""

    owner: str
    private_key: rsa.RSAPrivateKey
    public_key: rsa.RSAPublicKey


def generate_signing_keypair(owner: str, key_size: int = 2048) -> SigningKeyPair:
    """Generate an RSA key pair for digital signatures."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return SigningKeyPair(
        owner=owner,
        private_key=private_key,
        public_key=private_key.public_key(),
    )


def build_handshake_payload(
    p: int,
    g: int,
    sender: str,
    receiver: str,
    dh_public_key: int,
    nonce: str,
) -> bytes:
    """Build canonical byte payload binding DH public key, parameters, identities, and nonce."""
    canonical = f"DH-AUTH-V1|p={p}|g={g}|from={sender}|to={receiver}|pub={dh_public_key}|nonce={nonce}"
    return canonical.encode("utf-8")


def generate_nonce(num_bytes: int = 16) -> str:
    """Generate a cryptographically random hex nonce for replay protection."""
    return os.urandom(num_bytes).hex()


def sha256_hex(data: bytes) -> str:
    """Return SHA-256 hex digest of data."""
    return hashlib.sha256(data).hexdigest()


def sign_payload(private_key: rsa.RSAPrivateKey, payload: bytes) -> bytes:
    """Sign payload using RSA-PSS with SHA-256."""
    return private_key.sign(
        payload,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def verify_signature(public_key: rsa.RSAPublicKey, payload: bytes, signature: bytes) -> bool:
    """Verify an RSA-PSS SHA-256 signature. Returns True if valid, False otherwise."""
    if not isinstance(signature, (bytes, bytearray)) or len(signature) == 0:
        return False
    try:
        public_key.verify(
            bytes(signature),
            payload,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False
