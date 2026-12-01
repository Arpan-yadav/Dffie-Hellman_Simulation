"""Authenticated Diffie-Hellman Key Exchange using RSA-PSS Digital Signatures.

Demonstrates how signing Diffie-Hellman public keys and handshake context
with RSA-PSS + SHA-256 prevents Man-in-the-Middle key substitution attacks.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from modules.diffie_hellman import (
    compute_public_key,
    compute_shared_secret,
    generate_private_key,
    validate_parameters,
    validate_private_key,
)
from security.digital_signatures import (
    SigningKeyPair,
    build_handshake_payload,
    generate_nonce,
    generate_signing_keypair,
    sha256_hex,
    sign_payload,
    verify_signature,
)
from security.symmetric import decrypt_message, encrypt_message


@dataclass
class AuthenticatedDHResult:
    """Structured result of an authenticated Diffie-Hellman exchange."""

    p: int
    g: int
    alice_public: int
    bob_public: int
    alice_signature_valid: bool
    bob_signature_valid: bool
    tamper_detected: bool
    tamper_mode: Optional[str]
    alice_shared_secret: Optional[int]
    bob_shared_secret: Optional[int]
    secure_message_sent: Optional[str]
    secure_message_received: Optional[str]
    alice_payload_hash: str
    bob_payload_hash: Optional[str]
    success: bool
    transcript: List[str] = field(default_factory=list)

    def format_report(self) -> str:
        """Return a human-readable CLI output matching the project specification."""
        lines = [
            "========== AUTHENTICATED DIFFIE-HELLMAN ==========",
            f"Public Prime (p): {self.p}, Generator (g): {self.g}",
            f"Alice's DH Public Key (A): {self.alice_public}",
            f"Alice Handshake SHA-256: {self.alice_payload_hash[:24]}...",
            "Alice signs her public key with her RSA private key.",
            "Bob receives Alice's public key and verifies Alice's digital signature...",
            f"ALICE SIGNATURE: {'VALID' if self.alice_signature_valid else 'INVALID'}",
        ]
        if self.tamper_detected:
            lines.extend(
                [
                    "WARNING: PUBLIC KEY OR SIGNATURE MODIFICATION DETECTED!",
                    f"Tamper Mode Simulated: {self.tamper_mode}",
                    "Communication Rejected. Shared secret NOT established.",
                    "STATUS: ATTACK PREVENTED",
                ]
            )
            return "\n".join(lines)

        lines.extend(
            [
                f"Bob's DH Public Key (B): {self.bob_public}",
                f"Bob Handshake SHA-256: {(self.bob_payload_hash or '')[:24]}...",
                "Bob signs his public key with his RSA private key.",
                "Alice verifies Bob's digital signature...",
                f"BOB SIGNATURE: {'VALID' if self.bob_signature_valid else 'INVALID'}",
                f"Alice's Shared Secret: {self.alice_shared_secret}",
                f"Bob's Shared Secret:   {self.bob_shared_secret}",
            ]
        )
        if self.secure_message_sent is not None:
            lines.append(
                f"AES-GCM Protected Message Verified: '{self.secure_message_sent}' -> '{self.secure_message_received}'"
            )
        lines.append(
            "STATUS: SUCCESS - Authenticated key agreement established!"
            if self.success
            else "STATUS: FAILURE - Authentication or key agreement failed."
        )
        return "\n".join(lines)


def run_authenticated_dh(
    p: int = 23,
    g: int = 5,
    alice_private: Optional[int] = 6,
    bob_private: Optional[int] = 15,
    tamper_mode: Optional[str] = None,
    alice_keys: Optional[SigningKeyPair] = None,
    bob_keys: Optional[SigningKeyPair] = None,
    eve_keys: Optional[SigningKeyPair] = None,
    message: str = "Transfer Rs. 5000 to Bob",
) -> AuthenticatedDHResult:
    """Execute authenticated Diffie-Hellman, optionally simulating MITM tampering.

    tamper_mode options:
      - None: Normal authenticated exchange (no attack)
      - "public_key": Eve replaces Alice's DH public key A with Eve's forged key
      - "signature": Eve corrupts Alice's digital signature bytes
      - "wrong_key": Bob verifies Alice's signature using Eve's public key instead of Alice's
    """
    validate_parameters(p, g)

    a = alice_private if alice_private is not None else generate_private_key(p, g)
    b = bob_private if bob_private is not None else generate_private_key(p, g)
    validate_private_key(a, p)
    validate_private_key(b, p)

    alice_kp = alice_keys or generate_signing_keypair("Alice")
    bob_kp = bob_keys or generate_signing_keypair("Bob")

    A = compute_public_key(g, a, p)
    B = compute_public_key(g, b, p)

    nonce_a = generate_nonce()
    payload_a = build_handshake_payload(p, g, "Alice", "Bob", A, nonce_a)
    hash_a = sha256_hex(payload_a)
    sig_a = sign_payload(alice_kp.private_key, payload_a)

    transcript: List[str] = [
        f"[PUBLIC] Agreed parameters: p = {p}, g = {g}",
        "[CA/TRUST] Alice and Bob hold each other's trusted RSA-2048 public verification keys.",
        f"[ALICE] Generated DH public key A = {A}, nonce = {nonce_a[:12]}...",
        f"[ALICE] Signed handshake payload (SHA-256={hash_a[:16]}...) with RSA-PSS.",
        "[CHANNEL] Alice -> Bob: (A, nonce_A, sig_A)",
    ]

    transmitted_A = A
    transmitted_sig_a = sig_a
    verification_key_for_alice = alice_kp.public_key

    if tamper_mode == "public_key":
        eve_priv = generate_private_key(p, g)
        transmitted_A = compute_public_key(g, eve_priv, p)
        if transmitted_A == A:
            transmitted_A = (A % (p - 2)) + 2
        transcript.append(
            f"[EVE] Intercepted Alice's message! Replaced A={A} with forged E={transmitted_A}."
        )
    elif tamper_mode == "signature":
        transmitted_sig_a = bytes([sig_a[0] ^ 0xFF]) + sig_a[1:]
        transcript.append("[EVE] Intercepted Alice's message! Corrupted signature bytes.")
    elif tamper_mode == "wrong_key":
        eve_kp = eve_keys or generate_signing_keypair("Eve")
        verification_key_for_alice = eve_kp.public_key
        transcript.append(
            "[TEST] Bob attempts verification using an untrusted/wrong public key (Eve's key)."
        )

    bob_received_payload_a = build_handshake_payload(p, g, "Alice", "Bob", transmitted_A, nonce_a)
    alice_sig_valid = verify_signature(
        verification_key_for_alice, bob_received_payload_a, transmitted_sig_a
    )
    transcript.append(
        f"[BOB] Verified Alice's signature: {'VALID' if alice_sig_valid else 'INVALID'}"
    )

    if not alice_sig_valid:
        transcript.append(
            "[BOB] ALERT: Signature verification failed! Public key modification or untrusted key detected."
        )
        transcript.append("[RESULT] Exchange ABORTED. MITM attack prevented.")
        return AuthenticatedDHResult(
            p=p,
            g=g,
            alice_public=A,
            bob_public=B,
            alice_signature_valid=False,
            bob_signature_valid=False,
            tamper_detected=True,
            tamper_mode=tamper_mode or "tamper",
            alice_shared_secret=None,
            bob_shared_secret=None,
            secure_message_sent=None,
            secure_message_received=None,
            alice_payload_hash=hash_a,
            bob_payload_hash=None,
            success=False,
            transcript=transcript,
        )

    nonce_b = generate_nonce()
    payload_b = build_handshake_payload(p, g, "Bob", "Alice", B, nonce_b)
    hash_b = sha256_hex(payload_b)
    sig_b = sign_payload(bob_kp.private_key, payload_b)
    transcript.append(f"[BOB] Generated DH public key B = {B}, nonce = {nonce_b[:12]}...")
    transcript.append(
        f"[BOB] Signed handshake payload (SHA-256={hash_b[:16]}...) with RSA-PSS."
    )
    transcript.append("[CHANNEL] Bob -> Alice: (B, nonce_B, sig_B)")

    alice_received_payload_b = build_handshake_payload(p, g, "Bob", "Alice", B, nonce_b)
    bob_sig_valid = verify_signature(bob_kp.public_key, alice_received_payload_b, sig_b)
    transcript.append(
        f"[ALICE] Verified Bob's signature: {'VALID' if bob_sig_valid else 'INVALID'}"
    )

    if not bob_sig_valid:
        transcript.append("[ALICE] ALERT: Bob's signature invalid. Exchange ABORTED.")
        return AuthenticatedDHResult(
            p=p,
            g=g,
            alice_public=A,
            bob_public=B,
            alice_signature_valid=True,
            bob_signature_valid=False,
            tamper_detected=True,
            tamper_mode="bob_signature",
            alice_shared_secret=None,
            bob_shared_secret=None,
            secure_message_sent=None,
            secure_message_received=None,
            alice_payload_hash=hash_a,
            bob_payload_hash=hash_b,
            success=False,
            transcript=transcript,
        )

    k_alice = compute_shared_secret(B, a, p)
    k_bob = compute_shared_secret(transmitted_A, b, p)
    transcript.append(f"[ALICE] Computed shared secret K_A = {k_alice}")
    transcript.append(f"[BOB]   Computed shared secret K_B = {k_bob}")

    encrypted = encrypt_message(k_alice, message)
    decrypted = decrypt_message(k_bob, encrypted)
    transcript.append(
        f"[AES-GCM] Alice encrypted '{message}' -> {encrypted.to_hex()[:32]}..."
    )
    transcript.append(f"[AES-GCM] Bob decrypted -> '{decrypted}'")

    success = k_alice == k_bob and decrypted == message
    transcript.append(
        f"[RESULT] Authenticated key agreement {'SUCCEEDED' if success else 'FAILED'}"
    )

    return AuthenticatedDHResult(
        p=p,
        g=g,
        alice_public=A,
        bob_public=B,
        alice_signature_valid=True,
        bob_signature_valid=True,
        tamper_detected=False,
        tamper_mode=None,
        alice_shared_secret=k_alice,
        bob_shared_secret=k_bob,
        secure_message_sent=message,
        secure_message_received=decrypted,
        alice_payload_hash=hash_a,
        bob_payload_hash=hash_b,
        success=success,
        transcript=transcript,
    )
