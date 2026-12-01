"""Man-in-the-Middle (MITM) Attack Simulation on unauthenticated Diffie-Hellman.

Demonstrates how Eve intercepts Alice's and Bob's public keys, substitutes her own
forged public keys, establishes two separate shared secrets (K_AE and K_EB), and
silently decrypts, modifies, and re-encrypts messages in transit.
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
from security.symmetric import decrypt_message, encrypt_message


@dataclass
class MITMResult:
    """Structured result of a Diffie-Hellman MITM attack simulation."""

    p: int
    g: int
    alice_private: int
    bob_private: int
    eve_private_for_alice: int
    eve_private_for_bob: int
    alice_public: int
    bob_public: int
    eve_public_for_alice: int
    eve_public_for_bob: int
    alice_eve_secret: int
    eve_alice_secret: int
    bob_eve_secret: int
    eve_bob_secret: int
    original_message: str
    intercepted_message: str
    modified_message: str
    bob_received_message: str
    alice_ciphertext_hex: str
    forged_ciphertext_hex: str
    attack_successful: bool
    transcript: List[str] = field(default_factory=list)

    def format_report(self) -> str:
        """Return a human-readable CLI output matching the project specification."""
        lines = [
            "========== MITM ATTACK SIMULATION ==========",
            f"Public Prime (p): {self.p}, Generator (g): {self.g}",
            "Alice is sending her public key...",
            f"  Alice's genuine public key A = {self.alice_public}",
            "[EVE] Intercepted Alice's public key!",
            f"[EVE] Replacing Alice's public key with Eve's forged key E_B = {self.eve_public_for_bob}",
            "Bob is sending his public key...",
            f"  Bob's genuine public key B = {self.bob_public}",
            "[EVE] Intercepted Bob's public key!",
            f"[EVE] Replacing Bob's public key with Eve's forged key E_A = {self.eve_public_for_alice}",
            "========== ATTACK RESULTS ==========",
            f"Alice <--> Eve Shared Secret: {self.alice_eve_secret} (Eve computed: {self.eve_alice_secret})",
            f"Bob   <--> Eve Shared Secret: {self.bob_eve_secret} (Eve computed: {self.eve_bob_secret})",
            "Eve knows both shared secrets!",
            f"Original Message (Alice):   {self.original_message}",
            f"Intercepted Message (Eve):  {self.intercepted_message}",
            f"Modified Message (Eve):     {self.modified_message}",
            f"Received Message (Bob):     {self.bob_received_message}",
            (
                "STATUS: ATTACK SUCCESSFUL - Communication compromised!"
                if self.attack_successful
                else "STATUS: ATTACK FAILED"
            ),
        ]
        return "\n".join(lines)


def run_mitm_attack(
    p: int = 23,
    g: int = 5,
    alice_private: Optional[int] = 6,
    bob_private: Optional[int] = 15,
    eve_private_for_alice: Optional[int] = 7,
    eve_private_for_bob: Optional[int] = 13,
    original_message: str = "Transfer Rs. 5000 to Bob",
    modified_message: str = "Transfer Rs. 50000 to Eve",
) -> MITMResult:
    """Execute a complete MITM attack simulation against unauthenticated Diffie-Hellman."""
    validate_parameters(p, g)

    a = alice_private if alice_private is not None else generate_private_key(p, g)
    b = bob_private if bob_private is not None else generate_private_key(p, g)
    e1 = eve_private_for_alice if eve_private_for_alice is not None else generate_private_key(p, g)
    e2 = eve_private_for_bob if eve_private_for_bob is not None else generate_private_key(p, g)

    for key in (a, b, e1, e2):
        validate_private_key(key, p)

    A = compute_public_key(g, a, p)
    B = compute_public_key(g, b, p)
    E_for_alice = compute_public_key(g, e1, p)
    E_for_bob = compute_public_key(g, e2, p)

    transcript: List[str] = [
        f"[PUBLIC] Agreed parameters: p = {p}, g = {g}",
        f"[ALICE] Generated private key a = {a}, public key A = {A}",
        f"[BOB] Generated private key b = {b}, public key B = {B}",
        f"[CHANNEL] Alice -> Bob: A = {A}",
        f"[EVE] Intercepted A = {A}; substituted E_B = {E_for_bob} (e2 = {e2}) -> Bob",
        f"[CHANNEL] Bob -> Alice: B = {B}",
        f"[EVE] Intercepted B = {B}; substituted E_A = {E_for_alice} (e1 = {e1}) -> Alice",
    ]

    # Alice thinks E_for_alice is Bob's key; Bob thinks E_for_bob is Alice's key
    k_alice_eve = compute_shared_secret(E_for_alice, a, p)
    k_eve_alice = compute_shared_secret(A, e1, p)

    k_bob_eve = compute_shared_secret(E_for_bob, b, p)
    k_eve_bob = compute_shared_secret(B, e2, p)

    transcript.append(
        f"[SECRET] Alice <-> Eve shared secret: K_AE = {k_alice_eve} (Eve: {k_eve_alice})"
    )
    transcript.append(
        f"[SECRET] Bob   <-> Eve shared secret: K_EB = {k_bob_eve} (Eve: {k_eve_bob})"
    )

    # Alice encrypts her message with K_AE (believing it's shared with Bob)
    alice_encrypted = encrypt_message(k_alice_eve, original_message)
    transcript.append(
        f"[ALICE] Encrypted message with K_AE: '{original_message}' -> {alice_encrypted.to_hex()[:32]}..."
    )

    # Eve decrypts using K_AE, modifies the plaintext, and re-encrypts with K_EB
    intercepted_plaintext = decrypt_message(k_eve_alice, alice_encrypted)
    transcript.append(f"[EVE] Decrypted Alice's message: '{intercepted_plaintext}'")

    forged_encrypted = encrypt_message(k_eve_bob, modified_message)
    transcript.append(
        f"[EVE] Re-encrypted modified message '{modified_message}' with K_EB -> {forged_encrypted.to_hex()[:32]}..."
    )

    # Bob decrypts using K_EB (believing it came from Alice)
    bob_received = decrypt_message(k_bob_eve, forged_encrypted)
    transcript.append(f"[BOB] Decrypted message from channel: '{bob_received}'")

    attack_successful = (
        k_alice_eve == k_eve_alice
        and k_bob_eve == k_eve_bob
        and intercepted_plaintext == original_message
        and bob_received == modified_message
    )
    transcript.append(
        f"[RESULT] MITM Attack {'SUCCEEDED' if attack_successful else 'FAILED'}"
    )

    return MITMResult(
        p=p,
        g=g,
        alice_private=a,
        bob_private=b,
        eve_private_for_alice=e1,
        eve_private_for_bob=e2,
        alice_public=A,
        bob_public=B,
        eve_public_for_alice=E_for_alice,
        eve_public_for_bob=E_for_bob,
        alice_eve_secret=k_alice_eve,
        eve_alice_secret=k_eve_alice,
        bob_eve_secret=k_bob_eve,
        eve_bob_secret=k_eve_bob,
        original_message=original_message,
        intercepted_message=intercepted_plaintext,
        modified_message=modified_message,
        bob_received_message=bob_received,
        alice_ciphertext_hex=alice_encrypted.to_hex(),
        forged_ciphertext_hex=forged_encrypted.to_hex(),
        attack_successful=attack_successful,
        transcript=transcript,
    )
