"""Normal Diffie-Hellman Key Exchange simulation module.

Provides parameter validation, key generation, shared-secret computation,
and a structured protocol transcript for both educational (e.g., p=23, g=5)
and larger bit-length demonstrations.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import secrets
from typing import List, Optional


# RFC 3526 2048-bit MODP Group (Group 14) prime for real-world comparison
RFC3526_2048_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
RFC3526_2048_G = 2


class DHParameterError(ValueError):
    """Raised when Diffie-Hellman parameters or keys fail validation."""


def is_probable_prime(n: int, rounds: int = 24) -> bool:
    """Return True if integer n is prime using trial division and Miller-Rabin."""
    if not isinstance(n, int) or isinstance(n, bool) or n < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for sp in small_primes:
        if n == sp:
            return True
        if n % sp == 0:
            return False

    # Write n - 1 = d * 2^r with d odd
    r = 0
    d = n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def validate_parameters(p: int, g: int) -> None:
    """Validate public prime p and generator g."""
    if not isinstance(p, int) or not isinstance(g, int) or isinstance(p, bool) or isinstance(g, bool):
        raise DHParameterError("Parameters p and g must be integers.")
    if p < 5:
        raise DHParameterError("Prime p must be at least 5.")
    if not is_probable_prime(p):
        raise DHParameterError(f"Modulus p={p} is not prime.")
    if g <= 1 or g >= p:
        raise DHParameterError(f"Generator g={g} must satisfy 1 < g < p.")


def validate_private_key(priv_key: int, p: int) -> None:
    """Validate that a private exponent is in the safe range [2, p - 2]."""
    if not isinstance(priv_key, int) or isinstance(priv_key, bool):
        raise DHParameterError("Private key must be an integer.")
    if priv_key < 2 or priv_key >= p - 1:
        raise DHParameterError(f"Private key must satisfy 2 <= key <= p - 2 (got {priv_key}).")


def validate_public_key(pub_key: int, p: int) -> None:
    """Validate a peer's public key to reject degenerate values (0, 1, p-1, >=p)."""
    if not isinstance(pub_key, int) or isinstance(pub_key, bool):
        raise DHParameterError("Public key must be an integer.")
    if pub_key <= 1 or pub_key >= p - 1:
        raise DHParameterError(
            f"Invalid public key {pub_key}: must satisfy 2 <= public_key <= p - 2."
        )


def generate_private_key(p: int, g: Optional[int] = None) -> int:
    """Generate a cryptographically random private key in [2, p - 2].

    When generator g is provided, ensures the resulting public key g^priv mod p
    also satisfies 2 <= pub <= p - 2 (avoiding degenerate keys on small primes).
    """
    if p < 5:
        raise DHParameterError("Prime p must be at least 5.")
    for _ in range(32):
        candidate = secrets.randbelow(p - 3) + 2
        if g is None:
            return candidate
        pub = pow(g, candidate, p)
        if 2 <= pub <= p - 2:
            return candidate
    raise DHParameterError(f"Failed to sample a non-degenerate private key for p={p}, g={g}.")


def compute_public_key(g: int, private_key: int, p: int) -> int:
    """Compute public key g^private_key mod p after validating inputs."""
    validate_parameters(p, g)
    validate_private_key(private_key, p)
    return pow(g, private_key, p)


def compute_shared_secret(peer_public_key: int, private_key: int, p: int) -> int:
    """Compute shared secret peer_public_key^private_key mod p after validation."""
    if not isinstance(p, int) or isinstance(p, bool) or p < 5 or not is_probable_prime(p):
        raise DHParameterError(f"Invalid prime p={p}.")
    validate_private_key(private_key, p)
    validate_public_key(peer_public_key, p)
    return pow(peer_public_key, private_key, p)


@dataclass
class NormalDHResult:
    """Structured result of a normal Diffie-Hellman key exchange."""

    p: int
    g: int
    alice_private: int
    bob_private: int
    alice_public: int
    bob_public: int
    alice_shared_secret: int
    bob_shared_secret: int
    success: bool
    transcript: List[str] = field(default_factory=list)

    def format_report(self) -> str:
        """Return a human-readable CLI output matching the project specification."""
        status_line = (
            "STATUS: SUCCESS - Both participants generated the same shared secret. "
            "Secure key agreement established."
            if self.success
            else "STATUS: FAILURE - Shared secrets do not match."
        )
        lines = [
            "========== NORMAL DIFFIE-HELLMAN ==========",
            f"Public Prime (p): {self.p}",
            f"Generator (g): {self.g}",
            f"Alice's Private Key (a): {self.alice_private}",
            f"Bob's Private Key (b): {self.bob_private}",
            f"Alice's Public Key (A = g^a mod p): {self.alice_public}",
            f"Bob's Public Key (B = g^b mod p): {self.bob_public}",
            "Exchanging Public Keys...",
            f"Alice's Shared Secret (K_A = B^a mod p): {self.alice_shared_secret}",
            f"Bob's Shared Secret (K_B = A^b mod p): {self.bob_shared_secret}",
            status_line,
        ]
        return "\n".join(lines)


def run_normal_dh(
    p: int = 23,
    g: int = 5,
    alice_private: Optional[int] = 6,
    bob_private: Optional[int] = 15,
) -> NormalDHResult:
    """Execute a complete normal Diffie-Hellman exchange between Alice and Bob."""
    validate_parameters(p, g)

    a = alice_private if alice_private is not None else generate_private_key(p, g)
    b = bob_private if bob_private is not None else generate_private_key(p, g)
    validate_private_key(a, p)
    validate_private_key(b, p)

    transcript: List[str] = [
        f"[PUBLIC] Agreed parameters: p = {p}, g = {g}",
        f"[ALICE] Private key generated: a = {a}",
        f"[BOB] Private key generated: b = {b}",
    ]

    A = compute_public_key(g, a, p)
    B = compute_public_key(g, b, p)
    transcript.append(f"[ALICE] Computed public key A = {g}^{a} mod {p} = {A}")
    transcript.append(f"[BOB] Computed public key B = {g}^{b} mod {p} = {B}")
    transcript.append(f"[CHANNEL] Alice -> Bob: A = {A}")
    transcript.append(f"[CHANNEL] Bob -> Alice: B = {B}")

    k_alice = compute_shared_secret(B, a, p)
    k_bob = compute_shared_secret(A, b, p)
    transcript.append(f"[ALICE] Computed shared secret K_A = {B}^{a} mod {p} = {k_alice}")
    transcript.append(f"[BOB] Computed shared secret K_B = {A}^{b} mod {p} = {k_bob}")

    success = k_alice == k_bob
    transcript.append(
        f"[RESULT] Key agreement {'SUCCEEDED' if success else 'FAILED'} (K_A={k_alice}, K_B={k_bob})"
    )

    return NormalDHResult(
        p=p,
        g=g,
        alice_private=a,
        bob_private=b,
        alice_public=A,
        bob_public=B,
        alice_shared_secret=k_alice,
        bob_shared_secret=k_bob,
        success=success,
        transcript=transcript,
    )
