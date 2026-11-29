"""Independent mathematical verification and protocol transcript comparison utilities."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


@dataclass
class ManualVerificationResult:
    """Independent verification of modular exponentiation for Diffie-Hellman."""

    p: int
    g: int
    alice_private: int
    bob_private: int
    expected_alice_public: int
    expected_bob_public: int
    expected_shared_secret: int
    matches_program: bool


def independent_dh_verify(
    p: int,
    g: int,
    alice_private: int,
    bob_private: int,
    program_alice_public: int,
    program_bob_public: int,
    program_shared_secret: int,
) -> ManualVerificationResult:
    """Independently compute DH values and compare against program output."""
    expected_A = pow(g, alice_private, p)
    expected_B = pow(g, bob_private, p)
    expected_K_from_A = pow(expected_A, bob_private, p)
    expected_K_from_B = pow(expected_B, alice_private, p)

    matches = (
        expected_A == program_alice_public
        and expected_B == program_bob_public
        and expected_K_from_A == expected_K_from_B == program_shared_secret
    )
    return ManualVerificationResult(
        p=p,
        g=g,
        alice_private=alice_private,
        bob_private=bob_private,
        expected_alice_public=expected_A,
        expected_bob_public=expected_B,
        expected_shared_secret=expected_K_from_A,
        matches_program=matches,
    )


def compare_protocol_transcripts(
    normal_transcript: List[str],
    mitm_transcript: List[str],
    auth_transcript: List[str],
) -> List[Dict[str, str]]:
    """Build a structured comparison matrix across Normal, MITM, and Authenticated DH."""
    return [
        {
            "Aspect": "Authentication of Public Keys",
            "Normal DH": "None (unauthenticated)",
            "MITM Attack on DH": "None (attacker substitutes keys)",
            "Authenticated DH (RSA-PSS + SHA-256)": "Verified via trusted RSA public keys",
        },
        {
            "Aspect": "Shared Secrets Established",
            "Normal DH": "1 shared secret (K_A = K_B)",
            "MITM Attack on DH": "2 separate secrets (K_AE and K_EB)",
            "Authenticated DH (RSA-PSS + SHA-256)": "1 shared secret (or aborted on tamper)",
        },
        {
            "Aspect": "Eve's Visibility / Control",
            "Normal DH": "Passive eavesdropping only (cannot compute K)",
            "MITM Attack on DH": "Full read/write access to messages",
            "Authenticated DH (RSA-PSS + SHA-256)": "Tampering detected; exchange rejected",
        },
        {
            "Aspect": "Transcript Steps Recorded",
            "Normal DH": str(len(normal_transcript)),
            "MITM Attack on DH": str(len(mitm_transcript)),
            "Authenticated DH (RSA-PSS + SHA-256)": str(len(auth_transcript)),
        },
    ]
