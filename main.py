"""CLI entry point for Activity 15: Diffie-Hellman Key Exchange and MITM Simulation."""

from __future__ import annotations

import argparse

from modules.authenticated_dh import run_authenticated_dh
from modules.diffie_hellman import run_normal_dh
from modules.mitm_attack import run_mitm_attack
from security.verification import compare_protocol_transcripts, independent_dh_verify


def run_all_demos() -> None:
    """Run all three simulation modes, independent verification, and transcript comparison."""
    normal = run_normal_dh()
    print(normal.format_report())
    print()

    verification = independent_dh_verify(
        p=normal.p,
        g=normal.g,
        alice_private=normal.alice_private,
        bob_private=normal.bob_private,
        program_alice_public=normal.alice_public,
        program_bob_public=normal.bob_public,
        program_shared_secret=normal.alice_shared_secret,
    )
    print("========== INDEPENDENT MATHEMATICAL VERIFICATION ==========")
    print(f"Expected A: {verification.expected_alice_public} | Program A: {normal.alice_public}")
    print(f"Expected B: {verification.expected_bob_public} | Program B: {normal.bob_public}")
    print(f"Expected K: {verification.expected_shared_secret} | Program K: {normal.alice_shared_secret}")
    print(f"Verification Match: {verification.matches_program}")
    print()

    mitm = run_mitm_attack()
    print(mitm.format_report())
    print()

    auth_valid = run_authenticated_dh(tamper_mode=None)
    print(auth_valid.format_report())
    print()

    print("========== SECURITY TEST (TAMPERED PUBLIC KEY) ==========")
    auth_tampered = run_authenticated_dh(tamper_mode="public_key")
    print(auth_tampered.format_report())
    print()

    print("========== PROTOCOL COMPARISON SUMMARY ==========")
    for row in compare_protocol_transcripts(
        normal.transcript, mitm.transcript, auth_valid.transcript
    ):
        print(
            f"- {row['Aspect']}: Normal='{row['Normal DH']}' | "
            f"MITM='{row['MITM Attack on DH']}' | Auth='{row['Authenticated DH (RSA-PSS + SHA-256)']}'"
        )


def main() -> None:
    """Parse CLI arguments and run the requested Diffie-Hellman simulation."""
    parser = argparse.ArgumentParser(
        description="Activity 15: Diffie-Hellman Key Exchange & MITM Simulation"
    )
    parser.add_argument(
        "--mode",
        choices=["all", "normal", "mitm", "auth", "auth-tamper"],
        default="all",
        help="Simulation mode to execute (default: all)",
    )
    parser.add_argument("--p", type=int, default=23, help="Public prime p (default: 23)")
    parser.add_argument("--g", type=int, default=5, help="Generator g (default: 5)")
    args = parser.parse_args()

    if args.mode == "all":
        run_all_demos()
    elif args.mode == "normal":
        print(run_normal_dh(p=args.p, g=args.g).format_report())
    elif args.mode == "mitm":
        print(run_mitm_attack(p=args.p, g=args.g).format_report())
    elif args.mode == "auth":
        print(run_authenticated_dh(p=args.p, g=args.g, tamper_mode=None).format_report())
    elif args.mode == "auth-tamper":
        print(run_authenticated_dh(p=args.p, g=args.g, tamper_mode="public_key").format_report())


if __name__ == "__main__":
    main()
