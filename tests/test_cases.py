"""Comprehensive test suite (TC01 - TC10) for Activity 15."""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from modules.authenticated_dh import run_authenticated_dh
from modules.diffie_hellman import (
    DHParameterError,
    RFC3526_2048_G,
    RFC3526_2048_P,
    compute_shared_secret,
    run_normal_dh,
    validate_parameters,
    validate_public_key,
)
from modules.mitm_attack import run_mitm_attack
from security.verification import compare_protocol_transcripts, independent_dh_verify


def test_tc01_normal_diffie_hellman_educational() -> None:
    """TC01: Normal DH with p=23, g=5, a=6, b=15 matches manual calculation K=2."""
    res = run_normal_dh(p=23, g=5, alice_private=6, bob_private=15)
    assert res.success is True
    assert res.alice_public == 8
    assert res.bob_public == 19
    assert res.alice_shared_secret == 2
    assert res.bob_shared_secret == 2

    ver = independent_dh_verify(
        p=res.p,
        g=res.g,
        alice_private=res.alice_private,
        bob_private=res.bob_private,
        program_alice_public=res.alice_public,
        program_bob_public=res.bob_public,
        program_shared_secret=res.alice_shared_secret,
    )
    assert ver.matches_program is True


def test_tc02_different_private_keys_and_large_group() -> None:
    """TC02: Different private keys and 2048-bit RFC 3526 group yield matching secrets."""
    res_med = run_normal_dh(p=353, g=3, alice_private=97, bob_private=233)
    assert res_med.success is True
    assert res_med.alice_shared_secret == res_med.bob_shared_secret

    res_2048 = run_normal_dh(p=RFC3526_2048_P, g=RFC3526_2048_G, alice_private=None, bob_private=None)
    assert res_2048.success is True
    assert res_2048.alice_shared_secret == res_2048.bob_shared_secret


def test_tc03_mitm_public_key_interception() -> None:
    """TC03: Eve intercepts public keys and establishes two separate shared secrets."""
    res = run_mitm_attack(p=23, g=5, alice_private=6, bob_private=15, eve_private_for_alice=7, eve_private_for_bob=13)
    assert res.alice_eve_secret == res.eve_alice_secret
    assert res.bob_eve_secret == res.eve_bob_secret
    assert res.alice_public != res.eve_public_for_bob
    assert res.bob_public != res.eve_public_for_alice


def test_tc04_mitm_message_modification() -> None:
    """TC04: Modified message reaches Bob undetected in unauthenticated DH."""
    res = run_mitm_attack(
        original_message="Transfer Rs. 5000 to Bob",
        modified_message="Transfer Rs. 50000 to Eve",
    )
    assert res.attack_successful is True
    assert res.intercepted_message == "Transfer Rs. 5000 to Bob"
    assert res.bob_received_message == "Transfer Rs. 50000 to Eve"


def test_tc05_authenticated_dh_valid_signatures() -> None:
    """TC05: Valid digital signatures allow authenticated key agreement."""
    res = run_authenticated_dh(p=23, g=5, alice_private=6, bob_private=15, tamper_mode=None)
    assert res.success is True
    assert res.tamper_detected is False
    assert res.alice_signature_valid is True
    assert res.bob_signature_valid is True
    assert res.alice_shared_secret == res.bob_shared_secret == 2
    assert res.secure_message_received == res.secure_message_sent


def test_tc06_authenticated_dh_modified_public_key() -> None:
    """TC06: Modified public key fails signature verification and aborts exchange."""
    res = run_authenticated_dh(p=23, g=5, tamper_mode="public_key")
    assert res.success is False
    assert res.tamper_detected is True
    assert res.alice_signature_valid is False
    assert res.alice_shared_secret is None
    assert res.bob_shared_secret is None


def test_tc07_authenticated_dh_wrong_verification_key() -> None:
    """TC07: Wrong verification key fails authentication."""
    res = run_authenticated_dh(p=23, g=5, tamper_mode="wrong_key")
    assert res.success is False
    assert res.tamper_detected is True
    assert res.alice_signature_valid is False
    assert res.alice_shared_secret is None


def test_tc08_authenticated_dh_invalid_signature() -> None:
    """TC08: Corrupted signature is rejected."""
    res = run_authenticated_dh(p=23, g=5, tamper_mode="signature")
    assert res.success is False
    assert res.tamper_detected is True
    assert res.alice_signature_valid is False
    assert res.bob_shared_secret is None


def test_tc09_invalid_public_key_and_parameters_rejected() -> None:
    """TC09: Invalid primes, generators, and degenerate public keys are rejected."""
    with pytest.raises(DHParameterError):
        validate_parameters(p=21, g=5)  # composite p
    with pytest.raises(DHParameterError):
        validate_parameters(p=23, g=1)  # g <= 1
    with pytest.raises(DHParameterError):
        validate_parameters(p=23, g=23)  # g >= p
    for bad_pub in (0, 1, 22, 23, -5):
        with pytest.raises(DHParameterError):
            validate_public_key(bad_pub, p=23)
    with pytest.raises(DHParameterError):
        compute_shared_secret(peer_public_key=1, private_key=6, p=23)


def test_tc10_repeated_normal_exchange() -> None:
    """TC10: Repeated normal exchanges with random keys always agree on K."""
    for _ in range(10):
        res = run_normal_dh(p=353, g=3, alice_private=None, bob_private=None)
        assert res.success is True
        assert res.alice_shared_secret == res.bob_shared_secret

    normal = run_normal_dh()
    mitm = run_mitm_attack()
    auth = run_authenticated_dh()
    comparison = compare_protocol_transcripts(normal.transcript, mitm.transcript, auth.transcript)
    assert len(comparison) == 4


def test_tc11_api_custom_public_parameters_and_dynamic_inputs() -> None:
    """TC11: Custom public parameters (p, g) and dynamic inputs propagate across all tabs."""
    from fastapi import HTTPException
    from api.server import SimulationRequest, simulate

    res = simulate(
        SimulationRequest(
            preset="custom",
            custom_p=47,
            custom_g=5,
            alice_private=11,
            bob_private=19,
            eve_private_for_alice=9,
            eve_private_for_bob=17,
            original_message="Pay 100",
            modified_message="Pay 9999",
            tamper_mode=None,
        )
    )
    assert res["parameters"]["p"] == "47"
    assert res["parameters"]["g"] == "5"
    assert res["normal"]["alice_public"] == str(pow(5, 11, 47))
    assert res["normal"]["bob_public"] == str(pow(5, 19, 47))
    expected_k = pow(pow(5, 19, 47), 11, 47)
    assert res["normal"]["alice_shared_secret"] == str(expected_k)
    assert res["normal"]["bob_shared_secret"] == str(expected_k)
    assert res["normal"]["verified_match"] is True
    assert res["mitm"]["bob_received_message"] == "Pay 9999"
    assert res["authenticated"]["alice_shared_secret"] == str(expected_k)
    assert res["authenticated"]["secure_message_received"] == "Pay 100"

    with pytest.raises(HTTPException):
        simulate(SimulationRequest(preset="custom", custom_p=21, custom_g=5))
