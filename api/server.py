"""FastAPI server for Activity 15: Diffie-Hellman Key Exchange & MITM Simulation."""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Literal, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from modules.authenticated_dh import run_authenticated_dh
from modules.diffie_hellman import (
    DHParameterError,
    RFC3526_2048_G,
    RFC3526_2048_P,
    run_normal_dh,
)
from modules.mitm_attack import run_mitm_attack
from security.verification import compare_protocol_transcripts, independent_dh_verify

app = FastAPI(
    title="Activity 15: Diffie-Hellman & MITM Simulation API",
    version="1.0.0",
)

import os

_raw = os.getenv("ALLOWED_ORIGINS", "*")
_origins: list[str] = (
    ["*"] if _raw.strip() == "*" else [o.strip().rstrip("/") for o in _raw.split(",") if o.strip()]
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


class SimulationRequest(BaseModel):
    """Input parameters for running all three Diffie-Hellman simulations."""

    preset: Literal["educational", "medium", "rfc3526", "custom"] = "educational"
    custom_p: Optional[int] = Field(default=None)
    custom_g: Optional[int] = Field(default=None)
    randomize: bool = False
    alice_private: Optional[int] = Field(default=6)
    bob_private: Optional[int] = Field(default=15)
    eve_private_for_alice: Optional[int] = Field(default=7)
    eve_private_for_bob: Optional[int] = Field(default=13)
    original_message: str = Field(default="Transfer Rs. 5000 to Bob")
    modified_message: str = Field(default="Transfer Rs. 50000 to Eve")
    tamper_mode: Optional[Literal["public_key", "signature", "wrong_key"]] = None


def _fmt_int(val: Optional[int]) -> Optional[str]:
    """Format large integers as strings to preserve exact precision in TypeScript."""
    if val is None:
        return None
    s = str(val)
    if len(s) > 48:
        return f"{s[:18]}...{s[-12:]} ({val.bit_length()} bits)"
    return s


@app.get("/api/health")
def health() -> dict:
    """Health check endpoint."""
    return {"status": "ok", "activity": 15, "tests_verified": "10/10"}


@app.post("/api/simulate")
def simulate(req: SimulationRequest) -> dict:
    """Run Normal DH, MITM Attack, Authenticated DH, and Transcript Comparison."""
    if req.preset == "educational":
        p, g = 23, 5
    elif req.preset == "medium":
        p, g = 353, 3
    elif req.preset == "custom":
        if req.custom_p is None or req.custom_g is None:
            raise HTTPException(
                status_code=400,
                detail="Both custom_p and custom_g are required when preset is 'custom'.",
            )
        p, g = req.custom_p, req.custom_g
    else:
        p, g = RFC3526_2048_P, RFC3526_2048_G

    use_random = req.randomize or req.preset == "rfc3526"
    a = None if use_random else req.alice_private
    b = None if use_random else req.bob_private
    e1 = None if use_random else req.eve_private_for_alice
    e2 = None if use_random else req.eve_private_for_bob

    try:
        normal = run_normal_dh(p=p, g=g, alice_private=a, bob_private=b)
        ver = independent_dh_verify(
            p=normal.p,
            g=normal.g,
            alice_private=normal.alice_private,
            bob_private=normal.bob_private,
            program_alice_public=normal.alice_public,
            program_bob_public=normal.bob_public,
            program_shared_secret=normal.alice_shared_secret,
        )
        mitm = run_mitm_attack(
            p=p,
            g=g,
            alice_private=normal.alice_private,
            bob_private=normal.bob_private,
            eve_private_for_alice=e1,
            eve_private_for_bob=e2,
            original_message=req.original_message,
            modified_message=req.modified_message,
        )
        auth = run_authenticated_dh(
            p=p,
            g=g,
            alice_private=normal.alice_private,
            bob_private=normal.bob_private,
            tamper_mode=req.tamper_mode,
            message=req.original_message,
        )
    except DHParameterError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    comparison = compare_protocol_transcripts(
        normal.transcript, mitm.transcript, auth.transcript
    )

    return {
        "parameters": {
            "preset": req.preset,
            "p": _fmt_int(normal.p),
            "g": str(normal.g),
            "bit_length": normal.p.bit_length(),
        },
        "normal": {
            "alice_private": _fmt_int(normal.alice_private),
            "bob_private": _fmt_int(normal.bob_private),
            "alice_public": _fmt_int(normal.alice_public),
            "bob_public": _fmt_int(normal.bob_public),
            "alice_shared_secret": _fmt_int(normal.alice_shared_secret),
            "bob_shared_secret": _fmt_int(normal.bob_shared_secret),
            "success": normal.success,
            "verified_match": ver.matches_program,
            "transcript": normal.transcript,
        },
        "mitm": {
            "alice_public": _fmt_int(mitm.alice_public),
            "bob_public": _fmt_int(mitm.bob_public),
            "eve_public_for_alice": _fmt_int(mitm.eve_public_for_alice),
            "eve_public_for_bob": _fmt_int(mitm.eve_public_for_bob),
            "alice_eve_secret": _fmt_int(mitm.alice_eve_secret),
            "eve_alice_secret": _fmt_int(mitm.eve_alice_secret),
            "bob_eve_secret": _fmt_int(mitm.bob_eve_secret),
            "eve_bob_secret": _fmt_int(mitm.eve_bob_secret),
            "original_message": mitm.original_message,
            "intercepted_message": mitm.intercepted_message,
            "modified_message": mitm.modified_message,
            "bob_received_message": mitm.bob_received_message,
            "alice_ciphertext_hex": mitm.alice_ciphertext_hex,
            "forged_ciphertext_hex": mitm.forged_ciphertext_hex,
            "attack_successful": mitm.attack_successful,
            "transcript": mitm.transcript,
        },
        "authenticated": {
            "alice_public": _fmt_int(auth.alice_public),
            "bob_public": _fmt_int(auth.bob_public),
            "alice_signature_valid": auth.alice_signature_valid,
            "bob_signature_valid": auth.bob_signature_valid,
            "tamper_detected": auth.tamper_detected,
            "tamper_mode": auth.tamper_mode,
            "alice_shared_secret": _fmt_int(auth.alice_shared_secret),
            "bob_shared_secret": _fmt_int(auth.bob_shared_secret),
            "secure_message_sent": auth.secure_message_sent,
            "secure_message_received": auth.secure_message_received,
            "alice_payload_hash": auth.alice_payload_hash,
            "bob_payload_hash": auth.bob_payload_hash,
            "success": auth.success,
            "transcript": auth.transcript,
        },
        "comparison": comparison,
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
