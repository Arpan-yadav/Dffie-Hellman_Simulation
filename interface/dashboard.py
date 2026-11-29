"""Interactive Streamlit Dashboard for Activity 15: Diffie-Hellman & MITM Simulation."""

from __future__ import annotations

from pathlib import Path
import sys

# Ensure project root is on sys.path when launched via `streamlit run interface/dashboard.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st

from modules.authenticated_dh import run_authenticated_dh
from modules.diffie_hellman import (
    DHParameterError,
    RFC3526_2048_G,
    RFC3526_2048_P,
    run_normal_dh,
)
from modules.mitm_attack import run_mitm_attack
from security.verification import compare_protocol_transcripts, independent_dh_verify


st.set_page_config(
    page_title="Activity 15: Diffie-Hellman & MITM Simulation",
    page_icon="🔐",
    layout="wide",
)

st.title("🔐 Diffie-Hellman Key Exchange & MITM Simulation")
st.caption(
    "Cryptography and Network Security — Activity 15 | Normal Key Exchange, "
    "Man-in-the-Middle Attack, and RSA-PSS Authenticated Correction"
)

with st.sidebar:
    st.header("Parameters")
    preset = st.selectbox(
        "Parameter Preset",
        [
            "Educational (p = 23, g = 5)",
            "Medium Demo Prime (p = 353, g = 3)",
            "Real-World RFC 3526 (2048-bit MODP)",
        ],
    )
    use_random_keys = st.checkbox("Use Random Private Keys", value=False)

    if preset.startswith("Educational"):
        p_val, g_val = 23, 5
        default_a, default_b, default_e1, default_e2 = 6, 15, 7, 13
    elif preset.startswith("Medium"):
        p_val, g_val = 353, 3
        default_a, default_b, default_e1, default_e2 = 97, 233, 41, 179
    else:
        p_val, g_val = RFC3526_2048_P, RFC3526_2048_G
        default_a = default_b = default_e1 = default_e2 = None
        use_random_keys = True

    if not use_random_keys and p_val < 10000:
        alice_priv = st.number_input("Alice Private Key (a)", min_value=2, max_value=p_val - 2, value=default_a)
        bob_priv = st.number_input("Bob Private Key (b)", min_value=2, max_value=p_val - 2, value=default_b)
        eve_priv_a = st.number_input("Eve Private Key for Alice (e1)", min_value=2, max_value=p_val - 2, value=default_e1)
        eve_priv_b = st.number_input("Eve Private Key for Bob (e2)", min_value=2, max_value=p_val - 2, value=default_e2)
    else:
        alice_priv = bob_priv = eve_priv_a = eve_priv_b = None

    st.divider()
    st.markdown("**Group Members (Activity 15)**")
    st.markdown(
        "- Member 1: Diffie-Hellman Core\n"
        "- Member 2: MITM Attack Simulation\n"
        "- Member 3: RSA Digital Signatures\n"
        "- Member 4: Integration, UI & Testing"
    )

tab1, tab2, tab3, tab4 = st.tabs(
    [
        "1. Normal Key Exchange",
        "2. MITM Attack",
        "3. Secure Key Exchange",
        "4. Transcript Comparison",
    ]
)

normal_result = None
mitm_result = None
auth_result = None

with tab1:
    st.subheader("Module 1: Normal Diffie-Hellman Key Exchange")
    st.write("Alice and Bob establish a shared secret over an insecure channel without transmitting the secret itself.")
    try:
        normal_result = run_normal_dh(
            p=p_val,
            g=g_val,
            alice_private=int(alice_priv) if alice_priv is not None else None,
            bob_private=int(bob_priv) if bob_priv is not None else None,
        )
        col1, col2, col3 = st.columns(3)
        col1.metric("Alice Public Key (A)", str(normal_result.alice_public)[:24])
        col2.metric("Bob Public Key (B)", str(normal_result.bob_public)[:24])
        col3.metric("Shared Secret (K)", str(normal_result.alice_shared_secret)[:24])

        ver = independent_dh_verify(
            p=normal_result.p,
            g=normal_result.g,
            alice_private=normal_result.alice_private,
            bob_private=normal_result.bob_private,
            program_alice_public=normal_result.alice_public,
            program_bob_public=normal_result.bob_public,
            program_shared_secret=normal_result.alice_shared_secret,
        )
        if normal_result.success and ver.matches_program:
            st.success("STATUS: SUCCESS — Both participants generated the same shared secret (independently verified).")
        else:
            st.error("STATUS: FAILURE — Shared secrets do not match.")

        st.markdown("#### Communication Log")
        st.code("\n".join(normal_result.transcript), language="text")
    except DHParameterError as exc:
        st.error(f"Parameter Error: {exc}")

with tab2:
    st.subheader("Module 2: Man-in-the-Middle (MITM) Attack Simulation")
    st.write("Eve intercepts Alice's and Bob's public keys, substitutes her own keys, and modifies encrypted messages in transit.")
    c1, c2 = st.columns(2)
    orig_msg = c1.text_input("Alice's Original Message", value="Transfer Rs. 5000 to Bob")
    mod_msg = c2.text_input("Eve's Modified Message", value="Transfer Rs. 50000 to Eve")

    try:
        mitm_result = run_mitm_attack(
            p=p_val,
            g=g_val,
            alice_private=int(alice_priv) if alice_priv is not None else None,
            bob_private=int(bob_priv) if bob_priv is not None else None,
            eve_private_for_alice=int(eve_priv_a) if eve_priv_a is not None else None,
            eve_private_for_bob=int(eve_priv_b) if eve_priv_b is not None else None,
            original_message=orig_msg,
            modified_message=mod_msg,
        )
        m1, m2 = st.columns(2)
        m1.metric("Alice <-> Eve Secret (K_AE)", str(mitm_result.alice_eve_secret)[:24])
        m2.metric("Bob <-> Eve Secret (K_EB)", str(mitm_result.bob_eve_secret)[:24])

        st.warning(
            f"**ATTACK SUCCESSFUL:** Alice sent `{mitm_result.original_message}`, "
            f"Eve intercepted and replaced it, and Bob received `{mitm_result.bob_received_message}`!"
        )
        st.markdown("#### Attack Communication Log")
        st.code("\n".join(mitm_result.transcript), language="text")
    except DHParameterError as exc:
        st.error(f"Parameter Error: {exc}")

with tab3:
    st.subheader("Module 3: Authenticated Diffie-Hellman (RSA-PSS + SHA-256)")
    st.write("Digital signatures bind each Diffie-Hellman public key to the sender's identity, preventing silent substitution.")

    tamper_choice = st.radio(
        "Select Security Scenario",
        [
            "Valid Exchange (No Attack)",
            "Attack: Eve Modifies Alice's Public Key",
            "Attack: Eve Corrupts Digital Signature",
            "Attack: Wrong Verification Public Key",
        ],
        horizontal=True,
    )
    tamper_map = {
        "Valid Exchange (No Attack)": None,
        "Attack: Eve Modifies Alice's Public Key": "public_key",
        "Attack: Eve Corrupts Digital Signature": "signature",
        "Attack: Wrong Verification Public Key": "wrong_key",
    }
    auth_msg = st.text_input("Protected Message (AES-256-GCM)", value="Transfer Rs. 5000 to Bob", key="auth_msg")

    try:
        auth_result = run_authenticated_dh(
            p=p_val,
            g=g_val,
            alice_private=int(alice_priv) if alice_priv is not None else None,
            bob_private=int(bob_priv) if bob_priv is not None else None,
            tamper_mode=tamper_map[tamper_choice],
            message=auth_msg,
        )
        if auth_result.tamper_detected:
            st.error("STATUS: ATTACK PREVENTED — Invalid digital signature detected! Exchange aborted.")
        else:
            st.success(
                f"STATUS: SUCCESS — Both signatures valid. Shared secret established and AES-GCM message "
                f"verified: `{auth_result.secure_message_received}`"
            )
        st.markdown("#### Authenticated Communication Log")
        st.code("\n".join(auth_result.transcript), language="text")
    except DHParameterError as exc:
        st.error(f"Parameter Error: {exc}")

with tab4:
    st.subheader("Protocol Transcript & Security Comparison")
    if normal_result and mitm_result and auth_result:
        rows = compare_protocol_transcripts(
            normal_result.transcript, mitm_result.transcript, auth_result.transcript
        )
        st.table(rows)

        col_a, col_b, col_c = st.columns(3)
        with col_a:
            st.markdown("**Normal DH Transcript**")
            st.code("\n".join(normal_result.transcript), language="text")
        with col_b:
            st.markdown("**MITM Attack Transcript**")
            st.code("\n".join(mitm_result.transcript), language="text")
        with col_c:
            st.markdown("**Authenticated DH Transcript**")
            st.code("\n".join(auth_result.transcript), language="text")
