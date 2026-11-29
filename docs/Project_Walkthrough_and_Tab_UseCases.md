# Complete Project Walkthrough & Tab Use-Case Guide

**Project:** Activity 15 — Diffie-Hellman Key Exchange and Man-in-the-Middle (MITM) Simulation  
**Stack:** Python 3 (Cryptography Engine + FastAPI + Pytest) + TypeScript / React / Tailwind CSS (Stitch UI Dashboard)

---

## 1. System Architecture: How Everything Connects

The project is split into four clean layers:

```text
[ TypeScript + React UI (frontend/) ]  ── HTTP/JSON (Vite proxy /api) ──▶  [ FastAPI Server (api/server.py) ]
                                                                                    │
                                                                                    ▼
                                                            [ Core Crypto Modules (modules/ & security/) ]
                                                                                    │
                                                                                    ▼
                                                            [ CLI Runner (main.py) & Pytest Suite (tests/) ]
```

1. **Cryptographic Engine (`modules/` & `security/`):** Pure Python implementation of Diffie-Hellman key agreement, MITM key substitution, RSA-PSS digital signatures, SHA-256 hashing, AES-256-GCM symmetric encryption, and independent mathematical verification.
2. **REST API (`api/server.py`):** Exposes the Python engine over HTTP (`GET /api/health`, `POST /api/simulate`) with CORS enabled and large-integer safe formatting for TypeScript.
3. **TypeScript Dashboard (`frontend/src/`):** Implements your Google Stitch dark-slate cybersecurity UI with a global Parameter Toolbar and 4 specialized tabs.
4. **Verification & Deliverables (`tests/`, `main.py`, `report/`, `presentation/`, `demo/`):** Automated `pytest` suite (`TC01–TC10`), CLI demo runner, full project report (with all 10 compulsory design questions), presentation outline, and demo script.

---

## 2. File-by-File Breakdown & How Each Module Works

### A. Core Cryptographic Modules (`modules/`)

1. **`modules/diffie_hellman.py`**
   - **What it does:** Implements standard Diffie-Hellman key agreement and strict input validation.
   - **Key functions & classes:**
     - `is_probable_prime(n, rounds=24)`: Trial division + Miller-Rabin primality test to ensure `p` is prime.
     - `validate_parameters(p, g)`: Rejects non-integers, `p < 5`, composite `p`, and `g` outside `1 < g < p` by raising `DHParameterError`.
     - `validate_private_key(priv_key, p)` & `validate_public_key(pub_key, p)`: Enforces the safe range `[2, p - 2]`, rejecting degenerate public keys (`0`, `1`, `p - 1`, `>= p`).
     - `generate_private_key(p)`: Uses `secrets.randbelow` for cryptographically secure random private exponents.
     - `compute_public_key(g, private_key, p)` & `compute_shared_secret(peer_public_key, private_key, p)`: Computes $g^x \bmod p$ and $\text{peer\_pub}^x \bmod p$.
     - `run_normal_dh(p=23, g=5, alice_private=6, bob_private=15)`: Runs the full Alice–Bob exchange and returns a `NormalDHResult` with step-by-step `transcript` logs.
     - Includes `RFC3526_2048_P` and `RFC3526_2048_G` for real-world 2048-bit MODP group demonstrations.

2. **`modules/mitm_attack.py`**
   - **What it does:** Simulates an active Man-in-the-Middle attacker (**Eve**) sitting between Alice and Bob on an unauthenticated channel.
   - **How it works (`run_mitm_attack`):**
     1. Alice computes $A = g^a \bmod p$ and sends it to Bob. Eve intercepts $A$ and sends her forged key $E_B = g^{e_2} \bmod p$ to Bob.
     2. Bob computes $B = g^b \bmod p$ and sends it to Alice. Eve intercepts $B$ and sends her forged key $E_A = g^{e_1} \bmod p$ to Alice.
     3. Two separate secrets are created: $K_{AE} = E_A^a \bmod p = A^{e_1} \bmod p$ (known to Alice and Eve) and $K_{EB} = E_B^b \bmod p = B^{e_2} \bmod p$ (known to Bob and Eve).
     4. Alice encrypts `original_message` (`"Transfer Rs. 5000 to Bob"`) using AES-256-GCM derived from $K_{AE}$.
     5. Eve decrypts it with $K_{AE}$, alters it to `modified_message` (`"Transfer Rs. 50000 to Eve"`), re-encrypts it with $K_{EB}$, and forwards it to Bob, who decrypts it without suspecting anything.

3. **`modules/authenticated_dh.py`**
   - **What it does:** Fixes the MITM vulnerability using **RSA-2048 PSS digital signatures + SHA-256** and supports simulating 3 attack/tamper modes.
   - **How it works (`run_authenticated_dh`):**
     1. Alice and Bob hold each other's trusted RSA-2048 public verification keys.
     2. Alice generates $A$, creates a random 16-byte `nonce_a`, and builds the canonical payload:
        `DH-AUTH-V1|p={p}|g={g}|from=Alice|to=Bob|pub={A}|nonce={nonce_a}`
     3. Alice hashes and signs the payload with her RSA private key (`sign_payload`).
     4. If `tamper_mode` is set:
        - `"public_key"`: Eve replaces $A$ with a forged DH public key.
        - `"signature"`: Eve flips a byte in Alice's signature.
        - `"wrong_key"`: Bob verifies using Eve's public key instead of Alice's trusted key.
     5. Bob verifies Alice's signature (`verify_signature`). If `INVALID`, the handshake immediately aborts (`tamper_detected = True`, shared secrets remain `None`).
     6. If `VALID`, Bob signs his own `(B, nonce_b)` payload, Alice verifies it, both compute the identical shared secret $K$, and they verify an AES-256-GCM encrypted message round-trip.

---

### B. Security & Verification Utilities (`security/`)

1. **`security/digital_signatures.py`**
   - `generate_signing_keypair(owner, key_size=2048)`: Generates RSA-2048 key pairs.
   - `build_handshake_payload(...)`: Canonical string binding parameters, identities, DH public key, and replay-protection nonce.
   - `sign_payload(...)` & `verify_signature(...)`: Uses RSA-PSS with `MGF1(SHA256)` and `PSS.MAX_LENGTH` salt.

2. **`security/symmetric.py`**
   - `derive_aes_key(shared_secret)`: Derives a 256-bit AES key from the integer DH secret using SHA-256.
   - `encrypt_message(...)` & `decrypt_message(...)`: Uses `AESGCM` with a fresh 96-bit (`os.urandom(12)`) nonce per message.

3. **`security/verification.py`**
   - `independent_dh_verify(...)`: Independently recomputes $g^a \bmod p$, $g^b \bmod p$, $B^a \bmod p$, and $A^b \bmod p$ and confirms they match the program's output.
   - `compare_protocol_transcripts(...)`: Produces the structured comparison table across Normal DH, MITM Attack, and Authenticated DH.

---

### C. FastAPI Backend (`api/server.py`)

- **`GET /api/health`:** Returns `{"status": "ok", "activity": 15, "tests_verified": "10/10"}`.
- **`POST /api/simulate`:** Accepts `SimulationRequest` (`preset`, `randomize`, `alice_private`, `bob_private`, `eve_private_for_alice`, `eve_private_for_bob`, `original_message`, `modified_message`, `tamper_mode`), runs all three protocol modules + independent verification, and returns a single JSON response (`parameters`, `normal`, `mitm`, `authenticated`, `comparison`).
- **Large Integer Handling:** `_fmt_int()` formats huge 2048-bit integers as strings (`prefix...suffix (2048 bits)`) so JavaScript/TypeScript never loses numeric precision.

---

### D. TypeScript + React Frontend (`frontend/src/`)

- **`src/types/simulation.ts`:** Strict TypeScript interfaces (`SimulationRequest`, `SimulationResponse`, `NormalDHData`, `MITMData`, `AuthenticatedDHData`, `ComparisonRow`).
- **`src/services/api.ts`:** Typed `runSimulation()` `fetch` wrapper calling `/api/simulate` (proxied to `http://127.0.0.1:8000` by `vite.config.ts`).
- **`src/App.tsx`:** Renders the top header, global **Parameter Toolbar** (`Parameter Preset`, `a`, `b`, `e1`, `e2`, `Random: ON/OFF`, `Run`), 4-tab switcher, and error banner.
- **`src/components/TranscriptBox.tsx`:** Collapsible, line-numbered monospace terminal log viewer reused across tabs.

---

## 3. Detailed Use Cases for Every Dashboard Tab

### Global Parameter Toolbar (Applies to All Tabs)
- **Controls:**
  - `Parameter Preset`:
    - `Educational (p = 23, g = 5)` — matches the manual calculation in the assignment report ($A=8, B=19, K=2$).
    - `Medium Prime (p = 353, g = 3)` — larger numbers for testing varied exponents.
    - `RFC 3526 (2048-bit MODP)` — real-world 2048-bit prime group with automatic random private keys.
  - `Alice (a)`, `Bob (b)`, `Eve→Alice (e1)`, `Eve→Bob (e2)`: Custom private exponents.
  - `Random: ON/OFF` + `Run`: Generates fresh random private keys or executes with current values.

---

### Tab 1: Normal Key Exchange (`NormalTab.tsx`)
- **Purpose:** Demonstrate that Alice and Bob can agree on the exact same secret over a public channel without ever transmitting the secret itself.
- **What is displayed:**
  1. **3 KPI Cards:** Alice's Public Key ($A$), Bob's Public Key ($B$), and Shared Secret ($K_A = K_B$) with a green **Math Verified** badge (`independent_dh_verify`).
  2. **Key Agreement Flow Diagram:** Visualizes Alice, the *Insecure Public Channel* ($A \rightarrow$, $\leftarrow B$), and Bob, noting that a passive eavesdropper cannot compute $K$.
  3. **Normal Diffie-Hellman Protocol Log:** Collapsible step-by-step trace.
- **Use Cases:**
  - **UC-1.1 (Manual Math Verification in Viva):** Keep `Educational (p=23, g=5)`, `a=6, b=15` to show $A=8, B=19, K=2$ matching hand calculations.
  - **UC-1.2 (Real-World Parameter Demo):** Switch to `RFC 3526 (2048-bit MODP)` to prove the same code scales to production-sized 2048-bit primes.

---

### Tab 2: MITM Attack (`MitmTab.tsx`)
- **Purpose:** Prove that unauthenticated Diffie-Hellman is vulnerable to an *active* attacker who intercepts and replaces public keys.
- **What is displayed:**
  1. **Red Alert Banner:** `STATUS: ATTACK SUCCESSFUL — Communication Compromised`.
  2. **3-Actor Interception Cards:** Shows Alice ($K_{AE}$), Eve (holding both $K_{AE}$ and $K_{EB}$), and Bob ($K_{EB}$).
  3. **Interactive AES-256-GCM Message Interception & Modification Panel:** Editable inputs for `Alice's Original Message` and `Eve's Modified Message`, plus a 3-stage pipeline showing real AES-GCM ciphertext hex before and after Eve's tampering.
  4. **MITM Attack Protocol Log:** Collapsible trace of every interception and re-encryption step.
- **Use Cases:**
  - **UC-2.1 (Split-Key Demonstration):** Show how $K_{AE} = 12$ and $K_{EB} = 7$ are completely different secrets, yet both Alice and Bob think they share a key with each other.
  - **UC-2.2 (Live Financial Tampering Demo):** Edit Alice's message (`"Transfer Rs. 5000 to Bob"`) and Eve's forged message (`"Transfer Rs. 50000 to Eve"`), click **Simulate Tampered Transfer**, and show Bob decrypting the altered instruction.

---

### Tab 3: Authenticated Key Exchange (`AuthenticatedTab.tsx`)
- **Purpose:** Demonstrate how **RSA-PSS + SHA-256 digital signatures** defeat MITM key-substitution attacks.
- **What is displayed:**
  1. **Security Scenario Pills:**
     - `Valid Exchange (No Attack)`
     - `Tamper Alice's Public Key`
     - `Corrupt Digital Signature`
     - `Wrong Verification Key`
  2. **Outcome Banner:** Green `ATTACK PREVENTED` / `SUCCESS` banner, showing either the verified AES-256-GCM protected message or an immediate abort notice.
  3. **Signature Verification Cards:** Alice Signature Check (by Bob) and Bob Signature Check (by Alice), with `VALID` / `INVALID` / `SKIPPED (ABORTED)` badges and full SHA-256 payload digests.
  4. **Authenticated Diffie-Hellman Protocol Log:** Collapsible trace.
- **Use Cases:**
  - **UC-3.1 (Legitimate Authenticated Handshake):** Select `Valid Exchange (No Attack)` to show both RSA-PSS signatures pass, $K=2$ is established, and the AES-256-GCM message arrives intact.
  - **UC-3.2 (Public Key Substitution Prevention):** Click `Tamper Alice's Public Key` to show Eve's forged key immediately triggers `INVALID` signature verification and aborts the handshake before any shared secret is computed.
  - **UC-3.3 (Signature Corruption & Untrusted Key Tests):** Click `Corrupt Digital Signature` or `Wrong Verification Key` to demonstrate integrity and identity binding.

---

### Tab 4: Transcript & Comparison (`ComparisonTab.tsx`)
- **Purpose:** Directly satisfy Activity 15's requirement to *"compare normal, attacked and authenticated protocol transcripts."*
- **What is displayed:**
  1. **Protocol Security & Behavior Comparison Matrix:** Side-by-side table comparing `Normal DH`, `MITM Attack on DH`, and `Authenticated DH (RSA-PSS + SHA-256)` across *Authentication of Public Keys*, *Shared Secrets Established*, *Eve's Visibility / Control*, and *Transcript Steps Recorded*.
  2. **3-Column Synchronized Transcript Viewer:** Full transcripts of all three runs side by side for easy viva walkthroughs and screenshots.
- **Use Cases:**
  - **UC-4.1 (Viva & Report Evidence):** Take a single screenshot or walk faculty through the exact differences between unauthenticated, compromised, and authenticated handshakes.
