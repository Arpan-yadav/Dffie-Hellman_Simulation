# Project Report: Diffie-Hellman Key Exchange and Man-in-the-Middle Simulation (Activity 15)

**Subject:** Cryptography and Network Security  
**Activity:** Activity 15 — Diffie-Hellman Key Exchange and Man-in-the-Middle Simulation  

---

## 1. Introduction and Objectives

The Diffie-Hellman (DH) key exchange protocol allows two parties (Alice and Bob) to establish a shared cryptographic secret over an untrusted public network without having a pre-shared secret key. While basic Diffie-Hellman protects against *passive* eavesdropping under the Discrete Logarithm Problem (DLP) assumption, it does **not** authenticate the identities of the communicating parties. Consequently, an *active* attacker (Eve) can perform a Man-in-the-Middle (MITM) attack by intercepting and substituting public keys.

### Objectives
1. Simulate **Normal Diffie-Hellman** key agreement between Alice and Bob and verify the mathematics independently.
2. Demonstrate an active **Man-in-the-Middle (MITM) attack** where Eve establishes two separate shared secrets (`K_AE` and `K_EB`) and silently decrypts, modifies, and re-encrypts messages.
3. Implement an **Authenticated Diffie-Hellman** correction using **RSA-PSS + SHA-256** digital signatures (plus an optional **AES-256-GCM** encrypted messaging extension) to detect and reject key substitution.
4. Compare normal, attacked, and authenticated protocol transcripts and validate all behaviors with automated tests (`TC01–TC10`).

---

## 2. Design and Implementation

### Architecture Diagram

```mermaid
flowchart LR
    A["Alice (a, A = g^a mod p, RSA Priv/Pub)"]
    E["Eve (MITM Attacker: e1, e2, E_A, E_B)"]
    B["Bob (b, B = g^b mod p, RSA Priv/Pub)"]

    A -- "1. Normal: A" --> B
    B -- "2. Normal: B" --> A

    A -- "MITM: A intercepted" --> E
    E -- "MITM: E_B substituted" --> B
    B -- "MITM: B intercepted" --> E
    E -- "MITM: E_A substituted" --> A

    A -- "Auth: (A, nonce_A, Sig_A)" --> B
    B -- "Auth: (B, nonce_B, Sig_B)" --> A
```

### Core Modules
- **`modules/diffie_hellman.py`**: Validates prime `p` (Miller-Rabin primality test), generator `g` (`1 < g < p`), private keys (`2 <= key <= p - 2`), and peer public keys (`2 <= pub <= p - 2`, rejecting degenerate values `0`, `1`, `p - 1`, `>= p`). Supports both educational parameters (`p = 23, g = 5`) and the RFC 3526 2048-bit MODP group.
- **`modules/mitm_attack.py`**: Simulates Eve intercepting `A` and `B`, substituting forged keys `E_B` and `E_A`, computing `K_AE` and `K_EB`, and using `security/symmetric.py` (AES-256-GCM) to decrypt `"Transfer Rs. 5000 to Bob"`, alter it to `"Transfer Rs. 50000 to Eve"`, and re-encrypt it for Bob.
- **`security/digital_signatures.py` & `modules/authenticated_dh.py`**: Binds `(p, g, sender, receiver, dh_public_key, nonce)` into a canonical payload hashed with SHA-256 and signed with RSA-2048 PSS. Any tampering with the public key, signature, or verification key causes immediate rejection before any shared secret is computed.
- **`interface/dashboard.py` & `main.py`**: Provides both a CLI runner and a 4-tab Streamlit dashboard with live communication logs and transcript comparison.

---

## 3. Results & Independent Mathematical Verification

### Manually Worked Example (`p = 23, g = 5, a = 6, b = 15`)
1. Alice's public key: $A = 5^6 \bmod 23 = 15625 \bmod 23 = 8$
2. Bob's public key: $B = 5^{15} \bmod 23 = 19$
3. Alice's shared secret: $K_A = B^a \bmod p = 19^6 \bmod 23 = 2$
4. Bob's shared secret: $K_B = A^b \bmod p = 8^{15} \bmod 23 = 2$

### Observed Program Output (`python main.py`)
- **Normal DH:** `A = 8`, `B = 19`, `K_A = 2`, `K_B = 2` — `Verification Match: True`.
- **MITM Attack:** Eve substitutes `E_B = 21` (`e2 = 13`) and `E_A = 17` (`e1 = 7`), establishing `K_AE = 12` and `K_EB = 7`. Bob receives `"Transfer Rs. 50000 to Eve"` instead of `"Transfer Rs. 5000 to Bob"`.
- **Authenticated DH (Valid):** Both RSA-PSS signatures verify as `VALID`; `K_A = K_B = 2`; AES-GCM message `"Transfer Rs. 5000 to Bob"` is verified intact.
- **Authenticated DH (Tampered Public Key):** `ALICE SIGNATURE: INVALID`; `WARNING: PUBLIC KEY OR SIGNATURE MODIFICATION DETECTED!`; `STATUS: ATTACK PREVENTED`.

---

## 4. Security Analysis

- **Discrete Logarithm Assumption:** An eavesdropper observing `p`, `g`, `A = g^a mod p`, and `B = g^b mod p` cannot feasibly recover `a` or `b` when `p` is sufficiently large (e.g., 2048-bit RFC 3526). Educational parameters (`p = 23`) are strictly for demonstration.
- **Why Basic DH Fails Against MITM:** Basic DH has no identity binding; Alice cannot tell whether `B` came from Bob or Eve.
- **How Digital Signatures Solve MITM:** Signing `(p, g, sender, receiver, dh_public_key, nonce)` with RSA-PSS binds the ephemeral DH key to a trusted identity and prevents replay/substitution.

---

## 5. Conclusion

The simulation successfully demonstrates key agreement over an insecure channel, proves the practical danger of unauthenticated Diffie-Hellman under an active MITM attack, and validates that digital signatures (RSA-PSS + SHA-256) prevent silent key substitution.

---

## 6. Answers to Compulsory Project Design Questions (Page 9)

1. **Exact problem & security properties required:** Establishing a shared secret key over an insecure public channel while preventing active key-substitution attacks. Required properties: **Key Agreement / Confidentiality** (via DH + AES-GCM), **Authentication** (via RSA-PSS signatures), and **Integrity** (via SHA-256 + AES-GCM).
2. **Cryptographic algorithms/primitives used & suitability:** Diffie-Hellman modular exponentiation for ephemeral key agreement; RSA-2048 with PSS padding and SHA-256 for handshake authentication; AES-256-GCM (with SHA-256 key derivation) for authenticated message encryption.
3. **Keys, parameters, random values, nonces:** Public prime `p` and generator `g`; ephemeral private exponents `a, b` generated via `secrets.randbelow` in `[2, p - 2]`; RSA-2048 signing key pairs; 128-bit random handshake nonces (`os.urandom(16)`) for freshness; 96-bit AES-GCM nonces (`os.urandom(12)`).
4. **Major components & data flow:** Shown in the Architecture Diagram and Section 2 above (`diffie_hellman.py` -> `mitm_attack.py` -> `authenticated_dh.py` -> `dashboard.py` / `main.py`).
5. **Correctness verification:** `security/verification.py` independently recomputes `g^a mod p`, `g^b mod p`, and `B^a mod p == A^b mod p` and compares against program output (`p=23, g=5, a=6, b=15 -> A=8, B=19, K=2`).
6. **Test cases executed (`TC01–TC10`):**

| ID | Scenario | Expected Result | Actual Result |
|----|----------|-----------------|---------------|
| TC01 | Normal DH (`p=23, g=5, a=6, b=15`) | `A=8, B=19, K=2` | Passed |
| TC02 | Medium (`p=353`) & 2048-bit RFC 3526 | Matching shared secrets | Passed |
| TC03 | MITM public-key interception | Two separate secrets (`K_AE`, `K_EB`) | Passed |
| TC04 | MITM message modification | Modified message reaches Bob | Passed |
| TC05 | Valid RSA-PSS digital signatures | Signatures valid; AES-GCM verified | Passed |
| TC06 | Modified DH public key | Signature invalid; exchange aborted | Passed |
| TC07 | Wrong verification public key | Authentication fails; aborted | Passed |
| TC08 | Corrupted signature bytes | Signature invalid; aborted | Passed |
| TC09 | Invalid `p`, `g`, or degenerate public key (`0, 1, p-1, >=p`) | `DHParameterError` raised | Passed |
| TC10 | Repeated normal exchanges (10 runs) | All runs agree on shared secret | Passed |

7. **Relevant attacks & coverage:** Passive eavesdropping (prevented for large `p`), active MITM key substitution (prevented & detected by RSA-PSS), replay of handshake messages (mitigated by random handshake nonces), small-subgroup/degenerate key injection (prevented by `validate_public_key`). Not addressed: CA/PKI certificate revocation (CRL/OCSP), which is out of scope for local pre-trusted keys.
8. **Alternative cryptographic solution:** **ECDH (Elliptic Curve Diffie-Hellman) + ECDSA**. Offers equivalent 128-bit security with much smaller keys (256-bit vs 2048-bit), faster computation, and lower bandwidth, at the cost of slightly higher elliptic-curve implementation complexity.
9. **AI tools usage & verification:** AI assistance was used to scaffold the modular Python architecture, Streamlit dashboard, and `pytest` test cases. Every output was independently verified by running the mathematical hand-calculation (`p=23, g=5`), executing `python main.py` and `pytest tests/test_cases.py -v`, and fixing edge cases caught during testing (such as parameter validation and avoiding `e2=11` producing degenerate `p-1=22`).
10. **Group member contributions, learnings & future improvements:**
    - **Member 1:** Diffie-Hellman mathematical core & parameter validation (`modules/diffie_hellman.py`).
    - **Member 2:** MITM interception & message modification simulation (`modules/mitm_attack.py`).
    - **Member 3:** RSA-PSS digital signatures, verification & AES-GCM (`security/` & `modules/authenticated_dh.py`).
    - **Member 4:** Streamlit dashboard, CLI integration, testing & report (`interface/dashboard.py`, `main.py`, `tests/`).
    - **Learnings:** Deepened understanding of why unauthenticated key agreement is vulnerable to MITM and how digital signatures bind identity to ephemeral keys.
    - **Future Improvements:** Add X.509 certificate chain validation via a local Mini-CA and real TCP socket communication between separate processes.
