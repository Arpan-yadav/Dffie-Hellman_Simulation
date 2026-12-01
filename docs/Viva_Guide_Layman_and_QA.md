# Layman Explanation, Presentation Guide & Viva Q&A (Activity 15)

**Project:** Diffie-Hellman Key Exchange & Man-in-the-Middle (MITM) Simulation  
**Live App:** https://dffie-hellman-simulation.vercel.app  
**Live API:** https://dffie-hellman-simulation.onrender.com/api/health  

---

## 1. The Whole Project in Plain English (Layman Explanation + Examples)

Imagine **Alice** and **Bob** are sitting across a crowded classroom and want to agree on a **secret locker combination** so they can send locked notes to each other. The catch: **everyone in the room (including a hacker named Eve)** can hear everything they say out loud!

Our project tells this story in **3 acts** (which match the 3 simulation modules and tabs in our app):

### Act 1: Normal Diffie-Hellman — *The Paint Mixing Trick* (Tab 1)
- **Real-life analogy:**
  1. Alice and Bob publicly agree on a common starting paint color: **Yellow** (public parameters `p = 23, g = 5`). Everyone in the room sees Yellow.
  2. Alice secretly picks her private color (**Red**, `a = 6`) and never tells anyone. Bob secretly picks his private color (**Blue**, `b = 15`) and never tells anyone.
  3. Alice mixes Yellow + Red → **Orange** (`A = 5^6 mod 23 = 8`) and shouts "Orange!" across the room.
  4. Bob mixes Yellow + Blue → **Green** (`B = 5^15 mod 23 = 19`) and shouts "Green!" across the room.
  5. Now Alice takes Bob's **Green** and mixes in her secret **Red** (`19^6 mod 23 = 2`). Bob takes Alice's **Orange** and mixes in his secret **Blue** (`8^15 mod 23 = 2`).
  6. Both end up with the **exact same secret Brown (`K = 2`)**!
- **Why Eve loses here (if Eve only listens):** Eve heard Yellow, Orange (`8`), and Green (`19`), just like in real life it's super easy to mix paint, **but almost impossible to "un-mix" Orange back into Yellow + Red** (that one-way math trapdoor is the **Discrete Logarithm Problem**).

### Act 2: Man-in-the-Middle (MITM) Attack — *The Fake Postman* (Tab 2)
- **The hidden flaw:** Basic Diffie-Hellman has **no ID card check**. Alice never verified that "Green (`19`)" actually came from Bob!
- **What Eve does in our simulation:**
  1. Alice sends her public key `A = 8` toward Bob. **Eve intercepts it** and stops it from reaching Bob. Instead, Eve makes her own fake key (`E_B = 21` using secret `e2 = 13`) and hands it to Bob pretending to be Alice!
  2. Bob sends his public key `B = 19` toward Alice. **Eve intercepts it** too and sends Alice a different fake key (`E_A = 17` using secret `e1 = 7`) pretending to be Bob!
  3. Now Alice and Eve share secret **`K_AE = 12`**, while Bob and Eve share a completely different secret **`K_EB = 7`**. Neither Alice nor Bob knows Eve is in the middle!
  4. **Real financial impact shown in Tab 2:**
     - Alice encrypts `"Transfer Rs. 5000 to Bob"` using her key (`K_AE = 12`).
     - Eve decrypts it using `K_AE = 12`, changes the text to **`"Transfer Rs. 50000 to Eve"`**, re-encrypts it using `K_EB = 7`, and forwards it to Bob.
     - Bob decrypts it cleanly and thinks Alice genuinely sent `"Transfer Rs. 50000 to Eve"`!

### Act 3: Authenticated Diffie-Hellman — *Signed Passport / Wax Seal* (Tab 3)
- **How we fix it:** Every time Alice or Bob sends a Diffie-Hellman key, they attach a **Digital Signature** (like an unforgeable wax seal/passport stamp made with their **RSA-2048 Private Key** over a **SHA-256 fingerprint** of the message + a random **nonce**).
- **What happens when Eve tries to cheat:**
  - **Valid Exchange:** Bob checks Alice's signature using Alice's trusted public key → **VALID**. Alice checks Bob's signature → **VALID**. Both compute `K = 2` and verify an **AES-256-GCM** encrypted message `"Transfer Rs. 5000 to Bob"`.
  - **Tamper Alice's Public Key / Corrupt Signature / Wrong Key:** Even if Eve changes a single digit of `A` or flips 1 bit in the signature, Bob's RSA-PSS check immediately flags **`INVALID`** and **aborts the connection** before any secret key is ever created (`STATUS: ATTACK PREVENTED`).

---

## 2. How to Present in 5–7 Minutes (4-Member Plan)

Open two browser tabs before starting:
1. Your live deployed app: `https://dffie-hellman-simulation.vercel.app` (warm it up 30 seconds before presenting so Render is awake!).
2. Your architecture/report diagram (`report/Project_Report.md` or PPT slides).

### Minute-by-Minute Script

- **0:00 – 1:15 | Member 1 — Problem & Tab 1 (Normal Diffie-Hellman)**
  - Explain the goal: two strangers sharing a key over a public network.
  - Use the **Paint Mixing analogy** + live **Tab 1** on screen (`p=23, g=5, a=6, b=15`).
  - Point to `A = 8`, `B = 19`, `Shared Secret = 2`, and the green **`Math Verified`** badge. Mention that switching the dropdown to `RFC 3526 (2048-bit MODP)` scales the same code to real-world security.

- **1:15 – 2:45 | Member 2 — Vulnerability & Tab 2 (MITM Attack)**
  - Ask: *"What if Eve doesn't just listen, but intercepts and replaces messages?"*
  - Click **Tab 2 (2. MITM Attack)**. Point to the 3 cards showing Alice (`K_AE = 12`), Eve (holding both), and Bob (`K_EB = 7`).
  - Point to the **Interactive AES-256-GCM Message Pipeline** at the bottom: Alice sent `"Transfer Rs. 5000 to Bob"`, Eve decrypted it, altered it to `"Transfer Rs. 50000 to Eve"`, and Bob received the forged command!

- **2:45 – 4:30 | Member 3 — Solution & Tab 3 (Authenticated Diffie-Hellman)**
  - Explain: *"Diffie-Hellman gives key agreement, NOT identity authentication. We fix it with RSA-2048 PSS Digital Signatures + SHA-256 + Nonces."*
  - Click **Tab 3 (3. Authenticated Key Exchange)**.
  - First show **Valid Exchange (No Attack)** → both signatures green (`VALID`), `K = 2`, AES-GCM message verified.
  - Then click **`Tamper Alice's Public Key`** live in front of the faculty → show the red **`ATTACK PREVENTED`** banner and `INVALID` badge!

- **4:30 – 6:00 | Member 4 — Comparison, Testing & Conclusion (Tab 4 + Tests)**
  - Click **Tab 4 (4. Transcript & Comparison)**. Walk down the comparison table (`Normal` vs `MITM` vs `Authenticated`) and show the 3 side-by-side transcripts.
  - Mention **10/10 automated `pytest` test cases (`TC01–TC10`)** passing, independent manual verification, and real full-stack deployment (FastAPI on Render + React/TypeScript on Vercel).

---

## 3. Possible Viva Questionnaire & Ready Answers

### Concept & Math Questions
1. **Q: What problem does Diffie-Hellman solve, and does it encrypt messages by itself?**
   - **A:** Diffie-Hellman is a **key-agreement protocol**, not an encryption cipher. It lets two parties agree on a shared secret number (`K`) over an insecure channel. We then hash `K` with SHA-256 to derive a 256-bit **AES-GCM** key to encrypt actual messages.
2. **Q: Why can't Eve just compute `a` from `A = g^a mod p`?**
   - **A:** Because reversing modular exponentiation to find the exponent `a` is the **Discrete Logarithm Problem (DLP)**. With `p = 23` (our educational example) it's trivial to brute-force, which is why we also include the **2048-bit RFC 3526** prime where brute-forcing `a` is computationally infeasible.
3. **Q: Walk me through `p = 23, g = 5, a = 6, b = 15` on paper.**
   - **A:** $A = 5^6 \bmod 23 = 15625 \bmod 23 = 8$. $B = 5^{15} \bmod 23 = 19$. Alice computes $K_A = 19^6 \bmod 23 = 2$. Bob computes $K_B = 8^{15} \bmod 23 = 2$. Both match (`2`).
4. **Q: Why did your code reject public keys `0`, `1`, and `p - 1` (like `22` when `p = 23`)?**
   - **A:** Those are **degenerate / small-subgroup keys**. For example, $1^a \bmod p = 1$ always, and $(p - 1)^a \bmod p$ can only ever be `1` or `p - 1` (order 2). An attacker injecting `1` or `p - 1` could force a predictable shared secret, so `validate_public_key` enforces `2 <= pub_key <= p - 2`.

### MITM & Security Questions
5. **Q: Why does basic Diffie-Hellman fail against a MITM attack?**
   - **A:** Because basic DH does **not authenticate the sender** of `A` or `B`. Neither Alice nor Bob knows whether the incoming public key actually came from the other person or from Eve.
6. **Q: In the MITM attack, do Alice and Bob end up with the same shared secret?**
   - **A:** **No!** Alice shares `K_AE` (`12`) with Eve, and Bob shares `K_EB` (`7`) with Eve. Eve sits in the middle translating between the two keys.
7. **Q: Why did you sign the handshake with RSA-PSS instead of encrypting the DH keys with RSA?**
   - **A:** Signing provides **authentication and integrity** (proving who sent the public key and that it wasn't altered), while keeping **forward secrecy** via ephemeral DH keys. If you used static RSA key transport without ephemeral DH, compromising the long-term RSA private key later would expose all past recorded traffic.
8. **Q: Why do you include a random `nonce` inside the signed payload (`DH-AUTH-V1|p=...|g=...|from=...|to=...|pub=...|nonce=...`)?**
   - **A:** For **replay protection** and freshness — without a fresh nonce, an attacker could replay an old signed handshake message from a previous session. Including `p`, `g`, `from`, and `to` also prevents parameter-downgrade and identity-misbinding attacks.
9. **Q: What happens if Eve modifies just 1 character of `A` OR corrupts the signature OR Bob uses the wrong public key?**
   - **A:** All three are caught by `verify_signature()` using RSA-PSS + SHA-256 (`InvalidSignature` exception), returning `VALID = False` and aborting the handshake before any shared secret is computed.
10. **Q: What is the difference between a hash (SHA-256) and a digital signature (RSA-PSS)?**
    - **A:** A hash only detects accidental changes—anyone can recompute SHA-256 on a fake key (`E_B`). A digital signature encrypts/binds that hash with the sender's **private key**, so only the legitimate key holder could have produced it.

### Implementation, Testing & Alternative Questions
11. **Q: How did you independently verify your program's output?**
    - **A:** We wrote `independent_dh_verify()` in `security/verification.py` and verified `p=23, g=5, a=6, b=15` by hand (`A=8, B=19, K=2`). We also built 10 automated `pytest` cases (`TC01–TC10`) covering normal, random, 2048-bit, MITM, tamper, invalid-parameter, and repeated runs.
12. **Q: Why did you use AES-256-GCM as an extension?**
    - **A:** To prove the practical consequence of DH and MITM: once a shared secret is agreed, AES-GCM uses a SHA-256-derived key to provide both **confidentiality and authenticated integrity** on real text messages (`"Transfer Rs. 5000 to Bob"`).
13. **Q: What alternative cryptographic approach could replace classic MODP DH + RSA?**
    - **A:** **ECDH (Elliptic Curve Diffie-Hellman) + ECDSA** (e.g., Curve25519 / P-256). It gives the same ~128-bit security level as 2048–3072-bit DH/RSA using much smaller **256-bit keys**, which is faster and saves bandwidth (this is what modern TLS 1.3 uses).
14. **Q: What is NOT solved by your current authenticated prototype if deployed on the open internet?**
    - **A:** In our simulation, Alice and Bob pre-trust each other's RSA public keys locally. On the real internet, you need a **Public Key Infrastructure (PKI) / Certificate Authority (X.509 certificates)** plus certificate revocation (CRL/OCSP) to distribute and revoke those public keys at scale.
15. **Q: How was work divided among your 4 group members?**
    - **A:** Member 1 built normal DH & validation (`modules/diffie_hellman.py`); Member 2 built the MITM simulation (`modules/mitm_attack.py`); Member 3 built RSA-PSS signatures, AES-GCM & verification (`security/`, `modules/authenticated_dh.py`); Member 4 built the FastAPI + TypeScript/React dashboard, `pytest` suite (`TC01–TC10`), deployment, and final report.
