# Presentation Outline (5–7 Minutes)
**Title:** Diffie-Hellman Key Exchange & Man-in-the-Middle Simulation (Activity 15)

1. **Slide 1 — Title & Team Introduction (30 sec)**
   - Project title, subject (Cryptography & Network Security), Activity 15, and 4 member roles.
2. **Slide 2 — Problem Statement & Objectives (45 sec)**
   - How two parties agree on a secret over an untrusted network, why basic DH is vulnerable to active MITM, and how digital signatures solve it.
3. **Slide 3 — Diffie-Hellman Mathematics & Worked Example (1 min)**
   - `p = 23, g = 5, a = 6, b = 15` → `A = 8, B = 19, K_A = K_B = 2`.
   - Discrete Logarithm Problem (DLP) security basis.
4. **Slide 4 — Man-in-the-Middle (MITM) Attack Flow (1 min)**
   - Eve intercepts `A` and `B`, substitutes `E_B` and `E_A`, establishes `K_AE` and `K_EB`.
   - Live example: `"Transfer Rs. 5000 to Bob"` altered to `"Transfer Rs. 50000 to Eve"`.
5. **Slide 5 — Authenticated Diffie-Hellman Solution (1 min)**
   - RSA-2048 PSS + SHA-256 signatures over `(p, g, sender, receiver, pub_key, nonce)`.
   - Optional AES-256-GCM encrypted communication once authenticated.
6. **Slide 6 — System Architecture & Live Demo (1.5 min)**
   - Show CLI (`python main.py`) and 4-tab Streamlit dashboard (`streamlit run interface/dashboard.py`).
7. **Slide 7 — Testing & Verification (`TC01–TC10`) (45 sec)**
   - Summary of 10 automated `pytest` cases (all passing) + independent math check.
8. **Slide 8 — Security Analysis, ECDH Comparison & Conclusion (30 sec)**
   - Key takeaways and comparison with ECDH + ECDSA.
