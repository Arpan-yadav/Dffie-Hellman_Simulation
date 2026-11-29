# Demo Video Script (Activity 15)

1. **CLI Demonstration (`python main.py`)**
   - Show Normal Diffie-Hellman output (`A=8, B=19, K=2`) and Independent Mathematical Verification (`Verification Match: True`).
   - Show MITM Attack output where Eve intercepts `A` and `B`, establishes `K_AE=12` and `K_EB=7`, and changes `"Transfer Rs. 5000 to Bob"` to `"Transfer Rs. 50000 to Eve"`.
   - Show Authenticated Diffie-Hellman (Valid) and Security Test (Tampered Public Key -> `STATUS: ATTACK PREVENTED`).
2. **Automated Test Verification (`python -m pytest tests/test_cases.py -v`)**
   - Show all 10 test cases (`TC01–TC10`) passing.
3. **Interactive Streamlit Dashboard (`streamlit run interface/dashboard.py`)**
   - Walk through Tab 1 (Normal Key Exchange), Tab 2 (MITM Attack), Tab 3 (Secure Key Exchange with tamper toggle), and Tab 4 (Protocol Transcript Comparison).
