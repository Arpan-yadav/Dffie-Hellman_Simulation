# Activity 15: Diffie-Hellman Key Exchange and Man-in-the-Middle Simulation

**Subject:** Cryptography and Network Security  
**Activity:** Activity 15 — Diffie-Hellman Key Exchange and Man-in-the-Middle Simulation  
**Group Size:** 4 Members  

## Project Structure

```text
crypto project/
├── main.py                        # CLI runner for all simulation modes
├── requirements.txt               # Python dependencies
├── README.md                      # Setup and execution guide
├── modules/
│   ├── diffie_hellman.py          # Module 1: Normal DH + parameter/key validation
│   ├── mitm_attack.py             # Module 2: Eve's MITM interception & modification
│   └── authenticated_dh.py        # Module 3: RSA-PSS + SHA-256 Authenticated DH
├── security/
│   ├── digital_signatures.py      # RSA-2048 PSS signing & verification
│   ├── symmetric.py               # Optional AES-256-GCM extension
│   └── verification.py            # Independent math verification & transcript comparison
├── interface/
│   └── dashboard.py               # Interactive 4-tab Streamlit dashboard
├── tests/
│   └── test_cases.py              # Automated pytest suite (TC01 - TC10)
├── report/
│   └── Project_Report.md          # Detailed report + 10 Compulsory Design Questions
├── presentation/
│   └── Presentation_Outline.md    # 5-7 minute presentation slide deck
└── demo/
    └── Demo_Script.md             # Demo video recording script
```

## Quick Start

1. **Install dependencies (if not already installed):**
   ```bash
   pip install -r requirements.txt
   ```

2. **Run the CLI simulation (Normal, MITM, Authenticated, Tamper Test, Verification):**
   ```bash
   python main.py
   ```
   Or run a specific mode:
   ```bash
   python main.py --mode normal
   python main.py --mode mitm
   python main.py --mode auth
   python main.py --mode auth-tamper
   ```

3. **Launch the TypeScript + React Dashboard (Recommended, Stitch UI):**
   In terminal 1 (FastAPI backend):
   ```bash
   python api/server.py
   ```
   In terminal 2 (TypeScript Vite frontend):
   ```bash
   cd frontend
   npm run dev
   ```
   Then open `http://localhost:5173`.

   *(Optional legacy Streamlit UI: `streamlit run interface/dashboard.py`)*

4. **Run the Automated Test Suite (TC01–TC10):**
   ```bash
   python -m pytest tests/test_cases.py -v
   ```
