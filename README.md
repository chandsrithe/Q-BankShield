# 🛡️ Q-BankShield

**Quantum-Inspired Secure Banking Framework featuring BB84 Quantum Key Distribution Simulation, AES-256-GCM Encryption, ECDH Key Exchange, ECDSA Authentication, and Interactive Security Testing.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.35%2B-FF4B4B?style=flat-square&logo=streamlit&logoColor=white)](https://streamlit.io/)
[![PennyLane](https://img.shields.io/badge/PennyLane-Quantum%20Simulation-19B394?style=flat-square)](https://pennylane.ai/)
[![Cryptography](https://img.shields.io/badge/Cryptography-AES--256--GCM%20%7C%20ECDH%20%7C%20ECDSA-0F172A?style=flat-square)](https://cryptography.io/)
[![Tests](https://img.shields.io/badge/Pytest-54%20Tests-22C55E?style=flat-square&logo=pytest&logoColor=white)](tests/)

---

## 1. Project Introduction

**Q-BankShield** is an educational and experimental cybersecurity simulation framework modeling secure online banking communications alongside quantum-channel eavesdropping analysis. Developed as an engineering capstone project at **Amrita Vishwa Vidyapeetham**, the platform combines:

1. An **independent software simulation of the BB84 Quantum Key Distribution (QKD) protocol** using PennyLane (`default.mixed` density-matrix backend) to evaluate Quantum Bit Error Rate (QBER) and eavesdropper detection.
2. A **classical banking transaction engine** implementing defense-in-depth controls: Argon2id password hashing, single-use CSPRNG Email OTP multi-factor authentication, AES-256-GCM authenticated encryption (Mode A), authenticated ephemeral ECDH NIST P-256 key agreement (Mode B), replay defense, and an interactive Security & Attack Lab.

> **Important Technical Boundary:** Q-BankShield runs **entirely in classical software simulation** (no physical quantum hardware or optical QKD links are used). In the mandatory banking workflows (**Mode A** and **Mode B**), **BB84 is not integrated into AES key generation**: Mode A uses CSPRNG symmetric keys from `LocalKeyManager`, and Mode B derives session keys from classical ECDH (NIST P-256) + HKDF-SHA256. An optional, explicitly isolated educational demonstration (`encrypt_mode_c_experimental`) illustrates how simulated BB84 bits can interface with HKDF + AES-256-GCM.

---

## 2. Problem Statement

Modern internet banking systems face two concurrent security challenges:
- **Classical Application & Network Threats:** Credential stuffing and brute-force attacks against weak password hashes, OTP replay/guessing, wire-transfer payload or metadata tampering in transit, unauthenticated Diffie-Hellman Man-in-the-Middle (MITM) key substitution, and duplicate transaction replay attacks.
- **Long-Term Quantum Threat Horizon:** Traditional asymmetric key exchange (such as RSA and NIST P-256 ECDH) relies on mathematical hardness assumptions vulnerable to Shor's algorithm on a future cryptographically relevant quantum computer, motivating study of Quantum Key Distribution (QKD) concepts such as BB84.

---

## 3. Objectives

| Objective | Implementation |
| :--- | :--- |
| **Quantum Channel Modeling** | Simulate BB84 state preparation, Eve intercept-resend attacks (`p_eve`), channel noise (`p_noise`), basis sifting, QBER estimation, and the 11% Gottesman-Lo abort gate. |
| **Pre-Shared Symmetric Banking Mode (Mode A)** | Implement hardware-accelerated AES-256-GCM with fresh 96-bit CSPRNG nonces, AAD metadata binding, and key rotation via `LocalKeyManager`. |
| **Forward-Secret Ephemeral Mode (Mode B)** | Implement ephemeral ECDH (NIST P-256) authenticated with ECDSA-SHA256 signatures, HKDF-SHA256 key derivation, and AES-256-GCM. |
| **Multi-Factor User Authentication** | Enforce Argon2id memory-hard password verification and 6-digit CSPRNG Email OTPs (300s TTL, single-use, 3-attempt limit). |
| **Tamper & Replay Defense** | Reject ciphertext bit-flipping, forged 128-bit GCM tags, altered AAD headers, and duplicate Transaction IDs via in-memory + SQLite primary-key checks. |
| **Empirical Benchmarking & Reproduction** | Reproduce the 24-scenario BB84 benchmark suite (Hwang, JKICS 2026) and execute 1,000-trial Mode A vs. Mode B cryptographic latency benchmarks. |

---

## 4. System Architecture

Q-BankShield strictly decouples its **Independent Quantum Simulation Layer** from its **Classical Banking Platform**:

```text
                      +---------------------------------------+
                      |        Q-BANKSHIELD ARCHITECTURE      |
                      +---------------------------------------+
                                          |
                +-------------------------+-------------------------+
                |                                                   |
                v                                                   v
+-------------------------------+               +---------------------------------------+
|  INDEPENDENT QUANTUM LAYER    |               |      CLASSICAL BANKING PLATFORM       |
+-------------------------------+               +---------------------------------------+
| BB84Simulator (PennyLane)     |               | 1. Auth: Argon2id + Email OTP MFA     |
| • Alice state prep (Z / X)    |               | 2. Validation & TxID Replay Guard     |
| • Eve intercept-resend (p_eve)|               | 3. Authenticated Encryption + AAD:    |
| • BitFlip / PhaseFlip noise   |               |    • Mode A: LocalKeyManager + AES-GCM|
| • Bob measurement & sifting   |               |    • Mode B: ECDH P-256 + ECDSA + HKDF|
| • 20% test-bit QBER check     |               | 4. SQLite ACID Audit Ledger           |
| • 11% Gottesman-Lo abort gate |               |                                       |
+-------------------------------+               | Optional Isolated Demo:               |
                                                | • Mode C: Simulated BB84 + HKDF + AES |
                                                +---------------------------------------+
```

### Repository Structure

```text
Q-BankShield/
├── core/
│   ├── auth/
│   │   ├── user_auth.py          # Argon2id password hashing, session tokens, registration
│   │   └── otp_manager.py        # 6-digit CSPRNG OTP, 300s TTL, SMTP + simulated inbox fallback
│   ├── crypto/
│   │   ├── key_manager.py        # LocalKeyManager (256-bit CSPRNG keys, rotation, revocation)
│   │   └── crypto_modes.py       # Mode A, Mode B (ECDH+ECDSA+HKDF), BankIdentity, Mode C demo
│   ├── quantum/
│   │   └── bb84_simulator.py     # PennyLane default.mixed BB84 simulator & QBER analyzer
│   ├── banking_db.py             # SQLite persistence (users & transactions tables)
│   └── banking_engine.py         # End-to-end transaction orchestration & attack lab helpers
├── ui/                           # Streamlit dashboard pages & styles
├── experiments/                  # Benchmark scripts & publication plots (figs 1-8)
├── docs/                         # Architecture docs, experimental analysis, diagrams & screenshots
├── data/                         # Reproducible benchmark CSV datasets
├── tests/                        # 54 automated pytest unit & integration tests
├── utils/metrics_logger.py       # Statistical aggregation utilities
├── app.py                        # Streamlit multi-page dashboard entry point
├── main.py                       # Interactive CLI demonstration
├── .env.example                  # Environment variable template (no real secrets)
└── requirements.txt              # Python dependencies
```

![Architecture Overview](docs/generated_diagrams/architecture_overview.png)

---

## 5. Technologies Used

- **Language:** Python 3.10+ (tested on Python 3.14)
- **Quantum Simulation:** PennyLane (`default.mixed` density-matrix simulator), Qiskit / Qiskit Aer (listed in `requirements.txt`), NumPy
- **Cryptography & Auth:** `cryptography` (OpenSSL backend: AES-256-GCM, ECDH `SECP256R1`, ECDSA-SHA256, HKDF-SHA256), `argon2-cffi` (Argon2id), Python `secrets` CSPRNG
- **Database & Persistence:** SQLite 3 (`core/banking_db.py`)
- **Dashboard & Visualization:** Streamlit, Pandas, Matplotlib, Seaborn
- **Testing:** Pytest (54 automated tests across auth, quantum, crypto, banking integration, and dashboard modules)

---

## 6. BB84 Quantum Key Distribution Working

Implemented in [`core/quantum/bb84_simulator.py`](core/quantum/bb84_simulator.py), `BB84Simulator` uses a single-qubit PennyLane `default.mixed` QNode:

1. **State Preparation (Alice):** Random classical bits ($0$ or $1$) are encoded in randomly chosen bases: computational $Z$ ($|0\rangle, |1\rangle$) or diagonal Hadamard $X$ ($|+\rangle, |-\rangle$).
2. **Eavesdropping & Channel Noise:**
   - With probability `interception_prob` ($p_{\text{eve}}$), Eve intercepts and measures the qubit in a random basis ($Z$ or $X$), collapsing the state and re-transmitting it to Bob.
   - Channel noise `channel_noise` ($p_{\text{noise}}$) applies `qml.BitFlip` (in $Z$ basis) or `qml.PhaseFlip` (in $X$ basis).
3. **Measurement & Basis Sifting (Bob):** Bob measures in a random basis. Alice and Bob publicly compare bases and keep only matching positions (~50% yield, $N_{\text{sifted}}$).
4. **Parameter Estimation (QBER):** 20% of sifted bits (`test_ratio = 0.20`) are disclosed and permanently discarded to compute the Quantum Bit Error Rate:
   $$\text{QBER} = \frac{\text{error\_count}}{\text{test\_bits\_count}} \times 100\%$$
5. **11% Abort Gate & Key Rate Model:** Following the Gottesman–Lo one-way post-processing threshold (`qber_threshold = 11.0%`), sessions with $\text{QBER} > 11.0\%$ abort immediately. Otherwise, theoretical extractable secret key length is bounded using the Shannon–Cascade model ($f = 1.16$, $r = \max(0, 1 - (1+f)h(\text{QBER}))$).

---

## 7. Mode A Working (Pre-Shared AES-256-GCM)

Implemented in `CryptoModes.encrypt_mode_a()` and `LocalKeyManager` ([`core/crypto/key_manager.py`](core/crypto/key_manager.py)):

1. Generates and manages 256-bit symmetric keys via `secrets.token_bytes(32)` with `ACTIVE`, `ROTATED`, and `REVOKED` lifecycle states (`LocalKeyManager.rotate_key()`, `revoke_key()`).
2. Generates a fresh **96-bit (12-byte) nonce** per transaction using `secrets.token_bytes(12)`.
3. Encrypts the serialized transaction payload and binds transaction metadata as **Associated Authenticated Data (AAD)** using AES-256-GCM, producing ciphertext and a 128-bit authentication tag.
4. Achieves sub-millisecond encryption (< 0.05 ms for typical banking payloads) when pre-shared keys are already managed between communicating banking nodes.

---

## 8. Mode B Working (Authenticated Ephemeral ECDH + AES-256-GCM)

Implemented in `CryptoModes.execute_authenticated_ecdh()` and `CryptoModes.encrypt_mode_b()` ([`core/crypto/crypto_modes.py`](core/crypto/crypto_modes.py)):

1. Sender and receiver (`BankIdentity` instances) each generate fresh ephemeral **NIST P-256 (`SECP256R1`)** key pairs.
2. Both parties sign their DER-encoded ephemeral public keys with long-term **ECDSA-SHA256** identity keys and mutually verify signatures to defeat Man-in-the-Middle (MITM) key substitution.
3. Both compute the identical 32-byte ECDH shared secret $Z$.
4. **HKDF-SHA256** derives a uniform 256-bit symmetric session key with domain-separation salt and info (`qbankshield-mode-b-ecdh-salt-v1`).
5. **AES-256-GCM** encrypts the transaction payload and authenticates AAD metadata under a fresh 96-bit nonce.

> **Quantum Caveat:** Mode B provides **forward secrecy** against classical compromise of long-term signing keys, but NIST P-256 elliptic-curve cryptography is **not post-quantum secure** (vulnerable to Shor's algorithm on a cryptographically relevant quantum computer).

---

## 9. ECDH, ECDSA, and HKDF Explanations

- **ECDH (Elliptic Curve Diffie-Hellman, NIST P-256):** Enables two parties to derive a shared secret $Z = d_A \cdot Q_B = d_B \cdot Q_A$ over an insecure channel using ephemeral key pairs, providing forward secrecy per session.
- **ECDSA (Elliptic Curve Digital Signature Algorithm, P-256 + SHA-256):** Authenticates ephemeral ECDH public keys using long-term `BankIdentity` signing keys (`sign()` / `verify()`). Without ECDSA authentication, an active MITM attacker could replace ephemeral public keys.
- **HKDF-SHA256 (HMAC-based Key Derivation Function):** Extracts entropy from the raw ECDH shared secret $Z$ and expands it into a cryptographically uniform 256-bit AES session key bound to explicit domain-separation `salt` and `info` context strings.

---

## 10. AES-256-GCM Encryption

Both Mode A and Mode B protect transaction data using **AES-256-GCM (Galois/Counter Mode)** (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`):
- **Confidentiality:** 256-bit AES counter-mode encryption with unique 96-bit CSPRNG nonces per encryption.
- **Integrity & Authenticity:** 128-bit GHASH authentication tag verified before plaintext is released.
- **Metadata Protection (AAD):** Unencrypted routing metadata (`TxID`, sender, receiver, amount, currency, timestamp) is passed as Associated Authenticated Data so any alteration to header fields fails tag verification (`InvalidTag`).

---

## 11. Authentication and OTP

Implemented in [`core/auth/user_auth.py`](core/auth/user_auth.py) and [`core/auth/otp_manager.py`](core/auth/otp_manager.py):

- **Argon2id Password Hashing:** Configured with `time_cost=3`, `memory_cost=65536` KiB (64 MB), `parallelism=2`, and `hash_len=32`. Unknown-user checks perform dummy hash verifications to mitigate timing side channels.
- **Session Tokens:** Issued via `secrets.token_hex(24)` with expiration tracking (`create_session`, `validate_session`, `destroy_session`).
- **Email OTP Multi-Factor Authentication:**
  - 6-digit tokens generated via `secrets.choice("0123456789")`.
  - **300-second TTL**, **single-use invalidation** upon verification, and **3-attempt maximum** brute-force lockout.
  - Sends live email via SMTP SSL (`SMTP_SENDER_EMAIL` / `SMTP_APP_PASSWORD` in `.env`) when configured, or falls back to an explicitly labeled simulated local inbox for offline evaluation.

---

## 12. Dashboard Features

The Streamlit application (`app.py`) organizes the workflow into four main sections:

1. **Project Overview (`ui/page_home.py`):** Problem statement, objectives, end-to-end architecture, and simulation disclaimers.
2. **BB84 Simulation (`ui/page_bb84.py`):** Interactive sliders for transmitted qubits ($N$), Eve interception probability ($p_{\text{eve}}$), and channel noise ($p_{\text{noise}}$), showing sifted bits, QBER, abort status, and secret-key rate metrics.
3. **Secure Banking Transaction (`ui/page_banking.py` + `ui/page_auth.py`):** Argon2id login & registration, Email OTP verification, Mode A / Mode B / Dual transfer execution with synthetic demo accounts, transaction receipts, replay protection check, and SQLite ledger view.
4. **Results and Analysis (`ui/page_analytics.py`):** Three evaluation tabs covering live Mode A vs. Mode B encryption comparison (`ui/page_crypto.py`), the interactive Security & Attack Lab (`ui/page_attacks.py`), and empirical benchmark tables & plots.

| Project Overview | BB84 Simulation |
| :---: | :---: |
| ![Overview](docs/screenshots/dashboard_overview.png) | ![BB84](docs/screenshots/dashboard_bb84.png) |

| Secure Banking Terminal | Results & Analysis |
| :---: | :---: |
| ![Banking](docs/screenshots/dashboard_banking.png) | ![Analytics](docs/screenshots/dashboard_analytics.png) |

---

## 13. Attack Lab

`ui/page_attacks.py` and `core/banking_engine.py` provide live defensive demonstrations against 7 attack vectors:
1. **Ciphertext Tampering:** Flips bytes in AES-256-GCM ciphertext → rejected via `InvalidTag`.
2. **Authentication Tag Forgery:** Replaces the 128-bit GCM tag → rejected via `InvalidTag`.
3. **Metadata Alteration (AAD Tampering):** Modifies plaintext amount/header metadata → rejected via `InvalidTag`.
4. **Transaction Replay Attack:** Resubmits an already-processed `TxID` → blocked (`REPLAY_ATTACK_BLOCKED`) by in-memory cache + SQLite `PRIMARY KEY` constraint.
5. **OTP Brute-Force Guessing:** Submits 3 consecutive wrong OTPs → challenge permanently invalidated.
6. **Expired OTP Submission:** Submits a stale token past TTL → rejected.
7. **Man-in-the-Middle (MITM) Key Injection:** Substitutes an unauthenticated public key during Mode B exchange → rejected via `InvalidSignature`.

---

## 14. Experimental Results

All empirical datasets are stored in `data/` and plotted in `experiments/plots/`.

### Cryptographic Micro-Benchmarks (1,000 Measured Trials)
Executed via `experiments/benchmark_crypto.py` (100 trials per payload size across 5 sizes after 10 warmup iterations):

| Payload Size | Mode A Mean (ms) | Mode B Mean (ms) | Mode B Handshake Share | Overhead Ratio (B / A) |
| :--- | :---: | :---: | :---: | :---: |
| **256 B** | 0.0114 | 1.8506 | 98.3% | 162.8x |
| **1 KB** | 0.0120 | 1.8824 | 98.3% | 156.5x |
| **4 KB** | 0.0289 | 1.8513 | 97.5% | 64.1x |
| **16 KB** | 0.0357 | 1.9243 | 96.9% | 53.9x |
| **64 KB** | 0.0965 | 1.9990 | 94.5% | 20.7x |

- **Key Finding:** Symmetric AES-256-GCM performance is identical once keys exist; Mode B's fixed ~1.85 ms overhead comes from ECDSA signing/verification (~0.94 ms combined) and ECDH scalar multiplication (~0.58 ms), which amortizes as payload size increases.

### BB84 Simulation Benchmarks (240 Trials, N = 4,000 Qubits)
Executed via `experiments/reproduce_paper.py` reproducing the 24 scenarios of Hwang (JKICS, 2026):
- At $p_{\text{eve}} = 0.0, p_{\text{noise}} = 0.0$: mean QBER = **0.00%**, mean retained raw/secure bits = **1,607.2**, abort rate = **0.00**.
- As $p_{\text{eve}}$ increases past **0.4–0.5**, QBER crosses the **11.0%** Gottesman–Lo threshold and abort rates climb to **0.80–1.00**, leaving 0 extractable secure bits.

| QBER vs. Eavesdropping | Mode A vs. Mode B Latency |
| :---: | :---: |
| ![QBER vs Eve](experiments/plots/fig1_qber_vs_eve.png) | ![Crypto Execution Time](experiments/plots/fig6_crypto_execution_time_comparison.png) |

---

## 15. Installation Instructions

```bash
# 1. Clone the repository
git clone https://github.com/chandsrithe/Q-BankShield.git
cd Q-BankShield

# 2. Create and activate a virtual environment
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. (Optional) Configure environment variables for live SMTP OTP
cp .env.example .env
```

If `.env` is left unconfigured, Q-BankShield automatically operates in offline simulated-inbox mode for OTP testing.

---

## 16. Execution Instructions

- **Launch the Streamlit Dashboard:**
  ```bash
  streamlit run app.py
  ```
- **Run the Interactive CLI Demo:**
  ```bash
  python main.py
  ```
- **Run the Automated Test Suite (54 Tests):**
  ```bash
  python -m pytest tests/ -q
  ```
- **Reproduce Cryptographic & BB84 Experiments:**
  ```bash
  python experiments/benchmark_crypto.py
  python experiments/reproduce_paper.py
  ```

---

## 17. Limitations

1. **Software Simulation Only:** PennyLane `default.mixed` simulates idealized single-qubit density matrices rather than physical optical hardware, fiber attenuation (dB/km), detector dark counts, or photon-number-splitting (PNS) attacks.
2. **Theoretical Reconciliation Model:** Information reconciliation leakage is modeled analytically via the Shannon–Cascade bound ($f = 1.16$) rather than executing multi-round interactive Cascade parity exchanges.
3. **Educational Key Storage & Demo Bank Identities:** `LocalKeyManager` holds symmetric keys in process memory and Mode B uses in-memory `BankIdentity` keys rather than a Hardware Security Module (HSM) or X.509 PKI.
4. **Mode B Post-Quantum Caveat:** Classical NIST P-256 ECDH/ECDSA is not resistant to Shor's algorithm on large-scale quantum computers.

---

## 18. Future Scope

1. **Post-Quantum Key Encapsulation:** Integrate NIST-standardized post-quantum KEMs (e.g., ML-KEM / Kyber) and signatures (ML-DSA / Dilithium) alongside Mode B for hybrid classical-PQC security.
2. **Hardware Key Storage:** Back `LocalKeyManager` and `BankIdentity` signing keys with PKCS#11 HSMs or cloud KMS.
3. **Full Classical Post-Processing Pipeline:** Implement interactive Cascade/LDPC error correction and Toeplitz-matrix privacy amplification over the simulated BB84 bitstreams.
4. **Finite-Key & Decoy-State QKD Modeling:** Extend `BB84Simulator` to model decoy-state protocols and finite-key security bounds.
5. **REST API & Microservice Separation:** Expose the banking engine via FastAPI with role-based access control and external audit logging.

---

## Academic References

- **C. H. Bennett and G. Brassard (1984):** *"Quantum cryptography: Public key distribution and coin tossing"*, IEEE ICCSSP, pp. 175–179.
- **D. Gottesman and H.-K. Lo (2003):** *"Proof of security of quantum key distribution with two-way classical communications"*, IEEE Trans. Information Theory, 49(2), pp. 457–475.
- **S.-J. Hwang (2026):** *"Quantum-Secured Hybrid Communication System for Tactical Military Networks: Implementation and Performance Analysis of BB84 Protocol Based on Penny Lane"*, JKICS, Vol. 51, No. 02, pp. 449–459.
