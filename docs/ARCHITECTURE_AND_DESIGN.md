# Q-BankShield: System Architecture & Implementation Specification

## 1. Project Overview & Scope
**Q-BankShield** is an advanced educational and experimental cybersecurity simulation framework designed for secure internet banking transactions. The framework models quantum key distribution (QKD) principles, classical post-quantum/symmetric cryptographic operations, and banking transaction integrity controls.

The architecture strictly adheres to the approved Evaluation 1 proposal:
* **Quantum Layer (BB84):** An independent simulation module modeling physical/quantum channel phenomena (Alice state preparation, Eve intercept-resend, channel noise, Bob measurement, classical sifting, parameter estimation/QBER, and 11% abort threshold).
* **Mode A (Symmetric AES-256-GCM):** Transaction protection using a securely managed, cryptographically random 256-bit symmetric key (`os.urandom(32)` / local KeyStore).
* **Mode B (Classical Ephemeral Hybrid):** Ephemeral ECDH over NIST P-256 (`SECP256R1`) with HKDF-SHA256 key derivation and AES-256-GCM authenticated encryption.
* **Mode C (Optional Experimental Hybrid):** Educational demonstration deriving AES-256-GCM keys from BB84 sifted bits via HKDF-SHA256, with explicit disclaimers regarding simulated vs production-certified QKD security.
* **Banking Verification:** Replay attack prevention (duplicate transaction IDs), multi-factor email OTP authentication with fallback simulation, and cryptographic tampering detection via AES-GCM authentication tags.

---

## 2. Mathematical Formulation & BB84 Parameters

### 2.1 Quantum States & Bases
* **Computational Basis ($Z$):** $|0\rangle = \begin{pmatrix} 1 \\ 0 \end{pmatrix}, \quad |1\rangle = \begin{pmatrix} 0 \\ 1 \end{pmatrix}$
* **Hadamard / Diagonal Basis ($X$):** $|+\rangle = \frac{1}{\sqrt{2}}(|0\rangle + |1\rangle), \quad |-\rangle = \frac{1}{\sqrt{2}}(|0\rangle - |1\rangle)$

### 2.2 Channel & Threat Modeling (Aligned with Hwang 2026)
* **Total Transmitted Qubits ($N$):** Default $N = 4000$ (configurable for benchmarks: 1000–4000).
* **Eavesdropping Interception Probability ($p_{\text{eve}}$):** Range $0.0 \le p_{\text{eve}} \le 0.5$. Attacker measures in random basis ($Z$ or $X$) and resends measured state.
* **Channel Noise Rate ($p_{\text{noise}}$):** Environmental bit-flip rate $0.000 \le p_{\text{noise}} \le 0.020$.
* **Sifting Efficiency:** Alice and Bob compare bases over a classical public channel; expected yield $\approx 50\%$ ($N_{\text{sifted}} \approx 0.5 N$).
* **Parameter Estimation:** A random subset of $20\%$ ($k_{\text{test}} = 0.20 \times N_{\text{sifted}}$) of sifted bits is disclosed publicly to estimate error rate:
  $$\text{QBER} = \frac{\sum_{i=1}^{k_{\text{test}}} |a_i \oplus b_i|}{k_{\text{test}}} \times 100\%$$
### 2.3 Information Reconciliation & Privacy Amplification (Methodology Distinction)
* **Information Reconciliation:** The Cascade protocol is an interactive classical parity-check error-correction protocol between Alice and Bob. In our simulation, we model the theoretical classical communication leakage bound introduced by reconciliation as $leak_{\text{EC}} = f \cdot h(e) \cdot N_{\text{raw}}$ (with Cascade efficiency factor $f = 1.16$), rather than executing the full multi-round interactive parity search.
* **Privacy Amplification:** A distinct classical operation that compresses the reconciled key to eliminate Eve's partial information ($I(A:E) \le h(e)$). The theoretical asymptotic extractable secret key rate is $r = \max(0, 1 - (1 + f)h(e))$.
* **Simulated vs. Production:** Generating matching bitstrings and extracting hashed keys in software demonstrates protocol mechanics and rate curves, but does NOT establish unconditional physical QKD security, which requires calibrated physical single-photon sources, fiber attenuation modeling, and decoy states.

---

## 3. Cryptographic Modes Specification

### Mode A: Secure Pre-Shared AES-256-GCM
* **Key Generation & Storage:** 256-bit cryptographically secure pseudorandom key ($K_A \leftarrow \text{CSPRNG}(256)$) managed via a dedicated `KeyManager` or local key store.
* **Encryption:** AES-256-GCM with a fresh 96-bit unique nonce ($IV$) and 128-bit authentication tag per transaction payload.
* **Characteristics:** High throughput, low latency, relies on prior out-of-band key establishment or secure KMS.

### Mode B: Ephemeral ECDH + HKDF + AES-256-GCM
* **Key Exchange:** Both sender and receiver generate ephemeral key pairs over NIST P-256 curve:
  $$SK_A, PK_A \leftarrow \text{KeyGen}(P\text{-}256), \quad SK_B, PK_B \leftarrow \text{KeyGen}(P\text{-}256)$$
  $$Z = SK_A \cdot PK_B = SK_B \cdot PK_A$$
* **Key Derivation:**
  $$K_B = \text{HKDF-SHA256}(\text{ikm}=Z, \text{salt}=\text{domain\_salt}, \text{info}=\text{"classical-transaction-encryption"}, \text{length}=32)$$
* **Security & MITM Considerations:** In an unauthenticated channel, ephemeral Diffie-Hellman is susceptible to man-in-the-middle attacks unless combined with digital signatures (e.g. ECDSA) or pre-authenticated identity certs. Key-establishment time is explicitly measured and reported separately from symmetric encryption time.

### Mode C (Optional / Experimental): Simulated BB84 Key Material + AES-256-GCM
* **Purpose:** Demonstrates how quantum-derived key bits interface with classical symmetric ciphers.
* **Disclaimer:** Does not implement full hardware calibration, Cascade/Winnow reconciliation, or Toeplitz privacy amplification against quantum side channels. Strictly an educational demonstration.

---

## 4. Banking Security Engine & Persistence

### 4.1 Relational SQLite Schema
The system uses an ACID-compliant SQLite relational database (`data/qbankshield.db`) with two primary tables:
1. **`users` Table:**
   - `username` (TEXT PRIMARY KEY)
   - `email` (TEXT UNIQUE NOT NULL)
   - `password_hash` (TEXT NOT NULL) — Argon2id memory-hard hash
   - `created_at` (REAL NOT NULL)
2. **`transactions` Table:**
   - `tx_id` (TEXT PRIMARY KEY)
   - `sender` (TEXT NOT NULL), `receiver` (TEXT NOT NULL)
   - `amount` (REAL NOT NULL), `currency` (TEXT NOT NULL)
   - `timestamp` (REAL NOT NULL)
   - `status` (TEXT NOT NULL: `PENDING`, `SUCCESS`, `REJECTED`)
   - `mode` (TEXT: `MODE_A_AES`, `MODE_B_ECDH`, `COMPARATIVE_DUAL`, `MODE_C_QUANTUM`)
   - `ciphertext_hex`, `nonce_hex`, `tag_hex`, `key_id`, `rejection_reason`

### 4.2 Multi-Factor Authentication (MFA) & Password Security
- **Argon2id Hashing:** Configured with `time_cost=3`, `memory_cost=65536` (64 MB), `parallelism=2`, and `hash_len=32`. Completely eliminates rainbow-table, GPU, and ASIC brute-force viability.
- **Timing-Safe Verification:** Password verification runs through constant-time verification routines; unknown users perform dummy password evaluations to eliminate user enumeration side-channel timing attacks.
- **6-Digit CSPRNG OTP:** Generated using `secrets.choice("0123456789")` with a 300-second time-to-live (TTL).
- **Single-Use & Attempt Throttling:** Tokens are invalidated immediately upon verification or when maximum failed attempts (3 attempts) are reached.
- **Zero Secret Exposure:** Credentials, hashes, and OTPs are never emitted into application log files.

### 4.3 Transaction Validation & Replay Prevention
- **Account Validation:** Senders and receivers must be non-empty distinct identifiers.
- **Amount Validation:** Amounts must be positive finite numeric quantities (> 0.0); negative, zero, and non-numeric inputs are rejected prior to cryptographic processing.
- **Collision-Resistant TxIDs:** Structured format `TX-YYYYMMDD-<8-char-uuid>` cached in memory and enforced via primary-key uniqueness in SQLite. Duplicate TxIDs immediately trigger a `REPLAY_ATTACK_BLOCKED` security alert.
- **Cryptographic Metadata Binding (AAD):** Transaction metadata is passed as Associated Authenticated Data into AES-256-GCM. Modifying account names or amounts outside the ciphertext causes immediate authentication failure (`InvalidTag`).

### 4.4 Defensive Security Demonstrations Catalog
The engine provides dedicated methods to demonstrate real-world attack defense:
1. `simulate_tampering_test()`: Ciphertext bit-flipping detection in Mode A & Mode B.
2. `simulate_aad_tampering_test()`: Modification of unencrypted metadata detected by the GCM tag.
3. `simulate_tag_forgery_test()`: Rejection of fabricated authentication tags.
4. `demonstrate_invalid_login()`: Verification of rejection on incorrect password.
5. `demonstrate_invalid_otp()`: Attempt count tracking on incorrect OTP.
6. `demonstrate_expired_otp()`: Clean rejection on expired OTP challenges.
7. `demonstrate_attempt_exhaustion()`: Challenge invalidation after 3 failed OTP attempts.
8. `demonstrate_duplicate_tx_replay()`: Rejection of replayed transaction IDs.
9. `demonstrate_unauthorized_transaction()`: Abort on transaction execution with invalid session credentials.

---

## 5. Dashboard Requirements
A multi-page interactive Streamlit dashboard consisting of:
1. **Home:** Project vision, architecture overview, and threat model.
2. **Authentication:** User login, email OTP verification, and simulated mailbox viewer.
3. **BB84 Simulation:** Interactive quantum channel slider ($p_{\text{eve}}$, noise), qubit transmission visualizer, and QBER abort trigger.
4. **Encryption Comparison:** Side-by-side execution time, throughput, and overhead comparison between Mode A and Mode B.
5. **Attack Lab:** Interactive tampering simulator and replay attack demonstrator.
6. **Banking Transactions:** End-to-end transaction simulator with ledger tracking.
7. **Analytics & Benchmarks:** Comprehensive graphs reproducing and comparing with Hwang 2026 journal results.

---

## 6. Experimental Evaluation & Verification Reference
Full empirical performance data, statistical metrics, and journal reproduction datasets are documented in:
- [EXPERIMENTAL_RESULTS.md](EXPERIMENTAL_RESULTS.md)
- [paper_methodology.md](paper_methodology.md)
- Raw Benchmark Datasets: `data/crypto_benchmark_raw.csv`, `data/bb84_simulation_raw_trials.csv`
- Summary Datasets: `data/crypto_benchmark_summary.csv`, `data/bb84_simulation_scenario_summary.csv`
- Visual Figures: `experiments/plots/fig1_qber_vs_eve.png` through `experiments/plots/fig8_mode_b_breakdown.png`
