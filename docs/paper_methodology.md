# Comparative Methodology: Hwang (2026) vs. Q-BankShield Implementation

This document compares the parameters, assumptions, and protocol characteristics of the baseline journal paper against our **Q-BankShield** implementation.

### Reference Paper Details
* **Paper Title:** *Quantum-Secured Hybrid Communication System for Tactical Military Networks: Implementation and Performance Analysis of BB84 Protocol Based on Penny Lane*
* **Author:** Sun-Jun Hwang (Yonsei University)
* **Journal:** *The Journal of Korean Institute of Communications and Information Sciences (JKICS)*, Vol. 51, No. 02, pp. 449-459, Feb 2026.
* **DOI:** `10.7840/kics.2026.51.2.449`

---

## 1. Parameters & Specification Comparison

| Parameter / Dimension | Hwang (2026) Journal Specification | Q-BankShield Implementation | Deviation / Rationalization |
| :--- | :--- | :--- | :--- |
| **Protocol** | Bennett-Brassard 1984 (BB84) | Bennett-Brassard 1984 (BB84) | Exact match |
| **Quantum Framework** | PennyLane 0.33.0 (`default.mixed`) | PennyLane 0.45.1 (`default.mixed`) | Upgraded to latest verified Python 3.14 compatible release |
| **State Preparation** | Alice prepares $|0\rangle, |1\rangle, |+\rangle, |-\rangle$ in Z / X bases | Pauli-X and Hadamard $H$ gates on single-qubit wires | Exact quantum circuit implementation |
| **Channel Noise Model** | Bit-flip error channel (`qml.BitFlip`) | Quantum Bit-Flip channel (`qml.BitFlip(p_noise, wires=0)`) | Exact match |
| **Noise Parameter Range** | $p_{\text{noise}} \in [0.000, 0.005, 0.010, 0.020]$ | $p_{\text{noise}} \in [0.000, 0.005, 0.010, 0.020]$ (sweep) | Exact match |
| **Eve Eavesdropping** | Intercept-resend with random basis | Intercept-resend: Eve measures in random basis ($Z/X$) with prob $p_{\text{eve}}$ and resends | Exact match |
| **Eve Interception Range** | $p_{\text{eve}} \in [0.0, 0.1, 0.2, 0.3, 0.4, 0.5]$ | $p_{\text{eve}} \in [0.0, 0.1, 0.2, 0.3, 0.4, 0.5]$ | Exact match |
| **Bob Measurement** | Random choice of $Z$ / $X$ bases | Random basis projection ($I$ for Z, $H$ for X before computational basis measurement) | Exact quantum circuit implementation |
| **Transmitted Qubits ($N$)** | 4,000 qubits per session | 4,000 qubits default (configurable 1,000–4,000 for fast test suites) | Configurable with exact 4000 preset for reproduction |
| **Repetitions / Trials** | 10 independent trials per scenario | 10 independent trials per scenario with fixed seeds | Exact match for statistical reproduction |
| **Sifting Logic** | Keep bits where Alice basis == Bob basis ($\approx 50\%$) | Basis reconciliation over simulated authenticated public channel | Exact match ($\approx 2000$ sifted bits) |
| **Test Bit Ratio** | 20% of sifted bits | 20% of sifted bits randomly sampled | Exact match |
| **Test Bit Handling** | Disclosed for QBER estimation and discarded | Excluded from retained raw key (never reused) | Mathematically strict exclusion |
| **QBER Formula** | $\text{Errors} / \text{Test Bits} \times 100\%$ | $\text{Errors} / \text{Test Bits}$ (reports both ratio $[0,1]$ and $\% [0,100]$) | Consistent unit tracking |
| **Security Decision** | Abort session if $\text{QBER} \ge 11.0\%$ | Abort if $\text{QBER} \ge 11.0\%$ (Gottesman-Lo threshold) | Exact match |
| **Error Correction / Reconciliation** | Cascade protocol efficiency bound ($f = 1.16$) | Information reconciliation leakage modeled as $f \cdot h(e) \cdot N_{\text{raw}}$ (Theoretical estimate; full multi-round interactive parity exchange of Cascade is not simulated) | Clarified as theoretical reconciliation leakage bound |
| **Privacy Amplification** | Asymptotic key rate $r = 1 - (1 + f)h(e)$ | Hash-based compression and theoretical secret key rate estimation | Distinct operation from reconciliation; documented as theoretical key-rate extraction |
| **Key Extraction / Crypto** | HKDF-SHA256 $\rightarrow$ AES-256-GCM | Isolated Mode A (Managed AES-256) & Mode B (ECDH), with separate optional Mode C | Decoupled Mode A & B to fulfill approved course proposal |

---

## 2. Theoretical Grounding & Limits

### 2.1 The 11% QBER Threshold
The Gottesman-Lo threshold ($11.0\%$) originates from the one-way classical post-processing bound where Eve's mutual information $I(A:E)$ equals Bob's mutual information $I(A:B)$:
$$I(A:B) = 1 - h(e)$$
$$I(A:E) \le h(e)$$
When $e = 0.11$, $h(0.11) \approx 0.50$, so $I(A:B) - I(A:E) \le 1 - 2h(0.11) \approx 0$. Beyond 11%, extraction of unconditional secret key material through one-way classical error correction and privacy amplification is mathematically impossible. This is a model assumption based on asymptotic one-way communication; practical physical networks with finite-key effects typically set more conservative operational thresholds (e.g., 7% to 9%).

### 2.2 Disclaimer on Simulation vs. Production QKD
In our simulation, PennyLane models quantum state evolution, noise channels, and projective measurements. However, generating matching bitstrings in software does not equal physical unconditional security:
1. Physical QKD relies on individual photon emission / weak coherent pulses, optical fiber attenuation, and single-photon avalanche detectors (SPADs).
2. Practical threats such as photon number splitting (PNS) on multi-photon pulses, detector blinding, and timing side channels require decoy-state protocols and hardware calibration.
3. Our implementation strictly models protocol mechanics, error statistics, and application-layer cryptographic integration.

### 2.3 Strict Key Length Bound & Model Assumptions
- **Strict Bound Constraint:** The theoretical secure key length strictly satisfies:
  $$0 \le N_{\text{secure}} \le N_{\text{raw}}$$
  under all experimental conditions. Disclosed test bits ($k_{\text{test}} = \lfloor 0.20 \times N_{\text{sifted}} \rfloor$) are permanently excluded and never included in $N_{\text{raw}}$ or $N_{\text{secure}}$.
- **Reconciliation vs. Privacy Amplification:** Information reconciliation leakage is evaluated theoretically via $(1+f)h(e) \cdot N_{\text{raw}}$ ($f = 1.16$), not through interactive multi-round Cascade parity exchanges. Privacy amplification is computed as the theoretical asymptotic key rate, rather than an experimentally extracted physical hash.
