"""
Q-BankShield: Page 1 — Project Overview
A clean, student-friendly landing page presenting the project objectives,
problem statement, workflow, and academic simulation boundaries.
"""

import streamlit as st
from ui.styles import (
    render_header,
    render_workflow_bar,
    render_quantum_disclaimer,
    render_p256_disclaimer
)


def render_page_home(engine=None):
    # Primary Title & Subtitle
    render_header(
        title="Q-BankShield — Secure Banking Transaction Framework",
        subtitle="A simulation-based BB84 and AES-256-GCM framework for secure banking transactions with Email OTP authentication.",
        category="End-Semester Academic Capstone Project"
    )

    # -------------------------------------------------------------------------
    # 1. PROJECT DESCRIPTION & PROBLEM STATEMENT
    # -------------------------------------------------------------------------
    st.markdown("### 📌 Project Description & Problem Statement")
    st.markdown("""
    Online banking systems face increasing security challenges from credential theft, unauthorized wire transfers, transaction data tampering, and replay attacks. Furthermore, the future emergence of quantum computers poses theoretical risks to traditional public-key infrastructure.

    **Q-BankShield** addresses these challenges through a defense-in-depth framework combining:
    1. **Multi-Factor Authentication:** Argon2id memory-hard password verification paired with single-use Email OTPs.
    2. **Authenticated Classical Encryption:** Hardware-accelerated AES-256-GCM (Mode A) and forward-secret ephemeral ECDH P-256 with digital signatures (Mode B).
    3. **Quantum Key Distribution Simulation:** An educational implementation of the BB84 protocol evaluating Quantum Bit Error Rate (QBER) and automatic eavesdropping detection.
    4. **ACID Ledger Integrity:** Relational database transaction persistence with unique transaction identifiers preventing replay fraud.
    """)

    st.markdown("---")

    # -------------------------------------------------------------------------
    # 2. PROJECT OBJECTIVES
    # -------------------------------------------------------------------------
    st.markdown("### 🎯 Core Project Objectives")
    st.markdown("""
    | Objective | Status | Implementation Details |
    | :--- | :---: | :--- |
    | **Email OTP Authentication** | ✅ Implemented | 6-digit CSPRNG token, 300s TTL, single-use invalidation, simulated/SMTP delivery. |
    | **BB84 Quantum Simulation** | ✅ Implemented | Software Monte Carlo simulation, basis reconciliation, QBER calculation, 11% abort gate. |
    | **Mode A: AES-256-GCM** | ✅ Implemented | Symmetric authenticated encryption with 96-bit CSPRNG IV and AAD financial parameter binding. |
    | **Mode B: Ephemeral ECDH + AES** | ✅ Implemented | Ephemeral SEC P-256 key agreement, HKDF-SHA256 derivation, ECDSA bank signature authentication. |
    | **Performance Comparison** | ✅ Implemented | Empirical benchmark comparing symmetric execution (< 0.05 ms) vs asymmetric handshake (~1.85 ms). |
    | **Tampering Detection** | ✅ Implemented | Automatic rejection of flipped ciphertext bits, forged GMAC tags, and altered metadata headers. |
    | **Replay Attack Prevention** | ✅ Implemented | SQLite database primary key uniqueness constraint on Transaction IDs. |
    """)

    st.markdown("---")

    # -------------------------------------------------------------------------
    # 3. WORKFLOW & SYSTEM ARCHITECTURE
    # -------------------------------------------------------------------------
    st.markdown("### 🔄 End-to-End Banking Workflow")
    st.caption("How a transaction flows from login to authenticated ledger commitment:")
    render_workflow_bar()

    st.code("""
    [User Client] ──(Argon2id Password + CSPRNG Email OTP)──> [Authentication Gate]
                                                                     │ (Session Token)
                                                                     ▼
    [Transaction Form] ──(Payload Serialization & AAD Binding)──> [Crypto Engine]
                                                                     │
                                             ┌───────────────────────┴───────────────────────┐
                                             ▼                                               ▼
                                  [Mode A: AES-256-GCM]                         [Mode B: Ephemeral ECDH P-256]
                                  (Pre-shared Symmetric Key)                    (Forward-Secret Key Agreement)
                                             │                                               │
                                             └───────────────────────┬───────────────────────┘
                                                                     ▼
                                                         [ACID SQLite Ledger]
                                                         (qbankshield.db - TxID Unique)
    """, language="text")

    st.markdown("---")

    # -------------------------------------------------------------------------
    # 4. FOUR MAIN SECTIONS OVERVIEW
    # -------------------------------------------------------------------------
    st.markdown("### 📂 Project Navigation & Sections")
    col1, col2 = st.columns(2)

    with col1:
        st.markdown("""
        **1. Project Overview (Current Page)**  
        Introduces project goals, problem statement, workflow architecture, and simulation boundaries.

        **2. BB84 Simulation**  
        Interactive quantum key distribution simulator. Test qubit transmission, adjust eavesdropping probability ($p_{\\text{eve}}$) and channel noise ($p_{\\text{noise}}$), inspect QBER, and observe the 11% abort threshold.
        """)

    with col2:
        st.markdown("""
        **3. Secure Banking Transaction**  
        End-to-end banking terminal. Authenticate with Argon2id and single-use Email OTP, authorize wire transfers using Mode A or Mode B, review official receipts, and test duplicate replay rejection.

        **4. Results and Analysis**  
        Three consolidated evaluation tabs:
        - *Cryptographic Benchmark:* Compare Mode A vs. Mode B encryption and handshake latencies.
        - *Security Attacks:* Interactive tampering tests (ciphertext, tags, metadata, and replays).
        - *Experimental Results:* Pre-computed empirical CSV datasets and Hwang (2026) journal reproduction graphs.
        """)

    st.markdown("---")

    # -------------------------------------------------------------------------
    # 5. SCIENTIFIC & SIMULATION BOUNDARIES (HONEST ACADEMIC NOTICE)
    # -------------------------------------------------------------------------
    st.markdown("### 🔬 Academic & Simulation Boundaries")
    render_quantum_disclaimer()
    render_p256_disclaimer()
