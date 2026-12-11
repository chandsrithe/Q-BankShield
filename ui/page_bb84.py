"""
Q-BankShield: Page 2 — BB84 Quantum Key Distribution Simulation
Interactive simulation evaluating qubit transmission, basis reconciliation,
eavesdropping detection, noise analysis, and the 11% QBER security abort gate.
"""

import os
import random
import streamlit as st
from ui.styles import render_header, render_quantum_disclaimer
from core.quantum.bb84_simulator import BB84Simulator


def render_page_bb84(engine=None):
    render_header(
        title="BB84 Quantum Key Distribution Simulation",
        subtitle="Simulating single-photon transmission, basis sifting, and error-based eavesdropping detection.",
        category="Quantum Simulation Lab"
    )

    render_quantum_disclaimer()

    # -------------------------------------------------------------------------
    # 1. BB84 PROTOCOL EXPLANATION
    # -------------------------------------------------------------------------
    st.markdown("### ⚛️ How BB84 Quantum Security Works")
    st.markdown("""
    The **BB84 protocol** (Bennett & Brassard, 1984) establishes a shared secret key between Alice and Bob using quantum mechanics:
    1. **Qubit Encoding:** Alice sends random bits encoded in random quantum bases (Rectilinear $\\boxplus$ or Diagonal $\\boxtimes$).
    2. **Measurement:** Bob measures each qubit in his own randomly chosen basis.
    3. **Basis Sifting:** Alice and Bob publicly disclose which bases they used. They discard all bits where bases differed, keeping matching measurements (~50% sifted key).
    4. **Eavesdropping Detection:** Alice and Bob compare a random sample (e.g. 20%) of check bits.
       - If an eavesdropper (**Eve**) intercepted qubits, her measurements disturb the quantum states and introduce errors.
       - **11.0% Abort Gate (Gottesman-Lo bound):** If the Quantum Bit Error Rate (QBER) exceeds **11.0%**, Alice and Bob immediately **abort** the session because no secure key can be distilled.
    """)

    st.markdown("---")

    # -------------------------------------------------------------------------
    # 2. INTERACTIVE SIMULATOR CONTROLS
    # -------------------------------------------------------------------------
    st.markdown("### 🧪 Interactive BB84 Simulation")

    col_ctrl, col_res = st.columns([1, 2])

    with col_ctrl:
        st.markdown("#### Experiment Parameters")

        qubit_count = st.slider(
            "Transmitted Qubits (N)",
            min_value=500,
            max_value=5000,
            value=2000,
            step=500,
            help="Number of quantum states prepared by Alice."
        )

        p_eve = st.slider(
            "Eve Interception Probability (p_eve)",
            min_value=0.0,
            max_value=0.50,
            value=0.0,
            step=0.05,
            help="Probability that Eve intercepts and resends a qubit."
        )

        p_noise = st.slider(
            "Channel Noise Rate (p_noise)",
            min_value=0.0,
            max_value=0.05,
            value=0.010,
            step=0.005,
            format="%.3f",
            help="Depolarizing background thermal noise in the channel."
        )

        btn_run = st.button("🚀 Run Quantum Simulation", type="primary", use_container_width=True)

    with col_res:
        st.markdown("#### Live Simulation Results")

        # Run or load simulation from session state
        if btn_run or "bb84_simulation_result" not in st.session_state:
            with st.spinner("Simulating quantum states, basis reconciliation, and privacy amplification..."):
                sim = BB84Simulator(
                    num_bits=qubit_count,
                    interception_prob=p_eve,
                    channel_noise=p_noise,
                    test_ratio=0.20,
                    qber_threshold=11.0,
                    reconciliation_factor=1.16,
                    seed=None
                )
                res = sim.run_simulation()
                st.session_state["bb84_simulation_result"] = res
                st.session_state["bb84_sim_params"] = (qubit_count, p_eve, p_noise)

        res = st.session_state["bb84_simulation_result"]

        # 1. Security Decision Banner
        if res["is_secure"]:
            st.success(
                f"🛡️ **RESULT: CHANNEL SECURE (Status: {res['status']})**  \n"
                f"Observed QBER: **{res['qber_percentage']:.2f}%** is strictly below the **{res['qber_threshold']:.1f}%** security threshold. "
                "Channel disturbance is low; raw key bits can be extracted."
            )
        else:
            st.error(
                f"🚨 **RESULT: ATTACK DETECTED — SESSION ABORTED (Status: {res['status']})**  \n"
                f"Observed QBER: **{res['qber_percentage']:.2f}%** exceeded the **{res['qber_threshold']:.1f}%** security threshold! "
                "Eavesdropping disturbance was detected. The raw key is discarded to protect confidentiality."
            )

        # 2. Metric Cards
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Transmitted Qubits", f"{res['total_transmitted_bits']:,}")
        m2.metric("Sifted Key (~50%)", f"{res['sifted_key_length']:,}")
        m3.metric("Observed QBER", f"{res['qber_percentage']:.2f}%")
        m4.metric("Usable AES-256 Keys", res["usable_aes_256_keys_count"])

        # 3. Parameter Breakdown Table
        summary_rows = [
            {"Parameter": "Eve Interception Probability", "Value": f"{res['eve_interception_probability']*100:.1f}%"},
            {"Parameter": "Channel Noise Rate", "Value": f"{res['channel_noise']*100:.2f}%"},
            {"Parameter": "Disclosed Test Check Bits", "Value": f"{res['test_bits_count']} bits (Permanently discarded)"},
            {"Parameter": "Bit Errors Found in Check Sample", "Value": f"{res['error_count']} errors"},
            {"Parameter": "Retained Candidate Raw Bits", "Value": f"{res['retained_candidate_bits_count']} bits"},
            {"Parameter": "Final Distilled Secure Key Length", "Value": f"{res['final_secure_key_length']} bits (after privacy amplification)"}
        ]
        st.dataframe(summary_rows, use_container_width=True)

    # -------------------------------------------------------------------------
    # 3. DETAILED 15-QUBIT MEASUREMENT INSPECTOR
    # -------------------------------------------------------------------------
    st.markdown("---")
    st.markdown("### 🔍 15-Qubit Basis Reconciliation Sample")
    st.caption("Visualizing individual qubit state preparation, basis alignment, and basis reconciliation:")

    diag_sample = []
    bases_map = {0: "Z (|0⟩,|1⟩)", 1: "X (|+⟩,|-⟩)"}
    random.seed(42)
    cur_p_eve = st.session_state.get("bb84_sim_params", (2000, 0.0, 0.01))[1]
    for i in range(15):
        a_b = random.randint(0, 1)
        a_val = random.randint(0, 1)
        b_b = random.randint(0, 1)
        match = (a_b == b_b)
        intercepted = (random.random() < cur_p_eve)
        b_val = a_val if match and not intercepted else random.randint(0, 1)
        diag_sample.append({
            "Qubit": f"#{i+1}",
            "Alice Bit": a_val,
            "Alice Basis": bases_map[a_b],
            "Eve Intercepted": "Yes" if intercepted else "No",
            "Bob Basis": bases_map[b_b],
            "Bob Measured": b_val,
            "Bases Match": "✅ Match" if match else "❌ Mismatch",
            "Action": "Retained for Key" if match else "Discarded"
        })
    st.dataframe(diag_sample, use_container_width=True)

    # -------------------------------------------------------------------------
    # 4. HWANG (2026) EXPERIMENTAL CURVES
    # -------------------------------------------------------------------------
    st.markdown("---")
    st.markdown("### 📈 Scientific Simulation Datasets & Publication Curves")
    st.caption("Empirical curves reproducing the findings of Hwang (2026):")

    plots_dir = os.path.join(os.path.dirname(__file__), "..", "experiments", "plots")
    col_p1, col_p2 = st.columns(2)

    with col_p1:
        p1 = os.path.join(plots_dir, "fig1_qber_vs_eve.png")
        if os.path.exists(p1):
            st.image(p1, caption="Figure 1: Estimated QBER vs Eavesdropping Probability (Hwang 2026)")

    with col_p2:
        p4 = os.path.join(plots_dir, "fig4_sifted_key_yield.png")
        if os.path.exists(p4):
            st.image(p4, caption="Figure 2: Sifted Key Yield vs Transmitted Qubits (Verifying 50% Theoretical Slope)")
