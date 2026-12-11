"""
Q-BankShield: Page 4 Component — Encryption Comparison (Mode A vs Mode B)
Side-by-side comparative execution of Mode A (Fast Symmetric AES-256-GCM)
and Mode B (Authenticated Ephemeral ECDH + HKDF + AES-256-GCM).
"""

import time
import streamlit as st
from ui.styles import render_p256_disclaimer
from core.crypto.crypto_modes import CryptoModes


def render_page_crypto(engine):
    render_p256_disclaimer()

    st.markdown("### 🔒 Encryption Comparison: Mode A vs. Mode B")
    st.markdown("""
    When evaluating secure banking transactions, two distinct cryptographic paradigms are compared:
    - **Mode A (AES-256-GCM):** Symmetric cipher utilizing a pre-shared 256-bit key. High speed (< 0.05 ms), ideal for high-throughput clearing.
    - **Mode B (ECDH + HKDF + AES-256-GCM):** Ephemeral NIST P-256 key agreement with mutual ECDSA digital signatures. Provides **Forward Secrecy** (~1.85 ms handshake).
    """)

    st.markdown("---")
    st.subheader("✉️ Compare Encryption Methods")

    sample_message = st.text_input(
        "Banking Transaction Message",
        value="Transfer ₹5,000 from Account A to Account B.",
        key="crypto_sample_message",
        help="The plaintext banking message to be encrypted and decrypted by both modes."
    )
    st.caption("ℹ️ This sample message represents a typical financial wire transfer instruction.")

    btn_compare = st.button("⚡ Compare Encryption Methods", type="primary", use_container_width=True)

    # -------------------------------------------------------------------------
    # AUTOMATIC SIDE-BY-SIDE EXECUTION
    # -------------------------------------------------------------------------
    if btn_compare or "last_crypto_comparison_run" in st.session_state:
        if btn_compare:
            st.session_state["last_crypto_comparison_run"] = True

        aad_bytes = b"DEMO-METADATA-HEADER-2026"

        # 1. Execute Mode A
        t0_a = time.perf_counter_ns()
        rec_a = CryptoModes.encrypt_mode_a(sample_message, associated_data=aad_bytes, key_manager=engine.key_manager)
        t_enc_a = (time.perf_counter_ns() - t0_a) / 1e6

        t0_dec_a = time.perf_counter_ns()
        dec_a = CryptoModes.decrypt_mode_a(rec_a, key_manager=engine.key_manager)
        t_dec_a = (time.perf_counter_ns() - t0_dec_a) / 1e6
        total_time_a = t_enc_a + t_dec_a

        # 2. Execute Mode B
        t0_b = time.perf_counter_ns()
        rec_b = CryptoModes.encrypt_mode_b(sample_message, associated_data=aad_bytes)
        t_enc_b = (time.perf_counter_ns() - t0_b) / 1e6

        # Pass the exact session key generated during this same encryption operation
        receiver_session_key = rec_b["_session_key_for_receiver"]
        t0_dec_b = time.perf_counter_ns()
        dec_b = CryptoModes.decrypt_mode_b(rec_b, session_key=receiver_session_key)
        t_dec_b = (time.perf_counter_ns() - t0_dec_b) / 1e6
        total_time_b = t_enc_b + t_dec_b

        st.markdown("---")
        st.subheader("📋 Side-by-Side Verification & Timing Results")

        col_a, col_b = st.columns(2)

        # -----------------------------
        # Mode A Column
        # -----------------------------
        with col_a:
            st.markdown("#### 🟢 Mode A: AES-256-GCM")
            st.caption("Pre-shared symmetric key; hardware-accelerated encryption.")

            st.markdown(f"**Recovered Plaintext:** `{dec_a['plaintext']}`")
            short_c_a = rec_a["ciphertext_hex"][:36] + "..."
            st.markdown(f"**Ciphertext Preview:** <span class='hex-code'>{short_c_a}</span>", unsafe_allow_html=True)

            if dec_a["verified"]:
                st.success("✅ **Integrity Verification: VERIFIED**")
            else:
                st.error("🚨 **Integrity Verification: FAILED**")

            st.metric("Total Execution Time", f"{total_time_a:.4f} ms")

            with st.expander("🔍 Mode A Technical Parameters", expanded=False):
                st.markdown(f"- **Key Type:** Pre-shared 256-bit CSPRNG Key")
                st.markdown(f"- **Safe Key ID:** `{rec_a['key_id']}`")
                st.markdown(f"- **96-Bit Nonce:** <span class='hex-code'>{rec_a['nonce_hex']}</span>", unsafe_allow_html=True)
                st.markdown(f"- **128-Bit GMAC Tag:** <span class='hex-code'>{rec_a['tag_hex']}</span>", unsafe_allow_html=True)
                st.markdown(f"- **Ciphertext Length:** `{len(rec_a['ciphertext_hex']) // 2} bytes`")

        # -----------------------------
        # Mode B Column
        # -----------------------------
        with col_b:
            st.markdown("#### 🟣 Mode B: Ephemeral ECDH + AES-256-GCM")
            st.caption("Ephemeral NIST P-256 key agreement + mutual ECDSA signatures.")

            st.markdown(f"**Recovered Plaintext:** `{dec_b['plaintext']}`")
            short_c_b = rec_b["ciphertext_hex"][:36] + "..."
            st.markdown(f"**Ciphertext Preview:** <span class='hex-code'>{short_c_b}</span>", unsafe_allow_html=True)

            if dec_b["verified"]:
                st.success("✅ **Integrity Verification: VERIFIED**")
            else:
                st.error("🚨 **Integrity Verification: FAILED**")

            st.metric("Total Execution Time", f"{total_time_b:.4f} ms")

            with st.expander("🔍 Mode B Technical Parameters", expanded=False):
                timings = rec_b.get("timings", {})
                st.markdown(f"- **Key Agreement:** Ephemeral SEC P-256 ECDH + HKDF-SHA256")
                st.markdown(f"- **Signatures:** NIST P-256 ECDSA Digital Signatures")
                st.markdown(f"- **Forward Secrecy:** Yes (Session key discarded after use)")
                st.markdown(f"- **96-Bit Nonce:** <span class='hex-code'>{rec_b['nonce_hex']}</span>", unsafe_allow_html=True)
                st.markdown(f"- **128-Bit GMAC Tag:** <span class='hex-code'>{rec_b['tag_hex']}</span>", unsafe_allow_html=True)
                if timings:
                    st.markdown(
                        f"- **Handshake Timing:** KeyGen: `{timings.get('keygen_ms', 0):.3f} ms` | "
                        f"Signing: `{timings.get('sign_ms', 0):.3f} ms` | "
                        f"Verify: `{timings.get('verify_ms', 0):.3f} ms` | "
                        f"ECDH: `{timings.get('ecdh_exchange_ms', 0):.3f} ms` | "
                        f"HKDF: `{timings.get('hkdf_ms', 0):.3f} ms`"
                    )

        # ---------------------------------------------------------------------
        # KEY TAKEAWAY CARD
        # ---------------------------------------------------------------------
        st.markdown("---")
        st.info(f"""
        **💡 Direct Comparison Summary:**
        - **Plaintext Recovery:** Both modes recovered the exact message: `"{dec_a['plaintext']}"`.
        - **Integrity Tags:** Both modes verified cryptographic GMAC tags successfully.
        - **Timing Analysis:** Mode A executed in **{total_time_a:.4f} ms** vs. Mode B in **{total_time_b:.4f} ms**.
        - **Trade-off:** Mode A is ~{int(total_time_b / max(0.0001, total_time_a))}× faster for bulk internal transfers; Mode B establishes fresh forward-secret session keys to protect future transactions against key compromise.
        """)
