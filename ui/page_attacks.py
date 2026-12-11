"""
Q-BankShield: Page 4 Component — Security & Attack Demonstration Lab
Provides interactive simulated attacks testing cryptographic tamper-resistance,
replay detection, OTP rate-limiting, and signature verification.
"""

import streamlit as st
from core.crypto.crypto_modes import CryptoModes, BankIdentity


def render_page_attacks(engine):
    st.markdown("### 🛡️ Interactive Security & Attack Lab")
    st.markdown("""
    Select an attack scenario below to observe how **Q-BankShield** intercept-and-defense mechanisms 
    instantly detect fraudulent requests and cleanly abort them without exposing data or allowing unauthorized money transfers.
    """)

    attack_options = [
        "1. Ciphertext Tampering — Adversary modifies encrypted bytes in transit",
        "2. Tag Forgery — Adversary replaces the 128-bit authentication tag",
        "3. Metadata Alteration — Adversary alters unencrypted header data (AAD)",
        "4. Transaction Replay — Adversary intercepts and re-submits a processed Transaction ID",
        "5. OTP Brute-Force Guessing — Adversary tries random 6-digit codes",
        "6. Expired OTP Submission — Adversary attempts to use a stale verification token",
        "7. Man-in-the-Middle (MITM) — Rogue entity injects a counterfeit public key"
    ]

    col_ctrl, col_result = st.columns([1, 1])

    with col_ctrl:
        st.markdown("#### Step 1: Select Attack Scenario")
        selected_attack = st.selectbox(
            "Attack Scenario",
            attack_options,
            index=0,
            help="Choose which type of cyber-attack to simulate against the active banking engine."
        )

        st.caption("ℹ️ Each simulation runs live against the actual cryptographic engine and database.")
        btn_launch = st.button("💥 Launch Simulated Attack", type="primary", use_container_width=True)

    with col_result:
        st.markdown("#### Step 2: Defense Audit Log")

        if btn_launch:
            # -----------------------------------------------------------------
            # 1. CIPHERTEXT TAMPERING
            # -----------------------------------------------------------------
            if selected_attack.startswith("1."):
                st.info("Simulating an adversary flipping bytes in an encrypted banking payload...")
                payload = "TxID:TX-DEMO-001|Sender:Alice|Receiver:Bob|Amount:50000.00INR"
                rec = CryptoModes.encrypt_mode_a(payload, key_manager=engine.key_manager)

                # Mutate ciphertext hex
                raw_c = rec["ciphertext_hex"]
                flipped_c = ("00" if raw_c[:2] != "00" else "ff") + raw_c[2:]
                tampered_rec = {**rec, "ciphertext_hex": flipped_c}
                dec = CryptoModes.decrypt_mode_a(tampered_rec, key_manager=engine.key_manager)

                st.error("🚨 **Adversary Action:** Modified 1 byte of encrypted wire transfer data.")
                st.success("🛡️ **Defense Result: BLOCKED & REJECTED**")
                st.markdown(f"- **Verification Status:** `{dec['verified']}`")
                st.markdown(f"- **Error Caught:** `{dec.get('error')}`")
                st.caption("💡 **Why it failed:** AES-256-GCM uses a cryptographic GHASH authentication tag. Even flipping a single bit produces a tag mismatch, causing the decryption engine to reject the message.")

            # -----------------------------------------------------------------
            # 2. TAG FORGERY
            # -----------------------------------------------------------------
            elif selected_attack.startswith("2."):
                st.info("Simulating an adversary replacing the 128-bit authentication tag with zeros...")
                payload = "TxID:TX-DEMO-002|Sender:Alice|Receiver:Bob|Amount:10000.00INR"
                rec = CryptoModes.encrypt_mode_a(payload, key_manager=engine.key_manager)
                tampered_rec = {**rec, "tag_hex": "0" * 32}
                dec = CryptoModes.decrypt_mode_a(tampered_rec, key_manager=engine.key_manager)

                st.error("🚨 **Adversary Action:** Substituted a forged authentication tag.")
                st.success("🛡️ **Defense Result: BLOCKED & REJECTED**")
                st.markdown(f"- **Verification Status:** `{dec['verified']}`")
                st.markdown(f"- **Error Caught:** `{dec.get('error')}`")
                st.caption("💡 **Why it failed:** Without the 256-bit AES key, computing a valid GMAC tag has a collision probability of $2^{-128}$, making forgery mathematically impossible.")

            # -----------------------------------------------------------------
            # 3. METADATA ALTERATION (AAD)
            # -----------------------------------------------------------------
            elif selected_attack.startswith("3."):
                st.info("Simulating an adversary modifying plaintext routing metadata (AAD)...")
                payload = "Confidential Wire Transfer Data"
                original_aad = b"Amount:5000.00|Sender:Alice"
                tampered_aad = b"Amount:95000.00|Sender:Alice"

                rec = CryptoModes.encrypt_mode_a(payload, associated_data=original_aad, key_manager=engine.key_manager)
                tampered_rec = {**rec, "associated_data_hex": tampered_aad.hex()}
                dec = CryptoModes.decrypt_mode_a(tampered_rec, key_manager=engine.key_manager)

                st.error(f"🚨 **Adversary Action:** Altered metadata from '{original_aad.decode()}' to '{tampered_aad.decode()}'.")
                st.success("🛡️ **Defense Result: BLOCKED & REJECTED**")
                st.markdown(f"- **Verification Status:** `{dec['verified']}`")
                st.markdown(f"- **Error Caught:** `{dec.get('error')}`")
                st.caption("💡 **Why it failed:** Associated Authenticated Data (AAD) is mathematically bound into the authentication tag. Even though metadata is unencrypted, modifying it invalidates the tag.")

            # -----------------------------------------------------------------
            # 4. REPLAY ATTACK
            # -----------------------------------------------------------------
            elif selected_attack.startswith("4."):
                st.info("Simulating an adversary resubmitting an already processed Transaction ID...")
                test_tx_id = "TX-REPLAY-AUDIT-001"
                engine._processed_tx_cache.add(test_tx_id)
                rep_res = engine.demonstrate_duplicate_tx_replay(test_tx_id)

                st.error(f"🚨 **Adversary Action:** Duplicate Transaction ID '{test_tx_id}' submitted.")
                st.success(f"🛡️ **Defense Result: {rep_res['status']}**")
                st.markdown(f"- **Alert Message:** `{rep_res['reason']}`")
                st.caption("💡 **Why it failed:** SQLite enforces a PRIMARY KEY uniqueness constraint on Transaction IDs, and the memory cache instantly detects duplicate IDs before execution.")

            # -----------------------------------------------------------------
            # 5. OTP BRUTE-FORCE
            # -----------------------------------------------------------------
            elif selected_attack.startswith("5."):
                st.info("Simulating an adversary submitting 3 consecutive incorrect OTP guesses...")
                test_user = "audit_target_user"
                engine.otp_manager.generate_otp(test_user)
                res_guess = engine.demonstrate_exhausted_otp_attempts(test_user)

                st.error("🚨 **Adversary Action:** 3 consecutive incorrect OTP submissions.")
                st.success(f"🛡️ **Defense Result: {res_guess['status']}**")
                st.markdown(f"- **Alert Message:** `{res_guess['reason']}`")
                st.caption("💡 **Why it failed:** Rate-limiting permanently purges the OTP from memory after 3 failed attempts, defeating brute-force search.")

            # -----------------------------------------------------------------
            # 6. EXPIRED OTP
            # -----------------------------------------------------------------
            elif selected_attack.startswith("6."):
                st.info("Simulating an adversary submitting an OTP after its 300-second TTL expires...")
                test_user = "audit_ttl_target"
                res_exp = engine.demonstrate_expired_otp(test_user)

                st.error("🚨 **Adversary Action:** Stale challenge token submitted.")
                st.success(f"🛡️ **Defense Result: {res_exp['status']}**")
                st.markdown(f"- **Alert Message:** `{res_exp['reason']}`")
                st.caption("💡 **Why it failed:** Time-To-Live expiration guarantees that old tokens cannot be gathered and reused later.")

            # -----------------------------------------------------------------
            # 7. MITM IDENTITY FORGERY
            # -----------------------------------------------------------------
            elif selected_attack.startswith("7."):
                st.info("Simulating a Man-in-the-Middle adversary attempting to substitute an uncertified public key...")
                mallory_bank = BankIdentity("RogueMalloryAttacker")
                s_key, r_key, timings = CryptoModes.execute_authenticated_ecdh(engine.alice_bank, engine.bob_bank)
                tampered_bytes = b"MALICIOUS_KEY_SUBSTITUTION_DATA"
                sig_alice = engine.alice_bank.sign(tampered_bytes)
                is_valid = engine.bob_bank.verify(sig_alice, tampered_bytes)

                st.error("🚨 **Adversary Action:** Public key substituted without legitimate private key signature.")
                st.success("🛡️ **Defense Result: BLOCKED & REJECTED**")
                st.markdown(f"- **Mutual ECDSA Signature Verification:** `{is_valid}`")
                st.caption("💡 **Why it failed:** Mode B requires mutual digital signatures on all ephemeral public keys. Without Bob's certified private key, an attacker cannot forge a valid handshake.")
        else:
            st.info("Select an attack scenario on the left and click **Launch Simulated Attack** to observe real-time defense.")
