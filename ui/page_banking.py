"""
Q-BankShield: Page 3 — Secure Banking Transaction
Provides user authentication (Argon2id + single-use Email OTP) and, once verified,
enables the banking transaction form with Mode A / Mode B encryption,
transaction receipts, replay attack defense, and persistent SQLite transaction history.
"""

import os
import streamlit as st
from ui.styles import render_header, get_glossary_help
from ui.page_auth import render_page_auth


def render_page_banking(engine):
    render_header(
        title="Secure Banking Transaction Terminal",
        subtitle="End-to-end banking transactions protected by Argon2id authentication, Email OTP, and authenticated encryption.",
        category="Banking Operations & Multi-Factor Security"
    )

    st.warning("⚠️ **Educational Simulation Notice:** This terminal operates entirely with synthetic dummy accounts and simulated balances. No real money or actual bank accounts are ever used.")

    # -------------------------------------------------------------------------
    # AUTHENTICATION STATE EVALUATION
    # -------------------------------------------------------------------------
    logged_user = st.session_state.get("authenticated_user")
    session_token = st.session_state.get("session_token")

    if logged_user and session_token:
        # Validate that the session is still active
        is_valid, user_from_session = engine.auth_service.validate_session(session_token)
        if is_valid and user_from_session == logged_user:
            active_user = logged_user
        else:
            logged_user = None
            session_token = None
            st.session_state["authenticated_user"] = None
            st.session_state["session_token"] = None
            active_user = None
    else:
        active_user = None

    # -------------------------------------------------------------------------
    # STEP 1: AUTHENTICATION IF NOT LOGGED IN
    # -------------------------------------------------------------------------
    if not active_user:
        st.info("🔒 **Step 1: Identity Authentication Required** — Please log in with your credentials and verify the email OTP challenge below to access the banking transaction terminal.")
        render_page_auth(engine)
        return

    # -------------------------------------------------------------------------
    # ACTIVE USER SESSION BANNER & LOGOUT
    # -------------------------------------------------------------------------
    c_user_banner, c_user_logout = st.columns([3, 1])
    with c_user_banner:
        st.success(f"👤 **Authenticated Session Active:** Transacting as **{active_user}** (Identity Verified)")
    with c_user_logout:
        if st.button("🚪 Log Out", key="btn_banking_session_logout", use_container_width=True):
            if session_token:
                engine.auth_service.destroy_session(session_token)
            st.session_state["authenticated_user"] = None
            st.session_state["session_token"] = None
            st.session_state["active_otp_challenge"] = False
            st.session_state["pending_user"] = None
            st.rerun()

    # -------------------------------------------------------------------------
    # STEP 2: TRANSACTION FORM & RECEIPT
    # -------------------------------------------------------------------------
    col_tx_form, col_tx_receipt = st.columns([1, 1])

    with col_tx_form:
        st.markdown("#### Step 2: Transfer Authorization Form")

        # Demonstration accounts
        sender_accounts = [
            f"{active_user}_Primary_Account (Demo #1001)",
            "Alice_Checking_Account (Demo #1002)",
            "Central_Reserve_Pool (Demo #9001)",
            "Corporate_Treasury (Demo #4002)"
        ]
        receiver_accounts = [
            "Bob_Savings_Account (Demo #2002)",
            "Merchant_Partner_Store (Demo #5001)",
            "Supplier_Logistics_Account (Demo #7003)"
        ]

        sender_choice = st.selectbox("Sender Account", sender_accounts, index=0)
        receiver_choice = st.selectbox("Beneficiary Account", receiver_accounts, index=0)

        # Extract account names
        sender_name = sender_choice.split(" ")[0]
        receiver_name = receiver_choice.split(" ")[0]

        c_amt, c_curr = st.columns([2, 1])
        with c_amt:
            tx_amount = st.number_input("Transfer Amount", min_value=10.0, value=5000.0, step=100.0, key="stage5_tx_amount")
        with c_curr:
            tx_currency = st.selectbox("Currency", ["INR", "USD", "EUR"], index=0, key="stage5_tx_curr")

        tx_description = st.text_input("Payment Description", value="Project Evaluation Demonstration Wire Transfer")

        # Exactly two encryption choices (Comparative Dual Run removed)
        mode_options = [
            "Mode A — Fast AES-256-GCM (Symmetric)",
            "Mode B — Authenticated ECDH + AES (Forward Secrecy)"
        ]
        selected_mode_label = st.selectbox("Encryption Protection Mode", mode_options, index=0)
        mode_key = "MODE_A" if "Mode A" in selected_mode_label else "MODE_B"

        # ---------------------------------------------------------------------
        # APPROVAL OTP STEP
        # ---------------------------------------------------------------------
        st.markdown("##### 📱 Multi-Factor Transfer Approval")

        # Callback to safely populate the OTP input widget before it is instantiated
        def _cb_autofill_tx_otp(target_user: str):
            code = engine.otp_manager.get_simulated_otp(target_user)
            if code:
                st.session_state["stage5_entered_otp_input"] = code

        c_req, c_fill = st.columns([1, 1])

        with c_req:
            if st.button("📱 Request Approval OTP", key="btn_stage5_req_otp"):
                engine.otp_manager.generate_otp(active_user)
                st.session_state["stage5_entered_otp_input"] = ""
                st.success("Approval OTP generated! Check simulated mailbox below.")
                st.rerun()

        with c_fill:
            st.button(
                "⚡ Auto-Fill Code",
                key="btn_stage5_autofill",
                on_click=_cb_autofill_tx_otp,
                args=(active_user,),
                help="Automatically fills the active verification code from your simulated mailbox."
            )

        # Simulated Mailbox Helper
        active_sim_otp = engine.otp_manager.get_simulated_otp(active_user)
        if active_sim_otp:
            st.caption(f"📬 Simulated Mailbox: Current valid OTP code is `[{active_sim_otp}]`")

        # Clear OTP input if marked by previous successful transaction before widget renders
        if st.session_state.pop("stage5_clear_otp", False):
            st.session_state["stage5_entered_otp_input"] = ""

        entered_tx_otp = st.text_input(
            "Enter 6-Digit Approval OTP",
            max_chars=6,
            key="stage5_entered_otp_input",
            help="6-digit verification code required to authorize this transfer."
        )

        btn_process_tx = st.button("💸 Authorize & Process Transaction", type="primary", use_container_width=True)

    with col_tx_receipt:
        st.markdown("#### Step 3: Transaction Receipt & Status")

        if btn_process_tx:
            if not entered_tx_otp:
                st.error("Please provide the 6-digit approval OTP code.")
            else:
                with st.spinner("Executing cryptographic protection and committing to ACID ledger..."):
                    tx_id = engine.generate_unique_tx_id()
                    res = engine.execute_banking_transaction(
                        username=active_user,
                        session_token=session_token,
                        otp_entered=entered_tx_otp,
                        sender=sender_name,
                        receiver=receiver_name,
                        amount=float(tx_amount),
                        currency=tx_currency,
                        description=tx_description,
                        tx_id=tx_id,
                        encryption_mode=mode_key
                    )
                    st.session_state["stage5_latest_receipt"] = res
                    if res.get("status") == "SUCCESS":
                        # Mark OTP to be cleared on next rerun before widget renders
                        st.session_state["stage5_clear_otp"] = True

        latest_res = st.session_state.get("stage5_latest_receipt")

        if latest_res:
            if latest_res.get("status") == "SUCCESS":
                # Clean Receipt Card
                st.markdown(f"""
                <div class="receipt-card">
                    <div class="receipt-title">🧾 OFFICIAL TRANSACTION RECEIPT</div>
                    <hr style="margin: 0.5rem 0; border: none; border-top: 1px solid #bbf7d0;">
                    <p><strong>Transaction ID:</strong> <span class="hex-code">{latest_res['transaction_id']}</span></p>
                    <p><strong>Amount:</strong> <span style="font-size:1.15rem; font-weight:700; color:#15803d;">{latest_res['amount']:,.2f} {latest_res['currency']}</span></p>
                    <p><strong>Sender:</strong> {latest_res['sender']} ➔ <strong>Beneficiary:</strong> {latest_res['receiver']}</p>
                    <p><strong>Encryption Mode:</strong> {selected_mode_label}</p>
                    <p><strong>Transaction Status:</strong> <span style="color:#15803d; font-weight:700;">✅ SUCCESS (Committed to SQLite)</span></p>
                    <p><strong>Integrity Verification:</strong> <span style="color:#15803d; font-weight:700;">🛡️ VERIFIED (Authentic & Tamper-Free)</span></p>
                    <p style="margin-bottom:0;"><small style="color:#64748b;">Timestamp: {latest_res['timestamp']} | Ledger Commit: Active</small></p>
                </div>
                """, unsafe_allow_html=True)

                # -------------------------------------------------------------
                # REPLAY ATTACK DEMONSTRATION
                # -------------------------------------------------------------
                st.markdown("---")
                st.markdown("#### 🛡️ Replay Protection Demonstration")
                st.caption(
                    "What happens if an attacker intercepts this transaction and tries to resubmit it "
                    "to transfer the funds a second time?"
                )

                if st.button("🔁 Re-Submit Duplicate Transaction ID", key="btn_stage5_test_replay"):
                    fresh_otp = engine.otp_manager.generate_otp(active_user)
                    rep_res = engine.execute_banking_transaction(
                        username=active_user,
                        session_token=session_token,
                        otp_entered=fresh_otp,
                        sender="Adversary_Interception",
                        receiver="Rogue_Mallory_Account",
                        amount=float(tx_amount),
                        currency=tx_currency,
                        description="Duplicate Replay Fraud Attempt",
                        tx_id=latest_res['transaction_id'],
                        encryption_mode=mode_key
                    )

                    if rep_res["status"] == "REJECTED":
                        st.success(
                            f"🛡️ **REPLAY ATTACK BLOCKED & REJECTED!**  \n"
                            f"**Reason:** {rep_res['reason']}  \n"
                            f"**Defense:** The SQLite database primary key uniqueness constraint and memory cache detected that "
                            f"Transaction ID `{latest_res['transaction_id']}` was already processed. The duplicate transfer was aborted."
                        )
                    else:
                        st.error("Replay check failed!")
            else:
                st.error(f"❌ **Transaction Rejected:** {latest_res.get('reason')}")
                st.caption(f"Rejection Phase: `{latest_res.get('phase')}`")
        else:
            st.info("Fill out the authorization form on the left and click **Authorize & Process Transaction** to generate a live receipt.")

    # -------------------------------------------------------------------------
    # PERSISTENT SQLITE DATABASE LEDGER
    # -------------------------------------------------------------------------
    st.markdown("---")
    with st.expander("🔍 View Persistent Relational Ledger (`data/qbankshield.db`)", expanded=False):
        st.caption("All successful transactions are permanently committed to the SQLite relational database:")
        recent_records = engine.db.list_transactions(limit=10)
        if recent_records:
            st.dataframe(recent_records, use_container_width=True)
        else:
            st.write("No transactions recorded yet.")
