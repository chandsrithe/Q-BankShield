"""
Q-BankShield: Page 3 Component — User Authentication & Verification
Clean, student-friendly identity verification using Argon2id password hashing
and CSPRNG Email OTP verification with single-use enforcement and simulated mailbox display.
"""

import os
import time
import streamlit as st
from ui.styles import render_header, get_glossary_help


def render_page_auth(engine):
    # Show one-time login success banner if just authenticated
    if "login_success_banner" in st.session_state:
        st.success(st.session_state.pop("login_success_banner"))

    # Active session card
    logged_user = st.session_state.get("authenticated_user")
    if logged_user:
        st.success(f"✅ **Session Active:** Successfully authenticated as **{logged_user}** (Identity Verified)")
        if st.button("🚪 Log Out", key="btn_auth_page_logout"):
            curr_token = st.session_state.get("session_token")
            if curr_token:
                engine.auth_service.destroy_session(curr_token)
            st.session_state["authenticated_user"] = None
            st.session_state["session_token"] = None
            st.session_state["active_otp_challenge"] = False
            st.session_state["pending_user"] = None
            st.rerun()
        return

    st.info("ℹ️ Please log in below or register a demonstration account to access banking transactions.")

    # -------------------------------------------------------------------------
    # MAIN LOGIN & REGISTRATION WORKFLOW
    # -------------------------------------------------------------------------
    tab_login, tab_register = st.tabs(["🔑 Login & OTP Verification", "📝 Register New Account"])

    with tab_login:
        col_cred, col_otp = st.columns([1, 1])

        with col_cred:
            st.markdown("#### Step 1: Enter Credentials")
            st.caption("Enter your registered username and password.")

            default_demo_user = os.getenv("QBS_DEMO_USER", "student_team")
            default_demo_pw = os.getenv("QBS_DEMO_PASSWORD", "Quantum2026!")

            # One-click quick fill for easy demonstration
            if st.button("📋 Pre-fill Safe Demo Credentials", key="btn_fill_demo_creds"):
                st.session_state["auth_login_user"] = default_demo_user
                st.session_state["auth_login_pw"] = default_demo_pw
                st.rerun()

            login_username = st.text_input(
                "Username",
                value=st.session_state.get("auth_login_user", default_demo_user),
                key="auth_login_user_input"
            )
            login_password = st.text_input(
                "Password",
                value=st.session_state.get("auth_login_pw", ""),
                type="password",
                key="auth_login_pw_input",
                help="Password is authenticated using Argon2id memory-hard verification."
            )

            btn_login = st.button("🔐 Verify Password & Request OTP", key="btn_login_submit", type="secondary")

            if btn_login:
                if not login_username or not login_password:
                    st.error("Please enter both username and password.")
                else:
                    t0 = time.perf_counter()
                    success, auth_user, msg = engine.auth_service.authenticate_user(login_username, login_password)
                    auth_time_ms = (time.perf_counter() - t0) * 1000.0

                    if success:
                        st.session_state["pending_user"] = login_username
                        otp_val = engine.otp_manager.generate_otp(login_username)
                        st.session_state["active_otp_challenge"] = True
                        st.session_state["latest_otp_generated"] = otp_val
                        st.success(f"Password verified ({auth_time_ms:.1f} ms). Single-use OTP code generated.")
                    else:
                        st.error(f"Authentication Failed: {msg}")
                        st.session_state["pending_user"] = None
                        st.session_state["active_otp_challenge"] = False

        with col_otp:
            st.markdown("#### Step 2: Enter Verification Code")
            pending_user = st.session_state.get("pending_user")

            if pending_user and st.session_state.get("active_otp_challenge"):
                smtp_sender = os.getenv("SMTP_SENDER_EMAIL")
                if smtp_sender:
                    st.success("📧 Live Email Active: Verification code sent via secure email.")
                else:
                    st.warning("⚠️ **Simulated OTP Delivery Active**")
                    st.caption(
                        "Live email server credentials are not configured in this offline demonstration. "
                        "The verification code has been safely delivered to your simulated inbox below."
                    )
                    sim_otp = engine.otp_manager.get_simulated_otp(pending_user)
                    st.markdown(
                        f"""
                        <div class="result-highlight">
                            <strong>📬 Simulated Mailbox for {pending_user}:</strong><br>
                            Your 6-Digit OTP Code is: <span class="hex-code" style="font-size:1.1rem; font-weight:700; color:#1d4ed8;">{sim_otp}</span><br>
                            <small style="color:#64748b;">Valid for 300 seconds. Single-use token.</small>
                        </div>
                        """,
                        unsafe_allow_html=True
                    )

                # Callback to safely populate the OTP input widget before it is instantiated
                def _cb_autofill_otp(target_user: str):
                    code = engine.otp_manager.get_simulated_otp(target_user)
                    if code:
                        st.session_state["auth_otp_input"] = code

                entered_otp = st.text_input(
                    "Enter 6-Digit OTP",
                    max_chars=6,
                    key="auth_otp_input",
                    help=get_glossary_help("OTP")
                )

                # Action buttons
                c_conf, c_auto = st.columns([2, 1])
                with c_auto:
                    if not smtp_sender:
                        st.button(
                            "⚡ Auto-Fill Code",
                            key="btn_autofill_otp",
                            on_click=_cb_autofill_otp,
                            args=(pending_user,),
                            help="Automatically fills the 6-digit verification code from your simulated mailbox."
                        )

                with c_conf:
                    btn_confirm = st.button("✅ Confirm Code & Finish Login", type="primary", key="btn_otp_confirm")

                if btn_confirm:
                    if not entered_otp:
                        st.error("Please enter the 6-digit verification code.")
                    else:
                        ok, otp_msg = engine.otp_manager.verify_otp(pending_user, entered_otp)
                        if ok:
                            session_token = engine.auth_service.create_session(pending_user)
                            st.session_state["session_token"] = session_token
                            st.session_state["authenticated_user"] = pending_user
                            st.session_state["active_otp_challenge"] = False
                            st.session_state["login_success_banner"] = f"🎉 **Login Verified!** Welcome, **{pending_user}**. Authenticated session established."
                            st.session_state.pop("auth_otp_input", None)
                            st.rerun()
                        else:
                            st.error(f"OTP Verification Failed: {otp_msg}")
            else:
                st.caption("Complete Step 1 on the left to receive an active verification code challenge.")

    # -------------------------------------------------------------------------
    # TAB 2: USER REGISTRATION
    # -------------------------------------------------------------------------
    with tab_register:
        st.markdown("#### Create a Safe Demo Account")
        st.caption("New passwords are automatically hashed with Argon2id before storage.")

        reg_user = st.text_input("Choose Username", key="reg_username")
        reg_email = st.text_input("Email Address", key="reg_email")
        reg_pw1 = st.text_input("Password (min 8 chars, 1 letter, 1 digit)", type="password", key="reg_pw1")
        reg_pw2 = st.text_input("Confirm Password", type="password", key="reg_pw2")

        if st.button("📝 Register Account", key="btn_register_submit"):
            if reg_pw1 != reg_pw2:
                st.error("Passwords do not match.")
            elif not reg_user or not reg_email or not reg_pw1:
                st.error("All registration fields are required.")
            else:
                ok, msg = engine.auth_service.register_user(reg_user, reg_email, reg_pw1)
                if ok:
                    st.success(f"Account '{reg_user}' created! You can now log in above.")
                else:
                    st.error(f"Registration Failed: {msg}")

    # -------------------------------------------------------------------------
    # TECHNICAL SPECIFICATIONS EXPANDER
    # -------------------------------------------------------------------------
    st.markdown("---")
    with st.expander("🔍 View Technical Details (Argon2id Parameters & Defenses)", expanded=False):
        st.markdown("""
        - **Password Hashing:** Argon2id (64 MB memory cost, 3 iterations, 2 threads)
        - **OTP Generation:** Cryptographically secure pseudo-random number generator (CSPRNG via `secrets`)
        - **Rate Limiting:** Challenges expire after 300 seconds or after 3 failed attempts
        - **Timing Attack Protection:** Constant-time verification prevents attacker enumeration
        """)
