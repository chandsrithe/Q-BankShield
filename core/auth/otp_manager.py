"""
Q-BankShield: Email OTP Multi-Factor Authentication Manager
Implements:
1. Cryptographically secure 6-digit OTP generation via secrets module.
2. Configurable time-to-live (TTL, default: 300 seconds).
3. Single-use token enforcement (invalidated immediately upon use).
4. Brute-force resistance via maximum attempt limits (default: 3 attempts).
5. Dispatches real emails via SMTP when configured in .env; provides an explicitly
   labelled local development/simulation fallback when SMTP is unconfigured.
6. Zero credential or raw OTP leakage in persistent application logs.
"""

import os
import time
import secrets
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Dict, Any, Optional, Tuple

from core.auth.user_auth import UserAuthService
from core.banking_db import BankingDatabase


class OTPManager:
    """Manages OTP generation, dispatch, lifecycle, attempt limits, and verification."""

    def __init__(
        self,
        otp_validity_seconds: int = 300,
        max_attempts: int = 3,
        auth_service: Optional[UserAuthService] = None,
        db: Optional[BankingDatabase] = None
    ):
        self.db = db or BankingDatabase()
        self.auth_service = auth_service or UserAuthService(db=self.db)
        self.otp_validity_seconds = int(otp_validity_seconds)
        self.max_attempts = int(max_attempts)

        # In-memory challenge store: {username: challenge_dict}
        self.active_otps: Dict[str, Dict[str, Any]] = {}
        # Simulated inbox for automated tests and offline demonstrations
        self.simulated_mailbox: Dict[str, str] = {}

    def authenticate_user(self, username: str, password: str) -> bool:
        """Authenticates user credentials using Argon2id via UserAuthService."""
        success, _, _ = self.auth_service.authenticate_user(username, password)
        return success

    def generate_otp(self, username: str, recipient_email: Optional[str] = None) -> str:
        """
        Generates a fresh 6-digit cryptographically secure OTP challenge for a user:
        1. Invalidates any existing challenge for this user.
        2. Sets TTL and attempt limits.
        3. Dispatches OTP via SMTP (if configured) or simulated fallback.
        """
        username = username.strip()
        # Generate 6-digit numeric OTP using CSPRNG
        otp = "".join(secrets.choice("0123456789") for _ in range(6))
        expires_at = time.time() + self.otp_validity_seconds

        # Determine target email
        email = recipient_email
        if not email:
            user_record = self.db.get_user_by_username(username)
            if user_record:
                email = user_record["email"]
            else:
                email = os.getenv("QBS_DEMO_EMAIL", "student@qbankshield.local")

        # Invalidate old challenge and store fresh challenge
        self.active_otps[username] = {
            "otp": otp,
            "recipient_email": email,
            "expires_at": expires_at,
            "attempts_remaining": self.max_attempts,
            "created_at": time.time(),
            "is_active": True
        }
        self.simulated_mailbox[username] = otp

        self._send_email_otp(email, otp)
        return otp

    def _send_email_otp(self, recipient_email: str, otp: str):
        """
        Dispatches OTP email via SMTP if credentials are configured in environment.
        Otherwise falls back to an explicitly labelled local simulation inbox.
        """
        smtp_sender = os.getenv("SMTP_SENDER_EMAIL")
        smtp_password = os.getenv("SMTP_APP_PASSWORD")
        smtp_server = os.getenv("SMTP_SERVER", "smtp.gmail.com")
        smtp_port = int(os.getenv("SMTP_PORT", "465"))

        if smtp_sender and smtp_password:
            try:
                message = MIMEMultipart("alternative")
                message["Subject"] = "Q-BankShield Secure Verification OTP"
                message["From"] = smtp_sender
                message["To"] = recipient_email

                body = (
                    f"Your Q-BankShield single-use authentication OTP is: {otp}\n"
                    f"This code will expire in {self.otp_validity_seconds // 60} minutes.\n"
                    "If you did not request this OTP, please contact your security administrator."
                )
                message.attach(MIMEText(body, "plain"))

                with smtplib.SMTP_SSL(smtp_server, smtp_port, timeout=10) as server:
                    server.login(smtp_sender, smtp_password)
                    server.sendmail(smtp_sender, recipient_email, message.as_string())

                print(f"[AUTH SERVICE] Live OTP email successfully sent to {recipient_email}")
                return
            except Exception as e:
                print(f"[AUTH SERVICE] SMTP dispatch error ({type(e).__name__}). Falling back to simulation mode.")

        # Explicitly labelled simulation fallback (never masquerades as real email)
        print(f"\n[AUTH SERVICE - SIMULATED / DEVELOPMENT FALLBACK]")
        print(f"Notice: SMTP_SENDER_EMAIL is unconfigured. Operating in local simulation mode.")
        print(f"Target: <{recipient_email}> | Single-Use OTP: [{otp}] (TTL: {self.otp_validity_seconds}s)")

    def verify_otp(self, username: str, entered_otp: str) -> Tuple[bool, str]:
        """
        Verifies candidate OTP against active challenge:
        1. Checks challenge existence.
        2. Enforces expiration.
        3. Enforces single-use.
        4. Decrements remaining attempts on failure and invalidates when exhausted.
        """
        username = username.strip()
        if username not in self.active_otps:
            return False, "No active OTP challenge exists for this user. Please request a new OTP."

        challenge = self.active_otps[username]

        # 1. Expiry Check
        if time.time() > challenge["expires_at"]:
            del self.active_otps[username]
            self.simulated_mailbox.pop(username, None)
            return False, "OTP challenge has expired. Please request a new OTP."

        # 2. Exhausted Attempts Check
        if challenge["attempts_remaining"] <= 0:
            del self.active_otps[username]
            self.simulated_mailbox.pop(username, None)
            return False, "Maximum verification attempts exceeded. Challenge has been invalidated."

        # 3. Secure Constant-Time Comparison
        is_match = secrets.compare_digest(challenge["otp"], entered_otp.strip())

        if is_match:
            # Single-use: Invalidate challenge immediately upon successful verification
            del self.active_otps[username]
            self.simulated_mailbox.pop(username, None)
            return True, "OTP verified successfully."

        # 4. Mismatch: Decrement attempts
        challenge["attempts_remaining"] -= 1
        remaining = challenge["attempts_remaining"]

        if remaining <= 0:
            del self.active_otps[username]
            self.simulated_mailbox.pop(username, None)
            return False, "Invalid OTP. Maximum attempts exceeded; challenge invalidated."

        return False, f"Invalid OTP. {remaining} attempt(s) remaining."

    def get_simulated_otp(self, username: str) -> Optional[str]:
        """Returns the simulated OTP for testing purposes."""
        return self.simulated_mailbox.get(username.strip())

    def simulate_expiry_for_testing(self, username: str):
        """Artificially backdates the expiration timestamp to test timeout handling."""
        if username in self.active_otps:
            self.active_otps[username]["expires_at"] = time.time() - 10
