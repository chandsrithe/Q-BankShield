"""
Unit and security tests for Q-BankShield User Authentication and Email OTP Service:
- Argon2id password hashing and timing-resistant verification
- Registration validation and duplicate conflict handling
- Cryptographic OTP generation (6 digits CSPRNG)
- Single-use token enforcement and replay prevention
- TTL expiry and attempt lockout thresholds
- SMTP fallback simulation
"""

import pytest
import time
from core.banking_db import BankingDatabase
from core.auth.user_auth import UserAuthService
from core.auth.otp_manager import OTPManager


@pytest.fixture
def auth_components(tmp_path):
    """Provides isolated test database, auth service, and OTP manager."""
    db_file = str(tmp_path / "test_auth.db")
    db = BankingDatabase(db_path=db_file)
    auth = UserAuthService(db=db)
    otp_mgr = OTPManager(otp_validity_seconds=5, max_attempts=3, auth_service=auth, db=db)
    return db, auth, otp_mgr


class TestUserAuthentication:
    def test_registration_and_argon2id_hashing(self, auth_components):
        db, auth, _ = auth_components
        success, msg = auth.register_user("testuser_1", "user1@bank.local", "StrongPass2026!")
        assert success is True
        assert "registered successfully" in msg

        # Verify password is not plaintext in database
        raw_record = db.get_user_by_username("testuser_1")
        assert raw_record is not None
        assert raw_record["password_hash"].startswith("$argon2id$")
        assert "StrongPass2026!" not in raw_record["password_hash"]

    def test_duplicate_username_and_email_rejection(self, auth_components):
        db, auth, _ = auth_components
        auth.register_user("unique_alice", "alice@domain.local", "Password123!")

        # Duplicate username
        ok_dup_user, msg_user = auth.register_user("unique_alice", "other@domain.local", "Password123!")
        assert ok_dup_user is False
        assert "already registered" in msg_user

        # Duplicate email
        ok_dup_email, msg_email = auth.register_user("charlie", "alice@domain.local", "Password123!")
        assert ok_dup_email is False
        assert "already registered to another account" in msg_email

    def test_weak_password_rejection(self, auth_components):
        _, auth, _ = auth_components
        # Too short (<8 chars)
        ok1, msg1 = auth.register_user("shorty", "short@domain.local", "Short1")
        assert ok1 is False
        assert "at least 8 characters" in msg1

        # No digits
        ok2, msg2 = auth.register_user("nodigit", "nodigit@domain.local", "LettersOnlyPass")
        assert ok2 is False
        assert "at least one digit" in msg2

    def test_successful_login_verification(self, auth_components):
        _, auth, _ = auth_components
        auth.register_user("bob_account", "bob@bank.local", "QuantumKey2026!")

        auth_ok, msg, safe_user = auth.authenticate_user("bob_account", "QuantumKey2026!")
        assert auth_ok is True
        assert safe_user["username"] == "bob_account"
        assert safe_user["email"] == "bob@bank.local"
        # Ensure password hash is NEVER present in user object
        assert "password" not in safe_user
        assert "password_hash" not in safe_user

    def test_invalid_password_and_unknown_user(self, auth_components):
        _, auth, _ = auth_components
        auth.register_user("carol_user", "carol@bank.local", "Secret2026!")

        # Wrong password
        ok_bad_pw, msg_pw, user_pw = auth.authenticate_user("carol_user", "WrongPassword999!")
        assert ok_bad_pw is False
        assert user_pw is None

        # Unknown username
        ok_nonexistent, msg_non, user_non = auth.authenticate_user("nonexistent_user", "AnyPassword123!")
        assert ok_nonexistent is False
        assert user_non is None


class TestEmailOTPService:
    def test_otp_generation_format(self, auth_components):
        _, _, otp_mgr = auth_components
        otp = otp_mgr.generate_otp("student_team")
        assert len(otp) == 6
        assert otp.isdigit()

    def test_valid_otp_verification_and_single_use(self, auth_components):
        _, _, otp_mgr = auth_components
        otp = otp_mgr.generate_otp("student_team")

        # 1. First verification must succeed
        ok, msg = otp_mgr.verify_otp("student_team", otp)
        assert ok is True
        assert "verified successfully" in msg

        # 2. Re-use of identical OTP must fail (Single-use enforcement)
        ok_reuse, msg_reuse = otp_mgr.verify_otp("student_team", otp)
        assert ok_reuse is False
        assert "No active OTP challenge exists" in msg_reuse

    def test_incorrect_otp_attempt_limits(self, auth_components):
        _, _, otp_mgr = auth_components
        otp = otp_mgr.generate_otp("student_team")

        # Attempt 1: Wrong guess
        ok1, msg1 = otp_mgr.verify_otp("student_team", "000000")
        assert ok1 is False
        assert "2 attempt(s) remaining" in msg1

        # Attempt 2: Wrong guess
        ok2, msg2 = otp_mgr.verify_otp("student_team", "111111")
        assert ok2 is False
        assert "1 attempt(s) remaining" in msg2

        # Attempt 3: Wrong guess -> Invalidates challenge
        ok3, msg3 = otp_mgr.verify_otp("student_team", "222222")
        assert ok3 is False
        assert "Maximum attempts exceeded" in msg3
        assert "student_team" not in otp_mgr.active_otps

    def test_otp_expiration_timeout(self, auth_components):
        _, _, otp_mgr = auth_components
        otp = otp_mgr.generate_otp("student_team")

        # Simulate expiration
        otp_mgr.simulate_expiry_for_testing("student_team")
        ok_exp, msg_exp = otp_mgr.verify_otp("student_team", otp)
        assert ok_exp is False
        assert "expired" in msg_exp
        assert "student_team" not in otp_mgr.active_otps

    def test_simulated_mailbox_fallback(self, auth_components):
        """When SMTP environment variables are unset, OTP is accessible via simulated mailbox."""
        _, _, otp_mgr = auth_components
        otp = otp_mgr.generate_otp("student_team")
        retrieved_sim_otp = otp_mgr.get_simulated_otp("student_team")
        assert retrieved_sim_otp == otp
