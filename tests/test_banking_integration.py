"""
Comprehensive integration, security, and persistence tests for Q-BankShield:
- End-to-end banking transactions (Mode A, Mode B, and Dual Comparison)
- Account parameter validation (zero, negative, malformed, identical accounts)
- SQLite database persistence and transaction history query
- Active Security Demonstrations:
  * Brute-force credential guessing detection
  * Invalid OTP and attempt exhaustion
  * Expired challenge rejection
  * Duplicate Transaction ID replay prevention
  * Ciphertext bit-flipping detection (AES-GCM InvalidTag)
  * AAD metadata tampering detection
  * Authentication tag forgery detection
  * Unauthorized transaction rejection
"""

import pytest
import os
from core.banking_engine import BankingEngine
from core.banking_db import BankingDatabase


@pytest.fixture
def test_engine(tmp_path):
    """Provides an isolated BankingEngine instance with an independent temporary SQLite database."""
    db_file = str(tmp_path / "test_banking.db")
    engine = BankingEngine(db_path=db_file)
    return engine


class TestBankingWorkflowAndValidation:
    def test_parameter_validation_rejections(self, test_engine):
        user = "student_team"
        pw = "Quantum2026!"
        otp = test_engine.otp_manager.generate_otp(user)

        # 1. Negative amount
        res_neg = test_engine.execute_transaction(
            user, pw, otp, "Alice", "Bob", amount=-500.0, tx_id="TX-VAL-01"
        )
        assert res_neg["status"] == "REJECTED"
        assert res_neg["phase"] == "PARAMETER_VALIDATION"
        assert "greater than zero" in res_neg["reason"]

        # 2. Zero amount
        otp = test_engine.otp_manager.generate_otp(user)
        res_zero = test_engine.execute_transaction(
            user, pw, otp, "Alice", "Bob", amount=0.0, tx_id="TX-VAL-02"
        )
        assert res_zero["status"] == "REJECTED"
        assert "greater than zero" in res_zero["reason"]

        # 3. Identical sender and receiver
        otp = test_engine.otp_manager.generate_otp(user)
        res_same = test_engine.execute_transaction(
            user, pw, otp, "Alice", "Alice", amount=1000.0, tx_id="TX-VAL-03"
        )
        assert res_same["status"] == "REJECTED"
        assert "cannot be identical" in res_same["reason"]

    def test_successful_mode_a_transaction(self, test_engine):
        user = "student_team"
        pw = "Quantum2026!"
        otp = test_engine.otp_manager.generate_otp(user)

        res = test_engine.execute_transaction(
            username=user, password=pw, otp_entered=otp,
            sender="Alice_Acc", receiver="Bob_Store", amount=2500.0,
            encryption_mode="MODE_A"
        )
        assert res["status"] == "SUCCESS"
        assert "mode_a" in res["modes_executed"]
        assert "mode_b" not in res["modes_executed"]
        assert res["modes_executed"]["mode_a"]["decryption_verified"] is True

        # Verify persisted in SQLite database
        db_tx = test_engine.db.get_transaction(res["transaction_id"])
        assert db_tx is not None
        assert db_tx["status"] == "SUCCESS"
        assert db_tx["mode"] == "MODE_A"

    def test_successful_mode_b_transaction(self, test_engine):
        user = "student_team"
        pw = "Quantum2026!"
        otp = test_engine.otp_manager.generate_otp(user)

        res = test_engine.execute_transaction(
            username=user, password=pw, otp_entered=otp,
            sender="AlphaBank", receiver="BetaBank", amount=75000.0,
            encryption_mode="MODE_B"
        )
        assert res["status"] == "SUCCESS"
        assert "mode_b" in res["modes_executed"]
        assert res["modes_executed"]["mode_b"]["decryption_verified"] is True
        assert res["modes_executed"]["mode_b"]["handshake_time_ms"] > 0

    def test_dual_mode_comparison_transaction(self, test_engine):
        user = "student_team"
        pw = "Quantum2026!"
        otp = test_engine.otp_manager.generate_otp(user)

        res = test_engine.execute_transaction(
            username=user, password=pw, otp_entered=otp,
            sender="Corporate_Sender", receiver="Vendor_Receiver", amount=12000.0,
            encryption_mode="BOTH"
        )
        assert res["status"] == "SUCCESS"
        assert "mode_a" in res["modes_executed"]
        assert "mode_b" in res["modes_executed"]
        assert res["mode_a"]["decryption_verified"] is True
        assert res["mode_b"]["decryption_verified"] is True

    def test_persistence_and_ledger_listing(self, test_engine):
        user = "student_team"
        pw = "Quantum2026!"

        for i in range(3):
            otp = test_engine.otp_manager.generate_otp(user)
            test_engine.execute_transaction(
                user, pw, otp, f"Sender_{i}", f"Receiver_{i}", amount=100.0 * (i + 1),
                tx_id=f"TX-PERSIST-{i:03d}"
            )

        history = test_engine.db.list_transactions(limit=10)
        assert len(history) == 3
        tx_ids = [item["tx_id"] for item in history]
        assert "TX-PERSIST-000" in tx_ids
        assert "TX-PERSIST-001" in tx_ids
        assert "TX-PERSIST-002" in tx_ids


class TestSecurityDemonstrations:
    def test_demonstrate_invalid_login(self, test_engine):
        report = test_engine.demonstrate_invalid_login("student_team", "IncorrectGuess!")
        assert report["attack_blocked"] is True
        assert report["status"] == "BLOCKED"

    def test_demonstrate_invalid_otp(self, test_engine):
        report = test_engine.demonstrate_invalid_otp("student_team")
        assert report["attack_blocked"] is True
        assert report["status"] == "BLOCKED"
        assert "attempt(s) remaining" in report["result_message"]

    def test_demonstrate_expired_otp(self, test_engine):
        report = test_engine.demonstrate_expired_otp("student_team")
        assert report["attack_blocked"] is True
        assert report["status"] == "BLOCKED"
        assert "expired" in report["result_message"]

    def test_demonstrate_exhausted_otp_attempts(self, test_engine):
        report = test_engine.demonstrate_exhausted_otp_attempts("student_team")
        assert report["attack_blocked"] is True
        assert report["challenge_invalidated"] is True
        assert report["status"] == "BLOCKED"

    def test_demonstrate_duplicate_tx_replay(self, test_engine):
        user = "student_team"
        pw = "Quantum2026!"
        otp = test_engine.otp_manager.generate_otp(user)
        initial_tx = test_engine.execute_transaction(
            user, pw, otp, "Alice", "Bob", amount=500.0, tx_id="TX-REPLAY-TARGET"
        )
        assert initial_tx["status"] == "SUCCESS"

        # Demonstrate replay attack
        replay_report = test_engine.demonstrate_duplicate_tx_replay("TX-REPLAY-TARGET")
        assert replay_report["attack_blocked"] is True
        assert replay_report["status"] == "BLOCKED"
        assert "Duplicate Transaction ID" in replay_report["result_message"]

    def test_demonstrate_ciphertext_tampering(self, test_engine):
        user = "student_team"
        pw = "Quantum2026!"
        otp = test_engine.otp_manager.generate_otp(user)
        tx = test_engine.execute_transaction(user, pw, otp, "Alice", "Bob", amount=1000.0)

        tamper_report = test_engine.demonstrate_ciphertext_tampering(tx)
        assert tamper_report["attack_detected"] is True
        assert tamper_report["status"] == "DETECTED_AND_REJECTED"
        assert "InvalidTag" in tamper_report["cryptographic_error"]

    def test_demonstrate_aad_metadata_tampering(self, test_engine):
        user = "student_team"
        pw = "Quantum2026!"
        otp = test_engine.otp_manager.generate_otp(user)
        tx = test_engine.execute_transaction(user, pw, otp, "Alice", "Bob", amount=1000.0)

        tamper_report = test_engine.demonstrate_aad_metadata_tampering(tx)
        assert tamper_report["attack_detected"] is True
        assert tamper_report["status"] == "DETECTED_AND_REJECTED"
        assert "InvalidTag" in tamper_report["cryptographic_error"]

    def test_demonstrate_tag_tampering(self, test_engine):
        user = "student_team"
        pw = "Quantum2026!"
        otp = test_engine.otp_manager.generate_otp(user)
        tx = test_engine.execute_transaction(user, pw, otp, "Alice", "Bob", amount=1000.0)

        tamper_report = test_engine.demonstrate_tag_tampering(tx)
        assert tamper_report["attack_detected"] is True
        assert tamper_report["status"] == "DETECTED_AND_REJECTED"
        assert "InvalidTag" in tamper_report["cryptographic_error"]
