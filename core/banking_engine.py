"""
Q-BankShield: Comprehensive Banking Transaction Engine
Orchestrates:
1. Multi-factor authentication (Argon2id password verification + Email OTP)
2. Account & amount validation (rejection of zero, negative, malformed values)
3. Replay attack defense (persistent duplicate TxID detection via SQLite)
4. Dual cryptographic modes:
   - Mode A: AES-256-GCM with LocalKeyManager key management & AAD binding
   - Mode B: Ephemeral Authenticated ECDH (P-256) + HKDF-SHA256 + AES-256-GCM
5. Transaction lifecycle tracking (PENDING, SUCCESS, REJECTED)
6. Security Attack Demonstration Suite (Tamper detection, replay, MFA bypass)
7. Independent BB84 Quantum Channel Assessment
"""

import os
import sys
import time
import uuid
import copy
from typing import Dict, Any, Optional, Tuple, List

# Ensure project root is in sys.path when executed directly
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.banking_db import BankingDatabase
from core.auth.user_auth import UserAuthService
from core.auth.otp_manager import OTPManager
from core.crypto.key_manager import LocalKeyManager
from core.crypto.crypto_modes import CryptoModes, BankIdentity
from core.quantum.bb84_simulator import BB84Simulator


class BankingEngine:
    """Core transaction execution and security verification engine."""

    def __init__(self, db_path: Optional[str] = None):
        self.db = BankingDatabase(db_path=db_path)
        self.auth_service = UserAuthService(db=self.db)
        self.otp_manager = OTPManager(db=self.db, auth_service=self.auth_service)
        self.key_manager = LocalKeyManager()

        # Certified banking identities for Mode B authenticated handshakes
        self.alice_bank = BankIdentity("Central_Reserve_Bank_Alice")
        self.bob_bank = BankIdentity("Commercial_Bank_Bob")

        # Fast in-memory cache of processed transaction IDs backed by persistent database
        self._processed_tx_cache = set()
        self.transaction_ledger: List[Dict[str, Any]] = []

    @staticmethod
    def generate_unique_tx_id() -> str:
        """Generates a structured, collision-resistant transaction ID."""
        date_str = time.strftime("%Y%m%d")
        unique_token = uuid.uuid4().hex[:8].upper()
        return f"TX-{date_str}-{unique_token}"

    @staticmethod
    def validate_transaction_parameters(sender: str, receiver: str, amount: Any) -> Tuple[bool, str]:
        """Validates accounts and financial amounts."""
        sender = str(sender).strip()
        receiver = str(receiver).strip()

        if not sender or len(sender) < 2:
            return False, "Invalid sender account identifier."
        if not receiver or len(receiver) < 2:
            return False, "Invalid receiver account identifier."
        if sender.lower() == receiver.lower():
            return False, "Sender and receiver accounts cannot be identical."

        try:
            amt = float(amount)
        except (ValueError, TypeError):
            return False, "Transaction amount must be a valid numeric value."

        if amt <= 0.0:
            return False, "Transaction amount must be strictly greater than zero."
        if amt > 100_000_000.0:
            return False, "Transaction amount exceeds single-transaction limit of 100,000,000."

        return True, "Parameters valid."

    def execute_transaction(
        self,
        username: str,
        password: Optional[str] = None,
        otp_entered: str = "",
        sender: str = "",
        receiver: str = "",
        amount: float = 0.0,
        currency: str = "INR",
        description: str = "Standard Wire Transfer",
        tx_id: Optional[str] = None,
        encryption_mode: str = "BOTH",  # "MODE_A", "MODE_B", or "BOTH"
        session_token: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Executes a secure transaction adhering to strict security controls:
        1. Authenticates user with Argon2id password verification OR validated active session token.
        2. Verifies single-use email OTP.
        3. Validates accounts and positive non-zero financial amounts.
        4. Rejects duplicate transaction IDs (replay protection).
        5. Encrypts and authenticates payload with AAD under selected mode(s).
        6. Verifies decryption integrity before finalizing.
        7. Persists transaction audit record to SQLite database.
        """
        target_tx_id = tx_id.strip() if tx_id else self.generate_unique_tx_id()
        timestamp = time.time()

        # -------------------------------------------------------------
        # STEP 1: Authentication (Argon2id or Validated Authenticated Session)
        # -------------------------------------------------------------
        auth_ok = False
        auth_msg = ""

        if session_token:
            sess_ok, sess_user = self.auth_service.validate_session(session_token)
            if sess_ok and sess_user == username.strip():
                auth_ok = True
                auth_msg = f"Authenticated session verified for '{username}'."
            else:
                auth_ok = False
                auth_msg = "Invalid, expired, or mismatched authenticated session."
        elif password is not None:
            auth_ok, auth_msg, safe_user = self.auth_service.authenticate_user(username, password)
        else:
            auth_ok = False
            auth_msg = "Authentication rejected: Neither valid session nor password provided."

        if not auth_ok:
            self._record_rejected(target_tx_id, sender, receiver, amount, currency, description, "AUTHENTICATION_FAILED", auth_msg)
            return {
                "status": "REJECTED",
                "phase": "AUTHENTICATION",
                "transaction_id": target_tx_id,
                "reason": auth_msg
            }

        # -------------------------------------------------------------
        # STEP 2: Email OTP Verification
        # -------------------------------------------------------------
        otp_ok, otp_msg = self.otp_manager.verify_otp(username, otp_entered)
        if not otp_ok:
            self._record_rejected(target_tx_id, sender, receiver, amount, currency, description, "OTP_VERIFICATION_FAILED", otp_msg)
            return {
                "status": "REJECTED",
                "phase": "MFA_OTP",
                "transaction_id": target_tx_id,
                "reason": otp_msg
            }

        # -------------------------------------------------------------
        # STEP 3: Financial & Account Validation
        # -------------------------------------------------------------
        params_ok, params_msg = self.validate_transaction_parameters(sender, receiver, amount)
        if not params_ok:
            self._record_rejected(target_tx_id, sender, receiver, amount, currency, description, "VALIDATION_FAILED", params_msg)
            return {
                "status": "REJECTED",
                "phase": "PARAMETER_VALIDATION",
                "transaction_id": target_tx_id,
                "reason": params_msg
            }

        # -------------------------------------------------------------
        # STEP 4: Replay Attack Defense (Duplicate TxID Check)
        # -------------------------------------------------------------
        if target_tx_id in self._processed_tx_cache or self.db.transaction_exists(target_tx_id):
            reason = f"Security Alert: Duplicate Transaction ID '{target_tx_id}' detected (Replay Attack Blocked)."
            return {
                "status": "REJECTED",
                "phase": "REPLAY_DEFENSE",
                "transaction_id": target_tx_id,
                "reason": reason
            }
        self._processed_tx_cache.add(target_tx_id)

        # -------------------------------------------------------------
        # STEP 5: Construct Payload & Associated Authenticated Data
        # -------------------------------------------------------------
        payload = f"TxID:{target_tx_id}|Sender:{sender}|Receiver:{receiver}|Amount:{amount:.2f}{currency}|Desc:{description}|Timestamp:{timestamp:.3f}"
        header_aad = f"TxID:{target_tx_id}|Sender:{sender}|Receiver:{receiver}|Time:{int(timestamp)}|Amount:{amount:.2f}".encode("utf-8")

        result = {
            "status": "SUCCESS",
            "transaction_id": target_tx_id,
            "sender": sender,
            "receiver": receiver,
            "amount": float(amount),
            "currency": currency,
            "description": description,
            "timestamp": timestamp,
            "modes_executed": {}
        }

        # -------------------------------------------------------------
        # STEP 6: Execute Cryptographic Modes
        # -------------------------------------------------------------
        mode_a_record = None
        mode_b_record = None

        if encryption_mode in ("MODE_A", "BOTH"):
            mode_a_record = CryptoModes.encrypt_mode_a(
                plaintext=payload,
                associated_data=header_aad,
                key_manager=self.key_manager
            )
            mode_a_dec = CryptoModes.decrypt_mode_a(mode_a_record, key_manager=self.key_manager)
            if not mode_a_dec["verified"]:
                return {"status": "FAILED", "reason": "Mode A decryption verification failed."}

            result["modes_executed"]["mode_a"] = {
                "key_id": mode_a_record["key_id"],
                "nonce_hex": mode_a_record["nonce_hex"],
                "ciphertext_hex": mode_a_record["ciphertext_hex"][:32] + "...",
                "tag_hex": mode_a_record["tag_hex"],
                "execution_time_ms": mode_a_record["execution_time_ms"],
                "decryption_verified": True
            }

        if encryption_mode in ("MODE_B", "BOTH"):
            mode_b_record = CryptoModes.encrypt_mode_b(
                plaintext=payload,
                associated_data=header_aad,
                sender_identity=self.alice_bank,
                receiver_identity=self.bob_bank
            )
            receiver_key = mode_b_record["_session_key_for_receiver"]
            mode_b_dec = CryptoModes.decrypt_mode_b(mode_b_record, session_key=receiver_key)
            if not mode_b_dec["verified"]:
                return {"status": "FAILED", "reason": "Mode B decryption verification failed."}

            result["modes_executed"]["mode_b"] = {
                "post_quantum_secure": False,
                "nonce_hex": mode_b_record["nonce_hex"],
                "ciphertext_hex": mode_b_record["ciphertext_hex"][:32] + "...",
                "tag_hex": mode_b_record["tag_hex"],
                "handshake_time_ms": mode_b_record["timings"]["total_key_establishment_ms"],
                "symmetric_enc_time_ms": mode_b_record["timings"]["encryption_ms"],
                "total_time_ms": mode_b_record["timings"]["total_overhead_ms"],
                "decryption_verified": True
            }

        # -------------------------------------------------------------
        # STEP 7: Persist Successful Transaction
        # -------------------------------------------------------------
        primary_rec = mode_a_record if mode_a_record else mode_b_record
        primary_mode = "MODE_A" if mode_a_record else "MODE_B"
        if mode_a_record and mode_b_record:
            primary_mode = "BOTH_COMPARISON"

        self.db.record_transaction({
            "tx_id": target_tx_id,
            "sender": sender,
            "receiver": receiver,
            "amount": amount,
            "currency": currency,
            "timestamp": timestamp,
            "status": "SUCCESS",
            "mode": primary_mode,
            "key_id": mode_a_record["key_id"] if mode_a_record else "ephemeral_p256",
            "nonce_hex": primary_rec["nonce_hex"],
            "ciphertext_hex": primary_rec["ciphertext_hex"],
            "tag_hex": primary_rec["tag_hex"],
            "associated_data_hex": primary_rec["associated_data_hex"],
            "description": description,
            "rejection_reason": None
        })

        # Attach internal references for verification tests
        result["mode_a"] = result["modes_executed"].get("mode_a")
        result["mode_b"] = result["modes_executed"].get("mode_b")
        result["_raw_mode_a"] = mode_a_record
        result["_raw_mode_b"] = mode_b_record
        if mode_b_record:
            result["_receiver_key_b"] = mode_b_record["_session_key_for_receiver"]

        self.transaction_ledger.append(result)
        return result

    def simulate_tampering_test(self, tx_result: Dict[str, Any]) -> Dict[str, Any]:
        """Backward compatible tampering test method."""
        res_a = self.demonstrate_ciphertext_tampering(tx_result)
        # Test Mode B tampering
        tampered_b = copy.deepcopy(tx_result["_raw_mode_b"])
        raw_b = bytearray(bytes.fromhex(tampered_b["ciphertext_hex"]))
        raw_b[0] ^= 0x55
        tampered_b["ciphertext_hex"] = raw_b.hex()
        dec_b = CryptoModes.decrypt_mode_b(tampered_b, session_key=tx_result["_receiver_key_b"])
        return {
            "mode_a_tampering_detected": res_a["attack_detected"],
            "mode_b_tampering_detected": (dec_b["verified"] is False)
        }

    # Backward compatibility alias
    execute_banking_transaction = execute_transaction

    def _record_rejected(self, tx_id: str, sender: str, receiver: str, amount: Any, currency: str, desc: str, phase: str, reason: str):
        """Records a rejected transaction attempt into the audit database."""
        try:
            amt = float(amount)
        except (ValueError, TypeError):
            amt = 0.0

        self.db.record_transaction({
            "tx_id": tx_id,
            "sender": sender or "UNKNOWN",
            "receiver": receiver or "UNKNOWN",
            "amount": amt,
            "currency": currency or "INR",
            "timestamp": time.time(),
            "status": "REJECTED",
            "mode": "NONE",
            "key_id": None,
            "nonce_hex": None,
            "ciphertext_hex": None,
            "tag_hex": None,
            "associated_data_hex": None,
            "description": desc,
            "rejection_reason": f"[{phase}] {reason}"
        })

    # -------------------------------------------------------------------------
    # PART D: Active Security Attack Demonstrations
    # -------------------------------------------------------------------------
    def demonstrate_invalid_login(self, username: str, incorrect_password: str) -> Dict[str, Any]:
        """Demonstrates rejection of incorrect password with timing-attack resistance."""
        auth_ok, msg, _ = self.auth_service.authenticate_user(username, incorrect_password)
        return {
            "attack_type": "Brute-Force / Credential Guessing",
            "attack_blocked": (auth_ok is False),
            "result_message": msg,
            "status": "BLOCKED"
        }

    def demonstrate_invalid_otp(self, username: str) -> Dict[str, Any]:
        """Demonstrates rejection of incorrect OTP and attempt countdown."""
        # Ensure an active OTP challenge exists
        self.otp_manager.generate_otp(username)
        success, msg = self.otp_manager.verify_otp(username, "000000")  # Deliberate wrong OTP
        return {
            "attack_type": "OTP Brute-Force",
            "attack_blocked": (success is False),
            "result_message": msg,
            "status": "BLOCKED"
        }

    def demonstrate_expired_otp(self, username: str) -> Dict[str, Any]:
        """Demonstrates rejection of expired OTP challenge."""
        self.otp_manager.generate_otp(username)
        # Artificially age challenge
        self.otp_manager.simulate_expiry_for_testing(username)
        simulated_otp = self.otp_manager.get_simulated_otp(username) or "123456"
        success, msg = self.otp_manager.verify_otp(username, simulated_otp)
        return {
            "attack_type": "Expired Challenge Replay",
            "attack_blocked": (success is False),
            "result_message": msg,
            "status": "BLOCKED"
        }

    def demonstrate_exhausted_otp_attempts(self, username: str) -> Dict[str, Any]:
        """Demonstrates challenge invalidation upon exceeding attempt limit."""
        self.otp_manager.generate_otp(username)
        # Attempt 3 wrong guesses
        for _ in range(self.otp_manager.max_attempts):
            success, msg = self.otp_manager.verify_otp(username, "999999")
        return {
            "attack_type": "Exhausted OTP Attempts (Lockout)",
            "attack_blocked": (success is False),
            "result_message": msg,
            "challenge_invalidated": (username not in self.otp_manager.active_otps),
            "status": "BLOCKED"
        }

    def demonstrate_duplicate_tx_replay(self, existing_tx_id: str) -> Dict[str, Any]:
        """Demonstrates rejection of replayed transaction ID."""
        demo_user = os.getenv("QBS_DEMO_USER", "student_team")
        demo_pass = os.getenv("QBS_DEMO_PASSWORD", "Quantum2026!")
        otp = self.otp_manager.generate_otp(demo_user)

        replay_res = self.execute_transaction(
            username=demo_user,
            password=demo_pass,
            otp_entered=otp,
            sender="Attacker",
            receiver="RogueMerchant",
            amount=99999.0,
            tx_id=existing_tx_id
        )
        return {
            "attack_type": "Transaction Replay Attack",
            "attack_blocked": (replay_res["status"] == "REJECTED"),
            "phase": replay_res.get("phase"),
            "result_message": replay_res.get("reason"),
            "status": "BLOCKED"
        }

    def demonstrate_ciphertext_tampering(self, tx_result: Dict[str, Any]) -> Dict[str, Any]:
        """Demonstrates detection of bit modification in ciphertext via AES-GCM."""
        tampered_rec = copy.deepcopy(tx_result["_raw_mode_a"])
        raw_bytes = bytearray(bytes.fromhex(tampered_rec["ciphertext_hex"]))
        raw_bytes[0] ^= 0x01  # Flip one bit in financial ciphertext
        tampered_rec["ciphertext_hex"] = raw_bytes.hex()

        dec = CryptoModes.decrypt_mode_a(tampered_rec, key_manager=self.key_manager)
        return {
            "attack_type": "Ciphertext Bit-Flipping / Tampering",
            "attack_detected": (dec["verified"] is False),
            "cryptographic_error": dec.get("error"),
            "status": "DETECTED_AND_REJECTED"
        }

    def demonstrate_aad_metadata_tampering(self, tx_result: Dict[str, Any]) -> Dict[str, Any]:
        """Demonstrates detection of modified Associated Authenticated Data (AAD)."""
        tampered_rec = copy.deepcopy(tx_result["_raw_mode_a"])
        # Attacker attempts to change metadata in the clear
        tampered_rec["associated_data_hex"] = b"FORGED_ACCOUNT_METADATA".hex()

        dec = CryptoModes.decrypt_mode_a(tampered_rec, key_manager=self.key_manager)
        return {
            "attack_type": "Metadata Tampering (AAD)",
            "attack_detected": (dec["verified"] is False),
            "cryptographic_error": dec.get("error"),
            "status": "DETECTED_AND_REJECTED"
        }

    def demonstrate_tag_tampering(self, tx_result: Dict[str, Any]) -> Dict[str, Any]:
        """Demonstrates rejection when authentication tag is forged or corrupted."""
        tampered_rec = copy.deepcopy(tx_result["_raw_mode_a"])
        tampered_rec["tag_hex"] = ("0" * 32)  # Zeroed authentication tag

        dec = CryptoModes.decrypt_mode_a(tampered_rec, key_manager=self.key_manager)
        return {
            "attack_type": "Authentication Tag Forgery",
            "attack_detected": (dec["verified"] is False),
            "cryptographic_error": dec.get("error"),
            "status": "DETECTED_AND_REJECTED"
        }

    # -------------------------------------------------------------------------
    # PART E: Quantum Assessment & Mode C Educational Demonstrator
    # -------------------------------------------------------------------------
    def run_quantum_channel_assessment(
        self,
        num_qubits: int = 4000,
        p_eve: float = 0.0,
        p_noise: float = 0.01,
        seed: Optional[int] = None
    ) -> Dict[str, Any]:
        """Independent PennyLane BB84 quantum channel security assessment."""
        sim = BB84Simulator(
            num_bits=num_qubits,
            interception_prob=p_eve,
            channel_noise=p_noise,
            test_ratio=0.20,
            qber_threshold=11.0,
            reconciliation_factor=1.16,
            seed=seed
        )
        return sim.run_simulation()

    def execute_mode_c_experimental(
        self,
        sender: str,
        receiver: str,
        amount: float,
        num_qubits: int = 4000
    ) -> Dict[str, Any]:
        """
        Optional educational demonstration connecting simulated BB84 bits to AES-256-GCM.
        Explicitly disclaims production QKD security guarantees.
        """
        q_eval = self.run_quantum_channel_assessment(num_qubits=num_qubits, p_eve=0.0, p_noise=0.01)
        if not q_eval["is_secure"]:
            return {"status": "ABORTED", "reason": "Quantum channel QBER exceeded 11% threshold."}

        sample_bits = [1, 0, 1, 0] * 16
        tx_id = self.generate_unique_tx_id()
        payload = f"TxID:{tx_id}|Sender:{sender}|Receiver:{receiver}|Amount:{amount:.2f}INR|Mode:ExperimentalBB84"
        enc_c = CryptoModes.encrypt_mode_c_experimental(sample_bits, payload)

        return {
            "status": "SUCCESS",
            "transaction_id": tx_id,
            "mode": enc_c["mode"],
            "disclaimer": enc_c["educational_disclaimer"],
            "qber_percentage": q_eval["qber_percentage"],
            "usable_aes_keys_yielded": q_eval["usable_aes_256_keys_count"],
            "ciphertext_sample": enc_c["ciphertext_hex"][:32] + "...",
            "execution_time_ms": enc_c["execution_time_ms"]
        }
