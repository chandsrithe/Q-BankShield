"""
Comprehensive unit and security tests for Q-BankShield Cryptographic Modes:
- Mode A: AES-256-GCM, LocalKeyManager, nonce uniqueness, key rotation, tamper detection
- Mode B: Authenticated Ephemeral ECDH (P-256), digital signatures, MITM rejection, HKDF, tamper detection
- Mode C: Experimental BB84 quantum-to-classical key ingestion
"""

import pytest
import secrets
from cryptography.exceptions import InvalidTag, InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from core.crypto.key_manager import LocalKeyManager, KeyMetadata
from core.crypto.crypto_modes import CryptoModes, BankIdentity


class TestKeyManager:
    def test_key_generation_and_retrieval(self):
        km = LocalKeyManager()
        key_id = km.generate_new_key(set_active=True)
        assert key_id.startswith("k_")
        key_bytes = km.get_key(key_id)
        assert len(key_bytes) == 32  # 256 bits

    def test_key_rotation(self):
        km = LocalKeyManager()
        initial_key = km.get_active_key_id()
        rotated_key = km.rotate_key()

        assert initial_key != rotated_key
        assert km.get_active_key_id() == rotated_key

        # Rotated key should still be retrievable for decryption
        old_bytes = km.get_key(initial_key)
        assert len(old_bytes) == 32

    def test_invalid_and_revoked_key_access(self):
        km = LocalKeyManager()
        with pytest.raises(KeyKeyError if "KeyKeyError" in globals() else KeyError):
            km.get_key("non_existent_key_id")

        k_id = km.generate_new_key()
        km.revoke_key(k_id)
        with pytest.raises(PermissionError):
            km.get_key(k_id)


class TestModeA:
    def test_encryption_and_decryption_roundtrip(self):
        km = LocalKeyManager()
        payload = "TxID:TX-001|Amount:50000|Sender:Alice|Receiver:Bob"
        aad = b"TRANSACTION_HEADER_V1"

        enc = CryptoModes.encrypt_mode_a(payload, associated_data=aad, key_manager=km)
        assert enc["mode"] == "Mode A (AES-256-GCM)"
        assert len(enc["nonce_hex"]) == 24  # 12 bytes = 24 hex chars
        assert len(enc["tag_hex"]) == 32    # 16 bytes = 32 hex chars

        dec = CryptoModes.decrypt_mode_a(enc, key_manager=km)
        assert dec["status"] == "SUCCESS"
        assert dec["verified"] is True
        assert dec["plaintext"] == payload

    def test_nonce_uniqueness(self):
        """Every encryption must generate a unique 96-bit nonce under the same key."""
        km = LocalKeyManager()
        nonces = set()
        for _ in range(100):
            enc = CryptoModes.encrypt_mode_a("test_payload", key_manager=km)
            assert enc["nonce_hex"] not in nonces
            nonces.add(enc["nonce_hex"])
        assert len(nonces) == 100

    def test_tampered_ciphertext_detection(self):
        km = LocalKeyManager()
        enc = CryptoModes.encrypt_mode_a("ConfidentialBankingPayload", key_manager=km)

        # Flip one byte in ciphertext
        raw_ct = bytearray(bytes.fromhex(enc["ciphertext_hex"]))
        raw_ct[0] ^= 0x01
        enc["ciphertext_hex"] = raw_ct.hex()

        dec = CryptoModes.decrypt_mode_a(enc, key_manager=km)
        assert dec["status"] == "FAILED"
        assert dec["verified"] is False
        assert "Tampering detected" in dec["error"]

    def test_tampered_tag_detection(self):
        km = LocalKeyManager()
        enc = CryptoModes.encrypt_mode_a("ConfidentialBankingPayload", key_manager=km)

        # Tamper with the authentication tag
        raw_tag = bytearray(bytes.fromhex(enc["tag_hex"]))
        raw_tag[-1] ^= 0xFF
        enc["tag_hex"] = raw_tag.hex()

        dec = CryptoModes.decrypt_mode_a(enc, key_manager=km)
        assert dec["status"] == "FAILED"
        assert dec["verified"] is False

    def test_tampered_associated_data_detection(self):
        km = LocalKeyManager()
        enc = CryptoModes.encrypt_mode_a("PayloadWithAAD", associated_data=b"ORIGINAL_METADATA", key_manager=km)

        # Tamper with the associated data
        enc["associated_data_hex"] = b"FORGED_METADATA".hex()

        dec = CryptoModes.decrypt_mode_a(enc, key_manager=km)
        assert dec["status"] == "FAILED"
        assert dec["verified"] is False

    def test_decryption_with_rotated_key(self):
        km = LocalKeyManager()
        # Encrypt with initial key
        enc = CryptoModes.encrypt_mode_a("PayloadBeforeRotation", key_manager=km)
        initial_key_id = enc["key_id"]

        # Rotate key
        new_key_id = km.rotate_key()
        assert initial_key_id != new_key_id

        # Verify previous message still decrypts successfully using its key_id
        dec = CryptoModes.decrypt_mode_a(enc, key_manager=km)
        assert dec["status"] == "SUCCESS"
        assert dec["plaintext"] == "PayloadBeforeRotation"


class TestModeB:
    def test_authenticated_ecdh_roundtrip(self):
        payload = "TxID:TX-002|Amount:120000|Mode:AuthenticatedECDH"
        aad = b"SWIFT_INTERBANK_PAYLOAD"

        sender_bank = BankIdentity("Bank_Alpha")
        receiver_bank = BankIdentity("Bank_Beta")

        enc = CryptoModes.encrypt_mode_b(
            payload,
            associated_data=aad,
            sender_identity=sender_bank,
            receiver_identity=receiver_bank
        )
        assert enc["mode"] == "Mode B (ECDH P-256 + HKDF + AES-256-GCM)"
        assert enc["post_quantum_secure"] is False
        assert "timings" in enc
        assert enc["timings"]["total_key_establishment_ms"] > 0

        receiver_key = enc["_session_key_for_receiver"]
        dec = CryptoModes.decrypt_mode_b(enc, session_key=receiver_key)
        assert dec["status"] == "SUCCESS"
        assert dec["verified"] is True
        assert dec["plaintext"] == payload

    def test_invalid_signature_mitm_detection(self):
        """Simulate an attacker injecting a forged signature or tampered public key."""
        sender = BankIdentity("LegitimateBank")
        eph_key = ec.generate_private_key(ec.SECP256R1()).public_key()
        pub_bytes = eph_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        valid_sig = sender.sign(pub_bytes)

        # 1. Valid signature verifies successfully
        assert sender.verify(valid_sig, pub_bytes) is True

        # 2. Tampered public key must fail verification
        tampered_bytes = bytearray(pub_bytes)
        tampered_bytes[-1] ^= 0x01
        assert sender.verify(valid_sig, bytes(tampered_bytes)) is False

        # 3. Forged signature from another identity must fail verification
        adversary = BankIdentity("EveAdversaryBank")
        forged_sig = adversary.sign(pub_bytes)
        assert sender.verify(forged_sig, pub_bytes) is False

    def test_mode_b_tampered_ciphertext(self):
        enc = CryptoModes.encrypt_mode_b("ModeBSecretData")
        session_key = enc["_session_key_for_receiver"]

        # Alter ciphertext
        raw_ct = bytearray(bytes.fromhex(enc["ciphertext_hex"]))
        raw_ct[0] ^= 0x55
        enc["ciphertext_hex"] = raw_ct.hex()

        dec = CryptoModes.decrypt_mode_b(enc, session_key=session_key)
        assert dec["status"] == "FAILED"
        assert dec["verified"] is False

    def test_mode_b_wrong_receiver_key(self):
        """Decryption under a different session key must fail integrity check."""
        enc = CryptoModes.encrypt_mode_b("SensitiveInterbankWire")
        wrong_key = secrets.token_bytes(32)

        dec = CryptoModes.decrypt_mode_b(enc, session_key=wrong_key)
        assert dec["status"] == "FAILED"
        assert dec["verified"] is False


class TestModeCExperimental:
    def test_mode_c_experimental_roundtrip(self):
        simulated_bits = [1, 0, 1, 1, 0, 0, 1, 0] * 8  # 64 bits
        payload = "ExperimentalBB84EncryptedPayload"

        enc = CryptoModes.encrypt_mode_c_experimental(simulated_bits, payload)
        assert "Mode C (Experimental" in enc["mode"]
        assert "_derived_key" in enc

        # Decrypt using standard AESGCM under the derived key
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        aesgcm = AESGCM(enc["_derived_key"])
        combined = bytes.fromhex(enc["ciphertext_hex"]) + bytes.fromhex(enc["tag_hex"])
        nonce = bytes.fromhex(enc["nonce_hex"])
        recovered = aesgcm.decrypt(nonce, combined, b"").decode("utf-8")
        assert recovered == payload
