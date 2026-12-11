"""
Q-BankShield: Cryptographic Modes Engine
Implements:
- Mode A: Symmetric AES-256-GCM with LocalKeyManager, 96-bit fresh nonces,
  associated authenticated data (AAD), and key rotation.
- Mode B: Ephemeral ECDH (NIST P-256) authenticated via ECDSA digital signatures,
  HKDF-SHA256 key derivation, and AES-256-GCM authenticated encryption.
- Mode C (Optional / Educational): Experimental BB84 sifted-bits key derivation
  interfacing with AES-256-GCM.
- Active Tamper Detection: Validates GCM authentication tags and metadata integrity.

All operations use the standard, vetted Python `cryptography` library.
"""

import os
import time
import secrets
from typing import Dict, Any, Optional, Tuple, Union

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature, decode_dss_signature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidTag, InvalidSignature

from core.crypto.key_manager import LocalKeyManager


class BankIdentity:
    """
    Represents an authenticated banking institution's long-term identity.
    Provides ECDSA (P-256 + SHA-256) digital signing and public key verification
    to prevent Man-in-the-Middle (MITM) attacks during ephemeral key exchanges.
    """
    def __init__(self, institution_name: str):
        self.institution_name = institution_name
        self.signing_key = ec.generate_private_key(ec.SECP256R1())
        self.public_key = self.signing_key.public_key()

    def get_public_bytes(self) -> bytes:
        """Exports the public identity key in standardized SubjectPublicKeyInfo format."""
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def sign(self, message: bytes) -> bytes:
        """Signs a message (e.g. an ephemeral public key) using ECDSA-SHA256."""
        return self.signing_key.sign(message, ec.ECDSA(hashes.SHA256()))

    def verify(self, signature: bytes, message: bytes) -> bool:
        """Verifies a signature against this identity's public key."""
        try:
            self.public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False


class CryptoModes:
    """
    Cryptographic execution engine for Q-BankShield.
    """
    _default_key_manager = LocalKeyManager()

    # Pre-established bank identities for authenticated Mode B key exchange demonstration
    _alice_bank = BankIdentity("Bank_Alice_HQ")
    _bob_bank = BankIdentity("Bank_Bob_Branch")

    # Domain separation salts and contexts for HKDF
    MODE_B_SALT = b"qbankshield-mode-b-ecdh-salt-v1"
    MODE_B_INFO = b"classical-transaction-encryption-p256"
    MODE_C_SALT = b"qbankshield-mode-c-bb84-salt-v1"
    MODE_C_INFO = b"experimental-bb84-quantum-hybrid-encryption"

    # -------------------------------------------------------------------------
    # MODE A: Symmetric AES-256-GCM with Managed Keys
    # -------------------------------------------------------------------------
    @classmethod
    def encrypt_mode_a(
        cls,
        plaintext: Union[str, bytes],
        associated_data: Optional[bytes] = None,
        key_id: Optional[str] = None,
        key_manager: Optional[LocalKeyManager] = None
    ) -> Dict[str, Any]:
        """
        Encrypts transaction payload using Mode A (AES-256-GCM):
        1. Retrieves 256-bit symmetric key by key_id from LocalKeyManager.
        2. Generates a fresh, unique 96-bit (12-byte) nonce via CSPRNG.
        3. Encrypts plaintext and binds associated authenticated data (AAD).
        4. Separates and returns raw ciphertext and 128-bit authentication tag.
        """
        start_time = time.perf_counter()
        km = key_manager or cls._default_key_manager

        target_key_id = key_id or km.get_active_key_id()
        key_bytes = km.get_key(target_key_id)

        data_bytes = plaintext.encode("utf-8") if isinstance(plaintext, str) else bytes(plaintext)
        aad = bytes(associated_data) if associated_data is not None else b""

        # Unique 96-bit nonce per encryption
        nonce = secrets.token_bytes(12)

        aesgcm = AESGCM(key_bytes)
        combined = aesgcm.encrypt(nonce, data_bytes, aad)

        # In Python cryptography, AESGCM appends 16-byte tag to the ciphertext
        ciphertext = combined[:-16]
        tag = combined[-16:]

        elapsed_ms = (time.perf_counter() - start_time) * 1000.0

        return {
            "mode": "Mode A (AES-256-GCM)",
            "key_id": target_key_id,
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": ciphertext.hex(),
            "tag_hex": tag.hex(),
            "associated_data_hex": aad.hex(),
            "payload_length_bytes": len(data_bytes),
            "execution_time_ms": round(elapsed_ms, 4)
        }

    @classmethod
    def decrypt_mode_a(
        cls,
        encrypted_record: Dict[str, Any],
        key_manager: Optional[LocalKeyManager] = None
    ) -> Dict[str, Any]:
        """
        Decrypts Mode A record:
        1. Retrieves key by key_id from key_manager.
        2. Reassembles combined ciphertext and tag.
        3. Verifies authentication tag and decrypts under nonce and associated data.
        4. Detects any tampering or unauthorized modification.
        """
        start_time = time.perf_counter()
        km = key_manager or cls._default_key_manager

        try:
            key_id = encrypted_record["key_id"]
            key_bytes = km.get_key(key_id)

            nonce = bytes.fromhex(encrypted_record["nonce_hex"])
            ciphertext = bytes.fromhex(encrypted_record["ciphertext_hex"])
            tag = bytes.fromhex(encrypted_record["tag_hex"])
            aad = bytes.fromhex(encrypted_record.get("associated_data_hex", ""))

            combined = ciphertext + tag
            aesgcm = AESGCM(key_bytes)
            decrypted_bytes = aesgcm.decrypt(nonce, combined, aad)

            elapsed_ms = (time.perf_counter() - start_time) * 1000.0

            return {
                "status": "SUCCESS",
                "verified": True,
                "plaintext": decrypted_bytes.decode("utf-8", errors="replace"),
                "decryption_time_ms": round(elapsed_ms, 4)
            }
        except (InvalidTag, ValueError, KeyError) as e:
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            return {
                "status": "FAILED",
                "verified": False,
                "error": f"Integrity verification failed (Tampering detected or invalid key): {type(e).__name__}",
                "decryption_time_ms": round(elapsed_ms, 4)
            }

    # -------------------------------------------------------------------------
    # MODE B: Authenticated Ephemeral ECDH (P-256) + HKDF-SHA256 + AES-256-GCM
    # -------------------------------------------------------------------------
    @classmethod
    def execute_authenticated_ecdh(
        cls,
        sender_identity: Optional[BankIdentity] = None,
        receiver_identity: Optional[BankIdentity] = None
    ) -> Tuple[bytes, bytes, Dict[str, float]]:
        """
        Performs an authenticated ephemeral ECDH key exchange:
        1. Sender and Receiver generate ephemeral NIST P-256 keypairs.
        2. Both parties digitally sign their ephemeral public keys using long-term identities.
        3. Both parties mutually verify signatures to mitigate Man-in-the-Middle attacks.
        4. Both compute the identical 32-byte ECDH shared secret Z.
        5. Both apply HKDF-SHA256 to extract a 256-bit symmetric session key.
        Returns (sender_derived_key, receiver_derived_key, timing_dict).
        """
        t0 = time.perf_counter()
        s_id = sender_identity or cls._alice_bank
        r_id = receiver_identity or cls._bob_bank

        # 1. Ephemeral Keypair Generation
        t_keygen_start = time.perf_counter()
        s_eph_priv = ec.generate_private_key(ec.SECP256R1())
        s_eph_pub = s_eph_priv.public_key()
        r_eph_priv = ec.generate_private_key(ec.SECP256R1())
        r_eph_pub = r_eph_priv.public_key()
        t_keygen = (time.perf_counter() - t_keygen_start) * 1000.0

        # Export ephemeral public bytes for signature exchange
        s_pub_bytes = s_eph_pub.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        r_pub_bytes = r_eph_pub.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        # 2. Digital Signatures (ECDSA P-256 + SHA-256)
        t_sig_start = time.perf_counter()
        sig_sender = s_id.sign(s_pub_bytes)
        sig_receiver = r_id.sign(r_pub_bytes)
        t_sig = (time.perf_counter() - t_sig_start) * 1000.0

        # 3. Signature Verification (Mutual Authentication)
        t_ver_start = time.perf_counter()
        if not s_id.verify(sig_sender, s_pub_bytes):
            raise InvalidSignature("Sender ephemeral public key signature verification failed.")
        if not r_id.verify(sig_receiver, r_pub_bytes):
            raise InvalidSignature("Receiver ephemeral public key signature verification failed.")
        t_ver = (time.perf_counter() - t_ver_start) * 1000.0

        # 4. ECDH Shared Secret Computation
        t_dh_start = time.perf_counter()
        shared_secret_s = s_eph_priv.exchange(ec.ECDH(), r_eph_pub)
        shared_secret_r = r_eph_priv.exchange(ec.ECDH(), s_eph_pub)
        assert shared_secret_s == shared_secret_r, "ECDH shared secrets must agree."
        t_dh = (time.perf_counter() - t_dh_start) * 1000.0

        # 5. HKDF-SHA256 Key Derivation
        t_hkdf_start = time.perf_counter()
        hkdf_s = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=cls.MODE_B_SALT,
            info=cls.MODE_B_INFO
        )
        session_key_s = hkdf_s.derive(shared_secret_s)

        hkdf_r = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=cls.MODE_B_SALT,
            info=cls.MODE_B_INFO
        )
        session_key_r = hkdf_r.derive(shared_secret_r)
        t_hkdf = (time.perf_counter() - t_hkdf_start) * 1000.0

        total_est_ms = (time.perf_counter() - t0) * 1000.0

        timings = {
            "keygen_ms": round(t_keygen, 4),
            "sign_ms": round(t_sig, 4),
            "verify_ms": round(t_ver, 4),
            "ecdh_exchange_ms": round(t_dh, 4),
            "hkdf_ms": round(t_hkdf, 4),
            "total_key_establishment_ms": round(total_est_ms, 4)
        }

        return session_key_s, session_key_r, timings

    @classmethod
    def encrypt_mode_b(
        cls,
        plaintext: Union[str, bytes],
        associated_data: Optional[bytes] = None,
        sender_identity: Optional[BankIdentity] = None,
        receiver_identity: Optional[BankIdentity] = None
    ) -> Dict[str, Any]:
        """
        Encrypts transaction payload using Mode B:
        1. Performs authenticated ephemeral ECDH exchange + HKDF derivation.
        2. Applies AES-256-GCM encryption under the derived session key.
        3. Measures and reports key establishment time and symmetric encryption time separately.
        """
        t_start_total = time.perf_counter()

        # Step 1: Authenticated ECDH Key Establishment
        session_key_s, session_key_r, est_timings = cls.execute_authenticated_ecdh(
            sender_identity, receiver_identity
        )

        # Step 2: AES-256-GCM Authenticated Encryption
        t_enc_start = time.perf_counter()
        data_bytes = plaintext.encode("utf-8") if isinstance(plaintext, str) else bytes(plaintext)
        aad = bytes(associated_data) if associated_data is not None else b""

        nonce = secrets.token_bytes(12)
        aesgcm = AESGCM(session_key_s)
        combined = aesgcm.encrypt(nonce, data_bytes, aad)

        ciphertext = combined[:-16]
        tag = combined[-16:]
        enc_ms = (time.perf_counter() - t_enc_start) * 1000.0
        total_ms = (time.perf_counter() - t_start_total) * 1000.0

        return {
            "mode": "Mode B (ECDH P-256 + HKDF + AES-256-GCM)",
            "post_quantum_secure": False,
            "security_disclaimer": "P-256 ECDH relies on the discrete logarithm problem on elliptic curves; it is vulnerable to polynomial-time attack by Shor's algorithm on a quantum computer.",
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": ciphertext.hex(),
            "tag_hex": tag.hex(),
            "associated_data_hex": aad.hex(),
            "payload_length_bytes": len(data_bytes),
            "_session_key_for_receiver": session_key_r,  # Internal session state for receiver in demo
            "timings": {
                **est_timings,
                "encryption_ms": round(enc_ms, 4),
                "total_overhead_ms": round(total_ms, 4)
            }
        }

    @classmethod
    def decrypt_mode_b(
        cls,
        encrypted_record: Dict[str, Any],
        session_key: bytes
    ) -> Dict[str, Any]:
        """
        Decrypts Mode B record using the established session key and verifies the GCM tag.
        """
        start_time = time.perf_counter()
        try:
            nonce = bytes.fromhex(encrypted_record["nonce_hex"])
            ciphertext = bytes.fromhex(encrypted_record["ciphertext_hex"])
            tag = bytes.fromhex(encrypted_record["tag_hex"])
            aad = bytes.fromhex(encrypted_record.get("associated_data_hex", ""))

            combined = ciphertext + tag
            aesgcm = AESGCM(session_key)
            decrypted_bytes = aesgcm.decrypt(nonce, combined, aad)

            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            return {
                "status": "SUCCESS",
                "verified": True,
                "plaintext": decrypted_bytes.decode("utf-8", errors="replace"),
                "decryption_time_ms": round(elapsed_ms, 4)
            }
        except (InvalidTag, ValueError, KeyError) as e:
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            return {
                "status": "FAILED",
                "verified": False,
                "error": f"Mode B integrity verification failed (Tampering detected): {type(e).__name__}",
                "decryption_time_ms": round(elapsed_ms, 4)
            }

    # -------------------------------------------------------------------------
    # MODE C: Optional Experimental Hybrid (Simulated BB84 + AES-256-GCM)
    # -------------------------------------------------------------------------
    @classmethod
    def encrypt_mode_c_experimental(
        cls,
        bb84_bits: list,
        plaintext: Union[str, bytes],
        associated_data: Optional[bytes] = None
    ) -> Dict[str, Any]:
        """
        Educational demonstration: interfaces simulated quantum bits with AES-256-GCM via HKDF.
        Explicitly separated from mandatory Mode A and Mode B.
        """
        start_time = time.perf_counter()
        if not bb84_bits or len(bb84_bits) < 32:
            raise ValueError("Insufficient BB84 bit material for key extraction (minimum 32 bits required).")

        # Convert bit list to bytes
        byte_arr = bytearray()
        for i in range(0, len(bb84_bits) - (len(bb84_bits) % 8), 8):
            b = 0
            for j in range(8):
                b = (b << 1) | int(bb84_bits[i + j])
            byte_arr.append(b)

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=cls.MODE_C_SALT,
            info=cls.MODE_C_INFO
        )
        derived_key = hkdf.derive(bytes(byte_arr))

        data_bytes = plaintext.encode("utf-8") if isinstance(plaintext, str) else bytes(plaintext)
        aad = bytes(associated_data) if associated_data is not None else b""

        nonce = secrets.token_bytes(12)
        aesgcm = AESGCM(derived_key)
        combined = aesgcm.encrypt(nonce, data_bytes, aad)

        ciphertext = combined[:-16]
        tag = combined[-16:]
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0

        return {
            "mode": "Mode C (Experimental Simulated BB84 + AES-256-GCM)",
            "educational_disclaimer": "Simulated BB84 bits do not convey information-theoretically secure QKD guarantees without physical quantum hardware calibration and formal composable security proof.",
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": ciphertext.hex(),
            "tag_hex": tag.hex(),
            "associated_data_hex": aad.hex(),
            "execution_time_ms": round(elapsed_ms, 4),
            "_derived_key": derived_key
        }
