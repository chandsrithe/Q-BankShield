"""
Q-BankShield: Secure Local Key Manager for Mode A (AES-256-GCM)
Provides cryptographically secure 256-bit key generation, secure storage,
lifecycle management (ACTIVE, ROTATED, REVOKED), and key rotation.
Never exposes raw key material in logs, string representations, or transaction records.
"""

import os
import time
import uuid
import secrets
from typing import Dict, Any, Optional, List


class KeyMetadata:
    """Represents public metadata of a managed key without revealing raw key bytes."""
    def __init__(self, key_id: str, algorithm: str = "AES-256-GCM", status: str = "ACTIVE"):
        self.key_id = key_id
        self.algorithm = algorithm
        self.status = status
        self.created_at = time.time()
        self.rotated_at: Optional[float] = None
        self.usage_count = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "status": self.status,
            "created_at": self.created_at,
            "rotated_at": self.rotated_at,
            "usage_count": self.usage_count
        }

    def __repr__(self) -> str:
        return f"<KeyMetadata key_id={self.key_id} status={self.status} uses={self.usage_count}>"


class LocalKeyManager:
    """
    Manages local symmetric keys for Mode A.
    Uses Python's secrets module (CSPRNG) to generate high-entropy 256-bit keys.
    """
    def __init__(self):
        # In-memory secure key vault: {key_id: bytes}
        self._vault: Dict[str, bytes] = {}
        # Public key metadata registry: {key_id: KeyMetadata}
        self._registry: Dict[str, KeyMetadata] = {}
        # Active key pointer
        self._active_key_id: Optional[str] = None
        
        # Initialize default active operational key
        self.generate_new_key(set_active=True)

    def generate_new_key(self, set_active: bool = True) -> str:
        """
        Generates a fresh 256-bit cryptographically secure pseudorandom key.
        Returns the safe key_id.
        """
        raw_key = secrets.token_bytes(32)  # 256 bits of CSPRNG entropy
        key_id = f"k_{uuid.uuid4().hex[:12]}"

        self._vault[key_id] = raw_key
        metadata = KeyMetadata(key_id=key_id, algorithm="AES-256-GCM", status="ACTIVE")
        self._registry[key_id] = metadata

        if set_active or self._active_key_id is None:
            self._active_key_id = key_id

        return key_id

    def get_active_key_id(self) -> str:
        """Returns the ID of the current active encryption key."""
        if self._active_key_id is None:
            return self.generate_new_key(set_active=True)
        return self._active_key_id

    def get_key(self, key_id: str) -> bytes:
        """
        Retrieves the raw 256-bit key for authorized cryptographic operations.
        Raises KeyError if the key does not exist or has been revoked.
        """
        if key_id not in self._vault:
            raise KeyError(f"Key ID '{key_id}' not found in key vault.")

        meta = self._registry[key_id]
        if meta.status == "REVOKED":
            raise PermissionError(f"Key ID '{key_id}' has been revoked and cannot be used.")

        meta.usage_count += 1
        return self._vault[key_id]

    def rotate_key(self) -> str:
        """
        Rotates the active key:
        1. Marks the existing active key as ROTATED (retained for decryption).
        2. Generates a fresh 256-bit key and designates it as ACTIVE for new encryptions.
        Returns the new active key_id.
        """
        old_id = self._active_key_id
        if old_id and old_id in self._registry:
            self._registry[old_id].status = "ROTATED"
            self._registry[old_id].rotated_at = time.time()

        new_id = self.generate_new_key(set_active=True)
        return new_id

    def revoke_key(self, key_id: str):
        """Revokes a compromised or deprecated key."""
        if key_id in self._registry:
            self._registry[key_id].status = "REVOKED"
            if self._active_key_id == key_id:
                self._active_key_id = None

    def list_keys_metadata(self) -> List[Dict[str, Any]]:
        """Returns safe public metadata for all managed keys."""
        return [meta.to_dict() for meta in self._registry.values()]

    def __repr__(self) -> str:
        return f"<LocalKeyManager active_key={self._active_key_id} total_keys={len(self._vault)}>"
