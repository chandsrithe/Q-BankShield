"""
Q-BankShield: User Authentication Service
Implements:
1. User registration with username, email, and password validation.
2. Industry-standard password hashing via Argon2id (memory-hard, resistant to GPU/ASIC attacks).
3. Secure login verification with timing-leak resistance.
4. Persistent user storage backed by SQLite (or optional in-memory database).
5. Zero password exposure in application logs.
"""

import os
import re
import time
import secrets
from typing import Tuple, Optional, Dict, Any

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

from core.banking_db import BankingDatabase


class UserAuthService:
    """Authentication and identity provider for the Q-BankShield banking platform."""
    
    def __init__(self, db: Optional[BankingDatabase] = None):
        self.db = db or BankingDatabase()
        self.hasher = PasswordHasher(
            time_cost=3,        # 3 iterations
            memory_cost=65536,  # 64 MB memory
            parallelism=2,      # 2 parallel threads
            hash_len=32         # 32 bytes output
        )
        # In-memory active session store: {session_token: {"username": str, "created_at": float, "expires_at": float}}
        self.active_sessions: Dict[str, Dict[str, Any]] = {}
        self._seed_default_demo_user()

    def create_session(self, username: str, duration_seconds: int = 3600) -> str:
        """Issues a cryptographically secure session token upon verified authentication."""
        token = secrets.token_hex(24)
        self.active_sessions[token] = {
            "username": username.strip(),
            "created_at": time.time(),
            "expires_at": time.time() + duration_seconds
        }
        return token

    def validate_session(self, token: str) -> Tuple[bool, Optional[str]]:
        """Validates session token authenticity and expiration."""
        if not token or token not in self.active_sessions:
            return False, None
        session = self.active_sessions[token]
        if time.time() > session["expires_at"]:
            del self.active_sessions[token]
            return False, None
        return True, session["username"]

    def destroy_session(self, token: str):
        """Invalidates an active session token upon logout."""
        self.active_sessions.pop(token, None)

    def _seed_default_demo_user(self):
        """Seeds default demonstration account from environment configuration."""
        demo_user = os.getenv("QBS_DEMO_USER", "student_team")
        demo_pass = os.getenv("QBS_DEMO_PASSWORD", "Quantum2026!")
        demo_email = os.getenv("QBS_DEMO_EMAIL", "student@qbankshield.local")

        if not self.db.get_user_by_username(demo_user):
            self.register_user(demo_user, demo_email, demo_pass)

    @staticmethod
    def validate_password_strength(password: str) -> Tuple[bool, str]:
        """Validates password complexity requirements."""
        if len(password) < 8:
            return False, "Password must be at least 8 characters long."
        if not re.search(r"[A-Za-z]", password):
            return False, "Password must contain at least one letter."
        if not re.search(r"[0-9]", password):
            return False, "Password must contain at least one digit."
        return True, "Password meets security requirements."

    @staticmethod
    def validate_email_format(email: str) -> bool:
        """Validates basic email format."""
        pattern = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
        return bool(re.match(pattern, email.strip()))

    def register_user(self, username: str, email: str, password: str) -> Tuple[bool, str]:
        """
        Registers a new user:
        1. Validates username, email, and password criteria.
        2. Verifies uniqueness of username and email.
        3. Computes salted Argon2id password hash.
        4. Saves user record to persistent database.
        """
        username = username.strip()
        email = email.strip().lower()

        if len(username) < 3:
            return False, "Username must be at least 3 characters long."
        if not self.validate_email_format(email):
            return False, "Invalid email address format."

        pw_valid, pw_msg = self.validate_password_strength(password)
        if not pw_valid:
            return False, pw_msg

        if self.db.get_user_by_username(username):
            return False, f"Username '{username}' is already registered."
        if self.db.get_user_by_email(email):
            return False, f"Email '{email}' is already registered to another account."

        # Compute Argon2id hash (never log or store plaintext password)
        pwd_hash = self.hasher.hash(password)
        created = self.db.create_user(username, email, pwd_hash)
        if not created:
            return False, "Failed to register user due to database constraint violation."

        return True, f"User '{username}' registered successfully."

    def authenticate_user(self, username: str, password: str) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """
        Verifies user login credentials:
        1. Looks up user by username.
        2. Verifies candidate password against stored Argon2id hash.
        3. Returns safe user dictionary (excluding password hash) on success.
        """
        user_record = self.db.get_user_by_username(username.strip())
        if not user_record:
            # Perform dummy hash verification to mitigate timing attacks on nonexistent accounts
            try:
                self.hasher.verify(
                    "$argon2id$v=19$m=65536,t=3,p=2$dummyhashdummysalt$dummychecksum",
                    password
                )
            except Exception:
                pass
            return False, "Invalid username or password.", None

        stored_hash = user_record["password_hash"]
        try:
            self.hasher.verify(stored_hash, password)
            # Safe user dictionary: NEVER expose password or password_hash
            safe_user = {
                "username": user_record["username"],
                "email": user_record["email"],
                "created_at": user_record["created_at"]
            }
            return True, "Authentication successful.", safe_user
        except VerifyMismatchError:
            return False, "Invalid username or password.", None
        except (VerificationError, InvalidHashError):
            return False, "Cryptographic hash verification error.", None
