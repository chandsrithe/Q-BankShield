"""
Q-BankShield: Persistent SQLite Database Engine
Manages relational storage for:
1. User Accounts (Argon2id password hashes, emails, registration timestamps)
2. Transactions Ledger (Encrypted payloads, nonces, tags, metadata, statuses)
3. Audit Logs (Status transitions, rejection reasons)

Security Guarantees:
- Never stores plaintext passwords.
- Never stores raw symmetric keys or private keys.
- Uses parameterized queries to eliminate SQL injection vulnerabilities.
"""

import os
import sqlite3
import time
from typing import Dict, Any, Optional, List, Tuple


class BankingDatabase:
    """Manages SQLite persistence for the Q-BankShield banking platform."""
    
    def __init__(self, db_path: Optional[str] = None):
        if db_path is None:
            data_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data"))
            os.makedirs(data_dir, exist_ok=True)
            self.db_path = os.path.join(data_dir, "qbankshield.db")
        else:
            self.db_path = db_path

        self._init_tables()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_tables(self):
        """Initializes database schema with constraints."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            # 1. Users Table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
            """)
            # 2. Transactions Table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS transactions (
                    tx_id TEXT PRIMARY KEY,
                    sender TEXT NOT NULL,
                    receiver TEXT NOT NULL,
                    amount REAL NOT NULL,
                    currency TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    status TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    key_id TEXT,
                    nonce_hex TEXT,
                    ciphertext_hex TEXT,
                    tag_hex TEXT,
                    associated_data_hex TEXT,
                    description TEXT,
                    rejection_reason TEXT
                )
            """)
            conn.commit()

    # -------------------------------------------------------------
    # User Management Operations
    # -------------------------------------------------------------
    def create_user(self, username: str, email: str, password_hash: str) -> bool:
        """Inserts a new user record. Returns False if username or email already exists."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                    (username.strip(), email.strip().lower(), password_hash, time.time())
                )
                conn.commit()
                return True
        except sqlite3.IntegrityError:
            return False

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        """Retrieves user record by username."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM users WHERE username = ?", (username.strip(),))
            row = cursor.fetchone()
            return dict(row) if row else None

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        """Retrieves user record by email."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),))
            row = cursor.fetchone()
            return dict(row) if row else None

    # -------------------------------------------------------------
    # Transaction Ledger Operations
    # -------------------------------------------------------------
    def record_transaction(self, tx: Dict[str, Any]) -> bool:
        """Records a transaction in the database. Returns False if tx_id already exists."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT INTO transactions (
                        tx_id, sender, receiver, amount, currency, timestamp,
                        status, mode, key_id, nonce_hex, ciphertext_hex,
                        tag_hex, associated_data_hex, description, rejection_reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    tx["tx_id"],
                    tx["sender"],
                    tx["receiver"],
                    float(tx["amount"]),
                    tx.get("currency", "INR"),
                    tx.get("timestamp", time.time()),
                    tx["status"],
                    tx["mode"],
                    tx.get("key_id"),
                    tx.get("nonce_hex"),
                    tx.get("ciphertext_hex"),
                    tx.get("tag_hex"),
                    tx.get("associated_data_hex"),
                    tx.get("description", ""),
                    tx.get("rejection_reason")
                ))
                conn.commit()
                return True
        except sqlite3.IntegrityError:
            return False

    def transaction_exists(self, tx_id: str) -> bool:
        """Checks if a transaction ID has already been recorded (replay prevention)."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT 1 FROM transactions WHERE tx_id = ?", (tx_id.strip(),))
            return cursor.fetchone() is not None

    def get_transaction(self, tx_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves full transaction record by tx_id."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM transactions WHERE tx_id = ?", (tx_id.strip(),))
            row = cursor.fetchone()
            return dict(row) if row else None

    def list_transactions(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Returns recent transactions ordered by timestamp descending."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM transactions ORDER BY timestamp DESC LIMIT ?", (limit,))
            return [dict(row) for row in cursor.fetchall()]

    # Backward-compatible alias for recent transactions queries
    get_recent_transactions = list_transactions

    def clear_database_for_testing(self):
        """Wipes tables for isolated test suites."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM transactions")
            cursor.execute("DELETE FROM users")
            conn.commit()
