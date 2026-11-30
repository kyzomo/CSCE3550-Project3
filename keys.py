"""
keys.py

Makes, stores and reads the server's RSA private keys.

Keys are saved in the database ENCRYPTED with AES-256-GCM. The AES key
comes from the NOT_MY_KEY environment variable, so the secret is never
written in the code or committed to git.

What is stored in the "key" column of the keys table:
    12 random bytes (nonce)  +  AES-GCM encrypted PKCS1 PEM private key
"""

import hashlib
import os
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import database

NONCE_SIZE = 12


def get_aes_key():
    """Turn the NOT_MY_KEY env variable into a 32 byte AES-256 key."""
    secret = os.environ.get("NOT_MY_KEY")
    if not secret:
        raise RuntimeError("NOT_MY_KEY environment variable is not set")
    # SHA-256 makes any length of secret into exactly 32 bytes
    return hashlib.sha256(secret.encode("utf-8")).digest()


def encrypt_key(pem):
    """Encrypt PEM bytes. Returns nonce + ciphertext."""
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(get_aes_key()).encrypt(nonce, pem, None)
    return nonce + ciphertext


def decrypt_key(blob):
    """Undo encrypt_key. Returns the PEM bytes."""
    nonce = blob[:NONCE_SIZE]
    ciphertext = blob[NONCE_SIZE:]
    return AESGCM(get_aes_key()).decrypt(nonce, ciphertext, None)


def save_key(exp):
    """Make a new RSA key, save it encrypted with this exp, return kid."""
    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048
    )
    # SQLite can't store a key object, so turn it into PKCS1 PEM bytes
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )

    conn = database.get_connection()
    cursor = conn.execute(
        "INSERT INTO keys (key, exp) VALUES (?, ?)",
        (encrypt_key(pem), exp),
    )
    conn.commit()
    kid = cursor.lastrowid
    conn.close()
    return kid


def ensure_keys():
    """
    Make sure the DB has at least one valid key and one expired key.
    Safe to call over and over, it only adds a key if one is missing.
    """
    database.init_db()
    now = int(time.time())

    conn = database.get_connection()
    valid_count = conn.execute(
        "SELECT COUNT(*) FROM keys WHERE exp > ?", (now,)
    ).fetchone()[0]
    expired_count = conn.execute(
        "SELECT COUNT(*) FROM keys WHERE exp <= ?", (now,)
    ).fetchone()[0]
    conn.close()

    if valid_count == 0:
        save_key(now + 3600)     # expires in 1 hour
    if expired_count == 0:
        save_key(now - 3600)     # expired 1 hour ago


def get_signing_key(expired):
    """Return (kid, pem_bytes) of an expired or a valid key from the DB."""
    now = int(time.time())
    conn = database.get_connection()
    if expired:
        row = conn.execute(
            "SELECT kid, key FROM keys WHERE exp <= ? "
            "ORDER BY exp DESC LIMIT 1", (now,)
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT kid, key FROM keys WHERE exp > ? "
            "ORDER BY exp DESC LIMIT 1", (now,)
        ).fetchone()
    conn.close()
    return row[0], decrypt_key(row[1])


def get_valid_keys():
    """Return a list of (kid, pem_bytes) for every unexpired key."""
    now = int(time.time())
    conn = database.get_connection()
    rows = conn.execute(
        "SELECT kid, key FROM keys WHERE exp > ?", (now,)
    ).fetchall()
    conn.close()
    return [(kid, decrypt_key(blob)) for kid, blob in rows]


def get_public_numbers(pem):
    """Load a PEM private key and return its public (n, e) numbers."""
    private_key = serialization.load_pem_private_key(pem, password=None)
    numbers = private_key.public_key().public_numbers()
    return numbers.n, numbers.e
