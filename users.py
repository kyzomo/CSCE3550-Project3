"""
users.py

User registration and authentication logging.

Passwords are never stored as plain text. They are hashed with Argon2
(the settings are the constants below, change them here if needed).
"""

import sqlite3

from argon2 import PasswordHasher

import database

# Argon2 settings
TIME_COST = 2          # number of passes over the memory
MEMORY_COST = 19456    # memory used in KiB (about 19 MiB)
PARALLELISM = 1        # number of threads
HASH_LENGTH = 32       # bytes in the final hash
SALT_LENGTH = 16       # bytes in the random salt (made for each hash)

hasher = PasswordHasher(
    time_cost=TIME_COST,
    memory_cost=MEMORY_COST,
    parallelism=PARALLELISM,
    hash_len=HASH_LENGTH,
    salt_len=SALT_LENGTH,
)


def create_user(username, email, password):
    """
    Hash the password and save the new user.
    Returns True if saved, False if the username or email is taken.
    """
    password_hash = hasher.hash(password)

    conn = database.get_connection()
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash, email) "
            "VALUES (?, ?, ?)",
            (username, password_hash, email),
        )
        conn.commit()
        created = True
    except sqlite3.IntegrityError:
        created = False
    conn.close()
    return created


def find_user_id(username):
    """Return the id for this username, or None if there isn't one."""
    if not username:
        return None

    conn = database.get_connection()
    row = conn.execute(
        "SELECT id FROM users WHERE username = ?", (username,)
    ).fetchone()
    conn.close()

    if row is None:
        return None
    return row[0]


def log_auth(request_ip, user_id):
    """Add a row to auth_logs (and update last_login if we know the user)."""
    conn = database.get_connection()
    conn.execute(
        "INSERT INTO auth_logs (request_ip, user_id) VALUES (?, ?)",
        (request_ip, user_id),
    )
    if user_id is not None:
        conn.execute(
            "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?",
            (user_id,),
        )
    conn.commit()
    conn.close()
