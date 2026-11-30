"""
database.py

Shared SQLite setup for the JWKS server. Makes the three tables the
server needs (keys, users, auth_logs) and hands out connections.

Every query in this project uses "?" placeholders (parameterized
queries), never string building, to prevent SQL injection.
"""

import sqlite3

# DB file name (made in the folder the server is run from)
DB_FILE = "totally_not_my_privateKeys.db"

KEYS_TABLE = """
CREATE TABLE IF NOT EXISTS keys(
    kid INTEGER PRIMARY KEY AUTOINCREMENT,
    key BLOB NOT NULL,
    exp INTEGER NOT NULL
)
"""

USERS_TABLE = """
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    email TEXT UNIQUE,
    date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP
)
"""

AUTH_LOGS_TABLE = """
CREATE TABLE IF NOT EXISTS auth_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_ip TEXT NOT NULL,
    request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    user_id INTEGER,
    FOREIGN KEY(user_id) REFERENCES users(id)
)
"""


def get_connection():
    return sqlite3.connect(DB_FILE)


def init_db():
    """Create all the tables if they aren't there yet."""
    conn = get_connection()
    conn.execute(KEYS_TABLE)
    conn.execute(USERS_TABLE)
    conn.execute(AUTH_LOGS_TABLE)
    conn.commit()
    conn.close()
