"""
test_app.py

Tests for the JWKS server (Project 3): AES encrypted keys, /register,
auth logging and the rate limiter.

Every test uses its own temporary database file and a test value for
NOT_MY_KEY, so the real database and any real secret are never touched.
"""

import base64
import os
import sqlite3
import sys
import time
import uuid

import jwt
import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import database  # noqa: E402
import keys  # noqa: E402
import rate_limiter  # noqa: E402
import users  # noqa: E402
from app import app as flask_app  # noqa: E402


@pytest.fixture
def db_file(tmp_path, monkeypatch):
    """Fresh temp database, test secret and empty rate limiter."""
    path = str(tmp_path / "test_keys.db")
    monkeypatch.setattr(database, "DB_FILE", path)
    monkeypatch.setenv("NOT_MY_KEY", "test-secret-for-pytest")
    rate_limiter.reset()
    database.init_db()
    return path


@pytest.fixture
def client(db_file):
    flask_app.config["TESTING"] = True
    with flask_app.test_client() as test_client:
        yield test_client


def run_query(db_file, sql, params=()):
    conn = sqlite3.connect(db_file)
    rows = conn.execute(sql, params).fetchall()
    conn.commit()
    conn.close()
    return rows


def b64url_to_int(data):
    padded = data + "=" * (-len(data) % 4)
    return int.from_bytes(base64.urlsafe_b64decode(padded), byteorder="big")


def public_key_from_jwk(jwk):
    return RSAPublicNumbers(
        b64url_to_int(jwk["e"]), b64url_to_int(jwk["n"])
    ).public_key()


# ---------- table tests ----------

def test_all_tables_have_the_right_columns(db_file):
    def column_names(table):
        rows = run_query(db_file, "PRAGMA table_info(" + table + ")")
        return [row[1] for row in rows]

    assert column_names("keys") == ["kid", "key", "exp"]
    assert column_names("users") == [
        "id", "username", "password_hash", "email",
        "date_registered", "last_login",
    ]
    assert column_names("auth_logs") == [
        "id", "request_ip", "request_timestamp", "user_id",
    ]


# ---------- AES encryption tests ----------

def test_private_keys_in_db_are_encrypted(db_file):
    keys.ensure_keys()
    rows = run_query(db_file, "SELECT key FROM keys")
    assert len(rows) == 2
    for row in rows:
        assert b"BEGIN RSA PRIVATE KEY" not in row[0]
        assert b"PRIVATE KEY" not in row[0]


def test_encrypted_key_can_be_decrypted(db_file):
    keys.ensure_keys()
    blob = run_query(db_file, "SELECT key FROM keys")[0][0]
    pem = keys.decrypt_key(blob)
    assert pem.startswith(b"-----BEGIN RSA PRIVATE KEY-----")


def test_wrong_secret_cannot_decrypt(db_file, monkeypatch):
    keys.ensure_keys()
    blob = run_query(db_file, "SELECT key FROM keys")[0][0]
    monkeypatch.setenv("NOT_MY_KEY", "some-other-secret")
    with pytest.raises(InvalidTag):
        keys.decrypt_key(blob)


def test_missing_secret_raises_error(db_file, monkeypatch):
    monkeypatch.delenv("NOT_MY_KEY")
    with pytest.raises(RuntimeError):
        keys.ensure_keys()


def test_same_key_encrypts_differently_each_time(db_file):
    pem = b"pretend private key"
    assert keys.encrypt_key(pem) != keys.encrypt_key(pem)


# ---------- key storage tests ----------

def test_one_valid_and_one_expired_key_saved(db_file):
    keys.ensure_keys()
    now = int(time.time())

    count_valid = "SELECT COUNT(*) FROM keys WHERE exp > ?"
    count_expired = "SELECT COUNT(*) FROM keys WHERE exp <= ?"
    assert run_query(db_file, count_valid, (now,))[0][0] == 1
    assert run_query(db_file, count_expired, (now,))[0][0] == 1


def test_ensure_keys_does_not_add_duplicates(db_file):
    keys.ensure_keys()
    keys.ensure_keys()
    assert run_query(db_file, "SELECT COUNT(*) FROM keys")[0][0] == 2


def test_new_valid_key_made_when_old_one_expires(db_file):
    keys.ensure_keys()
    now = int(time.time())
    run_query(
        db_file, "UPDATE keys SET exp = ? WHERE exp > ?", (now - 5, now)
    )

    keys.ensure_keys()
    count_valid = "SELECT COUNT(*) FROM keys WHERE exp > ?"
    assert run_query(db_file, count_valid, (now,))[0][0] == 1


# ---------- JWKS endpoint tests ----------

def test_jwks_only_has_unexpired_keys(client, db_file):
    response = client.get("/.well-known/jwks.json")
    assert response.status_code == 200

    jwk_list = response.get_json()["keys"]
    assert len(jwk_list) == 1

    now = int(time.time())
    valid_rows = run_query(
        db_file, "SELECT kid FROM keys WHERE exp > ?", (now,)
    )
    assert jwk_list[0]["kid"] == str(valid_rows[0][0])
    assert jwk_list[0]["kty"] == "RSA"
    assert jwk_list[0]["alg"] == "RS256"
    assert jwk_list[0]["use"] == "sig"


def test_jwks_lists_every_valid_key(client):
    keys.ensure_keys()
    keys.save_key(int(time.time()) + 7200)   # a second valid key

    jwk_list = client.get("/.well-known/jwks.json").get_json()["keys"]
    assert len(jwk_list) == 2


# ---------- /auth tests ----------

def test_auth_returns_jwt_that_verifies_with_jwks(client):
    token = client.post("/auth").get_json()["token"]
    header = jwt.get_unverified_header(token)

    jwk_list = client.get("/.well-known/jwks.json").get_json()["keys"]
    match = next(k for k in jwk_list if k["kid"] == header["kid"])

    decoded = jwt.decode(
        token, public_key_from_jwk(match), algorithms=["RS256"]
    )
    assert decoded["sub"] == "fake-user"


def test_auth_expired_uses_expired_key_from_db(client, db_file):
    token = client.post("/auth?expired=true").get_json()["token"]
    header = jwt.get_unverified_header(token)

    now = int(time.time())
    rows = run_query(
        db_file, "SELECT exp FROM keys WHERE kid = ?", (int(header["kid"]),)
    )
    assert rows[0][0] <= now

    jwk_list = client.get("/.well-known/jwks.json").get_json()["keys"]
    assert header["kid"] not in [k["kid"] for k in jwk_list]

    decoded = jwt.decode(token, options={"verify_signature": False})
    assert decoded["exp"] < now


def test_expired_token_signature_matches_db_key(client, db_file):
    token = client.post("/auth?expired=true").get_json()["token"]
    header = jwt.get_unverified_header(token)

    blob = run_query(
        db_file, "SELECT key FROM keys WHERE kid = ?", (int(header["kid"]),)
    )[0][0]
    n, e = keys.get_public_numbers(keys.decrypt_key(blob))
    public_key = RSAPublicNumbers(e, n).public_key()

    # signature is good, it just fails because the token is expired
    with pytest.raises(jwt.ExpiredSignatureError):
        jwt.decode(token, public_key, algorithms=["RS256"])


# ---------- /register tests ----------

def test_register_returns_uuid_password(client):
    response = client.post(
        "/register", json={"username": "bob", "email": "bob@example.com"}
    )
    assert response.status_code == 201

    password = response.get_json()["password"]
    assert str(uuid.UUID(password)) == password
    assert uuid.UUID(password).version == 4


def test_register_saves_user_with_argon2_hash(client, db_file):
    response = client.post(
        "/register", json={"username": "bob", "email": "bob@example.com"}
    )
    password = response.get_json()["password"]

    rows = run_query(
        db_file,
        "SELECT username, email, password_hash, date_registered, "
        "last_login FROM users",
    )
    assert len(rows) == 1
    username, email, password_hash, date_registered, last_login = rows[0]
    assert username == "bob"
    assert email == "bob@example.com"
    assert password_hash.startswith("$argon2")
    assert password_hash != password
    assert users.hasher.verify(password_hash, password)
    assert date_registered is not None
    assert last_login is None


def test_register_without_email_works(client):
    response = client.post("/register", json={"username": "noemail"})
    assert response.status_code == 201


def test_register_two_users_without_email(client):
    assert client.post("/register", json={"username": "a"}).status_code == 201
    assert client.post("/register", json={"username": "b"}).status_code == 201


def test_register_duplicate_username_rejected(client):
    client.post("/register", json={"username": "bob", "email": "a@x.com"})
    response = client.post(
        "/register", json={"username": "bob", "email": "b@x.com"}
    )
    assert response.status_code == 409


def test_register_duplicate_email_rejected(client):
    client.post("/register", json={"username": "bob", "email": "a@x.com"})
    response = client.post(
        "/register", json={"username": "sue", "email": "a@x.com"}
    )
    assert response.status_code == 409


def test_register_missing_username_rejected(client):
    response = client.post("/register", json={"email": "a@x.com"})
    assert response.status_code == 400


def test_register_bad_body_rejected(client):
    assert client.post("/register").status_code == 400
    response = client.post("/register", json=["not", "a", "dict"])
    assert response.status_code == 400


def test_sql_text_in_username_is_stored_not_run(client, db_file):
    evil = "bob'); DROP TABLE users;--"
    response = client.post("/register", json={"username": evil})
    assert response.status_code == 201

    rows = run_query(db_file, "SELECT username FROM users")
    assert rows == [(evil,)]


# ---------- auth logging tests ----------

def test_auth_logs_registered_user_from_json_body(client, db_file):
    password = client.post(
        "/register", json={"username": "bob"}
    ).get_json()["password"]

    response = client.post(
        "/auth", json={"username": "bob", "password": password}
    )
    assert response.status_code == 200

    user_id = run_query(db_file, "SELECT id FROM users")[0][0]
    logs = run_query(
        db_file,
        "SELECT request_ip, request_timestamp, user_id FROM auth_logs",
    )
    assert len(logs) == 1
    assert logs[0][0] == "127.0.0.1"
    assert logs[0][1] is not None
    assert logs[0][2] == user_id


def test_auth_logs_user_from_basic_auth(client, db_file):
    client.post("/register", json={"username": "bob"})
    creds = base64.b64encode(b"bob:whatever").decode()
    client.post("/auth", headers={"Authorization": "Basic " + creds})

    user_id = run_query(db_file, "SELECT id FROM users")[0][0]
    logs = run_query(db_file, "SELECT user_id FROM auth_logs")
    assert logs == [(user_id,)]


def test_auth_updates_last_login(client, db_file):
    client.post("/register", json={"username": "bob"})
    client.post("/auth", json={"username": "bob", "password": "x"})

    rows = run_query(db_file, "SELECT last_login FROM users")
    assert rows[0][0] is not None


def test_auth_logs_unknown_user_with_no_user_id(client, db_file):
    response = client.post("/auth", json={"username": "ghost"})
    assert response.status_code == 200

    logs = run_query(db_file, "SELECT user_id FROM auth_logs")
    assert logs == [(None,)]


def test_auth_with_no_body_is_logged(client, db_file):
    client.post("/auth")
    assert run_query(db_file, "SELECT COUNT(*) FROM auth_logs")[0][0] == 1


def test_expired_auth_is_logged_too(client, db_file):
    client.post("/auth?expired=true")
    assert run_query(db_file, "SELECT COUNT(*) FROM auth_logs")[0][0] == 1


def test_json_that_is_not_a_dict_still_works(client):
    response = client.post("/auth", json=["not", "a", "dict"])
    assert response.status_code == 200


# ---------- rate limiter tests ----------

def test_eleventh_request_in_one_second_gets_429(client, db_file):
    statuses = []
    for _ in range(12):
        statuses.append(client.post("/auth").status_code)

    assert statuses[:10] == [200] * 10
    assert statuses[10:] == [429, 429]


def test_requests_over_the_limit_are_not_logged(client, db_file):
    for _ in range(15):
        client.post("/auth")

    logs = run_query(db_file, "SELECT COUNT(*) FROM auth_logs")
    assert logs[0][0] == 10


def test_limit_only_applies_to_auth(client):
    for _ in range(15):
        client.post("/auth")
    assert client.get("/.well-known/jwks.json").status_code == 200
    assert client.post("/register", json={"username": "x"}).status_code == 201


def test_limiter_allows_again_after_the_window(monkeypatch):
    rate_limiter.reset()
    for _ in range(10):
        assert rate_limiter.allow("1.2.3.4") is True
    assert rate_limiter.allow("1.2.3.4") is False

    later = time.monotonic() + 2
    monkeypatch.setattr(rate_limiter.time, "monotonic", lambda: later)
    assert rate_limiter.allow("1.2.3.4") is True


def test_limiter_counts_each_ip_separately():
    rate_limiter.reset()
    for _ in range(10):
        rate_limiter.allow("1.1.1.1")
    assert rate_limiter.allow("1.1.1.1") is False
    assert rate_limiter.allow("2.2.2.2") is True


# ---------- wrong methods ----------

def test_auth_get_not_allowed(client):
    assert client.get("/auth").status_code == 405


def test_jwks_post_not_allowed(client):
    assert client.post("/.well-known/jwks.json").status_code == 405


def test_register_get_not_allowed(client):
    assert client.get("/register").status_code == 405
