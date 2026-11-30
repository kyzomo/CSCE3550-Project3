"""
app.py

Name: Ananiya Getachew
EUID: aag0447

JWKS server (Project 3) built with Flask.

Routes:
  GET  /.well-known/jwks.json  -> public keys for every unexpired key
  POST /register               -> makes a new user, returns their password
  POST /auth                   -> hands back a signed JWT (no real login
                                   check, per assignment instructions)
                                   add ?expired to get a token signed with
                                   an expired key. Limited to 10 requests
                                   per second, and each success is logged.

Private keys are stored AES encrypted in SQLite (see keys.py). Set the
NOT_MY_KEY environment variable before running.

Run with:  python app.py
Server listens on port 8080.
"""

import base64
import time
import uuid

import jwt
from flask import Flask, jsonify, request

import database
import keys
import rate_limiter
import users

app = Flask(__name__)


@app.before_request
def make_tables():
    database.init_db()


def int_to_base64url(num):
    """Turn an integer into the base64url string format a JWK needs."""
    num_bytes = num.to_bytes((num.bit_length() + 7) // 8, byteorder="big")
    b64 = base64.urlsafe_b64encode(num_bytes)
    return b64.rstrip(b"=").decode("ascii")


def build_jwk(kid, pem):
    """Build one JWK entry (public part only) from a decrypted key."""
    n, e = keys.get_public_numbers(pem)
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": str(kid),
        "n": int_to_base64url(n),
        "e": int_to_base64url(e),
    }


def get_username():
    """Find the username in the JSON body or the Basic auth header."""
    data = request.get_json(silent=True)
    if isinstance(data, dict) and data.get("username"):
        return str(data["username"])

    if request.authorization is not None:
        return request.authorization.username

    return None


@app.route("/.well-known/jwks.json", methods=["GET"])
def jwks():
    keys.ensure_keys()
    jwk_list = []
    for kid, pem in keys.get_valid_keys():
        jwk_list.append(build_jwk(kid, pem))
    return jsonify({"keys": jwk_list})


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data.get("username"):
        return jsonify({"error": "username is required"}), 400

    username = str(data["username"])
    email = data.get("email") or None
    if email is not None:
        email = str(email)

    # the server picks the password, the user never chooses one
    password = str(uuid.uuid4())

    if not users.create_user(username, email, password):
        return jsonify({"error": "username or email already used"}), 409

    return jsonify({"password": password}), 201


@app.route("/auth", methods=["POST"])
def auth():
    request_ip = request.remote_addr

    # over the limit: send 429 and do NOT log it
    if not rate_limiter.allow(request_ip):
        return jsonify({"error": "too many requests"}), 429

    # mock authentication: the password is not checked
    keys.ensure_keys()
    use_expired = "expired" in request.args
    kid, pem = keys.get_signing_key(use_expired)

    now = int(time.time())
    if use_expired:
        exp_time = now - 3600
    else:
        exp_time = now + 3600

    payload = {"sub": "fake-user", "iat": now, "exp": exp_time}

    token = jwt.encode(
        payload,
        pem,
        algorithm="RS256",
        headers={"kid": str(kid)},
    )

    # the request worked, so write it to auth_logs
    user_id = users.find_user_id(get_username())
    users.log_auth(request_ip, user_id)

    return jsonify({"token": token})


if __name__ == "__main__":
    # make the DB file (and the starting keys) before taking requests
    keys.ensure_keys()
    app.run(host="0.0.0.0", port=8080)
