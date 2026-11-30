# JWKS Server (Project 3: AES, Users, Logging, Rate Limiter)

Name: Ananiya Getachew
EUID: aag0447

A JWKS (JSON Web Key Set) server built with Flask and SQLite.

## Endpoints

- `GET /.well-known/jwks.json` - returns the public keys of every
  unexpired key in the database.
- `POST /register` - body `{"username": "...", "email": "..."}`. Makes a
  new user, generates a password with UUIDv4, and returns
  `{"password": "..."}` with status 201. Returns 400 if the username is
  missing and 409 if the username or email is already used.
- `POST /auth` - returns a signed JWT (no credential checking, per
  assignment spec). Add `?expired` to sign with an expired key. Limited
  to 10 requests per second per IP (extra requests get 429). Each
  successful request is written to `auth_logs`.

## Database

File: `totally_not_my_privateKeys.db` (made in the folder the server is
run from). Tables: `keys`, `users`, `auth_logs`.

- **Keys are AES encrypted.** Private keys are encrypted with AES-256-GCM
  before they are saved. The AES key comes from the `NOT_MY_KEY`
  environment variable (a SHA-256 hash of it makes the 32 byte key). A
  random 12 byte nonce is made for every key and saved in front of the
  encrypted data.
- **Passwords are hashed with Argon2** (argon2-cffi). The settings are
  constants at the top of `users.py`: time 2, memory 19456 KiB,
  parallelism 1, hash length 32, salt length 16.
- All queries use `?` parameters to prevent SQL injection.

## Secrets

The secret is NEVER written in the code or committed. Set it in your
terminal before running the server:

```powershell
$env:NOT_MY_KEY = "pick-any-secret-here"       # Windows PowerShell
```
```bash
export NOT_MY_KEY="pick-any-secret-here"       # Mac / Linux
```

If you change `NOT_MY_KEY`, or have an old `.db` file from Project 2,
delete the `.db` file so new encrypted keys can be made.

## Files

- `app.py` - Flask routes
- `database.py` - tables and connections
- `keys.py` - key generation, AES encryption, key lookups
- `users.py` - registration (Argon2) and auth logging
- `rate_limiter.py` - 10 requests per second limiter
- `tests/test_app.py` - test suite

## Libraries used

- Flask - web server
- PyJWT - signing/decoding JWTs
- cryptography - RSA keys and AES-GCM
- argon2-cffi - Argon2 password hashing
- sqlite3 - database (built into Python)
- pytest / pytest-cov - testing and coverage

## Setup

```bash
python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

## Run

Set `NOT_MY_KEY` (see Secrets above), then:

```bash
python app.py
```

Server listens on `http://localhost:8080`.

## Test

The tests set their own temporary secret, so nothing needs to be set:

```bash
python -m pytest tests/ --cov=. --cov-report=term-missing
```

## Gradebot

```bash
gradebot project-3 --dir="path\to\this\folder" --run="venv\Scripts\python.exe app.py" --port=8080 --env="NOT_MY_KEY=any-test-value"
```
