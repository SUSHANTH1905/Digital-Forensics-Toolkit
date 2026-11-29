"""
webapp/backend/security.py
Authentication primitives using only the standard library:

  - PBKDF2-HMAC-SHA256 password hashing (salted, 200k iterations)
  - Compact HMAC-SHA256 signed bearer tokens (JWT-like: payload.signature)
  - Role model: admin > analyst > viewer

The signing secret comes from DFT_SECRET, or is generated once and stored in
`.secret` next to this file (so tokens survive restarts but the secret is
never hard-coded in source).
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import time

ROLES = {"viewer": 1, "analyst": 2, "admin": 3}
TOKEN_TTL_SECONDS = 8 * 3600
_PBKDF2_ITERATIONS = 200_000
_SECRET_PATH = os.path.join(os.path.dirname(__file__), ".secret")


def _load_secret() -> bytes:
    env = os.environ.get("DFT_SECRET")
    if env:
        return env.encode()
    if os.path.isfile(_SECRET_PATH):
        with open(_SECRET_PATH, "rb") as f:
            return f.read().strip()
    key = secrets.token_hex(32).encode()
    with open(_SECRET_PATH, "wb") as f:
        f.write(key)
    try:
        os.chmod(_SECRET_PATH, 0o600)
    except OSError:
        pass
    return key


_SECRET = _load_secret()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _PBKDF2_ITERATIONS)
    return f"pbkdf2${_PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, iters, salt_hex, hash_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(iters))
        return hmac.compare_digest(dk.hex(), hash_hex)
    except (ValueError, TypeError):
        return False


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def make_token(user_id: int, username: str, role: str, ttl: int = TOKEN_TTL_SECONDS) -> str:
    payload = _b64(json.dumps({"uid": user_id, "sub": username, "role": role,
                               "exp": int(time.time()) + ttl}).encode())
    sig = _b64(hmac.new(_SECRET, payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{sig}"


def parse_token(token: str):
    """Returns the payload dict, or None if the token is malformed, forged or expired."""
    try:
        payload, sig = token.split(".")
        expected = _b64(hmac.new(_SECRET, payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(_unb64(payload))
        if data.get("exp", 0) < time.time():
            return None
        return data
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


def role_at_least(role: str, minimum: str) -> bool:
    return ROLES.get(role, 0) >= ROLES[minimum]
