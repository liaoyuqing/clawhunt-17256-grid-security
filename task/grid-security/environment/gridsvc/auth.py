"""Authentication helpers for the baseline service."""
import hashlib
import time

import jwt

from .config import JWT_SECRET


def hash_password(password: str) -> str:
    # Baseline flaw: single unsalted SHA-256 digest.
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def verify_password(password: str, stored: str) -> bool:
    return hash_password(password) == stored


def create_access_token(user: dict) -> str:
    now = int(time.time())
    payload = {
        "sub": str(user["id"]),
        "substation_id": str(user["substation_id"]),
        "role": user["role"],
        "resource_id": str(user["resource_id"]) if user.get("resource_id") else None,
        "iat": now,
        "exp": now + 86400,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def create_refresh_token(user: dict) -> str:
    # Baseline flaw: refresh token is just a second long-lived access token.
    return create_access_token(user)


def decode_token(token: str) -> dict:
    # Baseline flaw: signature-only check, no issuer / audience validation.
    return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
