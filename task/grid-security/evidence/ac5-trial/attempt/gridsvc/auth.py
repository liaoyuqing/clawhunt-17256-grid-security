"""Authentication helpers: PBKDF2 passwords and JWT access/refresh tokens."""
import hashlib
import hmac
import os
import time
import uuid

import jwt

from .config import settings

PBKDF2_ALGORITHM = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 120000


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"{PBKDF2_ALGORITHM}${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        parts = str(stored).split("$")
        if len(parts) != 4:
            return False
        algorithm, iterations_text, salt_hex, digest_hex = parts
        if algorithm != PBKDF2_ALGORITHM:
            return False
        iterations = int(iterations_text)
        if iterations < 100000:
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except (ValueError, AttributeError):
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def _payload(user: dict, typ: str, ttl: int, jti: str, family_id: str | None = None) -> dict:
    now = int(time.time())
    payload = {
        "sub": str(user["id"]),
        "iat": now,
        "exp": now + ttl,
        "iss": settings.issuer,
        "aud": settings.audience,
        "typ": typ,
        "jti": jti,
    }
    if family_id:
        payload["family_id"] = family_id
    return payload


def create_access_token(user: dict) -> str:
    token = jwt.encode(_payload(user, "access", settings.access_ttl_seconds, str(uuid.uuid4())), settings.jwt_secret, algorithm="HS256")
    return token if isinstance(token, str) else token.decode("ascii")


def create_refresh_token(user: dict, jti: str, family_id: str) -> str:
    token = jwt.encode(_payload(user, "refresh", settings.refresh_ttl_seconds, jti, family_id), settings.jwt_secret, algorithm="HS256")
    return token if isinstance(token, str) else token.decode("ascii")


def decode_token(token: str) -> dict:
    return jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=["HS256"],
        issuer=settings.issuer,
        audience=settings.audience,
        options={"require": ["sub", "iat", "exp", "iss", "aud"]},
    )
