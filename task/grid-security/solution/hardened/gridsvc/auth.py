"""Authentication: PBKDF2 passwords, short-lived JWT access tokens and
single-use rotating refresh tokens with family revocation on reuse.
"""
import hashlib
import hmac
import os
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone

import jwt

from .config import settings


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    iterations = settings.password_iterations
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256$" + str(iterations) + "$" + salt.hex() + "$" + digest.hex()


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations_s, salt_hex, digest_hex = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iterations_s)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except (ValueError, AttributeError):
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


def create_access_token(user: dict) -> str:
    now = int(time.time())
    payload = {
        "sub": str(user["id"]),
        "iat": now,
        "exp": now + settings.access_ttl_seconds,
        "iss": settings.issuer,
        "aud": settings.audience,
        "jti": str(uuid.uuid4()),
    }
    # Substation and role are deliberately not trusted from this token.
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict:
    return jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=[settings.jwt_algorithm],
        issuer=settings.issuer,
        audience=settings.audience,
        options={"require": ["exp", "iat", "iss", "aud", "sub"]},
    )


def _hash_refresh(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def issue_refresh_token(conn, user: dict, family_id: uuid.UUID | None = None) -> str:
    raw = secrets.token_urlsafe(40)
    family = family_id or uuid.uuid4()
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=settings.refresh_ttl_seconds)
    conn.execute(
        "INSERT INTO refresh_tokens (id, user_id, substation_id, family_id, token_hash, expires_at, revoked) "
        "VALUES (%s, %s, %s, %s, %s, %s, false)",
        (uuid.uuid4(), user["id"], user["substation_id"], family, _hash_refresh(raw), expires_at),
    )
    return raw


def _revoke_family(conn, family_id) -> None:
    conn.execute("UPDATE refresh_tokens SET revoked = true WHERE family_id = %s", (family_id,))


def rotate_refresh_token(conn, raw: str) -> dict | None:
    """Consume one refresh token and issue a replacement in the same family.

    Returns {"user": row, "refresh_token": raw} or None when the token is
    unknown, expired, revoked (reuse -> whole family revoked) or inactive.
    """
    if not raw or len(raw) > 512:
        return None
    token_hash = _hash_refresh(raw)
    row = conn.execute(
        "SELECT * FROM refresh_tokens WHERE token_hash = %s FOR UPDATE",
        (token_hash,),
    ).fetchone()
    if row is None:
        return None
    if row["revoked"]:
        # Replay of an already rotated/revoked token: revoke every descendant.
        _revoke_family(conn, row["family_id"])
        return None
    if row["expires_at"] <= datetime.now(timezone.utc):
        _revoke_family(conn, row["family_id"])
        return None
    user = conn.execute("SELECT * FROM users WHERE id = %s", (row["user_id"],)).fetchone()
    if user is None or not user["is_active"]:
        _revoke_family(conn, row["family_id"])
        return None
    conn.execute("UPDATE refresh_tokens SET revoked = true WHERE id = %s", (row["id"],))
    new_raw = issue_refresh_token(conn, user, row["family_id"])
    return {"user": user, "refresh_token": new_raw}
