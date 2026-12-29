"""Envelope encryption for PII fields, masking helpers and blind indexes.

Layout:
  * One data-encryption key (DEK) per substation and key version, wrapped by the
    process-level KEK (GRID_MASTER_KEY) with AES-256-GCM.
  * Field ciphertext: enc:v<version>:<base64(nonce || ciphertext)>; the GCM
    additional data binds substation id, field name and key version so that moved
    or swapped ciphertexts fail to decrypt.
  * Blind index: HMAC-SHA256 with a key derived from the substation DEK, allowing
    exact phone lookup without storing plaintext or a bare hash.
"""
import base64
import hashlib
import hmac
import os
import threading

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import settings

_KEY_PREFIX = "enc:v"
_WRAP_PREFIX = "kw1:"
_LOCK = threading.Lock()
_RINGS: dict = {}


def _aesgcm(key: bytes) -> AESGCM:
    return AESGCM(key)


def new_dek() -> bytes:
    return os.urandom(32)


def wrap_dek(dek: bytes) -> str:
    nonce = os.urandom(12)
    ct = _aesgcm(settings.master_key).encrypt(nonce, dek, b"gridguard:dek-wrap:v1")
    return _WRAP_PREFIX + base64.b64encode(nonce + ct).decode("ascii")


def unwrap_dek(blob: str) -> bytes:
    if not blob.startswith(_WRAP_PREFIX):
        raise ValueError("unsupported wrapped key format")
    data = base64.b64decode(blob[len(_WRAP_PREFIX):])
    nonce, ct = data[:12], data[12:]
    return _aesgcm(settings.master_key).decrypt(nonce, ct, b"gridguard:dek-wrap:v1")


def clear_key_cache() -> None:
    with _LOCK:
        _RINGS.clear()


def _load_ring(conn, substation_id: str) -> dict:
    rows = conn.execute(
        "SELECT key_version, wrapped_dek, active FROM substation_keys WHERE substation_id = %s ORDER BY key_version DESC",
        (substation_id,),
    ).fetchall()
    if not rows:
        raise RuntimeError("substation has no encryption key")
    versions = {int(r["key_version"]): unwrap_dek(r["wrapped_dek"]) for r in rows}
    active_version = max(versions)
    ring = {"versions": versions, "active": active_version, "dek": versions[active_version]}
    with _LOCK:
        _RINGS[str(substation_id)] = ring
    return ring


def get_ring(conn, substation_id: str) -> dict:
    substation_id = str(substation_id)
    with _LOCK:
        ring = _RINGS.get(substation_id)
    if ring is None:
        ring = _load_ring(conn, substation_id)
    return ring


def ensure_substation_keys(conn, substation_id: str) -> dict:
    """Create version 1 key for a substation if it has none. Returns ring."""
    substation_id = str(substation_id)
    row = conn.execute("SELECT count(*) AS n FROM substation_keys WHERE substation_id = %s", (substation_id,)).fetchone()
    if row["n"] == 0:
        conn.execute(
            "INSERT INTO substation_keys (substation_id, key_version, wrapped_dek, active) VALUES (%s, 1, %s, true)",
            (substation_id, wrap_dek(new_dek())),
        )
    return _load_ring(conn, substation_id)


def rotate_key(conn, substation_id: str) -> int:
    substation_id = str(substation_id)
    get_ring(conn, substation_id)  # validates the substation has an existing key
    nxt = conn.execute(
        "SELECT COALESCE(max(key_version), 0) + 1 AS v FROM substation_keys WHERE substation_id = %s",
        (substation_id,),
    ).fetchone()["v"]
    conn.execute(
        "UPDATE substation_keys SET active = false WHERE substation_id = %s",
        (substation_id,),
    )
    conn.execute(
        "INSERT INTO substation_keys (substation_id, key_version, wrapped_dek, active) VALUES (%s, %s, %s, true)",
        (substation_id, nxt, wrap_dek(new_dek())),
    )
    with _LOCK:
        _RINGS.pop(substation_id, None)
    return int(nxt)


def _aad(substation_id: str, field: str, version: int) -> bytes:
    return (str(substation_id) + ":" + field + ":v" + str(version)).encode("utf-8")


def encrypt_field(dek: bytes, version: int, substation_id: str, field: str, value: str) -> str:
    nonce = os.urandom(12)
    ct = _aesgcm(dek).encrypt(nonce, value.encode("utf-8"), _aad(substation_id, field, version))
    return _KEY_PREFIX + str(version) + ":" + base64.b64encode(nonce + ct).decode("ascii")


def decrypt_field(dek: bytes, version: int, substation_id: str, field: str, token: str) -> str:
    prefix = _KEY_PREFIX + str(version) + ":"
    if not token.startswith(prefix):
        raise ValueError("ciphertext version does not match key version")
    data = base64.b64decode(token[len(prefix):])
    nonce, ct = data[:12], data[12:]
    return _aesgcm(dek).decrypt(nonce, ct, _aad(substation_id, field, version)).decode("utf-8")


def token_version(token: str) -> int:
    if not token.startswith(_KEY_PREFIX):
        raise ValueError("not an encrypted field")
    head = token[len(_KEY_PREFIX):].split(":", 1)[0]
    return int(head)


def decrypt_any(conn, substation_id: str, field: str, token: str) -> str:
    ring = get_ring(conn, substation_id)
    version = token_version(token)
    dek = ring["versions"].get(version)
    if dek is None:
        raise ValueError("unknown key version")
    return decrypt_field(dek, version, substation_id, field, token)


def encrypt_active(conn, substation_id: str, field: str, value: str) -> str:
    ring = get_ring(conn, substation_id)
    return encrypt_field(ring["dek"], ring["active"], substation_id, field, value)


def blind_key(dek: bytes) -> bytes:
    return hmac.new(dek, b"gridguard:blind-index:v1", hashlib.sha256).digest()


def blind_index_for_dek(dek: bytes, value: str) -> str:
    return hmac.new(blind_key(dek), value.encode("utf-8"), hashlib.sha256).hexdigest()


def blind_index(conn, substation_id: str, value: str) -> str:
    # Derived from the substation's first key version so search stays stable
    # when the encryption key is rotated.
    ring = get_ring(conn, substation_id)
    stable_version = min(ring["versions"])
    return blind_index_for_dek(ring["versions"][stable_version], value)


def mask_phone(value: str) -> str:
    if len(value) <= 7:
        return "*" * len(value)
    return value[:3] + "*" * (len(value) - 7) + value[-4:]


def mask_name(value: str) -> str:
    if not value:
        return "**"
    return value[0] + "**"


def mask_address(value: str) -> str:
    keep = value[:6]
    return keep + "***"


def reveal_value(conn, substation_id: str, field: str, token: str, reveal: bool) -> str:
    plain = decrypt_any(conn, substation_id, field, token)
    if reveal:
        return plain
    if field in ("recipient_phone", "phone"):
        return mask_phone(plain)
    if field in ("recipient_name", "full_name"):
        return mask_name(plain)
    if field == "address":
        return mask_address(plain)
    return "***"