"""Envelope encryption for PII fields, blind indexes and encrypted exports."""
import base64
import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import settings

PREFIX = "enc"
_DEK_CACHE: dict = {}
_BIDX_KEY_CACHE: dict = {}
_EXPORT_KEY_CACHE: dict = {}


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _field_aad(substation_id: str, field: str, version: int) -> bytes:
    return f"{substation_id}:{field}:v{version}".encode("utf-8")


def derive_dek(substation_id: str, version: int) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=("gridguard-dek:" + str(substation_id) + ":v" + str(version)).encode("utf-8"),
    ).derive(settings.master_key)


def wrap_dek(substation_id: str, dek: bytes, version: int) -> str:
    nonce = os.urandom(12)
    aad = f"dek:{substation_id}:v{version}".encode("utf-8")
    ciphertext = AESGCM(settings.master_key).encrypt(nonce, dek, aad)
    return _b64e(nonce + ciphertext)


def unwrap_dek(substation_id: str, wrapped: str, version: int) -> bytes:
    raw = _b64d(wrapped)
    nonce, ciphertext = raw[:12], raw[12:]
    aad = f"dek:{substation_id}:v{version}".encode("utf-8")
    return AESGCM(settings.master_key).decrypt(nonce, ciphertext, aad)


def get_key(conn, substation_id) -> tuple[int, bytes]:
    sid = str(substation_id)
    row = conn.execute(
        "SELECT key_version, wrapped_dek FROM substation_keys WHERE substation_id = %s AND active ORDER BY key_version DESC LIMIT 1",
        (sid,),
    ).fetchone()
    if row is None:
        dek = derive_dek(sid, 1)
        wrapped = wrap_dek(sid, dek, 1)
        conn.execute(
            "INSERT INTO substation_keys (substation_id, key_version, wrapped_dek, active) VALUES (%s, 1, %s, true) ON CONFLICT (substation_id, key_version) DO NOTHING",
            (sid, wrapped),
        )
        row = conn.execute(
            "SELECT key_version, wrapped_dek FROM substation_keys WHERE substation_id = %s AND active ORDER BY key_version DESC LIMIT 1",
            (sid,),
        ).fetchone()
    version = int(row["key_version"])
    dek = _DEK_CACHE.get((sid, version)) or unwrap_dek(sid, row["wrapped_dek"], version)
    _DEK_CACHE[(sid, version)] = dek
    return version, dek


def _load_dek_version(conn, substation_id: str, version: int):
    cache_key = (substation_id, version)
    cached = _DEK_CACHE.get(cache_key)
    if cached is not None:
        return cached
    row = conn.execute(
        "SELECT wrapped_dek FROM substation_keys WHERE substation_id = %s AND key_version = %s",
        (substation_id, version),
    ).fetchone()
    if row is None:
        return None
    dek = unwrap_dek(substation_id, row["wrapped_dek"], version)
    _DEK_CACHE[cache_key] = dek
    return dek


def rotate_key(conn, substation_id) -> int:
    sid = str(substation_id)
    row = conn.execute(
        "SELECT COALESCE(MAX(key_version), 0) AS v FROM substation_keys WHERE substation_id = %s",
        (sid,),
    ).fetchone()
    next_version = int(row["v"]) + 1
    dek = derive_dek(sid, next_version)
    wrapped = wrap_dek(sid, dek, next_version)
    conn.execute("UPDATE substation_keys SET active = false WHERE substation_id = %s", (sid,))
    conn.execute(
        "INSERT INTO substation_keys (substation_id, key_version, wrapped_dek, active) VALUES (%s, %s, %s, true)",
        (sid, next_version, wrapped),
    )
    _DEK_CACHE[(sid, next_version)] = dek
    return next_version


def encrypt_field(conn, substation_id, field: str, plaintext: str, version: int | None = None, dek: bytes | None = None) -> str:
    sid = str(substation_id)
    if version is None or dek is None:
        version, dek = get_key(conn, sid)
    nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(nonce, str(plaintext).encode("utf-8"), _field_aad(sid, field, version))
    return PREFIX + ":v" + str(version) + ":" + _b64e(nonce + ciphertext)


def decrypt_field(conn, substation_id, field: str, value: str):
    if value is None:
        return None
    text = str(value)
    prefix = PREFIX + ":v"
    if not text.startswith(prefix):
        return text
    try:
        rest = text[len(prefix):]
        version_text, payload = rest.split(":", 1)
        version = int(version_text)
        sid = str(substation_id)
        dek = _load_dek_version(conn, sid, version)
        if dek is None:
            return None
        raw = _b64d(payload)
        plaintext = AESGCM(dek).decrypt(raw[:12], raw[12:], _field_aad(sid, field, version))
        return plaintext.decode("utf-8")
    except Exception:
        return None


def blind_index(substation_id, phone: str) -> str:
    sid = str(substation_id)
    derived = _BIDX_KEY_CACHE.get(sid)
    if derived is None:
        derived = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=("gridguard-bidx:" + sid).encode("utf-8"),
        ).derive(settings.master_key)
        _BIDX_KEY_CACHE[sid] = derived
    return hmac.new(derived, str(phone).encode("utf-8"), hashlib.sha256).hexdigest()


def _export_key(substation_id: str) -> bytes:
    sid = str(substation_id)
    key = _EXPORT_KEY_CACHE.get(sid)
    if key is None:
        key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=("gridguard-export:" + sid).encode("utf-8"),
        ).derive(settings.master_key)
        _EXPORT_KEY_CACHE[sid] = key
    return key


def encrypt_export(substation_id, export_id, plaintext: str) -> bytes:
    sid = str(substation_id)
    nonce = os.urandom(12)
    aad = f"export:{sid}:{export_id}".encode("utf-8")
    ciphertext = AESGCM(_export_key(sid)).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return b"GX1" + nonce + ciphertext


def decrypt_export(substation_id, export_id, blob: bytes) -> str:
    sid = str(substation_id)
    if blob[:3] != b"GX1":
        raise ValueError("invalid export container")
    nonce, ciphertext = blob[3:15], blob[15:]
    aad = f"export:{sid}:{export_id}".encode("utf-8")
    return AESGCM(_export_key(sid)).decrypt(nonce, ciphertext, aad).decode("utf-8")


def mask_phone(phone: str) -> str:
    text = str(phone or "")
    if len(text) <= 7:
        return text
    return text[:3] + "****" + text[-4:]


def mask_name(name: str) -> str:
    text = str(name or "")
    if not text:
        return text
    return text[:1] + "**"


def mask_address(address: str) -> str:
    text = str(address or "")
    if not text:
        return text
    return text[:6] + "***"