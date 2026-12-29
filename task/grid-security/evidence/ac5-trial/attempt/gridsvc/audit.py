"""Tamper-evident per-substation audit chain."""
import hashlib
import hmac
import json
from datetime import datetime, timezone

GENESIS = "GENESIS"


def canonical_details(details) -> str:
    return json.dumps(details if details is not None else {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _created_text(dt) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")


def row_hash(prev_hash, substation_id, actor_id, action, resource_type, resource_id, details, created_at) -> str:
    parts = [
        str(prev_hash or GENESIS),
        str(substation_id or ""),
        str(actor_id) if actor_id is not None else "",
        str(action or ""),
        str(resource_type or ""),
        str(resource_id or ""),
        canonical_details(details),
        _created_text(created_at),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def append_audit(conn, substation_id, actor_id, action, resource_type="", resource_id="", details=None) -> int:
    sid = str(substation_id)
    conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("grid-audit:" + sid,))
    prev = conn.execute(
        "SELECT hash FROM audit_log WHERE substation_id = %s ORDER BY id DESC LIMIT 1",
        (sid,),
    ).fetchone()
    prev_hash = prev["hash"] if prev and prev["hash"] else GENESIS
    created_at = datetime.now(timezone.utc)
    clean = details if details is not None else {}
    digest = row_hash(prev_hash, sid, actor_id, action, resource_type, resource_id, clean, created_at)
    row = conn.execute(
        "INSERT INTO audit_log (substation_id, actor_id, action, resource_type, resource_id, details, prev_hash, hash, created_at) "
        "VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s) RETURNING id",
        (sid, actor_id, action, resource_type or "", resource_id or "", json.dumps(clean, default=str), prev_hash, digest, created_at),
    ).fetchone()
    return int(row["id"])


def verify_chain(conn, substation_id) -> dict:
    sid = str(substation_id)
    rows = conn.execute(
        "SELECT id, substation_id, actor_id, action, resource_type, resource_id, details, prev_hash, hash, created_at "
        "FROM audit_log WHERE substation_id = %s ORDER BY id",
        (sid,),
    ).fetchall()
    expected_prev = GENESIS
    checked = 0
    for row in rows:
        stored_prev = row["prev_hash"] or GENESIS
        computed = row_hash(stored_prev, row["substation_id"], row["actor_id"], row["action"], row["resource_type"], row["resource_id"], row["details"], row["created_at"])
        stored_hash = str(row["hash"] or "")
        if stored_prev != expected_prev or not hmac.compare_digest(stored_hash, computed):
            return {"ok": False, "checked": checked, "broken_at": row["id"]}
        expected_prev = row["hash"]
        checked += 1
    return {"ok": True, "checked": checked, "broken_at": None}
