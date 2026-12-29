"""Tamper-evident audit trail: per-substation SHA-256 hash chain.

Each row's hash covers the previous row's hash, the substation, actor, action,
resource, redacted details and the UTC timestamp (microsecond precision).
Rows are append-only at the database level (see db.ensure_schema trigger).
"""
import hashlib
import json
from datetime import datetime, timezone

import psycopg


def _utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _canonical_details(details) -> str:
    return json.dumps(details or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def compute_hash(prev_hash: str, substation_id: str, actor_id, action: str, resource_type: str, resource_id: str, details, created_at: datetime) -> str:
    payload = "|".join([
        prev_hash,
        str(substation_id),
        str(actor_id) if actor_id else "",
        action,
        resource_type or "",
        resource_id or "",
        _canonical_details(details),
        _utc_iso(created_at),
    ])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def write_audit(conn, substation_id: str, actor_id, action: str, resource_type: str = "", resource_id: str = "", details=None) -> int:
    """Append one audit row inside the caller's transaction.

    A transaction-scoped advisory lock per substation serialises chain extension.
    Callers must pass only redacted details (ids, flags, counters).
    """
    substation_id = str(substation_id)
    conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("audit:" + substation_id,))
    last = conn.execute(
        "SELECT hash FROM audit_log WHERE substation_id = %s ORDER BY id DESC LIMIT 1",
        (substation_id,),
    ).fetchone()
    prev_hash = last["hash"] if last and last["hash"] else "GENESIS"
    created_at = datetime.now(timezone.utc)
    details = details or {}
    digest = compute_hash(prev_hash, substation_id, actor_id, action, resource_type, resource_id, details, created_at)
    row = conn.execute(
        "INSERT INTO audit_log (substation_id, actor_id, action, resource_type, resource_id, details, prev_hash, hash, created_at) "
        "VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s) RETURNING id",
        (substation_id, actor_id, action, resource_type, resource_id, _canonical_details(details), prev_hash, digest, created_at),
    ).fetchone()
    return int(row["id"])


def verify_chain(conn, substation_id: str) -> dict:
    substation_id = str(substation_id)
    rows = conn.execute(
        "SELECT id, substation_id, actor_id, action, resource_type, resource_id, details, prev_hash, hash, created_at "
        "FROM audit_log WHERE substation_id = %s ORDER BY id ASC",
        (substation_id,),
    ).fetchall()
    expected_prev = "GENESIS"
    checked = 0
    for r in rows:
        if r["prev_hash"] != expected_prev:
            return {"ok": False, "checked": checked, "broken_at": r["id"]}
        recomputed = compute_hash(
            r["prev_hash"], str(r["substation_id"]), r["actor_id"], r["action"],
            r["resource_type"], r["resource_id"], r["details"], r["created_at"],
        )
        if recomputed != r["hash"]:
            return {"ok": False, "checked": checked, "broken_at": r["id"]}
        expected_prev = r["hash"]
        checked += 1
    return {"ok": True, "checked": checked, "broken_at": None}
