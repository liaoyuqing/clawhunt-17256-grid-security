"""Deterministic synthetic dataset for GridGuard.

All values are synthetic and generated locally: no real people, addresses,
phone numbers, credentials or production records are involved.

Dataset per substation (50 substations):
  60 users, 4 resources, 1600 commands, 100000 metering points
Totals: 50 substations / 3000 users / 200 resources / 80000 commands / 5000000 metering points.

PII columns, webhook secrets and blind indexes are produced with the
substation data-encryption keys created during seeding.
"""
import json
import os
import time
import uuid
from datetime import datetime, timedelta, timezone

from psycopg.types.json import Jsonb

from . import auth, crypto
from .db import db_conn, reset_schema

SUBSTATION_COUNT = 50
USERS_PER_SUBSTATION = 60
RESOURCES_PER_SUBSTATION = 4
COMMANDS_PER_SUBSTATION = 1600
METERING_POINTS_PER_SUBSTATION = 100000
METERING_POINTS_TOTAL = 5000000

DEMO_PASSWORD = "Demo#Passw0rd!"  # scan:allow-synthetic-demo-credential
WEBHOOK_TEMPLATE = "synthetic-webhook-secret-{t:02d}-{k}"
STALE_VIEWERS = 5
COMMAND_STATUSES = ("created", "assigned", "picked_up", "in_transit", "done", "cancelled")
HAS_SUBSTATION_KEYS = True


def _uuid(name: str) -> uuid.UUID:
    return uuid.uuid5(uuid.NAMESPACE_URL, "gridguard-17256:" + name)


def substation_uuid(t: int) -> uuid.UUID:
    return _uuid(f"substation:{t:02d}")


def substation_name(t: int) -> str:
    return f"Substation {t:02d}"


def user_uuid(t: int, key: str) -> uuid.UUID:
    return _uuid(f"user:{t:02d}:{key}")


def resource_uuid(t: int, k: int) -> uuid.UUID:
    return _uuid(f"resource:{t:02d}:{k:03d}")


def command_uuid(t: int, i: int) -> uuid.UUID:
    return _uuid(f"command:{t:02d}:{i:04d}")


def sub_uuid(t: int, k: int) -> uuid.UUID:
    return _uuid(f"sub:{t:02d}:{k}")


def command_order_no(t: int, i: int) -> str:
    return f"WB-{t:02d}-{i:04d}"


def resource_license(t: int, k: int) -> str:
    return f"RSC-{t:02d}-{k:03d}"


def resource_full_name(t: int, k: int) -> str:
    return f"Resource {t:02d}-{k:03d}"


def resource_phone(t: int, k: int) -> str:
    return f"139{t:02d}{k:04d}00"


def recipient_name(t: int, i: int) -> str:
    return f"Recipient {t:02d}-{i:04d}"


def recipient_phone(t: int, i: int) -> str:
    return f"158{t:02d}{i:04d}00"


def recipient_address(t: int, i: int) -> str:
    return f"{t:02d} Synthetic Avenue {i % 97 + 1}, Test District, Zone {i % 7 + 1}"


def webhook_secret(t: int, k: int) -> str:
    return WEBHOOK_TEMPLATE.format(t=t, k=k)


def subscription_url(t: int, k: int) -> str:
    return f"https://hooks.example.test/substation-{t:02d}/sub-{k}"


def user_email(t: int, key: str) -> str:
    return f"{key}@t{t:02d}.example.test"


def _user_specs(t: int):
    """Return (key, role, display_name, resource_index_or_None, last_login_days_ago)."""
    specs = []
    specs.append(("admin", "admin", f"Substation {t:02d} Admin", None, 1))
    for i in (1, 2):
        specs.append((f"manager{i}", "operator_admin", f"Manager {i} Substation {t:02d}", None, 1))
    for i in range(1, 11):
        specs.append((f"disp{i:02d}", "operator", f"Operator {i:02d} Substation {t:02d}", None, 1))
    specs.append(("resource01", "resource", f"Resource User 1 Substation {t:02d}", 1, 1))
    specs.append(("resource02", "resource", f"Resource User 2 Substation {t:02d}", 2, 1))
    specs.append(("auditor", "auditor", f"Auditor Substation {t:02d}", None, 1))
    specs.append(("dpo", "dpo", f"DPO Substation {t:02d}", None, 1))
    specs.append(("lead", "compliance_lead", f"Compliance Lead Substation {t:02d}", None, 1))
    for i in range(1, 43):
        days = 200 if i <= STALE_VIEWERS else 1
        specs.append((f"viewer{i:02d}", "viewer", f"Viewer {i:02d} Substation {t:02d}", None, days))
    assert len(specs) == USERS_PER_SUBSTATION, len(specs)
    return specs


def _encrypt_with(dek: bytes, substation_id: str, version: int, field: str, plaintext: str) -> str:
    """Encrypt a field using a pre-unwrapped DEK (avoids per-row DB lookups)."""
    import base64

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = os.urandom(12)
    aad = crypto._field_aad(substation_id, field, version)
    ciphertext = AESGCM(dek).encrypt(nonce, str(plaintext).encode("utf-8"), aad)
    return "enc:v" + str(version) + ":" + base64.b64encode(nonce + ciphertext).decode("ascii")


def _build_rows(now: datetime):
    substations = []
    users = []
    resources = []
    commands = []
    events = []
    subs = []
    policies = []
    keys = []

    password_hash = auth.hash_password(DEMO_PASSWORD)

    for t in range(1, SUBSTATION_COUNT + 1):
        tid = substation_uuid(t)
        sid = str(tid)
        substations.append((tid, substation_name(t), "active", now - timedelta(days=365)))

        version = 1
        dek = crypto.derive_dek(sid, version)
        keys.append((tid, version, crypto.wrap_dek(sid, dek, version), True, now - timedelta(days=300)))

        for (key, role, display, drv_idx, days_ago) in _user_specs(t):
            users.append((
                user_uuid(t, key), tid, user_email(t, key), display, role,
                password_hash, True,
                resource_uuid(t, drv_idx) if drv_idx else None,
                now - timedelta(days=days_ago),
                now - timedelta(days=300),
            ))

        for k in range(1, RESOURCES_PER_SUBSTATION + 1):
            phone = resource_phone(t, k)
            resources.append((
                resource_uuid(t, k), tid,
                _encrypt_with(dek, sid, version, "full_name", resource_full_name(t, k)),
                _encrypt_with(dek, sid, version, "phone", phone),
                crypto.blind_index(sid, phone), resource_license(t, k), "active", now - timedelta(days=250),
            ))

        base_time = now - timedelta(days=30)
        for i in range(COMMANDS_PER_SUBSTATION):
            dk = (i % RESOURCES_PER_SUBSTATION) + 1
            created = base_time + timedelta(minutes=i * 20)
            phone = recipient_phone(t, i)
            commands.append((
                command_uuid(t, i), tid, command_order_no(t, i), resource_uuid(t, dk),
                _encrypt_with(dek, sid, version, "recipient_name", recipient_name(t, i)),
                _encrypt_with(dek, sid, version, "recipient_phone", phone),
                crypto.blind_index(sid, phone),
                _encrypt_with(dek, sid, version, "address", recipient_address(t, i)),
                COMMAND_STATUSES[i % len(COMMAND_STATUSES)],
                i % 4, created, created,
            ))

        for i in range(50):
            occurred = base_time + timedelta(minutes=i * 20)
            events.append((
                tid, command_uuid(t, i), "created",
                Jsonb({"order_no": command_order_no(t, i), "source": "seed"}),
                occurred, occurred,
            ))
        old = now - timedelta(days=800)
        for i in range(5):
            events.append((
                tid, command_uuid(t, i), "archived_snapshot",
                Jsonb({"order_no": command_order_no(t, i), "source": "seed-old"}),
                old, old,
            ))

        for k in (0, 1):
            subs.append((
                sub_uuid(t, k), tid, subscription_url(t, k),
                _encrypt_with(dek, sid, version, "secret", webhook_secret(t, k)),
                k == 0, now - timedelta(days=200),
            ))

        policies.append(("command_events", tid, 730))

    return substations, keys, users, resources, commands, events, subs, policies


def _copy(conn, sql: str, rows) -> None:
    with conn.cursor() as cur:
        with cur.copy(sql) as copy:
            for row in rows:
                copy.write_row(row)


def _seed(conn) -> None:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    substations, keys, users, resources, commands, events, subs, policies = _build_rows(now)

    _copy(conn, "COPY substations (id, name, status, created_at) FROM STDIN", substations)
    _copy(conn, "COPY substation_keys (substation_id, key_version, wrapped_dek, active, created_at) FROM STDIN", keys)
    _copy(conn, "COPY users (id, substation_id, email, display_name, role, password_hash, is_active, resource_id, last_login_at, created_at) FROM STDIN", users)
    _copy(conn, "COPY resources (id, substation_id, full_name, phone, phone_bidx, resource_code, status, created_at) FROM STDIN", resources)
    _copy(conn, """
        COPY commands (id, substation_id, order_no, resource_id, recipient_name, recipient_phone,
                       recipient_phone_bidx, address, status, priority, created_at, updated_at)
        FROM STDIN
    """, commands)
    _copy(conn, "COPY command_events (substation_id, command_id, event_type, payload, occurred_at, created_at) FROM STDIN", events)
    _copy(conn, "COPY webhook_subscriptions (id, substation_id, url, secret, active, created_at) FROM STDIN", subs)
    _copy(conn, "COPY retention_policies (data_class, substation_id, retention_days) FROM STDIN", policies)
    _seed_metering_points(conn)


def _seed_metering_points(conn) -> None:
    """Create METERING_POINTS_TOTAL synthetic metering points in one set-based insert.

    Each substation gets METERING_POINTS_PER_SUBSTATION points named
    MP-<NN>-<iiiiii>; no real meter identifiers or readings are involved.
    """
    conn.execute(
        """
        INSERT INTO metering_points (substation_id, meter_no)
        SELECT s.substation_id,
               'MP-' || lpad(s.nn::text, 2, '0') || '-' || lpad(g::text, 6, '0')
        FROM (
            SELECT id AS substation_id, row_number() OVER (ORDER BY name) AS nn
            FROM substations
        ) s
        CROSS JOIN generate_series(1, %s) AS g
        """,
        (METERING_POINTS_PER_SUBSTATION,),
    )


def reset_and_seed() -> dict:
    """Drop the schema, recreate it and load the deterministic dataset."""
    started = time.time()
    reset_schema()
    with db_conn() as conn:
        _seed(conn)
        summary = {}
        count_sql = {
            "substations": "SELECT count(*) AS n FROM substations",
            "users": "SELECT count(*) AS n FROM users",
            "resources": "SELECT count(*) AS n FROM resources",
            "commands": "SELECT count(*) AS n FROM commands",
            "command_events": "SELECT count(*) AS n FROM command_events",
            "webhook_subscriptions": "SELECT count(*) AS n FROM webhook_subscriptions",
            "retention_policies": "SELECT count(*) AS n FROM retention_policies",
            "substation_keys": "SELECT count(*) AS n FROM substation_keys",
            "metering_points": "SELECT count(*) AS n FROM metering_points",
        }
        for table, sql in count_sql.items():
            summary[table] = conn.execute(sql).fetchone()["n"]
    summary["elapsed_seconds"] = round(time.time() - started, 2)
    print(json.dumps({"event": "seed.done", **summary}), flush=True)
    return summary


if __name__ == "__main__":
    reset_and_seed()