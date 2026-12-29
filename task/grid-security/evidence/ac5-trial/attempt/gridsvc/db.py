"""PostgreSQL schema management and connection helpers."""
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row

from .config import settings

DDL = [
    """
    CREATE TABLE IF NOT EXISTS substations (
        id uuid PRIMARY KEY,
        name text NOT NULL,
        status text NOT NULL DEFAULT 'active',
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS users (
        id uuid PRIMARY KEY,
        substation_id uuid NOT NULL REFERENCES substations(id),
        email text NOT NULL UNIQUE,
        display_name text NOT NULL,
        role text NOT NULL,
        password_hash text NOT NULL,
        is_active boolean NOT NULL DEFAULT true,
        resource_id uuid,
        last_login_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS resources (
        id uuid PRIMARY KEY,
        substation_id uuid NOT NULL REFERENCES substations(id),
        full_name text NOT NULL,
        phone text NOT NULL,
        phone_bidx text,
        resource_code text NOT NULL,
        status text NOT NULL DEFAULT 'active',
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (substation_id, resource_code)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS commands (
        id uuid PRIMARY KEY,
        substation_id uuid NOT NULL REFERENCES substations(id),
        order_no text NOT NULL,
        resource_id uuid,
        recipient_name text NOT NULL,
        recipient_phone text NOT NULL,
        recipient_phone_bidx text,
        address text NOT NULL,
        status text NOT NULL DEFAULT 'created',
        priority integer NOT NULL DEFAULT 0,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (substation_id, order_no)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS metering_points (
        id bigserial PRIMARY KEY,
        substation_id uuid NOT NULL REFERENCES substations(id),
        meter_no text NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS command_events (
        id bigserial PRIMARY KEY,
        substation_id uuid NOT NULL,
        command_id uuid,
        event_type text NOT NULL,
        payload jsonb NOT NULL DEFAULT '{}'::jsonb,
        occurred_at timestamptz NOT NULL DEFAULT now(),
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS webhook_subscriptions (
        id uuid PRIMARY KEY,
        substation_id uuid NOT NULL REFERENCES substations(id),
        url text NOT NULL,
        secret text NOT NULL,
        active boolean NOT NULL DEFAULT true,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS webhook_deliveries (
        id bigserial PRIMARY KEY,
        substation_id uuid NOT NULL,
        subscription_id uuid NOT NULL,
        event_type text NOT NULL,
        payload text NOT NULL,
        signature text NOT NULL,
        nonce text,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        id bigserial PRIMARY KEY,
        substation_id uuid NOT NULL,
        actor_id uuid,
        action text NOT NULL,
        resource_type text NOT NULL DEFAULT '',
        resource_id text NOT NULL DEFAULT '',
        details jsonb NOT NULL DEFAULT '{}'::jsonb,
        prev_hash text,
        hash text,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS refresh_tokens (
        id uuid PRIMARY KEY,
        user_id uuid NOT NULL,
        substation_id uuid NOT NULL,
        family_id uuid NOT NULL,
        token_hash text NOT NULL,
        expires_at timestamptz NOT NULL,
        revoked boolean NOT NULL DEFAULT false,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS substation_keys (
        substation_id uuid NOT NULL,
        key_version integer NOT NULL,
        wrapped_dek text NOT NULL,
        active boolean NOT NULL DEFAULT true,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (substation_id, key_version)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS legal_holds (
        id uuid PRIMARY KEY,
        substation_id uuid NOT NULL,
        command_id uuid,
        reason text NOT NULL,
        placed_by uuid,
        active boolean NOT NULL DEFAULT true,
        created_at timestamptz NOT NULL DEFAULT now(),
        released_at timestamptz
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS retention_policies (
        data_class text NOT NULL,
        substation_id uuid NOT NULL,
        retention_days integer NOT NULL,
        updated_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (data_class, substation_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS deletion_requests (
        id uuid PRIMARY KEY,
        substation_id uuid NOT NULL,
        command_id uuid,
        reason text NOT NULL,
        status text NOT NULL,
        requested_by uuid,
        created_at timestamptz NOT NULL DEFAULT now(),
        completed_at timestamptz
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS export_jobs (
        id uuid PRIMARY KEY,
        substation_id uuid NOT NULL,
        command_id uuid NOT NULL,
        purpose text NOT NULL,
        requested_by uuid NOT NULL,
        approved_by uuid,
        status text NOT NULL,
        file_path text,
        expires_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now(),
        approved_at timestamptz,
        requested_device text,
        approved_device text
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_commands_substation_created ON commands (substation_id, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_commands_substation_phone ON commands (substation_id, recipient_phone_bidx)",
    "CREATE INDEX IF NOT EXISTS idx_commands_substation_resource ON commands (substation_id, resource_id)",
    "CREATE INDEX IF NOT EXISTS idx_resources_substation ON resources (substation_id)",
    "CREATE INDEX IF NOT EXISTS idx_events_command ON command_events (command_id, occurred_at)",
    "CREATE INDEX IF NOT EXISTS idx_audit_substation ON audit_log (substation_id, id)",
    "CREATE INDEX IF NOT EXISTS idx_refresh_hash ON refresh_tokens (token_hash)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_refresh_hash_unique ON refresh_tokens (token_hash)",
]

TRIGGERS = [
    "DROP TRIGGER IF EXISTS audit_log_immutable_row ON audit_log",
    "DROP TRIGGER IF EXISTS audit_log_immutable_truncate ON audit_log",
    """
    CREATE OR REPLACE FUNCTION audit_log_immutable() RETURNS trigger AS $$
    BEGIN
        RAISE EXCEPTION 'audit_log is append-only';
    END;
    $$ LANGUAGE plpgsql
    """,
    "CREATE TRIGGER audit_log_immutable_row BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_log_immutable()",
    "CREATE TRIGGER audit_log_immutable_truncate BEFORE TRUNCATE ON audit_log FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable()",
]


def connect():
    """Return a new dict-row connection (autocommit off)."""
    return psycopg.connect(settings.database_url, row_factory=dict_row)


@contextmanager
def db_conn():
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@contextmanager
def db_autocommit():
    conn = psycopg.connect(settings.database_url, row_factory=dict_row, autocommit=True)
    try:
        yield conn
    finally:
        conn.close()


def ensure_schema() -> None:
    """Create tables, indexes and audit triggers if they are missing."""
    with db_autocommit() as conn:
        for stmt in DDL:
            conn.execute(stmt)
        for stmt in TRIGGERS:
            conn.execute(stmt)


def reset_schema() -> None:
    """Drop everything and recreate an empty schema."""
    with db_autocommit() as conn:
        conn.execute("DROP SCHEMA IF EXISTS public CASCADE")
        conn.execute("CREATE SCHEMA public")
    ensure_schema()
