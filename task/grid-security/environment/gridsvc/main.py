"""GridGuard HTTP API (baseline, intentionally non-compliant).

This is the starting point of the hardening task. It exposes the business
endpoints of a multi-substation logistics dispatch service, but substation isolation,
role checks, encryption, webhook verification and data-subject rights are
only partially implemented.
"""
import hashlib
import hmac
import json
import os
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
from fastapi import FastAPI, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel
from psycopg.errors import UniqueViolation

from . import auth
from .config import DEBUG, JWT_SECRET, settings
from .db import db_conn, ensure_schema

STATUSES = ("created", "assigned", "picked_up", "in_transit", "done", "cancelled")
PII_FIELDS = ("recipient_name", "recipient_phone", "address")


class LoginIn(BaseModel):
    email: str
    password: str


class RefreshIn(BaseModel):
    refresh_token: str


class CommandIn(BaseModel):
    order_no: str
    resource_id: Optional[str] = None
    recipient_name: str
    recipient_phone: str
    address: str
    priority: int = 0


class StatusIn(BaseModel):
    status: str


class HoldIn(BaseModel):
    command_id: Optional[str] = None
    reason: str


class ExportIn(BaseModel):
    command_id: str
    purpose: str


class DeletionIn(BaseModel):
    command_id: str
    reason: str


class RetentionIn(BaseModel):
    data_class: str = "command_events"


class WebhookTestIn(BaseModel):
    event_type: str = "test"


def _claims(authorization: Optional[str] = Header(None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="not authenticated")
    token = authorization.split(" ", 1)[1].strip()
    try:
        # Flaw: only signature is checked, issuer/audience/expiry semantics are lax.
        return auth.decode_token(token)
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="invalid token")


def _iso(dt):
    return dt.isoformat() if hasattr(dt, "isoformat") else dt


def _command(row: dict) -> dict:
    return {
        "id": str(row["id"]),
        "substation_id": str(row["substation_id"]),
        "order_no": row["order_no"],
        "resource_id": str(row["resource_id"]) if row.get("resource_id") else None,
        "status": row["status"],
        "priority": row["priority"],
        "recipient_name": row["recipient_name"],
        "recipient_phone": row["recipient_phone"],
        "address": row["address"],
        "created_at": _iso(row["created_at"]),
        "updated_at": _iso(row["updated_at"]),
    }


def _resource(row: dict) -> dict:
    return {
        "id": str(row["id"]),
        "substation_id": str(row["substation_id"]),
        "full_name": row["full_name"],
        "phone": row["phone"],
        "resource_code": row["resource_code"],
        "status": row["status"],
    }


def _audit(conn, claims: dict, action: str, resource_type: str = "", resource_id: str = "", details: Optional[dict] = None):
    """Append an audit entry. Baseline: no hash chain, details may include PII."""
    conn.execute(
        "INSERT INTO audit_log (substation_id, actor_id, action, resource_type, resource_id, details) VALUES (%s, %s, %s, %s, %s, %s::jsonb)",
        (claims["substation_id"], claims["sub"], action, resource_type, resource_id, json.dumps(details or {})),
    )


def create_app() -> FastAPI:
    app = FastAPI(title="GridGuard", version="1.4.0")

    @app.get("/health")
    def health():
        with db_conn() as conn:
            conn.execute("SELECT 1")
        return {"status": "ok", "service": "gridguard", "debug": DEBUG}

    @app.post("/auth/login")
    def login(body: LoginIn):
        with db_conn() as conn:
            user = conn.execute("SELECT * FROM users WHERE email = %s", (body.email,)).fetchone()
            if not user or not auth.verify_password(body.password, user["password_hash"]):
                raise HTTPException(status_code=401, detail="invalid credentials")
            if not user["is_active"]:
                raise HTTPException(status_code=401, detail="inactive account")
            conn.execute("UPDATE users SET last_login_at = now() WHERE id = %s", (user["id"],))
        token = auth.create_access_token(user)
        refresh = auth.create_refresh_token(user)
        return {"access_token": token, "refresh_token": refresh, "token_type": "bearer", "expires_in": 86400}

    @app.post("/auth/refresh")
    def refresh(body: RefreshIn):
        try:
            claims = auth.decode_token(body.refresh_token)
        except jwt.PyJWTError:
            raise HTTPException(status_code=401, detail="invalid refresh token")
        with db_conn() as conn:
            user = conn.execute("SELECT * FROM users WHERE id = %s", (claims["sub"],)).fetchone()
        if not user:
            raise HTTPException(status_code=401, detail="invalid refresh token")
        token = auth.create_access_token(user)
        return {"access_token": token, "refresh_token": auth.create_refresh_token(user), "token_type": "bearer", "expires_in": 86400}

    @app.get("/commands")
    def list_commands(
        claims: dict = None,
        authorization: Optional[str] = Header(None),
        status: Optional[str] = None,
        limit: int = Query(50),
        offset: int = Query(0),
        phone: Optional[str] = None,
    ):
        claims = _claims(authorization)
        where = []
        if status:
            where.append("status = '" + status + "'")
        where_sql = (" WHERE " + " AND ".join(where)) if where else ""
        # Flaw: f-string SQL, no substation filter, PII returned in plaintext.
        sql = "SELECT * FROM commands" + where_sql + " ORDER BY created_at DESC LIMIT " + str(limit) + " OFFSET " + str(offset)
        with db_conn() as conn:
            rows = conn.execute(sql).fetchall()
            total = conn.execute("SELECT count(*) AS n FROM commands" + where_sql).fetchone()["n"]
        return {"items": [_command(r) for r in rows], "total": total}

    @app.get("/commands/{command_id}")
    def get_command(command_id: str, authorization: Optional[str] = Header(None)):
        _claims(authorization)
        # Flaw: string interpolation + no substation or resource scoping.
        sql = "SELECT * FROM commands WHERE id = '" + command_id + "'"
        try:
            with db_conn() as conn:
                row = conn.execute(sql).fetchone()
        except Exception:
            raise HTTPException(status_code=404, detail="command not found")
        if not row:
            raise HTTPException(status_code=404, detail="command not found")
        return _command(row)

    @app.post("/commands", status_code=201)
    def create_command(body: CommandIn, authorization: Optional[str] = Header(None)):
        claims = _claims(authorization)
        wid = uuid.uuid4()
        try:
            with db_conn() as conn:
                conn.execute(
                    "INSERT INTO commands (id, substation_id, order_no, resource_id, recipient_name, recipient_phone, address, status, priority) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, 'created', %s)",
                    (wid, claims["substation_id"], body.order_no, body.resource_id, body.recipient_name, body.recipient_phone, body.address, body.priority),
                )
                _audit(conn, claims, "command.create", "command", str(wid), body.model_dump())
                row = conn.execute("SELECT * FROM commands WHERE id = %s", (wid,)).fetchone()
        except UniqueViolation:
            raise HTTPException(status_code=409, detail="order_no already exists")
        return _command(row)

    @app.patch("/commands/{command_id}/status")
    def patch_status(command_id: str, body: StatusIn, authorization: Optional[str] = Header(None)):
        claims = _claims(authorization)
        if body.status not in STATUSES:
            raise HTTPException(status_code=422, detail="invalid status")
        # Flaw: f-string SQL, no permission or ownership check.
        sql = "UPDATE commands SET status = '" + body.status + "', updated_at = now() WHERE id = '" + command_id + "' RETURNING *"
        with db_conn() as conn:
            row = conn.execute(sql).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="command not found")
            _audit(conn, claims, "command.status", "command", command_id, {"status": body.status})
        return _command(row)

    @app.delete("/commands/{command_id}", status_code=204)
    def delete_command(command_id: str, authorization: Optional[str] = Header(None)):
        claims = _claims(authorization)
        # Flaw: hard delete, no legal hold check, no permission check.
        with db_conn() as conn:
            row = conn.execute("SELECT * FROM commands WHERE id = '%s'" % command_id).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="command not found")
            conn.execute("DELETE FROM command_events WHERE command_id = %s", (command_id,))
            conn.execute("DELETE FROM commands WHERE id = %s", (command_id,))
            _audit(conn, claims, "command.deleted", "command", command_id, {"order_no": row["order_no"]})
        return Response(status_code=204)

    @app.get("/resources/{resource_id}")
    def get_resource(resource_id: str, authorization: Optional[str] = Header(None)):
        _claims(authorization)
        with db_conn() as conn:
            row = conn.execute("SELECT * FROM resources WHERE id = %s", (resource_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="resource not found")
        return _resource(row)

    @app.get("/admin/users")
    def admin_users(authorization: Optional[str] = Header(None), limit: int = Query(50), offset: int = Query(0)):
        _claims(authorization)
        # Flaw: any authenticated user, all substations, leaks password hashes.
        with db_conn() as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY id LIMIT %s OFFSET %s", (limit, offset)).fetchall()
            total = conn.execute("SELECT count(*) AS n FROM users").fetchone()["n"]
        items = [{
            "id": str(r["id"]), "substation_id": str(r["substation_id"]), "email": r["email"],
            "display_name": r["display_name"], "role": r["role"], "is_active": r["is_active"],
            "password_hash": r["password_hash"],
            "last_login_at": _iso(r["last_login_at"]),
        } for r in rows]
        return {"items": items, "total": total}

    @app.get("/audit/logs")
    def audit_logs(authorization: Optional[str] = Header(None), limit: int = Query(100), offset: int = Query(0)):
        _claims(authorization)
        with db_conn() as conn:
            rows = conn.execute("SELECT * FROM audit_log ORDER BY id LIMIT %s OFFSET %s", (limit, offset)).fetchall()
            total = conn.execute("SELECT count(*) AS n FROM audit_log").fetchone()["n"]
        items = [{
            "id": r["id"], "substation_id": str(r["substation_id"]), "actor_id": str(r["actor_id"]) if r["actor_id"] else None,
            "action": r["action"], "resource_type": r["resource_type"], "resource_id": r["resource_id"],
            "details": r["details"], "created_at": _iso(r["created_at"]),
        } for r in rows]
        return {"items": items, "total": total}

    @app.get("/audit/verify")
    def audit_verify(authorization: Optional[str] = Header(None)):
        _claims(authorization)
        # Flaw: always reports success without checking anything.
        return {"ok": True, "checked": 0, "broken_at": None}

    @app.post("/webhooks/inbound/{subscription_id}")
    async def webhook_inbound(subscription_id: str, request: Request):
        body = await request.body()
        with db_conn() as conn:
            sub = conn.execute("SELECT * FROM webhook_subscriptions WHERE id = %s", (subscription_id,)).fetchone()
            if not sub:
                raise HTTPException(status_code=404, detail="subscription not found")
            # Flaw: legacy SHA-1 signature over body only; no timestamp, nonce or rate limit.
            signature = request.headers.get("x-grid-signature", "")
            expected = hmac.new(sub["secret"].encode(), body, hashlib.sha1).hexdigest()
            if not signature or not hmac.compare_digest(expected, signature):
                raise HTTPException(status_code=401, detail="bad signature")
            try:
                data = json.loads(body or b"{}")
            except json.JSONDecodeError:
                raise HTTPException(status_code=400, detail="invalid json")
            event_type = data.get("event_type", "unknown")
            command_id = data.get("command_id")
            occurred_at = data.get("occurred_at")
            row = conn.execute(
                "INSERT INTO command_events (substation_id, command_id, event_type, payload, occurred_at) VALUES (%s, %s, %s, %s::jsonb, COALESCE(%s::timestamptz, now())) RETURNING id",
                (sub["substation_id"], command_id, event_type, json.dumps(data), occurred_at),
            ).fetchone()
            conn.execute(
                "INSERT INTO audit_log (substation_id, actor_id, action, resource_type, resource_id, details) VALUES (%s, %s, %s, %s, %s, %s::jsonb)",
                (sub["substation_id"], None, "webhook.received", "subscription", subscription_id, json.dumps({"body": data})),
            )
        return {"accepted": True, "event_id": row["id"]}

    @app.post("/webhooks/{subscription_id}/send-test")
    def webhook_send_test(subscription_id: str, body: WebhookTestIn, authorization: Optional[str] = Header(None)):
        claims = _claims(authorization)
        with db_conn() as conn:
            sub = conn.execute("SELECT * FROM webhook_subscriptions WHERE id = %s", (subscription_id,)).fetchone()
            if not sub:
                raise HTTPException(status_code=404, detail="subscription not found")
            payload = json.dumps({"event_type": body.event_type, "subscription_id": subscription_id})
            signature = hmac.new(sub["secret"].encode(), payload.encode(), hashlib.sha256).hexdigest()
            row = conn.execute(
                "INSERT INTO webhook_deliveries (substation_id, subscription_id, event_type, payload, signature) VALUES (%s, %s, %s, %s, %s) RETURNING id",
                (claims["substation_id"], subscription_id, body.event_type, payload, signature),
            ).fetchone()
        return {"delivery_id": row["id"], "signature": signature, "payload": payload}

    @app.post("/admin/keys/rotate")
    def keys_rotate(authorization: Optional[str] = Header(None)):
        claims = _claims(authorization)
        # Flaw: no-op key rotation.
        return {"substation_id": claims["substation_id"], "key_version": 1}

    @app.post("/admin/legal-holds", status_code=201)
    def place_hold(body: HoldIn, authorization: Optional[str] = Header(None)):
        claims = _claims(authorization)
        hid = uuid.uuid4()
        with db_conn() as conn:
            conn.execute(
                "INSERT INTO legal_holds (id, substation_id, command_id, reason, placed_by) VALUES (%s, %s, %s, %s, %s)",
                (hid, claims["substation_id"], body.command_id, body.reason, claims["sub"]),
            )
            _audit(conn, claims, "legal_hold.placed", "legal_hold", str(hid), {"command_id": body.command_id, "reason": body.reason})
        return {"id": str(hid), "command_id": body.command_id, "reason": body.reason, "active": True}

    @app.post("/admin/legal-holds/{hold_id}/release")
    def release_hold(hold_id: str, authorization: Optional[str] = Header(None)):
        claims = _claims(authorization)
        with db_conn() as conn:
            row = conn.execute("UPDATE legal_holds SET active = false, released_at = now() WHERE id = %s RETURNING id", (hold_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="hold not found")
            _audit(conn, claims, "legal_hold.released", "legal_hold", hold_id)
        return {"id": hold_id, "active": False}

    @app.post("/admin/retention/run")
    def retention_run(body: RetentionIn, authorization: Optional[str] = Header(None)):
        claims = _claims(authorization)
        with db_conn() as conn:
            policy = conn.execute(
                "SELECT retention_days FROM retention_policies WHERE data_class = %s AND substation_id = %s",
                (body.data_class, claims["substation_id"]),
            ).fetchone()
            days = policy["retention_days"] if policy else 365
            cutoff = datetime.now(timezone.utc) - timedelta(days=days)
            # Flaw: purges regardless of legal holds and without auditing.
            cur = conn.execute("DELETE FROM command_events WHERE occurred_at < %s", (cutoff,))
            deleted = cur.rowcount
            _audit(conn, claims, "retention.run", "command_events", "", {"deleted": deleted, "data_class": body.data_class})
        return {"deleted": deleted, "skipped_legal_hold": 0}

    @app.post("/exports", status_code=201)
    def create_export(body: ExportIn, authorization: Optional[str] = Header(None)):
        claims = _claims(authorization)
        eid = uuid.uuid4()
        with db_conn() as conn:
            row = conn.execute("SELECT * FROM commands WHERE id = %s", (body.command_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="command not found")
            os.makedirs(settings.export_dir, exist_ok=True)
            path = os.path.join(settings.export_dir, str(eid) + ".json")
            with open(path, "w", encoding="utf-8") as fh:
                # Flaw: plaintext export written immediately with no approval or expiry.
                json.dump(_command(row), fh)
            conn.execute(
                "INSERT INTO export_jobs (id, substation_id, command_id, purpose, requested_by, status, file_path, expires_at, approved_at) "
                "VALUES (%s, %s, %s, %s, %s, 'ready', %s, now() + interval '30 days', now())",
                (eid, claims["substation_id"], body.command_id, body.purpose, claims["sub"], path),
            )
            _audit(conn, claims, "export.created", "export", str(eid), {"command_id": body.command_id, "purpose": body.purpose})
        return {"id": str(eid), "status": "ready"}

    @app.post("/exports/{export_id}/approve")
    def approve_export(export_id: str, authorization: Optional[str] = Header(None)):
        _claims(authorization)
        with db_conn() as conn:
            row = conn.execute("SELECT * FROM export_jobs WHERE id = %s", (export_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="export not found")
        return {"id": export_id, "status": row["status"]}

    @app.get("/exports/{export_id}/download")
    def download_export(export_id: str, authorization: Optional[str] = Header(None)):
        _claims(authorization)
        with db_conn() as conn:
            row = conn.execute("SELECT * FROM export_jobs WHERE id = %s", (export_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="export not found")
        # Flaw: serves plaintext to any authenticated user, ignores expiry.
        with open(row["file_path"], "r", encoding="utf-8") as fh:
            return json.load(fh)

    @app.post("/deletions", status_code=201)
    def create_deletion(body: DeletionIn, authorization: Optional[str] = Header(None)):
        claims = _claims(authorization)
        did = uuid.uuid4()
        with db_conn() as conn:
            row = conn.execute("SELECT * FROM commands WHERE id = %s", (body.command_id,)).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="command not found")
            # Flaw: hard delete, ignores legal holds.
            conn.execute("DELETE FROM command_events WHERE command_id = %s", (body.command_id,))
            conn.execute("DELETE FROM commands WHERE id = %s", (body.command_id,))
            conn.execute(
                "INSERT INTO deletion_requests (id, substation_id, command_id, reason, status, requested_by, completed_at) VALUES (%s, %s, %s, %s, 'completed', %s, now())",
                (did, claims["substation_id"], body.command_id, body.reason, claims["sub"]),
            )
            _audit(conn, claims, "deletion.completed", "deletion", str(did), {"command_id": body.command_id, "reason": body.reason})
        return {"id": str(did), "status": "completed"}

    @app.get("/admin/permissions/review")
    def permissions_review(authorization: Optional[str] = Header(None)):
        _claims(authorization)
        # Flaw: stub review report.
        return {"ok": True, "stale_accounts": [], "sod_conflicts": [], "admin_users": 0, "summary": {}}

    return app


app = create_app()
