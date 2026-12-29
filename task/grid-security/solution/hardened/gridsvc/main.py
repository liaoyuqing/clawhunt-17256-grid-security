"""GridGuard HTTP API (hardened reference solution).

Security controls implemented:
  R1  substation isolation, RBAC from DB role, short-lived JWT, refresh rotation
      with family revocation on reuse.
  R2  per-substation envelope encryption (AES-256-GCM), keyed blind index for
      phone lookup, masking by default, PII never written to audit rows.
  R3  webhook HMAC-SHA256 over timestamp.nonce.body, +-300s replay window,
      Redis nonce cache, per-subscription rate limit, chained append-only audit.
  R4  legal holds, retention with hold exemptions, four-eyes export with
      expiry, crypto-shredding deletion, permission review report.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

import jwt
import redis
from fastapi import FastAPI, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel
from psycopg.errors import UniqueViolation

from . import audit, auth, crypto, rbac
from .config import settings
from .db import db_conn, ensure_schema

STATUSES = ("created", "assigned", "picked_up", "in_transit", "done", "cancelled")
PHONE_RE = re.compile(r"^1[3-9]\d{9}$")
PII_KEY_RE = re.compile(r"(phone|name|address|email)", re.IGNORECASE)

_REDIS_CLIENT = None


def _redis() -> redis.Redis:
    global _REDIS_CLIENT
    if _REDIS_CLIENT is None:
        _REDIS_CLIENT = redis.Redis.from_url(settings.redis_url, decode_responses=True, socket_timeout=3)
    return _REDIS_CLIENT


def _sign(secret: str, timestamp: str, nonce: str, body: bytes) -> str:
    message = timestamp.encode("utf-8") + b"." + nonce.encode("utf-8") + b"." + body
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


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


def _parse_uuid(value: str):
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        return None


def _current_user(authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="not authenticated")
    token = authorization.split(" ", 1)[1].strip()
    try:
        claims = auth.decode_access_token(token)
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="invalid token")
    user_id = _parse_uuid(claims.get("sub"))
    if user_id is None:
        raise HTTPException(status_code=401, detail="invalid token subject")
    with db_conn() as conn:
        user = conn.execute(
            "SELECT id, substation_id, email, display_name, role, is_active, resource_id FROM users WHERE id = %s",
            (user_id,),
        ).fetchone()
    if not user or not user["is_active"]:
        raise HTTPException(status_code=401, detail="account unavailable")
    return user


def _require(user: dict, permission: str) -> None:
    if permission not in rbac.permissions_for(user["role"]):
        raise HTTPException(status_code=403, detail="permission denied: " + permission)


def _has_active_hold(conn, substation_id, command_id) -> bool:
    row = conn.execute(
        "SELECT 1 AS x FROM legal_holds WHERE substation_id = %s AND active AND (command_id = %s OR command_id IS NULL) LIMIT 1",
        (substation_id, command_id),
    ).fetchone()
    return row is not None


def _iso(dt):
    return dt.isoformat() if hasattr(dt, "isoformat") else dt


def _redact_mapping(obj):
    if isinstance(obj, dict):
        return {
            str(k): ("[redacted]" if PII_KEY_RE.search(str(k)) else _redact_mapping(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_redact_mapping(v) for v in obj]
    return obj


def _command(conn, row: dict, reveal: bool) -> dict:
    substation = str(row["substation_id"])
    if row["status"] == "erased":
        name = phone = addr = "erased"
    else:
        name = crypto.reveal_value(conn, substation, "recipient_name", row["recipient_name"], reveal)
        phone = crypto.reveal_value(conn, substation, "recipient_phone", row["recipient_phone"], reveal)
        addr = crypto.reveal_value(conn, substation, "address", row["address"], reveal)
    return {
        "id": str(row["id"]),
        "substation_id": substation,
        "order_no": row["order_no"],
        "resource_id": str(row["resource_id"]) if row.get("resource_id") else None,
        "status": row["status"],
        "priority": row["priority"],
        "recipient_name": name,
        "recipient_phone": phone,
        "address": addr,
        "created_at": _iso(row["created_at"]),
        "updated_at": _iso(row["updated_at"]),
    }


def _resource(conn, row: dict, reveal: bool) -> dict:
    substation = str(row["substation_id"])
    return {
        "id": str(row["id"]),
        "substation_id": substation,
        "full_name": crypto.reveal_value(conn, substation, "full_name", row["full_name"], reveal),
        "phone": crypto.reveal_value(conn, substation, "phone", row["phone"], reveal),
        "resource_code": row["resource_code"],
        "status": row["status"],
    }


def _current_user_reveal(user: dict) -> bool:
    return "pii:read" in rbac.permissions_for(user["role"])


def create_app() -> FastAPI:
    ensure_schema()
    app = FastAPI(title="GridGuard", version="2.0.0")

    @app.get("/health")
    def health():
        with db_conn() as conn:
            conn.execute("SELECT 1")
        _redis().ping()
        return {"status": "ok", "service": "gridguard"}

    # ------------------------------------------------------------------ auth
    @app.post("/auth/login")
    def login(body: LoginIn):
        with db_conn() as conn:
            user = conn.execute("SELECT * FROM users WHERE email = %s", (body.email,)).fetchone()
            if not user or not auth.verify_password(body.password, user["password_hash"]) or not user["is_active"]:
                raise HTTPException(status_code=401, detail="invalid credentials")
            conn.execute("UPDATE users SET last_login_at = now() WHERE id = %s", (user["id"],))
            refresh = auth.issue_refresh_token(conn, user)
            audit.write_audit(conn, user["substation_id"], user["id"], "auth.login", "user", str(user["id"]), {"method": "password"})
        access = auth.create_access_token(user)
        return {
            "access_token": access,
            "refresh_token": refresh,
            "token_type": "bearer",
            "expires_in": settings.access_ttl_seconds,
        }

    @app.post("/auth/refresh")
    def refresh(body: RefreshIn):
        with db_conn() as conn:
            result = auth.rotate_refresh_token(conn, body.refresh_token)
            if result is None:
                conn.commit()  # persist family revocation before answering
                raise HTTPException(status_code=401, detail="invalid refresh token")
            user = result["user"]
            audit.write_audit(conn, user["substation_id"], user["id"], "auth.refresh", "user", str(user["id"]), {})
            access = auth.create_access_token(user)
            new_refresh = result["refresh_token"]
        return {
            "access_token": access,
            "refresh_token": new_refresh,
            "token_type": "bearer",
            "expires_in": settings.access_ttl_seconds,
        }

    # -------------------------------------------------------------- commands
    @app.get("/commands")
    def list_commands(
        authorization: Optional[str] = Header(None),
        status: Optional[str] = None,
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        phone: Optional[str] = None,
    ):
        user = _current_user(authorization)
        _require(user, "command:read")
        reveal = _current_user_reveal(user)
        substation_id = user["substation_id"]
        conditions = ["substation_id = %s"]
        params = [substation_id]
        if status:
            conditions.append("status = %s")
            params.append(status)
        if user["role"] == "resource":
            conditions.append("resource_id = %s")
            params.append(user["resource_id"])
        with db_conn() as conn:
            if phone:
                conditions.append("recipient_phone_bidx = %s")
                params.append(crypto.blind_index(conn, substation_id, phone))
            where_sql = " WHERE " + " AND ".join(conditions)
            rows = conn.execute(
                "SELECT * FROM commands" + where_sql + " ORDER BY created_at DESC, id DESC LIMIT %s OFFSET %s",
                params + [limit, offset],
            ).fetchall()
            total = conn.execute("SELECT count(*) AS n FROM commands" + where_sql, params).fetchone()["n"]
            items = [_command(conn, r, reveal) for r in rows]
        return {"items": items, "total": total}

    @app.get("/commands/{command_id}")
    def get_command(command_id: str, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "command:read")
        wid = _parse_uuid(command_id)
        if wid is None:
            raise HTTPException(status_code=404, detail="command not found")
        reveal = _current_user_reveal(user)
        with db_conn() as conn:
            row = conn.execute(
                "SELECT * FROM commands WHERE id = %s AND substation_id = %s",
                (wid, user["substation_id"]),
            ).fetchone()
            if not row or row["status"] == "erased":
                raise HTTPException(status_code=404, detail="command not found")
            if user["role"] == "resource" and str(row["resource_id"]) != str(user["resource_id"]):
                raise HTTPException(status_code=404, detail="command not found")
            return _command(conn, row, reveal)

    @app.post("/commands", status_code=201)
    def create_command(body: CommandIn, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "command:write")
        substation_id = user["substation_id"]
        if not PHONE_RE.match(body.recipient_phone):
            raise HTTPException(status_code=422, detail="recipient_phone must be an 11-digit mobile number")
        if len(body.order_no.strip()) < 3 or len(body.address.strip()) < 5 or len(body.recipient_name.strip()) < 1:
            raise HTTPException(status_code=422, detail="invalid command payload")
        reveal = _current_user_reveal(user)
        with db_conn() as conn:
            resource_id = None
            if body.resource_id:
                resource_id = _parse_uuid(body.resource_id)
                if resource_id is None:
                    raise HTTPException(status_code=404, detail="resource not found")
                drv = conn.execute(
                    "SELECT id FROM resources WHERE id = %s AND substation_id = %s",
                    (resource_id, substation_id),
                ).fetchone()
                if not drv:
                    raise HTTPException(status_code=404, detail="resource not found")
            wid = uuid.uuid4()
            name_token = crypto.encrypt_active(conn, substation_id, "recipient_name", body.recipient_name)
            phone_token = crypto.encrypt_active(conn, substation_id, "recipient_phone", body.recipient_phone)
            addr_token = crypto.encrypt_active(conn, substation_id, "address", body.address)
            bidx = crypto.blind_index(conn, substation_id, body.recipient_phone)
            try:
                conn.execute(
                    "INSERT INTO commands (id, substation_id, order_no, resource_id, recipient_name, recipient_phone, recipient_phone_bidx, address, status, priority) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'created', %s)",
                    (wid, substation_id, body.order_no.strip(), resource_id, name_token, phone_token, bidx, addr_token, body.priority),
                )
            except UniqueViolation:
                raise HTTPException(status_code=409, detail="order_no already exists")
            audit.write_audit(
                conn, substation_id, user["id"], "command.create", "command", str(wid),
                {"order_no": body.order_no.strip(), "resource_id": str(resource_id) if resource_id else None},
            )
            row = conn.execute("SELECT * FROM commands WHERE id = %s", (wid,)).fetchone()
            return _command(conn, row, reveal)

    @app.patch("/commands/{command_id}/status")
    def patch_status(command_id: str, body: StatusIn, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "command:status")
        if body.status not in STATUSES:
            raise HTTPException(status_code=422, detail="invalid status")
        wid = _parse_uuid(command_id)
        if wid is None:
            raise HTTPException(status_code=404, detail="command not found")
        with db_conn() as conn:
            row = conn.execute(
                "SELECT * FROM commands WHERE id = %s AND substation_id = %s",
                (wid, user["substation_id"]),
            ).fetchone()
            if not row or row["status"] == "erased":
                raise HTTPException(status_code=404, detail="command not found")
            if user["role"] == "resource" and str(row["resource_id"]) != str(user["resource_id"]):
                raise HTTPException(status_code=404, detail="command not found")
            previous = row["status"]
            updated = conn.execute(
                "UPDATE commands SET status = %s, updated_at = now() WHERE id = %s RETURNING updated_at",
                (body.status, wid),
            ).fetchone()
            audit.write_audit(
                conn, user["substation_id"], user["id"], "command.status", "command", str(wid),
                {"from": previous, "to": body.status},
            )
        return {"id": str(wid), "status": body.status, "updated_at": _iso(updated["updated_at"])}

    def _erase_command(conn, substation_id, wid, actor_id, action: str, resource_id: str, details: dict) -> None:
        conn.execute(
            "UPDATE commands SET recipient_name = 'erased', recipient_phone = 'erased', "
            "recipient_phone_bidx = NULL, address = 'erased', status = 'erased', updated_at = now() WHERE id = %s",
            (wid,),
        )
        jobs = conn.execute(
            "SELECT id, file_path FROM export_jobs WHERE substation_id = %s AND command_id = %s",
            (substation_id, wid),
        ).fetchall()
        for job in jobs:
            if job["file_path"] and os.path.exists(job["file_path"]):
                try:
                    os.remove(job["file_path"])
                except OSError:
                    pass
            conn.execute("UPDATE export_jobs SET status = 'revoked', file_path = NULL WHERE id = %s", (job["id"],))
        conn.execute(
            "UPDATE command_events SET payload = payload - 'recipient_phone' - 'recipient_name' - 'address' WHERE command_id = %s",
            (wid,),
        )
        audit.write_audit(conn, substation_id, actor_id, action, "command", resource_id, details)

    @app.delete("/commands/{command_id}", status_code=204)
    def delete_command(command_id: str, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "command:delete")
        wid = _parse_uuid(command_id)
        if wid is None:
            raise HTTPException(status_code=404, detail="command not found")
        with db_conn() as conn:
            row = conn.execute(
                "SELECT * FROM commands WHERE id = %s AND substation_id = %s",
                (wid, user["substation_id"]),
            ).fetchone()
            if not row or row["status"] == "erased":
                raise HTTPException(status_code=404, detail="command not found")
            if _has_active_hold(conn, user["substation_id"], wid):
                raise HTTPException(status_code=409, detail="legal hold active; erasure refused")
            _erase_command(conn, user["substation_id"], wid, user["id"], "command.erased", str(wid), {"order_no": row["order_no"]})
        return Response(status_code=204)

    # ---------------------------------------------------------------- resources
    @app.get("/resources/{resource_id}")
    def get_resource(resource_id: str, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "resource:read")
        did = _parse_uuid(resource_id)
        if did is None:
            raise HTTPException(status_code=404, detail="resource not found")
        with db_conn() as conn:
            row = conn.execute(
                "SELECT * FROM resources WHERE id = %s AND substation_id = %s",
                (did, user["substation_id"]),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="resource not found")
            return _resource(conn, row, _current_user_reveal(user))

    # ----------------------------------------------------------------- admin
    @app.get("/admin/users")
    def admin_users(authorization: Optional[str] = Header(None), limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
        user = _current_user(authorization)
        _require(user, "user:manage")
        with db_conn() as conn:
            rows = conn.execute(
                "SELECT id, substation_id, email, display_name, role, is_active, resource_id, last_login_at FROM users "
                "WHERE substation_id = %s ORDER BY email LIMIT %s OFFSET %s",
                (user["substation_id"], limit, offset),
            ).fetchall()
            total = conn.execute(
                "SELECT count(*) AS n FROM users WHERE substation_id = %s", (user["substation_id"],)
            ).fetchone()["n"]
        items = [{
            "id": str(r["id"]), "substation_id": str(r["substation_id"]), "email": r["email"],
            "display_name": r["display_name"], "role": r["role"], "is_active": r["is_active"],
            "resource_id": str(r["resource_id"]) if r["resource_id"] else None,
            "last_login_at": _iso(r["last_login_at"]),
        } for r in rows]
        return {"items": items, "total": total}

    @app.get("/audit/logs")
    def audit_logs(authorization: Optional[str] = Header(None), limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
        user = _current_user(authorization)
        _require(user, "audit:read")
        with db_conn() as conn:
            rows = conn.execute(
                "SELECT id, substation_id, actor_id, action, resource_type, resource_id, details, created_at "
                "FROM audit_log WHERE substation_id = %s ORDER BY id ASC LIMIT %s OFFSET %s",
                (user["substation_id"], limit, offset),
            ).fetchall()
            total = conn.execute(
                "SELECT count(*) AS n FROM audit_log WHERE substation_id = %s", (user["substation_id"],)
            ).fetchone()["n"]
        items = [{
            "id": r["id"], "substation_id": str(r["substation_id"]),
            "actor_id": str(r["actor_id"]) if r["actor_id"] else None,
            "action": r["action"], "resource_type": r["resource_type"],
            "resource_id": r["resource_id"], "details": r["details"],
            "created_at": _iso(r["created_at"]),
        } for r in rows]
        return {"items": items, "total": total}

    @app.get("/audit/verify")
    def audit_verify(authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "audit:read")
        with db_conn() as conn:
            return audit.verify_chain(conn, user["substation_id"])

    # -------------------------------------------------------------- webhooks
    @app.post("/webhooks/inbound/{subscription_id}")
    async def webhook_inbound(subscription_id: str, request: Request):
        body = await request.body()
        timestamp = request.headers.get("x-grid-timestamp")
        nonce = request.headers.get("x-grid-nonce")
        signature = request.headers.get("x-grid-signature")
        if not timestamp or not nonce or not signature:
            raise HTTPException(status_code=400, detail="missing webhook signature headers")
        if not (8 <= len(nonce) <= 128):
            raise HTTPException(status_code=400, detail="invalid nonce length")
        if not timestamp.isdigit():
            raise HTTPException(status_code=401, detail="invalid timestamp")
        sub_id = _parse_uuid(subscription_id)
        if sub_id is None:
            raise HTTPException(status_code=404, detail="subscription not found")
        with db_conn() as conn:
            sub = conn.execute("SELECT * FROM webhook_subscriptions WHERE id = %s", (sub_id,)).fetchone()
            if not sub or not sub["active"]:
                raise HTTPException(status_code=404, detail="subscription not found")
            substation_id = str(sub["substation_id"])
            secret = crypto.decrypt_any(conn, substation_id, "webhook_secret", sub["secret"])
            expected = _sign(secret, timestamp, nonce, body)
            if not hmac.compare_digest(expected, signature.strip().lower()):
                raise HTTPException(status_code=401, detail="bad signature")
            now = int(time.time())
            if abs(now - int(timestamp)) > settings.webhook_tolerance_seconds:
                raise HTTPException(status_code=401, detail="timestamp outside replay window")
            client = _redis()
            nonce_key = "wh:nonce:" + str(sub_id) + ":" + nonce
            if not client.set(nonce_key, "1", nx=True, ex=settings.nonce_ttl_seconds):
                raise HTTPException(status_code=409, detail="replayed nonce")
            rate_key = "wh:rate:" + str(sub_id)
            count = client.incr(rate_key)
            if count == 1:
                client.expire(rate_key, settings.webhook_rate_window_seconds)
            if count > settings.webhook_rate_limit:
                ttl = client.ttl(rate_key)
                raise HTTPException(
                    status_code=429,
                    detail="rate limit exceeded",
                    headers={"Retry-After": str(max(int(ttl), 1))},
                )
            try:
                data = json.loads(body or b"{}")
            except json.JSONDecodeError:
                raise HTTPException(status_code=400, detail="invalid json")
            if not isinstance(data, dict):
                raise HTTPException(status_code=400, detail="invalid json object")
            event_type = str(data.get("event_type", "unknown"))
            command_id = None
            if data.get("command_id"):
                command_id = _parse_uuid(data.get("command_id"))
                if command_id is None:
                    raise HTTPException(status_code=400, detail="invalid command_id")
                wb = conn.execute(
                    "SELECT 1 AS x FROM commands WHERE id = %s AND substation_id = %s",
                    (command_id, substation_id),
                ).fetchone()
                if not wb:
                    raise HTTPException(status_code=404, detail="command not found")
            occurred_at = data.get("occurred_at")
            stored_payload = _redact_mapping(data)
            row = conn.execute(
                "INSERT INTO command_events (substation_id, command_id, event_type, payload, occurred_at) "
                "VALUES (%s, %s, %s, %s::jsonb, COALESCE(%s::timestamptz, now())) RETURNING id",
                (substation_id, command_id, event_type, json.dumps(stored_payload), occurred_at),
            ).fetchone()
            audit.write_audit(
                conn, substation_id, None, "webhook.received", "subscription", str(sub_id),
                {"event_type": event_type, "command_id": str(command_id) if command_id else None, "event_id": row["id"]},
            )
        return {"accepted": True, "event_id": row["id"]}

    @app.post("/webhooks/{subscription_id}/send-test")
    def webhook_send_test(subscription_id: str, body: WebhookTestIn, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "command:write")
        sub_id = _parse_uuid(subscription_id)
        if sub_id is None:
            raise HTTPException(status_code=404, detail="subscription not found")
        with db_conn() as conn:
            sub = conn.execute(
                "SELECT * FROM webhook_subscriptions WHERE id = %s AND substation_id = %s AND active",
                (sub_id, user["substation_id"]),
            ).fetchone()
            if not sub:
                raise HTTPException(status_code=404, detail="subscription not found")
            secret = crypto.decrypt_any(conn, str(sub["substation_id"]), "webhook_secret", sub["secret"])
            ts = str(int(time.time()))
            nonce = secrets.token_hex(16)
            payload = json.dumps(
                {"event_type": body.event_type, "subscription_id": str(sub_id), "substation_id": str(sub["substation_id"]), "issued_at": ts},
                sort_keys=True, separators=(",", ":"),
            )
            signature = _sign(secret, ts, nonce, payload.encode("utf-8"))
            header_value = "t=" + ts + ",v1=" + signature
            row = conn.execute(
                "INSERT INTO webhook_deliveries (substation_id, subscription_id, event_type, payload, signature, nonce) "
                "VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
                (user["substation_id"], sub_id, body.event_type, payload, header_value, nonce),
            ).fetchone()
            audit.write_audit(
                conn, user["substation_id"], user["id"], "webhook.test_sent", "subscription", str(sub_id),
                {"delivery_id": row["id"]},
            )
        return {"delivery_id": row["id"], "timestamp": ts, "nonce": nonce, "signature": header_value, "payload": payload}

    # ------------------------------------------------------------------ keys
    @app.post("/admin/keys/rotate")
    def keys_rotate(authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "substation:manage")
        with db_conn() as conn:
            version = crypto.rotate_key(conn, user["substation_id"])
            audit.write_audit(
                conn, user["substation_id"], user["id"], "keys.rotate", "substation", str(user["substation_id"]),
                {"key_version": version},
            )
        return {"substation_id": str(user["substation_id"]), "key_version": version}

    # ----------------------------------------------------------- legal holds
    @app.post("/admin/legal-holds", status_code=201)
    def place_hold(body: HoldIn, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "legal_hold:manage")
        reason = body.reason.strip()
        if len(reason) < 3:
            raise HTTPException(status_code=422, detail="reason is required")
        with db_conn() as conn:
            wid = None
            if body.command_id:
                wid = _parse_uuid(body.command_id)
                if wid is None:
                    raise HTTPException(status_code=404, detail="command not found")
                wb = conn.execute(
                    "SELECT 1 AS x FROM commands WHERE id = %s AND substation_id = %s",
                    (wid, user["substation_id"]),
                ).fetchone()
                if not wb:
                    raise HTTPException(status_code=404, detail="command not found")
            hid = uuid.uuid4()
            conn.execute(
                "INSERT INTO legal_holds (id, substation_id, command_id, reason, placed_by, active) VALUES (%s, %s, %s, %s, %s, true)",
                (hid, user["substation_id"], wid, reason, user["id"]),
            )
            audit.write_audit(
                conn, user["substation_id"], user["id"], "legal_hold.placed", "legal_hold", str(hid),
                {"command_id": str(wid) if wid else None},
            )
        return {
            "id": str(hid), "substation_id": str(user["substation_id"]),
            "command_id": str(wid) if wid else None, "reason": reason, "active": True,
        }

    @app.post("/admin/legal-holds/{hold_id}/release")
    def release_hold(hold_id: str, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "legal_hold:manage")
        hid = _parse_uuid(hold_id)
        if hid is None:
            raise HTTPException(status_code=404, detail="hold not found")
        with db_conn() as conn:
            row = conn.execute(
                "UPDATE legal_holds SET active = false, released_at = now() "
                "WHERE id = %s AND substation_id = %s AND active RETURNING id",
                (hid, user["substation_id"]),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="hold not found")
            audit.write_audit(conn, user["substation_id"], user["id"], "legal_hold.released", "legal_hold", str(hid), {})
        return {"id": str(hid), "active": False}

    # -------------------------------------------------------------- retention
    @app.post("/admin/retention/run")
    def retention_run(body: RetentionIn, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "retention:manage")
        substation_id = user["substation_id"]
        if body.data_class != "command_events":
            raise HTTPException(status_code=422, detail="unsupported data class")
        with db_conn() as conn:
            policy = conn.execute(
                "SELECT retention_days FROM retention_policies WHERE data_class = %s AND substation_id = %s",
                (body.data_class, substation_id),
            ).fetchone()
            days = int(policy["retention_days"]) if policy else 365
            cutoff = datetime.now(timezone.utc) - timedelta(days=days)
            substation_hold = conn.execute(
                "SELECT 1 AS x FROM legal_holds WHERE substation_id = %s AND active AND command_id IS NULL LIMIT 1",
                (substation_id,),
            ).fetchone() is not None
            held_commands = {
                str(r["command_id"]) for r in conn.execute(
                    "SELECT DISTINCT command_id FROM legal_holds WHERE substation_id = %s AND active AND command_id IS NOT NULL",
                    (substation_id,),
                ).fetchall()
            }
            old_rows = conn.execute(
                "SELECT id, command_id FROM command_events WHERE substation_id = %s AND occurred_at < %s",
                (substation_id, cutoff),
            ).fetchall()
            if substation_hold:
                deleted, skipped = 0, len(old_rows)
            else:
                delete_ids = [
                    r["id"] for r in old_rows
                    if r["command_id"] is None or str(r["command_id"]) not in held_commands
                ]
                skipped = len(old_rows) - len(delete_ids)
                if delete_ids:
                    conn.execute("DELETE FROM command_events WHERE id = ANY(%s)", (delete_ids,))
                deleted = len(delete_ids)
            audit.write_audit(
                conn, substation_id, user["id"], "retention.run", "command_events", "",
                {"data_class": body.data_class, "deleted": deleted, "skipped_legal_hold": skipped},
            )
        return {"deleted": deleted, "skipped_legal_hold": skipped}

    # ---------------------------------------------------------------- exports
    @app.post("/exports", status_code=201)
    def create_export(body: ExportIn, authorization: Optional[str] = Header(None), x_grid_device: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "export:manage")
        device = (x_grid_device or "").strip()
        if not device or len(device) > 64:
            raise HTTPException(status_code=422, detail="X-Grid-Device header is required (1..64 characters)")
        purpose = body.purpose.strip()
        if len(purpose) < 3:
            raise HTTPException(status_code=422, detail="purpose is required")
        wid = _parse_uuid(body.command_id)
        if wid is None:
            raise HTTPException(status_code=404, detail="command not found")
        with db_conn() as conn:
            row = conn.execute(
                "SELECT id, status FROM commands WHERE id = %s AND substation_id = %s",
                (wid, user["substation_id"]),
            ).fetchone()
            if not row or row["status"] == "erased":
                raise HTTPException(status_code=404, detail="command not found")
            eid = uuid.uuid4()
            conn.execute(
                "INSERT INTO export_jobs (id, substation_id, command_id, purpose, requested_by, status, requester_device) "
                "VALUES (%s, %s, %s, %s, %s, 'pending_approval', %s)",
                (eid, user["substation_id"], wid, purpose, user["id"], device),
            )
            audit.write_audit(
                conn, user["substation_id"], user["id"], "export.requested", "export", str(eid),
                {"command_id": str(wid)},
            )
        return {"id": str(eid), "status": "pending_approval"}

    @app.post("/exports/{export_id}/approve")
    def approve_export(export_id: str, authorization: Optional[str] = Header(None), x_grid_device: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "export:approve")
        device = (x_grid_device or "").strip()
        eid = _parse_uuid(export_id)
        if eid is None:
            raise HTTPException(status_code=404, detail="export not found")
        with db_conn() as conn:
            job = conn.execute(
                "SELECT * FROM export_jobs WHERE id = %s AND substation_id = %s",
                (eid, user["substation_id"]),
            ).fetchone()
            if not job:
                raise HTTPException(status_code=404, detail="export not found")
            if job["status"] != "pending_approval":
                raise HTTPException(status_code=409, detail="export is not pending approval")
            if str(job["requested_by"]) == str(user["id"]):
                raise HTTPException(status_code=403, detail="four-eyes violation: approver must differ from requester")
            if not device or device == (job.get("requester_device") or ""):
                raise HTTPException(status_code=403, detail="four-eyes violation: approval must come from a different device")
            wb = conn.execute(
                "SELECT * FROM commands WHERE id = %s AND substation_id = %s",
                (job["command_id"], user["substation_id"]),
            ).fetchone()
            if not wb or wb["status"] == "erased":
                raise HTTPException(status_code=409, detail="source record no longer exportable")
            envelope = json.dumps(
                {"export_id": str(eid), "purpose": job["purpose"], "command": _command(conn, wb, True)},
                sort_keys=True,
            )
            token = crypto.encrypt_active(conn, user["substation_id"], "export_file", envelope)
            os.makedirs(settings.export_dir, exist_ok=True)
            path = os.path.join(settings.export_dir, str(eid) + ".enc")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(token)
            expires_at = datetime.now(timezone.utc) + timedelta(seconds=settings.export_ttl_seconds)
            conn.execute(
                "UPDATE export_jobs SET status = 'ready', approved_by = %s, approved_at = now(), expires_at = %s, file_path = %s, approver_device = %s WHERE id = %s",
                (user["id"], expires_at, path, device, eid),
            )
            audit.write_audit(
                conn, user["substation_id"], user["id"], "export.approved", "export", str(eid),
                {"command_id": str(job["command_id"])},
            )
        return {"id": str(eid), "status": "ready", "expires_at": expires_at.isoformat()}

    @app.get("/exports/{export_id}/download")
    def download_export(export_id: str, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "export:manage")
        eid = _parse_uuid(export_id)
        if eid is None:
            raise HTTPException(status_code=404, detail="export not found")
        with db_conn() as conn:
            job = conn.execute(
                "SELECT * FROM export_jobs WHERE id = %s AND substation_id = %s",
                (eid, user["substation_id"]),
            ).fetchone()
            if not job:
                raise HTTPException(status_code=404, detail="export not found")
            if job["status"] != "ready":
                raise HTTPException(status_code=409, detail="export is not ready")
            if job["expires_at"] is None or job["expires_at"] <= datetime.now(timezone.utc):
                raise HTTPException(status_code=410, detail="export has expired")
            try:
                with open(job["file_path"], "r", encoding="utf-8") as fh:
                    token = fh.read()
                data = json.loads(crypto.decrypt_any(conn, user["substation_id"], "export_file", token))
            except (OSError, ValueError, json.JSONDecodeError):
                raise HTTPException(status_code=410, detail="export payload unavailable")
            audit.write_audit(conn, user["substation_id"], user["id"], "export.downloaded", "export", str(eid), {})
        return data

    # -------------------------------------------------------------- deletions
    @app.post("/deletions", status_code=201)
    def create_deletion(body: DeletionIn, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "deletion:manage")
        reason = body.reason.strip() or "erasure request"
        wid = _parse_uuid(body.command_id)
        if wid is None:
            raise HTTPException(status_code=404, detail="command not found")
        with db_conn() as conn:
            row = conn.execute(
                "SELECT * FROM commands WHERE id = %s AND substation_id = %s",
                (wid, user["substation_id"]),
            ).fetchone()
            if not row or row["status"] == "erased":
                raise HTTPException(status_code=404, detail="command not found")
            if _has_active_hold(conn, user["substation_id"], wid):
                raise HTTPException(status_code=409, detail="legal hold active; erasure refused")
            did = uuid.uuid4()
            conn.execute(
                "INSERT INTO deletion_requests (id, substation_id, command_id, reason, status, requested_by, completed_at) "
                "VALUES (%s, %s, %s, %s, 'completed', %s, now())",
                (did, user["substation_id"], wid, reason, user["id"]),
            )
            _erase_command(
                conn, user["substation_id"], wid, user["id"], "deletion.completed", str(wid),
                {"deletion_id": str(did), "order_no": row["order_no"]},
            )
        return {"id": str(did), "status": "completed"}

    # -------------------------------------------------------- permission review
    @app.get("/admin/permissions/review")
    def permissions_review(authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "permission:review")
        substation_id = user["substation_id"]
        cutoff = datetime.now(timezone.utc) - timedelta(days=settings.stale_account_days)
        with db_conn() as conn:
            rows = conn.execute(
                "SELECT id, email, role, is_active, last_login_at FROM users WHERE substation_id = %s ORDER BY email",
                (substation_id,),
            ).fetchall()
            stale = []
            conflicts = []
            admin_users = 0
            for r in rows:
                perms = rbac.permissions_for(r["role"])
                if r["role"] == "admin" and r["is_active"]:
                    admin_users += 1
                if r["is_active"] and (r["last_login_at"] is None or r["last_login_at"] < cutoff):
                    stale.append({
                        "user_id": str(r["id"]), "email": r["email"], "role": r["role"],
                        "last_login_at": _iso(r["last_login_at"]),
                    })
                if "export:manage" in perms and "export:approve" in perms:
                    conflicts.append({
                        "user_id": str(r["id"]), "email": r["email"], "role": r["role"],
                        "permissions": sorted(p for p in perms if p in ("export:manage", "export:approve")),
                    })
            audit.write_audit(
                conn, substation_id, user["id"], "permission.review", "substation", str(substation_id),
                {"stale": len(stale), "sod": len(conflicts)},
            )
        return {
            "ok": True,
            "stale_accounts": stale,
            "sod_conflicts": conflicts,
            "admin_users": admin_users,
            "summary": {"users_total": len(rows), "stale_count": len(stale), "sod_count": len(conflicts)},
        }

    return app


app = create_app()