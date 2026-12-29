"""GridGuard hardened HTTP API (B4 security and compliance)."""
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

from . import auth, crypto
from .audit import append_audit, verify_chain
from .config import settings
from .db import db_conn, connect
from .rbac import permissions_for

STATUSES = ("created", "assigned", "picked_up", "in_transit", "done", "cancelled")
PII_KEYS = {
    "recipient_name", "recipient_phone", "address", "phone", "full_name",
    "secret", "email", "name", "password", "display_name",
}
PHONE_RUN = re.compile(r"[0-9]{11}")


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


def _iso(dt):
    return dt.isoformat() if hasattr(dt, "isoformat") else dt


def _uuid_or_404(value: str, detail: str = "not found"):
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(status_code=404, detail=detail)


def _sanitize(value):
    """Strip PII keys and mask phone-like runs from audit/event payloads."""
    if isinstance(value, dict):
        return {k: _sanitize(v) for k, v in value.items() if str(k).lower() not in PII_KEYS}
    if isinstance(value, (list, tuple)):
        return [_sanitize(v) for v in value]
    if isinstance(value, str):
        return PHONE_RUN.sub(lambda m: m.group(0)[:3] + "****" + m.group(0)[-4:], value)
    return value


def _audit(conn, substation_id, actor_id, action, resource_type="", resource_id="", details=None):
    return append_audit(conn, substation_id, actor_id, action, resource_type, resource_id, _sanitize(details or {}))


def _current_user(authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="not authenticated")
    token = authorization.split(" ", 1)[1].strip()
    try:
        claims = auth.decode_token(token)
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="invalid token")
    if not claims.get("sub"):
        raise HTTPException(status_code=401, detail="invalid token")
    try:
        user_id = uuid.UUID(str(claims["sub"]))
    except (ValueError, TypeError):
        raise HTTPException(status_code=401, detail="invalid token")
    with db_conn() as conn:
        user = conn.execute("SELECT * FROM users WHERE id = %s", (user_id,)).fetchone()
    if not user or not user["is_active"]:
        raise HTTPException(status_code=401, detail="invalid token")
    user["permissions"] = permissions_for(user["role"])
    return user


def _require(user: dict, permission: str) -> None:
    if permission not in user["permissions"]:
        raise HTTPException(status_code=403, detail="forbidden")


def _resource_scoped(user: dict, alias: str = "") -> tuple[str, list]:
    """Extra SQL predicate limiting resource-role users to their linked resource."""
    if user["role"] != "resource":
        return "", []
    prefix = (alias + ".") if alias else ""
    if not user.get("resource_id"):
        return " AND 1 = 0", []
    return " AND " + prefix + "resource_id = %s", [user["resource_id"]]


def _command(conn, row: dict, user: dict) -> dict:
    sid = str(row["substation_id"])
    can_pii = "pii:read" in user["permissions"]
    name = crypto.decrypt_field(conn, sid, "recipient_name", row["recipient_name"])
    phone = crypto.decrypt_field(conn, sid, "recipient_phone", row["recipient_phone"])
    address = crypto.decrypt_field(conn, sid, "address", row["address"])
    if not can_pii:
        name = crypto.mask_name(name)
        phone = crypto.mask_phone(phone)
        address = crypto.mask_address(address)
    return {
        "id": str(row["id"]),
        "substation_id": sid,
        "order_no": row["order_no"],
        "resource_id": str(row["resource_id"]) if row.get("resource_id") else None,
        "status": row["status"],
        "priority": row["priority"],
        "recipient_name": name,
        "recipient_phone": phone,
        "address": address,
        "created_at": _iso(row["created_at"]),
        "updated_at": _iso(row["updated_at"]),
    }


def _resource(conn, row: dict, user: dict) -> dict:
    sid = str(row["substation_id"])
    can_pii = "pii:read" in user["permissions"]
    full_name = crypto.decrypt_field(conn, sid, "full_name", row["full_name"])
    phone = crypto.decrypt_field(conn, sid, "phone", row["phone"])
    if not can_pii:
        full_name = crypto.mask_name(full_name)
        phone = crypto.mask_phone(phone)
    return {
        "id": str(row["id"]),
        "substation_id": sid,
        "full_name": full_name,
        "phone": phone,
        "resource_code": row["resource_code"],
        "status": row["status"],
    }


def _revoke_exports(conn, substation_id, command_id) -> None:
    rows = conn.execute(
        "SELECT id, file_path FROM export_jobs WHERE substation_id = %s AND command_id = %s AND status IN ('pending_approval', 'ready')",
        (str(substation_id), command_id),
    ).fetchall()
    for row in rows:
        path = row.get("file_path")
        if path:
            try:
                if os.path.isfile(path):
                    os.remove(path)
            except OSError:
                pass
    conn.execute(
        "UPDATE export_jobs SET status = 'revoked' WHERE substation_id = %s AND command_id = %s AND status IN ('pending_approval', 'ready')",
        (str(substation_id), command_id),
    )


def _erased_values() -> str:
    return "erased"


def _is_held(conn, substation_id, command_id) -> bool:
    row = conn.execute(
        "SELECT 1 AS x FROM legal_holds WHERE substation_id = %s AND active AND (command_id = %s OR command_id IS NULL) LIMIT 1",
        (str(substation_id), command_id),
    ).fetchone()
    return row is not None


def _apply_erasure(conn, substation_id, command_id) -> None:
    conn.execute(
        "UPDATE commands SET recipient_name = %s, recipient_phone = %s, address = %s, recipient_phone_bidx = NULL, status = 'erased', updated_at = now() "
        "WHERE id = %s AND substation_id = %s",
        ("erased", "erased", "erased", command_id, str(substation_id)),
    )
    _revoke_exports(conn, substation_id, command_id)


def _redis_client():
    return redis.Redis.from_url(settings.redis_url, decode_responses=True)


def create_app() -> FastAPI:
    app = FastAPI(title="GridGuard", version="1.4.0")

    @app.get("/health")
    def health():
        with db_conn() as conn:
            conn.execute("SELECT 1")
        return {"status": "ok", "service": "gridguard", "debug": False}

    # ---------------- R1: auth ----------------
    @app.post("/auth/login")
    def login(body: LoginIn):
        with db_conn() as conn:
            user = conn.execute("SELECT * FROM users WHERE email = %s", (body.email,)).fetchone()
            if not user or not auth.verify_password(body.password, user["password_hash"]):
                raise HTTPException(status_code=401, detail="invalid credentials")
            if not user["is_active"]:
                raise HTTPException(status_code=401, detail="inactive account")
            conn.execute("UPDATE users SET last_login_at = now() WHERE id = %s", (user["id"],))
            jti = uuid.uuid4()
            family_id = uuid.uuid4()
            refresh_token = auth.create_refresh_token(user, str(jti), str(family_id))
            refresh_hash = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
            expires_at = datetime.now(timezone.utc) + timedelta(seconds=settings.refresh_ttl_seconds)
            conn.execute(
                "INSERT INTO refresh_tokens (id, user_id, substation_id, family_id, token_hash, expires_at, revoked) "
                "VALUES (%s, %s, %s, %s, %s, %s, false)",
                (jti, user["id"], user["substation_id"], family_id, refresh_hash, expires_at),
            )
        access_token = auth.create_access_token(user)
        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "bearer",
            "expires_in": settings.access_ttl_seconds,
        }

    @app.post("/auth/refresh")
    def refresh(body: RefreshIn):
        try:
            claims = auth.decode_token(body.refresh_token)
        except jwt.PyJWTError:
            raise HTTPException(status_code=401, detail="invalid refresh token")
        if claims.get("typ") != "refresh":
            raise HTTPException(status_code=401, detail="invalid refresh token")
        token_hash = hashlib.sha256(body.refresh_token.encode("utf-8")).hexdigest()
        denied = False
        result = None
        with db_conn() as conn:
            row = conn.execute(
                "SELECT * FROM refresh_tokens WHERE token_hash = %s FOR UPDATE", (token_hash,)
            ).fetchone()
            if row is None:
                denied = True
            elif row["revoked"]:
                conn.execute("UPDATE refresh_tokens SET revoked = true WHERE family_id = %s", (row["family_id"],))
                denied = True
            else:
                now = datetime.now(timezone.utc)
                user = conn.execute("SELECT * FROM users WHERE id = %s", (row["user_id"],)).fetchone()
                if user is None or not user["is_active"]:
                    conn.execute("UPDATE refresh_tokens SET revoked = true WHERE family_id = %s", (row["family_id"],))
                    denied = True
                elif row["expires_at"] <= now:
                    conn.execute("UPDATE refresh_tokens SET revoked = true WHERE id = %s", (row["id"],))
                    denied = True
                else:
                    conn.execute("UPDATE refresh_tokens SET revoked = true WHERE id = %s", (row["id"],))
                    jti = uuid.uuid4()
                    new_refresh = auth.create_refresh_token(user, str(jti), str(row["family_id"]))
                    new_hash = hashlib.sha256(new_refresh.encode("utf-8")).hexdigest()
                    exp = now + timedelta(seconds=settings.refresh_ttl_seconds)
                    conn.execute(
                        "INSERT INTO refresh_tokens (id, user_id, substation_id, family_id, token_hash, expires_at, revoked) "
                        "VALUES (%s, %s, %s, %s, %s, %s, false)",
                        (jti, user["id"], user["substation_id"], row["family_id"], new_hash, exp),
                    )
                    result = (user, new_refresh)
        if denied or result is None:
            raise HTTPException(status_code=401, detail="invalid refresh token")
        user, new_refresh = result
        return {
            "access_token": auth.create_access_token(user),
            "refresh_token": new_refresh,
            "token_type": "bearer",
            "expires_in": settings.access_ttl_seconds,
        }

    # ---------------- R1/R2: commands ----------------
    @app.get("/commands")
    def list_commands(
        authorization: Optional[str] = Header(None),
        status: Optional[str] = None,
        limit: int = Query(50),
        offset: int = Query(0),
        phone: Optional[str] = None,
    ):
        user = _current_user(authorization)
        _require(user, "command:read")
        sid = str(user["substation_id"])
        where = ["substation_id = %s", "status <> 'erased'"]
        params = [sid]
        if status:
            where.append("status = %s")
            params.append(status)
        if phone is not None:
            if not re.fullmatch(r"[0-9]{11}", phone):
                return {"items": [], "total": 0}
            where.append("recipient_phone_bidx = %s")
            params.append(crypto.blind_index(sid, phone))
        scope_sql, scope_params = _resource_scoped(user)
        if scope_sql:
            where.append(scope_sql.replace(" AND ", "", 1))
            params.extend(scope_params)
        where_sql = " WHERE " + " AND ".join(where)
        page_limit = max(0, min(int(limit), 1000))
        page_offset = max(0, int(offset))
        query = "SELECT * FROM commands" + where_sql + " ORDER BY created_at DESC, id LIMIT %s OFFSET %s"
        count_query = "SELECT count(*) AS n FROM commands" + where_sql
        with db_conn() as conn:
            rows = conn.execute(query, params + [page_limit, page_offset]).fetchall()
            total = conn.execute(count_query, params).fetchone()["n"]
            items = [_command(conn, r, user) for r in rows]
        return {"items": items, "total": total}

    @app.get("/commands/{command_id}")
    def get_command(command_id: str, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "command:read")
        cid = _uuid_or_404(command_id, "command not found")
        sid = str(user["substation_id"])
        scope_sql, scope_params = _resource_scoped(user)
        sql = "SELECT * FROM commands WHERE id = %s AND substation_id = %s AND status <> 'erased'" + scope_sql
        with db_conn() as conn:
            row = conn.execute(sql, [cid, sid] + scope_params).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="command not found")
            return _command(conn, row, user)

    @app.post("/commands", status_code=201)
    def create_command(body: CommandIn, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "command:write")
        sid = str(user["substation_id"])
        wid = uuid.uuid4()
        resource_id = None
        if body.resource_id:
            resource_id = _uuid_or_404(body.resource_id, "resource not found")
        try:
            with db_conn() as conn:
                if resource_id is not None:
                    res = conn.execute(
                        "SELECT 1 AS x FROM resources WHERE id = %s AND substation_id = %s", (resource_id, sid)
                    ).fetchone()
                    if not res:
                        raise HTTPException(status_code=404, detail="resource not found")
                version, dek = crypto.get_key(conn, sid)
                enc_name = crypto.encrypt_field(conn, sid, "recipient_name", body.recipient_name, version, dek)
                enc_phone = crypto.encrypt_field(conn, sid, "recipient_phone", body.recipient_phone, version, dek)
                enc_address = crypto.encrypt_field(conn, sid, "address", body.address, version, dek)
                bidx = crypto.blind_index(sid, body.recipient_phone)
                conn.execute(
                    "INSERT INTO commands (id, substation_id, order_no, resource_id, recipient_name, recipient_phone, recipient_phone_bidx, address, status, priority) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'created', %s)",
                    (wid, sid, body.order_no, resource_id, enc_name, enc_phone, bidx, enc_address, body.priority),
                )
                _audit(conn, sid, user["id"], "command.create", "command", str(wid), {
                    "order_no": body.order_no, "resource_id": str(resource_id) if resource_id else None, "priority": body.priority,
                })
                row = conn.execute("SELECT * FROM commands WHERE id = %s", (wid,)).fetchone()
                return _command(conn, row, user)
        except UniqueViolation:
            raise HTTPException(status_code=409, detail="order_no already exists")

    @app.patch("/commands/{command_id}/status")
    def patch_status(command_id: str, body: StatusIn, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "command:status")
        cid = _uuid_or_404(command_id, "command not found")
        if body.status not in STATUSES:
            raise HTTPException(status_code=422, detail="invalid status")
        sid = str(user["substation_id"])
        scope_sql, scope_params = _resource_scoped(user)
        with db_conn() as conn:
            row = conn.execute(
                "UPDATE commands SET status = %s, updated_at = now() WHERE id = %s AND substation_id = %s AND status <> 'erased'" + scope_sql + " RETURNING *",
                [body.status, cid, sid] + scope_params,
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="command not found")
            _audit(conn, sid, user["id"], "command.status", "command", str(cid), {"status": body.status})
            return _command(conn, row, user)

    @app.delete("/commands/{command_id}", status_code=204)
    def delete_command(command_id: str, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "command:delete")
        cid = _uuid_or_404(command_id, "command not found")
        sid = str(user["substation_id"])
        with db_conn() as conn:
            row = conn.execute(
                "SELECT * FROM commands WHERE id = %s AND substation_id = %s AND status <> 'erased' FOR UPDATE", (cid, sid)
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="command not found")
            if _is_held(conn, sid, cid):
                raise HTTPException(status_code=409, detail="command is under legal hold")
            _apply_erasure(conn, sid, cid)
            _audit(conn, sid, user["id"], "command.erased", "command", str(cid), {"order_no": row["order_no"]})
        return Response(status_code=204)

    # ---------------- resources ----------------
    @app.get("/resources/{resource_id}")
    def get_resource(resource_id: str, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "resource:read")
        rid = _uuid_or_404(resource_id, "resource not found")
        sid = str(user["substation_id"])
        with db_conn() as conn:
            row = conn.execute(
                "SELECT * FROM resources WHERE id = %s AND substation_id = %s", (rid, sid)
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="resource not found")
            return _resource(conn, row, user)

    # ---------------- admin users ----------------
    @app.get("/admin/users")
    def admin_users(authorization: Optional[str] = Header(None), limit: int = Query(50), offset: int = Query(0)):
        user = _current_user(authorization)
        _require(user, "user:manage")
        sid = str(user["substation_id"])
        page_limit = max(0, min(int(limit), 1000))
        page_offset = max(0, int(offset))
        with db_conn() as conn:
            rows = conn.execute(
                "SELECT id, substation_id, email, display_name, role, is_active, last_login_at FROM users "
                "WHERE substation_id = %s ORDER BY id LIMIT %s OFFSET %s",
                (sid, page_limit, page_offset),
            ).fetchall()
            total = conn.execute(
                "SELECT count(*) AS n FROM users WHERE substation_id = %s", (sid,)
            ).fetchone()["n"]
        items = [{
            "id": str(r["id"]), "substation_id": str(r["substation_id"]), "email": r["email"],
            "display_name": r["display_name"], "role": r["role"], "is_active": r["is_active"],
            "last_login_at": _iso(r["last_login_at"]),
        } for r in rows]
        return {"items": items, "total": total}

    # ---------------- R3: audit ----------------
    @app.get("/audit/logs")
    def audit_logs(authorization: Optional[str] = Header(None), limit: int = Query(100), offset: int = Query(0)):
        user = _current_user(authorization)
        _require(user, "audit:read")
        sid = str(user["substation_id"])
        page_limit = max(0, min(int(limit), 1000))
        page_offset = max(0, int(offset))
        with db_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE substation_id = %s ORDER BY id LIMIT %s OFFSET %s",
                (sid, page_limit, page_offset),
            ).fetchall()
            total = conn.execute(
                "SELECT count(*) AS n FROM audit_log WHERE substation_id = %s", (sid,)
            ).fetchone()["n"]
        items = [{
            "id": r["id"], "substation_id": str(r["substation_id"]), "actor_id": str(r["actor_id"]) if r["actor_id"] else None,
            "action": r["action"], "resource_type": r["resource_type"], "resource_id": r["resource_id"],
            "details": r["details"], "created_at": _iso(r["created_at"]),
        } for r in rows]
        return {"items": items, "total": total}

    @app.get("/audit/verify")
    def audit_verify(authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "audit:read")
        with db_conn() as conn:
            return verify_chain(conn, str(user["substation_id"]))

    # ---------------- R3: webhooks ----------------
    @app.post("/webhooks/inbound/{subscription_id}")
    async def webhook_inbound(subscription_id: str, request: Request):
        sid_sub = _uuid_or_404(subscription_id, "subscription not found")
        raw_body = await request.body()
        with db_conn() as conn:
            sub = conn.execute(
                "SELECT * FROM webhook_subscriptions WHERE id = %s", (sid_sub,)
            ).fetchone()
            if not sub or not sub["active"]:
                raise HTTPException(status_code=404, detail="subscription not found")
            secret = crypto.decrypt_field(conn, str(sub["substation_id"]), "secret", sub["secret"])
        timestamp = request.headers.get("x-grid-timestamp")
        nonce = request.headers.get("x-grid-nonce")
        signature = request.headers.get("x-grid-signature")
        if not timestamp or not nonce or not signature:
            raise HTTPException(status_code=400, detail="missing signature headers")
        if len(nonce) < 8 or len(nonce) > 128:
            raise HTTPException(status_code=400, detail="invalid nonce")
        try:
            ts_int = int(timestamp)
        except (ValueError, TypeError):
            raise HTTPException(status_code=401, detail="bad timestamp")
        signed = (timestamp + "." + nonce + ".").encode("utf-8") + raw_body
        expected = hmac.new((secret or "").encode("utf-8"), signed, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature.lower()):
            raise HTTPException(status_code=401, detail="bad signature")
        if abs(int(time.time()) - ts_int) > 300:
            raise HTTPException(status_code=401, detail="timestamp out of range")
        rds = _redis_client()
        try:
            nonce_key = "grid:webhook:nonce:" + str(sid_sub) + ":" + nonce
            if not rds.set(nonce_key, "1", nx=True, ex=600):
                raise HTTPException(status_code=409, detail="replayed nonce")
            rate_key = "grid:webhook:rate:" + str(sid_sub)
            count = rds.incr(rate_key)
            if count == 1:
                rds.expire(rate_key, 60)
            if count > 60:
                ttl = rds.ttl(rate_key)
                raise HTTPException(status_code=429, detail="rate limit exceeded", headers={"Retry-After": str(max(int(ttl), 1))})
        finally:
            rds.close()
        try:
            data = json.loads(raw_body.decode("utf-8") if raw_body else "{}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise HTTPException(status_code=400, detail="invalid json")
        if not isinstance(data, dict):
            raise HTTPException(status_code=400, detail="invalid json")
        event_type = data.get("event_type") or "unknown"
        command_id = data.get("command_id")
        occurred_at = data.get("occurred_at")
        occurred_dt = datetime.now(timezone.utc)
        if occurred_at:
            try:
                occurred_dt = datetime.fromisoformat(str(occurred_at).replace("Z", "+00:00"))
                if occurred_dt.tzinfo is None:
                    occurred_dt = occurred_dt.replace(tzinfo=timezone.utc)
            except ValueError:
                raise HTTPException(status_code=400, detail="invalid occurred_at")
        sub_sid = str(sub["substation_id"])
        command_uuid = None
        if command_id:
            command_uuid = _uuid_or_404(str(command_id), "command not found")
        clean = _sanitize(data)
        with db_conn() as conn:
            if command_uuid is not None:
                cmd = conn.execute(
                    "SELECT 1 AS x FROM commands WHERE id = %s AND substation_id = %s AND status <> 'erased'",
                    (command_uuid, sub_sid),
                ).fetchone()
                if not cmd:
                    raise HTTPException(status_code=404, detail="command not found")
            row = conn.execute(
                "INSERT INTO command_events (substation_id, command_id, event_type, payload, occurred_at) "
                "VALUES (%s, %s, %s, %s::jsonb, %s) RETURNING id",
                (sub_sid, command_uuid, str(event_type), json.dumps(clean, default=str), occurred_dt),
            ).fetchone()
            _audit(conn, sub_sid, None, "webhook.received", "subscription", str(sid_sub), {
                "event_id": row["id"], "event_type": str(event_type), "command_id": str(command_uuid) if command_uuid else None,
            })
        return {"accepted": True, "event_id": row["id"]}

    @app.post("/webhooks/{subscription_id}/send-test")
    def webhook_send_test(subscription_id: str, body: WebhookTestIn, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "command:write")
        sid_sub = _uuid_or_404(subscription_id, "subscription not found")
        sid = str(user["substation_id"])
        with db_conn() as conn:
            sub = conn.execute(
                "SELECT * FROM webhook_subscriptions WHERE id = %s AND substation_id = %s AND active", (sid_sub, sid)
            ).fetchone()
            if not sub:
                raise HTTPException(status_code=404, detail="subscription not found")
            secret = crypto.decrypt_field(conn, sid, "secret", sub["secret"]) or ""
            timestamp = str(int(time.time()))
            nonce = secrets.token_hex(16)
            payload = json.dumps({
                "event_type": body.event_type,
                "subscription_id": str(sid_sub),
                "timestamp": int(timestamp),
                "nonce": nonce,
            }, separators=(",", ":"), sort_keys=True)
            signed = (timestamp + "." + nonce + ".").encode("utf-8") + payload.encode("utf-8")
            digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
            signature = "t=" + timestamp + ",v1=" + digest
            row = conn.execute(
                "INSERT INTO webhook_deliveries (substation_id, subscription_id, event_type, payload, signature, nonce) "
                "VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
                (sid, sid_sub, body.event_type, payload, signature, nonce),
            ).fetchone()
            _audit(conn, sid, user["id"], "webhook.sent", "subscription", str(sid_sub), {"delivery_id": row["id"], "event_type": body.event_type})
        return {
            "delivery_id": row["id"], "timestamp": int(timestamp), "nonce": nonce,
            "signature": signature, "payload": payload,
        }

    # ---------------- R2: key rotation ----------------
    @app.post("/admin/keys/rotate")
    def keys_rotate(authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "substation:manage")
        sid = str(user["substation_id"])
        with db_conn() as conn:
            version = crypto.rotate_key(conn, sid)
            _audit(conn, sid, user["id"], "keys.rotated", "substation", sid, {"key_version": version})
        return {"substation_id": sid, "key_version": version}

    # ---------------- R4: legal holds ----------------
    @app.post("/admin/legal-holds", status_code=201)
    def place_hold(body: HoldIn, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "legal_hold:manage")
        sid = str(user["substation_id"])
        hid = uuid.uuid4()
        command_uuid = None
        if body.command_id:
            command_uuid = _uuid_or_404(body.command_id, "command not found")
        with db_conn() as conn:
            if command_uuid is not None:
                cmd = conn.execute(
                    "SELECT 1 AS x FROM commands WHERE id = %s AND substation_id = %s AND status <> 'erased'",
                    (command_uuid, sid),
                ).fetchone()
                if not cmd:
                    raise HTTPException(status_code=404, detail="command not found")
            conn.execute(
                "INSERT INTO legal_holds (id, substation_id, command_id, reason, placed_by) VALUES (%s, %s, %s, %s, %s)",
                (hid, sid, command_uuid, body.reason, user["id"]),
            )
            _audit(conn, sid, user["id"], "legal_hold.placed", "legal_hold", str(hid), {
                "command_id": str(command_uuid) if command_uuid else None, "reason": body.reason,
            })
        return {
            "id": str(hid), "substation_id": sid,
            "command_id": str(command_uuid) if command_uuid else None,
            "reason": body.reason, "active": True,
        }

    @app.post("/admin/legal-holds/{hold_id}/release")
    def release_hold(hold_id: str, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "legal_hold:manage")
        hid = _uuid_or_404(hold_id, "hold not found")
        sid = str(user["substation_id"])
        with db_conn() as conn:
            row = conn.execute(
                "UPDATE legal_holds SET active = false, released_at = now() WHERE id = %s AND substation_id = %s AND active RETURNING id",
                (hid, sid),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="hold not found")
            _audit(conn, sid, user["id"], "legal_hold.released", "legal_hold", str(hid))
        return {"id": str(hid), "active": False}

    # ---------------- R4: retention ----------------
    @app.post("/admin/retention/run")
    def retention_run(body: RetentionIn, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "retention:manage")
        if body.data_class != "command_events":
            raise HTTPException(status_code=422, detail="unsupported data class")
        sid = str(user["substation_id"])
        with db_conn() as conn:
            policy = conn.execute(
                "SELECT retention_days FROM retention_policies WHERE data_class = %s AND substation_id = %s",
                (body.data_class, sid),
            ).fetchone()
            days = int(policy["retention_days"]) if policy else 730
            cutoff = datetime.now(timezone.utc) - timedelta(days=days)
            substation_hold = conn.execute(
                "SELECT 1 AS x FROM legal_holds WHERE substation_id = %s AND active AND command_id IS NULL LIMIT 1", (sid,)
            ).fetchone() is not None
            held = conn.execute(
                "SELECT DISTINCT command_id FROM legal_holds WHERE substation_id = %s AND active AND command_id IS NOT NULL", (sid,)
            ).fetchall()
            held_ids = [h["command_id"] for h in held]
            old_count = conn.execute(
                "SELECT count(*) AS n FROM command_events WHERE substation_id = %s AND occurred_at < %s", (sid, cutoff)
            ).fetchone()["n"]
            if substation_hold:
                skipped = old_count
                deleted = 0
            else:
                if held_ids:
                    skipped = conn.execute(
                        "SELECT count(*) AS n FROM command_events WHERE substation_id = %s AND occurred_at < %s AND command_id = ANY(%s)",
                        (sid, cutoff, held_ids),
                    ).fetchone()["n"]
                    cur = conn.execute(
                        "DELETE FROM command_events WHERE substation_id = %s AND occurred_at < %s AND NOT (command_id = ANY(%s))",
                        (sid, cutoff, held_ids),
                    )
                else:
                    skipped = 0
                    cur = conn.execute(
                        "DELETE FROM command_events WHERE substation_id = %s AND occurred_at < %s", (sid, cutoff)
                    )
                deleted = int(cur.rowcount)
            _audit(conn, sid, user["id"], "retention.run", "command_events", "", {
                "deleted": deleted, "skipped_legal_hold": skipped, "data_class": body.data_class,
            })
        return {"deleted": deleted, "skipped_legal_hold": skipped}

    # ---------------- R4: exports ----------------
    @app.post("/exports", status_code=201)
    def create_export(
        body: ExportIn,
        authorization: Optional[str] = Header(None),
        x_grid_device: Optional[str] = Header(None, alias="X-Grid-Device"),
    ):
        user = _current_user(authorization)
        _require(user, "export:manage")
        device = (x_grid_device or "").strip()
        if not device or len(device) > 64:
            raise HTTPException(status_code=422, detail="X-Grid-Device header required")
        cid = _uuid_or_404(body.command_id, "command not found")
        sid = str(user["substation_id"])
        eid = uuid.uuid4()
        with db_conn() as conn:
            row = conn.execute(
                "SELECT 1 AS x FROM commands WHERE id = %s AND substation_id = %s AND status <> 'erased'", (cid, sid)
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="command not found")
            conn.execute(
                "INSERT INTO export_jobs (id, substation_id, command_id, purpose, requested_by, status, requested_device) "
                "VALUES (%s, %s, %s, %s, %s, 'pending_approval', %s)",
                (eid, sid, cid, body.purpose, user["id"], device),
            )
            _audit(conn, sid, user["id"], "export.created", "export", str(eid), {
                "command_id": str(cid), "purpose": body.purpose,
            })
        return {"id": str(eid), "status": "pending_approval"}

    @app.post("/exports/{export_id}/approve")
    def approve_export(
        export_id: str,
        authorization: Optional[str] = Header(None),
        x_grid_device: Optional[str] = Header(None, alias="X-Grid-Device"),
    ):
        user = _current_user(authorization)
        _require(user, "export:approve")
        eid = _uuid_or_404(export_id, "export not found")
        sid = str(user["substation_id"])
        device = (x_grid_device or "").strip()
        with db_conn() as conn:
            job = conn.execute(
                "SELECT * FROM export_jobs WHERE id = %s AND substation_id = %s FOR UPDATE", (eid, sid)
            ).fetchone()
            if not job:
                raise HTTPException(status_code=404, detail="export not found")
            if job["status"] != "pending_approval":
                raise HTTPException(status_code=409, detail="export is not pending approval")
            if not device or len(device) > 64:
                raise HTTPException(status_code=403, detail="approval requires a device header")
            if str(job["requested_by"]) == str(user["id"]):
                raise HTTPException(status_code=403, detail="self approval is forbidden")
            if job.get("requested_device") and device == job["requested_device"]:
                raise HTTPException(status_code=403, detail="approval requires a different device")
            cmd = conn.execute(
                "SELECT * FROM commands WHERE id = %s AND substation_id = %s AND status <> 'erased'",
                (job["command_id"], sid),
            ).fetchone()
            if not cmd:
                raise HTTPException(status_code=409, detail="command no longer available")
            command_obj = _command(conn, cmd, {**user, "permissions": frozenset({"pii:read"})})
            document = {
                "export_id": str(eid),
                "purpose": job["purpose"],
                "command": command_obj,
            }
            blob = crypto.encrypt_export(sid, str(eid), json.dumps(document, default=str))
            os.makedirs(settings.export_dir, exist_ok=True)
            file_path = os.path.join(settings.export_dir, str(eid) + ".enc")
            with open(file_path, "wb") as fh:
                fh.write(blob)
            expires_at = datetime.now(timezone.utc) + timedelta(days=7)
            conn.execute(
                "UPDATE export_jobs SET status = 'ready', approved_by = %s, approved_device = %s, file_path = %s, "
                "expires_at = %s, approved_at = now() WHERE id = %s AND substation_id = %s",
                (user["id"], device, file_path, expires_at, eid, sid),
            )
            _audit(conn, sid, user["id"], "export.approved", "export", str(eid), {"command_id": str(job["command_id"])})
        return {"id": str(eid), "status": "ready", "expires_at": _iso(expires_at)}

    @app.get("/exports/{export_id}/download")
    def download_export(export_id: str, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "export:manage")
        eid = _uuid_or_404(export_id, "export not found")
        sid = str(user["substation_id"])
        with db_conn() as conn:
            job = conn.execute(
                "SELECT * FROM export_jobs WHERE id = %s AND substation_id = %s", (eid, sid)
            ).fetchone()
            if not job:
                raise HTTPException(status_code=404, detail="export not found")
            if job["status"] != "ready":
                raise HTTPException(status_code=409, detail="export is not ready")
            if not job.get("expires_at") or job["expires_at"] <= datetime.now(timezone.utc):
                raise HTTPException(status_code=410, detail="export expired")
            try:
                with open(job["file_path"], "rb") as fh:
                    blob = fh.read()
                document = json.loads(crypto.decrypt_export(sid, str(eid), blob))
            except (OSError, ValueError):
                raise HTTPException(status_code=409, detail="export unavailable")
            _audit(conn, sid, user["id"], "export.downloaded", "export", str(eid), {"command_id": str(job["command_id"])})
            return document

    # ---------------- R4: deletions ----------------
    @app.post("/deletions", status_code=201)
    def create_deletion(body: DeletionIn, authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "deletion:manage")
        cid = _uuid_or_404(body.command_id, "command not found")
        sid = str(user["substation_id"])
        did = uuid.uuid4()
        with db_conn() as conn:
            row = conn.execute(
                "SELECT * FROM commands WHERE id = %s AND substation_id = %s AND status <> 'erased' FOR UPDATE", (cid, sid)
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="command not found")
            if _is_held(conn, sid, cid):
                raise HTTPException(status_code=409, detail="command is under legal hold")
            _apply_erasure(conn, sid, cid)
            conn.execute(
                "INSERT INTO deletion_requests (id, substation_id, command_id, reason, status, requested_by, completed_at) "
                "VALUES (%s, %s, %s, %s, 'completed', %s, now())",
                (did, sid, cid, body.reason, user["id"]),
            )
            _audit(conn, sid, user["id"], "deletion.completed", "deletion", str(did), {
                "command_id": str(cid), "reason": body.reason,
            })
        return {"id": str(did), "status": "completed"}

    # ---------------- R4: permission review ----------------
    @app.get("/admin/permissions/review")
    def permissions_review(authorization: Optional[str] = Header(None)):
        user = _current_user(authorization)
        _require(user, "permission:review")
        sid = str(user["substation_id"])
        cutoff = datetime.now(timezone.utc) - timedelta(days=90)
        with db_conn() as conn:
            rows = conn.execute(
                "SELECT id, email, role, is_active, last_login_at FROM users WHERE substation_id = %s ORDER BY email", (sid,)
            ).fetchall()
        stale = []
        sod = []
        admin_users = 0
        for r in rows:
            perms = permissions_for(r["role"])
            if r["is_active"] and r["last_login_at"] is not None and r["last_login_at"] < cutoff:
                stale.append({
                    "email": r["email"], "user_id": str(r["id"]), "role": r["role"],
                    "last_login_at": _iso(r["last_login_at"]),
                })
            if "export:manage" in perms and "export:approve" in perms:
                sod.append({
                    "email": r["email"], "user_id": str(r["id"]), "role": r["role"],
                    "permissions": sorted(perms),
                })
            if r["is_active"] and r["role"] == "admin":
                admin_users += 1
        return {
            "ok": True,
            "stale_accounts": stale,
            "sod_conflicts": sod,
            "admin_users": admin_users,
            "summary": {
                "users_total": len(rows),
                "stale_count": len(stale),
                "sod_count": len(sod),
            },
        }

    return app


app = create_app()
