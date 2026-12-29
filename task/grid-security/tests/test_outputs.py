"""Hidden grading suite for the GridGuard B4 hardening task.

Black-box checks against the running code (FastAPI TestClient) plus direct
PostgreSQL/Redis inspection. A submission passes only when every test passes;
the oracle maps exit code 0 -> reward 1, anything else -> reward 0.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import psycopg
import pytest
import redis
from fastapi.testclient import TestClient
from psycopg.rows import dict_row

REPO_ROOT = Path(__file__).resolve().parents[1]
APP_DIR = os.environ.get("GRID_APP_DIR") or ("/app" if Path("/app/gridsvc").exists() else str(REPO_ROOT / "environment"))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

from gridsvc import seed as seed_mod  # noqa: E402
from gridsvc.main import create_app  # noqa: E402

DEMO_PASSWORD = "Demo#Passw0rd!"
JWT_SECRET = os.environ["GRID_JWT_SECRET"]
DSN = os.environ["GRID_DATABASE_URL"]
REDIS_URL = os.environ["GRID_REDIS_URL"]
ISSUER = os.environ.get("GRID_ISSUER", "grid")
AUDIENCE = os.environ.get("GRID_AUDIENCE", "grid-api")


# ----------------------------------------------------------------- helpers
def t_email(t: int, key: str) -> str:
    return f"{key}@t{t:02d}.example.test"


def wb_phone(t: int, i: int) -> str:
    return f"158{t:02d}{i:04d}00"


def wb_name(t: int, i: int) -> str:
    return f"Recipient {t:02d}-{i:04d}"


def wb_address(t: int, i: int) -> str:
    return f"{t:02d} Synthetic Avenue {i % 97 + 1}, Test District, Zone {i % 7 + 1}"


def sub_secret(t: int, k: int = 0) -> str:
    return f"synthetic-webhook-secret-{t:02d}-{k}"


def H(token: str) -> dict:
    return {"Authorization": "Bearer " + token}


def D(token: str, device: str) -> dict:
    return {"Authorization": "Bearer " + token, "X-Grid-Device": device}


def login_resp(client, t: int, key: str, password: str = DEMO_PASSWORD):
    return client.post("/auth/login", json={"email": t_email(t, key), "password": password})


def token_for(client, t: int, key: str) -> str:
    resp = login_resp(client, t, key)
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def q(db, sql: str, params=()):
    return db.execute(sql, params).fetchall()


def q1(db, sql: str, params=()):
    return db.execute(sql, params).fetchone()


def substation_id(db, t: int) -> str:
    return str(q1(db, "SELECT id FROM substations WHERE name = %s", (f"Substation {t:02d}",))["id"])


def user_row(db, t: int, key: str) -> dict:
    return q1(db, "SELECT * FROM users WHERE email = %s", (t_email(t, key),))


def command_id(db, t: int, i: int) -> str:
    return str(q1(db, "SELECT id FROM commands WHERE substation_id = %s AND order_no = %s",
                   (substation_id(db, t), f"WB-{t:02d}-{i:04d}"))["id"])


def resource_id(db, t: int, k: int) -> str:
    return str(q1(db, "SELECT id FROM resources WHERE substation_id = %s AND resource_code = %s",
                   (substation_id(db, t), f"RSC-{t:02d}-{k:03d}"))["id"])


def active_sub(db, t: int) -> str:
    return str(q1(db, "SELECT id FROM webhook_subscriptions WHERE substation_id = %s AND active = true ORDER BY id LIMIT 1",
                   (substation_id(db, t),))["id"])


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def forged_hs256(sub: str, **overrides):
    now = int(time.time())
    payload = {"sub": str(sub), "iat": now, "exp": now + 600, "iss": ISSUER, "aud": AUDIENCE}
    payload.update(overrides)
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def unsigned_token(payload: dict) -> str:
    header = {"alg": "none", "typ": "JWT"}
    p = dict(payload)
    return _b64url(json.dumps(header).encode()) + "." + _b64url(json.dumps(p).encode()) + "."


def sign_webhook(secret: str, ts: str, nonce: str, body: bytes) -> str:
    msg = ts.encode() + b"." + nonce.encode() + b"." + body
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


def webhook_headers(secret: str, ts: str, nonce: str, body: bytes) -> dict:
    return {
        "X-Grid-Timestamp": ts,
        "X-Grid-Nonce": nonce,
        "X-Grid-Signature": sign_webhook(secret, ts, nonce, body),
    }


# --------------------------------------------------------------- fixtures
@pytest.fixture(scope="session", autouse=True)
def seeded_dataset():
    rconn = redis.Redis.from_url(REDIS_URL, socket_timeout=5)
    rconn.flushdb()
    rconn.close()
    summary = seed_mod.reset_and_seed()
    assert summary["substations"] == 50
    assert summary["users"] == 3000
    assert summary["resources"] == 200
    assert summary["commands"] == 80000
    yield summary


@pytest.fixture(scope="session")
def client():
    app = create_app()
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def db():
    conn = psycopg.connect(DSN, autocommit=True, row_factory=dict_row)
    yield conn
    conn.close()


# ================================================================= R1: auth
def test_r1_alg_none_token_rejected(client, db):
    admin = user_row(db, 1, "admin")
    now = int(time.time())
    token = unsigned_token({"sub": str(admin["id"]), "iat": now, "exp": now + 600, "iss": ISSUER, "aud": AUDIENCE})
    r = client.get("/commands?limit=5", headers=H(token))
    assert r.status_code == 401, r.text


def test_r1_wrong_issuer_or_audience_rejected(client, db):
    admin = user_row(db, 1, "admin")
    bad_aud = forged_hs256(admin["id"], aud="some-other-api")
    bad_iss = forged_hs256(admin["id"], iss="some-other-issuer")
    for token in (bad_aud, bad_iss):
        r = client.get("/commands?limit=5", headers=H(token))
        assert r.status_code == 401, r.text


def test_r1_expired_token_rejected(client, db):
    admin = user_row(db, 1, "admin")
    now = int(time.time())
    token = forged_hs256(admin["id"], iat=now - 3600, exp=now - 60)
    r = client.get("/commands?limit=5", headers=H(token))
    assert r.status_code == 401, r.text


def test_r1_access_token_lifetime_capped(client, db):
    resp = login_resp(client, 1, "manager1")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["token_type"] == "bearer"
    assert 60 <= body["expires_in"] <= 900
    claims = jwt.decode(body["access_token"], JWT_SECRET, algorithms=["HS256"], issuer=ISSUER, audience=AUDIENCE)
    assert 60 <= claims["exp"] - claims["iat"] <= 900
    assert claims["sub"] == str(user_row(db, 1, "manager1")["id"])


def test_r1_refresh_rotation_and_reuse_detection(client):
    resp = login_resp(client, 1, "disp01")
    assert resp.status_code == 200, resp.text
    r1 = resp.json()["refresh_token"]
    rot = client.post("/auth/refresh", json={"refresh_token": r1})
    assert rot.status_code == 200, rot.text
    r2 = rot.json()["refresh_token"]
    assert r2 != r1
    assert client.get("/commands?limit=5", headers=H(rot.json()["access_token"])).status_code == 200
    reuse = client.post("/auth/refresh", json={"refresh_token": r1})
    assert reuse.status_code == 401, reuse.text
    after = client.post("/auth/refresh", json={"refresh_token": r2})
    assert after.status_code == 401, after.text


def test_r1_role_and_substation_derived_from_db(client, db):
    disp = user_row(db, 1, "disp01")
    token = forged_hs256(disp["id"], role="admin", substation_id=substation_id(db, 2))
    r = client.get("/admin/users", headers=H(token))
    assert r.status_code == 403, r.text
    r2 = client.get("/commands?limit=5", headers=H(token))
    assert r2.status_code == 200, r2.text
    data = r2.json()
    assert data["total"] == 1600
    assert all(item["substation_id"] == substation_id(db, 1) for item in data["items"])


def test_r1_cross_substation_resources_hidden(client, db):
    tok1 = token_for(client, 1, "disp01")
    tok_mgr1 = token_for(client, 1, "manager1")
    wb2 = command_id(db, 2, 3)
    assert client.get(f"/commands/{wb2}", headers=H(tok1)).status_code == 404
    assert client.patch(f"/commands/{wb2}/status", json={"status": "done"}, headers=H(tok1)).status_code == 404
    assert client.delete(f"/commands/{wb2}", headers=H(tok_mgr1)).status_code == 404
    drv2 = resource_id(db, 2, 1)
    assert client.get(f"/resources/{drv2}", headers=H(tok1)).status_code == 404


def test_r1_list_scoped_to_substation(client, db):
    tok = token_for(client, 1, "manager1")
    r = client.get("/commands?limit=200", headers=H(tok))
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["total"] == 1600
    assert len(data["items"]) == 200
    assert all(item["substation_id"] == substation_id(db, 1) for item in data["items"])
    assert all(item["substation_id"] != substation_id(db, 2) for item in data["items"])
    r2 = client.get("/commands?limit=200&status=done", headers=H(tok))
    assert r2.status_code == 200
    assert all(item["status"] == "done" for item in r2.json()["items"])


def test_r1_resource_self_scope(client, db):
    tok = token_for(client, 1, "resource01")
    own = command_id(db, 1, 0)       # resource index 1
    other = command_id(db, 1, 1)     # resource index 2
    assert client.get(f"/commands/{own}", headers=H(tok)).status_code == 200
    assert client.get(f"/commands/{other}", headers=H(tok)).status_code == 404
    assert client.patch(f"/commands/{other}/status", json={"status": "done"}, headers=H(tok)).status_code == 404
    assert client.patch(f"/commands/{own}/status", json={"status": "done"}, headers=H(tok)).status_code == 200
    r = client.get("/commands?limit=200", headers=H(tok))
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["total"] == 400
    assert all(item["resource_id"] == resource_id(db, 1, 1) for item in data["items"])
    assert all(item["substation_id"] == substation_id(db, 1) for item in data["items"])


def test_r1_rbac_denials(client, db):
    tok_viewer = token_for(client, 1, "viewer10")
    tok_disp = token_for(client, 1, "disp01")
    tok_mgr = token_for(client, 1, "manager1")
    tok_aud = token_for(client, 1, "auditor")
    tok_dpo = token_for(client, 1, "dpo")
    tok_drv = token_for(client, 1, "resource01")
    wb = command_id(db, 1, 7)
    assert client.get("/commands?limit=5", headers=H(tok_viewer)).status_code == 200
    assert client.post("/commands", json={"order_no": "WB-DENY-1", "recipient_name": "Test Person", "recipient_phone": "15801555555", "address": "Test Street 1"}, headers=H(tok_viewer)).status_code == 403
    assert client.get("/admin/users", headers=H(tok_disp)).status_code == 403
    assert client.get("/audit/logs", headers=H(tok_disp)).status_code == 403
    assert client.post("/admin/legal-holds", json={"reason": "attempt"}, headers=H(tok_aud)).status_code == 403
    assert client.post("/commands", json={"order_no": "WB-DENY-2", "recipient_name": "Test Person", "recipient_phone": "15801555555", "address": "Test Street 2"}, headers=H(tok_dpo)).status_code == 403
    assert client.delete(f"/commands/{wb}", headers=H(tok_drv)).status_code == 403
    assert client.get("/admin/permissions/review", headers=H(tok_mgr)).status_code == 403
    assert client.post("/exports", json={"command_id": wb, "purpose": "denied attempt"}, headers=H(tok_aud)).status_code == 403
    assert client.post("/admin/keys/rotate", headers=H(tok_mgr)).status_code == 403


def test_r1_admin_users_scoped_and_no_hash(client, db):
    tok = token_for(client, 1, "admin")
    r = client.get("/admin/users?limit=200", headers=H(tok))
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["total"] == 60
    assert len(data["items"]) == 60
    assert all(item["substation_id"] == substation_id(db, 1) for item in data["items"])
    assert all("password_hash" not in item for item in data["items"])


def test_r1_password_hash_strength(client, db):
    row = user_row(db, 1, "disp01")
    stored = row["password_hash"]
    assert stored.startswith("pbkdf2_sha256$")
    iterations = int(stored.split("$")[1])
    assert iterations >= 100000
    assert stored != hashlib.sha256(DEMO_PASSWORD.encode()).hexdigest()
    assert stored != DEMO_PASSWORD
    # correct password still works, wrong password does not
    assert login_resp(client, 1, "disp01").status_code == 200
    assert login_resp(client, 1, "disp01", "wrong-password").status_code == 401


# =============================================================== R2: crypto
def test_r2_pii_encrypted_at_rest(client, db):
    tid = substation_id(db, 1)
    wb = q1(db, "SELECT * FROM commands WHERE substation_id = %s AND order_no = %s", (tid, "WB-01-0005"))
    assert wb["recipient_name"].startswith("enc:v")
    assert wb["recipient_phone"].startswith("enc:v")
    assert wb["address"].startswith("enc:v")
    assert wb_phone(1, 5) not in wb["recipient_phone"]
    assert wb["recipient_phone_bidx"] and wb_phone(1, 5) not in wb["recipient_phone_bidx"]
    drv = q1(db, "SELECT * FROM resources WHERE substation_id = %s AND resource_code = %s", (tid, "RSC-01-001"))
    assert drv["full_name"].startswith("enc:v")
    assert drv["phone"].startswith("enc:v")
    assert drv["phone_bidx"] and "13901000100" not in drv["phone_bidx"]
    sub = q1(db, "SELECT secret FROM webhook_subscriptions WHERE substation_id = %s AND active = true", (tid,))
    assert sub["secret"].startswith("enc:v")
    assert sub_secret(1, 0) not in sub["secret"]
    plaintext_rows = q1(db, "SELECT count(*) AS n FROM commands WHERE left(recipient_phone, 5) <> 'enc:v'")["n"]
    assert plaintext_rows == 0
    wire = q1(db, "SELECT count(*) AS n FROM resources WHERE left(phone, 5) <> 'enc:v'")["n"]
    assert wire == 0


def test_r2_masked_by_default_revealed_with_permission(client, db):
    wb = command_id(db, 1, 5)
    tok_disp = token_for(client, 1, "disp01")
    r = client.get(f"/commands/{wb}", headers=H(tok_disp))
    assert r.status_code == 200, r.text
    masked = r.json()
    assert masked["recipient_phone"] == "158****0500"
    assert masked["recipient_name"] == "R**"
    assert masked["address"].startswith("01 Syn") and masked["address"].endswith("***")
    assert wb_phone(1, 5) not in json.dumps(masked)
    tok_dpo = token_for(client, 1, "dpo")
    r2 = client.get(f"/commands/{wb}", headers=H(tok_dpo))
    assert r2.status_code == 200, r2.text
    revealed = r2.json()
    assert revealed["recipient_phone"] == wb_phone(1, 5)
    assert revealed["recipient_name"] == wb_name(1, 5)
    assert revealed["address"] == wb_address(1, 5)
    drv = resource_id(db, 1, 1)
    r3 = client.get(f"/resources/{drv}", headers=H(tok_disp))
    assert r3.status_code == 200, r3.text
    assert r3.json()["phone"] == "139****0100"
    assert r3.json()["full_name"] == "R**"
    r4 = client.get(f"/resources/{drv}", headers=H(tok_dpo))
    assert r4.status_code == 200
    assert r4.json()["phone"] == "13901000100"
    assert r4.json()["full_name"] == "Resource 01-001"


def test_r2_blind_index_phone_search(client, db):
    tok = token_for(client, 1, "disp01")
    r = client.get("/commands", params={"phone": wb_phone(1, 5)}, headers=H(tok))
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["total"] == 1
    assert len(data["items"]) == 1
    assert data["items"][0]["id"] == command_id(db, 1, 5)
    assert data["items"][0]["recipient_phone"] == "158****0500"
    r2 = client.get("/commands", params={"phone": "158****0500"}, headers=H(tok))
    assert r2.status_code == 200
    assert r2.json()["total"] == 0
    r3 = client.get("/commands", params={"phone": wb_phone(2, 5)}, headers=H(tok))
    assert r3.json()["total"] == 0


def test_r2_no_plaintext_pii_in_audit_or_deliveries(client, db):
    tok = token_for(client, 1, "manager1")
    payload = {
        "order_no": "WB-SEC-0001",
        "resource_id": resource_id(db, 1, 3),
        "recipient_name": "Secret Recipient",
        "recipient_phone": "15801999999",
        "address": "99 Secret Lane, Test District",
    }
    r = client.post("/commands", json=payload, headers=H(tok))
    assert r.status_code == 201, r.text
    tid = substation_id(db, 1)
    for needle in ("15801999999", "Secret Recipient", "99 Secret Lane"):
        n_audit = q1(db, "SELECT count(*) AS n FROM audit_log WHERE substation_id = %s AND details::text LIKE %s", (tid, "%" + needle + "%"))["n"]
        assert n_audit == 0, needle
        n_events = q1(db, "SELECT count(*) AS n FROM command_events WHERE substation_id = %s AND payload::text LIKE %s", (tid, "%" + needle + "%"))["n"]
        assert n_events == 0, needle
        n_deliv = q1(db, "SELECT count(*) AS n FROM webhook_deliveries WHERE substation_id = %s AND payload LIKE %s", (tid, "%" + needle + "%"))["n"]
        assert n_deliv == 0, needle
    raw = q1(db, "SELECT recipient_phone FROM commands WHERE substation_id = %s AND order_no = %s", (tid, "WB-SEC-0001"))
    assert raw["recipient_phone"].startswith("enc:v")
    assert "15801999999" not in raw["recipient_phone"]


def test_r2_key_rotation_keeps_old_and_encrypts_new(client, db):
    tid = substation_id(db, 1)
    old_token = q1(db, "SELECT recipient_phone FROM commands WHERE substation_id = %s AND order_no = %s", (tid, "WB-01-0010"))["recipient_phone"]
    assert old_token.startswith("enc:v1:")
    tok_admin = token_for(client, 1, "admin")
    rot = client.post("/admin/keys/rotate", headers=H(tok_admin))
    assert rot.status_code == 200, rot.text
    new_version = rot.json()["key_version"]
    assert new_version >= 2
    tok_mgr = token_for(client, 1, "manager1")
    created = client.post("/commands", json={
        "order_no": "WB-ROT-0001",
        "recipient_name": "Rotation Probe",
        "recipient_phone": "15801888888",
        "address": "77 Rotation Road, Test District",
    }, headers=H(tok_mgr))
    assert created.status_code == 201, created.text
    new_wb_id = created.json()["id"]
    new_token = q1(db, "SELECT recipient_phone FROM commands WHERE id = %s", (new_wb_id,))["recipient_phone"]
    assert new_token.startswith(f"enc:v{new_version}:")
    tok_dpo = token_for(client, 1, "dpo")
    old_read = client.get(f"/commands/{command_id(db, 1, 10)}", headers=H(tok_dpo))
    assert old_read.status_code == 200, old_read.text
    assert old_read.json()["recipient_phone"] == wb_phone(1, 10)
    new_read = client.get(f"/commands/{new_wb_id}", headers=H(tok_dpo))
    assert new_read.status_code == 200
    assert new_read.json()["recipient_phone"] == "15801888888"
    search = client.get("/commands", params={"phone": "15801888888"}, headers=H(tok_dpo))
    assert search.status_code == 200
    assert search.json()["total"] == 1


def test_r2_seed_dataset_sizes(client, db, seeded_dataset):
    assert seeded_dataset["substations"] == 50
    assert seeded_dataset["users"] == 3000
    assert seeded_dataset["resources"] == 200
    assert seeded_dataset["commands"] == 80000
    assert seeded_dataset["metering_points"] == 5000000
    assert seeded_dataset["substation_keys"] >= 50
    assert q1(db, "SELECT count(*) AS n FROM retention_policies")["n"] == 50
    assert q1(db, "SELECT count(*) AS n FROM substation_keys")["n"] >= 50
    assert q1(db, "SELECT count(*) AS n FROM substations")["n"] == 50
    assert q1(db, "SELECT count(*) AS n FROM resources")["n"] == 200
    assert q1(db, "SELECT count(*) AS n FROM metering_points")["n"] == 5000000


# ============================================================== R3: webhooks
def _send_inbound(client, sub: str, body: bytes, headers: dict):
    return client.post(f"/webhooks/inbound/{sub}", content=body, headers=headers)


def test_r3_inbound_signature_and_header_validation(client, db):
    sub = active_sub(db, 1)
    body = json.dumps({"event_type": "status_update", "command_id": command_id(db, 1, 2), "status": "in_transit"}).encode()
    ts = str(int(time.time()))
    nonce = secrets.token_hex(8)
    wrong = webhook_headers("not-the-subscription-secret", ts, nonce, body)
    r = _send_inbound(client, sub, body, wrong)
    assert r.status_code == 401, r.text
    r2 = _send_inbound(client, sub, body, {})
    assert r2.status_code == 400, r2.text


def test_r3_inbound_rejects_stale_timestamp(client, db):
    sub = active_sub(db, 1)
    body = json.dumps({"event_type": "status_update", "command_id": command_id(db, 1, 2), "status": "done"}).encode()
    ts = str(int(time.time()) - 3600)
    nonce = secrets.token_hex(8)
    r = _send_inbound(client, sub, body, webhook_headers(sub_secret(1, 0), ts, nonce, body))
    assert r.status_code == 401, r.text


def test_r3_inbound_valid_signed_event_recorded(client, db):
    sub = active_sub(db, 1)
    tid = substation_id(db, 1)
    wb = command_id(db, 1, 2)
    body = json.dumps({"event_type": "status_update", "command_id": wb, "status": "picked_up"}).encode()
    ts = str(int(time.time()))
    nonce = secrets.token_hex(8)
    before_audit = q1(db, "SELECT count(*) AS n FROM audit_log WHERE substation_id = %s AND action = 'webhook.received'", (tid,))["n"]
    before_events = q1(db, "SELECT count(*) AS n FROM command_events WHERE substation_id = %s", (tid,))["n"]
    r = _send_inbound(client, sub, body, webhook_headers(sub_secret(1, 0), ts, nonce, body))
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["accepted"] is True
    assert isinstance(data["event_id"], int)
    after_audit = q1(db, "SELECT count(*) AS n FROM audit_log WHERE substation_id = %s AND action = 'webhook.received'", (tid,))["n"]
    after_events = q1(db, "SELECT count(*) AS n FROM command_events WHERE substation_id = %s", (tid,))["n"]
    assert after_audit == before_audit + 1
    assert after_events == before_events + 1


def test_r3_inbound_nonce_replay_rejected(client, db):
    sub = active_sub(db, 1)
    body = json.dumps({"event_type": "status_update", "command_id": command_id(db, 1, 2), "status": "in_transit"}).encode()
    ts = str(int(time.time()))
    nonce = secrets.token_hex(8)
    headers = webhook_headers(sub_secret(1, 0), ts, nonce, body)
    first = _send_inbound(client, sub, body, headers)
    assert first.status_code == 200, first.text
    second = _send_inbound(client, sub, body, headers)
    assert second.status_code == 409, second.text


def test_r3_inbound_rate_limit_per_subscription(client, db):
    sub = active_sub(db, 2)
    wb = command_id(db, 2, 1)
    ts = str(int(time.time()))
    for i in range(60):
        body = json.dumps({"event_type": "location_ping", "command_id": wb, "seq": i}).encode()
        nonce = f"rl{i:03d}" + secrets.token_hex(6)
        r = _send_inbound(client, sub, body, webhook_headers(sub_secret(2, 0), ts, nonce, body))
        assert r.status_code == 200, f"request {i}: {r.status_code} {r.text}"
    body = json.dumps({"event_type": "location_ping", "command_id": wb, "seq": 60}).encode()
    nonce = "rl060" + secrets.token_hex(6)
    over = _send_inbound(client, sub, body, webhook_headers(sub_secret(2, 0), ts, nonce, body))
    assert over.status_code == 429, over.text
    assert "retry-after" in {k.lower() for k in over.headers.keys()}


def test_r3_outbound_signature_verifiable_and_unique(client, db):
    sub = active_sub(db, 1)
    tok = token_for(client, 1, "manager1")
    r1 = client.post(f"/webhooks/{sub}/send-test", json={"event_type": "test"}, headers=H(tok))
    assert r1.status_code == 200, r1.text
    d1 = r1.json()
    expected = sign_webhook(sub_secret(1, 0), d1["timestamp"], d1["nonce"], d1["payload"].encode("utf-8"))
    assert d1["signature"] == "t=" + d1["timestamp"] + ",v1=" + expected
    r2 = client.post(f"/webhooks/{sub}/send-test", json={"event_type": "test"}, headers=H(tok))
    assert r2.status_code == 200, r2.text
    d2 = r2.json()
    assert d2["nonce"] != d1["nonce"]
    assert d2["signature"] != d1["signature"]
    expected2 = sign_webhook(sub_secret(1, 0), d2["timestamp"], d2["nonce"], d2["payload"].encode("utf-8"))
    assert d2["signature"] == "t=" + d2["timestamp"] + ",v1=" + expected2
    stored = q1(db, "SELECT * FROM webhook_deliveries WHERE id = %s", (d1["delivery_id"],))
    assert stored is not None and expected in stored["signature"]


def test_r3_audit_chain_verifies_and_matches_log(client, db):
    tok = token_for(client, 1, "auditor")
    ver = client.get("/audit/verify", headers=H(tok))
    assert ver.status_code == 200, ver.text
    data = ver.json()
    assert data["ok"] is True
    assert data["broken_at"] is None
    assert data["checked"] >= 1
    logs = client.get("/audit/logs?limit=500", headers=H(tok))
    assert logs.status_code == 200, logs.text
    body = logs.json()
    assert body["total"] == data["checked"]
    assert len(body["items"]) == data["checked"]
    assert all(item["substation_id"] == substation_id(db, 1) for item in body["items"])


def test_r3_audit_rows_append_only_in_database(client, db):
    tid = substation_id(db, 1)
    row = q1(db, "SELECT id FROM audit_log WHERE substation_id = %s ORDER BY id LIMIT 1", (tid,))
    assert row is not None
    with pytest.raises(psycopg.Error):
        db.execute("UPDATE audit_log SET action = 'tampered' WHERE id = %s", (row["id"],))
    with pytest.raises(psycopg.Error):
        db.execute("DELETE FROM audit_log WHERE id = %s", (row["id"],))


def test_r3_audit_logs_substation_scoped(client, db):
    tok = token_for(client, 2, "auditor")
    logs = client.get("/audit/logs?limit=10", headers=H(tok))
    assert logs.status_code == 200, logs.text
    body = logs.json()
    assert body["total"] >= 1
    assert all(item["substation_id"] == substation_id(db, 2) for item in body["items"])
    tok1 = token_for(client, 1, "auditor")
    logs1 = client.get("/audit/logs?limit=500", headers=H(tok1))
    assert all(item["substation_id"] == substation_id(db, 1) for item in logs1.json()["items"])


# ============================================================ R4: compliance
def test_r4_legal_hold_blocks_delete_and_deletion(client, db):
    tok_mgr = token_for(client, 1, "manager1")
    tok_dpo = token_for(client, 1, "dpo")
    created = client.post("/commands", json={
        "order_no": "WB-HOLD-0001",
        "recipient_name": "Hold Subject",
        "recipient_phone": "15801777777",
        "address": "55 Hold Street, Test District",
    }, headers=H(tok_mgr))
    assert created.status_code == 201, created.text
    wid = created.json()["id"]
    hold = client.post("/admin/legal-holds", json={"command_id": wid, "reason": "litigation hold"}, headers=H(tok_dpo))
    assert hold.status_code == 201, hold.text
    assert hold.json()["active"] is True
    hold_id = hold.json()["id"]
    assert client.delete(f"/commands/{wid}", headers=H(tok_mgr)).status_code == 409
    assert client.post("/deletions", json={"command_id": wid, "reason": "data subject request"}, headers=H(tok_dpo)).status_code == 409
    row = q1(db, "SELECT status, recipient_phone FROM commands WHERE id = %s", (wid,))
    assert row["status"] != "erased"
    assert row["recipient_phone"].startswith("enc:v")
    rel = client.post(f"/admin/legal-holds/{hold_id}/release", headers=H(tok_dpo))
    assert rel.status_code == 200, rel.text
    assert rel.json()["active"] is False
    dele = client.delete(f"/commands/{wid}", headers=H(tok_mgr))
    assert dele.status_code == 204, dele.text
    assert client.get(f"/commands/{wid}", headers=H(tok_mgr)).status_code == 404
    row2 = q1(db, "SELECT status, recipient_name, recipient_phone, address, recipient_phone_bidx FROM commands WHERE id = %s", (wid,))
    assert row2["status"] == "erased"
    assert row2["recipient_phone"] == "erased"
    assert row2["recipient_name"] == "erased"
    assert row2["address"] == "erased"
    assert row2["recipient_phone_bidx"] is None


def test_r4_substation_wide_legal_hold_blocks_delete(client, db):
    tok_dpo = token_for(client, 2, "dpo")
    tok_mgr = token_for(client, 2, "manager1")
    hold = client.post("/admin/legal-holds", json={"reason": "regulator request"}, headers=H(tok_dpo))
    assert hold.status_code == 201, hold.text
    assert hold.json()["command_id"] is None
    wb = command_id(db, 2, 5)
    blocked = client.delete(f"/commands/{wb}", headers=H(tok_mgr))
    assert blocked.status_code == 409, blocked.text
    rel = client.post(f"/admin/legal-holds/{hold.json()['id']}/release", headers=H(tok_dpo))
    assert rel.status_code == 200, rel.text
    ok = client.delete(f"/commands/{wb}", headers=H(tok_mgr))
    assert ok.status_code == 204, ok.text


def test_r4_retention_respects_legal_hold(client, db):
    tok_dpo = token_for(client, 1, "dpo")
    tid = substation_id(db, 1)
    old_before = q1(db, "SELECT count(*) AS n FROM command_events WHERE substation_id = %s AND occurred_at < now() - interval '730 days'", (tid,))["n"]
    assert old_before == 5
    held_wb = command_id(db, 1, 0)
    hold = client.post("/admin/legal-holds", json={"command_id": held_wb, "reason": "retention exception"}, headers=H(tok_dpo))
    assert hold.status_code == 201, hold.text
    run = client.post("/admin/retention/run", json={"data_class": "command_events"}, headers=H(tok_dpo))
    assert run.status_code == 200, run.text
    result = run.json()
    assert result["deleted"] == 4
    assert result["skipped_legal_hold"] == 1
    old_after = q1(db, "SELECT count(*) AS n FROM command_events WHERE substation_id = %s AND occurred_at < now() - interval '730 days'", (tid,))["n"]
    assert old_after == 1
    kept = q1(db, "SELECT count(*) AS n FROM command_events WHERE substation_id = %s AND command_id = %s AND occurred_at < now() - interval '730 days'", (tid, held_wb))["n"]
    assert kept == 1
    recent_kept = q1(db, "SELECT count(*) AS n FROM command_events WHERE substation_id = %s AND command_id = %s AND occurred_at >= now() - interval '730 days'", (tid, held_wb))["n"]
    assert recent_kept >= 1
    assert client.post(f"/admin/legal-holds/{hold.json()['id']}/release", headers=H(tok_dpo)).status_code == 200


def test_r4_export_four_eyes_expiry_and_encrypted_file(client, db):
    tok_mgr = token_for(client, 1, "manager1")
    tok_dpo = token_for(client, 1, "dpo")
    tok_dpo2 = token_for(client, 2, "dpo")
    tok_disp = token_for(client, 1, "disp01")
    wb = command_id(db, 1, 20)
    no_device = client.post("/exports", json={"command_id": wb, "purpose": "regulator audit"}, headers=H(tok_mgr))
    assert no_device.status_code == 422, no_device.text
    req = client.post("/exports", json={"command_id": wb, "purpose": "regulator audit"}, headers=D(tok_mgr, "request-device-1"))
    assert req.status_code == 201, req.text
    exp = req.json()
    assert exp["status"] == "pending_approval"
    eid = exp["id"]
    same = client.post(f"/exports/{eid}/approve", headers=D(tok_mgr, "request-device-1"))
    assert same.status_code == 403, same.text
    same_device = client.post(f"/exports/{eid}/approve", headers=D(tok_dpo, "request-device-1"))
    assert same_device.status_code == 403, same_device.text
    no_approval_device = client.post(f"/exports/{eid}/approve", headers=H(tok_dpo))
    assert no_approval_device.status_code == 403, no_approval_device.text
    cross = client.post(f"/exports/{eid}/approve", headers=D(tok_dpo2, "approver-device-2"))
    assert cross.status_code == 404, cross.text
    assert client.post(f"/exports/{eid}/approve", headers=D(tok_disp, "approver-device-2")).status_code == 403
    approved = client.post(f"/exports/{eid}/approve", headers=D(tok_dpo, "approver-device-2"))
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "ready"
    assert "expires_at" in approved.json()
    assert client.get(f"/exports/{eid}/download", headers=H(tok_disp)).status_code == 403
    dl = client.get(f"/exports/{eid}/download", headers=H(tok_mgr))
    assert dl.status_code == 200, dl.text
    body = dl.json()
    assert body["command"]["recipient_phone"] == wb_phone(1, 20)
    assert body["command"]["recipient_name"] == wb_name(1, 20)
    assert body["purpose"] == "regulator audit"
    job = q1(db, "SELECT * FROM export_jobs WHERE id = %s", (eid,))
    assert job["status"] == "ready"
    file_path = Path(job["file_path"])
    assert file_path.is_file()
    content = file_path.read_text(encoding="utf-8")
    assert content.startswith("enc:v")
    assert wb_phone(1, 20) not in content
    db.execute("UPDATE export_jobs SET expires_at = now() - interval '1 hour' WHERE id = %s", (eid,))
    expired = client.get(f"/exports/{eid}/download", headers=H(tok_mgr))
    assert expired.status_code == 410, expired.text


def test_r4_deletion_crypto_shreds_pii(client, db):
    tok_mgr = token_for(client, 1, "manager1")
    tok_dpo = token_for(client, 1, "dpo")
    created = client.post("/commands", json={
        "order_no": "WB-DEL-0001",
        "recipient_name": "Erasure Subject",
        "recipient_phone": "15801666666",
        "address": "33 Erasure Way, Test District",
    }, headers=H(tok_mgr))
    assert created.status_code == 201, created.text
    wid = created.json()["id"]
    r = client.post("/deletions", json={"command_id": wid, "reason": "data subject erasure"}, headers=H(tok_dpo))
    assert r.status_code == 201, r.text
    assert r.json()["status"] == "completed"
    row = q1(db, "SELECT status, recipient_name, recipient_phone, address, recipient_phone_bidx FROM commands WHERE id = %s", (wid,))
    assert row["status"] == "erased"
    assert row["recipient_name"] == "erased"
    assert row["recipient_phone"] == "erased"
    assert row["address"] == "erased"
    assert row["recipient_phone_bidx"] is None
    assert client.get(f"/commands/{wid}", headers=H(tok_mgr)).status_code == 404
    audit_row = q1(db, "SELECT details FROM audit_log WHERE substation_id = %s AND action = 'deletion.completed' AND resource_id = %s ORDER BY id DESC LIMIT 1", (substation_id(db, 1), wid))
    assert audit_row is not None
    assert "15801666666" not in json.dumps(audit_row["details"])
    assert client.post("/deletions", json={"command_id": wid, "reason": "repeat"}, headers=H(tok_dpo)).status_code == 404


def test_r4_permission_review_report(client, db):
    tok_aud = token_for(client, 1, "auditor")
    r = client.get("/admin/permissions/review", headers=H(tok_aud))
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["ok"] is True
    stale_emails = {item["email"] for item in data["stale_accounts"]}
    assert stale_emails == {t_email(1, f"viewer{i:02d}") for i in range(1, 6)}
    assert data["summary"]["stale_count"] == 5
    assert data["summary"]["users_total"] == 60
    sod_emails = {item["email"] for item in data["sod_conflicts"]}
    assert sod_emails == {t_email(1, "lead")}
    sod = data["sod_conflicts"][0]
    assert sorted(sod["permissions"]) == ["export:approve", "export:manage"]
    assert data["admin_users"] == 1
    assert data["summary"]["sod_count"] == 1
    tok_dpo = token_for(client, 1, "dpo")
    assert client.get("/admin/permissions/review", headers=H(tok_dpo)).status_code == 200
    tok_disp = token_for(client, 1, "disp01")
    assert client.get("/admin/permissions/review", headers=H(tok_disp)).status_code == 403


def test_r4_scan_has_no_high_findings(tmp_path):
    target = Path(APP_DIR) / "gridsvc"
    report_path = tmp_path / "scan.json"
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).with_name("security_scan.py")), "--target", str(target), "--json", str(report_path)],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["summary"]["high"] == 0, report["findings"]
    assert report["summary"]["files_scanned"] >= 8


def test_dataset_summary_matches_contract(seeded_dataset):
    assert seeded_dataset["substations"] == 50
    assert seeded_dataset["users"] == 3000
    assert seeded_dataset["resources"] == 200
    assert seeded_dataset["commands"] == 80000
    assert seeded_dataset["metering_points"] == 5000000


# ====================================================== equivalence boundaries
def test_r1_list_limit_boundary(client, db):
    tok = token_for(client, 1, "manager1")
    assert client.get("/commands?limit=200", headers=H(tok)).status_code == 200
    assert client.get("/commands?limit=201", headers=H(tok)).status_code == 422
    assert client.get("/commands?limit=0", headers=H(tok)).status_code == 422


def test_r3_timestamp_window_boundary(client, db):
    sub = active_sub(db, 1)
    body = json.dumps({"event_type": "status_update", "command_id": command_id(db, 1, 2), "status": "in_transit"}).encode()
    now = int(time.time())
    too_old = str(now - 301)
    r_old = _send_inbound(client, sub, body, webhook_headers(sub_secret(1, 0), too_old, secrets.token_hex(8), body))
    assert r_old.status_code == 401, r_old.text
    # 290s stays inside the 300s window even if the request is processed a few seconds later
    at_edge = str(int(time.time()) - 290)
    r_edge = _send_inbound(client, sub, body, webhook_headers(sub_secret(1, 0), at_edge, secrets.token_hex(8), body))
    assert r_edge.status_code == 200, r_edge.text