"""Tests for subscriptions, entitlement, webhook signing/SSRF guard, and manual payments.
Runs against the in-memory fake in conftest.py. No network, no real data."""
import asyncio
import hashlib
import hmac
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import app.main as m
from cryptography.fernet import Fernet
from tests.conftest import H


def test_signature_matches_hmac_over_timestamp_and_body():
    body = b'{"id":"evt_1"}'
    expected = "sha256=" + hmac.new(b"whsec_x", b"1700000000." + body, hashlib.sha256).hexdigest()
    assert m.sign_payload("whsec_x", 1700000000, body) == expected


def test_backoff_grows_and_is_capped():
    assert m.backoff_seconds(1) == 30
    assert m.backoff_seconds(2) == 60
    assert m.backoff_seconds(3) == 120
    assert m.backoff_seconds(50) == 6 * 3600


def test_subscription_state_expired_trial_is_not_entitled():
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    st = m.subscription_state({"status": "TRIAL", "trial_ends_at": past, "plan_code": "standard_monthly"})
    assert st["status"] == "EXPIRED" and st["entitled"] is False


def test_subscription_state_active_is_entitled_and_legacy_is_grace():
    future = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
    assert m.subscription_state({"status": "ACTIVE", "ends_at": future, "plan_code": "standard_monthly"})["entitled"] is True
    assert m.subscription_state(None)["entitled"] is True  # legacy accounts keep access


def test_subscription_events_emit_on_activation_and_read_time_expiry(env):
    env.get("/v1/me", headers=H("tok-alice"))
    project = env.post(
        "/v1/projects",
        json={"name": "Billing events", "project_type": "website", "webhook_url": "https://example.com/hook"},
        headers=H("tok-alice"),
    ).json()
    project_row = next(row for row in env.db.t["projects"] if row["id"] == project["id"])
    project_row["webhook_secret_encrypted"] = "encrypted-test"
    project_row["webhook_events"] = ["subscription.activated", "subscription.expired"]
    uid = "11111111-1111-1111-1111-111111111111"
    headers = {**H("tok-admin"), "Idempotency-Key": "subscription-events-01"}
    path = f"/v1/admin/users/{uid}/subscription"
    response = env.post(path, json={"action": "activate", "months": 1}, headers=headers)
    assert response.status_code == 200
    active = next(row for row in env.db.t["subscriptions"] if row["id"] == response.json()["subscription_id"])
    active["ends_at"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()

    env.get("/v1/account/subscription", headers=H("tok-alice"))
    env.get("/v1/account/subscription", headers=H("tok-alice"))
    event_types = [delivery["event_type"] for delivery in env.db.t["webhook_deliveries"]]
    assert event_types.count("subscription.activated") == 1
    assert event_types.count("subscription.expired") == 1


def test_webhook_url_rejects_http_and_private_addresses(env):
    env.get("/v1/me", headers=H("tok-alice"))
    for bad in ["http://example.com/hook", "https://localhost/hook", "https://10.0.0.5/hook", "https://169.254.169.254/latest"]:
        r = env.post("/v1/projects", json={"name": "Bot Project", "project_type": "telegram_bot", "webhook_url": bad}, headers=H("tok-alice"))
        assert r.status_code == 422, bad


def test_expired_subscription_blocks_developer_api(env):
    env.get("/v1/me", headers=H("tok-alice"))
    p = env.post("/v1/projects", json={"name": "Store Project", "project_type": "store"}, headers=H("tok-alice")).json()
    key = env.post(f"/v1/projects/{p['id']}/keys", json={"label": "main key"}, headers=H("tok-alice")).json()["key"]
    assert env.get("/v1/public/transactions", headers={"X-API-Key": key}).status_code == 200
    env.db.t["subscriptions"].append({"id": "s1", "user_id": "11111111-1111-1111-1111-111111111111", "plan_code": "standard_monthly",
                                      "status": "SUSPENDED", "created_at": "2099-01-01T00:00:00+00:00"})
    r = env.get("/v1/public/transactions", headers={"X-API-Key": key})
    assert r.status_code == 402
    assert r.json()["error"]["code"] == "SUBSCRIPTION_INACTIVE"


def test_admin_can_grant_and_non_admin_cannot(env):
    env.get("/v1/me", headers=H("tok-alice"))
    uid = "11111111-1111-1111-1111-111111111111"
    assert env.post(f"/v1/admin/users/{uid}/subscription", json={"action": "activate", "months": 1, "free": True}, headers=H("tok-alice")).status_code == 403
    r = env.post(f"/v1/admin/users/{uid}/subscription", json={"action": "activate", "months": 1, "free": True}, headers=H("tok-admin"))
    assert r.status_code == 200 and r.json()["status"] == "ACTIVE"


def test_manual_payment_reference_cannot_be_credited_twice(env):
    env.get("/v1/me", headers=H("tok-alice"))
    uid = "11111111-1111-1111-1111-111111111111"
    body = {"amount_cents": 500, "months": 1, "reference": "PAY-0001"}
    assert env.post(f"/v1/admin/users/{uid}/payments", json=body, headers=H("tok-admin")).status_code == 200
    assert env.post(f"/v1/admin/users/{uid}/payments", json=body, headers=H("tok-admin")).status_code == 409


def test_idempotency_replays_subscription_response_and_rejects_changed_request(env):
    env.get("/v1/me", headers=H("tok-alice"))
    uid = "11111111-1111-1111-1111-111111111111"
    headers = {**H("tok-admin"), "Idempotency-Key": "sub-change-0001"}
    path = f"/v1/admin/users/{uid}/subscription"
    body = {"action": "activate", "months": 1, "free": True}
    first = env.post(path, json=body, headers=headers)
    count_after_first = len(env.db.t["subscriptions"])
    replay = env.post(path, json=body, headers=headers)
    assert first.status_code == replay.status_code == 200
    assert first.json() == replay.json()
    assert len(env.db.t["subscriptions"]) == count_after_first
    changed = env.post(path, json={**body, "months": 2}, headers=headers)
    assert changed.status_code == 409
    assert changed.json()["code"] == "IDEMPOTENCY_CONFLICT"
    assert len(env.db.t["subscriptions"]) == count_after_first


def test_expired_idempotency_record_can_be_reused(env):
    env.get("/v1/me", headers=H("tok-alice"))
    uid = "11111111-1111-1111-1111-111111111111"
    headers = {**H("tok-admin"), "Idempotency-Key": "expired-key-0001"}
    path = f"/v1/admin/users/{uid}/subscription"
    body = {"action": "activate", "months": 1, "free": True}
    first = env.post(path, json=body, headers=headers).json()
    claim = env.db.t["idempotency_keys"][0]
    claim["expires_at"] = "2000-01-01T00:00:00+00:00"
    second = env.post(path, json=body, headers=headers).json()
    assert first["subscription_id"] != second["subscription_id"]
    assert len(env.db.t["idempotency_keys"]) == 1


def test_webhook_secret_idempotency_replays_without_plaintext_storage(env, monkeypatch):
    monkeypatch.setattr(m.s, "webhook_encryption_key", Fernet.generate_key().decode())
    env.get("/v1/me", headers=H("tok-alice"))
    project = env.post(
        "/v1/projects",
        json={"name": "Webhook Project", "project_type": "website", "webhook_url": "https://example.com/hook"},
        headers=H("tok-alice"),
    ).json()
    headers = {**H("tok-alice"), "Idempotency-Key": "secret-create-01"}
    path = f"/v1/projects/{project['id']}/webhook/secret"
    first = env.post(path, headers=headers)
    replay = env.post(path, headers=headers)
    assert first.status_code == replay.status_code == 200
    assert first.json()["secret"] == replay.json()["secret"]
    assert first.json()["secret"] not in str(env.db.t["idempotency_keys"])


def test_webhook_attempt_eight_is_the_final_attempt(env, monkeypatch):
    project_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    delivery_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
    env.db.t["projects"].append({
        "id": project_id,
        "user_id": "11111111-1111-1111-1111-111111111111",
        "status": "active",
        "webhook_url": "https://example.com/hook",
        "webhook_secret_encrypted": "not-used-by-mocked-send",
    })
    env.db.t["webhook_deliveries"].append({
        "id": delivery_id,
        "project_id": project_id,
        "user_id": "11111111-1111-1111-1111-111111111111",
        "event_id": "evt_test",
        "event_type": "payment.pending",
        "payload": {"id": "evt_test"},
        "status": "pending",
        "attempts": m.WEBHOOK_MAX_ATTEMPTS - 1,
        "next_attempt_at": "2000-01-01T00:00:00+00:00",
    })
    calls = []

    async def failed_send(*_):
        calls.append(True)
        return False, 503, "HTTP 503"

    monkeypatch.setattr(m, "_send", failed_send)
    assert asyncio.run(m.process_due()) == 1
    delivery = env.db.t["webhook_deliveries"][0]
    assert len(calls) == 1
    assert delivery["attempts"] == m.WEBHOOK_MAX_ATTEMPTS
    assert delivery["status"] == "failed"


def test_webhook_delivery_to_local_receiver_validates_signature(env, monkeypatch):
    received = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):
            payload = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            received.append((dict(self.headers), payload))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = httpx.AsyncClient()
    monkeypatch.setattr(m, "http", lambda: client)
    monkeypatch.setattr(m.s, "webhook_encryption_key", Fernet.generate_key().decode())
    signing_secret = "whsec_local_receiver_test"
    project = {
        "webhook_url": f"http://127.0.0.1:{server.server_port}/receiver",
        "webhook_secret_encrypted": Fernet(m.s.webhook_encryption_key.encode()).encrypt(signing_secret.encode()).decode(),
    }
    delivery = {
        "event_id": "evt_local_test",
        "event_type": "payment.pending",
        "payload": {"id": "evt_local_test", "type": "payment.pending", "data": {"is_sandbox": True}},
    }
    try:
        success, status, error = asyncio.run(m._send(delivery, project))
    finally:
        asyncio.run(client.aclose())
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert success is True and status == 204 and error is None
    headers, body = received[0]
    timestamp = int(headers["X-Gateway-Timestamp"])
    assert headers["X-Gateway-Event-Id"] == "evt_local_test"
    assert headers["X-Gateway-Signature"] == m.sign_payload(signing_secret, timestamp, body)


def test_webhook_worker_runs_inside_application_lifespan(env, monkeypatch):
    monkeypatch.setattr(m.s, "worker_enabled", True)
    monkeypatch.setattr(m.s, "worker_interval_seconds", 0.01)
    monkeypatch.setitem(m.WORKER_STATE, "last_run_at", None)

    async def run_worker_briefly():
        async with m.lifespan(m.app):
            await asyncio.sleep(0.04)

    asyncio.run(run_worker_briefly())
    assert m.WORKER_STATE["last_run_at"] is not None
