"""Tests for subscriptions, entitlement, webhook signing/SSRF guard, and manual payments.
Runs against the in-memory fake in conftest.py. No network, no real data."""
import hashlib
import hmac
from datetime import datetime, timedelta, timezone

import app.main as m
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
