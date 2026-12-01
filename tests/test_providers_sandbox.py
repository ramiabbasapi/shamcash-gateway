from datetime import datetime, timedelta, timezone

import pytest
from cryptography.fernet import Fernet

import app.main as m
from app.providers.matching import MATCH_RESULTS, match_transaction
from app.providers.sham_cash import ShamCashAdapter
from app.providers.syriatel_cash import SyriatelCashAdapter
from app.providers.base import ProviderUnavailable
from tests.conftest import H


@pytest.mark.parametrize(
    ("expected", "observed", "duplicate", "result"),
    [
        ({"transaction_id": "tx", "amount": "10", "receiver": "shop"}, {"transaction_id": "tx", "amount": "10", "receiver": "shop", "confirmed": True, "trusted_source": True}, False, "MATCHED"),
        ({"transaction_id": "tx", "amount": "10", "receiver": "shop"}, {"transaction_id": "tx", "amount": "10", "receiver": "shop", "confirmed": False, "trusted_source": True}, False, "PENDING"),
        ({"transaction_id": "tx", "amount": "10", "receiver": "shop"}, None, False, "NOT_FOUND"),
        ({"transaction_id": "tx", "amount": "10", "receiver": "shop"}, {"transaction_id": "tx", "amount": "9", "receiver": "shop", "confirmed": True, "trusted_source": True}, False, "AMOUNT_MISMATCH"),
        ({"transaction_id": "tx", "amount": "10", "receiver": "shop"}, {"transaction_id": "tx", "amount": "10", "receiver": "shop", "confirmed": True, "trusted_source": True}, True, "DUPLICATE"),
        ({"transaction_id": "tx", "amount": "10", "receiver": "shop"}, {"transaction_id": "", "amount": "10", "receiver": "shop", "confirmed": True, "trusted_source": True}, False, "INVALID_TRANSACTION"),
        ({"transaction_id": "tx", "amount": "10", "receiver": "shop"}, {"transaction_id": "tx", "amount": "10", "receiver": "elsewhere", "confirmed": True, "trusted_source": True}, False, "WRONG_RECEIVER"),
        ({"transaction_id": "tx", "amount": "10", "receiver": "shop", "expires_at": "2020-01-01T00:00:00+00:00"}, {"transaction_id": "tx", "amount": "10", "receiver": "shop", "confirmed": True, "trusted_source": True}, False, "EXPIRED"),
    ],
)
def test_match_engine_all_eight_results(expected, observed, duplicate, result):
    assert result in MATCH_RESULTS
    assert match_transaction(expected, observed, duplicate=duplicate) == result


@pytest.mark.parametrize("adapter_type", [ShamCashAdapter, SyriatelCashAdapter])
@pytest.mark.parametrize(
    "method,args",
    [
        ("start_link", ("sandbox",)),
        ("check_link", ("sandbox",)),
        ("fetch_transactions", ("sandbox",)),
        ("get_transaction", ("sandbox", "tx")),
    ],
)
def test_provider_adapters_never_fake_integration(adapter_type, method, args):
    import asyncio

    adapter = adapter_type()
    assert adapter.status["state"] == "PENDING_INTEGRATION"
    with pytest.raises(ProviderUnavailable):
        asyncio.run(getattr(adapter, method)(*args))


def test_sandbox_is_isolated_and_never_credits(env):
    env.get("/v1/me", headers=H("tok-alice"))
    sandbox = env.post(
        "/v1/sandbox/projects",
        json={"name": "Sandbox shop", "project_type": "store"},
        headers=H("tok-alice"),
    ).json()
    project_id = sandbox["id"]
    assert sandbox["is_sandbox"] is True
    assert sandbox["label"] == "بيانات تجريبية"
    assert env.get("/v1/projects", headers=H("tok-alice")).json() == []
    assert env.get(f"/v1/projects/{project_id}", headers=H("tok-alice")).status_code == 404
    assert env.get(f"/v1/sandbox/projects/{project_id}", headers=H("tok-bob")).status_code == 404

    linked = env.post(
        f"/v1/sandbox/projects/{project_id}/wallet/link",
        json={"provider": "shamcash"},
        headers=H("tok-alice"),
    )
    assert linked.status_code == 200 and linked.json()["is_sandbox"] is True
    key = env.post(
        f"/v1/sandbox/projects/{project_id}/keys",
        json={"label": "test key"},
        headers=H("tok-alice"),
    ).json()["key"]
    assert key.startswith("sc_test_")
    assert env.get("/v1/public/project", headers={"X-API-Key": key}).status_code == 401
    assert env.get("/v1/sandbox/public/project", headers={"X-API-Key": key}).json()["data"]["is_sandbox"] is True

    matched = env.post(
        f"/v1/sandbox/projects/{project_id}/transfers",
        json={"transaction_id": "sandbox-tx-1", "amount": 10, "receiver": "merchant"},
        headers=H("tok-alice"),
    )
    assert matched.status_code == 200
    assert matched.json()["match_result"] == "MATCHED"
    assert matched.json()["credited"] is False
    duplicate = env.post(
        f"/v1/sandbox/projects/{project_id}/transfers",
        json={"transaction_id": "sandbox-tx-1", "amount": 10, "receiver": "merchant"},
        headers=H("tok-alice"),
    )
    assert duplicate.json()["match_result"] == "DUPLICATE"
    sandbox_response = env.get("/v1/sandbox/public/transfers", headers={"X-API-Key": key}).json()
    assert sandbox_response["data"]["is_sandbox"] is True
    assert sandbox_response["data"]["items"][0]["is_sandbox"] is True


def test_sandbox_webhook_is_labeled_and_secret_is_idempotent(env, monkeypatch):
    monkeypatch.setattr(m.s, "webhook_encryption_key", Fernet.generate_key().decode())
    env.get("/v1/me", headers=H("tok-alice"))
    project = env.post(
        "/v1/sandbox/projects",
        json={"name": "Sandbox hooks", "project_type": "website", "webhook_url": "https://example.com/hook"},
        headers=H("tok-alice"),
    ).json()
    secret_headers = {**H("tok-alice"), "Idempotency-Key": "sandbox-secret-01"}
    secret_path = f"/v1/sandbox/projects/{project['id']}/webhook/secret"
    first = env.post(secret_path, headers=secret_headers)
    replay = env.post(secret_path, headers=secret_headers)
    assert first.json()["secret"] == replay.json()["secret"]
    assert first.json()["secret"] not in str(env.db.t["idempotency_keys"])

    queued = env.post(f"/v1/sandbox/projects/{project['id']}/webhook/test", headers=H("tok-alice"))
    assert queued.status_code == 200 and queued.json()["is_sandbox"] is True
    assert env.db.t["webhook_deliveries"][0]["payload"]["data"]["is_sandbox"] is True


def test_sandbox_transfer_api_returns_nonmatching_cases(env):
    env.get("/v1/me", headers=H("tok-alice"))
    project = env.post("/v1/sandbox/projects", json={"name": "Test transfers"}, headers=H("tok-alice")).json()
    path = f"/v1/sandbox/projects/{project['id']}/wallet/link"
    env.post(path, json={"provider": "shamcash"}, headers=H("tok-alice"))
    transfers = f"/v1/sandbox/projects/{project['id']}/transfers"
    cases = [
        ({"transaction_id": "amt", "amount": 8, "expected_amount": 9, "receiver": "shop"}, "AMOUNT_MISMATCH"),
        ({"transaction_id": "pending", "amount": 8, "receiver": "shop", "confirmed": False}, "PENDING"),
        ({"transaction_id": "missing", "amount": 8, "receiver": "shop", "found": False}, "NOT_FOUND"),
        ({"transaction_id": "receiver", "amount": 8, "receiver": "other", "expected_receiver": "shop"}, "WRONG_RECEIVER"),
        ({"transaction_id": "expired", "amount": 8, "receiver": "shop", "expires_at": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()}, "EXPIRED"),
        ({"transaction_id": "invalid", "amount": 0, "receiver": "shop", "malformed": True}, "INVALID_TRANSACTION"),
    ]
    for body, result in cases:
        response = env.post(transfers, json=body, headers=H("tok-alice"))
        assert response.status_code == 200, response.text
        assert response.json()["match_result"] == result
        assert response.json()["credited"] is False
