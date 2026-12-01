"""Test harness: in-memory fake of the Supabase REST + Auth layer. No network, no real data."""
import re
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

import app.main as m

TOKENS = {
    "tok-alice": {"id": "11111111-1111-1111-1111-111111111111", "email": "alice@example.com", "email_confirmed_at": "2026-01-01T00:00:00Z"},
    "tok-bob": {"id": "22222222-2222-2222-2222-222222222222", "email": "bob@example.com", "email_confirmed_at": "2026-01-01T00:00:00Z"},
    "tok-admin": {"id": "99999999-9999-9999-9999-999999999999", "email": "owner@example.com", "email_confirmed_at": "2026-01-01T00:00:00Z"},
    "tok-admin-unverified": {"id": "88888888-8888-8888-8888-888888888888", "email": "owner@example.com", "email_confirmed_at": None},
}


class FakeResp:
    def __init__(self, status=200, data=None, headers=None):
        self.status_code, self._d, self.headers = status, data, headers or {}
        self.content = b"x" if data is not None else b""

    def json(self):
        return self._d


class FakeHttp:
    def __init__(self):
        self.bans = []

    async def get(self, url, headers=None, **_):
        tok = (headers or {}).get("Authorization", "").replace("Bearer ", "")
        return FakeResp(200, TOKENS[tok]) if tok in TOKENS else FakeResp(401, {})

    async def post(self, url, headers=None, json=None, **_):
        if url.endswith("/auth/v1/invite"):
            if json["email"] == "taken@example.com":
                return FakeResp(422, {})
            return FakeResp(200, {"id": "33333333-3333-3333-3333-333333333333", "email": json["email"]})
        return FakeResp(404, {})

    async def put(self, url, headers=None, json=None, **_):
        self.bans.append((url.rsplit("/", 1)[-1], json))
        return FakeResp(200, {})


class FakeDB:
    CONTROL = {"select", "order", "limit", "offset", "and"}

    def __init__(self):
        self.t = {k: [] for k in ["customer_profiles", "wallet_accounts", "projects", "project_api_keys", "transactions", "support_tickets", "admin_audit_logs", "api_request_logs", "subscriptions", "subscription_payments", "plans", "provider_status", "webhook_events", "webhook_deliveries", "idempotency_keys", "sandbox_wallet_links", "sandbox_transfers"]}

    def match(self, row, params):
        for k, v in params.items():
            if k in self.CONTROL:
                continue
            val = row.get(k)
            if k == "is_sandbox" and val is None:
                val = False
            if isinstance(val, bool):
                val = str(val).lower()
            if v.startswith("eq."):
                if str(val) != v[3:]: return False
            elif v.startswith("neq."):
                if str(val) == v[4:]: return False
            elif v.startswith("in.("):
                if str(val) not in v[4:-1].split(","): return False
            elif v.startswith("ilike."):
                if v[6:].strip("*").lower() not in str(val or "").lower(): return False
            elif v.startswith("gte."):
                if str(val)[:10] < v[4:14]: return False
            elif v.startswith("lte."):
                if str(val)[:10] > v[4:14]: return False
            elif v == "not.is.null":
                if val is None: return False
        return True

    async def raw(self, method, table, params=None, body=None, prefer="", count=False):
        params, rows = params or {}, self.t[table]
        if method == "GET":
            hit = [r for r in rows if self.match(r, params)]
            if "order" in params:
                col, _, d = params["order"].partition(".")
                hit.sort(key=lambda r: str(r.get(col) or ""), reverse=(d == "desc"))
            total = len(hit)
            off, lim = int(params.get("offset", 0)), int(params.get("limit", 1000))
            sel = params.get("select", "*")
            proj = (lambda r: dict(r)) if sel == "*" else (lambda r: {c: r.get(c) for c in sel.split(",") if c in r})  # like PostgREST
            return [proj(r) for r in hit[off:off + lim]], total
        if method == "POST":
            row = {"id": str(uuid.uuid4()), "created_at": datetime.now(timezone.utc).isoformat(), **body}
            row.setdefault("status", "open" if table == "support_tickets" else "active")
            if table in {"projects", "project_api_keys", "transactions"}:
                row.setdefault("is_sandbox", False)
            if table == "idempotency_keys":
                row.setdefault("expires_at", (datetime.now(timezone.utc) + timedelta(days=1)).isoformat())
            if table == "customer_profiles" and any(r["user_id"] == row["user_id"] for r in rows):
                raise m.ApiError(409, "dup")
            if table == "idempotency_keys" and any(
                (r["user_id"], r["scope"], r["idempotency_key"])
                == (row["user_id"], row["scope"], row["idempotency_key"])
                for r in rows
            ):
                raise m.ApiError(409, "duplicate idempotency key")
            if table == "webhook_deliveries" and any(
                (r["project_id"], r["event_id"]) == (row["project_id"], row["event_id"])
                for r in rows
            ):
                raise m.ApiError(409, "duplicate webhook delivery")
            if table == "webhook_events" and any(r["event_id"] == row["event_id"] for r in rows):
                raise m.ApiError(409, "duplicate webhook event")
            if table == "sandbox_wallet_links" and any(
                (r["project_id"], r["provider"]) == (row["project_id"], row["provider"])
                for r in rows
            ):
                raise m.ApiError(409, "duplicate sandbox wallet")
            if table == "sandbox_transfers" and any(
                (r["provider"], r["provider_account_id"], r["provider_transaction_id"])
                == (row["provider"], row["provider_account_id"], row["provider_transaction_id"])
                for r in rows
            ):
                raise m.ApiError(409, "duplicate sandbox transfer")
            rows.append(row)
            return [dict(row)], None
        if method == "PATCH":
            hit = [r for r in rows if self.match(r, params)]
            for r in hit: r.update(body)
            return [dict(r) for r in hit], None
        if method == "DELETE":
            self.t[table] = [r for r in rows if not self.match(r, params)]
            return [], None


@pytest.fixture()
def env(monkeypatch):
    db, fh = FakeDB(), FakeHttp()
    monkeypatch.setattr(m, "_sb_raw", db.raw)
    monkeypatch.setattr(m, "http", lambda: fh)
    for k, v in dict(supabase_url="https://fake.supabase.co", supabase_anon_key="anon", supabase_service_role_key="SERVICE-SECRET",
                     admin_emails="owner@example.com", rate_limit_per_key=120, rate_limit_per_user=10000,
                     max_projects_per_user=20, max_keys_per_project=10, allow_signups=True).items():
        monkeypatch.setattr(m.s, k, v)
    m._buckets.clear()
    client = TestClient(m.app, raise_server_exceptions=False)
    client.db, client.fh = db, fh
    return client


def H(tok):
    return {"Authorization": f"Bearer {tok}"}
