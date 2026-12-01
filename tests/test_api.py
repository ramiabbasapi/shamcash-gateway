import asyncio
import hashlib

import pytest
import app.main as m
from tests.conftest import H


def mk_project(c, tok="tok-alice", name="Bot"):
    r = c.post("/v1/projects", json={"name": name, "project_type": "telegram_bot"}, headers=H(tok))
    assert r.status_code == 200, r.text
    return r.json()


def mk_key(c, pid, tok="tok-alice", scopes=None):
    body = {"label": "prod"} | ({"scopes": scopes} if scopes else {})
    r = c.post(f"/v1/projects/{pid}/keys", json=body, headers=H(tok))
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------------- basics
def test_health_and_headers(env):
    r = env.get("/health")
    assert r.json() == {"status": "ok", "version": "2.4.0"}
    assert r.headers["x-request-id"].startswith("req_")
    assert r.headers["x-frame-options"] == "DENY" and "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_docs_disabled_and_config_safe(env):
    assert env.get("/docs").status_code == 404 and env.get("/openapi.json").status_code == 404
    assert "SERVICE-SECRET" not in env.get("/config").text and "service_role" not in env.get("/config").text


def test_ready_reports_db(env):
    assert env.get("/health/ready").json()["database"] == "ok"


def test_startup_fails_clearly_when_required_settings_are_missing(env, monkeypatch):
    monkeypatch.setattr(m.s, "supabase_url", "")
    monkeypatch.setattr(m.s, "supabase_anon_key", "")
    monkeypatch.setattr(m.s, "supabase_service_role_key", "")

    async def start_without_settings():
        async with m.lifespan(m.app):
            pass

    with pytest.raises(RuntimeError, match="SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY"):
        asyncio.run(start_without_settings())


def test_index_served_and_static(env):
    assert env.get("/").status_code == 200
    assert env.get("/static/app.js").status_code == 200 and env.get("/static/app.css").status_code == 200


def test_no_secrets_or_infra_names_in_frontend(env):
    for path in ("/", "/static/app.js", "/static/app.css"):
        body = env.get(path).text.lower()
        for bad in ("service_role", "railway", "github.com", "service-secret"):
            assert bad not in body, (path, bad)


# ------------------------------------------------------------------ auth
def test_auth_required_and_bad_token(env):
    assert env.get("/v1/me").status_code == 401
    assert env.get("/v1/me", headers=H("nope")).status_code == 401


def test_profile_autocreated_and_update(env):
    assert env.get("/v1/me", headers=H("tok-alice")).json()["user"]["status"] == "active"
    assert env.patch("/v1/me", json={"display_name": "Alice A"}, headers=H("tok-alice")).status_code == 200
    assert env.get("/v1/me", headers=H("tok-alice")).json()["profile"]["display_name"] == "Alice A"


# ---------------------------------------------------- projects / isolation
def test_project_crud_and_validation(env):
    p = mk_project(env)
    assert env.patch(f"/v1/projects/{p['id']}", json={"name": "Renamed", "project_type": "store"}, headers=H("tok-alice")).json()["name"] == "Renamed"
    assert env.post("/v1/projects", json={"name": "x", "project_type": "bogus"}, headers=H("tok-alice")).status_code in (422,)
    assert env.post("/v1/projects", json={"name": "Okay", "project_type": "other", "webhook_url": "http://insecure.example/h"}, headers=H("tok-alice")).status_code == 422
    assert env.delete(f"/v1/projects/{p['id']}", headers=H("tok-alice")).json() == {"deleted": True}
    assert env.get("/v1/projects", headers=H("tok-alice")).json() == []


def test_project_limit(env, monkeypatch):
    monkeypatch.setattr("app.main.s.max_projects_per_user", 2)
    mk_project(env, name="One"); mk_project(env, name="Two")
    assert env.post("/v1/projects", json={"name": "Three", "project_type": "other"}, headers=H("tok-alice")).json()["code"] == "LIMIT_REACHED"


def test_idor_other_users_project_is_404(env):
    p = mk_project(env)
    k = mk_key(env, p["id"])
    for call in (lambda: env.get(f"/v1/projects/{p['id']}", headers=H("tok-bob")),
                 lambda: env.patch(f"/v1/projects/{p['id']}", json={"name": "hack", "project_type": "other"}, headers=H("tok-bob")),
                 lambda: env.delete(f"/v1/projects/{p['id']}", headers=H("tok-bob")),
                 lambda: env.get(f"/v1/projects/{p['id']}/keys", headers=H("tok-bob")),
                 lambda: env.post(f"/v1/projects/{p['id']}/keys", json={"label": "stolen"}, headers=H("tok-bob")),
                 lambda: env.post(f"/v1/projects/{p['id']}/keys/{k['record']['id']}/revoke", headers=H("tok-bob")),
                 lambda: env.post(f"/v1/projects/{p['id']}/keys/{k['record']['id']}/rotate", headers=H("tok-bob"))):
        assert call().status_code == 404
    assert env.get("/v1/projects", headers=H("tok-bob")).json() == []
    assert env.get(f"/v1/projects/{p['id']}", headers=H("tok-alice")).status_code == 200  # still intact


def test_bad_uuid_rejected(env):
    assert env.get("/v1/projects/not-a-uuid", headers=H("tok-alice")).status_code == 422


# -------------------------------------------------------------- api keys
def test_key_shown_once_and_stored_hashed(env):
    p = mk_project(env)
    k = mk_key(env, p["id"])
    raw = k["key"]
    assert raw.startswith("sc_live_") and len(raw) > 40
    stored = env.db.t["project_api_keys"][0]
    assert stored["key_hash"] == hashlib.sha256(raw.encode()).hexdigest() and raw not in str(stored)
    listing = env.get(f"/v1/projects/{p['id']}/keys", headers=H("tok-alice")).text
    assert raw not in listing and "key_hash" not in listing


def test_key_scope_validation_and_limit(env, monkeypatch):
    p = mk_project(env)
    assert env.post(f"/v1/projects/{p['id']}/keys", json={"label": "bad", "scopes": ["admin:all"]}, headers=H("tok-alice")).status_code == 422
    monkeypatch.setattr("app.main.s.max_keys_per_project", 1)
    mk_key(env, p["id"])
    assert env.post(f"/v1/projects/{p['id']}/keys", json={"label": "second"}, headers=H("tok-alice")).json()["code"] == "LIMIT_REACHED"


def test_revoked_key_rejected_with_envelope(env):
    p = mk_project(env); k = mk_key(env, p["id"])
    assert env.get("/v1/public/wallet", headers={"X-API-Key": k["key"]}).status_code == 200
    assert env.post(f"/v1/projects/{p['id']}/keys/{k['record']['id']}/revoke", headers=H("tok-alice")).json() == {"revoked": True}
    r = env.get("/v1/public/wallet", headers={"X-API-Key": k["key"]})
    j = r.json()
    assert r.status_code == 401 and j["success"] is False and j["data"] is None and j["error"]["code"] == "INVALID_API_KEY" and j["request_id"].startswith("req_")


def test_rotate_key(env):
    p = mk_project(env); k = mk_key(env, p["id"])
    new = env.post(f"/v1/projects/{p['id']}/keys/{k['record']['id']}/rotate", headers=H("tok-alice")).json()
    assert new["key"] != k["key"]
    assert env.get("/v1/public/project", headers={"X-API-Key": k["key"]}).status_code == 401
    assert env.get("/v1/public/project", headers={"X-API-Key": new["key"]}).json()["data"]["project_id"] == p["id"]


def test_rotate_key_succeeds_at_active_key_limit(env, monkeypatch):
    monkeypatch.setattr("app.main.s.max_keys_per_project", 1)
    p = mk_project(env)
    old = mk_key(env, p["id"])
    response = env.post(
        f"/v1/projects/{p['id']}/keys/{old['record']['id']}/rotate",
        headers=H("tok-alice"),
    )
    assert response.status_code == 200
    active = [key for key in env.db.t["project_api_keys"] if key["status"] == "active"]
    assert len(active) == 1
    assert active[0]["key_hash"] != hashlib.sha256(old["key"].encode()).hexdigest()


def test_public_envelope_scope_and_missing_key(env):
    p = mk_project(env); k = mk_key(env, p["id"], scopes=["wallet:read"])
    ok = env.get("/v1/public/wallet", headers={"X-API-Key": k["key"]}).json()
    assert ok["success"] is True and ok["error"] is None and ok["data"]["link_status"] == "not_linked"
    r = env.get("/v1/public/transactions", headers={"X-API-Key": k["key"]})
    assert r.status_code == 403 and r.json()["error"]["code"] == "MISSING_SCOPE"
    assert env.get("/v1/public/wallet").json()["error"]["code"] == "INVALID_API_KEY"


def test_balance_is_never_fabricated(env):
    p = mk_project(env); k = mk_key(env, p["id"])
    r = env.get("/v1/public/balance", headers={"X-API-Key": k["key"]})
    assert r.status_code == 503 and r.json()["error"]["code"] == "PENDING_INTEGRATION" and r.json()["data"] is None
    assert env.post("/v1/wallet/link", headers=H("tok-alice")).json()["code"] == "PENDING_INTEGRATION"
    assert all(v is False for v in env.get("/v1/integration/status").json()["capabilities"].values())


def test_api_key_isolation_between_projects_and_users(env):
    pa, pb = mk_project(env, "tok-alice", "Alpha"), mk_project(env, "tok-bob", "Bravo")
    ka, kb = mk_key(env, pa["id"]), mk_key(env, pb["id"], "tok-bob")
    env.db.t["transactions"] += [{"id": "t1", "user_id": "11111111-1111-1111-1111-111111111111", "provider_transaction_id": "ALICE-TX", "amount": 5, "currency": "SYP"},
                                 {"id": "t2", "user_id": "22222222-2222-2222-2222-222222222222", "provider_transaction_id": "BOB-TX", "amount": 9, "currency": "SYP"}]
    a = env.get("/v1/public/transactions", headers={"X-API-Key": ka["key"]}).text
    b = env.get("/v1/public/transactions", headers={"X-API-Key": kb["key"]}).text
    assert "ALICE-TX" in a and "BOB-TX" not in a and "BOB-TX" in b and "ALICE-TX" not in b
    assert env.get("/v1/public/project", headers={"X-API-Key": ka["key"]}).json()["data"]["project_id"] == pa["id"]


def test_rate_limit_per_key(env, monkeypatch):
    monkeypatch.setattr("app.main.s.rate_limit_per_key", 3)
    p = mk_project(env); k = mk_key(env, p["id"])
    codes = [env.get("/v1/public/project", headers={"X-API-Key": k["key"]}).status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]
    r = env.get("/v1/public/project", headers={"X-API-Key": k["key"]})
    assert r.json()["error"]["code"] == "RATE_LIMITED" and "retry-after" in r.headers


def test_last_used_updates(env):
    p = mk_project(env); k = mk_key(env, p["id"])
    env.get("/v1/public/project", headers={"X-API-Key": k["key"]})
    assert env.db.t["project_api_keys"][0]["last_used_at"]


# ----------------------------------------------------------- transactions
def seed_tx(env):
    uid = "11111111-1111-1111-1111-111111111111"
    for i in range(30):
        env.db.t["transactions"].append({"id": f"t{i}", "user_id": uid, "provider_transaction_id": f"TX-{i:03d}", "direction": "in" if i % 2 else "out",
                                         "amount": i, "currency": "SYP", "sender_name": "=HYPERLINK(\"x\")" if i == 0 else "Sam", "occurred_at": f"2026-02-{(i % 28) + 1:02d}T10:00:00Z"})
    env.db.t["transactions"].append({"id": "other", "user_id": "22222222-2222-2222-2222-222222222222", "provider_transaction_id": "SECRET-BOB", "occurred_at": "2026-02-01T00:00:00Z"})


def test_transactions_paging_filters_isolation(env):
    seed_tx(env)
    r = env.get("/v1/transactions?limit=10&offset=0", headers=H("tok-alice")).json()
    assert r["total"] == 30 and len(r["items"]) == 10 and "SECRET-BOB" not in str(r)
    assert len(env.get("/v1/transactions?limit=10&offset=20", headers=H("tok-alice")).json()["items"]) == 10
    assert env.get("/v1/transactions?q=TX-007", headers=H("tok-alice")).json()["total"] == 1
    assert all(i["direction"] == "in" for i in env.get("/v1/transactions?direction=in&limit=50", headers=H("tok-alice")).json()["items"])
    assert env.get("/v1/transactions?date_from=2026-13x", headers=H("tok-alice")).status_code == 422
    assert env.get("/v1/transactions?q=a,b)", headers=H("tok-alice")).status_code == 422  # filter-injection attempt
    assert env.get("/v1/transactions?limit=1000", headers=H("tok-alice")).status_code == 422


def test_csv_export_neutralises_formulas(env):
    seed_tx(env)
    r = env.get("/v1/transactions/export", headers=H("tok-alice"))
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "'=HYPERLINK" in r.text and "SECRET-BOB" not in r.text and r.text.count("\n") >= 31


# ---------------------------------------------------------------- support
def test_support_tickets_private(env):
    assert env.post("/v1/support", json={"subject": "Help", "message": "I cannot sign in at all"}, headers=H("tok-alice")).json()["created"]
    assert len(env.get("/v1/support", headers=H("tok-alice")).json()) == 1 and env.get("/v1/support", headers=H("tok-bob")).json() == []
    assert env.post("/v1/support", json={"subject": "x", "message": "short"}, headers=H("tok-alice")).status_code == 422


# ------------------------------------------------------------------ admin
def test_admin_blocked_for_normal_and_unverified(env):
    for path in ("/v1/admin/summary", "/v1/admin/users", "/v1/admin/projects", "/v1/admin/tickets", "/v1/admin/audit"):
        assert env.get(path).status_code == 401
        assert env.get(path, headers=H("tok-alice")).status_code == 403
        assert env.get(path, headers=H("tok-admin-unverified")).status_code == 403
        assert env.get(path, headers=H("tok-admin")).status_code == 200


def test_admin_suspend_enforced_on_server_and_audited(env):
    p = mk_project(env); k = mk_key(env, p["id"])
    env.get("/v1/me", headers=H("tok-admin"))
    uid = "11111111-1111-1111-1111-111111111111"
    r = env.patch(f"/v1/admin/users/{uid}/status", json={"status": "suspended"}, headers=H("tok-admin")).json()
    assert r["updated"] and r["auth_ban_applied"] is True and env.fh.bans[-1] == (uid, {"ban_duration": "876000h"})
    assert env.get("/v1/projects", headers=H("tok-alice")).status_code == 403
    assert env.get("/v1/public/wallet", headers={"X-API-Key": k["key"]}).status_code == 403  # API keys stop too
    log = env.get("/v1/admin/audit", headers=H("tok-admin")).json()
    assert log[0]["action"] == "user_status_changed" and log[0]["target_user_id"] == uid
    env.patch(f"/v1/admin/users/{uid}/status", json={"status": "active"}, headers=H("tok-admin"))
    assert env.get("/v1/projects", headers=H("tok-alice")).status_code == 200


def test_admin_cannot_suspend_self_or_use_bad_status(env):
    env.get("/v1/me", headers=H("tok-admin"))
    me = "99999999-9999-9999-9999-999999999999"
    assert env.patch(f"/v1/admin/users/{me}/status", json={"status": "suspended"}, headers=H("tok-admin")).status_code == 400
    assert env.patch(f"/v1/admin/users/{me}/status", json={"status": "weird"}, headers=H("tok-admin")).status_code == 422
    assert env.patch("/v1/admin/users/1/status", json={"status": "active"}, headers=H("tok-admin")).status_code == 422


def test_admin_users_search_is_sanitised(env):
    env.get("/v1/me", headers=H("tok-alice"))
    assert env.get("/v1/admin/users?q=alice", headers=H("tok-admin")).json()[0]["user_id"].startswith("1111")
    assert env.get("/v1/admin/users?q=*),user_id.neq.x", headers=H("tok-admin")).status_code == 200


def test_admin_projects_keys_and_revoke(env):
    p = mk_project(env); k = mk_key(env, p["id"])
    projs = env.get("/v1/admin/projects", headers=H("tok-admin")).json()
    assert projs[0]["active_keys"] == 1
    keys = env.get(f"/v1/admin/projects/{p['id']}/keys", headers=H("tok-admin")).text
    assert k["key"] not in keys and "key_hash" not in keys
    assert env.post(f"/v1/admin/keys/{k['record']['id']}/revoke", headers=H("tok-alice")).status_code == 403
    assert env.post(f"/v1/admin/keys/{k['record']['id']}/revoke", headers=H("tok-admin")).json() == {"revoked": True}
    assert env.get("/v1/public/project", headers={"X-API-Key": k["key"]}).status_code == 401


def test_admin_ticket_flow(env):
    t = env.post("/v1/support", json={"subject": "Help me", "message": "Please help with my account"}, headers=H("tok-alice")).json()["ticket"]
    assert env.patch(f"/v1/admin/tickets/{t['id']}", json={"status": "resolved", "admin_reply": "Done"}, headers=H("tok-alice")).status_code == 403
    assert env.patch(f"/v1/admin/tickets/{t['id']}", json={"status": "bogus"}, headers=H("tok-admin")).status_code == 422
    assert env.patch(f"/v1/admin/tickets/{t['id']}", json={"status": "resolved", "admin_reply": "Done"}, headers=H("tok-admin")).json()["updated"]
    mine = env.get("/v1/support", headers=H("tok-alice")).json()[0]
    assert mine["status"] == "resolved" and mine["admin_reply"] == "Done"


def test_dashboard_counts(env):
    p = mk_project(env); mk_key(env, p["id"]); seed_tx(env)
    d = env.get("/v1/dashboard", headers=H("tok-alice")).json()
    assert d["projects"] == 1 and d["active_keys"] == 1 and d["transactions"] == 30 and d["wallet"]["link_status"] == "not_linked"
    assert env.get("/v1/dashboard", headers=H("tok-bob")).json()["projects"] == 0


# ------------------------------------------------------------ robustness
def test_unhandled_error_hides_internals(env, monkeypatch):
    async def boom(*a, **k): raise RuntimeError("secret internal detail")
    monkeypatch.setattr("app.main.sb_request", boom)
    r = env.get("/v1/support", headers=H("tok-alice"))
    assert r.status_code == 500 and "secret internal" not in r.text and r.json()["request_id"].startswith("req_")


def test_body_size_limit(env):
    r = env.post("/v1/support", content=b"x" * 70000, headers={**H("tok-alice"), "Content-Type": "application/json"})
    assert r.status_code == 413


def test_user_rate_limit(env, monkeypatch):
    monkeypatch.setattr("app.main.s.rate_limit_per_user", 2)
    codes = [env.get("/v1/dashboard", headers=H("tok-alice")).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


# ---------------------------------------------------- usage logs / pause
def test_usage_logged_without_secrets_and_counted(env):
    p = mk_project(env); k = mk_key(env, p["id"])
    env.get("/v1/public/project", headers={"X-API-Key": k["key"]})
    env.get("/v1/public/wallet", headers={"X-API-Key": "bad-key"})            # failed auth: no user -> not logged
    env.get("/v1/public/balance", headers={"X-API-Key": k["key"]})            # 503 is logged with its status
    logs = env.db.t["api_request_logs"]
    assert len(logs) == 2 and {l["status_code"] for l in logs} == {200, 503}
    assert all(k["key"] not in str(l) and l["request_id"].startswith("req_") for l in logs)
    u = env.get(f"/v1/projects/{p['id']}/usage", headers=H("tok-alice")).json()
    assert u["total_requests"] == 2 and u["last_24h"] == 2 and u["errors_24h"] == 1
    assert env.get(f"/v1/projects/{p['id']}/usage", headers=H("tok-bob")).status_code == 404


def test_admin_pause_project_blocks_api_and_is_audited(env):
    p = mk_project(env); k = mk_key(env, p["id"])
    assert env.patch(f"/v1/admin/projects/{p['id']}/status", json={"status": "paused"}, headers=H("tok-alice")).status_code == 403
    assert env.patch(f"/v1/admin/projects/{p['id']}/status", json={"status": "revoked"}, headers=H("tok-admin")).status_code == 422
    assert env.patch(f"/v1/admin/projects/{p['id']}/status", json={"status": "paused"}, headers=H("tok-admin")).json()["updated"]
    r = env.get("/v1/public/project", headers={"X-API-Key": k["key"]})
    assert r.status_code == 403 and r.json()["error"]["code"] == "PROJECT_INACTIVE"
    assert env.get("/v1/admin/audit", headers=H("tok-admin")).json()[0]["action"] == "project_status_changed"
    env.patch(f"/v1/admin/projects/{p['id']}/status", json={"status": "active"}, headers=H("tok-admin"))
    assert env.get("/v1/public/project", headers={"X-API-Key": k["key"]}).status_code == 200
    assert env.get("/v1/admin/summary", headers=H("tok-admin")).json()["api_requests"] >= 1


def test_owner_cannot_unpause_via_api(env):
    p = mk_project(env)
    env.patch(f"/v1/admin/projects/{p['id']}/status", json={"status": "paused"}, headers=H("tok-admin"))
    env.patch(f"/v1/projects/{p['id']}", json={"name": "Renamed", "project_type": "other", "status": "active"}, headers=H("tok-alice"))
    assert env.db.t["projects"][0]["status"] == "paused"


def test_migration_003_present_and_closes_holes():
    sql = open("database/migrations/003_lock_client_writes.sql").read()
    assert "drop policy if exists profile_owner_update" in sql and "drop policy if exists project_owner_all" in sql
    assert "revoke insert, update, delete" in sql and "drop table" not in sql.lower()


# ------------------------------------------------------- invite-only mode
def test_signups_closed_blocks_new_users_but_not_existing_or_admin(env, monkeypatch):
    env.get("/v1/me", headers=H("tok-alice"))                       # alice already has a profile
    monkeypatch.setattr("app.main.s.allow_signups", False)
    assert env.get("/v1/me", headers=H("tok-alice")).status_code == 200
    r = env.get("/v1/me", headers=H("tok-bob"))                     # brand-new account
    assert r.status_code == 403 and r.json()["code"] == "SIGNUPS_CLOSED"
    assert not any(p["user_id"].startswith("2222") for p in env.db.t["customer_profiles"])
    assert env.get("/v1/me", headers=H("tok-admin")).status_code == 200   # owner can always enter
    assert env.get("/config").json()["allow_signups"] is False


def test_admin_invite_creates_profile_and_audits(env, monkeypatch):
    monkeypatch.setattr("app.main.s.allow_signups", False)
    assert env.post("/v1/admin/users/invite", json={"email": "store@example.com"}, headers=H("tok-alice")).status_code in (403,)
    env.get("/v1/me", headers=H("tok-admin"))
    r = env.post("/v1/admin/users/invite", json={"email": "Store@Example.com", "display_name": "متجر"}, headers=H("tok-admin"))
    assert r.json() == {"invited": True}
    prof = [p for p in env.db.t["customer_profiles"] if p["user_id"].startswith("3333")][0]
    assert prof["display_name"] == "متجر"
    log = env.get("/v1/admin/audit", headers=H("tok-admin")).json()[0]
    assert log["action"] == "user_invited" and "store@example.com" not in str(log)
    assert env.post("/v1/admin/users/invite", json={"email": "taken@example.com"}, headers=H("tok-admin")).json()["code"] == "INVITE_FAILED"
    assert env.post("/v1/admin/users/invite", json={"email": "not-an-email"}, headers=H("tok-admin")).status_code == 422
