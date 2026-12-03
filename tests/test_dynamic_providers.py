from tests.conftest import H
import app.main as m


def test_dynamic_provider_endpoint_validation():
    good = {"balance": {"method": "GET", "path": "/v1/balance", "response_path": "data.balance"}}
    assert m._validate_provider_endpoints(good)["balance"]["path"] == "/v1/balance"
    for bad in (
        {"balance": {"method": "POST", "path": "/v1/balance"}},
        {"balance": {"method": "GET", "path": "https://evil.example/x"}},
        {"balance": {"method": "GET", "path": "/../../admin"}},
        {"send": {"method": "GET", "path": "/send"}},
    ):
        try:
            m._validate_provider_endpoints(bad)
            assert False, bad
        except m.ApiError:
            pass


def test_dynamic_provider_auth_headers():
    assert m._provider_headers({"auth_type": "none"}, {})["Accept"] == "application/json"
    assert m._provider_headers({"auth_type": "api_key", "auth_header_name": "X-API-Key"}, {"api_key": "abc"})["X-API-Key"] == "abc"
    assert m._provider_headers({"auth_type": "bearer"}, {"token": "abc"})["Authorization"] == "Bearer abc"
    assert m._provider_headers({"auth_type": "basic"}, {"username": "u", "password": "p"})["Authorization"].startswith("Basic ")


def test_dynamic_provider_catalog_is_admin_only_and_customer_list_is_filtered(env, monkeypatch):
    db = m._sb_raw  # keep fixture-level fake DB as the sole data source
    env.get("/v1/me", headers=H("tok-alice"))
    assert env.get("/v1/providers", headers=H("tok-alice")).status_code == 200
    assert env.get("/v1/admin/providers", headers=H("tok-alice")).status_code == 403


def test_dynamic_provider_create_validates_slug_and_requires_admin(env):
    payload = {"slug": "wallet_x", "display_name": "Wallet X", "base_url": "https://api.example.com",
               "auth_type": "api_key", "auth_header_name": "X-API-Key", "credential_scope": "customer",
               "endpoints": {"balance": {"method": "GET", "path": "/v1/balance"}}, "capabilities": ["balance"]}
    assert env.post("/v1/admin/providers/custom", json=payload, headers=H("tok-alice")).status_code == 403
    bad = dict(payload, slug="Wallet X")
    assert env.post("/v1/admin/providers/custom", json=bad, headers=H("tok-admin")).status_code == 422


def test_admin_can_register_provider_and_secrets_are_not_returned(env, monkeypatch):
    from cryptography.fernet import Fernet
    monkeypatch.setattr(m, "_validate_provider_url", lambda value: value.rstrip("/"))
    monkeypatch.setattr(m.s, "provider_encryption_key", Fernet.generate_key().decode())
    payload = {
        "slug": "wallet_x", "display_name": "Wallet X", "description": "Read-only wallet API",
        "base_url": "https://api.example.com", "auth_type": "api_key", "auth_header_name": "X-API-Key",
        "credential_scope": "shared", "secret_values": {"api_key": "super-secret-value"},
        "endpoints": {"balance": {"method": "GET", "path": "/v1/balance", "response_path": "data.balance"}},
        "capabilities": ["balance"], "published": True,
    }
    response = env.post("/v1/admin/providers/custom", json=payload, headers=H("tok-admin"))
    assert response.status_code == 200, response.text
    assert "super-secret-value" not in response.text
    visible = env.get("/v1/providers", headers=H("tok-alice"))
    assert visible.status_code == 200
    assert visible.json()[0]["slug"] == "wallet_x"
    admin_list = env.get("/v1/admin/providers", headers=H("tok-admin"))
    assert admin_list.status_code == 200
    assert "admin_credentials_encrypted" not in admin_list.text
