from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_health_version():
    r = client.get('/health')
    assert r.status_code == 200
    assert r.json() == {'status': 'ok', 'version': '2.0.0'}

def test_private_docs_disabled():
    assert client.get('/docs').status_code == 404
    assert client.get('/openapi.json').status_code == 404

def test_auth_required():
    r = client.get('/v1/me')
    assert r.status_code == 401

def test_config_never_exposes_service_role():
    r = client.get('/config')
    assert r.status_code == 200
    assert 'supabase_service_role_key' not in r.text
