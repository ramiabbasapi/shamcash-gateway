from decimal import Decimal

from app.main import SandboxTransferIn, sandbox_match_result, _binance_signature
from tests.conftest import H


def test_sandbox_key_is_separate_from_live_key(env):
    p = env.post('/v1/projects', json={'name': 'Sandbox Project', 'project_type': 'store'}, headers=H('tok-alice')).json()
    live = env.post(f"/v1/projects/{p['id']}/keys", json={'label': 'live'}, headers=H('tok-alice')).json()
    test = env.post(f"/v1/projects/{p['id']}/keys", json={'label': 'test', 'environment': 'sandbox'}, headers=H('tok-alice')).json()
    assert live['key'].startswith('sc_live_')
    assert test['key'].startswith('sc_test_')
    assert env.get('/v1/public/project', headers={'X-API-Key': test['key']}).json()['data']['environment'] == 'sandbox'
    assert env.get('/v1/public/project', headers={'X-API-Key': live['key']}).json()['data']['environment'] == 'live'


def test_sandbox_wallet_and_transfer_matching(env):
    p = env.post('/v1/projects', json={'name': 'Sandbox Project', 'project_type': 'store'}, headers=H('tok-alice')).json()
    wallet = env.post(f"/v1/projects/{p['id']}/sandbox/wallet-links", json={
        'provider': 'shamcash', 'display_name': 'Test wallet', 'account_id': 'TEST-ACC-1'
    }, headers=H('tok-alice'))
    assert wallet.status_code == 200, wallet.text
    transfer = env.post(f"/v1/projects/{p['id']}/sandbox/transfers", json={
        'provider': 'shamcash', 'provider_account_id': 'TEST-ACC-1', 'provider_transaction_id': 'TEST-TX-1',
        'amount': '100', 'expected_amount': '100', 'currency': 'SYP', 'receiver': 'JOUD', 'expected_receiver': 'joud',
        'confirmation_state': 'confirmed'
    }, headers=H('tok-alice'))
    assert transfer.status_code == 200, transfer.text
    assert transfer.json()['matched'] is True
    assert transfer.json()['transfer']['match_result'] == 'MATCHED'


def test_sandbox_match_rules():
    base = dict(provider='shamcash', provider_account_id='AA', provider_transaction_id='TT', amount=Decimal('100'),
                expected_amount=Decimal('100'), currency='SYP', receiver='RR', expected_receiver='RR', confirmation_state='confirmed')
    assert sandbox_match_result(SandboxTransferIn(**base)) == 'MATCHED'
    assert sandbox_match_result(SandboxTransferIn(**(base | {'amount': Decimal('99')}))) == 'AMOUNT_MISMATCH'
    assert sandbox_match_result(SandboxTransferIn(**(base | {'receiver': 'OTHER'}))) == 'WRONG_RECEIVER'
    assert sandbox_match_result(SandboxTransferIn(**(base | {'confirmation_state': 'pending'}))) == 'PENDING'
    assert sandbox_match_result(SandboxTransferIn(**(base | {'confirmation_state': 'invalid'}))) == 'INVALID_TRANSACTION'


def test_binance_hmac_signature_is_deterministic():
    assert _binance_signature('secret', {'timestamp': 123, 'recvWindow': 5000}) == '0ce224872adcbcf19d228aa6446139e8eae14360625ca81574d304e96169529a'


def test_binance_credentials_are_encrypted_and_read_only_checked(env, monkeypatch):
    from cryptography.fernet import Fernet
    import app.main as m

    p = env.post('/v1/projects', json={'name': 'Binance Project', 'project_type': 'store'}, headers=H('tok-alice')).json()
    monkeypatch.setattr(m.s, 'provider_encryption_key', Fernet.generate_key().decode())
    calls = []
    async def fake_binance(key, secret, path, params=None):
        calls.append(path)
        if path == '/api/v3/account': return {'accountType': 'SPOT', 'canTrade': True, 'canWithdraw': True, 'canDeposit': True, 'balances': []}
        return {'enableReading': True, 'enableSpotAndMarginTrading': False, 'enableWithdrawals': False,
                'enableInternalTransfer': False, 'enableUniversalTransfer': False, 'enableFutures': False,
                'enableMargin': False, 'enablePortfolioMarginTrading': False, 'ipRestrict': False}
    monkeypatch.setattr(m, 'binance_request', fake_binance)
    r = env.post(f"/v1/projects/{p['id']}/providers/binance/connect", json={
        'api_key': 'A' * 32, 'api_secret': 'B' * 32, 'display_name': 'Binance read-only'
    }, headers=H('tok-alice'))
    assert r.status_code == 200, r.text
    row = env.db.t['provider_connections'][0]
    assert 'B' * 32 not in row['credentials_encrypted']
    assert row['status'] == 'connected'
    assert calls == ['/api/v3/account', '/sapi/v1/account/apiRestrictions']


def test_binance_connection_rejects_trade_or_withdraw_permissions(env, monkeypatch):
    import app.main as m
    from cryptography.fernet import Fernet
    p = env.post('/v1/projects', json={'name': 'Unsafe Binance', 'project_type': 'store'}, headers=H('tok-alice')).json()
    monkeypatch.setattr(m.s, 'provider_encryption_key', Fernet.generate_key().decode())
    async def fake_binance(key, secret, path, params=None):
        if path == '/api/v3/account': return {'accountType': 'SPOT'}
        return {'enableReading': True, 'enableSpotAndMarginTrading': True, 'enableWithdrawals': False}
    monkeypatch.setattr(m, 'binance_request', fake_binance)
    r = env.post(f"/v1/projects/{p['id']}/providers/binance/connect", json={'api_key': 'A'*32, 'api_secret': 'B'*32}, headers=H('tok-alice'))
    assert r.status_code == 400
    assert r.json()['code'] == 'BINANCE_KEY_NOT_READ_ONLY'
    assert env.db.t['provider_connections'] == []


def test_payment_intent_reconciliation_requires_exact_amount_receiver_and_incoming(env):
    from datetime import datetime, timedelta, timezone
    import uuid
    p = env.post('/v1/projects', json={'name': 'Payments', 'project_type': 'store'}, headers=H('tok-alice')).json()
    user_id = '11111111-1111-1111-1111-111111111111'
    wallet_id = str(uuid.uuid4())
    env.db.t['wallet_accounts'].append({'id': wallet_id, 'user_id': user_id, 'provider': 'shamcash', 'link_status': 'linked'})
    created = datetime.now(timezone.utc) - timedelta(minutes=1)
    intent_id = str(uuid.uuid4())
    env.db.t['payment_intents'].append({'id': intent_id, 'project_id': p['id'], 'user_id': user_id, 'provider': 'shamcash',
        'external_reference': 'ORDER-77', 'amount': '250', 'currency': 'SYP', 'expected_receiver': 'STORE-ACCOUNT',
        'status': 'pending', 'expires_at': (datetime.now(timezone.utc)+timedelta(minutes=10)).isoformat(), 'created_at': created.isoformat()})
    env.db.t['transactions'].append({'id': str(uuid.uuid4()), 'wallet_id': wallet_id, 'user_id': user_id, 'direction': 'incoming',
        'provider_transaction_id': 'TX-77', 'amount': '250', 'currency': 'SYP', 'receiver_address': 'STORE-ACCOUNT',
        'occurred_at': datetime.now(timezone.utc).isoformat()})
    r = env.post(f"/v1/projects/{p['id']}/payment-intents/{intent_id}/reconcile", headers=H('tok-alice'))
    assert r.status_code == 200, r.text
    assert r.json()['status'] == 'matched'
    assert env.db.t['payment_intents'][0]['status'] == 'matched'
