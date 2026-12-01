# v2.4.0 (changes on top of v2.3.0)
## Database (run in order in Supabase SQL Editor)
- 004_drop_duplicate_write_policies.sql  (applied and verified)
- 005_ownership_constraints_and_saas_tables.sql  (applied and verified)

## Backend (app/main.py)
- Subscriptions: 7-day trial on signup (TRIAL_DAYS), computed EXPIRED state, entitlement check on developer API (402 SUBSCRIPTION_INACTIVE).
  Accounts created before billing have no row and are treated as LEGACY_GRACE (entitled) so existing customers are not cut off.
- Admin: change subscription (activate/extend/trial/suspend/cancel/expire, free grants), record manual payments (duplicate reference refused), subscription history, provider status.
- Customer: GET /v1/account/subscription, GET /v1/account/usage.
- Webhooks: per-project signing secret (generated once, encrypted with Fernet via WEBHOOK_ENCRYPTION_KEY), event selection, HMAC-SHA256 over "<timestamp>.<body>", headers X-Gateway-Event-Id/Type/Timestamp/Signature, test event, delivery log, manual resend, retry with exponential backoff (max 8 attempts), DB-level dedupe per event_id, claim-by-conditional-update so two workers cannot send the same attempt.
- Background worker runs inside the app process (WORKER_ENABLED). Deliveries live in the database, so a restart does not lose them; a crashed attempt's lease expires and it is retried.
- Webhook URL validation: HTTPS only, rejects localhost/private/loopback/link-local IP literals (SSRF guard). DNS-rebinding is NOT blocked at connect time; see README.

## Not done in this version
- Nothing emits payment.* or subscription.* events automatically yet (no provider; manual payments do not emit). Only the test event and manual resend are live.
- Sandbox, Syriatel Cash adapter, Match Engine, Idempotency-Key header handling (table exists, not wired), account-level kill switch via Supabase session revocation: not implemented.
- Tests not executed in the build environment (no PyPI access). Run: pip install -r requirements-dev.txt && python -m pytest -q
