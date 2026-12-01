# Changelog

## Unreleased

- Added the provider adapter contract and explicit `PENDING_INTEGRATION` status for Sham Cash and Syriatel Cash; no undocumented provider protocol is used.
- Added sandbox-only projects, keys, wallet-link simulation, transfers, matching outcomes, and webhook paths, with no production balance credit.
- Added the eight-outcome transaction matching engine.
- Added idempotency for sensitive subscription, manual-payment, and webhook-secret operations.
- Added subscription activation/expiration events with deduplication and capped webhook retries.
- Added migration `006_sandbox_and_integrity.sql` for sandbox isolation and payment-reference uniqueness. It has not been applied to a live database.
- Added Sandbox, subscription/Webhook, and administration pages and developer API documentation.
- Updated deployment, environment, backup, and restoration guidance.

### Verification

- `python -m pytest -q --maxfail=0`: 75 passed, 1 warning.
- `python -m compileall -q app tests`: passed.
- `node --check` passed for the three application JavaScript files.
- Live Supabase, provider, and Railway integration remain unverified; see [STATUS.md](./STATUS.md).
