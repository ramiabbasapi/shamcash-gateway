# ShamFlow Gateway — status

## Verified locally

- `python -m pytest -q --maxfail=0`: **75 passed, 1 warning** (Starlette/httpx deprecation warning).
- `python -m compileall -q app tests`: passed.
- `node --check` passed for `app.js`, `sandbox.js`, and `manage.js`.
- The tests include provider-pending behavior, all eight match-engine outcomes, sandbox ownership/isolation, idempotency, subscription transitions, webhook retries/signatures, and an HTTP-local webhook receiver.
- A local UI smoke check was performed with simulated API responses; it does not verify a live Supabase project.

## Implemented in code

- Customer account, project, API-key, support, usage, subscription, and administrator routes.
- Owner-scoped project and key access; API keys are hashed, revocable, rotatable, and scope-checked.
- Required Supabase environment validation at application startup, request-size limits, structured errors, and rate limits.
- Subscription entitlement checks and transition events with deduplication.
- Optional `Idempotency-Key` handling for sensitive payment/subscription/webhook-secret POST operations.
- Persistent webhook queue and delivery records, HMAC-SHA256 signing, event IDs, leases, exponential retry capped at eight attempts, and resend endpoints.
- A separate sandbox data path for projects, keys, wallet-link simulation, transfers, matching outcomes, and webhooks. Sandbox actions do not credit production balances.
- Provider adapter contracts for Sham Cash and Syriatel Cash. Both report `PENDING_INTEGRATION`; no undocumented provider calls are made.
- Migration `006_sandbox_and_integrity.sql` adds the sandbox schema support and payment-reference uniqueness guard. It has **not** been applied to a live database.
- Arabic UI pages for Sandbox, subscription/Webhooks, and administration; the standalone pages offer theme and direction toggles.

## Not implemented or not verified

- Sham Cash or Syriatel Cash connectivity, production transaction matching, and production balance crediting require an authorized provider integration and are not implemented.
- Full English translation and end-to-end RTL/LTR validation are incomplete.
- Migration `006`, RLS policies, Supabase Auth behavior, and live database constraints have not been verified against a real Supabase project.
- Railway deployment, secret configuration, email delivery, Google login, and live suspension/session-revocation behavior have not been tested.
- Administrative payment registration is a manual administrative record, not an external payment confirmation.
- No production availability or uptime guarantee is made.

## Security review

The scoped review found no confirmed application vulnerability in the reviewed paths. Live Supabase RLS enforcement and identity-provider session revocation remain external verification items.

