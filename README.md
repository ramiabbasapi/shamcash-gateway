# ShamCash Gateway v1

Multi-tenant dashboard/API starter. Supabase is the only database and auth provider; Railway hosts FastAPI.

## Included and testable now
- Supabase email/password sign-up and sign-in in the Arabic dashboard.
- Customer profile bootstrap.
- One wallet record per customer enforced by a unique constraint.
- Multiple projects per customer.
- Create/list/delete projects.
- Create/list/revoke per-project API keys. The raw key is shown once; only SHA-256 hash is stored.
- API-key endpoints for wallet metadata, balance placeholder, and transaction listing.
- Customer transaction listing and `/health` + OpenAPI docs.
- Ownership checks and scoped keys; HTTPS-only webhook URL validation.

## Not enabled until the provider supplies authorized docs/credentials
QR creation/polling, real account details, balance sync, incoming/outgoing transaction sync, webhook delivery worker, and sending transfers. These are not simulated. Public provider documentation available to the project did not establish an authorized send-transfer API. Do not claim funds have moved unless the provider confirms it.

## Setup
1. Create a Supabase project.
2. In Supabase SQL Editor, run `database/schema.sql` once.
3. In Supabase Authentication settings, configure email sign-up. For quick tests you may temporarily disable email confirmation; re-enable it for production.
4. Push this folder to a private GitHub repository.
5. Create a Railway project from that repository. Set the variables below.
6. Open Railway public domain. The dashboard asks for Supabase URL and anon/publishable key; those are public client settings.

### Railway Variables (server-side)
- `SUPABASE_URL` = Project URL
- `SUPABASE_ANON_KEY` = anon / publishable key (used to validate user access tokens)
- `SUPABASE_SERVICE_ROLE_KEY` = service_role secret (server only; never in frontend/GitHub)
- `APP_ENV` = production
- `CORS_ORIGINS` = `*` for same-origin Railway dashboard, or your exact frontend origin

Do not send credentials in chat. Put service role key only in Railway Variables. Never expose it in the browser.

## Run locally
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload
```

Dashboard: `/` · API docs: `/docs` · health: `/health`.

## Project API use
Send `X-API-Key: sc_live_...` to:
- `GET /v1/public/wallet`
- `GET /v1/public/balance` (returns 501 until provider integration is implemented)
- `GET /v1/public/transactions`

The API key is displayed once on creation. Store it securely. Revoke and create a replacement if lost.

## Important production hardening still required
Before real customer funds or production rollout: obtain written permission and complete provider API specs; implement provider adapter and secure session/QR encryption; add rate limiting, idempotency, webhook signature verification + retry worker, audit/retention policies, monitoring, backups, admin roles, automated tests, and security review. Do not enable money movement until the upstream provider's signed transfer flow and reconciliation semantics are confirmed.
