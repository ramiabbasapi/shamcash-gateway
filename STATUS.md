# Syria Gateway v2.7.0 — implementation status

## Confirmed live database state
- Owner confirmed migrations 002–006 are applied to the existing Supabase project.
- Do not rerun 002–006 and do not create a new Supabase project.
- Migration 007 is prepared but not confirmed applied.
- Migration 008 is prepared and depends on 007.

## Implemented in source
- Existing account, project, API key, Sandbox, payment intent, webhook, billing, and Binance read-only features from v2.6.0.
- Dynamic provider catalog managed by Super Admin.
- Custom provider onboarding for HTTPS REST/JSON GET endpoints and supported auth schemes (none, API Key header, Bearer, Basic).
- Encrypted shared and per-project provider credentials.
- Customer discovery and per-project linking of published providers.
- Read-only account, balance, and transaction endpoint proxying with configured JSON paths.
- Admin publish/disable control and audit logging.

## Not implemented / requires dedicated adapter
- OAuth2 authorization and token refresh.
- Provider-specific HMAC request signing, WebSockets, proprietary SDKs, QR login, or browser/session automation.
- Any financial write operation (send, withdraw, transfer, trade).
- Authorized official Sham Cash and Syriatel Cash integrations.

## Verification
- Python compile: passed.
- JavaScript syntax: passed.
- Automated tests: 59 passed using fake Supabase/Auth and local test doubles.
- No live test against owner Supabase, Railway, Binance, or a wallet provider has been performed.
