# ShamCash Gateway v2.0.0

Arabic RTL multi-project wallet gateway starter. Backend: FastAPI. Auth and database: Supabase. Hosting target: Railway.

## Important capability boundary

This package does **not** implement a ShamCash QR protocol, private-app reverse engineering, or live money movement. QR linking, live balances, incoming/outgoing transaction sync, send and receive are intentionally unavailable until a documented provider interface and authorization are available. The UI never fabricates balances, QR codes, or successful transfers.

## Deploy

1. Keep the existing Supabase project and existing v1 tables/data.
2. Run `database/migrations/002_v2_admin_support.sql` once in Supabase SQL Editor. Do not rerun the original `database/schema.sql` and do not delete the Supabase project.
3. Replace the repository contents with this package (upload the contents of this folder at repository root).
4. Deploy the repository on Railway.
5. Set Railway Variables:
   - `SUPABASE_URL`: project URL
   - `SUPABASE_ANON_KEY`: publishable/anon key
   - `SUPABASE_SERVICE_ROLE_KEY`: service-role secret; server only, never in GitHub or browser
   - `ADMIN_EMAILS`: exact email(s) that may use the admin dashboard, comma-separated
   - `APP_NAME=ShamCash Gateway`
   - `PROVIDER_MODE=disabled`
   - `CORS_ORIGINS=*` (tighten to your custom app origin after configuring a domain)
6. Redeploy and test `https://YOUR-RAILWAY-DOMAIN/health`; expected version is `2.0.0`.

## First administrator

Set `ADMIN_EMAILS` to the exact email used by your existing account. Admin access is determined server-side from this allow-list; a public signup cannot self-assign administrator privileges. Protect the mailbox and Railway account with strong passwords and MFA where available.

## Google login

The Google button is included in the UI. It will work only after configuring Google as an OAuth provider in Supabase Auth and adding the correct callback URL to the Google OAuth client and Supabase redirect allow-list. The callback URL is shown in Supabase Auth provider settings; do not guess it.

## Email sender / custom domain

No custom sender domain or SMTP credentials are assumed. Leave custom SMTP unconfigured until you own a domain and configure its SPF/DKIM/DMARC records with an email provider. Supabase Auth can then use that SMTP sender and branded templates. Do not place SMTP credentials in frontend files or GitHub.

## Admin features

- Overview counts
- User list and account status controls (active / suspended / closed)
- Support ticket review, replies and status
- Admin audit log

Suspending/closing an account blocks authenticated backend access through this application. It does not erase the user's Supabase identity or revoke every already-issued Supabase token at the identity-provider level. For urgent compromise response, also revoke sessions through Supabase's supported admin controls and rotate affected API keys.

## API and security notes

- Browser receives only the public Supabase URL and publishable/anon key from `/config`.
- Service-role key is used only server-side and must be stored as a Railway secret.
- Admin access is controlled by `ADMIN_EMAILS` on the server.
- API keys are stored as SHA-256 digests and displayed once.
- `/docs`, `/redoc`, and OpenAPI schema are disabled on the public app.
- Configure a custom domain and restrict `CORS_ORIGINS` before production use.
- This starter has not been independently penetration-tested or audited for handling customer funds. Do not use it to custody funds or process live transfers until the provider integration and security review are complete.

## Local smoke tests

Install dependencies, then run `python -m pytest -q`. The smoke tests verify the health/version response, disabled public API docs, unauthenticated access rejection, and that `/config` does not expose the service-role secret. They do not replace end-to-end testing against your own Supabase project.
