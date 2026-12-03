# Syria Gateway — one-time setup handoff

This is the final information needed to connect the prepared release to the owner's live services. Do not send passwords, API secrets, Supabase service-role keys, Fernet keys, recovery codes, or wallet QR/session data in chat.

## A. Supabase

1. The owner has confirmed migrations 002–006 are already applied. Do not rerun them.
2. Review and apply `database/migrations/007_provider_connections_and_payment_intents.sql` exactly once in the existing Supabase project.
3. Then review and apply `database/migrations/008_dynamic_provider_catalog.sql` exactly once. It depends on 007 and enables custom provider slugs.
4. Keep `database/schema_v1_reference.sql` as historical reference only; never run it on the live database.
5. Confirm Supabase project URL and the Auth redirect/site URL used by the Railway domain.

## B. Railway Variables

Set or verify these in Railway Variables (server-side only):

- `SUPABASE_URL`
- `SUPABASE_ANON_KEY`
- `SUPABASE_SERVICE_ROLE_KEY`
- `ADMIN_EMAILS` (the exact verified email for the private Super Admin)
- `APP_NAME=Syria Gateway`
- `APP_ENV=production`
- `CORS_ORIGINS` (the exact public Syria Gateway origin)
- `ALLOW_SIGNUPS=false` unless public signup is intentionally enabled both here and in Supabase Auth
- `WEBHOOK_ENCRYPTION_KEY` (new, generated locally)
- `PROVIDER_ENCRYPTION_KEY` (a separate new Fernet key, generated locally)
- `BINANCE_API_BASE=https://api.binance.com`
- `WORKER_ENABLED=true`
- `WORKER_INTERVAL_SECONDS=15`

Generate each Fernet key independently on the owner's computer:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Save both keys in a password manager/secure backup and in Railway Variables only. Never lose or rotate them after encrypted secrets have been stored without a planned re-encryption/reconnection procedure.

## C. Binance

1. Use the already-created Binance API key for the intended Syria Gateway project.
2. Ensure reading is enabled.
3. Ensure Spot/Margin trading, futures, margin, withdrawals, internal transfer, and universal transfer are disabled.
4. IP restriction may remain unrestricted temporarily if the outbound IP is dynamic, but it is less secure. Restrict it once a stable Railway egress IP is available.
5. After the release is deployed and migration 007 is applied, enter the API Key and API Secret only in the Syria Gateway project → Providers → Binance form over HTTPS. Do not send either value in chat or add them to GitHub/Railway variables manually.

## D. App and deployment details

Provide together in one reply (non-secret values only):

- The Railway public domain for Syria Gateway.
- The Railway project/service name used for the existing app.
- The exact Super Admin email address (email only; no password).
- Whether signup should remain invite-only (`false`) or open (`true`).
- Whether the existing Supabase Auth Site URL and redirect URLs already include the Railway domain.
- Whether a custom domain is planned, and its public hostname if already configured.

Do not send any credential values. A confirmation that the secret variables have been added is enough.

## E. Sham Cash and Syriatel Cash (future authorized adapters)

For each provider, the only required material is official documentation/API access that explicitly authorizes the intended account-data and transaction-reading use. Include the provider's official API documentation URL, any written approval/contract, and sandbox/test credentials only if the provider issued them for this purpose. Do not send wallet passwords, QR login payloads, session cookies, or personal wallet secrets.

## F. Final verification sequence

After A–D are complete:

1. Deploy the v2.7.0 archive to the existing Railway service.
2. Verify `/health` and `/health/ready`.
3. Verify owner login and private Super Admin access.
4. Verify Super Admin can register and publish a sample HTTPS REST/JSON provider, and that it appears in customer project provider lists.
5. Verify per-project custom provider linking and read-only balance/transaction mapping.
6. Verify Sandbox key creation, test wallet link, transfer match/mismatch, and Sandbox API reads.
7. Verify Binance permission checks, encrypted credential storage, balances, deposits, withdrawals, and Spot trade history.
8. Verify payment intent creation, idempotency, automatic reconciliation against imported incoming transactions, and webhook delivery/retry.
9. Verify subscription screens, manual payment recording, and audit logs.
10. Verify production logs contain no secrets and confirm the original customer/project/transaction records remain intact.

Live external checks cannot be truthfully marked complete until performed against the owner's Railway, Supabase, and Binance accounts.
