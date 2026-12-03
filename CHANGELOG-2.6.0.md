# Syria Gateway v2.6.0

## Added
- Isolated Sandbox keys (`sc_test_`) and Sandbox UI for test wallet links and transfer matching.
- Binance per-project read-only connector with encrypted credentials, API permission checks, balances, deposit/withdrawal history, and Spot trade history.
- New developer API endpoints for Binance read data.
- Payment intents with idempotency protection, expiration, unique references, strict transaction matching, ambiguous-match protection, one-transaction/one-intent uniqueness, and periodic background reconciliation.
- Webhook UI for event selection, secret rotation, test events, delivery logs, and resend.
- Customer subscription/usage/payment screens and admin billing/subscription management.
- Automatic subscription activation/expiration webhook queueing.
- Additive migration 007 for encrypted provider connections and payment intents. This migration is prepared but not applied.

## Security
- Provider credential encryption uses a dedicated Fernet key, separate from webhook encryption.
- Webhook delivery checks DNS resolution for public IPs before sending to reduce SSRF risk.
- Provider credentials and payment intents are server-only tables with no browser RLS policies or grants.
- Binance connection refuses API keys with trading, withdrawal, transfer, futures, or margin permissions enabled.
- Sandbox API keys cannot read live Binance connections.

## Verification
- Python compile passed.
- JavaScript syntax check passed.
- 54 automated tests passed using local fakes; live integrations remain unverified.

## Not included
- No unauthorized Sham Cash/Syriatel Cash session or QR automation.
- No Binance trading, withdrawals, deposits, or transfers.
- No destructive database migration and no automatic migration execution.
