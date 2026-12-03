# Syria Gateway v2.7.0

## Added
- Super Admin dynamic provider catalog: create, publish, disable and manage custom wallet providers from the control panel without changing application code for supported APIs.
- Configurable HTTPS REST/JSON read-only connectors with API Key header, Bearer, Basic, or no authentication.
- Per-project custom provider connections; customer credentials and shared provider credentials are encrypted server-side.
- Dynamic provider discovery in the customer project UI and read endpoints for account, balance, and transaction payloads.
- Safe GET-only endpoint definitions, response JSON-path mapping, connection test on linking, and public-host validation to reduce SSRF risk.
- Additive migration 008; must be applied after migration 007.

## Boundaries
- This generic adapter is not a universal protocol translator. OAuth2 refresh flows, provider-specific HMAC signing, WebSockets, proprietary SDKs, QR/session flows, and write/payment/transfer operations need a dedicated adapter and security review.
- Generic provider adapter is read-only and sends GET requests only.
- Existing built-in Binance connector remains read-only. Sham Cash and Syriatel Cash remain pending an authorized official integration.

## Verification
- Python compile passed.
- JavaScript syntax check passed.
- 59 automated tests passed using local fakes.
- Live Supabase, provider, Binance, and Railway connections have not been tested.

## Database
- User confirmed migrations 002–006 are already applied.
- Migrations 007 and 008 are prepared but not applied. Apply 007 then 008 once, after review, in the existing Supabase project.
