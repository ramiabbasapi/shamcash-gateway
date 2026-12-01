# ShamFlow Gateway API

The gateway manages projects and API credentials. It is not a wallet or a bank and does not hold customer funds. Provider-dependent endpoints stay unavailable until an authorized integration exists.

## Authentication

Use a Supabase access token for customer and administrator routes:

```http
Authorization: Bearer <SUPABASE_ACCESS_TOKEN>
Content-Type: application/json
```

Use a project API key for production developer routes:

```http
X-API-Key: sc_live_<YOUR_PROJECT_KEY>
```

Sandbox keys start with `sc_test_` and are accepted only by `/v1/sandbox/public/*`. They cannot access production routes or records. A suspended account is checked on every authenticated and API-key request.

## Requests and responses

Management endpoints accept JSON. Developer endpoints use a consistent envelope:

```json
{
  "success": true,
  "data": {},
  "error": null,
  "request_id": "req_..."
}
```

An error response has `success: false`, `data: null`, an `error.code` and a request ID. Management routes return `detail`, `code` and `request_id`. Internal exception details are not returned.

Sensitive POST operations accept an optional `Idempotency-Key` header (8–128 ASCII letters, numbers, `.`, `_`, `:`, or `-`). Replaying the same key and request returns the first response for 24 hours. Reusing the key with a different body returns `409 IDEMPOTENCY_CONFLICT`; an unfinished request can return `409 IDEMPOTENCY_IN_PROGRESS`.

## Production developer API

| Method | Path | Key scope | Behavior |
|---|---|---|---|
| GET | `/v1/public/project` | Any active key | Project ID and scopes |
| GET | `/v1/public/wallet` | `wallet:read` | Existing linked wallet state; does not initiate a connection |
| GET | `/v1/public/transactions` | `transactions:read` | Production transaction records only; supports `limit` and `offset` |
| GET | `/v1/public/balance` | `balances:read` | Returns `503 PENDING_INTEGRATION` until an authorized provider integration is available |

Example:

```bash
curl "https://YOUR_GATEWAY/v1/public/transactions?limit=20&offset=0" \
  -H "X-API-Key: sc_live_YOUR_PROJECT_KEY"
```

```python
import requests

response = requests.get(
    "https://YOUR_GATEWAY/v1/public/transactions",
    headers={"X-API-Key": "sc_live_YOUR_PROJECT_KEY"},
    params={"limit": 20, "offset": 0},
    timeout=15,
)
body = response.json()
if not body["success"]:
    raise RuntimeError(body["error"]["code"])
print(body["data"]["items"])
```

```javascript
const response = await fetch(
  "https://YOUR_GATEWAY/v1/public/transactions?limit=20&offset=0",
  { headers: { "X-API-Key": "sc_live_YOUR_PROJECT_KEY" } }
);
const body = await response.json();
if (!body.success) throw new Error(body.error.code);
console.log(body.data.items);
```

## Customer routes

All routes below require a bearer access token.

| Method | Path | Purpose |
|---|---|---|
| GET, PATCH | `/v1/me` | Read or update the signed-in profile |
| GET | `/v1/dashboard` | Production-only overview |
| GET | `/v1/wallet` | Read production wallet state |
| POST | `/v1/wallet/link` | `503 PENDING_INTEGRATION` until an authorized adapter is available |
| GET, POST | `/v1/projects` | List or create production projects |
| GET, PATCH, DELETE | `/v1/projects/{project_id}` | Read, update, or delete an owned production project |
| GET, POST | `/v1/projects/{project_id}/keys` | List or create production keys |
| POST | `/v1/projects/{project_id}/keys/{key_id}/revoke` | Revoke a production key |
| POST | `/v1/projects/{project_id}/keys/{key_id}/rotate` | Rotate a production key |
| GET | `/v1/projects/{project_id}/usage` | Read project request counts |
| GET | `/v1/transactions` | Filter and page production transactions |
| GET | `/v1/transactions/export` | Export production transactions as CSV |
| GET, POST | `/v1/support` | List or create support tickets |
| GET | `/v1/account/subscription` | Read current entitlement and payment history |
| GET | `/v1/account/usage` | Read account usage |

## Webhooks

Configure an HTTPS receiver on a production project, select event types, then create a signing secret. The plaintext signing secret is returned once. Secret creation accepts `Idempotency-Key`; the cached response is encrypted at rest.

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/projects/{project_id}/webhook/events` | Read selected and supported event types |
| PATCH | `/v1/projects/{project_id}/webhook/events` | Select event types; an empty list disables all |
| POST | `/v1/projects/{project_id}/webhook/secret` | Create or rotate the signing secret |
| POST | `/v1/projects/{project_id}/webhook/test` | Queue a test event |
| GET | `/v1/projects/{project_id}/webhook/deliveries` | Read delivery attempts |
| POST | `/v1/projects/{project_id}/webhook/deliveries/{delivery_id}/resend` | Queue a retry |

Each delivery includes a stable event ID. The signature is HMAC-SHA256 over the exact bytes of `<timestamp>.<raw_body>`. Receivers must compare signatures in constant time and reject timestamps outside a short tolerance (for example, five minutes) to reduce replay risk. Delivery retries use exponential backoff and stop after eight attempts; delivery records are persisted.

Python receiver verification:

```python
import hashlib
import hmac
import time
from fastapi import FastAPI, Header, HTTPException, Request

app = FastAPI()
WEBHOOK_SECRET = "whsec_REPLACE_WITH_YOUR_SECRET"

@app.post("/webhook")
async def receive(
    request: Request,
    timestamp: str = Header(alias="X-Gateway-Timestamp"),
    signature: str = Header(alias="X-Gateway-Signature"),
):
    try:
        sent_at = int(timestamp)
    except ValueError:
        raise HTTPException(400, "Invalid timestamp")
    if abs(int(time.time()) - sent_at) > 300:
        raise HTTPException(400, "Stale timestamp")
    body = await request.body()
    signed = timestamp.encode() + b"." + body
    expected = "sha256=" + hmac.new(
        WEBHOOK_SECRET.encode(), signed, hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise HTTPException(401, "Invalid signature")
    return {"received": True}
```

JavaScript receiver verification (Node.js):

```javascript
import crypto from "node:crypto";

function verifyWebhook(rawBody, timestamp, signature, secret) {
  const sentAt = Number(timestamp);
  if (!Number.isInteger(sentAt) || Math.abs(Date.now() / 1000 - sentAt) > 300) {
    return false;
  }
  const expected = "sha256=" + crypto
    .createHmac("sha256", secret)
    .update(`${timestamp}.`)
    .update(rawBody)
    .digest("hex");
  const a = Buffer.from(expected);
  const b = Buffer.from(signature);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
```

cURL test request to your own receiver:

```bash
curl -i -X POST "https://YOUR_RECEIVER/webhook" \
  -H "Content-Type: application/json" \
  -H "X-Gateway-Event-Id: evt_example" \
  -H "X-Gateway-Event-Type: payment.pending" \
  -H "X-Gateway-Timestamp: 1700000000" \
  -H "X-Gateway-Signature: sha256=REPLACE_WITH_COMPUTED_SIGNATURE" \
  --data-binary '{"id":"evt_example","type":"payment.pending","data":{"test":true}}'
```

Replace the example timestamp and signature with a fresh HMAC calculated over the exact request bytes. The sample cURL command is illustrative; it does not produce a valid signature by itself.

## Sandbox

Sandbox responses and stored records are labeled `is_sandbox: true`. No sandbox outcome credits a balance.

| Method | Path | Purpose |
|---|---|---|
| GET, POST | `/v1/sandbox/projects` | List or create sandbox projects |
| GET, PATCH | `/v1/sandbox/projects/{project_id}` | Read or update an owned sandbox project |
| GET | `/v1/sandbox/projects/{project_id}/wallet` | Read the sandbox wallet-link state |
| POST | `/v1/sandbox/projects/{project_id}/wallet/link` | Simulate linking; no provider connection |
| GET, POST | `/v1/sandbox/projects/{project_id}/keys` | List or create `sc_test_` keys |
| POST | `/v1/sandbox/projects/{project_id}/keys/{key_id}/revoke` | Revoke a sandbox key |
| GET, POST | `/v1/sandbox/projects/{project_id}/transfers` | List or simulate sandbox transfers and match results |
| POST | `/v1/sandbox/projects/{project_id}/webhook/secret` | Create a sandbox-only webhook secret |
| POST | `/v1/sandbox/projects/{project_id}/webhook/test` | Queue a sandbox-labeled test event |
| GET | `/v1/sandbox/projects/{project_id}/webhook/deliveries` | Read sandbox project deliveries |
| POST | `/v1/sandbox/projects/{project_id}/webhook/deliveries/{delivery_id}/resend` | Retry a sandbox delivery |
| GET | `/v1/sandbox/public/project` | Verify a sandbox key |
| GET | `/v1/sandbox/public/transfers` | Read sandbox transfers using a sandbox key |

## Administration

Administrator routes require a confirmed email listed in the server-side `ADMIN_EMAILS` setting. Available route groups include:

- `/v1/admin/summary`, `/v1/admin/users`, and `/v1/admin/projects`
- `PATCH /v1/admin/users/{user_id}/status`
- `POST /v1/admin/users/{user_id}/subscription` and `/payments`
- `GET /v1/admin/users/{user_id}/subscription` for history
- `/v1/admin/providers`, `/v1/admin/tickets`, and `/v1/admin/audit`
- Project status and API-key management under `/v1/admin/projects/*` and `/v1/admin/keys/*`

Subscription changes, manual payments, and webhook-secret creation support idempotency keys.

## Error codes

| HTTP | Code | Meaning |
|---|---|---|
| 400 | `BAD_REQUEST` | Invalid operation |
| 401 | `UNAUTHORIZED`, `INVALID_API_KEY`, `API_KEY_EXPIRED` | Missing or invalid authentication |
| 402 | `SUBSCRIPTION_INACTIVE` | Paid service entitlement is inactive |
| 403 | `FORBIDDEN`, `ACCOUNT_RESTRICTED`, `PROJECT_INACTIVE`, `MISSING_SCOPE` | Authenticated but not permitted |
| 404 | `NOT_FOUND` | Resource not found or not owned by the caller |
| 409 | `CONFLICT`, `IDEMPOTENCY_CONFLICT`, `IDEMPOTENCY_IN_PROGRESS` | Duplicate or conflicting operation |
| 413 | `PAYLOAD_TOO_LARGE` | Request body exceeds configured limit |
| 422 | `VALIDATION_ERROR` | Invalid request fields |
| 429 | `RATE_LIMITED` | Request limit exceeded; check `Retry-After` |
| 500 | `INTERNAL_ERROR` | Unexpected internal failure; provide `request_id` to support |
| 502 | `UPSTREAM_ERROR` | Temporary upstream failure |
| 503 | `PENDING_INTEGRATION` | Provider-dependent functionality awaits an authorized integration |
