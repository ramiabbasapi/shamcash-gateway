"""ShamCash Gateway API (v2.1.0).

Security notes
- The Supabase service-role key is used ONLY here, on the server.
- Every owner-scoped query filters by the authenticated user id; path ids are UUID-validated.
- No financial data is ever fabricated: provider-dependent endpoints answer 503 until a
  documented, authorized provider integration is configured.
"""
from __future__ import annotations

import asyncio
import csv
import hashlib
import hmac
import ipaddress
import io
import json
import logging
import re
import secrets
import sys
import time
import uuid
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Literal, Optional
from urllib.parse import urlparse

import httpx
from cryptography.fernet import Fernet
from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, HttpUrl
from pydantic_settings import BaseSettings, SettingsConfigDict
from starlette.exceptions import HTTPException as StarletteHTTPException
from .providers import ProviderUnavailable, ShamCashAdapter, SyriatelCashAdapter
from .providers.matching import MATCH_RESULTS, match_transaction

VERSION = "2.4.0"
BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"


class Settings(BaseSettings):
    app_name: str = "ShamCash Gateway"
    app_env: str = "production"
    supabase_url: str = ""
    supabase_anon_key: str = ""
    supabase_service_role_key: str = ""
    admin_emails: str = ""
    cors_origins: str = "*"
    max_projects_per_user: int = 20
    max_keys_per_project: int = 10
    rate_limit_per_key: int = 120   # requests / minute / API key
    rate_limit_per_user: int = 240  # requests / minute / signed-in user
    max_body_bytes: int = 65536
    allow_signups: bool = False  # invite-only by default; set ALLOW_SIGNUPS=true only when you are licensed to offer the service publicly
    trial_days: int = 7
    webhook_encryption_key: str = ""  # Fernet key, set in Railway Variables only
    worker_enabled: bool = True
    worker_interval_seconds: int = 15
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", case_sensitive=False)


s = Settings()


# ----------------------------------------------------------------- logging
class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out = {"ts": datetime.now(timezone.utc).isoformat(), "level": record.levelname, "msg": record.getMessage()}
        for k in ("request_id", "method", "path", "status", "ms", "ip", "code"):
            if hasattr(record, k):
                out[k] = getattr(record, k)
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info).splitlines()[-1]  # last line only, no locals/secrets
        return json.dumps(out, ensure_ascii=False)


log = logging.getLogger("gateway")
if not log.handlers:
    _h = logging.StreamHandler(sys.stdout)
    _h.setFormatter(JsonFormatter())
    log.addHandler(_h)
    log.setLevel(logging.INFO)
    log.propagate = False

# ------------------------------------------------------------- http client
_client: httpx.AsyncClient | None = None


def http() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=8.0), limits=httpx.Limits(max_connections=50))
    return _client


@asynccontextmanager
async def lifespan(_: FastAPI):
    global _client
    missing = []
    if not s.supabase_url:
        missing.append("SUPABASE_URL")
    if not s.supabase_anon_key:
        missing.append("SUPABASE_ANON_KEY")
    if not s.supabase_service_role_key:
        missing.append("SUPABASE_SERVICE_ROLE_KEY")
    if missing:
        raise RuntimeError(f"Missing required environment variables: {', '.join(missing)}")
    worker = asyncio.create_task(_worker_loop()) if s.worker_enabled else None
    yield
    if worker is not None:  # graceful shutdown: stop the poller before closing the HTTP client
        worker.cancel()
        try:
            await worker
        except asyncio.CancelledError:
            pass
    if _client is not None:
        await _client.aclose()
        _client = None


app = FastAPI(title=s.app_name, version=VERSION, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
origins = [x.strip() for x in s.cors_origins.split(",") if x.strip()]
app.add_middleware(
    CORSMiddleware, allow_origins=origins or ["*"], allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key", "Idempotency-Key"], expose_headers=["X-Request-ID"],
)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ------------------------------------------------------------------ errors
DEFAULT_CODES = {400: "BAD_REQUEST", 401: "UNAUTHORIZED", 403: "FORBIDDEN", 404: "NOT_FOUND", 409: "CONFLICT",
                 413: "PAYLOAD_TOO_LARGE", 422: "VALIDATION_ERROR", 429: "RATE_LIMITED", 500: "INTERNAL_ERROR",
                 502: "UPSTREAM_ERROR", 503: "SERVICE_UNAVAILABLE"}


class ApiError(Exception):
    def __init__(self, status: int, message: str, code: str | None = None, headers: dict | None = None):
        self.status, self.message, self.code, self.headers = status, message, code or DEFAULT_CODES.get(status, "ERROR"), headers or {}


def rid_of(request: Request) -> str:
    return getattr(request.state, "request_id", "req_unknown")


def ok(request: Request, data):
    return {"success": True, "data": data, "error": None, "request_id": rid_of(request)}


def error_response(request: Request, status: int, message: str, code: str, headers: dict | None = None):
    if request.url.path.startswith("/v1/public/") or request.url.path.startswith("/v1/sandbox/public/"):
        body = {"success": False, "data": None, "error": {"code": code, "message": message}, "request_id": rid_of(request)}
    else:
        body = {"detail": message, "code": code, "request_id": rid_of(request)}
    return JSONResponse(body, status_code=status, headers=headers)


@app.exception_handler(ApiError)
async def _api_error(request: Request, exc: ApiError):
    return error_response(request, exc.status, exc.message, exc.code, exc.headers)


@app.exception_handler(StarletteHTTPException)
async def _http_error(request: Request, exc: StarletteHTTPException):
    return error_response(request, exc.status_code, "Not found" if exc.status_code == 404 else "Request failed", DEFAULT_CODES.get(exc.status_code, "ERROR"))


@app.exception_handler(RequestValidationError)
async def _validation_error(request: Request, exc: RequestValidationError):
    return error_response(request, 422, "Invalid or missing input", "VALIDATION_ERROR")  # never echo input values


# -------------------------------------------------------------- middleware
def client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    return (xff.split(",")[0].strip() if xff else (request.client.host if request.client else "unknown"))[:64]


def csp() -> str:
    origin = ""
    if s.supabase_url:
        p = urlparse(s.supabase_url)
        origin = f"{p.scheme}://{p.netloc}"
    return ("default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self' https://fonts.googleapis.com; "
            f"font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' {origin}; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


@app.middleware("http")
async def base_middleware(request: Request, call_next):
    request.state.request_id = "req_" + secrets.token_hex(8)
    start = time.perf_counter()
    try:
        cl = int(request.headers.get("content-length") or 0)
    except ValueError:
        cl = 0
    if cl > s.max_body_bytes:
        response = error_response(request, 413, "Request body too large", "PAYLOAD_TOO_LARGE")
    else:
        try:
            response = await call_next(request)
        except Exception:  # never leak stack traces to clients
            log.exception("unhandled_error", extra={"request_id": request.state.request_id, "path": request.url.path})
            response = error_response(request, 500, "Unexpected server error", "INTERNAL_ERROR")
    h = response.headers
    h["X-Request-ID"] = request.state.request_id
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "no-referrer"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    h["Content-Security-Policy"] = csp()
    if request.url.path.startswith("/v1/") or request.url.path in ("/", "/config"):
        h["Cache-Control"] = "no-store"
    k = getattr(request.state, "api_key", None)
    if k:  # developer-API usage log: never stores keys, headers or bodies
        try:
            await sb_request("POST", "api_request_logs", prefer="return=minimal", body={
                "user_id": k["user_id"], "project_id": k["project_id"], "api_key_id": k["id"], "method": request.method,
                "path": request.url.path[:200], "status_code": response.status_code,
                "duration_ms": int((time.perf_counter() - start) * 1000), "request_id": request.state.request_id})
        except Exception:
            log.warning("usage_log_failed", extra={"request_id": request.state.request_id})
    log.info("request", extra={"request_id": request.state.request_id, "method": request.method, "path": request.url.path,
                               "status": response.status_code, "ms": round((time.perf_counter() - start) * 1000, 1), "ip": client_ip(request)})
    return response


# ------------------------------------------------------------ rate limiting
_buckets: dict[str, deque] = defaultdict(deque)


def rate_limit(key: str, limit: int, window: int = 60):
    """In-memory sliding window. Per-process: use Redis if you run several replicas."""
    now = time.monotonic()
    q = _buckets[key]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        raise ApiError(429, "Too many requests. Please slow down.", "RATE_LIMITED", {"Retry-After": str(window)})
    q.append(now)
    if len(_buckets) > 20000:  # bound memory
        for k in [k for k, v in _buckets.items() if not v][:5000]:
            _buckets.pop(k, None)


# ---------------------------------------------------------------- database
async def _sb_raw(method: str, table: str, params=None, body=None, prefer: str = "return=representation", count: bool = False):
    if not s.supabase_url or not s.supabase_service_role_key:
        raise ApiError(503, "Service configuration is incomplete", "SERVICE_UNAVAILABLE")
    headers = {"apikey": s.supabase_service_role_key, "Authorization": f"Bearer {s.supabase_service_role_key}",
               "Content-Type": "application/json", "Prefer": prefer + (",count=exact" if count else "")}
    try:
        r = await http().request(method, f"{s.supabase_url.rstrip('/')}/rest/v1/{table}", headers=headers, params=params or {}, json=body)
    except httpx.HTTPError:
        log.warning("db_unreachable", extra={"code": "DB_UNREACHABLE"})
        raise ApiError(502, "Database service is temporarily unavailable", "UPSTREAM_ERROR")
    if r.status_code >= 400:
        try:
            pg = r.json().get("code")
        except Exception:
            pg = None
        log.warning("db_error", extra={"code": f"{r.status_code}/{pg}", "path": table})
        if r.status_code == 409 or pg == "23505":
            raise ApiError(409, "This item already exists", "CONFLICT")
        raise ApiError(400 if r.status_code < 500 else 502, "Database operation failed", "DB_ERROR")
    total = None
    cr = r.headers.get("content-range", "")
    if "/" in cr and cr.split("/")[-1].isdigit():
        total = int(cr.split("/")[-1])
    try:
        data = r.json() if r.content else []
    except ValueError:
        data = []
    return data, total


async def sb_request(method, table, *, params=None, body=None, prefer="return=representation"):
    return (await _sb_raw(method, table, params, body, prefer))[0]


async def sb_page(table, params):
    return await _sb_raw("GET", table, params, None, "", True)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def admin_set() -> set[str]:
    return {e.strip().lower() for e in s.admin_emails.split(",") if e.strip()}


# -------------------------------------------------------------------- auth
async def current_user(request: Request, authorization: str | None = Header(default=None)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise ApiError(401, "Please sign in", "UNAUTHORIZED")
    token = authorization.split(" ", 1)[1].strip()
    if not s.supabase_url or not s.supabase_anon_key:
        raise ApiError(503, "Authentication service is not configured", "SERVICE_UNAVAILABLE")
    try:
        r = await http().get(f"{s.supabase_url.rstrip('/')}/auth/v1/user", headers={"apikey": s.supabase_anon_key, "Authorization": f"Bearer {token}"})
    except httpx.HTTPError:
        raise ApiError(502, "Authentication service is temporarily unavailable", "UPSTREAM_ERROR")
    if r.status_code != 200:
        raise ApiError(401, "Session expired. Please sign in again", "UNAUTHORIZED")
    u = r.json()
    user = {"id": u["id"], "email": (u.get("email") or "").lower(), "email_confirmed": bool(u.get("email_confirmed_at") or u.get("confirmed_at"))}
    rate_limit(f"user:{user['id']}", s.rate_limit_per_user)
    profiles = await sb_request("GET", "customer_profiles", params={"user_id": f"eq.{user['id']}", "select": "status,display_name", "limit": "1"})
    if not profiles:
        if not s.allow_signups and user["email"] not in admin_set():
            raise ApiError(403, "Registration is closed. Ask the administrator for an invitation.", "SIGNUPS_CLOSED")
        try:
            await sb_request("POST", "customer_profiles", body={"user_id": user["id"], "display_name": user["email"]})
        except ApiError as e:
            if e.status != 409:  # concurrent first-request race is fine
                raise
        await ensure_trial(user["id"])
        profiles = [{"status": "active", "display_name": user["email"]}]
    user["status"] = profiles[0].get("status", "active")
    user["display_name"] = profiles[0].get("display_name") or user["email"]
    if user["status"] != "active":
        raise ApiError(403, "This account is currently restricted. Contact support", "ACCOUNT_RESTRICTED")
    return user


async def admin_user(user=Depends(current_user)):
    if not user.get("email") or user["email"] not in admin_set() or not user.get("email_confirmed"):
        raise ApiError(403, "Administrator access required", "FORBIDDEN")
    return user


async def owned_project(project_id: uuid.UUID, user=Depends(current_user)):
    rows = await sb_request("GET", "projects", params={"id": f"eq.{project_id}", "user_id": f"eq.{user['id']}",
                                                       "is_sandbox": "eq.false", "select": "*", "limit": "1"})
    if not rows:
        raise ApiError(404, "Project not found", "NOT_FOUND")  # same answer for "not yours" and "missing": no IDOR oracle
    return rows[0]


async def owned_sandbox_project(project_id: uuid.UUID, user=Depends(current_user)):
    rows = await sb_request("GET", "projects", params={"id": f"eq.{project_id}", "user_id": f"eq.{user['id']}",
                                                       "is_sandbox": "eq.true", "select": "*", "limit": "1"})
    if not rows:
        raise ApiError(404, "Sandbox project not found", "NOT_FOUND")
    return rows[0]


async def audit(admin, action: str, target=None, details=None):
    await sb_request("POST", "admin_audit_logs", body={"admin_user_id": admin["id"], "target_user_id": target, "action": action, "details": details or {}})


IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")


async def execute_idempotent(
    request: Request,
    user_id: str,
    scope: str,
    idempotency_key: str | None,
    request_body: dict,
    operation,
    *,
    encrypt_response: bool = False,
):
    if not idempotency_key:
        return await operation()
    if not IDEMPOTENCY_KEY_RE.fullmatch(idempotency_key):
        raise ApiError(422, "Invalid Idempotency-Key", "VALIDATION_ERROR")
    request_hash = hashlib.sha256(
        json.dumps(request_body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    try:
        rows = await sb_request(
            "POST",
            "idempotency_keys",
            body={
                "user_id": user_id,
                "scope": scope,
                "idempotency_key": idempotency_key,
                "request_hash": request_hash,
            },
        )
        claim = rows[0]
    except ApiError as exc:
        if exc.status != 409:
            raise
        rows = await sb_request(
            "GET",
            "idempotency_keys",
            params={
                "user_id": f"eq.{user_id}",
                "scope": f"eq.{scope}",
                "idempotency_key": f"eq.{idempotency_key}",
                "select": "id,request_hash,response_status,response_body,expires_at",
                "limit": "1",
            },
        )
        if not rows:
            raise
        claim = rows[0]
        expiry = claim.get("expires_at")
        if expiry and _parse_ts(expiry) <= datetime.now(timezone.utc):
            await sb_request("DELETE", "idempotency_keys", params={"id": f"eq.{claim['id']}"})
            return await execute_idempotent(
                request, user_id, scope, idempotency_key, request_body, operation,
                encrypt_response=encrypt_response,
            )
        if claim["request_hash"] != request_hash:
            raise ApiError(409, "Idempotency-Key was already used for a different request", "IDEMPOTENCY_CONFLICT")
        if claim.get("response_status") is None or claim.get("response_body") is None:
            raise ApiError(409, "A request with this Idempotency-Key is still processing", "IDEMPOTENCY_IN_PROGRESS")
        cached_body = claim["response_body"]
        if isinstance(cached_body, dict) and "__encrypted_response" in cached_body:
            token = cached_body["__encrypted_response"]
            try:
                cached_body = json.loads(webhook_cipher().decrypt(token.encode()).decode())
            except (ValueError, json.JSONDecodeError):
                raise ApiError(503, "Stored response cannot be recovered; rotate the webhook secret", "IDEMPOTENCY_RESPONSE_UNAVAILABLE")
        return JSONResponse(cached_body, status_code=claim["response_status"])

    response_headers = {}
    try:
        response_body = await operation()
        response_status = 200
    except ApiError as exc:
        response_headers = exc.headers
        response_status = exc.status
        if request.url.path.startswith("/v1/public/"):
            response_body = {
                "success": False,
                "data": None,
                "error": {"code": exc.code, "message": exc.message},
                "request_id": rid_of(request),
            }
        else:
            response_body = {"detail": exc.message, "code": exc.code, "request_id": rid_of(request)}

    stored_body = response_body
    if encrypt_response:
        token = webhook_cipher().encrypt(
            json.dumps(response_body, separators=(",", ":"), ensure_ascii=False).encode()
        ).decode()
        stored_body = {"__encrypted_response": token}
    await sb_request(
        "PATCH",
        "idempotency_keys",
        params={"id": f"eq.{claim['id']}"},
        body={"response_status": response_status, "response_body": stored_body},
    )
    if response_status >= 400:
        return JSONResponse(response_body, status_code=response_status, headers=response_headers)
    return response_body


async def set_auth_ban(user_id: str, banned: bool) -> bool:
    """Best effort: also block new logins/refreshes at the identity provider. Untested against a live project."""
    if not s.supabase_url or not s.supabase_service_role_key:
        return False
    try:
        r = await http().put(f"{s.supabase_url.rstrip('/')}/auth/v1/admin/users/{user_id}",
                             headers={"apikey": s.supabase_service_role_key, "Authorization": f"Bearer {s.supabase_service_role_key}"},
                             json={"ban_duration": "876000h" if banned else "none"})
        return r.status_code < 300
    except httpx.HTTPError:
        return False


# ------------------------------------------------------------------ models
PROJECT_TYPES = {"telegram_bot", "store", "website", "mobile_app", "other"}
ALL_SCOPES = {"wallet:read", "balances:read", "transactions:read"}
PROVIDER_ADAPTERS = {
    "shamcash": ShamCashAdapter(),
    "syriatel_cash": SyriatelCashAdapter(),
}


class ProjectIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    project_type: str = "other"
    webhook_url: Optional[HttpUrl] = None


class KeyIn(BaseModel):
    label: str = Field(default="Default key", min_length=2, max_length=60)
    scopes: list[str] = Field(default_factory=lambda: ["wallet:read", "balances:read", "transactions:read"])


class SupportIn(BaseModel):
    subject: str = Field(min_length=3, max_length=120)
    message: str = Field(min_length=10, max_length=3000)


class ProfileIn(BaseModel):
    display_name: str = Field(min_length=2, max_length=80)


class StatusIn(BaseModel):
    status: str


class InviteIn(BaseModel):
    email: str = Field(min_length=5, max_length=120, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    display_name: str = Field(default="", max_length=80)


class TicketAdminIn(BaseModel):
    status: str = "open"
    admin_reply: str = Field(default="", max_length=3000)


class SandboxProjectIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    project_type: str = "other"
    webhook_url: Optional[HttpUrl] = None


class SandboxWalletIn(BaseModel):
    provider: Literal["shamcash", "syriatel_cash"] = "shamcash"


class SandboxKeyIn(BaseModel):
    label: str = Field(default="Sandbox key", min_length=2, max_length=60)


class SandboxTransferIn(BaseModel):
    provider: Literal["shamcash", "syriatel_cash"] = "shamcash"
    transaction_id: str = Field(min_length=1, max_length=120)
    amount: Decimal = Field(ge=0, max_digits=24, decimal_places=8)
    expected_amount: Decimal | None = Field(default=None, ge=0, max_digits=24, decimal_places=8)
    currency: str = Field(default="SYP", min_length=3, max_length=8)
    receiver: str = Field(min_length=1, max_length=120)
    expected_receiver: str | None = Field(default=None, max_length=120)
    confirmed: bool = True
    found: bool = True
    malformed: bool = False
    expires_at: datetime | None = None


def clean_webhook(url: Optional[HttpUrl]) -> Optional[str]:
    if not url:
        return None
    w = str(url)
    p = urlparse(w)
    if p.scheme != "https" or not p.hostname:
        raise ApiError(422, "Webhook URL must use HTTPS", "VALIDATION_ERROR")
    host = p.hostname.lower()
    if host in ("localhost",) or host.endswith(".local") or host.endswith(".internal"):
        raise ApiError(422, "Webhook URL points to a private address", "VALIDATION_ERROR")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            raise ApiError(422, "Webhook URL points to a private address", "VALIDATION_ERROR")
    except ValueError:
        pass  # hostname, not an IP literal
    return w


# ---------------------------------------------------------- public + health
@app.get("/", include_in_schema=False)
async def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/sandbox", include_in_schema=False)
async def sandbox_page():
    return FileResponse(STATIC_DIR / "sandbox.html")


@app.get("/manage", include_in_schema=False)
async def management_page():
    return FileResponse(STATIC_DIR / "manage.html")


@app.get("/health")
async def health():
    return {"status": "ok", "version": VERSION}


@app.get("/health/ready")
async def health_ready():
    """Deep check (database reachability). Not used as the platform liveness probe."""
    try:
        await sb_request("GET", "customer_profiles", params={"select": "user_id", "limit": "1"})
        db = "ok"
    except ApiError:
        db = "unavailable"
    return JSONResponse({"status": "ok" if db == "ok" else "degraded", "version": VERSION, "database": db}, status_code=200 if db == "ok" else 503)


@app.get("/config", include_in_schema=False)
async def public_config():
    return {"supabase_url": s.supabase_url, "supabase_anon_key": s.supabase_anon_key, "app_name": s.app_name, "version": VERSION, "allow_signups": s.allow_signups}


@app.get("/v1/integration/status")
async def integration_status():
    return {
        "provider": "shamcash",
        "status": "PENDING_INTEGRATION",
        "providers": [adapter.status for adapter in PROVIDER_ADAPTERS.values()],
        "capabilities": {"qr_linking": False, "account_details": False, "balances_read": False, "transactions_read": False, "send_transfer": False, "receive_payment": False},
    }


# ---------------------------------------------------------------- customer
@app.get("/v1/me")
async def me(user=Depends(current_user)):
    rows = await sb_request("GET", "customer_profiles", params={"user_id": f"eq.{user['id']}", "select": "user_id,display_name,status,created_at", "limit": "1"})
    return {"user": user, "profile": rows[0] if rows else None, "is_admin": user["email"] in admin_set() and user["email_confirmed"]}


@app.patch("/v1/me")
async def update_me(data: ProfileIn, user=Depends(current_user)):
    rows = await sb_request("PATCH", "customer_profiles", params={"user_id": f"eq.{user['id']}"}, body={"display_name": data.display_name.strip(), "updated_at": now_iso()})
    return rows[0] if rows else {}


@app.get("/v1/dashboard")
async def dashboard(user=Depends(current_user)):
    uid = f"eq.{user['id']}"
    _, n_projects = await sb_page("projects", {"user_id": uid, "is_sandbox": "eq.false", "select": "id", "limit": "1"})
    _, n_keys = await sb_page("project_api_keys", {"user_id": uid, "is_sandbox": "eq.false", "status": "eq.active", "select": "id", "limit": "1"})
    _, n_tx = await sb_page("transactions", {"user_id": uid, "is_sandbox": "eq.false", "select": "id", "limit": "1"})
    _, n_open = await sb_page("support_tickets", {"user_id": uid, "status": "neq.resolved", "select": "id", "limit": "1"})
    last = await sb_request("GET", "project_api_keys", params={"user_id": uid, "select": "last_used_at", "last_used_at": "not.is.null", "order": "last_used_at.desc", "limit": "1"})
    wallet = await sb_request("GET", "wallet_accounts", params={"user_id": uid, "select": "link_status,last_synced_at", "limit": "1"})
    return {"projects": n_projects or 0, "active_keys": n_keys or 0, "transactions": n_tx or 0, "open_tickets": n_open or 0,
            "last_api_activity": last[0]["last_used_at"] if last else None,
            "wallet": wallet[0] if wallet else {"link_status": "not_linked"}}


@app.get("/v1/wallet")
async def get_wallet(user=Depends(current_user)):
    rows = await sb_request("GET", "wallet_accounts", params={"user_id": f"eq.{user['id']}", "select": "id,provider,display_name,provider_address,link_status,linked_at,last_synced_at,created_at", "limit": "1"})
    return rows[0] if rows else {"link_status": "not_linked", "provider": "shamcash"}


@app.post("/v1/wallet/link")
async def start_link(user=Depends(current_user)):
    raise ApiError(503, "Wallet linking is unavailable until an authorized provider integration is available", "PENDING_INTEGRATION")


# ----------------------------------------------------------------- projects
@app.get("/v1/projects")
async def list_projects(user=Depends(current_user)):
    return await sb_request("GET", "projects", params={"user_id": f"eq.{user['id']}", "is_sandbox": "eq.false",
                                                       "select": "id,name,project_type,status,webhook_url,created_at,updated_at", "order": "created_at.desc"})


@app.post("/v1/projects")
async def create_project(data: ProjectIn, user=Depends(current_user)):
    if data.project_type not in PROJECT_TYPES:
        raise ApiError(422, "Invalid project type", "VALIDATION_ERROR")
    _, n = await sb_page("projects", {"user_id": f"eq.{user['id']}", "select": "id", "limit": "1"})
    if (n or 0) >= s.max_projects_per_user:
        raise ApiError(400, f"Project limit reached ({s.max_projects_per_user})", "LIMIT_REACHED")
    rows = await sb_request("POST", "projects", body={"user_id": user["id"], "name": data.name.strip(), "project_type": data.project_type,
                                                      "webhook_url": clean_webhook(data.webhook_url), "is_sandbox": False})
    return rows[0]


@app.get("/v1/projects/{project_id}")
async def get_project(project=Depends(owned_project)):
    return {k: project.get(k) for k in ("id", "name", "project_type", "status", "webhook_url", "created_at", "updated_at")}


@app.get("/v1/projects/{project_id}/usage")
async def project_usage(project=Depends(owned_project)):
    pid = f"eq.{project['id']}"
    _, total = await sb_page("api_request_logs", {"project_id": pid, "select": "id", "limit": "1"})
    day = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    _, last24 = await sb_page("api_request_logs", {"project_id": pid, "created_at": f"gte.{day}", "select": "id", "limit": "1"})
    _, errors = await sb_page("api_request_logs", {"project_id": pid, "status_code": "gte.400", "created_at": f"gte.{day}", "select": "id", "limit": "1"})
    return {"total_requests": total or 0, "last_24h": last24 or 0, "errors_24h": errors or 0}


@app.patch("/v1/projects/{project_id}")
async def update_project(data: ProjectIn, project=Depends(owned_project)):
    if data.project_type not in PROJECT_TYPES:
        raise ApiError(422, "Invalid project type", "VALIDATION_ERROR")
    rows = await sb_request("PATCH", "projects", params={"id": f"eq.{project['id']}", "user_id": f"eq.{project['user_id']}"},
                            body={"name": data.name.strip(), "project_type": data.project_type, "webhook_url": clean_webhook(data.webhook_url), "updated_at": now_iso()})
    if not rows:
        raise ApiError(404, "Project not found")
    return rows[0]


@app.delete("/v1/projects/{project_id}")
async def delete_project(project=Depends(owned_project)):
    await sb_request("DELETE", "projects", params={"id": f"eq.{project['id']}", "user_id": f"eq.{project['user_id']}"})
    return {"deleted": True}


# -------------------------------------------------------------- sandbox
@app.get("/v1/sandbox/projects")
async def list_sandbox_projects(user=Depends(current_user)):
    return await sb_request(
        "GET",
        "projects",
        params={"user_id": f"eq.{user['id']}", "is_sandbox": "eq.true",
                "select": "id,name,project_type,status,webhook_url,created_at", "order": "created_at.desc"},
    )


@app.post("/v1/sandbox/projects")
async def create_sandbox_project(data: SandboxProjectIn, user=Depends(current_user)):
    if data.project_type not in PROJECT_TYPES:
        raise ApiError(422, "Invalid project type", "VALIDATION_ERROR")
    _, count = await sb_page("projects", {"user_id": f"eq.{user['id']}", "is_sandbox": "eq.true", "select": "id", "limit": "1"})
    if (count or 0) >= 5:
        raise ApiError(400, "Sandbox project limit reached (5)", "LIMIT_REACHED")
    rows = await sb_request(
        "POST",
        "projects",
        body={"user_id": user["id"], "name": data.name.strip(), "project_type": data.project_type,
              "status": "active", "is_sandbox": True, "webhook_url": clean_webhook(data.webhook_url)},
    )
    return {**rows[0], "is_sandbox": True, "label": "بيانات تجريبية"}


@app.get("/v1/sandbox/projects/{project_id}")
async def get_sandbox_project(project=Depends(owned_sandbox_project)):
    return {k: project.get(k) for k in ("id", "name", "project_type", "status", "created_at")} | {
        "is_sandbox": True, "label": "بيانات تجريبية"
    }


@app.patch("/v1/sandbox/projects/{project_id}")
async def update_sandbox_project(data: SandboxProjectIn, project=Depends(owned_sandbox_project)):
    if data.project_type not in PROJECT_TYPES:
        raise ApiError(422, "Invalid project type", "VALIDATION_ERROR")
    rows = await sb_request(
        "PATCH", "projects",
        params={"id": f"eq.{project['id']}", "user_id": f"eq.{project['user_id']}", "is_sandbox": "eq.true"},
        body={"name": data.name.strip(), "project_type": data.project_type,
              "webhook_url": clean_webhook(data.webhook_url), "updated_at": now_iso()},
    )
    if not rows:
        raise ApiError(404, "Sandbox project not found", "NOT_FOUND")
    return {**rows[0], "is_sandbox": True, "label": "بيانات تجريبية"}


@app.post("/v1/sandbox/projects/{project_id}/webhook/secret")
async def create_sandbox_webhook_secret(
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    project=Depends(owned_sandbox_project),
):
    if not project.get("webhook_url"):
        raise ApiError(400, "Set a sandbox webhook URL first", "WEBHOOK_URL_REQUIRED")

    async def operation():
        secret = "whsec_test_" + secrets.token_urlsafe(32)
        encrypted = webhook_cipher().encrypt(secret.encode()).decode()
        await sb_request(
            "PATCH", "projects",
            params={"id": f"eq.{project['id']}", "user_id": f"eq.{project['user_id']}", "is_sandbox": "eq.true"},
            body={"webhook_secret_encrypted": encrypted, "updated_at": now_iso()},
        )
        return {"secret": secret, "is_sandbox": True, "warning": "Copy this sandbox secret now."}

    return await execute_idempotent(
        request, project["user_id"], f"sandbox-webhook-secret:{project['id']}",
        idempotency_key, {"project_id": project["id"]}, operation, encrypt_response=True,
    )


@app.get("/v1/sandbox/projects/{project_id}/wallet")
async def get_sandbox_wallet(project=Depends(owned_sandbox_project)):
    rows = await sb_request(
        "GET", "sandbox_wallet_links",
        params={"project_id": f"eq.{project['id']}", "user_id": f"eq.{project['user_id']}",
                "is_sandbox": "eq.true", "select": "id,provider,display_name,link_status,created_at", "limit": "1"},
    )
    return {**rows[0], "is_sandbox": True, "label": "بيانات تجريبية"} if rows else {
        "link_status": "not_linked", "is_sandbox": True, "label": "بيانات تجريبية"
    }


@app.post("/v1/sandbox/projects/{project_id}/wallet/link")
async def link_sandbox_wallet(data: SandboxWalletIn, project=Depends(owned_sandbox_project)):
    rows = await sb_request(
        "GET", "sandbox_wallet_links",
        params={"project_id": f"eq.{project['id']}", "provider": f"eq.{data.provider}",
                "select": "id,provider,display_name,link_status,created_at", "limit": "1"},
    )
    if rows:
        raise ApiError(409, "This sandbox provider is already linked", "CONFLICT")
    linked = (await sb_request(
        "POST", "sandbox_wallet_links",
        body={"project_id": project["id"], "user_id": project["user_id"], "provider": data.provider,
              "display_name": f"Sandbox {data.provider}", "link_status": "linked", "is_sandbox": True},
    ))[0]
    return {**linked, "label": "بيانات تجريبية"}


@app.get("/v1/sandbox/projects/{project_id}/keys")
async def list_sandbox_keys(project=Depends(owned_sandbox_project)):
    return await sb_request(
        "GET", "project_api_keys",
        params={"project_id": f"eq.{project['id']}", "is_sandbox": "eq.true",
                "select": KEY_FIELDS, "order": "created_at.desc"},
    )


@app.post("/v1/sandbox/projects/{project_id}/keys")
async def create_sandbox_key(data: SandboxKeyIn, project=Depends(owned_sandbox_project)):
    _, count = await sb_page(
        "project_api_keys",
        {"project_id": f"eq.{project['id']}", "is_sandbox": "eq.true", "status": "eq.active", "select": "id", "limit": "1"},
    )
    if (count or 0) >= 5:
        raise ApiError(400, "Sandbox key limit reached (5)", "LIMIT_REACHED")
    raw = "sc_test_" + secrets.token_urlsafe(32)
    rows = await sb_request(
        "POST", "project_api_keys",
        body={"project_id": project["id"], "user_id": project["user_id"], "label": data.label.strip(),
              "key_prefix": raw[:15], "key_hash": hashlib.sha256(raw.encode()).hexdigest(),
              "scopes": ["sandbox:read"], "is_sandbox": True},
    )
    return {"key": raw, "warning": "Copy this sandbox key now. It cannot access production data.",
            "record": {k: rows[0].get(k) for k in KEY_FIELDS.split(",")}, "is_sandbox": True}


@app.post("/v1/sandbox/projects/{project_id}/keys/{key_id}/revoke")
async def revoke_sandbox_key(key_id: uuid.UUID, project=Depends(owned_sandbox_project)):
    rows = await sb_request(
        "PATCH", "project_api_keys",
        params={"id": f"eq.{key_id}", "project_id": f"eq.{project['id']}",
                "is_sandbox": "eq.true", "status": "eq.active"},
        body={"status": "revoked", "revoked_at": now_iso()},
    )
    if not rows:
        raise ApiError(404, "Active sandbox key not found", "NOT_FOUND")
    return {"revoked": True, "is_sandbox": True}


@app.get("/v1/sandbox/projects/{project_id}/transfers")
async def list_sandbox_transfers(project=Depends(owned_sandbox_project)):
    return await sb_request(
        "GET", "sandbox_transfers",
        params={"project_id": f"eq.{project['id']}", "user_id": f"eq.{project['user_id']}",
                "is_sandbox": "eq.true", "select": "*", "order": "created_at.desc", "limit": "200"},
    )


@app.post("/v1/sandbox/projects/{project_id}/transfers")
async def create_sandbox_transfer(data: SandboxTransferIn, project=Depends(owned_sandbox_project)):
    wallet = await sb_request(
        "GET", "sandbox_wallet_links",
        params={"project_id": f"eq.{project['id']}", "provider": f"eq.{data.provider}",
                "link_status": "eq.linked", "is_sandbox": "eq.true", "select": "id", "limit": "1"},
    )
    if not wallet:
        raise ApiError(409, "Link a sandbox wallet before simulating a transfer", "SANDBOX_WALLET_REQUIRED")

    existing = await sb_request(
        "GET", "sandbox_transfers",
        params={"project_id": f"eq.{project['id']}", "provider": f"eq.{data.provider}",
                "provider_account_id": f"eq.{project['id']}",
                "provider_transaction_id": f"eq.{data.transaction_id}",
                "is_sandbox": "eq.true", "select": "id", "limit": "1"},
    )
    expected = {
        "transaction_id": data.transaction_id,
        "amount": data.expected_amount if data.expected_amount is not None else data.amount,
        "receiver": data.expected_receiver or data.receiver,
        "expires_at": data.expires_at.isoformat() if data.expires_at else None,
    }
    observed = None if not data.found else {
        "transaction_id": None if data.malformed else data.transaction_id,
        "amount": data.amount,
        "receiver": data.receiver,
        "confirmed": data.confirmed,
        "trusted_source": True,
    }
    result = match_transaction(expected, observed, duplicate=bool(existing))
    if existing:
        return {"match_result": result, "credited": False, "is_sandbox": True, "label": "بيانات تجريبية"}

    row = {
        "project_id": project["id"], "user_id": project["user_id"], "provider": data.provider,
        "provider_account_id": str(project["id"]), "provider_transaction_id": data.transaction_id,
        "amount": str(data.amount), "expected_amount": str(expected["amount"]), "currency": data.currency,
        "receiver": data.receiver, "expected_receiver": expected["receiver"],
        "confirmation_state": "pending" if not data.confirmed else "confirmed",
        "match_result": result, "expires_at": expected["expires_at"], "is_sandbox": True,
    }
    try:
        saved = (await sb_request("POST", "sandbox_transfers", body=row))[0]
    except ApiError as exc:
        if exc.status != 409:
            raise
        return {"match_result": "DUPLICATE", "credited": False, "is_sandbox": True, "label": "بيانات تجريبية"}
    if project.get("webhook_url") and result in MATCH_RESULTS:
        event_type = "payment.matched" if result == "MATCHED" else "payment.pending" if result == "PENDING" else "payment.rejected"
        await emit_event(
            project,
            event_type,
            {"is_sandbox": True, "transfer_id": saved["id"], "match_result": result, "credited": False},
            dedupe_key=f"sandbox-transfer:{saved['id']}",
        )
    return {"transfer": saved, "match_result": result, "credited": False, "is_sandbox": True, "label": "بيانات تجريبية"}


@app.post("/v1/sandbox/projects/{project_id}/webhook/test")
async def sandbox_webhook_test(project=Depends(owned_sandbox_project)):
    queued = await emit_event(
        project,
        "payment.pending",
        {"is_sandbox": True, "test": True, "message": "Sandbox test event"},
        dedupe_key=f"sandbox-test:{secrets.token_hex(12)}",
        force=True,
    )
    if not queued:
        raise ApiError(400, "Configure a sandbox webhook URL and signing secret first", "WEBHOOK_NOT_CONFIGURED")
    return {"queued": True, "is_sandbox": True, "label": "بيانات تجريبية"}


@app.get("/v1/sandbox/projects/{project_id}/webhook/deliveries")
async def sandbox_webhook_deliveries(project=Depends(owned_sandbox_project)):
    return await sb_request(
        "GET", "webhook_deliveries",
        params={"project_id": f"eq.{project['id']}", "user_id": f"eq.{project['user_id']}",
                "select": "id,event_id,event_type,status,attempts,last_http_status,last_error,next_attempt_at,created_at,delivered_at",
                "order": "created_at.desc", "limit": "100"},
    )


@app.post("/v1/sandbox/projects/{project_id}/webhook/deliveries/{delivery_id}/resend")
async def sandbox_webhook_resend(delivery_id: uuid.UUID, project=Depends(owned_sandbox_project)):
    rows = await sb_request(
        "PATCH", "webhook_deliveries",
        params={"id": f"eq.{delivery_id}", "project_id": f"eq.{project['id']}", "user_id": f"eq.{project['user_id']}"},
        body={"status": "pending", "attempts": 0, "next_attempt_at": now_iso(), "last_error": None},
    )
    if not rows:
        raise ApiError(404, "Sandbox delivery not found", "NOT_FOUND")
    return {"queued": True, "status": "pending", "is_sandbox": True}


async def sandbox_api_key_context(x_api_key: str | None = Header(default=None)):
    if not x_api_key or len(x_api_key) > 200:
        raise ApiError(401, "Missing or malformed sandbox key", "INVALID_API_KEY")
    digest = hashlib.sha256(x_api_key.encode()).hexdigest()
    rows = await sb_request(
        "GET", "project_api_keys",
        params={"key_hash": f"eq.{digest}", "is_sandbox": "eq.true", "status": "eq.active",
                "select": "id,user_id,project_id,scopes", "limit": "1"},
    )
    if not rows:
        raise ApiError(401, "Invalid or revoked sandbox key", "INVALID_API_KEY")
    key = rows[0]
    profile = await sb_request(
        "GET", "customer_profiles",
        params={"user_id": f"eq.{key['user_id']}", "select": "status", "limit": "1"},
    )
    project = await sb_request(
        "GET", "projects",
        params={"id": f"eq.{key['project_id']}", "user_id": f"eq.{key['user_id']}",
                "is_sandbox": "eq.true", "select": "id,status", "limit": "1"},
    )
    if not profile or profile[0].get("status") != "active":
        raise ApiError(403, "Account is restricted", "ACCOUNT_RESTRICTED")
    if not project or project[0].get("status") != "active":
        raise ApiError(403, "Sandbox project is not active", "PROJECT_INACTIVE")
    rate_limit(f"sandbox-key:{key['id']}", s.rate_limit_per_key)
    return key


@app.get("/v1/sandbox/public/project")
async def sandbox_public_project(request: Request, key=Depends(sandbox_api_key_context)):
    return ok(request, {"project_id": key["project_id"], "is_sandbox": True, "scopes": key["scopes"]})


@app.get("/v1/sandbox/public/transfers")
async def sandbox_public_transfers(request: Request, key=Depends(sandbox_api_key_context)):
    if "sandbox:read" not in (key.get("scopes") or []):
        raise ApiError(403, "Missing sandbox:read scope", "MISSING_SCOPE")
    rows = await sb_request(
        "GET", "sandbox_transfers",
        params={"project_id": f"eq.{key['project_id']}", "user_id": f"eq.{key['user_id']}",
                "is_sandbox": "eq.true", "select": "id,provider,provider_transaction_id,amount,currency,match_result,is_sandbox,created_at",
                "order": "created_at.desc", "limit": "200"},
    )
    return ok(request, {"is_sandbox": True, "items": rows})


KEY_FIELDS = "id,label,key_prefix,scopes,status,last_used_at,expires_at,created_at"


@app.get("/v1/projects/{project_id}/keys")
async def list_keys(project=Depends(owned_project)):
    return await sb_request("GET", "project_api_keys", params={"project_id": f"eq.{project['id']}", "is_sandbox": "eq.false",
                                                               "select": KEY_FIELDS, "order": "created_at.desc"})


async def _issue_key(project, label: str, scopes: list[str], replacing_key_id: str | None = None):
    if not scopes or any(x not in ALL_SCOPES for x in scopes):
        raise ApiError(422, "Unsupported scope", "VALIDATION_ERROR")
    active_filter = {"project_id": f"eq.{project['id']}", "is_sandbox": "eq.false",
                     "status": "eq.active", "select": "id", "limit": "1"}
    if replacing_key_id:
        active_filter["id"] = f"neq.{replacing_key_id}"
    _, active = await sb_page("project_api_keys", active_filter)
    if (active or 0) >= s.max_keys_per_project:
        raise ApiError(400, f"Active key limit reached ({s.max_keys_per_project})", "LIMIT_REACHED")
    raw = "sc_live_" + secrets.token_urlsafe(32)
    rows = await sb_request("POST", "project_api_keys", body={"project_id": project["id"], "user_id": project["user_id"], "label": label.strip(),
                                                              "is_sandbox": False,
                                                              "key_prefix": raw[:15], "key_hash": hashlib.sha256(raw.encode()).hexdigest(), "scopes": sorted(set(scopes))})
    return {"key": raw, "warning": "Copy this key now. It will not be shown again.", "record": {k: rows[0].get(k) for k in KEY_FIELDS.split(",")}}


@app.post("/v1/projects/{project_id}/keys")
async def create_key(data: KeyIn, project=Depends(owned_project)):
    return await _issue_key(project, data.label, data.scopes)


async def _revoke(key_id: str, project_id: str) -> bool:
    rows = await sb_request("PATCH", "project_api_keys", params={"id": f"eq.{key_id}", "project_id": f"eq.{project_id}",
                                                                  "is_sandbox": "eq.false", "status": "eq.active"},
                            body={"status": "revoked", "revoked_at": now_iso()})
    return bool(rows)


@app.post("/v1/projects/{project_id}/keys/{key_id}/revoke")
async def revoke_key(key_id: uuid.UUID, project=Depends(owned_project)):
    if not await _revoke(str(key_id), project["id"]):
        raise ApiError(404, "Active key not found")
    return {"revoked": True}


@app.post("/v1/projects/{project_id}/keys/{key_id}/rotate")
async def rotate_key(key_id: uuid.UUID, project=Depends(owned_project)):
    old = await sb_request("GET", "project_api_keys", params={"id": f"eq.{key_id}", "project_id": f"eq.{project['id']}",
                                                              "is_sandbox": "eq.false", "status": "eq.active",
                                                              "select": "label,scopes", "limit": "1"})
    if not old:
        raise ApiError(404, "Active key not found")
    new = await _issue_key(project, old[0]["label"], old[0]["scopes"], replacing_key_id=str(key_id))
    await _revoke(str(key_id), project["id"])
    return new


# ------------------------------------------------------------- transactions
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
TX_SELECT = "id,provider_transaction_id,direction,amount,currency,sender_name,sender_address,receiver_name,receiver_address,payment_note,occurred_at,created_at"


def tx_params(user_id: str, q: str, direction: str, date_from: str, date_to: str) -> dict:
    p = {"user_id": f"eq.{user_id}", "is_sandbox": "eq.false", "select": TX_SELECT, "order": "occurred_at.desc"}
    if q:
        if not TOKEN_RE.match(q):
            raise ApiError(422, "Invalid search text", "VALIDATION_ERROR")
        p["provider_transaction_id"] = f"ilike.*{q}*"
    if direction:
        if not re.match(r"^[a-z_]{1,20}$", direction):
            raise ApiError(422, "Invalid direction", "VALIDATION_ERROR")
        p["direction"] = f"eq.{direction}"
    for d in (date_from, date_to):
        if d and not DATE_RE.match(d):
            raise ApiError(422, "Dates must be YYYY-MM-DD", "VALIDATION_ERROR")
    if date_from and date_to:
        p["and"] = f"(occurred_at.gte.{date_from},occurred_at.lte.{date_to}T23:59:59Z)"
    elif date_from:
        p["occurred_at"] = f"gte.{date_from}"
    elif date_to:
        p["occurred_at"] = f"lte.{date_to}T23:59:59Z"
    return p


@app.get("/v1/transactions")
async def transactions(limit: int = Query(25, ge=1, le=100), offset: int = Query(0, ge=0, le=100000), q: str = "", direction: str = "",
                       date_from: str = "", date_to: str = "", user=Depends(current_user)):
    p = tx_params(user["id"], q, direction, date_from, date_to)
    p.update({"limit": str(limit), "offset": str(offset)})
    rows, total = await sb_page("transactions", p)
    return {"items": rows, "total": total if total is not None else len(rows), "limit": limit, "offset": offset}


def csv_safe(v) -> str:
    t = "" if v is None else str(v)
    return "'" + t if t[:1] in ("=", "+", "-", "@", "\t", "\r") else t  # neutralise spreadsheet formula injection


@app.get("/v1/transactions/export")
async def transactions_export(q: str = "", direction: str = "", date_from: str = "", date_to: str = "", user=Depends(current_user)):
    p = tx_params(user["id"], q, direction, date_from, date_to)
    p["limit"] = "5000"
    rows = await sb_request("GET", "transactions", params=p)
    cols = [c for c in TX_SELECT.split(",") if c != "id"]
    buf = io.StringIO()
    buf.write("\ufeff")
    w = csv.writer(buf)
    w.writerow(cols)
    for r in rows:
        w.writerow([csv_safe(r.get(c)) for c in cols])
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="transactions.csv"'})


# ---------------------------------------------------------------- developer API (X-API-Key)
async def api_key_context(request: Request, x_api_key: str | None = Header(default=None)):
    if not x_api_key or len(x_api_key) > 200:
        raise ApiError(401, "Missing or malformed X-API-Key", "INVALID_API_KEY")
    digest = hashlib.sha256(x_api_key.encode()).hexdigest()
    rate_limit(f"ip:{client_ip(request)}", 600)  # coarse brake on key guessing
    rows = await sb_request("GET", "project_api_keys", params={"key_hash": f"eq.{digest}", "is_sandbox": "eq.false",
                                                               "status": "eq.active", "select": "id,user_id,project_id,scopes,expires_at,last_used_at", "limit": "1"})
    if not rows:
        raise ApiError(401, "Invalid or revoked API key", "INVALID_API_KEY")
    k = rows[0]
    if k.get("expires_at") and datetime.fromisoformat(k["expires_at"].replace("Z", "+00:00")) < datetime.now(timezone.utc):
        raise ApiError(401, "API key expired", "API_KEY_EXPIRED")
    rate_limit(f"key:{k['id']}", s.rate_limit_per_key)
    profile = await sb_request("GET", "customer_profiles", params={"user_id": f"eq.{k['user_id']}", "select": "status", "limit": "1"})
    if not profile or profile[0].get("status") != "active":
        raise ApiError(403, "Account is restricted", "ACCOUNT_RESTRICTED")
    await require_entitlement(k["user_id"])
    project = await sb_request("GET", "projects", params={"id": f"eq.{k['project_id']}", "is_sandbox": "eq.false", "select": "status", "limit": "1"})
    if not project or project[0].get("status") != "active":
        raise ApiError(403, "Project is not active", "PROJECT_INACTIVE")
    request.state.api_key = k
    last = k.get("last_used_at")
    if not last or (datetime.now(timezone.utc) - datetime.fromisoformat(last.replace("Z", "+00:00"))).total_seconds() > 60:
        await sb_request("PATCH", "project_api_keys", params={"id": f"eq.{k['id']}"}, body={"last_used_at": now_iso()})  # throttled write
    return k


def need(k, scope: str):
    if scope not in (k.get("scopes") or []):
        raise ApiError(403, f"Missing {scope} scope", "MISSING_SCOPE")


@app.get("/v1/public/project")
async def public_project(request: Request, k=Depends(api_key_context)):
    return ok(request, {"project_id": k["project_id"], "scopes": k["scopes"]})


@app.get("/v1/public/wallet")
async def public_wallet(request: Request, k=Depends(api_key_context)):
    need(k, "wallet:read")
    rows = await sb_request("GET", "wallet_accounts", params={"user_id": f"eq.{k['user_id']}", "select": "id,provider,display_name,provider_address,link_status,linked_at,last_synced_at", "limit": "1"})
    return ok(request, rows[0] if rows else {"link_status": "not_linked"})


@app.get("/v1/public/balance")
async def public_balance(k=Depends(api_key_context)):
    need(k, "balances:read")
    raise ApiError(503, "Live balance is unavailable until authorized provider integration is available", "PENDING_INTEGRATION")


@app.get("/v1/public/transactions")
async def public_transactions(request: Request, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=100000), k=Depends(api_key_context)):
    need(k, "transactions:read")
    rows = await sb_request("GET", "transactions", params={"user_id": f"eq.{k['user_id']}", "is_sandbox": "eq.false",
                                                           "select": "provider_transaction_id,direction,amount,currency,sender_name,sender_address,receiver_name,receiver_address,payment_note,occurred_at",
                                                           "order": "occurred_at.desc", "limit": str(limit), "offset": str(offset)})
    return ok(request, {"items": rows, "limit": limit, "offset": offset})


# ------------------------------------------------------------------ support
@app.post("/v1/support")
async def create_ticket(data: SupportIn, user=Depends(current_user)):
    rows = await sb_request("POST", "support_tickets", body={"user_id": user["id"], "subject": data.subject.strip(), "message": data.message.strip()})
    return {"created": True, "ticket": rows[0]}


@app.get("/v1/support")
async def my_tickets(user=Depends(current_user)):
    return await sb_request("GET", "support_tickets", params={"user_id": f"eq.{user['id']}", "select": "id,subject,message,status,admin_reply,created_at,updated_at", "order": "created_at.desc", "limit": "100"})


# ------------------------------------------------------------------- admin
SAFE_SEARCH = re.compile(r"[^\w@.\- ]", re.UNICODE)


@app.get("/v1/admin/summary")
async def admin_summary(admin=Depends(admin_user)):
    async def n(table, **flt):
        return (await sb_page(table, {"select": "id" if table != "customer_profiles" else "user_id", "limit": "1", **flt}))[1] or 0
    return {"users": await n("customer_profiles"), "active_users": await n("customer_profiles", status="eq.active"),
            "suspended_users": await n("customer_profiles", status="eq.suspended"), "wallets": await n("wallet_accounts"),
            "linked_wallets": await n("wallet_accounts", link_status="eq.linked"),
            "projects": await n("projects", is_sandbox="eq.false"),
            "active_keys": await n("project_api_keys", is_sandbox="eq.false", status="eq.active"),
            "transactions": await n("transactions", is_sandbox="eq.false"),
            "api_requests": await n("api_request_logs"), "paused_projects": await n("projects", status="eq.paused"),
            "open_tickets": await n("support_tickets", status="eq.open")}


@app.get("/v1/admin/users")
async def admin_users(q: str = "", limit: int = Query(100, ge=1, le=200), admin=Depends(admin_user)):
    params = {"select": "user_id,display_name,status,created_at,updated_at", "order": "created_at.desc", "limit": str(limit)}
    q = SAFE_SEARCH.sub("", q).strip()[:60]
    if q:
        params["display_name"] = f"ilike.*{q}*"
    profiles = await sb_request("GET", "customer_profiles", params=params)
    ids = [p["user_id"] for p in profiles]
    if not ids:
        return []
    inlist = f"in.({','.join(ids)})"
    wallets = await sb_request("GET", "wallet_accounts", params={"user_id": inlist, "select": "user_id,link_status,display_name"})
    projects = await sb_request("GET", "projects", params={"user_id": inlist, "is_sandbox": "eq.false", "select": "user_id,id"})
    wm = {x["user_id"]: x for x in wallets}
    counts: dict = {}
    for p in projects:
        counts[p["user_id"]] = counts.get(p["user_id"], 0) + 1
    return [{**p, "wallet": wm.get(p["user_id"], {}), "project_count": counts.get(p["user_id"], 0)} for p in profiles]


@app.patch("/v1/admin/users/{user_id}/status")
async def admin_set_user_status(user_id: uuid.UUID, data: StatusIn, admin=Depends(admin_user)):
    if data.status not in {"active", "suspended", "closed"}:
        raise ApiError(422, "Invalid account status", "VALIDATION_ERROR")
    uid = str(user_id)
    if uid == admin["id"] and data.status != "active":
        raise ApiError(400, "You cannot suspend your own administrator account", "BAD_REQUEST")
    rows = await sb_request("PATCH", "customer_profiles", params={"user_id": f"eq.{uid}"}, body={"status": data.status, "updated_at": now_iso()})
    if not rows:
        raise ApiError(404, "User not found")
    banned = await set_auth_ban(uid, data.status != "active")
    await audit(admin, "user_status_changed", uid, {"status": data.status, "auth_ban_applied": banned})
    return {"updated": True, "status": data.status, "auth_ban_applied": banned}


@app.post("/v1/admin/users/invite")
async def admin_invite_user(data: InviteIn, admin=Depends(admin_user)):
    """Create an account by invitation (works while public sign-up is closed). Untested against a live project."""
    email = data.email.strip().lower()
    try:
        r = await http().post(f"{s.supabase_url.rstrip('/')}/auth/v1/invite", headers={"apikey": s.supabase_service_role_key, "Authorization": f"Bearer {s.supabase_service_role_key}"}, json={"email": email})
    except httpx.HTTPError:
        raise ApiError(502, "Invitation service is temporarily unavailable", "UPSTREAM_ERROR")
    if r.status_code >= 400:
        log.warning("invite_failed", extra={"code": str(r.status_code)})
        raise ApiError(400 if r.status_code < 500 else 502, "Invitation could not be sent (the email may already be registered)", "INVITE_FAILED")
    uid = r.json().get("id")
    if uid:
        try:
            await sb_request("POST", "customer_profiles", body={"user_id": uid, "display_name": data.display_name.strip() or email})
        except ApiError as e:
            if e.status != 409:
                raise
    if uid:
        await ensure_trial(uid)
    await audit(admin, "user_invited", uid, {"email_domain": email.split("@")[-1]})  # no full email in the audit details
    return {"invited": True}


@app.get("/v1/admin/projects")
async def admin_projects(limit: int = Query(100, ge=1, le=200), admin=Depends(admin_user)):
    projects = await sb_request("GET", "projects", params={"is_sandbox": "eq.false", "select": "id,user_id,name,project_type,status,created_at", "order": "created_at.desc", "limit": str(limit)})
    keys = await sb_request("GET", "project_api_keys", params={"is_sandbox": "eq.false", "select": "project_id,status", "status": "eq.active", "limit": "5000"})
    counts: dict = {}
    for k in keys:
        counts[k["project_id"]] = counts.get(k["project_id"], 0) + 1
    return [{**p, "active_keys": counts.get(p["id"], 0)} for p in projects]


@app.patch("/v1/admin/projects/{project_id}/status")
async def admin_set_project_status(project_id: uuid.UUID, data: StatusIn, admin=Depends(admin_user)):
    if data.status not in {"active", "paused"}:  # values allowed by projects_status_check; 'revoked' is not set from here
        raise ApiError(422, "Invalid project status", "VALIDATION_ERROR")
    rows = await sb_request("PATCH", "projects", params={"id": f"eq.{project_id}"}, body={"status": data.status, "updated_at": now_iso()})
    if not rows:
        raise ApiError(404, "Project not found")
    await audit(admin, "project_status_changed", rows[0]["user_id"], {"project_id": str(project_id), "status": data.status})
    return {"updated": True, "status": data.status}


@app.get("/v1/admin/projects/{project_id}/keys")
async def admin_project_keys(project_id: uuid.UUID, admin=Depends(admin_user)):
    return await sb_request("GET", "project_api_keys", params={"project_id": f"eq.{project_id}", "is_sandbox": "eq.false",
                                                               "select": KEY_FIELDS, "order": "created_at.desc"})  # metadata only, never hashes


@app.post("/v1/admin/keys/{key_id}/revoke")
async def admin_revoke_key(key_id: uuid.UUID, admin=Depends(admin_user)):
    rows = await sb_request("PATCH", "project_api_keys", params={"id": f"eq.{key_id}", "status": "eq.active"}, body={"status": "revoked", "revoked_at": now_iso()})
    if not rows:
        raise ApiError(404, "Active key not found")
    await audit(admin, "api_key_revoked", rows[0].get("user_id"), {"key_id": str(key_id), "project_id": rows[0].get("project_id")})
    return {"revoked": True}


@app.get("/v1/admin/tickets")
async def admin_tickets(admin=Depends(admin_user)):
    return await sb_request("GET", "support_tickets", params={"select": "id,user_id,subject,message,status,admin_reply,created_at,updated_at", "order": "created_at.desc", "limit": "200"})


@app.patch("/v1/admin/tickets/{ticket_id}")
async def admin_update_ticket(ticket_id: uuid.UUID, data: TicketAdminIn, admin=Depends(admin_user)):
    if data.status not in {"open", "in_progress", "resolved"}:
        raise ApiError(422, "Invalid ticket status", "VALIDATION_ERROR")
    rows = await sb_request("PATCH", "support_tickets", params={"id": f"eq.{ticket_id}"}, body={"status": data.status, "admin_reply": data.admin_reply, "updated_at": now_iso()})
    if not rows:
        raise ApiError(404, "Ticket not found")
    await audit(admin, "support_ticket_updated", rows[0]["user_id"], {"ticket_id": str(ticket_id), "status": data.status})
    return {"updated": True}


@app.get("/v1/admin/audit")
async def admin_audit(admin=Depends(admin_user)):
    return await sb_request("GET", "admin_audit_logs", params={"select": "id,admin_user_id,target_user_id,action,details,created_at", "order": "created_at.desc", "limit": "200"})


# =============================================================== billing
PLAN_CODE = "standard_monthly"
PAID_STATUSES = ("TRIAL", "ACTIVE")


def _parse_ts(v: str) -> datetime:
    return datetime.fromisoformat(v.replace("Z", "+00:00"))


async def ensure_trial(user_id: str):
    existing = await sb_request("GET", "subscriptions", params={"user_id": f"eq.{user_id}", "select": "id", "limit": "1"})
    if existing:
        return
    now = datetime.now(timezone.utc)
    try:
        await sb_request("POST", "subscriptions", body={"user_id": user_id, "plan_code": PLAN_CODE, "status": "TRIAL",
                         "starts_at": now.isoformat(), "trial_ends_at": (now + timedelta(days=s.trial_days)).isoformat()})
    except ApiError as e:
        if e.status != 409:
            raise


async def latest_subscription(user_id: str):
    rows = await sb_request("GET", "subscriptions", params={"user_id": f"eq.{user_id}", "select": "*", "order": "created_at.desc", "limit": "1"})
    if not rows:
        return None
    sub = rows[0]
    state = subscription_state(sub)
    if state["status"] == "EXPIRED" and sub.get("status") in PAID_STATUSES:
        await emit_subscription_event(user_id, "subscription.expired", sub)
    return sub


async def emit_subscription_event(user_id: str, event_type: str, subscription: dict):
    projects = await sb_request(
        "GET",
        "projects",
        params={
            "user_id": f"eq.{user_id}",
            "status": "neq.revoked",
            "select": "id,user_id,status,webhook_url,webhook_secret_encrypted,webhook_events",
        },
    )
    for project in projects:
        await emit_event(
            project,
            event_type,
            {"subscription_id": subscription["id"], "status": event_type.rsplit(".", 1)[-1].upper()},
            dedupe_key=f"subscription:{subscription['id']}:{event_type}",
        )


def subscription_state(sub, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    if sub is None:  # accounts created before billing existed: see README "legacy accounts"
        return {"status": "LEGACY_GRACE", "entitled": True, "plan_code": PLAN_CODE, "ends_at": None, "granted_free": False}
    status = sub["status"]
    end_raw = sub.get("trial_ends_at") if status == "TRIAL" else sub.get("ends_at") if status == "ACTIVE" else None
    end = _parse_ts(end_raw) if end_raw else None
    if status in PAID_STATUSES and end is not None and end <= now:
        status = "EXPIRED"  # computed on read; the stored row is append-only history
    entitled = status in PAID_STATUSES and (end is None or end > now)
    return {"status": status, "entitled": entitled, "plan_code": sub.get("plan_code"), "ends_at": end_raw, "granted_free": bool(sub.get("granted_free"))}


async def require_entitlement(user_id: str) -> dict:
    state = subscription_state(await latest_subscription(user_id))
    if not state["entitled"]:
        raise ApiError(402, "Your subscription is not active. Renew it to keep using paid services.", "SUBSCRIPTION_INACTIVE")
    return state


@app.get("/v1/account/subscription")
async def my_subscription(user=Depends(current_user)):
    state = subscription_state(await latest_subscription(user["id"]))
    plan = await sb_request("GET", "plans", params={"code": f"eq.{PLAN_CODE}", "select": "code,name,price_cents,currency,billing_interval", "limit": "1"})
    payments = await sb_request("GET", "subscription_payments", params={"user_id": f"eq.{user['id']}", "select": "amount_cents,currency,method,reference,created_at",
                                                                       "order": "created_at.desc", "limit": "20"})
    return {**state, "plan": plan[0] if plan else None, "payments": payments}


@app.get("/v1/account/usage")
async def account_usage(user=Depends(current_user)):
    uid = f"eq.{user['id']}"
    day30 = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    _, total = await sb_page("api_request_logs", {"user_id": uid, "select": "id", "limit": "1"})
    _, last30 = await sb_page("api_request_logs", {"user_id": uid, "created_at": f"gte.{day30}", "select": "id", "limit": "1"})
    _, errors30 = await sb_page("api_request_logs", {"user_id": uid, "status_code": "gte.400", "created_at": f"gte.{day30}", "select": "id", "limit": "1"})
    _, projects = await sb_page("projects", {"user_id": uid, "select": "id", "limit": "1"})
    return {"requests_total": total or 0, "requests_30d": last30 or 0, "errors_30d": errors30 or 0, "projects": projects or 0}


async def _require_profile(uid: str):
    rows = await sb_request("GET", "customer_profiles", params={"user_id": f"eq.{uid}", "select": "user_id", "limit": "1"})
    if not rows:
        raise ApiError(404, "User not found")


class SubscriptionChangeIn(BaseModel):
    action: Literal["activate", "extend", "trial", "suspend", "cancel", "expire"]
    months: int = Field(default=1, ge=0, le=36)
    free: bool = False
    note: str = Field(default="", max_length=300)


class PaymentIn(BaseModel):
    amount_cents: int = Field(ge=1, le=10_000_000)
    months: int = Field(ge=1, le=36)
    reference: str = Field(min_length=3, max_length=120)
    note: str = Field(default="", max_length=300)


async def _apply_subscription(uid: str, action: str, months: int, free: bool, note: str, admin) -> dict:
    now = datetime.now(timezone.utc)
    current = subscription_state(await latest_subscription(uid), now)
    row = {"user_id": uid, "plan_code": PLAN_CODE, "granted_by": admin["id"], "granted_free": free,
           "note": note.strip() or None, "starts_at": now.isoformat()}
    if action in ("activate", "extend"):
        if months < 1:
            raise ApiError(422, "Months must be at least 1", "VALIDATION_ERROR")
        base = now
        if current["status"] == "ACTIVE" and current["ends_at"]:
            base = max(now, _parse_ts(current["ends_at"]))  # extending stacks onto the remaining time
        row["status"] = "ACTIVE"
        row["ends_at"] = (base + timedelta(days=30 * months)).isoformat()
    elif action == "trial":
        row["status"] = "TRIAL"
        row["trial_ends_at"] = (now + timedelta(days=s.trial_days)).isoformat()
    else:
        row["status"] = {"suspend": "SUSPENDED", "cancel": "CANCELLED", "expire": "EXPIRED"}[action]
    rows = await sb_request("POST", "subscriptions", body=row)
    await audit(admin, "subscription_changed", uid, {"action": action, "status": row["status"], "months": months, "free": free,
                                                    "ends_at": row.get("ends_at") or row.get("trial_ends_at")})
    if row["status"] in PAID_STATUSES:
        await emit_subscription_event(uid, "subscription.activated", rows[0])
    elif action == "expire":
        await emit_subscription_event(uid, "subscription.expired", rows[0])
    return {"subscription_id": rows[0]["id"], **subscription_state(rows[0])}


@app.post("/v1/admin/users/{user_id}/subscription")
async def admin_change_subscription(
    user_id: uuid.UUID,
    data: SubscriptionChangeIn,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    admin=Depends(admin_user),
):
    uid = str(user_id)
    await _require_profile(uid)

    async def operation():
        return await _apply_subscription(uid, data.action, data.months, data.free, data.note, admin)

    return await execute_idempotent(
        request, admin["id"], f"subscription:{uid}", idempotency_key, data.model_dump(), operation
    )


@app.post("/v1/admin/users/{user_id}/payments")
async def admin_record_payment(
    user_id: uuid.UUID,
    data: PaymentIn,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    admin=Depends(admin_user),
):
    """Manual payment entry (no payment gateway yet). A repeated reference is refused, so a payment cannot be credited twice."""
    uid = str(user_id)
    await _require_profile(uid)

    async def operation():
        ref = data.reference.strip()
        dup = await sb_request("GET", "subscription_payments", params={"user_id": f"eq.{uid}", "reference": f"eq.{ref}", "select": "id", "limit": "1"})
        if dup:
            raise ApiError(409, "This payment reference is already recorded", "CONFLICT")
        pay = (await sb_request("POST", "subscription_payments", body={"user_id": uid, "amount_cents": data.amount_cents, "currency": "USD",
                                                                      "method": "manual", "reference": ref, "recorded_by": admin["id"]}))[0]
        sub = await _apply_subscription(uid, "activate", data.months, False, data.note, admin)
        await sb_request("PATCH", "subscription_payments", params={"id": f"eq.{pay['id']}"}, body={"subscription_id": sub["subscription_id"]})
        await audit(admin, "payment_recorded", uid, {"amount_cents": data.amount_cents, "currency": "USD", "months": data.months, "reference": ref})
        return {"payment_id": pay["id"], "subscription": sub}

    return await execute_idempotent(
        request, admin["id"], f"payment:{uid}", idempotency_key, data.model_dump(), operation
    )


@app.get("/v1/admin/users/{user_id}/subscription")
async def admin_user_subscription(user_id: uuid.UUID, admin=Depends(admin_user)):
    uid = str(user_id)
    await _require_profile(uid)
    history = await sb_request("GET", "subscriptions", params={"user_id": f"eq.{uid}", "select": "id,plan_code,status,starts_at,ends_at,trial_ends_at,granted_free,note,created_at",
                                                              "order": "created_at.desc", "limit": "50"})
    payments = await sb_request("GET", "subscription_payments", params={"user_id": f"eq.{uid}", "select": "id,amount_cents,currency,method,reference,subscription_id,created_at",
                                                                       "order": "created_at.desc", "limit": "50"})
    return {"current": subscription_state(history[0] if history else None), "history": history, "payments": payments}


@app.get("/v1/admin/providers")
async def admin_providers(admin=Depends(admin_user)):
    return [adapter.status for adapter in PROVIDER_ADAPTERS.values()]


# =============================================================== webhooks
WEBHOOK_EVENTS = {"payment.detected", "payment.matched", "payment.rejected", "payment.pending",
                  "wallet.connected", "wallet.disconnected", "wallet.sync_failed",
                  "subscription.activated", "subscription.expired"}
WEBHOOK_MAX_ATTEMPTS = 8
WEBHOOK_LEASE_SECONDS = 300
WORKER_STATE: dict = {"last_run_at": None, "last_error_at": None}


def webhook_cipher() -> Fernet:
    if not s.webhook_encryption_key:
        raise ApiError(503, "Webhook signing is not configured", "SERVICE_UNAVAILABLE")
    try:
        return Fernet(s.webhook_encryption_key.encode())
    except ValueError:
        raise ApiError(503, "Webhook signing is not configured", "SERVICE_UNAVAILABLE")


def sign_payload(secret: str, timestamp: int, body: bytes) -> str:
    """HMAC-SHA256 over '<timestamp>.<raw body>'. Receivers recompute it and reject stale timestamps (replay protection)."""
    return "sha256=" + hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()


def backoff_seconds(attempt: int) -> int:
    return min(30 * (2 ** max(attempt - 1, 0)), 6 * 3600)


async def emit_event(project, event_type: str, payload: dict, dedupe_key: str, force: bool = False) -> bool:
    """Queue one event for a project. Returns False when not configured or already queued (idempotent)."""
    if event_type not in WEBHOOK_EVENTS:
        raise ValueError(f"unknown event type {event_type}")
    if not project.get("webhook_url") or not project.get("webhook_secret_encrypted"):
        return False
    if not force and event_type not in (project.get("webhook_events") or []):
        return False
    event_id = "evt_" + hashlib.sha256(f"{project['id']}|{event_type}|{dedupe_key}".encode()).hexdigest()[:32]
    now = now_iso()
    envelope = {"id": event_id, "type": event_type, "created_at": now, "data": payload}
    try:  # the delivery row is the dedupe gate (unique per project + event_id)
        await sb_request("POST", "webhook_deliveries", body={"project_id": project["id"], "user_id": project["user_id"], "event_id": event_id,
                                                            "event_type": event_type, "payload": envelope, "status": "pending",
                                                            "attempts": 0, "next_attempt_at": now})
    except ApiError as e:
        if e.status == 409:
            return False
        raise
    try:
        await sb_request("POST", "webhook_events", body={"event_id": event_id, "project_id": project["id"], "user_id": project["user_id"],
                                                        "event_type": event_type, "payload": envelope})
    except ApiError as e:
        if e.status != 409:
            log.warning("webhook_event_log_failed", extra={"code": event_type})
    return True


async def _send(delivery: dict, project: dict) -> tuple[bool, int | None, str | None]:
    secret = webhook_cipher().decrypt(project["webhook_secret_encrypted"].encode()).decode()
    body = json.dumps(delivery["payload"], separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode()
    ts = int(time.time())
    headers = {"Content-Type": "application/json", "User-Agent": f"ShamFlowGateway/{VERSION}",
               "X-Gateway-Event-Id": delivery["event_id"], "X-Gateway-Event-Type": delivery["event_type"],
               "X-Gateway-Timestamp": str(ts), "X-Gateway-Signature": sign_payload(secret, ts, body)}
    try:
        r = await http().post(project["webhook_url"], content=body, headers=headers, timeout=10.0, follow_redirects=False)
    except httpx.HTTPError as e:
        return False, None, type(e).__name__  # never log the URL or the body
    ok_ = 200 <= r.status_code < 300
    return ok_, r.status_code, None if ok_ else f"HTTP {r.status_code}"


async def process_due(limit: int = 20) -> int:
    """Claim and send due deliveries. The claim is a conditional PATCH (status and attempts must still match),
    so two workers cannot both send the same attempt. The lease makes a crashed attempt retry later."""
    now = datetime.now(timezone.utc)
    due = await sb_request("GET", "webhook_deliveries", params={"status": "eq.pending", "next_attempt_at": f"lte.{now.isoformat()}",
                                                              "select": "*", "order": "next_attempt_at.asc", "limit": str(limit)})
    handled = 0
    for d in due:
        lease = (now + timedelta(seconds=WEBHOOK_LEASE_SECONDS)).isoformat()
        claimed = await sb_request("PATCH", "webhook_deliveries",
                                   params={"id": f"eq.{d['id']}", "status": "eq.pending", "attempts": f"eq.{d['attempts']}"},
                                   body={"attempts": d["attempts"] + 1, "next_attempt_at": lease})
        if not claimed:
            continue
        c = claimed[0]
        try:
            proj_rows = await sb_request("GET", "projects", params={"id": f"eq.{d['project_id']}", "select": "*", "limit": "1"})
            proj = proj_rows[0] if proj_rows else None
            if not proj or proj.get("status") == "revoked" or not proj.get("webhook_url") or not proj.get("webhook_secret_encrypted"):
                await sb_request("PATCH", "webhook_deliveries", params={"id": f"eq.{c['id']}"},
                                 body={"status": "failed", "last_error": "ENDPOINT_NOT_CONFIGURED", "next_attempt_at": None})
            elif proj.get("status") == "paused":
                await sb_request("PATCH", "webhook_deliveries", params={"id": f"eq.{c['id']}"},
                                 body={"next_attempt_at": (now + timedelta(minutes=15)).isoformat(), "last_error": "PROJECT_PAUSED"})
            else:
                ok_, code, err = await _send(c, proj)
                if ok_:
                    await sb_request("PATCH", "webhook_deliveries", params={"id": f"eq.{c['id']}"},
                                     body={"status": "delivered", "delivered_at": now_iso(), "last_http_status": code,
                                           "last_error": None, "next_attempt_at": None})
                elif c["attempts"] >= WEBHOOK_MAX_ATTEMPTS:
                    await sb_request("PATCH", "webhook_deliveries", params={"id": f"eq.{c['id']}"},
                                     body={"status": "failed", "last_http_status": code, "last_error": err or "FAILED", "next_attempt_at": None})
                else:
                    nxt = now + timedelta(seconds=backoff_seconds(c["attempts"]))
                    await sb_request("PATCH", "webhook_deliveries", params={"id": f"eq.{c['id']}"},
                                     body={"last_http_status": code, "last_error": err or "FAILED", "next_attempt_at": nxt.isoformat()})
            handled += 1
        except Exception:
            log.exception("webhook_attempt_error", extra={"code": "WEBHOOK_ATTEMPT"})  # lease expires and it is retried
    return handled


async def _worker_loop():
    while True:
        try:
            await process_due()
            WORKER_STATE["last_run_at"] = now_iso()
        except asyncio.CancelledError:
            raise
        except Exception:
            WORKER_STATE["last_error_at"] = now_iso()
            log.exception("worker_iteration_failed")
        await asyncio.sleep(s.worker_interval_seconds)


class WebhookEventsIn(BaseModel):
    events: list[str] = Field(max_length=20)


@app.post("/v1/projects/{project_id}/webhook/secret")
async def rotate_webhook_secret(
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    project=Depends(owned_project),
):
    if not project.get("webhook_url"):
        raise ApiError(400, "Set a webhook URL for this project first", "WEBHOOK_URL_REQUIRED")

    async def operation():
        secret = "whsec_" + secrets.token_urlsafe(32)
        token = webhook_cipher().encrypt(secret.encode()).decode()
        await sb_request("PATCH", "projects", params={"id": f"eq.{project['id']}", "user_id": f"eq.{project['user_id']}"},
                         body={"webhook_secret_encrypted": token, "updated_at": now_iso()})
        return {"secret": secret, "warning": "Copy this signing secret now. It will not be shown again."}

    return await execute_idempotent(
        request,
        project["user_id"],
        f"webhook-secret:{project['id']}",
        idempotency_key,
        {"project_id": project["id"]},
        operation,
        encrypt_response=True,
    )


@app.patch("/v1/projects/{project_id}/webhook/events")
async def set_webhook_events(data: WebhookEventsIn, project=Depends(owned_project)):
    if any(e not in WEBHOOK_EVENTS for e in data.events):
        raise ApiError(422, "Unsupported event type", "VALIDATION_ERROR")
    events = sorted(set(data.events))
    await sb_request("PATCH", "projects", params={"id": f"eq.{project['id']}", "user_id": f"eq.{project['user_id']}"},
                     body={"webhook_events": events, "updated_at": now_iso()})
    return {"events": events}


@app.get("/v1/projects/{project_id}/webhook/events")
async def get_webhook_events(project=Depends(owned_project)):
    return {"events": project.get("webhook_events") or [], "supported": sorted(WEBHOOK_EVENTS)}


@app.post("/v1/projects/{project_id}/webhook/test")
async def webhook_test(project=Depends(owned_project)):
    queued = await emit_event(project, "payment.pending", {"test": True, "message": "Test event from ShamFlow Gateway"},
                              dedupe_key=secrets.token_hex(8), force=True)
    if not queued:
        raise ApiError(400, "Webhook URL and signing secret are required", "WEBHOOK_NOT_CONFIGURED")
    return {"queued": True}


@app.get("/v1/projects/{project_id}/webhook/deliveries")
async def webhook_delivery_log(project=Depends(owned_project), limit: int = Query(50, ge=1, le=200)):
    return await sb_request("GET", "webhook_deliveries", params={
        "project_id": f"eq.{project['id']}",
        "select": "id,event_id,event_type,status,attempts,last_http_status,last_error,next_attempt_at,created_at,delivered_at",
        "order": "created_at.desc", "limit": str(limit)})


@app.post("/v1/projects/{project_id}/webhook/deliveries/{delivery_id}/resend")
async def webhook_resend(delivery_id: uuid.UUID, project=Depends(owned_project)):
    rows = await sb_request("PATCH", "webhook_deliveries",
                            params={"id": f"eq.{delivery_id}", "project_id": f"eq.{project['id']}", "user_id": f"eq.{project['user_id']}"},
                            body={"status": "pending", "attempts": 0, "next_attempt_at": now_iso(), "last_error": None})
    if not rows:
        raise ApiError(404, "Delivery not found")
    return {"queued": True, "status": "pending"}
