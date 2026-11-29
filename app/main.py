"""ShamCash Gateway API (v2.1.0).

Security notes
- The Supabase service-role key is used ONLY here, on the server.
- Every owner-scoped query filters by the authenticated user id; path ids are UUID-validated.
- No financial data is ever fabricated: provider-dependent endpoints answer 503 until a
  documented, authorized provider integration is configured.
"""
from __future__ import annotations

import csv
import hashlib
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
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import httpx
from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, HttpUrl
from pydantic_settings import BaseSettings, SettingsConfigDict
from starlette.exceptions import HTTPException as StarletteHTTPException

VERSION = "2.1.0"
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
    provider_mode: str = "disabled"
    provider_api_base: str = ""
    provider_api_token: str = ""
    provider_reselling_authorized: bool = False
    max_projects_per_user: int = 20
    max_keys_per_project: int = 10
    rate_limit_per_key: int = 120   # requests / minute / API key
    rate_limit_per_user: int = 240  # requests / minute / signed-in user
    max_body_bytes: int = 65536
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
    yield
    global _client
    if _client is not None:  # graceful shutdown
        await _client.aclose()
        _client = None


app = FastAPI(title=s.app_name, version=VERSION, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
origins = [x.strip() for x in s.cors_origins.split(",") if x.strip()]
app.add_middleware(
    CORSMiddleware, allow_origins=origins or ["*"], allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key"], expose_headers=["X-Request-ID"],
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
    if request.url.path.startswith("/v1/public/"):  # unified envelope for the developer API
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
        try:
            await sb_request("POST", "customer_profiles", body={"user_id": user["id"], "display_name": user["email"]})
        except ApiError as e:
            if e.status != 409:  # concurrent first-request race is fine
                raise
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
    rows = await sb_request("GET", "projects", params={"id": f"eq.{project_id}", "user_id": f"eq.{user['id']}", "select": "*", "limit": "1"})
    if not rows:
        raise ApiError(404, "Project not found", "NOT_FOUND")  # same answer for "not yours" and "missing": no IDOR oracle
    return rows[0]


async def audit(admin, action: str, target=None, details=None):
    await sb_request("POST", "admin_audit_logs", body={"admin_user_id": admin["id"], "target_user_id": target, "action": action, "details": details or {}})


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


class TicketAdminIn(BaseModel):
    status: str = "open"
    admin_reply: str = Field(default="", max_length=3000)


def clean_webhook(url: Optional[HttpUrl]) -> Optional[str]:
    if not url:
        return None
    w = str(url)
    if urlparse(w).scheme != "https":
        raise ApiError(422, "Webhook URL must use HTTPS", "VALIDATION_ERROR")
    return w


# ---------------------------------------------------------- public + health
@app.get("/", include_in_schema=False)
async def index():
    return FileResponse(STATIC_DIR / "index.html")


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
    return {"supabase_url": s.supabase_url, "supabase_anon_key": s.supabase_anon_key, "app_name": s.app_name, "version": VERSION}


def provider_ready() -> bool:
    return bool(s.provider_mode == "authorized_api" and s.provider_api_base and s.provider_api_token and s.provider_reselling_authorized)


@app.get("/v1/integration/status")
async def integration_status():
    # Capabilities stay False: no provider adapter is implemented, so nothing financial is ever claimed.
    return {"provider": "shamcash", "status": "configured" if provider_ready() else "not_configured",
            "capabilities": {"qr_linking": False, "account_details": False, "balances_read": False, "transactions_read": False, "send_transfer": False, "receive_payment": False}}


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
    _, n_projects = await sb_page("projects", {"user_id": uid, "select": "id", "limit": "1"})
    _, n_keys = await sb_page("project_api_keys", {"user_id": uid, "status": "eq.active", "select": "id", "limit": "1"})
    _, n_tx = await sb_page("transactions", {"user_id": uid, "select": "id", "limit": "1"})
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
    raise ApiError(503, "Wallet linking is unavailable until a supported provider integration is configured", "PROVIDER_NOT_CONFIGURED")


# ----------------------------------------------------------------- projects
@app.get("/v1/projects")
async def list_projects(user=Depends(current_user)):
    return await sb_request("GET", "projects", params={"user_id": f"eq.{user['id']}", "select": "id,name,project_type,status,webhook_url,created_at,updated_at", "order": "created_at.desc"})


@app.post("/v1/projects")
async def create_project(data: ProjectIn, user=Depends(current_user)):
    if data.project_type not in PROJECT_TYPES:
        raise ApiError(422, "Invalid project type", "VALIDATION_ERROR")
    _, n = await sb_page("projects", {"user_id": f"eq.{user['id']}", "select": "id", "limit": "1"})
    if (n or 0) >= s.max_projects_per_user:
        raise ApiError(400, f"Project limit reached ({s.max_projects_per_user})", "LIMIT_REACHED")
    rows = await sb_request("POST", "projects", body={"user_id": user["id"], "name": data.name.strip(), "project_type": data.project_type, "webhook_url": clean_webhook(data.webhook_url)})
    return rows[0]


@app.get("/v1/projects/{project_id}")
async def get_project(project=Depends(owned_project)):
    return {k: project.get(k) for k in ("id", "name", "project_type", "status", "webhook_url", "created_at", "updated_at")}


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


KEY_FIELDS = "id,label,key_prefix,scopes,status,last_used_at,expires_at,created_at"


@app.get("/v1/projects/{project_id}/keys")
async def list_keys(project=Depends(owned_project)):
    return await sb_request("GET", "project_api_keys", params={"project_id": f"eq.{project['id']}", "select": KEY_FIELDS, "order": "created_at.desc"})


async def _issue_key(project, label: str, scopes: list[str]):
    if not scopes or any(x not in ALL_SCOPES for x in scopes):
        raise ApiError(422, "Unsupported scope", "VALIDATION_ERROR")
    _, active = await sb_page("project_api_keys", {"project_id": f"eq.{project['id']}", "status": "eq.active", "select": "id", "limit": "1"})
    if (active or 0) >= s.max_keys_per_project:
        raise ApiError(400, f"Active key limit reached ({s.max_keys_per_project})", "LIMIT_REACHED")
    raw = "sc_live_" + secrets.token_urlsafe(32)
    rows = await sb_request("POST", "project_api_keys", body={"project_id": project["id"], "user_id": project["user_id"], "label": label.strip(),
                                                              "key_prefix": raw[:15], "key_hash": hashlib.sha256(raw.encode()).hexdigest(), "scopes": sorted(set(scopes))})
    return {"key": raw, "warning": "Copy this key now. It will not be shown again.", "record": {k: rows[0].get(k) for k in KEY_FIELDS.split(",")}}


@app.post("/v1/projects/{project_id}/keys")
async def create_key(data: KeyIn, project=Depends(owned_project)):
    return await _issue_key(project, data.label, data.scopes)


async def _revoke(key_id: str, project_id: str) -> bool:
    rows = await sb_request("PATCH", "project_api_keys", params={"id": f"eq.{key_id}", "project_id": f"eq.{project_id}", "status": "eq.active"}, body={"status": "revoked", "revoked_at": now_iso()})
    return bool(rows)


@app.post("/v1/projects/{project_id}/keys/{key_id}/revoke")
async def revoke_key(key_id: uuid.UUID, project=Depends(owned_project)):
    if not await _revoke(str(key_id), project["id"]):
        raise ApiError(404, "Active key not found")
    return {"revoked": True}


@app.post("/v1/projects/{project_id}/keys/{key_id}/rotate")
async def rotate_key(key_id: uuid.UUID, project=Depends(owned_project)):
    old = await sb_request("GET", "project_api_keys", params={"id": f"eq.{key_id}", "project_id": f"eq.{project['id']}", "status": "eq.active", "select": "label,scopes", "limit": "1"})
    if not old:
        raise ApiError(404, "Active key not found")
    new = await _issue_key(project, old[0]["label"], old[0]["scopes"])  # issue first: never leave the project without a key
    await _revoke(str(key_id), project["id"])
    return new


# ------------------------------------------------------------- transactions
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
TX_SELECT = "id,provider_transaction_id,direction,amount,currency,sender_name,sender_address,receiver_name,receiver_address,payment_note,occurred_at,created_at"


def tx_params(user_id: str, q: str, direction: str, date_from: str, date_to: str) -> dict:
    p = {"user_id": f"eq.{user_id}", "select": TX_SELECT, "order": "occurred_at.desc"}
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
    rows = await sb_request("GET", "project_api_keys", params={"key_hash": f"eq.{digest}", "status": "eq.active", "select": "id,user_id,project_id,scopes,expires_at,last_used_at", "limit": "1"})
    if not rows:
        raise ApiError(401, "Invalid or revoked API key", "INVALID_API_KEY")
    k = rows[0]
    if k.get("expires_at") and datetime.fromisoformat(k["expires_at"].replace("Z", "+00:00")) < datetime.now(timezone.utc):
        raise ApiError(401, "API key expired", "API_KEY_EXPIRED")
    rate_limit(f"key:{k['id']}", s.rate_limit_per_key)
    profile = await sb_request("GET", "customer_profiles", params={"user_id": f"eq.{k['user_id']}", "select": "status", "limit": "1"})
    if not profile or profile[0].get("status") != "active":
        raise ApiError(403, "Account is restricted", "ACCOUNT_RESTRICTED")
    project = await sb_request("GET", "projects", params={"id": f"eq.{k['project_id']}", "select": "status", "limit": "1"})
    if not project or project[0].get("status") != "active":
        raise ApiError(403, "Project is not active", "PROJECT_INACTIVE")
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
    raise ApiError(503, "Live balance is unavailable until provider integration is configured", "PROVIDER_NOT_CONFIGURED")


@app.get("/v1/public/transactions")
async def public_transactions(request: Request, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=100000), k=Depends(api_key_context)):
    need(k, "transactions:read")
    rows = await sb_request("GET", "transactions", params={"user_id": f"eq.{k['user_id']}", "select": "provider_transaction_id,direction,amount,currency,sender_name,sender_address,receiver_name,receiver_address,payment_note,occurred_at",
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
            "linked_wallets": await n("wallet_accounts", link_status="eq.linked"), "projects": await n("projects"),
            "active_keys": await n("project_api_keys", status="eq.active"), "transactions": await n("transactions"),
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
    projects = await sb_request("GET", "projects", params={"user_id": inlist, "select": "user_id,id"})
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


@app.get("/v1/admin/projects")
async def admin_projects(limit: int = Query(100, ge=1, le=200), admin=Depends(admin_user)):
    projects = await sb_request("GET", "projects", params={"select": "id,user_id,name,project_type,status,created_at", "order": "created_at.desc", "limit": str(limit)})
    keys = await sb_request("GET", "project_api_keys", params={"select": "project_id,status", "status": "eq.active", "limit": "5000"})
    counts: dict = {}
    for k in keys:
        counts[k["project_id"]] = counts.get(k["project_id"], 0) + 1
    return [{**p, "active_keys": counts.get(p["id"], 0)} for p in projects]


@app.get("/v1/admin/projects/{project_id}/keys")
async def admin_project_keys(project_id: uuid.UUID, admin=Depends(admin_user)):
    return await sb_request("GET", "project_api_keys", params={"project_id": f"eq.{project_id}", "select": KEY_FIELDS, "order": "created_at.desc"})  # metadata only, never hashes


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
