from __future__ import annotations
import hashlib, secrets, time
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, Depends, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, HttpUrl
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    app_name: str = "ShamCash Gateway"
    app_env: str = "production"
    api_prefix: str = "/v1"
    supabase_url: str = ""
    supabase_anon_key: str = ""
    supabase_service_role_key: str = ""
    shamcash_provider_mode: str = "disabled"
    shamcash_provider_token: str = ""
    shamcash_provider_reselling_authorized: bool = False
    cors_origins: str = "*"
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

s = Settings()
app = FastAPI(title=s.app_name, version="1.0.0", description="Multi-project ShamCash wallet gateway")
origins = [x.strip() for x in s.cors_origins.split(",") if x.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins or ["*"], allow_credentials=False, allow_methods=["*"], allow_headers=["*"])
app.mount("/static", StaticFiles(directory="app/static"), name="static")

class ProjectIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    project_type: str = "other"
    webhook_url: Optional[HttpUrl] = None

class KeyIn(BaseModel):
    label: str = Field(default="Default key", min_length=2, max_length=60)
    scopes: list[str] = ["wallet:read", "balances:read", "transactions:read"]

async def sb_request(method: str, table: str, *, user_token: str | None = None, params=None, body=None, prefer="return=representation"):
    if not s.supabase_url or not s.supabase_service_role_key:
        raise HTTPException(503, "Supabase is not configured. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY.")
    headers = {"apikey": s.supabase_service_role_key, "Authorization": f"Bearer {s.supabase_service_role_key}", "Content-Type": "application/json", "Prefer": prefer}
    if user_token: headers["Authorization"] = f"Bearer {s.supabase_service_role_key}"
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.request(method, f"{s.supabase_url.rstrip('/')}/rest/v1/{table}", headers=headers, params=params or {}, json=body)
    if r.status_code >= 400:
        detail = "Database operation failed"
        try: detail = r.json().get("message") or r.json().get("details") or detail
        except Exception: pass
        raise HTTPException(400, detail)
    if not r.content: return []
    return r.json()

async def current_user(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Missing Supabase access token")
    token = authorization.split(" ", 1)[1]
    if not s.supabase_url or not s.supabase_anon_key:
        raise HTTPException(503, "Supabase Auth is not configured")
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.get(f"{s.supabase_url.rstrip('/')}/auth/v1/user", headers={"apikey": s.supabase_anon_key, "Authorization": f"Bearer {token}"})
    if r.status_code != 200: raise HTTPException(401, "Invalid or expired login session")
    u = r.json()
    return {"id": u["id"], "email": u.get("email")}

async def owned_project(project_id: str, user=Depends(current_user)):
    rows = await sb_request("GET", "projects", params={"id": f"eq.{project_id}", "user_id": f"eq.{user['id']}", "select": "*", "limit": "1"})
    if not rows: raise HTTPException(404, "Project not found")
    return rows[0]

@app.get("/", include_in_schema=False)
async def dashboard(): return FileResponse("app/static/index.html")

@app.get("/health")
async def health(): return {"status":"ok", "service":s.app_name, "version":"1.0.0"}

@app.get("/v1/integration/status")
async def integration_status():
    enabled = s.shamcash_provider_mode == "shamcash_api" and bool(s.shamcash_provider_token) and s.shamcash_provider_reselling_authorized
    return {"provider":"shamcash", "status":"configured" if enabled else "awaiting_authorized_provider_credentials", "capabilities":{"qr_linking":False,"account_details":False,"balances_read":False,"incoming_transactions_read":False,"outgoing_transaction_history":False,"send_transfer":False}, "message":"Provider adapter is intentionally disabled until authorized API documentation and credentials are supplied. No simulated wallet operations are performed."}

@app.get("/v1/me")
async def me(user=Depends(current_user)):
    rows = await sb_request("GET", "customer_profiles", params={"user_id":f"eq.{user['id']}","select":"*","limit":"1"})
    if not rows:
        rows = await sb_request("POST", "customer_profiles", body={"user_id":user["id"],"display_name":user.get("email")})
    return {"user":user,"profile":rows[0] if rows else None}

@app.get("/v1/wallet")
async def get_wallet(user=Depends(current_user)):
    rows = await sb_request("GET", "wallet_accounts", params={"user_id":f"eq.{user['id']}","select":"id,provider,display_name,provider_address,link_status,linked_at,last_synced_at,created_at","limit":"1"})
    return rows[0] if rows else {"link_status":"not_linked", "provider":"shamcash", "message":"No wallet linked"}

@app.post("/v1/wallet/link")
async def start_link(user=Depends(current_user)):
    raise HTTPException(501, "QR linking is not enabled: an authorized ShamCash provider API endpoint and credentials are required. No QR or session has been created.")

@app.get("/v1/projects")
async def list_projects(user=Depends(current_user)):
    return await sb_request("GET", "projects", params={"user_id":f"eq.{user['id']}","select":"id,name,project_type,status,webhook_url,created_at,updated_at","order":"created_at.desc"})

@app.post("/v1/projects")
async def create_project(data: ProjectIn, user=Depends(current_user)):
    if data.project_type not in ["telegram_bot","store","website","mobile_app","other"]: raise HTTPException(422,"Invalid project_type")
    webhook = str(data.webhook_url) if data.webhook_url else None
    if webhook and urlparse(webhook).scheme != "https": raise HTTPException(422,"Webhook URL must use HTTPS")
    rows = await sb_request("POST", "projects", body={"user_id":user["id"],"name":data.name,"project_type":data.project_type,"webhook_url":webhook})
    return rows[0]

@app.patch("/v1/projects/{project_id}")
async def update_project(project_id: str, data: ProjectIn, user=Depends(current_user)):
    webhook = str(data.webhook_url) if data.webhook_url else None
    rows = await sb_request("PATCH", "projects", params={"id":f"eq.{project_id}","user_id":f"eq.{user['id']}"}, body={"name":data.name,"project_type":data.project_type,"webhook_url":webhook,"updated_at":datetime.now(timezone.utc).isoformat()})
    if not rows: raise HTTPException(404,"Project not found")
    return rows[0]

@app.delete("/v1/projects/{project_id}")
async def delete_project(project_id: str, user=Depends(current_user)):
    rows = await sb_request("DELETE", "projects", params={"id":f"eq.{project_id}","user_id":f"eq.{user['id']}"})
    return {"deleted":True}

@app.get("/v1/projects/{project_id}/keys")
async def list_keys(project=Depends(owned_project)):
    return await sb_request("GET", "project_api_keys", params={"project_id":f"eq.{project['id']}","select":"id,label,key_prefix,scopes,status,last_used_at,expires_at,created_at","order":"created_at.desc"})

@app.post("/v1/projects/{project_id}/keys")
async def create_key(data: KeyIn, project=Depends(owned_project)):
    allowed={"wallet:read","balances:read","transactions:read"}
    if not data.scopes or any(x not in allowed for x in data.scopes): raise HTTPException(422,"Unsupported scope")
    raw="sc_live_"+secrets.token_urlsafe(32)
    digest=hashlib.sha256(raw.encode()).hexdigest()
    rows=await sb_request("POST","project_api_keys",body={"project_id":project["id"],"user_id":project["user_id"],"label":data.label,"key_prefix":raw[:15],"key_hash":digest,"scopes":data.scopes})
    return {"key":raw,"warning":"Copy this key now. It will not be shown again.","record":rows[0]}

@app.post("/v1/projects/{project_id}/keys/{key_id}/revoke")
async def revoke_key(key_id: str, project=Depends(owned_project)):
    rows=await sb_request("PATCH","project_api_keys",params={"id":f"eq.{key_id}","project_id":f"eq.{project['id']}","status":"eq.active"},body={"status":"revoked","revoked_at":datetime.now(timezone.utc).isoformat()})
    if not rows: raise HTTPException(404,"Active key not found")
    return {"revoked":True}

@app.get("/v1/transactions")
async def transactions(limit:int=50, user=Depends(current_user)):
    limit=max(1,min(limit,200))
    return await sb_request("GET","transactions",params={"user_id":f"eq.{user['id']}","select":"id,provider_transaction_id,direction,amount,currency,sender_name,sender_address,receiver_name,receiver_address,payment_note,occurred_at,created_at","order":"occurred_at.desc","limit":str(limit)})

async def api_key_context(x_api_key: str | None = Header(default=None)):
    if not x_api_key: raise HTTPException(401,"Missing X-API-Key")
    digest=hashlib.sha256(x_api_key.encode()).hexdigest()
    rows=await sb_request("GET","project_api_keys",params={"key_hash":f"eq.{digest}","status":"eq.active","select":"id,user_id,project_id,scopes,expires_at","limit":"1"})
    if not rows: raise HTTPException(401,"Invalid or revoked API key")
    k=rows[0]
    if k.get("expires_at") and datetime.fromisoformat(k["expires_at"].replace("Z","+00:00")) < datetime.now(timezone.utc): raise HTTPException(401,"API key expired")
    await sb_request("PATCH","project_api_keys",params={"id":f"eq.{k['id']}"},body={"last_used_at":datetime.now(timezone.utc).isoformat()})
    return k

@app.get("/v1/public/wallet")
async def public_wallet(k=Depends(api_key_context)):
    if "wallet:read" not in k["scopes"]: raise HTTPException(403,"Missing wallet:read scope")
    rows=await sb_request("GET","wallet_accounts",params={"user_id":f"eq.{k['user_id']}","select":"id,provider,display_name,provider_address,link_status,linked_at,last_synced_at","limit":"1"})
    return rows[0] if rows else {"link_status":"not_linked"}

@app.get("/v1/public/balance")
async def public_balance(k=Depends(api_key_context)):
    if "balances:read" not in k["scopes"]: raise HTTPException(403,"Missing balances:read scope")
    rows=await sb_request("GET","wallet_accounts",params={"user_id":f"eq.{k['user_id']}","select":"link_status","limit":"1"})
    if not rows or rows[0]["link_status"]!="linked": raise HTTPException(409,"Wallet is not linked")
    raise HTTPException(501,"Live balance reading requires the authorized provider adapter")

@app.get("/v1/public/transactions")
async def public_transactions(limit:int=50,k=Depends(api_key_context)):
    if "transactions:read" not in k["scopes"]: raise HTTPException(403,"Missing transactions:read scope")
    limit=max(1,min(limit,200))
    return await sb_request("GET","transactions",params={"user_id":f"eq.{k['user_id']}","select":"provider_transaction_id,direction,amount,currency,sender_name,sender_address,receiver_name,receiver_address,payment_note,occurred_at","order":"occurred_at.desc","limit":str(limit)})

@app.get("/v1/docs-note", include_in_schema=False)
async def docs_note(): return {"docs":"/docs", "auth":"Dashboard: Supabase access token. Project API: X-API-Key.","public_endpoints":["GET /v1/public/wallet","GET /v1/public/balance","GET /v1/public/transactions"]}
