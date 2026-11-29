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

VERSION = "2.0.0"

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
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", case_sensitive=False)

s = Settings()
app = FastAPI(title=s.app_name, version=VERSION, docs_url=None, redoc_url=None, openapi_url=None)
origins = [x.strip() for x in s.cors_origins.split(",") if x.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins or ["*"], allow_credentials=False, allow_methods=["GET","POST","PATCH","DELETE","OPTIONS"], allow_headers=["Authorization","Content-Type","X-API-Key"])
app.mount("/static", StaticFiles(directory="app/static"), name="static")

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
class StatusIn(BaseModel):
    status: str

async def sb_request(method: str, table: str, *, params=None, body=None, prefer="return=representation"):
    if not s.supabase_url or not s.supabase_service_role_key:
        raise HTTPException(503, "Service configuration is incomplete")
    headers = {"apikey": s.supabase_service_role_key, "Authorization": f"Bearer {s.supabase_service_role_key}", "Content-Type": "application/json", "Prefer": prefer}
    try:
        async with httpx.AsyncClient(timeout=20) as c:
            r = await c.request(method, f"{s.supabase_url.rstrip('/')}/rest/v1/{table}", headers=headers, params=params or {}, json=body)
    except httpx.HTTPError:
        raise HTTPException(502, "Database service is temporarily unavailable")
    if r.status_code >= 400:
        try:
            payload = r.json(); detail = payload.get("message") or payload.get("details") or "Database operation failed"
        except Exception: detail = "Database operation failed"
        raise HTTPException(400, detail)
    if not r.content: return []
    try: return r.json()
    except ValueError: return []

async def current_user(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Please sign in")
    token = authorization.split(" ", 1)[1]
    if not s.supabase_url or not s.supabase_anon_key: raise HTTPException(503, "Authentication service is not configured")
    try:
        async with httpx.AsyncClient(timeout=15) as c:
            r = await c.get(f"{s.supabase_url.rstrip('/')}/auth/v1/user", headers={"apikey": s.supabase_anon_key, "Authorization": f"Bearer {token}"})
    except httpx.HTTPError: raise HTTPException(502, "Authentication service is temporarily unavailable")
    if r.status_code != 200: raise HTTPException(401, "Session expired. Please sign in again")
    u = r.json(); user = {"id": u["id"], "email": (u.get("email") or "").lower()}
    profiles = await sb_request("GET", "customer_profiles", params={"user_id":f"eq.{user['id']}","select":"status,display_name","limit":"1"})
    if not profiles:
        await sb_request("POST", "customer_profiles", body={"user_id":user["id"],"display_name":user["email"]})
        profiles = [{"status":"active","display_name":user["email"]}]
    user["status"] = profiles[0].get("status", "active")
    if user["status"] != "active": raise HTTPException(403, "This account is currently restricted. Contact support")
    return user

async def admin_user(user=Depends(current_user)):
    allowed = {e.strip().lower() for e in s.admin_emails.split(",") if e.strip()}
    if not user.get("email") or user["email"] not in allowed: raise HTTPException(403, "Administrator access required")
    return user

async def owned_project(project_id: str, user=Depends(current_user)):
    rows = await sb_request("GET", "projects", params={"id":f"eq.{project_id}","user_id":f"eq.{user['id']}","select":"*","limit":"1"})
    if not rows: raise HTTPException(404, "Project not found")
    return rows[0]

async def audit(admin, action: str, target=None, details=None):
    await sb_request("POST", "admin_audit_logs", body={"admin_user_id":admin["id"],"target_user_id":target,"action":action,"details":details or {}})

@app.get("/", include_in_schema=False)
async def dashboard(): return FileResponse("app/static/index.html")
@app.get("/health")
async def health(): return {"status":"ok","version":VERSION}
@app.get("/config", include_in_schema=False)
async def public_config():
    return {"supabase_url":s.supabase_url,"supabase_anon_key":s.supabase_anon_key,"app_name":s.app_name,"version":VERSION}
@app.get("/v1/integration/status")
async def integration_status():
    ready = bool(s.provider_mode == "authorized_api" and s.provider_api_base and s.provider_api_token and s.provider_reselling_authorized)
    return {"provider":"shamcash","status":"configured" if ready else "not_configured","capabilities":{"qr_linking":False,"account_details":False,"balances_read":False,"transactions_read":False,"send_transfer":False,"receive_payment":False}}

@app.get("/v1/me")
async def me(user=Depends(current_user)):
    rows = await sb_request("GET","customer_profiles",params={"user_id":f"eq.{user['id']}","select":"user_id,display_name,status,created_at","limit":"1"})
    return {"user":user,"profile":rows[0] if rows else None,"is_admin":user["email"] in {e.strip().lower() for e in s.admin_emails.split(",") if e.strip()}}
@app.get("/v1/wallet")
async def get_wallet(user=Depends(current_user)):
    rows=await sb_request("GET","wallet_accounts",params={"user_id":f"eq.{user['id']}","select":"id,provider,display_name,provider_address,link_status,linked_at,last_synced_at,created_at","limit":"1"})
    return rows[0] if rows else {"link_status":"not_linked","provider":"shamcash"}
@app.post("/v1/wallet/link")
async def start_link(user=Depends(current_user)):
    raise HTTPException(503,"Wallet linking is unavailable until a supported provider integration is configured")

@app.get("/v1/projects")
async def list_projects(user=Depends(current_user)):
    return await sb_request("GET","projects",params={"user_id":f"eq.{user['id']}","select":"id,name,project_type,status,webhook_url,created_at,updated_at","order":"created_at.desc"})
@app.post("/v1/projects")
async def create_project(data: ProjectIn,user=Depends(current_user)):
    if data.project_type not in ["telegram_bot","store","website","mobile_app","other"]: raise HTTPException(422,"Invalid project type")
    webhook=str(data.webhook_url) if data.webhook_url else None
    if webhook and urlparse(webhook).scheme != "https": raise HTTPException(422,"Webhook URL must use HTTPS")
    rows=await sb_request("POST","projects",body={"user_id":user["id"],"name":data.name,"project_type":data.project_type,"webhook_url":webhook})
    return rows[0]
@app.patch("/v1/projects/{project_id}")
async def update_project(project_id:str,data:ProjectIn,user=Depends(current_user)):
    webhook=str(data.webhook_url) if data.webhook_url else None
    if webhook and urlparse(webhook).scheme != "https": raise HTTPException(422,"Webhook URL must use HTTPS")
    rows=await sb_request("PATCH","projects",params={"id":f"eq.{project_id}","user_id":f"eq.{user['id']}"},body={"name":data.name,"project_type":data.project_type,"webhook_url":webhook,"updated_at":datetime.now(timezone.utc).isoformat()})
    if not rows: raise HTTPException(404,"Project not found")
    return rows[0]
@app.delete("/v1/projects/{project_id}")
async def delete_project(project_id:str,user=Depends(current_user)):
    rows=await sb_request("DELETE","projects",params={"id":f"eq.{project_id}","user_id":f"eq.{user['id']}"})
    return {"deleted":True}
@app.get("/v1/projects/{project_id}/keys")
async def list_keys(project=Depends(owned_project)):
    return await sb_request("GET","project_api_keys",params={"project_id":f"eq.{project['id']}","select":"id,label,key_prefix,scopes,status,last_used_at,expires_at,created_at","order":"created_at.desc"})
@app.post("/v1/projects/{project_id}/keys")
async def create_key(data:KeyIn,project=Depends(owned_project)):
    allowed={"wallet:read","balances:read","transactions:read"}
    if not data.scopes or any(x not in allowed for x in data.scopes): raise HTTPException(422,"Unsupported scope")
    raw="sc_live_"+secrets.token_urlsafe(32); digest=hashlib.sha256(raw.encode()).hexdigest()
    rows=await sb_request("POST","project_api_keys",body={"project_id":project["id"],"user_id":project["user_id"],"label":data.label,"key_prefix":raw[:15],"key_hash":digest,"scopes":data.scopes})
    return {"key":raw,"warning":"Copy this key now. It will not be shown again.","record":rows[0]}
@app.post("/v1/projects/{project_id}/keys/{key_id}/revoke")
async def revoke_key(key_id:str,project=Depends(owned_project)):
    rows=await sb_request("PATCH","project_api_keys",params={"id":f"eq.{key_id}","project_id":f"eq.{project['id']}","status":"eq.active"},body={"status":"revoked","revoked_at":datetime.now(timezone.utc).isoformat()})
    if not rows: raise HTTPException(404,"Active key not found")
    return {"revoked":True}
@app.get("/v1/transactions")
async def transactions(limit:int=50,user=Depends(current_user)):
    limit=max(1,min(limit,200))
    return await sb_request("GET","transactions",params={"user_id":f"eq.{user['id']}","select":"id,provider_transaction_id,direction,amount,currency,sender_name,sender_address,receiver_name,receiver_address,payment_note,occurred_at,created_at","order":"occurred_at.desc","limit":str(limit)})

async def api_key_context(x_api_key:str|None=Header(default=None)):
    if not x_api_key: raise HTTPException(401,"Missing X-API-Key")
    digest=hashlib.sha256(x_api_key.encode()).hexdigest()
    rows=await sb_request("GET","project_api_keys",params={"key_hash":f"eq.{digest}","status":"eq.active","select":"id,user_id,project_id,scopes,expires_at","limit":"1"})
    if not rows: raise HTTPException(401,"Invalid or revoked API key")
    k=rows[0]
    if k.get("expires_at") and datetime.fromisoformat(k["expires_at"].replace("Z","+00:00")) < datetime.now(timezone.utc): raise HTTPException(401,"API key expired")
    profile=await sb_request("GET","customer_profiles",params={"user_id":f"eq.{k['user_id']}","select":"status","limit":"1"})
    if not profile or profile[0].get("status") != "active": raise HTTPException(403,"Account is restricted")
    project=await sb_request("GET","projects",params={"id":f"eq.{k['project_id']}","select":"status","limit":"1"})
    if not project or project[0].get("status") != "active": raise HTTPException(403,"Project is not active")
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
    raise HTTPException(503,"Live balance is unavailable until provider integration is configured")
@app.get("/v1/public/transactions")
async def public_transactions(limit:int=50,k=Depends(api_key_context)):
    if "transactions:read" not in k["scopes"]: raise HTTPException(403,"Missing transactions:read scope")
    return await sb_request("GET","transactions",params={"user_id":f"eq.{k['user_id']}","select":"provider_transaction_id,direction,amount,currency,sender_name,sender_address,receiver_name,receiver_address,payment_note,occurred_at","order":"occurred_at.desc","limit":str(max(1,min(limit,200)))})

# Customer support tickets
@app.post("/v1/support")
async def create_ticket(data:SupportIn,user=Depends(current_user)):
    rows=await sb_request("POST","support_tickets",body={"user_id":user["id"],"subject":data.subject,"message":data.message})
    return {"created":True,"ticket":rows[0]}
@app.get("/v1/support")
async def my_tickets(user=Depends(current_user)):
    return await sb_request("GET","support_tickets",params={"user_id":f"eq.{user['id']}","select":"id,subject,message,status,admin_reply,created_at,updated_at","order":"created_at.desc"})

# Admin endpoints: email allow-list configured only in Railway environment variables.
@app.get("/v1/admin/summary")
async def admin_summary(admin=Depends(admin_user)):
    users=await sb_request("GET","customer_profiles",params={"select":"user_id,status,created_at"})
    wallets=await sb_request("GET","wallet_accounts",params={"select":"id,link_status"})
    projects=await sb_request("GET","projects",params={"select":"id,status"})
    tickets=await sb_request("GET","support_tickets",params={"select":"id,status"})
    return {"users":len(users),"active_users":sum(x.get("status")=="active" for x in users),"suspended_users":sum(x.get("status")=="suspended" for x in users),"wallets":len(wallets),"linked_wallets":sum(x.get("link_status")=="linked" for x in wallets),"projects":len(projects),"open_tickets":sum(x.get("status")=="open" for x in tickets)}
@app.get("/v1/admin/users")
async def admin_users(q:str="",limit:int=100,admin=Depends(admin_user)):
    limit=max(1,min(limit,200))
    params={"select":"user_id,display_name,status,created_at,updated_at","order":"created_at.desc","limit":str(limit)}
    if q: params["display_name"]=f"ilike.*{q.replace('*','')}*"
    profiles=await sb_request("GET","customer_profiles",params=params)
    ids=[p["user_id"] for p in profiles]
    if not ids: return []
    wallets=await sb_request("GET","wallet_accounts",params={"user_id":f"in.({','.join(ids)})","select":"user_id,link_status,display_name"})
    projects=await sb_request("GET","projects",params={"user_id":f"in.({','.join(ids)})","select":"user_id,id"})
    wm={x["user_id"]:x for x in wallets}; counts={}
    for p in projects: counts[p["user_id"]]=counts.get(p["user_id"],0)+1
    return [{**p,"wallet":wm.get(p["user_id"],{}),"project_count":counts.get(p["user_id"],0)} for p in profiles]
@app.patch("/v1/admin/users/{user_id}/status")
async def admin_set_user_status(user_id:str,data:StatusIn,admin=Depends(admin_user)):
    if data.status not in {"active","suspended","closed"}: raise HTTPException(422,"Invalid account status")
    if user_id==admin["id"] and data.status!="active": raise HTTPException(400,"You cannot suspend your own administrator account")
    rows=await sb_request("PATCH","customer_profiles",params={"user_id":f"eq.{user_id}"},body={"status":data.status,"updated_at":datetime.now(timezone.utc).isoformat()})
    if not rows: raise HTTPException(404,"User not found")
    await audit(admin,"user_status_changed",user_id,{"status":data.status})
    return {"updated":True,"status":data.status}
@app.get("/v1/admin/tickets")
async def admin_tickets(admin=Depends(admin_user)):
    return await sb_request("GET","support_tickets",params={"select":"id,user_id,subject,message,status,admin_reply,created_at,updated_at","order":"created_at.desc","limit":"200"})
@app.patch("/v1/admin/tickets/{ticket_id}")
async def admin_update_ticket(ticket_id:str,data:dict,admin=Depends(admin_user)):
    status=data.get("status","open"); reply=(data.get("admin_reply") or "")[:3000]
    if status not in {"open","in_progress","resolved"}: raise HTTPException(422,"Invalid ticket status")
    rows=await sb_request("PATCH","support_tickets",params={"id":f"eq.{ticket_id}"},body={"status":status,"admin_reply":reply,"updated_at":datetime.now(timezone.utc).isoformat()})
    if not rows: raise HTTPException(404,"Ticket not found")
    await audit(admin,"support_ticket_updated",rows[0]["user_id"],{"ticket_id":ticket_id,"status":status})
    return {"updated":True}
@app.get("/v1/admin/audit")
async def admin_audit(admin=Depends(admin_user)):
    return await sb_request("GET","admin_audit_logs",params={"select":"id,admin_user_id,target_user_id,action,details,created_at","order":"created_at.desc","limit":"200"})
