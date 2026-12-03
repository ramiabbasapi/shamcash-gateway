-- ShamCash Gateway v1 - run once in Supabase SQL Editor
create extension if not exists pgcrypto;

create table if not exists public.customer_profiles (
 user_id uuid primary key references auth.users(id) on delete cascade,
 display_name text, status text not null default 'active' check(status in ('active','suspended','closed')),
 created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists public.wallet_accounts (
 id uuid primary key default gen_random_uuid(), user_id uuid not null unique references auth.users(id) on delete cascade,
 provider text not null default 'shamcash', provider_account_id text unique, display_name text, provider_address text,
 link_status text not null default 'not_linked' check(link_status in ('not_linked','pending','linked','expired','failed','unlinked')),
 provider_session_status text, linked_at timestamptz, last_synced_at timestamptz, created_at timestamptz not null default now(), updated_at timestamptz not null default now()
);
create table if not exists public.link_sessions (
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 wallet_id uuid references public.wallet_accounts(id) on delete set null, provider_session_id text not null unique,
 status text not null default 'pending' check(status in ('pending','completed','expired','failed','cancelled')),
 expires_at timestamptz, qr_payload_encrypted text, created_at timestamptz not null default now(), completed_at timestamptz
);
create table if not exists public.projects (
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 name text not null check(length(name) between 2 and 80), project_type text not null default 'other' check(project_type in ('telegram_bot','store','website','mobile_app','other')),
 status text not null default 'active' check(status in ('active','paused','revoked')), webhook_url text,
 created_at timestamptz not null default now(), updated_at timestamptz not null default now(), unique(id,user_id)
);
create table if not exists public.project_api_keys (
 id uuid primary key default gen_random_uuid(), project_id uuid not null, user_id uuid not null references auth.users(id) on delete cascade,
 label text not null, key_prefix text not null, key_hash text not null unique,
 scopes text[] not null default array['wallet:read','balances:read','transactions:read'],
 status text not null default 'active' check(status in ('active','revoked')), last_used_at timestamptz, expires_at timestamptz,
 created_at timestamptz not null default now(), revoked_at timestamptz,
 constraint project_api_keys_project_owner_fk foreign key(project_id,user_id) references public.projects(id,user_id) on delete cascade
);
create table if not exists public.transactions (
 id uuid primary key default gen_random_uuid(), wallet_id uuid not null references public.wallet_accounts(id) on delete cascade,
 user_id uuid not null references auth.users(id) on delete cascade, provider_transaction_id text not null,
 direction text not null check(direction in ('incoming','outgoing','unknown')), amount numeric(24,8) not null check(amount >= 0), currency text not null,
 sender_name text, sender_address text, receiver_name text, receiver_address text, payment_note text,
 occurred_at timestamptz not null, raw_provider_data jsonb not null default '{}'::jsonb, created_at timestamptz not null default now(),
 unique(wallet_id,provider_transaction_id)
);
create table if not exists public.webhook_deliveries (
 id uuid primary key default gen_random_uuid(), project_id uuid not null, user_id uuid not null,
 event_id text not null, event_type text not null, payload jsonb not null,
 status text not null default 'pending' check(status in ('pending','delivered','failed')),
 attempts integer not null default 0, next_attempt_at timestamptz, last_http_status integer, last_error text,
 created_at timestamptz not null default now(), delivered_at timestamptz, unique(project_id,event_id),
 foreign key(project_id,user_id) references public.projects(id,user_id) on delete cascade
);
create table if not exists public.api_request_logs (
 id bigserial primary key, user_id uuid not null references auth.users(id) on delete cascade,
 project_id uuid, api_key_id uuid references public.project_api_keys(id) on delete set null,
 method text not null, path text not null, status_code integer, duration_ms integer, request_id text not null, created_at timestamptz not null default now()
);
create table if not exists public.admin_audit_logs (
 id bigserial primary key, admin_user_id uuid references auth.users(id) on delete set null,
 target_user_id uuid references auth.users(id) on delete set null, action text not null, details jsonb not null default '{}'::jsonb, created_at timestamptz not null default now()
);
create index if not exists idx_projects_user on public.projects(user_id);
create index if not exists idx_transactions_user_time on public.transactions(user_id,occurred_at desc);
create index if not exists idx_transactions_wallet_time on public.transactions(wallet_id,occurred_at desc);
create index if not exists idx_api_keys_project on public.project_api_keys(project_id,status);
create index if not exists idx_webhook_pending on public.webhook_deliveries(status,next_attempt_at);

-- RLS: browser users have read-only access to their own customer data.
do $$ declare t text; begin
 foreach t in array array['customer_profiles','wallet_accounts','link_sessions','projects','project_api_keys','transactions','webhook_deliveries','api_request_logs','admin_audit_logs'] loop
  execute format('alter table public.%I enable row level security',t);
 end loop;
end $$;
drop policy if exists profile_owner_read on public.customer_profiles;
create policy profile_owner_read on public.customer_profiles for select to authenticated using(auth.uid()=user_id);
drop policy if exists profile_owner_update on public.customer_profiles;
create policy profile_owner_update on public.customer_profiles for update to authenticated using(auth.uid()=user_id) with check(auth.uid()=user_id);
drop policy if exists wallet_owner_read on public.wallet_accounts;
create policy wallet_owner_read on public.wallet_accounts for select to authenticated using(auth.uid()=user_id);
drop policy if exists link_owner_read on public.link_sessions;
create policy link_owner_read on public.link_sessions for select to authenticated using(auth.uid()=user_id);
drop policy if exists project_owner_all on public.projects;
create policy project_owner_all on public.projects for all to authenticated using(auth.uid()=user_id) with check(auth.uid()=user_id);
drop policy if exists key_owner_read on public.project_api_keys;
create policy key_owner_read on public.project_api_keys for select to authenticated using(auth.uid()=user_id);
drop policy if exists tx_owner_read on public.transactions;
create policy tx_owner_read on public.transactions for select to authenticated using(auth.uid()=user_id);
drop policy if exists webhook_owner_read on public.webhook_deliveries;
create policy webhook_owner_read on public.webhook_deliveries for select to authenticated using(auth.uid()=user_id);
drop policy if exists log_owner_read on public.api_request_logs;
create policy log_owner_read on public.api_request_logs for select to authenticated using(auth.uid()=user_id);
-- No authenticated policy on admin_audit_logs. service role only.
