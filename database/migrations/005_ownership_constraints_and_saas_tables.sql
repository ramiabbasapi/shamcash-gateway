-- 005: ownership integrity + SaaS tables (subscriptions, webhook secrets, idempotency, provider status).
-- Additive only. No table is dropped or recreated, no row is changed or deleted.
-- Pre-checks run on the live project (both returned 0):
--   project_api_keys whose user_id != project owner  -> 0
--   webhook_deliveries whose user_id != project owner -> 0
-- Run 004 before this file. Idempotent where PostgreSQL allows it.

-- ---------------------------------------------------------------- 1) ownership FKs
-- The live database had only single-column FKs, so a key could point at another user's project.
-- projects(id, user_id) already has a UNIQUE constraint (projects_id_user_id_key), so this FK is valid.
do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'project_api_keys_project_owner_fk') then
    alter table public.project_api_keys
      add constraint project_api_keys_project_owner_fk foreign key (project_id, user_id)
      references public.projects(id, user_id) on delete cascade;
  end if;
  if not exists (select 1 from pg_constraint where conname = 'webhook_deliveries_project_owner_fk') then
    alter table public.webhook_deliveries
      add constraint webhook_deliveries_project_owner_fk foreign key (project_id, user_id)
      references public.projects(id, user_id) on delete cascade;
  end if;
end $$;

-- ---------------------------------------------------------------- 2) webhook signing secret (encrypted, never plaintext)
-- projects.webhook_secret_hash can't sign payloads. The app encrypts the secret with
-- WEBHOOK_ENCRYPTION_KEY (Railway variable) and stores only the ciphertext here.
alter table public.projects add column if not exists webhook_secret_encrypted text;
alter table public.projects add column if not exists webhook_events text[] not null default array['payment.matched'];

-- ---------------------------------------------------------------- 3) plans and subscriptions
create table if not exists public.plans (
  code text primary key,
  name text not null,
  price_cents integer not null check (price_cents >= 0),
  currency text not null default 'USD',
  billing_interval text not null default 'month' check (billing_interval in ('month','year')),
  max_projects integer not null default 3,
  active boolean not null default true,
  created_at timestamptz not null default now()
);
insert into public.plans (code, name, price_cents, currency, billing_interval, max_projects)
values ('standard_monthly', 'Standard (monthly)', 500, 'USD', 'month', 20)
on conflict (code) do nothing;

create table if not exists public.subscriptions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  plan_code text not null references public.plans(code),
  status text not null default 'PENDING_PAYMENT'
    check (status in ('TRIAL','ACTIVE','EXPIRED','SUSPENDED','CANCELLED','PENDING_PAYMENT')),
  trial_ends_at timestamptz,
  starts_at timestamptz,
  ends_at timestamptz,
  granted_free boolean not null default false,
  granted_by uuid references auth.users(id) on delete set null,
  note text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists idx_subscriptions_user on public.subscriptions(user_id, created_at desc);
create index if not exists idx_subscriptions_end on public.subscriptions(status, ends_at);

-- Manual payments recorded by an administrator (no payment gateway in this version).
create table if not exists public.subscription_payments (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  subscription_id uuid references public.subscriptions(id) on delete set null,
  amount_cents integer not null check (amount_cents >= 0),
  currency text not null default 'USD',
  method text not null default 'manual',
  reference text,
  recorded_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now()
);
create index if not exists idx_sub_payments_user on public.subscription_payments(user_id, created_at desc);

-- ---------------------------------------------------------------- 4) webhook event log (one row per event per project)
-- webhook_deliveries already exists (per project+event_id). This table records the event itself
-- so that the same event is never produced twice even if a worker retries.
create table if not exists public.webhook_events (
  id uuid primary key default gen_random_uuid(),
  event_id text not null unique,
  project_id uuid not null,
  user_id uuid not null,
  event_type text not null check (event_type in (
    'payment.detected','payment.matched','payment.rejected','payment.pending',
    'wallet.connected','wallet.disconnected','wallet.sync_failed',
    'subscription.activated','subscription.expired')),
  payload jsonb not null,
  created_at timestamptz not null default now(),
  foreign key (project_id, user_id) references public.projects(id, user_id) on delete cascade
);
create index if not exists idx_webhook_events_project on public.webhook_events(project_id, created_at desc);

-- ---------------------------------------------------------------- 5) idempotency keys for sensitive POST requests
create table if not exists public.idempotency_keys (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  scope text not null,
  idempotency_key text not null check (length(idempotency_key) between 8 and 128),
  request_hash text not null,
  response_status integer,
  response_body jsonb,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '24 hours'),
  unique (user_id, scope, idempotency_key)
);
create index if not exists idx_idem_expires on public.idempotency_keys(expires_at);

-- ---------------------------------------------------------------- 6) provider status (one row per provider)
create table if not exists public.provider_status (
  provider text primary key,
  enabled boolean not null default false,
  auth_state text not null default 'pending_integration'
    check (auth_state in ('pending_integration','configured','authenticated','failed')),
  last_checked_at timestamptz,
  last_sync_at timestamptz,
  last_error_code text,
  updated_at timestamptz not null default now()
);
insert into public.provider_status (provider, enabled, auth_state)
values ('shamcash', false, 'pending_integration'), ('syriatel_cash', false, 'pending_integration')
on conflict (provider) do nothing;

-- ---------------------------------------------------------------- 7) RLS: owners may read, nobody browser-side may write
alter table public.plans enable row level security;
alter table public.subscriptions enable row level security;
alter table public.subscription_payments enable row level security;
alter table public.webhook_events enable row level security;
alter table public.idempotency_keys enable row level security;
alter table public.provider_status enable row level security;

drop policy if exists plans_public_read on public.plans;
create policy plans_public_read on public.plans for select to authenticated using (active = true);
drop policy if exists subscription_owner_read on public.subscriptions;
create policy subscription_owner_read on public.subscriptions for select to authenticated using (auth.uid() = user_id);
drop policy if exists sub_payment_owner_read on public.subscription_payments;
create policy sub_payment_owner_read on public.subscription_payments for select to authenticated using (auth.uid() = user_id);
drop policy if exists webhook_event_owner_read on public.webhook_events;
create policy webhook_event_owner_read on public.webhook_events for select to authenticated using (auth.uid() = user_id);
drop policy if exists provider_status_read on public.provider_status;
create policy provider_status_read on public.provider_status for select to authenticated using (true);
-- idempotency_keys: no client policy at all (server only).

revoke insert, update, delete, truncate on public.plans, public.subscriptions, public.subscription_payments,
  public.webhook_events, public.idempotency_keys, public.provider_status from anon, authenticated, public;
revoke select on public.idempotency_keys from anon, authenticated, public;

-- ROLLBACK (only if needed; drops only objects created by this file):
--   drop table if exists public.idempotency_keys, public.webhook_events, public.subscription_payments,
--     public.subscriptions, public.plans, public.provider_status;
--   alter table public.projects drop column if exists webhook_secret_encrypted, drop column if exists webhook_events;
--   alter table public.project_api_keys drop constraint if exists project_api_keys_project_owner_fk;
--   alter table public.webhook_deliveries drop constraint if exists webhook_deliveries_project_owner_fk;
