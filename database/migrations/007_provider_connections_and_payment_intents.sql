-- 007: encrypted provider connections and payment matching intents.
-- ADDITIVE ONLY. Apply only after reviewing this migration against the live schema.
-- Never rerun migrations 002-006. This migration is prepared but is NOT applied automatically.

create table if not exists public.provider_connections (
  id uuid primary key default gen_random_uuid(),
  project_id uuid not null,
  user_id uuid not null,
  provider text not null check (provider in ('binance','shamcash','syriatel_cash')),
  display_name text not null default '',
  credentials_encrypted text not null,
  status text not null default 'connected' check (status in ('connected','failed','disconnected')),
  last_checked_at timestamptz,
  last_error_code text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique(project_id, provider),
  foreign key (project_id, user_id) references public.projects(id, user_id) on delete cascade
);
create index if not exists idx_provider_connections_owner on public.provider_connections(user_id, project_id, provider);
alter table public.provider_connections enable row level security;
-- No browser policy: encrypted provider credentials and their metadata are server-only.
revoke select, insert, update, delete, truncate on public.provider_connections from anon, authenticated, public;

create table if not exists public.payment_intents (
  id uuid primary key default gen_random_uuid(),
  project_id uuid not null,
  user_id uuid not null,
  provider text not null check (provider in ('shamcash','syriatel_cash','binance')),
  external_reference text not null,
  amount numeric(24,8) not null check (amount > 0),
  currency text not null default 'SYP',
  expected_receiver text not null,
  status text not null default 'pending' check (status in ('pending','matched','expired','cancelled')),
  matched_transaction_id uuid references public.transactions(id) on delete set null,
  expires_at timestamptz not null,
  matched_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique(project_id, external_reference),
  foreign key (project_id, user_id) references public.projects(id, user_id) on delete cascade
);
create index if not exists idx_payment_intents_owner_status on public.payment_intents(user_id, status, expires_at);
create index if not exists idx_payment_intents_project_created on public.payment_intents(project_id, created_at desc);
alter table public.payment_intents enable row level security;
-- Payment intents are read and changed through the authenticated FastAPI backend only.
revoke select, insert, update, delete, truncate on public.payment_intents from anon, authenticated, public;

-- No existing customer, wallet, transaction, project, or subscription rows are modified.

insert into public.provider_status (provider, enabled, auth_state)
values ('binance', true, 'pending_integration')
on conflict (provider) do nothing;

-- One provider transaction may satisfy at most one payment intent.
create unique index if not exists idx_payment_intents_matched_transaction_unique
  on public.payment_intents(matched_transaction_id) where matched_transaction_id is not null;

grant all on public.provider_connections, public.payment_intents to service_role;
