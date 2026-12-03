-- 006: sandbox isolation and payment-reference uniqueness.
-- Additive only: preserves all existing customer and transaction rows.
-- Apply after 005. Review the duplicate-reference check before applying.

alter table public.projects add column if not exists is_sandbox boolean not null default false;
alter table public.project_api_keys add column if not exists is_sandbox boolean not null default false;
alter table public.transactions add column if not exists is_sandbox boolean not null default false;

create index if not exists idx_projects_owner_sandbox on public.projects(user_id, is_sandbox, created_at desc);
create index if not exists idx_api_keys_project_sandbox on public.project_api_keys(project_id, is_sandbox, status);
create index if not exists idx_transactions_owner_sandbox_time on public.transactions(user_id, is_sandbox, occurred_at desc);

create table if not exists public.sandbox_wallet_links (
  id uuid primary key default gen_random_uuid(),
  project_id uuid not null,
  user_id uuid not null,
  provider text not null check (provider in ('shamcash','syriatel_cash')),
  display_name text not null,
  link_status text not null default 'linked' check (link_status in ('linked','unlinked')),
  is_sandbox boolean not null default true check (is_sandbox),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (project_id, provider),
  foreign key (project_id, user_id) references public.projects(id, user_id) on delete cascade
);
alter table public.sandbox_wallet_links add column if not exists account_id text;
create index if not exists idx_sandbox_wallet_links_owner on public.sandbox_wallet_links(user_id, project_id);

create table if not exists public.sandbox_transfers (
  id uuid primary key default gen_random_uuid(),
  project_id uuid not null,
  user_id uuid not null,
  provider text not null check (provider in ('shamcash','syriatel_cash')),
  provider_account_id text not null,
  provider_transaction_id text not null,
  amount numeric(24,8) not null check (amount >= 0),
  expected_amount numeric(24,8) not null check (expected_amount >= 0),
  currency text not null default 'SYP',
  receiver text not null,
  expected_receiver text not null,
  confirmation_state text not null check (confirmation_state in ('confirmed','pending','invalid')),
  match_result text not null check (match_result in (
    'MATCHED','PENDING','NOT_FOUND','AMOUNT_MISMATCH','DUPLICATE',
    'INVALID_TRANSACTION','WRONG_RECEIVER','EXPIRED'
  )),
  expires_at timestamptz,
  is_sandbox boolean not null default true check (is_sandbox),
  created_at timestamptz not null default now(),
  foreign key (project_id, user_id) references public.projects(id, user_id) on delete cascade,
  unique (provider, provider_account_id, provider_transaction_id)
);
create index if not exists idx_sandbox_transfers_owner_project_time
  on public.sandbox_transfers(user_id, project_id, created_at desc);

alter table public.sandbox_wallet_links enable row level security;
alter table public.sandbox_transfers enable row level security;

do $$ begin
  if not exists (
    select 1 from pg_policies
    where schemaname = 'public' and tablename = 'sandbox_wallet_links'
      and policyname = 'sandbox_wallet_owner_read'
  ) then
    create policy sandbox_wallet_owner_read on public.sandbox_wallet_links
      for select to authenticated using (auth.uid() = user_id and is_sandbox);
  end if;
  if not exists (
    select 1 from pg_policies
    where schemaname = 'public' and tablename = 'sandbox_transfers'
      and policyname = 'sandbox_transfer_owner_read'
  ) then
    create policy sandbox_transfer_owner_read on public.sandbox_transfers
      for select to authenticated using (auth.uid() = user_id and is_sandbox);
  end if;
end $$;

revoke insert, update, delete, truncate on public.sandbox_wallet_links, public.sandbox_transfers
  from anon, authenticated, public;

do $$ begin
  if exists (
    select 1 from public.subscription_payments
    where reference is not null
    group by user_id, reference
    having count(*) > 1
  ) then
    raise exception 'Duplicate subscription payment references exist; resolve them before applying migration 006';
  end if;
  create unique index if not exists idx_subscription_payments_user_reference_unique
    on public.subscription_payments(user_id, reference) where reference is not null;
end $$;

-- ROLLBACK (only if you intentionally discard all sandbox data created after this migration):
--   drop index if exists public.idx_subscription_payments_user_reference_unique;
--   drop table if exists public.sandbox_transfers;
--   drop table if exists public.sandbox_wallet_links;
--   alter table public.transactions drop column if exists is_sandbox;
--   alter table public.project_api_keys drop column if exists is_sandbox;
--   alter table public.projects drop column if exists is_sandbox;
