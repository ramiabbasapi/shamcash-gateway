-- 008: Dynamic provider catalog and configurable read-only REST/JSON adapters.
-- ADDITIVE: preserves all existing users, projects, wallet links and transactions.
-- Apply only after 007. Never rerun migrations 002-007.

create table if not exists public.provider_catalog (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique check (slug ~ '^[a-z][a-z0-9_]{1,39}$'),
  display_name text not null,
  description text not null default '',
  logo_url text not null default '',
  base_url text not null,
  auth_type text not null default 'none' check (auth_type in ('none','api_key','bearer','basic')),
  auth_header_name text not null default 'X-API-Key',
  credential_scope text not null default 'customer' check (credential_scope in ('shared','customer')),
  admin_credentials_encrypted text,
  endpoints jsonb not null default '{}'::jsonb,
  capabilities jsonb not null default '["balance","transactions"]'::jsonb,
  enabled boolean not null default false,
  published boolean not null default false,
  last_checked_at timestamptz,
  last_error_code text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists idx_provider_catalog_visible on public.provider_catalog(enabled, published, display_name);

-- Existing provider_connections was initially restricted to the built-in provider slugs.
-- Remove only the CHECK constraint that constrains its provider column.
do $$ declare c record; begin
  for c in
    select conname from pg_constraint
    where conrelid = 'public.provider_connections'::regclass
      and contype = 'c' and pg_get_constraintdef(oid) ilike '%provider%'
  loop execute format('alter table public.provider_connections drop constraint %I', c.conname); end loop;
end $$;

-- Permit custom provider slugs in payment matching and sandbox records as well.
do $$ declare t regclass; c record; begin
  foreach t in array array['public.payment_intents'::regclass, 'public.sandbox_wallet_links'::regclass, 'public.sandbox_transfers'::regclass]
  loop
    for c in
      select conname from pg_constraint
      where conrelid = t and contype = 'c' and pg_get_constraintdef(oid) ilike '%provider%'
    loop execute format('alter table %s drop constraint %I', t, c.conname); end loop;
  end loop;
end $$;

alter table public.provider_catalog enable row level security;
revoke all on public.provider_catalog from anon, authenticated, public;
grant all on public.provider_catalog to service_role;

comment on table public.provider_catalog is 'Super-admin managed provider definitions. Secrets are Fernet-encrypted and server-only. Generic adapter supports HTTPS REST/JSON read endpoints.';
