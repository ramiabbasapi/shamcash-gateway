-- ShamCash Gateway v2 additive migration.
-- Safe to run on the existing v1 schema; does not drop or recreate customer data.
create table if not exists public.support_tickets (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  subject text not null check (length(subject) between 3 and 120),
  message text not null check (length(message) between 10 and 3000),
  status text not null default 'open' check (status in ('open','in_progress','resolved')),
  admin_reply text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists idx_support_tickets_user_created on public.support_tickets(user_id, created_at desc);
create index if not exists idx_support_tickets_status_created on public.support_tickets(status, created_at desc);
alter table public.support_tickets enable row level security;
drop policy if exists support_ticket_owner_read on public.support_tickets;
create policy support_ticket_owner_read on public.support_tickets for select to authenticated using (auth.uid() = user_id);
-- Inserts and updates are intentionally performed by the authenticated backend using its server-only service role.
