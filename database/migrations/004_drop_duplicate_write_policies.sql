-- 004: remove duplicate policies that still allow client-side writes.
-- Found in the live schema export: policies named with spaces ("profile owner update",
-- "project owner all") were created outside the repo and were NOT removed by 003,
-- which only dropped the underscore-named ones. Those policies let a signed-in user
-- change their own customer_profiles.status (un-suspend themselves) and projects.
-- Safe: drops policies only. No table, column or data is removed.
-- Idempotent: "if exists" everywhere.

drop policy if exists "profile owner update" on public.customer_profiles;
drop policy if exists profile_owner_update on public.customer_profiles;
drop policy if exists "project owner all" on public.projects;
drop policy if exists project_owner_all on public.projects;

-- Keep exactly one read policy per table for the authenticated role (owner-only).
-- Duplicate "{public}" read policies are removed; authenticated read policies remain.
drop policy if exists "api log owner read" on public.api_request_logs;
drop policy if exists "profile owner read" on public.customer_profiles;
drop policy if exists "link session owner read" on public.link_sessions;
drop policy if exists "api key owner read" on public.project_api_keys;
drop policy if exists "transaction owner read" on public.transactions;
drop policy if exists "wallet owner read" on public.wallet_accounts;
drop policy if exists "webhook owner read" on public.webhook_deliveries;

-- Re-assert: browser roles cannot write, even if a policy is re-added later.
revoke insert, update, delete, truncate on
  public.customer_profiles, public.wallet_accounts, public.link_sessions, public.projects, public.project_api_keys,
  public.transactions, public.webhook_deliveries, public.api_request_logs, public.admin_audit_logs, public.support_tickets
from anon, authenticated, public;

-- ROLLBACK: recreate with the original definitions (owner-scoped SELECT/UPDATE) only if you must.
-- Do NOT recreate "profile owner update" or "project owner all": they are the vulnerability.
