-- 003: close direct-write holes. Safe: no table/data is dropped or altered.
-- Problem fixed: with the public anon key a signed-in user could PATCH their own
-- customer_profiles row (including `status`, i.e. un-suspend themselves) and write to `projects`
-- (un-pause a project, bypass the https-only webhook rule).
-- The backend uses the service role (bypasses RLS), so clients only need SELECT.

-- 1) profiles: read-only for clients
drop policy if exists profile_owner_update on public.customer_profiles;

-- 2) projects: read-only for clients
drop policy if exists project_owner_all on public.projects;
drop policy if exists project_owner_read on public.projects;
create policy project_owner_read on public.projects for select to authenticated using (auth.uid() = user_id);

-- 3) belt and braces: remove write privileges from browser roles on every table
revoke insert, update, delete, truncate on
  public.customer_profiles, public.wallet_accounts, public.link_sessions, public.projects, public.project_api_keys,
  public.transactions, public.webhook_deliveries, public.api_request_logs, public.admin_audit_logs, public.support_tickets
from anon, authenticated;
-- admin_audit_logs has RLS on and no policy: also remove read
revoke select on public.admin_audit_logs from anon, authenticated;

-- 4) index for per-project usage stats
create index if not exists idx_api_logs_project_time on public.api_request_logs(project_id, created_at desc);

-- ROLLBACK (only if you must):
--   drop policy if exists project_owner_read on public.projects;
--   create policy project_owner_all on public.projects for all to authenticated using(auth.uid()=user_id) with check(auth.uid()=user_id);
--   create policy profile_owner_update on public.customer_profiles for update to authenticated using(auth.uid()=user_id) with check(auth.uid()=user_id);
--   grant insert, update, delete on public.projects, public.customer_profiles to authenticated;
