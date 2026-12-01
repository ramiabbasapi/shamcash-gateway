-- READ-ONLY. Run in the Supabase SQL editor and send me the three result sets.
-- It changes nothing; it lets the next phase (RLS review + new migrations) be based on your real schema.

-- 1) Columns of every table in public
select table_name, column_name, data_type, is_nullable, column_default
from information_schema.columns where table_schema = 'public' order by table_name, ordinal_position;

-- 2) Constraints (PK / FK / UNIQUE / CHECK)
select conrelid::regclass as table_name, conname, contype, pg_get_constraintdef(oid) as definition
from pg_constraint where connamespace = 'public'::regnamespace order by 1, 2;

-- 3) RLS status and policies
select c.relname as table_name, c.relrowsecurity as rls_enabled
from pg_class c where c.relnamespace = 'public'::regnamespace and c.relkind = 'r' order by 1;
select schemaname, tablename, policyname, cmd, roles, qual, with_check from pg_policies where schemaname = 'public' order by tablename, policyname;
