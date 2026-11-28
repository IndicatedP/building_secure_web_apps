-- Exposure audit for a Supabase/Postgres database.
-- Run against the LOCAL database (no host psql needed):
--   supabase db query --read-only -f ~/.claude/skills/building-secure-web-apps/audit.sql
-- Run it alongside: supabase db advisors --type security
-- Against production, only with the user's go-ahead: add --remote. It's still read-only.
-- It only reads catalogs and changes nothing.
-- Every row returned is something to fix or to justify in writing.

-- 1. Tables without row level security
select 'table without RLS' as issue, c.relname as object, null as detail
from pg_class c join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public' and c.relkind in ('r','p') and not c.relrowsecurity

union all
-- 2. Tables, views and materialized views the anon role can reach at all
select 'anon can reach', c.relname,
       concat_ws(',',
         case when has_table_privilege('anon', c.oid, 'SELECT') then 'select' end,
         case when has_table_privilege('anon', c.oid, 'INSERT') then 'insert' end,
         case when has_table_privilege('anon', c.oid, 'UPDATE') then 'update' end,
         case when has_table_privilege('anon', c.oid, 'DELETE') then 'delete' end)
from pg_class c join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public' and c.relkind in ('r','p','v','m')
  and (has_table_privilege('anon', c.oid, 'SELECT') or has_table_privilege('anon', c.oid, 'INSERT')
    or has_table_privilege('anon', c.oid, 'UPDATE') or has_table_privilege('anon', c.oid, 'DELETE'))

union all
-- 3. Policies with no TO clause (roles = {public}), which also apply to anon
select 'policy applies to every role', tablename, policyname
from pg_policies
where schemaname = 'public' and roles @> array['public']::name[]

union all
-- 4. Table-level UPDATE for authenticated: every column is writable, including
--    owner, role, email, created_at. Use column grants instead.
select 'authenticated can update every column', c.relname, null
from pg_class c join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public' and c.relkind in ('r','p')
  and has_table_privilege('authenticated', c.oid, 'UPDATE')

union all
-- 5. Functions anon can execute (trigger functions excluded)
select 'anon can execute function', p.proname,
       pg_get_function_identity_arguments(p.oid) || case when p.prosecdef then '  [SECURITY DEFINER]' else '' end
from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public' and p.prorettype <> 'trigger'::regtype
  and has_function_privilege('anon', p.oid, 'EXECUTE')

union all
-- 6. SECURITY DEFINER functions signed-in users can call that take a uuid
--    argument. Check the body never trusts that argument as "who is calling".
select 'definer fn takes a uuid, check caller identity', p.proname, pg_get_function_identity_arguments(p.oid)
from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public' and p.prosecdef
  and has_function_privilege('authenticated', p.oid, 'EXECUTE')
  and 'uuid'::regtype::oid = any (p.proargtypes::oid[])

union all
-- 7. SECURITY DEFINER functions without a pinned search_path
select 'definer fn without search_path', p.proname, pg_get_function_identity_arguments(p.oid)
from pg_proc p join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public' and p.prosecdef
  and not exists (select 1 from unnest(coalesce(p.proconfig, '{}'::text[])) cfg where cfg like 'search_path=%')

union all
-- 8. Views clients can select from that run as their owner (bypassing RLS)
select 'view without security_invoker', c.relname, null
from pg_class c join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public' and c.relkind = 'v'
  and (has_table_privilege('anon', c.oid, 'SELECT') or has_table_privilege('authenticated', c.oid, 'SELECT'))
  and not exists (select 1 from unnest(coalesce(c.reloptions, '{}'::text[])) o
                  where lower(o) in ('security_invoker=true', 'security_invoker=on', 'security_invoker=1', 'security_invoker=yes'))

union all
-- 9. Storage buckets with no server-side size or type limit
select 'bucket without limits', b.id, case when b.public then 'public bucket' else null end
from storage.buckets b
where b.file_size_limit is null or b.allowed_mime_types is null

order by 1, 2;
