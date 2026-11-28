# Supabase data layer reference

Use this file with SKILL.md. The browser has the anon key, so every table, view and function in an exposed schema is a public HTTP endpoint at `/rest/v1/...` or `/rest/v1/rpc/...`. RLS decides which rows come back. It does not decide which tables, columns or functions a caller can reach. Grants decide that.

## Part A: default privileges (safe on any project; affects only NEW objects)

```sql
-- New objects get no automatic grants. Exposure must be granted on purpose.
alter default privileges for role postgres in schema public
  revoke all on tables    from anon, authenticated;
alter default privileges for role postgres in schema public
  revoke all on sequences from anon, authenticated;
alter default privileges for role postgres in schema public
  revoke all on functions from anon, authenticated;
-- Postgres grants EXECUTE to PUBLIC on every new function. Remove that globally.
alter default privileges for role postgres
  revoke execute on functions from public;
```

Even with Part A in place, each table migration still starts with `revoke all on <table> from anon, authenticated`. Never assume Part A ran.

Also, in the Supabase dashboard under Data API settings, turn off "Automatically expose new tables". This doesn't disable the Data API. Note in the README that you changed it, because dashboard settings aren't in the repo.

## Part B: lock down existing objects (existing apps only, after the audit)

This part can break a live app. Browser code that queries tables directly will start getting permission errors, and RLS policies will fail when the helper functions they call lose execute. Do it this way:

1. Run `audit.sql` and list which tables and functions the browser really uses (grep the client code for `.from(` and `.rpc(`).
2. Write a migration that revokes, then immediately re-grants exactly what that list needs, including execute on every helper function that policies call.
3. Tell the user what the migration changes before running it. It deletes no data, but it can stop pages working.

```sql
revoke all on all tables    in schema public from anon, authenticated;
revoke all on all sequences in schema public from anon, authenticated;
revoke execute on all functions in schema public from public, anon, authenticated;
-- then: grant select (...) on public.<table> to authenticated; grant execute on function public.<helper>(...) to authenticated; ...
```

## Worked example: a table, its policies and a function

The scenario is per-course discussion posts. Only enrolled users can read and write them. Users can edit only the body of their own post. A rate limiter must not take the subject from the caller.

```sql
create table public.posts (
  id          uuid primary key default gen_random_uuid(),
  course_id   uuid not null references public.courses(id) on delete cascade,
  author_id   uuid not null default auth.uid() references public.profiles(id),
  body        text not null check (char_length(body) between 1 and 5000),  -- limit lives in the DB
  created_at  timestamptz not null default now()
);
-- Strip Supabase's default grants FIRST. Without this, the column grants below narrow nothing.
revoke all on public.posts from anon, authenticated;
alter table public.posts enable row level security;

-- Grants decide which operations and columns can be reached at all.
grant select on public.posts to authenticated;                  -- never anon
grant insert (course_id, body) on public.posts to authenticated; -- author_id and created_at come from defaults
grant update (body) on public.posts to authenticated;           -- column-level: nothing else is writable
grant delete on public.posts to authenticated;

-- Shared helper, defined ONCE (in the project's first migration) and used by every table's
-- restrictive policy, so the active-user check can't drift between policies.
create or replace function public.is_active_user()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles where id = auth.uid() and deactivated_at is null);
$$;
revoke execute on function public.is_active_user() from public, anon;
grant  execute on function public.is_active_user() to authenticated;

-- Relationship helper: the caller is enrolled in the course. It reuses is_active_user().
create or replace function public.is_active_enrolled(p_course uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select public.is_active_user() and exists (
    select 1 from public.enrolments e
    where e.user_id = auth.uid() and e.course_id = p_course
  );
$$;
revoke execute on function public.is_active_enrolled(uuid) from public, anon;
grant  execute on function public.is_active_enrolled(uuid) to authenticated;

-- Policies always name a role. A policy with no TO clause applies to anon as well.
create policy posts_read on public.posts for select to authenticated
  using (public.is_active_enrolled(course_id));
create policy posts_insert on public.posts for insert to authenticated
  with check (author_id = auth.uid() and public.is_active_enrolled(course_id));
create policy posts_update on public.posts for update to authenticated
  using (author_id = auth.uid()) with check (author_id = auth.uid());
create policy posts_delete on public.posts for delete to authenticated
  using (author_id = auth.uid());

-- Active-user gate for EVERY operation, including update and delete, which don't call
-- is_active_enrolled. Restrictive policies are ANDed with the permissive ones above.
create policy posts_active_only on public.posts as restrictive for all to authenticated
  using (public.is_active_user()) with check (public.is_active_user());

-- Child rows such as reactions check access through the parent. They must not be open on their own.
-- using (exists (select 1 from public.posts p where p.id = post_id and public.is_active_enrolled(p.course_id)))

-- Rate limit: enforced WHERE THE WRITE HAPPENS, so it can't be skipped by writing to the table
-- directly. The subject is auth.uid(), so a caller can never spend someone else's quota.
create table public.rate_hits (
  user_id uuid not null,
  bucket  text not null,
  hit_at  timestamptz not null default now()
);
create index on public.rate_hits (user_id, bucket, hit_at desc);
revoke all on public.rate_hits from anon, authenticated;
alter table public.rate_hits enable row level security;   -- no grants and no policies: internal only

create or replace function public.posts_rate_limit()
returns trigger language plpgsql security definer set search_path = '' as $$
declare v_count int;
begin
  -- No user JWT means a trusted server, seed or admin write: RLS doesn't apply, and that code
  -- enforces its own limits. Without this skip, every service-role insert fails on user_id NOT NULL.
  if auth.uid() is null then return new; end if;
  select count(*) into v_count from public.rate_hits
   where user_id = auth.uid() and bucket = 'post' and hit_at > now() - interval '1 minute';
  if v_count >= 5 then
    raise exception 'rate limit exceeded' using errcode = 'P0001', hint = 'retry later';
  end if;
  insert into public.rate_hits(user_id, bucket) values (auth.uid(), 'post');
  return new;
end $$;
revoke execute on function public.posts_rate_limit() from public, anon, authenticated;
create trigger posts_rate_limit before insert on public.posts
  for each row execute function public.posts_rate_limit();
```

If a route writes with the service-role client, `auth.uid()` is null there and RLS is bypassed. In that case the route must verify the user with `supabase.auth.getUser()` and pass that id itself. Any function that takes a user id as a parameter is granted to `service_role` only. Never grant such a function to `anon` or `authenticated`.

## Views

A view runs with its owner's privileges unless it is created with `security_invoker` (Postgres 15+). Migrations are owned by `postgres`, which bypasses RLS, so a plain view returns every row to whoever can select from it.

```sql
create view public.my_posts with (security_invoker = true) as
  select id, course_id, body, created_at from public.posts where author_id = auth.uid();
revoke all on public.my_posts from anon, authenticated;
grant select on public.my_posts to authenticated;
```

## Roles never come from user_metadata

`auth.users.raw_user_meta_data` (`user_metadata` in the JWT and in supabase-js) is writable by the user through `supabase.auth.updateUser({ data: { role: 'admin' } })`. Read roles from a table that clients can't write, such as `profiles.role` with no update grant on that column, or a `user_roles` table. `app_metadata` is admin-only, so it's acceptable too. Never check `auth.jwt() -> 'user_metadata'` in a policy or route.

## Secret columns

RLS filters rows. It never hides columns. When a row is readable but one column is secret (answer explanations, `is_correct`, key-safe codes, internal notes), choose one of these:

1. Move the column into its own table that has no client grant, and read it only through a function that checks the business rule. For example, an explanation is returned only after an attempt, and never for certification quizzes.
2. Use column grants: `grant select (id, quiz_id, prompt) on quiz_questions to authenticated;`. Then `select *` from the client fails, so the client has to name its columns.

## Profile self-edit

A policy such as `using (id = auth.uid())` lets the user rewrite every column in their row, including email, role, created_at and deactivated_at. Always pair the policy with `revoke insert, update, delete on profiles from anon, authenticated;` followed by `grant update (full_name, avatar_url) on profiles to authenticated;`. Email changes go through `supabase.auth.updateUser`, so the auth record and the profile stay in sync.

## Deactivation and logout

Access tokens stay valid until they expire (default 1 hour), even after logout or deactivation. App routes that call `getUser()` re-check the user on every request, but PostgREST trusts the JWT alone. So every role or membership helper used in policies must include `deactivated_at is null`. Every user-facing table also gets a restrictive active-only policy that calls the shared `is_active_user()` helper, like `posts_active_only` in the example above.

## Storage buckets

Put limits on the bucket. Browser-side checks are only for user experience.

```toml
# supabase/config.toml (local). Mirror the same values in the hosted dashboard.
[storage.buckets.course-thumbnails]
public = false
file_size_limit = "2MiB"
allowed_mime_types = ["image/png", "image/jpeg", "image/webp"]   # no image/svg+xml: SVG can carry script
```

Storage policies on `storage.objects` also need `to authenticated` and a role or ownership check in both `using` and `with check`. For private media, serve short-lived signed URLs (`createSignedUrl(path, 300)`) rather than public URLs.

## Auth settings belong in the repo

Invite-only status, password policy and throttling are Auth settings, not code. A login form that asks for 10 characters enforces nothing. Put the settings in `supabase/config.toml` so a local stack matches production, and set the same values in the hosted dashboard:

```toml
[auth]
enable_signup = false                 # invite-only apps
minimum_password_length = 12
password_requirements = "lower_upper_letters_digits"
enable_refresh_token_rotation = true
refresh_token_reuse_interval = 10
jwt_expiry = 3600

[auth.rate_limit]
sign_in_sign_ups = 30                 # per 5 minutes per IP
```

Key names vary between CLI versions, so check them against the project's CLI (`supabase --version` and the config docs). Also check that HaveIBeenPwned leaked-password protection is on in the dashboard.

## Migrations must build a fresh database

Every function you call in SQL must exist in Postgres or in an earlier migration. Before you finish, run `supabase db reset`. It replays every migration on an empty database. Then call each new function once. Don't invent helpers, because some names look real and aren't: Postgres has `jsonb_array_length`, but it has no `jsonb_object_length`. To count keys, use `(select count(*) from jsonb_object_keys(x))`.

## Per-role database tests

Tests that mock Supabase never execute a policy. Add at least one test per table and function that runs as each role against a real local database. Use pgTAP through `supabase test db`, or a script that signs in as each role and calls the REST API:

```sql
-- supabase/tests/posts.test.sql (pgTAP)
begin;
select plan(3);
set local role anon;
select throws_ok($$ select * from public.posts $$, '42501', null, 'anon cannot read posts');
set local role authenticated;
set local request.jwt.claims to '{"sub":"00000000-0000-0000-0000-0000000000aa","role":"authenticated"}';
-- Seed course ...c1 with a post earlier in this file, with user ...aa NOT enrolled in it.
select is((select count(*) from public.posts where course_id = '00000000-0000-0000-0000-0000000000c1'), 0::bigint, 'no rows from courses the user is not enrolled in');
select throws_ok($$ update public.posts set author_id = gen_random_uuid() $$, '42501', null, 'author_id not writable');
select * from finish();
rollback;
```
