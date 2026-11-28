---
name: building-secure-web-apps
description: Use when building or changing a web app with a browser-reachable backend (Supabase, Postgres with RLS, PostgREST, Vercel or Next.js API routes). This includes creating tables, RLS policies, RPC or SECURITY DEFINER functions, API routes, login, invite or password-reset flows, roles, deactivation, file uploads or storage buckets, share links, admin pages, offline caches, localStorage, sending user text to email or LLM prompts, and preparing to deploy or ship.
---

# Building secure web apps

## Core principle

Anything the browser can reach is public: the anon key, every table, column and function behind it, every static file, and everything in localStorage. The server and the database are the only controls, and a control that has never been executed doesn't count. Form validation, hidden UI and mocked tests enforce nothing.

## Required fields for every new thing

Write these fields at the same time as the object, never later. If a field doesn't apply, give the reason in a code comment.

**Project setup (first migration):** include "Part A" from `supabase-data-layer.md`. It sets default privileges, including the global revoke of function execute from `public`. With it in place, a table or function you forget to lock down starts out unexposed rather than open. Also create the shared `is_active_user()` helper there.

**Secrets and roles**
- The service-role or secret key lives only in server env vars. Never put it in `NEXT_PUBLIC_*` or `VITE_*` variables, client bundles, static files or the repo.
- Authorise from database rows (a `profiles` or `user_roles` table) or from `app_metadata`. Never authorise from `user_metadata`, because users can write it themselves with `auth.updateUser({ data })`.

**Table**
1. `revoke all on <table> from anon, authenticated` comes first. Supabase's default grants give both roles everything, so without the revoke, the column grants below narrow nothing.
2. `enable row level security`.
3. Explicit grants to `authenticated` only, with column lists for `insert` and `update`. Grant to `anon` only for truly public data, and say so in a comment.
4. Every policy names its role (`to authenticated`). Its condition includes the business relationship (owner, enrolment, membership or department). Active status comes from the shared `is_active_user()` helper in a restrictive policy, so checks don't drift apart; never inline a separate subquery in each policy. Child rows (reactions, comments, attachments) check access through their parent.
5. Secret columns (answers, explanations, codes, internal notes) go in a separate table or are left out of the column grants. RLS never hides columns.
6. Text and JSON columns have `check (char_length(...) <= N)` limits that match the form's `maxlength`.
7. Rate limits on user writes are enforced at the write itself, either in a trigger or in the only function that inserts, keyed on `auth.uid()`. A separate limiter that the client calls first can just be skipped.

**View:** create every view `with (security_invoker = true)`. Without it, the view runs as its owner (`postgres`) and returns rows that RLS would hide. Then revoke and grant it like a table.

**Database function / RPC**
1. `revoke execute ... from public, anon` (and from `authenticated` if only the server calls it). Then grant execute to exactly the roles that need it.
2. Use `security definer` only when needed, and always with `set search_path = ''`.
3. The caller's identity comes from `auth.uid()`, never from a parameter. A function that takes a user id is granted to `service_role` only.
4. It applies the same business checks as the policies: enrolment, ownership, active user. Never leave a `-- TODO: check X here`.
5. Every function it calls exists in Postgres or in an earlier migration.

**API route or server action**
1. Re-check the user on every request with `auth.getUser()` (not `getSession()`), plus role and active status from the database.
2. Parse the body inside try/catch, return 400 on malformed JSON, and validate types, lengths and id formats.
3. Return 405 for unsupported methods and one generic 401 body. Never return stack traces or raw database messages.
4. Send `Cache-Control: no-store` on authenticated responses.
5. Escape or delimit user text before it reaches a sink. In HTML email bodies, escape it. In LLM prompts, wrap it in delimiters and tell the model it is data. In the DOM, use `textContent` or the shared sanitizer, never raw `innerHTML`.
6. Webhook and cron routes verify the provider's signature or a shared secret, compared in constant time (`crypto.timingSafeEqual`). If the secret's env var is missing, the route refuses the request (fails closed), never skips the check.

**Page**
- Gate admin and manager pages on the server. In a static-HTML app, ship an empty shell, keep admin data and actions behind role-checked API routes, and accept that the admin JS file itself is readable.
- Never set a session from tokens in the URL when a session already exists, and accept them from the `#fragment` only.
- Redirect parameters (`next`, `redirect_to`, `returnUrl`) must be same-origin paths. Accept only values that start with a single `/` (not `//` or `/\`), and join them to your own origin, never to the request's `Host` header.
- Auth cookies get `Secure` in production, set through the auth library's cookie options.
- No debug globals and no `console.log` of auth state in production.

**Storage bucket:** set `file_size_limit` and `allowed_mime_types` on the bucket itself, and leave out SVG. Policies use `to authenticated` with a role or ownership check. Private media gets short-lived signed URLs.

**Client storage:** never persist secrets (access codes, key-safe codes) in localStorage or IndexedDB. If offline access is really required, store only the user's own assigned items, give them a short expiry, clear them on logout, idle and any 401 or 403, and tell the user about the risk that remains.

**No-login share link:** use a token of at least 128 bits from a CSPRNG and store only its hash. Give it an expiry and support revocation. Return the minimum fields, and never return codes or notes.

Before writing migrations, read `supabase-data-layer.md` in this skill's folder. It has the SQL for all of the above and a worked example.

## Verify before saying it is done

Each of these must actually run. If one can't (no Docker, no local stack), tell the user that exact item is unverified. Never write "this should work".

1. **Fresh database:** run `supabase db reset` and call each new function once. Warn the user first: it wipes all data in the local database. Never run it with `--linked` or `--remote`.
2. **Exposure audit:** run `supabase db advisors --type security --fail-on warn` and `supabase db query --read-only -f <this skill's folder>/audit.sql`. Read both outputs. Don't trust exit codes, because a plain advisor run exits 0 even when it finds issues. Fix every row returned, or justify it to the user in one line. If a command isn't recognised, update the Supabase CLI rather than skipping the step.
3. **Anon probe:** for each new table, run `curl "$API/rest/v1/<table>?select=*" -H "apikey: $ANON"`, and for each new function, `POST $API/rest/v1/rpc/<fn>`. Expect permission denied (401 or 42501). A 200 with `[]` means anon still holds a grant. For a whole-schema check on the local stack, `curl "$API/rest/v1/" -H "apikey: $ANON"` lists every path anon can reach, and its `paths` should contain only `/`. Hosted projects may refuse anon on the root, which is fine but means this check only works locally. `supabase status -o env` prints `API_URL` and `ANON_KEY` for the local stack.
4. **Per-role test:** for each new table or function, run at least one database-level test as anon, as a user without the relationship, and as a deactivated user. Use `supabase test db` (pgTAP) or a script that signs in as each role. Tests against a mocked Supabase client don't count.
5. **Routes:** each new route returns 401 with no session, 403 for the wrong role, 400 on malformed JSON and 405 on the wrong method. Fetch admin pages with no session and confirm they return no admin data.

Then read `launch-checklist.md` and list its dashboard and hosting items for the user in your final message. Those settings live outside the repo.

## Red flags: stop and fix

| Thought | Reality |
|---|---|
| "RLS is on, so the table is safe." | RLS filters rows. Grants decide reachability, and a policy with no role applies to anon. |
| "I granted only these columns." | Not without `revoke all` first: Supabase's default grants still cover every column. |
| "The UI hides that field or page." | The API and static files can be reached directly. |
| "The form enforces the limit." | Only `check` constraints, bucket settings and Auth settings enforce limits. |
| "I'll add the enrolment check later." | The missing check is the vulnerability. Add it now. |
| "The caller passes the user id." | Then any caller can act as any user. Use `auth.uid()`. |
| "The role is in the user's metadata." | Users can write `user_metadata`. Read roles from the database. |
| "It's only a view." | Without `security_invoker = true`, a view bypasses RLS. |
| "It's cached for offline use." | Then it sits on a phone that may get lost. Don't persist secrets. |
| "Tests pass." | Did they execute the SQL? Mocked clients test nothing in the database. |
| "The migration looks right." | Run `supabase db reset`. Made-up function names only fail when the function is called. |
| "Logout or deactivation ends access." | The JWT keeps working until it expires, unless the policies check active status. |
