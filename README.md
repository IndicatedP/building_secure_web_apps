# building-secure-web-apps

A [Claude Code](https://claude.com/claude-code) skill that makes Claude build Supabase / Postgres / serverless web apps with security fields filled in from the start. Claude also has to verify those fields against a real database before it says the work is done.

It was written from two AI-run security assessments of apps Claude had built. The most common failures were:

- tables readable with only the public anon key
- database functions anyone could call on behalf of any user
- secret columns (answer keys, access codes) readable by the client
- users able to rewrite their own email or created date
- deactivated users keeping access until their token expired
- admin pages served before login
- secrets cached in localStorage
- a migration that called a Postgres function that doesn't exist, which got past a large suite of mocked tests

## Install

Clone the repo straight into your personal skills folder:

```bash
git clone https://github.com/IndicatedP/building_secure_web_apps ~/.claude/skills/building-secure-web-apps
```

Claude Code loads it automatically in new sessions whenever you work on a web app with a browser-reachable backend. To update it later, run `git pull` in that folder.

To install without git, download the ZIP from GitHub, unzip it, and rename the folder to `~/.claude/skills/building-secure-web-apps`.

## What's inside

| File | Purpose |
|---|---|
| `SKILL.md` | Required security fields for every table, function, API route, page, bucket, use of client storage and share link, plus a verification gate and a table of excuses to watch for |
| `supabase-data-layer.md` | Supabase SQL patterns: default-privilege lockdown, a worked migration (grants, policies, an active-user gate, a rate-limit trigger), secret columns, profile self-edit, storage limits, auth settings in `config.toml`, and a pgTAP test |
| `audit.sql` | Read-only catalog query listing everything exposed to the `anon` and `authenticated` roles |
| `launch-checklist.md` | Dashboard and hosting settings to confirm before launch, plus header and CI defaults |

## Requirements

- The [Supabase CLI](https://supabase.com/docs/guides/cli) and Docker, for the local verification steps (`supabase db reset`, `supabase test db`, `supabase db query`, `supabase db advisors`). Without them, Claude still follows the rules but reports those checks as not run.

## How it was tested

- **Behaviour:** fresh Claude subagents built the same features with and without the skill. Without it, they reproduced the assessment findings. With it, they didn't, and the skill triggered on its own for a plain Supabase task.
- **SQL:** every SQL block was run on a fresh local Supabase stack (CLI v3.1.0, Postgres 17).
  - All migrations apply cleanly.
  - 17 pgTAP tests pass.
  - With only the anon key, every protected table and function returns 401 / `42501`.
  - `audit.sql` caught all 8 kinds of deliberately planted misconfiguration. `supabase db advisors` caught 2 of them.

This is a set of guardrails, not a security guarantee. Before real user data goes in, get a proper review or penetration test.
