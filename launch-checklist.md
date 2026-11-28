# Launch checklist

Read this before telling the user a feature or app is ready. Put the "Owner settings" items in your final message as questions, because you can't see them from the repo.

## Owner settings (outside the repo)

- **Supabase Auth.** Check these, and mirror the values in `supabase/config.toml` so local matches production:
  - sign-up disabled for invite-only apps
  - minimum password length of at least 12
  - leaked-password check on
  - rate limits set
  - refresh-token rotation and reuse detection on
- **Supabase Data API.** Under Data API settings, turn off "Automatically expose new tables". The Data API itself stays on.
- **Storage.** The hosted buckets have the same size and type limits as `config.toml`.
- **Hosting (Vercel or similar):**
  - production secrets scoped to Production only
  - deployment protection on previews
  - old or v1 deployments deleted or protected
  - every env var listed in `.env.example`
- **Third-party media (video or file CDNs).** Token or signed-URL authentication is on, so a private recording's id alone doesn't open it.

## Hardening defaults for new projects

| Item | Default |
|---|---|
| CSP | Nonce or `'self'` scripts. `style-src 'self'` (no `'unsafe-inline'`, because CSS lives in files). `connect-src` pinned to the exact project host. `frame-ancestors 'none'`. |
| Headers | `Permissions-Policy` limited to the features you use. `X-Content-Type-Options: nosniff`, `Referrer-Policy` and HSTS set. No `X-Powered-By` (in Next.js, `poweredByHeader: false`). |
| Cookies | `Secure` in production, set through the auth library's cookie options. |
| Metafiles | `robots.txt` with `Disallow: /`, or `X-Robots-Tag: noindex`, for internal apps. Add `/.well-known/security.txt`. |
| CI | Actions pinned to commit SHAs, a `permissions:` block, and a dependency audit step. |
| Serverless | `await` emails and other side effects before returning. Keep upload limits within the platform's request-body limit. |
| Dead code | Delete client references to routes that no longer exist. |
