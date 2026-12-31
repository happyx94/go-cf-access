# Changelog

## v0.2.1 (2026-12-30)

- `Cloudflared.LoginFunc` no longer gets stuck on a token Access has refused. It used to return the
  token `cloudflared access token` had saved whenever it wasn't expired, so after a revoked or
  cut-short session every sign-in, in every run, handed back the same refused token until its own
  expiry. It now always runs `cloudflared access login` first, which checks the saved token with
  Access, returns at once if it still works, and opens the browser only if it doesn't. That costs
  one check with Access per sign-in. Without a browser, a refused token now waits in
  `cloudflared access login` (until cloudflared gives up or the request's context ends) instead of
  failing at once.
- README: new "Storing tokens" section (custom `Store`, `IgnoreSetCookie`, `PlaceCookie`, `SignOut`).
- `ExampleTokenStore` shows a file-backed store.
- CI runs govulncheck.

## v0.2.0 (2026-12-29)

- `ServiceToken.HeaderName` sends the token in one header instead of two (for example
  `Authorization`), to match an Access application's `read_service_tokens_from_header`. The value
  is the JSON Access expects. A request that already has that header keeps it and gets no service
  token. `Access.Header` returns it too.
- `ServiceToken.HeaderValue` returns that value on its own.
- `RedactHeader` masks a single-header service token under any header name, and
  `ServiceToken.String` shows the header name.

## v0.1.0 (2026-12-29)

First release.

- Transport and Client wrappers that add service tokens and stored sign-in tokens to listed hosts only, over HTTPS.
- Login redirects, Access 401/403 pages and rejected service tokens come back as `*Error` with a `Challenge`.
- Optional `LoginFunc` with a single retry, shared per host. `Cloudflared` runs `cloudflared access token` and `access login`.
- CF_Authorization cookies from responses are saved and cleared on logout.
- `Header` for clients that only take headers. Redaction helpers for logging.
