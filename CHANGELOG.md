# Changelog

## v0.2.2 (2026-12-30)

- Requests no longer fail in the last 30 seconds of a token from `cloudflared`. This package treats a
  token as expired `ExpirySkew` (30s by default) before its exp, but cloudflared keeps handing out
  the same token until exp, so the retry after a sign-in dropped the token it had just been given
  and the request failed. Now a token inside `ExpirySkew` is still left off plain requests, but it
  stays in the store until two seconds before exp (or `ExpirySkew`, if smaller). A request in that
  window gets the challenge, skips the sign-in because the stored token is still good, and retries
  with it: two round trips and no sign-in, so concurrent requests no longer run a sign-in each. The retry uses the token the
  sign-in returned even if another request removed it from the store meanwhile.
- `Cloudflared.LoginFunc` waits out a token cloudflared hands back with five seconds or less left,
  then runs `cloudflared access login` again, which gets a new one (from cloudflared's saved
  Access session, or with a browser sign-in). The wait is bounded by the request's context.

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
