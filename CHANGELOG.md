# Changelog

## Unreleased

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
