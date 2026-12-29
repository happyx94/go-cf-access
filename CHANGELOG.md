# Changelog

## v0.1.0 (2026-12-29)

First release.

- Transport and Client wrappers that add service tokens and stored sign-in tokens to listed hosts only, over HTTPS.
- Login redirects, Access 401/403 pages and rejected service tokens come back as `*Error` with a `Challenge`.
- Optional `LoginFunc` with a single retry, shared per host. `Cloudflared` runs `cloudflared access token` and `access login`.
- CF_Authorization cookies from responses are saved and cleared on logout.
- `Header` for clients that only take headers. Redaction helpers for logging.
