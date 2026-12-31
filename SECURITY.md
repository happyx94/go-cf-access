# Security policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.2.x | yes |
| older | no |

Only the latest minor release gets fixes.

## Reporting a vulnerability

Report it privately through GitHub's
[private vulnerability reporting](https://github.com/happyx94/go-cf-access/security/advisories/new).
Don't open a public issue.

In scope: a token that should be rejected getting accepted (bad signature, wrong audience or team, expired, or a key that isn't from the team's certs endpoint), and anything that leaks a token or service credentials into logs or errors.

Vulnerabilities in Cloudflare Access itself go to Cloudflare.
