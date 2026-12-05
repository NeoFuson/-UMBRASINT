# Security

UMBRASINT is defensive, local-first intelligence tooling. It collects public observations and user-supplied files; it does not exploit systems, bypass authentication, probe mailboxes, or upload files.

## Threat model

The relevant risks are:

1. A malicious or compromised external response causing the client to contact an internal service (SSRF).
2. A malicious document causing parser entity expansion or arbitrary file reads.
3. Credentials leaking into logs, cache keys, reports, or the database.
4. Stored evidence containing active HTML/JavaScript that executes when a report is opened.
5. An accidentally exposed web console allowing remote reads or scans.
6. A malicious plugin importing code at startup.
7. Misinterpreting reputation or a username match as proof of identity or maliciousness.

## SSRF defenses

`security/ssrf.py` implements a pinned public transport:

- Only `http` and `https` schemes are accepted; HTTPS is required for module HTTP observation.
- Hostnames are resolved before connecting. Every returned address must be globally routable.
- Private, loopback, link-local, multicast, reserved, unspecified, and IPv4-mapped private addresses are rejected.
- Mixed public/private DNS answers are rejected entirely.
- The connection is pinned to a validated IP; `Host` and TLS SNI preserve the original hostname.
- Every redirect is re-resolved and revalidated; redirects to private destinations are refused.
- Redirect count, response size, and timeout are bounded by the profile.
- DNS rebinding between validation and connection is mitigated by using the validated address.

The tests cover loopback, RFC1918, link-local, metadata addresses, multicast, IPv6 loopback/link-local/unique-local, IPv4-mapped addresses, internal hostnames, mixed answers, pinning, SNI preservation, and redirect rejection.

## Secrets and redaction

- API keys are read from an environment variable, OS keyring, or a `0600` local file, in that order.
- Keys are never written to investigation records, evidence, reports, or cache keys.
- `security/redaction.py` redacts sensitive header names and known secret values from diagnostic text.
- HTTP cache keys hash the request with sensitive parameters removed.
- Provider errors are normalized and bounded; raw response bodies are not surfaced.
- `umbra doctor` warns when the local credential file has unsafe permissions.

Supported environment variables use the `UMBRASINT_<PROVIDER>_API_KEY` convention, for example `UMBRASINT_VIRUSTOTAL_API_KEY`.

## Files and metadata

- The `metadata` module reads only the path explicitly passed on the CLI.
- Files are never uploaded automatically; the web API rejects the metadata module entirely.
- Hashing is streamed locally. File contents are not copied into the database.
- OOXML XML parsing rejects `DOCTYPE`/entities instead of expanding them.
- Optional Pillow/pypdf parsers are bounded by size and wrapped so parser failures become issues, not crashes.

## Reports

- JSON and CSV reports escape data through their serializers.
- HTML reports are self-contained, use no external scripts or styles, and HTML-escape every evidence value.
- A restrictive CSP is included in the HTML report and in web responses.
- Report files are written atomically to a local directory with restrictive permissions.

## Web console

`umbra web` is explicit and never starts automatically.

- Default bind: `127.0.0.1`.
- Non-loopback binds are refused unless `--allow-remote` is passed; a random bearer token is generated if none is supplied.
- Wildcard binds (`0.0.0.0`, `::`) require a token and accept any Host header, because the reachable address is unknown; use a firewall and TLS termination.
- Loopback binds validate the `Host` header to reduce DNS-rebinding risk.
- API requests from a foreign `Origin` are rejected with `403`; same-origin calls are allowed and no wildcard CORS header is emitted.
- Request bodies are capped at 64 KiB.
- API requests are rate limited per client (240 requests per 60 seconds, burst 120) and return `429` with `Retry-After`.
- The rate-limit key is the direct socket peer address. `X-Forwarded-For`, `Forwarded`, and similar headers are not trusted: behind a reverse proxy every request appears to come from the proxy address, so the configured limit applies to the aggregate traffic of all clients behind that proxy. If per-client limits are required, enforce them in the proxy or run a dedicated instance per client. Automatic proxy trust is intentionally not implemented; only the operator can place a trusted proxy in front of the console.
- Five failed bearer-token attempts from one client within five minutes trigger a temporary lockout; lockouts and rate-limit blocks are written to the local audit log.
- One investigation runs at a time per process.
- The API never reads arbitrary file paths, never accepts uploads, and never exposes an OpenAPI/docs page.
- Responses set `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Vary: Origin`, and a strict CSP.
- The frontend is served from local static files with no CDN, inline script, inline style, analytics, or upload path. `script-src 'self'` and `style-src 'self'` are enforced.
- The audit log records security-relevant actions but never stores bearer tokens, provider keys, or request bodies.

Do not expose the console directly to the public internet. If remote access is required, place it behind a VPN or a reverse proxy with TLS and strong authentication.

## Plugins

Plugins are arbitrary third-party Python code. UMBRASINT only imports plugins that are explicitly listed in `plugins.enabled`. A plugin must declare an API version and dependencies; initialization failures are isolated. Enabling a plugin is equivalent to trusting its author with the privileges of your user account.

## Consent and provider behavior

Providers marked `active_submission` require explicit consent. VirusTotal queries may cause indicators to be scanned or shared. urlscan submissions default to private and are never polled automatically. Review [providers.md](providers.md) before enabling external sources.

## Limitations

- Public data can be incomplete, stale, or wrong. Absence of a provider result is not evidence of safety.
- Certificate Transparency and archives are historical, not proof of current state.
- Username/profile matches are candidates, not identity confirmation.
- Confidence values are documented heuristics, not probabilities.
- The tool cannot protect against a compromised local account, a malicious provider SDK installed by the user, or an attacker with access to the local database.

## Reporting a vulnerability

Do not open a public issue for a security vulnerability. Follow [SECURITY.md](../SECURITY.md). Include a minimal reproduction, affected version, platform, and impact. Avoid including real credentials, personal data, or third-party indicators in the report.
