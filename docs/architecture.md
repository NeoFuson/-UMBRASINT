# Architecture

UMBRASINT is a Python application with one shared core used by both the CLI and the optional local web console. There is no separate backend service, message queue, container runtime, or JavaScript build step.

## Layers

```text
CLI (Typer/Rich)          Web (FastAPI + static UI)
        \                        /
         \                      /
          Orchestrator (shared application core)
             |       |        |
          Modules  Providers  Evidence/Correlation
             \       |        /
              HTTP, DNS, SSRF guards
                       |
                SQLite + local files
```

- **Entry points:** `umbra` (`src/umbrasint/cli/main.py`) and `umbra web` (`src/umbrasint/web/app.py`). Importing either package never starts a server or performs a scan.
- **Orchestrator:** validates a target, creates or resumes an investigation, runs one module, stores evidence and provider runs, derives relationships, and updates status.
- **Modules:** target-specific workflows (`domain`, `dns`, `ip`, `asn`, `cve`, `username`, `email`, `phone`, `hash`, `url`, `web`, `organization`, `certificate`, `subdomain`, `metadata`).
- **Providers:** optional external data sources with a common `BaseProvider` contract. A provider failure is isolated and recorded; it never invalidates other evidence.
- **Evidence engine:** enforces provenance, verification status, data origin, and confidence classes.
- **Correlation engine:** creates typed relationships only when supported by stored evidence.
- **Storage:** SQLite in WAL mode when available, with parameterized queries, foreign keys, migrations, and a report registry.

## Investigation lifecycle

1. The module normalizes the target and rejects invalid input.
2. The orchestrator creates an investigation row (or validates a resume target).
3. The module collects observations and may call enabled providers.
4. Every observation becomes an `Evidence` row. The supplied target itself is stored as `user_provided` evidence.
5. Provider runs are stored with status, request count, timestamps, and a bounded error message.
6. The correlation engine derives relationships from evidence metadata.
7. The investigation becomes `completed`, `partial` (if any issue was recorded), `partial_timeout` (if a provider hit its budget but the module returned), or `timed_out` (if the global deadline cancelled the module). Unexpected failures become `failed` with a stable error message.
8. Reports and graph exports are generated from stored rows, not from in-memory claims.

## Provenance and confidence

Each evidence record stores:

- `verification_status`: `observed`, `user_provided`, `externally_reported`, `inferred`, `historical`, `unverified`, or `conflicting`.
- `data_origin`: `observed`, `user_provided`, `external_provider`, `inference`, `archive`, or `unknown`.
- `source` and optional `source_url`.
- `provider`, `collected_at`, and structured metadata.

Documented confidence rules (`core/models.py`):

| Rule | Confidence | Typical use |
| --- | ---: | --- |
| `local_file` | 1.00 | Hash/metadata computed from a user-selected local file |
| `direct_observation` | 0.98 | DNS answer, TLS certificate, HTTP header observed directly |
| `registration_record` | 0.95 | RDAP registration data |
| `public_profile` | 0.80 | Public GitHub profile/organization data |
| `provider_report` | 0.70 | Reputation or historical index claim from a provider |
| `historical_record` | 0.65 | Wayback/Common Crawl/urlscan history |
| `inference` | 0.40 | Derived relationship, never an identity claim |
| `unverified` | 0.25 | Data that could not be validated |

Confidence is not a probability of maliciousness or identity. Reputation providers report observations; they do not produce verdicts.

## Relationships

Relationships have a source entity, target entity, type, confidence, and a mandatory `evidence_id`. The graph exporter drops edges whose endpoints are outside the node cap and never fabricates edges. Common types include `resolves_to`, `uses_nameserver`, `mail_exchanger`, `certificate_name`, `announced_by`, `hosted_on`, `registered_by`, `profile_candidate`, `archived_capture_for`, and `observed_for_domain`.

## Storage

- One SQLite file at the platform data directory (configurable in TOML).
- Tables: `investigations`, `entities`, `evidence`, `relationships`, `provider_runs`, `reports`, `http_cache`, `notes`, `audit_log`, `provider_health`.
- `PRAGMA foreign_keys = ON`, `busy_timeout`, WAL with a DELETE fallback for filesystems that do not support WAL.
- Schema versioning via `PRAGMA user_version`; newer schemas are refused rather than silently modified. The v1 → v2 migration is additive: it adds `evidence.fingerprint`, the note/audit/health tables, and indexes without rewriting existing rows. Schema v3 marks the one-time fingerprint backfill as complete; legacy rows that cannot be normalized keep a NULL fingerprint and are preserved, and later connections skip the backfill scan.
- Evidence is append-only in normal operation. Re-running appends new observations; it does not overwrite history. Exact duplicate observations are collapsed into the existing row and record `metadata.duplicate_count`, `metadata.duplicate_refs`, and `last_duplicate_at`.

## Performance profiles

| Profile | Concurrency | Timeout | Max response | Max graph nodes |
| --- | ---: | ---: | ---: | ---: |
| `lite` | 2 | 8 s | 1 MiB | 500 |
| `balanced` | 5 | 12 s | 2 MiB | 2000 |
| `performance` | 12 | 20 s | 8 MiB | 10000 |

`lite` is the default on Termux/mobile platforms. Limits are enforced in the HTTP layer, DNS collector, and graph export. A provider may request a larger per-response cap for a fixed, known catalog (CISA KEV uses a bounded 8 MiB override); the HTTP layer still enforces an absolute ceiling for every request.

## Optional web console

The FastAPI app exposes the same stored data and the same orchestrator. It is intentionally small:

- Loopback bind by default (`127.0.0.1`).
- No uploads, no arbitrary file paths, and no `metadata` module over HTTP.
- Host-header validation, same-origin checks for API requests, CSP, `X-Frame-Options: DENY`, and `no-store`.
- Optional bearer token; mandatory for non-loopback binds. Failed authentication is rate-limited and temporarily locks the client.
- Per-client token-bucket rate limiting for API requests.
- Administrative audit events for authentication failures, CORS rejections, rate limits, notes, and run lifecycle.
- One concurrent investigation per process, with a clear `409` response.
- Additive run-job endpoint that reports real provider start/completion events; it never fabricates a percentage.
- Static ES-module frontend with no build step, no CDN assets, and no telemetry; the CSP allows scripts and styles only from the same origin.
- Read-only projections for summary, filtered evidence, entity metrics, provider diagnostics, timeline, notes, pivots, entity resolution, and evidence-backed graph views. The interface never invents counts, edges, or progress percentages.

See [api.md](api.md) and [security.md](security.md).

## Plugin API

Installed Python distributions may expose an entry point in the `umbrasint.plugins` group. Plugins are third-party code and are **never imported unless explicitly enabled** in configuration.

A plugin subclasses `BasePlugin`, declares `PluginMetadata` (identifier, version, API version, permissions, dependencies), and registers providers, modules, report formats, entity parsers, or correlation rules. Plugin initialization failures are isolated and reported by `umbra plugins list`.

## Deliberate non-goals

- No credential, mailbox, or account probing.
- No exploitation, brute force, or bypass of access controls.
- No automatic file upload or remote code execution.
- No claim that a username match identifies a person.
- No built-in proxy pool or CAPTCHA circumvention.
