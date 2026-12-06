# Changelog

All notable changes are documented here. The format follows Keep a Changelog and the project uses semantic versioning while in alpha.

## [Unreleased]

_No unreleased changes._

## [0.2.0rc2] - 2026-12-06

### Added

- Global investigation timeout and per-provider timeout, configurable through the `network` settings and the global `umbra --timeout` option; the web API accepts the same per-run override.
- Explicit `timed_out` and `partial_timeout` investigation statuses, plus `timed_out` provider runs with a machine-readable `timeout` issue.
- Per-provider `duration_ms` and `retry_count`, persisted in existing metadata JSON without a database schema migration, and investigation `duration_ms`, timeout budget, timed-out providers, and cause.
- Structured `--json` errors on stdout with `error`, `code`, `hint`, and `exit_code`, including CLI usage errors, while diagnostics remain on stderr.
- CI jobs for clean wheel/sdist installs, container non-root verification, and Compose health, non-root, and volume-persistence checks.

### Changed

- `--json` global timeouts emit the investigation result with `timed_out` status and exit with code 124; partial provider timeouts remain exit code 0 with `partial_timeout`.
- `project.license` uses the SPDX expression `MIT` with `license-files`, the deprecated MIT classifier was removed, and the build requires setuptools 77 or newer.
- The test dependency set includes `httpx2` so Starlette's `TestClient` no longer falls back to the deprecated `httpx` path.
- The container image now copies `LICENSE`, so wheels built inside it keep the SPDX license file.
- Version bumped to `0.2.0rc2` across package metadata, CLI/API version output, and provider user agents.

## [0.2.0rc1] - 2026-12-05

### Fixed

- CISA KEV now uses a bounded per-provider response cap, so the full catalog works on the `lite` profile without raising the global HTTP limits.
- Legacy database migration preserves unparseable evidence rows and no longer aborts on `ValidationError`; a schema v3 marker makes the fingerprint backfill a one-time operation.
- BGPView is disabled by default while its public API host is unresolvable; the adapter remains available for explicit opt-in.
- Audit-log write failures are logged without sensitive targets or bodies instead of disappearing silently.
- Removed the unused raw-HTML sink from the web UI element helper.

### Added

- Additive SQLite schema v2 migration with `evidence.fingerprint`, analyst `notes`, `audit_log`, `provider_health`, and supporting indexes; existing v1 databases migrate without rewriting evidence.
- Evidence deduplication that collapses exact observations into the original row and records `duplicate_count`, `duplicate_refs`, and `last_duplicate_at`.
- `certificate` module for Certificate Transparency identities plus a live, SSRF-guarded TLS leaf, and `subdomain` module for bounded public-source candidates confirmed with live DNS.
- Timeline, cross-search pivot suggestions, entity resolution (`confirmed` vs `hypothesis`), investigation comparison, and analyst notes in the CLI/API/UI.
- Provider health derived from real local runs (`umbra sources status`, `/api/providers/health`), plus an administrative audit trail (`/api/audit`).
- Per-client API rate limiting, authentication-failure lockout with `Retry-After`, restrictive same-origin CORS, and audit events for blocked requests.
- Evidence filters for `source`, `verification`, and `min_confidence`; graph edges now carry `relation_class`.
- Fixed the dependency-free PDF text layer: absolute `Tm` positioning replaces the accumulated `Td` offsets, and a pypdf extraction test now guards the layout.
- Dockerfile, loopback-only `docker-compose.yml`, `.dockerignore`, and a non-root installer (`scripts/install.sh`) for Debian, Fedora, Arch, macOS, and Termux, with CI smoke tests for Debian and Fedora containers.
- CI job that builds the container image and probes `/api/health`.
- CLI-first investigation framework with `domain`, `dns`, `ip`, `asn`, `cve`, `username`, `email`, `phone`, `hash`, `url`, `web`, `organization`, `certificate`, `subdomain`, and `metadata` modules.
- Universal `umbra investigate` and `/api/detect` indicator detection with local normalization and explicit ambiguity alternatives.
- Offline `phone` module using libphonenumber metadata and a `hash` module covering MD5, SHA-1, SHA-256, and SHA-512.
- Keyless MalwareBazaar hash metadata and BGPView ASN/IP routing providers, plus keyed Have I Been Pwned breach exposure lookups.
- Local SQLite storage with schema versioning, WAL fallback, evidence provenance, provider runs, cache, and report registry.
- Evidence factory with documented confidence rules and explicit verification/origin labels.
- Correlation engine and bounded graph export where every edge references stored evidence.
- JSON, CSV, Markdown, dependency-free PDF, and self-contained HTML reports.
- Optional FastAPI web console with a dark static UI, loopback default, host/origin guards, CSP, and bearer-token support for remote binds.
- Branded black/white/purple web console with the project ghost icon, clickable module cards, target examples, and a guided run form that mirrors the CLI.
- Redesigned local console with a responsive investigation sidebar, module picker, target validation, advanced provider overrides, honest run state with real provider counts, searchable history, executive overview, filtered evidence and entity explorers, canvas relationship graph with path inspection, provider diagnostics, and in-context HTML/PDF/Markdown/JSON/CSV exports.
- Read-only web projections for investigation summary, evidence totals/detail/filtering, entity evidence/relationship counts, provider evidence counts, and coverage aggregates.
- Additive run-job API (`POST /api/runs`, `GET /api/runs/{id}`) with real provider start/completion events for the console progress meter.
- Universal indicator command bar and PDF/Markdown export buttons in the local console.
- Optional providers: RDAP, crt.sh, RIPEstat, GitHub, GitLab, Hacker News, CISA KEV, NIST NVD, FIRST EPSS, OSV.dev, Shodan InternetDB, ipwho.is, Mnemonic Passive DNS, PeeringDB, HackerTarget, OTX, Wayback, Common Crawl, URLhaus, ThreatFox, AbuseIPDB, VirusTotal, urlscan, and Shodan.
- Keyless free sources enabled by default: GitLab, Hacker News, NVD, EPSS, OSV, Shodan InternetDB, ipwho.is, Mnemonic Passive DNS, PeeringDB, MalwareBazaar, BGPView, and urlscan history search.
- Keyless CVE enrichment combining CISA KEV, NVD CVSS/CWE/CPE data, EPSS probability, and OSV ecosystem advisories.
- Passive DNS observations, approximate IP geolocation/ASN, and ASN interconnection metadata with explicit historical/approximate limitations.
- Explicit opt-in plugin API for providers, modules, report formats, entity parsers, and correlation rules.
- SSRF defenses with public-address validation, pinned connections, SNI/Host preservation, and redirect revalidation.
- Secret redaction, credential backends, and restrictive file permissions.
- Tests for storage, settings, DNS normalization, indicator detection, phone/hash modules, providers, HTTP, CLI, SSRF, reports (including Markdown/PDF), graph, plugins, metadata, run jobs, and the web API.
- Documentation for architecture, installation, modules, providers, security, API, Termux, and development.

### Documentation

- Added `docs/compatibility.md`, separating locally validated environments (Fedora Linux 45 / Python 3.15.2) from CI-declared targets and unvalidated targets (Termux, Docker/Compose).
- Documented the CISA KEV 8 MiB per-provider override on `lite`, BGPView disabled by default, and the proxy rate-limiting behavior.

### Known limitations

- Alpha software; provider endpoints and terms can change.
- Public data can be incomplete or stale; absence of a result is not proof of safety.
- Username/profile matches are candidates, not identity confirmation.
- `lite` profile is the default on Termux; large scans may be interrupted by Android.
