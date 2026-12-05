# UMBRASINT

**EVERY SHADOW LEAVES A TRACE.**

UMBRASINT is a local-first, CLI-first, evidence-driven open-source intelligence framework. It collects data only from legitimate public sources and files explicitly supplied by the user. External providers and API keys are optional.

> **Development status:** Alpha (pre-release `0.2.0rc1`). Core behavior is tested locally; platform support claims are limited to environments validated in the repository's CI. For `0.2.0rc1`, the executed environment was Fedora Linux 45 with Python 3.15.2; Termux, Docker/Compose, and the CI OS matrix were not executed in that audit. See [docs/compatibility.md](docs/compatibility.md). Live provider availability and provider terms can change.

## Features

- CLI-first workflows for domains, DNS, IPs, ASNs, CVEs, usernames, email addresses, phone numbers, file hashes, URLs, public web archives, organizations, certificates, subdomains, and local file metadata.
- Universal indicator detection: `umbra investigate <indicator>` selects the module and normalizes the target before any query.
- SQLite-only storage with evidence provenance, provider runs, correlation, and append-only re-runs.
- Additive schema migrations (v1 → v3), evidence fingerprint deduplication, analyst notes, administrative audit trail, and provider health derived from real local runs.
- JSON, CSV, Markdown, PDF, and self-contained HTML reports. The PDF text layer is verified by tests, not only by its magic bytes.
- Evidence-backed graph export: every edge references stored evidence and is classified as `confirmed` or `hypothesis`.
- Timeline and pivot suggestions derived from stored evidence, plus entity resolution (exact vs. related) and investigation comparison.
- Strict SSRF defenses, secret redaction, explicit consent for active-submission providers, per-IP rate limiting, authentication lockout, and restrictive CORS.
- Optional dark local web console sharing the same core; never starts automatically.
- Docker image, Compose file, and a non-root user installer for Debian, Fedora, Arch, macOS, and Termux. The Docker/Compose path and Termux were **not** validated in the `0.2.0rc1` audit; see [docs/compatibility.md](docs/compatibility.md).
- Optional, explicitly enabled Python plugin API.

## Installation

Python 3.11 or newer is required.

```bash
git clone https://github.com/umbrasint/umbrasint.git
cd umbrasint
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -e .
umbra init
umbra doctor
```

Optional extras:

```bash
python -m pip install -e '.[web]'              # local web console
python -m pip install -e '.[metadata]'         # image/PDF metadata
python -m pip install -e '.[phone]'            # offline phone-number metadata
python -m pip install -e '.[keyring]'          # OS credential manager
python -m pip install -e '.[dev,web,metadata]' # development
```

See [docs/installation.md](docs/installation.md) and [docs/termux.md](docs/termux.md).

### One-command installer

```bash
./scripts/install.sh              # web, metadata, and phone extras
./scripts/install.sh --minimal    # core CLI only
```

The installer creates an isolated virtual environment under
`${XDG_DATA_HOME:-~/.local/share}/umbrasint/venv`, installs this checkout, and
links `umbra` into `~/.local/bin`. It never uses `sudo`, edits shell profiles, or
deletes existing data.

### Docker

```bash
cp .env.example .env
# set UMBRA_WEB_TOKEN to a long random value
docker compose up --build
# open http://127.0.0.1:8787/
```

The Compose port is published on `127.0.0.1` only and state is kept in the
`umbrasint-data` volume. One-shot CLI runs use the same image:

```bash
docker run --rm -v umbrasint-data:/data umbrasint:local umbra domain example.com --local-only
```

## Quick start

```bash
umbra domain example.com
umbra dns example.com
umbra ip 1.1.1.1
umbra asn AS15169
umbra cve CVE-2024-3094
umbra username octocat
umbra email analyst@example.com
umbra phone +14155550100
umbra hash 44d88612fea8a8f36de82e1278abb02f
umbra url https://example.com/
umbra scan web https://example.com
umbra certificate example.com
umbra subdomain example.com
umbra investigate 1.1.1.1
umbra report --latest --format pdf
umbra investigations list
umbra investigations show latest
umbra investigations compare latest <id>
umbra report --latest --format html
umbra graph --investigation latest --output graph.json
```

`--local-only` disables all network collection, including DNS and provider queries. Use `--provider <name>` to restrict a run and `--consent-external` only when you intentionally allow an active-submission provider.

Every investigation stores structured evidence locally with its provider, collection timestamp, provenance, verification status, and documented confidence class. DNS and registration observations are not identity claims. Provider reputation is not proof of malicious behavior, and matching usernames are not proof that accounts belong to the same person.

## Web console

```bash
python -m pip install -e '.[web]'
umbra web                 # http://127.0.0.1:8787/
umbra web --open          # open the local UI
```

The console binds to loopback by default. Non-loopback binds require `--allow-remote` and a bearer token; see [docs/api.md](docs/api.md) and [docs/security.md](docs/security.md). Do not expose it directly to the internet.

The console is a static, self-contained interface served by the local backend. It provides a universal indicator command bar, a guided module/target form, advanced provider overrides, searchable case history, an executive overview, filtered evidence and entity explorers, a canvas relationship graph, timeline and analyst-note tabs, pivot suggestions, entity resolution, provider-run diagnostics, and HTML/PDF/Markdown/JSON/CSV export buttons. It loads no CDN assets, fonts, analytics, or third-party scripts, and it never uploads case data. Run progress comes from the backend job endpoint and counts completed providers; the interface never invents percentages or results.

Run jobs (`POST /api/runs`) are process-local: they are not stored in SQLite and their progress is lost when the server restarts. A run interrupted by a restart is not reported as completed; only successfully finished investigations are persisted. Follow durable results through the investigation endpoints.

## Configuration and privacy

```bash
umbra config
umbra config profile lite
umbra sources list
umbra sources info virustotal
umbra sources enable otx
umbra config set-key otx
umbra plugins list
```

Configuration uses TOML in a platform-appropriate user directory. API keys are never written to investigation SQLite records. The credential backend is an OS keyring when available, an environment variable, or a local `0600` file with an explicit warning. Set `privacy.local_only = true` to disable third-party queries globally.

URL and file investigations never upload local files automatically. External URL submissions require explicit consent. VirusTotal queries may cause indicators to be scanned or shared; urlscan submissions default to private and are never polled automatically.

## Development

```bash
python -m pip install -e '.[dev,web,metadata]'
ruff format src tests
ruff check src tests
python -m pytest -q
python -m mypy src
```

The default suite is offline and never contacts public network services. Live provider verification is manual; the `live` marker is reserved for optional tests and currently selects nothing. See [docs/development.md](docs/development.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Documentation

- [Architecture](docs/architecture.md)
- [Compatibility and validation status](docs/compatibility.md)
- [Installation](docs/installation.md)
- [Modules](docs/modules.md)
- [Providers](docs/providers.md)
- [Security](docs/security.md)
- [Local API](docs/api.md)
- [Termux](docs/termux.md)
- [Development](docs/development.md)

## License

MIT. See [LICENSE](LICENSE).
