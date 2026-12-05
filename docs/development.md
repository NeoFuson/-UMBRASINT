# Development

## Setup

```bash
git clone https://github.com/umbrasint/umbrasint.git
cd umbrasint
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev,web,metadata,keyring]'
```

## Checks

```bash
ruff format src tests
ruff check src tests
python -m pytest -q
python -m mypy src
```

The default test suite is fully offline: it never contacts public network services. Live provider verification is a manual activity performed with the real CLI and credentials; there are no `live`-marked tests in the default repository suite. The `live` marker is reserved in `pyproject.toml` for optional network tests that may be added later, and `python -m pytest -m live` currently selects nothing.

Web tests require the `web` extra. They use FastAPI's `TestClient` and a temporary SQLite database.

## Layout

```text
src/umbrasint/
  cli/            Typer commands and Rich rendering
  core/           settings, models, HTTP, orchestrator, platform detection
  modules/        target-specific collection workflows
  providers/      external adapters and registry
  evidence/       provenance/confidence factory
  correlation/    evidence-backed relationship derivation
  reports/        JSON, CSV, Markdown, dependency-free PDF, self-contained HTML
  storage/        SQLite repository and migrations
  security/       SSRF, redaction, credentials
  plugins/        explicit opt-in extension registry
  web/            optional FastAPI app and static UI
tests/
  unit/           pure logic and offline adapters
  integration/    orchestration, reports, graph, web
  security/       SSRF, redaction
```

## Adding a module

1. Subclass `BaseModule`; declare `name`, `target_type`, and `default_providers`.
2. Implement `normalize()` and `investigate()`.
3. Use `EvidenceFactory` for every observation; choose the correct provenance and confidence rule.
4. Add explicit limitations and never turn a provider claim into a fact.
5. Register the class in `MODULE_CLASSES` in `core/orchestrator.py`.
6. Add a CLI command and tests.

## Adding a provider

1. Subclass `BaseProvider`; declare metadata and supported targets.
2. Implement `collect()` using `self.http` so SSRF, retries, pacing, caching, and redaction apply.
3. Set `active_submission = True` if a query can submit, scan, or share the target.
4. Add an offline fixture test and a health-check decision.
5. Register the class in `providers/registry.py` or ship it as a plugin.

Never add a hardcoded key, a fake response, or an empty module. Do not require a live network call in the default suite.

## Database changes

- Increment `SCHEMA_VERSION`.
- Add an idempotent migration in `Database._migrate()`.
- Keep foreign keys and indexes consistent.
- Test opening an old database and a database with a newer unsupported version.

## Plugins

A plugin package exposes an entry point in the `umbrasint.plugins` group:

```toml
[project.entry-points."umbrasint.plugins"]
example = "example_plugin:ExamplePlugin"
```

The plugin subclasses `BasePlugin`, sets `metadata`, and registers extensions in `register()`. It is imported only when enabled in `plugins.enabled`. Add tests that verify disabled plugins are not imported and failures are isolated.

## Web changes

- Keep the API same-origin and token-aware.
- Never add uploads, arbitrary file paths, or HTML injection.
- Add a test for every new route, including authorization and headers.
- Do not enable CORS or serve OpenAPI docs by default.

## CI

The GitHub Actions workflow runs Ruff, the offline test suite, and a package build on Linux, macOS, and Windows. Live tests are manual. Do not add secrets to workflows; use repository secrets only for optional live jobs.

## Style

- Python 3.11+, type hints on public functions.
- Prefer small, explicit functions and parameterized SQL.
- No silent exception swallowing; normalize and record expected failures.
- Keep user-facing messages factual: no claims of identity, maliciousness, or completeness.
