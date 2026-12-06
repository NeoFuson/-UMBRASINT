# Installation

UMBRASINT requires Python 3.11 or newer. The core has no database server, Node.js, Docker, or external runtime dependency.

## Recommended: virtual environment

```bash
git clone https://github.com/umbrasint/umbrasint.git
cd umbrasint
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install -e .
umbra init
umbra doctor
```

For development and the optional web UI:

```bash
python -m pip install -e '.[dev,web,metadata,phone,keyring]'
```

## One-command installer

From a checkout:

```bash
./scripts/install.sh              # web, metadata, and phone extras
./scripts/install.sh --minimal    # core CLI only
./scripts/install.sh --dev        # include test/lint tooling
```

Options:

| Flag | Effect |
| --- | --- |
| `--prefix DIR` | Where to link `umbra` (default `~/.local`) |
| `--venv DIR` | Virtual environment location (default `~/.local/share/umbrasint/venv`) |
| `--minimal` | Skip `web`, `metadata`, and `phone` extras |
| `--dev` | Add pytest, ruff, mypy, and build |

The installer never uses `sudo`, edits shell profiles, or deletes data. If the
bin directory is not on `PATH`, it prints the `export` line to use.

## Docker

> **Validation status (`0.2.0rc2`):** the Docker and Compose assets are included,
> and CI now declares build, health, non-root, and volume-persistence checks, but
> these were **not executed locally** in the `0.2.0rc2` validation. See
> [compatibility.md](compatibility.md).

The repository includes a non-root image and a loopback-only Compose file.

```bash
cp .env.example .env
# set UMBRA_WEB_TOKEN to a long random value
docker compose up --build
# open http://127.0.0.1:8787/
```

The web console binds to `0.0.0.0` inside the container and requires the token
from `UMBRA_WEB_TOKEN`. Compose publishes the port on `127.0.0.1` only. State is
stored in the `umbrasint-data` volume (`/data`); the image runs as the
unprivileged `umbra` user and drops all Linux capabilities.

One-shot CLI use:

```bash
docker build -t umbrasint:local .
docker run --rm -v umbrasint-data:/data umbrasint:local umbra domain example.com --local-only
```

Do not publish the port on a public interface without a VPN or TLS reverse proxy.

## Optional extras

| Extra | Purpose |
| --- | --- |
| `web` | FastAPI + Uvicorn local console |
| `metadata` | Pillow image metadata and pypdf PDF metadata |
| `phone` | Offline libphonenumber phone-number metadata |
| `keyring` | OS credential manager integration |
| `dev` | pytest, pytest-asyncio, ruff, mypy |

Without optional extras the core CLI, DNS/RDAP/crt.sh collection, SQLite storage, reports, graph export, and JSON output still work.

## Validated environments

For `0.2.0rc2`, the only environment executed end-to-end was **Fedora Linux 45
with Python 3.15.2** (175 tests, Ruff, mypy, clean wheel/sdist installs, CLI,
structured JSON errors, `doctor`, bounded execution, and web health). CI declares
`ubuntu-latest`/`macos-latest`/`windows-latest` × Python 3.11/3.12/3.13, plus
`debian:12`/`fedora:41` installer containers, a container health/non-root probe,
clean wheel/sdist installs, and Compose health/non-root/persistence checks, but
those jobs were not run in this validation. Termux and Docker/Compose remain
documented but unvalidated locally. See [compatibility.md](compatibility.md) for
the full matrix.

## First run

```bash
umbra init
umbra doctor
umbra sources list
umbra domain example.com
umbra investigations list
umbra report --latest --format html
```

`umbra doctor` reports missing optional packages as `optional`, not as failures. It checks SQLite integrity, configuration parsing, credential-file permissions, and the active profile.

## Platform data directories

UMBRASINT follows platform conventions and also honors `UMBRASINT_CONFIG_DIR` and `UMBRASINT_DATA_DIR`.

| Platform | Configuration | Data |
| --- | --- | --- |
| Linux | `~/.config/umbrasint/config.toml` | `~/.local/share/umbrasint/` |
| macOS | `~/Library/Application Support/umbrasint/` | same |
| Windows | `%APPDATA%\UMBRASINT\` | `%LOCALAPPDATA%\UMBRASINT\` |
| Termux (not validated on a real device in `0.2.0rc2`) | `~/.config/umbrasint/` unless overridden | `~/.local/share/umbrasint/` unless overridden |

On Termux, set `UMBRASINT_CONFIG_DIR` and `UMBRASINT_DATA_DIR` if the default home paths are not writable in your setup.

Run `umbra config path` to see the resolved path.

## Offline use

```bash
umbra config
# set privacy.local_only = true, or use per-run flags:
umbra dns example.com --local-only
umbra ip 1.1.1.1 --local-only
```

`--local-only` disables external providers for that run. DNS resolution itself still uses the system resolver; use a trusted resolver and network policy if DNS metadata is sensitive.

## Upgrading

```bash
python -m pip install --upgrade -e .
umbra doctor
```

The SQLite schema is versioned. A database created by a newer unsupported schema is refused instead of modified. Back up the database before major upgrades:

```bash
umbra investigations list
cp "$(umbra --json config | python -c 'import json,sys;print(json.load(sys.stdin)["database"])')" ~/umbrasint-backup.db
```

## Uninstalling

Remove the package and, if desired, the data directory. Uninstalling never deletes evidence automatically.

```bash
python -m pip uninstall umbrasint
```

## Troubleshooting

- **`umbra: command not found`** — activate the virtual environment or use `python -m umbrasint`.
- **`Web dependencies are not installed`** — `python -m pip install -e '.[web]'`.
- **`database is locked`** — close other UMBRASINT processes; WAL/busy-timeout normally handles concurrent reads.
- **Provider skipped** — check `umbra sources info <provider>` and `umbra sources status`; keys and enablement are separate.
- **Consent required** — providers marked `active_submission` need `--consent-external` on CLI runs or the consent checkbox in the web UI.
- **No `crt.sh` results** — the public service may be slow or unavailable; this is recorded as a provider issue, not as proof that no certificates exist.
