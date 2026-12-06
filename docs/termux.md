# Android / Termux

UMBRASINT runs on Termux with the `lite` profile by default. The core is pure Python; optional native extras are not required.

> **Validation status (`0.2.0rc2`):** these instructions are documented but were
> **not validated on a real Termux/Android device**. The `lite` profile and the
> CISA KEV full-catalog path were validated on Linux only. See
> [compatibility.md](compatibility.md).

## Install

```bash
pkg update
pkg install python git
python -m venv ~/.venvs/umbrasint
. ~/.venvs/umbrasint/bin/activate
python -m pip install --upgrade pip
git clone https://github.com/umbrasint/umbrasint.git
cd umbrasint
python -m pip install -e .
umbra init
umbra doctor
```

If the default config/data directories are not writable in your setup, set them explicitly:

```bash
export UMBRASINT_CONFIG_DIR="$HOME/.config/umbrasint"
export UMBRASINT_DATA_DIR="$HOME/.local/share/umbrasint"
umbra init
```

Add those exports to `~/.bashrc` or `~/.zshrc` to persist them.

## Profile

Termux is detected automatically and defaults to `lite`:

```bash
umbra config profile lite
```

`lite` uses two concurrent requests, an 8-second timeout, a **1 MiB default response cap**, and a 500-node graph cap. CISA KEV downloads a single fixed catalog and uses a **bounded 8 MiB per-provider override** (absolute ceiling 16 MiB), so the full catalog works on `lite` without raising the global limit for every request. You can opt into `balanced` on a fast device, but battery and mobile data use will increase.

## Optional extras

```bash
python -m pip install -e '.[web]'          # local web console
python -m pip install -e '.[metadata]'     # Pillow/pypdf; may build native wheels
```

`keyring` may not have a usable backend on Termux. UMBRASINT falls back to a `0600` local credential file with a warning. Prefer environment variables for short-lived keys.

## Storage and files

- SQLite WAL is attempted first; filesystems that do not support it fall back to a rollback journal.
- Avoid placing the database on shared storage or a network filesystem.
- `termux-setup-storage` is only needed if you want to pass files from shared storage to the `metadata` module. The file is read locally and never uploaded.
- Back up the database with `umbra` closed or use SQLite's backup API via the CLI.

## Running in the background

Use Termux services or a terminal multiplexer if you want the web console to persist:

```bash
pkg install termux-services
sv-enable umbrasint   # only after creating a service script for your setup
```

The web console binds to `127.0.0.1` by default and is reachable from the device browser at `http://127.0.0.1:8787/`. Do not use `--allow-remote` on untrusted Wi-Fi.

## Battery and data

- Prefer `--local-only` for DNS-only work.
- Disable providers you do not need with `umbra sources disable <name>`.
- Use `umbra sources test` sparingly; it performs live requests.
- Long scans may be interrupted by Android's process manager. Keep Termux in the foreground or acquire a wake lock through your launcher.

## Troubleshooting

- **`pip` build errors for Pillow** — install `pkg install libjpeg-turbo libpng` or skip the `metadata` extra; hashes still work without Pillow.
- **`database is locked`** — close other Termux sessions using the same database.
- **No network** — Android may restrict background network access; keep Termux active and check `umbra doctor`.
- **Permission denied on storage** — use a path inside `$HOME` or run `termux-setup-storage` and grant access.
