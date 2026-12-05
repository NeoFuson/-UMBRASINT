#!/usr/bin/env bash
# UMBRASINT installer for Linux, macOS, and Termux.
#
# The script creates an isolated virtual environment, installs UMBRASINT from
# this checkout, and links the `umbra` launcher into a user-writable bin
# directory. It never uses sudo, never edits shell profiles, and never deletes
# an existing data directory.
#
# Usage:
#   ./scripts/install.sh                 # web + metadata + phone extras
#   ./scripts/install.sh --minimal       # core CLI only
#   ./scripts/install.sh --dev           # add test/lint tooling
#   ./scripts/install.sh --prefix ~/.local
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${UMBRASINT_PREFIX:-$HOME/.local}"
VENV_DIR="${UMBRASINT_VENV:-${XDG_DATA_HOME:-$HOME/.local/share}/umbrasint/venv}"
EXTRAS="web,metadata,phone"
DEV=0

usage() {
  cat <<'EOF'
Usage:
  ./scripts/install.sh                 # web + metadata + phone extras
  ./scripts/install.sh --minimal       # core CLI only
  ./scripts/install.sh --dev           # add test/lint tooling
  ./scripts/install.sh --prefix ~/.local
  ./scripts/install.sh --venv /custom/venv
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --prefix)
      [ "$#" -ge 2 ] || { echo "--prefix needs a directory" >&2; exit 2; }
      PREFIX="$2"
      shift 2
      ;;
    --venv)
      [ "$#" -ge 2 ] || { echo "--venv needs a directory" >&2; exit 2; }
      VENV_DIR="$2"
      shift 2
      ;;
    --minimal)
      EXTRAS=""
      shift
      ;;
    --dev)
      DEV=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

find_python() {
  for candidate in python3.13 python3.12 python3.11 python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
      if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
        command -v "$candidate"
        return 0
      fi
    fi
  done
  return 1
}

PYTHON="$(find_python || true)"
if [ -z "$PYTHON" ]; then
  cat >&2 <<'EOF'
UMBRASINT needs Python 3.11 or newer, but no suitable interpreter was found.

Debian/Ubuntu:  sudo apt install python3 python3-venv
Fedora:         sudo dnf install python3 python3-pip
Arch:           sudo pacman -S python
Termux:         pkg install python
EOF
  exit 1
fi

if ! "$PYTHON" -c 'import venv' 2>/dev/null; then
  echo "The Python 'venv' module is missing. On Debian/Ubuntu install python3-venv." >&2
  exit 1
fi

echo "UMBRASINT installer"
echo "  source : $ROOT_DIR"
echo "  python : $PYTHON ($("$PYTHON" --version 2>&1))"
echo "  venv   : $VENV_DIR"
echo "  extras : ${EXTRAS:-core only}$([ "$DEV" -eq 1 ] && echo ',dev')"
echo

mkdir -p "$(dirname -- "$VENV_DIR")"
if [ ! -x "$VENV_DIR/bin/python" ]; then
  "$PYTHON" -m venv "$VENV_DIR"
fi

"$VENV_DIR/bin/python" -m pip install --upgrade pip
if [ "$DEV" -eq 1 ]; then
  EXTRAS="${EXTRAS:+$EXTRAS,}dev"
fi
INSTALL_TARGET="$ROOT_DIR"
if [ -n "$EXTRAS" ]; then
  INSTALL_TARGET="$ROOT_DIR[$EXTRAS]"
fi
"$VENV_DIR/bin/python" -m pip install --upgrade "$INSTALL_TARGET"

BIN_DIR="$PREFIX/bin"
mkdir -p "$BIN_DIR"
ln -sfn "$VENV_DIR/bin/umbra" "$BIN_DIR/umbra"

echo
echo "Installed: $BIN_DIR/umbra"
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) echo "Add it to PATH for this shell: export PATH=\"$BIN_DIR:\$PATH\"" ;;
esac
cat <<EOF

Next steps:
  umbra init
  umbra doctor
  umbra domain example.com --local-only
  umbra web            # only if the web extra was installed

Data stays local. No telemetry, no automatic uploads.
EOF
