#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${HOME}/.local/bin"
LINK_PATH="${BIN_DIR}/quakezero-steam-connect"

chmod +x "${SCRIPT_DIR}/quakezero-steam-connect" "${SCRIPT_DIR}/quakezero_steam_connect.py"
mkdir -p "${BIN_DIR}"
ln -sfn "${SCRIPT_DIR}/quakezero-steam-connect" "${LINK_PATH}"

"${LINK_PATH}" install --bin-path "${LINK_PATH}"
"${LINK_PATH}" status
