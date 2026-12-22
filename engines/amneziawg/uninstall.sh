#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — AmneziaWG Engine Uninstaller
# Version: v1.0
# Removes runtime service, configs, and data while preserving tracked engine code.
# ==============================================================================

set -uo pipefail

ENGINE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly ENGINE_DIR
readonly PANEL_SERVICE="b-ui"

if [[ "${EUID}" -ne 0 ]]; then
    echo "[✖] Uninstaller must be run as root."
    exit 1
fi

[[ -x "${ENGINE_DIR}/core/peer_ops.sh" ]] && bash "${ENGINE_DIR}/core/peer_ops.sh" purge_engine || true

rm -rf "${ENGINE_DIR}/data" "${ENGINE_DIR}/configs" "${ENGINE_DIR}/easy-rsa"

if [[ "${BF_FROM_PANEL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${PANEL_SERVICE}" 2>/dev/null; then
    systemctl restart "${PANEL_SERVICE}" 2>/dev/null || true
fi

echo "[✔] AmneziaWG engine uninstalled."
