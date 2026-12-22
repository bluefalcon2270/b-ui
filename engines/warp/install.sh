#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — WARP Engine Installer
# Version: v1.0
# ==============================================================================

set -uo pipefail

ENGINE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly ENGINE_DIR
readonly PANEL_SERVICE="b-ui"

if [[ "${EUID}" -ne 0 ]]; then
    echo "[✖] Must be run as root."
    exit 1
fi

chmod +x "${ENGINE_DIR}/install.sh" "${ENGINE_DIR}/uninstall.sh" "${ENGINE_DIR}/core/actions.sh"
mkdir -p "${ENGINE_DIR}/data"
touch "${ENGINE_DIR}/data/.installed"

if [[ "${BF_AUTO_SETUP:-1}" == "1" ]]; then
    bash "${ENGINE_DIR}/core/actions.sh" install "${BF_WARP_TARGET:-3}" "${BF_WARP_LICENSE:-free}" || exit $?
else
    bash "${ENGINE_DIR}/core/actions.sh" refresh-routing || true
fi

if [[ "${BF_FROM_PANEL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${PANEL_SERVICE}" 2>/dev/null; then
    systemctl restart "${PANEL_SERVICE}" 2>/dev/null || true
fi

echo "[✔] WARP engine ready."
