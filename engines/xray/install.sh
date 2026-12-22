#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — Xray Engine Installer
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

chmod +x "${ENGINE_DIR}/install.sh" "${ENGINE_DIR}/uninstall.sh" "${ENGINE_DIR}/core/setup_xui.sh"
mkdir -p "${ENGINE_DIR}/data"
touch "${ENGINE_DIR}/data/.installed"

if [[ "${BF_AUTO_SETUP:-1}" == "1" ]]; then
    bash "${ENGINE_DIR}/core/setup_xui.sh" install         "${BF_XRAY_PORT:-2053}"         "${BF_XRAY_USER:-admin}"         "${BF_XRAY_PASS:-admin}"         "${BF_XRAY_PATH:-bluefalcon}"         "${BF_XRAY_DOMAIN:-}"         "${BF_XRAY_INBOUNDS:-0}"         "${BF_XRAY_REALITY_COUNT:-5}"         "${BF_XRAY_REALITY_PORT:-443}"         "${BF_XRAY_REALITY_SNIS:-auto}"         "${BF_XRAY_PREFIX:-User}"         "${BF_XRAY_COUNT:-5}"         "${BF_XRAY_GB:-100}"         "${BF_XRAY_DAYS:-30}" || exit $?
fi

if [[ "${BF_FROM_PANEL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${PANEL_SERVICE}" 2>/dev/null; then
    systemctl restart "${PANEL_SERVICE}" 2>/dev/null || true
fi

echo "[✔] Xray engine ready."
