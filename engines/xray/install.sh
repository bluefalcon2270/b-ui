#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — Native Xray Engine Installer
# Version: v1.35
# ==============================================================================

set -uo pipefail

ENGINE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly ENGINE_DIR
readonly PANEL_SERVICE="b-ui"

if [[ "${EUID}" -ne 0 ]]; then
    echo "[✖] Must be run as root."
    exit 1
fi

chmod +x "${ENGINE_DIR}/install.sh" "${ENGINE_DIR}/uninstall.sh" \
    "${ENGINE_DIR}/core/setup_server.sh" 2>/dev/null || true
mkdir -p "${ENGINE_DIR}/data"
touch "${ENGINE_DIR}/data/.installed"

(cd "${ENGINE_DIR}" && python3 -c "from core.db import init_db; init_db()" >/dev/null 2>&1) || true

if [[ "${BF_SKIP_ENGINE_SETUP:-0}" != "1" ]]; then
    bash "${ENGINE_DIR}/core/setup_server.sh" \
        "${BF_XRAY_PORT:-443}" \
        "${BF_XRAY_TRANSPORT:-raw}" \
        "${BF_XRAY_DEST:-www.microsoft.com:443}" \
        "${BF_XRAY_UTLS:-chrome}" \
        "${BF_XRAY_MLDSA65:-0}" \
        "${BF_XRAY_VLESS_ENC:-none}" \
        "${BF_XRAY_XHTTP_MODE:-auto}" \
        "${BF_XRAY_XHTTP_PATH:-/api}" \
        "${BF_XRAY_SECURITY:-reality}" \
        "${BF_XRAY_BLOCK_PRIVATE:-1}" \
        "${BF_XRAY_BLOCK_BT:-1}" \
        "${BF_XRAY_BLOCK_ADS:-0}" \
        "${BF_XRAY_WARP:-0}" || exit $?
fi

if [[ "${BF_FROM_PANEL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${PANEL_SERVICE}" 2>/dev/null; then
    systemctl restart "${PANEL_SERVICE}" 2>/dev/null || true
fi

echo "[✔] BlueFalcon Xray engine ready."
