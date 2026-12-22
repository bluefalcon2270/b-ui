#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — OpenVPN Engine Installer
# Version: v1.1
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
    "${ENGINE_DIR}/core/setup_server.sh" "${ENGINE_DIR}/core/client_ops.sh"
mkdir -p "${ENGINE_DIR}/data" "${ENGINE_DIR}/configs"
touch "${ENGINE_DIR}/data/.installed"

(cd "${ENGINE_DIR}" && python3 -c "from core.db import init_db; init_db()" >/dev/null 2>&1) || true

if [[ "${BF_AUTO_SETUP:-1}" == "1" ]]; then
    bash "${ENGINE_DIR}/core/setup_server.sh" \
        "${BF_OVPN_PROTO:-udp}" \
        "${BF_OVPN_PORT:-1194}" \
        "${BF_OVPN_DNS1:-1.1.1.1}" \
        "${BF_OVPN_DNS2:-1.0.0.1}" \
        "${BF_OVPN_LIMIT:-unlimited}" \
        "${BF_OVPN_CIPHER:-AES-256-GCM}" \
        "${BF_OVPN_IPV6:-1}" \
        "${BF_OVPN_C2C:-0}" \
        "${BF_OVPN_MSSFIX:-1240}" || exit $?
fi

if [[ "${BF_FROM_PANEL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${PANEL_SERVICE}" 2>/dev/null; then
    systemctl restart "${PANEL_SERVICE}" 2>/dev/null || true
fi

echo "[✔] OpenVPN engine ready."
