#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — WireGuard Engine Installer
# Version: v1.3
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
    "${ENGINE_DIR}/core/setup_server.sh" "${ENGINE_DIR}/core/peer_ops.sh"
mkdir -p "${ENGINE_DIR}/data" "${ENGINE_DIR}/configs"
touch "${ENGINE_DIR}/data/.installed"

(cd "${ENGINE_DIR}" && python3 -c "from core.db import init_db; init_db()" >/dev/null 2>&1) || true

if [[ -f /etc/wireguard/wg0.conf ]] && ! grep -qiE '^\s*FwMark\s*=' /etc/wireguard/wg0.conf; then
    sed -i '/^\[Interface\]/a FwMark = 51820' /etc/wireguard/wg0.conf 2>/dev/null || true
    wg set wg0 fwmark 51820 2>/dev/null || true
fi

if [[ "${BF_AUTO_SETUP:-1}" == "1" ]]; then
    bash "${ENGINE_DIR}/core/setup_server.sh" \
        "${BF_WG_PORT:-51820}" \
        "${BF_WG_DNS1:-1.1.1.1}" \
        "${BF_WG_DNS2:-1.0.0.1}" || exit $?
fi

if [[ "${BF_FROM_PANEL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${PANEL_SERVICE}" 2>/dev/null; then
    systemctl restart "${PANEL_SERVICE}" 2>/dev/null || true
fi

echo "[✔] WireGuard engine ready."
