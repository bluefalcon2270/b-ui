#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — AmneziaWG Stealth Engine Installer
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
    "${ENGINE_DIR}/core/setup_server.sh" "${ENGINE_DIR}/core/peer_ops.sh" \
    "${ENGINE_DIR}/core/awg_up.sh" 2>/dev/null || true
mkdir -p "${ENGINE_DIR}/data" "${ENGINE_DIR}/configs"
touch "${ENGINE_DIR}/data/.installed"

(cd "${ENGINE_DIR}" && python3 -c "from core.db import init_db; init_db()" >/dev/null 2>&1) || true

if [[ -f /etc/amnezia/amneziawg/awg0.conf ]] && ! grep -qiE '^\s*FwMark\s*=' /etc/amnezia/amneziawg/awg0.conf; then
    sed -i '/^\[Interface\]/a FwMark = 51820' /etc/amnezia/amneziawg/awg0.conf 2>/dev/null || true
    (awg set awg0 fwmark 51820 2>/dev/null || /usr/local/bin/awg set awg0 fwmark 51820 2>/dev/null || true)
fi

if [[ "${BF_SKIP_ENGINE_SETUP:-0}" != "1" ]]; then
    bash "${ENGINE_DIR}/core/setup_server.sh" \
        "${BF_AWG_PORT:-random}" \
        "${BF_AWG_DNS:-1.1.1.1}" \
        "${BF_AWG_DNS2:-1.0.0.1}" \
        "${BF_AWG_STEALTH:-awg31}" \
        "${BF_AWG_I1_MODE:-off}" \
        "${BF_AWG_I1_SNI:-www.microsoft.com}" 0 || exit $?
fi

if [[ "${BF_FROM_PANEL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${PANEL_SERVICE}" 2>/dev/null; then
    systemctl restart "${PANEL_SERVICE}" 2>/dev/null || true
fi

echo "[✔] AmneziaWG stealth engine ready."
