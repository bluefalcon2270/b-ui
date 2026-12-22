#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — WireGuard Engine Installer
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

chmod +x "${ENGINE_DIR}/install.sh" "${ENGINE_DIR}/uninstall.sh"     "${ENGINE_DIR}/core/setup_server.sh" "${ENGINE_DIR}/core/peer_ops.sh"
mkdir -p "${ENGINE_DIR}/data" "${ENGINE_DIR}/configs"
touch "${ENGINE_DIR}/data/.installed"

(cd "${ENGINE_DIR}" && python3 -c "from core.db import init_db; init_db()" >/dev/null 2>&1) || true

if [[ -f /etc/wireguard/wg0.conf ]] && ! grep -qiE '^\s*FwMark\s*=' /etc/wireguard/wg0.conf; then
    sed -i '/^\[Interface\]/a FwMark = 51820' /etc/wireguard/wg0.conf 2>/dev/null || true
    wg set wg0 fwmark 51820 2>/dev/null || true
fi

if [[ "${BF_AUTO_SETUP:-1}" == "1" ]]; then
    bash "${ENGINE_DIR}/core/setup_server.sh"         "${BF_WG_PORT:-51820}"         "${BF_WG_DNS1:-1.1.1.1}"         "${BF_WG_DNS2:-1.0.0.1}" || exit $?

    if [[ "${BF_BULK_USERS:-0}" == "1" ]]; then
        b_prefix="${BF_BULK_PREFIX:-User}"
        b_days="${BF_BULK_DAYS:-30}"
        b_count="${BF_BULK_COUNT:-5}"
        b_gb="${BF_BULK_DATA_GB:-0}"
        echo "[*] Creating ${b_count} initial WireGuard user(s) (${b_prefix}1..${b_prefix}${b_count})..."
        for (( i = 1; i <= b_count; i++ )); do
            uname="${b_prefix}${i}"
            peer_out="$(cd "${ENGINE_DIR}" && python3 - "${uname}" "${b_days}" "${b_gb}" <<'PY'
import sys
from core.db import add_peer
try:
    p = add_peer(sys.argv[1], exp_days=int(sys.argv[2]), data_limit_gb=float(sys.argv[3]))
    print(f"{p['system_name']}|{p['ip_v4']}|{p['ip_v6']}")
except Exception:
    sys.exit(1)
PY
            )" || continue
            IFS='|' read -r sys_name ip4 ip6 <<< "${peer_out}"
            if out="$(bash "${ENGINE_DIR}/core/peer_ops.sh" add_peer "${sys_name}" "${ip4}" "${ip6}")"; then
                pub="$(printf '%s
' "${out}" | sed -n 's/^PUBKEY=//p' | head -n1)"
                (cd "${ENGINE_DIR}" && python3 -c "import sys; from core.db import set_peer_pub_key; set_peer_pub_key(sys.argv[1], sys.argv[2])" "${sys_name}" "${pub}") || true
                echo "  [✔] Created ${uname} (${ip4})"
            fi
        done
    fi
fi

if [[ "${BF_FROM_PANEL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${PANEL_SERVICE}" 2>/dev/null; then
    systemctl restart "${PANEL_SERVICE}" 2>/dev/null || true
fi

echo "[✔] WireGuard engine ready."
