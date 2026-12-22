#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — OpenVPN Engine Installer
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

chmod +x "${ENGINE_DIR}/install.sh" "${ENGINE_DIR}/uninstall.sh"     "${ENGINE_DIR}/core/setup_server.sh" "${ENGINE_DIR}/core/client_ops.sh"
mkdir -p "${ENGINE_DIR}/data" "${ENGINE_DIR}/configs"
touch "${ENGINE_DIR}/data/.installed"

(cd "${ENGINE_DIR}" && python3 -c "from core.db import init_db; init_db()" >/dev/null 2>&1) || true

if [[ "${BF_AUTO_SETUP:-1}" == "1" ]]; then
    bash "${ENGINE_DIR}/core/setup_server.sh"         "${BF_OVPN_PROTO:-udp}"         "${BF_OVPN_PORT:-1194}"         "${BF_OVPN_DNS1:-1.1.1.1}"         "${BF_OVPN_DNS2:-1.0.0.1}"         "${BF_OVPN_LIMIT:-unlimited}" || exit $?

    if [[ "${BF_BULK_USERS:-0}" == "1" ]]; then
        b_prefix="${BF_BULK_PREFIX:-User}"
        b_pass="${BF_BULK_PASS:-123456}"
        b_days="${BF_BULK_DAYS:-30}"
        b_count="${BF_BULK_COUNT:-5}"
        b_gb="${BF_BULK_DATA_GB:-0}"
        echo "[*] Creating ${b_count} initial OpenVPN user(s) (${b_prefix}1..${b_prefix}${b_count})..."
        for (( i = 1; i <= b_count; i++ )); do
            uname="${b_prefix}${i}"
            sys_name="$(cd "${ENGINE_DIR}" && python3 - "${uname}" "${b_pass}" "${b_days}" "${b_gb}" <<'PY'
import sys
from core.db import add_client
try:
    c = add_client(sys.argv[1], sys.argv[2], exp_days=int(sys.argv[3]), data_limit_gb=float(sys.argv[4]))
    print(c["system_name"])
except Exception:
    sys.exit(1)
PY
            )" || continue
            bash "${ENGINE_DIR}/core/client_ops.sh" build_client "${sys_name}" "${b_pass}" >/dev/null 2>&1 || true
            echo "  [✔] Created ${uname}"
        done
    fi
fi

if [[ "${BF_FROM_PANEL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${PANEL_SERVICE}" 2>/dev/null; then
    systemctl restart "${PANEL_SERVICE}" 2>/dev/null || true
fi

echo "[✔] OpenVPN engine ready."
