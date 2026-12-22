#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — Unified WireGuard + Stealth Mode (AmneziaWG) Installer
# Version: v1.1
# Supports Standard WireGuard (wg0), Stealth Mode / AmneziaWG (awg0), or BOTH
# running simultaneously on independent UDP ports and subnets.
# ==============================================================================

set -uo pipefail

ENGINE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AWG_DIR="$(cd "${ENGINE_DIR}/../amneziawg" 2>/dev/null && pwd || true)"
readonly ENGINE_DIR
readonly AWG_DIR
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

wg_enable="${BF_WG_ENABLE:-1}"
awg_enable="${BF_AWG_ENABLE:-0}"
awg_disable_if_off="${BF_AWG_DISABLE_IF_OFF:-0}"

# 1. Standard WireGuard (wg0)
if [[ "${wg_enable}" == "1" ]]; then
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
else
    # Disable Standard WireGuard interface while keeping Stealth Mode (AmneziaWG) intact
    if systemctl is-active --quiet wg-quick@wg0 2>/dev/null || systemctl is-enabled --quiet wg-quick@wg0 2>/dev/null || [[ -f /etc/wireguard/wg0.conf ]]; then
        echo "[*] Disabling Standard WireGuard (wg0)..."
        systemctl disable --now wg-quick@wg0 2>/dev/null || true
        rm -f /etc/wireguard/wg0.conf
        (cd "${ENGINE_DIR}" && python3 -c "from core.db import update_settings; update_settings(is_installed=0)" >/dev/null 2>&1) || true
    fi
fi

# 2. Optional Stealth Mode (AmneziaWG / awg0)
if [[ "${awg_enable}" == "1" && -n "${AWG_DIR}" && -f "${AWG_DIR}/install.sh" ]]; then
    echo ""
    echo "[*] Configuring Stealth Mode (AmneziaWG)..."
    BF_FROM_PANEL=1 \
    BF_NONINTERACTIVE=1 \
    BF_AWG_PORT="${BF_AWG_PORT:-random}" \
    BF_AWG_DNS="${BF_AWG_DNS:-${BF_WG_DNS1:-1.1.1.1}}" \
    BF_AWG_DNS2="${BF_AWG_DNS2:-${BF_WG_DNS2:-1.0.0.1}}" \
    BF_AWG_STEALTH="${BF_AWG_STEALTH:-awg31}" \
    BF_AWG_I1_MODE="${BF_AWG_I1_MODE:-off}" \
    BF_AWG_I1_SNI="${BF_AWG_I1_SNI:-www.microsoft.com}" \
        bash "${AWG_DIR}/install.sh" || exit $?
elif [[ "${awg_enable}" == "0" && "${awg_disable_if_off}" == "1" && -n "${AWG_DIR}" && -f "${AWG_DIR}/uninstall.sh" ]]; then
    if [[ -f "${AWG_DIR}/data/.installed" || -f /etc/amnezia/amneziawg/awg0.conf ]]; then
        echo "[*] Disabling Stealth Mode (AmneziaWG)..."
        BF_FROM_PANEL=1 bash "${AWG_DIR}/uninstall.sh" || true
    fi
fi

if [[ "${BF_FROM_PANEL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${PANEL_SERVICE}" 2>/dev/null; then
    systemctl restart "${PANEL_SERVICE}" 2>/dev/null || true
fi

echo "[✔] WireGuard engine ready."
