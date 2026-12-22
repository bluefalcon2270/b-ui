#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — Unified WireGuard + Stealth Mode Uninstaller
# Version: v1.1
# Removes both Standard WireGuard (wg0) and Stealth Mode / AmneziaWG (awg0)
# runtime services, configs, and data while preserving tracked engine code.
# ==============================================================================

set -uo pipefail

ENGINE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AWG_DIR="$(cd "${ENGINE_DIR}/../amneziawg" 2>/dev/null && pwd || true)"
readonly ENGINE_DIR
readonly AWG_DIR
readonly PANEL_SERVICE="b-ui"

if [[ "${EUID}" -ne 0 ]]; then
    echo "[✖] Uninstaller must be run as root."
    exit 1
fi

[[ -x "${ENGINE_DIR}/core/peer_ops.sh" ]] && bash "${ENGINE_DIR}/core/peer_ops.sh" purge_engine || true
rm -rf "${ENGINE_DIR}/data" "${ENGINE_DIR}/configs" "${ENGINE_DIR}/easy-rsa"

if [[ -n "${AWG_DIR}" && -f "${AWG_DIR}/uninstall.sh" ]]; then
    if [[ -f "${AWG_DIR}/data/.installed" || -d "${AWG_DIR}/data" || -f /etc/amnezia/amneziawg/awg0.conf ]]; then
        BF_FROM_PANEL=1 bash "${AWG_DIR}/uninstall.sh" || true
    fi
fi

if [[ "${BF_FROM_PANEL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${PANEL_SERVICE}" 2>/dev/null; then
    systemctl restart "${PANEL_SERVICE}" 2>/dev/null || true
fi

echo "[✔] WireGuard engine uninstalled."
