#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — Telegram Bot & VPN Store Engine Uninstaller
# Version: v1.42
# ==============================================================================

set -uo pipefail

ENGINE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly ENGINE_DIR
readonly PANEL_SERVICE="b-ui"

if [[ "${EUID}" -ne 0 ]]; then
    echo "[✖] Must be run as root."
    exit 1
fi

rm -f "${ENGINE_DIR}/data/.installed"

if [[ "${BF_FROM_PANEL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${PANEL_SERVICE}" 2>/dev/null; then
    systemctl restart "${PANEL_SERVICE}" 2>/dev/null || true
fi

echo "[✔] Telegram Bot & VPN Store engine uninstalled."
