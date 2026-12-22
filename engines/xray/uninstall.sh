#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — Native Xray Engine Uninstaller
# Version: v1.13
# ==============================================================================

set -uo pipefail

ENGINE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly ENGINE_DIR
readonly XRAY_SVC="b-ui-xray"
readonly PANEL_SERVICE="b-ui"

if [[ "${EUID}" -ne 0 ]]; then
    echo "[✖] Must be run as root."
    exit 1
fi

echo "[*] Stopping BlueFalcon Xray service..."
systemctl disable --now "${XRAY_SVC}" >/dev/null 2>&1 || true
rm -f "/etc/systemd/system/${XRAY_SVC}.service"
systemctl daemon-reload >/dev/null 2>&1 || true

rm -rf /etc/xray "${ENGINE_DIR}/data"
echo "[✔] BlueFalcon Xray service, configs, and runtime data removed."

if [[ "${BF_FROM_PANEL:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${PANEL_SERVICE}" 2>/dev/null; then
    systemctl restart "${PANEL_SERVICE}" 2>/dev/null || true
fi
