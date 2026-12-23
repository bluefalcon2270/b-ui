#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — Full Uninstaller
# Version: v1.23
# ==============================================================================

set -uo pipefail

readonly INSTALL_DIR="/opt/b-ui"
readonly SERVICE_NAME="b-ui"
readonly SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

readonly GREEN='\033[0;32m'
readonly RED='\033[0;31m'
readonly YELLOW='\033[1;33m'
readonly BOLD_BLUE='\033[1;34m'
readonly NC='\033[0m'

has_tty() { ( exec 3<>/dev/tty ) 2>/dev/null; }
restore_tty() {
    tput cnorm 2>/dev/null || true
    { stty sane </dev/tty; } 2>/dev/null || true
}
trap restore_tty EXIT

if [[ "${EUID}" -ne 0 ]]; then
    echo -e "${RED}[✖] Uninstaller must be run as root.${NC}"
    exit 1
fi

if [[ "${BF_NON_INTERACTIVE:-0}" != "1" ]] && has_tty; then
    clear
    echo -e "${BOLD_BLUE}==================================================${NC}"
    echo -e "${BOLD_BLUE}            Uninstall BlueFalcon UI (b-ui)         ${NC}"
    echo -e "${BOLD_BLUE}==================================================${NC}"
    echo ""
    echo -e "  Removes : ${INSTALL_DIR}, ${SERVICE_NAME}.service, b-ui CLI"
    echo ""
    ans=""
    read -rp "Uninstall BlueFalcon UI? [y/N]: " ans </dev/tty || true
    case "${ans}" in
        [Yy]|[Yy][Ee][Ss]) ;;
        *) exit 0 ;;
    esac
fi

systemctl disable --now "${SERVICE_NAME}" >/dev/null 2>&1 || true
rm -f "${SERVICE_FILE}"
systemctl daemon-reload >/dev/null 2>&1 || true

rm -f /usr/local/bin/b-ui /usr/local/bin/bf /usr/local/bin/bf-panel
rm -rf "${INSTALL_DIR}"

echo -e "\n${GREEN}[✔] BlueFalcon UI (b-ui) uninstalled.${NC}\n"
