#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — Unified CLI Manager
# Version: v1.69
# Command: b-ui
# ==============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
readonly INSTALL_DIR="${SCRIPT_DIR}"
readonly SERVICE_NAME="b-ui"
readonly SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
readonly VERSION_API_URL="https://api.github.com/repos/bluefalcon2270/b-ui/contents/VERSION"
readonly VERSION_URL="https://raw.githubusercontent.com/bluefalcon2270/b-ui/main/VERSION"
readonly INSTALLER_URL="https://raw.githubusercontent.com/bluefalcon2270/b-ui/main/install.sh"

get_local_version() {
    if [[ -f "${INSTALL_DIR}/VERSION" ]]; then
        tr -d '[:space:]' < "${INSTALL_DIR}/VERSION"
    else
        echo "v1.69"
    fi
}

BUI_VERSION="$(get_local_version)"

readonly GREEN='\033[0;32m'
readonly RED='\033[0;31m'
readonly YELLOW='\033[1;33m'
readonly BOLD_BLUE='\033[1;34m'
readonly CYAN='\033[0;36m'
readonly BOLD='\033[1m'
readonly NC='\033[0m'

has_tty() { ( exec 3<>/dev/tty ) 2>/dev/null; }
restore_tty() {
    tput cnorm 2>/dev/null || true
    { stty sane </dev/tty; } 2>/dev/null || true
}
trap restore_tty EXIT
trap 'restore_tty; echo ""; exit 0' INT TERM

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        echo -e "${RED}[✖] Please run as root (sudo b-ui).${NC}"
        exit 1
    fi
}

read_tty() {
    local prompt="$1" __var="$2" input=""
    if has_tty; then read -rp "${prompt}" input </dev/tty || true
    else read -rp "${prompt}" input || true; fi
    printf -v "${__var}" '%s' "${input}"
}

pause_prompt() {
    local _dummy=""
    echo ""
    read_tty "Press Enter to continue..." _dummy
}

detect_public_ip() {
    local eth="" ip=""
    if command -v ip >/dev/null 2>&1; then
        eth="$(ip -4 route show table main 2>/dev/null | awk '/^default/ {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    fi
    if [[ -n "${eth}" ]]; then
        ip="$(curl --interface "${eth}" -4 -fsSL --max-time 4 https://api.ipify.org 2>/dev/null || curl --interface "${eth}" -4 -fsSL --max-time 4 https://ifconfig.me 2>/dev/null || true)"
        [[ -z "${ip}" ]] && ip="$(ip -4 addr show dev "${eth}" scope global 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1 | head -n 1)"
    fi
    [[ -z "${ip}" ]] && ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    echo "${ip:-YOUR_SERVER_IP}"
}

get_panel_port() {
    local py="${INSTALL_DIR}/.venv/bin/python"
    if [[ -x "${py}" ]]; then
        (cd "${INSTALL_DIR}" && "${py}" -m app.cli_helper get-port 2>/dev/null) && return 0
    fi
    echo "2020"
}

get_panel_url() {
    local port ip py ssl_raw ssl_en ssl_dom ssl_cert ssl_key secret_path base_url=""
    port="$(get_panel_port)"
    py="${INSTALL_DIR}/.venv/bin/python"
    secret_path=""
    if [[ -x "${py}" ]]; then
        secret_path="$(cd "${INSTALL_DIR}" && "${py}" -m app.cli_helper get-secret-path 2>/dev/null || true)"
        ssl_raw="$(cd "${INSTALL_DIR}" && "${py}" -m app.cli_helper get-ssl 2>/dev/null || echo '0|||')"
        IFS='|' read -r ssl_en ssl_dom ssl_cert ssl_key <<< "${ssl_raw}"
        [[ "${ssl_en}" == "1" && -n "${ssl_dom}" && -f "${ssl_cert}" ]] && base_url="https://${ssl_dom}:${port}"
    fi
    if [[ -z "${base_url}" ]]; then
        ip="$(detect_public_ip)"
        base_url="http://${ip}:${port}"
    fi
    if [[ -n "${secret_path}" ]]; then
        echo "${base_url}/${secret_path}"
    else
        echo "${base_url}"
    fi
}

get_service_status() {
    systemctl is-active "${SERVICE_NAME}" 2>/dev/null || echo "inactive"
}

count_installed_engines() {
    local count=0
    for marker in "${INSTALL_DIR}"/engines/*/data/.installed; do
        [[ -f "${marker}" ]] && ((count++))
    done
    echo "${count}"
}

change_port_interactive() {
    require_root
    local cur new_port=""
    cur="$(get_panel_port)"
    read_tty "New Web Panel Port [current: ${cur}]: " new_port
    [[ -z "${new_port}" ]] && return 0
    if ! [[ "${new_port}" =~ ^[0-9]+$ ]] || (( new_port < 1024 || new_port > 65535 )); then
        echo -e "${RED}[✖] Invalid port (1024–65535).${NC}"
        pause_prompt
        return 1
    fi
    (cd "${INSTALL_DIR}" && "${INSTALL_DIR}/.venv/bin/python" -m app.cli_helper set-port "${new_port}")
    sed -i "s/--bind 0.0.0.0:[0-9]*/--bind 0.0.0.0:${new_port}/" "${SERVICE_FILE}" 2>/dev/null || true
    sed -i "s/BF_PANEL_PORT=[0-9]*/BF_PANEL_PORT=${new_port}/" "${SERVICE_FILE}" 2>/dev/null || true
    command -v ufw >/dev/null 2>&1 && ufw allow "${new_port}/tcp" >/dev/null 2>&1 || true
    systemctl daemon-reload
    systemctl restart "${SERVICE_NAME}"
    echo -e "${GREEN}[✔] Panel port updated to ${new_port}.${NC}"
    pause_prompt
}

change_credentials_interactive() {
    require_root
    local u="" p=""
    read_tty "New Admin Username: " u
    read_tty "New Admin Password: " p
    if [[ -z "${u}" || -z "${p}" ]]; then
        echo -e "${RED}[✖] Username and password cannot be empty.${NC}"
        pause_prompt
        return 1
    fi
    (cd "${INSTALL_DIR}" && "${INSTALL_DIR}/.venv/bin/python" -m app.cli_helper set-admin "${u}" "${p}")
    echo -e "${GREEN}[✔] Admin credentials updated.${NC}"
    pause_prompt
}

security_recovery_menu() {
    require_root
    local py="${INSTALL_DIR}/.venv/bin/python"
    while true; do
        clear
        echo -e "${BOLD_BLUE}==================================================${NC}"
        echo -e "${BOLD_BLUE}           BlueFalcon UI — Security Recovery       ${NC}"
        echo -e "${BOLD_BLUE}==================================================${NC}"
        echo ""
        echo -e "  ${CYAN}1.${NC} Reset Panel URLs (restore root / login)"
        echo -e "  ${CYAN}2.${NC} Disable Authenticator (2FA)"
        echo -e "  ${CYAN}3.${NC} Clear Blocked Login IPs"
        echo -e "  ${CYAN}0.${NC} Back"
        echo ""
        local ch=""
        read_tty "Select [0-3]: " ch
        case "${ch}" in
            1) (cd "${INSTALL_DIR}" && "${py}" -m app.cli_helper reset-secret-path); echo -e "${GREEN}[✔] Reset to root login.${NC}"; pause_prompt ;;
            2) (cd "${INSTALL_DIR}" && "${py}" -m app.cli_helper disable-2fa); echo -e "${GREEN}[✔] Authenticator disabled.${NC}"; pause_prompt ;;
            3) (cd "${INSTALL_DIR}" && "${py}" -m app.cli_helper clear-lockouts); echo -e "${GREEN}[✔] Lockouts cleared.${NC}"; pause_prompt ;;
            0) return 0 ;;
        esac
    done
}

fetch_latest_version() {
    local remote=""
    if command -v curl >/dev/null 2>&1; then
        remote="$(curl -fsSL --max-time 6 -H "Accept: application/vnd.github.v3.raw" -H "User-Agent: BlueFalcon-UI" "${VERSION_API_URL}" 2>/dev/null | tr -d '[:space:]' || true)"
        if [[ ! "${remote}" =~ ^v?[0-9]+\.[0-9]+ ]]; then
            remote="$(curl -fsSL --max-time 6 "${VERSION_URL}" 2>/dev/null | tr -d '[:space:]' || true)"
        fi
    fi
    if [[ "${remote}" =~ ^v?[0-9]+\.[0-9]+ ]]; then
        echo "${remote}"
    else
        echo ""
    fi
}

update_bui() {
    require_root
    local force=0
    [[ "${1:-}" == "--force" || "${1:-}" == "-f" ]] && force=1
    local cur latest
    cur="$(get_local_version)"
    echo -e "${CYAN}[*]${NC} Checking for updates..."
    latest="$(fetch_latest_version)"

    if (( force == 0 )) && [[ -n "${latest}" && "${cur}" == "${latest}" ]]; then
        echo -e "${GREEN}[✔]${NC} BlueFalcon UI is already up to date (${cur})."
        echo -e "    Tip: run ${CYAN}b-ui update --force${NC} to force reinstall."
        return 0
    fi

    if [[ -n "${latest}" && "${cur}" != "${latest}" ]]; then
        echo -e "${CYAN}[*]${NC} Updating BlueFalcon UI (${cur} -> ${GREEN}${latest}${NC})..."
    else
        echo -e "${CYAN}[*]${NC} Updating BlueFalcon UI..."
    fi
    BF_NON_INTERACTIVE=1 bash -c "curl -fsSL ${INSTALLER_URL} | bash"
    BUI_VERSION="$(get_local_version)"
    echo -e "${GREEN}[✔] Update complete (${BUI_VERSION}).${NC}"
}

interactive_menu() {
    require_root
    while true; do
        clear
        local st url engs
        BUI_VERSION="$(get_local_version)"
        st="$(get_service_status)"
        url="$(get_panel_url)"
        engs="$(count_installed_engines)"
        echo -e "${BOLD_BLUE}==================================================${NC}"
        echo -e "${BOLD_BLUE}          🦅 BlueFalcon UI (b-ui ${BUI_VERSION})          ${NC}"
        echo -e "${BOLD_BLUE}==================================================${NC}"
        echo ""
        if [[ "${st}" == "active" ]]; then
            echo -e "  Status  : ${GREEN}[Running]${NC}"
        else
            echo -e "  Status  : ${RED}[Stopped]${NC}"
        fi
        echo -e "  URL     : ${CYAN}${url}${NC}"
        echo -e "  Engines : ${BOLD}${engs} installed${NC}"
        echo ""
        echo -e "  ${CYAN}1.${NC} Start / Stop Service"
        echo -e "  ${CYAN}2.${NC} Change Web Panel Port"
        echo -e "  ${CYAN}3.${NC} Change Admin Username & Password"
        echo -e "  ${CYAN}4.${NC} View Service Logs"
        echo -e "  ${CYAN}5.${NC} Security Recovery (URLs / 2FA / Lockouts)"
        echo -e "  ${CYAN}6.${NC} Update BlueFalcon UI"
        echo -e "  ${CYAN}7.${NC} Uninstall BlueFalcon UI"
        echo -e "  ${CYAN}0.${NC} Exit"
        echo ""
        local choice=""
        read_tty "Select [0-7]: " choice
        case "${choice}" in
            1)
                if [[ "${st}" == "active" ]]; then systemctl stop "${SERVICE_NAME}"; else systemctl start "${SERVICE_NAME}"; fi
                sleep 1 ;;
            2) change_port_interactive ;;
            3) change_credentials_interactive ;;
            4) journalctl -u "${SERVICE_NAME}" -n 60 --no-pager; pause_prompt ;;
            5) security_recovery_menu ;;
            6) update_bui; pause_prompt ;;
            7) exec bash "${INSTALL_DIR}/uninstall.sh" ;;
            0) exit 0 ;;
        esac
    done
}

case "${1:-}" in
    status)
        echo "BlueFalcon UI (${BUI_VERSION}) | Service: $(get_service_status) | URL: $(get_panel_url) | Engines: $(count_installed_engines)"
        ;;
    url)
        get_panel_url
        ;;
    version|-v|--version)
        echo "${BUI_VERSION}"
        ;;
    restart)
        require_root
        systemctl restart "${SERVICE_NAME}"
        echo -e "${GREEN}[✔] ${SERVICE_NAME} restarted.${NC}"
        ;;
    update)
        update_bui "${2:-}"
        ;;
    reset-secret-url)
        require_root
        (cd "${INSTALL_DIR}" && "${INSTALL_DIR}/.venv/bin/python" -m app.cli_helper reset-secret-path)
        echo -e "${GREEN}[✔] Panel URL reset to root login.${NC}"
        ;;
    disable-2fa)
        require_root
        (cd "${INSTALL_DIR}" && "${INSTALL_DIR}/.venv/bin/python" -m app.cli_helper disable-2fa)
        echo -e "${GREEN}[✔] Authenticator disabled.${NC}"
        ;;
    clear-lockouts)
        require_root
        (cd "${INSTALL_DIR}" && "${INSTALL_DIR}/.venv/bin/python" -m app.cli_helper clear-lockouts)
        echo -e "${GREEN}[✔] Login lockouts cleared.${NC}"
        ;;
    uninstall)
        require_root
        exec bash "${INSTALL_DIR}/uninstall.sh"
        ;;
    help|-h|--help)
        echo "BlueFalcon UI (b-ui ${BUI_VERSION})"
        echo "Usage: b-ui [status|url|version|restart|update [--force]|reset-secret-url|disable-2fa|clear-lockouts|uninstall]"
        ;;
    "")
        interactive_menu
        ;;
    *)
        echo "Unknown command: $1 (try 'b-ui help')"
        exit 1
        ;;
esac
