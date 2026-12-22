#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon Xray Server — 3X-UI (MHSanaei) Shared Core Engine
# Version: v1.9
# Invoked by install.sh, cli.sh (bf-xray), and panel_plugin/routes.py.
# ==============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
MODULE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
readonly MODULE_DIR
readonly XUI_INSTALL_URL="https://raw.githubusercontent.com/mhsanaei/3x-ui/master/install.sh"
readonly TESTED_XUI_VERSION="v3.12.0"
readonly XUI_BIN="/usr/local/x-ui/x-ui"
readonly XUI_DB="/etc/x-ui/x-ui.db"
readonly CERT_ROOT="/root/cert"

readonly GREEN='\033[0;32m'
readonly RED='\033[0;31m'
readonly YELLOW='\033[1;33m'
readonly CYAN='\033[0;36m'
readonly BOLD='\033[1m'
readonly NC='\033[0m'

if [[ "${EUID}" -ne 0 ]]; then
    echo -e "${RED}[✖] Root privileges required.${NC}"
    exit 1
fi

detect_true_vps_ip() {
    local eth="" ip=""
    if command -v ip >/dev/null 2>&1; then
        eth="$(ip -4 route show table main 2>/dev/null | awk '/^default/ {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    fi
    if [[ -n "${eth}" ]]; then
        ip="$(curl --interface "${eth}" -4 -fsSL --max-time 4 https://api.ipify.org 2>/dev/null || curl --interface "${eth}" -4 -fsSL --max-time 4 https://ifconfig.me 2>/dev/null || true)"
        if [[ -z "${ip}" ]]; then
            ip="$(ip -4 addr show dev "${eth}" scope global 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1 | head -n 1)"
        fi
    fi
    if [[ -z "${ip}" ]]; then
        ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    fi
    echo "${ip:-127.0.0.1}"
}

issue_domain_ssl() {
    local domain="$1"
    domain="$(printf '%s' "${domain}" | tr -d '[:space:]')"
    [[ -z "${domain}" ]] && return 0

    echo -e "${CYAN}[*]${NC} Issuing Let's Encrypt SSL certificate for ${BOLD}${domain}${NC}..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y socat cron curl openssl >/dev/null 2>&1 || true

    if [[ ! -x /root/.acme.sh/acme.sh ]]; then
        curl -fsSL https://get.acme.sh | sh -s email="admin@${domain}" >/dev/null 2>&1 || {
            echo -e "${YELLOW}[!] Failed to install acme.sh — continuing without SSL.${NC}"
            return 1
        }
    fi

    # Allow port 80 briefly if UFW is active so HTTP-01 challenge succeeds
    local opened_80=0
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | head -n 1 | grep -qi "active"; then
        if ! ufw status 2>/dev/null | grep -qE '^80(/tcp)?\s+ALLOW'; then
            ufw allow 80/tcp >/dev/null 2>&1 || true
            opened_80=1
        fi
    fi

    mkdir -p "${CERT_ROOT}/${domain}"
    /root/.acme.sh/acme.sh --set-default-ca --server letsencrypt >/dev/null 2>&1 || true
    if ! /root/.acme.sh/acme.sh --issue -d "${domain}" --standalone --force; then
        echo -e "${YELLOW}[!] SSL issuance failed for ${domain}. Make sure DNS A record points to this VPS and port 80 is free.${NC}"
        [[ "${opened_80}" -eq 1 ]] && ufw delete allow 80/tcp >/dev/null 2>&1 || true
        return 1
    fi

    /root/.acme.sh/acme.sh --install-cert -d "${domain}" \
        --key-file "${CERT_ROOT}/${domain}/privkey.pem" \
        --fullchain-file "${CERT_ROOT}/${domain}/fullchain.pem" \
        --reloadcmd "systemctl restart x-ui 2>/dev/null || true" >/dev/null 2>&1

    [[ "${opened_80}" -eq 1 ]] && ufw delete allow 80/tcp >/dev/null 2>&1 || true

    if [[ -f "${CERT_ROOT}/${domain}/fullchain.pem" && -f "${CERT_ROOT}/${domain}/privkey.pem" ]]; then
        if [[ -x "${XUI_BIN}" ]]; then
            systemctl stop x-ui 2>/dev/null || true
            "${XUI_BIN}" cert -webCert "${CERT_ROOT}/${domain}/fullchain.pem" -webCertKey "${CERT_ROOT}/${domain}/privkey.pem" || \
                "${XUI_BIN}" setting -webCert "${CERT_ROOT}/${domain}/fullchain.pem" -webCertKey "${CERT_ROOT}/${domain}/privkey.pem" || true
        fi
        # Apply domain & cert to both 3X-UI Panel (webDomain/webCertFile/webKeyFile) and Subscription Server (sub*)
        (cd "${MODULE_DIR}" && python3 -m core.xui_db apply-ssl "${domain}" "${CERT_ROOT}/${domain}/fullchain.pem" "${CERT_ROOT}/${domain}/privkey.pem") || true
        if command -v ufw >/dev/null 2>&1; then
            ufw allow 2096/tcp >/dev/null 2>&1 || true
        fi
        echo -e "${GREEN}[✔]${NC} SSL certificate installed & applied to 3X-UI Panel + Subscription Server (${domain})."
        return 0
    fi
    return 1
}

action_install() {
    local port="${1:-2053}"
    local user="${2:-admin}"
    local pass="${3:-admin}"
    local base_path="${4:-bluefalcon}"
    local domain="${5:-}"
    local create_inbounds="${6:-0}"
    local reality_count="${7:-5}"
    local reality_port="${8:-443}"
    local reality_snis="${9:-auto}"
    local bulk_prefix="${10:-User}"
    local bulk_count="${11:-5}"
    local bulk_gb="${12:-100}"
    local bulk_days="${13:-30}"

    if [[ ! "${port}" =~ ^[0-9]+$ ]] || (( port < 1024 || port > 65535 )); then
        echo -e "${RED}[✖] Invalid 3X-UI panel port: ${port} (1024–65535).${NC}"
        exit 1
    fi

    local cur_port=""
    if [[ -f "${XUI_DB}" ]]; then
        cur_port="$(cd "${MODULE_DIR}" && python3 -m core.xui_db get port 2>/dev/null || true)"
    fi
    local port_err=""
    if ! port_err="$(cd "${MODULE_DIR}" && python3 -m core.ports check tcp "${port}" "${cur_port}" 2>&1)"; then
        echo -e "${RED}[✖] ${port_err}${NC}"
        exit 1
    fi

    echo -e "${CYAN}[*]${NC} Installing core prerequisites..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y curl wget tar sqlite3 openssl python3 cron socat

    local target_xui_ver="${BF_XUI_VERSION:-${TESTED_XUI_VERSION}}"
    echo -e "${CYAN}[*]${NC} Installing official 3X-UI (MHSanaei ${target_xui_ver})..."
    local tmp_xui
    tmp_xui="$(mktemp /tmp/bf-3xui-install-XXXXXX.sh)"
    if ! curl -fsSL --max-time 30 "${XUI_INSTALL_URL}" -o "${tmp_xui}"; then
        rm -f "${tmp_xui}"
        echo -e "${RED}[✖] Failed to download official 3X-UI installer.${NC}"
        exit 1
    fi
    chmod +x "${tmp_xui}"

    # Answer "n" to interactive port prompt so MHSanaei's script finishes cleanly without hanging,
    # then immediately configure exact port, user, pass & webBasePath via /usr/local/x-ui/x-ui setting.
    printf 'n\n' | bash "${tmp_xui}" "${target_xui_ver}" || true
    rm -f "${tmp_xui}"

    if [[ ! -x "${XUI_BIN}" ]]; then
        echo -e "${RED}[✖] 3X-UI Go binary not found at ${XUI_BIN} after installation.${NC}"
        exit 1
    fi

    base_path="$(printf '%s' "${base_path}" | sed 's|^/||;s|/$||')"
    echo -e "${CYAN}[*]${NC} Applying 3X-UI panel settings (port=${port}, user=${user}, path=/${base_path}/)..."
    # Stop x-ui before mutating SQLite settings so there is no lock or stale in-memory cache
    systemctl stop x-ui 2>/dev/null || true
    if ! "${XUI_BIN}" setting -username "${user}" -password "${pass}" -port "${port}" -webBasePath "/${base_path}/"; then
        echo -e "${RED}[✖] Failed to apply 3X-UI settings via ${XUI_BIN}.${NC}"
        exit 1
    fi

    local applied_port applied_path
    applied_port="$(cd "${MODULE_DIR}" && python3 -m core.xui_db get port 2>/dev/null || true)"
    applied_path="$(cd "${MODULE_DIR}" && python3 -m core.xui_db get web_base_path 2>/dev/null || true)"
    echo -e "${GREEN}[✔]${NC} Verified 3X-UI DB settings: port=${BOLD}${applied_port}${NC}, path=${BOLD}${applied_path}${NC}"

    # Persist remarkModel = {{INBOUND}} (or -i) + VPS true IP
    local pub_ip
    pub_ip="$(detect_true_vps_ip)"
    (cd "${MODULE_DIR}" && python3 -m core.xui_db set-remark >/dev/null 2>&1) || true
    (cd "${MODULE_DIR}" && python3 -m core.xui_db save-meta public_ip "${pub_ip}") || true
    (cd "${MODULE_DIR}" && python3 -m core.xui_db save-meta username "${user}") || true

    # Optional Domain SSL (applied to 3X-UI Panel + Hysteria2 only)
    if [[ -n "${domain}" ]]; then
        issue_domain_ssl "${domain}" || true
    fi

    if command -v ufw >/dev/null 2>&1; then
        ufw allow "${port}/tcp" >/dev/null 2>&1 || true
    fi

    systemctl enable x-ui >/dev/null 2>&1 || true
    systemctl restart x-ui
    sleep 2

    if ! systemctl is-active --quiet x-ui; then
        echo -e "${RED}[✖] x-ui service failed to start. Recent logs:${NC}"
        journalctl -u x-ui -n 20 --no-pager || true
        exit 1
    fi

    # Optional Multi-SNI Reality Inbounds + Unified Initial Users
    if [[ "${create_inbounds}" == "1" ]]; then
        local -a prov_args=(
            --username "${user}"
            --password "${pass}"
            --reality-count "${reality_count}"
            --reality-port "${reality_port}"
            --reality-snis "${reality_snis}"
            --prefix "${bulk_prefix}"
            --count "${bulk_count}"
            --traffic-gb "${bulk_gb}"
            --exp-days "${bulk_days}"
        )
        echo ""
        (cd "${MODULE_DIR}" && python3 -m core.provision "${prov_args[@]}") || true
        systemctl restart x-ui >/dev/null 2>&1 || true
    fi

    local final_url
    final_url="$(cd "${MODULE_DIR}" && python3 -m core.xui_db get access_url 2>/dev/null || echo "http://${pub_ip}:${port}/${base_path}/")"
    echo -e "${GREEN}[✔] 3X-UI (Xray) is running!${NC}"
    echo -e "    URL : ${BOLD}${CYAN}${final_url}${NC}"
}

action_set_port() {
    local new_port="${1:-}"
    local new_path="${2:-}"
    if [[ ! "${new_port}" =~ ^[0-9]+$ ]] || (( new_port < 1024 || new_port > 65535 )); then
        echo -e "${RED}[✖] Port must be between 1024 and 65535.${NC}"
        exit 1
    fi
    local cur_port=""
    cur_port="$(cd "${MODULE_DIR}" && python3 -m core.xui_db get port 2>/dev/null || true)"
    local err=""
    if ! err="$(cd "${MODULE_DIR}" && python3 -m core.ports check tcp "${new_port}" "${cur_port}" 2>&1)"; then
        echo -e "${RED}[✖] ${err}${NC}"
        exit 1
    fi
    if [[ ! -x "${XUI_BIN}" ]]; then
        echo -e "${RED}[✖] 3X-UI binary not found at ${XUI_BIN}.${NC}"
        exit 1
    fi
    systemctl stop x-ui 2>/dev/null || true
    if [[ -n "${new_path}" ]]; then
        new_path="$(printf '%s' "${new_path}" | sed 's|^/||;s|/$||')"
        "${XUI_BIN}" setting -port "${new_port}" -webBasePath "/${new_path}/"
    else
        "${XUI_BIN}" setting -port "${new_port}"
    fi
    if command -v ufw >/dev/null 2>&1; then
        ufw allow "${new_port}/tcp" >/dev/null 2>&1 || true
    fi
    systemctl start x-ui
    echo -e "${GREEN}[✔] 3X-UI panel port updated to ${new_port}.${NC}"
}

action_set_credentials() {
    local user="${1:-}"
    local pass="${2:-}"
    if [[ -z "${user}" || -z "${pass}" ]]; then
        echo -e "${RED}[✖] Username and password are required.${NC}"
        exit 1
    fi
    if [[ ! -x "${XUI_BIN}" ]]; then
        echo -e "${RED}[✖] 3X-UI binary not found at ${XUI_BIN}.${NC}"
        exit 1
    fi
    systemctl stop x-ui 2>/dev/null || true
    "${XUI_BIN}" setting -username "${user}" -password "${pass}"
    (cd "${MODULE_DIR}" && python3 -m core.xui_db save-meta username "${user}") || true
    systemctl start x-ui
    echo -e "${GREEN}[✔] 3X-UI credentials updated for '${user}'.${NC}"
}

action_toggle() {
    if systemctl is-active --quiet x-ui 2>/dev/null; then
        systemctl stop x-ui
        echo -e "${YELLOW}[!] 3X-UI stopped.${NC}"
    else
        systemctl start x-ui
        sleep 1
        if systemctl is-active --quiet x-ui; then
            echo -e "${GREEN}[✔] 3X-UI started.${NC}"
        else
            echo -e "${RED}[✖] Failed to start x-ui.${NC}"
            journalctl -u x-ui -n 15 --no-pager || true
            exit 1
        fi
    fi
}

action_update_xui() {
    echo -e "${CYAN}[*]${NC} Updating 3X-UI (MHSanaei) to latest release..."
    local tmp_xui
    tmp_xui="$(mktemp /tmp/bf-3xui-update-XXXXXX.sh)"
    if ! curl -fsSL --max-time 30 "${XUI_INSTALL_URL}" -o "${tmp_xui}"; then
        rm -f "${tmp_xui}"
        echo -e "${RED}[✖] Failed to download 3X-UI updater.${NC}"
        exit 1
    fi
    chmod +x "${tmp_xui}"
    printf 'n\n' | bash "${tmp_xui}" || true
    rm -f "${tmp_xui}"
    systemctl restart x-ui 2>/dev/null || true
    echo -e "${GREEN}[✔] 3X-UI update completed.${NC}"
}

action_purge() {
    echo -e "${CYAN}[*]${NC} Stopping and removing 3X-UI service & files..."
    systemctl stop x-ui 2>/dev/null || true
    systemctl disable x-ui 2>/dev/null || true
    rm -f /etc/systemd/system/x-ui.service /usr/bin/x-ui /usr/local/bin/x-ui
    rm -rf /usr/local/x-ui /etc/x-ui "${MODULE_DIR}/certs"
    systemctl daemon-reload 2>/dev/null || true
    echo -e "${GREEN}[✔] 3X-UI removed from server.${NC}"
}

cmd="${1:-}"
shift || true
case "${cmd}" in
    install)         action_install "$@" ;;
    set_port)        action_set_port "$@" ;;
    set_credentials) action_set_credentials "$@" ;;
    set_ssl)         issue_domain_ssl "${1:-}" && systemctl restart x-ui ;;
    toggle)          action_toggle ;;
    update_xui)      action_update_xui ;;
    purge)           action_purge ;;
    *)
        echo "Usage: $0 <install|set_port|set_credentials|set_ssl|toggle|update_xui|purge>"
        exit 1
        ;;
esac
