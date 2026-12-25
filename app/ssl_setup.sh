#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI — Isolated Domain & HTTPS (SSL) Helper
# Version: v1.71
# Issues Let's Encrypt certificate via acme.sh and binds it directly to Gunicorn
# (--certfile / --keyfile) without requiring Nginx or touching other modules.
# ==============================================================================

set -uo pipefail

readonly INSTALL_DIR="/opt/b-ui"
readonly CERT_ROOT="${INSTALL_DIR}/certs"
readonly SERVICE_NAME="b-ui"
readonly SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
readonly PY_BIN="${INSTALL_DIR}/.venv/bin/python"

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

update_systemd_exec() {
    local cert_path="$1"
    local key_path="$2"
    [[ ! -f "${SERVICE_FILE}" ]] && return 0

    local port
    port="$(cd "${INSTALL_DIR}" && "${PY_BIN}" -m app.cli_helper get-port 2>/dev/null || echo '2020')"
    local ssl_flags=""
    if [[ -n "${cert_path}" && -n "${key_path}" ]]; then
        ssl_flags=" --certfile ${cert_path} --keyfile ${key_path}"
    fi

    cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=BlueFalcon UI (Unified Web Panel Core)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
Environment="BF_PANEL_PORT=${port}"
Environment="BF_MODULES_ROOT=/opt/b-ui/engines"
Environment="BF_BIN_DIR=/usr/local/bin"
ExecStart=${INSTALL_DIR}/.venv/bin/gunicorn --workers 1 --threads 4 --timeout 120 --bind 0.0.0.0:${port}${ssl_flags} wsgi:app
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload 2>/dev/null || true
}

action_enable() {
    local domain="${1:-}"
    domain="$(printf '%s' "${domain}" | tr -d '[:space:]')"
    if [[ -z "${domain}" ]]; then
        echo -e "${RED}[✖] Domain is required.${NC}"
        exit 1
    fi

    echo -e "${CYAN}[*]${NC} Issuing Let's Encrypt HTTPS certificate for ${BOLD}${domain}${NC}..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get install -y socat cron curl openssl >/dev/null 2>&1 || true

    if [[ ! -x /root/.acme.sh/acme.sh ]]; then
        curl -fsSL https://get.acme.sh | sh -s email="admin@${domain}" >/dev/null 2>&1 || {
            echo -e "${RED}[✖] Failed to install acme.sh.${NC}"
            exit 1
        }
    fi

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
        [[ "${opened_80}" -eq 1 ]] && ufw delete allow 80/tcp >/dev/null 2>&1 || true
        echo -e "${RED}[✖] SSL issuance failed for ${domain}. Ensure your DNS A record points to this VPS and port 80 is free.${NC}"
        exit 1
    fi

    local fullchain="${CERT_ROOT}/${domain}/fullchain.pem"
    local privkey="${CERT_ROOT}/${domain}/privkey.pem"
    /root/.acme.sh/acme.sh --install-cert -d "${domain}" \
        --key-file "${privkey}" \
        --fullchain-file "${fullchain}" \
        --reloadcmd "systemctl restart ${SERVICE_NAME} 2>/dev/null || true" >/dev/null 2>&1

    [[ "${opened_80}" -eq 1 ]] && ufw delete allow 80/tcp >/dev/null 2>&1 || true

    if [[ ! -f "${fullchain}" || ! -f "${privkey}" ]]; then
        echo -e "${RED}[✖] Certificate files were not created.${NC}"
        exit 1
    fi

    (cd "${INSTALL_DIR}" && "${PY_BIN}" -m app.cli_helper set-ssl 1 "${domain}" "${fullchain}" "${privkey}")
    update_systemd_exec "${fullchain}" "${privkey}"

    local port
    port="$(cd "${INSTALL_DIR}" && "${PY_BIN}" -m app.cli_helper get-port 2>/dev/null || echo '2020')"
    echo -e "${GREEN}[✔] HTTPS SSL enabled for BlueFalcon UI!${NC}"
    echo -e "    New URL : ${BOLD}${CYAN}https://${domain}:${port}${NC}"
    if [[ "${BF_FROM_PANEL:-0}" != "1" ]]; then
        systemctl restart "${SERVICE_NAME}" 2>/dev/null || true
    fi
}

action_remove() {
    echo -e "${CYAN}[*]${NC} Disabling HTTPS SSL and reverting BlueFalcon UI to HTTP..."
    (cd "${INSTALL_DIR}" && "${PY_BIN}" -m app.cli_helper set-ssl 0 "" "" "")
    update_systemd_exec "" ""
    echo -e "${GREEN}[✔] Reverted BlueFalcon UI to HTTP.${NC}"
    if [[ "${BF_FROM_PANEL:-0}" != "1" ]]; then
        systemctl restart "${SERVICE_NAME}" 2>/dev/null || true
    fi
}

case "${1:-}" in
    enable) action_enable "${2:-}" ;;
    remove) action_remove ;;
    *)
        echo "Usage: $0 <enable <domain>|remove>"
        exit 1
        ;;
esac
