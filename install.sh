#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon UI (b-ui) — Unified Installer
# Version: v1.81
# Install Path: /opt/b-ui
# CLI Command: b-ui
# ==============================================================================

set -uo pipefail

readonly BUI_REPO="https://github.com/bluefalcon2270/b-ui.git"
readonly BUI_VERSION_API_URL="https://api.github.com/repos/bluefalcon2270/b-ui/contents/VERSION"
readonly BUI_VERSION_URL="https://raw.githubusercontent.com/bluefalcon2270/b-ui/main/VERSION"
readonly INSTALL_DIR="/opt/b-ui"
readonly BIN_BUI="/usr/local/bin/b-ui"
readonly SERVICE_NAME="b-ui"
readonly SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
readonly DEFAULT_PORT=2020
readonly FALLBACK_VERSION="v1.81"

readonly GREEN='\033[0;32m'
readonly RED='\033[0;31m'
readonly YELLOW='\033[1;33m'
readonly BOLD_BLUE='\033[1;34m'
readonly CYAN='\033[0;36m'
readonly BOLD='\033[1m'
readonly NC='\033[0m'

PANEL_PORT="${DEFAULT_PORT}"
CHOSEN_PORT=""
IS_UPGRADE=0

has_tty() { ( exec 3<>/dev/tty ) 2>/dev/null; }
restore_tty() {
    tput cnorm 2>/dev/null || true
    { stty sane </dev/tty; } 2>/dev/null || true
}
trap restore_tty EXIT
trap 'restore_tty; echo -e "\n${YELLOW}[!] Cancelled.${NC}"; exit 130' INT TERM

if [[ "${EUID}" -ne 0 ]]; then
    echo -e "${RED}[✖] This installer must be run as root (use sudo or log in as root).${NC}"
    exit 1
fi

read_tty() {
    local prompt="$1" __var="$2" input=""
    if has_tty; then
        read -rp "${prompt}" input </dev/tty || true
    else
        read -rp "${prompt}" input || true
    fi
    printf -v "${__var}" '%s' "${input}"
}

fetch_latest_version() {
    local remote=""
    if command -v curl >/dev/null 2>&1; then
        remote="$(curl -fsSL --max-time 6 -H "Accept: application/vnd.github.v3.raw" -H "User-Agent: BlueFalcon-UI" "${BUI_VERSION_API_URL}" 2>/dev/null | tr -d '[:space:]' || true)"
        if [[ ! "${remote}" =~ ^v?[0-9]+\.[0-9]+ ]]; then
            remote="$(curl -fsSL --max-time 6 "${BUI_VERSION_URL}" 2>/dev/null | tr -d '[:space:]' || true)"
        fi
    fi
    if [[ "${remote}" =~ ^v?[0-9]+\.[0-9]+ ]]; then
        echo "${remote}"
    else
        echo "${FALLBACK_VERSION}"
    fi
}

get_local_version() {
    [[ -f "${INSTALL_DIR}/VERSION" ]] && tr -d '[:space:]' < "${INSTALL_DIR}/VERSION" || echo ""
}

check_os() {
    if [[ ! -f /etc/os-release ]]; then
        echo -e "${RED}[✖] Cannot detect OS (/etc/os-release missing).${NC}"
        exit 1
    fi
    # shellcheck disable=SC1091
    . /etc/os-release
    if [[ "${ID:-}" == "ubuntu" && ("${VERSION_ID:-}" == "22.04" || "${VERSION_ID:-}" == "24.04") ]] || \
       [[ "${ID:-}" == "debian" && ("${VERSION_ID:-}" == "11" || "${VERSION_ID:-}" == "12" || "${VERSION_ID:-}" == "13") ]]; then
        echo -e "${GREEN}[✔]${NC} ${PRETTY_NAME:-${ID} ${VERSION_ID}}"
    else
        echo -e "${YELLOW}[!] Officially supported: Ubuntu 22.04/24.04 & Debian 11/12/13. Continuing...${NC}"
    fi
}

install_system_deps() {
    local missing=()
    command -v git >/dev/null 2>&1 || missing+=("git")
    command -v curl >/dev/null 2>&1 || missing+=("curl")
    command -v python3 >/dev/null 2>&1 || missing+=("python3")
    command -v qrencode >/dev/null 2>&1 || missing+=("qrencode")
    if ! python3 -c "import ensurepip, venv" >/dev/null 2>&1; then
        local py_ver
        py_ver="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null || true)"
        missing+=("python3-venv")
        [[ -n "${py_ver}" ]] && missing+=("python${py_ver}-venv")
    fi
    python3 -m pip --version >/dev/null 2>&1 || missing+=("python3-pip")

    if (( ${#missing[@]} > 0 )); then
        echo -e "${CYAN}[*]${NC} Installing dependencies (${missing[*]})..."
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -y
        apt-get install -y "${missing[@]}" || apt-get install -y git curl python3 python3-venv python3-pip qrencode
    else
        echo -e "${GREEN}[✔]${NC} Core dependencies ready."
    fi
}

sync_repo() {
    if [[ -d "${INSTALL_DIR}/.git" ]]; then
        echo -e "${CYAN}[*]${NC} Updating BlueFalcon UI at ${INSTALL_DIR}..."
        git -C "${INSTALL_DIR}" remote set-url origin "${BUI_REPO}" 2>/dev/null || true
        git -C "${INSTALL_DIR}" fetch --all --prune
        git -C "${INSTALL_DIR}" reset --hard origin/main
    else
        echo -e "${CYAN}[*]${NC} Cloning BlueFalcon UI into ${INSTALL_DIR}..."
        rm -rf "${INSTALL_DIR}"
        git clone --depth 1 "${BUI_REPO}" "${INSTALL_DIR}"
    fi
}

migrate_legacy_suite() {
    # Seamlessly migrate data/certs and engine data from legacy /opt/bluefalcon installs
    local legacy_panel=""
    if [[ -d "/opt/bluefalcon/suite/data" ]]; then
        legacy_panel="/opt/bluefalcon/suite"
    elif [[ -d "/opt/bluefalcon/panel/data" && ! -L "/opt/bluefalcon/panel" ]]; then
        legacy_panel="/opt/bluefalcon/panel"
    fi

    if [[ -n "${legacy_panel}" && ! -f "${INSTALL_DIR}/data/panel.db" ]]; then
        echo -e "${CYAN}[*]${NC} Migrating panel database & certificates from ${legacy_panel}..."
        mkdir -p "${INSTALL_DIR}/data"
        cp -a "${legacy_panel}/data/." "${INSTALL_DIR}/data/" 2>/dev/null || true
        if [[ -d "${legacy_panel}/certs" ]]; then
            mkdir -p "${INSTALL_DIR}/certs"
            cp -a "${legacy_panel}/certs/." "${INSTALL_DIR}/certs/" 2>/dev/null || true
        fi
    fi

    local eng
    for eng in essentials warp openvpn wireguard amneziawg xray; do
        if [[ -d "/opt/bluefalcon/${eng}" && ! -f "${INSTALL_DIR}/engines/${eng}/data/.installed" ]]; then
            mkdir -p "${INSTALL_DIR}/engines/${eng}/data"
            [[ -d "/opt/bluefalcon/${eng}/data" ]] && cp -a "/opt/bluefalcon/${eng}/data/." "${INSTALL_DIR}/engines/${eng}/data/" 2>/dev/null || true
            if [[ -d "/opt/bluefalcon/${eng}/configs" ]]; then
                mkdir -p "${INSTALL_DIR}/engines/${eng}/configs"
                cp -a "/opt/bluefalcon/${eng}/configs/." "${INSTALL_DIR}/engines/${eng}/configs/" 2>/dev/null || true
            fi
            if [[ -d "/opt/bluefalcon/${eng}/easy-rsa" ]]; then
                cp -a "/opt/bluefalcon/${eng}/easy-rsa" "${INSTALL_DIR}/engines/${eng}/" 2>/dev/null || true
            fi
            touch "${INSTALL_DIR}/engines/${eng}/data/.installed"
            echo -e "${GREEN}[✔]${NC} Migrated ${eng} engine data."
        fi
    done

    # Stop legacy bluefalcon-panel service if still active
    if systemctl is-active --quiet bluefalcon-panel 2>/dev/null || systemctl is-enabled --quiet bluefalcon-panel 2>/dev/null; then
        systemctl disable --now bluefalcon-panel >/dev/null 2>&1 || true
    fi
}

setup_venv() {
    local venv_dir="${INSTALL_DIR}/.venv"
    echo -e "${CYAN}[*]${NC} Preparing isolated Python virtualenv..."
    if [[ ! -x "${venv_dir}/bin/pip" ]]; then
        rm -rf "${venv_dir}"
        if ! python3 -m venv "${venv_dir}"; then
            local py_ver
            py_ver="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null || true)"
            export DEBIAN_FRONTEND=noninteractive
            apt-get update -y >/dev/null 2>&1 || true
            apt-get install -y python3-venv ${py_ver:+"python${py_ver}-venv"} >/dev/null 2>&1 || true
            rm -rf "${venv_dir}"
            python3 -m venv "${venv_dir}" || { echo -e "${RED}[✖] Failed to create virtualenv.${NC}"; exit 1; }
        fi
    fi
    "${venv_dir}/bin/pip" install --quiet --upgrade pip
    "${venv_dir}/bin/pip" install --quiet -r "${INSTALL_DIR}/requirements.txt"
    echo -e "${GREEN}[✔]${NC} Python environment ready."
}

prompt_panel_port_upfront() {
    if [[ "${BF_NON_INTERACTIVE:-0}" == "1" ]] || ! has_tty; then
        CHOSEN_PORT="${BF_PANEL_PORT:-${DEFAULT_PORT}}"
        return 0
    fi
    echo ""
    local input_port=""
    while true; do
        read_tty "Web Panel Port [default: ${DEFAULT_PORT}]: " input_port
        input_port="${input_port:-${DEFAULT_PORT}}"
        if [[ "${input_port}" =~ ^[0-9]+$ ]] && (( input_port >= 1024 && input_port <= 65535 )); then
            CHOSEN_PORT="${input_port}"
            return 0
        fi
        echo -e "${RED}[✖] Enter a port between 1024 and 65535.${NC}"
    done
}

configure_port() {
    local py="${INSTALL_DIR}/.venv/bin/python"
    if [[ -n "${CHOSEN_PORT:-}" ]]; then
        PANEL_PORT="${CHOSEN_PORT}"
        (cd "${INSTALL_DIR}" && "${py}" -m app.cli_helper set-port "${PANEL_PORT}")
        return 0
    fi
    PANEL_PORT="$(cd "${INSTALL_DIR}" && "${py}" -m app.cli_helper get-port 2>/dev/null || echo "${DEFAULT_PORT}")"
}

configure_systemd() {
    echo -e "${CYAN}[*]${NC} Configuring ${SERVICE_NAME}.service on port ${PANEL_PORT}..."
    local py="${INSTALL_DIR}/.venv/bin/python"
    local ssl_flags=""
    if [[ -x "${py}" ]]; then
        local ssl_raw ssl_en ssl_dom ssl_cert ssl_key
        ssl_raw="$(cd "${INSTALL_DIR}" && "${py}" -m app.cli_helper get-ssl 2>/dev/null || echo '0|||')"
        IFS='|' read -r ssl_en ssl_dom ssl_cert ssl_key <<< "${ssl_raw}"
        if [[ "${ssl_en}" == "1" && -f "${ssl_cert}" && -f "${ssl_key}" ]]; then
            ssl_flags=" --certfile ${ssl_cert} --keyfile ${ssl_key}"
        fi
    fi

    cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=BlueFalcon UI (b-ui) — Unified Server & VPN Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
Environment="BF_PANEL_PORT=${PANEL_PORT}"
Environment="BF_MODULES_ROOT=${INSTALL_DIR}/engines"
Environment="BF_BIN_DIR=/usr/local/bin"
Environment="BF_PANEL_SERVICE=${SERVICE_NAME}"
ExecStart=${INSTALL_DIR}/.venv/bin/gunicorn --workers 1 --threads 8 --timeout 120 --graceful-timeout 5 --bind 0.0.0.0:${PANEL_PORT}${ssl_flags} wsgi:app
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

    if command -v ufw >/dev/null 2>&1; then
        ufw allow "${PANEL_PORT}/tcp" >/dev/null 2>&1 || true
    fi

    systemctl daemon-reload
    systemctl enable "${SERVICE_NAME}" >/dev/null 2>&1 || true

    if [[ "${BF_FROM_PANEL:-0}" == "1" ]]; then
        echo -e "${GREEN}[✔]${NC} Updated ${SERVICE_NAME} — Web Panel will reload automatically."
        return 0
    fi

    systemctl restart "${SERVICE_NAME}"
    sleep 1.5
    if ! systemctl is-active --quiet "${SERVICE_NAME}"; then
        echo -e "${RED}[✖] ${SERVICE_NAME} failed to start. Recent logs:${NC}"
        journalctl -u "${SERVICE_NAME}" -n 20 --no-pager || true
        exit 1
    fi
    echo -e "${GREEN}[✔]${NC} Service ${SERVICE_NAME} is running."
}

configure_shortcuts() {
    chmod +x "${INSTALL_DIR}/install.sh" "${INSTALL_DIR}/cli.sh" "${INSTALL_DIR}/uninstall.sh" "${INSTALL_DIR}/app/ssl_setup.sh"
    chmod +x "${INSTALL_DIR}"/engines/*/install.sh "${INSTALL_DIR}"/engines/*/uninstall.sh 2>/dev/null || true
    ln -sf "${INSTALL_DIR}/cli.sh" "${BIN_BUI}"
    rm -f /usr/local/bin/bf /usr/local/bin/bf-panel
}

migrate_openvpn_userpass_auth() {
    local ovpn_conf="/etc/openvpn/server/server.conf"
    local ovpn_dir="${INSTALL_DIR}/engines/openvpn"
    [[ -f "${ovpn_conf}" ]] || return 0

    mkdir -p /etc/openvpn/server/auth
    cat > /etc/openvpn/server/auth/verify.sh <<'EOF_OVPN_V'
#!/usr/bin/env bash
user="$(head -n 1 "$1")"
pass="$(tail -n 1 "$1")"
[[ -z "${user}" || -z "${pass}" ]] && exit 1
line="$(awk -F':' -v u="${user}" -v p="${pass}" 'tolower($1)==tolower(u) && $2==p {print; exit}' /etc/openvpn/server/auth/users.db 2>/dev/null)"
if [[ -n "${line}" ]]; then
    db_user="$(printf '%s' "${line}" | cut -d':' -f1)"
    status="$(printf '%s' "${line}" | cut -d':' -f4)"
    if [[ "${status}" == "active" ]]; then
        max_conn=0
        if [[ -f /etc/openvpn/server/auth/max_conn ]]; then
            max_conn="$(tr -cd '0-9' < /etc/openvpn/server/auth/max_conn)"
            max_conn="${max_conn:-0}"
        fi
        if (( max_conn >= 2 )) && [[ -f /var/log/openvpn/status.log ]]; then
            active_cnt="$(awk -F',' -v u="${db_user}" '$1=="CLIENT_LIST" && tolower($2)==tolower(u) {c++} END {print c+0}' /var/log/openvpn/status.log 2>/dev/null || echo 0)"
            if (( active_cnt >= max_conn )); then
                exit 1
            fi
        fi
        exit 0
    fi
fi
exit 1
EOF_OVPN_V
    chmod +x /etc/openvpn/server/auth/verify.sh
    rm -f /etc/openvpn/server/auth/connect.sh

    local need_restart=0
    if grep -qE '^\s*client-connect\s+/etc/openvpn/server/auth/connect\.sh' "${ovpn_conf}" 2>/dev/null; then
        sed -i -E 's|^\s*client-connect\s+/etc/openvpn/server/auth/connect\.sh.*|auth-user-pass-verify /etc/openvpn/server/auth/verify.sh via-file|' "${ovpn_conf}"
        need_restart=1
    elif ! grep -qE '^\s*auth-user-pass-verify\s+/etc/openvpn/server/auth/verify\.sh' "${ovpn_conf}" 2>/dev/null; then
        echo "auth-user-pass-verify /etc/openvpn/server/auth/verify.sh via-file" >> "${ovpn_conf}"
        need_restart=1
    fi

    if ! grep -qE '^\s*username-as-common-name\b' "${ovpn_conf}" 2>/dev/null; then
        echo "username-as-common-name" >> "${ovpn_conf}"
        need_restart=1
    fi

    if [[ -x "${ovpn_dir}/easy-rsa/easyrsa" && ! -f "${ovpn_dir}/easy-rsa/pki/issued/bui-client.crt" ]]; then
        (cd "${ovpn_dir}/easy-rsa" && ./easyrsa --batch build-client-full bui-client nopass >/dev/null 2>&1) || true
    fi

    if [[ -d "${ovpn_dir}" && -f "${ovpn_dir}/data/openvpn.db" ]]; then
        (cd "${ovpn_dir}" && python3 -m core.db sync-auth >/dev/null 2>&1) || true
        if [[ -x "${ovpn_dir}/core/client_ops.sh" && -x "${ovpn_dir}/easy-rsa/easyrsa" ]]; then
            local existing_user existing_pass
            while IFS=$'\t' read -r existing_user existing_pass; do
                [[ -z "${existing_user}" || -z "${existing_pass}" ]] && continue
                bash "${ovpn_dir}/core/client_ops.sh" build_client "${existing_user}" "${existing_pass}" >/dev/null 2>&1 || true
            done < <(cd "${ovpn_dir}" && python3 -m core.db list-rebuild 2>/dev/null || true)
        fi
    fi

    if [[ "${need_restart}" -eq 1 ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet openvpn-server@server 2>/dev/null; then
        systemctl restart openvpn-server@server >/dev/null 2>&1 || true
    fi
}

sync_xray_config_on_upgrade() {
    local xray_dir="${INSTALL_DIR}/engines/xray"
    local xray_conf="/etc/xray/config.json"
    [[ -f "${xray_dir}/data/xray.db" && -x /usr/local/bin/xray ]] || return 0
    (cd "${xray_dir}" && python3 -m core.db repair-keys >/dev/null 2>&1) || true
    (cd "${xray_dir}" && python3 -m core.db render-config "${xray_conf}" >/dev/null 2>&1) || true
    if XRAY_LOCATION_ASSET=/usr/local/share/xray /usr/local/bin/xray run -test -c "${xray_conf}" >/dev/null 2>&1; then
        if command -v systemctl >/dev/null 2>&1 && systemctl is-enabled --quiet b-ui-xray 2>/dev/null; then
            systemctl restart b-ui-xray >/dev/null 2>&1 || true
        fi
    fi
}

configure_subserver() {
    [[ "${BF_SUBSERVER_MODE:-0}" == "1" ]] || return 0
    local py="${INSTALL_DIR}/.venv/bin/python"
    [[ -x "${py}" ]] || py="python3"
    echo -e "${CYAN}[*]${NC} Linking BlueFalcon UI Sub-Server (full panel mode)..."
    "${py}" - <<'PY_SUB'
import os, sqlite3, sys
from pathlib import Path
sys.path.insert(0, "/opt/b-ui")
from app.db import create_or_update_admin, get_raw_setting, has_any_user, init_db, set_setting

db_path = Path("/opt/b-ui/data/panel.db")
req_port = int(os.environ.get("BF_PANEL_PORT") or 2020)
already_had_db = db_path.is_file()
init_db(db_path, default_port=req_port, default_panel_urls=True)

already_setup = already_had_db and has_any_user(db_path)
if already_setup:
    # Existing b-ui panel: preserve admin credentials, port, secret URL, users, inbounds & configs!
    actual_port = get_raw_setting(db_path, "panel_port", str(req_port)).strip() or str(req_port)
    print(f"BF_EXISTING_PANEL=1")
    print(f"BF_ACTUAL_PORT={actual_port}")
else:
    # Fresh VPS: initialize full normal b-ui admin account & settings
    set_setting(db_path, "subserver_mode", "1")
    set_setting(db_path, "panel_port", str(req_port))
    adm_user = (os.environ.get("BF_PANEL_ADMIN_USER") or "admin").strip() or "admin"
    adm_pass = (os.environ.get("BF_PANEL_ADMIN_PASS") or "").strip()
    if adm_pass:
        create_or_update_admin(db_path, adm_user, adm_pass)
    sname = (os.environ.get("BF_SERVER_NAME") or "").strip()
    if sname:
        set_setting(db_path, "server_name", sname)
    print(f"BF_EXISTING_PANEL=0")
    print(f"BF_ACTUAL_PORT={req_port}")

tok = (os.environ.get("BF_CLUSTER_TOKEN") or "").strip()
if tok:
    set_setting(db_path, "cluster_token", tok)

# Seamlessly migrate existing legacy b-ui-xray-agent inbounds into full b-ui Xray engine if present
legacy_db = Path("/opt/b-ui-xray-agent/agent.db")
if legacy_db.is_file():
    try:
        from engines.xray.core.db import init_db as init_x, get_connection as xconn
        xdb = Path("/opt/b-ui/engines/xray/data/xray.db")
        init_x(xdb)
        lcon = sqlite3.connect(str(legacy_db))
        lcon.row_factory = sqlite3.Row
        linbs = [dict(r) for r in lcon.execute("SELECT * FROM inbounds").fetchall()]
        lcon.close()
        if linbs:
            xc = xconn(xdb)
            existing_ports = {r[0] for r in xc.execute("SELECT port FROM inbounds").fetchall()}
            for inb in linbs:
                if int(inb.get("port") or 0) in existing_ports:
                    continue
                xc.execute(
                    """
                    INSERT INTO inbounds (
                        remark, enabled, port, transport, xhttp_mode, xhttp_path, security, flow,
                        dest, snis, utls, public_key, private_key, short_id, spider_x,
                        mldsa65_enabled, mldsa65_seed, mldsa65_verify, vless_enc_mode,
                        vless_decryption, vless_encryption, tls_cert_path, tls_key_path,
                        sniffing, sort_order, exclude_sub, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        inb.get("remark", "Reality"), inb.get("enabled", 1), inb.get("port"),
                        inb.get("transport", "raw"), inb.get("xhttp_mode", "auto"), inb.get("xhttp_path", "/api"),
                        inb.get("security", "reality"), inb.get("flow", "xtls-rprx-vision"),
                        inb.get("dest", "www.microsoft.com:443"), inb.get("snis", "www.microsoft.com"),
                        inb.get("utls", "chrome"), inb.get("public_key", ""), inb.get("private_key", ""),
                        inb.get("short_id", ""), inb.get("spider_x", "/"), inb.get("mldsa65_enabled", 0),
                        inb.get("mldsa65_seed", ""), inb.get("mldsa65_verify", ""),
                        inb.get("vless_enc_mode", "none"), inb.get("vless_decryption", "none"),
                        inb.get("vless_encryption", "none"), inb.get("tls_cert_path", ""),
                        inb.get("tls_key_path", ""), inb.get("sniffing", 1), inb.get("sort_order", 1),
                        inb.get("exclude_sub", 0), inb.get("created_at", 0),
                    ),
                )
            xc.execute("UPDATE settings SET is_installed = 1 WHERE id = 1")
            xc.commit()
            xc.close()
            Path("/opt/b-ui/engines/xray/data/.installed").write_text("", encoding="utf-8")
    except Exception as exc:
        print(f"[!] Legacy agent migration warning: {exc}")
PY_SUB
    if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files | grep -q "b-ui-xray-agent"; then
        systemctl disable --now b-ui-xray-agent >/dev/null 2>&1 || true
    fi
}

main() {
    local local_ver latest_ver
    local_ver="$(get_local_version)"
    latest_ver="$(fetch_latest_version)"

    if [[ -d "${INSTALL_DIR}/.git" && -x "${INSTALL_DIR}/cli.sh" ]]; then
        IS_UPGRADE=1
    fi

    if [[ "${BF_NON_INTERACTIVE:-0}" != "1" ]] && has_tty; then
        clear
        echo -e "${BOLD_BLUE}==================================================${NC}"
        echo -e "${BOLD_BLUE}          🦅 BlueFalcon UI (b-ui ${latest_ver})          ${NC}"
        echo -e "${BOLD_BLUE}==================================================${NC}"
        echo ""
        echo -e "  Unified Web Panel + Built-in VPN Engines"
        echo -e "  Path : ${INSTALL_DIR}  |  CLI : ${CYAN}b-ui${NC}"

        if [[ "${IS_UPGRADE}" -eq 1 && "${local_ver}" == "${latest_ver}" ]]; then
            echo -e "\n${GREEN}[✔]${NC} Already on latest version (${local_ver}). Launching CLI..."
            sleep 1
            exec "${BIN_BUI}" </dev/tty
        elif [[ "${IS_UPGRADE}" -eq 1 ]]; then
            echo -e "\n  Installed : ${local_ver:-unknown}  ->  Latest : ${GREEN}${latest_ver}${NC}"
            local ans=""
            read_tty "Update BlueFalcon UI now? [Y/n]: " ans
            case "${ans}" in
                [Nn]|[Nn][Oo]) exec "${BIN_BUI}" </dev/tty ;;
            esac
        else
            prompt_panel_port_upfront
        fi
    else
        [[ "${IS_UPGRADE}" -eq 0 ]] && CHOSEN_PORT="${BF_PANEL_PORT:-${DEFAULT_PORT}}"
    fi

    echo ""
    check_os
    install_system_deps
    sync_repo
    migrate_legacy_suite
    migrate_openvpn_userpass_auth
    sync_xray_config_on_upgrade
    setup_venv
    configure_port
    configure_subserver
    configure_systemd
    configure_shortcuts

    local final_ver panel_url
    final_ver="$(get_local_version)"
    panel_url="$("${BIN_BUI}" url 2>/dev/null || true)"
    echo ""
    echo -e "${GREEN}[✔]${NC} BlueFalcon UI (${final_ver:-${latest_ver}}) is running!"
    echo -e "    Admin URL : ${BOLD}${CYAN}${panel_url:-http://YOUR_IP:${PANEL_PORT}/admin}${NC}"
    echo -e "    CLI Menu  : ${CYAN}b-ui${NC}"
    if [[ "${IS_UPGRADE}" -eq 0 ]]; then
        echo -e "    Open the Admin URL in your browser to finish setup."
    fi

    if [[ "${BF_NON_INTERACTIVE:-0}" != "1" && "${BF_NO_LAUNCH:-0}" != "1" && "${BF_FROM_PANEL:-0}" != "1" ]] && has_tty; then
        sleep 1
        exec "${BIN_BUI}" </dev/tty
    fi
}

main "$@"
