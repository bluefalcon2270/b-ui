#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon Server Essentials — Shared Core Engine
# Version: v1.19
# Invoked by both cli.sh (bf-essentials) and panel_plugin/routes.py.
# ==============================================================================

set -uo pipefail

readonly SSH_CONFIG="/etc/ssh/sshd_config"
readonly AUTH_KEYS_FILE="/root/.ssh/authorized_keys"
readonly BBR_SYSCTL_FILE="/etc/sysctl.d/99-bluefalcon-bbr.conf"
readonly F2B_JAIL_FILE="/etc/fail2ban/jail.d/bluefalcon-sshd.local"
readonly SWAP_FILE="/swapfile"

readonly -a ESSENTIAL_PACKAGES=(
    curl wget git htop btop unzip zip nano net-tools tmux screen
    socat cron ufw iptables nftables qrencode dnsutils
    mtr-tiny iperf3 vnstat jq ncdu
)

# --- Colors ---
readonly GREEN='\033[0;32m'
readonly RED='\033[0;31m'
readonly YELLOW='\033[1;33m'
readonly BOLD_BLUE='\033[1;34m'
readonly CYAN='\033[0;36m'
readonly BOLD='\033[1m'
readonly NC='\033[0m'

# ==============================================================================
# --- Status Helpers ---
# ==============================================================================
is_pkg_installed() {
    local pkg="$1"
    dpkg-query -W -f='${Status}' "${pkg}" 2>/dev/null | grep -q "ok installed"
}

is_docker_installed() {
    command -v docker >/dev/null 2>&1 && is_pkg_installed "docker-compose-plugin"
}

get_ssh_value() {
    local key="$1"
    local default_val="$2"
    local val=""
    if command -v sshd >/dev/null 2>&1; then
        val="$(sshd -T 2>/dev/null | grep -i "^${key} " | head -n 1 | awk '{print $2}')"
    fi
    echo "${val:-${default_val}}"
}

get_bbr_status() {
    local cc=""
    cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)"
    if [[ "${cc}" == "bbr" ]]; then
        echo "enabled"
    else
        echo "${cc:-disabled}"
    fi
}

get_fail2ban_status() {
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet fail2ban 2>/dev/null; then
        echo "active"
    elif is_pkg_installed "fail2ban"; then
        echo "inactive"
    else
        echo "not_installed"
    fi
}

get_ufw_status() {
    if ! command -v ufw >/dev/null 2>&1; then
        echo "not_installed"
        return
    fi
    if ufw status 2>/dev/null | head -n 1 | grep -qi "active"; then
        echo "active"
    else
        echo "inactive"
    fi
}

get_swap_status() {
    if command -v swapon >/dev/null 2>&1; then
        local total
        total="$(free -h 2>/dev/null | awk '/^Swap:/ {print $2}')"
        if [[ -n "${total}" && "${total}" != "0B" ]]; then
            echo "${total}"
            return
        fi
    fi
    echo "none"
}

# ==============================================================================
# --- System Update & Packages ---
# ==============================================================================
action_update_system() {
    echo -e "${BOLD_BLUE}=== Updating System Repositories ===${NC}"
    export DEBIAN_FRONTEND=noninteractive
    dpkg --configure -a || true
    apt-get update -y

    echo ""
    echo -e "${BOLD_BLUE}=== Upgrading Installed Packages ===${NC}"
    apt-get upgrade -y --with-new-pkgs -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold"

    echo ""
    echo -e "${GREEN}[✔] System update and upgrade completed!${NC}"
}

action_install_docker() {
    echo -e "${CYAN}[*]${NC} Installing Docker Engine & Docker Compose plugin..."
    export DEBIAN_FRONTEND=noninteractive
    # shellcheck disable=SC1091
    . /etc/os-release
    apt-get update -y
    apt-get install -y ca-certificates curl gnupg lsb-release
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL "https://download.docker.com/linux/${ID}/gpg" -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${ID} ${VERSION_CODENAME} stable" > /etc/apt/sources.list.d/docker.list
    apt-get update -y
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    systemctl enable --now docker 2>/dev/null || true
    echo -e "${GREEN}[✔]${NC} Docker Engine & Compose installed."
}

action_install_selected() {
    echo -e "${BOLD_BLUE}=== Applying Selected System & Package Tasks ===${NC}"
    export DEBIAN_FRONTEND=noninteractive
    dpkg --configure -a || true

    local want_update=0
    local want_upgrade=0
    local want_clean=0
    local want_docker=0
    local to_install=()
    local raw_pkg allowed ok
    for raw_pkg in "$@"; do
        if [[ "${raw_pkg}" == "sys_update" ]]; then
            want_update=1
            continue
        fi
        if [[ "${raw_pkg}" == "sys_upgrade" ]]; then
            want_upgrade=1
            continue
        fi
        if [[ "${raw_pkg}" == "sys_clean" ]]; then
            want_clean=1
            continue
        fi
        if [[ "${raw_pkg}" == "docker" ]]; then
            want_docker=1
            continue
        fi
        ok=0
        for allowed in "${ESSENTIAL_PACKAGES[@]}"; do
            if [[ "${raw_pkg}" == "${allowed}" ]]; then
                ok=1
                break
            fi
        done
        if (( ok == 1 )); then
            if is_pkg_installed "${raw_pkg}"; then
                echo -e "  ${GREEN}[✔]${NC} ${raw_pkg} (already installed)"
            else
                to_install+=("${raw_pkg}")
            fi
        else
            echo -e "  ${YELLOW}[!] Skipping unknown package: ${raw_pkg}${NC}"
        fi
    done

    local did_apt_update=0
    if (( want_update == 1 )); then
        echo ""
        echo -e "${BOLD_BLUE}=== Updating Package Lists ===${NC}"
        apt-get update -y
        did_apt_update=1
    fi

    if (( want_upgrade == 1 )); then
        echo ""
        echo -e "${BOLD_BLUE}=== Upgrading System Packages ===${NC}"
        apt-get upgrade -y --with-new-pkgs -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold"
    fi

    if (( ${#to_install[@]} > 0 )); then
        echo ""
        echo -e "${CYAN}[*]${NC} Installing: ${to_install[*]}"
        if (( did_apt_update == 0 )); then
            apt-get install -y "${to_install[@]}" || { apt-get update -y && apt-get install -y "${to_install[@]}"; }
        else
            apt-get install -y "${to_install[@]}"
        fi
    fi

    if (( want_docker == 1 )); then
        echo ""
        if is_docker_installed; then
            echo -e "  ${GREEN}[✔]${NC} Docker Engine & Compose (already installed)"
        else
            action_install_docker
        fi
    fi

    if (( want_clean == 1 )); then
        echo ""
        echo -e "${BOLD_BLUE}=== Cleaning Unused Packages & Cache ===${NC}"
        apt-get autoremove -y --purge
        apt-get autoclean -y
        echo -e "${GREEN}[✔]${NC} Unused packages and apt cache cleaned."
    fi

    echo ""
    echo -e "${GREEN}[✔] Selected tasks finished!${NC}"
}

action_install_packages() {
    echo -e "${BOLD_BLUE}=== Installing Missing Essential Packages ===${NC}"
    export DEBIAN_FRONTEND=noninteractive
    dpkg --configure -a || true

    local missing=()
    local pkg
    for pkg in "${ESSENTIAL_PACKAGES[@]}"; do
        if is_pkg_installed "${pkg}"; then
            echo -e "  ${GREEN}[✔]${NC} ${pkg} (already installed)"
        else
            missing+=("${pkg}")
        fi
    done

    if (( ${#missing[@]} > 0 )); then
        echo ""
        echo -e "${CYAN}[*]${NC} Installing: ${missing[*]}"
        apt-get update -y
        apt-get install -y "${missing[@]}"
    else
        echo -e "${GREEN}[✔]${NC} All core utility packages are already installed."
    fi

    echo ""
    if is_docker_installed; then
        echo -e "  ${GREEN}[✔]${NC} Docker Engine & Compose (already installed)"
    else
        action_install_docker
    fi

    echo ""
    echo -e "${GREEN}[✔] Essential packages installation finished!${NC}"
}

# ==============================================================================
# --- SSH Configuration (Anti-Lockout) ---
# ==============================================================================
_set_sshd_kv() {
    local file="$1" key="$2" value="$3"
    touch "${file}"
    if grep -iqE "^#?\s*${key}\s+" "${file}"; then
        sed -i -E "s|^#?\s*${key}\s+.*|${key} ${value}|I" "${file}"
    else
        printf '%s %s\n' "${key}" "${value}" >> "${file}"
    fi
}

_update_ssh_directive() {
    local key="$1"
    local value="$2"
    local dropin_dir="/etc/ssh/sshd_config.d"
    local dropin_file="${dropin_dir}/00-bluefalcon.conf"
    local had_dropin=0

    if [[ ! -f "${SSH_CONFIG}" ]]; then
        echo -e "${RED}[✖] ${SSH_CONFIG} not found.${NC}"
        return 1
    fi

    cp "${SSH_CONFIG}" "${SSH_CONFIG}.bak"
    if [[ -d "${dropin_dir}" ]]; then
        if [[ -f "${dropin_file}" ]]; then
            cp "${dropin_file}" "${dropin_file}.bak"
            had_dropin=1
        fi
        # OpenSSH uses first-match-wins; 00-bluefalcon.conf overrides 50-cloud-init.conf / 60-cloudimg-settings.conf
        _set_sshd_kv "${dropin_file}" "${key}" "${value}"
        if [[ "${key}" == "PasswordAuthentication" && "${value,,}" == "no" ]]; then
            _set_sshd_kv "${dropin_file}" "KbdInteractiveAuthentication" "no"
        fi
    fi

    _set_sshd_kv "${SSH_CONFIG}" "${key}" "${value}"
    if [[ "${key}" == "PasswordAuthentication" && "${value,,}" == "no" ]]; then
        _set_sshd_kv "${SSH_CONFIG}" "KbdInteractiveAuthentication" "no"
    fi

    if sshd -t; then
        systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
        rm -f "${dropin_file}.bak" 2>/dev/null || true
        echo -e "${GREEN}[✔]${NC} SSH updated: ${BOLD}${key} ${value}${NC}"
        return 0
    else
        echo -e "${RED}[✖] Invalid SSH configuration detected. Restoring backup...${NC}"
        mv "${SSH_CONFIG}.bak" "${SSH_CONFIG}"
        if [[ -d "${dropin_dir}" ]]; then
            if [[ "${had_dropin}" -eq 1 && -f "${dropin_file}.bak" ]]; then
                mv "${dropin_file}.bak" "${dropin_file}"
            else
                rm -f "${dropin_file}" "${dropin_file}.bak" 2>/dev/null || true
            fi
        fi
        return 1
    fi
}

check_tcp_port_conflict() {
    local port="$1"
    local cur_ssh
    cur_ssh="$(get_ssh_value "port" "22")"
    [[ "${port}" == "${cur_ssh}" ]] && return 0

    local panel_dir=""
    if [[ -x "/opt/b-ui/.venv/bin/python" ]]; then
        panel_dir="/opt/b-ui"
    elif [[ -x "/opt/b-ui/.venv/bin/python" ]]; then
        panel_dir="/opt/b-ui"
    fi
    if [[ -n "${panel_dir}" ]]; then
        local panel_port
        panel_port="$(cd "${panel_dir}" && "${panel_dir}/.venv/bin/python" -m app.cli_helper get-port 2>/dev/null || true)"
        if [[ "${panel_port}" == "${port}" ]]; then
            echo -e "${RED}[✖] Port ${port}/tcp is already in use by BlueFalcon Web Panel.${NC}"
            return 1
        fi
    fi

    if [[ -f "/opt/b-ui/engines/openvpn/data/openvpn.db" ]] && command -v python3 >/dev/null 2>&1; then
        local ovpn_match
        ovpn_match="$(cd /opt/b-ui/engines/openvpn && python3 -c "from core.db import get_settings; s=get_settings(); print('1' if s.get('is_installed')==1 and str(s.get('protocol','')).lower()=='tcp' and str(s.get('port',''))=='${port}' else '0')" 2>/dev/null || echo '0')"
        if [[ "${ovpn_match}" == "1" ]]; then
            echo -e "${RED}[✖] Port ${port}/tcp is already in use by BlueFalcon OpenVPN Server.${NC}"
            return 1
        fi
    fi

    if [[ -f "/etc/x-ui/x-ui.db" ]] && command -v python3 >/dev/null 2>&1; then
        local xui_match
        xui_match="$(python3 -c "import sqlite3,sys; c=sqlite3.connect('/etc/x-ui/x-ui.db'); p=c.execute(\"SELECT value FROM settings WHERE key='webPort'\").fetchone(); i=c.execute('SELECT remark FROM inbounds WHERE enable=1 AND port=?',(int(sys.argv[1]),)).fetchone(); print('1' if ((p and str(p[0])==sys.argv[1]) or i) else '0')" "${port}" 2>/dev/null || echo '0')"
        if [[ "${xui_match}" == "1" ]]; then
            echo -e "${RED}[✖] Port ${port}/tcp is already in use by 3X-UI (Xray Server).${NC}"
            return 1
        fi
    fi

    if command -v ss >/dev/null 2>&1; then
        if ss -tlnH 2>/dev/null | awk '{print $4}' | grep -qE ":${port}$"; then
            echo -e "${RED}[✖] Port ${port}/tcp is already in use by another running service.${NC}"
            return 1
        fi
    fi
    return 0
}

action_ssh_set_port() {
    local new_port="${1:-}"
    if [[ ! "${new_port}" =~ ^[0-9]+$ ]] || (( new_port < 1 || new_port > 65535 )); then
        echo -e "${RED}[✖] Invalid SSH port: ${new_port} (must be 1-65535).${NC}"
        return 1
    fi

    check_tcp_port_conflict "${new_port}" || return 1

    # Anti-lockout: open the new SSH port in UFW BEFORE restarting sshd
    if command -v ufw >/dev/null 2>&1; then
        ufw allow "${new_port}/tcp" >/dev/null 2>&1 || true
        echo -e "${CYAN}[*]${NC} Allowed ${new_port}/tcp in UFW (anti-lockout)."
    fi

    _update_ssh_directive "Port" "${new_port}"
}

action_ssh_set_access() {
    local new_port="${1:-}"
    local new_user="${2:-root}"

    if [[ ! "${new_port}" =~ ^[0-9]+$ ]] || (( new_port < 1 || new_port > 65535 )); then
        echo -e "${RED}[✖] Invalid SSH port: ${new_port} (must be 1-65535).${NC}"
        return 1
    fi
    if [[ ! "${new_user}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
        echo -e "${RED}[✖] Invalid Linux username: ${new_user}.${NC}"
        return 1
    fi

    # Ensure target Linux user exists (for non-root usernames) and sync root's SSH keys safely
    if [[ "${new_user}" != "root" ]]; then
        if ! id -u "${new_user}" >/dev/null 2>&1; then
            echo -e "${CYAN}[*]${NC} Creating Linux sudo user '${new_user}'..."
            useradd -m -s /bin/bash "${new_user}"
            usermod -aG sudo "${new_user}" 2>/dev/null || true
            echo -e "${GREEN}[✔]${NC} User '${new_user}' created and added to sudo group."
        else
            echo -e "${GREEN}[✔]${NC} Linux user '${new_user}' already exists."
        fi
        local user_home
        user_home="$(getent passwd "${new_user}" | cut -d: -f6)"
        if [[ -n "${user_home}" && -f "${AUTH_KEYS_FILE}" && ! -s "${user_home}/.ssh/authorized_keys" ]]; then
            mkdir -p "${user_home}/.ssh"
            cp "${AUTH_KEYS_FILE}" "${user_home}/.ssh/authorized_keys"
            chown -R "${new_user}:${new_user}" "${user_home}/.ssh"
            chmod 700 "${user_home}/.ssh"
            chmod 600 "${user_home}/.ssh/authorized_keys"
            echo -e "${CYAN}[*]${NC} Copied authorized SSH keys to ${user_home}/.ssh/authorized_keys (anti-lockout)."
        fi
    fi

    mkdir -p /opt/b-ui/engines/essentials/data
    printf '%s\n' "${new_user}" > /opt/b-ui/engines/essentials/data/ssh_user
    echo -e "${GREEN}[✔]${NC} Active SSH username set to ${BOLD}${new_user}${NC}."

    local cur_port
    cur_port="$(get_ssh_value "port" "22")"
    if [[ "${new_port}" != "${cur_port}" ]]; then
        action_ssh_set_port "${new_port}"
    else
        echo -e "${GREEN}[✔]${NC} SSH port remains ${BOLD}${new_port}${NC}."
    fi
}

action_ssh_toggle() {
    local key="${1:-}"
    local value="${2:-}"
    case "${key}" in
        PasswordAuthentication|PubkeyAuthentication) ;;
        *)
            echo -e "${RED}[✖] Unsupported SSH key: ${key}${NC}"
            return 1
            ;;
    esac
    case "${value,,}" in
        yes|no) ;;
        *)
            echo -e "${RED}[✖] Value must be 'yes' or 'no'.${NC}"
            return 1
            ;;
    esac
    # Anti-lockout guard: never allow disabling the last active SSH login method
    if [[ "${key}" == "PasswordAuthentication" && "${value,,}" == "no" ]]; then
        local pk_auth key_count
        pk_auth="$(get_ssh_value "pubkeyauthentication" "yes")"
        key_count=0
        if [[ -f "${AUTH_KEYS_FILE}" ]]; then
            key_count="$(grep -cE '^(ssh-|ecdsa-|sk-)' "${AUTH_KEYS_FILE}" 2>/dev/null || echo 0)"
        fi
        if [[ "${pk_auth,,}" == "no" ]]; then
            echo -e "${RED}[✖] Anti-lockout: Enable SSH Key Login before disabling Password Login.${NC}"
            return 1
        fi
        if (( key_count < 1 )); then
            echo -e "${RED}[✖] Anti-lockout: Add at least one SSH public key before disabling Password Login.${NC}"
            return 1
        fi
    elif [[ "${key}" == "PubkeyAuthentication" && "${value,,}" == "no" ]]; then
        local pw_auth
        pw_auth="$(get_ssh_value "passwordauthentication" "yes")"
        if [[ "${pw_auth,,}" == "no" ]]; then
            echo -e "${RED}[✖] Anti-lockout: Enable Password Login before disabling SSH Key Login.${NC}"
            return 1
        fi
    fi
    _update_ssh_directive "${key}" "${value,,}"
}

action_add_ssh_key() {
    local raw_key="${1:-}"
    raw_key="$(printf '%s' "${raw_key}" | tr -d '\r\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    if [[ ! "${raw_key}" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:space:]]+[A-Za-z0-9+/=]+([[:space:]].*)?$ ]]; then
        echo -e "${RED}[✖] Invalid SSH public key format. Must start with ssh-ed25519, ssh-rsa, or ecdsa-sha2-*.${NC}"
        return 1
    fi
    mkdir -p "$(dirname "${AUTH_KEYS_FILE}")"
    chmod 700 "$(dirname "${AUTH_KEYS_FILE}")"
    touch "${AUTH_KEYS_FILE}"
    chmod 600 "${AUTH_KEYS_FILE}"
    if grep -Fxq "${raw_key}" "${AUTH_KEYS_FILE}" 2>/dev/null; then
        echo -e "${YELLOW}[!] This SSH public key is already authorized.${NC}"
        return 1
    fi
    printf '%s\n' "${raw_key}" >> "${AUTH_KEYS_FILE}"
    echo -e "${GREEN}[✔]${NC} SSH public key added to ${AUTH_KEYS_FILE}."
}

action_delete_ssh_key() {
    local idx="${1:-}"
    if [[ ! "${idx}" =~ ^[0-9]+$ ]] || (( idx < 1 )); then
        echo -e "${RED}[✖] Invalid key number.${NC}"
        return 1
    fi
    if [[ ! -f "${AUTH_KEYS_FILE}" ]]; then
        echo -e "${RED}[✖] No authorized_keys file found.${NC}"
        return 1
    fi
    local -a keys=()
    local line
    while IFS= read -r line; do
        [[ -z "${line// }" || "${line}" == \#* ]] && continue
        keys+=("${line}")
    done < "${AUTH_KEYS_FILE}"

    if (( idx > ${#keys[@]} )); then
        echo -e "${RED}[✖] Key #${idx} not found.${NC}"
        return 1
    fi
    local pw_auth
    pw_auth="$(get_ssh_value "passwordauthentication" "yes")"
    if [[ "${pw_auth,,}" == "no" && ${#keys[@]} -le 1 ]]; then
        echo -e "${RED}[✖] Cannot remove the last SSH key while Password Login is disabled (anti-lockout).${NC}"
        return 1
    fi

    local tmp_file
    tmp_file="$(mktemp)"
    local i
    for (( i = 0; i < ${#keys[@]}; i++ )); do
        if (( i + 1 != idx )); then
            printf '%s\n' "${keys[$i]}" >> "${tmp_file}"
        fi
    done
    mv "${tmp_file}" "${AUTH_KEYS_FILE}"
    chmod 600 "${AUTH_KEYS_FILE}"
    echo -e "${GREEN}[✔]${NC} SSH key #${idx} removed."
}

# ==============================================================================
# --- Hardening & Performance (BBR, Fail2Ban, UFW, Swap) ---
# ==============================================================================
action_enable_bbr() {
    echo -e "${CYAN}[*]${NC} Enabling Kernel BBR congestion control..."
    cat > "${BBR_SYSCTL_FILE}" <<'EOF'
# BlueFalcon Server Essentials — Kernel BBR Optimization
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
EOF
    sysctl --system >/dev/null 2>&1 || sysctl -p "${BBR_SYSCTL_FILE}"
    local active_cc
    active_cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo 'unknown')"
    if [[ "${active_cc}" == "bbr" ]]; then
        echo -e "${GREEN}[✔]${NC} Kernel BBR is active (${active_cc})."
    else
        echo -e "${YELLOW}[!] Applied sysctl config, current congestion control: ${active_cc}.${NC}"
    fi
}

action_disable_bbr() {
    echo -e "${CYAN}[*]${NC} Disabling Kernel BBR (reverting to cubic)..."
    rm -f "${BBR_SYSCTL_FILE}"
    sysctl -w net.ipv4.tcp_congestion_control=cubic >/dev/null 2>&1 || true
    sysctl --system >/dev/null 2>&1 || true
    local active_cc
    active_cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo 'cubic')"
    echo -e "${GREEN}[✔]${NC} Kernel congestion control set to ${active_cc}."
}

action_install_fail2ban() {
    local maxretry="${1:-5}"
    local bantime="${2:-1h}"
    echo -e "${CYAN}[*]${NC} Installing & configuring Fail2Ban for SSH protection..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y fail2ban

    local ssh_port
    ssh_port="$(get_ssh_value "port" "22")"
    mkdir -p /etc/fail2ban/jail.d
    cat > "${F2B_JAIL_FILE}" <<EOF
[sshd]
enabled = true
port = ${ssh_port}
backend = systemd
maxretry = ${maxretry}
bantime = ${bantime}
findtime = 10m
EOF
    systemctl enable --now fail2ban
    systemctl restart fail2ban
    echo -e "${GREEN}[✔]${NC} Fail2Ban enabled on SSH port ${ssh_port} (maxretry=${maxretry}, bantime=${bantime})."
}

action_config_fail2ban() {
    local maxretry="${1:-5}"
    local bantime="${2:-1h}"
    local ssh_port
    ssh_port="$(get_ssh_value "port" "22")"
    mkdir -p /etc/fail2ban/jail.d
    cat > "${F2B_JAIL_FILE}" <<EOF
[sshd]
enabled = true
port = ${ssh_port}
backend = systemd
maxretry = ${maxretry}
bantime = ${bantime}
findtime = 10m
EOF
    systemctl restart fail2ban 2>/dev/null || true
    echo -e "${GREEN}[✔]${NC} Fail2Ban settings updated (maxretry=${maxretry}, bantime=${bantime})."
}

action_toggle_fail2ban() {
    local mode="${1:-restart}"
    case "${mode}" in
        start)
            systemctl enable --now fail2ban
            echo -e "${GREEN}[✔]${NC} Fail2Ban started."
            ;;
        stop)
            systemctl stop fail2ban
            echo -e "${GREEN}[✔]${NC} Fail2Ban stopped."
            ;;
        restart)
            systemctl restart fail2ban
            echo -e "${GREEN}[✔]${NC} Fail2Ban restarted."
            ;;
        *)
            echo -e "${RED}[✖] Invalid Fail2Ban mode: ${mode}${NC}"
            return 1
            ;;
    esac
}

action_uninstall_fail2ban() {
    echo -e "${CYAN}[*]${NC} Removing Fail2Ban..."
    export DEBIAN_FRONTEND=noninteractive
    systemctl stop fail2ban 2>/dev/null || true
    systemctl disable fail2ban 2>/dev/null || true
    rm -f "${F2B_JAIL_FILE}"
    apt-get remove -y fail2ban || true
    echo -e "${GREEN}[✔]${NC} Fail2Ban removed."
}

action_enable_ufw() {
    echo -e "${CYAN}[*]${NC} Configuring UFW Firewall with anti-lockout rules..."
    export DEBIAN_FRONTEND=noninteractive
    if ! command -v ufw >/dev/null 2>&1; then
        apt-get update -y
        apt-get install -y ufw
    fi

    local ssh_port
    ssh_port="$(get_ssh_value "port" "22")"
    ufw default deny incoming
    ufw default allow outgoing
    ufw allow "${ssh_port}/tcp" comment "SSH (BlueFalcon anti-lockout)"
    echo -e "${GREEN}[✔]${NC} Allowed SSH port ${ssh_port}/tcp."

    # Also allow active BlueFalcon Web Panel port if installed
    local panel_dir=""
    if [[ -x "/opt/b-ui/.venv/bin/python" ]]; then
        panel_dir="/opt/b-ui"
    elif [[ -x "/opt/b-ui/.venv/bin/python" ]]; then
        panel_dir="/opt/b-ui"
    fi
    if [[ -n "${panel_dir}" ]]; then
        local panel_port
        panel_port="$(cd "${panel_dir}" && "${panel_dir}/.venv/bin/python" -m app.cli_helper get-port 2>/dev/null || true)"
        if [[ "${panel_port}" =~ ^[0-9]+$ ]]; then
            ufw allow "${panel_port}/tcp" comment "BlueFalcon Web Panel"
            echo -e "${GREEN}[✔]${NC} Allowed BlueFalcon Web Panel port ${panel_port}/tcp."
        fi
    fi

    # Also allow active BlueFalcon OpenVPN Server port if installed
    if [[ -f "/opt/b-ui/engines/openvpn/data/openvpn.db" ]] && command -v python3 >/dev/null 2>&1; then
        local ovpn_rule
        ovpn_rule="$(cd /opt/b-ui/engines/openvpn && python3 -c "from core.db import get_settings; s=get_settings(); print(f\"{s['port']}/{s['protocol']}\" if s.get('is_installed')==1 else '')" 2>/dev/null || true)"
        if [[ "${ovpn_rule}" =~ ^[0-9]+/(udp|tcp)$ ]]; then
            ufw allow "${ovpn_rule}" comment "BlueFalcon OpenVPN Server"
            echo -e "${GREEN}[✔]${NC} Allowed BlueFalcon OpenVPN port ${ovpn_rule}."
        fi
    fi

    # Also allow active BlueFalcon WireGuard Server port if installed
    if [[ -f "/opt/b-ui/engines/wireguard/data/wireguard.db" ]] && command -v python3 >/dev/null 2>&1; then
        local wg_port
        wg_port="$(cd /opt/b-ui/engines/wireguard && python3 -c "from core.db import get_settings; s=get_settings(); print(s['port'] if s.get('is_installed')==1 else '')" 2>/dev/null || true)"
        if [[ "${wg_port}" =~ ^[0-9]+$ ]]; then
            ufw allow "${wg_port}/udp" comment "BlueFalcon WireGuard Server"
            echo -e "${GREEN}[✔]${NC} Allowed BlueFalcon WireGuard port ${wg_port}/udp."
        fi
    fi

    # Also allow active BlueFalcon AmneziaWG Server port if installed
    if [[ -f "/opt/b-ui/engines/amneziawg/data/amneziawg.db" ]] && command -v python3 >/dev/null 2>&1; then
        local awg_port
        awg_port="$(cd /opt/b-ui/engines/amneziawg && python3 -c "from core.db import get_settings; s=get_settings(); print(s['port'] if s.get('is_installed')==1 else '')" 2>/dev/null || true)"
        if [[ "${awg_port}" =~ ^[0-9]+$ ]]; then
            ufw allow "${awg_port}/udp" comment "BlueFalcon AmneziaWG Server"
            echo -e "${GREEN}[✔]${NC} Allowed BlueFalcon AmneziaWG port ${awg_port}/udp."
        fi
    fi

    # Also allow active BlueFalcon Xray Server (3X-UI panel + active inbounds) if installed
    if [[ -f "/etc/x-ui/x-ui.db" ]] && command -v python3 >/dev/null 2>&1; then
        local xui_ports="" xrule=""
        if [[ -f "/opt/b-ui/engines/xray/core/xui_db.py" ]]; then
            xui_ports="$(cd /opt/b-ui/engines/xray && python3 -m core.xui_db ports 2>/dev/null || true)"
        else
            xui_ports="$(python3 -c "import sqlite3,json; c=sqlite3.connect('/etc/x-ui/x-ui.db'); p=c.execute(\"SELECT value FROM settings WHERE key='webPort'\").fetchone(); print(f'{p[0]}/tcp') if p and str(p[0]).isdigit() else None; [print(f'{r[1]}/udp' if str(r[0]).lower() in ('hysteria','hysteria2','wireguard') else f'{r[1]}/tcp') for r in c.execute('SELECT protocol,port FROM inbounds WHERE enable=1').fetchall() if r[1]]" 2>/dev/null || true)"
        fi
        while IFS= read -r xrule; do
            if [[ "${xrule}" =~ ^[0-9]+/(tcp|udp)$ ]]; then
                ufw allow "${xrule}" comment "BlueFalcon Xray Server (3X-UI)"
                echo -e "${GREEN}[✔]${NC} Allowed BlueFalcon Xray / 3X-UI port ${xrule}."
            fi
        done <<< "${xui_ports}"
    fi

    ufw --force enable
    echo -e "${GREEN}[✔]${NC} UFW firewall is now active."
}

action_disable_ufw() {
    echo -e "${CYAN}[*]${NC} Disabling UFW Firewall..."
    ufw --force disable
    echo -e "${GREEN}[✔]${NC} UFW firewall disabled."
}

action_reload_ufw() {
    echo -e "${CYAN}[*]${NC} Reloading UFW Firewall..."
    ufw reload
    echo -e "${GREEN}[✔]${NC} UFW firewall reloaded."
}

action_ufw_allow() {
    local port="${1:-}"
    local proto="${2:-tcp}"
    if [[ ! "${port}" =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
        echo -e "${RED}[✖] Invalid port: ${port}${NC}"
        return 1
    fi
    if [[ "${proto}" == "any" ]]; then
        ufw allow "${port}" comment "Added via BlueFalcon Essentials"
    else
        ufw allow "${port}/${proto}" comment "Added via BlueFalcon Essentials"
    fi
    echo -e "${GREEN}[✔]${NC} Allowed port ${port}/${proto} in UFW."
}

action_ufw_delete() {
    local rule_num="${1:-}"
    if [[ ! "${rule_num}" =~ ^[0-9]+$ ]] || (( rule_num < 1 )); then
        echo -e "${RED}[✖] Invalid rule number: ${rule_num}${NC}"
        return 1
    fi
    ufw --force delete "${rule_num}"
    echo -e "${GREEN}[✔]${NC} Deleted UFW rule #${rule_num}."
}

action_create_swap() {
    local size_gb="${1:-2}"
    if [[ ! "${size_gb}" =~ ^[1-8]$ ]]; then
        echo -e "${RED}[✖] Swap size must be between 1 and 8 GB.${NC}"
        return 1
    fi

    if [[ -f "${SWAP_FILE}" ]]; then
        echo -e "${YELLOW}[!] Existing ${SWAP_FILE} detected. Recreating with ${size_gb}G...${NC}"
        swapoff "${SWAP_FILE}" 2>/dev/null || true
        rm -f "${SWAP_FILE}"
    fi

    echo -e "${CYAN}[*]${NC} Creating ${size_gb}G swap file at ${SWAP_FILE}..."
    if ! fallocate -l "${size_gb}G" "${SWAP_FILE}" 2>/dev/null; then
        dd if=/dev/zero of="${SWAP_FILE}" bs=1M count="$((size_gb * 1024))" status=progress
    fi
    chmod 600 "${SWAP_FILE}"
    mkswap "${SWAP_FILE}"
    swapon "${SWAP_FILE}"

    if ! grep -q "^${SWAP_FILE} " /etc/fstab 2>/dev/null; then
        echo "${SWAP_FILE} none swap sw 0 0" >> /etc/fstab
    fi
    echo -e "${GREEN}[✔]${NC} ${size_gb}G swap file enabled and persisted in /etc/fstab."
}

action_remove_swap() {
    if [[ ! -f "${SWAP_FILE}" ]]; then
        echo -e "${YELLOW}[i] No ${SWAP_FILE} exists.${NC}"
        return 0
    fi
    swapoff "${SWAP_FILE}" 2>/dev/null || true
    sed -i "\|^${SWAP_FILE} |d" /etc/fstab 2>/dev/null || true
    rm -f "${SWAP_FILE}"
    echo -e "${GREEN}[✔]${NC} Swap file removed."
}

action_set_timezone() {
    local tz="${1:-UTC}"
    if [[ -z "${tz}" || "${tz}" == *".."* || ! "${tz}" =~ ^[A-Za-z0-9_+./-]{1,64}$ ]]; then
        echo -e "${RED}[✖] Invalid timezone: ${tz}${NC}"
        return 1
    fi
    if [[ -d "/usr/share/zoneinfo" && ! -f "/usr/share/zoneinfo/${tz}" ]]; then
        echo -e "${RED}[✖] Unknown timezone '${tz}' on this system.${NC}"
        return 1
    fi
    if command -v timedatectl >/dev/null 2>&1; then
        timedatectl set-timezone "${tz}" || {
            ln -sf "/usr/share/zoneinfo/${tz}" /etc/localtime
            printf '%s\n' "${tz}" > /etc/timezone
        }
    else
        ln -sf "/usr/share/zoneinfo/${tz}" /etc/localtime
        printf '%s\n' "${tz}" > /etc/timezone
    fi
    echo -e "${GREEN}[✔]${NC} Server timezone set to ${BOLD}${tz}${NC} ($(date '+%Y-%m-%d %H:%M:%S %Z'))."
}

action_reboot_server() {
    echo -e "${CYAN}[*]${NC} Scheduling clean system reboot in 2 seconds..."
    if command -v systemd-run >/dev/null 2>&1; then
        systemd-run --quiet --collect --no-block sh -c "sleep 2 && systemctl reboot" >/dev/null 2>&1 || \
            nohup sh -c "sleep 2 && reboot" >/dev/null 2>&1 </dev/null &
    else
        nohup sh -c "sleep 2 && reboot" >/dev/null 2>&1 </dev/null &
    fi
    echo -e "${GREEN}[✔]${NC} Reboot scheduled. The server will restart momentarily."
}

# ==============================================================================
# --- Direct CLI Dispatch (when executed directly rather than sourced) ---
# ==============================================================================
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    if [[ "${EUID}" -ne 0 ]]; then
        echo -e "${RED}[✖] Root privileges required.${NC}"
        exit 1
    fi
    cmd="${1:-}"
    shift || true
    case "${cmd}" in
        update_system)       action_update_system ;;
        install_packages)    action_install_packages ;;
        install_selected)    action_install_selected "$@" ;;
        ssh_set_port)        action_ssh_set_port "${1:-}" ;;
        ssh_set_access)      action_ssh_set_access "${1:-}" "${2:-root}" ;;
        ssh_toggle)          action_ssh_toggle "${1:-}" "${2:-}" ;;
        enable_bbr)          action_enable_bbr ;;
        disable_bbr)         action_disable_bbr ;;
        install_fail2ban)    action_install_fail2ban "${1:-5}" "${2:-1h}" ;;
        config_fail2ban)     action_config_fail2ban "${1:-5}" "${2:-1h}" ;;
        toggle_fail2ban)     action_toggle_fail2ban "${1:-restart}" ;;
        uninstall_fail2ban)  action_uninstall_fail2ban ;;
        enable_ufw)          action_enable_ufw ;;
        disable_ufw)         action_disable_ufw ;;
        reload_ufw)          action_reload_ufw ;;
        ufw_allow)           action_ufw_allow "${1:-}" "${2:-tcp}" ;;
        ufw_delete)          action_ufw_delete "${1:-}" ;;
        create_swap)         action_create_swap "${1:-2}" ;;
        remove_swap)         action_remove_swap ;;
        set_timezone)        action_set_timezone "${1:-UTC}" ;;
        reboot_server)       action_reboot_server ;;
        *)
            echo "Usage: $0 <action> [args...]"
            exit 1
            ;;
    esac
fi
