#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon WARP Server — Shared Core Routing Engine
# Version: v1.13
# Pure wgcf + wireguard-tools with anti-lockout IPv4/IPv6 policy routing.
# Invoked by both cli.sh (bf-warp) and panel_plugin/routes.py.
# ==============================================================================

set -uo pipefail

readonly WGCF_CONF="/etc/wireguard/wgcf.conf"
readonly WARP_DIR="/etc/warp"
readonly PROFILE_CONF="${WARP_DIR}/wgcf-profile.conf"
readonly WGCF_ACCOUNT="${WARP_DIR}/wgcf-account.toml"
readonly WARP_SYSCTL="/etc/sysctl.d/99-warp-routing.conf"
readonly CF_TRACE_URL="https://www.cloudflare.com/cdn-cgi/trace"
readonly WGCF_FALLBACK_VER="2.2.22"

# --- Colors ---
readonly GREEN='\033[0;32m'
readonly RED='\033[0;31m'
readonly YELLOW='\033[1;33m'
readonly BOLD_BLUE='\033[1;34m'
readonly CYAN='\033[0;36m'
readonly BOLD='\033[1m'
readonly NC='\033[0m'

# ==============================================================================
# --- Detection & Trace Helpers ---
# ==============================================================================
is_warp_engine_installed() {
    [[ -f "${WGCF_CONF}" ]]
}

is_warp_interface_up() {
    command -v ip >/dev/null 2>&1 && ip link show wgcf >/dev/null 2>&1
}

get_default_interface() {
    if ! command -v ip >/dev/null 2>&1; then
        echo ""
        return
    fi
    local iface=""
    iface="$(ip -4 route show table main 2>/dev/null | awk '/^default/ {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    if [[ -z "${iface}" ]]; then
        iface="$(ip -6 route show table main 2>/dev/null | awk '/^default/ {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    fi
    echo "${iface}"
}

get_true_vps_ipv4() {
    local iface
    iface="$(get_default_interface)"
    [[ -z "${iface}" ]] && { echo "N/A"; return; }
    local ip4
    ip4="$(ip -4 addr show dev "${iface}" scope global 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1 | head -n 1)"
    echo "${ip4:-N/A}"
}

get_true_vps_ipv6() {
    local iface
    iface="$(get_default_interface)"
    [[ -z "${iface}" ]] && { echo "N/A"; return; }
    local ip6
    ip6="$(ip -6 addr show dev "${iface}" scope global 2>/dev/null | awk '/inet6 / {print $2}' | cut -d/ -f1 | grep -v '^fe80' | head -n 1)"
    echo "${ip6:-N/A}"
}

query_cf_trace() {
    local family="$1"  # 4 or 6
    local raw=""
    raw="$(curl "-s${family}" --connect-timeout 3 --max-time 5 "${CF_TRACE_URL}" 2>/dev/null || true)"
    local warp_st ip_val
    warp_st="$(printf '%s\n' "${raw}" | awk -F= '$1=="warp"{print $2; exit}')"
    ip_val="$(printf '%s\n' "${raw}" | awk -F= '$1=="ip"{print $2; exit}')"
    echo "${warp_st:-off}|${ip_val:-}"
}

# ==============================================================================
# --- Install / Configure Engine ---
# ==============================================================================
install_warp_prereqs() {
    echo -e "${CYAN}[*]${NC} Updating package lists and installing WireGuard tools..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    local dns_pkg="resolvconf"
    if apt-cache show openresolv >/dev/null 2>&1; then
        dns_pkg="openresolv"
    fi
    apt-get install -y curl gnupg lsb-release ca-certificates iproute2 iptables wireguard-tools "${dns_pkg}"
    echo -e "${GREEN}[✔]${NC} Prerequisites installed."
}

install_wgcf_binary() {
    if command -v wgcf >/dev/null 2>&1; then
        echo -e "${GREEN}[✔]${NC} wgcf binary already installed ($(command -v wgcf))."
        return 0
    fi

    local arch raw_arch
    raw_arch="$(uname -m)"
    case "${raw_arch}" in
        x86_64|amd64)  arch="amd64" ;;
        aarch64|arm64) arch="arm64" ;;
        armv7*|armhf)  arch="armv7" ;;
        *)
            echo -e "${RED}[✖] Unsupported CPU architecture for wgcf: ${raw_arch}${NC}"
            return 1
            ;;
    esac

    echo -e "${CYAN}[*]${NC} Downloading official wgcf binary (linux_${arch})..."
    local tag=""
    tag="$(curl -fsSL --max-time 10 https://api.github.com/repos/ViRb3/wgcf/releases/latest 2>/dev/null | grep -oE '"tag_name":\s*"v[^"]+"' | head -n 1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' || true)"
    local ver="${tag:-${WGCF_FALLBACK_VER}}"
    local url="https://github.com/ViRb3/wgcf/releases/download/v${ver}/wgcf_${ver}_linux_${arch}"

    if ! curl -fsSL --max-time 30 "${url}" -o /usr/local/bin/wgcf; then
        echo -e "${RED}[✖] Failed to download wgcf from ${url}.${NC}"
        return 1
    fi
    chmod +x /usr/local/bin/wgcf
    echo -e "${GREEN}[✔]${NC} Installed wgcf v${ver} at /usr/local/bin/wgcf."
}

register_warp_account() {
    local license_key="${1:-}"
    # Sanitize license key
    license_key="$(printf '%s' "${license_key}" | tr -d "[:space:]'\"")"

    mkdir -p "${WARP_DIR}"
    cd "${WARP_DIR}" || return 1

    if [[ ! -f "${WGCF_ACCOUNT}" ]]; then
        echo -e "${CYAN}[*]${NC} Registering Cloudflare WARP profile (up to 5 attempts)..."
        local attempt=1
        while (( attempt <= 5 )); do
            if timeout 25 setsid wgcf register --accept-tos >/dev/null 2>&1 && [[ -f "${WGCF_ACCOUNT}" ]]; then
                echo -e "${GREEN}[✔]${NC} Cloudflare profile registered."
                break
            fi
            echo -e "${YELLOW}[!] Attempt ${attempt}/5 failed — retrying in 3s...${NC}"
            sleep 3
            ((attempt++))
        done
        if [[ ! -f "${WGCF_ACCOUNT}" ]]; then
            echo -e "${RED}[✖] Failed to register Cloudflare WARP profile after 5 attempts.${NC}"
            return 1
        fi
    else
        echo -e "${GREEN}[✔]${NC} Reusing existing Cloudflare profile at ${WGCF_ACCOUNT}."
    fi

    if [[ -n "${license_key}" && "${license_key}" != "free" ]]; then
        echo -e "${CYAN}[*]${NC} Applying WARP+ license key..."
        sed -i -E "s|^license_key\s*=.*|license_key = '${license_key}'|" "${WGCF_ACCOUNT}"
        if timeout 25 setsid wgcf update --config "${WGCF_ACCOUNT}" >/dev/null 2>&1; then
            echo -e "${GREEN}[✔]${NC} WARP+ license applied."
        else
            echo -e "${YELLOW}[!] WARP+ license update returned a warning; verify your key if tier stays Free.${NC}"
        fi
    fi
}

write_wgcf_conf_file() {
    local priv_key="$1"
    local addr="$2"
    local pub_key="$3"
    local target="${4:-3}"

    mkdir -p /etc/wireguard

    # Note: Explicitly omit DNS= to prevent systemd-resolved DBus failures on minimal VPS images.
    cat > "${WGCF_CONF}" <<EOF
[Interface]
PrivateKey = ${priv_key}
Address = ${addr}
MTU = 1280
FwMark = 51820
EOF

    local v4_addr v6_addr v4_eth v6_eth
    v4_addr="$(get_true_vps_ipv4)"
    v6_addr="$(get_true_vps_ipv6)"
    v4_eth="$(ip -4 route show table main 2>/dev/null | awk '/^default/ {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    v6_eth="$(ip -6 route show table main 2>/dev/null | awk '/^default/ {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    [[ -z "${v6_eth}" ]] && v6_eth="${v4_eth}"

    # Anti-lockout & VPN-coexistence policy routing:
    # 1) fwmark 51820 -> table main (prio 17) keeps wg0/awg0/inbound-reply outer packets on native eth0
    # 2) from <VPS_IP> -> table main (prio 18) keeps bound TCP/UDP services reachable on true VPS IP
    # 3) mangle CONNMARK 51820 on native eth0 preserves inbound replies for all protocols
    # 4) Live-tag active wg0 / awg0 sockets with fwmark 51820 while inner client traffic routes via WARP
    if [[ "${target}" == "1" || "${target}" == "3" ]]; then
        cat >> "${WGCF_CONF}" <<EOF
PreUp = ip -4 rule delete fwmark 51820 lookup main prio 17 2>/dev/null || true
PostUp = ip -4 rule add fwmark 51820 lookup main prio 17
PostDown = ip -4 rule delete fwmark 51820 lookup main prio 17 2>/dev/null || true
EOF
        if [[ -n "${v4_addr}" && "${v4_addr}" != "N/A" ]]; then
            cat >> "${WGCF_CONF}" <<EOF
PreUp = ip -4 rule delete from ${v4_addr} lookup main prio 18 2>/dev/null || true
PostUp = ip -4 rule add from ${v4_addr} lookup main prio 18
PostDown = ip -4 rule delete from ${v4_addr} lookup main prio 18 2>/dev/null || true
EOF
        fi
        if [[ -n "${v4_eth}" ]]; then
            cat >> "${WGCF_CONF}" <<EOF
PostUp = iptables -t mangle -C PREROUTING -i ${v4_eth} -m conntrack --ctstate NEW -j CONNMARK --set-mark 51820 2>/dev/null || iptables -t mangle -I PREROUTING 1 -i ${v4_eth} -m conntrack --ctstate NEW -j CONNMARK --set-mark 51820 || true
PostUp = iptables -t mangle -C OUTPUT -m connmark --mark 51820 -j CONNMARK --restore-mark 2>/dev/null || iptables -t mangle -I OUTPUT 1 -m connmark --mark 51820 -j CONNMARK --restore-mark || true
PostDown = iptables -t mangle -D PREROUTING -i ${v4_eth} -m conntrack --ctstate NEW -j CONNMARK --set-mark 51820 2>/dev/null || true
PostDown = iptables -t mangle -D OUTPUT -m connmark --mark 51820 -j CONNMARK --restore-mark 2>/dev/null || true
EOF
        fi
        cat >> "${WGCF_CONF}" <<'EOF'
PostUp = iptables -t mangle -C POSTROUTING -o wgcf -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || iptables -t mangle -I POSTROUTING 1 -o wgcf -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true
PostUp = iptables -t mangle -C FORWARD -o wgcf -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || iptables -t mangle -I FORWARD 1 -o wgcf -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true
PostDown = iptables -t mangle -D POSTROUTING -o wgcf -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
PostDown = iptables -t mangle -D FORWARD -o wgcf -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
EOF
    fi

    if [[ "${target}" == "2" || "${target}" == "3" ]]; then
        cat >> "${WGCF_CONF}" <<EOF
PreUp = ip -6 rule delete fwmark 51820 lookup main prio 17 2>/dev/null || true
PostUp = ip -6 rule add fwmark 51820 lookup main prio 17
PostDown = ip -6 rule delete fwmark 51820 lookup main prio 17 2>/dev/null || true
EOF
        if [[ -n "${v6_addr}" && "${v6_addr}" != "N/A" ]]; then
            cat >> "${WGCF_CONF}" <<EOF
PreUp = ip -6 rule delete from ${v6_addr} lookup main prio 18 2>/dev/null || true
PostUp = ip -6 rule add from ${v6_addr} lookup main prio 18
PostDown = ip -6 rule delete from ${v6_addr} lookup main prio 18 2>/dev/null || true
EOF
        fi
        if [[ -n "${v6_eth}" ]]; then
            cat >> "${WGCF_CONF}" <<EOF
PostUp = ip6tables -t mangle -C PREROUTING -i ${v6_eth} -m conntrack --ctstate NEW -j CONNMARK --set-mark 51820 2>/dev/null || ip6tables -t mangle -I PREROUTING 1 -i ${v6_eth} -m conntrack --ctstate NEW -j CONNMARK --set-mark 51820 || true
PostUp = ip6tables -t mangle -C OUTPUT -m connmark --mark 51820 -j CONNMARK --restore-mark 2>/dev/null || ip6tables -t mangle -I OUTPUT 1 -m connmark --mark 51820 -j CONNMARK --restore-mark || true
PostDown = ip6tables -t mangle -D PREROUTING -i ${v6_eth} -m conntrack --ctstate NEW -j CONNMARK --set-mark 51820 2>/dev/null || true
PostDown = ip6tables -t mangle -D OUTPUT -m connmark --mark 51820 -j CONNMARK --restore-mark 2>/dev/null || true
EOF
        fi
        cat >> "${WGCF_CONF}" <<'EOF'
PostUp = ip6tables -t mangle -C POSTROUTING -o wgcf -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || ip6tables -t mangle -I POSTROUTING 1 -o wgcf -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true
PostUp = ip6tables -t mangle -C FORWARD -o wgcf -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || ip6tables -t mangle -I FORWARD 1 -o wgcf -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true
PostDown = ip6tables -t mangle -D POSTROUTING -o wgcf -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
PostDown = ip6tables -t mangle -D FORWARD -o wgcf -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
EOF
    fi

    cat >> "${WGCF_CONF}" <<'EOF'
PostUp = (wg set wg0 fwmark 51820 2>/dev/null || true); (awg set awg0 fwmark 51820 2>/dev/null || /usr/local/bin/awg set awg0 fwmark 51820 2>/dev/null || true)
EOF

    local allowed_ips="0.0.0.0/0,::/0"
    [[ "${target}" == "1" ]] && allowed_ips="0.0.0.0/0"
    [[ "${target}" == "2" ]] && allowed_ips="::/0"

    cat >> "${WGCF_CONF}" <<EOF

[Peer]
PublicKey = ${pub_key}
AllowedIPs = ${allowed_ips}
Endpoint = engage.cloudflareclient.com:2408
EOF
    chmod 600 "${WGCF_CONF}"
}

refresh_warp_routing_if_needed() {
    [[ ! -f "${WGCF_CONF}" ]] && return 0
    if grep -q "CONNMARK --set-mark 51820" "${WGCF_CONF}" 2>/dev/null && grep -q "TCPMSS --clamp-mss-to-pmtu" "${WGCF_CONF}" 2>/dev/null; then
        return 0
    fi
    local priv_key addr pub_key allowed target="3" was_up=0
    priv_key="$(grep -E '^PrivateKey' "${WGCF_CONF}" | cut -d= -f2- | awk '{$1=$1;print}')"
    addr="$(grep -E '^Address' "${WGCF_CONF}" | cut -d= -f2- | awk '{$1=$1;print}')"
    pub_key="$(grep -E '^PublicKey' "${WGCF_CONF}" | cut -d= -f2- | awk '{$1=$1;print}')"
    allowed="$(grep -E '^AllowedIPs' "${WGCF_CONF}" | cut -d= -f2- | awk '{$1=$1;print}')"
    [[ -z "${priv_key}" || -z "${addr}" || -z "${pub_key}" ]] && return 0

    if [[ "${allowed}" == "0.0.0.0/0" ]]; then
        target="1"
    elif [[ "${allowed}" == "::/0" ]]; then
        target="2"
    else
        target="3"
    fi

    is_warp_interface_up && was_up=1
    echo -e "${CYAN}[*]${NC} Upgrading WARP policy routing for WireGuard & AmneziaWG coexistence..."
    if (( was_up == 1 )); then
        systemctl stop wg-quick@wgcf >/dev/null 2>&1 || wg-quick down wgcf >/dev/null 2>&1 || true
    fi
    write_wgcf_conf_file "${priv_key}" "${addr}" "${pub_key}" "${target}"
    if (( was_up == 1 )); then
        timeout 60 systemctl --no-ask-password restart wg-quick@wgcf >/dev/null 2>&1 || wg-quick up wgcf >/dev/null 2>&1 || true
    fi
    echo -e "${GREEN}[✔]${NC} WARP inbound policy routing upgraded."
}

build_warp_config() {
    local target="${1:-3}"
    if [[ ! "${target}" =~ ^[1-3]$ ]]; then
        echo -e "${RED}[✖] Invalid routing target: ${target} (use 1=IPv4, 2=IPv6, 3=Dual-Stack).${NC}"
        return 1
    fi

    echo -e "${CYAN}[*]${NC} Generating WireGuard WARP configuration (target=${target})..."
    cd "${WARP_DIR}" || return 1
    rm -f "${PROFILE_CONF}"

    local attempt=1
    while (( attempt <= 5 )); do
        if timeout 30 setsid wgcf generate >/dev/null 2>&1 && [[ -f "${PROFILE_CONF}" ]]; then
            break
        fi
        echo -e "${YELLOW}[!] Profile generation attempt ${attempt}/5 failed — retrying in 3s...${NC}"
        sleep 3
        ((attempt++))
    done

    if [[ ! -f "${PROFILE_CONF}" ]]; then
        echo -e "${RED}[✖] Failed to generate wgcf-profile.conf.${NC}"
        return 1
    fi

    local priv_key addr pub_key
    priv_key="$(grep -E '^PrivateKey' "${PROFILE_CONF}" | cut -d= -f2- | awk '{$1=$1;print}')"
    addr="$(grep -E '^Address' "${PROFILE_CONF}" | cut -d= -f2- | awk '{$1=$1;print}' | paste -sd, -)"
    pub_key="$(grep -E '^PublicKey' "${PROFILE_CONF}" | cut -d= -f2- | awk '{$1=$1;print}')"

    write_wgcf_conf_file "${priv_key}" "${addr}" "${pub_key}" "${target}"

    echo -e "${CYAN}[*]${NC} Applying loose rp_filter & IPv6 SLAAC preservation sysctl rules..."
    cat > "${WARP_SYSCTL}" <<'EOF'
# BlueFalcon WARP Server — Anti-Lockout & Incoming Connection Routing
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv6.conf.all.accept_ra = 2
net.ipv6.conf.default.accept_ra = 2
EOF
    sysctl --system >/dev/null 2>&1 || sysctl -p "${WARP_SYSCTL}" >/dev/null 2>&1 || true

    # Delayed @reboot start prevents early boot DNS blackhole; nightly refresh keeps tunnel healthy
    if command -v crontab >/dev/null 2>&1; then
        (crontab -l 2>/dev/null | grep -v "wg-quick@wgcf"; \
         echo "0 4 * * * systemctl restart wg-quick@wgcf"; \
         echo "@reboot sleep 20 && systemctl restart wg-quick@wgcf") | crontab -
    fi

    echo -e "${CYAN}[*]${NC} Starting wg-quick@wgcf service..."
    systemctl stop wg-quick@wgcf >/dev/null 2>&1 || true
    ip link delete wgcf >/dev/null 2>&1 || true
    timeout 60 systemctl --no-ask-password enable --now wg-quick@wgcf

    if is_warp_interface_up; then
        echo -e "${GREEN}[✔] WARP tunnel (wgcf) is UP and routing traffic!${NC}"
        return 0
    else
        echo -e "${RED}[✖] wg-quick@wgcf failed to bring up the wgcf interface.${NC}"
        journalctl -u wg-quick@wgcf -n 15 --no-pager 2>/dev/null || true
        return 1
    fi
}

action_install_warp() {
    local target="${1:-3}"
    local license="${2:-free}"
    install_warp_prereqs || return 1
    install_wgcf_binary || return 1
    register_warp_account "${license}" || return 1
    build_warp_config "${target}" || return 1
}

action_toggle_warp() {
    if ! is_warp_engine_installed; then
        echo -e "${RED}[✖] WARP is not installed yet.${NC}"
        return 1
    fi
    if is_warp_interface_up; then
        echo -e "${CYAN}[*]${NC} Stopping WARP tunnel..."
        systemctl disable --now wg-quick@wgcf >/dev/null 2>&1 || true
        wg-quick down wgcf >/dev/null 2>&1 || true
        ip link delete wgcf >/dev/null 2>&1 || true
        echo -e "${YELLOW}[!] WARP stopped. Traffic now uses native VPS IP.${NC}"
    else
        refresh_warp_routing_if_needed || true
        echo -e "${CYAN}[*]${NC} Starting WARP tunnel..."
        systemctl enable --now wg-quick@wgcf >/dev/null 2>&1 || true
        if ! is_warp_interface_up; then
            wg-quick up wgcf >/dev/null 2>&1 || true
        fi
        if is_warp_interface_up; then
            echo -e "${GREEN}[✔] WARP started successfully.${NC}"
        else
            echo -e "${RED}[✖] Failed to start WARP tunnel.${NC}"
            return 1
        fi
    fi
}

action_purge_warp_engine() {
    echo -e "${CYAN}[*]${NC} Stopping wg-quick@wgcf service..."
    systemctl disable --now wg-quick@wgcf >/dev/null 2>&1 || true
    wg-quick down wgcf >/dev/null 2>&1 || true
    ip link delete wgcf >/dev/null 2>&1 || true

    if command -v crontab >/dev/null 2>&1; then
        (crontab -l 2>/dev/null | grep -v "wg-quick@wgcf" || true) | crontab - 2>/dev/null || true
    fi

    echo -e "${CYAN}[*]${NC} Removing WARP configs, profile, sysctl rules, and wgcf binary..."
    rm -rf "${WARP_DIR}" /etc/wireguard/wgcf* /usr/local/bin/wgcf "${WARP_SYSCTL}"
    sysctl --system >/dev/null 2>&1 || true
    echo -e "${GREEN}[✔] WARP routing engine removed cleanly.${NC}"
}

# ==============================================================================
# --- Direct CLI Dispatch ---
# ==============================================================================
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    if [[ "${EUID}" -ne 0 ]]; then
        echo -e "${RED}[✖] Root privileges required.${NC}"
        exit 1
    fi
    cmd="${1:-}"
    shift || true
    case "${cmd}" in
        install)         action_install_warp "${1:-3}" "${2:-free}" ;;
        toggle)          action_toggle_warp ;;
        refresh-routing) refresh_warp_routing_if_needed ;;
        uninstall)       action_purge_warp_engine ;;
        *)
            echo "Usage: $0 <install [1|2|3] [license]|toggle|refresh-routing|uninstall>"
            exit 1
            ;;
    esac
fi
