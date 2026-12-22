#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon WireGuard Server — Dual-Stack Server Engine Installer
# Version: v1.16
# Usage: setup_server.sh [port] [dns1] [dns2]
# ==============================================================================

set -uo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
MODULE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
readonly MODULE_DIR
readonly WG_DIR="/etc/wireguard"
readonly KEYS_DIR="${MODULE_DIR}/keys"
readonly CONFIGS_DIR="${MODULE_DIR}/configs"

readonly GREEN='\033[0;32m'
readonly RED='\033[0;31m'
readonly CYAN='\033[0;36m'
readonly NC='\033[0m'

if [[ "${EUID}" -ne 0 ]]; then
    echo -e "${RED}[✖] Root privileges required.${NC}"
    exit 1
fi

PORT="${1:-51820}"
DNS1="${2:-1.1.1.1}"
DNS2="${3:-8.8.8.8}"

if [[ ! "${PORT}" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
    echo -e "${RED}[✖] Port must be between 1 and 65535.${NC}"
    exit 1
fi
DNS1="$(printf '%s' "${DNS1}" | tr -cd '0-9A-Fa-f.:')"
if [[ -z "${DNS2}" || "${DNS2,,}" == "none" ]]; then
    DNS2="None"
else
    DNS2="$(printf '%s' "${DNS2}" | tr -cd '0-9A-Fa-f.:')"
    [[ -z "${DNS2}" ]] && DNS2="None"
fi
[[ -z "${DNS1}" ]] && DNS1="1.1.1.1"

# Cross-tool & live-socket UDP port-conflict guard
if command -v python3 >/dev/null 2>&1; then
    CUR_INSTALLED="$(cd "${MODULE_DIR}" && python3 -m core.db get is_installed 2>/dev/null || echo '0')"
    CUR_PORT=""
    if [[ "${CUR_INSTALLED}" == "1" ]]; then
        CUR_PORT="$(cd "${MODULE_DIR}" && python3 -m core.db get port 2>/dev/null || true)"
    fi
    if ! PORT_ERR="$(cd "${MODULE_DIR}" && python3 -m core.ports "${PORT}" "${CUR_PORT}" 2>&1)"; then
        echo -e "${RED}[✖] ${PORT_ERR}${NC}"
        exit 1
    fi
fi

echo -e "${CYAN}[*]${NC} Installing WireGuard packages & qrencode..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y wireguard-tools qrencode iptables iproute2 curl python3 cron

mkdir -p "${WG_DIR}" "${KEYS_DIR}" "${CONFIGS_DIR}" "${MODULE_DIR}/data"

echo -e "${CYAN}[*]${NC} Preparing WireGuard server keypair..."
if [[ ! -f "${KEYS_DIR}/server_private.key" ]]; then
    wg genkey | tee "${KEYS_DIR}/server_private.key" | wg pubkey > "${KEYS_DIR}/server_public.key"
    chmod 600 "${KEYS_DIR}/server_private.key"
fi
SERVER_PRIV="$(cat "${KEYS_DIR}/server_private.key")"

# Detect True VPS Public IPv4 via main table (WARP-safe)
ETH="$(ip -4 route show table main 2>/dev/null | awk '/^default/ {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
PUBLIC_IP=""
if [[ -n "${ETH}" ]]; then
    PUBLIC_IP="$(curl --interface "${ETH}" -4 -fsSL --max-time 5 https://api.ipify.org 2>/dev/null || curl --interface "${ETH}" -4 -fsSL --max-time 5 https://ifconfig.me 2>/dev/null || true)"
    if [[ -z "${PUBLIC_IP}" ]]; then
        PUBLIC_IP="$(ip -4 addr show dev "${ETH}" scope global 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1 | head -n 1)"
    fi
fi
PUBLIC_IP="${PUBLIC_IP:-127.0.0.1}"

echo -e "${CYAN}[*]${NC} Writing /etc/wireguard/wg0.conf (UDP :${PORT}, Dual-Stack + WARP-Compatible NAT)..."
cat > "${WG_DIR}/wg0.conf" <<EOF
[Interface]
Address = 10.7.0.1/24, fd42:42:42:43::1/64
ListenPort = ${PORT}
MTU = 1280
FwMark = 51820
PrivateKey = ${SERVER_PRIV}
PostUp = iptables -I FORWARD 1 -i wg0 -j ACCEPT; iptables -I FORWARD 1 -o wg0 -j ACCEPT; iptables -t nat -I POSTROUTING 1 -s 10.7.0.0/24 -j MASQUERADE; ip6tables -I FORWARD 1 -i wg0 -j ACCEPT; ip6tables -I FORWARD 1 -o wg0 -j ACCEPT; ip6tables -t nat -I POSTROUTING 1 -s fd42:42:42:43::/64 -j MASQUERADE
PostDown = iptables -D FORWARD -i wg0 -j ACCEPT 2>/dev/null || true; iptables -D FORWARD -o wg0 -j ACCEPT 2>/dev/null || true; iptables -t nat -D POSTROUTING -s 10.7.0.0/24 -j MASQUERADE 2>/dev/null || true; ip6tables -D FORWARD -i wg0 -j ACCEPT 2>/dev/null || true; ip6tables -D FORWARD -o wg0 -j ACCEPT 2>/dev/null || true; ip6tables -t nat -D POSTROUTING -s fd42:42:42:43::/64 -j MASQUERADE 2>/dev/null || true
EOF
chmod 600 "${WG_DIR}/wg0.conf"

echo -e "${CYAN}[*]${NC} Enabling IPv4/IPv6 forwarding, SLAAC preservation, and loose rp_filter..."
cat > /etc/sysctl.d/99-wireguard.conf <<'EOF'
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
net.ipv6.conf.all.accept_ra=2
net.ipv6.conf.default.accept_ra=2
net.ipv4.conf.all.rp_filter=2
net.ipv4.conf.default.rp_filter=2
EOF
sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-wireguard.conf >/dev/null 2>&1 || true

if command -v ufw >/dev/null 2>&1; then
    sed -i 's/DEFAULT_FORWARD_POLICY="DROP"/DEFAULT_FORWARD_POLICY="ACCEPT"/' /etc/default/ufw 2>/dev/null || true
    ufw allow "${PORT}/udp" >/dev/null 2>&1 || true
    ufw reload >/dev/null 2>&1 || true
fi

if command -v crontab >/dev/null 2>&1; then
    (crontab -l 2>/dev/null | grep -v "bluefalcon/wireguard" || true; \
     echo "* * * * * cd ${MODULE_DIR} && python3 -m core.expiry >/dev/null 2>&1") | crontab -
fi

(cd "${MODULE_DIR}" && python3 -m core.db set-install "${PORT}" "${DNS1}" "${DNS2}" "${PUBLIC_IP}" 1)

# Preserve existing users in wg0.conf and regenerate their .conf files with updated Port/DNS
REBUILT=0
while IFS=$'\t' read -r u_name u_v4 u_v6 u_status; do
    [[ -z "${u_name}" ]] && continue
    bash "${SCRIPT_DIR}/peer_ops.sh" rebuild_peer "${u_name}" "${u_v4}" "${u_v6}" "${u_status}" >/dev/null 2>&1 || true
    ((REBUILT++))
done < <(cd "${MODULE_DIR}" && python3 -m core.db list-rebuild 2>/dev/null || true)

if (( REBUILT > 0 )); then
    echo -e "${CYAN}[i]${NC} Updated ${REBUILT} existing user config(s) with current Port/DNS."
    echo -e "    Users must re-import their .conf or re-scan QR if Port or DNS changed."
fi

systemctl enable wg-quick@wg0 >/dev/null 2>&1 || true
systemctl restart wg-quick@wg0
sleep 1

if ip link show wg0 >/dev/null 2>&1; then
    echo -e "${GREEN}[✔] WireGuard (wg0) deployed and running on ${PUBLIC_IP}:${PORT} (UDP)!${NC}"
else
    echo -e "${RED}[✖] wg-quick@wg0 failed to bring up wg0. Recent logs:${NC}"
    journalctl -u wg-quick@wg0 -n 20 --no-pager || true
    exit 1
fi
