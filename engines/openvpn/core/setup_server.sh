#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon OpenVPN Server — Dual-Stack Server Engine Installer
# Version: v1.87
# Usage: setup_server.sh [udp|tcp] [port] [dns1] [dns2] [unlimited|1..50] [cipher] [ipv6] [client_to_client] [mssfix]
# ==============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
MODULE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
readonly MODULE_DIR
readonly EASYRSA_DIR="${MODULE_DIR}/easy-rsa"
readonly CONFIGS_DIR="${MODULE_DIR}/configs"
readonly EASYRSA_VER="3.2.6"

readonly GREEN='\033[0;32m'
readonly RED='\033[0;31m'
readonly YELLOW='\033[1;33m'
readonly CYAN='\033[0;36m'
readonly NC='\033[0m'

if [[ "${EUID}" -ne 0 ]]; then
    echo -e "${RED}[✖] Root privileges required.${NC}"
    exit 1
fi

PROTOCOL="${1:-udp}"
PORT="${2:-1194}"
DNS1="${3:-1.1.1.1}"
DNS2="${4:-8.8.8.8}"
CONN_LIMIT="${5:-unlimited}"
CIPHER="${6:-AES-256-GCM}"
ENABLE_IPV6="${7:-1}"
CLIENT_TO_CLIENT="${8:-0}"
MSSFIX="${9:-1240}"

# Sanitize inputs
PROTOCOL="${PROTOCOL,,}"
[[ "${PROTOCOL}" == "udp" || "${PROTOCOL}" == "tcp" ]] || { echo -e "${RED}[✖] Protocol must be udp or tcp.${NC}"; exit 1; }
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
CONN_LIMIT="${CONN_LIMIT,,}"
if [[ "${CONN_LIMIT}" =~ ^[0-9]+$ ]] && (( CONN_LIMIT >= 1 && CONN_LIMIT <= 50 )); then
    MAX_CONN_VAL="${CONN_LIMIT}"
else
    CONN_LIMIT="unlimited"
    MAX_CONN_VAL="0"
fi
CIPHER="${CIPHER^^}"
case "${CIPHER}" in
    AES-256-GCM|AES-128-GCM|CHACHA20-POLY1305) ;;
    *) CIPHER="AES-256-GCM" ;;
esac
case "${ENABLE_IPV6,,}" in
    0|off|false|no) ENABLE_IPV6="0" ;;
    *) ENABLE_IPV6="1" ;;
esac
case "${CLIENT_TO_CLIENT,,}" in
    1|on|true|yes) CLIENT_TO_CLIENT="1" ;;
    *) CLIENT_TO_CLIENT="0" ;;
esac
if [[ ! "${MSSFIX}" =~ ^[0-9]+$ ]] || (( MSSFIX < 1200 || MSSFIX > 1450 )); then
    MSSFIX="1240"
fi

# Cross-tool & live-socket port-conflict guard
if command -v python3 >/dev/null 2>&1; then
    CUR_INSTALLED="$(cd "${MODULE_DIR}" && python3 -m core.db get is_installed 2>/dev/null || echo '0')"
    CUR_PROTO=""
    CUR_PORT=""
    if [[ "${CUR_INSTALLED}" == "1" ]]; then
        CUR_PROTO="$(cd "${MODULE_DIR}" && python3 -m core.db get protocol 2>/dev/null || true)"
        CUR_PORT="$(cd "${MODULE_DIR}" && python3 -m core.db get port 2>/dev/null || true)"
    fi
    if ! PORT_ERR="$(cd "${MODULE_DIR}" && python3 -m core.ports "${PROTOCOL}" "${PORT}" "${CUR_PROTO}" "${CUR_PORT}" 2>&1)"; then
        echo -e "${RED}[✖] ${PORT_ERR}${NC}"
        exit 1
    fi
fi

echo -e "${CYAN}[*]${NC} Installing OpenVPN core packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
echo iptables-persistent iptables-persistent/autosave_v4 boolean true | debconf-set-selections 2>/dev/null || true
echo iptables-persistent iptables-persistent/autosave_v6 boolean true | debconf-set-selections 2>/dev/null || true
apt-get install -y openvpn openssl iptables iptables-persistent iproute2 curl wget python3 sqlite3 cron qrencode

mkdir -p "${EASYRSA_DIR}" "${CONFIGS_DIR}" "${MODULE_DIR}/data" /etc/openvpn/server/auth /var/log/openvpn

echo -e "${CYAN}[*]${NC} Initializing Easy-RSA v${EASYRSA_VER} PKI..."
if [[ ! -x "${EASYRSA_DIR}/easyrsa" ]]; then
    if ! curl -fsSL "https://github.com/OpenVPN/easy-rsa/releases/download/v${EASYRSA_VER}/EasyRSA-${EASYRSA_VER}.tgz" \
        | tar -xz -C "${EASYRSA_DIR}" --strip-components=1; then
        echo -e "${RED}[✖] Failed to download Easy-RSA v${EASYRSA_VER}.${NC}"
        exit 1
    fi
fi

cd "${EASYRSA_DIR}" || exit 1
if [[ ! -f "${EASYRSA_DIR}/pki/ca.crt" ]]; then
    ./easyrsa --batch init-pki
    ./easyrsa --batch build-ca nopass
    ./easyrsa --batch build-server-full server nopass
    ./easyrsa --batch gen-crl
fi
if [[ ! -f "${EASYRSA_DIR}/pki/issued/bui-client.crt" ]]; then
    ./easyrsa --batch build-client-full bui-client nopass
fi

echo -e "${CYAN}[*]${NC} Preparing DH parameters & TLS-Crypt key..."
if [[ ! -f /etc/openvpn/server/dh.pem ]]; then
    openssl dhparam -dsaparam -out /etc/openvpn/server/dh.pem 2048
fi
cp pki/ca.crt pki/issued/server.crt pki/private/server.key pki/crl.pem /etc/openvpn/server/
if [[ ! -f /etc/openvpn/server/tc.key ]]; then
    openvpn --genkey secret /etc/openvpn/server/tc.key
fi
chmod 644 /etc/openvpn/server/crl.pem

echo -e "${CYAN}[*]${NC} Deploying username+password auth & disconnect traffic hooks..."
cat > /etc/openvpn/server/auth/verify.sh <<'EOF_V'
#!/usr/bin/env bash
user="$(head -n 1 "$1")"
pass="$(tail -n 1 "$1")"
[[ -z "${user}" || -z "${pass}" ]] && exit 1
line="$(awk -F':' -v u="${user}" -v p="${pass}" 'tolower($1)==tolower(u) && $2==p {print; exit}' /etc/openvpn/server/auth/users.db 2>/dev/null)"
if [[ -n "${line}" ]]; then
    db_user="$(printf '%s' "${line}" | cut -d':' -f1)"
    status="$(printf '%s' "${line}" | cut -d':' -f4)"
    if [[ "${status}" == "active" ]]; then
        user_lim="$(printf '%s' "${line}" | cut -d':' -f5 | tr -cd '0-9')"
        user_lim="${user_lim:-0}"
        max_conn=0
        if [[ -f /etc/openvpn/server/auth/max_conn ]]; then
            max_conn="$(tr -cd '0-9' < /etc/openvpn/server/auth/max_conn)"
            max_conn="${max_conn:-0}"
        fi
        eff_lim="${max_conn}"
        if (( user_lim >= 1 )); then
            eff_lim="${user_lim}"
        fi
        if (( eff_lim >= 1 )) && [[ -f /var/log/openvpn/status.log ]]; then
            active_cnt="$(awk -F',' -v u="${db_user}" '$1=="CLIENT_LIST" && tolower($2)==tolower(u) {c++} END {print c+0}' /var/log/openvpn/status.log 2>/dev/null || echo 0)"
            if (( active_cnt >= eff_lim )); then
                exit 1
            fi
        fi
        exit 0
    fi
fi
exit 1
EOF_V
chmod +x /etc/openvpn/server/auth/verify.sh
rm -f /etc/openvpn/server/auth/connect.sh
echo "${MAX_CONN_VAL}" > /etc/openvpn/server/auth/max_conn
chmod 644 /etc/openvpn/server/auth/max_conn
touch /etc/openvpn/server/auth/users.db
chmod 644 /etc/openvpn/server/auth/users.db

cat > /etc/openvpn/server/disconnect.sh <<EOF_D
#!/usr/bin/env bash
cd "${MODULE_DIR}" && python3 -m core.db add-traffic "\${common_name:-}" "\${bytes_received:-0}" "\${bytes_sent:-0}" >/dev/null 2>&1 || true
EOF_D
chmod +x /etc/openvpn/server/disconnect.sh

# Detect True VPS Public IPv4 using main routing table interface (WARP-safe)
ETH="$(ip -4 route show table main 2>/dev/null | awk '/^default/ {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
PUBLIC_IP=""
if [[ -n "${ETH}" ]]; then
    PUBLIC_IP="$(curl --interface "${ETH}" -4 -fsSL --max-time 5 https://api.ipify.org 2>/dev/null || curl --interface "${ETH}" -4 -fsSL --max-time 5 https://ifconfig.me 2>/dev/null || true)"
    if [[ -z "${PUBLIC_IP}" ]]; then
        PUBLIC_IP="$(ip -4 addr show dev "${ETH}" scope global 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1 | head -n 1)"
    fi
fi
PUBLIC_IP="${PUBLIC_IP:-127.0.0.1}"

echo -e "${CYAN}[*]${NC} Writing /etc/openvpn/server/server.conf (${PROTOCOL^^} :${PORT})..."
cat > /etc/openvpn/server/server.conf <<EOCONF
port ${PORT}
proto ${PROTOCOL}
dev tun
ca ca.crt
cert server.crt
key server.key
dh dh.pem
tls-crypt tc.key
crl-verify crl.pem
server 10.8.0.0 255.255.255.0
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS ${DNS1}"
EOCONF

if [[ "${ENABLE_IPV6}" == "1" ]]; then
    cat >> /etc/openvpn/server/server.conf <<'EOIPV6'
server-ipv6 fd42:42:42:42::/112
push "route-ipv6 2000::/3"
EOIPV6
fi
if [[ -n "${DNS2}" && "${DNS2}" != "None" ]]; then
    echo "push \"dhcp-option DNS ${DNS2}\"" >> /etc/openvpn/server/server.conf
fi
if [[ "${PROTOCOL}" == "udp" ]]; then
    echo "multihome" >> /etc/openvpn/server/server.conf
fi
# Always allow duplicate-cn so verify.sh can enforce per-user max_devices overrides cleanly
echo "duplicate-cn" >> /etc/openvpn/server/server.conf
if [[ "${CLIENT_TO_CLIENT}" == "1" ]]; then
    echo "client-to-client" >> /etc/openvpn/server/server.conf
fi

cat >> /etc/openvpn/server/server.conf <<EOCONF
mssfix ${MSSFIX}
keepalive 10 120
cipher ${CIPHER}
data-ciphers ${CIPHER}:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
persist-key
persist-tun
script-security 2
auth-user-pass-verify /etc/openvpn/server/auth/verify.sh via-file
username-as-common-name
client-disconnect /etc/openvpn/server/disconnect.sh
management 127.0.0.1 7505
status /var/log/openvpn/status.log 5
status-version 2
verb 3
EOCONF

echo -e "${CYAN}[*]${NC} Configuring kernel forwarding, NAT (IPv4 & IPv6), and firewall..."
cat > /etc/sysctl.d/99-openvpn.conf <<'EOF'
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
net.ipv6.conf.all.accept_ra=2
net.ipv6.conf.default.accept_ra=2
net.ipv4.conf.all.rp_filter=2
net.ipv4.conf.default.rp_filter=2
EOF
sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-openvpn.conf >/dev/null 2>&1 || true

iptables -C FORWARD -i tun+ -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i tun+ -j ACCEPT
iptables -C FORWARD -o tun+ -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -o tun+ -j ACCEPT
iptables -C FORWARD -s 10.8.0.0/24 -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -s 10.8.0.0/24 -j ACCEPT
iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -j MASQUERADE 2>/dev/null || iptables -t nat -I POSTROUTING 1 -s 10.8.0.0/24 -j MASQUERADE

ip6tables -C FORWARD -i tun+ -j ACCEPT 2>/dev/null || ip6tables -I FORWARD 1 -i tun+ -j ACCEPT
ip6tables -C FORWARD -o tun+ -j ACCEPT 2>/dev/null || ip6tables -I FORWARD 1 -o tun+ -j ACCEPT
ip6tables -C FORWARD -s fd42:42:42:42::/112 -j ACCEPT 2>/dev/null || ip6tables -I FORWARD 1 -s fd42:42:42:42::/112 -j ACCEPT
ip6tables -t nat -C POSTROUTING -s fd42:42:42:42::/112 -j MASQUERADE 2>/dev/null || ip6tables -t nat -I POSTROUTING 1 -s fd42:42:42:42::/112 -j MASQUERADE

if command -v ufw >/dev/null 2>&1; then
    sed -i 's/DEFAULT_FORWARD_POLICY="DROP"/DEFAULT_FORWARD_POLICY="ACCEPT"/' /etc/default/ufw 2>/dev/null || true
    ufw allow "${PORT}/${PROTOCOL}" >/dev/null 2>&1 || true
    ufw reload >/dev/null 2>&1 || true
fi

netfilter-persistent save >/dev/null 2>&1 || true

# 1-minute expiry & data-limit enforcement cron
if command -v crontab >/dev/null 2>&1; then
    (crontab -l 2>/dev/null | grep -v "bluefalcon/openvpn" || true; \
     echo "* * * * * cd ${MODULE_DIR} && python3 -m core.expiry >/dev/null 2>&1") | crontab -
fi

# Persist settings into isolated openvpn.db
(cd "${MODULE_DIR}" && python3 -m core.db set-install "${PROTOCOL}" "${PORT}" "${DNS1}" "${DNS2}" "${CONN_LIMIT}" "${PUBLIC_IP}" 1 "${CIPHER}" "${ENABLE_IPV6}" "${CLIENT_TO_CLIENT}" "${MSSFIX}")
(cd "${MODULE_DIR}" && python3 -m core.db sync-auth)

# Regenerate any existing user .ovpn files so Protocol/Port updates stay in sync
REBUILT=0
while IFS=$'\t' read -r existing_user existing_pass; do
    [[ -z "${existing_user}" || -z "${existing_pass}" ]] && continue
    bash "${SCRIPT_DIR}/client_ops.sh" build_client "${existing_user}" "${existing_pass}" >/dev/null 2>&1 || true
    ((REBUILT++))
done < <(cd "${MODULE_DIR}" && python3 -m core.db list-rebuild 2>/dev/null || true)

if (( REBUILT > 0 )); then
    echo -e "${CYAN}[i]${NC} Updated ${REBUILT} existing user .ovpn file(s) with current Protocol/Port."
    echo -e "    Users must re-import their .ovpn config if Protocol or Port changed."
fi

systemctl enable openvpn-server@server >/dev/null 2>&1 || true
systemctl restart openvpn-server@server
sleep 2

if systemctl is-active --quiet openvpn-server@server; then
    echo -e "${GREEN}[✔] OpenVPN server deployed and running on ${PUBLIC_IP}:${PORT} (${PROTOCOL^^})!${NC}"
else
    echo -e "${RED}[✖] openvpn-server@server failed to start. Recent logs:${NC}"
    journalctl -u openvpn-server@server -n 20 --no-pager || true
    exit 1
fi
