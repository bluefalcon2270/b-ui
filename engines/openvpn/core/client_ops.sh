#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon OpenVPN Server — Client Certificate & Engine Operations
# Version: v1.12
# Usage: client_ops.sh <build_client <user> <pass> | revoke_cert <user> | purge_engine>
# ==============================================================================

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
MODULE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
readonly MODULE_DIR
readonly EASYRSA_DIR="${MODULE_DIR}/easy-rsa"
readonly CONFIGS_DIR="${MODULE_DIR}/configs"

readonly GREEN='\033[0;32m'
readonly RED='\033[0;31m'
readonly CYAN='\033[0;36m'
readonly NC='\033[0m'

if [[ "${EUID}" -ne 0 ]]; then
    echo -e "${RED}[✖] Root privileges required.${NC}"
    exit 1
fi

build_client() {
    local user="${1:-}"
    local pass="${2:-}"
    if [[ -z "${user}" || -z "${pass}" ]]; then
        echo -e "${RED}[✖] Username and password are required.${NC}"
        exit 1
    fi

    if [[ ! -x "${EASYRSA_DIR}/easyrsa" ]]; then
        echo -e "${RED}[✖] Easy-RSA PKI not initialized. Install OpenVPN server first.${NC}"
        exit 1
    fi

    local pub_ip proto port cipher
    pub_ip="$(cd "${MODULE_DIR}" && python3 -m core.db get public_ip)"
    proto="$(cd "${MODULE_DIR}" && python3 -m core.db get protocol)"
    port="$(cd "${MODULE_DIR}" && python3 -m core.db get port)"
    cipher="$(cd "${MODULE_DIR}" && python3 -m core.db get cipher 2>/dev/null || echo 'AES-256-GCM')"
    [[ -z "${cipher}" ]] && cipher="AES-256-GCM"

    if [[ -z "${pub_ip}" || "${pub_ip}" == "127.0.0.1" ]]; then
        local eth
        eth="$(ip -4 route show table main 2>/dev/null | awk '/^default/ {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
        pub_ip="$(curl --interface "${eth}" -4 -fsSL --max-time 5 https://api.ipify.org 2>/dev/null || echo '127.0.0.1')"
    fi

    cd "${EASYRSA_DIR}" || exit 1
    local shared_cn="bui-client"
    if [[ ! -f "pki/issued/${shared_cn}.crt" ]]; then
        ./easyrsa --batch build-client-full "${shared_cn}" nopass >/dev/null 2>&1
    fi

    mkdir -p "${CONFIGS_DIR}"
    local out_file="${CONFIGS_DIR}/${user}.ovpn"
    cat > "${out_file}" <<EOCONF
client
dev tun
proto ${proto:-udp}
remote ${pub_ip} ${port:-1194}
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
cipher ${cipher}
ignore-unknown-option block-outside-dns
block-outside-dns
auth-user-pass
<auth-user-pass>
${user}
${pass}
</auth-user-pass>
<ca>
$(cat /etc/openvpn/server/ca.crt)
</ca>
<cert>
$(sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' "pki/issued/${shared_cn}.crt")
</cert>
<key>
$(sed -n '/BEGIN PRIVATE KEY/,/END PRIVATE KEY/p' "pki/private/${shared_cn}.key")
</key>
<tls-crypt>
$(cat /etc/openvpn/server/tc.key)
</tls-crypt>
EOCONF
    chmod 600 "${out_file}"
    echo -e "${GREEN}[✔]${NC} Generated client config: ${out_file}"
}

revoke_cert() {
    local user="${1:-}"
    [[ -z "${user}" ]] && exit 1

    if [[ "${user}" != "bui-client" && -x "${EASYRSA_DIR}/easyrsa" && -f "${EASYRSA_DIR}/pki/issued/${user}.crt" ]]; then
        cd "${EASYRSA_DIR}" || exit 1
        ./easyrsa --batch revoke "${user}" >/dev/null 2>&1 || true
        ./easyrsa --batch gen-crl >/dev/null 2>&1 || true
        cp -f pki/crl.pem /etc/openvpn/server/crl.pem 2>/dev/null || true
        chmod 644 /etc/openvpn/server/crl.pem 2>/dev/null || true
    fi
    rm -f "${CONFIGS_DIR}/${user}.ovpn"
    echo -e "${GREEN}[✔]${NC} Removed config for '${user}'."
}

purge_engine() {
    echo -e "${CYAN}[*]${NC} Stopping OpenVPN server..."
    systemctl disable --now openvpn-server@server >/dev/null 2>&1 || true

    if command -v crontab >/dev/null 2>&1; then
        (crontab -l 2>/dev/null | grep -v "bluefalcon/openvpn" || true) | crontab - 2>/dev/null || true
    fi

    echo -e "${CYAN}[*]${NC} Removing OpenVPN server configs, PKI, and client profiles..."
    rm -rf /etc/openvpn/server/* /etc/sysctl.d/99-openvpn.conf /var/log/openvpn/status.log
    rm -rf "${EASYRSA_DIR}" "${CONFIGS_DIR}"
    (cd "${MODULE_DIR}" && python3 -m core.db reset) || true
    echo -e "${GREEN}[✔] OpenVPN server engine removed cleanly.${NC}"
}

cmd="${1:-}"
shift || true
case "${cmd}" in
    build_client) build_client "${1:-}" "${2:-}" ;;
    revoke_cert)  revoke_cert "${1:-}" ;;
    purge_engine) purge_engine ;;
    *)
        echo "Usage: $0 <build_client <user> <pass>|revoke_cert <user>|purge_engine>"
        exit 1
        ;;
esac
