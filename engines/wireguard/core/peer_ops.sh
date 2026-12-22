#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon WireGuard Server — Peer & Engine Operations
# Version: v1.3
# Usage:
#   peer_ops.sh add_peer <sys_name> <ip_v4> <ip_v6>
#   peer_ops.sh pause_peer <pub_key>
#   peer_ops.sh resume_peer <sys_name> <pub_key> <ip_v4> <ip_v6>
#   peer_ops.sh delete_peer <sys_name> <pub_key>
#   peer_ops.sh purge_engine
# ==============================================================================

set -uo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
MODULE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
readonly MODULE_DIR
readonly WG_CONF="/etc/wireguard/wg0.conf"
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

add_peer() {
    local name="${1:-}"
    local ip_v4="${2:-}"
    local ip_v6="${3:-}"
    if [[ -z "${name}" || -z "${ip_v4}" || -z "${ip_v6}" ]]; then
        echo -e "${RED}[✖] Usage: add_peer <name> <ip_v4> <ip_v6>${NC}" >&2
        exit 1
    fi
    if [[ ! -f "${KEYS_DIR}/server_public.key" || ! -f "${WG_CONF}" ]]; then
        echo -e "${RED}[✖] WireGuard server is not initialized.${NC}" >&2
        exit 1
    fi

    mkdir -p "${KEYS_DIR}" "${CONFIGS_DIR}"
    local priv pub psk srv_pub pub_ip port dns1 dns2 dns_line
    priv="$(wg genkey)"
    pub="$(printf '%s' "${priv}" | wg pubkey)"
    psk="$(wg genpsk)"

    printf '%s\n' "${priv}" > "${KEYS_DIR}/${name}_private.key"
    printf '%s\n' "${pub}"  > "${KEYS_DIR}/${name}_public.key"
    printf '%s\n' "${psk}"  > "${KEYS_DIR}/${name}_preshared.key"

    srv_pub="$(cat "${KEYS_DIR}/server_public.key")"
    pub_ip="$(cd "${MODULE_DIR}" && python3 -m core.db get public_ip)"
    port="$(cd "${MODULE_DIR}" && python3 -m core.db get port)"
    dns1="$(cd "${MODULE_DIR}" && python3 -m core.db get dns)"
    dns2="$(cd "${MODULE_DIR}" && python3 -m core.db get dns2)"
    dns_line="${dns1:-1.1.1.1}"
    [[ -n "${dns2}" && "${dns2}" != "None" ]] && dns_line="${dns_line}, ${dns2}"

    # Remove any stale block for this name before appending
    sed -i "/^# BEGIN_PEER ${name}$/,/^# END_PEER ${name}$/d" "${WG_CONF}" 2>/dev/null || true

    cat >> "${WG_CONF}" <<EOF

# BEGIN_PEER ${name}
[Peer]
PublicKey = ${pub}
PresharedKey = ${psk}
AllowedIPs = ${ip_v4}/32, ${ip_v6}/128
# END_PEER ${name}
EOF

    wg set wg0 peer "${pub}" preshared-key "${KEYS_DIR}/${name}_preshared.key" allowed-ips "${ip_v4}/32,${ip_v6}/128" 2>/dev/null || true

    cat > "${CONFIGS_DIR}/${name}.conf" <<EOF
[Interface]
PrivateKey = ${priv}
Address = ${ip_v4}/24, ${ip_v6}/128
DNS = ${dns_line}
MTU = 1280

[Peer]
PublicKey = ${srv_pub}
PresharedKey = ${psk}
Endpoint = ${pub_ip}:${port:-51820}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
EOF
    chmod 600 "${CONFIGS_DIR}/${name}.conf"
    echo "PUBKEY=${pub}"
}

pause_peer() {
    local pub="${1:-}"
    [[ -n "${pub}" ]] && wg set wg0 peer "${pub}" remove 2>/dev/null || true
}

resume_peer() {
    local name="${1:-}"
    local pub="${2:-}"
    local ip_v4="${3:-}"
    local ip_v6="${4:-}"
    local psk_file="${KEYS_DIR}/${name}_preshared.key"
    if [[ -n "${pub}" && -f "${psk_file}" ]]; then
        wg set wg0 peer "${pub}" preshared-key "${psk_file}" allowed-ips "${ip_v4}/32,${ip_v6}/128" 2>/dev/null || true
    elif [[ -n "${pub}" ]]; then
        wg set wg0 peer "${pub}" allowed-ips "${ip_v4}/32,${ip_v6}/128" 2>/dev/null || true
    fi
}

delete_peer() {
    local name="${1:-}"
    local pub="${2:-}"
    [[ -n "${pub}" ]] && wg set wg0 peer "${pub}" remove 2>/dev/null || true
    [[ -f "${WG_CONF}" && -n "${name}" ]] && sed -i "/^# BEGIN_PEER ${name}$/,/^# END_PEER ${name}$/d" "${WG_CONF}" 2>/dev/null || true
    rm -f "${KEYS_DIR}/${name}_private.key" "${KEYS_DIR}/${name}_public.key" "${KEYS_DIR}/${name}_preshared.key" "${CONFIGS_DIR}/${name}.conf"
    echo -e "${GREEN}[✔]${NC} Deleted WireGuard peer '${name}'."
}

purge_engine() {
    echo -e "${CYAN}[*]${NC} Stopping wg-quick@wg0 service (preserving any WARP wgcf config)..."
    systemctl disable --now wg-quick@wg0 >/dev/null 2>&1 || true
    wg-quick down wg0 >/dev/null 2>&1 || true
    ip link delete wg0 >/dev/null 2>&1 || true

    if command -v crontab >/dev/null 2>&1; then
        (crontab -l 2>/dev/null | grep -v "bluefalcon/wireguard" || true) | crontab - 2>/dev/null || true
    fi

    rm -f "${WG_CONF}" /etc/sysctl.d/99-wireguard.conf
    rm -rf "${KEYS_DIR}" "${CONFIGS_DIR}"
    (cd "${MODULE_DIR}" && python3 -m core.db reset) || true
    echo -e "${GREEN}[✔] WireGuard server engine (wg0) removed cleanly.${NC}"
}

rebuild_peer() {
    local name="${1:-}"
    local ip_v4="${2:-}"
    local ip_v6="${3:-}"
    local status="${4:-active}"
    [[ -z "${name}" || -z "${ip_v4}" || -z "${ip_v6}" ]] && return 1
    [[ -f "${KEYS_DIR}/${name}_private.key" && -f "${KEYS_DIR}/${name}_public.key" && -f "${KEYS_DIR}/server_public.key" ]] || return 1

    local priv pub psk="" srv_pub pub_ip port dns1 dns2 dns_line
    priv="$(cat "${KEYS_DIR}/${name}_private.key")"
    pub="$(cat "${KEYS_DIR}/${name}_public.key")"
    [[ -f "${KEYS_DIR}/${name}_preshared.key" ]] && psk="$(cat "${KEYS_DIR}/${name}_preshared.key")"
    srv_pub="$(cat "${KEYS_DIR}/server_public.key")"
    pub_ip="$(cd "${MODULE_DIR}" && python3 -m core.db get public_ip)"
    port="$(cd "${MODULE_DIR}" && python3 -m core.db get port)"
    dns1="$(cd "${MODULE_DIR}" && python3 -m core.db get dns)"
    dns2="$(cd "${MODULE_DIR}" && python3 -m core.db get dns2)"
    dns_line="${dns1:-1.1.1.1}"
    [[ -n "${dns2}" && "${dns2}" != "None" ]] && dns_line="${dns_line}, ${dns2}"

    if [[ "${status}" != "paused" && -f "${WG_CONF}" ]]; then
        sed -i "/^# BEGIN_PEER ${name}$/,/^# END_PEER ${name}$/d" "${WG_CONF}" 2>/dev/null || true
        {
            echo ""
            echo "# BEGIN_PEER ${name}"
            echo "[Peer]"
            echo "PublicKey = ${pub}"
            [[ -n "${psk}" ]] && echo "PresharedKey = ${psk}"
            echo "AllowedIPs = ${ip_v4}/32, ${ip_v6}/128"
            echo "# END_PEER ${name}"
        } >> "${WG_CONF}"
    fi

    mkdir -p "${CONFIGS_DIR}"
    {
        echo "[Interface]"
        echo "PrivateKey = ${priv}"
        echo "Address = ${ip_v4}/24, ${ip_v6}/128"
        echo "DNS = ${dns_line}"
        echo "MTU = 1280"
        echo ""
        echo "[Peer]"
        echo "PublicKey = ${srv_pub}"
        [[ -n "${psk}" ]] && echo "PresharedKey = ${psk}"
        echo "Endpoint = ${pub_ip}:${port:-51820}"
        echo "AllowedIPs = 0.0.0.0/0, ::/0"
        echo "PersistentKeepalive = 25"
    } > "${CONFIGS_DIR}/${name}.conf"
    chmod 600 "${CONFIGS_DIR}/${name}.conf"
}

cmd="${1:-}"
shift || true
case "${cmd}" in
    add_peer)     add_peer "${1:-}" "${2:-}" "${3:-}" ;;
    rebuild_peer) rebuild_peer "${1:-}" "${2:-}" "${3:-}" "${4:-active}" ;;
    pause_peer)   pause_peer "${1:-}" ;;
    resume_peer)  resume_peer "${1:-}" "${2:-}" "${3:-}" "${4:-}" ;;
    delete_peer)  delete_peer "${1:-}" "${2:-}" ;;
    purge_engine) purge_engine ;;
    *)
        echo "Usage: $0 <add_peer|rebuild_peer|pause_peer|resume_peer|delete_peer|purge_engine>"
        exit 1
        ;;
esac
