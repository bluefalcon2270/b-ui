#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon AmneziaWG Server — Peer & Engine Operations
# Version: v1.1
# Usage:
#   peer_ops.sh add_peer <sys_name> <ip_v4> <ip_v6>
#   peer_ops.sh rebuild_peer <sys_name> <ip_v4> <ip_v6> [status]
#   peer_ops.sh rebuild_all_clients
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
readonly AWG_BIN="/usr/local/bin/awg"
readonly AWG_CONF="/etc/amnezia/amneziawg/awg0.conf"
readonly KEYS_DIR="${MODULE_DIR}/keys"
readonly CONFIGS_DIR="${MODULE_DIR}/configs"
readonly SERVICE_NAME="bluefalcon-amneziawg"
readonly SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

readonly GREEN='\033[0;32m'
readonly RED='\033[0;31m'
readonly CYAN='\033[0;36m'
readonly NC='\033[0m'

if [[ "${EUID}" -ne 0 ]]; then
    echo -e "${RED}[✖] Root privileges required.${NC}"
    exit 1
fi

write_client_conf() {
    local name="$1" priv="$2" psk="$3" ip_v4="$4" ip_v6="$5"
    local srv_pub pub_ip port dns1 dns2 dns_line stealth_lines keepalive

    srv_pub="$(cat "${KEYS_DIR}/server_public.key")"
    pub_ip="$(cd "${MODULE_DIR}" && python3 -m core.db get public_ip)"
    port="$(cd "${MODULE_DIR}" && python3 -m core.db get port)"
    dns1="$(cd "${MODULE_DIR}" && python3 -m core.db get dns)"
    dns2="$(cd "${MODULE_DIR}" && python3 -m core.db get dns2)"
    dns_line="${dns1:-1.1.1.1}"
    [[ -n "${dns2}" && "${dns2}" != "None" ]] && dns_line="${dns_line}, ${dns2}"
    stealth_lines="$(cd "${MODULE_DIR}" && python3 -m core.db stealth-lines client)"
    keepalive="$(cd "${MODULE_DIR}" && python3 -m core.db keepalive 2>/dev/null || echo 25)"

    mkdir -p "${CONFIGS_DIR}"
    {
        echo "[Interface]"
        echo "PrivateKey = ${priv}"
        echo "Address = ${ip_v4}/24, ${ip_v6}/128"
        echo "DNS = ${dns_line}"
        echo "MTU = 1280"
        printf '%s\n' "${stealth_lines}"
        echo ""
        echo "[Peer]"
        echo "PublicKey = ${srv_pub}"
        [[ -n "${psk}" ]] && echo "PresharedKey = ${psk}"
        echo "Endpoint = ${pub_ip}:${port:-51821}"
        echo "AllowedIPs = 0.0.0.0/0, ::/0"
        echo "PersistentKeepalive = ${keepalive}"
    } > "${CONFIGS_DIR}/${name}.conf"
    chmod 600 "${CONFIGS_DIR}/${name}.conf"
}

add_peer() {
    local name="${1:-}"
    local ip_v4="${2:-}"
    local ip_v6="${3:-}"
    if [[ -z "${name}" || -z "${ip_v4}" || -z "${ip_v6}" ]]; then
        echo -e "${RED}[✖] Usage: add_peer <name> <ip_v4> <ip_v6>${NC}" >&2
        exit 1
    fi
    if [[ ! -f "${KEYS_DIR}/server_public.key" || ! -f "${AWG_CONF}" ]]; then
        echo -e "${RED}[✖] AmneziaWG server is not initialized.${NC}" >&2
        exit 1
    fi

    mkdir -p "${KEYS_DIR}" "${CONFIGS_DIR}"
    local priv pub psk
    priv="$("${AWG_BIN}" genkey)"
    pub="$(printf '%s' "${priv}" | "${AWG_BIN}" pubkey)"
    psk="$("${AWG_BIN}" genpsk)"

    printf '%s\n' "${priv}" > "${KEYS_DIR}/${name}_private.key"
    printf '%s\n' "${pub}"  > "${KEYS_DIR}/${name}_public.key"
    printf '%s\n' "${psk}"  > "${KEYS_DIR}/${name}_preshared.key"

    sed -i "/^# BEGIN_PEER ${name}$/,/^# END_PEER ${name}$/d" "${AWG_CONF}" 2>/dev/null || true
    cat >> "${AWG_CONF}" <<EOF

# BEGIN_PEER ${name}
[Peer]
PublicKey = ${pub}
PresharedKey = ${psk}
AllowedIPs = ${ip_v4}/32, ${ip_v6}/128
# END_PEER ${name}
EOF

    "${AWG_BIN}" set awg0 peer "${pub}" preshared-key "${KEYS_DIR}/${name}_preshared.key" allowed-ips "${ip_v4}/32,${ip_v6}/128" 2>/dev/null || true

    write_client_conf "${name}" "${priv}" "${psk}" "${ip_v4}" "${ip_v6}"
    echo "PUBKEY=${pub}"
}

pause_peer() {
    local pub="${1:-}"
    [[ -n "${pub}" ]] && "${AWG_BIN}" set awg0 peer "${pub}" remove 2>/dev/null || true
}

resume_peer() {
    local name="${1:-}"
    local pub="${2:-}"
    local ip_v4="${3:-}"
    local ip_v6="${4:-}"
    local psk_file="${KEYS_DIR}/${name}_preshared.key"
    if [[ -n "${pub}" && -f "${psk_file}" ]]; then
        "${AWG_BIN}" set awg0 peer "${pub}" preshared-key "${psk_file}" allowed-ips "${ip_v4}/32,${ip_v6}/128" 2>/dev/null || true
    elif [[ -n "${pub}" ]]; then
        "${AWG_BIN}" set awg0 peer "${pub}" allowed-ips "${ip_v4}/32,${ip_v6}/128" 2>/dev/null || true
    fi
}

delete_peer() {
    local name="${1:-}"
    local pub="${2:-}"
    [[ -n "${pub}" ]] && "${AWG_BIN}" set awg0 peer "${pub}" remove 2>/dev/null || true
    [[ -f "${AWG_CONF}" && -n "${name}" ]] && sed -i "/^# BEGIN_PEER ${name}$/,/^# END_PEER ${name}$/d" "${AWG_CONF}" 2>/dev/null || true
    rm -f "${KEYS_DIR}/${name}_private.key" "${KEYS_DIR}/${name}_public.key" "${KEYS_DIR}/${name}_preshared.key" "${CONFIGS_DIR}/${name}.conf"
    echo -e "${GREEN}[✔]${NC} Deleted AmneziaWG user '${name}'."
}

rebuild_peer() {
    local name="${1:-}"
    local ip_v4="${2:-}"
    local ip_v6="${3:-}"
    local status="${4:-active}"
    [[ -z "${name}" || -z "${ip_v4}" || -z "${ip_v6}" ]] && return 1
    [[ -f "${KEYS_DIR}/${name}_private.key" && -f "${KEYS_DIR}/${name}_public.key" && -f "${KEYS_DIR}/server_public.key" ]] || return 1

    local priv pub psk=""
    priv="$(cat "${KEYS_DIR}/${name}_private.key")"
    pub="$(cat "${KEYS_DIR}/${name}_public.key")"
    [[ -f "${KEYS_DIR}/${name}_preshared.key" ]] && psk="$(cat "${KEYS_DIR}/${name}_preshared.key")"

    if [[ "${status}" != "paused" && -f "${AWG_CONF}" ]]; then
        sed -i "/^# BEGIN_PEER ${name}$/,/^# END_PEER ${name}$/d" "${AWG_CONF}" 2>/dev/null || true
        {
            echo ""
            echo "# BEGIN_PEER ${name}"
            echo "[Peer]"
            echo "PublicKey = ${pub}"
            [[ -n "${psk}" ]] && echo "PresharedKey = ${psk}"
            echo "AllowedIPs = ${ip_v4}/32, ${ip_v6}/128"
            echo "# END_PEER ${name}"
        } >> "${AWG_CONF}"
    fi

    write_client_conf "${name}" "${priv}" "${psk}" "${ip_v4}" "${ip_v6}"
}

rebuild_all_clients() {
    local count=0
    while IFS=$'\t' read -r u_name u_v4 u_v6 u_status; do
        [[ -z "${u_name}" ]] && continue
        [[ -f "${KEYS_DIR}/${u_name}_private.key" ]] || continue
        local priv psk=""
        priv="$(cat "${KEYS_DIR}/${u_name}_private.key")"
        [[ -f "${KEYS_DIR}/${u_name}_preshared.key" ]] && psk="$(cat "${KEYS_DIR}/${u_name}_preshared.key")"
        write_client_conf "${u_name}" "${priv}" "${psk}" "${u_v4}" "${u_v6}"
        ((count++))
    done < <(cd "${MODULE_DIR}" && python3 -m core.db list-rebuild 2>/dev/null || true)
    echo -e "${GREEN}[✔]${NC} Regenerated ${count} client config(s)."
}

purge_engine() {
    echo -e "${CYAN}[*]${NC} Stopping ${SERVICE_NAME} service (preserving WireGuard wg0 & WARP wgcf)..."
    systemctl disable --now "${SERVICE_NAME}" >/dev/null 2>&1 || true
    bash "${SCRIPT_DIR}/awg_up.sh" down >/dev/null 2>&1 || true
    rm -f "${SERVICE_FILE}"
    systemctl daemon-reload >/dev/null 2>&1 || true

    if command -v crontab >/dev/null 2>&1; then
        (crontab -l 2>/dev/null | grep -v "bluefalcon/amneziawg" || true) | crontab - 2>/dev/null || true
    fi

    rm -f "${AWG_CONF}" /etc/sysctl.d/99-amneziawg.conf
    rm -rf "${KEYS_DIR}" "${CONFIGS_DIR}"
    (cd "${MODULE_DIR}" && python3 -m core.db reset) || true
    echo -e "${GREEN}[✔] AmneziaWG server engine (awg0) removed cleanly.${NC}"
}

cmd="${1:-}"
shift || true
case "${cmd}" in
    add_peer)            add_peer "${1:-}" "${2:-}" "${3:-}" ;;
    rebuild_peer)        rebuild_peer "${1:-}" "${2:-}" "${3:-}" "${4:-active}" ;;
    rebuild_all_clients) rebuild_all_clients ;;
    pause_peer)          pause_peer "${1:-}" ;;
    resume_peer)         resume_peer "${1:-}" "${2:-}" "${3:-}" "${4:-}" ;;
    delete_peer)         delete_peer "${1:-}" "${2:-}" ;;
    purge_engine)        purge_engine ;;
    *)
        echo "Usage: $0 <add_peer|rebuild_peer|rebuild_all_clients|pause_peer|resume_peer|delete_peer|purge_engine>"
        exit 1
        ;;
esac
