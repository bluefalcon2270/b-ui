#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon AmneziaWG Server — Interface Up/Down & Dual-Stack NAT Helper
# Version: v1.1
# Invoked by bluefalcon-amneziawg.service (ExecStartPost / ExecStopPost).
# ==============================================================================

set -uo pipefail

readonly IFACE="awg0"
readonly AWG_BIN="/usr/local/bin/awg"
readonly AWG_CONF="/etc/amnezia/amneziawg/awg0.conf"
readonly SOCK_FILE="/var/run/amneziawg/${IFACE}.sock"

apply_nat() {
    iptables -C FORWARD -i "${IFACE}" -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "${IFACE}" -j ACCEPT
    iptables -C FORWARD -o "${IFACE}" -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -o "${IFACE}" -j ACCEPT
    iptables -t nat -C POSTROUTING -s 10.99.0.0/24 -j MASQUERADE 2>/dev/null || iptables -t nat -I POSTROUTING 1 -s 10.99.0.0/24 -j MASQUERADE

    if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -C FORWARD -i "${IFACE}" -j ACCEPT 2>/dev/null || ip6tables -I FORWARD 1 -i "${IFACE}" -j ACCEPT || true
        ip6tables -C FORWARD -o "${IFACE}" -j ACCEPT 2>/dev/null || ip6tables -I FORWARD 1 -o "${IFACE}" -j ACCEPT || true
        ip6tables -t nat -C POSTROUTING -s fd99:bf:99::/64 -j MASQUERADE 2>/dev/null || ip6tables -t nat -I POSTROUTING 1 -s fd99:bf:99::/64 -j MASQUERADE || true
    fi
}

remove_nat() {
    iptables -D FORWARD -i "${IFACE}" -j ACCEPT 2>/dev/null || true
    iptables -D FORWARD -o "${IFACE}" -j ACCEPT 2>/dev/null || true
    iptables -t nat -D POSTROUTING -s 10.99.0.0/24 -j MASQUERADE 2>/dev/null || true

    if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -D FORWARD -i "${IFACE}" -j ACCEPT 2>/dev/null || true
        ip6tables -D FORWARD -o "${IFACE}" -j ACCEPT 2>/dev/null || true
        ip6tables -t nat -D POSTROUTING -s fd99:bf:99::/64 -j MASQUERADE 2>/dev/null || true
    fi
}

cmd_up() {
    local waited=0
    while [[ ! -S "${SOCK_FILE}" ]] && (( waited < 50 )); do
        sleep 0.1
        ((waited++))
    done

    if [[ ! -S "${SOCK_FILE}" ]]; then
        echo "[✖] Timed out waiting for ${SOCK_FILE}." >&2
        exit 1
    fi

    local awg_cmd="${AWG_BIN}"
    [[ -x "${awg_cmd}" ]] || awg_cmd="$(command -v awg || true)"
    if [[ -z "${awg_cmd}" ]]; then
        echo "[✖] awg binary not found." >&2
        exit 1
    fi

    "${awg_cmd}" setconf "${IFACE}" "${AWG_CONF}"
    ip -4 addr replace 10.99.0.1/24 dev "${IFACE}"
    ip -6 addr replace fd99:bf:99::1/64 dev "${IFACE}" 2>/dev/null || true
    ip link set mtu 1280 up dev "${IFACE}"
    apply_nat
}

cmd_down() {
    remove_nat
    ip link delete dev "${IFACE}" 2>/dev/null || true
    rm -f "${SOCK_FILE}" 2>/dev/null || true
}

case "${1:-}" in
    up)   cmd_up ;;
    down) cmd_down ;;
    *)
        echo "Usage: $0 <up|down>"
        exit 1
        ;;
esac
