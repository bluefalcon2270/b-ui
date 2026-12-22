#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon AmneziaWG Server — Dual-Stack Server Engine Installer
# Version: v1.12
# Usage: setup_server.sh [port|random] [dns1] [dns2] [stealth_mode] [i1_mode] [i1_sni] [regen_stealth]
# ==============================================================================

set -uo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
MODULE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
readonly MODULE_DIR
readonly AWG_DIR="/etc/amnezia/amneziawg"
readonly AWG_CONF="${AWG_DIR}/awg0.conf"
readonly KEYS_DIR="${MODULE_DIR}/keys"
readonly CONFIGS_DIR="${MODULE_DIR}/configs"
readonly SERVICE_NAME="bluefalcon-amneziawg"
readonly SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

# Pinned tested upstream AmneziaWG v3.1 tags (overridable via env)
readonly AWG_GO_TAG="${BF_AWG_GO_TAG:-v3.1.20261116}"
readonly AWG_TOOLS_TAG="${BF_AWG_TOOLS_TAG:-v3.1.20260812}"
readonly GO_TOOLCHAIN_VER="${BF_GO_VERSION:-1.25.6}"

readonly GREEN='\033[0;32m'
readonly RED='\033[0;31m'
readonly CYAN='\033[0;36m'
readonly YELLOW='\033[1;33m'
readonly NC='\033[0m'

if [[ "${EUID}" -ne 0 ]]; then
    echo -e "${RED}[✖] Root privileges required.${NC}"
    exit 1
fi

PORT="${1:-random}"
DNS1="${2:-1.1.1.1}"
DNS2="${3:-1.0.0.1}"
STEALTH_MODE="${4:-awg31}"
I1_MODE="${5:-off}"
I1_SNI="${6:-www.microsoft.com}"
REGEN_STEALTH="${7:-0}"

if [[ -z "${PORT}" || "${PORT,,}" == "random" ]]; then
    PORT="$(cd "${MODULE_DIR}" && python3 -m core.ports random 2>/dev/null || echo 44321)"
fi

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

install_awg_binaries() {
    local need_go_bin=0 need_tools_bin=0
    [[ ! -x /usr/local/bin/amneziawg-go ]] && need_go_bin=1
    [[ ! -x /usr/local/bin/awg ]] && need_tools_bin=1

    if (( need_go_bin == 0 && need_tools_bin == 0 )); then
        echo -e "${GREEN}[✔]${NC} amneziawg-go & awg binaries already installed."
        return 0
    fi

    echo -e "${CYAN}[*]${NC} Installing build & runtime prerequisites..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y git curl ca-certificates build-essential pkg-config libmnl-dev qrencode iptables iproute2 python3 cron

    local build_tmp
    build_tmp="$(mktemp -d /tmp/bf-awg-build.XXXXXX)"
    trap 'rm -rf "${build_tmp}"' RETURN

    if (( need_tools_bin == 1 )); then
        echo -e "${CYAN}[*]${NC} Building amneziawg-tools (${AWG_TOOLS_TAG})..."
        git clone --depth 1 --branch "${AWG_TOOLS_TAG}" https://github.com/amnezia-vpn/amneziawg-tools.git "${build_tmp}/tools" \
            || git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-tools.git "${build_tmp}/tools" \
            || { echo -e "${RED}[✖] Failed to clone amneziawg-tools.${NC}"; return 1; }
        make -C "${build_tmp}/tools/src" wg \
            || { echo -e "${RED}[✖] Failed to compile amneziawg-tools (awg).${NC}"; return 1; }
        install -m 755 "${build_tmp}/tools/src/wg" /usr/local/bin/awg \
            || { echo -e "${RED}[✖] Failed to install /usr/local/bin/awg.${NC}"; return 1; }
        echo -e "${GREEN}[✔]${NC} Installed /usr/local/bin/awg"
    fi

    if (( need_go_bin == 1 )); then
        local go_bin=""
        if command -v go >/dev/null 2>&1; then
            local gver
            gver="$(go version 2>/dev/null | grep -oE 'go[0-9]+\.[0-9]+' | head -n1 | sed 's/^go//')"
            if [[ -n "${gver}" ]] && awk -v v="${gver}" 'BEGIN{split(v,a,"."); exit !(a[1]>1 || (a[1]==1 && a[2]>=25))}'; then
                go_bin="$(command -v go)"
            fi
        fi

        if [[ -z "${go_bin}" ]]; then
            local arch go_arch
            arch="$(uname -m)"
            case "${arch}" in
                x86_64|amd64)  go_arch="amd64" ;;
                aarch64|arm64) go_arch="arm64" ;;
                *)
                    echo -e "${RED}[✖] Unsupported CPU architecture for Go toolchain: ${arch}${NC}"
                    return 1
                    ;;
            esac
            echo -e "${CYAN}[*]${NC} Downloading temporary Go ${GO_TOOLCHAIN_VER} (${go_arch}) to build amneziawg-go..."
            curl -fsSL "https://go.dev/dl/go${GO_TOOLCHAIN_VER}.linux-${go_arch}.tar.gz" -o "${build_tmp}/go.tgz" \
                || { echo -e "${RED}[✖] Failed to download Go ${GO_TOOLCHAIN_VER}.${NC}"; return 1; }
            tar -C "${build_tmp}" -xzf "${build_tmp}/go.tgz" \
                || { echo -e "${RED}[✖] Failed to extract Go ${GO_TOOLCHAIN_VER}.${NC}"; return 1; }
            go_bin="${build_tmp}/go/bin/go"
        fi

        echo -e "${CYAN}[*]${NC} Building amneziawg-go (${AWG_GO_TAG})..."
        git clone --depth 1 --branch "${AWG_GO_TAG}" https://github.com/amnezia-vpn/amneziawg-go.git "${build_tmp}/awg-go" \
            || git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-go.git "${build_tmp}/awg-go" \
            || { echo -e "${RED}[✖] Failed to clone amneziawg-go.${NC}"; return 1; }
        (
            cd "${build_tmp}/awg-go"
            printf 'package main\n\nconst Version = "%s"\n' "${AWG_GO_TAG}" > version.go
            export GOPATH="${build_tmp}/gopath"
            export GOCACHE="${build_tmp}/gocache"
            export GOTOOLCHAIN=local
            "${go_bin}" build -trimpath -ldflags="-s -w" -o "${build_tmp}/amneziawg-go" .
        ) || { echo -e "${RED}[✖] Failed to compile amneziawg-go.${NC}"; return 1; }
        install -m 755 "${build_tmp}/amneziawg-go" /usr/local/bin/amneziawg-go \
            || { echo -e "${RED}[✖] Failed to install /usr/local/bin/amneziawg-go.${NC}"; return 1; }
        echo -e "${GREEN}[✔]${NC} Installed /usr/local/bin/amneziawg-go"
    fi

    if [[ ! -x /usr/local/bin/awg || ! -x /usr/local/bin/amneziawg-go ]]; then
        echo -e "${RED}[✖] Required AmneziaWG binaries missing after build.${NC}"
        return 1
    fi

    rm -rf "${build_tmp}"
    trap - RETURN
}

install_awg_binaries || exit 1

# Ensure runtime helpers are always present even if binaries were pre-installed
if ! command -v qrencode >/dev/null 2>&1 || ! command -v iptables >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y qrencode iptables iproute2 curl python3 cron
fi

mkdir -p "${AWG_DIR}" "${KEYS_DIR}" "${CONFIGS_DIR}" "${MODULE_DIR}/data" /var/run/amneziawg
chmod 700 "${AWG_DIR}" "${KEYS_DIR}" "${CONFIGS_DIR}"

echo -e "${CYAN}[*]${NC} Preparing AmneziaWG server keypair..."
if [[ ! -s "${KEYS_DIR}/server_private.key" || ! -s "${KEYS_DIR}/server_public.key" ]]; then
    /usr/local/bin/awg genkey | tee "${KEYS_DIR}/server_private.key" | /usr/local/bin/awg pubkey > "${KEYS_DIR}/server_public.key"
    chmod 600 "${KEYS_DIR}/server_private.key"
fi
SERVER_PRIV="$(tr -d '[:space:]' < "${KEYS_DIR}/server_private.key")"
if [[ -z "${SERVER_PRIV}" ]]; then
    echo -e "${RED}[✖] Failed to generate AmneziaWG server private key.${NC}"
    exit 1
fi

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

# Persist settings & generate/update stealth parameters in DB
(cd "${MODULE_DIR}" && python3 -m core.db set-install "${PORT}" "${DNS1}" "${DNS2}" "${PUBLIC_IP}" 1 "${STEALTH_MODE}" "${I1_MODE}" "${I1_SNI}" "${REGEN_STEALTH}")

STEALTH_LINES="$(cd "${MODULE_DIR}" && python3 -m core.db stealth-lines server)"
ACTUAL_MODE="$(cd "${MODULE_DIR}" && python3 -m core.db get stealth_mode)"

echo -e "${CYAN}[*]${NC} Writing ${AWG_CONF} (UDP :${PORT}, Mode: ${ACTUAL_MODE})..."
{
    echo "[Interface]"
    echo "PrivateKey = ${SERVER_PRIV}"
    echo "ListenPort = ${PORT}"
    echo "FwMark = 51820"
    printf '%s\n' "${STEALTH_LINES}"
} > "${AWG_CONF}"
chmod 600 "${AWG_CONF}"

echo -e "${CYAN}[*]${NC} Enabling IPv4/IPv6 forwarding, SLAAC preservation, and loose rp_filter..."
cat > /etc/sysctl.d/99-amneziawg.conf <<'EOF'
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
net.ipv6.conf.all.accept_ra=2
net.ipv6.conf.default.accept_ra=2
net.ipv4.conf.all.rp_filter=2
net.ipv4.conf.default.rp_filter=2
EOF
sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-amneziawg.conf >/dev/null 2>&1 || true

if command -v ufw >/dev/null 2>&1; then
    sed -i 's/DEFAULT_FORWARD_POLICY="DROP"/DEFAULT_FORWARD_POLICY="ACCEPT"/' /etc/default/ufw 2>/dev/null || true
    ufw allow "${PORT}/udp" >/dev/null 2>&1 || true
    ufw reload >/dev/null 2>&1 || true
fi

if command -v crontab >/dev/null 2>&1; then
    (crontab -l 2>/dev/null | grep -v "bluefalcon/amneziawg" || true; \
     echo "* * * * * cd ${MODULE_DIR} && python3 -m core.expiry >/dev/null 2>&1") | crontab -
fi

# Preserve existing users in awg0.conf and regenerate their .conf files with updated Port/DNS/Stealth/I1
REBUILT=0
while IFS=$'\t' read -r u_name u_v4 u_v6 u_status; do
    [[ -z "${u_name}" ]] && continue
    bash "${SCRIPT_DIR}/peer_ops.sh" rebuild_peer "${u_name}" "${u_v4}" "${u_v6}" "${u_status}" >/dev/null 2>&1 || true
    ((REBUILT++))
done < <(cd "${MODULE_DIR}" && python3 -m core.db list-rebuild 2>/dev/null || true)

if (( REBUILT > 0 )); then
    echo -e "${CYAN}[i]${NC} Updated ${REBUILT} existing user config(s) with current Port/DNS/Stealth."
    echo -e "    Users must re-import their .conf or re-scan QR if Port or Stealth parameters changed."
fi

chmod +x "${SCRIPT_DIR}/awg_up.sh"

cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=BlueFalcon AmneziaWG Server (awg0 Userspace Stealth Tunnel)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=-/bin/rm -f /var/run/amneziawg/awg0.sock
ExecStart=/usr/local/bin/amneziawg-go -f awg0
ExecStartPost=${SCRIPT_DIR}/awg_up.sh up
ExecStopPost=${SCRIPT_DIR}/awg_up.sh down
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}" >/dev/null 2>&1 || true
systemctl restart "${SERVICE_NAME}"
sleep 1

if systemctl is-active --quiet "${SERVICE_NAME}" && ip link show awg0 >/dev/null 2>&1; then
    echo -e "${GREEN}[✔] AmneziaWG (awg0, ${ACTUAL_MODE}) deployed and running on ${PUBLIC_IP}:${PORT} (UDP)!${NC}"
else
    echo -e "${RED}[✖] ${SERVICE_NAME} failed to bring up awg0. Recent logs:${NC}"
    journalctl -u "${SERVICE_NAME}" -n 25 --no-pager || true
    exit 1
fi
