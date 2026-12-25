#!/usr/bin/env bash
# ==============================================================================
# BlueFalcon Xray Server — Official Xray-core VLESS + REALITY Engine Installer
# Version: v1.66
# Usage: setup_server.sh [port] [transport] [dest] [utls] [mldsa65] [vless_enc] [xhttp_mode] [xhttp_path] [security] [block_priv] [block_bt] [block_ads] [warp]
# ==============================================================================

set -uo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
MODULE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
readonly MODULE_DIR
readonly XRAY_BIN="/usr/local/bin/xray"
readonly XRAY_SHARE="/usr/local/share/xray"
readonly XRAY_CONF="/etc/xray/config.json"
readonly XRAY_SVC="b-ui-xray"
readonly XRAY_SVC_FILE="/etc/systemd/system/${XRAY_SVC}.service"

readonly GREEN='\033[0;32m'
readonly RED='\033[0;31m'
readonly YELLOW='\033[1;33m'
readonly CYAN='\033[0;36m'
readonly NC='\033[0m'

if [[ "${EUID}" -ne 0 ]]; then
    echo -e "${RED}[✖] Must be run as root.${NC}"
    exit 1
fi

PORT="${1:-443}"
TRANSPORT="${2:-raw}"
DEST="${3:-www.microsoft.com:443}"
UTLS="${4:-chrome}"
MLDSA65="${5:-0}"
VLESS_ENC="${6:-none}"
XHTTP_MODE="${7:-auto}"
XHTTP_PATH="${8:-/api}"
SECURITY="${9:-reality}"
BLOCK_PRIV="${10:-1}"
BLOCK_BT="${11:-1}"
BLOCK_ADS="${12:-0}"
WARP_OUT="${13:-1}"

export DEBIAN_FRONTEND=noninteractive
mkdir -p "${MODULE_DIR}/data" /etc/xray "${XRAY_SHARE}"

if ! command -v unzip >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
    echo -e "${CYAN}[*]${NC} Installing curl & unzip..."
    apt-get update -qq && apt-get install -y -qq curl unzip ca-certificates >/dev/null 2>&1 || true
fi

install_xray_binary() {
    local arch zip_name tmp_dir dl_url
    arch="$(uname -m)"
    case "${arch}" in
        x86_64|amd64)   zip_name="Xray-linux-64.zip" ;;
        aarch64|arm64)  zip_name="Xray-linux-arm64-v8a.zip" ;;
        *)
            echo -e "${RED}[✖] Unsupported CPU architecture: ${arch}${NC}"
            exit 1
            ;;
    esac

    echo -e "${CYAN}[*]${NC} Downloading official XTLS/Xray-core (${zip_name})..."
    tmp_dir="$(mktemp -d)"
    dl_url="https://github.com/XTLS/Xray-core/releases/latest/download/${zip_name}"
    if ! curl -fsSL --retry 3 --connect-timeout 15 "${dl_url}" -o "${tmp_dir}/xray.zip"; then
        rm -rf "${tmp_dir}"
        echo -e "${RED}[✖] Failed to download Xray-core from GitHub.${NC}"
        exit 1
    fi

    unzip -qo "${tmp_dir}/xray.zip" -d "${tmp_dir}"
    if [[ ! -f "${tmp_dir}/xray" ]]; then
        rm -rf "${tmp_dir}"
        echo -e "${RED}[✖] Downloaded archive did not contain xray binary.${NC}"
        exit 1
    fi

    install -m 755 "${tmp_dir}/xray" "${XRAY_BIN}"
    [[ -f "${tmp_dir}/geoip.dat" ]] && install -m 644 "${tmp_dir}/geoip.dat" "${XRAY_SHARE}/geoip.dat"
    [[ -f "${tmp_dir}/geosite.dat" ]] && install -m 644 "${tmp_dir}/geosite.dat" "${XRAY_SHARE}/geosite.dat"
    rm -rf "${tmp_dir}"

    local xver
    xver="$("${XRAY_BIN}" version 2>/dev/null | head -n 1 || echo "Xray installed")"
    echo -e "${GREEN}[✔]${NC} ${xver}"
}

if [[ ! -x "${XRAY_BIN}" || "${BF_XRAY_FORCE_UPDATE:-0}" == "1" ]]; then
    install_xray_binary
else
    echo -e "${GREEN}[✔]${NC} Using installed Xray-core: $("${XRAY_BIN}" version 2>/dev/null | head -n 1)"
fi

# Detect VPS public IPv4 (WARP-safe via main routing table)
ETH="$(ip -4 route show table main 2>/dev/null | awk '/^default/ {for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
PUBLIC_IP=""
if [[ -n "${ETH}" ]]; then
    PUBLIC_IP="$(curl --interface "${ETH}" -4 -fsSL --max-time 5 https://api.ipify.org 2>/dev/null || curl --interface "${ETH}" -4 -fsSL --max-time 5 https://ifconfig.me 2>/dev/null || true)"
    if [[ -z "${PUBLIC_IP}" ]]; then
        PUBLIC_IP="$(ip -4 addr show dev "${ETH}" scope global 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1 | head -n 1)"
    fi
fi
PUBLIC_IP="${PUBLIC_IP:-127.0.0.1}"

echo -e "${CYAN}[*]${NC} Initializing Xray SQLite database & VLESS REALITY inbound(s)..."
(cd "${MODULE_DIR}" && python3 -m core.db set-install "${PUBLIC_IP}" 1 "${BLOCK_PRIV}" "${BLOCK_BT}" "${BLOCK_ADS}" "${WARP_OUT}" "${BF_XRAY_DNS:-1.1.1.1}" "${BF_XRAY_DNS2:-1.0.0.1}")
(cd "${MODULE_DIR}" && python3 -m core.db ensure-default "${PORT}" "${TRANSPORT}" "${DEST}" "${UTLS}" "${MLDSA65}" "${VLESS_ENC}" "${XHTTP_MODE}" "${XHTTP_PATH}" "${SECURITY}")
(cd "${MODULE_DIR}" && python3 -m core.db render-config "${XRAY_CONF}")

echo -e "${CYAN}[*]${NC} Validating ${XRAY_CONF}..."
if ! XRAY_LOCATION_ASSET="${XRAY_SHARE}" "${XRAY_BIN}" run -test -c "${XRAY_CONF}" >/dev/null 2>&1; then
    echo -e "${RED}[✖] Xray config validation failed:${NC}"
    XRAY_LOCATION_ASSET="${XRAY_SHARE}" "${XRAY_BIN}" run -test -c "${XRAY_CONF}" || true
    exit 1
fi

echo -e "${CYAN}[*]${NC} Configuring systemd service (${XRAY_SVC})..."
cat > "${XRAY_SVC_FILE}" <<EOF_SVC
[Unit]
Description=BlueFalcon UI — Xray-core VLESS REALITY Service
Documentation=https://github.com/bluefalcon2270/b-ui
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User=root
Environment=XRAY_LOCATION_ASSET=${XRAY_SHARE}
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
LimitNOFILE=1048576
ExecStart=${XRAY_BIN} run -config ${XRAY_CONF}
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=multi-user.target
EOF_SVC

if command -v ufw >/dev/null 2>&1; then
    while IFS= read -r p_open; do
        [[ -n "${p_open}" ]] && ufw allow "${p_open}/tcp" >/dev/null 2>&1 || true
    done < <(cd "${MODULE_DIR}" && python3 -m core.db list-ports 2>/dev/null || echo "${PORT}")
fi

systemctl daemon-reload
systemctl enable "${XRAY_SVC}" >/dev/null 2>&1 || true
systemctl restart "${XRAY_SVC}"
sleep 1.5

if systemctl is-active --quiet "${XRAY_SVC}"; then
    echo -e "${GREEN}[✔] BlueFalcon Xray server is running on ${PUBLIC_IP}:${PORT} (${TRANSPORT^^} / ${SECURITY^^})!${NC}"
else
    echo -e "${RED}[✖] ${XRAY_SVC} failed to start. Recent logs:${NC}"
    journalctl -u "${XRAY_SVC}" -n 20 --no-pager || true
    exit 1
fi
