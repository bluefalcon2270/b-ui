"""Configuration defaults and built-in fallback module catalog for BlueFalcon UI."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def read_panel_version() -> str:
    version_file = BASE_DIR / "VERSION"
    if version_file.is_file():
        return version_file.read_text(encoding="utf-8").strip() or "v1.0"
    return "v1.0"


PANEL_VERSION = read_panel_version()
DEFAULT_PORT = 2020
CATALOG_URL = (
    "https://raw.githubusercontent.com/bluefalcon2270/"
    "b-ui/main/catalog.json"
)
PANEL_VERSION_URL = (
    "https://raw.githubusercontent.com/bluefalcon2270/"
    "b-ui/main/VERSION"
)
PANEL_VERSION_API_URL = (
    "https://api.github.com/repos/bluefalcon2270/"
    "b-ui/contents/VERSION"
)
PANEL_INSTALLER_URL = (
    "https://raw.githubusercontent.com/bluefalcon2270/"
    "b-ui/main/install.sh"
)
PANEL_CHANGELOG_URL = (
    "https://raw.githubusercontent.com/bluefalcon2270/"
    "b-ui/main/CHANGELOG.md"
)
PANEL_CHANGELOG_API_URL = (
    "https://api.github.com/repos/bluefalcon2270/"
    "b-ui/contents/CHANGELOG.md"
)
CATALOG_CACHE_TTL = 300  # seconds

# Built-in fallback catalog used if GitHub is unreachable
FALLBACK_CATALOG: dict = {
    "schema_version": 1,
    "suite_version": "v1.67",
    "github_org": "bluefalcon2270",
    "panel": {
        "id": "panel",
        "name": "BlueFalcon UI",
        "short_name": "Web Panel",
        "display_name": "Web Panel",
        "developer": "BlueFalcon",
        "developer_url": "https://github.com/bluefalcon2270",
        "repo": "b-ui",
        "install_dir": "/opt/b-ui",
        "shortcut": "b-ui",
        "service": "b-ui",
        "description": "One clean web dashboard to monitor your VPS, install VPN servers, manage users, and view live logs — all on one port.",
        "installer_url": "https://raw.githubusercontent.com/bluefalcon2270/b-ui/main/install.sh",
    },
    "modules": [
        {
            "id": "essentials",
            "name": "BlueFalcon Server Essentials",
            "short_name": "Essentials",
            "developer": "BlueFalcon",
            "developer_url": "https://github.com/bluefalcon2270",
            "repo": "b-ui",
            "install_dir": "/opt/b-ui/engines/essentials",
            "shortcut": "bf-essentials",
            "icon": "wrench",
            "order": 10,
            "category": "system",
            "description": "Everything you need to prepare and secure a fresh Linux VPS. BlueFalcon lets you update packages, install Docker, manage SSH keys/passwords, add swap memory, enable BBR, and configure UFW & Fail2Ban in a few clicks.",
            "installer_url": "https://raw.githubusercontent.com/bluefalcon2270/b-ui/main/install.sh",
        },
        {
            "id": "warp",
            "name": "BlueFalcon WARP Server",
            "short_name": "WARP",
            "developer": "BlueFalcon",
            "developer_url": "https://github.com/bluefalcon2270",
            "repo": "b-ui",
            "install_dir": "/opt/b-ui/engines/warp",
            "shortcut": "bf-warp",
            "icon": "cloud",
            "order": 20,
            "category": "network",
            "description": "Cloudflare WARP routes your server's outbound internet through Cloudflare's IP so websites see a clean IP and IPv4/IPv6 sites stay accessible. BlueFalcon sets it up with smart anti-lockout rules so SSH and all your VPN tools keep working normally.",
            "installer_url": "https://raw.githubusercontent.com/bluefalcon2270/b-ui/main/install.sh",
        },
        {
            "id": "telegram",
            "name": "BlueFalcon Telegram Bot",
            "short_name": "Telegram Bot",
            "developer": "BlueFalcon",
            "developer_url": "https://github.com/bluefalcon2270",
            "repo": "b-ui",
            "install_dir": "/opt/b-ui/engines/telegram",
            "shortcut": "bf-telegram",
            "icon": "telegram",
            "order": 25,
            "category": "system",
            "description": "Bilingual (EN / فارسی) Telegram VPN Store & Self-Service Bot with Wallet & receipt approvals, custom/random VPN accounts, live usage & config delivery, trials, referrals, alerts, and auto-backups.",
            "installer_url": "https://raw.githubusercontent.com/bluefalcon2270/b-ui/main/engines/telegram/install.sh",
        },
        {
            "id": "openvpn",
            "name": "BlueFalcon OpenVPN Server",
            "short_name": "OpenVPN",
            "developer": "BlueFalcon",
            "developer_url": "https://github.com/bluefalcon2270",
            "repo": "b-ui",
            "install_dir": "/opt/b-ui/engines/openvpn",
            "shortcut": "bf-ovpn",
            "icon": "shield",
            "order": 30,
            "category": "vpn",
            "description": "OpenVPN is the most widely trusted VPN protocol, supported on almost every phone, PC, and router. BlueFalcon automates installation and lets you bulk-create users, set data & time limits, share .ovpn QR codes, and control per-user device limits.",
            "specs": {"speed": 6, "latency": 5, "resistance": 2},
            "installer_url": "https://raw.githubusercontent.com/bluefalcon2270/b-ui/main/install.sh",
        },
        {
            "id": "wireguard",
            "name": "BlueFalcon WireGuard Server",
            "short_name": "WireGuard",
            "developer": "BlueFalcon",
            "developer_url": "https://github.com/bluefalcon2270",
            "repo": "b-ui",
            "install_dir": "/opt/b-ui/engines/wireguard",
            "shortcut": "bf-wg",
            "icon": "zap",
            "order": 40,
            "category": "vpn",
            "description": "Modern, lightweight VPN built for maximum speed, low ping, and great battery life. Sets up dual-stack IPv4/IPv6 automatically with instant scannable QR codes and shared limits under the unified Users tab.",
            "specs": {"speed": 10, "latency": 10, "resistance": 3},
            "installer_url": "https://raw.githubusercontent.com/bluefalcon2270/b-ui/main/engines/wireguard/install.sh",
        },
        {
            "id": "amneziawg",
            "name": "BlueFalcon AmneziaWG Server",
            "short_name": "AmneziaWG",
            "developer": "BlueFalcon",
            "developer_url": "https://github.com/bluefalcon2270",
            "repo": "b-ui",
            "install_dir": "/opt/b-ui/engines/amneziawg",
            "shortcut": "bf-awg",
            "icon": "lock",
            "order": 45,
            "category": "vpn",
            "description": "Stealth upgrade to WireGuard that disguises VPN packets to bypass DPI firewalls in restricted networks. Includes AWG 3.1/2.0/1.5 modes, editable stealth parameters, and optional QUIC/STUN decoys.",
            "specs": {"speed": 8, "latency": 9, "resistance": 8},
            "installer_url": "https://raw.githubusercontent.com/bluefalcon2270/b-ui/main/engines/amneziawg/install.sh",
        },
        {
            "id": "xray",
            "name": "BlueFalcon Xray Server",
            "short_name": "Xray",
            "developer": "BlueFalcon",
            "developer_url": "https://github.com/bluefalcon2270",
            "repo": "b-ui",
            "install_dir": "/opt/b-ui/engines/xray",
            "shortcut": "bf-xray",
            "icon": "globe",
            "order": 50,
            "category": "vpn",
            "description": "Next-gen VLESS + REALITY stealth engine mimicking real HTTPS traffic with no domain needed. Supports XTLS-Vision, XHTTP, Post-Quantum ML-DSA-65/ML-KEM-768, multi-inbounds, 57-SNI local-ISP scanner, and live subscriptions.",
            "specs": {"speed": 9, "latency": 9, "resistance": 10},
            "installer_url": "https://raw.githubusercontent.com/bluefalcon2270/b-ui/main/engines/xray/install.sh",
        },
    ],
}


def build_config(overrides: dict | None = None) -> dict:
    """Resolve runtime configuration from environment variables and optional overrides."""
    data_dir = Path(os.environ.get("BF_PANEL_DATA_DIR", str(BASE_DIR / "data")))
    modules_root = Path(os.environ.get("BF_MODULES_ROOT", str(BASE_DIR / "engines")))
    bin_dir = Path(os.environ.get("BF_BIN_DIR", "/usr/local/bin"))
    deploy_log = Path(
        os.environ.get("BF_PANEL_DEPLOY_LOG", str(data_dir / "deploy.log"))
    )

    cfg = {
        "BF_VERSION": PANEL_VERSION,
        "BF_DEFAULT_PORT": int(os.environ.get("BF_PANEL_PORT", DEFAULT_PORT)),
        "BF_DATA_DIR": data_dir,
        "BF_DB_PATH": data_dir / "panel.db",
        "BF_MODULES_ROOT": modules_root,
        "BF_BIN_DIR": bin_dir,
        "BF_DEPLOY_LOG": deploy_log,
        "BF_CATALOG_URL": os.environ.get("BF_CATALOG_URL", CATALOG_URL),
        "BF_PANEL_VERSION_URL": os.environ.get("BF_PANEL_VERSION_URL", PANEL_VERSION_URL),
        "BF_PANEL_VERSION_API_URL": os.environ.get("BF_PANEL_VERSION_API_URL", PANEL_VERSION_API_URL),
        "BF_PANEL_CHANGELOG_URL": os.environ.get("BF_PANEL_CHANGELOG_URL", PANEL_CHANGELOG_URL),
        "BF_PANEL_CHANGELOG_API_URL": os.environ.get("BF_PANEL_CHANGELOG_API_URL", PANEL_CHANGELOG_API_URL),
        "BF_CHANGELOG_PATH": BASE_DIR / "CHANGELOG.md",
        "BF_PANEL_INSTALLER_URL": os.environ.get("BF_PANEL_INSTALLER_URL", PANEL_INSTALLER_URL),
        "BF_CATALOG_FETCH_ENABLED": os.environ.get("BF_CATALOG_FETCH_ENABLED", "0") == "1",
        "BF_UPDATE_CHECK_ENABLED": os.environ.get("BF_UPDATE_CHECK_ENABLED", "1") == "1",
        "BF_SYSTEMD_SERVICE": os.environ.get(
            "BF_PANEL_SERVICE", "b-ui"
        ),
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
    }
    if overrides:
        cfg.update(overrides)
        if overrides.get("TESTING") and "BF_UPDATE_CHECK_ENABLED" not in overrides:
            cfg["BF_UPDATE_CHECK_ENABLED"] = False
        if "BF_DATA_DIR" in overrides and "BF_DB_PATH" not in overrides:
            cfg["BF_DB_PATH"] = Path(overrides["BF_DATA_DIR"]) / "panel.db"
        if "BF_DATA_DIR" in overrides and "BF_DEPLOY_LOG" not in overrides:
            cfg["BF_DEPLOY_LOG"] = Path(overrides["BF_DATA_DIR"]) / "deploy.log"
    return cfg
