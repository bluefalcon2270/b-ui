# 🦅 BlueFalcon UI (`b-ui`)

![Version](https://img.shields.io/badge/Version-v1.0-007AFF?style=flat-square)
![Platform](https://img.shields.io/badge/OS-Ubuntu%2022.04%2F24.04%20%7C%20Debian%2011%2F12%2F13-1E293B?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-22C55E?style=flat-square)

**BlueFalcon UI (`b-ui`)** is an all-in-one, self-hosted Linux server & multi-protocol VPN management panel built with an Apple-inspired liquid glass interface (Dark & Light mode, desktop & mobile).

One repository, one installer, one update button — with cleanly separated engine modules for effortless maintenance and future protocol additions.

---

## Quick Install

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/bluefalcon2270/b-ui/main/install.sh)
```

After installation:
- **Admin Panel:** `http://<YOUR_SERVER_IP>:2020/admin`
- **User Portal:** `http://<YOUR_SERVER_IP>:2020/user`
- **CLI Manager:** `b-ui`

---

## Key Features

- **Unified Multi-Protocol Users (`Users` Tab):** Create one user and assign any combination of **OpenVPN**, **WireGuard**, and **AmneziaWG** with a single **shared total GB quota** and expiry date — hitting the limit automatically pauses the user across all protocols.
- **Isolated Normal User Portal (`/user`):** VPN users sign in at their own customizable URL to view shared usage, scan large click-to-copy QR codes (`App QR` & `Download QR`), and download configs — completely isolated from admin routes.
- **Tools Management:** Install, configure, start/stop, and update built-in engines locally in seconds:
  - **Essentials** — Packages, SSH hardening, BBR, Fail2Ban, UFW Firewall, Swap File
  - **WARP** — Cloudflare WARP outbound routing with anti-lockout policy rules
  - **OpenVPN** — Dual-stack UDP/TCP server with Easy-RSA PKI
  - **WireGuard** — Kernel WireGuard (`wg0`) with IPv4/IPv6 & live speed tracking
  - **AmneziaWG** — DPI-stealth WireGuard (`AWG 3.1 / 2.0 / 1.5`, I1 QUIC/STUN decoys, editable stealth parameters)
  - **Xray** — Multi-SNI Reality inbounds, built-in Local-ISP SNI Tester (57 verified SNIs), optional SSL
- **Security Built-In:** Brute-force login lockout, CSRF protection, customizable Admin & User URLs, optional TOTP Authenticator (2FA), Let's Encrypt HTTPS SSL, and SSH recovery commands.
- **Backups & Telegram Alerts:** One-click `.tar.gz` Backup & Restore plus optional Telegram security/service/resource alerts and daily/weekly auto-backups.

---

## Modular Architecture

```text
b-ui/
├── app/                 # Web Panel Core (Dashboard, Users, User Portal, Preferences, Tools Management)
├── engines/             # Independent modular engines (drop-in ready for new protocols)
│   ├── essentials/
│   ├── warp/
│   ├── openvpn/
│   ├── wireguard/
│   ├── amneziawg/
│   └── xray/
├── tests/               # Unified pytest suite covering Panel Core + all 6 engines
├── install.sh           # One-line VPS installer & legacy /opt/bluefalcon migrator
├── cli.sh               # `b-ui` CLI manager & SSH security recovery
└── uninstall.sh         # Clean uninstaller
```

---

## CLI Commands

```bash
b-ui                     # Open interactive CLI menu
b-ui status              # Show service state, Admin URL & installed engines
b-ui url                 # Print active Admin Panel URL
b-ui update              # Update BlueFalcon UI and all engines
b-ui reset-secret-url    # Reset Panel URLs back to root login
b-ui disable-2fa         # Disable Authenticator (2FA) via SSH
b-ui clear-lockouts      # Unblock locked-out login IPs
```
