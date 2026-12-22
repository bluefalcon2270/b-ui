# Changelog

## [v1.2] - 2026-12-22
### Changed
- Automatically launch the interactive `b-ui` CLI menu after completing an interactive install/upgrade (`install.sh`).
- Simplified global CLI command to **`b-ui`** only (removed legacy `bf` and `bf-panel` symlinks).

## [v1.1] - 2026-12-22
### Added
- **Combined WireGuard + Optional Stealth Mode (AmneziaWG):** Merged WireGuard and AmneziaWG into a single `WireGuard` tool card in Tools Management with independent toggles for **Standard WireGuard** (`wg0`) and **Stealth Mode (AmneziaWG)** (`awg0`, AWG 3.1 / 2.0 / 1.5 + I1 decoys) — run either mode alone or both simultaneously on separate UDP ports, with live mode toggling inside `⚙ Settings` (`/api/tools/wireguard/apply`, `/api/tools/wireguard/service`).
- **Responsive User Portal Grid:** Upgraded `/user` portal layout to 1 card/row on phones, 2 cards/row on tablets, and up to 3 cards/row on desktop (auto-centering for 1–2 VPNs while preserving large click-to-copy QR codes).
### Changed
- Streamlined tool install popups by removing redundant per-tool **Initial / Bulk User Creation** fields (all accounts are now created centrally in the unified **Users** tab).
### Removed
- Removed the external 3X-UI wrapper (`engines/xray`) from `b-ui` — moved to its own standalone CLI-only repo (`bluefalcon2270/bluefalcon-3xui-setup`) to clear the way for a future native Xray engine integrated into `b-ui`'s unified Users tab.

## [v1.0] - 2026-12-22
### Added
- **Unified Monorepo (`BlueFalcon UI` / `b-ui`):** Combined the Web Panel core (`app/`) and all 6 modular server & VPN engines (`engines/essentials`, `engines/warp`, `engines/openvpn`, `engines/wireguard`, `engines/amneziawg`, `engines/xray`) into one clean repository (`bluefalcon2270/b-ui`) with one installer (`/opt/b-ui`), one CLI (`b-ui`), and instant local engine activation.
- **Unified Multi-Protocol Users & Shared Quota Engine:** Assign any combination of OpenVPN, WireGuard, and AmneziaWG to a single user with one shared total GB quota and expiry across all protocols.
- **Isolated User Portal (`/user`):** Separate normal-user login with 1-per-row VPN cards, `00.00 GB` usage display, `App QR` / `Download QR` tabs, large click-to-copy QR codes, and 1-click config downloads.
- **Single-Toggle Panel URLs (`/admin` & `/user`):** Default-ON custom paths for Admin and User login with inside-box `↻` randomize buttons and clickable copy boxes.
- **Tools Management & Security Suite:** Embedded VPN service controls & settings modals, live Dashboard telemetry, One-Click `.tar.gz` Backup & Restore, optional Telegram Alerts & Auto-Backup, TOTP Authenticator (2FA), brute-force lockout, and CSRF protection.
- **Zero-Data-Loss Legacy Migration (`install.sh`):** Automatically migrates databases, SSL certs, and engine configs from legacy `/opt/bluefalcon/` installations into `/opt/b-ui/`.
