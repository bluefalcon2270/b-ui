# Changelog

## [v1.9] - 2026-12-22
### Fixed
- **AmneziaWG Install Stealth Validation (`name 'json' is not defined`):** Added the missing `json` (and `typing.Any`) imports in `app/routes/api.py` so installing AmneziaWG with pre-populated or custom stealth parameters serializes `BF_AWG_STEALTH_JSON` cleanly across `AWG 3.1`, `AWG 2.0`, and `AWG 1.5`.

## [v1.8] - 2026-12-22
### Changed
- **Apple / iCloud Login Locked In:** Locked in the calm Apple / iCloud minimal design across Admin Login, User Portal Login, and Initial Setup, and removed the temporary style preview switcher.
- **100% Unified Install & Settings Popups (`Tools Management` & `WARP`):** Rebuilt Install and Settings popups onto one shared modal and form renderer so every tool (`OpenVPN`, `WireGuard`, `AmneziaWG`, `WARP`) shows the exact same layout, field order, labels, and centered primary button before and after installation (with Danger Zone `Uninstall` added in Settings mode).
- **Unified DNS Selector Everywhere:** Standardized the DNS picker (`Cloudflare (1.1.1.1)` default, `Google`, `Quad9`, `OpenDNS`, `AdGuard`, `Manual`) across all Install & Settings forms, with `Manual` revealing **Primary DNS IP (required)** + **Secondary DNS IP (optional)** directly beneath the DNS dropdown.
- **OpenVPN Connection Limit & Collapsible Advanced Options:** Simplified Connection Limit to `Unlimited` or `Custom` (`1–50`), and added a collapsed-by-default **Advanced Options** section (`Cipher`, `MTU / MSSFix`, `IPv6 Support`, `Client-to-Client`) in both Install and Settings.
- **AmneziaWG Inline Advanced Stealth Options:** Moved `I1 Decoy Packet` and the full **Stealth Parameters** editor (`Jc`, `Jmin`, `Jmax`, `S1–S4`, `H1–H4`, `HeaderProtectionKey`, `RandomTrailers`, `DisableCookies`, per-field `↻` randomize, and `Randomize All`) into a collapsed-by-default **Advanced Options** section inside both Install and Settings popups.
- **Smart `b-ui update` CLI Check:** `b-ui update` now checks GitHub's zero-cache Contents API first, reports `BlueFalcon UI is already up to date` without reinstalling when current, supports `b-ui update --force`, and refreshes the CLI menu version live.
### Removed
- **Retired Legacy Per-Tool VPN Pages:** Deleted unused legacy `openvpn.html`, `wireguard.html`, and `amneziawg.html` templates (redirecting `/openvpn/`, `/wireguard/`, and `/amneziawg/` cleanly to `/store` while preserving backend `/api/...` routes) and updated remaining `BlueFalcon Server Panel` tab titles in `Essentials` and `WARP` to `BlueFalcon UI`.

## [v1.7] - 2026-12-22
### Fixed
- **WireGuard & AmneziaWG 15-Char Config Filenames:** Enforced a strict maximum 15-character tunnel filename stem (`[a-z0-9_-]`) for `.conf` downloads across Admin Users, QR download links, and User Portal (e.g., `paris_user1_awg.conf`, `paris_user1_wg.conf`) so WireGuard and AmneziaWG apps import configs immediately without manual renaming.
- **OpenVPN Multi-Device Connection Limit:** Unified the **Connection Limit** dropdown (`Unlimited`, `1`, `2`, `3`, `4`, `5`, `10` devices; up to `50` in backend) across both **Install OpenVPN** and **OpenVPN Settings**, and added live concurrent-session enforcement in OpenVPN's `verify.sh` hook for limits `2–50`.

## [v1.6] - 2026-12-22
### Changed
- **Unified Minimal Auth Pages (Admin Login, User Login, Initial Setup):** Unified [login.html](app/templates/login.html), [portal_login.html](app/templates/portal_login.html), and [setup.html](app/templates/setup.html) onto one shared clean minimal design with identical inputs, password eye toggle, error/loading feedback, and synced Dark/Light mode (`bf_color_mode`).
- **5 Popular Website-Inspired Live Login Preview Styles:** Added a temporary top-left style switcher (`1 · Linear / Vercel`, `2 · Apple / iCloud`, `3 · Stripe / Notion`, `4 · Supabase Split`, `5 · Raycast Glass`) synced across Admin & User login so you can compare all 5 minimal styles live in Dark & Light mode before locking in the final style.

## [v1.5] - 2026-12-22
### Fixed
- **Panel Update Checker (`Preferences → Check for updates`):** Decoupled `/api/panel/update-check` from `BF_CATALOG_FETCH_ENABLED` via a dedicated `BF_UPDATE_CHECK_ENABLED` flag (enabled by default in production), queried GitHub's zero-cache Contents API first with raw fallback so new releases appear immediately, and displayed a clear warning when GitHub is unreachable instead of falsely claiming `"You're up to date"`.

## [v1.4] - 2026-12-22
### Changed
- **Authenticator QR Popup (`Preferences`):** Replaced the cramped inline QR block with a clean QR icon button next to the copyable Setup Key that opens a centered QR popup modal, giving the 6-digit code input, `Verify & Activate`, and `Cancel` buttons full unclipped room on desktop and mobile.
- **Minimalist Tools Management (Compact Cards Locked In):** Locked in Compact 3-column Cards and removed the temporary `Tools Layout Preview` sidebar dropdown.
- **Streamlined Card Actions:** Installed VPN cards (`OpenVPN`, `WireGuard`, `AmneziaWG`) now show only the `Running`/`Stopped` status toggle and `⚙` Settings icon, with `Uninstall` moved cleanly into a Danger Zone inside the Settings popup modal.
### Removed
- Removed redundant per-tool `Updates` buttons, the top `Check for updates` / `Update All` bar, and the module update modal from Tools Management (all updates are unified in `Preferences → Updates` and `b-ui update`).

## [v1.3] - 2026-12-22
### Fixed
- **Uniform User Portal Cards & Equal QR Sizes:** Fixed `.portal-qr-btn` and `.bf-qr-frame-lg` sizing so OpenVPN, WireGuard, and AmneziaWG QR squares render at the exact same dimensions across every card.
- **Matching Tab Bar on OpenVPN Card:** Added a single-tab `Download QR` segmented bar to OpenVPN cards in `/user` so card headers, tab bars, QR codes, hints, and Download buttons align identically across all rows.
### Changed
- **Restored Separate WireGuard & AmneziaWG Cards:** Separated **WireGuard** and **AmneziaWG** back into independent engines/cards in Tools Management with clean short labels (`WireGuard`, `AmneziaWG`) and independent Install/Settings/Service controls (keeping per-tool Initial User Creation removed and 3X-UI separated in `bluefalcon-3xui-setup`).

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
