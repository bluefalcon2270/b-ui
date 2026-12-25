# Changelog

## v1.93 (2026.12.25)

- IMPROVE - Full-Height Sidebar (`1A–1D` Switchable) + Separate Rounded Tab-Title-Only Top Bar:
Fixed the duplicated desktop logo/`☰` toggle by placing the YouTube Music style `☰` + BlueFalcon logo exclusively at the top of the full-height left sidebar (`app/ui/themes/apple_glass/shell.html`, `theme.css`) while keeping the top bar as a clean separate rounded glass header showing only the current tab title (and single drawer `☰` on mobile). Narrowed the temporary header switcher to **Sidebar (`1A` Floating YT Rail, `1B` Floating Icon Rail, `1C` Floating Rail + Logo, `1D` Flush Full-Height + Rounded Top Bar)**.

- IMPROVE - Locked-In UX Decisions Across Dashboard, Essentials, Servers, Users & VPNs:
(1) **Dashboard:** Locked click-to-expand to the full interactive **Modal Popup** (removed hover tooltip cards and inline row drawer) and locked Server Selector to the compact **Multi-Select Dropdown Chip** (`Dashboard` & `Essentials`). (2) **Panel-Wide Action Bars:** Locked every table header across **Servers**, **Users**, **WARP**, **OpenVPN**, **WireGuard**, and **AmneziaWG** to `[ Refresh ] [ Primary Button ] [ ⋯ ]` with bulk actions neatly inside `⋯`. (3) **Servers Table:** Added a dedicated **`Version`** column (click to check latest release → shows `Latest vX.XX` or clickable `vX.XX Available` 1-click update), combined clickable **Filter Status** directly with `Test IP` + inline results (no status popups), removed redundant per-row Refresh/Test IP/Update/`⋯` clutter in favor of direct **`Edit`** (with **Remove** tucked inside the unified **Edit Server** modal).

## v1.92 (2026.12.25)

- ADD - Live Interactive UI Lab Switcher & Whole-Panel UX Polish:
Added a temporary **Lab** switcher pill in the top header so you can test and compare every layout option live across Desktop & Mobile without page reloads: (1) YouTube Music style fixed `☰` + Brand Logo top bar with 3 sidebar modes (`1A` YT Rail with mini labels, `1B` Icon-Only Rail, `1C` Floating Glass Dock); (2) Dashboard Multi-Server live sparkline hover cards (showing Total Upload, Total Download, combined traffic, free RAM/Disk, and peaks) + click-to-expand detailed view (`2A` Full Modal Popup with metric switcher tabs, `2B` In-Place Row Drawer); (3) Minimal borderless Server Selector across **Dashboard** and **Essentials** (`3A` Slim Pills, `3B` Compact Dropdown Chip, `3C` Auto-Switch); (4) Clean `[ Primary Button ] [ ⋯ ]` top action bars (`4A` strict vs `4B` contextual bulk) + consistent monochrome SVG icons across every `⋯` menu in **Servers**, **Users**, **WARP**, **OpenVPN**, **WireGuard**, **AmneziaWG**; (5) Rich interactive Status & Filter Status details (`5A` anchored popover, `5B` inline summary + popover, `5C` centered detail modal).

- IMPROVE - Servers Tab Cleanup:
Removed the redundant `Resources` option from the **Servers** row menu (Dashboard covers it), merged **Panel Login** directly into the unified **Edit Server** modal (General + Panel Login sections with Show/Hide & Copy), and renamed **SSH Keys** to **Identities** (covering both SSH Private Keys and Passwords).

## v1.91 (2026.12.25)

- FIX - Live Streaming Multi-Server `b-ui` Updates with Per-Server Terminal Logs, Detached Reload & Auto-Refresh:
Replaced the legacy blind inline `bui_update` progress box with a live-streaming fleet update orchestrator (`POST /api/servers/update` + `POST /api/cluster/update`). Single-server and multi-server `b-ui` updates now stream every line live into the bottom **Multi-Server Terminal** with clickable **`[ All (N) ]`** and per-server SVG flag tabs (and save to **All Logs** history). Sub-Server updates run from a temporary snapshot of `install.sh` under a per-host update lock (eliminating `[!] Cancelled.` `SIGTERM` races from overlapping clicks or cgroup restarts), detach `systemctl restart b-ui` cleanly via `systemd-run --no-block` only after reporting completion, wait until each Sub-Server comes back online on the new version, update Main VPS last (when selected) with automatic browser reload, and auto-refresh the **Servers** table immediately with zero manual page reload.

- ADD - Debian & Ubuntu Essentials Expansion (`Clean Unused Packages`, 6 Native Utilities, `Server Timezone` & `Reboot Server`):
Expanded **Essentials → System & Packages** with one-click **`Clean Unused Packages`** (`apt-get autoremove -y --purge && apt-get autoclean`) and 6 essential native Debian/Ubuntu packages (`btop`, `mtr-tiny`, `iperf3`, `vnstat`, `jq`, `ncdu`). Added **Server Timezone** (with multi-server mixed-state badge) and **System Reboot** (sub-servers first, safe detached restart) under **Essentials → Hardening & Tuning**.

## v1.90 (2026.12.25)

- IMPROVE - Essentials System Upgrade Includes Kernel / New-Package Upgrades (`--with-new-pkgs`):
Updated both system upgrade commands in `engines/essentials/core/actions.sh` (`action_update_system` and `action_install_selected`) to use `apt-get upgrade -y --with-new-pkgs`, matching interactive `apt upgrade -y` so kernel security updates (such as `linux-image-amd64`) are upgraded cleanly without leaving held-back packages or removing existing packages.

## v1.89 (2026.12.25)

- FIX - Users Tab Add User, Edit User & Bulk Edit Modals (`ReferenceError: users is not defined`):
Removed 8 accidentally duplicated `MULTI_SRV_PROTOS.forEach(...)` blocks in `app/templates/users.html` (including inside `renderXrayInbPicker`, `_renderBulkXrayInbounds`, `onUniBulkProtoChange`, `onUniBulkInbMasterChange`, and `submitUniBulkEdit`) that broke opening **Add User**, **Edit User**, and **Bulk Edit** whenever Xray had an inbound configured. Kept the single legitimate initialization inside `openUniBulkEditModal()`. Upgraded `scripts/browser_smoke.py` to seed an Xray inbound and actively open **Add User**, **Edit User**, **Bulk Edit**, **Add Server**, **SSH Keys**, and **Add Inbound** modals in real Chrome so no modal can break silently in CI.

## v1.88 (2026.12.25)

- FIX - Auto-Link Paired Sub-Servers into Xray + On-Demand Sub-Server Xray Setup + Native IPv6 Detection:
Fixed live 2-VPS QA edge cases: (1) Paired Sub-Servers added *before* installing Xray on the Main VPS are now automatically linked into `xray.db` (`sync_all_subservers_to_xray()` in `app/cluster.py` + `engines/xray/panel_plugin/routes.py`), and added `POST /api/cluster/xray/inbounds`, `POST /api/cluster/xray/inbounds/bulk`, and `POST/PUT/DELETE /api/cluster/xray/inbounds/<id>` in `app/routes/cluster_api.py` (with automatic on-demand Xray-core installation on the Sub-Server and immediate user sync) so creating Xray inbounds on any paired Sub-Server works seamlessly in one click. (2) Updated `_detect_local_public_ipv6()` in `app/cluster.py` to skip tunnel interfaces (`wgcf`/`wg0`/`awg0`) and use a short 10s retry TTL when empty so Sub-Servers reliably show their native IPv6 in the **Servers** tab. (3) Hardened `scripts/live_qa.py` terminal polling against brief panel reloads.

## v1.87 (2026.12.25)

- ADD - BlueFalcon SVG Favicon (`/favicon.ico`), Real-Chrome Desktop + Mobile Smoke Audit (`scripts/browser_smoke.py`), GitHub Actions Ubuntu CI (`.github/workflows/ci.yml`) & Live VPS QA Script (`scripts/live_qa.py`):
Added a crisp BlueFalcon SVG `/favicon.ico` route (`app/routes/core.py` + `SecretPathMiddleware` allowlist + `<link rel="icon">` across Admin & User Portal templates) eliminating browser 404 console noise. Added zero-dependency Real-Chrome CDP UI smoke testing (`scripts/browser_smoke.py`) verifying Desktop (`1440×900`) and Mobile (`390×844`) across every page (Fresh + Installed + User Portal) with zero JS errors, zero HTTP 4xx/5xx errors, and zero horizontal overflow. Added GitHub Actions Ubuntu Linux CI (`.github/workflows/ci.yml`) running LF/no-BOM checks, `bash -n`, full `pytest`, and Desktop + Mobile Chrome UI smoke testing automatically on every push. Added `scripts/live_qa.py` for one-command end-to-end QA verification against a live staging VPS.

## v1.86 (2026.12.25)

- FIX - Whole-Panel Contract Audit & Reliability Fixes (AmneziaWG Stealth, Randomizer, `.installed` Timing, Node Agent & Fleet JS):
Fixed AmneziaWG fresh install failing with `HeaderProtectionKey is required in AWG 3.1` (`cluster_api.py`, `fleet.py`, `api.py`, `amneziawg.html`): uninstalled status now returns blank stealth fields instead of dummy numbers, and fresh installs auto-generate unique spec-compliant AWG 3.1/2.0/1.5 parameters (including 32-byte base64 `HeaderProtectionKey`) per server unless explicit custom stealth headers are entered. Fixed the **Randomize** button & mode-switch re-roll in both `amneziawg.html` and `tool_install.html` (`POST /api/tools/amneziawg/stealth-random` reading `d.values`, replacing broken `GET`). Fixed `.installed` marker timing across all 4 Fleet engines (`openvpn`, `wireguard`, `amneziawg`, `warp`) so failed installs never leave a false installed state. Fixed leftover `warp_actions.sh` → `actions.sh` path in `engines/xray/core/node_agent.py`. Stripped leading emoji flags from Fleet terminal log prefixes (`catalog.py`, `fleet.py`) and single-server modal titles, and added `try/catch` error toasts to WireGuard/AmneziaWG/WARP service & uninstall handlers.

- ADD - Permanent Whole-Panel Contract Test Suite (`tests/test_panel_contracts.py`):
Added automated regression checks verifying every internal `fetch()` URL & HTTP method across all HTML templates against registered Flask routes, verifying every `.sh` script referenced in Python exists on disk, exercising fresh-install → status → service → uninstall lifecycles across all 5 Fleet tools, validating AmneziaWG randomizer output for all 3 modes (`awg31`/`awg20`/`awg15`), and asserting failed installs never pollute `.installed` markers.

## v1.85 (2026.12.25)

- ADD - Multi-Server Live Deployment Terminal with Per-Server Streaming Tabs:
Upgraded `DeploymentRunner` (`app/catalog.py`), `cluster_api.py` (new `/api/cluster/jobs/<job_id>` async offset-polled streaming jobs + live `subprocess.Popen` line streaming), `fleet.py`, and the global bottom **Deployment Terminal** (`base.html`) with live multi-server tabs (`All (N)` + clickable per-server tabs with SVG flags and live `⏳` / `✔` / `✖` status indicators). Wired **WARP**, **OpenVPN**, **WireGuard**, **AmneziaWG**, and **Essentials** fleet installs/edits/uninstalls to close the modal, open the live terminal immediately, stream real-time output from both Main VPS and Sub-Servers in parallel, and auto-refresh tables on completion.

- FIX - Dynamic Fleet Install `register_blueprint` Crash, Mobile Card Row-1 Grid & Servers-Inspired WARP Tab:
Guarded `app/plugins.py` and `app/__init__.py` against calling Flask's `register_blueprint()` after the first request (eliminating the `ISOLATED / AssertionError` crash when installing WARP/OpenVPN/WireGuard/AmneziaWG mid-session). Switched `.bf-mobile-cards` in `common.css` to a locked `grid-row: 1` CSS Grid so labeled info boxes never squeeze beside the Server Name on phones across any page. Redesigned **WARP** (`warp.html`) inspired by the **Servers** tab with clean City/Country subtitles and stacked **IPv4 + IPv6** for both **Server IP** and **WARP IP**.

## v1.84 (2026.12.25)

- FIX - WARP Fleet Install/Toggle/Uninstall Script Path & Engine Directory Resolver:
Fixed `"WARP action script or bash unavailable."` in `app/routes/cluster_api.py` (corrected `core/warp_actions.sh` → `core/actions.sh` and invoked `actions.sh install <target> <license|free>` for both fresh installs and updates/WARP+ upgrades). Fixed `_resolve_engine_dir()` and `_resolve_ovpn_dir()` so having only `modules/<engine>/data/` after a Fleet install never masks the real repo `engines/<engine>/core/` scripts on subsequent edits/toggles/uninstalls across **WARP**, **OpenVPN**, **WireGuard**, **AmneziaWG**, and **Essentials**. Upgraded server names inside all 4 Fleet modals (target pills, per-server Sync rows, and progress/result rows) to render crisp local inline SVG country flags (`bfFlagImg`).

## v1.83 (2026.12.25)

- IMPROVE - Panel-Wide Unified Mobile Card Views (Zero Horizontal Scroll), Shared Centered Server Selector & Xray SVG Flags:
Unified the multi-server selector bar across **Dashboard** and **Essentials** into one shared `.bf-fleet-bar` + `.bf-srv-chip` component in `common.css` (centered `SERVERS` selector with colored dots & SVG flags on both desktop and phone). Converted **Dashboard** Multi-Server `Live Server Graphs` on `< 768px` into vertical stacked server cards (2×2 `CPU` / `Memory` / `Swap` / `Storage` live sparklines + full-width `Network` sparkline). Built a shared `.bf-mobile-cards` responsive table-to-card system in `common.css` (with compact mobile `Select all` header bar, labeled 2-column info tiles, and bottom action bars) and applied it across **Servers**, **Cloudflare WARP**, **OpenVPN**, **WireGuard**, **AmneziaWG**, **Xray** (`Inbounds` & `Nodes`), and **Telegram Bot** (`Store`, `Payments`, `Customers` — all 5 tables). Upgraded **Xray** Inbounds & Nodes from raw grey `FR` emoji text to crisp local inline SVG country flags (`bfFlagImg`).

## v1.82 (2026.12.25)

- IMPROVE - Sticky Floating Top Header, Restored Separate Sub-Tabs, Centered Dashboard Servers & Bottom System Info Strip:
Restored separate floating capsule sub-tab strips and the dedicated Dashboard Monitor Bar below the slim top header (reverted `v1.81` header merge). Made the top floating header genuinely **sticky** on scroll (`position: sticky; top: 14px` desktop / `top: 10px` mobile + `overflow-x: clip` on `html, body` so it stays pinned without any layout overlap at rest), centered the **Servers** selector in the middle of the Dashboard bar with **Time Range** & **Refresh Rate** aligned on the right, and moved the **System Information** strip (`Server`, `Distro`, `Arch`, `Uptime`) to the bottom of the single-server Dashboard below **Network Monitors**.

## v1.81 (2026.12.25)

- IMPROVE - Unified Top Header Bar (Merged Sub-Tabs & Dashboard Controls):
Added a responsive `header_controls` / `header_subrow` slot inside the floating top header (`.bf-slim-header`), merging the **Dashboard** Server Selector, Time Range, and Refresh Rate directly into the top `Dashboard` bar, and merging all page-level capsule sub-tab strips (**Preferences**, **Servers**, **Essentials** + integrated multi-server Target Bar, **Xray**, **Telegram Bot**, and **Tool Install** pages) cleanly into the center of the top bar on desktop and as a hairline-separated second row inside the same single glass card on mobile.

## v1.80 (2026.12.25)

- FIX - Top Header Spacing & Mobile Overlap Across All Pages:
Fixed `.bf-header` in `common.css` inheriting `top: 14px;` onto `position: relative` `.bf-slim-header` (which visually shifted the top header 14px downward into `.bf-content`, leaving only 4px on desktop and a -2px overlap on mobile above sub-tab bars, Dashboard's Server Selector bar, and tool cards). Reset `top: 0;` on both `.bf-header` and `.bf-slim-header` and aligned `.bf-content` top padding (`16px` desktop, `14px` mobile) for crisp, even spacing everywhere.

## v1.79 (2026.12.25)

- IMPROVE - Unified Dashboard Top Time Range & Streamlined 6-Column Live Graphs:
Unified the **Time Range** (`1m`–`All`) and **Refresh Rate** (`1s`/`2s`/`5s`) selectors into a single top Dashboard bar controlling both **Single-Server** (System Resources + Network Monitors + Expand Modal) and **Multi-Server** views, removing the two duplicate per-section time-range dropdowns. Streamlined multi-server mode exclusively to the **Live Server Graphs** table (removing `Bars`, `Cards`, and `Overlay` tabs), split **Memory** and **Swap** into dedicated locked columns (`Server`, `CPU`, `Memory`, `Swap`, `Storage`, `Network`), and standardized every `48px` graph box with a clean 2-line left overlay (used on top, total below; `↑` upload above `↓` download for Network).

## v1.78 (2026.12.25)

- ADD - Multi-Server Dashboard Time Range (`1m`–`All`) & 4 Live Views (`Bars`, `Graphs`, `Cards`, `Overlay`):
Added parallel `/api/fleet/resources/history?ids=...&range=...` fetching real SQLite telemetry history across Main + all selected Sub-Servers, added a **Time Range** dropdown (`1m`, `5m`, `30m`, `1h`, `6h`, `12h`, `1d`, `1w`, `1mo`, `All`) to the Multi-Server Monitor Bar, and added 4 switchable live views: **`Bars`** (modern Apple Glass meters + Network sparkline), **`Graphs`** (1-row-per-VPS table where CPU, RAM/Swap, Storage, and Network are all live mini-area sparklines with overlaid labels), **`Cards`** (responsive Apple Glass server cards grid), and **`Overlay`** (full multi-server comparison charts including Swap).

## v1.77 (2026.12.25)

- IMPROVE - Modern Apple Glass Compact Bars & Full-Height Network Sparkline Box:
Replaced the retro diagonal-striped bars with sleek translucent gradient glass meters using the modern sans-serif UI font (with crisp luminous right-edge accents and centered labels), removed cluttering percentages from **RAM**, **Swap**, and **Storage** bars (`used / total` centered cleanly), and expanded the **Network** live sparkline box to full row height (`48px`) with **Upload (`↑`)** above **Download (`↓`)** overlaid cleanly on the left side.

## v1.76 (2026.12.25)

- IMPROVE - Dashboard Auto-Switch (1 Server Full Charts · 2+ Compact Bars), Zero-Jitter Fixed Columns, Striped In-Bar Meters, Swap & Network Sparkline:
Selecting any single server (Primary or Sub-Server via new `/api/cluster/sysinfo/history` & `/api/fleet/sysinfo/history`) now automatically shows the full normal Dashboard, while selecting 2+ servers automatically switches to **Compact Bars**. Locked column widths (`table-layout: fixed` + `tabular-nums`) to eliminate horizontal jitter during live `1s` updates, upgraded **CPU** and **Storage** to tall striped in-bar progress meters with text inside, stacked **RAM** and **Swap** bars together inside **Memory / Swap**, and added a live mini dual-line **Network** sparkline box above the tabular `↓`/`↑` speed readout.

## v1.75 (2026.12.25)

- ADD - Multi-Server Dashboard Resource Monitor (`Compact Bars` + `Charts` + `1s`/`2s`/`5s` Refresh):
Added `/api/fleet/servers-list` and `/api/fleet/resources` and upgraded **Dashboard** with a **Target Servers** multi-select bar (SVG country flags + `All` toggle), a **`Charts` | `Compact Bars`** view switch (with Windows Explorer / Task Manager style live per-server CPU, RAM, Disk, and Network progress rows in `Compact Bars` mode and colored multi-server lines in `Charts` mode), and a live **`1s` / `2s` / `5s`** refresh interval selector.

- ADD - Multi-Server Essentials (Mixed-State Badges, Parallel Actions & Cross-Server SSH Key Sync):
Added Sub-Server `/api/cluster/essentials/*` and Main `/api/fleet/essentials/*` endpoints and upgraded **Essentials** with a **Target Servers** multi-select bar across **System & Packages**, **SSH Settings**, and **Hardening & Tuning**: shows clear mixed-state badges (`1/2 Installed`, `1/2 Enabled`, `1/2 Active`, mixed SSH ports) with per-server hover tooltips, runs package installs/updates/BBR/Fail2Ban/UFW/Swap/SSH changes across all selected servers in parallel, and merges authorized SSH keys with server tags plus 1-click **`Sync to Missing`**.

## v1.74 (2026.12.25)

- ADD - Unified Multi-Server Users Management (1 DB on Main VPS):
Added `unified_user_server_protocols` and Sub-Server `/api/cluster/users/{provision,update,delete,reset-traffic,config,traffic}` sync endpoints so you can create, edit, bulk-edit, pause/resume, reset traffic, and delete users in one unified **Users** database on Main VPS while assigning **OpenVPN**, **WireGuard**, and **AmneziaWG** configs across **Main + any Sub-Server(s)** (with shared traffic summation, global quota/expiry/device-limit enforcement, per-server SVG flag pickers in **Add / Edit / Bulk Edit**, server switcher pills inside the **Config / QR Modal**, and full multi-server config delivery in the **User Portal** and **Telegram Bot**).

- FIX - OpenVPN Per-User `Max Devices` Override & Default `admin`/`admin` Sub-Server Login:
Always enabled `duplicate-cn` in `engines/openvpn/core/setup_server.sh` so user-level `Max Devices` overrides (e.g., `3` when server default is `1`) are cleanly enforced by `verify.sh`, and defaulted new Sub-Server panel credentials to `admin` / `admin` in **Add Sub-Server(s)** (while still preserving existing panels automatically).

## v1.73 (2026.12.25)

- ADD - Real Local Inline SVG Country Flags, Direct New-Tab Sub-Server SSO (`Open ↗`), Panel Login Manager & Existing-Panel Preservation:
Replaced emoji text flags with crisp zero-CDN inline SVG country flag images (`country_flags.html`) across **Servers**, **Filter Check**, and all VPN/WARP **Fleet Tables** (fixes grey `FR`/`LV` letters on Windows). Upgraded Sub-VPS deployment so fresh servers install a full standalone BlueFalcon UI panel (with optional Panel Port, Admin Username & Password — auto-generated if blank) while servers that already have `b-ui` installed preserve all existing users, credentials, port, secret path, and VPN/Xray configs automatically. Simplified the **Add Server(s)** popup (removed quick-install WARP/Xray toggles), replaced `Switch` with **`Open ↗`** (1-click SSO opening the Sub-VPS panel in a new browser tab), added **`Panel Login`** in the `⋯` row menu to view, copy, or update panel credentials, and removed redundant inline server pills from **Dashboard** and **Essentials**.

## v1.72 (2026.12.25)

- IMPROVE - Servers Table, Country Flags, IPv6, Live Resources Popup & Header Spacing:
Fixed cramped spacing below the floating top header bar (removed redundant `top: 14px` / `top: 10px` offset on `.bf-slim-header`). Redesigned the **Servers** table with auto-detected **Country Flags**, `<Flag> <City> 01/02` auto-naming, stacked **IPv4 + IPv6**, a dedicated clickable **Filter Status** column, consistent **Actions** on Primary and Sub-Servers (`Switch` only on non-active servers, `Test IP`, and `⋯` menu with **Resources** live popup, **Update b-ui**, **Refresh**, **Edit Server**, and **Remove Server**), upgraded **Servers → Advanced** countries into a clean checkbox grid, and moved **Server Filter Alerts** into **Telegram Bot → Notifications & Backups**.

## v1.71 (2026.12.25)

- ADD - Unified Fleet Table + 3-Level `Sync to All` Checkboxes for WireGuard, AmneziaWG & WARP:
Rolled the unified Fleet Table and 3-level hierarchical `Sync to All` checkbox modal (`Master` → `Per-Setting` → `Per-Server`) out to **WireGuard**, **AmneziaWG**, and **Cloudflare WARP**, backed by parallel `/api/fleet/<tool>/{apply,service,uninstall}` and Sub-Server `/api/cluster/<tool>/*` endpoints — allowing single-server or mixed per-server bulk install, configuration, start/stop/restart, and uninstall across Main VPS + all Sub-Servers from one table per tool.

## v1.70 (2026.12.25)

- FIX - Automatic Web Panel Reload After Updates & Tool Actions:
Added `--graceful-timeout 5` to `b-ui.service`'s `gunicorn` command in `install.sh`, returned `Connection: close` on `/api/terminal` when `needs_reload` is active so Gunicorn restarts cleanly in ~1–2 seconds instead of stalling 30s on keep-alive sockets, hardened `_schedule_panel_restart()` with `systemd-run --collect`, added a 2.5s `AbortController` timeout + reconnect detection + `needs_reload` catch-up in `base.html`, and moved `window.bfUninstallTool` back out to proper top-level scope.

## v1.69 (2026.12.25)

- FIX - Panel-Wide Toggle Switches Stuck Red When Switching OFF → ON:
Reordered `.scroll-toggle.off` above `.scroll-toggle.on` (both track and `.thumb` rules) in `app/ui/common.css` so active `.on` states always override `.off`, and updated toggle handlers in `preferences.html` (**SSL**, **Panel URLs**, **Authenticator**) and `servers.html` to toggle both `.on` and `.off` classes cleanly.

## v1.68 (2026.12.25)

- ADD - 3-Level Hierarchical `Sync to All` Checkboxes Across ALL OpenVPN Settings:
Replaced the single Port switch (and fixed its red `.scroll-toggle` class bug) with a clean 3-level checkbox hierarchy (`.bf-row-chk` supporting checked `✓`, indeterminate `–`, and unchecked `☐`) across **every** OpenVPN setting in both **General** (`Protocol`, `Port`, `Connection Limit`, `DNS`) and **Advanced** (`Cipher`, `MTU / MSSFix`, `IPv6 Support`, `Client-to-Client`): a master **`Sync to All`** checkbox at the top, a per-setting **`Sync`** checkbox on every card header, and a per-server checkbox on every VPS row below (checked = locked & mirroring the topper field live; unchecked = unlocked for independent customization), backed by full per-server overrides in `POST /api/fleet/openvpn/apply`.

## v1.67 (2026.12.25)

- ADD - Unified OpenVPN Fleet Table Pilot & `Sync to All` Port Toggle:
Redesigned the **OpenVPN** tab into a single unified **Fleet Table** showing **Main VPS + all Sub-Servers** (live Status, Port & Proto, DNS, User Limit, and per-row `Install` / `Edit` / `Start` / `Stop` / `⋯` actions), plus multi-server selection and a unified **Install / Edit / Bulk Edit** modal with a **`Sync to All`** port toggle — keeping per-server port boxes always visible below (locked and mirrored when ON, unlocked with per-server roll & `Randomize All` when OFF) backed by parallel `/api/fleet/openvpn/*` endpoints.

- CHANGE - Remove Global Top-Right Header Server Switcher & Add Inline Pills:
Removed the global top-right **Header Server Switcher** and **Multi-Server Banner** to keep the top bar clean (Title + Dark/Light toggle only), and placed a lightweight inline **Server Pill Selector** inside **Dashboard** and **Essentials** (shown only when Sub-Servers exist).

## v1.66 (2026.12.25)

- FIX - Offline / New-Device Login Page Layout & Phantom 2FA Field:
Removed the external `cdn.tailwindcss.com` dependency from **Admin Login**, **User Portal Login**, and **Initial Setup** and added complete local CSS (including `.hidden { display: none !important; }` in both `auth_styles.html` and `common.css`) so new phones and filtered networks never flash the hidden Authenticator Code box or broken layouts before CDN caching.

- FIX - Sub-Server Proxy Leaking `vps2_ip:2020` on Redirects (`308` / `302` → `404`):
Hardened `proxy_request_to_subserver()` in `app/cluster.py` to follow canonical trailing-slash redirects (`/essentials` → `/essentials/`) server-side, strip any Sub-Server `http://<ip>:<port>` origin from all `3xx` `Location` headers while preserving Main's Secret Panel URL (`/admin`), downgrade `301`/`308` to `302` to prevent mobile redirect cache poisoning, and switched sidebar tool links to canonical trailing-slash URLs (`/<tool>/`).

## v1.65 (2026.12.25)

- FIX - Sub-Server SSH Deployment Helper & Accurate Deployment Toast:
Fixed `app/cluster.py::_run_ssh_command()` calling non-existent `_ssh_exec` instead of `ssh_deploy.run_ssh_command(..., stdin_data=script, remote_cmd="bash -s")` (which caused `SSH helper module unavailable.`), and updated `pollDeployJob()` in **`Servers`** to show an error toast on failures instead of a green `"Deployment finished."` banner.

- FIX - Opaque Top-Right Server Switcher Dropdown & Remove Duplicate `SSH Keys` Button:
Replaced undefined `var(--bf-surface-1)` on `.bf-srv-dd-menu` and `.srv-float-menu` with solid theme surfaces (`#121319` dark / `#FFFFFF` light) plus raised `.bf-slim-header` stacking (`z-index: 40`) so the switcher never looks transparent or bleeds through buttons behind it, and removed the duplicate `SSH Keys` button inside the `Add Sub-Server(s)` popup.

## v1.64 (2026.12.25)

- ADD - Universal Single + Multi-Server Management Across ALL Tools:
Upgraded the top-right **Header Server Switcher** with checkboxes and **`All` / `Main`** quick controls so you can select **1 server OR multiple servers** and manage **every single tool** (**Essentials, WARP, OpenVPN, WireGuard, AmneziaWG, and Xray**) through its normal UI — mutating actions automatically fan out in parallel across all selected servers with live per-server progress summaries (`_bf_multi`), Xray multi-server inbounds auto-scan each server's own `VPS Country + Global` SNIs, and a smart **Multi-Server Banner** shows installed coverage (`Installed on X/Y`) with 1-click **`Install on Missing`**.

- FIX - `Servers` Page UI Polish & Official Tool Icon Chips:
Fixed the broken `Overview | Advanced` capsule sub-tabs in **`Servers`** (`.bf-subtabs-wrap` + `.bf-subtab-btn`), aligned table headers and checkbox padding to match the rest of the panel, replaced loud uppercase text badges with crisp official **tool icon chips**, and replaced the limited bulk popup with universal **`Manage Together (N)`** + fleet **`Test IPs`** / **`Update b-ui`** actions.

## v1.63 (2026.12.24)

- ADD - Top-Level `Servers` Tab, Full `b-ui` Sub-Server Mode & Header Server Switcher:
Promoted server management out of Xray into a dedicated top-level **`Servers`** tab (with **Overview** & **Advanced** sub-tabs, moving **Filter Check** and **Saved SSH Keys** here). Adding a VPS deploys full **`b-ui` in Sub-Server Mode** (with 1-click upgrade for legacy Xray nodes), and the new **Header Server Switcher** beside the Dark/Light toggle transparently proxies **Dashboard, Essentials, WARP, OpenVPN, WireGuard, AmneziaWG, and Xray** to whichever server you select — while keeping **Users, Telegram Bot, Servers, and Preferences** unified on the Main Server.

- ADD - Bulk Multi-Server Actions:
Added multi-select checkboxes and a **`Bulk Actions (N)`** modal in **`Servers`** to manage 1–20+ servers in parallel: Install/Start/Stop/Uninstall **Cloudflare WARP**, run **Essentials** system updates or enable TCP BBR, Install **Xray** or **Bulk Add Inbounds** (each VPS auto-scans its own `VPS Country + Global` SNIs), run **Filter Checks**, or update **BlueFalcon UI (`b-ui`)** across your fleet in one click.

- UPDATE - Decoupled Xray & WARP UI:
Removed the `Nodes` tab from **Xray** (now cleanly **Inbounds** | **Advanced**) and removed the redundant server pill bar from **WARP** so every tool follows the global Header Server Switcher without cross-tool clutter.

## v1.62 (2026.12.24)

- UPDATE - SNI Scanner Defaults to `VPS Country + Global` & Smart Top-N Pick:
Updated the Xray SNI Scanner (in both **Xray → Inbounds** and **Tool Install**) plus automatic remote-node SNI selection (`select_best_snis`) to select and scan **both the VPS's own country and Global** together by default, automatically ranking and selecting the top `N` fastest verified TLS 1.3 + HTTP/2 SNIs matching your bulk inbound count.

- UPDATE - Xray `Route Outbound via WARP` Enabled by Default:
Enabled `warp_outbound = 1` by default across new Xray installs, database initialization, and remote node agents so Xray automatically routes outbound traffic through Cloudflare WARP whenever WARP is active (and falls back seamlessly to direct internet when WARP is not installed).

## v1.61 (2026.12.24)

- FIX - Mobile & Narrow-Screen Capsule Sub-Tabs Overflow:
Updated `.bf-subtabs` in `app/ui/common.css` to use smart auto-wrap (`flex-wrap: wrap; justify-content: center; border-radius: 22px` on desktop / `18px` on phone) so pages with 4–5 tabs or longer labels (such as **Essentials** and **Telegram Bot**) wrap neatly into balanced rows on phone screens instead of clipping off-screen, while 2–3 short tabs remain a single full capsule pill.

## v1.60 (2026.12.24)

- FIX - `Update Node Agent` 500 JSON Error in Multi-Server WARP:
Fixed a `NameError` in `engines/xray/core/ssh_deploy.py` (`_read_warp_actions_b64` referencing undefined `MODULE_DIR` instead of `Path(__file__).resolve().parents[2]`) and hardened `/warp/api/node-upgrade` and remote `/warp/api/action` endpoints to always return clean JSON error responses.

## v1.59 (2026.12.24)

- ADD - Multi-Server Cloudflare WARP (Main VPS + Remote Nodes):
Added a clean **Server Selector** pill bar (`Main VPS` | Remote Nodes) to the **WARP** tab so you can install, toggle Start/Stop, configure Routing Mode & WARP+ keys, inspect live Server vs. WARP IPs, and uninstall Cloudflare WARP independently on any remote Xray node — plus an optional **`Install Cloudflare WARP`** toggle in **Xray → Nodes → `+ Add Server`**, native WARP + zero-SSH `/self-update` endpoints on `b-ui-xray-agent`, and a 1-click **`Update Node Agent`** card for existing pre-`v1.59` nodes.

## v1.58 (2026.12.24)

- FIX - Stray Empty Box Below Xray Tables:
Added `.xr-node-menu.hidden { display: none !important; }` so `#xr-node-float-menu` stays completely invisible when closed instead of showing an empty rounded box below the table card.

- UPDATE - Unified `Xray → Advanced` UI Matching Preferences & Telegram Bot:
Redesigned **`Xray → Advanced`** into a clean centered vertical card stack (**Connection & Subscription**, **Routing & Safety**, **Filter Check**, **Uninstall Xray**) using the panel's unified inputs, labels, hairline dividers, and Apple **Toggle Switches** (`.scroll-toggle`) with clear descriptions instead of checkboxes and nested subpanels.

## v1.57 (2026.12.24)

- UPDATE - Move `Filter Check` to `Xray → Advanced` & Show Main VPS IP:
Moved the collapsible **`Filter Check`** card into **`Xray → Advanced`** so **`Xray → Nodes`** is one ultra-clean **`Servers`** table card, and updated the **Main VPS** row to show its real public IP (`share_address || public_ip`) instead of `This VPS`.

- FIX - Clipped `⋯` Node Action Menu in `Xray → Nodes`:
Replaced the in-table `position: absolute` dropdown (which was clipped by the table scroll container and cut off `Delete Node`) with a `position: fixed` floating popover anchored to the clicked `⋯` button that auto-flips upward near the viewport bottom and never creates an inner table scrollbar.

## v1.56 (2026.12.24)

- UPDATE - Minimal & Organized `Xray → Nodes` Tab:
Simplified **Xray → Nodes** into 2 clean cards: a unified **`Servers`** table (showing **Main VPS** + Remote Nodes together with `SSH Keys`, `Test All`, `+ Add Server`, and clean `Test IP | Edit | ⋯` row menus) and a collapsible **`Filter Check`** card gated by a master toggle switch (Countries + Telegram Alert + Interval/Min Pass/Fail Streak), moving **Smart Per-User Server Balancing** and **Auto-Refresh Sub (Hours)** into **Xray → Advanced** and moving **Saved SSH Identities** into the `SSH Keys` modal.

## v1.55 (2026.12.24)

- UPDATE - Unified `Advanced` Capsule Tabs Across All Tools With Inline WARP & Telegram Settings:
Restored dedicated floating capsule **`Advanced`** sub-tabs across **Xray**, **OpenVPN**, **AmneziaWG**, **WireGuard**, **WARP**, **Telegram Bot**, **Essentials**, and initial **Tool Install** screens, while moving **WARP** Routing Mode & WARP+ Key directly inline inside the **Cloudflare WARP** card on the main `Overview` tab (removing the popup modal) and making **Telegram Bot** Store titles (`Bot Title (English)`, `Bot Title (فارسی)`) and `Device Limit Action` always visible inline inside the `Store` card instead of hidden.

## v1.54 (2026.12.24)

- UPDATE - Keep Dedicated `Advanced` Tab on Xray Only & Restore Other Tools:
Kept the dedicated **`Advanced`** capsule sub-tab on **Xray** (`Inbounds | Nodes | Advanced`), while restoring **OpenVPN**, **AmneziaWG**, **WireGuard**, **WARP**, **Telegram Bot**, **Essentials**, and the initial **Tool Install** screens to their compact `v1.52` layouts.

## v1.53 (2026.12.24)

- UPDATE - Dedicated `Advanced` Capsule Tab Across All Tools & Install Screens:
Replaced all inline `Advanced Options ▾` disclosure dropdowns, hidden gear modals, and bottom-of-page Uninstall rows with a unified floating capsule **`Advanced`** sub-tab (with symmetric Lucide settings icon and `?tab=advanced` URL sync) across **Xray** (`Inbounds | Nodes | Advanced`), **OpenVPN** (`General | Advanced`), **AmneziaWG** (`General | Advanced`), **WireGuard** (`General | Advanced`), **WARP** (`Overview | Advanced`), **Telegram Bot** (`Bot | Store | Payments | Customers | Advanced`), **Essentials** (`System & Packages | SSH Settings | Hardening & Tuning | Advanced`), and the initial **Tool Install** screens for OpenVPN, AmneziaWG, and Xray.

## v1.52 (2026.12.24)

- ADD - Multi-Country Filter Watchdog (`check-host.net`) & Anti-Spam Telegram Bot Alerts:
Upgraded the Xray Filter Watchdog so you can select 1 or more target countries (**Iran, Russia, China, Turkey, Belarus, Kazakhstan, UAE, Ukraine, Germany, Netherlands, USA, UK**) with live `check-host.net/nodes/hosts` discovery, monitoring both your **Local Main VPS** (`Test Main IP`) and all enabled **Remote Nodes** (`Test IP` / `Test All IPs Now`), and sending clear **🚨 Filtered** and **✅ Recovered** Telegram Bot notifications without alert spam.

- UPDATE - Removed Cloud Auto-Node & Auto-Pool Blueprint:
Removed Cloud Providers (API), Cloud Auto-Deploy, Auto-Pool Blueprint, and Cloud Auto-Replace to keep **Xray → Nodes** clean, fast, and focused on reliable SSH Remote Nodes, Shared Pool Smart Balancing, and Multi-Country Filter Watchdog alerts.

## v1.51 (2026.12.24)

- FIX - HostVDS Cross-Subnet SSH & Node Deploy `Port 22 unreachable` When WARP Is Active:
Fixed `_tcp_preflight()`, `run_ssh_command()`, and `node_request()` so when binding to the Main VPS native IP (`-b <eth0_ip>`) times out reaching another cloud subnet (e.g. HostVDS `185.181.112.x` → `188.130.207.x`), BlueFalcon automatically falls back to the working default/WARP route and caches that per-host routing choice.

- ADD - Cloud-Init Early SSH Key Grace Retry:
Added an automatic 6-second retry during initial Cloud VPS provisioning when `sshd` opens port 22 a few seconds before `cloud-init` finishes installing `/root/.ssh/authorized_keys`, preventing false deploy failures and unnecessary VPS deletions.

## v1.50 (2026.12.24)

- ADD - Auto-Inject Admin SSH Key on Cloud-Provisioned VPSes:
Added an **Admin SSH Key (Auto-Inject on New Cloud VPSes)** option inside **Xray → Nodes → Cloud Providers (API)** where you can pick a saved SSH Key Identity (auto-deriving its public key via `ssh-keygen -y`) and/or paste OpenSSH public key(s); BlueFalcon automatically appends your key(s) into `/root/.ssh/authorized_keys` on every newly created VPS (Cloud Auto-Deploy, Auto-Pool Blueprint, and Watchdog Auto-Replace) so you can SSH directly from Termius or PC immediately.

## v1.49 (2026.12.24)

- ADD - Built-In HostVDS (OpenStack) Cloud Provider Driver:
Added native **HostVDS (OpenStack Keystone v3 + Nova v2.1 + Glance v2 + Neutron v2.0)** support under **Xray → Nodes → Cloud Providers** with pre-filled `https://os-api.hostvds.com/identity/v3`, automatic Project ID discovery, 1-click `openrc.sh` auto-fill, all 10 HostVDS regions and plans, dynamic per-region Flavor/Debian-12 Image/SSH Keypair resolution, automatic `Internet-*` IPv4 network fallback, and automatic `allow_all` Security Group attachment.

- FIX - Cloud Provisioning Error Freeze & Custom REST API Improvements:
Fixed the status polling bug where failed cloud creations froze on `Provisioning…` instead of showing the provider error, fixed Jinja2 stripping `{{...}}` placeholders in Custom REST forms, added **Edit Provider**, **Test URL**, and **Extra Headers** support, safely JSON-escaped template variables, and surfaced full OpenStack/REST HTTP error details.

## v1.48 (2026.12.24)

- ADD - Auto-Pool Blueprint (Minimum Nodes with Per-Node Provider / Region / Plan / Ports):
Added a per-slot `Auto-Pool Blueprint` inside **Xray → Nodes** where you set your target minimum node count (e.g. `5`) and customize each individual slot's Cloud Provider, Region, Plan/Size, Inbounds count, and Port(s), with 1-click **Provision Missing** to auto-create clean nodes for every empty slot.

- ADD - Watchdog Self-Healing Pool Maintenance:
Added `Auto-Maintain Pool in Watchdog` so if any blueprint slot becomes empty (deleted or destroyed after filtering), the Watchdog automatically provisions a fresh clean VPS matching that exact slot's Provider, Region, Plan, and Ports to keep your Shared Pool at full size 24/7.

## v1.47 (2026.12.24)

- ADD - Multi-Provider Cloud Auto-Provisioner & `check-host.net` Iran Clean-IP Testing:
Added pluggable Cloud VPS API drivers (Hetzner, DigitalOcean, Vultr, Linode, Scaleway, UpCloud, plus a Custom REST API driver for any provider) with encrypted API tokens; one-click **Cloud Auto-Deploy** creates a VPS, installs Xray + lightweight Agent, verifies TCP reachability from Iranian `check-host.net` nodes, auto-destroys blocked IPs and retries until clean, and adds it to your Shared Pool.

- ADD - Smart Load-Balanced Shared Pool & Iran Filter Auto-Replace Watchdog:
Added deterministic per-user Shared Pool server rotation and configurable `Profile-Update-Interval` auto-refresh headers on `/sub/<token>` so traffic spreads evenly across all VPSes, plus a periodic Iran Filter Watchdog (`Test IP` / `Test All IPs Now` / `Replace` / optional Auto-Replace) that alerts via Telegram, spins up a fresh clean replacement VPS, migrates all users seamlessly, and deletes the filtered VPS.

## v1.46 (2026.12.24)

- UPDATE - Reorganized Telegram Bot Tabs (`Bot` + `Store` Gated by `Store Bot` Toggle):
Merged Bot Connection, System Alerts, and Telegram Backups into the `Bot` tab; renamed `"Interactive Xray Store"` to `Store Bot` inside the `Store` tab and set it OFF by default so Store settings, `Payments`, and `Customers` tabs stay hidden until enabled.

- ADD - Dedicated `/telegram/api/store-settings` Endpoint:
Isolated Store Bot settings (`store_enabled`, Support Username, Public Subscription URL, Bot Titles EN/FA, Device Limit Action) from Bot Connection saves so updating bot credentials never overwrites Store Bot configuration.

## v1.45 (2026.12.24)

- FIX - Cloud Bridge MTU < 1500 SSH Handshake & Node Deploy Black-Hole:
Added compact modern SSH algorithm negotiation (`KexAlgorithms`, `Ciphers`, `MACs`, `HostKeyAlgorithms`) so OpenSSH 9.x `KEXINIT` packets stay ~320 bytes instead of ~1,500 bytes and never hang at `SSH2_MSG_KEX_ECDH_REPLY` on VPS networks that silently drop 1,500-byte frames.

- ADD - Automatic Per-Target Path-MTU Detection & TCP MSS Clamping:
Automatically detects silent 1,500-byte path-MTU drops (`ping -M do -s 1472` vs `1372`) on Linux, enables `net.ipv4.tcp_mtu_probing=1` (on both Main and newly deployed Remote Nodes), and installs an idempotent per-target `TCPMSS --set-mss 1300` rule so the 35 KB Node Agent upload and all Node API traffic run reliably at full speed.

## v1.44 (2026.12.24)

- FIX - WARP MTU-1280 Black-Hole & Xray Node SSH `Connection timed out`:
Added IPv4/IPv6 `TCPMSS --clamp-mss-to-pmtu` mangle rules to Cloudflare WARP (`wgcf.conf`, with auto-upgrade for existing installs) so large SSH `KEX_ECDH_REPLY` and TLS packets never stall over WARP's 1280 MTU tunnel.

- UPDATE - Hardened Xray Node SSH Deployer & Direct Native-IP Binding:
Hardened `ssh_deploy.py` and `nodes.py` with `-o IPQoS=none`, `-o GSSAPIAuthentication=no`, non-blocking IPv4 GeoIP checks, a fast TCP port pre-check for clear firewall/port error messages, and automatic native interface IP binding (`-b <vps_ip>`) when WARP is active so VPS-to-VPS SSH deployment and Node Agent API calls bypass WARP cleanly.

## v1.43 (2026.12.24)

- FIX - Replace Broken Gear & Verified Badge SVGs Across Panel:
Replaced all 5 crooked hand-typed gear SVGs (`Preferences`, theme icons, WARP settings, and Xray SNI scanner) with the verified symmetric Lucide `settings` gear, and replaced the lopsided `BlueFalcon` verified badge on tool pages with the symmetric Material Symbols `verified` rosette.

- UPDATE - Official Brand Tool Icons & Panel-Wide Lucide UI Icons:
Upgraded all 7 built-in tools to verified official brand SVGs (OpenVPN, WireGuard, Cloudflare WARP, Telegram, AmneziaWG, Xray, and Essentials) with matching tinted header icon chips, and added crisp Lucide icons across sub-tabs (`Preferences`, `Telegram Bot`, `Essentials`, `Xray`), Dashboard metric headers, and Users toolbar actions.

## v1.42 (2026.12.24)

- UPDATE - Remove Tools Management & Add Permanent Per-Tool Sidebar Tabs:
Completely removed the Tools Management (`/store`) tab and page; all 7 built-in tools (`Essentials`, `WARP`, `Telegram Bot`, `OpenVPN`, `WireGuard`, `AmneziaWG`, `Xray`) now live permanently in the sidebar with a subtle green dot indicating installed tools.

- ADD - Built-In Full-Page Install Views & Per-Tab Uninstall:
Uninstalled tools default to a clean full-page Install screen inside their own tab (with full ports, DNS, stealth params, and Xray's Local SNI Scanner) that switches seamlessly into the active management page after installation, with a clean `Uninstall` action tucked inside each installed tool's `Advanced Options` or card settings.

## v1.41 (2026.12.23)

- UPDATE - Xray-Exclusive Telegram Store & Subscription-First Config Delivery:
Focused the Telegram Store exclusively on Xray (tapping `💎 Products` opens Xray plans, Custom Plan, and Free Trial directly with no protocol step), sends only the Xray Subscription QR + link by default with an on-demand `🔗 Direct Configs` button underneath, adds clean blank-line spacing between direct configs, and fixes Persian RTL/LTR title layout.

- UPDATE - Reorganized 5-Tab Telegram Bot Panel (`Bot | Notifications | Store | Payments | Customers`):
Separated System Alerts & Auto-Backup into a dedicated `Notifications` tab, unified Xray Plans, Packs, Custom Plan Builder, Free Trial, and Referral Bonus under `Store` with independent per-tab Save APIs, moved pending Top-Up Receipts to the top of `Payments`, and updated the green `Products` button icon to `💎`.

## v1.40 (2026.12.23)

- FIX - Telegram Xray Subscription URL Showing `127.0.0.1`:
Fixed `_detect_public_ip()` and `_public_origin()` in the Telegram bot to read `public_ip` from nested VPN tool settings (`ov["settings"]["public_ip"]`), honor the panel's real HTTPS keys (`panel_domain` / `panel_ssl_enabled`), and fall back to live public IPv4 auto-detection so Xray subscription links always use your reachable VPS IP or domain.

## v1.39 (2026.12.23)

- UPDATE - Telegram Bot Colored Buttons & Blockquote Info Cards:
Upgraded the entire Telegram bot with native Bot API button colors (Green `Products`, `Wallet`, `Top Up`, `Auto Account`, `Get Configs`, `Approve`; Blue `My Services`, protocols, plans, add-ons; Red `Cancel`, `Unlink`, `Reject`; Dark navigation) and sleek `<blockquote>` summary cards across Home, Products, Services, Wallet, Referrals, Settings, and Admin.

- UPDATE - One-Tap External Support Link (`↗`):
Turned the Settings `Support` button into a direct blue `url` button (`https://t.me/<support>`) with Telegram's native `↗` external link arrow.

## v1.38 (2026.12.23)

- UPDATE - Crisp Minimal Telegram Bot Copy & Exact Main Menu Layout:
Redesigned all English and Persian bot screens with short, scannable lines, clean visual dividers (`━━━━━━━━━━━━━━`), and your exact Main Menu row layout (`Products` → `Wallet | My Services` → `Refer Friend | Settings` → `Admin`).

- UPDATE - Custom Device Count Typing in Custom Plan Builder:
Added direct custom number input (`1–10`) alongside preset buttons on Step 3 (Devices) of the Custom Plan Builder.

## v1.37 (2026.12.23)

- UPDATE - Minimal Telegram Main Menu & Sticky Panel Sub-Tabs:
Simplified the bot Main Menu to `Products | My Services | Wallet | Refer Friend | Settings | Admin` (moving `Link Account` inside `My Services`, `Free Trial` inside `Products`, and `Support` inside `Settings`), and made Telegram Panel sub-tabs sticky across saves and reloads.

- ADD - Structured Payment Methods (Card-to-Card & Crypto/USD):
Replaced plain payment text boxes with a full Payment Methods table (`+ Add Method`, `Edit`, `Active/Hidden`, `Delete`) with dedicated Card Number + Owner Name and Crypto Wallet Address + Memo fields displayed with tap-to-copy formatting in Telegram.

- ADD - Per-User Max Devices Limit (OpenVPN + Overlap-Only Xray Monitor):
Added `Max Devices` across Unified Users (`Add`, `Edit`, `Bulk Edit`) and Telegram Plans, with instant login-time enforcement in OpenVPN `verify.sh` and a zero-false-positive overlap-only IP monitor for Xray/multi-VPN (`Auto-Pause 5 min` or `Warn Only`).

- ADD - Protocol-First Telegram Store & Custom Plan Builder:
Grouped `Products` by active VPN protocol (`Xray`, `OpenVPN`, `WireGuard`, `AmneziaWG`, optional `All-in-One`) and added a toggleable Custom Plan Builder letting customers choose GB, Days, and Devices with automatic pricing.

## v1.36 (2026.12.23)

- UPDATE - Smart Auto-Named Telegram Plans & Clean Buttons:
Made Plan and Add-On custom names optional (auto-naming cleanly from duration & data like `1 Month · 100GB · $1` / `۱ ماهه · 100 گیگ · 100,000 تومان`), eliminated duplicate GB/Days text on bot buttons, and formatted whole USD amounts cleanly (`$1` instead of `$1.00`).

- ADD - Smart Plan Ordering & Reorder Controls:
Automatically ordered VPN plans by duration, data, and price with `↑` / `↓` reorder buttons in the Telegram Bot panel tab.

## v1.35 (2026.12.23)

- FIX - Telegram Bot Tab 500 Error When Xray Is Installed:
Fixed a mistyped Xray inbound picker method call (`list_xray_inbounds_for_picker` → `list_xray_inbound_choices`) in the Telegram Bot panel plugin so `/telegram/` opens cleanly when Xray is installed.

## v1.34 (2026.12.23)

- FIX - Telegram Bot False-Installed Status in Tools Management:
Changed Telegram Bot's module shortcut from `b-ui` to `bf-telegram` and hardened catalog detection so empty shortcuts or the main `b-ui` CLI never falsely mark a tool as installed before installation.

## v1.33 (2026.12.23)

- ADD - Dedicated Telegram Bot & VPN Store Engine:
Added a full native Telegram VPN Store & Self-Service Bot (`engines/telegram/`, zero external pip packages) with its own Tools Management card and dedicated sidebar tab (`Setup & Alerts`, `Plans & Add-Ons`, `Payments`, `Customers`), removing the duplicate Telegram subtab from Preferences.

- ADD - Bilingual (EN / فارسی) & Dual-Currency (تومان / USD) Customer Store:
First-time `/start` lets customers pick Language and Currency (changeable anytime in Settings), browse Plans & Extra GB/Days Add-Ons, top up via Card/Bank/Crypto receipt screenshots with 1-tap Admin Approve/Reject in Telegram, claim optional 1-time Free Trials, earn Referral Invite bonuses, and receive live Xray subscriptions, QR photos, and `.ovpn`/`.conf` files directly in Telegram.

- ADD - Custom/Random VPN Accounts & Account Link / Transfer:
Customers can own multiple VPN accounts, choose Random or Custom Username & Password (validated against all protocols), view/rename/change passwords inside Telegram, unlink accounts without deleting them, and link existing panel accounts via username + password.

- ADD - In-Telegram Admin Panel:
Admins get 1-tap receipt approval (plus custom-amount approval and rejection), live store & server stats, customer/VPN search with balance adjustment and pause/enable toggles, and broadcast messaging.

## v1.32 (2026.12.23)

- UPDATE - Minimal Users Header & Unified Bulk Edit Modal:
Removed the cluttered Actions dropdown and duplicate Attach/Detach button from Users; selecting 1+ users now reveals one single `Bulk Edit (N)` button opening a unified modal for Status (`Keep | Enable | Disable`), VPN Protocols, Xray Inbounds, Traffic Limit, Expiry, Reset Traffic, and Delete.

- UPDATE - Single Tri-State Protocols & Inbounds Checklist:
Replaced the 2-tab `Attach | Detach` modal with one unified tri-state checklist (`✓` all selected have it, `–` mixed with `k/N` badge left untouched unless clicked, `☐` none have it) for both VPN protocols and individual Xray inbounds.

- UPDATE - No Duplicate Select All / Deselect All Menus:
Removed `Select All` / `Deselect All` from menus and Xray inbound headers wherever a master checkbox already exists (locked in as a global panel rule).

## v1.31 (2026.12.23)

- FIX - High-Contrast Toggle Switches (Dark & Light):
Fixed invisible OFF toggle switches across Preferences and the panel by giving every `.scroll-toggle` a clear muted crimson OFF track and crisp emerald green ON track in both Dark and Light modes.

- UPDATE - Unified Floating Shell Geometry:
Matched the Top Header and Bottom Deployment Terminal to the floating rounded Sidebar dock (`18px` corners, uniform `14px` outer gap, matching surface and border, smooth height-based terminal collapse).

- FIX - Panel-Wide Dark & Light Mode Contrast:
Replaced leftover hardcoded dark backgrounds, borders, buttons, and text across WARP, Essentials, Preferences, Users, and Tools Management with unified semantic Dark/Light theme tokens.

## v1.30 (2026.12.23)

- UPDATE - Panel-Wide Custom Checkboxes:
Replaced raw browser checkboxes across Users, Xray, SNI Scanner, and modals with one unified rounded Royal Cobalt Blue checkbox (18px, centered in table cells, with white checkmark and indeterminate dash — identical to Essentials).

- UPDATE - Unified Framed Tables & Capsule Filters:
Aligned the Users table card to match Essentials and Xray with balanced outer padding, a framed recessed-header table shell, subtle selection row highlights, dark bordered Config/Edit icon buttons, and a Royal Cobalt Blue capsule filter bar (`All | Online | Paused`).

## v1.29 (2026.12.23)

- UPDATE - Essentials Master Table Checkbox:
Added a clickable select-all / clear master checkbox (with checked, indeterminate, and empty states) directly in the System & Packages table header and replaced the hidden `...` dropdown with a direct 1-click `Select Missing` button.

- FIX - Balanced Dropdown Chevron Arrows Panel-Wide:
Replaced the cramped default browser `<select>` arrows across the entire panel and all plugins with a custom vector chevron aligned cleanly at 14px from the right edge (matching left padding) in both Dark and Light modes.

## v1.28 (2026.12.23)

- UPDATE - Unified Obsidian & Royal Cobalt Blue Panel Design System:
Applied one consistent visual system across the entire panel — floating capsule subtabs with vibrant Royal Cobalt Blue active pills, pitch-dark telemetry counter pills, rounded sage-green Running status indicators, crisp high-contrast titles, dark bordered protocol tags, and unified primary buttons everywhere.

- UPDATE - Option 1 Subtle "Advanced Options ▾" Expander:
Replaced the bulky Advanced Options toggle bar on OpenVPN, AmneziaWG, and Xray with a clean centered "Advanced Options ▾" inline link inside the main card.

## v1.27 (2026.12.23)

- UPDATE - Zero-Redundancy Minimal VPN Tabs:
Removed duplicate Overview cards from WireGuard, OpenVPN, AmneziaWG, and Xray so settings already visible in inputs or tables (like Port, DNS, Protocol, Cipher, Mode, and Inbounds counts) are shown once instead of repeated.

- UPDATE - Cleaner Tools Management Cards:
Removed the redundant top-right `Installed` badge on installed tools since the bottom action buttons already show installed and running status clearly.

## v1.26 (2026.12.23)

- UPDATE - WARP + Essentials-Inspired VPN Tabs & Advanced Options Toggle:
Redesigned OpenVPN, WireGuard, AmneziaWG, and Xray full-page tabs with WARP-style Overview cards (`bf-meta-strip` live chips + inner summary tiles) and replaced the separate `Advanced` subtab with an inline `Advanced Options` toggle switch (Xray keeps just `Inbounds | Nodes`).

- UPDATE - Tool Removal Exclusively in Tools Management:
Added the `Uninstall` button to every installed VPN card in Tools Management and removed all duplicate `Danger Zone` / `Remove` sections from inside the OpenVPN, WireGuard, AmneziaWG, Xray, and WARP tabs.

## v1.25 (2026.12.23)

- UPDATE - Essentials-Style Dedicated VPN Tabs:
Redesigned Xray, OpenVPN, WireGuard, and AmneziaWG full-page tabs to match Essentials with clean top subtabs, inline Running/Stopped status pills, full-width Inbounds and Remote Nodes tables, inline Saved SSH Identities, and standalone Danger Zone cards.

- FIX - Zero Auto-Assignment for New Protocols, Inbounds & Nodes:
Existing users never automatically receive newly installed VPN protocols, newly created Xray inbounds, or newly added Remote Nodes; replaced wildcard assignment with explicit inbound checklists and upgraded batch Attach/Detach to merge or remove individual Xray inbounds.

## v1.24 (2026.12.23)

- UPDATE - Dedicated Sidebar Tabs for All Installed Tools:
Every installed VPN tool (OpenVPN, WireGuard, AmneziaWG, Xray) now gets its own full-page sidebar tab alongside Essentials and WARP; clicking the Settings (gear) button in Tools Management opens that tool's dedicated page directly.

- ADD - Per-User Xray Inbound Selection:
Added an All vs Selected Xray inbounds picker in Add User, Edit User, Bulk Create, and Attach Protocols (grouped by Local VPS and Remote Nodes) with real server-side enforcement in both Local Xray and Remote Node Agents plus filtered /sub/<token> subscriptions.

## v1.23 (2026.12.23)

- ADD - Zero-Panel Multi-Server Remote Nodes (SSH Auto-Deploy):
Add one or several remote VPSes via SSH (no full b-ui panel installed on remote servers — only Xray-core + a lightweight ~15 MB stdlib Agent) with live green Ready + country checks, duplicate-city auto-naming (e.g. 🇫🇷 Paris 01, 🇫🇷 Paris 02), and automatic country-matched SNI selection.

- ADD - Saved SSH Identities (Quick-Fill):
Added Termius-style encrypted SSH Identities (username + password or private key) for 1-click quick-fill and Copy Auth to All across multi-server batches.

- ADD - Unified Multi-Node Inbounds, Subscriptions & Shared Quotas:
Manage Local + Remote Nodes' inbounds from Main (including Target Server: Local, any Node, or All Servers), auto-sync users' exact UUIDs across every node, merge all servers into one live /sub/<token> link, and enforce one shared GB quota across all servers.

## v1.22 (2026.12.23)

- UPDATE - Unified Xray Install & New Inbound Layout:
Matched Install Xray and New Inbound with one clean General order (Remark, Inbounds 1–25, Transport, Security, TCP Port(s), single SNI) and removed the broken Bulk Create toggle and duplicate SNIs field.

- ADD - Smart Ordered Ports & SNI Auto-Selection:
Type one or several ports in order (e.g. 443 8443 2053) with extra inbounds auto-filled randomly; finishing an SNI scan auto-checks the best N SNIs, expands Inbounds if you pick more, or auto-fills remaining slots with the next best SNIs.

- ADD - Xray Server DNS Settings:
Added a Server DNS selector (Cloudflare, Google, Quad9, AdGuard Ad-Block, System Default, or Manual) in both Install Xray -> Advanced and Xray Settings -> Advanced.

## v1.21 (2026.12.23)

- UPDATE - Country Flag & City Default Inbound Names:
Auto-named new Xray inbounds as "<Flag> <City> - <SNI>" (e.g. "🇫🇷 Paris - Apple") using the VPS's detected location and kept flag-prefixed remarks clean in share links.

- ADD - Bulk Create Xray Inbounds:
Added a Bulk Create toggle inside New Inbound so you can create multiple inbounds at once (1 per SNI, directly from the SNI Scanner or pasted list) with unique random or sequential ports and fresh keys.

- ADD - Bulk Attach / Detach Protocols in Users:
Upgraded batch protocol management into a 2-tab Attach | Detach popup (plus a quick toolbar button when users are selected) that adds or removes specific VPNs without touching users' other protocols.

- FIX - Stale Protocol Links After Uninstall & Reinstall:
Automatically cleaned up user protocol links whenever a VPN tool is uninstalled or its database is reset, preventing empty QR tabs after reinstalling Xray or other tools.

## v1.20 (2026.12.23)

- ADD - Worldwide 250+ SNI Catalog & VPS Auto-Location:
Expanded the SNI catalog across Global Anycast plus 50+ countries (all major EU, Asia, Middle East, Americas, Oceania, and Africa hubs), automatically detected the VPS's real country, and pre-selected the VPS country's SNIs by default.

- UPDATE - Flat Sortable SNI Table, Searchable Regions & Add SNI Popup:
Replaced in-table grouping with a clean flat sortable table, added a searchable multi-select Regions dropdown with counts, moved + Add SNI onto the main toolbar (opens a multi-SNI popup), and updated scanner presets to Rounds 2/5/10, Workers 5/10/20, and Timeout 1/2/3s.

- ADD - Hybrid Local + VPS Reality Verification:
Added live parallel VPS Check (TLS 1.3 + HTTP/2 + server ping) alongside Local ISP Ping, Jitter, and Success, and renamed PQ to Quantum with plain-English tooltips.

## v1.19 (2026.12.23)

- UPDATE - Xray Settings Layout Consistency:
Moved the + Add Inbound button inside the Inbounds tab below the list and moved Danger Zone (Uninstall) to the shared modal footer so Uninstall stays visible on both Inbounds and Advanced tabs.

## v1.18 (2026.12.23)

- UPDATE - General & Advanced Tabs Across All Tools:
Replaced collapsed "Advanced Options" dropdowns with clean General | Advanced tabs across OpenVPN, AmneziaWG, Xray Install, and Xray Inbounds (now a global panel rule).

- UPDATE - Cleaner 2-Tab Xray Settings & Dedicated Inbound Modal:
Simplified Xray Settings to 2 tabs (Inbounds | Advanced) with + Add Inbound in the header opening a dedicated New/Edit Inbound popup with General | Advanced tabs.

- UPDATE - Windows-11 Style Grouped Local SNI Scanner:
Rebuilt the SNI Scanner into an always-visible grouped table with collapsible region headers, group & row checkboxes, sortable Latency / Jitter / Success / PQ columns, a smart green Start Scan button (progress + red Stop on hover), Use button, and a gear Settings popover for custom SNIs and scan options.

## v1.17 (2026.12.23)

- UPDATE - Minimal User Configs Title & Bottom Xray Inbound Selector:
Simplified the User Configs popup title to just the username, removed bottom Xray copy buttons (click QR directly to copy), and moved the Xray inbound selector pills cleanly below the QR in both Admin Configs and User Portal.

## v1.16 (2026.12.23)

- UPDATE - Cleaner User Configs Popup & Click-to-Copy QR:
Removed the Portal URL bar from the User Configs popup, centered protocol tabs, always showed the QR-type bar (including OpenVPN's Download QR tab), made every QR click-to-copy, and removed redundant Copy Download Link buttons for OpenVPN/WireGuard/AmneziaWG.

- ADD - Multi-Inbound Xray QR Switcher:
Renamed Xray's tabs to Subscription and Inbounds with per-inbound QR switching pills plus Copy Subscription and Copy Inbound/Inbounds Link buttons in both Admin Configs and User Portal.

## v1.15 (2026.12.22)

- FIX - Xray 26 REALITY Public Key Mismatch:
Updated the x25519 and ML-DSA-65 parsers to support Xray 26's "Password (PublicKey):" label so REALITY client links always carry the exact public key matching the server private key, and auto-healed existing mismatched inbounds on update or config apply.

- FIX - Xray 26 Outbound Deprecation Warning:
Moved freedom outbound domainStrategy into streamSettings.sockopt.domainStrategy so Xray 26 starts cleanly with zero config warnings.

## v1.14 (2026.12.22)

- FIX - Xray Client Connectivity & Config Sync:
Passed XRAY_LOCATION_ASSET during config validation, replaced external geoip:private dependency with built-in private IP CIDRs, only applied SO_MARK when WARP is active, percent-encoded VLESS URIs (spx/path), surfaced apply errors, and auto-synced Xray on update.

- FIX - Xray Advanced Accordions & Single-Row Settings Tabs:
Fixed "Advanced Options" (Install) and "Keys, Post-Quantum & Advanced" (Add/Edit Inbound) accordions, aligned all 3 Xray Settings tabs onto 1 clean row, and styled Scan SNIs / Verify / Pause / Edit buttons cleanly.

- UPDATE - Faster 57-SNI Local-ISP Scanner & Mobile Layout:
Upgraded to a 10-worker continuous queue with 2-fail early abort (4-5x faster), added region counts (e.g. All (57), Asia (4)) + selected SNI counter, and polished phone layout.

## v1.13 (2026.12.22)

- ADD - Native Xray Engine (VLESS + REALITY):
Added a built-in official xray-core engine inside Tools Management supporting RAW (XTLS-Vision), XHTTP, REALITY, TLS, Post-Quantum ML-DSA-65, and Native VLESS Encryption (X25519 / ML-KEM-768) with zero extra sidebar clutter.

- ADD - Multi-Inbound Manager & 57-SNI Local-ISP Scanner:
Added a tabbed Xray Settings popup to manage multiple VLESS inbounds, scan 57 verified SNIs directly from your local device internet with 1-click apply, and toggle Private-IP, BitTorrent, Ads, and WARP routing.

- ADD - Live Subscriptions & Unified Shared Quota:
Added public /sub/<token> links with Subscription-Userinfo GB/expiry headers for Happ, Hiddify, v2rayNG, and Streisand (plus ?format=bui JSON for a future BlueFalcon Client App), fully integrated into Users and User Portal (/user).

## v1.12 (2026.12.22)

- ADD - Smart Username & Password Checks:
Made User Password required (even 1 character works) and added per-protocol validation that tells you the exact VPN and invalid character if a username or password is rejected.

- UPDATE - OpenVPN Shared Cert + Embedded Credentials:
Switched OpenVPN to 1 shared client cert with per-user <auth-user-pass> embedded inside .ovpn files plus username-as-common-name, so downloading connects in 1 tap and swapping username/password inside a shared .ovpn works for any active user.

- UPDATE - Auto-Rebuild OpenVPN Config on Password Change:
Editing a user's password now updates /etc/openvpn/server/auth/users.db and rebuilds their .ovpn file automatically, and the updater migrates existing OpenVPN servers cleanly.

## v1.11 (2026.12.22)

- FIX - OpenVPN Authentication Failed:
Fixed unified user sync writing to the wrong users.db path and switched OpenVPN to 1-tap certificate auth (client-connect hook) so OpenVPN Connect imports and connects without login prompts or auth failures.

- FIX - Optional User Password:
Made user password truly optional for User Portal login only, so leaving Password empty or changing it never blocks or breaks OpenVPN, WireGuard, or AmneziaWG.

- UPDATE - Automatic OpenVPN Upgrade:
Updated the installer to automatically migrate existing OpenVPN servers and .ovpn configs to passwordless certificate auth on update.

## v1.10 (2026.12.22)

- UPDATE - Default Usernames:
Changed default and bulk usernames to all-lowercase (user01, user02, ...).
Bulk create now auto-switches the prefix to "user", OpenVPN login ignores username case, and phones no longer auto-capitalize login fields.

- ADD - Changelogs Popup:
Added a Changelogs button in Preferences -> Updates to view all versions and release notes in a popup.

- UPDATE - Changelog Format:
Switched to a shorter, simpler changelog format with clear tags (ADD, FIX, UPDATE, REMOVE).

## v1.9 (2026.12.22)

- FIX - AmneziaWG Install Error:
Fixed the missing json import that blocked AmneziaWG installation when stealth parameters were validated.

## v1.8 (2026.12.22)

- UPDATE - Apple Minimal Login:
Locked in the Apple / iCloud minimal style across Admin Login, User Portal Login, and Initial Setup.

- UPDATE - Unified Install & Settings Popups:
Merged Install and Settings into one shared modal with identical fields and a unified DNS selector (including Manual Primary + Secondary DNS).

- ADD - Inline Advanced Options:
Added collapsible Advanced Options for OpenVPN (Cipher, MTU, IPv6, Client-to-Client) and AmneziaWG (I1 decoy + full stealth parameter editor).

- UPDATE - Smart CLI Update Check:
Updated "b-ui update" to check GitHub without cache, skip reinstalling when up to date, and support "--force".

- REMOVE - Legacy Per-Tool VPN Pages:
Removed old standalone OpenVPN, WireGuard, and AmneziaWG HTML pages (redirecting cleanly to Tools Management).

## v1.7 (2026.12.22)

- FIX - Short Tunnel Filenames:
Enforced 15-character lowercase .conf filenames so WireGuard and AmneziaWG apps import configs without renaming.

- FIX - OpenVPN Connection Limit:
Unified the Connection Limit picker across Install and Settings and added live concurrent-session enforcement.

## v1.6 (2026.12.22)

- UPDATE - Unified Auth Pages:
Rebuilt Admin Login, User Login, and Initial Setup onto one shared minimal layout with synced Dark/Light mode and live preview styles.

## v1.5 (2026.12.22)

- FIX - Panel Update Checker:
Fixed update checks using GitHub's zero-cache API and added a clear offline warning instead of falsely showing "You're up to date".

## v1.4 (2026.12.22)

- UPDATE - Authenticator QR Popup:
Moved the 2FA QR code into a clean centered popup modal for better desktop and mobile layout.

- UPDATE - Compact Tools Management:
Locked in 3-column compact cards, moved Uninstall into Settings, and removed redundant per-tool update buttons.

## v1.3 (2026.12.22)

- FIX - User Portal Card Alignment:
Matched QR code sizes and tab bars across OpenVPN, WireGuard, and AmneziaWG cards.

- UPDATE - Separate WireGuard & AmneziaWG:
Restored WireGuard and AmneziaWG as separate independent tools in Tools Management.

## v1.2 (2026.12.22)

- UPDATE - CLI & Installer Flow:
Auto-opened the "b-ui" menu after interactive install and removed legacy "bf" / "bf-panel" symlinks.

## v1.1 (2026.12.22)

- ADD - Responsive User Portal Grid:
Added 1/2/3-column responsive VPN cards on phones, tablets, and desktops.

- UPDATE - Central User Creation:
Removed per-tool initial user fields so all accounts are created in the unified Users tab.

- REMOVE - External 3X-UI Wrapper:
Moved 3X-UI setup into its own standalone CLI repository (bluefalcon-3xui-setup).

## v1.0 (2026.12.22)

- ADD - BlueFalcon UI Platform:
Launched the unified monorepo with Core Panel, Essentials, WARP, OpenVPN, WireGuard, and AmneziaWG engines.

- ADD - Unified Users & User Portal:
Added shared multi-protocol GB quota, isolated /user portal with QR codes, custom Panel URLs, Backups, Telegram alerts, and 2FA.
