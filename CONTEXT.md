# BlueFalcon UI (`b-ui`) — Project Context & Handoff

> **Last updated:** 2026-12-24
> **Global rules:** `d:\Dev\Github\BlueFalcon\00- Project Rules\AGENTS.md`

---

## 1. Repository & Architecture

**BlueFalcon UI (`b-ui`)** is a **single unified monorepo** with clean modular engine directories — replacing the old 7-repository BlueFalcon Server Suite.

- **Local Folder:** `d:\Dev\Github\BlueFalcon\01- B-UI\`
- **GitHub Repository:** `https://github.com/bluefalcon2270/b-ui` (`main` branch)
- **VPS Install Path:** `/opt/b-ui`
- **Systemd Service:** `b-ui`
- **CLI Command:** `b-ui` *(legacy `bf` / `bf-panel` symlinks permanently removed)*
- **Current Version:** `v1.69`

### Directory Layout
```text
01- B-UI/
├── app/                     # Core Flask web panel, auth, telemetry, unified users, portal, store, security, backup, Telegram
├── engines/                 # Modular, fault-isolated service & VPN engines
│   ├── essentials/          # System updates, packages, SSH hardening, UFW, Fail2Ban, BBR, Swap
│   ├── warp/                # Cloudflare WARP dual-stack policy routing
│   ├── telegram/            # Dedicated Bilingual (EN/FA) & Dual-Currency (IRT/USD) Telegram VPN Store, Wallet, Trials, Referrals, Alerts & Backups
│   ├── openvpn/             # OpenVPN server engine (unified users + API-only; /openvpn/ redirects to /store)
│   ├── wireguard/           # WireGuard server engine (unified users + API-only; /wireguard/ redirects to /store)
│   ├── amneziawg/           # AmneziaWG stealth engine — AWG 3.1 / 2.0 / 1.5 + I1 decoys (unified users + API-only; /amneziawg/ redirects to /store)
│   └── xray/                # Native Xray-core VLESS + REALITY engine — RAW Vision, XHTTP, ML-DSA-65, ML-KEM-768, 57-SNI scanner, live /sub/<token> (unified users + API-only; /xray/ redirects to /store)
├── tests/                   # Unified pytest suite (core + engines — 54 tests)
├── catalog.json             # Built-in module catalog & specs
├── install.sh               # One-line VPS installer (migrates legacy /opt/bluefalcon/* data, auto-launches `b-ui` menu)
├── cli.sh                   # Interactive CLI (`b-ui`, smart zero-cache GitHub update check + `--force`)
├── uninstall.sh             # Full uninstaller
├── VERSION                  # Single version source of truth (`v1.52`)
├── README.md
├── CHANGELOG.md
└── LICENSE
```

- Built-in engines are installed locally from `/opt/b-ui/engines/<id>/install.sh` (zero `git clone` per tool) and activated by the git-ignored marker `engines/<id>/data/.installed`.
- **Separate Engines Policy:** Keep **WireGuard** and **AmneziaWG** as **separate independent cards/engines** (combining them was tested in `v1.1` and explicitly reverted by the user in `v1.3`).
- **Related Sibling Projects (each in its own chat/repo):**
  - `d:\Dev\Github\BlueFalcon\02- Windows Suite\` (`BlueFalcon Windows Suite`)
  - `d:\Dev\Github\BlueFalcon\05- 3X-UI Setup\` (`bluefalcon-3xui-setup`, CLI `bf-3xui`) — standalone CLI-only 3X-UI installer & Reality toolkit (split out from `b-ui` in `v1.1`; a native built-in Xray engine for `b-ui` is planned for the future).

---

## 2. Locked-In User Preferences & Design Decisions

### General & Communication
- Follow all 12 rules in `d:\Dev\Github\BlueFalcon\00- Project Rules\AGENTS.md`: **plan and wait for approval** before code edits, bump version by `+0.1` across all version refs on every approved release, push with `--local` identity & pure LF, and always end with **"Action / Decision Needed From You"**.
- Respond in **English** by default; switch to Persian **only** when the user explicitly writes/asks in Persian.
- Keep responses concise, with clickable `file:///` links.
- Apply requested UI/UX improvements **globally** across the entire Panel and all engines (both **desktop** and **mobile**).
- When `install.sh` runs the first time, install immediately without asking `(y/n)` and auto-open the `b-ui` interactive CLI menu when run on a TTY.

### Auth Pages (Admin Login, User Login, Initial Setup)
- **Unified Apple / iCloud Minimal Style (Locked In as of `v1.8`):** `login.html`, `portal_login.html`, and `setup.html` all share the exact same calm frosted minimal card, single-layer inputs, eye toggle, loading/error states, Apple Blue pill button, and synced Dark/Light mode (`bf_color_mode` / `bf_mode`). No preview switcher.

### Panel Theme, Navigation & Layout
- **Theme & Unified Shell (`v1.28`–`v1.31`):** Unified Obsidian & Royal Cobalt Blue liquid glass UI across Dark and Light modes (`#08090C` canvas, `#111216` cards, `#090A0D` inputs & counter pills, Royal Cobalt Blue `#3B82F6`/`#2563EB` primary buttons & active capsule subtabs with crisp white text, sage-green `#84D38B` `● Running` pills, high-contrast muted crimson OFF / emerald ON `.scroll-toggle` switches, custom rounded Royal Cobalt Blue `.bf-row-chk` checkboxes, framed recessed-header `.bf-table-shell` tables, and a fully unified floating shell where the Left Sidebar, Top Header, and Bottom Deployment Terminal all share `18px` rounded corners and uniform `14px` desktop / `10px` mobile spacing).
- **Header & Sidebar:**
  - Slim tab title header; light/dark animated moon↔sun toggle on the **top right**.
  - Left sidebar (no bottom mobile toolbar): Brand icon/name/version (`BlueFalcon UI`) at top (non-clickable), collapsible with the **enlarged floating edge pill**.
  - Sidebar groups: Dashboard + **Users** → **all 7 built-in tools permanently in sidebar** (`Essentials`, `WARP`, `Telegram Bot`, `OpenVPN`, `WireGuard`, `AmneziaWG`, `Xray`) with a subtle green dot on installed tools (no `Tools Management` tab; `/store` redirects to `/dashboard`) → Preferences & Logout.
  - Every tool tab defaults to a clean full-page **Install view** (`tool_install.html`) with that tool's full install options when uninstalled, and switches seamlessly into its active management tab when installed — with a clean `Uninstall` option tucked inside `Advanced Options ▾` (or Settings/footer for tools without Advanced Options).
  - **Show Every Value & Action Once (Zero-Redundancy Global Rule, locked in `v1.27` & `v1.32`):** Across the entire panel and all tools, never duplicate the same metric, badge, setting, or action twice on one screen, and never add `Select All` / `Deselect All` menu items wherever a master checkbox already exists. Only show runtime summary panels when they display unique live info not already in inputs below (e.g., WARP's Server IP vs WARP IP).
  - **Zero Auto-Assignment Policy (locked in `v1.25`):** Existing users NEVER automatically receive newly installed VPN protocols, newly created Xray inbounds, or newly deployed Remote Nodes — admins always assign them explicitly under the unified `Users` tab (using concrete inbound snapshots and merge/partial-remove batch Attach/Detach).
  - Mobile top tabs scroll horizontally on **one line**.
- **Info (`ⓘ`) Icons:** Ultra-short and simple (1–2 plain sentences, no jargon). **Never mention third-party inspiration projects/authors** in UI text. Place `ⓘ` on the **right** of its title/chip.
- **Clipboard Copy:** Always use the global `window.bfCopyText(text)` helper (defined in `base.html` and `portal.html`) so copy works on both HTTP (`http://IP:port`) and HTTPS.
- **Inputs & Buttons:**
  - Inside-box **eye icon** on all password inputs; inside-box **`↻` randomize icon** on port/path/stealth inputs (pre-filled with real random free ports, never literal `"random"`).
  - Always use the word **`User`** (never `Client`).
  - **Advanced Options Pattern (locked in `v1.28`):** Tight popups/modals (`Install Xray`, `New Inbound`, etc.) keep `General | Advanced` capsule tabs; full-page tool tabs (`OpenVPN`, `AmneziaWG`, `Xray`) use **Option 1** — a clean centered **`Advanced Options ▾`** inline link (`.bf-adv-link`) inside the same card.
  - Once the deployment terminal is hidden, it stays hidden until reopened by the user.

### Unified Users & User Portal
- Single **Users** tab manages accounts across **OpenVPN**, **WireGuard**, and **AmneziaWG** with **shared total GB quota** and expiry enforcement across all assigned protocols.
- Zero-shift 9-column desktop table (`[☐] · Config · Edit · User · Enabled · Status · Traffic · Time · Speed`) + compact single-column mobile card view; no `Remaining` column. Minimal header shows only `+ Add User` when nothing is selected and adds one contextual `Bulk Edit (N)` button when 1+ users are selected, opening a single unified Bulk Edit modal with tri-state (`✓` / `–` / `☐`) VPN protocols & Xray inbounds, Status (`Keep | Enable | Disable`), Traffic, Expiry, Reset Traffic, and Delete (`v1.32`).
- Config Manager popup uses `App QR` | `Download QR` switcher, centered on screen with large square `.bf-qr-frame`.
- **Default Usernames & Smart Credential Validation (`v1.10`–`v1.12`):** All-lowercase zero-padded `user01`, `user02`, ... for single and bulk creation (bulk prefix defaults to `user`, auto-switching cleanly in the Add User modal), required User Password (1+ char minimum), extensible per-protocol username & password validation (`validate_username_for_protocols` / `validate_password_for_protocols`) naming the exact rejecting VPN and offending character, case-insensitive usernames in User Portal & OpenVPN `verify.sh`, and `autocapitalize="none"` on all login & user inputs.
- **Strict 15-Char `.conf` Filenames (`v1.7`):** `_safe_filename()` in `app/routes/users.py` enforces a strict **≤ 15-character** safe stem (`[a-z0-9_-]`) for WireGuard and AmneziaWG downloads (e.g., `paris_user1_awg.conf`, `paris_user1_wg.conf`) so mobile/desktop apps import directly without renaming.
- **User Portal (`/user`):** Isolated login & home page (Admin default `/admin`, User default `/user`, enabled by default via a single toggle in Preferences → **Panel URLs**). Responsive equal-height VPN cards (1/row phone, 2/row tablet, up to 3/row desktop, auto-centered for 1–2 VPNs) with `00.00 GB` usage on the right, uniform tab bar (including single-tab `Download QR` on OpenVPN cards), equal-size click-to-copy QR frames, and a single Download button.

### Dashboard, Tools Management & Preferences
- **Dashboard:** Minimal single-line System Info strip (`Server`, `Distro`, `Arch`, `Uptime`), 4 resource graphs (high-contrast dark/light-aware multi-core colors), Network monitors below, group range dropdowns, full-screen popup expand. No installed-tools strip on Dashboard.
- **Tools Management (`v1.8` Unified Modals):**
  - Locked-in 3-column **Compact Cards** (no layout preview switcher). Short titles + verified `BlueFalcon` badge, plain-English 0–10 colored spec scale (red → white → green) for VPN tools only (no spec chips for Essentials/WARP, no `Devices` row).
  - Installed VPN cards show only `Running/Stopped` + `⚙ Settings` (with Danger Zone `Uninstall` inside Settings); no redundant per-tool `Updates` buttons (updates are unified in `Preferences → Updates` and `b-ui update`).
  - **100% Unified Install & Settings Popups:** One shared modal & renderer (`store.html`) gives every tool (`OpenVPN`, `WireGuard`, `AmneziaWG`, `WARP`) the exact same layout, labels, field order, and centered primary button (`Install` vs `Save & Apply`). No "Create Initial Users" fields during install.
  - **Unified DNS Selector Everywhere:** Identical dropdown (`Cloudflare (1.1.1.1)` default, `Google`, `Quad9`, `OpenDNS`, `AdGuard`, **`Manual`**) across all Install & Settings forms; selecting `Manual` reveals **Primary DNS IP (required)** + **Secondary DNS IP (Optional)** directly underneath the DNS dropdown.
- **Preferences:**
  - Combined Panel Settings card (Server Name, Port, Admin Username/Password).
  - Separate 2-side toggle cards (`Title + ⓘ` left, `Toggle` right, no redundant `Active`/`Off` pills) for **Domain & HTTPS (SSL)**, **Panel URLs**, **Authenticator** (TOTP 2FA with QR icon button opening centered QR popup modal `#totp-qr-modal`), **Backup & Restore**, and **Telegram**.
  - **Updates & Changelogs (`v1.5` / `v1.10`):** Dedicated `BF_UPDATE_CHECK_ENABLED` flag (default `True` in prod), zero-cache GitHub Contents API check with raw fallback, honest `"Could not reach GitHub"` warning when offline, plus a **Changelogs** button opening `#changelogs-modal` (`GET /api/panel/changelogs`) showing all versions in the global short `- TAG - Title:` format.
  - Logs/Activity, Report Bug, About (`Created with ❤️ by BlueFalcon`).

### Engine-Specific Highlights
- **Essentials:** Combined **System & Packages** tab with inline `Installed`/`Missing` chips aligned right on mobile, Swap slider, and 3-card SSH Settings writing to `/etc/ssh/sshd_config.d/00-bluefalcon.conf` with `sshd -t` rollback.
- **WARP:** IP Overview on top (with centered `Routing` & `Plan` chips), Cloudflare WARP toggle + unified single-form `⚙ Settings` modal (`Routing Mode` + `WARP+ Key (Optional)` + Danger Zone) matching Tools Management Install.
- **OpenVPN (`v1.7`–`v1.12`):** 1 shared client cert (`bui-client`) + per-user embedded `<auth-user-pass>` + `username-as-common-name` (`auth-user-pass-verify /etc/openvpn/server/auth/verify.sh via-file`, syncing to `/etc/openvpn/server/auth/users.db` and rebuilding `.ovpn` on password edits), `Connection Limit` (`Unlimited` or `Custom` `1–50`, enforced live via `verify.sh` + `max_conn`), plus collapsed-by-default **Advanced Options** (`Cipher`: `AES-256-GCM` / `AES-128-GCM` / `CHACHA20-POLY1305`, `MTU / MSSFix`: `1200–1450`, `IPv6 Support`, `Client-to-Client`) in both Install and Settings.
- **AmneziaWG (`v1.8`):** `AWG 3.1` (default) / `AWG 2.0` / `AWG 1.5`, with collapsed-by-default **Advanced Options** directly inside both Install and Settings popups (`I1 Decoy Packet` + full editable Stealth Parameters `Jc`, `Jmin`, `Jmax`, `S1–S4`, `H1–H4`, `HeaderProtectionKey`, `RandomTrailers`, `DisableCookies`, per-field `↻` randomize, and `Randomize All` via `/api/tools/amneziawg/stealth-random`).
- **Xray (`v1.13`):** Native official `xray-core` engine (`b-ui-xray` systemd service, loopback gRPC Stats API `127.0.0.1:10085`, `xray run -test` pre-reload validation), managed via its dedicated `/xray/` sidebar tab and Tools Management. Supports **VLESS** over `RAW` (`xtls-rprx-vision`) and `XHTTP` (`auto`/`packet-up`/`stream-up`/`stream-one`), `REALITY` + `TLS`, optional Post-Quantum **ML-DSA-65** and **Native VLESS Encryption (`X25519` / `ML-KEM-768`)**, Worldwide 250+ SNI scanner, Zero-Panel Remote Nodes via SSH, and public live subscription links (`GET /sub/<token>`).
- **Telegram Bot & VPN Store (`v1.33`–`v1.41`):** Dedicated modular engine (`engines/telegram/`, `/telegram/` sidebar tab with 5 sticky single-purpose tabs: `Bot`, `Notifications`, `Store`, `Payments`, `Customers` — duplicate Preferences tab removed). Zero-dependency long-polling bilingual (`EN` / `فارسی`) & dual-currency (`تومان` / `USD`) Xray-exclusive store with Dante-style colored inline buttons (`💎 Products`, `success`/`primary`/`danger`), native Telegram `<blockquote>` info cards, one-tap `Support ↗` URL button, subscription-first Xray delivery with on-demand spaced `🔗 Direct Configs` button, clean Persian RTL titles, interactive Custom Plan Builder (GB / Days / Devices), structured Card-to-Card & Crypto payment methods, 1-tap Approve/Custom/Reject receipts, custom/random VPN accounts with per-user `max_devices`, Extra GB/Days add-ons, optional 1-time Free Trial, Referral bonuses, and Admin Panel + Broadcast inside Telegram.

---

## 3. Local Environment & Standard Commands

- **Python venv:** `d:\Dev\Github\BlueFalcon\01- B-UI\.venv\Scripts\python.exe`
- **Shell note:** Windows PowerShell 5.1 (no `&&`/`||`; use `@'...'@` single-quoted here-strings for multiline scripts).
- **Bash lint (all 23 scripts):**
  ```powershell
  $bash = Join-Path (Split-Path (Split-Path (Get-Command git).Source)) 'bin\bash.exe'
  Get-ChildItem -Recurse -Filter '*.sh' | Where-Object { $_.FullName -notmatch '\\\.venv\\' } | ForEach-Object { & $bash -n $_.FullName }
  ```
- **Run full unified test suite (37 tests):**
  ```powershell
  & 'd:\Dev\Github\BlueFalcon\01- B-UI\.venv\Scripts\python.exe' -m pytest -q
  ```
- **Git push (Rule 10):**
  ```powershell
  $env:GIT_TERMINAL_PROMPT='0'; $env:GCM_INTERACTIVE='never'
  git config --local user.name "BlueFalcon"
  git config --local user.email "BlueFalcon2270@gmail.com"
  git config --local credential.useHttpPath true
  git -c credential.helper='' -c 'credential.helper=!gh auth git-credential' -c http.sslBackend=openssl push origin main
  ```
