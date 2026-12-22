# BlueFalcon UI (`b-ui`) — Project Context & Handoff

> **Last updated:** 2026-12-22
> **Global rules:** `d:\Dev\Github\BlueFalcon\00- Project Rules\AGENTS.md`

---

## 1. Repository & Architecture

**BlueFalcon UI (`b-ui`)** is a **single unified monorepo** with clean modular engine directories — replacing the old 7-repository BlueFalcon Server Suite.

- **Local Folder:** `d:\Dev\Github\BlueFalcon\01- B-UI\`
- **GitHub Repository:** `https://github.com/bluefalcon2270/b-ui` (`main` branch)
- **VPS Install Path:** `/opt/b-ui`
- **Systemd Service:** `b-ui`
- **CLI Shortcuts:** `b-ui` (with `bf` and `bf-panel` compatibility symlinks)
- **Current Version:** `v1.1`

### Directory Layout
```text
01- B-UI/
├── app/                     # Core Flask web panel, auth, telemetry, unified users, portal, store, security, backup, Telegram
├── engines/                 # Modular, fault-isolated service & VPN engines
│   ├── essentials/          # System updates, packages, SSH hardening, UFW, Fail2Ban, BBR, Swap
│   ├── warp/                # Cloudflare WARP dual-stack policy routing
│   ├── openvpn/             # OpenVPN server engine (unified users)
│   ├── wireguard/           # Unified WireGuard engine (Standard wg0 + optional Stealth Mode / AmneziaWG awg0)
│   └── amneziawg/           # Stealth Mode (AmneziaWG) companion interface engine (AWG 3.1 / 2.0 / 1.5 + I1 decoys)
├── tests/                   # Unified pytest suite (core + engines)
├── catalog.json             # Built-in module catalog & specs
├── install.sh               # One-line VPS installer (migrates legacy /opt/bluefalcon/* data)
├── cli.sh                   # Interactive CLI (`b-ui`)
├── uninstall.sh             # Full uninstaller
├── VERSION                  # Single version source of truth (`v1.0`)
├── README.md
├── CHANGELOG.md
└── LICENSE
```

- Built-in engines are installed locally from `/opt/b-ui/engines/<id>/install.sh` (zero `git clone` per tool) and activated by the git-ignored marker `engines/<id>/data/.installed`.
- **Related sibling projects:**
  - `d:\Dev\Github\BlueFalcon\02- Windows Suite\` (`BlueFalcon Windows Suite`) — developed in its own separate chat.
  - `d:\Dev\Github\BlueFalcon\05- 3X-UI Setup\` (`bluefalcon-3xui-setup`, CLI `bf-3xui`) — standalone CLI-only 3X-UI installer & Reality toolkit.

---

## 2. Locked-In User Preferences & Design Decisions

### General & Communication
- Respond in **English** by default; switch to Persian **only** when the user explicitly asks in that message.
- Keep responses concise, with clickable `file:///` links and a Rule 12 **"Action / Decision Needed From You"** section at the end.
- Apply requested UI/UX improvements **globally** across the entire Panel and all engines (both **desktop** and **mobile**).
- When `install.sh` runs the first time, install immediately without asking `(y/n)`.

### Panel Theme, Navigation & Layout
- **Theme:** Apple-inspired liquid glass UI (locked in; theme picker removed). Light mode has high-contrast readable controls/borders; dark mode uses a **true deep dark** background (`#050507`).
- **Header & Sidebar:**
  - Slim tab title header; light/dark animated moon↔sun toggle on the **top right**.
  - Left sidebar (no bottom mobile toolbar): Brand icon/name/version (`BlueFalcon UI`) at top (non-clickable), collapsible with the **enlarged floating edge pill**.
  - Sidebar groups: Dashboard + **Users** (unified multi-protocol user management for OpenVPN, WireGuard, AmneziaWG) → non-unified tools (`Essentials`, `WARP`, `Xray`) → **Tools Management** (with embedded VPN Start/Stop + `⚙ Settings` modals and a temporary 4-layout preview switcher until user picks a winner) → Preferences & Logout.
  - Mobile top tabs scroll horizontally on **one line**.
- **Info (`ⓘ`) Icons:** Ultra-short and simple (1–2 plain sentences, no jargon). **Never mention third-party inspiration projects/authors** in UI text. Place `ⓘ` on the **right** of its title/chip.
- **Clipboard Copy:** Always use the global `window.bfCopyText(text)` helper (defined in `base.html`) so copy works on both HTTP (`http://IP:port`) and HTTPS.
- **Inputs & Buttons:**
  - Inside-box **eye icon** on all password inputs; inside-box **`↻` randomize icon** on port/path inputs (pre-filled with real random free ports, never literal `"random"`).
  - Always use the word **`User`** (never `Client`).
  - Once the deployment terminal is hidden, it stays hidden until reopened by the user.

### Unified Users & User Portal
- Single **Users** tab manages accounts across **OpenVPN**, **WireGuard**, and **AmneziaWG** (Xray unification planned for a later phase) with **shared total GB quota** and expiry enforcement across all assigned protocols.
- Zero-shift 9-column desktop table (`[☐] · Config · Edit · User · Enabled · Status · Traffic · Time · Speed`) + compact single-column mobile card view; no `Remaining` column.
- Config Manager popup uses `App QR` | `Download QR` switcher, centered on screen with large square `.bf-qr-frame`.
- **User Portal:** Isolated login & home page (default `/user`, Admin default `/admin`, enabled by default via a single toggle in Preferences → **Panel URLs**). Responsive VPN cards (1/row phone, 2/row tablet, up to 3/row desktop, auto-centered for 1–2 VPNs) with `00.00 GB` usage on the right, inline `App QR` / `Download QR` tabs, large click-to-copy QR frames, and a single Download button.

### Dashboard, Tools Management & Preferences
- **Dashboard:** Minimal single-line System Info strip (`Server`, `Distro`, `Arch`, `Uptime`), 4 resource graphs (high-contrast dark/light-aware multi-core colors), Network monitors below, group range dropdowns, full-screen popup expand. No installed-tools strip on Dashboard.
- **Tools Management:** 3-column App Store grid + Configure & Update popups, short titles + verified `BlueFalcon` badge, plain-English 0–10 colored spec scale (red → white → green) for VPN tools only (no spec chips for Essentials/WARP, no `Devices` row), manual **Check for updates** button + conditional green **Update All** button to its left, plus temporary 4-layout preview switcher in the sidebar.
- **Preferences:** Combined Panel Settings card (Server Name, Port, Admin Username/Password), separate 2-side toggle cards (`Title + ⓘ` left, `Toggle` right, no redundant `Active`/`Off` pills) for **Domain & HTTPS (SSL)**, **Panel URLs**, **Authenticator** (TOTP 2FA), **Backup & Restore**, and **Telegram**; Updates, Logs/Activity, Report Bug, About (`Created with ❤️ by BlueFalcon`).

### Engine-Specific Highlights
- **Essentials:** Combined **System & Packages** tab with inline `Installed`/`Missing` chips aligned right on mobile, Swap slider, and 3-card SSH Settings writing to `/etc/ssh/sshd_config.d/00-bluefalcon.conf` with `sshd -t` rollback.
- **WARP:** IP Overview on top (with centered `Routing` & `Plan` chips), Cloudflare WARP toggle + `⚙ Settings` below.
- **AmneziaWG:** `AWG 3.1` (default) / `AWG 2.0` / `AWG 1.5`, merged I1 Decoy in Settings + separate Stealth Parameters card.
- **Xray:** Multi-SNI Reality inbounds with smart multi-port & multi-SNI list parsing, `Flag + City - Brand` naming, 57 curated SNIs, built-in browser SNI Tester.

---

## 3. Local Environment & Standard Commands

- **Python venv:** `d:\Dev\Github\BlueFalcon\01- B-UI\.venv\Scripts\python.exe`
- **Shell note:** Windows PowerShell 5.1 (no `&&`/`||`; use `@'...'@` single-quoted here-strings for multiline scripts).
- **Bash lint (all 26 scripts):**
  ```powershell
  $bash = Join-Path (Split-Path (Split-Path (Get-Command git).Source)) 'bin\bash.exe'
  Get-ChildItem -Recurse -Filter '*.sh' | Where-Object { $_.FullName -notmatch '\\\.venv\\' } | ForEach-Object { & $bash -n $_.FullName }
  ```
- **Run full unified test suite (38 tests):**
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
