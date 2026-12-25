"""Core test suite: auth, telemetry, fault-isolated plugins, + Store, preferences & CLI helper."""

from __future__ import annotations

import json
from pathlib import Path

from app import create_app
from app.db import get_settings


def test_first_run_setup_and_login_flow(client):
    # Fresh DB redirects to /setup
    res = client.get("/")
    assert res.status_code == 302
    assert "/setup" in res.headers["Location"]

    # Setup page prefills admin / admin by default
    setup_page = client.get("/setup")
    assert setup_page.status_code == 200
    assert b'name="username" value="admin"' in setup_page.data
    assert b'name="password" value="admin"' in setup_page.data
    assert b'name="confirm_password" value="admin"' in setup_page.data

    # Protected API rejects unauthenticated access
    api_res = client.get("/api/sysinfo")
    assert api_res.status_code == 401

    # Reject empty password
    bad = client.post(
        "/setup",
        data={"username": "admin", "password": "", "confirm_password": ""},
    )
    assert bad.status_code == 200
    assert b"Password cannot be empty" in bad.data

    # Accept 1-character password (no minimum length limit)
    ok = client.post(
        "/setup",
        data={
            "server_name": "My VPS",
            "username": "admin",
            "password": "a",
            "confirm_password": "a",
        },
        follow_redirects=False,
    )
    assert ok.status_code == 302
    assert "/dashboard" in ok.headers["Location"]

    # Logout and verify login rejects wrong password and accepts 1-char password
    client.get("/logout")
    wrong = client.post(
        "/login", data={"username": "admin", "password": "wrong"}
    )
    assert wrong.status_code == 200
    assert b"Invalid username or password" in wrong.data

    good = client.post(
        "/login", data={"username": "admin", "password": "a"}
    )
    assert good.status_code == 302
    assert "/dashboard" in good.headers["Location"]


def test_dashboard_and_sysinfo_api(authed_client):
    page = authed_client.get("/dashboard")
    assert page.status_code == 200
    assert b"System Dashboard" not in page.data
    assert b"Dashboard" in page.data
    assert b"Inter:wght" in page.data
    assert b"Tools Management" not in page.data
    for tool_lbl in (b"Essentials", b"WARP", b"Telegram Bot", b"OpenVPN", b"WireGuard", b"AmneziaWG", b"Xray"):
        assert tool_lbl in page.data
    assert b"nav-unified-users" in page.data
    assert b"BlueFalcon UI" in page.data
    assert b"Plus+Jakarta+Sans" in page.data
    assert b"JetBrains+Mono" in page.data
    assert b"+ Modules" not in page.data
    assert b"Manage / Add Modules" not in page.data
    assert b'id="host-overview-bar"' in page.data
    assert b'id="val_distro"' in page.data

    res = authed_client.get("/api/sysinfo")
    assert res.status_code == 200
    data = res.get_json()
    assert "cpu_percent" in data
    assert "cpu_per_core" in data and isinstance(data["cpu_per_core"], list)
    assert "ram_percent" in data
    assert "os_distro" in data and "kernel" in data and "arch" in data
    assert set(data["network"].keys()) == {"edge", "ovpn", "wg", "awg", "warp"}

    # Multi-tier telemetry history endpoint serves all time ranges cleanly
    for rng in ("1m", "5m", "1h", "1d", "1mo", "all"):
        hres = authed_client.get(f"/api/sysinfo/history?range={rng}")
        assert hres.status_code == 200
        hdata = hres.get_json()
        assert hdata["ok"] is True
        assert hdata["range"] == rng
        assert len(hdata["points"]) >= 1

    # Dashboard locks in top centered System Info strip, Graph 3, Live Speed Chips & unified top Time Range + Refresh Rate
    assert b"dash-style-select" not in page.data
    assert b"net-selector-style" not in page.data
    assert b"dash-expand-modal" in page.data
    assert b"System Resources" in page.data
    assert b"Network Monitors" in page.data
    assert b"System Information" in page.data
    assert b'id="dash-range-sel"' in page.data
    assert b'id="dash-refresh-sel"' in page.data
    assert b'id="range-sel-resources"' not in page.data
    assert b'id="range-sel-network"' not in page.data
    assert b'id="val_server_name"' in page.data
    assert b'id="val_arch"' in page.data
    assert b'id="val_uptime"' in page.data
    assert b"Distro:" in page.data
    assert b'id="val_kernel"' not in page.data
    assert b'value="1mo"' in page.data
    assert b'value="all"' in page.data

    # Preferences combines Server Name + Port + Admin Account into one Panel Settings card with single Save
    pref = authed_client.get("/preferences")
    assert pref.status_code == 200
    assert b"https://github.com/bluefalcon2270" in pref.data
    assert b"Created with" in pref.data
    assert b"MIT Open Source" not in pref.data
    assert b"Access &amp; Recovery" not in pref.data
    assert b'id="tab-btn-report"' in pref.data
    assert b'id="tab-btn-security"' not in pref.data
    assert b'id="panel-settings-form"' in pref.data
    assert b'id="server-name-form"' not in pref.data
    assert b'id="panel-port-form"' not in pref.data
    assert b'id="password-form"' not in pref.data
    assert b'id="pref-restart-btn"' not in pref.data
    assert b'id="panel-updates-card"' in pref.data
    assert b'id="about-style-select"' not in pref.data
    assert b"pref-layout-select" not in pref.data
    assert b"Preferences &amp; Logs" not in pref.data
    assert b"bf-pref-stack" in pref.data
    assert b"max-w-lg" not in pref.data
    assert b"tab-btn-plugins" not in pref.data

    # Panel restart API returns clean JSON
    rst = authed_client.post("/api/panel/restart")
    assert rst.status_code == 200
    assert rst.get_json()["ok"] is True


def test_fault_isolated_plugin_autodiscovery(isolated_env):
    modules_root: Path = isolated_env["BF_MODULES_ROOT"]

    # 1. Create a healthy drop-in plugin extending Panel Core's base.html
    good_dir = modules_root / "demo_vpn" / "panel_plugin"
    (good_dir / "templates").mkdir(parents=True)
    (modules_root / "demo_vpn" / "VERSION").write_text("v1.2\n", encoding="utf-8")
    (good_dir / "manifest.json").write_text(
        json.dumps(
            {
                "id": "demo_vpn",
                "name": "Demo VPN",
                "icon": "shield",
                "order": 15,
                "url_prefix": "/demo_vpn",
                "shortcut": "bf-demo",
            }
        ),
        encoding="utf-8",
    )
    (good_dir / "templates" / "demo_index.html").write_text(
        "{% extends 'base.html' %}{% block content %}<p>Hello from Demo VPN Plugin!</p>{% endblock %}",
        encoding="utf-8",
    )
    (good_dir / "routes.py").write_text(
        "from flask import Blueprint, render_template\n"
        "bp = Blueprint('demo_vpn', __name__, template_folder='templates')\n"
        "@bp.route('/')\n"
        "def index():\n"
        "    return render_template('demo_index.html')\n",
        encoding="utf-8",
    )

    # 2. Create a broken plugin that raises during import
    bad_dir = modules_root / "broken_mod" / "panel_plugin"
    bad_dir.mkdir(parents=True)
    (bad_dir / "manifest.json").write_text(
        json.dumps({"id": "broken_mod", "name": "Broken Mod"}),
        encoding="utf-8",
    )
    (bad_dir / "routes.py").write_text(
        "raise RuntimeError('simulated plugin crash')\n",
        encoding="utf-8",
    )

    app = create_app(isolated_env)
    bf_ext = app.extensions["bluefalcon"]
    assert [p.id for p in bf_ext["loaded_plugins"]] == ["demo_vpn"]
    assert [p.id for p in bf_ext["failed_plugins"]] == ["broken_mod"]

    client = app.test_client()
    client.post(
        "/setup",
        data={
            "username": "admin",
            "password": "password123",
            "confirm_password": "password123",
        },
    )

    # Dashboard still works AND renders both the healthy tab, the isolated error pill, and direct tool tabs
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert b"Demo VPN" in dash.data
    assert b"Broken Mod" in dash.data
    assert b"Tools Management" not in dash.data
    assert b"Essentials" in dash.data

    # Healthy plugin route renders cleanly using Panel Core's base.html
    plugin_page = client.get("/demo_vpn/")
    assert plugin_page.status_code == 200
    assert b"Hello from Demo VPN Plugin!" in plugin_page.data
    assert b"Deployment Terminal" in plugin_page.data

    # Broken plugin diagnostics page shows isolated error safely
    err_page = client.get("/plugin-error/broken_mod")
    assert err_page.status_code == 200
    assert b"simulated plugin crash" in err_page.data


def test_store_catalog_and_validation(authed_client, app):
    # Ensure main panel CLI `b-ui` in bin_dir never falsely marks telegram as installed
    bin_dir = Path(app.config["BF_BIN_DIR"])
    bin_dir.mkdir(parents=True, exist_ok=True)
    (bin_dir / "b-ui").write_text("#!/usr/bin/env bash\n", encoding="utf-8")

    # Legacy /store redirects to /dashboard; direct uninstalled tool tabs render full-page install views
    redir = authed_client.get("/store", follow_redirects=False)
    assert redir.status_code == 302
    assert "/dashboard" in redir.headers["Location"]

    for tid, marker in (
        ("essentials", b"Install Essentials"),
        ("warp", b"Install WARP"),
        ("telegram", b"Install Telegram Bot"),
        ("openvpn", b"Install OpenVPN"),
        ("wireguard", b"Install WireGuard"),
        ("amneziawg", b"Install AmneziaWG"),
        ("xray", b"Install Xray"),
    ):
        pg = authed_client.get(f"/{tid}")
        assert pg.status_code == 200
        assert b"Not Installed" in pg.data
        assert marker in pg.data

    res = authed_client.get("/api/store/catalog")
    assert res.status_code == 200
    data = res.get_json()
    ids = [m["id"] for m in data["modules"]]
    assert ids == ["essentials", "warp", "telegram", "openvpn", "wireguard", "amneziawg", "xray"]
    tg_mod = next(m for m in data["modules"] if m["id"] == "telegram")
    assert tg_mod["installed"] is False
    assert tg_mod["shortcut"] == "bf-telegram"

    # Reject invalid action & unknown module
    bad_action = authed_client.post(
        "/api/store/action", json={"module_id": "warp", "action": "destroy"}
    )
    assert bad_action.status_code == 400

    unknown_mod = authed_client.post(
        "/api/store/action", json={"module_id": "nonexistent", "action": "install"}
    )
    assert unknown_mod.status_code == 404

    # One-step store install validates module config & detects Panel port conflict (2020/tcp)
    bad_cfg = authed_client.post(
        "/api/store/action",
        json={"module_id": "openvpn", "action": "install", "config": {"protocol": "tcp", "port": 2020, "dns": "1.1.1.1"}},
    )
    assert bad_cfg.status_code == 409
    assert "Web Panel" in bad_cfg.get_json()["error"]

    bad_dns = authed_client.post(
        "/api/store/action",
        json={"module_id": "wireguard", "action": "install", "config": {"port": 51820, "dns": "invalid"}},
    )
    assert bad_dns.status_code == 400

    awg_bad_stealth = authed_client.post(
        "/api/store/action",
        json={"module_id": "amneziawg", "action": "install", "config": {"port": "random", "stealth_mode": "invalid"}},
    )
    assert awg_bad_stealth.status_code == 400

    # Uninstalled AmneziaWG full-page install view renders AWG 3.1, unified DNS, General | Advanced capsule tabs & Randomize All
    awg_pg = authed_client.get("/amneziawg")
    assert awg_pg.status_code == 200
    assert b"AWG 3.1 (Max Stealth)" in awg_pg.data
    assert b"Create Initial Users" not in awg_pg.data
    assert b'value="random"' not in awg_pg.data
    assert b"rollTiPort(" in awg_pg.data
    assert b"buildUnifiedDnsHtml" in awg_pg.data
    assert b'id="ti-tab-general"' in awg_pg.data
    assert b'id="ti-tab-advanced"' in awg_pg.data
    assert b'id="ti-pane-advanced"' in awg_pg.data
    assert b'id="ti-adv-btn"' not in awg_pg.data
    assert b"Advanced Stealth Editor" not in awg_pg.data
    assert b"Randomize All" in awg_pg.data

    # OpenVPN install accepts multi-device connection limits (1..50, unlimited) + advanced options and rejects invalid values
    bad_lim = authed_client.post(
        "/api/store/action",
        json={"module_id": "openvpn", "action": "install", "config": {"protocol": "udp", "port": 1194, "dns": "1.1.1.1", "conn_limit": "999"}},
    )
    assert bad_lim.status_code == 400
    bad_cipher = authed_client.post(
        "/api/store/action",
        json={"module_id": "openvpn", "action": "install", "config": {"protocol": "udp", "port": 1194, "dns": "1.1.1.1", "cipher": "RC4"}},
    )
    assert bad_cipher.status_code == 400
    bad_mss = authed_client.post(
        "/api/store/action",
        json={"module_id": "openvpn", "action": "install", "config": {"protocol": "udp", "port": 1194, "dns": "1.1.1.1", "mssfix": 900}},
    )
    assert bad_mss.status_code == 400
    ovpn_pg = authed_client.get("/openvpn")
    assert ovpn_pg.status_code == 200
    assert b"ti-ovpn-limit" in ovpn_pg.data
    assert b"ti-ovpn-cipher" in ovpn_pg.data
    assert b"ti-pane-advanced" in ovpn_pg.data

    # Pre-install AmneziaWG stealth randomizer API works cleanly for all stealth modes
    st_rng = authed_client.post("/api/tools/amneziawg/stealth-random", json={"field": "all", "stealth_mode": "awg31"})
    assert st_rng.status_code == 200
    st_vals = st_rng.get_json()["values"]
    assert "jc" in st_vals and "header_protection_key" in st_vals

    # WireGuard & AmneziaWG downloaded .conf filenames strictly respect the 15-char interface limit
    import re as _re
    from app.routes.users import _safe_filename
    for srv in ("paris-2026-12-21", "BlueFalcon-Super-Long-Server-Name", "185.181.112.137", ""):
        for usr in ("User1", "Ali", "VeryLongUsername2026999", "!!!"):
            for pr in ("wireguard", "amneziawg"):
                fname = _safe_filename(srv, usr, pr)
                assert fname.endswith(".conf")
                stem = fname[:-5]
                assert 1 <= len(stem) <= 15, f"{fname} exceeds 15-char stem limit"
                assert _re.match(r"^[a-z0-9][a-z0-9_-]{0,14}$", stem), f"Unsafe WG/AWG stem: {fname}"
    assert _safe_filename("paris-2026-12-21", "User1", "amneziawg") == "paris_user1_awg.conf"
    assert _safe_filename("paris-2026-12-21", "User1", "wireguard") == "paris_user1_wg.conf"
    assert _safe_filename("paris-2026-12-21", "User1", "openvpn").endswith(".ovpn")

    # Panel Domain & HTTPS SSL rejects invalid domain cleanly
    bad_ssl = authed_client.post("/api/preferences/ssl", json={"domain": "not a domain!"})
    assert bad_ssl.status_code == 400


def test_preferences_general_port_and_password(authed_client, app):
    # Save server name without port change & blank password fields -> JSON, password untouched
    pref_page = authed_client.get("/preferences")
    assert pref_page.status_code == 200
    assert b"panel-settings-form" in pref_page.data

    res = authed_client.post(
        "/api/preferences/general",
        data={
            "server_name": "Frankfurt Node 1",
            "panel_port": "2020",
            "username": "admin",
            "current_password": "",
            "new_password": "",
        },
    )
    assert res.status_code == 200
    assert res.get_json()["ok"] is True

    # Changing username in combined form without current password -> 400
    missing_pw = authed_client.post(
        "/api/preferences/general",
        data={
            "server_name": "Frankfurt Node 1",
            "panel_port": "2020",
            "username": "opsadmin",
            "current_password": "",
            "new_password": "",
        },
    )
    assert missing_pw.status_code == 400

    # Changing username with valid current password & blank new password keeps existing password
    ok_user_only = authed_client.post(
        "/api/preferences/general",
        data={
            "server_name": "Frankfurt Node 1",
            "panel_port": "2020",
            "username": "admin",
            "current_password": "supersecret",
            "new_password": "",
        },
    )
    assert ok_user_only.status_code == 200

    # Port change renders 5s transition HTML screen and updates DB
    port_res = authed_client.post(
        "/api/preferences/general",
        data={"server_name": "Frankfurt Node 1", "panel_port": "2080"},
    )
    assert port_res.status_code == 200
    assert b"Applying Port 2080" in port_res.data
    settings = get_settings(Path(app.config["BF_DB_PATH"]))
    assert settings["panel_port"] == "2080"
    assert settings["server_name"] == "Frankfurt Node 1"

    # Password update rejects wrong current password
    wrong_pw = authed_client.post(
        "/api/preferences/password",
        json={
            "username": "admin",
            "current_password": "nope",
            "new_password": "newpassword99",
        },
    )
    assert wrong_pw.status_code == 400

    # Password update succeeds with valid current password
    ok_pw = authed_client.post(
        "/api/preferences/password",
        json={
            "username": "rootadmin",
            "current_password": "supersecret",
            "new_password": "newpassword99",
        },
    )
    assert ok_pw.status_code == 200
    assert ok_pw.get_json()["ok"] is True


def test_logs_and_terminal_endpoints(authed_client, app):
    import sys
    import time

    term = authed_client.get("/api/terminal")
    assert term.status_code == 200
    tdata = term.get_json()
    assert tdata["running"] is False
    assert isinstance(tdata.get("boot_id"), str) and len(tdata["boot_id"]) > 0

    logs = authed_client.get("/api/logs?feed=deploy")
    assert logs.status_code == 200
    assert "content" in logs.get_json()

    # Persistent Deployment History keeps multiple sequential tasks without overwriting earlier ones
    runner = app.extensions["bluefalcon"]["runner"]
    ok1, _ = runner.start_command("Install WARP Test", [sys.executable, "-c", "print('warp ok')"])
    assert ok1 is True
    for _ in range(40):
        if not runner.status()["running"]:
            break
        time.sleep(0.05)

    ok2, _ = runner.start_command("Install OpenVPN Test", [sys.executable, "-c", "print('ovpn ok')"])
    assert ok2 is True
    for _ in range(40):
        if not runner.status()["running"]:
            break
        time.sleep(0.05)

    hist = authed_client.get("/api/logs/history").get_json()
    assert hist["ok"] is True
    assert len(hist["items"]) == 2
    assert hist["items"][0]["title"] == "Install OpenVPN Test"
    assert hist["items"][1]["title"] == "Install WARP Test"

    # WARP log is still fully preserved and downloadable as clean plain text
    warp_id = hist["items"][1]["id"]
    warp_log = authed_client.get(f"/api/logs/history/{warp_id}").get_json()
    assert "warp ok" in warp_log["content"]
    dl = authed_client.get(f"/api/logs/history/{warp_id}/download")
    assert dl.status_code == 200
    assert b"warp ok" in dl.data
    assert b"\x1b[" not in dl.data

    # Delete single entry & clear remaining history
    assert authed_client.post(f"/api/logs/history/{warp_id}/delete").status_code == 200
    assert len(authed_client.get("/api/logs/history").get_json()["items"]) == 1
    assert authed_client.post("/api/logs/history/clear").status_code == 200
    assert authed_client.get("/api/logs/history").get_json()["items"] == []

    # Panel update-check endpoint returns version status cleanly & detects remote GitHub updates
    upd = authed_client.get("/api/panel/update-check")
    assert upd.status_code == 200
    udata = upd.get_json()
    assert udata["ok"] is True
    assert "current_version" in udata and "latest_version" in udata
    assert isinstance(udata["update_available"], bool)

    import base64 as _b64
    import app.routes.api as _api_mod
    orig_fetch = _api_mod.fetch_url_bytes
    app.config["BF_UPDATE_CHECK_ENABLED"] = True
    try:
        _api_mod.fetch_url_bytes = lambda url, timeout=8.0: json.dumps(
            {"content": _b64.b64encode(b"v9.9\n").decode("ascii")}
        ).encode("utf-8")
        upd_remote = authed_client.get("/api/panel/update-check").get_json()
        assert upd_remote["checked_remote"] is True
        assert upd_remote["latest_version"] == "v9.9"
        assert upd_remote["update_available"] is True
    finally:
        _api_mod.fetch_url_bytes = orig_fetch
        app.config["BF_UPDATE_CHECK_ENABLED"] = False

    # Diagnostics endpoint returns sanitized markdown & GitHub issue base URL
    diag = authed_client.get("/api/diagnostics")
    assert diag.status_code == 200
    ddata = diag.get_json()
    assert ddata["ok"] is True
    assert "System & BlueFalcon Diagnostics" in ddata["markdown"]
    assert "github.com/bluefalcon2270/b-ui/issues/new" in ddata["github_issue_base"]

    from app.routes.api import _parse_version_tuple
    assert _parse_version_tuple("v1.10") > _parse_version_tuple("v1.9")


def test_dashboard_and_store_never_block_on_slow_catalog(authed_client, app, monkeypatch):
    import time
    import app.catalog as cat_mod

    def _slow_remote(url: str, timeout: float = 3.0):
        time.sleep(2.5)
        return None

    monkeypatch.setattr(cat_mod, "_fetch_catalog_remote", _slow_remote)
    with cat_mod._catalog_lock:
        cat_mod._catalog_cache["data"] = None
        cat_mod._catalog_cache["fetched_at"] = 0.0
        cat_mod._catalog_cache["refreshing"] = False

    app.config["BF_CATALOG_FETCH_ENABLED"] = True

    t0 = time.perf_counter()
    dash = authed_client.get("/dashboard")
    xray_pg = authed_client.get("/xray")
    elapsed = time.perf_counter() - t0

    assert dash.status_code == 200
    assert xray_pg.status_code == 200
    assert elapsed < 1.0
    assert b"@import url(" not in dash.data


def test_isolated_multi_theme_ui_and_day_night_mode(authed_client, app):
    # 1. Apple Liquid Glass is locked in as the sole permanent theme
    res = authed_client.get("/api/ui/themes")
    assert res.status_code == 200
    themes = res.get_json()["themes"]
    assert [t["id"] for t in themes] == ["apple_glass"]

    # 2. Shared common.css & Apple Liquid Glass CSS serve cleanly with obsidian dark background
    common_css = authed_client.get("/ui/common.css")
    assert common_css.status_code == 200
    assert "text/css" in common_css.content_type
    assert b"bf-sun-moon-svg" in common_css.data

    glass_css = authed_client.get("/ui/themes/apple_glass/theme.css")
    assert glass_css.status_code == 200
    assert "text/css" in glass_css.content_type
    assert b"--bf-bg: #08090C;" in glass_css.data
    assert b"--bf-accent: #3B82F6;" in glass_css.data
    assert b"bf-adv-link" in common_css.data
    assert b"bf-count-pill" in common_css.data
    assert b"bf-table-shell" in common_css.data
    assert b"background-position: right 14px center" in common_css.data
    assert b"rgba(239, 68, 68, 0.30)" in common_css.data
    assert b"border-radius: var(--bf-radius-card, 18px);" in common_css.data
    assert b"border-radius: var(--bf-radius-card, 18px);" in glass_css.data
    # Mobile & narrow sub-tabs auto-wrap cleanly so no tab is clipped off-screen
    assert b"flex-wrap: wrap;" in common_css.data
    assert b"border-radius: 18px;" in common_css.data

    # 3. Core pages render Apple Liquid Glass with locked-in Slim Header, collapsible rail & direct tool tabs
    for path in ("/dashboard", "/openvpn", "/xray", "/preferences"):
        page = authed_client.get(path)
        assert page.status_code == 200
        assert b'data-theme="apple_glass"' in page.data
        assert b"/ui/themes/apple_glass/theme.css" in page.data
        assert b'id="bf-theme-switcher"' not in page.data
        assert b'id="bf-mode-toggle"' in page.data
        assert b'id="bf-rail-toggle"' in page.data
        assert b'id="bf-edge-style-picker"' not in page.data
        assert b'id="bf-info-popover"' in page.data
        assert b'id="bf-toast-stack"' in page.data
        assert b'id="bf-chrome-picker"' not in page.data
        assert b'id="bf-shell-style-picker"' not in page.data
        assert b"bf-slim-header" in page.data
        assert b"bf-mobile-bottom-nav" not in page.data
        assert b"@import url(" not in page.data

    # Uninstalled tool tabs render clean full-page Install views with General | Advanced capsule tabs (no Tools Management page)
    ovpn_inst = authed_client.get("/openvpn")
    assert b"Install OpenVPN" in ovpn_inst.data
    assert b'id="ti-tab-advanced"' in ovpn_inst.data
    assert b"bf-adv-link" not in ovpn_inst.data
    assert b"bf-glass-add-cta" not in ovpn_inst.data

    # Smart module updates API works cleanly offline (returns ok + dict)
    upd_res = authed_client.get("/api/store/updates")
    assert upd_res.status_code == 200
    assert upd_res.get_json()["ok"] is True
    assert isinstance(upd_res.get_json()["updates"], dict)

    # Dashboard locks in Graph 3 + Live Speed Chips (no Show All) + unified top Time Range + Refresh Rate
    dash_page = authed_client.get("/dashboard")
    assert b"dash-style-select" not in dash_page.data
    assert b"host-style-select" not in dash_page.data
    assert b"net-selector-style" not in dash_page.data
    assert b'id="dash-range-sel"' in dash_page.data
    assert b'id="dash-refresh-sel"' in dash_page.data
    assert b"range-sel-resources" not in dash_page.data
    assert b"range-sel-network" not in dash_page.data
    assert b"Server Network" in dash_page.data
    assert b"CORE_COLORS" in dash_page.data

    # Preferences locks in Centered Focused Column & renames header to "Preferences"
    pref_page = authed_client.get("/preferences")
    assert b"pref-layout-select" not in pref_page.data
    assert b"Preferences &amp; Logs" not in pref_page.data
    assert b"bf-pref-stack" in pref_page.data
    assert b"bf-subtabs" in pref_page.data
    assert b"bf-action-bar" in pref_page.data
    assert b"bf-bar-style-picker" not in pref_page.data
    assert b"bf-term-mobile-bar" in pref_page.data

    # 4. Toggle Light / Dark mode and verify persistence + validation
    light = authed_client.post("/api/ui/preferences", json={"ui_color_mode": "light"})
    assert light.status_code == 200
    assert light.get_json()["ui_color_mode"] == "light"
    dash_light = authed_client.get("/dashboard")
    assert b'data-mode="light"' in dash_light.data

    # Login page locks in Apple / iCloud unified minimal layout without style switcher, and AJAX JSON auth works
    authed_client.get("/logout")
    login_page = authed_client.get("/login")
    assert login_page.status_code == 200
    assert b'id="bf-mode-toggle"' in login_page.data
    assert b'id="bf-login-style-select"' not in login_page.data
    assert b'bf-auth-surface' in login_page.data
    assert b'id="bf-theme-switcher"' not in login_page.data

    bad_ajax = authed_client.post(
        "/login",
        data={"username": "admin", "password": "wrong"},
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert bad_ajax.status_code == 401
    assert bad_ajax.get_json()["ok"] is False

    ok_ajax = authed_client.post(
        "/login",
        data={"username": "admin", "password": "supersecret"},
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert ok_ajax.status_code == 200
    assert ok_ajax.get_json()["ok"] is True

    # Invalid theme / mode are rejected cleanly
    bad_theme = authed_client.post("/api/ui/preferences", json={"ui_theme": "nonexistent"})
    assert bad_theme.status_code == 400
    bad_mode = authed_client.post("/api/ui/preferences", json={"ui_color_mode": "neon"})
    assert bad_mode.status_code == 400
    bad_css = authed_client.get("/ui/themes/nonexistent/theme.css")
    assert bad_css.status_code == 404


def test_terminal_cancel_and_store_port_ui(authed_client):
    import sys
    import time

    # Uninstalled VPN tool tab renders inside-box port refresh icon and terminal cancel pill
    ovpn_page = authed_client.get("/openvpn")
    assert ovpn_page.status_code == 200
    assert b"bf-port-wrap" in ovpn_page.data
    assert b"bf-port-roll" in ovpn_page.data
    assert b"global-term-cancel-btn" in ovpn_page.data

    # Cancelling when idle returns 409
    idle_cancel = authed_client.post("/api/terminal/cancel")
    assert idle_cancel.status_code == 409

    # Start a real long-running command with module_id/action and cancel it cleanly
    runner = authed_client.application.extensions["bluefalcon"]["runner"]
    ok, _ = runner.start_command(
        title="Installing BlueFalcon OpenVPN Server",
        cmd=[sys.executable, "-c", "import time; print('working...', flush=True); time.sleep(30)"],
        module_id="openvpn",
        action="install",
    )
    assert ok is True

    # Live terminal status exposes module_id and action
    st = authed_client.get("/api/terminal").get_json()
    assert st["running"] is True
    assert st["module_id"] == "openvpn"
    assert st["action"] == "install"

    # Cancel stops the subprocess quickly and marks history as cancelled without reload
    canc = authed_client.post("/api/terminal/cancel")
    assert canc.status_code == 200
    assert canc.get_json()["ok"] is True

    deadline = time.time() + 5.0
    while time.time() < deadline:
        st = authed_client.get("/api/terminal").get_json()
        if not st["running"]:
            break
        time.sleep(0.1)

    assert st["running"] is False
    assert st["needs_reload"] is False
    assert st["module_id"] is None
    hist = runner.list_history()
    assert hist and hist[0]["status"] == "cancelled"


def test_security_lockout_csrf_secret_url_2fa_and_audit(isolated_env):
    from app.security import clear_all_lockouts, totp_code

    # 1. CSRF enforcement when BF_CSRF_ENABLED is True
    csrf_env = dict(isolated_env, BF_CSRF_ENABLED=True)
    app = create_app(csrf_env)
    c = app.test_client()

    # Load setup page to obtain session CSRF token
    setup_get = c.get("/setup")
    assert setup_get.status_code == 200
    assert b'meta name="bf-csrf"' in setup_get.data

    # POST without CSRF token must fail with 403
    no_csrf = c.post(
        "/setup",
        data={"username": "admin", "password": "secret", "confirm_password": "secret"},
    )
    assert no_csrf.status_code == 403

    # Extract CSRF token from session and complete setup with X-BF-CSRF header
    with c.session_transaction() as sess:
        token = sess["bf_csrf"]
    ok_setup = c.post(
        "/setup",
        headers={"X-BF-CSRF": token, "X-Requested-With": "XMLHttpRequest"},
        data={"username": "admin", "password": "secret", "confirm_password": "secret"},
    )
    assert ok_setup.status_code == 200
    assert ok_setup.get_json()["ok"] is True

    # Logout and test Brute-Force Lockout (5 wrong tries -> 429)
    c.get("/logout")
    c.get("/login")
    with c.session_transaction() as sess:
        token = sess["bf_csrf"]
    for i in range(4):
        bad = c.post(
            "/login",
            headers={"X-BF-CSRF": token, "X-Requested-With": "XMLHttpRequest"},
            data={"username": "admin", "password": f"wrong-{i}"},
        )
        assert bad.status_code == 401
    fifth = c.post(
        "/login",
        headers={"X-BF-CSRF": token, "X-Requested-With": "XMLHttpRequest"},
        data={"username": "admin", "password": "wrong-5"},
    )
    assert fifth.status_code == 429
    assert fifth.get_json()["locked"] is True

    # Even valid password is blocked while IP lockout is active
    blocked_valid = c.post(
        "/login",
        headers={"X-BF-CSRF": token, "X-Requested-With": "XMLHttpRequest"},
        data={"username": "admin", "password": "secret"},
    )
    assert blocked_valid.status_code == 429

    # Clearing lockouts allows login again
    db_path = Path(app.config["BF_DB_PATH"])
    assert clear_all_lockouts(db_path) >= 1
    ok_login = c.post(
        "/login",
        headers={"X-BF-CSRF": token, "X-Requested-With": "XMLHttpRequest"},
        data={"username": "admin", "password": "secret"},
    )
    assert ok_login.status_code == 200
    assert ok_login.get_json()["ok"] is True

    # 2. Optional Secret Panel URL (real WSGI prefix routing like 3X-UI / Sanaei)
    bad_slug = c.post(
        "/api/preferences/secret-path",
        headers={"X-BF-CSRF": token},
        json={"enabled": True, "path": "login"},
    )
    assert bad_slug.status_code == 400

    # Enabling with blank path defaults to "bluefalcon" and returns prefixed redirect_url
    default_slug = c.post(
        "/api/preferences/secret-path",
        headers={"X-BF-CSRF": token},
        json={"enabled": True, "path": ""},
    )
    assert default_slug.status_code == 200
    assert default_slug.get_json()["path"] == "bluefalcon"
    assert default_slug.get_json()["redirect_url"] == "/bluefalcon/preferences"

    # Now all panel endpoints require /bluefalcon prefix; unprefixed /api returns 404
    assert c.get("/dashboard").status_code == 404
    set_slug = c.post(
        "/bluefalcon/api/preferences/secret-path",
        headers={"X-BF-CSRF": token},
        json={"enabled": True, "path": "falcon-gate-99"},
    )
    assert set_slug.status_code == 200
    assert set_slug.get_json()["path"] == "falcon-gate-99"
    assert set_slug.get_json()["redirect_url"] == "/falcon-gate-99/preferences"

    # Fresh unauthenticated client gets 404 on /, /login, and old prefix
    stranger = app.test_client()
    assert stranger.get("/").status_code == 404
    assert stranger.get("/login").status_code == 404
    assert stranger.get("/bluefalcon/login").status_code == 404

    # Visiting the active secret path redirects under the secret prefix and rewrites HTML links/base
    unlock = stranger.get("/falcon-gate-99", follow_redirects=False)
    assert unlock.status_code == 302
    assert unlock.headers["Location"] == "/falcon-gate-99/login"
    prefixed_login = stranger.get("/falcon-gate-99/login")
    assert prefixed_login.status_code == 200
    assert b'meta name="bf-base" content="/falcon-gate-99"' in prefixed_login.data
    assert b'action="/falcon-gate-99/login"' in prefixed_login.data
    assert b'href="/falcon-gate-99/ui/common.css' in prefixed_login.data

    # Authenticated dashboard under prefix renders rewritten nav links
    prefixed_dash = c.get("/falcon-gate-99/dashboard")
    assert prefixed_dash.status_code == 200
    assert b'href="/falcon-gate-99/preferences"' in prefixed_dash.data

    # Public VPN /qr-dl/ and /status/ paths pass through middleware without needing the secret prefix
    qr_pass = stranger.get("/openvpn/qr-dl/test-tok")
    assert qr_pass.data != b"404 Not Found\n"  # reached Flask router, not middleware 404
    status_pass = stranger.get("/openvpn/status/test-tok")
    assert status_pass.data != b"404 Not Found\n"

    # Disable Secret Panel URL via prefixed endpoint -> root works again for strangers
    off_slug = c.post(
        "/falcon-gate-99/api/preferences/secret-path",
        headers={"X-BF-CSRF": token},
        json={"enabled": False, "path": ""},
    )
    assert off_slug.status_code == 200
    assert off_slug.get_json()["redirect_url"] == "/preferences"
    stranger2 = app.test_client()
    assert stranger2.get("/login").status_code == 200

    # 3. Optional 2-Step Login (TOTP 2FA)
    s2fa = c.post("/api/preferences/2fa/setup", headers={"X-BF-CSRF": token})
    assert s2fa.status_code == 200
    secret_b32 = s2fa.get_json()["secret"]
    assert len(secret_b32) >= 16

    # Reject wrong 6-digit code during verification
    bad_verify = c.post(
        "/api/preferences/2fa/verify",
        headers={"X-BF-CSRF": token},
        json={"code": "000000"},
    )
    assert bad_verify.status_code == 400

    # Activate with live TOTP code
    live_code = totp_code(secret_b32)
    ok_verify = c.post(
        "/api/preferences/2fa/verify",
        headers={"X-BF-CSRF": token},
        json={"code": live_code},
    )
    assert ok_verify.status_code == 200
    assert "totp_secret" not in get_settings(db_path)

    # Logout -> password alone returns totp_required=True without logging in
    c.get("/logout")
    c.get("/login")
    with c.session_transaction() as sess:
        token = sess["bf_csrf"]
    step1 = c.post(
        "/login",
        headers={"X-BF-CSRF": token, "X-Requested-With": "XMLHttpRequest"},
        data={"username": "admin", "password": "secret"},
    )
    assert step1.status_code == 200
    assert step1.get_json()["totp_required"] is True
    assert step1.get_json()["ok"] is False

    # Submitting valid 6-digit TOTP completes login
    step2 = c.post(
        "/login",
        headers={"X-BF-CSRF": token, "X-Requested-With": "XMLHttpRequest"},
        data={"username": "admin", "password": "secret", "totp_code": totp_code(secret_b32)},
    )
    assert step2.status_code == 200
    assert step2.get_json()["ok"] is True

    # Disable 2FA with current password
    dis_bad = c.post(
        "/api/preferences/2fa/disable",
        headers={"X-BF-CSRF": token},
        json={"current_password": "wrong"},
    )
    assert dis_bad.status_code == 400
    dis_ok = c.post(
        "/api/preferences/2fa/disable",
        headers={"X-BF-CSRF": token},
        json={"current_password": "secret"},
    )
    assert dis_ok.status_code == 200

    # 4. Activity History records security & auth events and supports clear
    act = c.get("/api/logs/activity")
    assert act.status_code == 200
    events = [item["event"] for item in act.get_json()["items"]]
    assert "login_blocked" in events
    assert "login_success" in events
    assert "security_secret_url" in events
    assert "security_2fa" in events

    clr = c.post("/api/logs/activity/clear", headers={"X-BF-CSRF": token})
    assert clr.status_code == 200
    act_after = c.get("/api/logs/activity").get_json()["items"]
    assert len(act_after) == 1 and act_after[0]["event"] == "audit_cleared"

    # Preferences UI contains separate Secret Panel URL & Authenticator 3-zone cards + QR popup + Activity tab
    pref_html = c.get("/preferences").data
    assert b'id="panel-secret-url-card"' in pref_html
    assert b'id="panel-authenticator-card"' in pref_html
    assert b'id="totp-qr-open-btn"' in pref_html
    assert b'id="totp-qr-modal"' in pref_html
    assert b'id="secret-url-copy-hint"' in pref_html
    assert b'bfCopyText' in pref_html
    assert b'like 3X-UI' not in pref_html
    assert b'secret-url-badge' not in pref_html
    assert b'totp-status-badge' not in pref_html
    assert b'bf-port-roll' in pref_html
    assert b'bf-pw-eye' in pref_html
    assert b'id="log-mode-activity"' in pref_html


def test_phase2_update_all_backup_restore_and_telegram(isolated_env, tmp_path, monkeypatch):
    import io
    import tarfile
    from app.db import set_setting

    etc_dir = tmp_path / "fake_etc"
    (etc_dir / "wireguard").mkdir(parents=True)
    wg_conf = etc_dir / "wireguard" / "wg0.conf"
    wg_conf.write_text("[Interface]\nPrivateKey = ORIGINAL_KEY\n", encoding="utf-8")

    env = dict(isolated_env, BF_BACKUP_ETC_ROOT=etc_dir)
    app = create_app(env)
    c = app.test_client()
    c.post("/setup", data={"server_name": "AlphaBox", "username": "admin", "password": "pw", "confirm_password": "pw"})

    # 1. Tools Management omits redundant per-tool update buttons (handled unified in Preferences -> Updates)
    store_html = c.get("/store").data.decode("utf-8")
    assert 'id="store-update-all-btn"' not in store_html
    assert 'id="store-refresh-btn"' not in store_html

    # Update-all with no installed tools returns 400
    no_tools = c.post("/api/store/update-all", json={"module_ids": ["essentials"]})
    assert no_tools.status_code == 400

    # Create installed essentials folder + shortcut and mock DeploymentRunner.start_command
    mod_root = Path(app.config["BF_MODULES_ROOT"])
    bin_dir = Path(app.config["BF_BIN_DIR"])
    (mod_root / "essentials").mkdir(parents=True, exist_ok=True)
    (mod_root / "essentials" / "VERSION").write_text("v1.10\n", encoding="utf-8")
    bin_dir.mkdir(parents=True, exist_ok=True)
    (bin_dir / "bf-essentials").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    captured = {}
    runner = app.extensions["bluefalcon"]["runner"]

    def fake_start_command(title, cmd, reload_panel_on_success=False, module_id=None, action=None):
        captured["title"] = title
        captured["cmd"] = cmd
        captured["module_id"] = module_id
        return True, "Batch started"

    monkeypatch.setattr(runner, "start_command", fake_start_command)
    upd_res = c.post("/api/store/update-all", json={"module_ids": ["essentials"]})
    assert upd_res.status_code == 200
    assert upd_res.get_json()["count"] == 1
    assert captured["module_id"] == "all"
    assert "essentials" in " ".join(captured["cmd"])

    # 2. Backup summary, download, tamper, restore, and path-traversal rejection
    summary = c.get("/api/backup/summary").get_json()
    keys = {it["key"] for it in summary["items"]}
    assert "panel_db" in keys and "wireguard_etc" in keys

    dl = c.get("/api/backup/download")
    assert dl.status_code == 200
    archive_bytes = dl.data
    assert len(archive_bytes) > 100

    # Mutate both wg0.conf and panel server_name, then restore
    wg_conf.write_text("[Interface]\nPrivateKey = CORRUPTED\n", encoding="utf-8")
    db_path = Path(app.config["BF_DB_PATH"])
    set_setting(db_path, "server_name", "MutatedName")

    rest = c.post(
        "/api/backup/restore",
        data={"file": (io.BytesIO(archive_bytes), "backup.tar.gz")},
        content_type="multipart/form-data",
    )
    assert rest.status_code == 200
    assert "ORIGINAL_KEY" in wg_conf.read_text(encoding="utf-8")
    assert get_settings(db_path)["server_name"] == "AlphaBox"

    # Malicious path-traversal tar.gz must be rejected with 400
    bad_buf = io.BytesIO()
    with tarfile.open(fileobj=bad_buf, mode="w:gz") as tf:
        mf = b'{"format":"bluefalcon-backup-v1","items":["wireguard_etc"]}'
        ti = tarfile.TarInfo("manifest.json")
        ti.size = len(mf)
        tf.addfile(ti, io.BytesIO(mf))
        evil = b"pwned"
        ei = tarfile.TarInfo("items/wireguard_etc/../../evil.txt")
        ei.size = len(evil)
        tf.addfile(ei, io.BytesIO(evil))
    bad_rest = c.post(
        "/api/backup/restore",
        data={"file": (io.BytesIO(bad_buf.getvalue()), "evil.tar.gz")},
        content_type="multipart/form-data",
    )
    assert bad_rest.status_code == 400

    # 3. Telegram settings, masked token, auto-detect, test, and backup-now (mocked network)
    tg0 = c.get("/api/preferences/telegram").get_json()
    assert tg0["enabled"] is False and tg0["has_token"] is False

    # Reject enabling without token/chat_id
    tg_bad = c.post("/api/preferences/telegram", json={"enabled": True, "bot_token": "", "chat_id": ""})
    assert tg_bad.status_code == 400

    tg_save = c.post(
        "/api/preferences/telegram",
        json={
            "enabled": True,
            "bot_token": "123456789:AABBCCDDEEFFGGHH",
            "chat_id": "998877",
            "alert_security": True,
            "alert_service": True,
            "alert_resources": False,
            "auto_backup": "daily",
        },
    )
    assert tg_save.status_code == 200
    assert "tg_bot_token" not in get_settings(db_path)

    tg1 = c.get("/api/preferences/telegram").get_json()
    assert tg1["enabled"] is True and tg1["has_token"] is True and tg1["auto_backup"] == "daily"

    import app.routes.api as api_mod
    monkeypatch.setattr(api_mod, "detect_telegram_chat_id", lambda tok: (True, {"chat_id": "554433", "name": "BlueFalcon"}, ""))
    monkeypatch.setattr(api_mod, "send_telegram_message", lambda tok, cid, txt: (True, ""))
    monkeypatch.setattr(api_mod, "send_backup_to_telegram", lambda **kw: (True, "Backup sent (4 KB)."))

    det = c.post("/api/preferences/telegram/detect", json={})
    assert det.status_code == 200 and det.get_json()["chat_id"] == "554433"
    tst = c.post("/api/preferences/telegram/test", json={})
    assert tst.status_code == 200 and tst.get_json()["ok"] is True
    bkn = c.post("/api/preferences/telegram/backup-now")
    assert bkn.status_code == 200 and bkn.get_json()["ok"] is True

    # Preferences UI renders Backup card (Telegram lives in its dedicated /telegram/ tool tab)
    pref_html = c.get("/preferences").data
    assert b'id="panel-backup-card"' in pref_html
    assert b'id="tab-btn-telegram"' not in pref_html

    # Dashboard stays clean (no tools strip), while tools status API remains healthy
    dash_html = c.get("/dashboard").data
    assert b'id="dashboard-tools-strip"' not in dash_html
    dt = c.get("/api/dashboard/tools")
    assert dt.status_code == 200
    assert dt.get_json()["ok"] is True
    assert isinstance(dt.get_json()["tools"], list)


def test_unified_users_shared_quota_user_portal_and_tools_management(isolated_env, tmp_path):
    """Verify Unified Users (multi-protocol + shared 1GB quota), User Portal isolation, Panel URLs & Tools Management."""
    import shutil
    import sqlite3
    from app.unified_users import BYTES_PER_GB, enforce_unified_quotas

    repo_root = Path(__file__).resolve().parents[1]
    mods_root = Path(isolated_env["BF_MODULES_ROOT"])

    # Copy real OpenVPN, WireGuard, and AmneziaWG core/ packages into isolated modules_root
    for mod_id, db_file in (
        ("openvpn", "openvpn.db"),
        ("wireguard", "wireguard.db"),
        ("amneziawg", "amneziawg.db"),
    ):
        src_core = repo_root / "engines" / mod_id / "core"
        dst_mod = mods_root / mod_id
        shutil.copytree(src_core, dst_mod / "core")
        (dst_mod / "data").mkdir(parents=True, exist_ok=True)
        (dst_mod / "configs").mkdir(parents=True, exist_ok=True)

    ovpn_db = mods_root / "openvpn" / "data" / "openvpn.db"
    wg_db = mods_root / "wireguard" / "data" / "wireguard.db"
    awg_db = mods_root / "amneziawg" / "data" / "amneziawg.db"

    env = dict(
        isolated_env,
        BF_OVPN_DB_PATH=ovpn_db,
        BF_WG_DB_PATH=wg_db,
        BF_AWG_DB_PATH=awg_db,
        BF_OVPN_CONFIGS_DIR=mods_root / "openvpn" / "configs",
        BF_WG_CONFIGS_DIR=mods_root / "wireguard" / "configs",
        BF_AWG_CONFIGS_DIR=mods_root / "amneziawg" / "configs",
        BF_OVPN_USERS_DB=mods_root / "openvpn" / "data" / "auth_users.db",
        BF_OVPN_STATUS_LOG=tmp_path / "ovpn-status.log",
    )
    app = create_app(env)
    adapter = app.extensions["bluefalcon"]["unified_adapter"]

    # Initialize & mark all 3 VPN tools as installed in their isolated DBs
    for proto, db_p in (("openvpn", ovpn_db), ("wireguard", wg_db), ("amneziawg", awg_db)):
        db_mod, _ = adapter._load_core(proto)
        db_mod.init_db(db_p)
        db_mod.update_settings(db_p, is_installed=1)

    assert adapter.installed_protocols() == ["openvpn", "wireguard", "amneziawg"]

    c = app.test_client()
    c.post("/setup", data={"server_name": "UnifiedBox", "username": "admin", "password": "pw", "confirm_password": "pw"})

    # 1. Unified Users page & creation with OpenVPN + WireGuard (1 GB shared total limit)
    users_page = c.get("/users")
    assert users_page.status_code == 200
    assert b"unified-users-card" in users_page.data

    res_create = c.post(
        "/api/users",
        json={
            "username": "Ali",
            "password": "alipass",
            "protocols": ["openvpn", "wireguard"],
            "data_limit_gb": 1.0,
            "exp_days": 30,
        },
    )
    assert res_create.status_code == 200
    ali = res_create.get_json()["user"]
    uid = ali["id"]
    assert ali["protocols"] == ["openvpn", "wireguard"]
    assert ali["data_limit_bytes"] == BYTES_PER_GB

    # Edit Ali: remove OpenVPN, add AmneziaWG -> now WireGuard + AmneziaWG
    res_edit = c.post(
        f"/api/users/{uid}",
        json={"protocols": ["wireguard", "amneziawg"], "data_limit_gb": 1.0, "exp_days": 30},
    )
    assert res_edit.status_code == 200
    assert res_edit.get_json()["user"]["protocols"] == ["wireguard", "amneziawg"]

    # Removing all protocols (0 VPNs) and re-assigning works cleanly
    assert c.post(f"/api/users/{uid}", json={"protocols": []}).get_json()["user"]["protocols"] == []
    res_back = c.post(f"/api/users/{uid}", json={"protocols": ["wireguard", "amneziawg"]})
    assert res_back.get_json()["user"]["protocols"] == ["wireguard", "amneziawg"]

    # 2. Shared 1 GB Quota Enforcement across WireGuard (0.6 GB) + AmneziaWG (0.5 GB) = 1.1 GB -> auto-pause BOTH
    for db_p, used_gb in ((wg_db, 0.6), (awg_db, 0.5)):
        conn = sqlite3.connect(str(db_p))
        cur = conn.execute(
            "UPDATE peers SET rx = ?, tx = 0 WHERE LOWER(system_name) = 'ali'",
            (int(used_gb * BYTES_PER_GB),),
        )
        assert cur.rowcount == 1
        conn.commit()
        conn.close()

    paused = enforce_unified_quotas(Path(app.config["BF_DB_PATH"]), adapter)
    assert uid in paused

    # Verify BOTH WireGuard and AmneziaWG peers are now paused
    for proto, db_p in (("wireguard", wg_db), ("amneziawg", awg_db)):
        db_mod, _ = adapter._load_core(proto)
        p_sys = res_back.get_json()["user"]["protocol_map"][proto]
        assert db_mod.get_peer(p_sys, db_path=db_p)["status"] == "paused"

    # Reset traffic automatically un-pauses Ali across BOTH protocols
    assert c.post(f"/api/users/{uid}/reset-traffic").status_code == 200
    for proto, db_p in (("wireguard", wg_db), ("amneziawg", awg_db)):
        db_mod, _ = adapter._load_core(proto)
        p_sys = res_back.get_json()["user"]["protocol_map"][proto]
        assert db_mod.get_peer(p_sys, db_path=db_p)["status"] == "active"

    # 3. Combined Panel URLs (Admin Path + User Portal Path) & strict Portal isolation
    same_err = c.post(
        "/api/preferences/panel-urls",
        json={"admin_enabled": True, "admin_path": "samepath", "portal_enabled": True, "portal_path": "samepath"},
    )
    assert same_err.status_code == 400

    ok_urls = c.post(
        "/api/preferences/panel-urls",
        json={"admin_enabled": True, "admin_path": "adminsec", "portal_enabled": True, "portal_path": "portal"},
    )
    assert ok_urls.status_code == 200
    assert ok_urls.get_json()["redirect_url"] == "/adminsec/preferences"

    # Direct internal /_portal and unprefixed /dashboard must 404
    portal_client = app.test_client()
    assert portal_client.get("/_portal/login").status_code == 404
    assert portal_client.get("/dashboard").status_code == 404

    # Normal user logs in at /portal/login using the same locked-in Apple minimal layout without knowing /adminsec
    plogin = portal_client.get("/portal/login")
    assert plogin.status_code == 200
    assert b'id="bf-login-style-select"' not in plogin.data
    assert b'bf-auth-surface' in plogin.data
    assert b'id="bf-mode-toggle"' in plogin.data
    assert b"adminsec" not in plogin.data

    res_plog = portal_client.post(
        "/portal/login",
        headers={"X-Requested-With": "XMLHttpRequest"},
        data={"username": "Ali", "password": "alipass"},
    )
    assert res_plog.status_code == 200
    assert res_plog.get_json()["redirect"] == "/portal/home"

    # User Portal renders Ali's shared quota & uniform desktop/phone VPN cards with 00.00 GB usage + click-to-copy QR
    phome = portal_client.get("/portal/home")
    assert phome.status_code == 200
    assert b"Ali" in phome.data
    assert b"WireGuard" in phome.data
    assert b"AmneziaWG" in phome.data
    assert b"portal-cards-grid" in phome.data
    assert b"bf-seg-switch" in phome.data
    assert b"00.00 GB" in phome.data
    assert b"copyPortalCardQr" in phome.data
    assert b"adminsec" not in phome.data

    # Fresh production DB defaults Panel URLs to ON (/admin + /user)
    prod_env = dict(isolated_env, BF_DATA_DIR=tmp_path / "prod_data", BF_DEFAULT_PANEL_URLS=True)
    prod_env.pop("BF_DB_PATH", None)
    prod_app = create_app(prod_env)
    prod_settings = get_settings(Path(prod_app.config["BF_DB_PATH"]))
    assert prod_settings["panel_secret_path"] == "admin"
    assert prod_settings["portal_enabled"] == "1"
    assert prod_settings["portal_path"] == "user"

    # Portal user CANNOT access Admin dashboard or Admin APIs
    assert portal_client.get("/adminsec/dashboard", follow_redirects=False).status_code == 302
    assert portal_client.get("/adminsec/api/users/traffic").status_code == 401

    # 4. Direct per-tool tabs work under secret admin path & /store redirects to dashboard
    store_pg = c.get("/adminsec/store", follow_redirects=False)
    assert store_pg.status_code == 302
    xray_inst = c.get("/adminsec/xray")
    assert xray_inst.status_code == 200
    assert b"Install Xray" in xray_inst.data

    ov = c.get("/adminsec/api/tools/overview").get_json()
    assert ov["ok"] is True
    assert ov["tools"]["wireguard"]["installed"] is True
    assert ov["tools"]["amneziawg"]["installed"] is True


def test_amneziawg_install_validation_serializes_stealth_json(authed_client, tmp_path):
    """Regression: AmneziaWG install validation must serialize pre-populated stealth params to BF_AWG_STEALTH_JSON."""
    import json
    from app.routes.api import _validate_store_install_config

    for mode in ("awg31", "awg20", "awg15"):
        rng = authed_client.post(
            "/api/tools/amneziawg/stealth-random",
            json={"field": "all", "stealth_mode": mode, "current": {}},
        )
        assert rng.status_code == 200
        vals = rng.get_json()["values"]
        cfg = {
            "port": "29859",
            "dns": "1.1.1.1",
            "dns2": "1.0.0.1",
            "stealth_mode": mode,
            "i1_mode": "off",
            **vals,
        }
        env_out, err_msg, code = _validate_store_install_config(
            "amneziawg", cfg, modules_root=tmp_path, panel_port=2020
        )
        assert err_msg is None
        assert code == 200
        assert env_out is not None
        assert "BF_AWG_STEALTH_JSON" in env_out
        parsed = json.loads(env_out["BF_AWG_STEALTH_JSON"])
        assert parsed["stealth_mode"] == mode
        assert str(parsed["jc"]) == str(vals["jc"])


def test_lowercase_default_usernames_and_bulk_create(authed_client, app):
    from app.unified_users import next_default_username, verify_portal_user

    db_path = Path(app.config["BF_DB_PATH"])
    assert next_default_username(db_path) == "user01"

    # Users page renders lowercase default + bulk prefix attribute + mobile autocapitalize="none"
    pg = authed_client.get("/users")
    assert pg.status_code == 200
    assert b'value="user01"' in pg.data
    assert b'data-default-bulk="user"' in pg.data
    assert b'autocapitalize="none"' in pg.data

    # Default single create produces user01; next default becomes user02
    r1 = authed_client.post("/api/users", json={"password": "pw1", "protocols": []})
    assert r1.status_code == 200
    assert r1.get_json()["user"]["username"] == "user01"
    assert next_default_username(db_path) == "user02"

    # Case-insensitive portal login works whether user types user01 or USER01
    assert verify_portal_user(db_path, "user01", "pw1") is not None
    assert verify_portal_user(db_path, "USER01", "pw1") is not None

    # Default bulk create uses lowercase "user" prefix and skips existing user01 -> user02, user03
    rb = authed_client.post("/api/users/bulk", json={"count": 2, "password": "pw2", "protocols": []})
    assert rb.status_code == 200
    assert rb.get_json()["created"] == 2
    names = {u["username"] for u in authed_client.get("/api/users/traffic").get_json()["users"]}
    assert {"user01", "user02", "user03"}.issubset(names)


def test_panel_changelogs_api_and_preferences_popup(authed_client):
    pref = authed_client.get("/preferences")
    assert pref.status_code == 200
    assert b'id="panel-changelogs-btn"' in pref.data
    assert b'id="changelogs-modal"' in pref.data

    res = authed_client.get("/api/panel/changelogs")
    assert res.status_code == 200
    data = res.get_json()
    assert data["ok"] is True
    releases = data["releases"]
    assert len(releases) >= 10
    top = releases[0]
    assert top["version"] == data["current_version"]
    assert top["is_current"] is True
    assert top["date"]
    assert any(it["tag"] in {"ADD", "FIX", "UPDATE", "REMOVE"} and it["title"] and it["details"] for it in top["items"])


def test_unified_user_smart_validation_and_openvpn_password_sync(isolated_env, tmp_path):
    """Smart username/password validation names exact rejecting VPN & character; 1+ char password syncs to OpenVPN users.db."""
    import shutil
    from engines.openvpn.core.db import update_settings as ovpn_update_settings

    mods_root = tmp_path / "ovpn_mods"
    ovpn_src = Path(__file__).resolve().parent.parent / "engines" / "openvpn"
    shutil.copytree(ovpn_src / "core", mods_root / "openvpn" / "core")
    shutil.copytree(ovpn_src / "panel_plugin", mods_root / "openvpn" / "panel_plugin")
    ovpn_db = mods_root / "openvpn" / "data" / "openvpn.db"
    ovpn_update_settings(ovpn_db, protocol="udp", port=1194, is_installed=1)
    users_db = tmp_path / "ovpn_etc_users.db"

    env = dict(
        isolated_env,
        BF_DATA_DIR=tmp_path / "panel_ovpn_data",
        BF_MODULES_ROOT=mods_root,
        BF_OVPN_USERS_DB=users_db,
    )
    env.pop("BF_DB_PATH", None)
    app = create_app(env)
    c = app.test_client()
    c.post("/setup", data={"username": "admin", "password": "pw", "confirm_password": "pw"})

    # Users page marks password required
    pg = c.get("/users")
    assert pg.status_code == 200
    assert b'placeholder="Required"' in pg.data

    # Empty password is rejected clearly
    empty_pw = c.post("/api/users", json={"username": "user02", "password": "", "protocols": ["openvpn"]})
    assert empty_pw.status_code == 400
    assert "required" in empty_pw.get_json()["error"].lower()

    # Invalid password character names exact protocol & character
    bad_colon = c.post("/api/users", json={"username": "user02", "password": "a:b", "protocols": ["openvpn"]})
    assert bad_colon.status_code == 400
    err_colon = bad_colon.get_json()["error"]
    assert "OpenVPN" in err_colon and "':'" in err_colon

    bad_space = c.post("/api/users", json={"username": "user02", "password": "a b", "protocols": ["openvpn"]})
    assert bad_space.status_code == 400
    err_space = bad_space.get_json()["error"]
    assert "OpenVPN" in err_space and "spaces" in err_space.lower()

    # Invalid username character names exact protocol & offending character
    bad_user = c.post("/api/users", json={"username": "ali@1", "password": "1", "protocols": ["openvpn"]})
    assert bad_user.status_code == 400
    err_user = bad_user.get_json()["error"]
    assert "OpenVPN" in err_user and "'@'" in err_user

    # 1-character password + special '@' in password succeed cleanly and sync to OpenVPN users.db (with col 5 max_devices)
    res = c.post("/api/users", json={"username": "user02", "password": "1", "protocols": ["openvpn"], "max_devices": 2})
    assert res.status_code == 200, res.get_json()
    uid = res.get_json()["user"]["id"]
    assert "user02:1:0:active:2\n" in users_db.read_text(encoding="utf-8")

    # Editing password updates OpenVPN users.db cleanly (and allows '@' in OpenVPN password)
    upd = c.post(f"/api/users/{uid}", json={"password": "p@ss"})
    assert upd.status_code == 200, upd.get_json()
    assert "user02:p@ss:0:active:2\n" in users_db.read_text(encoding="utf-8")

    # Bulk create with 1-char password & OpenVPN succeeds cleanly
    bres = c.post("/api/users/bulk", json={"prefix": "user", "count": 2, "password": "9", "protocols": ["openvpn"]})
    assert bres.status_code == 200, bres.get_json()
    assert bres.get_json()["created"] == 2
    txt = users_db.read_text(encoding="utf-8")
    assert "user01:9:0:active:0\n" in txt
    assert "user03:9:0:active:0\n" in txt


def test_panel_icons_integrity_and_official_brands(authed_client):
    """Ensure zero broken hand-typed SVGs exist and official tool & UI icons render cleanly."""
    import re

    repo_root = Path(__file__).resolve().parent.parent
    templates = list(repo_root.glob("app/**/*.html")) + list(repo_root.glob("engines/**/*.html"))
    assert len(templates) >= 15

    broken_paths = (
        "M19.4 15a1.65",          # legacy crooked gear arc path
        "M12 2l2.39 1.9",         # legacy melted verified rosette path
    )
    for tpl in templates:
        content = tpl.read_text(encoding="utf-8")
        for bad in broken_paths:
            assert bad not in content, f"Broken SVG path {bad!r} still present in {tpl}"
        for m in re.finditer(r"<svg\b[^>]*>", content):
            assert "viewBox=" in m.group(0), f"Missing viewBox on <svg> in {tpl}: {m.group(0)}"

    # Sidebar & Dashboard render symmetric Lucide settings gear + official brand tool marks
    dash = authed_client.get("/dashboard")
    assert dash.status_code == 200
    assert b"M9.671 4.136a2.34" in dash.data   # verified symmetric Lucide settings gear
    assert b"M12 .357C5.385.357" in dash.data  # official OpenVPN icon
    assert b"M23.98 11.645S24.533" in dash.data  # official WireGuard icon
    assert b"M16.5088 16.8447" in dash.data    # official Cloudflare WARP icon
    assert b"M11.944 0A12 12 0 0 0" in dash.data  # official Telegram icon
    assert b'points="530,530 900,530 650,650 530,1000"' in dash.data  # official Xray icon
    assert b"M511.8 185.5c.3.3.3.6" in dash.data  # official AmneziaVPN icon

    # Tool install screen renders verified symmetric Material Symbols badge + brand chip
    tg_install = authed_client.get("/telegram")
    assert tg_install.status_code == 200
    assert b"m9.023 21.23-1.67-2.814" in tg_install.data
    assert b"bf-tool-icon-chip is-telegram" in tg_install.data

    # Preferences sub-tabs render crisp Lucide icons
    pref = authed_client.get("/preferences")
    assert pref.status_code == 200
    assert b"M10 5H3" in pref.data
    assert b"M12 20v-9" in pref.data


def test_v155_separate_advanced_tabs_and_warp_telegram_refinements(tmp_path):
    """v1.55: All tools expose dedicated Advanced capsule tabs; WARP Settings live inline in Overview; Telegram Store titles are always visible."""
    import shutil
    from app import create_app

    repo_root = Path(__file__).resolve().parent.parent
    templates = list((repo_root / "app" / "templates").rglob("*.html")) + list(
        (repo_root / "engines").rglob("templates/*.html")
    )
    for tpl in templates:
        txt = tpl.read_text(encoding="utf-8")
        assert "bf-adv-link" not in txt, f"Legacy inline bf-adv-link still present in {tpl}"
        assert "warp-settings-modal" not in txt, f"Legacy WARP popup modal still present in {tpl}"

    # Verify WARP keeps Routing Mode & WARP+ Key inline in Overview (not inside Advanced tab)
    warp_tpl = (repo_root / "engines" / "warp" / "panel_plugin" / "templates" / "warp.html").read_text(encoding="utf-8")
    assert 'id="warp-tab-overview"' in warp_tpl
    assert 'id="warp-tab-advanced"' in warp_tpl
    assert "openWarpSettingsModal" not in warp_tpl
    adv_idx = warp_tpl.index('id="warp-pane-advanced"')
    assert warp_tpl.index('id="warp-reconfig-target"') < adv_idx
    assert warp_tpl.index('id="warp-plus-key"') < adv_idx

    # Verify WireGuard, Essentials (?tab=advanced), Telegram Bot, and Install screens live
    modules_root = tmp_path / "modules"
    for mod in ("essentials", "wireguard", "warp", "telegram"):
        dst = modules_root / mod
        dst.mkdir(parents=True, exist_ok=True)
        shutil.copytree(repo_root / "engines" / mod / "panel_plugin", dst / "panel_plugin")
        core_src = repo_root / "engines" / mod / "core"
        if core_src.is_dir():
            shutil.copytree(core_src, dst / "core")

    app = create_app(
        {
            "TESTING": True,
            "BF_DB_PATH": tmp_path / "panel.db",
            "BF_MODULES_ROOT": modules_root,
            "BF_BIN_DIR": tmp_path / "bin",
            "BF_CATALOG_FETCH_ENABLED": False,
        }
    )
    c = app.test_client()
    c.post("/setup", data={"server_name": "TestVPS", "username": "admin", "password": "pw", "confirm_password": "pw"})

    # WireGuard: General | Advanced
    wg = c.get("/wireguard/")
    assert wg.status_code == 200
    assert b'id="wg-tab-general"' in wg.data
    assert b'id="wg-tab-advanced"' in wg.data
    assert b'id="wg-pane-advanced"' in wg.data

    # Essentials: System | SSH | Hardening | Advanced
    ess = c.get("/essentials/?tab=advanced")
    assert ess.status_code == 200
    assert b"/essentials/?tab=advanced" in ess.data
    assert b'id="ess-pane-advanced"' in ess.data
    assert b"Uninstall Essentials" in ess.data
    assert b"Uninstall Essentials" not in c.get("/essentials/?tab=system").data

    # Telegram Bot: Bot Title EN/FA & Device Limit Action visible inline in Store (not hidden), plus dedicated Advanced tab
    tg = c.get("/telegram/")
    assert tg.status_code == 200
    assert b'id="tg-tab-btn-advanced"' in tg.data
    assert b'id="tg-tab-advanced"' in tg.data
    assert b'id="tg-store-adv-btn"' not in tg.data
    assert b'id="tg-store-adv-box"' not in tg.data
    assert b'id="tg-welcome-en"' in tg.data
    assert b'id="tg-welcome-fa"' in tg.data
    assert b'id="tg-device-action"' in tg.data
    tg_html = tg.data.decode("utf-8")
    assert tg_html.index('id="tg-tab-store"') < tg_html.index('id="tg-welcome-en"')

    # Tool Install Screens: OpenVPN, AmneziaWG, Xray render General | Advanced capsule tabs
    for slug in ("openvpn", "amneziawg", "xray"):
        inst = c.get(f"/{slug}")
        assert inst.status_code == 200
        assert b'id="ti-tab-general"' in inst.data
        assert b'id="ti-tab-advanced"' in inst.data
        assert b'id="ti-pane-advanced"' in inst.data


def test_v170_panel_auto_reload_and_uninstall_scope(isolated_env):
    """v1.70: Fast gunicorn restart, Connection: close on needs_reload, AbortController reload & top-level bfUninstallTool."""
    app = create_app(isolated_env)
    c = app.test_client()
    c.post("/setup", data={"server_name": "ReloadBox", "username": "admin", "password": "pw", "confirm_password": "pw"})

    runner = app.extensions["bluefalcon"]["runner"]
    t_idle = c.get("/api/terminal")
    assert t_idle.status_code == 200
    assert t_idle.headers.get("Connection") != "close"

    runner._needs_reload = True
    t_rel = c.get("/api/terminal")
    assert t_rel.status_code == 200
    assert t_rel.get_json()["needs_reload"] is True
    assert t_rel.headers.get("Connection") == "close"

    inst_sh = (Path(__file__).resolve().parents[1] / "install.sh").read_text(encoding="utf-8")
    assert "--graceful-timeout 5" in inst_sh

    base_html = (Path(__file__).resolve().parents[1] / "app" / "templates" / "base.html").read_text(encoding="utf-8")
    assert "AbortController" in base_html
    assert "else if (!data.running && data.needs_reload)" in base_html
    # window.bfUninstallTool must be declared BEFORE window.bfCancelTerminalTask (never nested inside its finally block)
    assert base_html.index("window.bfUninstallTool = async function") < base_html.index("window.bfCancelTerminalTask = async function")







