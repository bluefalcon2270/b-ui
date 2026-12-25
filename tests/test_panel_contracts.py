"""Whole-panel contract tests preventing cross-tool regressions across routes, scripts, and Fleet modals."""

from __future__ import annotations

import base64
import pathlib
import re
import time
from pathlib import Path

from app import create_app
from app.db import create_or_update_admin

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_authed_client(tmp_path: Path):
    mroot = tmp_path / "engines"
    mroot.mkdir(parents=True, exist_ok=True)
    app = create_app(
        {
            "TESTING": True,
            "BF_DB_PATH": str(tmp_path / "panel.db"),
            "BF_DEPLOY_LOG": str(tmp_path / "deploy.log"),
            "BF_MODULES_ROOT": str(mroot),
            "BF_BIN_DIR": str(tmp_path / "bin"),
            "BF_CATALOG_FETCH_ENABLED": False,
        }
    )
    create_or_update_admin(tmp_path / "panel.db", "admin", "secret123")
    client = app.test_client()
    r = client.post("/login", data={"username": "admin", "password": "secret123"})
    assert r.status_code in (200, 302)
    return app, client, mroot


def _wait_terminal_idle(client, timeout: float = 10.0) -> dict:
    deadline = time.time() + timeout
    last = {}
    while time.time() < deadline:
        res = client.get("/api/terminal")
        assert res.status_code == 200
        last = res.get_json()
        if not last.get("running"):
            return last
        time.sleep(0.05)
    raise AssertionError(f"Terminal task did not finish within {timeout}s: {last}")


def test_all_template_fetch_urls_and_methods_match_routes():
    """Every internal fetch() URL and HTTP method in every template must match a real Flask route."""
    routes: list[tuple[str, set[str], str]] = []
    for py in list((REPO_ROOT / "app").rglob("*.py")) + list((REPO_ROOT / "engines").glob("*/panel_plugin/routes.py")):
        txt = py.read_text(encoding="utf-8", errors="replace")
        is_plugin = "engines" in py.parts
        eng = py.parts[py.parts.index("engines") + 1] if is_plugin else ""
        bp_prefix = f"/{eng}" if is_plugin else ("/api" if py.name == "api.py" else "")
        for m in re.finditer(r'@\w+\.route\(\s*["\']([^"\']+)["\'](?:\s*,\s*methods=\[([^\]]+)\])?', txt):
            path = m.group(1)
            meths = set(re.findall(r'["\']([A-Z]+)["\']', m.group(2) or '"GET"'))
            if is_plugin:
                full = bp_prefix + ("" if path == "/" else path)
            elif py.name == "api.py":
                full = "/api" + path if not path.startswith("/api") else path
            else:
                full = path
            routes.append((full, meths, str(py.relative_to(REPO_ROOT))))

    failures: list[str] = []
    templates = sorted(
        list((REPO_ROOT / "app" / "templates").rglob("*.html"))
        + list((REPO_ROOT / "engines").glob("*/panel_plugin/templates/**/*.html"))
    )
    assert templates, "Expected templates to scan"

    for html in templates:
        txt = html.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r'fetch\(\s*([`"\'])([^`"\']+)\1(\s*,\s*\{[\s\S]{0,600}?\})?', txt):
            url = m.group(2)
            opts = m.group(3) or ""
            mm = re.search(r'method\s*:\s*["\']([A-Z]+)["\']', opts)
            method = mm.group(1) if mm else "GET"
            clean_url = re.sub(r"\$\{[^}]+\}", "<var>", url.split("?")[0])
            if clean_url.startswith("http") or clean_url.startswith("<var>") or not clean_url.startswith("/"):
                continue
            matched = []
            for rpath, rmeths, _ in routes:
                rpat = "^" + re.sub(r"<[^>]+>", "[^/]+", rpath) + "$"
                if re.match(rpat, clean_url.replace("<var>", "123")):
                    matched.append((rpath, rmeths))
            line_no = txt[: m.start()].count("\n") + 1
            rel = str(html.relative_to(REPO_ROOT))
            if not matched:
                failures.append(f"NO_ROUTE: {method} {clean_url} @ {rel}:{line_no}")
            elif not any(method in rm for _, rm in matched) and not re.search(r"method\s*:", opts):
                failures.append(
                    f"METHOD_MISMATCH: {method} {clean_url} @ {rel}:{line_no} (routes: {matched})"
                )

    assert not failures, "Template fetch() contract violations:\n" + "\n".join(failures)


def test_all_python_shell_script_references_exist():
    """Every .sh script filename referenced in Python under app/ or engines/ must exist in the repo."""
    existing_sh = {p.name for p in REPO_ROOT.rglob("*.sh") if ".venv" not in p.parts}
    # Remote/runtime scripts created dynamically at install time on Linux (not tracked in repo)
    runtime_generated = {"verify.sh", "disconnect.sh", "warp.sh", "b-ui.sh"}
    missing: list[str] = []

    for py in list((REPO_ROOT / "app").rglob("*.py")) + list((REPO_ROOT / "engines").rglob("*.py")):
        if ".venv" in py.parts or "__pycache__" in py.parts:
            continue
        txt = py.read_text(encoding="utf-8", errors="replace")
        for line_no, ln in enumerate(txt.splitlines(), 1):
            for m in re.finditer(r'["\']([a-zA-Z0-9_./-]+\.sh)["\']', ln):
                sh_name = pathlib.Path(m.group(1)).name
                if sh_name not in existing_sh and sh_name not in runtime_generated:
                    missing.append(f"{py.relative_to(REPO_ROOT)}:{line_no} -> {m.group(1)}")

    assert not missing, "Missing .sh script references:\n" + "\n".join(missing)


def test_amneziawg_stealth_randomizer_all_modes_and_store_install(tmp_path):
    """POST /api/tools/amneziawg/stealth-random must return spec-valid values for awg31, awg20, awg15."""
    from app.routes.api import _validate_store_install_config
    from engines.amneziawg.core import stealth as stealth_mod

    _, client, mroot = _make_authed_client(tmp_path)

    for mode in ("awg31", "awg20", "awg15"):
        res = client.post(
            "/api/tools/amneziawg/stealth-random",
            json={"field": "all", "stealth_mode": mode, "current": {}},
        )
        assert res.status_code == 200, f"{mode}: {res.data!r}"
        data = res.get_json()
        assert data["ok"] is True
        vals = data["values"]
        cleaned, err = stealth_mod.validate_stealth_params(vals, mode)
        assert err is None and cleaned is not None, f"{mode} invalid: {err}"
        if mode == "awg31":
            raw_key = base64.b64decode(cleaned["header_protection_key"], validate=True)
            assert len(raw_key) == 32

        # Store single-server install validation must accept both blank auto-stealth and randomized stealth
        env_auto, err_auto, code_auto = _validate_store_install_config(
            "amneziawg",
            {"port": "51821", "dns": "1.1.1.1", "dns2": "1.0.0.1", "stealth_mode": mode, "jc": "5", "s1": "24"},
            modules_root=mroot,
            panel_port=2020,
        )
        assert err_auto is None and code_auto == 200 and env_auto is not None

        env_cust, err_cust, code_cust = _validate_store_install_config(
            "amneziawg",
            {"port": "51821", "dns": "1.1.1.1", "dns2": "1.0.0.1", "stealth_mode": mode, **vals},
            modules_root=mroot,
            panel_port=2020,
        )
        assert err_cust is None and code_cust == 200 and env_cust is not None
        assert "BF_AWG_STEALTH_JSON" in env_cust


def test_all_fleet_tools_fresh_install_edit_service_uninstall_lifecycle(tmp_path):
    """End-to-end fresh install -> status -> service -> uninstall for all 5 Fleet tools."""
    _, client, mroot = _make_authed_client(tmp_path)

    # 1. AmneziaWG: uninstalled status has blank stealth fields; fresh AWG 3.1 install succeeds cleanly
    st0 = client.get("/api/fleet/amneziawg").get_json()
    assert st0["ok"] is True
    main_awg0 = st0["servers"][0]
    assert main_awg0["installed"] is False
    assert main_awg0["jc"] == "" and main_awg0["h1"] == "" and main_awg0["header_protection_key"] == ""

    # Even if a client sends legacy partial defaults (jc/s1 without h1..h4/hpk), AWG 3.1 auto-generates cleanly
    r = client.post(
        "/api/fleet/amneziawg/apply",
        json={
            "stream": True,
            "targets": [
                {
                    "server_id": 0,
                    "stealth_mode": "awg31",
                    "port": 51821,
                    "dns": "1.1.1.1",
                    "dns2": "1.0.0.1",
                    "i1_mode": "off",
                    "i1_sni": "www.microsoft.com",
                    "jc": "5",
                    "s1": "24",
                }
            ],
        },
    )
    assert r.status_code == 200 and r.get_json()["streamed"] is True
    term = _wait_terminal_idle(client)
    assert term["exit_code"] == 0, term["log"]
    assert term["fleet_servers"][0]["status"] == "ok"

    st1 = client.get("/api/fleet/amneziawg").get_json()["servers"][0]
    assert st1["installed"] is True
    assert st1["stealth_mode"] == "awg31"
    assert len(base64.b64decode(st1["header_protection_key"], validate=True)) == 32
    assert "-" in st1["h1"]

    # 2. OpenVPN, WireGuard, WARP: fresh install -> service -> uninstall
    tool_payloads = {
        "openvpn": {
            "apply": {"server_id": 0, "protocol": "udp", "port": 1194, "dns": "1.1.1.1", "dns2": "1.0.0.1", "conn_limit": "unlimited", "cipher": "AES-256-GCM", "mssfix": 1240, "ipv6": "1", "client_to_client": "0"},
            "svc": "restart",
        },
        "wireguard": {
            "apply": {"server_id": 0, "port": 51820, "dns": "1.1.1.1", "dns2": "1.0.0.1"},
            "svc": "restart",
        },
        "warp": {
            "apply": {"server_id": 0, "target": "3", "license": ""},
            "svc": "stop",
        },
        "amneziawg": {
            "apply": None,
            "svc": "restart",
        },
    }

    for tool, spec in tool_payloads.items():
        if spec["apply"] is not None:
            ra = client.post(f"/api/fleet/{tool}/apply", json={"stream": True, "targets": [spec["apply"]]})
            assert ra.status_code == 200 and ra.get_json()["streamed"] is True
            t_res = _wait_terminal_idle(client)
            assert t_res["exit_code"] == 0, f"{tool} apply failed: {t_res['log']}"
            assert (mroot / tool / "data" / ".installed").is_file()

        rs = client.post(f"/api/fleet/{tool}/service", json={"server_ids": [0], "action": spec["svc"]})
        assert rs.status_code == 200 and rs.get_json()["ok"] is True

        ru = client.post(f"/api/fleet/{tool}/uninstall", json={"server_ids": [0], "stream": True})
        assert ru.status_code == 200 and ru.get_json()["streamed"] is True
        t_un = _wait_terminal_idle(client)
        assert t_un["exit_code"] == 0, f"{tool} uninstall failed: {t_un['log']}"
        assert not (mroot / tool / "data" / ".installed").is_file()

    # 3. Essentials fleet streamed action
    re_act = client.post("/api/fleet/essentials/action", json={"server_ids": [0], "action": "enable_bbr", "stream": True})
    assert re_act.status_code == 200 and re_act.get_json()["streamed"] is True
    t_ess = _wait_terminal_idle(client)
    assert t_ess["exit_code"] == 0


def test_failed_install_does_not_leave_installed_marker(tmp_path):
    """Validation/apply errors must never leave a stale .installed marker behind."""
    from app.routes.cluster_api import (
        apply_local_amneziawg_config,
        apply_local_openvpn_config,
        apply_local_warp_config,
        apply_local_wireguard_config,
    )

    mroot = tmp_path / "engines"
    cfg = {"TESTING": True}

    assert apply_local_openvpn_config({"port": "99999"}, mroot, cfg)["ok"] is False
    assert not (mroot / "openvpn" / "data" / ".installed").is_file()

    assert apply_local_wireguard_config({"port": "0"}, mroot, cfg)["ok"] is False
    assert not (mroot / "wireguard" / "data" / ".installed").is_file()

    assert apply_local_amneziawg_config({"port": "51821", "stealth_mode": "awg31", "h1": "bad"}, mroot, cfg)["ok"] is False
    assert not (mroot / "amneziawg" / "data" / ".installed").is_file()

    assert apply_local_warp_config({"target": "9"}, mroot, cfg)["ok"] is False
    assert not (mroot / "warp" / "data" / ".installed").is_file()


def test_fleet_log_prefixes_strip_emoji_flags(tmp_path):
    """Multi-server terminal prefixes and tab names must strip leading regional-indicator flag emojis."""
    app, client, _ = _make_authed_client(tmp_path)
    runner = app.extensions["bluefalcon"]["runner"]

    def _worker(log_fn, status_fn, _cancel):
        log_fn(1, "hello from riga\n")
        status_fn(1, "ok")
        return 0

    ok, _ = runner.start_fleet_task(
        "Test Clean Names",
        [{"id": 1, "name": "\U0001f1f1\U0001f1fb Riga 01", "country_code": "lv"}],
        _worker,
    )
    assert ok is True
    term = _wait_terminal_idle(client)
    assert term["fleet_servers"][0]["name"] == "Riga 01"
    assert "[Riga 01]" in term["log"]
    assert "\U0001f1f1\U0001f1fb" not in term["log"]


def test_favicon_returns_svg_without_404(tmp_path):
    """GET /favicon.ico must return the BlueFalcon SVG emblem (HTTP 200)."""
    _, client, _ = _make_authed_client(tmp_path)
    res = client.get("/favicon.ico")
    assert res.status_code == 200
    assert "image/svg+xml" in res.content_type
    assert b"<svg" in res.data


def test_subserver_added_before_xray_auto_links_and_cluster_xray_bulk(tmp_path):
    """Sub-servers paired before Xray install must auto-link into xray.db, and cluster Xray bulk must work."""
    from app.cluster import create_server, sync_all_subservers_to_xray
    from engines.xray.core import db as xdb_mod

    app, client, mroot = _make_authed_client(tmp_path)
    db_path = tmp_path / "panel.db"

    # 1. Add Sub-Server BEFORE Xray is installed
    srv = create_server(
        db_path,
        {
            "name": "\U0001f1f1\U0001f1fb Riga 01",
            "host": "46.8.230.173",
            "panel_port": 2020,
            "cluster_token": "tok_riga_test",
            "server_type": "subserver",
            "country": "Latvia",
            "country_code": "LV",
            "city": "Riga",
            "region": "Europe",
        },
    )
    assert srv["xray_node_id"] is None

    # 2. Now initialize Xray DB later -> sync_all_subservers_to_xray must auto-link Riga 01
    xdb_path = mroot / "xray" / "data" / "xray.db"
    xdb_path.parent.mkdir(parents=True, exist_ok=True)
    xdb_mod.init_db(xdb_path)
    sync_all_subservers_to_xray(db_path, app.config)
    nodes = xdb_mod.list_nodes(xdb_path)
    assert len(nodes) == 1
    assert nodes[0]["host"] == "46.8.230.173"
    assert nodes[0]["api_token"].startswith("bfsub:")

    # 3. Verify cluster Xray bulk create & delete endpoints work on Sub-Server directly
    rb = client.post(
        "/api/cluster/xray/inbounds/bulk",
        json={"count": 1, "ports": "8443", "targets": ["www.microsoft.com"], "transport": "raw", "security": "reality"},
    )
    assert rb.status_code == 200, rb.data
    jb = rb.get_json()
    assert jb["ok"] is True and jb["count"] == 1
    inb_id = jb["created"][0]["id"]
    rd = client.delete(f"/api/cluster/xray/inbounds/{inb_id}")
    assert rd.status_code == 200 and rd.get_json()["ok"] is True


def test_streamed_server_update_and_cluster_update_endpoints(tmp_path):
    """POST /api/servers/update and /api/cluster/update must stream cleanly into the bottom terminal."""
    _, client, _ = _make_authed_client(tmp_path)

    # 1. Direct Sub-Server async cluster update endpoint + job poll
    rc = client.post("/api/cluster/update", json={"async": True})
    assert rc.status_code == 200, rc.data
    jid = rc.get_json()["job_id"]
    deadline = time.time() + 5.0
    final_job = None
    while time.time() < deadline:
        pr = client.get(f"/api/cluster/jobs/{jid}?offset=0").get_json()
        if pr.get("done"):
            final_job = pr
            break
        time.sleep(0.05)
    assert final_job is not None and final_job["result"]["ok"] is True

    # 2. Main Servers tab streamed update endpoint (id=0)
    ru = client.post("/api/servers/update", json={"server_ids": [0]})
    assert ru.status_code == 200 and ru.get_json()["streamed"] is True
    term = _wait_terminal_idle(client)
    assert term["exit_code"] == 0, term["log"]
    assert term["fleet_servers"][0]["status"] == "ok"


def test_essentials_debian_ubuntu_packages_cleanup_timezone_and_reboot(tmp_path):
    """Essentials must support the new Debian/Ubuntu packages, sys_clean, set_timezone, and reboot_server."""
    _, client, _ = _make_authed_client(tmp_path)

    st = client.get("/api/fleet/essentials/status?ids=0").get_json()
    assert st["ok"] is True
    pkg_ids = {p["id"] for p in st["servers"][0]["packages"]}
    for expected in ("btop", "mtr-tiny", "iperf3", "vnstat", "jq", "ncdu"):
        assert expected in pkg_ids

    r_pkg = client.post(
        "/api/fleet/essentials/action",
        json={"server_ids": [0], "action": "install_selected", "packages": ["sys_update", "btop", "jq", "sys_clean"], "stream": True},
    )
    assert r_pkg.status_code == 200 and r_pkg.get_json()["streamed"] is True
    assert _wait_terminal_idle(client)["exit_code"] == 0

    r_tz = client.post(
        "/api/fleet/essentials/action",
        json={"server_ids": [0], "action": "set_timezone", "timezone": "Europe/Berlin", "stream": True},
    )
    assert r_tz.status_code == 200 and r_tz.get_json()["streamed"] is True
    assert _wait_terminal_idle(client)["exit_code"] == 0

    st2 = client.get("/api/fleet/essentials/status?ids=0").get_json()
    assert st2["servers"][0]["hardening"]["timezone"] == "Europe/Berlin"

    r_rb = client.post(
        "/api/fleet/essentials/action",
        json={"server_ids": [0], "action": "reboot_server", "stream": True},
    )
    assert r_rb.status_code == 200 and r_rb.get_json()["streamed"] is True
    assert _wait_terminal_idle(client)["exit_code"] == 0
