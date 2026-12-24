"""Unit and BlueFalcon Web Panel integration tests for BlueFalcon AmneziaWG Server."""

from __future__ import annotations

import json
import shutil
import sqlite3
import sys
import time
from pathlib import Path

import pytest

PANEL_REPO = Path(__file__).resolve().parent.parent
AWG_REPO = PANEL_REPO / "engines" / "amneziawg"

if str(PANEL_REPO) not in sys.path:
    sys.path.insert(0, str(PANEL_REPO))

from engines.amneziawg.core.db import (
    add_peer,
    delete_peer,
    get_peer,
    get_settings,
    init_db,
    list_peers,
    next_default_username,
    regenerate_stealth_in_db,
    reset_peer_traffic,
    toggle_peer_status,
    update_i1_in_db,
    update_peer_limits,
)
from engines.amneziawg.core.expiry import enforce_expiries
from engines.amneziawg.core.ports import check_udp_port_conflict, pick_random_free_udp_port
from engines.amneziawg.core.service import parse_awg_dump
from engines.amneziawg.core.share_server import start_share_server
from engines.amneziawg.core.stealth import (
    build_i1_value,
    client_keepalive_value,
    generate_stealth_params,
    render_interface_stealth_lines,
)


def test_stealth_parameter_generation_all_three_modes_and_i1():
    # AWG 3.1 (Max Stealth)
    p31 = generate_stealth_params("awg31")
    assert p31["stealth_mode"] == "awg31"
    assert p31["s1"] == p31["s2"] == p31["s3"] == p31["s4"] >= 12
    assert "-" in p31["h1"] and "-" in p31["h4"]
    assert len(p31["header_protection_key"]) == 44
    assert p31["random_trailers"] == "on"
    assert p31["disable_cookies"] == "on"
    lines31 = render_interface_stealth_lines(p31, is_client=False)
    assert any(ln.startswith("HeaderProtectionKey = ") for ln in lines31)
    assert "RandomTrailers = on" in lines31
    assert "DisableCookies = on" in lines31
    assert client_keepalive_value(p31) == "22-30"

    # AWG 2.0 (Strong Stealth)
    p20 = generate_stealth_params("awg20")
    assert p20["stealth_mode"] == "awg20"
    assert p20["s1"] != p20["s2"] and p20["s1"] + 56 != p20["s2"]
    assert p20["s3"] > 0 and p20["s4"] > 0
    assert "-" in p20["h1"]
    assert p20["header_protection_key"] == ""
    lines20 = render_interface_stealth_lines(p20, is_client=False)
    assert not any(ln.startswith("HeaderProtectionKey") for ln in lines20)
    assert client_keepalive_value(p20) == "25"

    # AWG 1.5 (Universal)
    p15 = generate_stealth_params("awg15")
    assert p15["stealth_mode"] == "awg15"
    assert p15["s3"] == 0 and p15["s4"] == 0
    assert "-" not in p15["h1"] and p15["h1"].isdigit()
    assert len({p15["h1"], p15["h2"], p15["h3"], p15["h4"]}) == 4

    # Optional I1 CPS decoys: off, stun, quic+sni
    assert build_i1_value("off") == ""
    assert build_i1_value("stun") == "<b 0x000100002112a442><r 12>"
    quic_i1 = build_i1_value("quic", "www.microsoft.com")
    assert quic_i1.startswith("<b 0x") and quic_i1.endswith(">")
    # RFC 9001 QUIC Initial packet should be ~450-600 bytes (> 900 hex chars)
    assert len(quic_i1) > 850


def test_isolated_db_allocation_dump_parser_and_expiry(tmp_path: Path):
    db = tmp_path / "amneziawg.db"
    init_db(db)
    st = get_settings(db)
    assert st["stealth_mode"] == "awg31"
    assert st["i1_mode"] == "off"
    assert st["h1"] != ""
    assert next_default_username(db) == "user01"

    p1 = add_peer("User1", pub_key="PUBKEY_A", exp_days=30, db_path=db)
    p2 = add_peer("User2", pub_key="PUBKEY_B", exp_days=0, db_path=db)
    assert p1["ip_v4"] == "10.99.0.2"
    assert p1["ip_v6"] == "fd99:bf:99::2"
    assert p2["ip_v4"] == "10.99.0.3"
    assert next_default_username(db) == "user03"

    # Update I1 without touching server stealth params
    old_h1 = get_settings(db)["h1"]
    st_i1 = update_i1_in_db("quic", "dl.google.com", db_path=db)
    assert st_i1["i1_mode"] == "quic"
    assert st_i1["i1_sni"] == "dl.google.com"
    assert st_i1["i1_value"].startswith("<b 0x")
    assert st_i1["h1"] == old_h1

    # Switch to AWG 1.5 regenerates fixed H1..H4
    st15 = regenerate_stealth_in_db("awg15", db_path=db)
    assert st15["stealth_mode"] == "awg15"
    assert "-" not in st15["h1"]

    # Pause & resume
    assert toggle_peer_status("User1", db_path=db) == "paused"
    assert toggle_peer_status("User1", db_path=db) == "active"

    # Expiry & quota enforcement
    expired = enforce_expiries(db_path=db, now_ts=int(time.time()) + 31 * 86400, apply_awg=False, live_dump={})
    assert expired == ["User1"]
    assert get_peer("User1", db)["pause_reason"] == "expired"
    p3 = add_peer("User3", pub_key="PUBKEY_C", exp_days=0, data_limit_gb=1, db_path=db)
    q_paused = enforce_expiries(db_path=db, apply_awg=False, live_dump={"PUBKEY_C": {"rx": 2 * 1024**3, "tx": 0}})
    assert q_paused == [p3["system_name"]]
    assert get_peer(p3["system_name"], db)["pause_reason"] == "quota"
    assert reset_peer_traffic(p3["system_name"], cur_live_rx=2 * 1024**3, cur_live_tx=0, db_path=db) is True
    assert get_peer(p3["system_name"], db)["pause_reason"] == ""
    upd = update_peer_limits("User1", data_limit_gb=50, exp_days=30, db_path=db)
    assert upd["data_limit_bytes"] == 50 * 1024**3 and upd["pause_reason"] == ""

    # Dump parser
    dump = "PRIV\tPUB\t44321\toff\nPUBKEY_A\tPSK\t1.2.3.4:555\t10.99.0.2/32\t1700000000\t1234\t5678\t25\n"
    parsed = parse_awg_dump(dump)
    assert parsed["PUBKEY_A"]["rx"] == 1234
    assert parsed["PUBKEY_A"]["tx"] == 5678

    assert delete_peer("User2", db_path=db) is True
    assert len(list_peers(db)) == 2


def test_ports_conflict_detection_and_random_picker(tmp_path: Path):
    wg_dir = tmp_path / "wireguard" / "data"
    wg_dir.mkdir(parents=True)
    c = sqlite3.connect(str(wg_dir / "wireguard.db"))
    c.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY, port INTEGER, is_installed INTEGER)")
    c.execute("INSERT INTO settings VALUES (1, 51820, 1)")
    c.commit()
    c.close()

    ovpn_dir = tmp_path / "openvpn" / "data"
    ovpn_dir.mkdir(parents=True)
    c2 = sqlite3.connect(str(ovpn_dir / "openvpn.db"))
    c2.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY, protocol TEXT, port INTEGER, is_installed INTEGER)")
    c2.execute("INSERT INTO settings VALUES (1, 'udp', 1194, 1)")
    c2.commit()
    c2.close()

    xui_db = tmp_path / "x-ui.db"
    c3 = sqlite3.connect(str(xui_db))
    c3.execute("CREATE TABLE inbounds (id INTEGER PRIMARY KEY, remark TEXT, port INTEGER, enable INTEGER)")
    c3.execute("INSERT INTO inbounds VALUES (1, 'Hysteria2', 44444, 1)")
    c3.commit()
    c3.close()

    assert "WireGuard" in (check_udp_port_conflict(51820, modules_root=tmp_path, xui_db=xui_db) or "")
    assert "OpenVPN" in (check_udp_port_conflict(1194, modules_root=tmp_path, xui_db=xui_db) or "")
    assert "Hysteria2" in (check_udp_port_conflict(44444, modules_root=tmp_path, xui_db=xui_db) or "")
    assert check_udp_port_conflict(51820, modules_root=tmp_path, ignore_current_port=51820, xui_db=xui_db) is None

    rport = pick_random_free_udp_port(modules_root=tmp_path, xui_db=xui_db)
    assert 10000 <= rport <= 60000
    assert not (51820 <= rport <= 51830)


def test_share_server_downloads_and_rejects_bad_tokens(tmp_path: Path):
    import urllib.error
    import urllib.request

    cfg = tmp_path / "User1.conf"
    cfg.write_text("[Interface]\nJc = 5\n", encoding="utf-8")
    srv, port, routes = start_share_server({"User1": cfg}, port=0)
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{routes['User1']}", timeout=3) as resp:
            assert resp.status == 200
            assert b"Jc = 5" in resp.read()
            assert 'filename="awg-user1.conf"' in resp.headers.get("Content-Disposition", "")

        import re
        from engines.amneziawg.core.service import build_safe_conf_filename

        for srv_name, usr in (
            ("riga-2", "User1"),
            ("BlueFalcon VPS (EU)", "My Long User Name 12345"),
            ("helsinki-1", "User1"),
        ):
            fn = build_safe_conf_filename(srv_name, usr, tag="awg")
            assert fn.endswith(".conf")
            stem = fn[:-5]
            assert 1 <= len(stem) <= 15
            assert re.fullmatch(r"[a-z0-9_-]+", stem)
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/badtoken/User1.conf", timeout=3)
        assert exc.value.code == 404
    finally:
        srv.shutdown()
        srv.server_close()


def test_manifest_and_panel_mount(tmp_path: Path):
    manifest = json.loads((AWG_REPO / "panel_plugin" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["id"] == "amneziawg"
    assert manifest["url_prefix"] == "/amneziawg"
    assert manifest["icon"] == "lock"

    if not PANEL_REPO.is_dir():
        pytest.skip("Sibling Panel repo not found.")

    sys.path.insert(0, str(PANEL_REPO))
    from app import create_app

    modules_dir = tmp_path / "modules"
    awg_mod = modules_dir / "amneziawg"
    awg_mod.mkdir(parents=True)
    shutil.copytree(AWG_REPO / "panel_plugin", awg_mod / "panel_plugin")
    shutil.copytree(AWG_REPO / "core", awg_mod / "core")

    # Seed WireGuard on 51820 to test 409 UDP port conflict
    wg_data = modules_dir / "wireguard" / "data"
    wg_data.mkdir(parents=True)
    wc = sqlite3.connect(str(wg_data / "wireguard.db"))
    wc.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY, port INTEGER, is_installed INTEGER)")
    wc.execute("INSERT INTO settings VALUES (1, 51820, 1)")
    wc.commit()
    wc.close()

    app = create_app(
        {
            "TESTING": True,
            "BF_DATA_DIR": tmp_path / "panel_data",
            "BF_MODULES_ROOT": modules_dir,
            "BF_BIN_DIR": tmp_path / "bin",
            "BF_CATALOG_FETCH_ENABLED": False,
            "BF_AWG_DB_PATH": tmp_path / "amneziawg.db",
            "BF_AWG_CONFIGS_DIR": tmp_path / "configs",
        }
    )

    client = app.test_client()
    assert client.get("/amneziawg/").status_code == 302
    assert client.post("/setup", data={"username": "admin", "password": "a", "confirm_password": "a"}).status_code in (200, 302)

    # Dedicated /amneziawg/ full-page renders 200 OK with General | Advanced capsule tabs, zero Overview duplication & no Danger Zone
    page = client.get("/amneziawg/", follow_redirects=False)
    assert page.status_code == 200
    assert b"AmneziaWG Overview" not in page.data
    assert b'id="awg-tab-general"' in page.data
    assert b'id="awg-tab-advanced"' in page.data
    assert b'id="awg-pane-advanced"' in page.data
    assert b'id="awg-adv-btn"' not in page.data
    assert b"bf-adv-link" not in page.data
    assert b"Danger Zone" not in page.data

    # Port conflict against WireGuard 51820 returns 409
    bad = client.post(
        "/amneziawg/api/install",
        json={"port": 51820, "dns": "1.1.1.1", "dns2": "1.0.0.1", "stealth_mode": "awg31"},
    )
    assert bad.status_code == 409
    assert "WireGuard" in bad.get_json()["error"]

    # I1 update works cleanly without server restart
    i1_res = client.post("/amneziawg/api/i1", json={"i1_mode": "quic", "i1_sni": "www.microsoft.com"})
    assert i1_res.status_code == 200
    assert i1_res.get_json()["i1_mode"] == "quic"

    # Bulk peer creation creates multiple sequentially numbered peers with data_limit_gb
    bulk = client.post("/amneziawg/api/peers/bulk", json={"prefix": "Team", "count": 3, "exp_days": 30, "data_limit_gb": 10})
    assert bulk.status_code == 200
    bdata = bulk.get_json()
    assert bdata["ok"] is True and bdata["created"] == ["Team01", "Team02", "Team03"]
    lim = client.post("/amneziawg/api/peers/Team01/limits", json={"data_limit_gb": 40, "exp_days": 15})
    assert lim.status_code == 200 and lim.get_json()["user"]["data_limit_bytes"] == 40 * 1024**3
    rst = client.post("/amneziawg/api/peers/Team01/reset-traffic")
    assert rst.status_code == 200

    # Public read-only status page & search/filter UI
    cfg_dir = tmp_path / "configs"
    cfg_dir.mkdir(exist_ok=True)
    (cfg_dir / "Team01.conf").write_text("[Interface]\nPrivateKey = y\n", encoding="utf-8")
    qinfo = client.get("/amneziawg/api/qr-dl-info/Team01").get_json()
    assert qinfo["ok"] is True and "/amneziawg/status/" in qinfo["status_url"]
    tok = qinfo["status_url"].split("/amneziawg/status/")[1]
    anon = app.test_client()
    st = anon.get(f"/amneziawg/status/{tok}")
    assert st.status_code == 200 and b"Team01" in st.data
    assert anon.get("/amneziawg/status/bad-tok").status_code == 404


def test_truncated_pub_key_auto_heal_and_traffic_match(tmp_path: Path):
    import sqlite3
    import time

    from engines.amneziawg.core.db import add_peer, get_peer, init_db
    from engines.amneziawg.core.service import collect_peer_traffic

    db_path = tmp_path / "data" / "amneziawg.db"
    trunc_key = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/abcde"  # 43 chars (missing '=')
    full_key = trunc_key + "="
    add_peer("Blue1", pub_key=trunc_key, db_path=db_path)

    # Simulate legacy DB row stored without trailing '='
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE peers SET pub_key = ? WHERE system_name = 'Blue1'", (trunc_key,))
    conn.commit()
    conn.close()

    # init_db() auto-heals the 43-char base64 key back to 44 chars with '='
    init_db(db_path)
    healed = get_peer("Blue1", db_path=db_path)
    assert healed is not None and healed["pub_key"] == full_key

    # Live dump with full 44-char key now matches status + traffic cleanly
    traffic = collect_peer_traffic(
        db_path=db_path,
        live_dump={full_key: {"handshake": int(time.time()), "rx": 2048, "tx": 8192}},
    )
    assert traffic["Blue1"]["online"] is True
    assert traffic["Blue1"]["down"] == 8192
    assert traffic["Blue1"]["up"] == 2048
    assert traffic["Blue1"]["total"] == 10240
