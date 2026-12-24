"""Unit & full 4-plugin side-by-side Panel Core integration tests for BlueFalcon WireGuard Server."""

from __future__ import annotations

import json
import shutil
import sqlite3
import sys
import time
from pathlib import Path

import pytest

PANEL_REPO = Path(__file__).resolve().parent.parent
REPO_ROOT = PANEL_REPO / "engines" / "wireguard"
if str(PANEL_REPO) not in sys.path:
    sys.path.insert(0, str(PANEL_REPO))

from engines.wireguard.core.db import (  # noqa: E402
    add_peer,
    delete_peer,
    get_peer,
    list_peers,
    reset_peer_traffic,
    set_peer_pub_key,
    toggle_peer_status,
    update_peer_limits,
    update_settings,
)
from engines.wireguard.core.expiry import enforce_expiries  # noqa: E402
from engines.wireguard.core.service import collect_peer_traffic, parse_wg_dump  # noqa: E402


def test_isolated_db_ip_allocation_dump_parser_and_expiry(tmp_path: Path):
    db_path = tmp_path / "wireguard.db"

    st = update_settings(db_path, port=51820, is_installed=1)
    assert st["port"] == 51820
    assert st["is_installed"] == 1

    p1 = add_peer("phone1", pub_key="PUBKEY_A", exp_days=30, db_path=db_path)
    p2 = add_peer("laptop1", pub_key="PUBKEY_B", exp_days=0, db_path=db_path)
    assert p1["ip_v4"] == "10.7.0.2"
    assert p1["ip_v6"] == "fd42:42:42:43::2"
    assert p2["ip_v4"] == "10.7.0.3"
    assert p2["ip_v6"] == "fd42:42:42:43::3"

    # Toggle pause & resume
    assert toggle_peer_status("phone1", db_path=db_path) == "paused"
    assert toggle_peer_status("phone1", db_path=db_path) == "active"

    # Parse `wg show wg0 dump` with active handshake
    now_hs = int(time.time()) - 10
    dump_text = (
        "SRV_PRIV\tSRV_PUB\t51820\toff\n"
        f"PUBKEY_A\tPSK_A\t1.2.3.4:4444\t10.7.0.2/32\t{now_hs}\t1200\t3400\t25\n"
    )
    parsed = parse_wg_dump(dump_text)
    assert parsed["PUBKEY_A"] == {"handshake": now_hs, "rx": 1200, "tx": 3400}

    traffic = collect_peer_traffic(db_path=db_path, live_dump=parsed)
    assert traffic["phone1"]["online"] is True
    assert traffic["phone1"]["down"] == 3400
    assert traffic["phone1"]["up"] == 1200
    assert traffic["laptop1"]["online"] is False

    # Expiry & data-limit enforcement pauses expired/over-quota users (3X-UI style)
    set_peer_pub_key("laptop1", "PUBKEY_B2", db_path=db_path)
    p3 = add_peer("tablet1", pub_key="PUBKEY_C", exp_days=0, data_limit_gb=1, db_path=db_path)
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE peers SET exp_ts = 100 WHERE system_name = 'laptop1'")
    conn.execute("UPDATE peers SET rx = ? WHERE system_name = ?", (2 * 1024**3, p3["system_name"]))
    conn.commit()
    conn.close()

    paused = enforce_expiries(db_path=db_path, apply_wg=False, live_dump={})
    assert set(paused) == {"laptop1", "tablet1"}
    assert get_peer("laptop1", db_path)["status"] == "paused"
    assert get_peer("laptop1", db_path)["pause_reason"] == "expired"
    assert get_peer("tablet1", db_path)["status"] == "paused"
    assert get_peer("tablet1", db_path)["pause_reason"] == "quota"

    assert reset_peer_traffic("tablet1", cur_live_rx=50, cur_live_tx=60, db_path=db_path) is True
    assert get_peer("tablet1", db_path)["pause_reason"] == ""
    upd = update_peer_limits("laptop1", data_limit_gb=100, exp_days=30, db_path=db_path)
    assert upd["data_limit_bytes"] == 100 * 1024**3 and upd["pause_reason"] == ""
    assert delete_peer("phone1", db_path=db_path) is True


def test_manifest_is_valid():
    manifest = json.loads(
        (REPO_ROOT / "panel_plugin" / "manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["id"] == "wireguard"
    assert manifest["url_prefix"] == "/wireguard"
    assert manifest["shortcut"] == "bf-wg"


@pytest.mark.skipif(
    not (PANEL_REPO / "app" / "__init__.py").is_file(),
    reason="Sibling Panel repo not present",
)
def test_all_four_ecosystem_plugins_mount_together_without_collision(
    tmp_path: Path, monkeypatch
):
    """Proves Essentials, WARP, OpenVPN, WireGuard, and Xray all load side-by-side cleanly."""
    monkeypatch.setenv("BF_WARP_DISABLE_TRACE", "1")
    monkeypatch.setenv("BF_XRAY_DISABLE_PROBE", "1")
    if str(PANEL_REPO) not in sys.path:
        sys.path.insert(0, str(PANEL_REPO))

    from app import create_app

    modules_root = tmp_path / "modules"
    sibling_repos = {
        "essentials": PANEL_REPO / "engines" / "essentials",
        "warp": PANEL_REPO / "engines" / "warp",
        "openvpn": PANEL_REPO / "engines" / "openvpn",
        "wireguard": REPO_ROOT,
        "amneziawg": PANEL_REPO / "engines" / "amneziawg",
    }
    expected_ids = []
    for mod_id, src in sibling_repos.items():
        if (src / "panel_plugin" / "manifest.json").is_file():
            dst = modules_root / mod_id
            shutil.copytree(src / "panel_plugin", dst / "panel_plugin")
            if (src / "core").is_dir():
                shutil.copytree(src / "core", dst / "core")
            shutil.copy2(PANEL_REPO / "VERSION", dst / "VERSION")
            expected_ids.append(mod_id)

    wg_db = tmp_path / "wg_data" / "wireguard.db"
    ovpn_db = tmp_path / "ovpn_data" / "openvpn.db"

    panel_app = create_app(
        {
            "BF_DATA_DIR": tmp_path / "panel_data",
            "BF_MODULES_ROOT": modules_root,
            "BF_BIN_DIR": tmp_path / "bin",
            "BF_CATALOG_FETCH_ENABLED": False,
            "BF_WG_DB_PATH": wg_db,
            "BF_OVPN_DB_PATH": ovpn_db,
            "TESTING": True,
        }
    )

    bf_ext = panel_app.extensions["bluefalcon"]
    assert [p.id for p in bf_ext["loaded_plugins"]] == expected_ids
    assert bf_ext["failed_plugins"] == []

    client = panel_app.test_client()
    assert client.get("/wireguard/api/traffic").status_code == 401

    client.post(
        "/setup",
        data={"username": "admin", "password": "password123", "confirm_password": "password123"},
    )

    # Dashboard sidebar shows all built-in tool tabs directly (no Tools Management)
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    for label in (b"Essentials", b"WARP", b"Telegram Bot", b"OpenVPN", b"WireGuard", b"AmneziaWG", b"Xray", b"Users"):
        assert label in dash.data
    assert b"Tools Management" not in dash.data

    # All installed tools render dedicated full-page 200 OK tabs with clean per-tab Uninstall (in Advanced tab) and zero redundant Overview
    for prefix in ("/essentials/", "/warp/", "/openvpn/", "/wireguard/", "/amneziawg/"):
        r = client.get(prefix, follow_redirects=False)
        assert r.status_code == 200
        assert b"Danger Zone" not in r.data
        assert b"WireGuard Overview" not in r.data
        if prefix == "/essentials/":
            assert b'id="ess-chk-all"' in r.data
            assert b'aria-label="Selection actions"' not in r.data
            r_adv = client.get("/essentials/?tab=advanced", follow_redirects=False)
            assert r_adv.status_code == 200
            assert b"bfUninstallTool(" in r_adv.data
        else:
            assert b"bfUninstallTool(" in r.data

    # Legacy /store redirects cleanly to /dashboard
    store_pg = client.get("/store", follow_redirects=False)
    assert store_pg.status_code == 302
    assert "/dashboard" in store_pg.headers["Location"]

    # WireGuard install validation, UDP conflict guard, & user CRUD
    assert client.post("/wireguard/api/install", json={"port": 99999}).status_code == 400
    assert client.post("/wireguard/api/install", json={"port": 51820, "dns": "bad-ip"}).status_code == 400

    # Cross-tool UDP port conflict with OpenVPN returns HTTP 409
    ovpn_mod_db = modules_root / "openvpn" / "data" / "openvpn.db"
    ovpn_mod_db.parent.mkdir(parents=True, exist_ok=True)
    oconn = sqlite3.connect(str(ovpn_mod_db))
    oconn.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY, protocol TEXT, port INTEGER, is_installed INTEGER)")
    oconn.execute("INSERT INTO settings (id, protocol, port, is_installed) VALUES (1, 'udp', 1194, 1)")
    oconn.commit()
    oconn.close()
    conflict_res = client.post("/wireguard/api/install", json={"port": 1194, "dns": "1.1.1.1"})
    assert conflict_res.status_code == 409
    assert "OpenVPN" in conflict_res.get_json()["error"]

    update_settings(wg_db, port=51820, is_installed=1)
    assert client.get("/wireguard/", follow_redirects=False).status_code == 200

    add_res = client.post(
        "/wireguard/api/peers", json={"name": "pixel9", "exp_days": 14, "data_limit_gb": 20}
    )
    assert add_res.status_code == 200
    assert add_res.get_json()["peer"]["ip_v4"] == "10.7.0.2"
    assert add_res.get_json()["peer"]["data_limit_bytes"] == 20 * 1024**3

    lim = client.post("/wireguard/api/peers/pixel9/limits", json={"data_limit_gb": 50, "exp_days": 30})
    assert lim.status_code == 200 and lim.get_json()["user"]["data_limit_bytes"] == 50 * 1024**3
    rst = client.post("/wireguard/api/peers/pixel9/reset-traffic")
    assert rst.status_code == 200

    tog = client.post("/wireguard/api/toggle/pixel9")
    assert tog.status_code == 200
    assert tog.get_json()["status"] == "paused"

    # Public read-only user status page
    wg_cfgs = modules_root / "wireguard" / "configs"
    wg_cfgs.mkdir(parents=True, exist_ok=True)
    (wg_cfgs / "pixel9.conf").write_text("[Interface]\nPrivateKey = x\n", encoding="utf-8")
    qinfo = client.get("/wireguard/api/qr-dl-info/pixel9").get_json()
    assert qinfo["ok"] is True and "/wireguard/status/" in qinfo["status_url"]
    tok = qinfo["status_url"].split("/wireguard/status/")[1]
    anon = panel_app.test_client()
    st = anon.get(f"/wireguard/status/{tok}")
    assert st.status_code == 200 and b"pixel9" in st.data
    assert anon.get("/wireguard/status/bad-tok").status_code == 404

    rev = client.post("/wireguard/api/revoke/pixel9")
    assert rev.status_code == 200
    assert rev.get_json()["ok"] is True

    # Bulk peer creation creates multiple sequentially numbered peers
    bulk = client.post(
        "/wireguard/api/peers/bulk",
        json={"prefix": "Team", "count": 3, "exp_days": 30},
    )
    assert bulk.status_code == 200
    bdata = bulk.get_json()
    assert bdata["ok"] is True and bdata["created"] == ["Team01", "Team02", "Team03"]


def test_wg_share_server_downloads_and_rejects_bad_tokens(tmp_path: Path):
    import threading
    import urllib.error
    import urllib.request

    from engines.wireguard.core.share_server import create_share_server

    db_path = tmp_path / "wireguard.db"
    cfg_dir = tmp_path / "configs"
    cfg_dir.mkdir()
    add_peer("User1", pub_key="PUB1", db_path=db_path)
    (cfg_dir / "User1.conf").write_bytes(b"[Interface]\nMTU = 1280\n")

    httpd, items = create_share_server(
        configs_dir=cfg_dir,
        host_ip="127.0.0.1",
        server_name="TestNode",
        db_path=db_path,
        bind_host="127.0.0.1",
        bind_port=0,
    )
    assert len(items) == 1
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        with opener.open(items[0]["url"], timeout=3) as resp:
            assert resp.status == 200
            assert resp.read() == b"[Interface]\nMTU = 1280\n"
            assert 'filename="testnode-user1.conf"' in resp.headers.get("Content-Disposition", "")

        from engines.wireguard.core.service import build_safe_conf_filename
        import re

        for srv, usr in (
            ("riga-2", "User1"),
            ("BlueFalcon VPS (EU)", "My Long User Name 12345"),
            ("helsinki-1", "User1"),
        ):
            fn = build_safe_conf_filename(srv, usr)
            assert fn.endswith(".conf")
            stem = fn[:-5]
            assert 1 <= len(stem) <= 15
            assert re.fullmatch(r"[a-z0-9_-]+", stem)

        bad_url = f"http://127.0.0.1:{httpd.server_address[1]}/badtoken/User1.conf"
        with pytest.raises(urllib.error.HTTPError) as exc:
            opener.open(bad_url, timeout=3)
        assert exc.value.code == 404
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_wg_truncated_pub_key_auto_heal_and_traffic_match(tmp_path: Path):
    import sqlite3
    import time

    from engines.wireguard.core.db import get_peer, init_db
    from engines.wireguard.core.service import collect_peer_traffic

    db_path = tmp_path / "data" / "wireguard.db"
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

    traffic = collect_peer_traffic(
        db_path=db_path,
        live_dump={full_key: {"handshake": int(time.time()), "rx": 1024, "tx": 4096}},
    )
    assert traffic["Blue1"]["online"] is True
    assert traffic["Blue1"]["down"] == 4096
    assert traffic["Blue1"]["up"] == 1024
    assert traffic["Blue1"]["total"] == 5120
