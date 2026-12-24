"""Unit & end-to-end Panel Core integration tests for BlueFalcon OpenVPN Server."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

PANEL_REPO = Path(__file__).resolve().parent.parent
REPO_ROOT = PANEL_REPO / "engines" / "openvpn"
if str(PANEL_REPO) not in sys.path:
    sys.path.insert(0, str(PANEL_REPO))

from engines.openvpn.core.db import (  # noqa: E402
    add_client,
    add_client_traffic,
    delete_client,
    get_client,
    get_settings,
    list_clients,
    reset_client_traffic,
    toggle_client_status,
    update_client_limits,
    update_settings,
)
from engines.openvpn.core.expiry import enforce_expiries  # noqa: E402
from engines.openvpn.core.service import collect_client_traffic, parse_status_log  # noqa: E402


def test_isolated_db_and_expiry_and_status_parser(tmp_path: Path):
    db_path = tmp_path / "openvpn.db"
    users_db = tmp_path / "users.db"

    st = update_settings(db_path, protocol="udp", port=1194, is_installed=1)
    assert st["protocol"] == "udp"
    assert st["port"] == 1194
    assert st["is_installed"] == 1

    c1 = add_client("Alice", "secret1", exp_days=30, db_path=db_path, users_db_path=users_db)
    assert c1["system_name"] == "Alice"
    assert "Alice:secret1:" in users_db.read_text(encoding="utf-8")

    # Generated .ovpn template & server setup use shared bui-client cert + embedded <auth-user-pass> + username-as-common-name
    client_ops_src = (REPO_ROOT / "core" / "client_ops.sh").read_text(encoding="utf-8")
    assert 'shared_cn="bui-client"' in client_ops_src
    assert "<auth-user-pass>" in client_ops_src
    setup_src = (REPO_ROOT / "core" / "setup_server.sh").read_text(encoding="utf-8")
    assert "auth-user-pass-verify /etc/openvpn/server/auth/verify.sh via-file" in setup_src
    assert "username-as-common-name" in setup_src
    assert "build-client-full bui-client nopass" in setup_src

    # Toggle pause & resume
    assert toggle_client_status("Alice", db_path=db_path, users_db_path=users_db) == "paused"
    assert ":paused:0\n" in users_db.read_text(encoding="utf-8")
    assert toggle_client_status("Alice", db_path=db_path, users_db_path=users_db) == "active"

    # Traffic accumulation + live status.log v2 parsing
    add_client_traffic("Alice", rx_bytes=1000, tx_bytes=2000, db_path=db_path)
    status_log = tmp_path / "status.log"
    status_log.write_text(
        "HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since\n"
        "CLIENT_LIST,Alice,1.2.3.4:5555,10.8.0.2,fd42::2,500,1500,2026-12-15\n",
        encoding="utf-8",
    )
    parsed = parse_status_log(status_log)
    assert parsed["Alice"] == {"rx": 500, "tx": 1500}

    traffic = collect_client_traffic(db_path=db_path, status_log=status_log)
    assert traffic["Alice"]["online"] is True
    assert traffic["Alice"]["down"] == 3500  # 2000 persisted TX + 1500 live TX
    assert traffic["Alice"]["up"] == 1500    # 1000 persisted RX + 500 live RX

    # Expiry & data-limit enforcement pauses expired/over-quota users (3X-UI style)
    c2 = add_client("ExpiredUser", "pw2", exp_days=0, data_limit_gb=0, db_path=db_path, users_db_path=users_db)
    c3 = add_client("QuotaUser", "pw3", exp_days=0, data_limit_gb=1, db_path=db_path, users_db_path=users_db)
    import sqlite3
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE clients SET exp_ts = 100 WHERE system_name = ?", (c2["system_name"],))
    conn.execute("UPDATE clients SET rx = ? WHERE system_name = ?", (2 * 1024**3, c3["system_name"]))
    conn.commit()
    conn.close()

    paused = enforce_expiries(db_path=db_path, users_db_path=users_db, status_log=tmp_path / "empty.log", revoke_certs=False)
    assert set(paused) == {"ExpiredUser", "QuotaUser"}
    assert get_client("ExpiredUser", db_path)["status"] == "paused"
    assert get_client("ExpiredUser", db_path)["pause_reason"] == "expired"
    assert get_client("QuotaUser", db_path)["status"] == "paused"
    assert get_client("QuotaUser", db_path)["pause_reason"] == "quota"

    # Update limits & reset traffic clear pause_reason cleanly
    assert reset_client_traffic("QuotaUser", cur_live_rx=100, cur_live_tx=200, db_path=db_path) is True
    q_after = get_client("QuotaUser", db_path)
    assert q_after["rx"] == 0 and q_after["tx"] == 0 and q_after["pause_reason"] == ""
    upd = update_client_limits("ExpiredUser", data_limit_gb=50, exp_days=30, db_path=db_path, users_db_path=users_db)
    assert upd["data_limit_bytes"] == 50 * 1024**3
    assert upd["pause_reason"] == ""

    assert delete_client("Alice", db_path=db_path, users_db_path=users_db) is True


def test_manifest_is_valid():
    manifest = json.loads(
        (REPO_ROOT / "panel_plugin" / "manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["id"] == "openvpn"
    assert manifest["url_prefix"] == "/openvpn"
    assert manifest["shortcut"] == "bf-ovpn"


@pytest.mark.skipif(
    not (PANEL_REPO / "app" / "__init__.py").is_file(),
    reason="Sibling Panel repo not present",
)
def test_openvpn_plugin_mounts_cleanly_in_panel_core(tmp_path: Path):
    if str(PANEL_REPO) not in sys.path:
        sys.path.insert(0, str(PANEL_REPO))

    from app import create_app

    modules_root = tmp_path / "modules"
    mod_dir = modules_root / "openvpn"
    shutil.copytree(REPO_ROOT / "panel_plugin", mod_dir / "panel_plugin")
    shutil.copytree(REPO_ROOT / "core", mod_dir / "core")
    shutil.copy2(PANEL_REPO / "VERSION", mod_dir / "VERSION")

    ovpn_db = tmp_path / "ovpn_data" / "openvpn.db"
    users_db = tmp_path / "ovpn_data" / "users.db"
    status_log = tmp_path / "ovpn_data" / "status.log"
    configs_dir = tmp_path / "ovpn_configs"
    configs_dir.mkdir()

    panel_app = create_app(
        {
            "BF_DATA_DIR": tmp_path / "panel_data",
            "BF_MODULES_ROOT": modules_root,
            "BF_BIN_DIR": tmp_path / "bin",
            "BF_CATALOG_FETCH_ENABLED": False,
            "BF_OVPN_DB_PATH": ovpn_db,
            "BF_OVPN_USERS_DB": users_db,
            "BF_OVPN_STATUS_LOG": status_log,
            "BF_OVPN_CONFIGS_DIR": configs_dir,
            "TESTING": True,
        }
    )

    bf_ext = panel_app.extensions["bluefalcon"]
    assert [p.id for p in bf_ext["loaded_plugins"]] == ["openvpn"]
    assert bf_ext["failed_plugins"] == []

    client = panel_app.test_client()
    assert client.get("/openvpn/api/traffic").status_code == 401

    client.post(
        "/setup",
        data={"username": "admin", "password": "password123", "confirm_password": "password123"},
    )

    # Dedicated /openvpn/ full-page renders 200 OK with General | Advanced capsule tabs, zero Overview duplication & no Danger Zone
    page = client.get("/openvpn/", follow_redirects=False)
    assert page.status_code == 200
    assert b"OpenVPN Overview" not in page.data
    assert b'id="ovpn-tab-general"' in page.data
    assert b'id="ovpn-tab-advanced"' in page.data
    assert b'id="ovpn-pane-advanced"' in page.data
    assert b'id="ovpn-adv-btn"' not in page.data
    assert b"bf-adv-link" not in page.data
    assert b"Danger Zone" not in page.data

    # Invalid install input rejected
    assert client.post("/openvpn/api/install", json={"protocol": "icmp", "port": 1194}).status_code == 400
    assert client.post("/openvpn/api/install", json={"protocol": "udp", "port": 99999}).status_code == 400
    assert client.post("/openvpn/api/install", json={"protocol": "udp", "port": 1194, "dns": "not-an-ip"}).status_code == 400

    # Cross-tool UDP port conflict with WireGuard returns HTTP 409
    import sqlite3
    wg_db = modules_root / "wireguard" / "data" / "wireguard.db"
    wg_db.parent.mkdir(parents=True, exist_ok=True)
    wconn = sqlite3.connect(str(wg_db))
    wconn.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY, port INTEGER, is_installed INTEGER)")
    wconn.execute("INSERT INTO settings (id, port, is_installed) VALUES (1, 51820, 1)")
    wconn.commit()
    wconn.close()
    conflict_res = client.post("/openvpn/api/install", json={"protocol": "udp", "port": 51820, "dns": "1.1.1.1"})
    assert conflict_res.status_code == 409
    assert "WireGuard" in conflict_res.get_json()["error"]

    # Simulate installed engine -> add user via legacy POST, toggle pause, limits, QR & delete via API
    update_settings(ovpn_db, protocol="udp", port=1194, is_installed=1)
    assert client.get("/openvpn/", follow_redirects=False).status_code == 200

    add_res = client.post(
        "/openvpn/",
        data={"new_user": "Bob", "new_pass": "bobpass", "exp_days": "7"},
        follow_redirects=False,
    )
    assert add_res.status_code == 302
    assert "/openvpn/" in add_res.headers["Location"]

    tog = client.post("/openvpn/api/toggle/Bob")
    assert tog.status_code == 200
    assert tog.get_json()["status"] == "paused"

    lim_res = client.post("/openvpn/api/clients/Bob/limits", json={"data_limit_gb": 25, "exp_days": 14})
    assert lim_res.status_code == 200
    assert lim_res.get_json()["user"]["data_limit_bytes"] == 25 * 1024**3
    rst_res = client.post("/openvpn/api/clients/Bob/reset-traffic")
    assert rst_res.status_code == 200

    # QR info generates a tokenized download URL + public read-only status page
    (configs_dir / "Bob.ovpn").write_bytes(b"client\ndev tun\n")
    qr_res = client.get("/openvpn/api/qr-info/Bob")
    assert qr_res.status_code == 200
    qr_payload = qr_res.get_json()
    qr_url = qr_payload["url"]
    assert "/openvpn/status/" in qr_payload["status_url"]
    token_path = qr_url.split("/openvpn/qr-dl/")[1]
    anon_client = panel_app.test_client()
    dl_res = anon_client.get(f"/openvpn/qr-dl/{token_path}")
    assert dl_res.status_code == 200
    assert dl_res.data == b"client\ndev tun\n"
    st_res = anon_client.get(f"/openvpn/status/{token_path}")
    assert st_res.status_code == 200
    assert b"Bob" in st_res.data
    assert b"Download Config File" in st_res.data
    assert anon_client.get("/openvpn/status/invalid-token").status_code == 404
    assert anon_client.get("/openvpn/qr-dl/invalid-token").status_code == 404

    rev = client.post("/openvpn/api/revoke/Bob")
    assert rev.status_code == 200
    assert rev.get_json()["ok"] is True
    assert get_settings(ovpn_db)["is_installed"] == 1

    # Bulk create creates multiple sequentially numbered users
    bulk = client.post(
        "/openvpn/api/clients/bulk",
        json={"prefix": "Team", "password": "secret", "count": 3, "exp_days": 30},
    )
    assert bulk.status_code == 200
    bdata = bulk.get_json()
    assert bdata["ok"] is True and bdata["created"] == ["Team01", "Team02", "Team03"]


def test_share_server_downloads_and_rejects_bad_tokens(tmp_path: Path):
    import threading
    import urllib.error
    import urllib.request

    from engines.openvpn.core.share_server import create_share_server

    db_path = tmp_path / "openvpn.db"
    users_db = tmp_path / "users.db"
    cfg_dir = tmp_path / "configs"
    cfg_dir.mkdir()
    add_client("User1", "1234", db_path=db_path, users_db_path=users_db)
    (cfg_dir / "User1.ovpn").write_bytes(b"client\ndev tun\n")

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
            assert resp.read() == b"client\ndev tun\n"
            assert "TestNode - User1.ovpn" in resp.headers.get("Content-Disposition", "")

        bad_url = f"http://127.0.0.1:{httpd.server_address[1]}/badtoken/User1.ovpn"
        with pytest.raises(urllib.error.HTTPError) as exc:
            opener.open(bad_url, timeout=3)
        assert exc.value.code == 404
    finally:
        httpd.shutdown()
        httpd.server_close()
