"""Unit and BlueFalcon Web Panel integration tests for BlueFalcon Xray Server."""

from __future__ import annotations

import json
import os
import sqlite3
import sys
from pathlib import Path

import pytest

PANEL_REPO = Path(__file__).resolve().parent.parent
XRAY_REPO = PANEL_REPO / "engines" / "xray"

if str(PANEL_REPO) not in sys.path:
    sys.path.insert(0, str(PANEL_REPO))

from engines.xray.core.geoip import country_code_to_flag, detect_vps_location, format_inbound_remark
from engines.xray.core.ports import check_port_conflict, pick_random_free_tcp_port, pick_random_free_udp_port
from engines.xray.core.provision import (
    build_reality_inbound_payload,
    build_unified_client_payload,
    read_xui_api_token,
    select_best_reality_candidate,
)
from engines.xray.core.sni_probe import (
    FALLBACK_SNI,
    SANAEI_SNI_CANDIDATES,
    SNI_CATALOG,
    build_scan_pool_for_country,
    pick_best_sni,
    select_top_diverse_snis,
    sni_short_name,
)
from engines.xray.core.xui_db import (
    apply_domain_ssl_settings,
    apply_remark_model_inbound_only,
    get_active_ports,
    get_service_state,
    list_inbounds,
    read_xui_settings,
)


def _create_mock_xui_db(db_path: Path, port: int = 2053, base_path: str = "/bluefalcon/") -> Path:
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT)")
    conn.execute(
        """
        CREATE TABLE inbounds (
            id INTEGER PRIMARY KEY,
            remark TEXT,
            protocol TEXT,
            port INTEGER,
            enable INTEGER,
            up INTEGER,
            down INTEGER,
            settings TEXT,
            stream_settings TEXT
        )
        """
    )
    conn.execute("INSERT INTO settings (key, value) VALUES ('webPort', ?)", (str(port),))
    conn.execute("INSERT INTO settings (key, value) VALUES ('webBasePath', ?)", (base_path,))
    conn.execute("INSERT INTO settings (key, value) VALUES ('remarkModel', '-ieo')")
    conn.execute(
        """
        INSERT INTO inbounds (remark, protocol, port, enable, up, down, settings, stream_settings)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "Reality",
            "vless",
            443,
            1,
            1024,
            2048,
            json.dumps({"clients": [{"email": "User1"}, {"email": "User2"}]}),
            json.dumps({"network": "tcp", "security": "reality"}),
        ),
    )
    conn.execute(
        """
        INSERT INTO inbounds (remark, protocol, port, enable, up, down, settings, stream_settings)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "Hysteria2",
            "hysteria",
            45123,
            1,
            512,
            512,
            json.dumps({"version": 2, "clients": [{"email": "User1_hy2"}]}),
            json.dumps({"network": "hysteria", "security": "tls"}),
        ),
    )
    conn.commit()
    conn.close()
    return db_path


def test_xui_db_inspector_and_remark_model(tmp_path: Path):
    db = _create_mock_xui_db(tmp_path / "x-ui.db")
    meta = tmp_path / "meta.json"
    meta.write_text(json.dumps({"public_ip": "1.2.3.4", "username": "admin"}), encoding="utf-8")

    st = read_xui_settings(db)
    assert st["is_installed"] is True
    assert st["port"] == 2053
    assert st["web_base_path"] == "/bluefalcon/"

    inbounds = list_inbounds(db)
    assert len(inbounds) == 2
    assert inbounds[0]["remark"] == "Reality"
    assert inbounds[0]["client_count"] == 2
    assert inbounds[1]["remark"] == "Hysteria2"

    ports = get_active_ports(db)
    assert ports["tcp"] == [443, 2053]
    assert ports["udp"] == [45123]

    # Sets 3X-UI v3 `remarkTemplate` = '{{INBOUND}}' and preserves legacy `-i` if remarkModel existed
    assert apply_remark_model_inbound_only(db) == "{{INBOUND}}"
    assert read_xui_settings(db)["remark_template"] == "{{INBOUND}}"

    # Domain SSL applies to both Panel (web*) and Subscription Server (sub*)
    assert apply_domain_ssl_settings("vpn.example.com", "/root/cert/fullchain.pem", "/root/cert/privkey.pem", db_path=db, meta_path=meta) is True
    st_ssl = read_xui_settings(db)
    assert st_ssl["web_domain"] == "vpn.example.com"
    assert st_ssl["cert_file"] == "/root/cert/fullchain.pem"
    conn = sqlite3.connect(str(db))
    sub_dom = conn.execute("SELECT value FROM settings WHERE key='subDomain'").fetchone()
    conn.close()
    assert sub_dom and sub_dom[0] == "vpn.example.com"

    # Also verify 3X-UI v3 `client_inbounds` join table count takes precedence
    conn = sqlite3.connect(str(db))
    conn.execute("CREATE TABLE client_inbounds (client_id INTEGER, inbound_id INTEGER)")
    for cid in range(1, 6):
        conn.execute("INSERT INTO client_inbounds (client_id, inbound_id) VALUES (?, 1)", (cid,))
        conn.execute("INSERT INTO client_inbounds (client_id, inbound_id) VALUES (?, 2)", (cid,))
    conn.commit()
    conn.close()
    v3_inbounds = list_inbounds(db)
    assert v3_inbounds[0]["client_count"] == 5
    assert v3_inbounds[1]["client_count"] == 5

    svc = get_service_state(db_path=db, meta_path=meta)
    assert svc["access_url"] == "http://1.2.3.4:2053/bluefalcon/"
    assert svc["inbound_count"] == 2
    assert svc["client_count"] == 10

    # Verify pinned tested upstream 3X-UI release in core/setup_xui.sh
    setup_sh = (XRAY_REPO / "core" / "setup_xui.sh").read_text(encoding="utf-8")
    assert 'TESTED_XUI_VERSION="v3.12.0"' in setup_sh


def test_ports_conflict_detection(tmp_path: Path):
    xui_db = _create_mock_xui_db(tmp_path / "x-ui.db", port=2053)
    panel_db_dir = tmp_path / "panel" / "data"
    panel_db_dir.mkdir(parents=True)
    conn = sqlite3.connect(str(panel_db_dir / "panel.db"))
    conn.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute("INSERT INTO settings (key, value) VALUES ('panel_port', '2020')")
    conn.commit()
    conn.close()

    wg_db_dir = tmp_path / "wireguard" / "data"
    wg_db_dir.mkdir(parents=True)
    conn = sqlite3.connect(str(wg_db_dir / "wireguard.db"))
    conn.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY, port INTEGER, is_installed INTEGER)")
    conn.execute("INSERT INTO settings (id, port, is_installed) VALUES (1, 51820, 1)")
    conn.commit()
    conn.close()

    assert "BlueFalcon Web Panel" in (check_port_conflict("tcp", 2020, modules_root=tmp_path, xui_db=xui_db) or "")
    assert "3X-UI Panel" in (check_port_conflict("tcp", 2053, modules_root=tmp_path, xui_db=xui_db) or "")
    assert check_port_conflict("tcp", 2053, modules_root=tmp_path, xui_db=xui_db, ignore_current_port=2053) is None
    assert "WireGuard" in (check_port_conflict("udp", 51820, modules_root=tmp_path, xui_db=xui_db) or "")
    assert "Hysteria2" in (check_port_conflict("udp", 45123, modules_root=tmp_path, xui_db=xui_db) or "")

    r_udp = pick_random_free_udp_port(modules_root=tmp_path, xui_db=xui_db)
    r_tcp = pick_random_free_tcp_port(modules_root=tmp_path, xui_db=xui_db)
    assert 10000 <= r_udp <= 60000
    assert 10000 <= r_tcp <= 60000


def test_sni_probe_offline_mode(monkeypatch):
    assert len(SNI_CATALOG) == 57
    assert len(SANAEI_SNI_CANDIDATES) == 57
    assert FALLBACK_SNI in SANAEI_SNI_CANDIDATES
    assert sni_short_name("dl.google.com:443") == "Google"
    assert sni_short_name("www.amazon.com:443") == "Amazon"
    assert sni_short_name("aws.amazon.com:443") == "AWS"
    assert sni_short_name("www.microsoft.com:443") == "Microsoft"
    assert sni_short_name("www.amd.com:443") == "AMD"
    assert sni_short_name("www.yahoo.com:443") == "Yahoo"
    assert sni_short_name("www.bmw.com:443") == "BMW"
    assert sni_short_name("www.finnair.com:443") == "Finnair"

    # Country-prioritized scan pool includes regional SNIs first + diverse Global giants
    de_pool = build_scan_pool_for_country("DE", max_targets=20)
    assert len(de_pool) == 20
    assert "www.bmw.com:443" in de_pool[:6]
    assert "www.hetzner.com:443" in de_pool[:6]

    # GeoIP flag + city formatting (Option A: `Flag City - Brand`)
    assert country_code_to_flag("LV") == "\U0001f1f1\U0001f1fb"
    assert country_code_to_flag("DE") == "\U0001f1e9\U0001f1ea"
    assert country_code_to_flag("FI") == "\U0001f1eb\U0001f1ee"
    monkeypatch.setenv("BF_XRAY_GEOIP_OVERRIDE", "LV|Riga|Latvia")
    geo = detect_vps_location()
    assert geo["flag"] == "\U0001f1f1\U0001f1fb"
    assert geo["city"] == "Riga"
    assert format_inbound_remark("Google", geo) == "\U0001f1f1\U0001f1fb Riga - Google"
    assert format_inbound_remark("Amazon", None) == "Amazon"

    monkeypatch.setenv("BF_XRAY_DISABLE_PROBE", "1")
    best, results = pick_best_sni()
    assert best in SANAEI_SNI_CANDIDATES
    assert results[0]["feasible"] is True

    # Diversity selection picks 5 distinct providers (not both www.amazon.com & aws.amazon.com before other providers)
    top5 = select_top_diverse_snis(results, count=5, prefer_pq_cert_bytes=True)
    assert len(top5) == 5
    short_names = [sni_short_name(r["target"]) for r in top5]
    assert len(set(short_names)) == 5


def test_read_xui_api_token(tmp_path: Path):
    env_file = tmp_path / "install-result.env"
    env_file.write_text(
        'XUI_USERNAME="admin"\nXUI_API_TOKEN="tok_abc123XYZ987654321"\n',
        encoding="utf-8",
    )
    assert read_xui_api_token(env_file) == "tok_abc123XYZ987654321"


def test_inbound_payload_builders():
    keys = {
        "private_key": "priv_key_demo",
        "public_key": "pub_key_demo",
        "mldsa65_seed": "seed_demo",
        "mldsa65_verify": "verify_demo",
        "short_id": "a1b2c3d4",
        "spider_x": "/abcd1234",
    }
    r_payload = build_reality_inbound_payload(
        port=443,
        sni_target="dl.google.com:443",
        keys=keys,
        enable_mldsa65=True,
    )
    assert r_payload["remark"] == "Google"
    assert r_payload["protocol"] == "vless"
    assert r_payload["port"] == 443
    r_settings = json.loads(r_payload["settings"])
    assert r_settings["clients"] == []
    r_stream = json.loads(r_payload["streamSettings"])
    assert r_stream["security"] == "reality"
    assert r_stream["realitySettings"]["dest"] == "dl.google.com:443"
    assert r_stream["realitySettings"]["mldsa65Seed"] == "seed_demo"

    # Small-cert SNI (e.g. Cloudflare < 3500 B) disables ML-DSA-65 cleanly so Xray never errors
    cf_payload = build_reality_inbound_payload(
        port=24443,
        sni_target="www.cloudflare.com:443",
        keys=keys,
        enable_mldsa65=False,
    )
    assert cf_payload["remark"] == "Cloudflare"
    cf_stream = json.loads(cf_payload["streamSettings"])
    assert "mldsa65Seed" not in cf_stream["realitySettings"]

    # Unified client attaches ONE user to all 5 Reality inbounds with int64 tgId=0
    uc = build_unified_client_payload("User1", [1, 2, 3, 4, 5], traffic_gb=100, exp_days=30)
    assert uc["inboundIds"] == [1, 2, 3, 4, 5]
    assert uc["client"]["email"] == "User1"
    assert uc["client"]["flow"] == "xtls-rprx-vision"
    assert uc["client"]["tgId"] == 0
    assert isinstance(uc["client"]["tgId"], int)
    assert uc["client"]["totalGB"] == 100 * 1024**3
    assert uc["client"]["expiryTime"] > 0
    assert len(uc["client"]["password"]) == 16

    # SNI selection skips <3500 B cert (Cloudflare) when ML-DSA-65 is preferred and picks lowest-latency PQ-ready candidate
    best_t, snames = select_best_reality_candidate(
        [
            {"target": "www.cloudflare.com:443", "host": "www.cloudflare.com", "feasible": True, "curveID": "X25519MLKEM768", "certChainBytes": 2529, "latencyMs": 20, "serverNames": ["www.cloudflare.com"]},
            {"target": "dl.google.com:443", "host": "dl.google.com", "feasible": True, "curveID": "X25519MLKEM768", "certChainBytes": 4859, "latencyMs": 69, "serverNames": ["dl.google.com"]},
            {"target": "www.amazon.com:443", "host": "www.amazon.com", "feasible": True, "curveID": "X25519MLKEM768", "certChainBytes": 4351, "latencyMs": 116, "serverNames": ["www.amazon.com"]},
        ],
        require_mldsa65=True,
    )
    assert best_t == "dl.google.com:443"
    assert "dl.google.com" in snames
    tester_html = (XRAY_REPO / "tools" / "sni-tester.html").read_text(encoding="utf-8")
    assert "57 Verified SNIs" in tester_html
    assert "rounds-sel" in tester_html


def test_manifest_and_panel_mount(tmp_path: Path, monkeypatch):
    manifest = json.loads((XRAY_REPO / "panel_plugin" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["id"] == "xray"
    assert manifest["url_prefix"] == "/xray"
    assert manifest["icon"] == "globe"

    if not PANEL_REPO.is_dir():
        pytest.skip("Sibling Panel repo not found.")

    monkeypatch.setenv("BF_XRAY_DISABLE_PROBE", "1")
    sys.path.insert(0, str(PANEL_REPO))
    from app import create_app

    # Create mock panel_plugin mount directory pointing to XRAY_REPO
    modules_dir = tmp_path / "modules"
    xray_mod = modules_dir / "xray"
    xray_mod.mkdir(parents=True)
    # Symlink / junction or copy panel_plugin + core into modules_dir/xray is avoided on Windows;
    # instead point plugin discovery directly via a junction-free approach: test with XRAY_REPO's parent?
    # Better: copy manifest+routes+templates+core into tmp_path/modules/xray or create symlink
    import shutil

    shutil.copytree(XRAY_REPO / "panel_plugin", xray_mod / "panel_plugin")
    shutil.copytree(XRAY_REPO / "core", xray_mod / "core")

    xui_db = _create_mock_xui_db(tmp_path / "x-ui.db", port=2053)
    meta = tmp_path / "meta.json"
    meta.write_text(json.dumps({"public_ip": "1.2.3.4", "username": "admin"}), encoding="utf-8")

    # Seed panel.db with panel_port=2020 to test 409 port conflict
    panel_data = modules_dir / "panel" / "data"
    panel_data.mkdir(parents=True)
    p_conn = sqlite3.connect(str(panel_data / "panel.db"))
    p_conn.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)")
    p_conn.execute("INSERT INTO settings (key, value) VALUES ('panel_port', '2020')")
    p_conn.commit()
    p_conn.close()

    app = create_app(
        {
            "TESTING": True,
            "BF_DATA_DIR": tmp_path / "panel_data",
            "BF_MODULES_ROOT": modules_dir,
            "BF_BIN_DIR": tmp_path / "bin",
            "BF_CATALOG_FETCH_ENABLED": False,
            "BF_XUI_DB_PATH": xui_db,
            "BF_XRAY_META_PATH": meta,
        }
    )

    client = app.test_client()
    assert client.get("/xray/api/status").status_code == 401

    resp = client.post(
        "/setup",
        data={"username": "admin", "password": "a", "confirm_password": "a"},
    )
    assert resp.status_code in (200, 302)

    page = client.get("/xray/")
    assert page.status_code == 200
    assert b"3X-UI" in page.data
    assert b"Open 3X-UI Panel" in page.data
    assert b"xray-settings-panel" not in page.data
    assert b"xray-preset-panel" not in page.data

    st_resp = client.get("/xray/api/status")
    assert st_resp.status_code == 200
    assert st_resp.get_json()["port"] == 2053
    assert st_resp.get_json()["inbound_count"] == 2

    # Port conflict against BlueFalcon Web Panel port 2020 returns 409
    bad_port = client.post("/xray/api/action", json={"action": "install", "port": 2020, "base_path": "bluefalcon"})
    assert bad_port.status_code == 409
    assert "BlueFalcon Web Panel" in bad_port.get_json()["error"]


def test_smart_reality_ports_and_snis_parsers():
    from engines.xray.core.provision import _parse_custom_snis, parse_reality_ports

    assert parse_reality_ports("443") == [443]
    assert parse_reality_ports("443, 8443 2053; 443 | 9000\n99999 abc") == [443, 8443, 2053, 9000]
    assert parse_reality_ports("auto") == []
    assert parse_reality_ports("") == []

    assert _parse_custom_snis("https://www.google.com/search, yahoo.com  cloudflare.com:8443;WWW.GOOGLE.COM") == [
        "www.google.com:443",
        "yahoo.com:443",
        "cloudflare.com:8443",
    ]
    assert _parse_custom_snis("auto") == []
