"""Unit & end-to-end Panel Core integration tests for BlueFalcon Native Xray (VLESS + REALITY) Engine."""

from __future__ import annotations

import base64
import json
import shutil
import sys
from pathlib import Path

import pytest

PANEL_REPO = Path(__file__).resolve().parent.parent
REPO_ROOT = PANEL_REPO / "engines" / "xray"
if str(PANEL_REPO) not in sys.path:
    sys.path.insert(0, str(PANEL_REPO))

from engines.xray.core.config_gen import build_subscription_payload, build_vless_uri, build_xray_config  # noqa: E402
from engines.xray.core.db import (  # noqa: E402
    add_peer,
    add_peer_traffic_deltas,
    create_inbound,
    delete_inbound,
    delete_peer,
    get_peer,
    get_peer_by_sub_token,
    get_settings,
    init_db,
    list_inbounds,
    next_default_username,
    set_peer_status,
    update_inbound,
    update_settings,
)
from engines.xray.core.service import (  # noqa: E402
    _parse_x25519_output,
    generate_mldsa65,
    generate_vless_encryption,
    generate_x25519,
    repair_reality_public_keys,
)
from engines.xray.core.sni_catalog import (  # noqa: E402
    COUNTRY_CODE_TO_REGION,
    SNI_CATALOG,
    country_code_to_flag,
    default_inbound_remark,
    sanitize_target,
    sni_short_name,
)


def test_xray_db_inbounds_config_and_vless_uris(tmp_path: Path):
    db = tmp_path / "xray.db"
    init_db(db)
    assert len(SNI_CATALOG) >= 200
    regions = {x["region"] for x in SNI_CATALOG}
    for req_reg in ("Global", "Germany", "France", "Netherlands", "UAE", "Singapore", "India", "China", "United States", "South Africa", "Australia"):
        assert req_reg in regions
    assert COUNTRY_CODE_TO_REGION["DE"] == "Germany"
    assert COUNTRY_CODE_TO_REGION["AE"] == "UAE"
    assert sanitize_target("https://www.amazon.nl/test") == "www.amazon.nl:443"
    assert sni_short_name("www.amazon.nl:443") == "Amazon"
    assert next_default_username(db) == "user01"

    st = update_settings(
        db,
        is_installed=1,
        public_ip="203.0.113.10",
        block_private=1,
        block_bittorrent=1,
        block_ads=1,
    )
    assert st["is_installed"] == 1

    priv1, pub1 = generate_x25519()
    seed1, ver1 = generate_mldsa65()
    dec1, enc1 = generate_vless_encryption("mlkem768")

    # Inbound 1: RAW + Vision + REALITY + ML-DSA-65 + ML-KEM-768
    inb1 = create_inbound(
        {
            "remark": "NL Amazon",
            "port": 443,
            "transport": "raw",
            "security": "reality",
            "dest": "www.amazon.nl:443",
            "snis": "www.amazon.nl,amazon.nl",
            "utls": "chrome",
            "private_key": priv1,
            "public_key": pub1,
            "short_id": "a1b2c3d4",
            "spider_x": "/abc123",
            "mldsa65_enabled": 1,
            "mldsa65_seed": seed1,
            "mldsa65_verify": ver1,
            "vless_enc_mode": "mlkem768",
            "vless_decryption": dec1,
            "vless_encryption": enc1,
        },
        db_path=db,
    )
    assert inb1["flow"] == "xtls-rprx-vision"

    # Duplicate port rejected cleanly
    with pytest.raises(ValueError, match="already used"):
        create_inbound({"port": 443, "private_key": priv1, "public_key": pub1}, db_path=db)

    # Inbound 2: XHTTP + REALITY (flow automatically cleared)
    priv2, pub2 = generate_x25519()
    inb2 = create_inbound(
        {
            "remark": "Microsoft XHTTP",
            "port": 8443,
            "transport": "xhttp",
            "xhttp_mode": "packet-up",
            "xhttp_path": "/v2api",
            "security": "reality",
            "dest": "www.microsoft.com:443",
            "private_key": priv2,
            "public_key": pub2,
        },
        db_path=db,
    )
    assert inb2["flow"] == ""
    assert inb2["xhttp_mode"] == "packet-up"

    u1 = add_peer("user01", db_path=db)
    assert get_peer_by_sub_token(u1["sub_token"], db_path=db)["uuid"] == u1["uuid"]

    # Build Xray config.json and verify all key fields
    cfg = build_xray_config(st, list_inbounds(db), [u1])
    tags = [i["tag"] for i in cfg["inbounds"]]
    assert "api" in tags and len(cfg["inbounds"]) == 3
    raw_inb = cfg["inbounds"][1]
    assert raw_inb["settings"]["clients"][0]["flow"] == "xtls-rprx-vision"
    assert raw_inb["settings"]["decryption"] == dec1
    assert raw_inb["streamSettings"]["realitySettings"]["mldsa65Seed"] == seed1
    assert raw_inb["sniffing"]["enabled"] is True

    xhttp_inb = cfg["inbounds"][2]
    assert xhttp_inb["streamSettings"]["network"] == "xhttp"
    assert xhttp_inb["streamSettings"]["xhttpSettings"]["mode"] == "packet-up"
    assert "flow" not in xhttp_inb["settings"]["clients"][0]

    # Build VLESS URIs & Base64 subscription
    uri1 = build_vless_uri(inb1, u1, st, server_name="Paris")
    assert uri1.startswith(f"vless://{u1['uuid']}@203.0.113.10:443?")
    assert "flow=xtls-rprx-vision" in uri1
    assert f"pqv={ver1}" in uri1
    assert f"encryption={enc1}" in uri1

    uri2 = build_vless_uri(inb2, u1, st, server_name="Paris")
    assert "type=xhttp" in uri2 and "mode=packet-up" in uri2 and "path=%2Fv2api" in uri2

    sub = build_subscription_payload(st, list_inbounds(db), u1, server_name="Paris")
    decoded = base64.b64decode(sub["base64"]).decode("utf-8").splitlines()
    assert len(decoded) == 2

    # Traffic deltas, pause/resume, delete
    add_peer_traffic_deltas({"user01": (1024, 2048)}, db_path=db)
    u_after = get_peer("user01", db_path=db)
    assert u_after["rx"] == 1024 and u_after["tx"] == 2048
    assert set_peer_status("user01", "paused", db_path=db) == "paused"
    assert delete_inbound(inb2["id"], db_path=db) is True
    assert delete_peer("user01", db_path=db) is True


def test_xray_plugin_unified_users_live_subscription_and_portal(tmp_path: Path):
    from app import create_app
    from app.routes.api import _validate_store_install_config

    modules_root = tmp_path / "modules"
    mod_dir = modules_root / "xray"
    shutil.copytree(REPO_ROOT / "panel_plugin", mod_dir / "panel_plugin")
    shutil.copytree(REPO_ROOT / "core", mod_dir / "core")
    (mod_dir / "data").mkdir(parents=True, exist_ok=True)
    (mod_dir / "data" / ".installed").write_text("", encoding="utf-8")

    xray_db = mod_dir / "data" / "xray.db"
    xray_cfg = tmp_path / "etc_xray" / "config.json"
    update_settings(xray_db, is_installed=1, public_ip="198.51.100.5")
    priv, pub = generate_x25519()
    create_inbound(
        {"remark": "Microsoft Reality", "port": 2443, "dest": "www.microsoft.com:443", "private_key": priv, "public_key": pub},
        db_path=xray_db,
    )

    panel_app = create_app(
        {
            "BF_DATA_DIR": tmp_path / "panel_data",
            "BF_MODULES_ROOT": modules_root,
            "BF_BIN_DIR": tmp_path / "bin",
            "BF_CATALOG_FETCH_ENABLED": False,
            "BF_XRAY_DB_PATH": xray_db,
            "BF_XRAY_CONFIG": xray_cfg,
            "TESTING": True,
        }
    )

    bf_ext = panel_app.extensions["bluefalcon"]
    assert [p.id for p in bf_ext["loaded_plugins"]] == ["xray"]
    assert bf_ext["failed_plugins"] == []

    c = panel_app.test_client()
    c.post("/setup", data={"server_name": "Berlin", "username": "admin", "password": "pw", "confirm_password": "pw"})

    # Dedicated /xray/ tab renders 200 OK and appears in sidebar; Tools Management gear links straight to /xray/
    xray_pg = c.get("/xray/", follow_redirects=False)
    assert xray_pg.status_code == 200
    assert b'id="xset-tab-inbounds"' in xray_pg.data
    assert b'id="xset-tab-nodes"' in xray_pg.data
    assert b'id="xray-inbound-modal"' in xray_pg.data
    assert b'id="xray-sni-picker-modal"' in xray_pg.data
    assert b'id="sni-table-body"' in xray_pg.data
    assert b'id="sni-scan-btn"' in xray_pg.data
    assert b'id="sni-reg-btn"' in xray_pg.data
    assert b'id="sni-reg-search"' in xray_pg.data
    assert b'id="sni-add-modal"' in xray_pg.data
    assert b'id="sni-vps-loc-pill"' in xray_pg.data
    assert b'href="/xray"' in xray_pg.data

    # Legacy /store redirects to /dashboard; Xray tab holds clean Uninstall inside Advanced Options
    store_pg = c.get("/store", follow_redirects=False)
    assert store_pg.status_code == 302
    assert b"bfUninstallTool('xray'" in xray_pg.data

    # Store install validation accepts valid Xray config and rejects invalid target
    env_out, err, code = _validate_store_install_config(
        "xray",
        {"port": "28443", "transport": "xhttp", "dest": "www.microsoft.com:443", "mldsa65_enabled": "1"},
        modules_root=tmp_path / "empty_mods",
        panel_port=2020,
    )
    assert err is None and code == 200
    assert env_out["BF_XRAY_TRANSPORT"] == "xhttp" and env_out["BF_XRAY_MLDSA65"] == "1"

    _, bad_err, bad_code = _validate_store_install_config(
        "xray", {"port": "28443", "dest": "not a domain!"}, modules_root=tmp_path / "empty_mods", panel_port=2020
    )
    assert bad_err and bad_code == 400

    # Keygen, SNI catalog, and batch verifier endpoints work
    cat_res = c.get("/api/tools/xray/sni-catalog").get_json()
    assert cat_res["ok"] is True and len(cat_res["catalog"]) >= 200
    assert c.post("/api/tools/xray/verify-sni-batch", json={"targets": "bad"}).status_code == 400
    assert c.post("/api/tools/xray/verify-sni-batch", json={"targets": []}).get_json() == {"ok": True, "results": {}}
    kg = c.post("/xray/api/keygen", json={"kind": "x25519"}).get_json()
    assert kg["ok"] is True and kg["public_key"] and kg["private_key"]

    # Add a second inbound via API
    inb_add = c.post(
        "/xray/api/inbounds",
        json={"remark": "Google XHTTP", "port": 28443, "transport": "xhttp", "dest": "dl.google.com:443"},
    )
    assert inb_add.status_code == 200
    assert len(inb_add.get_json()["inbounds"]) == 2

    # Create unified user with Xray assigned -> writes config.json & exposes live subscription URL
    ures = c.post("/api/users", json={"username": "user01", "password": "1", "protocols": ["xray"], "data_limit_gb": 50, "exp_days": 30})
    assert ures.status_code == 200, ures.get_json()
    uid = ures.get_json()["user"]["id"]
    assert xray_cfg.is_file()

    cfg_res = c.get(f"/api/users/{uid}/config").get_json()
    assert cfg_res["ok"] is True
    xcfg = cfg_res["configs"][0]
    assert xcfg["protocol"] == "xray"
    assert "/sub/" in xcfg["sub_url"]
    assert len(xcfg["links"]) == 2
    assert "qr_svg" in xcfg["links"][0] and "qr_svg" in xcfg["links"][1]
    assert len(xcfg["all_uris"].splitlines()) == 2

    users_pg = c.get("/users")
    assert users_pg.status_code == 200
    assert b'id="uni-cfg-portal-wrap"' not in users_pg.data
    assert b'id="uni-cfg-tabs" class="flex items-center justify-center' in users_pg.data

    # Enable Admin Secret Path + User Portal -> /sub/<token> MUST still work publicly without login!
    c.post(
        "/api/preferences/panel-urls",
        json={"admin_enabled": True, "admin_path": "adminsec", "portal_enabled": True, "portal_path": "user"},
    )
    sub_path = "/sub/" + xcfg["sub_url"].split("/sub/")[1]
    anon = panel_app.test_client()
    sub_resp = anon.get(sub_path)
    assert sub_resp.status_code == 200
    assert "Subscription-Userinfo" in sub_resp.headers
    assert "Profile-Title" in sub_resp.headers
    sub_lines = base64.b64decode(sub_resp.data).decode("utf-8").splitlines()
    assert len(sub_lines) == 2
    assert sub_lines[0].startswith("vless://")

    # Unified ?format=bui JSON payload ready for future BlueFalcon Client App
    bui_resp = anon.get(sub_path + "?format=bui")
    assert bui_resp.status_code == 200
    bui_data = bui_resp.get_json()
    assert bui_data["ok"] is True and bui_data["format"] == "bluefalcon-sub-v1"
    assert len(bui_data["protocols"]["xray"]["links"]) == 2

    # User Portal renders Xray card with Subscription & Inbounds tabs + bottom inbound selector pills
    anon.post("/user/login", data={"username": "user01", "password": "1"})
    phome = anon.get("/user/home")
    assert phome.status_code == 200
    assert b"Xray" in phome.data
    assert b"Subscription" in phome.data
    assert b"Microsoft Reality :2443" in phome.data
    assert b"Google XHTTP :28443" in phome.data
    assert b"Copy Subscription" not in phome.data


def test_xray26_key_parser_and_auto_repair(tmp_path: Path, monkeypatch):
    # Xray 26+ format (`Password (PublicKey):`)
    out26 = (
        "PrivateKey: OJhRXmyl-zUZM1sfIePq1fM_aFc951U28z5lYjeEIE0\n"
        "Password (PublicKey): -gh08YTGlGEItE5djiE5TTRGutdE8QkFKB02_0pm_xM\n"
        "Hash32: 50iNgHGhcLLqZ6Zcq9FpeSFD1mGfU-m2XmEX_AzKyXY\n"
    )
    assert _parse_x25519_output(out26) == (
        "OJhRXmyl-zUZM1sfIePq1fM_aFc951U28z5lYjeEIE0",
        "-gh08YTGlGEItE5djiE5TTRGutdE8QkFKB02_0pm_xM",
    )

    # Xray 25 format (`Password:`) and legacy format (`Public key:`)
    assert _parse_x25519_output("PrivateKey: priv25\nPassword: pub25\n") == ("priv25", "pub25")
    assert _parse_x25519_output("Private key: priv18\nPublic key: pub18\n") == ("priv18", "pub18")

    # Auto-heal mismatched public_key in xray.db
    import engines.xray.core.service as svc

    db = tmp_path / "xray_repair.db"
    init_db(db)
    create_inbound(
        {
            "remark": "Broken Reality",
            "port": 443,
            "dest": "www.renault.fr:443",
            "private_key": "OJhRXmyl-zUZM1sfIePq1fM_aFc951U28z5lYjeEIE0",
            "public_key": "WRONG_RANDOM_PUBKEY",
        },
        db_path=db,
    )
    monkeypatch.setattr(svc, "_find_xray_bin", lambda: "/usr/local/bin/xray")
    monkeypatch.setattr(
        svc,
        "derive_x25519_public",
        lambda pk: "-gh08YTGlGEItE5djiE5TTRGutdE8QkFKB02_0pm_xM" if pk.startswith("OJhR") else "",
    )
    assert repair_reality_public_keys(db) == 1
    assert list_inbounds(db)[0]["public_key"] == "-gh08YTGlGEItE5djiE5TTRGutdE8QkFKB02_0pm_xM"
    assert repair_reality_public_keys(db) == 0

    # Verify Xray 26 sockopt.domainStrategy (no deprecated freedom.settings.domainStrategy)
    cfg = build_xray_config(get_settings(db), list_inbounds(db), [])
    direct = cfg["outbounds"][0]
    assert direct["streamSettings"]["sockopt"]["domainStrategy"] == "UseIP"
    assert "domainStrategy" not in direct["settings"]


def test_v121_flag_naming_bulk_inbounds_attach_detach_and_reinstall_cleanup(tmp_path: Path):
    from app import create_app

    # 1) Default Flag + City - SNI naming
    assert country_code_to_flag("FR") == "🇫🇷"
    assert country_code_to_flag("DE") == "🇩🇪"
    rem = default_inbound_remark("www.apple.com:443", {"ok": True, "country_code": "FR", "city": "Paris", "country": "France"})
    assert rem == "🇫🇷 Paris - Apple"
    uri_flag = build_vless_uri(
        {"port": 443, "transport": "raw", "security": "reality", "dest": "www.apple.com:443", "remark": rem, "public_key": "pk"},
        {"uuid": "11111111-1111-1111-1111-111111111111"},
        {"public_ip": "1.2.3.4"},
        server_name="ParisVPS",
    )
    assert uri_flag.endswith("#%F0%9F%87%AB%F0%9F%87%B7%20Paris%20-%20Apple")

    modules_root = tmp_path / "modules"
    mod_dir = modules_root / "xray"
    shutil.copytree(REPO_ROOT / "panel_plugin", mod_dir / "panel_plugin")
    shutil.copytree(REPO_ROOT / "core", mod_dir / "core")
    (mod_dir / "data").mkdir(parents=True, exist_ok=True)
    (mod_dir / "data" / ".installed").write_text("", encoding="utf-8")

    xray_db = mod_dir / "data" / "xray.db"
    xray_cfg = tmp_path / "etc_xray" / "config.json"
    update_settings(xray_db, is_installed=1, public_ip="198.51.100.5")

    panel_app = create_app(
        {
            "BF_DATA_DIR": tmp_path / "panel_data",
            "BF_MODULES_ROOT": modules_root,
            "BF_BIN_DIR": tmp_path / "bin",
            "BF_CATALOG_FETCH_ENABLED": False,
            "BF_XRAY_DB_PATH": xray_db,
            "BF_XRAY_CONFIG": xray_cfg,
            "TESTING": True,
        }
    )
    c = panel_app.test_client()
    c.post("/setup", data={"server_name": "Paris", "username": "admin", "password": "pw", "confirm_password": "pw"})

    # 2) Bulk Create 3 Xray Inbounds in 1 request
    bulk_res = c.post(
        "/xray/api/inbounds/bulk",
        json={"targets": ["www.apple.com", "www.microsoft.com", "www.scaleway.com"], "port_mode": "sequential", "start_port": 24430},
    )
    assert bulk_res.status_code == 200, bulk_res.get_json()
    bdata = bulk_res.get_json()
    assert bdata["ok"] is True and bdata["count"] == 3
    ports = [x["port"] for x in bdata["created"]]
    assert ports == [24430, 24431, 24432]

    # 3) Create 2 users without Xray, then Attach & Detach Xray via batch API
    u1 = c.post("/api/users", json={"username": "user01", "password": "1", "protocols": []}).get_json()["user"]["id"]
    u2 = c.post("/api/users", json={"username": "user02", "password": "1", "protocols": []}).get_json()["user"]["id"]

    att = c.post("/api/users/batch", json={"ids": [u1, u2], "action": "attach_protocols", "protocols": ["xray"]})
    assert att.status_code == 200 and att.get_json()["affected"] == 2
    assert len(c.get(f"/api/users/{u1}/config").get_json()["configs"]) == 1

    # 4) Simulate uninstall/reinstall wiping xray.db -> stale user link auto-prunes cleanly!
    delete_peer("user01", db_path=xray_db)
    cfg_after_wipe = c.get(f"/api/users/{u1}/config").get_json()
    assert cfg_after_wipe["ok"] is True
    assert cfg_after_wipe["configs"] == []

    # Detach works cleanly on remaining user
    det = c.post("/api/users/batch", json={"ids": [u2], "action": "detach_protocols", "protocols": ["xray"]})
    assert det.status_code == 200 and det.get_json()["affected"] == 1
    assert c.get(f"/api/users/{u2}/config").get_json()["configs"] == []


def test_v122_ordered_ports_multi_install_and_xray_dns(tmp_path: Path):
    from app import create_app
    from app.routes.api import _validate_store_install_config

    # 1) Ordered ports + random extra fill + auto SNI fill in /xray/api/inbounds/bulk
    modules_root = tmp_path / "modules"
    mod_dir = modules_root / "xray"
    shutil.copytree(REPO_ROOT / "panel_plugin", mod_dir / "panel_plugin")
    shutil.copytree(REPO_ROOT / "core", mod_dir / "core")
    (mod_dir / "data").mkdir(parents=True, exist_ok=True)
    (mod_dir / "data" / ".installed").write_text("", encoding="utf-8")

    xray_db = mod_dir / "data" / "xray.db"
    xray_cfg = tmp_path / "etc_xray" / "config.json"
    update_settings(xray_db, is_installed=1, public_ip="198.51.100.9")

    panel_app = create_app(
        {
            "BF_DATA_DIR": tmp_path / "panel_data",
            "BF_MODULES_ROOT": modules_root,
            "BF_BIN_DIR": tmp_path / "bin",
            "BF_CATALOG_FETCH_ENABLED": False,
            "BF_XRAY_DB_PATH": xray_db,
            "BF_XRAY_CONFIG": xray_cfg,
            "TESTING": True,
        }
    )
    c = panel_app.test_client()
    c.post("/setup", data={"server_name": "Berlin", "username": "admin", "password": "pw", "confirm_password": "pw"})

    # Request 4 inbounds with 3 explicit ports and 1 explicit SNI -> 4th port random free, 3 extra SNIs auto-filled
    b4 = c.post(
        "/xray/api/inbounds/bulk",
        json={"count": 4, "ports": "25001 25002 25003", "targets": "www.apple.com"},
    )
    assert b4.status_code == 200, b4.get_json()
    created4 = b4.get_json()["created"]
    assert len(created4) == 4
    assert [x["port"] for x in created4[:3]] == [25001, 25002, 25003]
    assert 10000 <= created4[3]["port"] <= 65000
    assert created4[3]["port"] not in {25001, 25002, 25003}
    assert created4[0]["dest"] == "www.apple.com:443"
    assert len({x["dest"] for x in created4}) == 4

    # Request 2 inbounds with 3 explicit ports -> uses first 2 ports in order
    b2 = c.post(
        "/xray/api/inbounds/bulk",
        json={"count": 2, "ports": "26001 26002 26003", "targets": "www.microsoft.com, www.github.com"},
    )
    assert b2.status_code == 200, b2.get_json()
    created2 = b2.get_json()["created"]
    assert [x["port"] for x in created2] == [26001, 26002]

    # 2) Xray Server DNS setting persistence & native config.json generation
    s_res = c.post("/xray/api/settings", json={"dns": "94.140.14.14", "dns2": "94.140.15.15"})
    assert s_res.status_code == 200 and s_res.get_json()["ok"] is True
    st = get_settings(xray_db)
    assert st["dns"] == "94.140.14.14" and st["dns2"] == "94.140.15.15"
    cfg = build_xray_config(st, list_inbounds(xray_db), [])
    assert cfg["dns"]["servers"] == ["94.140.14.14", "94.140.15.15", "localhost"]

    # System DNS omits native "dns" block
    s_sys = c.post("/xray/api/settings", json={"dns": "system", "dns2": ""})
    assert s_sys.status_code == 200
    cfg_sys = build_xray_config(get_settings(xray_db), list_inbounds(xray_db), [])
    assert "dns" not in cfg_sys

    # 3) Store install validation for multi-inbound + ordered ports + DNS
    env_out, err, code = _validate_store_install_config(
        "xray",
        {
            "count": "3",
            "port": "24431 24432",
            "dest": "www.apple.com, www.microsoft.com",
            "remark": "DE Fast",
            "dns": "94.140.14.14",
            "dns2": "94.140.15.15",
        },
        modules_root=tmp_path / "empty_mods",
        panel_port=2020,
    )
    assert err is None and code == 200
    assert env_out["BF_XRAY_COUNT"] == "3"
    assert env_out["BF_XRAY_PORTS"] == "24431,24432"
    assert env_out["BF_XRAY_DESTS"] == "www.apple.com:443,www.microsoft.com:443"
    assert env_out["BF_XRAY_REMARK"] == "DE Fast"
    assert env_out["BF_XRAY_DNS"] == "94.140.14.14"

    # 4) Removing .installed switches /xray live back to the full-page Install view with unified controls & SNI scanner
    (mod_dir / "data" / ".installed").unlink()
    (mod_dir / "install.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    pg = c.get("/xray").data
    assert b"ti-xray-count" in pg
    assert b"ti-xray-dns-preset" in pg
    assert b"rollMultiPorts" in pg
    assert b"xinb-bulk-toggle" not in pg
    assert b'id="xinb-snis"' not in pg


def test_v123_ssh_identities_live_node_agent_and_multi_node_subscription(tmp_path: Path, monkeypatch):
    import sqlite3
    import threading
    from app import create_app
    from engines.xray.core.db import (
        create_node,
        create_ssh_identity,
        get_ssh_identity_secret,
        next_auto_node_name,
    )
    from engines.xray.core.node_agent import create_agent_server
    from engines.xray.core.nodes import node_request

    # 1) Spin up a real live Zero-Panel Xray Node Agent on loopback
    agent_token = "test-secret-node-token-123456"
    agent_db = tmp_path / "remote_agent.db"
    agent_cfg = tmp_path / "remote_xray_config.json"
    srv, runtime = create_agent_server(
        "127.0.0.1",
        0,
        agent_token,
        agent_db,
        agent_cfg,
        xray_bin=None,
        node_name="🇮🇹 Milan 01",
        public_ip="198.51.100.77",
    )
    agent_port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()

    try:
        # Unauthorized token rejected (401)
        ok_bad, _ = node_request({"host": "127.0.0.1", "agent_port": agent_port, "api_token": "wrong"}, "GET", "/ping")
        assert ok_bad is False

        # Set up Main Panel + Xray plugin
        modules_root = tmp_path / "modules"
        mod_dir = modules_root / "xray"
        shutil.copytree(REPO_ROOT / "panel_plugin", mod_dir / "panel_plugin")
        shutil.copytree(REPO_ROOT / "core", mod_dir / "core")
        (mod_dir / "data").mkdir(parents=True, exist_ok=True)
        (mod_dir / "data" / ".installed").write_text("", encoding="utf-8")

        xray_db = mod_dir / "data" / "xray.db"
        xray_cfg = tmp_path / "main_xray_config.json"
        update_settings(xray_db, is_installed=1, public_ip="203.0.113.20")
        priv, pub = generate_x25519()
        create_inbound(
            {"remark": "🇫🇷 Paris - Apple", "port": 2443, "dest": "www.apple.com:443", "private_key": priv, "public_key": pub},
            db_path=xray_db,
        )

        # 2) Encrypted SSH Identity (password is never stored in plain text)
        ident = create_ssh_identity("Hetzner Root", "root", "password", "SuperSecretSSH!99", db_path=xray_db)
        raw_conn = sqlite3.connect(str(xray_db))
        raw_enc = raw_conn.execute("SELECT secret_enc FROM ssh_identities WHERE id = ?", (ident["id"],)).fetchone()[0]
        raw_conn.close()
        assert raw_enc.startswith("v1:") and "SuperSecretSSH!99" not in raw_enc
        assert get_ssh_identity_secret(ident["id"], db_path=xray_db)["secret"] == "SuperSecretSSH!99"

        # 3) Duplicate city auto-naming (Paris 01 -> Paris 02, Milan 01)
        n1_name = next_auto_node_name("FR", "Paris", "France", db_path=xray_db)
        assert n1_name == "🇫🇷 Paris 01"
        n2_name = next_auto_node_name("FR", "Paris", "France", db_path=xray_db, extra_used_names={n1_name})
        assert n2_name == "🇫🇷 Paris 02"

        # Register our live loopback Node Agent in Main DB
        node = create_node(
            {
                "name": "🇮🇹 Milan 01",
                "host": "127.0.0.1",
                "agent_port": agent_port,
                "api_token": agent_token,
                "country": "Italy",
                "country_code": "IT",
                "city": "Milan",
                "region": "Italy",
                "identity_id": ident["id"],
            },
            db_path=xray_db,
        )

        panel_app = create_app(
            {
                "BF_DATA_DIR": tmp_path / "panel_data",
                "BF_MODULES_ROOT": modules_root,
                "BF_BIN_DIR": tmp_path / "bin",
                "BF_CATALOG_FETCH_ENABLED": False,
                "BF_XRAY_DB_PATH": xray_db,
                "BF_XRAY_CONFIG": xray_cfg,
                "TESTING": True,
            }
        )
        c = panel_app.test_client()
        c.post("/setup", data={"server_name": "Paris", "username": "admin", "password": "pw", "confirm_password": "pw"})

        # 4) Create inbound directly on Remote Node from Main!
        r_inb = c.post(
            "/xray/api/inbounds",
            json={"target_node": str(node["id"]), "port": 28443, "dest": "www.tim.it", "transport": "raw"},
        )
        assert r_inb.status_code == 200, r_inb.get_json()
        assert len(runtime.list_inbounds()) == 1
        assert runtime.list_inbounds()[0]["port"] == 28443
        assert runtime.list_inbounds()[0]["remark"] == "🇮🇹 Milan 01 - Tim"

        # Bulk-create to "all" (Local + Remote Node)
        r_all = c.post(
            "/xray/api/inbounds/bulk",
            json={"target_node": "all", "count": 1, "ports": "29443", "targets": "www.microsoft.com"},
        )
        assert r_all.status_code == 200, r_all.get_json()
        assert len(list_inbounds(xray_db)) == 2
        assert len(runtime.list_inbounds()) == 2

        # 5) Create Unified User on Main -> auto-syncs exact same UUID to Remote Node & merges all 4 links into /sub/<token>!
        ures = c.post("/api/users", json={"username": "user01", "password": "1", "protocols": ["xray"]})
        assert ures.status_code == 200, ures.get_json()
        uid = ures.get_json()["user"]["id"]
        main_peer = get_peer("user01", db_path=xray_db)
        remote_users = runtime.list_users()
        assert len(remote_users) == 1
        assert remote_users[0]["uuid"] == main_peer["uuid"]
        assert agent_cfg.is_file()

        cfg_res = c.get(f"/api/users/{uid}/config").get_json()
        xcfg = cfg_res["configs"][0]
        assert len(xcfg["links"]) == 4  # 2 Local + 2 Remote Milan inbounds!

        sub_path = "/sub/" + xcfg["sub_url"].split("/sub/")[1]
        sub_lines = base64.b64decode(c.get(sub_path).data).decode("utf-8").splitlines()
        assert len(sub_lines) == 4
        assert any("127.0.0.1:28443" in ln for ln in sub_lines)
        assert any("203.0.113.20:2443" in ln for ln in sub_lines)

        # 6) Remote Node traffic deltas aggregate into Main's shared user traffic!
        monkeypatch.setattr(runtime, "collect_traffic_deltas", lambda: {"user01": [5000, 15000]})
        from engines.xray.core.service import collect_peer_traffic

        tmap = collect_peer_traffic(db_path=xray_db)
        assert tmap["user01"]["total"] == 20000

        # 7) Pause user on Main -> pauses user on Remote Node too!
        t_res = c.post(f"/api/users/{uid}/toggle")
        assert t_res.status_code == 200 and t_res.get_json()["status"] == "paused"
        assert runtime.list_users()[0]["status"] == "paused"

        # 8) Dedicated /xray/ tab renders Nodes tab, SSH Identities, and multi-server Deploy Wizard
        pg = c.get("/xray/").data
        assert b'id="xset-tab-nodes"' in pg
        assert b'id="xray-add-nodes-modal"' in pg
        assert b'id="xray-identities-modal"' in pg
        assert b'id="xnode-check-all-btn"' in pg
        assert b"deployXrayNodeWizard" in pg
    finally:
        srv.shutdown()
        srv.server_close()


def test_v124_per_user_xray_inbound_selection_local_and_remote(tmp_path: Path):
    import threading
    from app import create_app
    from engines.xray.core.db import create_node
    from engines.xray.core.node_agent import create_agent_server

    agent_token = "v124-node-tok"
    srv, runtime = create_agent_server(
        "127.0.0.1",
        0,
        agent_token,
        tmp_path / "r_agent.db",
        tmp_path / "r_xray.json",
        xray_bin=None,
        node_name="🇮🇹 Milan 01",
        public_ip="198.51.100.88",
    )
    agent_port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        modules_root = tmp_path / "modules"
        mod_dir = modules_root / "xray"
        shutil.copytree(REPO_ROOT / "panel_plugin", mod_dir / "panel_plugin")
        shutil.copytree(REPO_ROOT / "core", mod_dir / "core")
        (mod_dir / "data").mkdir(parents=True, exist_ok=True)
        (mod_dir / "data" / ".installed").write_text("", encoding="utf-8")

        xray_db = mod_dir / "data" / "xray.db"
        xray_cfg = tmp_path / "main_xray.json"
        update_settings(xray_db, is_installed=1, public_ip="203.0.113.40")
        p1, pub1 = generate_x25519()
        p2, pub2 = generate_x25519()
        inb1 = create_inbound({"remark": "Local Apple", "port": 2443, "dest": "www.apple.com:443", "private_key": p1, "public_key": pub1}, db_path=xray_db)
        inb2 = create_inbound({"remark": "Local MS", "port": 28443, "dest": "www.microsoft.com:443", "private_key": p2, "public_key": pub2}, db_path=xray_db)
        rinb = runtime.create_inbound({"remark": "Milan TIM", "port": 29443, "dest": "www.tim.it:443"})
        node = create_node(
            {
                "name": "🇮🇹 Milan 01",
                "host": "127.0.0.1",
                "agent_port": agent_port,
                "api_token": agent_token,
                "inbounds": [rinb],
            },
            db_path=xray_db,
        )

        panel_app = create_app(
            {
                "BF_DATA_DIR": tmp_path / "panel_data",
                "BF_MODULES_ROOT": modules_root,
                "BF_BIN_DIR": tmp_path / "bin",
                "BF_CATALOG_FETCH_ENABLED": False,
                "BF_XRAY_DB_PATH": xray_db,
                "BF_XRAY_CONFIG": xray_cfg,
                "TESTING": True,
            }
        )
        c = panel_app.test_client()
        c.post("/setup", data={"server_name": "Paris", "username": "admin", "password": "pw", "confirm_password": "pw"})

        # Users page renders unified framed table & Xray inbound picker choices
        upg = c.get("/users")
        assert upg.status_code == 200
        assert b"bf-table-shell" in upg.data
        assert b"XRAY_INB_CHOICES" in upg.data
        assert b"uni-add-xray-inb-wrap" in upg.data
        assert b"uni-edit-xray-inb-wrap" in upg.data

        # User A ("all"): gets all 3 inbounds (2 Local + 1 Remote)
        ua = c.post("/api/users", json={"username": "user01", "password": "1", "protocols": ["xray"], "xray_inbounds": "all"}).get_json()["user"]
        # User B (selected: ONLY Local inbound #1)
        ub = c.post(
            "/api/users",
            json={"username": "user02", "password": "1", "protocols": ["xray"], "xray_inbounds": [f"local:{inb1['id']}"]},
        ).get_json()["user"]

        # Verify REAL server-side enforcement in Local config.json & Remote Node config.json!
        local_cfg = json.loads(xray_cfg.read_text(encoding="utf-8"))
        c_inb1 = {x["email"] for x in local_cfg["inbounds"][1]["settings"]["clients"]}
        c_inb2 = {x["email"] for x in local_cfg["inbounds"][2]["settings"]["clients"]}
        assert c_inb1 == {"user01", "user02"}
        assert c_inb2 == {"user01"}  # user02 blocked from Local Inbound #2!

        remote_cfg = json.loads((tmp_path / "r_xray.json").read_text(encoding="utf-8"))
        c_rem = {x["email"] for x in remote_cfg["inbounds"][1]["settings"]["clients"]}
        assert c_rem == {"user01"}  # user02 blocked from Remote Milan inbound!

        # Verify /sub/<token> filtering
        ub_cfg = c.get(f"/api/users/{ub['id']}/config").get_json()["configs"][0]
        assert len(ub_cfg["links"]) == 1
        assert ub_cfg["links"][0]["port"] == 2443
        sub_b = base64.b64decode(c.get("/sub/" + ub_cfg["sub_url"].split("/sub/")[1]).data).decode("utf-8").splitlines()
        assert len(sub_b) == 1

        # Edit User B -> switch to Local #2 + Remote Milan inbound
        upd = c.post(
            f"/api/users/{ub['id']}",
            json={"protocols": ["xray"], "xray_inbounds": [f"local:{inb2['id']}", f"node:{node['id']}:{rinb['id']}"]},
        )
        assert upd.status_code == 200
        local_cfg2 = json.loads(xray_cfg.read_text(encoding="utf-8"))
        assert {x["email"] for x in local_cfg2["inbounds"][1]["settings"]["clients"]} == {"user01"}
        assert {x["email"] for x in local_cfg2["inbounds"][2]["settings"]["clients"]} == {"user01", "user02"}
        remote_cfg2 = json.loads((tmp_path / "r_xray.json").read_text(encoding="utf-8"))
        assert {x["email"] for x in remote_cfg2["inbounds"][1]["settings"]["clients"]} == {"user01", "user02"}
        ub_cfg2 = c.get(f"/api/users/{ub['id']}/config").get_json()["configs"][0]
        assert {lk["port"] for lk in ub_cfg2["links"]} == {28443, 29443}
    finally:
        srv.shutdown()
        srv.server_close()


def test_v125_no_auto_assign_and_essentials_style_tabs(tmp_path: Path):
    import threading
    from app import create_app
    from engines.xray.core.db import create_node
    from engines.xray.core.node_agent import create_agent_server

    agent_token = "v125-node-tok"
    srv, runtime = create_agent_server(
        "127.0.0.1",
        0,
        agent_token,
        tmp_path / "r_agent.db",
        tmp_path / "r_xray.json",
        xray_bin=None,
        node_name="🇮🇹 Milan 01",
        public_ip="198.51.100.99",
    )
    agent_port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        modules_root = tmp_path / "modules"
        mod_dir = modules_root / "xray"
        shutil.copytree(REPO_ROOT / "panel_plugin", mod_dir / "panel_plugin")
        shutil.copytree(REPO_ROOT / "core", mod_dir / "core")
        (mod_dir / "data").mkdir(parents=True, exist_ok=True)
        (mod_dir / "data" / ".installed").write_text("", encoding="utf-8")

        xray_db = mod_dir / "data" / "xray.db"
        xray_cfg = tmp_path / "main_xray.json"
        update_settings(xray_db, is_installed=1, public_ip="203.0.113.50")
        p1, pub1 = generate_x25519()
        inb1 = create_inbound({"remark": "Local Apple", "port": 2443, "dest": "www.apple.com:443", "private_key": p1, "public_key": pub1}, db_path=xray_db)

        panel_app = create_app(
            {
                "BF_DATA_DIR": tmp_path / "panel_data",
                "BF_MODULES_ROOT": modules_root,
                "BF_BIN_DIR": tmp_path / "bin",
                "BF_CATALOG_FETCH_ENABLED": False,
                "BF_XRAY_DB_PATH": xray_db,
                "BF_XRAY_CONFIG": xray_cfg,
                "TESTING": True,
            }
        )
        c = panel_app.test_client()
        c.post("/setup", data={"server_name": "Paris", "username": "admin", "password": "pw", "confirm_password": "pw"})

        # Dedicated Xray tab renders minimal 2 capsule subtabs (Inbounds|Nodes), Option 1 Advanced Options link, zero redundant Overview & no Danger Zone
        xpg = c.get("/xray/")
        assert xpg.status_code == 200
        assert b"Xray Overview" not in xpg.data
        assert b"bf-subtabs" in xpg.data
        assert b'id="xray-adv-btn"' in xpg.data
        assert b"bf-adv-link" in xpg.data
        assert b"bf-count-pill" in xpg.data
        assert b'id="xset-tab-advanced"' not in xpg.data
        assert b"Danger Zone" not in xpg.data
        assert b"xr-table" in xpg.data
        assert b"xray-identities-inline-list" in xpg.data

        # Clean Uninstall lives inside Xray's own Advanced Options panel
        assert b"bfUninstallTool('xray'" in xpg.data

        # 1) Create user01 when ONLY Inbound #1 exists -> snapshots ["local:1"]
        u1 = c.post("/api/users", json={"username": "user01", "password": "1", "protocols": ["xray"]}).get_json()["user"]
        assert u1["xray_inbounds"] == [f"local:{inb1['id']}"]

        # 2) Create a NEW Local Inbound #2 via API and add a NEW Remote Node AFTER user01 already exists
        r_inb2 = c.post(
            "/xray/api/inbounds",
            json={"remark": "Local MS", "port": 28443, "dest": "www.microsoft.com:443"},
        )
        assert r_inb2.status_code == 200
        inb2 = r_inb2.get_json()["inbound"]
        rinb = runtime.create_inbound({"remark": "Milan TIM", "port": 29443, "dest": "www.tim.it:443"})
        node = create_node(
            {
                "name": "🇮🇹 Milan 01",
                "host": "127.0.0.1",
                "agent_port": agent_port,
                "api_token": agent_token,
                "inbounds": [rinb],
            },
            db_path=xray_db,
        )
        from engines.xray.core.nodes import sync_users_to_all_nodes
        sync_users_to_all_nodes(db_path=xray_db)

        # Verify ZERO auto-assignment: user01 still ONLY has Inbound #1 (NOT Inbound #2, NOT Remote Milan!)
        local_cfg = json.loads(xray_cfg.read_text(encoding="utf-8"))
        assert {x["email"] for x in local_cfg["inbounds"][1]["settings"]["clients"]} == {"user01"}
        assert {x["email"] for x in local_cfg["inbounds"][2]["settings"]["clients"]} == set()
        remote_cfg = json.loads((tmp_path / "r_xray.json").read_text(encoding="utf-8"))
        assert {x["email"] for x in remote_cfg["inbounds"][1]["settings"]["clients"]} == set()
        u1_cfg = c.get(f"/api/users/{u1['id']}/config").get_json()["configs"][0]
        assert [lk["port"] for lk in u1_cfg["links"]] == [2443]

        # 3) Batch Attach merges new Xray inbounds onto user01 WITHOUT removing Inbound #1
        att = c.post(
            "/api/users/batch",
            json={
                "action": "attach_protocols",
                "ids": [u1["id"]],
                "protocols": ["xray"],
                "xray_inbounds": [f"local:{inb2['id']}", f"node:{node['id']}:{rinb['id']}"],
            },
        )
        assert att.status_code == 200
        local_cfg2 = json.loads(xray_cfg.read_text(encoding="utf-8"))
        assert {x["email"] for x in local_cfg2["inbounds"][1]["settings"]["clients"]} == {"user01"}
        assert {x["email"] for x in local_cfg2["inbounds"][2]["settings"]["clients"]} == {"user01"}
        remote_cfg2 = json.loads((tmp_path / "r_xray.json").read_text(encoding="utf-8"))
        assert {x["email"] for x in remote_cfg2["inbounds"][1]["settings"]["clients"]} == {"user01"}
        u1_cfg2 = c.get(f"/api/users/{u1['id']}/config").get_json()["configs"][0]
        assert {lk["port"] for lk in u1_cfg2["links"]} == {2443, 28443, 29443}

        # 4) Batch Detach removes ONLY Local Inbound #1 while keeping #2 & Remote Milan active
        det = c.post(
            "/api/users/batch",
            json={
                "action": "detach_protocols",
                "ids": [u1["id"]],
                "protocols": ["xray"],
                "xray_inbounds": [f"local:{inb1['id']}"],
            },
        )
        assert det.status_code == 200
        local_cfg3 = json.loads(xray_cfg.read_text(encoding="utf-8"))
        assert {x["email"] for x in local_cfg3["inbounds"][1]["settings"]["clients"]} == set()
        assert {x["email"] for x in local_cfg3["inbounds"][2]["settings"]["clients"]} == {"user01"}
        u1_cfg3 = c.get(f"/api/users/{u1['id']}/config").get_json()["configs"][0]
        assert {lk["port"] for lk in u1_cfg3["links"]} == {28443, 29443}

        # 5) Unified atomic bulk_edit with tri-state Xray inbounds + traffic + status
        r_u2 = c.post(
            "/api/users",
            json={"username": "user02", "password": "pw2", "protocols": [], "data_limit_gb": 5, "exp_days": 0},
        )
        assert r_u2.status_code == 200
        u2 = r_u2.get_json()["user"]

        # Give Local Inbound #1 to both user01 & user02 while leaving user01's #2 & Remote Milan untouched,
        # add +10 GB traffic limit, and disable both in one atomic bulk_edit call
        be = c.post(
            "/api/users/batch",
            json={
                "action": "bulk_edit",
                "ids": [u1["id"], u2["id"]],
                "status": "disable",
                "add_protocols": ["xray"],
                "remove_protocols": [],
                "add_xray_inbounds": [f"local:{inb1['id']}"],
                "remove_xray_inbounds": [],
                "traffic_mode": "add_gb",
                "traffic_value": 10,
                "exp_days": 15,
            },
        )
        assert be.status_code == 200
        assert be.get_json()["affected"] == 2
        u1_after = c.get(f"/api/users/{u1['id']}/config").get_json()["configs"][0]
        u2_after = c.get(f"/api/users/{u2['id']}/config").get_json()["configs"][0]
        # user01 keeps #2 & Remote Milan AND gains #1; user02 gains ONLY #1
        assert {lk["port"] for lk in u1_after["links"]} == {2443, 28443, 29443}
        assert {lk["port"] for lk in u2_after["links"]} == {2443}

        # Verify /users page renders the unified Bulk Edit modal with zero duplicate Actions menu or Select All
        users_html = c.get("/users").data
        assert b'id="uni-bulk-edit-btn"' in users_html
        assert b'id="uni-bulk-edit-modal"' in users_html
        assert b'id="uni-bulk-menu"' not in users_html
        assert b'id="uni-attach-btn"' not in users_html
        assert b"Select All" not in users_html
        assert b"Deselect All" not in users_html
    finally:
        srv.shutdown()
        srv.server_close()


def test_v144_ssh_deployer_mtu_warp_bypass_and_preflight(monkeypatch):
    import socket as _sock
    import subprocess as _sub
    from engines.xray.core import ssh_deploy

    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = list(cmd)
        captured["kwargs"] = dict(kwargs)
        return _sub.CompletedProcess(cmd, 0, stdout="BF_UID=0\nBF_SUDO=yes\nBF_ARCH=x86_64\nBF_OS=Debian 12\n", stderr="")

    monkeypatch.setattr(ssh_deploy, "_find_ssh_bin", lambda: "/usr/bin/ssh")
    monkeypatch.setattr(ssh_deploy, "detect_native_bind_ipv4", lambda host="": "185.181.112.137")
    monkeypatch.setattr(ssh_deploy.subprocess, "run", fake_run)

    code, out, _ = ssh_deploy.run_ssh_command(
        "185.181.112.125", 22, "root", "key", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----", "", "echo OK"
    )
    assert code == 0
    cmd = captured["cmd"]
    assert "-b" in cmd and cmd[cmd.index("-b") + 1] == "185.181.112.137"
    assert "-n" in cmd
    assert "IPQoS=none" in cmd
    assert "GSSAPIAuthentication=no" in cmd
    assert "KbdInteractiveAuthentication=no" in cmd
    assert "PreferredAuthentications=publickey" in cmd
    assert any(a.startswith("KexAlgorithms=") and "curve25519-sha256@libssh.org" in a for a in cmd)
    assert any(a.startswith("Ciphers=") and "chacha20-poly1305@openssh.com" in a for a in cmd)
    assert any(a.startswith("MACs=") and "hmac-sha2-256" in a for a in cmd)
    assert any(a.startswith("HostKeyAlgorithms=") and "ssh-ed25519" in a for a in cmd)
    assert captured["kwargs"].get("stdin") == _sub.DEVNULL

    # Verify ensure_target_mtu_safe auto-clamps TCP MSS to 1300 when 1500 fails and 1400 succeeds
    from engines.xray.core import nodes as nodes_mod
    mtu_calls = []

    def fake_mtu_run(c, **kwargs):
        mtu_calls.append(list(c))
        if c[0] == "ping" and "1472" in c:
            return _sub.CompletedProcess(c, 1, stdout="", stderr="")
        if c[0] == "ping" and "1372" in c:
            return _sub.CompletedProcess(c, 0, stdout="", stderr="")
        if c[0] == "iptables" and "-C" in c:
            return _sub.CompletedProcess(c, 1, stdout="", stderr="")
        return _sub.CompletedProcess(c, 0, stdout="", stderr="")

    monkeypatch.setattr(nodes_mod.os, "name", "posix")
    monkeypatch.setattr(nodes_mod.subprocess, "run", fake_mtu_run)
    nodes_mod._mtu_checked_hosts.clear()
    assert nodes_mod.ensure_target_mtu_safe("185.181.112.125") is True
    assert any(c[0] == "iptables" and "-I" in c and "--set-mss" in c and "1300" in c for c in mtu_calls)
    # Second call uses cache (no extra subprocess invocations)
    prev_len = len(mtu_calls)
    assert nodes_mod.ensure_target_mtu_safe("185.181.112.125") is True
    assert len(mtu_calls) == prev_len
    nodes_mod._mtu_checked_hosts.clear()

    # Remote install script enables tcp_mtu_probing on remote node too
    install_sh = ssh_deploy._build_remote_install_script("YWJj", 20950, "tok", "Paris 01", "185.181.112.125")
    assert "net.ipv4.tcp_mtu_probing=1" in install_sh

    # TCP preflight clearly reports refused/timeout errors before SSH auth
    def fake_timeout(*args, **kwargs):
        raise _sock.timeout("timed out")

    monkeypatch.setattr(ssh_deploy.socket, "create_connection", fake_timeout)
    chk = ssh_deploy.check_ssh_server({"host": "185.181.112.125", "ssh_port": 22, "username": "root", "auth_type": "password", "secret": "pw"})
    assert chk["ok"] is False
    assert "Port 22 unreachable" in chk["error"]

    # Friendly error distinguishes handshake timeout
    assert "MTU" in ssh_deploy._friendly_ssh_error("SSH handshake timed out.", 124)


def test_v147_cloud_providers_iran_clean_ip_smart_balance_and_watchdog(tmp_path: Path, monkeypatch):
    import sqlite3
    from app import create_app
    from engines.xray.core import cloud_providers as cp_mod
    from engines.xray.core import watchdog as wd_mod
    from engines.xray.core.db import (
        add_peer,
        create_cloud_provider,
        create_node,
        get_cloud_provider_secret,
        get_peer,
        list_nodes,
        update_settings,
    )

    xray_db = tmp_path / "xray.db"
    update_settings(xray_db, is_installed=1, public_ip="203.0.113.10")

    # 1) Cloud provider tokens are encrypted at rest (Hetzner + Custom REST API)
    hp = create_cloud_provider(
        {"name": "Hetzner EU", "driver": "hetzner", "api_token": "htz_secret_999", "default_region": "fsn1", "default_plan": "cx22"},
        db_path=xray_db,
    )
    raw_conn = sqlite3.connect(str(xray_db))
    enc_val = raw_conn.execute("SELECT api_token_enc FROM cloud_providers WHERE id = ?", (hp["id"],)).fetchone()[0]
    raw_conn.close()
    assert enc_val.startswith("v1:") and "htz_secret_999" not in enc_val
    assert get_cloud_provider_secret(hp["id"], db_path=xray_db)["api_token"] == "htz_secret_999"

    # Custom REST driver template rendering & nested JSON extraction
    custom_p = create_cloud_provider(
        {
            "name": "My Local VPS",
            "driver": "custom",
            "api_token": "tok_abc",
            "custom_config": {
                "create_url": "https://api.myvps.example/create",
                "create_body": '{"name":"{{name}}","region":"{{region}}"}',
                "id_path": "data.server.id",
                "ip_path": "data.server.ipv4",
                "delete_url": "https://api.myvps.example/delete/{{server_id}}",
            },
        },
        db_path=xray_db,
    )
    custom_calls = []

    def fake_http_json(method, url, headers=None, body=None, timeout=20.0):
        custom_calls.append((method, url, body))
        if "create" in url:
            return 201, {"data": {"server": {"id": "srv-77", "ipv4": "198.51.100.77"}}}, ""
        if "delete/srv-77" in url:
            return 200, {"ok": True}, ""
        return 200, {}, ""

    monkeypatch.setattr(cp_mod, "_http_json", fake_http_json)
    drv = cp_mod.get_cloud_driver(get_cloud_provider_secret(custom_p["id"], db_path=xray_db))
    ok_c, info_c, _ = drv.create_server("node-x", "eu1", "s1", "debian-12", "ssh-ed25519 AAA")
    assert ok_c and info_c["server_id"] == "srv-77" and info_c["ip"] == "198.51.100.77"
    ok_d, _ = drv.delete_server("srv-77")
    assert ok_d

    # 2) Smart per-user Shared Pool load balancing rotates starting server deterministically
    sample_links = [
        {"node_id": 0, "uri": "vless://a@1.1.1.1:443#Local"},
        {"node_id": 1, "uri": "vless://a@2.2.2.2:443#DE"},
        {"node_id": 2, "uri": "vless://a@3.3.3.3:443#NL"},
        {"node_id": 3, "uri": "vless://a@4.4.4.4:443#FR"},
    ]
    first_servers = {wd_mod.apply_smart_balance_order(sample_links, f"user{i:02d}")[0]["node_id"] for i in range(1, 25)}
    assert len(first_servers) >= 3  # Spreads first-pick across multiple servers!
    # Deterministic for same user
    assert wd_mod.apply_smart_balance_order(sample_links, "alice") == wd_mod.apply_smart_balance_order(sample_links, "alice")

    # 3) Auto-Provision retries when 1st IP is blocked in Iran, deletes dirty VPS, keeps clean 2nd IP & migrates users
    old_node = create_node(
        {
            "name": "🇩🇪 Frankfurt 01",
            "host": "198.51.100.10",
            "agent_port": 20960,
            "api_token": "tok1",
            "inbounds": [{"id": 1, "port": 443, "remark": "DE - Apple", "enabled": 1}],
        },
        db_path=xray_db,
    )
    from engines.xray.core.db import update_node

    update_node(
        old_node["id"],
        {"cloud_provider_id": hp["id"], "cloud_server_id": "old-srv-1", "cloud_region": "fsn1", "cloud_plan": "cx22"},
        db_path=xray_db,
    )
    add_peer("alice", allowed_inbounds=[f"node:{old_node['id']}:1"], db_path=xray_db)

    created_seq = iter([("dirty-srv", "198.51.100.20"), ("clean-srv", "198.51.100.30")])
    deleted_srvs = []

    class _FakeDriver(cp_mod.CloudDriver):
        def validate(self):
            return True, "ok"

        def create_server(self, name, region, plan, image, ssh_pub_key):
            sid, ip = next(created_seq)
            return True, {"server_id": sid, "ip": ip}, ""

        def get_server_ip(self, server_id, region=""):
            return ""

        def delete_server(self, server_id, region=""):
            deleted_srvs.append(server_id)
            return True, "deleted"

    monkeypatch.setattr(cp_mod, "get_cloud_driver", lambda prov: _FakeDriver(prov))
    monkeypatch.setattr(cp_mod, "ensure_panel_ssh_keypair", lambda *_a, **_kw: ("PRIV", "ssh-ed25519 PUB"))
    monkeypatch.setattr(cp_mod, "_wait_tcp_port", lambda *_a, **_kw: True)
    monkeypatch.setattr(cp_mod.time, "sleep", lambda *_a: None)
    monkeypatch.setattr("engines.xray.core.nodes.sync_users_to_node", lambda *_a, **_kw: (True, {"active": 1}))

    def fake_deploy(entry, inbound_cfg, db_path=xray_db):
        n = create_node(
            {
                "name": f"🇩🇪 Node {entry['host'][-2:]}",
                "host": entry["host"],
                "agent_port": 20961,
                "api_token": "tok2",
                "inbounds": [{"id": 5, "port": 443, "remark": "DE - MS", "enabled": 1}],
            },
            db_path=db_path,
        )
        return {"ok": True, "node": n}

    monkeypatch.setattr(cp_mod, "deploy_single_node", fake_deploy)
    monkeypatch.setattr(
        cp_mod,
        "check_host_iran_tcp",
        lambda ip, port=443: (
            {"ok": True, "passed": 0, "total": 3, "detail": "0/3 Iran nodes OK"}
            if ip.endswith(".20")
            else {"ok": True, "passed": 3, "total": 3, "avg_ms": 42.0, "detail": "3/3 Iran nodes OK · 42ms"}
        ),
    )

    rep = cp_mod.provision_clean_cloud_node(
        hp["id"],
        {"region": "fsn1", "plan": "cx22", "max_retries": 3, "min_pass": 1, "verify_iran": True},
        db_path=xray_db,
        replace_node_id=old_node["id"],
    )
    assert rep["ok"] is True and rep["attempts"] == 2
    assert "dirty-srv" in deleted_srvs  # Blocked IP destroyed automatically
    assert "old-srv-1" in deleted_srvs  # Replaced filtered VPS destroyed automatically
    remaining = list_nodes(xray_db)
    assert len(remaining) == 1 and remaining[0]["host"] == "198.51.100.30" and remaining[0]["clean_status"] == "clean"
    # User 'alice' was seamlessly migrated from old node to new clean node!
    alice_after = get_peer("alice", db_path=xray_db)
    assert f"node:{remaining[0]['id']}:5" in alice_after["allowed_inbounds"]
    assert f"node:{old_node['id']}:1" not in alice_after["allowed_inbounds"]

    # 4) Panel UI & Watchdog/Cloud API routes mount cleanly
    modules_root = tmp_path / "modules"
    mod_dir = modules_root / "xray"
    shutil.copytree(REPO_ROOT / "panel_plugin", mod_dir / "panel_plugin")
    shutil.copytree(REPO_ROOT / "core", mod_dir / "core")
    (mod_dir / "data").mkdir(parents=True, exist_ok=True)
    (mod_dir / "data" / ".installed").write_text("", encoding="utf-8")

    panel_app = create_app(
        {
            "BF_DATA_DIR": tmp_path / "panel_data",
            "BF_MODULES_ROOT": modules_root,
            "BF_BIN_DIR": tmp_path / "bin",
            "BF_CATALOG_FETCH_ENABLED": False,
            "BF_XRAY_DB_PATH": xray_db,
            "BF_XRAY_CONFIG": tmp_path / "xray_cfg.json",
            "TESTING": True,
        }
    )
    c = panel_app.test_client()
    c.post("/setup", data={"server_name": "Main", "username": "admin", "password": "pw", "confirm_password": "pw"})

    pg = c.get("/xray/").data
    assert b"Cloud Auto-Deploy" in pg
    assert b"Shared Pool &amp; Filter Watchdog" in pg
    assert b"Cloud Providers (API)" in pg

    r_wd = c.post(
        "/xray/api/watchdog/settings",
        json={"sub_smart_balance": True, "sub_update_hours": 6, "watchdog_enabled": True, "watchdog_auto_replace": True, "watchdog_interval_min": 15},
    )
    assert r_wd.status_code == 200 and r_wd.get_json()["settings"]["sub_update_hours"] == 6
    assert c.get("/xray/api/cloud/providers").get_json()["ok"] is True


def test_v148_auto_pool_blueprint_min_nodes_and_watchdog_self_heal(tmp_path: Path, monkeypatch):
    from app import create_app
    from engines.xray.core import cloud_providers as cp_mod
    from engines.xray.core import watchdog as wd_mod
    from engines.xray.core.db import (
        create_cloud_provider,
        create_node,
        delete_node,
        list_nodes,
        list_pool_slots,
        save_pool_slots,
        update_settings,
    )

    xray_db = tmp_path / "xray.db"
    update_settings(xray_db, is_installed=1, public_ip="203.0.113.10", watchdog_auto_maintain=1)

    p_hetz = create_cloud_provider(
        {"name": "Hetzner", "driver": "hetzner", "api_token": "tok_h", "default_region": "fsn1", "default_plan": "cx22"},
        db_path=xray_db,
    )
    p_vultr = create_cloud_provider(
        {"name": "Vultr", "driver": "vultr", "api_token": "tok_v", "default_region": "cdg", "default_plan": "vc2-1c-1gb"},
        db_path=xray_db,
    )

    # Define 5 distinct slots (different providers, regions, plans, ports)
    blueprint = [
        {"provider_id": p_vultr["id"], "region": "cdg", "plan": "vc2-1c-1gb", "inbound_count": 1, "ports": "443"},
        {"provider_id": p_hetz["id"], "region": "fsn1", "plan": "cx22", "inbound_count": 2, "ports": "443 8443"},
        {"provider_id": p_hetz["id"], "region": "hel1", "plan": "cax11", "inbound_count": 1, "ports": "443"},
        {"provider_id": p_vultr["id"], "region": "ams", "plan": "vc2-1c-512mb", "inbound_count": 1, "ports": "2053"},
        {"provider_id": p_hetz["id"], "region": "nbg1", "plan": "cx22", "inbound_count": 1, "ports": "443"},
    ]
    saved_slots = save_pool_slots(blueprint, db_path=xray_db)
    assert len(saved_slots) == 5
    assert all(s["node_id"] is None for s in saved_slots)

    prov_calls = []
    seq = {"n": 10}

    def fake_prov(provider_id, options, db_path=xray_db, progress_cb=None, replace_node_id=None, slot_id=None):
        seq["n"] += 1
        prov_calls.append((provider_id, options["region"], options["plan"], options["ports"], slot_id))
        node = create_node(
            {
                "name": f"Node {options['region']} {seq['n']}",
                "host": f"198.51.100.{seq['n']}",
                "agent_port": 20900 + seq["n"],
                "api_token": f"tok_{seq['n']}",
                "inbounds": [{"id": 1, "port": 443, "remark": "Auto", "enabled": 1}],
            },
            db_path=db_path,
        )
        if slot_id is not None:
            from engines.xray.core.db import link_pool_slot_node

            link_pool_slot_node(slot_id, node["id"], db_path=db_path)
        return {"ok": True, "node": node}

    monkeypatch.setattr(cp_mod, "provision_clean_cloud_node", fake_prov)

    # 1) Provision Missing fills all 5 slots with each slot's exact provider/region/plan/ports
    res = cp_mod.provision_missing_pool_slots(db_path=xray_db)
    assert len(res) == 5 and all(r["ok"] for r in res)
    assert prov_calls[0][0:4] == (p_vultr["id"], "cdg", "vc2-1c-1gb", "443")
    assert prov_calls[1][0:4] == (p_hetz["id"], "fsn1", "cx22", "443 8443")
    assert prov_calls[3][0:4] == (p_vultr["id"], "ams", "vc2-1c-512mb", "2053")

    slots_after = list_pool_slots(xray_db)
    assert all(s["node_id"] is not None for s in slots_after)
    assert len(list_nodes(xray_db)) == 5

    # 2) Deleting slot #1's node cleanly unlinks only slot #1 (4/5 active)
    slot1_node_id = slots_after[0]["node_id"]
    delete_node(slot1_node_id, db_path=xray_db)
    slots_mid = list_pool_slots(xray_db)
    assert slots_mid[0]["node_id"] is None
    assert sum(1 for s in slots_mid if s["node_id"]) == 4

    # 3) Watchdog sweep with watchdog_auto_maintain=1 self-heals the 1 missing France (cdg) slot back to 5/5!
    monkeypatch.setattr(wd_mod, "node_request", lambda *_a, **_kw: (True, {"ok": True}))
    monkeypatch.setattr(wd_mod, "check_host_iran_tcp", lambda *_a, **_kw: {"ok": True, "passed": 3, "total": 3, "detail": "3/3 OK"})
    prov_calls.clear()
    events = wd_mod.run_watchdog_sweep(db_path=xray_db)
    assert any(e.get("status") == "pool_provisioned" for e in events)
    assert len(prov_calls) == 1 and prov_calls[0][1] == "cdg" and prov_calls[0][2] == "vc2-1c-1gb"
    assert sum(1 for s in list_pool_slots(xray_db) if s["node_id"]) == 5

    # 4) Panel routes & UI render Auto-Pool Blueprint cleanly
    modules_root = tmp_path / "modules"
    mod_dir = modules_root / "xray"
    shutil.copytree(REPO_ROOT / "panel_plugin", mod_dir / "panel_plugin")
    shutil.copytree(REPO_ROOT / "core", mod_dir / "core")
    (mod_dir / "data").mkdir(parents=True, exist_ok=True)
    (mod_dir / "data" / ".installed").write_text("", encoding="utf-8")

    panel_app = create_app(
        {
            "BF_DATA_DIR": tmp_path / "panel_data",
            "BF_MODULES_ROOT": modules_root,
            "BF_BIN_DIR": tmp_path / "bin",
            "BF_CATALOG_FETCH_ENABLED": False,
            "BF_XRAY_DB_PATH": xray_db,
            "BF_XRAY_CONFIG": tmp_path / "xray_cfg.json",
            "TESTING": True,
        }
    )
    c = panel_app.test_client()
    c.post("/setup", data={"server_name": "Main", "username": "admin", "password": "pw", "confirm_password": "pw"})
    pg = c.get("/xray/").data
    assert b"Auto-Pool Blueprint" in pg
    assert b"xpool-min-count" in pg
    r_slots = c.get("/xray/api/cloud/pool/slots").get_json()
    assert r_slots["ok"] is True and len(r_slots["pool_slots"]) == 5


def test_v149_hostvds_openstack_driver_and_custom_rest_fixes(tmp_path: Path, monkeypatch):
    from app import create_app
    from engines.xray.core import cloud_providers as cp_mod
    from engines.xray.core.db import (
        create_cloud_provider,
        get_cloud_provider_secret,
        update_cloud_provider,
        update_settings,
    )

    xray_db = tmp_path / "xray.db"
    update_settings(xray_db, is_installed=1, public_ip="203.0.113.10")

    # 1) Create HostVDS provider (password encrypted, project_id blank -> auto-discovered!)
    hv = create_cloud_provider(
        {
            "name": "HostVDS Paris",
            "driver": "hostvds",
            "api_token": "SuperSecretOsPass!",
            "default_region": "eu-west2",
            "default_plan": "HostVDS-2",
            "default_image": "Debian-12-amd64",
            "custom_config": {
                "auth_url": "https://os-api.hostvds.com/identity/v3",
                "auth_type": "password",
                "username": "hostvds-user-1",
                "domain": "default",
                "security_group": "allow_all",
            },
        },
        db_path=xray_db,
    )
    assert hv["driver"] == "hostvds"
    assert get_cloud_provider_secret(hv["id"], db_path=xray_db)["api_token"] == "SuperSecretOsPass!"

    # Updating provider with blank api_token preserves existing encrypted password!
    hv_upd = update_cloud_provider(hv["id"], {"name": "HostVDS EU", "api_token": ""}, db_path=xray_db)
    assert hv_upd["name"] == "HostVDS EU"
    assert get_cloud_provider_secret(hv["id"], db_path=xray_db)["api_token"] == "SuperSecretOsPass!"

    os_calls = []

    def fake_http_full(method, url, headers=None, body=None, timeout=20.0):
        os_calls.append((method, url, body))
        if url.endswith("/auth/tokens") and method == "POST":
            scoped = isinstance(body, dict) and "scope" in (body.get("auth") or {})
            if not scoped:
                return 201, {"token": {}}, {"x-subject-token": "unscoped-tok"}, ""
            return (
                201,
                {
                    "token": {
                        "catalog": [
                            {
                                "type": "compute",
                                "endpoints": [
                                    {"interface": "public", "region_id": "eu-west2", "url": "https://os-api.hostvds.com/eu-west2/compute/v2.1"},
                                    {"interface": "public", "region_id": "eu-west3", "url": "https://os-api.hostvds.com/eu-west3/compute/v2.1"},
                                ],
                            },
                            {
                                "type": "image",
                                "endpoints": [
                                    {"interface": "public", "region_id": "eu-west2", "url": "https://os-api.hostvds.com/eu-west2/image"},
                                ],
                            },
                            {
                                "type": "network",
                                "endpoints": [
                                    {"interface": "public", "region_id": "eu-west2", "url": "https://os-api.hostvds.com/eu-west2/network"},
                                ],
                            },
                        ]
                    }
                },
                {"x-subject-token": "scoped-tok-123"},
                "",
            )
        if url.endswith("/auth/projects"):
            return 200, {"projects": [{"id": "proj-uuid-999", "enabled": True}]}, {}, ""
        if url.endswith("/flavors"):
            return 200, {"flavors": [{"id": "flv-1", "name": "HostVDS-1"}, {"id": "flv-2", "name": "HostVDS-2"}]}, {}, ""
        if url.endswith("/flavors/detail"):
            return 200, {"flavors": [{"id": "flv-1", "name": "HostVDS-1"}, {"id": "flv-2", "name": "HostVDS-2"}]}, {}, ""
        if "/images" in url:
            return (
                200,
                {
                    "images": [
                        {"id": "img-deb12", "name": "Debian-12-amd64", "os_distro": "debian", "os_version": "12", "status": "active"},
                        {"id": "img-ub24", "name": "Ubuntu-24.04-amd64", "os_distro": "ubuntu", "os_version": "24.04", "status": "active"},
                    ]
                },
                {},
                "",
            )
        if url.endswith("/networks"):
            return (
                200,
                {
                    "networks": [
                        {"id": "net-v6", "name": "Internet-IPv6-only", "router:external": True, "status": "ACTIVE"},
                        {"id": "net-v4-1", "name": "Internet-01", "router:external": True, "status": "ACTIVE"},
                        {"id": "net-v4-2", "name": "Internet-04", "router:external": True, "status": "ACTIVE"},
                    ]
                },
                {},
                "",
            )
        if url.endswith("/os-keypairs") and method == "GET":
            return 200, {"keypairs": []}, {}, ""
        if url.endswith("/os-keypairs") and method == "POST":
            return 201, {"keypair": {"name": body["keypair"]["name"]}}, {}, ""
        if url.endswith("/security-groups"):
            return 200, {"security_groups": [{"id": "sg-1", "name": "default"}, {"id": "sg-2", "name": "allow_all"}]}, {}, ""
        if url.endswith("/servers") and method == "POST":
            # Simulate first IPv4 network full -> driver must automatically retry with Internet-04!
            if body["server"]["networks"][0]["uuid"] == "net-v4-1":
                return 400, {"badRequest": {"message": "No more IP addresses available on network"}}, {}, "No more IP addresses available on network"
            assert body["server"]["networks"][0]["uuid"] == "net-v4-2"
            assert body["server"]["flavorRef"] == "flv-2"
            assert body["server"]["imageRef"] == "img-deb12"
            assert body["server"]["security_groups"] == [{"name": "allow_all"}]
            return 202, {"server": {"id": "os-srv-42"}}, {}, ""
        if url.endswith("/servers/os-srv-42") and method == "GET":
            return 200, {"server": {"id": "os-srv-42", "addresses": {"Internet-04": [{"addr": "185.181.112.99", "version": 4}]}}}, {}, ""
        if url.endswith("/servers/os-srv-42") and method == "DELETE":
            return 204, {}, {}, ""
        return 404, {}, {}, "Not found"

    monkeypatch.setattr(cp_mod, "_http_json_full", fake_http_full)
    monkeypatch.setattr(cp_mod.time, "sleep", lambda *_a: None)

    drv = cp_mod.get_cloud_driver(get_cloud_provider_secret(hv["id"], db_path=xray_db))
    ok_v, msg_v = drv.validate()
    assert ok_v and "2 region(s)" in msg_v and "2 plans" in msg_v

    ok_c, info_c, err_c = drv.create_server("bf-paris-1", "eu-west2", "HostVDS-2", "debian-12", "ssh-ed25519 AAAAC3NzaTest key")
    assert ok_c and info_c["server_id"] == "os-srv-42", err_c
    assert drv.get_server_ip("os-srv-42", "eu-west2") == "185.181.112.99"
    ok_d, _ = drv.delete_server("os-srv-42", "eu-west2")
    assert ok_d

    # 2) Custom REST API: JSON-safe escaping + newline Extra Headers + Test URL
    cp_custom = create_cloud_provider(
        {
            "name": "Custom Test",
            "driver": "custom",
            "api_token": "tok-abc",
            "custom_config": {
                "test_url": "https://api.example.test/account",
                "create_url": "https://api.example.test/servers",
                "create_body": '{"name":"{{name}}","ssh_key":"{{ssh_public_key}}"}',
                "id_path": "server.id",
                "ip_path": "server.ip",
                "auth_header": "X-API-Key",
                "auth_prefix": "",
                "headers": "X-Region: eu\nX-Extra: yes",
            },
        },
        db_path=xray_db,
    )
    cdrv = cp_mod.get_cloud_driver(get_cloud_provider_secret(cp_custom["id"], db_path=xray_db))
    seen_hdrs = {}

    def fake_custom_http(method, url, headers=None, body=None, timeout=20.0):
        seen_hdrs.update(headers or {})
        if url.endswith("/account"):
            return 200, {"ok": True}, ""
        assert isinstance(body, dict) and body["ssh_key"] == 'ssh-ed25519 AAAA "quoted"'
        return 201, {"server": {"id": "c-1", "ip": "198.51.100.55"}}, ""

    monkeypatch.setattr(cp_mod, "_http_json", fake_custom_http)
    assert cdrv.validate()[0] is True
    assert seen_hdrs.get("X-API-Key") == "tok-abc" and seen_hdrs.get("X-Region") == "eu"
    ok_cc, info_cc, _ = cdrv.create_server("n1", "eu", "s1", "deb", 'ssh-ed25519 AAAA "quoted"')
    assert ok_cc and info_cc["server_id"] == "c-1" and info_cc["ip"] == "198.51.100.55"

    # 3) Failed provision job status returns HTTP 200 with ok=True & job_ok=False (never freezes UI!)
    empty_custom = create_cloud_provider(
        {"name": "Broken Custom", "driver": "custom", "api_token": "", "custom_config": {"create_url": ""}},
        db_path=xray_db,
    )
    modules_root = tmp_path / "modules"
    mod_dir = modules_root / "xray"
    shutil.copytree(REPO_ROOT / "panel_plugin", mod_dir / "panel_plugin")
    shutil.copytree(REPO_ROOT / "core", mod_dir / "core")
    (mod_dir / "data").mkdir(parents=True, exist_ok=True)
    (mod_dir / "data" / ".installed").write_text("", encoding="utf-8")

    panel_app = create_app(
        {
            "BF_DATA_DIR": tmp_path / "panel_data",
            "BF_MODULES_ROOT": modules_root,
            "BF_BIN_DIR": tmp_path / "bin",
            "BF_CATALOG_FETCH_ENABLED": False,
            "BF_XRAY_DB_PATH": xray_db,
            "BF_XRAY_CONFIG": tmp_path / "xray_cfg.json",
            "TESTING": True,
        }
    )
    c = panel_app.test_client()
    c.post("/setup", data={"server_name": "Main", "username": "admin", "password": "pw", "confirm_password": "pw"})

    p_start = c.post("/xray/api/cloud/provision", json={"provider_id": empty_custom["id"], "max_retries": 1}).get_json()
    assert p_start["ok"] is True and p_start.get("job_id")
    import time as _t

    st = {}
    for _ in range(40):
        st = c.get(f"/xray/api/cloud/provision/{p_start['job_id']}").get_json()
        if st.get("done"):
            break
        _t.sleep(0.05)
    assert st["ok"] is True and st["done"] is True and st["job_ok"] is False
    assert "create_url" in st["error"] or "ssh-keygen" in st["error"]

    # Edit provider route works & /xray/ renders HostVDS + intact {% raw %} Custom placeholders
    ed = c.post(f"/xray/api/cloud/providers/{hv['id']}", json={"name": "HostVDS Main"})
    assert ed.status_code == 200 and ed.get_json()["provider"]["name"] == "HostVDS Main"

    pg = c.get("/xray/").data
    assert b"HostVDS (OpenStack)" in pg
    assert b"parseOpenRcIntoHostVds" in pg
    assert b'{{ssh_public_key}}' in pg
    assert b'{{server_id}}' in pg


def test_v150_cloud_admin_ssh_key_auto_injection(tmp_path: Path, monkeypatch):
    from app import create_app
    from engines.xray.core import cloud_providers as cp_mod
    from engines.xray.core.db import (
        create_cloud_provider,
        create_node,
        create_ssh_identity,
        delete_ssh_identity,
        get_settings,
        update_settings,
    )

    xray_db = tmp_path / "xray.db"
    update_settings(xray_db, is_installed=1, public_ip="203.0.113.10")

    # 1) Public key parser validates valid keys, deduplicates, and flags bad lines
    k1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyOne12345678901234567890 blue@termius"
    k2 = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDMockKeyTwo12345678901234567890 pc@home"
    valid, bad = cp_mod.parse_ssh_public_keys(f"{k1}\n# comment\n{k1}\n{k2}\nnot-a-valid-key")
    assert len(valid) == 2 and len(bad) == 1

    # 2) Saved SSH Key Identity + pasted public key combine & deduplicate cleanly
    ident_key = create_ssh_identity("Blue Key", "root", "key", "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE\n-----END OPENSSH PRIVATE KEY-----", db_path=xray_db)
    ident_pw = create_ssh_identity("Root Pass", "root", "password", "secret123", db_path=xray_db)
    monkeypatch.setattr(cp_mod, "derive_public_key_from_private", lambda priv, pw="": k1)

    update_settings(xray_db, cloud_admin_identity_id=ident_key["id"], cloud_admin_ssh_keys=f"{k1}\n{k2}")
    resolved, linked_id = cp_mod.resolve_cloud_admin_public_keys(db_path=xray_db)
    assert linked_id == ident_key["id"]
    assert len(resolved) == 2 and resolved[0] == k1 and resolved[1] == k2

    # 3) provision_clean_cloud_node auto-injects resolved keys into /root/.ssh/authorized_keys & links identity_id
    prov = create_cloud_provider(
        {"name": "HostVDS Test", "driver": "hostvds", "api_token": "pw", "default_region": "eu-west2", "default_plan": "HostVDS-2"},
        db_path=xray_db,
    )

    class _FakeDriver(cp_mod.CloudDriver):
        def validate(self):
            return True, "ok"

        def create_server(self, name, region, plan, image, ssh_pub_key):
            return True, {"server_id": "hv-101", "ip": "185.181.112.201"}, ""

        def get_server_ip(self, server_id, region=""):
            return "185.181.112.201"

        def delete_server(self, server_id, region=""):
            return True, "deleted"

    injected_calls = []

    def fake_run_ssh(host, port, user, auth_type, secret, passphrase, cmd, timeout=20, stdin_data=None):
        injected_calls.append((host, user, auth_type, cmd, stdin_data))
        return 0, "", ""

    def fake_deploy(entry, inbound_cfg, db_path=xray_db):
        n = create_node(
            {
                "name": "🇫🇷 Paris 01",
                "host": entry["host"],
                "agent_port": 20960,
                "api_token": "tok-node",
                "inbounds": [{"id": 1, "port": 443, "remark": "Paris - Apple", "enabled": 1}],
            },
            db_path=db_path,
        )
        return {"ok": True, "node": n}

    monkeypatch.setattr(cp_mod, "get_cloud_driver", lambda p: _FakeDriver(p))
    monkeypatch.setattr(cp_mod, "ensure_panel_ssh_keypair", lambda *_a, **_kw: ("PRIV", "ssh-ed25519 PANELKEY"))
    monkeypatch.setattr(cp_mod, "_wait_tcp_port", lambda *_a, **_kw: True)
    monkeypatch.setattr(cp_mod.time, "sleep", lambda *_a: None)
    monkeypatch.setattr(cp_mod, "deploy_single_node", fake_deploy)
    monkeypatch.setattr(cp_mod, "run_ssh_command", fake_run_ssh)
    monkeypatch.setattr("engines.xray.core.nodes.sync_users_to_node", lambda *_a, **_kw: (True, {"active": 0}))

    res = cp_mod.provision_clean_cloud_node(prov["id"], {"region": "eu-west2", "verify_iran": False}, db_path=xray_db)
    assert res["ok"] is True
    assert res["node"]["identity_id"] == ident_key["id"]
    assert len(injected_calls) == 1
    assert injected_calls[0][0] == "185.181.112.201"
    assert "authorized_keys" in injected_calls[0][3]
    assert k1 in (injected_calls[0][4] or "") and k2 in (injected_calls[0][4] or "")

    # 4) Panel route /xray/api/cloud/ssh-access validates inputs & UI renders picker
    modules_root = tmp_path / "modules"
    mod_dir = modules_root / "xray"
    shutil.copytree(REPO_ROOT / "panel_plugin", mod_dir / "panel_plugin")
    shutil.copytree(REPO_ROOT / "core", mod_dir / "core")
    (mod_dir / "data").mkdir(parents=True, exist_ok=True)
    (mod_dir / "data" / ".installed").write_text("", encoding="utf-8")

    panel_app = create_app(
        {
            "BF_DATA_DIR": tmp_path / "panel_data",
            "BF_MODULES_ROOT": modules_root,
            "BF_BIN_DIR": tmp_path / "bin",
            "BF_CATALOG_FETCH_ENABLED": False,
            "BF_XRAY_DB_PATH": xray_db,
            "BF_XRAY_CONFIG": tmp_path / "xray_cfg.json",
            "TESTING": True,
        }
    )
    c = panel_app.test_client()
    c.post("/setup", data={"server_name": "Main", "username": "admin", "password": "pw", "confirm_password": "pw"})

    # Rejects password-type identity and invalid public keys
    r_bad_id = c.post("/xray/api/cloud/ssh-access", json={"cloud_admin_identity_id": ident_pw["id"]})
    assert r_bad_id.status_code == 400
    r_bad_key = c.post("/xray/api/cloud/ssh-access", json={"cloud_admin_ssh_keys": "garbage-key"})
    assert r_bad_key.status_code == 400

    # Saves valid public key cleanly
    r_ok = c.post("/xray/api/cloud/ssh-access", json={"cloud_admin_identity_id": ident_key["id"], "cloud_admin_ssh_keys": k2})
    assert r_ok.status_code == 200 and r_ok.get_json()["ok"] is True

    # Deleting linked identity cleanly resets cloud_admin_identity_id to None
    delete_ssh_identity(ident_key["id"], db_path=xray_db)
    assert get_settings(xray_db)["cloud_admin_identity_id"] is None

    pg = c.get("/xray/").data
    assert b"xcloud-admin-ident" in pg
    assert b"xcloud-admin-pubkeys" in pg
    assert b"saveCloudAdminSshAccess" in pg


def test_v151_warp_native_bind_timeout_fallback_and_cloud_init_retry(tmp_path: Path, monkeypatch):
    from engines.xray.core import cloud_providers as cp_mod
    from engines.xray.core import nodes as nodes_mod
    from engines.xray.core import ssh_deploy as sd_mod
    from engines.xray.core.db import create_cloud_provider, create_node, update_settings

    # 1) _tcp_preflight falls back to unbound when native bind times out (HostVDS cross-subnet + WARP)
    nodes_mod._bind_route_cache.clear()
    calls = []

    class _DummySock:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

    def fake_create_conn(addr, timeout=6.0, source_address=None):
        calls.append((addr, source_address))
        if source_address is not None:
            raise TimeoutError("timed out via native bind")
        return _DummySock()

    monkeypatch.setattr(sd_mod.socket, "create_connection", fake_create_conn)
    ok_pre, err_pre = sd_mod._tcp_preflight("188.130.207.119", 22, timeout=5.0, bind_ip="185.181.112.137")
    assert ok_pre is True and err_pre == ""
    assert len(calls) == 2 and calls[0][1] == ("185.181.112.137", 0) and calls[1][1] is None
    # And cached as prefer-unbound so resolve_best_bind_ipv4 immediately returns None!
    monkeypatch.setattr(nodes_mod, "detect_native_bind_ipv4", lambda _h="": "185.181.112.137")
    assert nodes_mod.resolve_best_bind_ipv4("188.130.207.119", 22) is None

    # 2) run_ssh_command retries once without -b if bound SSH times out
    nodes_mod._bind_route_cache["188.130.207.200"] = True
    monkeypatch.setattr(sd_mod, "detect_native_bind_ipv4", lambda _h="": "185.181.112.137")
    monkeypatch.setattr(sd_mod, "_find_ssh_bin", lambda: "/usr/bin/ssh")
    monkeypatch.setattr(sd_mod, "ensure_target_mtu_safe", lambda _h: False)
    seen_cmds = []

    class _FakeRes:
        def __init__(self, rc, out, err):
            self.returncode = rc
            self.stdout = out
            self.stderr = err

    def fake_subproc_run(cmd, **_kw):
        seen_cmds.append(list(cmd))
        if "-b" in cmd:
            return _FakeRes(255, "", "ssh: connect to host 188.130.207.200 port 22: Connection timed out")
        return _FakeRes(0, "OK", "")

    monkeypatch.setattr(sd_mod.subprocess, "run", fake_subproc_run)
    rc, out, _err = sd_mod.run_ssh_command("188.130.207.200", 22, "root", "key", "FAKEKEY", "", "echo OK")
    assert rc == 0 and out == "OK"
    assert len(seen_cmds) == 2 and "-b" in seen_cmds[0] and "-b" not in seen_cmds[1]
    assert nodes_mod._bind_route_cache.get("188.130.207.200") is False

    # 3) provision_clean_cloud_node retries once after cloud-init early 'Wrong password or key'
    xray_db = tmp_path / "xray.db"
    update_settings(xray_db, is_installed=1, public_ip="185.181.112.137")
    prov = create_cloud_provider(
        {"name": "HostVDS", "driver": "hostvds", "api_token": "pw", "default_region": "eu-west2", "default_plan": "HostVDS-2"},
        db_path=xray_db,
    )

    class _FakeDriver(cp_mod.CloudDriver):
        def validate(self):
            return True, "ok"

        def create_server(self, name, region, plan, image, ssh_pub_key):
            return True, {"server_id": "hv-55", "ip": "188.130.207.55"}, ""

        def get_server_ip(self, server_id, region=""):
            return "188.130.207.55"

        def delete_server(self, server_id, region=""):
            return True, "deleted"

    deploy_attempts = {"n": 0}

    def fake_deploy(entry, inbound_cfg, db_path=xray_db):
        deploy_attempts["n"] += 1
        if deploy_attempts["n"] == 1:
            return {"ok": False, "error": "Wrong password or key"}
        node = create_node(
            {
                "name": "🇫🇷 Paris 02",
                "host": entry["host"],
                "agent_port": 20960,
                "api_token": "tok",
                "inbounds": [{"id": 1, "port": 443, "remark": "Paris - Apple", "enabled": 1}],
            },
            db_path=db_path,
        )
        return {"ok": True, "node": node}

    monkeypatch.setattr(cp_mod, "get_cloud_driver", lambda p: _FakeDriver(p))
    monkeypatch.setattr(cp_mod, "ensure_panel_ssh_keypair", lambda *_a, **_kw: ("PRIV", "ssh-ed25519 PANELKEY"))
    monkeypatch.setattr(cp_mod, "_wait_tcp_port", lambda *_a, **_kw: True)
    monkeypatch.setattr(cp_mod.time, "sleep", lambda *_a: None)
    monkeypatch.setattr(cp_mod, "deploy_single_node", fake_deploy)
    monkeypatch.setattr("engines.xray.core.nodes.sync_users_to_node", lambda *_a, **_kw: (True, {"active": 0}))

    res = cp_mod.provision_clean_cloud_node(prov["id"], {"region": "eu-west2", "verify_iran": False, "max_retries": 1}, db_path=xray_db)
    assert res["ok"] is True and deploy_attempts["n"] == 2






