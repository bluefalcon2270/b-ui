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
    assert b'id="xset-tab-advanced"' in xray_pg.data
    assert b'id="nav-servers"' in xray_pg.data
    assert b'id="xray-inbound-modal"' in xray_pg.data
    assert b'id="xray-sni-picker-modal"' in xray_pg.data
    assert b'id="sni-table-body"' in xray_pg.data
    assert b'id="sni-scan-btn"' in xray_pg.data
    assert b'id="sni-reg-btn"' in xray_pg.data
    assert b'id="sni-reg-search"' in xray_pg.data
    assert b'id="sni-add-modal"' in xray_pg.data
    assert b'id="sni-vps-loc-pill"' in xray_pg.data
    assert b'href="/xray/"' in xray_pg.data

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

        # 8) Top-level Servers tab hosts Server fleet & SSH Keys (promoted from Xray Nodes in v1.63)
        pg = c.get("/servers").data
        assert b'id="srv-add-modal"' in pg
        assert b'id="srv-keys-modal"' in pg
        assert b'id="srv-check-all-btn"' in pg
        assert b"submitDeployServers" in pg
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

        # Dedicated Xray tab renders 2 capsule subtabs (Inbounds | Advanced), zero redundant Overview & no Danger Zone
        xpg = c.get("/xray/")
        assert xpg.status_code == 200
        assert b"Xray Overview" not in xpg.data
        assert b"bf-subtabs" in xpg.data
        assert b'id="xset-tab-inbounds"' in xpg.data
        assert b'id="xset-tab-advanced"' in xpg.data
        assert b'id="nav-servers"' in xpg.data
        assert b'id="xset-pane-advanced"' in xpg.data
        assert b'id="xray-adv-btn"' not in xpg.data
        assert b"bf-adv-link" not in xpg.data
        assert b"bf-count-pill" in xpg.data
        assert b"Danger Zone" not in xpg.data
        assert b"xr-table" in xpg.data
        assert b"xray-identities-inline-list" in xpg.data

        # Clean Uninstall lives inside Xray's own Advanced tab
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




def test_v151_warp_native_bind_timeout_fallback(monkeypatch):
    from engines.xray.core import nodes as nodes_mod
    from engines.xray.core import ssh_deploy as sd_mod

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
    monkeypatch.setattr(nodes_mod, "detect_native_bind_ipv4", lambda _h="": "185.181.112.137")
    assert nodes_mod.resolve_best_bind_ipv4("188.130.207.119", 22) is None

    # run_ssh_command retries once without -b if bound SSH times out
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


def test_v152_multi_country_filter_watchdog_and_telegram_alerts(tmp_path: Path, monkeypatch):
    from app import create_app
    from engines.xray.core import watchdog as wd_mod
    from engines.xray.core.db import create_inbound, create_node, get_node, get_settings, update_settings

    xray_db = tmp_path / "xray.db"
    update_settings(
        xray_db,
        is_installed=1,
        public_ip="185.181.112.137",
        watchdog_countries="ir,ru",
        watchdog_min_pass=1,
        watchdog_fail_threshold=2,
        watchdog_notify_telegram=1,
    )
    create_inbound({"remark": "Main Paris", "port": 443, "dest": "www.apple.com:443"}, db_path=xray_db)
    node = create_node(
        {
            "name": "🇫🇷 Paris 01",
            "host": "185.181.112.125",
            "agent_port": 20960,
            "api_token": "tok1",
            "inbounds": [{"id": 1, "port": 443, "remark": "Paris - MS", "enabled": 1}],
        },
        db_path=xray_db,
    )

    # 1) Smart per-user Shared Pool load balancing rotates deterministically
    sample_links = [
        {"node_id": 0, "uri": "vless://a@1.1.1.1:443#Local"},
        {"node_id": 1, "uri": "vless://a@2.2.2.2:443#DE"},
        {"node_id": 2, "uri": "vless://a@3.3.3.3:443#NL"},
        {"node_id": 3, "uri": "vless://a@4.4.4.4:443#FR"},
    ]
    first_servers = {wd_mod.apply_smart_balance_order(sample_links, f"user{i:02d}")[0]["node_id"] for i in range(1, 25)}
    assert len(first_servers) >= 3
    assert wd_mod.apply_smart_balance_order(sample_links, "alice") == wd_mod.apply_smart_balance_order(sample_links, "alice")

    # 2) Multi-country check-host.net test (Iran + Russia) parses per-country pass/fail & blocked_countries
    wd_mod._ch_nodes_cache.clear()
    wd_mod._ch_nodes_fetched_at = 0.0

    def fake_ch_get(url, timeout=10.0):
        if "/nodes/hosts" in url:
            return (
                200,
                {
                    "nodes": {
                        "ir1.node.check-host.net": {"location": ["ir", "Iran", "Tehran"]},
                        "ir3.node.check-host.net": {"location": ["ir", "Iran", "Shiraz"]},
                        "ru1.node.check-host.net": {"location": ["ru", "Russia", "Moscow"]},
                        "ru2.node.check-host.net": {"location": ["ru", "Russia", "SPb"]},
                    }
                },
                "",
            )
        if "/check-tcp?" in url:
            return (
                200,
                {
                    "request_id": "req-multi-1",
                    "nodes": {
                        "ir1.node.check-host.net": [],
                        "ir3.node.check-host.net": [],
                        "ru1.node.check-host.net": [],
                        "ru2.node.check-host.net": [],
                    },
                },
                "",
            )
        if "/check-result/req-multi-1" in url:
            return (
                200,
                {
                    "ir1.node.check-host.net": [{"error": "Connection timed out"}],
                    "ir3.node.check-host.net": [{"error": "Connection timed out"}],
                    "ru1.node.check-host.net": [{"time": 0.042}],
                    "ru2.node.check-host.net": [{"time": 0.038}],
                },
                "",
            )
        return 404, None, "not found"

    monkeypatch.setattr(wd_mod, "_http_get_json", fake_ch_get)
    monkeypatch.setattr(wd_mod.time, "sleep", lambda *_a: None)

    chk = wd_mod.check_host_countries_tcp("185.181.112.125", 443, countries=["ir", "ru"], min_pass=1)
    assert chk["ok"] is True and chk["clean"] is False
    assert chk["blocked_countries"] == ["ir"]
    assert chk["by_country"]["ir"]["passed"] == 0 and chk["by_country"]["ru"]["passed"] == 2
    assert "IR: 0/2 OK" in chk["detail"] and "RU: 2/2 OK" in chk["detail"]

    # 3) Anti-spam Telegram alerts on sweep:
    #    Sweep #1 -> degraded (streak=1 < threshold=2, no alert yet)
    #    Sweep #2 -> filtered (streak=2 >= threshold=2, sends 1 alert!)
    #    Sweep #3 -> still filtered (already notified, ZERO duplicate spam!)
    #    Sweep #4 -> clean again -> sends 1 Recovery alert!
    tg_msgs = []
    monkeypatch.setattr(wd_mod, "_notify_admin_telegram", lambda _pdb, msg: (tg_msgs.append(msg) or True))
    monkeypatch.setattr(wd_mod, "node_request", lambda *_a, **_kw: (True, {"ok": True}))

    state = {"remote_clean": False}

    def fake_multi_check(host, port=443, countries="ir", min_pass=1, timeout=13.0):
        if host == "185.181.112.137":
            return {"ok": True, "clean": True, "blocked_countries": [], "detail": "🇮🇷 IR: 2/2 OK · 🇷🇺 RU: 2/2 OK"}
        if state["remote_clean"]:
            return {"ok": True, "clean": True, "blocked_countries": [], "detail": "🇮🇷 IR: 2/2 OK · 🇷🇺 RU: 2/2 OK"}
        return {"ok": True, "clean": False, "blocked_countries": ["ir"], "detail": "🇮🇷 IR: 0/2 OK · 🇷🇺 RU: 2/2 OK"}

    monkeypatch.setattr(wd_mod, "check_host_countries_tcp", fake_multi_check)

    # Sweep 1: Local clean, Remote degraded (streak 1 -> no Telegram alert)
    ev1 = wd_mod.run_watchdog_sweep(db_path=xray_db)
    assert any(e["node_id"] == 0 and e["status"] == "clean" for e in ev1)
    assert any(e["node_id"] == node["id"] and e["status"] == "degraded" for e in ev1)
    assert len(tg_msgs) == 0

    # Sweep 2: Remote hits threshold=2 -> Filtered + 1 Telegram alert!
    ev2 = wd_mod.run_watchdog_sweep(db_path=xray_db)
    assert any(e["node_id"] == node["id"] and e["status"] == "filtered" and e["notified"] is True for e in ev2)
    assert len(tg_msgs) == 1 and "Filtered" in tg_msgs[0] and "Iran" in tg_msgs[0]

    # Sweep 3: Still filtered -> NO duplicate spam!
    wd_mod.run_watchdog_sweep(db_path=xray_db)
    assert len(tg_msgs) == 1

    # Sweep 4: Recovers -> sends 1 Recovery alert & resets clean_notified!
    state["remote_clean"] = True
    wd_mod.run_watchdog_sweep(db_path=xray_db)
    assert len(tg_msgs) == 2 and "Recovered" in tg_msgs[1]
    assert get_node(node["id"], db_path=xray_db)["clean_notified"] == 0

    # 4) Panel routes & cleaned UI (NO Cloud Auto-Node / Auto-Pool Blueprint, HAS Multi-Country picker!)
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

    r_wd = c.post(
        "/xray/api/watchdog/settings",
        json={
            "sub_smart_balance": True,
            "sub_update_hours": 6,
            "watchdog_enabled": True,
            "watchdog_notify_telegram": True,
            "watchdog_interval_min": 15,
            "watchdog_min_pass": 1,
            "watchdog_fail_threshold": 2,
            "watchdog_countries": ["ir", "ru", "cn"],
        },
    )
    assert r_wd.status_code == 200
    assert r_wd.get_json()["settings"]["watchdog_countries"] == "ir,ru,cn"
    assert get_settings(xray_db)["watchdog_countries"] == "ir,ru,cn"

    pg = c.get("/xray/").data
    pg_str = pg.decode("utf-8")
    # v1.63: Nodes & Filter Check promoted to top-level Servers tab; Xray is cleanly Inbounds | Advanced
    assert 'id="xset-tab-nodes"' not in pg_str
    assert 'id="xset-pane-nodes"' not in pg_str
    assert b"Saved SSH Identities</h2>" not in pg
    assert b"Cloud Auto-Deploy" not in pg
    assert b"Auto-Pool Blueprint" not in pg
    assert b"Cloud Providers (API)" not in pg
    assert 'id="xset-pane-advanced"' in pg_str
    adv_chunk = pg_str[pg_str.index('id="xset-pane-advanced"'):pg_str.index('id="xr-node-float-menu"')]
    assert "bf-row-chk" not in adv_chunk
    assert 'id="xset-block-priv" role="switch"' in adv_chunk
    assert 'id="xwd-smart-bal" role="switch"' in adv_chunk
    r_adv = c.post("/xray/api/settings", json={"sub_smart_balance": 0, "sub_update_hours": 12})
    assert r_adv.status_code == 200
    assert get_settings(xray_db)["sub_smart_balance"] == 0
    assert get_settings(xray_db)["sub_update_hours"] == 12


def test_v159_multi_server_warp_remote_nodes(tmp_path: Path, monkeypatch):
    """v1.59: WARP tab manages Main VPS + Remote Nodes via node_agent /warp/status & /warp/action."""
    import threading
    from app import create_app
    from engines.xray.core.db import create_node, update_settings
    from engines.xray.core.node_agent import create_agent_server

    monkeypatch.setenv("BF_WARP_DISABLE_TRACE", "1")
    monkeypatch.setenv("BF_XRAY_DISABLE_PROBE", "1")

    # Spin up a real local node_agent server with a mock warp_actions.sh & temp wgcf.conf
    agent_dir = tmp_path / "agent"
    agent_dir.mkdir(parents=True, exist_ok=True)
    wgcf_conf = agent_dir / "wgcf.conf"
    fake_script = agent_dir / "warp_actions.sh"
    fake_script.write_text(
        "#!/usr/bin/env bash\n"
        "case \"$1\" in\n"
        f"  install) printf '[Interface]\\nAllowedIPs = 0.0.0.0/0,::/0\\n' > '{wgcf_conf.as_posix()}' ;;\n"
        f"  uninstall) rm -f '{wgcf_conf.as_posix()}' ;;\n"
        "  toggle) echo toggled ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("BF_WARP_SCRIPT", str(fake_script))
    monkeypatch.setenv("BF_WGCF_CONF", str(wgcf_conf))

    srv, _runtime = create_agent_server(
        host="127.0.0.1",
        port=0,
        token="warptok123",
        db_path=agent_dir / "agent.db",
        config_path=agent_dir / "xray.json",
        node_name="🇱🇻 Riga 01",
        public_ip="46.8.230.173",
    )
    agent_port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    try:
        xray_db = tmp_path / "xray.db"
        update_settings(xray_db, is_installed=1, public_ip="185.181.112.137")
        node = create_node(
            {
                "name": "🇱🇻 Riga 01",
                "host": "127.0.0.1",
                "agent_port": agent_port,
                "api_token": "warptok123",
            },
            db_path=xray_db,
        )

        modules_root = tmp_path / "modules"
        for mod in ("warp", "xray"):
            dst = modules_root / mod
            shutil.copytree(PANEL_REPO / "engines" / mod / "panel_plugin", dst / "panel_plugin")
            shutil.copytree(PANEL_REPO / "engines" / mod / "core", dst / "core")
            (dst / "data").mkdir(parents=True, exist_ok=True)
            (dst / "data" / ".installed").write_text("", encoding="utf-8")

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

        # 1) Main WARP page has clean header (separate #warp-server-selector & global #bf-srv-switcher-btn removed)
        main_pg = c.get("/warp/")
        assert main_pg.status_code == 200
        assert b'id="warp-server-selector"' not in main_pg.data
        assert b'id="bf-srv-switcher-btn"' not in main_pg.data

        # 2) Selecting Remote Node renders its WARP setup state (not installed yet)
        node_pg = c.get(f'/warp/?node={node["id"]}')
        assert node_pg.status_code == 200
        assert b"Setup Cloudflare WARP" in node_pg.data
        assert b"46.8.230.173" in node_pg.data

        # 3) Remote trace endpoint proxies cleanly
        tr = c.get(f'/warp/api/trace?node={node["id"]}')
        assert tr.status_code == 200
        assert tr.get_json()["is_installed"] is False

        # 4) Remote WARP install & uninstall actions proxy cleanly (when bash is available)
        if shutil.which("bash"):
            r_inst = c.post(
                "/warp/api/action",
                json={"node_id": node["id"], "action": "install", "target": "3", "license": ""},
            )
            assert r_inst.status_code == 200
            d_inst = r_inst.get_json()
            assert d_inst["ok"] is True and d_inst["remote"] is True
            assert d_inst["trace"]["is_installed"] is True

            node_pg2 = c.get(f'/warp/?node={node["id"]}')
            assert node_pg2.status_code == 200
            assert b"Uninstall WARP on" in node_pg2.data

            r_un = c.post("/warp/api/action", json={"node_id": node["id"], "action": "uninstall"})
            assert r_un.status_code == 200
            assert r_un.get_json()["trace"]["is_installed"] is False

        # 5) _read_warp_actions_b64 resolves cleanly and /warp/api/node-upgrade always returns JSON
        from engines.xray.core.ssh_deploy import _read_warp_actions_b64
        wb64 = _read_warp_actions_b64()
        assert len(wb64) > 100
        r_upg = c.post("/warp/api/node-upgrade", json={"node_id": node["id"]})
        assert r_upg.is_json
        assert r_upg.status_code in (200, 400)
    finally:
        srv.shutdown()
        srv.server_close()


def test_v162_xray_sni_and_warp_defaults(tmp_path: Path):
    """v1.62: warp_outbound defaults to ON (1) and SNI auto-selection combines VPS country + Global."""
    from engines.xray.core.db import get_settings, init_db
    from engines.xray.core.node_agent import XrayNodeRuntime
    from engines.xray.core.sni_catalog import get_region_and_global_candidates, select_best_snis

    # 1) Fresh xray.db defaults warp_outbound to 1
    dbp = tmp_path / "xray_defaults.db"
    init_db(dbp)
    assert get_settings(dbp)["warp_outbound"] == 1

    # 2) Node agent defaults warp_outbound to 1 and omits mark:51820 by default
    rt = XrayNodeRuntime(db_path=tmp_path / "ag.db", config_path=tmp_path / "ag.json", token="tok")
    assert rt.get_settings()["warp_outbound"] == 1
    cfg = rt.build_config()
    direct_out = next(o for o in cfg["outbounds"] if o["tag"] == "direct")
    assert "mark" not in direct_out["streamSettings"]["sockopt"]

    # 3) SNI candidates combine BOTH VPS country + Global and pick top N fastest verified hosts
    cands = get_region_and_global_candidates("France")
    assert "www.scaleway.com" in cands  # France
    assert "www.microsoft.com" in cands  # Global
    fake_verified = {
        "www.scaleway.com": {"ok": True, "latency_ms": 18.0},
        "www.microsoft.com": {"ok": True, "latency_ms": 12.0},
        "www.ovhcloud.com": {"ok": True, "latency_ms": 25.0},
        "www.apple.com": {"ok": False, "latency_ms": 5.0},
    }
    picked = select_best_snis("France", count=2, verified_results=fake_verified)
    assert picked == ["www.microsoft.com", "www.scaleway.com"]

    # 4) Templates default ti-xray-warp checked & expose VPS + Global preset
    ti_html = (PANEL_REPO / "app" / "templates" / "tool_install.html").read_text(encoding="utf-8")
    xr_html = (PANEL_REPO / "engines" / "xray" / "panel_plugin" / "templates" / "xray.html").read_text(encoding="utf-8")
    assert 'id="ti-xray-warp" type="checkbox" checked' in ti_html
    assert "VPS + Global" in ti_html
    assert "VPS + Global" in xr_html


def test_v163_servers_cluster_subserver_proxy_and_bulk_ops(tmp_path: Path, monkeypatch):
    """v1.63: Top-level Servers tab, full b-ui Sub-Server Mode, Header Switcher proxy & Bulk Actions."""
    import threading
    import time
    from werkzeug.serving import make_server
    from app import create_app
    from app.cluster import create_server
    from app.db import set_setting

    monkeypatch.setenv("BF_WARP_DISABLE_TRACE", "1")
    monkeypatch.setenv("BF_SKIP_GEOIP", "1")

    # 1) Spin up a real Sub-Server b-ui instance in Sub-Server Mode (with Xray installed, OpenVPN NOT installed)
    sub_data = tmp_path / "sub_data"
    sub_mods = tmp_path / "sub_mods"
    sub_mods.mkdir(parents=True, exist_ok=True)
    shutil.copytree(PANEL_REPO / "engines" / "xray" / "panel_plugin", sub_mods / "xray" / "panel_plugin")
    shutil.copytree(PANEL_REPO / "engines" / "xray" / "core", sub_mods / "xray" / "core")
    (sub_mods / "xray" / "data").mkdir(parents=True, exist_ok=True)
    (sub_mods / "xray" / "data" / ".installed").write_text("", encoding="utf-8")
    from engines.xray.core.db import update_settings as x_upd
    x_upd(sub_mods / "xray" / "data" / "xray.db", is_installed=1, public_ip="46.8.230.173")

    sub_app = create_app(
        {
            "BF_DATA_DIR": sub_data,
            "BF_MODULES_ROOT": sub_mods,
            "BF_BIN_DIR": tmp_path / "sub_bin",
            "BF_CATALOG_FETCH_ENABLED": False,
            "BF_XRAY_DB_PATH": sub_mods / "xray" / "data" / "xray.db",
            "BF_XRAY_CONFIG": tmp_path / "sub_xray.json",
            "TESTING": True,
        }
    )
    sub_db = sub_data / "panel.db"
    set_setting(sub_db, "subserver_mode", "1")
    set_setting(sub_db, "cluster_token", "super-secret-cluster-tok")
    set_setting(sub_db, "server_name", "Riga SubVPS")

    # Unauthenticated visitor cannot hijack /setup on a Sub-Server
    sub_tc = sub_app.test_client()
    assert sub_tc.get("/setup").status_code == 403
    assert sub_tc.get("/api/cluster/ping").status_code == 401
    ok_ping = sub_tc.get("/api/cluster/ping", headers={"X-BF-Cluster-Token": "super-secret-cluster-tok"})
    assert ok_ping.status_code == 200
    assert ok_ping.get_json()["server_name"] == "Riga SubVPS"

    http_srv = make_server("127.0.0.1", 0, sub_app)
    sub_port = http_srv.server_port
    t = threading.Thread(target=http_srv.serve_forever, daemon=True)
    t.start()

    try:
        # 2) Spin up Main Server (with OpenVPN + Xray installed) and register the real Sub-Server
        main_data = tmp_path / "main_data"
        main_mods = tmp_path / "main_mods"
        main_mods.mkdir(parents=True, exist_ok=True)
        for mod_n in ("openvpn", "xray"):
            shutil.copytree(PANEL_REPO / "engines" / mod_n / "panel_plugin", main_mods / mod_n / "panel_plugin")
            shutil.copytree(PANEL_REPO / "engines" / mod_n / "core", main_mods / mod_n / "core")
            (main_mods / mod_n / "data").mkdir(parents=True, exist_ok=True)
            (main_mods / mod_n / "data" / ".installed").write_text("", encoding="utf-8")
        x_upd(main_mods / "xray" / "data" / "xray.db", is_installed=1, public_ip="185.181.112.137")

        main_app = create_app(
            {
                "BF_DATA_DIR": main_data,
                "BF_MODULES_ROOT": main_mods,
                "BF_BIN_DIR": tmp_path / "main_bin",
                "BF_CATALOG_FETCH_ENABLED": False,
                "BF_XRAY_DB_PATH": main_mods / "xray" / "data" / "xray.db",
                "BF_XRAY_CONFIG": tmp_path / "main_xray.json",
                "TESTING": True,
            }
        )
        c = main_app.test_client()
        c.post("/setup", data={"server_name": "Paris Main", "username": "admin", "password": "pw", "confirm_password": "pw"})

        srv = create_server(
            main_data / "panel.db",
            {
                "name": "🇱🇻 Riga 01",
                "host": "127.0.0.1",
                "panel_port": sub_port,
                "cluster_token": "super-secret-cluster-tok",
                "server_type": "subserver",
                "region": "Latvia",
            },
        )

        # 3) Top-level Servers page & Sidebar link + clean Header (no global switcher) + Capsule Subtabs & Tool Icons
        pg = c.get("/servers")
        assert pg.status_code == 200
        assert b'id="nav-servers"' in pg.data
        assert b'id="bf-srv-switcher-btn"' not in pg.data
        assert b'class="bf-subtabs-wrap"' in pg.data
        assert b'bf-subtab-btn is-active' in pg.data
        assert b'id="srv-manage-sel-btn"' not in pg.data
        assert b'id="srv-icon-templates"' in pg.data
        assert b"Filter Check" in pg.data

        # Sync Sub-Server over real HTTP
        rs = c.post(f'/api/servers/{srv["id"]}/sync')
        assert rs.status_code == 200
        assert rs.get_json()["ok"] is True

        # 4) Switch active server to Sub-Server -> Per-Server routes proxy transparently with inline server pills!
        sw = c.post("/api/servers/active", json={"server_id": srv["id"]})
        assert sw.status_code == 200
        assert sw.get_json()["active_server_id"] == srv["id"]

        # Dashboard proxies to Sub-Server transparently (v1.73: no inline pills — Sub-VPS panels open in new tab)
        dash = c.get("/dashboard")
        assert dash.status_code == 200
        assert b'id="bf-inline-server-pills"' not in dash.data
        assert b"bfFlagImg" in dash.data

        # Global tabs (Users, Servers, Preferences) ALWAYS stay on Main Server
        assert c.get("/users").status_code == 200
        assert c.get("/servers").status_code == 200

        # 5) Unified OpenVPN Fleet Table + Multi-Server Fan-Out on remaining Per-Server tools
        sw_multi = c.post("/api/servers/active", json={"server_ids": [0, srv["id"]]})
        assert sw_multi.status_code == 200
        assert sw_multi.get_json()["active_server_ids"] == [0, srv["id"]]

        # v1.67/v1.68: /openvpn/ ALWAYS renders Main's Unified Fleet Table with 3-level Sync to All checkboxes
        ovpn_fleet_pg = c.get("/openvpn/")
        assert ovpn_fleet_pg.status_code == 200
        assert b'id="ovpn-fleet-table"' in ovpn_fleet_pg.data
        assert b'id="ovpn-fleet-modal"' in ovpn_fleet_pg.data
        assert b'id="ovpn-sync-all-chk"' in ovpn_fleet_pg.data
        for fld in (b"protocol", b"port", b"conn_limit", b"dns", b"cipher", b"mtu", b"ipv6", b"c2c"):
            assert (b'id="ovpn-field-chk-' + fld + b'"') in ovpn_fleet_pg.data
        assert b'id="bf-multi-banner"' not in ovpn_fleet_pg.data

        # v1.71: WireGuard, AmneziaWG & WARP all open Unified Fleet Tables directly when Sub-Servers exist
        wg_multi = c.get("/wireguard/")
        assert wg_multi.status_code == 200
        assert b'id="wg-fleet-table"' in wg_multi.data
        assert b'id="wg-sync-all-chk"' in wg_multi.data
        awg_pg = c.get("/amneziawg/")
        assert awg_pg.status_code == 200
        assert b'id="awg-fleet-table"' in awg_pg.data
        assert b'id="awg-sync-all-chk"' in awg_pg.data
        warp_pg = c.get("/warp/")
        assert warp_pg.status_code == 200
        assert b'id="warp-fleet-table"' in warp_pg.data
        assert b'id="warp-sync-all-chk"' in warp_pg.data

        # Universal Parallel Fan-Out on mutating Per-Server tool request (POST /xray/api/settings across BOTH servers!)
        fan = c.post("/xray/api/settings", json={"block_ads": 1, "warp_outbound": 1})
        assert fan.status_code == 200
        fan_j = fan.get_json()
        assert fan_j["ok"] is True
        assert fan_j["_bf_multi"]["total"] == 2
        assert fan_j["_bf_multi"]["succeeded"] == 2
        from engines.xray.core.db import get_settings as x_get
        assert x_get(main_mods / "xray" / "data" / "xray.db")["block_ads"] == 1
        assert x_get(sub_mods / "xray" / "data" / "xray.db")["block_ads"] == 1

        # Switch back to Main VPS
        assert c.post("/api/servers/active", json={"server_id": 0}).status_code == 200

        # 6) Fleet Bulk Op runs in parallel on Main VPS (0) + Sub-Server (srv["id"])
        rb = c.post("/api/servers/bulk-op", json={"server_ids": [0, srv["id"]], "op": "essentials_install"})
        assert rb.status_code == 200
        job_id = rb.get_json()["job_id"]
        done_job = None
        for _ in range(30):
            st = c.get(f"/api/servers/bulk-op/{job_id}").get_json()
            if st.get("done"):
                done_job = st
                break
            time.sleep(0.1)
        assert done_job is not None
        assert len(done_job["items"]) == 2
        assert all(it["ok"] is True for it in done_job["items"])
        assert (main_mods / "essentials" / "data" / ".installed").is_file()
        assert (sub_mods / "essentials" / "data" / ".installed").is_file()

        # 7) Filter Check settings save cleanly in Servers -> Advanced
        rf = c.post("/api/servers/filter-settings", json={"enabled": 1, "countries": ["ir", "ru"], "interval_min": 15})
        assert rf.status_code == 200
        assert rf.get_json()["filter_settings"]["countries"] == ["ir", "ru"]

        # 8) v1.65 regression checks: opaque switcher dropdown, no duplicate SSH Keys inside Add modal, real run_ssh_command hook
        srv_html = pg.data.decode("utf-8")
        add_modal_chunk = srv_html[srv_html.index('id="srv-add-modal"'):srv_html.index('id="srv-keys-modal"')]
        assert "openSshKeysModal()" not in add_modal_chunk
        css_txt = (PANEL_REPO / "app" / "ui" / "common.css").read_text(encoding="utf-8")
        dd_chunk = css_txt[css_txt.index(".bf-srv-dd-menu"):]
        assert "#121319" in dd_chunk and "var(--bf-surface-1)" not in dd_chunk
        from app.cluster import _load_xray_modules, _rewrite_proxy_location
        xm = _load_xray_modules(main_app.config)
        assert xm is not None and hasattr(xm["ssh"], "run_ssh_command")

        # 9) v1.66 regression checks:
        # 9a) Auth pages are 100% zero-CDN self-contained and define .hidden locally
        for tpl_name in ("login.html", "portal_login.html", "setup.html"):
            t_txt = (PANEL_REPO / "app" / "templates" / tpl_name).read_text(encoding="utf-8")
            assert "cdn.tailwindcss.com" not in t_txt
            assert "bf-auth-top-controls" in t_txt
        auth_css = (PANEL_REPO / "app" / "ui" / "partials" / "auth_styles.html").read_text(encoding="utf-8")
        assert ".hidden { display: none !important; }" in auth_css

        # 9b) Proxying GET /xray (NO trailing slash!) to Sub-Server follows 308 server-side -> 200 OK, zero IP leak!
        assert c.post("/api/servers/active", json={"server_id": srv["id"]}).status_code == 200
        no_slash = c.get("/xray", follow_redirects=False)
        assert no_slash.status_code == 200
        assert "Location" not in no_slash.headers
        assert b'id="xset-tab-inbounds"' in no_slash.data

        # 9c) Any remaining absolute Sub-Server Location header strips VPS2 origin & keeps /admin prefix
        rewritten = _rewrite_proxy_location(
            "http://46.8.230.173:2020/essentials/?tab=ssh",
            {"host": "46.8.230.173", "panel_port": 2020},
            "/admin",
        )
        assert rewritten == "/admin/essentials/?tab=ssh"
        assert c.post("/api/servers/active", json={"server_id": 0}).status_code == 200

        # 10) v1.67 OpenVPN Fleet Table API: list, Sync to All port, independent per-server ports, service & uninstall
        fl0 = c.get("/api/fleet/openvpn")
        assert fl0.status_code == 200
        rows0 = fl0.get_json()["servers"]
        assert len(rows0) == 2
        assert rows0[0]["id"] == 0 and rows0[0]["installed"] is True
        assert rows0[1]["id"] == srv["id"] and rows0[1]["installed"] is False

        # 10a) Sync to All ON: apply identical port 2323 + DNS + 4-device limit across Main + Sub-Server
        ap_sync = c.post(
            "/api/fleet/openvpn/apply",
            json={
                "targets": [{"server_id": 0, "port": 2323}, {"server_id": srv["id"], "port": 2323}],
                "protocol": "udp",
                "dns": "9.9.9.9",
                "dns2": "149.112.112.112",
                "conn_limit": "4",
                "cipher": "AES-256-GCM",
                "mssfix": 1240,
                "ipv6": "1",
                "client_to_client": "0",
            },
        )
        assert ap_sync.status_code == 200
        j_sync = ap_sync.get_json()
        assert j_sync["ok"] is True and j_sync["succeeded"] == 2 and j_sync["failed"] == 0
        s_after_sync = {s["id"]: s for s in j_sync["servers"]}
        assert s_after_sync[0]["installed"] is True and s_after_sync[0]["port"] == 2323 and s_after_sync[0]["max_clients"] == 4
        assert s_after_sync[srv["id"]]["installed"] is True and s_after_sync[srv["id"]]["port"] == 2323 and s_after_sync[srv["id"]]["dns"] == "9.9.9.9"

        # 10b) v1.68 3-Level Sync to All: independent per-server overrides across EVERY field in one bulk apply!
        ap_indep = c.post(
            "/api/fleet/openvpn/apply",
            json={
                "targets": [
                    {
                        "server_id": 0,
                        "protocol": "udp",
                        "port": 1194,
                        "conn_limit": "2",
                        "dns": "1.1.1.1",
                        "dns2": "1.0.0.1",
                        "cipher": "AES-256-GCM",
                        "mssfix": 1240,
                        "ipv6": "1",
                        "client_to_client": "0",
                    },
                    {
                        "server_id": srv["id"],
                        "protocol": "tcp",
                        "port": 2343,
                        "conn_limit": "unlimited",
                        "dns": "8.8.8.8",
                        "dns2": "8.8.4.4",
                        "cipher": "CHACHA20-POLY1305",
                        "mssfix": 1300,
                        "ipv6": "0",
                        "client_to_client": "1",
                    },
                ],
            },
        )
        assert ap_indep.status_code == 200
        s_after_ind = {s["id"]: s for s in ap_indep.get_json()["servers"]}
        assert s_after_ind[0]["port"] == 1194 and s_after_ind[0]["protocol"] == "udp" and s_after_ind[0]["max_clients"] == 2 and s_after_ind[0]["dns"] == "1.1.1.1"
        assert (
            s_after_ind[srv["id"]]["port"] == 2343
            and s_after_ind[srv["id"]]["protocol"] == "tcp"
            and s_after_ind[srv["id"]]["max_clients"] == 0
            and s_after_ind[srv["id"]]["dns"] == "8.8.8.8"
            and s_after_ind[srv["id"]]["cipher"] == "CHACHA20-POLY1305"
            and s_after_ind[srv["id"]]["mtu"] == 1300
            and s_after_ind[srv["id"]]["ipv6"] == 0
            and s_after_ind[srv["id"]]["client_to_client"] == 1
        )

        # 10c) Fleet service action & uninstall on Sub-Server only (Main stays installed)
        svc_r = c.post("/api/fleet/openvpn/service", json={"server_ids": [0, srv["id"]], "action": "restart"})
        assert svc_r.status_code == 200
        assert svc_r.get_json()["succeeded"] == 2

        un_r = c.post("/api/fleet/openvpn/uninstall", json={"server_ids": [srv["id"]]})
        assert un_r.status_code == 200
        s_after_un = {s["id"]: s for s in un_r.get_json()["servers"]}
        assert s_after_un[0]["installed"] is True
        assert s_after_un[srv["id"]]["installed"] is False

        # 11) v1.69 regression check: .scroll-toggle.on overrides .scroll-toggle.off in common.css
        assert css_txt.index(".scroll-toggle.off {") < css_txt.index(".scroll-toggle.on {")
        assert css_txt.index(".scroll-toggle.off .thumb") < css_txt.index(".scroll-toggle.on .thumb")
        pref_txt = (PANEL_REPO / "app" / "templates" / "preferences.html").read_text(encoding="utf-8")
        assert "sw.classList.toggle('off', !on);" in pref_txt
        assert "btn.classList.toggle('off', !nextOn);" in pref_txt

        # 12) v1.71 End-to-End Unified Fleet API for WireGuard, AmneziaWG, and WARP across Main + Sub-Server
        # 12a) WireGuard: independent per-server port & DNS + service + Sub-Server uninstall
        wg_ap = c.post(
            "/api/fleet/wireguard/apply",
            json={
                "targets": [
                    {"server_id": 0, "port": 51820, "dns": "1.1.1.1", "dns2": "1.0.0.1"},
                    {"server_id": srv["id"], "port": 51999, "dns": "9.9.9.9", "dns2": ""},
                ]
            },
        )
        assert wg_ap.status_code == 200
        wg_map = {s["id"]: s for s in wg_ap.get_json()["servers"]}
        assert wg_map[0]["installed"] is True and wg_map[0]["port"] == 51820 and wg_map[0]["dns"] == "1.1.1.1"
        assert wg_map[srv["id"]]["installed"] is True and wg_map[srv["id"]]["port"] == 51999 and wg_map[srv["id"]]["dns"] == "9.9.9.9"
        assert c.post("/api/fleet/wireguard/service", json={"server_ids": [0, srv["id"]], "action": "restart"}).status_code == 200
        wg_un = c.post("/api/fleet/wireguard/uninstall", json={"server_ids": [srv["id"]]})
        assert wg_un.status_code == 200
        assert {s["id"]: s for s in wg_un.get_json()["servers"]}[srv["id"]]["installed"] is False

        # 12b) AmneziaWG: independent per-server stealth_mode, port, DNS & i1_mode + service + Sub-Server uninstall
        awg_ap = c.post(
            "/api/fleet/amneziawg/apply",
            json={
                "targets": [
                    {"server_id": 0, "stealth_mode": "awg31", "port": 51821, "dns": "1.1.1.1", "dns2": "1.0.0.1", "i1_mode": "quic", "i1_sni": "www.apple.com"},
                    {"server_id": srv["id"], "stealth_mode": "awg20", "port": 52111, "dns": "8.8.8.8", "dns2": "8.8.4.4", "i1_mode": "stun", "i1_sni": "www.microsoft.com"},
                ]
            },
        )
        assert awg_ap.status_code == 200
        awg_map = {s["id"]: s for s in awg_ap.get_json()["servers"]}
        assert awg_map[0]["stealth_mode"] == "awg31" and awg_map[0]["port"] == 51821 and awg_map[0]["i1_mode"] == "quic"
        assert awg_map[srv["id"]]["stealth_mode"] == "awg20" and awg_map[srv["id"]]["port"] == 52111 and awg_map[srv["id"]]["i1_mode"] == "stun"
        assert c.post("/api/fleet/amneziawg/service", json={"server_ids": [0, srv["id"]], "action": "restart"}).status_code == 200
        awg_un = c.post("/api/fleet/amneziawg/uninstall", json={"server_ids": [srv["id"]]})
        assert awg_un.status_code == 200
        assert {s["id"]: s for s in awg_un.get_json()["servers"]}[srv["id"]]["installed"] is False

        # 12c) Cloudflare WARP: independent per-server Routing Mode & WARP+ key + stop/start + Sub-Server uninstall
        warp_ap = c.post(
            "/api/fleet/warp/apply",
            json={
                "targets": [
                    {"server_id": 0, "target": "3", "license": ""},
                    {"server_id": srv["id"], "target": "1", "license": "PRO-KEY-123"},
                ]
            },
        )
        assert warp_ap.status_code == 200
        w_map = {s["id"]: s for s in warp_ap.get_json()["servers"]}
        assert w_map[0]["installed"] is True and w_map[0]["current_target"] == "3" and w_map[0]["is_plus"] is False
        assert w_map[srv["id"]]["installed"] is True and w_map[srv["id"]]["current_target"] == "1" and w_map[srv["id"]]["is_plus"] is True
        w_stop = c.post("/api/fleet/warp/service", json={"server_ids": [srv["id"]], "action": "stop"})
        assert w_stop.status_code == 200
        assert {s["id"]: s for s in w_stop.get_json()["servers"]}[srv["id"]]["running"] is False
        w_un = c.post("/api/fleet/warp/uninstall", json={"server_ids": [srv["id"]]})
        assert w_un.status_code == 200
        assert {s["id"]: s for s in w_un.get_json()["servers"]}[srv["id"]]["installed"] is False

        # 13) v1.72 checks: auto-naming (<Flag> <City> 01/02), live resources API (Main + Sub), Primary rename,
        #     Filter Status column, Telegram Bot Filter Alerts, and header spacing fix
        from app.cluster import country_code_to_flag, format_auto_server_name
        assert country_code_to_flag("FR") == "🇫🇷"
        seen_names: set[str] = set()
        assert format_auto_server_name("Paris", "France", "FR", "1.2.3.4", seen_names) == "🇫🇷 Paris 01"
        assert format_auto_server_name("Paris", "France", "FR", "1.2.3.5", seen_names) == "🇫🇷 Paris 02"

        r_res0 = c.get("/api/servers/0/resources")
        assert r_res0.status_code == 200 and r_res0.get_json()["ok"] is True
        assert "cpu_percent" in r_res0.get_json()
        r_res1 = c.get(f'/api/servers/{srv["id"]}/resources')
        assert r_res1.status_code == 200 and r_res1.get_json()["ok"] is True
        assert "ram_percent" in r_res1.get_json()

        r_ren0 = c.post("/api/servers/0", json={"name": "🇫🇷 Paris 01"})
        assert r_ren0.status_code == 200 and r_ren0.get_json()["main"]["name"] == "🇫🇷 Paris 01"

        srv_pg2 = c.get("/servers").data.decode("utf-8")
        assert "Filter Status" in srv_pg2
        assert 'id="srv-res-modal"' in srv_pg2
        assert "runSingleServerUpdate(" in srv_pg2
        assert "Open Dashboard" not in srv_pg2
        assert 'id="sf-tg-sw"' not in srv_pg2

        tg_tpl = (PANEL_REPO / "engines" / "telegram" / "panel_plugin" / "templates" / "telegram.html").read_text(encoding="utf-8")
        assert 'id="tg-alert-filter"' in tg_tpl
        theme_css = (PANEL_REPO / "app" / "ui" / "themes" / "apple_glass" / "theme.css").read_text(encoding="utf-8")
        hdr_chunk = theme_css[theme_css.index(".bf-slim-header {"):theme_css.index("html[data-mode=\"light\"] .bf-slim-header")]
        assert "position: sticky;" in hdr_chunk and "top: 14px;" in hdr_chunk
        common_css_txt = (PANEL_REPO / "app" / "ui" / "common.css").read_text(encoding="utf-8")
        assert "overflow-x: clip;" in common_css_txt

        # 14) v1.73 checks: local inline SVG country flags, clean Add Server modal, 1-click SSO new-tab open,
        #     and Panel Login viewer/updater on Primary + Sub-Server
        assert "bfFlagImg" in srv_pg2
        assert 'id="srv-login-modal"' in srv_pg2
        assert "openServerPanelNewTab(" in srv_pg2
        assert "Open ↗" in srv_pg2
        assert 'id="srv-add-puser"' in srv_pg2
        assert 'id="srv-add-ppass"' in srv_pg2
        assert 'id="srv-add-warp-sw"' not in srv_pg2
        assert 'id="srv-add-xray-sw"' not in srv_pg2

        # 14a) Primary panel-login viewer returns URL, port, username
        pl0 = c.get("/api/servers/0/panel-login")
        assert pl0.status_code == 200
        pl0_j = pl0.get_json()
        assert pl0_j["ok"] is True and pl0_j["is_main"] is True and pl0_j["username"] == "admin"

        # 14b) Sub-Server panel-login update creates/updates real admin credentials & stores encrypted password in Main
        pl1_set = c.post(f'/api/servers/{srv["id"]}/panel-login', json={"username": "subadmin", "password": "SubPass!2026"})
        assert pl1_set.status_code == 200 and pl1_set.get_json()["ok"] is True
        pl1_get = c.get(f'/api/servers/{srv["id"]}/panel-login')
        assert pl1_get.status_code == 200
        pl1_j = pl1_get.get_json()
        assert pl1_j["username"] == "subadmin" and pl1_j["password"] == "SubPass!2026"

        # 14c) 1-click SSO open-url mints a single-use ticket that signs into Sub-Server and redirects to dashboard
        ou = c.get(f'/api/servers/{srv["id"]}/open-url')
        assert ou.status_code == 200
        ou_j = ou.get_json()
        assert ou_j["ok"] is True and ou_j["sso"] is True and "/cluster-sso?t=" in ou_j["url"]
        ticket = ou_j["url"].split("/cluster-sso?t=", 1)[1]

        sub_browser = sub_app.test_client()
        sso_r = sub_browser.get(f"/cluster-sso?t={ticket}", follow_redirects=False)
        assert sso_r.status_code == 302 and "/dashboard" in sso_r.headers["Location"]
        assert sub_browser.get("/dashboard").status_code == 200
        # Reusing the same single-use ticket must be rejected
        assert sub_app.test_client().get(f"/cluster-sso?t={ticket}").status_code == 403

        # 15) v1.74 checks: Unified Multi-Server Users (create/config/download/toggle/update/delete across Main + Sub-Server),
        #     OpenVPN duplicate-cn fix, and default admin/admin in Add Sub-Server modal
        ov_re = c.post(
            "/api/fleet/openvpn/apply",
            json={
                "targets": [
                    {"server_id": 0, "protocol": "udp", "port": 1194, "dns": "1.1.1.1", "dns2": "1.0.0.1", "conn_limit": "2", "cipher": "AES-256-GCM", "mssfix": 1240, "ipv6": 1, "client_to_client": 0},
                    {"server_id": srv["id"], "protocol": "udp", "port": 1195, "dns": "1.1.1.1", "dns2": "1.0.0.1", "conn_limit": "2", "cipher": "AES-256-GCM", "mssfix": 1240, "ipv6": 1, "client_to_client": 0},
                ]
            },
        )
        assert ov_re.status_code == 200 and ov_re.get_json()["succeeded"] == 2
        assert c.post(f'/api/servers/{srv["id"]}/sync').status_code == 200

        # Ensure mock .ovpn config files exist when provisioning on Windows test env
        from engines.openvpn.core.db import get_client as ovpn_get_client

        usr_pg = c.get("/users").data.decode("utf-8")
        assert "FLEET_PROTO_CHOICES" in usr_pg
        assert 'id="uni-add-srv-proto-wrap"' in usr_pg
        assert 'id="uni-edit-srv-proto-wrap"' in usr_pg

        # Create multi-server user on Main (0) + Sub-Server (srv["id"]) with max_devices=3
        cr = c.post(
            "/api/users",
            json={
                "username": "multi_alice",
                "password": "AlicePass123",
                "protocols": ["openvpn"],
                "server_protocols": {"openvpn": [0, srv["id"]]},
                "data_limit_gb": 25,
                "exp_days": 30,
                "max_devices": 3,
            },
        )
        assert cr.status_code == 200 and cr.get_json()["ok"] is True
        mu = cr.get_json()["user"]
        mu_id = mu["id"]
        assert mu["server_protocols"]["openvpn"] == [0, srv["id"]]

        # Verify OpenVPN peer exists in BOTH Main DB and Sub-Server DB with max_devices=3
        main_ovpn_db = main_mods / "openvpn" / "data" / "openvpn.db"
        sub_ovpn_db = sub_mods / "openvpn" / "data" / "openvpn.db"
        assert ovpn_get_client("multi_alice", db_path=main_ovpn_db)["max_devices"] == 3
        assert ovpn_get_client("multi_alice", db_path=sub_ovpn_db)["max_devices"] == 3

        # Write sample .ovpn files on both Main & Sub-Server so config & download endpoints can serve them
        (main_mods / "openvpn" / "configs").mkdir(parents=True, exist_ok=True)
        (sub_mods / "openvpn" / "configs").mkdir(parents=True, exist_ok=True)
        (main_mods / "openvpn" / "configs" / "multi_alice.ovpn").write_text("client\nremote 185.181.112.137 1194\n", encoding="utf-8")
        (sub_mods / "openvpn" / "configs" / "multi_alice.ovpn").write_text("client\nremote 46.8.230.173 1195\n", encoding="utf-8")

        cfg_r = c.get(f"/api/users/{mu_id}/config")
        assert cfg_r.status_code == 200
        cfg_ov = next(x for x in cfg_r.get_json()["configs"] if x["protocol"] == "openvpn")
        assert len(cfg_ov["servers"]) == 2
        assert {s["server_id"] for s in cfg_ov["servers"]} == {0, srv["id"]}

        dl_sub = c.get(f'/api/users/{mu_id}/download/openvpn?server_id={srv["id"]}')
        assert dl_sub.status_code == 200
        assert b"remote 46.8.230.173 1195" in dl_sub.data

        # Pause & resume syncs to Sub-Server OpenVPN DB
        assert c.post(f"/api/users/{mu_id}/toggle").status_code == 200
        assert ovpn_get_client("multi_alice", db_path=sub_ovpn_db)["status"] == "paused"
        assert c.post(f"/api/users/{mu_id}/toggle").status_code == 200
        assert ovpn_get_client("multi_alice", db_path=sub_ovpn_db)["status"] == "active"

        # Update max_devices & remove Main VPS (keeping only Sub-Server)
        up_r = c.post(
            f"/api/users/{mu_id}",
            json={
                "protocols": ["openvpn"],
                "server_protocols": {"openvpn": [srv["id"]]},
                "max_devices": 1,
                "password": "NewAlice99",
            },
        )
        assert up_r.status_code == 200 and up_r.get_json()["ok"] is True
        assert ovpn_get_client("multi_alice", db_path=main_ovpn_db) is None
        sub_after = ovpn_get_client("multi_alice", db_path=sub_ovpn_db)
        assert sub_after is not None and sub_after["max_devices"] == 1 and sub_after["password"] == "NewAlice99"

        # Delete user syncs removal to Sub-Server too
        assert c.post(f"/api/users/{mu_id}/delete").status_code == 200
        assert ovpn_get_client("multi_alice", db_path=sub_ovpn_db) is None

        # Verify OpenVPN duplicate-cn fix & default admin/admin in Add Sub-Server modal
        ov_sh = (PANEL_REPO / "engines" / "openvpn" / "core" / "setup_server.sh").read_text(encoding="utf-8")
        assert 'if [[ "${CONN_LIMIT}" != "1" ]]; then' not in ov_sh
        assert 'echo "duplicate-cn" >> /etc/openvpn/server/server.conf' in ov_sh
        srv_tpl = (PANEL_REPO / "app" / "templates" / "servers.html").read_text(encoding="utf-8")
        assert 'id="srv-add-puser" type="text" value="admin"' in srv_tpl
        assert 'id="srv-add-ppass" type="text" value="admin"' in srv_tpl

        # 16) v1.75 checks: Multi-Server Dashboard Monitor (Compact Bars + Charts + 1s/2s/5s) & Multi-Server Essentials
        fl_list = c.get("/api/fleet/servers-list")
        assert fl_list.status_code == 200
        assert {s["id"] for s in fl_list.get_json()["servers"]} == {0, srv["id"]}

        fl_res = c.get(f'/api/fleet/resources?ids=0,{srv["id"]}')
        assert fl_res.status_code == 200
        fl_res_map = {s["id"]: s for s in fl_res.get_json()["servers"]}
        assert fl_res_map[0]["online"] is True and fl_res_map[srv["id"]]["online"] is True
        assert "disk_percent" in fl_res_map[srv["id"]] and "ram_percent" in fl_res_map[srv["id"]]

        dash_tpl = (PANEL_REPO / "app" / "templates" / "dashboard.html").read_text(encoding="utf-8")
        assert 'id="dash-monitor-bar"' in dash_tpl
        assert 'id="dash-graphs-view"' in dash_tpl
        assert 'id="dash-range-sel"' in dash_tpl
        assert 'id="dash-refresh-sel"' in dash_tpl

        # Multi-server Essentials: create mixed state (nano on Main only), verify status, then sync nano+htop+BBR to both
        assert c.post("/api/fleet/essentials/action", json={"server_ids": [0], "action": "install_selected", "packages": ["nano"]}).status_code == 200
        ess_st1 = c.get(f'/api/fleet/essentials/status?ids=0,{srv["id"]}')
        assert ess_st1.status_code == 200
        es1_map = {s["id"]: s for s in ess_st1.get_json()["servers"]}
        assert next(p for p in es1_map[0]["packages"] if p["id"] == "nano")["installed"] is True
        assert next(p for p in es1_map[srv["id"]]["packages"] if p["id"] == "nano")["installed"] is False

        ess_act = c.post(
            "/api/fleet/essentials/action",
            json={"server_ids": [0, srv["id"]], "action": "install_selected", "packages": ["nano", "htop"]},
        )
        assert ess_act.status_code == 200 and ess_act.get_json()["succeeded"] == 2
        assert c.post("/api/fleet/essentials/action", json={"server_ids": [0, srv["id"]], "action": "enable_bbr"}).status_code == 200

        test_pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKeyBlueFalcon1234567890ABCD blue@pc"
        assert c.post("/api/fleet/essentials/ssh-key", json={"server_ids": [0], "op": "add", "key": test_pubkey}).status_code == 200
        assert c.post("/api/fleet/essentials/ssh-key", json={"server_ids": [srv["id"]], "op": "add", "key": test_pubkey}).status_code == 200
        ess_st2 = c.get(f'/api/fleet/essentials/status?ids=0,{srv["id"]}')
        es2_map = {s["id"]: s for s in ess_st2.get_json()["servers"]}
        assert next(p for p in es2_map[srv["id"]]["packages"] if p["id"] == "nano")["installed"] is True
        assert es2_map[0]["hardening"]["bbr"] == "enabled" and es2_map[srv["id"]]["hardening"]["bbr"] == "enabled"
        assert any(k["raw"] == test_pubkey for k in es2_map[0]["ssh_keys"])
        assert any(k["raw"] == test_pubkey for k in es2_map[srv["id"]]["ssh_keys"])

        assert c.post("/api/fleet/essentials/ssh-key", json={"server_ids": [0, srv["id"]], "op": "delete", "raw": test_pubkey}).status_code == 200
        assert c.post("/api/fleet/essentials/ssh-password", json={"server_ids": [0, srv["id"]], "username": "root", "password": "NewRootPass123", "confirm_password": "NewRootPass123"}).status_code == 200

        ess_tpl = (PANEL_REPO / "engines" / "essentials" / "panel_plugin" / "templates" / "essentials.html").read_text(encoding="utf-8")
        assert 'id="ess-fleet-bar"' in ess_tpl
        assert 'id="ess-fleet-result"' in ess_tpl
        assert "syncEssFleetKeyToMissing(" in ess_tpl

        # 17) v1.76–v1.79 checks: Single-Server normal Dashboard proxy for Sub-Servers + unified top Time Range + 6-column Live Server Graphs
        fh0 = c.get("/api/fleet/sysinfo/history?server_id=0&range=1m")
        assert fh0.status_code == 200 and fh0.get_json().get("current") is not None
        fh1 = c.get(f'/api/fleet/sysinfo/history?server_id={srv["id"]}&range=1m')
        assert fh1.status_code == 200 and fh1.get_json().get("current") is not None
        assert "table-layout: fixed;" in dash_tpl
        assert "dash-net-spark-box" in dash_tpl
        assert "dash-net-overlay" in dash_tpl
        assert "repeating-linear-gradient" not in dash_tpl
        assert "_renderNetSparkSvg(" in dash_tpl

        # 18) v1.78–v1.79 checks: Fleet History API + Unified Top Time Range + 6-Column Live Graphs only (Memory & Swap split)
        frh = c.get(f'/api/fleet/resources/history?ids=0,{srv["id"]}&range=1h')
        assert frh.status_code == 200
        frh_j = frh.get_json()
        assert frh_j["ok"] is True and frh_j["range"] == "1h"
        frh_map = {s["id"]: s for s in frh_j["servers"]}
        assert frh_map[0]["online"] is True and len(frh_map[0]["points"]) >= 1
        assert frh_map[srv["id"]]["online"] is True and len(frh_map[srv["id"]]["points"]) >= 1
        assert 'id="dash-range-sel"' in dash_tpl
        assert 'id="dash-graphs-view"' in dash_tpl
        assert "<th>Memory</th>" in dash_tpl and "<th>Swap</th>" in dash_tpl and "<th>Storage</th>" in dash_tpl
        assert "renderDashCompactGraphs(" in dash_tpl
        assert 'id="dash-bars-view"' not in dash_tpl
        assert 'id="dash-cards-view"' not in dash_tpl
        assert 'id="dash-multi-charts-view"' not in dash_tpl
        assert 'id="dash-view-seg"' not in dash_tpl
        assert 'id="range-sel-resources"' not in dash_tpl
        assert 'id="range-sel-network"' not in dash_tpl
        # 19) v1.82 checks: Sticky Top Header + Separate Sub-Tabs + Centered Dashboard Servers + Bottom System Info Strip
        assert "dash-mon-center" in dash_tpl
        assert dash_tpl.index('id="host-overview-bar"') > dash_tpl.index('id="net-section-root"')
        for tpl_rel in (
            "app/templates/preferences.html",
            "app/templates/servers.html",
            "engines/essentials/panel_plugin/templates/essentials.html",
            "engines/xray/panel_plugin/templates/xray.html",
            "engines/telegram/panel_plugin/templates/telegram.html",
        ):
            t_txt = (PANEL_REPO / tpl_rel).read_text(encoding="utf-8")
            assert "bf-subtabs-wrap" in t_txt, f"Missing bf-subtabs-wrap in {tpl_rel}"

        # 20) v1.83 checks: Unified .bf-fleet-bar (Dashboard + Essentials), .bf-mobile-cards across all tables, & Xray SVG flags
        assert ".bf-fleet-bar {" in common_css_txt and ".bf-mobile-cards" in common_css_txt
        assert "bf-fleet-bar" in dash_tpl and "bf-srv-chip" in dash_tpl
        assert 'data-label="CPU"' in dash_tpl and 'data-label="Network"' in dash_tpl
        assert "bf-fleet-bar" in ess_tpl and "bf-srv-chip" in ess_tpl
        for mc_rel in (
            "app/templates/servers.html",
            "engines/warp/panel_plugin/templates/warp.html",
            "engines/openvpn/panel_plugin/templates/openvpn.html",
            "engines/wireguard/panel_plugin/templates/wireguard.html",
            "engines/amneziawg/panel_plugin/templates/amneziawg.html",
            "engines/xray/panel_plugin/templates/xray.html",
            "engines/telegram/panel_plugin/templates/telegram.html",
        ):
            mc_txt = (PANEL_REPO / mc_rel).read_text(encoding="utf-8")
            assert "bf-mobile-cards" in mc_txt, f"Missing bf-mobile-cards in {mc_rel}"
        xr_tpl = (PANEL_REPO / "engines" / "xray" / "panel_plugin" / "templates" / "xray.html").read_text(encoding="utf-8")
        assert "bfFlagImg" in xr_tpl

        # 21) v1.84 checks: WARP core/actions.sh resolution (even if data/ exists without core/) + SVG flags in all 4 Fleet modals
        from app.routes.cluster_api import _resolve_engine_dir, _resolve_ovpn_dir
        capi_src = (PANEL_REPO / "app" / "routes" / "cluster_api.py").read_text(encoding="utf-8")
        assert "warp_actions.sh" not in capi_src
        assert 'core" / "actions.sh"' in capi_src
        data_only_mods = tmp_path / "data_only_mods"
        for eng in ("warp", "openvpn", "wireguard", "amneziawg", "essentials"):
            (data_only_mods / eng / "data").mkdir(parents=True, exist_ok=True)
        assert (_resolve_engine_dir(data_only_mods, "warp") / "core" / "actions.sh").is_file()
        assert (_resolve_ovpn_dir(data_only_mods) / "core" / "setup_server.sh").is_file()
        assert (_resolve_engine_dir(data_only_mods, "wireguard") / "core" / "setup_server.sh").is_file()
        assert (_resolve_engine_dir(data_only_mods, "amneziawg") / "core" / "setup_server.sh").is_file()
        assert (_resolve_engine_dir(data_only_mods, "essentials") / "core" / "actions.sh").is_file()
        for mod_rel, fn in (
            ("engines/warp/panel_plugin/templates/warp.html", "_wFlagName("),
            ("engines/openvpn/panel_plugin/templates/openvpn.html", "_ovpnFlagName("),
            ("engines/wireguard/panel_plugin/templates/wireguard.html", "_wgFlagName("),
            ("engines/amneziawg/panel_plugin/templates/amneziawg.html", "_awgFlagName("),
        ):
            assert fn in (PANEL_REPO / mod_rel).read_text(encoding="utf-8")

        # 22) v1.85 checks: Dynamic Fleet install never triggers Flask register_blueprint AssertionError,
        #     locked Row-1 mobile card CSS Grid, WARP IPv4+IPv6 table, and Multi-Server Live Deployment Terminal streaming
        warp_apply_stream = c.post(
            "/api/fleet/warp/apply",
            json={"stream": True, "targets": [{"server_id": 0, "target": "3"}, {"server_id": srv["id"], "target": "3"}]},
        )
        assert warp_apply_stream.status_code == 200 and warp_apply_stream.get_json()["streamed"] is True
        term_data = {}
        for _ in range(40):
            tr = c.get("/api/terminal")
            assert tr.status_code == 200
            term_data = tr.get_json()
            if not term_data.get("running") and term_data.get("fleet_servers"):
                break
            time.sleep(0.1)
        assert len(term_data.get("fleet_servers") or []) == 2
        assert all(s["status"] == "ok" for s in term_data["fleet_servers"])
        assert all(len(s.get("log") or "") > 10 for s in term_data["fleet_servers"])

        # Visiting /warp right after mid-session Fleet install (without restart) must render 200 cleanly (no ISOLATED / AssertionError)
        wp_after = c.get("/warp")
        assert wp_after.status_code == 200
        assert b"Plugin Isolation Warning" not in wp_after.data
        assert b"register_blueprint" not in wp_after.data
        assert b"WARP IP" in wp_after.data and b"Server IP" in wp_after.data

        # Locked Row-1 mobile card grid + Multi-Server Terminal Tabs in base.html
        assert "grid-row: 1;" in common_css_txt
        base_tpl = (PANEL_REPO / "app" / "templates" / "base.html").read_text(encoding="utf-8")
        assert 'id="global-term-srv-tabs"' in base_tpl and "bfSelectTermServerTab" in base_tpl
    finally:
        http_srv.shutdown()



