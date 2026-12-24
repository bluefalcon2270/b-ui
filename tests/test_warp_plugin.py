"""End-to-end test verifying WARP Server drop-in plugin inside BlueFalcon Server Panel."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

PANEL_REPO = Path(__file__).resolve().parent.parent
REPO_ROOT = PANEL_REPO / "engines" / "warp"


def test_manifest_is_valid():
    manifest = json.loads(
        (REPO_ROOT / "panel_plugin" / "manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["id"] == "warp"
    assert manifest["url_prefix"] == "/warp"
    assert manifest["shortcut"] == "bf-warp"


@pytest.mark.skipif(
    not (PANEL_REPO / "app" / "__init__.py").is_file(),
    reason="Sibling Panel repo not present",
)
def test_warp_plugin_mounts_cleanly_in_panel_core(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("BF_WARP_DISABLE_TRACE", "1")
    if str(PANEL_REPO) not in sys.path:
        sys.path.insert(0, str(PANEL_REPO))

    from app import create_app

    modules_root = tmp_path / "modules"
    mod_dir = modules_root / "warp"
    shutil.copytree(REPO_ROOT / "panel_plugin", mod_dir / "panel_plugin")
    shutil.copytree(REPO_ROOT / "core", mod_dir / "core")
    shutil.copy2(PANEL_REPO / "VERSION", mod_dir / "VERSION")

    panel_app = create_app(
        {
            "BF_DATA_DIR": tmp_path / "data",
            "BF_MODULES_ROOT": modules_root,
            "BF_BIN_DIR": tmp_path / "bin",
            "BF_CATALOG_FETCH_ENABLED": False,
            "TESTING": True,
        }
    )

    bf_ext = panel_app.extensions["bluefalcon"]
    assert [p.id for p in bf_ext["loaded_plugins"]] == ["warp"]
    assert bf_ext["failed_plugins"] == []

    client = panel_app.test_client()

    # Unauthenticated plugin API returns clean 401 JSON
    assert client.get("/warp/api/trace").status_code == 401

    # Complete Panel first-run setup
    setup = client.post(
        "/setup",
        data={
            "username": "admin",
            "password": "password123",
            "confirm_password": "password123",
        },
    )
    assert setup.status_code == 302

    # Dashboard sidebar shows WARP tab directly (no Tools Management)
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert b"WARP" in dash.data
    assert b"Tools Management" not in dash.data

    # WARP UI page renders cleanly extending Panel Core's base.html
    page = client.get("/warp/")
    assert page.status_code == 200
    assert b"Server IP" in page.data
    assert b"WARP IP" in page.data
    assert b"bf-info-tip" in page.data
    assert b"Deployment Terminal" in page.data

    # Trace API returns structured JSON including current_target
    tr = client.get("/warp/api/trace")
    assert tr.status_code == 200
    data = tr.get_json()
    assert {"is_installed", "interface_up", "current_target", "v4_vps", "v6_vps", "v4_status", "v6_status"} <= set(data.keys())

    # Action validation rejects invalid target, empty WARP+ key, & unknown actions
    assert client.post("/warp/api/action", json={"action": "install", "target": "9"}).status_code == 400
    assert client.post("/warp/api/action", json={"action": "upgrade_plus", "license": "   "}).status_code == 400
    assert client.post("/warp/api/action", json={"action": "reboot"}).status_code == 400


def test_warp_tcpmss_clamping_rules_present():
    actions_sh = (REPO_ROOT / "core" / "actions.sh").read_text(encoding="utf-8")
    assert "iptables -t mangle -I POSTROUTING 1 -o wgcf -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu" in actions_sh
    assert "ip6tables -t mangle -I POSTROUTING 1 -o wgcf -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu" in actions_sh
    assert 'grep -q "TCPMSS --clamp-mss-to-pmtu"' in actions_sh

