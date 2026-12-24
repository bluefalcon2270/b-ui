"""End-to-end test verifying Server Essentials drop-in plugin inside BlueFalcon Server Panel."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

PANEL_REPO = Path(__file__).resolve().parent.parent
REPO_ROOT = PANEL_REPO / "engines" / "essentials"


def test_manifest_is_valid():
    manifest = json.loads(
        (REPO_ROOT / "panel_plugin" / "manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["id"] == "essentials"
    assert manifest["url_prefix"] == "/essentials"
    assert manifest["shortcut"] == "bf-essentials"


@pytest.mark.skipif(
    not (PANEL_REPO / "app" / "__init__.py").is_file(),
    reason="Sibling Panel repo not present",
)
def test_plugin_mounts_cleanly_in_panel_core(tmp_path: Path):
    if str(PANEL_REPO) not in sys.path:
        sys.path.insert(0, str(PANEL_REPO))

    from app import create_app

    modules_root = tmp_path / "modules"
    mod_dir = modules_root / "essentials"
    shutil.copytree(REPO_ROOT / "panel_plugin", mod_dir / "panel_plugin")
    shutil.copytree(REPO_ROOT / "core", mod_dir / "core")
    shutil.copy2(PANEL_REPO / "VERSION", mod_dir / "VERSION")

    auth_keys_file = tmp_path / "authorized_keys"

    panel_app = create_app(
        {
            "BF_DATA_DIR": tmp_path / "data",
            "BF_MODULES_ROOT": modules_root,
            "BF_BIN_DIR": tmp_path / "bin",
            "BF_ESS_AUTH_KEYS_FILE": auth_keys_file,
            "BF_CATALOG_FETCH_ENABLED": False,
            "TESTING": True,
        }
    )

    bf_ext = panel_app.extensions["bluefalcon"]
    assert [p.id for p in bf_ext["loaded_plugins"]] == ["essentials"]
    assert bf_ext["failed_plugins"] == []

    client = panel_app.test_client()

    # Unauthenticated request blocked (redirects to /setup or returns 401)
    assert client.get("/essentials/api/status").status_code in (302, 401)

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

    # Sidebar renders permanent tool tabs with installed green dot (no Tools Management)
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert b"Essentials" in dash.data
    assert b"Tools Management" not in dash.data
    assert b'aria-label="Installed"' in dash.data

    # All Essentials tabs (including legacy update/packages aliases) render 200 extending base.html
    for tab in ("system", "update", "packages", "ssh", "hardening"):
        res = client.get(f"/essentials/?tab={tab}")
        assert res.status_code == 200
        assert b"Essentials" in res.data
        assert b"Deployment Terminal" in res.data
        assert b"bf-info-tip" in res.data
        assert b"Anti-lockout:" not in res.data

    # Status API returns structured JSON with package descriptions and hardening state
    st = client.get("/essentials/api/status")
    assert st.status_code == 200
    data = st.get_json()
    assert len(data["packages"]) >= 17
    assert all("desc" in p and "id" in p for p in data["packages"])
    assert "port" in data["ssh"]
    assert {"bbr", "fail2ban", "ufw", "swap", "ufw_rules"} <= set(data["hardening"].keys())

    # Action input validation (including selective packages & hardening params)
    assert client.post("/essentials/api/action", json={"action": "unknown"}).status_code == 400
    assert client.post("/essentials/api/action", json={"action": "install_selected", "packages": []}).status_code == 400
    assert client.post("/essentials/api/action", json={"action": "install_selected", "packages": ["evil-pkg"]}).status_code == 400
    assert client.post("/essentials/api/action", json={"action": "ufw_allow", "port": "99999", "proto": "tcp"}).status_code == 400
    assert client.post("/essentials/api/action", json={"action": "config_fail2ban", "maxretry": "99", "bantime": "1h"}).status_code == 400
    assert client.post("/essentials/api/action", json={"action": "create_swap", "size": "99"}).status_code == 400
    assert client.post("/essentials/api/action", json={"action": "ssh_set_port", "ssh_port": "99999"}).status_code == 400
    assert client.post("/essentials/api/action", json={"action": "ssh_toggle", "key": "BadKey", "value": "yes"}).status_code == 400

    # SSH Keys CRUD & validation
    assert client.get("/essentials/api/ssh-keys").get_json()["keys"] == []
    assert client.post("/essentials/api/ssh-keys/add", json={"key": "not-a-valid-key"}).status_code == 400
    sample_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl blue@laptop"
    add_k = client.post("/essentials/api/ssh-keys/add", json={"key": sample_key})
    assert add_k.status_code == 200
    assert len(add_k.get_json()["keys"]) == 1
    assert add_k.get_json()["keys"][0]["comment"] == "blue@laptop"
    # Duplicate rejected
    assert client.post("/essentials/api/ssh-keys/add", json={"key": sample_key}).status_code == 400
    # SSH tab renders 3-card layout (SSH Access, Password Login, SSH Key Login)
    ssh_page = client.get("/essentials/?tab=ssh")
    assert b"SSH Access" in ssh_page.data
    assert b"Password Login" in ssh_page.data
    assert b"SSH Key Login" in ssh_page.data
    assert b"blue@laptop" in ssh_page.data
    # System & Packages locks in Table List with Update + Upgrade rows
    sys_page = client.get("/essentials/?tab=system")
    assert b"Update Package Lists" in sys_page.data
    assert b"Upgrade System Packages" in sys_page.data
    assert b"ess-pkg-layout-select" not in sys_page.data
    # Hardening renders interactive Swap slider
    hard_page = client.get("/essentials/?tab=hardening")
    assert b"swap-size-slider" in hard_page.data
    # Delete key cleanly
    del_k = client.post("/essentials/api/ssh-keys/delete", json={"index": 1})
    assert del_k.status_code == 200
    assert del_k.get_json()["keys"] == []

    # SSH password mismatch rejected
    assert client.post(
        "/essentials/api/ssh-password",
        json={"username": "root", "password": "abc", "confirm_password": "xyz"},
    ).status_code == 400
