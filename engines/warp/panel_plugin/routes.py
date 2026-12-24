"""Drop-in Flask Blueprint for BlueFalcon WARP Server."""

from __future__ import annotations

import base64
import importlib.util
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from flask import Blueprint, Flask, current_app, jsonify, render_template, request

PLUGIN_DIR = Path(__file__).resolve().parent
MODULE_DIR = PLUGIN_DIR.parent
ACTIONS_SCRIPT = MODULE_DIR / "core" / "actions.sh"
WGCF_CONF = Path("/etc/wireguard/wgcf.conf")
CF_TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"


def _run_quick(cmd: list[str], timeout: float = 3.0) -> str:
    if not shutil.which(cmd[0]):
        return ""
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return (res.stdout or "").strip()
    except Exception:  # noqa: BLE001
        return ""


def _get_default_iface() -> str:
    for family in ("-4", "-6"):
        out = _run_quick(["ip", family, "route", "show", "table", "main"])
        for line in out.splitlines():
            if line.startswith("default"):
                parts = line.split()
                if "dev" in parts:
                    idx = parts.index("dev")
                    if idx + 1 < len(parts):
                        return parts[idx + 1]
    return ""


def _get_vps_ips() -> tuple[str, str]:
    iface = _get_default_iface()
    if not iface:
        return "N/A", "N/A"

    v4 = "N/A"
    out4 = _run_quick(["ip", "-4", "addr", "show", "dev", iface, "scope", "global"])
    m4 = re.search(r"inet\s+([0-9.]+)/", out4)
    if m4:
        v4 = m4.group(1)

    v6 = "N/A"
    out6 = _run_quick(["ip", "-6", "addr", "show", "dev", iface, "scope", "global"])
    for m6 in re.finditer(r"inet6\s+([0-9a-fA-F:]+)/", out6):
        addr = m6.group(1)
        if not addr.lower().startswith("fe80"):
            v6 = addr
            break

    return v4, v6


def _query_cf_trace(family: str) -> tuple[str, str]:
    """Return (warp_status, ip) via curl -4/-6 against Cloudflare trace."""
    if os.environ.get("BF_WARP_DISABLE_TRACE") == "1":
        return "off", ""
    out = _run_quick(
        ["curl", f"-s{family}", "--connect-timeout", "2", "--max-time", "4", CF_TRACE_URL],
        timeout=4.5,
    )
    status = "off"
    ip_addr = ""
    for line in out.splitlines():
        if line.startswith("warp="):
            status = line.split("=", 1)[1].strip().lower()
        elif line.startswith("ip="):
            ip_addr = line.split("=", 1)[1].strip()
    return status, ip_addr


def _detect_current_target() -> str:
    if WGCF_CONF.is_file():
        try:
            for line in WGCF_CONF.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.strip().startswith("AllowedIPs"):
                    val = line.split("=", 1)[1].replace(" ", "").strip()
                    if val == "0.0.0.0/0":
                        return "1"
                    if val == "::/0":
                        return "2"
                    return "3"
        except OSError:
            pass
    return "3"


def collect_warp_state() -> dict[str, Any]:
    is_installed = WGCF_CONF.is_file()
    iface_up = False
    if shutil.which("ip"):
        iface_up = (
            subprocess.run(
                ["ip", "link", "show", "wgcf"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            ).returncode
            == 0
        )

    v4_vps, v6_vps = _get_vps_ips()
    v4_status, v4_warp = _query_cf_trace("4")
    v6_status, v6_warp = _query_cf_trace("6")

    return {
        "is_installed": is_installed,
        "interface_up": iface_up,
        "current_target": _detect_current_target(),
        "v4_vps": v4_vps,
        "v6_vps": v6_vps,
        "v4_status": v4_status,
        "v4_warp": v4_warp,
        "v6_status": v6_status,
        "v6_warp": v6_warp,
    }


def _empty_remote_trace(host: str = "N/A") -> dict[str, Any]:
    return {
        "is_installed": False,
        "interface_up": False,
        "current_target": "3",
        "v4_vps": host or "N/A",
        "v6_vps": "N/A",
        "v4_status": "off",
        "v4_warp": "",
        "v6_status": "off",
        "v6_warp": "",
    }


def _read_actions_b64() -> str:
    if ACTIONS_SCRIPT.is_file():
        try:
            return base64.b64encode(ACTIONS_SCRIPT.read_bytes().replace(b"\r\n", b"\n")).decode("ascii")
        except OSError:
            pass
    return ""


def _load_xray_bridge(app: Flask) -> dict[str, Any] | None:
    """Safely load Xray's nodes/ssh helpers if Xray is installed in this panel."""
    modules_root = Path(app.config.get("BF_MODULES_ROOT") or "/opt/b-ui/modules")
    xray_dir = modules_root / "xray"
    if not (xray_dir / "core" / "db.py").is_file():
        alt = MODULE_DIR.parent / "xray"
        if (alt / "core" / "db.py").is_file():
            xray_dir = alt
        else:
            return None

    db_path = Path(app.config.get("BF_XRAY_DB_PATH") or (xray_dir / "data" / "xray.db"))
    if not db_path.is_file():
        return None

    def _imp(name: str, file_path: Path):
        import sys
        mod_name = f"bf_warp_xbridge_{name}"
        if mod_name in sys.modules:
            return sys.modules[mod_name]
        spec = importlib.util.spec_from_file_location(mod_name, str(file_path))
        if not spec or not spec.loader:
            return None
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
        return mod

    try:
        # Ensure parent package path works if core uses relative imports
        import sys
        x_parent = str(xray_dir.parent)
        if x_parent not in sys.path:
            sys.path.insert(0, x_parent)
        from xray.core import db as db_mod, nodes as nodes_mod, ssh_deploy as ssh_mod  # type: ignore[import-not-found]
        return {"db_path": db_path, "db": db_mod, "nodes": nodes_mod, "ssh": ssh_mod}
    except Exception:  # noqa: BLE001
        try:
            from engines.xray.core import db as db_mod, nodes as nodes_mod, ssh_deploy as ssh_mod
            return {"db_path": db_path, "db": db_mod, "nodes": nodes_mod, "ssh": ssh_mod}
        except Exception:  # noqa: BLE001
            return None


def create_blueprint(app: Flask) -> Blueprint:
    bf_ext = app.extensions["bluefalcon"]
    login_required = bf_ext["login_required"]

    bp = Blueprint(
        "bf_warp",
        __name__,
        template_folder="templates",
    )

    def _get_remote_nodes_and_identities():
        bridge = _load_xray_bridge(current_app)
        if not bridge:
            return None, [], []
        try:
            nodes = bridge["db"].list_nodes(bridge["db_path"])
            identities = bridge["db"].list_ssh_identities(bridge["db_path"])
            return bridge, nodes, identities
        except Exception:  # noqa: BLE001
            return bridge, [], []

    @bp.route("/")
    @login_required
    def index():
        bridge, remote_nodes, ssh_identities = _get_remote_nodes_and_identities()
        node_arg = str(request.args.get("node") or "").strip()
        selected_node = None
        if node_arg.isdigit() and remote_nodes:
            nid = int(node_arg)
            selected_node = next((n for n in remote_nodes if int(n.get("id") or 0) == nid), None)

        if selected_node and bridge:
            ok_w, res_w = bridge["nodes"].node_request(selected_node, "GET", "/warp/status", timeout=8.0)
            if ok_w and isinstance(res_w.get("trace"), dict):
                state = res_w["trace"]
                return render_template(
                    "warp.html",
                    trace=state,
                    is_installed=bool(state.get("is_installed")),
                    remote_nodes=remote_nodes,
                    selected_node=selected_node,
                    needs_agent_upgrade=False,
                    node_error="",
                    ssh_identities=ssh_identities,
                )
            err_txt = str(res_w.get("error") or "Could not reach remote node.")
            needs_upg = ("404" in err_txt) or ("not found" in err_txt.lower())
            return render_template(
                "warp.html",
                trace=_empty_remote_trace(str(selected_node.get("host") or "N/A")),
                is_installed=False,
                remote_nodes=remote_nodes,
                selected_node=selected_node,
                needs_agent_upgrade=needs_upg,
                node_error="" if needs_upg else err_txt,
                ssh_identities=ssh_identities,
            )

        state = collect_warp_state()
        return render_template(
            "warp.html",
            trace=state,
            is_installed=state["is_installed"],
            remote_nodes=remote_nodes,
            selected_node=None,
            needs_agent_upgrade=False,
            node_error="",
            ssh_identities=[],
        )

    @bp.route("/api/trace")
    @login_required
    def api_trace():
        node_arg = str(request.args.get("node") or "").strip()
        if node_arg.isdigit():
            bridge, remote_nodes, _ = _get_remote_nodes_and_identities()
            node = next((n for n in remote_nodes if int(n.get("id") or 0) == int(node_arg)), None)
            if not node or not bridge:
                return jsonify({"ok": False, "error": "Remote node not found."}), 404
            ok_w, res_w = bridge["nodes"].node_request(node, "GET", "/warp/status", timeout=8.0)
            if not ok_w:
                return jsonify({"ok": False, "error": res_w.get("error") or "Node unreachable."}), 502
            return jsonify(res_w.get("trace") or {})
        return jsonify(collect_warp_state())

    @bp.route("/api/node-upgrade", methods=["POST"])
    @login_required
    def api_node_upgrade():
        payload = request.get_json(silent=True) or request.form
        raw_nid = str(payload.get("node_id") or "").strip()
        if not raw_nid.isdigit():
            return jsonify({"ok": False, "error": "Invalid node_id."}), 400
        bridge, remote_nodes, _ = _get_remote_nodes_and_identities()
        node = next((n for n in remote_nodes if int(n.get("id") or 0) == int(raw_nid)), None)
        if not node or not bridge:
            return jsonify({"ok": False, "error": "Remote node not found."}), 404
        auth_entry: dict[str, Any] = {}
        if payload.get("identity_id"):
            try:
                auth_entry["identity_id"] = int(payload["identity_id"])
            except (TypeError, ValueError):
                pass
        if payload.get("password"):
            auth_entry["username"] = str(payload.get("username") or "root").strip() or "root"
            auth_entry["auth_type"] = "password"
            auth_entry["secret"] = str(payload.get("password") or "")
        try:
            ok_u, msg_u = bridge["ssh"].upgrade_node_agent_ssh(node, auth_entry, db_path=bridge["db_path"])
        except Exception as exc:  # noqa: BLE001
            return jsonify({"ok": False, "error": f"Agent upgrade failed: {exc}"}), 500
        return jsonify({"ok": ok_u, "message": msg_u if ok_u else "", "error": "" if ok_u else msg_u}), (200 if ok_u else 400)

    @bp.route("/api/action", methods=["POST"])
    @login_required
    def api_action():
        payload = request.get_json(silent=True) or request.form
        action = str(payload.get("action") or "").strip().lower()
        raw_nid = str(payload.get("node_id") or "").strip()

        # Remote Node WARP proxy (runs directly on the remote node agent — no local side-effects!)
        if raw_nid and raw_nid.isdigit():
            bridge, remote_nodes, _ = _get_remote_nodes_and_identities()
            node = next((n for n in remote_nodes if int(n.get("id") or 0) == int(raw_nid)), None)
            if not node or not bridge:
                return jsonify({"ok": False, "error": "Remote node not found."}), 404
            if action not in {"install", "upgrade_plus", "toggle", "uninstall"}:
                return jsonify({"ok": False, "error": f"Unknown WARP action: {action}"}), 400
            target = str(payload.get("target") or "3").strip()
            if action in {"install", "upgrade_plus"} and target not in {"1", "2", "3"}:
                return jsonify({"ok": False, "error": "Target must be 1 (IPv4), 2 (IPv6), or 3 (Dual-Stack)."}), 400
            raw_license = str(payload.get("license") or "").strip()
            clean_license = re.sub(r"[^A-Za-z0-9\-]", "", raw_license)
            if action == "upgrade_plus" and not clean_license:
                return jsonify({"ok": False, "error": "Please enter a valid WARP+ license key."}), 400
            try:
                ok_r, res_r = bridge["nodes"].node_request(
                    node,
                    "POST",
                    "/warp/action",
                    {
                        "action": action,
                        "target": target,
                        "license": clean_license or ("free" if action == "install" else ""),
                        "warp_script_b64": _read_actions_b64(),
                    },
                    timeout=160.0,
                )
            except Exception as exc:  # noqa: BLE001
                return jsonify({"ok": False, "error": f"Remote WARP request failed: {exc}", "remote": True}), 500
            if not ok_r:
                return jsonify({"ok": False, "error": res_r.get("error") or "Remote WARP action failed.", "output": res_r.get("output", ""), "remote": True}), 400
            return jsonify({"ok": True, "message": res_r.get("message") or "Done.", "trace": res_r.get("trace") or {}, "remote": True}), 200

        runner = current_app.extensions["bluefalcon"]["runner"]

        if action == "install":
            target = str(payload.get("target") or "3").strip()
            if target not in {"1", "2", "3"}:
                return jsonify({"ok": False, "error": "Target must be 1 (IPv4), 2 (IPv6), or 3 (Dual-Stack)."}), 400
            raw_license = str(payload.get("license") or "").strip()
            clean_license = re.sub(r"[^A-Za-z0-9\-]", "", raw_license) or "free"
            ok, msg = runner.start_command(
                title="Configure Cloudflare WARP",
                cmd=["bash", str(ACTIONS_SCRIPT), "install", target, clean_license],
                reload_panel_on_success=False,
            )
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action == "upgrade_plus":
            raw_license = str(payload.get("license") or "").strip()
            clean_license = re.sub(r"[^A-Za-z0-9\-]", "", raw_license)
            if not clean_license:
                return jsonify({"ok": False, "error": "Please enter a valid WARP+ license key."}), 400
            target = str(payload.get("target") or _detect_current_target()).strip()
            if target not in {"1", "2", "3"}:
                target = _detect_current_target()
            ok, msg = runner.start_command(
                title="Upgrade Cloudflare WARP to WARP+",
                cmd=["bash", str(ACTIONS_SCRIPT), "install", target, clean_license],
                reload_panel_on_success=False,
            )
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action == "toggle":
            ok, msg = runner.start_command(
                title="Toggle Cloudflare WARP Tunnel",
                cmd=["bash", str(ACTIONS_SCRIPT), "toggle"],
                reload_panel_on_success=False,
            )
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action == "uninstall":
            ok, msg = runner.start_command(
                title="Remove Cloudflare WARP Engine",
                cmd=["bash", str(ACTIONS_SCRIPT), "uninstall"],
                reload_panel_on_success=False,
            )
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        return jsonify({"ok": False, "error": f"Unknown WARP action: {action}"}), 400

    return bp
