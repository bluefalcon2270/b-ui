"""Drop-in Flask Blueprint for BlueFalcon WARP Server."""

from __future__ import annotations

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


def create_blueprint(app: Flask) -> Blueprint:
    bf_ext = app.extensions["bluefalcon"]
    login_required = bf_ext["login_required"]

    bp = Blueprint(
        "bf_warp",
        __name__,
        template_folder="templates",
    )

    @bp.route("/")
    @login_required
    def index():
        state = collect_warp_state()
        return render_template("warp.html", trace=state, is_installed=state["is_installed"])

    @bp.route("/api/trace")
    @login_required
    def api_trace():
        return jsonify(collect_warp_state())

    @bp.route("/api/action", methods=["POST"])
    @login_required
    def api_action():
        payload = request.get_json(silent=True) or request.form
        action = str(payload.get("action") or "").strip().lower()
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
