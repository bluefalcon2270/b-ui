"""Core HTML views: Dashboard, Direct Tool Install Pages, Preferences, and Plugin Error view."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

from flask import Blueprint, Response, abort, current_app, redirect, render_template, request

from ..catalog import fetch_catalog
from ..db import get_settings
from ..ports import check_module_port_conflict, pick_random_free_port
from .auth import login_required

core_bp = Blueprint("core", __name__)

_FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<rect width="32" height="32" rx="8" fill="#0B1220"/>'
    '<path d="M26.5 6.8C21.8 7.5 17.5 10 14.7 13.3L10 11.4L4.5 15.2L10.8 17.1L8.6 23.1L14.1 19.8L17.2 25.2C18.9 20.4 22.2 15 26.5 6.8Z" fill="#60A5FA"/>'
    '</svg>'
)


@core_bp.route("/favicon.ico")
def favicon():
    return Response(
        _FAVICON_SVG,
        mimetype="image/svg+xml",
        headers={"Cache-Control": "public, max-age=86400"},
    )

BUILTIN_TOOL_IDS = {
    "essentials",
    "warp",
    "telegram",
    "openvpn",
    "wireguard",
    "amneziawg",
    "xray",
}


def render_tool_install_page(tool_id: str):
    """Render the dedicated full-page Install view for any uninstalled built-in tool."""
    tid = (tool_id or "").strip().lower()
    if tid not in BUILTIN_TOOL_IDS:
        abort(404)

    cat, _ = fetch_catalog(
        catalog_url=current_app.config["BF_CATALOG_URL"],
        fetch_enabled=False,
    )
    mod = next(
        (m for m in (cat.get("modules") or []) if str(m.get("id") or "").lower() == tid),
        None,
    )
    if mod is None:
        abort(404)

    modules_root = Path(current_app.config["BF_MODULES_ROOT"])
    settings = get_settings(Path(current_app.config["BF_DB_PATH"]))
    panel_port = int(settings.get("panel_port") or current_app.config["BF_DEFAULT_PORT"])

    random_port: int = 443
    if tid == "openvpn":
        random_port = pick_random_free_port("udp", modules_root=modules_root, panel_port=panel_port)
    elif tid == "wireguard":
        random_port = pick_random_free_port("udp", modules_root=modules_root, panel_port=panel_port)
    elif tid == "amneziawg":
        random_port = pick_random_free_port("udp", modules_root=modules_root, panel_port=panel_port)
    elif tid == "xray":
        if not check_module_port_conflict("xray", "tcp", 443, modules_root=modules_root, panel_port=panel_port):
            random_port = 443
        else:
            random_port = pick_random_free_port("tcp", modules_root=modules_root, panel_port=panel_port)

    awg_defaults: dict[str, Any] = {}
    if tid == "amneziawg":
        try:
            st_path = Path(__file__).resolve().parents[2] / "engines" / "amneziawg" / "core" / "stealth.py"
            spec = importlib.util.spec_from_file_location("_bf_awg_stealth_def", str(st_path))
            if spec and spec.loader:
                st_mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(st_mod)
                awg_defaults = st_mod.generate_stealth_params("awg31")
        except Exception:
            awg_defaults = {}

    xray_sni_catalog: list[dict[str, Any]] = []
    if tid == "xray":
        try:
            sni_path = Path(__file__).resolve().parents[2] / "engines" / "xray" / "core" / "sni_catalog.py"
            spec2 = importlib.util.spec_from_file_location("_bf_xray_sni_cat", str(sni_path))
            if spec2 and spec2.loader:
                sni_mod = importlib.util.module_from_spec(spec2)
                spec2.loader.exec_module(sni_mod)
                xray_sni_catalog = list(sni_mod.SNI_CATALOG)
        except Exception:
            xray_sni_catalog = []

    return render_template(
        "tool_install.html",
        tool=mod,
        tool_id=tid,
        random_port=random_port,
        awg_defaults=awg_defaults,
        xray_sni_catalog=xray_sni_catalog,
    )


@core_bp.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@core_bp.route("/store")
@login_required
def store():
    """Legacy Tools Management route — redirect cleanly to Dashboard now that every tool has its own tab."""
    return redirect("/dashboard")


@core_bp.route("/<tool_id>")
@core_bp.route("/<tool_id>/")
@login_required
def tool_install_view(tool_id: str):
    if tool_id not in BUILTIN_TOOL_IDS:
        abort(404)
    return render_tool_install_page(tool_id)


@core_bp.route("/preferences")
@login_required
def preferences():
    tab = (request.args.get("tab") or "general").strip().lower()
    if tab not in {"general", "security", "logs", "report", "about"}:
        tab = "general"
    return render_template("preferences.html", initial_tab=tab)


@core_bp.route("/plugin-error/<plugin_id>")
@login_required
def plugin_error(plugin_id: str):
    bf_ext = current_app.extensions["bluefalcon"]
    match = next(
        (p for p in bf_ext["failed_plugins"] if p.id == plugin_id), None
    )
    if match is None:
        abort(404)
    return render_template("plugin_error.html", plugin=match)
