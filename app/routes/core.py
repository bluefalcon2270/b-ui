"""Core HTML views: Dashboard, + Module Store, Preferences, and Plugin Error view."""

from __future__ import annotations

from pathlib import Path

from flask import Blueprint, abort, current_app, render_template, request

from ..catalog import get_enriched_catalog
from ..db import get_settings
from ..ports import pick_random_free_port
from .auth import login_required

core_bp = Blueprint("core", __name__)


@core_bp.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@core_bp.route("/store")
@login_required
def store():
    bf_ext = current_app.extensions["bluefalcon"]
    loaded_ids = {p.id for p in bf_ext["loaded_plugins"]}
    failed_ids = {p.id for p in bf_ext["failed_plugins"]}
    modules_root = Path(current_app.config["BF_MODULES_ROOT"])
    catalog = get_enriched_catalog(
        catalog_url=current_app.config["BF_CATALOG_URL"],
        modules_root=modules_root,
        bin_dir=Path(current_app.config["BF_BIN_DIR"]),
        loaded_plugin_ids=loaded_ids,
        failed_plugin_ids=failed_ids,
        fetch_enabled=bool(current_app.config["BF_CATALOG_FETCH_ENABLED"]),
    )
    settings = get_settings(Path(current_app.config["BF_DB_PATH"]))
    panel_port = int(settings.get("panel_port") or current_app.config["BF_DEFAULT_PORT"])
    used: set[int] = set()
    p_ovpn = pick_random_free_port("udp", modules_root=modules_root, panel_port=panel_port, exclude=used)
    used.add(p_ovpn)
    p_wg = pick_random_free_port("udp", modules_root=modules_root, panel_port=panel_port, exclude=used)
    used.add(p_wg)
    p_awg = pick_random_free_port("udp", modules_root=modules_root, panel_port=panel_port, exclude=used)
    adapter = bf_ext["unified_adapter"]
    tools_overview = {
        proto: adapter.get_tool_overview(proto)
        for proto in ("openvpn", "wireguard", "amneziawg")
    }
    tools_layout = settings.get("tools_layout") or "1"
    if tools_layout not in {"1", "2", "3", "4"}:
        tools_layout = "1"
    awg_defaults: dict = {}
    try:
        import importlib.util
        st_path = Path(__file__).resolve().parents[2] / "engines" / "amneziawg" / "core" / "stealth.py"
        spec = importlib.util.spec_from_file_location("_bf_awg_stealth_def", str(st_path))
        if spec and spec.loader:
            st_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(st_mod)
            awg_defaults = st_mod.generate_stealth_params("awg31")
    except Exception:
        awg_defaults = {}
    return render_template(
        "store.html",
        catalog=catalog,
        random_ports={"openvpn": p_ovpn, "wireguard": p_wg, "amneziawg": p_awg},
        tools_overview=tools_overview,
        tools_layout=tools_layout,
        awg_defaults=awg_defaults,
    )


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
