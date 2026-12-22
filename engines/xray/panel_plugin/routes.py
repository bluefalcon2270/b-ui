"""Minimal drop-in Flask Blueprint (Launcher & Initializer) for BlueFalcon Xray Server (3X-UI)."""

from __future__ import annotations

import importlib
import re
import sys
import types
from pathlib import Path

from flask import Blueprint, Flask, current_app, jsonify, render_template, request

PLUGIN_DIR = Path(__file__).resolve().parent
MODULE_DIR = PLUGIN_DIR.parent
SETUP_SCRIPT = MODULE_DIR / "core" / "setup_xui.sh"

_PATH_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,}$")
_PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,20}$")


def _import_isolated_core():
    """Load this module's core/ package under a unique namespace (zero cross-plugin collisions)."""
    pkg_name = "bf_xray_core"
    if pkg_name not in sys.modules:
        pkg = types.ModuleType(pkg_name)
        pkg.__path__ = [str(MODULE_DIR / "core")]  # type: ignore[attr-defined]
        sys.modules[pkg_name] = pkg
    xui_db = importlib.import_module(f"{pkg_name}.xui_db")
    ports = importlib.import_module(f"{pkg_name}.ports")
    sni_probe = importlib.import_module(f"{pkg_name}.sni_probe")
    return xui_db, ports, sni_probe


def create_blueprint(app: Flask) -> Blueprint:
    bf_ext = app.extensions["bluefalcon"]
    login_required = bf_ext["login_required"]
    xui_db, ports_mod, sni_probe = _import_isolated_core()

    bp = Blueprint(
        "bf_xray",
        __name__,
        template_folder="templates",
    )

    def _db_and_meta_paths() -> tuple[Path, Path, Path]:
        xui_path = Path(app.config.get("BF_XUI_DB_PATH") or xui_db.DEFAULT_XUI_DB)
        meta_path = Path(app.config.get("BF_XRAY_META_PATH") or xui_db.META_FILE)
        modules_root = Path(app.config.get("BF_MODULES_ROOT") or "/opt/b-ui/engines")
        return xui_path, meta_path, modules_root

    @bp.route("/")
    @login_required
    def index():
        xui_path, meta_path, _ = _db_and_meta_paths()
        state = xui_db.get_service_state(db_path=xui_path, meta_path=meta_path)
        return render_template(
            "xray.html",
            xray=state,
            sni_candidates=sni_probe.SANAEI_SNI_CANDIDATES,
        )

    @bp.route("/api/status")
    @login_required
    def api_status():
        xui_path, meta_path, _ = _db_and_meta_paths()
        return jsonify(xui_db.get_service_state(db_path=xui_path, meta_path=meta_path))

    @bp.route("/api/action", methods=["POST"])
    @login_required
    def api_action():
        payload = request.get_json(silent=True) or request.form
        action = str(payload.get("action") or "").strip().lower()
        xui_path, _, modules_root = _db_and_meta_paths()
        runner = current_app.extensions["bluefalcon"]["runner"]

        if action == "install":
            port_raw = str(payload.get("port") or "2053").strip()
            user = str(payload.get("username") or "admin").strip() or "admin"
            password = str(payload.get("password") or "admin").strip() or "admin"
            base_path = str(payload.get("base_path") or "bluefalcon").strip().strip("/")
            domain = str(payload.get("domain") or "").strip()

            try:
                port = int(port_raw)
                if not (1024 <= port <= 65535):
                    raise ValueError
            except ValueError:
                return jsonify({"ok": False, "error": "3X-UI panel port must be between 1024 and 65535."}), 400

            if not _PATH_RE.match(base_path):
                return jsonify({"ok": False, "error": "Base Path may only contain letters, numbers, '-' and '_'."}), 400

            if domain and not _DOMAIN_RE.match(domain):
                return jsonify({"ok": False, "error": "Invalid domain name."}), 400

            st = xui_db.read_xui_settings(xui_path)
            ign = st["port"] if st["is_installed"] else None
            conflict = ports_mod.check_port_conflict(
                "tcp", port, modules_root=modules_root, xui_db=xui_path, ignore_current_port=ign
            )
            if conflict:
                return jsonify({"ok": False, "error": conflict}), 409

            create_inb = "1" if str(payload.get("create_inbounds") or "").lower() in {"1", "true", "yes", "on"} else "0"
            try:
                r_count = max(1, min(10, int(payload.get("reality_count") or 5)))
            except ValueError:
                return jsonify({"ok": False, "error": "Reality inbound count must be between 1 and 10."}), 400

            r_port_raw = str(payload.get("reality_port") or "443").strip()
            if r_port_raw.lower() in {"", "auto", "random"}:
                r_port = "auto"
            else:
                parsed_ports: list[str] = []
                seen_ports: set[int] = set()
                for tok in re.split(r"[\s,;|]+", r_port_raw):
                    tok = tok.strip()
                    if not tok or tok.lower() in {"auto", "random"}:
                        continue
                    if not tok.isdigit() or not (1 <= int(tok) <= 65535):
                        return jsonify({"ok": False, "error": f"Invalid Reality TCP port '{tok}'. Use numbers 1–65535 separated by commas or spaces."}), 400
                    pv = int(tok)
                    if pv not in seen_ports:
                        seen_ports.add(pv)
                        parsed_ports.append(str(pv))
                r_port = ",".join(parsed_ports) if parsed_ports else "auto"

            r_snis_raw = str(payload.get("reality_snis") or "auto").strip()
            if r_snis_raw.lower() in {"", "auto"}:
                r_snis = "auto"
            else:
                parsed_snis: list[str] = []
                seen_snis: set[str] = set()
                for tok in re.split(r"[\s,;|]+", r_snis_raw):
                    tok = re.sub(r"^https?://", "", tok.strip(), flags=re.IGNORECASE).split("/", 1)[0].strip()
                    if not tok or tok.lower() == "auto":
                        continue
                    if tok.lower() not in seen_snis:
                        seen_snis.add(tok.lower())
                        parsed_snis.append(tok)
                r_snis = ",".join(parsed_snis) if parsed_snis else "auto"

            prefix = str(payload.get("prefix") or "User").strip() or "User"
            if not _PREFIX_RE.match(prefix):
                return jsonify({"ok": False, "error": "Invalid user prefix."}), 400
            try:
                count = max(1, min(100, int(payload.get("count") or 5)))
                traffic_gb = max(0, int(payload.get("traffic_gb") if payload.get("traffic_gb") not in (None, "") else 100))
                exp_days = max(0, int(payload.get("exp_days") if payload.get("exp_days") not in (None, "") else 30))
            except ValueError:
                return jsonify({"ok": False, "error": "Invalid numeric client limit values."}), 400

            ok, msg = runner.start_command(
                title=f"Install & Configure 3X-UI (:{port}/{base_path})",
                cmd=[
                    "bash",
                    str(SETUP_SCRIPT),
                    "install",
                    str(port),
                    user,
                    password,
                    base_path,
                    domain,
                    create_inb,
                    str(r_count),
                    str(r_port),
                    r_snis,
                    prefix,
                    str(count),
                    str(traffic_gb),
                    str(exp_days),
                ],
                reload_panel_on_success=False,
            )
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action == "toggle":
            ok, msg = runner.start_command(
                title="Start / Stop 3X-UI Service",
                cmd=["bash", str(SETUP_SCRIPT), "toggle"],
                reload_panel_on_success=False,
            )
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action == "update_xui":
            ok, msg = runner.start_command(
                title="Update Upstream 3X-UI",
                cmd=["bash", str(SETUP_SCRIPT), "update_xui"],
                reload_panel_on_success=False,
            )
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action == "purge":
            ok, msg = runner.start_command(
                title="Remove 3X-UI (Xray) Engine",
                cmd=["bash", str(SETUP_SCRIPT), "purge"],
                reload_panel_on_success=False,
            )
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        return jsonify({"ok": False, "error": f"Unknown Xray action: {action}"}), 400

    return bp
