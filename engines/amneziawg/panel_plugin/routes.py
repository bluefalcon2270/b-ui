"""Drop-in Flask Blueprint for BlueFalcon AmneziaWG Server."""

from __future__ import annotations

import importlib
import ipaddress
import secrets
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

from flask import (
    Blueprint,
    Flask,
    Response,
    abort,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from jinja2 import TemplateNotFound

PLUGIN_DIR = Path(__file__).resolve().parent
MODULE_DIR = PLUGIN_DIR.parent
SETUP_SCRIPT = MODULE_DIR / "core" / "setup_server.sh"
PEER_OPS = MODULE_DIR / "core" / "peer_ops.sh"
CONFIGS_DIR = MODULE_DIR / "configs"


def _import_isolated_core():
    """Load this module's core/ package under a unique namespace (zero cross-plugin collisions)."""
    pkg_name = "bf_awg_core"
    if pkg_name not in sys.modules:
        pkg = types.ModuleType(pkg_name)
        pkg.__path__ = [str(MODULE_DIR / "core")]  # type: ignore[attr-defined]
        sys.modules[pkg_name] = pkg
    db_mod = importlib.import_module(f"{pkg_name}.db")
    svc_mod = importlib.import_module(f"{pkg_name}.service")
    ports_mod = importlib.import_module(f"{pkg_name}.ports")
    stealth_mod = importlib.import_module(f"{pkg_name}.stealth")
    return db_mod, svc_mod, ports_mod, stealth_mod


def _is_valid_ipv4(val: str) -> bool:
    try:
        ipaddress.IPv4Address(val)
        return True
    except ValueError:
        return False


def _format_bytes(num: int | float) -> str:
    val = float(num or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024 or unit == "TB":
            return f"{val:.0f} {unit}" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024
    return "0 B"


def create_blueprint(app: Flask) -> Blueprint:
    bf_ext = app.extensions["bluefalcon"]
    login_required = bf_ext["login_required"]
    db_mod, svc_mod, ports_mod, stealth_mod = _import_isolated_core()

    db_path = Path(app.config.get("BF_AWG_DB_PATH") or (MODULE_DIR / "data" / "amneziawg.db"))
    configs_dir = Path(app.config.get("BF_AWG_CONFIGS_DIR") or CONFIGS_DIR)
    modules_root = Path(app.config.get("BF_MODULES_ROOT") or "/opt/b-ui/engines")
    db_mod.init_db(db_path)
    qr_tokens_lock = threading.Lock()
    qr_tokens: dict[str, tuple[str, float]] = {}

    bp = Blueprint(
        "bf_amneziawg",
        __name__,
        template_folder="templates",
    )

    @bp.app_template_filter("awg_bytes")
    def _awg_bytes_filter(val: int | float) -> str:
        return _format_bytes(val)

    @bp.route("/")
    @login_required
    def index():
        st = db_mod.get_settings(db_path)
        return render_template(
            "amneziawg.html",
            awg_settings=st,
            running=svc_mod.is_service_running(),
            user_count=len(db_mod.list_peers(db_path)),
        )

    @bp.route("/api/install", methods=["POST"])
    @login_required
    def api_install():
        payload = request.get_json(silent=True) or request.form
        port_raw = str(payload.get("port") or "random").strip()
        dns1 = str(payload.get("dns") or "1.1.1.1").strip()
        dns2_raw = str(payload.get("dns2") if payload.get("dns2") is not None else "1.0.0.1").strip()
        dns2 = "None" if (not dns2_raw or dns2_raw.lower() == "none") else dns2_raw
        stealth_mode = stealth_mod.normalize_stealth_mode(str(payload.get("stealth_mode") or "awg31"))
        i1_mode = stealth_mod.normalize_i1_mode(str(payload.get("i1_mode") or "off"))
        i1_sni = stealth_mod.sanitize_sni(str(payload.get("i1_sni") or "www.microsoft.com"))
        regen = "1" if str(payload.get("regen_stealth") or "0").lower() in {"1", "true", "yes"} else "0"

        if port_raw.lower() == "random" or not port_raw:
            port = ports_mod.pick_random_free_udp_port(modules_root=modules_root)
        else:
            try:
                port = int(port_raw)
                if not (1 <= port <= 65535):
                    raise ValueError
            except ValueError:
                return jsonify({"ok": False, "error": "Port must be between 1 and 65535 (or 'random')."}), 400

        if not _is_valid_ipv4(dns1):
            return jsonify({"ok": False, "error": "Primary DNS must be a valid IPv4 address."}), 400
        if dns2 != "None" and not _is_valid_ipv4(dns2):
            return jsonify({"ok": False, "error": "Secondary DNS must be a valid IPv4 address or left blank."}), 400

        cur = db_mod.get_settings(db_path)
        ign_port = cur.get("port") if cur.get("is_installed") == 1 else None
        conflict = ports_mod.check_udp_port_conflict(
            port,
            modules_root=modules_root,
            ignore_current_port=ign_port,
        )
        if conflict:
            return jsonify({"ok": False, "error": conflict}), 409

        # Optional custom stealth parameters passed together with server settings
        stealth_keys = ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "header_protection_key", "random_trailers", "disable_cookies")
        if any(payload.get(k) not in (None, "") for k in stealth_keys):
            cleaned_st, st_err = stealth_mod.validate_stealth_params(payload, stealth_mode)
            if st_err or cleaned_st is None:
                return jsonify({"ok": False, "error": st_err or "Invalid stealth parameters."}), 400
            db_mod.update_settings(db_path, **cleaned_st)
            regen = "0"

        runner = current_app.extensions["bluefalcon"]["runner"]
        ok, msg = runner.start_command(
            title=f"Configure AmneziaWG ({stealth_mode.upper()}, :{port})",
            cmd=["bash", str(SETUP_SCRIPT), str(port), dns1, dns2, stealth_mode, i1_mode, i1_sni, regen],
            reload_panel_on_success=False,
        )
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

    @bp.route("/api/service", methods=["POST"])
    @login_required
    def api_service():
        payload = request.get_json(silent=True) or {}
        action = str(payload.get("action") or "toggle").strip().lower()
        if action not in {"start", "stop", "restart", "toggle"}:
            return jsonify({"ok": False, "error": "Invalid service action."}), 400
        if action == "toggle":
            action = "stop" if svc_mod.is_service_running() else "start"
        runner = current_app.extensions["bluefalcon"]["runner"]
        ok, msg = runner.start_command(
            title=f"{action.capitalize()} AmneziaWG (awg0)",
            cmd=["systemctl", action, "bluefalcon-amneziawg"],
            reload_panel_on_success=False,
        )
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

    @bp.route("/api/i1", methods=["POST"])
    @login_required
    def api_update_i1():
        """Update client-side I1 decoy without restarting the server."""
        payload = request.get_json(silent=True) or request.form
        i1_mode = stealth_mod.normalize_i1_mode(str(payload.get("i1_mode") or "off"))
        i1_sni = stealth_mod.sanitize_sni(str(payload.get("i1_sni") or "www.microsoft.com"))
        st = db_mod.update_i1_in_db(i1_mode, i1_sni, db_path=db_path)
        if PEER_OPS.is_file() and Path("/etc/amnezia/amneziawg/awg0.conf").is_file():
            subprocess.run(
                ["bash", str(PEER_OPS), "rebuild_all_clients"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        return jsonify(
            {
                "ok": True,
                "i1_mode": st["i1_mode"],
                "i1_sni": st["i1_sni"],
                "message": "Updated client I1 decoy packet & regenerated configs (no server restart needed).",
            }
        )

    @bp.route("/api/stealth/random", methods=["POST"])
    @login_required
    def api_stealth_random():
        """Generate spec-compliant random stealth value for one field (or `all`)."""
        payload = request.get_json(silent=True) or {}
        field = str(payload.get("field") or "all").strip().lower()
        cur = db_mod.get_settings(db_path)
        mode = stealth_mod.normalize_stealth_mode(
            str(payload.get("stealth_mode") or cur.get("stealth_mode") or "awg31")
        )
        current_vals = payload.get("current") if isinstance(payload.get("current"), dict) else cur
        try:
            values = stealth_mod.randomize_stealth_field(field, mode, current_vals)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "stealth_mode": mode, "values": values})

    @bp.route("/api/stealth", methods=["POST"])
    @login_required
    def api_update_stealth():
        """Validate, persist, and apply custom AmneziaWG stealth parameters."""
        payload = request.get_json(silent=True) or {}
        cur = db_mod.get_settings(db_path)
        mode = stealth_mod.normalize_stealth_mode(
            str(payload.get("stealth_mode") or cur.get("stealth_mode") or "awg31")
        )
        cleaned, err = stealth_mod.validate_stealth_params(payload, mode)
        if err or cleaned is None:
            return jsonify({"ok": False, "error": err or "Invalid stealth parameters."}), 400

        st = db_mod.update_settings(db_path, **cleaned)
        if cur.get("is_installed") != 1:
            return jsonify({"ok": True, "settings": st, "message": "Stealth parameters saved."})

        runner = current_app.extensions["bluefalcon"]["runner"]
        dns2 = st.get("dns2") or "None"
        ok, msg = runner.start_command(
            title=f"Apply AmneziaWG Stealth ({mode.upper()})",
            cmd=[
                "bash",
                str(SETUP_SCRIPT),
                str(st.get("port") or 51821),
                str(st.get("dns") or "1.1.1.1"),
                str(dns2),
                mode,
                str(st.get("i1_mode") or "off"),
                str(st.get("i1_sni") or "www.microsoft.com"),
                "0",
            ],
            reload_panel_on_success=False,
        )
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

    @bp.route("/api/purge", methods=["POST"])
    @login_required
    def api_purge():
        runner = current_app.extensions["bluefalcon"]["runner"]
        ok, msg = runner.start_command(
            title="Remove AmneziaWG Server Engine (awg0)",
            cmd=["bash", str(PEER_OPS), "purge_engine"],
            reload_panel_on_success=False,
        )
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

    @bp.route("/api/peers", methods=["POST"])
    @login_required
    def api_add_peer():
        payload = request.get_json(silent=True) or request.form
        name = str(payload.get("name") or "").strip() or db_mod.next_default_username(db_path)
        if not db_mod.VALID_NAME_RE.match(name):
            return jsonify({"ok": False, "error": "Invalid username. Use only letters, numbers, '-' or '_' (no spaces)."}), 400
        try:
            exp_days = max(0, int(payload.get("exp_days") or 0))
        except ValueError:
            exp_days = 0
        try:
            data_limit_gb = max(0.0, min(1_000_000.0, float(payload.get("data_limit_gb") or 0)))
        except ValueError:
            data_limit_gb = 0.0

        try:
            peer = db_mod.add_peer(name, exp_days=exp_days, data_limit_gb=data_limit_gb, db_path=db_path)
        except (ValueError, RuntimeError) as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        if PEER_OPS.is_file() and Path("/etc/amnezia/amneziawg/awg0.conf").is_file():
            res = subprocess.run(
                ["bash", str(PEER_OPS), "add_peer", peer["system_name"], peer["ip_v4"], peer["ip_v6"]],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                db_mod.delete_peer(peer["system_name"], db_path=db_path)
                return jsonify({"ok": False, "error": res.stderr or "Failed to create user."}), 500
            for line in (res.stdout or "").splitlines():
                if line.startswith("PUBKEY="):
                    db_mod.set_peer_pub_key(
                        peer["system_name"], line.split("=", 1)[1].strip(), db_path=db_path
                    )
                    break

        return jsonify({"ok": True, "peer": db_mod.get_peer(peer["system_name"], db_path=db_path)})

    @bp.route("/api/peers/bulk", methods=["POST"])
    @login_required
    def api_peers_bulk():
        payload = request.get_json(silent=True) or request.form
        prefix = str(payload.get("prefix") or "user").strip()
        if not db_mod.VALID_NAME_RE.match(prefix):
            return jsonify({"ok": False, "error": "Invalid prefix. Use only letters, numbers, '-' or '_'."}), 400
        try:
            count = int(payload.get("count") or 5)
            if not (1 <= count <= 100):
                raise ValueError
        except ValueError:
            return jsonify({"ok": False, "error": "Count must be between 1 and 100."}), 400
        try:
            exp_days = max(0, min(3650, int(payload.get("exp_days") or 0)))
        except ValueError:
            exp_days = 0
        try:
            data_limit_gb = max(0.0, min(1_000_000.0, float(payload.get("data_limit_gb") or 0)))
        except ValueError:
            data_limit_gb = 0.0

        existing = {p["system_name"].lower() for p in db_mod.list_peers(db_path)}
        created: list[str] = []
        idx = 1
        while len(created) < count and idx < 10000:
            cand = f"{prefix}{idx:02d}"
            legacy = f"{prefix}{idx}"
            idx += 1
            if cand.lower() in existing or legacy.lower() in existing:
                continue
            try:
                peer = db_mod.add_peer(cand, exp_days=exp_days, data_limit_gb=data_limit_gb, db_path=db_path)
            except (ValueError, RuntimeError):
                break
            existing.add(peer["system_name"].lower())
            if PEER_OPS.is_file() and Path("/etc/amnezia/amneziawg/awg0.conf").is_file():
                res = subprocess.run(
                    ["bash", str(PEER_OPS), "add_peer", peer["system_name"], peer["ip_v4"], peer["ip_v6"]],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if res.returncode != 0:
                    db_mod.delete_peer(peer["system_name"], db_path=db_path)
                    continue
                for line in (res.stdout or "").splitlines():
                    if line.startswith("PUBKEY="):
                        db_mod.set_peer_pub_key(
                            peer["system_name"], line.split("=", 1)[1].strip(), db_path=db_path
                        )
                        break
            created.append(peer["system_name"])

        return jsonify({"ok": True, "created": created, "count": len(created)})

    @bp.route("/api/peers/<system_name>/limits", methods=["POST"])
    @login_required
    def api_peer_limits(system_name: str):
        payload = request.get_json(silent=True) or request.form
        try:
            gb_raw = payload.get("data_limit_gb")
            data_limit_gb = max(0.0, min(1_000_000.0, float(gb_raw))) if gb_raw not in (None, "") else 0.0
        except ValueError:
            return jsonify({"ok": False, "error": "Invalid data limit (GB)."}), 400
        try:
            days_raw = payload.get("exp_days")
            exp_days = max(0, min(3650, int(days_raw))) if days_raw not in (None, "") else None
        except ValueError:
            return jsonify({"ok": False, "error": "Invalid expiry days."}), 400
        try:
            updated = db_mod.update_peer_limits(
                system_name, data_limit_gb=data_limit_gb, exp_days=exp_days, db_path=db_path
            )
            return jsonify({"ok": True, "user": updated})
        except KeyError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404

    @bp.route("/api/peers/<system_name>/reset-traffic", methods=["POST"])
    @login_required
    def api_peer_reset_traffic(system_name: str):
        peer = db_mod.get_peer(system_name, db_path=db_path)
        if not peer:
            return jsonify({"ok": False, "error": "User not found."}), 404
        dump = svc_mod.read_live_awg_dump()
        live = dump.get(peer.get("pub_key") or "") or {}
        db_mod.reset_peer_traffic(
            system_name,
            cur_live_rx=int(live.get("rx") or 0),
            cur_live_tx=int(live.get("tx") or 0),
            db_path=db_path,
        )
        return jsonify({"ok": True})

    @bp.route("/api/peers/batch", methods=["POST"])
    @login_required
    def api_peers_batch():
        payload = request.get_json(silent=True) or {}
        action = str(payload.get("action") or "").strip().lower()
        names = [str(n).strip() for n in (payload.get("users") or []) if str(n).strip()]
        if not names:
            return jsonify({"ok": False, "error": "Select at least one user."}), 400
        if action not in {"enable", "disable", "reset_traffic", "add_traffic", "set_traffic", "set_expiry", "delete"}:
            return jsonify({"ok": False, "error": "Invalid batch action."}), 400
        val_raw = payload.get("value")
        num_val = 0.0
        if action in {"add_traffic", "set_traffic", "set_expiry"}:
            try:
                num_val = float(val_raw if val_raw not in (None, "") else 0)
                if num_val < 0 or (action == "set_expiry" and num_val > 3650) or (action != "set_expiry" and num_val > 1_000_000):
                    raise ValueError
            except ValueError:
                return jsonify({"ok": False, "error": "Invalid numeric value."}), 400

        dump = svc_mod.read_live_awg_dump() if action == "reset_traffic" else {}
        affected = 0
        for sys_name in names:
            peer = db_mod.get_peer(sys_name, db_path=db_path)
            if not peer:
                continue
            if action == "enable":
                db_mod.set_peer_status(sys_name, "active", db_path=db_path)
                if PEER_OPS.is_file() and peer.get("pub_key"):
                    subprocess.run(["bash", str(PEER_OPS), "resume_peer", sys_name, peer["pub_key"], peer["ip_v4"], peer["ip_v6"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            elif action == "disable":
                db_mod.set_peer_status(sys_name, "paused", pause_reason="manual", db_path=db_path)
                if PEER_OPS.is_file() and peer.get("pub_key"):
                    subprocess.run(["bash", str(PEER_OPS), "pause_peer", peer["pub_key"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            elif action == "reset_traffic":
                lv = dump.get(peer.get("pub_key") or "") or {}
                db_mod.reset_peer_traffic(sys_name, cur_live_rx=int(lv.get("rx") or 0), cur_live_tx=int(lv.get("tx") or 0), db_path=db_path)
            elif action == "add_traffic":
                db_mod.update_peer_limits(sys_name, add_data_gb=num_val, db_path=db_path)
            elif action == "set_traffic":
                db_mod.update_peer_limits(sys_name, data_limit_gb=num_val, db_path=db_path)
            elif action == "set_expiry":
                db_mod.update_peer_limits(sys_name, exp_days=int(num_val), db_path=db_path)
            elif action == "delete":
                if PEER_OPS.is_file():
                    subprocess.run(["bash", str(PEER_OPS), "delete_peer", sys_name, peer.get("pub_key") or ""], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                db_mod.delete_peer(sys_name, db_path=db_path)
            affected += 1
        return jsonify({"ok": True, "affected": affected})

    @bp.route("/api/qr-dl-info/<system_name>")
    @login_required
    def api_qr_dl_info(system_name: str):
        peer = db_mod.get_peer(system_name, db_path=db_path)
        if not peer:
            return jsonify({"ok": False, "error": "User not found."}), 404
        conf_file = configs_dir / f"{peer['system_name']}.conf"
        if not conf_file.is_file():
            return jsonify({"ok": False, "error": "Config file (.conf) not found for this user."}), 404
        now = time.time()
        token = secrets.token_urlsafe(12)
        expires_in = 86400
        with qr_tokens_lock:
            for t in [k for k, (_, exp) in qr_tokens.items() if exp < now]:
                qr_tokens.pop(t, None)
            qr_tokens[token] = (peer["system_name"], now + expires_in)
        base_url = request.url_root.rstrip("/")
        dl_url = f"{base_url}/amneziawg/qr-dl/{token}"
        status_url = f"{base_url}/amneziawg/status/{token}"
        return jsonify(
            {
                "ok": True,
                "url": dl_url,
                "status_url": status_url,
                "svg": svc_mod.generate_qr_svg(dl_url),
                "expires_in": expires_in,
            }
        )

    @bp.route("/status/<token>")
    def public_user_status(token: str):
        now = time.time()
        with qr_tokens_lock:
            entry = qr_tokens.get(token)
        if not entry or entry[1] < now:
            abort(404)
        peer = db_mod.get_peer(entry[0], db_path=db_path)
        if not peer:
            abort(404)
        traffic_map = svc_mod.collect_peer_traffic(db_path=db_path)
        st = traffic_map.get(peer["system_name"], {})
        used_b = int((st.get("down") or 0) + (st.get("up") or 0))
        if used_b == 0:
            used_b = int((peer.get("rx") or 0) + (peer.get("tx") or 0))
        lim_b = int(peer.get("data_limit_bytes") or 0)
        pct = min(100.0, (used_b * 100.0 / lim_b)) if lim_b > 0 else 0.0
        rem_b = max(0, lim_b - used_b) if lim_b > 0 else 0

        def _fmt(num: int) -> str:
            val = float(max(0, num))
            for unit in ("B", "KB", "MB", "GB", "TB"):
                if val < 1024 or unit == "TB":
                    return f"{int(val)} B" if unit == "B" else f"{val:.2f} {unit}"
                val /= 1024.0
            return "0 B"

        exp_ts = int(peer.get("exp_ts") or 0)
        now_i = int(now)
        if exp_ts <= 0:
            time_text = "Unlimited"
        elif exp_ts <= now_i:
            time_text = "Expired"
        else:
            rem_days = ((exp_ts - now_i) // 86400) + 1
            tot_days = int(peer.get("total_days") or 0)
            tot_days = tot_days if tot_days >= rem_days else rem_days
            time_text = f"{rem_days} of {tot_days} days left"

        status_val = peer.get("status") or "active"
        pause_reason = peer.get("pause_reason") or ""
        if status_val == "paused" and pause_reason == "quota":
            status_label, status_tone = "Quota Reached", "err"
        elif status_val == "paused" and pause_reason == "expired":
            status_label, status_tone = "Expired", "warn"
        elif status_val == "paused":
            status_label, status_tone = "Paused", "idle"
        elif st.get("online"):
            status_label, status_tone = "Online", "ok"
        else:
            status_label, status_tone = "Active", "ok"

        conf_file = configs_dir / f"{peer['system_name']}.conf"
        app_qr_svg = (
            svc_mod.generate_qr_svg(conf_file.read_text(encoding="utf-8"))
            if conf_file.is_file()
            else None
        )
        ctx = {
            "protocol": "AmneziaWG",
            "server_name": svc_mod.get_server_display_name(),
            "display_name": peer["display_name"],
            "status_label": status_label,
            "status_tone": status_tone,
            "used_text": _fmt(used_b),
            "limit_text": _fmt(lim_b) if lim_b > 0 else "Unlimited",
            "remaining_text": _fmt(rem_b) if lim_b > 0 else "Unlimited",
            "pct": pct,
            "bar_tone": "over" if (lim_b > 0 and pct >= 95) else ("warn" if (lim_b > 0 and pct >= 75) else ""),
            "time_text": time_text,
            "app_qr_svg": app_qr_svg,
            "download_url": f"{request.url_root.rstrip('/')}/amneziawg/qr-dl/{token}",
        }
        try:
            return render_template("partials/user_status.html", **ctx)
        except TemplateNotFound:
            return (
                f"<!doctype html><html><head><title>{ctx['display_name']} | AmneziaWG Status</title></head>"
                f"<body><h1>{ctx['display_name']}</h1><p>{ctx['status_label']}</p>"
                f"<p>Data: {ctx['used_text']} / {ctx['limit_text']}</p>"
                f"<p>Time: {ctx['time_text']}</p>"
                f"<a href='{ctx['download_url']}'>Download Config File</a></body></html>"
            )

    @bp.route("/qr-dl/<token>")
    def qr_download_config(token: str):
        now = time.time()
        with qr_tokens_lock:
            entry = qr_tokens.get(token)
        if not entry or entry[1] < now:
            abort(404)
        peer = db_mod.get_peer(entry[0], db_path=db_path)
        if not peer:
            abort(404)
        conf_file = configs_dir / f"{peer['system_name']}.conf"
        if not conf_file.is_file():
            abort(404)
        srv_name = svc_mod.get_server_display_name()
        dl_name = svc_mod.build_safe_conf_filename(srv_name, peer["display_name"], tag="awg")
        return send_file(str(conf_file), as_attachment=True, download_name=dl_name)

    @bp.route("/api/toggle/<system_name>", methods=["POST"])
    @login_required
    def api_toggle(system_name: str):
        peer = db_mod.get_peer(system_name, db_path=db_path)
        if not peer:
            return jsonify({"ok": False, "error": "User not found."}), 404
        new_status = db_mod.toggle_peer_status(system_name, db_path=db_path)
        if PEER_OPS.is_file() and peer.get("pub_key"):
            if new_status == "paused":
                subprocess.run(
                    ["bash", str(PEER_OPS), "pause_peer", peer["pub_key"]],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            else:
                subprocess.run(
                    [
                        "bash",
                        str(PEER_OPS),
                        "resume_peer",
                        system_name,
                        peer["pub_key"],
                        peer["ip_v4"],
                        peer["ip_v6"],
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
        return jsonify({"ok": True, "system_name": system_name, "status": new_status})

    @bp.route("/api/revoke/<system_name>", methods=["POST"])
    @login_required
    def api_revoke(system_name: str):
        peer = db_mod.get_peer(system_name, db_path=db_path)
        if not peer:
            return jsonify({"ok": False, "error": "User not found."}), 404
        if PEER_OPS.is_file():
            subprocess.run(
                ["bash", str(PEER_OPS), "delete_peer", system_name, peer.get("pub_key") or ""],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        db_mod.delete_peer(system_name, db_path=db_path)
        return jsonify({"ok": True})

    @bp.route("/api/traffic")
    @login_required
    def api_traffic():
        return jsonify(svc_mod.collect_peer_traffic(db_path=db_path))

    @bp.route("/api/qr/<system_name>")
    @login_required
    def api_qr(system_name: str):
        peer = db_mod.get_peer(system_name, db_path=db_path)
        if not peer:
            abort(404)
        conf_file = configs_dir / f"{peer['system_name']}.conf"
        if not conf_file.is_file():
            abort(404)
        svg = svc_mod.generate_qr_svg(conf_file.read_text(encoding="utf-8"))
        if not svg:
            return jsonify({"ok": False, "error": "qrencode is unavailable on this host."}), 503
        return Response(svg, mimetype="image/svg+xml")

    @bp.route("/download/<system_name>")
    @login_required
    def download_config(system_name: str):
        peer = db_mod.get_peer(system_name, db_path=db_path)
        if not peer:
            abort(404)
        conf_file = configs_dir / f"{peer['system_name']}.conf"
        if not conf_file.is_file():
            abort(404)
        srv_name = svc_mod.get_server_display_name()
        dl_name = svc_mod.build_safe_conf_filename(srv_name, peer["display_name"], tag="awg")
        return send_file(str(conf_file), as_attachment=True, download_name=dl_name)

    return bp
