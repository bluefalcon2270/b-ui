"""Drop-in Flask Blueprint for BlueFalcon OpenVPN Server."""

from __future__ import annotations

import importlib
import ipaddress
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

from flask import (
    Blueprint,
    Flask,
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
CLIENT_OPS = MODULE_DIR / "core" / "client_ops.sh"
CONFIGS_DIR = MODULE_DIR / "configs"


def _import_isolated_core():
    """Load this module's core/ package under a unique namespace (zero cross-plugin collisions)."""
    pkg_name = "bf_ovpn_core"
    if pkg_name not in sys.modules:
        pkg = types.ModuleType(pkg_name)
        pkg.__path__ = [str(MODULE_DIR / "core")]  # type: ignore[attr-defined]
        sys.modules[pkg_name] = pkg
    db_mod = importlib.import_module(f"{pkg_name}.db")
    svc_mod = importlib.import_module(f"{pkg_name}.service")
    ports_mod = importlib.import_module(f"{pkg_name}.ports")
    return db_mod, svc_mod, ports_mod


def _is_valid_ipv4(val: str) -> bool:
    try:
        ipaddress.IPv4Address(val)
        return True
    except ValueError:
        return False


def _generate_qr_svg(content: str) -> str | None:
    if not shutil.which("qrencode"):
        return None
    try:
        res = subprocess.run(
            ["qrencode", "-t", "SVG", "-m", "2", "--inline", "-o", "-"],
            input=content,
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0 and "<svg" in (res.stdout or ""):
            return res.stdout
    except Exception:  # noqa: BLE001
        pass
    return None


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
    db_mod, svc_mod, ports_mod = _import_isolated_core()

    db_path = Path(app.config.get("BF_OVPN_DB_PATH") or (MODULE_DIR / "data" / "openvpn.db"))
    users_db_path = Path(app.config.get("BF_OVPN_USERS_DB") or db_mod.DEFAULT_USERS_DB)
    status_log_path = Path(app.config.get("BF_OVPN_STATUS_LOG") or svc_mod.DEFAULT_STATUS_LOG)
    configs_dir = Path(app.config.get("BF_OVPN_CONFIGS_DIR") or CONFIGS_DIR)
    modules_root = Path(app.config.get("BF_MODULES_ROOT") or "/opt/b-ui/engines")
    db_mod.init_db(db_path)

    qr_tokens_lock = threading.Lock()
    qr_tokens: dict[str, tuple[str, float]] = {}

    bp = Blueprint(
        "bf_openvpn",
        __name__,
        template_folder="templates",
    )

    @bp.app_template_filter("ovpn_bytes")
    def _ovpn_bytes_filter(val: int | float) -> str:
        return _format_bytes(val)

    @bp.route("/", methods=["GET", "POST"])
    @login_required
    def index():
        error = None
        if request.method == "POST":
            new_user = (request.form.get("new_user") or "").strip() or db_mod.next_default_username(db_path)
            new_pass = (request.form.get("new_pass") or "").strip()
            try:
                exp_days = max(0, int(request.form.get("exp_days") or 0))
            except ValueError:
                exp_days = 0
            try:
                data_limit_gb = max(0.0, float(request.form.get("data_limit_gb") or 0))
            except ValueError:
                data_limit_gb = 0.0

            if not db_mod.VALID_NAME_RE.match(new_user):
                error = "Invalid username. Use only letters, numbers, '-' or '_' (no spaces)."
            elif ":" in new_pass or re.search(r"\s", new_pass):
                error = "Invalid password. Spaces and ':' are not allowed."
            else:
                try:
                    client = db_mod.add_client(
                        new_user,
                        new_pass,
                        exp_days=exp_days,
                        data_limit_gb=data_limit_gb,
                        db_path=db_path,
                        users_db_path=users_db_path,
                    )
                    if CLIENT_OPS.is_file() and (MODULE_DIR / "easy-rsa" / "easyrsa").is_file() and client.get("password"):
                        subprocess.run(
                            ["bash", str(CLIENT_OPS), "build_client", client["system_name"], client["password"]],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            check=False,
                        )
                    return redirect(url_for("bf_openvpn.index"))
                except ValueError as exc:
                    return jsonify({"ok": False, "error": str(exc)}), 400
            if error:
                return jsonify({"ok": False, "error": error}), 400

        st = db_mod.get_settings(db_path)
        return render_template(
            "openvpn.html",
            ovpn_settings=st,
            running=svc_mod.is_service_running(),
            user_count=len(db_mod.list_clients(db_path)),
        )

    @bp.route("/api/install", methods=["POST"])
    @login_required
    def api_install():
        payload = request.get_json(silent=True) or request.form
        protocol = str(payload.get("protocol") or "udp").strip().lower()
        port_raw = str(payload.get("port") or "1194").strip()
        dns1 = str(payload.get("dns") or "1.1.1.1").strip()
        dns2_raw = str(payload.get("dns2") if payload.get("dns2") is not None else "1.0.0.1").strip()
        dns2 = "None" if (not dns2_raw or dns2_raw.lower() == "none") else dns2_raw
        conn_raw = str(
            payload.get("conn_limit")
            if payload.get("conn_limit") is not None
            else (payload.get("max_clients") if payload.get("max_clients") is not None else "unlimited")
        ).strip().lower()

        if protocol not in {"udp", "tcp"}:
            return jsonify({"ok": False, "error": "Protocol must be udp or tcp."}), 400
        try:
            port = int(port_raw)
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            return jsonify({"ok": False, "error": "Port must be between 1 and 65535."}), 400
        if not _is_valid_ipv4(dns1):
            return jsonify({"ok": False, "error": "Primary DNS must be a valid IPv4 address."}), 400
        if dns2 != "None" and not _is_valid_ipv4(dns2):
            return jsonify({"ok": False, "error": "Secondary DNS must be a valid IPv4 address or left blank."}), 400
        if conn_raw in {"unlimited", "0", ""}:
            conn_limit = "unlimited"
        else:
            try:
                conn_n = int(conn_raw)
                if not (1 <= conn_n <= 50):
                    raise ValueError
                conn_limit = str(conn_n)
            except ValueError:
                return jsonify({"ok": False, "error": "Connection limit must be Unlimited or between 1 and 50."}), 400

        cipher = str(payload.get("cipher") or "AES-256-GCM").strip().upper()
        if cipher not in {"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"}:
            return jsonify({"ok": False, "error": "Cipher must be AES-256-GCM, AES-128-GCM, or CHACHA20-POLY1305."}), 400
        ipv6_raw = str(payload.get("ipv6") if payload.get("ipv6") is not None else "1").strip().lower()
        ipv6 = "0" if ipv6_raw in {"0", "off", "false", "no"} else "1"
        c2c_raw = str(payload.get("client_to_client") if payload.get("client_to_client") is not None else "0").strip().lower()
        c2c = "1" if c2c_raw in {"1", "on", "true", "yes"} else "0"
        try:
            mssfix = int(str(payload.get("mssfix") if payload.get("mssfix") not in (None, "") else "1240").strip())
            if not (1200 <= mssfix <= 1450):
                raise ValueError
        except ValueError:
            return jsonify({"ok": False, "error": "MTU / MSSFix must be between 1200 and 1450."}), 400

        cur = db_mod.get_settings(db_path)
        ign_proto = cur.get("protocol") if cur.get("is_installed") == 1 else None
        ign_port = cur.get("port") if cur.get("is_installed") == 1 else None
        conflict = ports_mod.check_port_conflict(
            protocol,
            port,
            modules_root=modules_root,
            ignore_current_proto=ign_proto,
            ignore_current_port=ign_port,
        )
        if conflict:
            return jsonify({"ok": False, "error": conflict}), 409

        runner = current_app.extensions["bluefalcon"]["runner"]
        ok, msg = runner.start_command(
            title=f"Configure OpenVPN Server ({protocol.upper()} :{port})",
            cmd=["bash", str(SETUP_SCRIPT), protocol, str(port), dns1, dns2, conn_limit, cipher, ipv6, c2c, str(mssfix)],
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
            title=f"{action.capitalize()} OpenVPN (tun0)",
            cmd=["systemctl", action, "openvpn-server@server"],
            reload_panel_on_success=False,
        )
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

    @bp.route("/api/clients/bulk", methods=["POST"])
    @login_required
    def api_clients_bulk():
        payload = request.get_json(silent=True) or request.form
        prefix = str(payload.get("prefix") or "user").strip()
        password = str(payload.get("password") or "").strip()
        if not db_mod.VALID_NAME_RE.match(prefix):
            return jsonify({"ok": False, "error": "Invalid prefix. Use only letters, numbers, '-' or '_'."}), 400
        if password and (":" in password or re.search(r"\s", password)):
            return jsonify({"ok": False, "error": "Invalid password. Spaces and ':' are not allowed."}), 400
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

        existing = {c["system_name"].lower() for c in db_mod.list_clients(db_path)}
        created: list[str] = []
        idx = 1
        while len(created) < count and idx < 10000:
            cand = f"{prefix}{idx:02d}"
            legacy = f"{prefix}{idx}"
            idx += 1
            if cand.lower() in existing or legacy.lower() in existing:
                continue
            try:
                client = db_mod.add_client(
                    cand,
                    password,
                    exp_days=exp_days,
                    data_limit_gb=data_limit_gb,
                    db_path=db_path,
                    users_db_path=users_db_path,
                )
            except ValueError:
                continue
            existing.add(client["system_name"].lower())
            if CLIENT_OPS.is_file() and (MODULE_DIR / "easy-rsa" / "easyrsa").is_file() and client.get("password"):
                subprocess.run(
                    ["bash", str(CLIENT_OPS), "build_client", client["system_name"], client["password"]],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            created.append(client["system_name"])

        return jsonify({"ok": True, "created": created, "count": len(created)})

    @bp.route("/api/purge", methods=["POST"])
    @login_required
    def api_purge():
        runner = current_app.extensions["bluefalcon"]["runner"]
        ok, msg = runner.start_command(
            title="Remove OpenVPN Server Engine",
            cmd=["bash", str(CLIENT_OPS), "purge_engine"],
            reload_panel_on_success=False,
        )
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

    @bp.route("/api/traffic")
    @login_required
    def api_traffic():
        return jsonify(
            svc_mod.collect_client_traffic(db_path=db_path, status_log=status_log_path)
        )

    @bp.route("/api/clients/<system_name>/limits", methods=["POST"])
    @login_required
    def api_client_limits(system_name: str):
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
        password_raw = payload.get("password")
        password = str(password_raw).strip() if password_raw not in (None, "") else None
        if password is not None and (":" in password or re.search(r"\s", password)):
            return jsonify({"ok": False, "error": "Invalid password. Spaces and ':' are not allowed."}), 400
        try:
            updated = db_mod.update_client_limits(
                system_name,
                data_limit_gb=data_limit_gb,
                exp_days=exp_days,
                password=password,
                db_path=db_path,
                users_db_path=users_db_path,
            )
            return jsonify({"ok": True, "user": updated})
        except (KeyError, ValueError) as exc:
            return jsonify({"ok": False, "error": str(exc)}), (404 if isinstance(exc, KeyError) else 400)

    @bp.route("/api/clients/<system_name>/reset-traffic", methods=["POST"])
    @login_required
    def api_client_reset_traffic(system_name: str):
        live = svc_mod.parse_status_log(status_log_path).get(system_name) or {}
        ok = db_mod.reset_client_traffic(
            system_name,
            cur_live_rx=int(live.get("rx") or 0),
            cur_live_tx=int(live.get("tx") or 0),
            db_path=db_path,
        )
        if not ok:
            return jsonify({"ok": False, "error": "User not found."}), 404
        return jsonify({"ok": True})

    @bp.route("/api/clients/batch", methods=["POST"])
    @login_required
    def api_clients_batch():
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

        live_map = svc_mod.parse_status_log(status_log_path) if action == "reset_traffic" else {}
        affected = 0
        for sys_name in names:
            client = db_mod.get_client(sys_name, db_path=db_path)
            if not client:
                continue
            if action == "enable":
                db_mod.set_client_status(sys_name, "active", db_path=db_path, users_db_path=users_db_path)
            elif action == "disable":
                db_mod.set_client_status(sys_name, "paused", pause_reason="manual", db_path=db_path, users_db_path=users_db_path)
                svc_mod.kill_live_client(sys_name)
            elif action == "reset_traffic":
                lv = live_map.get(sys_name) or {}
                db_mod.reset_client_traffic(sys_name, cur_live_rx=int(lv.get("rx") or 0), cur_live_tx=int(lv.get("tx") or 0), db_path=db_path)
            elif action == "add_traffic":
                db_mod.update_client_limits(sys_name, add_data_gb=num_val, db_path=db_path, users_db_path=users_db_path)
            elif action == "set_traffic":
                db_mod.update_client_limits(sys_name, data_limit_gb=num_val, db_path=db_path, users_db_path=users_db_path)
            elif action == "set_expiry":
                db_mod.update_client_limits(sys_name, exp_days=int(num_val), db_path=db_path, users_db_path=users_db_path)
            elif action == "delete":
                svc_mod.kill_live_client(sys_name)
                if CLIENT_OPS.is_file() and (MODULE_DIR / "easy-rsa" / "easyrsa").is_file():
                    subprocess.run(["bash", str(CLIENT_OPS), "revoke_cert", sys_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                db_mod.delete_client(sys_name, db_path=db_path, users_db_path=users_db_path)
            affected += 1
        return jsonify({"ok": True, "affected": affected})

    @bp.route("/api/toggle/<system_name>", methods=["POST"])
    @login_required
    def api_toggle(system_name: str):
        try:
            new_status = db_mod.toggle_client_status(
                system_name, db_path=db_path, users_db_path=users_db_path
            )
            if new_status == "paused":
                svc_mod.kill_live_client(system_name)
            return jsonify({"ok": True, "system_name": system_name, "status": new_status})
        except KeyError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 404

    @bp.route("/api/revoke/<system_name>", methods=["POST"])
    @login_required
    def api_revoke(system_name: str):
        client = db_mod.get_client(system_name, db_path=db_path)
        if not client:
            return jsonify({"ok": False, "error": "User not found."}), 404
        svc_mod.kill_live_client(system_name)
        if CLIENT_OPS.is_file() and (MODULE_DIR / "easy-rsa" / "easyrsa").is_file():
            subprocess.run(
                ["bash", str(CLIENT_OPS), "revoke_cert", system_name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        db_mod.delete_client(system_name, db_path=db_path, users_db_path=users_db_path)
        return jsonify({"ok": True})

    @bp.route("/api/qr-info/<system_name>")
    @login_required
    def api_qr_info(system_name: str):
        client = db_mod.get_client(system_name, db_path=db_path)
        if not client:
            return jsonify({"ok": False, "error": "User not found."}), 404
        cfg_file = configs_dir / f"{client['system_name']}.ovpn"
        if not cfg_file.is_file():
            return jsonify({"ok": False, "error": "Config file (.ovpn) not found for this user."}), 404

        now = time.time()
        token = secrets.token_urlsafe(12)
        expires_in = 86400
        with qr_tokens_lock:
            expired = [t for t, (_, exp) in qr_tokens.items() if exp < now]
            for t in expired:
                qr_tokens.pop(t, None)
            qr_tokens[token] = (client["system_name"], now + expires_in)

        base_url = request.url_root.rstrip("/")
        dl_url = f"{base_url}/openvpn/qr-dl/{token}"
        status_url = f"{base_url}/openvpn/status/{token}"
        svg = _generate_qr_svg(dl_url)
        return jsonify(
            {
                "ok": True,
                "url": dl_url,
                "status_url": status_url,
                "svg": svg,
                "expires_in": expires_in,
            }
        )

    @bp.route("/status/<token>")
    def public_user_status(token: str):
        now = time.time()
        with qr_tokens_lock:
            entry = qr_tokens.get(token)
            if not entry or entry[1] < now:
                qr_tokens.pop(token, None)
                abort(404)
            sys_name = entry[0]

        client = db_mod.get_client(sys_name, db_path=db_path)
        if not client:
            abort(404)
        traffic_map = svc_mod.collect_client_traffic(db_path=db_path, status_log=status_log_path)
        st = traffic_map.get(sys_name, {})
        used_b = int(st.get("total", int(client.get("rx") or 0) + int(client.get("tx") or 0)))
        lim_b = int(client.get("data_limit_bytes") or 0)
        pct = min(100.0, (used_b * 100.0 / lim_b)) if lim_b > 0 else 0.0
        rem_b = max(0, lim_b - used_b) if lim_b > 0 else 0

        def _fmt(num: int) -> str:
            val = float(max(0, num))
            for unit in ("B", "KB", "MB", "GB", "TB"):
                if val < 1024 or unit == "TB":
                    return f"{int(val)} B" if unit == "B" else f"{val:.2f} {unit}"
                val /= 1024.0
            return "0 B"

        exp_ts = int(client.get("exp_ts") or 0)
        now_i = int(now)
        if exp_ts <= 0:
            time_text = "Unlimited"
        elif exp_ts < now_i:
            time_text = "Expired"
        else:
            rem_days = ((exp_ts - now_i) // 86400) + 1
            tot_days = int(client.get("total_days") or 0)
            tot_days = tot_days if tot_days >= rem_days else rem_days
            time_text = f"{rem_days} of {tot_days} days left"

        status_val = client.get("status") or "active"
        pause_reason = client.get("pause_reason") or ""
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

        ctx = {
            "protocol": "OpenVPN",
            "server_name": svc_mod.get_server_display_name(),
            "display_name": client["display_name"],
            "status_label": status_label,
            "status_tone": status_tone,
            "used_text": _fmt(used_b),
            "limit_text": _fmt(lim_b) if lim_b > 0 else "Unlimited",
            "remaining_text": _fmt(rem_b) if lim_b > 0 else "Unlimited",
            "pct": pct,
            "bar_tone": "over" if (lim_b > 0 and pct >= 95) else ("warn" if (lim_b > 0 and pct >= 75) else ""),
            "time_text": time_text,
            "app_qr_svg": None,
            "download_url": f"{request.url_root.rstrip('/')}/openvpn/qr-dl/{token}",
        }
        try:
            return render_template("partials/user_status.html", **ctx)
        except TemplateNotFound:
            return (
                f"<!doctype html><html><head><title>{ctx['display_name']} | OpenVPN Status</title></head>"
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
                qr_tokens.pop(token, None)
                abort(404)
            sys_name = entry[0]

        client = db_mod.get_client(sys_name, db_path=db_path)
        if not client:
            abort(404)
        cfg_file = configs_dir / f"{client['system_name']}.ovpn"
        if not cfg_file.is_file():
            abort(404)
        srv_name = svc_mod.get_server_display_name()
        dl_name = f"{srv_name} - {client['display_name']}.ovpn"
        return send_file(str(cfg_file), as_attachment=True, download_name=dl_name)

    @bp.route("/download/<system_name>")
    @login_required
    def download_config(system_name: str):
        client = db_mod.get_client(system_name, db_path=db_path)
        if not client:
            abort(404)
        cfg_file = configs_dir / f"{client['system_name']}.ovpn"
        if not cfg_file.is_file():
            abort(404)
        srv_name = svc_mod.get_server_display_name()
        dl_name = f"{srv_name} - {client['display_name']}.ovpn"
        return send_file(str(cfg_file), as_attachment=True, download_name=dl_name)

    return bp
