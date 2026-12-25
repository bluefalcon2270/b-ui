"""Core JSON API endpoints for telemetry, + Module Store, terminal, logs & preferences."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import re
import shlex
import shutil
import sqlite3
import subprocess
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

from flask import (
    Blueprint,
    Response,
    current_app,
    jsonify,
    render_template,
    request,
    session,
)

from ..backup import create_backup_bytes, list_backup_summary, restore_backup_bytes
from ..catalog import fetch_url_bytes, get_enriched_catalog
from ..config import read_panel_version
from ..db import (
    create_or_update_admin,
    get_raw_setting,
    get_settings,
    set_setting,
    update_admin_username,
    verify_user,
)
from ..ports import check_module_port_conflict, check_tcp_port_conflict
from ..security import (
    build_totp_uri,
    clear_audit_logs,
    generate_qr_svg,
    generate_secret_path,
    generate_totp_secret,
    get_client_ip,
    list_audit_logs,
    log_audit,
    validate_secret_path,
    verify_totp,
)
from ..telegram_bot import (
    detect_telegram_chat_id,
    get_telegram_config,
    send_backup_to_telegram,
    send_telegram_message,
)
from ..telemetry import collect_sysinfo
from ..ui.registry import discover_themes
from .auth import login_required

api_bp = Blueprint("api", __name__, url_prefix="/api")


@api_bp.route("/ui/themes")
@login_required
def api_ui_themes():
    return jsonify({"ok": True, "themes": [t.to_dict() for t in discover_themes()]})


@api_bp.route("/ui/preferences", methods=["POST"])
@login_required
def api_ui_preferences():
    db_path = Path(current_app.config["BF_DB_PATH"])
    payload = request.get_json(silent=True) or request.form

    valid_ids = {t.id for t in discover_themes()}
    if "ui_theme" in payload and payload.get("ui_theme") is not None:
        theme_id = str(payload.get("ui_theme")).strip().lower()
        if theme_id not in valid_ids:
            return jsonify({"ok": False, "error": f"Unknown UI theme: {theme_id}"}), 400
        set_setting(db_path, "ui_theme", theme_id)

    if "ui_color_mode" in payload and payload.get("ui_color_mode") is not None:
        mode = str(payload.get("ui_color_mode")).strip().lower()
        if mode not in {"dark", "light"}:
            return jsonify({"ok": False, "error": "Color mode must be 'dark' or 'light'."}), 400
        set_setting(db_path, "ui_color_mode", mode)

    cur = get_settings(db_path)
    return jsonify(
        {
            "ok": True,
            "ui_theme": cur.get("ui_theme", "classic"),
            "ui_color_mode": cur.get("ui_color_mode", "dark"),
        }
    )


@api_bp.route("/sysinfo")
@login_required
def api_sysinfo():
    recorder = current_app.extensions["bluefalcon"].get("metrics")
    if recorder is not None:
        return jsonify(recorder.latest())
    return jsonify(collect_sysinfo())


@api_bp.route("/sysinfo/history")
@login_required
def api_sysinfo_history():
    rng = (request.args.get("range") or "1m").strip().lower()
    recorder = current_app.extensions["bluefalcon"].get("metrics")
    if recorder is None:
        return jsonify({"ok": True, "range": rng, "current": collect_sysinfo(), "points": []})
    return jsonify(recorder.query_history(range_key=rng))


def _is_systemd_active(service: str) -> bool | None:
    if not shutil.which("systemctl"):
        return None
    try:
        res = subprocess.run(
            ["systemctl", "is-active", service],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        return (res.stdout or "").strip() == "active"
    except Exception:
        return None


def _count_sqlite_rows(db_file: Path, sql: str) -> int | None:
    if not db_file.is_file():
        return None
    try:
        conn = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True)
        try:
            row = conn.execute(sql).fetchone()
            return int(row[0]) if row and row[0] is not None else 0
        finally:
            conn.close()
    except Exception:
        return None


def _count_wg_online(binary: str, iface: str) -> int | None:
    if not shutil.which(binary):
        return None
    try:
        res = subprocess.run(
            [binary, "show", iface, "latest-handshakes"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if res.returncode != 0:
            return None
        now = int(time.time())
        online = 0
        for line in (res.stdout or "").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                hs = int(parts[1])
                if hs > 0 and (now - hs) <= 180:
                    online += 1
        return online
    except Exception:
        return None


def _count_openvpn_online() -> int | None:
    for p in (
        Path("/run/openvpn-server/status-server.log"),
        Path("/etc/openvpn/server/openvpn-status.log"),
    ):
        if p.is_file():
            try:
                cnt = 0
                for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("CLIENT_LIST,"):
                        cnt += 1
                return cnt
            except OSError:
                pass
    return None


@api_bp.route("/dashboard/tools")
@login_required
def api_dashboard_tools():
    """Return live status & user counts for all installed plugins shown on Dashboard."""
    bf_ext = current_app.extensions["bluefalcon"]
    modules_root = Path(current_app.config["BF_MODULES_ROOT"])
    loaded = bf_ext.get("loaded_plugins") or []
    items: list[dict] = []

    for plugin in loaded:
        pid = str(plugin.id).lower()
        entry: dict = {
            "id": pid,
            "name": plugin.name,
            "url": f"{plugin.url_prefix.rstrip('/')}/",
            "status": "ready",
            "running": True,
            "online": None,
            "total": None,
            "meta": "Ready",
        }
        if pid == "essentials":
            entry["meta"] = "Ready"
        elif pid == "warp":
            active = _is_systemd_active("wg-quick@wgcf")
            entry["running"] = bool(active)
            entry["status"] = "running" if active else ("stopped" if active is False else "ready")
            entry["meta"] = "Connected" if active else ("Off" if active is False else "Ready")
        elif pid == "openvpn":
            active = _is_systemd_active("openvpn-server@server")
            total = _count_sqlite_rows(modules_root / "openvpn" / "data" / "openvpn.db", "SELECT COUNT(*) FROM users")
            online = _count_openvpn_online()
            entry["running"] = bool(active)
            entry["status"] = "running" if active else ("stopped" if active is False else "ready")
            entry["total"] = total
            entry["online"] = online if active else 0
            if total is not None:
                entry["meta"] = f"{entry['online'] or 0} online · {total} user{'s' if total != 1 else ''}"
            else:
                entry["meta"] = "Running" if active else "Stopped"
        elif pid == "wireguard":
            active = _is_systemd_active("wg-quick@wg0")
            total = _count_sqlite_rows(modules_root / "wireguard" / "data" / "wireguard.db", "SELECT COUNT(*) FROM users")
            online = _count_wg_online("wg", "wg0") if active else 0
            entry["running"] = bool(active)
            entry["status"] = "running" if active else ("stopped" if active is False else "ready")
            entry["total"] = total
            entry["online"] = online
            if total is not None:
                entry["meta"] = f"{online or 0} online · {total} user{'s' if total != 1 else ''}"
            else:
                entry["meta"] = "Running" if active else "Stopped"
        elif pid == "amneziawg":
            active = _is_systemd_active("bluefalcon-amneziawg")
            total = _count_sqlite_rows(modules_root / "amneziawg" / "data" / "amneziawg.db", "SELECT COUNT(*) FROM users")
            online = _count_wg_online("awg", "awg0") if active else 0
            entry["running"] = bool(active)
            entry["status"] = "running" if active else ("stopped" if active is False else "ready")
            entry["total"] = total
            entry["online"] = online
            if total is not None:
                entry["meta"] = f"{online or 0} online · {total} user{'s' if total != 1 else ''}"
            else:
                entry["meta"] = "Running" if active else "Stopped"
        elif pid == "xray":
            active = _is_systemd_active("b-ui-xray")
            total = _count_sqlite_rows(modules_root / "xray" / "data" / "xray.db", "SELECT COUNT(*) FROM users")
            inb_cnt = _count_sqlite_rows(modules_root / "xray" / "data" / "xray.db", "SELECT COUNT(*) FROM inbounds WHERE enabled = 1")
            entry["running"] = bool(active)
            entry["status"] = "running" if active else ("stopped" if active is False else "ready")
            entry["total"] = total
            if total is not None:
                entry["meta"] = f"{inb_cnt or 0} inbound{'s' if (inb_cnt or 0) != 1 else ''} · {total} user{'s' if total != 1 else ''}"
            else:
                entry["meta"] = "Running" if active else "Stopped"
        items.append(entry)

    return jsonify({"ok": True, "tools": items})


@api_bp.route("/terminal")
@login_required
def api_terminal():
    runner = current_app.extensions["bluefalcon"]["runner"]
    st = runner.status()
    resp = jsonify(st)
    if st.get("needs_reload"):
        resp.headers["Connection"] = "close"
        resp.headers["Cache-Control"] = "no-store"
    return resp


@api_bp.route("/terminal/cancel", methods=["POST"])
@login_required
def api_terminal_cancel():
    runner = current_app.extensions["bluefalcon"]["runner"]
    ok, msg = runner.cancel()
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)


@api_bp.route("/store/catalog")
@login_required
def api_store_catalog():
    bf_ext = current_app.extensions["bluefalcon"]
    force = request.args.get("refresh") == "1"
    loaded_ids = {p.id for p in bf_ext["loaded_plugins"]}
    failed_ids = {p.id for p in bf_ext["failed_plugins"]}
    data = get_enriched_catalog(
        catalog_url=current_app.config["BF_CATALOG_URL"],
        modules_root=Path(current_app.config["BF_MODULES_ROOT"]),
        bin_dir=Path(current_app.config["BF_BIN_DIR"]),
        loaded_plugin_ids=loaded_ids,
        failed_plugin_ids=failed_ids,
        fetch_enabled=bool(current_app.config["BF_CATALOG_FETCH_ENABLED"]),
        force_refresh=force,
    )
    return jsonify(data)


def _is_valid_ipv4(val: str) -> bool:
    try:
        ipaddress.IPv4Address(val)
        return True
    except ValueError:
        return False


DOMAIN_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,}$")


def _parse_bool_flag(val, default: bool = False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in {"1", "true", "yes", "on"}


def _validate_store_install_config(
    module_id: str,
    config: dict,
    modules_root: Path,
    panel_port: int,
) -> tuple[dict[str, str] | None, str | None, int]:
    """Validate optional 1-step module install parameters and build env vars for install.sh."""
    if not isinstance(config, dict) or not config:
        return {}, None, 200

    if module_id == "warp":
        target = str(config.get("target") or "3").strip()
        if target not in {"1", "2", "3"}:
            return None, "WARP target must be 1 (IPv4), 2 (IPv6), or 3 (Dual-Stack).", 400
        raw_lic = str(config.get("license") or "").strip()
        clean_lic = re.sub(r"[^A-Za-z0-9\-]", "", raw_lic) or "free"
        return {
            "BF_AUTO_SETUP": "1",
            "BF_WARP_TARGET": target,
            "BF_WARP_LICENSE": clean_lic,
        }, None, 200

    if module_id == "openvpn":
        proto = str(config.get("protocol") or "udp").strip().lower()
        if proto not in {"udp", "tcp"}:
            return None, "OpenVPN protocol must be udp or tcp.", 400
        try:
            port = int(str(config.get("port") or "1194").strip())
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            return None, "OpenVPN port must be between 1 and 65535.", 400
        dns1 = str(config.get("dns") or "1.1.1.1").strip()
        dns2_raw = str(config.get("dns2") if config.get("dns2") is not None else "1.0.0.1").strip()
        dns2 = "None" if (not dns2_raw or dns2_raw.lower() == "none") else dns2_raw
        if not _is_valid_ipv4(dns1):
            return None, "Primary DNS must be a valid IPv4 address.", 400
        if dns2 != "None" and not _is_valid_ipv4(dns2):
            return None, "Secondary DNS must be a valid IPv4 address or left blank.", 400
        conn_raw = str(config.get("conn_limit") if config.get("conn_limit") is not None else "unlimited").strip().lower()
        if conn_raw in {"unlimited", "0", ""}:
            conn_limit = "unlimited"
        else:
            try:
                conn_n = int(conn_raw)
                if not (1 <= conn_n <= 50):
                    raise ValueError
                conn_limit = str(conn_n)
            except ValueError:
                return None, "Connection limit must be Unlimited or between 1 and 50.", 400
        cipher = str(config.get("cipher") or "AES-256-GCM").strip().upper()
        if cipher not in {"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"}:
            return None, "OpenVPN cipher must be AES-256-GCM, AES-128-GCM, or CHACHA20-POLY1305.", 400
        ipv6_raw = str(config.get("ipv6") if config.get("ipv6") is not None else "1").strip().lower()
        ipv6 = "0" if ipv6_raw in {"0", "off", "false", "no"} else "1"
        c2c_raw = str(config.get("client_to_client") if config.get("client_to_client") is not None else "0").strip().lower()
        c2c = "1" if c2c_raw in {"1", "on", "true", "yes"} else "0"
        try:
            mssfix = int(str(config.get("mssfix") if config.get("mssfix") not in (None, "") else "1240").strip())
            if not (1200 <= mssfix <= 1450):
                raise ValueError
        except ValueError:
            return None, "OpenVPN MTU / MSSFix must be between 1200 and 1450.", 400
        conflict = check_module_port_conflict(
            "openvpn", proto, port, modules_root=modules_root, panel_port=panel_port
        )
        if conflict:
            return None, conflict, 409
        return {
            "BF_AUTO_SETUP": "1",
            "BF_OVPN_PROTO": proto,
            "BF_OVPN_PORT": str(port),
            "BF_OVPN_DNS1": dns1,
            "BF_OVPN_DNS2": dns2,
            "BF_OVPN_LIMIT": conn_limit,
            "BF_OVPN_CIPHER": cipher,
            "BF_OVPN_IPV6": ipv6,
            "BF_OVPN_C2C": c2c,
            "BF_OVPN_MSSFIX": str(mssfix),
        }, None, 200

    if module_id == "wireguard":
        try:
            port = int(str(config.get("port") or "51820").strip())
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            return None, "WireGuard port must be between 1 and 65535.", 400
        dns1 = str(config.get("dns") or "1.1.1.1").strip()
        dns2_raw = str(config.get("dns2") if config.get("dns2") is not None else "1.0.0.1").strip()
        dns2 = "None" if (not dns2_raw or dns2_raw.lower() == "none") else dns2_raw
        if not _is_valid_ipv4(dns1):
            return None, "Primary DNS must be a valid IPv4 address.", 400
        if dns2 != "None" and not _is_valid_ipv4(dns2):
            return None, "Secondary DNS must be a valid IPv4 address or left blank.", 400
        conflict = check_module_port_conflict(
            "wireguard", "udp", port, modules_root=modules_root, panel_port=panel_port
        )
        if conflict:
            return None, conflict, 409
        return {
            "BF_AUTO_SETUP": "1",
            "BF_WG_PORT": str(port),
            "BF_WG_DNS1": dns1,
            "BF_WG_DNS2": dns2,
        }, None, 200

    if module_id == "amneziawg":
        port_raw = str(config.get("port") or "random").strip()
        if port_raw.lower() == "random" or not port_raw:
            port_val = "random"
        else:
            try:
                p_int = int(port_raw)
                if not (1 <= p_int <= 65535):
                    raise ValueError
            except ValueError:
                return None, "AmneziaWG port must be between 1 and 65535 (or 'random').", 400
            conflict = check_module_port_conflict(
                "amneziawg", "udp", p_int, modules_root=modules_root, panel_port=panel_port
            )
            if conflict:
                return None, conflict, 409
            port_val = str(p_int)

        dns1 = str(config.get("dns") or "1.1.1.1").strip()
        dns2_raw = str(config.get("dns2") if config.get("dns2") is not None else "1.0.0.1").strip()
        dns2 = "None" if (not dns2_raw or dns2_raw.lower() == "none") else dns2_raw
        if not _is_valid_ipv4(dns1):
            return None, "Primary DNS must be a valid IPv4 address.", 400
        if dns2 != "None" and not _is_valid_ipv4(dns2):
            return None, "Secondary DNS must be a valid IPv4 address or left blank.", 400

        stealth = str(config.get("stealth_mode") or "awg31").strip().lower()
        if stealth not in {"awg31", "awg20", "awg15"}:
            return None, "Stealth mode must be awg31, awg20, or awg15.", 400

        i1_mode = str(config.get("i1_mode") or "off").strip().lower()
        if i1_mode not in {"off", "quic", "stun"}:
            return None, "I1 decoy mode must be off, quic, or stun.", 400
        i1_sni = str(config.get("i1_sni") or "www.microsoft.com").strip() or "www.microsoft.com"
        if i1_mode == "quic" and not DOMAIN_RE.match(i1_sni):
            return None, "QUIC decoy SNI must be a valid domain name (e.g. www.microsoft.com).", 400

        env_out = {
            "BF_NONINTERACTIVE": "1",
            "BF_AWG_PORT": port_val,
            "BF_AWG_DNS": dns1,
            "BF_AWG_DNS2": dns2,
            "BF_AWG_STEALTH": stealth,
            "BF_AWG_I1_MODE": i1_mode,
            "BF_AWG_I1_SNI": i1_sni,
        }
        explicit_stealth_keys = ("h1", "h2", "h3", "h4", "header_protection_key")
        if any(str(config.get(k) or "").strip() for k in explicit_stealth_keys):
            try:
                import importlib.util
                st_path = Path(__file__).resolve().parents[2] / "engines" / "amneziawg" / "core" / "stealth.py"
                spec = importlib.util.spec_from_file_location("_bf_awg_stealth_val", str(st_path))
                if spec and spec.loader:
                    st_mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(st_mod)
                    st_cfg = dict(config)
                    if stealth == "awg31" and not str(st_cfg.get("header_protection_key") or "").strip():
                        st_cfg["header_protection_key"] = st_mod.generate_header_protection_key()
                    cleaned_st, st_err = st_mod.validate_stealth_params(st_cfg, stealth)
                    if st_err or cleaned_st is None:
                        return None, st_err or "Invalid AmneziaWG stealth parameters.", 400
                    env_out["BF_AWG_STEALTH_JSON"] = json.dumps(cleaned_st)
            except Exception as exc:
                return None, f"Failed to validate stealth parameters: {exc}", 400

        return env_out, None, 200

    if module_id == "xray":
        try:
            inb_count = int(config.get("count") or 1)
            if not (1 <= inb_count <= 25):
                raise ValueError
        except (TypeError, ValueError):
            return None, "Xray inbound count must be between 1 and 25.", 400

        ports_raw = str(config.get("ports") if config.get("ports") is not None else (config.get("port") or "443")).strip()
        port_tokens = [tok for tok in re.split(r"[\s,;]+", ports_raw) if tok]
        parsed_ports: list[int] = []
        for tok in port_tokens[:inb_count]:
            try:
                p_int = int(tok)
                if not (1 <= p_int <= 65535):
                    raise ValueError
            except ValueError:
                return None, f"Invalid Xray port '{tok}' (must be between 1 and 65535).", 400
            if p_int in parsed_ports:
                return None, f"Duplicate Xray port: {p_int}.", 400
            conflict = check_module_port_conflict(
                "xray", "tcp", p_int, modules_root=modules_root, panel_port=panel_port
            )
            if conflict:
                return None, conflict, 409
            parsed_ports.append(p_int)
        if not parsed_ports:
            parsed_ports = [443]
            conflict = check_module_port_conflict(
                "xray", "tcp", 443, modules_root=modules_root, panel_port=panel_port
            )
            if conflict:
                return None, conflict, 409

        transport = str(config.get("transport") or "raw").strip().lower()
        if transport not in {"raw", "xhttp"}:
            return None, "Xray transport must be raw or xhttp.", 400

        xhttp_mode = str(config.get("xhttp_mode") or "auto").strip().lower()
        if xhttp_mode not in {"auto", "packet-up", "stream-up", "stream-one"}:
            xhttp_mode = "auto"

        xhttp_path = str(config.get("xhttp_path") or "/api").strip() or "/api"
        if not xhttp_path.startswith("/"):
            xhttp_path = "/" + xhttp_path

        security = str(config.get("security") or "reality").strip().lower()
        if security not in {"reality", "tls"}:
            security = "reality"

        dests_raw = str(config.get("dests") if config.get("dests") is not None else (config.get("dest") or "www.microsoft.com:443")).strip()
        dest_tokens = [tok.strip() for tok in re.split(r"[\s,;]+", dests_raw) if tok.strip()]
        if not dest_tokens:
            return None, "SNI must be a valid domain (e.g. www.microsoft.com).", 400
        cleaned_dests: list[str] = []
        for dt in dest_tokens:
            clean_t = re.sub(r"^https?://", "", dt, flags=re.IGNORECASE).split("/")[0].strip()
            d_host = clean_t.split(":")[0].strip()
            if not DOMAIN_RE.match(d_host):
                return None, f"SNI '{dt}' must be a valid domain (e.g. www.microsoft.com).", 400
            cleaned_dests.append(clean_t if ":" in clean_t else f"{d_host}:443")

        utls = str(config.get("utls") or "chrome").strip().lower()
        if utls not in {"chrome", "randomized", "firefox", "safari", "ios", "android", "edge", "random"}:
            utls = "chrome"

        mldsa65 = "1" if str(config.get("mldsa65_enabled") or "0").strip().lower() in {"1", "true", "yes", "on"} else "0"
        vless_enc = str(config.get("vless_enc_mode") or "none").strip().lower()
        if vless_enc not in {"none", "x25519", "mlkem768"}:
            vless_enc = "none"

        dns1 = str(config.get("dns") if config.get("dns") is not None else "1.1.1.1").strip() or "system"
        dns2_raw = str(config.get("dns2") if config.get("dns2") is not None else "1.0.0.1").strip()
        if dns1.lower() in {"system", "localhost"}:
            dns1, dns2 = "system", ""
        else:
            if not _is_valid_ipv4(dns1):
                return None, "Primary DNS must be a valid IPv4 address or System Default.", 400
            dns2 = "" if (not dns2_raw or dns2_raw.lower() in {"none", "system"}) else dns2_raw
            if dns2 and not _is_valid_ipv4(dns2):
                return None, "Secondary DNS must be a valid IPv4 address or left blank.", 400

        remark = str(config.get("remark") or "").strip()[:64]
        block_priv = "0" if str(config.get("block_private", "1")).strip().lower() in {"0", "false", "no", "off"} else "1"
        block_bt = "0" if str(config.get("block_bittorrent", "1")).strip().lower() in {"0", "false", "no", "off"} else "1"
        block_ads = "1" if str(config.get("block_ads") or "0").strip().lower() in {"1", "true", "yes", "on"} else "0"
        warp_out = "0" if str(config.get("warp_outbound", "1")).strip().lower() in {"0", "false", "no", "off"} else "1"

        return {
            "BF_NONINTERACTIVE": "1",
            "BF_XRAY_COUNT": str(inb_count),
            "BF_XRAY_PORT": str(parsed_ports[0]),
            "BF_XRAY_PORTS": ",".join(str(p) for p in parsed_ports),
            "BF_XRAY_TRANSPORT": transport,
            "BF_XRAY_DEST": cleaned_dests[0],
            "BF_XRAY_DESTS": ",".join(cleaned_dests),
            "BF_XRAY_REMARK": remark,
            "BF_XRAY_DNS": dns1,
            "BF_XRAY_DNS2": dns2,
            "BF_XRAY_UTLS": utls,
            "BF_XRAY_MLDSA65": mldsa65,
            "BF_XRAY_VLESS_ENC": vless_enc,
            "BF_XRAY_XHTTP_MODE": xhttp_mode,
            "BF_XRAY_XHTTP_PATH": xhttp_path,
            "BF_XRAY_SECURITY": security,
            "BF_XRAY_BLOCK_PRIVATE": block_priv,
            "BF_XRAY_BLOCK_BT": block_bt,
            "BF_XRAY_BLOCK_ADS": block_ads,
            "BF_XRAY_WARP": warp_out,
        }, None, 200

    return {}, None, 200


def _load_xray_sni_module():
    import importlib.util
    import sys

    cached = sys.modules.get("_bf_xray_sni_mod")
    if cached is not None:
        return cached
    sni_path = Path(__file__).resolve().parents[2] / "engines" / "xray" / "core" / "sni_catalog.py"
    spec = importlib.util.spec_from_file_location("_bf_xray_sni_mod", str(sni_path))
    if not (spec and spec.loader):
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_bf_xray_sni_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


@api_bp.route("/tools/xray/sni-catalog")
@login_required
def api_tools_xray_sni_catalog():
    """Return the curated worldwide SNI catalog even before Xray is installed."""
    try:
        mod = _load_xray_sni_module()
        if mod:
            return jsonify({"ok": True, "catalog": mod.SNI_CATALOG})
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500
    return jsonify({"ok": True, "catalog": []})


@api_bp.route("/tools/xray/vps-location")
@login_required
def api_tools_xray_vps_location():
    """Detect the VPS's physical country & matched SNI catalog region (cached)."""
    try:
        mod = _load_xray_sni_module()
        if not mod:
            return jsonify({"ok": False, "region": "Global"}), 500
        pub_ip = ""
        try:
            xdb = Path(current_app.config.get("BF_MODULES_ROOT", "")) / "xray" / "data" / "xray.db"
            if xdb.is_file():
                import sqlite3

                con = sqlite3.connect(str(xdb), timeout=2.0)
                row = con.execute("SELECT public_ip FROM settings WHERE id = 1").fetchone()
                con.close()
                if row and row[0]:
                    pub_ip = str(row[0]).strip()
        except Exception:
            pass
        force = str(request.args.get("force") or "").lower() in {"1", "true", "yes"}
        return jsonify(mod.detect_vps_location(public_ip=pub_ip, force=force))
    except Exception as exc:
        return jsonify({"ok": False, "region": "Global", "error": str(exc)}), 500


@api_bp.route("/tools/xray/verify-sni", methods=["POST"])
@login_required
def api_tools_xray_verify_sni():
    """Server-side TLS 1.3 + HTTP/2 verification for a candidate Reality SNI target."""
    payload = request.get_json(silent=True) or {}
    target = str(payload.get("target") or "").strip()
    try:
        mod = _load_xray_sni_module()
        if mod:
            return jsonify(mod.verify_sni_target(target))
    except Exception as exc:
        return jsonify({"ok": False, "message": str(exc)}), 500
    return jsonify({"ok": False, "message": "SNI verifier unavailable."}), 500


@api_bp.route("/tools/xray/verify-sni-batch", methods=["POST"])
@login_required
def api_tools_xray_verify_sni_batch():
    """Parallel server-side TLS 1.3 + HTTP/2 + VPS ping + Quantum cert verification for multiple SNIs."""
    payload = request.get_json(silent=True) or {}
    targets = payload.get("targets") or []
    if not isinstance(targets, list):
        return jsonify({"ok": False, "error": "targets must be a list."}), 400
    try:
        timeout = max(1.0, min(5.0, float(payload.get("timeout") or 2.5)))
    except (TypeError, ValueError):
        timeout = 2.5
    try:
        mod = _load_xray_sni_module()
        if mod:
            results = mod.verify_sni_batch([str(t) for t in targets], timeout=timeout)
            return jsonify({"ok": True, "results": results})
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500
    return jsonify({"ok": False, "error": "SNI verifier unavailable."}), 500


@api_bp.route("/tools/amneziawg/stealth-random", methods=["POST"])
@login_required
def api_tools_awg_stealth_random():
    """Generate spec-compliant random AmneziaWG stealth field(s) even before install."""
    payload = request.get_json(silent=True) or {}
    field = str(payload.get("field") or "all").strip().lower()
    mode = str(payload.get("stealth_mode") or "awg31").strip().lower()
    current_vals = payload.get("current") if isinstance(payload.get("current"), dict) else {}
    try:
        import importlib.util
        st_path = Path(__file__).resolve().parents[2] / "engines" / "amneziawg" / "core" / "stealth.py"
        spec = importlib.util.spec_from_file_location("_bf_awg_stealth_rng", str(st_path))
        if not spec or not spec.loader:
            return jsonify({"ok": False, "error": "Stealth helper unavailable."}), 500
        st_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(st_mod)
        norm_mode = st_mod.normalize_stealth_mode(mode)
        values = st_mod.randomize_stealth_field(field, norm_mode, current_vals)
        return jsonify({"ok": True, "stealth_mode": norm_mode, "values": values})
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500


@api_bp.route("/store/action", methods=["POST"])
@login_required
def api_store_action():
    payload = request.get_json(silent=True) or {}
    module_id = str(payload.get("module_id") or "").strip().lower()
    action = str(payload.get("action") or "").strip().lower()

    if action not in {"install", "update", "uninstall"}:
        return jsonify({"ok": False, "error": "Invalid action."}), 400

    bf_ext = current_app.extensions["bluefalcon"]
    loaded_ids = {p.id for p in bf_ext["loaded_plugins"]}
    failed_ids = {p.id for p in bf_ext["failed_plugins"]}
    modules_root = Path(current_app.config["BF_MODULES_ROOT"])
    bin_dir = Path(current_app.config["BF_BIN_DIR"])

    catalog = get_enriched_catalog(
        catalog_url=current_app.config["BF_CATALOG_URL"],
        modules_root=modules_root,
        bin_dir=bin_dir,
        loaded_plugin_ids=loaded_ids,
        failed_plugin_ids=failed_ids,
        fetch_enabled=bool(current_app.config["BF_CATALOG_FETCH_ENABLED"]),
    )
    target = next((m for m in catalog["modules"] if m["id"] == module_id), None)
    if target is None:
        return jsonify({"ok": False, "error": f"Unknown module: {module_id}"}), 404

    runner = bf_ext["runner"]
    mod_name = target["name"]
    mod_dir = modules_root / module_id
    shortcut = target.get("shortcut", f"bf-{module_id}")

    if action in {"install", "update"}:
        env_extra: dict[str, str] = {}
        if action == "install":
            db_path = Path(current_app.config["BF_DB_PATH"])
            cur_settings = get_settings(db_path)
            active_panel_port = int(
                cur_settings.get("panel_port", current_app.config["BF_DEFAULT_PORT"])
            )
            env_extra, err_msg, err_code = _validate_store_install_config(
                module_id,
                payload.get("config") or {},
                modules_root=modules_root,
                panel_port=active_panel_port,
            )
            if err_msg:
                return jsonify({"ok": False, "error": err_msg}), err_code
        label = "Installing" if action == "install" else "Updating"
        display_title = mod_name if mod_name.lower().startswith("bluefalcon ") else f"BlueFalcon {mod_name}"
        local_installer = mod_dir / "install.sh"
        if local_installer.is_file():
            ok, msg = runner.start_command(
                title=f"{label} {display_title}",
                cmd=["bash", str(local_installer)],
                env_extra=env_extra or None,
                reload_panel_on_success=True,
                module_id=module_id,
                action=action,
            )
        else:
            ok, msg = runner.start_remote_script(
                title=f"{label} {display_title}",
                script_url=target["installer_url"],
                env_extra=env_extra or None,
                reload_panel_on_success=True,
                module_id=module_id,
                action=action,
            )
        if ok:
            log_audit(
                Path(current_app.config["BF_DB_PATH"]),
                f"module_{action}",
                f"Started {action} for {display_title}",
                actor=session.get("username") or "",
                ip=get_client_ip(),
                level="info",
            )
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

    # Uninstall flow — immediately purge stale unified user links for VPN engines
    if module_id in {"openvpn", "wireguard", "amneziawg", "xray"}:
        try:
            from ..unified_users import purge_protocol_links

            purge_protocol_links(Path(current_app.config["BF_DB_PATH"]), module_id)
        except Exception:
            pass
    uninstall_script = mod_dir / "uninstall.sh"
    if uninstall_script.is_file():
        ok, msg = runner.start_command(
            title=f"Uninstalling BlueFalcon {mod_name}",
            cmd=["bash", str(uninstall_script)],
            reload_panel_on_success=True,
            module_id=module_id,
            action="uninstall",
        )
    else:
        shortcut_path = bin_dir / shortcut
        ok, msg = runner.start_command(
            title=f"Removing BlueFalcon {mod_name}",
            cmd=[
                "bash",
                "-c",
                f'rm -f "{shortcut_path}" && rm -rf "{mod_dir}" && echo "Removed {mod_name}."',
            ],
            reload_panel_on_success=True,
            module_id=module_id,
            action="uninstall",
        )
    if ok:
        log_audit(
            Path(current_app.config["BF_DB_PATH"]),
            "module_uninstall",
            f"Started uninstall for {mod_name}",
            actor=session.get("username") or "",
            ip=get_client_ip(),
            level="warn",
        )
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)


@api_bp.route("/preferences/general", methods=["POST"])
@login_required
def api_update_general():
    db_path = Path(current_app.config["BF_DB_PATH"])
    current_settings = get_settings(db_path)
    old_port = int(current_settings.get("panel_port", current_app.config["BF_DEFAULT_PORT"]))
    data = request.get_json(silent=True)
    src = data if isinstance(data, dict) else request.form

    has_name = "server_name" in src
    has_port = "panel_port" in src

    server_name = (
        (str(src.get("server_name") or "")).strip()
        if has_name
        else str(current_settings.get("server_name") or "BlueFalcon VPS").strip()
    )
    port_raw = (
        (str(src.get("panel_port") or "")).strip()
        if has_port
        else str(old_port)
    )

    if not server_name or len(server_name) > 64:
        return jsonify({"ok": False, "error": "Server name must be 1-64 characters."}), 400

    try:
        new_port = int(port_raw)
        if not (1024 <= new_port <= 65535):
            raise ValueError
    except ValueError:
        return jsonify({"ok": False, "error": "Port must be between 1024 and 65535."}), 400

    if new_port != old_port:
        conflict = check_tcp_port_conflict(
            new_port,
            modules_root=Path(current_app.config["BF_MODULES_ROOT"]),
            ignore_current_port=old_port,
        )
        if conflict:
            return jsonify({"ok": False, "error": conflict}), 409

    # Optional Admin Account update inside the combined Panel Settings card
    active_user = (session.get("username") or "").strip()
    has_user = "username" in src
    new_user = (str(src.get("username") or "")).strip() if has_user else active_user
    current_pw = str(src.get("current_password") or "")
    new_pw = str(src.get("new_password") or "")
    wants_user_change = bool(has_user and new_user != active_user)
    wants_pw_change = bool(new_pw)
    wants_cred_change = wants_user_change or wants_pw_change

    if wants_cred_change:
        if not new_user:
            return jsonify({"ok": False, "error": "Username cannot be empty."}), 400
        if not current_pw:
            return jsonify({"ok": False, "error": "Enter your current password to update admin credentials."}), 400
        if not verify_user(db_path, active_user, current_pw):
            return jsonify({"ok": False, "error": "Current password is incorrect."}), 400

    if has_name or not has_port:
        set_setting(db_path, "server_name", server_name)
    if has_port or not has_name:
        set_setting(db_path, "panel_port", str(new_port))

    if wants_pw_change:
        create_or_update_admin(db_path, new_user, new_pw)
        session["username"] = new_user
    elif wants_user_change:
        update_admin_username(db_path, new_user)
        session["username"] = new_user

    changes: list[str] = []
    if has_name and server_name != str(current_settings.get("server_name") or "").strip():
        changes.append(f"server name -> '{server_name}'")
    if new_port != old_port:
        changes.append(f"port {old_port} -> {new_port}")
    if wants_user_change:
        changes.append(f"username -> '{new_user}'")
    if wants_pw_change:
        changes.append("password updated")
    if changes:
        log_audit(
            db_path,
            "settings_updated",
            "Updated panel settings: " + ", ".join(changes),
            actor=session.get("username") or active_user,
            ip=get_client_ip(),
            level="info",
        )

    if new_port != old_port:
        _apply_systemd_port(new_port, str(current_app.config["BF_SYSTEMD_SERVICE"]))
        host = request.host.split(":")[0]
        scheme = request.scheme
        sec_slug = get_raw_setting(db_path, "panel_secret_path", "").strip().strip("/")
        prefix = f"/{sec_slug}" if sec_slug else ""
        target_url = f"{scheme}://{host}:{new_port}{prefix}/preferences"
        return render_template(
            "port_transition.html", new_port=new_port, target_url=target_url
        )

    return jsonify(
        {
            "ok": True,
            "message": "Settings saved.",
            "port_changed": False,
            "username": session.get("username", active_user),
        }
    )


@api_bp.route("/preferences/ssl", methods=["POST"])
@login_required
def api_enable_ssl():
    payload = request.get_json(silent=True) or request.form
    domain = str(payload.get("domain") or "").strip()
    if not domain or not DOMAIN_RE.match(domain):
        return jsonify({"ok": False, "error": "Enter a valid domain name (e.g. panel.example.com)."}), 400

    ssl_script = Path(__file__).resolve().parent.parent / "ssl_setup.sh"
    runner = current_app.extensions["bluefalcon"]["runner"]
    ok, msg = runner.start_command(
        title=f"Enable HTTPS SSL for Panel ({domain})",
        cmd=["bash", str(ssl_script), "enable", domain],
        reload_panel_on_success=True,
    )
    db_path = Path(current_app.config["BF_DB_PATH"])
    if ok:
        log_audit(
            db_path,
            "ssl_enable",
            f"Requested HTTPS SSL certificate for '{domain}'",
            actor=session.get("username") or "",
            ip=get_client_ip(),
            level="info",
        )
    port = get_settings(db_path).get("panel_port", current_app.config["BF_DEFAULT_PORT"])
    sec_slug = get_raw_setting(db_path, "panel_secret_path", "").strip().strip("/")
    prefix = f"/{sec_slug}" if sec_slug else ""
    return jsonify(
        {
            "ok": ok,
            "message": msg,
            "https_url": f"https://{domain}:{port}{prefix}/preferences",
        }
    ), (200 if ok else 409)


@api_bp.route("/preferences/ssl/remove", methods=["POST"])
@login_required
def api_remove_ssl():
    ssl_script = Path(__file__).resolve().parent.parent / "ssl_setup.sh"
    runner = current_app.extensions["bluefalcon"]["runner"]
    ok, msg = runner.start_command(
        title="Disable Panel HTTPS SSL (Revert to HTTP)",
        cmd=["bash", str(ssl_script), "remove"],
        reload_panel_on_success=True,
    )
    if ok:
        log_audit(
            Path(current_app.config["BF_DB_PATH"]),
            "ssl_remove",
            "Disabled Panel HTTPS SSL (reverted to HTTP)",
            actor=session.get("username") or "",
            ip=get_client_ip(),
            level="warn",
        )
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)


@api_bp.route("/preferences/password", methods=["POST"])
@login_required
def api_update_password():
    db_path = Path(current_app.config["BF_DB_PATH"])
    payload = request.get_json(silent=True) or request.form
    current_pw = payload.get("current_password") or ""
    new_user = (payload.get("username") or session.get("username") or "").strip()
    new_pw = payload.get("new_password") or ""

    active_user = session.get("username") or ""
    if not verify_user(db_path, active_user, current_pw):
        return jsonify({"ok": False, "error": "Current password is incorrect."}), 400
    if not new_user:
        return jsonify({"ok": False, "error": "Username cannot be empty."}), 400
    if not new_pw:
        return jsonify({"ok": False, "error": "New password cannot be empty."}), 400

    create_or_update_admin(db_path, new_user, new_pw)
    session["username"] = new_user
    log_audit(
        db_path,
        "password_changed",
        f"Updated admin credentials for '{new_user}'",
        actor=new_user,
        ip=get_client_ip(),
        level="info",
    )
    return jsonify({"ok": True, "message": "Credentials updated successfully."})


@api_bp.route("/preferences/secret-path", methods=["POST"])
@login_required
def api_update_secret_path():
    db_path = Path(current_app.config["BF_DB_PATH"])
    payload = request.get_json(silent=True) or request.form
    raw_enabled = payload.get("enabled")
    enabled = str(raw_enabled).strip().lower() in {"1", "true", "yes", "on"}
    raw_path = str(payload.get("path") or "").strip()

    host_base = f"{request.scheme}://{request.host}"
    if not enabled:
        set_setting(db_path, "panel_secret_path", "")
        log_audit(
            db_path,
            "security_secret_url",
            "Disabled Secret Panel URL (root login restored)",
            actor=session.get("username") or "",
            ip=get_client_ip(),
            level="warn",
        )
        return jsonify(
            {
                "ok": True,
                "enabled": False,
                "path": "",
                "panel_url": f"{host_base}/",
                "redirect_url": "/preferences",
                "message": "Secret Panel URL disabled.",
            }
        )

    if not raw_path:
        raw_path = "bluefalcon"
    valid, clean, err = validate_secret_path(raw_path)
    if not valid:
        return jsonify({"ok": False, "error": err}), 400

    set_setting(db_path, "panel_secret_path", clean)
    log_audit(
        db_path,
        "security_secret_url",
        "Enabled Secret Panel URL (custom access path active)",
        actor=session.get("username") or "",
        ip=get_client_ip(),
        level="success",
    )
    return jsonify(
        {
            "ok": True,
            "enabled": True,
            "path": clean,
            "panel_url": f"{host_base}/{clean}",
            "redirect_url": f"/{clean}/preferences",
            "message": "Secret Panel URL saved.",
        }
    )


@api_bp.route("/preferences/panel-urls", methods=["POST"])
@login_required
def api_update_panel_urls():
    """Save both Admin Path and User Portal Path under one unified toggle."""
    db_path = Path(current_app.config["BF_DB_PATH"])
    payload = request.get_json(silent=True) or request.form
    host_base = f"{request.scheme}://{request.host}"

    def _as_bool(v: Any) -> bool:
        return str(v).strip().lower() in {"1", "true", "yes", "on"}

    if "enabled" in payload:
        both_on = _as_bool(payload.get("enabled"))
        admin_enabled = both_on
        portal_enabled = both_on
    else:
        admin_enabled = _as_bool(payload.get("admin_enabled"))
        portal_enabled = _as_bool(payload.get("portal_enabled"))
    raw_admin = str(payload.get("admin_path") or "").strip()
    raw_portal = str(payload.get("portal_path") or "").strip()

    old_admin = (get_settings(db_path).get("panel_secret_path") or "").strip().strip("/")
    clean_admin = ""
    if admin_enabled:
        if not raw_admin:
            raw_admin = "admin"
        ok, clean_admin, err = validate_secret_path(raw_admin)
        if not ok:
            return jsonify({"ok": False, "error": f"Admin Path: {err}"}), 400

    clean_portal = raw_portal.strip("/") or "user"
    if portal_enabled:
        ok, clean_portal, err = validate_secret_path(clean_portal)
        if not ok:
            return jsonify({"ok": False, "error": f"User Path: {err}"}), 400
    else:
        ok, validated, _ = validate_secret_path(clean_portal)
        clean_portal = validated if ok else "user"

    if admin_enabled and portal_enabled and clean_admin.lower() == clean_portal.lower():
        return jsonify({"ok": False, "error": "Admin Path and User Path must be different."}), 400

    set_setting(db_path, "panel_secret_path", clean_admin if admin_enabled else "")
    set_setting(db_path, "portal_enabled", "1" if portal_enabled else "0")
    set_setting(db_path, "portal_path", clean_portal)

    log_audit(
        db_path,
        "security_secret_url",
        f"Updated Panel URLs (Admin={'/' + clean_admin if admin_enabled else 'root'}, User={'/' + clean_portal if portal_enabled else 'off'})",
        actor=session.get("username") or "",
        ip=get_client_ip(),
        level="info",
    )

    new_admin = clean_admin if admin_enabled else ""
    redirect_url = ""
    if new_admin != old_admin:
        redirect_url = f"/{new_admin}/preferences" if new_admin else "/preferences"

    return jsonify(
        {
            "ok": True,
            "enabled": bool(admin_enabled or portal_enabled),
            "admin_enabled": admin_enabled,
            "admin_path": clean_admin or "admin",
            "portal_enabled": portal_enabled,
            "portal_path": clean_portal,
            "admin_url": f"{host_base}/{clean_admin}" if admin_enabled else f"{host_base}/",
            "portal_url": f"{host_base}/{clean_portal}" if portal_enabled else "",
            "redirect_url": redirect_url,
            "message": "Panel URLs saved.",
        }
    )


@api_bp.route("/preferences/tools-layout", methods=["POST"])
@login_required
def api_set_tools_layout():
    db_path = Path(current_app.config["BF_DB_PATH"])
    payload = request.get_json(silent=True) or request.form
    layout = str(payload.get("layout") or "1").strip()
    if layout not in {"1", "2", "3", "4"}:
        return jsonify({"ok": False, "error": "Invalid layout option."}), 400
    set_setting(db_path, "tools_layout", layout)
    return jsonify({"ok": True, "layout": layout})


@api_bp.route("/preferences/2fa/setup", methods=["POST"])
@login_required
def api_2fa_setup():
    db_path = Path(current_app.config["BF_DB_PATH"])
    settings = get_settings(db_path)
    secret = generate_totp_secret()
    session["pending_totp_secret"] = secret
    account = (session.get("username") or "admin").strip()
    server_label = (settings.get("server_name") or "BlueFalcon Panel").strip()
    issuer = f"BlueFalcon ({server_label})" if server_label != "BlueFalcon Panel" else "BlueFalcon Panel"
    uri = build_totp_uri(secret, account=account, issuer=issuer)
    qr_svg = generate_qr_svg(uri)
    return jsonify(
        {
            "ok": True,
            "secret": secret,
            "uri": uri,
            "qr_svg": qr_svg,
        }
    )


@api_bp.route("/preferences/2fa/verify", methods=["POST"])
@login_required
def api_2fa_verify():
    db_path = Path(current_app.config["BF_DB_PATH"])
    payload = request.get_json(silent=True) or request.form
    code = str(payload.get("code") or "").strip()
    pending = session.get("pending_totp_secret") or ""
    if not pending:
        return jsonify({"ok": False, "error": "Start 2-Step Login setup first to generate a key."}), 400
    if not verify_totp(pending, code):
        return jsonify({"ok": False, "error": "Invalid 6-digit code. Check your authenticator app and try again."}), 400

    set_setting(db_path, "totp_secret", pending)
    set_setting(db_path, "totp_enabled", "1")
    session.pop("pending_totp_secret", None)
    log_audit(
        db_path,
        "security_2fa",
        "Enabled 2-Step Login (TOTP authenticator)",
        actor=session.get("username") or "",
        ip=get_client_ip(),
        level="success",
    )
    return jsonify({"ok": True, "enabled": True, "message": "2-Step Login is now active."})


@api_bp.route("/preferences/2fa/disable", methods=["POST"])
@login_required
def api_2fa_disable():
    db_path = Path(current_app.config["BF_DB_PATH"])
    payload = request.get_json(silent=True) or request.form
    current_pw = str(payload.get("current_password") or "")
    code = str(payload.get("code") or "").strip()
    active_user = (session.get("username") or "").strip()
    stored_secret = get_raw_setting(db_path, "totp_secret", "").strip()

    verified = False
    if current_pw and verify_user(db_path, active_user, current_pw):
        verified = True
    elif code and stored_secret and verify_totp(stored_secret, code):
        verified = True

    if not verified:
        return jsonify({"ok": False, "error": "Enter your current password or a valid 6-digit authenticator code to disable 2FA."}), 400

    set_setting(db_path, "totp_enabled", "0")
    set_setting(db_path, "totp_secret", "")
    session.pop("pending_totp_secret", None)
    log_audit(
        db_path,
        "security_2fa",
        "Disabled 2-Step Login (TOTP authenticator)",
        actor=active_user,
        ip=get_client_ip(),
        level="warn",
    )
    return jsonify({"ok": True, "enabled": False, "message": "2-Step Login disabled."})


def _parse_version_tuple(ver: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", ver or "")
    return tuple(int(n) for n in nums) if nums else (0,)


def _fetch_remote_panel_version(api_url: str, raw_url: str) -> str | None:
    """Fetch latest VERSION from zero-cache GitHub Contents API first, then raw fallback."""
    import base64
    import json as _json

    if api_url:
        try:
            body = fetch_url_bytes(api_url, timeout=8.0).decode("utf-8", errors="ignore").strip()
            if body.startswith("{"):
                parsed = _json.loads(body)
                b64 = str(parsed.get("content") or "").strip()
                if b64:
                    decoded = base64.b64decode(b64).decode("utf-8", errors="ignore").strip()
                    if decoded and len(decoded) <= 32:
                        return decoded
            elif body and len(body) <= 32:
                return body
        except Exception:  # noqa: BLE001
            pass

    if raw_url:
        try:
            remote = fetch_url_bytes(raw_url, timeout=8.0).decode("utf-8", errors="ignore").strip()
            if remote and len(remote) <= 32:
                return remote
        except Exception:  # noqa: BLE001
            pass
    return None


@api_bp.route("/panel/update-check")
@login_required
def api_panel_update_check():
    current_ver = read_panel_version() or str(current_app.config.get("BF_VERSION", "v1.0"))
    latest_ver = current_ver
    checked_remote = False

    if current_app.config.get("BF_UPDATE_CHECK_ENABLED", True):
        api_url = str(current_app.config.get("BF_PANEL_VERSION_API_URL") or "").strip()
        ver_url = str(current_app.config.get("BF_PANEL_VERSION_URL") or "").strip()
        remote = _fetch_remote_panel_version(api_url, ver_url)
        if remote:
            latest_ver = remote
            checked_remote = True

    update_available = _parse_version_tuple(latest_ver) > _parse_version_tuple(current_ver)
    return jsonify(
        {
            "ok": True,
            "current_version": current_ver,
            "latest_version": latest_ver,
            "update_available": update_available,
            "checked_remote": checked_remote,
        }
    )


def _fetch_remote_text(api_url: str, raw_url: str, max_bytes: int = 262144) -> str | None:
    """Fetch a UTF-8 text file via GitHub Contents API first, then raw fallback."""
    import base64

    if api_url:
        try:
            body = fetch_url_bytes(api_url, timeout=8.0)[:max_bytes * 2].decode("utf-8", errors="ignore").strip()
            if body.startswith("{"):
                parsed = json.loads(body)
                b64 = str(parsed.get("content") or "").strip()
                if b64:
                    decoded = base64.b64decode(b64)[:max_bytes].decode("utf-8", errors="ignore")
                    if decoded.strip():
                        return decoded
            elif body:
                return body[:max_bytes]
        except Exception:  # noqa: BLE001
            pass

    if raw_url:
        try:
            raw_text = fetch_url_bytes(raw_url, timeout=8.0)[:max_bytes].decode("utf-8", errors="ignore")
            if raw_text.strip():
                return raw_text
        except Exception:  # noqa: BLE001
            pass
    return None


_CL_VER_RE = re.compile(
    r"^(?:##\s+)?(?:\[?(v\d+(?:\.\d+)*)\]?)\s*(?:\(([^)]+)\)|-\s*([0-9.\-]+))\s*$",
    re.IGNORECASE,
)
_CL_ITEM_RE = re.compile(
    r"^-\s+(ADD|FIX|UPDATE|CHANGE|REMOVE)\s*-\s*(.+?):?\s*$",
    re.IGNORECASE,
)
_CL_LEGACY_SEC_RE = re.compile(r"^###\s+(Added|Fixed|Changed|Updated|Removed)\s*$", re.IGNORECASE)
_CL_LEGACY_TAG_MAP = {
    "added": "ADD",
    "fixed": "FIX",
    "changed": "UPDATE",
    "updated": "UPDATE",
    "removed": "REMOVE",
}


def _parse_changelog_markdown(text: str, current_ver: str = "") -> list[dict[str, Any]]:
    """Parse CHANGELOG.md (new `- TAG - Title:` format + legacy fallback) into structured releases."""
    releases: list[dict[str, Any]] = []
    cur_rel: dict[str, Any] | None = None
    cur_item: dict[str, Any] | None = None
    legacy_tag = "UPDATE"
    cur_tuple = _parse_version_tuple(current_ver) if current_ver else ()

    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("# "):
            continue

        vm = _CL_VER_RE.match(line)
        if vm:
            ver = vm.group(1)
            date_str = (vm.group(2) or vm.group(3) or "").strip().replace("-", ".")
            vt = _parse_version_tuple(ver)
            cur_rel = {
                "version": ver,
                "date": date_str,
                "is_current": bool(cur_tuple and vt == cur_tuple),
                "is_newer": bool(cur_tuple and vt > cur_tuple),
                "items": [],
            }
            releases.append(cur_rel)
            cur_item = None
            legacy_tag = "UPDATE"
            continue

        if cur_rel is None:
            continue

        im = _CL_ITEM_RE.match(line)
        if im:
            tag = im.group(1).upper()
            if tag == "CHANGE":
                tag = "UPDATE"
            title = im.group(2).strip().rstrip(":")
            cur_item = {"tag": tag, "title": title, "details": []}
            cur_rel["items"].append(cur_item)
            continue

        sm = _CL_LEGACY_SEC_RE.match(line)
        if sm:
            legacy_tag = _CL_LEGACY_TAG_MAP.get(sm.group(1).lower(), "UPDATE")
            cur_item = None
            continue

        if line.startswith("- "):
            body = line[2:].strip()
            bold_m = re.match(r"^\*\*(.+?):?\*\*:?\s*(.*)$", body)
            if bold_m:
                title = bold_m.group(1).strip().rstrip(":")
                detail = bold_m.group(2).strip()
                cur_item = {
                    "tag": legacy_tag,
                    "title": title,
                    "details": [detail] if detail else [],
                }
            else:
                cur_item = {"tag": legacy_tag, "title": body, "details": []}
            cur_rel["items"].append(cur_item)
            continue

        if cur_item is not None:
            cur_item["details"].append(line)

    return releases


@api_bp.route("/panel/changelogs")
@login_required
def api_panel_changelogs():
    """Return structured release changelogs (remote GitHub when newer, local CHANGELOG.md fallback)."""
    current_ver = read_panel_version() or str(current_app.config.get("BF_VERSION", "v1.0"))
    cl_path = Path(current_app.config.get("BF_CHANGELOG_PATH", Path(__file__).resolve().parents[2] / "CHANGELOG.md"))
    local_text = ""
    if cl_path.is_file():
        try:
            local_text = cl_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            local_text = ""

    local_releases = _parse_changelog_markdown(local_text, current_ver)
    releases = local_releases
    source = "local"

    if current_app.config.get("BF_UPDATE_CHECK_ENABLED", True):
        api_url = str(current_app.config.get("BF_PANEL_CHANGELOG_API_URL") or "").strip()
        raw_url = str(current_app.config.get("BF_PANEL_CHANGELOG_URL") or "").strip()
        remote_text = _fetch_remote_text(api_url, raw_url)
        if remote_text:
            remote_releases = _parse_changelog_markdown(remote_text, current_ver)
            if remote_releases:
                local_top = _parse_version_tuple(local_releases[0]["version"]) if local_releases else (0,)
                remote_top = _parse_version_tuple(remote_releases[0]["version"])
                if remote_top >= local_top:
                    releases = remote_releases
                    source = "remote"

    return jsonify(
        {
            "ok": True,
            "current_version": current_ver,
            "source": source,
            "releases": releases,
        }
    )


@api_bp.route("/panel/update", methods=["POST"])
@login_required
def api_panel_update():
    runner = current_app.extensions["bluefalcon"]["runner"]
    installer_url = str(current_app.config.get("BF_PANEL_INSTALLER_URL") or "").strip()
    if not installer_url:
        return jsonify({"ok": False, "error": "Panel installer URL is not configured."}), 400
    ok, msg = runner.start_remote_script(
        title="Updating BlueFalcon UI",
        script_url=installer_url,
        reload_panel_on_success=True,
        module_id="panel",
        action="update",
    )
    if ok:
        log_audit(
            Path(current_app.config["BF_DB_PATH"]),
            "panel_update",
            "Started BlueFalcon UI update",
            actor=session.get("username") or "",
            ip=get_client_ip(),
            level="info",
        )
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)


@api_bp.route("/panel/restart", methods=["POST"])
@login_required
def api_panel_restart():
    service = str(current_app.config.get("BF_SYSTEMD_SERVICE") or "b-ui").strip()
    log_audit(
        Path(current_app.config["BF_DB_PATH"]),
        "panel_restart",
        "Triggered BlueFalcon UI restart",
        actor=session.get("username") or "",
        ip=get_client_ip(),
        level="info",
    )
    if shutil.which("systemctl"):
        def _delayed_restart() -> None:
            time.sleep(0.8)
            subprocess.run(["systemctl", "restart", service], check=False)

        threading.Thread(target=_delayed_restart, daemon=True).start()
    return jsonify({"ok": True, "message": "Restarting BlueFalcon UI..."})


_MODULE_UPDATES_LOCK = threading.Lock()
_MODULE_UPDATES_CACHE: dict[str, dict] = {}
_MODULE_UPDATES_TTL = 300.0


def _raw_base_url_for_module(mod: dict, github_org: str = "bluefalcon2270") -> str:
    installer = str(mod.get("installer_url") or "").strip()
    if installer.endswith("/install.sh"):
        return installer[: -len("/install.sh")]
    repo = str(mod.get("repo") or "").strip()
    if repo:
        return f"https://raw.githubusercontent.com/{github_org}/{repo}/main"
    return ""


def _fetch_text_url(url: str, timeout: float = 8.0) -> str | None:
    if not url:
        return None
    try:
        return fetch_url_bytes(url, timeout=timeout).decode("utf-8", errors="ignore")
    except Exception:  # noqa: BLE001
        return None


def _extract_changelog_notes(raw_md: str, installed_ver: str) -> str:
    """Return markdown changelog sections newer than installed_ver, or the top release section."""
    if not raw_md:
        return ""
    sections = re.split(r"(?m)^(?=## \[?v?\d)", raw_md.strip())
    releases = [s.strip() for s in sections if s.strip().startswith("## ")]
    if not releases:
        return raw_md.strip()[:1600]

    inst_tuple = _parse_version_tuple(installed_ver)
    newer: list[str] = []
    for sec in releases:
        first_line = sec.splitlines()[0]
        m = re.search(r"v\d+(?:\.\d+)*", first_line, re.IGNORECASE)
        sec_ver = m.group(0) if m else ""
        if sec_ver and _parse_version_tuple(sec_ver) > inst_tuple:
            newer.append(sec)
        else:
            break

    picked = newer[:4] if newer else [releases[0]]
    return "\n\n".join(picked)[:3000]


def _check_single_module_update(
    mod: dict,
    modules_root: Path,
    fetch_enabled: bool,
    force_refresh: bool,
) -> dict:
    mod_id = str(mod.get("id") or "")
    installed_ver = str(mod.get("installed_version") or "").strip()
    if installed_ver.lower() == "installed":
        installed_ver = ""
    now = time.time()

    if not force_refresh and fetch_enabled:
        with _MODULE_UPDATES_LOCK:
            cached = _MODULE_UPDATES_CACHE.get(mod_id)
            if (
                cached
                and (now - cached["ts"]) < _MODULE_UPDATES_TTL
                and cached["installed_version"] == installed_ver
            ):
                return dict(cached["payload"])

    latest_ver = installed_ver
    checked_remote = False
    raw_changelog = ""

    if fetch_enabled:
        base_url = _raw_base_url_for_module(mod)
        if base_url:
            remote_ver = _fetch_text_url(f"{base_url}/VERSION", timeout=4.0)
            if remote_ver and remote_ver.strip():
                latest_ver = remote_ver.strip().splitlines()[0].strip()
                checked_remote = True
            remote_cl = _fetch_text_url(f"{base_url}/CHANGELOG.md", timeout=4.0)
            if remote_cl:
                raw_changelog = remote_cl

    if not raw_changelog:
        local_cl = modules_root / mod_id / "CHANGELOG.md"
        if local_cl.is_file():
            try:
                raw_changelog = local_cl.read_text(encoding="utf-8", errors="replace")
            except OSError:
                raw_changelog = ""

    update_available = bool(
        checked_remote
        and latest_ver
        and _parse_version_tuple(latest_ver) > _parse_version_tuple(installed_ver)
    )
    changelog_excerpt = _extract_changelog_notes(raw_changelog, installed_ver)
    payload = {
        "id": mod_id,
        "name": str(mod.get("name") or mod_id),
        "installed_version": installed_ver or "unknown",
        "latest_version": latest_ver or installed_ver or "unknown",
        "update_available": update_available,
        "checked_remote": checked_remote,
        "changelog": changelog_excerpt or "No changelog details available yet.",
    }
    if fetch_enabled and checked_remote:
        with _MODULE_UPDATES_LOCK:
            _MODULE_UPDATES_CACHE[mod_id] = {
                "ts": now,
                "installed_version": installed_ver,
                "payload": dict(payload),
            }
    return payload


@api_bp.route("/store/updates")
@login_required
def api_store_updates():
    bf_ext = current_app.extensions["bluefalcon"]
    force = request.args.get("refresh") == "1"
    only_mod = (request.args.get("module") or "").strip().lower()
    loaded_ids = {p.id for p in bf_ext["loaded_plugins"]}
    failed_ids = {p.id for p in bf_ext["failed_plugins"]}
    modules_root = Path(current_app.config["BF_MODULES_ROOT"])
    fetch_enabled = bool(current_app.config.get("BF_CATALOG_FETCH_ENABLED", True))

    catalog = get_enriched_catalog(
        catalog_url=current_app.config["BF_CATALOG_URL"],
        modules_root=modules_root,
        bin_dir=Path(current_app.config["BF_BIN_DIR"]),
        loaded_plugin_ids=loaded_ids,
        failed_plugin_ids=failed_ids,
        fetch_enabled=fetch_enabled,
        force_refresh=force,
    )
    targets = [
        m
        for m in catalog.get("modules", [])
        if m.get("installed") and (not only_mod or str(m.get("id", "")).lower() == only_mod)
    ]

    results: dict[str, dict] = {}
    if targets:
        max_workers = min(6, len(targets))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = {
                pool.submit(
                    _check_single_module_update, m, modules_root, fetch_enabled, force
                ): m["id"]
                for m in targets
            }
            for fut in concurrent.futures.as_completed(futs):
                mod_id = futs[fut]
                try:
                    results[mod_id] = fut.result()
                except Exception:  # noqa: BLE001
                    results[mod_id] = {
                        "id": mod_id,
                        "installed_version": "unknown",
                        "latest_version": "unknown",
                        "update_available": False,
                        "checked_remote": False,
                        "changelog": "Could not retrieve changelog.",
                    }

    return jsonify({"ok": True, "updates": results})


@api_bp.route("/store/update-all", methods=["POST"])
@login_required
def api_store_update_all():
    """Update multiple outdated installed tools sequentially in the Deployment Terminal."""
    payload = request.get_json(silent=True) or {}
    req_ids = payload.get("module_ids")
    bf_ext = current_app.extensions["bluefalcon"]
    loaded_ids = {p.id for p in bf_ext["loaded_plugins"]}
    failed_ids = {p.id for p in bf_ext["failed_plugins"]}
    modules_root = Path(current_app.config["BF_MODULES_ROOT"])
    bin_dir = Path(current_app.config["BF_BIN_DIR"])
    fetch_enabled = bool(current_app.config.get("BF_CATALOG_FETCH_ENABLED", True))

    catalog = get_enriched_catalog(
        catalog_url=current_app.config["BF_CATALOG_URL"],
        modules_root=modules_root,
        bin_dir=bin_dir,
        loaded_plugin_ids=loaded_ids,
        failed_plugin_ids=failed_ids,
        fetch_enabled=fetch_enabled,
    )
    installed_map = {
        str(m.get("id") or "").lower(): m
        for m in catalog.get("modules", [])
        if m.get("installed")
    }
    if not installed_map:
        return jsonify({"ok": False, "error": "No installed tools found to update."}), 400

    targets: list[dict] = []
    if isinstance(req_ids, list) and req_ids:
        seen: set[str] = set()
        for raw_id in req_ids:
            mid = str(raw_id or "").strip().lower()
            if mid in installed_map and mid not in seen:
                seen.add(mid)
                targets.append(installed_map[mid])
    else:
        for mid, mod in installed_map.items():
            info = _check_single_module_update(mod, modules_root, fetch_enabled, False)
            if info.get("update_available"):
                targets.append(mod)

    if not targets:
        return jsonify({"ok": False, "error": "All installed tools are already up to date."}), 400

    script_lines = [
        "set -e",
        f'echo "=== Updating {len(targets)} BlueFalcon tool(s) ==="',
    ]
    for idx, mod in enumerate(targets, 1):
        mod_name = str(mod.get("name") or mod.get("id"))
        inst_url = str(mod.get("installer_url") or "").strip()
        if not inst_url:
            continue
        q_url = shlex.quote(inst_url)
        q_name = shlex.quote(mod_name)
        script_lines.extend(
            [
                f'echo ""',
                f'echo ">>> [{idx}/{len(targets)}] Updating {mod_name}..."',
                f'_tmp="$(mktemp /tmp/bf-upd-{mod["id"]}-XXXXXX.sh)"',
                f'curl -fsSL --max-time 25 {q_url} -o "$_tmp" || curl -4 -fsSL --max-time 25 {q_url} -o "$_tmp"',
                f'bash "$_tmp"',
                f'rm -f "$_tmp"',
                f'echo ">>> Completed {q_name}"',
            ]
        )
    script_lines.append('echo "" && echo "=== All selected tool updates finished! ==="')
    combined_script = "\n".join(script_lines)

    runner = bf_ext["runner"]
    names_str = ", ".join(str(m.get("short_name") or m.get("name") or m["id"]) for m in targets)
    ok, msg = runner.start_command(
        title=f"Updating {len(targets)} Tool(s): {names_str}",
        cmd=["bash", "-c", combined_script],
        reload_panel_on_success=True,
        module_id="all",
        action="update",
    )
    if ok:
        log_audit(
            Path(current_app.config["BF_DB_PATH"]),
            "module_update_all",
            f"Started batch update for {len(targets)} tool(s): {names_str}",
            actor=session.get("username") or "",
            ip=get_client_ip(),
            level="info",
        )
    return jsonify(
        {
            "ok": ok,
            "message": msg,
            "count": len(targets),
            "modules": [m["id"] for m in targets],
        }
    ), (200 if ok else 409)


@api_bp.route("/backup/summary")
@login_required
def api_backup_summary():
    db_path = Path(current_app.config["BF_DB_PATH"])
    modules_root = Path(current_app.config["BF_MODULES_ROOT"])
    etc_root = current_app.config.get("BF_BACKUP_ETC_ROOT")
    items = list_backup_summary(
        db_path=db_path,
        modules_root=modules_root,
        etc_root=Path(etc_root) if etc_root else None,
    )
    return jsonify({"ok": True, "items": items})


@api_bp.route("/backup/download")
@login_required
def api_backup_download():
    db_path = Path(current_app.config["BF_DB_PATH"])
    modules_root = Path(current_app.config["BF_MODULES_ROOT"])
    etc_root = current_app.config.get("BF_BACKUP_ETC_ROOT")
    settings = get_settings(db_path)
    data, filename, included = create_backup_bytes(
        db_path=db_path,
        modules_root=modules_root,
        server_name=settings.get("server_name", "BlueFalcon"),
        panel_version=str(current_app.config.get("BF_VERSION", "")),
        etc_root=Path(etc_root) if etc_root else None,
    )
    log_audit(
        db_path,
        "backup_download",
        f"Downloaded backup archive ({len(included)} item(s), {max(1, len(data)//1024)} KB)",
        actor=session.get("username") or "",
        ip=get_client_ip(),
        level="info",
    )
    return Response(
        data,
        mimetype="application/gzip",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


@api_bp.route("/backup/restore", methods=["POST"])
@login_required
def api_backup_restore():
    db_path = Path(current_app.config["BF_DB_PATH"])
    modules_root = Path(current_app.config["BF_MODULES_ROOT"])
    etc_root = current_app.config.get("BF_BACKUP_ETC_ROOT")
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return jsonify({"ok": False, "error": "Please select a .tar.gz backup file to restore."}), 400
    raw = uploaded.read(64 * 1024 * 1024 + 1)
    if len(raw) > 64 * 1024 * 1024:
        return jsonify({"ok": False, "error": "Backup file exceeds 64 MB limit."}), 400

    ok, msg, restored = restore_backup_bytes(
        raw,
        db_path=db_path,
        modules_root=modules_root,
        etc_root=Path(etc_root) if etc_root else None,
        restart_services=not bool(current_app.config.get("TESTING", False)),
    )
    if not ok:
        return jsonify({"ok": False, "error": msg}), 400

    log_audit(
        db_path,
        "backup_restore",
        f"Restored backup ({len(restored)} item(s): {', '.join(restored)})",
        actor=session.get("username") or "",
        ip=get_client_ip(),
        level="warn",
    )
    return jsonify({"ok": True, "message": msg, "restored": restored})


@api_bp.route("/preferences/telegram", methods=["GET", "POST"])
@login_required
def api_preferences_telegram():
    db_path = Path(current_app.config["BF_DB_PATH"])
    if request.method == "GET":
        cfg = get_telegram_config(db_path)
        tok = cfg["bot_token"]
        masked = f"{tok[:6]}…{tok[-4:]}" if len(tok) > 12 else ("••••" if tok else "")
        return jsonify(
            {
                "ok": True,
                "enabled": cfg["enabled"],
                "has_token": bool(tok),
                "token_hint": masked,
                "chat_id": cfg["chat_id"],
                "alert_security": cfg["alert_security"],
                "alert_service": cfg["alert_service"],
                "alert_resources": cfg["alert_resources"],
                "auto_backup": cfg["auto_backup"],
                "last_backup_ts": cfg["last_backup_ts"],
            }
        )

    payload = request.get_json(silent=True) or request.form
    enabled = str(payload.get("enabled") or "").strip().lower() in {"1", "true", "yes", "on"}
    new_token = str(payload.get("bot_token") or "").strip()
    chat_id = str(payload.get("chat_id") or "").strip()
    alert_sec = str(payload.get("alert_security", "1")).strip().lower() in {"1", "true", "yes", "on"}
    alert_svc = str(payload.get("alert_service", "1")).strip().lower() in {"1", "true", "yes", "on"}
    alert_res = str(payload.get("alert_resources", "1")).strip().lower() in {"1", "true", "yes", "on"}
    auto_bkp = str(payload.get("auto_backup") or "off").strip().lower()
    if auto_bkp not in {"off", "daily", "weekly"}:
        auto_bkp = "off"

    existing_token = get_raw_setting(db_path, "tg_bot_token", "").strip()
    effective_token = new_token if new_token else existing_token

    if enabled and (not effective_token or not chat_id):
        return jsonify(
            {"ok": False, "error": "Enter both Bot Token and Chat ID before enabling Telegram."}
        ), 400

    set_setting(db_path, "tg_enabled", "1" if enabled else "0")
    if new_token:
        set_setting(db_path, "tg_bot_token", new_token)
    set_setting(db_path, "tg_chat_id", chat_id)
    set_setting(db_path, "tg_alert_security", "1" if alert_sec else "0")
    set_setting(db_path, "tg_alert_service", "1" if alert_svc else "0")
    set_setting(db_path, "tg_alert_resources", "1" if alert_res else "0")
    set_setting(db_path, "tg_auto_backup", auto_bkp)

    log_audit(
        db_path,
        "telegram_updated",
        f"Updated Telegram settings ({'enabled' if enabled else 'disabled'}, auto-backup: {auto_bkp})",
        actor=session.get("username") or "",
        ip=get_client_ip(),
        level="info",
    )
    return jsonify({"ok": True, "message": "Telegram settings saved.", "enabled": enabled})


@api_bp.route("/preferences/telegram/detect", methods=["POST"])
@login_required
def api_telegram_detect():
    db_path = Path(current_app.config["BF_DB_PATH"])
    payload = request.get_json(silent=True) or request.form
    token = str(payload.get("bot_token") or "").strip() or get_raw_setting(db_path, "tg_bot_token", "").strip()
    ok, info, err = detect_telegram_chat_id(token)
    if not ok:
        return jsonify({"ok": False, "error": err}), 400
    return jsonify({"ok": True, **info})


@api_bp.route("/preferences/telegram/test", methods=["POST"])
@login_required
def api_telegram_test():
    db_path = Path(current_app.config["BF_DB_PATH"])
    payload = request.get_json(silent=True) or request.form
    token = str(payload.get("bot_token") or "").strip() or get_raw_setting(db_path, "tg_bot_token", "").strip()
    chat_id = str(payload.get("chat_id") or "").strip() or get_settings(db_path).get("tg_chat_id", "").strip()
    server = get_settings(db_path).get("server_name", "BlueFalcon VPS")
    ok, err = send_telegram_message(
        token,
        chat_id,
        f"✅ <b>BlueFalcon Panel Connected!</b>\n<b>Server:</b> {server}\nTelegram alerts and backups are ready.",
    )
    if not ok:
        return jsonify({"ok": False, "error": err}), 400
    return jsonify({"ok": True, "message": "Test message sent! Check your Telegram chat."})


@api_bp.route("/preferences/telegram/backup-now", methods=["POST"])
@login_required
def api_telegram_backup_now():
    db_path = Path(current_app.config["BF_DB_PATH"])
    modules_root = Path(current_app.config["BF_MODULES_ROOT"])
    etc_root = current_app.config.get("BF_BACKUP_ETC_ROOT")
    ok, msg = send_backup_to_telegram(
        db_path=db_path,
        modules_root=modules_root,
        panel_version=str(current_app.config.get("BF_VERSION", "")),
        etc_root=Path(etc_root) if etc_root else None,
    )
    if not ok:
        return jsonify({"ok": False, "error": msg}), 400
    return jsonify({"ok": True, "message": msg})


ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")


@api_bp.route("/logs")
@login_required
def api_logs():
    feed = (request.args.get("feed") or "deploy").strip().lower()
    try:
        lines = max(50, min(1000, int(request.args.get("lines") or 150)))
    except ValueError:
        lines = 150
    service = str(current_app.config["BF_SYSTEMD_SERVICE"])
    deploy_log = Path(current_app.config["BF_DEPLOY_LOG"])

    if feed == "deploy":
        text = (
            deploy_log.read_text(encoding="utf-8", errors="replace")
            if deploy_log.is_file()
            else "No deployment logs yet."
        )
        return jsonify({"feed": feed, "content": text})

    cmd_map = {
        "panel": ["journalctl", "-u", service, "-n", str(lines), "--no-pager"],
        "ssh": ["journalctl", "-u", "ssh", "-n", str(lines), "--no-pager"],
        "openvpn": ["journalctl", "-u", "openvpn-server@server", "-n", str(lines), "--no-pager"],
        "wireguard": ["journalctl", "-u", "wg-quick@wg0", "-n", str(lines), "--no-pager"],
        "amneziawg": ["journalctl", "-u", "bluefalcon-amneziawg", "-n", str(lines), "--no-pager"],
        "xray": ["journalctl", "-u", "b-ui-xray", "-n", str(lines), "--no-pager"],
        "system": ["journalctl", "-n", str(lines), "--no-pager"],
    }
    if feed not in cmd_map:
        return jsonify({"feed": feed, "content": f"Unknown log feed: {feed}"}), 400

    if not shutil.which("journalctl"):
        return jsonify({"feed": feed, "content": "journalctl is unavailable on this host."})

    try:
        res = subprocess.run(
            cmd_map[feed], capture_output=True, text=True, timeout=5, check=False
        )
        content = (res.stdout or res.stderr or "No log entries found.").strip()
    except Exception as exc:  # noqa: BLE001
        content = f"Unable to read log feed: {exc}"
    return jsonify({"feed": feed, "content": content})


@api_bp.route("/logs/history")
@login_required
def api_logs_history_list():
    runner = current_app.extensions["bluefalcon"]["runner"]
    return jsonify({"ok": True, "items": runner.list_history()})


@api_bp.route("/logs/history/<task_id>")
@login_required
def api_logs_history_get(task_id: str):
    runner = current_app.extensions["bluefalcon"]["runner"]
    meta, content = runner.read_history_log(task_id)
    if meta is None:
        return jsonify({"ok": False, "error": "Log entry not found."}), 404
    return jsonify({"ok": True, "item": meta, "content": content})


@api_bp.route("/logs/history/<task_id>/download")
@login_required
def api_logs_history_download(task_id: str):
    runner = current_app.extensions["bluefalcon"]["runner"]
    meta, content = runner.read_history_log(task_id)
    if meta is None:
        return jsonify({"ok": False, "error": "Log entry not found."}), 404
    clean_text = ANSI_ESCAPE_RE.sub("", content)
    return Response(
        clean_text,
        mimetype="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="bluefalcon-{task_id}.log"'},
    )


@api_bp.route("/logs/history/<task_id>/delete", methods=["POST"])
@api_bp.route("/logs/history/<task_id>", methods=["DELETE"])
@login_required
def api_logs_history_delete(task_id: str):
    runner = current_app.extensions["bluefalcon"]["runner"]
    ok = runner.delete_history_item(task_id)
    if not ok:
        return jsonify({"ok": False, "error": "Unable to delete log entry (not found or currently running)."}), 404
    return jsonify({"ok": True})


@api_bp.route("/logs/history/clear", methods=["POST"])
@login_required
def api_logs_history_clear():
    runner = current_app.extensions["bluefalcon"]["runner"]
    removed = runner.clear_history()
    return jsonify({"ok": True, "removed": removed})


@api_bp.route("/logs/activity")
@login_required
def api_logs_activity():
    db_path = Path(current_app.config["BF_DB_PATH"])
    try:
        limit = int(request.args.get("limit") or 200)
    except ValueError:
        limit = 200
    items = list_audit_logs(db_path, limit=limit)
    return jsonify({"ok": True, "items": items})


@api_bp.route("/logs/activity/clear", methods=["POST"])
@login_required
def api_logs_activity_clear():
    db_path = Path(current_app.config["BF_DB_PATH"])
    clear_audit_logs(db_path)
    log_audit(
        db_path,
        "audit_cleared",
        "Cleared activity history",
        actor=session.get("username") or "",
        ip=get_client_ip(),
        level="info",
    )
    return jsonify({"ok": True})


def _sanitize_diagnostic_text(text: str) -> str:
    """Strip ANSI codes and mask sensitive tokens/keys/passwords before sharing diagnostics."""
    clean = ANSI_ESCAPE_RE.sub("", text or "")
    clean = re.sub(r"(?i)(password|passwd|license_key|privatekey|secret|token)\s*[:=]\s*\S+", r"\1=***", clean)
    return clean


@api_bp.route("/diagnostics")
@login_required
def api_diagnostics():
    sysinfo = collect_sysinfo()
    modules_root = Path(current_app.config["BF_MODULES_ROOT"])
    bf_ext = current_app.extensions["bluefalcon"]
    runner = bf_ext["runner"]

    # Installed module versions
    mod_versions: dict[str, str] = {}
    for mod_id in ("suite", "panel", "essentials", "warp", "openvpn", "wireguard", "amneziawg", "xray"):
        vfile = modules_root / mod_id / "VERSION"
        if vfile.is_file():
            try:
                mod_versions[mod_id] = vfile.read_text(encoding="utf-8", errors="ignore").strip()
            except OSError:
                pass
    mod_versions["panel"] = read_panel_version() or mod_versions.get("panel", "unknown")

    # Key systemd unit states
    services: dict[str, str] = {}
    if shutil.which("systemctl"):
        for svc in ("b-ui", "openvpn-server@server", "wg-quick@wg0", "bluefalcon-amneziawg", "b-ui-xray", "wg-quick@wgcf", "fail2ban"):
            res = subprocess.run(
                ["systemctl", "is-active", svc],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            st = (res.stdout or res.stderr or "unknown").strip()
            if st and st != "inactive" or svc == "b-ui":
                services[svc] = st

    # Last 25 lines of latest failed (or most recent) deployment log
    recent_log = ""
    history = runner.list_history()
    if history:
        target = next((h for h in history if h.get("status") == "failed"), history[0])
        _, raw_log = runner.read_history_log(str(target.get("id") or ""))
        lines = _sanitize_diagnostic_text(raw_log).splitlines()[-25:]
        recent_log = "\n".join(lines)

    md_lines = [
        "### System & BlueFalcon Diagnostics",
        f"- **OS / Distro:** {sysinfo.get('os_distro', 'unknown')}",
        f"- **Kernel / Arch:** {sysinfo.get('kernel', 'unknown')} ({sysinfo.get('arch', 'unknown')})",
        f"- **Resources:** CPU {sysinfo.get('cpu_cores', '?')} core(s), RAM {sysinfo.get('ram_percent', '?')}%, Disk {sysinfo.get('disk_percent', '?')}%",
        f"- **Installed Versions:** " + ", ".join(f"`{k}: {v}`" for k, v in mod_versions.items()),
        f"- **Loaded Plugins:** " + (", ".join(p.id for p in bf_ext["loaded_plugins"]) or "none"),
    ]
    if bf_ext["failed_plugins"]:
        md_lines.append(
            f"- **Failed Plugins:** " + ", ".join(f"{p.id} ({p.error})" for p in bf_ext["failed_plugins"])
        )
    if services:
        md_lines.append(
            "- **Services:** " + ", ".join(f"`{k}: {v}`" for k, v in services.items())
        )
    if recent_log:
        md_lines.extend(["", "### Recent Deployment Log (Sanitized)", "```text", recent_log, "```"])

    return jsonify(
        {
            "ok": True,
            "markdown": "\n".join(md_lines),
            "versions": mod_versions,
            "services": services,
            "github_issue_base": "https://github.com/bluefalcon2270/b-ui/issues/new",
        }
    )


def _apply_systemd_port(new_port: int, service_name: str) -> None:
    """Update systemd unit bind port, open UFW if active, and schedule restart."""
    service_file = Path(f"/etc/systemd/system/{service_name}.service")
    if not service_file.is_file():
        return
    try:
        text = service_file.read_text(encoding="utf-8")
        updated = re.sub(
            r"(--bind\s+0\.0\.0\.0:)\d+",
            rf"\g<1>{new_port}",
            text,
        )
        service_file.write_text(updated, encoding="utf-8")
        if shutil.which("ufw"):
            subprocess.run(
                ["ufw", "allow", f"{new_port}/tcp"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        if shutil.which("systemctl"):
            subprocess.Popen(
                [
                    "bash",
                    "-c",
                    f"sleep 1.2 && systemctl daemon-reload && systemctl restart {service_name}",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
            )
    except OSError:
        pass
