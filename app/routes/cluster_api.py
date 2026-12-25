"""Cluster API endpoints exposed on every BlueFalcon UI instance (Sub-Server & Main)."""

from __future__ import annotations

from pathlib import Path
import ipaddress
import os
import shutil
import sqlite3
import subprocess
from typing import Any

from flask import Blueprint, current_app, g, jsonify, request, session

from ..cluster import _load_xray_modules, execute_local_bulk_op
from ..db import get_raw_setting

cluster_api_bp = Blueprint("cluster_api", __name__)


def _cluster_or_admin_allowed() -> bool:
    return bool(getattr(g, "cluster_authed", False) or session.get("logged_in"))


def _installed_tool_ids(modules_root: Path) -> list[str]:
    out: list[str] = []
    for tid in ("essentials", "warp", "telegram", "openvpn", "wireguard", "amneziawg", "xray"):
        tdir = modules_root / tid
        if (tdir / "data" / ".installed").is_file() or (tdir / "VERSION").is_file():
            out.append(tid)
    return out


@cluster_api_bp.route("/api/cluster/ping", methods=["GET"])
def cluster_ping():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    installed = _installed_tool_ids(mroot)
    server_name = get_raw_setting(db_path, "server_name", "BlueFalcon VPS")

    xray_inbounds: list[dict[str, Any]] = []
    loc: dict[str, Any] = {}
    xm = _load_xray_modules(current_app.config)
    if xm:
        try:
            if xm["db_path"].is_file():
                xray_inbounds = xm["db"].list_inbounds(xm["db_path"])
            loc = xm["sni"].detect_vps_location()
        except Exception:
            pass

    return jsonify(
        {
            "ok": True,
            "version": current_app.config.get("BF_VERSION", ""),
            "server_name": server_name,
            "subserver_mode": get_raw_setting(db_path, "subserver_mode", "0") == "1",
            "installed_tools": installed,
            "xray_inbounds": xray_inbounds,
            "country": str(loc.get("country") or ""),
            "country_code": str(loc.get("country_code") or ""),
            "city": str(loc.get("city") or ""),
            "region": str(loc.get("region") or "Global"),
        }
    )


@cluster_api_bp.route("/api/cluster/bulk-op", methods=["POST"])
def cluster_bulk_op():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    op = str(payload.get("op") or "").strip().lower()
    if not op:
        return jsonify({"ok": False, "error": "Missing operation 'op'."}), 400
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    res = execute_local_bulk_op(op, payload, db_path=db_path, modules_root=mroot, app_config=current_app.config)
    return jsonify(res), (200 if res.get("ok") else 400)


@cluster_api_bp.route("/api/cluster/xray/inbounds", methods=["GET"])
def cluster_xray_inbounds():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    xm = _load_xray_modules(current_app.config)
    if not xm or not xm["db_path"].is_file():
        return jsonify({"ok": True, "inbounds": []})
    return jsonify({"ok": True, "inbounds": xm["db"].list_inbounds(xm["db_path"])})


@cluster_api_bp.route("/api/cluster/xray/sync-users", methods=["POST"])
def cluster_xray_sync_users():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    xm = _load_xray_modules(current_app.config)
    if not xm:
        return jsonify({"ok": False, "error": "Xray engine unavailable."}), 404
    xdb = xm["db_path"]
    if not xdb.is_file():
        return jsonify({"ok": True, "active": 0})
    payload = request.get_json(silent=True) or {}
    users = payload.get("users") if isinstance(payload.get("users"), list) else []
    conn = xm["db"].get_connection(xdb)
    active_cnt = 0
    try:
        for u in users:
            sname = str(u.get("system_name") or "").strip()
            uid = str(u.get("uuid") or "").strip()
            if not sname or not uid:
                continue
            status = str(u.get("status") or "active")
            if status == "active":
                active_cnt += 1
            conn.execute(
                """
                INSERT INTO users (system_name, display_name, uuid, sub_token, status, allowed_inbounds)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(system_name) DO UPDATE SET
                    display_name = excluded.display_name,
                    uuid = excluded.uuid,
                    status = excluded.status,
                    allowed_inbounds = excluded.allowed_inbounds
                """,
                (
                    sname,
                    str(u.get("display_name") or sname),
                    uid,
                    str(u.get("sub_token") or uid[:16]),
                    status,
                    str(u.get("allowed_inbounds") or ""),
                ),
            )
        conn.commit()
    finally:
        conn.close()
    try:
        from engines.xray.core import service as xsvc_mod
        xsvc_mod.apply_and_reload(db_path=xdb)
    except Exception:
        pass
    return jsonify({"ok": True, "active": active_cnt})


@cluster_api_bp.route("/api/cluster/xray/verify-sni-batch", methods=["POST"])
def cluster_xray_verify_sni():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    xm = _load_xray_modules(current_app.config)
    if not xm:
        return jsonify({"ok": False, "error": "Xray engine unavailable."}), 404
    payload = request.get_json(silent=True) or {}
    targets = payload.get("targets") if isinstance(payload.get("targets"), list) else []
    timeout = float(payload.get("timeout") or 2.5)
    return jsonify({"ok": True, "results": xm["sni"].verify_sni_batch(targets, timeout=timeout)})


# ---------------------------------------------------------------------------
# OpenVPN Local Fleet Node Helpers & Cluster Endpoints
# ---------------------------------------------------------------------------


def _resolve_ovpn_dir(modules_root: Path) -> Path:
    cand = modules_root / "openvpn"
    if (cand / "core" / "setup_server.sh").is_file() or (cand / "data").is_dir():
        return cand
    repo_cand = Path(__file__).resolve().parents[2] / "engines" / "openvpn"
    return repo_cand if repo_cand.is_dir() else cand


def _is_valid_ipv4(val: str) -> bool:
    try:
        ipaddress.IPv4Address((val or "").strip())
        return True
    except ValueError:
        return False


def _is_ovpn_service_running() -> bool:
    if not shutil.which("systemctl"):
        return False
    try:
        return subprocess.run(
            ["systemctl", "is-active", "--quiet", "openvpn-server@server"],
            timeout=3,
            check=False,
        ).returncode == 0
    except Exception:
        return False


def collect_local_openvpn_status(
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read local OpenVPN installation, service state, and configuration (works even when uninstalled)."""
    cfg = app_config or {}
    tdir = modules_root / "openvpn"
    installed = (tdir / "data" / ".installed").is_file() or (tdir / "VERSION").is_file()
    db_path = Path(cfg.get("BF_OVPN_DB_PATH") or (tdir / "data" / "openvpn.db"))

    st: dict[str, Any] = {
        "protocol": "udp",
        "port": 1194,
        "dns": "1.1.1.1",
        "dns2": "1.0.0.1",
        "max_clients": 0,
        "cipher": "AES-256-GCM",
        "mtu": 1240,
        "ipv6_enabled": 1,
        "client_to_client": 0,
    }
    user_count = 0
    if db_path.is_file():
        try:
            conn = sqlite3.connect(str(db_path), timeout=3.0)
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            if row:
                st.update(dict(row))
            cnt = conn.execute("SELECT COUNT(*) FROM clients").fetchone()
            if cnt:
                user_count = int(cnt[0] or 0)
            conn.close()
        except Exception:
            pass

    dns2_raw = str(st.get("dns2") or "").strip()
    dns2_clean = "" if dns2_raw.lower() in {"", "none"} else dns2_raw
    conn_lim_raw = str(st.get("conn_limit") if st.get("conn_limit") is not None else st.get("max_clients", "0")).strip().lower()
    if conn_lim_raw in {"", "unlimited", "0"}:
        max_clients_val = 0
    else:
        try:
            max_clients_val = max(0, int(conn_lim_raw))
        except ValueError:
            max_clients_val = 0
    mtu_val = int(st.get("mssfix") or st.get("mtu") or 1240)
    ipv6_val = 1 if int(st.get("ipv6", st.get("ipv6_enabled", 1)) or 0) == 1 else 0
    return {
        "ok": True,
        "installed": bool(installed),
        "running": _is_ovpn_service_running() if installed else False,
        "protocol": str(st.get("protocol") or "udp").lower(),
        "port": int(st.get("port") or 1194),
        "dns": str(st.get("dns") or "1.1.1.1"),
        "dns2": dns2_clean,
        "max_clients": max_clients_val,
        "cipher": str(st.get("cipher") or "AES-256-GCM"),
        "mtu": mtu_val,
        "ipv6": ipv6_val,
        "client_to_client": 1 if int(st.get("client_to_client") or 0) == 1 else 0,
        "user_count": user_count,
    }


def apply_local_openvpn_config(
    payload: dict[str, Any],
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate and install/reconfigure OpenVPN locally on this server."""
    protocol = str(payload.get("protocol") or "udp").strip().lower()
    if protocol not in {"udp", "tcp"}:
        return {"ok": False, "error": "Protocol must be udp or tcp."}
    try:
        port = int(str(payload.get("port") or "1194").strip())
        if not (1 <= port <= 65535):
            raise ValueError
    except ValueError:
        return {"ok": False, "error": "Port must be between 1 and 65535."}

    dns1 = str(payload.get("dns") or "1.1.1.1").strip()
    dns2_raw = str(payload.get("dns2") if payload.get("dns2") is not None else "1.0.0.1").strip()
    dns2 = "None" if (not dns2_raw or dns2_raw.lower() == "none") else dns2_raw
    if not _is_valid_ipv4(dns1):
        return {"ok": False, "error": "Primary DNS must be a valid IPv4 address."}
    if dns2 != "None" and not _is_valid_ipv4(dns2):
        return {"ok": False, "error": "Secondary DNS must be a valid IPv4 address or blank."}

    conn_raw = str(
        payload.get("conn_limit")
        if payload.get("conn_limit") is not None
        else (payload.get("max_clients") if payload.get("max_clients") is not None else "unlimited")
    ).strip().lower()
    if conn_raw in {"unlimited", "0", ""}:
        conn_limit = "unlimited"
        max_clients_int = 0
    else:
        try:
            cn = int(conn_raw)
            if not (1 <= cn <= 50):
                raise ValueError
            conn_limit = str(cn)
            max_clients_int = cn
        except ValueError:
            return {"ok": False, "error": "Connection limit must be Unlimited or 1–50."}

    cipher = str(payload.get("cipher") or "AES-256-GCM").strip().upper()
    if cipher not in {"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"}:
        return {"ok": False, "error": "Cipher must be AES-256-GCM, AES-128-GCM, or CHACHA20-POLY1305."}
    ipv6 = "0" if str(payload.get("ipv6") if payload.get("ipv6") is not None else "1").strip().lower() in {"0", "off", "false", "no"} else "1"
    c2c = "1" if str(payload.get("client_to_client") if payload.get("client_to_client") is not None else "0").strip().lower() in {"1", "on", "true", "yes"} else "0"
    try:
        mssfix = int(str(payload.get("mssfix") if payload.get("mssfix") not in (None, "") else (payload.get("mtu") or "1240")).strip())
        if not (1200 <= mssfix <= 1450):
            raise ValueError
    except ValueError:
        return {"ok": False, "error": "MTU / MSSFix must be between 1200 and 1450."}

    # In TESTING mode (no real Linux OpenVPN systemd), persist directly into openvpn.db + .installed
    cfg = app_config or {}
    if cfg.get("TESTING") or os.name != "posix":
        tdir = modules_root / "openvpn"
        (tdir / "data").mkdir(parents=True, exist_ok=True)
        (tdir / "data" / ".installed").write_text("", encoding="utf-8")
        db_path = Path(cfg.get("BF_OVPN_DB_PATH") or (tdir / "data" / "openvpn.db"))
        try:
            from engines.openvpn.core.db import init_db as ovpn_init, update_settings as ovpn_upd
            ovpn_init(db_path)
            ovpn_upd(
                db_path,
                is_installed=1,
                protocol=protocol,
                port=port,
                dns=dns1,
                dns2="" if dns2 == "None" else dns2,
                conn_limit=conn_limit,
                cipher=cipher,
                mssfix=mssfix,
                ipv6=int(ipv6),
                client_to_client=int(c2c),
            )
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        return {
            "ok": True,
            "message": f"Configured OpenVPN ({protocol.upper()} :{port})",
            "status": collect_local_openvpn_status(modules_root, app_config),
        }

    ovpn_dir = _resolve_ovpn_dir(modules_root)
    setup_sh = ovpn_dir / "core" / "setup_server.sh"
    bash = shutil.which("bash")
    if not setup_sh.is_file() or not bash:
        return {"ok": False, "error": "OpenVPN setup script or bash unavailable."}

    (modules_root / "openvpn" / "data").mkdir(parents=True, exist_ok=True)
    (modules_root / "openvpn" / "data" / ".installed").write_text("", encoding="utf-8")
    env = dict(os.environ)
    env["BF_NONINTERACTIVE"] = "1"
    env["BF_FROM_PANEL"] = "1"
    try:
        r = subprocess.run(
            [bash, str(setup_sh), protocol, str(port), dns1, dns2, conn_limit, cipher, ipv6, c2c, str(mssfix)],
            capture_output=True,
            text=True,
            env=env,
            timeout=240.0,
            check=False,
        )
        if r.returncode != 0:
            lines = [ln.strip() for ln in ((r.stderr or "") + "\n" + (r.stdout or "")).splitlines() if ln.strip()]
            return {"ok": False, "error": lines[-1][:220] if lines else f"OpenVPN setup failed (exit {r.returncode})"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    return {
        "ok": True,
        "message": f"OpenVPN active on {protocol.upper()} :{port}",
        "status": collect_local_openvpn_status(modules_root, app_config),
    }


def run_local_openvpn_service(action: str) -> dict[str, Any]:
    act = (action or "").strip().lower()
    if act not in {"start", "stop", "restart"}:
        return {"ok": False, "error": "Invalid action."}
    if os.name != "posix" or not shutil.which("systemctl"):
        return {"ok": True, "running": act != "stop", "message": f"OpenVPN {act}ed"}
    r = subprocess.run(["systemctl", act, "openvpn-server@server"], capture_output=True, text=True, timeout=30, check=False)
    if r.returncode != 0:
        return {"ok": False, "error": (r.stderr or r.stdout or f"systemctl {act} failed").strip()[:200]}
    return {"ok": True, "running": _is_ovpn_service_running(), "message": f"OpenVPN {act}ed"}


def uninstall_local_openvpn(modules_root: Path, app_config: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = app_config or {}
    tdir = modules_root / "openvpn"
    if cfg.get("TESTING") or os.name != "posix":
        try:
            (tdir / "data" / ".installed").unlink(missing_ok=True)
        except OSError:
            pass
        return {"ok": True, "message": "OpenVPN uninstalled"}
    ovpn_dir = _resolve_ovpn_dir(modules_root)
    un_sh = ovpn_dir / "uninstall.sh"
    bash = shutil.which("bash")
    if un_sh.is_file() and bash:
        env = dict(os.environ)
        env["BF_NONINTERACTIVE"] = "1"
        env["BF_FROM_PANEL"] = "1"
        r = subprocess.run([bash, str(un_sh)], capture_output=True, text=True, env=env, timeout=120, check=False)
        if r.returncode != 0:
            return {"ok": False, "error": (r.stderr or r.stdout or "Uninstall failed").strip()[-200:]}
    try:
        (tdir / "data" / ".installed").unlink(missing_ok=True)
    except OSError:
        pass
    return {"ok": True, "message": "OpenVPN uninstalled"}


@cluster_api_bp.route("/api/cluster/openvpn/status", methods=["GET"])
def cluster_openvpn_status():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    return jsonify(collect_local_openvpn_status(mroot, current_app.config))


@cluster_api_bp.route("/api/cluster/openvpn/apply", methods=["POST"])
def cluster_openvpn_apply():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    res = apply_local_openvpn_config(payload, mroot, current_app.config)
    return jsonify(res), (200 if res.get("ok") else 400)


@cluster_api_bp.route("/api/cluster/openvpn/service", methods=["POST"])
def cluster_openvpn_service():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    res = run_local_openvpn_service(str(payload.get("action") or ""))
    return jsonify(res), (200 if res.get("ok") else 400)


@cluster_api_bp.route("/api/cluster/openvpn/uninstall", methods=["POST"])
def cluster_openvpn_uninstall():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    res = uninstall_local_openvpn(mroot, current_app.config)
    return jsonify(res), (200 if res.get("ok") else 400)
