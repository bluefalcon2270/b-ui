"""Cluster API endpoints exposed on every BlueFalcon UI instance (Sub-Server & Main)."""

from __future__ import annotations

from pathlib import Path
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
