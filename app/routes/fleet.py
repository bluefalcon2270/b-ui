"""Unified Fleet Management API for VPN Engines (Pilot: OpenVPN; extensible to WG/AWG/WARP)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from ..cluster import (
    _detect_local_public_ip,
    cluster_json_request,
    list_servers,
    ping_and_refresh_server,
)
from ..db import get_raw_setting
from .auth import login_required
from .cluster_api import (
    apply_local_openvpn_config,
    collect_local_openvpn_status,
    run_local_openvpn_service,
    uninstall_local_openvpn,
)

fleet_bp = Blueprint("fleet", __name__)


def _fetch_openvpn_fleet(db_path: Path, modules_root: Path, app_config: dict[str, Any]) -> list[dict[str, Any]]:
    main_name = get_raw_setting(db_path, "server_name", "Main VPS").strip() or "Main VPS"
    main_ip = _detect_local_public_ip(app_config) or "This VPS"
    local_st = collect_local_openvpn_status(modules_root, app_config)

    rows: list[dict[str, Any]] = [
        {
            "id": 0,
            "name": main_name,
            "host": main_ip,
            "city": "",
            "country": "",
            "server_type": "main",
            "online": True,
            **{k: v for k, v in local_st.items() if k != "ok"},
            "error": "",
        }
    ]

    sub_servers = list_servers(db_path, app_config=app_config, include_tokens=True)
    if not sub_servers:
        return rows

    def _query_one(srv: dict[str, Any]) -> dict[str, Any]:
        base = {
            "id": int(srv["id"]),
            "name": str(srv["name"]),
            "host": str(srv["host"]),
            "city": str(srv.get("city") or ""),
            "country": str(srv.get("country") or ""),
            "server_type": str(srv.get("server_type") or "subserver"),
            "online": False,
            "installed": False,
            "running": False,
            "protocol": "udp",
            "port": 1194,
            "dns": "1.1.1.1",
            "dns2": "",
            "max_clients": 0,
            "cipher": "AES-256-GCM",
            "mtu": 1240,
            "ipv6": 1,
            "client_to_client": 0,
            "user_count": 0,
            "error": "",
        }
        if base["server_type"] == "legacy_agent":
            base["online"] = str(srv.get("status") or "") == "online"
            base["error"] = "Upgrade to full Sub-Server in Servers tab"
            return base
        ok, res = cluster_json_request(srv, "GET", "/api/cluster/openvpn/status", timeout=8.0)
        if not ok:
            base["error"] = str(res.get("error") or "Server unreachable")
            return base
        base["online"] = True
        for k in ("installed", "running", "protocol", "port", "dns", "dns2", "max_clients", "cipher", "mtu", "ipv6", "client_to_client", "user_count"):
            if k in res:
                base[k] = res[k]
        return base

    results_map: dict[int, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=min(8, len(sub_servers))) as ex:
        fut_map = {ex.submit(_query_one, s): int(s["id"]) for s in sub_servers}
        for fut in as_completed(fut_map):
            sid = fut_map[fut]
            try:
                results_map[sid] = fut.result()
            except Exception as exc:
                results_map[sid] = {"id": sid, "name": f"Server #{sid}", "online": False, "installed": False, "error": str(exc)}

    for s in sub_servers:
        sid = int(s["id"])
        if sid in results_map:
            rows.append(results_map[sid])
    return rows


@fleet_bp.route("/api/fleet/openvpn", methods=["GET"])
@login_required
def api_fleet_openvpn_list():
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    servers = _fetch_openvpn_fleet(db_path, mroot, current_app.config)
    return jsonify({"ok": True, "servers": servers})


@fleet_bp.route("/api/fleet/openvpn/apply", methods=["POST"])
@login_required
def api_fleet_openvpn_apply():
    """Install or update OpenVPN across 1 or multiple servers in parallel (with Sync to All or per-server ports)."""
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    app_cfg = dict(current_app.config)
    payload = request.get_json(silent=True) or {}
    targets = payload.get("targets")
    if not isinstance(targets, list) or not targets:
        return jsonify({"ok": False, "error": "Select at least one server."}), 400

    shared = {
        "protocol": payload.get("protocol") or "udp",
        "dns": payload.get("dns") or "1.1.1.1",
        "dns2": payload.get("dns2") if payload.get("dns2") is not None else "",
        "conn_limit": payload.get("conn_limit") if payload.get("conn_limit") is not None else "unlimited",
        "cipher": payload.get("cipher") or "AES-256-GCM",
        "mssfix": payload.get("mssfix") if payload.get("mssfix") is not None else 1240,
        "ipv6": payload.get("ipv6") if payload.get("ipv6") is not None else "1",
        "client_to_client": payload.get("client_to_client") if payload.get("client_to_client") is not None else "0",
    }

    main_name = get_raw_setting(db_path, "server_name", "Main VPS").strip() or "Main VPS"
    srv_map = {int(s["id"]): s for s in list_servers(db_path, app_config=app_cfg, include_tokens=True)}

    def _apply_one(t: dict[str, Any]) -> dict[str, Any]:
        sid = int(t.get("server_id") or 0)
        per_payload = dict(shared)
        for key in ("protocol", "port", "dns", "dns2", "conn_limit", "cipher", "mssfix", "ipv6", "client_to_client"):
            if key in t and t.get(key) is not None:
                per_payload[key] = t.get(key)
        if not per_payload.get("port"):
            per_payload["port"] = payload.get("port") or 1194
        if sid == 0:
            res = apply_local_openvpn_config(per_payload, mroot, app_cfg)
            return {
                "server_id": 0,
                "name": main_name,
                "protocol": str(per_payload["protocol"]).lower(),
                "port": per_payload["port"],
                "ok": bool(res.get("ok")),
                "detail": str(res.get("message") or res.get("error") or ("OK" if res.get("ok") else "Failed")),
            }
        srv = srv_map.get(sid)
        if not srv:
            return {"server_id": sid, "name": f"Server #{sid}", "protocol": str(per_payload["protocol"]).lower(), "port": per_payload["port"], "ok": False, "detail": "Server not found."}
        if srv.get("server_type") == "legacy_agent":
            return {"server_id": sid, "name": srv["name"], "protocol": str(per_payload["protocol"]).lower(), "port": per_payload["port"], "ok": False, "detail": "Upgrade to full Sub-Server first."}
        ok, res = cluster_json_request(srv, "POST", "/api/cluster/openvpn/apply", per_payload, timeout=240.0)
        if ok:
            try:
                ping_and_refresh_server(db_path, sid, app_config=app_cfg)
            except Exception:
                pass
        return {
            "server_id": sid,
            "name": str(srv["name"]),
            "protocol": str(per_payload["protocol"]).lower(),
            "port": per_payload["port"],
            "ok": ok,
            "detail": str(res.get("message") or res.get("error") or ("OK" if ok else "Failed")),
        }

    ordered: dict[int, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=min(6, len(targets))) as ex:
        futs = {ex.submit(_apply_one, t): i for i, t in enumerate(targets)}
        for fut in as_completed(futs):
            idx = futs[fut]
            ordered[idx] = fut.result()

    res_list = [ordered[i] for i in range(len(targets))]
    succeeded = sum(1 for r in res_list if r["ok"])
    failed = len(res_list) - succeeded
    servers = _fetch_openvpn_fleet(db_path, mroot, app_cfg)
    return jsonify(
        {
            "ok": succeeded > 0,
            "total": len(res_list),
            "succeeded": succeeded,
            "failed": failed,
            "results": res_list,
            "servers": servers,
            "message": f"Applied OpenVPN to {succeeded}/{len(res_list)} server(s)." if succeeded else (res_list[0]["detail"] if res_list else "Failed."),
        }
    ), (200 if succeeded > 0 else 400)


@fleet_bp.route("/api/fleet/openvpn/service", methods=["POST"])
@login_required
def api_fleet_openvpn_service():
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    app_cfg = dict(current_app.config)
    payload = request.get_json(silent=True) or {}
    server_ids = payload.get("server_ids") or []
    action = str(payload.get("action") or "").strip().lower()
    if not isinstance(server_ids, list) or not server_ids or action not in {"start", "stop", "restart"}:
        return jsonify({"ok": False, "error": "Invalid server_ids or action."}), 400

    main_name = get_raw_setting(db_path, "server_name", "Main VPS").strip() or "Main VPS"
    srv_map = {int(s["id"]): s for s in list_servers(db_path, app_config=app_cfg, include_tokens=True)}

    def _one(sid_raw: Any) -> dict[str, Any]:
        sid = int(sid_raw)
        if sid == 0:
            r = run_local_openvpn_service(action)
            return {"server_id": 0, "name": main_name, "ok": bool(r.get("ok")), "detail": str(r.get("message") or r.get("error") or "")}
        srv = srv_map.get(sid)
        if not srv:
            return {"server_id": sid, "name": f"#{sid}", "ok": False, "detail": "Not found"}
        ok, r = cluster_json_request(srv, "POST", "/api/cluster/openvpn/service", {"action": action}, timeout=35.0)
        return {"server_id": sid, "name": str(srv["name"]), "ok": ok, "detail": str(r.get("message") or r.get("error") or "")}

    results = []
    with ThreadPoolExecutor(max_workers=min(6, len(server_ids))) as ex:
        for r in ex.map(_one, server_ids):
            results.append(r)
    succeeded = sum(1 for r in results if r["ok"])
    return jsonify(
        {
            "ok": succeeded > 0,
            "total": len(results),
            "succeeded": succeeded,
            "results": results,
            "servers": _fetch_openvpn_fleet(db_path, mroot, app_cfg),
            "message": f"OpenVPN {action}ed on {succeeded}/{len(results)} server(s).",
        }
    ), (200 if succeeded > 0 else 400)


@fleet_bp.route("/api/fleet/openvpn/uninstall", methods=["POST"])
@login_required
def api_fleet_openvpn_uninstall():
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    app_cfg = dict(current_app.config)
    payload = request.get_json(silent=True) or {}
    server_ids = payload.get("server_ids") or []
    if not isinstance(server_ids, list) or not server_ids:
        return jsonify({"ok": False, "error": "Select at least one server."}), 400

    main_name = get_raw_setting(db_path, "server_name", "Main VPS").strip() or "Main VPS"
    srv_map = {int(s["id"]): s for s in list_servers(db_path, app_config=app_cfg, include_tokens=True)}

    def _one(sid_raw: Any) -> dict[str, Any]:
        sid = int(sid_raw)
        if sid == 0:
            r = uninstall_local_openvpn(mroot, app_cfg)
            return {"server_id": 0, "name": main_name, "ok": bool(r.get("ok")), "detail": str(r.get("message") or r.get("error") or "")}
        srv = srv_map.get(sid)
        if not srv:
            return {"server_id": sid, "name": f"#{sid}", "ok": False, "detail": "Not found"}
        ok, r = cluster_json_request(srv, "POST", "/api/cluster/openvpn/uninstall", {}, timeout=120.0)
        if ok:
            try:
                ping_and_refresh_server(db_path, sid, app_config=app_cfg)
            except Exception:
                pass
        return {"server_id": sid, "name": str(srv["name"]), "ok": ok, "detail": str(r.get("message") or r.get("error") or "")}

    results = []
    with ThreadPoolExecutor(max_workers=min(6, len(server_ids))) as ex:
        for r in ex.map(_one, server_ids):
            results.append(r)
    succeeded = sum(1 for r in results if r["ok"])
    return jsonify(
        {
            "ok": succeeded > 0,
            "total": len(results),
            "succeeded": succeeded,
            "results": results,
            "servers": _fetch_openvpn_fleet(db_path, mroot, app_cfg),
            "message": f"Uninstalled OpenVPN on {succeeded}/{len(results)} server(s).",
        }
    ), (200 if succeeded > 0 else 400)
