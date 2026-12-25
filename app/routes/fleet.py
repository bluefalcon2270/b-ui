"""Unified Fleet Management API for VPN & Routing Engines (OpenVPN, WireGuard, AmneziaWG, WARP)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable

from flask import Blueprint, current_app, jsonify, request

from ..cluster import (
    _detect_local_public_ip,
    cluster_json_request,
    detect_local_geo,
    list_servers,
    ping_and_refresh_server,
)
from ..db import get_raw_setting
from .auth import login_required
from .cluster_api import (
    apply_local_amneziawg_config,
    apply_local_openvpn_config,
    apply_local_warp_config,
    apply_local_wireguard_config,
    collect_local_amneziawg_status,
    collect_local_openvpn_status,
    collect_local_warp_status,
    collect_local_wireguard_status,
    run_local_amneziawg_service,
    run_local_openvpn_service,
    run_local_warp_service,
    run_local_wireguard_service,
    uninstall_local_amneziawg,
    uninstall_local_openvpn,
    uninstall_local_warp,
    uninstall_local_wireguard,
)

fleet_bp = Blueprint("fleet", __name__)

_TOOL_SPEC: dict[str, dict[str, Any]] = {
    "openvpn": {
        "label": "OpenVPN",
        "collect": collect_local_openvpn_status,
        "apply": apply_local_openvpn_config,
        "service": lambda act, _mr, _cfg: run_local_openvpn_service(act),
        "uninstall": uninstall_local_openvpn,
        "status_keys": ("installed", "running", "protocol", "port", "dns", "dns2", "max_clients", "cipher", "mtu", "ipv6", "client_to_client", "user_count"),
        "defaults": {"installed": False, "running": False, "protocol": "udp", "port": 1194, "dns": "1.1.1.1", "dns2": "", "max_clients": 0, "cipher": "AES-256-GCM", "mtu": 1240, "ipv6": 1, "client_to_client": 0, "user_count": 0},
        "apply_keys": ("protocol", "port", "dns", "dns2", "conn_limit", "cipher", "mssfix", "ipv6", "client_to_client"),
        "service_actions": {"start", "stop", "restart"},
    },
    "wireguard": {
        "label": "WireGuard",
        "collect": collect_local_wireguard_status,
        "apply": apply_local_wireguard_config,
        "service": lambda act, _mr, _cfg: run_local_wireguard_service(act),
        "uninstall": uninstall_local_wireguard,
        "status_keys": ("installed", "running", "port", "dns", "dns2", "user_count"),
        "defaults": {"installed": False, "running": False, "port": 51820, "dns": "1.1.1.1", "dns2": "", "user_count": 0},
        "apply_keys": ("port", "dns", "dns2"),
        "service_actions": {"start", "stop", "restart"},
    },
    "amneziawg": {
        "label": "AmneziaWG",
        "collect": collect_local_amneziawg_status,
        "apply": apply_local_amneziawg_config,
        "service": lambda act, _mr, _cfg: run_local_amneziawg_service(act),
        "uninstall": uninstall_local_amneziawg,
        "status_keys": (
            "installed", "running", "port", "dns", "dns2", "stealth_mode", "i1_mode", "i1_sni",
            "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4",
            "header_protection_key", "random_trailers", "disable_cookies", "user_count",
        ),
        "defaults": {
            "installed": False, "running": False, "port": 51821, "dns": "1.1.1.1", "dns2": "",
            "stealth_mode": "awg31", "i1_mode": "off", "i1_sni": "www.microsoft.com",
            "jc": 5, "jmin": 48, "jmax": 900, "s1": 24, "s2": 24, "s3": 24, "s4": 24,
            "h1": "", "h2": "", "h3": "", "h4": "", "header_protection_key": "",
            "random_trailers": "on", "disable_cookies": "on", "user_count": 0,
        },
        "apply_keys": (
            "port", "dns", "dns2", "stealth_mode", "i1_mode", "i1_sni",
            "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4",
            "header_protection_key", "random_trailers", "disable_cookies",
        ),
        "service_actions": {"start", "stop", "restart"},
    },
    "warp": {
        "label": "Cloudflare WARP",
        "collect": collect_local_warp_status,
        "apply": apply_local_warp_config,
        "service": lambda act, mr, cfg: run_local_warp_service(act, mr, cfg),
        "uninstall": uninstall_local_warp,
        "status_keys": ("installed", "running", "current_target", "is_plus", "v4_vps", "v6_vps", "v4_status", "v4_warp", "v6_status", "v6_warp"),
        "defaults": {"installed": False, "running": False, "current_target": "3", "is_plus": False, "v4_vps": "N/A", "v6_vps": "N/A", "v4_status": "off", "v4_warp": "", "v6_status": "off", "v6_warp": ""},
        "apply_keys": ("target", "license"),
        "service_actions": {"start", "stop", "toggle"},
    },
}


def _fetch_tool_fleet(tool: str, db_path: Path, modules_root: Path, app_config: dict[str, Any]) -> list[dict[str, Any]]:
    spec = _TOOL_SPEC[tool]
    main_name = get_raw_setting(db_path, "server_name", "Main VPS").strip() or "Main VPS"
    main_ip = _detect_local_public_ip(app_config) or "This VPS"
    main_geo = detect_local_geo(db_path, app_config)
    local_st = spec["collect"](modules_root, app_config)

    rows: list[dict[str, Any]] = [
        {
            "id": 0,
            "name": main_name,
            "host": main_ip,
            "city": str(main_geo.get("city") or ""),
            "country": str(main_geo.get("country") or ""),
            "country_code": str(main_geo.get("country_code") or ""),
            "server_type": "main",
            "online": True,
            **{k: v for k, v in local_st.items() if k != "ok"},
            "error": "",
        }
    ]
    if tool == "warp" and rows[0].get("v4_vps") in {"", "N/A", "127.0.0.1"} and main_ip != "This VPS":
        rows[0]["v4_vps"] = main_ip

    sub_servers = list_servers(db_path, app_config=app_config, include_tokens=True)
    if not sub_servers:
        return rows

    def _query_one(srv: dict[str, Any]) -> dict[str, Any]:
        base: dict[str, Any] = {
            "id": int(srv["id"]),
            "name": str(srv["name"]),
            "host": str(srv["host"]),
            "city": str(srv.get("city") or ""),
            "country": str(srv.get("country") or ""),
            "country_code": str(srv.get("country_code") or ""),
            "server_type": str(srv.get("server_type") or "subserver"),
            "online": False,
            **dict(spec["defaults"]),
            "error": "",
        }
        if tool == "warp" and base.get("v4_vps") == "N/A":
            base["v4_vps"] = base["host"]
        if base["server_type"] == "legacy_agent":
            base["online"] = str(srv.get("status") or "") == "online"
            base["error"] = "Upgrade to full Sub-Server in Servers tab"
            return base
        ok, res = cluster_json_request(srv, "GET", f"/api/cluster/{tool}/status", timeout=10.0)
        if not ok:
            base["error"] = str(res.get("error") or "Server unreachable")
            return base
        base["online"] = True
        for k in spec["status_keys"]:
            if k in res:
                base[k] = res[k]
        if tool == "warp" and base.get("v4_vps") in {"", "N/A"}:
            base["v4_vps"] = base["host"]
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


def _handle_fleet_list(tool: str):
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    return jsonify({"ok": True, "servers": _fetch_tool_fleet(tool, db_path, mroot, current_app.config)})


def _handle_fleet_apply(tool: str):
    spec = _TOOL_SPEC[tool]
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    app_cfg = dict(current_app.config)
    payload = request.get_json(silent=True) or {}
    targets = payload.get("targets")
    if not isinstance(targets, list) or not targets:
        return jsonify({"ok": False, "error": "Select at least one server."}), 400

    shared = {k: payload[k] for k in spec["apply_keys"] if k in payload and payload[k] is not None}
    main_name = get_raw_setting(db_path, "server_name", "Main VPS").strip() or "Main VPS"
    srv_map = {int(s["id"]): s for s in list_servers(db_path, app_config=app_cfg, include_tokens=True)}

    def _apply_one(t: dict[str, Any]) -> dict[str, Any]:
        sid = int(t.get("server_id") or 0)
        per_payload = dict(shared)
        for key in spec["apply_keys"]:
            if key in t and t.get(key) is not None:
                per_payload[key] = t.get(key)
        meta: dict[str, Any] = {"server_id": sid}
        if "protocol" in per_payload:
            meta["protocol"] = str(per_payload["protocol"]).lower()
        if "port" in per_payload:
            meta["port"] = per_payload["port"]
        if "stealth_mode" in per_payload:
            meta["stealth_mode"] = str(per_payload["stealth_mode"]).lower()
        if "target" in per_payload:
            meta["target"] = str(per_payload["target"])

        if sid == 0:
            res = spec["apply"](per_payload, mroot, app_cfg)
            return {
                **meta,
                "name": main_name,
                "ok": bool(res.get("ok")),
                "detail": str(res.get("message") or res.get("error") or ("OK" if res.get("ok") else "Failed")),
            }
        srv = srv_map.get(sid)
        if not srv:
            return {**meta, "name": f"Server #{sid}", "ok": False, "detail": "Server not found."}
        if srv.get("server_type") == "legacy_agent":
            return {**meta, "name": str(srv["name"]), "ok": False, "detail": "Upgrade to full Sub-Server first."}
        ok, res = cluster_json_request(srv, "POST", f"/api/cluster/{tool}/apply", per_payload, timeout=240.0)
        if ok:
            try:
                ping_and_refresh_server(db_path, sid, app_config=app_cfg)
            except Exception:
                pass
        return {
            **meta,
            "name": str(srv["name"]),
            "ok": ok,
            "detail": str(res.get("message") or res.get("error") or ("OK" if ok else "Failed")),
        }

    ordered: dict[int, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=min(6, len(targets))) as ex:
        futs = {ex.submit(_apply_one, t): i for i, t in enumerate(targets)}
        for fut in as_completed(futs):
            ordered[futs[fut]] = fut.result()

    res_list = [ordered[i] for i in range(len(targets))]
    succeeded = sum(1 for r in res_list if r["ok"])
    failed = len(res_list) - succeeded
    servers = _fetch_tool_fleet(tool, db_path, mroot, app_cfg)
    label = spec["label"]
    return jsonify(
        {
            "ok": succeeded > 0,
            "total": len(res_list),
            "succeeded": succeeded,
            "failed": failed,
            "results": res_list,
            "servers": servers,
            "message": f"Applied {label} to {succeeded}/{len(res_list)} server(s)." if succeeded else (res_list[0]["detail"] if res_list else "Failed."),
        }
    ), (200 if succeeded > 0 else 400)


def _handle_fleet_service(tool: str):
    spec = _TOOL_SPEC[tool]
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    app_cfg = dict(current_app.config)
    payload = request.get_json(silent=True) or {}
    server_ids = payload.get("server_ids") or []
    action = str(payload.get("action") or "").strip().lower()
    if not isinstance(server_ids, list) or not server_ids or action not in spec["service_actions"]:
        return jsonify({"ok": False, "error": "Invalid server_ids or action."}), 400

    main_name = get_raw_setting(db_path, "server_name", "Main VPS").strip() or "Main VPS"
    srv_map = {int(s["id"]): s for s in list_servers(db_path, app_config=app_cfg, include_tokens=True)}

    def _one(sid_raw: Any) -> dict[str, Any]:
        sid = int(sid_raw)
        if sid == 0:
            r = spec["service"](action, mroot, app_cfg)
            return {"server_id": 0, "name": main_name, "ok": bool(r.get("ok")), "detail": str(r.get("message") or r.get("error") or "")}
        srv = srv_map.get(sid)
        if not srv:
            return {"server_id": sid, "name": f"#{sid}", "ok": False, "detail": "Not found"}
        ok, r = cluster_json_request(srv, "POST", f"/api/cluster/{tool}/service", {"action": action}, timeout=60.0)
        return {"server_id": sid, "name": str(srv["name"]), "ok": ok, "detail": str(r.get("message") or r.get("error") or "")}

    results = []
    with ThreadPoolExecutor(max_workers=min(6, len(server_ids))) as ex:
        for r in ex.map(_one, server_ids):
            results.append(r)
    succeeded = sum(1 for r in results if r["ok"])
    verb = {"start": "started", "stop": "stopped", "restart": "restarted", "toggle": "toggled"}.get(action, f"{action}ed")
    return jsonify(
        {
            "ok": succeeded > 0,
            "total": len(results),
            "succeeded": succeeded,
            "results": results,
            "servers": _fetch_tool_fleet(tool, db_path, mroot, app_cfg),
            "message": f"{spec['label']} {verb} on {succeeded}/{len(results)} server(s).",
        }
    ), (200 if succeeded > 0 else 400)


def _handle_fleet_uninstall(tool: str):
    spec = _TOOL_SPEC[tool]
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
            r = spec["uninstall"](mroot, app_cfg)
            return {"server_id": 0, "name": main_name, "ok": bool(r.get("ok")), "detail": str(r.get("message") or r.get("error") or "")}
        srv = srv_map.get(sid)
        if not srv:
            return {"server_id": sid, "name": f"#{sid}", "ok": False, "detail": "Not found"}
        ok, r = cluster_json_request(srv, "POST", f"/api/cluster/{tool}/uninstall", {}, timeout=120.0)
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
            "servers": _fetch_tool_fleet(tool, db_path, mroot, app_cfg),
            "message": f"Uninstalled {spec['label']} on {succeeded}/{len(results)} server(s).",
        }
    ), (200 if succeeded > 0 else 400)


@fleet_bp.route("/api/fleet/<tool>", methods=["GET"])
@login_required
def api_fleet_list(tool: str):
    if tool not in _TOOL_SPEC:
        return jsonify({"ok": False, "error": "Unknown fleet tool."}), 404
    return _handle_fleet_list(tool)


@fleet_bp.route("/api/fleet/<tool>/apply", methods=["POST"])
@login_required
def api_fleet_apply(tool: str):
    if tool not in _TOOL_SPEC:
        return jsonify({"ok": False, "error": "Unknown fleet tool."}), 404
    return _handle_fleet_apply(tool)


@fleet_bp.route("/api/fleet/<tool>/service", methods=["POST"])
@login_required
def api_fleet_service(tool: str):
    if tool not in _TOOL_SPEC:
        return jsonify({"ok": False, "error": "Unknown fleet tool."}), 404
    return _handle_fleet_service(tool)


@fleet_bp.route("/api/fleet/<tool>/uninstall", methods=["POST"])
@login_required
def api_fleet_uninstall(tool: str):
    if tool not in _TOOL_SPEC:
        return jsonify({"ok": False, "error": "Unknown fleet tool."}), 404
    return _handle_fleet_uninstall(tool)
