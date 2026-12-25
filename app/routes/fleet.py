"""Unified Fleet Management API for VPN & Routing Engines (OpenVPN, WireGuard, AmneziaWG, WARP)."""

from __future__ import annotations

import re
import threading
import time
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
from ..telemetry import collect_sysinfo
from .auth import login_required
from .cluster_api import (
    apply_local_amneziawg_config,
    apply_local_openvpn_config,
    apply_local_warp_config,
    apply_local_wireguard_config,
    collect_local_amneziawg_status,
    collect_local_essentials_status,
    collect_local_openvpn_status,
    collect_local_warp_status,
    collect_local_wireguard_status,
    run_local_amneziawg_service,
    run_local_essentials_action,
    run_local_essentials_ssh_key,
    run_local_essentials_ssh_password,
    run_local_openvpn_service,
    run_local_warp_service,
    run_local_wireguard_service,
    uninstall_local_amneziawg,
    uninstall_local_openvpn,
    uninstall_local_warp,
    uninstall_local_wireguard,
)

fleet_bp = Blueprint("fleet", __name__)

_LEAD_FLAG_RE = re.compile(r"^(?:[\U0001F1E6-\U0001F1FF]{2}\s*)+")


def _clean_log_name(name: Any, fallback: str = "Server") -> str:
    s = _LEAD_FLAG_RE.sub("", str(name or "").strip()).strip()
    return s or str(name or fallback).strip() or fallback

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
            "jc": "", "jmin": "", "jmax": "", "s1": "", "s2": "", "s3": "", "s4": "",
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


def _run_remote_cluster_streamed(
    srv: dict[str, Any],
    endpoint: str,
    payload: dict[str, Any],
    on_chunk: Callable[[str], None],
    cancel_event: threading.Event | None = None,
    timeout: float = 240.0,
) -> tuple[bool, dict[str, Any]]:
    """Run a Sub-Server cluster action with live async log polling (graceful fallback for older agents)."""
    async_body = dict(payload)
    async_body["async"] = True
    ok, res = cluster_json_request(srv, "POST", endpoint, async_body, timeout=30.0)
    if not ok:
        err_msg = str(res.get("error") or res.get("message") or "Remote request failed")
        on_chunk(f"[✖] {err_msg}\n")
        return False, res
    job_id = str(res.get("job_id") or "").strip()
    if not job_id:
        out_txt = str(res.get("output") or "").strip()
        if out_txt:
            on_chunk(out_txt + "\n")
        else:
            msg = str(res.get("message") or res.get("error") or ("Done" if res.get("ok") else "Failed"))
            on_chunk(f"{'[✔]' if res.get('ok') else '[✖]'} {msg}\n")
        return bool(res.get("ok", True)), res

    offset = 0
    started = time.time()
    while True:
        if cancel_event is not None and cancel_event.is_set():
            on_chunk("[!] Cancelled by user.\n")
            return False, {"ok": False, "error": "Cancelled"}
        if (time.time() - started) > timeout:
            on_chunk("[!] Remote job timed out.\n")
            return False, {"ok": False, "error": "Timed out"}
        p_ok, p_res = cluster_json_request(srv, "GET", f"/api/cluster/jobs/{job_id}?offset={offset}", timeout=12.0)
        if p_ok:
            chunk = str(p_res.get("chunk") or "")
            if chunk:
                on_chunk(chunk)
            try:
                offset = int(p_res.get("next_offset") or offset)
            except (TypeError, ValueError):
                pass
            if p_res.get("done"):
                final = p_res.get("result") if isinstance(p_res.get("result"), dict) else {"ok": True}
                if not final.get("ok"):
                    on_chunk(f"[✖] {final.get('error') or final.get('message') or 'Failed'}\n")
                elif not chunk:
                    on_chunk(f"[✔] {final.get('message') or 'Completed'}\n")
                return bool(final.get("ok")), final
        time.sleep(0.75)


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
    main_geo = detect_local_geo(db_path, app_cfg)
    srv_map = {int(s["id"]): s for s in list_servers(db_path, app_config=app_cfg, include_tokens=True)}

    if payload.get("stream"):
        runner = current_app.extensions["bluefalcon"]["runner"]
        servers_meta: list[dict[str, Any]] = []
        for t in targets:
            sid = int(t.get("server_id") or 0)
            if sid == 0:
                servers_meta.append({"id": 0, "name": main_name, "country_code": str(main_geo.get("country_code") or "")})
            else:
                sv = srv_map.get(sid) or {}
                servers_meta.append({"id": sid, "name": str(sv.get("name") or f"Server #{sid}"), "country_code": str(sv.get("country_code") or "")})

        def _worker(log_fn, status_fn, cancel_event) -> int:
            def _run_t(t: dict[str, Any]) -> bool:
                sid = int(t.get("server_id") or 0)
                per_payload = dict(shared)
                for key in spec["apply_keys"]:
                    if key in t and t.get(key) is not None:
                        per_payload[key] = t.get(key)
                if sid == 0:
                    log_fn(0, f"[*] Starting {spec['label']} configuration on {_clean_log_name(main_name, 'Main VPS')}...\n")
                    res = spec["apply"](per_payload, mroot, app_cfg, on_line=lambda ln: log_fn(0, ln))
                    ok_one = bool(res.get("ok"))
                    log_fn(0, f"{'[✔]' if ok_one else '[✖]'} {res.get('message') or res.get('error') or ('Done' if ok_one else 'Failed')}\n")
                    status_fn(0, "ok" if ok_one else "error")
                    return ok_one
                sv = srv_map.get(sid)
                if not sv:
                    log_fn(sid, "[✖] Server not found.\n")
                    status_fn(sid, "error")
                    return False
                if sv.get("server_type") == "legacy_agent":
                    log_fn(sid, "[✖] Upgrade to full Sub-Server first.\n")
                    status_fn(sid, "error")
                    return False
                log_fn(sid, f"[*] Starting {spec['label']} configuration on {_clean_log_name(sv['name'], f'Server #{sid}')}...\n")
                ok_one, res = _run_remote_cluster_streamed(
                    sv, f"/api/cluster/{tool}/apply", per_payload,
                    on_chunk=lambda ch: log_fn(sid, ch),
                    cancel_event=cancel_event,
                    timeout=240.0,
                )
                if ok_one:
                    try:
                        ping_and_refresh_server(db_path, sid, app_config=app_cfg)
                    except Exception:
                        pass
                status_fn(sid, "ok" if ok_one else "error")
                return ok_one

            oks: list[bool] = []
            with ThreadPoolExecutor(max_workers=min(6, len(targets))) as ex:
                for ok_r in ex.map(_run_t, targets):
                    oks.append(bool(ok_r))
            return 0 if all(oks) else 1

        title = f"Apply {spec['label']}"
        started, msg = runner.start_fleet_task(title, servers_meta, _worker, module_id=tool, action="apply")
        if not started:
            return jsonify({"ok": False, "error": msg}), 409
        return jsonify({"ok": True, "streamed": True, "message": f"Applying {spec['label']} across {len(targets)} server(s)…"})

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
    main_geo = detect_local_geo(db_path, app_cfg)
    srv_map = {int(s["id"]): s for s in list_servers(db_path, app_config=app_cfg, include_tokens=True)}

    if payload.get("stream"):
        runner = current_app.extensions["bluefalcon"]["runner"]
        servers_meta = [
            ({"id": 0, "name": main_name, "country_code": str(main_geo.get("country_code") or "")}
             if int(s) == 0 else
             {"id": int(s), "name": str((srv_map.get(int(s)) or {}).get("name") or f"Server #{s}"), "country_code": str((srv_map.get(int(s)) or {}).get("country_code") or "")})
            for s in server_ids
        ]

        def _un_worker(log_fn, status_fn, cancel_event) -> int:
            def _run_u(sid_raw: Any) -> bool:
                sid = int(sid_raw)
                if sid == 0:
                    log_fn(0, f"[*] Uninstalling {spec['label']} on {_clean_log_name(main_name, 'Main VPS')}...\n")
                    r = spec["uninstall"](mroot, app_cfg, on_line=lambda ln: log_fn(0, ln))
                    ok_one = bool(r.get("ok"))
                    log_fn(0, f"{'[✔]' if ok_one else '[✖]'} {r.get('message') or r.get('error') or ''}\n")
                    status_fn(0, "ok" if ok_one else "error")
                    return ok_one
                sv = srv_map.get(sid)
                if not sv:
                    log_fn(sid, "[✖] Server not found.\n")
                    status_fn(sid, "error")
                    return False
                log_fn(sid, f"[*] Uninstalling {spec['label']} on {_clean_log_name(sv['name'], f'Server #{sid}')}...\n")
                ok_one, _ = _run_remote_cluster_streamed(
                    sv, f"/api/cluster/{tool}/uninstall", {},
                    on_chunk=lambda ch: log_fn(sid, ch),
                    cancel_event=cancel_event,
                    timeout=120.0,
                )
                if ok_one:
                    try:
                        ping_and_refresh_server(db_path, sid, app_config=app_cfg)
                    except Exception:
                        pass
                status_fn(sid, "ok" if ok_one else "error")
                return ok_one

            with ThreadPoolExecutor(max_workers=min(6, len(server_ids))) as ex:
                oks = list(ex.map(_run_u, server_ids))
            return 0 if all(oks) else 1

        started, msg = runner.start_fleet_task(f"Uninstall {spec['label']}", servers_meta, _un_worker, module_id=tool, action="uninstall")
        if not started:
            return jsonify({"ok": False, "error": msg}), 409
        return jsonify({"ok": True, "streamed": True, "message": f"Uninstalling {spec['label']} on {len(server_ids)} server(s)…"})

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


# ---------------------------------------------------------------------------
# Multi-Server Fleet List, Live Resource Telemetry & Fleet Essentials APIs
# ---------------------------------------------------------------------------


def _fleet_server_roster(db_path: Path, app_cfg: dict[str, Any]) -> list[dict[str, Any]]:
    main_name = get_raw_setting(db_path, "server_name", "Main VPS").strip() or "Main VPS"
    main_ip = _detect_local_public_ip(app_cfg) or "This VPS"
    main_geo = detect_local_geo(db_path, app_cfg)
    roster: list[dict[str, Any]] = [
        {
            "id": 0,
            "name": main_name,
            "host": main_ip,
            "city": str(main_geo.get("city") or ""),
            "country": str(main_geo.get("country") or ""),
            "country_code": str(main_geo.get("country_code") or "").strip().upper(),
            "is_main": True,
            "status": "online",
        }
    ]
    for srv in list_servers(db_path, app_config=app_cfg, include_tokens=False):
        if str(srv.get("server_type") or "subserver") != "subserver":
            continue
        roster.append(
            {
                "id": int(srv["id"]),
                "name": str(srv["name"]),
                "host": str(srv["host"]),
                "city": str(srv.get("city") or ""),
                "country": str(srv.get("country") or ""),
                "country_code": str(srv.get("country_code") or "").strip().upper(),
                "is_main": False,
                "status": str(srv.get("status") or "online"),
            }
        )
    return roster


def _parse_ids_param(raw: str | None, valid_ids: list[int]) -> list[int]:
    if not raw or raw.strip().lower() == "all":
        return list(valid_ids)
    out: list[int] = []
    valid_set = set(valid_ids)
    for part in raw.split(","):
        p = part.strip()
        if p.lstrip("-").isdigit():
            v = int(p)
            if v in valid_set and v not in out:
                out.append(v)
    return out or [0]


@fleet_bp.route("/api/fleet/servers-list", methods=["GET"])
@login_required
def api_fleet_servers_list():
    db_path = Path(current_app.config["BF_DB_PATH"])
    return jsonify({"ok": True, "servers": _fleet_server_roster(db_path, current_app.config)})


@fleet_bp.route("/api/fleet/resources", methods=["GET"])
@login_required
def api_fleet_resources():
    db_path = Path(current_app.config["BF_DB_PATH"])
    app_cfg = dict(current_app.config)
    roster = _fleet_server_roster(db_path, app_cfg)
    req_ids = _parse_ids_param(request.args.get("ids"), [int(s["id"]) for s in roster])
    roster_map = {int(s["id"]): s for s in roster}
    sub_tokens = {
        int(s["id"]): s
        for s in list_servers(db_path, app_config=app_cfg, include_tokens=True)
        if str(s.get("server_type") or "subserver") == "subserver"
    }

    def _fetch_one(sid: int) -> dict[str, Any]:
        meta = roster_map[sid]
        base = {
            "id": sid,
            "name": meta["name"],
            "host": meta["host"],
            "country_code": meta["country_code"],
            "is_main": meta["is_main"],
            "online": False,
            "os_distro": "",
            "arch": "",
            "uptime": "—",
            "cpu_percent": 0.0,
            "cpu_cores": 0,
            "ram_percent": 0.0,
            "ram_used": 0,
            "ram_total": 0,
            "swap_percent": 0.0,
            "swap_used": 0,
            "swap_total": 0,
            "disk_percent": 0.0,
            "disk_used": 0,
            "disk_total": 0,
            "speed_down": 0.0,
            "speed_up": 0.0,
            "recv": 0,
            "sent": 0,
            "error": "",
        }
        if sid == 0:
            info = collect_sysinfo()
            edge = (info.get("network") or {}).get("edge") or {}
            base.update(
                {
                    "online": True,
                    "os_distro": str(info.get("os_distro") or info.get("os_info") or ""),
                    "arch": str(info.get("arch") or ""),
                    "uptime": str(info.get("uptime") or "—"),
                    "cpu_percent": float(info.get("cpu_percent") or 0.0),
                    "cpu_cores": int(info.get("cpu_cores") or 1),
                    "ram_percent": float(info.get("ram_percent") or 0.0),
                    "ram_used": int(info.get("ram_used") or 0),
                    "ram_total": int(info.get("ram_total") or 0),
                    "swap_percent": float(info.get("swap_percent") or 0.0),
                    "swap_used": int(info.get("swap_used") or 0),
                    "swap_total": int(info.get("swap_total") or 0),
                    "disk_percent": float(info.get("disk_percent") or 0.0),
                    "disk_used": int(info.get("disk_used") or 0),
                    "disk_total": int(info.get("disk_total") or 0),
                    "speed_down": float(edge.get("speed_down") or 0.0),
                    "speed_up": float(edge.get("speed_up") or 0.0),
                    "recv": int(edge.get("recv") or 0),
                    "sent": int(edge.get("sent") or 0),
                }
            )
            return base
        srv = sub_tokens.get(sid)
        if not srv:
            base["error"] = "Server not found"
            return base
        ok, res = cluster_json_request(srv, "GET", "/api/cluster/resources", timeout=3.5)
        if not ok:
            base["error"] = str(res.get("error") or "Offline")
            return base
        edge = (res.get("network") or {}).get("edge") or {}
        base.update(
            {
                "online": True,
                "os_distro": str(res.get("os_distro") or res.get("os_info") or ""),
                "arch": str(res.get("arch") or ""),
                "uptime": str(res.get("uptime") or "—"),
                "cpu_percent": float(res.get("cpu_percent") or 0.0),
                "cpu_cores": int(res.get("cpu_cores") or 1),
                "ram_percent": float(res.get("ram_percent") or 0.0),
                "ram_used": int(res.get("ram_used") or 0),
                "ram_total": int(res.get("ram_total") or 0),
                "swap_percent": float(res.get("swap_percent") or 0.0),
                "swap_used": int(res.get("swap_used") or 0),
                "swap_total": int(res.get("swap_total") or 0),
                "disk_percent": float(res.get("disk_percent") or 0.0),
                "disk_used": int(res.get("disk_used") or 0),
                "disk_total": int(res.get("disk_total") or 0),
                "speed_down": float(edge.get("speed_down") or 0.0),
                "speed_up": float(edge.get("speed_up") or 0.0),
                "recv": int(edge.get("recv") or 0),
                "sent": int(edge.get("sent") or 0),
            }
        )
        return base

    out: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(8, len(req_ids))) as pool:
        for item in pool.map(_fetch_one, req_ids):
            out.append(item)
    return jsonify({"ok": True, "ts": int(time.time()), "servers": out})


@fleet_bp.route("/api/fleet/essentials/status", methods=["GET"])
@login_required
def api_fleet_essentials_status():
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    app_cfg = dict(current_app.config)
    roster = _fleet_server_roster(db_path, app_cfg)
    req_ids = _parse_ids_param(request.args.get("ids"), [int(s["id"]) for s in roster])
    roster_map = {int(s["id"]): s for s in roster}
    sub_tokens = {
        int(s["id"]): s
        for s in list_servers(db_path, app_config=app_cfg, include_tokens=True)
        if str(s.get("server_type") or "subserver") == "subserver"
    }

    def _one(sid: int) -> dict[str, Any]:
        meta = roster_map[sid]
        base = {
            "id": sid,
            "name": meta["name"],
            "host": meta["host"],
            "country_code": meta["country_code"],
            "is_main": meta["is_main"],
            "online": False,
            "packages": [],
            "ssh": {},
            "ssh_username": "root",
            "ssh_keys": [],
            "hardening": {},
            "error": "",
        }
        if sid == 0:
            st = collect_local_essentials_status(mroot, app_cfg)
            base.update({k: v for k, v in st.items() if k != "ok"})
            base["online"] = bool(st.get("ok"))
            return base
        srv = sub_tokens.get(sid)
        if not srv:
            base["error"] = "Not found"
            return base
        ok, res = cluster_json_request(srv, "GET", "/api/cluster/essentials/status", timeout=8.0)
        if not ok:
            base["error"] = str(res.get("error") or "Server unreachable")
            return base
        base.update({k: v for k, v in res.items() if k != "ok"})
        base["online"] = True
        return base

    out: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(8, len(req_ids))) as pool:
        for item in pool.map(_one, req_ids):
            out.append(item)
    return jsonify({"ok": True, "roster": roster, "servers": out})


def _fleet_essentials_fanout(
    endpoint: str,
    local_fn: Callable[[dict[str, Any], Path, dict[str, Any]], dict[str, Any]],
    timeout: float = 240.0,
):
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    app_cfg = dict(current_app.config)
    payload = request.get_json(silent=True) or {}
    server_ids = payload.get("server_ids") or [0]
    if not isinstance(server_ids, list) or not server_ids:
        return jsonify({"ok": False, "error": "Select at least one server."}), 400
    body = {k: v for k, v in payload.items() if k not in {"server_ids", "stream"}}
    main_name = get_raw_setting(db_path, "server_name", "Main VPS").strip() or "Main VPS"
    main_geo = detect_local_geo(db_path, app_cfg)
    sub_map = {
        int(s["id"]): s
        for s in list_servers(db_path, app_config=app_cfg, include_tokens=True)
        if str(s.get("server_type") or "subserver") == "subserver"
    }

    if payload.get("stream") and endpoint == "/api/cluster/essentials/action":
        runner = current_app.extensions["bluefalcon"]["runner"]
        act_lbl = str(body.get("action") or "action").replace("_", " ").title()
        servers_meta = [
            ({"id": 0, "name": main_name, "country_code": str(main_geo.get("country_code") or "")}
             if int(s) == 0 else
             {"id": int(s), "name": str((sub_map.get(int(s)) or {}).get("name") or f"Server #{s}"), "country_code": str((sub_map.get(int(s)) or {}).get("country_code") or "")})
            for s in server_ids
        ]

        def _ess_worker(log_fn, status_fn, cancel_event) -> int:
            def _run_e(sid_raw: Any) -> bool:
                sid = int(sid_raw)
                if sid == 0:
                    log_fn(0, f"[*] Running Essentials · {act_lbl} on {_clean_log_name(main_name, 'Main VPS')}...\n")
                    r = run_local_essentials_action(body, mroot, app_cfg, on_line=lambda ln: log_fn(0, ln))
                    ok_one = bool(r.get("ok"))
                    log_fn(0, f"{'[✔]' if ok_one else '[✖]'} {r.get('message') or r.get('error') or ''}\n")
                    status_fn(0, "ok" if ok_one else "error")
                    return ok_one
                sv = sub_map.get(sid)
                if not sv:
                    log_fn(sid, "[✖] Server not found.\n")
                    status_fn(sid, "error")
                    return False
                log_fn(sid, f"[*] Running Essentials · {act_lbl} on {_clean_log_name(sv['name'], f'Server #{sid}')}...\n")
                ok_one, _ = _run_remote_cluster_streamed(
                    sv, endpoint, body,
                    on_chunk=lambda ch: log_fn(sid, ch),
                    cancel_event=cancel_event,
                    timeout=timeout,
                )
                status_fn(sid, "ok" if ok_one else "error")
                return ok_one

            is_reboot = str(body.get("action") or "").strip().lower() == "reboot_server"
            if is_reboot and any(int(s) == 0 for s in server_ids) and any(int(s) != 0 for s in server_ids):
                sub_only = [s for s in server_ids if int(s) != 0]
                with ThreadPoolExecutor(max_workers=min(6, len(sub_only))) as pool:
                    oks = list(pool.map(_run_e, sub_only))
                oks.append(_run_e(0))
            else:
                with ThreadPoolExecutor(max_workers=min(6, len(server_ids))) as pool:
                    oks = list(pool.map(_run_e, server_ids))
            return 0 if all(oks) else 1

        started, msg = runner.start_fleet_task(f"Essentials · {act_lbl}", servers_meta, _ess_worker, module_id="essentials", action="action")
        if not started:
            return jsonify({"ok": False, "error": msg}), 409
        return jsonify({"ok": True, "streamed": True, "message": f"Running Essentials {act_lbl} on {len(server_ids)} server(s)…"})

    def _one(sid_raw: Any) -> dict[str, Any]:
        sid = int(sid_raw)
        if sid == 0:
            r = local_fn(body, mroot, app_cfg)
            return {"server_id": 0, "name": main_name, "ok": bool(r.get("ok")), "detail": str(r.get("message") or r.get("error") or "")}
        srv = sub_map.get(sid)
        if not srv:
            return {"server_id": sid, "name": f"#{sid}", "ok": False, "detail": "Server not found"}
        ok, r = cluster_json_request(srv, "POST", endpoint, body, timeout=timeout)
        return {"server_id": sid, "name": str(srv["name"]), "ok": ok, "detail": str(r.get("message") or r.get("error") or "")}

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(6, len(server_ids))) as pool:
        for r in pool.map(_one, server_ids):
            results.append(r)
    succeeded = sum(1 for r in results if r["ok"])
    return jsonify(
        {
            "ok": succeeded > 0,
            "total": len(results),
            "succeeded": succeeded,
            "results": results,
            "message": f"Completed on {succeeded}/{len(results)} server(s).",
        }
    ), (200 if succeeded > 0 else 400)


@fleet_bp.route("/api/fleet/essentials/action", methods=["POST"])
@login_required
def api_fleet_essentials_action():
    return _fleet_essentials_fanout("/api/cluster/essentials/action", run_local_essentials_action, timeout=300.0)


@fleet_bp.route("/api/fleet/essentials/ssh-key", methods=["POST"])
@login_required
def api_fleet_essentials_ssh_key():
    return _fleet_essentials_fanout("/api/cluster/essentials/ssh-key", run_local_essentials_ssh_key, timeout=20.0)


@fleet_bp.route("/api/fleet/essentials/ssh-password", methods=["POST"])
@login_required
def api_fleet_essentials_ssh_password():
    return _fleet_essentials_fanout("/api/cluster/essentials/ssh-password", run_local_essentials_ssh_password, timeout=20.0)


@fleet_bp.route("/api/fleet/sysinfo/history", methods=["GET"])
@login_required
def api_fleet_sysinfo_history():
    """Return full Dashboard telemetry history for Main (server_id=0) or any single Sub-Server."""
    rng = (request.args.get("range") or "1m").strip().lower()
    raw_sid = request.args.get("server_id") or "0"
    sid = int(raw_sid) if str(raw_sid).lstrip("-").isdigit() else 0
    db_path = Path(current_app.config["BF_DB_PATH"])
    app_cfg = dict(current_app.config)

    if sid == 0:
        recorder = current_app.extensions["bluefalcon"].get("metrics")
        if recorder is None:
            return jsonify({"ok": True, "range": rng, "current": collect_sysinfo(), "points": []})
        return jsonify(recorder.query_history(range_key=rng))

    srv = next(
        (
            s
            for s in list_servers(db_path, app_config=app_cfg, include_tokens=True)
            if int(s["id"]) == sid and str(s.get("server_type") or "subserver") == "subserver"
        ),
        None,
    )
    if not srv:
        return jsonify({"ok": False, "error": "Server not found."}), 404

    ok, res = cluster_json_request(srv, "GET", f"/api/cluster/sysinfo/history?range={rng}", timeout=4.0)
    if ok and isinstance(res, dict) and res.get("current"):
        return jsonify(res)

    # Graceful fallback for Sub-Servers on v1.75 or older
    ok2, res2 = cluster_json_request(srv, "GET", "/api/cluster/resources", timeout=4.0)
    if ok2 and isinstance(res2, dict):
        return jsonify({"ok": True, "range": rng, "current": res2, "points": []})
    return jsonify({"ok": False, "error": str(res.get("error") or "Server unreachable.")}), 502


def _compact_history_points(raw_pts: list[Any], max_pts: int = 90) -> list[dict[str, Any]]:
    """Normalize and lightly downsample telemetry points for fast multi-server sparklines/charts."""
    if not isinstance(raw_pts, list) or not raw_pts:
        return []
    n = len(raw_pts)
    if n > max_pts:
        step = (n - 1) / float(max_pts - 1)
        picked = [raw_pts[min(n - 1, int(round(i * step)))] for i in range(max_pts)]
    else:
        picked = raw_pts
    out: list[dict[str, Any]] = []
    for p in picked:
        if not isinstance(p, dict):
            continue
        net_edge = (p.get("net") or {}).get("edge")
        dn = float(net_edge[0] or 0.0) if isinstance(net_edge, (list, tuple)) and len(net_edge) >= 2 else float(p.get("down") or 0.0)
        up = float(net_edge[1] or 0.0) if isinstance(net_edge, (list, tuple)) and len(net_edge) >= 2 else float(p.get("up") or 0.0)
        out.append(
            {
                "ts": int(p.get("ts") or 0),
                "cpu": round(float(p.get("cpu") or 0.0), 1),
                "ram": round(float(p.get("ram") or 0.0), 1),
                "swap": round(float(p.get("swap") or 0.0), 1),
                "disk": round(float(p.get("disk") or 0.0), 1),
                "down": round(dn, 1),
                "up": round(up, 1),
            }
        )
    return out


@fleet_bp.route("/api/fleet/resources/history", methods=["GET"])
@login_required
def api_fleet_resources_history():
    """Return live resources + real SQLite history points (1m..all) for all selected servers in parallel."""
    rng = (request.args.get("range") or "1m").strip().lower()
    db_path = Path(current_app.config["BF_DB_PATH"])
    app_cfg = dict(current_app.config)
    recorder = current_app.extensions["bluefalcon"].get("metrics")
    roster = _fleet_server_roster(db_path, app_cfg)
    req_ids = _parse_ids_param(request.args.get("ids"), [int(s["id"]) for s in roster])
    roster_map = {int(s["id"]): s for s in roster}
    sub_tokens = {
        int(s["id"]): s
        for s in list_servers(db_path, app_config=app_cfg, include_tokens=True)
        if str(s.get("server_type") or "subserver") == "subserver"
    }

    def _pack_server(meta: dict[str, Any], info: dict[str, Any], pts: list[Any]) -> dict[str, Any]:
        edge = (info.get("network") or {}).get("edge") or {}
        compact_pts = _compact_history_points(pts)
        dn = float(edge.get("speed_down") or 0.0)
        up = float(edge.get("speed_up") or 0.0)
        if not compact_pts:
            compact_pts = [
                {
                    "ts": int(time.time()),
                    "cpu": round(float(info.get("cpu_percent") or 0.0), 1),
                    "ram": round(float(info.get("ram_percent") or 0.0), 1),
                    "swap": round(float(info.get("swap_percent") or 0.0), 1),
                    "disk": round(float(info.get("disk_percent") or 0.0), 1),
                    "down": round(dn, 1),
                    "up": round(up, 1),
                }
            ]
        return {
            "id": int(meta["id"]),
            "name": meta["name"],
            "host": meta["host"],
            "country_code": meta["country_code"],
            "is_main": meta["is_main"],
            "online": True,
            "os_distro": str(info.get("os_distro") or info.get("os_info") or ""),
            "arch": str(info.get("arch") or ""),
            "uptime": str(info.get("uptime") or "—"),
            "cpu_percent": float(info.get("cpu_percent") or 0.0),
            "cpu_cores": int(info.get("cpu_cores") or 1),
            "ram_percent": float(info.get("ram_percent") or 0.0),
            "ram_used": int(info.get("ram_used") or 0),
            "ram_total": int(info.get("ram_total") or 0),
            "swap_percent": float(info.get("swap_percent") or 0.0),
            "swap_used": int(info.get("swap_used") or 0),
            "swap_total": int(info.get("swap_total") or 0),
            "disk_percent": float(info.get("disk_percent") or 0.0),
            "disk_used": int(info.get("disk_used") or 0),
            "disk_total": int(info.get("disk_total") or 0),
            "speed_down": dn,
            "speed_up": up,
            "recv": int(edge.get("recv") or 0),
            "sent": int(edge.get("sent") or 0),
            "points": compact_pts,
            "error": "",
        }

    def _fetch_one(sid: int) -> dict[str, Any]:
        meta = roster_map[sid]
        if sid == 0:
            if recorder is not None:
                h = recorder.query_history(range_key=rng)
                cur = h.get("current") or collect_sysinfo()
                pts = h.get("points") or []
            else:
                cur = collect_sysinfo()
                pts = []
            return _pack_server(meta, cur, pts)

        srv = sub_tokens.get(sid)
        if not srv:
            return {"id": sid, "name": meta["name"], "host": meta["host"], "country_code": meta["country_code"], "is_main": False, "online": False, "points": [], "error": "Not found"}
        ok, res = cluster_json_request(srv, "GET", f"/api/cluster/sysinfo/history?range={rng}", timeout=4.0)
        if ok and isinstance(res, dict) and res.get("current"):
            return _pack_server(meta, res["current"], res.get("points") or [])
        ok2, res2 = cluster_json_request(srv, "GET", "/api/cluster/resources", timeout=3.5)
        if ok2 and isinstance(res2, dict):
            return _pack_server(meta, res2, [])
        return {"id": sid, "name": meta["name"], "host": meta["host"], "country_code": meta["country_code"], "is_main": False, "online": False, "points": [], "error": str(res.get("error") or "Offline")}

    out: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(8, len(req_ids))) as pool:
        for item in pool.map(_fetch_one, req_ids):
            out.append(item)
    return jsonify({"ok": True, "range": rng, "ts": int(time.time()), "servers": out})
