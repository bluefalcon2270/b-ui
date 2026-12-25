"""Core Top-Level Servers Blueprint — Multi-Server Fleet, Sub-Server Switcher & Bulk Actions."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import time
from typing import Any

from flask import Blueprint, current_app, jsonify, render_template, request, session

from ..cluster import (
    _detect_local_public_ip,
    _detect_local_public_ipv6,
    _load_xray_modules,
    check_server_filter,
    check_ssh_servers_batch,
    cluster_json_request,
    create_ssh_identity,
    delete_server,
    delete_ssh_identity,
    detect_local_geo,
    get_bulk_op_job,
    get_deploy_job,
    get_server,
    get_server_panel_login,
    list_servers,
    list_ssh_identities,
    ping_and_refresh_server,
    refresh_all_servers,
    save_server_panel_login,
    start_bulk_op_job,
    start_deploy_servers_job,
    update_server,
)
from ..db import get_connection, get_raw_setting, get_settings, set_setting
from ..telemetry import collect_sysinfo
from .auth import login_required

servers_bp = Blueprint("servers", __name__)


def _local_installed_tools(modules_root: Path) -> list[str]:
    out: list[str] = []
    for tid in ("essentials", "warp", "telegram", "openvpn", "wireguard", "amneziawg", "xray"):
        tdir = modules_root / tid
        if (tdir / "data" / ".installed").is_file() or (tdir / "VERSION").is_file():
            out.append(tid)
    return out


def _build_main_vps_summary(db_path: Path, modules_root: Path, app_config: dict[str, Any]) -> dict[str, Any]:
    st = get_settings(db_path)
    pub_ip = _detect_local_public_ip(app_config) or "This VPS"
    pub_ip6 = _detect_local_public_ipv6(app_config)
    geo = detect_local_geo(db_path, app_config)
    return {
        "id": 0,
        "name": st.get("server_name") or "Main VPS",
        "host": pub_ip,
        "ipv6": pub_ip6,
        "country": geo.get("country") or "",
        "country_code": geo.get("country_code") or "",
        "city": geo.get("city") or "",
        "flag": geo.get("flag") or "",
        "panel_port": int(st.get("panel_port") or app_config.get("BF_DEFAULT_PORT", 2020)),
        "server_type": "main",
        "enabled": 1,
        "status": "online",
        "version": str(app_config.get("BF_VERSION") or ""),
        "installed_tools": _local_installed_tools(modules_root),
        "filter_status": get_raw_setting(db_path, "local_filter_status", "unknown"),
        "filter_detail": get_raw_setting(db_path, "local_filter_detail", ""),
        "filter_last_checked": int(get_raw_setting(db_path, "local_filter_checked_at", "0") or 0),
    }


def _get_filter_settings(db_path: Path) -> dict[str, Any]:
    raw_cc = get_raw_setting(db_path, "filter_countries", "ir")
    countries = [c.strip().lower() for c in raw_cc.split(",") if c.strip()] or ["ir"]
    return {
        "enabled": get_raw_setting(db_path, "filter_enabled", "0") == "1",
        "countries": countries,
        "interval_min": int(get_raw_setting(db_path, "filter_interval_min", "20") or 20),
        "min_pass": int(get_raw_setting(db_path, "filter_min_pass", "1") or 1),
        "fail_threshold": int(get_raw_setting(db_path, "filter_fail_threshold", "2") or 2),
        "notify_telegram": get_raw_setting(db_path, "filter_notify_telegram", "1") == "1",
    }


@servers_bp.route("/servers")
@login_required
def servers_page():
    tab = (request.args.get("tab") or "overview").strip().lower()
    if tab not in {"overview", "advanced"}:
        tab = "overview"
    return render_template("servers.html", initial_tab=tab)


@servers_bp.route("/api/servers", methods=["GET"])
@login_required
def api_servers_list():
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    if request.args.get("refresh") == "1":
        srvs = refresh_all_servers(db_path, app_config=current_app.config)
    else:
        srvs = list_servers(db_path, app_config=current_app.config, include_tokens=False)
    raw_ids = session.get("active_server_ids")
    if isinstance(raw_ids, list) and raw_ids:
        active_ids = [int(x) for x in raw_ids]
    else:
        active_ids = [int(session.get("active_server_id") or 0)]
    return jsonify(
        {
            "ok": True,
            "active_server_id": active_ids[0],
            "active_server_ids": active_ids,
            "main": _build_main_vps_summary(db_path, mroot, current_app.config),
            "servers": srvs,
            "identities": list_ssh_identities(db_path, app_config=current_app.config),
            "filter_settings": _get_filter_settings(db_path),
        }
    )


@servers_bp.route("/api/servers/active", methods=["POST"])
@login_required
def api_set_active_server():
    db_path = Path(current_app.config["BF_DB_PATH"])
    payload = request.get_json(silent=True) or {}
    all_srvs = {int(s["id"]): s for s in list_servers(db_path, app_config=current_app.config, include_tokens=False)}

    if isinstance(payload.get("server_ids"), list):
        clean_ids: list[int] = []
        for raw in payload["server_ids"]:
            try:
                sid = int(raw)
            except (TypeError, ValueError):
                continue
            if sid == 0 or sid in all_srvs:
                if sid not in clean_ids:
                    clean_ids.append(sid)
        if not clean_ids:
            clean_ids = [0]
        session["active_server_ids"] = clean_ids
        session["active_server_id"] = clean_ids[0]
        return jsonify({"ok": True, "active_server_id": clean_ids[0], "active_server_ids": clean_ids})

    try:
        sid = int(payload.get("server_id") or 0)
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "Invalid server_id."}), 400
    if sid == 0:
        session["active_server_id"] = 0
        session["active_server_ids"] = [0]
        return jsonify({"ok": True, "active_server_id": 0, "active_server_ids": [0], "name": get_raw_setting(db_path, "server_name", "Main VPS")})
    srv = all_srvs.get(sid)
    if not srv:
        return jsonify({"ok": False, "error": "Server not found."}), 404
    session["active_server_id"] = int(srv["id"])
    session["active_server_ids"] = [int(srv["id"])]
    return jsonify({"ok": True, "active_server_id": int(srv["id"]), "active_server_ids": [int(srv["id"])], "name": srv["name"]})


# --- Saved SSH Identities ---


@servers_bp.route("/api/servers/identities", methods=["GET", "POST"])
@login_required
def api_server_identities():
    db_path = Path(current_app.config["BF_DB_PATH"])
    if request.method == "GET":
        return jsonify({"ok": True, "identities": list_ssh_identities(db_path, app_config=current_app.config)})
    payload = request.get_json(silent=True) or {}
    try:
        ident = create_ssh_identity(
            db_path=db_path,
            label=str(payload.get("label") or ""),
            username=str(payload.get("username") or "root"),
            auth_type=str(payload.get("auth_type") or "password"),
            secret=str(payload.get("secret") or payload.get("password") or payload.get("private_key") or ""),
            passphrase=str(payload.get("passphrase") or ""),
        )
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    return jsonify({"ok": True, "identity": ident, "identities": list_ssh_identities(db_path, app_config=current_app.config)})


@servers_bp.route("/api/servers/identities/<int:ident_id>", methods=["DELETE"])
@login_required
def api_server_identity_delete(ident_id: int):
    db_path = Path(current_app.config["BF_DB_PATH"])
    ok = delete_ssh_identity(db_path, ident_id)
    return jsonify({"ok": ok, "identities": list_ssh_identities(db_path, app_config=current_app.config)}), (200 if ok else 404)


# --- SSH Check & Sub-Server Deployment ---


@servers_bp.route("/api/servers/check-ssh", methods=["POST"])
@login_required
def api_servers_check_ssh():
    db_path = Path(current_app.config["BF_DB_PATH"])
    payload = request.get_json(silent=True) or {}
    servers = payload.get("servers")
    if not isinstance(servers, list) or not servers:
        return jsonify({"ok": False, "error": "Provide at least one server to check."}), 400
    if len(servers) > 20:
        return jsonify({"ok": False, "error": "Maximum 20 servers per check."}), 400
    results = check_ssh_servers_batch(servers, db_path=db_path, app_config=current_app.config)
    return jsonify({"ok": True, "results": results})


@servers_bp.route("/api/servers/deploy", methods=["POST"])
@login_required
def api_servers_deploy():
    db_path = Path(current_app.config["BF_DB_PATH"])
    payload = request.get_json(silent=True) or {}
    servers = payload.get("servers")
    if not isinstance(servers, list) or not servers:
        return jsonify({"ok": False, "error": "Provide at least one server to deploy."}), 400
    if len(servers) > 20:
        return jsonify({"ok": False, "error": "Maximum 20 servers per batch."}), 400
    options = payload.get("options") if isinstance(payload.get("options"), dict) else {}
    job_id = start_deploy_servers_job(servers, options, db_path=db_path, app_config=current_app.config)
    return jsonify({"ok": True, "job_id": job_id})


@servers_bp.route("/api/servers/deploy/<job_id>", methods=["GET"])
@login_required
def api_servers_deploy_status(job_id: str):
    db_path = Path(current_app.config["BF_DB_PATH"])
    job = get_deploy_job(job_id)
    if not job:
        return jsonify({"ok": False, "error": "Deploy job not found."}), 404
    out = {"ok": True, **job}
    if job.get("done"):
        out["servers"] = list_servers(db_path, app_config=current_app.config, include_tokens=False)
    return jsonify(out)


@servers_bp.route("/api/servers/<int:server_id>/upgrade", methods=["POST"])
@login_required
def api_server_upgrade(server_id: int):
    db_path = Path(current_app.config["BF_DB_PATH"])
    srv = get_server(db_path, server_id, include_token=False, app_config=current_app.config)
    if not srv:
        return jsonify({"ok": False, "error": "Server not found."}), 404
    payload = request.get_json(silent=True) or {}
    entry = {
        "upgrade_server_id": int(srv["id"]),
        "name": srv["name"],
        "host": srv["host"],
        "ssh_port": int(payload.get("ssh_port") or srv.get("ssh_port") or 22),
        "panel_port": int(payload.get("panel_port") or 2020),
        "identity_id": payload.get("identity_id") or srv.get("identity_id"),
        "username": payload.get("username") or "root",
        "auth_type": payload.get("auth_type") or "password",
        "secret": payload.get("secret") or "",
        "passphrase": payload.get("passphrase") or "",
    }
    job_id = start_deploy_servers_job([entry], {"panel_port": entry["panel_port"]}, db_path=db_path, app_config=current_app.config)
    return jsonify({"ok": True, "job_id": job_id})


# --- Single Server Edit / Delete / Sync / Filter Check ---


@servers_bp.route("/api/servers/<int:server_id>", methods=["POST", "PUT", "DELETE"])
@login_required
def api_server_item(server_id: int):
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    if server_id == 0:
        if request.method == "DELETE":
            return jsonify({"ok": False, "error": "Cannot delete Primary server."}), 400
        payload = request.get_json(silent=True) or {}
        new_name = str(payload.get("name") or "").strip()[:64]
        if not new_name:
            return jsonify({"ok": False, "error": "Server name is required."}), 400
        set_setting(db_path, "server_name", new_name)
        return jsonify({"ok": True, "main": _build_main_vps_summary(db_path, mroot, current_app.config)})

    srv = get_server(db_path, server_id, include_token=False, app_config=current_app.config)
    if not srv:
        return jsonify({"ok": False, "error": "Server not found."}), 404
    if request.method == "DELETE":
        delete_server(db_path, server_id, app_config=current_app.config)
        if int(session.get("active_server_id") or 0) == server_id:
            session["active_server_id"] = 0
        cur_ids = session.get("active_server_ids")
        if isinstance(cur_ids, list):
            nxt = [int(x) for x in cur_ids if int(x) != server_id] or [0]
            session["active_server_ids"] = nxt
            session["active_server_id"] = nxt[0]
        return jsonify({"ok": True, "servers": list_servers(db_path, app_config=current_app.config, include_tokens=False)})

    payload = request.get_json(silent=True) or {}
    upd: dict[str, Any] = {}
    if "name" in payload and str(payload["name"]).strip():
        upd["name"] = str(payload["name"]).strip()[:64]
    if "host" in payload and str(payload["host"]).strip():
        upd["host"] = str(payload["host"]).strip()
    if "panel_port" in payload:
        try:
            p = int(payload["panel_port"])
            if 1 <= p <= 65535:
                upd["panel_port"] = p
        except (TypeError, ValueError):
            pass
    if "enabled" in payload:
        upd["enabled"] = 1 if str(payload["enabled"]).lower() in {"1", "true", "yes", "on"} else 0
    update_server(db_path, server_id, upd)
    return jsonify({"ok": True, "servers": list_servers(db_path, app_config=current_app.config, include_tokens=False)})


@servers_bp.route("/api/servers/<int:server_id>/sync", methods=["POST"])
@login_required
def api_server_sync(server_id: int):
    db_path = Path(current_app.config["BF_DB_PATH"])
    ref = ping_and_refresh_server(db_path, server_id, app_config=current_app.config)
    if not ref:
        return jsonify({"ok": False, "error": "Server not found."}), 404
    ok = ref.get("status") == "online"
    return jsonify(
        {
            "ok": ok,
            "message": f"{ref['name']} is online ({ref.get('version') or 'ready'})." if ok else (ref.get("last_error") or "Server is offline."),
            "servers": list_servers(db_path, app_config=current_app.config, include_tokens=False),
        }
    ), (200 if ok else 400)


@servers_bp.route("/api/servers/<int:server_id>/check-filter", methods=["POST"])
@login_required
def api_server_check_filter(server_id: int):
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    res = check_server_filter(db_path, server_id, app_config=current_app.config)
    if not res.get("ok"):
        return jsonify({"ok": False, "error": res.get("error") or res.get("detail") or "Filter check failed."}), 400
    return jsonify(
        {
            "ok": True,
            "clean": bool(res.get("clean")),
            "check": res,
            "main": _build_main_vps_summary(db_path, mroot, current_app.config),
            "servers": list_servers(db_path, app_config=current_app.config, include_tokens=False),
        }
    )


# --- Bulk Multi-Server Actions ---


@servers_bp.route("/api/servers/update", methods=["POST"])
@login_required
def api_servers_update():
    """Stream BlueFalcon UI updates across 1+ servers in the bottom Multi-Server Terminal."""
    from .cluster_api import run_local_bui_update
    from .fleet import _clean_log_name, _run_remote_cluster_streamed

    db_path = Path(current_app.config["BF_DB_PATH"])
    app_cfg = dict(current_app.config)
    payload = request.get_json(silent=True) or {}
    raw_ids = payload.get("server_ids")
    if not isinstance(raw_ids, list) or not raw_ids:
        return jsonify({"ok": False, "error": "Select at least one server to update."}), 400

    seen: set[int] = set()
    server_ids: list[int] = []
    for x in raw_ids:
        try:
            sid = int(x)
        except (TypeError, ValueError):
            continue
        if sid not in seen:
            seen.add(sid)
            server_ids.append(sid)
    if not server_ids:
        return jsonify({"ok": False, "error": "No valid servers selected."}), 400

    main_name = get_raw_setting(db_path, "server_name", "Main VPS").strip() or "Main VPS"
    main_geo = detect_local_geo(db_path, app_cfg)
    sub_map = {
        int(s["id"]): s
        for s in list_servers(db_path, app_config=app_cfg, include_tokens=True)
    }

    servers_meta: list[dict[str, Any]] = []
    for sid in server_ids:
        if sid == 0:
            servers_meta.append({
                "id": 0,
                "name": main_name,
                "country_code": str(main_geo.get("country_code") or ""),
            })
        else:
            sv = sub_map.get(sid) or {}
            servers_meta.append({
                "id": sid,
                "name": str(sv.get("name") or f"Server #{sid}"),
                "country_code": str(sv.get("country_code") or ""),
            })

    includes_main = 0 in server_ids
    sub_ids = [sid for sid in server_ids if sid != 0]
    ansi_re = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

    def _wait_subserver_back_online(
        sid: int,
        sv: dict[str, Any],
        expected_ver: str,
        old_ver: str,
        log_fn,
        cancel_event,
    ) -> str:
        if app_cfg.get("TESTING"):
            ping_and_refresh_server(db_path, sid, app_config=app_cfg)
            return expected_ver or old_ver
        log_fn(sid, "\033[0;36m[*] Waiting for Sub-Server panel to restart and come back online...\033[0m\n")
        # Give detached systemd restart ~2.2s to stop old gunicorn before polling
        time.sleep(2.2)
        deadline = time.time() + 28.0
        saw_down = False
        latest_ver = ""
        while time.time() < deadline:
            if cancel_event is not None and cancel_event.is_set():
                break
            ok_p, res_p = cluster_json_request(sv, "GET", "/api/cluster/ping", timeout=3.0)
            if ok_p and isinstance(res_p, dict):
                v = str(res_p.get("version") or "").strip()
                latest_ver = v
                if saw_down or (expected_ver and v == expected_ver) or (old_ver and v and v != old_ver):
                    ping_and_refresh_server(db_path, sid, app_config=app_cfg)
                    return v
                # Still old process before restart took effect — wait briefly
                if time.time() > (deadline - 18.0):
                    ping_and_refresh_server(db_path, sid, app_config=app_cfg)
                    return v
            else:
                saw_down = True
            time.sleep(1.2)
        try:
            ping_and_refresh_server(db_path, sid, app_config=app_cfg)
        except Exception:
            pass
        return latest_ver or expected_ver

    def _update_one_sub(sid: int, log_fn, status_fn, cancel_event) -> bool:
        sv = sub_map.get(sid)
        if not sv:
            log_fn(sid, "[✖] Server not found.\n")
            status_fn(sid, "error")
            return False
        cname = _clean_log_name(sv.get("name"), f"Server #{sid}")
        if sv.get("server_type") == "legacy_agent":
            log_fn(sid, f"[✖] {cname} is a legacy agent — use Upgrade to Sub-Server first.\n")
            status_fn(sid, "error")
            return False

        old_ver = str(sv.get("version") or "").strip()
        log_fn(sid, f"[*] Starting BlueFalcon UI update on {cname}" + (f" (current {old_ver})" if old_ver else "") + "...\n")

        # Try modern v1.91+ live-streaming endpoint first; gracefully fall back for v1.90 and older
        ok_init, res_init = cluster_json_request(sv, "POST", "/api/cluster/update", {"async": True}, timeout=20.0)
        if ok_init and res_init.get("job_id"):
            job_id = str(res_init["job_id"])
            offset = 0
            started = time.time()
            ok_one = False
            final_res: dict[str, Any] = {}
            poll_fail_streak = 0
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    log_fn(sid, "[!] Cancelled by user.\n")
                    status_fn(sid, "error")
                    return False
                if (time.time() - started) > 300.0:
                    log_fn(sid, "[✖] Remote update timed out.\n")
                    status_fn(sid, "error")
                    return False
                p_ok, p_res = cluster_json_request(sv, "GET", f"/api/cluster/jobs/{job_id}?offset={offset}", timeout=12.0)
                if p_ok:
                    poll_fail_streak = 0
                    chunk = str(p_res.get("chunk") or "")
                    if chunk:
                        log_fn(sid, chunk)
                    try:
                        offset = int(p_res.get("next_offset") or offset)
                    except (TypeError, ValueError):
                        pass
                    if p_res.get("done"):
                        final_res = p_res.get("result") if isinstance(p_res.get("result"), dict) else {"ok": True}
                        ok_one = bool(final_res.get("ok"))
                        if not ok_one:
                            log_fn(sid, f"\033[0;31m[✖] {final_res.get('error') or final_res.get('message') or 'Update failed'}\033[0m\n")
                        break
                else:
                    poll_fail_streak += 1
                    if poll_fail_streak >= 8:
                        log_fn(sid, f"\033[0;31m[✖] Lost connection while polling update: {p_res.get('error') or 'unreachable'}\033[0m\n")
                        break
                time.sleep(0.75)

            if not ok_one:
                status_fn(sid, "error")
                return False

            exp_ver = str(final_res.get("version") or "").strip()
            live_ver = _wait_subserver_back_online(sid, sv, exp_ver, old_ver, log_fn, cancel_event)
            log_fn(sid, f"\033[0;32m[✔] {cname} is online" + (f" on {live_ver}" if live_ver else "") + ".\033[0m\n")
            status_fn(sid, "ok")
            return True

        # Fallback for Sub-Servers currently on v1.90 or earlier (no /api/cluster/update yet)
        err_txt = str(res_init.get("error") or "")
        if "404" in err_txt or "not found" in err_txt.lower():
            log_fn(sid, f"[*] {cname} is on {old_ver or 'an older version'} — running compatibility update (live logs activate on next update)...\n")
            ok_fb, res_fb = cluster_json_request(sv, "POST", "/api/cluster/bulk-op", {"op": "bui_update"}, timeout=260.0)
            msg_fb = ansi_re.sub("", str(res_fb.get("message") or res_fb.get("error") or "")).strip()
            if not ok_fb:
                log_fn(sid, f"\033[0;31m[✖] {msg_fb or 'Update failed'}\033[0m\n")
                status_fn(sid, "error")
                return False
            if msg_fb:
                log_fn(sid, f"[*] {msg_fb}\n")
            live_ver = _wait_subserver_back_online(sid, sv, "", old_ver, log_fn, cancel_event)
            log_fn(sid, f"\033[0;32m[✔] {cname} is online" + (f" on {live_ver}" if live_ver else "") + ".\033[0m\n")
            status_fn(sid, "ok")
            return True

        log_fn(sid, f"\033[0;31m[✖] {ansi_re.sub('', err_txt) or 'Could not start update on Sub-Server.'}\033[0m\n")
        status_fn(sid, "error")
        return False

    def _worker(log_fn, status_fn, cancel_event) -> int:
        oks: list[bool] = []
        # 1) Always update Sub-Servers first in parallel so Main VPS stays alive to stream every log
        if sub_ids:
            with ThreadPoolExecutor(max_workers=min(5, len(sub_ids))) as pool:
                futs = [pool.submit(_update_one_sub, sid, log_fn, status_fn, cancel_event) for sid in sub_ids]
                for f in futs:
                    try:
                        oks.append(bool(f.result()))
                    except Exception:
                        oks.append(False)
        # 2) If Main VPS is also selected, update it last (runner handles detached restart + browser reload)
        if includes_main:
            if cancel_event is not None and cancel_event.is_set():
                log_fn(0, "[!] Cancelled before Main VPS update.\n")
                status_fn(0, "error")
                oks.append(False)
            else:
                cname_m = _clean_log_name(main_name, "Main VPS")
                log_fn(0, f"[*] Starting BlueFalcon UI update on {cname_m}...\n")
                res_m = run_local_bui_update(
                    on_line=lambda ln: log_fn(0, ln),
                    schedule_restart=False,
                    app_config=app_cfg,
                    cancel_event=cancel_event,
                )
                ok_m = bool(res_m.get("ok"))
                if ok_m:
                    ver_m = str(res_m.get("version") or "").strip()
                    log_fn(0, f"\033[0;32m[✔] {cname_m} updated" + (f" to {ver_m}" if ver_m else "") + ".\033[0m\n")
                else:
                    log_fn(0, f"\033[0;31m[✖] {res_m.get('error') or 'Main VPS update failed'}\033[0m\n")
                status_fn(0, "ok" if ok_m else "error")
                oks.append(ok_m)
        return 0 if (oks and all(oks)) else 1

    runner = current_app.extensions["bluefalcon"]["runner"]
    started, msg = runner.start_fleet_task(
        "Update BlueFalcon UI",
        servers_meta,
        _worker,
        reload_panel_on_success=includes_main,
        module_id="servers",
        action="bui_update",
    )
    if not started:
        return jsonify({"ok": False, "error": msg}), 409
    return jsonify({
        "ok": True,
        "streamed": True,
        "message": f"Updating BlueFalcon UI on {len(server_ids)} server{'s' if len(server_ids) != 1 else ''}…",
    })


@servers_bp.route("/api/servers/bulk-op", methods=["POST"])
@login_required
def api_servers_bulk_op():
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    payload = request.get_json(silent=True) or {}
    server_ids = payload.get("server_ids")
    op = str(payload.get("op") or "").strip().lower()
    if not isinstance(server_ids, list) or not server_ids:
        return jsonify({"ok": False, "error": "Select at least one server first."}), 400
    if not op:
        return jsonify({"ok": False, "error": "Select a bulk action to run."}), 400
    params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
    job_id = start_bulk_op_job(
        server_ids=[int(x) for x in server_ids],
        op=op,
        params=params,
        db_path=db_path,
        modules_root=mroot,
        app_config=current_app.config,
    )
    return jsonify({"ok": True, "job_id": job_id})


@servers_bp.route("/api/servers/bulk-op/<job_id>", methods=["GET"])
@login_required
def api_servers_bulk_op_status(job_id: str):
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    job = get_bulk_op_job(job_id)
    if not job:
        return jsonify({"ok": False, "error": "Bulk job not found."}), 404
    out = {"ok": True, **job}
    if job.get("done"):
        out["main"] = _build_main_vps_summary(db_path, mroot, current_app.config)
        out["servers"] = list_servers(db_path, app_config=current_app.config, include_tokens=False)
    return jsonify(out)


# --- Filter Check Settings (moved cleanly from Xray to Servers -> Advanced) ---


@servers_bp.route("/api/servers/filter-settings", methods=["POST"])
@login_required
def api_servers_filter_settings():
    db_path = Path(current_app.config["BF_DB_PATH"])
    payload = request.get_json(silent=True) or {}
    if "enabled" in payload:
        set_setting(db_path, "filter_enabled", "1" if str(payload["enabled"]).lower() in {"1", "true", "yes", "on"} else "0")
    if "notify_telegram" in payload:
        set_setting(db_path, "filter_notify_telegram", "1" if str(payload["notify_telegram"]).lower() in {"1", "true", "yes", "on"} else "0")
    if "interval_min" in payload:
        set_setting(db_path, "filter_interval_min", str(max(5, min(1440, int(payload["interval_min"] or 20)))))
    if "min_pass" in payload:
        set_setting(db_path, "filter_min_pass", str(max(1, min(4, int(payload["min_pass"] or 1)))))
    if "fail_threshold" in payload:
        set_setting(db_path, "filter_fail_threshold", str(max(1, min(10, int(payload["fail_threshold"] or 2)))))
    if "countries" in payload:
        raw = payload["countries"]
        if isinstance(raw, list):
            cc = [str(c).strip().lower() for c in raw if str(c).strip()]
        else:
            cc = [c.strip().lower() for c in str(raw or "").split(",") if c.strip()]
        set_setting(db_path, "filter_countries", ",".join(cc) or "ir")

    # Also mirror into Xray's watchdog settings if Xray is installed so background alerts stay synced
    xm = _load_xray_modules(current_app.config)
    if xm and xm["db_path"].is_file():
        try:
            fs = _get_filter_settings(db_path)
            xm["db"].update_settings(
                xm["db_path"],
                watchdog_enabled=1 if fs["enabled"] else 0,
                watchdog_notify_telegram=1 if fs["notify_telegram"] else 0,
                watchdog_interval_min=fs["interval_min"],
                watchdog_min_pass=fs["min_pass"],
                watchdog_fail_threshold=fs["fail_threshold"],
                watchdog_countries=",".join(fs["countries"]),
            )
        except Exception:
            pass

    return jsonify({"ok": True, "filter_settings": _get_filter_settings(db_path), "message": "Filter Check settings saved."})


@servers_bp.route("/api/servers/<int:server_id>/resources", methods=["GET"])
@login_required
def api_server_resources(server_id: int):
    """Fetch live CPU, RAM, Disk, Bandwidth, OS & Uptime for Main VPS (0) or any Sub-Server."""
    db_path = Path(current_app.config["BF_DB_PATH"])
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    if server_id == 0:
        tel = collect_sysinfo()
        m = _build_main_vps_summary(db_path, mroot, current_app.config)
        return jsonify(
            {
                "ok": True,
                "server_id": 0,
                "name": m["name"],
                "ipv4": m["host"],
                "ipv6": m["ipv6"],
                "flag": m["flag"],
                **tel,
            }
        )
    srv = get_server(db_path, server_id, include_token=True, app_config=current_app.config)
    if not srv:
        return jsonify({"ok": False, "error": "Server not found."}), 404
    if srv.get("server_type") == "legacy_agent":
        return jsonify({"ok": False, "error": "Upgrade this server to Sub-Server Mode to view live resources."}), 409
    ok, res = cluster_json_request(srv, "GET", "/api/cluster/resources", timeout=8.0)
    if not ok:
        return jsonify({"ok": False, "error": str(res.get("error") or "Server unreachable.")}), 502
    return jsonify(
        {
            "ok": True,
            "server_id": int(srv["id"]),
            "name": str(srv["name"]),
            "ipv4": str(res.get("ipv4") or srv["host"]),
            "ipv6": str(res.get("ipv6") or srv.get("ipv6") or ""),
            "flag": str(srv.get("flag") or ""),
            **{k: v for k, v in res.items() if k not in {"ok", "ipv4", "ipv6"}},
        }
    )


@servers_bp.route("/api/servers/<int:server_id>/open-url", methods=["GET"])
@login_required
def api_server_open_url(server_id: int):
    """Return a 1-click auto-login SSO URL (and login fallback URL) to open a Sub-Server panel in a new tab."""
    db_path = Path(current_app.config["BF_DB_PATH"])
    if server_id == 0:
        secret = get_raw_setting(db_path, "panel_secret_path", "").strip().strip("/")
        return jsonify({"ok": True, "url": f"/{secret}/dashboard" if secret else "/dashboard", "sso": False})
    srv = get_server(db_path, server_id, include_token=True, app_config=current_app.config)
    if not srv:
        return jsonify({"ok": False, "error": "Server not found."}), 404
    host = str(srv["host"]).strip()
    port = int(srv.get("panel_port") or 2020)
    secret = str(srv.get("panel_secret_path") or "admin").strip().strip("/")
    fallback_url = f"http://{host}:{port}/{secret}/login" if secret else f"http://{host}:{port}/login"
    if srv.get("server_type") == "legacy_agent":
        return jsonify({"ok": False, "error": "Upgrade this server to full BlueFalcon UI first."}), 409
    ok, res = cluster_json_request(srv, "POST", "/api/cluster/sso-ticket", {}, timeout=6.0)
    if ok and res.get("ticket"):
        rem_secret = str(res.get("panel_secret_path") or "").strip().strip("/")
        if rem_secret != secret:
            save_server_panel_login(db_path, server_id, secret_path=rem_secret)
        return jsonify(
            {
                "ok": True,
                "sso": True,
                "url": f"http://{host}:{port}/cluster-sso?t={res['ticket']}",
                "fallback_url": f"http://{host}:{port}/{rem_secret}/login" if rem_secret else f"http://{host}:{port}/login",
            }
        )
    return jsonify({"ok": True, "sso": False, "url": fallback_url, "fallback_url": fallback_url})


@servers_bp.route("/api/servers/<int:server_id>/panel-login", methods=["GET", "POST"])
@login_required
def api_server_panel_login(server_id: int):
    """View or update Panel Login details (URL, Port, Admin Username, Password) for Primary or Sub-Server."""
    db_path = Path(current_app.config["BF_DB_PATH"])
    if server_id == 0:
        if request.method == "POST":
            return jsonify({"ok": False, "error": "Change Primary login from Preferences → Security."}), 400
        port = int(get_raw_setting(db_path, "panel_port", str(current_app.config.get("BF_DEFAULT_PORT", 2020))) or 2020)
        secret = get_raw_setting(db_path, "panel_secret_path", "").strip().strip("/")
        host = _detect_local_public_ip(current_app.config) or request.host.split(":")[0]
        uname = "admin"
        try:
            conn = get_connection(db_path)
            row = conn.execute("SELECT username FROM users ORDER BY id LIMIT 1").fetchone()
            conn.close()
            if row and row["username"]:
                uname = str(row["username"])
        except Exception:
            pass
        url = f"http://{host}:{port}/{secret}" if secret else f"http://{host}:{port}"
        return jsonify({"ok": True, "is_main": True, "url": url, "port": port, "secret_path": secret, "username": uname, "password": ""})

    info = get_server_panel_login(db_path, server_id)
    if not info:
        return jsonify({"ok": False, "error": "Server not found."}), 404

    if request.method == "GET":
        host = str(info["host"]).strip()
        port = int(info.get("panel_port") or 2020)
        secret = str(info.get("panel_secret_path") or "admin").strip().strip("/")
        url = f"http://{host}:{port}/{secret}" if secret else f"http://{host}:{port}"
        return jsonify(
            {
                "ok": True,
                "is_main": False,
                "name": info["name"],
                "url": url,
                "port": port,
                "secret_path": secret,
                "username": str(info.get("panel_username") or "admin"),
                "password": str(info.get("panel_password") or ""),
            }
        )

    payload = request.get_json(silent=True) or {}
    new_user = str(payload.get("username") or "").strip()
    new_pass = str(payload.get("password") or "")
    if not new_user and not new_pass:
        return jsonify({"ok": False, "error": "Enter a new username or password."}), 400
    srv = get_server(db_path, server_id, include_token=True, app_config=current_app.config)
    if not srv:
        return jsonify({"ok": False, "error": "Server not found."}), 404
    ok, res = cluster_json_request(srv, "POST", "/api/cluster/panel-login", {"username": new_user, "password": new_pass}, timeout=10.0)
    if not ok:
        return jsonify({"ok": False, "error": str(res.get("error") or "Could not update login on Sub-Server.")}), 400
    eff_user = str(res.get("username") or new_user or info.get("panel_username") or "admin")
    save_server_panel_login(
        db_path,
        server_id,
        username=eff_user,
        password=new_pass if new_pass else None,
    )
    return jsonify({"ok": True, "username": eff_user, "password": new_pass or str(info.get("panel_password") or ""), "message": "Sub-Server panel login updated."})


