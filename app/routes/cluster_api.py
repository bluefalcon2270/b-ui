"""Cluster API endpoints exposed on every BlueFalcon UI instance (Sub-Server & Main)."""

from __future__ import annotations

from pathlib import Path
import ipaddress
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import threading
import time
from typing import Any, Callable

from flask import Blueprint, current_app, g, jsonify, redirect, request, session

from ..cluster import _detect_local_public_ip, _detect_local_public_ipv6, _load_xray_modules, execute_local_bulk_op
from ..db import create_or_update_admin, get_connection, get_raw_setting, update_admin_username
from ..telemetry import collect_sysinfo

cluster_api_bp = Blueprint("cluster_api", __name__)

_SSO_LOCK = threading.Lock()
_SSO_TICKETS: dict[str, dict[str, Any]] = {}

_JOBS_LOCK = threading.Lock()
_CLUSTER_JOBS: dict[str, dict[str, Any]] = {}
_CLUSTER_JOB_TTL = 600.0
_BUI_UPDATE_LOCK = threading.Lock()
_ANSI_ESC_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _schedule_detached_service_restart(service_name: str = "b-ui", delay: float = 1.8) -> None:
    """Restart a systemd service outside the panel cgroup after a short delay so callers receive final logs."""
    if os.name != "posix" or not shutil.which("systemctl"):
        return
    svc = (service_name or "b-ui").strip() or "b-ui"

    def _do_restart() -> None:
        time.sleep(max(0.4, float(delay)))
        try:
            chk = subprocess.run(["systemctl", "is-active", "--quiet", svc], check=False)
            if chk.returncode != 0:
                return
            if shutil.which("systemd-run"):
                r = subprocess.run(
                    ["systemd-run", "--quiet", "--collect", "--no-block", "systemctl", "restart", svc],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                )
                if r.returncode == 0:
                    return
            subprocess.run(
                ["systemctl", "restart", "--no-block", svc],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except Exception:
            pass

    threading.Thread(target=_do_restart, daemon=True, name=f"bf-restart-{svc}").start()


def run_local_bui_update(
    on_line: Callable[[str], None] | None = None,
    schedule_restart: bool = False,
    app_config: dict[str, Any] | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run BlueFalcon UI self-update safely via a snapshot copy of install.sh with live streaming."""
    cfg = app_config or {}
    if not _BUI_UPDATE_LOCK.acquire(blocking=False):
        msg = "An update is already in progress on this server."
        if on_line:
            on_line(f"[!] {msg}\n")
        return {"ok": False, "error": msg}

    tmp_script: Path | None = None
    try:
        repo_root = Path(__file__).resolve().parents[2]
        ver_file = repo_root / "VERSION"
        cur_ver = ver_file.read_text(encoding="utf-8").strip() if ver_file.is_file() else str(cfg.get("BF_VERSION") or "")
        if cfg.get("TESTING") or os.name != "posix":
            if on_line:
                on_line(f"[*] Updating BlueFalcon UI ({cur_ver or 'test'})...\n")
                on_line(f"[✔] BlueFalcon UI ({cur_ver or 'test'}) updated.\n")
            return {"ok": True, "message": "BlueFalcon UI updated", "version": cur_ver}

        inst = repo_root / "install.sh"
        bash = shutil.which("bash")
        if not inst.is_file() or not bash:
            msg = "Installer script or bash is unavailable."
            if on_line:
                on_line(f"[✖] {msg}\n")
            return {"ok": False, "error": msg}

        # Run from a temp snapshot so `git reset --hard origin/main` inside install.sh
        # never mutates the script file while bash is actively reading it.
        import tempfile

        fd, tmp_name = tempfile.mkstemp(prefix="bui-update-", suffix=".sh")
        os.close(fd)
        tmp_script = Path(tmp_name)
        shutil.copy2(inst, tmp_script)
        os.chmod(tmp_script, 0o755)

        env = dict(os.environ)
        env["DEBIAN_FRONTEND"] = "noninteractive"
        env["PYTHONUNBUFFERED"] = "1"
        env["BF_NONINTERACTIVE"] = "1"
        env["BF_NON_INTERACTIVE"] = "1"
        env["BF_NO_LAUNCH"] = "1"
        env["BF_FROM_PANEL"] = "1"

        rc, out = _run_streamed(
            [bash, str(tmp_script)],
            env=env,
            timeout=300.0,
            on_line=on_line,
            cancel_event=cancel_event,
        )
        new_ver = ver_file.read_text(encoding="utf-8").strip() if ver_file.is_file() else cur_ver
        if rc != 0:
            clean_out = _ANSI_ESC_RE.sub("", out or "").strip()
            tail = [ln.strip() for ln in clean_out.splitlines() if ln.strip()]
            err_msg = tail[-1][:220] if tail else f"Update exited with code {rc}"
            return {"ok": False, "error": err_msg, "version": new_ver}

        if schedule_restart:
            svc = str(cfg.get("BF_PANEL_SERVICE") or os.environ.get("BF_PANEL_SERVICE") or "b-ui")
            if on_line:
                on_line("\033[0;36m[*] Reloading BlueFalcon UI service...\033[0m\n")
            _schedule_detached_service_restart(svc, delay=1.8)

        return {
            "ok": True,
            "message": f"BlueFalcon UI updated to {new_ver}" if new_ver else "BlueFalcon UI updated",
            "version": new_ver,
        }
    except Exception as exc:  # noqa: BLE001
        if on_line:
            on_line(f"[✖] {exc}\n")
        return {"ok": False, "error": str(exc)}
    finally:
        if tmp_script is not None:
            try:
                tmp_script.unlink(missing_ok=True)
            except OSError:
                pass
        _BUI_UPDATE_LOCK.release()


def _run_streamed(
    cmd: list[str],
    env: dict[str, str],
    timeout: float = 240.0,
    on_line: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[int, str]:
    """Run a command via Popen, streaming each output line live to on_line while capturing full output."""
    popen_kw: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "stdin": subprocess.DEVNULL,
        "text": True,
        "bufsize": 1,
        "env": env,
    }
    if os.name == "posix":
        popen_kw["start_new_session"] = True
    proc = subprocess.Popen(cmd, **popen_kw)
    lines: list[str] = []
    started = time.time()
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            lines.append(line)
            if on_line is not None:
                try:
                    on_line(line)
                except Exception:
                    pass
            if cancel_event is not None and cancel_event.is_set():
                proc.terminate()
                break
            if (time.time() - started) > timeout:
                proc.terminate()
                if on_line is not None:
                    on_line("\n[!] Operation timed out.\n")
                break
        rc = proc.wait(timeout=10)
    except Exception:
        try:
            proc.kill()
        except OSError:
            pass
        rc = 1
    return rc, "".join(lines)


def _prune_cluster_jobs() -> None:
    now = time.time()
    with _JOBS_LOCK:
        stale = [jid for jid, j in _CLUSTER_JOBS.items() if j.get("done") and (now - float(j.get("updated_at") or 0)) > _CLUSTER_JOB_TTL]
        for jid in stale:
            _CLUSTER_JOBS.pop(jid, None)


def _start_cluster_job(fn: Callable[[Callable[[str], None]], dict[str, Any]]) -> str:
    """Launch a background Sub-Server job that streams lines into an offset-pollable buffer."""
    _prune_cluster_jobs()
    jid = secrets.token_hex(8)
    job: dict[str, Any] = {
        "id": jid,
        "log": "",
        "done": False,
        "result": None,
        "updated_at": time.time(),
    }
    with _JOBS_LOCK:
        _CLUSTER_JOBS[jid] = job

    def _on_line(text: str) -> None:
        if not text:
            return
        with _JOBS_LOCK:
            j = _CLUSTER_JOBS.get(jid)
            if j is not None and len(j["log"]) < 512 * 1024:
                j["log"] += text
                j["updated_at"] = time.time()

    def _worker() -> None:
        try:
            res = fn(_on_line)
        except Exception as exc:  # noqa: BLE001
            _on_line(f"[✖] {exc}\n")
            res = {"ok": False, "error": str(exc)}
        with _JOBS_LOCK:
            j = _CLUSTER_JOBS.get(jid)
            if j is not None:
                j["result"] = res
                j["done"] = True
                j["updated_at"] = time.time()

    threading.Thread(target=_worker, daemon=True).start()
    return jid


@cluster_api_bp.route("/api/cluster/jobs/<job_id>", methods=["GET"])
def cluster_job_poll(job_id: str):
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    try:
        offset = max(0, int(request.args.get("offset") or 0))
    except ValueError:
        offset = 0
    with _JOBS_LOCK:
        j = _CLUSTER_JOBS.get(job_id)
        if j is None:
            return jsonify({"ok": False, "error": "Job not found."}), 404
        log_txt = j["log"]
        chunk = log_txt[offset:]
        next_off = len(log_txt)
        done = bool(j["done"])
        res = dict(j["result"]) if isinstance(j["result"], dict) else None
    return jsonify({
        "ok": True,
        "job_id": job_id,
        "done": done,
        "running": not done,
        "chunk": chunk,
        "next_offset": next_off,
        "result": res,
    })


def _get_primary_admin_username(db_path: Path) -> str:
    try:
        conn = get_connection(db_path)
        row = conn.execute("SELECT username FROM users ORDER BY id LIMIT 1").fetchone()
        conn.close()
        if row and row["username"]:
            return str(row["username"])
    except Exception:
        pass
    return "admin"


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
            "ipv6": _detect_local_public_ipv6(current_app.config),
            "panel_secret_path": get_raw_setting(db_path, "panel_secret_path", "").strip().strip("/"),
            "admin_username": _get_primary_admin_username(db_path),
        }
    )


@cluster_api_bp.route("/api/cluster/sso-ticket", methods=["POST"])
def cluster_sso_ticket():
    """Mint a single-use 30-second SSO ticket so Main VPS can open this Sub-VPS panel in a new tab."""
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    db_path = Path(current_app.config["BF_DB_PATH"])
    ticket = secrets.token_urlsafe(32)
    now = time.time()
    with _SSO_LOCK:
        # Prune expired tickets
        for k in [tk for tk, v in _SSO_TICKETS.items() if now > float(v.get("exp") or 0)]:
            _SSO_TICKETS.pop(k, None)
        _SSO_TICKETS[ticket] = {"exp": now + 35.0, "username": _get_primary_admin_username(db_path)}
    secret = get_raw_setting(db_path, "panel_secret_path", "").strip().strip("/")
    return jsonify({"ok": True, "ticket": ticket, "panel_secret_path": secret})


@cluster_api_bp.route("/cluster-sso", methods=["GET"])
def cluster_sso_consume():
    """Consume a single-use 30s SSO ticket, sign in cleanly, and redirect to Dashboard."""
    ticket = str(request.args.get("t") or "").strip()
    if not ticket:
        return "Invalid or missing SSO ticket.\n", 403
    now = time.time()
    with _SSO_LOCK:
        entry = _SSO_TICKETS.pop(ticket, None)
    if not entry or now > float(entry.get("exp") or 0):
        return "SSO link expired or already used. Please click Open again from your Main Server.\n", 403
    db_path = Path(current_app.config["BF_DB_PATH"])
    session["logged_in"] = True
    session["username"] = str(entry.get("username") or _get_primary_admin_username(db_path))
    secret = get_raw_setting(db_path, "panel_secret_path", "").strip().strip("/")
    target = f"/{secret}/dashboard" if secret else "/dashboard"
    return redirect(target)


@cluster_api_bp.route("/api/cluster/panel-login", methods=["POST"])
def cluster_panel_login_update():
    """Allow Main Server (cluster-authed) to update this Sub-VPS's Admin username/password."""
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    db_path = Path(current_app.config["BF_DB_PATH"])
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username") or "").strip()
    password = str(payload.get("password") or "")
    if not username and not password:
        return jsonify({"ok": False, "error": "Provide username or password to update."}), 400
    try:
        if password:
            eff_user = username or _get_primary_admin_username(db_path)
            create_or_update_admin(db_path, eff_user, password)
        elif username:
            update_admin_username(db_path, username)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    return jsonify({"ok": True, "username": _get_primary_admin_username(db_path), "message": "Panel login updated."})


@cluster_api_bp.route("/api/cluster/resources", methods=["GET"])
def cluster_resources():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    tel = collect_sysinfo()
    return jsonify(
        {
            "ok": True,
            "ipv4": _detect_local_public_ip(current_app.config),
            "ipv6": _detect_local_public_ipv6(current_app.config),
            **tel,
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


def _ensure_local_xray_ready(app_config: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    """Ensure local Xray engine & DB are ready on this Sub-Server (auto-installing Xray-core if needed)."""
    xm = _load_xray_modules(app_config)
    if not xm:
        return None, "Xray engine unavailable."
    xdb = xm["db_path"]
    mroot = Path(app_config.get("BF_MODULES_ROOT") or "/opt/b-ui/engines")
    if app_config.get("TESTING") or os.name != "posix":
        xdb.parent.mkdir(parents=True, exist_ok=True)
        xm["db"].init_db(xdb)
        (mroot / "xray" / "data").mkdir(parents=True, exist_ok=True)
        (mroot / "xray" / "data" / ".installed").write_text("", encoding="utf-8")
        return xm, ""
    xray_bin = Path("/usr/local/bin/xray")
    if not xray_bin.is_file() or not xdb.is_file():
        xdir = _resolve_engine_dir(mroot, "xray")
        setup_sh = xdir / "core" / "setup_server.sh"
        bash = shutil.which("bash")
        if not setup_sh.is_file() or not bash:
            return None, "Xray setup script or bash unavailable."
        env = dict(os.environ, BF_NONINTERACTIVE="1", BF_FROM_PANEL="1")
        r = subprocess.run(
            [bash, str(setup_sh), "443", "raw", "www.microsoft.com:443", "chrome", "0", "none", "auto", "/api", "reality", "1", "1", "0", "1"],
            capture_output=True,
            text=True,
            env=env,
            timeout=180,
            check=False,
        )
        if r.returncode != 0:
            tail = (r.stderr or r.stdout or f"Xray install failed (exit {r.returncode})").strip().splitlines()
            return None, (tail[-1][:220] if tail else "Xray install failed.")
        (mroot / "xray" / "data").mkdir(parents=True, exist_ok=True)
        (mroot / "xray" / "data" / ".installed").write_text("", encoding="utf-8")
    return xm, ""


def _cluster_xray_create_bulk_local(xm: dict[str, Any], payload: dict[str, Any], app_config: dict[str, Any]) -> tuple[bool, dict[str, Any], int]:
    import random
    from engines.xray.core import service as xsvc_mod

    xdb = xm["db_path"]
    cfg_path = Path(app_config.get("BF_XRAY_CONFIG_PATH") or "/etc/xray/config.json")
    raw_targets = payload.get("targets") if payload.get("targets") is not None else (payload.get("dests") if payload.get("dests") is not None else payload.get("dest"))
    if isinstance(raw_targets, str):
        targets = [t.strip() for t in re.split(r"[\s,;]+", raw_targets) if "." in t]
    elif isinstance(raw_targets, list):
        targets = [str(t).strip() for t in raw_targets if "." in str(t)]
    else:
        targets = []
    if not targets:
        targets = ["www.microsoft.com"]
    try:
        count = max(1, min(25, int(payload.get("count") or len(targets) or 1)))
    except (TypeError, ValueError):
        count = 1

    raw_ports = payload.get("ports") if payload.get("ports") is not None else payload.get("port")
    ordered_ports: list[int] = []
    if isinstance(raw_ports, list):
        p_tokens = [str(x).strip() for x in raw_ports if str(x).strip()]
    elif raw_ports is not None:
        p_tokens = [x.strip() for x in re.split(r"[\s,;]+", str(raw_ports)) if x.strip()]
    else:
        p_tokens = []
    for tok in p_tokens:
        if tok.isdigit() and 1 <= int(tok) <= 65535:
            ordered_ports.append(int(tok))

    existing_inbs = xm["db"].list_inbounds(xdb)
    used_ports = {int(i["port"]) for i in existing_inbs}
    try:
        vps_loc = xm["sni"].detect_vps_location(public_ip=_detect_local_public_ip(app_config))
    except Exception:
        vps_loc = {}

    created: list[dict[str, Any]] = []
    try:
        for idx in range(count):
            dest_raw = targets[idx % len(targets)]
            host = dest_raw.split(":")[0].strip()
            dest = dest_raw if ":" in dest_raw else f"{host}:443"
            port = ordered_ports[idx] if idx < len(ordered_ports) and ordered_ports[idx] not in used_ports else 0
            if not port:
                for _ in range(120):
                    cand = random.randint(10000, 60000)
                    if cand not in used_ports:
                        port = cand
                        break
            used_ports.add(port)
            priv, pub = xsvc_mod.generate_x25519()
            mldsa_on = str(payload.get("mldsa65_enabled") or "0").lower() in {"1", "true", "yes", "on"}
            seed, verify = xsvc_mod.generate_mldsa65() if mldsa_on else ("", "")
            venc = str(payload.get("vless_enc_mode") or "none").strip().lower()
            dec, enc = xsvc_mod.generate_vless_encryption(venc) if venc in {"x25519", "mlkem768"} else ("none", "none")
            rem_pref = str(payload.get("remark") or "").strip()
            item_remark = (rem_pref if count == 1 else f"{rem_pref} - {xm['sni'].sni_short_name(dest)}") if rem_pref else ""
            inb = xm["db"].create_inbound(
                {
                    "remark": item_remark,
                    "port": port,
                    "transport": payload.get("transport") or "raw",
                    "security": payload.get("security") or "reality",
                    "xhttp_mode": payload.get("xhttp_mode") or "auto",
                    "xhttp_path": (payload.get("xhttp_path") or xsvc_mod.generate_xhttp_path()) if idx == 0 else xsvc_mod.generate_xhttp_path(),
                    "dest": dest,
                    "snis": host,
                    "utls": payload.get("utls") or "chrome",
                    "private_key": priv,
                    "public_key": pub,
                    "mldsa65_enabled": 1 if mldsa_on else 0,
                    "mldsa65_seed": seed,
                    "mldsa65_verify": verify,
                    "vless_enc_mode": venc if venc in {"x25519", "mlkem768"} else "none",
                    "vless_decryption": dec,
                    "vless_encryption": enc,
                    "sniffing": payload.get("sniffing", 1),
                    "exclude_sub": payload.get("exclude_sub", 0),
                    "_vps_loc": vps_loc,
                },
                db_path=xdb,
            )
            created.append(inb)
    except Exception as exc:
        for item in created:
            xm["db"].delete_inbound(int(item["id"]), db_path=xdb)
        return False, {"ok": False, "error": str(exc)}, 400

    if not app_config.get("TESTING") and os.name == "posix":
        ok_a, msg_a = xsvc_mod.apply_config(db_path=xdb, config_path=cfg_path)
        if not ok_a:
            for item in created:
                xm["db"].delete_inbound(int(item["id"]), db_path=xdb)
            return False, {"ok": False, "error": msg_a}, 400

    return True, {"ok": True, "count": len(created), "created": created, "inbound": created[0] if created else None, "inbounds": xm["db"].list_inbounds(xdb)}, 200


@cluster_api_bp.route("/api/cluster/xray/inbounds", methods=["GET", "POST"])
def cluster_xray_inbounds():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    if request.method == "GET":
        xm = _load_xray_modules(current_app.config)
        if not xm or not xm["db_path"].is_file():
            return jsonify({"ok": True, "inbounds": []})
        return jsonify({"ok": True, "inbounds": xm["db"].list_inbounds(xm["db_path"])})
    xm, err = _ensure_local_xray_ready(current_app.config)
    if not xm:
        return jsonify({"ok": False, "error": err}), 500
    payload = request.get_json(silent=True) or {}
    payload["count"] = 1
    _ok, body, code = _cluster_xray_create_bulk_local(xm, payload, current_app.config)
    return jsonify(body), code


@cluster_api_bp.route("/api/cluster/xray/inbounds/bulk", methods=["POST"])
def cluster_xray_inbounds_bulk():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    xm, err = _ensure_local_xray_ready(current_app.config)
    if not xm:
        return jsonify({"ok": False, "error": err}), 500
    payload = request.get_json(silent=True) or {}
    _ok, body, code = _cluster_xray_create_bulk_local(xm, payload, current_app.config)
    return jsonify(body), code


@cluster_api_bp.route("/api/cluster/xray/inbounds/<int:inbound_id>", methods=["POST", "PUT", "DELETE"])
def cluster_xray_inbound_item(inbound_id: int):
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    xm = _load_xray_modules(current_app.config)
    if not xm or not xm["db_path"].is_file():
        return jsonify({"ok": False, "error": "Xray not installed on this server."}), 404
    from engines.xray.core import service as xsvc_mod

    xdb = xm["db_path"]
    cfg_path = Path(current_app.config.get("BF_XRAY_CONFIG_PATH") or "/etc/xray/config.json")
    if request.method == "DELETE":
        if not xm["db"].delete_inbound(inbound_id, db_path=xdb):
            return jsonify({"ok": False, "error": "Inbound not found."}), 404
        if not current_app.config.get("TESTING") and os.name == "posix":
            xsvc_mod.apply_config(db_path=xdb, config_path=cfg_path)
        return jsonify({"ok": True, "inbounds": xm["db"].list_inbounds(xdb)})
    payload = request.get_json(silent=True) or {}
    try:
        inb = xm["db"].update_inbound(inbound_id, payload, db_path=xdb)
    except KeyError:
        return jsonify({"ok": False, "error": "Inbound not found."}), 404
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    if not current_app.config.get("TESTING") and os.name == "posix":
        ok_a, msg_a = xsvc_mod.apply_config(db_path=xdb, config_path=cfg_path)
        if not ok_a:
            return jsonify({"ok": False, "error": msg_a}), 400
    return jsonify({"ok": True, "inbound": inb, "inbounds": xm["db"].list_inbounds(xdb)})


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
    if (cand / "core" / "setup_server.sh").is_file():
        return cand
    repo_cand = Path(__file__).resolve().parents[2] / "engines" / "openvpn"
    return repo_cand if (repo_cand / "core" / "setup_server.sh").is_file() else cand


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
    on_line: Callable[[str], None] | None = None,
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
        if on_line:
            on_line(f"[*] Configuring OpenVPN ({protocol.upper()} :{port})...\n[✔] OpenVPN configured.\n")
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

    env = dict(os.environ)
    env["BF_NONINTERACTIVE"] = "1"
    env["BF_FROM_PANEL"] = "1"
    try:
        rc, out = _run_streamed(
            [bash, str(setup_sh), protocol, str(port), dns1, dns2, conn_limit, cipher, ipv6, c2c, str(mssfix)],
            env=env,
            timeout=240.0,
            on_line=on_line,
        )
        if rc != 0:
            lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
            return {"ok": False, "error": lines[-1][:220] if lines else f"OpenVPN setup failed (exit {rc})", "output": out}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    (modules_root / "openvpn" / "data").mkdir(parents=True, exist_ok=True)
    (modules_root / "openvpn" / "data" / ".installed").write_text("", encoding="utf-8")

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


def uninstall_local_openvpn(
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
    on_line: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    cfg = app_config or {}
    tdir = modules_root / "openvpn"
    if cfg.get("TESTING") or os.name != "posix":
        try:
            (tdir / "data" / ".installed").unlink(missing_ok=True)
        except OSError:
            pass
        if on_line:
            on_line("[✔] OpenVPN uninstalled.\n")
        return {"ok": True, "message": "OpenVPN uninstalled"}
    ovpn_dir = _resolve_ovpn_dir(modules_root)
    un_sh = ovpn_dir / "uninstall.sh"
    bash = shutil.which("bash")
    if un_sh.is_file() and bash:
        env = dict(os.environ)
        env["BF_NONINTERACTIVE"] = "1"
        env["BF_FROM_PANEL"] = "1"
        rc, out = _run_streamed([bash, str(un_sh)], env=env, timeout=120.0, on_line=on_line)
        if rc != 0:
            return {"ok": False, "error": (out or "Uninstall failed").strip()[-200:], "output": out}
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
    app_cfg = dict(current_app.config)
    if payload.get("async"):
        jid = _start_cluster_job(lambda cb: apply_local_openvpn_config(payload, mroot, app_cfg, on_line=cb))
        return jsonify({"ok": True, "job_id": jid})
    res = apply_local_openvpn_config(payload, mroot, app_cfg)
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
    payload = request.get_json(silent=True) or {}
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    app_cfg = dict(current_app.config)
    if payload.get("async"):
        jid = _start_cluster_job(lambda cb: uninstall_local_openvpn(mroot, app_cfg, on_line=cb))
        return jsonify({"ok": True, "job_id": jid})
    res = uninstall_local_openvpn(mroot, app_cfg)
    return jsonify(res), (200 if res.get("ok") else 400)


# ---------------------------------------------------------------------------
# WireGuard Local Fleet Node Helpers & Cluster Endpoints
# ---------------------------------------------------------------------------


def _resolve_engine_dir(modules_root: Path, engine_id: str) -> Path:
    cand = modules_root / engine_id
    if (cand / "core").is_dir():
        return cand
    repo_cand = Path(__file__).resolve().parents[2] / "engines" / engine_id
    return repo_cand if (repo_cand / "core").is_dir() else cand


def _is_systemd_unit_active(unit: str) -> bool:
    if not shutil.which("systemctl"):
        return False
    try:
        return subprocess.run(
            ["systemctl", "is-active", "--quiet", unit],
            timeout=3,
            check=False,
        ).returncode == 0
    except Exception:
        return False


def collect_local_wireguard_status(
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cfg = app_config or {}
    tdir = modules_root / "wireguard"
    installed = (tdir / "data" / ".installed").is_file() or (tdir / "VERSION").is_file()
    db_path = Path(cfg.get("BF_WG_DB_PATH") or (tdir / "data" / "wireguard.db"))
    st: dict[str, Any] = {"port": 51820, "dns": "1.1.1.1", "dns2": "1.0.0.1"}
    user_count = 0
    if db_path.is_file():
        try:
            conn = sqlite3.connect(str(db_path), timeout=3.0)
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            if row:
                st.update(dict(row))
            cnt = conn.execute("SELECT COUNT(*) FROM peers").fetchone()
            if cnt:
                user_count = int(cnt[0] or 0)
            conn.close()
        except Exception:
            pass
    dns2_raw = str(st.get("dns2") or "").strip()
    dns2_clean = "" if dns2_raw.lower() in {"", "none"} else dns2_raw
    return {
        "ok": True,
        "installed": bool(installed),
        "running": _is_systemd_unit_active("wg-quick@wg0") if installed else False,
        "port": int(st.get("port") or 51820),
        "dns": str(st.get("dns") or "1.1.1.1"),
        "dns2": dns2_clean,
        "user_count": user_count,
    }


def apply_local_wireguard_config(
    payload: dict[str, Any],
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
    on_line: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    try:
        port = int(str(payload.get("port") or "51820").strip())
        if not (1 <= port <= 65535):
            raise ValueError
    except ValueError:
        return {"ok": False, "error": "UDP port must be between 1 and 65535."}
    dns1 = str(payload.get("dns") or "1.1.1.1").strip()
    dns2_raw = str(payload.get("dns2") if payload.get("dns2") is not None else "1.0.0.1").strip()
    dns2 = "None" if (not dns2_raw or dns2_raw.lower() == "none") else dns2_raw
    if not _is_valid_ipv4(dns1):
        return {"ok": False, "error": "Primary DNS must be a valid IPv4 address."}
    if dns2 != "None" and not _is_valid_ipv4(dns2):
        return {"ok": False, "error": "Secondary DNS must be a valid IPv4 address or blank."}

    cfg = app_config or {}
    if cfg.get("TESTING") or os.name != "posix":
        tdir = modules_root / "wireguard"
        (tdir / "data").mkdir(parents=True, exist_ok=True)
        (tdir / "data" / ".installed").write_text("", encoding="utf-8")
        db_path = Path(cfg.get("BF_WG_DB_PATH") or (tdir / "data" / "wireguard.db"))
        try:
            from engines.wireguard.core.db import init_db as wg_init, update_settings as wg_upd
            wg_init(db_path)
            wg_upd(db_path, is_installed=1, port=port, dns=dns1, dns2="" if dns2 == "None" else dns2)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        if on_line:
            on_line(f"[*] Configuring WireGuard (UDP :{port})...\n[✔] WireGuard configured.\n")
        return {"ok": True, "message": f"Configured WireGuard (UDP :{port})", "status": collect_local_wireguard_status(modules_root, app_config)}

    wg_dir = _resolve_engine_dir(modules_root, "wireguard")
    setup_sh = wg_dir / "core" / "setup_server.sh"
    bash = shutil.which("bash")
    if not setup_sh.is_file() or not bash:
        return {"ok": False, "error": "WireGuard setup script or bash unavailable."}
    env = dict(os.environ, BF_NONINTERACTIVE="1", BF_FROM_PANEL="1")
    try:
        rc, out = _run_streamed([bash, str(setup_sh), str(port), dns1, dns2], env=env, timeout=240.0, on_line=on_line)
        if rc != 0:
            lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
            return {"ok": False, "error": lines[-1][:220] if lines else f"WireGuard setup failed (exit {rc})", "output": out}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    (modules_root / "wireguard" / "data").mkdir(parents=True, exist_ok=True)
    (modules_root / "wireguard" / "data" / ".installed").write_text("", encoding="utf-8")
    return {"ok": True, "message": f"WireGuard active on UDP :{port}", "status": collect_local_wireguard_status(modules_root, app_config)}


def run_local_wireguard_service(action: str) -> dict[str, Any]:
    act = (action or "").strip().lower()
    if act not in {"start", "stop", "restart"}:
        return {"ok": False, "error": "Invalid action."}
    if os.name != "posix" or not shutil.which("systemctl"):
        return {"ok": True, "running": act != "stop", "message": f"WireGuard {act}ed"}
    r = subprocess.run(["systemctl", act, "wg-quick@wg0"], capture_output=True, text=True, timeout=30, check=False)
    if r.returncode != 0:
        return {"ok": False, "error": (r.stderr or r.stdout or f"systemctl {act} failed").strip()[:200]}
    return {"ok": True, "running": _is_systemd_unit_active("wg-quick@wg0"), "message": f"WireGuard {act}ed"}


def uninstall_local_wireguard(
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
    on_line: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    cfg = app_config or {}
    tdir = modules_root / "wireguard"
    if cfg.get("TESTING") or os.name != "posix":
        (tdir / "data" / ".installed").unlink(missing_ok=True)
        if on_line:
            on_line("[✔] WireGuard uninstalled.\n")
        return {"ok": True, "message": "WireGuard uninstalled"}
    un_sh = _resolve_engine_dir(modules_root, "wireguard") / "uninstall.sh"
    bash = shutil.which("bash")
    if un_sh.is_file() and bash:
        rc, out = _run_streamed([bash, str(un_sh)], env=dict(os.environ, BF_NONINTERACTIVE="1", BF_FROM_PANEL="1"), timeout=120.0, on_line=on_line)
        if rc != 0:
            return {"ok": False, "error": (out or "Uninstall failed").strip()[-200:], "output": out}
    (tdir / "data" / ".installed").unlink(missing_ok=True)
    return {"ok": True, "message": "WireGuard uninstalled"}


@cluster_api_bp.route("/api/cluster/wireguard/status", methods=["GET"])
def cluster_wireguard_status():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    return jsonify(collect_local_wireguard_status(Path(current_app.config["BF_MODULES_ROOT"]), current_app.config))


@cluster_api_bp.route("/api/cluster/wireguard/apply", methods=["POST"])
def cluster_wireguard_apply():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    app_cfg = dict(current_app.config)
    if payload.get("async"):
        jid = _start_cluster_job(lambda cb: apply_local_wireguard_config(payload, mroot, app_cfg, on_line=cb))
        return jsonify({"ok": True, "job_id": jid})
    res = apply_local_wireguard_config(payload, mroot, app_cfg)
    return jsonify(res), (200 if res.get("ok") else 400)


@cluster_api_bp.route("/api/cluster/wireguard/service", methods=["POST"])
def cluster_wireguard_service():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    res = run_local_wireguard_service(str((request.get_json(silent=True) or {}).get("action") or ""))
    return jsonify(res), (200 if res.get("ok") else 400)


@cluster_api_bp.route("/api/cluster/wireguard/uninstall", methods=["POST"])
def cluster_wireguard_uninstall():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    app_cfg = dict(current_app.config)
    if payload.get("async"):
        jid = _start_cluster_job(lambda cb: uninstall_local_wireguard(mroot, app_cfg, on_line=cb))
        return jsonify({"ok": True, "job_id": jid})
    res = uninstall_local_wireguard(mroot, app_cfg)
    return jsonify(res), (200 if res.get("ok") else 400)


# ---------------------------------------------------------------------------
# AmneziaWG Local Fleet Node Helpers & Cluster Endpoints
# ---------------------------------------------------------------------------


def collect_local_amneziawg_status(
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cfg = app_config or {}
    tdir = modules_root / "amneziawg"
    installed = (tdir / "data" / ".installed").is_file() or (tdir / "VERSION").is_file()
    db_path = Path(cfg.get("BF_AWG_DB_PATH") or (tdir / "data" / "amneziawg.db"))
    st: dict[str, Any] = {
        "port": 51821,
        "dns": "1.1.1.1",
        "dns2": "1.0.0.1",
        "stealth_mode": "awg31",
        "i1_mode": "off",
        "i1_sni": "www.microsoft.com",
        "jc": "", "jmin": "", "jmax": "",
        "s1": "", "s2": "", "s3": "", "s4": "",
        "h1": "", "h2": "", "h3": "", "h4": "",
        "header_protection_key": "",
        "random_trailers": "on",
        "disable_cookies": "on",
    }
    user_count = 0
    if installed and db_path.is_file():
        try:
            conn = sqlite3.connect(str(db_path), timeout=3.0)
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            if row:
                st.update(dict(row))
            cnt = conn.execute("SELECT COUNT(*) FROM peers").fetchone()
            if cnt:
                user_count = int(cnt[0] or 0)
            conn.close()
        except Exception:
            pass
    dns2_raw = str(st.get("dns2") or "").strip()
    dns2_clean = "" if dns2_raw.lower() in {"", "none"} else dns2_raw
    return {
        "ok": True,
        "installed": bool(installed),
        "running": _is_systemd_unit_active("bluefalcon-amneziawg") if installed else False,
        "port": int(st.get("port") or 51821),
        "dns": str(st.get("dns") or "1.1.1.1"),
        "dns2": dns2_clean,
        "stealth_mode": str(st.get("stealth_mode") or "awg31"),
        "i1_mode": str(st.get("i1_mode") or "off"),
        "i1_sni": str(st.get("i1_sni") or "www.microsoft.com"),
        "jc": int(st["jc"]) if (installed and st.get("jc") not in (None, "")) else "",
        "jmin": int(st["jmin"]) if (installed and st.get("jmin") not in (None, "")) else "",
        "jmax": int(st["jmax"]) if (installed and st.get("jmax") not in (None, "")) else "",
        "s1": int(st["s1"]) if (installed and st.get("s1") not in (None, "")) else "",
        "s2": int(st["s2"]) if (installed and st.get("s2") not in (None, "")) else "",
        "s3": int(st["s3"]) if (installed and st.get("s3") not in (None, "")) else "",
        "s4": int(st["s4"]) if (installed and st.get("s4") not in (None, "")) else "",
        "h1": str(st.get("h1") or "") if installed else "",
        "h2": str(st.get("h2") or "") if installed else "",
        "h3": str(st.get("h3") or "") if installed else "",
        "h4": str(st.get("h4") or "") if installed else "",
        "header_protection_key": str(st.get("header_protection_key") or "") if installed else "",
        "random_trailers": str(st.get("random_trailers") or "on"),
        "disable_cookies": str(st.get("disable_cookies") or "on"),
        "user_count": user_count,
    }


def apply_local_amneziawg_config(
    payload: dict[str, Any],
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
    on_line: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    try:
        port = int(str(payload.get("port") or "51821").strip())
        if not (1 <= port <= 65535):
            raise ValueError
    except ValueError:
        return {"ok": False, "error": "UDP port must be between 1 and 65535."}
    dns1 = str(payload.get("dns") or "1.1.1.1").strip()
    dns2_raw = str(payload.get("dns2") if payload.get("dns2") is not None else "1.0.0.1").strip()
    dns2 = "None" if (not dns2_raw or dns2_raw.lower() == "none") else dns2_raw
    if not _is_valid_ipv4(dns1):
        return {"ok": False, "error": "Primary DNS must be a valid IPv4 address."}
    if dns2 != "None" and not _is_valid_ipv4(dns2):
        return {"ok": False, "error": "Secondary DNS must be a valid IPv4 address or blank."}

    stealth_mode = str(payload.get("stealth_mode") or "awg31").strip().lower()
    if stealth_mode not in {"awg31", "awg20", "awg15"}:
        return {"ok": False, "error": "Stealth mode must be awg31, awg20, or awg15."}
    i1_mode = str(payload.get("i1_mode") or "off").strip().lower()
    if i1_mode not in {"off", "quic", "stun"}:
        i1_mode = "off"
    i1_sni = str(payload.get("i1_sni") or "www.microsoft.com").strip() or "www.microsoft.com"

    # Only run custom stealth validation when explicit header ranges or HPK were supplied;
    # otherwise let setup_server.sh / generate_stealth_params auto-generate unique per-server values.
    explicit_stealth_keys = ("h1", "h2", "h3", "h4", "header_protection_key")
    has_explicit_stealth = any(str(payload.get(k) or "").strip() for k in explicit_stealth_keys)
    cleaned_stealth: dict[str, Any] = {}
    regen = "0"
    if has_explicit_stealth:
        try:
            from engines.amneziawg.core import stealth as stealth_mod
            st_payload = dict(payload)
            if stealth_mode == "awg31" and not str(st_payload.get("header_protection_key") or "").strip():
                st_payload["header_protection_key"] = stealth_mod.generate_header_protection_key()
            cleaned_st, st_err = stealth_mod.validate_stealth_params(st_payload, stealth_mode)
            if st_err or cleaned_st is None:
                return {"ok": False, "error": st_err or "Invalid stealth parameters."}
            cleaned_stealth = cleaned_st
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    cfg = app_config or {}
    tdir = modules_root / "amneziawg"
    db_path = Path(cfg.get("BF_AWG_DB_PATH") or (tdir / "data" / "amneziawg.db"))

    if cfg.get("TESTING") or os.name != "posix":
        (tdir / "data").mkdir(parents=True, exist_ok=True)
        try:
            from engines.amneziawg.core.db import init_db as awg_init, update_settings as awg_upd
            from engines.amneziawg.core import stealth as stealth_mod
            awg_init(db_path)
            eff_stealth = cleaned_stealth or stealth_mod.generate_stealth_params(stealth_mode)
            awg_upd(
                db_path,
                is_installed=1,
                port=port,
                dns=dns1,
                dns2="" if dns2 == "None" else dns2,
                stealth_mode=stealth_mode,
                i1_mode=i1_mode,
                i1_sni=i1_sni,
                **{k: v for k, v in eff_stealth.items() if k != "stealth_mode"},
            )
            (tdir / "data" / ".installed").write_text("", encoding="utf-8")
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        if on_line:
            on_line(f"[*] Configuring AmneziaWG ({stealth_mode.upper()} :{port})...\n[✔] AmneziaWG configured.\n")
        return {"ok": True, "message": f"Configured AmneziaWG ({stealth_mode.upper()} :{port})", "status": collect_local_amneziawg_status(modules_root, app_config)}

    if cleaned_stealth:
        try:
            from engines.amneziawg.core.db import init_db as awg_init, update_settings as awg_upd
            awg_init(db_path)
            awg_upd(db_path, **cleaned_stealth)
        except Exception:
            pass
    awg_dir = _resolve_engine_dir(modules_root, "amneziawg")
    setup_sh = awg_dir / "core" / "setup_server.sh"
    bash = shutil.which("bash")
    if not setup_sh.is_file() or not bash:
        return {"ok": False, "error": "AmneziaWG setup script or bash unavailable."}
    env = dict(os.environ, BF_NONINTERACTIVE="1", BF_FROM_PANEL="1")
    try:
        rc, out = _run_streamed([bash, str(setup_sh), str(port), dns1, dns2, stealth_mode, i1_mode, i1_sni, regen], env=env, timeout=240.0, on_line=on_line)
        if rc != 0:
            lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
            return {"ok": False, "error": lines[-1][:220] if lines else f"AmneziaWG setup failed (exit {rc})", "output": out}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    (tdir / "data").mkdir(parents=True, exist_ok=True)
    (tdir / "data" / ".installed").write_text("", encoding="utf-8")
    return {"ok": True, "message": f"AmneziaWG active ({stealth_mode.upper()} :{port})", "status": collect_local_amneziawg_status(modules_root, app_config)}


def run_local_amneziawg_service(action: str) -> dict[str, Any]:
    act = (action or "").strip().lower()
    if act not in {"start", "stop", "restart"}:
        return {"ok": False, "error": "Invalid action."}
    if os.name != "posix" or not shutil.which("systemctl"):
        return {"ok": True, "running": act != "stop", "message": f"AmneziaWG {act}ed"}
    r = subprocess.run(["systemctl", act, "bluefalcon-amneziawg"], capture_output=True, text=True, timeout=30, check=False)
    if r.returncode != 0:
        return {"ok": False, "error": (r.stderr or r.stdout or f"systemctl {act} failed").strip()[:200]}
    return {"ok": True, "running": _is_systemd_unit_active("bluefalcon-amneziawg"), "message": f"AmneziaWG {act}ed"}


def uninstall_local_amneziawg(
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
    on_line: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    cfg = app_config or {}
    tdir = modules_root / "amneziawg"
    if cfg.get("TESTING") or os.name != "posix":
        (tdir / "data" / ".installed").unlink(missing_ok=True)
        if on_line:
            on_line("[✔] AmneziaWG uninstalled.\n")
        return {"ok": True, "message": "AmneziaWG uninstalled"}
    un_sh = _resolve_engine_dir(modules_root, "amneziawg") / "uninstall.sh"
    bash = shutil.which("bash")
    if un_sh.is_file() and bash:
        rc, out = _run_streamed([bash, str(un_sh)], env=dict(os.environ, BF_NONINTERACTIVE="1", BF_FROM_PANEL="1"), timeout=120.0, on_line=on_line)
        if rc != 0:
            return {"ok": False, "error": (out or "Uninstall failed").strip()[-200:], "output": out}
    (tdir / "data" / ".installed").unlink(missing_ok=True)
    return {"ok": True, "message": "AmneziaWG uninstalled"}


@cluster_api_bp.route("/api/cluster/amneziawg/status", methods=["GET"])
def cluster_amneziawg_status():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    return jsonify(collect_local_amneziawg_status(Path(current_app.config["BF_MODULES_ROOT"]), current_app.config))


@cluster_api_bp.route("/api/cluster/amneziawg/apply", methods=["POST"])
def cluster_amneziawg_apply():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    app_cfg = dict(current_app.config)
    if payload.get("async"):
        jid = _start_cluster_job(lambda cb: apply_local_amneziawg_config(payload, mroot, app_cfg, on_line=cb))
        return jsonify({"ok": True, "job_id": jid})
    res = apply_local_amneziawg_config(payload, mroot, app_cfg)
    return jsonify(res), (200 if res.get("ok") else 400)


@cluster_api_bp.route("/api/cluster/amneziawg/service", methods=["POST"])
def cluster_amneziawg_service():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    res = run_local_amneziawg_service(str((request.get_json(silent=True) or {}).get("action") or ""))
    return jsonify(res), (200 if res.get("ok") else 400)


@cluster_api_bp.route("/api/cluster/amneziawg/uninstall", methods=["POST"])
def cluster_amneziawg_uninstall():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    app_cfg = dict(current_app.config)
    if payload.get("async"):
        jid = _start_cluster_job(lambda cb: uninstall_local_amneziawg(mroot, app_cfg, on_line=cb))
        return jsonify({"ok": True, "job_id": jid})
    res = uninstall_local_amneziawg(mroot, app_cfg)
    return jsonify(res), (200 if res.get("ok") else 400)


# ---------------------------------------------------------------------------
# Cloudflare WARP Local Fleet Node Helpers & Cluster Endpoints
# ---------------------------------------------------------------------------


def _warp_mock_state_path(modules_root: Path) -> Path:
    return modules_root / "warp" / "data" / "fleet_state.json"


def collect_local_warp_status(
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    import json
    cfg = app_config or {}
    tdir = modules_root / "warp"
    if cfg.get("TESTING") or os.name != "posix":
        sp = _warp_mock_state_path(modules_root)
        installed = (tdir / "data" / ".installed").is_file() or sp.is_file()
        st: dict[str, Any] = {
            "running": False,
            "current_target": "3",
            "is_plus": False,
            "v4_vps": "127.0.0.1",
            "v6_vps": "N/A",
            "v4_warp": "",
            "v6_warp": "",
        }
        if sp.is_file():
            try:
                st.update(json.loads(sp.read_text(encoding="utf-8")))
            except Exception:
                pass
        return {
            "ok": True,
            "installed": bool(installed),
            "running": bool(st.get("running")) if installed else False,
            "current_target": str(st.get("current_target") or "3"),
            "is_plus": bool(st.get("is_plus")),
            "v4_vps": str(st.get("v4_vps") or "127.0.0.1"),
            "v6_vps": str(st.get("v6_vps") or "N/A"),
            "v4_status": ("plus" if st.get("is_plus") else "on") if (installed and st.get("running") and str(st.get("current_target")) in {"1", "3"}) else "off",
            "v4_warp": str(st.get("v4_warp") or ("104.28.0.1" if (installed and st.get("running")) else "")),
            "v6_status": ("plus" if st.get("is_plus") else "on") if (installed and st.get("running") and str(st.get("current_target")) in {"2", "3"}) else "off",
            "v6_warp": str(st.get("v6_warp") or ""),
        }

    try:
        from engines.warp.panel_plugin.routes import collect_warp_state
        tr = collect_warp_state()
    except Exception:
        tr = {"is_installed": False, "interface_up": False, "current_target": "3", "v4_vps": "N/A", "v6_vps": "N/A", "v4_status": "off", "v4_warp": "", "v6_status": "off", "v6_warp": ""}

    inst = bool(tr.get("is_installed"))
    running = bool(tr.get("v4_status") in {"on", "plus"} or tr.get("v6_status") in {"on", "plus"} or tr.get("interface_up"))
    return {
        "ok": True,
        "installed": inst,
        "running": running if inst else False,
        "current_target": str(tr.get("current_target") or "3"),
        "is_plus": bool(tr.get("v4_status") == "plus" or tr.get("v6_status") == "plus"),
        "v4_vps": str(tr.get("v4_vps") or "N/A"),
        "v6_vps": str(tr.get("v6_vps") or "N/A"),
        "v4_status": str(tr.get("v4_status") or "off"),
        "v4_warp": str(tr.get("v4_warp") or ""),
        "v6_status": str(tr.get("v6_status") or "off"),
        "v6_warp": str(tr.get("v6_warp") or ""),
    }


def apply_local_warp_config(
    payload: dict[str, Any],
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
    on_line: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    import json
    target = str(payload.get("target") or "3").strip()
    if target not in {"1", "2", "3"}:
        return {"ok": False, "error": "Routing mode must be 1 (IPv4), 2 (IPv6), or 3 (Both)."}
    license_key = str(payload.get("license") or "").strip()
    cfg = app_config or {}
    tdir = modules_root / "warp"

    if cfg.get("TESTING") or os.name != "posix":
        (tdir / "data").mkdir(parents=True, exist_ok=True)
        (tdir / "data" / ".installed").write_text("", encoding="utf-8")
        cur = collect_local_warp_status(modules_root, app_config)
        st = {
            "running": True,
            "current_target": target,
            "is_plus": bool(license_key) or bool(cur.get("is_plus")),
            "v4_vps": cur.get("v4_vps") or "127.0.0.1",
            "v6_vps": cur.get("v6_vps") or "N/A",
            "v4_warp": "104.28.0.1" if target in {"1", "3"} else "",
            "v6_warp": "2a09:bac5::1" if target in {"2", "3"} else "",
        }
        _warp_mock_state_path(modules_root).write_text(json.dumps(st), encoding="utf-8")
        if on_line:
            on_line(f"[*] Installing Cloudflare WARP (mode={target})...\n[✔] WARP tunnel is UP and routing traffic!\n")
        return {"ok": True, "message": "Cloudflare WARP configured", "status": collect_local_warp_status(modules_root, app_config)}

    warp_dir = _resolve_engine_dir(modules_root, "warp")
    act_sh = warp_dir / "core" / "actions.sh"
    bash = shutil.which("bash")
    if not act_sh.is_file() or not bash:
        return {"ok": False, "error": "WARP action script or bash unavailable."}
    env = dict(os.environ, BF_NONINTERACTIVE="1", BF_FROM_PANEL="1")
    try:
        cmd = [bash, str(act_sh), "install", target, license_key or "free"]
        rc, out = _run_streamed(cmd, env=env, timeout=180.0, on_line=on_line)
        if rc != 0:
            lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
            return {"ok": False, "error": lines[-1][:220] if lines else f"WARP install failed (exit {rc})", "output": out}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    (tdir / "data").mkdir(parents=True, exist_ok=True)
    (tdir / "data" / ".installed").write_text("", encoding="utf-8")
    return {"ok": True, "message": "Cloudflare WARP applied", "status": collect_local_warp_status(modules_root, app_config)}


def run_local_warp_service(
    action: str,
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    import json
    act = (action or "").strip().lower()
    if act not in {"start", "stop", "toggle"}:
        return {"ok": False, "error": "Invalid WARP action."}
    cfg = app_config or {}
    if cfg.get("TESTING") or os.name != "posix":
        cur = collect_local_warp_status(modules_root, app_config)
        nxt = (not cur["running"]) if act == "toggle" else (act == "start")
        sp = _warp_mock_state_path(modules_root)
        sp.parent.mkdir(parents=True, exist_ok=True)
        st = {
            "running": nxt,
            "current_target": cur["current_target"],
            "is_plus": cur["is_plus"],
            "v4_vps": cur["v4_vps"],
            "v6_vps": cur["v6_vps"],
            "v4_warp": "104.28.0.1" if (nxt and cur["current_target"] in {"1", "3"}) else "",
            "v6_warp": "2a09:bac5::1" if (nxt and cur["current_target"] in {"2", "3"}) else "",
        }
        sp.write_text(json.dumps(st), encoding="utf-8")
        return {"ok": True, "running": nxt, "message": f"WARP {'started' if nxt else 'stopped'}"}

    cur = collect_local_warp_status(modules_root, app_config)
    if act == "start" and cur["running"]:
        return {"ok": True, "running": True, "message": "WARP already active"}
    if act == "stop" and not cur["running"]:
        return {"ok": True, "running": False, "message": "WARP already stopped"}
    act_sh = _resolve_engine_dir(modules_root, "warp") / "core" / "actions.sh"
    bash = shutil.which("bash")
    if not act_sh.is_file() or not bash:
        return {"ok": False, "error": "WARP action script unavailable."}
    r = subprocess.run([bash, str(act_sh), "toggle"], capture_output=True, text=True, env=dict(os.environ, BF_NONINTERACTIVE="1", BF_FROM_PANEL="1"), timeout=60, check=False)
    if r.returncode != 0:
        return {"ok": False, "error": (r.stderr or r.stdout or "WARP toggle failed").strip()[-200:]}
    after = collect_local_warp_status(modules_root, app_config)
    return {"ok": True, "running": after["running"], "message": f"WARP {'started' if after['running'] else 'stopped'}"}


def uninstall_local_warp(
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
    on_line: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    cfg = app_config or {}
    tdir = modules_root / "warp"
    if cfg.get("TESTING") or os.name != "posix":
        (tdir / "data" / ".installed").unlink(missing_ok=True)
        _warp_mock_state_path(modules_root).unlink(missing_ok=True)
        if on_line:
            on_line("[✔] Cloudflare WARP uninstalled.\n")
        return {"ok": True, "message": "Cloudflare WARP uninstalled"}
    act_sh = _resolve_engine_dir(modules_root, "warp") / "core" / "actions.sh"
    bash = shutil.which("bash")
    if act_sh.is_file() and bash:
        rc, out = _run_streamed([bash, str(act_sh), "uninstall"], env=dict(os.environ, BF_NONINTERACTIVE="1", BF_FROM_PANEL="1"), timeout=120.0, on_line=on_line)
        if rc != 0:
            return {"ok": False, "error": (out or "WARP uninstall failed").strip()[-200:], "output": out}
    (tdir / "data" / ".installed").unlink(missing_ok=True)
    return {"ok": True, "message": "Cloudflare WARP uninstalled"}


@cluster_api_bp.route("/api/cluster/warp/status", methods=["GET"])
def cluster_warp_status():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    return jsonify(collect_local_warp_status(Path(current_app.config["BF_MODULES_ROOT"]), current_app.config))


@cluster_api_bp.route("/api/cluster/warp/apply", methods=["POST"])
def cluster_warp_apply():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    app_cfg = dict(current_app.config)
    if payload.get("async"):
        jid = _start_cluster_job(lambda cb: apply_local_warp_config(payload, mroot, app_cfg, on_line=cb))
        return jsonify({"ok": True, "job_id": jid})
    res = apply_local_warp_config(payload, mroot, app_cfg)
    return jsonify(res), (200 if res.get("ok") else 400)


@cluster_api_bp.route("/api/cluster/warp/service", methods=["POST"])
def cluster_warp_service():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    res = run_local_warp_service(str((request.get_json(silent=True) or {}).get("action") or ""), Path(current_app.config["BF_MODULES_ROOT"]), current_app.config)
    return jsonify(res), (200 if res.get("ok") else 400)


@cluster_api_bp.route("/api/cluster/warp/uninstall", methods=["POST"])
def cluster_warp_uninstall():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    app_cfg = dict(current_app.config)
    if payload.get("async"):
        jid = _start_cluster_job(lambda cb: uninstall_local_warp(mroot, app_cfg, on_line=cb))
        return jsonify({"ok": True, "job_id": jid})
    res = uninstall_local_warp(mroot, app_cfg)
    return jsonify(res), (200 if res.get("ok") else 400)


# ---------------------------------------------------------------------------
# Unified Multi-Server Users Sync Endpoints (Sub-Server Peer Management)
# ---------------------------------------------------------------------------

_REMOTE_USER_PROTOS = ("openvpn", "wireguard", "amneziawg")


def _cluster_adapter():
    return current_app.extensions["bluefalcon"]["unified_adapter"]


@cluster_api_bp.route("/api/cluster/users/provision", methods=["POST"])
def cluster_users_provision():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    proto = str(payload.get("protocol") or "").strip().lower()
    if proto not in _REMOTE_USER_PROTOS:
        return jsonify({"ok": False, "error": f"Unsupported protocol '{proto}'."}), 400
    username = str(payload.get("username") or "").strip()
    if not username:
        return jsonify({"ok": False, "error": "Username is required."}), 400
    password = str(payload.get("password") or "")
    paused = bool(payload.get("paused", False))
    try:
        max_devices = max(0, min(50, int(payload.get("max_devices") or 0)))
    except (TypeError, ValueError):
        max_devices = 0

    adapter = _cluster_adapter()
    if not adapter.is_protocol_installed(proto):
        return jsonify({"ok": False, "error": f"{proto} is not installed on this server."}), 400

    ok, sys_name, err = adapter.provision_peer(
        proto,
        username,
        vpn_password=password,
        paused=paused,
    )
    if not ok:
        return jsonify({"ok": False, "error": err or f"Failed to provision {proto}."}), 400
    if proto == "openvpn" and max_devices > 0:
        adapter.update_openvpn_max_devices(sys_name, max_devices)
    conf_text = ""
    cf = adapter.get_config_file(proto, sys_name)
    if cf and cf.is_file():
        try:
            conf_text = cf.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            conf_text = ""
    return jsonify({"ok": True, "protocol": proto, "system_name": sys_name, "config_text": conf_text})


@cluster_api_bp.route("/api/cluster/users/update", methods=["POST"])
def cluster_users_update():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    proto = str(payload.get("protocol") or "").strip().lower()
    sname = str(payload.get("system_name") or "").strip()
    if proto not in _REMOTE_USER_PROTOS or not sname:
        return jsonify({"ok": False, "error": "protocol and system_name are required."}), 400
    adapter = _cluster_adapter()
    if not adapter.is_protocol_installed(proto):
        return jsonify({"ok": False, "error": f"{proto} is not installed on this server."}), 400

    cur_sname = sname
    new_user = str(payload.get("new_username") or "").strip()
    if new_user and proto == "openvpn" and new_user.lower() != cur_sname.lower():
        renamed = adapter.rename_openvpn_client(cur_sname, new_user)
        if renamed:
            cur_sname = renamed

    if payload.get("password") and proto == "openvpn":
        adapter.update_openvpn_password(cur_sname, str(payload["password"]))

    if "max_devices" in payload and payload["max_devices"] is not None and proto == "openvpn":
        try:
            adapter.update_openvpn_max_devices(cur_sname, max(0, min(50, int(payload["max_devices"]))))
        except (TypeError, ValueError):
            pass

    if "paused" in payload and payload["paused"] is not None:
        adapter.set_peer_paused(proto, cur_sname, paused=bool(payload["paused"]))

    return jsonify({"ok": True, "protocol": proto, "system_name": cur_sname})


@cluster_api_bp.route("/api/cluster/users/delete", methods=["POST"])
def cluster_users_delete():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    proto = str(payload.get("protocol") or "").strip().lower()
    sname = str(payload.get("system_name") or "").strip()
    if proto not in _REMOTE_USER_PROTOS or not sname:
        return jsonify({"ok": False, "error": "protocol and system_name are required."}), 400
    adapter = _cluster_adapter()
    archived = adapter.delete_peer(proto, sname) if adapter.is_protocol_installed(proto) else 0
    return jsonify({"ok": True, "archived_bytes": int(archived or 0)})


@cluster_api_bp.route("/api/cluster/users/reset-traffic", methods=["POST"])
def cluster_users_reset_traffic():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    proto = str(payload.get("protocol") or "").strip().lower()
    sname = str(payload.get("system_name") or "").strip()
    if proto not in _REMOTE_USER_PROTOS or not sname:
        return jsonify({"ok": False, "error": "protocol and system_name are required."}), 400
    adapter = _cluster_adapter()
    if adapter.is_protocol_installed(proto):
        adapter.reset_peer_traffic(proto, sname)
    return jsonify({"ok": True})


@cluster_api_bp.route("/api/cluster/users/config", methods=["GET"])
def cluster_users_config():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    proto = str(request.args.get("protocol") or "").strip().lower()
    sname = str(request.args.get("system_name") or "").strip()
    if proto not in _REMOTE_USER_PROTOS or not sname:
        return jsonify({"ok": False, "error": "protocol and system_name are required."}), 400
    adapter = _cluster_adapter()
    cf = adapter.get_config_file(proto, sname) if adapter.is_protocol_installed(proto) else None
    conf_text = ""
    if cf and cf.is_file():
        try:
            conf_text = cf.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            conf_text = ""
    return jsonify(
        {
            "ok": True,
            "conf_exists": bool(cf and cf.is_file()),
            "config_text": conf_text,
            "ext": ".ovpn" if proto == "openvpn" else ".conf",
        }
    )


@cluster_api_bp.route("/api/cluster/users/traffic", methods=["GET"])
def cluster_users_traffic():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    adapter = _cluster_adapter()
    installed = [p for p in _REMOTE_USER_PROTOS if adapter.is_protocol_installed(p)]
    traffic: dict[str, Any] = {}
    for proto in installed:
        traffic[proto] = adapter.get_protocol_traffic(proto)

    # Also collect live source IPs per (protocol, system_name) for global device-limit checks
    active_ips: dict[str, dict[str, list[str]]] = {}
    ovpn_log = Path(adapter.app_config.get("BF_OVPN_STATUS_LOG") or "/var/log/openvpn/status.log")
    if "openvpn" in installed and ovpn_log.is_file():
        ov_map: dict[str, set[str]] = {}
        try:
            for line in ovpn_log.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line.startswith("CLIENT_LIST,"):
                    continue
                parts = line.split(",")
                if len(parts) >= 3:
                    cn = parts[1].strip().lower()
                    rip = parts[2].strip().rsplit(":", 1)[0].strip("[]")
                    if cn and rip:
                        ov_map.setdefault(cn, set()).add(rip)
        except Exception:
            pass
        if ov_map:
            active_ips["openvpn"] = {k: sorted(v) for k, v in ov_map.items()}

    for wg_proto in ("wireguard", "amneziawg"):
        if wg_proto not in installed:
            continue
        wm: dict[str, set[str]] = {}
        for sname, td in (traffic.get(wg_proto) or {}).items():
            if td.get("online") and td.get("endpoint"):
                ep = str(td["endpoint"]).strip().rsplit(":", 1)[0].strip("[]")
                if ep:
                    wm.setdefault(str(sname).lower(), set()).add(ep)
        if wm:
            active_ips[wg_proto] = {k: sorted(v) for k, v in wm.items()}

    return jsonify({"ok": True, "installed_protocols": installed, "traffic": traffic, "active_ips": active_ips})


# ---------------------------------------------------------------------------
# Essentials Local Helpers & Cluster Endpoints (Multi-Server Essentials)
# ---------------------------------------------------------------------------


def _load_essentials_helpers():
    import importlib.util

    ess_routes = Path(__file__).resolve().parents[2] / "engines" / "essentials" / "panel_plugin" / "routes.py"
    spec = importlib.util.spec_from_file_location("_bf_ess_routes_helper", str(ess_routes))
    if not spec or not spec.loader:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ess_auth_keys_file(modules_root: Path, app_config: dict[str, Any] | None = None) -> tuple[str, Path]:
    cfg = app_config or {}
    override = cfg.get("BF_ESS_AUTH_KEYS_FILE")
    data_dir = Path(cfg.get("BF_ESS_DATA_DIR") or (modules_root / "essentials" / "data"))
    ssh_user_file = data_dir / "ssh_user"
    uname = "root"
    if ssh_user_file.is_file():
        try:
            v = ssh_user_file.read_text(encoding="utf-8").strip()
            if v and re.match(r"^[a-z_][a-z0-9_-]{0,31}$", v):
                uname = v
        except OSError:
            pass
    if override:
        return uname, Path(override)
    if cfg.get("TESTING") or os.name != "posix":
        data_dir.mkdir(parents=True, exist_ok=True)
        return uname, data_dir / "authorized_keys.mock"
    return uname, (Path("/root/.ssh/authorized_keys") if uname == "root" else Path(f"/home/{uname}/.ssh/authorized_keys"))


def _ess_mock_state_path(modules_root: Path) -> Path:
    d = modules_root / "essentials" / "data"
    d.mkdir(parents=True, exist_ok=True)
    return d / "ess_mock_state.json"


def _read_ess_mock_state(modules_root: Path) -> dict[str, Any]:
    p = _ess_mock_state_path(modules_root)
    if p.is_file():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {"installed_pkgs": ["curl", "git"], "bbr": "disabled", "fail2ban": "not_installed", "ufw": "inactive", "swap_gb": 0, "ssh_port": "22", "ssh_pw_auth": "yes", "ssh_pk_auth": "yes"}


def _write_ess_mock_state(modules_root: Path, state: dict[str, Any]) -> None:
    _ess_mock_state_path(modules_root).write_text(json.dumps(state), encoding="utf-8")


def collect_local_essentials_status(
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cfg = app_config or {}
    em = _load_essentials_helpers()
    uname, kf = _ess_auth_keys_file(modules_root, cfg)
    keys = em._list_ssh_keys(kf) if em else []

    if cfg.get("TESTING") or os.name != "posix":
        ms = _read_ess_mock_state(modules_root)
        inst_set = set(ms.get("installed_pkgs") or [])
        pkgs = [
            {"id": p["id"], "name": p["name"], "category": p["category"], "desc": p["desc"], "installed": p["id"] in inst_set}
            for p in (em.PACKAGE_CATALOG if em else [])
        ]
        pkgs.append({"id": "docker", "name": "Docker + Compose", "category": "Containers", "desc": "Runs isolated apps and services inside lightweight Linux containers.", "installed": "docker" in inst_set})
        sw_gb = int(ms.get("swap_gb") or 0)
        return {
            "ok": True,
            "packages": pkgs,
            "ssh": {"port": str(ms.get("ssh_port") or "22"), "passwordauthentication": str(ms.get("ssh_pw_auth") or "yes"), "pubkeyauthentication": str(ms.get("ssh_pk_auth") or "yes")},
            "ssh_username": uname,
            "ssh_keys": keys,
            "hardening": {
                "bbr": str(ms.get("bbr") or "disabled"),
                "fail2ban": str(ms.get("fail2ban") or "not_installed"),
                "f2b_banned": 0,
                "f2b_maxretry": "5",
                "f2b_bantime": "1h",
                "ufw": str(ms.get("ufw") or "inactive"),
                "ufw_rules": [],
                "swap": f"{sw_gb:.1f} GB" if sw_gb > 0 else "None",
                "swap_active": sw_gb > 0,
                "swap_gb": sw_gb,
                "timezone": str(ms.get("timezone") or "UTC"),
            },
        }

    if not em:
        return {"ok": False, "error": "Essentials helpers unavailable."}
    return {
        "ok": True,
        "packages": em._collect_packages(),
        "ssh": em._collect_ssh_state(),
        "ssh_username": uname,
        "ssh_keys": keys,
        "hardening": em._collect_hardening_state(),
    }


def run_local_essentials_action(
    payload: dict[str, Any],
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
    on_line: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    cfg = app_config or {}
    action = str(payload.get("action") or "").strip().lower()
    if not action:
        return {"ok": False, "error": "Action is required."}
    em = _load_essentials_helpers()

    if cfg.get("TESTING") or os.name != "posix":
        ms = _read_ess_mock_state(modules_root)
        inst = set(ms.get("installed_pkgs") or [])
        if action == "install_selected":
            raw_pkgs = payload.get("packages") or []
            for p in raw_pkgs:
                ps = str(p).strip().lower()
                if ps not in {"sys_update", "sys_upgrade", "sys_clean"}:
                    inst.add(ps)
            ms["installed_pkgs"] = sorted(inst)
        elif action == "install_packages":
            for p in (em.ESSENTIAL_PACKAGES if em else []):
                inst.add(p)
            ms["installed_pkgs"] = sorted(inst)
        elif action == "enable_bbr":
            ms["bbr"] = "enabled"
        elif action == "disable_bbr":
            ms["bbr"] = "disabled"
        elif action in {"install_fail2ban", "config_fail2ban"}:
            ms["fail2ban"] = "active"
        elif action == "toggle_fail2ban":
            ms["fail2ban"] = "inactive" if str(payload.get("mode") or "") == "stop" else "active"
        elif action == "uninstall_fail2ban":
            ms["fail2ban"] = "not_installed"
        elif action in {"enable_ufw", "reload_ufw", "ufw_allow", "ufw_delete"}:
            ms["ufw"] = "active"
        elif action == "disable_ufw":
            ms["ufw"] = "inactive"
        elif action == "create_swap":
            ms["swap_gb"] = max(1, min(8, int(payload.get("size") or 2)))
        elif action == "remove_swap":
            ms["swap_gb"] = 0
        elif action in {"ssh_set_access", "ssh_set_port"}:
            ms["ssh_port"] = str(payload.get("ssh_port") or "22")
        elif action == "ssh_toggle":
            k = str(payload.get("key") or "")
            v = str(payload.get("value") or "yes").lower()
            if k == "PasswordAuthentication":
                ms["ssh_pw_auth"] = v
            elif k == "PubkeyAuthentication":
                ms["ssh_pk_auth"] = v
        elif action == "set_timezone":
            tz = str(payload.get("timezone") or "UTC").strip()
            if not tz or ".." in tz or not re.match(r"^[A-Za-z0-9_+./-]{1,64}$", tz):
                return {"ok": False, "error": "Invalid timezone."}
            ms["timezone"] = tz
        elif action == "reboot_server":
            pass
        elif action != "update_system":
            return {"ok": False, "error": f"Unknown action: {action}"}
        _write_ess_mock_state(modules_root, ms)
        return {"ok": True, "message": f"Completed {action}"}

    actions_sh = _resolve_engine_dir(modules_root, "essentials") / "core" / "actions.sh"
    bash = shutil.which("bash")
    if not actions_sh.is_file() or not bash:
        return {"ok": False, "error": "Essentials actions script unavailable."}

    cmd: list[str] | None = None
    simple_actions = {"update_system", "install_packages", "enable_bbr", "disable_bbr", "uninstall_fail2ban", "enable_ufw", "disable_ufw", "reload_ufw", "remove_swap", "reboot_server"}
    if action in simple_actions:
        cmd = [bash, str(actions_sh), action]
    elif action == "install_selected":
        allowed = em.ALLOWED_SELECT_IDS if em else set()
        raw_pkgs = payload.get("packages") or []
        clean_pkgs = [str(p).strip().lower() for p in raw_pkgs if str(p).strip().lower() in allowed]
        if not clean_pkgs:
            return {"ok": False, "error": "No valid packages selected."}
        cmd = [bash, str(actions_sh), "install_selected", *clean_pkgs]
    elif action in {"install_fail2ban", "config_fail2ban"}:
        mr = str(payload.get("maxretry") or "5").strip()
        bt = str(payload.get("bantime") or "1h").strip()
        cmd = [bash, str(actions_sh), action, mr, bt]
    elif action == "toggle_fail2ban":
        mode = str(payload.get("mode") or "restart").strip().lower()
        if mode not in {"start", "stop", "restart"}:
            return {"ok": False, "error": "Invalid Fail2Ban mode."}
        cmd = [bash, str(actions_sh), "toggle_fail2ban", mode]
    elif action == "ufw_allow":
        port_raw = str(payload.get("port") or "").strip()
        proto = str(payload.get("proto") or "tcp").strip().lower()
        if not port_raw.isdigit() or proto not in {"tcp", "udp", "any"}:
            return {"ok": False, "error": "Invalid UFW rule."}
        cmd = [bash, str(actions_sh), "ufw_allow", port_raw, proto]
    elif action == "ufw_delete":
        rnum = str(payload.get("rule_num") or "").strip()
        if not rnum.isdigit():
            return {"ok": False, "error": "Invalid UFW rule number."}
        cmd = [bash, str(actions_sh), "ufw_delete", rnum]
    elif action == "create_swap":
        sz = str(payload.get("size") or "2").strip()
        if sz not in {"1", "2", "3", "4", "5", "6", "7", "8"}:
            return {"ok": False, "error": "Swap size must be 1–8 GB."}
        cmd = [bash, str(actions_sh), "create_swap", sz]
    elif action == "set_timezone":
        tz = str(payload.get("timezone") or "").strip()
        if not tz or ".." in tz or not re.match(r"^[A-Za-z0-9_+./-]{1,64}$", tz):
            return {"ok": False, "error": "Invalid timezone."}
        cmd = [bash, str(actions_sh), "set_timezone", tz]
    elif action == "ssh_set_access":
        p_raw = str(payload.get("ssh_port") or "22").strip()
        u_raw = str(payload.get("ssh_username") or "root").strip()
        if not p_raw.isdigit() or not (1 <= int(p_raw) <= 65535) or not re.match(r"^[a-z_][a-z0-9_-]{0,31}$", u_raw):
            return {"ok": False, "error": "Invalid SSH port or username."}
        cmd = [bash, str(actions_sh), "ssh_set_access", p_raw, u_raw]
    elif action == "ssh_set_port":
        p_raw = str(payload.get("ssh_port") or "22").strip()
        if not p_raw.isdigit() or not (1 <= int(p_raw) <= 65535):
            return {"ok": False, "error": "Invalid SSH port."}
        cmd = [bash, str(actions_sh), "ssh_set_port", p_raw]
    elif action == "ssh_toggle":
        k = str(payload.get("key") or "").strip()
        v = str(payload.get("value") or "").strip().lower()
        if k not in {"PasswordAuthentication", "PubkeyAuthentication"} or v not in {"yes", "no"}:
            return {"ok": False, "error": "Invalid SSH toggle."}
        cmd = [bash, str(actions_sh), "ssh_toggle", k, v]
    else:
        return {"ok": False, "error": f"Unknown action: {action}"}

    rc, out = _run_streamed(cmd, env=dict(os.environ, BF_NONINTERACTIVE="1", BF_FROM_PANEL="1"), timeout=300.0, on_line=on_line)
    if rc != 0:
        tail = (out or "Action failed").strip().splitlines()
        return {"ok": False, "error": (tail[-1][:200] if tail else "Action failed"), "output": out}
    return {"ok": True, "message": f"Completed {action}"}


def run_local_essentials_ssh_key(
    payload: dict[str, Any],
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    em = _load_essentials_helpers()
    if not em:
        return {"ok": False, "error": "Essentials helpers unavailable."}
    cfg = app_config or {}
    _, kf = _ess_auth_keys_file(modules_root, cfg)
    op = str(payload.get("op") or "add").strip().lower()
    if op == "add":
        raw_key = str(payload.get("key") or "").strip()
        ok, msg = em._add_ssh_key(kf, raw_key)
        if not ok and "already authorized" in msg.lower():
            return {"ok": True, "message": "Already present", "keys": em._list_ssh_keys(kf)}
        return {"ok": ok, "message": msg if ok else None, "error": None if ok else msg, "keys": em._list_ssh_keys(kf)}
    if op == "delete":
        raw_key = str(payload.get("raw") or payload.get("key") or "").strip()
        idx = int(payload.get("index") or 0)
        keys = em._list_ssh_keys(kf)
        if raw_key and idx <= 0:
            match = next((k for k in keys if k["raw"].strip() == raw_key), None)
            if not match:
                return {"ok": True, "message": "Key not present", "keys": keys}
            idx = int(match["index"])
        ssh_st = collect_local_essentials_status(modules_root, cfg).get("ssh") or {}
        ok, msg, _ = em._delete_ssh_key(kf, idx, ssh_st)
        return {"ok": ok, "message": msg if ok else None, "error": None if ok else msg, "keys": em._list_ssh_keys(kf)}
    return {"ok": False, "error": "Invalid SSH key op."}


def run_local_essentials_ssh_password(
    payload: dict[str, Any],
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cfg = app_config or {}
    username = str(payload.get("username") or "root").strip()
    password = str(payload.get("password") or "")
    confirm = str(payload.get("confirm_password") or "")
    if not re.match(r"^[a-z_][a-z0-9_-]{0,31}$", username):
        return {"ok": False, "error": "Invalid Linux username."}
    if not password or "\n" in password or "\r" in password:
        return {"ok": False, "error": "Invalid password."}
    if confirm and password != confirm:
        return {"ok": False, "error": "Passwords do not match."}
    if cfg.get("TESTING") or os.name != "posix":
        return {"ok": True, "message": f"SSH password updated for '{username}'."}
    if not shutil.which("chpasswd"):
        return {"ok": False, "error": "chpasswd unavailable."}
    r = subprocess.run(["chpasswd"], input=f"{username}:{password}\n", text=True, capture_output=True, timeout=10, check=False)
    if r.returncode != 0:
        return {"ok": False, "error": (r.stderr or r.stdout or "Failed to update SSH password.").strip()[:180]}
    return {"ok": True, "message": f"SSH password updated for '{username}'."}


@cluster_api_bp.route("/api/cluster/essentials/status", methods=["GET"])
def cluster_essentials_status():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    return jsonify(collect_local_essentials_status(Path(current_app.config["BF_MODULES_ROOT"]), current_app.config))


@cluster_api_bp.route("/api/cluster/essentials/action", methods=["POST"])
def cluster_essentials_action():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    mroot = Path(current_app.config["BF_MODULES_ROOT"])
    app_cfg = dict(current_app.config)
    if payload.get("async"):
        jid = _start_cluster_job(lambda cb: run_local_essentials_action(payload, mroot, app_cfg, on_line=cb))
        return jsonify({"ok": True, "job_id": jid})
    res = run_local_essentials_action(payload, mroot, app_cfg)
    return jsonify(res), (200 if res.get("ok") else 400)


@cluster_api_bp.route("/api/cluster/essentials/ssh-key", methods=["POST"])
def cluster_essentials_ssh_key():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    res = run_local_essentials_ssh_key(request.get_json(silent=True) or {}, Path(current_app.config["BF_MODULES_ROOT"]), current_app.config)
    return jsonify(res), (200 if res.get("ok") else 400)


@cluster_api_bp.route("/api/cluster/essentials/ssh-password", methods=["POST"])
def cluster_essentials_ssh_password():
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    res = run_local_essentials_ssh_password(request.get_json(silent=True) or {}, Path(current_app.config["BF_MODULES_ROOT"]), current_app.config)
    return jsonify(res), (200 if res.get("ok") else 400)


@cluster_api_bp.route("/api/cluster/update", methods=["POST"])
def cluster_bui_update():
    """Streamed self-update endpoint for Sub-Servers (detaches systemd restart cleanly after job completes)."""
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    payload = request.get_json(silent=True) or {}
    app_cfg = dict(current_app.config)
    want_async = bool(payload.get("async", True))
    if want_async:
        jid = _start_cluster_job(
            lambda cb: run_local_bui_update(on_line=cb, schedule_restart=True, app_config=app_cfg)
        )
        return jsonify({"ok": True, "job_id": jid})
    res = run_local_bui_update(schedule_restart=True, app_config=app_cfg)
    return jsonify(res), (200 if res.get("ok") else 400)


@cluster_api_bp.route("/api/cluster/sysinfo/history", methods=["GET"])
def cluster_sysinfo_history():
    """Return full Dashboard telemetry history for this Sub-Server (used when selected alone on Main)."""
    if not _cluster_or_admin_allowed():
        return jsonify({"ok": False, "error": "Cluster authentication required."}), 401
    rng = (request.args.get("range") or "1m").strip().lower()
    recorder = current_app.extensions["bluefalcon"].get("metrics")
    if recorder is None:
        return jsonify({"ok": True, "range": rng, "current": collect_sysinfo(), "points": []})
    return jsonify(recorder.query_history(range_key=rng))
