"""Authentication and first-run setup routes."""

from __future__ import annotations

from functools import wraps
from pathlib import Path
from typing import Any, Callable

from flask import (
    Blueprint,
    current_app,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from ..db import (
    create_or_update_admin,
    get_raw_setting,
    get_settings,
    has_any_user,
    set_setting,
    verify_user,
)
from ..security import (
    check_login_lockout,
    clear_login_failures,
    get_client_ip,
    log_audit,
    record_login_failure,
    verify_totp,
)
from ..telegram_bot import notify_security_event

auth_bp = Blueprint("auth", __name__)


def login_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if getattr(g, "cluster_authed", False):
            return fn(*args, **kwargs)
        db_path = Path(current_app.config["BF_DB_PATH"])
        if not has_any_user(db_path):
            if get_raw_setting(db_path, "subserver_mode", "0") == "1":
                if request.path.startswith("/api/") or "/api/" in request.path:
                    return jsonify({"ok": False, "error": "Managed by Main Server."}), 403
                return "BlueFalcon UI Sub-Server — Managed by Main Server.\n", 403
            if request.path.startswith("/api/") or "/api/" in request.path:
                return jsonify({"error": "Panel setup required"}), 401
            return redirect(url_for("auth.setup"))
        if not session.get("logged_in"):
            if request.path.startswith("/api/") or "/api/" in request.path:
                return jsonify({"error": "Authentication required"}), 401
            return redirect(url_for("auth.login"))
        return fn(*args, **kwargs)

    return wrapper


@auth_bp.route("/")
def index():
    db_path = Path(current_app.config["BF_DB_PATH"])
    if not has_any_user(db_path):
        return redirect(url_for("auth.setup"))
    if session.get("logged_in"):
        return redirect(url_for("core.dashboard"))
    return redirect(url_for("auth.login"))


@auth_bp.route("/setup", methods=["GET", "POST"])
def setup():
    db_path = Path(current_app.config["BF_DB_PATH"])
    if get_raw_setting(db_path, "subserver_mode", "0") == "1" and not getattr(g, "cluster_authed", False):
        return "BlueFalcon UI Sub-Server — Managed by Main Server.\n", 403
    if has_any_user(db_path):
        return redirect(url_for("auth.login"))

    error = None
    settings = get_settings(db_path)
    wants_json = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json
    if request.method == "POST":
        data = request.get_json(silent=True) if request.is_json else request.form
        server_name = (data.get("server_name") or "").strip()
        username = (data.get("username") or "").strip()
        password = data.get("password") or ""
        confirm = data.get("confirm_password") or ""
        if not username:
            error = "Username cannot be empty."
        elif not password:
            error = "Password cannot be empty."
        elif password != confirm:
            error = "Passwords do not match."
        else:
            if server_name and len(server_name) <= 64:
                set_setting(db_path, "server_name", server_name)
            create_or_update_admin(db_path, username, password)
            session["logged_in"] = True
            session["username"] = username
            log_audit(
                db_path,
                "setup_complete",
                f"Initial admin account '{username}' created",
                actor=username,
                ip=get_client_ip(),
                level="success",
            )
            if wants_json:
                return jsonify({"ok": True, "redirect": url_for("core.dashboard")})
            return redirect(url_for("core.dashboard"))
        if wants_json:
            return jsonify({"ok": False, "error": error}), 400

    return render_template("setup.html", error=error, default_server_name=settings.get("server_name", "BlueFalcon VPS"))


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    db_path = Path(current_app.config["BF_DB_PATH"])
    if not has_any_user(db_path):
        return redirect(url_for("auth.setup"))

    if session.get("logged_in"):
        return redirect(url_for("core.dashboard"))

    error = None
    totp_required = False
    submitted_user = ""
    wants_json = request.headers.get("X-Requested-With") == "XMLHttpRequest" or request.is_json
    if request.method == "POST":
        client_ip = get_client_ip()
        locked, rem_sec = check_login_lockout(db_path, client_ip)
        if locked:
            mins = max(1, (rem_sec + 59) // 60)
            error = f"Too many failed login attempts. Try again in {mins} minute(s)."
            if wants_json:
                return jsonify({"ok": False, "error": error, "locked": True, "retry_after": rem_sec}), 429
            return render_template("login.html", error=error), 429

        data = request.get_json(silent=True) if request.is_json else request.form
        username = (data.get("username") or "").strip()
        password = data.get("password") or ""
        totp_code_input = (data.get("totp_code") or "").strip()
        submitted_user = username

        if verify_user(db_path, username, password):
            totp_enabled = get_raw_setting(db_path, "totp_enabled", "0") == "1"
            totp_secret = get_raw_setting(db_path, "totp_secret", "").strip()
            if totp_enabled and totp_secret:
                if not totp_code_input:
                    totp_required = True
                    msg = "Enter the 6-digit code from your authenticator app."
                    if wants_json:
                        return jsonify({"ok": False, "totp_required": True, "message": msg}), 200
                    return render_template(
                        "login.html",
                        error=None,
                        totp_required=True,
                        submitted_user=submitted_user,
                    )
                if not verify_totp(totp_secret, totp_code_input):
                    just_locked, count, lock_rem = record_login_failure(db_path, client_ip)
                    if just_locked:
                        log_audit(
                            db_path,
                            "login_blocked",
                            f"Blocked IP {client_ip} for 15 min after {count} failed logins (2FA)",
                            actor=username,
                            ip=client_ip,
                            level="warn",
                        )
                        notify_security_event(
                            db_path,
                            "IP Blocked (Failed 2FA)",
                            f"<b>IP:</b> <code>{client_ip}</code>\n<b>User:</b> {username or '?'}\nBlocked for 15 minutes after {count} failed attempts.",
                        )
                        error = "Too many failed login attempts. This IP is blocked for 15 minutes."
                        if wants_json:
                            return jsonify({"ok": False, "error": error, "locked": True, "retry_after": lock_rem}), 429
                        return render_template("login.html", error=error), 429
                    log_audit(
                        db_path,
                        "login_failed",
                        f"Invalid 2FA code for '{username}' (attempt {count}/5)",
                        actor=username,
                        ip=client_ip,
                        level="warn",
                    )
                    error = "Invalid 6-digit authenticator code."
                    totp_required = True
                    if wants_json:
                        return jsonify({"ok": False, "totp_required": True, "error": error}), 401
                    return render_template(
                        "login.html",
                        error=error,
                        totp_required=True,
                        submitted_user=submitted_user,
                    ), 401

            clear_login_failures(db_path, client_ip)
            session["logged_in"] = True
            session["username"] = username
            log_audit(
                db_path,
                "login_success",
                f"Signed in as '{username}'",
                actor=username,
                ip=client_ip,
                level="success",
            )
            if wants_json:
                return jsonify({"ok": True, "redirect": url_for("core.dashboard")})
            return redirect(url_for("core.dashboard"))

        just_locked, count, lock_rem = record_login_failure(db_path, client_ip)
        if just_locked:
            log_audit(
                db_path,
                "login_blocked",
                f"Blocked IP {client_ip} for 15 min after {count} failed logins (user: '{username or '?'}')",
                actor=username,
                ip=client_ip,
                level="warn",
            )
            notify_security_event(
                db_path,
                "IP Blocked (Brute-Force)",
                f"<b>IP:</b> <code>{client_ip}</code>\n<b>User:</b> {username or '?'}\nBlocked for 15 minutes after {count} failed logins.",
            )
            error = "Too many failed login attempts. This IP is blocked for 15 minutes."
            if wants_json:
                return jsonify({"ok": False, "error": error, "locked": True, "retry_after": lock_rem}), 429
            return render_template("login.html", error=error), 429

        log_audit(
            db_path,
            "login_failed",
            f"Failed login for '{username or '?'}' (attempt {count}/5)",
            actor=username,
            ip=client_ip,
            level="warn",
        )
        error = "Invalid username or password."
        if wants_json:
            return jsonify({"ok": False, "error": error}), 401

    return render_template(
        "login.html",
        error=error,
        totp_required=totp_required,
        submitted_user=submitted_user,
    )


@auth_bp.route("/logout")
def logout():
    db_path = Path(current_app.config["BF_DB_PATH"])
    actor = (session.get("username") or "").strip()
    if session.get("logged_in"):
        log_audit(
            db_path,
            "logout",
            f"Signed out '{actor or 'admin'}'",
            actor=actor,
            ip=get_client_ip(),
            level="info",
        )
    session.clear()
    return redirect(url_for("auth.login"))
