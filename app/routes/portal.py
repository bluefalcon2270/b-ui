"""Isolated Normal User Portal routes (mounted behind configurable /<portal_path>)."""

from __future__ import annotations

from functools import wraps
from pathlib import Path
from typing import Any

from flask import (
    Blueprint,
    abort,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
)

from ..db import get_raw_setting, get_settings
from ..security import check_login_lockout, clear_login_failures, get_client_ip, record_login_failure
from ..unified_users import (
    PROTOCOL_LABELS,
    PROTOCOL_SHORT,
    UNIFIED_PROTOCOLS,
    enforce_unified_quotas,
    generate_qr_svg,
    get_unified_user,
    verify_portal_user,
)
from .users import _issue_dl_token, _safe_filename

portal_bp = Blueprint("portal", __name__, url_prefix="/_portal")


def _portal_prefix() -> str:
    prefix = request.environ.get("BF_PORTAL_PREFIX")
    if prefix:
        return prefix
    db_path = Path(current_app.config["BF_DB_PATH"])
    pp = get_raw_setting(db_path, "portal_path", "user").strip().strip("/") or "user"
    return f"/{pp}"


def _portal_enabled(db_path: Path) -> bool:
    return get_raw_setting(db_path, "portal_enabled", "0") == "1"


def portal_login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        db_path = Path(current_app.config["BF_DB_PATH"])
        if not _portal_enabled(db_path):
            abort(404)
        if not session.get("bf_portal_user_id"):
            return redirect(f"{_portal_prefix()}/login")
        return view(*args, **kwargs)

    return wrapped


@portal_bp.route("/")
def portal_root():
    db_path = Path(current_app.config["BF_DB_PATH"])
    if not _portal_enabled(db_path):
        abort(404)
    if session.get("bf_portal_user_id"):
        return redirect(f"{_portal_prefix()}/home")
    return redirect(f"{_portal_prefix()}/login")


@portal_bp.route("/login", methods=["GET", "POST"])
def portal_login():
    db_path = Path(current_app.config["BF_DB_PATH"])
    if not _portal_enabled(db_path):
        abort(404)

    prefix = _portal_prefix()
    if session.get("bf_portal_user_id"):
        return redirect(f"{prefix}/home")

    error: str | None = None
    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest"

    if request.method == "POST":
        client_ip = get_client_ip()
        locked, rem = check_login_lockout(db_path, client_ip)
        if locked:
            mins = max(1, (rem + 59) // 60)
            error = f"Too many failed attempts. Try again in {mins} min."
            if is_ajax:
                return jsonify({"ok": False, "error": error, "locked": True}), 429
            return render_template("portal_login.html", error=error, portal_prefix=prefix)

        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        user_row = verify_portal_user(db_path, username, password)
        if user_row:
            clear_login_failures(db_path, client_ip)
            session["bf_portal_user_id"] = int(user_row["id"])
            session["bf_portal_username"] = str(user_row["username"])
            if is_ajax:
                return jsonify({"ok": True, "redirect": f"{prefix}/home"})
            return redirect(f"{prefix}/home")

        now_locked, rem2 = record_login_failure(db_path, client_ip)
        if now_locked:
            mins = max(1, (rem2 + 59) // 60)
            error = f"Too many failed attempts. Try again in {mins} min."
            if is_ajax:
                return jsonify({"ok": False, "error": error, "locked": True}), 429
        else:
            error = "Invalid username or password."
            if is_ajax:
                return jsonify({"ok": False, "error": error}), 401

    return render_template("portal_login.html", error=error, portal_prefix=prefix)


@portal_bp.route("/logout")
def portal_logout():
    session.pop("bf_portal_user_id", None)
    session.pop("bf_portal_username", None)
    return redirect(f"{_portal_prefix()}/login")


@portal_bp.route("/home")
@portal_login_required
def portal_home():
    db_path = Path(current_app.config["BF_DB_PATH"])
    adapter = current_app.extensions["bluefalcon"]["unified_adapter"]
    enforce_unified_quotas(db_path, adapter)
    uid = int(session["bf_portal_user_id"])
    user = get_unified_user(db_path, adapter, uid, include_traffic=True)
    if not user:
        session.pop("bf_portal_user_id", None)
        session.pop("bf_portal_username", None)
        return redirect(f"{_portal_prefix()}/login")

    prefix = _portal_prefix()
    origin = request.host_url.rstrip("/")
    settings = get_settings(db_path)
    server_name = settings.get("server_name", "BlueFalcon")
    cards: list[dict[str, Any]] = []
    for proto in user["protocols"]:
        sname = user["protocol_map"][proto]
        raw_bytes = int(user["by_protocol"].get(proto, {}).get("total_bytes") or 0)
        used_gb_val = raw_bytes / (1024 * 1024 * 1024)
        if proto == "xray":
            bundle = adapter.get_xray_user_bundle(sname, server_name=server_name)
            sub_tok = (bundle or {}).get("user", {}).get("sub_token") or ""
            sub_url = f"{origin}/sub/{sub_tok}" if sub_tok else ""
            raw_links = (bundle or {}).get("links") or []
            enriched_links: list[dict[str, Any]] = []
            for lk in raw_links:
                item = dict(lk)
                uri = str(item.get("uri") or "")
                item["qr_svg"] = generate_qr_svg(uri) if uri else None
                enriched_links.append(item)
            direct_uri = enriched_links[0]["uri"] if enriched_links else ""
            all_uris = "\n".join(str(lk.get("uri") or "") for lk in enriched_links if lk.get("uri"))
            sub_qr = generate_qr_svg(sub_url) if sub_url else None
            direct_qr = enriched_links[0].get("qr_svg") if enriched_links else None
            cards.append(
                {
                    "protocol": "xray",
                    "label": PROTOCOL_LABELS["xray"],
                    "short": PROTOCOL_SHORT["xray"],
                    "conf_exists": bool(sub_url),
                    "conf_text": sub_url,
                    "app_qr_svg": sub_qr,
                    "dl_qr_svg": direct_qr,
                    "sub_url": sub_url,
                    "dl_url": direct_uri or sub_url,
                    "all_uris": all_uris,
                    "links": enriched_links,
                    "download_href": sub_url,
                    "ext": "Sub",
                    "used_fmt": user["by_protocol"].get("xray", {}).get("total_fmt", "0 B"),
                    "used_gb_fmt": f"{used_gb_val:05.2f} GB",
                    "online": user["by_protocol"].get("xray", {}).get("online", False),
                }
            )
            continue

        conf_file = adapter.get_config_file(proto, sname)
        conf_exists = conf_file is not None
        conf_text = ""
        app_qr = None
        if conf_exists:
            try:
                conf_text = conf_file.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                conf_text = ""
        if conf_text and proto in ("wireguard", "amneziawg"):
            app_qr = generate_qr_svg(conf_text)
        tok = _issue_dl_token(proto, sname, user["display_name"])
        dl_url = f"{origin}/users/qr-dl/{tok}"
        dl_qr = generate_qr_svg(dl_url)
        cards.append(
            {
                "protocol": proto,
                "label": PROTOCOL_LABELS[proto],
                "short": PROTOCOL_SHORT[proto],
                "conf_exists": conf_exists,
                "conf_text": conf_text,
                "app_qr_svg": app_qr,
                "dl_qr_svg": dl_qr,
                "dl_url": dl_url,
                "download_href": f"{prefix}/download/{proto}",
                "ext": ".ovpn" if proto == "openvpn" else ".conf",
                "used_fmt": user["by_protocol"].get(proto, {}).get("total_fmt", "0 B"),
                "used_gb_fmt": f"{used_gb_val:05.2f} GB",
                "online": user["by_protocol"].get(proto, {}).get("online", False),
            }
        )

    return render_template(
        "portal.html",
        user=user,
        cards=cards,
        portal_prefix=prefix,
    )


@portal_bp.route("/download/<proto>")
@portal_login_required
def portal_download(proto: str):
    if proto not in UNIFIED_PROTOCOLS:
        abort(404)
    db_path = Path(current_app.config["BF_DB_PATH"])
    adapter = current_app.extensions["bluefalcon"]["unified_adapter"]
    uid = int(session["bf_portal_user_id"])
    user = get_unified_user(db_path, adapter, uid, include_traffic=False)
    if not user or proto not in user["protocol_map"]:
        abort(404)
    conf = adapter.get_config_file(proto, user["protocol_map"][proto])
    if not conf:
        abort(404)
    settings = get_settings(db_path)
    dl_name = _safe_filename(settings.get("server_name", "BlueFalcon"), user["display_name"], proto)
    return send_file(str(conf), as_attachment=True, download_name=dl_name)
