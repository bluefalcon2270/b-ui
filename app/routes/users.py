"""Unified multi-protocol Users routes & APIs (OpenVPN, WireGuard, AmneziaWG)."""

from __future__ import annotations

import secrets
import threading
import time
from pathlib import Path
from typing import Any

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    jsonify,
    render_template,
    request,
    send_file,
)

from ..db import get_settings
from ..security import log_audit
from ..unified_users import (
    BYTES_PER_GB,
    MULTI_SERVER_PROTOCOLS,
    PROTOCOL_LABELS,
    PROTOCOL_SHORT,
    UNIFIED_PROTOCOLS,
    create_unified_user,
    delete_unified_user,
    enforce_unified_quotas,
    fetch_remote_user_config,
    fleet_installed_protocols,
    format_bytes,
    generate_qr_svg,
    get_unified_user,
    list_fleet_protocol_choices,
    list_unified_users,
    next_default_username,
    reset_unified_user_traffic,
    set_unified_user_status,
    update_unified_user,
    validate_password_for_protocols,
    validate_username_for_protocols,
)
from .auth import login_required

users_bp = Blueprint("users", __name__)

_dl_tokens_lock = threading.Lock()
_dl_tokens: dict[str, tuple[str, str, str, float, int, str]] = {}  # token -> (proto, system_name, display_name, expiry, server_id, server_name)


def _issue_dl_token(
    proto: str,
    system_name: str,
    display_name: str,
    ttl: float = 86400.0,
    server_id: int = 0,
    server_name: str = "",
) -> str:
    now = time.time()
    tok = secrets.token_urlsafe(18)
    with _dl_tokens_lock:
        expired = [k for k, v in _dl_tokens.items() if v[3] < now]
        for k in expired:
            _dl_tokens.pop(k, None)
        _dl_tokens[tok] = (proto, system_name, display_name, now + ttl, int(server_id or 0), str(server_name or ""))
    return tok


def _adapter():
    return current_app.extensions["bluefalcon"]["unified_adapter"]


def _db_path() -> Path:
    return Path(current_app.config["BF_DB_PATH"])


def _safe_filename(server_name: str, display_name: str, proto: str) -> str:
    import re

    s = re.sub(r"[^a-z0-9]+", "", (server_name or "").lower())
    u = re.sub(r"[^a-z0-9]+", "", (display_name or "user").lower()) or "user"

    if proto == "openvpn":
        s_ovpn = (s[:14] if s else "vpn")
        return f"{s_ovpn}_{u[:16]}_ovpn.ovpn"

    # WireGuard & AmneziaWG apps derive the tunnel interface name from the .conf stem,
    # which is strictly limited to 15 characters (IFNAMSIZ - 1) and safe [a-z0-9_-].
    tag = "wg" if proto == "wireguard" else "awg"
    max_stem = 15
    budget = max_stem - len(tag) - 1  # 12 for wg, 11 for awg
    if s and len(u) <= budget - 3:
        s_room = budget - len(u) - 1
        m_alpha = re.match(r"^[a-z]+", s)
        s_clean = m_alpha.group(0) if (m_alpha and len(m_alpha.group(0)) >= 2) else s
        s_part = s_clean[:s_room]
        stem = f"{s_part}_{u}_{tag}" if s_part else f"{u[:budget]}_{tag}"
    else:
        stem = f"{u[:budget]}_{tag}"
    stem = stem[:max_stem].strip("_-") or f"vpn_{tag}"
    return f"{stem}.conf"


@users_bp.route("/users")
@login_required
def users_page():
    db_path = _db_path()
    adapter = _adapter()
    installed = fleet_installed_protocols(db_path, adapter)
    fleet_choices = list_fleet_protocol_choices(db_path, adapter)
    users = list_unified_users(db_path, adapter, include_traffic=True)
    settings = get_settings(db_path)
    return render_template(
        "users.html",
        users=users,
        installed_protocols=installed,
        fleet_protocol_choices=fleet_choices,
        xray_inbounds_choices=adapter.list_xray_inbound_choices() if adapter.is_protocol_installed("xray") else [],
        protocol_labels=PROTOCOL_LABELS,
        protocol_short=PROTOCOL_SHORT,
        default_username=next_default_username(db_path),
        portal_enabled=(settings.get("portal_enabled") == "1"),
        portal_path=(settings.get("portal_path") or "portal").strip("/"),
    )


@users_bp.route("/api/users/traffic")
@login_required
def api_users_traffic():
    db_path = _db_path()
    adapter = _adapter()
    enforce_unified_quotas(db_path, adapter)
    users = list_unified_users(db_path, adapter, include_traffic=True)
    return jsonify({"ok": True, "users": users})


@users_bp.route("/api/users", methods=["POST"])
@login_required
def api_create_user():
    payload = request.get_json(silent=True) or {}
    db_path = _db_path()
    adapter = _adapter()
    username = str(payload.get("username") or "").strip() or next_default_username(db_path)
    password = str(payload.get("password") or "")
    protocols = payload.get("protocols") or []
    if not isinstance(protocols, list):
        protocols = []
    try:
        data_limit_gb = max(0.0, min(1_000_000.0, float(payload.get("data_limit_gb") or 0)))
    except (TypeError, ValueError):
        data_limit_gb = 0.0
    try:
        exp_days = max(0, min(3650, int(payload.get("exp_days") or 0)))
    except (TypeError, ValueError):
        exp_days = 0
    try:
        max_devices = max(0, min(50, int(payload.get("max_devices") or 0)))
    except (TypeError, ValueError):
        max_devices = 0

    xray_inbounds = payload.get("xray_inbounds") if "xray_inbounds" in payload else None
    server_protocols = payload.get("server_protocols") if isinstance(payload.get("server_protocols"), dict) else None
    ok, user, err = create_unified_user(
        db_path,
        adapter,
        username=username,
        password=password,
        protocols=[str(p) for p in protocols],
        server_protocols=server_protocols,
        data_limit_gb=data_limit_gb,
        exp_days=exp_days,
        max_devices=max_devices,
        xray_inbounds=xray_inbounds,
    )
    if not ok:
        return jsonify({"ok": False, "error": err}), 400
    log_audit(db_path, "user_created", f"Created unified user '{username}' ({', '.join(protocols) or 'no VPN'}).")
    return jsonify({"ok": True, "user": user})


@users_bp.route("/api/users/bulk", methods=["POST"])
@login_required
def api_bulk_create_users():
    payload = request.get_json(silent=True) or {}
    db_path = _db_path()
    adapter = _adapter()
    prefix = str(payload.get("prefix") or "user").strip()
    password = str(payload.get("password") or "")
    protocols = payload.get("protocols") or []
    if not isinstance(protocols, list):
        protocols = []
    installed = set(fleet_installed_protocols(db_path, adapter))
    chosen_protos = [str(p) for p in protocols if str(p) in installed]
    u_err = validate_username_for_protocols(prefix, chosen_protos)
    if u_err:
        return jsonify({"ok": False, "error": u_err}), 400
    p_err = validate_password_for_protocols(password, chosen_protos, required=True)
    if p_err:
        return jsonify({"ok": False, "error": p_err}), 400
    try:
        count = int(payload.get("count") or 1)
    except (TypeError, ValueError):
        count = 1
    if count < 1 or count > 100:
        return jsonify({"ok": False, "error": "Count must be between 1 and 100."}), 400
    try:
        data_limit_gb = max(0.0, min(1_000_000.0, float(payload.get("data_limit_gb") or 0)))
    except (TypeError, ValueError):
        data_limit_gb = 0.0
    try:
        exp_days = max(0, min(3650, int(payload.get("exp_days") or 0)))
    except (TypeError, ValueError):
        exp_days = 0
    try:
        max_devices = max(0, min(50, int(payload.get("max_devices") or 0)))
    except (TypeError, ValueError):
        max_devices = 0

    created: list[dict[str, Any]] = []
    errors: list[str] = []
    existing = {u["username"].lower() for u in list_unified_users(db_path, adapter, include_traffic=False)}
    idx = 1
    server_protocols = payload.get("server_protocols") if isinstance(payload.get("server_protocols"), dict) else None
    for _ in range(count):
        while f"{prefix}{idx:02d}".lower() in existing or f"{prefix}{idx}".lower() in existing:
            idx += 1
        uname = f"{prefix}{idx:02d}"
        idx += 1
        existing.add(uname.lower())
        xray_inbounds = payload.get("xray_inbounds") if "xray_inbounds" in payload else None
        ok, user, err = create_unified_user(
            db_path,
            adapter,
            username=uname,
            password=password,
            protocols=[str(p) for p in protocols],
            server_protocols=server_protocols,
            data_limit_gb=data_limit_gb,
            exp_days=exp_days,
            max_devices=max_devices,
            xray_inbounds=xray_inbounds,
        )
        if ok and user:
            created.append(user)
        else:
            errors.append(f"{uname}: {err}")
    if not created and errors:
        return jsonify({"ok": False, "error": errors[0]}), 400
    log_audit(db_path, "users_bulk_created", f"Bulk created {len(created)} unified users ({prefix}...).")
    return jsonify({"ok": True, "created": len(created), "errors": errors})


@users_bp.route("/api/users/<int:user_id>", methods=["POST"])
@login_required
def api_update_user(user_id: int):
    payload = request.get_json(silent=True) or {}
    db_path = _db_path()
    adapter = _adapter()

    password = payload.get("password") if "password" in payload else None
    protocols = payload.get("protocols") if "protocols" in payload else None
    if protocols is not None and not isinstance(protocols, list):
        return jsonify({"ok": False, "error": "Invalid protocols list."}), 400

    data_limit_gb = None
    if "data_limit_gb" in payload:
        try:
            data_limit_gb = max(0.0, min(1_000_000.0, float(payload.get("data_limit_gb") or 0)))
        except (TypeError, ValueError):
            return jsonify({"ok": False, "error": "Invalid data limit."}), 400

    exp_days = None
    if "exp_days" in payload:
        try:
            exp_days = max(0, min(3650, int(payload.get("exp_days") or 0)))
        except (TypeError, ValueError):
            return jsonify({"ok": False, "error": "Invalid expiry days."}), 400

    max_devices = None
    if "max_devices" in payload:
        try:
            max_devices = max(0, min(50, int(payload.get("max_devices") or 0)))
        except (TypeError, ValueError):
            return jsonify({"ok": False, "error": "Invalid max devices."}), 400

    xray_inbounds = payload.get("xray_inbounds") if "xray_inbounds" in payload else ...
    server_protocols = payload.get("server_protocols") if isinstance(payload.get("server_protocols"), dict) else None
    ok, user, err = update_unified_user(
        db_path,
        adapter,
        user_id,
        password=(str(password) if password is not None else None),
        protocols=([str(p) for p in protocols] if protocols is not None else None),
        server_protocols=server_protocols,
        data_limit_gb=data_limit_gb,
        exp_days=exp_days,
        max_devices=max_devices,
        xray_inbounds=xray_inbounds,
    )
    if not ok:
        return jsonify({"ok": False, "error": err}), 400
    return jsonify({"ok": True, "user": user})


@users_bp.route("/api/users/<int:user_id>/toggle", methods=["POST"])
@login_required
def api_toggle_user(user_id: int):
    db_path = _db_path()
    adapter = _adapter()
    user = get_unified_user(db_path, adapter, user_id, include_traffic=False)
    if not user:
        return jsonify({"ok": False, "error": "User not found."}), 404
    next_active = user["status"] == "paused"
    set_unified_user_status(db_path, adapter, user_id, active=next_active)
    return jsonify({"ok": True, "status": "active" if next_active else "paused"})


@users_bp.route("/api/users/<int:user_id>/reset-traffic", methods=["POST"])
@login_required
def api_reset_user_traffic(user_id: int):
    db_path = _db_path()
    adapter = _adapter()
    if not reset_unified_user_traffic(db_path, adapter, user_id):
        return jsonify({"ok": False, "error": "User not found."}), 404
    return jsonify({"ok": True})


@users_bp.route("/api/users/<int:user_id>/delete", methods=["POST"])
@login_required
def api_delete_user(user_id: int):
    db_path = _db_path()
    adapter = _adapter()
    if not delete_unified_user(db_path, adapter, user_id):
        return jsonify({"ok": False, "error": "User not found."}), 404
    return jsonify({"ok": True})


@users_bp.route("/api/users/batch", methods=["POST"])
@login_required
def api_batch_users():
    payload = request.get_json(silent=True) or {}
    ids = payload.get("ids") or []
    action = str(payload.get("action") or "").strip().lower()
    if not isinstance(ids, list) or not ids:
        return jsonify({"ok": False, "error": "No users selected."}), 400

    db_path = _db_path()
    adapter = _adapter()
    affected = 0
    for raw_id in ids:
        try:
            uid = int(raw_id)
        except (TypeError, ValueError):
            continue
        if action == "enable":
            if set_unified_user_status(db_path, adapter, uid, active=True):
                affected += 1
        elif action == "disable":
            if set_unified_user_status(db_path, adapter, uid, active=False):
                affected += 1
        elif action == "reset_traffic":
            if reset_unified_user_traffic(db_path, adapter, uid):
                affected += 1
        elif action == "delete":
            if delete_unified_user(db_path, adapter, uid):
                affected += 1
        elif action == "add_gb":
            u = get_unified_user(db_path, adapter, uid, include_traffic=False)
            if u:
                try:
                    add_val = max(0.0, float(payload.get("value") or 0))
                except (TypeError, ValueError):
                    return jsonify({"ok": False, "error": "Invalid GB value."}), 400
                cur_gb = (u["data_limit_bytes"] / BYTES_PER_GB) if u["data_limit_bytes"] > 0 else 0.0
                ok, _, _ = update_unified_user(db_path, adapter, uid, data_limit_gb=round(cur_gb + add_val, 2))
                if ok:
                    affected += 1
        elif action == "set_gb":
            try:
                val = max(0.0, float(payload.get("value") or 0))
            except (TypeError, ValueError):
                return jsonify({"ok": False, "error": "Invalid GB value."}), 400
            ok, _, _ = update_unified_user(db_path, adapter, uid, data_limit_gb=val)
            if ok:
                affected += 1
        elif action == "set_days":
            try:
                val = max(0, int(payload.get("value") or 0))
            except (TypeError, ValueError):
                return jsonify({"ok": False, "error": "Invalid days value."}), 400
            ok, _, _ = update_unified_user(db_path, adapter, uid, exp_days=val)
            if ok:
                affected += 1
        elif action == "set_protocols":
            protos = payload.get("protocols") or []
            if not isinstance(protos, list):
                return jsonify({"ok": False, "error": "Invalid protocols list."}), 400
            ok, _, _ = update_unified_user(db_path, adapter, uid, protocols=[str(p) for p in protos])
            if ok:
                affected += 1
        elif action == "attach_protocols":
            protos = payload.get("protocols") or []
            if not isinstance(protos, list) or not protos:
                return jsonify({"ok": False, "error": "Select at least one protocol to attach."}), 400
            raw_xinb = payload.get("xray_inbounds") if "xray_inbounds" in payload else ...
            u = get_unified_user(db_path, adapter, uid, include_traffic=False)
            if u:
                merged = list(dict.fromkeys(list(u["protocols"]) + [str(p) for p in protos]))
                eff_xinb: Any = raw_xinb
                if "xray" in protos and isinstance(raw_xinb, list) and "xray" in u["protocols"]:
                    existing_inbs = u.get("xray_inbounds") or []
                    eff_xinb = list(dict.fromkeys(list(existing_inbs) + [str(x) for x in raw_xinb]))
                ok, _, _ = update_unified_user(
                    db_path, adapter, uid, protocols=merged, xray_inbounds=eff_xinb
                )
                if ok:
                    affected += 1
        elif action == "detach_protocols":
            protos = payload.get("protocols") or []
            if not isinstance(protos, list) or not protos:
                return jsonify({"ok": False, "error": "Select at least one protocol to detach."}), 400
            remove_set = {str(p).strip().lower() for p in protos}
            raw_xinb = payload.get("xray_inbounds") if "xray_inbounds" in payload else None
            u = get_unified_user(db_path, adapter, uid, include_traffic=False)
            if u:
                eff_xinb_det: Any = ...
                if "xray" in remove_set and "xray" in u["protocols"] and isinstance(raw_xinb, list) and raw_xinb:
                    rm_keys = {str(x).strip() for x in raw_xinb}
                    cur_keys = list(u.get("xray_inbounds") or [])
                    leftover = [k for k in cur_keys if k not in rm_keys]
                    if leftover:
                        remove_set.discard("xray")
                        eff_xinb_det = leftover
                kept = [p for p in u["protocols"] if p not in remove_set]
                ok, _, _ = update_unified_user(
                    db_path, adapter, uid, protocols=kept, xray_inbounds=eff_xinb_det
                )
                if ok:
                    affected += 1
        elif action == "bulk_edit":
            status_val = str(payload.get("status") or "").strip().lower()
            if status_val not in ("", "keep", "enable", "disable"):
                return jsonify({"ok": False, "error": "Invalid status value."}), 400
            add_protos = [str(p).strip().lower() for p in (payload.get("add_protocols") or []) if str(p).strip()]
            rem_protos = [str(p).strip().lower() for p in (payload.get("remove_protocols") or []) if str(p).strip()]
            add_xinb = [str(x).strip() for x in (payload.get("add_xray_inbounds") or []) if str(x).strip()]
            rem_xinb = [str(x).strip() for x in (payload.get("remove_xray_inbounds") or []) if str(x).strip()]
            add_sp = payload.get("add_server_protocols") if isinstance(payload.get("add_server_protocols"), dict) else {}
            rem_sp = payload.get("remove_server_protocols") if isinstance(payload.get("remove_server_protocols"), dict) else {}

            traffic_mode = str(payload.get("traffic_mode") or "").strip().lower()
            if traffic_mode not in ("", "keep", "add_gb", "set_gb"):
                return jsonify({"ok": False, "error": "Invalid traffic mode."}), 400
            traffic_val: float | None = None
            if traffic_mode in ("add_gb", "set_gb"):
                try:
                    traffic_val = max(0.0, min(1_000_000.0, float(payload.get("traffic_value") or 0)))
                except (TypeError, ValueError):
                    return jsonify({"ok": False, "error": "Invalid GB value."}), 400

            exp_val: int | None = None
            if "exp_days" in payload and payload.get("exp_days") not in (None, ""):
                try:
                    exp_val = max(0, min(3650, int(payload.get("exp_days"))))
                except (TypeError, ValueError):
                    return jsonify({"ok": False, "error": "Invalid days value."}), 400

            max_dev_val: int | None = None
            if "max_devices" in payload and payload.get("max_devices") not in (None, ""):
                try:
                    max_dev_val = max(0, min(50, int(payload.get("max_devices"))))
                except (TypeError, ValueError):
                    return jsonify({"ok": False, "error": "Invalid max devices value."}), 400

            u = get_unified_user(db_path, adapter, uid, include_traffic=False)
            if not u:
                continue

            changed_user = False
            upd_kwargs: dict[str, Any] = {}

            if add_protos or rem_protos or add_xinb or rem_xinb or add_sp or rem_sp:
                cur_protos = list(u["protocols"])
                rem_set = set(rem_protos)
                new_protos = [p for p in cur_protos if p not in rem_set]
                for p in add_protos:
                    if p not in new_protos and p not in rem_set:
                        new_protos.append(p)
                if add_xinb and "xray" not in new_protos and "xray" not in rem_set:
                    new_protos.append("xray")

                if add_sp or rem_sp:
                    cur_sp: dict[str, set[int]] = {
                        p: set(int(x) for x in sids)
                        for p, sids in (u.get("server_protocols") or {}).items()
                        if p in MULTI_SERVER_PROTOCOLS
                    }
                    choices_all = list_fleet_protocol_choices(db_path, adapter)
                    for p in MULTI_SERVER_PROTOCOLS:
                        if p in rem_set:
                            cur_sp.pop(p, None)
                            continue
                        if p in add_protos and p not in cur_sp:
                            cur_sp[p] = {int(c["server_id"]) for c in choices_all.get(p, [])}
                        s_set = cur_sp.setdefault(p, set())
                        for x in (rem_sp.get(p) or []):
                            try:
                                s_set.discard(int(x))
                            except (TypeError, ValueError):
                                pass
                        for x in (add_sp.get(p) or []):
                            try:
                                s_set.add(int(x))
                            except (TypeError, ValueError):
                                pass
                        if s_set and p not in new_protos:
                            new_protos.append(p)
                        elif not s_set and p in new_protos:
                            new_protos = [x for x in new_protos if x != p]
                    upd_kwargs["server_protocols"] = {p: sorted(v) for p, v in cur_sp.items() if v}

                eff_xinb_bulk: Any = ...
                if "xray" in rem_set:
                    eff_xinb_bulk = ...
                elif add_xinb or rem_xinb:
                    has_xray_before = "xray" in cur_protos
                    cur_keys = list(u.get("xray_inbounds") or []) if has_xray_before else []
                    rm_key_set = set(rem_xinb)
                    next_keys = [k for k in cur_keys if k not in rm_key_set]
                    for k in add_xinb:
                        if k not in next_keys and k not in rm_key_set:
                            next_keys.append(k)
                    if "xray" in new_protos:
                        if next_keys:
                            eff_xinb_bulk = next_keys
                        else:
                            new_protos = [p for p in new_protos if p != "xray"]
                            eff_xinb_bulk = ...

                upd_kwargs["protocols"] = new_protos
                if eff_xinb_bulk is not ...:
                    upd_kwargs["xray_inbounds"] = eff_xinb_bulk

            if traffic_mode == "add_gb" and traffic_val is not None:
                cur_gb = (u["data_limit_bytes"] / BYTES_PER_GB) if u["data_limit_bytes"] > 0 else 0.0
                upd_kwargs["data_limit_gb"] = round(cur_gb + traffic_val, 2)
            elif traffic_mode == "set_gb" and traffic_val is not None:
                upd_kwargs["data_limit_gb"] = traffic_val

            if exp_val is not None:
                upd_kwargs["exp_days"] = exp_val
            if max_dev_val is not None:
                upd_kwargs["max_devices"] = max_dev_val

            if upd_kwargs:
                ok, _, err = update_unified_user(db_path, adapter, uid, **upd_kwargs)
                if not ok:
                    return jsonify({"ok": False, "error": err or "Bulk update failed."}), 400
                changed_user = True

            if status_val == "enable":
                if set_unified_user_status(db_path, adapter, uid, active=True):
                    changed_user = True
            elif status_val == "disable":
                if set_unified_user_status(db_path, adapter, uid, active=False):
                    changed_user = True

            if changed_user or not upd_kwargs:
                affected += 1
        else:
            return jsonify({"ok": False, "error": f"Unknown action '{action}'."}), 400

    return jsonify({"ok": True, "affected": affected})


@users_bp.route("/api/users/<int:user_id>/config")
@login_required
def api_user_config(user_id: int):
    db_path = _db_path()
    adapter = _adapter()
    user = get_unified_user(db_path, adapter, user_id, include_traffic=True)
    if not user:
        return jsonify({"ok": False, "error": "User not found."}), 404

    origin = request.host_url.rstrip("/")
    settings = get_settings(db_path)
    portal_url = ""
    if settings.get("portal_enabled") == "1":
        pp = (settings.get("portal_path") or "portal").strip("/")
        if pp:
            portal_url = f"{origin}/{pp}"

    configs: list[dict[str, Any]] = []
    server_name = settings.get("server_name", "BlueFalcon")
    for proto in user["protocols"]:
        if proto == "xray":
            sname = user["protocol_map"]["xray"]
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
            configs.append(
                {
                    "protocol": "xray",
                    "label": PROTOCOL_LABELS["xray"],
                    "short": PROTOCOL_SHORT["xray"],
                    "system_name": sname,
                    "conf_exists": bool(sub_url),
                    "conf_text": sub_url,
                    "app_qr_svg": sub_qr,
                    "dl_qr_svg": direct_qr,
                    "sub_url": sub_url,
                    "dl_url": direct_uri or sub_url,
                    "direct_uri": direct_uri,
                    "all_uris": all_uris,
                    "links": enriched_links,
                    "direct_dl_url": sub_url,
                    "ext": "Sub",
                    "used_fmt": user["by_protocol"].get("xray", {}).get("total_fmt", "0 B"),
                }
            )
            continue

        # Multi-server config entries (Main server_id=0 + any assigned Sub-Servers)
        proto_links = [
            rl for rl in (user.get("server_links") or []) if rl.get("protocol") == proto
        ]
        if not proto_links and proto in user.get("protocol_map", {}):
            proto_links = [
                {
                    "server_id": 0,
                    "server_name": server_name,
                    "country_code": "",
                    "protocol": proto,
                    "system_name": user["protocol_map"][proto],
                    "total_fmt": user["by_protocol"].get(proto, {}).get("total_fmt", "0 B"),
                }
            ]

        srv_entries: list[dict[str, Any]] = []
        ext = ".ovpn" if proto == "openvpn" else ".conf"
        for lk in proto_links:
            sid = int(lk.get("server_id") or 0)
            sname = str(lk.get("system_name") or "")
            s_lbl = str(lk.get("server_name") or server_name)
            s_cc = str(lk.get("country_code") or "")
            conf_exists = False
            conf_text = ""
            app_qr = None
            if sid == 0:
                conf_file = adapter.get_config_file(proto, sname)
                conf_exists = conf_file is not None
                if conf_exists:
                    try:
                        conf_text = conf_file.read_text(encoding="utf-8", errors="ignore")
                    except Exception:
                        conf_text = ""
            else:
                ok_r, r_txt, _, r_lbl = fetch_remote_user_config(db_path, sid, proto, sname)
                conf_exists = ok_r
                conf_text = r_txt
                if r_lbl:
                    s_lbl = r_lbl
            if conf_exists and conf_text and proto in ("wireguard", "amneziawg"):
                app_qr = generate_qr_svg(conf_text)
            tok = _issue_dl_token(proto, sname, user["display_name"], server_id=sid, server_name=s_lbl)
            dl_url = f"{origin}/users/qr-dl/{tok}"
            dl_qr = generate_qr_svg(dl_url)
            direct_dl = (
                f"/api/users/{user_id}/download/{proto}"
                if sid == 0
                else f"/api/users/{user_id}/download/{proto}?server_id={sid}"
            )
            srv_entries.append(
                {
                    "server_id": sid,
                    "server_name": s_lbl,
                    "country_code": s_cc,
                    "system_name": sname,
                    "conf_exists": conf_exists,
                    "conf_text": conf_text,
                    "app_qr_svg": app_qr,
                    "dl_qr_svg": dl_qr,
                    "dl_url": dl_url,
                    "direct_dl_url": direct_dl,
                    "ext": ext,
                    "used_fmt": lk.get("total_fmt") or "0 B",
                }
            )

        primary_entry = srv_entries[0] if srv_entries else {
            "system_name": "",
            "conf_exists": False,
            "conf_text": "",
            "app_qr_svg": None,
            "dl_qr_svg": None,
            "dl_url": "",
            "direct_dl_url": f"/api/users/{user_id}/download/{proto}",
        }
        configs.append(
            {
                "protocol": proto,
                "label": PROTOCOL_LABELS[proto],
                "short": PROTOCOL_SHORT[proto],
                "system_name": primary_entry["system_name"],
                "conf_exists": primary_entry["conf_exists"],
                "conf_text": primary_entry["conf_text"],
                "app_qr_svg": primary_entry["app_qr_svg"],
                "dl_qr_svg": primary_entry["dl_qr_svg"],
                "dl_url": primary_entry["dl_url"],
                "direct_dl_url": primary_entry["direct_dl_url"],
                "ext": ext,
                "used_fmt": user["by_protocol"].get(proto, {}).get("total_fmt", "0 B"),
                "servers": srv_entries,
            }
        )

    return jsonify(
        {
            "ok": True,
            "user": {
                "id": user["id"],
                "username": user["username"],
                "display_name": user["display_name"],
                "total_fmt": user["total_fmt"],
                "limit_fmt": user["limit_fmt"],
                "has_password": user["has_password"],
            },
            "portal_url": portal_url,
            "configs": configs,
        }
    )


@users_bp.route("/api/users/<int:user_id>/download/<proto>")
@login_required
def api_user_download(user_id: int, proto: str):
    if proto not in UNIFIED_PROTOCOLS:
        abort(404)
    db_path = _db_path()
    adapter = _adapter()
    user = get_unified_user(db_path, adapter, user_id, include_traffic=False)
    if not user:
        abort(404)
    raw_sid = request.args.get("server_id")
    sid = int(raw_sid) if (raw_sid is not None and str(raw_sid).lstrip("-").isdigit()) else 0
    if sid > 0:
        match = next(
            (rl for rl in (user.get("server_links") or []) if int(rl.get("server_id") or 0) == sid and rl.get("protocol") == proto),
            None,
        )
        if not match:
            abort(404)
        ok_r, conf_text, _, s_lbl = fetch_remote_user_config(db_path, sid, proto, str(match["system_name"]))
        if not ok_r or not conf_text:
            abort(404)
        dl_name = _safe_filename(s_lbl or f"server{sid}", user["display_name"], proto)
        return Response(
            conf_text,
            status=200,
            mimetype="text/plain; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{dl_name}"'},
        )
    if proto not in user["protocol_map"]:
        abort(404)
    conf = adapter.get_config_file(proto, user["protocol_map"][proto])
    if not conf:
        abort(404)
    settings = get_settings(db_path)
    dl_name = _safe_filename(settings.get("server_name", "BlueFalcon"), user["display_name"], proto)
    return send_file(str(conf), as_attachment=True, download_name=dl_name)


@users_bp.route("/users/qr-dl/<token>")
def public_user_qr_download(token: str):
    """Public 24h config download link (supports Main + Sub-Servers; works with Secret Panel URL)."""
    now = time.time()
    with _dl_tokens_lock:
        entry = _dl_tokens.get(token)
    if not entry or entry[3] < now:
        abort(404)
    proto, sname, disp, _, sid, s_lbl = entry
    db_path = _db_path()
    if sid > 0:
        ok_r, conf_text, _, fetched_lbl = fetch_remote_user_config(db_path, sid, proto, sname)
        if not ok_r or not conf_text:
            abort(404)
        dl_name = _safe_filename(s_lbl or fetched_lbl or f"server{sid}", disp, proto)
        return Response(
            conf_text,
            status=200,
            mimetype="text/plain; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{dl_name}"'},
        )
    adapter = _adapter()
    conf = adapter.get_config_file(proto, sname)
    if not conf:
        abort(404)
    settings = get_settings(db_path)
    dl_name = _safe_filename(settings.get("server_name", "BlueFalcon"), disp, proto)
    return send_file(str(conf), as_attachment=True, download_name=dl_name)


@users_bp.route("/sub/<token>")
def public_xray_subscription(token: str):
    """Public live Xray subscription URL (Happ / Hiddify / v2rayNG / Streisand) + ?format=bui JSON."""
    import base64
    from flask import Response

    db_path = _db_path()
    adapter = _adapter()
    enforce_unified_quotas(db_path, adapter)
    xpeer = adapter.find_xray_user_by_token(token)
    if not xpeer:
        abort(404)

    settings = get_settings(db_path)
    server_name = settings.get("server_name", "BlueFalcon UI")
    bundle = adapter.get_xray_user_bundle(str(xpeer["system_name"]), server_name=server_name)
    if not bundle:
        abort(404)

    # Locate linked unified user for accurate shared total GB quota & expiry headers
    uni_user = None
    for u in list_unified_users(db_path, adapter, include_traffic=True):
        if u["protocol_map"].get("xray", "").lower() == str(xpeer["system_name"]).lower():
            uni_user = u
            break

    is_active = (
        (uni_user["status"] == "active" and not uni_user["is_expired"])
        if uni_user
        else (xpeer.get("status") == "active")
    )
    if uni_user:
        x_up = int(xpeer.get("rx") or 0)
        uni_total = int(uni_user.get("total_bytes") or 0)
        up_bytes = min(x_up, uni_total)
        down_bytes = max(0, uni_total - up_bytes)
    else:
        up_bytes = int(xpeer.get("rx") or 0)
        down_bytes = int(xpeer.get("tx") or 0)
    total_limit = int(uni_user["data_limit_bytes"]) if uni_user else int(xpeer.get("data_limit_bytes") or 0)
    expire_ts = int(uni_user["expires_at"]) if uni_user else int(xpeer.get("exp_ts") or 0)

    fmt = (request.args.get("format") or "").strip().lower()
    if fmt == "bui":
        # Unified multi-protocol JSON payload ready for a future all-in-one BlueFalcon Client App
        protos_out: dict[str, Any] = {
            "xray": {
                "active": is_active,
                "links": bundle["links"] if is_active else [],
            }
        }
        if uni_user and is_active:
            for p_id in ("wireguard", "amneziawg", "openvpn"):
                if p_id in uni_user["protocol_map"]:
                    cf = adapter.get_config_file(p_id, uni_user["protocol_map"][p_id])
                    if cf:
                        try:
                            protos_out[p_id] = {
                                "active": True,
                                "filename": _safe_filename(server_name, uni_user["display_name"], p_id),
                                "config": cf.read_text(encoding="utf-8", errors="ignore"),
                            }
                        except OSError:
                            pass
        return jsonify(
            {
                "ok": True,
                "format": "bluefalcon-sub-v1",
                "server_name": server_name,
                "username": (uni_user or xpeer)["display_name"],
                "active": is_active,
                "upload_bytes": up_bytes,
                "download_bytes": down_bytes,
                "total_limit_bytes": total_limit,
                "expires_at": expire_ts,
                "protocols": protos_out,
            }
        )

    title = str(bundle["settings"].get("sub_title") or server_name).strip() or "BlueFalcon UI"
    title_b64 = base64.b64encode(title.encode("utf-8")).decode("ascii")
    try:
        upd_hours = max(1, min(168, int(bundle["settings"].get("sub_update_hours") or 4)))
    except (TypeError, ValueError):
        upd_hours = 4
    body = bundle["base64"] if is_active else ""
    headers = {
        "Subscription-Userinfo": f"upload={up_bytes}; download={down_bytes}; total={total_limit}; expire={expire_ts}",
        "Profile-Title": f"base64:{title_b64}",
        "Profile-Update-Interval": str(upd_hours),
        "Cache-Control": "no-store, no-cache, must-revalidate",
        "Content-Disposition": f'inline; filename="{xpeer["system_name"]}.txt"',
    }
    return Response(body, status=200, mimetype="text/plain; charset=utf-8", headers=headers)


@users_bp.route("/api/tools/overview")
@login_required
def api_tools_overview():
    """Live status, metadata, and user counts for Tools Management cards & settings modals."""
    adapter = _adapter()
    overview: dict[str, Any] = {}
    for proto in UNIFIED_PROTOCOLS:
        overview[proto] = adapter.get_tool_overview(proto)
    return jsonify({"ok": True, "tools": overview})
