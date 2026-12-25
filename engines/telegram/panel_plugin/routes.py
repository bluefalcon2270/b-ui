"""Drop-in Flask Blueprint for BlueFalcon Telegram Bot & VPN Store."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from flask import Blueprint, Flask, current_app, jsonify, render_template, request

from app.db import get_raw_setting, get_settings, set_setting
from app.security import log_audit
from app.telegram_bot import (
    detect_telegram_chat_id,
    get_telegram_config,
    send_backup_to_telegram,
    send_telegram_message,
)
from app.unified_users import PROTOCOL_LABELS, get_unified_user, list_unified_users

from engines.telegram.core.bot import TelegramStoreBot
from engines.telegram.core.db import (
    DEFAULT_DB_PATH,
    adjust_customer_balance,
    delete_addon,
    delete_payment_method,
    delete_plan,
    get_store_settings,
    get_store_stats,
    init_db,
    list_addons,
    list_customers,
    list_payment_methods,
    list_payments,
    list_plans,
    reorder_plan,
    save_addon,
    save_payment_method,
    save_plan,
    update_store_settings,
)
from engines.telegram.core.i18n import auto_addon_name, auto_plan_name, fmt_usd

PLUGIN_DIR = Path(__file__).resolve().parent


def _bot_db_path() -> Path:
    override = current_app.config.get("BF_TG_BOT_DB_PATH")
    return Path(override) if override else DEFAULT_DB_PATH


def _panel_db_path() -> Path:
    return Path(current_app.config["BF_DB_PATH"])


def create_blueprint(app: Flask) -> Blueprint:
    panel_ext = app.extensions["bluefalcon"]
    login_required = panel_ext["login_required"]
    adapter = panel_ext["unified_adapter"]
    panel_db = Path(app.config["BF_DB_PATH"])
    modules_root = Path(app.config["BF_MODULES_ROOT"])
    bot_db = Path(app.config.get("BF_TG_BOT_DB_PATH") or DEFAULT_DB_PATH)
    init_db(bot_db)

    store_bot = TelegramStoreBot(
        panel_db_path=panel_db,
        modules_root=modules_root,
        adapter=adapter,
        bot_db_path=bot_db,
    )
    panel_ext["tg_store_bot"] = store_bot
    if not app.config.get("TESTING", False):
        store_bot.start()

    bp = Blueprint(
        "plugin_telegram",
        __name__,
        template_folder=str(PLUGIN_DIR / "templates"),
    )

    def _get_bot() -> TelegramStoreBot:
        return current_app.extensions["bluefalcon"]["tg_store_bot"]

    @bp.route("/")
    @login_required
    def index():
        p_db = _panel_db_path()
        b_db = _bot_db_path()
        p_settings = get_settings(p_db)
        tg_cfg = get_telegram_config(p_db)
        store = get_store_settings(b_db)
        stats = get_store_stats(b_db)
        installed_protos = adapter.installed_protocols()
        xray_choices = adapter.list_xray_inbound_choices() if "xray" in installed_protos else []

        try:
            trial_protos = json.loads(store.get("trial_protocols") or "[]")
        except Exception:
            trial_protos = []
        try:
            trial_xinb = json.loads(store.get("trial_xray_inbounds") or "[]")
        except Exception:
            trial_xinb = []
        try:
            custom_protos = json.loads(store.get("custom_protocols") or "[]")
        except Exception:
            custom_protos = []
        try:
            custom_xinb = json.loads(store.get("custom_xray_inbounds") or "[]")
        except Exception:
            custom_xinb = []

        # Enrich customers with linked VPN usernames
        users_by_id = {
            int(u["id"]): u["display_name"]
            for u in list_unified_users(p_db, adapter, include_traffic=False)
        }
        customers = list_customers(b_db)
        for c in customers:
            c["linked_names"] = [
                users_by_id[uid] for uid in (c.get("linked_user_ids") or []) if uid in users_by_id
            ]

        plans = list_plans(b_db)
        xray_by_key = {str(x.get("key") or ""): str(x.get("remark") or x.get("key") or "") for x in xray_choices}
        for p in plans:
            p["display_en"] = p["name_en"] or auto_plan_name(p["data_gb"], p["days"], "en", int(p.get("max_devices") or 0))
            p["display_fa"] = p["name_fa"] or auto_plan_name(p["data_gb"], p["days"], "fa", int(p.get("max_devices") or 0))
            p["price_usd_fmt"] = fmt_usd(p["price_usd"]) if float(p.get("price_usd") or 0) > 0 else ""
            xinb = p.get("xray_inbounds") or []
            p["inbound_labels"] = [xray_by_key.get(k, k) for k in xinb] if xinb else []
        addons = list_addons(b_db)
        for a in addons:
            a["display_en"] = a["name_en"] or auto_addon_name(a["kind"], a["amount"], "en")
            a["display_fa"] = a["name_fa"] or auto_addon_name(a["kind"], a["amount"], "fa")
            a["price_usd_fmt"] = fmt_usd(a["price_usd"]) if float(a.get("price_usd") or 0) > 0 else ""
        pay_methods = list_payment_methods(b_db)

        return render_template(
            "telegram.html",
            settings=p_settings,
            tg_cfg=tg_cfg,
            tg_token_set=bool(tg_cfg["bot_token"]),
            store=store,
            stats=stats,
            plans=plans,
            addons=addons,
            payment_methods=pay_methods,
            payments=list_payments(b_db, limit=60),
            customers=customers,
            installed_protocols=installed_protos,
            xray_installed=("xray" in installed_protos),
            protocol_labels=PROTOCOL_LABELS,
            xray_inbounds_choices=xray_choices,
            trial_protos=trial_protos,
            trial_xinb=trial_xinb,
            custom_protos=custom_protos,
            custom_xinb=custom_xinb,
        )

    @bp.route("/api/setup", methods=["POST"])
    @login_required
    def api_save_setup():
        p_db = _panel_db_path()
        b_db = _bot_db_path()
        payload = request.get_json(silent=True) or {}

        # Panel core Telegram credentials
        enabled = bool(payload.get("tg_enabled"))
        chat_id = str(payload.get("tg_chat_id") or "").strip()
        raw_tok = str(payload.get("tg_bot_token") or "").strip()
        existing_tok = get_raw_setting(p_db, "tg_bot_token", "").strip()
        eff_tok = raw_tok or existing_tok

        if enabled and (not eff_tok or not chat_id):
            return jsonify(
                {"ok": False, "error": "Enter both Bot Token and Admin Chat ID before enabling."}
            ), 400

        if raw_tok:
            set_setting(p_db, "tg_bot_token", raw_tok)
        set_setting(p_db, "tg_chat_id", chat_id)
        set_setting(p_db, "tg_enabled", "1" if enabled else "0")

        # Update notification keys only if explicitly provided (also supported via /api/notifications)
        if "tg_alert_security" in payload:
            set_setting(p_db, "tg_alert_security", "1" if payload.get("tg_alert_security") else "0")
        if "tg_alert_service" in payload:
            set_setting(p_db, "tg_alert_service", "1" if payload.get("tg_alert_service") else "0")
        if "tg_alert_resources" in payload:
            set_setting(p_db, "tg_alert_resources", "1" if payload.get("tg_alert_resources") else "0")
        if "tg_auto_backup" in payload:
            auto_bkp = str(payload.get("tg_auto_backup") or "off").strip().lower()
            if auto_bkp not in {"off", "daily", "weekly"}:
                auto_bkp = "off"
            set_setting(p_db, "tg_auto_backup", auto_bkp)
        if "device_limit_action" in payload:
            dev_act = str(payload.get("device_limit_action") or "pause").strip().lower()
            if dev_act in {"pause", "warn"}:
                set_setting(p_db, "device_limit_action", dev_act)

        # Store settings updated ONLY when explicitly supplied (so Bot tab saves never clobber Store tab)
        store_upd: dict[str, Any] = {}
        if "store_enabled" in payload:
            store_upd["store_enabled"] = "1" if payload.get("store_enabled") else "0"
        if "support_username" in payload:
            store_upd["support_username"] = str(payload.get("support_username") or "").strip()
        if "welcome_en" in payload:
            store_upd["welcome_en"] = str(payload.get("welcome_en") or "").strip() or "BlueFalcon VPN"
        if "welcome_fa" in payload:
            store_upd["welcome_fa"] = str(payload.get("welcome_fa") or "").strip() or "فروشگاه VPN بلوفالکون"
        if "public_origin" in payload:
            store_upd["public_origin"] = str(payload.get("public_origin") or "").strip().rstrip("/")
        if "trial_enabled" in payload:
            store_upd["trial_enabled"] = "1" if payload.get("trial_enabled") else "0"
        if "trial_mb" in payload:
            store_upd["trial_mb"] = str(max(10, int(float(payload.get("trial_mb") or 500))))
        if "trial_days" in payload:
            store_upd["trial_days"] = str(max(1, int(payload.get("trial_days") or 1)))
        if "trial_protocols" in payload and isinstance(payload.get("trial_protocols"), list):
            store_upd["trial_protocols"] = payload["trial_protocols"]
        if "trial_xray_inbounds" in payload and isinstance(payload.get("trial_xray_inbounds"), list):
            store_upd["trial_xray_inbounds"] = payload["trial_xray_inbounds"]
        if "ref_enabled" in payload:
            store_upd["ref_enabled"] = "1" if payload.get("ref_enabled") else "0"
        if "ref_percent" in payload:
            store_upd["ref_percent"] = str(max(0.0, min(100.0, float(payload.get("ref_percent") or 0))))
        if "ref_fixed_toman" in payload:
            store_upd["ref_fixed_toman"] = str(max(0, int(round(float(payload.get("ref_fixed_toman") or 0)))))
        if store_upd:
            update_store_settings(b_db, store_upd)
        if not current_app.config.get("TESTING", False) and enabled:
            _get_bot().start()
        log_audit(p_db, "telegram_setup", f"Updated Telegram Bot settings (enabled={enabled})")
        return jsonify({"ok": True, "message": "Bot settings saved."})

    @bp.route("/api/store-settings", methods=["POST"])
    @login_required
    def api_save_store_settings():
        p_db = _panel_db_path()
        b_db = _bot_db_path()
        payload = request.get_json(silent=True) or {}

        store_upd: dict[str, Any] = {}
        if "store_enabled" in payload:
            store_upd["store_enabled"] = "1" if payload.get("store_enabled") else "0"
        if "support_username" in payload:
            store_upd["support_username"] = str(payload.get("support_username") or "").strip()
        if "welcome_en" in payload:
            store_upd["welcome_en"] = str(payload.get("welcome_en") or "").strip() or "BlueFalcon VPN"
        if "welcome_fa" in payload:
            store_upd["welcome_fa"] = str(payload.get("welcome_fa") or "").strip() or "فروشگاه VPN بلوفالکون"
        if "public_origin" in payload:
            store_upd["public_origin"] = str(payload.get("public_origin") or "").strip().rstrip("/")
        if store_upd:
            update_store_settings(b_db, store_upd)

        if "device_limit_action" in payload:
            dev_act = str(payload.get("device_limit_action") or "pause").strip().lower()
            if dev_act in {"pause", "warn"}:
                set_setting(p_db, "device_limit_action", dev_act)

        store_on = get_store_settings(b_db).get("store_enabled", "0") == "1"
        tg_cfg = get_telegram_config(p_db)
        if not current_app.config.get("TESTING", False) and tg_cfg.get("enabled") and store_on:
            _get_bot().start()

        log_audit(p_db, "telegram_store_settings", f"Updated Store Bot settings (enabled={store_on})")
        return jsonify({"ok": True, "store_enabled": store_on, "message": "Store Bot settings saved."})

    @bp.route("/api/notifications", methods=["POST"])
    @login_required
    def api_save_notifications():
        p_db = _panel_db_path()
        payload = request.get_json(silent=True) or {}
        set_setting(p_db, "tg_alert_security", "1" if payload.get("tg_alert_security") else "0")
        set_setting(p_db, "tg_alert_service", "1" if payload.get("tg_alert_service") else "0")
        set_setting(p_db, "tg_alert_resources", "1" if payload.get("tg_alert_resources") else "0")
        if "tg_alert_filter" in payload:
            set_setting(p_db, "filter_notify_telegram", "1" if payload.get("tg_alert_filter") else "0")
        auto_bkp = str(payload.get("tg_auto_backup") or "off").strip().lower()
        if auto_bkp not in {"off", "daily", "weekly"}:
            auto_bkp = "off"
        set_setting(p_db, "tg_auto_backup", auto_bkp)
        log_audit(p_db, "telegram_notifications", f"Updated Telegram notifications (backup={auto_bkp})")
        return jsonify({"ok": True, "message": "Notification settings saved."})

    @bp.route("/api/store-promos", methods=["POST"])
    @login_required
    def api_save_store_promos():
        b_db = _bot_db_path()
        payload = request.get_json(silent=True) or {}
        try:
            trial_mb = max(10, int(float(payload.get("trial_mb") or 500)))
            trial_days = max(1, int(payload.get("trial_days") or 1))
            ref_pct = max(0.0, min(100.0, float(payload.get("ref_percent") or 0)))
            ref_fixed = max(0, int(round(float(payload.get("ref_fixed_toman") or 0))))
        except (TypeError, ValueError):
            return jsonify({"ok": False, "error": "Invalid numeric values."}), 400
        xray_on = "xray" in adapter.installed_protocols()
        update_store_settings(
            b_db,
            {
                "trial_enabled": "1" if payload.get("trial_enabled") else "0",
                "trial_mb": str(trial_mb),
                "trial_days": str(trial_days),
                "trial_protocols": ["xray"] if xray_on else [],
                "trial_xray_inbounds": payload.get("trial_xray_inbounds") if isinstance(payload.get("trial_xray_inbounds"), list) else [],
                "ref_enabled": "1" if payload.get("ref_enabled") else "0",
                "ref_percent": str(ref_pct),
                "ref_fixed_toman": str(ref_fixed),
            },
        )
        return jsonify({"ok": True, "message": "Free Trial & Referral settings saved."})

    @bp.route("/api/custom-builder", methods=["POST"])
    @login_required
    def api_save_custom_builder():
        b_db = _bot_db_path()
        payload = request.get_json(silent=True) or {}
        try:
            p_gb = max(0, int(round(float(payload.get("custom_price_per_gb") or 0))))
            p_day = max(0, int(round(float(payload.get("custom_price_per_day") or 0))))
            ext_pct = max(0.0, min(500.0, float(payload.get("custom_extra_device_pct") or 0)))
            min_gb = max(1, int(float(payload.get("custom_min_gb") or 10)))
            max_gb = max(min_gb, int(float(payload.get("custom_max_gb") or 500)))
            min_d = max(1, int(payload.get("custom_min_days") or 7))
            max_d = max(min_d, int(payload.get("custom_max_days") or 365))
        except (TypeError, ValueError):
            return jsonify({"ok": False, "error": "Invalid numeric values."}), 400
        xray_on = "xray" in adapter.installed_protocols()
        update_store_settings(
            b_db,
            {
                "custom_enabled": "1" if payload.get("custom_enabled") else "0",
                "custom_protocols": ["xray"] if xray_on else [],
                "custom_xray_inbounds": payload.get("custom_xray_inbounds") if isinstance(payload.get("custom_xray_inbounds"), list) else [],
                "custom_price_per_gb": str(p_gb),
                "custom_price_per_day": str(p_day),
                "custom_extra_device_pct": str(ext_pct),
                "custom_min_gb": str(min_gb),
                "custom_max_gb": str(max_gb),
                "custom_min_days": str(min_d),
                "custom_max_days": str(max_d),
            },
        )
        return jsonify({"ok": True, "message": "Custom Plan Builder settings saved."})

    @bp.route("/api/payment-methods", methods=["GET", "POST"])
    @login_required
    def api_payment_methods():
        b_db = _bot_db_path()
        if request.method == "GET":
            return jsonify({"ok": True, "methods": list_payment_methods(b_db)})
        payload = request.get_json(silent=True) or {}
        acc = str(payload.get("account_number") or "").strip()
        if not acc:
            return jsonify({"ok": False, "error": "Enter Card Number or Wallet Address."}), 400
        mid_raw = payload.get("id")
        try:
            mid = int(mid_raw) if mid_raw else None
        except (TypeError, ValueError):
            mid = None
        m = save_payment_method(b_db, payload, method_id=mid)
        return jsonify({"ok": True, "method": m})

    @bp.route("/api/payment-methods/<int:method_id>/delete", methods=["POST"])
    @login_required
    def api_payment_method_delete(method_id: int):
        ok = delete_payment_method(_bot_db_path(), method_id)
        return jsonify({"ok": ok}), (200 if ok else 404)

    @bp.route("/api/payments-config", methods=["POST"])
    @login_required
    def api_save_payments_config():
        b_db = _bot_db_path()
        payload = request.get_json(silent=True) or {}
        try:
            rate = max(100, int(round(float(payload.get("usd_to_toman") or 65000))))
            min_irt = max(0, int(round(float(payload.get("min_topup_toman") or 20000))))
            min_usd = max(0.0, round(float(payload.get("min_topup_usd") or 1), 2))
        except (TypeError, ValueError):
            return jsonify({"ok": False, "error": "Invalid numeric values."}), 400
        update_store_settings(
            b_db,
            {
                "usd_to_toman": str(rate),
                "min_topup_toman": str(min_irt),
                "min_topup_usd": str(min_usd),
                "payment_info_irt": str(payload.get("payment_info_irt") or "").strip(),
                "payment_info_usd": str(payload.get("payment_info_usd") or "").strip(),
            },
        )
        return jsonify({"ok": True, "message": "Payment settings saved."})

    @bp.route("/api/detect", methods=["POST"])
    @login_required
    def api_detect():
        p_db = _panel_db_path()
        payload = request.get_json(silent=True) or {}
        token = str(payload.get("tg_bot_token") or "").strip() or get_raw_setting(p_db, "tg_bot_token", "").strip()
        ok, info, err = detect_telegram_chat_id(token)
        if not ok:
            return jsonify({"ok": False, "error": err}), 400
        return jsonify({"ok": True, **info})

    @bp.route("/api/test", methods=["POST"])
    @login_required
    def api_test():
        p_db = _panel_db_path()
        payload = request.get_json(silent=True) or {}
        token = str(payload.get("tg_bot_token") or "").strip() or get_raw_setting(p_db, "tg_bot_token", "").strip()
        chat_id = str(payload.get("tg_chat_id") or "").strip() or get_raw_setting(p_db, "tg_chat_id", "").strip()
        server = get_settings(p_db).get("server_name", "BlueFalcon VPS")
        ok, err = send_telegram_message(
            token,
            chat_id,
            f"✅ <b>BlueFalcon Telegram Bot Connected!</b>\n<b>Server:</b> {server}\nStore bot, alerts & backups are ready.",
        )
        if not ok:
            return jsonify({"ok": False, "error": err or "Could not send test message."}), 400
        return jsonify({"ok": True, "message": "Test message sent! Check Telegram."})

    @bp.route("/api/backup-now", methods=["POST"])
    @login_required
    def api_backup_now():
        ok, msg = send_backup_to_telegram(
            _panel_db_path(),
            Path(current_app.config["BF_MODULES_ROOT"]),
            panel_version=str(current_app.config.get("BF_VERSION") or ""),
        )
        return jsonify({"ok": ok, ("message" if ok else "error"): msg}), (200 if ok else 400)

    # ---- Plans CRUD ----
    @bp.route("/api/plans", methods=["GET", "POST"])
    @login_required
    def api_plans():
        b_db = _bot_db_path()
        if request.method == "GET":
            return jsonify({"ok": True, "plans": list_plans(b_db)})
        payload = dict(request.get_json(silent=True) or {})
        if "xray" in adapter.installed_protocols():
            payload["protocols"] = ["xray"]
        plan_id = payload.get("id")
        try:
            pid = int(plan_id) if plan_id else None
        except (TypeError, ValueError):
            pid = None
        plan = save_plan(b_db, payload, plan_id=pid)
        return jsonify({"ok": True, "plan": plan})

    @bp.route("/api/plans/<int:plan_id>/delete", methods=["POST"])
    @login_required
    def api_plan_delete(plan_id: int):
        ok = delete_plan(_bot_db_path(), plan_id)
        return jsonify({"ok": ok}), (200 if ok else 404)

    @bp.route("/api/plans/<int:plan_id>/move", methods=["POST"])
    @login_required
    def api_plan_move(plan_id: int):
        payload = request.get_json(silent=True) or {}
        direction = "up" if str(payload.get("direction") or "").lower() == "up" else "down"
        ok = reorder_plan(_bot_db_path(), plan_id, direction)
        return jsonify({"ok": ok}), (200 if ok else 404)

    # ---- Add-Ons CRUD ----
    @bp.route("/api/addons", methods=["GET", "POST"])
    @login_required
    def api_addons():
        b_db = _bot_db_path()
        if request.method == "GET":
            return jsonify({"ok": True, "addons": list_addons(b_db)})
        payload = request.get_json(silent=True) or {}
        aid_raw = payload.get("id")
        try:
            aid = int(aid_raw) if aid_raw else None
        except (TypeError, ValueError):
            aid = None
        addon = save_addon(b_db, payload, addon_id=aid)
        return jsonify({"ok": True, "addon": addon})

    @bp.route("/api/addons/<int:addon_id>/delete", methods=["POST"])
    @login_required
    def api_addon_delete(addon_id: int):
        ok = delete_addon(_bot_db_path(), addon_id)
        return jsonify({"ok": ok}), (200 if ok else 404)

    # ---- Payment Approvals ----
    @bp.route("/api/payments/<int:payment_id>/decide", methods=["POST"])
    @login_required
    def api_payment_decide(payment_id: int):
        payload = request.get_json(silent=True) or {}
        approve = bool(payload.get("approve"))
        note = str(payload.get("note") or "").strip()
        override_raw = payload.get("amount_toman")
        override_amt: int | None = None
        if override_raw not in (None, ""):
            try:
                override_amt = max(0, int(round(float(override_raw))))
            except (TypeError, ValueError):
                return jsonify({"ok": False, "error": "Invalid amount."}), 400
        ok, pay = _get_bot().process_payment_decision(
            payment_id,
            approve=approve,
            override_amount_toman=override_amt,
            admin_note=note,
        )
        if not ok:
            return jsonify({"ok": False, "error": "Payment not found or already decided."}), 400
        return jsonify({"ok": True, "payment": pay})

    # ---- Customer Balance & Broadcast ----
    @bp.route("/api/customers/<int:tg_id>/balance", methods=["POST"])
    @login_required
    def api_customer_balance(tg_id: int):
        payload = request.get_json(silent=True) or {}
        try:
            delta = int(round(float(payload.get("delta_toman") or 0)))
        except (TypeError, ValueError):
            return jsonify({"ok": False, "error": "Invalid balance delta."}), 400
        note = str(payload.get("note") or "").strip() or f"Panel adjustment ({delta:+,} Toman)"
        ok, new_bal = adjust_customer_balance(
            _bot_db_path(),
            tg_id,
            delta,
            order_kind="admin_adjust",
            item_name=note,
        )
        if not ok:
            return jsonify({"ok": False, "error": "Customer not found."}), 404
        return jsonify({"ok": True, "balance_toman": new_bal})

    @bp.route("/api/broadcast", methods=["POST"])
    @login_required
    def api_broadcast():
        payload = request.get_json(silent=True) or {}
        text = str(payload.get("text") or "").strip()
        if not text:
            return jsonify({"ok": False, "error": "Enter a message to broadcast."}), 400
        sent, total = _get_bot().broadcast_message(text)
        return jsonify({"ok": True, "sent": sent, "total": total})

    return bp
