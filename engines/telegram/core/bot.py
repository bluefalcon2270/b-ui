"""Interactive Bilingual Telegram VPN Store & Admin Bot Engine for BlueFalcon UI.

Zero external pip dependencies — runs a lightweight background long-polling loop
using stdlib HTTP (with curl -4 fallback on Linux) and bridges directly into
BlueFalcon UI's Unified Users & ProtocolAdapter.
"""

from __future__ import annotations

import html
import json
import os
import secrets
import shutil
import string
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

import psutil

from app.db import get_raw_setting, get_settings
from app.telegram_bot import TELEGRAM_API_BASE, _post_json, get_telegram_config
from app.unified_users import (
    BYTES_PER_GB,
    PROTOCOL_LABELS,
    ProtocolAdapter,
    create_unified_user,
    generate_qr_png,
    get_unified_user,
    get_unified_user_vpn_password,
    list_unified_users,
    rename_unified_user,
    set_unified_user_status,
    update_unified_user,
    validate_password_for_protocols,
    validate_username_for_protocols,
    verify_portal_user,
)

from .db import (
    DEFAULT_DB_PATH,
    adjust_customer_balance,
    calc_custom_plan_price_toman,
    count_referrals,
    create_payment,
    decide_payment,
    effective_price_toman,
    get_addon,
    get_customer,
    get_linked_user_ids,
    get_payment,
    get_plan,
    get_store_settings,
    get_store_stats,
    init_db,
    is_user_linked,
    link_vpn_account,
    list_addons,
    list_customer_orders,
    list_customers,
    list_payment_methods,
    list_payments,
    list_plans,
    mark_trial_used,
    prune_stale_link,
    set_customer_state,
    set_payment_admin_msg,
    set_store_setting,
    unlink_vpn_account,
    update_customer_prefs,
    upsert_customer,
    usd_to_toman_int,
)
from .i18n import (
    auto_plan_name,
    fmt_data_gb,
    fmt_devices,
    fmt_duration,
    fmt_item_price,
    fmt_money,
    fmt_usd,
    item_name,
    progress_bar,
    tr,
)


def _esc(val: Any) -> str:
    return html.escape(str(val or ""), quote=True)


def _upload_multipart(
    url: str,
    fields: dict[str, str],
    file_field: str,
    filename: str,
    file_bytes: bytes,
    content_type: str = "application/octet-stream",
    timeout: float = 30.0,
) -> tuple[bool, dict[str, Any], str]:
    boundary = f"----BlueFalconTg{uuid.uuid4().hex}"
    chunks: list[bytes] = []
    for k, v in fields.items():
        chunks.append(f"--{boundary}\r\n".encode("utf-8"))
        chunks.append(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode("utf-8"))
        chunks.append(f"{v}\r\n".encode("utf-8"))
    chunks.append(f"--{boundary}\r\n".encode("utf-8"))
    chunks.append(
        f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"\r\n'
        f"Content-Type: {content_type}\r\n\r\n".encode("utf-8")
    )
    chunks.append(file_bytes)
    chunks.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    body = b"".join(chunks)

    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "User-Agent": "BlueFalconPanel/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if data.get("ok"):
                return True, data, ""
            return False, data, str(data.get("description") or "Telegram upload error")
    except urllib.error.HTTPError as exc:
        try:
            data = json.loads(exc.read().decode("utf-8", errors="replace"))
            return False, data, str(data.get("description") or f"HTTP {exc.code}")
        except Exception:
            return False, {}, f"HTTP {exc.code}"
    except Exception as exc:
        return False, {}, str(exc)


class TelegramStoreBot:
    """Full interactive Telegram VPN Store & Admin Bot."""

    def __init__(
        self,
        panel_db_path: Path,
        modules_root: Path,
        adapter: ProtocolAdapter,
        bot_db_path: Path = DEFAULT_DB_PATH,
    ):
        self.panel_db_path = Path(panel_db_path)
        self.modules_root = Path(modules_root)
        self.adapter = adapter
        self.bot_db_path = Path(bot_db_path)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._offset = 0
        self._bot_username_cache = ""
        self._detected_ip_cache = ""

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def is_engine_installed(self) -> bool:
        return (self.modules_root / "telegram" / "data" / ".installed").is_file() or (
            self.bot_db_path.parent / ".installed"
        ).is_file()

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.is_running():
            return
        init_db(self.bot_db_path)
        try:
            self._offset = int(get_store_settings(self.bot_db_path).get("last_update_id") or 0)
        except (TypeError, ValueError):
            self._offset = 0
        self._stop.clear()
        self._thread = threading.Thread(target=self._poll_loop, name="bf-tg-store-bot", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _get_token_and_admin(self) -> tuple[str, str, bool]:
        cfg = get_telegram_config(self.panel_db_path)
        store = get_store_settings(self.bot_db_path)
        active = bool(cfg["enabled"] and cfg["bot_token"] and store.get("store_enabled", "1") == "1")
        return cfg["bot_token"], cfg["chat_id"], active

    def _poll_loop(self) -> None:
        self._stop.wait(4)
        while not self._stop.is_set():
            try:
                token, _admin, active = self._get_token_and_admin()
                if not active or not self.is_engine_installed():
                    self._stop.wait(5)
                    continue
                if not self._bot_username_cache:
                    self._refresh_bot_username(token)
                ok, data, _err = self.api_call(
                    token,
                    "getUpdates",
                    {
                        "offset": self._offset + 1 if self._offset else 0,
                        "timeout": 20,
                        "allowed_updates": ["message", "callback_query"],
                    },
                    timeout=26.0,
                )
                if ok:
                    updates = data.get("result") or []
                    for upd in updates:
                        uid = int(upd.get("update_id") or 0)
                        if uid > self._offset:
                            self._offset = uid
                            set_store_setting(self.bot_db_path, "last_update_id", str(uid))
                        try:
                            self.handle_update(upd)
                        except Exception:
                            pass
                else:
                    self._stop.wait(4)
            except Exception:
                self._stop.wait(5)

    def _refresh_bot_username(self, token: str) -> str:
        if not token:
            return ""
        ok, data, _ = self.api_call(token, "getMe", {})
        if ok:
            uname = str((data.get("result") or {}).get("username") or "").strip()
            if uname:
                self._bot_username_cache = uname
                set_store_setting(self.bot_db_path, "bot_username", uname)
                return uname
        return get_store_settings(self.bot_db_path).get("bot_username", "")

    # ------------------------------------------------------------------
    # Low-Level Telegram API Wrappers (Mockable in Tests)
    # ------------------------------------------------------------------
    def api_call(
        self,
        token: str,
        method: str,
        payload: dict[str, Any] | None = None,
        timeout: float = 12.0,
    ) -> tuple[bool, dict[str, Any], str]:
        if not token:
            return False, {}, "Missing bot token"
        url = f"{TELEGRAM_API_BASE}/bot{token.strip()}/{method}"
        return _post_json(url, payload or {}, timeout=timeout)

    def send_message(
        self,
        chat_id: int | str,
        text: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        token = get_telegram_config(self.panel_db_path)["bot_token"]
        payload: dict[str, Any] = {
            "chat_id": str(chat_id),
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        if reply_markup:
            payload["reply_markup"] = reply_markup
        _ok, data, _ = self.api_call(token, "sendMessage", payload)
        return data.get("result") or {}

    def edit_message(
        self,
        chat_id: int | str,
        message_id: int,
        text: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> None:
        token = get_telegram_config(self.panel_db_path)["bot_token"]
        payload: dict[str, Any] = {
            "chat_id": str(chat_id),
            "message_id": int(message_id),
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        if reply_markup:
            payload["reply_markup"] = reply_markup
        ok, _, _ = self.api_call(token, "editMessageText", payload)
        if not ok:
            self.send_message(chat_id, text, reply_markup=reply_markup)

    def edit_caption(
        self,
        chat_id: int | str,
        message_id: int,
        caption: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> None:
        token = get_telegram_config(self.panel_db_path)["bot_token"]
        payload: dict[str, Any] = {
            "chat_id": str(chat_id),
            "message_id": int(message_id),
            "caption": caption[:1000],
            "parse_mode": "HTML",
        }
        if reply_markup:
            payload["reply_markup"] = reply_markup
        self.api_call(token, "editMessageCaption", payload)

    def answer_callback(self, callback_id: str, text: str = "", show_alert: bool = False) -> None:
        if not callback_id:
            return
        token = get_telegram_config(self.panel_db_path)["bot_token"]
        self.api_call(
            token,
            "answerCallbackQuery",
            {"callback_query_id": callback_id, "text": text[:200], "show_alert": bool(show_alert)},
        )

    def send_photo_bytes(
        self,
        chat_id: int | str,
        filename: str,
        png_bytes: bytes,
        caption: str = "",
        reply_markup: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        token = get_telegram_config(self.panel_db_path)["bot_token"]
        if not token:
            return {}
        fields: dict[str, str] = {"chat_id": str(chat_id), "parse_mode": "HTML"}
        if caption:
            fields["caption"] = caption[:1000]
        if reply_markup:
            fields["reply_markup"] = json.dumps(reply_markup)
        url = f"{TELEGRAM_API_BASE}/bot{token.strip()}/sendPhoto"
        _ok, data, _ = _upload_multipart(url, fields, "photo", filename, png_bytes, "image/png")
        return data.get("result") or {}

    def send_photo_file_id(
        self,
        chat_id: int | str,
        file_id: str,
        caption: str = "",
        reply_markup: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        token = get_telegram_config(self.panel_db_path)["bot_token"]
        payload: dict[str, Any] = {
            "chat_id": str(chat_id),
            "photo": file_id,
            "caption": caption[:1000],
            "parse_mode": "HTML",
        }
        if reply_markup:
            payload["reply_markup"] = reply_markup
        _ok, data, _ = self.api_call(token, "sendPhoto", payload)
        return data.get("result") or {}

    def send_document_bytes(
        self,
        chat_id: int | str,
        filename: str,
        file_bytes: bytes,
        caption: str = "",
    ) -> dict[str, Any]:
        token = get_telegram_config(self.panel_db_path)["bot_token"]
        if not token:
            return {}
        fields: dict[str, str] = {"chat_id": str(chat_id), "parse_mode": "HTML"}
        if caption:
            fields["caption"] = caption[:1000]
        url = f"{TELEGRAM_API_BASE}/bot{token.strip()}/sendDocument"
        _ok, data, _ = _upload_multipart(url, fields, "document", filename, file_bytes, "text/plain")
        return data.get("result") or {}

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _is_admin(self, tg_id: int) -> bool:
        admin_cid = get_telegram_config(self.panel_db_path)["chat_id"]
        return bool(admin_cid and str(tg_id) == str(admin_cid))

    def _public_origin(self) -> str:
        store = get_store_settings(self.bot_db_path)
        origin = (store.get("public_origin") or "").strip().rstrip("/")
        if origin:
            return origin
        ps = get_settings(self.panel_db_path)
        domain = (ps.get("panel_domain") or ps.get("ssl_domain") or "").strip()
        ssl_on = (ps.get("panel_ssl_enabled") == "1" or ps.get("ssl_enabled") == "1")
        port = str(ps.get("panel_port") or "2020").strip()
        if domain and ssl_on:
            return f"https://{domain}" if port == "443" else f"https://{domain}:{port}"
        ip = self._detect_public_ip()
        return f"http://{ip}:{port}" if ip else f"http://127.0.0.1:{port}"

    def _detect_public_ip(self) -> str:
        # 1. Check saved public_ip inside installed VPN tool settings (preferred for panel port)
        for proto in ("xray", "openvpn", "wireguard", "amneziawg"):
            try:
                ov = self.adapter.get_tool_overview(proto) or {}
                st = ov.get("settings") if isinstance(ov.get("settings"), dict) else {}
                for cand in (st.get("public_ip"), ov.get("public_ip"), st.get("share_address")):
                    host = str(cand or "").strip()
                    if host and host not in ("127.0.0.1", "localhost", "0.0.0.0", "::1"):
                        return host
            except Exception:
                pass
        # 2. Cached external public IPv4 lookup fallback
        if self._detected_ip_cache:
            return self._detected_ip_cache
        for url in ("https://api.ipify.org", "https://icanhazip.com"):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "BlueFalconPanel/1.0"})
                with urllib.request.urlopen(req, timeout=2.5) as resp:
                    ip = resp.read().decode("utf-8", errors="ignore").strip()
                    if ip and len(ip) <= 45 and ip not in ("127.0.0.1", "0.0.0.0", "::1") and " " not in ip:
                        self._detected_ip_cache = ip
                        return ip
            except Exception:
                continue
        return ""

    def _kb(self, rows: list[list[Any]]) -> dict[str, Any]:
        keyboard: list[list[dict[str, Any]]] = []
        for row in rows:
            if not row:
                continue
            built_row: list[dict[str, Any]] = []
            for item in row:
                if isinstance(item, dict):
                    btn = dict(item)
                elif len(item) >= 3:
                    lbl, cb, style = item[0], item[1], item[2]
                    btn = {"text": str(lbl), "callback_data": str(cb)}
                    if style in ("primary", "success", "danger"):
                        btn["style"] = style
                else:
                    lbl, cb = item[0], item[1]
                    btn = {"text": str(lbl), "callback_data": str(cb)}
                built_row.append(btn)
            if built_row:
                keyboard.append(built_row)
        return {"inline_keyboard": keyboard}

    def _support_url(self, settings: dict[str, str]) -> str:
        raw = (settings.get("support_username") or "").strip()
        if not raw:
            return ""
        if raw.startswith(("http://", "https://")):
            return raw
        return f"https://t.me/{raw.lstrip('@')}"

    def _generate_random_credentials(self, cust: dict[str, Any], protocols: list[str]) -> tuple[str, str]:
        existing = {
            u["username"].lower()
            for u in list_unified_users(self.panel_db_path, self.adapter, include_traffic=False)
        }
        base = "".join(ch for ch in (cust.get("tg_username") or "").lower() if ch.isalnum() or ch in "_-")[:20]
        if not base or not base[0].isalnum():
            base = "user"
        candidate = base
        if candidate.lower() in existing or validate_username_for_protocols(candidate, protocols):
            idx = 1
            while f"{base}{idx:02d}".lower() in existing:
                idx += 1
            candidate = f"{base}{idx:02d}"
        alphabet = string.ascii_lowercase + string.digits
        pw = "".join(secrets.choice(alphabet) for _ in range(10))
        return candidate, pw

    def _format_protos(self, protos: list[str]) -> str:
        if not protos:
            return "—"
        return ", ".join(PROTOCOL_LABELS.get(p, p) for p in protos)

    # ------------------------------------------------------------------
    # Update Dispatcher
    # ------------------------------------------------------------------
    def handle_update(self, update: dict[str, Any]) -> None:
        if "callback_query" in update:
            self._handle_callback(update["callback_query"])
        elif "message" in update:
            self._handle_message(update["message"])

    def _handle_message(self, msg: dict[str, Any]) -> None:
        chat = msg.get("chat") or {}
        if chat.get("type") and chat.get("type") != "private":
            return
        user = msg.get("from") or chat
        tg_id = int(user.get("id") or 0)
        if not tg_id:
            return
        full_name = " ".join(p for p in [user.get("first_name"), user.get("last_name")] if p).strip()
        tg_username = str(user.get("username") or "").strip()
        text = str(msg.get("text") or "").strip()

        ref_by: int | None = None
        if text.startswith("/start"):
            parts = text.split(maxsplit=1)
            if len(parts) > 1 and parts[1].startswith("ref_"):
                try:
                    ref_by = int(parts[1][4:].strip())
                except ValueError:
                    ref_by = None

        cust = upsert_customer(
            self.bot_db_path,
            tg_id,
            tg_username=tg_username,
            full_name=full_name,
            referred_by=ref_by,
        )

        if text.startswith("/start") or text.startswith("/menu"):
            set_customer_state(self.bot_db_path, tg_id, "", {})
            if not cust.get("lang"):
                self._show_lang_picker(tg_id, onboarding=True)
                return
            if not cust.get("currency"):
                self._show_currency_picker(tg_id, cust["lang"], onboarding=True)
                return
            self._show_main_menu(tg_id, cust)
            return

        if text.startswith("/cancel"):
            set_customer_state(self.bot_db_path, tg_id, "", {})
            lang = cust.get("lang") or "en"
            self.send_message(tg_id, tr(lang, "cancelled"))
            self._show_main_menu(tg_id, cust)
            return

        if not cust.get("lang"):
            self._show_lang_picker(tg_id, onboarding=True)
            return
        if not cust.get("currency"):
            self._show_currency_picker(tg_id, cust["lang"], onboarding=True)
            return

        state = str(cust.get("state") or "")
        sdata = cust.get("state_data") or {}
        if state:
            self._handle_state_input(tg_id, cust, state, sdata, msg)
            return

        self._show_main_menu(tg_id, cust)

    def _handle_callback(self, cb: dict[str, Any]) -> None:
        cb_id = str(cb.get("id") or "")
        user = cb.get("from") or {}
        tg_id = int(user.get("id") or 0)
        msg = cb.get("message") or {}
        msg_id = int(msg.get("message_id") or 0)
        data = str(cb.get("data") or "")
        if not tg_id or not data:
            self.answer_callback(cb_id)
            return

        full_name = " ".join(p for p in [user.get("first_name"), user.get("last_name")] if p).strip()
        cust = upsert_customer(
            self.bot_db_path,
            tg_id,
            tg_username=str(user.get("username") or ""),
            full_name=full_name,
        )
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)

        # Onboarding / Settings: Language & Currency
        if data.startswith("lang:"):
            parts = data.split(":")
            chosen = "fa" if parts[1] == "fa" else "en"
            onboard = len(parts) > 2 and parts[2] == "1"
            cust = update_customer_prefs(self.bot_db_path, tg_id, lang=chosen) or cust
            self.answer_callback(cb_id, tr(chosen, "lang_saved"))
            if onboard or not cust.get("currency"):
                self._show_currency_picker(tg_id, chosen, onboarding=True, edit_msg_id=msg_id)
            else:
                self._show_settings(tg_id, cust, edit_msg_id=msg_id)
            return

        if data.startswith("cur:"):
            parts = data.split(":")
            chosen_cur = "USD" if parts[1] == "USD" else "IRT"
            onboard = len(parts) > 2 and parts[2] == "1"
            cust = update_customer_prefs(self.bot_db_path, tg_id, currency=chosen_cur) or cust
            cur_label = "USD ($)" if chosen_cur == "USD" else ("تومان" if lang == "fa" else "Toman")
            self.answer_callback(cb_id, tr(cust.get("lang") or lang, "cur_saved", cur=cur_label))
            if onboard:
                self._show_main_menu(tg_id, cust, edit_msg_id=msg_id)
            else:
                self._show_settings(tg_id, cust, edit_msg_id=msg_id)
            return

        self.answer_callback(cb_id)

        if data == "home":
            set_customer_state(self.bot_db_path, tg_id, "", {})
            self._show_main_menu(tg_id, cust, edit_msg_id=msg_id)
            return

        if data == "settings":
            set_customer_state(self.bot_db_path, tg_id, "", {})
            self._show_settings(tg_id, cust, edit_msg_id=msg_id)
            return
        if data == "set_lang":
            self._show_lang_picker(tg_id, onboarding=False, edit_msg_id=msg_id)
            return
        if data == "set_cur":
            self._show_currency_picker(tg_id, lang, onboarding=False, edit_msg_id=msg_id)
            return

        if data == "support":
            sup = (settings.get("support_username") or "").strip()
            txt = tr(lang, "support_msg", contact=_esc(sup if sup.startswith("@") else f"@{sup}")) if sup else tr(lang, "support_none")
            self.edit_message(tg_id, msg_id, txt, reply_markup=self._kb([[(tr(lang, "btn_home"), "home")]]))
            return

        # Buy VPN Plans (Protocol-First Store + Custom Plan Builder)
        if data == "buy":
            set_customer_state(self.bot_db_path, tg_id, "", {})
            self._show_products_root(tg_id, cust, edit_msg_id=msg_id)
            return
        if data.startswith("buyproto:"):
            set_customer_state(self.bot_db_path, tg_id, "", {})
            self._show_plans_for_category(tg_id, cust, data.split(":", 1)[1], edit_msg_id=msg_id)
            return
        if data.startswith("plan:"):
            self._show_plan_detail(tg_id, cust, int(data.split(":")[1]), edit_msg_id=msg_id)
            return
        if data.startswith("buyrand:"):
            self._complete_plan_purchase(tg_id, cust, int(data.split(":")[1]), custom_creds=None, edit_msg_id=msg_id)
            return
        if data.startswith("buycust:"):
            pid = int(data.split(":")[1])
            plan = get_plan(self.bot_db_path, pid)
            if not plan:
                self._show_products_root(tg_id, cust, edit_msg_id=msg_id)
                return
            price_toman = effective_price_toman(plan["price_toman"], plan["price_usd"], cur, settings)
            if int(cust["balance_toman"]) < price_toman:
                self._show_insufficient(tg_id, cust, price_toman, edit_msg_id=msg_id)
                return
            set_customer_state(self.bot_db_path, tg_id, "buy_custom_user", {"plan_id": pid})
            self.edit_message(
                tg_id,
                msg_id,
                tr(lang, "ask_custom_user"),
                reply_markup=self._kb([[(tr(lang, "btn_cancel"), "buy", "danger")]]),
            )
            return

        # Custom Plan Builder
        if data.startswith("custstart:"):
            proto = data.split(":", 1)[1]
            self._custom_pick_gb(tg_id, cust, proto, edit_msg_id=msg_id)
            return
        if data.startswith("custgb:"):
            _, proto, gb_s = data.split(":")
            self._custom_pick_days(tg_id, cust, proto, float(gb_s), edit_msg_id=msg_id)
            return
        if data.startswith("custdays:"):
            _, proto, gb_s, d_s = data.split(":")
            gb_v = float(gb_s)
            d_v = int(d_s)
            if proto in ("wireguard", "amneziawg"):
                self._custom_show_summary(tg_id, cust, proto, gb_v, d_v, 1, edit_msg_id=msg_id)
            else:
                self._custom_pick_devices(tg_id, cust, proto, gb_v, d_v, edit_msg_id=msg_id)
            return
        if data.startswith("custdev:"):
            _, proto, gb_s, d_s, dev_s = data.split(":")
            self._custom_show_summary(tg_id, cust, proto, float(gb_s), int(d_s), int(dev_s), edit_msg_id=msg_id)
            return
        if data.startswith("custbuyrand:"):
            _, proto, gb_s, d_s, dev_s = data.split(":")
            self._complete_custom_purchase(tg_id, cust, proto, float(gb_s), int(d_s), int(dev_s), custom_creds=None, edit_msg_id=msg_id)
            return
        if data.startswith("custbuycust:"):
            _, proto, gb_s, d_s, dev_s = data.split(":")
            gb_v, d_v, dev_v = float(gb_s), int(d_s), int(dev_s)
            price_toman = calc_custom_plan_price_toman(gb_v, d_v, dev_v, settings)
            if int(cust["balance_toman"]) < price_toman:
                self._show_insufficient(tg_id, cust, price_toman, edit_msg_id=msg_id)
                return
            set_customer_state(
                self.bot_db_path,
                tg_id,
                "custom_plan_user",
                {"proto": proto, "gb": gb_v, "days": d_v, "devices": dev_v},
            )
            self.edit_message(
                tg_id,
                msg_id,
                tr(lang, "ask_custom_user"),
                reply_markup=self._kb([[(tr(lang, "btn_cancel"), f"buyproto:{proto}", "danger")]]),
            )
            return

        # Free Trial
        if data == "trial":
            self._show_trial(tg_id, cust, edit_msg_id=msg_id)
            return
        if data == "trialrand":
            self._complete_trial(tg_id, cust, custom_creds=None, edit_msg_id=msg_id)
            return
        if data == "trialcust":
            if settings.get("trial_enabled") != "1":
                self.edit_message(tg_id, msg_id, tr(lang, "trial_disabled"), reply_markup=self._kb([[(tr(lang, "btn_home"), "home")]]))
                return
            if int(cust.get("trial_used") or 0):
                self.edit_message(tg_id, msg_id, tr(lang, "trial_used"), reply_markup=self._kb([[(tr(lang, "btn_home"), "home")]]))
                return
            set_customer_state(self.bot_db_path, tg_id, "trial_custom_user", {})
            self.edit_message(
                tg_id,
                msg_id,
                tr(lang, "ask_custom_user"),
                reply_markup=self._kb([[(tr(lang, "btn_cancel"), "home", "danger")]]),
            )
            return

        # My Services & Account Management
        if data == "services":
            set_customer_state(self.bot_db_path, tg_id, "", {})
            self._show_services(tg_id, cust, edit_msg_id=msg_id)
            return
        if data.startswith("svc:"):
            self._show_service_detail(tg_id, cust, int(data.split(":")[1]), edit_msg_id=msg_id)
            return
        if data.startswith("svccfg:"):
            self._deliver_service_configs(tg_id, cust, int(data.split(":")[1]))
            return
        if data.startswith("svcgb:"):
            self._show_addons(tg_id, cust, int(data.split(":")[1]), "traffic", edit_msg_id=msg_id)
            return
        if data.startswith("svcdays:"):
            self._show_addons(tg_id, cust, int(data.split(":")[1]), "days", edit_msg_id=msg_id)
            return
        if data.startswith("buyaddon:"):
            _, uid_s, aid_s = data.split(":")
            self._complete_addon_purchase(tg_id, cust, int(uid_s), int(aid_s), edit_msg_id=msg_id)
            return
        if data.startswith("svccreds:"):
            self._show_service_creds(tg_id, cust, int(data.split(":")[1]), edit_msg_id=msg_id)
            return
        if data.startswith("svcren:"):
            uid = int(data.split(":")[1])
            if not is_user_linked(self.bot_db_path, tg_id, uid):
                return
            u = get_unified_user(self.panel_db_path, self.adapter, uid, include_traffic=False)
            if not u:
                return
            set_customer_state(self.bot_db_path, tg_id, "rename_user", {"uid": uid})
            self.edit_message(
                tg_id,
                msg_id,
                tr(lang, "ask_new_user", username=_esc(u["username"])),
                reply_markup=self._kb([[(tr(lang, "btn_cancel"), f"svccreds:{uid}", "danger")]]),
            )
            return
        if data.startswith("svcpw:"):
            uid = int(data.split(":")[1])
            if not is_user_linked(self.bot_db_path, tg_id, uid):
                return
            u = get_unified_user(self.panel_db_path, self.adapter, uid, include_traffic=False)
            if not u:
                return
            set_customer_state(self.bot_db_path, tg_id, "change_pass", {"uid": uid})
            self.edit_message(
                tg_id,
                msg_id,
                tr(lang, "ask_new_pass", username=_esc(u["username"])),
                reply_markup=self._kb([[(tr(lang, "btn_cancel"), f"svccreds:{uid}", "danger")]]),
            )
            return
        if data.startswith("svcunlink:"):
            uid = int(data.split(":")[1])
            u = get_unified_user(self.panel_db_path, self.adapter, uid, include_traffic=False)
            unlink_vpn_account(self.bot_db_path, tg_id, uid)
            uname = u["username"] if u else f"#{uid}"
            self.edit_message(
                tg_id,
                msg_id,
                tr(lang, "unlinked_ok", username=_esc(uname)),
                reply_markup=self._kb([[(tr(lang, "btn_services"), "services", "primary"), (tr(lang, "btn_home"), "home")]]),
            )
            return

        # Link Existing Account
        if data == "link":
            set_customer_state(self.bot_db_path, tg_id, "link_user", {})
            self.edit_message(
                tg_id,
                msg_id,
                tr(lang, "ask_link_user"),
                reply_markup=self._kb([[(tr(lang, "btn_cancel"), "home", "danger")]]),
            )
            return

        # Wallet & Top-Up
        if data == "wallet":
            set_customer_state(self.bot_db_path, tg_id, "", {})
            self._show_wallet(tg_id, cust, edit_msg_id=msg_id)
            return
        if data == "topup":
            self._show_topup_amounts(tg_id, cust, edit_msg_id=msg_id)
            return
        if data.startswith("tuamt:"):
            raw_amt = float(data.split(":")[1])
            self._start_topup_receipt(tg_id, cust, raw_amt, edit_msg_id=msg_id)
            return
        if data == "tucust":
            cur_unit = "USD" if cur == "USD" else ("تومان" if lang == "fa" else "Toman")
            min_amt = settings.get("min_topup_usd", "1") if cur == "USD" else f"{int(float(settings.get('min_topup_toman') or 20000)):,}"
            set_customer_state(self.bot_db_path, tg_id, "topup_custom_amount", {})
            self.edit_message(
                tg_id,
                msg_id,
                tr(lang, "ask_topup_amount", cur_unit=cur_unit, min_amt=min_amt),
                reply_markup=self._kb([[(tr(lang, "btn_cancel"), "wallet", "danger")]]),
            )
            return

        # Referral
        if data == "referral":
            self._show_referral(tg_id, cust, edit_msg_id=msg_id)
            return

        # Admin Panel Callbacks
        if data.startswith("adm") or data == "admin":
            if not self._is_admin(tg_id):
                return
            self._handle_admin_callback(tg_id, cust, data, msg_id)

    # ------------------------------------------------------------------
    # FSM Text / Photo Input Handler
    # ------------------------------------------------------------------
    def _handle_state_input(
        self,
        tg_id: int,
        cust: dict[str, Any],
        state: str,
        sdata: dict[str, Any],
        msg: dict[str, Any],
    ) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        text = str(msg.get("text") or "").strip()

        # 1. Custom Username & Password on Plan Purchase, Custom Plan, or Trial
        if state in ("buy_custom_user", "trial_custom_user", "custom_plan_user"):
            if state == "buy_custom_user":
                plan = get_plan(self.bot_db_path, int(sdata.get("plan_id") or 0))
                protos = plan["protocols"] if plan else []
            elif state == "custom_plan_user":
                p_one = str(sdata.get("proto") or "")
                protos = [p_one] if p_one and p_one != "bundle" else json.loads(settings.get("custom_protocols") or "[]")
            else:
                protos = json.loads(settings.get("trial_protocols") or "[]")
            err = validate_username_for_protocols(text, protos)
            if err:
                self.send_message(tg_id, f"❌ {_esc(err)}\n\n{tr(lang, 'ask_custom_user')}")
                return
            existing = {
                u["username"].lower()
                for u in list_unified_users(self.panel_db_path, self.adapter, include_traffic=False)
            }
            if text.lower() in existing:
                self.send_message(tg_id, f"❌ Username <code>{_esc(text)}</code> is already taken.\n\n{tr(lang, 'ask_custom_user')}")
                return
            next_state = (
                "buy_custom_pass"
                if state == "buy_custom_user"
                else ("custom_plan_pass" if state == "custom_plan_user" else "trial_custom_pass")
            )
            sdata["username"] = text
            set_customer_state(self.bot_db_path, tg_id, next_state, sdata)
            self.send_message(
                tg_id,
                tr(lang, "ask_custom_pass"),
                reply_markup=self._kb([[(tr(lang, "btn_cancel"), "home", "danger")]]),
            )
            return

        if state in ("buy_custom_pass", "trial_custom_pass", "custom_plan_pass"):
            if state == "buy_custom_pass":
                plan = get_plan(self.bot_db_path, int(sdata.get("plan_id") or 0))
                protos = plan["protocols"] if plan else []
            elif state == "custom_plan_pass":
                p_one = str(sdata.get("proto") or "")
                protos = [p_one] if p_one and p_one != "bundle" else json.loads(settings.get("custom_protocols") or "[]")
            else:
                protos = json.loads(settings.get("trial_protocols") or "[]")
            err = validate_password_for_protocols(text, protos, required=True)
            if err:
                self.send_message(tg_id, f"❌ {_esc(err)}\n\n{tr(lang, 'ask_custom_pass')}")
                return
            set_customer_state(self.bot_db_path, tg_id, "", {})
            creds = (str(sdata.get("username") or ""), text)
            if state == "buy_custom_pass":
                self._complete_plan_purchase(tg_id, cust, int(sdata.get("plan_id") or 0), custom_creds=creds)
            elif state == "custom_plan_pass":
                self._complete_custom_purchase(
                    tg_id,
                    cust,
                    str(sdata.get("proto") or ""),
                    float(sdata.get("gb") or 50),
                    int(sdata.get("days") or 30),
                    int(sdata.get("devices") or 1),
                    custom_creds=creds,
                )
            else:
                self._complete_trial(tg_id, cust, custom_creds=creds)
            return

        # 1b. Custom Plan Builder numeric GB / Days input
        if state == "custom_plan_gb":
            proto = str(sdata.get("proto") or "")
            min_gb = max(1.0, float(settings.get("custom_min_gb") or 10))
            max_gb = max(min_gb, float(settings.get("custom_max_gb") or 500))
            try:
                val = float(text.replace(",", "").strip())
            except ValueError:
                self.send_message(tg_id, f"❌ Enter a valid number ({min_gb:g}–{max_gb:g} GB).")
                return
            if val < min_gb or val > max_gb:
                self.send_message(tg_id, f"❌ Choose between {min_gb:g} and {max_gb:g} GB.")
                return
            self._custom_pick_days(tg_id, cust, proto, val)
            return

        if state == "custom_plan_days":
            proto = str(sdata.get("proto") or "")
            gb_v = float(sdata.get("gb") or 50)
            min_d = max(1, int(settings.get("custom_min_days") or 7))
            max_d = max(min_d, int(settings.get("custom_max_days") or 365))
            try:
                val = int(round(float(text.replace(",", "").strip())))
            except ValueError:
                self.send_message(tg_id, f"❌ Enter a valid number of days ({min_d}–{max_d}).")
                return
            if val < min_d or val > max_d:
                self.send_message(tg_id, f"❌ Choose between {min_d} and {max_d} days.")
                return
            set_customer_state(self.bot_db_path, tg_id, "", {})
            if proto in ("wireguard", "amneziawg"):
                self._custom_show_summary(tg_id, cust, proto, gb_v, val, 1)
            else:
                self._custom_pick_devices(tg_id, cust, proto, gb_v, val)
            return

        if state == "custom_plan_devices":
            proto = str(sdata.get("proto") or "")
            gb_v = float(sdata.get("gb") or 50)
            d_v = int(sdata.get("days") or 30)
            try:
                val = int(round(float(text.replace(",", "").strip())))
            except ValueError:
                self.send_message(tg_id, "❌ Enter a valid number of devices (1–10)." if lang != "fa" else "❌ عدد معتبر بین ۱ تا ۱۰ بفرستید.")
                return
            if val < 1 or val > 10:
                self.send_message(tg_id, "❌ Choose between 1 and 10 devices." if lang != "fa" else "❌ عددی بین ۱ تا ۱۰ انتخاب کنید.")
                return
            set_customer_state(self.bot_db_path, tg_id, "", {})
            self._custom_show_summary(tg_id, cust, proto, gb_v, d_v, val)
            return

        # 2. Link Existing VPN Account
        if state == "link_user":
            if not text:
                self.send_message(tg_id, tr(lang, "ask_link_user"))
                return
            set_customer_state(self.bot_db_path, tg_id, "link_pass", {"username": text})
            self.send_message(
                tg_id,
                tr(lang, "ask_link_pass", username=_esc(text)),
                reply_markup=self._kb([[(tr(lang, "btn_cancel"), "home", "danger")]]),
            )
            return

        if state == "link_pass":
            uname = str(sdata.get("username") or "")
            set_customer_state(self.bot_db_path, tg_id, "", {})
            auth_u = verify_portal_user(self.panel_db_path, uname, text)
            if not auth_u:
                self.send_message(
                    tg_id,
                    tr(lang, "link_fail"),
                    reply_markup=self._kb([[(tr(lang, "btn_link"), "link", "primary"), (tr(lang, "btn_home"), "home")]]),
                )
                return
            uid = int(auth_u["id"])
            link_vpn_account(self.bot_db_path, tg_id, uid)
            self.send_message(
                tg_id,
                tr(lang, "link_ok", username=_esc(auth_u["display_name"])),
                reply_markup=self._kb([[(f"📊 {auth_u['display_name']}", f"svc:{uid}", "primary"), (tr(lang, "btn_home"), "home")]]),
            )
            return

        # 3. Rename Username / Change Password
        if state == "rename_user":
            uid = int(sdata.get("uid") or 0)
            if not is_user_linked(self.bot_db_path, tg_id, uid):
                set_customer_state(self.bot_db_path, tg_id, "", {})
                return
            ok, updated, err = rename_unified_user(self.panel_db_path, self.adapter, uid, text)
            if not ok or not updated:
                self.send_message(tg_id, f"❌ {_esc(err)}")
                return
            set_customer_state(self.bot_db_path, tg_id, "", {})
            self.send_message(
                tg_id,
                tr(lang, "user_renamed", username=_esc(updated["display_name"])),
                reply_markup=self._kb([[(tr(lang, "btn_creds"), f"svccreds:{uid}"), (tr(lang, "btn_home"), "home")]]),
            )
            return

        if state == "change_pass":
            uid = int(sdata.get("uid") or 0)
            if not is_user_linked(self.bot_db_path, tg_id, uid):
                set_customer_state(self.bot_db_path, tg_id, "", {})
                return
            ok, updated, err = update_unified_user(self.panel_db_path, self.adapter, uid, password=text)
            if not ok or not updated:
                self.send_message(tg_id, f"❌ {_esc(err)}")
                return
            set_customer_state(self.bot_db_path, tg_id, "", {})
            self.send_message(
                tg_id,
                tr(lang, "pass_changed", username=_esc(updated["display_name"])),
                reply_markup=self._kb([[(tr(lang, "btn_get_configs"), f"svccfg:{uid}", "success"), (tr(lang, "btn_creds"), f"svccreds:{uid}")]]),
            )
            return

        # 4. Top-Up Custom Amount & Receipt Photo
        if state == "topup_custom_amount":
            clean_num = text.replace(",", "").replace("$", "").strip()
            min_val = float(settings.get("min_topup_usd") or 1) if cur == "USD" else float(settings.get("min_topup_toman") or 20000)
            min_fmt = f"${min_val:g}" if cur == "USD" else f"{int(min_val):,}"
            try:
                val = float(clean_num)
            except ValueError:
                self.send_message(tg_id, tr(lang, "invalid_amount", min_amt=min_fmt))
                return
            if val < min_val:
                self.send_message(tg_id, tr(lang, "invalid_amount", min_amt=min_fmt))
                return
            self._start_topup_receipt(tg_id, cust, val)
            return

        if state == "topup_wait_receipt":
            file_id = ""
            photos = msg.get("photo") or []
            if photos and isinstance(photos, list):
                file_id = str(photos[-1].get("file_id") or "")
            elif (msg.get("document") or {}).get("mime_type", "").startswith("image/"):
                file_id = str(msg["document"].get("file_id") or "")
            if not file_id:
                self.send_message(
                    tg_id,
                    tr(lang, "need_photo"),
                    reply_markup=self._kb([[(tr(lang, "btn_cancel"), "wallet", "danger")]]),
                )
                return
            amt_toman = int(sdata.get("amount_toman") or 0)
            disp_amt = str(sdata.get("display_amount") or fmt_money(amt_toman, cur, settings, lang))
            pay = create_payment(
                self.bot_db_path,
                tg_id,
                amount_toman=amt_toman,
                display_amount=disp_amt,
                currency=cur,
                receipt_file_id=file_id,
            )
            set_customer_state(self.bot_db_path, tg_id, "", {})
            self.send_message(
                tg_id,
                tr(lang, "receipt_submitted", pid=pay["id"], amount=_esc(disp_amt)),
                reply_markup=self._kb([[(tr(lang, "btn_home"), "home")]]),
            )
            self._notify_admin_new_payment(pay, cust)
            return

        # 5. Admin FSM Inputs
        if self._is_admin(tg_id):
            if state == "adm_custom_approve":
                pid = int(sdata.get("pid") or 0)
                try:
                    amt = int(round(float(text.replace(",", "").strip())))
                except ValueError:
                    self.send_message(tg_id, "❌ Enter a valid number in Toman.")
                    return
                set_customer_state(self.bot_db_path, tg_id, "", {})
                self.process_payment_decision(pid, approve=True, override_amount_toman=amt)
                return

            if state == "adm_find":
                set_customer_state(self.bot_db_path, tg_id, "", {})
                self._admin_show_search_result(tg_id, cust, text)
                return

            if state == "adm_bal_delta":
                target_id = int(sdata.get("target_tg_id") or 0)
                try:
                    delta = int(round(float(text.replace(",", "").strip())))
                except ValueError:
                    self.send_message(tg_id, "❌ Enter a valid integer delta in Toman (e.g. 50000 or -20000).")
                    return
                set_customer_state(self.bot_db_path, tg_id, "", {})
                ok, new_bal = adjust_customer_balance(
                    self.bot_db_path,
                    target_id,
                    delta,
                    order_kind="admin_adjust",
                    item_name=f"Admin adjustment ({delta:+,} Toman)",
                )
                if ok:
                    bal_txt = fmt_money(new_bal, cur, settings, lang)
                    self.send_message(
                        tg_id,
                        tr(lang, "admin_bal_updated", tg_id=target_id, balance=bal_txt),
                        reply_markup=self._kb([[(tr(lang, "btn_admin"), "admin")]]),
                    )
                return

            if state == "adm_broadcast":
                set_customer_state(self.bot_db_path, tg_id, "", {})
                sent, total = self.broadcast_message(text)
                self.send_message(
                    tg_id,
                    tr(lang, "admin_broadcast_done", sent=sent, total=total),
                    reply_markup=self._kb([[(tr(lang, "btn_admin"), "admin")]]),
                )
                return

    # ------------------------------------------------------------------
    # Customer Screens
    # ------------------------------------------------------------------
    def _show_lang_picker(self, tg_id: int, *, onboarding: bool, edit_msg_id: int = 0) -> None:
        flag = "1" if onboarding else "0"
        kb = self._kb([[("🇬🇧 English", f"lang:en:{flag}", "primary"), ("🇮🇷 فارسی", f"lang:fa:{flag}", "primary")]])
        txt = tr("en", "choose_lang")
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=kb)
        else:
            self.send_message(tg_id, txt, reply_markup=kb)

    def _show_currency_picker(self, tg_id: int, lang: str, *, onboarding: bool, edit_msg_id: int = 0) -> None:
        flag = "1" if onboarding else "0"
        toman_lbl = "🇮🇷 تومان" if lang == "fa" else "🇮🇷 Toman"
        usd_lbl = "🇺🇸 دلار ($)" if lang == "fa" else "🇺🇸 USD ($)"
        kb = self._kb([[(toman_lbl, f"cur:IRT:{flag}", "primary"), (usd_lbl, f"cur:USD:{flag}", "primary")]])
        txt = tr(lang, "choose_currency")
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=kb)
        else:
            self.send_message(tg_id, txt, reply_markup=kb)

    def _show_main_menu(self, tg_id: int, cust: dict[str, Any], edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        welcome = settings.get("welcome_fa" if lang == "fa" else "welcome_en") or "BlueFalcon VPN"
        bal = fmt_money(cust.get("balance_toman") or 0, cur, settings, lang)
        linked = get_linked_user_ids(self.bot_db_path, tg_id)
        ref_cnt, _ = count_referrals(self.bot_db_path, tg_id)
        display_name = (cust.get("full_name") or cust.get("tg_username") or ("دوست عزیز" if lang == "fa" else "Friend")).strip()

        # Exact Main Menu rows & Dante-style colors:
        # Row 1: Products (Green / full width)
        # Row 2: Wallet (Green) | My Services (Blue)
        # Row 3: Refer Friend (Dark) | Settings (Dark)
        # Row 4: Admin (Dark, admin only)
        rows: list[list[Any]] = [
            [(tr(lang, "btn_buy"), "buy", "success")],
            [(tr(lang, "btn_wallet"), "wallet", "success"), (tr(lang, "btn_services"), "services", "primary")],
        ]
        if settings.get("ref_enabled") == "1":
            rows.append([(tr(lang, "btn_referral"), "referral"), (tr(lang, "btn_settings"), "settings")])
        else:
            rows.append([(tr(lang, "btn_settings"), "settings")])
        if self._is_admin(tg_id):
            rows.append([(tr(lang, "btn_admin"), "admin")])

        txt = tr(
            lang,
            "menu_header",
            welcome=_esc(welcome),
            name=_esc(display_name),
            tg_id=tg_id,
            balance=bal,
            vpn_count=len(linked),
            referrals=ref_cnt,
        )
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=self._kb(rows))
        else:
            self.send_message(tg_id, txt, reply_markup=self._kb(rows))

    def _show_settings(self, tg_id: int, cust: dict[str, Any], edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        cur_lbl = "USD ($)" if cur == "USD" else ("تومان" if lang == "fa" else "Toman")
        txt = tr(lang, "settings_panel", currency=cur_lbl)
        rows: list[list[Any]] = [
            [(tr(lang, "btn_set_lang"), "set_lang"), (tr(lang, "btn_set_cur"), "set_cur")],
        ]
        sup_url = self._support_url(settings)
        if sup_url:
            rows.append([{"text": tr(lang, "btn_support"), "url": sup_url, "style": "primary"}])
        rows.append([(tr(lang, "btn_home"), "home")])
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=self._kb(rows))
        else:
            self.send_message(tg_id, txt, reply_markup=self._kb(rows))

    def _plan_category(self, plan: dict[str, Any]) -> str:
        protos = plan.get("protocols") or []
        if len(protos) == 1:
            return str(protos[0]).lower()
        return "bundle"

    def _category_label(self, cat: str, lang: str) -> str:
        icons = {
            "xray": "🌐 Xray",
            "openvpn": "🛡️ OpenVPN",
            "wireguard": "⚡ WireGuard",
            "amneziawg": "🔒 AmneziaWG",
            "bundle": tr(lang, "proto_bundle"),
        }
        return icons.get(cat, PROTOCOL_LABELS.get(cat, cat.title()))

    def _available_categories(self, settings: dict[str, str]) -> list[str]:
        plans = list_plans(self.bot_db_path, only_enabled=True)
        cats: list[str] = []
        order = ("xray", "openvpn", "wireguard", "amneziawg", "bundle")
        found = {self._plan_category(p) for p in plans}
        if settings.get("custom_enabled") == "1":
            try:
                c_protos = json.loads(settings.get("custom_protocols") or "[]")
            except Exception:
                c_protos = []
            for p in c_protos:
                found.add(str(p).lower())
        for c in order:
            if c in found:
                cats.append(c)
        return cats

    def _show_products_root(self, tg_id: int, cust: dict[str, Any], edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        cats = self._available_categories(settings)
        show_trial = settings.get("trial_enabled") == "1" and not int(cust.get("trial_used") or 0)
        if not cats and not show_trial:
            self.edit_message(tg_id, edit_msg_id, tr(lang, "no_plans"), reply_markup=self._kb([[(tr(lang, "btn_home"), "home")]]))
            return
        if len(cats) == 1 and not show_trial:
            self._show_plans_for_category(tg_id, cust, cats[0], edit_msg_id=edit_msg_id, single_cat=True)
            return
        bal = fmt_money(cust.get("balance_toman") or 0, cur, settings, lang)
        single_cats = [c for c in cats if c != "bundle"]
        proto_items = [(self._category_label(c, lang), f"buyproto:{c}", "primary") for c in single_cats]
        rows: list[list[Any]] = [proto_items[i : i + 2] for i in range(0, len(proto_items), 2)]
        if "bundle" in cats:
            rows.append([(self._category_label("bundle", lang), "buyproto:bundle", "primary")])
        if show_trial:
            rows.append([(tr(lang, "btn_trial"), "trial", "success")])
        rows.append([(tr(lang, "btn_home"), "home")])
        txt = tr(lang, "select_protocol", balance=bal)
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=self._kb(rows))
        else:
            self.send_message(tg_id, txt, reply_markup=self._kb(rows))

    def _show_plans_for_category(
        self,
        tg_id: int,
        cust: dict[str, Any],
        cat: str,
        edit_msg_id: int = 0,
        *,
        single_cat: bool = False,
    ) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        plans = [p for p in list_plans(self.bot_db_path, only_enabled=True) if self._plan_category(p) == cat]
        bal = fmt_money(cust.get("balance_toman") or 0, cur, settings, lang)
        try:
            c_protos = [str(x).lower() for x in json.loads(settings.get("custom_protocols") or "[]")]
        except Exception:
            c_protos = []
        custom_ok = settings.get("custom_enabled") == "1" and cat in c_protos

        rows: list[list[Any]] = []
        for p in plans:
            price = fmt_item_price(p["price_toman"], p["price_usd"], cur, settings, lang)
            lbl = f"{item_name(p, lang)} · {price}"
            rows.append([(lbl, f"plan:{p['id']}", "primary")])
        if custom_ok:
            rows.append([(tr(lang, "btn_custom_plan"), f"custstart:{cat}", "success")])
        if single_cat:
            rows.append([(tr(lang, "btn_home"), "home")])
        else:
            rows.append([(tr(lang, "btn_back"), "buy"), (tr(lang, "btn_home"), "home")])
        txt = tr(lang, "select_plan", title=self._category_label(cat, lang), balance=bal)
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=self._kb(rows))
        else:
            self.send_message(tg_id, txt, reply_markup=self._kb(rows))

    def _custom_pick_gb(self, tg_id: int, cust: dict[str, Any], proto: str, edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        settings = get_store_settings(self.bot_db_path)
        min_gb = max(1, int(float(settings.get("custom_min_gb") or 10)))
        max_gb = max(min_gb, int(float(settings.get("custom_max_gb") or 500)))
        presets = [g for g in (20, 50, 100, 200) if min_gb <= g <= max_gb]
        if not presets:
            presets = [min_gb, max_gb] if min_gb != max_gb else [min_gb]
        set_customer_state(self.bot_db_path, tg_id, "custom_plan_gb", {"proto": proto})
        btn_items = [(fmt_data_gb(g, lang), f"custgb:{proto}:{g}", "primary") for g in presets]
        rows = [btn_items[i : i + 2] for i in range(0, len(btn_items), 2)]
        rows.append([(tr(lang, "btn_back"), f"buyproto:{proto}"), (tr(lang, "btn_home"), "home")])
        txt = tr(lang, "custom_pick_gb", proto=self._category_label(proto, lang), min_gb=min_gb, max_gb=max_gb)
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=self._kb(rows))
        else:
            self.send_message(tg_id, txt, reply_markup=self._kb(rows))

    def _custom_pick_days(self, tg_id: int, cust: dict[str, Any], proto: str, gb: float, edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        settings = get_store_settings(self.bot_db_path)
        min_d = max(1, int(settings.get("custom_min_days") or 7))
        max_d = max(min_d, int(settings.get("custom_max_days") or 365))
        presets = [d for d in (30, 60, 90, 180, 365) if min_d <= d <= max_d]
        if not presets:
            presets = [min_d]
        set_customer_state(self.bot_db_path, tg_id, "custom_plan_days", {"proto": proto, "gb": gb})
        btn_items = [(fmt_duration(d, lang), f"custdays:{proto}:{gb:g}:{d}", "primary") for d in presets]
        rows = [btn_items[i : i + 2] for i in range(0, len(btn_items), 2)]
        rows.append([(tr(lang, "btn_back"), f"custstart:{proto}"), (tr(lang, "btn_home"), "home")])
        txt = tr(
            lang,
            "custom_pick_days",
            proto=self._category_label(proto, lang),
            data=fmt_data_gb(gb, lang),
            min_d=min_d,
            max_d=max_d,
        )
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=self._kb(rows))
        else:
            self.send_message(tg_id, txt, reply_markup=self._kb(rows))

    def _custom_pick_devices(self, tg_id: int, cust: dict[str, Any], proto: str, gb: float, days: int, edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        set_customer_state(self.bot_db_path, tg_id, "custom_plan_devices", {"proto": proto, "gb": gb, "days": days})
        btn_items = [(fmt_devices(n, lang), f"custdev:{proto}:{gb:g}:{days}:{n}", "primary") for n in (1, 2, 3, 4)]
        rows = [btn_items[:2], btn_items[2:], [(tr(lang, "btn_back"), f"custgb:{proto}:{gb:g}"), (tr(lang, "btn_home"), "home")]]
        txt = tr(
            lang,
            "custom_pick_devices",
            proto=self._category_label(proto, lang),
            data=fmt_data_gb(gb, lang),
            days=fmt_duration(days, lang),
        )
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=self._kb(rows))
        else:
            self.send_message(tg_id, txt, reply_markup=self._kb(rows))

    def _custom_show_summary(
        self,
        tg_id: int,
        cust: dict[str, Any],
        proto: str,
        gb: float,
        days: int,
        devices: int,
        edit_msg_id: int = 0,
    ) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        price_toman = calc_custom_plan_price_toman(gb, days, devices, settings)
        price_txt = fmt_money(price_toman, cur, settings, lang)
        bal = fmt_money(cust.get("balance_toman") or 0, cur, settings, lang)
        txt = tr(
            lang,
            "custom_summary",
            proto=self._category_label(proto, lang),
            data=fmt_data_gb(gb, lang),
            days=fmt_duration(days, lang),
            devices=fmt_devices(devices, lang),
            price=price_txt,
            balance=bal,
        )
        tag = f"{proto}:{gb:g}:{days}:{devices}"
        kb = self._kb([
            [(tr(lang, "btn_random_cred"), f"custbuyrand:{tag}", "success")],
            [(tr(lang, "btn_custom_cred"), f"custbuycust:{tag}", "primary")],
            [(tr(lang, "btn_back"), f"buyproto:{proto}"), (tr(lang, "btn_home"), "home")],
        ])
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=kb)
        else:
            self.send_message(tg_id, txt, reply_markup=kb)

    def _complete_custom_purchase(
        self,
        tg_id: int,
        cust: dict[str, Any],
        proto: str,
        gb: float,
        days: int,
        devices: int,
        *,
        custom_creds: tuple[str, str] | None = None,
        edit_msg_id: int = 0,
    ) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        price_toman = calc_custom_plan_price_toman(gb, days, devices, settings)
        fresh = get_customer(self.bot_db_path, tg_id) or cust
        if int(fresh["balance_toman"]) < price_toman:
            self._show_insufficient(tg_id, fresh, price_toman, edit_msg_id=edit_msg_id)
            return

        protos = [proto] if proto and proto != "bundle" else json.loads(settings.get("custom_protocols") or "[]")
        xinb = json.loads(settings.get("custom_xray_inbounds") or "[]") if "xray" in protos else None
        uname, pw = custom_creds if custom_creds else self._generate_random_credentials(fresh, protos)
        ok, user, err = create_unified_user(
            self.panel_db_path,
            self.adapter,
            username=uname,
            password=pw,
            protocols=protos,
            data_limit_gb=gb,
            exp_days=days,
            max_devices=devices,
            xray_inbounds=(xinb if xinb else None),
        )
        if not ok or not user:
            msg = f"❌ {_esc(err or 'Could not create VPN user.')}"
            if edit_msg_id:
                self.edit_message(tg_id, edit_msg_id, msg, reply_markup=self._kb([[(tr(lang, "btn_home"), "home")]]))
            else:
                self.send_message(tg_id, msg, reply_markup=self._kb([[(tr(lang, "btn_home"), "home")]]))
            return

        uid = int(user["id"])
        plan_lbl_en = auto_plan_name(gb, days, "en", devices)
        plan_lbl = auto_plan_name(gb, days, lang, devices)
        ok_bal, new_bal = adjust_customer_balance(
            self.bot_db_path,
            tg_id,
            -price_toman,
            order_kind="plan",
            item_name=f"Custom {plan_lbl_en} ({uname})",
            unified_user_id=uid,
            require_sufficient=True,
        )
        if not ok_bal:
            self._show_insufficient(tg_id, fresh, price_toman, edit_msg_id=edit_msg_id)
            return

        link_vpn_account(self.bot_db_path, tg_id, uid)
        txt = tr(
            lang,
            "purchase_ok",
            username=_esc(user["display_name"]),
            password=_esc(pw),
            plan=_esc(plan_lbl),
            balance=fmt_money(new_bal, cur, settings, lang),
        )
        kb = self._kb([
            [(tr(lang, "btn_get_configs"), f"svccfg:{uid}", "success")],
            [(tr(lang, "btn_services"), f"svc:{uid}", "primary"), (tr(lang, "btn_home"), "home")],
        ])
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=kb)
        else:
            self.send_message(tg_id, txt, reply_markup=kb)

    def _show_plan_detail(self, tg_id: int, cust: dict[str, Any], plan_id: int, edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        plan = get_plan(self.bot_db_path, plan_id)
        if not plan or not plan["enabled"]:
            self._show_products_root(tg_id, cust, edit_msg_id=edit_msg_id)
            return
        price = fmt_item_price(plan["price_toman"], plan["price_usd"], cur, settings, lang)
        bal = fmt_money(cust.get("balance_toman") or 0, cur, settings, lang)
        data_txt = fmt_data_gb(float(plan["data_gb"] or 0), lang)
        days_txt = fmt_duration(int(plan["days"] or 0), lang)
        dev_txt = fmt_devices(int(plan.get("max_devices") or 0), lang)
        cat = self._plan_category(plan)
        txt = tr(
            lang,
            "plan_detail",
            name=_esc(item_name(plan, lang)),
            data=data_txt,
            days=days_txt,
            devices=dev_txt,
            protos=_esc(self._format_protos(plan["protocols"])),
            price=price,
            balance=bal,
        )
        kb = self._kb([
            [(tr(lang, "btn_random_cred"), f"buyrand:{plan_id}", "success")],
            [(tr(lang, "btn_custom_cred"), f"buycust:{plan_id}", "primary")],
            [(tr(lang, "btn_back"), f"buyproto:{cat}"), (tr(lang, "btn_home"), "home")],
        ])
        self.edit_message(tg_id, edit_msg_id, txt, reply_markup=kb)

    def _show_insufficient(self, tg_id: int, cust: dict[str, Any], need_toman: int, edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        txt = tr(
            lang,
            "insufficient_balance",
            need=fmt_money(need_toman, cur, settings, lang),
            have=fmt_money(cust.get("balance_toman") or 0, cur, settings, lang),
        )
        kb = self._kb([[(tr(lang, "btn_topup"), "topup", "success")], [(tr(lang, "btn_home"), "home")]])
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=kb)
        else:
            self.send_message(tg_id, txt, reply_markup=kb)

    def _complete_plan_purchase(
        self,
        tg_id: int,
        cust: dict[str, Any],
        plan_id: int,
        *,
        custom_creds: tuple[str, str] | None = None,
        edit_msg_id: int = 0,
    ) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        plan = get_plan(self.bot_db_path, plan_id)
        if not plan or not plan["enabled"]:
            self._show_products_root(tg_id, cust, edit_msg_id=edit_msg_id)
            return
        price_toman = effective_price_toman(plan["price_toman"], plan["price_usd"], cur, settings)
        fresh = get_customer(self.bot_db_path, tg_id) or cust
        if int(fresh["balance_toman"]) < price_toman:
            self._show_insufficient(tg_id, fresh, price_toman, edit_msg_id=edit_msg_id)
            return

        protos = list(plan["protocols"])
        if custom_creds:
            uname, pw = custom_creds
        else:
            uname, pw = self._generate_random_credentials(fresh, protos)

        xinb = list(plan["xray_inbounds"]) if ("xray" in protos and plan.get("xray_inbounds")) else None
        ok, user, err = create_unified_user(
            self.panel_db_path,
            self.adapter,
            username=uname,
            password=pw,
            protocols=protos,
            data_limit_gb=float(plan["data_gb"] or 0),
            exp_days=int(plan["days"] or 0),
            max_devices=int(plan.get("max_devices") or 0),
            xray_inbounds=xinb,
        )
        if not ok or not user:
            msg = f"❌ {_esc(err or 'Could not create VPN user.')}"
            if edit_msg_id:
                self.edit_message(tg_id, edit_msg_id, msg, reply_markup=self._kb([[(tr(lang, "btn_back"), f"plan:{plan_id}")]]))
            else:
                self.send_message(tg_id, msg, reply_markup=self._kb([[(tr(lang, "btn_back"), f"plan:{plan_id}")]]))
            return

        uid = int(user["id"])
        ok_bal, new_bal = adjust_customer_balance(
            self.bot_db_path,
            tg_id,
            -price_toman,
            order_kind="plan",
            item_name=f"{item_name(plan, 'en')} ({uname})",
            unified_user_id=uid,
            require_sufficient=True,
        )
        if not ok_bal:
            self._show_insufficient(tg_id, fresh, price_toman, edit_msg_id=edit_msg_id)
            return

        link_vpn_account(self.bot_db_path, tg_id, uid)
        txt = tr(
            lang,
            "purchase_ok",
            username=_esc(user["display_name"]),
            password=_esc(pw),
            plan=_esc(item_name(plan, lang)),
            balance=fmt_money(new_bal, cur, settings, lang),
        )
        kb = self._kb([
            [(tr(lang, "btn_get_configs"), f"svccfg:{uid}", "success")],
            [(tr(lang, "btn_services"), f"svc:{uid}", "primary"), (tr(lang, "btn_home"), "home")],
        ])
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=kb)
        else:
            self.send_message(tg_id, txt, reply_markup=kb)

    def _show_trial(self, tg_id: int, cust: dict[str, Any], edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        settings = get_store_settings(self.bot_db_path)
        if settings.get("trial_enabled") != "1":
            self.edit_message(tg_id, edit_msg_id, tr(lang, "trial_disabled"), reply_markup=self._kb([[(tr(lang, "btn_home"), "home")]]))
            return
        if int(cust.get("trial_used") or 0):
            self.edit_message(tg_id, edit_msg_id, tr(lang, "trial_used"), reply_markup=self._kb([[(tr(lang, "btn_home"), "home")]]))
            return
        protos = json.loads(settings.get("trial_protocols") or "[]")
        txt = tr(
            lang,
            "trial_intro",
            mb=settings.get("trial_mb", "500"),
            days=settings.get("trial_days", "1"),
            protos=_esc(self._format_protos(protos)),
        )
        kb = self._kb([
            [(tr(lang, "btn_random_cred"), "trialrand", "success")],
            [(tr(lang, "btn_custom_cred"), "trialcust", "primary")],
            [(tr(lang, "btn_home"), "home")],
        ])
        self.edit_message(tg_id, edit_msg_id, txt, reply_markup=kb)

    def _complete_trial(
        self,
        tg_id: int,
        cust: dict[str, Any],
        *,
        custom_creds: tuple[str, str] | None = None,
        edit_msg_id: int = 0,
    ) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        fresh = get_customer(self.bot_db_path, tg_id) or cust
        if settings.get("trial_enabled") != "1":
            self.send_message(tg_id, tr(lang, "trial_disabled"))
            return
        if int(fresh.get("trial_used") or 0):
            self.send_message(tg_id, tr(lang, "trial_used"))
            return
        protos = json.loads(settings.get("trial_protocols") or "[]")
        xinb = json.loads(settings.get("trial_xray_inbounds") or "[]")
        mb = max(10.0, float(settings.get("trial_mb") or 500))
        days = max(1, int(settings.get("trial_days") or 1))
        uname, pw = custom_creds if custom_creds else self._generate_random_credentials(fresh, protos)
        ok, user, err = create_unified_user(
            self.panel_db_path,
            self.adapter,
            username=uname,
            password=pw,
            protocols=protos,
            data_limit_gb=round(mb / 1024.0, 4),
            exp_days=days,
            xray_inbounds=(xinb if ("xray" in protos and xinb) else None),
        )
        if not ok or not user:
            self.send_message(tg_id, f"❌ {_esc(err or 'Could not create trial account.')}")
            return
        uid = int(user["id"])
        mark_trial_used(self.bot_db_path, tg_id)
        link_vpn_account(self.bot_db_path, tg_id, uid)
        adjust_customer_balance(
            self.bot_db_path,
            tg_id,
            0,
            order_kind="trial",
            item_name=f"Free Trial ({uname})",
            unified_user_id=uid,
        )
        txt = tr(
            lang,
            "purchase_ok",
            username=_esc(user["display_name"]),
            password=_esc(pw),
            plan=tr(lang, "btn_trial"),
            balance=fmt_money(fresh.get("balance_toman") or 0, cur, settings, lang),
        )
        kb = self._kb([
            [(tr(lang, "btn_get_configs"), f"svccfg:{uid}", "success")],
            [(tr(lang, "btn_services"), f"svc:{uid}", "primary"), (tr(lang, "btn_home"), "home")],
        ])
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=kb)
        else:
            self.send_message(tg_id, txt, reply_markup=kb)

    def _show_services(self, tg_id: int, cust: dict[str, Any], edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        uids = get_linked_user_ids(self.bot_db_path, tg_id)
        valid_users: list[dict[str, Any]] = []
        for uid in uids:
            u = get_unified_user(self.panel_db_path, self.adapter, uid, include_traffic=True)
            if u:
                valid_users.append(u)
            else:
                prune_stale_link(self.bot_db_path, uid)
        if not valid_users:
            kb = self._kb([
                [(tr(lang, "btn_buy"), "buy", "success"), (tr(lang, "btn_link"), "link", "primary")],
                [(tr(lang, "btn_home"), "home")],
            ])
            self.edit_message(tg_id, edit_msg_id, tr(lang, "no_services"), reply_markup=kb)
            return
        rows: list[list[Any]] = []
        for u in valid_users:
            dot = "🟢" if u.get("online") else ("🔵" if u.get("status") == "active" else "🔴")
            lbl = f"{dot} {u['display_name']} · {u['total_fmt']}/{u['limit_fmt']}"
            rows.append([(lbl, f"svc:{u['id']}", "primary")])
        rows.append([(tr(lang, "btn_link"), "link"), (tr(lang, "btn_home"), "home")])
        self.edit_message(
            tg_id,
            edit_msg_id,
            tr(lang, "services_list", count=len(valid_users)),
            reply_markup=self._kb(rows),
        )

    def _show_service_detail(self, tg_id: int, cust: dict[str, Any], uid: int, edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        if not is_user_linked(self.bot_db_path, tg_id, uid) and not self._is_admin(tg_id):
            self._show_services(tg_id, cust, edit_msg_id=edit_msg_id)
            return
        u = get_unified_user(self.panel_db_path, self.adapter, uid, include_traffic=True)
        if not u:
            prune_stale_link(self.bot_db_path, uid)
            self._show_services(tg_id, cust, edit_msg_id=edit_msg_id)
            return
        if u["status"] == "paused" and u.get("pause_reason") == "quota":
            st_badge = tr(lang, "status_quota")
        elif u["status"] == "paused" and u.get("pause_reason") == "expired":
            st_badge = tr(lang, "status_expired")
        elif u["status"] == "paused" and u.get("pause_reason") == "devices":
            st_badge = tr(lang, "status_devices")
        elif u["status"] == "paused":
            st_badge = tr(lang, "status_paused")
        elif u.get("online"):
            st_badge = tr(lang, "status_online")
        else:
            st_badge = tr(lang, "status_active")

        if int(u.get("expires_at") or 0) == 0:
            t_left = tr(lang, "unlimited")
        elif u.get("is_expired"):
            t_left = tr(lang, "status_expired")
        else:
            t_left = tr(lang, "days_fmt", n=u.get("rem_days") or 0)

        pct = float(u.get("pct") or 0.0) if int(u.get("data_limit_bytes") or 0) > 0 else 0.0
        txt = tr(
            lang,
            "service_detail",
            username=_esc(u["display_name"]),
            status_badge=st_badge,
            protos=_esc(self._format_protos(u.get("protocols") or [])),
            devices=fmt_devices(int(u.get("max_devices") or 0), lang),
            used=u["total_fmt"],
            limit=u["limit_fmt"],
            bar=progress_bar(pct),
            pct=pct,
            time_left=t_left,
        )
        kb = self._kb([
            [(tr(lang, "btn_get_configs"), f"svccfg:{uid}", "success")],
            [(tr(lang, "btn_add_gb"), f"svcgb:{uid}", "primary"), (tr(lang, "btn_add_days"), f"svcdays:{uid}", "primary")],
            [(tr(lang, "btn_creds"), f"svccreds:{uid}"), (tr(lang, "btn_refresh"), f"svc:{uid}")],
            [(tr(lang, "btn_back"), "services"), (tr(lang, "btn_home"), "home")],
        ])
        self.edit_message(tg_id, edit_msg_id, txt, reply_markup=kb)

    def _deliver_service_configs(self, tg_id: int, cust: dict[str, Any], uid: int) -> None:
        lang = cust.get("lang") or "en"
        if not is_user_linked(self.bot_db_path, tg_id, uid) and not self._is_admin(tg_id):
            return
        u = get_unified_user(self.panel_db_path, self.adapter, uid, include_traffic=False)
        if not u:
            return
        protos = u.get("protocols") or []
        if not protos:
            self.send_message(tg_id, tr(lang, "no_configs"))
            return

        origin = self._public_origin()
        server_name = get_settings(self.panel_db_path).get("server_name", "BlueFalcon")
        for proto in protos:
            sname = u["protocol_map"][proto]
            if proto == "xray":
                bundle = self.adapter.get_xray_user_bundle(sname, server_name=server_name)
                if not bundle:
                    continue
                sub_tok = (bundle.get("user") or {}).get("sub_token") or ""
                sub_url = f"{origin}/sub/{sub_tok}" if sub_tok else ""
                if sub_url:
                    caption = tr(lang, "xray_sub_caption", username=_esc(u["display_name"]), url=_esc(sub_url))
                    qr_png = generate_qr_png(sub_url)
                    if qr_png:
                        self.send_photo_bytes(tg_id, f"{u['display_name']}_xray_sub.png", qr_png, caption=caption)
                    else:
                        self.send_message(tg_id, caption)
                links = bundle.get("links") or []
                if links:
                    lines = [tr(lang, "xray_links_header", username=_esc(u["display_name"]))]
                    for lk in links[:12]:
                        uri = str(lk.get("uri") or "")
                        if uri:
                            lines.append(f"• <b>{_esc(lk.get('remark') or 'Inbound')}</b>\n<code>{_esc(uri)}</code>")
                    self.send_message(tg_id, "\n".join(lines))
                continue

            conf_file = self.adapter.get_config_file(proto, sname)
            if conf_file and conf_file.is_file():
                raw = conf_file.read_bytes()
                ext = ".ovpn" if proto == "openvpn" else ".conf"
                fname = f"{u['display_name']}_{proto}{ext}"
                self.send_document_bytes(
                    tg_id,
                    fname,
                    raw,
                    caption=f"📄 <b>{PROTOCOL_LABELS.get(proto, proto)} — {_esc(u['display_name'])}</b>",
                )
                if proto in ("wireguard", "amneziawg"):
                    qr_png = generate_qr_png(raw.decode("utf-8", errors="ignore"))
                    if qr_png:
                        self.send_photo_bytes(
                            tg_id,
                            f"{u['display_name']}_{proto}_qr.png",
                            qr_png,
                            caption=f"📷 <b>{PROTOCOL_LABELS.get(proto, proto)} QR — {_esc(u['display_name'])}</b>",
                        )

        self.send_message(
            tg_id,
            tr(lang, "configs_sent", username=_esc(u["display_name"])),
            reply_markup=self._kb([[(tr(lang, "btn_back"), f"svc:{uid}"), (tr(lang, "btn_home"), "home")]]),
        )

    def _show_service_creds(self, tg_id: int, cust: dict[str, Any], uid: int, edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        if not is_user_linked(self.bot_db_path, tg_id, uid) and not self._is_admin(tg_id):
            return
        u = get_unified_user(self.panel_db_path, self.adapter, uid, include_traffic=False)
        if not u:
            return
        pw = get_unified_user_vpn_password(self.panel_db_path, uid) or "—"
        txt = tr(lang, "creds_panel", username=_esc(u["display_name"]), password=_esc(pw))
        kb = self._kb([
            [(tr(lang, "btn_change_user"), f"svcren:{uid}", "primary"), (tr(lang, "btn_change_pass"), f"svcpw:{uid}", "primary")],
            [(tr(lang, "btn_unlink"), f"svcunlink:{uid}", "danger")],
            [(tr(lang, "btn_back"), f"svc:{uid}"), (tr(lang, "btn_home"), "home")],
        ])
        self.edit_message(tg_id, edit_msg_id, txt, reply_markup=kb)

    def _show_addons(self, tg_id: int, cust: dict[str, Any], uid: int, kind: str, edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        u = get_unified_user(self.panel_db_path, self.adapter, uid, include_traffic=False)
        if not u:
            return
        packs = list_addons(self.bot_db_path, kind=kind, only_enabled=True)
        if not packs:
            self.edit_message(tg_id, edit_msg_id, tr(lang, "no_addons"), reply_markup=self._kb([[(tr(lang, "btn_back"), f"svc:{uid}")]]))
            return
        bal = fmt_money(cust.get("balance_toman") or 0, cur, settings, lang)
        rows: list[list[Any]] = [
            [(f"{item_name(a, lang)} · {fmt_item_price(a['price_toman'], a['price_usd'], cur, settings, lang)}", f"buyaddon:{uid}:{a['id']}", "success")]
            for a in packs
        ]
        rows.append([(tr(lang, "btn_back"), f"svc:{uid}")])
        key = "select_addon_gb" if kind == "traffic" else "select_addon_days"
        self.edit_message(
            tg_id,
            edit_msg_id,
            tr(lang, key, username=_esc(u["display_name"]), balance=bal),
            reply_markup=self._kb(rows),
        )

    def _complete_addon_purchase(
        self,
        tg_id: int,
        cust: dict[str, Any],
        uid: int,
        addon_id: int,
        edit_msg_id: int = 0,
    ) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        if not is_user_linked(self.bot_db_path, tg_id, uid) and not self._is_admin(tg_id):
            return
        u = get_unified_user(self.panel_db_path, self.adapter, uid, include_traffic=False)
        addon = get_addon(self.bot_db_path, addon_id)
        if not u or not addon or not addon["enabled"]:
            self._show_service_detail(tg_id, cust, uid, edit_msg_id=edit_msg_id)
            return
        price_toman = effective_price_toman(addon["price_toman"], addon["price_usd"], cur, settings)
        fresh = get_customer(self.bot_db_path, tg_id) or cust
        if int(fresh["balance_toman"]) < price_toman:
            self._show_insufficient(tg_id, fresh, price_toman, edit_msg_id=edit_msg_id)
            return

        if addon["kind"] == "traffic":
            cur_gb = (int(u["data_limit_bytes"]) / BYTES_PER_GB) if int(u["data_limit_bytes"]) > 0 else 0.0
            new_gb = round(cur_gb + float(addon["amount"]), 2)
            ok, _, err = update_unified_user(self.panel_db_path, self.adapter, uid, data_limit_gb=new_gb)
        else:
            now = int(time.time())
            cur_exp = int(u.get("expires_at") or 0)
            rem_days = max(0, int((cur_exp - now + 86399) // 86400)) if cur_exp > now else 0
            new_days = rem_days + int(round(float(addon["amount"])))
            ok, _, err = update_unified_user(self.panel_db_path, self.adapter, uid, exp_days=new_days)

        if not ok:
            self.edit_message(tg_id, edit_msg_id, f"❌ {_esc(err)}", reply_markup=self._kb([[(tr(lang, "btn_back"), f"svc:{uid}")]]))
            return

        _, new_bal = adjust_customer_balance(
            self.bot_db_path,
            tg_id,
            -price_toman,
            order_kind="addon_gb" if addon["kind"] == "traffic" else "addon_days",
            item_name=f"{item_name(addon, 'en')} ({u['display_name']})",
            unified_user_id=uid,
            require_sufficient=True,
        )
        key = "addon_ok_gb" if addon["kind"] == "traffic" else "addon_ok_days"
        amt_val = float(addon["amount"]) if addon["kind"] == "traffic" else int(round(float(addon["amount"])))
        self.edit_message(
            tg_id,
            edit_msg_id,
            tr(lang, key, amount=amt_val, username=_esc(u["display_name"]), balance=fmt_money(new_bal, cur, settings, lang)),
            reply_markup=self._kb([[(tr(lang, "btn_back"), f"svc:{uid}"), (tr(lang, "btn_home"), "home")]]),
        )

    def _show_wallet(self, tg_id: int, cust: dict[str, Any], edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        fresh = get_customer(self.bot_db_path, tg_id) or cust
        orders = list_customer_orders(self.bot_db_path, tg_id, limit=6)
        if orders:
            hist_lines = []
            for o in orders:
                amt = int(o.get("amount_toman") or 0)
                sign = "+" if amt >= 0 else "-"
                hist_lines.append(f"• {_esc(o['item_name'])}: <b>{sign}{fmt_money(abs(amt), cur, settings, lang)}</b>")
            history = "\n".join(hist_lines)
        else:
            history = tr(lang, "wallet_empty")
        txt = tr(
            lang,
            "wallet_panel",
            balance=fmt_money(fresh.get("balance_toman") or 0, cur, settings, lang),
            history=history,
        )
        kb = self._kb([[(tr(lang, "btn_topup"), "topup", "success")], [(tr(lang, "btn_home"), "home")]])
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=kb)
        else:
            self.send_message(tg_id, txt, reply_markup=kb)

    def _show_topup_amounts(self, tg_id: int, cust: dict[str, Any], edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        if cur == "USD":
            quick = [("$2", "tuamt:2", "success"), ("$5", "tuamt:5", "success"), ("$10", "tuamt:10", "success"), ("$20", "tuamt:20", "success")]
            unit = "USD"
        else:
            u = "تومان" if lang == "fa" else "Toman"
            quick = [
                (f"50,000 {u}", "tuamt:50000", "success"),
                (f"100,000 {u}", "tuamt:100000", "success"),
                (f"200,000 {u}", "tuamt:200000", "success"),
                (f"500,000 {u}", "tuamt:500000", "success"),
            ]
            unit = u
        kb = self._kb([
            quick[:2],
            quick[2:],
            [(tr(lang, "btn_custom_amount"), "tucust", "primary")],
            [(tr(lang, "btn_back"), "wallet")],
        ])
        self.edit_message(tg_id, edit_msg_id, tr(lang, "topup_choose", cur_unit=unit), reply_markup=kb)

    def _format_payment_methods_html(self, cur: str, lang: str, settings: dict[str, str]) -> str:
        methods = list_payment_methods(self.bot_db_path, currency=cur, only_enabled=True)
        if not methods:
            methods = list_payment_methods(self.bot_db_path, only_enabled=True)
        if methods:
            blocks: list[str] = []
            for m in methods:
                icon = "💳" if m["method_type"] == "card" else "🪙"
                lines = [f"{icon} <b>{_esc(m['title'])}</b>"]
                if m.get("account_number"):
                    acc_lbl = ("شماره کارت" if lang == "fa" else "Card") if m["method_type"] == "card" else ("آدرس" if lang == "fa" else "Address")
                    lines.append(f"• {acc_lbl}: <code>{_esc(m['account_number'])}</code>")
                if m.get("owner_name"):
                    own_lbl = "به نام" if lang == "fa" else "Owner"
                    lines.append(f"• {own_lbl}: <b>{_esc(m['owner_name'])}</b>")
                if m.get("note"):
                    lines.append(f"• {_esc(m['note'])}")
                blocks.append("\n".join(lines))
            return "\n\n".join(blocks)
        legacy = (settings.get("payment_info_usd" if cur == "USD" else "payment_info_irt") or "").strip()
        if not legacy:
            legacy = (settings.get("payment_info_irt") or settings.get("payment_info_usd") or "").strip()
        return _esc(legacy) if legacy else ""

    def _start_topup_receipt(self, tg_id: int, cust: dict[str, Any], raw_amt: float, edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        pay_info_html = self._format_payment_methods_html(cur, lang, settings)
        if not pay_info_html:
            txt = tr(lang, "no_pay_info")
            kb = self._kb([[(tr(lang, "btn_back"), "wallet")]])
            if edit_msg_id:
                self.edit_message(tg_id, edit_msg_id, txt, reply_markup=kb)
            else:
                self.send_message(tg_id, txt, reply_markup=kb)
            return

        if cur == "USD":
            amt_toman = usd_to_toman_int(raw_amt, settings)
            disp = fmt_usd(raw_amt)
        else:
            amt_toman = int(round(raw_amt))
            disp = fmt_money(amt_toman, "IRT", settings, lang)

        set_customer_state(
            self.bot_db_path,
            tg_id,
            "topup_wait_receipt",
            {"amount_toman": amt_toman, "display_amount": disp, "currency": cur},
        )
        txt = tr(lang, "topup_instructions", amount=disp, pay_info=pay_info_html)
        kb = self._kb([[(tr(lang, "btn_cancel"), "wallet", "danger")]])
        if edit_msg_id:
            self.edit_message(tg_id, edit_msg_id, txt, reply_markup=kb)
        else:
            self.send_message(tg_id, txt, reply_markup=kb)

    def _show_referral(self, tg_id: int, cust: dict[str, Any], edit_msg_id: int = 0) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        bot_u = self._bot_username_cache or settings.get("bot_username") or ""
        if not bot_u:
            token = get_telegram_config(self.panel_db_path)["bot_token"]
            bot_u = self._refresh_bot_username(token)
        link = f"https://t.me/{bot_u}?start=ref_{tg_id}" if bot_u else f"/start ref_{tg_id}"
        inv_cnt, earned_toman = count_referrals(self.bot_db_path, tg_id)
        pct = float(settings.get("ref_percent") or 0)
        fixed = int(round(float(settings.get("ref_fixed_toman") or 0)))
        parts = []
        if pct > 0:
            parts.append(f"{pct:g}%")
        if fixed > 0:
            parts.append(fmt_money(fixed, cur, settings, lang))
        reward_str = " + ".join(parts) or "0"
        txt = tr(
            lang,
            "referral_panel",
            link=_esc(link),
            reward=reward_str,
            count=inv_cnt,
            earned=fmt_money(earned_toman, cur, settings, lang),
        )
        self.edit_message(tg_id, edit_msg_id, txt, reply_markup=self._kb([[(tr(lang, "btn_home"), "home")]]))

    # ------------------------------------------------------------------
    # Admin Flows (In-Telegram & Shared with Web Panel)
    # ------------------------------------------------------------------
    def _notify_admin_new_payment(self, pay: dict[str, Any], cust: dict[str, Any]) -> None:
        admin_cid = get_telegram_config(self.panel_db_path)["chat_id"]
        if not admin_cid:
            return
        who = f"{_esc(cust.get('full_name') or 'User')}"
        if cust.get("tg_username"):
            who += f" (@{_esc(cust['tg_username'])})"
        caption = (
            f"💳 <b>New Top-Up Receipt #{pay['id']}</b>\n"
            f"<blockquote>👤 User · {who} (<code>{cust['tg_id']}</code>)\n"
            f"💰 Amount · <b>{_esc(pay['display_amount'])}</b> ({pay['amount_toman']:,} Toman)</blockquote>"
        )
        kb = self._kb([
            [("✅ Approve", f"admappr:{pay['id']}", "success"), ("❌ Reject", f"admrej:{pay['id']}", "danger")],
            [("✏️ Approve Custom Amount", f"admcappr:{pay['id']}", "primary")],
        ])
        if pay.get("receipt_file_id"):
            res = self.send_photo_file_id(admin_cid, pay["receipt_file_id"], caption=caption, reply_markup=kb)
        else:
            res = self.send_message(admin_cid, caption, reply_markup=kb)
        if res.get("message_id"):
            set_payment_admin_msg(self.bot_db_path, int(pay["id"]), int(res["message_id"]))

    def process_payment_decision(
        self,
        payment_id: int,
        *,
        approve: bool,
        override_amount_toman: int | None = None,
        admin_note: str = "",
    ) -> tuple[bool, dict[str, Any] | None]:
        """Approve or reject a receipt, notify customer + inviter, and update admin Telegram message."""
        ok, pay, ref_bonus = decide_payment(
            self.bot_db_path,
            payment_id,
            approve=approve,
            override_amount_toman=override_amount_toman,
            admin_note=admin_note,
        )
        if not ok or not pay:
            return False, pay

        settings = get_store_settings(self.bot_db_path)
        cust = get_customer(self.bot_db_path, int(pay["tg_id"]))
        if cust:
            c_lang = cust.get("lang") or "en"
            c_cur = cust.get("currency") or "IRT"
            if approve:
                self.send_message(
                    cust["tg_id"],
                    tr(
                        c_lang,
                        "payment_approved_user",
                        pid=pay["id"],
                        amount=fmt_money(pay["amount_toman"], c_cur, settings, c_lang),
                        balance=fmt_money(cust["balance_toman"], c_cur, settings, c_lang),
                    ),
                    reply_markup=self._kb([[(tr(c_lang, "btn_buy"), "buy", "success"), (tr(c_lang, "btn_home"), "home")]]),
                )
            else:
                self.send_message(
                    cust["tg_id"],
                    tr(c_lang, "payment_rejected_user", pid=pay["id"], note=_esc(admin_note or "")),
                    reply_markup=self._kb([[(tr(c_lang, "btn_wallet"), "wallet", "primary")]]),
                )

        if ref_bonus:
            inviter = get_customer(self.bot_db_path, int(ref_bonus["inviter_id"]))
            if inviter:
                i_lang = inviter.get("lang") or "en"
                i_cur = inviter.get("currency") or "IRT"
                self.send_message(
                    inviter["tg_id"],
                    tr(
                        i_lang,
                        "referral_earned_user",
                        bonus=fmt_money(ref_bonus["bonus_toman"], i_cur, settings, i_lang),
                    ),
                )

        admin_cid = get_telegram_config(self.panel_db_path)["chat_id"]
        if admin_cid and int(pay.get("admin_msg_id") or 0) > 0:
            badge = f"✅ APPROVED ({pay['amount_toman']:,} Toman)" if approve else "❌ REJECTED"
            cap = f"💳 <b>Receipt #{pay['id']} — {badge}</b>\nUser: <code>{pay['tg_id']}</code>"
            if pay.get("receipt_file_id"):
                self.edit_caption(admin_cid, int(pay["admin_msg_id"]), cap)
            else:
                self.edit_message(admin_cid, int(pay["admin_msg_id"]), cap)
        return True, pay

    def broadcast_message(self, text: str) -> tuple[int, int]:
        customers = list_customers(self.bot_db_path)
        sent = 0
        for c in customers:
            res = self.send_message(c["tg_id"], text)
            if res:
                sent += 1
        return sent, len(customers)

    def _handle_admin_callback(self, tg_id: int, cust: dict[str, Any], data: str, msg_id: int) -> None:
        lang = cust.get("lang") or "en"
        cur = cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)

        if data == "admin":
            set_customer_state(self.bot_db_path, tg_id, "", {})
            st = get_store_stats(self.bot_db_path)
            cpu = round(psutil.cpu_percent(interval=None), 1)
            ram = round(psutil.virtual_memory().percent, 1)
            txt = tr(
                lang,
                "admin_panel",
                customers=st["total_customers"],
                vpns=st["total_linked_vpns"],
                pending=st["pending_payments"],
                topups=fmt_money(st["total_topups_toman"], cur, settings, lang),
                sales=fmt_money(st["total_sales_toman"], cur, settings, lang),
                cpu=cpu,
                ram=ram,
            )
            pend_style = "primary" if int(st["pending_payments"] or 0) > 0 else None
            kb = self._kb([
                [(tr(lang, "btn_admin_pending", n=st["pending_payments"]), "adm_pending", pend_style)],
                [(tr(lang, "btn_admin_find"), "adm_find"), (tr(lang, "btn_admin_broadcast"), "adm_broadcast")],
                [(tr(lang, "btn_home"), "home")],
            ])
            self.edit_message(tg_id, msg_id, txt, reply_markup=kb)
            return

        if data == "adm_pending":
            pending = [p for p in list_payments(self.bot_db_path, limit=20) if p["status"] == "pending"]
            if not pending:
                self.edit_message(tg_id, msg_id, tr(lang, "admin_no_pending"), reply_markup=self._kb([[(tr(lang, "btn_back"), "admin")]]))
                return
            for p in pending[:5]:
                who = p.get("full_name") or p.get("tg_username") or str(p["tg_id"])
                cap = (
                    f"⏳ <b>Pending Receipt #{p['id']}</b>\n"
                    f"<blockquote>👤 {_esc(who)} (<code>{p['tg_id']}</code>)\n"
                    f"💰 <b>{_esc(p['display_amount'])}</b> ({p['amount_toman']:,} Toman)</blockquote>"
                )
                kb = self._kb([
                    [("✅ Approve", f"admappr:{p['id']}", "success"), ("❌ Reject", f"admrej:{p['id']}", "danger")],
                    [("✏️ Custom Amount", f"admcappr:{p['id']}", "primary")],
                ])
                if p.get("receipt_file_id"):
                    self.send_photo_file_id(tg_id, p["receipt_file_id"], caption=cap, reply_markup=kb)
                else:
                    self.send_message(tg_id, cap, reply_markup=kb)
            return

        if data.startswith("admappr:"):
            pid = int(data.split(":")[1])
            self.process_payment_decision(pid, approve=True)
            return

        if data.startswith("admrej:"):
            pid = int(data.split(":")[1])
            self.process_payment_decision(pid, approve=False)
            return

        if data.startswith("admcappr:"):
            pid = int(data.split(":")[1])
            pay = get_payment(self.bot_db_path, pid)
            if not pay or pay["status"] != "pending":
                return
            set_customer_state(self.bot_db_path, tg_id, "adm_custom_approve", {"pid": pid})
            self.send_message(
                tg_id,
                tr(lang, "admin_ask_custom_approve", pid=pid, cur=f"{pay['amount_toman']:,}"),
                reply_markup=self._kb([[(tr(lang, "btn_cancel"), "admin", "danger")]]),
            )
            return

        if data == "adm_find":
            set_customer_state(self.bot_db_path, tg_id, "adm_find", {})
            self.edit_message(tg_id, msg_id, tr(lang, "admin_ask_find"), reply_markup=self._kb([[(tr(lang, "btn_cancel"), "admin", "danger")]]))
            return

        if data == "adm_broadcast":
            set_customer_state(self.bot_db_path, tg_id, "adm_broadcast", {})
            self.edit_message(tg_id, msg_id, tr(lang, "admin_ask_broadcast"), reply_markup=self._kb([[(tr(lang, "btn_cancel"), "admin", "danger")]]))
            return

        if data.startswith("admbal:"):
            target_id = int(data.split(":")[1])
            set_customer_state(self.bot_db_path, tg_id, "adm_bal_delta", {"target_tg_id": target_id})
            self.send_message(
                tg_id,
                tr(lang, "admin_ask_bal_delta", tg_id=target_id),
                reply_markup=self._kb([[(tr(lang, "btn_cancel"), "admin", "danger")]]),
            )
            return

        if data.startswith("admtog:"):
            uid = int(data.split(":")[1])
            u = get_unified_user(self.panel_db_path, self.adapter, uid, include_traffic=False)
            if u:
                new_active = u["status"] != "active"
                set_unified_user_status(self.panel_db_path, self.adapter, uid, active=new_active)
                st_txt = "Active ✅" if new_active else "Paused ⏸"
                self.send_message(tg_id, f"👤 <code>{_esc(u['display_name'])}</code> → <b>{st_txt}</b>")
            return

    def _admin_show_search_result(self, tg_id: int, admin_cust: dict[str, Any], query: str) -> None:
        lang = admin_cust.get("lang") or "en"
        cur = admin_cust.get("currency") or "IRT"
        settings = get_store_settings(self.bot_db_path)
        q = query.lstrip("@").strip().lower()
        found_c: dict[str, Any] | None = None
        for c in list_customers(self.bot_db_path):
            if str(c["tg_id"]) == q or (c.get("tg_username") or "").lower() == q or q in (c.get("full_name") or "").lower():
                found_c = c
                break
        if found_c:
            bal = fmt_money(found_c["balance_toman"], cur, settings, lang)
            lines = [
                f"👤 <b>{_esc(found_c.get('full_name') or 'Customer')}</b> (@{_esc(found_c.get('tg_username') or '—')})",
                f"<blockquote>🆔 ID · <code>{found_c['tg_id']}</code>",
                f"💰 Balance · <b>{bal}</b>",
                f"🔗 Linked VPNs · <b>{len(found_c.get('linked_user_ids') or [])}</b></blockquote>",
            ]
            rows: list[list[Any]] = [[("💰 Adjust Balance", f"admbal:{found_c['tg_id']}", "success")]]
            for uid in (found_c.get("linked_user_ids") or [])[:5]:
                u = get_unified_user(self.panel_db_path, self.adapter, uid, include_traffic=False)
                if u:
                    is_act = u["status"] == "active"
                    lbl = f"{'⏸ Pause' if is_act else '▶️ Enable'} {u['display_name']}"
                    rows.append([(lbl, f"admtog:{uid}", "danger" if is_act else "success")])
            rows.append([(tr(lang, "btn_admin"), "admin")])
            self.send_message(tg_id, "\n".join(lines), reply_markup=self._kb(rows))
            return

        # Fallback: search Unified VPN Users directly
        for u in list_unified_users(self.panel_db_path, self.adapter, include_traffic=True):
            if u["username"].lower() == q:
                is_act = u["status"] == "active"
                lbl = f"{'⏸ Pause' if is_act else '▶️ Enable'} {u['display_name']}"
                self.send_message(
                    tg_id,
                    f"👤 <b>{_esc(u['display_name'])}</b>\n"
                    f"<blockquote>Status · <b>{u['status']}</b>\n"
                    f"Traffic · <b>{u['total_fmt']} / {u['limit_fmt']}</b></blockquote>",
                    reply_markup=self._kb([[(lbl, f"admtog:{u['id']}", "danger" if is_act else "success")], [(tr(lang, "btn_admin"), "admin")]]),
                )
                return

        self.send_message(tg_id, tr(lang, "admin_not_found"), reply_markup=self._kb([[(tr(lang, "btn_admin"), "admin")]]))
