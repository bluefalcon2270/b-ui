"""Comprehensive end-to-end tests for the BlueFalcon Telegram Bot & VPN Store engine."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from app import create_app
from app.unified_users import get_unified_user, list_unified_users, verify_portal_user
from engines.telegram.core.bot import TelegramStoreBot
from engines.telegram.core.db import (
    get_customer,
    get_linked_user_ids,
    get_payment,
    list_payments,
    save_addon,
    save_plan,
    update_store_settings,
)


def _setup_app_with_telegram(tmp_path: Path):
    modules_root = tmp_path / "engines"
    # Copy real telegram plugin + xray engine for isolated activation
    repo_root = Path(__file__).resolve().parent.parent
    tg_dst = modules_root / "telegram"
    shutil.copytree(repo_root / "engines" / "telegram", tg_dst, ignore=shutil.ignore_patterns("data", "__pycache__"))
    (tg_dst / "data").mkdir(parents=True, exist_ok=True)
    (tg_dst / "data" / ".installed").write_text("", encoding="utf-8")

    db_path = tmp_path / "panel.db"
    bot_db = tmp_path / "telegram.db"
    app = create_app(
        {
            "TESTING": True,
            "BF_DB_PATH": str(db_path),
            "BF_DEPLOY_LOG": str(tmp_path / "deploy.log"),
            "BF_MODULES_ROOT": str(modules_root),
            "BF_TG_BOT_DB_PATH": str(bot_db),
            "BF_DEFAULT_PANEL_URLS": False,
        }
    )
    client = app.test_client()
    # Complete initial setup and log in
    r = client.post("/setup", data={"username": "admin", "password": "secretpassword", "confirm_password": "secretpassword"})
    assert r.status_code in (200, 302)
    client.post("/login", data={"username": "admin", "password": "secretpassword"})
    return app, client, db_path, bot_db


class _CaptureBot(TelegramStoreBot):
    """Subclass capturing all outbound Telegram messages/edits/docs without network I/O."""

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.sent: list[dict[str, Any]] = []
        self._msg_seq = 100

    def api_call(self, token: str, method: str, payload: dict[str, Any] | None = None, timeout: float = 12.0):
        self._msg_seq += 1
        rec = {"method": method, "payload": dict(payload or {}), "msg_id": self._msg_seq}
        self.sent.append(rec)
        if method == "getMe":
            return True, {"ok": True, "result": {"username": "bluefalcon_test_bot"}}, ""
        return True, {"ok": True, "result": {"message_id": self._msg_seq}}, ""

    def send_photo_bytes(self, chat_id, filename, png_bytes, caption="", reply_markup=None):
        self._msg_seq += 1
        self.sent.append({"method": "sendPhotoBytes", "chat_id": str(chat_id), "filename": filename, "caption": caption, "reply_markup": reply_markup})
        return {"message_id": self._msg_seq}

    def send_document_bytes(self, chat_id, filename, file_bytes, caption=""):
        self._msg_seq += 1
        self.sent.append({"method": "sendDocumentBytes", "chat_id": str(chat_id), "filename": filename, "caption": caption})
        return {"message_id": self._msg_seq}


def _msg_update(tg_id: int, text: str = "", username: str = "alice", full_name: str = "Alice", photo_id: str = "") -> dict[str, Any]:
    msg: dict[str, Any] = {
        "message_id": 1,
        "chat": {"id": tg_id, "type": "private"},
        "from": {"id": tg_id, "username": username, "first_name": full_name},
    }
    if text:
        msg["text"] = text
    if photo_id:
        msg["photo"] = [{"file_id": photo_id}]
    return {"update_id": 1, "message": msg}


def _cb_update(tg_id: int, data: str, username: str = "alice", full_name: str = "Alice", msg_id: int = 50) -> dict[str, Any]:
    return {
        "update_id": 2,
        "callback_query": {
            "id": "cb1",
            "from": {"id": tg_id, "username": username, "first_name": full_name},
            "message": {"message_id": msg_id, "chat": {"id": tg_id, "type": "private"}},
            "data": data,
        },
    }


def test_telegram_plugin_panel_routes_and_no_duplicate_pref_tab(tmp_path: Path, monkeypatch):
    app, client, _db, bot_db = _setup_app_with_telegram(tmp_path)
    adapter = app.extensions["bluefalcon"]["unified_adapter"]

    # Also verify /telegram/ renders cleanly when Xray + OpenVPN + inbounds are installed
    monkeypatch.setattr(adapter, "installed_protocols", lambda: ["openvpn", "xray"])
    monkeypatch.setattr(
        adapter,
        "list_xray_inbound_choices",
        lambda: [{"key": "local:1", "remark": "Paris - Apple", "port": 443, "server": "Local VPS"}],
    )

    # Dedicated /telegram/ tab renders Bot (Connection + Notifications & Backups) & Store (OFF by default)
    tg_page = client.get("/telegram/")
    assert tg_page.status_code == 200
    assert b"Bot Connection" in tg_page.data
    assert b"Notifications &amp; Backups" in tg_page.data
    assert b"Store Bot" in tg_page.data
    assert b"Interactive Xray Store" not in tg_page.data
    assert b"Xray Plans" in tg_page.data
    assert b"Payments" in tg_page.data
    assert b"Customers" in tg_page.data
    assert b"Paris - Apple" in tg_page.data
    # Store Bot is disabled by default -> store content & Payments/Customers tabs start hidden
    assert b'id="tg-tab-btn-payments" class="tg-tab bf-subtab-btn hidden"' in tg_page.data
    assert b'id="tg-tab-btn-customers" class="tg-tab bf-subtab-btn hidden"' in tg_page.data
    assert b'id="tg-store-content" class="hidden space-y-5"' in tg_page.data

    # Toggling Store Bot ON via /telegram/api/store-settings unlocks Store content, Payments & Customers
    r_st = client.post(
        "/telegram/api/store-settings",
        json={
            "store_enabled": True,
            "support_username": "@bf_support",
            "public_origin": "https://sub.example.com/",
            "welcome_en": "BlueFalcon Shop",
            "welcome_fa": "فروشگاه بلوفالکون",
            "device_limit_action": "warn",
        },
    )
    assert r_st.status_code == 200 and r_st.get_json()["store_enabled"] is True
    # Saving Bot Connection without store_enabled never clobbers Store Bot state
    r_bot_only = client.post(
        "/telegram/api/setup",
        json={"tg_enabled": True, "tg_bot_token": "123456:TESTTOKEN", "tg_chat_id": "999000"},
    )
    assert r_bot_only.status_code == 200
    tg_page_on = client.get("/telegram/")
    assert b'id="tg-tab-btn-payments" class="tg-tab bf-subtab-btn "' in tg_page_on.data
    assert b'id="tg-store-content" class=" space-y-5"' in tg_page_on.data

    pref_page = client.get("/preferences")
    assert pref_page.status_code == 200
    assert b"tab-btn-telegram" not in pref_page.data

    # Save Setup & Payments config via API
    r_setup = client.post(
        "/telegram/api/setup",
        json={
            "tg_enabled": True,
            "tg_bot_token": "123456:TESTTOKEN",
            "tg_chat_id": "999000",
            "store_enabled": True,
            "support_username": "@bf_support",
            "trial_enabled": True,
            "trial_mb": 500,
            "trial_days": 1,
            "ref_enabled": True,
            "ref_percent": 10,
            "ref_fixed_toman": 5000,
        },
    )
    assert r_setup.status_code == 200
    assert r_setup.get_json()["ok"] is True

    r_pay = client.post(
        "/telegram/api/payments-config",
        json={
            "usd_to_toman": 60000,
            "min_topup_toman": 20000,
            "min_topup_usd": 1,
            "payment_info_irt": "Card 6037-9975-1111-2222",
            "payment_info_usd": "USDT TRC20: TTEST123",
        },
    )
    assert r_pay.status_code == 200

    # Create Plan & Add-On via API
    r_plan = client.post(
        "/telegram/api/plans",
        json={
            "name_en": "Pro 50GB",
            "name_fa": "حرفه‌ای ۵۰ گیگ",
            "data_gb": 50,
            "days": 30,
            "price_toman": 100000,
            "price_usd": 2.0,
            "protocols": [],
            "enabled": True,
        },
    )
    assert r_plan.status_code == 200
    plan_id = r_plan.get_json()["plan"]["id"]

    r_addon = client.post(
        "/telegram/api/addons",
        json={"kind": "traffic", "amount": 20, "price_toman": 30000, "price_usd": 0.5},
    )
    assert r_addon.status_code == 200
    addon_id = r_addon.get_json()["addon"]["id"]

    # Delete endpoints work
    assert client.post(f"/telegram/api/plans/{plan_id}/delete").status_code == 200
    assert client.post(f"/telegram/api/addons/{addon_id}/delete").status_code == 200


def test_telegram_full_store_onboarding_purchase_transfer_referral_trial(tmp_path: Path):
    app, client, panel_db, bot_db = _setup_app_with_telegram(tmp_path)
    adapter = app.extensions["bluefalcon"]["unified_adapter"]

    # Configure bot credentials, payment instructions, trial & referral
    client.post(
        "/telegram/api/setup",
        json={
            "tg_enabled": True,
            "tg_bot_token": "123456:TESTTOKEN",
            "tg_chat_id": "999000",
            "store_enabled": True,
            "trial_enabled": True,
            "trial_mb": 512,
            "trial_days": 2,
            "trial_protocols": [],
            "ref_enabled": True,
            "ref_percent": 10,
            "ref_fixed_toman": 5000,
        },
    )
    update_store_settings(
        bot_db,
        {
            "usd_to_toman": "60000",
            "payment_info_irt": "Card 6037-9975-0000-1111",
            "payment_info_usd": "USDT: TABC123",
        },
    )
    plan = save_plan(
        bot_db,
        {
            "name_en": "Monthly 50GB",
            "name_fa": "یک‌ماهه ۵۰ گیگ",
            "data_gb": 50,
            "days": 30,
            "price_toman": 100000,
            "price_usd": 2.0,
            "protocols": [],
            "enabled": True,
        },
    )
    addon_gb = save_addon(bot_db, {"kind": "traffic", "amount": 25, "price_toman": 40000})
    addon_days = save_addon(bot_db, {"kind": "days", "amount": 15, "price_toman": 20000})

    bot = _CaptureBot(panel_db, tmp_path / "engines", adapter, bot_db)

    # 1. Inviter (Alice = 1001) onboards in Persian + Toman
    bot.handle_update(_msg_update(1001, "/start", "alice", "Alice"))
    assert any("Choose your language" in m["payload"].get("text", "") for m in bot.sent)
    bot.handle_update(_cb_update(1001, "lang:fa:1", "alice", "Alice"))
    bot.handle_update(_cb_update(1001, "cur:IRT:1", "alice", "Alice"))
    alice = get_customer(bot_db, 1001)
    assert alice["lang"] == "fa"
    assert alice["currency"] == "IRT"

    # Alice switches to USD in Settings and back to IRT
    bot.handle_update(_cb_update(1001, "cur:USD:0", "alice", "Alice"))
    assert get_customer(bot_db, 1001)["currency"] == "USD"
    bot.handle_update(_cb_update(1001, "cur:IRT:0", "alice", "Alice"))
    assert get_customer(bot_db, 1001)["currency"] == "IRT"

    # 2. Bob (2002) joins via Alice's referral link in English + Toman
    bot.handle_update(_msg_update(2002, "/start ref_1001", "bob", "Bob"))
    bot.handle_update(_cb_update(2002, "lang:en:1", "bob", "Bob"))
    bot.handle_update(_cb_update(2002, "cur:IRT:1", "bob", "Bob"))
    bob = get_customer(bot_db, 2002)
    assert bob["referred_by"] == 1001

    # 3. Bob tops up 200,000 Toman by uploading receipt photo -> Admin approves with 1 tap!
    bot.handle_update(_cb_update(2002, "topup", "bob", "Bob"))
    bot.handle_update(_cb_update(2002, "tuamt:200000", "bob", "Bob"))
    bot.handle_update(_msg_update(2002, username="bob", full_name="Bob", photo_id="FILE_RECEIPT_1"))
    pays = list_payments(bot_db)
    assert len(pays) == 1
    assert pays[0]["status"] == "pending"
    pay_id = pays[0]["id"]

    # Admin (999000) approves receipt via inline callback
    bot.handle_update(_cb_update(999000, f"admappr:{pay_id}", "admin", "Admin"))
    assert get_payment(bot_db, pay_id)["status"] == "approved"
    assert get_customer(bot_db, 2002)["balance_toman"] == 200000
    # Alice receives 10% (20,000) + 5,000 fixed = 25,000 Toman referral bonus!
    assert get_customer(bot_db, 1001)["balance_toman"] == 25000

    # 4. Bob buys the 50GB plan with CUSTOM username & password ("blue22" / "pass123")
    bot.handle_update(_cb_update(2002, f"buycust:{plan['id']}", "bob", "Bob"))
    bot.handle_update(_msg_update(2002, "blue22", "bob", "Bob"))
    bot.handle_update(_msg_update(2002, "pass123", "bob", "Bob"))
    assert get_customer(bot_db, 2002)["balance_toman"] == 100000
    bob_links = get_linked_user_ids(bot_db, 2002)
    assert len(bob_links) == 1
    uid = bob_links[0]
    u = get_unified_user(panel_db, adapter, uid, include_traffic=False)
    assert u["username"] == "blue22"
    assert verify_portal_user(panel_db, "blue22", "pass123") is not None

    # 5. Bob buys +25 GB add-on and +15 Days renewal from remaining 100,000 balance
    bot.handle_update(_cb_update(2002, f"buyaddon:{uid}:{addon_gb['id']}", "bob", "Bob"))
    bot.handle_update(_cb_update(2002, f"buyaddon:{uid}:{addon_days['id']}", "bob", "Bob"))
    assert get_customer(bot_db, 2002)["balance_toman"] == 40000
    u_ext = get_unified_user(panel_db, adapter, uid, include_traffic=False)
    assert u_ext["data_limit_gb"] == 75.0
    assert u_ext["total_days"] >= 44

    # 6. Bob renames "blue22" -> "blue99", changes password -> "newpw7", and unlinks it
    bot.handle_update(_cb_update(2002, f"svcren:{uid}", "bob", "Bob"))
    bot.handle_update(_msg_update(2002, "blue99", "bob", "Bob"))
    bot.handle_update(_cb_update(2002, f"svcpw:{uid}", "bob", "Bob"))
    bot.handle_update(_msg_update(2002, "newpw7", "bob", "Bob"))
    assert verify_portal_user(panel_db, "blue99", "newpw7") is not None

    bot.handle_update(_cb_update(2002, f"svcunlink:{uid}", "bob", "Bob"))
    assert get_linked_user_ids(bot_db, 2002) == []

    # 7. Friend Alice links "blue99" to HER Telegram account using username + password!
    bot.handle_update(_cb_update(1001, "link", "alice", "Alice"))
    bot.handle_update(_msg_update(1001, "blue99", "alice", "Alice"))
    bot.handle_update(_msg_update(1001, "newpw7", "alice", "Alice"))
    assert get_linked_user_ids(bot_db, 1001) == [uid]

    # 8. Alice claims 1-time Free Trial (random creds); 2nd attempt is blocked
    before_count = len(list_unified_users(panel_db, adapter, include_traffic=False))
    bot.handle_update(_cb_update(1001, "trialrand", "alice", "Alice"))
    assert get_customer(bot_db, 1001)["trial_used"] == 1
    assert len(list_unified_users(panel_db, adapter, include_traffic=False)) == before_count + 1
    bot.handle_update(_cb_update(1001, "trialrand", "alice", "Alice"))
    assert len(list_unified_users(panel_db, adapter, include_traffic=False)) == before_count + 1

    # 9. Admin broadcast reaches all registered bot users (Alice, Bob, and Admin)
    sent_cnt, total_cnt = bot.broadcast_message("Hello all users!")
    assert sent_cnt == 3 and total_cnt == 3

    # 10. Smart auto-named plans (zero duplication) & clean $1 price formatting + reordering
    auto_p = save_plan(
        bot_db,
        {"name_en": "", "name_fa": "", "data_gb": 100, "days": 30, "price_toman": 100000, "price_usd": 1.0, "protocols": [], "enabled": True},
    )
    bot.sent.clear()
    bot.handle_update(_cb_update(2002, "cur:USD:0", "bob", "Bob"))
    bot.handle_update(_cb_update(2002, "buyproto:bundle", "bob", "Bob"))
    kb_texts = [
        btn["text"]
        for m in bot.sent
        for row in (m["payload"].get("reply_markup") or {}).get("inline_keyboard", [])
        for btn in row
    ]
    assert "1 Month · 100GB · $1" in kb_texts
    assert "Monthly 50GB · $2" in kb_texts

    bot.sent.clear()
    bot.handle_update(_cb_update(1001, "buyproto:bundle", "alice", "Alice"))
    kb_fa = [
        btn["text"]
        for m in bot.sent
        for row in (m["payload"].get("reply_markup") or {}).get("inline_keyboard", [])
        for btn in row
    ]
    assert "۱ ماهه · 100 گیگ · 100,000 تومان" in kb_fa

    # Reorder plan up via panel API
    mv = client.post(f"/telegram/api/plans/{auto_p['id']}/move", json={"direction": "up"})
    assert mv.status_code == 200 and mv.get_json()["ok"] is True
    plans_after = client.get("/telegram/api/plans").get_json()["plans"]
    assert plans_after[0]["id"] == auto_p["id"]


def test_v137_minimal_menu_payment_methods_custom_builder_and_device_limits(tmp_path: Path):
    from app.db import get_connection
    from app.unified_users import DeviceLimitTracker, create_unified_user, enforce_device_limits

    app, client, panel_db, bot_db = _setup_app_with_telegram(tmp_path)
    adapter = app.extensions["bluefalcon"]["unified_adapter"]

    client.post(
        "/telegram/api/setup",
        json={
            "tg_enabled": True,
            "tg_bot_token": "123456:TESTTOKEN",
            "tg_chat_id": "999000",
            "store_enabled": True,
            "ref_enabled": True,
            "device_limit_action": "pause",
        },
    )

    # 1. Structured Payment Methods CRUD (Card Number + Owner Name & Crypto)
    r_pm = client.post(
        "/telegram/api/payment-methods",
        json={
            "method_type": "card",
            "currency": "IRT",
            "title": "Mellat Bank",
            "account_number": "6104-3378-1111-2222",
            "owner_name": "Ali Rezaei",
            "note": "Send exact amount",
            "enabled": True,
        },
    )
    assert r_pm.status_code == 200 and r_pm.get_json()["ok"] is True
    pm_id = r_pm.get_json()["method"]["id"]
    tg_html = client.get("/telegram/").data
    assert b"6104-3378-1111-2222" in tg_html
    assert b"Ali Rezaei" in tg_html

    # 2. Enable Custom Plan Builder (1000/GB, 1000/Day, +50% per extra device)
    r_cb = client.post(
        "/telegram/api/custom-builder",
        json={
            "custom_enabled": True,
            "custom_protocols": ["openvpn", "xray"],
            "custom_price_per_gb": 1000,
            "custom_price_per_day": 1000,
            "custom_extra_device_pct": 50,
            "custom_min_gb": 10,
            "custom_max_gb": 500,
            "custom_min_days": 7,
            "custom_max_days": 365,
        },
    )
    assert r_cb.status_code == 200 and r_cb.get_json()["ok"] is True

    bot = _CaptureBot(panel_db, tmp_path / "engines", adapter, bot_db)

    # 3. Verify exact Main Menu row layout:
    # Row 1: Products | Row 2: Wallet + My Services | Row 3: Refer Friend + Settings (no Link Account on main menu)
    bot.handle_update(_msg_update(3003, "/start", "charlie", "Charlie"))
    bot.handle_update(_cb_update(3003, "lang:en:1", "charlie", "Charlie"))
    bot.sent.clear()
    bot.handle_update(_cb_update(3003, "cur:IRT:1", "charlie", "Charlie"))
    menu_rows = [
        [btn["text"] for btn in row]
        for m in bot.sent
        if (m["payload"].get("reply_markup") or {}).get("inline_keyboard")
        for row in m["payload"]["reply_markup"]["inline_keyboard"]
    ]
    assert menu_rows[0] == ["💎 Products"]
    assert menu_rows[1] == ["💰 Wallet", "📊 My Services"]
    assert menu_rows[2] == ["🤝 Refer Friend", "⚙️ Settings"]
    flat_btns = [b for r in menu_rows for b in r]
    assert "🔗 Link Account" not in flat_btns

    # Verify Custom Plan Step 3 allows typing a custom device count (e.g. "5")
    bot.sent.clear()
    bot.handle_update(_cb_update(3003, "custdays:xray:100:30", "charlie", "Charlie"))
    bot.sent.clear()
    bot.handle_update(_msg_update(3003, "5", "charlie", "Charlie"))
    sum_text = " ".join(m["payload"].get("text", "") for m in bot.sent)
    assert "5 Devices" in sum_text

    # Verify structured Card Number & Owner Name appear during Top-Up
    bot.sent.clear()
    bot.handle_update(_cb_update(3003, "tuamt:200000", "charlie", "Charlie"))
    tu_text = " ".join(m["payload"].get("text", "") for m in bot.sent)
    assert "6104-3378-1111-2222" in tu_text
    assert "Ali Rezaei" in tu_text

    # Give Charlie 300,000 Toman via panel balance API
    assert client.post("/telegram/api/customers/3003/balance", json={"delta_toman": 300000}).status_code == 200

    # 4. Xray-Exclusive Store goes directly to Plans + Custom Plan Builder (no protocol chooser)
    bot.sent.clear()
    bot.handle_update(_cb_update(3003, "buy", "charlie", "Charlie"))
    prod_btns = [
        btn["text"]
        for m in bot.sent
        for row in (m["payload"].get("reply_markup") or {}).get("inline_keyboard", [])
        for btn in row
    ]
    assert "🎛️ Custom Plan" in prod_btns

    bot.handle_update(_cb_update(3003, "custbuyrand:xray:100:30:2", "charlie", "Charlie"))
    assert get_customer(bot_db, 3003)["balance_toman"] == 105000
    c_links = get_linked_user_ids(bot_db, 3003)
    assert len(c_links) == 1
    u_custom = get_unified_user(panel_db, adapter, c_links[0], include_traffic=False)
    assert u_custom["data_limit_gb"] == 100.0
    assert u_custom["max_devices"] == 2

    # Delete payment method works
    assert client.post(f"/telegram/api/payment-methods/{pm_id}/delete").status_code == 200

    # 5. Overlap-only Device Limit Monitor (zero false blocks on Wi-Fi -> LTE switch; pauses true overlap + auto-resumes)
    ok, u_lim, _ = create_unified_user(
        panel_db, adapter, username="devtest", password="pw1", protocols=[], data_limit_gb=10, exp_days=30, max_devices=1
    )
    assert ok and u_lim["max_devices"] == 1
    uid = u_lim["id"]
    tracker = DeviceLimitTracker(pause_seconds=300)

    # Check 1: single Wi-Fi IP -> OK
    r1 = enforce_device_limits(panel_db, adapter, tracker, active_ips_override={uid: {"1.1.1.1"}})
    assert r1["paused"] == []
    # Check 2: momentary handoff Wi-Fi -> LTE (both seen once) -> NOT paused
    r2 = enforce_device_limits(panel_db, adapter, tracker, active_ips_override={uid: {"1.1.1.1", "2.2.2.2"}})
    assert r2["paused"] == []
    # Check 3: Wi-Fi goes silent, only LTE active -> NOT paused (zero false blocks!)
    r3 = enforce_device_limits(panel_db, adapter, tracker, active_ips_override={uid: {"2.2.2.2"}})
    assert r3["paused"] == []
    assert get_unified_user(panel_db, adapter, uid, include_traffic=False)["status"] == "active"

    # Check 4 & 5: Two real devices simultaneously active across 2 consecutive checks -> auto-paused!
    r4 = enforce_device_limits(panel_db, adapter, tracker, active_ips_override={uid: {"2.2.2.2", "3.3.3.3"}})
    assert r4["paused"] == []
    r5 = enforce_device_limits(panel_db, adapter, tracker, active_ips_override={uid: {"2.2.2.2", "3.3.3.3"}})
    assert r5["paused"] == [uid]
    u_p = get_unified_user(panel_db, adapter, uid, include_traffic=False)
    assert u_p["status"] == "paused" and u_p["pause_reason"] == "devices"

    # Expire pause window -> auto-resumes cleanly
    conn = get_connection(panel_db)
    conn.execute("UPDATE unified_users SET device_pause_until = 1 WHERE id = ?", (uid,))
    conn.commit()
    conn.close()
    r6 = enforce_device_limits(panel_db, adapter, tracker, active_ips_override={})
    assert r6["resumed"] == [uid]
    assert get_unified_user(panel_db, adapter, uid, include_traffic=False)["status"] == "active"


def test_v139_colored_buttons_blockquote_cards_and_direct_support_link(tmp_path: Path):
    app, client, panel_db, bot_db = _setup_app_with_telegram(tmp_path)
    adapter = app.extensions["bluefalcon"]["unified_adapter"]

    client.post(
        "/telegram/api/setup",
        json={
            "tg_enabled": True,
            "tg_bot_token": "123456:TESTTOKEN",
            "tg_chat_id": "999000",
            "store_enabled": True,
            "ref_enabled": True,
            "support_username": "@bf_help",
        },
    )
    bot = _CaptureBot(panel_db, tmp_path / "engines", adapter, bot_db)

    # 1. Home menu uses Dante-style button colors and UNLOQ-style <blockquote> account card
    bot.handle_update(_msg_update(4004, "/start", "dante", "Blue Blade"))
    bot.handle_update(_cb_update(4004, "lang:en:1", "dante", "Blue Blade"))
    bot.sent.clear()
    bot.handle_update(_cb_update(4004, "cur:USD:1", "dante", "Blue Blade"))

    home_msg = next(m for m in bot.sent if m["method"] in ("editMessageText", "sendMessage"))
    home_text = home_msg["payload"]["text"]
    assert "<blockquote>" in home_text and "</blockquote>" in home_text
    assert "Blue Blade" in home_text
    assert "4004" in home_text

    kb = home_msg["payload"]["reply_markup"]["inline_keyboard"]
    assert kb[0][0]["text"] == "💎 Products" and kb[0][0]["style"] == "success"
    assert kb[1][0]["text"] == "💰 Wallet" and kb[1][0]["style"] == "success"
    assert kb[1][1]["text"] == "📊 My Services" and kb[1][1]["style"] == "primary"
    assert "style" not in kb[2][0] and "style" not in kb[2][1]

    # 2. Settings renders direct Support external URL button (↗ badge) with primary style + blockquote card
    bot.sent.clear()
    bot.handle_update(_cb_update(4004, "settings", "dante", "Blue Blade"))
    set_msg = next(m for m in bot.sent if m["method"] in ("editMessageText", "sendMessage"))
    assert "<blockquote>" in set_msg["payload"]["text"]
    set_btns = [btn for row in set_msg["payload"]["reply_markup"]["inline_keyboard"] for btn in row]
    sup_btn = next(b for b in set_btns if b["text"] == "💬 Support")
    assert sup_btn["url"] == "https://t.me/bf_help"
    assert sup_btn["style"] == "primary"
    assert "callback_data" not in sup_btn

    # 3. Cancel buttons use danger (red) style
    bot.sent.clear()
    bot.handle_update(_cb_update(4004, "link", "dante", "Blue Blade"))
    link_msg = next(m for m in bot.sent if m["method"] in ("editMessageText", "sendMessage"))
    cancel_btn = link_msg["payload"]["reply_markup"]["inline_keyboard"][0][0]
    assert cancel_btn["style"] == "danger"


def test_v140_public_origin_uses_nested_tool_public_ip_and_panel_ssl_domain(tmp_path: Path, monkeypatch):
    from app.db import set_setting

    app, _client, panel_db, bot_db = _setup_app_with_telegram(tmp_path)
    adapter = app.extensions["bluefalcon"]["unified_adapter"]
    bot = _CaptureBot(panel_db, tmp_path / "engines", adapter, bot_db)

    # 1. Reads nested settings.public_ip from get_tool_overview (never falls back to 127.0.0.1)
    monkeypatch.setattr(
        adapter,
        "get_tool_overview",
        lambda proto: {"id": proto, "installed": True, "settings": {"public_ip": "185.181.112.137"}} if proto == "xray" else {"id": proto, "installed": False, "settings": {}},
    )
    assert bot._public_origin() == "http://185.181.112.137:2020"

    # 2. Respects panel_domain + panel_ssl_enabled when HTTPS is enabled
    set_setting(panel_db, "panel_domain", "panel.example.com")
    set_setting(panel_db, "panel_ssl_enabled", "1")
    assert bot._public_origin() == "https://panel.example.com:2020"
    set_setting(panel_db, "panel_port", "443")
    assert bot._public_origin() == "https://panel.example.com"

    # 3. Explicit Telegram public_origin overrides everything
    update_store_settings(bot_db, {"public_origin": "https://sub.custom.io/"})
    assert bot._public_origin() == "https://sub.custom.io"


def test_v141_xray_subscription_first_ondemand_configs_and_5tab_apis(tmp_path: Path, monkeypatch):
    from app.db import get_settings
    from app.unified_users import create_unified_user
    from engines.telegram.core.db import get_store_settings, link_vpn_account

    app, client, panel_db, bot_db = _setup_app_with_telegram(tmp_path)
    adapter = app.extensions["bluefalcon"]["unified_adapter"]

    # 1. Per-tab APIs save cleanly without clobbering other tabs
    r_n = client.post(
        "/telegram/api/notifications",
        json={"tg_alert_security": False, "tg_alert_service": True, "tg_alert_resources": True, "tg_auto_backup": "daily"},
    )
    assert r_n.status_code == 200 and r_n.get_json()["ok"] is True
    ps = get_settings(panel_db)
    assert ps["tg_alert_security"] == "0" and ps["tg_auto_backup"] == "daily"

    r_p = client.post(
        "/telegram/api/store-promos",
        json={"trial_enabled": True, "trial_mb": 750, "trial_days": 2, "ref_enabled": True, "ref_percent": 15, "ref_fixed_toman": 10000},
    )
    assert r_p.status_code == 200 and r_p.get_json()["ok"] is True
    st = get_store_settings(bot_db)
    assert st["trial_enabled"] == "1" and st["trial_mb"] == "750" and st["ref_percent"] == "15.0"

    # 2. Xray subscription-first delivery + on-demand spaced Direct Configs with clean Persian RTL layout
    bot = _CaptureBot(panel_db, tmp_path / "engines", adapter, bot_db)
    bot.handle_update(_msg_update(5005, "/start", "reza", "Reza"))
    bot.handle_update(_cb_update(5005, "lang:fa:1", "reza", "Reza"))
    bot.handle_update(_cb_update(5005, "cur:IRT:1", "reza", "Reza"))

    ok, u, _ = create_unified_user(panel_db, adapter, username="mr_mohammadi_01", password="pw1", protocols=[])
    assert ok
    uid = int(u["id"])
    link_vpn_account(bot_db, 5005, uid)

    # Simulate attached Xray protocol with subscription token + 2 direct links
    monkeypatch.setattr(
        "engines.telegram.core.bot.get_unified_user",
        lambda *_a, **_kw: {"id": uid, "display_name": "mr_mohammadi_01", "protocols": ["xray"], "protocol_map": {"xray": "mr_mohammadi_01"}},
    )
    monkeypatch.setattr(
        adapter,
        "get_tool_overview",
        lambda proto: {"id": proto, "installed": True, "settings": {"public_ip": "185.181.112.137"}} if proto == "xray" else {"id": proto, "installed": False, "settings": {}},
    )
    monkeypatch.setattr(
        adapter,
        "get_xray_user_bundle",
        lambda sname, server_name="": {
            "user": {"sub_token": "tokXYZ123"},
            "links": [
                {"remark": "🇫🇷 Paris - Apple CDN", "uri": "vless://aaa@185.181.112.137:443#Apple"},
                {"remark": "🇫🇷 Paris - Debian", "uri": "vless://bbb@185.181.112.137:44778#Debian"},
            ],
        },
    )

    # First tap: Get Configs -> sends ONLY subscription QR/URL + on-demand Direct Configs button (no vless:// spam!)
    bot.sent.clear()
    bot.handle_update(_cb_update(5005, f"svccfg:{uid}", "reza", "Reza"))
    sub_events = [m for m in bot.sent if m["method"] in ("sendPhotoBytes", "sendMessage")]
    assert len(sub_events) == 1
    sub_ev = sub_events[0]
    sub_txt = sub_ev.get("caption") or sub_ev.get("payload", {}).get("text", "")
    assert "لینک اشتراک (سابسکریپشن)" in sub_txt
    assert "<blockquote>👤 <code>mr_mohammadi_01</code></blockquote>" in sub_txt
    assert "http://185.181.112.137:2020/sub/tokXYZ123" in sub_txt
    assert "vless://" not in sub_txt
    sub_rm = sub_ev.get("reply_markup") or sub_ev.get("payload", {}).get("reply_markup") or {}
    sub_btns = [b for row in sub_rm.get("inline_keyboard", []) for b in row]
    assert any(b["callback_data"] == f"svclinks:{uid}" and b["style"] == "primary" for b in sub_btns)

    # Second tap: Direct Configs button -> sends cleanly spaced vless:// list with blank lines between items
    bot.sent.clear()
    bot.handle_update(_cb_update(5005, f"svclinks:{uid}", "reza", "Reza"))
    links_msg = next(m for m in bot.sent if m["method"] == "sendMessage")
    ltxt = links_msg["payload"]["text"]
    assert "کانفیگ‌های مستقیم Xray" in ltxt
    assert "<blockquote>👤 <code>mr_mohammadi_01</code></blockquote>" in ltxt
    assert "\n\n• <b>🇫🇷 Paris - Apple CDN</b>" in ltxt
    assert "\n\n• <b>🇫🇷 Paris - Debian</b>" in ltxt
