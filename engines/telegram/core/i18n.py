"""Bilingual (English + Persian) localization and dual-currency (Toman / USD) formatting."""

from __future__ import annotations

from typing import Any

from .db import effective_price_toman, toman_to_usd


def fmt_usd(amount_usd: float) -> str:
    val = round(float(amount_usd or 0), 2)
    if abs(val - round(val)) < 1e-6:
        return f"${int(round(val)):,}"
    return f"${val:,.2f}"


def fmt_money(amount_toman: int | float, currency: str, settings: dict[str, str], lang: str = "en") -> str:
    """Format an integer Toman base amount in the customer's chosen currency."""
    cur = "USD" if str(currency or "").upper() == "USD" else "IRT"
    if cur == "USD":
        return fmt_usd(toman_to_usd(amount_toman, settings))
    amt = int(round(float(amount_toman or 0)))
    unit = "تومان" if lang == "fa" else "Toman"
    return f"{amt:,} {unit}"


def fmt_item_price(
    price_toman: int,
    price_usd: float,
    currency: str,
    settings: dict[str, str],
    lang: str = "en",
) -> str:
    cur = "USD" if str(currency or "").upper() == "USD" else "IRT"
    if cur == "USD" and float(price_usd or 0) > 0:
        return fmt_usd(float(price_usd))
    eff = effective_price_toman(price_toman, price_usd, cur, settings)
    return fmt_money(eff, cur, settings, lang)


def fmt_duration(days: int | float, lang: str = "en") -> str:
    d = int(round(float(days or 0)))
    if d <= 0:
        return "نامحدود" if lang == "fa" else "Unlimited"
    fa_map = {
        7: "۱ هفته",
        14: "۲ هفته",
        30: "۱ ماهه",
        60: "۲ ماهه",
        90: "۳ ماهه",
        180: "۶ ماهه",
        360: "۱ ساله",
        365: "۱ ساله",
    }
    en_map = {
        7: "1 Week",
        14: "2 Weeks",
        30: "1 Month",
        60: "2 Months",
        90: "3 Months",
        180: "6 Months",
        360: "1 Year",
        365: "1 Year",
    }
    if lang == "fa":
        return fa_map.get(d, f"{d} روزه")
    return en_map.get(d, f"{d} Days" if d != 1 else "1 Day")


def fmt_data_gb(data_gb: float, lang: str = "en") -> str:
    gb = float(data_gb or 0)
    if gb <= 0:
        return "نامحدود" if lang == "fa" else "Unlimited"
    return f"{gb:g} گیگ" if lang == "fa" else f"{gb:g}GB"


def fmt_devices(max_devices: int, lang: str = "en") -> str:
    n = int(max_devices or 0)
    if n <= 0:
        return "نامحدود" if lang == "fa" else "Unlimited"
    if lang == "fa":
        return f"{n} کاربره"
    return "1 Device" if n == 1 else f"{n} Devices"


def auto_plan_name(data_gb: float, days: int, lang: str = "en", max_devices: int = 0) -> str:
    parts = [fmt_duration(days, lang), fmt_data_gb(data_gb, lang)]
    if int(max_devices or 0) > 0:
        parts.append(fmt_devices(max_devices, lang))
    return " · ".join(parts)


def auto_addon_name(kind: str, amount: float, lang: str = "en") -> str:
    if kind == "days":
        d = int(round(float(amount or 0)))
        if d in (7, 14, 30, 60, 90, 180, 360, 365):
            return f"+{fmt_duration(d, lang)}"
        return f"+{d} روز" if lang == "fa" else (f"+{d} Days" if d != 1 else "+1 Day")
    gb = float(amount or 0)
    return f"+{gb:g} گیگ" if lang == "fa" else f"+{gb:g}GB"


def item_name(item: dict[str, Any], lang: str) -> str:
    if lang == "fa":
        custom = str(item.get("name_fa") or "").strip()
    else:
        custom = str(item.get("name_en") or "").strip()
    if custom:
        return custom
    if "kind" in item and "amount" in item:
        return auto_addon_name(str(item.get("kind") or "traffic"), float(item.get("amount") or 0), lang)
    if "data_gb" in item or "days" in item:
        return auto_plan_name(
            float(item.get("data_gb") or 0),
            int(item.get("days") or 0),
            lang,
            int(item.get("max_devices") or 0),
        )
    return str(item.get("name_en") or item.get("name_fa") or "Plan")


def progress_bar(pct: float, width: int = 10) -> str:
    p = max(0.0, min(100.0, float(pct or 0.0)))
    filled = int(round((p / 100.0) * width))
    return "█" * filled + "░" * (width - filled)


STRINGS: dict[str, dict[str, str]] = {
    "en": {
        "choose_lang": "🌐 <b>Language / زبان</b>\n\nChoose your language:\nزبان خود را انتخاب کنید:",
        "choose_currency": "💱 <b>Currency</b>\n\nChoose your currency:",
        "lang_saved": "✅ English selected",
        "cur_saved": "✅ Currency: {cur}",
        "btn_buy": "💎 Products",
        "btn_services": "📊 My Services",
        "btn_wallet": "💰 Wallet",
        "btn_link": "🔗 Link Account",
        "btn_trial": "🎁 Free Trial",
        "btn_referral": "🤝 Refer Friend",
        "btn_settings": "⚙️ Settings",
        "btn_support": "💬 Support",
        "btn_admin": "👑 Admin",
        "btn_back": "⬅️ Back",
        "btn_cancel": "❌ Cancel",
        "btn_home": "🏠 Menu",
        "btn_custom_plan": "🎛️ Custom Plan",
        "btn_direct_configs": "🔗 Direct Configs",
        "menu_header": (
            "🦅 <b>{welcome}</b>\n\n"
            "Hi, <b>{name}</b>!\n"
            "<blockquote>💰 Balance · <b>{balance}</b>\n"
            "🪪 Telegram ID · <code>{tg_id}</code>\n"
            "📦 Services · <b>{vpn_count}</b>\n"
            "🤝 Referrals · <b>{referrals}</b></blockquote>"
        ),
        "no_plans": "😕 <b>No plans available yet.</b>",
        "select_protocol": (
            "💎 <b>Products</b>\n"
            "<blockquote>💰 Balance · <b>{balance}</b></blockquote>"
        ),
        "proto_bundle": "🌐 Xray",
        "select_plan": (
            "💎 <b>Products</b>\n"
            "<blockquote>💰 Balance · <b>{balance}</b></blockquote>"
        ),
        "plan_detail": (
            "📦 <b>{name}</b>\n"
            "<blockquote>📊 Data · <b>{data}</b>\n"
            "⏳ Duration · <b>{days}</b>\n"
            "📱 Devices · <b>{devices}</b>\n"
            "💵 Price · <b>{price}</b></blockquote>\n\n"
            "💰 Balance · <b>{balance}</b>"
        ),
        "custom_pick_gb": (
            "🎛️ <b>Custom Plan</b>\n"
            "<blockquote>📊 <b>Step 1/3 — Data</b></blockquote>\n\n"
            "Pick below or type (<code>{min_gb}–{max_gb} GB</code>):"
        ),
        "custom_pick_days": (
            "🎛️ <b>Custom Plan</b>\n"
            "<blockquote>📊 Data · <b>{data}</b>\n"
            "⏳ <b>Step 2/3 — Duration</b></blockquote>\n\n"
            "Pick below or type (<code>{min_d}–{max_d} days</code>):"
        ),
        "custom_pick_devices": (
            "🎛️ <b>Custom Plan</b>\n"
            "<blockquote>📊 Data · <b>{data}</b>\n"
            "⏳ Duration · <b>{days}</b>\n"
            "📱 <b>Step 3/3 — Devices</b></blockquote>\n\n"
            "Pick below or type (<code>1–10</code>):"
        ),
        "custom_summary": (
            "🎛️ <b>Custom Plan</b>\n"
            "<blockquote>📊 Data · <b>{data}</b>\n"
            "⏳ Duration · <b>{days}</b>\n"
            "📱 Devices · <b>{devices}</b>\n"
            "💵 Price · <b>{price}</b></blockquote>\n\n"
            "💰 Balance · <b>{balance}</b>"
        ),
        "unlimited": "Unlimited",
        "days_fmt": "{n} Days",
        "gb_fmt": "{n:g}GB",
        "btn_random_cred": "🎲 Auto Account",
        "btn_custom_cred": "✏️ Custom Login",
        "insufficient_balance": (
            "❌ <b>Low Balance</b>\n"
            "<blockquote>💵 Needed · <b>{need}</b>\n"
            "💰 Balance · <b>{have}</b></blockquote>"
        ),
        "ask_custom_user": "👤 Send <b>Username</b> (e.g. <code>blue22</code>):",
        "ask_custom_pass": "🔐 Send <b>Password</b>:",
        "purchase_ok": (
            "✅ <b>Account Ready!</b>\n"
            "<blockquote>👤 User · <code>{username}</code>\n"
            "🔐 Pass · <tg-spoiler>{password}</tg-spoiler>\n"
            "📦 Plan · <b>{plan}</b>\n"
            "💰 Balance · <b>{balance}</b></blockquote>"
        ),
        "trial_used": "⚠️ Free Trial already claimed.",
        "trial_disabled": "⚠️ Free Trial is currently off.",
        "trial_intro": (
            "🎁 <b>Free Trial</b>\n"
            "<blockquote>📊 Data · <b>{mb} MB</b>\n"
            "⏳ Duration · <b>{days} Day(s)</b></blockquote>"
        ),
        "no_services": (
            "📭 <b>No Services Yet</b>\n"
            "<blockquote>Buy a plan or link an existing account.</blockquote>"
        ),
        "services_list": (
            "📊 <b>My Services ({count})</b>\n\n"
            "Tap an account to manage:"
        ),
        "service_detail": (
            "👤 <b>{username}</b> · {status_badge}\n"
            "<blockquote>🔌 Protocol · <b>{protos}</b>\n"
            "📱 Devices · <b>{devices}</b>\n"
            "⏳ Left · <b>{time_left}</b>\n"
            "📊 <b>{used} / {limit}</b>\n"
            "<code>[{bar}] {pct:.0f}%</code></blockquote>"
        ),
        "status_online": "🟢 Online",
        "status_active": "🔵 Active",
        "status_paused": "🟠 Paused",
        "status_devices": "🟠 Device Limit",
        "status_quota": "🔴 Quota Full",
        "status_expired": "🔴 Expired",
        "btn_get_configs": "📦 Get Configs",
        "btn_add_gb": "➕ Add GB",
        "btn_add_days": "⏳ Add Days",
        "btn_creds": "🔑 Login & Unlink",
        "btn_refresh": "🔄 Refresh",
        "configs_sent": "✅ Latest configs sent for <b>{username}</b>.",
        "no_configs": "⚠️ No Xray config attached to this account.",
        "xray_sub_caption": (
            "🌐 <b>Xray Subscription</b>\n"
            "<blockquote>👤 <code>{username}</code></blockquote>\n\n"
            "<code>{url}</code>"
        ),
        "xray_links_header": (
            "🔗 <b>Xray Direct Configs</b>\n"
            "<blockquote>👤 <code>{username}</code></blockquote>"
        ),
        "creds_panel": (
            "🔑 <b>Account Login</b>\n"
            "<blockquote>👤 User · <code>{username}</code>\n"
            "🔐 Pass · <tg-spoiler>{password}</tg-spoiler></blockquote>"
        ),
        "btn_change_user": "✏️ Username",
        "btn_change_pass": "🔐 Password",
        "btn_unlink": "🔓 Unlink from Telegram",
        "ask_new_user": "✏️ Send new <b>Username</b> for <code>{username}</code>:",
        "ask_new_pass": "🔐 Send new <b>Password</b> for <code>{username}</code>:",
        "user_renamed": "✅ Renamed to <code>{username}</code>!",
        "pass_changed": "✅ Password updated for <code>{username}</code>!",
        "unlinked_ok": "🔓 Unlinked <code>{username}</code> from Telegram.\nThe VPN stays active.",
        "ask_link_user": "🔗 <b>Link Account</b>\n\n👤 Send VPN <b>Username</b>:",
        "ask_link_pass": "🔐 Send <b>Password</b> for <code>{username}</code>:",
        "link_ok": "✅ Linked <code>{username}</code>!",
        "link_fail": "❌ Wrong username or password.",
        "no_addons": "😕 No packs available yet.",
        "select_addon_gb": (
            "➕ <b>Add Data · {username}</b>\n"
            "<blockquote>💰 Balance · <b>{balance}</b></blockquote>"
        ),
        "select_addon_days": (
            "⏳ <b>Add Time · {username}</b>\n"
            "<blockquote>💰 Balance · <b>{balance}</b></blockquote>"
        ),
        "addon_ok_gb": "✅ Added <b>+{amount:g}GB</b> to <code>{username}</code>!\n💰 Balance · <b>{balance}</b>",
        "addon_ok_days": "✅ Added <b>+{amount} Day(s)</b> to <code>{username}</code>!\n💰 Balance · <b>{balance}</b>",
        "wallet_panel": (
            "💰 <b>Wallet</b>\n"
            "<blockquote>💵 Balance · <b>{balance}</b></blockquote>\n\n"
            "<b>Recent:</b>\n{history}"
        ),
        "wallet_empty": "<i>No activity yet.</i>",
        "btn_topup": "➕ Top Up",
        "topup_choose": (
            "💳 <b>Top Up</b>\n\n"
            "Pick an amount ({cur_unit}):"
        ),
        "btn_custom_amount": "✏️ Custom Amount",
        "ask_topup_amount": "✏️ Send amount in <b>{cur_unit}</b> (min <b>{min_amt}</b>):",
        "invalid_amount": "❌ Enter a valid number (min <b>{min_amt}</b>).",
        "topup_instructions": (
            "💳 <b>Top Up · {amount}</b>\n"
            "<blockquote>{pay_info}</blockquote>\n\n"
            "📸 Send your <b>receipt photo</b> now."
        ),
        "no_pay_info": "⚠️ Payment methods not set yet. Contact support.",
        "need_photo": "📸 Please send a <b>receipt photo</b>.",
        "receipt_submitted": (
            "⏳ <b>Receipt #{pid} Sent</b>\n"
            "<blockquote>💵 Amount · <b>{amount}</b>\n"
            "Waiting for approval.</blockquote>"
        ),
        "payment_approved_user": (
            "✅ <b>Approved (#{pid})</b>\n"
            "<blockquote>➕ Added · <b>{amount}</b>\n"
            "💰 Balance · <b>{balance}</b></blockquote>"
        ),
        "payment_rejected_user": "❌ <b>Rejected (#{pid})</b>\n{note}",
        "referral_panel": (
            "🤝 <b>Refer Friend</b>\n"
            "<blockquote>🎁 Reward · <b>{reward}</b>\n"
            "👥 Invited · <b>{count}</b>\n"
            "💰 Earned · <b>{earned}</b></blockquote>\n\n"
            "🔗 Your link:\n<code>{link}</code>"
        ),
        "referral_earned_user": "🎉 <b>Referral Bonus!</b>\n➕ Earned · <b>+{bonus}</b>",
        "settings_panel": (
            "⚙️ <b>Settings</b>\n"
            "<blockquote>🌐 Language · <b>English</b>\n"
            "💱 Currency · <b>{currency}</b></blockquote>"
        ),
        "btn_set_lang": "🌐 Language",
        "btn_set_cur": "💱 Currency",
        "support_msg": "💬 <b>Support</b>\n<blockquote>Contact · {contact}</blockquote>",
        "support_none": "💬 Support not configured yet.",
        "admin_panel": (
            "👑 <b>Admin</b>\n"
            "<blockquote>👥 Customers · <b>{customers}</b> · 🔗 VPNs · <b>{vpns}</b>\n"
            "⏳ Pending · <b>{pending}</b>\n"
            "💵 Top-Ups · <b>{topups}</b>\n"
            "🛒 Sales · <b>{sales}</b>\n"
            "🖥 CPU <b>{cpu}%</b> · RAM <b>{ram}%</b></blockquote>"
        ),
        "btn_admin_pending": "⏳ Pending ({n})",
        "btn_admin_find": "🔍 Find User",
        "btn_admin_broadcast": "📢 Broadcast",
        "admin_no_pending": "✅ No pending receipts.",
        "admin_ask_find": "🔍 Send <b>Telegram ID</b>, <b>@username</b>, or <b>VPN username</b>:",
        "admin_not_found": "❌ Not found.",
        "admin_ask_broadcast": "📢 Send <b>Broadcast message</b> (HTML supported):",
        "admin_broadcast_done": "✅ Sent to <b>{sent}/{total}</b> users.",
        "admin_ask_custom_approve": "✏️ Send approved amount in <b>Toman</b> for <b>#{pid}</b> (current: {cur}):",
        "admin_ask_bal_delta": "💰 Send Toman delta for <code>{tg_id}</code> (e.g. <code>50000</code> or <code>-20000</code>):",
        "admin_bal_updated": "✅ Balance for <code>{tg_id}</code> → <b>{balance}</b>",
        "cancelled": "❌ Cancelled.",
    },
    "fa": {
        "choose_lang": "🌐 <b>زبان / Language</b>\n\nزبان خود را انتخاب کنید:\nChoose your language:",
        "choose_currency": "💱 <b>واحد پول</b>\n\nواحد پول خود را انتخاب کنید:",
        "lang_saved": "✅ زبان فارسی انتخاب شد",
        "cur_saved": "✅ واحد پول: {cur}",
        "btn_buy": "💎 محصولات",
        "btn_services": "📊 سرویس‌های من",
        "btn_wallet": "💰 کیف پول",
        "btn_link": "🔗 اتصال اکانت",
        "btn_trial": "🎁 تست رایگان",
        "btn_referral": "🤝 دعوت دوستان",
        "btn_settings": "⚙️ تنظیمات",
        "btn_support": "💬 پشتیبانی",
        "btn_admin": "👑 مدیریت",
        "btn_back": "⬅️ بازگشت",
        "btn_cancel": "❌ انصراف",
        "btn_home": "🏠 منو",
        "btn_custom_plan": "🎛️ پلن دلخواه",
        "btn_direct_configs": "🔗 کانفیگ‌های مستقیم",
        "menu_header": (
            "🦅 <b>{welcome}</b>\n\n"
            "سلام <b>{name}</b>!\n"
            "<blockquote>💰 موجودی · <b>{balance}</b>\n"
            "🪪 آیدی عددی · <code>{tg_id}</code>\n"
            "📦 سرویس‌ها · <b>{vpn_count}</b>\n"
            "🤝 دعوت‌ها · <b>{referrals}</b></blockquote>"
        ),
        "no_plans": "😕 <b>هنوز پلنی تعریف نشده است.</b>",
        "select_protocol": (
            "💎 <b>محصولات</b>\n"
            "<blockquote>💰 موجودی · <b>{balance}</b></blockquote>"
        ),
        "proto_bundle": "🌐 Xray",
        "select_plan": (
            "💎 <b>محصولات</b>\n"
            "<blockquote>💰 موجودی · <b>{balance}</b></blockquote>"
        ),
        "plan_detail": (
            "📦 <b>{name}</b>\n"
            "<blockquote>📊 حجم · <b>{data}</b>\n"
            "⏳ مدت · <b>{days}</b>\n"
            "📱 کاربر · <b>{devices}</b>\n"
            "💵 قیمت · <b>{price}</b></blockquote>\n\n"
            "💰 موجودی · <b>{balance}</b>"
        ),
        "custom_pick_gb": (
            "🎛️ <b>پلن دلخواه</b>\n"
            "<blockquote>📊 <b>مرحله ۱ از ۳ — حجم</b></blockquote>\n\n"
            "انتخاب کنید یا عدد بفرستید (<code>{min_gb}–{max_gb}</code> گیگ):"
        ),
        "custom_pick_days": (
            "🎛️ <b>پلن دلخواه</b>\n"
            "<blockquote>📊 حجم · <b>{data}</b>\n"
            "⏳ <b>مرحله ۲ از ۳ — مدت</b></blockquote>\n\n"
            "انتخاب کنید یا تعداد روز بفرستید (<code>{min_d}–{max_d}</code>):"
        ),
        "custom_pick_devices": (
            "🎛️ <b>پلن دلخواه</b>\n"
            "<blockquote>📊 حجم · <b>{data}</b>\n"
            "⏳ مدت · <b>{days}</b>\n"
            "📱 <b>مرحله ۳ از ۳ — تعداد کاربر</b></blockquote>\n\n"
            "انتخاب کنید یا عدد بفرستید (<code>1–10</code>):"
        ),
        "custom_summary": (
            "🎛️ <b>پلن دلخواه</b>\n"
            "<blockquote>📊 حجم · <b>{data}</b>\n"
            "⏳ مدت · <b>{days}</b>\n"
            "📱 کاربر · <b>{devices}</b>\n"
            "💵 قیمت · <b>{price}</b></blockquote>\n\n"
            "💰 موجودی · <b>{balance}</b>"
        ),
        "unlimited": "نامحدود",
        "days_fmt": "{n} روز",
        "gb_fmt": "{n:g} گیگ",
        "btn_random_cred": "🎲 ساخت خودکار",
        "btn_custom_cred": "✏️ نام کاربری دلخواه",
        "insufficient_balance": (
            "❌ <b>موجودی ناکافی</b>\n"
            "<blockquote>💵 مورد نیاز · <b>{need}</b>\n"
            "💰 موجودی · <b>{have}</b></blockquote>"
        ),
        "ask_custom_user": "👤 <b>نام کاربری</b> را بفرستید (مثلاً <code>blue22</code>):",
        "ask_custom_pass": "🔐 <b>رمز عبور</b> را بفرستید:",
        "purchase_ok": (
            "✅ <b>اکانت شما آماده شد!</b>\n"
            "<blockquote>👤 نام کاربری · <code>{username}</code>\n"
            "🔐 رمز عبور · <tg-spoiler>{password}</tg-spoiler>\n"
            "📦 پلن · <b>{plan}</b>\n"
            "💰 موجودی · <b>{balance}</b></blockquote>"
        ),
        "trial_used": "⚠️ تست رایگان قبلاً استفاده شده است.",
        "trial_disabled": "⚠️ تست رایگان غیرفعال است.",
        "trial_intro": (
            "🎁 <b>تست رایگان</b>\n"
            "<blockquote>📊 حجم · <b>{mb} مگابایت</b>\n"
            "⏳ مدت · <b>{days} روز</b></blockquote>"
        ),
        "no_services": (
            "📭 <b>هنوز سرویسی ندارید</b>\n"
            "<blockquote>یک پلن بخرید یا اکانت موجود را متصل کنید.</blockquote>"
        ),
        "services_list": (
            "📊 <b>سرویس‌های من ({count})</b>\n\n"
            "برای مدیریت روی اکانت بزنید:"
        ),
        "service_detail": (
            "👤 <b>{username}</b> · {status_badge}\n"
            "<blockquote>🔌 پروتکل · <b>{protos}</b>\n"
            "📱 کاربر · <b>{devices}</b>\n"
            "⏳ باقی‌مانده · <b>{time_left}</b>\n"
            "📊 <b>{used} از {limit}</b>\n"
            "<code>[{bar}] {pct:.0f}%</code></blockquote>"
        ),
        "status_online": "🟢 آنلاین",
        "status_active": "🔵 فعال",
        "status_paused": "🟠 متوقف",
        "status_devices": "🟠 محدودیت دستگاه",
        "status_quota": "🔴 اتمام حجم",
        "status_expired": "🔴 منقضی",
        "btn_get_configs": "📦 دریافت کانفیگ",
        "btn_add_gb": "➕ خرید حجم",
        "btn_add_days": "⏳ تمدید زمان",
        "btn_creds": "🔑 رمز و جداسازی",
        "btn_refresh": "🔄 بروزرسانی",
        "configs_sent": "✅ آخرین کانفیگ‌های <b>{username}</b> ارسال شد.",
        "no_configs": "⚠️ کانفیگ Xray به این اکانت متصل نیست.",
        "xray_sub_caption": (
            "🌐 <b>لینک اشتراک (سابسکریپشن)</b>\n"
            "<blockquote>👤 <code>{username}</code></blockquote>\n\n"
            "<code>{url}</code>"
        ),
        "xray_links_header": (
            "🔗 <b>کانفیگ‌های مستقیم Xray</b>\n"
            "<blockquote>👤 <code>{username}</code></blockquote>"
        ),
        "creds_panel": (
            "🔑 <b>مشخصات ورود</b>\n"
            "<blockquote>👤 نام کاربری · <code>{username}</code>\n"
            "🔐 رمز عبور · <tg-spoiler>{password}</tg-spoiler></blockquote>"
        ),
        "btn_change_user": "✏️ تغییر نام کاربری",
        "btn_change_pass": "🔐 تغییر رمز",
        "btn_unlink": "🔓 قطع اتصال از تلگرام",
        "ask_new_user": "✏️ <b>نام کاربری جدید</b> برای <code>{username}</code> را بفرستید:",
        "ask_new_pass": "🔐 <b>رمز عبور جدید</b> برای <code>{username}</code> را بفرستید:",
        "user_renamed": "✅ نام کاربری به <code>{username}</code> تغییر یافت!",
        "pass_changed": "✅ رمز عبور <code>{username}</code> تغییر یافت!",
        "unlinked_ok": "🔓 اکانت <code>{username}</code> از تلگرام جدا شد.\nسرویس VPN همچنان فعال است.",
        "ask_link_user": "🔗 <b>اتصال اکانت</b>\n\n👤 <b>نام کاربری</b> اکانت را بفرستید:",
        "ask_link_pass": "🔐 <b>رمز عبور</b> اکانت <code>{username}</code> را بفرستید:",
        "link_ok": "✅ اکانت <code>{username}</code> متصل شد!",
        "link_fail": "❌ نام کاربری یا رمز عبور اشتباه است.",
        "no_addons": "😕 بسته‌ای تعریف نشده است.",
        "select_addon_gb": (
            "➕ <b>خرید حجم · {username}</b>\n"
            "<blockquote>💰 موجودی · <b>{balance}</b></blockquote>"
        ),
        "select_addon_days": (
            "⏳ <b>تمدید زمان · {username}</b>\n"
            "<blockquote>💰 موجودی · <b>{balance}</b></blockquote>"
        ),
        "addon_ok_gb": "✅ <b>+{amount:g} گیگ</b> به <code>{username}</code> اضافه شد!\n💰 موجودی · <b>{balance}</b>",
        "addon_ok_days": "✅ <b>+{amount} روز</b> به <code>{username}</code> اضافه شد!\n💰 موجودی · <b>{balance}</b>",
        "wallet_panel": (
            "💰 <b>کیف پول</b>\n"
            "<blockquote>💵 موجودی · <b>{balance}</b></blockquote>\n\n"
            "<b>آخرین تراکنش‌ها:</b>\n{history}"
        ),
        "wallet_empty": "<i>هنوز تراکنشی ثبت نشده است.</i>",
        "btn_topup": "➕ شارژ کیف پول",
        "topup_choose": (
            "💳 <b>شارژ کیف پول</b>\n\n"
            "مبلغ را انتخاب کنید ({cur_unit}):"
        ),
        "btn_custom_amount": "✏️ مبلغ دلخواه",
        "ask_topup_amount": "✏️ مبلغ را به <b>{cur_unit}</b> بفرستید (حداقل <b>{min_amt}</b>):",
        "invalid_amount": "❌ عدد معتبر بفرستید (حداقل <b>{min_amt}</b>).",
        "topup_instructions": (
            "💳 <b>شارژ کیف پول · {amount}</b>\n"
            "<blockquote>{pay_info}</blockquote>\n\n"
            "📸 حالا <b>عکس رسید</b> را بفرستید."
        ),
        "no_pay_info": "⚠️ روش پرداختی ثبت نشده است. با پشتیبانی تماس بگیرید.",
        "need_photo": "📸 لطفاً <b>عکس رسید</b> را بفرستید.",
        "receipt_submitted": (
            "⏳ <b>رسید #{pid} ثبت شد</b>\n"
            "<blockquote>💵 مبلغ · <b>{amount}</b>\n"
            "در انتظار تایید ادمین.</blockquote>"
        ),
        "payment_approved_user": (
            "✅ <b>تایید شد (#{pid})</b>\n"
            "<blockquote>➕ واریز · <b>{amount}</b>\n"
            "💰 موجودی · <b>{balance}</b></blockquote>"
        ),
        "payment_rejected_user": "❌ <b>رد شد (#{pid})</b>\n{note}",
        "referral_panel": (
            "🤝 <b>دعوت دوستان</b>\n"
            "<blockquote>🎁 پاداش · <b>{reward}</b>\n"
            "👥 دعوت‌ها · <b>{count}</b>\n"
            "💰 درآمد · <b>{earned}</b></blockquote>\n\n"
            "🔗 لینک شما:\n<code>{link}</code>"
        ),
        "referral_earned_user": "🎉 <b>پاداش دعوت!</b>\n➕ واریز · <b>+{bonus}</b>",
        "settings_panel": (
            "⚙️ <b>تنظیمات</b>\n"
            "<blockquote>🌐 زبان · <b>فارسی</b>\n"
            "💱 واحد پول · <b>{currency}</b></blockquote>"
        ),
        "btn_set_lang": "🌐 زبان",
        "btn_set_cur": "💱 واحد پول",
        "support_msg": "💬 <b>پشتیبانی</b>\n<blockquote>تماس · {contact}</blockquote>",
        "support_none": "💬 پشتیبانی تنظیم نشده است.",
        "admin_panel": (
            "👑 <b>مدیریت</b>\n"
            "<blockquote>👥 کاربران · <b>{customers}</b> · 🔗 سرویس‌ها · <b>{vpns}</b>\n"
            "⏳ در انتظار · <b>{pending}</b>\n"
            "💵 شارژها · <b>{topups}</b>\n"
            "🛒 فروش · <b>{sales}</b>\n"
            "🖥 CPU <b>{cpu}%</b> · RAM <b>{ram}%</b></blockquote>"
        ),
        "btn_admin_pending": "⏳ در انتظار ({n})",
        "btn_admin_find": "🔍 جستجو",
        "btn_admin_broadcast": "📢 همگانی",
        "admin_no_pending": "✅ رسیدی در انتظار نیست.",
        "admin_ask_find": "🔍 <b>آیدی عددی</b>، <b>@یوزرنیم</b> یا <b>نام کاربری VPN</b> را بفرستید:",
        "admin_not_found": "❌ پیدا نشد.",
        "admin_ask_broadcast": "📢 متن <b>پیام همگانی</b> را بفرستید:",
        "admin_broadcast_done": "✅ برای <b>{sent} از {total}</b> کاربر ارسال شد.",
        "admin_ask_custom_approve": "✏️ مبلغ تایید شده به <b>تومان</b> برای <b>#{pid}</b> (فعلی: {cur}):",
        "admin_ask_bal_delta": "💰 تغییر موجودی (تومان) برای <code>{tg_id}</code> (مثلاً <code>50000</code> یا <code>-20000</code>):",
        "admin_bal_updated": "✅ موجودی <code>{tg_id}</code> → <b>{balance}</b>",
        "cancelled": "❌ لغو شد.",
    },
}


def tr(lang: str, key: str, **kwargs: Any) -> str:
    loc = "fa" if lang == "fa" else "en"
    tpl = STRINGS[loc].get(key) or STRINGS["en"].get(key) or key
    try:
        return tpl.format(**kwargs) if kwargs else tpl
    except Exception:
        return tpl
