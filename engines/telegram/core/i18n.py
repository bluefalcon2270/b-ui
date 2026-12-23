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
        "choose_lang": "🌐 <b>Choose your language / زبان خود را انتخاب کنید:</b>",
        "choose_currency": "💱 <b>Choose your preferred currency:</b>",
        "lang_saved": "✅ Language updated to English.",
        "cur_saved": "✅ Currency updated to {cur}.",
        "btn_buy": "🛒 Products",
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
        "btn_home": "🏠 Main Menu",
        "menu_header": "<b>{welcome}</b>\n\n💰 <b>Wallet:</b> {balance}\n📦 <b>My VPNs:</b> {vpn_count}",
        "no_plans": "😕 No VPN plans are available yet. Please check back later.",
        "select_plan": "🛒 <b>{title}</b>\n💰 Your Balance: <b>{balance}</b>",
        "btn_custom_plan": "🎛️ Build Custom Plan",
        "select_protocol": "🛒 <b>Products</b>\nChoose a VPN protocol:\n\n💰 Balance: <b>{balance}</b>",
        "proto_bundle": "✨ All-in-One (Multi-VPN)",
        "custom_pick_gb": "🎛️ <b>Custom Plan — {proto}</b>\nStep 1/3: Choose <b>Data (GB)</b> or type a custom number ({min_gb}–{max_gb} GB):",
        "custom_pick_days": "🎛️ <b>Custom Plan — {proto}</b>\nData: <b>{data}</b>\nStep 2/3: Choose <b>Duration</b> or type days ({min_d}–{max_d}):",
        "custom_pick_devices": "🎛️ <b>Custom Plan — {proto}</b>\nData: <b>{data}</b> · Duration: <b>{days}</b>\nStep 3/3: Choose <b>Simultaneous Devices</b>:",
        "custom_summary": (
            "🎛️ <b>Custom Plan Summary</b>\n"
            "• <b>Protocol:</b> {proto}\n"
            "• <b>Data:</b> {data}\n"
            "• <b>Duration:</b> {days}\n"
            "• <b>Devices:</b> {devices}\n"
            "• <b>Price:</b> {price}\n\n"
            "💰 Your Balance: <b>{balance}</b>\n\n"
            "Choose how to set your VPN username & password:"
        ),
        "plan_detail": (
            "📦 <b>{name}</b>\n"
            "• <b>Data:</b> {data}\n"
            "• <b>Duration:</b> {days}\n"
            "• <b>Devices:</b> {devices}\n"
            "• <b>Protocols:</b> {protos}\n"
            "• <b>Price:</b> {price}\n\n"
            "💰 Your Balance: <b>{balance}</b>\n\n"
            "Choose how to set your VPN account username & password:"
        ),
        "status_devices": "🟠 Device Limit Pause",
        "service_detail": (
            "👤 <b>{username}</b>  {status_badge}\n"
            "🔌 <b>Protocols:</b> {protos}\n"
            "📱 <b>Devices:</b> {devices}\n"
            "📊 <b>Usage:</b> {used} / {limit}\n"
            "<code>[{bar}] {pct:.0f}%</code>\n"
            "⏳ <b>Time Left:</b> {time_left}"
        ),
        "unlimited": "Unlimited",
        "days_fmt": "{n} Days",
        "gb_fmt": "{n:g} GB",
        "btn_random_cred": "🎲 Auto / Random Account",
        "btn_custom_cred": "✏️ Custom Username & Password",
        "insufficient_balance": "❌ <b>Not enough balance!</b>\nNeeded: <b>{need}</b>\nYour Wallet: <b>{have}</b>\n\nTap <b>Top Up Balance</b> below to add credit.",
        "ask_custom_user": "✏️ Send your desired <b>Username</b> (letters, numbers, <code>-</code> or <code>_</code>, e.g. <code>blue22</code>):",
        "ask_custom_pass": "🔐 Now send your desired <b>Password</b> (at least 1 character, no spaces):",
        "purchase_ok": (
            "✅ <b>VPN Account Ready!</b>\n\n"
            "👤 <b>Username:</b> <code>{username}</code>\n"
            "🔐 <b>Password:</b> <tg-spoiler>{password}</tg-spoiler>\n"
            "📦 <b>Plan:</b> {plan}\n"
            "💰 <b>Remaining Balance:</b> {balance}\n\n"
            "Tap <b>Get Configs</b> below to receive your files & QR codes."
        ),
        "trial_used": "⚠️ You have already used your one-time Free Trial.",
        "trial_disabled": "⚠️ Free Trial is currently disabled.",
        "trial_intro": (
            "🎁 <b>Free Trial</b>\n"
            "• <b>Data:</b> {mb} MB\n"
            "• <b>Duration:</b> {days} Day(s)\n"
            "• <b>Protocols:</b> {protos}\n\n"
            "Choose how to create your trial account:"
        ),
        "no_services": "📭 You don't have any linked VPN accounts yet.\n\nBuy a new plan or tap <b>Link Account</b> to connect an existing VPN account.",
        "services_list": "📊 <b>My VPN Services ({count})</b>\nTap an account to check usage, get configs, top up, or manage credentials:",
        "status_online": "🟢 Online",
        "status_active": "🔵 Active",
        "status_paused": "🟠 Paused",
        "status_quota": "🔴 Quota Reached",
        "status_expired": "🔴 Expired",
        "btn_get_configs": "📦 Get Latest Configs",
        "btn_add_gb": "➕ Buy Extra GB",
        "btn_add_days": "⏳ Extend Days",
        "btn_creds": "🔑 Credentials & Unlink",
        "btn_refresh": "🔄 Refresh",
        "configs_sent": "✅ Sent all latest configs for <b>{username}</b>.",
        "no_configs": "⚠️ This account currently has no VPN protocols attached.",
        "xray_sub_caption": "🌐 <b>Xray Subscription — {username}</b>\n\n<code>{url}</code>\n\nScan QR or paste into Happ / Hiddify / v2rayNG.",
        "xray_links_header": "🔗 <b>Direct Xray Inbounds — {username}</b>\n",
        "creds_panel": (
            "🔑 <b>Account Credentials</b>\n\n"
            "👤 <b>Username:</b> <code>{username}</code>\n"
            "🔐 <b>Password:</b> <tg-spoiler>{password}</tg-spoiler>\n\n"
            "Share these with a friend or change them anytime. Unlinking removes this VPN from your Telegram menu without deleting it."
        ),
        "btn_change_user": "✏️ Change Username",
        "btn_change_pass": "🔐 Change Password",
        "btn_unlink": "🔓 Unlink from Telegram",
        "ask_new_user": "✏️ Send the new <b>Username</b> for <code>{username}</code>:",
        "ask_new_pass": "🔐 Send the new <b>Password</b> for <code>{username}</code>:",
        "user_renamed": "✅ Username updated to <code>{username}</code>!",
        "pass_changed": "✅ Password updated for <code>{username}</code>! Use <b>Get Latest Configs</b> if you use OpenVPN.",
        "unlinked_ok": "🔓 Account <code>{username}</code> has been unlinked from your Telegram. The VPN itself stays active and can be linked again anytime.",
        "ask_link_user": "🔗 <b>Link Existing VPN Account</b>\n\nSend the VPN <b>Username</b> (e.g. <code>blue22</code>):",
        "ask_link_pass": "🔐 Now send the <b>Password</b> for <code>{username}</code>:",
        "link_ok": "✅ Linked <code>{username}</code> to your Telegram! You can now manage it under <b>My Services</b>.",
        "link_fail": "❌ Invalid username or password. Please check and try again.",
        "no_addons": "😕 No add-on packs are configured yet.",
        "select_addon_gb": "➕ <b>Buy Extra Traffic (+GB)</b> for <code>{username}</code>\n💰 Balance: <b>{balance}</b>",
        "select_addon_days": "⏳ <b>Extend Time (+Days)</b> for <code>{username}</code>\n💰 Balance: <b>{balance}</b>",
        "addon_ok_gb": "✅ Added <b>+{amount:g} GB</b> to <code>{username}</code>!\n💰 Remaining Balance: <b>{balance}</b>",
        "addon_ok_days": "✅ Extended <code>{username}</code> by <b>+{amount} Day(s)</b>!\n💰 Remaining Balance: <b>{balance}</b>",
        "wallet_panel": (
            "💰 <b>My Wallet</b>\n\n"
            "Balance: <b>{balance}</b>\n\n"
            "<b>Recent Activity:</b>\n{history}"
        ),
        "wallet_empty": "<i>No transactions yet.</i>",
        "btn_topup": "➕ Top Up Balance",
        "topup_choose": "💳 <b>Top Up Balance</b>\nChoose a quick amount or enter a custom amount ({cur_unit}):",
        "btn_custom_amount": "✏️ Custom Amount",
        "ask_topup_amount": "✏️ Send the amount you want to top up in <b>{cur_unit}</b> (minimum <b>{min_amt}</b>):",
        "invalid_amount": "❌ Please enter a valid number (minimum <b>{min_amt}</b>).",
        "topup_instructions": (
            "💳 <b>Payment Instructions</b>\n\n"
            "Amount: <b>{amount}</b>\n\n"
            "{pay_info}\n\n"
            "📸 After paying, <b>send your receipt screenshot/photo</b> right here."
        ),
        "no_pay_info": "⚠️ Payment details are not configured yet. Please contact support.",
        "need_photo": "📸 Please send a <b>photo</b> (or image file) of your payment receipt.",
        "receipt_submitted": "✅ <b>Receipt Submitted (#{pid})!</b>\nAmount: <b>{amount}</b>\n\nWaiting for admin approval. You will be notified right here once approved.",
        "payment_approved_user": "✅ <b>Top-Up Approved (#{pid})!</b>\nAdded: <b>{amount}</b>\n💰 New Balance: <b>{balance}</b>",
        "payment_rejected_user": "❌ <b>Top-Up Rejected (#{pid})</b>\n{note}",
        "referral_panel": (
            "🤝 <b>Invite Friends & Earn</b>\n\n"
            "Share your personal invite link:\n<code>{link}</code>\n\n"
            "🎁 <b>Reward:</b> {reward}\n"
            "👥 <b>Invited Friends:</b> {count}\n"
            "💰 <b>Total Earned:</b> {earned}"
        ),
        "referral_earned_user": "🎉 <b>Referral Bonus!</b>\nYour friend completed a top-up and you earned <b>+{bonus}</b>!",
        "settings_panel": "⚙️ <b>Settings</b>\n\n🌐 Language: <b>English</b>\n💱 Currency: <b>{currency}</b>",
        "btn_set_lang": "🌐 Change Language",
        "btn_set_cur": "💱 Change Currency",
        "support_msg": "💬 <b>Support</b>\nContact us directly: {contact}",
        "support_none": "💬 Support contact is not configured yet.",
        "admin_panel": (
            "👑 <b>Admin Panel</b>\n\n"
            "👥 Customers: <b>{customers}</b>\n"
            "🔗 Linked VPNs: <b>{vpns}</b>\n"
            "⏳ Pending Top-Ups: <b>{pending}</b>\n"
            "💵 Approved Top-Ups: <b>{topups}</b>\n"
            "🛒 Total Sales: <b>{sales}</b>\n"
            "🖥 Server: CPU <b>{cpu}%</b> · RAM <b>{ram}%</b>"
        ),
        "btn_admin_pending": "⏳ Pending Top-Ups ({n})",
        "btn_admin_find": "🔍 Find User / Balance",
        "btn_admin_broadcast": "📢 Broadcast",
        "admin_no_pending": "✅ No pending payment receipts.",
        "admin_ask_find": "🔍 Send a <b>Telegram ID</b>, <b>@username</b>, or <b>VPN username</b> to look up:",
        "admin_not_found": "❌ No matching customer or VPN user found.",
        "admin_ask_broadcast": "📢 Send the <b>Broadcast message</b> you want to deliver to all bot customers (HTML supported):",
        "admin_broadcast_done": "✅ Broadcast delivered to <b>{sent}/{total}</b> customers.",
        "admin_ask_custom_approve": "✏️ Send the approved amount in <b>Toman</b> for Receipt <b>#{pid}</b> (current: {cur}):",
        "admin_ask_bal_delta": "💰 Send the balance change in <b>Toman</b> for <code>{tg_id}</code> (e.g. <code>50000</code> or <code>-20000</code>):",
        "admin_bal_updated": "✅ Updated balance for <code>{tg_id}</code> → <b>{balance}</b>.",
        "cancelled": "Action cancelled.",
    },
    "fa": {
        "choose_lang": "🌐 <b>زبان خود را انتخاب کنید / Choose your language:</b>",
        "choose_currency": "💱 <b>واحد پول خود را انتخاب کنید:</b>",
        "lang_saved": "✅ زبان به فارسی تغییر یافت.",
        "cur_saved": "✅ واحد پول به {cur} تغییر یافت.",
        "btn_buy": "🛒 محصولات",
        "btn_services": "📊 سرویس‌های من",
        "btn_wallet": "💰 کیف پول",
        "btn_link": "🔗 اتصال اکانت موجود",
        "btn_trial": "🎁 تست رایگان",
        "btn_referral": "🤝 دعوت دوستان",
        "btn_settings": "⚙️ تنظیمات",
        "btn_support": "💬 پشتیبانی",
        "btn_admin": "👑 مدیریت",
        "btn_back": "⬅️ بازگشت",
        "btn_cancel": "❌ انصراف",
        "btn_home": "🏠 منوی اصلی",
        "menu_header": "<b>{welcome}</b>\n\n💰 <b>موجودی کیف پول:</b> {balance}\n📦 <b>سرویس‌های من:</b> {vpn_count}",
        "no_plans": "😕 هنوز پلن فروشی تعریف نشده است. لطفاً بعداً بررسی کنید.",
        "select_plan": "🛒 <b>{title}</b>\n💰 موجودی شما: <b>{balance}</b>",
        "btn_custom_plan": "🎛️ ساخت پلن دلخواه",
        "select_protocol": "🛒 <b>محصولات</b>\nپروتکل VPN مورد نظر را انتخاب کنید:\n\n💰 موجودی: <b>{balance}</b>",
        "proto_bundle": "✨ همه‌کاره (چند پروتکله)",
        "custom_pick_gb": "🎛️ <b>پلن دلخواه — {proto}</b>\nمرحله ۱ از ۳: <b>حجم (گیگابایت)</b> را انتخاب یا عدد دلخواه بفرستید ({min_gb} تا {max_gb} گیگ):",
        "custom_pick_days": "🎛️ <b>پلن دلخواه — {proto}</b>\nحجم: <b>{data}</b>\nمرحله ۲ از ۳: <b>مدت زمان</b> را انتخاب یا تعداد روز بفرستید ({min_d} تا {max_d} روز):",
        "custom_pick_devices": "🎛️ <b>پلن دلخواه — {proto}</b>\nحجم: <b>{data}</b> · مدت: <b>{days}</b>\nمرحله ۳ از ۳: <b>تعداد کاربر همزمان</b> را انتخاب کنید:",
        "custom_summary": (
            "🎛️ <b>خلاصه پلن دلخواه</b>\n"
            "• <b>پروتکل:</b> {proto}\n"
            "• <b>حجم:</b> {data}\n"
            "• <b>مدت:</b> {days}\n"
            "• <b>کاربر همزمان:</b> {devices}\n"
            "• <b>قیمت:</b> {price}\n\n"
            "💰 موجودی شما: <b>{balance}</b>\n\n"
            "نحوه ساخت نام کاربری و رمز اکانت را انتخاب کنید:"
        ),
        "plan_detail": (
            "📦 <b>{name}</b>\n"
            "• <b>حجم:</b> {data}\n"
            "• <b>مدت:</b> {days}\n"
            "• <b>کاربر همزمان:</b> {devices}\n"
            "• <b>پروتکل‌ها:</b> {protos}\n"
            "• <b>قیمت:</b> {price}\n\n"
            "💰 موجودی شما: <b>{balance}</b>\n\n"
            "نحوه ساخت نام کاربری و رمز اکانت را انتخاب کنید:"
        ),
        "status_devices": "🟠 توقف موقت (محدودیت دستگاه)",
        "service_detail": (
            "👤 <b>{username}</b>  {status_badge}\n"
            "🔌 <b>پروتکل‌ها:</b> {protos}\n"
            "📱 <b>کاربر همزمان:</b> {devices}\n"
            "📊 <b>مصرف:</b> {used} از {limit}\n"
            "<code>[{bar}] {pct:.0f}%</code>\n"
            "⏳ <b>زمان باقی‌مانده:</b> {time_left}"
        ),
        "unlimited": "نامحدود",
        "days_fmt": "{n} روز",
        "gb_fmt": "{n:g} گیگابایت",
        "btn_random_cred": "🎲 ساخت خودکار (تصادفی)",
        "btn_custom_cred": "✏️ نام کاربری و رمز دلخواه",
        "insufficient_balance": "❌ <b>موجودی کافی نیست!</b>\nمبلغ مورد نیاز: <b>{need}</b>\nموجودی شما: <b>{have}</b>\n\nبرای افزایش اعتبار روی <b>شارژ کیف پول</b> بزنید.",
        "ask_custom_user": "✏️ <b>نام کاربری</b> دلخواه خود را بفرستید (حروف انگلیسی، اعداد، <code>-</code> یا <code>_</code> — مثلاً <code>blue22</code>):",
        "ask_custom_pass": "🔐 حالا <b>رمز عبور</b> دلخواه را بفرستید (حداقل ۱ کاراکتر، بدون فاصله):",
        "purchase_ok": (
            "✅ <b>اکانت VPN شما آماده شد!</b>\n\n"
            "👤 <b>نام کاربری:</b> <code>{username}</code>\n"
            "🔐 <b>رمز عبور:</b> <tg-spoiler>{password}</tg-spoiler>\n"
            "📦 <b>پلن:</b> {plan}\n"
            "💰 <b>موجودی باقی‌مانده:</b> {balance}\n\n"
            "برای دریافت فایل‌ها و QR کد روی <b>دریافت کانفیگ</b> بزنید."
        ),
        "trial_used": "⚠️ شما قبلاً از تست رایگان خود استفاده کرده‌اید.",
        "trial_disabled": "⚠️ تست رایگان در حال حاضر غیرفعال است.",
        "trial_intro": (
            "🎁 <b>تست رایگان</b>\n"
            "• <b>حجم:</b> {mb} مگابایت\n"
            "• <b>مدت:</b> {days} روز\n"
            "• <b>پروتکل‌ها:</b> {protos}\n\n"
            "نحوه ساخت اکانت تست را انتخاب کنید:"
        ),
        "no_services": "📭 هنوز هیچ اکانت VPN متصل ندارید.\n\nیک پلن بخرید یا از گزینه <b>اتصال اکانت موجود</b> استفاده کنید.",
        "services_list": "📊 <b>سرویس‌های من ({count})</b>\nبرای مشاهده مصرف، دریافت کانفیگ، تمدید یا تغییر رمز روی اکانت بزنید:",
        "status_online": "🟢 آنلاین",
        "status_active": "🔵 فعال",
        "status_paused": "🟠 متوقف",
        "status_quota": "🔴 اتمام حجم",
        "status_expired": "🔴 منقضی",
        "btn_get_configs": "📦 دریافت آخرین کانفیگ‌ها",
        "btn_add_gb": "➕ خرید حجم اضافه",
        "btn_add_days": "⏳ تمدید زمان (روز)",
        "btn_creds": "🔑 نام کاربری، رمز و قطع اتصال",
        "btn_refresh": "🔄 بروزرسانی",
        "configs_sent": "✅ آخرین کانفیگ‌های اکانت <b>{username}</b> ارسال شد.",
        "no_configs": "⚠️ هنوز پروتکل VPN روی این اکانت فعال نشده است.",
        "xray_sub_caption": "🌐 <b>لینک سابسکریپشن Xray — {username}</b>\n\n<code>{url}</code>\n\nدر Happ / Hiddify / v2rayNG اسکن یا کپی کنید.",
        "xray_links_header": "🔗 <b>لینک‌های مستقیم Xray — {username}</b>\n",
        "creds_panel": (
            "🔑 <b>اطلاعات ورود اکانت</b>\n\n"
            "👤 <b>نام کاربری:</b> <code>{username}</code>\n"
            "🔐 <b>رمز عبور:</b> <tg-spoiler>{password}</tg-spoiler>\n\n"
            "می‌توانید این مشخصات را تغییر دهید یا اکانت را از تلگرام خود جدا کنید (خود اکانت VPN حذف نمی‌شود و دوستتان می‌تواند آن را به تلگرام خود وصل کند)."
        ),
        "btn_change_user": "✏️ تغییر نام کاربری",
        "btn_change_pass": "🔐 تغییر رمز عبور",
        "btn_unlink": "🔓 قطع اتصال از تلگرام",
        "ask_new_user": "✏️ <b>نام کاربری جدید</b> برای <code>{username}</code> را بفرستید:",
        "ask_new_pass": "🔐 <b>رمز عبور جدید</b> برای <code>{username}</code> را بفرستید:",
        "user_renamed": "✅ نام کاربری با موفقیت به <code>{username}</code> تغییر یافت!",
        "pass_changed": "✅ رمز عبور <code>{username}</code> تغییر یافت! در صورت استفاده از OpenVPN کانفیگ جدید را دریافت کنید.",
        "unlinked_ok": "🔓 اکانت <code>{username}</code> از تلگرام شما جدا شد. خود سرویس VPN فعال می‌ماند و هر زمان قابل اتصال مجدد است.",
        "ask_link_user": "🔗 <b>اتصال اکانت موجود</b>\n\n<b>نام کاربری</b> اکانت VPN را بفرستید (مثلاً <code>blue22</code>):",
        "ask_link_pass": "🔐 حالا <b>رمز عبور</b> اکانت <code>{username}</code> را بفرستید:",
        "link_ok": "✅ اکانت <code>{username}</code> به تلگرام شما متصل شد! اکنون در <b>سرویس‌های من</b> قابل مدیریت است.",
        "link_fail": "❌ نام کاربری یا رمز عبور اشتباه است. لطفاً دوباره بررسی کنید.",
        "no_addons": "😕 هنوز بسته حجم یا زمان تعریف نشده است.",
        "select_addon_gb": "➕ <b>خرید حجم اضافه</b> برای <code>{username}</code>\n💰 موجودی: <b>{balance}</b>",
        "select_addon_days": "⏳ <b>تمدید زمان</b> برای <code>{username}</code>\n💰 موجودی: <b>{balance}</b>",
        "addon_ok_gb": "✅ مقدار <b>+{amount:g} گیگابایت</b> به <code>{username}</code> اضافه شد!\n💰 موجودی باقی‌مانده: <b>{balance}</b>",
        "addon_ok_days": "✅ زمان <code>{username}</code> به مدت <b>+{amount} روز</b> تمدید شد!\n💰 موجودی باقی‌مانده: <b>{balance}</b>",
        "wallet_panel": (
            "💰 <b>کیف پول من</b>\n\n"
            "موجودی: <b>{balance}</b>\n\n"
            "<b>آخرین تراکنش‌ها:</b>\n{history}"
        ),
        "wallet_empty": "<i>هنوز تراکنشی ثبت نشده است.</i>",
        "btn_topup": "➕ شارژ کیف پول",
        "topup_choose": "💳 <b>شارژ کیف پول</b>\nمبلغ دلخواه را انتخاب یا وارد کنید ({cur_unit}):",
        "btn_custom_amount": "✏️ مبلغ دلخواه",
        "ask_topup_amount": "✏️ مبلغ مورد نظر را به <b>{cur_unit}</b> بفرستید (حداقل <b>{min_amt}</b>):",
        "invalid_amount": "❌ لطفاً عدد معتبر وارد کنید (حداقل <b>{min_amt}</b>).",
        "topup_instructions": (
            "💳 <b>اطلاعات پرداخت</b>\n\n"
            "مبلغ: <b>{amount}</b>\n\n"
            "{pay_info}\n\n"
            "📸 پس از واریز، <b>عکس رسید پرداخت</b> را همینجا ارسال کنید."
        ),
        "no_pay_info": "⚠️ اطلاعات پرداخت هنوز تنظیم نشده است. لطفاً با پشتیبانی تماس بگیرید.",
        "need_photo": "📸 لطفاً <b>عکس رسید پرداخت</b> را ارسال کنید.",
        "receipt_submitted": "✅ <b>رسید شما ثبت شد (#{pid})!</b>\nمبلغ: <b>{amount}</b>\n\nپس از تایید ادمین، موجودی کیف پول شما شارژ و همینجا اطلاع‌رسانی می‌شود.",
        "payment_approved_user": "✅ <b>شارژ کیف پول تایید شد (#{pid})!</b>\nمبلغ واریزی: <b>{amount}</b>\n💰 موجودی جدید: <b>{balance}</b>",
        "payment_rejected_user": "❌ <b>رسید پرداخت رد شد (#{pid})</b>\n{note}",
        "referral_panel": (
            "🤝 <b>دعوت دوستان و کسب اعتبار</b>\n\n"
            "لینک دعوت اختصاصی شما:\n<code>{link}</code>\n\n"
            "🎁 <b>پاداش:</b> {reward}\n"
            "👥 <b>تعداد دعوت‌ها:</b> {count}\n"
            "💰 <b>مجموع پاداش دریافتی:</b> {earned}"
        ),
        "referral_earned_user": "🎉 <b>پاداش دعوت!</b>\nدوست شما کیف پولش را شارژ کرد و <b>+{bonus}</b> به کیف پول شما اضافه شد!",
        "settings_panel": "⚙️ <b>تنظیمات</b>\n\n🌐 زبان: <b>فارسی</b>\n💱 واحد پول: <b>{currency}</b>",
        "btn_set_lang": "🌐 تغییر زبان",
        "btn_set_cur": "💱 تغییر واحد پول",
        "support_msg": "💬 <b>پشتیبانی</b>\nبرای ارتباط با ما پیام دهید: {contact}",
        "support_none": "💬 آیدی پشتیبانی هنوز تنظیم نشده است.",
        "admin_panel": (
            "👑 <b>پنل مدیریت</b>\n\n"
            "👥 مشتریان ربات: <b>{customers}</b>\n"
            "🔗 اکانت‌های متصل: <b>{vpns}</b>\n"
            "⏳ رسیدهای در انتظار: <b>{pending}</b>\n"
            "💵 کل شارژهای تایید شده: <b>{topups}</b>\n"
            "🛒 کل فروش: <b>{sales}</b>\n"
            "🖥 سرور: CPU <b>{cpu}%</b> · RAM <b>{ram}%</b>"
        ),
        "btn_admin_pending": "⏳ رسیدهای در انتظار ({n})",
        "btn_admin_find": "🔍 جستجوی کاربر / موجودی",
        "btn_admin_broadcast": "📢 پیام همگانی",
        "admin_no_pending": "✅ هیچ رسید در انتظار تاییدی وجود ندارد.",
        "admin_ask_find": "🔍 <b>آیدی عددی تلگرام</b>، <b>@یوزرنیم</b> یا <b>نام کاربری VPN</b> را بفرستید:",
        "admin_not_found": "❌ کاربر یا اکانتی با این مشخصات پیدا نشد.",
        "admin_ask_broadcast": "📢 متن <b>پیام همگانی</b> را بفرستید تا برای همه کاربران ربات ارسال شود:",
        "admin_broadcast_done": "✅ پیام همگانی برای <b>{sent} از {total}</b> کاربر ارسال شد.",
        "admin_ask_custom_approve": "✏️ مبلغ تایید شده به <b>تومان</b> برای رسید <b>#{pid}</b> را بفرستید (فعلی: {cur}):",
        "admin_ask_bal_delta": "💰 مقدار تغییر موجودی به <b>تومان</b> برای <code>{tg_id}</code> را بفرستید (مثلاً <code>50000</code> یا <code>-20000</code>):",
        "admin_bal_updated": "✅ موجودی کاربر <code>{tg_id}</code> بروزرسانی شد → <b>{balance}</b>.",
        "cancelled": "عملیات لغو شد.",
    },
}


def tr(lang: str, key: str, **kwargs: Any) -> str:
    loc = "fa" if lang == "fa" else "en"
    tpl = STRINGS[loc].get(key) or STRINGS["en"].get(key) or key
    try:
        return tpl.format(**kwargs) if kwargs else tpl
    except Exception:
        return tpl
