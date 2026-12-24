"""Isolated SQLite storage for BlueFalcon Telegram Bot & VPN Store.

All wallet balances and ledger amounts are stored in integer Toman (`balance_toman`)
so switching display currency between Toman (IRT) and USD never introduces floating-point drift.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

ENGINE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = ENGINE_DIR / "data" / "telegram.db"

DEFAULT_STORE_SETTINGS: dict[str, str] = {
    "store_enabled": "0",
    "usd_to_toman": "65000",
    "min_topup_toman": "20000",
    "min_topup_usd": "1",
    "payment_info_irt": "",
    "payment_info_usd": "",
    "support_username": "",
    "welcome_en": "Welcome to BlueFalcon VPN Store! Choose an option below.",
    "welcome_fa": "به ربات فروش VPN خوش آمدید! یکی از گزینه‌های زیر را انتخاب کنید.",
    "trial_enabled": "0",
    "trial_mb": "500",
    "trial_days": "1",
    "trial_protocols": "[]",
    "trial_xray_inbounds": "[]",
    "ref_enabled": "0",
    "ref_percent": "10",
    "ref_fixed_toman": "0",
    "custom_enabled": "0",
    "custom_protocols": "[]",
    "custom_xray_inbounds": "[]",
    "custom_price_per_gb": "1000",
    "custom_price_per_day": "1000",
    "custom_extra_device_pct": "50",
    "custom_min_gb": "10",
    "custom_max_gb": "500",
    "custom_min_days": "7",
    "custom_max_days": "365",
    "bot_username": "",
    "last_update_id": "0",
    "public_origin": "",
}


def get_connection(db_path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db(db_path: Path = DEFAULT_DB_PATH) -> None:
    conn = get_connection(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS tg_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS tg_customers (
                tg_id INTEGER PRIMARY KEY,
                tg_username TEXT NOT NULL DEFAULT '',
                full_name TEXT NOT NULL DEFAULT '',
                lang TEXT NOT NULL DEFAULT '',
                currency TEXT NOT NULL DEFAULT '',
                balance_toman INTEGER NOT NULL DEFAULT 0,
                referred_by INTEGER,
                referral_rewarded INTEGER NOT NULL DEFAULT 0,
                trial_used INTEGER NOT NULL DEFAULT 0,
                state TEXT NOT NULL DEFAULT '',
                state_data TEXT NOT NULL DEFAULT '{}',
                created_at INTEGER NOT NULL DEFAULT 0,
                last_seen_at INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS tg_user_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tg_id INTEGER NOT NULL,
                unified_user_id INTEGER NOT NULL,
                linked_at INTEGER NOT NULL DEFAULT 0,
                UNIQUE(tg_id, unified_user_id)
            );
            CREATE INDEX IF NOT EXISTS idx_tg_links_tg ON tg_user_links(tg_id);
            CREATE INDEX IF NOT EXISTS idx_tg_links_uid ON tg_user_links(unified_user_id);

            CREATE TABLE IF NOT EXISTS tg_plans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name_en TEXT NOT NULL,
                name_fa TEXT NOT NULL DEFAULT '',
                data_gb REAL NOT NULL DEFAULT 0,
                days INTEGER NOT NULL DEFAULT 30,
                max_devices INTEGER NOT NULL DEFAULT 0,
                price_toman INTEGER NOT NULL DEFAULT 0,
                price_usd REAL NOT NULL DEFAULT 0,
                protocols TEXT NOT NULL DEFAULT '[]',
                xray_inbounds TEXT NOT NULL DEFAULT '[]',
                enabled INTEGER NOT NULL DEFAULT 1,
                sort_order INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS tg_payment_methods (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                method_type TEXT NOT NULL DEFAULT 'card',
                currency TEXT NOT NULL DEFAULT 'IRT',
                title TEXT NOT NULL DEFAULT '',
                account_number TEXT NOT NULL DEFAULT '',
                owner_name TEXT NOT NULL DEFAULT '',
                note TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                sort_order INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS tg_addons (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL DEFAULT 'traffic',
                name_en TEXT NOT NULL,
                name_fa TEXT NOT NULL DEFAULT '',
                amount REAL NOT NULL DEFAULT 10,
                price_toman INTEGER NOT NULL DEFAULT 0,
                price_usd REAL NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1,
                sort_order INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS tg_payments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tg_id INTEGER NOT NULL,
                amount_toman INTEGER NOT NULL DEFAULT 0,
                display_amount TEXT NOT NULL DEFAULT '',
                currency TEXT NOT NULL DEFAULT 'IRT',
                receipt_file_id TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                admin_note TEXT NOT NULL DEFAULT '',
                admin_msg_id INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL DEFAULT 0,
                decided_at INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_tg_payments_status ON tg_payments(status, created_at DESC);

            CREATE TABLE IF NOT EXISTS tg_orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tg_id INTEGER NOT NULL,
                kind TEXT NOT NULL DEFAULT 'plan',
                item_name TEXT NOT NULL DEFAULT '',
                amount_toman INTEGER NOT NULL DEFAULT 0,
                unified_user_id INTEGER,
                created_at INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_tg_orders_tg ON tg_orders(tg_id, created_at DESC);
            """
        )
        p_cols = {r["name"] for r in conn.execute("PRAGMA table_info(tg_plans)").fetchall()}
        if "max_devices" not in p_cols:
            conn.execute("ALTER TABLE tg_plans ADD COLUMN max_devices INTEGER NOT NULL DEFAULT 0")
        for k, v in DEFAULT_STORE_SETTINGS.items():
            conn.execute(
                "INSERT OR IGNORE INTO tg_settings (key, value) VALUES (?, ?)",
                (k, v),
            )
        conn.commit()
    finally:
        conn.close()


def get_store_settings(db_path: Path = DEFAULT_DB_PATH) -> dict[str, str]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute("SELECT key, value FROM tg_settings").fetchall()
        out = dict(DEFAULT_STORE_SETTINGS)
        for r in rows:
            out[str(r["key"])] = str(r["value"])
        return out
    finally:
        conn.close()


def set_store_setting(db_path: Path, key: str, value: str) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute(
            "INSERT INTO tg_settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(key), str(value)),
        )
        conn.commit()
    finally:
        conn.close()


def update_store_settings(db_path: Path, updates: dict[str, Any]) -> dict[str, str]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        for k, v in updates.items():
            if isinstance(v, (list, dict)):
                sval = json.dumps(v)
            elif isinstance(v, bool):
                sval = "1" if v else "0"
            else:
                sval = str(v if v is not None else "")
            conn.execute(
                "INSERT INTO tg_settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (str(k), sval),
            )
        conn.commit()
    finally:
        conn.close()
    return get_store_settings(db_path)


def get_usd_rate(settings: dict[str, str]) -> float:
    try:
        rate = float(settings.get("usd_to_toman") or 65000)
        return rate if rate >= 100 else 65000.0
    except (TypeError, ValueError):
        return 65000.0


def toman_to_usd(amount_toman: int | float, settings: dict[str, str]) -> float:
    rate = get_usd_rate(settings)
    return round(float(amount_toman) / rate, 2)


def usd_to_toman_int(amount_usd: float, settings: dict[str, str]) -> int:
    rate = get_usd_rate(settings)
    return max(0, int(round(float(amount_usd) * rate)))


def effective_price_toman(price_toman: int, price_usd: float, currency: str, settings: dict[str, str]) -> int:
    """Return price in integer Toman base units for wallet deduction."""
    if currency == "USD" and float(price_usd or 0) > 0:
        return usd_to_toman_int(float(price_usd), settings)
    if int(price_toman or 0) > 0:
        return int(price_toman)
    if float(price_usd or 0) > 0:
        return usd_to_toman_int(float(price_usd), settings)
    return 0


def _decode_json_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x) for x in raw if str(x).strip()]
    try:
        parsed = json.loads(str(raw or "[]"))
        if isinstance(parsed, list):
            return [str(x) for x in parsed if str(x).strip()]
    except Exception:
        pass
    return []


# ---------------------------------------------------------------------------
# Customers & FSM State
# ---------------------------------------------------------------------------
def upsert_customer(
    db_path: Path,
    tg_id: int,
    *,
    tg_username: str = "",
    full_name: str = "",
    referred_by: int | None = None,
) -> dict[str, Any]:
    init_db(db_path)
    now = int(time.time())
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM tg_customers WHERE tg_id = ?", (int(tg_id),)).fetchone()
        if not row:
            ref_id = referred_by if (referred_by and int(referred_by) != int(tg_id)) else None
            if ref_id is not None:
                exists_ref = conn.execute("SELECT tg_id FROM tg_customers WHERE tg_id = ?", (int(ref_id),)).fetchone()
                if not exists_ref:
                    ref_id = None
            conn.execute(
                """
                INSERT INTO tg_customers (
                    tg_id, tg_username, full_name, lang, currency,
                    balance_toman, referred_by, referral_rewarded, trial_used,
                    state, state_data, created_at, last_seen_at
                ) VALUES (?, ?, ?, '', '', 0, ?, 0, 0, '', '{}', ?, ?)
                """,
                (int(tg_id), (tg_username or "").lstrip("@"), full_name or "", ref_id, now, now),
            )
        else:
            conn.execute(
                "UPDATE tg_customers SET tg_username = ?, full_name = ?, last_seen_at = ? WHERE tg_id = ?",
                (
                    (tg_username or row["tg_username"] or "").lstrip("@"),
                    full_name or row["full_name"] or "",
                    now,
                    int(tg_id),
                ),
            )
        conn.commit()
        out = dict(conn.execute("SELECT * FROM tg_customers WHERE tg_id = ?", (int(tg_id),)).fetchone())
        out["state_data"] = _parse_state_data(out.get("state_data"))
        return out
    finally:
        conn.close()


def _parse_state_data(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    try:
        val = json.loads(str(raw or "{}"))
        return val if isinstance(val, dict) else {}
    except Exception:
        return {}


def get_customer(db_path: Path, tg_id: int) -> dict[str, Any] | None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM tg_customers WHERE tg_id = ?", (int(tg_id),)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["state_data"] = _parse_state_data(d.get("state_data"))
        return d
    finally:
        conn.close()


def update_customer_prefs(
    db_path: Path,
    tg_id: int,
    *,
    lang: str | None = None,
    currency: str | None = None,
) -> dict[str, Any] | None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        if lang in ("en", "fa"):
            conn.execute("UPDATE tg_customers SET lang = ? WHERE tg_id = ?", (lang, int(tg_id)))
        if currency in ("IRT", "USD"):
            conn.execute("UPDATE tg_customers SET currency = ? WHERE tg_id = ?", (currency, int(tg_id)))
        conn.commit()
    finally:
        conn.close()
    return get_customer(db_path, tg_id)


def set_customer_state(
    db_path: Path,
    tg_id: int,
    state: str = "",
    data: dict[str, Any] | None = None,
) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute(
            "UPDATE tg_customers SET state = ?, state_data = ? WHERE tg_id = ?",
            (str(state or ""), json.dumps(data or {}), int(tg_id)),
        )
        conn.commit()
    finally:
        conn.close()


def mark_trial_used(db_path: Path, tg_id: int) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute("UPDATE tg_customers SET trial_used = 1 WHERE tg_id = ?", (int(tg_id),))
        conn.commit()
    finally:
        conn.close()


def adjust_customer_balance(
    db_path: Path,
    tg_id: int,
    delta_toman: int,
    *,
    order_kind: str = "admin_adjust",
    item_name: str = "",
    unified_user_id: int | None = None,
    require_sufficient: bool = False,
) -> tuple[bool, int]:
    """Atomically adjust a customer's wallet balance. Returns (ok, new_balance_toman)."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT balance_toman FROM tg_customers WHERE tg_id = ?", (int(tg_id),)).fetchone()
        if not row:
            return False, 0
        cur_bal = int(row["balance_toman"] or 0)
        new_bal = cur_bal + int(delta_toman)
        if require_sufficient and new_bal < 0:
            return False, cur_bal
        if new_bal < 0:
            new_bal = 0
        conn.execute(
            "UPDATE tg_customers SET balance_toman = ? WHERE tg_id = ?",
            (new_bal, int(tg_id)),
        )
        if item_name or order_kind:
            conn.execute(
                """
                INSERT INTO tg_orders (tg_id, kind, item_name, amount_toman, unified_user_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (int(tg_id), order_kind, item_name, int(delta_toman), unified_user_id, int(time.time())),
            )
        conn.commit()
        return True, new_bal
    finally:
        conn.close()


def list_customers(db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM tg_customers ORDER BY last_seen_at DESC, created_at DESC"
        ).fetchall()
        links_rows = conn.execute("SELECT tg_id, unified_user_id FROM tg_user_links").fetchall()
        links_map: dict[int, list[int]] = {}
        for lr in links_rows:
            links_map.setdefault(int(lr["tg_id"]), []).append(int(lr["unified_user_id"]))
        spent_rows = conn.execute(
            "SELECT tg_id, SUM(CASE WHEN amount_toman < 0 THEN -amount_toman ELSE 0 END) AS spent "
            "FROM tg_orders GROUP BY tg_id"
        ).fetchall()
        spent_map = {int(r["tg_id"]): int(r["spent"] or 0) for r in spent_rows}
        ref_rows = conn.execute(
            "SELECT referred_by, COUNT(*) AS c FROM tg_customers WHERE referred_by IS NOT NULL GROUP BY referred_by"
        ).fetchall()
        ref_map = {int(r["referred_by"]): int(r["c"] or 0) for r in ref_rows}
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["state_data"] = _parse_state_data(d.get("state_data"))
            tid = int(d["tg_id"])
            d["linked_user_ids"] = links_map.get(tid, [])
            d["total_spent_toman"] = spent_map.get(tid, 0)
            d["referral_count"] = ref_map.get(tid, 0)
            out.append(d)
        return out
    finally:
        conn.close()


def count_referrals(db_path: Path, tg_id: int) -> tuple[int, int]:
    """Return (invited_count, total_earned_toman) for a Telegram user."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        c = conn.execute(
            "SELECT COUNT(*) FROM tg_customers WHERE referred_by = ?", (int(tg_id),)
        ).fetchone()[0]
        earned = conn.execute(
            "SELECT COALESCE(SUM(amount_toman), 0) FROM tg_orders WHERE tg_id = ? AND kind = 'referral_bonus'",
            (int(tg_id),),
        ).fetchone()[0]
        return int(c or 0), int(earned or 0)
    finally:
        conn.close()


def list_customer_orders(db_path: Path, tg_id: int, limit: int = 10) -> list[dict[str, Any]]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM tg_orders WHERE tg_id = ? ORDER BY created_at DESC, id DESC LIMIT ?",
            (int(tg_id), max(1, int(limit))),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# VPN Account Links (Assign / Deassign / Transfer)
# ---------------------------------------------------------------------------
def link_vpn_account(db_path: Path, tg_id: int, unified_user_id: int) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute(
            "INSERT OR REPLACE INTO tg_user_links (tg_id, unified_user_id, linked_at) VALUES (?, ?, ?)",
            (int(tg_id), int(unified_user_id), int(time.time())),
        )
        conn.commit()
    finally:
        conn.close()


def unlink_vpn_account(db_path: Path, tg_id: int, unified_user_id: int) -> bool:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.execute(
            "DELETE FROM tg_user_links WHERE tg_id = ? AND unified_user_id = ?",
            (int(tg_id), int(unified_user_id)),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def get_linked_user_ids(db_path: Path, tg_id: int) -> list[int]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            "SELECT unified_user_id FROM tg_user_links WHERE tg_id = ? ORDER BY linked_at DESC, id DESC",
            (int(tg_id),),
        ).fetchall()
        return [int(r["unified_user_id"]) for r in rows]
    finally:
        conn.close()


def is_user_linked(db_path: Path, tg_id: int, unified_user_id: int) -> bool:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT 1 FROM tg_user_links WHERE tg_id = ? AND unified_user_id = ?",
            (int(tg_id), int(unified_user_id)),
        ).fetchone()
        return row is not None
    finally:
        conn.close()


def prune_stale_link(db_path: Path, unified_user_id: int) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute("DELETE FROM tg_user_links WHERE unified_user_id = ?", (int(unified_user_id),))
        conn.commit()
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Plans & Add-On Packs
# ---------------------------------------------------------------------------
def _row_to_plan(r: sqlite3.Row) -> dict[str, Any]:
    d = dict(r)
    d["protocols"] = _decode_json_list(d.get("protocols"))
    d["xray_inbounds"] = _decode_json_list(d.get("xray_inbounds"))
    d["enabled"] = bool(d.get("enabled"))
    return d


def list_plans(db_path: Path = DEFAULT_DB_PATH, *, only_enabled: bool = False) -> list[dict[str, Any]]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        q = "SELECT * FROM tg_plans"
        if only_enabled:
            q += " WHERE enabled = 1"
        q += (
            " ORDER BY sort_order ASC, "
            "CASE WHEN days <= 0 THEN 99999 ELSE days END ASC, "
            "CASE WHEN data_gb <= 0 THEN 9999999 ELSE data_gb END ASC, "
            "price_toman ASC, id ASC"
        )
        return [_row_to_plan(r) for r in conn.execute(q).fetchall()]
    finally:
        conn.close()


def reorder_plan(db_path: Path, plan_id: int, direction: str) -> bool:
    """Move a plan up or down in visual display order."""
    plans = list_plans(db_path, only_enabled=False)
    ids = [int(p["id"]) for p in plans]
    if int(plan_id) not in ids:
        return False
    idx = ids.index(int(plan_id))
    swap_idx = idx - 1 if direction == "up" else idx + 1
    if swap_idx < 0 or swap_idx >= len(ids):
        return True
    ids[idx], ids[swap_idx] = ids[swap_idx], ids[idx]
    conn = get_connection(db_path)
    try:
        for pos, pid in enumerate(ids, start=1):
            conn.execute("UPDATE tg_plans SET sort_order = ? WHERE id = ?", (pos * 10, pid))
        conn.commit()
    finally:
        conn.close()
    return True


def get_plan(db_path: Path, plan_id: int) -> dict[str, Any] | None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        r = conn.execute("SELECT * FROM tg_plans WHERE id = ?", (int(plan_id),)).fetchone()
        return _row_to_plan(r) if r else None
    finally:
        conn.close()


def save_plan(db_path: Path, data: dict[str, Any], plan_id: int | None = None) -> dict[str, Any]:
    init_db(db_path)
    name_en = str(data.get("name_en") or "").strip()
    name_fa = str(data.get("name_fa") or "").strip()
    data_gb = max(0.0, float(data.get("data_gb") or 0))
    days = max(0, int(data.get("days") or 0))
    max_devices = max(0, min(50, int(data.get("max_devices") or 0)))
    price_toman = max(0, int(round(float(data.get("price_toman") or 0))))
    price_usd = max(0.0, round(float(data.get("price_usd") or 0), 2))
    protos = _decode_json_list(data.get("protocols"))
    xinb = _decode_json_list(data.get("xray_inbounds"))
    enabled = 1 if data.get("enabled", True) else 0
    sort_order = int(data.get("sort_order") or 0)

    conn = get_connection(db_path)
    try:
        if plan_id:
            conn.execute(
                """
                UPDATE tg_plans
                SET name_en = ?, name_fa = ?, data_gb = ?, days = ?, max_devices = ?,
                    price_toman = ?, price_usd = ?, protocols = ?, xray_inbounds = ?,
                    enabled = ?, sort_order = ?
                WHERE id = ?
                """,
                (
                    name_en, name_fa, data_gb, days, max_devices, price_toman, price_usd,
                    json.dumps(protos), json.dumps(xinb), enabled, sort_order, int(plan_id),
                ),
            )
            pid = int(plan_id)
        else:
            cur = conn.execute(
                """
                INSERT INTO tg_plans (
                    name_en, name_fa, data_gb, days, max_devices, price_toman, price_usd,
                    protocols, xray_inbounds, enabled, sort_order, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    name_en, name_fa, data_gb, days, max_devices, price_toman, price_usd,
                    json.dumps(protos), json.dumps(xinb), enabled, sort_order, int(time.time()),
                ),
            )
            pid = int(cur.lastrowid)
        conn.commit()
    finally:
        conn.close()
    return get_plan(db_path, pid) or {}


def calc_custom_plan_price_toman(gb: float, days: int, devices: int, settings: dict[str, str]) -> int:
    """Compute custom plan price in integer Toman from panel rates."""
    try:
        p_gb = max(0.0, float(settings.get("custom_price_per_gb") or 0))
    except (TypeError, ValueError):
        p_gb = 0.0
    try:
        p_day = max(0.0, float(settings.get("custom_price_per_day") or 0))
    except (TypeError, ValueError):
        p_day = 0.0
    try:
        ext_pct = max(0.0, float(settings.get("custom_extra_device_pct") or 0))
    except (TypeError, ValueError):
        ext_pct = 0.0
    base = max(0.0, float(gb)) * p_gb + max(0, int(days)) * p_day
    mult = 1.0 + max(0, int(devices) - 1) * (ext_pct / 100.0)
    return max(0, int(round(base * mult)))


# ---------------------------------------------------------------------------
# Structured Payment Methods (Card-to-Card / Crypto / USD)
# ---------------------------------------------------------------------------
def list_payment_methods(
    db_path: Path = DEFAULT_DB_PATH,
    *,
    currency: str | None = None,
    only_enabled: bool = False,
) -> list[dict[str, Any]]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        clauses: list[str] = []
        params: list[Any] = []
        if currency in ("IRT", "USD"):
            clauses.append("currency = ?")
            params.append(currency)
        if only_enabled:
            clauses.append("enabled = 1")
        q = "SELECT * FROM tg_payment_methods"
        if clauses:
            q += " WHERE " + " AND ".join(clauses)
        q += " ORDER BY currency ASC, sort_order ASC, id ASC"
        out: list[dict[str, Any]] = []
        for r in conn.execute(q, params).fetchall():
            d = dict(r)
            d["enabled"] = bool(d.get("enabled"))
            out.append(d)
        return out
    finally:
        conn.close()


def get_payment_method(db_path: Path, method_id: int) -> dict[str, Any] | None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        r = conn.execute("SELECT * FROM tg_payment_methods WHERE id = ?", (int(method_id),)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["enabled"] = bool(d.get("enabled"))
        return d
    finally:
        conn.close()


def save_payment_method(db_path: Path, data: dict[str, Any], method_id: int | None = None) -> dict[str, Any]:
    init_db(db_path)
    mtype = "crypto" if str(data.get("method_type") or "").strip().lower() == "crypto" else "card"
    cur_val = "USD" if str(data.get("currency") or "").strip().upper() == "USD" else ("USD" if mtype == "crypto" else "IRT")
    title = str(data.get("title") or "").strip() or ("Card-to-Card" if mtype == "card" else "Crypto / USD")
    account_number = str(data.get("account_number") or "").strip()
    owner_name = str(data.get("owner_name") or "").strip()
    note = str(data.get("note") or "").strip()
    enabled = 1 if data.get("enabled", True) else 0
    sort_order = int(data.get("sort_order") or 0)

    conn = get_connection(db_path)
    try:
        if method_id:
            conn.execute(
                """
                UPDATE tg_payment_methods
                SET method_type = ?, currency = ?, title = ?, account_number = ?,
                    owner_name = ?, note = ?, enabled = ?, sort_order = ?
                WHERE id = ?
                """,
                (mtype, cur_val, title, account_number, owner_name, note, enabled, sort_order, int(method_id)),
            )
            mid = int(method_id)
        else:
            cur = conn.execute(
                """
                INSERT INTO tg_payment_methods (
                    method_type, currency, title, account_number, owner_name,
                    note, enabled, sort_order, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (mtype, cur_val, title, account_number, owner_name, note, enabled, sort_order, int(time.time())),
            )
            mid = int(cur.lastrowid)
        conn.commit()
    finally:
        conn.close()
    return get_payment_method(db_path, mid) or {}


def delete_payment_method(db_path: Path, method_id: int) -> bool:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.execute("DELETE FROM tg_payment_methods WHERE id = ?", (int(method_id),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def delete_plan(db_path: Path, plan_id: int) -> bool:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.execute("DELETE FROM tg_plans WHERE id = ?", (int(plan_id),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def list_addons(
    db_path: Path = DEFAULT_DB_PATH,
    *,
    kind: str | None = None,
    only_enabled: bool = False,
) -> list[dict[str, Any]]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        clauses: list[str] = []
        params: list[Any] = []
        if kind in ("traffic", "days"):
            clauses.append("kind = ?")
            params.append(kind)
        if only_enabled:
            clauses.append("enabled = 1")
        q = "SELECT * FROM tg_addons"
        if clauses:
            q += " WHERE " + " AND ".join(clauses)
        q += " ORDER BY kind ASC, sort_order ASC, amount ASC, id ASC"
        out: list[dict[str, Any]] = []
        for r in conn.execute(q, params).fetchall():
            d = dict(r)
            d["enabled"] = bool(d.get("enabled"))
            out.append(d)
        return out
    finally:
        conn.close()


def get_addon(db_path: Path, addon_id: int) -> dict[str, Any] | None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        r = conn.execute("SELECT * FROM tg_addons WHERE id = ?", (int(addon_id),)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["enabled"] = bool(d.get("enabled"))
        return d
    finally:
        conn.close()


def save_addon(db_path: Path, data: dict[str, Any], addon_id: int | None = None) -> dict[str, Any]:
    init_db(db_path)
    kind = "days" if str(data.get("kind") or "").strip().lower() == "days" else "traffic"
    amount = max(0.1, float(data.get("amount") or 10))
    if kind == "days":
        amount = float(max(1, int(round(amount))))
    name_en = str(data.get("name_en") or "").strip()
    name_fa = str(data.get("name_fa") or "").strip()
    price_toman = max(0, int(round(float(data.get("price_toman") or 0))))
    price_usd = max(0.0, round(float(data.get("price_usd") or 0), 2))
    enabled = 1 if data.get("enabled", True) else 0
    sort_order = int(data.get("sort_order") or 0)

    conn = get_connection(db_path)
    try:
        if addon_id:
            conn.execute(
                """
                UPDATE tg_addons
                SET kind = ?, name_en = ?, name_fa = ?, amount = ?,
                    price_toman = ?, price_usd = ?, enabled = ?, sort_order = ?
                WHERE id = ?
                """,
                (kind, name_en, name_fa, amount, price_toman, price_usd, enabled, sort_order, int(addon_id)),
            )
            aid = int(addon_id)
        else:
            cur = conn.execute(
                """
                INSERT INTO tg_addons (
                    kind, name_en, name_fa, amount, price_toman, price_usd,
                    enabled, sort_order, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (kind, name_en, name_fa, amount, price_toman, price_usd, enabled, sort_order, int(time.time())),
            )
            aid = int(cur.lastrowid)
        conn.commit()
    finally:
        conn.close()
    return get_addon(db_path, aid) or {}


def delete_addon(db_path: Path, addon_id: int) -> bool:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.execute("DELETE FROM tg_addons WHERE id = ?", (int(addon_id),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Top-Up Payments & Referral Rewards
# ---------------------------------------------------------------------------
def create_payment(
    db_path: Path,
    tg_id: int,
    *,
    amount_toman: int,
    display_amount: str,
    currency: str,
    receipt_file_id: str = "",
) -> dict[str, Any]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.execute(
            """
            INSERT INTO tg_payments (
                tg_id, amount_toman, display_amount, currency, receipt_file_id,
                status, admin_note, admin_msg_id, created_at, decided_at
            ) VALUES (?, ?, ?, ?, ?, 'pending', '', 0, ?, 0)
            """,
            (int(tg_id), max(0, int(amount_toman)), str(display_amount), str(currency), str(receipt_file_id), int(time.time())),
        )
        pid = int(cur.lastrowid)
        conn.commit()
        return dict(conn.execute("SELECT * FROM tg_payments WHERE id = ?", (pid,)).fetchone())
    finally:
        conn.close()


def set_payment_admin_msg(db_path: Path, payment_id: int, msg_id: int) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute("UPDATE tg_payments SET admin_msg_id = ? WHERE id = ?", (int(msg_id), int(payment_id)))
        conn.commit()
    finally:
        conn.close()


def get_payment(db_path: Path, payment_id: int) -> dict[str, Any] | None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        r = conn.execute("SELECT * FROM tg_payments WHERE id = ?", (int(payment_id),)).fetchone()
        return dict(r) if r else None
    finally:
        conn.close()


def list_payments(db_path: Path = DEFAULT_DB_PATH, limit: int = 50) -> list[dict[str, Any]]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            """
            SELECT p.*, c.tg_username, c.full_name, c.lang, c.currency AS cust_currency
            FROM tg_payments p
            LEFT JOIN tg_customers c ON c.tg_id = p.tg_id
            ORDER BY CASE WHEN p.status = 'pending' THEN 0 ELSE 1 END, p.created_at DESC
            LIMIT ?
            """,
            (max(1, int(limit)),),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def decide_payment(
    db_path: Path,
    payment_id: int,
    *,
    approve: bool,
    override_amount_toman: int | None = None,
    admin_note: str = "",
) -> tuple[bool, dict[str, Any] | None, dict[str, Any] | None]:
    """Approve or reject a pending top-up payment atomically.

    Returns (ok, updated_payment, referral_bonus_info_or_None).
    """
    init_db(db_path)
    now = int(time.time())
    settings = get_store_settings(db_path)
    conn = get_connection(db_path)
    referral_bonus: dict[str, Any] | None = None
    try:
        row = conn.execute("SELECT * FROM tg_payments WHERE id = ?", (int(payment_id),)).fetchone()
        if not row or row["status"] != "pending":
            return False, (dict(row) if row else None), None
        pay = dict(row)
        final_toman = int(override_amount_toman) if override_amount_toman is not None else int(pay["amount_toman"])
        final_toman = max(0, final_toman)
        new_status = "approved" if approve else "rejected"
        conn.execute(
            """
            UPDATE tg_payments
            SET status = ?, amount_toman = ?, admin_note = ?, decided_at = ?
            WHERE id = ?
            """,
            (new_status, final_toman, str(admin_note or ""), now, int(payment_id)),
        )
        if approve and final_toman > 0:
            tg_id = int(pay["tg_id"])
            conn.execute(
                "UPDATE tg_customers SET balance_toman = balance_toman + ? WHERE tg_id = ?",
                (final_toman, tg_id),
            )
            conn.execute(
                """
                INSERT INTO tg_orders (tg_id, kind, item_name, amount_toman, unified_user_id, created_at)
                VALUES (?, 'topup', ?, ?, NULL, ?)
                """,
                (tg_id, f"Top-Up #{payment_id}", final_toman, now),
            )
            # First-topup referral reward
            if settings.get("ref_enabled") == "1":
                cust = conn.execute(
                    "SELECT referred_by, referral_rewarded FROM tg_customers WHERE tg_id = ?",
                    (tg_id,),
                ).fetchone()
                if cust and cust["referred_by"] and int(cust["referral_rewarded"] or 0) == 0:
                    inviter_id = int(cust["referred_by"])
                    pct = max(0.0, float(settings.get("ref_percent") or 0))
                    fixed = max(0, int(round(float(settings.get("ref_fixed_toman") or 0))))
                    bonus = int(round(final_toman * pct / 100.0)) + fixed
                    if bonus > 0:
                        conn.execute(
                            "UPDATE tg_customers SET balance_toman = balance_toman + ? WHERE tg_id = ?",
                            (bonus, inviter_id),
                        )
                        conn.execute(
                            "UPDATE tg_customers SET referral_rewarded = 1 WHERE tg_id = ?",
                            (tg_id,),
                        )
                        conn.execute(
                            """
                            INSERT INTO tg_orders (tg_id, kind, item_name, amount_toman, unified_user_id, created_at)
                            VALUES (?, 'referral_bonus', ?, ?, NULL, ?)
                            """,
                            (inviter_id, f"Referral bonus from #{tg_id}", bonus, now),
                        )
                        referral_bonus = {"inviter_id": inviter_id, "bonus_toman": bonus}
        conn.commit()
        updated = dict(conn.execute("SELECT * FROM tg_payments WHERE id = ?", (int(payment_id),)).fetchone())
        return True, updated, referral_bonus
    finally:
        conn.close()


def get_store_stats(db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        total_customers = int(conn.execute("SELECT COUNT(*) FROM tg_customers").fetchone()[0] or 0)
        pending_payments = int(
            conn.execute("SELECT COUNT(*) FROM tg_payments WHERE status = 'pending'").fetchone()[0] or 0
        )
        total_topups = int(
            conn.execute(
                "SELECT COALESCE(SUM(amount_toman), 0) FROM tg_payments WHERE status = 'approved'"
            ).fetchone()[0]
            or 0
        )
        total_sales = int(
            conn.execute(
                "SELECT COALESCE(SUM(-amount_toman), 0) FROM tg_orders WHERE amount_toman < 0"
            ).fetchone()[0]
            or 0
        )
        total_links = int(conn.execute("SELECT COUNT(*) FROM tg_user_links").fetchone()[0] or 0)
        return {
            "total_customers": total_customers,
            "pending_payments": pending_payments,
            "total_topups_toman": total_topups,
            "total_sales_toman": total_sales,
            "total_linked_vpns": total_links,
        }
    finally:
        conn.close()
