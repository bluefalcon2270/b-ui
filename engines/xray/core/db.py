"""Isolated SQLite database for BlueFalcon Xray (VLESS + REALITY) Engine."""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from .sni_catalog import DEFAULT_TARGET, default_inbound_remark, sanitize_target, sni_short_name

MODULE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = Path(
    os.environ.get("BF_XRAY_DB_PATH", str(MODULE_DIR / "data" / "xray.db"))
)
VALID_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
VALID_UTLS = ("chrome", "randomized", "firefox", "safari", "ios", "android", "edge", "random")
VALID_TRANSPORTS = ("raw", "xhttp")
VALID_XHTTP_MODES = ("auto", "packet-up", "stream-up", "stream-one")
VALID_SECURITIES = ("reality", "tls")
VALID_VLESS_ENC = ("none", "x25519", "mlkem768")


def get_connection(db_path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path = DEFAULT_DB_PATH) -> None:
    conn = get_connection(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                is_installed INTEGER NOT NULL DEFAULT 0,
                public_ip TEXT NOT NULL DEFAULT '',
                share_address TEXT NOT NULL DEFAULT '',
                sub_title TEXT NOT NULL DEFAULT '',
                block_private INTEGER NOT NULL DEFAULT 1,
                block_bittorrent INTEGER NOT NULL DEFAULT 1,
                block_ads INTEGER NOT NULL DEFAULT 0,
                warp_outbound INTEGER NOT NULL DEFAULT 0,
                stats_port INTEGER NOT NULL DEFAULT 10085,
                dns TEXT NOT NULL DEFAULT '1.1.1.1',
                dns2 TEXT NOT NULL DEFAULT '1.0.0.1',
                crypto_key TEXT NOT NULL DEFAULT ''
            );
            INSERT OR IGNORE INTO settings (id) VALUES (1);

            CREATE TABLE IF NOT EXISTS ssh_identities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                label TEXT UNIQUE NOT NULL,
                username TEXT NOT NULL DEFAULT 'root',
                auth_type TEXT NOT NULL DEFAULT 'password',
                secret_enc TEXT NOT NULL DEFAULT '',
                passphrase_enc TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS cloud_providers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                driver TEXT NOT NULL DEFAULT 'hetzner',
                api_token_enc TEXT NOT NULL DEFAULT '',
                default_region TEXT NOT NULL DEFAULT '',
                default_plan TEXT NOT NULL DEFAULT '',
                default_image TEXT NOT NULL DEFAULT '',
                custom_config TEXT NOT NULL DEFAULT '{}',
                created_at INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS pool_slots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                slot_order INTEGER NOT NULL DEFAULT 1,
                label TEXT NOT NULL DEFAULT '',
                provider_id INTEGER,
                region TEXT NOT NULL DEFAULT '',
                plan TEXT NOT NULL DEFAULT '',
                image TEXT NOT NULL DEFAULT '',
                inbound_count INTEGER NOT NULL DEFAULT 1,
                ports TEXT NOT NULL DEFAULT '443',
                transport TEXT NOT NULL DEFAULT 'raw',
                security TEXT NOT NULL DEFAULT 'reality',
                verify_iran INTEGER NOT NULL DEFAULT 1,
                assign_all INTEGER NOT NULL DEFAULT 1,
                node_id INTEGER,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS nodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                host TEXT NOT NULL,
                ssh_port INTEGER NOT NULL DEFAULT 22,
                agent_port INTEGER NOT NULL DEFAULT 2096,
                api_token TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                country TEXT NOT NULL DEFAULT '',
                country_code TEXT NOT NULL DEFAULT '',
                city TEXT NOT NULL DEFAULT '',
                region TEXT NOT NULL DEFAULT 'Global',
                identity_id INTEGER,
                status TEXT NOT NULL DEFAULT 'online',
                last_error TEXT NOT NULL DEFAULT '',
                last_seen INTEGER NOT NULL DEFAULT 0,
                inbounds_cache TEXT NOT NULL DEFAULT '[]',
                created_at INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS inbounds (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                remark TEXT NOT NULL DEFAULT 'Reality',
                enabled INTEGER NOT NULL DEFAULT 1,
                port INTEGER NOT NULL UNIQUE,
                transport TEXT NOT NULL DEFAULT 'raw',
                xhttp_mode TEXT NOT NULL DEFAULT 'auto',
                xhttp_path TEXT NOT NULL DEFAULT '/api',
                security TEXT NOT NULL DEFAULT 'reality',
                flow TEXT NOT NULL DEFAULT 'xtls-rprx-vision',
                dest TEXT NOT NULL DEFAULT 'www.microsoft.com:443',
                snis TEXT NOT NULL DEFAULT 'www.microsoft.com',
                utls TEXT NOT NULL DEFAULT 'chrome',
                public_key TEXT NOT NULL DEFAULT '',
                private_key TEXT NOT NULL DEFAULT '',
                short_id TEXT NOT NULL DEFAULT '',
                spider_x TEXT NOT NULL DEFAULT '/',
                mldsa65_enabled INTEGER NOT NULL DEFAULT 0,
                mldsa65_seed TEXT NOT NULL DEFAULT '',
                mldsa65_verify TEXT NOT NULL DEFAULT '',
                vless_enc_mode TEXT NOT NULL DEFAULT 'none',
                vless_decryption TEXT NOT NULL DEFAULT 'none',
                vless_encryption TEXT NOT NULL DEFAULT 'none',
                tls_cert_path TEXT NOT NULL DEFAULT '',
                tls_key_path TEXT NOT NULL DEFAULT '',
                sniffing INTEGER NOT NULL DEFAULT 1,
                sort_order INTEGER NOT NULL DEFAULT 1,
                exclude_sub INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                system_name TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL,
                uuid TEXT UNIQUE NOT NULL,
                sub_token TEXT UNIQUE NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                pause_reason TEXT NOT NULL DEFAULT '',
                rx INTEGER NOT NULL DEFAULT 0,
                tx INTEGER NOT NULL DEFAULT 0,
                live_rx INTEGER NOT NULL DEFAULT 0,
                live_tx INTEGER NOT NULL DEFAULT 0,
                data_limit_bytes INTEGER NOT NULL DEFAULT 0,
                exp_ts INTEGER NOT NULL DEFAULT 0,
                total_days INTEGER NOT NULL DEFAULT 0,
                allowed_inbounds TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        # Auto-migrate existing xray.db settings table with dns / dns2 / crypto_key columns
        cols = {r[1] for r in conn.execute("PRAGMA table_info(settings)").fetchall()}
        if "dns" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN dns TEXT NOT NULL DEFAULT '1.1.1.1'")
        if "dns2" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN dns2 TEXT NOT NULL DEFAULT '1.0.0.1'")
        if "crypto_key" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN crypto_key TEXT NOT NULL DEFAULT ''")
        if "sub_smart_balance" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN sub_smart_balance INTEGER NOT NULL DEFAULT 1")
        if "sub_update_hours" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN sub_update_hours INTEGER NOT NULL DEFAULT 4")
        if "watchdog_enabled" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_enabled INTEGER NOT NULL DEFAULT 0")
        if "watchdog_interval_min" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_interval_min INTEGER NOT NULL DEFAULT 20")
        if "watchdog_auto_replace" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_auto_replace INTEGER NOT NULL DEFAULT 0")
        if "watchdog_min_pass" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_min_pass INTEGER NOT NULL DEFAULT 1")
        if "watchdog_max_retries" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_max_retries INTEGER NOT NULL DEFAULT 5")
        if "watchdog_fail_threshold" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_fail_threshold INTEGER NOT NULL DEFAULT 2")
        if "watchdog_auto_maintain" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_auto_maintain INTEGER NOT NULL DEFAULT 0")
        if "cloud_admin_identity_id" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN cloud_admin_identity_id INTEGER")
        if "cloud_admin_ssh_keys" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN cloud_admin_ssh_keys TEXT NOT NULL DEFAULT ''")
        ncols = {r[1] for r in conn.execute("PRAGMA table_info(nodes)").fetchall()}
        if "cloud_provider_id" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN cloud_provider_id INTEGER")
        if "cloud_server_id" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN cloud_server_id TEXT NOT NULL DEFAULT ''")
        if "cloud_region" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN cloud_region TEXT NOT NULL DEFAULT ''")
        if "cloud_plan" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN cloud_plan TEXT NOT NULL DEFAULT ''")
        if "clean_status" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN clean_status TEXT NOT NULL DEFAULT ''")
        if "clean_detail" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN clean_detail TEXT NOT NULL DEFAULT ''")
        if "clean_checked_at" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN clean_checked_at INTEGER NOT NULL DEFAULT 0")
        if "clean_fail_streak" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN clean_fail_streak INTEGER NOT NULL DEFAULT 0")
        row = conn.execute("SELECT crypto_key FROM settings WHERE id = 1").fetchone()
        if row is not None and not str(row["crypto_key"] or "").strip():
            conn.execute("UPDATE settings SET crypto_key = ? WHERE id = 1", (secrets.token_hex(32),))
        ucols = {r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "allowed_inbounds" not in ucols:
            conn.execute("ALTER TABLE users ADD COLUMN allowed_inbounds TEXT NOT NULL DEFAULT ''")
        # Snapshot any legacy wildcard ('') users onto current inbounds so future new inbounds/nodes never auto-assign
        legacy_cnt = conn.execute("SELECT COUNT(*) FROM users WHERE allowed_inbounds = ''").fetchone()[0]
        if legacy_cnt:
            cur_keys = [f"local:{r[0]}" for r in conn.execute("SELECT id FROM inbounds ORDER BY id ASC").fetchall()]
            for nr in conn.execute("SELECT id, inbounds_cache FROM nodes ORDER BY id ASC").fetchall():
                try:
                    for ni in json.loads(nr[1] or "[]"):
                        if isinstance(ni, dict) and ni.get("id"):
                            cur_keys.append(f"node:{nr[0]}:{int(ni['id'])}")
                except Exception:
                    pass
            if cur_keys:
                conn.execute("UPDATE users SET allowed_inbounds = ? WHERE allowed_inbounds = ''", (json.dumps(cur_keys),))
        conn.commit()
    finally:
        conn.close()


def sanitize_peer_name(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", (raw or "").strip()).lstrip("._-")[:32]
    if not cleaned or not VALID_NAME_RE.match(cleaned):
        raise ValueError("User name must start with a letter or digit (1-32 safe characters).")
    return cleaned


def next_default_username(db_path: Path = DEFAULT_DB_PATH) -> str:
    init_db(db_path)
    existing = {u["system_name"].lower() for u in list_peers(db_path)}
    idx = 1
    while f"user{idx:02d}" in existing or f"user{idx}" in existing:
        idx += 1
    return f"user{idx:02d}"


def get_settings(db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM settings WHERE id = 1").fetchone()
        return dict(row) if row else {}
    finally:
        conn.close()


def update_settings(db_path: Path = DEFAULT_DB_PATH, **kwargs: Any) -> dict[str, Any]:
    init_db(db_path)
    allowed = {
        "is_installed",
        "public_ip",
        "share_address",
        "sub_title",
        "block_private",
        "block_bittorrent",
        "block_ads",
        "warp_outbound",
        "stats_port",
        "dns",
        "dns2",
        "sub_smart_balance",
        "sub_update_hours",
        "watchdog_enabled",
        "watchdog_interval_min",
        "watchdog_auto_replace",
        "watchdog_min_pass",
        "watchdog_max_retries",
        "watchdog_fail_threshold",
        "watchdog_auto_maintain",
        "cloud_admin_identity_id",
        "cloud_admin_ssh_keys",
    }
    updates = {k: v for k, v in kwargs.items() if k in allowed}
    if not updates:
        return get_settings(db_path)
    cols = ", ".join(f"{k} = ?" for k in updates)
    conn = get_connection(db_path)
    try:
        conn.execute(f"UPDATE settings SET {cols} WHERE id = 1", list(updates.values()))
        conn.commit()
    finally:
        conn.close()
    return get_settings(db_path)


# ---------- Inbounds ----------


def _normalize_snis(raw: str | list[str] | None, dest: str) -> str:
    dest_host = dest.split(":")[0].strip().lower()
    items: list[str] = []
    if isinstance(raw, list):
        parts = [str(x).strip().lower() for x in raw]
    else:
        parts = [p.strip().lower() for p in re.split(r"[,\s]+", str(raw or ""))]
    for p in parts:
        p = re.sub(r"^https?://", "", p).split("/")[0].split(":")[0].strip()
        if p and "." in p and p not in items:
            items.append(p)
    if not items and dest_host:
        items.append(dest_host)
    return ",".join(items)


def list_inbounds(db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM inbounds ORDER BY sort_order ASC, id ASC"
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["sni_list"] = [s for s in str(d.get("snis") or "").split(",") if s]
            out.append(d)
        return out
    finally:
        conn.close()


def get_inbound(inbound_id: int, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM inbounds WHERE id = ?", (inbound_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["sni_list"] = [s for s in str(d.get("snis") or "").split(",") if s]
        return d
    finally:
        conn.close()


def create_inbound(
    data: dict[str, Any],
    db_path: Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    init_db(db_path)
    try:
        port = int(data.get("port") or 0)
        if not (1 <= port <= 65535):
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError("Port must be between 1 and 65535.")

    transport = str(data.get("transport") or "raw").strip().lower()
    if transport not in VALID_TRANSPORTS:
        transport = "raw"

    xhttp_mode = str(data.get("xhttp_mode") or "auto").strip().lower()
    if xhttp_mode not in VALID_XHTTP_MODES:
        xhttp_mode = "auto"

    xhttp_path = str(data.get("xhttp_path") or f"/{secrets.token_hex(4)}").strip()
    if not xhttp_path.startswith("/"):
        xhttp_path = "/" + xhttp_path

    security = str(data.get("security") or "reality").strip().lower()
    if security not in VALID_SECURITIES:
        security = "reality"

    dest = sanitize_target(str(data.get("dest") or DEFAULT_TARGET))
    snis = _normalize_snis(data.get("snis"), dest)
    utls = str(data.get("utls") or "chrome").strip().lower()
    if utls not in VALID_UTLS:
        utls = "chrome"

    # Vision applies only to RAW transport
    raw_flow = data.get("flow")
    if transport == "raw":
        flow = "" if (raw_flow is not None and str(raw_flow).strip() == "") else "xtls-rprx-vision"
    else:
        flow = ""

    remark = str(data.get("remark") or "").strip()
    if not remark:
        remark = default_inbound_remark(dest, vps_loc=data.get("_vps_loc"), transport=transport)

    short_id = re.sub(r"[^0-9a-fA-F]", "", str(data.get("short_id") or "")).lower()[:16]
    if not short_id:
        short_id = secrets.token_hex(4)

    spider_x = str(data.get("spider_x") or f"/{secrets.token_hex(6)}").strip()
    if not spider_x.startswith("/"):
        spider_x = "/" + spider_x

    mldsa65_enabled = 1 if str(data.get("mldsa65_enabled") or "0").lower() in {"1", "true", "yes", "on"} else 0
    mldsa65_seed = str(data.get("mldsa65_seed") or "").strip()
    mldsa65_verify = str(data.get("mldsa65_verify") or "").strip()

    vless_enc_mode = str(data.get("vless_enc_mode") or "none").strip().lower()
    if vless_enc_mode not in VALID_VLESS_ENC:
        vless_enc_mode = "none"
    vless_decryption = str(data.get("vless_decryption") or "none").strip() or "none"
    vless_encryption = str(data.get("vless_encryption") or "none").strip() or "none"
    if vless_enc_mode == "none":
        vless_decryption = "none"
        vless_encryption = "none"

    sniffing = 0 if str(data.get("sniffing", "1")).lower() in {"0", "false", "no", "off"} else 1
    enabled = 0 if str(data.get("enabled", "1")).lower() in {"0", "false", "no", "off"} else 1
    exclude_sub = 1 if str(data.get("exclude_sub") or "0").lower() in {"1", "true", "yes", "on"} else 0

    conn = get_connection(db_path)
    try:
        max_order = conn.execute("SELECT COALESCE(MAX(sort_order), 0) FROM inbounds").fetchone()[0]
        try:
            sort_order = int(data.get("sort_order") or (max_order + 1))
        except (TypeError, ValueError):
            sort_order = max_order + 1

        cur = conn.execute(
            """
            INSERT INTO inbounds (
                remark, enabled, port, transport, xhttp_mode, xhttp_path,
                security, flow, dest, snis, utls,
                public_key, private_key, short_id, spider_x,
                mldsa65_enabled, mldsa65_seed, mldsa65_verify,
                vless_enc_mode, vless_decryption, vless_encryption,
                tls_cert_path, tls_key_path,
                sniffing, sort_order, exclude_sub, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                remark,
                enabled,
                port,
                transport,
                xhttp_mode,
                xhttp_path,
                security,
                flow,
                dest,
                snis,
                utls,
                str(data.get("public_key") or "").strip(),
                str(data.get("private_key") or "").strip(),
                short_id,
                spider_x,
                mldsa65_enabled,
                mldsa65_seed,
                mldsa65_verify,
                vless_enc_mode,
                vless_decryption,
                vless_encryption,
                str(data.get("tls_cert_path") or "").strip(),
                str(data.get("tls_key_path") or "").strip(),
                sniffing,
                sort_order,
                exclude_sub,
                int(time.time()),
            ),
        )
        conn.commit()
        new_id = int(cur.lastrowid)
    except sqlite3.IntegrityError as exc:
        raise ValueError(f"Port {port} is already used by another Xray inbound.") from exc
    finally:
        conn.close()

    res = get_inbound(new_id, db_path)
    assert res is not None
    return res


def update_inbound(
    inbound_id: int,
    data: dict[str, Any],
    db_path: Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    existing = get_inbound(inbound_id, db_path)
    if not existing:
        raise KeyError("Inbound not found.")

    merged = dict(existing)
    for k, v in data.items():
        if v is not None:
            merged[k] = v

    try:
        port = int(merged.get("port") or existing["port"])
        if not (1 <= port <= 65535):
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError("Port must be between 1 and 65535.")

    transport = str(merged.get("transport") or "raw").strip().lower()
    if transport not in VALID_TRANSPORTS:
        transport = "raw"

    xhttp_mode = str(merged.get("xhttp_mode") or "auto").strip().lower()
    if xhttp_mode not in VALID_XHTTP_MODES:
        xhttp_mode = "auto"

    xhttp_path = str(merged.get("xhttp_path") or "/api").strip()
    if not xhttp_path.startswith("/"):
        xhttp_path = "/" + xhttp_path

    security = str(merged.get("security") or "reality").strip().lower()
    if security not in VALID_SECURITIES:
        security = "reality"

    dest = sanitize_target(str(merged.get("dest") or DEFAULT_TARGET))
    snis = _normalize_snis(merged.get("snis"), dest)
    utls = str(merged.get("utls") or "chrome").strip().lower()
    if utls not in VALID_UTLS:
        utls = "chrome"

    if transport == "raw":
        flow_raw = merged.get("flow")
        flow = "" if (flow_raw is not None and str(flow_raw).strip() == "") else "xtls-rprx-vision"
    else:
        flow = ""

    remark = str(merged.get("remark") or "").strip() or default_inbound_remark(dest, transport=transport)
    short_id = re.sub(r"[^0-9a-fA-F]", "", str(merged.get("short_id") or "")).lower()[:16] or secrets.token_hex(4)
    spider_x = str(merged.get("spider_x") or "/").strip()
    if not spider_x.startswith("/"):
        spider_x = "/" + spider_x

    mldsa65_enabled = 1 if str(merged.get("mldsa65_enabled") or "0").lower() in {"1", "true", "yes", "on"} else 0
    vless_enc_mode = str(merged.get("vless_enc_mode") or "none").strip().lower()
    if vless_enc_mode not in VALID_VLESS_ENC:
        vless_enc_mode = "none"
    vless_decryption = "none" if vless_enc_mode == "none" else (str(merged.get("vless_decryption") or "none").strip() or "none")
    vless_encryption = "none" if vless_enc_mode == "none" else (str(merged.get("vless_encryption") or "none").strip() or "none")

    sniffing = 0 if str(merged.get("sniffing", "1")).lower() in {"0", "false", "no", "off"} else 1
    enabled = 0 if str(merged.get("enabled", "1")).lower() in {"0", "false", "no", "off"} else 1
    exclude_sub = 1 if str(merged.get("exclude_sub") or "0").lower() in {"1", "true", "yes", "on"} else 0
    try:
        sort_order = int(merged.get("sort_order") or existing["sort_order"])
    except (TypeError, ValueError):
        sort_order = int(existing["sort_order"])

    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            UPDATE inbounds SET
                remark=?, enabled=?, port=?, transport=?, xhttp_mode=?, xhttp_path=?,
                security=?, flow=?, dest=?, snis=?, utls=?,
                public_key=?, private_key=?, short_id=?, spider_x=?,
                mldsa65_enabled=?, mldsa65_seed=?, mldsa65_verify=?,
                vless_enc_mode=?, vless_decryption=?, vless_encryption=?,
                tls_cert_path=?, tls_key_path=?,
                sniffing=?, sort_order=?, exclude_sub=?
            WHERE id=?
            """,
            (
                remark,
                enabled,
                port,
                transport,
                xhttp_mode,
                xhttp_path,
                security,
                flow,
                dest,
                snis,
                utls,
                str(merged.get("public_key") or "").strip(),
                str(merged.get("private_key") or "").strip(),
                short_id,
                spider_x,
                mldsa65_enabled,
                str(merged.get("mldsa65_seed") or "").strip(),
                str(merged.get("mldsa65_verify") or "").strip(),
                vless_enc_mode,
                vless_decryption,
                vless_encryption,
                str(merged.get("tls_cert_path") or "").strip(),
                str(merged.get("tls_key_path") or "").strip(),
                sniffing,
                sort_order,
                exclude_sub,
                inbound_id,
            ),
        )
        conn.commit()
    except sqlite3.IntegrityError as exc:
        raise ValueError(f"Port {port} is already used by another Xray inbound.") from exc
    finally:
        conn.close()

    res = get_inbound(inbound_id, db_path)
    assert res is not None
    return res


def delete_inbound(inbound_id: int, db_path: Path = DEFAULT_DB_PATH) -> bool:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.execute("DELETE FROM inbounds WHERE id = ?", (inbound_id,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


# ---------- Users (Peers) ----------


def list_peers(db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_peer(system_name: str, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE LOWER(system_name) = ?",
            ((system_name or "").strip().lower(),),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_peer_by_sub_token(sub_token: str, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    init_db(db_path)
    tok = (sub_token or "").strip()
    if not tok:
        return None
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM users WHERE sub_token = ?", (tok,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def list_all_inbound_keys(db_path: Path = DEFAULT_DB_PATH) -> list[str]:
    """Return concrete inbound keys for all currently existing Local + Remote Node inbounds."""
    keys = [f"local:{int(i['id'])}" for i in list_inbounds(db_path)]
    for node in list_nodes(db_path):
        nid = int(node["id"])
        for ni in node.get("inbounds") or []:
            if isinstance(ni, dict) and ni.get("id"):
                keys.append(f"node:{nid}:{int(ni['id'])}")
    return keys


def normalize_allowed_inbounds(raw: Any, db_path: Path | None = None) -> str:
    """Normalize per-user allowed inbound keys into a concrete JSON list (never wildcard auto-assign)."""
    if raw is None or raw == "" or raw == "all":
        snap = list_all_inbound_keys(db_path) if db_path is not None else []
        return json.dumps(snap)
    items: list[Any]
    if isinstance(raw, str):
        s = raw.strip()
        if not s or s.lower() == "all":
            snap = list_all_inbound_keys(db_path) if db_path is not None else []
            return json.dumps(snap)
        try:
            parsed = json.loads(s)
            items = parsed if isinstance(parsed, list) else [s]
        except Exception:
            items = [x.strip() for x in s.split(",") if x.strip()]
    elif isinstance(raw, (list, tuple, set)):
        items = list(raw)
    else:
        snap = list_all_inbound_keys(db_path) if db_path is not None else []
        return json.dumps(snap)
    if any(str(x).strip().lower() == "all" for x in items):
        snap = list_all_inbound_keys(db_path) if db_path is not None else []
        return json.dumps(snap)
    clean: list[str] = []
    seen: set[str] = set()
    for item in items:
        tok = str(item).strip()
        if re.fullmatch(r"local:\d+", tok) or re.fullmatch(r"node:\d+:\d+", tok):
            if tok not in seen:
                seen.add(tok)
                clean.append(tok)
    return json.dumps(clean)


def parse_allowed_inbounds(raw: Any) -> list[str] | None:
    """Return list of allowed inbound keys, or None only for legacy unset rows."""
    if raw is None:
        return None
    if isinstance(raw, (list, tuple, set)):
        if any(str(x).strip().lower() == "all" for x in raw):
            return None
        return [str(x).strip() for x in raw if str(x).strip()]
    s = str(raw).strip()
    if not s or s.lower() == "all":
        return None
    try:
        parsed = json.loads(s)
        if isinstance(parsed, list):
            return [str(x).strip() for x in parsed if str(x).strip()]
    except Exception:
        pass
    return None


def is_inbound_allowed(user: dict[str, Any], key: str) -> bool:
    allowed = parse_allowed_inbounds(user.get("allowed_inbounds"))
    return (allowed is None) or (key in allowed)


def add_peer(
    display_name: str,
    exp_days: int = 0,
    data_limit_gb: float | int = 0,
    allowed_inbounds: Any = None,
    db_path: Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    init_db(db_path)
    sys_name = sanitize_peer_name(display_name)
    now = int(time.time())
    days = max(0, int(exp_days or 0))
    exp_ts = (now + days * 86400) if days > 0 else 0
    limit_bytes = int(round(max(0.0, float(data_limit_gb or 0)) * 1024 * 1024 * 1024))
    u_uuid = str(uuid.uuid4())
    sub_tok = secrets.token_urlsafe(16)
    allowed_str = normalize_allowed_inbounds(allowed_inbounds, db_path=db_path)

    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            INSERT INTO users (
                system_name, display_name, uuid, sub_token, status, pause_reason,
                rx, tx, live_rx, live_tx, data_limit_bytes, exp_ts, total_days, allowed_inbounds, created_at
            ) VALUES (?, ?, ?, ?, 'active', '', 0, 0, 0, 0, ?, ?, ?, ?, ?)
            """,
            (sys_name, display_name.strip() or sys_name, u_uuid, sub_tok, limit_bytes, exp_ts, days, allowed_str, now),
        )
        conn.commit()
    except sqlite3.IntegrityError as exc:
        raise ValueError(f"User '{sys_name}' already exists in Xray.") from exc
    finally:
        conn.close()

    res = get_peer(sys_name, db_path)
    assert res is not None
    return res


def set_peer_allowed_inbounds(
    system_name: str,
    allowed_inbounds: Any,
    db_path: Path = DEFAULT_DB_PATH,
) -> str:
    init_db(db_path)
    allowed_str = normalize_allowed_inbounds(allowed_inbounds, db_path=db_path)
    conn = get_connection(db_path)
    try:
        conn.execute(
            "UPDATE users SET allowed_inbounds = ? WHERE LOWER(system_name) = ?",
            (allowed_str, (system_name or "").strip().lower()),
        )
        conn.commit()
    finally:
        conn.close()
    return allowed_str


def set_peer_status(
    system_name: str,
    status: str,
    pause_reason: str = "",
    db_path: Path = DEFAULT_DB_PATH,
) -> str:
    init_db(db_path)
    clean = "paused" if status == "paused" else "active"
    reason = pause_reason if clean == "paused" else ""
    conn = get_connection(db_path)
    try:
        conn.execute(
            "UPDATE users SET status = ?, pause_reason = ? WHERE LOWER(system_name) = ?",
            (clean, reason, system_name.lower()),
        )
        conn.commit()
    finally:
        conn.close()
    return clean


def update_peer_limits(
    system_name: str,
    data_limit_gb: float | int | None = None,
    exp_days: int | None = None,
    db_path: Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    init_db(db_path)
    peer = get_peer(system_name, db_path)
    if not peer:
        raise KeyError(f"User '{system_name}' not found.")
    new_limit = int(peer["data_limit_bytes"])
    new_exp = int(peer["exp_ts"])
    new_days = int(peer["total_days"])
    if data_limit_gb is not None:
        new_limit = int(round(max(0.0, float(data_limit_gb)) * 1024 * 1024 * 1024))
    if exp_days is not None:
        d = max(0, int(exp_days))
        new_days = d
        new_exp = (int(time.time()) + d * 86400) if d > 0 else 0
    conn = get_connection(db_path)
    try:
        conn.execute(
            "UPDATE users SET data_limit_bytes = ?, exp_ts = ?, total_days = ? WHERE id = ?",
            (new_limit, new_exp, new_days, peer["id"]),
        )
        # Auto-migrate existing xray.db settings table with dns / dns2 / crypto_key columns
        cols = {r[1] for r in conn.execute("PRAGMA table_info(settings)").fetchall()}
        if "dns" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN dns TEXT NOT NULL DEFAULT '1.1.1.1'")
        if "dns2" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN dns2 TEXT NOT NULL DEFAULT '1.0.0.1'")
        if "crypto_key" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN crypto_key TEXT NOT NULL DEFAULT ''")
        if "sub_smart_balance" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN sub_smart_balance INTEGER NOT NULL DEFAULT 1")
        if "sub_update_hours" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN sub_update_hours INTEGER NOT NULL DEFAULT 4")
        if "watchdog_enabled" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_enabled INTEGER NOT NULL DEFAULT 0")
        if "watchdog_interval_min" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_interval_min INTEGER NOT NULL DEFAULT 20")
        if "watchdog_auto_replace" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_auto_replace INTEGER NOT NULL DEFAULT 0")
        if "watchdog_min_pass" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_min_pass INTEGER NOT NULL DEFAULT 1")
        if "watchdog_max_retries" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_max_retries INTEGER NOT NULL DEFAULT 5")
        if "watchdog_fail_threshold" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_fail_threshold INTEGER NOT NULL DEFAULT 2")
        if "watchdog_auto_maintain" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_auto_maintain INTEGER NOT NULL DEFAULT 0")
        if "cloud_admin_identity_id" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN cloud_admin_identity_id INTEGER")
        if "cloud_admin_ssh_keys" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN cloud_admin_ssh_keys TEXT NOT NULL DEFAULT ''")
        ncols = {r[1] for r in conn.execute("PRAGMA table_info(nodes)").fetchall()}
        if "cloud_provider_id" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN cloud_provider_id INTEGER")
        if "cloud_server_id" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN cloud_server_id TEXT NOT NULL DEFAULT ''")
        if "cloud_region" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN cloud_region TEXT NOT NULL DEFAULT ''")
        if "cloud_plan" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN cloud_plan TEXT NOT NULL DEFAULT ''")
        if "clean_status" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN clean_status TEXT NOT NULL DEFAULT ''")
        if "clean_detail" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN clean_detail TEXT NOT NULL DEFAULT ''")
        if "clean_checked_at" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN clean_checked_at INTEGER NOT NULL DEFAULT 0")
        if "clean_fail_streak" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN clean_fail_streak INTEGER NOT NULL DEFAULT 0")
        row = conn.execute("SELECT crypto_key FROM settings WHERE id = 1").fetchone()
        if row is not None and not str(row["crypto_key"] or "").strip():
            conn.execute("UPDATE settings SET crypto_key = ? WHERE id = 1", (secrets.token_hex(32),))
        conn.commit()
    finally:
        conn.close()
    res = get_peer(system_name, db_path)
    assert res is not None
    return res


def add_peer_traffic_deltas(
    deltas: dict[str, tuple[int, int]],
    db_path: Path = DEFAULT_DB_PATH,
) -> None:
    """Add (uplink_bytes, downlink_bytes) deltas to Xray users."""
    if not deltas:
        return
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        for sys_name, (up_b, down_b) in deltas.items():
            if up_b <= 0 and down_b <= 0:
                continue
            conn.execute(
                "UPDATE users SET rx = rx + ?, tx = tx + ? WHERE LOWER(system_name) = ?",
                (max(0, int(up_b)), max(0, int(down_b)), sys_name.lower()),
            )
        # Auto-migrate existing xray.db settings table with dns / dns2 / crypto_key columns
        cols = {r[1] for r in conn.execute("PRAGMA table_info(settings)").fetchall()}
        if "dns" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN dns TEXT NOT NULL DEFAULT '1.1.1.1'")
        if "dns2" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN dns2 TEXT NOT NULL DEFAULT '1.0.0.1'")
        if "crypto_key" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN crypto_key TEXT NOT NULL DEFAULT ''")
        if "sub_smart_balance" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN sub_smart_balance INTEGER NOT NULL DEFAULT 1")
        if "sub_update_hours" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN sub_update_hours INTEGER NOT NULL DEFAULT 4")
        if "watchdog_enabled" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_enabled INTEGER NOT NULL DEFAULT 0")
        if "watchdog_interval_min" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_interval_min INTEGER NOT NULL DEFAULT 20")
        if "watchdog_auto_replace" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_auto_replace INTEGER NOT NULL DEFAULT 0")
        if "watchdog_min_pass" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_min_pass INTEGER NOT NULL DEFAULT 1")
        if "watchdog_max_retries" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_max_retries INTEGER NOT NULL DEFAULT 5")
        if "watchdog_fail_threshold" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_fail_threshold INTEGER NOT NULL DEFAULT 2")
        if "watchdog_auto_maintain" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN watchdog_auto_maintain INTEGER NOT NULL DEFAULT 0")
        if "cloud_admin_identity_id" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN cloud_admin_identity_id INTEGER")
        if "cloud_admin_ssh_keys" not in cols:
            conn.execute("ALTER TABLE settings ADD COLUMN cloud_admin_ssh_keys TEXT NOT NULL DEFAULT ''")
        ncols = {r[1] for r in conn.execute("PRAGMA table_info(nodes)").fetchall()}
        if "cloud_provider_id" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN cloud_provider_id INTEGER")
        if "cloud_server_id" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN cloud_server_id TEXT NOT NULL DEFAULT ''")
        if "cloud_region" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN cloud_region TEXT NOT NULL DEFAULT ''")
        if "cloud_plan" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN cloud_plan TEXT NOT NULL DEFAULT ''")
        if "clean_status" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN clean_status TEXT NOT NULL DEFAULT ''")
        if "clean_detail" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN clean_detail TEXT NOT NULL DEFAULT ''")
        if "clean_checked_at" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN clean_checked_at INTEGER NOT NULL DEFAULT 0")
        if "clean_fail_streak" not in ncols:
            conn.execute("ALTER TABLE nodes ADD COLUMN clean_fail_streak INTEGER NOT NULL DEFAULT 0")
        row = conn.execute("SELECT crypto_key FROM settings WHERE id = 1").fetchone()
        if row is not None and not str(row["crypto_key"] or "").strip():
            conn.execute("UPDATE settings SET crypto_key = ? WHERE id = 1", (secrets.token_hex(32),))
        conn.commit()
    finally:
        conn.close()


def reset_peer_traffic(system_name: str, db_path: Path = DEFAULT_DB_PATH) -> bool:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.execute(
            "UPDATE users SET rx = 0, tx = 0, live_rx = 0, live_tx = 0, pause_reason = '' WHERE LOWER(system_name) = ?",
            (system_name.lower(),),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def delete_peer(system_name: str, db_path: Path = DEFAULT_DB_PATH) -> bool:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.execute("DELETE FROM users WHERE LOWER(system_name) = ?", (system_name.lower(),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def reset_db(db_path: Path = DEFAULT_DB_PATH) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute("DELETE FROM users")
        conn.execute("DELETE FROM inbounds")
        conn.execute("UPDATE settings SET is_installed = 0 WHERE id = 1")
        conn.commit()
    finally:
        conn.close()


def _cli_main(argv: list[str]) -> int:
    init_db()
    if len(argv) < 2:
        print("Usage: python3 -m core.db <get|set-install|ensure-default|render-config|reset>")
        return 1
    cmd = argv[1]
    if cmd == "get":
        st = get_settings()
        key = argv[2] if len(argv) > 2 else ""
        if key:
            print(st.get(key, ""))
        else:
            for k, v in st.items():
                print(f"{k}={v}")
        return 0
    if cmd == "list-ports":
        for inb in list_inbounds():
            if int(inb.get("enabled", 1)):
                print(inb["port"])
        return 0
    if cmd == "set-install":
        pub_ip = argv[2] if len(argv) > 2 else ""
        installed = int(argv[3]) if len(argv) > 3 else 1
        extra = {}
        if len(argv) > 4 and argv[4] != "":
            extra["block_private"] = 1 if argv[4] in {"1", "true", "on"} else 0
        if len(argv) > 5 and argv[5] != "":
            extra["block_bittorrent"] = 1 if argv[5] in {"1", "true", "on"} else 0
        if len(argv) > 6 and argv[6] != "":
            extra["block_ads"] = 1 if argv[6] in {"1", "true", "on"} else 0
        if len(argv) > 7 and argv[7] != "":
            extra["warp_outbound"] = 1 if argv[7] in {"1", "true", "on"} else 0
        dns1 = (argv[8] if len(argv) > 8 else os.environ.get("BF_XRAY_DNS", "")).strip()
        dns2 = (argv[9] if len(argv) > 9 else os.environ.get("BF_XRAY_DNS2", "")).strip()
        if dns1:
            extra["dns"] = dns1
        if dns2 or dns1:
            extra["dns2"] = "" if dns2.lower() in {"none", "system"} else dns2
        update_settings(public_ip=pub_ip, is_installed=installed, **extra)
        return 0
    if cmd == "ensure-default":
        import random
        from .service import generate_mldsa65, generate_vless_encryption, generate_x25519, generate_xhttp_path
        from .sni_catalog import SNI_CATALOG, detect_vps_location

        inbs = list_inbounds()
        if not inbs:
            port_s = argv[2] if len(argv) > 2 and argv[2] else "443"
            transport = argv[3] if len(argv) > 3 and argv[3] else "raw"
            dest_s = argv[4] if len(argv) > 4 and argv[4] else DEFAULT_TARGET
            utls = argv[5] if len(argv) > 5 and argv[5] else "chrome"
            mldsa_on = (argv[6] == "1") if len(argv) > 6 else False
            venc_mode = argv[7] if len(argv) > 7 and argv[7] else "none"
            xhttp_mode = argv[8] if len(argv) > 8 and argv[8] else "auto"
            xhttp_path = argv[9] if len(argv) > 9 and argv[9] else f"/{secrets.token_hex(4)}"
            security = argv[10] if len(argv) > 10 and argv[10] else "reality"

            try:
                count = max(1, min(25, int(os.environ.get("BF_XRAY_COUNT", "1") or "1")))
            except ValueError:
                count = 1
            raw_ports = os.environ.get("BF_XRAY_PORTS", "") or port_s
            parsed_ports = [int(x) for x in re.split(r"[\s,;]+", raw_ports) if x.isdigit() and 1 <= int(x) <= 65535]
            raw_dests = os.environ.get("BF_XRAY_DESTS", "") or dest_s
            parsed_dests = [sanitize_target(x) for x in re.split(r"[\s,;]+", raw_dests) if "." in x]
            if not parsed_dests:
                parsed_dests = [DEFAULT_TARGET]
            remark_base = os.environ.get("BF_XRAY_REMARK", "").strip()

            st_cur = get_settings()
            vps_loc = detect_vps_location(public_ip=str(st_cur.get("public_ip") or ""))
            vps_reg = str(vps_loc.get("region") or "Global")
            fallback_pool = [
                f"{e['host']}:443"
                for e in SNI_CATALOG
                if e["region"] in {vps_reg, "Global"}
            ]

            used_ports: set[int] = set()
            used_hosts = {d.split(":")[0] for d in parsed_dests}
            for idx in range(count):
                if idx < len(parsed_ports) and parsed_ports[idx] not in used_ports:
                    port = parsed_ports[idx]
                else:
                    port = 0
                    for _ in range(200):
                        cand = random.randint(10000, 59999)
                        if cand not in used_ports and not (51820 <= cand <= 51830):
                            port = cand
                            break
                    port = port or (10443 + idx)
                used_ports.add(port)

                if idx < len(parsed_dests):
                    dest = parsed_dests[idx]
                else:
                    dest = next((f for f in fallback_pool if f.split(":")[0] not in used_hosts), DEFAULT_TARGET)
                    used_hosts.add(dest.split(":")[0])

                priv, pub = generate_x25519()
                seed, verify = generate_mldsa65() if mldsa_on else ("", "")
                dec, enc = generate_vless_encryption(venc_mode) if venc_mode != "none" else ("none", "none")
                item_remark = ""
                if remark_base:
                    item_remark = remark_base if count == 1 else f"{remark_base} - {sni_short_name(dest)}"
                create_inbound(
                    {
                        "remark": item_remark,
                        "port": port,
                        "transport": transport,
                        "xhttp_mode": xhttp_mode,
                        "xhttp_path": xhttp_path if idx == 0 else generate_xhttp_path(),
                        "security": security,
                        "dest": dest,
                        "snis": dest.split(":")[0],
                        "utls": utls,
                        "public_key": pub,
                        "private_key": priv,
                        "mldsa65_enabled": 1 if mldsa_on else 0,
                        "mldsa65_seed": seed,
                        "mldsa65_verify": verify,
                        "vless_enc_mode": venc_mode,
                        "vless_decryption": dec,
                        "vless_encryption": enc,
                        "_vps_loc": vps_loc,
                    }
                )
        return 0
    if cmd == "repair-keys":
        from .service import repair_reality_public_keys

        fixed = repair_reality_public_keys()
        print(f"repaired={fixed}")
        return 0
    if cmd == "render-config":
        from .config_gen import build_xray_config
        from .service import repair_reality_public_keys

        repair_reality_public_keys()
        out_path = Path(argv[2]) if len(argv) > 2 else Path("/etc/xray/config.json")
        cfg = build_xray_config(get_settings(), list_inbounds(), [u for u in list_peers() if u["status"] == "active"])
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        return 0
    if cmd == "reset":
        reset_db()
        return 0
    return 1


# ---------------------------------------------------------------------------
# SSH Identities & Multi-Server Remote Nodes
# ---------------------------------------------------------------------------


def get_crypto_key(db_path: Path = DEFAULT_DB_PATH) -> str:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT crypto_key FROM settings WHERE id = 1").fetchone()
        key = str(row["crypto_key"] or "").strip() if row else ""
        if not key:
            key = secrets.token_hex(32)
            conn.execute("UPDATE settings SET crypto_key = ? WHERE id = 1", (key,))
            conn.commit()
        return key
    finally:
        conn.close()


def _encrypt_secret(plain: str, key_hex: str) -> str:
    import base64
    import hashlib
    import hmac

    if not plain:
        return ""
    key = hashlib.sha256(key_hex.encode("utf-8")).digest()
    nonce = secrets.token_bytes(16)
    data = plain.encode("utf-8")
    stream = bytearray()
    counter = 0
    while len(stream) < len(data):
        block = hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        stream.extend(block)
        counter += 1
    ct = bytes(a ^ b for a, b in zip(data, stream[: len(data)]))
    tag = hmac.new(key, b"bf-id-v1" + nonce + ct, hashlib.sha256).digest()
    return "v1:" + base64.urlsafe_b64encode(nonce + tag + ct).decode("ascii")


def _decrypt_secret(token: str, key_hex: str) -> str:
    import base64
    import hashlib
    import hmac

    if not token:
        return ""
    if not token.startswith("v1:"):
        return token
    try:
        raw = base64.urlsafe_b64decode(token[3:].encode("ascii"))
        if len(raw) < 48:
            return ""
        nonce, tag, ct = raw[:16], raw[16:48], raw[48:]
        key = hashlib.sha256(key_hex.encode("utf-8")).digest()
        expected = hmac.new(key, b"bf-id-v1" + nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            return ""
        stream = bytearray()
        counter = 0
        while len(stream) < len(ct):
            block = hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
            stream.extend(block)
            counter += 1
        return bytes(a ^ b for a, b in zip(ct, stream[: len(ct)])).decode("utf-8")
    except Exception:
        return ""


def list_ssh_identities(db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            "SELECT id, label, username, auth_type, created_at FROM ssh_identities ORDER BY label COLLATE NOCASE ASC"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_ssh_identity_secret(identity_id: int, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    init_db(db_path)
    key_hex = get_crypto_key(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM ssh_identities WHERE id = ?", (int(identity_id),)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["secret"] = _decrypt_secret(str(d.get("secret_enc") or ""), key_hex)
        d["passphrase"] = _decrypt_secret(str(d.get("passphrase_enc") or ""), key_hex)
        return d
    finally:
        conn.close()


def create_ssh_identity(
    label: str,
    username: str = "root",
    auth_type: str = "password",
    secret: str = "",
    passphrase: str = "",
    db_path: Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    init_db(db_path)
    lbl = (label or "").strip()[:64]
    if not lbl:
        raise ValueError("Identity label is required.")
    user = (username or "root").strip()[:64] or "root"
    atype = "key" if str(auth_type).strip().lower() == "key" else "password"
    if not (secret or "").strip():
        raise ValueError("Password or SSH private key is required.")
    key_hex = get_crypto_key(db_path)
    sec_enc = _encrypt_secret(secret, key_hex)
    pass_enc = _encrypt_secret(passphrase, key_hex) if passphrase else ""
    conn = get_connection(db_path)
    try:
        cur = conn.execute(
            """
            INSERT INTO ssh_identities (label, username, auth_type, secret_enc, passphrase_enc, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (lbl, user, atype, sec_enc, pass_enc, int(time.time())),
        )
        conn.commit()
        new_id = int(cur.lastrowid)
        row = conn.execute(
            "SELECT id, label, username, auth_type, created_at FROM ssh_identities WHERE id = ?",
            (new_id,),
        ).fetchone()
        assert row is not None
        return dict(row)
    except sqlite3.IntegrityError as exc:
        raise ValueError(f"An identity named '{lbl}' already exists.") from exc
    finally:
        conn.close()


def delete_ssh_identity(identity_id: int, db_path: Path = DEFAULT_DB_PATH) -> bool:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute("UPDATE nodes SET identity_id = NULL WHERE identity_id = ?", (int(identity_id),))
        conn.execute("UPDATE settings SET cloud_admin_identity_id = NULL WHERE cloud_admin_identity_id = ?", (int(identity_id),))
        cur = conn.execute("DELETE FROM ssh_identities WHERE id = ?", (int(identity_id),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def _hydrate_node(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    try:
        cached = json.loads(d.get("inbounds_cache") or "[]")
        if not isinstance(cached, list):
            cached = []
    except Exception:
        cached = []
    d["inbounds"] = cached
    d["inbound_count"] = len(cached)
    return d


def list_nodes(db_path: Path = DEFAULT_DB_PATH, enabled_only: bool = False) -> list[dict[str, Any]]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        q = "SELECT * FROM nodes"
        if enabled_only:
            q += " WHERE enabled = 1"
        q += " ORDER BY id ASC"
        rows = conn.execute(q).fetchall()
        return [_hydrate_node(r) for r in rows]
    finally:
        conn.close()


def get_node(node_id: int, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM nodes WHERE id = ?", (int(node_id),)).fetchone()
        return _hydrate_node(row) if row else None
    finally:
        conn.close()


def next_auto_node_name(
    country_code: str = "",
    city: str = "",
    country: str = "",
    db_path: Path = DEFAULT_DB_PATH,
    extra_used_names: set[str] | None = None,
) -> str:
    """Auto-name remote nodes cleanly with numbered duplicates, e.g. '🇫🇷 Paris 01', '🇫🇷 Paris 02'."""
    from .sni_catalog import country_code_to_flag

    flag = country_code_to_flag(country_code)
    place = (city or "").strip() or (country or "").strip() or "Node"
    base = f"{flag} {place}".strip() if flag else place

    existing = {str(n.get("name") or "").strip().lower() for n in list_nodes(db_path)}
    if extra_used_names:
        existing |= {x.strip().lower() for x in extra_used_names if x}

    for idx in range(1, 100):
        cand = f"{base} {idx:02d}"
        if cand.lower() not in existing:
            return cand
    return f"{base} {secrets.token_hex(2)}"


def create_node(data: dict[str, Any], db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    init_db(db_path)
    host = str(data.get("host") or "").strip()
    if not host:
        raise ValueError("Node IP or hostname is required.")
    try:
        ssh_port = int(data.get("ssh_port") or 22)
        agent_port = int(data.get("agent_port") or 2096)
        if not (1 <= ssh_port <= 65535) or not (1 <= agent_port <= 65535):
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError("Ports must be between 1 and 65535.")

    country_code = str(data.get("country_code") or "").strip().upper()[:4]
    city = str(data.get("city") or "").strip()[:64]
    country = str(data.get("country") or "").strip()[:64]
    region = str(data.get("region") or "Global").strip()[:64] or "Global"
    name = str(data.get("name") or "").strip()[:64]
    if not name:
        name = next_auto_node_name(country_code, city, country, db_path=db_path)
    api_token = str(data.get("api_token") or "").strip() or secrets.token_hex(32)
    enabled = 0 if str(data.get("enabled", "1")).lower() in {"0", "false", "no", "off"} else 1
    ident_id = int(data["identity_id"]) if data.get("identity_id") else None
    inbs_json = json.dumps(data.get("inbounds") or [])

    conn = get_connection(db_path)
    try:
        cur = conn.execute(
            """
            INSERT INTO nodes (
                name, host, ssh_port, agent_port, api_token, enabled,
                country, country_code, city, region, identity_id,
                status, last_error, last_seen, inbounds_cache, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                name,
                host,
                ssh_port,
                agent_port,
                api_token,
                enabled,
                country,
                country_code,
                city,
                region,
                ident_id,
                str(data.get("status") or "online"),
                str(data.get("last_error") or ""),
                int(data.get("last_seen") or time.time()),
                inbs_json,
                int(time.time()),
            ),
        )
        conn.commit()
        new_id = int(cur.lastrowid)
    finally:
        conn.close()
    res = get_node(new_id, db_path)
    assert res is not None
    return res


def update_node(node_id: int, data: dict[str, Any], db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    existing = get_node(node_id, db_path)
    if not existing:
        raise KeyError("Node not found.")
    fields: list[str] = []
    values: list[Any] = []
    simple_cols = (
        "name",
        "host",
        "ssh_port",
        "agent_port",
        "api_token",
        "enabled",
        "country",
        "country_code",
        "city",
        "region",
        "identity_id",
        "status",
        "last_error",
        "last_seen",
        "cloud_provider_id",
        "cloud_server_id",
        "cloud_region",
        "cloud_plan",
        "clean_status",
        "clean_detail",
        "clean_checked_at",
        "clean_fail_streak",
    )
    for col in simple_cols:
        if col in data and data[col] is not None:
            fields.append(f"{col} = ?")
            values.append(data[col])
    if "inbounds" in data and isinstance(data["inbounds"], list):
        fields.append("inbounds_cache = ?")
        values.append(json.dumps(data["inbounds"]))
    if fields:
        values.append(int(node_id))
        conn = get_connection(db_path)
        try:
            conn.execute(f"UPDATE nodes SET {', '.join(fields)} WHERE id = ?", values)
            conn.commit()
        finally:
            conn.close()
    res = get_node(node_id, db_path)
    assert res is not None
    return res


def delete_node(node_id: int, db_path: Path = DEFAULT_DB_PATH) -> bool:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute("UPDATE pool_slots SET node_id = NULL WHERE node_id = ?", (int(node_id),))
        cur = conn.execute("DELETE FROM nodes WHERE id = ?", (int(node_id),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Cloud Providers (Encrypted API Tokens) & Shared Pool User Migration
# ---------------------------------------------------------------------------


def list_cloud_providers(db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            "SELECT id, name, driver, default_region, default_plan, default_image, custom_config, created_at "
            "FROM cloud_providers ORDER BY name COLLATE NOCASE ASC"
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["custom_config"] = json.loads(d.get("custom_config") or "{}")
            except Exception:
                d["custom_config"] = {}
            out.append(d)
        return out
    finally:
        conn.close()


def get_cloud_provider_secret(provider_id: int, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    init_db(db_path)
    key_hex = get_crypto_key(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM cloud_providers WHERE id = ?", (int(provider_id),)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["api_token"] = _decrypt_secret(str(d.get("api_token_enc") or ""), key_hex)
        try:
            d["custom_config"] = json.loads(d.get("custom_config") or "{}")
        except Exception:
            d["custom_config"] = {}
        return d
    finally:
        conn.close()


VALID_CLOUD_DRIVERS = {"hostvds", "hetzner", "digitalocean", "vultr", "linode", "scaleway", "upcloud", "custom"}


def create_cloud_provider(data: dict[str, Any], db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    init_db(db_path)
    name = str(data.get("name") or "").strip()[:64]
    if not name:
        raise ValueError("Provider name is required.")
    driver = str(data.get("driver") or "hetzner").strip().lower()
    if driver not in VALID_CLOUD_DRIVERS:
        raise ValueError("Unsupported cloud provider driver.")
    api_token = str(data.get("api_token") or "").strip()
    if driver not in {"custom"} and not api_token:
        raise ValueError("API token / password is required.")
    key_hex = get_crypto_key(db_path)
    tok_enc = _encrypt_secret(api_token, key_hex) if api_token else ""
    custom_cfg = data.get("custom_config") or {}
    if isinstance(custom_cfg, str):
        try:
            custom_cfg = json.loads(custom_cfg)
        except Exception:
            custom_cfg = {}
    conn = get_connection(db_path)
    try:
        cur = conn.execute(
            """
            INSERT INTO cloud_providers (
                name, driver, api_token_enc, default_region, default_plan, default_image, custom_config, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                name,
                driver,
                tok_enc,
                str(data.get("default_region") or "").strip()[:64],
                str(data.get("default_plan") or "").strip()[:64],
                str(data.get("default_image") or "").strip()[:96],
                json.dumps(custom_cfg),
                int(time.time()),
            ),
        )
        conn.commit()
        new_id = int(cur.lastrowid)
    except sqlite3.IntegrityError as exc:
        raise ValueError(f"A cloud provider named '{name}' already exists.") from exc
    finally:
        conn.close()
    return next(p for p in list_cloud_providers(db_path) if p["id"] == new_id)


def update_cloud_provider(provider_id: int, data: dict[str, Any], db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    init_db(db_path)
    existing = get_cloud_provider_secret(int(provider_id), db_path=db_path)
    if not existing:
        raise KeyError("Cloud provider not found.")
    name = str(data.get("name") if "name" in data else existing["name"]).strip()[:64]
    if not name:
        raise ValueError("Provider name is required.")
    driver = str(data.get("driver") if "driver" in data else existing["driver"]).strip().lower()
    if driver not in VALID_CLOUD_DRIVERS:
        raise ValueError("Unsupported cloud provider driver.")
    key_hex = get_crypto_key(db_path)
    new_tok = str(data.get("api_token") or "").strip()
    tok_enc = _encrypt_secret(new_tok, key_hex) if new_tok else str(existing.get("api_token_enc") or "")
    custom_cfg = data.get("custom_config") if "custom_config" in data else (existing.get("custom_config") or {})
    if isinstance(custom_cfg, str):
        try:
            custom_cfg = json.loads(custom_cfg)
        except Exception:
            custom_cfg = {}
    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            UPDATE cloud_providers
            SET name = ?, driver = ?, api_token_enc = ?, default_region = ?, default_plan = ?, default_image = ?, custom_config = ?
            WHERE id = ?
            """,
            (
                name,
                driver,
                tok_enc,
                str(data.get("default_region") if "default_region" in data else existing.get("default_region") or "").strip()[:64],
                str(data.get("default_plan") if "default_plan" in data else existing.get("default_plan") or "").strip()[:64],
                str(data.get("default_image") if "default_image" in data else existing.get("default_image") or "").strip()[:96],
                json.dumps(custom_cfg or {}),
                int(provider_id),
            ),
        )
        conn.commit()
    except sqlite3.IntegrityError as exc:
        raise ValueError(f"A cloud provider named '{name}' already exists.") from exc
    finally:
        conn.close()
    return next(p for p in list_cloud_providers(db_path) if p["id"] == int(provider_id))


def delete_cloud_provider(provider_id: int, db_path: Path = DEFAULT_DB_PATH) -> bool:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute("UPDATE nodes SET cloud_provider_id = NULL WHERE cloud_provider_id = ?", (int(provider_id),))
        conn.execute("UPDATE pool_slots SET provider_id = NULL WHERE provider_id = ?", (int(provider_id),))
        cur = conn.execute("DELETE FROM cloud_providers WHERE id = ?", (int(provider_id),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Auto-Pool Blueprint Slots (Minimum Nodes with Per-Node Region/Plan/Provider)
# ---------------------------------------------------------------------------


def list_pool_slots(db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            """
            SELECT s.*, n.name AS node_name, n.host AS node_host, n.status AS node_status, n.clean_status AS node_clean_status
            FROM pool_slots s
            LEFT JOIN nodes n ON n.id = s.node_id
            ORDER BY s.slot_order ASC, s.id ASC
            """
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            # Clear stale node_id if node no longer exists
            if d.get("node_id") and not d.get("node_host"):
                d["node_id"] = None
            out.append(d)
        return out
    finally:
        conn.close()


def save_pool_slots(slots: list[dict[str, Any]], db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    """Save the ordered Auto-Pool Blueprint slots while preserving existing linked node_ids."""
    init_db(db_path)
    if len(slots) > 25:
        raise ValueError("Maximum 25 pool slots allowed.")
    conn = get_connection(db_path)
    try:
        existing_rows = conn.execute("SELECT id, node_id FROM pool_slots").fetchall()
        existing_map = {int(r["id"]): r["node_id"] for r in existing_rows}
        keep_ids: list[int] = []
        now = int(time.time())

        for idx, s in enumerate(slots, 1):
            raw_id = s.get("id")
            sid = int(raw_id) if (raw_id is not None and str(raw_id).isdigit() and int(raw_id) in existing_map) else None
            pid_raw = s.get("provider_id")
            pid = int(pid_raw) if (pid_raw is not None and str(pid_raw).isdigit() and int(pid_raw) > 0) else None
            label = str(s.get("label") or "").strip()[:64]
            region = str(s.get("region") or "").strip()[:64]
            plan = str(s.get("plan") or "").strip()[:64]
            image = str(s.get("image") or "").strip()[:96]
            inb_cnt = max(1, min(10, int(s.get("inbound_count") or 1)))
            ports = str(s.get("ports") or "443").strip()[:64] or "443"
            tr = "xhttp" if str(s.get("transport") or "raw").strip().lower() == "xhttp" else "raw"
            sec = "tls" if str(s.get("security") or "reality").strip().lower() == "tls" else "reality"
            verify_ir = 0 if str(s.get("verify_iran", "1")).lower() in {"0", "false", "no", "off"} else 1
            assign_all = 0 if str(s.get("assign_all", "1")).lower() in {"0", "false", "no", "off"} else 1
            enabled = 0 if str(s.get("enabled", "1")).lower() in {"0", "false", "no", "off"} else 1

            if sid is not None:
                conn.execute(
                    """
                    UPDATE pool_slots
                    SET slot_order = ?, label = ?, provider_id = ?, region = ?, plan = ?, image = ?,
                        inbound_count = ?, ports = ?, transport = ?, security = ?,
                        verify_iran = ?, assign_all = ?, enabled = ?
                    WHERE id = ?
                    """,
                    (idx, label, pid, region, plan, image, inb_cnt, ports, tr, sec, verify_ir, assign_all, enabled, sid),
                )
                keep_ids.append(sid)
            else:
                cur = conn.execute(
                    """
                    INSERT INTO pool_slots (
                        slot_order, label, provider_id, region, plan, image,
                        inbound_count, ports, transport, security,
                        verify_iran, assign_all, node_id, enabled, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                    """,
                    (idx, label, pid, region, plan, image, inb_cnt, ports, tr, sec, verify_ir, assign_all, enabled, now),
                )
                keep_ids.append(int(cur.lastrowid))

        if keep_ids:
            qmarks = ",".join("?" for _ in keep_ids)
            conn.execute(f"DELETE FROM pool_slots WHERE id NOT IN ({qmarks})", keep_ids)
        else:
            conn.execute("DELETE FROM pool_slots")
        conn.commit()
    finally:
        conn.close()
    return list_pool_slots(db_path)


def link_pool_slot_node(slot_id: int, node_id: int | None, db_path: Path = DEFAULT_DB_PATH) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute("UPDATE pool_slots SET node_id = ? WHERE id = ?", (int(node_id) if node_id else None, int(slot_id)))
        conn.commit()
    finally:
        conn.close()


def relink_pool_slot_on_replace(old_node_id: int, new_node_id: int, db_path: Path = DEFAULT_DB_PATH) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute("UPDATE pool_slots SET node_id = ? WHERE node_id = ?", (int(new_node_id), int(old_node_id)))
        conn.commit()
    finally:
        conn.close()


def assign_node_inbounds_to_all_users(
    node_id: int,
    inbound_ids: list[int],
    db_path: Path = DEFAULT_DB_PATH,
) -> int:
    """Add a new Shared Pool node's inbound keys to all existing Xray users and sync to the node."""
    init_db(db_path)
    new_keys = [f"node:{int(node_id)}:{int(iid)}" for iid in inbound_ids if int(iid) > 0]
    if not new_keys:
        return 0
    conn = get_connection(db_path)
    updated = 0
    try:
        rows = conn.execute("SELECT id, allowed_inbounds FROM users").fetchall()
        for r in rows:
            parsed = parse_allowed_inbounds(r["allowed_inbounds"])
            if parsed is None:
                continue  # wildcard already includes everything
            merged = list(dict.fromkeys(parsed + new_keys))
            if merged != parsed:
                conn.execute("UPDATE users SET allowed_inbounds = ? WHERE id = ?", (json.dumps(merged), int(r["id"])))
                updated += 1
        conn.commit()
    finally:
        conn.close()
    node = get_node(int(node_id), db_path=db_path)
    if node:
        from .nodes import sync_users_to_node

        sync_users_to_node(node, list_peers(db_path))
    return updated


def migrate_node_inbounds_to_users(
    old_node_id: int,
    new_node_id: int,
    new_inbound_ids: list[int],
    db_path: Path = DEFAULT_DB_PATH,
) -> int:
    """Swap all users' inbound assignments from a replaced/filtered node to the fresh replacement node."""
    init_db(db_path)
    old_prefix = f"node:{int(old_node_id)}:"
    new_keys = [f"node:{int(new_node_id)}:{int(iid)}" for iid in new_inbound_ids if int(iid) > 0]
    conn = get_connection(db_path)
    migrated = 0
    try:
        rows = conn.execute("SELECT id, allowed_inbounds FROM users").fetchall()
        for r in rows:
            parsed = parse_allowed_inbounds(r["allowed_inbounds"])
            if parsed is None:
                continue
            had_old = any(k.startswith(old_prefix) for k in parsed)
            cleaned = [k for k in parsed if not k.startswith(old_prefix)]
            if had_old:
                cleaned = list(dict.fromkeys(cleaned + new_keys))
                conn.execute("UPDATE users SET allowed_inbounds = ? WHERE id = ?", (json.dumps(cleaned), int(r["id"])))
                migrated += 1
        conn.commit()
    finally:
        conn.close()
    new_node = get_node(int(new_node_id), db_path=db_path)
    if new_node:
        from .nodes import sync_users_to_node

        sync_users_to_node(new_node, list_peers(db_path))
    return migrated


if __name__ == "__main__":
    sys.exit(_cli_main(sys.argv))
