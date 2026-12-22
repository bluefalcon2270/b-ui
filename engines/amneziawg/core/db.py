"""Isolated SQLite database layer for BlueFalcon AmneziaWG Server (/opt/b-ui/engines/amneziawg/data/amneziawg.db)."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

from .stealth import (
    DEFAULT_I1_MODE,
    DEFAULT_I1_SNI,
    DEFAULT_STEALTH_MODE,
    build_i1_value,
    client_keepalive_value,
    generate_stealth_params,
    normalize_i1_mode,
    normalize_stealth_mode,
    render_interface_stealth_lines,
    sanitize_sni,
)

MODULE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = Path(
    os.environ.get("BF_AWG_DB_PATH", str(MODULE_DIR / "data" / "amneziawg.db"))
)

VALID_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")


def next_default_username(db_path: Path = DEFAULT_DB_PATH) -> str:
    """Return the first unused default username: user01, user02, user03, ..."""
    init_db(db_path)
    existing = {p["system_name"].lower() for p in list_peers(db_path)}
    idx = 1
    while f"user{idx:02d}" in existing or f"user{idx}" in existing:
        idx += 1
    return f"user{idx:02d}"


def sanitize_peer_name(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", raw.strip())
    cleaned = cleaned.lstrip("._-")[:32]
    if not cleaned or not VALID_NAME_RE.match(cleaned):
        raise ValueError("Peer name must start with a letter or digit (1-32 safe characters).")
    return cleaned


def get_connection(db_path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


BYTES_PER_GIB = 1024 ** 3


def gb_to_bytes(gb: float | int | str | None) -> int:
    try:
        val = float(gb if gb not in (None, "") else 0)
    except (TypeError, ValueError):
        return 0
    if val <= 0:
        return 0
    return int(round(val * BYTES_PER_GIB))


def _ensure_peer_columns(conn: sqlite3.Connection) -> None:
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(peers)").fetchall()}
    migrations = [
        ("data_limit_bytes", "INTEGER NOT NULL DEFAULT 0"),
        ("live_rx", "INTEGER NOT NULL DEFAULT 0"),
        ("live_tx", "INTEGER NOT NULL DEFAULT 0"),
        ("pause_reason", "TEXT NOT NULL DEFAULT ''"),
        ("total_days", "INTEGER NOT NULL DEFAULT 0"),
    ]
    for col, ddl in migrations:
        if col not in cols:
            conn.execute(f"ALTER TABLE peers ADD COLUMN {col} {ddl}")


def init_db(db_path: Path = DEFAULT_DB_PATH) -> None:
    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                port INTEGER NOT NULL DEFAULT 51821,
                dns TEXT NOT NULL DEFAULT '1.1.1.1',
                dns2 TEXT NOT NULL DEFAULT '1.0.0.1',
                public_ip TEXT NOT NULL DEFAULT '',
                is_installed INTEGER NOT NULL DEFAULT 0,
                stealth_mode TEXT NOT NULL DEFAULT 'awg31',
                jc INTEGER NOT NULL DEFAULT 5,
                jmin INTEGER NOT NULL DEFAULT 48,
                jmax INTEGER NOT NULL DEFAULT 900,
                s1 INTEGER NOT NULL DEFAULT 24,
                s2 INTEGER NOT NULL DEFAULT 24,
                s3 INTEGER NOT NULL DEFAULT 24,
                s4 INTEGER NOT NULL DEFAULT 24,
                h1 TEXT NOT NULL DEFAULT '',
                h2 TEXT NOT NULL DEFAULT '',
                h3 TEXT NOT NULL DEFAULT '',
                h4 TEXT NOT NULL DEFAULT '',
                header_protection_key TEXT NOT NULL DEFAULT '',
                random_trailers TEXT NOT NULL DEFAULT 'on',
                disable_cookies TEXT NOT NULL DEFAULT 'on',
                i1_mode TEXT NOT NULL DEFAULT 'off',
                i1_sni TEXT NOT NULL DEFAULT 'www.microsoft.com',
                i1_value TEXT NOT NULL DEFAULT ''
            )
            """
        )
        conn.execute("INSERT OR IGNORE INTO settings (id) VALUES (1)")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS peers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                system_name TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL,
                pub_key TEXT NOT NULL DEFAULT '',
                ip_v4 TEXT UNIQUE NOT NULL,
                ip_v6 TEXT UNIQUE NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                exp_ts INTEGER NOT NULL DEFAULT 0,
                rx INTEGER NOT NULL DEFAULT 0,
                tx INTEGER NOT NULL DEFAULT 0,
                data_limit_bytes INTEGER NOT NULL DEFAULT 0,
                live_rx INTEGER NOT NULL DEFAULT 0,
                live_tx INTEGER NOT NULL DEFAULT 0,
                pause_reason TEXT NOT NULL DEFAULT '',
                total_days INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        _ensure_peer_columns(conn)
        _repair_truncated_pub_keys(conn, db_path)
        # Seed real randomized stealth params if row has blank H1
        row = conn.execute("SELECT h1, stealth_mode FROM settings WHERE id = 1").fetchone()
        if row and not str(row["h1"] or "").strip():
            params = generate_stealth_params(str(row["stealth_mode"] or DEFAULT_STEALTH_MODE))
            cols = ", ".join(f"{k} = ?" for k in params)
            conn.execute(f"UPDATE settings SET {cols} WHERE id = 1", list(params.values()))
        conn.commit()
    finally:
        conn.close()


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
        "port", "dns", "dns2", "public_ip", "is_installed",
        "stealth_mode", "jc", "jmin", "jmax", "s1", "s2", "s3", "s4",
        "h1", "h2", "h3", "h4", "header_protection_key",
        "random_trailers", "disable_cookies",
        "i1_mode", "i1_sni", "i1_value",
    }
    updates = {k: v for k, v in kwargs.items() if k in allowed}
    if not updates:
        return get_settings(db_path)

    cols = ", ".join(f"{k} = ?" for k in updates)
    vals = list(updates.values())
    conn = get_connection(db_path)
    try:
        conn.execute(f"UPDATE settings SET {cols} WHERE id = 1", vals)
        conn.commit()
    finally:
        conn.close()
    return get_settings(db_path)


def regenerate_stealth_in_db(
    mode: str = DEFAULT_STEALTH_MODE,
    i1_mode: str | None = None,
    i1_sni: str | None = None,
    db_path: Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    """Generate fresh randomized stealth parameters for `mode` and persist to DB."""
    cur = get_settings(db_path)
    params = generate_stealth_params(mode)
    im = normalize_i1_mode(i1_mode if i1_mode is not None else cur.get("i1_mode", DEFAULT_I1_MODE))
    isni = sanitize_sni(i1_sni if i1_sni is not None else cur.get("i1_sni", DEFAULT_I1_SNI))
    params["i1_mode"] = im
    params["i1_sni"] = isni
    params["i1_value"] = build_i1_value(im, isni)
    return update_settings(db_path, **params)


def update_i1_in_db(
    i1_mode: str,
    i1_sni: str = DEFAULT_I1_SNI,
    db_path: Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    im = normalize_i1_mode(i1_mode)
    isni = sanitize_sni(i1_sni)
    return update_settings(
        db_path,
        i1_mode=im,
        i1_sni=isni,
        i1_value=build_i1_value(im, isni),
    )


def list_peers(db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute("SELECT * FROM peers ORDER BY id ASC").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_peer(system_name: str, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM peers WHERE system_name = ?", (system_name,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def allocate_next_ips(db_path: Path = DEFAULT_DB_PATH) -> tuple[str, str]:
    """Allocate the next unused dual-stack peer IP pair (10.99.0.2..254 & fd99:bf:99::2..254)."""
    init_db(db_path)
    used_v4 = {p["ip_v4"] for p in list_peers(db_path)}
    for octet in range(2, 255):
        cand_v4 = f"10.99.0.{octet}"
        if cand_v4 not in used_v4:
            return cand_v4, f"fd99:bf:99::{octet}"
    raise RuntimeError("No available IP addresses left in 10.99.0.0/24 subnet.")


def add_peer(
    display_name: str,
    pub_key: str = "",
    exp_days: int = 0,
    data_limit_gb: float | int = 0,
    ip_v4: str | None = None,
    ip_v6: str | None = None,
    db_path: Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    init_db(db_path)
    clean_display = display_name.strip()
    if not clean_display:
        raise ValueError("Username is required.")
    sys_name = sanitize_peer_name(clean_display)

    if not ip_v4 or not ip_v6:
        ip_v4, ip_v6 = allocate_next_ips(db_path)

    now = int(time.time())
    d_int = max(0, int(exp_days))
    exp_ts = now + (d_int * 86400) if d_int > 0 else 0
    limit_bytes = gb_to_bytes(data_limit_gb)

    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            INSERT INTO peers (system_name, display_name, pub_key, ip_v4, ip_v6, status, exp_ts, rx, tx, data_limit_bytes, live_rx, live_tx, pause_reason, total_days, created_at)
            VALUES (?, ?, ?, ?, ?, 'active', ?, 0, 0, ?, 0, 0, '', ?, ?)
            """,
            (sys_name, clean_display, pub_key.strip(), ip_v4, ip_v6, exp_ts, limit_bytes, d_int, now),
        )
        conn.commit()
    except sqlite3.IntegrityError as exc:
        raise ValueError(f"User '{sys_name}' already exists.") from exc
    finally:
        conn.close()

    peer = get_peer(sys_name, db_path)
    assert peer is not None
    return peer


_TRUNCATED_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}$")


def normalize_pub_key(pub_key: str) -> str:
    clean = (pub_key or "").strip()
    if _TRUNCATED_KEY_RE.match(clean):
        return clean + "="
    return clean


def _repair_truncated_pub_keys(conn: sqlite3.Connection, db_path: Path) -> None:
    """Auto-heal peers whose 44-char base64 pub_key lost its trailing '=' from legacy awk -F= parsing."""
    keys_dir = db_path.resolve().parent.parent / "keys"
    rows = conn.execute("SELECT system_name, pub_key FROM peers").fetchall()
    for row in rows:
        name = str(row["system_name"] or "")
        pub = str(row["pub_key"] or "").strip()
        fixed = ""
        if not pub or _TRUNCATED_KEY_RE.match(pub):
            key_file = keys_dir / f"{name}_public.key"
            if key_file.is_file():
                try:
                    disk_key = key_file.read_text(encoding="utf-8", errors="ignore").strip()
                    if disk_key:
                        fixed = normalize_pub_key(disk_key)
                except OSError:
                    pass
            if not fixed and _TRUNCATED_KEY_RE.match(pub):
                fixed = pub + "="
        if fixed and fixed != pub:
            conn.execute(
                "UPDATE peers SET pub_key = ? WHERE system_name = ?",
                (fixed, name),
            )


def set_peer_pub_key(
    system_name: str, pub_key: str, db_path: Path = DEFAULT_DB_PATH
) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute(
            "UPDATE peers SET pub_key = ? WHERE system_name = ?",
            (normalize_pub_key(pub_key), system_name),
        )
        conn.commit()
    finally:
        conn.close()


def set_peer_status(
    system_name: str, status: str, pause_reason: str = "", db_path: Path = DEFAULT_DB_PATH
) -> str:
    init_db(db_path)
    clean_status = "paused" if status == "paused" else "active"
    reason = pause_reason if clean_status == "paused" else ""
    conn = get_connection(db_path)
    try:
        cur = conn.execute(
            "UPDATE peers SET status = ?, pause_reason = ? WHERE system_name = ?",
            (clean_status, reason, system_name),
        )
        if cur.rowcount == 0:
            raise KeyError(f"User '{system_name}' not found.")
        conn.commit()
        return clean_status
    finally:
        conn.close()


def toggle_peer_status(system_name: str, db_path: Path = DEFAULT_DB_PATH) -> str:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT status FROM peers WHERE system_name = ?", (system_name,)
        ).fetchone()
        if not row:
            raise KeyError(f"User '{system_name}' not found.")
        new_status = "paused" if row["status"] != "paused" else "active"
        reason = "manual" if new_status == "paused" else ""
        conn.execute(
            "UPDATE peers SET status = ?, pause_reason = ? WHERE system_name = ?",
            (new_status, reason, system_name),
        )
        conn.commit()
        return new_status
    finally:
        conn.close()


def update_peer_limits(
    system_name: str,
    data_limit_gb: float | int | None = None,
    add_data_gb: float | int | None = None,
    exp_days: int | None = None,
    db_path: Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    init_db(db_path)
    peer = get_peer(system_name, db_path)
    if not peer:
        raise KeyError(f"User '{system_name}' not found.")
    new_limit = int(peer.get("data_limit_bytes") or 0)
    new_exp = int(peer.get("exp_ts") or 0)
    new_total_days = int(peer.get("total_days") or 0)
    if data_limit_gb is not None:
        new_limit = gb_to_bytes(data_limit_gb)
    if add_data_gb is not None:
        delta_b = gb_to_bytes(add_data_gb)
        if delta_b > 0:
            new_limit = new_limit + delta_b
    if exp_days is not None:
        d = max(0, int(exp_days))
        new_exp = (int(time.time()) + d * 86400) if d > 0 else 0
        new_total_days = d

    reason = str(peer.get("pause_reason") or "")
    used = int(peer.get("rx") or 0) + int(peer.get("tx") or 0)
    if reason == "quota" and (new_limit == 0 or used < new_limit):
        reason = ""
    if reason == "expired" and (new_exp == 0 or new_exp > int(time.time())):
        reason = ""

    conn = get_connection(db_path)
    try:
        conn.execute(
            "UPDATE peers SET data_limit_bytes = ?, exp_ts = ?, total_days = ?, pause_reason = ? WHERE system_name = ?",
            (new_limit, new_exp, new_total_days, reason, system_name),
        )
        conn.commit()
    finally:
        conn.close()
    updated = get_peer(system_name, db_path)
    assert updated is not None
    return updated


def reset_peer_traffic(
    system_name: str,
    cur_live_rx: int = 0,
    cur_live_tx: int = 0,
    db_path: Path = DEFAULT_DB_PATH,
) -> bool:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT pause_reason FROM peers WHERE system_name = ?", (system_name,)
        ).fetchone()
        if not row:
            return False
        new_reason = "" if row["pause_reason"] == "quota" else row["pause_reason"]
        conn.execute(
            "UPDATE peers SET rx = 0, tx = 0, live_rx = ?, live_tx = ?, pause_reason = ? WHERE system_name = ?",
            (max(0, int(cur_live_rx)), max(0, int(cur_live_tx)), new_reason, system_name),
        )
        conn.commit()
        return True
    finally:
        conn.close()


def checkpoint_peer_traffic(
    system_name: str,
    cur_live_rx: int | None,
    cur_live_tx: int | None,
    db_path: Path = DEFAULT_DB_PATH,
) -> tuple[int, int]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT rx, tx, live_rx, live_tx FROM peers WHERE system_name = ?",
            (system_name,),
        ).fetchone()
        if not row:
            return 0, 0
        rx, tx = int(row["rx"] or 0), int(row["tx"] or 0)
        last_rx, last_tx = int(row["live_rx"] or 0), int(row["live_tx"] or 0)
        if cur_live_rx is None or cur_live_tx is None:
            if last_rx != 0 or last_tx != 0:
                conn.execute(
                    "UPDATE peers SET live_rx = 0, live_tx = 0 WHERE system_name = ?",
                    (system_name,),
                )
                conn.commit()
            return rx, tx
        c_rx, c_tx = max(0, int(cur_live_rx)), max(0, int(cur_live_tx))
        d_rx = (c_rx - last_rx) if c_rx >= last_rx else c_rx
        d_tx = (c_tx - last_tx) if c_tx >= last_tx else c_tx
        new_rx, new_tx = rx + d_rx, tx + d_tx
        if d_rx > 0 or d_tx > 0 or c_rx != last_rx or c_tx != last_tx:
            conn.execute(
                "UPDATE peers SET rx = ?, tx = ?, live_rx = ?, live_tx = ? WHERE system_name = ?",
                (new_rx, new_tx, c_rx, c_tx, system_name),
            )
            conn.commit()
        return new_rx, new_tx
    finally:
        conn.close()


def delete_peer(system_name: str, db_path: Path = DEFAULT_DB_PATH) -> bool:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.execute("DELETE FROM peers WHERE system_name = ?", (system_name,))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def reset_all_peers(db_path: Path = DEFAULT_DB_PATH) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute("DELETE FROM peers")
        conn.execute("UPDATE settings SET is_installed = 0 WHERE id = 1")
        conn.commit()
    finally:
        conn.close()


def _cli_main(argv: list[str]) -> int:
    init_db()
    if len(argv) < 2:
        print("Usage: python3 -m core.db <get|set-install|regen-stealth|set-i1|stealth-lines|keepalive|next-user|count|list-rebuild|reset>")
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
    if cmd == "set-install":
        # set-install <port> <dns1> <dns2> <public_ip> <is_installed> [stealth_mode] [i1_mode] [i1_sni] [regen_stealth]
        cur = get_settings()
        port = int(argv[2])
        dns1 = argv[3]
        dns2 = argv[4]
        pub_ip = argv[5]
        installed = int(argv[6])
        s_mode = normalize_stealth_mode(argv[7] if len(argv) > 7 and argv[7] else cur.get("stealth_mode"))
        i1_m = normalize_i1_mode(argv[8] if len(argv) > 8 and argv[8] else cur.get("i1_mode"))
        i1_s = sanitize_sni(argv[9] if len(argv) > 9 and argv[9] else cur.get("i1_sni"))
        force_regen = (len(argv) > 10 and argv[10] == "1")
        mode_changed = (s_mode != cur.get("stealth_mode"))

        custom_json = os.environ.get("BF_AWG_STEALTH_JSON", "").strip()
        custom_applied = False
        if custom_json:
            try:
                from .stealth import validate_stealth_params
                raw_custom = json.loads(custom_json)
                if isinstance(raw_custom, dict):
                    cleaned_custom, err_custom = validate_stealth_params(raw_custom, s_mode)
                    if not err_custom and cleaned_custom:
                        update_settings(**cleaned_custom)
                        update_i1_in_db(i1_m, i1_s)
                        custom_applied = True
            except Exception:
                custom_applied = False

        if not custom_applied:
            if force_regen or mode_changed or not str(cur.get("h1") or "").strip():
                regenerate_stealth_in_db(s_mode, i1_m, i1_s)
            else:
                update_i1_in_db(i1_m, i1_s)

        update_settings(
            port=port,
            dns=dns1,
            dns2=dns2,
            public_ip=pub_ip,
            is_installed=installed,
        )
        return 0
    if cmd == "regen-stealth":
        mode = argv[2] if len(argv) > 2 else get_settings().get("stealth_mode", DEFAULT_STEALTH_MODE)
        st = regenerate_stealth_in_db(mode)
        print(json.dumps(st))
        return 0
    if cmd == "set-i1":
        i1_m = argv[2] if len(argv) > 2 else "off"
        i1_s = argv[3] if len(argv) > 3 else DEFAULT_I1_SNI
        update_i1_in_db(i1_m, i1_s)
        return 0
    if cmd == "stealth-lines":
        is_client = (len(argv) > 2 and argv[2] == "client")
        st = get_settings()
        for ln in render_interface_stealth_lines(st, is_client=is_client):
            print(ln)
        return 0
    if cmd == "keepalive":
        print(client_keepalive_value(get_settings()))
        return 0
    if cmd == "next-user":
        print(next_default_username())
        return 0
    if cmd == "count":
        print(len(list_peers()))
        return 0
    if cmd == "list-rebuild":
        for p in list_peers():
            print(f"{p['system_name']}\t{p['ip_v4']}\t{p['ip_v6']}\t{p['status']}")
        return 0
    if cmd == "reset":
        reset_all_peers()
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(_cli_main(sys.argv))
