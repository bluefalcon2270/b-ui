"""Isolated SQLite database layer for BlueFalcon OpenVPN Server (/opt/b-ui/engines/openvpn/data/openvpn.db)."""

from __future__ import annotations

import os
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

MODULE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = Path(
    os.environ.get("BF_OVPN_DB_PATH", str(MODULE_DIR / "data" / "openvpn.db"))
)
DEFAULT_USERS_DB = Path(
    os.environ.get("BF_OVPN_USERS_DB", "/etc/openvpn/server/auth/users.db")
)

VALID_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")


def next_default_username(db_path: Path = DEFAULT_DB_PATH) -> str:
    """Return the first unused default username: user01, user02, user03, ..."""
    init_db(db_path)
    existing = {c["system_name"].lower() for c in list_clients(db_path)}
    idx = 1
    while f"user{idx:02d}" in existing or f"user{idx}" in existing:
        idx += 1
    return f"user{idx:02d}"


def sanitize_system_name(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", raw.strip())
    cleaned = cleaned.lstrip("._-")[:32]
    if not cleaned or not VALID_NAME_RE.match(cleaned):
        raise ValueError("Client name must start with a letter or digit (1-32 safe characters).")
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


def _ensure_settings_columns(conn: sqlite3.Connection) -> None:
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(settings)").fetchall()}
    migrations = [
        ("cipher", "TEXT NOT NULL DEFAULT 'AES-256-GCM'"),
        ("ipv6", "INTEGER NOT NULL DEFAULT 1"),
        ("client_to_client", "INTEGER NOT NULL DEFAULT 0"),
        ("mssfix", "INTEGER NOT NULL DEFAULT 1240"),
    ]
    for col, ddl in migrations:
        if col not in cols:
            conn.execute(f"ALTER TABLE settings ADD COLUMN {col} {ddl}")


def _ensure_client_columns(conn: sqlite3.Connection) -> None:
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(clients)").fetchall()}
    migrations = [
        ("data_limit_bytes", "INTEGER NOT NULL DEFAULT 0"),
        ("live_rx", "INTEGER NOT NULL DEFAULT 0"),
        ("live_tx", "INTEGER NOT NULL DEFAULT 0"),
        ("pause_reason", "TEXT NOT NULL DEFAULT ''"),
        ("total_days", "INTEGER NOT NULL DEFAULT 0"),
        ("max_devices", "INTEGER NOT NULL DEFAULT 0"),
    ]
    for col, ddl in migrations:
        if col not in cols:
            conn.execute(f"ALTER TABLE clients ADD COLUMN {col} {ddl}")


def init_db(db_path: Path = DEFAULT_DB_PATH) -> None:
    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                protocol TEXT NOT NULL DEFAULT 'udp',
                port INTEGER NOT NULL DEFAULT 1194,
                dns TEXT NOT NULL DEFAULT '1.1.1.1',
                dns2 TEXT NOT NULL DEFAULT '8.8.8.8',
                conn_limit TEXT NOT NULL DEFAULT 'unlimited',
                public_ip TEXT NOT NULL DEFAULT '',
                is_installed INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute("INSERT OR IGNORE INTO settings (id) VALUES (1)")
        _ensure_settings_columns(conn)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS clients (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                system_name TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL,
                password TEXT NOT NULL,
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
        _ensure_client_columns(conn)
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
        "protocol",
        "port",
        "dns",
        "dns2",
        "conn_limit",
        "public_ip",
        "is_installed",
        "cipher",
        "ipv6",
        "client_to_client",
        "mssfix",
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


def list_clients(db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        rows = conn.execute("SELECT * FROM clients ORDER BY id ASC").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_client(system_name: str, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any] | None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM clients WHERE system_name = ?", (system_name,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def add_client(
    display_name: str,
    password: str = "",
    exp_days: int = 0,
    data_limit_gb: float | int = 0,
    db_path: Path = DEFAULT_DB_PATH,
    users_db_path: Path = DEFAULT_USERS_DB,
) -> dict[str, Any]:
    init_db(db_path)
    clean_display = display_name.strip()
    if not clean_display:
        raise ValueError("Username is required.")
    clean_pw = (password or "").strip().replace(":", "").replace("\n", "").replace("\r", "")

    sys_name = sanitize_system_name(clean_display)
    now = int(time.time())
    d_int = max(0, int(exp_days))
    exp_ts = now + (d_int * 86400) if d_int > 0 else 0
    limit_bytes = gb_to_bytes(data_limit_gb)

    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            INSERT INTO clients (system_name, display_name, password, status, exp_ts, rx, tx, data_limit_bytes, live_rx, live_tx, pause_reason, total_days, created_at)
            VALUES (?, ?, ?, 'active', ?, 0, 0, ?, 0, 0, '', ?, ?)
            """,
            (sys_name, clean_display, clean_pw, exp_ts, limit_bytes, d_int, now),
        )
        conn.commit()
    except sqlite3.IntegrityError as exc:
        raise ValueError(f"User '{sys_name}' already exists.") from exc
    finally:
        conn.close()

    sync_auth_users_file(db_path, users_db_path)
    client = get_client(sys_name, db_path)
    assert client is not None
    return client


def set_client_status(
    system_name: str,
    status: str,
    pause_reason: str = "",
    db_path: Path = DEFAULT_DB_PATH,
    users_db_path: Path = DEFAULT_USERS_DB,
) -> str:
    init_db(db_path)
    clean_status = "paused" if status == "paused" else "active"
    reason = pause_reason if clean_status == "paused" else ""
    conn = get_connection(db_path)
    try:
        cur = conn.execute(
            "UPDATE clients SET status = ?, pause_reason = ? WHERE system_name = ?",
            (clean_status, reason, system_name),
        )
        if cur.rowcount == 0:
            raise KeyError(f"User '{system_name}' not found.")
        conn.commit()
    finally:
        conn.close()
    sync_auth_users_file(db_path, users_db_path)
    return clean_status


def toggle_client_status(
    system_name: str,
    db_path: Path = DEFAULT_DB_PATH,
    users_db_path: Path = DEFAULT_USERS_DB,
) -> str:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT status FROM clients WHERE system_name = ?", (system_name,)
        ).fetchone()
        if not row:
            raise KeyError(f"User '{system_name}' not found.")
        new_status = "paused" if row["status"] != "paused" else "active"
        reason = "manual" if new_status == "paused" else ""
        conn.execute(
            "UPDATE clients SET status = ?, pause_reason = ? WHERE system_name = ?",
            (new_status, reason, system_name),
        )
        conn.commit()
    finally:
        conn.close()

    sync_auth_users_file(db_path, users_db_path)
    return new_status


def update_client_limits(
    system_name: str,
    data_limit_gb: float | int | None = None,
    add_data_gb: float | int | None = None,
    exp_days: int | None = None,
    password: str | None = None,
    max_devices: int | None = None,
    db_path: Path = DEFAULT_DB_PATH,
    users_db_path: Path = DEFAULT_USERS_DB,
) -> dict[str, Any]:
    """Update a user's traffic quota, expiry, password, and/or max simultaneous devices."""
    init_db(db_path)
    client = get_client(system_name, db_path)
    if not client:
        raise KeyError(f"User '{system_name}' not found.")
    new_limit = int(client.get("data_limit_bytes") or 0)
    new_exp = int(client.get("exp_ts") or 0)
    new_total_days = int(client.get("total_days") or 0)
    new_pw = str(client.get("password") or "")
    new_max_dev = int(client.get("max_devices") or 0)
    if max_devices is not None:
        new_max_dev = max(0, min(50, int(max_devices)))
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
    if password is not None and password.strip():
        clean_pw = password.strip().replace(":", "").replace("\n", "").replace("\r", "")
        if not clean_pw:
            raise ValueError("Password cannot contain only invalid characters.")
        new_pw = clean_pw

    reason = str(client.get("pause_reason") or "")
    used = int(client.get("rx") or 0) + int(client.get("tx") or 0)
    if reason == "quota" and (new_limit == 0 or used < new_limit):
        reason = ""
    if reason == "expired" and (new_exp == 0 or new_exp > int(time.time())):
        reason = ""

    conn = get_connection(db_path)
    try:
        conn.execute(
            "UPDATE clients SET data_limit_bytes = ?, exp_ts = ?, total_days = ?, password = ?, pause_reason = ?, max_devices = ? WHERE system_name = ?",
            (new_limit, new_exp, new_total_days, new_pw, reason, new_max_dev, system_name),
        )
        conn.commit()
    finally:
        conn.close()
    sync_auth_users_file(db_path, users_db_path)
    updated = get_client(system_name, db_path)
    assert updated is not None
    return updated


def reset_client_traffic(
    system_name: str,
    cur_live_rx: int = 0,
    cur_live_tx: int = 0,
    db_path: Path = DEFAULT_DB_PATH,
) -> bool:
    """Zero a user's accumulated traffic while snapshotting current live counters so active sessions aren't broken."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT pause_reason FROM clients WHERE system_name = ?", (system_name,)
        ).fetchone()
        if not row:
            return False
        new_reason = "" if row["pause_reason"] == "quota" else row["pause_reason"]
        conn.execute(
            "UPDATE clients SET rx = 0, tx = 0, live_rx = ?, live_tx = ?, pause_reason = ? WHERE system_name = ?",
            (max(0, int(cur_live_rx)), max(0, int(cur_live_tx)), new_reason, system_name),
        )
        conn.commit()
        return True
    finally:
        conn.close()


def checkpoint_client_traffic(
    system_name: str,
    cur_live_rx: int | None,
    cur_live_tx: int | None,
    db_path: Path = DEFAULT_DB_PATH,
) -> tuple[int, int]:
    """Fold uncheckpointed live session delta into rx/tx and return (new_rx, new_tx)."""
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT rx, tx, live_rx, live_tx FROM clients WHERE system_name = ?",
            (system_name,),
        ).fetchone()
        if not row:
            return 0, 0
        rx, tx = int(row["rx"] or 0), int(row["tx"] or 0)
        last_rx, last_tx = int(row["live_rx"] or 0), int(row["live_tx"] or 0)
        if cur_live_rx is None or cur_live_tx is None:
            if last_rx != 0 or last_tx != 0:
                conn.execute(
                    "UPDATE clients SET live_rx = 0, live_tx = 0 WHERE system_name = ?",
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
                "UPDATE clients SET rx = ?, tx = ?, live_rx = ?, live_tx = ? WHERE system_name = ?",
                (new_rx, new_tx, c_rx, c_tx, system_name),
            )
            conn.commit()
        return new_rx, new_tx
    finally:
        conn.close()


def delete_client(
    system_name: str,
    db_path: Path = DEFAULT_DB_PATH,
    users_db_path: Path = DEFAULT_USERS_DB,
) -> bool:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        cur = conn.execute(
            "DELETE FROM clients WHERE system_name = ?", (system_name,)
        )
        conn.commit()
        deleted = cur.rowcount > 0
    finally:
        conn.close()

    if deleted:
        sync_auth_users_file(db_path, users_db_path)
    return deleted


def add_client_traffic(
    system_name: str, rx_bytes: int, tx_bytes: int, db_path: Path = DEFAULT_DB_PATH
) -> None:
    """Fold final disconnect session bytes without double-counting already-checkpointed live bytes."""
    init_db(db_path)
    rx_b = max(0, int(rx_bytes))
    tx_b = max(0, int(tx_bytes))
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT live_rx, live_tx FROM clients WHERE system_name = ?",
            (system_name,),
        ).fetchone()
        if not row:
            return
        last_rx, last_tx = int(row["live_rx"] or 0), int(row["live_tx"] or 0)
        d_rx = (rx_b - last_rx) if (last_rx > 0 and rx_b >= last_rx) else (0 if last_rx > 0 else rx_b)
        d_tx = (tx_b - last_tx) if (last_tx > 0 and tx_b >= last_tx) else (0 if last_tx > 0 else tx_b)
        conn.execute(
            "UPDATE clients SET rx = rx + ?, tx = tx + ?, live_rx = 0, live_tx = 0 WHERE system_name = ?",
            (d_rx, d_tx, system_name),
        )
        conn.commit()
    finally:
        conn.close()


def rename_client(
    old_system_name: str,
    new_system_name: str,
    db_path: Path = DEFAULT_DB_PATH,
    users_db_path: Path = DEFAULT_USERS_DB,
) -> dict[str, Any] | None:
    """Rename an OpenVPN client cleanly and sync users.db."""
    init_db(db_path)
    clean = (new_system_name or "").strip()
    if not clean:
        return None
    conn = get_connection(db_path)
    try:
        cur_row = conn.execute(
            "SELECT * FROM clients WHERE system_name = ?",
            (old_system_name,),
        ).fetchone()
        if not cur_row:
            return None
        if clean.lower() != old_system_name.lower():
            dup = conn.execute(
                "SELECT id FROM clients WHERE LOWER(system_name) = ? AND id != ?",
                (clean.lower(), cur_row["id"]),
            ).fetchone()
            if dup:
                return None
        conn.execute(
            "UPDATE clients SET system_name = ?, display_name = ? WHERE id = ?",
            (clean, clean, cur_row["id"]),
        )
        conn.commit()
    finally:
        conn.close()
    sync_auth_users_file(db_path, users_db_path)
    return get_client(clean, db_path=db_path)


def reset_all_clients(
    db_path: Path = DEFAULT_DB_PATH,
    users_db_path: Path = DEFAULT_USERS_DB,
) -> None:
    init_db(db_path)
    conn = get_connection(db_path)
    try:
        conn.execute("DELETE FROM clients")
        conn.execute("UPDATE settings SET is_installed = 0 WHERE id = 1")
        conn.commit()
    finally:
        conn.close()
    sync_auth_users_file(db_path, users_db_path)


def sync_auth_users_file(
    db_path: Path = DEFAULT_DB_PATH,
    users_db_path: Path = DEFAULT_USERS_DB,
) -> None:
    """Write `/etc/openvpn/server/auth/users.db` cleanly from SQLite state."""
    try:
        users_db_path.parent.mkdir(parents=True, exist_ok=True)
        clients = list_clients(db_path)
        lines = [
            f"{c['system_name']}:{c['password']}:{c['exp_ts']}:{c['status']}:{int(c.get('max_devices') or 0)}\n"
            for c in clients
        ]
        users_db_path.write_text("".join(lines), encoding="utf-8")
        try:
            os.chmod(users_db_path, 0o644)
        except OSError:
            pass
    except OSError:
        # Non-root or test environments without /etc/openvpn
        pass


def _cli_main(argv: list[str]) -> int:
    init_db()
    if len(argv) < 2:
        print("Usage: python3 -m core.db <get|set-install|add-traffic|sync-auth|reset>")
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
        # set-install <protocol> <port> <dns> <dns2> <conn_limit> <public_ip> <is_installed> [cipher] [ipv6] [c2c] [mssfix]
        extra: dict[str, Any] = {}
        if len(argv) > 9 and argv[9]:
            extra["cipher"] = argv[9]
        if len(argv) > 10 and argv[10] != "":
            extra["ipv6"] = 1 if str(argv[10]).lower() in {"1", "on", "true", "yes"} else 0
        if len(argv) > 11 and argv[11] != "":
            extra["client_to_client"] = 1 if str(argv[11]).lower() in {"1", "on", "true", "yes"} else 0
        if len(argv) > 12 and argv[12]:
            try:
                extra["mssfix"] = max(1200, min(1450, int(argv[12])))
            except ValueError:
                pass
        update_settings(
            protocol=argv[2],
            port=int(argv[3]),
            dns=argv[4],
            dns2=argv[5],
            conn_limit=argv[6],
            public_ip=argv[7],
            is_installed=int(argv[8]),
            **extra,
        )
        return 0
    if cmd == "add-traffic":
        if len(argv) >= 5:
            add_client_traffic(argv[2], int(argv[3]), int(argv[4]))
        return 0
    if cmd == "sync-auth":
        sync_auth_users_file()
        return 0
    if cmd == "next-user":
        print(next_default_username())
        return 0
    if cmd == "count":
        print(len(list_clients()))
        return 0
    if cmd == "list-rebuild":
        for c in list_clients():
            print(f"{c['system_name']}\t{c['password']}")
        return 0
    if cmd == "reset":
        reset_all_clients()
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(_cli_main(sys.argv))
