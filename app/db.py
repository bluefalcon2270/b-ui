"""Isolated SQLite database layer for BlueFalcon UI (auth & settings only)."""

from __future__ import annotations

import secrets
import socket
import sqlite3
from pathlib import Path
from typing import Any

from werkzeug.security import check_password_hash, generate_password_hash


def get_connection(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(
    db_path: Path,
    default_port: int = 2020,
    default_panel_urls: bool = True,
) -> str:
    """Initialize tables if missing and return the persistent Flask secret key."""
    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS metrics_history (
                tier INTEGER NOT NULL,
                ts INTEGER NOT NULL,
                cpu REAL NOT NULL,
                cpu_cores_json TEXT NOT NULL,
                ram REAL NOT NULL,
                ram_used INTEGER NOT NULL,
                swap REAL NOT NULL,
                swap_used INTEGER NOT NULL,
                disk REAL NOT NULL,
                disk_used INTEGER NOT NULL,
                net_json TEXT NOT NULL,
                PRIMARY KEY (tier, ts)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS login_attempts (
                ip TEXT PRIMARY KEY,
                count INTEGER NOT NULL DEFAULT 0,
                first_ts INTEGER NOT NULL DEFAULT 0,
                locked_until INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                event TEXT NOT NULL,
                actor TEXT NOT NULL DEFAULT '',
                ip TEXT NOT NULL DEFAULT '',
                summary TEXT NOT NULL,
                level TEXT NOT NULL DEFAULT 'info'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS unified_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL DEFAULT '',
                vpn_password TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'active',
                pause_reason TEXT NOT NULL DEFAULT '',
                data_limit_bytes INTEGER NOT NULL DEFAULT 0,
                archived_bytes INTEGER NOT NULL DEFAULT 0,
                expires_at INTEGER NOT NULL DEFAULT 0,
                total_days INTEGER NOT NULL DEFAULT 0,
                max_devices INTEGER NOT NULL DEFAULT 0,
                device_pause_until INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        u_cols = {r["name"] for r in conn.execute("PRAGMA table_info(unified_users)").fetchall()}
        if "max_devices" not in u_cols:
            conn.execute("ALTER TABLE unified_users ADD COLUMN max_devices INTEGER NOT NULL DEFAULT 0")
        if "device_pause_until" not in u_cols:
            conn.execute("ALTER TABLE unified_users ADD COLUMN device_pause_until INTEGER NOT NULL DEFAULT 0")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS unified_user_protocols (
                user_id INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                system_name TEXT NOT NULL,
                PRIMARY KEY (user_id, protocol),
                FOREIGN KEY (user_id) REFERENCES unified_users(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS unified_user_server_protocols (
                user_id INTEGER NOT NULL,
                server_id INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                system_name TEXT NOT NULL,
                PRIMARY KEY (user_id, server_id, protocol),
                FOREIGN KEY (user_id) REFERENCES unified_users(id) ON DELETE CASCADE,
                FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ssh_identities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                label TEXT UNIQUE NOT NULL,
                username TEXT NOT NULL DEFAULT 'root',
                auth_type TEXT NOT NULL DEFAULT 'password',
                secret_enc TEXT NOT NULL DEFAULT '',
                passphrase_enc TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS servers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                host TEXT NOT NULL,
                ssh_port INTEGER NOT NULL DEFAULT 22,
                panel_port INTEGER NOT NULL DEFAULT 2020,
                cluster_token TEXT NOT NULL DEFAULT '',
                server_type TEXT NOT NULL DEFAULT 'subserver',
                enabled INTEGER NOT NULL DEFAULT 1,
                country TEXT NOT NULL DEFAULT '',
                country_code TEXT NOT NULL DEFAULT '',
                city TEXT NOT NULL DEFAULT '',
                region TEXT NOT NULL DEFAULT 'Global',
                identity_id INTEGER,
                status TEXT NOT NULL DEFAULT 'online',
                version TEXT NOT NULL DEFAULT '',
                installed_tools_json TEXT NOT NULL DEFAULT '[]',
                last_error TEXT NOT NULL DEFAULT '',
                last_seen INTEGER NOT NULL DEFAULT 0,
                xray_node_id INTEGER,
                filter_status TEXT NOT NULL DEFAULT 'unknown',
                filter_detail TEXT NOT NULL DEFAULT '',
                filter_last_checked INTEGER NOT NULL DEFAULT 0,
                ipv6 TEXT NOT NULL DEFAULT '',
                panel_username TEXT NOT NULL DEFAULT '',
                panel_password_enc TEXT NOT NULL DEFAULT '',
                panel_secret_path TEXT NOT NULL DEFAULT 'admin',
                created_at INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        # Safe schema migration for existing panel.db installs
        srv_cols = {r["name"] for r in conn.execute("PRAGMA table_info(servers)").fetchall()}
        for col, ddl in (
            ("ipv6", "TEXT NOT NULL DEFAULT ''"),
            ("panel_username", "TEXT NOT NULL DEFAULT ''"),
            ("panel_password_enc", "TEXT NOT NULL DEFAULT ''"),
            ("panel_secret_path", "TEXT NOT NULL DEFAULT 'admin'"),
        ):
            if col not in srv_cols:
                conn.execute(f"ALTER TABLE servers ADD COLUMN {col} {ddl}")
        defaults = {
            "server_name": socket.gethostname() or "BlueFalcon VPS",
            "panel_port": str(default_port),
            "secret_key": secrets.token_hex(32),
            "ui_theme": "apple_glass",
            "ui_color_mode": "dark",
            "panel_secret_path": "admin" if default_panel_urls else "",
            "portal_enabled": "1" if default_panel_urls else "0",
            "portal_path": "user",
            "tools_layout": "1",
            "totp_enabled": "0",
            "totp_secret": "",
            "tg_enabled": "0",
            "tg_bot_token": "",
            "tg_chat_id": "",
            "tg_alert_security": "1",
            "tg_alert_service": "1",
            "tg_alert_resources": "1",
            "tg_auto_backup": "off",
            "tg_last_backup_ts": "0",
            "device_limit_action": "pause",
            "subserver_mode": "0",
            "cluster_token": "",
            "filter_enabled": "0",
            "filter_countries": "ir",
            "filter_interval_min": "20",
            "filter_min_pass": "1",
            "filter_fail_threshold": "2",
            "filter_notify_telegram": "1",
            "local_filter_status": "unknown",
            "local_filter_detail": "",
            "local_filter_checked_at": "0",
        }
        for key, value in defaults.items():
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (key, value),
            )
        conn.commit()
        row = conn.execute(
            "SELECT value FROM settings WHERE key = 'secret_key'"
        ).fetchone()
        return row["value"] if row else defaults["secret_key"]
    finally:
        conn.close()


def get_settings(db_path: Path) -> dict[str, str]:
    conn = get_connection(db_path)
    try:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
        data = {r["key"]: r["value"] for r in rows}
        data.pop("secret_key", None)
        data.pop("totp_secret", None)
        data.pop("tg_bot_token", None)
        data.pop("cluster_token", None)
        return data
    finally:
        conn.close()


def get_raw_setting(db_path: Path, key: str, default: str = "") -> str:
    """Read any setting directly (including internal secrets such as totp_secret)."""
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT value FROM settings WHERE key = ?",
            (key,),
        ).fetchone()
        return row["value"] if row else default
    finally:
        conn.close()


def set_setting(db_path: Path, key: str, value: Any) -> None:
    conn = get_connection(db_path)
    try:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, str(value)),
        )
        conn.commit()
    finally:
        conn.close()


def has_any_user(db_path: Path) -> bool:
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
        return bool(row and row["cnt"] > 0)
    finally:
        conn.close()


def create_or_update_admin(db_path: Path, username: str, password: str) -> None:
    """Create admin account or replace existing single admin user cleanly."""
    clean_user = username.strip()
    if not clean_user or not password:
        raise ValueError("Username and password must not be empty.")
    pw_hash = generate_password_hash(password)
    conn = get_connection(db_path)
    try:
        existing = conn.execute("SELECT id FROM users ORDER BY id LIMIT 1").fetchone()
        if existing:
            conn.execute(
                "UPDATE users SET username = ?, password_hash = ? WHERE id = ?",
                (clean_user, pw_hash, existing["id"]),
            )
        else:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (clean_user, pw_hash),
            )
        conn.commit()
    finally:
        conn.close()


def update_admin_username(db_path: Path, username: str) -> None:
    """Update the admin username while preserving the existing password hash."""
    clean_user = username.strip()
    if not clean_user:
        raise ValueError("Username must not be empty.")
    conn = get_connection(db_path)
    try:
        existing = conn.execute("SELECT id FROM users ORDER BY id LIMIT 1").fetchone()
        if existing:
            conn.execute(
                "UPDATE users SET username = ? WHERE id = ?",
                (clean_user, existing["id"]),
            )
            conn.commit()
    finally:
        conn.close()


def verify_user(db_path: Path, username: str, password: str) -> bool:
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE username = ?",
            (username.strip(),),
        ).fetchone()
        if not row:
            return False
        return check_password_hash(row["password_hash"], password)
    finally:
        conn.close()
