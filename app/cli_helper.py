"""Small CLI helper invoked by install.sh and bf-panel (cli.sh) for DB operations."""

from __future__ import annotations

import sys
from pathlib import Path

from .config import build_config
from .db import (
    create_or_update_admin,
    get_connection,
    get_raw_setting,
    get_settings,
    init_db,
    set_setting,
)
from .ports import check_tcp_port_conflict
from .security import clear_all_lockouts, log_audit


def main(argv: list[str]) -> int:
    cfg = build_config()
    db_path = Path(cfg["BF_DB_PATH"])
    init_db(db_path, default_port=int(cfg["BF_DEFAULT_PORT"]))

    if len(argv) < 2:
        print("Usage: python -m app.cli_helper <set-admin|get-user|get-port|set-port|check-port|get-ssl|set-ssl|get-secret-path|reset-secret-path|disable-2fa|clear-lockouts|info>")
        return 1

    cmd = argv[1]
    if cmd == "check-port":
        if len(argv) < 3:
            return 1
        port = int(argv[2])
        cur = int(argv[3]) if len(argv) >= 4 and argv[3].isdigit() else None
        msg = check_tcp_port_conflict(port, modules_root=Path(cfg["BF_MODULES_ROOT"]), ignore_current_port=cur)
        if msg:
            print(msg)
            return 2
        return 0
    if cmd == "get-user":
        conn = get_connection(db_path)
        try:
            row = conn.execute("SELECT username FROM users ORDER BY id LIMIT 1").fetchone()
            print(row["username"] if row else "")
        finally:
            conn.close()
        return 0
    if cmd == "set-admin":
        if len(argv) < 4:
            print("Usage: set-admin <username> <password>", file=sys.stderr)
            return 1
        create_or_update_admin(db_path, argv[2], argv[3])
        return 0
    if cmd == "get-port":
        settings = get_settings(db_path)
        print(settings.get("panel_port", cfg["BF_DEFAULT_PORT"]))
        return 0
    if cmd == "set-port":
        if len(argv) < 3:
            return 1
        port = int(argv[2])
        if not (1024 <= port <= 65535):
            print("Port must be between 1024 and 65535.", file=sys.stderr)
            return 1
        set_setting(db_path, "panel_port", str(port))
        return 0
    if cmd == "get-ssl":
        settings = get_settings(db_path)
        en = settings.get("panel_ssl_enabled", "0")
        dom = settings.get("panel_domain", "")
        cert = settings.get("panel_ssl_cert", "")
        key = settings.get("panel_ssl_key", "")
        print(f"{en}|{dom}|{cert}|{key}")
        return 0
    if cmd == "set-ssl":
        if len(argv) < 6:
            print("Usage: set-ssl <0|1> <domain> <cert_path> <key_path>", file=sys.stderr)
            return 1
        set_setting(db_path, "panel_ssl_enabled", "1" if argv[2] == "1" else "0")
        set_setting(db_path, "panel_domain", argv[3])
        set_setting(db_path, "panel_ssl_cert", argv[4])
        set_setting(db_path, "panel_ssl_key", argv[5])
        return 0
    if cmd == "get-secret-path":
        print(get_raw_setting(db_path, "panel_secret_path", "").strip().strip("/"))
        return 0
    if cmd == "reset-secret-path":
        set_setting(db_path, "panel_secret_path", "")
        log_audit(db_path, "security_secret_url", "Reset Secret Panel URL via CLI", actor="cli", ip="local", level="warn")
        return 0
    if cmd == "disable-2fa":
        set_setting(db_path, "totp_enabled", "0")
        set_setting(db_path, "totp_secret", "")
        log_audit(db_path, "security_2fa", "Disabled 2-Step Login via CLI", actor="cli", ip="local", level="warn")
        return 0
    if cmd == "clear-lockouts":
        removed = clear_all_lockouts(db_path)
        log_audit(db_path, "security_lockout", f"Cleared {removed} login lockout record(s) via CLI", actor="cli", ip="local", level="info")
        print(removed)
        return 0
    if cmd == "info":
        settings = get_settings(db_path)
        print(f"server_name={settings.get('server_name', 'BlueFalcon VPS')}")
        print(f"panel_port={settings.get('panel_port', cfg['BF_DEFAULT_PORT'])}")
        print(f"secret_path={settings.get('panel_secret_path', '')}")
        print(f"totp_enabled={settings.get('totp_enabled', '0')}")
        return 0

    print(f"Unknown helper command: {cmd}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
