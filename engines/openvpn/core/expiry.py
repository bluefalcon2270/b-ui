"""1-minute expiry & data-limit enforcement for BlueFalcon OpenVPN Server users."""

from __future__ import annotations

import time
from pathlib import Path

from .db import (
    DEFAULT_DB_PATH,
    DEFAULT_USERS_DB,
    checkpoint_client_traffic,
    init_db,
    list_clients,
    set_client_status,
)
from .service import DEFAULT_STATUS_LOG, kill_live_client, parse_status_log


def enforce_expiries(
    db_path: Path = DEFAULT_DB_PATH,
    users_db_path: Path = DEFAULT_USERS_DB,
    status_log: Path = DEFAULT_STATUS_LOG,
    revoke_certs: bool = True,  # kept for backwards call-signature compatibility
    now_ts: int | None = None,
) -> list[str]:
    """Checkpoint live traffic and pause any active users who expired or hit their data limit."""
    del revoke_certs
    init_db(db_path)
    now = int(time.time()) if now_ts is None else int(now_ts)
    live = parse_status_log(status_log)
    paused: list[str] = []

    for c in list_clients(db_path):
        sys_name = c["system_name"]
        sess = live.get(sys_name)
        new_rx, new_tx = checkpoint_client_traffic(
            sys_name,
            sess["rx"] if sess else None,
            sess["tx"] if sess else None,
            db_path=db_path,
        )
        if c["status"] != "active":
            continue

        exp_ts = int(c.get("exp_ts") or 0)
        limit_bytes = int(c.get("data_limit_bytes") or 0)
        reason = ""
        if exp_ts > 0 and exp_ts <= now:
            reason = "expired"
        elif limit_bytes > 0 and (new_rx + new_tx) >= limit_bytes:
            reason = "quota"

        if reason:
            set_client_status(
                sys_name,
                "paused",
                pause_reason=reason,
                db_path=db_path,
                users_db_path=users_db_path,
            )
            kill_live_client(sys_name)
            paused.append(sys_name)

    return paused


if __name__ == "__main__":
    enforce_expiries()
