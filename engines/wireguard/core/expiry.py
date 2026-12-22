"""1-minute expiry & data-limit enforcement for BlueFalcon WireGuard Server users."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path
from typing import Any

from .db import (
    DEFAULT_DB_PATH,
    checkpoint_peer_traffic,
    init_db,
    list_peers,
    set_peer_status,
)
from .service import read_live_wg_dump

MODULE_DIR = Path(__file__).resolve().parent.parent
PEER_OPS = MODULE_DIR / "core" / "peer_ops.sh"


def enforce_expiries(
    db_path: Path = DEFAULT_DB_PATH,
    apply_wg: bool = True,
    live_dump: dict[str, dict[str, Any]] | None = None,
    now_ts: int | None = None,
) -> list[str]:
    """Checkpoint live wg0 traffic and pause active users who expired or hit their data limit."""
    init_db(db_path)
    now = int(time.time()) if now_ts is None else int(now_ts)
    dump = read_live_wg_dump() if live_dump is None else live_dump
    paused: list[str] = []

    for peer in list_peers(db_path):
        sys_name = peer["system_name"]
        pub_key = peer.get("pub_key") or ""
        live = (dump.get(pub_key) or (dump.get(pub_key + "=") if (len(pub_key) == 43 and not pub_key.endswith("=")) else None)) if pub_key else None
        new_rx, new_tx = checkpoint_peer_traffic(
            sys_name,
            live["rx"] if live else None,
            live["tx"] if live else None,
            db_path=db_path,
        )
        if peer["status"] != "active":
            continue

        exp_ts = int(peer.get("exp_ts") or 0)
        limit_bytes = int(peer.get("data_limit_bytes") or 0)
        reason = ""
        if exp_ts > 0 and exp_ts <= now:
            reason = "expired"
        elif limit_bytes > 0 and (new_rx + new_tx) >= limit_bytes:
            reason = "quota"

        if reason:
            set_peer_status(sys_name, "paused", pause_reason=reason, db_path=db_path)
            if apply_wg and PEER_OPS.is_file() and pub_key:
                subprocess.run(
                    ["bash", str(PEER_OPS), "pause_peer", pub_key],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            paused.append(sys_name)

    return paused


if __name__ == "__main__":
    enforce_expiries()
