"""WireGuard runtime helpers: wg show wg0 dump parser, QR SVG generation, and server name lookup."""

from __future__ import annotations

import os
import re
import shutil
import socket
import sqlite3
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from .db import DEFAULT_DB_PATH, list_peers

PANEL_DB_PATH = Path(
    os.environ.get(
        "BF_PANEL_DB_PATH",
        "/opt/b-ui/data/panel.db"
        if Path("/opt/b-ui/data/panel.db").is_file()
        else "/opt/b-ui/data/panel.db",
    )
)
ONLINE_HANDSHAKE_WINDOW = 180  # seconds

_speed_lock = threading.Lock()
_prev_peer_bytes: dict[str, tuple[float, int, int]] = {}


def is_service_running(interface: str = "wg0") -> bool:
    """Return True if wg-quick@wg0 systemd unit or wg0 interface is active."""
    if shutil.which("systemctl"):
        try:
            r = subprocess.run(
                ["systemctl", "is-active", "--quiet", "wg-quick@wg0"],
                timeout=3,
                check=False,
            )
            if r.returncode == 0:
                return True
        except Exception:  # noqa: BLE001
            pass
    if shutil.which("ip"):
        try:
            r = subprocess.run(
                ["ip", "link", "show", interface],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2,
                check=False,
            )
            return r.returncode == 0
        except Exception:  # noqa: BLE001
            pass
    return False


def get_server_display_name() -> str:
    if PANEL_DB_PATH.is_file():
        try:
            conn = sqlite3.connect(str(PANEL_DB_PATH), timeout=2.0)
            row = conn.execute(
                "SELECT value FROM settings WHERE key = 'server_name'"
            ).fetchone()
            conn.close()
            if row and row[0]:
                return str(row[0]).strip()
        except Exception:  # noqa: BLE001
            pass
    return socket.gethostname() or "BlueFalcon"


def build_safe_conf_filename(server_name: str, display_name: str, tag: str = "") -> str:
    """Return a strict WireGuard client-compatible .conf filename (<=15-char lowercase [a-z0-9_-] stem)."""
    clean_user = re.sub(r"[^a-z0-9_-]+", "", (display_name or "").lower()).strip("_-") or "user"
    clean_srv = re.sub(r"[^a-z0-9]+", "", (server_name or "").lower())
    clean_tag = re.sub(r"[^a-z0-9]+", "", (tag or "").lower())

    user_part = clean_user[:15]
    parts: list[str] = []
    if clean_srv:
        parts.append(clean_srv)
    if clean_tag:
        parts.append(clean_tag)
    parts.append(user_part)
    full = "-".join(parts)
    if len(full) <= 15:
        return f"{full}.conf"

    tail = (
        f"{clean_tag}-{user_part}"
        if (clean_tag and len(clean_tag) + 1 + len(user_part) <= 15)
        else user_part
    )
    if clean_srv:
        avail = 15 - len(tail) - 1
        if avail >= 2:
            return f"{clean_srv[:avail]}-{tail}.conf"
    return f"{tail[:15]}.conf"


def parse_wg_dump(dump_text: str) -> dict[str, dict[str, int]]:
    """Parse `wg show wg0 dump` output into {pub_key: {handshake, rx, tx}}."""
    peers: dict[str, dict[str, int]] = {}
    lines = [ln for ln in dump_text.splitlines() if ln.strip()]
    # Line 0 is the interface header; peer lines start at index 1 (8 tab-separated fields)
    for line in lines[1:]:
        parts = line.split("\t")
        if len(parts) < 7:
            continue
        pub_key = parts[0].strip()
        try:
            handshake = int(parts[4])
            rx = int(parts[5])
            tx = int(parts[6])
        except ValueError:
            continue
        peers[pub_key] = {"handshake": handshake, "rx": rx, "tx": tx}
    return peers


def read_live_wg_dump(interface: str = "wg0") -> dict[str, dict[str, int]]:
    if not shutil.which("wg"):
        return {}
    try:
        res = subprocess.run(
            ["wg", "show", interface, "dump"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if res.returncode != 0:
            return {}
        return parse_wg_dump(res.stdout or "")
    except Exception:  # noqa: BLE001
        return {}


def collect_peer_traffic(
    db_path: Path = DEFAULT_DB_PATH,
    live_dump: dict[str, dict[str, int]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Combine persisted DB bytes with live `wg show wg0 dump` stats and real-time speeds."""
    peers = list_peers(db_path)
    dump = read_live_wg_dump() if live_dump is None else live_dump
    now = time.time()
    result: dict[str, dict[str, Any]] = {}

    with _speed_lock:
        for p in peers:
            name = p["system_name"]
            pub = p["pub_key"]
            live = (dump.get(pub) or (dump.get(pub + "=") if (len(pub) == 43 and not pub.endswith("=")) else None)) if pub else None
            handshake = live["handshake"] if live else 0
            online = bool(handshake > 0 and (now - handshake) <= ONLINE_HANDSHAKE_WINDOW)

            # Client perspective: server TX = client Download, server RX = client Upload
            last_rx = int(p.get("live_rx") or 0)
            last_tx = int(p.get("live_tx") or 0)
            if live:
                d_rx = (live["rx"] - last_rx) if live["rx"] >= last_rx else live["rx"]
                d_tx = (live["tx"] - last_tx) if live["tx"] >= last_tx else live["tx"]
            else:
                d_rx = 0
                d_tx = 0
            total_down = int(p["tx"]) + d_tx
            total_up = int(p["rx"]) + d_rx
            total_bytes = total_down + total_up
            limit_bytes = int(p.get("data_limit_bytes") or 0)

            speed_down = 0.0
            speed_up = 0.0
            if name in _prev_peer_bytes:
                prev_ts, prev_down, prev_up = _prev_peer_bytes[name]
                dt = now - prev_ts
                if dt > 0.2 and online:
                    speed_down = max(0.0, (total_down - prev_down) / dt)
                    speed_up = max(0.0, (total_up - prev_up) / dt)
            _prev_peer_bytes[name] = (now, total_down, total_up)

            result[name] = {
                "online": online,
                "status": p["status"],
                "pause_reason": str(p.get("pause_reason") or ""),
                "down": total_down,
                "up": total_up,
                "total": total_bytes,
                "limit": limit_bytes,
                "speed_down": round(speed_down, 1),
                "speed_up": round(speed_up, 1),
            }

    return result


def generate_qr_svg(conf_text: str) -> str | None:
    """Render an inline SVG QR code via `qrencode -t SVG` (zero Python imaging deps)."""
    if not shutil.which("qrencode"):
        return None
    try:
        res = subprocess.run(
            ["qrencode", "-t", "SVG", "-m", "2", "-o", "-"],
            input=conf_text,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0 and "<svg" in (res.stdout or ""):
            return res.stdout
    except Exception:  # noqa: BLE001
        pass
    return None
