"""OpenVPN runtime helpers: status.log traffic parser, management socket, and server name lookup."""

from __future__ import annotations

import os
import shutil
import socket
import sqlite3
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from .db import DEFAULT_DB_PATH, list_clients

DEFAULT_STATUS_LOG = Path(
    os.environ.get("BF_OVPN_STATUS_LOG", "/var/log/openvpn/status.log")
)
PANEL_DB_PATH = Path(
    os.environ.get(
        "BF_PANEL_DB_PATH",
        "/opt/b-ui/data/panel.db"
        if Path("/opt/b-ui/data/panel.db").is_file()
        else "/opt/b-ui/data/panel.db",
    )
)

_speed_lock = threading.Lock()
_prev_client_bytes: dict[str, tuple[float, int, int]] = {}


def is_service_running(interface: str = "tun0") -> bool:
    """Return True if openvpn-server@server systemd unit or tun0 interface is active."""
    if shutil.which("systemctl"):
        try:
            r = subprocess.run(
                ["systemctl", "is-active", "--quiet", "openvpn-server@server"],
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
    """Read custom Server Name from BlueFalcon Server Panel DB if present, else hostname."""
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


def kill_live_client(
    system_name: str, host: str = "127.0.0.1", port: int = 7505, timeout: float = 1.5
) -> bool:
    """Disconnect an active OpenVPN client via the local management TCP interface."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                sock.recv(1024)
            except OSError:
                pass
            sock.sendall(f"kill {system_name}\nquit\n".encode("utf-8"))
            try:
                sock.recv(1024)
            except OSError:
                pass
        return True
    except OSError:
        return False


def parse_status_log(status_log: Path = DEFAULT_STATUS_LOG) -> dict[str, dict[str, int]]:
    """Parse OpenVPN status-version 2 log and return active client byte counts.

    Returns {system_name: {"rx": bytes_received_by_server, "tx": bytes_sent_by_server}}.
    """
    active: dict[str, dict[str, int]] = {}
    if not status_log.is_file():
        return active
    try:
        lines = status_log.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return active

    for line in lines:
        if not line.startswith("CLIENT_LIST,"):
            continue
        parts = line.split(",")
        if len(parts) < 7:
            continue
        cn = parts[1].strip()
        if not cn or cn == "UNDEF":
            continue
        try:
            # In status-version 2: index 5 = Bytes Received, index 6 = Bytes Sent
            # Note: Some OpenVPN builds include an extra Virtual IPv6 column (shift +1)
            if len(parts) >= 8 and parts[5].isdigit() and parts[6].isdigit():
                rx_b, tx_b = int(parts[5]), int(parts[6])
            elif len(parts) >= 7 and parts[4].isdigit() and parts[5].isdigit():
                rx_b, tx_b = int(parts[4]), int(parts[5])
            else:
                continue
        except ValueError:
            continue
        prev = active.get(cn, {"rx": 0, "tx": 0})
        active[cn] = {"rx": prev["rx"] + rx_b, "tx": prev["tx"] + tx_b}
    return active


def collect_client_traffic(
    db_path: Path = DEFAULT_DB_PATH,
    status_log: Path = DEFAULT_STATUS_LOG,
) -> dict[str, dict[str, Any]]:
    """Combine persisted SQLite counters with live session counters and real-time speeds."""
    clients = list_clients(db_path)
    live = parse_status_log(status_log)
    now = time.time()
    result: dict[str, dict[str, Any]] = {}

    with _speed_lock:
        for c in clients:
            name = c["system_name"]
            sess = live.get(name)
            online = sess is not None
            # Client perspective: server TX = client Download, server RX = client Upload
            last_rx = int(c.get("live_rx") or 0)
            last_tx = int(c.get("live_tx") or 0)
            if sess:
                d_rx = (sess["rx"] - last_rx) if sess["rx"] >= last_rx else sess["rx"]
                d_tx = (sess["tx"] - last_tx) if sess["tx"] >= last_tx else sess["tx"]
            else:
                d_rx = 0
                d_tx = 0
            total_down = int(c["tx"]) + d_tx
            total_up = int(c["rx"]) + d_rx
            total_bytes = total_down + total_up
            limit_bytes = int(c.get("data_limit_bytes") or 0)

            speed_down = 0.0
            speed_up = 0.0
            if name in _prev_client_bytes:
                prev_ts, prev_down, prev_up = _prev_client_bytes[name]
                dt = now - prev_ts
                if dt > 0.2 and online:
                    speed_down = max(0.0, (total_down - prev_down) / dt)
                    speed_up = max(0.0, (total_up - prev_up) / dt)
            _prev_client_bytes[name] = (now, total_down, total_up)

            result[name] = {
                "online": online,
                "status": c["status"],
                "pause_reason": str(c.get("pause_reason") or ""),
                "down": total_down,
                "up": total_up,
                "total": total_bytes,
                "limit": limit_bytes,
                "speed_down": round(speed_down, 1),
                "speed_up": round(speed_up, 1),
            }

    return result
