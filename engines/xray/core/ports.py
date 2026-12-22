"""Cross-tool TCP/UDP port conflict detection and random free UDP port selection for BlueFalcon Xray Server."""

from __future__ import annotations

import random
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

DEFAULT_XUI_DB = Path("/etc/x-ui/x-ui.db")


def _read_sqlite_single(db_path: Path, query: str) -> tuple | None:
    if not db_path.is_file():
        return None
    try:
        conn = sqlite3.connect(str(db_path), timeout=2.0)
        row = conn.execute(query).fetchone()
        conn.close()
        return row
    except Exception:  # noqa: BLE001
        return None


def _get_ssh_port() -> int | None:
    if not shutil.which("sshd"):
        return None
    try:
        res = subprocess.run(
            ["sshd", "-T"], capture_output=True, text=True, timeout=2, check=False
        )
        for line in (res.stdout or "").splitlines():
            parts = line.strip().split()
            if len(parts) == 2 and parts[0].lower() == "port" and parts[1].isdigit():
                return int(parts[1])
    except Exception:  # noqa: BLE001
        pass
    return None


def _is_listening_socket(port: int, proto: str) -> bool:
    if not shutil.which("ss"):
        return False
    flag = "-tlnH" if proto == "tcp" else "-ulnH"
    try:
        res = subprocess.run(
            ["ss", flag], capture_output=True, text=True, timeout=2, check=False
        )
        for line in (res.stdout or "").splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[3].endswith(f":{port}"):
                return True
    except Exception:  # noqa: BLE001
        pass
    return False


def check_port_conflict(
    protocol: str,
    port: int,
    modules_root: Path = Path("/opt/b-ui/engines"),
    xui_db: Path = DEFAULT_XUI_DB,
    ignore_current_port: int | None = None,
) -> str | None:
    """Return a human-readable conflict description if `port/protocol` is taken, else None."""
    proto = protocol.strip().lower()
    if ignore_current_port is not None and int(ignore_current_port) == int(port):
        return None

    if proto == "tcp":
        ssh_port = _get_ssh_port()
        if ssh_port is not None and int(port) == ssh_port:
            return f"Port {port}/tcp is already in use by SSH."

        panel_row = _read_sqlite_single(
            modules_root.parent / "data" / "panel.db",
            "SELECT value FROM settings WHERE key = 'panel_port'",
        ) or _read_sqlite_single(
            modules_root / "panel" / "data" / "panel.db",
            "SELECT value FROM settings WHERE key = 'panel_port'",
        )
        if panel_row and str(panel_row[0]).isdigit() and int(panel_row[0]) == int(port):
            return f"Port {port}/tcp is already in use by BlueFalcon Web Panel."

        ovpn_row = _read_sqlite_single(
            modules_root / "openvpn" / "data" / "openvpn.db",
            "SELECT protocol, port, is_installed FROM settings WHERE id = 1",
        )
        if (
            ovpn_row
            and int(ovpn_row[2]) == 1
            and str(ovpn_row[0]).lower() == "tcp"
            and int(ovpn_row[1]) == int(port)
        ):
            return f"Port {port}/tcp is already in use by BlueFalcon OpenVPN Server."

        if xui_db.is_file():
            try:
                conn = sqlite3.connect(str(xui_db), timeout=2.0)
                p_row = conn.execute(
                    "SELECT value FROM settings WHERE key = 'webPort'"
                ).fetchone()
                if p_row and str(p_row[0]).isdigit() and int(p_row[0]) == int(port):
                    conn.close()
                    return f"Port {port}/tcp is already in use by 3X-UI Panel."
                inb = conn.execute(
                    "SELECT remark FROM inbounds WHERE enable = 1 AND port = ?",
                    (int(port),),
                ).fetchone()
                conn.close()
                if inb:
                    return f"Port {port}/tcp is already in use by 3X-UI inbound '{inb[0]}'."
            except Exception:  # noqa: BLE001
                pass

        if _is_listening_socket(int(port), "tcp"):
            return f"Port {port}/tcp is already in use by another running service."
        return None

    if proto == "udp":
        wg_row = _read_sqlite_single(
            modules_root / "wireguard" / "data" / "wireguard.db",
            "SELECT port, is_installed FROM settings WHERE id = 1",
        )
        if wg_row and int(wg_row[1]) == 1 and int(wg_row[0]) == int(port):
            return f"Port {port}/udp is already in use by BlueFalcon WireGuard Server."

        awg_row = _read_sqlite_single(
            modules_root / "amneziawg" / "data" / "amneziawg.db",
            "SELECT port, is_installed FROM settings WHERE id = 1",
        )
        if awg_row and int(awg_row[1]) == 1 and int(awg_row[0]) == int(port):
            return f"Port {port}/udp is already in use by BlueFalcon AmneziaWG Server."

        ovpn_row = _read_sqlite_single(
            modules_root / "openvpn" / "data" / "openvpn.db",
            "SELECT protocol, port, is_installed FROM settings WHERE id = 1",
        )
        if (
            ovpn_row
            and int(ovpn_row[2]) == 1
            and str(ovpn_row[0]).lower() == "udp"
            and int(ovpn_row[1]) == int(port)
        ):
            return f"Port {port}/udp is already in use by BlueFalcon OpenVPN Server."

        if xui_db.is_file():
            try:
                conn = sqlite3.connect(str(xui_db), timeout=2.0)
                inb = conn.execute(
                    "SELECT remark FROM inbounds WHERE enable = 1 AND port = ?",
                    (int(port),),
                ).fetchone()
                conn.close()
                if inb:
                    return f"Port {port}/udp is already in use by 3X-UI inbound '{inb[0]}'."
            except Exception:  # noqa: BLE001
                pass

        if _is_listening_socket(int(port), "udp"):
            return f"Port {port}/udp is already in use by another running service."
        return None

    return None


def pick_random_free_tcp_port(
    modules_root: Path = Path("/opt/b-ui/engines"),
    xui_db: Path = DEFAULT_XUI_DB,
    low: int = 10000,
    high: int = 60000,
) -> int:
    """Select a random free TCP port verified against BlueFalcon modules & live sockets."""
    for _ in range(80):
        cand = random.randint(low, high)
        if check_port_conflict("tcp", cand, modules_root=modules_root, xui_db=xui_db) is None:
            return cand
    return 8443


def pick_random_free_udp_port(
    modules_root: Path = Path("/opt/b-ui/engines"),
    xui_db: Path = DEFAULT_XUI_DB,
    low: int = 10000,
    high: int = 60000,
) -> int:
    """Select a random free UDP port verified against BlueFalcon modules & live sockets."""
    for _ in range(80):
        cand = random.randint(low, high)
        if check_port_conflict("udp", cand, modules_root=modules_root, xui_db=xui_db) is None:
            return cand
    return 8443


def _cli_main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Usage: python3 -m core.ports <check <tcp|udp> <port> [ignore_port] | random-udp>")
        return 2
    cmd = argv[1].strip().lower()
    if cmd == "random-udp":
        print(pick_random_free_udp_port())
        return 0
    if cmd == "check" and len(argv) >= 4:
        proto = argv[2].strip().lower()
        try:
            port = int(argv[3])
        except ValueError:
            print("Invalid port.")
            return 1
        ign = int(argv[4]) if len(argv) > 4 and argv[4].strip().isdigit() else None
        conflict = check_port_conflict(proto, port, ignore_current_port=ign)
        if conflict:
            print(conflict)
            return 1
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(_cli_main(sys.argv))
