"""Cross-tool TCP/UDP port conflict detection for BlueFalcon OpenVPN Server."""

from __future__ import annotations

import secrets
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path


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
            if len(parts) < 4:
                continue
            if parts[3].endswith(f":{port}"):
                return True
    except Exception:  # noqa: BLE001
        pass
    return False


def _check_xui_port(port: int, proto: str, xui_db: Path = Path("/etc/x-ui/x-ui.db")) -> str | None:
    if not xui_db.is_file():
        return None
    try:
        conn = sqlite3.connect(str(xui_db), timeout=2.0)
        if proto == "tcp":
            p_row = conn.execute("SELECT value FROM settings WHERE key = 'webPort'").fetchone()
            if p_row and str(p_row[0]).isdigit() and int(p_row[0]) == int(port):
                conn.close()
                return f"Port {port}/tcp is already in use by 3X-UI (Xray Server)."
        inb = conn.execute(
            "SELECT remark FROM inbounds WHERE enable = 1 AND port = ?",
            (int(port),),
        ).fetchone()
        conn.close()
        if inb:
            return f"Port {port}/{proto} is already in use by 3X-UI inbound '{inb[0]}'."
    except Exception:  # noqa: BLE001
        pass
    return None


def check_port_conflict(
    protocol: str,
    port: int,
    modules_root: Path = Path("/opt/b-ui/engines"),
    ignore_current_proto: str | None = None,
    ignore_current_port: int | None = None,
) -> str | None:
    """Return a human-readable conflict description if `port/protocol` is taken, else None."""
    proto = protocol.strip().lower()
    if (
        ignore_current_proto is not None
        and ignore_current_port is not None
        and ignore_current_proto.strip().lower() == proto
        and int(ignore_current_port) == int(port)
    ):
        return None

    if proto == "tcp":
        ssh_port = _get_ssh_port()
        if ssh_port is not None and port == ssh_port:
            return f"Port {port}/tcp is already in use by SSH."

        panel_row = _read_sqlite_single(
            modules_root.parent / "data" / "panel.db",
            "SELECT value FROM settings WHERE key = 'panel_port'",
        ) or _read_sqlite_single(
            modules_root / "panel" / "data" / "panel.db",
            "SELECT value FROM settings WHERE key = 'panel_port'",
        )
        if panel_row and str(panel_row[0]).isdigit() and int(panel_row[0]) == port:
            return f"Port {port}/tcp is already in use by BlueFalcon Web Panel."

        xui_conflict = _check_xui_port(port, "tcp")
        if xui_conflict:
            return xui_conflict

        if _is_listening_socket(port, "tcp"):
            return f"Port {port}/tcp is already in use by another running service."
        return None

    if proto == "udp":
        wg_row = _read_sqlite_single(
            modules_root / "wireguard" / "data" / "wireguard.db",
            "SELECT port, is_installed FROM settings WHERE id = 1",
        )
        if wg_row and int(wg_row[1]) == 1 and int(wg_row[0]) == port:
            return f"Port {port}/udp is already in use by BlueFalcon WireGuard Server."

        awg_row = _read_sqlite_single(
            modules_root / "amneziawg" / "data" / "amneziawg.db",
            "SELECT port, is_installed FROM settings WHERE id = 1",
        )
        if awg_row and int(awg_row[1]) == 1 and int(awg_row[0]) == port:
            return f"Port {port}/udp is already in use by BlueFalcon AmneziaWG Server."

        xui_conflict = _check_xui_port(port, "udp")
        if xui_conflict:
            return xui_conflict

        if _is_listening_socket(port, "udp"):
            return f"Port {port}/udp is already in use by another running service."
        return None

    return None


def pick_random_free_port(
    protocol: str = "udp",
    modules_root: Path = Path("/opt/b-ui/engines"),
) -> int:
    """Pick a random free high port in [10000, 60000] avoiding all BlueFalcon services & sockets."""
    for _ in range(120):
        cand = 10000 + secrets.randbelow(50001)
        if 51820 <= cand <= 51830:
            continue
        if check_port_conflict(protocol, cand, modules_root=modules_root) is None:
            return cand
    return 47891


def _cli_main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1].strip().lower() == "random":
        proto = argv[2] if len(argv) > 2 else "udp"
        print(pick_random_free_port(proto))
        return 0
    if len(argv) < 3:
        print("Usage: python3 -m core.ports <udp|tcp|random> <port|proto> [ignore_proto] [ignore_port]")
        return 2
    proto = argv[1].strip().lower()
    try:
        port = int(argv[2])
    except ValueError:
        print("Invalid port.")
        return 1
    ign_proto = argv[3].strip().lower() if len(argv) > 3 and argv[3].strip() else None
    ign_port = int(argv[4]) if len(argv) > 4 and argv[4].strip().isdigit() else None
    conflict = check_port_conflict(
        proto,
        port,
        ignore_current_proto=ign_proto,
        ignore_current_port=ign_port,
    )
    if conflict:
        print(conflict)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli_main(sys.argv))
