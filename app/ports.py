"""Cross-tool TCP/UDP port conflict detection for BlueFalcon UI."""

from __future__ import annotations

import secrets
import shutil
import sqlite3
import subprocess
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


def _is_listening_socket(port: int, proto: str = "tcp") -> bool:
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
            local_addr = parts[3]
            if local_addr.endswith(f":{port}"):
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


def check_tcp_port_conflict(
    port: int,
    modules_root: Path = Path("/opt/b-ui/engines"),
    ignore_current_port: int | None = None,
) -> str | None:
    """Return a human-readable conflict description if `port/tcp` is taken, else None."""
    if ignore_current_port is not None and port == ignore_current_port:
        return None

    ssh_port = _get_ssh_port()
    if ssh_port is not None and port == ssh_port:
        return f"Port {port}/tcp is already in use by SSH."

    ovpn_row = _read_sqlite_single(
        modules_root / "openvpn" / "data" / "openvpn.db",
        "SELECT protocol, port, is_installed FROM settings WHERE id = 1",
    )
    if ovpn_row and int(ovpn_row[2]) == 1 and str(ovpn_row[0]).lower() == "tcp" and int(ovpn_row[1]) == port:
        return f"Port {port}/tcp is already in use by BlueFalcon OpenVPN Server."

    xui_conflict = _check_xui_port(port, "tcp")
    if xui_conflict:
        return xui_conflict

    if _is_listening_socket(port, "tcp"):
        return f"Port {port}/tcp is already in use by another running service."

    return None


def check_module_port_conflict(
    module_id: str,
    protocol: str,
    port: int,
    modules_root: Path = Path("/opt/b-ui/engines"),
    panel_port: int | None = None,
) -> str | None:
    """Validate whether a port/protocol chosen for a module install conflicts with existing tools."""
    proto = protocol.strip().lower()
    if proto == "tcp":
        if panel_port is not None and int(panel_port) == int(port):
            return f"Port {port}/tcp is already in use by BlueFalcon Web Panel."
        ssh_port = _get_ssh_port()
        if ssh_port is not None and int(port) == ssh_port:
            return f"Port {port}/tcp is already in use by SSH."
        if module_id != "openvpn":
            ovpn_row = _read_sqlite_single(
                modules_root / "openvpn" / "data" / "openvpn.db",
                "SELECT protocol, port, is_installed FROM settings WHERE id = 1",
            )
            if ovpn_row and int(ovpn_row[2]) == 1 and str(ovpn_row[0]).lower() == "tcp" and int(ovpn_row[1]) == int(port):
                return f"Port {port}/tcp is already in use by BlueFalcon OpenVPN Server."
        if module_id != "xray":
            xray_db = modules_root / "xray" / "data" / "xray.db"
            xray_row = _read_sqlite_single(
                xray_db,
                "SELECT port FROM inbounds WHERE enabled = 1 AND port = ?",
            ) if False else None
            if xray_db.is_file():
                try:
                    import sqlite3 as _sq
                    _xc = _sq.connect(f"file:{xray_db}?mode=ro", uri=True, timeout=1.5)
                    try:
                        _xr = _xc.execute("SELECT port FROM inbounds WHERE enabled = 1 AND port = ?", (int(port),)).fetchone()
                        if _xr:
                            return f"Port {port}/tcp is already in use by BlueFalcon Xray Server."
                    finally:
                        _xc.close()
                except Exception:
                    pass
            xui_conflict = _check_xui_port(int(port), "tcp")
            if xui_conflict:
                return xui_conflict
        if _is_listening_socket(int(port), "tcp"):
            return f"Port {port}/tcp is already in use by another running service."
        return None

    if proto == "udp":
        if module_id != "wireguard":
            wg_row = _read_sqlite_single(
                modules_root / "wireguard" / "data" / "wireguard.db",
                "SELECT port, is_installed FROM settings WHERE id = 1",
            )
            if wg_row and int(wg_row[1]) == 1 and int(wg_row[0]) == int(port):
                return f"Port {port}/udp is already in use by BlueFalcon WireGuard Server."
        if module_id != "amneziawg":
            awg_row = _read_sqlite_single(
                modules_root / "amneziawg" / "data" / "amneziawg.db",
                "SELECT port, is_installed FROM settings WHERE id = 1",
            )
            if awg_row and int(awg_row[1]) == 1 and int(awg_row[0]) == int(port):
                return f"Port {port}/udp is already in use by BlueFalcon AmneziaWG Server."
        if module_id != "openvpn":
            ovpn_row = _read_sqlite_single(
                modules_root / "openvpn" / "data" / "openvpn.db",
                "SELECT protocol, port, is_installed FROM settings WHERE id = 1",
            )
            if ovpn_row and int(ovpn_row[2]) == 1 and str(ovpn_row[0]).lower() == "udp" and int(ovpn_row[1]) == int(port):
                return f"Port {port}/udp is already in use by BlueFalcon OpenVPN Server."
        if module_id != "xray":
            xui_conflict = _check_xui_port(int(port), "udp")
            if xui_conflict:
                return xui_conflict
        if _is_listening_socket(int(port), "udp"):
            return f"Port {port}/udp is already in use by another running service."
        return None

    return None


def pick_random_free_port(
    protocol: str = "udp",
    modules_root: Path = Path("/opt/b-ui/engines"),
    panel_port: int | None = None,
    exclude: set[int] | None = None,
) -> int:
    """Pick a random free high port in [10000, 60000] avoiding all BlueFalcon services & live sockets."""
    skip = set(exclude or ())
    for _ in range(120):
        cand = 10000 + secrets.randbelow(50001)
        if cand in skip or (51820 <= cand <= 51830):
            continue
        if (
            check_module_port_conflict(
                "__picker__", protocol, cand, modules_root=modules_root, panel_port=panel_port
            )
            is None
        ):
            return cand
    for fallback in (44321, 45678, 47891):
        if fallback not in skip:
            return fallback
    return 49151
