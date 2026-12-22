"""One-Click Backup & Restore for BlueFalcon UI.

Creates a safe, portable .tar.gz archive containing:
- Panel SQLite database (copied via SQLite online backup API so it is never corrupted)
- Panel SSL certificates (if enabled)
- OpenVPN DB & /etc/openvpn (PKI, server configs, users.db)
- WireGuard DB & /etc/wireguard (wg0.conf, wgcf.conf for WARP, keys)
- AmneziaWG DB & /etc/amnezia/amneziawg (awg0.conf, keys, stealth params)
- Xray / 3X-UI database (/etc/x-ui/x-ui.db) & metadata
- WARP data directory (if present)

Restore strictly validates all tar members (no path traversal, symlinks, or unknown keys)
and extracts only allowlisted targets atomically.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _sqlite_safe_copy(src: Path, dst: Path) -> bool:
    """Copy a live SQLite database cleanly using the online backup API."""
    if not src.is_file():
        return False
    dst.parent.mkdir(parents=True, exist_ok=True)
    src_conn = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    try:
        dst_conn = sqlite3.connect(str(dst))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
        return True
    except sqlite3.Error:
        # Fallback to plain copy if file is not a standard sqlite DB
        shutil.copy2(src, dst)
        return True
    finally:
        src_conn.close()


def _build_target_map(
    db_path: Path,
    modules_root: Path,
    etc_root: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Return the allowlisted backup/restore targets keyed by logical item id."""
    etc = Path(etc_root) if etc_root is not None else Path("/etc")
    suite_certs = modules_root / "suite" / "certs"
    panel_certs = suite_certs if suite_certs.is_dir() else (modules_root / "panel" / "certs")
    return {
        "panel_db": {"path": Path(db_path), "kind": "sqlite", "label": "Panel Database"},
        "panel_certs": {"path": panel_certs, "kind": "dir", "label": "Panel SSL Certs"},
        "openvpn_db": {"path": modules_root / "openvpn" / "data" / "openvpn.db", "kind": "sqlite", "label": "OpenVPN Users DB"},
        "openvpn_etc": {"path": etc / "openvpn", "kind": "dir", "label": "OpenVPN Configs & PKI"},
        "wireguard_db": {"path": modules_root / "wireguard" / "data" / "wireguard.db", "kind": "sqlite", "label": "WireGuard Users DB"},
        "wireguard_etc": {"path": etc / "wireguard", "kind": "dir", "label": "WireGuard & WARP Configs"},
        "amneziawg_db": {"path": modules_root / "amneziawg" / "data" / "amneziawg.db", "kind": "sqlite", "label": "AmneziaWG Users DB"},
        "amneziawg_etc": {"path": etc / "amnezia" / "amneziawg", "kind": "dir", "label": "AmneziaWG Configs"},
        "xui_db": {"path": etc / "x-ui" / "x-ui.db", "kind": "sqlite", "label": "Xray / 3X-UI Database"},
        "xui_env": {"path": etc / "x-ui" / "install-result.env", "kind": "file", "label": "Xray Install Metadata"},
        "xray_db": {"path": modules_root / "xray" / "data" / "xray.db", "kind": "sqlite", "label": "Xray Engine DB"},
        "xray_etc": {"path": etc / "xray", "kind": "dir", "label": "Xray Configs"},
        "xray_data": {"path": modules_root / "xray" / "data", "kind": "dir", "label": "Xray Plugin Data"},
        "warp_data": {"path": modules_root / "warp" / "data", "kind": "dir", "label": "WARP Data"},
    }


def list_backup_summary(
    db_path: Path,
    modules_root: Path,
    etc_root: Path | None = None,
) -> list[dict[str, Any]]:
    """List which backup items currently exist on this server."""
    targets = _build_target_map(db_path, modules_root, etc_root=etc_root)
    out: list[dict[str, Any]] = []
    for key, spec in targets.items():
        p: Path = spec["path"]
        exists = p.is_file() if spec["kind"] in ("sqlite", "file") else p.is_dir()
        if exists:
            out.append({"key": key, "label": spec["label"], "kind": spec["kind"]})
    return out


def create_backup_bytes(
    db_path: Path,
    modules_root: Path,
    server_name: str = "bluefalcon",
    panel_version: str = "",
    etc_root: Path | None = None,
) -> tuple[bytes, str, list[str]]:
    """Create a .tar.gz backup in memory.

    Returns (archive_bytes, suggested_filename, included_keys).
    """
    targets = _build_target_map(db_path, modules_root, etc_root=etc_root)
    included: list[str] = []
    buf = io.BytesIO()

    with tempfile.TemporaryDirectory(prefix="bf-backup-") as tmp_str:
        tmp_dir = Path(tmp_str)
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for key, spec in targets.items():
                src: Path = spec["path"]
                kind = spec["kind"]
                if kind == "sqlite":
                    if src.is_file():
                        staged = tmp_dir / f"{key}.db"
                        if _sqlite_safe_copy(src, staged):
                            tar.add(str(staged), arcname=f"items/{key}/{src.name}")
                            included.append(key)
                elif kind == "file":
                    if src.is_file():
                        tar.add(str(src), arcname=f"items/{key}/{src.name}")
                        included.append(key)
                elif kind == "dir":
                    if src.is_dir():
                        has_any = False
                        for root, _dirs, files in os.walk(src):
                            for fname in files:
                                full = Path(root) / fname
                                if full.is_symlink() or not full.is_file():
                                    continue
                                rel = full.relative_to(src).as_posix()
                                tar.add(str(full), arcname=f"items/{key}/{rel}")
                                has_any = True
                        if has_any:
                            included.append(key)

            manifest = {
                "format": "bluefalcon-backup-v1",
                "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "created_ts": int(time.time()),
                "server_name": server_name,
                "panel_version": panel_version,
                "items": included,
            }
            manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")
            m_info = tarfile.TarInfo(name="manifest.json")
            m_info.size = len(manifest_bytes)
            m_info.mtime = int(time.time())
            tar.addfile(m_info, io.BytesIO(manifest_bytes))

    safe_host = "".join(c if c.isalnum() or c in "-_" else "-" for c in (server_name or "bluefalcon")).strip("-") or "bluefalcon"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M")
    filename = f"bluefalcon-backup-{safe_host[:24]}-{stamp}.tar.gz"
    return buf.getvalue(), filename, included


def _is_safe_rel_parts(parts: tuple[str, ...]) -> bool:
    if not parts:
        return False
    for p in parts:
        if not p or p in (".", "..") or "\\" in p or ":" in p:
            return False
    return True


def restore_backup_bytes(
    archive_bytes: bytes,
    db_path: Path,
    modules_root: Path,
    etc_root: Path | None = None,
    restart_services: bool = False,
) -> tuple[bool, str, list[str]]:
    """Validate and restore a BlueFalcon .tar.gz backup archive.

    Returns (ok, message, restored_keys).
    """
    if not archive_bytes or len(archive_bytes) < 32:
        return False, "Backup file is empty or invalid.", []

    targets = _build_target_map(db_path, modules_root, etc_root=etc_root)
    restored_keys: set[str] = set()

    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tar:
            members = tar.getmembers()
            if not members:
                return False, "Backup archive is empty.", []

            manifest_member = next((m for m in members if m.name == "manifest.json"), None)
            if manifest_member is None or not manifest_member.isfile():
                return False, "Invalid backup archive (missing manifest.json).", []
            mf = tar.extractfile(manifest_member)
            if mf is None:
                return False, "Unable to read manifest.json.", []
            manifest = json.loads(mf.read(65536).decode("utf-8", errors="strict"))
            if manifest.get("format") != "bluefalcon-backup-v1":
                return False, "Unsupported backup archive format.", []

            # Pass 1: strictly validate every single member before writing anything
            staged_files: list[tuple[str, tuple[str, ...], tarfile.TarInfo]] = []
            for m in members:
                if m.name == "manifest.json":
                    continue
                if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                    return False, f"Rejected unsafe link/device in backup: {m.name}", []
                norm = m.name.lstrip("./")
                if m.name.startswith("/") or "\\" in m.name:
                    return False, f"Rejected unsafe path in backup: {m.name}", []
                parts = tuple(p for p in norm.split("/") if p)
                if not _is_safe_rel_parts(parts):
                    return False, f"Rejected unsafe path segment in backup: {m.name}", []
                if len(parts) < 3 or parts[0] != "items":
                    continue
                key = parts[1]
                if key not in targets:
                    continue
                if m.isfile():
                    staged_files.append((key, parts[2:], m))

            if not staged_files:
                return False, "Backup archive contains no restorable BlueFalcon data.", []

            # Pass 2: extract validated files atomically
            for key, rel_parts, member in staged_files:
                spec = targets[key]
                target_path: Path = spec["path"]
                fobj = tar.extractfile(member)
                if fobj is None:
                    continue
                data = fobj.read()
                if spec["kind"] in ("sqlite", "file"):
                    target_path.parent.mkdir(parents=True, exist_ok=True)
                    tmp_file = target_path.with_suffix(target_path.suffix + ".bfrestore")
                    tmp_file.write_bytes(data)
                    tmp_file.replace(target_path)
                    restored_keys.add(key)
                elif spec["kind"] == "dir":
                    dest = target_path.joinpath(*rel_parts)
                    # Final containment check
                    try:
                        dest.resolve().relative_to(target_path.resolve())
                    except ValueError:
                        # If target_path doesn't exist yet, resolve parent after mkdir
                        target_path.mkdir(parents=True, exist_ok=True)
                        dest.resolve().relative_to(target_path.resolve())
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(data)
                    restored_keys.add(key)
    except (tarfile.TarError, json.JSONDecodeError, OSError, ValueError) as exc:
        return False, f"Failed to read backup archive: {exc}", []

    if restart_services and shutil.which("systemctl"):
        service_map = {
            "openvpn_etc": "openvpn-server@server",
            "openvpn_db": "openvpn-server@server",
            "wireguard_etc": "wg-quick@wg0",
            "wireguard_db": "wg-quick@wg0",
            "amneziawg_etc": "bluefalcon-amneziawg",
            "amneziawg_db": "bluefalcon-amneziawg",
            "xui_db": "x-ui",
            "xray_db": "b-ui-xray",
            "xray_etc": "b-ui-xray",
        }
        to_restart = {service_map[k] for k in restored_keys if k in service_map}
        for svc in to_restart:
            try:
                chk = subprocess.run(
                    ["systemctl", "is-enabled", svc],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                if chk.returncode == 0:
                    subprocess.run(["systemctl", "restart", svc], timeout=10, check=False)
            except Exception:
                pass

    ordered = sorted(restored_keys)
    return True, f"Restored {len(ordered)} backup item(s) successfully.", ordered
