"""Read-only 3X-UI SQLite inspector and safe metadata helpers for BlueFalcon Xray Server."""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

DEFAULT_XUI_DB = Path(os.environ.get("BF_XUI_DB_PATH", "/etc/x-ui/x-ui.db"))
MODULE_DIR = Path(__file__).resolve().parent.parent
META_FILE = Path(os.environ.get("BF_XRAY_META_PATH", str(MODULE_DIR / "data" / "meta.json")))


def load_meta(meta_path: Path = META_FILE) -> dict[str, Any]:
    if not meta_path.is_file():
        return {}
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8", errors="ignore"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_meta(updates: dict[str, Any], meta_path: Path = META_FILE) -> dict[str, Any]:
    data = load_meta(meta_path)
    data.update(updates)
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    meta_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return data


def read_xui_settings(db_path: Path = DEFAULT_XUI_DB) -> dict[str, Any]:
    """Read key 3X-UI panel settings cleanly from `/etc/x-ui/x-ui.db`."""
    info: dict[str, Any] = {
        "is_installed": db_path.is_file(),
        "port": 2053,
        "web_base_path": "/bluefalcon/",
        "web_domain": "",
        "cert_file": "",
        "key_file": "",
        "remark_template": "{{INBOUND}}",
    }
    if not db_path.is_file():
        return info
    try:
        conn = sqlite3.connect(str(db_path), timeout=2.0)
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
        conn.close()
        kv = {str(k): str(v or "") for k, v in rows}
        if kv.get("webPort", "").isdigit():
            info["port"] = int(kv["webPort"])
        if "webBasePath" in kv:
            bp = kv["webBasePath"].strip()
            if bp and not bp.startswith("/"):
                bp = "/" + bp
            if bp and not bp.endswith("/"):
                bp = bp + "/"
            info["web_base_path"] = bp or "/"
        info["web_domain"] = kv.get("webDomain", "").strip()
        info["cert_file"] = kv.get("webCertFile", "").strip()
        info["key_file"] = kv.get("webKeyFile", "").strip()
        if "remarkTemplate" in kv:
            info["remark_template"] = kv["remarkTemplate"]
        elif "remarkModel" in kv:
            info["remark_template"] = kv["remarkModel"]
    except Exception:  # noqa: BLE001
        pass
    return info


def _upsert_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    row = conn.execute("SELECT id FROM settings WHERE key = ?", (key,)).fetchone()
    if row is None:
        conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)", (key, value))
    else:
        conn.execute("UPDATE settings SET value = ? WHERE key = ?", (value, key))


def apply_remark_model_inbound_only(db_path: Path = DEFAULT_XUI_DB) -> str:
    """Set 3X-UI v3's `remarkTemplate` to `{{INBOUND}}` (and update legacy `remarkModel` if present)."""
    if not db_path.is_file():
        return "{{INBOUND}}"
    try:
        conn = sqlite3.connect(str(db_path), timeout=3.0)
        _upsert_setting(conn, "remarkTemplate", "{{INBOUND}}")
        legacy = conn.execute("SELECT value FROM settings WHERE key = 'remarkModel'").fetchone()
        if legacy is not None:
            existing = str(legacy[0] or "")
            legacy_val = "-i" if (existing.startswith("-") and "{{" not in existing) else "{{INBOUND}}"
            _upsert_setting(conn, "remarkModel", legacy_val)
        conn.commit()
        conn.close()
        return "{{INBOUND}}"
    except Exception:  # noqa: BLE001
        return "{{INBOUND}}"


def apply_domain_ssl_settings(
    domain: str,
    cert_file: str,
    key_file: str,
    db_path: Path = DEFAULT_XUI_DB,
    meta_path: Path = META_FILE,
) -> bool:
    """Apply Domain & Let's Encrypt cert to both 3X-UI Panel (web*) and Subscription Server (sub*)."""
    if not db_path.is_file():
        return False
    try:
        conn = sqlite3.connect(str(db_path), timeout=3.0)
        for k, v in (
            ("webDomain", domain),
            ("webCertFile", cert_file),
            ("webKeyFile", key_file),
            ("subDomain", domain),
            ("subCertFile", cert_file),
            ("subKeyFile", key_file),
        ):
            _upsert_setting(conn, k, v)
        conn.commit()
        conn.close()
        save_meta({"domain": domain}, meta_path=meta_path)
        return True
    except Exception:  # noqa: BLE001
        return False


def list_inbounds(db_path: Path = DEFAULT_XUI_DB) -> list[dict[str, Any]]:
    """Return all configured 3X-UI inbounds with client counts and traffic totals."""
    if not db_path.is_file():
        return []
    inbounds: list[dict[str, Any]] = []
    try:
        conn = sqlite3.connect(str(db_path), timeout=2.0)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, remark, protocol, port, enable, up, down, settings, stream_settings FROM inbounds ORDER BY id ASC"
        ).fetchall()
        # 3X-UI v3.x tracks unified clients in a `client_inbounds` join table
        join_counts: dict[int, int] = {}
        try:
            has_join = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='client_inbounds'"
            ).fetchone()
            if has_join:
                for jrow in conn.execute(
                    "SELECT inbound_id, COUNT(*) AS cnt FROM client_inbounds GROUP BY inbound_id"
                ).fetchall():
                    join_counts[int(jrow[0])] = int(jrow[1])
        except Exception:  # noqa: BLE001
            pass
        conn.close()
        for r in rows:
            client_count = 0
            try:
                st_json = json.loads(r["settings"] or "{}")
                clients = st_json.get("clients")
                if isinstance(clients, list):
                    client_count = len(clients)
            except (ValueError, TypeError):
                pass
            client_count = max(client_count, join_counts.get(int(r["id"]), 0))

            security = ""
            network = ""
            try:
                ss_json = json.loads(r["stream_settings"] or "{}")
                security = str(ss_json.get("security") or "")
                network = str(ss_json.get("network") or "")
            except (ValueError, TypeError):
                pass

            up_b = int(r["up"] or 0)
            down_b = int(r["down"] or 0)
            inbounds.append(
                {
                    "id": int(r["id"]),
                    "remark": str(r["remark"] or f"Inbound {r['id']}"),
                    "protocol": str(r["protocol"] or "unknown").lower(),
                    "port": int(r["port"] or 0),
                    "enable": bool(r["enable"]),
                    "up": up_b,
                    "down": down_b,
                    "total": up_b + down_b,
                    "client_count": client_count,
                    "security": security,
                    "network": network,
                }
            )
    except Exception:  # noqa: BLE001
        pass
    return inbounds


def get_active_ports(db_path: Path = DEFAULT_XUI_DB) -> dict[str, list[int]]:
    """Return active TCP and UDP ports used by 3X-UI panel + enabled inbounds (for UFW & conflict checks)."""
    tcp_ports: set[int] = set()
    udp_ports: set[int] = set()
    if not db_path.is_file():
        return {"tcp": [], "udp": []}
    st = read_xui_settings(db_path)
    if st["port"]:
        tcp_ports.add(int(st["port"]))
    for inb in list_inbounds(db_path):
        if not inb["enable"] or not inb["port"]:
            continue
        p = int(inb["port"])
        proto = inb["protocol"]
        net = inb["network"]
        if proto in {"hysteria", "hysteria2", "wireguard"} or net in {"hysteria", "quic", "kcp"}:
            udp_ports.add(p)
        elif proto in {"dokodemo-door", "shadowsocks"}:
            tcp_ports.add(p)
            udp_ports.add(p)
        else:
            tcp_ports.add(p)
    return {"tcp": sorted(tcp_ports), "udp": sorted(udp_ports)}


def count_unique_clients(db_path: Path = DEFAULT_XUI_DB, inbounds: list[dict[str, Any]] | None = None) -> int:
    """Count unique clients from 3X-UI v3 `clients` table (falling back to embedded inbound counts on v2)."""
    if db_path.is_file():
        try:
            conn = sqlite3.connect(str(db_path), timeout=2.0)
            has_clients = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='clients'"
            ).fetchone()
            if has_clients:
                row = conn.execute("SELECT COUNT(*) FROM clients").fetchone()
                conn.close()
                return int(row[0]) if row else 0
            conn.close()
        except Exception:  # noqa: BLE001
            pass
    inb_list = inbounds if inbounds is not None else list_inbounds(db_path)
    return sum(int(i.get("client_count") or 0) for i in inb_list)


def get_service_state(db_path: Path = DEFAULT_XUI_DB, meta_path: Path = META_FILE) -> dict[str, Any]:
    st = read_xui_settings(db_path)
    meta = load_meta(meta_path)
    inbounds = list_inbounds(db_path)
    total_clients = count_unique_clients(db_path, inbounds)

    xui_running = False
    if shutil.which("systemctl"):
        xui_running = (
            subprocess.run(
                ["systemctl", "is-active", "--quiet", "x-ui"], check=False
            ).returncode
            == 0
        )

    xray_ver = ""
    bin_dir = Path("/usr/local/x-ui/bin")
    if bin_dir.is_dir():
        for cand in sorted(bin_dir.glob("xray-linux-*")):
            if os.access(cand, os.X_OK):
                try:
                    res = subprocess.run(
                        [str(cand), "version"],
                        capture_output=True,
                        text=True,
                        timeout=3,
                        check=False,
                    )
                    m = re.search(r"Xray\s+([0-9]+\.[0-9]+\.[0-9]+)", res.stdout or "")
                    if m:
                        xray_ver = f"v{m.group(1)}"
                        break
                except Exception:  # noqa: BLE001
                    pass

    domain = str(st.get("web_domain") or meta.get("domain") or "").strip()
    ssl_enabled = bool(st["cert_file"] and st["key_file"] and Path(st["cert_file"]).is_file())
    host = domain if (ssl_enabled and domain) else str(meta.get("public_ip") or "")
    scheme = "https" if ssl_enabled else "http"
    base_path = st["web_base_path"]
    access_url = f"{scheme}://{host}:{st['port']}{base_path}" if host else ""

    return {
        "is_installed": st["is_installed"],
        "running": xui_running,
        "port": st["port"],
        "web_base_path": base_path,
        "domain": domain,
        "ssl_enabled": ssl_enabled,
        "cert_file": st["cert_file"],
        "key_file": st["key_file"],
        "access_url": access_url,
        "xray_version": xray_ver or "unknown",
        "inbounds": inbounds,
        "inbound_count": len(inbounds),
        "client_count": total_clients,
    }


def _cli_main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Usage: python3 -m core.xui_db <get|ports|set-remark|save-meta>")
        return 2
    cmd = argv[1].strip().lower()
    if cmd == "get":
        st = get_service_state()
        key = argv[2] if len(argv) > 2 else ""
        if key:
            print(st.get(key, ""))
        else:
            print(json.dumps(st, indent=2))
        return 0
    if cmd == "ports":
        p = get_active_ports()
        for t in p["tcp"]:
            print(f"{t}/tcp")
        for u in p["udp"]:
            print(f"{u}/udp")
        return 0
    if cmd == "set-remark":
        print(apply_remark_model_inbound_only())
        return 0
    if cmd == "save-meta" and len(argv) >= 4:
        save_meta({argv[2]: argv[3]})
        return 0
    if cmd == "apply-ssl" and len(argv) >= 5:
        ok = apply_domain_ssl_settings(argv[2], argv[3], argv[4])
        return 0 if ok else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(_cli_main(sys.argv))
