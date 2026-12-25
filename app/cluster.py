"""BlueFalcon UI Multi-Server Cluster, Sub-Server Proxy, SSH Deployer & Bulk Operations."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
from urllib.parse import urlsplit
import urllib.request
import uuid
from typing import Any

from flask import Response, current_app, request

from .db import get_connection, get_raw_setting, get_settings, set_setting

BUI_REPO_URL = "https://github.com/bluefalcon2270/b-ui.git"
DEFAULT_SUBSERVER_PORT = 2020

# Routes that ALWAYS execute on the Main Server (never proxied to a Sub-Server)
GLOBAL_EXACT_PATHS = {
    "/",
    "/login",
    "/logout",
    "/setup",
    "/users",
    "/servers",
    "/preferences",
    "/store",
}
GLOBAL_PREFIXES = (
    "/users/",
    "/api/users",
    "/servers/",
    "/api/servers",
    "/api/cluster/",
    "/api/fleet/",
    "/openvpn",
    "/wireguard",
    "/amneziawg",
    "/warp",
    "/telegram",
    "/preferences/",
    "/api/panel/",
    "/api/auth/",
    "/api/backup",
    "/api/telegram",
    "/api/ui/",
    "/ui/",
    "/static/",
    "/sub/",
    "/_portal",
    "/qr-dl/",
    "/status/",
)

# Per-server prefixes that transparently proxy to the active Sub-Server
PER_SERVER_PREFIXES = (
    "/dashboard",
    "/essentials",
    "/xray",
    "/plugin-error/",
    "/api/telemetry",
    "/api/system",
    "/api/store/action",
    "/api/terminal",
    "/api/tools/",
)

_jobs_lock = threading.Lock()
_deploy_jobs: dict[str, dict[str, Any]] = {}
_bulk_jobs: dict[str, dict[str, Any]] = {}
_mtu_lock = threading.Lock()
_mtu_cache: dict[str, bool] = {}
_bind_lock = threading.Lock()
_bind_cache: dict[str, bool] = {}


def is_per_server_path(path: str) -> bool:
    """Return True if `path` should route to the selected Sub-Server when one is active."""
    p = "/" + (path or "").lstrip("/")
    if p in GLOBAL_EXACT_PATHS:
        return False
    for pref in GLOBAL_PREFIXES:
        if p == pref or p.startswith(pref):
            return False
    for pref in PER_SERVER_PREFIXES:
        if p == pref or p.startswith(pref):
            return True
    return False


# ---------------------------------------------------------------------------
# Encryption helpers for Saved SSH Identities in panel.db
# ---------------------------------------------------------------------------


def _crypto_key_bytes(db_path: Path) -> bytes:
    sk = get_raw_setting(db_path, "secret_key", "") or "bluefalcon-default-cluster-key"
    return hashlib.sha256(f"bf-cluster-ssh:{sk}".encode("utf-8")).digest()


def encrypt_secret(plaintext: str, db_path: Path) -> str:
    if not plaintext:
        return ""
    key = _crypto_key_bytes(db_path)
    nonce = secrets.token_bytes(16)
    raw = plaintext.encode("utf-8")
    out = bytearray(len(raw))
    counter = 0
    pos = 0
    while pos < len(raw):
        block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        take = min(len(block), len(raw) - pos)
        for i in range(take):
            out[pos + i] = raw[pos + i] ^ block[i]
        pos += take
        counter += 1
    mac = hmac.new(key, nonce + bytes(out), hashlib.sha256).digest()[:16]
    return "bf1:" + base64.urlsafe_b64encode(nonce + mac + bytes(out)).decode("ascii")


def decrypt_secret(ciphertext: str, db_path: Path) -> str:
    s = (ciphertext or "").strip()
    if not s:
        return ""
    if not s.startswith("bf1:"):
        return s
    try:
        blob = base64.urlsafe_b64decode(s[4:].encode("ascii"))
        if len(blob) < 32:
            return ""
        nonce, mac, enc = blob[:16], blob[16:32], blob[32:]
        key = _crypto_key_bytes(db_path)
        exp_mac = hmac.new(key, nonce + enc, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(mac, exp_mac):
            return ""
        out = bytearray(len(enc))
        counter = 0
        pos = 0
        while pos < len(enc):
            block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
            take = min(len(block), len(enc) - pos)
            for i in range(take):
                out[pos + i] = enc[pos + i] ^ block[i]
            pos += take
            counter += 1
        return bytes(out).decode("utf-8", errors="ignore")
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Xray Bridge (keeps unified /sub/<token> & legacy nodes seamlessly synced)
# ---------------------------------------------------------------------------


def _resolve_xray_paths(app_config: dict[str, Any] | None = None) -> tuple[Path | None, Path | None]:
    cfg = app_config or {}
    mroot = Path(cfg.get("BF_MODULES_ROOT") or (Path(__file__).resolve().parents[1] / "engines"))
    xdir = mroot / "xray"
    if not (xdir / "core" / "db.py").is_file():
        alt = Path(__file__).resolve().parents[1] / "engines" / "xray"
        if (alt / "core" / "db.py").is_file():
            xdir = alt
        else:
            return None, None
    xdb = Path(cfg.get("BF_XRAY_DB_PATH") or (mroot / "xray" / "data" / "xray.db"))
    return xdir, xdb


def _load_xray_modules(app_config: dict[str, Any] | None = None) -> dict[str, Any] | None:
    xdir, xdb = _resolve_xray_paths(app_config)
    if not xdir or not xdb:
        return None
    parent = str(xdir.parent)
    if parent not in sys.path:
        sys.path.insert(0, parent)
    try:
        from xray.core import db as xdb_mod, nodes as xnodes_mod, sni_catalog as xsni_mod, ssh_deploy as xssh_mod, watchdog as xwd_mod  # type: ignore[import-not-found]
        return {"dir": xdir, "db_path": xdb, "db": xdb_mod, "nodes": xnodes_mod, "sni": xsni_mod, "ssh": xssh_mod, "wd": xwd_mod}
    except Exception:
        try:
            from engines.xray.core import db as xdb_mod, nodes as xnodes_mod, sni_catalog as xsni_mod, ssh_deploy as xssh_mod, watchdog as xwd_mod
            return {"dir": xdir, "db_path": xdb, "db": xdb_mod, "nodes": xnodes_mod, "sni": xsni_mod, "ssh": xssh_mod, "wd": xwd_mod}
        except Exception:
            return None


def _import_xray_identities_and_nodes(db_path: Path, app_config: dict[str, Any] | None = None) -> None:
    """One-way safe import of existing Xray SSH identities and legacy nodes into panel.db."""
    xm = _load_xray_modules(app_config)
    if not xm or not xm["db_path"].is_file():
        return
    try:
        x_idents = xm["db"].list_ssh_identities(xm["db_path"])
    except Exception:
        x_idents = []

    conn = get_connection(db_path)
    try:
        existing_labels = {r["label"] for r in conn.execute("SELECT label FROM ssh_identities").fetchall()}
        ident_id_map: dict[int, int] = {}
        for xi in x_idents:
            lbl = str(xi.get("label") or "").strip()
            if not lbl:
                continue
            if lbl not in existing_labels:
                try:
                    full_xi = xm["db"].get_ssh_identity(int(xi["id"]), include_secret=True, db_path=xm["db_path"])
                except Exception:
                    full_xi = None
                if full_xi:
                    cur = conn.execute(
                        """
                        INSERT INTO ssh_identities (label, username, auth_type, secret_enc, passphrase_enc, created_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            lbl,
                            str(full_xi.get("username") or "root"),
                            str(full_xi.get("auth_type") or "password"),
                            encrypt_secret(str(full_xi.get("secret") or ""), db_path),
                            encrypt_secret(str(full_xi.get("passphrase") or ""), db_path),
                            int(full_xi.get("created_at") or time.time()),
                        ),
                    )
                    ident_id_map[int(xi["id"])] = int(cur.lastrowid)
                    existing_labels.add(lbl)
            else:
                row = conn.execute("SELECT id FROM ssh_identities WHERE label = ?", (lbl,)).fetchone()
                if row:
                    ident_id_map[int(xi["id"])] = int(row["id"])

        try:
            x_nodes = xm["db"].list_nodes(xm["db_path"])
        except Exception:
            x_nodes = []

        existing_xids = {
            int(r["xray_node_id"])
            for r in conn.execute("SELECT xray_node_id FROM servers WHERE xray_node_id IS NOT NULL").fetchall()
        }
        existing_hosts = {
            str(r["host"]).strip().lower()
            for r in conn.execute("SELECT host FROM servers").fetchall()
        }
        for xn in x_nodes:
            xid = int(xn["id"])
            host = str(xn.get("host") or "").strip()
            if not host or xid in existing_xids or host.lower() in existing_hosts:
                continue
            mapped_ident = ident_id_map.get(int(xn["identity_id"])) if xn.get("identity_id") else None
            conn.execute(
                """
                INSERT INTO servers (
                    name, host, ssh_port, panel_port, cluster_token, server_type, enabled,
                    country, country_code, city, region, identity_id, status, version,
                    installed_tools_json, last_error, last_seen, xray_node_id,
                    filter_status, filter_detail, filter_last_checked, created_at
                ) VALUES (?, ?, ?, ?, ?, 'legacy_agent', ?, ?, ?, ?, ?, ?, ?, ?, '["xray"]', ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(xn.get("name") or host),
                    host,
                    int(xn.get("ssh_port") or 22),
                    int(xn.get("agent_port") or 2096),
                    str(xn.get("api_token") or ""),
                    int(xn.get("enabled", 1)),
                    str(xn.get("country") or ""),
                    str(xn.get("country_code") or ""),
                    str(xn.get("city") or ""),
                    str(xn.get("region") or "Global"),
                    mapped_ident,
                    str(xn.get("status") or "online"),
                    "agent",
                    str(xn.get("last_error") or ""),
                    int(xn.get("last_seen") or 0),
                    xid,
                    str(xn.get("iran_status") or "unknown"),
                    str(xn.get("iran_detail") or ""),
                    int(xn.get("iran_last_checked") or 0),
                    int(xn.get("created_at") or time.time()),
                ),
            )
            existing_xids.add(xid)
            existing_hosts.add(host.lower())
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Saved SSH Identities CRUD
# ---------------------------------------------------------------------------


def list_ssh_identities(db_path: Path, app_config: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    _import_xray_identities_and_nodes(db_path, app_config)
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            "SELECT id, label, username, auth_type, created_at FROM ssh_identities ORDER BY label COLLATE NOCASE ASC"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_ssh_identity(db_path: Path, identity_id: int, include_secret: bool = False) -> dict[str, Any] | None:
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM ssh_identities WHERE id = ?", (int(identity_id),)).fetchone()
        if not row:
            return None
        d = dict(row)
        if include_secret:
            d["secret"] = decrypt_secret(d.pop("secret_enc", ""), db_path)
            d["passphrase"] = decrypt_secret(d.pop("passphrase_enc", ""), db_path)
        else:
            d.pop("secret_enc", None)
            d.pop("passphrase_enc", None)
        return d
    finally:
        conn.close()


def create_ssh_identity(
    db_path: Path,
    label: str,
    username: str,
    auth_type: str,
    secret: str,
    passphrase: str = "",
) -> dict[str, Any]:
    clean_lbl = (label or "").strip()[:48]
    clean_user = (username or "root").strip()[:32] or "root"
    atype = (auth_type or "password").strip().lower()
    if atype not in {"password", "key"}:
        atype = "password"
    if not clean_lbl:
        raise ValueError("Identity label is required.")
    if not (secret or "").strip():
        raise ValueError("Password or SSH private key is required.")
    conn = get_connection(db_path)
    try:
        existing = conn.execute("SELECT id FROM ssh_identities WHERE lower(label) = lower(?)", (clean_lbl,)).fetchone()
        if existing:
            raise ValueError(f"Identity '{clean_lbl}' already exists.")
        cur = conn.execute(
            """
            INSERT INTO ssh_identities (label, username, auth_type, secret_enc, passphrase_enc, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                clean_lbl,
                clean_user,
                atype,
                encrypt_secret(secret, db_path),
                encrypt_secret(passphrase, db_path),
                int(time.time()),
            ),
        )
        conn.commit()
        return get_ssh_identity(db_path, int(cur.lastrowid), include_secret=False) or {}
    finally:
        conn.close()


def delete_ssh_identity(db_path: Path, identity_id: int) -> bool:
    conn = get_connection(db_path)
    try:
        cur = conn.execute("DELETE FROM ssh_identities WHERE id = ?", (int(identity_id),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Servers CRUD
# ---------------------------------------------------------------------------


def _row_to_server(row: Any, include_token: bool = False) -> dict[str, Any]:
    d = dict(row)
    try:
        tools = json.loads(d.get("installed_tools_json") or "[]")
        if not isinstance(tools, list):
            tools = []
    except Exception:
        tools = []
    d["installed_tools"] = [str(x) for x in tools]
    d.pop("installed_tools_json", None)
    d.setdefault("ipv6", "")
    d.setdefault("panel_username", "")
    d.setdefault("panel_secret_path", "admin")
    d["has_panel_password"] = bool(d.get("panel_password_enc"))
    d.pop("panel_password_enc", None)
    d["flag"] = country_code_to_flag(str(d.get("country_code") or ""))
    if not include_token:
        d.pop("cluster_token", None)
    return d


def list_servers(
    db_path: Path,
    app_config: dict[str, Any] | None = None,
    include_tokens: bool = False,
) -> list[dict[str, Any]]:
    _import_xray_identities_and_nodes(db_path, app_config)
    conn = get_connection(db_path)
    try:
        rows = conn.execute("SELECT * FROM servers ORDER BY id ASC").fetchall()
        return [_row_to_server(r, include_token=include_tokens) for r in rows]
    finally:
        conn.close()


def get_server(
    db_path: Path,
    server_id: int,
    include_token: bool = False,
    app_config: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    _import_xray_identities_and_nodes(db_path, app_config)
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM servers WHERE id = ?", (int(server_id),)).fetchone()
        return _row_to_server(row, include_token=include_token) if row else None
    finally:
        conn.close()


def create_server(db_path: Path, data: dict[str, Any]) -> dict[str, Any]:
    host = str(data.get("host") or "").strip()
    if not host:
        raise ValueError("Server host/IP is required.")
    name = str(data.get("name") or host).strip()[:64]
    token = str(data.get("cluster_token") or "").strip() or secrets.token_urlsafe(32)
    tools = data.get("installed_tools") if isinstance(data.get("installed_tools"), list) else []
    conn = get_connection(db_path)
    try:
        cur = conn.execute(
            """
            INSERT INTO servers (
                name, host, ssh_port, panel_port, cluster_token, server_type, enabled,
                country, country_code, city, region, identity_id, status, version,
                installed_tools_json, last_error, last_seen, xray_node_id,
                filter_status, filter_detail, filter_last_checked, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                name,
                host,
                int(data.get("ssh_port") or 22),
                int(data.get("panel_port") or DEFAULT_SUBSERVER_PORT),
                token,
                str(data.get("server_type") or "subserver"),
                1 if data.get("enabled", 1) else 0,
                str(data.get("country") or ""),
                str(data.get("country_code") or ""),
                str(data.get("city") or ""),
                str(data.get("region") or "Global"),
                int(data["identity_id"]) if data.get("identity_id") else None,
                str(data.get("status") or "online"),
                str(data.get("version") or ""),
                json.dumps(tools),
                str(data.get("last_error") or ""),
                int(data.get("last_seen") or time.time()),
                int(data["xray_node_id"]) if data.get("xray_node_id") else None,
                str(data.get("filter_status") or "unknown"),
                str(data.get("filter_detail") or ""),
                int(data.get("filter_last_checked") or 0),
                int(time.time()),
            ),
        )
        conn.commit()
        return get_server(db_path, int(cur.lastrowid), include_token=True) or {}
    finally:
        conn.close()


def update_server(db_path: Path, server_id: int, updates: dict[str, Any]) -> dict[str, Any] | None:
    allowed = {
        "name",
        "host",
        "ssh_port",
        "panel_port",
        "cluster_token",
        "server_type",
        "enabled",
        "country",
        "country_code",
        "city",
        "region",
        "identity_id",
        "status",
        "version",
        "last_error",
        "last_seen",
        "xray_node_id",
        "filter_status",
        "filter_detail",
        "filter_last_checked",
        "ipv6",
        "panel_username",
        "panel_password_enc",
        "panel_secret_path",
    }
    clean: dict[str, Any] = {}
    for k, v in updates.items():
        if k == "installed_tools" and isinstance(v, list):
            clean["installed_tools_json"] = json.dumps([str(x) for x in v])
        elif k in allowed:
            clean[k] = v
    if not clean:
        return get_server(db_path, server_id, include_token=True)
    conn = get_connection(db_path)
    try:
        cols = ", ".join(f"{k} = ?" for k in clean)
        conn.execute(f"UPDATE servers SET {cols} WHERE id = ?", [*clean.values(), int(server_id)])
        conn.commit()
        return get_server(db_path, server_id, include_token=True)
    finally:
        conn.close()


def delete_server(db_path: Path, server_id: int, app_config: dict[str, Any] | None = None) -> bool:
    srv = get_server(db_path, server_id, include_token=False, app_config=app_config)
    if not srv:
        return False
    conn = get_connection(db_path)
    try:
        cur = conn.execute("DELETE FROM servers WHERE id = ?", (int(server_id),))
        conn.commit()
        deleted = cur.rowcount > 0
    finally:
        conn.close()
    # Keep Xray's linked node cleanly removed as well
    if deleted and srv.get("xray_node_id"):
        xm = _load_xray_modules(app_config)
        if xm and xm["db_path"].is_file():
            try:
                xm["db"].delete_node(int(srv["xray_node_id"]), db_path=xm["db_path"])
            except Exception:
                pass
    return deleted


def sync_server_xray_link(
    db_path: Path,
    server: dict[str, Any],
    inbounds: list[dict[str, Any]] | None = None,
    app_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Ensure a Sub-Server with Xray installed is linked in xray.db for unified /sub/<token>."""
    xm = _load_xray_modules(app_config)
    if not xm or not xm["db_path"].is_file():
        return server
    xdb = xm["db_path"]
    xnode_id = server.get("xray_node_id")
    full_srv = get_server(db_path, int(server["id"]), include_token=True) or server
    token = str(full_srv.get("cluster_token") or "")
    port = int(full_srv.get("panel_port") or DEFAULT_SUBSERVER_PORT)
    is_sub = str(full_srv.get("server_type") or "subserver") == "subserver"
    # Encode subserver token prefix so xray/core/nodes.py routes via /api/cluster/xray/... cleanly
    xray_tok = f"bfsub:{token}" if (is_sub and token and not token.startswith("bfsub:")) else token
    try:
        if xnode_id and xm["db"].get_node(int(xnode_id), xdb):
            upd: dict[str, Any] = {
                "name": full_srv["name"],
                "host": full_srv["host"],
                "agent_port": port,
                "api_token": xray_tok,
                "enabled": int(full_srv.get("enabled", 1)),
                "status": str(full_srv.get("status") or "online"),
                "country": str(full_srv.get("country") or ""),
                "country_code": str(full_srv.get("country_code") or ""),
                "city": str(full_srv.get("city") or ""),
                "region": str(full_srv.get("region") or "Global"),
            }
            if inbounds is not None:
                upd["inbounds"] = inbounds
            xm["db"].update_node(int(xnode_id), upd, db_path=xdb)
        elif is_sub or inbounds or "xray" in (full_srv.get("installed_tools") or []):
            created = xm["db"].create_node(
                {
                    "name": full_srv["name"],
                    "host": full_srv["host"],
                    "ssh_port": int(full_srv.get("ssh_port") or 22),
                    "agent_port": port,
                    "api_token": xray_tok,
                    "enabled": int(full_srv.get("enabled", 1)),
                    "country": str(full_srv.get("country") or ""),
                    "country_code": str(full_srv.get("country_code") or ""),
                    "city": str(full_srv.get("city") or ""),
                    "region": str(full_srv.get("region") or "Global"),
                    "status": str(full_srv.get("status") or "online"),
                    "inbounds": inbounds or [],
                },
                db_path=xdb,
            )
            updated = update_server(db_path, int(full_srv["id"]), {"xray_node_id": int(created["id"])})
            if updated:
                return updated
    except Exception:
        pass
    return server


def sync_all_subservers_to_xray(
    db_path: Path,
    app_config: dict[str, Any] | None = None,
) -> None:
    """Ensure every paired Sub-Server in panel.db is linked into xray.db (even if paired before Xray install)."""
    xm = _load_xray_modules(app_config)
    if not xm or not xm["db_path"].is_file():
        return
    try:
        srvs = list_servers(db_path, app_config=app_config, include_tokens=True)
    except Exception:
        return
    for srv in srvs:
        if str(srv.get("server_type") or "subserver") != "subserver":
            continue
        sync_server_xray_link(db_path, srv, inbounds=None, app_config=app_config)


# ---------------------------------------------------------------------------
# WARP-Safe Cluster HTTP Transport & Reverse Proxy
# ---------------------------------------------------------------------------


def _is_public_ipv4(host: str) -> bool:
    try:
        ip = ipaddress.IPv4Address((host or "").strip())
        return not (ip.is_loopback or ip.is_unspecified)
    except ValueError:
        return False


def _detect_native_bind_ipv4(target_host: str = "") -> str | None:
    if os.name != "posix":
        return None
    if target_host and not _is_public_ipv4(target_host):
        return None
    if not Path("/sys/class/net/wgcf").exists():
        return None
    try:
        r = subprocess.run(
            ["ip", "-4", "route", "show", "table", "main", "default"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        m_src = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)\b", r.stdout or "")
        if m_src and _is_public_ipv4(m_src.group(1)):
            return m_src.group(1)
    except Exception:
        return None
    return None


def _ensure_mtu_safe(host: str) -> None:
    h = (host or "").strip()
    if os.name != "posix" or not _is_public_ipv4(h):
        return
    with _mtu_lock:
        if h in _mtu_cache:
            return
    clamped = False
    try:
        p1500 = subprocess.run(["ping", "-c", "1", "-W", "1", "-M", "do", "-s", "1472", h], capture_output=True, timeout=2.5, check=False)
        if p1500.returncode != 0:
            p1400 = subprocess.run(["ping", "-c", "1", "-W", "1", "-M", "do", "-s", "1372", h], capture_output=True, timeout=2.5, check=False)
            subprocess.run(["sysctl", "-w", "net.ipv4.tcp_mtu_probing=1"], capture_output=True, timeout=2, check=False)
            if p1400.returncode == 0:
                rule = ["-t", "mangle", "-C", "OUTPUT", "-d", h, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", "1300"]
                if subprocess.run(["iptables", *rule], capture_output=True, timeout=2, check=False).returncode != 0:
                    add = ["-t", "mangle", "-I", "OUTPUT", "1", "-d", h, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", "1300"]
                    subprocess.run(["iptables", *add], capture_output=True, timeout=2, check=False)
                clamped = True
    except Exception:
        clamped = False
    with _mtu_lock:
        _mtu_cache[h] = clamped


def cluster_raw_request(
    server: dict[str, Any],
    method: str,
    path: str,
    body: bytes | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict[str, str], bytes, str]:
    """Low-level authenticated HTTP call to a Sub-Server (WARP-safe & MTU-safe)."""
    raw_host = str(server.get("host") or "").strip()
    port = int(server.get("panel_port") or DEFAULT_SUBSERVER_PORT)
    token = str(server.get("cluster_token") or "").strip()
    req_path = "/" + path.lstrip("/")
    headers: dict[str, str] = {
        "X-BF-Cluster-Token": token,
        "User-Agent": "BlueFalcon-UI-Cluster",
    }
    if extra_headers:
        headers.update(extra_headers)

    _ensure_mtu_safe(raw_host)
    bind_ip = _detect_native_bind_ipv4(raw_host)
    with _bind_lock:
        if _bind_cache.get(raw_host) is False:
            bind_ip = None

    attempts: list[str | None] = [bind_ip, None] if bind_ip else [None]
    last_err = ""
    for src_ip in attempts:
        conn: http.client.HTTPConnection | None = None
        try:
            conn_kwargs: dict[str, Any] = {"timeout": min(timeout, 4.5) if src_ip else timeout}
            if src_ip:
                conn_kwargs["source_address"] = (src_ip, 0)
            conn = http.client.HTTPConnection(raw_host, port, **conn_kwargs)
            conn.request(method.upper(), req_path, body=body, headers=headers)
            resp = conn.getresponse()
            raw_bytes = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            if not src_ip and bind_ip:
                with _bind_lock:
                    _bind_cache[raw_host] = False
            return int(resp.status), resp_headers, raw_bytes, ""
        except Exception as exc:
            last_err = str(exc)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    return 0, {}, b"", last_err or "Connection failed"


def cluster_json_request(
    server: dict[str, Any],
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> tuple[bool, dict[str, Any]]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = {"Accept": "application/json"}
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    status, _rh, raw, err = cluster_raw_request(server, method, path, body=body, extra_headers=hdrs, timeout=timeout)
    if status == 0:
        return False, {"ok": False, "error": err or "Sub-server unreachable"}
    try:
        parsed = json.loads(raw.decode("utf-8", errors="ignore")) if raw else {}
        if not isinstance(parsed, dict):
            parsed = {"ok": status < 400}
    except Exception:
        parsed = {"ok": status < 400, "error": f"HTTP {status}"}
    if status >= 400:
        parsed.setdefault("ok", False)
        parsed.setdefault("error", f"HTTP {status}")
        return False, parsed
    return bool(parsed.get("ok", True)), parsed


def ping_and_refresh_server(
    db_path: Path,
    server_id: int,
    app_config: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    srv = get_server(db_path, server_id, include_token=True, app_config=app_config)
    if not srv:
        return None
    if srv.get("server_type") == "legacy_agent":
        xm = _load_xray_modules(app_config)
        if xm and srv.get("xray_node_id"):
            xnode = xm["db"].get_node(int(srv["xray_node_id"]), xm["db_path"])
            if xnode:
                ref = xm["nodes"].ping_and_refresh_node(xnode, db_path=xm["db_path"])
                return update_server(
                    db_path,
                    server_id,
                    {
                        "status": str(ref.get("status") or "offline"),
                        "last_error": str(ref.get("last_error") or ""),
                        "last_seen": int(ref.get("last_seen") or 0),
                    },
                )
        return srv

    ok, res = cluster_json_request(srv, "GET", "/api/cluster/ping", timeout=8.0)
    if not ok:
        return update_server(
            db_path,
            server_id,
            {"status": "offline", "last_error": str(res.get("error") or "Unreachable")},
        )
    upd: dict[str, Any] = {
        "status": "online",
        "last_error": "",
        "last_seen": int(time.time()),
        "version": str(res.get("version") or srv.get("version") or ""),
        "installed_tools": res.get("installed_tools") if isinstance(res.get("installed_tools"), list) else srv.get("installed_tools", []),
    }
    for k in ("country", "country_code", "city", "region"):
        if res.get(k) and not srv.get(k):
            upd[k] = str(res[k])
    if res.get("ipv6") is not None:
        upd["ipv6"] = str(res.get("ipv6") or "").strip()
    if res.get("panel_secret_path") is not None:
        upd["panel_secret_path"] = str(res.get("panel_secret_path") or "").strip().strip("/")
    if res.get("admin_username") and not srv.get("panel_username"):
        upd["panel_username"] = str(res.get("admin_username") or "").strip()
    updated = update_server(db_path, server_id, upd) or srv
    if isinstance(res.get("xray_inbounds"), list):
        sync_server_xray_link(db_path, updated, inbounds=res["xray_inbounds"], app_config=app_config)
    return updated


def refresh_all_servers(db_path: Path, app_config: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    srvs = list_servers(db_path, app_config=app_config, include_tokens=False)
    if not srvs:
        return []
    with ThreadPoolExecutor(max_workers=min(8, len(srvs))) as ex:
        futs = [ex.submit(ping_and_refresh_server, db_path, int(s["id"]), app_config) for s in srvs]
        for f in as_completed(futs):
            try:
                f.result()
            except Exception:
                pass
    return list_servers(db_path, app_config=app_config, include_tokens=False)


def build_cluster_context_header(
    db_path: Path,
    active_server_id: int,
    csrf_token: str,
    base_path: str,
    theme_id: str,
    color_mode: str,
    app_config: dict[str, Any] | None = None,
    active_server_ids: list[int] | None = None,
    multi_tool_summary: dict[str, Any] | None = None,
) -> str:
    """Encode Main Server's switcher state so a proxied Sub-Server renders the exact same header."""
    srvs = list_servers(db_path, app_config=app_config, include_tokens=False)
    main_name = get_raw_setting(db_path, "server_name", "Main VPS").strip() or "Main VPS"
    compact = [
        {
            "id": int(s["id"]),
            "name": str(s["name"]),
            "host": str(s["host"]),
            "status": str(s.get("status") or "online"),
            "server_type": str(s.get("server_type") or "subserver"),
            "country_code": str(s.get("country_code") or ""),
            "city": str(s.get("city") or ""),
            "installed_tools": list(s.get("installed_tools") or []),
        }
        for s in srvs
    ]
    sel_ids = [int(x) for x in active_server_ids] if active_server_ids else [int(active_server_id)]
    payload = {
        "main_name": main_name,
        "servers": compact,
        "active_server_id": int(active_server_id),
        "active_server_ids": sel_ids,
        "multi_tool_summary": multi_tool_summary,
        "csrf_token": csrf_token,
        "base_path": base_path,
        "theme_id": theme_id,
        "color_mode": color_mode,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def parse_cluster_context_header(raw_header: str) -> dict[str, Any] | None:
    if not raw_header:
        return None
    try:
        blob = base64.urlsafe_b64decode(raw_header.encode("ascii"))
        data = json.loads(blob.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _rewrite_proxy_location(loc: str, server: dict[str, Any], script_root: str) -> str:
    """Strip any Sub-Server host/port origin from a proxied Location header and keep Main's script_root."""
    raw = (loc or "").strip()
    if not raw:
        return raw
    parts = urlsplit(raw)
    if parts.scheme in ("http", "https") and parts.netloc:
        # Always rewrite Sub-Server absolute URLs back into Main-relative paths so VPS2's IP never leaks
        sub_host = str(server.get("host") or "").strip().lower()
        target_host = (parts.hostname or "").strip().lower()
        if not sub_host or target_host == sub_host or target_host in {"127.0.0.1", "localhost"}:
            path = parts.path or "/"
            if parts.query:
                path = f"{path}?{parts.query}"
            raw = path
    if raw.startswith("/") and not raw.startswith("//"):
        if script_root and raw != script_root and not raw.startswith(script_root + "/"):
            raw = script_root + raw
    return raw


def proxy_request_to_subserver(
    server: dict[str, Any],
    ctx_b64: str,
) -> Response | None:
    """Transparently proxy the current Flask request to `server` (full b-ui Sub-Server)."""
    req_path = request.path
    qs = request.query_string.decode("utf-8", errors="ignore") if request.query_string else ""
    full_path = f"{req_path}?{qs}" if qs else req_path
    body = request.get_data() if request.method in ("POST", "PUT", "PATCH", "DELETE") else None
    fwd_headers: dict[str, str] = {
        "X-BF-Cluster-Context": ctx_b64,
        "X-BF-Proxied-By": "main",
        "Accept": request.headers.get("Accept", "*/*"),
    }
    if request.headers.get("Content-Type"):
        fwd_headers["Content-Type"] = request.headers["Content-Type"]
    if request.headers.get("X-Requested-With"):
        fwd_headers["X-Requested-With"] = request.headers["X-Requested-With"]

    status, resp_headers, raw, err = cluster_raw_request(
        server,
        request.method,
        full_path,
        body=body,
        extra_headers=fwd_headers,
        timeout=35.0,
    )
    if status == 0:
        return None

    # Follow canonical trailing-slash redirects (e.g. /essentials -> /essentials/) server-side
    # so the browser receives 200 OK directly and NEVER caches a 308 or sees the Sub-Server's IP.
    if status in (301, 308) and "location" in resp_headers:
        loc_parts = urlsplit(resp_headers["location"])
        loc_path = loc_parts.path or "/"
        if loc_path.rstrip("/") == req_path.rstrip("/") and loc_path != req_path:
            next_path = f"{loc_path}?{loc_parts.query}" if loc_parts.query else (f"{loc_path}?{qs}" if qs else loc_path)
            st2, rh2, raw2, _err2 = cluster_raw_request(
                server,
                request.method,
                next_path,
                body=body,
                extra_headers=fwd_headers,
                timeout=35.0,
            )
            if st2 != 0:
                status, resp_headers, raw = st2, rh2, raw2

    # Rewrite any remaining 3xx Location header (strip Sub-Server origin, keep /admin prefix, never emit 301/308)
    out_headers: dict[str, str] = {}
    ctype = resp_headers.get("content-type", "text/html; charset=utf-8")
    if "location" in resp_headers:
        out_headers["Location"] = _rewrite_proxy_location(resp_headers["location"], server, request.script_root or "")
        if status in (301, 308):
            status = 302
    if "content-disposition" in resp_headers:
        out_headers["Content-Disposition"] = resp_headers["content-disposition"]
    if "cache-control" in resp_headers:
        out_headers["Cache-Control"] = resp_headers["cache-control"]

    return Response(raw, status=status, headers=out_headers, content_type=ctype)


def fanout_request_to_servers(
    app: Any,
    db_path: Path,
    server_ids: list[int],
    local_fanout_secret: str,
) -> Response:
    """Universally fan out any mutating Per-Server tool request across 2+ selected servers in parallel."""
    req_path = request.path
    full_path = req_path
    if request.query_string:
        full_path = f"{full_path}?{request.query_string.decode('utf-8', errors='ignore')}"
    method = request.method.upper()
    raw_body = request.get_data()
    ctype = request.headers.get("Content-Type") or ""
    accept = request.headers.get("Accept") or "application/json"

    json_body: dict[str, Any] | None = None
    if "application/json" in ctype.lower() and raw_body:
        try:
            parsed = json.loads(raw_body.decode("utf-8", errors="ignore"))
            if isinstance(parsed, dict):
                json_body = parsed
        except Exception:
            json_body = None

    # Smart Xray Auto-SNI per Server when adding inbounds or installing Xray across multiple servers
    is_xray_auto_sni = False
    xray_op = ""
    xray_params: dict[str, Any] = {}
    if json_body is not None and method == "POST":
        if request.path.rstrip("/") == "/xray/api/inbounds":
            raw_dest = str(json_body.get("dests") or json_body.get("dest") or "").strip().lower()
            if not raw_dest or raw_dest in {"auto", "www.microsoft.com", "www.microsoft.com:443"} or str(json_body.get("auto_sni") or "0").lower() in {"1", "true", "yes", "on"}:
                is_xray_auto_sni = True
                xray_op = "xray_bulk_inbounds"
                xray_params = {
                    "count": max(1, min(10, int(json_body.get("count") or 1))),
                    "transport": str(json_body.get("transport") or "raw"),
                    "ports": str(json_body.get("ports") or json_body.get("port") or "443"),
                }
        elif request.path.rstrip("/") == "/api/store/action" and str(json_body.get("module_id") or "").lower() == "xray" and str(json_body.get("action") or "").lower() == "install":
            cfg = json_body.get("config") if isinstance(json_body.get("config"), dict) else {}
            raw_dest = str(cfg.get("dests") or cfg.get("dest") or "").strip().lower()
            if not raw_dest or raw_dest in {"auto", "www.microsoft.com", "www.microsoft.com:443"}:
                is_xray_auto_sni = True
                xray_op = "xray_install"
                xray_params = {
                    "count": max(1, min(10, int(cfg.get("count") or 1))),
                    "transport": str(cfg.get("transport") or "raw"),
                    "ports": str(cfg.get("ports") or cfg.get("port") or "443"),
                }

    all_srvs = {int(s["id"]): s for s in list_servers(db_path, app_config=app.config, include_tokens=True)}
    main_name = get_raw_setting(db_path, "server_name", "Main VPS").strip() or "Main VPS"

    ordered_targets: list[tuple[int, str, dict[str, Any] | None]] = []
    seen: set[int] = set()
    for sid in server_ids:
        si = int(sid)
        if si in seen:
            continue
        seen.add(si)
        if si == 0:
            ordered_targets.append((0, main_name, None))
        elif si in all_srvs:
            ordered_targets.append((si, str(all_srvs[si]["name"]), all_srvs[si]))

    def _exec_one(sid: int, name: str, srv: dict[str, Any] | None) -> dict[str, Any]:
        try:
            if is_xray_auto_sni:
                if sid == 0 or srv is None:
                    res = execute_local_bulk_op(
                        xray_op,
                        xray_params,
                        db_path=db_path,
                        modules_root=Path(app.config["BF_MODULES_ROOT"]),
                        app_config=app.config,
                    )
                    return {
                        "server_id": 0,
                        "name": name,
                        "ok": bool(res.get("ok")),
                        "status": 200 if res.get("ok") else 400,
                        "detail": str(res.get("message") or ("OK" if res.get("ok") else "Failed")),
                        "body": res,
                    }
                if srv.get("server_type") == "legacy_agent":
                    return {"server_id": sid, "name": name, "ok": False, "status": 409, "detail": "Upgrade to full Sub-Server first.", "body": {}}
                ok_x, res_x = cluster_json_request(srv, "POST", "/api/cluster/bulk-op", {"op": xray_op, **xray_params}, timeout=180.0)
                if ok_x and isinstance(res_x.get("inbounds"), list):
                    sync_server_xray_link(db_path, srv, inbounds=res_x["inbounds"], app_config=app.config)
                return {
                    "server_id": sid,
                    "name": name,
                    "ok": ok_x,
                    "status": 200 if ok_x else 400,
                    "detail": str(res_x.get("message") or res_x.get("error") or ("OK" if ok_x else "Failed")),
                    "body": res_x,
                }

            if sid == 0 or srv is None:
                from werkzeug.test import EnvironBuilder
                hdrs = {"X-BF-Local-Fanout": local_fanout_secret, "Accept": accept}
                if ctype:
                    hdrs["Content-Type"] = ctype
                env = EnvironBuilder(path=full_path, method=method, data=raw_body, headers=hdrs).get_environ()
                with app.request_context(env):
                    resp = app.full_dispatch_request()
                    raw_out = resp.get_data()
                    st_code = int(resp.status_code)
                parsed_out: dict[str, Any] = {}
                try:
                    p = json.loads(raw_out.decode("utf-8", errors="ignore")) if raw_out else {}
                    if isinstance(p, dict):
                        parsed_out = p
                except Exception:
                    pass
                ok_flag = st_code < 400 and bool(parsed_out.get("ok", True))
                detail = str(parsed_out.get("message") or parsed_out.get("error") or ("OK" if ok_flag else f"HTTP {st_code}"))
                return {"server_id": 0, "name": name, "ok": ok_flag, "status": st_code, "detail": detail, "body": parsed_out}

            if srv.get("server_type") == "legacy_agent":
                return {"server_id": sid, "name": name, "ok": False, "status": 409, "detail": "Upgrade to full Sub-Server first.", "body": {}}

            fwd_hdrs = {"Accept": accept, "X-BF-Proxied-By": "main"}
            if ctype:
                fwd_hdrs["Content-Type"] = ctype
            st_code, _rh, raw_out, err = cluster_raw_request(srv, method, full_path, body=raw_body, extra_headers=fwd_hdrs, timeout=45.0)
            if st_code == 0:
                return {"server_id": sid, "name": name, "ok": False, "status": 502, "detail": err or "Unreachable", "body": {}}
            parsed_out = {}
            try:
                p = json.loads(raw_out.decode("utf-8", errors="ignore")) if raw_out else {}
                if isinstance(p, dict):
                    parsed_out = p
            except Exception:
                pass
            ok_flag = st_code < 400 and bool(parsed_out.get("ok", True))
            detail = str(parsed_out.get("message") or parsed_out.get("error") or ("OK" if ok_flag else f"HTTP {st_code}"))
            # Keep installed_tools cache synced after store install/uninstall
            if ok_flag and req_path.rstrip("/") == "/api/store/action":
                try:
                    ping_and_refresh_server(db_path, sid, app_config=app.config)
                except Exception:
                    pass
            return {"server_id": sid, "name": name, "ok": ok_flag, "status": st_code, "detail": detail, "body": parsed_out}
        except Exception as exc:
            return {"server_id": sid, "name": name, "ok": False, "status": 500, "detail": str(exc), "body": {}}

    results_by_idx: dict[int, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(ordered_targets)))) as ex:
        fut_map = {ex.submit(_exec_one, sid, nm, srv): i for i, (sid, nm, srv) in enumerate(ordered_targets)}
        for fut in as_completed(fut_map):
            idx = fut_map[fut]
            results_by_idx[idx] = fut.result()

    ordered_results = [results_by_idx[i] for i in range(len(ordered_targets))]
    succeeded = sum(1 for r in ordered_results if r["ok"])
    failed = len(ordered_results) - succeeded

    primary_body: dict[str, Any] = {}
    first_ok = next((r for r in ordered_results if r["ok"] and isinstance(r.get("body"), dict) and r["body"]), None)
    if first_ok:
        primary_body = dict(first_ok["body"])
    elif ordered_results and isinstance(ordered_results[0].get("body"), dict):
        primary_body = dict(ordered_results[0]["body"])

    overall_ok = succeeded > 0
    primary_body["ok"] = overall_ok
    if overall_ok:
        primary_body["message"] = f"Applied to {succeeded}/{len(ordered_results)} servers."
    else:
        primary_body["error"] = "; ".join(f"{r['name']}: {r['detail']}" for r in ordered_results[:3]) or "Action failed on all selected servers."
    primary_body["_bf_multi"] = {
        "total": len(ordered_results),
        "succeeded": succeeded,
        "failed": failed,
        "results": [
            {"server_id": r["server_id"], "name": r["name"], "ok": r["ok"], "detail": r["detail"]}
            for r in ordered_results
        ],
    }
    status_out = 200 if overall_ok else (ordered_results[0]["status"] if ordered_results else 500)
    return Response(json.dumps(primary_body), status=status_out, content_type="application/json")


# ---------------------------------------------------------------------------
# Sub-Server SSH Deployment & Legacy Agent Upgrade
# ---------------------------------------------------------------------------

_SUBSERVER_INSTALL_TMPL = r"""
set -u
export DEBIAN_FRONTEND=noninteractive
SUDO=""
[ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && SUDO="sudo"

# Enable kernel PMTUD black-hole probing for cloud VXLAN bridges
$SUDO sysctl -w net.ipv4.tcp_mtu_probing=1 >/dev/null 2>&1 || true
printf 'net.ipv4.tcp_mtu_probing=1\n' | $SUDO tee /etc/sysctl.d/99-bf-mtu.conf >/dev/null 2>&1 || true

# Install git/curl if missing
if ! command -v curl >/dev/null 2>&1 || ! command -v git >/dev/null 2>&1; then
    $SUDO apt-get update -qq >/dev/null 2>&1 || true
    $SUDO apt-get install -y -qq curl git ca-certificates >/dev/null 2>&1 || true
fi

# Clone or update /opt/b-ui and run installer in headless Sub-Server Mode
if [ -d /opt/b-ui/.git ]; then
    $SUDO git -C /opt/b-ui fetch --all --prune >/dev/null 2>&1 || true
    $SUDO git -C /opt/b-ui reset --hard origin/main >/dev/null 2>&1 || true
else
    $SUDO rm -rf /opt/b-ui
    $SUDO git clone --depth 1 __BUI_REPO__ /opt/b-ui || exit 1
fi

$SUDO chmod +x /opt/b-ui/install.sh
$SUDO env \
    BF_NON_INTERACTIVE=1 \
    BF_NO_LAUNCH=1 \
    BF_SUBSERVER_MODE=1 \
    BF_PANEL_PORT=__PANEL_PORT__ \
    BF_CLUSTER_TOKEN='__CLUSTER_TOKEN__' \
    BF_SERVER_NAME='__SERVER_NAME__' \
    BF_PANEL_ADMIN_USER='__PANEL_USER__' \
    BF_PANEL_ADMIN_PASS='__PANEL_PASS__' \
    bash /opt/b-ui/install.sh || exit 1

echo BF_SUBSERVER_READY=1
"""


def get_server_panel_login(db_path: Path, server_id: int) -> dict[str, Any] | None:
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT id, name, host, panel_port, panel_username, panel_password_enc, panel_secret_path FROM servers WHERE id = ?",
            (int(server_id),),
        ).fetchone()
        if not row:
            return None
        d = dict(row)
        pw_enc = str(d.pop("panel_password_enc", "") or "")
        d["panel_password"] = decrypt_secret(pw_enc, db_path) if pw_enc else ""
        return d
    finally:
        conn.close()


def save_server_panel_login(
    db_path: Path,
    server_id: int,
    username: str | None = None,
    password: str | None = None,
    secret_path: str | None = None,
) -> None:
    upd: dict[str, Any] = {}
    if username is not None:
        upd["panel_username"] = username.strip()
    if password is not None:
        upd["panel_password_enc"] = encrypt_secret(password, db_path) if password else ""
    if secret_path is not None:
        upd["panel_secret_path"] = secret_path.strip().strip("/")
    if upd:
        update_server(db_path, server_id, upd)


def _resolve_ssh_auth(entry: dict[str, Any], db_path: Path) -> tuple[str, str, str, str]:
    ident_id = entry.get("identity_id")
    if ident_id:
        ident = get_ssh_identity(db_path, int(ident_id), include_secret=True)
        if ident:
            return (
                str(ident.get("username") or "root"),
                str(ident.get("auth_type") or "password"),
                str(ident.get("secret") or ""),
                str(ident.get("passphrase") or ""),
            )
    return (
        str(entry.get("username") or "root").strip() or "root",
        str(entry.get("auth_type") or "password").strip().lower(),
        str(entry.get("secret") or entry.get("password") or entry.get("private_key") or ""),
        str(entry.get("passphrase") or ""),
    )


def _run_ssh_command(
    host: str,
    ssh_port: int,
    username: str,
    auth_type: str,
    secret: str,
    passphrase: str,
    command: str,
    stdin_data: str | None = None,
    timeout: float = 240.0,
    app_config: dict[str, Any] | None = None,
) -> tuple[int, str, str]:
    """Execute a command on a remote VPS using Xray's hardened OpenSSH transport (supports key & password)."""
    xm = _load_xray_modules(app_config)
    if xm and hasattr(xm["ssh"], "run_ssh_command"):
        return xm["ssh"].run_ssh_command(
            host=host,
            port=int(ssh_port or 22),
            username=username,
            auth_type=auth_type,
            secret=secret,
            passphrase=passphrase,
            remote_cmd=command,
            stdin_data=stdin_data,
            timeout=int(timeout or 240),
        )
    return -1, "", "SSH helper module unavailable."


def check_ssh_servers_batch(
    servers: list[dict[str, Any]],
    db_path: Path,
    app_config: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Verify SSH connectivity + geo-location for 1..20 servers in parallel."""
    xm = _load_xray_modules(app_config)
    if not xm:
        return [{"host": s.get("host"), "ok": False, "error": "SSH helper unavailable"} for s in servers]

    def _one(idx: int, raw: dict[str, Any]) -> dict[str, Any]:
        host = str(raw.get("host") or "").strip()
        ssh_port = int(raw.get("ssh_port") or 22)
        if not host:
            return {"index": idx, "host": "", "ok": False, "error": "Host/IP is required."}
        username, auth_type, secret, passphrase = _resolve_ssh_auth(raw, db_path)
        if not secret:
            return {"index": idx, "host": host, "ok": False, "error": "Select a saved SSH Key or enter password/key."}
        entry = {
            "host": host,
            "ssh_port": ssh_port,
            "username": username,
            "auth_type": auth_type,
            "secret": secret,
            "passphrase": passphrase,
        }
        res = xm["ssh"].check_ssh_server(entry, db_path=xm["db_path"])
        res["index"] = idx
        return res

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(servers)))) as ex:
        futs = [ex.submit(_one, i, s) for i, s in enumerate(servers)]
        for f in as_completed(futs):
            results.append(f.result())
    results.sort(key=lambda r: int(r.get("index", 0)))
    return results


def country_code_to_flag(country_code: str) -> str:
    cc = (country_code or "").strip().upper()
    if len(cc) != 2 or not cc.isalpha():
        return ""
    return chr(0x1F1E6 + ord(cc[0]) - ord("A")) + chr(0x1F1E6 + ord(cc[1]) - ord("A"))


def format_auto_server_name(
    city: str,
    country: str,
    country_code: str,
    fallback_host: str,
    existing_names: set[str],
) -> str:
    """Format automatic server names as '<Flag> <City> 01', '02', ... (or '<City> 01' without flag)."""
    base_place = (city or "").strip() or (country or "").strip() or (fallback_host or "Server").strip()
    flag = country_code_to_flag(country_code)
    prefix = f"{flag} {base_place}" if flag else base_place
    for n in range(1, 100):
        cand = f"{prefix} {n:02d}"
        if cand not in existing_names:
            existing_names.add(cand)
            return cand
    cand = f"{prefix} {secrets.token_hex(2)}"
    existing_names.add(cand)
    return cand


def _make_unique_server_name(base: str, existing_names: set[str]) -> str:
    clean = (base or "Server").strip()
    if clean not in existing_names:
        existing_names.add(clean)
        return clean
    for n in range(2, 100):
        cand = f"{clean} {n:02d}"
        if cand not in existing_names:
            existing_names.add(cand)
            return cand
    cand = f"{clean}-{secrets.token_hex(2)}"
    existing_names.add(cand)
    return cand


def deploy_subserver_single(
    entry: dict[str, Any],
    options: dict[str, Any],
    db_path: Path,
    app_config: dict[str, Any] | None = None,
    progress_cb: Any = None,
    reserved_names: set[str] | None = None,
    existing_server_id: int | None = None,
) -> dict[str, Any]:
    """Install full BlueFalcon UI (b-ui) in Sub-Server Mode over SSH and register in panel.db."""
    def _step(stage: str, detail: str = "") -> None:
        if callable(progress_cb):
            progress_cb(stage, detail)

    host = str(entry.get("host") or "").strip()
    ssh_port = int(entry.get("ssh_port") or 22)
    panel_port = int(entry.get("panel_port") or options.get("panel_port") or DEFAULT_SUBSERVER_PORT)
    if not (1 <= panel_port <= 65535):
        panel_port = DEFAULT_SUBSERVER_PORT

    _step("checking", "Verifying SSH & location…")
    username, auth_type, secret, passphrase = _resolve_ssh_auth(entry, db_path)
    if not host or not secret:
        _step("failed", "Missing host or SSH credentials.")
        return {"ok": False, "host": host, "error": "Missing host or SSH credentials."}

    xm = _load_xray_modules(app_config)
    chk: dict[str, Any] = {"ok": True, "country": "", "country_code": "", "city": "", "region": "Global", "suggested_name": host}
    if xm:
        chk = xm["ssh"].check_ssh_server(
            {"host": host, "ssh_port": ssh_port, "username": username, "auth_type": auth_type, "secret": secret, "passphrase": passphrase},
            db_path=xm["db_path"],
        )
        if not chk.get("ok"):
            err = str(chk.get("error") or "SSH check failed.")
            _step("failed", err)
            return {"ok": False, "host": host, "error": err}

    existing_names = reserved_names if reserved_names is not None else {s["name"] for s in list_servers(db_path, app_config=app_config)}
    custom_name = str(entry.get("name") or "").strip()
    if existing_server_id:
        srv_name = custom_name or str(chk.get("suggested_name") or host)
    elif custom_name:
        srv_name = _make_unique_server_name(custom_name, existing_names)
    else:
        srv_name = format_auto_server_name(
            city=str(chk.get("city") or ""),
            country=str(chk.get("country") or ""),
            country_code=str(chk.get("country_code") or ""),
            fallback_host=host,
            existing_names=existing_names,
        )

    token = secrets.token_urlsafe(32)
    safe_name = srv_name.replace("'", "").replace('"', "").replace("\n", " ")[:48]
    req_panel_user = str(entry.get("panel_username") or options.get("panel_username") or "admin").strip() or "admin"
    req_panel_pass = str(entry.get("panel_password") or options.get("panel_password") or "").strip()
    gen_panel_pass = req_panel_pass or "admin"
    safe_puser = req_panel_user.replace("'", "").replace('"', "").replace("\n", "")[:32]
    safe_ppass = gen_panel_pass.replace("'", "").replace('"', "").replace("\n", "")[:64]

    script = (
        _SUBSERVER_INSTALL_TMPL
        .replace("__BUI_REPO__", BUI_REPO_URL)
        .replace("__PANEL_PORT__", str(panel_port))
        .replace("__CLUSTER_TOKEN__", token)
        .replace("__SERVER_NAME__", safe_name)
        .replace("__PANEL_USER__", safe_puser)
        .replace("__PANEL_PASS__", safe_ppass)
    )
    _step("installing", "Installing / linking BlueFalcon UI…")
    rc, out, err_out = _run_ssh_command(
        host=host,
        ssh_port=ssh_port,
        username=username,
        auth_type=auth_type,
        secret=secret,
        passphrase=passphrase,
        command="bash -s",
        stdin_data=script,
        timeout=300.0,
        app_config=app_config,
    )
    if rc != 0 or "BF_SUBSERVER_READY=1" not in (out or ""):
        tail = (err_out or out or "Installer exited with an error.").strip().splitlines()
        msg = tail[-1][:220] if tail else f"Installer failed (exit {rc})"
        _step("failed", msg)
        return {"ok": False, "host": host, "error": msg}

    # If the VPS already had BlueFalcon UI installed, respect its existing panel port & existing admin credentials!
    was_existing_panel = "BF_EXISTING_PANEL=1" in (out or "")
    for ln in (out or "").splitlines():
        if ln.startswith("BF_ACTUAL_PORT="):
            try:
                actual_p = int(ln.split("=", 1)[1].strip())
                if 1 <= actual_p <= 65535:
                    panel_port = actual_p
            except ValueError:
                pass

    _step("connecting", "Connecting to Sub-Server API…")
    probe_srv = {"host": host, "panel_port": panel_port, "cluster_token": token}
    ping_ok, ping_res = False, {}
    for _ in range(5):
        ping_ok, ping_res = cluster_json_request(probe_srv, "GET", "/api/cluster/ping", timeout=8.0)
        if ping_ok:
            break
        time.sleep(1.5)
    if not ping_ok:
        err = f"Installed b-ui, but port {panel_port} is unreachable: {ping_res.get('error', 'timeout')}"
        _step("failed", err)
        return {"ok": False, "host": host, "error": err}

    installed_tools = ping_res.get("installed_tools") if isinstance(ping_res.get("installed_tools"), list) else []

    # Optional post-install actions: WARP and/or Xray (with per-server VPS+Global SNI scan)
    if str(options.get("install_warp") or "0").lower() in {"1", "true", "yes", "on"}:
        _step("warp", "Installing Cloudflare WARP…")
        ok_w, res_w = cluster_json_request(probe_srv, "POST", "/api/cluster/bulk-op", {"op": "warp_install"}, timeout=150.0)
        if ok_w and "warp" not in installed_tools:
            installed_tools.append("warp")

    xray_inbounds = ping_res.get("xray_inbounds") if isinstance(ping_res.get("xray_inbounds"), list) else []
    if str(options.get("install_xray") or "0").lower() in {"1", "true", "yes", "on"}:
        _step("xray", "Installing Xray & scanning best SNIs…")
        xcount = max(1, min(10, int(options.get("xray_count") or 2)))
        ok_x, res_x = cluster_json_request(
            probe_srv,
            "POST",
            "/api/cluster/bulk-op",
            {
                "op": "xray_install",
                "count": xcount,
                "transport": str(options.get("xray_transport") or "raw"),
                "ports": str(options.get("xray_ports") or "443"),
            },
            timeout=180.0,
        )
        if ok_x:
            if "xray" not in installed_tools:
                installed_tools.append("xray")
            if isinstance(res_x.get("inbounds"), list):
                xray_inbounds = res_x["inbounds"]

    srv_payload = {
        "name": srv_name,
        "host": host,
        "ssh_port": ssh_port,
        "panel_port": panel_port,
        "cluster_token": token,
        "server_type": "subserver",
        "enabled": 1,
        "country": str(chk.get("country") or ping_res.get("country") or ""),
        "country_code": str(chk.get("country_code") or ping_res.get("country_code") or ""),
        "city": str(chk.get("city") or ping_res.get("city") or ""),
        "region": str(chk.get("region") or ping_res.get("region") or "Global"),
        "identity_id": int(entry["identity_id"]) if entry.get("identity_id") else None,
        "status": "online",
        "version": str(ping_res.get("version") or ""),
        "installed_tools": installed_tools,
        "last_error": "",
        "last_seen": int(time.time()),
        "ipv6": str(ping_res.get("ipv6") or ""),
        "panel_username": str(ping_res.get("admin_username") or safe_puser),
        "panel_secret_path": str(ping_res.get("panel_secret_path") or "admin"),
    }
    if existing_server_id:
        saved = update_server(db_path, existing_server_id, srv_payload) or {}
    else:
        saved = create_server(db_path, srv_payload)
    if saved.get("id"):
        stored_pw = "" if was_existing_panel else safe_ppass
        if stored_pw or not was_existing_panel:
            save_server_panel_login(
                db_path,
                int(saved["id"]),
                username=str(srv_payload["panel_username"]),
                password=stored_pw if stored_pw else None,
                secret_path=str(srv_payload["panel_secret_path"]),
            )

    if xray_inbounds or "xray" in installed_tools:
        saved = sync_server_xray_link(db_path, saved, inbounds=xray_inbounds, app_config=app_config)
        # Push existing unified Xray users to the new Sub-Server immediately
        if xm and xm["db_path"].is_file():
            try:
                peers = xm["db"].list_peers(xm["db_path"])
                cluster_json_request(probe_srv, "POST", "/api/cluster/xray/sync-users", {"users": peers}, timeout=12.0)
            except Exception:
                pass

    _step("done", f"Ready ({srv_name})")
    return {"ok": True, "host": host, "server": {k: v for k, v in saved.items() if k != "cluster_token"}}


def start_deploy_servers_job(
    servers: list[dict[str, Any]],
    options: dict[str, Any],
    db_path: Path,
    app_config: dict[str, Any] | None = None,
) -> str:
    job_id = uuid.uuid4().hex[:12]
    items = [
        {"index": i, "host": str(s.get("host") or "").strip(), "stage": "queued", "detail": "Waiting…", "ok": None}
        for i, s in enumerate(servers)
    ]
    with _jobs_lock:
        _deploy_jobs[job_id] = {"job_id": job_id, "done": False, "items": items, "started_at": time.time()}

    reserved = {s["name"] for s in list_servers(db_path, app_config=app_config)}
    name_lock = threading.Lock()

    def _run() -> None:
        def _worker(idx: int, entry: dict[str, Any]) -> None:
            def _cb(stage: str, detail: str) -> None:
                with _jobs_lock:
                    _deploy_jobs[job_id]["items"][idx]["stage"] = stage
                    _deploy_jobs[job_id]["items"][idx]["detail"] = detail

            with name_lock:
                local_reserved = reserved
            res = deploy_subserver_single(
                entry=entry,
                options=options,
                db_path=db_path,
                app_config=app_config,
                progress_cb=_cb,
                reserved_names=local_reserved,
                existing_server_id=int(entry["upgrade_server_id"]) if entry.get("upgrade_server_id") else None,
            )
            with _jobs_lock:
                _deploy_jobs[job_id]["items"][idx]["ok"] = bool(res.get("ok"))
                if not res.get("ok"):
                    _deploy_jobs[job_id]["items"][idx]["stage"] = "failed"
                    _deploy_jobs[job_id]["items"][idx]["detail"] = str(res.get("error") or "Failed")

        with ThreadPoolExecutor(max_workers=min(5, max(1, len(servers)))) as ex:
            futs = [ex.submit(_worker, i, s) for i, s in enumerate(servers)]
            for f in as_completed(futs):
                try:
                    f.result()
                except Exception:
                    pass
        with _jobs_lock:
            _deploy_jobs[job_id]["done"] = True

    threading.Thread(target=_run, daemon=True, name=f"bf-srv-deploy-{job_id}").start()
    return job_id


def get_deploy_job(job_id: str) -> dict[str, Any] | None:
    with _jobs_lock:
        job = _deploy_jobs.get(job_id)
        return json.loads(json.dumps(job)) if job else None


# ---------------------------------------------------------------------------
# Local Execution of Cluster Bulk Ops (runs on Main VPS OR inside Sub-Server)
# ---------------------------------------------------------------------------


def execute_local_bulk_op(
    op: str,
    params: dict[str, Any],
    db_path: Path,
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute a single cluster bulk operation on THIS machine (Main VPS or Sub-Server)."""
    op_clean = (op or "").strip().lower()
    repo_root = Path(__file__).resolve().parents[1]

    def _run_sh(script: Path, args: list[str], env_extra: dict[str, str] | None = None, timeout: float = 180.0) -> tuple[bool, str]:
        if not script.is_file():
            return False, f"Script not found: {script.name}"
        bash = shutil.which("bash")
        if not bash:
            return False, "bash is not available."
        env = dict(os.environ)
        env["BF_NONINTERACTIVE"] = "1"
        env["BF_FROM_PANEL"] = "1"
        if env_extra:
            env.update(env_extra)
        try:
            r = subprocess.run([bash, str(script), *args], capture_output=True, text=True, env=env, timeout=timeout, check=False)
            out = ((r.stdout or "") + "\n" + (r.stderr or "")).strip()
            tail = [ln.strip() for ln in out.splitlines() if ln.strip()]
            msg = tail[-1][:220] if tail else ("Done" if r.returncode == 0 else f"Exit {r.returncode}")
            return r.returncode == 0, msg
        except Exception as exc:
            return False, str(exc)

    # 1) WARP operations
    if op_clean in {"warp_install", "warp_start", "warp_stop", "warp_uninstall"}:
        warp_dir = modules_root / "warp"
        if not (warp_dir / "core" / "actions.sh").is_file():
            warp_dir = repo_root / "engines" / "warp"
        actions = warp_dir / "core" / "actions.sh"
        if op_clean == "warp_install":
            (modules_root / "warp" / "data").mkdir(parents=True, exist_ok=True)
            (modules_root / "warp" / "data" / ".installed").write_text("", encoding="utf-8")
            ok, msg = _run_sh(actions, ["install", str(params.get("target") or "3"), str(params.get("license") or "")], timeout=150.0)
            return {"ok": ok, "message": "WARP installed & active" if ok else msg}
        if op_clean == "warp_uninstall":
            ok, msg = _run_sh(actions, ["uninstall"], timeout=90.0)
            try:
                (modules_root / "warp" / "data" / ".installed").unlink(missing_ok=True)
            except OSError:
                pass
            return {"ok": ok, "message": "WARP uninstalled" if ok else msg}
        if op_clean in {"warp_start", "warp_stop"}:
            iface_up = Path("/sys/class/net/wgcf").exists()
            if op_clean == "warp_start" and iface_up:
                return {"ok": True, "message": "WARP already running"}
            if op_clean == "warp_stop" and not iface_up:
                return {"ok": True, "message": "WARP already stopped"}
            ok, msg = _run_sh(actions, ["toggle"], timeout=60.0)
            return {"ok": ok, "message": ("WARP started" if op_clean == "warp_start" else "WARP stopped") if ok else msg}

    # 2) Essentials operations
    if op_clean in {"essentials_update", "essentials_bbr", "essentials_install"}:
        ess_dir = modules_root / "essentials"
        if not (ess_dir / "core" / "actions.sh").is_file():
            ess_dir = repo_root / "engines" / "essentials"
        actions = ess_dir / "core" / "actions.sh"
        if op_clean == "essentials_install":
            (modules_root / "essentials" / "data").mkdir(parents=True, exist_ok=True)
            (modules_root / "essentials" / "data" / ".installed").write_text("", encoding="utf-8")
            return {"ok": True, "message": "Essentials enabled"}
        if op_clean == "essentials_update":
            ok, msg = _run_sh(actions, ["select_packages", "sys_update", "sys_upgrade"], timeout=240.0)
            return {"ok": ok, "message": "System packages updated" if ok else msg}
        if op_clean == "essentials_bbr":
            ok, msg = _run_sh(actions, ["enable_bbr"], timeout=45.0)
            return {"ok": ok, "message": "TCP BBR enabled" if ok else msg}

    # 3) Xray install or Bulk Add Inbounds (each server auto-scans its OWN VPS Country + Global SNIs!)
    if op_clean in {"xray_install", "xray_bulk_inbounds"}:
        xm = _load_xray_modules(app_config)
        if not xm:
            return {"ok": False, "message": "Xray engine files not found."}
        xdb = xm["db_path"]
        sni_mod = xm["sni"]
        db_mod = xm["db"]
        db_mod.init_db(xdb)
        st = db_mod.get_settings(xdb)
        loc = sni_mod.detect_vps_location(public_ip=str(st.get("public_ip") or ""))
        region = str(loc.get("region") or "Global")
        count = max(1, min(10, int(params.get("count") or 2)))
        transport = str(params.get("transport") or "raw").strip().lower()
        if transport not in {"raw", "xhttp"}:
            transport = "raw"
        ports_raw = str(params.get("ports") or "443").strip()

        # Scan THIS server's own VPS Country + Global SNIs in parallel
        best_snis = sni_mod.select_best_snis(region=region, count=count, timeout=2.5)

        if op_clean == "xray_install" and not (modules_root / "xray" / "data" / ".installed").is_file():
            x_inst = modules_root / "xray" / "install.sh"
            if not x_inst.is_file():
                x_inst = repo_root / "engines" / "xray" / "install.sh"
            ok, msg = _run_sh(
                x_inst,
                [],
                env_extra={
                    "BF_XRAY_COUNT": str(count),
                    "BF_XRAY_PORT": ports_raw.split(",")[0].strip() or "443",
                    "BF_XRAY_PORTS": ports_raw,
                    "BF_XRAY_TRANSPORT": transport,
                    "BF_XRAY_DEST": f"{best_snis[0]}:443",
                    "BF_XRAY_DESTS": ",".join(f"{h}:443" for h in best_snis),
                    "BF_XRAY_WARP": "1",
                },
                timeout=180.0,
            )
            inbs = db_mod.list_inbounds(xdb)
            return {
                "ok": ok,
                "message": f"Xray installed with {len(inbs)} inbound(s) ({region}+Global SNIs)" if ok else msg,
                "inbounds": inbs,
                "snis": best_snis,
            }

        # Add N new inbounds on an already-installed Xray engine
        import random
        used_ports = {int(i["port"]) for i in db_mod.list_inbounds(xdb)}
        req_ports = [int(p) for p in re.split(r"[\s,;]+", ports_raw) if p.isdigit() and 1 <= int(p) <= 65535]
        created_inbs: list[dict[str, Any]] = []
        try:
            from engines.xray.core import service as xsvc_mod
        except Exception:
            xsvc_mod = None
        for idx, host_sni in enumerate(best_snis):
            port = 0
            if idx < len(req_ports) and req_ports[idx] not in used_ports:
                port = req_ports[idx]
            else:
                for _ in range(200):
                    cand = random.randint(10000, 59999)
                    if cand not in used_ports and not (51820 <= cand <= 51830):
                        port = cand
                        break
            if not port:
                continue
            used_ports.add(port)
            priv, pub = xsvc_mod.generate_x25519() if xsvc_mod else ("", "")
            inb = db_mod.create_inbound(
                {
                    "port": port,
                    "transport": transport,
                    "security": "reality",
                    "dest": f"{host_sni}:443",
                    "snis": host_sni,
                    "utls": "chrome",
                    "public_key": pub,
                    "private_key": priv,
                    "short_id": secrets.token_hex(4),
                    "spider_x": f"/{secrets.token_hex(6)}",
                },
                db_path=xdb,
            )
            created_inbs.append(inb)
        if xsvc_mod:
            xsvc_mod.apply_and_reload(db_path=xdb)
        all_inbs = db_mod.list_inbounds(xdb)
        return {
            "ok": True,
            "message": f"Added {len(created_inbs)} inbound(s) using {region}+Global SNIs ({', '.join(best_snis)})",
            "created": len(created_inbs),
            "inbounds": all_inbs,
            "snis": best_snis,
        }

    # 4) Update BlueFalcon UI (b-ui)
    if op_clean == "bui_update":
        inst = repo_root / "install.sh"
        ok, msg = _run_sh(inst, [], env_extra={"BF_NON_INTERACTIVE": "1", "BF_NO_LAUNCH": "1", "BF_FROM_PANEL": "1"}, timeout=240.0)
        if ok and shutil.which("systemctl"):
            # Schedule clean delayed reload so HTTP response finishes cleanly first
            threading.Timer(1.5, lambda: subprocess.run(["systemctl", "restart", "b-ui"], check=False)).start()
        return {"ok": ok, "message": "BlueFalcon UI updated & reloading" if ok else msg}

    return {"ok": False, "message": f"Unknown bulk operation: {op_clean}"}


def start_bulk_op_job(
    server_ids: list[int],
    op: str,
    params: dict[str, Any],
    db_path: Path,
    modules_root: Path,
    app_config: dict[str, Any] | None = None,
) -> str:
    """Run a Bulk Multi-Server Action across Main VPS (id=0) and/or any Sub-Servers in parallel."""
    job_id = uuid.uuid4().hex[:12]
    all_srvs = {int(s["id"]): s for s in list_servers(db_path, app_config=app_config, include_tokens=True)}
    main_name = get_raw_setting(db_path, "server_name", "Main VPS").strip() or "Main VPS"

    targets: list[tuple[int, str, dict[str, Any] | None]] = []
    seen: set[int] = set()
    for sid in server_ids:
        sid_i = int(sid)
        if sid_i in seen:
            continue
        seen.add(sid_i)
        if sid_i == 0:
            targets.append((0, f"{main_name} (Main)", None))
        elif sid_i in all_srvs:
            targets.append((sid_i, str(all_srvs[sid_i]["name"]), all_srvs[sid_i]))

    items = [
        {"server_id": sid, "name": nm, "stage": "queued", "detail": "Waiting…", "ok": None}
        for sid, nm, _ in targets
    ]
    with _jobs_lock:
        _bulk_jobs[job_id] = {"job_id": job_id, "op": op, "done": False, "items": items, "started_at": time.time()}

    def _run_one(idx: int, sid: int, srv: dict[str, Any] | None) -> None:
        with _jobs_lock:
            _bulk_jobs[job_id]["items"][idx]["stage"] = "running"
            _bulk_jobs[job_id]["items"][idx]["detail"] = "Running…"
        try:
            if op == "filter_check":
                res = check_server_filter(db_path, sid, app_config=app_config)
                ok = bool(res.get("ok"))
                detail = str(res.get("detail") or res.get("error") or ("Clean" if res.get("clean") else "Blocked"))
            elif sid == 0 or srv is None:
                res = execute_local_bulk_op(op, params, db_path=db_path, modules_root=modules_root, app_config=app_config)
                ok = bool(res.get("ok"))
                detail = str(res.get("message") or res.get("error") or ("Done" if ok else "Failed"))
            elif srv.get("server_type") == "legacy_agent":
                ok, detail = _run_legacy_agent_bulk_op(srv, op, params, db_path=db_path, app_config=app_config)
            else:
                ok, res = cluster_json_request(
                    srv,
                    "POST",
                    "/api/cluster/bulk-op",
                    {"op": op, **params},
                    timeout=240.0,
                )
                detail = str(res.get("message") or res.get("error") or ("Done" if ok else "Failed"))
                if ok and isinstance(res.get("inbounds"), list):
                    sync_server_xray_link(db_path, srv, inbounds=res["inbounds"], app_config=app_config)
                if ok:
                    ping_and_refresh_server(db_path, sid, app_config=app_config)
        except Exception as exc:
            ok, detail = False, str(exc)

        with _jobs_lock:
            _bulk_jobs[job_id]["items"][idx]["ok"] = ok
            _bulk_jobs[job_id]["items"][idx]["stage"] = "done" if ok else "failed"
            _bulk_jobs[job_id]["items"][idx]["detail"] = detail

    def _run_all() -> None:
        with ThreadPoolExecutor(max_workers=min(6, max(1, len(targets)))) as ex:
            futs = [ex.submit(_run_one, i, sid, srv) for i, (sid, _nm, srv) in enumerate(targets)]
            for f in as_completed(futs):
                try:
                    f.result()
                except Exception:
                    pass
        with _jobs_lock:
            _bulk_jobs[job_id]["done"] = True

    threading.Thread(target=_run_all, daemon=True, name=f"bf-bulk-{job_id}").start()
    return job_id


def _run_legacy_agent_bulk_op(
    srv: dict[str, Any],
    op: str,
    params: dict[str, Any],
    db_path: Path,
    app_config: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    xm = _load_xray_modules(app_config)
    if not xm or not srv.get("xray_node_id"):
        return False, "Upgrade to full b-ui Sub-Server to run this action."
    xnode = xm["db"].get_node(int(srv["xray_node_id"]), xm["db_path"])
    if not xnode:
        return False, "Linked node not found."
    if op in {"warp_install", "warp_start", "warp_stop", "warp_uninstall"}:
        act = "install" if op == "warp_install" else ("uninstall" if op == "warp_uninstall" else "toggle")
        ok, res = xm["nodes"].node_request(xnode, "POST", "/warp/action", {"action": act, "target": str(params.get("target") or "3")}, timeout=120.0)
        return ok, str(res.get("message") or res.get("error") or ("Done" if ok else "Failed"))
    return False, "Requires full b-ui Sub-Server (click Upgrade in Servers)."


def get_bulk_op_job(job_id: str) -> dict[str, Any] | None:
    with _jobs_lock:
        job = _bulk_jobs.get(job_id)
        return json.loads(json.dumps(job)) if job else None


# ---------------------------------------------------------------------------
# Multi-Country Filter Check (Unified across Main VPS & all Sub-Servers)
# ---------------------------------------------------------------------------


def _detect_local_public_ip(app_config: dict[str, Any] | None = None) -> str:
    xm = _load_xray_modules(app_config)
    if xm and xm["db_path"].is_file():
        try:
            st = xm["db"].get_settings(xm["db_path"])
            ip = str(st.get("share_address") or st.get("public_ip") or "").strip()
            if ip and ip not in {"127.0.0.1", "localhost"}:
                return ip
        except Exception:
            pass
    if xm and hasattr(xm["sni"], "_detect_native_vps_ip"):
        try:
            ip = xm["sni"]._detect_native_vps_ip()
            if ip:
                return ip
        except Exception:
            pass
    return ""


_IPV6_CACHE: dict[str, Any] = {"val": "", "ts": 0.0}


def _detect_local_public_ipv6(app_config: dict[str, Any] | None = None) -> str:
    cfg = app_config or {}
    if cfg.get("TESTING") or os.environ.get("BF_SKIP_GEOIP") == "1":
        return str(cfg.get("BF_TEST_IPV6") or "")
    now = time.time()
    ttl = 300 if _IPV6_CACHE["val"] else 10
    if _IPV6_CACHE["ts"] and (now - _IPV6_CACHE["ts"]) < ttl:
        return str(_IPV6_CACHE["val"])
    found = ""
    if os.name == "posix" and shutil.which("ip"):
        try:
            r = subprocess.run(
                ["ip", "-6", "-o", "addr", "show", "scope", "global"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            skip_ifaces = {"wgcf", "wg0", "awg0", "tun0", "lo", "docker0"}
            for ln in (r.stdout or "").splitlines():
                parts = ln.split()
                if len(parts) < 4:
                    continue
                iface = parts[1].rstrip(":")
                if iface in skip_ifaces or iface.startswith(("wg", "awg", "tun", "veth", "br-")):
                    continue
                for idx, tok in enumerate(parts):
                    if tok == "inet6" and idx + 1 < len(parts):
                        cand = parts[idx + 1].split("/")[0].strip()
                        if cand and not cand.startswith(("fe80", "fd", "fc", "::1")):
                            found = cand
                            break
                if found:
                    break
        except Exception:
            pass
    _IPV6_CACHE["val"] = found
    _IPV6_CACHE["ts"] = now
    return found


def detect_local_geo(db_path: Path, app_config: dict[str, Any] | None = None) -> dict[str, str]:
    """Return cached local VPS country, country_code, city & flag (offline-safe in TESTING)."""
    cc = get_raw_setting(db_path, "local_country_code", "").strip().upper()
    country = get_raw_setting(db_path, "local_country", "").strip()
    city = get_raw_setting(db_path, "local_city", "").strip()
    if cc or (app_config and app_config.get("TESTING")) or os.environ.get("BF_SKIP_GEOIP") == "1":
        return {"country": country, "country_code": cc, "city": city, "flag": country_code_to_flag(cc)}
    xm = _load_xray_modules(app_config)
    if xm:
        try:
            loc = xm["sni"].detect_vps_location()
            cc = str(loc.get("country_code") or "").strip().upper()
            country = str(loc.get("country") or "").strip()
            city = str(loc.get("city") or "").strip()
            if cc:
                set_setting(db_path, "local_country_code", cc)
                set_setting(db_path, "local_country", country)
                set_setting(db_path, "local_city", city)
        except Exception:
            pass
    return {"country": country, "country_code": cc, "city": city, "flag": country_code_to_flag(cc)}


def check_server_filter(
    db_path: Path,
    server_id: int,
    app_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run check-host.net multi-country TCP filter check on Main VPS (id=0) or any Sub-Server."""
    xm = _load_xray_modules(app_config)
    if not xm:
        return {"ok": False, "error": "Filter checker helper unavailable."}
    wd = xm["wd"]
    countries_raw = get_raw_setting(db_path, "filter_countries", "ir")
    min_pass = int(get_raw_setting(db_path, "filter_min_pass", "1") or 1)
    port = int(get_raw_setting(db_path, "panel_port", "2020") or 2020)

    if int(server_id) == 0:
        host = _detect_local_public_ip(app_config)
        if not host:
            return {"ok": False, "error": "Main VPS public IP could not be detected."}
        # Prefer first enabled Xray port (e.g. 443) if Xray is installed
        if xm["db_path"].is_file():
            try:
                inbs = [i for i in xm["db"].list_inbounds(xm["db_path"]) if int(i.get("enabled", 1))]
                if inbs:
                    port = int(inbs[0]["port"])
            except Exception:
                pass
        chk = wd.check_host_countries_tcp(host, port=port, countries=countries_raw, min_pass=min_pass)
        if chk.get("ok"):
            status = "clean" if chk["clean"] else "blocked"
            set_setting(db_path, "local_filter_status", status)
            set_setting(db_path, "local_filter_detail", str(chk.get("detail") or ""))
            set_setting(db_path, "local_filter_checked_at", str(int(time.time())))
        return chk

    srv = get_server(db_path, int(server_id), include_token=False, app_config=app_config)
    if not srv:
        return {"ok": False, "error": "Server not found."}
    host = str(srv.get("host") or "").strip()
    test_port = int(srv.get("panel_port") or 443)
    if xm["db_path"].is_file() and srv.get("xray_node_id"):
        try:
            xn = xm["db"].get_node(int(srv["xray_node_id"]), xm["db_path"])
            if xn and xn.get("inbounds"):
                test_port = int(xn["inbounds"][0].get("port") or test_port)
        except Exception:
            pass
    chk = wd.check_host_countries_tcp(host, port=test_port, countries=countries_raw, min_pass=min_pass)
    if chk.get("ok"):
        status = "clean" if chk["clean"] else "blocked"
        update_server(
            db_path,
            int(server_id),
            {
                "filter_status": status,
                "filter_detail": str(chk.get("detail") or ""),
                "filter_last_checked": int(time.time()),
            },
        )
    return chk
