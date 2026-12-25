"""Fast HTTP client & multi-node coordinator for BlueFalcon Xray Remote Nodes."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .config_gen import build_vless_uri
from .db import (
    DEFAULT_DB_PATH,
    add_peer_traffic_deltas,
    is_inbound_allowed,
    list_nodes,
    list_peers,
    parse_allowed_inbounds,
    update_node,
)

_mtu_checked_lock = threading.Lock()
_mtu_checked_hosts: dict[str, bool] = {}
_bind_route_lock = threading.Lock()
_bind_route_cache: dict[str, bool] = {}


def mark_target_prefer_unbound(host: str) -> None:
    """Cache that direct native-IP binding cannot reach `host`, so default/WARP routing is used directly."""
    h = (host or "").strip()
    if h:
        with _bind_route_lock:
            _bind_route_cache[h] = False


def is_target_prefer_unbound(host: str) -> bool:
    """Return True if `host` was previously observed unreachable via native-IP binding."""
    h = (host or "").strip()
    if not h:
        return False
    with _bind_route_lock:
        return _bind_route_cache.get(h) is False


def resolve_best_bind_ipv4(host: str, port: int = 22, timeout: float = 3.0) -> str | None:
    """Return native IPv4 bind address if it reaches `host:port`, else None to use default/WARP routing."""
    h = (host or "").strip()
    native_ip = detect_native_bind_ipv4(h)
    if not native_ip:
        return None
    with _bind_route_lock:
        cached = _bind_route_cache.get(h)
    if cached is True:
        return native_ip
    if cached is False:
        return None

    # Probe native bind first; if it times out/fails but unbound reaches the host, cache unbound
    try:
        with socket.create_connection((h, int(port or 22)), timeout=timeout, source_address=(native_ip, 0)):
            pass
        with _bind_route_lock:
            _bind_route_cache[h] = True
        return native_ip
    except ConnectionRefusedError:
        with _bind_route_lock:
            _bind_route_cache[h] = True
        return native_ip
    except OSError:
        try:
            with socket.create_connection((h, int(port or 22)), timeout=timeout):
                pass
            with _bind_route_lock:
                _bind_route_cache[h] = False
            return None
        except ConnectionRefusedError:
            with _bind_route_lock:
                _bind_route_cache[h] = False
            return None
        except OSError:
            return None


def is_public_ipv4(host: str) -> bool:
    """Return True if host is a non-loopback IPv4 literal."""
    try:
        ip = ipaddress.IPv4Address((host or "").strip())
        return not (ip.is_loopback or ip.is_unspecified)
    except ValueError:
        return False


def ensure_target_mtu_safe(host: str) -> bool:
    """Detect silent 1500-byte cloud-bridge MTU black-holes and clamp TCP MSS to 1300 for that host."""
    h = (host or "").strip()
    if os.name != "posix" or not is_public_ipv4(h):
        return False
    with _mtu_checked_lock:
        if h in _mtu_checked_hosts:
            return _mtu_checked_hosts[h]

    clamped = False
    try:
        # 1) Quick 1s DF ping at full 1500-byte IP packet (1472 + 28)
        p1500 = subprocess.run(
            ["ping", "-c", "1", "-W", "1", "-M", "do", "-s", "1472", h],
            capture_output=True,
            timeout=3,
            check=False,
        )
        if p1500.returncode != 0:
            # 2) Check if 1400-byte DF ping succeeds -> confirms MTU < 1500 black-hole!
            p1400 = subprocess.run(
                ["ping", "-c", "1", "-W", "1", "-M", "do", "-s", "1372", h],
                capture_output=True,
                timeout=3,
                check=False,
            )
            subprocess.run(
                ["sysctl", "-w", "net.ipv4.tcp_mtu_probing=1"],
                capture_output=True,
                timeout=2,
                check=False,
            )
            if p1400.returncode == 0:
                rule = [
                    "-t", "mangle", "-C", "OUTPUT", "-d", h,
                    "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN",
                    "-j", "TCPMSS", "--set-mss", "1300",
                ]
                chk = subprocess.run(["iptables", *rule], capture_output=True, timeout=2, check=False)
                if chk.returncode != 0:
                    add = [
                        "-t", "mangle", "-I", "OUTPUT", "1", "-d", h,
                        "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN",
                        "-j", "TCPMSS", "--set-mss", "1300",
                    ]
                    subprocess.run(["iptables", *add], capture_output=True, timeout=2, check=False)
                clamped = True
    except Exception:
        clamped = False

    with _mtu_checked_lock:
        _mtu_checked_hosts[h] = clamped
    return clamped


def detect_native_bind_ipv4(target_host: str = "") -> str | None:
    """Return native eth0 IPv4 to bypass WARP (wgcf) MTU-1280 black-holes for VPS-to-VPS calls."""
    if os.name != "posix":
        return None
    if target_host and not is_public_ipv4(target_host):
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
        out = r.stdout or ""
        m_src = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)\b", out)
        if m_src and is_public_ipv4(m_src.group(1)):
            return m_src.group(1)
        m_dev = re.search(r"\bdev\s+(\S+)", out)
        if m_dev and m_dev.group(1) != "wgcf":
            r2 = subprocess.run(
                ["ip", "-4", "-o", "addr", "show", "dev", m_dev.group(1), "scope", "global"],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
            )
            m_ip = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/", r2.stdout or "")
            if m_ip and is_public_ipv4(m_ip.group(1)):
                return m_ip.group(1)
    except Exception:
        return None
    return None


def node_request(
    node: dict[str, Any],
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> tuple[bool, dict[str, Any]]:
    """Send an authenticated JSON request to a remote b-ui-xray-agent."""
    raw_host = str(node.get("host") or "").strip()
    host = f"[{raw_host}]" if (":" in raw_host and not raw_host.startswith("[")) else raw_host
    port = int(node.get("agent_port") or 2096)
    token = str(node.get("api_token") or "").strip()
    is_subserver = token.startswith("bfsub:")
    clean_token = token[6:] if is_subserver else token
    req_path = "/" + path.lstrip("/")
    if is_subserver:
        # Map legacy agent paths cleanly to full b-ui Sub-Server Cluster API paths
        if req_path == "/health":
            req_path = "/api/cluster/ping"
        elif req_path == "/inbounds" or req_path.startswith("/inbounds/"):
            req_path = "/api/cluster/xray" + req_path
        elif req_path == "/users/sync":
            req_path = "/api/cluster/xray/sync-users"
        elif req_path == "/verify-sni-batch":
            req_path = "/api/cluster/xray/verify-sni-batch"
        elif not req_path.startswith("/api/"):
            req_path = "/xray/api" + req_path
    url = f"http://{host}:{port}{req_path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        ("X-BF-Cluster-Token" if is_subserver else "X-BF-Node-Token"): clean_token,
        "Accept": "application/json",
        "User-Agent": "BlueFalcon-UI-Main",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"

    # Auto-clamp TCP MSS to 1300 if path drops 1500-byte frames (e.g. cloud VXLAN bridge)
    ensure_target_mtu_safe(raw_host)

    # When WARP (wgcf) is active, bind IPv4 node calls to native VPS IP only when reachable
    bind_ip = detect_native_bind_ipv4(raw_host)
    with _bind_route_lock:
        if _bind_route_cache.get(raw_host) is False:
            bind_ip = None
    tried_bound = False
    if bind_ip:
        tried_bound = True
        conn: http.client.HTTPConnection | None = None
        try:
            conn = http.client.HTTPConnection(
                raw_host, port, timeout=min(timeout, 4.0), source_address=(bind_ip, 0)
            )
            conn.request(method.upper(), req_path, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="ignore")
            if resp.status >= 400:
                try:
                    body = json.loads(raw) if raw else {}
                    if isinstance(body, dict) and body.get("error"):
                        return False, body
                except Exception:
                    pass
                return False, {"ok": False, "error": f"HTTP {resp.status}: {resp.reason}"}
            parsed = json.loads(raw) if raw else {}
            if not isinstance(parsed, dict):
                parsed = {"ok": True}
            return bool(parsed.get("ok", True)), parsed
        except Exception:
            pass  # Fall through cleanly to default urllib routing
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    req = Request(url, data=data, headers=headers, method=method.upper())
    try:
        with urlopen(req, timeout=timeout) as resp:
            if tried_bound:
                mark_target_prefer_unbound(raw_host)
            raw = resp.read().decode("utf-8", errors="ignore")
            parsed = json.loads(raw) if raw else {}
            if not isinstance(parsed, dict):
                parsed = {"ok": True}
            return bool(parsed.get("ok", True)), parsed
    except HTTPError as exc:
        try:
            body = json.loads(exc.read().decode("utf-8", errors="ignore"))
            if isinstance(body, dict):
                return False, body
        except Exception:
            pass
        return False, {"ok": False, "error": f"HTTP {exc.code}: {exc.reason}"}
    except URLError as exc:
        return False, {"ok": False, "error": f"Unreachable ({exc.reason})"}
    except Exception as exc:
        return False, {"ok": False, "error": str(exc)}


def ping_and_refresh_node(node: dict[str, Any], db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Ping a remote node, update its online/offline status & cached inbounds."""
    ok, res = node_request(node, "GET", "/ping", timeout=5.0)
    if ok:
        upd: dict[str, Any] = {
            "status": "online" if res.get("running", True) else "stopped",
            "last_error": "",
            "last_seen": int(time.time()),
        }
        if isinstance(res.get("inbounds"), list):
            upd["inbounds"] = res["inbounds"]
        return update_node(int(node["id"]), upd, db_path=db_path)
    return update_node(
        int(node["id"]),
        {"status": "offline", "last_error": str(res.get("error") or "Offline")[:180]},
        db_path=db_path,
    )


def refresh_all_nodes(db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    nodes = list_nodes(db_path)
    if not nodes:
        return []
    with ThreadPoolExecutor(max_workers=min(10, len(nodes))) as pool:
        futs = [pool.submit(ping_and_refresh_node, n, db_path) for n in nodes]
        return [f.result() for f in futs]


def sync_users_to_node(node: dict[str, Any], users: list[dict[str, Any]]) -> tuple[bool, dict[str, Any]]:
    node_id = node.get("id")
    prefix = f"node:{node_id}:" if node_id is not None else ""
    slim = []
    for u in users:
        allowed_keys = parse_allowed_inbounds(u.get("allowed_inbounds"))
        if allowed_keys is None or not prefix:
            node_allowed_str = ""
        else:
            ids = [int(k.split(":")[2]) for k in allowed_keys if k.startswith(prefix) and k.split(":")[2].isdigit()]
            node_allowed_str = json.dumps(ids)
        slim.append(
            {
                "system_name": str(u["system_name"]),
                "display_name": str(u.get("display_name") or u["system_name"]),
                "uuid": str(u["uuid"]),
                "status": str(u.get("status") or "active"),
                "allowed_inbounds": node_allowed_str,
            }
        )
    return node_request(node, "POST", "/users/sync", {"users": slim}, timeout=10.0)


def sync_users_to_all_nodes(db_path: Path = DEFAULT_DB_PATH) -> dict[int, bool]:
    """Propagate Main's Xray users (exact UUIDs & active/paused status) to all enabled nodes."""
    nodes = list_nodes(db_path, enabled_only=True)
    if not nodes:
        return {}
    peers = list_peers(db_path)
    results: dict[int, bool] = {}

    def _one(n: dict[str, Any]) -> tuple[int, bool]:
        ok, res = sync_users_to_node(n, peers)
        if ok:
            update_node(int(n["id"]), {"status": "online", "last_error": "", "last_seen": int(time.time())}, db_path=db_path)
        else:
            update_node(
                int(n["id"]),
                {"status": "offline", "last_error": str(res.get("error") or "Sync failed")[:180]},
                db_path=db_path,
            )
        return int(n["id"]), ok

    with ThreadPoolExecutor(max_workers=min(8, len(nodes))) as pool:
        for nid, ok in pool.map(_one, nodes):
            results[nid] = ok
    return results


def poll_all_nodes_traffic(db_path: Path = DEFAULT_DB_PATH) -> dict[str, tuple[int, int]]:
    """Collect reset-on-read per-user traffic deltas from all enabled nodes and fold into Main's DB."""
    nodes = list_nodes(db_path, enabled_only=True)
    if not nodes:
        return {}
    combined: dict[str, tuple[int, int]] = {}

    def _one(n: dict[str, Any]) -> dict[str, list[int]]:
        ok, res = node_request(n, "GET", "/users/traffic", timeout=4.0)
        if not ok:
            return {}
        d = res.get("deltas")
        return d if isinstance(d, dict) else {}

    with ThreadPoolExecutor(max_workers=min(8, len(nodes))) as pool:
        for dmap in pool.map(_one, nodes):
            for uname, pair in dmap.items():
                if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                    continue
                rx, tx = int(pair[0] or 0), int(pair[1] or 0)
                if rx <= 0 and tx <= 0:
                    continue
                prev = combined.get(uname, (0, 0))
                combined[uname] = (prev[0] + rx, prev[1] + tx)

    if combined:
        add_peer_traffic_deltas(combined, db_path=db_path)
    return combined


def build_remote_node_links(db_path: Path, user: dict[str, Any]) -> list[dict[str, Any]]:
    """Build VLESS share links for every enabled sub-included inbound across all enabled Remote Nodes."""
    links: list[dict[str, Any]] = []
    for node in list_nodes(db_path, enabled_only=True):
        node_settings = {"public_ip": str(node.get("host") or ""), "share_address": ""}
        node_name = str(node.get("name") or "Node")
        for inb in node.get("inbounds") or []:
            if not int(inb.get("enabled", 1)):
                continue
            if int(inb.get("exclude_sub", 0)):
                continue
            inb_id = int(inb.get("id") or 0)
            if not is_inbound_allowed(user, f"node:{node['id']}:{inb_id}"):
                continue
            uri = build_vless_uri(inb, user, node_settings, server_name=node_name)
            links.append(
                {
                    "inbound_id": int(inb.get("id") or 0),
                    "node_id": int(node["id"]),
                    "node_name": node_name,
                    "remark": str(inb.get("remark") or node_name),
                    "transport": str(inb.get("transport") or "raw"),
                    "security": str(inb.get("security") or "reality"),
                    "port": int(inb.get("port") or 443),
                    "uri": uri,
                }
            )
    return links
