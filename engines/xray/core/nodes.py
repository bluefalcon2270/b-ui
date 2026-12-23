"""Fast HTTP client & multi-node coordinator for BlueFalcon Xray Remote Nodes."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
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


def node_request(
    node: dict[str, Any],
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> tuple[bool, dict[str, Any]]:
    """Send an authenticated JSON request to a remote b-ui-xray-agent."""
    host = str(node.get("host") or "").strip()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = int(node.get("agent_port") or 2096)
    token = str(node.get("api_token") or "").strip()
    url = f"http://{host}:{port}/{path.lstrip('/')}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "X-BF-Node-Token": token,
        "Accept": "application/json",
        "User-Agent": "BlueFalcon-UI-Main",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"

    req = Request(url, data=data, headers=headers, method=method.upper())
    try:
        with urlopen(req, timeout=timeout) as resp:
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
