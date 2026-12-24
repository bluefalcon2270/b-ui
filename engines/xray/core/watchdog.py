"""Background Iran Filter Watchdog & Smart Shared Pool Load Balancer for BlueFalcon Xray."""

from __future__ import annotations

import hashlib
from pathlib import Path
import threading
import time
from typing import Any

from .cloud_providers import check_host_iran_tcp, provision_clean_cloud_node, provision_missing_pool_slots
from .db import DEFAULT_DB_PATH, get_node, get_settings, list_nodes, list_pool_slots, update_node
from .nodes import node_request


def apply_smart_balance_order(links: list[dict[str, Any]], user_key: str) -> list[dict[str, Any]]:
    """Deterministically rotate Shared Pool servers per user so users don't all pile onto Server #1."""
    if len(links) <= 1:
        return list(links)

    # Group links by physical server (local vs node:<id>) while preserving relative order inside each server
    groups: list[tuple[str, list[dict[str, Any]]]] = []
    idx_map: dict[str, int] = {}
    for lk in links:
        gid = f"node:{lk['node_id']}" if lk.get("node_id") else "local"
        if gid not in idx_map:
            idx_map[gid] = len(groups)
            groups.append((gid, []))
        groups[idx_map[gid]][1].append(lk)

    if len(groups) <= 1:
        # Single server with multiple inbounds: rotate by inbound
        digest = int.from_bytes(hashlib.sha256((user_key or "u").encode("utf-8")).digest()[:4], "big")
        offset = digest % len(links)
        return links[offset:] + links[:offset]

    digest = int.from_bytes(hashlib.sha256((user_key or "u").encode("utf-8")).digest()[:4], "big")
    offset = digest % len(groups)
    rotated = groups[offset:] + groups[:offset]
    out: list[dict[str, Any]] = []
    for _, glinks in rotated:
        out.extend(glinks)
    return out


def _notify_admin_telegram(panel_db_path: Path | None, message: str) -> None:
    if not panel_db_path or not Path(panel_db_path).is_file():
        return
    try:
        from app.telegram_bot import get_telegram_config, send_telegram_message

        cfg = get_telegram_config(Path(panel_db_path))
        if cfg.get("enabled") and cfg.get("bot_token") and cfg.get("chat_id"):
            send_telegram_message(cfg["bot_token"], cfg["chat_id"], message)
    except Exception:
        pass


def check_single_node_clean(
    node_id: int,
    db_path: Path = DEFAULT_DB_PATH,
    min_pass: int | None = None,
) -> dict[str, Any]:
    """Run an on-demand Iran check-host.net TCP check for one Remote Node and save its clean status."""
    node = get_node(int(node_id), db_path=db_path)
    if not node:
        return {"ok": False, "error": "Node not found."}

    st = get_settings(db_path)
    req_pass = max(1, int(min_pass if min_pass is not None else (st.get("watchdog_min_pass") or 1)))
    inbs = node.get("inbounds") or []
    test_port = int(inbs[0]["port"]) if inbs else 443
    chk = check_host_iran_tcp(str(node["host"]), test_port)
    if not chk.get("ok") or int(chk.get("total") or 0) == 0:
        return {"ok": False, "error": chk.get("error") or chk.get("detail") or "check-host.net unavailable", "check": chk}

    passed = int(chk.get("passed") or 0)
    is_clean = passed >= req_pass
    streak = 0 if is_clean else (int(node.get("clean_fail_streak") or 0) + 1)
    updated = update_node(
        int(node["id"]),
        {
            "clean_status": "clean" if is_clean else "filtered",
            "clean_detail": str(chk.get("detail") or ""),
            "clean_checked_at": int(time.time()),
            "clean_fail_streak": streak,
        },
        db_path=db_path,
    )
    return {"ok": True, "clean": is_clean, "node": updated, "check": chk}


def run_watchdog_sweep(
    db_path: Path = DEFAULT_DB_PATH,
    panel_db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Sweep all enabled Remote Nodes: verify global health + Iran check-host.net, alert & auto-replace if filtered."""
    st = get_settings(db_path)
    min_pass = max(1, int(st.get("watchdog_min_pass") or 1))
    threshold = max(1, int(st.get("watchdog_fail_threshold") or 2))
    auto_replace = bool(int(st.get("watchdog_auto_replace") or 0))
    max_retries = max(1, min(10, int(st.get("watchdog_max_retries") or 5)))

    events: list[dict[str, Any]] = []
    for node in list_nodes(db_path, enabled_only=True):
        # 1) Confirm node is reachable from Main VPS first (avoid false filter alarm on server reboot)
        ping_ok, _ = node_request(node, "GET", "/ping", timeout=5.0)
        if not ping_ok:
            events.append({"node_id": node["id"], "name": node["name"], "status": "offline_skipped"})
            continue

        # 2) Test reachability from Iran via check-host.net
        inbs = node.get("inbounds") or []
        test_port = int(inbs[0]["port"]) if inbs else 443
        chk = check_host_iran_tcp(str(node["host"]), test_port)
        if not chk.get("ok") or int(chk.get("total") or 0) == 0:
            events.append({"node_id": node["id"], "name": node["name"], "status": "check_unavailable"})
            continue

        passed = int(chk.get("passed") or 0)
        if passed >= min_pass:
            update_node(
                int(node["id"]),
                {
                    "clean_status": "clean",
                    "clean_detail": str(chk.get("detail") or ""),
                    "clean_checked_at": int(time.time()),
                    "clean_fail_streak": 0,
                },
                db_path=db_path,
            )
            events.append({"node_id": node["id"], "name": node["name"], "status": "clean", "detail": chk.get("detail")})
            continue

        streak = int(node.get("clean_fail_streak") or 0) + 1
        update_node(
            int(node["id"]),
            {
                "clean_status": "filtered" if streak >= threshold else "degraded",
                "clean_detail": str(chk.get("detail") or ""),
                "clean_checked_at": int(time.time()),
                "clean_fail_streak": streak,
            },
            db_path=db_path,
        )

        if streak < threshold:
            events.append({"node_id": node["id"], "name": node["name"], "status": "degraded", "streak": streak})
            continue

        # Filtered threshold reached!
        _notify_admin_telegram(
            panel_db_path,
            f"🚨 <b>Xray Node Filtered in Iran</b>\n"
            f"• Node: <b>{node['name']}</b> (<code>{node['host']}:{test_port}</code>)\n"
            f"• Check: {chk.get('detail')}",
        )

        if auto_replace and node.get("cloud_provider_id"):
            rep = provision_clean_cloud_node(
                int(node["cloud_provider_id"]),
                {
                    "region": str(node.get("cloud_region") or ""),
                    "plan": str(node.get("cloud_plan") or ""),
                    "max_retries": max_retries,
                    "min_pass": min_pass,
                    "verify_iran": True,
                    "count": max(1, len(inbs)),
                    "ports": " ".join(str(i.get("port") or 443) for i in inbs) if inbs else "443",
                },
                db_path=db_path,
                replace_node_id=int(node["id"]),
            )
            if rep.get("ok"):
                new_node = rep["node"]
                _notify_admin_telegram(
                    panel_db_path,
                    f"✅ <b>Filtered Node Auto-Replaced</b>\n"
                    f"• Old: <code>{node['host']}</code> (deleted)\n"
                    f"• New: <b>{new_node['name']}</b> (<code>{new_node['host']}</code>)\n"
                    f"• All Shared Pool users migrated automatically.",
                )
                events.append({"node_id": node["id"], "status": "replaced", "new_node_id": new_node["id"]})
            else:
                _notify_admin_telegram(
                    panel_db_path,
                    f"⚠️ <b>Auto-Replace Failed</b> for {node['name']}: {rep.get('error')}",
                )
                events.append({"node_id": node["id"], "status": "replace_failed", "error": rep.get("error")})
        else:
            events.append({"node_id": node["id"], "name": node["name"], "status": "filtered"})

    # Auto-maintain minimum pool blueprint if enabled
    if bool(int(st.get("watchdog_auto_maintain") or 0)):
        missing_slots = [s for s in list_pool_slots(db_path) if int(s.get("enabled", 1)) and not s.get("node_id") and s.get("provider_id")]
        if missing_slots:
            prov_res = provision_missing_pool_slots(db_path=db_path)
            for pr in prov_res:
                if pr.get("ok") and pr.get("node"):
                    nn = pr["node"]
                    _notify_admin_telegram(
                        panel_db_path,
                        f"🚀 <b>Auto-Pool Provisioned Missing Slot</b>\n"
                        f"• Node: <b>{nn['name']}</b> (<code>{nn['host']}</code>)\n"
                        f"• Added to Shared Pool automatically.",
                    )
                    events.append({"slot_id": pr["slot_id"], "status": "pool_provisioned", "node_id": nn["id"]})
                else:
                    _notify_admin_telegram(
                        panel_db_path,
                        f"⚠️ <b>Auto-Pool Slot #{pr['slot_id']} Failed</b>: {pr.get('error')}",
                    )
                    events.append({"slot_id": pr["slot_id"], "status": "pool_failed", "error": pr.get("error")})

    return events


class XrayNodeWatchdog:
    """Periodic daemon checking active Xray nodes for Iran filtering & optional auto-replace."""

    def __init__(self, db_path: Path, panel_db_path: Path | None = None):
        self.db_path = Path(db_path)
        self.panel_db_path = Path(panel_db_path) if panel_db_path else None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="bf-xray-watchdog", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        # Initial warm-up wait after panel boot
        if self._stop.wait(45.0):
            return
        while not self._stop.is_set():
            interval_sec = 1200.0
            try:
                st = get_settings(self.db_path)
                interval_sec = max(300.0, float(int(st.get("watchdog_interval_min") or 20)) * 60.0)
                if int(st.get("watchdog_enabled") or 0) == 1:
                    run_watchdog_sweep(db_path=self.db_path, panel_db_path=self.panel_db_path)
            except Exception:
                pass
            if self._stop.wait(interval_sec):
                break
