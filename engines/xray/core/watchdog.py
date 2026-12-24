"""Multi-Country Filter Watchdog (`check-host.net`) & Smart Shared Pool Load Balancer.

Pure Python standard library (zero external pip dependencies).
Monitors Local Main VPS and all enabled Remote Xray Nodes from user-selected countries
(Iran, Russia, China, Turkey, Belarus, Kazakhstan, UAE, Ukraine, Germany, Netherlands,
USA, UK) via check-host.net TCP checks and sends anti-spam Telegram alerts on filtering
and recovery.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from .db import (
    DEFAULT_DB_PATH,
    get_node,
    get_settings,
    list_inbounds,
    list_nodes,
    update_node,
    update_settings,
)
from .nodes import node_request

# Curated multi-country catalog with verified fallback check-host.net vantage nodes
WATCHDOG_COUNTRIES: list[dict[str, Any]] = [
    {"code": "ir", "name": "Iran", "flag": "🇮🇷", "nodes": ["ir1.node.check-host.net", "ir3.node.check-host.net", "ir5.node.check-host.net", "ir6.node.check-host.net"]},
    {"code": "ru", "name": "Russia", "flag": "🇷🇺", "nodes": ["ru1.node.check-host.net", "ru2.node.check-host.net", "ru3.node.check-host.net", "ru4.node.check-host.net"]},
    {"code": "cn", "name": "China", "flag": "🇨🇳", "nodes": ["cn1.node.check-host.net", "cn2.node.check-host.net", "cn3.node.check-host.net"]},
    {"code": "tr", "name": "Turkey", "flag": "🇹🇷", "nodes": ["tr1.node.check-host.net", "tr2.node.check-host.net"]},
    {"code": "by", "name": "Belarus", "flag": "🇧🇾", "nodes": ["by1.node.check-host.net"]},
    {"code": "kz", "name": "Kazakhstan", "flag": "🇰🇿", "nodes": ["kz1.node.check-host.net"]},
    {"code": "ae", "name": "UAE", "flag": "🇦🇪", "nodes": ["ae1.node.check-host.net"]},
    {"code": "ua", "name": "Ukraine", "flag": "🇺🇦", "nodes": ["ua1.node.check-host.net", "ua2.node.check-host.net", "ua3.node.check-host.net"]},
    {"code": "de", "name": "Germany", "flag": "🇩🇪", "nodes": ["de1.node.check-host.net", "de4.node.check-host.net"]},
    {"code": "nl", "name": "Netherlands", "flag": "🇳🇱", "nodes": ["nl1.node.check-host.net", "nl2.node.check-host.net"]},
    {"code": "us", "name": "United States", "flag": "🇺🇸", "nodes": ["us1.node.check-host.net", "us2.node.check-host.net", "us3.node.check-host.net"]},
    {"code": "gb", "name": "United Kingdom", "flag": "🇬🇧", "nodes": ["uk1.node.check-host.net"]},
]

WATCHDOG_COUNTRY_MAP: dict[str, dict[str, Any]] = {c["code"]: c for c in WATCHDOG_COUNTRIES}

_ch_nodes_lock = threading.Lock()
_ch_nodes_cache: dict[str, list[str]] = {}
_ch_nodes_fetched_at: float = 0.0


def _http_get_json(url: str, timeout: float = 10.0) -> tuple[int, Any, str]:
    req = Request(url, headers={"Accept": "application/json", "User-Agent": "BlueFalcon-UI/1.0"}, method="GET")
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            return int(resp.status), (json.loads(raw) if raw.strip() else {}), ""
    except HTTPError as exc:
        return int(exc.code), None, f"HTTP {exc.code}: {exc.reason}"
    except URLError as exc:
        return 0, None, f"Network error: {exc.reason}"
    except Exception as exc:
        return 0, None, str(exc)


def normalize_watchdog_countries(raw: Any) -> list[str]:
    """Normalize selected check-host.net country codes (defaults to ['ir'])."""
    items: list[str]
    if isinstance(raw, (list, tuple, set)):
        items = [str(x).strip().lower() for x in raw]
    else:
        items = [p.strip().lower() for p in str(raw or "").replace(";", ",").split(",")]
    clean: list[str] = []
    for cc in items:
        if cc == "uk":
            cc = "gb"
        if cc in WATCHDOG_COUNTRY_MAP and cc not in clean:
            clean.append(cc)
    return clean or ["ir"]


def _fetch_live_check_host_nodes() -> dict[str, list[str]]:
    """Fetch live active check-host.net vantage nodes grouped by ISO-2 country code (cached 6h)."""
    global _ch_nodes_fetched_at
    now = time.time()
    with _ch_nodes_lock:
        if _ch_nodes_cache and (now - _ch_nodes_fetched_at) < 21600.0:
            return {k: list(v) for k, v in _ch_nodes_cache.items()}

    code, data, _err = _http_get_json("https://check-host.net/nodes/hosts", timeout=8.0)
    by_cc: dict[str, list[str]] = {}
    if code == 200 and isinstance(data, dict) and isinstance(data.get("nodes"), dict):
        for host_name, meta in data["nodes"].items():
            if not isinstance(meta, dict):
                continue
            loc = meta.get("location")
            cc = str(loc[0]).strip().lower() if isinstance(loc, list) and loc else ""
            if cc == "uk":
                cc = "gb"
            if cc:
                by_cc.setdefault(cc, []).append(str(host_name))
        for cc in by_cc:
            by_cc[cc].sort()
        with _ch_nodes_lock:
            _ch_nodes_cache.clear()
            _ch_nodes_cache.update(by_cc)
            _ch_nodes_fetched_at = now
    return by_cc


def get_check_host_nodes_for_countries(countries: list[str], max_per_country: int = 4) -> dict[str, list[str]]:
    """Return {country_code: [node_host, ...]} using live check-host.net nodes with safe fallbacks."""
    live = _fetch_live_check_host_nodes()
    out: dict[str, list[str]] = {}
    for cc in normalize_watchdog_countries(countries):
        picks = (live.get(cc) or [])[:max_per_country]
        if not picks:
            picks = list(WATCHDOG_COUNTRY_MAP[cc]["nodes"])[:max_per_country]
        if picks:
            out[cc] = picks
    return out


def check_host_countries_tcp(
    host: str,
    port: int = 443,
    countries: list[str] | str = "ir",
    min_pass: int = 1,
    timeout: float = 13.0,
) -> dict[str, Any]:
    """Test TCP reachability to host:port across one or more target countries via check-host.net."""
    target_host = (host or "").strip()
    target_port = max(1, min(65535, int(port or 443)))
    cc_list = normalize_watchdog_countries(countries)
    req_pass = max(1, int(min_pass or 1))
    if not target_host:
        return {"ok": False, "clean": False, "passed": 0, "total": 0, "by_country": {}, "blocked_countries": [], "detail": "Host is empty", "error": "Host is empty"}

    country_nodes = get_check_host_nodes_for_countries(cc_list)
    node_to_cc: dict[str, str] = {}
    all_nodes: list[str] = []
    for cc, nlist in country_nodes.items():
        for n in nlist:
            if n not in node_to_cc:
                node_to_cc[n] = cc
                all_nodes.append(n)

    qs = f"host={quote(f'{target_host}:{target_port}', safe='')}" + "".join(
        f"&node={quote(n, safe='')}" for n in all_nodes
    )
    code, init_data, err = _http_get_json(f"https://check-host.net/check-tcp?{qs}", timeout=8.0)
    if code != 200 or not isinstance(init_data, dict) or not init_data.get("request_id"):
        return {
            "ok": False,
            "clean": False,
            "passed": 0,
            "total": 0,
            "by_country": {},
            "blocked_countries": [],
            "detail": err or "check-host.net unavailable",
            "error": err or "check-host.net did not return a request_id",
        }

    req_id = str(init_data["request_id"])
    assigned = list((init_data.get("nodes") or {}).keys()) or all_nodes
    deadline = time.time() + max(4.0, float(timeout))
    latest: dict[str, Any] = {}

    while time.time() < deadline:
        time.sleep(1.4)
        rc, res_data, _ = _http_get_json(f"https://check-host.net/check-result/{quote(req_id, safe='')}", timeout=6.0)
        if rc == 200 and isinstance(res_data, dict):
            latest = res_data
            if assigned and all(latest.get(n) is not None for n in assigned):
                break

    per_node: dict[str, dict[str, Any]] = {}
    by_cc_acc: dict[str, dict[str, Any]] = {}
    total_passed = 0
    total_count = 0
    all_latencies: list[float] = []

    for node_name, val in latest.items():
        if val is None:
            continue
        short = node_name.split(".")[0]
        cc = node_to_cc.get(node_name)
        if not cc:
            prefix = "".join(ch for ch in short if ch.isalpha()).lower()
            cc = "gb" if prefix == "uk" else (prefix if prefix in WATCHDOG_COUNTRY_MAP else cc_list[0])
        acc = by_cc_acc.setdefault(cc, {"passed": 0, "total": 0, "latencies": []})
        acc["total"] += 1
        total_count += 1
        entry = val[0] if isinstance(val, list) and val else val
        if isinstance(entry, dict) and entry.get("time") is not None and not entry.get("error"):
            ms = round(float(entry["time"]) * 1000.0, 1)
            acc["passed"] += 1
            acc["latencies"].append(ms)
            total_passed += 1
            all_latencies.append(ms)
            per_node[short] = {"ok": True, "ms": ms, "country": cc}
        else:
            err_txt = str(entry.get("error") if isinstance(entry, dict) else "unreachable")
            per_node[short] = {"ok": False, "error": err_txt, "country": cc}

    by_country: dict[str, dict[str, Any]] = {}
    blocked_countries: list[str] = []
    detail_parts: list[str] = []
    for cc in cc_list:
        acc = by_cc_acc.get(cc)
        if not acc or acc["total"] == 0:
            continue
        meta = WATCHDOG_COUNTRY_MAP[cc]
        avg_c = round(sum(acc["latencies"]) / len(acc["latencies"]), 1) if acc["latencies"] else None
        is_c_clean = acc["passed"] >= req_pass
        if not is_c_clean:
            blocked_countries.append(cc)
        by_country[cc] = {
            "code": cc,
            "name": meta["name"],
            "flag": meta["flag"],
            "passed": acc["passed"],
            "total": acc["total"],
            "avg_ms": avg_c,
            "clean": is_c_clean,
        }
        ms_s = f" ({int(round(avg_c))}ms)" if avg_c is not None else ""
        detail_parts.append(f"{meta['flag']} {cc.upper()}: {acc['passed']}/{acc['total']} OK{ms_s}")

    avg_ms = round(sum(all_latencies) / len(all_latencies), 1) if all_latencies else None
    overall_clean = (len(by_country) > 0) and (len(blocked_countries) == 0)
    detail = " · ".join(detail_parts) if detail_parts else "check-host.net returned no results"
    return {
        "ok": len(by_country) > 0,
        "clean": overall_clean,
        "passed": total_passed,
        "total": total_count,
        "avg_ms": avg_ms,
        "nodes": per_node,
        "by_country": by_country,
        "blocked_countries": blocked_countries,
        "detail": detail,
        "request_id": req_id,
    }


def apply_smart_balance_order(links: list[dict[str, Any]], user_key: str) -> list[dict[str, Any]]:
    """Deterministically rotate Shared Pool servers per user so users don't all pile onto Server #1."""
    if len(links) <= 1:
        return list(links)

    groups: list[tuple[str, list[dict[str, Any]]]] = []
    idx_map: dict[str, int] = {}
    for lk in links:
        gid = f"node:{lk['node_id']}" if lk.get("node_id") else "local"
        if gid not in idx_map:
            idx_map[gid] = len(groups)
            groups.append((gid, []))
        groups[idx_map[gid]][1].append(lk)

    if len(groups) <= 1:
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


def _notify_admin_telegram(panel_db_path: Path | None, message: str) -> bool:
    if not panel_db_path or not Path(panel_db_path).is_file():
        return False
    try:
        from app.telegram_bot import get_telegram_config, send_telegram_message

        cfg = get_telegram_config(Path(panel_db_path))
        if cfg.get("bot_token") and cfg.get("chat_id"):
            ok, _ = send_telegram_message(cfg["bot_token"], cfg["chat_id"], message)
            return bool(ok)
    except Exception:
        pass
    return False


def _format_blocked_names(blocked_codes: list[str]) -> str:
    names = []
    for cc in blocked_codes:
        m = WATCHDOG_COUNTRY_MAP.get(cc)
        names.append(f"{m['flag']} {m['name']}" if m else cc.upper())
    return ", ".join(names) or "Target Country"


def check_local_vps_clean(
    db_path: Path = DEFAULT_DB_PATH,
    countries: list[str] | str | None = None,
    min_pass: int | None = None,
) -> dict[str, Any]:
    """Run an on-demand multi-country check-host.net TCP check for the Local Main VPS."""
    st = get_settings(db_path)
    host = str(st.get("share_address") or st.get("public_ip") or "").strip()
    if not host:
        return {"ok": False, "error": "Local Main VPS public IP is not configured."}
    enabled_inbs = [i for i in list_inbounds(db_path) if int(i.get("enabled", 1))]
    if not enabled_inbs:
        return {"ok": False, "error": "No enabled local Xray inbounds to test."}
    test_port = int(enabled_inbs[0]["port"])
    cc_list = normalize_watchdog_countries(countries if countries is not None else st.get("watchdog_countries"))
    req_pass = max(1, int(min_pass if min_pass is not None else (st.get("watchdog_min_pass") or 1)))

    chk = check_host_countries_tcp(host, test_port, countries=cc_list, min_pass=req_pass)
    if not chk.get("ok"):
        return {"ok": False, "error": chk.get("error") or chk.get("detail") or "check-host.net unavailable", "check": chk}

    is_clean = bool(chk["clean"])
    streak = 0 if is_clean else (int(st.get("local_clean_fail_streak") or 0) + 1)
    updated_st = update_settings(
        db_path,
        local_clean_status="clean" if is_clean else "filtered",
        local_clean_detail=str(chk.get("detail") or ""),
        local_clean_checked_at=int(time.time()),
        local_clean_fail_streak=streak,
        local_clean_notified=0 if is_clean else int(st.get("local_clean_notified") or 0),
    )
    return {"ok": True, "clean": is_clean, "host": host, "port": test_port, "settings": updated_st, "check": chk}


def check_single_node_clean(
    node_id: int,
    db_path: Path = DEFAULT_DB_PATH,
    countries: list[str] | str | None = None,
    min_pass: int | None = None,
) -> dict[str, Any]:
    """Run an on-demand multi-country check-host.net TCP check for one Remote Node and save its status."""
    node = get_node(int(node_id), db_path=db_path)
    if not node:
        return {"ok": False, "error": "Node not found."}

    st = get_settings(db_path)
    cc_list = normalize_watchdog_countries(countries if countries is not None else st.get("watchdog_countries"))
    req_pass = max(1, int(min_pass if min_pass is not None else (st.get("watchdog_min_pass") or 1)))
    inbs = [i for i in (node.get("inbounds") or []) if int(i.get("enabled", 1))] or (node.get("inbounds") or [])
    test_port = int(inbs[0]["port"]) if inbs else 443
    chk = check_host_countries_tcp(str(node["host"]), test_port, countries=cc_list, min_pass=req_pass)
    if not chk.get("ok"):
        return {"ok": False, "error": chk.get("error") or chk.get("detail") or "check-host.net unavailable", "check": chk}

    is_clean = bool(chk["clean"])
    streak = 0 if is_clean else (int(node.get("clean_fail_streak") or 0) + 1)
    updated = update_node(
        int(node["id"]),
        {
            "clean_status": "clean" if is_clean else "filtered",
            "clean_detail": str(chk.get("detail") or ""),
            "clean_checked_at": int(time.time()),
            "clean_fail_streak": streak,
            "clean_notified": 0 if is_clean else int(node.get("clean_notified") or 0),
        },
        db_path=db_path,
    )
    return {"ok": True, "clean": is_clean, "node": updated, "check": chk}


def run_watchdog_sweep(
    db_path: Path = DEFAULT_DB_PATH,
    panel_db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Sweep Local Main VPS + all enabled Remote Nodes across selected countries & alert via Telegram."""
    st = get_settings(db_path)
    cc_list = normalize_watchdog_countries(st.get("watchdog_countries"))
    min_pass = max(1, int(st.get("watchdog_min_pass") or 1))
    threshold = max(1, int(st.get("watchdog_fail_threshold") or 2))
    notify_tg = bool(int(st.get("watchdog_notify_telegram") if st.get("watchdog_notify_telegram") is not None else 1))

    events: list[dict[str, Any]] = []

    # 1) Check Local Main VPS (if public IP + enabled local inbound exist)
    local_host = str(st.get("share_address") or st.get("public_ip") or "").strip()
    local_inbs = [i for i in list_inbounds(db_path) if int(i.get("enabled", 1))]
    if local_host and local_inbs:
        lport = int(local_inbs[0]["port"])
        lchk = check_host_countries_tcp(local_host, lport, countries=cc_list, min_pass=min_pass)
        if not lchk.get("ok"):
            events.append({"node_id": 0, "name": "Local VPS (Main)", "status": "check_unavailable"})
        elif lchk["clean"]:
            was_notified = bool(int(st.get("local_clean_notified") or 0))
            update_settings(
                db_path,
                local_clean_status="clean",
                local_clean_detail=str(lchk.get("detail") or ""),
                local_clean_checked_at=int(time.time()),
                local_clean_fail_streak=0,
                local_clean_notified=0,
            )
            if was_notified and notify_tg:
                _notify_admin_telegram(
                    panel_db_path,
                    f"✅ <b>Xray Server Recovered</b>\n"
                    f"• Server: <b>Local VPS (Main)</b> (<code>{local_host}:{lport}</code>)\n"
                    f"• Check: {lchk.get('detail')}",
                )
            events.append({"node_id": 0, "name": "Local VPS (Main)", "status": "clean", "detail": lchk.get("detail")})
        else:
            lstreak = int(st.get("local_clean_fail_streak") or 0) + 1
            already_notified = bool(int(st.get("local_clean_notified") or 0))
            reached = lstreak >= threshold
            will_notify = reached and not already_notified
            update_settings(
                db_path,
                local_clean_status="filtered" if reached else "degraded",
                local_clean_detail=str(lchk.get("detail") or ""),
                local_clean_checked_at=int(time.time()),
                local_clean_fail_streak=lstreak,
                local_clean_notified=1 if (already_notified or will_notify) else 0,
            )
            if will_notify and notify_tg:
                blocked_lbl = _format_blocked_names(lchk.get("blocked_countries") or cc_list)
                _notify_admin_telegram(
                    panel_db_path,
                    f"🚨 <b>Xray Server Filtered</b>\n"
                    f"• Server: <b>Local VPS (Main)</b> (<code>{local_host}:{lport}</code>)\n"
                    f"• Blocked in: {blocked_lbl}\n"
                    f"• Check: {lchk.get('detail')}",
                )
            events.append(
                {
                    "node_id": 0,
                    "name": "Local VPS (Main)",
                    "status": "filtered" if reached else "degraded",
                    "streak": lstreak,
                    "notified": bool(will_notify and notify_tg),
                    "detail": lchk.get("detail"),
                }
            )

    # 2) Check all enabled Remote Nodes
    for node in list_nodes(db_path, enabled_only=True):
        ping_ok, _ = node_request(node, "GET", "/ping", timeout=5.0)
        if not ping_ok:
            events.append({"node_id": node["id"], "name": node["name"], "status": "offline_skipped"})
            continue

        inbs = [i for i in (node.get("inbounds") or []) if int(i.get("enabled", 1))] or (node.get("inbounds") or [])
        test_port = int(inbs[0]["port"]) if inbs else 443
        chk = check_host_countries_tcp(str(node["host"]), test_port, countries=cc_list, min_pass=min_pass)
        if not chk.get("ok"):
            events.append({"node_id": node["id"], "name": node["name"], "status": "check_unavailable"})
            continue

        if chk["clean"]:
            was_notified = bool(int(node.get("clean_notified") or 0))
            update_node(
                int(node["id"]),
                {
                    "clean_status": "clean",
                    "clean_detail": str(chk.get("detail") or ""),
                    "clean_checked_at": int(time.time()),
                    "clean_fail_streak": 0,
                    "clean_notified": 0,
                },
                db_path=db_path,
            )
            if was_notified and notify_tg:
                _notify_admin_telegram(
                    panel_db_path,
                    f"✅ <b>Xray Node Recovered</b>\n"
                    f"• Node: <b>{node['name']}</b> (<code>{node['host']}:{test_port}</code>)\n"
                    f"• Check: {chk.get('detail')}",
                )
            events.append({"node_id": node["id"], "name": node["name"], "status": "clean", "detail": chk.get("detail")})
            continue

        streak = int(node.get("clean_fail_streak") or 0) + 1
        already_notified = bool(int(node.get("clean_notified") or 0))
        reached = streak >= threshold
        will_notify = reached and not already_notified
        update_node(
            int(node["id"]),
            {
                "clean_status": "filtered" if reached else "degraded",
                "clean_detail": str(chk.get("detail") or ""),
                "clean_checked_at": int(time.time()),
                "clean_fail_streak": streak,
                "clean_notified": 1 if (already_notified or will_notify) else 0,
            },
            db_path=db_path,
        )
        if will_notify and notify_tg:
            blocked_lbl = _format_blocked_names(chk.get("blocked_countries") or cc_list)
            _notify_admin_telegram(
                panel_db_path,
                f"🚨 <b>Xray Node Filtered</b>\n"
                f"• Node: <b>{node['name']}</b> (<code>{node['host']}:{test_port}</code>)\n"
                f"• Blocked in: {blocked_lbl}\n"
                f"• Check: {chk.get('detail')}",
            )
        events.append(
            {
                "node_id": node["id"],
                "name": node["name"],
                "status": "filtered" if reached else "degraded",
                "streak": streak,
                "notified": bool(will_notify and notify_tg),
                "detail": chk.get("detail"),
            }
        )

    return events


class XrayNodeWatchdog:
    """Periodic daemon checking Local Main VPS and active Xray nodes across selected countries."""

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
