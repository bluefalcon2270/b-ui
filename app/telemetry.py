"""Live system & network telemetry + persistent multi-tier SQLite history recorder."""

from __future__ import annotations

import json
import os
import platform
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

import psutil

NET_BUCKETS = ("edge", "ovpn", "wg", "awg", "warp")

_net_lock = threading.Lock()
_prev_sample: dict[str, Any] = {
    "ts": 0.0,
    "edge": (0, 0),
    "ovpn": (0, 0),
    "wg": (0, 0),
    "awg": (0, 0),
    "warp": (0, 0),
}

_VIRTUAL_PREFIXES = (
    "lo",
    "tun",
    "tap",
    "wg",
    "awg",
    "docker",
    "br-",
    "veth",
    "virbr",
    "tailscale",
    "zt",
)

# (seconds_window, preferred_tier)
RANGE_SPECS: dict[str, tuple[int | None, int]] = {
    "1m": (60, 1),
    "5m": (300, 1),
    "30m": (1800, 2),
    "1h": (3600, 2),
    "6h": (21600, 2),
    "12h": (43200, 2),
    "1d": (86400, 2),
    "1w": (7 * 86400, 3),
    "1mo": (30 * 86400, 3),
    "all": (None, 3),
}


def _format_uptime(seconds: float) -> str:
    secs = max(0, int(seconds))
    days, rem = divmod(secs, 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    parts.append(f"{mins}m")
    return " ".join(parts)


def _classify_interfaces() -> dict[str, tuple[int, int]]:
    """Aggregate (bytes_sent, bytes_recv) cleanly without double-counting tunnels."""
    totals = {b: [0, 0] for b in NET_BUCKETS}

    try:
        counters = psutil.net_io_counters(pernic=True) or {}
    except Exception:  # noqa: BLE001
        counters = {}

    for nic, st in counters.items():
        low = nic.lower()
        if low.startswith("wgcf") or low == "warp":
            totals["warp"][0] += st.bytes_sent
            totals["warp"][1] += st.bytes_recv
        elif low.startswith("awg"):
            totals["awg"][0] += st.bytes_sent
            totals["awg"][1] += st.bytes_recv
        elif low.startswith("wg"):
            totals["wg"][0] += st.bytes_sent
            totals["wg"][1] += st.bytes_recv
        elif low.startswith("tun") or low.startswith("tap"):
            totals["ovpn"][0] += st.bytes_sent
            totals["ovpn"][1] += st.bytes_recv
        elif not low.startswith(_VIRTUAL_PREFIXES):
            totals["edge"][0] += st.bytes_sent
            totals["edge"][1] += st.bytes_recv

    return {b: (totals[b][0], totals[b][1]) for b in NET_BUCKETS}


def _detect_os_distro() -> str:
    """Return a clean Linux distro name with point release (e.g. Debian 12.11 (bookworm))."""
    os_release = Path("/etc/os-release")
    if os_release.is_file():
        info: dict[str, str] = {}
        try:
            for line in os_release.read_text(encoding="utf-8", errors="ignore").splitlines():
                if "=" in line and not line.lstrip().startswith("#"):
                    k, v = line.split("=", 1)
                    info[k.strip()] = v.strip().strip('"').strip("'")
        except OSError:
            info = {}

        distro_id = info.get("ID", "").lower()
        codename = info.get("VERSION_CODENAME", "")
        pretty = info.get("PRETTY_NAME", "")

        if distro_id == "debian":
            deb_ver_file = Path("/etc/debian_version")
            if deb_ver_file.is_file():
                try:
                    deb_ver = deb_ver_file.read_text(encoding="utf-8", errors="ignore").strip()
                    if deb_ver and deb_ver[0].isdigit():
                        return f"Debian {deb_ver} ({codename})" if codename else f"Debian {deb_ver}"
                except OSError:
                    pass
        if pretty:
            return pretty

    return f"{platform.system()} {platform.release()}"


def collect_sysinfo() -> dict[str, Any]:
    raw_per_core = psutil.cpu_percent(interval=None, percpu=True) or []
    cpu_per_core = [round(float(v), 1) for v in raw_per_core]
    cpu_cores = len(cpu_per_core) or (psutil.cpu_count(logical=True) or 1)
    if cpu_per_core:
        cpu_pct = round(sum(cpu_per_core) / len(cpu_per_core), 1)
    else:
        cpu_pct = round(float(psutil.cpu_percent(interval=None)), 1)
        cpu_per_core = [cpu_pct]

    vm = psutil.virtual_memory()
    sm = psutil.swap_memory()
    try:
        disk = psutil.disk_usage("/")
    except Exception:  # noqa: BLE001
        disk = psutil.disk_usage(os.getcwd())

    now = time.time()
    uptime_secs = max(0.0, now - psutil.boot_time())

    net = _classify_interfaces()
    speeds: dict[str, tuple[float, float]] = {}
    with _net_lock:
        dt = now - _prev_sample["ts"] if _prev_sample["ts"] > 0 else 0.0
        for bucket in NET_BUCKETS:
            cur_s, cur_r = net[bucket]
            prev_s, prev_r = _prev_sample[bucket]
            if dt > 0.1:
                sp_s = max(0.0, (cur_s - prev_s) / dt)
                sp_r = max(0.0, (cur_r - prev_r) / dt)
            else:
                sp_s = sp_r = 0.0
            speeds[bucket] = (sp_s, sp_r)
            _prev_sample[bucket] = (cur_s, cur_r)
        _prev_sample["ts"] = now

    load_avg = "N/A"
    if hasattr(os, "getloadavg"):
        try:
            l1, l5, l15 = os.getloadavg()
            load_avg = f"{l1:.2f}, {l5:.2f}, {l15:.2f}"
        except OSError:
            pass

    os_distro = _detect_os_distro()
    kernel = f"{platform.system()} {platform.release()}"
    arch = platform.machine() or "unknown"

    return {
        "ts": int(now),
        "cpu_percent": cpu_pct,
        "cpu_cores": cpu_cores,
        "cpu_per_core": cpu_per_core,
        "ram_percent": round(vm.percent, 1),
        "ram_used": vm.used,
        "ram_total": vm.total,
        "swap_percent": round(sm.percent, 1),
        "swap_used": sm.used,
        "swap_total": sm.total,
        "disk_percent": round(disk.percent, 1),
        "disk_used": disk.used,
        "disk_total": disk.total,
        "uptime": _format_uptime(uptime_secs),
        "load_avg": load_avg,
        "os_distro": os_distro,
        "kernel": kernel,
        "arch": arch,
        "os_info": os_distro,
        "network": {
            bucket: {
                "sent": net[bucket][0],
                "recv": net[bucket][1],
                "speed_up": round(speeds[bucket][0], 1),
                "speed_down": round(speeds[bucket][1], 1),
            }
            for bucket in NET_BUCKETS
        },
    }


def _compact_net_speeds(snap: dict[str, Any]) -> dict[str, list[float]]:
    net = snap.get("network") or {}
    return {
        b: [
            round(float((net.get(b) or {}).get("speed_down", 0.0)), 1),
            round(float((net.get(b) or {}).get("speed_up", 0.0)), 1),
        ]
        for b in NET_BUCKETS
    }


class MetricsRecorder:
    """Lightweight multi-tier SQLite telemetry recorder (2s / 1m / 15m ring buffers)."""

    def __init__(self, db_path: Path, sample_interval: float = 2.0) -> None:
        self.db_path = Path(db_path)
        self.sample_interval = sample_interval
        self._lock = threading.Lock()
        self._stop_evt = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_snap: dict[str, Any] | None = None
        self._last_t2_bucket = 0
        self._last_t3_bucket = 0
        self._last_prune = 0

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_evt.clear()
            self._thread = threading.Thread(
                target=self._run_loop, name="bf-metrics-recorder", daemon=True
            )
            self._thread.start()

    def stop(self) -> None:
        self._stop_evt.set()

    def record_once(self) -> dict[str, Any]:
        snap = collect_sysinfo()
        self._persist_sample(snap)
        with self._lock:
            self._last_snap = snap
        return snap

    def latest(self) -> dict[str, Any]:
        with self._lock:
            snap = self._last_snap
        if snap is None or (time.time() - float(snap.get("ts", 0))) > 4.0:
            return self.record_once()
        return snap

    def _run_loop(self) -> None:
        # Warm up psutil CPU delta first
        try:
            psutil.cpu_percent(interval=None, percpu=True)
        except Exception:  # noqa: BLE001
            pass
        while not self._stop_evt.is_set():
            try:
                self.record_once()
            except Exception:  # noqa: BLE001
                pass
            self._stop_evt.wait(self.sample_interval)

    def _persist_sample(self, snap: dict[str, Any]) -> None:
        ts = int(snap["ts"])
        cores_json = json.dumps(snap.get("cpu_per_core") or [snap["cpu_percent"]])
        net_json = json.dumps(_compact_net_speeds(snap))

        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO metrics_history
                (tier, ts, cpu, cpu_cores_json, ram, ram_used, swap, swap_used, disk, disk_used, net_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    1,
                    ts,
                    float(snap["cpu_percent"]),
                    cores_json,
                    float(snap["ram_percent"]),
                    int(snap["ram_used"]),
                    float(snap["swap_percent"]),
                    int(snap["swap_used"]),
                    float(snap["disk_percent"]),
                    int(snap["disk_used"]),
                    net_json,
                ),
            )

            # Tier 2: 1-minute bucket rollup
            b2 = (ts // 60) * 60
            if b2 != self._last_t2_bucket:
                self._rollup_bucket(conn, src_tier=1, dst_tier=2, bucket_ts=b2, span=60, fallback_snap=snap)
                self._last_t2_bucket = b2

            # Tier 3: 15-minute bucket rollup
            b3 = (ts // 900) * 900
            if b3 != self._last_t3_bucket:
                self._rollup_bucket(conn, src_tier=2, dst_tier=3, bucket_ts=b3, span=900, fallback_snap=snap)
                self._last_t3_bucket = b3

            # Periodic pruning every 60s keeps SQLite tiny forever
            if ts - self._last_prune >= 60:
                conn.execute("DELETE FROM metrics_history WHERE tier = 1 AND ts < ?", (ts - 1200,))
                conn.execute("DELETE FROM metrics_history WHERE tier = 2 AND ts < ?", (ts - 172800,))
                conn.execute("DELETE FROM metrics_history WHERE tier = 3 AND ts < ?", (ts - 365 * 86400,))
                self._last_prune = ts

            conn.commit()
        finally:
            conn.close()

    def _rollup_bucket(
        self,
        conn: sqlite3.Connection,
        src_tier: int,
        dst_tier: int,
        bucket_ts: int,
        span: int,
        fallback_snap: dict[str, Any],
    ) -> None:
        rows = conn.execute(
            """
            SELECT cpu, cpu_cores_json, ram, ram_used, swap, swap_used, disk, disk_used, net_json
            FROM metrics_history
            WHERE tier = ? AND ts >= ? AND ts < ?
            """,
            (src_tier, bucket_ts - span, bucket_ts + span),
        ).fetchall()

        if not rows:
            cores_json = json.dumps(fallback_snap.get("cpu_per_core") or [fallback_snap["cpu_percent"]])
            net_json = json.dumps(_compact_net_speeds(fallback_snap))
            conn.execute(
                """
                INSERT OR REPLACE INTO metrics_history
                (tier, ts, cpu, cpu_cores_json, ram, ram_used, swap, swap_used, disk, disk_used, net_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    dst_tier,
                    bucket_ts,
                    float(fallback_snap["cpu_percent"]),
                    cores_json,
                    float(fallback_snap["ram_percent"]),
                    int(fallback_snap["ram_used"]),
                    float(fallback_snap["swap_percent"]),
                    int(fallback_snap["swap_used"]),
                    float(fallback_snap["disk_percent"]),
                    int(fallback_snap["disk_used"]),
                    net_json,
                ),
            )
            return

        n = len(rows)
        avg_cpu = round(sum(r[0] for r in rows) / n, 1)
        avg_ram = round(sum(r[2] for r in rows) / n, 1)
        avg_ram_u = int(sum(r[3] for r in rows) / n)
        avg_swap = round(sum(r[4] for r in rows) / n, 1)
        avg_swap_u = int(sum(r[5] for r in rows) / n)
        avg_disk = round(sum(r[6] for r in rows) / n, 1)
        avg_disk_u = int(sum(r[7] for r in rows) / n)

        # Average per-core arrays & network speed arrays safely
        core_sums: list[float] = []
        core_cnt = 0
        net_sums = {b: [0.0, 0.0] for b in NET_BUCKETS}
        for r in rows:
            try:
                ca = json.loads(r[1])
                if isinstance(ca, list) and ca:
                    if not core_sums:
                        core_sums = [0.0] * len(ca)
                    if len(ca) == len(core_sums):
                        for i, val in enumerate(ca):
                            core_sums[i] += float(val)
                        core_cnt += 1
            except Exception:  # noqa: BLE001
                pass
            try:
                nd = json.loads(r[8])
                if isinstance(nd, dict):
                    for b in NET_BUCKETS:
                        pair = nd.get(b)
                        if isinstance(pair, list) and len(pair) == 2:
                            net_sums[b][0] += float(pair[0])
                            net_sums[b][1] += float(pair[1])
            except Exception:  # noqa: BLE001
                pass

        avg_cores = [round(v / core_cnt, 1) for v in core_sums] if core_cnt else [avg_cpu]
        avg_net = {b: [round(net_sums[b][0] / n, 1), round(net_sums[b][1] / n, 1)] for b in NET_BUCKETS}

        conn.execute(
            """
            INSERT OR REPLACE INTO metrics_history
            (tier, ts, cpu, cpu_cores_json, ram, ram_used, swap, swap_used, disk, disk_used, net_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                dst_tier,
                bucket_ts,
                avg_cpu,
                json.dumps(avg_cores),
                avg_ram,
                avg_ram_u,
                avg_swap,
                avg_swap_u,
                avg_disk,
                avg_disk_u,
                json.dumps(avg_net),
            ),
        )

    def query_history(self, range_key: str = "1m", max_points: int = 80) -> dict[str, Any]:
        key = (range_key or "1m").strip().lower()
        if key not in RANGE_SPECS:
            key = "1m"
        window_secs, pref_tier = RANGE_SPECS[key]

        current = self.latest()
        now_ts = int(current["ts"])
        since_ts = (now_ts - window_secs) if window_secs is not None else 0

        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        try:
            rows = self._fetch_tier(conn, pref_tier, since_ts)
            # Graceful fallback to finer tier on freshly booted / newly updated servers
            if len(rows) < 2 and pref_tier == 3:
                rows = self._fetch_tier(conn, 2, since_ts)
            if len(rows) < 2 and pref_tier >= 2:
                rows = self._fetch_tier(conn, 1, since_ts)
        finally:
            conn.close()

        points = []
        for r in rows:
            try:
                cores = json.loads(r[2])
            except Exception:  # noqa: BLE001
                cores = [r[1]]
            try:
                net = json.loads(r[9])
            except Exception:  # noqa: BLE001
                net = {}
            points.append(
                {
                    "ts": r[0],
                    "cpu": r[1],
                    "cores": cores,
                    "ram": r[3],
                    "ram_used": r[4],
                    "swap": r[5],
                    "swap_used": r[6],
                    "disk": r[7],
                    "disk_used": r[8],
                    "net": net,
                }
            )

        # Downsample evenly if more than max_points
        if len(points) > max_points:
            step = (len(points) - 1) / (max_points - 1)
            points = [points[round(i * step)] for i in range(max_points)]

        return {
            "ok": True,
            "range": key,
            "current": current,
            "points": points,
        }

    @staticmethod
    def _fetch_tier(conn: sqlite3.Connection, tier: int, since_ts: int) -> list[tuple[Any, ...]]:
        return conn.execute(
            """
            SELECT ts, cpu, cpu_cores_json, ram, ram_used, swap, swap_used, disk, disk_used, net_json
            FROM metrics_history
            WHERE tier = ? AND ts >= ?
            ORDER BY ts ASC
            """,
            (tier, since_ts),
        ).fetchall()
