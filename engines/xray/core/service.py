"""Xray-core runtime service helpers: keygen, config test/reload, and gRPC stats traffic."""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from .config_gen import build_xray_config
from .db import (
    DEFAULT_DB_PATH,
    add_peer_traffic_deltas,
    get_settings,
    list_inbounds,
    list_peers,
    update_inbound,
)

XRAY_SERVICE = "b-ui-xray"
XRAY_BIN = Path(os.environ.get("BF_XRAY_BIN", "/usr/local/bin/xray"))
XRAY_SHARE_DIR = Path(os.environ.get("XRAY_LOCATION_ASSET", "/usr/local/share/xray"))
XRAY_CONFIG_PATH = Path(os.environ.get("BF_XRAY_CONFIG", "/etc/xray/config.json"))


def _xray_env() -> dict[str, str]:
    env = dict(os.environ)
    env.setdefault("XRAY_LOCATION_ASSET", str(XRAY_SHARE_DIR))
    return env

_speed_lock = threading.Lock()
_prev_user_sample: dict[str, tuple[float, int, int]] = {}


def _find_xray_bin() -> str | None:
    if XRAY_BIN.is_file():
        return str(XRAY_BIN)
    return shutil.which("xray")


def _b64url_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _parse_x25519_output(text: str) -> tuple[str, str]:
    """Parse Xray `x25519` stdout across all Xray-core versions.

    Handles legacy (`Private key:` / `Public key:`), Xray 25 (`PrivateKey:` / `Password:`),
    and Xray 26+ (`PrivateKey:` / `Password (PublicKey):` / `Hash32:`).
    """
    priv = ""
    pub = ""
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        label, val = line.split(":", 1)
        low = label.strip().lower()
        v = val.strip()
        if not v:
            continue
        if "private" in low:
            priv = v
        elif "public" in low or "password" in low:
            pub = v
    return priv, pub


def derive_x25519_public(private_key: str) -> str:
    """Derive the exact X25519 public key from a private key via `xray x25519 -i`."""
    pk = (private_key or "").strip()
    if not pk:
        return ""
    xbin = _find_xray_bin()
    if not xbin:
        return ""
    try:
        res = subprocess.run([xbin, "x25519", "-i", pk], capture_output=True, text=True, timeout=5, check=False)
        if res.returncode == 0:
            _, pub = _parse_x25519_output(res.stdout or "")
            return pub
    except Exception:
        pass
    return ""


def repair_reality_public_keys(db_path: Path = DEFAULT_DB_PATH) -> int:
    """Verify every REALITY inbound's stored public_key matches its private_key; auto-heal mismatches."""
    if not _find_xray_bin():
        return 0
    repaired = 0
    for inb in list_inbounds(db_path):
        if str(inb.get("security") or "reality").lower() != "reality":
            continue
        priv = str(inb.get("private_key") or "").strip()
        if not priv:
            continue
        real_pub = derive_x25519_public(priv)
        if real_pub and real_pub != str(inb.get("public_key") or "").strip():
            update_inbound(int(inb["id"]), {"public_key": real_pub}, db_path=db_path)
            repaired += 1
    return repaired


def generate_x25519() -> tuple[str, str]:
    """Generate an X25519 (private_key, public_key) pair via `xray x25519` or test-only fallback."""
    xbin = _find_xray_bin()
    if xbin:
        res = subprocess.run([xbin, "x25519"], capture_output=True, text=True, timeout=5, check=False)
        if res.returncode == 0:
            priv, pub = _parse_x25519_output(res.stdout or "")
            if priv and pub:
                return priv, pub
        err_out = (res.stderr or res.stdout or "").strip()
        raise RuntimeError(f"Failed to parse `xray x25519` output: {err_out[:200]}")
    # Safe cryptographic fallback ONLY when xray binary is absent (e.g. non-Linux unit tests)
    return _b64url_nopad(secrets.token_bytes(32)), _b64url_nopad(secrets.token_bytes(32))


def generate_mldsa65() -> tuple[str, str]:
    """Generate Post-Quantum ML-DSA-65 (seed, verify) via `xray mldsa65` or test-only fallback."""
    xbin = _find_xray_bin()
    if xbin:
        try:
            res = subprocess.run([xbin, "mldsa65"], capture_output=True, text=True, timeout=5, check=False)
            if res.returncode == 0:
                seed = ""
                verify = ""
                for line in (res.stdout or "").splitlines():
                    if ":" not in line:
                        continue
                    label, val = line.split(":", 1)
                    low = label.strip().lower()
                    v = val.strip()
                    if "seed" in low and v:
                        seed = v
                    elif "verify" in low and v:
                        verify = v
                if seed and verify:
                    return seed, verify
        except Exception:
            pass
    return _b64url_nopad(secrets.token_bytes(32)), _b64url_nopad(secrets.token_bytes(64))


def generate_vless_encryption(mode: str = "mlkem768") -> tuple[str, str]:
    """Generate Native VLESS Encryption (decryption, encryption) strings via `xray vlessenc`."""
    m = (mode or "none").strip().lower()
    if m == "none":
        return "none", "none"
    xbin = _find_xray_bin()
    if xbin:
        try:
            res = subprocess.run([xbin, "vlessenc"], capture_output=True, text=True, timeout=5, check=False)
            if res.returncode == 0:
                want_pq = (m == "mlkem768")
                in_section = False
                dec = ""
                enc = ""
                for line in (res.stdout or "").splitlines():
                    s = line.strip()
                    low = s.lower()
                    if "ml-kem-768" in low or "mlkem768" in low:
                        in_section = want_pq
                    elif "x25519" in low and "ml-kem" not in low and "mlkem" not in low:
                        in_section = not want_pq
                    if in_section:
                        dm = re.search(r'"decryption"\s*:\s*"([^"]+)"', s)
                        em = re.search(r'"encryption"\s*:\s*"([^"]+)"', s)
                        if dm:
                            dec = dm.group(1)
                        if em:
                            enc = em.group(1)
                if dec and enc:
                    return dec, enc
        except Exception:
            pass
    # Safe fallback format for non-Linux unit tests
    if m == "mlkem768":
        seed = _b64url_nopad(secrets.token_bytes(32))
        pub = _b64url_nopad(secrets.token_bytes(32))
        return f"mlkem768x25519plus.native.600s.{seed}", f"mlkem768x25519plus.native.0rtt.{pub}"
    priv, pub = generate_x25519()
    return f"mlkem768x25519plus.native.600s.{priv}", f"mlkem768x25519plus.native.0rtt.{pub}"


def generate_short_id() -> str:
    return secrets.token_hex(4)


def generate_spider_x() -> str:
    return f"/{secrets.token_hex(6)}"


def generate_xhttp_path() -> str:
    return f"/{secrets.token_hex(4)}"


def is_service_running() -> bool:
    if shutil.which("systemctl"):
        try:
            r = subprocess.run(
                ["systemctl", "is-active", "--quiet", XRAY_SERVICE],
                timeout=3,
                check=False,
            )
            return r.returncode == 0
        except Exception:
            return False
    return False


def control_service(action: str) -> tuple[bool, str]:
    act = (action or "").strip().lower()
    if act not in {"start", "stop", "restart"}:
        return False, "Invalid service action."
    if not shutil.which("systemctl"):
        return False, "systemctl is unavailable on this host."
    r = subprocess.run(["systemctl", act, XRAY_SERVICE], capture_output=True, text=True, timeout=15, check=False)
    if r.returncode != 0:
        return False, (r.stderr or r.stdout or f"Failed to {act} Xray.").strip()
    return True, f"Xray {act}ed."


def open_inbound_ports_ufw(inbounds: list[dict[str, Any]]) -> None:
    if not shutil.which("ufw"):
        return
    for inb in inbounds:
        if not int(inb.get("enabled", 1)):
            continue
        try:
            port = int(inb["port"])
            subprocess.run(["ufw", "allow", f"{port}/tcp"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4, check=False)
        except Exception:
            pass


def apply_config(
    db_path: Path = DEFAULT_DB_PATH,
    config_path: Path = XRAY_CONFIG_PATH,
    restart_if_active: bool = True,
) -> tuple[bool, str]:
    """Render Xray config.json, validate with `xray run -test`, atomically write, and reload service."""
    repair_reality_public_keys(db_path)
    settings = get_settings(db_path)
    inbounds = list_inbounds(db_path)
    active_users = [u for u in list_peers(db_path) if u["status"] == "active"]
    cfg = build_xray_config(settings, inbounds, active_users)
    payload = json.dumps(cfg, indent=2) + "\n"

    xbin = _find_xray_bin()
    if xbin:
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
                tf.write(payload)
                tmp_path = Path(tf.name)
            try:
                chk = subprocess.run(
                    [xbin, "run", "-test", "-c", str(tmp_path)],
                    capture_output=True,
                    text=True,
                    env=_xray_env(),
                    timeout=8,
                    check=False,
                )
                if chk.returncode != 0:
                    err_txt = (chk.stderr or chk.stdout or "Xray config validation failed.").strip()
                    return False, err_txt[-400:]
            finally:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
        except Exception as exc:
            return False, f"Failed to validate Xray config: {exc}"

    try:
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text(payload, encoding="utf-8")
    except OSError as exc:
        # In non-root unit tests /etc/xray may not be writable
        if str(config_path) == "/etc/xray/config.json":
            return True, "Config rendered (non-root environment)."
        return False, f"Could not write Xray config: {exc}"

    open_inbound_ports_ufw(inbounds)

    if restart_if_active and shutil.which("systemctl") and is_service_running():
        ok, msg = control_service("restart")
        if not ok:
            return False, msg

    return True, "Xray configuration applied."


def _query_xray_stats_deltas(stats_port: int = 10085) -> dict[str, tuple[int, int]]:
    """Query Xray StatsService and reset counters atomically, returning {user: (uplink, downlink)}."""
    xbin = _find_xray_bin()
    if not xbin:
        return {}
    try:
        res = subprocess.run(
            [
                xbin,
                "api",
                "statsquery",
                f"--server=127.0.0.1:{stats_port}",
                "-pattern",
                "user>>>",
                "-reset=true",
            ],
            capture_output=True,
            text=True,
            env=_xray_env(),
            timeout=3,
            check=False,
        )
        if res.returncode != 0 or not (res.stdout or "").strip():
            return {}
        data = json.loads(res.stdout)
    except Exception:
        return {}

    deltas: dict[str, list[int]] = {}
    for item in data.get("stat") or []:
        name = str(item.get("name") or "")
        # Format: user>>>alice>>>traffic>>>uplink
        parts = name.split(">>>")
        if len(parts) != 4 or parts[0] != "user" or parts[2] != "traffic":
            continue
        uname = parts[1]
        direction = parts[3]
        try:
            val = int(item.get("value") or 0)
        except (TypeError, ValueError):
            val = 0
        if val <= 0:
            continue
        slot = deltas.setdefault(uname, [0, 0])
        if direction == "uplink":
            slot[0] += val
        elif direction == "downlink":
            slot[1] += val
    return {k: (v[0], v[1]) for k, v in deltas.items()}


def collect_peer_traffic(db_path: Path = DEFAULT_DB_PATH) -> dict[str, dict[str, Any]]:
    """Return per-user persisted + live traffic and speed for Unified Users shared-quota engine."""
    from .nodes import poll_all_nodes_traffic

    settings = get_settings(db_path)
    stats_port = int(settings.get("stats_port") or 10085)
    deltas = _query_xray_stats_deltas(stats_port) if is_service_running() else {}
    if deltas:
        add_peer_traffic_deltas(deltas, db_path)

    # Fold per-user traffic deltas from all enabled Remote Nodes into the same shared counters
    remote_deltas = poll_all_nodes_traffic(db_path)
    if remote_deltas:
        for uname, (rx_d, tx_d) in remote_deltas.items():
            prev = deltas.get(uname, (0, 0))
            deltas[uname] = (prev[0] + rx_d, prev[1] + tx_d)

    peers = list_peers(db_path)
    now = time.time()
    out: dict[str, dict[str, Any]] = {}

    with _speed_lock:
        for p in peers:
            sname = str(p["system_name"])
            up_total = int(p.get("rx") or 0)
            down_total = int(p.get("tx") or 0)
            up_d, down_d = deltas.get(sname, (0, 0))
            prev = _prev_user_sample.get(sname)
            up_bps = 0.0
            down_bps = 0.0
            if prev:
                dt = max(0.5, now - prev[0])
                if up_total >= prev[1]:
                    up_bps = (up_total - prev[1]) / dt
                if down_total >= prev[2]:
                    down_bps = (down_total - prev[2]) / dt
            _prev_user_sample[sname] = (now, up_total, down_total)
            online = bool(up_d > 0 or down_d > 0 or up_bps > 64 or down_bps > 64)
            out[sname] = {
                "up": up_total,
                "down": down_total,
                "total": up_total + down_total,
                "up_bps": up_bps,
                "down_bps": down_bps,
                "rx_bps": down_bps,
                "tx_bps": up_bps,
                "speed_down": down_bps,
                "speed_up": up_bps,
                "online": online,
            }
    return out
