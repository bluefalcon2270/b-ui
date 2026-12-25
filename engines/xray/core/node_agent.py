#!/usr/bin/env python3
"""BlueFalcon Lightweight Xray Node Agent (zero external dependencies).

Deployed standalone to remote VPSes at `/opt/b-ui-xray-agent/agent.py` — no full b-ui
panel, Flask, or web UI needed on remote servers (~15 MB RAM, pure Python 3 stdlib).
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import random
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

AGENT_VERSION = "v1.89"
DEFAULT_TARGET = "www.microsoft.com:443"
VALID_TRANSPORTS = ("raw", "xhttp")
VALID_XHTTP_MODES = ("auto", "packet-up", "stream-up", "stream-one")
VALID_SECURITIES = ("reality", "tls")
VALID_UTLS = ("chrome", "randomized", "firefox", "safari", "ios", "android", "edge", "random")
VALID_VLESS_ENC = ("none", "x25519", "mlkem768")


def _b64url_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def sanitize_target(raw: str) -> str:
    s = (raw or "").strip()
    s = re.sub(r"^https?://", "", s, flags=re.IGNORECASE)
    s = s.split("/", 1)[0].strip()
    if not s:
        return DEFAULT_TARGET
    if ":" in s:
        host, port_s = s.rsplit(":", 1)
        if not port_s.isdigit():
            return f"{host}:443"
        return f"{host.lower()}:{int(port_s)}"
    return f"{s.lower()}:443"


def sni_short_name(target: str) -> str:
    host = sanitize_target(target).split(":")[0].lower()
    host = re.sub(r"^(www|dl|cdn|swdist|fonts|aws|api|m)\.", "", host)
    parts = host.split(".")
    base = parts[0] if parts else "Reality"
    return base.capitalize()


def parse_x25519_output(text: str) -> tuple[str, str]:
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


class XrayNodeRuntime:
    """Self-contained SQLite + Xray-core controller for a single remote VPS node."""

    def __init__(
        self,
        db_path: Path,
        config_path: Path,
        token: str,
        xray_bin: str | None = None,
        xray_service: str = "b-ui-xray",
        node_name: str = "",
        public_ip: str = "",
    ):
        self.db_path = Path(db_path)
        self.config_path = Path(config_path)
        self.token = str(token or "").strip()
        self.xray_bin = xray_bin
        self.xray_service = xray_service
        _default_warp = self.db_path.parent / "actions.sh"
        if not _default_warp.is_file() and Path("/opt/b-ui/engines/warp/core/actions.sh").is_file():
            _default_warp = Path("/opt/b-ui/engines/warp/core/actions.sh")
        self.warp_script = Path(os.environ.get("BF_WARP_SCRIPT", str(_default_warp)))
        self.wgcf_conf = Path(os.environ.get("BF_WGCF_CONF", "/etc/wireguard/wgcf.conf"))
        self._lock = threading.RLock()
        self._warp_lock = threading.Lock()
        self._init_db(node_name=node_name, public_ip=public_ip)

    def _conn(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self, node_name: str = "", public_ip: str = "") -> None:
        conn = self._conn()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    node_name TEXT NOT NULL DEFAULT '',
                    public_ip TEXT NOT NULL DEFAULT '',
                    share_address TEXT NOT NULL DEFAULT '',
                    block_private INTEGER NOT NULL DEFAULT 1,
                    block_bittorrent INTEGER NOT NULL DEFAULT 1,
                    block_ads INTEGER NOT NULL DEFAULT 0,
                    warp_outbound INTEGER NOT NULL DEFAULT 1,
                    stats_port INTEGER NOT NULL DEFAULT 10085,
                    dns TEXT NOT NULL DEFAULT '1.1.1.1',
                    dns2 TEXT NOT NULL DEFAULT '1.0.0.1'
                );
                INSERT OR IGNORE INTO settings (id) VALUES (1);

                CREATE TABLE IF NOT EXISTS inbounds (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    remark TEXT NOT NULL DEFAULT 'Reality',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    port INTEGER NOT NULL UNIQUE,
                    transport TEXT NOT NULL DEFAULT 'raw',
                    xhttp_mode TEXT NOT NULL DEFAULT 'auto',
                    xhttp_path TEXT NOT NULL DEFAULT '/api',
                    security TEXT NOT NULL DEFAULT 'reality',
                    flow TEXT NOT NULL DEFAULT 'xtls-rprx-vision',
                    dest TEXT NOT NULL DEFAULT 'www.microsoft.com:443',
                    snis TEXT NOT NULL DEFAULT 'www.microsoft.com',
                    utls TEXT NOT NULL DEFAULT 'chrome',
                    public_key TEXT NOT NULL DEFAULT '',
                    private_key TEXT NOT NULL DEFAULT '',
                    short_id TEXT NOT NULL DEFAULT '',
                    spider_x TEXT NOT NULL DEFAULT '/',
                    mldsa65_enabled INTEGER NOT NULL DEFAULT 0,
                    mldsa65_seed TEXT NOT NULL DEFAULT '',
                    mldsa65_verify TEXT NOT NULL DEFAULT '',
                    vless_enc_mode TEXT NOT NULL DEFAULT 'none',
                    vless_decryption TEXT NOT NULL DEFAULT 'none',
                    vless_encryption TEXT NOT NULL DEFAULT 'none',
                    tls_cert_path TEXT NOT NULL DEFAULT '',
                    tls_key_path TEXT NOT NULL DEFAULT '',
                    sniffing INTEGER NOT NULL DEFAULT 1,
                    sort_order INTEGER NOT NULL DEFAULT 1,
                    exclude_sub INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS users (
                    system_name TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    uuid TEXT UNIQUE NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    allowed_inbounds TEXT NOT NULL DEFAULT ''
                );
                """
            )
            scols = {r[1] for r in conn.execute("PRAGMA table_info(settings)").fetchall()}
            if "warp_outbound" not in scols:
                conn.execute("ALTER TABLE settings ADD COLUMN warp_outbound INTEGER NOT NULL DEFAULT 1")
            ucols = {r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
            if "allowed_inbounds" not in ucols:
                conn.execute("ALTER TABLE users ADD COLUMN allowed_inbounds TEXT NOT NULL DEFAULT ''")
            if node_name:
                conn.execute("UPDATE settings SET node_name = ? WHERE id = 1", (node_name,))
            if public_ip:
                conn.execute("UPDATE settings SET public_ip = ? WHERE id = 1", (public_ip,))
            conn.commit()
        finally:
            conn.close()

    def _find_xray(self) -> str | None:
        if self.xray_bin and Path(self.xray_bin).is_file():
            return self.xray_bin
        if Path("/usr/local/bin/xray").is_file():
            return "/usr/local/bin/xray"
        return shutil.which("xray")

    def _xray_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env.setdefault("XRAY_LOCATION_ASSET", "/usr/local/share/xray")
        return env

    def is_xray_running(self) -> bool:
        if not shutil.which("systemctl"):
            return True
        try:
            r = subprocess.run(["systemctl", "is-active", "--quiet", self.xray_service], timeout=3, check=False)
            return r.returncode == 0
        except Exception:
            return False

    def generate_x25519(self) -> tuple[str, str]:
        xbin = self._find_xray()
        if xbin:
            r = subprocess.run([xbin, "x25519"], capture_output=True, text=True, timeout=5, check=False)
            if r.returncode == 0:
                priv, pub = parse_x25519_output(r.stdout or "")
                if priv and pub:
                    return priv, pub
        return _b64url_nopad(secrets.token_bytes(32)), _b64url_nopad(secrets.token_bytes(32))

    def generate_mldsa65(self) -> tuple[str, str]:
        xbin = self._find_xray()
        if xbin:
            try:
                r = subprocess.run([xbin, "mldsa65"], capture_output=True, text=True, timeout=5, check=False)
                if r.returncode == 0:
                    seed, verify = "", ""
                    for line in (r.stdout or "").splitlines():
                        if ":" not in line:
                            continue
                        k, v = line.split(":", 1)
                        if "seed" in k.lower() and v.strip():
                            seed = v.strip()
                        elif "verify" in k.lower() and v.strip():
                            verify = v.strip()
                    if seed and verify:
                        return seed, verify
            except Exception:
                pass
        return _b64url_nopad(secrets.token_bytes(32)), _b64url_nopad(secrets.token_bytes(64))

    def generate_vless_enc(self, mode: str) -> tuple[str, str]:
        m = (mode or "none").strip().lower()
        if m == "none":
            return "none", "none"
        xbin = self._find_xray()
        if xbin:
            try:
                r = subprocess.run([xbin, "vlessenc"], capture_output=True, text=True, timeout=5, check=False)
                if r.returncode == 0:
                    want_pq = (m == "mlkem768")
                    in_sec = False
                    dec, enc = "", ""
                    for line in (r.stdout or "").splitlines():
                        s = line.strip()
                        low = s.lower()
                        if "ml-kem-768" in low or "mlkem768" in low:
                            in_sec = want_pq
                        elif "x25519" in low and "ml-kem" not in low and "mlkem" not in low:
                            in_sec = not want_pq
                        if in_sec:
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
        s1 = _b64url_nopad(secrets.token_bytes(32))
        s2 = _b64url_nopad(secrets.token_bytes(32))
        return f"mlkem768x25519plus.native.600s.{s1}", f"mlkem768x25519plus.native.0rtt.{s2}"

    def get_settings(self) -> dict[str, Any]:
        conn = self._conn()
        try:
            row = conn.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            return dict(row) if row else {}
        finally:
            conn.close()

    def update_settings(self, data: dict[str, Any]) -> dict[str, Any]:
        allowed = {"node_name", "public_ip", "share_address", "block_private", "block_bittorrent", "block_ads", "warp_outbound", "dns", "dns2"}
        upd = {k: v for k, v in data.items() if k in allowed and v is not None}
        if upd:
            conn = self._conn()
            try:
                cols = ", ".join(f"{k} = ?" for k in upd)
                conn.execute(f"UPDATE settings SET {cols} WHERE id = 1", list(upd.values()))
                conn.commit()
            finally:
                conn.close()
        return self.get_settings()

    def list_inbounds(self) -> list[dict[str, Any]]:
        conn = self._conn()
        try:
            rows = conn.execute("SELECT * FROM inbounds ORDER BY sort_order ASC, id ASC").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["sni_list"] = [s.strip() for s in str(d.get("snis") or "").split(",") if s.strip()]
                out.append(d)
            return out
        finally:
            conn.close()

    def list_users(self) -> list[dict[str, Any]]:
        conn = self._conn()
        try:
            return [dict(r) for r in conn.execute("SELECT * FROM users ORDER BY system_name ASC").fetchall()]
        finally:
            conn.close()

    def build_config(self) -> dict[str, Any]:
        st = self.get_settings()
        inbs = self.list_inbounds()
        active_users = [u for u in self.list_users() if u.get("status") == "active"]
        stats_port = int(st.get("stats_port") or 10085)

        cfg_inbounds: list[dict[str, Any]] = [
            {
                "tag": "api",
                "listen": "127.0.0.1",
                "port": stats_port,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
            }
        ]
        for inb in inbs:
            if not int(inb.get("enabled", 1)):
                continue
            tr = str(inb.get("transport") or "raw").lower()
            sec = str(inb.get("security") or "reality").lower()
            flow = str(inb.get("flow") or "") if tr == "raw" else ""
            clients = []
            for u in active_users:
                raw_al = str(u.get("allowed_inbounds") or "").strip()
                if raw_al:
                    try:
                        allowed_ids = set(int(x) for x in json.loads(raw_al))
                    except Exception:
                        allowed_ids = set()
                    if int(inb["id"]) not in allowed_ids:
                        continue
                c_obj: dict[str, Any] = {"id": str(u["uuid"]), "email": str(u["system_name"]), "level": 0}
                if flow:
                    c_obj["flow"] = flow
                clients.append(c_obj)
            stream: dict[str, Any] = {"network": "xhttp" if tr == "xhttp" else "raw", "security": sec}
            if tr == "xhttp":
                stream["xhttpSettings"] = {
                    "path": str(inb.get("xhttp_path") or "/api"),
                    "mode": str(inb.get("xhttp_mode") or "auto"),
                }
            if sec == "reality":
                dest = str(inb.get("dest") or DEFAULT_TARGET)
                snis = inb.get("sni_list") or [dest.split(":")[0]]
                sids = [str(inb.get("short_id") or "").strip()]
                sids = [s for s in sids if s] or [""]
                robj: dict[str, Any] = {
                    "show": False,
                    "target": dest,
                    "xver": 0,
                    "serverNames": snis,
                    "privateKey": str(inb.get("private_key") or ""),
                    "shortIds": sids,
                }
                if int(inb.get("mldsa65_enabled") or 0) and str(inb.get("mldsa65_seed") or "").strip():
                    robj["mldsa65Seed"] = str(inb["mldsa65_seed"]).strip()
                stream["realitySettings"] = robj
            cfg_inbounds.append(
                {
                    "tag": f"inbound-{inb['id']}",
                    "listen": "0.0.0.0",
                    "port": int(inb["port"]),
                    "protocol": "vless",
                    "settings": {"clients": clients, "decryption": str(inb.get("vless_decryption") or "none")},
                    "streamSettings": stream,
                    "sniffing": {
                        "enabled": bool(int(inb.get("sniffing", 1))),
                        "destOverride": ["http", "tls", "quic", "fakedns"],
                        "metadataOnly": False,
                        "routeOnly": False,
                    },
                }
            )

        rules: list[dict[str, Any]] = [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]
        if int(st.get("block_private", 1)):
            rules.append(
                {
                    "type": "field",
                    "ip": [
                        "10.0.0.0/8",
                        "127.0.0.0/8",
                        "169.254.0.0/16",
                        "172.16.0.0/12",
                        "192.168.0.0/16",
                        "::1/128",
                        "fc00::/7",
                        "fe80::/10",
                    ],
                    "outboundTag": "block",
                }
            )
        if int(st.get("block_bittorrent", 1)):
            rules.append({"type": "field", "protocol": ["bittorrent"], "outboundTag": "block"})
        if int(st.get("block_ads", 0)):
            rules.append({"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block"})

        warp_on = bool(int(st.get("warp_outbound", 1)))
        warp_iface_up = Path("/sys/class/net/wgcf").exists()
        direct_sockopt: dict[str, Any] = {"domainStrategy": "UseIP"}
        if not warp_on and warp_iface_up:
            direct_sockopt["mark"] = 51820

        cfg: dict[str, Any] = {
            "log": {"loglevel": "warning"},
            "stats": {},
            "api": {"tag": "api", "services": ["StatsService"]},
            "policy": {
                "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}},
                "system": {"statsInboundUplink": True, "statsInboundDownlink": True},
            },
            "inbounds": cfg_inbounds,
            "outbounds": [
                {
                    "tag": "direct",
                    "protocol": "freedom",
                    "settings": {},
                    "streamSettings": {"sockopt": direct_sockopt},
                },
                {"tag": "block", "protocol": "blackhole", "settings": {}},
            ],
            "routing": {"domainStrategy": "AsIs", "rules": rules},
        }
        dns1 = str(st.get("dns") or "").strip()
        dns2 = str(st.get("dns2") or "").strip()
        if dns1 and dns1.lower() not in {"system", "localhost", "none"}:
            servers = [dns1]
            if dns2 and dns2.lower() not in {"system", "localhost", "none"} and dns2 != dns1:
                servers.append(dns2)
            servers.append("localhost")
            cfg["dns"] = {"servers": servers, "queryStrategy": "UseIP"}
        return cfg

    def apply_config(self) -> tuple[bool, str]:
        with self._lock:
            payload = json.dumps(self.build_config(), indent=2) + "\n"
            xbin = self._find_xray()
            if xbin:
                with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
                    tf.write(payload)
                    tmp = Path(tf.name)
                try:
                    chk = subprocess.run(
                        [xbin, "run", "-test", "-c", str(tmp)],
                        capture_output=True,
                        text=True,
                        env=self._xray_env(),
                        timeout=8,
                        check=False,
                    )
                    if chk.returncode != 0:
                        return False, (chk.stderr or chk.stdout or "Xray config test failed.").strip()[-350:]
                finally:
                    try:
                        tmp.unlink(missing_ok=True)
                    except OSError:
                        pass
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            self.config_path.write_text(payload, encoding="utf-8")
            if shutil.which("ufw"):
                for inb in self.list_inbounds():
                    if int(inb.get("enabled", 1)):
                        subprocess.run(
                            ["ufw", "allow", f"{int(inb['port'])}/tcp"],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=4,
                            check=False,
                        )
            if shutil.which("systemctl"):
                r = subprocess.run(
                    ["systemctl", "restart", self.xray_service],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if r.returncode != 0:
                    return False, (r.stderr or r.stdout or "Failed to restart Xray.").strip()
            return True, "Applied."

    def create_inbound(self, data: dict[str, Any], apply_now: bool = True) -> dict[str, Any]:
        with self._lock:
            port = int(data.get("port") or 0)
            if not (1 <= port <= 65535):
                raise ValueError("Port must be between 1 and 65535.")
            tr = str(data.get("transport") or "raw").strip().lower()
            if tr not in VALID_TRANSPORTS:
                tr = "raw"
            xmode = str(data.get("xhttp_mode") or "auto").strip().lower()
            if xmode not in VALID_XHTTP_MODES:
                xmode = "auto"
            xpath = str(data.get("xhttp_path") or f"/{secrets.token_hex(4)}").strip()
            if not xpath.startswith("/"):
                xpath = "/" + xpath
            sec = str(data.get("security") or "reality").strip().lower()
            if sec not in VALID_SECURITIES:
                sec = "reality"
            dest = sanitize_target(str(data.get("dest") or DEFAULT_TARGET))
            snis = str(data.get("snis") or "").strip() or dest.split(":")[0]
            utls = str(data.get("utls") or "chrome").strip().lower()
            if utls not in VALID_UTLS:
                utls = "chrome"
            flow = "xtls-rprx-vision" if tr == "raw" else ""

            priv = str(data.get("private_key") or "").strip()
            pub = str(data.get("public_key") or "").strip()
            if not priv or not pub:
                priv, pub = self.generate_x25519()

            mldsa_on = 1 if str(data.get("mldsa65_enabled") or "0").lower() in {"1", "true", "yes", "on"} else 0
            seed = str(data.get("mldsa65_seed") or "").strip()
            ver = str(data.get("mldsa65_verify") or "").strip()
            if mldsa_on and (not seed or not ver):
                seed, ver = self.generate_mldsa65()

            venc = str(data.get("vless_enc_mode") or "none").strip().lower()
            if venc not in VALID_VLESS_ENC:
                venc = "none"
            dec = str(data.get("vless_decryption") or "none").strip() or "none"
            enc = str(data.get("vless_encryption") or "none").strip() or "none"
            if venc != "none" and dec == "none":
                dec, enc = self.generate_vless_enc(venc)
            elif venc == "none":
                dec, enc = "none", "none"

            st = self.get_settings()
            nname = str(st.get("node_name") or "").strip()
            remark = str(data.get("remark") or "").strip()
            if not remark:
                short = sni_short_name(dest)
                remark = f"{nname} - {short}" if nname else short
            sid = re.sub(r"[^0-9a-fA-F]", "", str(data.get("short_id") or "")).lower()[:16] or secrets.token_hex(4)
            spx = str(data.get("spider_x") or f"/{secrets.token_hex(6)}").strip()
            if not spx.startswith("/"):
                spx = "/" + spx
            sniff = 0 if str(data.get("sniffing", "1")).lower() in {"0", "false", "no", "off"} else 1
            exsub = 1 if str(data.get("exclude_sub") or "0").lower() in {"1", "true", "yes", "on"} else 0

            conn = self._conn()
            try:
                max_o = conn.execute("SELECT COALESCE(MAX(sort_order), 0) FROM inbounds").fetchone()[0]
                order = int(data.get("sort_order") or (max_o + 1))
                cur = conn.execute(
                    """
                    INSERT INTO inbounds (
                        remark, enabled, port, transport, xhttp_mode, xhttp_path,
                        security, flow, dest, snis, utls,
                        public_key, private_key, short_id, spider_x,
                        mldsa65_enabled, mldsa65_seed, mldsa65_verify,
                        vless_enc_mode, vless_decryption, vless_encryption,
                        sniffing, sort_order, exclude_sub, created_at
                    ) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        remark, port, tr, xmode, xpath, sec, flow, dest, snis, utls,
                        pub, priv, sid, spx, mldsa_on, seed, ver, venc, dec, enc,
                        sniff, order, exsub, int(time.time()),
                    ),
                )
                conn.commit()
                new_id = int(cur.lastrowid)
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"Port {port} is already used on this node.") from exc
            finally:
                conn.close()

            if apply_now:
                ok, err = self.apply_config()
                if not ok:
                    self.delete_inbound(new_id, apply_now=False)
                    raise ValueError(err)
            return next(x for x in self.list_inbounds() if int(x["id"]) == new_id)

    def create_inbounds_bulk(self, data: dict[str, Any]) -> list[dict[str, Any]]:
        with self._lock:
            raw_targets = data.get("targets") if data.get("targets") is not None else data.get("dest")
            if isinstance(raw_targets, str):
                targets = [t.strip() for t in re.split(r"[\s,;]+", raw_targets) if "." in t]
            elif isinstance(raw_targets, list):
                targets = [str(t).strip() for t in raw_targets if "." in str(t)]
            else:
                targets = []
            count = max(1, min(25, int(data.get("count") or len(targets) or 1)))
            if not targets:
                targets = [DEFAULT_TARGET]

            raw_ports = data.get("ports") if data.get("ports") is not None else data.get("port")
            if isinstance(raw_ports, list):
                ptoks = [str(x).strip() for x in raw_ports if str(x).strip()]
            elif raw_ports is not None:
                ptoks = [x.strip() for x in re.split(r"[\s,;]+", str(raw_ports)) if x.strip()]
            else:
                ptoks = []
            ordered_ports: list[int] = []
            for tok in ptoks:
                p = int(tok)
                if not (1 <= p <= 65535):
                    raise ValueError(f"Invalid port: {tok}")
                ordered_ports.append(p)

            used = {int(x["port"]) for x in self.list_inbounds()}
            created: list[dict[str, Any]] = []
            remark_prefix = str(data.get("remark") or data.get("remark_prefix") or "").strip()
            try:
                for idx in range(count):
                    if idx < len(ordered_ports):
                        p = ordered_ports[idx]
                        if p in used:
                            raise ValueError(f"Port {p} is already used on this node.")
                    else:
                        p = 0
                        for _ in range(250):
                            cand = random.randint(10000, 59999)
                            if cand not in used and not (51820 <= cand <= 51830):
                                p = cand
                                break
                        if not p:
                            raise ValueError("Could not find free port.")
                    used.add(p)
                    dest = sanitize_target(targets[idx % len(targets)])
                    item_rem = f"{remark_prefix} - {sni_short_name(dest)}" if remark_prefix else ""
                    inb = self.create_inbound(
                        {
                            "remark": item_rem,
                            "port": p,
                            "transport": data.get("transport") or "raw",
                            "security": data.get("security") or "reality",
                            "xhttp_mode": data.get("xhttp_mode") or "auto",
                            "xhttp_path": f"/{secrets.token_hex(4)}",
                            "dest": dest,
                            "snis": dest.split(":")[0],
                            "utls": data.get("utls") or "chrome",
                            "mldsa65_enabled": data.get("mldsa65_enabled") or 0,
                            "vless_enc_mode": data.get("vless_enc_mode") or "none",
                            "sniffing": data.get("sniffing", 1),
                            "exclude_sub": data.get("exclude_sub", 0),
                        },
                        apply_now=False,
                    )
                    created.append(inb)
            except Exception:
                for c_inb in created:
                    self.delete_inbound(int(c_inb["id"]), apply_now=False)
                raise

            ok, err = self.apply_config()
            if not ok:
                for c_inb in created:
                    self.delete_inbound(int(c_inb["id"]), apply_now=False)
                raise ValueError(err)
            return created

    def update_inbound(self, inbound_id: int, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            existing = next((x for x in self.list_inbounds() if int(x["id"]) == int(inbound_id)), None)
            if not existing:
                raise KeyError("Inbound not found.")
            m = dict(existing)
            for k, v in data.items():
                if v is not None:
                    m[k] = v
            port = int(m["port"])
            if not (1 <= port <= 65535):
                raise ValueError("Port must be 1–65535.")
            tr = str(m.get("transport") or "raw").lower()
            if tr not in VALID_TRANSPORTS:
                tr = "raw"
            dest = sanitize_target(str(m.get("dest") or DEFAULT_TARGET))
            snis = str(m.get("snis") or "").strip() or dest.split(":")[0]
            flow = "xtls-rprx-vision" if tr == "raw" else ""
            enabled = 0 if str(m.get("enabled", "1")).lower() in {"0", "false", "no", "off"} else 1
            sniff = 0 if str(m.get("sniffing", "1")).lower() in {"0", "false", "no", "off"} else 1
            exsub = 1 if str(m.get("exclude_sub") or "0").lower() in {"1", "true", "yes", "on"} else 0
            mldsa_on = 1 if str(m.get("mldsa65_enabled") or "0").lower() in {"1", "true", "yes", "on"} else 0
            seed = str(m.get("mldsa65_seed") or "")
            ver = str(m.get("mldsa65_verify") or "")
            if mldsa_on and (not seed or not ver):
                seed, ver = self.generate_mldsa65()
            venc = str(m.get("vless_enc_mode") or "none").lower()
            dec = str(m.get("vless_decryption") or "none")
            enc = str(m.get("vless_encryption") or "none")
            if venc != "none" and dec == "none":
                dec, enc = self.generate_vless_enc(venc)
            elif venc == "none":
                dec, enc = "none", "none"

            conn = self._conn()
            try:
                conn.execute(
                    """
                    UPDATE inbounds SET
                        remark = ?, enabled = ?, port = ?, transport = ?, xhttp_mode = ?, xhttp_path = ?,
                        security = ?, flow = ?, dest = ?, snis = ?, utls = ?,
                        public_key = ?, private_key = ?, short_id = ?, spider_x = ?,
                        mldsa65_enabled = ?, mldsa65_seed = ?, mldsa65_verify = ?,
                        vless_enc_mode = ?, vless_decryption = ?, vless_encryption = ?,
                        sniffing = ?, sort_order = ?, exclude_sub = ?
                    WHERE id = ?
                    """,
                    (
                        str(m.get("remark") or "Reality").strip(),
                        enabled,
                        port,
                        tr,
                        str(m.get("xhttp_mode") or "auto"),
                        str(m.get("xhttp_path") or "/api"),
                        str(m.get("security") or "reality"),
                        flow,
                        dest,
                        snis,
                        str(m.get("utls") or "chrome"),
                        str(m.get("public_key") or ""),
                        str(m.get("private_key") or ""),
                        str(m.get("short_id") or ""),
                        str(m.get("spider_x") or "/"),
                        mldsa_on,
                        seed,
                        ver,
                        venc,
                        dec,
                        enc,
                        sniff,
                        int(m.get("sort_order") or 1),
                        exsub,
                        int(inbound_id),
                    ),
                )
                conn.commit()
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"Port {port} is already used on this node.") from exc
            finally:
                conn.close()

            ok, err = self.apply_config()
            if not ok:
                raise ValueError(err)
            return next(x for x in self.list_inbounds() if int(x["id"]) == int(inbound_id))

    def delete_inbound(self, inbound_id: int, apply_now: bool = True) -> bool:
        with self._lock:
            conn = self._conn()
            try:
                cur = conn.execute("DELETE FROM inbounds WHERE id = ?", (int(inbound_id),))
                conn.commit()
                deleted = cur.rowcount > 0
            finally:
                conn.close()
            if deleted and apply_now:
                self.apply_config()
            return deleted

    def sync_users(self, users: list[dict[str, Any]]) -> dict[str, Any]:
        with self._lock:
            before = {
                (u["system_name"], u["uuid"], str(u.get("allowed_inbounds") or ""))
                for u in self.list_users()
                if u["status"] == "active"
            }
            conn = self._conn()
            try:
                conn.execute("DELETE FROM users")
                for u in users:
                    sname = str(u.get("system_name") or "").strip()
                    uid = str(u.get("uuid") or "").strip()
                    if not sname or not uid:
                        continue
                    disp = str(u.get("display_name") or sname).strip()
                    st = "paused" if str(u.get("status") or "active").lower() == "paused" else "active"
                    al = str(u.get("allowed_inbounds") or "").strip()
                    conn.execute(
                        "INSERT OR REPLACE INTO users (system_name, display_name, uuid, status, allowed_inbounds) VALUES (?, ?, ?, ?, ?)",
                        (sname, disp, uid, st, al),
                    )
                conn.commit()
            finally:
                conn.close()
            after = {
                (u["system_name"], u["uuid"], str(u.get("allowed_inbounds") or ""))
                for u in self.list_users()
                if u["status"] == "active"
            }
            applied = False
            if before != after or not self.config_path.is_file():
                ok, err = self.apply_config()
                if not ok:
                    return {"ok": False, "error": err}
                applied = True
            return {"ok": True, "count": len(users), "active": len(after), "reloaded": applied}

    def collect_traffic_deltas(self) -> dict[str, list[int]]:
        xbin = self._find_xray()
        if not xbin:
            return {}
        stats_port = int(self.get_settings().get("stats_port") or 10085)
        try:
            r = subprocess.run(
                [xbin, "api", "statsquery", f"--server=127.0.0.1:{stats_port}", "-pattern", "user>>>", "-reset=true"],
                capture_output=True,
                text=True,
                env=self._xray_env(),
                timeout=4,
                check=False,
            )
            if r.returncode != 0 or not r.stdout:
                return {}
            data = json.loads(r.stdout)
            deltas: dict[str, list[int]] = {}
            for item in data.get("stat") or []:
                name = str(item.get("name") or "")
                val = int(item.get("value") or 0)
                if val <= 0:
                    continue
                parts = name.split(">>>")
                if len(parts) == 4 and parts[0] == "user" and parts[2] == "traffic":
                    uname, direction = parts[1], parts[3]
                    cur = deltas.setdefault(uname, [0, 0])
                    if direction == "uplink":
                        cur[0] += val
                    elif direction == "downlink":
                        cur[1] += val
            return deltas
        except Exception:
            return {}

    @staticmethod
    def verify_sni_one(target: str, timeout: float = 2.5) -> dict[str, Any]:
        cleaned = sanitize_target(target)
        host, port_s = cleaned.rsplit(":", 1)
        port = int(port_s)
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        t0 = time.monotonic()
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    ms = round((time.monotonic() - t0) * 1000.0, 1)
                    ver = ssock.version() or ""
                    alpn = ssock.selected_alpn_protocol() or ""
                    ok = (ver == "TLSv1.3") and (alpn == "h2")
                    return {"ok": ok, "target": cleaned, "tls_version": ver, "alpn": alpn, "latency_ms": ms}
        except Exception as exc:
            return {"ok": False, "target": cleaned, "tls_version": "", "alpn": "", "latency_ms": None, "message": str(exc)[:120]}

    def verify_sni_batch(self, targets: list[str], timeout: float = 2.5) -> dict[str, dict[str, Any]]:
        uniq = list(dict.fromkeys(str(t).strip() for t in targets if "." in str(t)))[:50]
        if not uniq:
            return {}
        out: dict[str, dict[str, Any]] = {}
        with ThreadPoolExecutor(max_workers=min(20, len(uniq))) as pool:
            futs = {pool.submit(self.verify_sni_one, t, timeout): t for t in uniq}
            for fut, orig in futs.items():
                key = sanitize_target(orig).split(":")[0]
                try:
                    out[key] = fut.result()
                except Exception:
                    out[key] = {"ok": False, "latency_ms": None}
        return out

    # ---------- Cloudflare WARP (Remote Node Management) ----------
    @staticmethod
    def _run_quick(cmd: list[str], timeout: float = 3.0) -> str:
        if not shutil.which(cmd[0]):
            return ""
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
            return (res.stdout or "").strip()
        except Exception:
            return ""

    def _get_default_iface(self) -> str:
        for family in ("-4", "-6"):
            out = self._run_quick(["ip", family, "route", "show", "table", "main"])
            for line in out.splitlines():
                if line.startswith("default"):
                    parts = line.split()
                    if "dev" in parts:
                        idx = parts.index("dev")
                        if idx + 1 < len(parts):
                            return parts[idx + 1]
        return ""

    def _get_vps_ips(self) -> tuple[str, str]:
        iface = self._get_default_iface()
        if not iface:
            st = self.get_settings()
            return str(st.get("public_ip") or "N/A"), "N/A"
        v4 = "N/A"
        out4 = self._run_quick(["ip", "-4", "addr", "show", "dev", iface, "scope", "global"])
        m4 = re.search(r"inet\s+([0-9.]+)/", out4)
        if m4:
            v4 = m4.group(1)
        v6 = "N/A"
        out6 = self._run_quick(["ip", "-6", "addr", "show", "dev", iface, "scope", "global"])
        for m6 in re.finditer(r"inet6\s+([0-9a-fA-F:]+)/", out6):
            addr = m6.group(1)
            if not addr.lower().startswith("fe80"):
                v6 = addr
                break
        return v4, v6

    def _query_cf_trace(self, family: str) -> tuple[str, str]:
        if os.environ.get("BF_WARP_DISABLE_TRACE") == "1":
            return "off", ""
        out = self._run_quick(
            ["curl", f"-s{family}", "--connect-timeout", "2", "--max-time", "4", "https://www.cloudflare.com/cdn-cgi/trace"],
            timeout=4.5,
        )
        status, ip_addr = "off", ""
        for line in out.splitlines():
            if line.startswith("warp="):
                status = line.split("=", 1)[1].strip().lower()
            elif line.startswith("ip="):
                ip_addr = line.split("=", 1)[1].strip()
        return status, ip_addr

    def _detect_warp_target(self) -> str:
        if self.wgcf_conf.is_file():
            try:
                for line in self.wgcf_conf.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.strip().startswith("AllowedIPs"):
                        val = line.split("=", 1)[1].replace(" ", "").strip()
                        if val == "0.0.0.0/0":
                            return "1"
                        if val == "::/0":
                            return "2"
                        return "3"
            except OSError:
                pass
        return "3"

    def collect_warp_state(self) -> dict[str, Any]:
        is_installed = self.wgcf_conf.is_file()
        iface_up = False
        if shutil.which("ip"):
            try:
                iface_up = (
                    subprocess.run(
                        ["ip", "link", "show", "wgcf"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=3,
                        check=False,
                    ).returncode
                    == 0
                )
            except Exception:
                iface_up = False
        v4_vps, v6_vps = self._get_vps_ips()
        v4_status, v4_warp = self._query_cf_trace("4")
        v6_status, v6_warp = self._query_cf_trace("6")
        return {
            "is_installed": is_installed,
            "interface_up": iface_up,
            "current_target": self._detect_warp_target(),
            "v4_vps": v4_vps,
            "v6_vps": v6_vps,
            "v4_status": v4_status,
            "v4_warp": v4_warp,
            "v6_status": v6_status,
            "v6_warp": v6_warp,
            "has_warp_script": self.warp_script.is_file(),
        }

    def run_warp_action(
        self,
        action: str,
        target: str = "3",
        license_key: str = "",
        warp_script_b64: str = "",
    ) -> dict[str, Any]:
        act = (action or "").strip().lower()
        if act not in {"install", "upgrade_plus", "toggle", "uninstall"}:
            return {"ok": False, "error": f"Unknown WARP action: {act}"}
        if warp_script_b64 and not self.warp_script.is_file():
            try:
                raw_script = base64.b64decode(warp_script_b64.encode("ascii"))
                if raw_script.startswith(b"#!"):
                    self.warp_script.parent.mkdir(parents=True, exist_ok=True)
                    self.warp_script.write_bytes(raw_script.replace(b"\r\n", b"\n"))
                    os.chmod(self.warp_script, 0o755)
            except Exception:
                pass
        if not self.warp_script.is_file():
            return {"ok": False, "error": "warp_actions.sh is not installed on this node."}

        tgt = (target or "3").strip()
        if tgt not in {"1", "2", "3"}:
            tgt = self._detect_warp_target()
        clean_lic = re.sub(r"[^A-Za-z0-9\-]", "", (license_key or "").strip())

        if act == "install":
            cmd = ["bash", str(self.warp_script), "install", tgt, clean_lic or "free"]
            ok_msg = "Cloudflare WARP configured on node."
        elif act == "upgrade_plus":
            if not clean_lic:
                return {"ok": False, "error": "Please enter a valid WARP+ license key."}
            cmd = ["bash", str(self.warp_script), "install", tgt, clean_lic]
            ok_msg = "WARP+ license applied on node."
        elif act == "toggle":
            cmd = ["bash", str(self.warp_script), "toggle"]
            ok_msg = "Cloudflare WARP toggled on node."
        else:
            cmd = ["bash", str(self.warp_script), "uninstall"]
            ok_msg = "Cloudflare WARP uninstalled from node."

        if not self._warp_lock.acquire(blocking=False):
            return {"ok": False, "error": "Another WARP action is already running on this node."}
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=150, check=False)
            out_tail = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()[-1200:]
            trace = self.collect_warp_state()
            if res.returncode != 0:
                return {"ok": False, "error": f"WARP {act} failed (exit {res.returncode}).", "output": out_tail, "trace": trace}
            return {"ok": True, "message": ok_msg, "output": out_tail, "trace": trace}
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": f"WARP {act} timed out on node.", "trace": self.collect_warp_state()}
        except Exception as exc:
            return {"ok": False, "error": str(exc), "trace": self.collect_warp_state()}
        finally:
            self._warp_lock.release()

    def self_update(self, agent_b64: str, warp_script_b64: str = "") -> tuple[bool, str]:
        try:
            agent_bytes = base64.b64decode(agent_b64.encode("ascii"))
            if b"XrayNodeRuntime" not in agent_bytes:
                return False, "Invalid agent payload."
            agent_path = Path(__file__).resolve()
            tmp = agent_path.with_suffix(".py.tmp")
            tmp.write_bytes(agent_bytes.replace(b"\r\n", b"\n"))
            os.chmod(tmp, 0o755)
            os.replace(tmp, agent_path)
            if warp_script_b64:
                ws_bytes = base64.b64decode(warp_script_b64.encode("ascii"))
                if ws_bytes.startswith(b"#!"):
                    self.warp_script.parent.mkdir(parents=True, exist_ok=True)
                    self.warp_script.write_bytes(ws_bytes.replace(b"\r\n", b"\n"))
                    os.chmod(self.warp_script, 0o755)
            if shutil.which("systemctl"):
                def _restart():
                    time.sleep(0.6)
                    subprocess.run(["systemctl", "restart", "b-ui-xray-agent"], check=False)
                threading.Thread(target=_restart, daemon=True).start()
            return True, "Agent updated."
        except Exception as exc:
            return False, str(exc)


def create_agent_server(
    host: str,
    port: int,
    token: str,
    db_path: Path,
    config_path: Path,
    xray_bin: str | None = None,
    xray_service: str = "b-ui-xray",
    node_name: str = "",
    public_ip: str = "",
) -> tuple[ThreadingHTTPServer, XrayNodeRuntime]:
    runtime = XrayNodeRuntime(
        db_path=db_path,
        config_path=config_path,
        token=token,
        xray_bin=xray_bin,
        xray_service=xray_service,
        node_name=node_name,
        public_ip=public_ip,
    )

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(self, code: int, obj: dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _authed(self) -> bool:
            got = (self.headers.get("X-BF-Node-Token") or "").strip()
            if not runtime.token or not got or not hmac.compare_digest(got, runtime.token):
                self._send(401, {"ok": False, "error": "Unauthorized node token."})
                return False
            return True

        def _read_json(self) -> dict[str, Any]:
            try:
                ln = int(self.headers.get("Content-Length") or "0")
                if ln <= 0:
                    return {}
                return json.loads(self.rfile.read(min(ln, 2_000_000)).decode("utf-8"))
            except Exception:
                return {}

        def do_GET(self) -> None:
            if not self._authed():
                return
            path = self.path.split("?", 1)[0].rstrip("/") or "/"
            if path == "/ping":
                inbs = runtime.list_inbounds()
                self._send(
                    200,
                    {
                        "ok": True,
                        "version": AGENT_VERSION,
                        "warp_supported": True,
                        "running": runtime.is_xray_running(),
                        "inbound_count": len(inbs),
                        "inbounds": inbs,
                        "user_count": len(runtime.list_users()),
                        "settings": runtime.get_settings(),
                    },
                )
            elif path == "/warp/status":
                self._send(200, {"ok": True, "version": AGENT_VERSION, "trace": runtime.collect_warp_state()})
            elif path == "/inbounds":
                self._send(
                    200,
                    {
                        "ok": True,
                        "inbounds": runtime.list_inbounds(),
                        "settings": runtime.get_settings(),
                        "running": runtime.is_xray_running(),
                    },
                )
            elif path == "/users/traffic":
                self._send(200, {"ok": True, "deltas": runtime.collect_traffic_deltas()})
            else:
                self._send(404, {"ok": False, "error": "Not found."})

        def do_POST(self) -> None:
            if not self._authed():
                return
            path = self.path.split("?", 1)[0].rstrip("/") or "/"
            body = self._read_json()
            try:
                if path == "/inbounds":
                    inb = runtime.create_inbound(body)
                    self._send(200, {"ok": True, "inbound": inb, "inbounds": runtime.list_inbounds()})
                elif path == "/inbounds/bulk":
                    created = runtime.create_inbounds_bulk(body)
                    self._send(200, {"ok": True, "count": len(created), "created": created, "inbounds": runtime.list_inbounds()})
                elif re.fullmatch(r"/inbounds/\d+", path):
                    inb_id = int(path.rsplit("/", 1)[1])
                    inb = runtime.update_inbound(inb_id, body)
                    self._send(200, {"ok": True, "inbound": inb, "inbounds": runtime.list_inbounds()})
                elif path == "/settings":
                    st = runtime.update_settings(body)
                    ok, err = runtime.apply_config()
                    self._send(200 if ok else 400, {"ok": ok, "settings": st, "error": "" if ok else err})
                elif path == "/users/sync":
                    users = body.get("users") if isinstance(body.get("users"), list) else []
                    res = runtime.sync_users(users)
                    self._send(200 if res.get("ok") else 400, res)
                elif path == "/verify-sni-batch":
                    targets = body.get("targets") if isinstance(body.get("targets"), list) else []
                    timeout = max(1.0, min(5.0, float(body.get("timeout") or 2.5)))
                    self._send(200, {"ok": True, "results": runtime.verify_sni_batch(targets, timeout=timeout)})
                elif path == "/warp/action":
                    res = runtime.run_warp_action(
                        action=str(body.get("action") or ""),
                        target=str(body.get("target") or "3"),
                        license_key=str(body.get("license") or ""),
                        warp_script_b64=str(body.get("warp_script_b64") or ""),
                    )
                    self._send(200 if res.get("ok") else 400, res)
                elif path == "/self-update":
                    ok_u, msg_u = runtime.self_update(
                        agent_b64=str(body.get("agent_b64") or ""),
                        warp_script_b64=str(body.get("warp_script_b64") or ""),
                    )
                    self._send(200 if ok_u else 400, {"ok": ok_u, "message": msg_u if ok_u else "", "error": "" if ok_u else msg_u})
                else:
                    self._send(404, {"ok": False, "error": "Not found."})
            except KeyError as exc:
                self._send(404, {"ok": False, "error": str(exc)})
            except ValueError as exc:
                self._send(400, {"ok": False, "error": str(exc)})
            except Exception as exc:
                self._send(500, {"ok": False, "error": str(exc)})

        def do_DELETE(self) -> None:
            if not self._authed():
                return
            path = self.path.split("?", 1)[0].rstrip("/") or "/"
            if re.fullmatch(r"/inbounds/\d+", path):
                inb_id = int(path.rsplit("/", 1)[1])
                ok = runtime.delete_inbound(inb_id)
                self._send(200 if ok else 404, {"ok": ok, "inbounds": runtime.list_inbounds()})
            else:
                self._send(404, {"ok": False, "error": "Not found."})

    srv = ThreadingHTTPServer((host, int(port)), Handler)
    return srv, runtime


def main() -> int:
    host = os.environ.get("BF_AGENT_HOST", "0.0.0.0")
    port = int(os.environ.get("BF_AGENT_PORT", "2096"))
    token = os.environ.get("BF_AGENT_TOKEN", "").strip()
    if not token:
        sys.stderr.write("BF_AGENT_TOKEN is required.\n")
        return 1
    db_path = Path(os.environ.get("BF_AGENT_DB", "/opt/b-ui-xray-agent/agent.db"))
    cfg_path = Path(os.environ.get("BF_XRAY_CONFIG", "/etc/xray/config.json"))
    node_name = os.environ.get("BF_NODE_NAME", "").strip()
    public_ip = os.environ.get("BF_NODE_PUBLIC_IP", "").strip()
    srv, _ = create_agent_server(host, port, token, db_path, cfg_path, node_name=node_name, public_ip=public_ip)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
