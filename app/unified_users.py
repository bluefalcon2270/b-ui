"""Unified multi-protocol user management & shared-quota engine (OpenVPN, WireGuard, AmneziaWG)."""

from __future__ import annotations

import importlib
import re
import shutil
import subprocess
import sys
import threading
import time
import types
from pathlib import Path
from typing import Any

from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_connection, get_raw_setting

UNIFIED_PROTOCOLS: tuple[str, ...] = ("openvpn", "wireguard", "amneziawg", "xray")
MULTI_SERVER_PROTOCOLS: tuple[str, ...] = ("openvpn", "wireguard", "amneziawg")
PROTOCOL_LABELS: dict[str, str] = {
    "openvpn": "OpenVPN",
    "wireguard": "WireGuard",
    "amneziawg": "AmneziaWG",
    "xray": "Xray",
}
PROTOCOL_SHORT: dict[str, str] = {
    "openvpn": "OVPN",
    "wireguard": "WG",
    "amneziawg": "AWG",
    "xray": "XRAY",
}
VALID_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
BYTES_PER_GB = 1024 * 1024 * 1024

# Extensible per-protocol credential rules (future protocols like AnyConnect / L2TP plug in here)
PROTOCOL_USERNAME_RULES: dict[str, dict[str, Any]] = {
    "openvpn": {"max_len": 32, "start_alnum": True, "allowed_re": re.compile(r"^[A-Za-z0-9_-]+$")},
    "wireguard": {"max_len": 32, "start_alnum": True, "allowed_re": re.compile(r"^[A-Za-z0-9_-]+$")},
    "amneziawg": {"max_len": 32, "start_alnum": True, "allowed_re": re.compile(r"^[A-Za-z0-9_-]+$")},
    "xray": {"max_len": 32, "start_alnum": True, "allowed_re": re.compile(r"^[A-Za-z0-9_-]+$")},
}
PROTOCOL_PASSWORD_RULES: dict[str, dict[str, Any]] = {
    "openvpn": {
        "no_spaces": True,
        "forbidden_chars": (":",),
    },
}


def _proto_names_text(protocols: list[str] | set[str] | tuple[str, ...]) -> str:
    ordered = [PROTOCOL_LABELS.get(p, p) for p in UNIFIED_PROTOCOLS if p in protocols]
    extra = [PROTOCOL_LABELS.get(p, p) for p in protocols if p not in UNIFIED_PROTOCOLS]
    names = ordered + extra
    return ", ".join(names) if names else "selected VPN protocols"


def validate_username_for_protocols(
    username: str,
    protocols: list[str] | set[str] | tuple[str, ...] | None = None,
) -> str | None:
    """Validate username against every selected VPN protocol and return a clear protocol-specific error."""
    clean = (username or "").strip()
    if not clean:
        return "Username is required."

    chosen = [p for p in (protocols or ()) if p in PROTOCOL_USERNAME_RULES]
    targets = chosen or list(PROTOCOL_USERNAME_RULES.keys())

    if re.search(r"\s", clean):
        who = _proto_names_text(targets)
        return f"This username is not acceptable in {who}: spaces are not allowed."

    over_len = [p for p in targets if len(clean) > int(PROTOCOL_USERNAME_RULES[p]["max_len"])]
    if over_len:
        limit = min(int(PROTOCOL_USERNAME_RULES[p]["max_len"]) for p in over_len)
        return f"This username is not acceptable in {_proto_names_text(over_len)}: maximum length is {limit} characters."

    bad_start = [
        p for p in targets
        if PROTOCOL_USERNAME_RULES[p].get("start_alnum") and not clean[0].isalnum()
    ]
    if bad_start:
        return f"This username is not acceptable in {_proto_names_text(bad_start)}: must start with a letter or number."

    bad_chars = [
        p for p in targets
        if not PROTOCOL_USERNAME_RULES[p]["allowed_re"].match(clean)
    ]
    if bad_chars:
        offending = next((ch for ch in clean if not re.match(r"[A-Za-z0-9_-]", ch)), "")
        ch_hint = f"character '{offending}'" if offending else "special characters"
        return (
            f"This username is not acceptable in {_proto_names_text(bad_chars)}: "
            f"{ch_hint} is not allowed. Use only letters, numbers, '-' or '_'."
        )
    return None


def validate_password_for_protocols(
    password: str,
    protocols: list[str] | set[str] | tuple[str, ...] | None = None,
    *,
    required: bool = True,
) -> str | None:
    """Validate password (1+ char minimum) against every selected password-based VPN protocol."""
    pw = password if password is not None else ""
    if not pw:
        return "Password is required." if required else None
    if any(ch in pw for ch in ("\x00", "\r", "\n")):
        return "Password cannot contain line breaks or control characters."

    chosen = [p for p in (protocols or ()) if p in PROTOCOL_PASSWORD_RULES]
    for proto in chosen:
        rule = PROTOCOL_PASSWORD_RULES[proto]
        label = PROTOCOL_LABELS.get(proto, proto)
        if rule.get("no_spaces") and re.search(r"\s", pw):
            return f"This password is not acceptable in {label}: spaces are not allowed."
        for bad_ch in rule.get("forbidden_chars", ()):
            if bad_ch in pw:
                return f"This password is not acceptable in {label}: character '{bad_ch}' is not allowed."
    return None


def format_bytes(num: int | float) -> str:
    val = float(num or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024 or unit == "TB":
            return f"{val:.0f} {unit}" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024
    return "0 B"


def gb_to_bytes(gb: float | int | str | None) -> int:
    if gb is None or gb == "":
        return 0
    try:
        val = float(gb)
    except (TypeError, ValueError):
        return 0
    if val <= 0:
        return 0
    return int(round(val * BYTES_PER_GB))


def sanitize_username(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "", (raw or "").strip())
    return cleaned[:32]


def generate_qr_png(content: str) -> bytes | None:
    if not content or not shutil.which("qrencode"):
        return None
    try:
        res = subprocess.run(
            ["qrencode", "-t", "PNG", "-s", "8", "-m", "2", "-o", "-"],
            input=content.encode("utf-8"),
            capture_output=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0 and res.stdout and res.stdout.startswith(b"\x89PNG"):
            return res.stdout
    except Exception:
        pass
    return None


def generate_qr_svg(content: str) -> str | None:
    if not content or not shutil.which("qrencode"):
        return None
    try:
        res = subprocess.run(
            ["qrencode", "-t", "SVG", "-m", "2", "--inline", "-o", "-"],
            input=content,
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0 and "<svg" in (res.stdout or ""):
            return res.stdout
    except Exception:
        pass
    return None


class ProtocolAdapter:
    """Fault-isolated bridge between Unified Users and installed VPN tool plugins."""

    _CORE_PKG = {
        "openvpn": "bf_ovpn_core",
        "wireguard": "bf_wg_core",
        "amneziawg": "bf_awg_core",
        "xray": "bf_xray_core",
    }
    _DB_FILENAME = {
        "openvpn": "openvpn.db",
        "wireguard": "wireguard.db",
        "amneziawg": "amneziawg.db",
        "xray": "xray.db",
    }
    _CFG_OVERRIDE = {
        "openvpn": "BF_OVPN_DB_PATH",
        "wireguard": "BF_WG_DB_PATH",
        "amneziawg": "BF_AWG_DB_PATH",
        "xray": "BF_XRAY_DB_PATH",
    }
    _CONF_DIR_OVERRIDE = {
        "openvpn": "BF_OVPN_CONFIGS_DIR",
        "wireguard": "BF_WG_CONFIGS_DIR",
        "amneziawg": "BF_AWG_CONFIGS_DIR",
        "xray": "BF_XRAY_CONFIGS_DIR",
    }

    def __init__(self, modules_root: Path, app_config: dict[str, Any] | None = None):
        self.modules_root = Path(modules_root)
        self.app_config = app_config or {}
        self._lock = threading.Lock()

    def _module_dir(self, proto: str) -> Path:
        return self.modules_root / proto

    def _db_path(self, proto: str) -> Path:
        override = self.app_config.get(self._CFG_OVERRIDE[proto])
        if override:
            return Path(override)
        return self._module_dir(proto) / "data" / self._DB_FILENAME[proto]

    def _configs_dir(self, proto: str) -> Path:
        override = self.app_config.get(self._CONF_DIR_OVERRIDE[proto])
        if override:
            return Path(override)
        return self._module_dir(proto) / "configs"

    def _core_dir(self, proto: str) -> Path | None:
        mod_dir = self._module_dir(proto)
        cand = mod_dir / "core"
        if cand.is_dir():
            return cand
        # Fleet-installed engines on Sub-Servers keep data/ in modules_root and scripts in repo engines/<proto>/core
        if (mod_dir / "data" / ".installed").is_file() or self._db_path(proto).is_file():
            repo_core = Path(__file__).resolve().parent.parent / "engines" / proto / "core"
            if repo_core.is_dir():
                return repo_core
        return None

    def _load_core(self, proto: str) -> tuple[Any, Any] | None:
        core_dir = self._core_dir(proto)
        if not core_dir:
            return None
        pkg_name = self._CORE_PKG[proto]
        try:
            with self._lock:
                # If loaded from a different directory (e.g. test tmp_path vs real), rebind cleanly
                existing = sys.modules.get(pkg_name)
                if existing is None or list(getattr(existing, "__path__", [])) != [str(core_dir)]:
                    for k in list(sys.modules.keys()):
                        if k == pkg_name or k.startswith(pkg_name + "."):
                            sys.modules.pop(k, None)
                    pkg = types.ModuleType(pkg_name)
                    pkg.__path__ = [str(core_dir)]  # type: ignore[attr-defined]
                    sys.modules[pkg_name] = pkg
                db_mod = importlib.import_module(f"{pkg_name}.db")
                svc_mod = importlib.import_module(f"{pkg_name}.service")
                return db_mod, svc_mod
        except Exception:
            return None

    def is_protocol_installed(self, proto: str) -> bool:
        if proto not in UNIFIED_PROTOCOLS:
            return False
        mods = self._load_core(proto)
        if not mods:
            return False
        db_mod, _ = mods
        db_path = self._db_path(proto)
        if not db_path.is_file():
            return False
        try:
            db_mod.init_db(db_path)
            st = db_mod.get_settings(db_path)
            return int(st.get("is_installed") or 0) == 1
        except Exception:
            return False

    def installed_protocols(self) -> list[str]:
        return [p for p in UNIFIED_PROTOCOLS if self.is_protocol_installed(p)]

    def list_protocol_peers(self, proto: str) -> list[dict[str, Any]]:
        mods = self._load_core(proto)
        if not mods:
            return []
        db_mod, _ = mods
        db_path = self._db_path(proto)
        if not db_path.is_file():
            return []
        try:
            db_mod.init_db(db_path)
            if proto == "openvpn":
                return db_mod.list_clients(db_path)
            return db_mod.list_peers(db_path)
        except Exception:
            return []

    def get_protocol_traffic(self, proto: str) -> dict[str, dict[str, Any]]:
        mods = self._load_core(proto)
        if not mods:
            return {}
        _, svc_mod = mods
        db_path = self._db_path(proto)
        if not db_path.is_file():
            return {}
        try:
            if proto == "openvpn":
                status_log = self.app_config.get("BF_OVPN_STATUS_LOG")
                if status_log:
                    return svc_mod.collect_client_traffic(db_path=db_path, status_log=Path(status_log))
                return svc_mod.collect_client_traffic(db_path=db_path)
            return svc_mod.collect_peer_traffic(db_path=db_path)
        except Exception:
            return {}

    def provision_peer(
        self,
        proto: str,
        display_name: str,
        vpn_password: str = "",
        paused: bool = False,
        xray_inbounds: Any = None,
    ) -> tuple[bool, str, str]:
        """Create a peer/client inside `proto` with unlimited per-tool quota (managed centrally).

        Returns (ok, system_name, error_message).
        """
        mods = self._load_core(proto)
        if not mods:
            return False, "", f"{PROTOCOL_LABELS.get(proto, proto)} is not installed."
        db_mod, svc_mod = mods
        db_path = self._db_path(proto)
        db_mod.init_db(db_path)
        mod_dir = self._module_dir(proto)
        core_dir = self._core_dir(proto) or (mod_dir / "core")

        try:
            if proto == "openvpn":
                sys_name = db_mod.sanitize_system_name(display_name)
                existing = db_mod.get_client(sys_name, db_path=db_path)
                users_db_path = Path(self.app_config.get("BF_OVPN_USERS_DB") or db_mod.DEFAULT_USERS_DB)
                if existing:
                    # Link existing peer and clear its local limits so shared quota controls it
                    db_mod.update_client_limits(
                        sys_name,
                        exp_days=0,
                        data_limit_gb=0,
                        password=(vpn_password if vpn_password else None),
                        db_path=db_path,
                        users_db_path=users_db_path,
                    )
                    if paused:
                        self.set_peer_paused(proto, sys_name, True)
                    return True, sys_name, ""
                client = db_mod.add_client(
                    display_name,
                    vpn_password,
                    exp_days=0,
                    data_limit_gb=0,
                    db_path=db_path,
                    users_db_path=users_db_path,
                )
                client_ops = (self._core_dir("openvpn") or (mod_dir / "core")) / "client_ops.sh"
                if client_ops.is_file() and (mod_dir / "easy-rsa" / "easyrsa").is_file():
                    subprocess.run(
                        ["bash", str(client_ops), "build_client", client["system_name"], client["password"]],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
                if paused:
                    self.set_peer_paused(proto, client["system_name"], True)
                return True, client["system_name"], ""

            if proto == "xray":
                sys_name = db_mod.sanitize_peer_name(display_name)
                existing = db_mod.get_peer(sys_name, db_path=db_path)
                cfg_path = Path(self.app_config.get("BF_XRAY_CONFIG") or svc_mod.XRAY_CONFIG_PATH)
                if existing:
                    db_mod.update_peer_limits(sys_name, exp_days=0, data_limit_gb=0, db_path=db_path)
                    if xray_inbounds is not None:
                        db_mod.set_peer_allowed_inbounds(sys_name, xray_inbounds, db_path=db_path)
                    if paused:
                        db_mod.set_peer_status(sys_name, "paused", db_path=db_path)
                    ok_cfg, cfg_err = svc_mod.apply_config(db_path=db_path, config_path=cfg_path)
                    if not ok_cfg:
                        return False, "", f"Xray config error: {cfg_err}"
                    self._sync_xray_nodes_safe(db_path)
                    return True, sys_name, ""
                peer = db_mod.add_peer(
                    display_name,
                    exp_days=0,
                    data_limit_gb=0,
                    allowed_inbounds=xray_inbounds,
                    db_path=db_path,
                )
                if paused:
                    db_mod.set_peer_status(peer["system_name"], "paused", db_path=db_path)
                ok_cfg, cfg_err = svc_mod.apply_config(db_path=db_path, config_path=cfg_path)
                if not ok_cfg:
                    db_mod.delete_peer(peer["system_name"], db_path=db_path)
                    return False, "", f"Xray config error: {cfg_err}"
                self._sync_xray_nodes_safe(db_path)
                return True, peer["system_name"], ""

            # WireGuard or AmneziaWG
            sys_name = db_mod.sanitize_peer_name(display_name)
            existing = db_mod.get_peer(sys_name, db_path=db_path)
            if existing:
                db_mod.update_peer_limits(sys_name, exp_days=0, data_limit_gb=0, db_path=db_path)
                if paused:
                    self.set_peer_paused(proto, sys_name, True)
                return True, sys_name, ""

            peer = db_mod.add_peer(display_name, exp_days=0, data_limit_gb=0, db_path=db_path)
            peer_ops = (self._core_dir(proto) or (mod_dir / "core")) / "peer_ops.sh"
            conf_check = (
                Path("/etc/wireguard/wg0.conf")
                if proto == "wireguard"
                else Path("/etc/amnezia/amneziawg/awg0.conf")
            )
            if peer_ops.is_file() and conf_check.is_file():
                res = subprocess.run(
                    ["bash", str(peer_ops), "add_peer", peer["system_name"], peer["ip_v4"], peer["ip_v6"]],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if res.returncode != 0:
                    db_mod.delete_peer(peer["system_name"], db_path=db_path)
                    return False, "", (res.stderr or f"Failed to create {proto} peer.").strip()
                for line in (res.stdout or "").splitlines():
                    if line.startswith("PUBKEY="):
                        db_mod.set_peer_pub_key(
                            peer["system_name"], line.split("=", 1)[1].strip(), db_path=db_path
                        )
                        break
            if paused:
                self.set_peer_paused(proto, peer["system_name"], True)
            return True, peer["system_name"], ""
        except Exception as exc:
            return False, "", str(exc)

    def set_peer_paused(self, proto: str, system_name: str, paused: bool) -> bool:
        mods = self._load_core(proto)
        if not mods:
            return False
        db_mod, svc_mod = mods
        db_path = self._db_path(proto)
        if not db_path.is_file():
            return False
        mod_dir = self._module_dir(proto)
        target = "paused" if paused else "active"
        try:
            if proto == "openvpn":
                client = db_mod.get_client(system_name, db_path=db_path)
                if not client:
                    return False
                users_db_path = Path(self.app_config.get("BF_OVPN_USERS_DB") or db_mod.DEFAULT_USERS_DB)
                if client.get("status") != target:
                    db_mod.set_client_status(system_name, target, db_path=db_path, users_db_path=users_db_path)
                if paused:
                    svc_mod.kill_live_client(system_name)
                return True

            if proto == "xray":
                peer = db_mod.get_peer(system_name, db_path=db_path)
                if not peer:
                    return False
                if peer.get("status") != target:
                    db_mod.set_peer_status(system_name, target, db_path=db_path)
                    cfg_path = Path(self.app_config.get("BF_XRAY_CONFIG") or svc_mod.XRAY_CONFIG_PATH)
                    svc_mod.apply_config(db_path=db_path, config_path=cfg_path)
                    self._sync_xray_nodes_safe(db_path)
                return True

            peer = db_mod.get_peer(system_name, db_path=db_path)
            if not peer:
                return False
            if peer.get("status") != target:
                db_mod.set_peer_status(system_name, target, db_path=db_path)
            peer_ops = (self._core_dir(proto) or (mod_dir / "core")) / "peer_ops.sh"
            if peer_ops.is_file() and peer.get("pub_key"):
                if paused:
                    subprocess.run(
                        ["bash", str(peer_ops), "pause_peer", peer["pub_key"]],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
                else:
                    subprocess.run(
                        [
                            "bash",
                            str(peer_ops),
                            "resume_peer",
                            system_name,
                            peer["pub_key"],
                            peer["ip_v4"],
                            peer["ip_v6"],
                        ],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
            return True
        except Exception:
            return False

    def update_openvpn_max_devices(self, system_name: str, max_devices: int) -> None:
        mods = self._load_core("openvpn")
        if not mods:
            return
        db_mod, _ = mods
        db_path = self._db_path("openvpn")
        if not db_path.is_file():
            return
        users_db_path = Path(self.app_config.get("BF_OVPN_USERS_DB") or db_mod.DEFAULT_USERS_DB)
        try:
            if db_mod.get_client(system_name, db_path=db_path):
                db_mod.update_client_limits(
                    system_name,
                    max_devices=max(0, min(50, int(max_devices))),
                    db_path=db_path,
                    users_db_path=users_db_path,
                )
        except Exception:
            pass

    def update_openvpn_password(self, system_name: str, new_password: str) -> None:
        mods = self._load_core("openvpn")
        if not mods:
            return
        db_mod, _ = mods
        db_path = self._db_path("openvpn")
        if not db_path.is_file():
            return
        mod_dir = self._module_dir("openvpn")
        users_db_path = Path(self.app_config.get("BF_OVPN_USERS_DB") or db_mod.DEFAULT_USERS_DB)
        try:
            if db_mod.get_client(system_name, db_path=db_path):
                updated = db_mod.update_client_limits(
                    system_name,
                    password=new_password,
                    db_path=db_path,
                    users_db_path=users_db_path,
                )
                client_ops = (self._core_dir("openvpn") or (mod_dir / "core")) / "client_ops.sh"
                if client_ops.is_file() and (mod_dir / "easy-rsa" / "easyrsa").is_file() and updated.get("password"):
                    subprocess.run(
                        ["bash", str(client_ops), "build_client", updated["system_name"], updated["password"]],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
        except Exception:
            pass

    def rename_openvpn_client(self, old_system_name: str, new_system_name: str) -> str | None:
        mods = self._load_core("openvpn")
        if not mods:
            return None
        db_mod, _ = mods
        db_path = self._db_path("openvpn")
        if not db_path.is_file() or not hasattr(db_mod, "rename_client"):
            return None
        mod_dir = self._module_dir("openvpn")
        users_db_path = Path(self.app_config.get("BF_OVPN_USERS_DB") or db_mod.DEFAULT_USERS_DB)
        try:
            updated = db_mod.rename_client(
                old_system_name,
                new_system_name,
                db_path=db_path,
                users_db_path=users_db_path,
            )
            if not updated:
                return None
            new_sname = str(updated["system_name"])
            client_ops = (self._core_dir("openvpn") or (mod_dir / "core")) / "client_ops.sh"
            if client_ops.is_file() and (mod_dir / "easy-rsa" / "easyrsa").is_file() and updated.get("password"):
                subprocess.run(
                    ["bash", str(client_ops), "build_client", new_sname, updated["password"]],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
            old_conf = self._configs_dir("openvpn") / f"{old_system_name}.ovpn"
            if old_sname_diff := (old_system_name != new_sname and old_conf.is_file()):
                try:
                    old_conf.unlink()
                except OSError:
                    pass
            return new_sname
        except Exception:
            return None

    def reset_peer_traffic(self, proto: str, system_name: str) -> None:
        mods = self._load_core(proto)
        if not mods:
            return
        db_mod, _ = mods
        db_path = self._db_path(proto)
        if not db_path.is_file():
            return
        try:
            if proto == "openvpn":
                db_mod.reset_client_traffic(system_name, db_path=db_path)
            else:
                db_mod.reset_peer_traffic(system_name, db_path=db_path)
        except Exception:
            pass

    def delete_peer(self, proto: str, system_name: str) -> int:
        """Revoke & delete a peer from `proto`. Returns bytes used prior to deletion."""
        mods = self._load_core(proto)
        if not mods:
            return 0
        db_mod, svc_mod = mods
        db_path = self._db_path(proto)
        if not db_path.is_file():
            return 0
        mod_dir = self._module_dir(proto)
        used_bytes = 0
        try:
            tmap = self.get_protocol_traffic(proto)
            if system_name in tmap:
                used_bytes = int(tmap[system_name].get("total") or tmap[system_name].get("total_bytes") or 0)
            if proto == "openvpn":
                client = db_mod.get_client(system_name, db_path=db_path)
                if not client:
                    return used_bytes
                svc_mod.kill_live_client(system_name)
                client_ops = (self._core_dir("openvpn") or (mod_dir / "core")) / "client_ops.sh"
                if client_ops.is_file() and (mod_dir / "easy-rsa" / "easyrsa").is_file():
                    subprocess.run(
                        ["bash", str(client_ops), "revoke_cert", system_name],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
                users_db_path = Path(self.app_config.get("BF_OVPN_USERS_DB") or db_mod.DEFAULT_USERS_DB)
                db_mod.delete_client(system_name, db_path=db_path, users_db_path=users_db_path)
            elif proto == "xray":
                peer = db_mod.get_peer(system_name, db_path=db_path)
                if not peer:
                    return used_bytes
                db_mod.delete_peer(system_name, db_path=db_path)
                cfg_path = Path(self.app_config.get("BF_XRAY_CONFIG") or svc_mod.XRAY_CONFIG_PATH)
                svc_mod.apply_config(db_path=db_path, config_path=cfg_path)
                self._sync_xray_nodes_safe(db_path)
            else:
                peer = db_mod.get_peer(system_name, db_path=db_path)
                if not peer:
                    return used_bytes
                peer_ops = (self._core_dir(proto) or (mod_dir / "core")) / "peer_ops.sh"
                if peer_ops.is_file():
                    subprocess.run(
                        ["bash", str(peer_ops), "delete_peer", system_name, peer.get("pub_key") or ""],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
                db_mod.delete_peer(system_name, db_path=db_path)
        except Exception:
            pass
        return used_bytes

    def get_config_file(self, proto: str, system_name: str) -> Path | None:
        if proto == "xray":
            return None
        ext = "ovpn" if proto == "openvpn" else "conf"
        p = self._configs_dir(proto) / f"{system_name}.{ext}"
        return p if p.is_file() else None

    def _sync_xray_nodes_safe(self, db_path: Path) -> None:
        try:
            nodes_mod = importlib.import_module("bf_xray_core.nodes")
            nodes_mod.sync_users_to_all_nodes(db_path)
        except Exception:
            pass

    def list_xray_inbound_choices(self) -> list[dict[str, Any]]:
        """Return all Local + Remote Node inbounds available for per-user assignment."""
        mods = self._load_core("xray")
        if not mods:
            return []
        db_mod, _ = mods
        db_path = self._db_path("xray")
        if not db_path.is_file():
            return []
        out: list[dict[str, Any]] = []
        try:
            db_mod.init_db(db_path)
            for inb in db_mod.list_inbounds(db_path):
                out.append(
                    {
                        "key": f"local:{inb['id']}",
                        "node_id": 0,
                        "server": "Local VPS",
                        "id": int(inb["id"]),
                        "remark": str(inb.get("remark") or "Xray"),
                        "port": int(inb["port"]),
                        "transport": str(inb.get("transport") or "raw"),
                        "enabled": int(inb.get("enabled", 1)),
                    }
                )
            for node in db_mod.list_nodes(db_path):
                n_name = str(node.get("name") or node.get("host") or "Node")
                for inb in node.get("inbounds") or []:
                    iid = int(inb.get("id") or 0)
                    out.append(
                        {
                            "key": f"node:{node['id']}:{iid}",
                            "node_id": int(node["id"]),
                            "server": n_name,
                            "id": iid,
                            "remark": str(inb.get("remark") or n_name),
                            "port": int(inb.get("port") or 443),
                            "transport": str(inb.get("transport") or "raw"),
                            "enabled": int(inb.get("enabled", 1)) if int(node.get("enabled", 1)) else 0,
                        }
                    )
        except Exception:
            pass
        return out

    def get_xray_user_inbounds_map(self) -> dict[str, list[str] | None]:
        """Return {system_name_lower: None (All) or list[str] (Selected keys)} for all Xray peers."""
        mods = self._load_core("xray")
        if not mods:
            return {}
        db_mod, _ = mods
        db_path = self._db_path("xray")
        if not db_path.is_file():
            return {}
        try:
            return {
                str(p["system_name"]).lower(): db_mod.parse_allowed_inbounds(p.get("allowed_inbounds"))
                for p in db_mod.list_peers(db_path)
            }
        except Exception:
            return {}

    def set_xray_user_inbounds(self, system_name: str, xray_inbounds: Any) -> bool:
        mods = self._load_core("xray")
        if not mods:
            return False
        db_mod, svc_mod = mods
        db_path = self._db_path("xray")
        if not db_path.is_file():
            return False
        try:
            db_mod.set_peer_allowed_inbounds(system_name, xray_inbounds, db_path=db_path)
            cfg_path = Path(self.app_config.get("BF_XRAY_CONFIG") or svc_mod.XRAY_CONFIG_PATH)
            svc_mod.apply_config(db_path=db_path, config_path=cfg_path)
            self._sync_xray_nodes_safe(db_path)
            return True
        except Exception:
            return False

    def get_xray_user_bundle(self, system_name: str, server_name: str = "") -> dict[str, Any] | None:
        """Return Xray user's UUID, sub_token, Base64 subscription, and VLESS links (Local + Remote Nodes)."""
        mods = self._load_core("xray")
        if not mods:
            return None
        db_mod, _ = mods
        db_path = self._db_path("xray")
        if not db_path.is_file():
            return None
        try:
            peer = db_mod.get_peer(system_name, db_path=db_path)
            if not peer:
                return None
            cfg_mod = importlib.import_module("bf_xray_core.config_gen")
            st = db_mod.get_settings(db_path)
            inbs = db_mod.list_inbounds(db_path)
            extra_links: list[dict[str, Any]] = []
            try:
                nodes_mod = importlib.import_module("bf_xray_core.nodes")
                extra_links = nodes_mod.build_remote_node_links(db_path, peer)
            except Exception:
                extra_links = []
            sub = cfg_mod.build_subscription_payload(
                st, inbs, peer, server_name=server_name, extra_links=extra_links
            )
            return {
                "user": peer,
                "settings": st,
                "inbounds": inbs,
                **sub,
            }
        except Exception:
            return None

    def find_xray_user_by_token(self, sub_token: str) -> dict[str, Any] | None:
        mods = self._load_core("xray")
        if not mods:
            return None
        db_mod, _ = mods
        db_path = self._db_path("xray")
        if not db_path.is_file():
            return None
        try:
            return db_mod.get_peer_by_sub_token(sub_token, db_path=db_path)
        except Exception:
            return None

    def get_tool_overview(self, proto: str) -> dict[str, Any]:
        """Return live status, settings, and counts for a VPN tool (for Tools Management)."""
        info: dict[str, Any] = {
            "id": proto,
            "installed": False,
            "running": False,
            "settings": {},
            "online": 0,
            "users": 0,
        }
        mods = self._load_core(proto)
        if not mods:
            return info
        db_mod, svc_mod = mods
        db_path = self._db_path(proto)
        if not db_path.is_file():
            return info
        try:
            db_mod.init_db(db_path)
            st = db_mod.get_settings(db_path)
            if int(st.get("is_installed") or 0) != 1:
                return info
            info["installed"] = True
            info["settings"] = dict(st)
            info["running"] = bool(svc_mod.is_service_running())
            peers = db_mod.list_clients(db_path) if proto == "openvpn" else db_mod.list_peers(db_path)
            tmap = self.get_protocol_traffic(proto)
            info["users"] = len(peers)
            info["online"] = sum(1 for v in tmap.values() if v.get("online"))
            if proto == "xray":
                info["inbounds"] = db_mod.list_inbounds(db_path)
        except Exception:
            pass
        return info


# ---------------------------------------------------------------------------
# Unified Users CRUD & Shared-Quota Sync Engine
# ---------------------------------------------------------------------------

def purge_protocol_links(db_path: Path, protocol: str) -> int:
    """Remove all unified user links for a VPN engine (e.g. when the engine is uninstalled)."""
    proto = (protocol or "").strip().lower()
    if proto not in UNIFIED_PROTOCOLS:
        return 0
    conn = get_connection(db_path)
    try:
        cur = conn.execute("DELETE FROM unified_user_protocols WHERE protocol = ?", (proto,))
        conn.commit()
        return int(cur.rowcount or 0)
    finally:
        conn.close()


def sync_existing_protocol_users(db_path: Path, adapter: ProtocolAdapter) -> int:
    """Sync unified user links with installed VPN engines: prune stale/uninstalled links & import live peers."""
    imported = 0
    now = int(time.time())
    installed = set(adapter.installed_protocols())
    conn = get_connection(db_path)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        # 1) Prune links belonging to uninstalled engines so removed tools never leave ghost tabs
        for proto in UNIFIED_PROTOCOLS:
            if proto not in installed:
                conn.execute("DELETE FROM unified_user_protocols WHERE protocol = ?", (proto,))

        for proto in adapter.installed_protocols():
            peers = adapter.list_protocol_peers(proto)
            live_names = {
                str(p.get("system_name") or "").strip().lower()
                for p in peers
                if str(p.get("system_name") or "").strip()
            }
            # 2) Prune orphan links whose peer no longer exists in the engine's DB (e.g. after reinstall)
            existing_links = conn.execute(
                "SELECT user_id, system_name FROM unified_user_protocols WHERE protocol = ?",
                (proto,),
            ).fetchall()
            for lk in existing_links:
                if str(lk["system_name"] or "").strip().lower() not in live_names:
                    conn.execute(
                        "DELETE FROM unified_user_protocols WHERE user_id = ? AND protocol = ?",
                        (int(lk["user_id"]), proto),
                    )

            for p in peers:
                sys_name = str(p.get("system_name") or "").strip()
                if not sys_name:
                    continue
                disp = str(p.get("display_name") or sys_name).strip()
                key = sanitize_username(sys_name).lower() or sys_name.lower()

                # Already linked?
                linked = conn.execute(
                    "SELECT user_id FROM unified_user_protocols WHERE protocol = ? AND system_name = ?",
                    (proto, sys_name),
                ).fetchone()
                if linked:
                    continue

                # Match existing unified user by case-insensitive username
                urow = conn.execute(
                    "SELECT * FROM unified_users WHERE LOWER(username) = ?",
                    (key,),
                ).fetchone()
                if urow:
                    user_id = int(urow["id"])
                    # Merge limits if unified user had none yet
                    p_lim = int(p.get("data_limit_bytes") or 0)
                    p_exp = int(p.get("exp_ts") or p.get("expires_at") or 0)
                    p_days = int(p.get("total_days") or 0)
                    if p_lim > 0 and int(urow["data_limit_bytes"] or 0) == 0:
                        conn.execute(
                            "UPDATE unified_users SET data_limit_bytes = ? WHERE id = ?",
                            (p_lim, user_id),
                        )
                    if p_exp > 0 and int(urow["expires_at"] or 0) == 0:
                        conn.execute(
                            "UPDATE unified_users SET expires_at = ?, total_days = ? WHERE id = ?",
                            (p_exp, p_days, user_id),
                        )
                    if proto == "openvpn" and p.get("password") and not urow["vpn_password"]:
                        pw = str(p["password"])
                        conn.execute(
                            "UPDATE unified_users SET vpn_password = ?, password_hash = ? WHERE id = ?",
                            (pw, generate_password_hash(pw), user_id),
                        )
                else:
                    pw = str(p.get("password") or "") if proto == "openvpn" else ""
                    pw_hash = generate_password_hash(pw) if pw else ""
                    status = "paused" if p.get("status") == "paused" else "active"
                    cur = conn.execute(
                        """
                        INSERT INTO unified_users (
                            username, display_name, password_hash, vpn_password,
                            status, pause_reason, data_limit_bytes, archived_bytes,
                            expires_at, total_days, created_at
                        ) VALUES (?, ?, ?, ?, ?, '', ?, 0, ?, ?, ?)
                        """,
                        (
                            disp,
                            disp,
                            pw_hash,
                            pw,
                            status,
                            int(p.get("data_limit_bytes") or 0),
                            int(p.get("exp_ts") or p.get("expires_at") or 0),
                            int(p.get("total_days") or 0),
                            now,
                        ),
                    )
                    user_id = int(cur.lastrowid)
                    imported += 1

                conn.execute(
                    "INSERT OR IGNORE INTO unified_user_protocols (user_id, protocol, system_name) VALUES (?, ?, ?)",
                    (user_id, proto, sys_name),
                )
        conn.commit()
        return imported
    finally:
        conn.close()


def next_default_username(db_path: Path) -> str:
    conn = get_connection(db_path)
    try:
        rows = conn.execute("SELECT username FROM unified_users").fetchall()
        existing = {str(r["username"]).lower() for r in rows}
        idx = 1
        while f"user{idx:02d}" in existing or f"user{idx}" in existing:
            idx += 1
        return f"user{idx:02d}"
    finally:
        conn.close()


def _get_subserver_map(db_path: Path, include_tokens: bool = True) -> dict[int, dict[str, Any]]:
    """Return {server_id: server_dict} for all full Sub-Servers in panel.db."""
    from .cluster import list_servers

    out: dict[int, dict[str, Any]] = {}
    try:
        for srv in list_servers(db_path, include_tokens=include_tokens):
            if str(srv.get("server_type") or "subserver") == "subserver":
                out[int(srv["id"])] = srv
    except Exception:
        pass
    return out


def list_fleet_protocol_choices(
    db_path: Path,
    adapter: ProtocolAdapter,
) -> dict[str, list[dict[str, Any]]]:
    """Return selectable servers for each multi-server VPN protocol (openvpn, wireguard, amneziawg)."""
    from .cluster import _detect_local_public_ip, detect_local_geo

    main_name = get_raw_setting(db_path, "server_name", "Main VPS").strip() or "Main VPS"
    main_ip = _detect_local_public_ip(adapter.app_config) or "This VPS"
    main_geo = detect_local_geo(db_path, adapter.app_config)
    main_cc = str(main_geo.get("country_code") or "").strip().upper()

    local_installed = set(adapter.installed_protocols())
    sub_map = _get_subserver_map(db_path, include_tokens=False)

    choices: dict[str, list[dict[str, Any]]] = {p: [] for p in MULTI_SERVER_PROTOCOLS}
    for proto in MULTI_SERVER_PROTOCOLS:
        if proto in local_installed:
            choices[proto].append(
                {
                    "server_id": 0,
                    "name": main_name,
                    "host": main_ip,
                    "country_code": main_cc,
                    "is_main": True,
                }
            )
        for sid, srv in sorted(sub_map.items()):
            if int(srv.get("enabled", 1)) == 0:
                continue
            tools = set(srv.get("installed_tools") or [])
            if proto in tools:
                choices[proto].append(
                    {
                        "server_id": sid,
                        "name": str(srv.get("name") or srv.get("host") or f"Server #{sid}"),
                        "host": str(srv.get("host") or ""),
                        "country_code": str(srv.get("country_code") or "").strip().upper(),
                        "is_main": False,
                    }
                )
    return choices


def fleet_installed_protocols(db_path: Path, adapter: ProtocolAdapter) -> list[str]:
    """Return ordered protocols installed on Main VPS OR any linked Sub-Server."""
    local = set(adapter.installed_protocols())
    choices = list_fleet_protocol_choices(db_path, adapter)
    out: list[str] = []
    for proto in UNIFIED_PROTOCOLS:
        if proto in local or bool(choices.get(proto)):
            out.append(proto)
    return out


def fetch_remote_user_config(
    db_path: Path,
    server_id: int,
    proto: str,
    system_name: str,
) -> tuple[bool, str, str, str]:
    """Fetch a user's VPN config text from a Sub-Server. Returns (ok, config_text, ext, server_name)."""
    from urllib.parse import urlencode
    from .cluster import cluster_json_request

    sub_map = _get_subserver_map(db_path, include_tokens=True)
    srv = sub_map.get(int(server_id))
    if not srv:
        return False, "", ".ovpn" if proto == "openvpn" else ".conf", f"Server #{server_id}"
    qs = urlencode({"protocol": proto, "system_name": system_name})
    ok, res = cluster_json_request(srv, "GET", f"/api/cluster/users/config?{qs}", timeout=8.0)
    ext = ".ovpn" if proto == "openvpn" else ".conf"
    sname_lbl = str(srv.get("name") or srv.get("host") or f"Server #{server_id}")
    if not ok or not res.get("conf_exists"):
        return False, "", ext, sname_lbl
    return True, str(res.get("config_text") or ""), str(res.get("ext") or ext), sname_lbl


def _fetch_remote_users_traffic(
    db_path: Path,
    server_ids: set[int],
) -> dict[int, dict[str, Any]]:
    """Fetch /api/cluster/users/traffic in parallel across Sub-Servers with active user links."""
    if not server_ids:
        return {}
    from concurrent.futures import ThreadPoolExecutor
    from .cluster import cluster_json_request

    sub_map = _get_subserver_map(db_path, include_tokens=True)
    targets = [sub_map[sid] for sid in server_ids if sid in sub_map]
    if not targets:
        return {}

    def _one(srv: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        ok, res = cluster_json_request(srv, "GET", "/api/cluster/users/traffic", timeout=3.5)
        if ok and isinstance(res, dict):
            return int(srv["id"]), res
        return int(srv["id"]), {}

    results: dict[int, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
        for sid, data in pool.map(_one, targets):
            results[sid] = data
    return results


def _normalize_server_protocols(
    db_path: Path,
    adapter: ProtocolAdapter,
    protocols: list[str] | None,
    server_protocols: dict[str, Any] | None,
) -> tuple[list[str], dict[str, list[int]]]:
    """Resolve effective Main protocols and per-protocol server IDs (including 0=Main, >0=Sub-Server)."""
    local_installed = set(adapter.installed_protocols())
    choices = list_fleet_protocol_choices(db_path, adapter)
    valid_sids_by_proto: dict[str, set[int]] = {
        p: {int(c["server_id"]) for c in choices.get(p, [])}
        for p in MULTI_SERVER_PROTOCOLS
    }

    chosen_set = set(str(p) for p in (protocols or []))
    srv_map: dict[str, list[int]] = {}

    if isinstance(server_protocols, dict):
        for p in MULTI_SERVER_PROTOCOLS:
            if p not in chosen_set and p not in server_protocols:
                continue
            raw_ids = server_protocols.get(p)
            if p not in chosen_set:
                # Protocol checkbox itself is unchecked -> assign no servers
                continue
            if isinstance(raw_ids, list):
                valid = valid_sids_by_proto.get(p, set())
                sids = sorted({int(x) for x in raw_ids if str(x).lstrip("-").isdigit() and int(x) in valid})
                if sids:
                    srv_map[p] = sids
            else:
                # Protocol checked without explicit server list -> all available servers (or Main if local)
                avail = sorted(valid_sids_by_proto.get(p, set()))
                if avail:
                    srv_map[p] = avail
    else:
        # Backward-compatible mode: assign Main VPS (server_id=0) for each locally installed protocol
        for p in MULTI_SERVER_PROTOCOLS:
            if p in chosen_set and p in local_installed:
                srv_map[p] = [0]

    # Xray is always managed via Main's Xray engine (which already fans out to all nodes via xray_inbounds)
    if "xray" in chosen_set and "xray" in local_installed:
        srv_map["xray"] = [0]

    eff_protos = [p for p in UNIFIED_PROTOCOLS if p in srv_map and srv_map[p]]
    return eff_protos, srv_map


def list_unified_users(
    db_path: Path,
    adapter: ProtocolAdapter,
    include_traffic: bool = True,
) -> list[dict[str, Any]]:
    """Return all unified users enriched with Main + Sub-Server protocol links & aggregated live traffic."""
    sync_existing_protocol_users(db_path, adapter)
    conn = get_connection(db_path)
    try:
        users = [dict(r) for r in conn.execute("SELECT * FROM unified_users ORDER BY id DESC").fetchall()]
        links = conn.execute("SELECT user_id, protocol, system_name FROM unified_user_protocols").fetchall()
        try:
            srv_links_rows = conn.execute(
                "SELECT user_id, server_id, protocol, system_name FROM unified_user_server_protocols"
            ).fetchall()
        except Exception:
            srv_links_rows = []
    finally:
        conn.close()

    by_uid: dict[int, dict[str, str]] = {}
    for ln in links:
        by_uid.setdefault(int(ln["user_id"]), {})[str(ln["protocol"])] = str(ln["system_name"])

    remote_by_uid: dict[int, list[dict[str, Any]]] = {}
    needed_sids: set[int] = set()
    for rl in srv_links_rows:
        sid = int(rl["server_id"])
        needed_sids.add(sid)
        remote_by_uid.setdefault(int(rl["user_id"]), []).append(
            {
                "server_id": sid,
                "protocol": str(rl["protocol"]),
                "system_name": str(rl["system_name"]),
            }
        )

    from .cluster import detect_local_geo

    sub_meta = _get_subserver_map(db_path, include_tokens=False) if needed_sids else {}
    main_name = get_raw_setting(db_path, "server_name", "Main VPS").strip() or "Main VPS"
    main_cc = str((detect_local_geo(db_path, adapter.app_config) or {}).get("country_code") or "").strip().upper()

    proto_traffic: dict[str, dict[str, Any]] = {}
    remote_traffic: dict[int, dict[str, Any]] = {}
    if include_traffic:
        for proto in adapter.installed_protocols():
            proto_traffic[proto] = adapter.get_protocol_traffic(proto)
        if needed_sids:
            remote_traffic = _fetch_remote_users_traffic(db_path, needed_sids)
    xray_inb_map = adapter.get_xray_user_inbounds_map() if adapter.is_protocol_installed("xray") else {}

    now = int(time.time())
    out: list[dict[str, Any]] = []
    for u in users:
        uid = int(u["id"])
        u_protos = by_uid.get(uid, {})
        u_remote = remote_by_uid.get(uid, [])
        total_used = int(u.get("archived_bytes") or 0)
        rx_bps = 0.0
        tx_bps = 0.0
        online = False
        per_proto: dict[str, dict[str, Any]] = {}
        server_protocols: dict[str, list[int]] = {}
        server_links_out: list[dict[str, Any]] = []
        assigned_server_ids: set[int] = set()

        # 1) Main VPS (server_id = 0)
        for proto in UNIFIED_PROTOCOLS:
            if proto not in u_protos:
                continue
            sname = u_protos[proto]
            t = (proto_traffic.get(proto) or {}).get(sname) or {}
            p_bytes = int(t.get("total") or t.get("total_bytes") or 0)
            p_online = bool(t.get("online", False))
            p_rx = float(t.get("speed_down") or t.get("rx_bps") or 0.0)
            p_tx = float(t.get("speed_up") or t.get("tx_bps") or 0.0)
            total_used += p_bytes
            rx_bps += p_rx
            tx_bps += p_tx
            if p_online:
                online = True
            assigned_server_ids.add(0)
            server_protocols.setdefault(proto, []).append(0)
            per_proto[proto] = {
                "protocol": proto,
                "label": PROTOCOL_LABELS[proto],
                "short": PROTOCOL_SHORT[proto],
                "system_name": sname,
                "total_bytes": p_bytes,
                "total_fmt": format_bytes(p_bytes),
                "online": p_online,
            }
            if proto in MULTI_SERVER_PROTOCOLS:
                server_links_out.append(
                    {
                        "server_id": 0,
                        "server_name": main_name,
                        "country_code": main_cc,
                        "protocol": proto,
                        "system_name": sname,
                        "total_bytes": p_bytes,
                        "total_fmt": format_bytes(p_bytes),
                        "online": p_online,
                    }
                )

        # 2) Sub-Servers (server_id > 0)
        for rl in u_remote:
            sid = int(rl["server_id"])
            proto = str(rl["protocol"])
            sname = str(rl["system_name"])
            if proto not in MULTI_SERVER_PROTOCOLS:
                continue
            smeta = sub_meta.get(sid) or {}
            s_lbl = str(smeta.get("name") or smeta.get("host") or f"Server #{sid}")
            s_cc = str(smeta.get("country_code") or "").strip().upper()
            rt_proto = ((remote_traffic.get(sid) or {}).get("traffic") or {}).get(proto) or {}
            t = rt_proto.get(sname) or {}
            p_bytes = int(t.get("total") or t.get("total_bytes") or 0)
            p_online = bool(t.get("online", False))
            p_rx = float(t.get("speed_down") or t.get("rx_bps") or 0.0)
            p_tx = float(t.get("speed_up") or t.get("tx_bps") or 0.0)
            total_used += p_bytes
            rx_bps += p_rx
            tx_bps += p_tx
            if p_online:
                online = True
            assigned_server_ids.add(sid)
            if sid not in server_protocols.setdefault(proto, []):
                server_protocols[proto].append(sid)
            if proto in per_proto:
                prev_b = int(per_proto[proto]["total_bytes"]) + p_bytes
                per_proto[proto]["total_bytes"] = prev_b
                per_proto[proto]["total_fmt"] = format_bytes(prev_b)
                per_proto[proto]["online"] = bool(per_proto[proto]["online"] or p_online)
            else:
                per_proto[proto] = {
                    "protocol": proto,
                    "label": PROTOCOL_LABELS[proto],
                    "short": PROTOCOL_SHORT[proto],
                    "system_name": sname,
                    "total_bytes": p_bytes,
                    "total_fmt": format_bytes(p_bytes),
                    "online": p_online,
                }
            server_links_out.append(
                {
                    "server_id": sid,
                    "server_name": s_lbl,
                    "country_code": s_cc,
                    "protocol": proto,
                    "system_name": sname,
                    "total_bytes": p_bytes,
                    "total_fmt": format_bytes(p_bytes),
                    "online": p_online,
                }
            )

        for p_key in server_protocols:
            server_protocols[p_key] = sorted(server_protocols[p_key])

        limit_bytes = int(u.get("data_limit_bytes") or 0)
        pct = min(100.0, round((total_used / limit_bytes) * 100.0, 1)) if limit_bytes > 0 else 0.0
        exp = int(u.get("expires_at") or 0)
        rem_days = max(0, int((exp - now + 86399) // 86400)) if exp > 0 else 0
        is_expired = exp > 0 and now >= exp

        u_out = {
            "id": uid,
            "username": u["username"],
            "display_name": u["display_name"],
            "has_password": bool(u.get("password_hash")),
            "status": u["status"],
            "pause_reason": u.get("pause_reason") or "",
            "data_limit_bytes": limit_bytes,
            "data_limit_gb": round(limit_bytes / BYTES_PER_GB, 2) if limit_bytes > 0 else 0,
            "total_bytes": total_used,
            "total_fmt": format_bytes(total_used),
            "limit_fmt": format_bytes(limit_bytes) if limit_bytes > 0 else "∞",
            "pct": pct,
            "expires_at": exp,
            "total_days": int(u.get("total_days") or 0),
            "rem_days": rem_days,
            "is_expired": is_expired,
            "max_devices": int(u.get("max_devices") or 0),
            "device_pause_until": int(u.get("device_pause_until") or 0),
            "online": online,
            "rx_bps": rx_bps,
            "tx_bps": tx_bps,
            "speed_bps": rx_bps + tx_bps,
            "protocols": [p for p in UNIFIED_PROTOCOLS if p in per_proto],
            "protocol_map": u_protos,
            "server_protocols": server_protocols,
            "server_links": server_links_out,
            "assigned_servers_count": len(assigned_server_ids),
            "by_protocol": per_proto,
            "xray_inbounds": (
                xray_inb_map.get(u_protos["xray"].lower())
                if "xray" in u_protos
                else None
            ),
        }
        out.append(u_out)
    return out


def get_unified_user(
    db_path: Path,
    adapter: ProtocolAdapter,
    user_id: int,
    include_traffic: bool = True,
) -> dict[str, Any] | None:
    for u in list_unified_users(db_path, adapter, include_traffic=include_traffic):
        if u["id"] == user_id:
            return u
    return None


def verify_portal_user(db_path: Path, username: str, password: str) -> dict[str, Any] | None:
    """Authenticate a normal VPN user for the User Portal."""
    clean = (username or "").strip()
    if not clean or not password:
        return None
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT * FROM unified_users WHERE LOWER(username) = ?",
            (clean.lower(),),
        ).fetchone()
        if not row or not row["password_hash"]:
            return None
        if check_password_hash(row["password_hash"], password):
            return dict(row)
        return None
    finally:
        conn.close()


def get_unified_user_vpn_password(db_path: Path, user_id: int) -> str:
    """Return the stored VPN password for a unified user (used by Telegram Credentials view)."""
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT vpn_password FROM unified_users WHERE id = ?", (int(user_id),)).fetchone()
        return str(row["vpn_password"] or "") if row else ""
    finally:
        conn.close()


def create_unified_user(
    db_path: Path,
    adapter: ProtocolAdapter,
    *,
    username: str,
    password: str = "",
    protocols: list[str] | None = None,
    server_protocols: dict[str, Any] | None = None,
    data_limit_gb: float = 0.0,
    exp_days: int = 0,
    max_devices: int = 0,
    xray_inbounds: Any = None,
) -> tuple[bool, dict[str, Any] | None, str]:
    from .cluster import cluster_json_request

    clean = (username or "").strip()
    eff_protos, srv_map = _normalize_server_protocols(db_path, adapter, protocols, server_protocols)

    u_err = validate_username_for_protocols(clean, eff_protos)
    if u_err:
        return False, None, u_err
    p_err = validate_password_for_protocols(password, eff_protos, required=True)
    if p_err:
        return False, None, p_err

    now = int(time.time())
    limit_bytes = gb_to_bytes(data_limit_gb)
    days = max(0, int(exp_days or 0))
    m_dev = max(0, min(50, int(max_devices or 0)))
    expires_at = (now + days * 86400) if days > 0 else 0
    pw_hash = generate_password_hash(password) if password else ""

    conn = get_connection(db_path)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        dup = conn.execute(
            "SELECT id FROM unified_users WHERE LOWER(username) = ?",
            (clean.lower(),),
        ).fetchone()
        if dup:
            return False, None, f"User '{clean}' already exists."
        cur = conn.execute(
            """
            INSERT INTO unified_users (
                username, display_name, password_hash, vpn_password,
                status, pause_reason, data_limit_bytes, archived_bytes,
                expires_at, total_days, max_devices, device_pause_until, created_at
            ) VALUES (?, ?, ?, ?, 'active', '', ?, 0, ?, ?, ?, 0, ?)
            """,
            (clean, clean, pw_hash, password, limit_bytes, expires_at, days, m_dev, now),
        )
        user_id = int(cur.lastrowid)
        conn.commit()
    finally:
        conn.close()

    # Provision selected protocols across Main (server_id=0) & assigned Sub-Servers (server_id>0)
    sub_map = _get_subserver_map(db_path, include_tokens=True)
    provisioned_local: list[tuple[str, str]] = []
    provisioned_remote: list[tuple[int, str, str]] = []

    def _rollback() -> None:
        for p_done, s_done in provisioned_local:
            adapter.delete_peer(p_done, s_done)
        for sid_done, p_done, s_done in provisioned_remote:
            srv_obj = sub_map.get(sid_done)
            if srv_obj:
                cluster_json_request(
                    srv_obj,
                    "POST",
                    "/api/cluster/users/delete",
                    {"protocol": p_done, "system_name": s_done},
                    timeout=8.0,
                )
        conn_rb = get_connection(db_path)
        try:
            conn_rb.execute("DELETE FROM unified_users WHERE id = ?", (user_id,))
            conn_rb.commit()
        finally:
            conn_rb.close()

    for proto in eff_protos:
        for sid in srv_map.get(proto, []):
            if sid == 0:
                ok, sys_name, err = adapter.provision_peer(
                    proto,
                    clean,
                    vpn_password=password,
                    paused=False,
                    xray_inbounds=(xray_inbounds if proto == "xray" else None),
                )
                if not ok:
                    _rollback()
                    return False, None, err or f"Failed to provision {proto}."
                provisioned_local.append((proto, sys_name))
            else:
                srv_obj = sub_map.get(sid)
                if not srv_obj:
                    _rollback()
                    return False, None, f"Sub-Server #{sid} not found."
                ok, res = cluster_json_request(
                    srv_obj,
                    "POST",
                    "/api/cluster/users/provision",
                    {
                        "protocol": proto,
                        "username": clean,
                        "password": password,
                        "paused": False,
                        "max_devices": m_dev,
                    },
                    timeout=15.0,
                )
                if not ok or not res.get("system_name"):
                    _rollback()
                    err_msg = str(res.get("error") or f"Failed to provision {proto} on {srv_obj.get('name') or srv_obj.get('host')}.")
                    return False, None, err_msg
                provisioned_remote.append((sid, proto, str(res["system_name"])))

    if provisioned_local or provisioned_remote:
        conn = get_connection(db_path)
        try:
            for proto, sys_name in provisioned_local:
                conn.execute(
                    "INSERT OR REPLACE INTO unified_user_protocols (user_id, protocol, system_name) VALUES (?, ?, ?)",
                    (user_id, proto, sys_name),
                )
            for sid, proto, sys_name in provisioned_remote:
                conn.execute(
                    "INSERT OR REPLACE INTO unified_user_server_protocols (user_id, server_id, protocol, system_name) VALUES (?, ?, ?, ?)",
                    (user_id, sid, proto, sys_name),
                )
            conn.commit()
        finally:
            conn.close()
        if m_dev > 0:
            for proto, sys_name in provisioned_local:
                if proto == "openvpn":
                    adapter.update_openvpn_max_devices(sys_name, m_dev)

    return True, get_unified_user(db_path, adapter, user_id), ""


def update_unified_user(
    db_path: Path,
    adapter: ProtocolAdapter,
    user_id: int,
    *,
    password: str | None = None,
    protocols: list[str] | None = None,
    server_protocols: dict[str, Any] | None = None,
    data_limit_gb: float | None = None,
    exp_days: int | None = None,
    max_devices: int | None = None,
    xray_inbounds: Any = ...,
) -> tuple[bool, dict[str, Any] | None, str]:
    from .cluster import cluster_json_request

    conn = get_connection(db_path)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        row = conn.execute("SELECT * FROM unified_users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return False, None, "User not found."
        u = dict(row)
        links = {
            str(r["protocol"]): str(r["system_name"])
            for r in conn.execute(
                "SELECT protocol, system_name FROM unified_user_protocols WHERE user_id = ?",
                (user_id,),
            ).fetchall()
        }
        try:
            remote_links: dict[tuple[int, str], str] = {
                (int(r["server_id"]), str(r["protocol"])): str(r["system_name"])
                for r in conn.execute(
                    "SELECT server_id, protocol, system_name FROM unified_user_server_protocols WHERE user_id = ?",
                    (user_id,),
                ).fetchall()
            }
        except Exception:
            remote_links = {}
    finally:
        conn.close()

    # Determine desired Main + Sub-Server protocol assignments
    has_proto_change = (protocols is not None) or (server_protocols is not None)
    if has_proto_change:
        eff_protos_in = protocols if protocols is not None else sorted(
            set(links.keys()) | {p for (_, p) in remote_links.keys()}
        )
        if server_protocols is not None:
            eff_protos, desired_srv_map = _normalize_server_protocols(db_path, adapter, eff_protos_in, server_protocols)
        else:
            # protocols passed without explicit server_protocols: keep existing remote links for kept protocols,
            # remove remote links for removed protocols, and manage Main (0) links normally
            local_inst = set(adapter.installed_protocols())
            desired_set = set(str(p) for p in eff_protos_in)
            desired_srv_map = {}
            for p in UNIFIED_PROTOCOLS:
                if p not in desired_set:
                    continue
                sids: list[int] = []
                if p in local_inst:
                    sids.append(0)
                if p in MULTI_SERVER_PROTOCOLS:
                    for (rsid, rp) in remote_links:
                        if rp == p and rsid not in sids:
                            sids.append(rsid)
                if sids:
                    desired_srv_map[p] = sorted(sids)
            eff_protos = [p for p in UNIFIED_PROTOCOLS if p in desired_srv_map]
    else:
        desired_srv_map = {}
        for p in links:
            desired_srv_map.setdefault(p, []).append(0)
        for (rsid, rp) in remote_links:
            desired_srv_map.setdefault(rp, []).append(rsid)
        eff_protos = [p for p in UNIFIED_PROTOCOLS if p in desired_srv_map]

    target_protos = set(eff_protos)
    if password is not None and password != "":
        p_err = validate_password_for_protocols(password, target_protos, required=False)
        if p_err:
            return False, None, p_err

    now = int(time.time())
    new_pw = u["vpn_password"]
    new_pw_hash = u["password_hash"]
    if password is not None and password != "":
        new_pw = password
        new_pw_hash = generate_password_hash(password)

    # If OpenVPN (or another password-based protocol) is being added anywhere, ensure password is valid
    existing_all_protos = set(links.keys()) | {p for (_, p) in remote_links.keys()}
    if has_proto_change:
        newly_added = target_protos - existing_all_protos
        pw_added = [p for p in newly_added if p in PROTOCOL_PASSWORD_RULES]
        if pw_added:
            add_err = validate_password_for_protocols(new_pw, pw_added, required=True)
            if add_err:
                return False, None, add_err

    new_limit = int(u["data_limit_bytes"])
    if data_limit_gb is not None:
        new_limit = gb_to_bytes(data_limit_gb)

    new_exp = int(u["expires_at"])
    new_total_days = int(u["total_days"])
    if exp_days is not None:
        d = max(0, int(exp_days))
        new_total_days = d
        new_exp = (now + d * 86400) if d > 0 else 0

    new_max_devices = int(u.get("max_devices") or 0)
    if max_devices is not None:
        new_max_devices = max(0, min(50, int(max_devices)))

    archived_delta = 0
    is_paused = u["status"] == "paused"
    updated_links = dict(links)
    updated_remote = dict(remote_links)
    sub_map = _get_subserver_map(db_path, include_tokens=True) if (
        remote_links or any(sid > 0 for sids in desired_srv_map.values() for sid in sids)
    ) else {}

    if has_proto_change:
        # 1) Main VPS (server_id = 0) diff
        desired_local = {p for p, sids in desired_srv_map.items() if 0 in sids}
        current_local = set(links.keys())
        for proto in current_local - desired_local:
            archived_delta += adapter.delete_peer(proto, links[proto])
            updated_links.pop(proto, None)
        for proto in desired_local - current_local:
            ok, sys_name, err = adapter.provision_peer(
                proto,
                u["display_name"],
                vpn_password=new_pw,
                paused=is_paused,
                xray_inbounds=(None if xray_inbounds is ... else xray_inbounds) if proto == "xray" else None,
            )
            if not ok:
                return False, None, err or f"Failed to add {proto}."
            updated_links[proto] = sys_name

        # 2) Sub-Servers (server_id > 0) diff
        desired_remote_keys = {
            (sid, p)
            for p, sids in desired_srv_map.items()
            if p in MULTI_SERVER_PROTOCOLS
            for sid in sids
            if sid > 0
        }
        current_remote_keys = set(remote_links.keys())
        for (sid, proto) in current_remote_keys - desired_remote_keys:
            srv_obj = sub_map.get(sid)
            if srv_obj:
                ok_d, res_d = cluster_json_request(
                    srv_obj,
                    "POST",
                    "/api/cluster/users/delete",
                    {"protocol": proto, "system_name": remote_links[(sid, proto)]},
                    timeout=10.0,
                )
                if ok_d:
                    archived_delta += int(res_d.get("archived_bytes") or 0)
            updated_remote.pop((sid, proto), None)
        for (sid, proto) in desired_remote_keys - current_remote_keys:
            srv_obj = sub_map.get(sid)
            if not srv_obj:
                return False, None, f"Sub-Server #{sid} not found."
            ok_p, res_p = cluster_json_request(
                srv_obj,
                "POST",
                "/api/cluster/users/provision",
                {
                    "protocol": proto,
                    "username": u["display_name"],
                    "password": new_pw,
                    "paused": is_paused,
                    "max_devices": new_max_devices,
                },
                timeout=15.0,
            )
            if not ok_p or not res_p.get("system_name"):
                return False, None, str(res_p.get("error") or f"Failed to add {proto} on {srv_obj.get('name') or srv_obj.get('host')}.")
            updated_remote[(sid, proto)] = str(res_p["system_name"])

    # Update per-user Xray inbound selection if explicitly passed and user has Xray
    if xray_inbounds is not ... and "xray" in updated_links:
        adapter.set_xray_user_inbounds(updated_links["xray"], xray_inbounds)

    # Sync updated OpenVPN password & max_devices on Main + Sub-Servers
    pw_changed = password is not None and password != ""
    if pw_changed and "openvpn" in updated_links:
        adapter.update_openvpn_password(updated_links["openvpn"], new_pw)
    if "openvpn" in updated_links and (max_devices is not None or (has_proto_change and "openvpn" not in links)):
        adapter.update_openvpn_max_devices(updated_links["openvpn"], new_max_devices)

    if pw_changed or max_devices is not None:
        for (sid, proto), sname in updated_remote.items():
            if proto != "openvpn":
                continue
            srv_obj = sub_map.get(sid)
            if not srv_obj:
                continue
            upd_body: dict[str, Any] = {"protocol": "openvpn", "system_name": sname}
            if pw_changed:
                upd_body["password"] = new_pw
            if max_devices is not None:
                upd_body["max_devices"] = new_max_devices
            cluster_json_request(srv_obj, "POST", "/api/cluster/users/update", upd_body, timeout=10.0)

    conn = get_connection(db_path)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute(
            """
            UPDATE unified_users
            SET password_hash = ?, vpn_password = ?, data_limit_bytes = ?,
                archived_bytes = archived_bytes + ?, expires_at = ?, total_days = ?,
                max_devices = ?
            WHERE id = ?
            """,
            (new_pw_hash, new_pw, new_limit, archived_delta, new_exp, new_total_days, new_max_devices, user_id),
        )
        conn.execute("DELETE FROM unified_user_protocols WHERE user_id = ?", (user_id,))
        for proto, sname in updated_links.items():
            conn.execute(
                "INSERT INTO unified_user_protocols (user_id, protocol, system_name) VALUES (?, ?, ?)",
                (user_id, proto, sname),
            )
        conn.execute("DELETE FROM unified_user_server_protocols WHERE user_id = ?", (user_id,))
        for (sid, proto), sname in updated_remote.items():
            conn.execute(
                "INSERT INTO unified_user_server_protocols (user_id, server_id, protocol, system_name) VALUES (?, ?, ?, ?)",
                (user_id, sid, proto, sname),
            )
        conn.commit()
    finally:
        conn.close()

    # Auto-unpause if user was auto-paused for quota/expiry and now qualifies
    if u.get("status") == "paused" and u.get("pause_reason") in ("quota", "expired"):
        refreshed = get_unified_user(db_path, adapter, user_id)
        if refreshed:
            within_quota = refreshed["data_limit_bytes"] == 0 or refreshed["total_bytes"] < refreshed["data_limit_bytes"]
            within_time = refreshed["expires_at"] == 0 or now < refreshed["expires_at"]
            if within_quota and within_time:
                set_unified_user_status(db_path, adapter, user_id, active=True)

    return True, get_unified_user(db_path, adapter, user_id), ""


def rename_unified_user(
    db_path: Path,
    adapter: ProtocolAdapter,
    user_id: int,
    new_username: str,
) -> tuple[bool, dict[str, Any] | None, str]:
    """Rename a unified user cleanly with full protocol validation & Main + Sub-Server OpenVPN auth sync."""
    from .cluster import cluster_json_request

    clean = (new_username or "").strip()
    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM unified_users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return False, None, "User not found."
        links = {
            str(r["protocol"]): str(r["system_name"])
            for r in conn.execute(
                "SELECT protocol, system_name FROM unified_user_protocols WHERE user_id = ?",
                (user_id,),
            ).fetchall()
        }
        try:
            remote_ovpn = [
                (int(r["server_id"]), str(r["system_name"]))
                for r in conn.execute(
                    "SELECT server_id, system_name FROM unified_user_server_protocols WHERE user_id = ? AND protocol = 'openvpn'",
                    (user_id,),
                ).fetchall()
            ]
        except Exception:
            remote_ovpn = []
        all_p = set(links.keys()) | ({"openvpn"} if remote_ovpn else set())
        u_err = validate_username_for_protocols(clean, list(all_p))
        if u_err:
            return False, None, u_err
        dup = conn.execute(
            "SELECT id FROM unified_users WHERE LOWER(username) = ? AND id != ?",
            (clean.lower(), user_id),
        ).fetchone()
        if dup:
            return False, None, f"Username '{clean}' is already taken."
    finally:
        conn.close()

    ovpn_new_sname: str | None = None
    if "openvpn" in links and links["openvpn"].lower() != clean.lower():
        ovpn_new_sname = adapter.rename_openvpn_client(links["openvpn"], clean)

    remote_renamed: list[tuple[int, str]] = []
    if remote_ovpn:
        sub_map = _get_subserver_map(db_path, include_tokens=True)
        for sid, old_sn in remote_ovpn:
            srv_obj = sub_map.get(sid)
            if srv_obj and old_sn.lower() != clean.lower():
                ok_r, res_r = cluster_json_request(
                    srv_obj,
                    "POST",
                    "/api/cluster/users/update",
                    {"protocol": "openvpn", "system_name": old_sn, "new_username": clean},
                    timeout=10.0,
                )
                if ok_r and res_r.get("system_name"):
                    remote_renamed.append((sid, str(res_r["system_name"])))

    conn = get_connection(db_path)
    try:
        conn.execute(
            "UPDATE unified_users SET username = ?, display_name = ? WHERE id = ?",
            (clean, clean, user_id),
        )
        if ovpn_new_sname:
            conn.execute(
                "UPDATE unified_user_protocols SET system_name = ? WHERE user_id = ? AND protocol = 'openvpn'",
                (ovpn_new_sname, user_id),
            )
        for sid, new_sn in remote_renamed:
            conn.execute(
                "UPDATE unified_user_server_protocols SET system_name = ? WHERE user_id = ? AND server_id = ? AND protocol = 'openvpn'",
                (new_sn, user_id, sid),
            )
        conn.commit()
    finally:
        conn.close()

    return True, get_unified_user(db_path, adapter, user_id), ""


def set_unified_user_status(
    db_path: Path,
    adapter: ProtocolAdapter,
    user_id: int,
    *,
    active: bool,
    reason: str = "",
) -> bool:
    from .cluster import cluster_json_request

    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT id FROM unified_users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return False
        links = conn.execute(
            "SELECT protocol, system_name FROM unified_user_protocols WHERE user_id = ?",
            (user_id,),
        ).fetchall()
        try:
            rlinks = conn.execute(
                "SELECT server_id, protocol, system_name FROM unified_user_server_protocols WHERE user_id = ?",
                (user_id,),
            ).fetchall()
        except Exception:
            rlinks = []
        conn.execute(
            "UPDATE unified_users SET status = ?, pause_reason = ? WHERE id = ?",
            ("active" if active else "paused", "" if active else reason, user_id),
        )
        conn.commit()
    finally:
        conn.close()

    for ln in links:
        adapter.set_peer_paused(str(ln["protocol"]), str(ln["system_name"]), paused=not active)
    if rlinks:
        sub_map = _get_subserver_map(db_path, include_tokens=True)
        for rl in rlinks:
            srv_obj = sub_map.get(int(rl["server_id"]))
            if srv_obj:
                cluster_json_request(
                    srv_obj,
                    "POST",
                    "/api/cluster/users/update",
                    {"protocol": str(rl["protocol"]), "system_name": str(rl["system_name"]), "paused": not active},
                    timeout=8.0,
                )
    return True


def reset_unified_user_traffic(db_path: Path, adapter: ProtocolAdapter, user_id: int) -> bool:
    from .cluster import cluster_json_request

    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT * FROM unified_users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return False
        links = conn.execute(
            "SELECT protocol, system_name FROM unified_user_protocols WHERE user_id = ?",
            (user_id,),
        ).fetchall()
        try:
            rlinks = conn.execute(
                "SELECT server_id, protocol, system_name FROM unified_user_server_protocols WHERE user_id = ?",
                (user_id,),
            ).fetchall()
        except Exception:
            rlinks = []
        conn.execute("UPDATE unified_users SET archived_bytes = 0 WHERE id = ?", (user_id,))
        conn.commit()
    finally:
        conn.close()

    for ln in links:
        adapter.reset_peer_traffic(str(ln["protocol"]), str(ln["system_name"]))
    if rlinks:
        sub_map = _get_subserver_map(db_path, include_tokens=True)
        for rl in rlinks:
            srv_obj = sub_map.get(int(rl["server_id"]))
            if srv_obj:
                cluster_json_request(
                    srv_obj,
                    "POST",
                    "/api/cluster/users/reset-traffic",
                    {"protocol": str(rl["protocol"]), "system_name": str(rl["system_name"])},
                    timeout=8.0,
                )

    # If paused due to quota and not expired, automatically resume across all protocols
    now = int(time.time())
    if row["status"] == "paused" and row["pause_reason"] == "quota":
        if int(row["expires_at"] or 0) == 0 or now < int(row["expires_at"]):
            set_unified_user_status(db_path, adapter, user_id, active=True)
    return True


def delete_unified_user(db_path: Path, adapter: ProtocolAdapter, user_id: int) -> bool:
    from .cluster import cluster_json_request

    conn = get_connection(db_path)
    try:
        row = conn.execute("SELECT id FROM unified_users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return False
        links = conn.execute(
            "SELECT protocol, system_name FROM unified_user_protocols WHERE user_id = ?",
            (user_id,),
        ).fetchall()
        try:
            rlinks = conn.execute(
                "SELECT server_id, protocol, system_name FROM unified_user_server_protocols WHERE user_id = ?",
                (user_id,),
            ).fetchall()
        except Exception:
            rlinks = []
    finally:
        conn.close()

    for ln in links:
        adapter.delete_peer(str(ln["protocol"]), str(ln["system_name"]))
    if rlinks:
        sub_map = _get_subserver_map(db_path, include_tokens=True)
        for rl in rlinks:
            srv_obj = sub_map.get(int(rl["server_id"]))
            if srv_obj:
                cluster_json_request(
                    srv_obj,
                    "POST",
                    "/api/cluster/users/delete",
                    {"protocol": str(rl["protocol"]), "system_name": str(rl["system_name"])},
                    timeout=8.0,
                )

    conn = get_connection(db_path)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("DELETE FROM unified_users WHERE id = ?", (user_id,))
        conn.commit()
        return True
    finally:
        conn.close()


def enforce_unified_quotas(db_path: Path, adapter: ProtocolAdapter) -> list[int]:
    """Sum live usage across all protocols per user and auto-pause users who hit shared quota or expiry."""
    paused_ids: list[int] = []
    now = int(time.time())
    users = list_unified_users(db_path, adapter, include_traffic=True)
    for u in users:
        if u["status"] != "active":
            continue
        reason = ""
        if u["data_limit_bytes"] > 0 and u["total_bytes"] >= u["data_limit_bytes"]:
            reason = "quota"
        elif u["expires_at"] > 0 and now >= u["expires_at"]:
            reason = "expired"
        if reason:
            set_unified_user_status(db_path, adapter, u["id"], active=False, reason=reason)
            paused_ids.append(u["id"])
    return paused_ids


def collect_active_ips_by_user(
    db_path: Path,
    adapter: ProtocolAdapter,
) -> dict[int, set[str]]:
    """Collect currently active source IPs per unified user across OpenVPN, WG/AWG, and Xray."""
    users = list_unified_users(db_path, adapter, include_traffic=False)
    by_proto_sname: dict[tuple[str, str], int] = {}
    for u in users:
        uid = int(u["id"])
        for proto, sname in (u.get("protocol_map") or {}).items():
            by_proto_sname[(proto, sname.lower())] = uid

    active: dict[int, set[str]] = {}

    # 1. OpenVPN status.log
    ovpn_log = Path(adapter.app_config.get("BF_OVPN_STATUS_LOG") or "/var/log/openvpn/status.log")
    if ovpn_log.is_file():
        try:
            for line in ovpn_log.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line.startswith("CLIENT_LIST,"):
                    continue
                parts = line.split(",")
                if len(parts) < 3:
                    continue
                cn = parts[1].strip().lower()
                real_addr = parts[2].strip()
                ip = real_addr.rsplit(":", 1)[0].strip("[]")
                uid = by_proto_sname.get(("openvpn", cn))
                if uid and ip:
                    active.setdefault(uid, set()).add(ip)
        except OSError:
            pass

    # 2. Xray journald access log (last 45 seconds)
    if shutil.which("journalctl") and any(p == "xray" for (p, _) in by_proto_sname):
        try:
            res = subprocess.run(
                ["journalctl", "-u", "b-ui-xray", "--since", "-45 seconds", "--no-pager", "-q"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            rx = re.compile(r"from\s+(?:tcp:|udp:)?(\[?[0-9a-fA-F:.]+\]?):\d+\s+accepted.*?\bemail:\s*([A-Za-z0-9_.-]+)")
            for line in (res.stdout or "").splitlines():
                m = rx.search(line)
                if not m:
                    continue
                ip = m.group(1).strip("[]")
                if ip in ("127.0.0.1", "::1"):
                    continue
                email = m.group(2).strip().lower()
                uid = by_proto_sname.get(("xray", email))
                if uid and ip:
                    active.setdefault(uid, set()).add(ip)
        except Exception:
            pass

    # 3. Sub-Server live IPs across OpenVPN / WireGuard / AmneziaWG
    remote_lookup: dict[tuple[int, str, str], int] = {}
    remote_sids: set[int] = set()
    for u in users:
        uid = int(u["id"])
        for rl in (u.get("server_links") or []):
            sid = int(rl.get("server_id") or 0)
            if sid > 0:
                remote_sids.add(sid)
                remote_lookup[(sid, str(rl["protocol"]), str(rl["system_name"]).lower())] = uid
    if remote_sids:
        rem_data = _fetch_remote_users_traffic(db_path, remote_sids)
        for sid, payload in rem_data.items():
            aips = payload.get("active_ips") or {}
            for proto, smap in aips.items():
                if not isinstance(smap, dict):
                    continue
                for sname_low, ips in smap.items():
                    uid = remote_lookup.get((sid, str(proto), str(sname_low).lower()))
                    if uid and isinstance(ips, list):
                        for ip in ips:
                            if ip:
                                active.setdefault(uid, set()).add(str(ip))

    return active


class DeviceLimitTracker:
    """Overlap-only device limit tracker: prevents false triggers on Wi-Fi <-> LTE IP switches."""

    def __init__(self, pause_seconds: int = 300, warn_cooldown: int = 600):
        self.pause_seconds = max(30, int(pause_seconds))
        self.warn_cooldown = max(60, int(warn_cooldown))
        self._prev_ips: dict[int, set[str]] = {}
        self._last_warn: dict[int, float] = {}

    def evaluate(self, user_id: int, max_devices: int, current_ips: set[str]) -> bool:
        """Return True ONLY if > max_devices IPs overlap across 2 consecutive checks."""
        if max_devices <= 0:
            self._prev_ips.pop(user_id, None)
            return False
        prev = self._prev_ips.get(user_id, set())
        self._prev_ips[user_id] = set(current_ips)
        if len(current_ips) <= max_devices:
            return False
        # True simultaneous overlap: at least 2 distinct IPs were actively seen in BOTH consecutive checks
        persistent = current_ips & prev
        return len(persistent) > max_devices

    def can_warn(self, user_id: int, now: float) -> bool:
        last = self._last_warn.get(user_id, 0.0)
        if (now - last) >= self.warn_cooldown:
            self._last_warn[user_id] = now
            return True
        return False


def enforce_device_limits(
    db_path: Path,
    adapter: ProtocolAdapter,
    tracker: DeviceLimitTracker,
    *,
    active_ips_override: dict[int, set[str]] | None = None,
    action_override: str | None = None,
    on_violation: Any = None,
) -> dict[str, list[int]]:
    """Enforce per-user max_devices using true overlap detection + auto-resume after pause."""
    now = int(time.time())
    paused: list[int] = []
    warned: list[int] = []
    resumed: list[int] = []

    conn = get_connection(db_path)
    try:
        action = action_override
        if not action:
            r = conn.execute("SELECT value FROM settings WHERE key = 'device_limit_action'").fetchone()
            action = str(r["value"]).strip().lower() if r else "pause"
    finally:
        conn.close()
    if action not in ("pause", "warn"):
        action = "pause"

    users = list_unified_users(db_path, adapter, include_traffic=False)

    # 1. Auto-resume users whose temporary device pause has expired
    for u in users:
        if (
            u["status"] == "paused"
            and u.get("pause_reason") == "devices"
            and int(u.get("device_pause_until") or 0) > 0
            and now >= int(u["device_pause_until"])
        ):
            set_unified_user_status(db_path, adapter, u["id"], active=True)
            conn = get_connection(db_path)
            try:
                conn.execute("UPDATE unified_users SET device_pause_until = 0 WHERE id = ?", (u["id"],))
                conn.commit()
            finally:
                conn.close()
            resumed.append(u["id"])

    # 2. Check active users with max_devices > 0
    limited = [u for u in users if u["status"] == "active" and int(u.get("max_devices") or 0) > 0]
    if not limited:
        return {"paused": paused, "warned": warned, "resumed": resumed}

    ip_map = active_ips_override if active_ips_override is not None else collect_active_ips_by_user(db_path, adapter)
    for u in limited:
        uid = int(u["id"])
        mdev = int(u["max_devices"])
        ips = ip_map.get(uid, set())
        if not tracker.evaluate(uid, mdev, ips):
            continue
        if action == "pause":
            set_unified_user_status(db_path, adapter, uid, active=False, reason="devices")
            conn = get_connection(db_path)
            try:
                conn.execute(
                    "UPDATE unified_users SET device_pause_until = ? WHERE id = ?",
                    (now + tracker.pause_seconds, uid),
                )
                conn.commit()
            finally:
                conn.close()
            paused.append(uid)
            if callable(on_violation):
                try:
                    on_violation(u, len(ips), "pause")
                except Exception:
                    pass
        else:
            if tracker.can_warn(uid, float(now)):
                warned.append(uid)
                if callable(on_violation):
                    try:
                        on_violation(u, len(ips), "warn")
                    except Exception:
                        pass

    return {"paused": paused, "warned": warned, "resumed": resumed}


class UnifiedQuotaDaemon:
    """Background daemon enforcing shared multi-protocol quotas, expirations & device limits every 20s."""

    def __init__(self, db_path: Path, adapter: ProtocolAdapter, interval: float = 20.0):
        self.db_path = db_path
        self.adapter = adapter
        self.interval = interval
        self.device_tracker = DeviceLimitTracker()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, name="bf-unified-quota", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                enforce_unified_quotas(self.db_path, self.adapter)
                enforce_device_limits(self.db_path, self.adapter, self.device_tracker)
            except Exception:
                pass
            self._stop.wait(self.interval)
