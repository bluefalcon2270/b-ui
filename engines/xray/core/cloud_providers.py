"""Multi-Provider Cloud VPS Auto-Provisioner & check-host.net Iran Clean-IP Tester.

Pure Python standard library (zero external pip dependencies).
Supports built-in hourly cloud providers (HostVDS / OpenStack, Hetzner,
DigitalOcean, Vultr, Linode, Scaleway, UpCloud) PLUS a flexible Custom REST API
driver for ANY VPS provider.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from .db import (
    DEFAULT_DB_PATH,
    assign_node_inbounds_to_all_users,
    delete_node,
    get_cloud_provider_secret,
    get_node,
    get_settings,
    get_ssh_identity_secret,
    link_pool_slot_node,
    list_nodes,
    list_pool_slots,
    migrate_node_inbounds_to_users,
    relink_pool_slot_on_replace,
    update_node,
)
from .ssh_deploy import deploy_single_node, run_ssh_command

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# Built-in check-host.net Iranian vantage points
DEFAULT_IRAN_CHECK_NODES: tuple[str, ...] = (
    "ir1.node.check-host.net",
    "ir3.node.check-host.net",
    "ir5.node.check-host.net",
    "ir6.node.check-host.net",
)

# Built-in Cloud Provider Metadata & Sensible Defaults for UI Pickers
PROVIDER_CATALOG: dict[str, dict[str, Any]] = {
    "hostvds": {
        "label": "HostVDS (OpenStack)",
        "token_hint": "OpenStack Password (or Application Credential Secret)",
        "default_auth_url": "https://os-api.hostvds.com/identity/v3",
        "default_region": "eu-west2",
        "default_plan": "HostVDS-2",
        "default_image": "Debian-12-amd64",
        "regions": [
            ("eu-west2", "🇫🇷 Paris (FR)"),
            ("eu-west3", "🇳🇱 Amsterdam 2 (NL)"),
            ("eu-west1", "🇳🇱 Amsterdam 1 (NL)"),
            ("eu-north3", "🇫🇮 Helsinki (FI)"),
            ("eu-north1", "🇱🇻 Riga 2 (LV)"),
            ("eu-north2", "🇱🇻 Riga 1 (LV)"),
            ("asia-east1", "🇭🇰 Hong Kong (HK)"),
            ("us-east", "🇺🇸 Dallas (US)"),
            ("us-east2", "🇺🇸 Kansas City (US)"),
            ("us-west", "🇺🇸 Silicon Valley (US)"),
        ],
        "plans": [
            ("HostVDS-1", "HostVDS-1 · 1 vCPU / 1 GB · 50M · €1.49"),
            ("HostVDS-2", "HostVDS-2 · 1 vCPU / 2 GB · 1G · €2.99"),
            ("HostVDS-4", "HostVDS-4 · 2 vCPU / 4 GB · 10G · €5.99"),
            ("HostVDS-8", "HostVDS-8 · 2 vCPU / 8 GB · 10G · €11.99"),
            ("highload-1", "Highload-1 · 1 vCPU / 4 GB · 10G · €4.99"),
            ("highload-2", "Highload-2 · 2 vCPU / 8 GB · 10G · €9.99"),
            ("hostvds-high-frequency-shared-1", "Ryzen HF-1 · 1 vCPU / 2 GB · Unlim · €4.99"),
            ("hostvds-high-frequency-shared-2", "Ryzen HF-2 · 2 vCPU / 4 GB · Unlim · €10.99"),
        ],
    },
    "hetzner": {
        "label": "Hetzner Cloud",
        "token_hint": "Hetzner Cloud API Token (Read & Write)",
        "default_region": "fsn1",
        "default_plan": "cx22",
        "default_image": "debian-12",
        "regions": [
            ("fsn1", "🇩🇪 Falkenstein (DE)"),
            ("nbg1", "🇩🇪 Nuremberg (DE)"),
            ("hel1", "🇫🇮 Helsinki (FI)"),
            ("ash", "🇺🇸 Ashburn (US)"),
            ("hil", "🇺🇸 Hillsboro (US)"),
            ("sin", "🇸🇬 Singapore (SG)"),
        ],
        "plans": [
            ("cx22", "CX22 · 2 vCPU / 4 GB"),
            ("cpx11", "CPX11 · 2 vCPU / 2 GB"),
            ("cax11", "CAX11 · 2 ARM / 4 GB"),
            ("cx32", "CX32 · 4 vCPU / 8 GB"),
        ],
    },
    "digitalocean": {
        "label": "DigitalOcean",
        "token_hint": "DigitalOcean Personal Access Token",
        "default_region": "fra1",
        "default_plan": "s-1vcpu-1gb",
        "default_image": "debian-12-x64",
        "regions": [
            ("fra1", "🇩🇪 Frankfurt (DE)"),
            ("ams3", "🇳🇱 Amsterdam (NL)"),
            ("lon1", "🇬🇧 London (UK)"),
            ("sgp1", "🇸🇬 Singapore (SG)"),
            ("nyc1", "🇺🇸 New York (US)"),
        ],
        "plans": [
            ("s-1vcpu-512mb-10gb", "Basic · 1 vCPU / 512 MB"),
            ("s-1vcpu-1gb", "Basic · 1 vCPU / 1 GB"),
            ("s-1vcpu-2gb", "Basic · 1 vCPU / 2 GB"),
        ],
    },
    "vultr": {
        "label": "Vultr",
        "token_hint": "Vultr API v2 Key",
        "default_region": "fra",
        "default_plan": "vc2-1c-1gb",
        "default_image": "2136",  # Debian 12 x64
        "regions": [
            ("fra", "🇩🇪 Frankfurt (DE)"),
            ("ams", "🇳🇱 Amsterdam (NL)"),
            ("cdg", "🇫🇷 Paris (FR)"),
            ("lhr", "🇬🇧 London (UK)"),
            ("sgp", "🇸🇬 Singapore (SG)"),
            ("ewr", "🇺🇸 New Jersey (US)"),
        ],
        "plans": [
            ("vc2-1c-512mb", "Cloud · 1 vCPU / 512 MB"),
            ("vc2-1c-1gb", "Cloud · 1 vCPU / 1 GB"),
            ("vc2-1c-2gb", "Cloud · 1 vCPU / 2 GB"),
        ],
    },
    "linode": {
        "label": "Linode / Akamai",
        "token_hint": "Linode API v4 Personal Token",
        "default_region": "eu-central",
        "default_plan": "g6-nanode-1",
        "default_image": "linode/debian12",
        "regions": [
            ("eu-central", "🇩🇪 Frankfurt (DE)"),
            ("fr-par", "🇫🇷 Paris (FR)"),
            ("nl-ams", "🇳🇱 Amsterdam (NL)"),
            ("gb-lon", "🇬🇧 London (UK)"),
            ("ap-south", "🇸🇬 Singapore (SG)"),
            ("us-east", "🇺🇸 Newark (US)"),
        ],
        "plans": [
            ("g6-nanode-1", "Nanode · 1 vCPU / 1 GB"),
            ("g6-standard-1", "Linode 2GB · 1 vCPU / 2 GB"),
        ],
    },
    "scaleway": {
        "label": "Scaleway",
        "token_hint": "Scaleway Secret Key (X-Auth-Token)",
        "default_region": "fr-par-1",
        "default_plan": "DEV1-S",
        "default_image": "debian_bookworm",
        "regions": [
            ("fr-par-1", "🇫🇷 Paris 1 (FR)"),
            ("nl-ams-1", "🇳🇱 Amsterdam 1 (NL)"),
            ("pl-waw-1", "🇵🇱 Warsaw 1 (PL)"),
        ],
        "plans": [
            ("STARDUST1-S", "Stardust · 1 vCPU / 1 GB"),
            ("DEV1-S", "DEV1-S · 2 vCPU / 2 GB"),
        ],
    },
    "upcloud": {
        "label": "UpCloud",
        "token_hint": "UpCloud API Token (Bearer) or user:pass",
        "default_region": "de-fra1",
        "default_plan": "1xCPU-1GB",
        "default_image": "Debian GNU/Linux 12 (Bookworm)",
        "regions": [
            ("de-fra1", "🇩🇪 Frankfurt (DE)"),
            ("nl-ams1", "🇳🇱 Amsterdam (NL)"),
            ("fi-hel1", "🇫🇮 Helsinki (FI)"),
            ("uk-lon1", "🇬🇧 London (UK)"),
            ("sg-sin1", "🇸🇬 Singapore (SG)"),
        ],
        "plans": [
            ("1xCPU-1GB", "1 vCPU / 1 GB"),
            ("1xCPU-2GB", "1 vCPU / 2 GB"),
        ],
    },
    "custom": {
        "label": "Custom REST API (Any Provider)",
        "token_hint": "API Key / Bearer Token (substituted as {{api_token}})",
        "default_region": "eu-1",
        "default_plan": "small",
        "default_image": "debian-12",
        "regions": [],
        "plans": [],
    },
}

_cloud_jobs_lock = threading.Lock()
_cloud_jobs: dict[str, dict[str, Any]] = {}


def _extract_http_error(parsed: Any, raw: str, code: int, reason: str) -> str:
    err_msg = ""
    if isinstance(parsed, dict):
        # Standard REST + OpenStack error envelopes (badRequest, itemNotFound, conflictingRequest, overLimit, unauthorized, forbidden)
        for key in (
            "error",
            "message",
            "detail",
            "errors",
            "badRequest",
            "itemNotFound",
            "conflictingRequest",
            "overLimit",
            "unauthorized",
            "forbidden",
            "computeFault",
            "NeutronError",
        ):
            val = parsed.get(key)
            if not val:
                continue
            if isinstance(val, dict):
                err_msg = str(val.get("message") or val.get("error_message") or val.get("detail") or val.get("title") or val)
            elif isinstance(val, list) and val:
                first = val[0]
                err_msg = str(first.get("reason") or first.get("message") if isinstance(first, dict) else first)
            else:
                err_msg = str(val)
            if err_msg:
                break
    if not err_msg and raw and raw.strip():
        snippet = re.sub(r"\s+", " ", raw.strip())[:240]
        err_msg = f"HTTP {code}: {snippet}"
    return err_msg or f"HTTP {code}: {reason}"


def _http_json_full(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: Any = None,
    timeout: float = 20.0,
) -> tuple[int, Any, dict[str, str], str]:
    """Send an HTTP JSON request and return (status_code, parsed_json_or_none, lower_headers, error_text)."""
    hdrs = {"Accept": "application/json", "User-Agent": "BlueFalcon-UI-Cloud/1.0"}
    if headers:
        hdrs.update(headers)
    data: bytes | None = None
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")

    req = Request(url, data=data, headers=hdrs, method=method.upper())
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except Exception:
                parsed = {"raw": raw}
            return int(resp.status), parsed, resp_hdrs, ""
    except HTTPError as exc:
        raw = ""
        try:
            raw = exc.read().decode("utf-8", errors="ignore")
        except Exception:
            pass
        resp_hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except Exception:
            parsed = {}
        return int(exc.code), parsed, resp_hdrs, _extract_http_error(parsed, raw, int(exc.code), str(exc.reason))
    except URLError as exc:
        return 0, None, {}, f"Network error: {exc.reason}"
    except Exception as exc:
        return 0, None, {}, str(exc)


def _http_json(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: Any = None,
    timeout: float = 20.0,
) -> tuple[int, Any, str]:
    """Send an HTTP JSON request and return (status_code, parsed_json_or_none, error_text)."""
    code, parsed, _hdrs, err = _http_json_full(method, url, headers=headers, body=body, timeout=timeout)
    return code, parsed, err


def _json_extract(obj: Any, dotted_path: str) -> Any:
    """Safely extract a nested JSON value using dot notation (supports numeric list indices)."""
    cur = obj
    for part in [p for p in (dotted_path or "").strip().split(".") if p]:
        if isinstance(cur, list) and part.isdigit():
            idx = int(part)
            cur = cur[idx] if 0 <= idx < len(cur) else None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
        if cur is None:
            return None
    return cur


def _render_template(tpl: str, vars_map: dict[str, str], json_escape: bool = False) -> str:
    out = str(tpl or "")
    for k, v in vars_map.items():
        val_s = json.dumps(str(v))[1:-1] if json_escape else str(v)
        out = out.replace("{{" + k + "}}", val_s)
    return out


def _is_private_ipv4(ip: str) -> bool:
    s = (ip or "").strip()
    if not s or ":" in s:
        return True
    parts = s.split(".")
    if len(parts) != 4 or not all(p.isdigit() for p in parts):
        return True
    a, b = int(parts[0]), int(parts[1])
    return a in (10, 127, 0) or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 169 and b == 254) or (a == 100 and 64 <= b <= 127)


def ensure_panel_ssh_keypair(data_dir: Path | None = None) -> tuple[str, str]:
    """Ensure a dedicated Ed25519 SSH keypair exists for zero-touch Cloud VPS deployment."""
    base = Path(data_dir) if data_dir else DATA_DIR
    base.mkdir(parents=True, exist_ok=True)
    priv_path = base / "cloud_ed25519"
    pub_path = base / "cloud_ed25519.pub"
    if priv_path.is_file() and pub_path.is_file():
        return priv_path.read_text(encoding="utf-8").strip(), pub_path.read_text(encoding="utf-8").strip()

    keygen = shutil.which("ssh-keygen")
    if not keygen:
        raise RuntimeError("`ssh-keygen` is not installed on this server.")
    for p in (priv_path, pub_path):
        try:
            p.unlink(missing_ok=True)
        except OSError:
            pass
    res = subprocess.run(
        [keygen, "-t", "ed25519", "-N", "", "-C", "bluefalcon-cloud-node", "-f", str(priv_path)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if res.returncode != 0 or not priv_path.is_file() or not pub_path.is_file():
        raise RuntimeError(f"Could not generate SSH keypair: {(res.stderr or res.stdout).strip()}")
    try:
        os.chmod(priv_path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    return priv_path.read_text(encoding="utf-8").strip(), pub_path.read_text(encoding="utf-8").strip()


_SSH_PUBKEY_PREFIXES = (
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
)


def parse_ssh_public_keys(raw: str) -> tuple[list[str], list[str]]:
    """Parse and validate OpenSSH public keys (one per line). Returns (valid_keys, invalid_lines)."""
    valid: list[str] = []
    invalid: list[str] = []
    seen_cores: set[str] = set()
    for line in str(raw or "").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 2 or parts[0] not in _SSH_PUBKEY_PREFIXES or not re.fullmatch(r"[A-Za-z0-9+/=]{20,}", parts[1]):
            invalid.append(s[:80])
            continue
        core = f"{parts[0]} {parts[1]}"
        if core not in seen_cores:
            seen_cores.add(core)
            valid.append(s)
    return valid, invalid


def derive_public_key_from_private(private_key_pem: str, passphrase: str = "") -> str:
    """Derive an OpenSSH public key line from a stored SSH private key using `ssh-keygen -y`."""
    raw = str(private_key_pem or "").replace("\r\n", "\n").strip()
    if not raw:
        return ""
    valid_direct, _ = parse_ssh_public_keys(raw)
    if valid_direct:
        return valid_direct[0]
    keygen = shutil.which("ssh-keygen")
    if not keygen:
        return ""
    tmp_path: Path | None = None
    try:
        tf = tempfile.NamedTemporaryFile("w", prefix="bf_pub_derive_", delete=False, encoding="utf-8", newline="\n")
        tf.write(raw + "\n")
        tf.close()
        tmp_path = Path(tf.name)
        try:
            os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        res = subprocess.run(
            [keygen, "-y", "-P", str(passphrase or ""), "-f", str(tmp_path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if res.returncode == 0 and res.stdout:
            keys, _ = parse_ssh_public_keys(res.stdout)
            if keys:
                return keys[0]
        return ""
    except Exception:
        return ""
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def resolve_cloud_admin_public_keys(db_path: Path = DEFAULT_DB_PATH) -> tuple[list[str], int | None]:
    """Return deduplicated admin SSH public keys to auto-inject on newly created Cloud VPSes."""
    st = get_settings(db_path)
    keys: list[str] = []
    seen_cores: set[str] = set()
    linked_ident_id: int | None = None

    raw_ident_id = st.get("cloud_admin_identity_id")
    if raw_ident_id is not None and str(raw_ident_id).isdigit() and int(raw_ident_id) > 0:
        ident = get_ssh_identity_secret(int(raw_ident_id), db_path=db_path)
        if ident and str(ident.get("auth_type") or "") == "key":
            linked_ident_id = int(ident["id"])
            derived = derive_public_key_from_private(str(ident.get("secret") or ""), str(ident.get("passphrase") or ""))
            if derived:
                parts = derived.split()
                core = f"{parts[0]} {parts[1]}"
                seen_cores.add(core)
                keys.append(derived)

    extra_valid, _ = parse_ssh_public_keys(str(st.get("cloud_admin_ssh_keys") or ""))
    for k in extra_valid:
        parts = k.split()
        core = f"{parts[0]} {parts[1]}"
        if core not in seen_cores:
            seen_cores.add(core)
            keys.append(k)

    return keys, linked_ident_id


def inject_authorized_ssh_keys(
    host: str,
    ssh_port: int,
    username: str,
    auth_type: str,
    secret: str,
    public_keys: list[str],
    passphrase: str = "",
) -> tuple[bool, str]:
    """Safely append admin SSH public keys to remote ~/.ssh/authorized_keys without overwriting existing keys."""
    clean_keys: list[str] = []
    for k in public_keys or []:
        valid, _ = parse_ssh_public_keys(k)
        clean_keys.extend(valid)
    if not clean_keys:
        return True, "No admin SSH keys configured."
    remote_cmd = (
        "sh -c 'umask 077 && mkdir -p \"$HOME/.ssh\" && chmod 700 \"$HOME/.ssh\" && "
        "touch \"$HOME/.ssh/authorized_keys\" && chmod 600 \"$HOME/.ssh/authorized_keys\" && "
        "while IFS= read -r k; do [ -n \"$k\" ] || continue; "
        "grep -Fqx -- \"$k\" \"$HOME/.ssh/authorized_keys\" || printf \"%s\\n\" \"$k\" >> \"$HOME/.ssh/authorized_keys\"; "
        "done'"
    )
    stdin_payload = "\n".join(clean_keys) + "\n"
    code, _out, err = run_ssh_command(
        host,
        ssh_port,
        username,
        auth_type,
        secret,
        passphrase,
        remote_cmd,
        timeout=20,
        stdin_data=stdin_payload,
    )
    if code != 0:
        return False, (err or f"SSH key injection failed (exit {code})").strip()[:160]
    return True, f"Injected {len(clean_keys)} admin SSH key(s)."


# ---------------------------------------------------------------------------
# check-host.net Real Iranian Clean-IP Verification
# ---------------------------------------------------------------------------


def check_host_iran_tcp(
    host: str,
    port: int = 443,
    nodes: tuple[str, ...] | list[str] | None = None,
    timeout: float = 12.0,
) -> dict[str, Any]:
    """Test TCP reachability to host:port from real Iranian check-host.net vantage points."""
    target_host = (host or "").strip()
    target_port = max(1, min(65535, int(port or 443)))
    if not target_host:
        return {"ok": False, "passed": 0, "total": 0, "avg_ms": None, "nodes": {}, "error": "Host is empty"}

    node_list = list(nodes) if nodes else list(DEFAULT_IRAN_CHECK_NODES)
    qs = f"host={quote(f'{target_host}:{target_port}', safe='')}" + "".join(
        f"&node={quote(n, safe='')}" for n in node_list
    )
    code, init_data, err = _http_json("GET", f"https://check-host.net/check-tcp?{qs}", timeout=8.0)
    if code != 200 or not isinstance(init_data, dict) or not init_data.get("request_id"):
        return {
            "ok": False,
            "passed": 0,
            "total": 0,
            "avg_ms": None,
            "nodes": {},
            "error": err or "check-host.net did not return a request_id",
        }

    req_id = str(init_data["request_id"])
    assigned = list((init_data.get("nodes") or {}).keys()) or node_list
    deadline = time.time() + max(4.0, float(timeout))
    latest: dict[str, Any] = {}

    while time.time() < deadline:
        time.sleep(1.4)
        rc, res_data, _ = _http_json("GET", f"https://check-host.net/check-result/{quote(req_id, safe='')}", timeout=6.0)
        if rc == 200 and isinstance(res_data, dict):
            latest = res_data
            if assigned and all(latest.get(n) is not None for n in assigned):
                break

    per_node: dict[str, dict[str, Any]] = {}
    passed = 0
    total = 0
    latencies: list[float] = []

    for node_name, val in latest.items():
        if val is None:
            continue
        short = node_name.split(".")[0]
        total += 1
        entry = val[0] if isinstance(val, list) and val else val
        if isinstance(entry, dict) and entry.get("time") is not None and not entry.get("error"):
            ms = round(float(entry["time"]) * 1000.0, 1)
            passed += 1
            latencies.append(ms)
            per_node[short] = {"ok": True, "ms": ms}
        else:
            err_txt = str(entry.get("error") if isinstance(entry, dict) else "unreachable")
            per_node[short] = {"ok": False, "error": err_txt}

    avg_ms = round(sum(latencies) / len(latencies), 1) if latencies else None
    detail = (
        f"{passed}/{total} Iran nodes OK" + (f" · {int(round(avg_ms))}ms" if avg_ms is not None else "")
        if total > 0
        else "check-host.net returned no results"
    )
    return {
        "ok": total > 0,
        "passed": passed,
        "total": total,
        "avg_ms": avg_ms,
        "nodes": per_node,
        "detail": detail,
        "request_id": req_id,
    }


# ---------------------------------------------------------------------------
# Pluggable Cloud Provider Drivers
# ---------------------------------------------------------------------------


class CloudDriver:
    """Base interface for hourly VPS Cloud API drivers."""

    def __init__(self, provider: dict[str, Any]):
        self.provider = provider
        self.token = str(provider.get("api_token") or "").strip()
        self.custom_cfg = provider.get("custom_config") or {}
        if isinstance(self.custom_cfg, str):
            try:
                self.custom_cfg = json.loads(self.custom_cfg)
            except Exception:
                self.custom_cfg = {}

    def validate(self) -> tuple[bool, str]:
        raise NotImplementedError

    def create_server(self, name: str, region: str, plan: str, image: str, ssh_pub_key: str) -> tuple[bool, dict[str, Any], str]:
        """Return (ok, {'server_id': ..., 'ip': ... (optional), 'root_password': ... (optional)}, error)."""
        raise NotImplementedError

    def get_server_ip(self, server_id: str, region: str = "") -> str:
        raise NotImplementedError

    def delete_server(self, server_id: str, region: str = "") -> tuple[bool, str]:
        raise NotImplementedError


class HetznerDriver(CloudDriver):
    BASE = "https://api.hetzner.cloud/v1"

    def _hdrs(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    def validate(self) -> tuple[bool, str]:
        code, _, err = _http_json("GET", f"{self.BASE}/locations", self._hdrs(), timeout=10.0)
        return (code == 200, "Hetzner API token valid." if code == 200 else (err or f"HTTP {code}"))

    def _ensure_ssh_key(self, ssh_pub_key: str) -> int | None:
        code, data, _ = _http_json("GET", f"{self.BASE}/ssh_keys?per_page=50", self._hdrs())
        pub_core = " ".join(ssh_pub_key.strip().split()[:2])
        if code == 200 and isinstance(data, dict):
            for k in data.get("ssh_keys") or []:
                if " ".join(str(k.get("public_key") or "").strip().split()[:2]) == pub_core:
                    return int(k["id"])
        code2, data2, _ = _http_json(
            "POST",
            f"{self.BASE}/ssh_keys",
            self._hdrs(),
            {"name": f"bf-{secrets.token_hex(4)}", "public_key": ssh_pub_key},
        )
        if code2 in (200, 201) and isinstance(data2, dict) and data2.get("ssh_key"):
            return int(data2["ssh_key"]["id"])
        return None

    def create_server(self, name: str, region: str, plan: str, image: str, ssh_pub_key: str) -> tuple[bool, dict[str, Any], str]:
        key_id = self._ensure_ssh_key(ssh_pub_key)
        body: dict[str, Any] = {
            "name": re.sub(r"[^a-z0-9-]", "-", name.lower()).strip("-")[:48] or f"bf-{secrets.token_hex(3)}",
            "server_type": plan or "cx22",
            "location": region or "fsn1",
            "image": image or "debian-12",
            "start_after_create": True,
        }
        if key_id is not None:
            body["ssh_keys"] = [key_id]
        code, data, err = _http_json("POST", f"{self.BASE}/servers", self._hdrs(), body, timeout=25.0)
        if code not in (200, 201) or not isinstance(data, dict) or not data.get("server"):
            return False, {}, err or f"Hetzner create failed (HTTP {code})"
        srv = data["server"]
        ip = str(_json_extract(srv, "public_net.ipv4.ip") or "")
        return True, {"server_id": str(srv["id"]), "ip": ip, "root_password": str(data.get("root_password") or "")}, ""

    def get_server_ip(self, server_id: str, region: str = "") -> str:
        code, data, _ = _http_json("GET", f"{self.BASE}/servers/{quote(str(server_id), safe='')}", self._hdrs())
        if code == 200 and isinstance(data, dict):
            return str(_json_extract(data, "server.public_net.ipv4.ip") or "")
        return ""

    def delete_server(self, server_id: str, region: str = "") -> tuple[bool, str]:
        code, _, err = _http_json("DELETE", f"{self.BASE}/servers/{quote(str(server_id), safe='')}", self._hdrs())
        return (code in (200, 202, 204, 404), err or "Deleted")


class DigitalOceanDriver(CloudDriver):
    BASE = "https://api.digitalocean.com/v2"

    def _hdrs(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    def validate(self) -> tuple[bool, str]:
        code, _, err = _http_json("GET", f"{self.BASE}/account", self._hdrs(), timeout=10.0)
        return (code == 200, "DigitalOcean API token valid." if code == 200 else (err or f"HTTP {code}"))

    def _ensure_ssh_key(self, ssh_pub_key: str) -> int | None:
        code, data, _ = _http_json("GET", f"{self.BASE}/account/keys?per_page=100", self._hdrs())
        pub_core = " ".join(ssh_pub_key.strip().split()[:2])
        if code == 200 and isinstance(data, dict):
            for k in data.get("ssh_keys") or []:
                if " ".join(str(k.get("public_key") or "").strip().split()[:2]) == pub_core:
                    return int(k["id"])
        code2, data2, _ = _http_json(
            "POST",
            f"{self.BASE}/account/keys",
            self._hdrs(),
            {"name": f"bf-{secrets.token_hex(4)}", "public_key": ssh_pub_key},
        )
        if code2 in (200, 201) and isinstance(data2, dict) and data2.get("ssh_key"):
            return int(data2["ssh_key"]["id"])
        return None

    def create_server(self, name: str, region: str, plan: str, image: str, ssh_pub_key: str) -> tuple[bool, dict[str, Any], str]:
        key_id = self._ensure_ssh_key(ssh_pub_key)
        body: dict[str, Any] = {
            "name": re.sub(r"[^a-z0-9-]", "-", name.lower()).strip("-")[:48] or f"bf-{secrets.token_hex(3)}",
            "region": region or "fra1",
            "size": plan or "s-1vcpu-1gb",
            "image": image or "debian-12-x64",
            "ipv6": True,
        }
        if key_id is not None:
            body["ssh_keys"] = [key_id]
        code, data, err = _http_json("POST", f"{self.BASE}/droplets", self._hdrs(), body, timeout=25.0)
        if code not in (200, 201, 202) or not isinstance(data, dict) or not data.get("droplet"):
            return False, {}, err or f"DigitalOcean create failed (HTTP {code})"
        return True, {"server_id": str(data["droplet"]["id"]), "ip": ""}, ""

    def get_server_ip(self, server_id: str, region: str = "") -> str:
        code, data, _ = _http_json("GET", f"{self.BASE}/droplets/{quote(str(server_id), safe='')}", self._hdrs())
        if code == 200 and isinstance(data, dict):
            for net in _json_extract(data, "droplet.networks.v4") or []:
                if isinstance(net, dict) and net.get("type") == "public" and net.get("ip_address"):
                    return str(net["ip_address"])
        return ""

    def delete_server(self, server_id: str, region: str = "") -> tuple[bool, str]:
        code, _, err = _http_json("DELETE", f"{self.BASE}/droplets/{quote(str(server_id), safe='')}", self._hdrs())
        return (code in (200, 202, 204, 404), err or "Deleted")


class VultrDriver(CloudDriver):
    BASE = "https://api.vultr.com/v2"

    def _hdrs(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    def validate(self) -> tuple[bool, str]:
        code, _, err = _http_json("GET", f"{self.BASE}/account", self._hdrs(), timeout=10.0)
        return (code == 200, "Vultr API key valid." if code == 200 else (err or f"HTTP {code}"))

    def _ensure_ssh_key(self, ssh_pub_key: str) -> str | None:
        code, data, _ = _http_json("GET", f"{self.BASE}/ssh-keys", self._hdrs())
        pub_core = " ".join(ssh_pub_key.strip().split()[:2])
        if code == 200 and isinstance(data, dict):
            for k in data.get("ssh_keys") or []:
                if " ".join(str(k.get("ssh_key") or "").strip().split()[:2]) == pub_core:
                    return str(k["id"])
        code2, data2, _ = _http_json(
            "POST",
            f"{self.BASE}/ssh-keys",
            self._hdrs(),
            {"name": f"bf-{secrets.token_hex(4)}", "ssh_key": ssh_pub_key},
        )
        if code2 in (200, 201) and isinstance(data2, dict) and data2.get("ssh_key"):
            return str(data2["ssh_key"]["id"])
        return None

    def create_server(self, name: str, region: str, plan: str, image: str, ssh_pub_key: str) -> tuple[bool, dict[str, Any], str]:
        key_id = self._ensure_ssh_key(ssh_pub_key)
        os_id = int(image) if str(image or "").isdigit() else 2136
        body: dict[str, Any] = {
            "region": region or "fra",
            "plan": plan or "vc2-1c-1gb",
            "os_id": os_id,
            "label": name[:48],
            "enable_ipv6": True,
        }
        if key_id:
            body["sshkey_id"] = [key_id]
        code, data, err = _http_json("POST", f"{self.BASE}/instances", self._hdrs(), body, timeout=25.0)
        if code not in (200, 201, 202) or not isinstance(data, dict) or not data.get("instance"):
            return False, {}, err or f"Vultr create failed (HTTP {code})"
        inst = data["instance"]
        ip = str(inst.get("main_ip") or "")
        if ip in ("0.0.0.0", ""):
            ip = ""
        return True, {"server_id": str(inst["id"]), "ip": ip}, ""

    def get_server_ip(self, server_id: str, region: str = "") -> str:
        code, data, _ = _http_json("GET", f"{self.BASE}/instances/{quote(str(server_id), safe='')}", self._hdrs())
        if code == 200 and isinstance(data, dict):
            ip = str(_json_extract(data, "instance.main_ip") or "")
            return "" if ip in ("0.0.0.0", "") else ip
        return ""

    def delete_server(self, server_id: str, region: str = "") -> tuple[bool, str]:
        code, _, err = _http_json("DELETE", f"{self.BASE}/instances/{quote(str(server_id), safe='')}", self._hdrs())
        return (code in (200, 202, 204, 404), err or "Deleted")


class LinodeDriver(CloudDriver):
    BASE = "https://api.linode.com/v4"

    def _hdrs(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    def validate(self) -> tuple[bool, str]:
        code, _, err = _http_json("GET", f"{self.BASE}/profile", self._hdrs(), timeout=10.0)
        return (code == 200, "Linode API token valid." if code == 200 else (err or f"HTTP {code}"))

    def create_server(self, name: str, region: str, plan: str, image: str, ssh_pub_key: str) -> tuple[bool, dict[str, Any], str]:
        root_pw = f"Bf!{secrets.token_urlsafe(18)}9a"
        body: dict[str, Any] = {
            "label": re.sub(r"[^a-zA-Z0-9_-]", "-", name)[:32] or f"bf-{secrets.token_hex(3)}",
            "region": region or "eu-central",
            "type": plan or "g6-nanode-1",
            "image": image or "linode/debian12",
            "root_pass": root_pw,
            "authorized_keys": [ssh_pub_key.strip()],
            "booted": True,
        }
        code, data, err = _http_json("POST", f"{self.BASE}/linode/instances", self._hdrs(), body, timeout=25.0)
        if code not in (200, 201) or not isinstance(data, dict) or not data.get("id"):
            return False, {}, err or f"Linode create failed (HTTP {code})"
        ips = data.get("ipv4") or []
        ip = str(ips[0]) if ips else ""
        return True, {"server_id": str(data["id"]), "ip": ip, "root_password": root_pw}, ""

    def get_server_ip(self, server_id: str, region: str = "") -> str:
        code, data, _ = _http_json("GET", f"{self.BASE}/linode/instances/{quote(str(server_id), safe='')}", self._hdrs())
        if code == 200 and isinstance(data, dict) and data.get("ipv4"):
            return str(data["ipv4"][0])
        return ""

    def delete_server(self, server_id: str, region: str = "") -> tuple[bool, str]:
        code, _, err = _http_json("DELETE", f"{self.BASE}/linode/instances/{quote(str(server_id), safe='')}", self._hdrs())
        return (code in (200, 202, 204, 404), err or "Deleted")


class ScalewayDriver(CloudDriver):
    BASE = "https://api.scaleway.com/instance/v1/zones"

    def _hdrs(self) -> dict[str, str]:
        return {"X-Auth-Token": self.token}

    def validate(self) -> tuple[bool, str]:
        zone = str(self.provider.get("default_region") or "fr-par-1")
        code, _, err = _http_json("GET", f"{self.BASE}/{quote(zone, safe='')}/servers?per_page=1", self._hdrs(), timeout=10.0)
        return (code == 200, "Scaleway API token valid." if code == 200 else (err or f"HTTP {code}"))

    def create_server(self, name: str, region: str, plan: str, image: str, ssh_pub_key: str) -> tuple[bool, dict[str, Any], str]:
        zone = region or "fr-par-1"
        body: dict[str, Any] = {
            "name": re.sub(r"[^a-z0-9-]", "-", name.lower()).strip("-")[:48] or f"bf-{secrets.token_hex(3)}",
            "commercial_type": plan or "DEV1-S",
            "image": image or "debian_bookworm",
            "dynamic_ip_required": True,
            "enable_ipv6": True,
        }
        code, data, err = _http_json("POST", f"{self.BASE}/{quote(zone, safe='')}/servers", self._hdrs(), body, timeout=25.0)
        if code not in (200, 201) or not isinstance(data, dict) or not data.get("server"):
            return False, {}, err or f"Scaleway create failed (HTTP {code})"
        sid = str(data["server"]["id"])
        # Power on server
        _http_json("POST", f"{self.BASE}/{quote(zone, safe='')}/servers/{quote(sid, safe='')}/action", self._hdrs(), {"action": "poweron"})
        ip = str(_json_extract(data, "server.public_ip.address") or "")
        return True, {"server_id": sid, "ip": ip}, ""

    def get_server_ip(self, server_id: str, region: str = "") -> str:
        zone = region or str(self.provider.get("default_region") or "fr-par-1")
        code, data, _ = _http_json("GET", f"{self.BASE}/{quote(zone, safe='')}/servers/{quote(str(server_id), safe='')}", self._hdrs())
        if code == 200 and isinstance(data, dict):
            return str(_json_extract(data, "server.public_ip.address") or "")
        return ""

    def delete_server(self, server_id: str, region: str = "") -> tuple[bool, str]:
        zone = region or str(self.provider.get("default_region") or "fr-par-1")
        _http_json("POST", f"{self.BASE}/{quote(zone, safe='')}/servers/{quote(str(server_id), safe='')}/action", self._hdrs(), {"action": "terminate"})
        code, _, err = _http_json("DELETE", f"{self.BASE}/{quote(zone, safe='')}/servers/{quote(str(server_id), safe='')}", self._hdrs())
        return (code in (200, 202, 204, 404), err or "Deleted")


class UpCloudDriver(CloudDriver):
    BASE = "https://api.upcloud.com/1.3"

    def _hdrs(self) -> dict[str, str]:
        if ":" in self.token and not self.token.startswith("ucat_"):
            b64 = base64.b64encode(self.token.encode("utf-8")).decode("ascii")
            return {"Authorization": f"Basic {b64}"}
        return {"Authorization": f"Bearer {self.token}"}

    def validate(self) -> tuple[bool, str]:
        code, _, err = _http_json("GET", f"{self.BASE}/account", self._hdrs(), timeout=10.0)
        return (code == 200, "UpCloud API credentials valid." if code == 200 else (err or f"HTTP {code}"))

    def create_server(self, name: str, region: str, plan: str, image: str, ssh_pub_key: str) -> tuple[bool, dict[str, Any], str]:
        host_lbl = re.sub(r"[^a-z0-9-]", "-", name.lower()).strip("-")[:32] or f"bf-{secrets.token_hex(3)}"
        body = {
            "server": {
                "zone": region or "de-fra1",
                "title": name[:48],
                "hostname": f"{host_lbl}.local",
                "plan": plan or "1xCPU-1GB",
                "storage_devices": {
                    "storage_device": [
                        {"action": "clone", "storage": image or "Debian GNU/Linux 12 (Bookworm)", "title": f"{host_lbl}-disk", "size": 25, "tier": "maxiops"}
                    ]
                },
                "login_user": {"username": "root", "ssh_keys": {"ssh_key": [ssh_pub_key.strip()]}},
            }
        }
        code, data, err = _http_json("POST", f"{self.BASE}/server", self._hdrs(), body, timeout=25.0)
        if code not in (200, 201, 202) or not isinstance(data, dict) or not data.get("server"):
            return False, {}, err or f"UpCloud create failed (HTTP {code})"
        srv = data["server"]
        ip = ""
        for item in _json_extract(srv, "ip_addresses.ip_address") or []:
            if isinstance(item, dict) and item.get("access") == "public" and item.get("family") == "IPv4":
                ip = str(item.get("address") or "")
                break
        return True, {"server_id": str(srv["uuid"]), "ip": ip}, ""

    def get_server_ip(self, server_id: str, region: str = "") -> str:
        code, data, _ = _http_json("GET", f"{self.BASE}/server/{quote(str(server_id), safe='')}", self._hdrs())
        if code == 200 and isinstance(data, dict):
            for item in _json_extract(data, "server.ip_addresses.ip_address") or []:
                if isinstance(item, dict) and item.get("access") == "public" and item.get("family") == "IPv4":
                    return str(item.get("address") or "")
        return ""

    def delete_server(self, server_id: str, region: str = "") -> tuple[bool, str]:
        _http_json("POST", f"{self.BASE}/server/{quote(str(server_id), safe='')}/stop", self._hdrs(), {"stop_server": {"stop_type": "hard"}})
        time.sleep(2.0)
        code, _, err = _http_json("DELETE", f"{self.BASE}/server/{quote(str(server_id), safe='')}?storages=1", self._hdrs())
        return (code in (200, 202, 204, 404), err or "Deleted")


class HostVDSDriver(CloudDriver):
    """Native HostVDS / OpenStack Identity v3 + Nova v2.1 + Glance v2 + Neutron v2.0 driver."""

    DEFAULT_AUTH_URL = "https://os-api.hostvds.com/identity/v3"

    def _auth_url(self) -> str:
        raw = str(self.custom_cfg.get("auth_url") or self.DEFAULT_AUTH_URL).strip().rstrip("/")
        if raw and not raw.endswith("/v3"):
            raw = raw + "/v3"
        return raw or self.DEFAULT_AUTH_URL

    def _os_req(
        self,
        method: str,
        url: str,
        token: str = "",
        body: Any = None,
        timeout: float = 22.0,
        retries: int = 2,
    ) -> tuple[int, Any, dict[str, str], str]:
        hdrs: dict[str, str] = {}
        if token:
            hdrs["X-Auth-Token"] = token
        last: tuple[int, Any, dict[str, str], str] = (0, None, {}, "Request failed")
        for attempt in range(retries + 1):
            last = _http_json_full(method, url, headers=hdrs, body=body, timeout=timeout)
            if last[0] not in (502, 503, 504) or attempt >= retries:
                return last
            time.sleep(1.5 * (attempt + 1))
        return last

    def _authenticate(self, region: str = "") -> tuple[bool, dict[str, Any], str]:
        auth_url = self._auth_url()
        auth_type = str(self.custom_cfg.get("auth_type") or "password").strip().lower()
        username = str(self.custom_cfg.get("username") or "").strip()
        project_id = str(self.custom_cfg.get("project_id") or "").strip()
        project_name = str(self.custom_cfg.get("project_name") or "").strip()
        domain = str(self.custom_cfg.get("domain") or "default").strip() or "default"

        if not self.token:
            return False, {}, "HostVDS OpenStack password / secret is required."

        if auth_type == "app_credential":
            if not username:
                return False, {}, "Application Credential ID is required."
            payload: dict[str, Any] = {
                "auth": {
                    "identity": {
                        "methods": ["application_credential"],
                        "application_credential": {"id": username, "secret": self.token},
                    }
                }
            }
            code, data, hdrs, err = self._os_req("POST", f"{auth_url}/auth/tokens", body=payload, timeout=15.0)
        else:
            if not username:
                return False, {}, "HostVDS OpenStack username (OS_USERNAME, e.g. hostvds-...) is required."
            identity = {
                "methods": ["password"],
                "password": {
                    "user": {
                        "name": username,
                        "domain": {"name": domain},
                        "password": self.token,
                    }
                },
            }
            auth_obj: dict[str, Any] = {"identity": identity}
            if project_id:
                auth_obj["scope"] = {"project": {"id": project_id}}
            elif project_name:
                auth_obj["scope"] = {"project": {"name": project_name, "domain": {"name": domain}}}

            code, data, hdrs, err = self._os_req("POST", f"{auth_url}/auth/tokens", body={"auth": auth_obj}, timeout=15.0)
            if code not in (200, 201):
                return False, {}, err or f"Keystone authentication failed (HTTP {code})"

            # If user left project_id/project_name blank, auto-discover their first enabled project and re-scope
            if not project_id and not project_name:
                unscoped_tok = str(hdrs.get("x-subject-token") or "").strip()
                if not unscoped_tok:
                    return False, {}, "Keystone did not return X-Subject-Token."
                pc, pdata, _ph, perr = self._os_req("GET", f"{auth_url}/auth/projects", token=unscoped_tok, timeout=12.0)
                projects = (pdata.get("projects") if isinstance(pdata, dict) else None) or []
                enabled_p = [p for p in projects if isinstance(p, dict) and p.get("enabled", True) and p.get("id")]
                if pc != 200 or not enabled_p:
                    return False, {}, perr or "Could not auto-discover OpenStack Project ID. Please enter OS_PROJECT_ID."
                project_id = str(enabled_p[0]["id"])
                auth_obj["scope"] = {"project": {"id": project_id}}
                code, data, hdrs, err = self._os_req("POST", f"{auth_url}/auth/tokens", body={"auth": auth_obj}, timeout=15.0)

        if code not in (200, 201):
            return False, {}, err or f"Keystone authentication failed (HTTP {code})"
        token = str(hdrs.get("x-subject-token") or "").strip()
        if not token:
            return False, {}, "Keystone did not return an X-Subject-Token header."

        catalog = (data.get("token") or {}).get("catalog") if isinstance(data, dict) else []
        target_reg = (region or str(self.provider.get("default_region") or "eu-west2")).strip()
        endpoints: dict[str, str] = {}
        regions_found: list[str] = []

        for svc in catalog or []:
            if not isinstance(svc, dict):
                continue
            stype = str(svc.get("type") or "").lower()
            for ep in svc.get("endpoints") or []:
                if not isinstance(ep, dict):
                    continue
                if str(ep.get("interface") or "public").lower() != "public":
                    continue
                ep_reg = str(ep.get("region_id") or ep.get("region") or "").strip()
                if stype == "compute" and ep_reg and ep_reg not in regions_found:
                    regions_found.append(ep_reg)
                if ep_reg.lower() == target_reg.lower() and stype in ("compute", "image", "network"):
                    endpoints[stype] = str(ep.get("url") or "").rstrip("/")

        # Sensible HostVDS per-region fallback if catalog omits one service or uses single-region endpoints
        if "os-api.hostvds.com" in auth_url and target_reg:
            base = f"https://os-api.hostvds.com/{quote(target_reg, safe='')}"
            endpoints.setdefault("compute", f"{base}/compute/v2.1")
            endpoints.setdefault("image", f"{base}/image/v2")
            endpoints.setdefault("network", f"{base}/network/v2.0")
        else:
            for svc in catalog or []:
                if not isinstance(svc, dict):
                    continue
                stype = str(svc.get("type") or "").lower()
                if stype in ("compute", "image", "network") and stype not in endpoints:
                    for ep in svc.get("endpoints") or []:
                        if isinstance(ep, dict) and str(ep.get("interface") or "public").lower() == "public" and ep.get("url"):
                            endpoints[stype] = str(ep["url"]).rstrip("/")
                            break

        if not endpoints.get("compute"):
            return False, {}, f"No Compute (Nova) endpoint found for region '{target_reg}'."
        return True, {"token": token, "endpoints": endpoints, "regions": regions_found, "region": target_reg}, ""

    def validate(self) -> tuple[bool, str]:
        ok, ctx, err = self._authenticate()
        if not ok:
            return False, err
        compute_url = ctx["endpoints"]["compute"]
        code, data, _hdrs, ferr = self._os_req("GET", f"{compute_url}/flavors", token=ctx["token"], timeout=12.0)
        if code != 200:
            return False, ferr or f"Compute API check failed (HTTP {code})"
        rcnt = len(ctx.get("regions") or [])
        fcnt = len((data.get("flavors") if isinstance(data, dict) else None) or [])
        reg_lbl = f"{rcnt} region(s), " if rcnt else ""
        return True, f"HostVDS / OpenStack connected ({reg_lbl}{fcnt} plans in {ctx['region']})."

    def _ensure_ssh_key(self, compute_url: str, token: str, ssh_pub_key: str) -> str:
        pub_core = " ".join(ssh_pub_key.strip().split()[:2])
        code, data, _h, _e = self._os_req("GET", f"{compute_url}/os-keypairs", token=token, timeout=12.0)
        if code == 200 and isinstance(data, dict):
            for wrap in data.get("keypairs") or []:
                kp = wrap.get("keypair") if isinstance(wrap, dict) and isinstance(wrap.get("keypair"), dict) else wrap
                if isinstance(kp, dict) and " ".join(str(kp.get("public_key") or "").strip().split()[:2]) == pub_core:
                    return str(kp.get("name") or "")
        kp_name = f"bf-xray-{secrets.token_hex(4)}"
        code2, data2, _h2, _e2 = self._os_req(
            "POST",
            f"{compute_url}/os-keypairs",
            token=token,
            body={"keypair": {"name": kp_name, "public_key": ssh_pub_key.strip()}},
            timeout=15.0,
        )
        if code2 in (200, 201) and isinstance(data2, dict):
            kp2 = data2.get("keypair") or {}
            return str(kp2.get("name") or kp_name)
        return ""

    def _resolve_flavor(self, compute_url: str, token: str, plan: str) -> tuple[str, str]:
        want = (plan or "HostVDS-2").strip()
        code, data, _h, err = self._os_req("GET", f"{compute_url}/flavors/detail", token=token, timeout=15.0)
        if code != 200 or not isinstance(data, dict):
            return "", err or f"Could not list OpenStack flavors (HTTP {code})"
        flavors = [f for f in (data.get("flavors") or []) if isinstance(f, dict) and f.get("id")]
        wl = want.lower()
        for f in flavors:
            if str(f["id"]).lower() == wl or str(f.get("name") or "").strip().lower() == wl:
                return str(f["id"]), ""
        for f in flavors:
            if wl in str(f.get("name") or "").strip().lower():
                return str(f["id"]), ""
        sample = ", ".join(str(f.get("name") or f["id"]) for f in flavors[:8])
        return "", f"Plan/flavor '{want}' not found in this region. Available: {sample}"

    def _resolve_image(self, image_url: str, token: str, image: str) -> tuple[str, str]:
        want = (image or "Debian-12-amd64").strip()
        base = image_url.rstrip("/")
        url = f"{base}/images?limit=200" if base.endswith("/v2") else f"{base}/v2/images?limit=200"
        code, data, _h, err = self._os_req("GET", url, token=token, timeout=15.0)
        if code != 200 or not isinstance(data, dict):
            return "", err or f"Could not list OpenStack images (HTTP {code})"
        imgs = [i for i in (data.get("images") or []) if isinstance(i, dict) and i.get("id") and str(i.get("status") or "active").lower() == "active"]
        wl = want.lower()
        # 1) Exact UUID or exact image name
        for i in imgs:
            if str(i["id"]).lower() == wl or str(i.get("name") or "").strip().lower() == wl:
                return str(i["id"]), ""
        # 2) Match distro + version (e.g. "debian-12", "Debian-12-amd64", "ubuntu-24.04")
        m = re.search(r"(debian|ubuntu|alma|rocky|centos|fedora)[^0-9]*([0-9]+(?:\.[0-9]+)?)", wl)
        if m:
            distro, ver = m.group(1), m.group(2)
            for i in imgs:
                if str(i.get("os_distro") or "").strip().lower() == distro and str(i.get("os_version") or "").strip() == ver:
                    return str(i["id"]), ""
            for i in imgs:
                nm = str(i.get("name") or "").lower()
                if distro in nm and ver in nm:
                    return str(i["id"]), ""
        # 3) Substring match on name
        for i in imgs:
            if wl in str(i.get("name") or "").lower():
                return str(i["id"]), ""
        sample = ", ".join(str(i.get("name") or i["id"]) for i in imgs[:8])
        return "", f"OS image '{want}' not found in this region. Available: {sample}"

    def _resolve_networks(self, network_url: str, token: str) -> tuple[list[str], str]:
        base = network_url.rstrip("/")
        url = f"{base}/networks" if base.endswith("/v2.0") else f"{base}/v2.0/networks"
        code, data, _h, err = self._os_req("GET", url, token=token, timeout=15.0)
        if code != 200 or not isinstance(data, dict):
            return [], err or f"Could not list OpenStack networks (HTTP {code})"
        nets = [n for n in (data.get("networks") or []) if isinstance(n, dict) and n.get("id")]
        pref = str(self.custom_cfg.get("network_name") or "").strip().lower()
        if pref:
            for n in nets:
                if str(n["id"]).lower() == pref or str(n.get("name") or "").strip().lower() == pref:
                    return [str(n["id"])], ""
        ranked: list[tuple[int, str]] = []
        for n in nets:
            nm = str(n.get("name") or "").strip()
            nml = nm.lower()
            if "ipv6" in nml or "v6-only" in nml or "v6_only" in nml:
                continue
            is_ext = bool(n.get("router:external"))
            is_inet = nml.startswith("internet") or "public" in nml or "ext" in nml
            is_active = str(n.get("status") or "ACTIVE").upper() == "ACTIVE"
            if not is_ext and not is_inet:
                continue
            score = (10 if is_active else 0) + (5 if nml.startswith("internet") else 0) + (3 if is_ext else 0)
            ranked.append((score, str(n["id"])))
        ranked.sort(key=lambda x: x[0], reverse=True)
        if ranked:
            return [nid for _, nid in ranked], ""
        # Fallback to any active non-IPv6 network
        fallback = [str(n["id"]) for n in nets if "ipv6" not in str(n.get("name") or "").lower()]
        if fallback:
            return fallback, ""
        return [], "No IPv4 public network found in this region."

    def _resolve_security_group(self, network_url: str, token: str) -> str:
        want = str(self.custom_cfg.get("security_group") or "allow_all").strip() or "allow_all"
        base = network_url.rstrip("/")
        url = f"{base}/security-groups" if base.endswith("/v2.0") else f"{base}/v2.0/security-groups"
        code, data, _h, _e = self._os_req("GET", url, token=token, timeout=12.0)
        if code == 200 and isinstance(data, dict):
            sgs = [g for g in (data.get("security_groups") or []) if isinstance(g, dict)]
            for g in sgs:
                if str(g.get("name") or "").strip().lower() == want.lower():
                    return str(g["name"])
            # Create an open security group if the OpenStack cloud does not ship `allow_all`
            c2, d2, _h2, _e2 = self._os_req(
                "POST",
                url,
                token=token,
                body={"security_group": {"name": want, "description": "BlueFalcon Xray allow all"}},
                timeout=12.0,
            )
            if c2 in (200, 201) and isinstance(d2, dict) and isinstance(d2.get("security_group"), dict):
                sg_id = str(d2["security_group"].get("id") or "")
                rule_url = f"{base}/security-group-rules" if base.endswith("/v2.0") else f"{base}/v2.0/security-group-rules"
                for eth in ("IPv4", "IPv6"):
                    self._os_req(
                        "POST",
                        rule_url,
                        token=token,
                        body={"security_group_rule": {"direction": "ingress", "ethertype": eth, "security_group_id": sg_id}},
                        timeout=10.0,
                    )
                return want
        return "default"

    @staticmethod
    def _extract_server_ipv4(srv: dict[str, Any]) -> str:
        addrs = srv.get("addresses")
        if not isinstance(addrs, dict):
            return ""
        fallback = ""
        for _net_name, items in addrs.items():
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                ip = str(item.get("addr") or "").strip()
                ver = item.get("version")
                if ip and (ver == 4 or ("." in ip and ":" not in ip)):
                    if not _is_private_ipv4(ip):
                        return ip
                    if not fallback:
                        fallback = ip
        return fallback

    def create_server(self, name: str, region: str, plan: str, image: str, ssh_pub_key: str) -> tuple[bool, dict[str, Any], str]:
        ok, ctx, err = self._authenticate(region=region)
        if not ok:
            return False, {}, err
        tok = ctx["token"]
        eps = ctx["endpoints"]
        compute_url = eps["compute"]
        image_url = eps.get("image") or compute_url
        network_url = eps.get("network") or compute_url

        flavor_id, ferr = self._resolve_flavor(compute_url, tok, plan or str(self.provider.get("default_plan") or "HostVDS-2"))
        if not flavor_id:
            return False, {}, ferr
        image_id, ierr = self._resolve_image(image_url, tok, image or str(self.provider.get("default_image") or "Debian-12-amd64"))
        if not image_id:
            return False, {}, ierr
        net_ids, nerr = self._resolve_networks(network_url, tok)
        if not net_ids:
            return False, {}, nerr
        key_name = self._ensure_ssh_key(compute_url, tok, ssh_pub_key)
        sg_name = self._resolve_security_group(network_url, tok)

        clean_name = re.sub(r"[^a-zA-Z0-9-]", "-", name).strip("-")[:48] or f"bf-{secrets.token_hex(3)}"
        last_err = "HostVDS server creation failed."
        for net_id in net_ids[:4]:
            srv_body: dict[str, Any] = {
                "name": clean_name,
                "imageRef": image_id,
                "flavorRef": flavor_id,
                "networks": [{"uuid": net_id}],
            }
            if key_name:
                srv_body["key_name"] = key_name
            if sg_name:
                srv_body["security_groups"] = [{"name": sg_name}]
            code, data, _h, cerr = self._os_req("POST", f"{compute_url}/servers", token=tok, body={"server": srv_body}, timeout=30.0)
            if code in (200, 201, 202) and isinstance(data, dict) and isinstance(data.get("server"), dict):
                srv = data["server"]
                sid = str(srv.get("id") or "")
                ip = self._extract_server_ipv4(srv)
                pw = str(srv.get("adminPass") or "")
                return True, {"server_id": sid, "ip": ip, "root_password": pw}, ""
            last_err = cerr or f"HostVDS create failed (HTTP {code})"
            # Only fall through to next public network if the failure looks IP/network-pool related
            if not any(tok_w in last_err.lower() for tok_w in ("ip", "network", "subnet", "port", "exhausted", "no more")):
                break
        return False, {}, last_err

    def get_server_ip(self, server_id: str, region: str = "") -> str:
        ok, ctx, _err = self._authenticate(region=region)
        if not ok:
            return ""
        code, data, _h, _e = self._os_req(
            "GET",
            f"{ctx['endpoints']['compute']}/servers/{quote(str(server_id), safe='')}",
            token=ctx["token"],
            timeout=15.0,
        )
        if code == 200 and isinstance(data, dict) and isinstance(data.get("server"), dict):
            return self._extract_server_ipv4(data["server"])
        return ""

    def delete_server(self, server_id: str, region: str = "") -> tuple[bool, str]:
        ok, ctx, err = self._authenticate(region=region)
        if not ok:
            return False, err
        code, _data, _h, derr = self._os_req(
            "DELETE",
            f"{ctx['endpoints']['compute']}/servers/{quote(str(server_id), safe='')}",
            token=ctx["token"],
            timeout=20.0,
        )
        return (code in (200, 202, 204, 404), derr or "Deleted")


class CustomRestDriver(CloudDriver):
    """Flexible REST API driver so users can integrate ANY VPS provider with an HTTP API."""

    def _hdrs(self) -> dict[str, str]:
        hdrs: dict[str, str] = {}
        auth_h = str(self.custom_cfg.get("auth_header") or "Authorization").strip()
        auth_p = str(self.custom_cfg.get("auth_prefix") if self.custom_cfg.get("auth_prefix") is not None else "Bearer").strip()
        if self.token and auth_h:
            hdrs[auth_h] = f"{auth_p} {self.token}".strip() if auth_p else self.token
        extra = self.custom_cfg.get("headers") or {}
        if isinstance(extra, str) and extra.strip():
            try:
                parsed_extra = json.loads(extra)
                if isinstance(parsed_extra, dict):
                    extra = parsed_extra
                else:
                    extra = {}
            except Exception:
                # Also allow "Header-Name: value" newline format
                parsed_lines: dict[str, str] = {}
                for ln in extra.splitlines():
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        if k.strip():
                            parsed_lines[k.strip()] = v.strip()
                extra = parsed_lines
        if isinstance(extra, dict):
            for k, v in extra.items():
                hdrs[str(k)] = _render_template(str(v), {"api_token": self.token})
        return hdrs

    def validate(self) -> tuple[bool, str]:
        test_url = str(self.custom_cfg.get("test_url") or "").strip()
        if not test_url:
            create_url = str(self.custom_cfg.get("create_url") or "").strip()
            return (bool(create_url), "Custom API configuration ready (no Test URL set)." if create_url else "Create URL is required.")
        code, _, err = _http_json("GET", _render_template(test_url, {"api_token": self.token}), self._hdrs(), timeout=10.0)
        return (200 <= code < 300, f"Custom API reachable (HTTP {code})." if 200 <= code < 300 else (err or f"HTTP {code}"))

    def create_server(self, name: str, region: str, plan: str, image: str, ssh_pub_key: str) -> tuple[bool, dict[str, Any], str]:
        create_url = str(self.custom_cfg.get("create_url") or "").strip()
        if not create_url:
            return False, {}, "Custom provider `create_url` is not configured."
        vars_map = {
            "name": name,
            "region": region,
            "plan": plan,
            "image": image,
            "ssh_public_key": ssh_pub_key,
            "api_token": self.token,
        }
        url = _render_template(create_url, vars_map)
        raw_body = str(self.custom_cfg.get("create_body") or "{}").strip() or "{}"
        rendered_json = _render_template(raw_body, vars_map, json_escape=True)
        try:
            body_obj: Any = json.loads(rendered_json)
        except Exception:
            body_obj = _render_template(raw_body, vars_map, json_escape=False)
        method = str(self.custom_cfg.get("create_method") or "POST").upper()
        code, data, err = _http_json(method, url, self._hdrs(), body_obj, timeout=25.0)
        if not (200 <= code < 300):
            return False, {}, err or f"Custom create failed (HTTP {code})"
        id_path = str(self.custom_cfg.get("id_path") or "id").strip()
        ip_path = str(self.custom_cfg.get("ip_path") or "ip").strip()
        pw_path = str(self.custom_cfg.get("password_path") or "").strip()
        sid = str(_json_extract(data, id_path) or "")
        ip = str(_json_extract(data, ip_path) or "")
        pw = str(_json_extract(data, pw_path) or "") if pw_path else ""
        if not sid and not ip:
            return False, {}, f"Could not extract server ID (`{id_path}`) or IP (`{ip_path}`) from response."
        return True, {"server_id": sid or ip, "ip": ip, "root_password": pw}, ""

    def get_server_ip(self, server_id: str, region: str = "") -> str:
        get_url = str(self.custom_cfg.get("get_url") or "").strip()
        if not get_url:
            return ""
        url = _render_template(get_url, {"server_id": server_id, "region": region, "api_token": self.token})
        code, data, _ = _http_json("GET", url, self._hdrs(), timeout=12.0)
        if 200 <= code < 300 and data is not None:
            ip_path = str(self.custom_cfg.get("get_ip_path") or self.custom_cfg.get("ip_path") or "ip").strip()
            return str(_json_extract(data, ip_path) or "")
        return ""

    def delete_server(self, server_id: str, region: str = "") -> tuple[bool, str]:
        del_url = str(self.custom_cfg.get("delete_url") or "").strip()
        if not del_url:
            return True, "No delete_url configured"
        url = _render_template(del_url, {"server_id": server_id, "region": region, "api_token": self.token})
        method = str(self.custom_cfg.get("delete_method") or "DELETE").upper()
        code, _, err = _http_json(method, url, self._hdrs(), timeout=15.0)
        return (code in (200, 202, 204, 404), err or "Deleted")


DRIVERS: dict[str, type[CloudDriver]] = {
    "hostvds": HostVDSDriver,
    "hetzner": HetznerDriver,
    "digitalocean": DigitalOceanDriver,
    "vultr": VultrDriver,
    "linode": LinodeDriver,
    "scaleway": ScalewayDriver,
    "upcloud": UpCloudDriver,
    "custom": CustomRestDriver,
}


def get_cloud_driver(provider: dict[str, Any]) -> CloudDriver:
    drv_name = str(provider.get("driver") or "hetzner").strip().lower()
    cls = DRIVERS.get(drv_name)
    if not cls:
        raise ValueError(f"Unsupported cloud driver: {drv_name}")
    return cls(provider)


def destroy_cloud_instance_for_node(node: dict[str, Any], db_path: Path = DEFAULT_DB_PATH) -> tuple[bool, str]:
    """Delete a Cloud-managed node's remote VPS via its linked Cloud Provider API."""
    pid = node.get("cloud_provider_id")
    sid = str(node.get("cloud_server_id") or "").strip()
    if not pid or not sid:
        return False, "Node is not linked to a Cloud Provider server ID."
    prov = get_cloud_provider_secret(int(pid), db_path=db_path)
    if not prov:
        return False, "Linked Cloud Provider was not found."
    driver = get_cloud_driver(prov)
    return driver.delete_server(sid, region=str(node.get("cloud_region") or prov.get("default_region") or ""))


def _wait_tcp_port(host: str, port: int = 22, max_wait: float = 95.0) -> bool:
    deadline = time.time() + max_wait
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=3.0):
                return True
        except OSError:
            time.sleep(3.0)
    return False


def provision_clean_cloud_node(
    provider_id: int,
    options: dict[str, Any],
    db_path: Path = DEFAULT_DB_PATH,
    progress_cb: Any = None,
    replace_node_id: int | None = None,
    slot_id: int | None = None,
) -> dict[str, Any]:
    """Create VPS via Cloud API -> install Xray+Agent -> verify clean IP via check-host.net Iran -> keep or retry."""
    def _step(stage: str, detail: str) -> None:
        if callable(progress_cb):
            progress_cb(stage, detail)

    prov = get_cloud_provider_secret(int(provider_id), db_path=db_path)
    if not prov:
        return {"ok": False, "error": "Selected Cloud Provider was not found."}
    driver = get_cloud_driver(prov)

    region = str(options.get("region") or prov.get("default_region") or "").strip()
    plan = str(options.get("plan") or prov.get("default_plan") or "").strip()
    image = str(options.get("image") or prov.get("default_image") or "").strip()
    max_retries = max(1, min(10, int(options.get("max_retries") or 5)))
    min_pass = max(1, min(4, int(options.get("min_pass") or 1)))
    verify_iran = str(options.get("verify_iran", "1")).lower() not in {"0", "false", "no", "off"}
    assign_all = str(options.get("assign_all", "1")).lower() not in {"0", "false", "no", "off"}
    inbound_cfg = options.get("inbound_cfg") if isinstance(options.get("inbound_cfg"), dict) else {}
    if not inbound_cfg:
        inbound_cfg = {
            "count": max(1, min(10, int(options.get("count") or 1))),
            "ports": str(options.get("ports") or "443"),
            "transport": str(options.get("transport") or "raw"),
            "security": str(options.get("security") or "reality"),
            "sni_mode": "auto",
        }

    try:
        priv_key, pub_key = ensure_panel_ssh_keypair(db_path.parent)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    last_err = "Could not provision a clean server."
    for attempt in range(1, max_retries + 1):
        srv_name = f"bf-xray-{secrets.token_hex(3)}"
        _step("creating", f"Attempt {attempt}/{max_retries}: Creating VPS ({prov['name']} · {region or 'default'})…")
        ok_cr, srv_info, err_cr = driver.create_server(srv_name, region, plan, image, pub_key)
        if not ok_cr:
            last_err = f"Cloud API create error: {err_cr}"
            continue

        server_id = str(srv_info.get("server_id") or "")
        ip = str(srv_info.get("ip") or "").strip()
        root_pw = str(srv_info.get("root_password") or "").strip()

        # Poll for public IPv4 if async
        if not ip and server_id:
            _step("booting", f"Attempt {attempt}/{max_retries}: Waiting for IPv4 assignment…")
            for _ in range(25):
                time.sleep(2.5)
                ip = driver.get_server_ip(server_id, region=region).strip()
                if ip:
                    break
        if not ip:
            last_err = "Cloud provider did not assign an IPv4 address in time."
            if server_id:
                driver.delete_server(server_id, region=region)
            continue

        _step("booting", f"Attempt {attempt}/{max_retries}: Waiting for SSH on {ip}…")
        if not _wait_tcp_port(ip, 22, max_wait=95.0):
            last_err = f"VPS {ip} did not open SSH port 22 in time."
            if server_id:
                driver.delete_server(server_id, region=region)
            continue
        # Brief grace period for sshd key setup after cloud-init
        time.sleep(3.0)

        ssh_entry: dict[str, Any] = {
            "host": ip,
            "ssh_port": 22,
            "username": "root",
            "auth_type": "key" if not root_pw else "key",
            "secret": priv_key,
            "name": str(options.get("name") or "").strip(),
        }
        _step("deploying", f"Attempt {attempt}/{max_retries}: Deploying Xray on {ip}…")
        dep = deploy_single_node(ssh_entry, inbound_cfg, db_path=db_path)
        if not dep.get("ok") and "wrong password or key" in str(dep.get("error") or "").lower():
            # OpenStack/cloud-init may open sshd a few seconds before authorized_keys finishes writing
            _step("deploying", f"Attempt {attempt}/{max_retries}: Waiting for cloud-init SSH key setup on {ip}…")
            time.sleep(6.0)
            dep = deploy_single_node(ssh_entry, inbound_cfg, db_path=db_path)
        if not dep.get("ok") and root_pw:
            # Fallback to provider-issued root password if provider ignored SSH key
            ssh_entry["auth_type"] = "password"
            ssh_entry["secret"] = root_pw
            dep = deploy_single_node(ssh_entry, inbound_cfg, db_path=db_path)
        if not dep.get("ok"):
            last_err = f"Deploy on {ip} failed: {dep.get('error')}"
            if server_id:
                driver.delete_server(server_id, region=region)
            continue

        # Auto-inject user's admin SSH key(s) so Termius/PC can log in immediately
        admin_keys, linked_ident_id = resolve_cloud_admin_public_keys(db_path=db_path)
        if admin_keys:
            _step("deploying", f"Attempt {attempt}/{max_retries}: Adding your Admin SSH key to {ip}…")
            inject_authorized_ssh_keys(
                ip,
                22,
                ssh_entry["username"],
                ssh_entry["auth_type"],
                ssh_entry["secret"],
                admin_keys,
            )

        node = dep["node"]
        inbs = node.get("inbounds") or []
        test_port = int(inbs[0]["port"]) if inbs else 443

        clean_status = "clean"
        clean_detail = "Clean check skipped"
        if verify_iran:
            _step("testing_ip", f"Attempt {attempt}/{max_retries}: Testing {ip}:{test_port} from Iran (check-host.net)…")
            chk = check_host_iran_tcp(ip, test_port)
            if chk.get("ok") and int(chk.get("passed") or 0) < min_pass:
                last_err = f"IP {ip}:{test_port} appears blocked in Iran ({chk.get('detail')}). Retrying…"
                _step("discarding", f"Attempt {attempt}/{max_retries}: {ip} blocked ({chk.get('passed')}/{chk.get('total')}), deleting VPS…")
                delete_node(int(node["id"]), db_path=db_path)
                if server_id:
                    driver.delete_server(server_id, region=region)
                continue
            clean_status = "clean" if int(chk.get("passed") or 0) >= min_pass else ""
            clean_detail = str(chk.get("detail") or "")

        # Persist Cloud linkage + clean status (+ optional linked admin SSH identity) on the new node
        node_upd: dict[str, Any] = {
            "cloud_provider_id": int(provider_id),
            "cloud_server_id": server_id,
            "cloud_region": region,
            "cloud_plan": plan,
            "clean_status": clean_status,
            "clean_detail": clean_detail,
            "clean_checked_at": int(time.time()),
            "clean_fail_streak": 0,
        }
        if linked_ident_id is not None:
            node_upd["identity_id"] = linked_ident_id
        node = update_node(int(node["id"]), node_upd, db_path=db_path)

        new_inb_ids = [int(i["id"]) for i in inbs if i.get("id")]
        if replace_node_id is not None:
            _step("migrating", "Migrating users from filtered node & destroying old VPS…")
            old_node = get_node(int(replace_node_id), db_path=db_path)
            migrate_node_inbounds_to_users(int(replace_node_id), int(node["id"]), new_inb_ids, db_path=db_path)
            relink_pool_slot_on_replace(int(replace_node_id), int(node["id"]), db_path=db_path)
            if old_node:
                destroy_cloud_instance_for_node(old_node, db_path=db_path)
                delete_node(int(replace_node_id), db_path=db_path)
        else:
            if slot_id is not None:
                link_pool_slot_node(int(slot_id), int(node["id"]), db_path=db_path)
            if assign_all and new_inb_ids:
                assign_node_inbounds_to_all_users(int(node["id"]), new_inb_ids, db_path=db_path)

        _step("done", f"Online · {node['name']} ({ip}) · {clean_detail}")
        return {"ok": True, "node": node, "attempts": attempt}

    return {"ok": False, "error": f"Failed after {max_retries} attempt(s): {last_err}"}


def start_cloud_provision_job(
    provider_id: int,
    options: dict[str, Any],
    db_path: Path = DEFAULT_DB_PATH,
    replace_node_id: int | None = None,
) -> str:
    """Launch an async Cloud Auto-Provision (or Auto-Replace) job and return pollable job_id."""
    job_id = secrets.token_hex(8)
    with _cloud_jobs_lock:
        cutoff = time.time() - 7200
        for k in [k for k, v in _cloud_jobs.items() if v.get("created_at", 0) < cutoff]:
            _cloud_jobs.pop(k, None)
        _cloud_jobs[job_id] = {
            "job_id": job_id,
            "done": False,
            "ok": None,
            "stage": "queued",
            "detail": "Starting cloud provisioning…",
            "error": "",
            "node_id": None,
            "created_at": time.time(),
        }

    def _cb(stage: str, detail: str) -> None:
        with _cloud_jobs_lock:
            if job_id in _cloud_jobs:
                _cloud_jobs[job_id]["stage"] = stage
                _cloud_jobs[job_id]["detail"] = detail

    def _run() -> None:
        try:
            res = provision_clean_cloud_node(
                provider_id,
                options,
                db_path=db_path,
                progress_cb=_cb,
                replace_node_id=replace_node_id,
            )
            with _cloud_jobs_lock:
                if res.get("ok"):
                    node = res["node"]
                    _cloud_jobs[job_id]["ok"] = True
                    _cloud_jobs[job_id]["stage"] = "done"
                    _cloud_jobs[job_id]["node_id"] = node["id"]
                    _cloud_jobs[job_id]["detail"] = f"Ready · {node['name']} ({node['host']})"
                else:
                    _cloud_jobs[job_id]["ok"] = False
                    _cloud_jobs[job_id]["stage"] = "error"
                    _cloud_jobs[job_id]["error"] = str(res.get("error") or "Provisioning failed")
                    _cloud_jobs[job_id]["detail"] = _cloud_jobs[job_id]["error"]
        except Exception as exc:
            with _cloud_jobs_lock:
                _cloud_jobs[job_id]["ok"] = False
                _cloud_jobs[job_id]["stage"] = "error"
                _cloud_jobs[job_id]["error"] = str(exc)
                _cloud_jobs[job_id]["detail"] = str(exc)
        finally:
            with _cloud_jobs_lock:
                if job_id in _cloud_jobs:
                    _cloud_jobs[job_id]["done"] = True

    t = threading.Thread(target=_run, name=f"bf-cloud-prov-{job_id}", daemon=True)
    t.start()
    return job_id


def get_cloud_job(job_id: str) -> dict[str, Any] | None:
    with _cloud_jobs_lock:
        j = _cloud_jobs.get(job_id)
        return dict(j) if j else None


_pool_jobs_lock = threading.Lock()
_pool_jobs: dict[str, dict[str, Any]] = {}


def provision_missing_pool_slots(
    db_path: Path = DEFAULT_DB_PATH,
    progress_cb: Any = None,
) -> list[dict[str, Any]]:
    """Provision every enabled Auto-Pool Blueprint slot that currently lacks an active node."""
    slots = list_pool_slots(db_path)
    st = get_settings(db_path)
    max_retries = max(1, min(10, int(st.get("watchdog_max_retries") or 5)))
    min_pass = max(1, min(4, int(st.get("watchdog_min_pass") or 1)))
    missing = [s for s in slots if int(s.get("enabled", 1)) and not s.get("node_id")]
    results: list[dict[str, Any]] = []

    for slot in missing:
        sid = int(slot["id"])
        pid = slot.get("provider_id")
        if not pid:
            err = "No Cloud Provider selected for this slot."
            if callable(progress_cb):
                progress_cb(sid, "error", err, False, None)
            results.append({"slot_id": sid, "ok": False, "error": err})
            continue

        def _scb(stage: str, detail: str, _sid: int = sid) -> None:
            if callable(progress_cb):
                progress_cb(_sid, stage, detail, None, None)

        opts = {
            "name": str(slot.get("label") or "").strip(),
            "region": str(slot.get("region") or "").strip(),
            "plan": str(slot.get("plan") or "").strip(),
            "image": str(slot.get("image") or "").strip(),
            "count": max(1, min(10, int(slot.get("inbound_count") or 1))),
            "ports": str(slot.get("ports") or "443").strip() or "443",
            "transport": str(slot.get("transport") or "raw"),
            "security": str(slot.get("security") or "reality"),
            "verify_iran": bool(int(slot.get("verify_iran", 1))),
            "assign_all": bool(int(slot.get("assign_all", 1))),
            "max_retries": max_retries,
            "min_pass": min_pass,
        }
        res = provision_clean_cloud_node(
            int(pid),
            opts,
            db_path=db_path,
            progress_cb=_scb,
            slot_id=sid,
        )
        if res.get("ok"):
            node = res["node"]
            if callable(progress_cb):
                progress_cb(sid, "done", f"Online · {node['name']} ({node['host']})", True, node["id"])
            results.append({"slot_id": sid, "ok": True, "node": node})
        else:
            err = str(res.get("error") or "Provision failed")
            if callable(progress_cb):
                progress_cb(sid, "error", err, False, None)
            results.append({"slot_id": sid, "ok": False, "error": err})
    return results


def start_pool_provision_job(db_path: Path = DEFAULT_DB_PATH) -> tuple[str, int]:
    """Launch async provisioning for all missing enabled pool slots and return (job_id, missing_count)."""
    slots = [s for s in list_pool_slots(db_path) if int(s.get("enabled", 1)) and not s.get("node_id")]
    job_id = secrets.token_hex(8)
    items = [
        {
            "slot_id": int(s["id"]),
            "slot_order": int(s.get("slot_order") or idx + 1),
            "label": str(s.get("label") or f"Slot #{idx + 1}"),
            "region": str(s.get("region") or ""),
            "stage": "queued",
            "detail": "Queued…",
            "ok": None,
            "node_id": None,
        }
        for idx, s in enumerate(slots)
    ]
    with _pool_jobs_lock:
        cutoff = time.time() - 7200
        for k in [k for k, v in _pool_jobs.items() if v.get("created_at", 0) < cutoff]:
            _pool_jobs.pop(k, None)
        _pool_jobs[job_id] = {
            "job_id": job_id,
            "done": len(items) == 0,
            "created_at": time.time(),
            "items": items,
        }

    if not items:
        return job_id, 0

    def _cb(slot_id: int, stage: str, detail: str, ok_flag: bool | None, node_id: int | None) -> None:
        with _pool_jobs_lock:
            job = _pool_jobs.get(job_id)
            if not job:
                return
            for it in job["items"]:
                if it["slot_id"] == slot_id:
                    it["stage"] = stage
                    it["detail"] = detail
                    if ok_flag is not None:
                        it["ok"] = ok_flag
                    if node_id is not None:
                        it["node_id"] = node_id
                    break

    def _run() -> None:
        try:
            provision_missing_pool_slots(db_path=db_path, progress_cb=_cb)
        finally:
            with _pool_jobs_lock:
                if job_id in _pool_jobs:
                    _pool_jobs[job_id]["done"] = True

    t = threading.Thread(target=_run, name=f"bf-pool-prov-{job_id}", daemon=True)
    t.start()
    return job_id, len(items)


def get_pool_job(job_id: str) -> dict[str, Any] | None:
    with _pool_jobs_lock:
        j = _pool_jobs.get(job_id)
        if not j:
            return None
        return {"job_id": j["job_id"], "done": j["done"], "items": [dict(x) for x in j["items"]]}
