"""Zero-dependency OpenSSH checker & automated Xray-only Node deployer."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import random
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

from .db import (
    DEFAULT_DB_PATH,
    create_node,
    get_settings,
    get_ssh_identity_secret,
    list_nodes,
    list_peers,
    next_auto_node_name,
    update_node,
)
from .nodes import (
    detect_native_bind_ipv4,
    ensure_target_mtu_safe,
    is_target_prefer_unbound,
    mark_target_prefer_unbound,
    node_request,
    sync_users_to_node,
)
from .sni_catalog import COUNTRY_CODE_TO_REGION, SNI_CATALOG, country_code_to_flag, sanitize_target

AGENT_SRC_PATH = Path(__file__).resolve().parent / "node_agent.py"

_deploy_jobs_lock = threading.Lock()
_deploy_jobs: dict[str, dict[str, Any]] = {}


def _find_ssh_bin() -> str | None:
    return shutil.which("ssh")


def resolve_ssh_auth(entry: dict[str, Any], db_path: Path = DEFAULT_DB_PATH) -> tuple[str, str, str, str]:
    """Resolve (username, auth_type, secret, passphrase) from inline fields or saved identity_id."""
    ident_id = entry.get("identity_id")
    if ident_id:
        ident = get_ssh_identity_secret(int(ident_id), db_path=db_path)
        if not ident:
            raise ValueError("Selected SSH Identity was not found.")
        return (
            str(entry.get("username") or ident["username"] or "root").strip(),
            str(ident["auth_type"]),
            str(ident["secret"]),
            str(ident.get("passphrase") or ""),
        )
    username = str(entry.get("username") or "root").strip() or "root"
    auth_type = "key" if str(entry.get("auth_type") or "password").strip().lower() == "key" else "password"
    secret = str(entry.get("secret") or entry.get("password") or entry.get("private_key") or "")
    passphrase = str(entry.get("passphrase") or "")
    return username, auth_type, secret, passphrase


def _tcp_preflight(host: str, port: int, timeout: float = 6.0, bind_ip: str | None = None) -> tuple[bool, str]:
    """Quick TCP reachability probe with automatic fallback from native bind IP to default/WARP route."""
    if bind_ip:
        try:
            with socket.create_connection((host, port), timeout=min(timeout, 3.5), source_address=(bind_ip, 0)):
                return True, ""
        except ConnectionRefusedError:
            return False, f"SSH port {port} refused (check SSH port or sshd)"
        except socket.gaierror:
            return False, "Invalid IP / host"
        except OSError:
            # Native bind timed out or failed (e.g. cross-subnet OpenStack + WARP); fall back to default route
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    mark_target_prefer_unbound(host)
                    return True, ""
            except ConnectionRefusedError:
                mark_target_prefer_unbound(host)
                return False, f"SSH port {port} refused (check SSH port or sshd)"
            except (socket.timeout, TimeoutError):
                return False, f"Port {port} unreachable / timed out (check IP, SSH port, or firewall)"
            except OSError as exc2:
                return False, f"Host unreachable ({exc2.strerror or exc2})"

    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, ""
    except ConnectionRefusedError:
        return False, f"SSH port {port} refused (check SSH port or sshd)"
    except socket.gaierror:
        return False, "Invalid IP / host"
    except (socket.timeout, TimeoutError):
        return False, f"Port {port} unreachable / timed out (check IP, SSH port, or firewall)"
    except OSError as exc:
        return False, f"Host unreachable ({exc.strerror or exc})"


def run_ssh_command(
    host: str,
    port: int,
    username: str,
    auth_type: str,
    secret: str,
    passphrase: str,
    remote_cmd: str,
    stdin_data: str | None = None,
    timeout: int = 25,
) -> tuple[int, str, str]:
    """Run a command over native OpenSSH using password (SSH_ASKPASS) or private key."""
    ssh_bin = _find_ssh_bin()
    if not ssh_bin:
        return 127, "", "OpenSSH client (`ssh`) is not installed on this server."

    host_clean = (host or "").strip()
    if not host_clean or any(c in host_clean for c in " \t\r\n;|&`$"):
        return 2, "", "Invalid server IP or hostname."
    user_clean = (username or "root").strip() or "root"
    port_int = max(1, min(65535, int(port or 22)))

    # Protect both SSH handshake & large script uploads from silent 1500-byte cloud-bridge MTU drops
    ensure_target_mtu_safe(host_clean)

    cmd = [
        ssh_bin,
        "-p",
        str(port_int),
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "ConnectTimeout=12",
        "-o",
        "IPQoS=none",
        "-o",
        "GSSAPIAuthentication=no",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "NumberOfPasswordPrompts=1",
        "-o",
        "KexAlgorithms=curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256",
        "-o",
        "Ciphers=chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
        "-o",
        "MACs=hmac-sha2-256-etm@openssh.com,hmac-sha2-256",
        "-o",
        "HostKeyAlgorithms=ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256",
    ]
    bind_ip = detect_native_bind_ipv4(host_clean)
    if bind_ip and is_target_prefer_unbound(host_clean):
        bind_ip = None
    if bind_ip:
        cmd += ["-b", bind_ip]
    if stdin_data is None:
        cmd += ["-n"]

    env = dict(os.environ)
    temp_files: list[Path] = []

    try:
        if auth_type == "key":
            if not (secret or "").strip():
                return 2, "", "SSH private key is empty."
            kf = tempfile.NamedTemporaryFile("w", prefix="bf_ssh_key_", delete=False, encoding="utf-8", newline="\n")
            key_text = secret.replace("\r\n", "\n").strip() + "\n"
            kf.write(key_text)
            kf.close()
            key_path = Path(kf.name)
            temp_files.append(key_path)
            try:
                os.chmod(key_path, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass
            cmd += [
                "-i",
                str(key_path),
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "KbdInteractiveAuthentication=no",
                "-o",
                "PreferredAuthentications=publickey",
            ]
            if passphrase:
                ask = _make_askpass_script()
                temp_files.append(ask)
                env["SSH_ASKPASS"] = str(ask)
                env["SSH_ASKPASS_REQUIRE"] = "force"
                env["DISPLAY"] = "none"
                env["BF_SSH_SECRET"] = passphrase
            else:
                cmd += ["-o", "BatchMode=yes"]
        else:
            if not secret:
                return 2, "", "SSH password is empty."
            ask = _make_askpass_script()
            temp_files.append(ask)
            env["SSH_ASKPASS"] = str(ask)
            env["SSH_ASKPASS_REQUIRE"] = "force"
            env["DISPLAY"] = "none"
            env["BF_SSH_SECRET"] = secret
            cmd += [
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PreferredAuthentications=password,keyboard-interactive",
            ]

        cmd += [f"{user_clean}@{host_clean}", remote_cmd]
        run_kwargs: dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "env": env,
            "timeout": timeout,
            "check": False,
        }
        if stdin_data is not None:
            run_kwargs["input"] = stdin_data
        else:
            run_kwargs["stdin"] = subprocess.DEVNULL
        res = subprocess.run(cmd, **run_kwargs)
        out_s, err_s = res.stdout or "", res.stderr or ""
        if bind_ip and res.returncode in (124, 255) and any(
            tok in err_s.lower() for tok in ("timed out", "no route to host", "network is unreachable", "cannot assign requested address")
        ):
            # Native bind failed at runtime; cache unbound route and retry once without -b
            mark_target_prefer_unbound(host_clean)
            retry_cmd = list(cmd)
            idx = retry_cmd.index("-b")
            del retry_cmd[idx : idx + 2]
            res2 = subprocess.run(retry_cmd, **run_kwargs)
            return res2.returncode, res2.stdout or "", res2.stderr or ""
        return res.returncode, out_s, err_s
    except subprocess.TimeoutExpired:
        if bind_ip:
            mark_target_prefer_unbound(host_clean)
            try:
                retry_cmd = list(cmd)
                idx = retry_cmd.index("-b")
                del retry_cmd[idx : idx + 2]
                res2 = subprocess.run(retry_cmd, **run_kwargs)
                return res2.returncode, res2.stdout or "", res2.stderr or ""
            except subprocess.TimeoutExpired:
                pass
        return 124, "", "SSH handshake timed out."
    except Exception as exc:
        return 1, "", str(exc)
    finally:
        for p in temp_files:
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass


def _make_askpass_script() -> Path:
    af = tempfile.NamedTemporaryFile("w", prefix="bf_askpass_", suffix=".sh", delete=False, encoding="utf-8", newline="\n")
    af.write('#!/usr/bin/env sh\nprintf "%s\\n" "$BF_SSH_SECRET"\n')
    af.close()
    p = Path(af.name)
    try:
        os.chmod(p, stat.S_IRWXU)
    except OSError:
        pass
    return p


def _friendly_ssh_error(stderr: str, code: int) -> str:
    low = (stderr or "").lower()
    if code == 124:
        return "SSH handshake timed out (check MTU / WARP / network)"
    if "timed out" in low:
        return "Connection timed out"
    if "permission denied" in low or "authentication failed" in low:
        return "Wrong password or key"
    if "connection refused" in low:
        return "SSH port refused"
    if "could not resolve" in low or "name or service not known" in low:
        return "Invalid IP / host"
    if "no route to host" in low or "network is unreachable" in low:
        return "Host unreachable"
    msg = (stderr or "").strip().splitlines()
    return (msg[-1] if msg else f"SSH failed (code {code})")[:120]


def check_ssh_server(entry: dict[str, Any], db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Probe one server over SSH: verify auth, root/sudo, OS, arch, and detect real GeoIP location."""
    host = str(entry.get("host") or "").strip()
    try:
        ssh_port = int(entry.get("ssh_port") or 22)
    except (TypeError, ValueError):
        ssh_port = 22
    if not host:
        return {"ok": False, "ready": False, "host": host, "error": "IP / Host is required"}
    try:
        username, auth_type, secret, passphrase = resolve_ssh_auth(entry, db_path=db_path)
    except ValueError as exc:
        return {"ok": False, "ready": False, "host": host, "error": str(exc)}

    bind_ip = detect_native_bind_ipv4(host)
    tcp_ok, tcp_err = _tcp_preflight(host, ssh_port, timeout=6.0, bind_ip=bind_ip)
    if not tcp_ok:
        return {"ok": False, "ready": False, "host": host, "error": tcp_err}

    probe_cmd = (
        "sh -c '"
        "echo BF_UID=$(id -u); "
        "echo BF_SUDO=$(command -v sudo >/dev/null 2>&1 && (sudo -n true 2>/dev/null && echo yes || echo no) || echo no); "
        "echo BF_ARCH=$(uname -m); "
        "echo BF_PY3=$(command -v python3 >/dev/null 2>&1 && echo yes || echo no); "
        "if [ -f /etc/os-release ]; then . /etc/os-release; echo BF_OS=\"$PRETTY_NAME\"; else echo BF_OS=Linux; fi; "
        "GEO=$(curl -4 -fsSL --connect-timeout 2 --max-time 3 https://ipwho.is/ 2>/dev/null || true); "
        "echo BF_GEO_B64=$(printf \"%s\" \"$GEO\" | base64 | tr -d \"\\n\")"
        "'"
    )
    code, stdout, stderr = run_ssh_command(host, ssh_port, username, auth_type, secret, passphrase, probe_cmd, timeout=25)
    if code != 0:
        return {"ok": False, "ready": False, "host": host, "error": _friendly_ssh_error(stderr, code)}

    info: dict[str, str] = {}
    for line in stdout.splitlines():
        if line.startswith("BF_") and "=" in line:
            k, v = line.split("=", 1)
            info[k] = v.strip()

    is_root = info.get("BF_UID") == "0"
    has_sudo = info.get("BF_SUDO") == "yes"
    if not is_root and not has_sudo:
        return {"ok": False, "ready": False, "host": host, "error": "User needs root or passwordless sudo"}

    country = ""
    cc = ""
    city = ""
    pub_ip = host
    raw_b64 = info.get("BF_GEO_B64", "")
    if raw_b64:
        try:
            g = json.loads(base64.b64decode(raw_b64).decode("utf-8", errors="ignore"))
            if g.get("success", True) is not False:
                country = str(g.get("country") or "").strip()
                cc = str(g.get("country_code") or "").strip().upper()
                city = str(g.get("city") or "").strip()
                if g.get("ip"):
                    pub_ip = str(g["ip"]).strip()
        except Exception:
            pass

    region = COUNTRY_CODE_TO_REGION.get(cc, "Global")
    flag = country_code_to_flag(cc)
    os_name = info.get("BF_OS", "Linux")
    loc_label = f"{flag} {city or country}".strip() if (city or country) else ""
    return {
        "ok": True,
        "ready": True,
        "host": host,
        "public_ip": pub_ip,
        "ssh_port": ssh_port,
        "os": os_name,
        "arch": info.get("BF_ARCH", "x86_64"),
        "country": country,
        "country_code": cc,
        "city": city,
        "region": region,
        "flag": flag,
        "location_label": loc_label,
        "status_label": f"Ready · {loc_label}" if loc_label else "Ready",
    }


def check_ssh_servers_batch(entries: list[dict[str, Any]], db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    if not entries:
        return []
    with ThreadPoolExecutor(max_workers=min(10, len(entries))) as pool:
        futs = [pool.submit(check_ssh_server, e, db_path) for e in entries]
        return [f.result() for f in futs]


def _read_warp_actions_b64() -> str:
    here = Path(__file__).resolve()
    candidates = [
        here.parents[2] / "warp" / "core" / "actions.sh",
        Path("/opt/b-ui/engines/warp/core/actions.sh"),
        Path("/opt/b-ui/modules/warp/core/actions.sh"),
    ]
    for p in candidates:
        if p.is_file():
            try:
                return base64.b64encode(p.read_bytes().replace(b"\r\n", b"\n")).decode("ascii")
            except OSError:
                continue
    return ""


def _build_remote_install_script(
    agent_b64: str,
    agent_port: int,
    api_token: str,
    node_name: str,
    public_ip: str,
    warp_b64: str = "",
) -> str:
    safe_name = node_name.replace("'", "").replace('"', "").replace("\n", " ")[:64]
    safe_ip = re.sub(r"[^0-9a-fA-F.:a-zA-Z-]", "", public_ip)
    return f"""set -e
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; else SUDO=""; fi
export DEBIAN_FRONTEND=noninteractive

# 1. Minimal prerequisites (curl, unzip, python3 — NO full b-ui, NO pip!)
MISSING=""
for bin in curl unzip python3; do
  command -v "$bin" >/dev/null 2>&1 || MISSING="$MISSING $bin"
done
if [ -n "$MISSING" ]; then
  $SUDO apt-get update -y >/dev/null 2>&1 || true
  $SUDO apt-get install -y $MISSING >/dev/null 2>&1
fi

# 2. Install official Xray-core binary + geo assets if not present
if [ ! -x /usr/local/bin/xray ]; then
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64|amd64) XARCH="64" ;;
    aarch64|arm64) XARCH="arm64-v8a" ;;
    *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
  esac
  TMPD="$(mktemp -d)"
  curl -fsSL "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-${{XARCH}}.zip" -o "$TMPD/xray.zip"
  unzip -oq "$TMPD/xray.zip" -d "$TMPD/out"
  $SUDO install -m 755 "$TMPD/out/xray" /usr/local/bin/xray
  $SUDO mkdir -p /usr/local/share/xray /etc/xray
  [ -f "$TMPD/out/geoip.dat" ] && $SUDO install -m 644 "$TMPD/out/geoip.dat" /usr/local/share/xray/geoip.dat
  [ -f "$TMPD/out/geosite.dat" ] && $SUDO install -m 644 "$TMPD/out/geosite.dat" /usr/local/share/xray/geosite.dat
  rm -rf "$TMPD"
fi

# 3. Deploy standalone BlueFalcon Xray Node Agent (pure stdlib, ~15 MB RAM)
$SUDO mkdir -p /opt/b-ui-xray-agent /etc/xray
printf '%s' '{agent_b64}' | base64 -d | $SUDO tee /opt/b-ui-xray-agent/agent.py >/dev/null
$SUDO chmod 755 /opt/b-ui-xray-agent/agent.py
{f"printf '%s' '{warp_b64}' | base64 -d | $SUDO tee /opt/b-ui-xray-agent/warp_actions.sh >/dev/null && $SUDO chmod 755 /opt/b-ui-xray-agent/warp_actions.sh" if warp_b64 else "# warp_actions.sh not bundled"}

$SUDO tee /etc/systemd/system/b-ui-xray.service >/dev/null <<'UNIT1'
[Unit]
Description=BlueFalcon Xray-core Node Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
ExecStart=/usr/local/bin/xray run -c /etc/xray/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
UNIT1

$SUDO tee /etc/systemd/system/b-ui-xray-agent.service >/dev/null <<UNIT2
[Unit]
Description=BlueFalcon Lightweight Xray Node Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=BF_AGENT_HOST=0.0.0.0
Environment=BF_AGENT_PORT={agent_port}
Environment=BF_AGENT_TOKEN={api_token}
Environment=BF_AGENT_DB=/opt/b-ui-xray-agent/agent.db
Environment=BF_XRAY_CONFIG=/etc/xray/config.json
Environment=BF_NODE_NAME={safe_name}
Environment=BF_NODE_PUBLIC_IP={safe_ip}
ExecStart=/usr/bin/python3 /opt/b-ui-xray-agent/agent.py
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT2

if command -v ufw >/dev/null 2>&1; then
  $SUDO ufw allow {agent_port}/tcp >/dev/null 2>&1 || true
fi

# Enable kernel PMTUD black-hole probing so large agent/Xray replies never stall on low-MTU cloud bridges
$SUDO sysctl -w net.ipv4.tcp_mtu_probing=1 >/dev/null 2>&1 || true
printf 'net.ipv4.tcp_mtu_probing=1\n' | $SUDO tee /etc/sysctl.d/99-bf-mtu.conf >/dev/null 2>&1 || true

$SUDO systemctl daemon-reload
$SUDO systemctl enable b-ui-xray b-ui-xray-agent >/dev/null 2>&1 || true
$SUDO systemctl restart b-ui-xray-agent
sleep 1
echo BF_AGENT_READY=1
"""


def _pick_auto_snis_for_node(node: dict[str, Any], count: int) -> list[str]:
    region = str(node.get("region") or "Global")
    regional = [e["host"] for e in SNI_CATALOG if e["region"] == region]
    global_list = [e["host"] for e in SNI_CATALOG if e["region"] == "Global"]
    candidates = list(dict.fromkeys(regional[:16] + global_list[:12]))
    ok, res = node_request(node, "POST", "/verify-sni-batch", {"targets": candidates, "timeout": 2.5}, timeout=12)
    verified: list[tuple[float, str]] = []
    if ok and isinstance(res.get("results"), dict):
        for host, info in res["results"].items():
            if info.get("ok"):
                # Prefer node's own country over Global fallback
                penalty = 0.0 if host in regional else 150.0
                lat = float(info.get("latency_ms") if info.get("latency_ms") is not None else 250.0)
                verified.append((penalty + lat, host))
    verified.sort(key=lambda x: x[0])
    chosen = [h for _, h in verified[:count]]
    for cand in candidates:
        if len(chosen) >= count:
            break
        if cand not in chosen:
            chosen.append(cand)
    return chosen[:count] or ["www.microsoft.com"]


def deploy_single_node(
    entry: dict[str, Any],
    inbound_cfg: dict[str, Any],
    db_path: Path = DEFAULT_DB_PATH,
    progress_cb: Any = None,
    reserved_names: set[str] | None = None,
) -> dict[str, Any]:
    """Install Xray-core + lightweight Agent on 1 VPS over SSH, create inbounds, sync users, and save Node."""
    def _step(stage: str, detail: str = "") -> None:
        if callable(progress_cb):
            progress_cb(stage, detail)

    host = str(entry.get("host") or "").strip()
    ssh_port = int(entry.get("ssh_port") or 22)
    _step("checking", "Verifying SSH & location…")
    chk = check_ssh_server(entry, db_path=db_path)
    if not chk.get("ok"):
        return {"ok": False, "host": host, "error": chk.get("error") or "SSH check failed."}

    username, auth_type, secret, passphrase = resolve_ssh_auth(entry, db_path=db_path)
    cc = str(chk.get("country_code") or "")
    city = str(chk.get("city") or "")
    country = str(chk.get("country") or "")
    region = str(chk.get("region") or "Global")
    pub_ip = str(chk.get("public_ip") or host)

    custom_name = str(entry.get("name") or "").strip()
    if custom_name:
        flag = country_code_to_flag(cc)
        node_name = f"{flag} {custom_name}".strip() if (flag and not (0x1F1E6 <= ord(custom_name[0]) <= 0x1F1FF)) else custom_name
    else:
        node_name = next_auto_node_name(cc, city, country, db_path=db_path, extra_used_names=reserved_names)
    if reserved_names is not None:
        reserved_names.add(node_name)

    agent_port = int(entry.get("agent_port") or random.randint(20900, 29900))
    api_token = secrets.token_hex(32)

    _step("installing", "Installing Xray-core & lightweight Agent…")
    agent_b64 = base64.b64encode(AGENT_SRC_PATH.read_bytes()).decode("ascii")
    warp_b64 = _read_warp_actions_b64()
    install_script = _build_remote_install_script(agent_b64, agent_port, api_token, node_name, pub_ip, warp_b64=warp_b64)
    code, stdout, stderr = run_ssh_command(
        host,
        ssh_port,
        username,
        auth_type,
        secret,
        passphrase,
        "bash -s",
        stdin_data=install_script,
        timeout=180,
    )
    if code != 0 or "BF_AGENT_READY=1" not in stdout:
        err_msg = (stderr or stdout or f"Remote install failed (exit {code})").strip()[-260:]
        return {"ok": False, "host": host, "name": node_name, "error": err_msg}

    tmp_node = {
        "name": node_name,
        "host": host,
        "ssh_port": ssh_port,
        "agent_port": agent_port,
        "api_token": api_token,
        "country": country,
        "country_code": cc,
        "city": city,
        "region": region,
    }

    _step("verifying", "Connecting to Node Agent…")
    ping_ok = False
    ping_err = ""
    for _ in range(5):
        ping_ok, ping_res = node_request(tmp_node, "GET", "/ping", timeout=6)
        if ping_ok:
            break
        ping_err = str(ping_res.get("error") or "Agent did not respond")
        time.sleep(1.0)
    if not ping_ok:
        return {"ok": False, "host": host, "name": node_name, "error": f"Agent port {agent_port} unreachable: {ping_err}"}

    # Apply DNS & safety defaults matching Main (or chosen in wizard)
    main_st = get_settings(db_path)
    node_request(
        tmp_node,
        "POST",
        "/settings",
        {
            "node_name": node_name,
            "public_ip": pub_ip,
            "dns": str(inbound_cfg.get("dns") or main_st.get("dns") or "1.1.1.1"),
            "dns2": str(inbound_cfg.get("dns2") if inbound_cfg.get("dns2") is not None else (main_st.get("dns2") or "1.0.0.1")),
            "block_private": int(main_st.get("block_private", 1)),
            "block_bittorrent": int(main_st.get("block_bittorrent", 1)),
            "block_ads": int(main_st.get("block_ads", 0)),
        },
        timeout=10,
    )

    # Create initial inbounds on the new node
    count = max(1, min(25, int(inbound_cfg.get("count") or 1)))
    sni_mode = str(inbound_cfg.get("sni_mode") or "auto").strip().lower()
    raw_custom_snis = str(inbound_cfg.get("targets") or inbound_cfg.get("dest") or "").strip()
    custom_snis = [sanitize_target(x).split(":")[0] for x in re.split(r"[\s,;]+", raw_custom_snis) if "." in x]

    if sni_mode == "custom" and custom_snis:
        chosen_snis = custom_snis
        if len(chosen_snis) < count:
            _step("scanning", f"Selecting best {region} SNIs…")
            auto_fill = _pick_auto_snis_for_node(tmp_node, count)
            for h in auto_fill:
                if len(chosen_snis) >= count:
                    break
                if h not in chosen_snis:
                    chosen_snis.append(h)
    else:
        _step("scanning", f"Verifying best {region} SNIs on node…")
        chosen_snis = _pick_auto_snis_for_node(tmp_node, count)

    _step("inbounds", f"Creating {count} inbound{'s' if count != 1 else ''}…")
    bulk_body = {
        "count": count,
        "ports": inbound_cfg.get("ports") or "443",
        "targets": chosen_snis,
        "remark": "",  # Agent auto-names as "<node_name> - <SNI>"
        "transport": inbound_cfg.get("transport") or "raw",
        "security": inbound_cfg.get("security") or "reality",
        "xhttp_mode": inbound_cfg.get("xhttp_mode") or "auto",
        "utls": inbound_cfg.get("utls") or "chrome",
        "mldsa65_enabled": inbound_cfg.get("mldsa65_enabled") or 0,
        "vless_enc_mode": inbound_cfg.get("vless_enc_mode") or "none",
    }
    ok_inb, inb_res = node_request(tmp_node, "POST", "/inbounds/bulk", bulk_body, timeout=20)
    if not ok_inb:
        return {"ok": False, "host": host, "name": node_name, "error": f"Inbound setup failed: {inb_res.get('error')}"}

    _step("syncing", "Syncing users to node…")
    peers = list_peers(db_path)
    sync_users_to_node(tmp_node, peers)

    warp_note = ""
    if str(inbound_cfg.get("install_warp") or "0").lower() in {"1", "true", "yes", "on"}:
        _step("warp", "Installing Cloudflare WARP on node…")
        w_target = str(inbound_cfg.get("warp_target") or "3").strip()
        if w_target not in {"1", "2", "3"}:
            w_target = "3"
        w_license = str(inbound_cfg.get("warp_license") or "").strip()
        ok_w, res_w = node_request(
            tmp_node,
            "POST",
            "/warp/action",
            {"action": "install", "target": w_target, "license": w_license, "warp_script_b64": warp_b64},
            timeout=160.0,
        )
        warp_note = " · WARP ON" if ok_w else f" · WARP warning: {str(res_w.get('error') or 'failed')[:50]}"

    saved = create_node(
        {
            **tmp_node,
            "identity_id": entry.get("identity_id") or None,
            "enabled": 1,
            "status": "online",
            "last_seen": int(time.time()),
            "inbounds": inb_res.get("inbounds") or [],
        },
        db_path=db_path,
    )
    _step("done", f"Online · {len(saved['inbounds'])} inbound(s){warp_note}")
    return {"ok": True, "node": saved}


def upgrade_node_agent_ssh(
    node: dict[str, Any],
    auth_entry: dict[str, Any] | None = None,
    db_path: Path = DEFAULT_DB_PATH,
) -> tuple[bool, str]:
    """Upgrade an existing remote node's agent.py + warp_actions.sh (via /self-update first, SSH fallback for <= v1.58)."""
    agent_b64 = base64.b64encode(AGENT_SRC_PATH.read_bytes().replace(b"\r\n", b"\n")).decode("ascii")
    warp_b64 = _read_warp_actions_b64()

    # 1) Try zero-SSH self-update first (works on >= v1.59 agents)
    ok_su, res_su = node_request(
        node,
        "POST",
        "/self-update",
        {"agent_b64": agent_b64, "warp_script_b64": warp_b64},
        timeout=15.0,
    )
    if ok_su:
        time.sleep(1.5)
        return True, "Node Agent updated (zero-SSH)."

    # 2) Fallback to SSH for pre-v1.59 agents
    entry = dict(auth_entry or {})
    if not entry.get("identity_id") and not entry.get("secret") and node.get("identity_id"):
        entry["identity_id"] = node["identity_id"]
    try:
        username, auth_type, secret, passphrase = resolve_ssh_auth(entry, db_path=db_path)
    except ValueError as exc:
        return False, f"SSH credentials required to upgrade pre-v1.59 agent: {exc}"

    host = str(node.get("host") or "").strip()
    ssh_port = int(node.get("ssh_port") or 22)
    script = (
        "set -e\n"
        'if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; else SUDO=""; fi\n'
        "$SUDO mkdir -p /opt/b-ui-xray-agent\n"
        f"printf '%s' '{agent_b64}' | base64 -d | $SUDO tee /opt/b-ui-xray-agent/agent.py >/dev/null\n"
        "$SUDO chmod 755 /opt/b-ui-xray-agent/agent.py\n"
        + (
            f"printf '%s' '{warp_b64}' | base64 -d | $SUDO tee /opt/b-ui-xray-agent/warp_actions.sh >/dev/null\n"
            "$SUDO chmod 755 /opt/b-ui-xray-agent/warp_actions.sh\n"
            if warp_b64
            else ""
        )
        + "$SUDO systemctl restart b-ui-xray-agent\n"
        "sleep 1\n"
        "echo BF_AGENT_UPGRADED=1\n"
    )
    code, stdout, stderr = run_ssh_command(
        host, ssh_port, username, auth_type, secret, passphrase, "bash -s", stdin_data=script, timeout=45
    )
    if code != 0 or "BF_AGENT_UPGRADED=1" not in stdout:
        return False, _friendly_ssh_error(stderr or stdout, code)
    return True, "Node Agent upgraded with Cloudflare WARP support."


def start_batch_deploy_job(
    entries: list[dict[str, Any]],
    inbound_cfg: dict[str, Any],
    db_path: Path = DEFAULT_DB_PATH,
) -> str:
    """Launch parallel SSH Xray-only deployment for 1+ servers and return a pollable job_id."""
    job_id = secrets.token_hex(8)
    items = [
        {
            "index": idx,
            "host": str(e.get("host") or "").strip(),
            "name": str(e.get("name") or "").strip(),
            "stage": "queued",
            "detail": "Queued…",
            "ok": None,
            "error": "",
            "node_id": None,
        }
        for idx, e in enumerate(entries)
    ]
    with _deploy_jobs_lock:
        # Prune old jobs (> 2 hours)
        cutoff = time.time() - 7200
        for k in [k for k, v in _deploy_jobs.items() if v.get("created_at", 0) < cutoff]:
            _deploy_jobs.pop(k, None)
        _deploy_jobs[job_id] = {
            "job_id": job_id,
            "done": False,
            "created_at": time.time(),
            "items": items,
        }

    reserved_lock = threading.Lock()
    reserved_names: set[str] = {str(n.get("name") or "") for n in list_nodes(db_path)}

    def _run_one(idx: int, entry: dict[str, Any]) -> None:
        def _cb(stage: str, detail: str) -> None:
            with _deploy_jobs_lock:
                items[idx]["stage"] = stage
                items[idx]["detail"] = detail

        # Reserve unique name safely across parallel workers
        with reserved_lock:
            local_reserved = set(reserved_names)
        res = deploy_single_node(entry, inbound_cfg, db_path=db_path, progress_cb=_cb, reserved_names=local_reserved)
        with reserved_lock:
            if res.get("node") and res["node"].get("name"):
                reserved_names.add(str(res["node"]["name"]))
        with _deploy_jobs_lock:
            if res.get("ok"):
                node = res["node"]
                items[idx]["ok"] = True
                items[idx]["stage"] = "done"
                items[idx]["name"] = node["name"]
                items[idx]["node_id"] = node["id"]
                items[idx]["detail"] = f"Online · {node['inbound_count']} inbound(s)"
            else:
                items[idx]["ok"] = False
                items[idx]["stage"] = "error"
                items[idx]["error"] = str(res.get("error") or "Deploy failed")
                items[idx]["detail"] = items[idx]["error"]

    def _runner() -> None:
        try:
            with ThreadPoolExecutor(max_workers=min(5, max(1, len(entries)))) as pool:
                futs = [pool.submit(_run_one, idx, e) for idx, e in enumerate(entries)]
                for f in futs:
                    try:
                        f.result()
                    except Exception:
                        pass
        finally:
            with _deploy_jobs_lock:
                if job_id in _deploy_jobs:
                    _deploy_jobs[job_id]["done"] = True

    t = threading.Thread(target=_runner, name=f"bf-xray-deploy-{job_id}", daemon=True)
    t.start()
    return job_id


def get_deploy_job(job_id: str) -> dict[str, Any] | None:
    with _deploy_jobs_lock:
        job = _deploy_jobs.get(job_id)
        if not job:
            return None
        return {
            "job_id": job["job_id"],
            "done": job["done"],
            "items": [dict(x) for x in job["items"]],
        }


def uninstall_xray_node_ssh(node: dict[str, Any], auth_entry: dict[str, Any], db_path: Path = DEFAULT_DB_PATH) -> tuple[bool, str]:
    """Stop & remove b-ui-xray-agent and Xray-core from a remote VPS over SSH."""
    try:
        username, auth_type, secret, passphrase = resolve_ssh_auth(auth_entry, db_path=db_path)
    except ValueError as exc:
        return False, str(exc)
    cmd = (
        "sh -c '"
        "if [ \"$(id -u)\" -ne 0 ]; then SUDO=sudo; else SUDO=; fi; "
        "$SUDO systemctl disable --now b-ui-xray-agent b-ui-xray 2>/dev/null || true; "
        "$SUDO rm -rf /opt/b-ui-xray-agent /etc/xray /etc/systemd/system/b-ui-xray-agent.service /etc/systemd/system/b-ui-xray.service /usr/local/bin/xray /usr/local/share/xray; "
        "$SUDO systemctl daemon-reload 2>/dev/null || true; "
        "echo BF_UNINSTALLED=1'"
    )
    code, stdout, stderr = run_ssh_command(
        str(node["host"]),
        int(node.get("ssh_port") or 22),
        username,
        auth_type,
        secret,
        passphrase,
        cmd,
        timeout=30,
    )
    if code == 0 and "BF_UNINSTALLED=1" in stdout:
        return True, "Remote Xray & Agent uninstalled."
    return False, _friendly_ssh_error(stderr, code)
