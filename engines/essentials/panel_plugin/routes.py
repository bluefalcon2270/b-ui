"""Drop-in Flask Blueprint for BlueFalcon Server Essentials."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import psutil
from flask import Blueprint, Flask, current_app, jsonify, render_template, request

PLUGIN_DIR = Path(__file__).resolve().parent
MODULE_DIR = PLUGIN_DIR.parent
ACTIONS_SCRIPT = MODULE_DIR / "core" / "actions.sh"

PACKAGE_CATALOG = [
    {"id": "curl", "name": "curl", "category": "Networking", "desc": "Downloads files and tests web or API connections from the terminal."},
    {"id": "wget", "name": "wget", "category": "Networking", "desc": "Simple command-line downloader for scripts, archives, and remote files."},
    {"id": "dnsutils", "name": "dnsutils", "category": "Networking", "desc": "Provides dig and nslookup to check DNS records and domain resolution."},
    {"id": "net-tools", "name": "net-tools", "category": "Networking", "desc": "Classic network tools like netstat and ifconfig for checking open ports."},
    {"id": "socat", "name": "socat", "category": "Networking", "desc": "Relays TCP/UDP traffic and is needed for SSL certificate verification."},
    {"id": "mtr-tiny", "name": "mtr-tiny", "category": "Networking", "desc": "Live ping and traceroute tool for diagnosing network hops and packet loss."},
    {"id": "iperf3", "name": "iperf3", "category": "Networking", "desc": "Measures real TCP/UDP bandwidth throughput between your servers."},
    {"id": "vnstat", "name": "vnstat", "category": "Networking", "desc": "Lightweight CLI monitor for daily and monthly VPS network traffic."},
    {"id": "git", "name": "git", "category": "System & Utilities", "desc": "Clones and updates software repositories directly from GitHub."},
    {"id": "htop", "name": "htop", "category": "System & Utilities", "desc": "Interactive live monitor for CPU, memory, and running processes."},
    {"id": "btop", "name": "btop", "category": "System & Utilities", "desc": "Modern colorful terminal dashboard for CPU, RAM, disk, and network."},
    {"id": "nano", "name": "nano", "category": "System & Utilities", "desc": "Easy beginner-friendly text editor for editing server config files."},
    {"id": "tmux", "name": "tmux", "category": "System & Utilities", "desc": "Keeps terminal sessions running even if your SSH connection drops."},
    {"id": "screen", "name": "screen", "category": "System & Utilities", "desc": "Lightweight background terminal multiplexer for long-running tasks."},
    {"id": "jq", "name": "jq", "category": "System & Utilities", "desc": "Fast command-line JSON viewer and formatter for inspecting APIs and configs."},
    {"id": "ncdu", "name": "ncdu", "category": "System & Utilities", "desc": "Interactive disk usage analyzer to quickly find what is filling up storage."},
    {"id": "unzip", "name": "unzip", "category": "System & Utilities", "desc": "Extracts .zip archives downloaded to your server."},
    {"id": "zip", "name": "zip", "category": "System & Utilities", "desc": "Compresses files and folders into .zip backups."},
    {"id": "cron", "name": "cron", "category": "System & Utilities", "desc": "Runs automatic scheduled tasks like SSL renewals and expiry checks."},
    {"id": "qrencode", "name": "qrencode", "category": "System & Utilities", "desc": "Generates scannable QR codes right inside the terminal for VPN configs."},
    {"id": "ufw", "name": "ufw", "category": "Firewall & Routing", "desc": "Easy-to-use firewall that blocks unwanted incoming connections."},
    {"id": "iptables", "name": "iptables", "category": "Firewall & Routing", "desc": "Core Linux packet filter and NAT engine required by VPN tunnels."},
    {"id": "nftables", "name": "nftables", "category": "Firewall & Routing", "desc": "Modern Linux firewall and routing backend used on Debian/Ubuntu."},
]
ESSENTIAL_PACKAGES = [p["id"] for p in PACKAGE_CATALOG]
ALLOWED_SELECT_IDS = set(ESSENTIAL_PACKAGES) | {"docker", "sys_update", "sys_upgrade", "sys_clean"}


def _run_quick(cmd: list[str]) -> str:
    if not shutil.which(cmd[0]):
        return ""
    try:
        res = subprocess.run(
            cmd, capture_output=True, text=True, timeout=3, check=False
        )
        return (res.stdout or "").strip()
    except Exception:  # noqa: BLE001
        return ""


def _is_pkg_installed(pkg: str) -> bool:
    out = _run_quick(["dpkg-query", "-W", "-f=${Status}", pkg])
    return "ok installed" in out


def _collect_packages() -> list[dict[str, Any]]:
    pkgs = [
        {
            "id": p["id"],
            "name": p["name"],
            "category": p["category"],
            "desc": p["desc"],
            "installed": _is_pkg_installed(p["id"]),
        }
        for p in PACKAGE_CATALOG
    ]
    docker_ok = bool(shutil.which("docker")) and _is_pkg_installed("docker-compose-plugin")
    pkgs.append(
        {
            "id": "docker",
            "name": "Docker + Compose",
            "category": "Containers",
            "desc": "Runs isolated apps and services inside lightweight Linux containers.",
            "installed": docker_ok,
        }
    )
    return pkgs


def _collect_ssh_state() -> dict[str, str]:
    out = _run_quick(["sshd", "-T"])
    state = {"port": "22", "passwordauthentication": "unknown", "pubkeyauthentication": "unknown"}
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            k = parts[0].lower()
            if k in state:
                state[k] = parts[1].lower()
    return state


def _parse_ufw_rules() -> list[dict[str, str]]:
    out = _run_quick(["ufw", "status", "numbered"])
    rules: list[dict[str, str]] = []
    for line in out.splitlines():
        m = re.match(r"^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)\s+\S+\s+(.*)$", line.strip())
        if m:
            rules.append(
                {
                    "num": m.group(1),
                    "to": m.group(2).strip(),
                    "action": m.group(3).strip(),
                    "from": m.group(4).strip(),
                }
            )
    return rules


def _collect_hardening_state() -> dict[str, Any]:
    cc = _run_quick(["sysctl", "-n", "net.ipv4.tcp_congestion_control"])
    bbr = "enabled" if cc == "bbr" else (cc or "disabled")

    f2b_banned = 0
    if shutil.which("systemctl") and subprocess.run(
        ["systemctl", "is-active", "--quiet", "fail2ban"], check=False
    ).returncode == 0:
        f2b = "active"
        f2b_out = _run_quick(["fail2ban-client", "status", "sshd"])
        m_ban = re.search(r"Currently banned:\s*(\d+)", f2b_out)
        if m_ban:
            f2b_banned = int(m_ban.group(1))
    elif _is_pkg_installed("fail2ban"):
        f2b = "inactive"
    else:
        f2b = "not_installed"

    f2b_maxretry = "5"
    f2b_bantime = "1h"
    jail_file = Path("/etc/fail2ban/jail.d/bluefalcon-sshd.local")
    if jail_file.is_file():
        try:
            txt = jail_file.read_text(encoding="utf-8", errors="ignore")
            m_r = re.search(r"(?m)^\s*maxretry\s*=\s*(\S+)", txt)
            m_b = re.search(r"(?m)^\s*bantime\s*=\s*(\S+)", txt)
            if m_r:
                f2b_maxretry = m_r.group(1)
            if m_b:
                f2b_bantime = m_b.group(1)
        except OSError:
            pass

    ufw_out = _run_quick(["ufw", "status"])
    if not shutil.which("ufw"):
        ufw_st = "not_installed"
    elif ufw_out.splitlines() and "active" in ufw_out.splitlines()[0].lower() and "inactive" not in ufw_out.splitlines()[0].lower():
        ufw_st = "active"
    else:
        ufw_st = "inactive"

    ufw_rules = _parse_ufw_rules() if ufw_st == "active" else []

    swap_total = psutil.swap_memory().total
    swap_active = swap_total > 0
    swap_gb_float = swap_total / (1024 ** 3) if swap_active else 0.0
    swap_gb_int = max(1, min(8, int(round(swap_gb_float)))) if swap_active else 0
    swap_str = f"{swap_gb_float:.1f} GB" if swap_active else "None"

    tz = _run_quick(["timedatectl", "show", "-p", "Timezone", "--value"])
    if not tz:
        tz_file = Path("/etc/timezone")
        if tz_file.is_file():
            try:
                tz = tz_file.read_text(encoding="utf-8", errors="ignore").strip()
            except OSError:
                tz = ""
    tz = tz or "UTC"

    return {
        "bbr": bbr,
        "fail2ban": f2b,
        "f2b_banned": f2b_banned,
        "f2b_maxretry": f2b_maxretry,
        "f2b_bantime": f2b_bantime,
        "ufw": ufw_st,
        "ufw_rules": ufw_rules,
        "swap": swap_str,
        "swap_active": swap_active,
        "swap_gb": swap_gb_int,
        "timezone": tz,
    }


VALID_SSH_KEY_RE = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+/=]+(?:\s+.*)?$"
)
VALID_LINUX_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def _list_ssh_keys(auth_file: Path) -> list[dict[str, Any]]:
    keys: list[dict[str, Any]] = []
    if not auth_file.is_file():
        return keys
    try:
        lines = auth_file.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return keys
    idx = 0
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        idx += 1
        parts = stripped.split(None, 2)
        ktype = parts[0] if len(parts) > 0 else "unknown"
        blob = parts[1] if len(parts) > 1 else ""
        comment = parts[2] if len(parts) > 2 else ""
        preview = f"{blob[:14]}...{blob[-10:]}" if len(blob) > 28 else blob
        keys.append(
            {
                "index": idx,
                "type": ktype,
                "preview": preview,
                "comment": comment or "No comment",
                "raw": stripped,
            }
        )
    return keys


def _add_ssh_key(auth_file: Path, raw_key: str) -> tuple[bool, str]:
    clean = raw_key.strip().replace("\r", "").replace("\n", "")
    if not VALID_SSH_KEY_RE.match(clean):
        return False, "Invalid SSH public key. Must start with ssh-ed25519, ssh-rsa, or ecdsa-sha2-*."
    existing = [k["raw"] for k in _list_ssh_keys(auth_file)]
    if clean in existing:
        return False, "This SSH public key is already authorized."
    try:
        auth_file.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(auth_file.parent, 0o700)
        except OSError:
            pass
        with auth_file.open("a", encoding="utf-8") as f:
            f.write(clean + "\n")
        try:
            os.chmod(auth_file, 0o600)
        except OSError:
            pass
        return True, "SSH public key added."
    except OSError as exc:
        return False, f"Failed to write authorized_keys: {exc}"


def _delete_ssh_key(auth_file: Path, index: int, ssh_state: dict[str, str]) -> tuple[bool, str, int]:
    keys = _list_ssh_keys(auth_file)
    if index < 1 or index > len(keys):
        return False, f"SSH key #{index} not found.", 404
    if ssh_state.get("passwordauthentication") == "no" and len(keys) <= 1:
        return (
            False,
            "Cannot remove the last SSH key while Password Login is disabled (anti-lockout). Enable Password Login or add another key first.",
            409,
        )
    remaining = [k["raw"] for k in keys if k["index"] != index]
    try:
        auth_file.write_text(
            ("\n".join(remaining) + "\n") if remaining else "",
            encoding="utf-8",
        )
        try:
            os.chmod(auth_file, 0o600)
        except OSError:
            pass
        return True, f"SSH key #{index} deleted.", 200
    except OSError as exc:
        return False, f"Failed to update authorized_keys: {exc}", 500


def create_blueprint(app: Flask) -> Blueprint:
    bf_ext = app.extensions["bluefalcon"]
    login_required = bf_ext["login_required"]
    auth_keys_override = app.config.get("BF_ESS_AUTH_KEYS_FILE")
    data_dir = Path(app.config.get("BF_ESS_DATA_DIR") or (MODULE_DIR / "data"))
    ssh_user_file = data_dir / "ssh_user"

    def _get_ssh_username() -> str:
        if ssh_user_file.is_file():
            try:
                val = ssh_user_file.read_text(encoding="utf-8").strip()
                if VALID_LINUX_USER_RE.match(val):
                    return val
            except OSError:
                pass
        return "root"

    def _resolve_auth_keys_file() -> Path:
        if auth_keys_override:
            return Path(auth_keys_override)
        u = _get_ssh_username()
        if u == "root":
            return Path("/root/.ssh/authorized_keys")
        return Path(f"/home/{u}/.ssh/authorized_keys")

    bp = Blueprint(
        "bf_essentials",
        __name__,
        template_folder="templates",
    )

    @bp.route("/")
    @login_required
    def index():
        tab = (request.args.get("tab") or "system").strip().lower()
        if tab in {"update", "packages"}:
            tab = "system"
        if tab not in {"system", "ssh", "hardening", "advanced"}:
            tab = "system"
        return render_template(
            "essentials.html",
            active_tab=tab,
            packages=_collect_packages(),
            ssh=_collect_ssh_state(),
            ssh_username=_get_ssh_username(),
            ssh_keys=_list_ssh_keys(_resolve_auth_keys_file()),
            hardening=_collect_hardening_state(),
        )

    @bp.route("/api/ssh-keys", methods=["GET"])
    @login_required
    def api_ssh_keys():
        return jsonify({"ok": True, "keys": _list_ssh_keys(_resolve_auth_keys_file())})

    @bp.route("/api/ssh-keys/add", methods=["POST"])
    @login_required
    def api_ssh_keys_add():
        payload = request.get_json(silent=True) or request.form
        raw_key = str(payload.get("key") or "")
        kf = _resolve_auth_keys_file()
        ok, msg = _add_ssh_key(kf, raw_key)
        return jsonify({"ok": ok, "message": msg, "keys": _list_ssh_keys(kf)}), (
            200 if ok else 400
        )

    @bp.route("/api/ssh-keys/delete", methods=["POST"])
    @login_required
    def api_ssh_keys_delete():
        payload = request.get_json(silent=True) or request.form
        try:
            idx = int(payload.get("index") or 0)
        except (ValueError, TypeError):
            return jsonify({"ok": False, "error": "Invalid key index."}), 400
        kf = _resolve_auth_keys_file()
        ok, msg, code = _delete_ssh_key(kf, idx, _collect_ssh_state())
        return jsonify(
            {
                "ok": ok,
                "message": msg if ok else None,
                "error": None if ok else msg,
                "keys": _list_ssh_keys(kf),
            }
        ), code

    @bp.route("/api/ssh-password", methods=["POST"])
    @login_required
    def api_ssh_password():
        payload = request.get_json(silent=True) or request.form
        username = str(payload.get("username") or "root").strip()
        password = str(payload.get("password") or "")
        confirm = str(payload.get("confirm_password") or "")

        if not VALID_LINUX_USER_RE.match(username):
            return jsonify({"ok": False, "error": "Invalid Linux username."}), 400
        if not password:
            return jsonify({"ok": False, "error": "Password cannot be empty."}), 400
        if "\n" in password or "\r" in password:
            return jsonify({"ok": False, "error": "Password cannot contain newlines."}), 400
        if password != confirm:
            return jsonify({"ok": False, "error": "Passwords do not match."}), 400
        if not shutil.which("chpasswd"):
            return jsonify({"ok": False, "error": "chpasswd utility is unavailable on this host."}), 500

        res = subprocess.run(
            ["chpasswd"],
            input=f"{username}:{password}\n",
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "Failed to update SSH password.").strip()
            return jsonify({"ok": False, "error": err}), 400
        return jsonify({"ok": True, "message": f"SSH / system password updated for '{username}'."})

    @bp.route("/api/status")
    @login_required
    def api_status():
        return jsonify(
            {
                "packages": _collect_packages(),
                "ssh": _collect_ssh_state(),
                "hardening": _collect_hardening_state(),
            }
        )

    @bp.route("/api/action", methods=["POST"])
    @login_required
    def api_action():
        payload = request.get_json(silent=True) or request.form
        action = str(payload.get("action") or "").strip().lower()
        runner = current_app.extensions["bluefalcon"]["runner"]

        simple_map = {
            "update_system": ("System Update", ["bash", str(ACTIONS_SCRIPT), "update_system"]),
            "install_packages": ("Install Missing Packages", ["bash", str(ACTIONS_SCRIPT), "install_packages"]),
            "enable_bbr": ("Enable Kernel BBR", ["bash", str(ACTIONS_SCRIPT), "enable_bbr"]),
            "disable_bbr": ("Disable Kernel BBR", ["bash", str(ACTIONS_SCRIPT), "disable_bbr"]),
            "uninstall_fail2ban": ("Remove Fail2Ban", ["bash", str(ACTIONS_SCRIPT), "uninstall_fail2ban"]),
            "enable_ufw": ("Enable UFW Firewall", ["bash", str(ACTIONS_SCRIPT), "enable_ufw"]),
            "disable_ufw": ("Disable UFW Firewall", ["bash", str(ACTIONS_SCRIPT), "disable_ufw"]),
            "reload_ufw": ("Reload UFW Firewall", ["bash", str(ACTIONS_SCRIPT), "reload_ufw"]),
            "remove_swap": ("Remove Swap File", ["bash", str(ACTIONS_SCRIPT), "remove_swap"]),
            "reboot_server": ("Reboot Server", ["bash", str(ACTIONS_SCRIPT), "reboot_server"]),
        }

        def _start(title: str, cmd: list[str], act_key: str):
            try:
                return runner.start_command(
                    title=title,
                    cmd=cmd,
                    reload_panel_on_success=False,
                    module_id="essentials",
                    action=act_key,
                )
            except TypeError:
                return runner.start_command(title=title, cmd=cmd, reload_panel_on_success=False)

        if action in simple_map:
            title, cmd = simple_map[action]
            ok, msg = _start(title, cmd, action)
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action == "install_selected":
            raw_pkgs = payload.get("packages")
            if not isinstance(raw_pkgs, list) or not raw_pkgs:
                return jsonify({"ok": False, "error": "Select at least one package to install."}), 400
            clean_pkgs = [str(p).strip().lower() for p in raw_pkgs if str(p).strip().lower() in ALLOWED_SELECT_IDS]
            if not clean_pkgs:
                return jsonify({"ok": False, "error": "No valid packages selected."}), 400
            ok, msg = _start(
                f"Install {len(clean_pkgs)} Package(s)",
                ["bash", str(ACTIONS_SCRIPT), "install_selected", *clean_pkgs],
                "install_selected",
            )
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action in {"install_fail2ban", "config_fail2ban"}:
            maxretry = str(payload.get("maxretry") or "5").strip()
            bantime = str(payload.get("bantime") or "1h").strip()
            if not maxretry.isdigit() or not (1 <= int(maxretry) <= 20):
                return jsonify({"ok": False, "error": "Max retries must be between 1 and 20."}), 400
            if not re.match(r"^\d+[smhd]$", bantime):
                return jsonify({"ok": False, "error": "Ban time must look like 10m, 1h, or 24h."}), 400
            title = "Install Fail2Ban" if action == "install_fail2ban" else "Update Fail2Ban"
            ok, msg = _start(title, ["bash", str(ACTIONS_SCRIPT), action, maxretry, bantime], action)
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action == "toggle_fail2ban":
            mode = str(payload.get("mode") or "restart").strip().lower()
            if mode not in {"start", "stop", "restart"}:
                return jsonify({"ok": False, "error": "Invalid Fail2Ban mode."}), 400
            ok, msg = _start(f"{mode.title()} Fail2Ban", ["bash", str(ACTIONS_SCRIPT), "toggle_fail2ban", mode], f"f2b_{mode}")
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action == "ufw_allow":
            port_raw = str(payload.get("port") or "").strip()
            proto = str(payload.get("proto") or "tcp").strip().lower()
            if not port_raw.isdigit() or not (1 <= int(port_raw) <= 65535):
                return jsonify({"ok": False, "error": "Port must be between 1 and 65535."}), 400
            if proto not in {"tcp", "udp", "any"}:
                return jsonify({"ok": False, "error": "Protocol must be tcp, udp, or any."}), 400
            ok, msg = _start(f"Allow UFW {port_raw}/{proto}", ["bash", str(ACTIONS_SCRIPT), "ufw_allow", port_raw, proto], "ufw_allow")
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action == "ufw_delete":
            rule_num = str(payload.get("rule_num") or "").strip()
            if not rule_num.isdigit() or int(rule_num) < 1:
                return jsonify({"ok": False, "error": "Invalid rule number."}), 400
            ok, msg = _start(f"Delete UFW Rule #{rule_num}", ["bash", str(ACTIONS_SCRIPT), "ufw_delete", rule_num], "ufw_delete")
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action == "create_swap":
            size = str(payload.get("size") or "2").strip()
            if size not in {"1", "2", "3", "4", "5", "6", "7", "8"}:
                return jsonify({"ok": False, "error": "Swap size must be between 1 and 8 GB."}), 400
            ok, msg = _start(
                f"Create {size}GB Swap",
                ["bash", str(ACTIONS_SCRIPT), "create_swap", size],
                "create_swap",
            )
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action == "set_timezone":
            tz = str(payload.get("timezone") or "").strip()
            if not tz or ".." in tz or not re.match(r"^[A-Za-z0-9_+./-]{1,64}$", tz):
                return jsonify({"ok": False, "error": "Invalid timezone name."}), 400
            ok, msg = _start(
                f"Set Timezone ({tz})",
                ["bash", str(ACTIONS_SCRIPT), "set_timezone", tz],
                "set_timezone",
            )
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action == "ssh_set_access":
            port_raw = str(payload.get("ssh_port") or "").strip()
            username = str(payload.get("ssh_username") or "root").strip()
            try:
                port = int(port_raw)
                if not (1 <= port <= 65535):
                    raise ValueError
            except ValueError:
                return jsonify({"ok": False, "error": "SSH port must be 1–65535."}), 400
            if not VALID_LINUX_USER_RE.match(username):
                return jsonify({"ok": False, "error": "Invalid Linux username (lowercase letters, digits, '-' or '_')."}), 400
            ok, msg = _start(
                f"Update SSH Access ({username} :{port})",
                ["bash", str(ACTIONS_SCRIPT), "ssh_set_access", str(port), username],
                "ssh_set_access",
            )
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action == "ssh_set_port":
            port_raw = str(payload.get("ssh_port") or "").strip()
            try:
                port = int(port_raw)
                if not (1 <= port <= 65535):
                    raise ValueError
            except ValueError:
                return jsonify({"ok": False, "error": "SSH port must be 1–65535."}), 400
            ok, msg = _start(
                f"Set SSH Port {port}",
                ["bash", str(ACTIONS_SCRIPT), "ssh_set_port", str(port)],
                "ssh_set_port",
            )
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        if action == "ssh_toggle":
            key = str(payload.get("key") or "").strip()
            val = str(payload.get("value") or "").strip().lower()
            if key not in {"PasswordAuthentication", "PubkeyAuthentication"} or val not in {"yes", "no"}:
                return jsonify({"ok": False, "error": "Invalid SSH toggle parameters."}), 400
            ok, msg = _start(
                f"Set {key} = {val}",
                ["bash", str(ACTIONS_SCRIPT), "ssh_toggle", key, val],
                "ssh_toggle",
            )
            return jsonify({"ok": ok, "message": msg}), (200 if ok else 409)

        return jsonify({"ok": False, "error": f"Unknown action: {action}"}), 400

    return bp
