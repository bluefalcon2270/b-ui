"""Temporary token-authenticated HTTP config share server for CLI Download Configs (Link + QR)."""

from __future__ import annotations

import http.server
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

from .service import build_safe_conf_filename


def _detect_public_ip() -> str:
    try:
        res = subprocess.run(
            ["ip", "-4", "route", "show", "table", "main"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        eth = ""
        for line in (res.stdout or "").splitlines():
            if line.startswith("default"):
                toks = line.split()
                if "dev" in toks:
                    eth = toks[toks.index("dev") + 1]
                    break
        if eth and shutil.which("curl"):
            for url in ("https://api.ipify.org", "https://ifconfig.me"):
                r = subprocess.run(
                    ["curl", "--interface", eth, "-4", "-fsSL", "--max-time", "4", url],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                ip = (r.stdout or "").strip()
                if ip and ip.count(".") == 3:
                    return ip
    except Exception:  # noqa: BLE001
        pass
    try:
        return socket.gethostbyname(socket.gethostname())
    except Exception:  # noqa: BLE001
        return "127.0.0.1"


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("0.0.0.0", 0))
        return int(s.getsockname()[1])


def start_share_server(
    files: dict[str, Path],
    port: int | None = None,
) -> tuple[http.server.ThreadingHTTPServer, int, dict[str, str]]:
    """Start a temporary HTTP download server serving `{username: Path}` under random secret tokens."""
    token_map: dict[str, tuple[str, Path]] = {}
    user_paths: dict[str, str] = {}
    for user, fpath in files.items():
        tok = secrets.token_hex(6)
        fname = build_safe_conf_filename("", user, tag="awg")
        route = f"/{tok}/{urllib.parse.quote(fname)}"
        token_map[route] = (fname, fpath)
        user_paths[user] = route

    bind_port = _pick_free_port() if port is None else int(port)

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            entry = token_map.get(self.path)
            if not entry:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"Not found")
                return
            fname, fpath = entry
            if not fpath.is_file():
                self.send_response(404)
                self.end_headers()
                return
            raw = fpath.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    srv = http.server.ThreadingHTTPServer(("0.0.0.0", bind_port), _Handler)
    actual_port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, actual_port, user_paths


def _render_terminal_qr(text: str) -> str:
    if not shutil.which("qrencode"):
        return ""
    try:
        res = subprocess.run(
            ["qrencode", "-t", "ANSIUTF8", "-m", "2"],
            input=text,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0:
            return res.stdout or ""
    except Exception:  # noqa: BLE001
        pass
    return ""


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("Usage: python3 -m core.share_server <configs_dir> <user1|all> [user2 ...]")
        return 1

    cfg_dir = Path(argv[1])
    req_users = argv[2:]
    files: dict[str, Path] = {}

    if len(req_users) == 1 and req_users[0].lower() == "all":
        for p in sorted(cfg_dir.glob("*.conf")):
            files[p.stem] = p
    else:
        for u in req_users:
            p = cfg_dir / f"{u}.conf"
            if p.is_file():
                files[u] = p

    if not files:
        print("[!] No matching .conf files found.")
        return 1

    srv, port, routes = start_share_server(files)
    ufw_opened = False
    if shutil.which("ufw"):
        subprocess.run(
            ["ufw", "allow", f"{port}/tcp"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        ufw_opened = True

    try:
        pub_ip = _detect_public_ip()
        print("\n==================================================")
        print("         AmneziaWG Config Download Links")
        print("==================================================")
        print("  Temporary server active (closes when you press Enter).")
        print("  Tip: Scan the QR code directly in the AmneziaWG / AmneziaVPN app,")
        print("       or open the link to download the .conf file.\n")

        for idx, (user, route) in enumerate(routes.items(), 1):
            url = f"http://{pub_ip}:{port}{route}"
            print(f"--------------------------------------------------")
            print(f"  [{idx}] User : {user}")
            print(f"      Link : {url}")
            print(f"--------------------------------------------------")
            conf_text = files[user].read_text(encoding="utf-8", errors="ignore")
            qr = _render_terminal_qr(conf_text)
            if qr:
                print(qr)
            else:
                print("  (Install 'qrencode' to show terminal QR codes.)\n")

        try:
            input("Press Enter to close temporary download server...")
        except (EOFError, KeyboardInterrupt):
            print("")
    finally:
        srv.shutdown()
        srv.server_close()
        if ufw_opened and shutil.which("ufw"):
            subprocess.run(
                ["ufw", "delete", "allow", f"{port}/tcp"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
