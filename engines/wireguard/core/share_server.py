"""Temporary tokenized HTTP server for downloading WireGuard .conf configs from CLI."""

from __future__ import annotations

import argparse
import http.server
import json
import secrets
import signal
import sys
import threading
import urllib.parse
from pathlib import Path
from typing import Any

from .db import DEFAULT_DB_PATH, get_settings, list_peers
from .service import build_safe_conf_filename, get_server_display_name


def build_share_entries(
    configs_dir: Path,
    host_ip: str,
    port: int,
    server_name: str,
    db_path: Path = DEFAULT_DB_PATH,
) -> tuple[list[dict[str, Any]], dict[str, tuple[Path, str]]]:
    """Create randomized one-session token URLs for every user with an existing .conf file."""
    items: list[dict[str, Any]] = []
    routes: dict[str, tuple[Path, str]] = {}

    idx = 1
    for p in list_peers(db_path):
        sys_name = p["system_name"]
        disp_name = p["display_name"]
        cfg_file = configs_dir / f"{sys_name}.conf"
        if not cfg_file.is_file():
            continue
        token = secrets.token_hex(6)
        dl_name = build_safe_conf_filename(server_name, disp_name)
        path_key = f"/{token}/{dl_name}"
        url = f"http://{host_ip}:{port}{path_key}"
        routes[path_key] = (cfg_file, dl_name)
        items.append(
            {
                "index": idx,
                "system_name": sys_name,
                "display_name": disp_name,
                "filename": dl_name,
                "url": url,
            }
        )
        idx += 1

    return items, routes


def create_share_server(
    configs_dir: Path,
    host_ip: str,
    server_name: str,
    db_path: Path = DEFAULT_DB_PATH,
    bind_host: str = "0.0.0.0",
    bind_port: int = 0,
) -> tuple[http.server.ThreadingHTTPServer, list[dict[str, Any]]]:
    """Instantiate a ThreadingHTTPServer serving strictly tokenized .conf paths."""
    routes_holder: dict[str, tuple[Path, str]] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            req_path = urllib.parse.unquote(self.path.split("?", 1)[0])
            entry = routes_holder.get(req_path)
            if not entry:
                self.send_response(404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"Not found")
                return
            cfg_file, dl_name = entry
            if not cfg_file.is_file():
                self.send_response(404)
                self.end_headers()
                return
            data = cfg_file.read_bytes()
            safe_disp = dl_name.replace('"', "").replace("\r", "").replace("\n", "")
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header(
                "Content-Disposition", f'attachment; filename="{safe_disp}"'
            )
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    httpd = http.server.ThreadingHTTPServer((bind_host, bind_port), Handler)
    actual_port = httpd.server_address[1]
    items, routes = build_share_entries(
        configs_dir=configs_dir,
        host_ip=host_ip,
        port=actual_port,
        server_name=server_name,
        db_path=db_path,
    )
    routes_holder.update(routes)
    return httpd, items


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Temporary WireGuard config download server")
    parser.add_argument("--configs-dir", required=True)
    parser.add_argument("--manifest-out", required=True)
    parser.add_argument("--host-ip", default="")
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args(argv[1:])

    st = get_settings(DEFAULT_DB_PATH)
    host_ip = args.host_ip.strip() or st.get("public_ip") or "127.0.0.1"
    server_name = get_server_display_name()

    httpd, items = create_share_server(
        configs_dir=Path(args.configs_dir),
        host_ip=host_ip,
        server_name=server_name,
        db_path=DEFAULT_DB_PATH,
    )
    port = httpd.server_address[1]

    manifest = {"port": port, "items": items}
    Path(args.manifest_out).write_text(json.dumps(manifest), encoding="utf-8")

    def _shutdown(*_args: Any) -> None:
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    timer = threading.Timer(max(10, args.timeout), _shutdown)
    timer.daemon = True
    timer.start()

    try:
        httpd.serve_forever()
    finally:
        timer.cancel()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
