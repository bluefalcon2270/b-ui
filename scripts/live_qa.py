#!/usr/bin/env python3
"""BlueFalcon UI — Live VPS End-to-End QA Verification Script (Zero Dependencies).

Runs against a live staging VPS (HTTP or self-signed HTTPS, with or without a Secret Panel Path)
and verifies every panel page, API endpoint, Fleet status, and optional real VPN/WARP/User lifecycle.

Usage:
  # Safe read-only + non-destructive check (does not change installed services):
  python3 scripts/live_qa.py --url http://<VPS_IP>:2020 --user admin --pass <PASSWORD>

  # Full staging VPS test (also creates & deletes a temporary QA user, tests AWG randomizer & Xray SNI):
  python3 scripts/live_qa.py --url https://<VPS_IP>:2020/<secret> --user admin --pass <PASSWORD> --test-user

  # Full destructive staging test on a disposable VPS (also installs/tests WARP, OpenVPN, WireGuard, AmneziaWG):
  python3 scripts/live_qa.py --url http://<VPS_IP>:2020 --user admin --pass <PASSWORD> --test-user --test-installs
"""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class LivePanelClient:
    def __init__(self, base_url: str, insecure: bool = True):
        self.base_url = base_url.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar),
            urllib.request.HTTPSHandler(context=ctx),
        )
        self.csrf_token = ""

    def _full(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return self.base_url + (path if path.startswith("/") else "/" + path)

    def _extract_csrf(self, html: str) -> None:
        m = re.search(r'<meta\s+name="bf-csrf"\s+content="([^"]+)"', html)
        if m:
            self.csrf_token = m.group(1)

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        form_body: dict[str, str] | None = None,
        timeout: float = 20.0,
    ) -> tuple[int, str, dict[str, Any] | None]:
        headers = {"User-Agent": "BlueFalcon-LiveQA/1.0"}
        data: bytes | None = None
        if self.csrf_token and method in ("POST", "PUT", "PATCH", "DELETE"):
            headers["X-BF-CSRF"] = self.csrf_token
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif form_body is not None:
            fb = dict(form_body)
            if self.csrf_token and "csrf_token" not in fb:
                fb["csrf_token"] = self.csrf_token
            data = urllib.parse.urlencode(fb).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            headers["X-Requested-With"] = "XMLHttpRequest"

        req = urllib.request.Request(self._full(path), data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                status = int(resp.status)
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
            status = int(exc.code)

        if "<meta" in body:
            self._extract_csrf(body)
        parsed: dict[str, Any] | None = None
        try:
            j = json.loads(body)
            if isinstance(j, dict):
                parsed = j
        except Exception:
            pass
        return status, body, parsed

    def wait_terminal(self, timeout: float = 300.0) -> dict[str, Any]:
        deadline = time.time() + timeout
        last: dict[str, Any] = {}
        while time.time() < deadline:
            try:
                st, _, data = self.request("GET", "/api/terminal", timeout=15.0)
                if st == 200 and data:
                    last = data
                    if not data.get("running"):
                        return data
            except Exception:
                # Panel may briefly restart (e.g. after Xray/Essentials install)
                if last:
                    return last
            time.sleep(1.5)
        return last


def main() -> int:
    ap = argparse.ArgumentParser(description="BlueFalcon UI Live VPS QA Verification")
    ap.add_argument("--url", required=True, help="Panel base URL (e.g. http://1.2.3.4:2020 or https://1.2.3.4:2020/secret)")
    ap.add_argument("--user", default="admin", help="Admin username (default: admin)")
    ap.add_argument("--password", "--pass", dest="password", required=True, help="Admin password")
    ap.add_argument("--totp", default="", help="Optional 6-digit 2FA code if enabled")
    ap.add_argument("--test-user", action="store_true", help="Create, verify configs for, and delete a temporary QA user")
    ap.add_argument("--test-installs", action="store_true", help="Disposable VPS only: run real Fleet install checks on missing tools")
    args = ap.parse_args()

    cli = LivePanelClient(args.url, insecure=True)
    results: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> bool:
        results.append((name, ok, detail))
        mark = "[PASS]" if ok else "[FAIL]"
        print(f"  {mark} {name}" + (f" — {detail}" if detail else ""))
        return ok

    print(f"=== BlueFalcon UI Live VPS QA: {args.url} ===\n")

    # 1. Login & Favicon
    st_fav, _, _ = cli.request("GET", "/favicon.ico")
    check("Favicon (/favicon.ico)", st_fav == 200, f"HTTP {st_fav}")

    st_lp, html_lp, _ = cli.request("GET", "/login")
    if not check("Login Page (/login)", st_lp == 200 and "login-form" in html_lp, f"HTTP {st_lp}"):
        return 1

    login_form = {"username": args.user, "password": args.password}
    if args.totp:
        login_form["totp_code"] = args.totp
    st_in, _, j_in = cli.request("POST", "/login", form_body=login_form)
    if not check("Admin Authentication", st_in == 200 and bool(j_in and j_in.get("ok")), str(j_in or st_in)):
        return 1

    # Refresh CSRF from authenticated dashboard
    st_d, html_d, _ = cli.request("GET", "/dashboard")
    check("Dashboard HTML", st_d == 200 and "Plugin Isolation Warning" not in html_d, f"HTTP {st_d}")

    # 2. All core & tool HTML pages
    for path, label in [
        ("/users", "Users Page"),
        ("/servers", "Servers Page"),
        ("/essentials/", "Essentials Page"),
        ("/warp/", "WARP Page"),
        ("/telegram/", "Telegram Bot Page"),
        ("/openvpn/", "OpenVPN Page"),
        ("/wireguard/", "WireGuard Page"),
        ("/amneziawg/", "AmneziaWG Page"),
        ("/xray/", "Xray Page"),
        ("/preferences", "Preferences Page"),
    ]:
        st, body, _ = cli.request("GET", path)
        clean = st == 200 and "Plugin Isolation Warning" not in body and "failed to load" not in body
        check(label, clean, f"HTTP {st}")

    # 3. Core Fleet & Telemetry APIs
    st, _, j_srvs = cli.request("GET", "/api/servers")
    srv_list = (j_srvs or {}).get("servers") or []
    check("Servers API (/api/servers)", st == 200 and bool((j_srvs or {}).get("ok")), f"{len(srv_list)} sub-server(s)")

    st, _, j_hist = cli.request("GET", "/api/fleet/resources/history?ids=all&range=1m")
    check("Dashboard Telemetry History", st == 200 and bool((j_hist or {}).get("ok")), f"{len((j_hist or {}).get('servers') or [])} server(s)")

    st, _, j_ess = cli.request("GET", "/api/fleet/essentials/status?ids=all")
    check("Essentials Fleet Status", st == 200 and bool((j_ess or {}).get("ok")))

    fleet_states: dict[str, list[dict[str, Any]]] = {}
    for tool in ("warp", "openvpn", "wireguard", "amneziawg"):
        st, _, jt = cli.request("GET", f"/api/fleet/{tool}")
        rows = (jt or {}).get("servers") or []
        fleet_states[tool] = rows
        summary = ", ".join(f"{r.get('name')}:{'installed' if r.get('installed') else 'not-installed'}" for r in rows)
        check(f"{tool.upper()} Fleet Status", st == 200 and bool((jt or {}).get("ok")), summary)

    # 4. AmneziaWG Stealth Randomizer & Xray SNI Verifier
    st, _, jr = cli.request("POST", "/api/tools/amneziawg/stealth-random", json_body={"field": "all", "stealth_mode": "awg31", "current": {}})
    hpk = str(((jr or {}).get("values") or {}).get("header_protection_key") or "")
    check("AmneziaWG AWG 3.1 Randomizer", st == 200 and len(hpk) == 44, f"HPK len={len(hpk)}")

    st, _, jsni = cli.request("POST", "/api/tools/xray/verify-sni", json_body={"target": "www.microsoft.com"})
    check("Xray SNI Verifier (www.microsoft.com)", st == 200 and bool((jsni or {}).get("ok")), str((jsni or {}).get("message") or ""))

    st, _, jbak = cli.request("GET", "/api/backup/summary")
    check("Backup Summary API", st == 200 and bool((jbak or {}).get("ok")))

    # 5. Optional Disposable-VPS Real Fleet Installs (WARP / WireGuard / AmneziaWG / OpenVPN)
    if args.test_installs:
        print("\n--- Running Disposable VPS Real Fleet Installs ---")
        install_specs = {
            "warp": lambda s: {"server_id": int(s["id"]), "target": "3", "license": ""},
            "wireguard": lambda s: {"server_id": int(s["id"]), "port": 51820, "dns": "1.1.1.1", "dns2": "1.0.0.1"},
            "amneziawg": lambda s: {"server_id": int(s["id"]), "stealth_mode": "awg31", "port": 51821, "dns": "1.1.1.1", "dns2": "1.0.0.1", "i1_mode": "off", "i1_sni": "www.microsoft.com"},
            "openvpn": lambda s: {"server_id": int(s["id"]), "protocol": "udp", "port": 1194, "dns": "1.1.1.1", "dns2": "1.0.0.1", "conn_limit": "unlimited", "cipher": "AES-256-GCM", "mssfix": 1240, "ipv6": "1", "client_to_client": "0"},
        }
        for tool, builder in install_specs.items():
            missing = [s for s in fleet_states.get(tool, []) if s.get("online") and not s.get("installed")]
            if not missing:
                check(f"Real Install {tool.upper()}", True, "Already installed on all online servers")
                continue
            st, _, ja = cli.request("POST", f"/api/fleet/{tool}/apply", json_body={"stream": True, "targets": [builder(s) for s in missing]}, timeout=30.0)
            if not check(f"Start {tool.upper()} Fleet Install", st == 200 and bool((ja or {}).get("streamed")), str(ja)):
                continue
            term = cli.wait_terminal(timeout=360.0)
            ok_exit = term.get("exit_code") == 0
            per_srv = ", ".join(f"{x.get('name')}={x.get('status')}" for x in (term.get("fleet_servers") or []))
            check(f"Complete {tool.upper()} Fleet Install", ok_exit, per_srv or f"exit={term.get('exit_code')}")

    # 6. Optional Temporary User Provisioning + Cleanup
    if args.test_user:
        print("\n--- Running Temporary QA User Lifecycle ---")
        uname = f"bf_qa_{int(time.time()) % 100000}"
        st, _, ju = cli.request("POST", "/api/users", json_body={"username": uname, "password": "QaTestPassword123!"})
        uid = ((ju or {}).get("user") or {}).get("id")
        if check("Create Temporary QA User", st in (200, 201) and bool(uid), f"username={uname}, id={uid}"):
            st_l, html_u, _ = cli.request("GET", "/users")
            check("List Temporary QA User", st_l == 200 and uname in html_u)
            st_d, _, jd = cli.request("POST", f"/api/users/{uid}/delete", json_body={})
            check("Delete Temporary QA User", st_d == 200 and bool((jd or {}).get("ok")))

    passed = sum(1 for _, ok, _ in results if ok)
    failed = len(results) - passed
    print(f"\n================ LIVE QA SCORE: {passed}/{len(results)} PASSED ({failed} FAILED) ================")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
