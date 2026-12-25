#!/usr/bin/env python3
"""Zero-dependency Real-Chrome (CDP) Desktop + Mobile UI Smoke Audit for BlueFalcon UI.

Runs locally (Windows/macOS/Linux) and in GitHub Actions Ubuntu CI using system Chrome/Chromium.
Checks every admin page + User Portal across Desktop (1440x900) and Mobile (390x844) in both
Fresh Uninstalled and All-Installed states for:
  - Zero uncaught JS exceptions
  - Zero console.error messages
  - Zero HTTP 4xx/5xx responses (including /favicon.ico)
  - Zero Plugin Isolation crashes
  - Zero mobile horizontal scroll overflow
  - Interactive checks: Login eye toggle, sub-tabs, Fleet modals, AmneziaWG Randomize All, Dark/Light toggle
"""

from __future__ import annotations

import base64
import json
import logging
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from werkzeug.serving import make_server

from app import create_app
from app.cluster import create_server
from app.db import create_or_update_admin, set_setting


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _find_chrome() -> str:
    env_bin = os.environ.get("BF_CHROME_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    for cand in (
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ):
        if Path(cand).is_file():
            return cand
    raise RuntimeError("No local Chrome/Chromium/Edge binary found (set BF_CHROME_BIN).")


class CDPClient:
    """Minimal pure-Python RFC 6455 WebSocket client for Chrome DevTools Protocol."""

    def __init__(self, ws_url: str):
        assert ws_url.startswith("ws://")
        rest = ws_url[5:]
        host_port, path = rest.split("/", 1)
        path = "/" + path
        host, port_s = host_port.split(":")
        self.sock = socket.create_connection((host, int(port_s)), timeout=15.0)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("WebSocket handshake failed")
            buf += chunk
        self._buf = buf.split(b"\r\n\r\n", 1)[1]
        self._id = 0
        self.events: list[dict] = []

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("WebSocket closed")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        n = len(payload)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", n))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def _recv_msg(self) -> dict | None:
        while True:
            b1, b2 = self._recv_exact(2)
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask = self._recv_exact(4) if masked else b""
            data = self._recv_exact(length)
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:
                return None
            if opcode == 0x9:
                continue
            if opcode == 0x1:
                return json.loads(data.decode("utf-8"))

    def send(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        cid = self._id
        self._send_text(json.dumps({"id": cid, "method": method, "params": params or {}}))
        while True:
            msg = self._recv_msg()
            if msg is None:
                raise RuntimeError("CDP closed")
            if msg.get("id") == cid:
                return msg
            if "method" in msg:
                self.events.append(msg)

    def drain_events(self, wait_s: float = 0.5) -> None:
        deadline = time.time() + wait_s
        while time.time() < deadline:
            rem = max(0.02, deadline - time.time())
            self.sock.settimeout(rem)
            try:
                msg = self._recv_msg()
                if msg and "method" in msg:
                    self.events.append(msg)
            except (socket.timeout, TimeoutError):
                break
        self.sock.settimeout(15.0)

    def eval_js(self, expr: str):
        res = self.send("Runtime.evaluate", {"expression": expr, "returnByValue": True, "awaitPromise": True})
        val = (res.get("result") or {}).get("result") or {}
        if "exceptionDetails" in (res.get("result") or {}):
            raise RuntimeError(f"JS eval error: {res['result']['exceptionDetails']}")
        return val.get("value")

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _seed_installed_modules(mroot: Path, all_installed: bool) -> None:
    src_engines = REPO_ROOT / "engines"
    for eng in ("essentials", "warp", "telegram", "openvpn", "wireguard", "amneziawg", "xray"):
        dst = mroot / eng
        if (src_engines / eng).is_dir():
            shutil.copytree(src_engines / eng, dst, dirs_exist_ok=True)
        data_dir = dst / "data"
        if data_dir.is_dir():
            shutil.rmtree(data_dir, ignore_errors=True)
        data_dir.mkdir(parents=True, exist_ok=True)
        if all_installed or eng == "essentials":
            (data_dir / ".installed").write_text("", encoding="utf-8")


def _start_flask(tmp_dir: Path, all_installed: bool):
    for mod_k in [k for k in list(sys.modules) if k.startswith("bf_") and "_core" in k]:
        sys.modules.pop(mod_k, None)
    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    mroot = tmp_dir / "engines"
    mroot.mkdir(parents=True, exist_ok=True)
    _seed_installed_modules(mroot, all_installed=all_installed)
    db_path = tmp_dir / "panel.db"
    app = create_app(
        {
            "TESTING": True,
            "BF_CSRF_ENABLED": True,
            "BF_DB_PATH": str(db_path),
            "BF_DEPLOY_LOG": str(tmp_dir / "deploy.log"),
            "BF_MODULES_ROOT": str(mroot),
            "BF_BIN_DIR": str(tmp_dir / "bin"),
            "BF_CATALOG_FETCH_ENABLED": False,
        }
    )
    create_or_update_admin(db_path, "admin", "secret123")
    set_setting(db_path, "server_name", "paris-2026-12-21")
    set_setting(db_path, "portal_enabled", "1")
    set_setting(db_path, "portal_path", "portal")
    create_server(
        db_path,
        {
            "name": "\U0001f1f1\U0001f1fb Riga 01",
            "host": "46.8.230.173",
            "panel_port": 2020,
            "cluster_token": "tok_mock_riga_01",
            "server_type": "subserver",
            "country": "Latvia",
            "country_code": "LV",
            "city": "Riga",
            "region": "Europe",
        },
    )
    if all_installed:
        from app.routes.cluster_api import (
            apply_local_amneziawg_config,
            apply_local_openvpn_config,
            apply_local_warp_config,
            apply_local_wireguard_config,
        )
        from app.unified_users import create_unified_user

        cfg = dict(app.config)
        apply_local_openvpn_config({"protocol": "udp", "port": 1194, "dns": "1.1.1.1", "dns2": "1.0.0.1"}, mroot, cfg)
        apply_local_wireguard_config({"port": 51820, "dns": "1.1.1.1", "dns2": "1.0.0.1"}, mroot, cfg)
        apply_local_amneziawg_config({"port": 51821, "dns": "1.1.1.1", "dns2": "1.0.0.1", "stealth_mode": "awg31"}, mroot, cfg)
        apply_local_warp_config({"target": "3", "license": ""}, mroot, cfg)
        from engines.xray.core import db as xdb_mod
        xdb_path = mroot / "xray" / "data" / "xray.db"
        xdb_mod.init_db(xdb_path)
        xdb_mod.create_inbound({"remark": "Paris - Microsoft", "port": 443, "dest": "www.microsoft.com:443", "snis": "www.microsoft.com"}, db_path=xdb_path)
        create_unified_user(
            db_path,
            app.extensions["bluefalcon"]["unified_adapter"],
            username="demo_user",
            password="password123",
            protocols=["openvpn", "wireguard", "amneziawg", "xray"],
        )

    port = _find_free_port()
    srv = make_server("127.0.0.1", port, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{port}"


def _launch_chrome(user_data: Path):
    chrome = _find_chrome()
    cdp_port = _find_free_port()
    flags = [
        chrome,
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        f"--remote-debugging-port={cdp_port}",
        f"--user-data-dir={user_data}",
        "about:blank",
    ]
    if os.name == "posix":
        flags.insert(1, "--no-sandbox")
        flags.insert(2, "--disable-dev-shm-usage")
    proc = subprocess.Popen(flags, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ws_url = ""
    for _ in range(60):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json", timeout=1.0) as resp:
                tabs = json.loads(resp.read().decode("utf-8"))
                page_tab = next((t for t in tabs if t.get("type") == "page" and t.get("webSocketDebuggerUrl")), None)
                if page_tab:
                    ws_url = page_tab["webSocketDebuggerUrl"]
                    break
        except Exception:
            time.sleep(0.15)
    if not ws_url:
        proc.terminate()
        raise RuntimeError("Chrome CDP did not start")
    return proc, CDPClient(ws_url)


OVERFLOW_JS = """(() => {
    const docW = document.documentElement.scrollWidth;
    const winW = window.innerWidth;
    if (docW <= winW + 2) return { overflow: false, docW, winW, offenders: [] };
    const offenders = [];
    for (const el of document.querySelectorAll('*')) {
        const st = getComputedStyle(el);
        if (st.display === 'none' || st.visibility === 'hidden') continue;
        const r = el.getBoundingClientRect();
        if (r.width > 0 && r.right > winW + 2) {
            const tag = el.tagName.toLowerCase();
            const id = el.id ? '#' + el.id : '';
            const cls = (typeof el.className === 'string' && el.className.trim()) ? '.' + el.className.trim().split(/\\s+/).slice(0,2).join('.') : '';
            offenders.push(`${tag}${id}${cls} (right=${Math.round(r.right)} > ${winW})`);
            if (offenders.length >= 6) break;
        }
    }
    return { overflow: true, docW, winW, offenders };
})()"""


def _collect_event_errors(cdp: CDPClient) -> tuple[list[str], list[str], list[str]]:
    page_errs, console_errs, http_errs = [], [], []
    for ev in cdp.events:
        m = ev.get("method")
        p = ev.get("params") or {}
        if m == "Runtime.exceptionThrown":
            det = p.get("exceptionDetails") or {}
            txt = det.get("text") or ""
            desc = (det.get("exception") or {}).get("description") or ""
            page_errs.append(f"{txt} {desc}".strip()[:240])
        elif m == "Runtime.consoleAPICalled" and p.get("type") == "error":
            args = [str(a.get("value") or a.get("description") or "") for a in (p.get("args") or [])]
            msg = " ".join(args).strip()
            if msg and "ERR_NAME_NOT_RESOLVED" not in msg and "fonts.g" not in msg:
                console_errs.append(msg[:240])
        elif m == "Network.responseReceived":
            r = p.get("response") or {}
            st = int(r.get("status") or 200)
            url = str(r.get("url") or "")
            if st >= 400 and "127.0.0.1" in url and "/api/cluster/" not in url:
                http_errs.append(f"HTTP {st} {url}")
    cdp.events.clear()
    return page_errs, console_errs, http_errs


def _goto(cdp: CDPClient, url: str, wait_s: float = 0.65) -> None:
    cdp.events.clear()
    cdp.send("Page.navigate", {"url": url})
    cdp.drain_events(wait_s)
    for _ in range(25):
        if cdp.eval_js("document.readyState") == "complete":
            break
        cdp.drain_events(0.15)
    cdp.drain_events(0.45)


def run_scenario(label: str, all_installed: bool) -> list[dict]:
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"bf_smoke_{label}_"))
    srv, base_url = _start_flask(tmp_dir, all_installed=all_installed)
    issues: list[dict] = []

    pages_to_visit = [
        "/dashboard",
        "/users",
        "/servers",
        "/essentials/",
        "/warp/",
        "/telegram/",
        "/openvpn/",
        "/wireguard/",
        "/amneziawg/",
        "/xray/",
        "/preferences",
    ]

    try:
        for vp_name, w, h, mobile in [("desktop", 1440, 900, False), ("mobile", 390, 844, True)]:
            ud = tmp_dir / f"chrome_{vp_name}"
            ud.mkdir(exist_ok=True)
            proc, cdp = _launch_chrome(ud)
            try:
                cdp.send("Page.enable")
                cdp.send("Runtime.enable")
                cdp.send("Network.enable")
                cdp.send("Emulation.setDeviceMetricsOverride", {"width": w, "height": h, "deviceScaleFactor": 1, "mobile": mobile})

                # 1. Admin Login + password eye toggle
                _goto(cdp, f"{base_url}/login", 0.65)
                pe, ce, he = _collect_event_errors(cdp)
                if pe or ce or he:
                    issues.append({"scenario": label, "vp": vp_name, "page": "/login", "type": "ERRORS", "detail": {"page": pe, "console": ce, "http": he}})
                if mobile:
                    ov = cdp.eval_js(OVERFLOW_JS)
                    if ov and ov.get("overflow"):
                        issues.append({"scenario": label, "vp": vp_name, "page": "/login", "type": "OVERFLOW", "detail": ov})

                eye_ok = cdp.eval_js("""(() => {
                    const btn = document.querySelector('.bf-auth-eye');
                    const inp = document.getElementById('login-pass');
                    if (!btn || !inp) return 'missing';
                    btn.click(); const t1 = inp.type; btn.click();
                    return t1 === 'text' && inp.type === 'password' ? 'ok' : 'bad';
                })()""")
                if eye_ok != "ok":
                    issues.append({"scenario": label, "vp": vp_name, "page": "/login", "type": "LOGIN_EYE", "detail": eye_ok})

                cdp.eval_js("""(() => {
                    document.getElementById('login-user').value = 'admin';
                    document.getElementById('login-pass').value = 'secret123';
                    document.getElementById('login-submit-btn').click();
                })()""")
                cdp.drain_events(1.1)
                if "/dashboard" not in (cdp.eval_js("window.location.href") or ""):
                    issues.append({"scenario": label, "vp": vp_name, "page": "/login", "type": "LOGIN_FAIL", "detail": "Did not reach /dashboard"})

                # 2. All admin pages
                for path in pages_to_visit:
                    _goto(cdp, f"{base_url}{path}", 0.6)
                    body_txt = cdp.eval_js("document.body ? document.body.innerText : ''") or ""
                    if "Plugin Isolation Warning" in body_txt or "failed to load" in body_txt:
                        issues.append({"scenario": label, "vp": vp_name, "page": path, "type": "PLUGIN_CRASH", "detail": body_txt[:260]})

                    if mobile:
                        ov = cdp.eval_js(OVERFLOW_JS)
                        if ov and ov.get("overflow"):
                            issues.append({"scenario": label, "vp": vp_name, "page": path, "type": "OVERFLOW", "detail": ov})
                    else:
                        cdp.eval_js("""(() => {
                            const tabs = Array.from(document.querySelectorAll('.bf-subtab')).filter(el => el.offsetParent !== null);
                            for (const t of tabs.slice(0, 6)) t.click();
                            if (tabs[0]) tabs[0].click();
                        })()""")
                        cdp.drain_events(0.25)

                        if path == "/amneziawg/":
                            res_awg = cdp.eval_js("""(async () => {
                                if (typeof openAwgModal !== 'function') return 'no-openAwgModal';
                                openAwgModal([0]);
                                const adv = document.getElementById('awg-tab-advanced');
                                if (adv) adv.click();
                                if (typeof rollAwgStealth === 'function') await rollAwgStealth('all');
                                const hpk = (document.getElementById('awg-hpk')?.value || '').trim();
                                const h1 = (document.getElementById('awg-h1')?.value || '').trim();
                                if (typeof closeAwgModal === 'function') closeAwgModal();
                                return (hpk.length >= 40 && h1.includes('-')) ? 'ok' : ('bad:hpk=' + hpk.length + ',h1=' + h1);
                            })()""")
                            if res_awg != "ok":
                                issues.append({"scenario": label, "vp": vp_name, "page": path, "type": "AWG_MODAL_RAND", "detail": res_awg})
                        elif path == "/openvpn/":
                            if cdp.eval_js("(() => { if (typeof openOvpnModal==='function') { openOvpnModal([0]); closeOvpnModal(); return 'ok'; } return 'missing'; })()") != "ok":
                                issues.append({"scenario": label, "vp": vp_name, "page": path, "type": "MODAL_FAIL", "detail": "openOvpnModal"})
                        elif path == "/wireguard/":
                            if cdp.eval_js("(() => { if (typeof openWgModal==='function') { openWgModal([0]); closeWgModal(); return 'ok'; } return 'missing'; })()") != "ok":
                                issues.append({"scenario": label, "vp": vp_name, "page": path, "type": "MODAL_FAIL", "detail": "openWgModal"})
                        elif path == "/warp/":
                            if cdp.eval_js("(() => { if (typeof openWarpModal==='function') { openWarpModal([0]); closeWarpModal(); return 'ok'; } return 'missing'; })()") != "ok":
                                issues.append({"scenario": label, "vp": vp_name, "page": path, "type": "MODAL_FAIL", "detail": "openWarpModal"})
                        elif path == "/users":
                            u_ok = cdp.eval_js("""(() => {
                                openUniAddModal();
                                const aOpen = !document.getElementById('uni-add-modal')?.classList.contains('hidden');
                                closeUniAddModal();
                                const uid = Number(document.querySelector('.uni-row-chk')?.value || 0);
                                let eOpen = true, bOpen = true;
                                if (uid > 0) {
                                    openUniEditModal(uid);
                                    eOpen = !document.getElementById('uni-edit-modal')?.classList.contains('hidden');
                                    closeUniEditModal();
                                    document.querySelectorAll('.uni-row-chk').forEach(c => c.checked = true);
                                    syncUniSelection();
                                    openUniBulkEditModal();
                                    bOpen = !document.getElementById('uni-bulk-edit-modal')?.classList.contains('hidden');
                                    closeUniBulkEditModal();
                                }
                                return (aOpen && eOpen && bOpen) ? 'ok' : `bad:a=${aOpen},e=${eOpen},b=${bOpen}`;
                            })()""")
                            if u_ok != "ok":
                                issues.append({"scenario": label, "vp": vp_name, "page": path, "type": "USERS_MODAL_FAIL", "detail": u_ok})
                        elif path == "/servers":
                            s_ok = cdp.eval_js("""(() => {
                                openAddServersModal();
                                const a = !document.getElementById('srv-add-modal')?.classList.contains('hidden');
                                closeAddServersModal();
                                openSshKeysModal();
                                const k = !document.getElementById('srv-ident-modal')?.classList.contains('hidden');
                                closeSshKeysModal();
                                return (a && k) ? 'ok' : `bad:a=${a},k=${k}`;
                            })()""")
                            if s_ok != "ok":
                                issues.append({"scenario": label, "vp": vp_name, "page": path, "type": "SERVERS_MODAL_FAIL", "detail": s_ok})
                        elif path == "/xray/" and all_installed:
                            x_ok = cdp.eval_js("""(() => {
                                if (typeof openXrayInboundModal !== 'function') return 'missing';
                                openXrayInboundModal(null);
                                const o = !document.getElementById('xinb-modal')?.classList.contains('hidden');
                                if (typeof closeXrayInboundModal === 'function') closeXrayInboundModal();
                                return o ? 'ok' : 'not-opened';
                            })()""")
                            if x_ok != "ok":
                                issues.append({"scenario": label, "vp": vp_name, "page": path, "type": "XRAY_MODAL_FAIL", "detail": x_ok})
                        elif path == "/dashboard":
                            cdp.eval_js("(() => { if (typeof toggleColorMode==='function') { toggleColorMode(); toggleColorMode(); } })()")
                            cdp.drain_events(0.25)

                    pe, ce, he = _collect_event_errors(cdp)
                    if pe or ce or he:
                        issues.append({"scenario": label, "vp": vp_name, "page": path, "type": "RUNTIME_ERR", "detail": {"page": pe, "console": ce, "http": he}})

                # 3. User Portal Login (+ Portal Home when demo_user exists)
                _goto(cdp, f"{base_url}/portal/login", 0.55)
                pe, ce, he = _collect_event_errors(cdp)
                if pe or ce or he:
                    issues.append({"scenario": label, "vp": vp_name, "page": "/portal/login", "type": "RUNTIME_ERR", "detail": {"page": pe, "console": ce, "http": he}})
                if mobile:
                    ov = cdp.eval_js(OVERFLOW_JS)
                    if ov and ov.get("overflow"):
                        issues.append({"scenario": label, "vp": vp_name, "page": "/portal/login", "type": "OVERFLOW", "detail": ov})

                if all_installed:
                    cdp.eval_js("""(() => {
                        const u = document.getElementById('p-user');
                        const p = document.getElementById('p-pass');
                        const b = document.getElementById('p-submit-btn') || document.querySelector('button[type="submit"]');
                        if (u && p && b) { u.value = 'demo_user'; p.value = 'password123'; b.click(); }
                    })()""")
                    cdp.drain_events(1.0)
                    pe2, ce2, he2 = _collect_event_errors(cdp)
                    if pe2 or ce2 or he2:
                        issues.append({"scenario": label, "vp": vp_name, "page": "/portal/home", "type": "RUNTIME_ERR", "detail": {"page": pe2, "console": ce2, "http": he2}})
                    if mobile:
                        ov = cdp.eval_js(OVERFLOW_JS)
                        if ov and ov.get("overflow"):
                            issues.append({"scenario": label, "vp": vp_name, "page": "/portal/home", "type": "OVERFLOW", "detail": ov})

            finally:
                cdp.close()
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()
    finally:
        srv.shutdown()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return issues


def main() -> int:
    print(f"Running BlueFalcon UI Chrome Smoke Audit ({_find_chrome()})")
    all_issues: list[dict] = []
    for label, installed in [("fresh_uninstalled", False), ("all_installed", True)]:
        print(f"  -> Scenario: {label} (Desktop 1440x900 + Mobile 390x844)")
        iss = run_scenario(label, all_installed=installed)
        all_issues.extend(iss)
        print(f"     {len(iss)} issue(s)")

    if not all_issues:
        print("[OK] ZERO ISSUES across Desktop + Mobile (Fresh + Installed + User Portal)!")
        return 0

    print("\n[FAIL] Browser Smoke Audit found issues:")
    for i, it in enumerate(all_issues, 1):
        print(f"  {i}. [{it['scenario']} | {it['vp']} | {it['page']}] {it['type']}: {it['detail']}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
