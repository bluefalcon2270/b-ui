"""Auto-provision Multi-SNI Reality (VLESS+Vision) inbounds & unified 3X-UI v3.12 clients."""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from .geoip import detect_vps_location, format_inbound_remark
from .ports import check_port_conflict, pick_random_free_tcp_port
from .sni_probe import (
    FALLBACK_SNI,
    SNI_PQ_READY,
    benchmark_snis,
    build_scan_pool_for_country,
    select_top_diverse_snis,
    sni_short_name,
)
from .xui_db import DEFAULT_XUI_DB, apply_remark_model_inbound_only, read_xui_settings

MODULE_DIR = Path(__file__).resolve().parent.parent
INSTALL_RESULT_ENV = Path("/etc/x-ui/install-result.env")
XUI_BIN = Path("/usr/local/x-ui/x-ui")


def read_xui_api_token(env_path: Path = INSTALL_RESULT_ENV) -> str:
    """Read `XUI_API_TOKEN` from 3X-UI's install-result.env, or mint one via `/usr/local/x-ui/x-ui setting -getApiToken`."""
    if env_path.is_file():
        try:
            for line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip().removeprefix("export ").strip()
                if k in {"XUI_API_TOKEN", "API_TOKEN"}:
                    tok = v.strip().strip('"').strip("'")
                    if tok:
                        return tok
        except OSError:
            pass

    if XUI_BIN.is_file():
        try:
            res = subprocess.run(
                [str(XUI_BIN), "setting", "-getApiToken"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            for line in (res.stdout or "").splitlines():
                m = re.search(
                    r"(?:token|api\s*token)\s*[:=]\s*([A-Za-z0-9_\-\.]{16,})",
                    line,
                    re.IGNORECASE,
                )
                if m:
                    return m.group(1).strip()
            for line in reversed((res.stdout or "").splitlines()):
                cand = line.strip()
                if re.fullmatch(r"[A-Za-z0-9_\-]{24,128}", cand):
                    return cand
        except Exception:  # noqa: BLE001
            pass

    return ""


def _find_xray_binary() -> str | None:
    bin_dir = Path("/usr/local/x-ui/bin")
    if bin_dir.is_dir():
        for cand in sorted(bin_dir.glob("xray-linux-*")):
            if os.access(cand, os.X_OK):
                return str(cand)
    return shutil.which("xray")


def _generate_reality_keys() -> dict[str, str]:
    """Generate fresh x25519 (and optional post-quantum mldsa65) keys via installed Xray binary."""
    xray_bin = _find_xray_binary()
    priv = ""
    pub = ""
    pq_seed = ""
    pq_verify = ""

    if xray_bin:
        try:
            res = subprocess.run(
                [xray_bin, "x25519"], capture_output=True, text=True, timeout=5, check=False
            )
            for line in (res.stdout or "").splitlines():
                low = line.lower()
                if "private" in low and ":" in line:
                    priv = line.split(":", 1)[1].strip()
                elif ("public" in low or "password" in low) and ":" in line:
                    pub = line.split(":", 1)[1].strip()
        except Exception:  # noqa: BLE001
            pass

        try:
            res_pq = subprocess.run(
                [xray_bin, "mldsa65"], capture_output=True, text=True, timeout=5, check=False
            )
            if res_pq.returncode == 0:
                for line in (res_pq.stdout or "").splitlines():
                    low = line.lower()
                    if "seed" in low and ":" in line:
                        pq_seed = line.split(":", 1)[1].strip()
                    elif "verify" in low and ":" in line:
                        pq_verify = line.split(":", 1)[1].strip()
        except Exception:  # noqa: BLE001
            pass

    return {
        "private_key": priv,
        "public_key": pub,
        "mldsa65_seed": pq_seed,
        "mldsa65_verify": pq_verify,
        "short_id": secrets.token_hex(4),
        "spider_x": "/" + secrets.token_hex(8),
    }


def build_unified_client_payload(
    email: str,
    inbound_ids: list[int],
    traffic_gb: int = 100,
    exp_days: int = 30,
) -> dict[str, Any]:
    """Build a 3X-UI v3.12 unified client payload (`model.Client` + `inboundIds`) with exact Go types."""
    now_ms = int(time.time() * 1000)
    expiry_ms = now_ms + (exp_days * 86400 * 1000) if exp_days > 0 else 0
    total_bytes = traffic_gb * 1024 * 1024 * 1024 if traffic_gb > 0 else 0
    client_uuid = str(uuid.uuid4())
    auth_secret = secrets.token_hex(8)
    return {
        "client": {
            "id": client_uuid,
            "security": "",
            "password": auth_secret,
            "auth": auth_secret,
            "flow": "xtls-rprx-vision",
            "email": email,
            "limitIp": 0,
            "totalGB": total_bytes,
            "expiryTime": expiry_ms,
            "enable": True,
            "tgId": 0,
            "subId": secrets.token_hex(8),
            "comment": "",
            "reset": 0,
        },
        "inboundIds": [int(i) for i in inbound_ids],
    }


def select_best_reality_candidate(
    results: list[dict[str, Any]],
    require_mldsa65: bool = True,
) -> tuple[str, list[str]]:
    """Return the single best Reality candidate (target, serverNames) from scanner results."""
    top = select_top_diverse_snis(results, count=1, prefer_pq_cert_bytes=require_mldsa65)
    if not top:
        return FALLBACK_SNI, [FALLBACK_SNI.split(":")[0]]
    winner = top[0]
    target = str(winner.get("target") or FALLBACK_SNI)
    host = str(winner.get("host") or target.split(":")[0]).strip()
    snames = [s for s in (winner.get("serverNames") or []) if isinstance(s, str) and s.strip()]
    if host and host not in snames:
        snames = [host] + snames
    return target, (snames[:2] if snames else [target.split(":")[0]])


def scan_reality_via_xui(
    opener: urllib.request.OpenerDirector,
    root: str,
    extra_headers: dict[str, str] | None = None,
    targets_csv: str = "",
) -> list[dict[str, Any]]:
    """Invoke 3X-UI v3.12's native `POST /panel/api/server/scanRealityTargets` scanner."""
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
    }
    if extra_headers:
        headers.update(extra_headers)
    body = urllib.parse.urlencode({"targets": targets_csv}).encode("utf-8")
    req = urllib.request.Request(
        f"{root}/panel/api/server/scanRealityTargets",
        data=body,
        headers=headers,
        method="POST",
    )
    try:
        with opener.open(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if data.get("success") and isinstance(data.get("obj"), list):
                return data["obj"]
    except Exception:  # noqa: BLE001
        pass
    return []


def build_reality_inbound_payload(
    port: int,
    sni_target: str,
    keys: dict[str, str],
    remark: str | None = None,
    server_names: list[str] | None = None,
    enable_mldsa65: bool = True,
) -> dict[str, Any]:
    """Build a clean VLESS + Reality + Vision inbound payload named after its short SNI brand."""
    sni_host = sni_target.split(":")[0].strip() or "www.amazon.com"
    dest = sni_target if ":" in sni_target else f"{sni_host}:443"
    snames = server_names if server_names else [sni_host]
    inb_remark = remark or sni_short_name(dest)

    reality_settings: dict[str, Any] = {
        "show": False,
        "xver": 0,
        "dest": dest,
        "target": dest,
        "serverNames": snames,
        "privateKey": keys["private_key"],
        "minClientVer": "",
        "maxClientVer": "",
        "maxTimediff": 0,
        "shortIds": [keys["short_id"]],
        "settings": {
            "publicKey": keys["public_key"],
            "fingerprint": "chrome",
            "serverName": "",
            "spiderX": keys["spider_x"],
        },
    }
    if enable_mldsa65 and keys.get("mldsa65_seed") and keys.get("mldsa65_verify"):
        reality_settings["mldsa65Seed"] = keys["mldsa65_seed"]
        reality_settings["settings"]["mldsa65Verify"] = keys["mldsa65_verify"]

    return {
        "up": 0,
        "down": 0,
        "total": 0,
        "remark": inb_remark,
        "enable": True,
        "expiryTime": 0,
        "listen": "",
        "port": int(port),
        "protocol": "vless",
        "settings": json.dumps(
            {
                "clients": [],
                "decryption": "none",
                "fallbacks": [],
            }
        ),
        "streamSettings": json.dumps(
            {
                "network": "tcp",
                "security": "reality",
                "externalProxy": [],
                "realitySettings": reality_settings,
                "tcpSettings": {
                    "acceptProxyProtocol": False,
                    "header": {"type": "none"},
                },
            }
        ),
        "sniffing": json.dumps(
            {
                "enabled": True,
                "destOverride": ["http", "tls", "quic", "fakedns"],
                "metadataOnly": False,
                "routeOnly": False,
            }
        ),
    }


def _open_xui_session(
    port: int, base_path: str, username: str, password: str, use_https: bool
) -> tuple[urllib.request.OpenerDirector, str, dict[str, str]]:
    cj = http.cookiejar.CookieJar()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(cj),
        urllib.request.HTTPSHandler(context=ctx),
    )

    clean_path = base_path.strip("/")
    prefix_path = f"/{clean_path}" if clean_path else ""
    scheme = "https" if use_https else "http"
    root = f"{scheme}://127.0.0.1:{port}{prefix_path}"
    api_token = read_xui_api_token()

    last_err = ""
    for _ in range(10):
        if api_token:
            headers = {
                "Authorization": f"Bearer {api_token}",
                "Accept": "application/json",
            }
            try:
                req = urllib.request.Request(
                    f"{root}/panel/api/inbounds/list", headers=headers, method="GET"
                )
                with opener.open(req, timeout=5) as resp:
                    payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
                    if payload.get("success") is True:
                        return opener, root, {"Authorization": f"Bearer {api_token}"}
                    last_err = str(payload.get("msg") or "API token rejected")
            except urllib.error.HTTPError as exc:
                last_err = f"HTTP {exc.code} (Bearer): {exc.read().decode('utf-8', errors='ignore')[:160]}"
            except Exception as exc:  # noqa: BLE001
                last_err = str(exc)

        if username and password:
            try:
                body = urllib.parse.urlencode(
                    {"username": username, "password": password}
                ).encode("utf-8")
                req = urllib.request.Request(
                    f"{root}/login",
                    data=body,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                with opener.open(req, timeout=5) as resp:
                    payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
                    if payload.get("success"):
                        return opener, root, {}
                    last_err = str(payload.get("msg") or "Login rejected")
            except urllib.error.HTTPError as exc:
                last_err = f"HTTP {exc.code} (/login): {exc.read().decode('utf-8', errors='ignore')[:160]}"
            except Exception as exc:  # noqa: BLE001
                last_err = str(exc)

        time.sleep(1.0)
    raise RuntimeError(f"Could not authenticate with local 3X-UI API ({root}): {last_err}")


def _post_add_inbound(
    opener: urllib.request.OpenerDirector,
    root: str,
    payload: dict[str, Any],
    extra_headers: dict[str, str] | None = None,
) -> tuple[bool, str, int | None]:
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(
        f"{root}/panel/api/inbounds/add",
        data=body,
        headers=headers,
    )
    try:
        with opener.open(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if data.get("success"):
                obj = data.get("obj")
                inb_id = (
                    int(obj["id"])
                    if isinstance(obj, dict) and str(obj.get("id", "")).isdigit()
                    else None
                )
                return True, str(data.get("msg") or "Created"), inb_id
            return False, str(data.get("msg") or "3X-UI rejected inbound"), None
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}: {exc.read().decode('utf-8', errors='ignore')}", None
    except Exception as exc:  # noqa: BLE001
        return False, str(exc), None


def _post_bulk_create_clients(
    opener: urllib.request.OpenerDirector,
    root: str,
    payloads: list[dict[str, Any]],
    extra_headers: dict[str, str] | None = None,
) -> tuple[bool, str]:
    body = json.dumps(payloads).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(f"{root}/panel/api/clients/bulkCreate", data=body, headers=headers)
    try:
        with opener.open(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if data.get("success"):
                return True, str(data.get("msg") or "Created")
            return False, str(data.get("msg") or "bulkCreate rejected")
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}: {exc.read().decode('utf-8', errors='ignore')[:180]}"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def _post_add_unified_client(
    opener: urllib.request.OpenerDirector,
    root: str,
    payload: dict[str, Any],
    extra_headers: dict[str, str] | None = None,
) -> tuple[bool, str]:
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if extra_headers:
        headers.update(extra_headers)
    for path in ("/panel/api/clients/add", "/panel/api/clients"):
        req = urllib.request.Request(f"{root}{path}", data=body, headers=headers)
        try:
            with opener.open(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                if data.get("success"):
                    return True, str(data.get("msg") or "Created")
                return False, str(data.get("msg") or "3X-UI rejected client")
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="ignore")[:180]
            if exc.code == 404:
                continue
            return False, f"HTTP {exc.code}: {err_body}"
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)
    return False, "Unified client endpoint unavailable"


def _pick_unique_tcp_port(preferred: int | None, used_ports: set[int]) -> int:
    if (
        preferred is not None
        and preferred not in used_ports
        and check_port_conflict("tcp", preferred) is None
    ):
        used_ports.add(preferred)
        return preferred
    for _ in range(80):
        cand = pick_random_free_tcp_port()
        if cand not in used_ports:
            used_ports.add(cand)
            return cand
    return pick_random_free_tcp_port()


def parse_reality_ports(raw: str | int | None) -> list[int]:
    """Parse one or more TCP ports separated by commas, spaces, semicolons, pipes, or newlines."""
    if raw is None:
        return []
    text = str(raw).strip()
    if not text or text.lower() in {"auto", "random"}:
        return []
    out: list[int] = []
    seen: set[int] = set()
    for part in re.split(r"[\s,;|]+", text):
        tok = part.strip()
        if not tok or tok.lower() in {"auto", "random"}:
            continue
        if tok.isdigit():
            pv = int(tok)
            if 1 <= pv <= 65535 and pv not in seen:
                seen.add(pv)
                out.append(pv)
    return out


def _parse_custom_snis(raw_csv: str) -> list[str]:
    """Parse one or more SNI targets separated by commas, spaces, semicolons, pipes, or newlines."""
    out: list[str] = []
    seen: set[str] = set()
    for part in re.split(r"[\s,;|]+", raw_csv or ""):
        tok = re.sub(r"^https?://", "", part.strip(), flags=re.IGNORECASE).split("/", 1)[0].strip()
        if not tok or tok.lower() == "auto":
            continue
        if ":" not in tok:
            tok = f"{tok}:443"
        low = tok.lower()
        if low not in seen:
            seen.add(low)
            out.append(tok)
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Provision Multi-SNI Reality inbounds & unified 3X-UI v3.12 clients."
    )
    parser.add_argument("--username", default="admin")
    parser.add_argument("--password", default="admin")
    parser.add_argument("--reality-count", type=int, default=5)
    parser.add_argument("--reality-port", type=str, default="443")
    parser.add_argument("--reality-snis", default="auto")
    parser.add_argument("--prefix", default="User")
    parser.add_argument("--count", type=int, default=5)
    parser.add_argument("--traffic-gb", type=int, default=100)
    parser.add_argument("--exp-days", type=int, default=30)
    args = parser.parse_args(argv)

    xui_st = read_xui_settings(DEFAULT_XUI_DB)
    if not xui_st["is_installed"]:
        print("[✖] 3X-UI database not found at /etc/x-ui/x-ui.db.")
        return 1

    applied_rm = apply_remark_model_inbound_only(DEFAULT_XUI_DB)
    print(f"[✔] Set 3X-UI remarkTemplate to '{applied_rm}'.")

    want_inbounds = max(0, min(10, int(args.reality_count)))
    if want_inbounds == 0:
        return 0

    use_https = bool(
        xui_st["cert_file"] and xui_st["key_file"] and Path(xui_st["cert_file"]).is_file()
    )
    try:
        opener, root, auth_headers = _open_xui_session(
            xui_st["port"], xui_st["web_base_path"], args.username, args.password, use_https
        )
    except RuntimeError as exc:
        print(f"[✖] {exc}")
        return 1

    geo = detect_vps_location()
    if geo.get("flag") or geo.get("city") or geo.get("country"):
        loc_parts = [p for p in (geo.get("city"), geo.get("country")) if p]
        print(f"[✔] Detected VPS location: {geo.get('flag', '')} {', '.join(loc_parts)}".strip())

    raw_snis = (args.reality_snis or "auto").strip()
    targets_to_create: list[dict[str, Any]] = []

    if raw_snis.lower() in {"", "auto"}:
        scan_pool = build_scan_pool_for_country(geo.get("country_code", ""), max_targets=20)
        print(
            f"[*] Scanning {len(scan_pool)} regional & global Reality SNIs via 3X-UI scanner to pick Top {want_inbounds} diverse SNIs..."
        )
        scan_rows = scan_reality_via_xui(opener, root, auth_headers, targets_csv=",".join(scan_pool))
        if scan_rows:
            for idx, row in enumerate(scan_rows, 1):
                st = "OK" if row.get("feasible") else "NO"
                curve = str(row.get("curveID") or "-")
                cbytes = int(row.get("certChainBytes") or 0)
                lat = row.get("latencyMs")
                lat_s = f"{lat} ms" if lat is not None else "timeout"
                print(
                    f"    {idx:2d}. [{st}] {str(row.get('target') or ''):<26} "
                    f"TLS {row.get('tlsVersion') or '-':<3} {str(row.get('alpn') or '-'):<4} "
                    f"{curve:<15} {cbytes:>5} B  {lat_s}"
                )
            targets_to_create = select_top_diverse_snis(
                scan_rows, count=want_inbounds, prefer_pq_cert_bytes=True
            )
        else:
            print("[*] Falling back to parallel TLS 1.3 + h2 probe...")
            py_rows = benchmark_snis(candidates=scan_pool)
            targets_to_create = select_top_diverse_snis(
                py_rows, count=want_inbounds, prefer_pq_cert_bytes=True
            )
    else:
        custom_list = _parse_custom_snis(raw_snis)
        # Scan custom targets via 3X-UI to verify certChainBytes & serverNames while preserving user order
        scanned_map: dict[str, dict[str, Any]] = {}
        scan_rows = scan_reality_via_xui(opener, root, auth_headers, targets_csv=",".join(custom_list))
        for r in scan_rows:
            t_key = str(r.get("target") or "").strip().lower()
            if t_key:
                scanned_map[t_key] = r
        for tok in custom_list[:want_inbounds]:
            row = scanned_map.get(tok.lower())
            if row:
                targets_to_create.append(row)
            else:
                host = tok.split(":")[0].strip()
                targets_to_create.append(
                    {
                        "target": tok,
                        "host": host,
                        "serverNames": [host],
                        "certChainBytes": 0,
                        "feasible": True,
                    }
                )
        # Auto-fill remaining slots if the user provided fewer SNIs than want_inbounds
        if len(targets_to_create) < want_inbounds:
            needed = want_inbounds - len(targets_to_create)
            existing_hosts = {
                str(e.get("host") or str(e.get("target") or "").split(":")[0]).strip().lower()
                for e in targets_to_create
            }
            scan_pool = build_scan_pool_for_country(geo.get("country_code", ""), max_targets=20)
            print(f"[*] Auto-filling {needed} remaining Reality SNI(s) from scan pool...")
            fill_rows = scan_reality_via_xui(opener, root, auth_headers, targets_csv=",".join(scan_pool))
            if not fill_rows:
                fill_rows = benchmark_snis(candidates=scan_pool)
            picked = select_top_diverse_snis(
                fill_rows, count=want_inbounds + len(targets_to_create), prefer_pq_cert_bytes=True
            )
            for cand in picked:
                if len(targets_to_create) >= want_inbounds:
                    break
                ch = str(cand.get("host") or str(cand.get("target") or "").split(":")[0]).strip().lower()
                if ch and ch not in existing_hosts:
                    existing_hosts.add(ch)
                    targets_to_create.append(cand)

    created_inbound_ids: list[int] = []
    created_labels: list[str] = []
    preferred_ports = parse_reality_ports(args.reality_port)
    used_ports: set[int] = set()
    if xui_st.get("port"):
        try:
            used_ports.add(int(xui_st["port"]))
        except (TypeError, ValueError):
            pass
    used_remarks: set[str] = set()

    for idx, entry in enumerate(targets_to_create, 1):
        target = str(entry.get("target") or FALLBACK_SNI).strip()
        host = str(entry.get("host") or target.split(":")[0]).strip()
        snames = [s for s in (entry.get("serverNames") or []) if isinstance(s, str) and s.strip()]
        if host and host not in snames:
            snames = [host] + snames
        snames = snames[:2] if snames else [host]

        cbytes = int(entry.get("certChainBytes") or 0)
        # Xray-core ML-DSA-65 requires certChainBytes >= 3500 B; skip pqv on small-cert targets
        allow_pq = (cbytes >= 3500) if cbytes > 0 else bool(SNI_PQ_READY.get(host.lower(), True))

        # Format remark as `Flag City - Brand` (e.g. `🇱🇻 Riga - Google`)
        base_remark = format_inbound_remark(sni_short_name(target), geo)
        remark = base_remark
        suffix = 2
        while remark.lower() in used_remarks:
            remark = f"{base_remark} {suffix}"
            suffix += 1
        used_remarks.add(remark.lower())

        # Assign user-supplied ports in order; remaining (or busy) inbounds get random free TCP ports
        preferred_port = preferred_ports[idx - 1] if (idx - 1) < len(preferred_ports) else None
        port = _pick_unique_tcp_port(preferred_port, used_ports)
        if preferred_port is not None and port != preferred_port:
            print(f"[!] Requested TCP port {preferred_port} unavailable — assigned random free port {port}.")

        keys = _generate_reality_keys()
        if not keys["private_key"] or not keys["public_key"]:
            print(f"[✖] Could not generate x25519 keys for '{remark}'.")
            continue

        payload = build_reality_inbound_payload(
            port=port,
            sni_target=target,
            keys=keys,
            remark=remark,
            server_names=snames,
            enable_mldsa65=allow_pq,
        )
        ok, msg, inb_id = _post_add_inbound(opener, root, payload, auth_headers)
        if ok:
            pq_tag = "ML-DSA-65" if (allow_pq and keys.get("mldsa65_seed")) else "x25519"
            print(f"[✔] Created inbound '{remark}' (TCP :{port}, SNI {target}, {pq_tag}).")
            if inb_id is not None:
                created_inbound_ids.append(inb_id)
                created_labels.append(remark)
            if shutil.which("ufw"):
                subprocess.run(
                    ["ufw", "allow", f"{port}/tcp"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
        else:
            print(f"[✖] Failed to create '{remark}' ({target}): {msg}")

    # Create ONE unified set of clients attached to ALL created Reality inbounds via atomic bulkCreate
    if created_inbound_ids and args.count > 0:
        attached_str = ", ".join(created_labels)
        print(
            f"[*] Creating {args.count} unified client(s) ({args.prefix}1..{args.prefix}{args.count}) "
            f"attached to [{attached_str}]..."
        )
        payloads = [
            build_unified_client_payload(
                email=f"{args.prefix}{i}",
                inbound_ids=created_inbound_ids,
                traffic_gb=args.traffic_gb,
                exp_days=args.exp_days,
            )
            for i in range(1, max(1, args.count) + 1)
        ]
        gb_txt = f"{args.traffic_gb} GB" if args.traffic_gb > 0 else "Unlimited"
        d_txt = f"{args.exp_days}d" if args.exp_days > 0 else "Unlimited"

        b_ok, b_msg = _post_bulk_create_clients(opener, root, payloads, auth_headers)
        if b_ok:
            print(
                f"[✔] Created {len(payloads)} unified client(s) attached to {len(created_inbound_ids)} "
                f"Reality inbounds ({gb_txt}, {d_txt}, xtls-rprx-vision)."
            )
        else:
            print(f"[!] bulkCreate fallback ({b_msg}) — creating clients individually...")
            created_users = 0
            for c_payload in payloads:
                c_ok, c_msg = _post_add_unified_client(opener, root, c_payload, auth_headers)
                if c_ok:
                    created_users += 1
                else:
                    print(f"  [!] Could not create unified client '{c_payload['client']['email']}': {c_msg}")
            if created_users > 0:
                print(
                    f"[✔] Created {created_users} unified client(s) attached to {len(created_inbound_ids)} "
                    f"Reality inbounds ({gb_txt}, {d_txt}, xtls-rprx-vision)."
                )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
