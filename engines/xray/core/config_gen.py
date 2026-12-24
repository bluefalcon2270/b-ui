"""Xray-core config.json renderer, VLESS URI generator, and subscription builder."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

from .db import is_inbound_allowed


def build_xray_config(
    settings: dict[str, Any],
    inbounds: list[dict[str, Any]],
    active_users: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a complete, validated Xray-core configuration JSON."""
    stats_port = int(settings.get("stats_port") or 10085)

    cfg_inbounds: list[dict[str, Any]] = [
        {
            "tag": "api",
            "listen": "127.0.0.1",
            "port": stats_port,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1"},
        }
    ]

    for inb in inbounds:
        if not int(inb.get("enabled", 1)):
            continue
        transport = str(inb.get("transport") or "raw").lower()
        security = str(inb.get("security") or "reality").lower()
        flow = str(inb.get("flow") or "") if transport == "raw" else ""

        inb_key = f"local:{inb['id']}"
        clients = []
        for u in active_users:
            if not is_inbound_allowed(u, inb_key):
                continue
            c_obj: dict[str, Any] = {
                "id": str(u["uuid"]),
                "email": str(u["system_name"]),
                "level": 0,
            }
            if flow:
                c_obj["flow"] = flow
            clients.append(c_obj)

        decryption = str(inb.get("vless_decryption") or "none").strip() or "none"
        stream_settings: dict[str, Any] = {
            "network": "xhttp" if transport == "xhttp" else "raw",
            "security": security,
        }

        if transport == "xhttp":
            stream_settings["xhttpSettings"] = {
                "path": str(inb.get("xhttp_path") or "/api"),
                "mode": str(inb.get("xhttp_mode") or "auto"),
            }

        if security == "reality":
            snis = inb.get("sni_list") or [s for s in str(inb.get("snis") or "").split(",") if s]
            dest = str(inb.get("dest") or "www.microsoft.com:443")
            if not snis:
                snis = [dest.split(":")[0]]
            short_ids = [str(inb.get("short_id") or "").strip()]
            short_ids = [s for s in short_ids if s] or [""]
            reality_obj: dict[str, Any] = {
                "show": False,
                "target": dest,
                "xver": 0,
                "serverNames": snis,
                "privateKey": str(inb.get("private_key") or ""),
                "shortIds": short_ids,
            }
            if int(inb.get("mldsa65_enabled") or 0) and str(inb.get("mldsa65_seed") or "").strip():
                reality_obj["mldsa65Seed"] = str(inb["mldsa65_seed"]).strip()
            stream_settings["realitySettings"] = reality_obj
        elif security == "tls":
            cert_path = str(inb.get("tls_cert_path") or "").strip()
            key_path = str(inb.get("tls_key_path") or "").strip()
            tls_obj: dict[str, Any] = {"alpn": ["h2", "http/1.1"]}
            if cert_path and key_path:
                tls_obj["certificates"] = [
                    {"certificateFile": cert_path, "keyFile": key_path}
                ]
            stream_settings["tlsSettings"] = tls_obj

        inb_obj: dict[str, Any] = {
            "tag": f"inbound-{inb['id']}",
            "listen": "0.0.0.0",
            "port": int(inb["port"]),
            "protocol": "vless",
            "settings": {
                "clients": clients,
                "decryption": decryption,
            },
            "streamSettings": stream_settings,
            "sniffing": {
                "enabled": bool(int(inb.get("sniffing", 1))),
                "destOverride": ["http", "tls", "quic", "fakedns"],
                "metadataOnly": False,
                "routeOnly": False,
            },
        }
        cfg_inbounds.append(inb_obj)

    warp_on = bool(int(settings.get("warp_outbound") or 0))
    warp_iface_up = Path("/sys/class/net/wgcf").exists()
    sockopt: dict[str, Any] = {"domainStrategy": "UseIP"}
    if not warp_on and warp_iface_up:
        # Bypass active WARP interface when WARP outbound is OFF
        sockopt["mark"] = 51820
    outbounds: list[dict[str, Any]] = [
        {
            "tag": "direct",
            "protocol": "freedom",
            "settings": {},
            "streamSettings": {"sockopt": sockopt},
        },
        {"tag": "block", "protocol": "blackhole", "settings": {}},
    ]

    rules: list[dict[str, Any]] = [
        {"type": "field", "inboundTag": ["api"], "outboundTag": "api"}
    ]
    if int(settings.get("block_private", 1)):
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
    if int(settings.get("block_bittorrent", 1)):
        rules.append({"type": "field", "protocol": ["bittorrent"], "outboundTag": "block"})
    if int(settings.get("block_ads", 0)):
        rules.append({"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block"})

    cfg: dict[str, Any] = {
        "log": {"loglevel": "warning"},
        "stats": {},
        "api": {
            "tag": "api",
            "services": ["StatsService"],
        },
        "policy": {
            "levels": {
                "0": {
                    "statsUserUplink": True,
                    "statsUserDownlink": True,
                }
            },
            "system": {
                "statsInboundUplink": True,
                "statsInboundDownlink": True,
            },
        },
        "inbounds": cfg_inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules,
        },
    }

    dns1 = str(settings.get("dns") or "").strip()
    dns2 = str(settings.get("dns2") or "").strip()
    if dns1 and dns1.lower() not in {"system", "localhost", "none"}:
        servers: list[str] = [dns1]
        if dns2 and dns2.lower() not in {"system", "localhost", "none"} and dns2 != dns1:
            servers.append(dns2)
        servers.append("localhost")
        cfg["dns"] = {"servers": servers, "queryStrategy": "UseIP"}

    return cfg


def build_vless_uri(
    inbound: dict[str, Any],
    user: dict[str, Any],
    settings: dict[str, Any],
    server_name: str = "",
) -> str:
    """Build a standards-compliant `vless://` share URI for Happ / Hiddify / v2rayNG / Streisand."""
    host = (
        str(settings.get("share_address") or "").strip()
        or str(settings.get("public_ip") or "").strip()
        or "127.0.0.1"
    )
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"

    port = int(inbound["port"])
    transport = str(inbound.get("transport") or "raw").lower()
    security = str(inbound.get("security") or "reality").lower()
    enc = str(inbound.get("vless_encryption") or "none").strip() or "none"

    params: list[tuple[str, str]] = [
        ("type", "xhttp" if transport == "xhttp" else "tcp"),
        ("encryption", enc),
        ("security", security),
    ]

    if transport == "xhttp":
        params.append(("path", str(inbound.get("xhttp_path") or "/api")))
        params.append(("mode", str(inbound.get("xhttp_mode") or "auto")))
    else:
        flow = str(inbound.get("flow") or "").strip()
        if flow:
            params.append(("flow", flow))

    snis = inbound.get("sni_list") or [s for s in str(inbound.get("snis") or "").split(",") if s]
    primary_sni = snis[0] if snis else str(inbound.get("dest") or "www.microsoft.com:443").split(":")[0]

    if security == "reality":
        params.append(("pbk", str(inbound.get("public_key") or "")))
        params.append(("fp", str(inbound.get("utls") or "chrome")))
        params.append(("sni", primary_sni))
        if str(inbound.get("short_id") or "").strip():
            params.append(("sid", str(inbound["short_id"]).strip()))
        if str(inbound.get("spider_x") or "").strip():
            params.append(("spx", str(inbound["spider_x"]).strip()))
        if int(inbound.get("mldsa65_enabled") or 0) and str(inbound.get("mldsa65_verify") or "").strip():
            params.append(("pqv", str(inbound["mldsa65_verify"]).strip()))
    elif security == "tls":
        params.append(("sni", primary_sni))
        params.append(("fp", str(inbound.get("utls") or "chrome")))

    remark = str(inbound.get("remark") or "Xray").strip()
    starts_with_flag = bool(remark and 0x1F1E6 <= ord(remark[0]) <= 0x1F1FF)
    if starts_with_flag or (server_name and server_name.lower() in remark.lower()):
        full_remark = remark
    elif server_name:
        full_remark = f"{server_name} · {remark}"
    else:
        full_remark = remark

    qs = urlencode(params)
    return f"vless://{user['uuid']}@{host}:{port}?{qs}#{quote(full_remark, safe='')}"


def build_subscription_payload(
    settings: dict[str, Any],
    inbounds: list[dict[str, Any]],
    user: dict[str, Any],
    server_name: str = "",
    extra_links: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build Base64 subscription text + individual VLESS links for Local + Remote Node inbounds."""
    links: list[dict[str, Any]] = []
    raw_uris: list[str] = []
    for inb in inbounds:
        if not int(inb.get("enabled", 1)):
            continue
        if int(inb.get("exclude_sub", 0)):
            continue
        if not is_inbound_allowed(user, f"local:{inb['id']}"):
            continue
        uri = build_vless_uri(inb, user, settings, server_name=server_name)
        raw_uris.append(uri)
        links.append(
            {
                "inbound_id": int(inb["id"]),
                "node_id": 0,
                "node_name": server_name or "Local",
                "remark": str(inb.get("remark") or "Xray"),
                "transport": str(inb.get("transport") or "raw"),
                "security": str(inb.get("security") or "reality"),
                "port": int(inb["port"]),
                "uri": uri,
            }
        )
    for item in extra_links or []:
        uri = str(item.get("uri") or "").strip()
        if not uri:
            continue
        links.append(item)

    if int(settings.get("sub_smart_balance", 1)) and len(links) > 1:
        try:
            from .watchdog import apply_smart_balance_order

            links = apply_smart_balance_order(links, str(user.get("system_name") or user.get("uuid") or ""))
        except Exception:
            pass

    raw_uris = [str(item.get("uri") or "").strip() for item in links if str(item.get("uri") or "").strip()]
    plain = "\n".join(raw_uris)
    b64 = base64.b64encode(plain.encode("utf-8")).decode("ascii") if plain else ""
    return {
        "base64": b64,
        "plain": plain,
        "links": links,
    }
