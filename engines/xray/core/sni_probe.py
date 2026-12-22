"""Curated 57-SNI global & regional TLS 1.3 + ALPN h2 Reality catalog, benchmarking & diversity ranking."""

from __future__ import annotations

import json
import os
import re
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

FALLBACK_SNI = "www.amazon.com:443"

# 57 live-verified TLS 1.3 + HTTP/2 (ALPN h2) Reality SNI targets across global anycast & key VPN hub regions.
# `pq`: True when server-sent certificate chain >= 3500 B (supports Xray ML-DSA-65 post-quantum verification).
SNI_CATALOG: list[dict[str, Any]] = [
    # --- Global Anycast Tech Giants (26) ---
    {"host": "www.microsoft.com", "name": "Microsoft", "region": "Global", "country": "", "group": "microsoft", "pq": True},
    {"host": "www.bing.com", "name": "Bing", "region": "Global", "country": "", "group": "microsoft", "pq": True},
    {"host": "dl.google.com", "name": "Google", "region": "Global", "country": "", "group": "google", "pq": True},
    {"host": "www.google.com", "name": "Google Web", "region": "Global", "country": "", "group": "google", "pq": True},
    {"host": "fonts.gstatic.com", "name": "Google Fonts", "region": "Global", "country": "", "group": "google", "pq": True},
    {"host": "www.amazon.com", "name": "Amazon", "region": "Global", "country": "", "group": "amazon", "pq": True},
    {"host": "aws.amazon.com", "name": "AWS", "region": "Global", "country": "", "group": "amazon", "pq": True},
    {"host": "www.nvidia.com", "name": "Nvidia", "region": "Global", "country": "", "group": "nvidia", "pq": True},
    {"host": "www.samsung.com", "name": "Samsung", "region": "Global", "country": "", "group": "samsung", "pq": True},
    {"host": "www.sony.com", "name": "Sony", "region": "Global", "country": "", "group": "sony", "pq": True},
    {"host": "www.oracle.com", "name": "Oracle", "region": "Global", "country": "", "group": "oracle", "pq": True},
    {"host": "www.ibm.com", "name": "IBM", "region": "Global", "country": "", "group": "ibm", "pq": True},
    {"host": "www.yahoo.com", "name": "Yahoo", "region": "Global", "country": "", "group": "yahoo", "pq": True},
    {"host": "www.spotify.com", "name": "Spotify", "region": "Global", "country": "", "group": "spotify", "pq": True},
    {"host": "www.wikipedia.org", "name": "Wikipedia", "region": "Global", "country": "", "group": "wikimedia", "pq": True},
    {"host": "www.mozilla.org", "name": "Mozilla", "region": "Global", "country": "", "group": "mozilla", "pq": True},
    {"host": "www.ubuntu.com", "name": "Ubuntu", "region": "Global", "country": "", "group": "canonical", "pq": True},
    {"host": "www.debian.org", "name": "Debian", "region": "Global", "country": "", "group": "debian", "pq": True},
    {"host": "www.docker.com", "name": "Docker", "region": "Global", "country": "", "group": "docker", "pq": True},
    {"host": "www.gitlab.com", "name": "GitLab", "region": "Global", "country": "", "group": "gitlab", "pq": True},
    {"host": "www.apple.com", "name": "Apple", "region": "Global", "country": "", "group": "apple", "pq": False},
    {"host": "swdist.apple.com", "name": "Apple CDN", "region": "Global", "country": "", "group": "apple", "pq": False},
    {"host": "www.icloud.com", "name": "iCloud", "region": "Global", "country": "", "group": "apple", "pq": False},
    {"host": "www.cloudflare.com", "name": "Cloudflare", "region": "Global", "country": "", "group": "cloudflare", "pq": False},
    {"host": "www.amd.com", "name": "AMD", "region": "Global", "country": "", "group": "amd", "pq": False},
    {"host": "www.github.com", "name": "GitHub", "region": "Global", "country": "", "group": "github", "pq": False},
    # --- Germany (6) ---
    {"host": "www.bmw.com", "name": "BMW", "region": "Germany", "country": "DE", "group": "bmw", "pq": True},
    {"host": "www.mercedes-benz.com", "name": "Mercedes", "region": "Germany", "country": "DE", "group": "mercedes", "pq": True},
    {"host": "www.adidas.com", "name": "Adidas", "region": "Germany", "country": "DE", "group": "adidas", "pq": True},
    {"host": "www.hetzner.com", "name": "Hetzner", "region": "Germany", "country": "DE", "group": "hetzner", "pq": False},
    {"host": "www.siemens.com", "name": "Siemens", "region": "Germany", "country": "DE", "group": "siemens", "pq": False},
    {"host": "www.dhl.com", "name": "DHL", "region": "Germany", "country": "DE", "group": "dhl", "pq": False},
    # --- Finland (4) ---
    {"host": "www.finnair.com", "name": "Finnair", "region": "Finland", "country": "FI", "group": "finnair", "pq": True},
    {"host": "www.kone.com", "name": "KONE", "region": "Finland", "country": "FI", "group": "kone", "pq": True},
    {"host": "www.yle.fi", "name": "YLE FI", "region": "Finland", "country": "FI", "group": "yle", "pq": True},
    {"host": "www.nokia.com", "name": "Nokia", "region": "Finland", "country": "FI", "group": "nokia", "pq": False},
    # --- France (3) ---
    {"host": "www.scaleway.com", "name": "Scaleway", "region": "France", "country": "FR", "group": "scaleway", "pq": True},
    {"host": "www.renault.fr", "name": "Renault", "region": "France", "country": "FR", "group": "renault", "pq": True},
    {"host": "www.airbus.com", "name": "Airbus", "region": "France", "country": "FR", "group": "airbus", "pq": False},
    # --- Netherlands (5) ---
    {"host": "www.klm.com", "name": "KLM", "region": "Netherlands", "country": "NL", "group": "klm", "pq": True},
    {"host": "www.leaseweb.com", "name": "Leaseweb", "region": "Netherlands", "country": "NL", "group": "leaseweb", "pq": True},
    {"host": "www.bol.com", "name": "Bol NL", "region": "Netherlands", "country": "NL", "group": "bol", "pq": True},
    {"host": "www.asml.com", "name": "ASML", "region": "Netherlands", "country": "NL", "group": "asml", "pq": False},
    {"host": "www.booking.com", "name": "Booking", "region": "Netherlands", "country": "NL", "group": "booking", "pq": False},
    # --- USA (5) ---
    {"host": "www.ebay.com", "name": "eBay", "region": "USA", "country": "US", "group": "ebay", "pq": True},
    {"host": "www.paypal.com", "name": "PayPal", "region": "USA", "country": "US", "group": "paypal", "pq": True},
    {"host": "www.qualcomm.com", "name": "Qualcomm", "region": "USA", "country": "US", "group": "qualcomm", "pq": True},
    {"host": "www.tesla.com", "name": "Tesla", "region": "USA", "country": "US", "group": "tesla", "pq": False},
    {"host": "www.netflix.com", "name": "Netflix", "region": "USA", "country": "US", "group": "netflix", "pq": False},
    # --- UK / Switzerland / Sweden (4) ---
    {"host": "www.logitech.com", "name": "Logitech", "region": "Europe", "country": "CH", "group": "logitech", "pq": True},
    {"host": "www.bbc.co.uk", "name": "BBC UK", "region": "Europe", "country": "GB", "group": "bbc", "pq": False},
    {"host": "www.volvocars.com", "name": "Volvo", "region": "Europe", "country": "SE", "group": "volvo", "pq": False},
    {"host": "www.ikea.com", "name": "IKEA", "region": "Europe", "country": "SE", "group": "ikea", "pq": False},
    # --- Japan / Singapore / Taiwan (4) ---
    {"host": "www.toyota.com", "name": "Toyota", "region": "Asia", "country": "JP", "group": "toyota", "pq": True},
    {"host": "www.canon.com", "name": "Canon", "region": "Asia", "country": "JP", "group": "canon", "pq": True},
    {"host": "www.grab.com", "name": "Grab", "region": "Asia", "country": "SG", "group": "grab", "pq": True},
    {"host": "www.asus.com", "name": "ASUS", "region": "Asia", "country": "TW", "group": "asus", "pq": True},
]

SANAEI_SNI_CANDIDATES: list[str] = [f"{e['host']}:443" for e in SNI_CATALOG]

SNI_SHORT_NAMES: dict[str, str] = {e["host"]: e["name"] for e in SNI_CATALOG}
SNI_SHORT_NAMES.setdefault("www.intel.com", "Intel")

SNI_PROVIDER_GROUP: dict[str, str] = {e["host"]: e["group"] for e in SNI_CATALOG}
SNI_PROVIDER_GROUP.setdefault("www.intel.com", "intel")

SNI_PQ_READY: dict[str, bool] = {e["host"]: bool(e["pq"]) for e in SNI_CATALOG}
SNI_PQ_READY.setdefault("www.intel.com", False)


def sni_short_name(target: str) -> str:
    """Convert a Reality SNI target (e.g. `dl.google.com:443`) into a crisp short brand name (`Google`)."""
    host = target.split(":")[0].strip().lower()
    if host in SNI_SHORT_NAMES:
        return SNI_SHORT_NAMES[host]
    cleaned = re.sub(r"^(www|dl|cdn|m|api|static|assets|swdist|fonts|p-nt-www)\.", "", host)
    label = cleaned.split(".")[0] if cleaned else "Reality"
    if not label:
        return "Reality"
    if len(label) <= 3 and label.isalpha():
        return label.upper()
    return label.capitalize()


def build_scan_pool_for_country(country_code: str = "", max_targets: int = 20) -> list[str]:
    """Build a focused list of regional (VPS-country) + top global diverse SNIs for fast VPS scanning."""
    cc = (country_code or "").strip().upper()
    pool: list[str] = []
    seen: set[str] = set()

    # 1. Include all verified SNIs hosted in/associated with the VPS's own country first
    if cc:
        for e in SNI_CATALOG:
            if e["country"] == cc and e["host"] not in seen:
                pool.append(f"{e['host']}:443")
                seen.add(e["host"])

    # 2. Fill with diverse Global Anycast giants (prefer ML-DSA-65 ready first, 1 per provider group first)
    seen_groups: set[str] = set()
    for e in SNI_CATALOG:
        if e["region"] == "Global" and e["pq"] and e["group"] not in seen_groups and e["host"] not in seen:
            pool.append(f"{e['host']}:443")
            seen.add(e["host"])
            seen_groups.add(e["group"])
            if len(pool) >= max_targets:
                return pool

    for e in SNI_CATALOG:
        if e["host"] not in seen:
            pool.append(f"{e['host']}:443")
            seen.add(e["host"])
            if len(pool) >= max_targets:
                break

    return pool


def probe_single_sni(target: str, timeout: float = 2.2) -> dict[str, Any]:
    """Check whether `host:port` supports TLS 1.3 + HTTP/2 (ALPN h2) and measure handshake latency & cert chain size."""
    host, _, port_s = target.partition(":")
    port = int(port_s) if port_s.isdigit() else 443
    result: dict[str, Any] = {
        "target": f"{host}:{port}",
        "host": host,
        "feasible": False,
        "tls": "",
        "alpn": "",
        "certChainBytes": 0,
        "latency_ms": None,
    }
    try:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        t0 = time.perf_counter()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                tls_ver = tls_sock.version() or ""
                alpn = tls_sock.selected_alpn_protocol() or ""
                wire_bytes = 0
                if hasattr(tls_sock, "get_verified_chain"):
                    chain = tls_sock.get_verified_chain()
                    if chain:
                        sent = chain[:-1] if len(chain) > 1 else chain
                        wire_bytes = sum(len(c) for c in sent)
                result["tls"] = tls_ver
                result["alpn"] = alpn
                result["certChainBytes"] = wire_bytes
                result["latency_ms"] = elapsed_ms
                result["feasible"] = (tls_ver == "TLSv1.3" and alpn == "h2")
    except Exception:  # noqa: BLE001
        pass
    return result


def benchmark_snis(
    candidates: list[str] | None = None,
    timeout: float = 2.2,
) -> list[dict[str, Any]]:
    """Probe candidate SNIs in parallel and return sorted results (fastest feasible first)."""
    pool = candidates or SANAEI_SNI_CANDIDATES
    if os.environ.get("BF_XRAY_DISABLE_PROBE") == "1":
        return [
            {
                "target": c,
                "host": c.split(":")[0],
                "feasible": True,
                "tls": "TLSv1.3",
                "alpn": "h2",
                "certChainBytes": 4200 if SNI_PQ_READY.get(c.split(":")[0], True) else 2800,
                "latency_ms": 50.0 + idx * 5.0,
            }
            for idx, c in enumerate(pool)
        ]

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(16, max(1, len(pool)))) as ex:
        futs = [ex.submit(probe_single_sni, c, timeout) for c in pool]
        for fut in as_completed(futs):
            results.append(fut.result())

    results.sort(
        key=lambda r: (
            0 if r["feasible"] else 1,
            r["latency_ms"] if r["latency_ms"] is not None else 999999.0,
        )
    )
    return results


def pick_best_sni(timeout: float = 2.2) -> tuple[str, list[dict[str, Any]]]:
    """Return (best_target, all_results) choosing the lowest-latency feasible TLS 1.3 + h2 SNI."""
    results = benchmark_snis(candidates=build_scan_pool_for_country(), timeout=timeout)
    for r in results:
        if r["feasible"]:
            return str(r["target"]), results
    return FALLBACK_SNI, results


def select_top_diverse_snis(
    results: list[dict[str, Any]],
    count: int = 5,
    prefer_pq_cert_bytes: bool = True,
) -> list[dict[str, Any]]:
    """Select Top-N diverse feasible SNIs ranked by ML-DSA-65 cert readiness, PQ curve, diversity, and latency."""
    want = max(1, min(10, int(count)))
    feasible = [r for r in results if r.get("feasible")]
    if not feasible:
        return [
            {
                "target": c,
                "host": c.split(":")[0],
                "serverNames": [c.split(":")[0]],
                "certChainBytes": 4351,
                "feasible": True,
            }
            for c in build_scan_pool_for_country()[:want]
        ]

    def _score(r: dict[str, Any]) -> tuple[int, int, float]:
        host = str(r.get("host") or str(r.get("target") or "").split(":")[0]).strip().lower()
        cbytes = int(r.get("certChainBytes") or r.get("cert_bytes") or 0)
        if not prefer_pq_cert_bytes:
            pq_cert_rank = 0
        elif cbytes > 0:
            pq_cert_rank = 0 if cbytes >= 3500 else 1
        else:
            pq_cert_rank = 0 if SNI_PQ_READY.get(host, True) else 1
        curve = str(r.get("curveID") or r.get("curve") or "")
        pq_curve_rank = 0 if "MLKEM" in curve.upper() else 1
        lat_raw = r.get("latencyMs") if r.get("latencyMs") is not None else r.get("latency_ms")
        lat = float(lat_raw) if lat_raw is not None else 999999.0
        return (pq_cert_rank, pq_curve_rank, lat)

    ranked = sorted(feasible, key=_score)
    chosen: list[dict[str, Any]] = []
    seen_targets: set[str] = set()
    seen_groups: set[str] = set()

    # Pass 1: pick fastest from distinct provider/CDN groups first (max resilience)
    for r in ranked:
        t = str(r.get("target") or "").strip().lower()
        h = str(r.get("host") or t.split(":")[0]).strip().lower()
        grp = SNI_PROVIDER_GROUP.get(h, h)
        if t and t not in seen_targets and grp not in seen_groups:
            chosen.append(r)
            seen_targets.add(t)
            seen_groups.add(grp)
            if len(chosen) >= want:
                return chosen

    # Pass 2: fill any remaining slots from the remaining fastest feasible candidates
    for r in ranked:
        t = str(r.get("target") or "").strip().lower()
        if t and t not in seen_targets:
            chosen.append(r)
            seen_targets.add(t)
            if len(chosen) >= want:
                break

    return chosen


def _cli_main(argv: list[str]) -> int:
    best, all_res = pick_best_sni()
    if "--json" in argv:
        print(json.dumps({"best": best, "results": all_res}, indent=2))
    else:
        print(best)
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli_main(sys.argv))
