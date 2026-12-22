"""Curated 57-SNI global & regional TLS 1.3 + HTTP/2 Reality catalog & server-side verifier."""

from __future__ import annotations

import re
import socket
import ssl
import time
from typing import Any

DEFAULT_TARGET = "www.microsoft.com:443"

# 57 live-verified TLS 1.3 + HTTP/2 (ALPN h2) Reality SNI targets across global anycast & key VPN hub regions.
# `pq`: True when server-sent certificate chain >= 3500 B (supports Xray ML-DSA-65 post-quantum verification).
SNI_CATALOG: list[dict[str, Any]] = [
    # --- Global Anycast Giants (26) ---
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
    # --- Europe (4) ---
    {"host": "www.logitech.com", "name": "Logitech", "region": "Europe", "country": "CH", "group": "logitech", "pq": True},
    {"host": "www.bbc.co.uk", "name": "BBC UK", "region": "Europe", "country": "GB", "group": "bbc", "pq": False},
    {"host": "www.volvocars.com", "name": "Volvo", "region": "Europe", "country": "SE", "group": "volvo", "pq": False},
    {"host": "www.ikea.com", "name": "IKEA", "region": "Europe", "country": "SE", "group": "ikea", "pq": False},
    # --- Asia (4) ---
    {"host": "www.toyota.com", "name": "Toyota", "region": "Asia", "country": "JP", "group": "toyota", "pq": True},
    {"host": "www.canon.com", "name": "Canon", "region": "Asia", "country": "JP", "group": "canon", "pq": True},
    {"host": "www.grab.com", "name": "Grab", "region": "Asia", "country": "SG", "group": "grab", "pq": True},
    {"host": "www.asus.com", "name": "ASUS", "region": "Asia", "country": "TW", "group": "asus", "pq": True},
]

SNI_SHORT_NAMES: dict[str, str] = {e["host"]: e["name"] for e in SNI_CATALOG}
_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def sanitize_target(raw: str) -> str:
    """Normalize a Reality target into `host:port` (defaults to port 443)."""
    val = (raw or "").strip().lower()
    val = re.sub(r"^https?://", "", val).split("/")[0].strip()
    if not val:
        return DEFAULT_TARGET
    if ":" in val:
        host, port_s = val.rsplit(":", 1)
        host = host.strip()
        try:
            p = int(port_s)
            if not (1 <= p <= 65535):
                p = 443
        except ValueError:
            p = 443
    else:
        host, p = val, 443
    if not host or "." not in host or not _HOST_RE.match(host):
        return DEFAULT_TARGET
    return f"{host}:{p}"


def sni_short_name(target: str) -> str:
    """Convert a Reality SNI target (e.g. `www.amazon.nl:443`) into a crisp short brand name."""
    host = (target or "").split(":")[0].strip().lower()
    if host in SNI_SHORT_NAMES:
        return SNI_SHORT_NAMES[host]
    cleaned = re.sub(r"^(www|dl|cdn|m|api|static|assets|swdist|fonts)\.", "", host)
    label = cleaned.split(".")[0] if cleaned else "Reality"
    if not label:
        return "Reality"
    if len(label) <= 3 and label.isalpha():
        return label.upper()
    return label.capitalize()


def verify_sni_target(target: str, timeout: float = 4.0) -> dict[str, Any]:
    """Verify from this VPS that a target supports TLS 1.3 + HTTP/2 (ALPN h2) for Reality."""
    norm = sanitize_target(target)
    host, port_s = norm.rsplit(":", 1)
    port = int(port_s)
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except Exception:
        pass

    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                ms = round((time.perf_counter() - t0) * 1000, 1)
                alpn = tls_sock.selected_alpn_protocol() or ""
                ver = tls_sock.version() or ""
                cert_der = tls_sock.getpeercert(binary_form=True) or b""
                ok = (ver == "TLSv1.3") and (alpn == "h2")
                return {
                    "ok": ok,
                    "target": norm,
                    "host": host,
                    "tls_version": ver,
                    "alpn": alpn,
                    "latency_ms": ms,
                    "cert_bytes": len(cert_der),
                    "pq_ready": bool(len(cert_der) >= 1200),
                    "message": (
                        f"Verified TLS 1.3 + h2 ({ms} ms)"
                        if ok
                        else f"Connected ({ver or 'unknown'}, ALPN: {alpn or 'none'}) — TLS 1.3 + h2 recommended"
                    ),
                }
    except Exception as exc:
        return {
            "ok": False,
            "target": norm,
            "host": host,
            "tls_version": "",
            "alpn": "",
            "latency_ms": None,
            "cert_bytes": 0,
            "pq_ready": False,
            "message": f"Unreachable: {exc}",
        }
