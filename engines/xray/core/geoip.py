"""Zero-key VPS GeoIP detection and Unicode country flag emoji formatting."""

from __future__ import annotations

import json
import os
import re
import urllib.request
from typing import Any


def country_code_to_flag(code: str) -> str:
    """Convert a 2-letter ISO-3166 country code (e.g. 'DE', 'FI', 'LV') to its flag emoji."""
    cc = (code or "").strip().upper()
    if len(cc) != 2 or not cc.isascii() or not cc.isalpha():
        return ""
    return "".join(chr(0x1F1E6 + (ord(ch) - ord("A"))) for ch in cc)


def _clean_place(val: Any) -> str:
    txt = str(val or "").strip()
    txt = re.sub(r"\s+", " ", txt)
    return txt[:40]


def detect_vps_location(timeout: float = 3.0) -> dict[str, str]:
    """Detect this VPS's public IP country code, country name, city, and flag emoji."""
    override = os.environ.get("BF_XRAY_GEOIP_OVERRIDE", "").strip()
    if override:
        parts = [p.strip() for p in override.split("|")]
        cc = (parts[0] if len(parts) > 0 else "").upper()
        city = _clean_place(parts[1] if len(parts) > 1 else "")
        country = _clean_place(parts[2] if len(parts) > 2 else "")
        return {
            "country_code": cc,
            "country": country,
            "city": city,
            "flag": country_code_to_flag(cc),
        }

    if os.environ.get("BF_XRAY_DISABLE_GEOIP") == "1" or os.environ.get("BF_XRAY_DISABLE_PROBE") == "1":
        return {"country_code": "", "country": "", "city": "", "flag": ""}

    providers = [
        ("https://ipwho.is/", "ipwhois"),
        ("https://ipapi.co/json/", "ipapi"),
        ("http://ip-api.com/json/?fields=status,countryCode,country,city", "ip-api"),
    ]
    headers = {"User-Agent": "BlueFalcon-Xray-Server/1.8", "Accept": "application/json"}

    for url, kind in providers:
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                if not isinstance(data, dict):
                    continue
                if kind == "ipwhois":
                    if data.get("success") is False:
                        continue
                    cc = str(data.get("country_code") or "").strip().upper()
                    country = _clean_place(data.get("country"))
                    city = _clean_place(data.get("city"))
                elif kind == "ipapi":
                    if data.get("error"):
                        continue
                    cc = str(data.get("country_code") or "").strip().upper()
                    country = _clean_place(data.get("country_name") or data.get("country"))
                    city = _clean_place(data.get("city"))
                else:
                    if data.get("status") != "success":
                        continue
                    cc = str(data.get("countryCode") or "").strip().upper()
                    country = _clean_place(data.get("country"))
                    city = _clean_place(data.get("city"))

                if cc:
                    return {
                        "country_code": cc,
                        "country": country,
                        "city": city,
                        "flag": country_code_to_flag(cc),
                    }
        except Exception:  # noqa: BLE001
            continue

    return {"country_code": "", "country": "", "city": "", "flag": ""}


def format_inbound_remark(brand: str, geo: dict[str, str] | None = None) -> str:
    """Format an inbound remark as `Flag City - Brand` (e.g. `🇱🇻 Riga - Google`)."""
    clean_brand = (brand or "Reality").strip()
    if not geo:
        return clean_brand
    flag = str(geo.get("flag") or "").strip()
    city = _clean_place(geo.get("city"))
    country = _clean_place(geo.get("country"))
    place = city or country
    if flag and place:
        return f"{flag} {place} - {clean_brand}"
    if flag:
        return f"{flag} {clean_brand}"
    if place:
        return f"{place} - {clean_brand}"
    return clean_brand
