"""AmneziaWG stealth parameter generation (AWG 3.1 / 2.0 / 1.5) and RFC 9001 QUIC / STUN I1 CPS builder."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
from typing import Any

STEALTH_MODES: dict[str, dict[str, str]] = {
    "awg31": {
        "label": "AWG 3.1 (Max Stealth)",
        "short": "AWG 3.1",
        "desc": "HeaderProtectionKey + RandomTrailers + S1-S4 + Ranged H1-H4 (latest AmneziaVPN 5+ / AWG 3.x apps)",
    },
    "awg20": {
        "label": "AWG 2.0 (Strong Stealth)",
        "short": "AWG 2.0",
        "desc": "Full-packet S1-S4 padding + Ranged H1-H4 (AmneziaWG 2.0+ / AmneziaVPN 5+ apps)",
    },
    "awg15": {
        "label": "AWG 1.5 (Universal)",
        "short": "AWG 1.5",
        "desc": "Jc/Jmin/Jmax + S1-S2 + Fixed H1-H4 (all AWG apps, Hiddify, Shadowrocket & routers)",
    },
}

I1_MODES: dict[str, str] = {
    "off": "Off (Pure Random Noise)",
    "quic": "QUIC Initial + SNI",
    "stun": "STUN / WebRTC Call",
}

DEFAULT_STEALTH_MODE = "awg31"
DEFAULT_I1_MODE = "off"
DEFAULT_I1_SNI = "www.microsoft.com"

_SNI_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def normalize_stealth_mode(raw: str | None) -> str:
    val = (raw or DEFAULT_STEALTH_MODE).strip().lower()
    if val in {"awg31", "3.1", "3", "max", "awg3"}:
        return "awg31"
    if val in {"awg20", "2.0", "2", "strong", "awg2"}:
        return "awg20"
    if val in {"awg15", "1.5", "1.0", "1", "universal", "awg1"}:
        return "awg15"
    return DEFAULT_STEALTH_MODE


def normalize_i1_mode(raw: str | None) -> str:
    val = (raw or DEFAULT_I1_MODE).strip().lower()
    if val in {"quic", "quic+sni", "sni"}:
        return "quic"
    if val in {"stun", "webrtc"}:
        return "stun"
    return "off"


def sanitize_sni(raw: str | None) -> str:
    host = (raw or "").strip().lower()
    host = re.sub(r"^https?://", "", host).split("/")[0].split(":")[0].strip()
    if host and "." in host and _SNI_RE.match(host):
        return host
    return DEFAULT_I1_SNI


def _rand_int(lo: int, hi: int) -> int:
    return lo + secrets.randbelow(hi - lo + 1)


def _generate_distinct_h_values(ranged: bool) -> tuple[str, str, str, str]:
    """Generate 4 non-overlapping H1..H4 values (either single ints for AWG 1.5 or `a-b` ranges for 2.0/3.1)."""
    # Partition [10_000_000, 2_140_000_000] into 4 disjoint quadrants and shuffle order
    quads = [
        (10_000_000, 490_000_000),
        (510_000_000, 990_000_000),
        (1_010_000_000, 1_490_000_000),
        (1_510_000_000, 2_100_000_000),
    ]
    # Fisher-Yates shuffle using secrets
    for i in range(len(quads) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        quads[i], quads[j] = quads[j], quads[i]

    out: list[str] = []
    for lo, hi in quads:
        if ranged:
            span = _rand_int(25_000_000, 180_000_000)
            start = _rand_int(lo, hi - span)
            out.append(f"{start}-{start + span}")
        else:
            out.append(str(_rand_int(lo, hi)))
    return out[0], out[1], out[2], out[3]


def generate_stealth_params(mode: str = DEFAULT_STEALTH_MODE) -> dict[str, Any]:
    """Generate cryptographically random, spec-compliant AmneziaWG stealth parameters."""
    m = normalize_stealth_mode(mode)
    jc = _rand_int(4, 8)
    jmin = _rand_int(40, 64)
    jmax = _rand_int(720, 1000)

    if m == "awg31":
        # HeaderProtectionKey requires S1-S4 >= 12; RandomTrailers recommends equal S1-S4
        pad = _rand_int(16, 48)
        s1 = s2 = s3 = s4 = pad
        h1, h2, h3, h4 = _generate_distinct_h_values(ranged=True)
        hp_key = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        return {
            "stealth_mode": m,
            "jc": jc,
            "jmin": jmin,
            "jmax": jmax,
            "s1": s1,
            "s2": s2,
            "s3": s3,
            "s4": s4,
            "h1": h1,
            "h2": h2,
            "h3": h3,
            "h4": h4,
            "header_protection_key": hp_key,
            "random_trailers": "on",
            "disable_cookies": "on",
        }

    if m == "awg20":
        s1 = _rand_int(15, 130)
        s2 = _rand_int(15, 130)
        while s2 == s1 or s1 + 56 == s2 or s2 + 56 == s1:
            s2 = _rand_int(15, 130)
        s3 = _rand_int(8, 56)
        s4 = _rand_int(8, 32)
        h1, h2, h3, h4 = _generate_distinct_h_values(ranged=True)
        return {
            "stealth_mode": m,
            "jc": jc,
            "jmin": jmin,
            "jmax": jmax,
            "s1": s1,
            "s2": s2,
            "s3": s3,
            "s4": s4,
            "h1": h1,
            "h2": h2,
            "h3": h3,
            "h4": h4,
            "header_protection_key": "",
            "random_trailers": "off",
            "disable_cookies": "off",
        }

    # awg15 (Universal)
    s1 = _rand_int(15, 130)
    s2 = _rand_int(15, 130)
    while s2 == s1 or s1 + 56 == s2 or s2 + 56 == s1:
        s2 = _rand_int(15, 130)
    h1, h2, h3, h4 = _generate_distinct_h_values(ranged=False)
    return {
        "stealth_mode": m,
        "jc": jc,
        "jmin": jmin,
        "jmax": jmax,
        "s1": s1,
        "s2": s2,
        "s3": 0,
        "s4": 0,
        "h1": h1,
        "h2": h2,
        "h3": h3,
        "h4": h4,
        "header_protection_key": "",
        "random_trailers": "off",
        "disable_cookies": "off",
    }


_H_MAX = 2_147_483_647


def _parse_int_field(raw: Any, label: str) -> tuple[int | None, str | None]:
    try:
        s = str(raw).strip()
        if not s:
            raise ValueError
        return int(s, 10), None
    except (TypeError, ValueError):
        return None, f"{label} must be a whole number."


def _parse_h_interval(raw: Any, ranged: bool, label: str) -> tuple[tuple[int, int, str] | None, str | None]:
    s = str(raw or "").strip()
    if not s:
        return None, f"{label} is required."
    if ranged:
        m = re.fullmatch(r"(\d+)\s*-\s*(\d+)", s)
        if not m:
            return None, f"{label} must be a range like 10000000-50000000 in AWG 2.0/3.1."
        lo, hi = int(m.group(1), 10), int(m.group(2), 10)
        if not (1 <= lo < hi <= _H_MAX):
            return None, f"{label} range must satisfy 1 <= start < end <= {_H_MAX}."
        return (lo, hi, f"{lo}-{hi}"), None
    if not re.fullmatch(r"\d+", s):
        return None, f"{label} must be a single positive integer in AWG 1.5."
    val = int(s, 10)
    if not (1 <= val <= _H_MAX):
        return None, f"{label} must be between 1 and {_H_MAX}."
    return (val, val, str(val)), None


def _norm_on_off(raw: Any, default: str = "off") -> str:
    if raw is None or str(raw).strip() == "":
        return default
    return "on" if str(raw).strip().lower() in {"on", "1", "true", "yes"} else "off"


def validate_stealth_params(
    payload: dict[str, Any],
    mode: str | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Validate and normalize user-edited AmneziaWG stealth parameters against the spec."""
    m = normalize_stealth_mode(mode or payload.get("stealth_mode"))
    jc, err = _parse_int_field(payload.get("jc"), "Jc")
    if err or jc is None or not (0 <= jc <= 128):
        return None, err or "Jc must be between 0 and 128."
    jmin, err = _parse_int_field(payload.get("jmin"), "Jmin")
    if err or jmin is None or not (8 <= jmin <= 1280):
        return None, err or "Jmin must be between 8 and 1280."
    jmax, err = _parse_int_field(payload.get("jmax"), "Jmax")
    if err or jmax is None or not (8 <= jmax <= 1280):
        return None, err or "Jmax must be between 8 and 1280."
    if jmin >= jmax:
        return None, "Jmin must be strictly smaller than Jmax."

    s1, err = _parse_int_field(payload.get("s1"), "S1")
    if err or s1 is None:
        return None, err
    s2, err = _parse_int_field(payload.get("s2"), "S2")
    if err or s2 is None:
        return None, err

    random_trailers = "off"
    disable_cookies = "off"
    hp_key = ""

    if m == "awg31":
        s3, err = _parse_int_field(payload.get("s3"), "S3")
        if err or s3 is None:
            return None, err
        s4, err = _parse_int_field(payload.get("s4"), "S4")
        if err or s4 is None:
            return None, err
        random_trailers = _norm_on_off(payload.get("random_trailers"), "on")
        disable_cookies = _norm_on_off(payload.get("disable_cookies"), "on")
        for lbl, sv in (("S1", s1), ("S2", s2), ("S3", s3), ("S4", s4)):
            if not (12 <= sv <= 1132):
                return None, f"{lbl} must be between 12 and 1132 in AWG 3.1."
        if random_trailers == "on" and not (s1 == s2 == s3 == s4):
            return None, "In AWG 3.1 with RandomTrailers enabled, S1–S4 must all be equal."
        raw_hp = str(payload.get("header_protection_key") or "").strip()
        if not raw_hp:
            return None, "HeaderProtectionKey is required in AWG 3.1 (32-byte base64)."
        try:
            decoded = base64.b64decode(raw_hp, validate=True)
        except Exception:
            return None, "HeaderProtectionKey must be valid base64."
        if len(decoded) != 32:
            return None, "HeaderProtectionKey must decode to exactly 32 bytes (44 base64 chars)."
        hp_key = base64.b64encode(decoded).decode("ascii")
    elif m == "awg20":
        for lbl, sv in (("S1", s1), ("S2", s2)):
            if not (15 <= sv <= 1132):
                return None, f"{lbl} must be between 15 and 1132 in AWG 2.0."
        if s1 == s2 or s1 + 56 == s2 or s2 + 56 == s1:
            return None, "S1 and S2 must not be equal and must not differ by 56."
        s3, err = _parse_int_field(payload.get("s3"), "S3")
        if err or s3 is None or not (0 <= s3 <= 1132):
            return None, err or "S3 must be between 0 and 1132 in AWG 2.0."
        s4, err = _parse_int_field(payload.get("s4"), "S4")
        if err or s4 is None or not (0 <= s4 <= 1132):
            return None, err or "S4 must be between 0 and 1132 in AWG 2.0."
    else:
        for lbl, sv in (("S1", s1), ("S2", s2)):
            if not (15 <= sv <= 1132):
                return None, f"{lbl} must be between 15 and 1132 in AWG 1.5."
        if s1 == s2 or s1 + 56 == s2 or s2 + 56 == s1:
            return None, "S1 and S2 must not be equal and must not differ by 56."
        s3 = 0
        s4 = 0

    ranged = m in {"awg20", "awg31"}
    intervals: list[tuple[str, int, int, str]] = []
    for key in ("h1", "h2", "h3", "h4"):
        parsed, err = _parse_h_interval(payload.get(key), ranged, key.upper())
        if err or parsed is None:
            return None, err
        intervals.append((key, parsed[0], parsed[1], parsed[2]))
    for i in range(4):
        for j in range(i + 1, 4):
            k1, lo1, hi1, _ = intervals[i]
            k2, lo2, hi2, _ = intervals[j]
            if not (hi1 < lo2 or hi2 < lo1):
                return None, f"{k1.upper()} and {k2.upper()} must not overlap."

    cleaned: dict[str, Any] = {
        "stealth_mode": m,
        "jc": jc,
        "jmin": jmin,
        "jmax": jmax,
        "s1": s1,
        "s2": s2,
        "s3": s3,
        "s4": s4,
        "header_protection_key": hp_key,
        "random_trailers": random_trailers,
        "disable_cookies": disable_cookies,
    }
    for key, _, _, norm in intervals:
        cleaned[key] = norm
    return cleaned, None


def randomize_stealth_field(
    field: str,
    mode: str = DEFAULT_STEALTH_MODE,
    current: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate a fresh spec-compliant random value for a single stealth field (or `all`)."""
    m = normalize_stealth_mode(mode)
    f = (field or "").strip().lower()
    cur = dict(current or {})

    if f == "all":
        return generate_stealth_params(m)
    if f == "jc":
        return {"jc": _rand_int(4, 8)}
    if f == "jmin":
        cur_max, _ = _parse_int_field(cur.get("jmax"), "Jmax")
        hi = min(64, cur_max - 1) if (cur_max and cur_max > 8) else 64
        if hi < 40:
            val = _rand_int(8, max(8, hi))
            return {"jmin": val}
        return {"jmin": _rand_int(40, hi)}
    if f == "jmax":
        cur_min, _ = _parse_int_field(cur.get("jmin"), "Jmin")
        lo = max(720, cur_min + 1) if (cur_min and cur_min < 1280) else 720
        hi = max(lo, 1000) if lo <= 1000 else 1280
        return {"jmax": _rand_int(lo, hi)}
    if f in {"s1", "s2", "s3", "s4"}:
        if m == "awg31":
            rt = _norm_on_off(cur.get("random_trailers"), "on")
            pad = _rand_int(16, 48)
            if rt == "on":
                return {"s1": pad, "s2": pad, "s3": pad, "s4": pad}
            return {f: pad}
        if f in {"s1", "s2"}:
            other_key = "s2" if f == "s1" else "s1"
            other, _ = _parse_int_field(cur.get(other_key), other_key.upper())
            for _ in range(100):
                cand = _rand_int(15, 130)
                if other is None or (cand != other and cand + 56 != other and other + 56 != cand):
                    return {f: cand}
            return {f: 24 if other != 24 else 40}
        if m == "awg20":
            return {f: _rand_int(8, 56 if f == "s3" else 32)}
        return {f: 0}
    if f in {"h1", "h2", "h3", "h4"}:
        ranged = m in {"awg20", "awg31"}
        others: list[tuple[int, int]] = []
        for k in ("h1", "h2", "h3", "h4"):
            if k == f:
                continue
            parsed, _ = _parse_h_interval(cur.get(k), ranged, k.upper())
            if parsed is not None:
                others.append((parsed[0], parsed[1]))
        for _ in range(200):
            if ranged:
                span = _rand_int(25_000_000, 180_000_000)
                start = _rand_int(10_000_000, 2_100_000_000 - span)
                lo, hi, val = start, start + span, f"{start}-{start + span}"
            else:
                v = _rand_int(10_000_000, 2_100_000_000)
                lo, hi, val = v, v, str(v)
            if all(hi < olo or ohi < lo for olo, ohi in others):
                return {f: val}
        h1, h2, h3, h4 = _generate_distinct_h_values(ranged=ranged)
        return {"h1": h1, "h2": h2, "h3": h3, "h4": h4}
    if f == "header_protection_key":
        if m == "awg31":
            return {"header_protection_key": base64.b64encode(secrets.token_bytes(32)).decode("ascii")}
        return {"header_protection_key": ""}
    raise ValueError(f"Unknown stealth field: {field}")


# ---------------------------------------------------------------------------
# Pure-Python AES-128-GCM + HKDF-SHA256 for genuine RFC 9001 QUIC v1 Initial I1
# ---------------------------------------------------------------------------

_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes128_expand(key: bytes) -> list[list[int]]:
    w = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        tmp = w[i - 1][:]
        if i % 4 == 0:
            tmp = [_SBOX[tmp[1]] ^ _RCON[i // 4], _SBOX[tmp[2]], _SBOX[tmp[3]], _SBOX[tmp[0]]]
        w.append([w[i - 4][k] ^ tmp[k] for k in range(4)])
    return [[w[r * 4 + c][row] for c in range(4) for row in range(4)] for r in range(11)]


def _aes128_encrypt_block(block: bytes, rk: list[list[int]]) -> bytes:
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for r in range(1, 11):
        s = [_SBOX[b] for b in s]
        # ShiftRows (column-major)
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if r < 10:
            out = [0] * 16
            for c in range(4):
                a0, a1, a2, a3 = s[c * 4 : c * 4 + 4]
                t = a0 ^ a1 ^ a2 ^ a3
                out[c * 4 + 0] = a0 ^ t ^ _xtime(a0 ^ a1)
                out[c * 4 + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                out[c * 4 + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                out[c * 4 + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
            s = out
        s = [s[i] ^ rk[r][i] for i in range(16)]
    return bytes(s)


def _ghash_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= 0xE1000000000000000000000000000000
    return z


def _ghash(h_bytes: bytes, aad: bytes, ct: bytes) -> bytes:
    h_int = int.from_bytes(h_bytes, "big")
    y = 0
    for data in (aad, ct):
        for off in range(0, len(data), 16):
            blk = data[off : off + 16].ljust(16, b"\x00")
            y = _ghash_mul(y ^ int.from_bytes(blk, "big"), h_int)
    len_blk = struct.pack(">QQ", len(aad) * 8, len(ct) * 8)
    y = _ghash_mul(y ^ int.from_bytes(len_blk, "big"), h_int)
    return y.to_bytes(16, "big")


def _aes128_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    rk = _aes128_expand(key)
    h = _aes128_encrypt_block(b"\x00" * 16, rk)
    j0 = nonce + b"\x00\x00\x00\x01"
    ctr = 2
    ct = bytearray()
    for off in range(0, len(plaintext), 16):
        chunk = plaintext[off : off + 16]
        ks = _aes128_encrypt_block(nonce + struct.pack(">I", ctr), rk)
        ctr += 1
        ct.extend(bytes(a ^ b for a, b in zip(chunk, ks)))
    s = _ghash(h, aad, bytes(ct))
    tag_mask = _aes128_encrypt_block(j0, rk)
    tag = bytes(a ^ b for a, b in zip(s, tag_mask))
    return bytes(ct) + tag


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    full_label = b"tls13 " + label
    hkdf_label = struct.pack(">HB", length, len(full_label)) + full_label + b"\x00"
    out = b""
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(secret, prev + hkdf_label + bytes([counter]), hashlib.sha256).digest()
        out += prev
        counter += 1
    return out[:length]


def _encode_quic_varint(val: int) -> bytes:
    if val < 0x40:
        return bytes([val])
    if val < 0x4000:
        return struct.pack(">H", 0x4000 | val)
    return struct.pack(">I", 0x80000000 | val)


def _build_tls13_client_hello(sni: str) -> bytes:
    sni_b = sni.encode("ascii")
    # SNI extension (0x0000)
    sni_entry = b"\x00" + struct.pack(">H", len(sni_b)) + sni_b
    sni_list = struct.pack(">H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack(">HH", 0x0000, len(sni_list)) + sni_list
    # Supported versions: TLS 1.3 (0x0304)
    ext_ver = struct.pack(">HHBH", 0x002B, 3, 2, 0x0304)
    # ALPN: h3
    alpn_data = b"\x02h3"
    alpn_list = struct.pack(">H", len(alpn_data)) + alpn_data
    ext_alpn = struct.pack(">HH", 0x0010, len(alpn_list)) + alpn_list
    # Key share: X25519 (0x001D, 32 random bytes)
    ks_entry = struct.pack(">HH", 0x001D, 32) + secrets.token_bytes(32)
    ks_list = struct.pack(">H", len(ks_entry)) + ks_entry
    ext_ks = struct.pack(">HH", 0x0033, len(ks_list)) + ks_list
    # Supported groups: X25519
    ext_grp = struct.pack(">HHHH", 0x000A, 4, 2, 0x001D)
    # QUIC transport parameters (0x0039) minimal
    tp = b"\x04\x04\x80\x10\x00\x00\x05\x04\x80\x04\x00\x00"
    ext_tp = struct.pack(">HH", 0x0039, len(tp)) + tp

    exts = ext_sni + ext_ver + ext_alpn + ext_grp + ext_ks + ext_tp
    body = (
        b"\x03\x03"
        + secrets.token_bytes(32)
        + b"\x00"  # empty session id
        + struct.pack(">HHH", 4, 0x1301, 0x1302)  # TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384
        + b"\x01\x00"  # null compression
        + struct.pack(">H", len(exts))
        + exts
    )
    # Handshake header: ClientHello (0x01) + 24-bit length
    return b"\x01" + len(body).to_bytes(3, "big") + body


def build_quic_initial_i1(sni: str = DEFAULT_I1_SNI) -> str:
    """Generate a genuine RFC 9001 QUIC v1 Initial packet carrying a TLS 1.3 ClientHello with `sni`."""
    clean_sni = sanitize_sni(sni)
    dcid = secrets.token_bytes(8)
    scid = secrets.token_bytes(8)
    ch = _build_tls13_client_hello(clean_sni)
    # CRYPTO frame (0x06), offset 0, length, data + PADDING to standard ~1200-byte QUIC Initial
    crypto_frame = b"\x06\x00" + _encode_quic_varint(len(ch)) + ch
    # Keep total UDP datagram comfortably under 1200 B (e.g. ~512 B) so it never fragments on MTU 1280
    target_plain = max(len(crypto_frame) + 16, 420)
    plaintext = crypto_frame.ljust(target_plain, b"\x00")

    # RFC 9001 Section 5.2 QUIC v1 Initial Salt
    quic_v1_salt = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
    init_secret = _hkdf_extract(quic_v1_salt, dcid)
    client_secret = _hkdf_expand_label(init_secret, b"client in", 32)
    key = _hkdf_expand_label(client_secret, b"quic key", 16)
    iv = _hkdf_expand_label(client_secret, b"quic iv", 12)
    hp = _hkdf_expand_label(client_secret, b"quic hp", 16)

    pn = b"\x00\x00\x00\x01"
    nonce = bytes(a ^ b for a, b in zip(iv, b"\x00" * 8 + pn))
    # Header: Long header (0xC3 = Initial + 4-byte PN), Version 1, DCID, SCID, empty token, Length, PN
    first_byte = 0xC3
    payload_len = len(pn) + len(plaintext) + 16
    hdr_prefix = (
        bytes([first_byte])
        + b"\x00\x00\x00\x01"
        + bytes([len(dcid)]) + dcid
        + bytes([len(scid)]) + scid
        + b"\x00"  # token length 0
        + _encode_quic_varint(payload_len)
    )
    aad = hdr_prefix + pn
    ct = _aes128_gcm_encrypt(key, nonce, plaintext, aad)

    # RFC 9001 Section 5.4.1 Header Protection
    sample = ct[0:16]
    hp_mask = _aes128_encrypt_block(sample, _aes128_expand(hp))
    prot_first = first_byte ^ (hp_mask[0] & 0x0F)
    prot_pn = bytes(a ^ b for a, b in zip(pn, hp_mask[1:5]))
    packet = bytes([prot_first]) + hdr_prefix[1:] + prot_pn + ct
    return f"<b 0x{packet.hex()}>"


def build_i1_value(i1_mode: str = DEFAULT_I1_MODE, i1_sni: str = DEFAULT_I1_SNI) -> str:
    """Return the AmneziaWG `I1` CPS string for the selected decoy mode (`off` -> empty)."""
    mode = normalize_i1_mode(i1_mode)
    if mode == "stun":
        return "<b 0x000100002112a442><r 12>"
    if mode == "quic":
        return build_quic_initial_i1(i1_sni)
    return ""


def render_interface_stealth_lines(settings: dict[str, Any], is_client: bool = False) -> list[str]:
    """Render exact `awg` `[Interface]` stealth lines for either server (`awg0.conf`) or client `.conf`."""
    mode = normalize_stealth_mode(settings.get("stealth_mode"))
    def _int_or(key: str, default: int) -> int:
        v = settings.get(key)
        return default if (v is None or v == "") else int(v)

    lines = [
        f"Jc = {_int_or('jc', 5)}",
        f"Jmin = {_int_or('jmin', 48)}",
        f"Jmax = {_int_or('jmax', 900)}",
        f"S1 = {_int_or('s1', 24)}",
        f"S2 = {_int_or('s2', 24)}",
    ]
    if mode in {"awg20", "awg31"}:
        lines.append(f"S3 = {_int_or('s3', 24)}")
        lines.append(f"S4 = {_int_or('s4', 24)}")
    lines.extend(
        [
            f"H1 = {settings.get('h1') or '100000000'}",
            f"H2 = {settings.get('h2') or '600000000'}",
            f"H3 = {settings.get('h3') or '1100000000'}",
            f"H4 = {settings.get('h4') or '1600000000'}",
        ]
    )
    if mode == "awg31":
        hp = str(settings.get("header_protection_key") or "").strip()
        if hp:
            lines.append(f"HeaderProtectionKey = {hp}")
        if str(settings.get("random_trailers") or "on").lower() in {"on", "1", "true"}:
            lines.append("RandomTrailers = on")
        if str(settings.get("disable_cookies") or "on").lower() in {"on", "1", "true"}:
            lines.append("DisableCookies = on")
    if is_client:
        i1_val = str(settings.get("i1_value") or "").strip()
        if i1_val:
            lines.append(f"I1 = {i1_val}")
    return lines


def client_keepalive_value(settings: dict[str, Any]) -> str:
    """Return randomized keepalive range (`22-30`) for AWG 3.1 or fixed `25` for AWG 1.5/2.0."""
    return "22-30" if normalize_stealth_mode(settings.get("stealth_mode")) == "awg31" else "25"
