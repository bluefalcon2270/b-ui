"""Security primitives for BlueFalcon UI Core.

Includes:
- Brute-force login lockout (SQLite-backed per-IP tracking)
- CSRF token generation & validation
- Optional Secret Panel URL validation & generation
- Pure-Python RFC 6238 TOTP (2-Step Login) with zero external pip deps
- Activity History (audit_log) capped at 500 rows
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import shutil
import string
import struct
import subprocess
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from flask import request, session

from .db import get_connection

LOCKOUT_MAX_ATTEMPTS = 5
LOCKOUT_WINDOW_SEC = 15 * 60
LOCKOUT_DURATION_SEC = 15 * 60
AUDIT_MAX_ROWS = 500

SECRET_PATH_RE = re.compile(r"^[A-Za-z0-9_-]{3,48}$")
RESERVED_SECRET_PATHS = frozenset(
    {
        "login",
        "logout",
        "setup",
        "dashboard",
        "users",
        "store",
        "preferences",
        "api",
        "ui",
        "static",
        "_portal",
        "essentials",
        "warp",
        "openvpn",
        "wireguard",
        "amneziawg",
        "xray",
        "sub",
        "qr-dl",
        "favicon.ico",
        "robots.txt",
    }
)


# ---------------------------------------------------------------------------
# Client IP & CSRF
# ---------------------------------------------------------------------------


def get_client_ip() -> str:
    """Return the direct client IP address for rate limiting and audit logs."""
    try:
        return (request.remote_addr or "unknown").strip() or "unknown"
    except RuntimeError:
        return "cli"


def get_or_create_csrf_token() -> str:
    """Return the current session's CSRF token, creating one if absent."""
    token = session.get("bf_csrf")
    if not isinstance(token, str) or len(token) < 24:
        token = secrets.token_urlsafe(32)
        session["bf_csrf"] = token
    return token


def validate_csrf_request() -> bool:
    """Validate CSRF token sent via X-BF-CSRF header or form field."""
    expected = session.get("bf_csrf")
    if not isinstance(expected, str) or not expected:
        return False
    provided = request.headers.get("X-BF-CSRF") or ""
    if not provided:
        provided = request.form.get("csrf_token") or ""
    if not provided and request.is_json:
        body = request.get_json(silent=True)
        if isinstance(body, dict) and isinstance(body.get("csrf_token"), str):
            provided = body["csrf_token"]
    if not provided:
        return False
    return hmac.compare_digest(expected, provided)


# ---------------------------------------------------------------------------
# Brute-Force Login Lockout
# ---------------------------------------------------------------------------


def check_login_lockout(
    db_path: Path, ip: str, now: int | None = None
) -> tuple[bool, int]:
    """Return (is_locked, remaining_seconds) for the given client IP."""
    ts = int(time.time()) if now is None else int(now)
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT locked_until FROM login_attempts WHERE ip = ?",
            (ip,),
        ).fetchone()
        if not row:
            return False, 0
        locked_until = int(row["locked_until"] or 0)
        if locked_until > ts:
            return True, locked_until - ts
        if locked_until > 0:
            conn.execute("DELETE FROM login_attempts WHERE ip = ?", (ip,))
            conn.commit()
        return False, 0
    finally:
        conn.close()


def record_login_failure(
    db_path: Path, ip: str, now: int | None = None
) -> tuple[bool, int, int]:
    """Record a failed login attempt for IP.

    Returns (just_locked, attempt_count, lockout_remaining_seconds).
    """
    ts = int(time.time()) if now is None else int(now)
    conn = get_connection(db_path)
    try:
        row = conn.execute(
            "SELECT count, first_ts, locked_until FROM login_attempts WHERE ip = ?",
            (ip,),
        ).fetchone()
        if not row or (ts - int(row["first_ts"] or 0)) > LOCKOUT_WINDOW_SEC:
            count = 1
            first_ts = ts
            locked_until = 0
        else:
            count = int(row["count"] or 0) + 1
            first_ts = int(row["first_ts"] or ts)
            locked_until = int(row["locked_until"] or 0)

        just_locked = False
        if count >= LOCKOUT_MAX_ATTEMPTS:
            locked_until = ts + LOCKOUT_DURATION_SEC
            just_locked = True

        conn.execute(
            """
            INSERT INTO login_attempts (ip, count, first_ts, locked_until)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                count = excluded.count,
                first_ts = excluded.first_ts,
                locked_until = excluded.locked_until
            """,
            (ip, count, first_ts, locked_until),
        )
        conn.commit()
        rem = max(0, locked_until - ts) if locked_until > ts else 0
        return just_locked, count, rem
    finally:
        conn.close()


def clear_login_failures(db_path: Path, ip: str) -> None:
    """Clear failed login attempts for a single IP after successful sign-in."""
    conn = get_connection(db_path)
    try:
        conn.execute("DELETE FROM login_attempts WHERE ip = ?", (ip,))
        conn.commit()
    finally:
        conn.close()


def clear_all_lockouts(db_path: Path) -> int:
    """Clear all login lockouts (used by CLI recovery)."""
    conn = get_connection(db_path)
    try:
        cur = conn.execute("DELETE FROM login_attempts")
        conn.commit()
        return int(cur.rowcount or 0)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Secret Panel URL
# ---------------------------------------------------------------------------


def normalize_secret_path(raw: str) -> str:
    """Strip whitespace and leading/trailing slashes from a secret URL slug."""
    return (raw or "").strip().strip("/")


def validate_secret_path(raw: str) -> tuple[bool, str, str]:
    """Validate a Secret Panel URL path segment."""
    clean = normalize_secret_path(raw)
    if not clean:
        return False, "", "Secret path cannot be empty."
    if "/" in clean:
        return False, clean, "Use a single path segment without slashes (e.g. my-panel-9x2k)."
    if not SECRET_PATH_RE.match(clean):
        return (
            False,
            clean,
            "Secret path must be 3 to 48 characters using letters, numbers, '-' or '_'.",
        )
    if clean.lower() in RESERVED_SECRET_PATHS:
        return False, clean, f"'{clean}' is reserved by the panel. Choose another path."
    return True, clean, ""


def generate_secret_path(length: int = 12) -> str:
    """Generate a random URL-safe alphanumeric secret path."""
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(max(8, length)))


# ---------------------------------------------------------------------------
# Pure-Python RFC 6238 TOTP (2-Step Login)
# ---------------------------------------------------------------------------


def generate_totp_secret() -> str:
    """Generate a 160-bit Base32 TOTP secret (compatible with Google Authenticator)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _decode_b32(secret: str) -> bytes:
    cleaned = re.sub(r"[\s-]+", "", (secret or "").upper())
    pad = (-len(cleaned)) % 8
    return base64.b32decode(cleaned + ("=" * pad), casefold=True)


def totp_code(
    secret: str,
    timestamp: float | None = None,
    step: int = 30,
    digits: int = 6,
) -> str:
    """Compute a 6-digit RFC 6238 HMAC-SHA1 TOTP code."""
    key = _decode_b32(secret)
    ts = time.time() if timestamp is None else float(timestamp)
    counter = int(ts // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10**digits)).zfill(digits)


def verify_totp(
    secret: str,
    code: str,
    timestamp: float | None = None,
    window: int = 1,
    step: int = 30,
) -> bool:
    """Verify a 6-digit TOTP code allowing ±window time steps for clock drift."""
    clean_code = re.sub(r"[\s-]+", "", (code or "").strip())
    if not secret or len(clean_code) != 6 or not clean_code.isdigit():
        return False
    ts = time.time() if timestamp is None else float(timestamp)
    try:
        for delta in range(-window, window + 1):
            expected = totp_code(secret, timestamp=ts + (delta * step), step=step)
            if hmac.compare_digest(expected, clean_code):
                return True
    except Exception:
        return False
    return False


def build_totp_uri(
    secret: str,
    account: str,
    issuer: str = "BlueFalcon Panel",
) -> str:
    """Build standard otpauth:// URI for authenticator apps."""
    label = quote(f"{issuer}:{account or 'admin'}")
    iss = quote(issuer)
    return f"otpauth://totp/{label}?secret={secret}&issuer={iss}&algorithm=SHA1&digits=6&period=30"


def generate_qr_svg(data: str) -> str | None:
    """Render an inline SVG QR code via system qrencode if installed."""
    qrencode = shutil.which("qrencode")
    if not qrencode:
        return None
    try:
        proc = subprocess.run(
            [qrencode, "-t", "SVG", "-m", "2", "-o", "-"],
            input=data.encode("utf-8"),
            capture_output=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            svg = proc.stdout.decode("utf-8", errors="ignore").strip()
            if "<svg" in svg:
                return svg
    except Exception:
        return None
    return None


# ---------------------------------------------------------------------------
# Activity History (Audit Log)
# ---------------------------------------------------------------------------


def log_audit(
    db_path: Path,
    event: str,
    summary: str,
    actor: str = "",
    ip: str = "",
    level: str = "info",
) -> None:
    """Append an event to the panel activity history (capped at 500 newest rows)."""
    clean_level = level if level in ("info", "success", "warn", "error") else "info"
    ts = int(time.time())
    conn = get_connection(db_path)
    try:
        conn.execute(
            """
            INSERT INTO audit_log (ts, event, actor, ip, summary, level)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                ts,
                (event or "event")[:64],
                (actor or "")[:64],
                (ip or "")[:64],
                (summary or "")[:255],
                clean_level,
            ),
        )
        conn.execute(
            """
            DELETE FROM audit_log
            WHERE id NOT IN (
                SELECT id FROM audit_log ORDER BY id DESC LIMIT ?
            )
            """,
            (AUDIT_MAX_ROWS,),
        )
        conn.commit()
    except Exception:
        # Audit logging must never break normal panel operations
        pass
    finally:
        conn.close()


def list_audit_logs(db_path: Path, limit: int = 200) -> list[dict[str, Any]]:
    """Return recent activity history entries, newest first."""
    safe_limit = max(1, min(int(limit), AUDIT_MAX_ROWS))
    conn = get_connection(db_path)
    try:
        rows = conn.execute(
            """
            SELECT id, ts, event, actor, ip, summary, level
            FROM audit_log
            ORDER BY id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def clear_audit_logs(db_path: Path) -> None:
    """Clear all entries from the activity history."""
    conn = get_connection(db_path)
    try:
        conn.execute("DELETE FROM audit_log")
        conn.commit()
    finally:
        conn.close()
