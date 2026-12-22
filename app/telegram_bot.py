"""Optional Telegram Alerts & Scheduled Auto-Backup for BlueFalcon UI.

Zero external pip dependencies — uses Python stdlib HTTP (with curl IPv4 fallback on Linux
when Cloudflare WARP or IPv6 routes stall). Completely idle unless enabled in Preferences.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

import psutil

from .backup import create_backup_bytes
from .db import get_raw_setting, get_settings, set_setting
from .security import log_audit

TELEGRAM_API_BASE = "https://api.telegram.org"

MONITORED_SERVICES = (
    ("openvpn", "OpenVPN", "openvpn-server@server"),
    ("wireguard", "WireGuard", "wg-quick@wg0"),
    ("amneziawg", "AmneziaWG", "bluefalcon-amneziawg"),
    ("xray", "Xray / 3X-UI", "x-ui"),
)


def _post_json(url: str, payload: dict[str, Any] | None = None, timeout: float = 12.0) -> tuple[bool, dict[str, Any], str]:
    body = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "BlueFalconPanel/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            data = json.loads(raw)
            if data.get("ok"):
                return True, data, ""
            return False, data, str(data.get("description") or "Telegram API error")
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8", errors="replace")
            data = json.loads(raw)
            return False, data, str(data.get("description") or f"HTTP {exc.code}")
        except Exception:
            return False, {}, f"HTTP {exc.code}"
    except Exception as exc:
        # On Linux, retry with curl -4 in case IPv6/WARP stalled urllib
        if os.name == "posix" and shutil.which("curl"):
            try:
                proc = subprocess.run(
                    [
                        "curl",
                        "-4",
                        "-sS",
                        "--max-time",
                        str(int(timeout)),
                        "-H",
                        "Content-Type: application/json",
                        "-d",
                        body.decode("utf-8"),
                        url,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=timeout + 2,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    data = json.loads(proc.stdout)
                    if data.get("ok"):
                        return True, data, ""
                    return False, data, str(data.get("description") or "Telegram API error")
            except Exception:
                pass
        return False, {}, str(exc)


def send_telegram_message(token: str, chat_id: str, text: str) -> tuple[bool, str]:
    clean_token = (token or "").strip()
    clean_chat = str(chat_id or "").strip()
    if not clean_token or not clean_chat:
        return False, "Bot Token and Chat ID are required."
    url = f"{TELEGRAM_API_BASE}/bot{clean_token}/sendMessage"
    ok, _data, err = _post_json(
        url,
        {
            "chat_id": clean_chat,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        },
    )
    return ok, ("" if ok else err)


def send_telegram_document(
    token: str,
    chat_id: str,
    filename: str,
    file_bytes: bytes,
    caption: str = "",
    timeout: float = 30.0,
) -> tuple[bool, str]:
    """Upload a file (e.g. .tar.gz backup) to Telegram via multipart/form-data."""
    clean_token = (token or "").strip()
    clean_chat = str(chat_id or "").strip()
    if not clean_token or not clean_chat:
        return False, "Bot Token and Chat ID are required."

    boundary = f"----BlueFalconBoundary{uuid.uuid4().hex}"
    chunks: list[bytes] = []

    def _add_field(name: str, val: str) -> None:
        chunks.append(f"--{boundary}\r\n".encode("utf-8"))
        chunks.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode("utf-8"))
        chunks.append(f"{val}\r\n".encode("utf-8"))

    _add_field("chat_id", clean_chat)
    if caption:
        _add_field("caption", caption[:1000])
        _add_field("parse_mode", "HTML")

    chunks.append(f"--{boundary}\r\n".encode("utf-8"))
    chunks.append(
        f'Content-Disposition: form-data; name="document"; filename="{filename}"\r\n'
        f"Content-Type: application/gzip\r\n\r\n".encode("utf-8")
    )
    chunks.append(file_bytes)
    chunks.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    body = b"".join(chunks)

    url = f"{TELEGRAM_API_BASE}/bot{clean_token}/sendDocument"
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "User-Agent": "BlueFalconPanel/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if data.get("ok"):
                return True, ""
            return False, str(data.get("description") or "Telegram upload failed")
    except urllib.error.HTTPError as exc:
        try:
            data = json.loads(exc.read().decode("utf-8", errors="replace"))
            return False, str(data.get("description") or f"HTTP {exc.code}")
        except Exception:
            return False, f"HTTP {exc.code}"
    except Exception as exc:
        return False, str(exc)


def detect_telegram_chat_id(token: str) -> tuple[bool, dict[str, Any], str]:
    """Call getUpdates to find the latest chat that messaged this bot."""
    clean_token = (token or "").strip()
    if not clean_token:
        return False, {}, "Enter your Bot Token from @BotFather first."
    url = f"{TELEGRAM_API_BASE}/bot{clean_token}/getUpdates"
    ok, data, err = _post_json(url, {"limit": 20})
    if not ok:
        return False, {}, err or "Could not connect to Telegram API."

    updates = data.get("result") or []
    for upd in reversed(updates):
        msg = upd.get("message") or upd.get("channel_post") or upd.get("edited_message") or {}
        chat = msg.get("chat") or {}
        cid = chat.get("id")
        if cid is not None:
            name = (
                chat.get("title")
                or " ".join(p for p in [chat.get("first_name"), chat.get("last_name")] if p)
                or chat.get("username")
                or str(cid)
            )
            return True, {"chat_id": str(cid), "name": name, "username": chat.get("username") or ""}, ""

    return (
        False,
        {},
        "No messages found yet. Open your bot in Telegram, tap Start (or send 'hi'), then click Auto-Detect again.",
    )


def get_telegram_config(db_path: Path) -> dict[str, Any]:
    """Return full internal Telegram configuration (including raw token)."""
    settings = get_settings(db_path)
    token = get_raw_setting(db_path, "tg_bot_token", "").strip()
    return {
        "enabled": settings.get("tg_enabled", "0") == "1",
        "bot_token": token,
        "chat_id": settings.get("tg_chat_id", "").strip(),
        "alert_security": settings.get("tg_alert_security", "1") == "1",
        "alert_service": settings.get("tg_alert_service", "1") == "1",
        "alert_resources": settings.get("tg_alert_resources", "1") == "1",
        "auto_backup": settings.get("tg_auto_backup", "off").strip().lower(),
        "last_backup_ts": int(settings.get("tg_last_backup_ts") or 0),
        "server_name": settings.get("server_name", "BlueFalcon VPS"),
    }


def notify_security_event(db_path: Path, title: str, details: str) -> None:
    """Fire-and-forget Telegram alert for security events (lockouts, etc.)."""
    cfg = get_telegram_config(db_path)
    if not cfg["enabled"] or not cfg["alert_security"]:
        return
    if not cfg["bot_token"] or not cfg["chat_id"]:
        return

    server = cfg["server_name"]
    msg = f"🛡️ <b>{title}</b>\n<b>Server:</b> {server}\n{details}"

    def _send() -> None:
        send_telegram_message(cfg["bot_token"], cfg["chat_id"], msg)

    threading.Thread(target=_send, daemon=True).start()


def send_backup_to_telegram(
    db_path: Path,
    modules_root: Path,
    panel_version: str = "",
    etc_root: Path | None = None,
) -> tuple[bool, str]:
    """Create a fresh backup archive and deliver it to the configured Telegram chat."""
    cfg = get_telegram_config(db_path)
    if not cfg["bot_token"] or not cfg["chat_id"]:
        return False, "Configure Bot Token and Chat ID first."
    data, filename, included = create_backup_bytes(
        db_path=db_path,
        modules_root=modules_root,
        server_name=cfg["server_name"],
        panel_version=panel_version,
        etc_root=etc_root,
    )
    size_kb = max(1, round(len(data) / 1024))
    caption = (
        f"💾 <b>BlueFalcon Backup</b>\n"
        f"<b>Server:</b> {cfg['server_name']}\n"
        f"<b>Items:</b> {len(included)} ({size_kb} KB)"
    )
    ok, err = send_telegram_document(
        cfg["bot_token"],
        cfg["chat_id"],
        filename=filename,
        file_bytes=data,
        caption=caption,
    )
    if ok:
        set_setting(db_path, "tg_last_backup_ts", str(int(time.time())))
        log_audit(
            db_path,
            "telegram_backup",
            f"Sent backup archive ({filename}, {size_kb} KB) to Telegram",
            actor="system",
            ip="local",
            level="success",
        )
        return True, f"Backup sent to Telegram ({size_kb} KB)."
    return False, err or "Failed to send backup to Telegram."


class TelegramMonitor:
    """Lightweight background monitor for Telegram alerts & scheduled auto-backups."""

    def __init__(
        self,
        db_path: Path,
        modules_root: Path,
        panel_version: str = "",
        interval_sec: int = 60,
    ):
        self.db_path = db_path
        self.modules_root = modules_root
        self.panel_version = panel_version
        self.interval_sec = max(30, int(interval_sec))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_resource_alert_ts = 0.0
        self._last_service_alert: dict[str, float] = {}
        self._service_was_active: dict[str, bool] = {}

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="bf-tg-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        # Short initial delay so startup stays snappy
        self._stop.wait(15)
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:
                pass
            self._stop.wait(self.interval_sec)

    def tick(self) -> None:
        cfg = get_telegram_config(self.db_path)
        if not cfg["enabled"] or not cfg["bot_token"] or not cfg["chat_id"]:
            return
        now = time.time()

        # 1. Resource alert (RAM or Disk >= 90%, 6h cooldown)
        if cfg["alert_resources"] and (now - self._last_resource_alert_ts) >= 6 * 3600:
            try:
                ram_pct = float(psutil.virtual_memory().percent)
                disk_pct = float(psutil.disk_usage("/").percent)
                issues: list[str] = []
                if ram_pct >= 90.0:
                    issues.append(f"RAM usage is at <b>{ram_pct:.1f}%</b>")
                if disk_pct >= 90.0:
                    issues.append(f"Disk usage is at <b>{disk_pct:.1f}%</b>")
                if issues:
                    self._last_resource_alert_ts = now
                    send_telegram_message(
                        cfg["bot_token"],
                        cfg["chat_id"],
                        f"⚠️ <b>High Server Resource Usage</b>\n<b>Server:</b> {cfg['server_name']}\n" + "\n".join(issues),
                    )
            except Exception:
                pass

        # 2. Service Down alert (installed VPN services, 1h cooldown per service)
        if cfg["alert_service"] and shutil.which("systemctl"):
            for mod_id, label, svc in MONITORED_SERVICES:
                if not (self.modules_root / mod_id).is_dir():
                    continue
                try:
                    res = subprocess.run(
                        ["systemctl", "is-active", svc],
                        capture_output=True,
                        text=True,
                        timeout=3,
                        check=False,
                    )
                    active = (res.stdout or "").strip() == "active"
                    prev = self._service_was_active.get(svc)
                    self._service_was_active[svc] = active
                    if prev is True and not active:
                        last_sent = self._last_service_alert.get(svc, 0.0)
                        if (now - last_sent) >= 3600:
                            self._last_service_alert[svc] = now
                            send_telegram_message(
                                cfg["bot_token"],
                                cfg["chat_id"],
                                f"🚨 <b>Service Stopped</b>\n<b>Server:</b> {cfg['server_name']}\n<b>Service:</b> {label} (<code>{svc}</code>) is no longer running.",
                            )
                except Exception:
                    pass

        # 3. Scheduled Auto-Backup (daily = 24h, weekly = 7d)
        sched = cfg["auto_backup"]
        if sched in ("daily", "weekly"):
            period = 86400 if sched == "daily" else 7 * 86400
            last_ts = int(cfg["last_backup_ts"] or 0)
            if (now - last_ts) >= period:
                send_backup_to_telegram(
                    self.db_path,
                    self.modules_root,
                    panel_version=self.panel_version,
                )
