"""Central catalog loader and live background deployment runner for the + Module Store."""

from __future__ import annotations

import copy
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

MAX_HISTORY_ITEMS = 50
MAX_LOG_BYTES = 512 * 1024  # 512 KB cap per task log file


class TaskCancelledError(Exception):
    """Raised when the user cancels a running deployment task."""


def _cache_busted_url(url: str) -> str:
    sep = "&" if "?" in url else "?"
    return f"{url}{sep}t={int(time.time())}"


def _cache_busted_request(url: str) -> urllib.request.Request:
    return urllib.request.Request(
        _cache_busted_url(url),
        headers={
            "User-Agent": "BlueFalcon-UI",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
        },
    )


def _terminate_proc_tree(proc: subprocess.Popen) -> None:
    """Terminate a subprocess and its entire POSIX process group safely."""
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except OSError:
                pass


def _get_main_ipv4_src() -> str | None:
    """Return the VPS's direct physical IPv4 source address from table main (bypasses WARP)."""
    if os.name != "posix" or not shutil.which("ip"):
        return None
    try:
        res = subprocess.run(
            ["ip", "-4", "route", "get", "1.1.1.1", "table", "main"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        tokens = (res.stdout or "").split()
        if "src" in tokens:
            idx = tokens.index("src")
            if idx + 1 < len(tokens):
                return tokens[idx + 1].strip()
    except OSError:
        pass
    return None


def _curl_fetch_once(
    url: str,
    timeout: float,
    force_ipv4: bool = False,
    bind_interface: str | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[bytes | None, int | None, str]:
    """Run curl with Happy Eyeballs (or forced IPv4 / direct interface) and cancel_event support."""
    connect_t = str(max(4, min(10, int(timeout))))
    max_t = str(max(6, int(timeout)))
    cmd = [
        "curl",
        "-sSL",
        "--connect-timeout",
        connect_t,
        "--max-time",
        max_t,
        "--retry",
        "1",
        "--retry-delay",
        "1",
        "-H",
        "Cache-Control: no-cache",
        "-H",
        "Pragma: no-cache",
        "-A",
        "BlueFalcon-UI",
        "-w",
        "\n%{http_code}",
    ]
    if bind_interface:
        cmd.extend(["--interface", bind_interface])
    if force_ipv4:
        cmd.insert(1, "-4")
    cmd.append(_cache_busted_url(url))

    popen_kw: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "stdin": subprocess.DEVNULL,
    }
    if os.name == "posix":
        popen_kw["start_new_session"] = True

    proc = subprocess.Popen(cmd, **popen_kw)
    while proc.poll() is None:
        if cancel_event is not None and cancel_event.is_set():
            _terminate_proc_tree(proc)
            raise TaskCancelledError("Cancelled by user.")
        time.sleep(0.12)

    out_bytes, err_bytes = proc.communicate()
    if cancel_event is not None and cancel_event.is_set():
        raise TaskCancelledError("Cancelled by user.")

    if proc.returncode != 0:
        err_msg = err_bytes.decode("utf-8", errors="replace").strip() or f"curl exited with code {proc.returncode}"
        return None, None, err_msg

    # Parse trailing \n<http_code>
    idx = out_bytes.rfind(b"\n")
    if idx == -1:
        return out_bytes, 200, ""
    code_raw = out_bytes[idx + 1 :].decode("ascii", errors="ignore").strip()
    body = out_bytes[:idx]
    try:
        status_code = int(code_raw)
    except ValueError:
        return out_bytes, 200, ""
    return body, status_code, ""


def fetch_url_bytes(
    url: str,
    timeout: float = 20.0,
    cancel_event: threading.Event | None = None,
    on_status: Callable[[str], None] | None = None,
) -> bytes:
    """Resilient HTTP GET with Happy Eyeballs + automatic IPv4 fallback (WARP/IPv6 safe)."""
    if cancel_event is not None and cancel_event.is_set():
        raise TaskCancelledError("Cancelled by user.")

    if os.name == "posix" and shutil.which("curl"):
        body, status, err = _curl_fetch_once(
            url, timeout=timeout, force_ipv4=False, cancel_event=cancel_event
        )
        if body is not None and status is not None:
            if 200 <= status < 300:
                return body
            raise urllib.error.HTTPError(url, status, f"HTTP {status}", {}, None)

        # Retry forced over IPv4 to bypass stalled/blackholed IPv6 routes
        if on_status is not None:
            on_status("Connection timed out — retrying over IPv4...")
        body4, status4, err4 = _curl_fetch_once(
            url, timeout=timeout, force_ipv4=True, cancel_event=cancel_event
        )
        if body4 is not None and status4 is not None:
            if 200 <= status4 < 300:
                return body4
            raise urllib.error.HTTPError(url, status4, f"HTTP {status4}", {}, None)

        # Tier 3: Bind directly to the VPS's main-table IPv4 to bypass stalled WARP exit nodes
        main_ip = _get_main_ipv4_src()
        if main_ip:
            if on_status is not None:
                on_status(f"Retrying via direct VPS interface ({main_ip})...")
            body_d, status_d, err_d = _curl_fetch_once(
                url,
                timeout=timeout,
                force_ipv4=True,
                bind_interface=main_ip,
                cancel_event=cancel_event,
            )
            if body_d is not None and status_d is not None:
                if 200 <= status_d < 300:
                    return body_d
                raise urllib.error.HTTPError(url, status_d, f"HTTP {status_d}", {}, None)
            raise RuntimeError(err_d or err4 or err or "Download timed out")

        raise RuntimeError(err4 or err or "Download timed out")

    # Non-POSIX fallback (e.g., Windows dev/test environment)
    req = _cache_busted_request(url)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except urllib.error.HTTPError:
        raise
    except (urllib.error.URLError, TimeoutError, socket.timeout):
        if cancel_event is not None and cancel_event.is_set():
            raise TaskCancelledError("Cancelled by user.")
        if on_status is not None:
            on_status("Connection timed out — retrying...")
        with urllib.request.urlopen(_cache_busted_request(url), timeout=timeout) as resp:
            return resp.read()

from .config import CATALOG_CACHE_TTL, FALLBACK_CATALOG

_catalog_lock = threading.Lock()
_catalog_cache: dict[str, Any] = {
    "data": None,
    "fetched_at": 0.0,
    "source": "fallback",
    "refreshing": False,
}


class DeploymentRunner:
    """Thread-safe single-job deployment terminal runner with live log output."""

    def __init__(self, log_path: Path, systemd_service: str = "b-ui"):
        self.log_path = log_path
        self.history_dir = log_path.parent / "logs"
        self.index_path = self.history_dir / "index.json"
        self.systemd_service = systemd_service
        self.boot_id = secrets.token_hex(6)
        self._lock = threading.Lock()
        self._running = False
        self._current_title = ""
        self._current_module_id: str | None = None
        self._current_action: str | None = None
        self._active_proc: subprocess.Popen | None = None
        self._cancel_event = threading.Event()
        self._current_task_id: str | None = None
        self._current_task_file: Path | None = None
        self._current_task_bytes = 0
        self._current_task_truncated = False
        self._current_started_at = 0.0
        self._last_exit_code: int | None = None
        self._needs_reload = False
        self._fleet_servers: list[dict[str, Any]] = []

    def _load_index(self) -> list[dict[str, Any]]:
        if not self.index_path.is_file():
            return []
        try:
            data = json.loads(self.index_path.read_text(encoding="utf-8", errors="replace"))
            return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            return []

    def _save_index(self, entries: list[dict[str, Any]]) -> None:
        self.history_dir.mkdir(parents=True, exist_ok=True)
        # Prune oldest beyond MAX_HISTORY_ITEMS and delete their .log files
        if len(entries) > MAX_HISTORY_ITEMS:
            removed = entries[MAX_HISTORY_ITEMS:]
            entries = entries[:MAX_HISTORY_ITEMS]
            for old in removed:
                old_id = str(old.get("id") or "")
                if old_id:
                    try:
                        (self.history_dir / f"{old_id}.log").unlink(missing_ok=True)
                    except OSError:
                        pass
        tmp = self.index_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(entries, indent=2), encoding="utf-8")
        tmp.replace(self.index_path)

    def _begin_history_task(self, title: str, initial_text: str) -> None:
        now = time.time()
        dt = datetime.fromtimestamp(now, tz=timezone.utc)
        task_id = f"{dt.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"
        self.history_dir.mkdir(parents=True, exist_ok=True)
        task_file = self.history_dir / f"{task_id}.log"
        task_file.write_text(initial_text, encoding="utf-8")

        entry = {
            "id": task_id,
            "title": title,
            "started_at": dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "started_ts": int(now),
            "finished_ts": None,
            "duration_sec": None,
            "status": "running",
            "exit_code": None,
        }
        entries = self._load_index()
        entries.insert(0, entry)
        self._save_index(entries)

        with self._lock:
            self._current_task_id = task_id
            self._current_task_file = task_file
            self._current_task_bytes = len(initial_text.encode("utf-8", errors="replace"))
            self._current_task_truncated = False
            self._current_started_at = now

    def _finish_history_task(self, rc: int, cancelled: bool = False) -> None:
        with self._lock:
            task_id = self._current_task_id
            started = self._current_started_at
        if not task_id:
            return
        now = time.time()
        dur = round(max(0.0, now - started), 1) if started else 0.0
        entries = self._load_index()
        for item in entries:
            if item.get("id") == task_id:
                item["finished_ts"] = int(now)
                item["duration_sec"] = dur
                if cancelled:
                    item["status"] = "cancelled"
                else:
                    item["status"] = "success" if rc == 0 else "failed"
                item["exit_code"] = rc
                break
        self._save_index(entries)

    def list_history(self) -> list[dict[str, Any]]:
        with self._lock:
            running_id = self._current_task_id if self._running else None
        entries = self._load_index()
        # Mark any stale "running" entries from before a crash/restart cleanly
        changed = False
        for item in entries:
            if item.get("status") == "running" and item.get("id") != running_id:
                item["status"] = "success" if item.get("exit_code") == 0 else "stopped"
                changed = True
        if changed:
            self._save_index(entries)
        return entries

    def read_history_log(self, task_id: str) -> tuple[dict[str, Any] | None, str]:
        if not task_id or "/" in task_id or "\\" in task_id or ".." in task_id:
            return None, ""
        entries = self.list_history()
        meta = next((e for e in entries if e.get("id") == task_id), None)
        if meta is None:
            return None, ""
        log_file = self.history_dir / f"{task_id}.log"
        if not log_file.is_file():
            return meta, "Log file is empty or missing."
        try:
            return meta, log_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return meta, "Unable to read log file."

    def delete_history_item(self, task_id: str) -> bool:
        if not task_id or "/" in task_id or "\\" in task_id or ".." in task_id:
            return False
        with self._lock:
            if self._running and self._current_task_id == task_id:
                return False
        entries = self._load_index()
        new_entries = [e for e in entries if e.get("id") != task_id]
        if len(new_entries) == len(entries):
            return False
        self._save_index(new_entries)
        try:
            (self.history_dir / f"{task_id}.log").unlink(missing_ok=True)
        except OSError:
            pass
        return True

    def clear_history(self) -> int:
        with self._lock:
            running_id = self._current_task_id if self._running else None
        entries = self._load_index()
        kept = []
        removed = 0
        for e in entries:
            eid = str(e.get("id") or "")
            if running_id and eid == running_id:
                kept.append(e)
            else:
                removed += 1
                try:
                    (self.history_dir / f"{eid}.log").unlink(missing_ok=True)
                except OSError:
                    pass
        self._save_index(kept)
        return removed

    def status(self) -> dict[str, Any]:
        log_text = ""
        if self.log_path.is_file():
            try:
                log_text = self.log_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                log_text = ""
        with self._lock:
            return {
                "boot_id": self.boot_id,
                "running": self._running,
                "title": self._current_title,
                "module_id": self._current_module_id if self._running else None,
                "action": self._current_action if self._running else None,
                "cancelling": bool(self._running and self._cancel_event.is_set()),
                "task_id": self._current_task_id,
                "exit_code": self._last_exit_code,
                "needs_reload": self._needs_reload,
                "log": log_text,
                "fleet_servers": [dict(s) for s in self._fleet_servers],
            }

    def cancel(self) -> tuple[bool, str]:
        """Cancel the currently running download or deployment subprocess cleanly."""
        with self._lock:
            if not self._running:
                return False, "No task is currently running."
            already = self._cancel_event.is_set()
            self._cancel_event.set()
            proc = self._active_proc
            title = self._current_title

        if not already:
            self._append_log("\n\033[1;33m[*] Cancelling task...\033[0m\n")

        if proc is not None and proc.poll() is None:
            threading.Thread(
                target=_terminate_proc_tree, args=(proc,), daemon=True
            ).start()
        return True, f"Cancelling {title or 'task'}..."

    def clear_reload_flag(self) -> None:
        with self._lock:
            self._needs_reload = False

    def _append_log(self, text: str) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8", errors="replace") as f:
            f.write(text)

        with self._lock:
            task_file = self._current_task_file
            cur_bytes = self._current_task_bytes
            truncated = self._current_task_truncated

        if task_file is not None and not truncated:
            chunk_len = len(text.encode("utf-8", errors="replace"))
            try:
                if cur_bytes + chunk_len > MAX_LOG_BYTES:
                    with task_file.open("a", encoding="utf-8", errors="replace") as tf:
                        tf.write("\n[!] Log truncated at 512 KB limit.\n")
                    with self._lock:
                        self._current_task_truncated = True
                else:
                    with task_file.open("a", encoding="utf-8", errors="replace") as tf:
                        tf.write(text)
                    with self._lock:
                        self._current_task_bytes += chunk_len
            except OSError:
                pass

    def start_command(
        self,
        title: str,
        cmd: list[str],
        env_extra: dict[str, str] | None = None,
        reload_panel_on_success: bool = False,
        module_id: str | None = None,
        action: str | None = None,
    ) -> tuple[bool, str]:
        with self._lock:
            if self._running:
                return False, f"Another task is already running: {self._current_title}"
            self._running = True
            self._current_title = title
            self._current_module_id = module_id
            self._current_action = action
            self._active_proc = None
            self._cancel_event.clear()
            self._last_exit_code = None
            self._needs_reload = False
            self._fleet_servers = []

        header = f"\033[1;34m==> {title}\033[0m\n"
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.write_text(header, encoding="utf-8")
        self._begin_history_task(title, header)

        thread = threading.Thread(
            target=self._run_worker,
            args=(cmd, env_extra or {}, reload_panel_on_success),
            daemon=True,
        )
        thread.start()
        return True, "Task started."

    def start_remote_script(
        self,
        title: str,
        script_url: str,
        env_extra: dict[str, str] | None = None,
        reload_panel_on_success: bool = True,
        module_id: str | None = None,
        action: str | None = None,
    ) -> tuple[bool, str]:
        with self._lock:
            if self._running:
                return False, f"Another task is already running: {self._current_title}"
            self._running = True
            self._current_title = title
            self._current_module_id = module_id
            self._current_action = action
            self._active_proc = None
            self._cancel_event.clear()
            self._last_exit_code = None
            self._needs_reload = False
            self._fleet_servers = []

        header = (
            f"\033[1;34m==> {title}\033[0m\n"
            f"\033[0;36m[*] Checking installer: {script_url}\033[0m\n"
        )
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.write_text(header, encoding="utf-8")
        self._begin_history_task(title, header)

        thread = threading.Thread(
            target=self._run_remote_worker,
            args=(script_url, env_extra or {}, reload_panel_on_success),
            daemon=True,
        )
        thread.start()
        return True, "Task started."

    def start_fleet_task(
        self,
        title: str,
        servers_meta: list[dict[str, Any]],
        worker_fn: Callable[
            [Callable[[Any, str], None], Callable[[Any, str], None], threading.Event],
            int,
        ],
        module_id: str | None = None,
        action: str | None = None,
        reload_panel_on_success: bool = False,
    ) -> tuple[bool, str]:
        """Run a parallel multi-server deployment job with per-server live log tabs."""
        ansi_palette = ["\033[1;36m", "\033[1;35m", "\033[1;33m", "\033[1;32m", "\033[1;34m", "\033[1;31m"]
        srv_entries: list[dict[str, Any]] = []
        color_by_id: dict[str, str] = {}
        name_by_id: dict[str, str] = {}
        for idx, sm in enumerate(servers_meta or []):
            sid = str(sm.get("id", idx))
            raw_nm = str(sm.get("name") or f"Server {sid}").strip()
            nm = re.sub(r"^(?:[\U0001F1E6-\U0001F1FF]{2}\s*)+", "", raw_nm).strip() or raw_nm
            cc = str(sm.get("country_code") or "").strip().lower()
            srv_entries.append({
                "id": sid,
                "name": nm,
                "country_code": cc,
                "status": "running",
                "log": f"\033[1;34m==> {title} · {nm}\033[0m\n",
            })
            color_by_id[sid] = ansi_palette[idx % len(ansi_palette)]
            name_by_id[sid] = nm

        with self._lock:
            if self._running:
                return False, f"Another task is already running: {self._current_title}"
            self._running = True
            self._current_title = title
            self._current_module_id = module_id
            self._current_action = action
            self._active_proc = None
            self._cancel_event.clear()
            self._last_exit_code = None
            self._needs_reload = False
            self._fleet_servers = srv_entries

        header = f"\033[1;34m==> {title} ({len(srv_entries)} server{'s' if len(srv_entries) != 1 else ''})\033[0m\n"
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.write_text(header, encoding="utf-8")
        self._begin_history_task(title, header)

        def log_server(server_id: Any, text: str) -> None:
            if not text:
                return
            key = str(server_id)
            if not text.endswith("\n"):
                text = text + "\n"
            with self._lock:
                for entry in self._fleet_servers:
                    if entry["id"] == key:
                        if len(entry["log"]) < MAX_LOG_BYTES:
                            entry["log"] += text
                        break
            col = color_by_id.get(key, "\033[1;36m")
            nm = name_by_id.get(key, key)
            prefixed = "".join(
                f"{col}[{nm}]\033[0m {ln}\n"
                for ln in text.splitlines()
            )
            if prefixed:
                self._append_log(prefixed)

        def set_server_status(server_id: Any, state: str) -> None:
            key = str(server_id)
            st = state if state in {"running", "ok", "error"} else "running"
            with self._lock:
                for entry in self._fleet_servers:
                    if entry["id"] == key:
                        entry["status"] = st
                        break

        def _runner() -> None:
            rc = 1
            cancelled = False
            try:
                rc = int(worker_fn(log_server, set_server_status, self._cancel_event))
                if self._cancel_event.is_set():
                    cancelled = True
                    rc = 130
                    self._append_log("\n\033[1;33m[!] Fleet task cancelled by user.\033[0m\n")
                elif rc == 0:
                    self._append_log("\n\033[0;32m[✔] Completed successfully across all servers.\033[0m\n")
                else:
                    self._append_log("\n\033[1;33m[!] Finished with errors on one or more servers. Click a red server tab to inspect details.\033[0m\n")
            except TaskCancelledError:
                cancelled = True
                rc = 130
                self._append_log("\n\033[1;33m[!] Fleet task cancelled by user.\033[0m\n")
            except Exception as exc:  # noqa: BLE001
                rc = 1
                self._append_log(f"\n\033[0;31m[✖] Fleet task failed: {exc}\033[0m\n")
            finally:
                with self._lock:
                    for entry in self._fleet_servers:
                        if entry["status"] == "running":
                            entry["status"] = "ok" if rc == 0 else "error"
                    self._last_exit_code = rc
                    self._running = False
                    self._current_module_id = None
                    self._current_action = None
                    self._active_proc = None
                    if rc == 0 and reload_panel_on_success:
                        self._needs_reload = True
                self._finish_history_task(rc, cancelled=cancelled)

            if not cancelled and rc == 0 and reload_panel_on_success:
                self._append_log("\033[0;36m[*] Reloading BlueFalcon Web Panel to mount updates...\033[0m\n")
                self._schedule_panel_restart()

        threading.Thread(target=_runner, daemon=True).start()
        return True, "Fleet task started."

    def _run_remote_worker(
        self,
        script_url: str,
        env_extra: dict[str, str],
        reload_panel_on_success: bool,
    ) -> None:
        tmp_path: str | None = None
        try:
            script_bytes = fetch_url_bytes(
                script_url,
                timeout=20.0,
                cancel_event=self._cancel_event,
                on_status=lambda msg: self._append_log(f"\033[1;33m[*] {msg}\033[0m\n"),
            )
            if self._cancel_event.is_set():
                raise TaskCancelledError("Cancelled by user.")
            fd, tmp_path = tempfile.mkstemp(prefix="bf-mod-", suffix=".sh")
            with os.fdopen(fd, "wb") as f:
                f.write(script_bytes)
            os.chmod(tmp_path, 0o755)
            self._append_log("\033[0;32m[✔] Installer downloaded. Executing...\033[0m\n\n")
            self._execute_subprocess(
                ["bash", tmp_path], env_extra, reload_panel_on_success
            )
        except TaskCancelledError:
            self._append_log("\033[1;33m[!] Installation cancelled by user.\033[0m\n")
            with self._lock:
                self._last_exit_code = 130
                self._running = False
                self._current_module_id = None
                self._current_action = None
                self._active_proc = None
            self._finish_history_task(130, cancelled=True)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                self._append_log(
                    "\033[1;33m[!] Module installer is not published yet (v1.0 scaffold).\033[0m\n"
                    f"    URL returned HTTP 404: {script_url}\n"
                )
            else:
                self._append_log(
                    f"\033[0;31m[✖] Failed to fetch installer (HTTP {exc.code}).\033[0m\n"
                )
            with self._lock:
                self._last_exit_code = 1
                self._running = False
                self._current_module_id = None
                self._current_action = None
                self._active_proc = None
            self._finish_history_task(1)
        except Exception as exc:  # noqa: BLE001
            self._append_log(f"\033[0;31m[✖] Error: {exc}\033[0m\n")
            with self._lock:
                self._last_exit_code = 1
                self._running = False
                self._current_module_id = None
                self._current_action = None
                self._active_proc = None
            self._finish_history_task(1)
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    def _run_worker(
        self,
        cmd: list[str],
        env_extra: dict[str, str],
        reload_panel_on_success: bool,
    ) -> None:
        self._execute_subprocess(cmd, env_extra, reload_panel_on_success)

    def _execute_subprocess(
        self,
        cmd: list[str],
        env_extra: dict[str, str],
        reload_panel_on_success: bool,
    ) -> None:
        env = os.environ.copy()
        env["DEBIAN_FRONTEND"] = "noninteractive"
        env["PYTHONUNBUFFERED"] = "1"
        env["BF_NO_LAUNCH"] = "1"
        env["BF_NON_INTERACTIVE"] = "1"
        env["BF_FROM_PANEL"] = "1"
        env.update(env_extra)
        rc = 1
        cancelled = False
        try:
            if self._cancel_event.is_set():
                cancelled = True
                rc = 130
                self._append_log("\n\033[1;33m[!] Task cancelled by user.\033[0m\n")
            else:
                popen_kw: dict[str, Any] = {
                    "stdout": subprocess.PIPE,
                    "stderr": subprocess.STDOUT,
                    "stdin": subprocess.DEVNULL,
                    "text": True,
                    "bufsize": 1,
                    "env": env,
                }
                if os.name == "posix":
                    popen_kw["start_new_session"] = True
                proc = subprocess.Popen(cmd, **popen_kw)
                with self._lock:
                    self._active_proc = proc
                if self._cancel_event.is_set():
                    _terminate_proc_tree(proc)
                assert proc.stdout is not None
                for line in proc.stdout:
                    self._append_log(line)
                proc.wait()
                if self._cancel_event.is_set():
                    cancelled = True
                    rc = 130
                    self._append_log("\n\033[1;33m[!] Task cancelled by user.\033[0m\n")
                else:
                    rc = proc.returncode
                    if rc == 0:
                        self._append_log("\n\033[0;32m[✔] Completed successfully.\033[0m\n")
                    else:
                        self._append_log(
                            f"\n\033[0;31m[✖] Process exited with code {rc}.\033[0m\n"
                        )
        except Exception as exc:  # noqa: BLE001
            self._append_log(f"\n\033[0;31m[✖] Execution error: {exc}\033[0m\n")
            rc = 1
        finally:
            with self._lock:
                self._last_exit_code = rc
                self._running = False
                self._current_module_id = None
                self._current_action = None
                self._active_proc = None
                if not cancelled and rc == 0 and reload_panel_on_success:
                    self._needs_reload = True
            self._finish_history_task(rc, cancelled=cancelled)

        if not cancelled and rc == 0 and reload_panel_on_success:
            self._append_log("\033[0;36m[*] Reloading BlueFalcon Web Panel to mount updates...\033[0m\n")
            self._schedule_panel_restart()

    def _schedule_panel_restart(self) -> None:
        """Restart systemd service cleanly outside our cgroup without timer-property pitfalls."""
        if not shutil.which("systemctl"):
            return
        svc = (self.systemd_service or "b-ui").strip() or "b-ui"
        try:
            check = subprocess.run(
                ["systemctl", "is-active", "--quiet", svc],
                check=False,
            )
            if check.returncode != 0:
                return

            # Give the browser's poll loop a brief moment to fetch the final line before restarting
            time.sleep(0.8)

            if shutil.which("systemd-run"):
                res = subprocess.run(
                    [
                        "systemd-run",
                        "--quiet",
                        "--collect",
                        "--no-block",
                        "systemctl",
                        "restart",
                        svc,
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    stdin=subprocess.DEVNULL,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if res.returncode == 0:
                    return

            # Direct non-blocking handoff to PID 1 systemd as guaranteed fallback
            fb = subprocess.run(
                ["systemctl", "restart", "--no-block", svc],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                text=True,
                timeout=5,
                check=False,
            )
            if fb.returncode != 0 and fb.stderr:
                self._append_log(f"\033[1;33m[!] Panel restart notice: {fb.stderr.strip()}\033[0m\n")
        except OSError as exc:
            self._append_log(f"\033[1;33m[!] Panel restart notice: {exc}\033[0m\n")


def _fetch_catalog_remote(catalog_url: str, timeout: float = 5.0) -> dict[str, Any] | None:
    try:
        raw = fetch_url_bytes(catalog_url, timeout=timeout)
        data = json.loads(raw.decode("utf-8"))
        if isinstance(data, dict) and isinstance(data.get("modules"), list):
            return data
    except Exception:  # noqa: BLE001
        pass
    return None


def _refresh_catalog_bg(catalog_url: str) -> None:
    try:
        data = _fetch_catalog_remote(catalog_url, timeout=3.0)
        now = time.time()
        with _catalog_lock:
            if data is not None:
                _catalog_cache["data"] = data
                _catalog_cache["fetched_at"] = now
                _catalog_cache["source"] = "remote"
            elif _catalog_cache["data"] is None:
                _catalog_cache["data"] = copy.deepcopy(FALLBACK_CATALOG)
                _catalog_cache["fetched_at"] = now
                _catalog_cache["source"] = "fallback"
            else:
                # Back off slightly before retrying a failed background refresh
                _catalog_cache["fetched_at"] = now
    finally:
        with _catalog_lock:
            _catalog_cache["refreshing"] = False


def fetch_catalog(
    catalog_url: str,
    fetch_enabled: bool = True,
    force_refresh: bool = False,
) -> tuple[dict[str, Any], str]:
    """Load catalog from GitHub using non-blocking stale-while-revalidate (sync only on force_refresh)."""
    now = time.time()
    if force_refresh and fetch_enabled and catalog_url:
        data = _fetch_catalog_remote(catalog_url, timeout=4.0)
        if data is not None:
            with _catalog_lock:
                _catalog_cache["data"] = data
                _catalog_cache["fetched_at"] = now
                _catalog_cache["source"] = "remote"
            return copy.deepcopy(data), "remote"

    should_bg_refresh = False
    with _catalog_lock:
        cached = _catalog_cache["data"]
        age = now - _catalog_cache["fetched_at"]
        is_fresh = cached is not None and age < CATALOG_CACHE_TTL
        if not is_fresh and fetch_enabled and catalog_url and not _catalog_cache["refreshing"]:
            _catalog_cache["refreshing"] = True
            should_bg_refresh = True

        if cached is not None:
            result = copy.deepcopy(cached)
            source = str(_catalog_cache["source"])
        else:
            result = copy.deepcopy(FALLBACK_CATALOG)
            source = "fallback"
            if not fetch_enabled or not catalog_url:
                _catalog_cache["data"] = copy.deepcopy(FALLBACK_CATALOG)
                _catalog_cache["fetched_at"] = now
                _catalog_cache["source"] = "fallback"

    if should_bg_refresh:
        threading.Thread(
            target=_refresh_catalog_bg, args=(catalog_url,), daemon=True
        ).start()

    return result, source


def _resolve_module_paths(
    entry: dict[str, Any], modules_root: Path, bin_dir: Path
) -> tuple[Path, Path | None]:
    mod_id = str(entry.get("id", "")).strip()
    shortcut = str(entry.get("shortcut", "")).strip()
    install_dir = modules_root / mod_id
    shortcut_path = (bin_dir / shortcut) if (shortcut and shortcut != "b-ui") else None
    return install_dir, shortcut_path


def get_enriched_catalog(
    catalog_url: str,
    modules_root: Path,
    bin_dir: Path,
    loaded_plugin_ids: set[str],
    failed_plugin_ids: set[str],
    fetch_enabled: bool = True,
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Return catalog enriched with live installed state, version, and plugin status."""
    raw, source = fetch_catalog(
        catalog_url, fetch_enabled=fetch_enabled, force_refresh=force_refresh
    )
    enriched_modules = []
    for mod in raw.get("modules", []):
        item = dict(mod)
        mod_id = str(item.get("id", ""))
        install_dir, shortcut_path = _resolve_module_paths(item, modules_root, bin_dir)
        installed = bool(
            (install_dir / "data" / ".installed").is_file()
            or (shortcut_path is not None and shortcut_path.exists())
            or (mod_id in loaded_plugin_ids)
        )
        version = ""
        ver_file = install_dir / "VERSION"
        if ver_file.is_file():
            version = ver_file.read_text(encoding="utf-8").strip()

        item["installed"] = installed
        item["installed_version"] = version or ("installed" if installed else "")
        item["has_plugin"] = mod_id in loaded_plugin_ids
        item["plugin_error"] = mod_id in failed_plugin_ids
        item["url_prefix"] = f"/{mod_id}"
        enriched_modules.append(item)

    enriched_modules.sort(key=lambda m: (int(m.get("order", 100)), m.get("name", "")))
    return {
        "source": source,
        "suite_version": raw.get("suite_version", ""),
        "modules": enriched_modules,
    }
