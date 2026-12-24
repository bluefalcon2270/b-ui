"""Flask application factory for BlueFalcon UI Core."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

from flask import Flask, jsonify, request, session
from jinja2 import ChoiceLoader, FileSystemLoader

from .catalog import DeploymentRunner, fetch_catalog
from .config import build_config
from .db import get_raw_setting, get_settings, init_db
from .plugins import discover_and_register_plugins
from .routes.api import api_bp
from .routes.auth import auth_bp, login_required
from .routes.core import BUILTIN_TOOL_IDS, core_bp, render_tool_install_page
from .routes.portal import portal_bp
from .routes.users import users_bp
from .security import get_or_create_csrf_token, validate_csrf_request
from .telegram_bot import TelegramMonitor
from .telemetry import MetricsRecorder
from .unified_users import ProtocolAdapter, UnifiedQuotaDaemon
from .ui.registry import (
    UI_DIR,
    discover_themes,
    normalize_color_mode,
    resolve_theme,
    ui_bp,
)

_HTML_ATTR_RE = re.compile(r"""(\b(?:href|src|action)\s*=\s*["'])(/(?!/))([^"']*)""")


class SecretPathMiddleware:
    """Real WSGI prefix router for optional Secret Panel URL (like 3X-UI / Sanaei).

    When `panel_secret_path` is set (e.g. `bluefalcon`):
    - Only `/<secret>` and `/<secret>/...` reach the panel (setting SCRIPT_NAME so Flask's
      url_for() generates prefixed redirects automatically).
    - Visiting `/`, `/login`, `/dashboard`, `/api/...` without `/<secret>` returns 404.
    - Public VPN download/status links (`/qr-dl/` and `/status/`) stay reachable either way.
    """

    def __init__(self, wsgi_app: Any, db_path: Path):
        self.wsgi_app = wsgi_app
        self.db_path = db_path

    def __call__(self, environ: dict[str, Any], start_response: Any) -> Any:
        path = environ.get("PATH_INFO") or "/"

        # Never allow external direct hits to internal /_portal namespace
        if path == "/_portal" or path.startswith("/_portal/"):
            return self._not_found(start_response)

        # 1. Isolated Normal User Portal route (/<portal_path> -> /_portal/...)
        portal_on = get_raw_setting(self.db_path, "portal_enabled", "0") == "1"
        portal_slug = get_raw_setting(self.db_path, "portal_path", "portal").strip().strip("/")
        if portal_on and portal_slug:
            p_prefix = f"/{portal_slug}"
            if path == p_prefix or path.startswith(p_prefix + "/"):
                rest = path[len(p_prefix) :] or "/"
                environ["BF_PORTAL_PREFIX"] = p_prefix
                environ["PATH_INFO"] = "/_portal" + rest
                return self.wsgi_app(environ, start_response)

        # 2. Optional Admin Secret Panel URL prefix routing
        secret = get_raw_setting(self.db_path, "panel_secret_path", "").strip().strip("/")
        if not secret:
            return self.wsgi_app(environ, start_response)

        prefix = f"/{secret}"
        if path == prefix or path.startswith(prefix + "/"):
            environ["SCRIPT_NAME"] = (environ.get("SCRIPT_NAME") or "") + prefix
            environ["PATH_INFO"] = path[len(prefix) :] or "/"
            return self.wsgi_app(environ, start_response)

        # Keep public VPN QR downloads, live subscriptions (/sub/), read-only status links, and Portal CSS assets reachable
        if "/qr-dl/" in path or "/status/" in path or path.startswith("/sub/") or (portal_on and path.startswith("/ui/")):
            return self.wsgi_app(environ, start_response)

        return self._not_found(start_response)

    @staticmethod
    def _not_found(start_response: Any) -> list[bytes]:
        body = b"404 Not Found\n"
        start_response(
            "404 Not Found",
            [
                ("Content-Type", "text/plain; charset=utf-8"),
                ("Content-Length", str(len(body))),
            ],
        )
        return [body]


def create_app(config_overrides: dict[str, Any] | None = None) -> Flask:
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.jinja_loader = ChoiceLoader(
        [app.jinja_loader, FileSystemLoader(str(UI_DIR))]
    )

    cfg = build_config(config_overrides)
    app.config.update(cfg)

    db_path: Path = Path(app.config["BF_DB_PATH"])
    default_urls = bool(
        app.config.get("BF_DEFAULT_PANEL_URLS", not bool(app.config.get("TESTING", False)))
    )
    secret_key = init_db(
        db_path,
        default_port=int(app.config["BF_DEFAULT_PORT"]),
        default_panel_urls=default_urls,
    )
    app.secret_key = secret_key
    app.config.setdefault("SESSION_COOKIE_HTTPONLY", True)
    app.config.setdefault("SESSION_COOKIE_SAMESITE", "Lax")

    # Shared deployment terminal runner & persistent telemetry recorder
    runner = DeploymentRunner(
        log_path=Path(app.config["BF_DEPLOY_LOG"]),
        systemd_service=str(app.config["BF_SYSTEMD_SERVICE"]),
    )
    metrics = MetricsRecorder(db_path=db_path)
    tg_monitor = TelegramMonitor(
        db_path=db_path,
        modules_root=Path(app.config["BF_MODULES_ROOT"]),
        panel_version=str(app.config["BF_VERSION"]),
    )
    unified_adapter = ProtocolAdapter(
        modules_root=Path(app.config["BF_MODULES_ROOT"]),
        app_config=app.config,
    )
    quota_daemon = UnifiedQuotaDaemon(db_path=db_path, adapter=unified_adapter)
    if not app.config.get("TESTING", False):
        metrics.start()
        tg_monitor.start()
        quota_daemon.start()

    # Register core & isolated UI blueprints first
    app.register_blueprint(ui_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(core_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(portal_bp)
    app.register_blueprint(api_bp)

    # Expose Panel Core helpers to plugins before plugin import
    bf_ext: dict[str, Any] = {
        "login_required": login_required,
        "runner": runner,
        "metrics": metrics,
        "tg_monitor": tg_monitor,
        "unified_adapter": unified_adapter,
        "quota_daemon": quota_daemon,
        "loaded_plugins": [],
        "failed_plugins": [],
        "rescan_plugins": None,
    }
    app.extensions["bluefalcon"] = bf_ext

    def rescan_plugins() -> None:
        loaded, failed = discover_and_register_plugins(
            app, Path(app.config["BF_MODULES_ROOT"])
        )
        bf_ext["loaded_plugins"] = loaded
        bf_ext["failed_plugins"] = failed

    bf_ext["rescan_plugins"] = rescan_plugins
    rescan_plugins()

    def is_builtin_tool_installed(tool_id: str) -> bool:
        mroot = Path(app.config["BF_MODULES_ROOT"])
        tdir = mroot / tool_id
        if (tdir / "data" / ".installed").is_file() or (tdir / "VERSION").is_file():
            return True
        if tdir.is_dir() and (tdir / "panel_plugin" / "manifest.json").is_file() and not (tdir / "install.sh").is_file():
            return True
        return False

    @app.before_request
    def enforce_security_guards():
        # Global CSRF validation on mutating requests
        csrf_enabled = app.config.get(
            "BF_CSRF_ENABLED", not bool(app.config.get("TESTING", False))
        )
        if csrf_enabled and request.method in ("POST", "PUT", "PATCH", "DELETE"):
            if not validate_csrf_request():
                return (
                    jsonify(
                        {
                            "ok": False,
                            "error": "Security token expired or missing. Please refresh the page and try again.",
                        }
                    ),
                    403,
                )

        # Seamless Install <-> Active switching for direct per-tool tabs (/<tool_id> or /<tool_id>/)
        if request.method == "GET" and session.get("logged_in"):
            clean = (request.path or "").strip("/")
            if clean in BUILTIN_TOOL_IDS:
                if not is_builtin_tool_installed(clean):
                    return render_tool_install_page(clean)
                loaded_ids = {p.id for p in bf_ext["loaded_plugins"]}
                failed_ids = {p.id for p in bf_ext["failed_plugins"]}
                if clean not in loaded_ids and clean not in failed_ids:
                    rescan_plugins()

    @app.after_request
    def rewrite_secret_path_html(response):
        secret = get_raw_setting(db_path, "panel_secret_path", "").strip().strip("/")
        if (
            secret
            and request.script_root
            and response.status_code == 200
            and not response.direct_passthrough
            and "text/html" in (response.content_type or "").lower()
        ):
            try:
                text = response.get_data(as_text=True)

                def _repl(m: re.Match[str]) -> str:
                    attr_eq, _slash, rest = m.group(1), m.group(2), m.group(3)
                    if rest == secret or rest.startswith(secret + "/"):
                        return m.group(0)
                    if "/qr-dl/" in f"/{rest}" or "/status/" in f"/{rest}":
                        return m.group(0)
                    return f"{attr_eq}/{secret}/{rest}"

                rewritten = _HTML_ATTR_RE.sub(_repl, text)
                if rewritten != text:
                    response.set_data(rewritten)
            except Exception:
                pass
        return response

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        settings = get_settings(db_path)
        available_themes = discover_themes()
        active_theme = resolve_theme(settings.get("ui_theme"))
        color_mode = normalize_color_mode(settings.get("ui_color_mode"))
        secret = (settings.get("panel_secret_path") or "").strip().strip("/")

        # Build permanent sidebar tool tabs (all built-in tools + any third-party loaded plugins)
        failed_ids = {p.id for p in bf_ext["failed_plugins"]}
        loaded_by_id = {p.id: p for p in bf_ext["loaded_plugins"]}
        cat, _ = fetch_catalog(
            catalog_url=app.config["BF_CATALOG_URL"],
            fetch_enabled=False,
        )
        sidebar_tools: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for mod in sorted(cat.get("modules") or [], key=lambda m: (int(m.get("order", 100)), str(m.get("name", "")).lower())):
            mid = str(mod.get("id") or "").strip().lower()
            if not mid or mid in failed_ids:
                continue
            seen_ids.add(mid)
            inst = is_builtin_tool_installed(mid)
            if inst and mid in loaded_by_id:
                url_pref = loaded_by_id[mid].url_prefix
            else:
                url_pref = f"/{mid}"
            sidebar_tools.append(
                {
                    "id": mid,
                    "name": str(mod.get("short_name") or mod.get("name") or mid.title()),
                    "icon": str(mod.get("icon") or "box"),
                    "url_prefix": url_pref,
                    "installed": inst,
                }
            )
        for p in bf_ext["loaded_plugins"]:
            if p.id not in seen_ids:
                sidebar_tools.append(
                    {
                        "id": p.id,
                        "name": p.name,
                        "icon": p.icon,
                        "url_prefix": p.url_prefix,
                        "installed": True,
                    }
                )

        return {
            "panel_version": app.config["BF_VERSION"],
            "settings": settings,
            "base_path": f"/{secret}" if (secret and request.script_root) else "",
            "tg_token_set": bool(get_raw_setting(db_path, "tg_bot_token", "").strip()),
            "csrf_token": get_or_create_csrf_token(),
            "loaded_plugins": bf_ext["loaded_plugins"],
            "failed_plugins": bf_ext["failed_plugins"],
            "sidebar_tools": sidebar_tools,
            "available_themes": available_themes,
            "active_theme": active_theme,
            "color_mode": color_mode,
        }

    app.wsgi_app = SecretPathMiddleware(app.wsgi_app, db_path)  # type: ignore[method-assign]
    return app
