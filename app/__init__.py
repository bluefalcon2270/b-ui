"""Flask application factory for BlueFalcon UI Core."""

from __future__ import annotations

from pathlib import Path
import hmac
import re
import secrets
from typing import Any

from flask import Flask, g, jsonify, render_template, request, session
from jinja2 import ChoiceLoader, FileSystemLoader

from .catalog import DeploymentRunner, fetch_catalog
from .cluster import (
    build_cluster_context_header,
    fanout_request_to_servers,
    get_server,
    is_per_server_path,
    list_servers,
    parse_cluster_context_header,
    proxy_request_to_subserver,
)
from .config import build_config
from .db import get_raw_setting, get_settings, init_db
from .plugins import discover_and_register_plugins
from .routes.api import api_bp
from .routes.auth import auth_bp, login_required
from .routes.cluster_api import cluster_api_bp
from .routes.core import BUILTIN_TOOL_IDS, core_bp, render_tool_install_page
from .routes.fleet import fleet_bp
from .routes.portal import portal_bp
from .routes.servers import servers_bp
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

        # Cluster Main->Sub-Server & internal local fan-out requests bypass Secret Panel URL prefix cleanly
        if environ.get("HTTP_X_BF_CLUSTER_TOKEN") or environ.get("HTTP_X_BF_LOCAL_FANOUT"):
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

        # Keep public VPN QR downloads, live subscriptions (/sub/), 1-click Cluster SSO, favicon, read-only status links, and Portal CSS assets reachable
        if path in ("/cluster-sso", "/favicon.ico") or "/qr-dl/" in path or "/status/" in path or path.startswith("/sub/") or (portal_on and path.startswith("/ui/")):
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
    app.config["BF_LOCAL_FANOUT_SECRET"] = secrets.token_hex(24)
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
    app.register_blueprint(servers_bp)
    app.register_blueprint(cluster_api_bp)
    app.register_blueprint(fleet_bp)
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

    def _get_active_server_ids() -> list[int]:
        raw_ids = session.get("active_server_ids")
        if isinstance(raw_ids, list) and raw_ids:
            out: list[int] = []
            for x in raw_ids:
                try:
                    xi = int(x)
                    if xi not in out:
                        out.append(xi)
                except (TypeError, ValueError):
                    pass
            if out:
                return out
        return [int(session.get("active_server_id") or 0)]

    @app.before_request
    def enforce_security_guards():
        # 1. Authenticate incoming Main->Sub-Server cluster token OR internal local fan-out calls
        g.cluster_authed = False
        g.cluster_ctx = None
        g.multi_tool_summary = None
        local_fanout_hdr = (request.headers.get("X-BF-Local-Fanout") or "").strip()
        if local_fanout_hdr and hmac.compare_digest(local_fanout_hdr, str(app.config.get("BF_LOCAL_FANOUT_SECRET") or "")):
            g.cluster_authed = True
        else:
            incoming_tok = (request.headers.get("X-BF-Cluster-Token") or "").strip()
            if incoming_tok:
                expected_tok = get_raw_setting(db_path, "cluster_token", "").strip()
                if expected_tok and hmac.compare_digest(incoming_tok, expected_tok):
                    g.cluster_authed = True
                    g.cluster_ctx = parse_cluster_context_header(request.headers.get("X-BF-Cluster-Context") or "")

        # 2. Global CSRF validation on mutating requests (skipped for valid Cluster-Token / internal fan-out calls)
        csrf_enabled = app.config.get(
            "BF_CSRF_ENABLED", not bool(app.config.get("TESTING", False))
        )
        if csrf_enabled and not g.cluster_authed and request.method in ("POST", "PUT", "PATCH", "DELETE"):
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

        # 3. Universal Single + Multi-Server Routing on Per-Server paths
        if (
            not g.cluster_authed
            and session.get("logged_in")
            and not request.headers.get("X-BF-Proxied-By")
            and is_per_server_path(request.path)
        ):
            active_ids = _get_active_server_ids()
            is_multi = len(active_ids) > 1

            # 3a. Multi-Server Mutating Action -> Universal Parallel Fan-Out across ALL selected servers!
            if is_multi and request.method in ("POST", "PUT", "PATCH", "DELETE"):
                return fanout_request_to_servers(
                    app=app,
                    db_path=db_path,
                    server_ids=active_ids,
                    local_fanout_secret=str(app.config["BF_LOCAL_FANOUT_SECRET"]),
                )

            # 3b. Determine GET target server (Option A: for a tool tab in Multi-Server Mode, pick first installed server or Install page if 0 installed)
            target_sid = active_ids[0]
            clean_path = (request.path or "").strip("/")
            if is_multi and request.method == "GET" and clean_path in BUILTIN_TOOL_IDS:
                srvs_map = {int(s["id"]): s for s in list_servers(db_path, app_config=app.config, include_tokens=False)}
                inst_ids: list[int] = []
                miss_ids: list[int] = []
                for sid in active_ids:
                    if sid == 0:
                        if is_builtin_tool_installed(clean_path):
                            inst_ids.append(0)
                        else:
                            miss_ids.append(0)
                    elif sid in srvs_map:
                        tools_s = set(srvs_map[sid].get("installed_tools") or [])
                        if clean_path in tools_s:
                            inst_ids.append(sid)
                        else:
                            miss_ids.append(sid)
                g.multi_tool_summary = {
                    "tool_id": clean_path,
                    "installed_ids": inst_ids,
                    "missing_ids": miss_ids,
                    "total": len(inst_ids) + len(miss_ids),
                }
                if not inst_ids:
                    # 0/N servers have this tool -> render Install view so 1 click installs on ALL selected servers!
                    return render_tool_install_page(clean_path)
                target_sid = inst_ids[0]

            # 3c. Proxy to Sub-Server if target_sid > 0
            if target_sid > 0:
                target_srv = get_server(db_path, target_sid, include_token=True, app_config=app.config)
                if not target_srv:
                    session["active_server_id"] = 0
                    session["active_server_ids"] = [0]
                elif target_srv.get("server_type") == "legacy_agent":
                    if request.path.startswith("/api/") or "/api/" in request.path:
                        return jsonify({"ok": False, "error": "Upgrade this server to full Sub-Server Mode from the Servers tab."}), 409
                    return render_template("server_offline.html", server=target_srv, is_legacy=True, page_label=target_srv["name"]), 200
                else:
                    st_cur = get_settings(db_path)
                    secret_cur = (st_cur.get("panel_secret_path") or "").strip().strip("/")
                    ctx_b64 = build_cluster_context_header(
                        db_path=db_path,
                        active_server_id=target_sid,
                        active_server_ids=active_ids,
                        multi_tool_summary=g.multi_tool_summary,
                        csrf_token=get_or_create_csrf_token(),
                        base_path=f"/{secret_cur}" if (secret_cur and request.script_root) else "",
                        theme_id=resolve_theme(st_cur.get("ui_theme")).id,
                        color_mode=normalize_color_mode(st_cur.get("ui_color_mode")),
                        app_config=app.config,
                    )
                    proxied = proxy_request_to_subserver(target_srv, ctx_b64)
                    if proxied is not None:
                        return proxied
                    if request.path.startswith("/api/") or "/api/" in request.path:
                        return jsonify({"ok": False, "error": f"Server '{target_srv['name']}' is unreachable."}), 502
                    return render_template("server_offline.html", server=target_srv, is_legacy=False, page_label=target_srv["name"]), 502

        # 4. Seamless Install <-> Active switching for direct per-tool tabs (/<tool_id> or /<tool_id>/)
        if request.method == "GET" and (session.get("logged_in") or g.cluster_authed):
            clean = (request.path or "").strip("/")
            if clean in BUILTIN_TOOL_IDS:
                if clean in ("openvpn", "wireguard", "amneziawg", "warp"):
                    installed_now = is_builtin_tool_installed(clean)
                    loaded_ids = {p.id for p in bf_ext["loaded_plugins"]}
                    # Serve the unified Fleet Table directly when:
                    # (a) tool isn't installed on Main yet but Sub-Servers exist, OR
                    # (b) tool was just installed mid-session via Fleet before a panel restart
                    #     (avoiding Flask's forbidden register_blueprint after first request).
                    has_blueprint = (f"bf_{clean}" in app.blueprints) or (clean in loaded_ids and f"bf_{clean}" in app.blueprints)
                    if (not installed_now and list_servers(db_path, app_config=app.config, include_tokens=False)) or (installed_now and not has_blueprint):
                        fleet_tpl = Path(__file__).resolve().parents[1] / "engines" / clean / "panel_plugin" / "templates" / f"{clean}.html"
                        if fleet_tpl.is_file():
                            from flask import render_template_string
                            extra_ctx: dict[str, Any] = {}
                            if clean == "openvpn":
                                extra_ctx = {"ovpn_settings": {}, "running": False, "user_count": 0}
                            elif clean == "wireguard":
                                extra_ctx = {"wg_settings": {}, "running": False, "user_count": 0}
                            elif clean == "amneziawg":
                                extra_ctx = {"awg_settings": {}, "running": False, "user_count": 0}
                            elif clean == "warp":
                                extra_ctx = {"trace": {"is_installed": installed_now, "interface_up": False, "current_target": "3", "v4_vps": "N/A", "v6_vps": "N/A", "v4_status": "off", "v4_warp": "", "v6_status": "off", "v6_warp": ""}, "is_installed": installed_now, "selected_node": None, "needs_agent_upgrade": False, "node_error": "", "ssh_identities": []}
                            return render_template_string(fleet_tpl.read_text(encoding="utf-8"), **extra_ctx)
                    if not installed_now:
                        return render_tool_install_page(clean)
                if not is_builtin_tool_installed(clean):
                    return render_tool_install_page(clean)
                loaded_ids = {p.id for p in bf_ext["loaded_plugins"]}
                failed_ids = {p.id for p in bf_ext["failed_plugins"]}
                if clean not in loaded_ids and clean not in failed_ids and not getattr(app, "_got_first_request", False):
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
                url_pref = loaded_by_id[mid].url_prefix.rstrip("/") + "/"
            else:
                url_pref = f"/{mid}/"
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

        # Cluster Switcher context (inherited seamlessly from Main Server when proxied!)
        c_ctx = getattr(g, "cluster_ctx", None)
        if isinstance(c_ctx, dict):
            cluster_main_name = str(c_ctx.get("main_name") or "Main VPS")
            cluster_servers = c_ctx.get("servers") if isinstance(c_ctx.get("servers"), list) else []
            active_server_ids = [int(x) for x in (c_ctx.get("active_server_ids") or [int(c_ctx.get("active_server_id") or 0)])]
            active_server_id = active_server_ids[0] if active_server_ids else 0
            multi_tool_summary = c_ctx.get("multi_tool_summary")
            eff_csrf = str(c_ctx.get("csrf_token") or get_or_create_csrf_token())
            eff_base = str(c_ctx.get("base_path") or "")
            if c_ctx.get("theme_id"):
                active_theme = resolve_theme(str(c_ctx["theme_id"]))
            if c_ctx.get("color_mode"):
                color_mode = normalize_color_mode(str(c_ctx["color_mode"]))
        else:
            cluster_main_name = (settings.get("server_name") or "Main VPS").strip() or "Main VPS"
            cluster_servers = list_servers(db_path, app_config=app.config, include_tokens=False) if session.get("logged_in") else []
            active_server_ids = _get_active_server_ids() if session.get("logged_in") else [0]
            active_server_id = active_server_ids[0] if active_server_ids else 0
            multi_tool_summary = getattr(g, "multi_tool_summary", None)
            eff_csrf = get_or_create_csrf_token()
            eff_base = f"/{secret}" if (secret and request.script_root) else ""

        valid_sids = {0} | {int(s.get("id") or 0) for s in cluster_servers}
        active_server_ids = [sid for sid in active_server_ids if sid in valid_sids] or [0]
        active_server_id = active_server_ids[0]
        active_server_obj = next((s for s in cluster_servers if int(s.get("id") or 0) == active_server_id), None)
        active_server_names = [
            cluster_main_name if sid == 0 else next((str(s["name"]) for s in cluster_servers if int(s.get("id") or 0) == sid), f"#{sid}")
            for sid in active_server_ids
        ]

        return {
            "panel_version": app.config["BF_VERSION"],
            "settings": settings,
            "base_path": eff_base,
            "tg_token_set": bool(get_raw_setting(db_path, "tg_bot_token", "").strip()),
            "csrf_token": eff_csrf,
            "loaded_plugins": bf_ext["loaded_plugins"],
            "failed_plugins": bf_ext["failed_plugins"],
            "sidebar_tools": sidebar_tools,
            "available_themes": available_themes,
            "active_theme": active_theme,
            "color_mode": color_mode,
            "cluster_main_name": cluster_main_name,
            "cluster_servers": cluster_servers,
            "active_server_id": active_server_id,
            "active_server_ids": active_server_ids,
            "active_server": active_server_obj,
            "active_server_names": active_server_names,
            "is_multi_server_mode": len(active_server_ids) > 1,
            "is_per_server_page": is_per_server_path(request.path),
            "multi_tool_summary": multi_tool_summary,
        }

    app.wsgi_app = SecretPathMiddleware(app.wsgi_app, db_path)  # type: ignore[method-assign]
    return app
