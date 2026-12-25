"""Fault-isolated drop-in plugin auto-discovery for /opt/bluefalcon/*/panel_plugin/."""

from __future__ import annotations

import importlib.util
import json
import sys
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from flask import Blueprint, Flask


@dataclass
class PluginRecord:
    id: str
    name: str
    icon: str = "box"
    order: int = 100
    url_prefix: str = ""
    version: str = "unknown"
    shortcut: str = ""
    plugin_dir: str = ""
    status: str = "loaded"  # "loaded" | "error"
    error: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


def _read_module_version(module_dir: Path, manifest: dict[str, Any]) -> str:
    if manifest.get("version"):
        return str(manifest["version"]).strip()
    ver_file = module_dir / "VERSION"
    if ver_file.is_file():
        return ver_file.read_text(encoding="utf-8").strip() or "installed"
    return "installed"


def _load_single_plugin(app: Flask, module_dir: Path, plugin_dir: Path) -> PluginRecord:
    manifest_path = plugin_dir / "manifest.json"
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("manifest.json must be a JSON object.")

    plugin_id = str(raw.get("id") or module_dir.name).strip().lower()
    if not plugin_id or not all(c.isalnum() or c in "-_" for c in plugin_id):
        raise ValueError(f"Invalid plugin id: {plugin_id!r}")

    name = str(raw.get("name") or plugin_id.title()).strip()
    icon = str(raw.get("icon") or "box").strip()
    order = int(raw.get("order", 100))
    url_prefix = str(raw.get("url_prefix") or f"/{plugin_id}").strip()
    if not url_prefix.startswith("/"):
        url_prefix = f"/{url_prefix}"
    shortcut = str(raw.get("shortcut") or f"bf-{plugin_id}").strip()
    version = _read_module_version(module_dir, raw)

    routes_file = plugin_dir / "routes.py"
    if not routes_file.is_file():
        raise FileNotFoundError(f"Missing routes.py in {plugin_dir}")

    # Load plugin module in an isolated namespace
    mod_name = f"bf_plugin_{plugin_id.replace('-', '_')}"
    plugin_dir_str = str(plugin_dir)
    if plugin_dir_str not in sys.path:
        sys.path.insert(0, plugin_dir_str)

    spec = importlib.util.spec_from_file_location(mod_name, str(routes_file))
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to build import spec for {routes_file}")

    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)

    bp = getattr(module, "bp", None) or getattr(module, "blueprint", None)
    if bp is None and callable(getattr(module, "create_blueprint", None)):
        bp = module.create_blueprint(app)
    if not isinstance(bp, Blueprint):
        raise TypeError(
            "Plugin routes.py must define a Flask Blueprint named 'bp' "
            "(or 'blueprint' / 'create_blueprint(app)')."
        )

    # Avoid double-registration if blueprint already mounted, and NEVER call
    # register_blueprint after Flask has handled its first request (raises AssertionError).
    if bp.name not in app.blueprints:
        if getattr(app, "_got_first_request", False):
            return PluginRecord(
                id=plugin_id,
                name=name,
                icon=icon,
                order=order,
                url_prefix=url_prefix,
                version=version,
                shortcut=shortcut,
                plugin_dir=str(plugin_dir),
                status="loaded",
                extra={k: v for k, v in raw.items() if k not in {
                    "id", "name", "icon", "order", "url_prefix", "version", "shortcut"
                }},
            )
        app.register_blueprint(bp, url_prefix=url_prefix)

    return PluginRecord(
        id=plugin_id,
        name=name,
        icon=icon,
        order=order,
        url_prefix=url_prefix,
        version=version,
        shortcut=shortcut,
        plugin_dir=str(plugin_dir),
        status="loaded",
        extra={k: v for k, v in raw.items() if k not in {
            "id", "name", "icon", "order", "url_prefix", "version", "shortcut"
        }},
    )


def discover_and_register_plugins(
    app: Flask, modules_root: Path
) -> tuple[list[PluginRecord], list[PluginRecord]]:
    """Scan `<modules_root>/*/panel_plugin/manifest.json` with fault isolation.

    Returns (loaded_plugins, failed_plugins), both sorted by `order` then `name`.
    """
    loaded: list[PluginRecord] = []
    failed: list[PluginRecord] = []

    if not modules_root.is_dir():
        return loaded, failed

    for child in sorted(modules_root.iterdir(), key=lambda p: p.name.lower()):
        if not child.is_dir() or child.name in {"panel", "suite"}:
            continue
        plugin_dir = child / "panel_plugin"
        manifest_path = plugin_dir / "manifest.json"
        if not manifest_path.is_file():
            continue
        # In the monorepo, built-in engines live under engines/<id>/ before installation;
        # mount only activated engines (data/.installed) or standalone/test plugins (VERSION or non-builtin).
        is_builtin_engine = (child / "install.sh").is_file()
        is_activated = (child / "data" / ".installed").is_file() or (child / "VERSION").is_file()
        if is_builtin_engine and not is_activated:
            continue

        try:
            rec = _load_single_plugin(app, child, plugin_dir)
            loaded.append(rec)
        except Exception as exc:  # noqa: BLE001 — deliberate fault isolation
            fallback_id = child.name.lower()
            fallback_name = child.name.replace("-", " ").title()
            try:
                raw = json.loads(manifest_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    fallback_id = str(raw.get("id") or fallback_id)
                    fallback_name = str(raw.get("name") or fallback_name)
            except Exception:  # noqa: BLE001
                pass
            app.logger.error(
                "Failed to load plugin from %s: %s", plugin_dir, exc
            )
            failed.append(
                PluginRecord(
                    id=fallback_id,
                    name=fallback_name,
                    icon="alert",
                    order=999,
                    url_prefix=f"/plugin-error/{fallback_id}",
                    plugin_dir=str(plugin_dir),
                    status="error",
                    error=f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=4)}",
                )
            )

    loaded.sort(key=lambda r: (r.order, r.name.lower()))
    failed.sort(key=lambda r: r.name.lower())
    return loaded, failed
