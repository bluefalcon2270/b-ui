"""Theme discovery, metadata registry, and asset blueprint for BlueFalcon UI UI."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from flask import Blueprint, Response, abort

UI_DIR = Path(__file__).resolve().parent
THEMES_DIR = UI_DIR / "themes"
DEFAULT_THEME_ID = "apple_glass"
DEFAULT_COLOR_MODE = "dark"


@dataclass(frozen=True)
class ThemeInfo:
    id: str
    name: str
    tagline: str
    category: str
    order: int
    nav_style: str
    accent_dark: str
    accent_light: str
    theme_dir: Path

    @property
    def css_url(self) -> str:
        return f"/ui/themes/{self.id}/theme.css"

    @property
    def shell_template(self) -> str:
        return f"themes/{self.id}/shell.html"

    @property
    def icons_template(self) -> str:
        return f"themes/{self.id}/icons.html"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "tagline": self.tagline,
            "category": self.category,
            "order": self.order,
            "nav_style": self.nav_style,
            "accent_dark": self.accent_dark,
            "accent_light": self.accent_light,
            "css_url": self.css_url,
        }


def discover_themes(themes_root: Path = THEMES_DIR) -> list[ThemeInfo]:
    """Scan app/ui/themes/<id>/ directories and return sorted valid UI themes."""
    found: list[ThemeInfo] = []
    if not themes_root.is_dir():
        return found

    for entry in sorted(themes_root.iterdir()):
        if not entry.is_dir() or entry.name.startswith((".", "_")):
            continue
        meta_path = entry / "meta.json"
        css_path = entry / "theme.css"
        shell_path = entry / "shell.html"
        icons_path = entry / "icons.html"
        if not (meta_path.is_file() and css_path.is_file() and shell_path.is_file() and icons_path.is_file()):
            continue
        try:
            raw = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        tid = str(raw.get("id") or entry.name).strip()
        if tid != entry.name:
            continue
        found.append(
            ThemeInfo(
                id=tid,
                name=str(raw.get("name") or tid.title()),
                tagline=str(raw.get("tagline") or ""),
                category=str(raw.get("category") or "modern"),
                order=int(raw.get("order") or 50),
                nav_style=str(raw.get("nav_style") or "drawer"),
                accent_dark=str(raw.get("accent_dark") or "#A8C7FA"),
                accent_light=str(raw.get("accent_light") or "#2563EB"),
                theme_dir=entry,
            )
        )

    found.sort(key=lambda t: (t.order, t.name))
    return found


def resolve_theme(theme_id: str | None, themes_root: Path = THEMES_DIR) -> ThemeInfo:
    """Return requested theme if valid, otherwise default (`classic`), or first discovered theme."""
    themes = discover_themes(themes_root)
    by_id = {t.id: t for t in themes}
    want = (theme_id or DEFAULT_THEME_ID).strip().lower()
    if want in by_id:
        return by_id[want]
    if DEFAULT_THEME_ID in by_id:
        return by_id[DEFAULT_THEME_ID]
    if themes:
        return themes[0]
    raise RuntimeError(f"No valid UI themes found under {themes_root}")


def normalize_color_mode(raw: str | None) -> str:
    val = (raw or DEFAULT_COLOR_MODE).strip().lower()
    return "light" if val == "light" else "dark"


ui_bp = Blueprint("bf_ui", __name__, url_prefix="/ui")


@ui_bp.route("/common.css")
def serve_common_css():
    css_file = UI_DIR / "common.css"
    if not css_file.is_file():
        abort(404)
    return Response(
        css_file.read_text(encoding="utf-8"),
        mimetype="text/css; charset=utf-8",
        headers={"Cache-Control": "no-cache"},
    )


@ui_bp.route("/themes/<theme_id>/theme.css")
def serve_theme_css(theme_id: str):
    if not theme_id or "/" in theme_id or "\\" in theme_id or ".." in theme_id:
        abort(404)
    css_file = THEMES_DIR / theme_id / "theme.css"
    if not css_file.is_file():
        abort(404)
    return Response(
        css_file.read_text(encoding="utf-8"),
        mimetype="text/css; charset=utf-8",
        headers={"Cache-Control": "no-cache"},
    )
