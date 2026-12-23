"""API-only Panel plugin for BlueFalcon Native Xray (VLESS + REALITY) Engine."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

from flask import Blueprint, jsonify, redirect, request, url_for

MODULE_DIR = Path(__file__).resolve().parent.parent


def _load_core_modules():
    import sys
    import types

    pkg_name = "bf_xray_core"
    if pkg_name not in sys.modules:
        pkg = types.ModuleType(pkg_name)
        pkg.__path__ = [str(MODULE_DIR / "core")]  # type: ignore[attr-defined]
        sys.modules[pkg_name] = pkg

    loaded = {}
    for mod in ("sni_catalog", "db", "config_gen", "service"):
        full = f"{pkg_name}.{mod}"
        if full in sys.modules:
            loaded[mod] = sys.modules[full]
            continue
        spec = importlib.util.spec_from_file_location(full, str(MODULE_DIR / "core" / f"{mod}.py"))
        assert spec and spec.loader
        m = importlib.util.module_from_spec(spec)
        sys.modules[full] = m
        spec.loader.exec_module(m)
        loaded[mod] = m
    return loaded["db"], loaded["service"], loaded["sni_catalog"], loaded["config_gen"]


def create_blueprint(app: Any) -> Blueprint:
    bf_ext = app.extensions["bluefalcon"]
    login_required = bf_ext["login_required"]
    db_mod, svc_mod, sni_mod, _ = _load_core_modules()
    db_path = Path(app.config.get("BF_XRAY_DB_PATH") or (MODULE_DIR / "data" / "xray.db"))
    cfg_path = Path(app.config.get("BF_XRAY_CONFIG") or svc_mod.XRAY_CONFIG_PATH)
    db_mod.init_db(db_path)

    bp = Blueprint("bf_xray", __name__)

    @bp.route("/")
    @login_required
    def index():
        return redirect(url_for("core.store"))

    @bp.route("/api/service", methods=["POST"])
    @login_required
    def api_service():
        payload = request.get_json(silent=True) or {}
        action = str(payload.get("action") or "").strip().lower()
        ok, msg = svc_mod.control_service(action)
        return jsonify({"ok": ok, "message": msg, "running": svc_mod.is_service_running()}), (200 if ok else 400)

    @bp.route("/api/inbounds", methods=["GET", "POST"])
    @login_required
    def api_inbounds():
        if request.method == "GET":
            active_users = [u for u in db_mod.list_peers(db_path) if u.get("status") == "active"]
            return jsonify(
                {
                    "ok": True,
                    "settings": db_mod.get_settings(db_path),
                    "inbounds": db_mod.list_inbounds(db_path),
                    "running": svc_mod.is_service_running(),
                    "active_users": len(active_users),
                }
            )
        payload = request.get_json(silent=True) or {}
        if not payload.get("private_key") or not payload.get("public_key"):
            priv, pub = svc_mod.generate_x25519()
            payload["private_key"] = priv
            payload["public_key"] = pub
        if str(payload.get("mldsa65_enabled") or "0").lower() in {"1", "true", "yes", "on"}:
            if not payload.get("mldsa65_seed") or not payload.get("mldsa65_verify"):
                seed, verify = svc_mod.generate_mldsa65()
                payload["mldsa65_seed"] = seed
                payload["mldsa65_verify"] = verify
        venc = str(payload.get("vless_enc_mode") or "none").strip().lower()
        if venc != "none" and (not payload.get("vless_decryption") or payload.get("vless_decryption") == "none"):
            dec, enc = svc_mod.generate_vless_encryption(venc)
            payload["vless_decryption"] = dec
            payload["vless_encryption"] = enc
        try:
            inb = db_mod.create_inbound(payload, db_path=db_path)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        ok, msg = svc_mod.apply_config(db_path=db_path, config_path=cfg_path)
        if not ok:
            db_mod.delete_inbound(int(inb["id"]), db_path=db_path)
            return jsonify({"ok": False, "error": msg}), 400
        return jsonify({"ok": True, "inbound": inb, "inbounds": db_mod.list_inbounds(db_path)})

    @bp.route("/api/inbounds/bulk", methods=["POST"])
    @login_required
    def api_inbounds_bulk():
        import random

        payload = request.get_json(silent=True) or {}
        raw_targets = payload.get("targets") or []
        if isinstance(raw_targets, str):
            raw_targets = [t.strip() for t in raw_targets.replace(",", "\n").splitlines() if t.strip()]
        if not isinstance(raw_targets, list) or not raw_targets:
            return jsonify({"ok": False, "error": "Provide at least one SNI target for Bulk Create."}), 400
        if len(raw_targets) > 25:
            return jsonify({"ok": False, "error": "Create up to 25 inbounds at once."}), 400

        port_mode = str(payload.get("port_mode") or "random").strip().lower()
        try:
            start_port = int(payload.get("start_port") or 10443)
            if not (1 <= start_port <= 65535):
                start_port = 10443
        except (TypeError, ValueError):
            start_port = 10443

        used_ports = {int(x["port"]) for x in db_mod.list_inbounds(db_path)}
        st_cur = db_mod.get_settings(db_path)
        vps_loc = sni_mod.detect_vps_location(public_ip=str(st_cur.get("public_ip") or ""))

        def _alloc_port(seq_hint: int) -> tuple[int, int]:
            if port_mode == "sequential":
                p = seq_hint
                while p <= 65535 and p in used_ports:
                    p += 1
                if p > 65535:
                    raise ValueError("No free sequential ports available.")
                used_ports.add(p)
                return p, p + 1
            for _ in range(200):
                p = random.randint(10000, 59999)
                if p not in used_ports and not (51820 <= p <= 51830):
                    used_ports.add(p)
                    return p, seq_hint
            raise ValueError("Could not allocate a free random port.")

        created: list[dict[str, Any]] = []
        seq_cursor = start_port
        mldsa_on = str(payload.get("mldsa65_enabled") or "0").lower() in {"1", "true", "yes", "on"}
        venc = str(payload.get("vless_enc_mode") or "none").strip().lower()
        remark_prefix = str(payload.get("remark_prefix") or "").strip()

        try:
            for raw_t in raw_targets:
                dest = sni_mod.sanitize_target(str(raw_t))
                host = dest.split(":")[0]
                port, seq_cursor = _alloc_port(seq_cursor)
                priv, pub = svc_mod.generate_x25519()
                seed, verify = svc_mod.generate_mldsa65() if mldsa_on else ("", "")
                dec, enc = svc_mod.generate_vless_encryption(venc) if venc in {"x25519", "mlkem768"} else ("none", "none")
                item_remark = f"{remark_prefix} - {sni_mod.sni_short_name(dest)}" if remark_prefix else ""
                inb = db_mod.create_inbound(
                    {
                        "remark": item_remark,
                        "port": port,
                        "transport": payload.get("transport") or "raw",
                        "security": payload.get("security") or "reality",
                        "xhttp_mode": payload.get("xhttp_mode") or "auto",
                        "xhttp_path": svc_mod.generate_xhttp_path(),
                        "dest": dest,
                        "snis": host,
                        "utls": payload.get("utls") or "chrome",
                        "private_key": priv,
                        "public_key": pub,
                        "mldsa65_enabled": 1 if mldsa_on else 0,
                        "mldsa65_seed": seed,
                        "mldsa65_verify": verify,
                        "vless_enc_mode": venc if venc in {"x25519", "mlkem768"} else "none",
                        "vless_decryption": dec,
                        "vless_encryption": enc,
                        "sniffing": payload.get("sniffing", 1),
                        "exclude_sub": payload.get("exclude_sub", 0),
                        "_vps_loc": vps_loc,
                    },
                    db_path=db_path,
                )
                created.append(inb)
        except Exception as exc:
            for item in created:
                db_mod.delete_inbound(int(item["id"]), db_path=db_path)
            return jsonify({"ok": False, "error": str(exc)}), 400

        ok, msg = svc_mod.apply_config(db_path=db_path, config_path=cfg_path)
        if not ok:
            for item in created:
                db_mod.delete_inbound(int(item["id"]), db_path=db_path)
            return jsonify({"ok": False, "error": msg}), 400
        return jsonify({"ok": True, "created": created, "count": len(created), "inbounds": db_mod.list_inbounds(db_path)})

    @bp.route("/api/inbounds/<int:inbound_id>", methods=["POST", "PUT", "DELETE"])
    @login_required
    def api_inbound_item(inbound_id: int):
        if request.method == "DELETE":
            inbs = db_mod.list_inbounds(db_path)
            if len(inbs) <= 1:
                return jsonify({"ok": False, "error": "Keep at least one inbound (or disable it instead)."}), 400
            if not db_mod.delete_inbound(inbound_id, db_path=db_path):
                return jsonify({"ok": False, "error": "Inbound not found."}), 404
            svc_mod.apply_config(db_path=db_path, config_path=cfg_path)
            return jsonify({"ok": True, "inbounds": db_mod.list_inbounds(db_path)})

        payload = request.get_json(silent=True) or {}
        if str(payload.get("mldsa65_enabled") or "0").lower() in {"1", "true", "yes", "on"}:
            if not payload.get("mldsa65_seed") or not payload.get("mldsa65_verify"):
                seed, verify = svc_mod.generate_mldsa65()
                payload["mldsa65_seed"] = seed
                payload["mldsa65_verify"] = verify
        venc = str(payload.get("vless_enc_mode") or "").strip().lower()
        if venc in {"x25519", "mlkem768"} and (
            not payload.get("vless_decryption") or payload.get("vless_decryption") == "none"
        ):
            dec, enc = svc_mod.generate_vless_encryption(venc)
            payload["vless_decryption"] = dec
            payload["vless_encryption"] = enc
        try:
            inb = db_mod.update_inbound(inbound_id, payload, db_path=db_path)
        except KeyError:
            return jsonify({"ok": False, "error": "Inbound not found."}), 404
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

        ok, msg = svc_mod.apply_config(db_path=db_path, config_path=cfg_path)
        if not ok:
            return jsonify({"ok": False, "error": msg}), 400
        return jsonify({"ok": True, "inbound": inb, "inbounds": db_mod.list_inbounds(db_path)})

    @bp.route("/api/settings", methods=["GET", "POST"])
    @login_required
    def api_settings():
        if request.method == "GET":
            return jsonify({"ok": True, "settings": db_mod.get_settings(db_path)})
        payload = request.get_json(silent=True) or {}
        updates: dict[str, Any] = {}
        for bk in ("block_private", "block_bittorrent", "block_ads", "warp_outbound"):
            if bk in payload:
                updates[bk] = 1 if str(payload[bk]).lower() in {"1", "true", "yes", "on"} else 0
        if "share_address" in payload:
            updates["share_address"] = str(payload["share_address"] or "").strip()[:128]
        if "sub_title" in payload:
            updates["sub_title"] = str(payload["sub_title"] or "").strip()[:64]
        st = db_mod.update_settings(db_path, **updates)
        ok, msg = svc_mod.apply_config(db_path=db_path, config_path=cfg_path)
        if not ok:
            return jsonify({"ok": False, "error": msg}), 400
        return jsonify({"ok": True, "settings": st, "message": "Xray routing & settings applied."})

    @bp.route("/api/keygen", methods=["POST"])
    @login_required
    def api_keygen():
        payload = request.get_json(silent=True) or {}
        kind = str(payload.get("kind") or "x25519").strip().lower()
        if kind == "x25519":
            priv, pub = svc_mod.generate_x25519()
            return jsonify({"ok": True, "private_key": priv, "public_key": pub})
        if kind == "mldsa65":
            seed, verify = svc_mod.generate_mldsa65()
            return jsonify({"ok": True, "mldsa65_seed": seed, "mldsa65_verify": verify})
        if kind in {"vlessenc", "x25519_enc", "mlkem768"}:
            mode = str(payload.get("mode") or ("mlkem768" if kind != "x25519_enc" else "x25519")).strip().lower()
            dec, enc = svc_mod.generate_vless_encryption(mode)
            return jsonify({"ok": True, "mode": mode, "vless_decryption": dec, "vless_encryption": enc})
        if kind == "shortid":
            return jsonify({"ok": True, "short_id": svc_mod.generate_short_id()})
        if kind == "spiderx":
            return jsonify({"ok": True, "spider_x": svc_mod.generate_spider_x()})
        if kind == "xhttppath":
            return jsonify({"ok": True, "xhttp_path": svc_mod.generate_xhttp_path()})
        return jsonify({"ok": False, "error": "Unknown keygen kind."}), 400

    @bp.route("/api/sni-catalog")
    @login_required
    def api_sni_catalog():
        return jsonify({"ok": True, "catalog": sni_mod.SNI_CATALOG})

    @bp.route("/api/verify-sni", methods=["POST"])
    @login_required
    def api_verify_sni():
        payload = request.get_json(silent=True) or {}
        target = str(payload.get("target") or "").strip()
        return jsonify(sni_mod.verify_sni_target(target))

    return bp
