"""API-only Panel plugin for BlueFalcon Native Xray (VLESS + REALITY) Engine."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

from flask import Blueprint, jsonify, redirect, render_template, request, url_for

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
    for mod in ("sni_catalog", "db", "config_gen", "nodes", "service", "ssh_deploy", "cloud_providers", "watchdog"):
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
    return (
        loaded["db"],
        loaded["service"],
        loaded["sni_catalog"],
        loaded["config_gen"],
        loaded["nodes"],
        loaded["ssh_deploy"],
        loaded["cloud_providers"],
        loaded["watchdog"],
    )


def create_blueprint(app: Any) -> Blueprint:
    bf_ext = app.extensions["bluefalcon"]
    login_required = bf_ext["login_required"]
    db_mod, svc_mod, sni_mod, _, nodes_mod, ssh_mod, cloud_mod, wd_mod = _load_core_modules()
    db_path = Path(app.config.get("BF_XRAY_DB_PATH") or (MODULE_DIR / "data" / "xray.db"))
    cfg_path = Path(app.config.get("BF_XRAY_CONFIG") or svc_mod.XRAY_CONFIG_PATH)
    panel_db_path = Path(app.config["BF_DB_PATH"]) if app.config.get("BF_DB_PATH") else None
    db_mod.init_db(db_path)

    wd = wd_mod.XrayNodeWatchdog(db_path=db_path, panel_db_path=panel_db_path)
    bf_ext["xray_watchdog"] = wd
    if not app.config.get("TESTING", False):
        wd.start()

    bp = Blueprint("bf_xray", __name__, template_folder="templates")

    @bp.route("/")
    @login_required
    def index():
        return render_template(
            "xray.html",
            xray_sni_catalog=sni_mod.SNI_CATALOG,
            cloud_provider_catalog=cloud_mod.PROVIDER_CATALOG,
            running=svc_mod.is_service_running(),
        )

    @bp.route("/api/service", methods=["POST"])
    @login_required
    def api_service():
        payload = request.get_json(silent=True) or {}
        action = str(payload.get("action") or "").strip().lower()
        ok, msg = svc_mod.control_service(action)
        return jsonify({"ok": ok, "message": msg, "running": svc_mod.is_service_running()}), (200 if ok else 400)

    def _safe_node_dict(node: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in node.items() if k != "api_token"}

    @bp.route("/api/inbounds", methods=["GET", "POST"])
    @login_required
    def api_inbounds():
        if request.method == "GET":
            active_users = [u for u in db_mod.list_peers(db_path) if u.get("status") == "active"]
            do_refresh = request.args.get("refresh") == "1"
            node_list = nodes_mod.refresh_all_nodes(db_path) if do_refresh else db_mod.list_nodes(db_path)
            return jsonify(
                {
                    "ok": True,
                    "settings": db_mod.get_settings(db_path),
                    "inbounds": db_mod.list_inbounds(db_path),
                    "nodes": [_safe_node_dict(n) for n in node_list],
                    "identities": db_mod.list_ssh_identities(db_path),
                    "cloud_providers": db_mod.list_cloud_providers(db_path),
                    "pool_slots": db_mod.list_pool_slots(db_path),
                    "running": svc_mod.is_service_running(),
                    "active_users": len(active_users),
                }
            )
        payload = request.get_json(silent=True) or {}
        target_node = str(payload.get("target_node") or "local").strip().lower()
        if target_node == "all":
            # Fan out single inbound creation to Local + all enabled Remote Nodes
            payload["count"] = 1
            return _handle_multi_node_bulk(payload, target_node="all")
        if target_node != "local" and target_node.isdigit():
            node = db_mod.get_node(int(target_node), db_path)
            if not node:
                return jsonify({"ok": False, "error": "Selected remote node not found."}), 404
            ok, res = nodes_mod.node_request(node, "POST", "/inbounds", payload, timeout=15.0)
            if not ok:
                return jsonify({"ok": False, "error": res.get("error") or "Remote inbound create failed."}), 400
            if isinstance(res.get("inbounds"), list):
                db_mod.update_node(int(node["id"]), {"inbounds": res["inbounds"], "status": "online", "last_error": ""}, db_path=db_path)
            return jsonify(
                {
                    "ok": True,
                    "inbound": res.get("inbound"),
                    "inbounds": db_mod.list_inbounds(db_path),
                    "nodes": [_safe_node_dict(n) for n in db_mod.list_nodes(db_path)],
                }
            )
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
        return jsonify(
            {
                "ok": True,
                "inbound": inb,
                "inbounds": db_mod.list_inbounds(db_path),
                "nodes": [_safe_node_dict(n) for n in db_mod.list_nodes(db_path)],
            }
        )

    def _handle_multi_node_bulk(payload: dict[str, Any], target_node: str):
        warnings: list[str] = []
        total_created = 0
        if target_node == "all":
            # 1) Create on Local VPS
            local_resp = _create_local_bulk(payload)
            if isinstance(local_resp, tuple):
                return local_resp
            total_created += int(local_resp.get("count") or 0)
            # 2) Fan out to every enabled Remote Node
            for node in db_mod.list_nodes(db_path, enabled_only=True):
                body = dict(payload)
                if str(payload.get("sni_mode") or "").lower() == "auto" or not str(payload.get("targets") or payload.get("dest") or "").strip():
                    body["targets"] = ssh_mod._pick_auto_snis_for_node(node, int(payload.get("count") or 1))
                ok_n, res_n = nodes_mod.node_request(node, "POST", "/inbounds/bulk", body, timeout=20.0)
                if ok_n:
                    total_created += int(res_n.get("count") or 0)
                    if isinstance(res_n.get("inbounds"), list):
                        db_mod.update_node(int(node["id"]), {"inbounds": res_n["inbounds"], "status": "online", "last_error": ""}, db_path=db_path)
                else:
                    warnings.append(f"{node['name']}: {res_n.get('error') or 'failed'}")
            return jsonify(
                {
                    "ok": True,
                    "count": total_created,
                    "warnings": warnings,
                    "inbounds": db_mod.list_inbounds(db_path),
                    "nodes": [_safe_node_dict(n) for n in db_mod.list_nodes(db_path)],
                }
            )
        if target_node.isdigit():
            node = db_mod.get_node(int(target_node), db_path)
            if not node:
                return jsonify({"ok": False, "error": "Selected remote node not found."}), 404
            body = dict(payload)
            if str(payload.get("sni_mode") or "").lower() == "auto" or not str(payload.get("targets") or payload.get("dest") or "").strip():
                body["targets"] = ssh_mod._pick_auto_snis_for_node(node, int(payload.get("count") or 1))
            ok_n, res_n = nodes_mod.node_request(node, "POST", "/inbounds/bulk", body, timeout=20.0)
            if not ok_n:
                return jsonify({"ok": False, "error": res_n.get("error") or "Remote bulk create failed."}), 400
            if isinstance(res_n.get("inbounds"), list):
                db_mod.update_node(int(node["id"]), {"inbounds": res_n["inbounds"], "status": "online", "last_error": ""}, db_path=db_path)
            return jsonify(
                {
                    "ok": True,
                    "count": int(res_n.get("count") or 0),
                    "created": res_n.get("created") or [],
                    "inbounds": db_mod.list_inbounds(db_path),
                    "nodes": [_safe_node_dict(n) for n in db_mod.list_nodes(db_path)],
                }
            )
        return jsonify({"ok": False, "error": "Invalid target_node."}), 400

    @bp.route("/api/inbounds/bulk", methods=["POST"])
    @login_required
    def api_inbounds_bulk():
        payload = request.get_json(silent=True) or {}
        target_node = str(payload.get("target_node") or "local").strip().lower()
        if target_node != "local":
            return _handle_multi_node_bulk(payload, target_node=target_node)
        res = _create_local_bulk(payload)
        if isinstance(res, tuple):
            return res
        return jsonify({**res, "nodes": [_safe_node_dict(n) for n in db_mod.list_nodes(db_path)]})

    def _create_local_bulk(payload: dict[str, Any]):
        import random
        import re

        raw_targets = payload.get("targets") if payload.get("targets") is not None else payload.get("dest")
        if isinstance(raw_targets, str):
            raw_targets = [t.strip() for t in re.split(r"[\s,;]+", raw_targets) if "." in t]
        elif isinstance(raw_targets, list):
            raw_targets = [str(t).strip() for t in raw_targets if "." in str(t)]
        else:
            raw_targets = []

        try:
            count = int(payload.get("count") or len(raw_targets) or 1)
        except (TypeError, ValueError):
            count = len(raw_targets) or 1
        if not (1 <= count <= 25):
            return jsonify({"ok": False, "error": "Inbound count must be between 1 and 25."}), 400
        if not raw_targets:
            return jsonify({"ok": False, "error": "Provide at least one SNI target."}), 400

        # Parse optional ordered ports (e.g. "443 234 6464"); extras beyond count are ignored, missing ones get random free ports
        raw_ports = payload.get("ports") if payload.get("ports") is not None else payload.get("port")
        ordered_ports: list[int] = []
        if isinstance(raw_ports, list):
            port_tokens = [str(x).strip() for x in raw_ports if str(x).strip()]
        elif raw_ports is not None:
            port_tokens = [x.strip() for x in re.split(r"[\s,;]+", str(raw_ports)) if x.strip()]
        else:
            port_tokens = []
        for tok in port_tokens:
            try:
                p_int = int(tok)
                if not (1 <= p_int <= 65535):
                    raise ValueError
                ordered_ports.append(p_int)
            except ValueError:
                return jsonify({"ok": False, "error": f"Invalid TCP port: '{tok}' (must be 1–65535)."}), 400

        port_mode = str(payload.get("port_mode") or "auto").strip().lower()
        try:
            start_port = int(payload.get("start_port") or 10443)
            if not (1 <= start_port <= 65535):
                start_port = 10443
        except (TypeError, ValueError):
            start_port = 10443

        used_ports = {int(x["port"]) for x in db_mod.list_inbounds(db_path)}
        st_cur = db_mod.get_settings(db_path)
        vps_loc = sni_mod.detect_vps_location(public_ip=str(st_cur.get("public_ip") or ""))
        vps_reg = str(vps_loc.get("region") or "Global")
        fallback_snis = [
            f"{e['host']}:443"
            for e in sni_mod.SNI_CATALOG
            if e["region"] in {vps_reg, "Global"}
        ]

        def _alloc_port(idx: int, seq_hint: int) -> tuple[int, int]:
            if idx < len(ordered_ports):
                p = ordered_ports[idx]
                if p in used_ports:
                    raise ValueError(f"Port {p} is already used by another Xray inbound.")
                used_ports.add(p)
                return p, seq_hint
            if port_mode == "sequential":
                p = seq_hint
                while p <= 65535 and p in used_ports:
                    p += 1
                if p > 65535:
                    raise ValueError("No free sequential ports available.")
                used_ports.add(p)
                return p, p + 1
            for _ in range(250):
                p = random.randint(10000, 59999)
                if p not in used_ports and not (51820 <= p <= 51830):
                    used_ports.add(p)
                    return p, seq_hint
            raise ValueError("Could not allocate a free random port.")

        created: list[dict[str, Any]] = []
        seq_cursor = start_port
        mldsa_on = str(payload.get("mldsa65_enabled") or "0").lower() in {"1", "true", "yes", "on"}
        venc = str(payload.get("vless_enc_mode") or "none").strip().lower()
        remark_prefix = str(payload.get("remark_prefix") or payload.get("remark") or "").strip()
        used_hosts = {sni_mod.sanitize_target(t).split(":")[0] for t in raw_targets}

        try:
            for idx in range(count):
                if idx < len(raw_targets):
                    dest = sni_mod.sanitize_target(raw_targets[idx])
                else:
                    dest = next((f for f in fallback_snis if f.split(":")[0] not in used_hosts), sni_mod.DEFAULT_TARGET)
                    used_hosts.add(dest.split(":")[0])
                host = dest.split(":")[0]
                port, seq_cursor = _alloc_port(idx, seq_cursor)
                priv, pub = svc_mod.generate_x25519()
                seed, verify = svc_mod.generate_mldsa65() if mldsa_on else ("", "")
                dec, enc = svc_mod.generate_vless_encryption(venc) if venc in {"x25519", "mlkem768"} else ("none", "none")
                if remark_prefix:
                    item_remark = remark_prefix if count == 1 else f"{remark_prefix} - {sni_mod.sni_short_name(dest)}"
                else:
                    item_remark = ""
                inb = db_mod.create_inbound(
                    {
                        "remark": item_remark,
                        "port": port,
                        "transport": payload.get("transport") or "raw",
                        "security": payload.get("security") or "reality",
                        "xhttp_mode": payload.get("xhttp_mode") or "auto",
                        "xhttp_path": (payload.get("xhttp_path") or svc_mod.generate_xhttp_path()) if idx == 0 else svc_mod.generate_xhttp_path(),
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
        return {"ok": True, "created": created, "count": len(created), "inbounds": db_mod.list_inbounds(db_path)}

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
        if "dns" in payload:
            import ipaddress

            d1 = str(payload.get("dns") or "").strip()
            d2 = str(payload.get("dns2") or "").strip()
            if d1.lower() in {"", "system", "localhost"}:
                updates["dns"] = "system"
                updates["dns2"] = ""
            else:
                try:
                    ipaddress.ip_address(d1)
                except ValueError:
                    return jsonify({"ok": False, "error": "Primary DNS must be a valid IP address or System Default."}), 400
                if d2 and d2.lower() not in {"none", "system"}:
                    try:
                        ipaddress.ip_address(d2)
                    except ValueError:
                        return jsonify({"ok": False, "error": "Secondary DNS must be a valid IP address or blank."}), 400
                    updates["dns2"] = d2
                else:
                    updates["dns2"] = ""
                updates["dns"] = d1
        st = db_mod.update_settings(db_path, **updates)
        ok, msg = svc_mod.apply_config(db_path=db_path, config_path=cfg_path)
        if not ok:
            return jsonify({"ok": False, "error": msg}), 400
        # Best-effort sync of shared DNS / routing flags to all enabled Remote Nodes
        node_sync_keys = {k: st[k] for k in ("dns", "dns2", "block_private", "block_bittorrent", "block_ads") if k in updates}
        if node_sync_keys:
            for node in db_mod.list_nodes(db_path, enabled_only=True):
                nodes_mod.node_request(node, "POST", "/settings", node_sync_keys, timeout=5.0)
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

    # --- Saved SSH Identities (Termius-style quick-fill) ---

    @bp.route("/api/identities", methods=["GET", "POST"])
    @login_required
    def api_identities():
        if request.method == "GET":
            return jsonify({"ok": True, "identities": db_mod.list_ssh_identities(db_path)})
        payload = request.get_json(silent=True) or {}
        try:
            ident = db_mod.create_ssh_identity(
                label=str(payload.get("label") or ""),
                username=str(payload.get("username") or "root"),
                auth_type=str(payload.get("auth_type") or "password"),
                secret=str(payload.get("secret") or payload.get("password") or payload.get("private_key") or ""),
                passphrase=str(payload.get("passphrase") or ""),
                db_path=db_path,
            )
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "identity": ident, "identities": db_mod.list_ssh_identities(db_path)})

    @bp.route("/api/identities/<int:identity_id>", methods=["DELETE"])
    @login_required
    def api_identity_delete(identity_id: int):
        ok = db_mod.delete_ssh_identity(identity_id, db_path=db_path)
        return jsonify({"ok": ok, "identities": db_mod.list_ssh_identities(db_path)}), (200 if ok else 404)

    # --- Multi-Server SSH Check, Auto-Deploy & Remote Node Management ---

    @bp.route("/api/nodes/check-ssh", methods=["POST"])
    @login_required
    def api_nodes_check_ssh():
        payload = request.get_json(silent=True) or {}
        servers = payload.get("servers")
        if not isinstance(servers, list) or not servers:
            return jsonify({"ok": False, "error": "Provide at least one server to check."}), 400
        if len(servers) > 20:
            return jsonify({"ok": False, "error": "Maximum 20 servers per check."}), 400
        results = ssh_mod.check_ssh_servers_batch(servers, db_path=db_path)
        return jsonify({"ok": True, "results": results})

    @bp.route("/api/nodes/deploy", methods=["POST"])
    @login_required
    def api_nodes_deploy():
        payload = request.get_json(silent=True) or {}
        servers = payload.get("servers")
        if not isinstance(servers, list) or not servers:
            return jsonify({"ok": False, "error": "Provide at least one server to deploy."}), 400
        if len(servers) > 20:
            return jsonify({"ok": False, "error": "Maximum 20 servers per batch."}), 400
        inbound_cfg = payload.get("inbound_cfg") if isinstance(payload.get("inbound_cfg"), dict) else {}
        job_id = ssh_mod.start_batch_deploy_job(servers, inbound_cfg, db_path=db_path)
        return jsonify({"ok": True, "job_id": job_id})

    @bp.route("/api/nodes/deploy/<job_id>", methods=["GET"])
    @login_required
    def api_nodes_deploy_status(job_id: str):
        job = ssh_mod.get_deploy_job(job_id)
        if not job:
            return jsonify({"ok": False, "error": "Deploy job not found."}), 404
        out = {"ok": True, **job}
        if job.get("done"):
            out["nodes"] = [_safe_node_dict(n) for n in db_mod.list_nodes(db_path)]
        return jsonify(out)

    @bp.route("/api/nodes", methods=["GET"])
    @login_required
    def api_nodes_list():
        if request.args.get("refresh") == "1":
            nlist = nodes_mod.refresh_all_nodes(db_path)
        else:
            nlist = db_mod.list_nodes(db_path)
        return jsonify({"ok": True, "nodes": [_safe_node_dict(n) for n in nlist]})

    @bp.route("/api/nodes/<int:node_id>", methods=["POST", "PUT", "DELETE"])
    @login_required
    def api_node_item(node_id: int):
        node = db_mod.get_node(node_id, db_path)
        if not node:
            return jsonify({"ok": False, "error": "Node not found."}), 404
        if request.method == "DELETE":
            payload = request.get_json(silent=True) or {}
            uninstall_msg = ""
            if str(payload.get("destroy_cloud") or "0").lower() in {"1", "true", "yes", "on"} and node.get("cloud_provider_id"):
                ok_c, msg_c = cloud_mod.destroy_cloud_instance_for_node(node, db_path=db_path)
                uninstall_msg = "Cloud VPS destroyed & node removed." if ok_c else f"Node removed (cloud delete warning: {msg_c})"
            elif str(payload.get("uninstall_remote") or "0").lower() in {"1", "true", "yes", "on"}:
                auth_entry = dict(payload)
                if not auth_entry.get("identity_id") and not auth_entry.get("secret") and node.get("identity_id"):
                    auth_entry["identity_id"] = node["identity_id"]
                ok_u, msg_u = ssh_mod.uninstall_xray_node_ssh(node, auth_entry, db_path=db_path)
                uninstall_msg = msg_u if ok_u else f"Removed from panel (remote cleanup warning: {msg_u})"
            db_mod.delete_node(node_id, db_path=db_path)
            return jsonify(
                {
                    "ok": True,
                    "message": uninstall_msg or "Node removed.",
                    "nodes": [_safe_node_dict(n) for n in db_mod.list_nodes(db_path)],
                }
            )
        payload = request.get_json(silent=True) or {}
        upd: dict[str, Any] = {}
        if "name" in payload and str(payload["name"]).strip():
            upd["name"] = str(payload["name"]).strip()[:64]
        if "enabled" in payload:
            upd["enabled"] = 1 if str(payload["enabled"]).lower() in {"1", "true", "yes", "on"} else 0
        if "host" in payload and str(payload["host"]).strip():
            upd["host"] = str(payload["host"]).strip()
        if "agent_port" in payload:
            try:
                p = int(payload["agent_port"])
                if 1 <= p <= 65535:
                    upd["agent_port"] = p
            except (TypeError, ValueError):
                pass
        updated = db_mod.update_node(node_id, upd, db_path=db_path)
        if "name" in upd:
            nodes_mod.node_request(updated, "POST", "/settings", {"node_name": upd["name"]}, timeout=6.0)
        return jsonify({"ok": True, "node": _safe_node_dict(updated), "nodes": [_safe_node_dict(n) for n in db_mod.list_nodes(db_path)]})

    @bp.route("/api/nodes/<int:node_id>/sync", methods=["POST"])
    @login_required
    def api_node_sync(node_id: int):
        node = db_mod.get_node(node_id, db_path)
        if not node:
            return jsonify({"ok": False, "error": "Node not found."}), 404
        refreshed = nodes_mod.ping_and_refresh_node(node, db_path=db_path)
        if refreshed.get("status") == "offline":
            return jsonify(
                {
                    "ok": False,
                    "error": refreshed.get("last_error") or "Node is offline.",
                    "nodes": [_safe_node_dict(n) for n in db_mod.list_nodes(db_path)],
                }
            ), 400
        ok_u, res_u = nodes_mod.sync_users_to_node(refreshed, db_mod.list_peers(db_path))
        if not ok_u:
            return jsonify({"ok": False, "error": res_u.get("error") or "User sync failed."}), 400
        return jsonify(
            {
                "ok": True,
                "message": f"Synced {res_u.get('active', 0)} active user(s) & {refreshed['inbound_count']} inbound(s).",
                "nodes": [_safe_node_dict(n) for n in db_mod.list_nodes(db_path)],
            }
        )

    @bp.route("/api/nodes/<int:node_id>/inbounds/<int:inbound_id>", methods=["POST", "PUT", "DELETE"])
    @login_required
    def api_node_inbound_item(node_id: int, inbound_id: int):
        node = db_mod.get_node(node_id, db_path)
        if not node:
            return jsonify({"ok": False, "error": "Node not found."}), 404
        if request.method == "DELETE":
            ok, res = nodes_mod.node_request(node, "DELETE", f"/inbounds/{inbound_id}", timeout=15.0)
        else:
            payload = request.get_json(silent=True) or {}
            ok, res = nodes_mod.node_request(node, "POST", f"/inbounds/{inbound_id}", payload, timeout=15.0)
        if not ok:
            return jsonify({"ok": False, "error": res.get("error") or "Remote inbound action failed."}), 400
        if isinstance(res.get("inbounds"), list):
            db_mod.update_node(node_id, {"inbounds": res["inbounds"], "status": "online", "last_error": ""}, db_path=db_path)
        return jsonify({"ok": True, "nodes": [_safe_node_dict(n) for n in db_mod.list_nodes(db_path)]})

    @bp.route("/api/nodes/<int:node_id>/verify-sni-batch", methods=["POST"])
    @login_required
    def api_node_verify_sni_batch(node_id: int):
        node = db_mod.get_node(node_id, db_path)
        if not node:
            return jsonify({"ok": False, "error": "Node not found."}), 404
        payload = request.get_json(silent=True) or {}
        ok, res = nodes_mod.node_request(node, "POST", "/verify-sni-batch", payload, timeout=15.0)
        if not ok:
            return jsonify({"ok": False, "error": res.get("error") or "Remote SNI verification failed."}), 400
        return jsonify({"ok": True, "results": res.get("results") or {}})

    # --- Cloud Providers (Any VPS API), Auto-Provision Clean IP & Iran Filter Watchdog ---

    @bp.route("/api/cloud/providers", methods=["GET", "POST"])
    @login_required
    def api_cloud_providers():
        if request.method == "GET":
            return jsonify(
                {
                    "ok": True,
                    "providers": db_mod.list_cloud_providers(db_path),
                    "catalog": cloud_mod.PROVIDER_CATALOG,
                }
            )
        payload = request.get_json(silent=True) or {}
        try:
            prov = db_mod.create_cloud_provider(payload, db_path=db_path)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "provider": prov, "providers": db_mod.list_cloud_providers(db_path)})

    @bp.route("/api/cloud/providers/<int:provider_id>", methods=["POST", "PUT", "DELETE"])
    @login_required
    def api_cloud_provider_item(provider_id: int):
        if request.method == "DELETE":
            ok = db_mod.delete_cloud_provider(provider_id, db_path=db_path)
            return jsonify({"ok": ok, "providers": db_mod.list_cloud_providers(db_path)}), (200 if ok else 404)
        payload = request.get_json(silent=True) or {}
        try:
            prov = db_mod.update_cloud_provider(provider_id, payload, db_path=db_path)
        except KeyError:
            return jsonify({"ok": False, "error": "Cloud Provider not found."}), 404
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": True, "provider": prov, "providers": db_mod.list_cloud_providers(db_path)})

    @bp.route("/api/cloud/providers/<int:provider_id>/test", methods=["POST"])
    @login_required
    def api_cloud_provider_test(provider_id: int):
        prov = db_mod.get_cloud_provider_secret(provider_id, db_path=db_path)
        if not prov:
            return jsonify({"ok": False, "error": "Cloud Provider not found."}), 404
        try:
            ok, msg = cloud_mod.get_cloud_driver(prov).validate()
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        return jsonify({"ok": ok, "message": msg}), (200 if ok else 400)

    @bp.route("/api/cloud/ssh-access", methods=["POST"])
    @login_required
    def api_cloud_ssh_access():
        payload = request.get_json(silent=True) or {}
        raw_ident = payload.get("cloud_admin_identity_id")
        ident_id: int | None = None
        if raw_ident is not None and str(raw_ident).strip() != "":
            try:
                ident_id = int(raw_ident)
            except (TypeError, ValueError):
                return jsonify({"ok": False, "error": "Invalid SSH Identity selection."}), 400
            if ident_id <= 0:
                ident_id = None
            else:
                ident = db_mod.get_ssh_identity_secret(ident_id, db_path=db_path)
                if not ident:
                    return jsonify({"ok": False, "error": "Selected SSH Identity was not found."}), 404
                if str(ident.get("auth_type") or "") != "key":
                    return jsonify({"ok": False, "error": "Select an SSH Key identity (not a Password identity)."}), 400

        raw_keys = str(payload.get("cloud_admin_ssh_keys") or "")
        valid_keys, invalid_lines = cloud_mod.parse_ssh_public_keys(raw_keys)
        if invalid_lines:
            return jsonify(
                {
                    "ok": False,
                    "error": f"Invalid SSH public key format: {invalid_lines[0]} (must start with ssh-ed25519 / ssh-rsa / ecdsa-sha2-*).",
                }
            ), 400

        st = db_mod.update_settings(
            db_path,
            cloud_admin_identity_id=ident_id,
            cloud_admin_ssh_keys="\n".join(valid_keys),
        )
        resolved, _ = cloud_mod.resolve_cloud_admin_public_keys(db_path=db_path)
        if ident_id is not None and not resolved:
            return jsonify(
                {
                    "ok": True,
                    "settings": st,
                    "active_keys": 0,
                    "message": "Saved, but could not derive public key from that private key (paste the public key below if needed).",
                }
            )
        msg = (
            f"Saved — {len(resolved)} admin SSH key{'s' if len(resolved) != 1 else ''} will be auto-injected on every new Cloud VPS."
            if resolved
            else "Admin SSH key injection cleared."
        )
        return jsonify({"ok": True, "settings": st, "active_keys": len(resolved), "message": msg})

    @bp.route("/api/cloud/provision", methods=["POST"])
    @login_required
    def api_cloud_provision():
        payload = request.get_json(silent=True) or {}
        try:
            pid = int(payload.get("provider_id") or 0)
        except (TypeError, ValueError):
            pid = 0
        if pid <= 0 or not db_mod.get_cloud_provider_secret(pid, db_path=db_path):
            return jsonify({"ok": False, "error": "Select a valid Cloud Provider."}), 400
        job_id = cloud_mod.start_cloud_provision_job(pid, payload, db_path=db_path)
        return jsonify({"ok": True, "job_id": job_id})

    @bp.route("/api/cloud/provision/<job_id>", methods=["GET"])
    @login_required
    def api_cloud_provision_status(job_id: str):
        job = cloud_mod.get_cloud_job(job_id)
        if not job:
            return jsonify({"ok": False, "error": "Provisioning job not found."}), 404
        out = {**job, "job_ok": job.get("ok"), "ok": True}
        if job.get("done"):
            out["nodes"] = [_safe_node_dict(n) for n in db_mod.list_nodes(db_path)]
        return jsonify(out)

    @bp.route("/api/nodes/<int:node_id>/check-clean", methods=["POST"])
    @login_required
    def api_node_check_clean(node_id: int):
        res = wd_mod.check_single_node_clean(node_id, db_path=db_path)
        if not res.get("ok"):
            return jsonify(res), 400
        return jsonify(
            {
                "ok": True,
                "clean": res["clean"],
                "check": res["check"],
                "nodes": [_safe_node_dict(n) for n in db_mod.list_nodes(db_path)],
            }
        )

    @bp.route("/api/nodes/<int:node_id>/replace", methods=["POST"])
    @login_required
    def api_node_replace(node_id: int):
        node = db_mod.get_node(node_id, db_path)
        if not node:
            return jsonify({"ok": False, "error": "Node not found."}), 404
        payload = request.get_json(silent=True) or {}
        pid = int(payload.get("provider_id") or node.get("cloud_provider_id") or 0)
        if pid <= 0 or not db_mod.get_cloud_provider_secret(pid, db_path=db_path):
            return jsonify({"ok": False, "error": "Select or link a Cloud Provider to auto-replace this node."}), 400
        st = db_mod.get_settings(db_path)
        inbs = node.get("inbounds") or []
        opts = {
            "region": str(payload.get("region") or node.get("cloud_region") or ""),
            "plan": str(payload.get("plan") or node.get("cloud_plan") or ""),
            "max_retries": int(payload.get("max_retries") or st.get("watchdog_max_retries") or 5),
            "min_pass": int(payload.get("min_pass") or st.get("watchdog_min_pass") or 1),
            "verify_iran": True,
            "count": max(1, len(inbs)),
            "ports": " ".join(str(i.get("port") or 443) for i in inbs) if inbs else "443",
        }
        job_id = cloud_mod.start_cloud_provision_job(pid, opts, db_path=db_path, replace_node_id=node_id)
        return jsonify({"ok": True, "job_id": job_id})

    @bp.route("/api/watchdog/settings", methods=["POST"])
    @login_required
    def api_watchdog_settings():
        payload = request.get_json(silent=True) or {}
        updates: dict[str, Any] = {}
        for bk in ("sub_smart_balance", "watchdog_enabled", "watchdog_auto_replace", "watchdog_auto_maintain"):
            if bk in payload:
                updates[bk] = 1 if str(payload[bk]).lower() in {"1", "true", "yes", "on"} else 0
        if "sub_update_hours" in payload:
            updates["sub_update_hours"] = max(1, min(168, int(payload["sub_update_hours"] or 4)))
        if "watchdog_interval_min" in payload:
            updates["watchdog_interval_min"] = max(5, min(1440, int(payload["watchdog_interval_min"] or 20)))
        if "watchdog_min_pass" in payload:
            updates["watchdog_min_pass"] = max(1, min(4, int(payload["watchdog_min_pass"] or 1)))
        if "watchdog_max_retries" in payload:
            updates["watchdog_max_retries"] = max(1, min(10, int(payload["watchdog_max_retries"] or 5)))
        if "watchdog_fail_threshold" in payload:
            updates["watchdog_fail_threshold"] = max(1, min(10, int(payload["watchdog_fail_threshold"] or 2)))
        st = db_mod.update_settings(db_path, **updates)
        return jsonify({"ok": True, "settings": st, "message": "Shared Pool & Watchdog settings saved."})

    @bp.route("/api/watchdog/sweep", methods=["POST"])
    @login_required
    def api_watchdog_sweep():
        events = wd_mod.run_watchdog_sweep(db_path=db_path, panel_db_path=panel_db_path)
        return jsonify(
            {
                "ok": True,
                "events": events,
                "nodes": [_safe_node_dict(n) for n in db_mod.list_nodes(db_path)],
                "pool_slots": db_mod.list_pool_slots(db_path),
            }
        )

    # --- Auto-Pool Blueprint (Minimum Nodes with Per-Node Region/Plan/Provider) ---

    @bp.route("/api/cloud/pool/slots", methods=["GET", "POST"])
    @login_required
    def api_cloud_pool_slots():
        if request.method == "GET":
            return jsonify({"ok": True, "pool_slots": db_mod.list_pool_slots(db_path), "settings": db_mod.get_settings(db_path)})
        payload = request.get_json(silent=True) or {}
        slots = payload.get("slots")
        if not isinstance(slots, list):
            return jsonify({"ok": False, "error": "Provide a list of pool slots."}), 400
        try:
            saved = db_mod.save_pool_slots(slots, db_path=db_path)
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        if "watchdog_auto_maintain" in payload:
            val = 1 if str(payload["watchdog_auto_maintain"]).lower() in {"1", "true", "yes", "on"} else 0
            db_mod.update_settings(db_path, watchdog_auto_maintain=val)
        return jsonify(
            {
                "ok": True,
                "pool_slots": saved,
                "settings": db_mod.get_settings(db_path),
                "message": f"Saved Auto-Pool Blueprint ({len(saved)} slot{'s' if len(saved) != 1 else ''}).",
            }
        )

    @bp.route("/api/cloud/pool/provision", methods=["POST"])
    @login_required
    def api_cloud_pool_provision():
        job_id, missing_cnt = cloud_mod.start_pool_provision_job(db_path=db_path)
        if missing_cnt == 0:
            return jsonify({"ok": True, "job_id": job_id, "missing": 0, "message": "All enabled pool slots already have active nodes."})
        return jsonify({"ok": True, "job_id": job_id, "missing": missing_cnt})

    @bp.route("/api/cloud/pool/provision/<job_id>", methods=["GET"])
    @login_required
    def api_cloud_pool_provision_status(job_id: str):
        job = cloud_mod.get_pool_job(job_id)
        if not job:
            return jsonify({"ok": False, "error": "Pool provisioning job not found."}), 404
        out = {"ok": True, **job}
        if job.get("done"):
            out["nodes"] = [_safe_node_dict(n) for n in db_mod.list_nodes(db_path)]
            out["pool_slots"] = db_mod.list_pool_slots(db_path)
        return jsonify(out)

    return bp
