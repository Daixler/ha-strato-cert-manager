"""Flask web UI + REST API for Strato Cert Manager (Home Assistant ingress)."""

import logging
import os
import subprocess
import threading

from flask import Flask, jsonify, render_template, request

import certbot_runner
import distributor
import scheduler
import store

logging.basicConfig(
    level=getattr(logging, os.environ.get("LOG_LEVEL", "info").upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("server")

app = Flask(__name__, template_folder="templates", static_folder="static")

# Track in-flight manual/scheduled runs so the UI can show "running".
_running = set()
_running_lock = threading.Lock()

REDACTED = {"accounts", "targets", "certificates"}

# Home Assistant forwards all ingress requests from the ingress gateway.
# Rejecting every other source keeps other containers on the internal
# network away from the (otherwise unauthenticated) API.
# DISABLE_IP_FILTER=1 is an escape hatch for local development.
INGRESS_GATEWAYS = {"172.30.32.2", "127.0.0.1", "::1"}


@app.before_request
def _ingress_only():
    if os.environ.get("DISABLE_IP_FILTER") == "1":
        return None
    if request.remote_addr not in INGRESS_GATEWAYS:
        log.warning("Rejected request from non-ingress address %s", request.remote_addr)
        return jsonify({"error": "forbidden"}), 403
    return None


def _redact_collection(name, items):
    if name in REDACTED:
        return [store.redact(name, i) for i in items]
    return items


# --------------------------------------------------------------------------- #
# UI
# --------------------------------------------------------------------------- #
@app.route("/")
def index():
    ingress_path = request.headers.get("X-Ingress-Path", "")
    return render_template("index.html", ingress_path=ingress_path)


@app.route("/api/presets")
def presets():
    return jsonify(distributor.TARGET_PRESETS)


# --------------------------------------------------------------------------- #
# Config (full snapshot for the UI)
# --------------------------------------------------------------------------- #
@app.route("/api/config")
def get_config():
    cfg = store.load_config()
    out = {
        "accounts": _redact_collection("accounts", cfg.get("accounts", [])),
        "targets": _redact_collection("targets", cfg.get("targets", [])),
        "certificates": _redact_collection("certificates", cfg.get("certificates", [])),
        "schedules": cfg.get("schedules", []),
        "settings": cfg.get("settings", {}),
        "state": store.load_state(),
        "next_runs": scheduler.next_run_times(),
        "running": sorted(_running),
    }
    return jsonify(out)


# --------------------------------------------------------------------------- #
# Generic CRUD for accounts / targets / certificates / schedules
# --------------------------------------------------------------------------- #
def _register_crud(collection, reload_schedules=False):
    def _list():
        return jsonify(_redact_collection(collection, store.list_items(collection)))

    def _save():
        item = request.get_json(force=True)
        try:
            saved = store.upsert_item(collection, item)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if reload_schedules:
            scheduler.reload_jobs()
        if collection in REDACTED:
            saved = store.redact(collection, saved)
        return jsonify(saved)

    def _delete(item_id):
        store.delete_item(collection, item_id)
        if reload_schedules or collection == "certificates":
            scheduler.reload_jobs()
        return jsonify({"ok": True})

    app.add_url_rule(f"/api/{collection}", f"{collection}_list", _list, methods=["GET"])
    app.add_url_rule(f"/api/{collection}", f"{collection}_save", _save, methods=["POST"])
    app.add_url_rule(
        f"/api/{collection}/<item_id>", f"{collection}_delete", _delete, methods=["DELETE"]
    )


_register_crud("accounts")
_register_crud("targets")
_register_crud("certificates")
_register_crud("schedules", reload_schedules=True)


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #
@app.route("/api/settings", methods=["GET", "POST"])
def settings():
    if request.method == "POST":
        new = request.get_json(force=True)
        updated = store.update_settings(new)
        scheduler.reload_jobs()
        return jsonify(updated)
    return jsonify(store.load_config().get("settings", {}))


# --------------------------------------------------------------------------- #
# Manual run + state polling
# --------------------------------------------------------------------------- #
def _background_run(cert_id, dry_run, trigger):
    try:
        certbot_runner.run_certificate(cert_id, dry_run=dry_run, trigger=trigger)
    except Exception:  # noqa: BLE001
        log.exception("Run for %s crashed", cert_id)
    finally:
        with _running_lock:
            _running.discard(cert_id)


@app.route("/api/certificates/<cert_id>/run", methods=["POST"])
def run_now(cert_id):
    if not store.get_item("certificates", cert_id):
        return jsonify({"error": "certificate not found"}), 404
    dry_run = request.args.get("dry_run") in ("1", "true", "yes")
    with _running_lock:
        if cert_id in _running:
            return jsonify({"status": "already_running"}), 409
        _running.add(cert_id)
    threading.Thread(
        target=_background_run, args=(cert_id, dry_run, "manual"), daemon=True
    ).start()
    return jsonify({"status": "started", "dry_run": dry_run}), 202


@app.route("/api/state")
def state():
    return jsonify(
        {
            "state": store.load_state(),
            "next_runs": scheduler.next_run_times(),
            "running": sorted(_running),
        }
    )


# --------------------------------------------------------------------------- #
# Target connectivity test (SSH)
# --------------------------------------------------------------------------- #
@app.route("/api/targets/<target_id>/test", methods=["POST"])
def test_target(target_id):
    target = store.get_item("targets", target_id)
    if not target:
        return jsonify({"error": "target not found"}), 404
    if target.get("type") == "homeassistant" and target.get("local_ssl"):
        ok = os.path.isdir("/ssl")
        return jsonify({"ok": ok, "log": ["/ssl mapped and writable" if ok else "/ssl not available"]})

    out = []
    key_path = distributor._prep_key(target)
    try:
        base = distributor._ssh_base_opts(target, key_path)
        password = target.get("password") if target.get("auth_method") == "password" else None
        cmd = (["ssh"] + base + ["-p", str(target.get("port", 22)),
                f"{target.get('username', 'root')}@{target.get('host')}",
                "echo strato-cert-manager-ok"])
        run_env = None
        if password:
            cmd = ["sshpass", "-e"] + cmd
            run_env = dict(os.environ, SSHPASS=password)
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=run_env)
        out.append(res.stdout.strip())
        if res.stderr.strip():
            out.append(res.stderr.strip())
        ok = res.returncode == 0 and "strato-cert-manager-ok" in res.stdout
    except Exception as exc:  # noqa: BLE001
        ok = False
        out.append(str(exc))
    finally:
        if key_path and os.path.exists(key_path):
            os.remove(key_path)
    return jsonify({"ok": ok, "log": out})


def main():
    scheduler.start()
    log.info("Strato Cert Manager started on :8099")
    app.run(host="0.0.0.0", port=8099, threaded=True)


if __name__ == "__main__":
    main()
