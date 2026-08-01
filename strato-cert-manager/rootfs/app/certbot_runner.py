"""Certificate issuance orchestration.

For a given certificate definition this module:
  1. builds the environment for the Strato auth/cleanup hooks (per account,
     MFA optional),
  2. runs ``certbot certonly`` in manual/dns-01 mode,
  3. stages the issued artifacts and distributes them to all assigned targets,
  4. records the result in the state store.
"""

import os
import re
import subprocess
import tempfile
import threading
from datetime import datetime

import distributor
import store

DATA_DIR = os.environ.get("DATA_DIR", "/data")
LE_CONFIG = os.path.join(DATA_DIR, "letsencrypt", "config")
LE_WORK = os.path.join(DATA_DIR, "letsencrypt", "work")
LE_LOGS = os.path.join(DATA_DIR, "letsencrypt", "logs")

# certbot keeps its own lockfile, but we also serialise runs so two schedules
# firing at once cannot interleave Strato logins / TXT record edits.
_run_lock = threading.Lock()

HOOK_PYTHON = "python3"
AUTH_HOOK = "/app/auth_hook.py"
CLEANUP_HOOK = "/app/cleanup_hook.py"


def _lineage_name(cert):
    name = cert.get("lineage") or cert.get("name") or (cert.get("domains") or ["cert"])[0]
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name).strip("_") or cert["id"]


def _live_dir(lineage):
    return os.path.join(LE_CONFIG, "live", lineage)


def _cert_expiry(fullchain_path):
    try:
        res = subprocess.run(
            ["openssl", "x509", "-enddate", "-noout", "-in", fullchain_path],
            capture_output=True, text=True,
        )
        if res.returncode == 0 and "=" in res.stdout:
            return res.stdout.strip().split("=", 1)[1]
    except OSError:
        pass
    return None


def _build_env(account):
    env = dict(os.environ)
    env["STRATO_AUTH_ENV_ENABLE"] = "1"
    env["STRATO_USERNAME"] = account.get("username", "")
    env["STRATO_PASSWORD"] = account.get("password", "")
    env["STRATO_API_URL"] = account.get("api_url") or "https://www.strato.de/apps/CustomerService"
    env["STRATO_WAITING_TIME"] = str(account.get("waiting_time", 30))
    if account.get("use_mfa"):
        env["STRATO_TOTP_SECRET"] = account.get("totp_secret", "")
        env["STRATO_TOTP_DEVICENAME"] = account.get("totp_devicename", "")
    else:
        env.pop("STRATO_TOTP_SECRET", None)
        env.pop("STRATO_TOTP_DEVICENAME", None)
    return env


def run_certificate(cert_id, dry_run=False, trigger="manual"):
    """Issue/renew one certificate and distribute it. Returns a result dict."""
    with _run_lock:
        return _run_certificate_locked(cert_id, dry_run, trigger)


def _run_certificate_locked(cert_id, dry_run, trigger):
    cfg = store.load_config()
    settings = cfg.get("settings", {})
    cert = store.get_item("certificates", cert_id)

    result = {
        "ok": False,
        "status": "failed",
        "trigger": trigger,
        "dry_run": dry_run,
        "message": "",
        "log": [],
        "domains": [],
    }
    if not cert:
        result["message"] = f"Certificate {cert_id} not found"
        return store.record_run(cert_id, result)

    result["domains"] = cert.get("domains", [])
    account = store.get_item("accounts", cert.get("account_id"))
    if not account:
        result["message"] = "Assigned Strato account not found"
        return store.record_run(cert_id, result)

    domains = [d.strip() for d in cert.get("domains", []) if d.strip()]
    if not domains:
        result["message"] = "No domains configured"
        return store.record_run(cert_id, result)

    email = cert.get("email") or account.get("email") or settings.get("email")
    if not email:
        result["message"] = "No ACME contact e-mail configured"
        return store.record_run(cert_id, result)

    lineage = _lineage_name(cert)
    log = result["log"]
    log.append(f"[{datetime.now().isoformat(timespec='seconds')}] "
               f"Starting issuance for {lineage}: {', '.join(domains)}"
               f"{' (dry-run)' if dry_run else ''}")

    cmd = [
        "certbot", "certonly",
        "--non-interactive", "--agree-tos", "-m", email,
        "--manual", "--preferred-challenges", "dns",
        "--manual-auth-hook", f"{HOOK_PYTHON} {AUTH_HOOK}",
        "--manual-cleanup-hook", f"{HOOK_PYTHON} {CLEANUP_HOOK}",
        "--config-dir", LE_CONFIG,
        "--work-dir", LE_WORK,
        "--logs-dir", LE_LOGS,
        "--cert-name", lineage,
        "--key-type", settings.get("key_type", "ecdsa"),
        "--expand", "--keep-until-expiring",
    ]
    for domain in domains:
        cmd += ["-d", domain]
    if settings.get("acme_staging"):
        cmd.append("--staging")
    if dry_run:
        cmd.append("--dry-run")

    env = _build_env(account)

    log.append("Running certbot ...")
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env)
    result["certbot_returncode"] = proc.returncode
    if proc.stdout:
        log.append(proc.stdout.strip())
    if proc.stderr:
        log.append(proc.stderr.strip())

    if proc.returncode != 0:
        result["message"] = f"certbot failed (exit {proc.returncode})"
        return store.record_run(cert_id, result)

    if dry_run:
        result["ok"] = True
        result["status"] = "success"
        result["message"] = "Dry-run successful (no certificate issued, no distribution)"
        return store.record_run(cert_id, result)

    live = _live_dir(lineage)
    fullchain = os.path.join(live, "fullchain.pem")
    if not os.path.exists(fullchain):
        result["message"] = f"Issued certificate not found at {live}"
        return store.record_run(cert_id, result)

    result["expiry"] = _cert_expiry(fullchain)
    log.append(f"Certificate ready in {live} (expires {result.get('expiry')})")

    # ---- Distribution -------------------------------------------------- #
    target_ids = cert.get("targets", [])
    pkcs12_password = cert.get("pkcs12_password") or None
    staging_dir = tempfile.mkdtemp(prefix="certdist_", dir=DATA_DIR)
    dist_ok = True
    try:
        produced = distributor.build_artifacts(live, staging_dir, pkcs12_password)
        log.append(f"Staged artifacts: {', '.join(sorted(produced.keys()))}")
        if not target_ids:
            log.append("No targets assigned - certificate issued but not distributed.")
        for tid in target_ids:
            target = store.get_item("targets", tid)
            if not target:
                log.append(f"  ! target {tid} not found, skipped")
                dist_ok = False
                continue
            ok = distributor.distribute(target, produced, log)
            dist_ok = dist_ok and ok
    finally:
        import shutil
        shutil.rmtree(staging_dir, ignore_errors=True)

    if dist_ok:
        result["ok"] = True
        result["status"] = "success"
        result["message"] = "Certificate issued and distributed to all targets"
    else:
        result["status"] = "partial"
        result["message"] = "Certificate issued, but one or more targets failed"
    return store.record_run(cert_id, result)
