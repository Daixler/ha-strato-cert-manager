"""Persistent configuration and state store.

Everything is kept as JSON on the persistent ``/data`` volume so it survives
add-on restarts and updates. The web UI is the only writer; the scheduler and
runner are readers.

Secret fields are encrypted at rest (see crypto.py): they are encrypted right
before writing to disk and decrypted into memory on load.

Data model
----------
accounts:      Strato logins (username/password, optional TOTP MFA).
targets:       hosts that receive certificates via SSH/SCP.
certificates:  a lineage = 1 account + N domains + M target ids.
schedules:     cron expression bound to a certificate id.
settings:      global options (ACME server, key type, ...).
"""

import json
import os
import re
import threading
import uuid
from copy import deepcopy
from datetime import datetime, timezone

import crypto

DATA_DIR = os.environ.get("DATA_DIR", "/data")
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
STATE_PATH = os.path.join(DATA_DIR, "state.json")

_lock = threading.RLock()

DEFAULT_CONFIG = {
    "accounts": [],
    "targets": [],
    "certificates": [],
    "schedules": [],
    "settings": {
        # Use Let's Encrypt staging while testing to avoid rate limits.
        "acme_staging": False,
        # ecdsa (recommended) or rsa
        "key_type": "ecdsa",
        "timezone": os.environ.get("TZ", "Europe/Berlin"),
    },
}

SECRET_FIELDS = {
    "accounts": ["password", "totp_secret"],
    "targets": ["password", "ssh_private_key"],
    "certificates": ["pkcs12_password"],
}

# IDs are generated server-side (uuid hex). Client-supplied IDs must match this
# pattern so they can be safely embedded in URLs and the UI markup.
_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def _now():
    return datetime.now(timezone.utc).isoformat()


def _read(path, default):
    if not os.path.exists(path):
        return json.loads(json.dumps(default))
    with open(path, encoding="utf-8") as fh:
        try:
            return json.load(fh)
        except json.JSONDecodeError:
            return json.loads(json.dumps(default))


def _write(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _transform_secrets(cfg, func):
    """Apply ``func`` (crypto.encrypt / crypto.decrypt) to every secret field."""
    for collection, fields in SECRET_FIELDS.items():
        for item in cfg.get(collection, []):
            for field in fields:
                if field in item and item[field]:
                    item[field] = func(item[field])
    return cfg


def load_config():
    with _lock:
        cfg = _read(CONFIG_PATH, DEFAULT_CONFIG)
        # Make sure all top-level keys exist.
        for key, value in DEFAULT_CONFIG.items():
            cfg.setdefault(key, json.loads(json.dumps(value)))
        # Decrypt secrets into memory only.
        return _transform_secrets(cfg, crypto.decrypt)


def save_config(cfg):
    with _lock:
        # Persist with secrets encrypted; keep the in-memory copy as plaintext.
        encrypted = _transform_secrets(deepcopy(cfg), crypto.encrypt)
        _write(CONFIG_PATH, encrypted)
        return cfg


def gen_id():
    return uuid.uuid4().hex[:12]


# --------------------------------------------------------------------------- #
# Generic collection helpers
# --------------------------------------------------------------------------- #
def list_items(collection):
    return load_config().get(collection, [])


def get_item(collection, item_id):
    for item in list_items(collection):
        if item.get("id") == item_id:
            return item
    return None


def upsert_item(collection, item):
    if not isinstance(item, dict):
        raise ValueError("Item must be a JSON object")
    if item.get("id") and not _ID_RE.fullmatch(str(item["id"])):
        raise ValueError("Invalid item id")
    with _lock:
        cfg = load_config()
        items = cfg.setdefault(collection, [])
        if not item.get("id"):
            item["id"] = gen_id()
            item["created_at"] = _now()
            items.append(item)
        else:
            for idx, existing in enumerate(items):
                if existing.get("id") == item["id"]:
                    # Preserve secrets if the UI sent back an empty placeholder.
                    for field in SECRET_FIELDS.get(collection, []):
                        if item.get(field) in (None, "", "********"):
                            item[field] = existing.get(field, "")
                    item.setdefault("created_at", existing.get("created_at"))
                    items[idx] = item
                    break
            else:
                items.append(item)
        item["updated_at"] = _now()
        save_config(cfg)
        return item


def delete_item(collection, item_id):
    with _lock:
        cfg = load_config()
        cfg[collection] = [i for i in cfg.get(collection, []) if i.get("id") != item_id]
        # Cascade: removing an account/target detaches it from certificates.
        if collection == "targets":
            for cert in cfg.get("certificates", []):
                cert["targets"] = [t for t in cert.get("targets", []) if t != item_id]
        if collection == "certificates":
            cfg["schedules"] = [
                s for s in cfg.get("schedules", []) if s.get("cert_id") != item_id
            ]
        save_config(cfg)


def redact(collection, item):
    """Return a copy with secret fields masked for sending to the browser."""
    safe = dict(item)
    for field in SECRET_FIELDS.get(collection, []):
        if safe.get(field):
            safe[field] = "********"
    return safe


def update_settings(new_settings):
    with _lock:
        cfg = load_config()
        cfg["settings"].update(new_settings)
        save_config(cfg)
        return cfg["settings"]


# --------------------------------------------------------------------------- #
# Run state / history
# --------------------------------------------------------------------------- #
def load_state():
    with _lock:
        return _read(STATE_PATH, {"runs": {}, "history": []})


def record_run(cert_id, result):
    """Persist the result of a certificate run (latest + rolling history)."""
    with _lock:
        state = load_state()
        entry = dict(result)
        entry["cert_id"] = cert_id
        entry["timestamp"] = _now()
        state.setdefault("runs", {})[cert_id] = entry
        history = state.setdefault("history", [])
        history.insert(0, entry)
        del history[200:]  # keep the last 200 runs
        _write(STATE_PATH, state)
        return entry
