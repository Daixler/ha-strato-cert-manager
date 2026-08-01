"""Certificate distribution over SSH/SCP.

For every configured target we:
  1. stage the freshly issued artifacts in a temp dir,
  2. copy the artifacts the target asks for to their remote destinations (scp),
  3. run an optional reload command on the host (ssh).

Auth is either an SSH private key (recommended) or a password (via sshpass).
Host keys are trusted on first use and pinned in /data/ssh/known_hosts.

Per-target preset defaults for common NAS/home systems are provided in
TARGET_PRESETS (the UI uses them to pre-fill, the user can always override).
"""

import os
import shutil
import subprocess
import tempfile

DATA_DIR = os.environ.get("DATA_DIR", "/data")
SSH_DIR = os.path.join(DATA_DIR, "ssh")
KNOWN_HOSTS = os.path.join(SSH_DIR, "known_hosts")

# artifact name -> built from certbot's live/<lineage>/ directory
ARTIFACTS = ("fullchain.pem", "privkey.pem", "cert.pem", "chain.pem")

# Presets are only suggestions surfaced in the UI. dest paths usually still
# need the user to fill in the real folder (e.g. the Synology cert UUID dir).
TARGET_PRESETS = {
    "synology": {
        "username": "admin",
        "port": 22,
        "files": [
            {"artifact": "privkey.pem", "dest": "/usr/syno/etc/certificate/_archive/<ID>/privkey.pem"},
            {"artifact": "cert.pem", "dest": "/usr/syno/etc/certificate/_archive/<ID>/cert.pem"},
            {"artifact": "chain.pem", "dest": "/usr/syno/etc/certificate/_archive/<ID>/chain.pem"},
            {"artifact": "fullchain.pem", "dest": "/usr/syno/etc/certificate/_archive/<ID>/fullchain.pem"},
        ],
        "reload_command": "/usr/syno/bin/synosystemctl restart nginx",
    },
    "qnap": {
        "username": "admin",
        "port": 22,
        "files": [
            {"artifact": "bundle.pem", "dest": "/etc/stunnel/stunnel.pem"},
            {"artifact": "cert.pem", "dest": "/etc/stunnel/uca.pem"},
        ],
        "reload_command": "/etc/init.d/stunnel.sh restart && /etc/init.d/Qthttpd.sh restart",
    },
    "homeassistant": {
        "username": "root",
        "port": 22,
        "files": [
            {"artifact": "fullchain.pem", "dest": "/ssl/fullchain.pem"},
            {"artifact": "privkey.pem", "dest": "/ssl/privkey.pem"},
        ],
        "reload_command": "",
        "local_ssl": True,  # can also be written directly to the mapped /ssl
    },
    "omv": {
        "username": "root",
        "port": 22,
        "files": [
            {"artifact": "fullchain.pem", "dest": "/etc/ssl/certs/openmediavault-cert.crt"},
            {"artifact": "privkey.pem", "dest": "/etc/ssl/private/openmediavault-cert.key"},
        ],
        "reload_command": "systemctl reload nginx || systemctl reload openmediavault-webgui",
    },
    "generic": {
        "username": "root",
        "port": 22,
        "files": [
            {"artifact": "fullchain.pem", "dest": "/path/on/host/fullchain.pem"},
            {"artifact": "privkey.pem", "dest": "/path/on/host/privkey.pem"},
        ],
        "reload_command": "",
    },
}


def build_artifacts(live_dir, staging_dir, pkcs12_password=None):
    """Create the deployable artifact files from a certbot live directory."""
    os.makedirs(staging_dir, exist_ok=True)
    produced = {}
    for name in ARTIFACTS:
        src = os.path.join(live_dir, name)
        if os.path.exists(src):
            dst = os.path.join(staging_dir, name)
            shutil.copyfile(src, dst)
            produced[name] = dst

    # bundle.pem = privkey + fullchain (used by stunnel/QNAP, haproxy, ...)
    if "privkey.pem" in produced and "fullchain.pem" in produced:
        bundle = os.path.join(staging_dir, "bundle.pem")
        with open(bundle, "wb") as out:
            for part in ("privkey.pem", "fullchain.pem"):
                with open(produced[part], "rb") as fh:
                    out.write(fh.read())
        produced["bundle.pem"] = bundle

    # cert.p12 (PKCS#12) for systems that import a keystore.
    if pkcs12_password is not None and {"privkey.pem", "fullchain.pem"} <= produced.keys():
        p12 = os.path.join(staging_dir, "cert.p12")
        cmd = [
            "openssl", "pkcs12", "-export",
            "-inkey", produced["privkey.pem"],
            "-in", produced["fullchain.pem"],
            "-out", p12,
            # Pass the export password via env, not the argv (ps-safe).
            "-passout", "env:P12PASS",
        ]
        res = subprocess.run(
            cmd, capture_output=True, text=True,
            env=dict(os.environ, P12PASS=pkcs12_password),
        )
        if res.returncode == 0:
            produced["cert.p12"] = p12
    return produced


def _ssh_base_opts(target, key_path):
    opts = [
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
        "-o", "ConnectTimeout=20",
    ]
    if target.get("auth_method") == "key" and key_path:
        opts += ["-o", "BatchMode=yes", "-i", key_path]
    return opts


def _prep_key(target):
    """Write the private key to a 0600 temp file; return its path or None."""
    if target.get("auth_method") != "key":
        return None
    key_material = target.get("ssh_private_key", "")
    if not key_material.strip():
        return None
    os.makedirs(SSH_DIR, exist_ok=True)
    fd, path = tempfile.mkstemp(dir=SSH_DIR, prefix="key_")
    with os.fdopen(fd, "w") as fh:
        fh.write(key_material)
        if not key_material.endswith("\n"):
            fh.write("\n")
    os.chmod(path, 0o600)
    return path


def _run(cmd, password=None, log=None):
    """Run ssh/scp; wrap with sshpass when password auth is used.

    The password is passed via the SSHPASS environment variable (``sshpass -e``)
    so it never appears in the process argument list (visible to ``ps``).
    """
    env = None
    if password:
        cmd = ["sshpass", "-e"] + cmd
        env = dict(os.environ, SSHPASS=password)
    res = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if log is not None:
        if res.stdout:
            log.append(res.stdout.strip())
        if res.stderr:
            log.append(res.stderr.strip())
    return res.returncode


def distribute(target, produced, log):
    """Deploy the staged artifacts to one target. Returns True on success."""
    name = target.get("name", target.get("host", "target"))
    host = target.get("host")
    port = str(target.get("port", 22))
    user = target.get("username", "root")
    password = target.get("password") if target.get("auth_method") == "password" else None

    log.append(f"=== Target: {name} ({user}@{host}:{port}) ===")

    # Special case: write straight into the add-on's mapped /ssl folder.
    if target.get("type") == "homeassistant" and target.get("local_ssl"):
        ok = True
        for mapping in target.get("files", []):
            art = mapping.get("artifact")
            dest = mapping.get("dest", "")
            src = produced.get(art)
            if not src:
                log.append(f"  ! artifact '{art}' not available, skipped")
                ok = False
                continue
            try:
                os.makedirs(os.path.dirname(dest) or "/ssl", exist_ok=True)
                shutil.copyfile(src, dest)
                log.append(f"  copied {art} -> {dest} (local /ssl)")
            except OSError as exc:
                log.append(f"  ! failed to write {dest}: {exc}")
                ok = False
        return ok

    key_path = _prep_key(target)
    try:
        base = _ssh_base_opts(target, key_path)
        ok = True

        for mapping in target.get("files", []):
            art = mapping.get("artifact")
            dest = mapping.get("dest", "").strip()
            src = produced.get(art)
            if not src:
                log.append(f"  ! artifact '{art}' not available, skipped")
                ok = False
                continue
            if not dest or "<ID>" in dest or "/path/on/host" in dest:
                log.append(f"  ! destination for '{art}' not configured ({dest!r}), skipped")
                ok = False
                continue

            remote_dir = os.path.dirname(dest)
            if remote_dir:
                mkdir_cmd = ["ssh"] + base + ["-p", port, f"{user}@{host}",
                                              f"mkdir -p '{remote_dir}'"]
                _run(mkdir_cmd, password=password, log=log)

            scp_cmd = ["scp"] + base + ["-P", port, src, f"{user}@{host}:{dest}"]
            rc = _run(scp_cmd, password=password, log=log)
            if rc == 0:
                log.append(f"  copied {art} -> {dest}")
            else:
                log.append(f"  ! scp of {art} failed (exit {rc})")
                ok = False

        reload_cmd = (target.get("reload_command") or "").strip()
        if reload_cmd:
            ssh_cmd = ["ssh"] + base + ["-p", port, f"{user}@{host}", reload_cmd]
            rc = _run(ssh_cmd, password=password, log=log)
            if rc == 0:
                log.append("  reload command OK")
            else:
                log.append(f"  ! reload command failed (exit {rc})")
                ok = False

        return ok
    finally:
        if key_path and os.path.exists(key_path):
            os.remove(key_path)
