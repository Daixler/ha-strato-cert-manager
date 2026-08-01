#!/usr/bin/env sh
# ==============================================================================
# Strato Cert Manager - entrypoint
# ==============================================================================
set -e

CONFIG_PATH=/data/options.json

# Read log level from the add-on options (falls back to "info").
if [ -f "$CONFIG_PATH" ]; then
    LOG_LEVEL=$(python3 -c "import json;print(json.load(open('$CONFIG_PATH')).get('log_level','info'))" 2>/dev/null || echo info)
    # Optional master passphrase for credential encryption (never logged).
    SECRET_KEY=$(python3 -c "import json;print(json.load(open('$CONFIG_PATH')).get('secret_key',''))" 2>/dev/null || echo "")
else
    LOG_LEVEL=info
    SECRET_KEY=""
fi
export LOG_LEVEL
export SECRET_KEY

# Persistent working directories on the /data volume.
mkdir -p /data/letsencrypt/config /data/letsencrypt/work /data/letsencrypt/logs /data/ssh /data/logs
chmod 700 /data/ssh || true

echo "[strato-cert-manager] starting (log level: ${LOG_LEVEL})"
exec python3 /app/server.py
