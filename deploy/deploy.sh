#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
ROUTER_HOST="${ROUTER_HOST:-root@192.168.1.1}"
REMOTE_APP_DIR="/mnt/storage/apps/gvsrv"

echo "==> [1/6] Packaging GV.srv backend + frontend (LAN fallback)..."
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

mkdir -p "$STAGE_DIR/backend" "$STAGE_DIR/frontend"
rsync -a \
  --exclude '__pycache__' \
  --exclude '*.pyc' \
  --exclude '.venv' \
  --exclude 'venv' \
  --exclude '.env' \
  --exclude 'data' \
  "$ROOT_DIR/backend/" "$STAGE_DIR/backend/"

rsync -a --exclude '.DS_Store' "$ROOT_DIR/frontend/" "$STAGE_DIR/frontend/"

TARBALL="$STAGE_DIR/gvsrv_bundle.tar.gz"
COPYFILE_DISABLE=1 tar -C "$STAGE_DIR" -czf "$TARBALL" backend frontend

echo "==> [2/6] Preparing directories on $ROUTER_HOST..."
ssh "$ROUTER_HOST" "mkdir -p $REMOTE_APP_DIR/data $REMOTE_APP_DIR/backend $REMOTE_APP_DIR/frontend /etc/mihomo/backups"

echo "==> [3/6] Uploading bundle & procd init scripts..."
ssh "$ROUTER_HOST" "cat > /tmp/gvsrv_bundle.tar.gz" < "$TARBALL"
ssh "$ROUTER_HOST" "cat > /etc/init.d/gvsrv" < "$SCRIPT_DIR/gvsrv.init"
ssh "$ROUTER_HOST" "cat > /etc/init.d/gvsrv-tunnel" < "$SCRIPT_DIR/gvsrv-tunnel.init"

echo "==> [4/6] Installing files and checking Python 3.13 dependencies..."
ssh "$ROUTER_HOST" "sh -s" <<'EOF'
set -e
REMOTE_APP_DIR="/mnt/storage/apps/gvsrv"
STORAGE_SYS="/mnt/storage/system"

tar -C "$REMOTE_APP_DIR" -xzf /tmp/gvsrv_bundle.tar.gz
rm -f /tmp/gvsrv_bundle.tar.gz

export PATH="$STORAGE_SYS/usr/bin:$STORAGE_SYS/bin:/mnt/storage/tools:$PATH"
export LD_LIBRARY_PATH="$STORAGE_SYS/usr/lib:$STORAGE_SYS/lib:${LD_LIBRARY_PATH:-}"
export PYTHONPATH="$STORAGE_SYS/usr/lib/python3.13:$STORAGE_SYS/usr/lib/python3.13/site-packages"

if [ ! -d "$REMOTE_APP_DIR/deps/fastapi" ] || [ ! -d "$REMOTE_APP_DIR/deps/yaml" ] || [ ! -d "$REMOTE_APP_DIR/deps/websockets" ]; then
  echo "==> Installing Python packages into $REMOTE_APP_DIR/deps..."
  mkdir -p "$REMOTE_APP_DIR/deps"
  "$STORAGE_SYS/usr/bin/python3" -m pip install \
    --target "$REMOTE_APP_DIR/deps" \
    --upgrade --no-cache-dir \
    -r "$REMOTE_APP_DIR/backend/requirements.txt"
fi

cat > "$REMOTE_APP_DIR/run.sh" <<'RUNEOF'
#!/bin/sh
set -e
APP_DIR="/mnt/storage/apps/gvsrv"
STORAGE_SYS="/mnt/storage/system"

export PATH="$STORAGE_SYS/usr/bin:$STORAGE_SYS/bin:/mnt/storage/tools:$PATH"
export LD_LIBRARY_PATH="$STORAGE_SYS/usr/lib:$STORAGE_SYS/lib:${LD_LIBRARY_PATH:-}"
export PYTHONPATH="$APP_DIR/backend:$APP_DIR/deps:$STORAGE_SYS/usr/lib/python3.13:$STORAGE_SYS/usr/lib/python3.13/site-packages"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1

cd "$APP_DIR/backend"
exec "$STORAGE_SYS/usr/bin/python3" run_backend.py
RUNEOF

cat > "$REMOTE_APP_DIR/run_tunnel.sh" <<'TUNEOF'
#!/bin/sh
set -e
APP_DIR="/mnt/storage/apps/gvsrv"
STORAGE_SYS="/mnt/storage/system"

export PATH="$STORAGE_SYS/usr/bin:$STORAGE_SYS/bin:/mnt/storage/tools:$PATH"
export LD_LIBRARY_PATH="$STORAGE_SYS/usr/lib:$STORAGE_SYS/lib:${LD_LIBRARY_PATH:-}"
export PYTHONPATH="$APP_DIR/backend:$APP_DIR/deps:$STORAGE_SYS/usr/lib/python3.13:$STORAGE_SYS/usr/lib/python3.13/site-packages"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1

cd "$APP_DIR/backend"
exec "$STORAGE_SYS/usr/bin/python3" tunnel_watchdog.py
TUNEOF

chmod +x "$REMOTE_APP_DIR/run.sh" "$REMOTE_APP_DIR/run_tunnel.sh" /etc/init.d/gvsrv /etc/init.d/gvsrv-tunnel
EOF

echo "==> [5/6] Checking .env and starting services..."
ssh "$ROUTER_HOST" "sh -s" <<'EOF'
set -e
if [ ! -f /mnt/storage/apps/gvsrv/backend/.env ]; then
  echo "WARNING: /mnt/storage/apps/gvsrv/backend/.env missing! Create it before starting."
  exit 1
fi
chmod 600 /mnt/storage/apps/gvsrv/backend/.env
/etc/init.d/gvsrv enable
/etc/init.d/gvsrv-tunnel enable
/etc/init.d/gvsrv restart
/etc/init.d/gvsrv-tunnel restart
EOF

echo "==> [6/6] Verifying local health & tunnel..."
sleep 4
ssh "$ROUTER_HOST" "sh -s" <<'EOF'
set -e
echo "Local health: $(curl -s http://127.0.0.1:8095/api/health || echo FAILED)"
for i in 1 2 3 4 5 6; do
  if [ -s /mnt/storage/apps/gvsrv/data/tunnel_url.txt ]; then
    echo "Active tunnel: $(cat /mnt/storage/apps/gvsrv/data/tunnel_url.txt)"
    break
  fi
  sleep 2
done
EOF

echo "==> Deploy complete!"
