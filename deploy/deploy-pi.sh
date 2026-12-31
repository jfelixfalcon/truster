#!/usr/bin/env bash
set -euo pipefail

PI_HOST="${PI_HOST:-}"
PI_USER="${PI_USER:-pi}"
SSH_KEY="${SSH_KEY:-}"
SERVER_PORT="${SERVER_PORT:-8443}"
SERVER_URL="${SERVER_URL:-}"
TLS_HOSTS="${TLS_HOSTS:-}"

if [[ -z "$PI_HOST" ]]; then
  echo "Usage: PI_HOST=<host-or-ip> [PI_USER=<user>] [SSH_KEY=~/.ssh/id_ed25519] [SERVER_URL=https://truster.example.com] $0" >&2
  exit 1
fi

if [[ -z "$SERVER_URL" ]]; then
  SERVER_URL="https://${PI_HOST}:${SERVER_PORT}"
fi

if [[ -z "$TLS_HOSTS" ]]; then
  URL_HOST="${SERVER_URL#*://}"
  URL_HOST="${URL_HOST%%[:/]*}"
  if [[ "$URL_HOST" != "$PI_HOST" ]]; then
    TLS_HOSTS="${URL_HOST},${PI_HOST}"
  else
    TLS_HOSTS="${PI_HOST}"
  fi
fi

SSH_OPTS=(-o StrictHostKeyChecking=accept-new -o BatchMode=yes)
if [[ -n "$SSH_KEY" ]]; then
  SSH_OPTS+=(-i "$SSH_KEY")
fi

TARGET="${PI_USER}@${PI_HOST}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> Detecting Raspberry Pi architecture on ${TARGET}..."
REMOTE_ARCH="$(ssh "${SSH_OPTS[@]}" "$TARGET" "uname -m")"
case "$REMOTE_ARCH" in
  aarch64|arm64)
    GOARCH_VAL="arm64"
    GOARM_VAL=""
    SERVER_BIN="dist/truster-server-linux-arm64"
    MAKE_TARGET="server-arm64"
    ;;
  armv7l|armv6l)
    GOARCH_VAL="arm"
    GOARM_VAL="7"
    SERVER_BIN="dist/truster-server-linux-armv7"
    MAKE_TARGET="server-armv7"
    ;;
  *)
    echo "Unsupported remote architecture: ${REMOTE_ARCH}" >&2
    exit 1
    ;;
esac
echo "    Detected ${REMOTE_ARCH} -> building ${MAKE_TARGET} (GOARCH=${GOARCH_VAL} ${GOARM_VAL:+GOARM=$GOARM_VAL})"

echo "==> Building Web UI..."
make web

echo "==> Cross-compiling Truster Server for Raspberry Pi (${REMOTE_ARCH})..."
make "$MAKE_TARGET"

echo "==> Cross-compiling cross-platform truster-agent binaries..."
make agents

echo "==> Uploading binaries and systemd unit to ${TARGET}..."
ssh "${SSH_OPTS[@]}" "$TARGET" "mkdir -p /tmp/truster-deploy/agents"
scp "${SSH_OPTS[@]}" "$SERVER_BIN" "${TARGET}:/tmp/truster-deploy/truster-server"
scp "${SSH_OPTS[@]}" dist/agents/truster-agent-* "${TARGET}:/tmp/truster-deploy/agents/"
if [[ -f dist/agents/truster-android.apk ]]; then
  echo "==> Including staged Android APK (dist/agents/truster-android.apk)..."
  scp "${SSH_OPTS[@]}" dist/agents/truster-android.apk "${TARGET}:/tmp/truster-deploy/agents/"
fi
scp "${SSH_OPTS[@]}" deploy/truster.service "${TARGET}:/tmp/truster-deploy/truster.service"
scp "${SSH_OPTS[@]}" deploy/setup-bind-permissions.sh "${TARGET}:/tmp/truster-deploy/setup-bind-permissions.sh"

echo "==> Installing and starting truster.service on ${PI_HOST}..."
ssh "${SSH_OPTS[@]}" "$TARGET" bash -s -- "$SERVER_URL" "$TLS_HOSTS" "$SERVER_PORT" "${CONFIGURE_BIND:-1}" <<'REMOTE'
set -euo pipefail
SERVER_URL="$1"
TLS_HOSTS="$2"
SERVER_PORT="$3"
CONFIGURE_BIND="$4"

if ! id -u truster >/dev/null 2>&1; then
  sudo useradd --system --home-dir /var/lib/truster --shell /usr/sbin/nologin truster
fi

sudo mkdir -p /var/lib/truster/agents /etc/truster /usr/local/share/truster
sudo install -m 0755 /tmp/truster-deploy/truster-server /usr/local/bin/truster-server
sudo install -m 0755 /tmp/truster-deploy/agents/truster-agent-* /var/lib/truster/agents/
if [[ -f /tmp/truster-deploy/agents/truster-android.apk ]]; then
  sudo install -m 0644 /tmp/truster-deploy/agents/truster-android.apk /var/lib/truster/agents/truster-android.apk
fi
sudo install -m 0755 /tmp/truster-deploy/setup-bind-permissions.sh /usr/local/share/truster/setup-bind-permissions.sh
sudo chown -R truster:truster /var/lib/truster
sudo chmod 0700 /var/lib/truster

sed -e "s|https://truster.example.com|${SERVER_URL}|g" \
    -e "s|--tls-hosts truster.example.com|--tls-hosts ${TLS_HOSTS}|g" \
    -e "s|:8443|:${SERVER_PORT}|g" \
  /tmp/truster-deploy/truster.service | sudo tee /etc/systemd/system/truster.service >/dev/null

if [[ "$CONFIGURE_BIND" == "1" ]] && [[ -d /etc/bind ]] && (getent group bind >/dev/null 2>&1 || getent group named >/dev/null 2>&1); then
  echo "==> Detected local BIND9 installation; configuring least-privilege BIND9 permissions..."
  sudo /usr/local/share/truster/setup-bind-permissions.sh || true
fi

sudo systemctl daemon-reload
sudo systemctl enable truster.service
sudo systemctl restart truster.service
rm -rf /tmp/truster-deploy

sleep 1
sudo systemctl --no-pager --lines=15 status truster.service || true
REMOTE

echo ""
echo "==> Deployed! Open ${SERVER_URL} to access Truster."
