#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

# Grants the least-privilege `truster` system user permission to manage local
# BIND9 zone files and reload BIND9 via `rndc` without requiring sudo or
# relaxing systemd NoNewPrivileges=true.

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (e.g. sudo $0)" >&2
  exit 1
fi

TRUSTER_USER="${TRUSTER_USER:-truster}"
NAMED_CONF="${NAMED_CONF:-/etc/bind/named.conf.local}"
ZONES_DIR="${ZONES_DIR:-/etc/bind/zones}"

if getent group bind >/dev/null 2>&1; then
  BIND_GROUP="bind"
elif getent group named >/dev/null 2>&1; then
  BIND_GROUP="named"
else
  echo "Neither 'bind' nor 'named' group exists on this host. Is BIND9 installed?" >&2
  exit 1
fi

if ! id -u "$TRUSTER_USER" >/dev/null 2>&1; then
  echo "User '${TRUSTER_USER}' does not exist yet. Install/deploy Truster first." >&2
  exit 1
fi

echo "==> Adding ${TRUSTER_USER} to group '${BIND_GROUP}'..."
usermod -aG "$BIND_GROUP" "$TRUSTER_USER"

NAMED_DIR="$(dirname "$NAMED_CONF")"
echo "==> Ensuring BIND9 config and zones directories exist..."
mkdir -p "$NAMED_DIR" "$ZONES_DIR"
if [[ ! -f "$NAMED_CONF" ]]; then
  touch "$NAMED_CONF"
fi

echo "==> Applying group-writable permissions (${BIND_GROUP}) to BIND9 paths..."
chgrp "$BIND_GROUP" "$NAMED_DIR" "$NAMED_CONF"
chmod 2775 "$NAMED_DIR"
chmod 0664 "$NAMED_CONF"

chgrp -R "$BIND_GROUP" "$ZONES_DIR"
chmod 2775 "$ZONES_DIR"
find "$ZONES_DIR" -type f -exec chmod 0664 {} +

if [[ -d /var/lib/bind ]]; then
  chgrp -R "$BIND_GROUP" /var/lib/bind
  chmod 2775 /var/lib/bind
  find /var/lib/bind -maxdepth 1 -type f -exec chmod 0664 {} +
fi

if [[ -f /etc/bind/rndc.key ]]; then
  chgrp "$BIND_GROUP" /etc/bind/rndc.key
  chmod 0640 /etc/bind/rndc.key
fi

echo "==> Installing systemd drop-in /etc/systemd/system/truster.service.d/bind9.conf..."
mkdir -p /etc/systemd/system/truster.service.d
cat >/etc/systemd/system/truster.service.d/bind9.conf <<EOF
[Service]
SupplementaryGroups=${BIND_GROUP}
ReadWritePaths=${NAMED_DIR} ${ZONES_DIR} -/var/lib/bind -/var/cache/bind
EOF

systemctl daemon-reload
if systemctl is-active --quiet truster.service; then
  echo "==> Restarting truster.service..."
  systemctl restart truster.service
fi

if command -v rndc >/dev/null 2>&1; then
  echo "==> Verifying rndc access as ${TRUSTER_USER} (group ${BIND_GROUP})..."
  if sudo -u "$TRUSTER_USER" -g "$BIND_GROUP" rndc status >/dev/null 2>&1; then
    echo "    OK: ${TRUSTER_USER} can communicate with BIND9 via rndc."
  else
    echo "    WARN: rndc status failed as ${TRUSTER_USER}. Check /etc/bind/rndc.key and bind9 service status." >&2
  fi
fi

echo "==> BIND9 permissions configured successfully."
