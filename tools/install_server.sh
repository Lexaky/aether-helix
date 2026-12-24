#!/usr/bin/env bash
# =============================================================================
# Aether-Helix One-Command Hardened Server Installer (IMPROVEMENT_PLAN §4.6, §7.4)
#
# Creates:
#   - Dedicated unprivileged system user `aether` (no login shell)
#   - Private state directories `/etc/aether` (0700) and `/var/lib/aether` (0700)
#   - Persistent server identity key `/var/lib/aether/identity.key` (0600)
#   - Multi-user store `/var/lib/aether/users.json` (0600) + first user account
#   - Hardened systemd unit with CAP_NET_BIND_SERVICE, NoNewPrivileges=yes,
#     ProtectSystem=strict, ProtectHome=yes, PrivateTmp=yes, ReadWritePaths.
#
# Usage:
#   sudo bash tools/install_server.sh --bin ./aether-server-linux --ip <VPS_IP> [--user admin] [--port 443]
# =============================================================================
set -euo pipefail

BIN_SRC=""
PUBLIC_IP=""
FIRST_USER="admin"
TCP_PORT="443"
DONOR="github.com:443"
SNI="github.com"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)   BIN_SRC="$2"; shift 2 ;;
    --ip)    PUBLIC_IP="$2"; shift 2 ;;
    --user)  FIRST_USER="$2"; shift 2 ;;
    --port)  TCP_PORT="$2"; shift 2 ;;
    --donor) DONOR="$2"; shift 2 ;;
    --sni)   SNI="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: run as root (sudo bash tools/install_server.sh ...)" >&2
  exit 1
fi
if [[ -z "$BIN_SRC" || ! -f "$BIN_SRC" ]]; then
  echo "ERROR: --bin <path-to-aether-server-linux> is required" >&2
  exit 1
fi
if [[ -z "$PUBLIC_IP" ]]; then
  echo "ERROR: --ip <public-vps-ip> is required" >&2
  exit 1
fi

echo "[1/6] Creating unprivileged service account 'aether'..."
if ! id -u aether >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin aether
fi

echo "[2/6] Installing binary to /usr/local/bin/aether-server..."
install -m 0755 "$BIN_SRC" /usr/local/bin/aether-server

echo "[3/6] Creating hardened directories (/etc/aether, /var/lib/aether)..."
install -d -o aether -g aether -m 0700 /etc/aether /var/lib/aether

if [[ ! -f /etc/aether/server.env ]]; then
  echo "[4/6] Generating server bootstrap config in /etc/aether/server.env (0600)..."
  PSK_HEX="$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')"
  cat >/etc/aether/server.env <<EOF
AETHER_PUBLIC_IP=${PUBLIC_IP}
AETHER_TCP_PORT=${TCP_PORT}
AETHER_DONOR=${DONOR}
AETHER_SNI=${SNI}
AETHER_PSK=${PSK_HEX}
EOF
  chown aether:aether /etc/aether/server.env
  chmod 0600 /etc/aether/server.env
else
  echo "[4/6] Keeping existing /etc/aether/server.env"
fi

echo "[5/6] Installing hardened systemd unit /etc/systemd/system/aether-server.service..."
cat >/etc/systemd/system/aether-server.service <<'EOF'
[Unit]
Description=Aether-Helix Stealth Transport Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=aether
Group=aether
EnvironmentFile=/etc/aether/server.env
ExecStart=/usr/local/bin/aether-server \
  -ip ${AETHER_PUBLIC_IP} \
  -port ${AETHER_TCP_PORT} \
  -donor ${AETHER_DONOR} \
  -sni ${AETHER_SNI} \
  -psk ${AETHER_PSK} \
  -identity-key /var/lib/aether/identity.key \
  -users /var/lib/aether/users.json \
  -disable-legacy-psk
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536

# Security hardening (IMPROVEMENT_PLAN §4.6)
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
ReadWritePaths=/var/lib/aether /etc/aether

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now aether-server.service
sleep 2

echo "[6/6] Creating first user '${FIRST_USER}' (with R7 8-SNI subset URI)..."
sudo -u aether /usr/local/bin/aether-server user add \
  -users /var/lib/aether/users.json \
  -identity-key /var/lib/aether/identity.key \
  -ip "${PUBLIC_IP}" \
  -port "${TCP_PORT}" \
  -sni "${SNI}" \
  -name "${FIRST_USER}"

systemctl reload aether-server.service
echo "DONE: aether-server is active under unprivileged user 'aether' (journal prints no credentials)."
