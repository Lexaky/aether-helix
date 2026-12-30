#!/usr/bin/env bash
# =============================================================================
# Aether-Helix One-Command Hardened Server Installer (IMPROVEMENT_PLAN §4.6, §7.4)
#
# Creates:
#   - Dedicated unprivileged system user `aether` (no login shell)
#   - Private root-owned config dir `/etc/aether` (root:root 0700) and
#     `/etc/aether/server.env` (root:root 0600, read by systemd as root before drop)
#   - Private state directory `/var/lib/aether` (aether:aether 0700)
#   - Persistent server identity key `/var/lib/aether/identity.key` (0600)
#   - Multi-user store `/var/lib/aether/users.json` (0600) + first user account
#     created BEFORE service start so `-disable-legacy-psk` takes effect immediately
#   - Hardened systemd unit with CAP_NET_BIND_SERVICE, seccomp SystemCallFilter,
#     MemoryDenyWriteExecute=yes, ProtectProc=invisible, ReadWritePaths=/var/lib/aether.
#
# Usage:
#   sudo bash tools/install_server.sh --bin ./aether-server-linux --ip <VPS_IP> [--user admin] [--port 443]
# =============================================================================
set -euo pipefail

BIN_SRC=""
PUBLIC_IP=""
FIRST_USER="admin"
TCP_PORT="443"
DONOR=""
SNI="github.com"
SNI_EXPLICIT="0"

require_arg() {
  local flag="$1"
  local argc="$2"
  if [[ "$argc" -lt 2 ]]; then
    echo "ERROR: option ${flag} requires a value" >&2
    exit 1
  fi
}

reject_control_or_dash() {
  local name="$1"
  local val="$2"
  if [[ -z "$val" ]]; then
    echo "ERROR: ${name} must not be empty" >&2
    exit 1
  fi
  if [[ "$val" == *$'\n'* || "$val" == *$'\r'* || "$val" == *$'\t'* || "$val" == *" "* ]]; then
    echo "ERROR: ${name} contains forbidden whitespace or newline" >&2
    exit 1
  fi
  if [[ "$val" == -* ]]; then
    echo "ERROR: ${name} must not start with '-'" >&2
    exit 1
  fi
}

validate_port() {
  local name="$1"
  local port="$2"
  reject_control_or_dash "$name" "$port"
  if [[ ! "$port" =~ ^[1-9][0-9]{0,4}$ ]] || (( port < 1 || port > 65535 )); then
    echo "ERROR: ${name} must be a TCP port in 1..65535 (got '${port}')" >&2
    exit 1
  fi
}

validate_hostname() {
  local name="$1"
  local host="$2"
  reject_control_or_dash "$name" "$host"
  if (( ${#host} > 253 )); then
    echo "ERROR: ${name} exceeds 253 characters" >&2
    exit 1
  fi
  local host_re='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$'
  if [[ ! "$host" =~ $host_re ]]; then
    echo "ERROR: ${name} must be a valid DNS hostname (got '${host}')" >&2
    exit 1
  fi
}

validate_ip_or_host() {
  local name="$1"
  local val="$2"
  reject_control_or_dash "$name" "$val"
  # Accept IPv4 (each octet 0..255), IPv6 literal, or valid DNS hostname.
  local ipv4_re='^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$'
  local ipv6_re='^[0-9A-Fa-f:]+$'
  if [[ "$val" =~ $ipv4_re ]]; then
    local o
    for o in "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"; do
      if (( 10#$o > 255 )); then
        echo "ERROR: ${name} has invalid IPv4 octet '${o}'" >&2
        exit 1
      fi
    done
    return 0
  fi
  if [[ "$val" == *:* && "$val" =~ $ipv6_re ]]; then
    return 0
  fi
  validate_hostname "$name" "$val"
}

validate_donor() {
  local val="$1"
  reject_control_or_dash "--donor" "$val"
  local donor_re='^([A-Za-z0-9.-]+):([1-9][0-9]{0,4})$'
  if [[ ! "$val" =~ $donor_re ]]; then
    echo "ERROR: --donor must be host:port (got '${val}')" >&2
    exit 1
  fi
  local dhost="${BASH_REMATCH[1]}"
  local dport="${BASH_REMATCH[2]}"
  validate_ip_or_host "--donor host" "$dhost"
  validate_port "--donor port" "$dport"
}

validate_user() {
  local val="$1"
  reject_control_or_dash "--user" "$val"
  local user_re='^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
  if [[ ! "$val" =~ $user_re ]]; then
    echo "ERROR: --user must match ${user_re} (got '${val}')" >&2
    exit 1
  fi
}

reject_symlink() {
  local path="$1"
  if [[ -L "$path" ]]; then
    echo "ERROR: refusing to operate on symlink: ${path}" >&2
    exit 1
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)   require_arg "$1" "$#"; BIN_SRC="$2"; shift 2 ;;
    --ip)    require_arg "$1" "$#"; PUBLIC_IP="$2"; shift 2 ;;
    --user)  require_arg "$1" "$#"; FIRST_USER="$2"; shift 2 ;;
    --port)  require_arg "$1" "$#"; TCP_PORT="$2"; shift 2 ;;
    --donor) require_arg "$1" "$#"; DONOR="$2"; shift 2 ;;
    --sni)   require_arg "$1" "$#"; SNI="$2"; SNI_EXPLICIT="1"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: run as root (sudo bash tools/install_server.sh ...)" >&2
  exit 1
fi
if [[ -z "$BIN_SRC" || ! -f "$BIN_SRC" || -L "$BIN_SRC" ]]; then
  echo "ERROR: --bin <path-to-aether-server-linux> must point to an existing non-symlink file" >&2
  exit 1
fi
if [[ -z "$PUBLIC_IP" ]]; then
  echo "ERROR: --ip <public-vps-ip> is required" >&2
  exit 1
fi

validate_ip_or_host "--ip" "$PUBLIC_IP"
validate_port "--port" "$TCP_PORT"
if [[ -n "$DONOR" ]]; then
  validate_donor "$DONOR"
  if [[ "$SNI_EXPLICIT" == "0" ]]; then
    SNI="${DONOR%:*}"
  fi
  DONOR_POOL="${DONOR}"
  DONOR_AUTO="false"
else
  # R2-CO-05: Default install enables the full rotating 28-donor R7 pool (-donor-auto=true,
  # empty -reality-donor/-donor-pool) so the running server's DonorPool & UserSNIValidator match
  # `aether-server user add` 1:1 (0% fresh-install lockout + R7 per-user SNI containment active!).
  DONOR_POOL=""
  DONOR_AUTO="true"
fi
validate_hostname "--sni" "$SNI"
validate_user "$FIRST_USER"

if ! command -v runuser >/dev/null 2>&1; then
  echo "ERROR: 'runuser' (util-linux) is required to drop privileges safely" >&2
  exit 1
fi

# OP-01: Refuse symlinks on all managed paths before creating or modifying them.
reject_symlink /etc/aether
reject_symlink /etc/aether/server.env
reject_symlink /var/lib/aether
reject_symlink /var/lib/aether/users.json
reject_symlink /var/lib/aether/identity.key
reject_symlink /usr/local/bin/aether-server
reject_symlink /etc/systemd/system/aether-server.service

echo "[1/6] Creating unprivileged service account 'aether'..."
if ! id -u aether >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin aether
fi

echo "[2/6] Installing binary to /usr/local/bin/aether-server..."
install -o root -g root -m 0755 "$BIN_SRC" /usr/local/bin/aether-server

echo "[3/6] Creating hardened directories (/etc/aether root:root 0700, /var/lib/aether aether:aether 0700)..."
install -d -o root -g root -m 0700 /etc/aether
install -d -o aether -g aether -m 0700 /var/lib/aether

# Re-check symlinks immediately after ensuring parent directories exist.
reject_symlink /etc/aether/server.env
if [[ ! -f /etc/aether/server.env ]]; then
  echo "[4/6] Generating server bootstrap config in /etc/aether/server.env (root:root 0600)..."
  PSK_HEX="$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')"
  (
    umask 077
    tmp_env="$(mktemp /etc/aether/.server.env.XXXXXX)"
    trap 'rm -f "$tmp_env"' EXIT
    cat >"$tmp_env" <<EOF
AETHER_PUBLIC_IP=${PUBLIC_IP}
AETHER_TCP_PORT=${TCP_PORT}
AETHER_DONOR=${DONOR}
AETHER_DONOR_POOL=${DONOR_POOL}
AETHER_DONOR_AUTO=${DONOR_AUTO}
AETHER_SNI=${SNI}
AETHER_PSK=${PSK_HEX}
EOF
    chown root:root "$tmp_env"
    chmod 0600 "$tmp_env"
    mv -n "$tmp_env" /etc/aether/server.env
    trap - EXIT
  )
else
  echo "[4/6] Keeping existing /etc/aether/server.env (enforcing root:root 0600)..."
  chown root:root /etc/aether/server.env
  chmod 0600 /etc/aether/server.env
fi

# OP-02: Provision initial user BEFORE starting aether-server so userStore.HasUsers()
# is true on initial boot and `-disable-legacy-psk` takes effect immediately.
reject_symlink /var/lib/aether/users.json
reject_symlink /var/lib/aether/identity.key
if [[ ! -s /var/lib/aether/users.json ]]; then
  echo "[5/6] Creating first user '${FIRST_USER}' as 'aether' before service start..."
  USER_ADD_ARGS=(
    -users-file /var/lib/aether/users.json
    -identity-key /var/lib/aether/identity.key
    -public-ip "${PUBLIC_IP}"
    -tcp-port "${TCP_PORT}"
    -sni "${SNI}"
    -name "${FIRST_USER}"
  )
  if [[ -n "$DONOR_POOL" ]]; then
    USER_ADD_ARGS+=(-donor-pool "${DONOR_POOL}")
  fi
  runuser -u aether -- /usr/local/bin/aether-server user add "${USER_ADD_ARGS[@]}"
else
  if [[ -n "$DONOR_POOL" ]]; then
    echo "[5/6] Keeping existing /var/lib/aether/users.json (add users with: runuser -u aether -- /usr/local/bin/aether-server user add -public-ip ${PUBLIC_IP} -tcp-port ${TCP_PORT} -donor-pool ${DONOR_POOL} -sni ${SNI} -name <user>)"
  else
    echo "[5/6] Keeping existing /var/lib/aether/users.json (add users with: runuser -u aether -- /usr/local/bin/aether-server user add -public-ip ${PUBLIC_IP} -tcp-port ${TCP_PORT} -name <user>)"
  fi
fi

echo "[6/6] Installing hardened systemd unit /etc/systemd/system/aether-server.service..."
(
  umask 022
  tmp_unit="$(mktemp /etc/systemd/system/.aether-server.service.XXXXXX)"
  trap 'rm -f "$tmp_unit"' EXIT
  cat >"$tmp_unit" <<'EOF'
[Unit]
Description=Aether-Helix Stealth Transport Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=aether
Group=aether
# Defaults for pre-R2-CO-05 /etc/aether/server.env files (overridden by EnvironmentFile when set).
Environment=AETHER_DONOR=
Environment=AETHER_DONOR_POOL=
Environment=AETHER_DONOR_AUTO=true
# systemd reads EnvironmentFile as root before dropping to User=aether.
# AETHER_PSK is read from environment by aether-server (never passed on ExecStart argv).
EnvironmentFile=/etc/aether/server.env
ExecStart=/usr/local/bin/aether-server \
  -public-ip=${AETHER_PUBLIC_IP} \
  -tcp-port=${AETHER_TCP_PORT} \
  -reality-donor=${AETHER_DONOR} \
  -donor-pool=${AETHER_DONOR_POOL} \
  -donor-auto=${AETHER_DONOR_AUTO} \
  -sni=${AETHER_SNI} \
  -identity-key=/var/lib/aether/identity.key \
  -users-file=/var/lib/aether/users.json \
  -disable-legacy-psk
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536

# Security hardening (IMPROVEMENT_PLAN §4.6, OP-01, OP-11)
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
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictSUIDSGID=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallArchitectures=native
SystemCallErrorNumber=EPERM
UMask=0077
ReadWritePaths=/var/lib/aether

[Install]
WantedBy=multi-user.target
EOF
  chown root:root "$tmp_unit"
  chmod 0644 "$tmp_unit"
  mv -f "$tmp_unit" /etc/systemd/system/aether-server.service
  trap - EXIT
)

systemctl daemon-reload
systemctl enable aether-server.service
systemctl restart aether-server.service
echo "DONE: aether-server is active under unprivileged user 'aether' (legacy PSK disabled, /etc/aether root-only)."
