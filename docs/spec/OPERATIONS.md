# Aether-Helix Operations & Deployment Guide

## 1. Building Binaries

```bash
# Linux amd64 server (static binary)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags="-s -w" -o dist/aether-server-linux ./cmd/aether-server

# Windows amd64 TUI client
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags="-s -w" -o dist/aether-pc.exe ./cmd/aether-pc
```

Android APK (auto-detects `JAVA_HOME` / `ANDROID_HOME` / `ANDROID_SDK_ROOT`):
```powershell
powershell -ExecutionPolicy Bypass -File android/build_apk.ps1
```

---

## 2. Running the Server (`systemd`)

Required ports:
- `443/tcp` — Reality TLS 1.3 + Helix `HLX9`/`HLC9` + optional `XHTTP`
- `443/udp` (optional) — Stateless `UDP-Sidecar` (set `-udp-sidecar-port -1` to disable)

Recommended file layout (strict `0600` permissions, owned by root/service user):
- `/usr/local/bin/aether-server`
- `/var/lib/aether/server_identity.key` (persistent 32B server static seed; created automatically if missing)
- `/etc/aether/users.json` (per-user 256-bit keys)

Example hardened `/etc/systemd/system/aether-helix.service`:
```ini
[Unit]
Description=Aether-Helix Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=aether
Group=aether
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/aether /etc/aether
ExecStart=/usr/local/bin/aether-server \
  -tcp-port 443 \
  -udp-sidecar-port 443 \
  -public-ip <SERVER_PUBLIC_IP> \
  -identity-key /var/lib/aether/server_identity.key \
  -users-file /etc/aether/users.json \
  -disable-legacy-psk \
  -sni github.com \
  -reality-donor github.com:443 \
  -stealth-profile balanced
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

> **Startup log hygiene (`v8.2.8`):** `aether-server` does **not** print legacy PSKs or `aether://` URIs to stdout/journal by default. Pass `-print-uri` only interactively if legacy single-PSK mode is intentionally used (`-print-uri` is ignored whenever `-disable-legacy-psk` is active). Field telemetry (`-telemetry-dir`) and disk diagnostic logging (`-diag-log`) are likewise **disabled by default** (opt-in only).

---

## 3. Per-User Account Management & Key Rotation

```bash
# Add a user and print their personal R7 k=8 aether:// URI
# Pass -donor-pool with a private comma-separated SNI list for real R7 pool secrecy
aether-server user add \
  -users-file /etc/aether/users.json \
  -name alice \
  -public-ip <SERVER_PUBLIC_IP> \
  -identity-key /var/lib/aether/server_identity.key
  # Optional private pool: -donor-pool host1.example:443,host2.example:443,...

# Re-print an existing user's URI
aether-server user uri \
  -users-file /etc/aether/users.json \
  -name alice \
  -public-ip <SERVER_PUBLIC_IP> \
  -identity-key /var/lib/aether/server_identity.key

# List accounts
aether-server user list -users-file /etc/aether/users.json

# Revoke access (hot-reloaded via fsnotify / SIGHUP; kicks active sessions immediately)
aether-server user revoke -users-file /etc/aether/users.json -name alice

# Re-enable or permanently delete
aether-server user enable -users-file /etc/aether/users.json -name alice
aether-server user delete -users-file /etc/aether/users.json -name alice
```

**Rotating the server identity key:** Stop `aether-helix.service`, move `/var/lib/aether/server_identity.key` aside, start the service (a fresh key is generated), and reissue `aether://` URIs via `aether-server user uri` (because `spub` changes).

---

## 3.1 Compatibility Matrix & Server Rollback Procedure

| Client Version | Server Version | Compatibility |
| :--- | :--- | :--- |
| `v8.2.0 – v8.2.8` | `v8.2.0 – v8.2.8` | Full compatibility (`HLX9`/`HLXA`/`HLC9`/`HLR6`, R4 PQ Bearer, R5 hash-chain manifest, R7 subsets) |
| `v8.1.x` | `v8.2.x` | Compatible (`HLX9`/`HLC9`/`HLR6` + legacy Reality `SessionID`; R4/R5 extensions negotiated via manifest) |
| `<= v7.x` (`HLX5..8`) | `v8.2.x` | **Rejected fail-closed** (`ErrLegacyHandshakeDisabled`) |

**Tested Server Rollback Procedure:**
1. Before upgrading, copy the running binary and unit file:
   ```bash
   cp -a /usr/local/bin/aether-server /usr/local/bin/aether-server.bak-prev
   cp -a /etc/systemd/system/aether-server.service /etc/systemd/system/aether-server.service.bak-prev
   ```
2. Install the new binary atomically to a fresh inode (`install -m 0755 /tmp/aether-server.new /usr/local/bin/aether-server.next && mv -f /usr/local/bin/aether-server.next /usr/local/bin/aether-server`) and restart `systemctl restart aether-server`.
3. Verify health within 10s (`systemctl is-active aether-server`, `journalctl -u aether-server -n 20 --no-pager`, live client connect check).
4. If degraded, roll back immediately:
   ```bash
   mv -f /usr/local/bin/aether-server.bak-prev /usr/local/bin/aether-server
   cp -a /etc/systemd/system/aether-server.service.bak-prev /etc/systemd/system/aether-server.service
   systemctl daemon-reload && systemctl restart aether-server
   ```

---

## 4. Deploying `Helix-XHTTP` Behind Caddy / Nginx / Cloudflare CDN

Run `aether-server` with an internal HTTP/2 origin listener:
```bash
aether-server ... -xhttp-origin 127.0.0.1:8080 -xhttp-path /api/v2/xhttp
```

Example **Caddy** reverse proxy (`Caddyfile`):
```caddyfile
cdn.example.com {
    reverse_proxy /api/v2/xhttp* 127.0.0.1:8080 {
        flush_interval -1
    }
    respond "OK" 200
}
```

Example **Nginx** location block:
```nginx
location /api/v2/xhttp {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_read_timeout 300s;
}
```

---

## 5. Troubleshooting

- **Donor SNI blocked by ISP:** Pass `-reality-donor <working-host>:443 -sni <working-host>` or enable `-donor-auto`. The server also pushes alternate verified SNIs to connected clients via signed `CmdManifest` (`0x0E`).
- **Stalls or sudden disconnects:** Check `journalctl -u aether-helix -n 100`. Verify UDP `:443` isn't blocked if using `UDP-Sidecar`, and confirm clock skew between client and server is `< 60s` (`HLX9`/`HLC9`/`HLR6` reject skew > 60s).
- **Diagnostic bundles:** All recorded error strings and sensitive detail keys (`psk`, `secret`, `token`, `aether://` URIs, 64-hex strings) are automatically redacted by `pkg/aether/diag.RedactSecrets` before logging or export.
