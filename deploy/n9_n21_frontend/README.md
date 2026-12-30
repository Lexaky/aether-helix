# N9 + N21: Production Web-Server Front-End (nginx kTLS / Caddy) for Aether-Helix XHTTP

This folder provides hardened reverse-proxy configurations for **Approach N9** (real mainstream web server + real CA domain in front of Helix-XHTTP) and **Approach N21** (Linux Kernel TLS `kTLS` + `sendfile` zero-copy offload).

## Architecture (`-xhttp-origin` vs Reality `:443`)
`aether-server`'s primary `-tcp-port` listener is wrapped in `reality.Listener`, which splices any non-Reality TLS ClientHello (including standard Nginx or Caddy TLS backends) directly to the cover donor. Therefore, reverse proxies **must** connect to `aether-server`'s dedicated loopback origin listener (`-xhttp-origin 127.0.0.1:8080`), which serves **`/api/v2/xhttp/`** (`pkg/aether/xhttp_carrier`) without Reality wrapping.

Putting `nginx` (with OpenSSL kTLS) or `Caddy` on `:443` in front of `-xhttp-origin 127.0.0.1:8080` provides:
- Authentic **OpenSSL / BoringSSL JA4S**, **NewSessionTicket**, and **post-handshake TLS record sizing**,
- Authentic **CA certificate** (`Let's Encrypt`) and **SNI ↔ IP ↔ RTT consistency**,
- **Linux Kernel TLS (`kTLS`)** offload (`>= 30%` CPU reduction per Gbps at high scale, `N21`),
- Strict loopback isolation (or verified TLS 1.3 via `proxy_ssl_verify on` / `tls_trusted_ca_certs` for cross-host hops; never `tls_insecure_skip_verify`), per-IP connection/request rate limits, `server_tokens off`, and uncompressed binary streaming on `/api/v2/xhttp/`.

## 3-Step Activation (whenever a domain is attached)
1. Start `aether-server` with `-xhttp-origin 127.0.0.1:8080` (bound strictly to loopback; keep `-xhttp-path /api/v2/xhttp`).
2. Load kernel TLS module (for nginx): `sudo modprobe tls` (verify via `lsmod | grep tls`).
3. Replace `YOUR_DOMAIN.EXAMPLE` in `nginx_ktls_h2.conf` (or `Caddyfile`), issue a Let's Encrypt certificate, and reload `nginx`/`caddy`.
