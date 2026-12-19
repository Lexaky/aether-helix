# N9 + N21: Production Web-Server Front-End (nginx kTLS / Caddy) for Aether-Helix v6.0

This folder provides drop-in front-end reverse-proxy configurations for **Approach N9** (real mainstream web server + real CA domain in front of Helix) and **Approach N21** (Linux Kernel TLS `kTLS` + `sendfile` zero-copy offload).

## Why this unifies N7 + N8 + N9 + N21
`aether-server` v6.0 serves the authenticated full-duplex HTTP/2 bidirectional endpoint **`/wt/v6`** (`pkg/aether/h2connect`) and zero-TOFU Classic McEliece public key endpoint **`/api/v1/pdk`**. Putting `nginx` (with OpenSSL kTLS) or `Caddy` on `:443` gives:
- Authentic **OpenSSL / BoringSSL JA4S**, **NewSessionTicket**, and **post-handshake TLS record sizing** (`H3`),
- Authentic **CA certificate** (`Let's Encrypt`) and **SNI ↔ IP ↔ RTT consistency** (`N10`),
- **Android 14–16 N7 Cronet (`android.net.http.HttpEngine`)** native `BidirectionalStream` compatibility with **0 KB APK overhead**,
- **Linux Kernel TLS (`kTLS`)** offload (`>= 30%` CPU reduction per Gbps at high scale, `N21`).

## 3-Step Activation (whenever a domain is attached)
1. Start `aether-server` bound to loopback `-tcp-port 18443`.
2. Load kernel TLS module: `sudo modprobe tls` (verify via `lsmod | grep tls`).
3. Replace `YOUR_DOMAIN.EXAMPLE` in `nginx_ktls_h2.conf` (or `Caddyfile`), issue Let's Encrypt cert, and reload `nginx`/`caddy`.
