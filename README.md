# Aether-Helix v8.0 (`proto-lab`)

Исследовательский и практический крипто-транспортный стек **Aether-Helix v8.0** (плюс стенд эмпирического сравнения анти-DPI протоколов и автоматический аудитор трафика).

---

## Архитектура Aether-Helix v8.0

| Слой | Реализация | Назначение |
| :--- | :--- | :--- |
| **Внешняя маскировка (Reality v8.0)** | `pkg/aether/reality` | Chrome 133 `uTLS`, Zero-Parse Fallback Splice на живого донора, `ECDH-bound SessionID` (**O(1) masked-UserID**), `SetMultipathTCP(false)`, авто-эскалация `tlsrec_soft (≥24B)` + авто-ротация SNI при тихом таймауте, `TLSident`-паритет, MTC/PQC-cert readiness |
| **Криптоядро (`HLX9` + `SPQR v2`)** | `pkg/aether/helix_crypto` | Канонический `PQLint`-комбайнер **X-Wing (`X25519 EE+ES` + Kemeleon FIPS 203 `ML-KEM-768`)**, RFC 5705 `EKM`, 256-бит **Bellare-Hoang `CTX`** (CMT-4), непрерывный PQ-рэтчет **`SPQR v2`** (20s PCS + `epochMAC`), KEM-agility (`ML-KEM-1024`, слот `FIPS 207 HQC-128`) |
| **Анти-ML шейпинг (`Morph`)** | `pkg/aether/morph` | **Per-Donor Traffic Profiling (`CenShaper`)** по живому HTTP/2 донору + **Schedule-Driven Slot Shaping (`obfsgen`)** для `DAITA-Max` и раннего окна `Balanced` |
| **Мультиплексор (`Conflux`)** | `pkg/aether/conflux` | Многопутевой TCP-мультиплексор с `BBRv3`, `0-HoL` между потоками, автотюнингом окна (8/16 MiB), `cmdDATAGRAM (0x0B)` с AQM и бесшовным роумингом Wi-Fi ↔ LTE |
| **Per-User O(1) учётные записи** | `pkg/aether/users` | Lock-free `UserStore` (`users.json`), независимые 256-бит ключи, лимиты `MaxConns`, `fsnotify` / `SIGHUP` hot-reload, мгновенный `KickUser`, CLI `aether-server user <add\|revoke\|enable\|delete\|list\|uri>` |
| **Мульти-серверный Failover & ZTB v2** | `pkg/aether/core/failover.go`, `pkg/aether/ztb` | Event-driven Lazy Observatory (`CUSUM + BOCPD`, без периодических маяков), каскад `Stage 1 (Direct) → Stage 2 (CDN) → Stage 3 (RU-Bridge)`, **Helix-ZTB v2** (Zero-Trust Domestic Bridge + MUFFLER) с сохранением сессии Conflux при одном Exit-VPS |
| **Нативный UDP Fast-Path & Brutal Bulk** | `pkg/aether/udpsidecar` | Stateless LWO/CPS UDP-Sidecar (QUIC Short Header `0x40..0x7F`, 128-бит anti-replay, 0 внешних библиотек) + адаптивный GF(2⁸) 0-RTT FEC для игр/VoIP + **Brutal-paced reliable `BulkStream`** (SACK + FEC) с авто-откатом на TCP |
| **CDN-транспорт (`Helix-XHTTP`)** | `pkg/aether/xhttp_carrier` | Split-HTTP (`packet-up` короткими POST + `stream-down` GET + `xmux` + `X-Padding` + Split-Path + чистый CDN `DialIP`) со сквозным E2E `HLX9` и O(1) per-user auth за Cloudflare / Caddy / Nginx |
| **Клиенты и маршрутизация** | `cmd/aether-pc`, `cmd/aether-android-core`, `android/` | Windows TUI (`WinTun` + встроенный Split Tunneling), Android APK (`sing-tun` user-space `gVisor`, Quick Tile, Split Tunneling) |

---

## Формальная верификация (`docs/formal/`)

Все 4 модели **Verifpal 1.6.9** проходят верификацию (`21/21` запросов PASS, включая квантового CRQC-противника `phase[1]` и утечку ключей):
- `docs/formal/helix_v76_reality.vp` — `c0a0a0` (3/3 PASS)
- `docs/formal/helix_v76_handshake.vp` — `c0c0c0a0a0a0a0` (7/7 PASS)
- `docs/formal/helix_v76_spqr.vp` — `c0c0c0c0a0a0` (6/6 PASS)
- `docs/formal/helix_v80_multiuser.vp` — `c0c0c0a0a0` (5/5 PASS: cross-user isolation + Zero-Trust Bridge / CDN E2E `HLX9`)

Также в `docs/formal/` доступны модели для **ProVerif** (`helix_v76.pv`) и **Tamarin Prover** (`helix_v76.spthy`).

---

## Быстрая сборка и тесты

```powershell
# Тесты с race detector
go test -race -p=1 ./pkg/aether/... ./cmd/...

# Сборка компактных slim-бинарников (без quic-go/pion/wazero)
$env:CGO_ENABLED='0'; $env:GOOS='linux'; $env:GOARCH='amd64'
go build -tags aether_slim -trimpath -ldflags="-s -w" -o dist/aether-server-linux ./cmd/aether-server

$env:GOOS='windows'; $env:GOARCH='amd64'
go build -tags aether_slim -trimpath -ldflags="-s -w" -o dist/aether-pc.exe ./cmd/aether-pc

# Сборка Android APK (arm64-v8a + armeabi-v7a, gVisor TUN)
powershell -ExecutionPolicy Bypass -File android/build_apk.ps1
```

### Управление пользователями на сервере (v8.0)

```bash
# Добавить пользователя и получить персональную aether:// ссылку
aether-server user add -users-file /etc/aether/users.json -name alice -public-ip <SERVER_IP> -identity-key /var/lib/aether/server_identity.key

# Отозвать пользователя (живой сервер мгновенно кикает активные сессии через fsnotify / SIGHUP)
aether-server user revoke -users-file /etc/aether/users.json -name alice

# Список пользователей
aether-server user list -users-file /etc/aether/users.json
```
