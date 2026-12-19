# Aether-Helix v8.1 (`proto-lab`)

Исследовательский и практический крипто-транспортный стек **Aether-Helix v8.1** (плюс стенд эмпирического сравнения анти-DPI протоколов, лаборатория эволюционного обхода DPI **CircumVolve** и автоматический ML-аудитор трафика).

---

## Архитектура Aether-Helix v8.1

| Слой | Реализация | Назначение |
| :--- | :--- | :--- |
| **Внешняя маскировка (Reality v8.1)** | `pkg/aether/reality` | Chrome 133 `uTLS`, Zero-Parse Fallback Splice на живого донора, `ECDH-bound SessionID` (**O(1) masked-UserID**), `SetMultipathTCP(false)`, авто-эскалация `tlsrec_soft (≥24B)` + авто-ротация SNI, `TLSident`-паритет, MTC/PQC-cert readiness |
| **Криптоядро (`HLX9.1` + `SPQR v2` + `Manifest`)** | `pkg/aether/helix_crypto` | **Transcript-Bound Downgrade-Resilient Multi-KEM Combiner** (`arXiv:2609.21273`, 0B оверхеда), **Anonymous AKEM** (`ePrint 2026/1926`), X-Wing (`X25519 EE+ES` + Kemeleon FIPS 203 `ML-KEM-768`), 256-бит **Bellare-Hoang `CTX`** (CMT-4), PQ-рэтчет **`SPQR v2`**, **Signed Server Statement** (`Ed25519`, anti-rollback `Epoch`, `ePrint 2026/2924`) |
| **Анти-ML шейпинг (`Morph v8.1`)** | `pkg/aether/morph` | **Per-Donor Traffic Profiling (`CenShaper`)**, **NetGuise Early-Window Budgeted Morph** (`arXiv:2610.27456`, 0ms в `Balanced`), **Anti-Local-Order** против CPU 1D-CNN (`arXiv:2611.19864`), **Causal Mobile Camouflage** (`adaptive`, ≤12% BWO, `arXiv:2609.25787`), **Schedule-Driven Slot Shaping** (`obfsgen`) |
| **Мультиплексор (`Conflux + UniProxy`)** | `pkg/aether/conflux` | **UniProxy Unified Cross-Flow Scheduler** (`ACM CoNEXT 2026 Best Paper`, изоляция коротких/интерактивных потоков от bulk-очередей), `BBRv3`, `0-HoL`, автотюнинг окна (8/16 MiB), `cmdDATAGRAM`, `CmdManifest (0x0E)` & `CmdUDPMigrate (0x0F)` |
| **Per-User O(1) учётные записи** | `pkg/aether/users` | Lock-free `UserStore` (`users.json`), независимые 256-бит ключи, лимиты `MaxConns`, `fsnotify` / `SIGHUP` hot-reload, мгновенный `KickUser`, CLI `aether-server user <add\|revoke\|enable\|delete\|list\|uri>` |
| **Failover, Signed Manifest & ZTB v2** | `pkg/aether/core/failover.go`, `pkg/aether/ztb` | Event-driven Lazy Observatory (`CUSUM + BOCPD`), каскад `Stage 1 (Direct) → Stage 2 (CDN) → Stage 3 (RU-Bridge)`, **автообновление пула и SNI через Signed Server Statement**, **Helix-ZTB v2** Zero-Trust мост |
| **Нативный UDP: SW-RLNC + Olympus + Stork** | `pkg/aether/udpsidecar` | Stateless LWO/CPS UDP-Sidecar + **Hybrid Crossover Block/SW-RLNC с Early Eviction** (`arXiv:2610.28097`, `2610.35649`) + **Olympus Modular RL-CC** (`6→16→3` MLP 652B + Safety Shield, `arXiv:2612.14711`) + **Stork 1-RTT Direct-UDP Migration** со Stage 2/3 (`arXiv:2610.06179`) |
| **CDN-транспорт (`Helix-XHTTP + H2WF`)** | `pkg/aether/xhttp_carrier` | Split-HTTP (`packet-up` + `stream-down` + `xmux` + Split-Path + `DialIP`) + **HTTP/2 Native WF-Shaping** (`arXiv:2609.05119`, FRONT early chunking + `X-Edge-Pad`), сквозной E2E `HLX9` и O(1) per-user auth |
| **DPI-лаборатория и ML-аудит** | `tools/dpi_adversary`, `tools/rlcc_train` | **CircumVolve** LLM-эволютор обходов (`ACM CCS 2026`, поддержка DeepSeek API через `DEEPSEEK_API_KEY`), **`NetLexicon`** токенизатор (`arXiv:2609.37672`), **Session-Disjoint Local-Order 1D-CNN** (`arXiv:2611.19864`, `2611.06290`), оффлайн-тренер **Olympus RL-CC** |
| **Клиенты и маршрутизация** | `cmd/aether-pc`, `cmd/aether-android-core`, `android/` | Windows TUI (`WinTun` + Split Tunneling), Android APK v8.1.0 (`sing-tun` user-space `gVisor`, Quick Tile, Split Tunneling, профиль `adaptive`) |

---

## Формальная верификация (`docs/formal/`)

Все **6 моделей Verifpal 1.6.9** проходят верификацию (**`30/30` запросов PASS**, включая квантового CRQC-противника `phase[1]` и компрометацию ключей):
- `docs/formal/helix_v76_reality.vp` — `c0a0a0` (3/3 PASS)
- `docs/formal/helix_v76_handshake.vp` — `c0c0c0a0a0a0a0` (7/7 PASS)
- `docs/formal/helix_v76_spqr.vp` — `c0c0c0c0a0a0` (6/6 PASS)
- `docs/formal/helix_v80_multiuser.vp` — `c0c0c0a0a0` (5/5 PASS: cross-user isolation + ZTB/CDN E2E `HLX9`)
- `docs/formal/helix_v81_akem_privacy.vp` — `c0a0a0` (3/3 PASS: Anonymous AKEM `ePrint 2026/1926` sender anonymity + injective auth)
- `docs/formal/helix_v81_akem_manifest.vp` — `c0c0c0a0a0a0` (6/6 PASS: Transcript-Bound Combiner `2609.21273` + E2E Signed Manifest `2026/2924` + Stork UDP migration `2610.06179` under Phase 1 CRQC + HNDL)

Также в `docs/formal/` доступны модели для **ProVerif** (`helix_v76.pv`) и **Tamarin Prover** (`helix_v76.spthy`).

---

## Быстрая сборка, тесты и лаборатория

```powershell
# Полный прогон тестов с race detector
go test -race -p=1 ./pkg/aether/... ./cmd/...

# Сборка компактных slim-бинарников (без quic-go/pion/wazero)
$env:CGO_ENABLED='0'; $env:GOOS='linux'; $env:GOARCH='amd64'
go build -tags aether_slim -trimpath -ldflags="-s -w" -o dist/aether-server-linux ./cmd/aether-server

$env:GOOS='windows'; $env:GOARCH='amd64'
go build -tags aether_slim -trimpath -ldflags="-s -w" -o dist/aether-pc.exe ./cmd/aether-pc

# Сборка Android APK (arm64-v8a + armeabi-v7a, gVisor TUN)
powershell -ExecutionPolicy Bypass -File android/build_apk.ps1

# Запуск эволюционной лаборатории обхода DPI CircumVolve (через DeepSeek API)
$env:DEEPSEEK_API_KEY="<your-key>"
python tools/dpi_adversary/circumvolve.py --generations 4 --model deepseek-chat

# Переобучение весов Olympus RL-CC (экспорт в pkg/aether/udpsidecar/rlcc_weights.go)
python tools/rlcc_train/train_olympus.py --iters 160
```

### Управление пользователями на сервере

```bash
# Добавить пользователя и получить персональную aether:// ссылку
aether-server user add -users-file /etc/aether/users.json -name alice -public-ip <SERVER_IP> -identity-key /var/lib/aether/server_identity.key

# Отозвать пользователя (живой сервер мгновенно кикает активные сессии через fsnotify / SIGHUP)
aether-server user revoke -users-file /etc/aether/users.json -name alice

# Список пользователей
aether-server user list -users-file /etc/aether/users.json
```
