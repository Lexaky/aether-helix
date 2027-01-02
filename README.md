# Aether-Helix v8.4 (`proto-lab`)

Исследовательский и личный крипто-транспортный стек обхода сигнатурного DPI и активного пробинга (**Reality TLS 1.3 (1-segment default + `DynamicRecordSizingDisabled` + `WrapNoCloseNotify` + `DialPolicy` с локальной персистентной солёной памятью сетей + опциональный `DialBandit` + R7 Block-A-Mole `k=8` SNI-подмножества) + постквантовое криптоядро `HLX9`/`HLXB`/`HLC9`/`HLR7` + мультиплексор `Conflux` (фазозависимый `B2` ACK, защищённый `BBRv3`, склейка `cmdDATA`) + CDN `Helix-XHTTP` и `h2connect` с Chrome 133 H2 паритетом и `prefacePing()` + `UDP-Sidecar` (R6 `BBRv3+SW-RLNC`)**) с клиентами для Windows TUI (`StrictMode` fail-closed kill switch, готовность к внешнему `wintun.dll`) и Android VPN (`v8.3.0+`, QR/deep-link `aether://`, Always-On shortcut). Полевая телеметрия, лог решений диалинга (`-dial-log`), контекстный бандит (`-dial-bandit`), дисковые диаг-логи и печать legacy-URI при старте сервера отключены по умолчанию.

> **Статус и ограничения (прочитайте до использования):**
> - Проект **не проходил независимый внешний криптографический аудит** и не предназначен для пользователей из групп высокого риска.
> - **Anti-ML невидимость НЕ доказана (и методически перепроверена в v8.3.0):** на сопоставленном лабораторном стенде (`data_v811`) классификаторы отличают Helix от прямого HTTP/2 с **ROC-AUC = 1.0000**, причём главный канал утечки — **последовательность направлений и число мелких клиентских записей** (даже без размеров и с пропуском первых 20 записей). Полевой результат Этапа 3 (`AUC = 1.0`) при проверке негативным контролем B/B (`tools/dpi_adversary/controls.py`) оказался **смешанным с происхождением трафика (`confounded`: сэмплер vs `benign_direct` также дают `AUC = 1.0000` при честном A/A `~0.50`)**, поэтому полевого вердикта по ML до парного браузерного захвата нет, а лабораторный вывод «ML-неотличимость не достигнута» остаётся в силе (см. [docs/spec/THREAT_MODEL.md](docs/spec/THREAT_MODEL.md)). Профиль `daita-max` (`+188.6%` BWO без пользы против ML) переведён в экспериментальный/нерекомендуемый. Эмпирически подтверждены **Tier-1 маскировка Reality TLS 1.3** и **адаптивный выбор пути (`DialPolicy` + `DialBandit`)**.
> - Лицензия: [MIT](LICENSE).

---

## Документация и спецификация

- **[SUMMARY.md](SUMMARY.md)** — единая честная сводка проекта: что реально работает, результаты всех исследований/экспериментов, чего ещё не хватает и на каком этапе проект.
- **[docs/spec/WIRE_FORMAT.md](docs/spec/WIRE_FORMAT.md)** — байтовый формат `HLX9` / `HLXB` / `HLC9` / `HLR7`, фрейминг `H14`, Bellare-Hoang `CTX` (`CMT-4`), `SPQR v2`, R4 PQ-FS `maskedUID`, Chrome 133 H2 паритет, Conflux `opAttachV2` / `CmdManifest` и план `v9.0` композитных манифестов `Ed25519 + ML-DSA`.
- **[docs/spec/THREAT_MODEL.md](docs/spec/THREAT_MODEL.md)** — модель угроз, границы доверия и явный список ограничений (включая границу между R4 PQ-FS `maskedUID` и классическим 32B Reality `SessionID`).
- **[docs/spec/test_vectors.json](docs/spec/test_vectors.json)** — детерминированные hex-тест-векторы (13 групп, включая R4 PQ-AKEM, R5 hash-chain/witness манифест и негативные ACVP ML-KEM-768 векторы `ePrint 2026/3388`, автоматически проверяются `TestSpecGoldenVectors` в CI).
- **[docs/spec/OPERATIONS.md](docs/spec/OPERATIONS.md)** — развёртывание `systemd`, `users.json`, ротация ключей, Caddy/Nginx/Cloudflare CDN для `XHTTP`.
- **[docs/BENCHMARKS.md](docs/BENCHMARKS.md)** — воспроизводимые замеры рукопожатий, пропускной способности и BWO (`tools/bench/run_benchmarks.ps1`).
- **[docs/formal/README.md](docs/formal/README.md)** — символьные модели Verifpal 1.6.9, ProVerif и Tamarin.
- **[docs/plans/ROADMAP_NEXT.md](docs/plans/ROADMAP_NEXT.md)**, **[docs/plans/IMPROVEMENT_PLAN.md](docs/plans/IMPROVEMENT_PLAN.md)**, **[docs/plans/IMPROVEMENT_PLAN_V2.md](docs/plans/IMPROVEMENT_PLAN_V2.md)** — планы развития, ревью и результаты пост-аудитов.
- **[docs/research/landscape-2026-12.md](docs/research/landscape-2026-12.md)** и **[docs/research/experiments/](docs/research/experiments/)** — обзор литературы и воспроизводимые отчёты экспериментов (`B1/B4`, `B2`, `C4`).

---

## Архитектура ядра

| Слой | Пакет | Что реально реализовано |
| :--- | :--- | :--- |
| **Внешняя маскировка (`Reality`)** | `pkg/aether/reality` | Chrome 133 `uTLS` (`ALPS 17613`, `DynamicRecordSizingDisabled`, подавление `alertCloseNotify` через `WrapNoCloseNotify`, 1-сегментный ClientHello по умолчанию против дропа фрагментов ТСПУ, опциональный `OuterPQ` `X25519MLKEM768` + авто-откат), ECDH-bound `SessionID` (вкл. O(1) masked-`UserID`), Zero-Parse Fallback Splice на живого донора, `SetMultipathTCP(false)`, R7 Block-A-Mole per-user/per-epoch `k>=8` подмножества пула 28 SNI (`sni_subset.go`), экспорт RFC 5705 `EKM` |
| **Криптоядро (`HLX9` / `HLXB` / `HLC9` / `HLR7`)** | `pkg/aether/helix_crypto` | Только канонические рукопожатия (`HLX5..HLX8`/`HLC8` отключены fail-closed): X-Wing (`X25519 EE+ES` + Kemeleon FIPS 203 `ML-KEM-768`), R4-wire `HLXB` (с `HLXA` grace), `HLC9` (строго при `outerPQ && len(cb) >= 32`), 0-RTT `HLR7` (с `HLR6` grace), безусловный 256-бит Bellare-Hoang `CTX` (`CMT-4`), `SPQR v2`, Ed25519 Signed Server Manifest (переход на `Ed25519+ML-DSA` в 2027 Q1–Q2), жёсткая заморозка `HQC v5.1` (`HQCPreFIPS207Frozen`) до финала FIPS 207 |
| **Мультиплексор (`Conflux`)** | `pkg/aether/conflux` | Многопутевой мультиплексор потоков (`4 MiB` desktop / `2 MiB` LowMemoryMode), скоринг очередей интерактивных/bulk-потоков, защищённый `BBRv3` (исключение app-limited/stall на старте + измерение медленных LTE), фазозависимый `B2` ACK, склейка буферизованных `cmdDATA`, `opAttachV2` + `opAttachExpired (0xA5)`, `CmdManifest (0x0E)`, `CmdUDPMigrate (0x0F)`, `cmdDATAGRAM` |
| **Эвристический шейпинг (`Morph`)** | `pkg/aether/morph` | Компактные константные эвристики раннего окна и бюджетного паддинга (`balanced` `~11.3%` BWO; неподтверждённые веса SAC удалены по результатам B4-абляции `docs/research/experiments/B1-B4-2026-12-25.md`; `daita-max` помечен как экспериментальный/устаревший). **Не является доказанной защитой от ML-DPI** |
| **Per-User O(1) аккаунты** | `pkg/aether/users` | Lock-free `UserStore` (`users.json`, mode `0600`), независимые 256-бит ключи, `MaxConns`, `fsnotify`/`SIGHUP` hot-reload, мгновенный `KickUser`, CLI `aether-server user <add\|revoke\|enable\|delete\|list\|uri>` |
| **Failover & ZTB v2** | `pkg/aether/core`, `pkg/aether/ztb` | Каскад `Direct → CDN XHTTP → RU-Bridge`, обновление пула/SNI и `AnonPQEK` через подписанный манифест (`"akem-pq-wire"`), Zero-Trust мост |
| **CDN-транспорт (`Helix-XHTTP`)** | `pkg/aether/xhttp_carrier` | Split-HTTP (`packet-up` POST + `stream-down` GET + `xmux` + `DialIP`) поверх собственного Chrome 133 `chromeH2RoundTripper` (`SETTINGS 1:65536;2:0;4:6291456;6:262144`, `WINDOW_UPDATE 15663105`, `5 s` буферизация, `prefacePing()`, `DynamicRecordSizingDisabled`, `WrapNoCloseNotify`) + R4-wire `Authorization: Bearer r4.<b64>` (CDN не видит `UserID`) + `H2WF`, сквозной E2E `HLX9`/`HLXB` |
| **UDP-Sidecar (R6)** | `pkg/aether/udpsidecar` | Stateless UDP-транспорт, гибридный FEC (`Block K=6` ↔ `SW-RLNC W=12`, `p* = 0.030`), детерминированный `BBRv3+SW-RLNC` контроллер (веса MLP удалены по Direction D, Jain fairness vs TCP CUBIC = `0.989`), 1-RTT Stork-миграция |
| **Полевая телеметрия (R0, opt-in)** | `pkg/aether/telemetry`, `tools/dpi_adversary/analyze_field_r0.py` | **Отключена по умолчанию в v8.2.7** (включается только явным `-telemetry-dir`). Zero-payload TLS wire-tap с суточной ротацией и лимитом диска, солёный `peer_hash` на VPS, анонимизированный `benign_direct` (`KeepSNI=false`) |
| **Клиенты** | `cmd/aether-pc`, `cmd/aether-android-core`, `android/` | Windows TUI (`WinTun` + Split Tunneling), Android APK (`sing-tun` gVisor, Quick Tile, Split Tunneling) |

---

## Честные результаты DPI / ML-аудита (v8.1.1)

Собран воспроизводимый стенд ([v811_matched.go](tools/dpi_adversary/capture/v811_matched.go), [eval_v811_matched.py](tools/dpi_adversary/eval_v811_matched.py)): по **100 строго сопоставленных потоков** (`25 × web_html`, `25 × json_api`, `25 × bulk_download`, `25 × interactive` с одинаковыми RNG-сидами и идентичным Chrome-133 + HTTP/2 клиентом) + **48 живых потоков публичного HTTPS** ([v811_honest_dpi_report.json](tools/dpi_adversary/data_v811/v811_honest_dpi_report.json)).

### Tier 1 — Паритет TLS 1.3 рукопожатия Reality и active probing: **PASS (оба режима)**

Проверено против живого донора `github.com:443` ([reality_parity_v811.json](tools/dpi_adversary/data_v811/reality_parity_v811.json)):
- **Режим по умолчанию (`OuterPQ = false`, 1 TCP-сегмент против дропов ТСПУ):**
  - `Chrome 133 uTLS`, `ALPS 17613`, длина `ClientHello = 525 B` (`<= 1440 B` MSS, 1 сегмент), `JA4 = t13d1516h2_8daaf6152771_d8a2da3f94cd`: **PASS** *(честный компромисс: отсутствие `X25519MLKEM768` в `key_share` отличимо от стокового Chrome 133 инспекцией списка групп, но внутренний `HLX9`/`HLXA` + `SPQR v2` всегда сохраняют полную постквантовую защиту `ML-KEM-768`)*
  - `JA4S` auth vs fallback: **`t130200_1301_a56c5b993250 == t130200_1301_a56c5b993250`**, разница `ServerHello`: **`0 B`** (`122 B == 122 B`), zero-parse fallback splice: **PASS**, локальных TLS-алертов: **`0`**
- **Опциональный режим `OuterPQ = true` (`outer_pq=1`, `X25519MLKEM768 0x11ec`):**
  - `Chrome 133 uTLS`, `ALPS 17613`, `X25519MLKEM768 (0x11ec)`, длина `ClientHello = 1715 B` (2 сегмента): **PASS**
  - `JA4S` auth vs fallback: **`t130200_1301_a56c5b993250 == t130200_1301_a56c5b993250`**, разница `ServerHello`: **`0 B`**, zero-parse fallback splice: **PASS**, локальных TLS-алертов: **`0`**, статическая проверка Windows `JA4T`: **PASS**

### Tier 2 — Пост-рукопожатная ML-неотличимость: **FAIL (не заявляется)**

| Профиль | BWO vs H2 | Held-out RF AUC (A) | Held-out 1D-CNN AUC (A) | LOWO RF AUC (4 нагрузки) | WeFDE `s2c[0]` MI | Итог |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `helix_v811_balanced` | `+11.4%` | `1.0000` (TPR@1%=100%) | `1.0000` | `1.0 / 1.0 / 1.0 / 1.0` | `1.0036 bit` | **FAIL** |
| `helix_v811_adaptive` | `+12.5%` | `1.0000` (TPR@1%=100%) | `1.0000` | `1.0 / 1.0 / 1.0 / 1.0` | `1.0036 bit` | **FAIL** |
| `helix_v811_daita_max` | `+188.6%` | `1.0000` (TPR@1%=100%) | `1.0000` | `1.0 / 1.0 / 1.0 / 1.0` | `1.0036 bit` | **FAIL** |

Скрипт гейта [tools/ci_stealth_gate.py](tools/ci_stealth_gate.py) проверяет Tier 1 строго (`exit 0` при соблюдении паритета) и честно падает с `exit 1`, если передать `--require-anti-ml`.

---

## CI и формальная верификация

- **[.github/workflows/go-ci.yml](.github/workflows/go-ci.yml)**: 5 независимых джоб (`build-and-race`, `fuzz-smoke`, `r8-parity`, `vulncheck`, `android-java-and-ml-controls`) + еженедельная проверка `govulncheck`; сборка всех 4 продакшн-бинарей (Linux server, Windows PC, Android arm64 & armv7 core), `go test -race` (включая 11-сценарный `censoremu` и C4-бенчмарк), 26 fuzz smoke-тестов, 5-стековая матрица R8, статическая проверка `JA4T`, JVM unit-тесты Android `VpnLifecycleControllerTest` и Python-тесты негативных контролей `tools/dpi_adversary/test_controls.py`.
- **[.github/workflows/release.yml](.github/workflows/release.yml)**: автоматическая сборка тегов `v*` с инъекцией единой версии (`VERSION` -> `-ldflags -X`), генерацией `SHA256SUMS.txt` и публикацией GitHub Release; история изменений — в [CHANGELOG.md](CHANGELOG.md).
- **[.github/workflows/tlsident-nightly.yml](.github/workflows/tlsident-nightly.yml)**: ночная live-проверка паритета `DefaultDonors` и Tier-1 `Reality` против живых доноров.
- **[.github/workflows/formal-verify.yml](.github/workflows/formal-verify.yml)**: запускает все **6 моделей Verifpal 1.6.9** (`30/30` символьных запросов, включая `helix_v81_akem_privacy.vp` с `phase[1]` CRQC + `leaks sk_s`), **ProVerif 2.05** (`helix_v76.pv`, собранный из pinned INRIA tarball с SHA-256 проверкой) и **Tamarin Prover 1.10.0** (`helix_v76.spthy`, `12` целевых лемм, включая многоэпоховые `L8–L10` и `Sanity_Executable_SPQR_Retry_And_Epoch3` в digest-pinned контейнере). Ограничения символьных моделей явно описаны в [docs/formal/README.md](docs/formal/README.md) и [docs/spec/THREAT_MODEL.md](docs/spec/THREAT_MODEL.md).

---

## Сборка и проверка

```powershell
# Полный прогон тестов с race detector (включая golden тест-векторы спецификации)
go test -race -p=1 ./pkg/... ./cmd/...

# Сборка продакшн-бинарников
$env:CGO_ENABLED='0'; $env:GOOS='linux'; $env:GOARCH='amd64'
go build -trimpath -ldflags="-s -w" -o dist/aether-server-linux ./cmd/aether-server

$env:GOOS='windows'; $env:GOARCH='amd64'
go build -trimpath -ldflags="-s -w" -o dist/aether-pc.exe ./cmd/aether-pc

# Android APK (автопоиск JAVA_HOME / ANDROID_HOME)
powershell -ExecutionPolicy Bypass -File android/build_apk.ps1

# Воспроизводимые бенчмарки
powershell -ExecutionPolicy Bypass -File tools/bench/run_benchmarks.ps1

# Tier-1 Reality паритет и честный ML-отчёт
python tools/ci_stealth_gate.py
```

Подробная инструкция по развёртыванию сервера, управлению пользователями и настройке CDN XHTTP — в [docs/spec/OPERATIONS.md](docs/spec/OPERATIONS.md).
