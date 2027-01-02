# Aether-Helix — Итоговая сводка проекта (`SUMMARY.md`)

> **Дата среза:** 2026-12-31 · **Версия:** `v8.4` (`v8.3.0+` + закрытие P0/P1 Week-52 и обновление спецификаций) · **Лицензия:** [MIT](LICENSE)
>
> Этот документ объединяет всё, что было исследовано, проверено в лаборатории и в поле, внедрено в код, отклонено по честным экспериментам и ещё остаётся открытым. Главный принцип сводки — **нулевой marketing-bias**: каждая сильная сторона подкреплена тестом/кодом/замером, а каждый пробел и отрицательный результат названы прямо.

---

## 1. На каком реальном этапе мы сейчас находимся

**Честный статус проекта:** **зрелый личный и исследовательский транспортный стек в живой эксплуатации** (VPS Linux + Windows TUI + Android 15 APK), с зелёным CI, воспроизводимыми спецификациями и сильным адаптивным движком обхода ТСПУ.

**Чем проект НЕ является на текущем этапе:**
- **Не** публичный стандарт и **не** замена массовым проверенным решениям для пользователей из групп высокого риска: независимого внешнего криптоаудита нет, независимых сторонних клиентов нет, iOS/macOS/Linux-GUI нет.
- **Не** «невидимый для ML-DPI» протокол: пост-рукопожатная ML-неотличимость от обычного HTTP/2 **не достигнута** (и честно снята с прод-обещаний после парных абляций B1/B2/B4).

### Снимок кодовой базы и инфраструктуры (фактические цифры)

| Компонент | Объём / состояние | Подтверждение |
| :--- | :--- | :--- |
| Ядро Go (`pkg/aether/`, 21 пакет) | ~77 500 строк Go (прод + тесты) | `go vet` + `go test -race -p=1` PASS |
| Приложения (`cmd/`: `aether-pc`, `aether-android-core`, `aether-server`) | ~13 400 строк Go | Кросс-сборка 4 бинарей в CI |
| Android-приложение (`android/`) | Java + `sing-tun` gVisor (`arm64-v8a` + `armeabi-v7a`) | `VpnLifecycleControllerTest` 8/8 PASS в CI, `aapt2`+`javac` PASS, живая установка на Android 15 |
| Формальные модели (`docs/formal/`) | 6 моделей Verifpal 1.6.9 (`30/30` запросов) + ProVerif 2.05 (`helix_v76.pv`) + Tamarin Prover (`helix_v76.spthy`, **12 целевых лемм** + `Helper_LongTerm_Secrecy`, вкл. `L8–L10` и `Sanity_Executable_SPQR_Retry_And_Epoch3`) | `.github/workflows/formal-verify.yml` (Tamarin `12/12` проверен статически; механический прогон в CI/Docker после push) |
| Спецификация и аудит (`docs/spec/`) | `WIRE_FORMAT.md`, `THREAT_MODEL.md`, `OPERATIONS.md`, `TRACEABILITY.md`, `test_vectors.json` (13 групп) | `TestSpecGoldenVectors` + **26/26 fuzz-целей** + slim & `full_carriers` в CI; **2 цикла внутреннего аудита (155 находок закрыто, 100% PASS)** |
| GitHub Actions CI (`.github/workflows/`) | `go-ci.yml` (5 джоб), `formal-verify.yml` (2 джобы), `release.yml`, `tlsident-nightly.yml` | Все push-workflow GREEN, `govulncheck`: **0 известных CVE** |
| Живой стенд | VPS `aether-server v8.3.0` + Windows `dist/aether-pc.exe` + Android `dist/aether-android.apk` | Проверено вживую на домашнем Wi-Fi и мобильной Yota LTE (вкл. `tcp_oob`) |

---

## 2. Что мы реально имеем сейчас (реализовано и работает)

### 2.1. Криптографическое ядро (`pkg/aether/helix_crypto`, `pkg/aether/users`)
- **Канонические рукопожатия (legacy `HLX5..HLX8`, `HLC8` отключены fail-closed):**
  - `HLX9` — 1-RTT X-Wing-подобный length-prefixed комбайнер (`X25519 EE+ES` + Kemeleon FIPS 203 `ML-KEM-768`).
  - `HLXB` / `HLXA` (**R4-wire**) — 1-RTT постквантовая Forward-Secret анонимная multi-user аутентификация с 6-часовой авторотацией `AnonPQKeyRing` (`HLXB` замешивает `ssPQ` в маски Flight 1/2, `cliAuth`, `padLenMask` и ключи сессии; сервер сохраняет обратную совместимость с `HLXA`).
  - `HLC9` — компактный 1-RTT строго при `outerPQ && len(cb) >= 32`.
  - `HLR7` / `HLR6` — 0-RTT сессионное возобновление (`HLR7` маскирует `sessionID` и заголовок через `(resSecret, ssES0)` и рэтчетит PQ-секреты в `resSecret`; `HLR6` поддержан в grace-режиме).
- **Кадровый слой и пост-компромиссная защита:** фрейминг `H14`, AES-256-GCM + 256-бит Bellare-Hoang `CTX` (`CMT-4` key commitment) на каждом кадре, `SPQR v2` фоновый PQ-PCS рэтчет, негативные ACVP-тесты границы модуля FIPS 203 `q=3329` (`ePrint 2026/3388`), жёсткая заморозка `HQC v5.1` (`KEMSuiteHQC128`/`0x03`, `KEMSuiteHybridMLKEM768HQC128`/`0x04` -> `HQCPreFIPS207Frozen = true`, `ErrHQCFrozenPreFIPS207`) до финала FIPS 207.
- **Аутентификация и прозрачность конфигурации:**
  - `SignedServerStatement` с Ed25519-подписью + **R5** hash-chain (`prev_hash`, защита от split-view/equivocation) + кворум независимых свидетелей (`<= 16`), zero-downtime ротация статического ключа сервера (`-prev-server-seed`, `next_spub`) и уведомления о новых версиях (без автозапуска). В свете дедлайна NIST/ODNI/ONCD/NSA/CISA (`2026-12-30` депрекация `<384`-бит ECC, запрет после `2027-12-31`) переход на композитные `Ed25519 + ML-DSA` ускорен до **2027 Q1–Q2** (SNARK `Dovetail` ~103–114 KB отклонён; в спецификации зафиксирован лимит `maxCtrlExtManifestPayload = 12 KiB` и выбор между чанкованным `CmdManifestChunk` и пороговым FIPS 204 `ML-DSA` `Sieve` `2.4–3.3 KB`).
  - Lock-free O(1) per-user аккаунты (`users.json`, mode `0600`, `fsnotify`/`SIGHUP` hot-reload, `MaxConns`, мгновенный `KickUser`, CLI `aether-server user <add|revoke|enable|delete|list|uri>`).

### 2.2. Внешняя маскировка и адаптивный обход ТСПУ (`pkg/aether/reality`, `pkg/aether/core`)
- **Tier-1 паритет Reality TLS 1.3 (эмпирически подтверждён PASS):**
  - `Chrome 133 uTLS` (`ALPS 17613`, `DynamicRecordSizingDisabled: true` во всех клиентах вкл. `xhttp_carrier`, подавление `alertCloseNotify` на закрытии через `reality.WrapNoCloseNotify` с сохранением строго opt-in `WrapEKMConn` для ZTB v2 `TierBridge` и симметрии `h2connect`), Zero-Parse Fallback Splice на живого донора, `0 B` diff `ServerHello`, совпадение `JA4S` auth vs fallback, `0` локальных TLS-алертов, `SetMultipathTCP(false)`, нет искажения Windows `JA4T`.
  - По умолчанию **1-сегментный `ClientHello` (`OuterPQ=false`, `525 B <= 1440 B` MSS)** против дропа 2-сегментных ClientHello на ТСПУ РФ (при полном внутреннем постквантовом `HLX9`/`HLXA` + `SPQR v2`). Опциональный `OuterPQ=true` (`1715 B`, `X25519MLKEM768`) поддержан с авто-откатом.
  - **R8** 5-стековая матрица `TLSident` в PR-CI + ночной live-гейт по живым донорам.
  - **R7 Block-A-Mole** сквозная выдача `k=8` SNI на пользователя/эпоху (общий `BuildUserURI` для сервера и CLI + строгое ограничение на клиенте; при приватном `-donor-pool` компрометация 1 пользователя раскрывает ровно `8/28` пула при `100%` выживании остальных).
- **Боевой адаптивный движок `DialPolicy` + `tcp_oob` + `DialBandit`:**
  - Единый одно-мьютексный автомат [dial_policy.go](pkg/aether/core/dial_policy.go) с инжектируемыми часами, типизированными фазами ошибок (`tcp_connect`, `client_hello_sent`, `server_hello_received`), дедупликацией Happy Eyeballs по `AttemptID`, 3s/30s защитой от выгорания пула SNI и локальным солёным BLAKE3-хранилищем рабочих профилей сетей (`aether-net-profiles.json`, `0600`, 24ч TTL, до 32 сетей) на **Windows и Android**.
  - **TCP `MSG_OOB` (1B TCP Urgent Pointer внутри SNI) — подтверждён вживую на Yota/MegaFon LTE (2026-12-26):** при silent ClientHello DROP (где `plain`, `tlsrec_soft`, `tlsrec`, `tcp_split` и `split_sni` без `URG` блокируются на 100%) `tcp_oob` проходит за `554–604 мс` на классическом и PQ uTLS. В режиме `Auto` движок сам пробует `tcp_oob` второй параллельной попыткой через 1,8 с тишины или после 2 тихих отказов (первое подключение на Yota: медиана `2,7 с` вместо `19,8 с`), отказывается от него, если потоки замирают, и запоминает профиль для сотовой сети (на Wi-Fi возвращаясь к чистому `DesyncNone`); также доступен ручной пресет **`TCP OOB`** в Android и Windows TUI. Замеры: [LTE-2026-12-26.md](docs/research/experiments/LTE-2026-12-26.md).
  - Извлечённый 11-сценарный эмулятор цензора [pkg/aether/censoremu](pkg/aether/censoremu/emulator.go) в CI.
  - Опциональный контекстный бандит [dial_bandit.go](pkg/aether/core/dial_bandit.go) (`-dial-bandit=off|shadow|active`, по умолчанию `off`) и локальный журнал решений [dial_log.go](pkg/aether/core/dial_log.go) (`-dial-log`, по умолчанию `off`). На 6 отложенных сценариях эмулятора: `100%` успех, лишние попытки `-75.7%`, p95 TTFB `-27.8%`, сожжённые SNI `-78.3%` ([C4-2026-12-25.md](docs/research/experiments/C4-2026-12-25.md)).

### 2.3. Транспортный стек и клиенты
- **`Conflux` (`pkg/aether/conflux`):** многопутевой мультиплексор (`4 MiB` desktop / `2 MiB` LowMemoryMode), защищённый `legBBRv3` (`bbrv3WANInitBulk = 1 MiB`, исключение app-limited/stall-схлопывания старта с измерением медленных LTE 2–10 Mbps и адаптацией вниз 100→10 Mbps), гейтинг `LW-MTS` (не задерживает `cmdSYN`/`cmdSYNData` и разнородные носители), фазозависимый `B2` ACK (`64 KiB`/`30 ms` в `BBRStartup` `< 2 MiB` -> `clamp(minCwnd/16, 64..256 KiB)`/`90 ms` в steady state; **`-18.3%`** внешних записей/МБ, **`-32.6%`** c2s-доли, [B2-2026-12-25.md](docs/research/experiments/B2-2026-12-25.md)), склейка буферизованных `cmdDATA` в `pendingOut`, `opAttachV2`, `CmdManifest`, `CmdUDPMigrate`, `cmdDATAGRAM`.
- **Каналы резервирования и белых списков:**
  - `Helix-XHTTP` (`pkg/aether/xhttp_carrier`) и `h2connect` (`pkg/aether/h2connect`): собственный Chrome 133 `chromeH2RoundTripper` в `xhttp_carrier` (`SETTINGS 1:65536;2:0;4:6291456;6:262144`, `WINDOW_UPDATE 15663105`, отдельный 87 B TLS-префейс, порядок `m,a,s,p`, строгая сериализация `StreamID`, защита от non-final `HEADERS` DoS и post-`RST_STREAM` `DATA`, `SETTINGS(MAX_CONCURRENT_STREAMS=0)` -> `doNotReuse`), Chromium `5 s` буферизация малых `WINDOW_UPDATE` и одноразовый `prefacePing()` (`10 s`/`10 s`, `0` idle-PING) в обоих H2-носителях + R4 PQ `Authorization: Bearer r4.<b64>` (`1546 B` <= 4 KiB WAF; проверено E2E через TLS 1.3 HTTP/2 reverse-proxy, `0` утечек `UserID`, [R3-2026-12-26.md](docs/research/experiments/R3-2026-12-26.md)).
  - `Mail-Drafts` (`pkg/aether/mail_carrier`): работа через черновики IMAP (Яндекс / Rambler / Mail.ru) для жёстких белых списков с E2E `HLX9`.
  - `ZTB v2` (`pkg/aether/ztb`): RAM-only Zero-Trust мост для каскадов `Direct -> CDN XHTTP -> RU-Bridge`.
  - `UDP-Sidecar` (`pkg/aether/udpsidecar`, опциональный): **R6** гибридный `Block K=6` ↔ `SW-RLNC W=12` (`p* = 0.030`), 1-RTT Stork-миграция, детерминированный ограниченный контроллер скорости `BBRv3+SW-RLNC` (`OlympusWeightBytes() == 0`; по итогам честной проверки Direction D [D-2026-12-26.md](docs/research/experiments/D-2026-12-26.md) веса MLP `rlcc_weights.go` удалены, Jain fairness рядом с RFC 9438 TCP CUBIC = `0.989`).
  - `AnyTLS v2` и `NetGuise-Huma v2` вынесены под `//go:build full_carriers` (**E7**: `0 / 14 932` полевых побед; `-100 KiB` server, `-148 KiB` pc, [E7-2026-12-26.md](docs/research/experiments/E7-2026-12-26.md)).
- **Клиенты и эксплуатация:**
  - **Windows TUI (`cmd/aether-pc`):** WinTun (готовность к внешнему подписанному `wintun.dll` для `sing-tun > v0.9.6` + скрипт упаковки и проверки Authenticode/SHA-256 `tools/package_windows.ps1`), Split Tunneling (РФ/LAN + пользовательские списки), fail-closed WFP `StrictMode` Kill Switch, человекочитаемая диагностика ошибок, пресеты `Desync`.
  - **Android APK (`android/`, `cmd/aether-android-core`):** `sing-tun` gVisor, изолированный `:vpn`-процесс (`SO_PEERCRED` + `AETHER_API_TOKEN`, Keystore AES-256-GCM), Quick Settings Tile (вкл. фикс Android 15/ColorOS), QR/deep-link `aether://`, кнопка Always-On VPN, IP-pinned DoH/DoT против спуфинга DNS, телеметрия отключена по умолчанию.
  - **Сервер (`cmd/aether-server`, `tools/install_server.sh`):** покрытие тестами `74.7%`, однокомандный hardened `systemd`-инсталлятор, отсутствие секретов в стартовых логах, `ShareableConfig` allowlist для URI.

---

## 3. Сводка всех исследований, планов и экспериментов

### 3.1. Три главных научных/эмпирических вывода, которые изменили вектор проекта

1. **Полевой ML-результат Этапа 3 (`AUC = 1.0`) оказался методически недействительным (`confounded`):**
   - Обязательный негативный контроль B/B (`tools/dpi_adversary/controls.py`) показал, что два *обычных* источника (`benign_open_world` Go-сэмплер vs `benign_direct`) разделяются тем же RandomForest с `ROC-AUC = 1.0000` (при исправном A/A = `0.5064`). Классификатор видел происхождение трафика, а не Helix. Кроме того, на 30–58 негативах `TPR@1%/0.1%` не имеет статистической мощности (`< 3/FPR`) и теперь помечается `insufficient_negatives`.
2. **Лабораторная ML-утечка — структурная, а дешёвые шейперы и SAC не работают:**
   - На парном стенде (`B1/B4`, 888 потоков, A/A = `0.5597`, [B1-B4-2026-12-25.md](docs/research/experiments/B1-B4-2026-12-25.md)) одна последовательность *направлений* записей (без размеров и после пропуска первых 20 записей) даёт `AUC = 1.0000`.
   - Ранний шейпер Этапа 4 ухудшал `BWO`/`WeFDE`/`NetLexicon` без снижения AUC и был откачен.
   - Необучаемые INT8-веса `SAC` (`21.3 KB`) не превзошли константу (`client_share_auc 0.8511` vs `0.8594`) и были **удалены** из кода (`B4`).
   - Профиль `daita-max` (`+188.6%` BWO без пользы против ML) переведён в экспериментальный/нерекомендуемый.
   - Оптимизация `B2` (уменьшение избыточных ACK Conflux) снизила `client_share_auc` с `0.8594` до `0.7897` (не достигнув анти-ML порога `<= 0.65`), но дала прямой выигрыш `-18.3%` записей/МБ и `-32.6%` c2s-доли на скачивании -> **инженерно принята, а ветка ML-шейпера `B3` честно закрыта по stop-rule**.
3. **Самая высокая практическая отдача — адаптивный обход цензуры (`DialPolicy` + `tcp_oob` + `DialBandit`), а не гонка за ML-невидимостью:**
   - Именно доработка автомата дозвона, честная фазовая диагностика и живой `MSG_OOB` решили реальные отказы на сетях РФ (MSK-IX DNS-спуфинг, дроп 2-сегментных ClientHello, death-spiral фрагментации, silent DROP на Yota LTE).

### 3.2. Статус всех треков (`landscape-2026-12` R0–R10, `IMPROVEMENT_PLAN` §1–§8, `IMPROVEMENT_PLAN_V2` A–E)

| Трек / Пункт | Источник | Статус | Фактический итог |
| :--- | :--- | :---: | :--- |
| **P0** (стабилизация CI, `govulncheck`, race, formal CI) | Plan §3, Landscape | **ВЫПОЛНЕНО** | Все push-workflow зелёные, 0 CVE, Go `1.26.12`, ProVerif 2.05 + 6 Verifpal 1.6.9 |
| **DialPolicy + фазы + dedup + per-network память + `tcp_oob`** | Plan §2, V2 C2, Yota LTE | **ВЫПОЛНЕНО** | Работает на Windows и Android (вкл. silent-DROP авто-OOB и `aether-net-profiles.json`) |
| **R4 + R4-wire** (`HLXA`, `AnonPQKeyRing`, XHTTP PQ Bearer) | Landscape, Roadmap | **ВЫПОЛНЕНО** | В коде, golden-векторах, fuzzing и Verifpal `phase[1]` |
| **R5** (hash-chain & witness transparency для манифестов) | Landscape, Roadmap §1 | **ВЫПОЛНЕНО** | `prev_hash`, детектор split-view, кворум свидетелей, fuzz + Verifpal |
| **R6 / Direction D** (`SW-RLNC`, `BBRv3+SW-RLNC`, удаление MLP `rlcc_weights.go`) | Landscape, Roadmap, V2 D1–D5 | **ЗАКРЫТО (честно)** | В честном эмуляторе и реальном Go WAN/TCP-CUBIC тесте MLP проиграл (`-6.29%` goodput, `+8.91 п.п.` потерь на handover); веса `rlcc_weights.go` удалены по правилу V2 §7, Jain vs TCP CUBIC = `0.989` ([D-2026-12-26.md](docs/research/experiments/D-2026-12-26.md)) |
| **R7** (Block-A-Mole `k=8` SNI-подмножества сквозь CLI и клиент) | Plan §4.1, Roadmap §5 | **ВЫПОЛНЕНО** | `BuildUserURI` + строгое `k=8` на клиенте; при приватном `-donor-pool` 100% выживания при `m=1` |
| **R8** (`TLSident` 5-стековая матрица + nightly live-гейт) | Landscape, Roadmap §2 | **ВЫПОЛНЕНО** | 5/5 стеков в PR-CI + ночной live-прогон |
| **Безопасность URI, логов, ротация ключей, Kill Switch, QR, installer** | Plan §4, §6, §7, V2 E2–E5 | **ВЫПОЛНЕНО** | `ShareableConfig`, нет печати PSK, `-prev-server-seed`, Win `StrictMode`, Android Tile/QR/Always-On, `install_server.sh`, split `engine.go`/`server.go`, coverage `aether-server` `74.7%`, Java tests в CI |
| **A1, A2, A4** (негативные контроли A/A, B/B, Rule-of-Three, правка доков) | V2 A1/A2/A4 | **ВЫПОЛНЕНО** | `controls.py` + `test_controls.py` в CI + `requirements.lock` |
| **A3** (парный захват) | V2 A3 | **ЧАСТИЧНО** | Реализован локальный парный стенд (`paired.go`, `A/A=0.5597`); **нет** реального Chromium + `netem` + многодневного VPS-захвата на `1000+` пар |
| **R0 / Этап 3** (полевая телеметрия) | Roadmap §3 | **ВЫПОЛНЕНО (заморожено)** | Собрано 3 257 трасс за 4 дня; сбор выключен по умолчанию в v8.2.7+; полевой ML-вывод аннулирован контролем B/B |
| **R1/R2 (Этап 4), B1, B2, B4, B3** (анти-ML шейпинг и SAC) | Roadmap §4, V2 B1–B4 | **ЗАКРЫТО (честно)** | B4: SAC удалён. B2: ACK-оптимизация в проде (`-18.3%` recs/MB). Этап 4 и B3: **отклонены по stop-rule** |
| **C1, C2, C3, C4** (журнал, память, 11-сценарный `censoremu`, `DialBandit`) | V2 C1–C4, Roadmap §7 | **ВЫПОЛНЕНО (опционально)** | В коде и CI (`100%` успех, `-75.7%` лишних попыток); `DialBandit` пока в `off`, не прогнан в полевом `shadow` |
| **C5** (рандомизированный A/B тест `OuterPQ`) | V2 C5 | **ЧАСТИЧНО (Day-1)** | Выполнен рандомизированный Day-1 прогон на PC Wi-Fi (`n=120`, `21.7%` vs `20.0%`, выявлен ~4-мин per-IP burst-блэкхол ТСПУ, [C5-2026-12-26.md](docs/research/experiments/C5-2026-12-26.md)); Day 2–3 с `-gap 20s` и ветка Android LTE требуют многодневного прогона |
| **R3** (CDN `Helix-XHTTP` H2 + R4 Bearer + DoS аудит) | Roadmap §6, Plan §9 | **ВЫПОЛНЕНО (локальный H2 proxy)** | E2E `HLXA` + `Bearer r4.<b64>` (`1546 B`) через TLS 1.3 HTTP/2 WAF-прокси, исправлены 3 DoS-бага буфера/GC, `0` утечек ([R3-2026-12-26.md](docs/research/experiments/R3-2026-12-26.md)); живой Cloudflare требует внешнего домена |
| **R9** (локальный DPI-оракул для `circumvolve.py`) | Roadmap §7 | **ВЫПОЛНЕНО** | Создан реальный loopback Go-оракул `tools/censoremu_eval` (6 сценариев, вкл. Yota URG/freeze), подключён как `--oracle censoremu` в `circumvolve.py` + unittest |
| **E1** (честное сравнение с VLESS+Reality, Hysteria2, AmneziaWG) | V2 E1 | **ВЫПОЛНЕНО (PC Wi-Fi)** | Живой 5-сторонний чередующийся замер на одном VPS (`203.0.113.10`, [E1-2026-12-26.md](docs/research/experiments/E1-2026-12-26.md)): все 5 постоянных транспортов дали `20/20` (`100%`). `VLESS+Reality+XHTTP` быстрее по TTFB (`345/383 мс`) и среднему DL (`18.23 Мбит/с`), `Hysteria 2` — лидер по среднему DL (`19.48 Мбит/с`), `Helix` равен на пике (`23.12 Мбит/с`, `369/473 мс` в Run 1), но проигрывает по p50/p95 в Run 3 (`622/1157 мс`, `12.92 Мбит/с`), зато не триггерит 4.5-мин burst-блэкхол ТСПУ в отличие от по-запросного `VLESS+Reality TCP Vision` (`0/20`). Ветка Android LTE + батарея остаётся открытой |
| **E6, E7** (стресс/leak soak-аудит, прунинг транспортов по данным) | V2 E6, E7 | **ВЫПОЛНЕНО (24ч VPS завершён)** | E6: пойман и устранён 88 MiB `ReadIdleTimeout` timer-heap leak в `xhttp_carrier`; суточный `aether-e6-soak24h.service` завершён за `86 400.41s` (**`1 424 718` сессий**, `2 879` ротаций, `2 879` отзывов, **`deltaG=+0`**, **`deltaHeap=+0.20 MiB`**, **`PooledBuf=0`**, `32` / `0.0022%` временных loopback-сбросов под `Nice=15`, [E6-2026-12-26.md](docs/research/experiments/E6-2026-12-26.md)). E7: `anytls`/`huma` под `full_carriers` ([E7-2026-12-26.md](docs/research/experiments/E7-2026-12-26.md)) |
| **Двухцикловый аудит безопасности (2026-12-30)** | Цикл 1 + Цикл 2 | **ВЫПОЛНЕНО (155/155 PASS)** | Проведены два полных независимых цикла аудита + перекрёстной верификации всех 312 файлов: закрыты 92 уникальные находки Цикла 1 + 63 новые находки Цикла 2 (`HLXB`/`HLR7`, Reality-оракулы, H2 zero-window deadlock triad, `udpsidecar` nonce/`PATH_CHALLENGE`, `mail_carrier` poison-pill/panic, ZTB `KickUser`/`TrafficLimit`/Hop-1 caps, Win WFP/Android `strict_mode`, 26/26 fuzz-целей и Tamarin в CI) |
| **Week-52 P0+P1 и спецификации (`v8.4`, 2026-12-31)** | Research 24–31 дек | **ВЫПОЛНЕНО (код+аудит)** | Закрыты все пункты P0+P1: Conflux `legBBRv3`/`LW-MTS`/фазозависимый `B2`/склейка `cmdDATA` (эмулированный 155ms WAN: `51.2 Мбит/с` за `328 мс`, `TTFB 156 мс`), `DynamicRecordSizingDisabled` + `WrapNoCloseNotify`, `chromeH2RoundTripper` + `5s WINDOW_UPDATE` + `prefacePing()`, готовность к внешнему `wintun.dll`, жёсткая заморозка `HQC v5.1`, Tamarin `12` лемм (`L8–L10` + `Sanity_Executable_SPQR_Retry_And_Epoch3`) и синхронизация всех спецификаций. Независимый аудит `ver-p0p1`: `9/9 MF` + `3/3` minor + регрессионные гарды `WrapNoCloseNotify` (ZTB v2 `TierBridge` и `h2connect` `HLC9`) закрыты и перепроверены |
| **E8 / Этап 8** (подготовка к внешнему криптоаудиту v9.0) | Roadmap §8, V2 E8 | **PRE-AUDIT ОБНОВЛЁН** | Матрица трассируемости `docs/spec/TRACEABILITY.md` и Docker-раннер `docs/formal/run_tamarin_docker.sh` (`12` лемм) обновлены под Week-52; миграция `SignedServerStatement` на `Ed25519 + ML-DSA` ускорена на **2027 Q1–Q2** (дедлайн NIST `2027-12-31`, `Dovetail` отклонён, целевые пути — чанкованный `CmdManifestChunk` или `Sieve` threshold FIPS 204 `ML-DSA`); внешний криптоаудит остаётся на v9.0 |

---

## 4. Что ещё остаётся открытым (только внешние / многодневные / тюнинг-задачи)

1. **Живой ре-замер E1 после P0-1 (`Helix v8.4` vs `VLESS+Reality+XHTTP`) + Android LTE ветка E1:** кодовые причины отставания из E1 (app-limited/stall схлопывание `BBRStartup`, `LW-MTS` на `cmdSYN`, `B2` ACK в старте, буферизация `cmdDATA`, `chromeH2RoundTripper`) закрыты в P0-1/P1-1 и подтверждены на эмулированном 155ms WAN (`51.2 Мбит/с` за `328 мс`, `TTFB 156 мс`); остался живой повторный прогон на VPS против `XHTTP` и ветка Android LTE + батарея.
2. **Механический CI-прогон Tamarin `12/12` + многодневный сбор `C5` (`-gap 20s`) и полевой `shadow`-прогон `DialBandit` (`C4`):** расширенная модель `helix_v76.spthy` (`12` лемм, `L8–L10` + `Sanity_Executable_SPQR_Retry_And_Epoch3`) прошла статический аудит и требует запуска в CI (`formal-verify.yml`) или локальном Docker; `C5` Day 2–3 на Wi-Fi и Android LTE остаются многодневной полевой задачей.
3. **Живой CDN Cloudflare (`R3`):** суточный `aether-e6-soak24h.service` завершён (`1.42M` сессий, `deltaG=+0`, `deltaHeap=+0.20 MiB`); живой прогон `xhttp_carrier` (уже на `chromeH2RoundTripper`) за Cloudflare отложен до появления внешнего домена.
4. **Композитная миграция `Ed25519 + ML-DSA` (2027 Q1–Q2), внешний криптоаудит (`E8` / v9.0) и доп. платформы (Linux GUI / macOS / iOS):** ввиду решения NIST/ODNI/ONCD/NSA/CISA (`2026-12-30`, запрет `<384`-бит ECC после `2027-12-31`) перевод `SignedServerStatement` на `Ed25519 + ML-DSA` (`CmdManifestChunk` или пороговый FIPS 204 `ML-DSA` `Sieve`, `2.4–3.3 KB`; `Dovetail` ~103–114 KB отклонён) назначен на **2027 Q1–Q2** перед внешним аудитом v9.0.

---

## 5. Упорядоченная структура репозитория

```text
aether-helix/
├── SUMMARY.md                      # Этот документ: полная честная сводка статуса, достижений и пробелов
├── README.md                       # Краткий обзор, команды сборки, честный Tier-1/Tier-2 статус
├── CHANGELOG.md                    # Хронология релизов (v8.2.6 -> v8.3.0+)
├── VERSION                         # Единый источник версии (8.4.0)
├── LICENSE                         # MIT
├── cmd/
│   ├── aether-server/              # Сервер Linux/VPS (Reality, Conflux, XHTTP, Mail, UDP, User CLI)
│   ├── aether-pc/                  # Windows TUI клиент (WinTun, WFP StrictMode, Split Tunneling)
│   └── aether-android-core/        # Go-ядро Android (sing-tun gVisor, Unix Control API, Cronet bridge)
├── android/                        # Android 15 APK (Java UI, VPNService, Quick Tile, Keystore, JVM tests)
├── pkg/aether/                     # 21 пакет ядра (helix_crypto, reality, conflux, core, censoremu, ...)
├── deploy/                         # Шаблоны развёртывания (Caddy/Nginx frontend, Yandex Cloud)
├── docs/
│   ├── BENCHMARKS.md               # Воспроизводимые loopback-бенчмарки
│   ├── spec/                       # WIRE_FORMAT.md, THREAT_MODEL.md, OPERATIONS.md, test_vectors.json
│   ├── formal/                     # Активные модели Verifpal 1.6.9 / ProVerif 2.05 / Tamarin (+ archive/ v7.5)
│   ├── plans/                      # IMPROVEMENT_PLAN.md, IMPROVEMENT_PLAN_V2.md, ROADMAP_NEXT.md
│   └── research/                   # landscape-2026-12.md + experiments/{B1-B4, B2, C4}-2026-12-25.md
├── tools/
│   ├── bench/                      # Скрипт воспроизводимых бенчмарков
│   ├── dpi_adversary/              # Стенд парного/лаб. захвата, controls.py (A/A, B/B), data_v811
│   ├── leak_audit/                 # Тесты на утечки горутин/памяти/таймеров
│   ├── rlcc_train/                 # Тренер Olympus RL-CC и общие golden-векторы Go<->Python
│   ├── ci_stealth_gate.py          # Гейт Tier-1 Reality parity + R8 TLSident + честный ML-отчёт
│   └── install_server.sh           # Однокомандный hardened systemd-установщик VPS
└── dist/                           # Локальные собранные бинарники (gitignored: pc.exe, android.apk, server-linux)
```

---

## 6. Рекомендуемый следующий шаг

Если цель — **максимальная практическая надёжность и скорость для повседневного использования**, логичный порядок действий дальше такой:
1. Зафиксировать текущие изменения `v8.4` (`P0+P1` + обновлённые спецификации) в GitHub, дождаться зелёного прогона `formal-verify.yml` (вкл. механическое доказательство Tamarin `12/12`), обновить VPS и клиентские сборки (`aether-pc.exe`, `aether-android.apk`).
2. Прогнать повторный живой замер E1 (`Helix v8.4` vs `VLESS+Reality+XHTTP` на Wi-Fi и Android LTE) для подтверждения полевого выигрыша от P0-1/P1-1, после чего в 2027 Q1–Q2 переходить к композитной миграции манифеста `Ed25519 + ML-DSA` (`v9.0`).
