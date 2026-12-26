# Aether-Helix — Итоговая сводка проекта (`SUMMARY.md`)

> **Дата среза:** 2026-12-26 · **Версия:** `v8.3.0+` (после коммита `8d248d1`) · **Лицензия:** [MIT](LICENSE)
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
| Android-приложение (`android/`) | Java + `sing-tun` gVisor (`arm64-v8a` + `armeabi-v7a`) | `VpnLifecycleControllerTest` 5/5 PASS в CI, живая установка на Android 15 |
| Формальные модели (`docs/formal/`) | 6 моделей Verifpal 1.6.9 (`30/30` запросов) + ProVerif 2.05 (`helix_v76.pv`) + Tamarin (`helix_v76.spthy`, локально) | `.github/workflows/formal-verify.yml` GREEN |
| Спецификация и golden-векторы (`docs/spec/`) | `WIRE_FORMAT.md`, `THREAT_MODEL.md`, `OPERATIONS.md`, `test_vectors.json` (13 групп) | `TestSpecGoldenVectors` + 8 fuzz-целей в CI |
| GitHub Actions CI (`.github/workflows/`) | `go-ci.yml` (5 джоб), `formal-verify.yml` (2 джобы), `release.yml`, `tlsident-nightly.yml` | Все push-workflow GREEN, `govulncheck`: **0 известных CVE** |
| Живой стенд | VPS `aether-server v8.3.0` + Windows `dist/aether-pc.exe` + Android `dist/aether-android.apk` | Проверено вживую на домашнем Wi-Fi и мобильной Yota LTE (вкл. `tcp_oob`) |

---

## 2. Что мы реально имеем сейчас (реализовано и работает)

### 2.1. Криптографическое ядро (`pkg/aether/helix_crypto`, `pkg/aether/users`)
- **Канонические рукопожатия (legacy `HLX5..HLX8`, `HLC8` отключены fail-closed):**
  - `HLX9` — 1-RTT X-Wing-подобный length-prefixed комбайнер (`X25519 EE+ES` + Kemeleon FIPS 203 `ML-KEM-768`).
  - `HLXA` (**R4-wire**) — 1-RTT постквантовая Forward-Secret анонимная multi-user аутентификация с 6-часовой авторотацией `AnonPQKeyRing` (затирание истёкших ключей, публикация `ek_anon` через подписанный манифест).
  - `HLC9` — компактный 1-RTT строго при `outerPQ && len(cb) >= 32`.
  - `HLR6` — 0-RTT сессионное возобновление.
- **Кадровый слой и пост-компромиссная защита:** фрейминг `H14`, AES-256-GCM + 256-бит Bellare-Hoang `CTX` (`CMT-4` key commitment) на каждом кадре, `SPQR v2` фоновый PQ-PCS рэтчет, негативные ACVP-тесты границы модуля FIPS 203 `q=3329` (`ePrint 2026/3388`).
- **Аутентификация и прозрачность конфигурации:**
  - `SignedServerStatement` с Ed25519-подписью + **R5** hash-chain (`prev_hash`, защита от split-view/equivocation) + кворум независимых свидетелей (`<= 16`), zero-downtime ротация статического ключа сервера (`-prev-server-seed`, `next_spub`) и уведомления о новых версиях (без автозапуска).
  - Lock-free O(1) per-user аккаунты (`users.json`, mode `0600`, `fsnotify`/`SIGHUP` hot-reload, `MaxConns`, мгновенный `KickUser`, CLI `aether-server user <add|revoke|enable|delete|list|uri>`).

### 2.2. Внешняя маскировка и адаптивный обход ТСПУ (`pkg/aether/reality`, `pkg/aether/core`)
- **Tier-1 паритет Reality TLS 1.3 (эмпирически подтверждён PASS):**
  - `Chrome 133 uTLS` (`ALPS 17613`), Zero-Parse Fallback Splice на живого донора, `0 B` diff `ServerHello`, совпадение `JA4S` auth vs fallback, `0` локальных TLS-алертов, `SetMultipathTCP(false)`, нет искажения Windows `JA4T`.
  - По умолчанию **1-сегментный `ClientHello` (`OuterPQ=false`, `525 B <= 1440 B` MSS)** против дропа 2-сегментных ClientHello на ТСПУ РФ (при полном внутреннем постквантовом `HLX9`/`HLXA` + `SPQR v2`). Опциональный `OuterPQ=true` (`1715 B`, `X25519MLKEM768`) поддержан с авто-откатом.
  - **R8** 5-стековая матрица `TLSident` в PR-CI + ночной live-гейт по живым донорам.
  - **R7 Block-A-Mole** сквозная выдача `k=8` SNI на пользователя/эпоху (общий `BuildUserURI` для сервера и CLI + строгое ограничение на клиенте; при приватном `-donor-pool` компрометация 1 пользователя раскрывает ровно `8/28` пула при `100%` выживании остальных).
- **Боевой адаптивный движок `DialPolicy` + `tcp_oob` + `DialBandit`:**
  - Единый одно-мьютексный автомат [dial_policy.go](pkg/aether/core/dial_policy.go) с инжектируемыми часами, типизированными фазами ошибок (`tcp_connect`, `client_hello_sent`, `server_hello_received`), дедупликацией Happy Eyeballs по `AttemptID`, 3s/30s защитой от выгорания пула SNI и локальным солёным BLAKE3-хранилищем рабочих профилей сетей (`aether-net-profiles.json`, `0600`, 24ч TTL, до 32 сетей) на **Windows и Android**.
  - **TCP `MSG_OOB` (1B TCP Urgent Pointer внутри SNI) — подтверждён вживую на Yota/MegaFon LTE (2026-12-26):** при silent ClientHello DROP (где `plain`, `tlsrec_soft`, `tlsrec`, `tcp_split` и `split_sni` без `URG` блокируются на 100%) `tcp_oob` проходит за `554–604 мс` на классическом и PQ uTLS. В режиме `Auto` движок сам пробует `tcp_oob` второй параллельной попыткой через 1,8 с тишины или после 2 тихих отказов (первое подключение на Yota: медиана `2,7 с` вместо `19,8 с`), отказывается от него, если потоки замирают, и запоминает профиль для сотовой сети (на Wi-Fi возвращаясь к чистому `DesyncNone`); также доступен ручной пресет **`TCP OOB`** в Android и Windows TUI. Замеры: [LTE-2026-12-26.md](docs/research/experiments/LTE-2026-12-26.md).
  - Извлечённый 11-сценарный эмулятор цензора [pkg/aether/censoremu](pkg/aether/censoremu/emulator.go) в CI.
  - Опциональный контекстный бандит [dial_bandit.go](pkg/aether/core/dial_bandit.go) (`-dial-bandit=off|shadow|active`, по умолчанию `off`) и локальный журнал решений [dial_log.go](pkg/aether/core/dial_log.go) (`-dial-log`, по умолчанию `off`). На 6 отложенных сценариях эмулятора: `100%` успех, лишние попытки `-75.7%`, p95 TTFB `-27.8%`, сожжённые SNI `-78.3%` ([C4-2026-12-25.md](docs/research/experiments/C4-2026-12-25.md)).

### 2.3. Транспортный стек и клиенты
- **`Conflux` (`pkg/aether/conflux`):** многопутевой мультиплексор, `B2` сокращение избыточных ACK/служебных записей (**`-18.3%`** внешних записей/МБ, **`-32.6%`** клиентской доли на скачивании при `+0.73%` p95 latency, [B2-2026-12-25.md](docs/research/experiments/B2-2026-12-25.md)), `opAttachV2`, `CmdManifest`, `CmdUDPMigrate`, `cmdDATAGRAM`.
- **Каналы резервирования и белых списков:**
  - `Helix-XHTTP` (`pkg/aether/xhttp_carrier`): CDN Split-HTTP (`packet-up`/`stream-down`) + R4 PQ `Authorization: Bearer r4.<b64>` (CDN не видит `UserID`).
  - `Mail-Drafts` (`pkg/aether/mail_carrier`): работа через черновики IMAP (Яндекс / Rambler / Mail.ru) для жёстких белых списков с E2E `HLX9`.
  - `ZTB v2` (`pkg/aether/ztb`): RAM-only Zero-Trust мост для каскадов `Direct -> CDN XHTTP -> RU-Bridge`.
  - `UDP-Sidecar` (`pkg/aether/udpsidecar`, опциональный): **R6** гибридный `Block K=6` ↔ `SW-RLNC W=12` (`p* = 0.030`), 1-RTT Stork-миграция, выровненный Go↔Python Olympus RL-CC с 8 golden-векторами (`TestOlympusSharedGoldenVectors`).
  - `AnyTLS v2` и `NetGuise-Huma v2` (дополнительные TCP-носители).
- **Клиенты и эксплуатация:**
  - **Windows TUI (`cmd/aether-pc`):** WinTun, Split Tunneling (РФ/LAN + пользовательские списки), fail-closed WFP `StrictMode` Kill Switch, человекочитаемая диагностика ошибок, пресеты `Desync`.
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
| **R6** (`SW-RLNC`, `p*=0.030`, 10s `minRTT`, Go↔Py RL-CC parity) | Landscape, Roadmap, V2 D1 | **ВЫПОЛНЕНО (код/сим.)** | 8 общих golden-векторов Go↔Python; **нет** замера на реальной сети (`V2 D2–D5` открыто) |
| **R7** (Block-A-Mole `k=8` SNI-подмножества сквозь CLI и клиент) | Plan §4.1, Roadmap §5 | **ВЫПОЛНЕНО** | `BuildUserURI` + строгое `k=8` на клиенте; при приватном `-donor-pool` 100% выживания при `m=1` |
| **R8** (`TLSident` 5-стековая матрица + nightly live-гейт) | Landscape, Roadmap §2 | **ВЫПОЛНЕНО** | 5/5 стеков в PR-CI + ночной live-прогон |
| **Безопасность URI, логов, ротация ключей, Kill Switch, QR, installer** | Plan §4, §6, §7, V2 E2–E5 | **ВЫПОЛНЕНО** | `ShareableConfig`, нет печати PSK, `-prev-server-seed`, Win `StrictMode`, Android Tile/QR/Always-On, `install_server.sh`, split `engine.go`/`server.go`, coverage `aether-server` `74.7%`, Java tests в CI |
| **A1, A2, A4** (негативные контроли A/A, B/B, Rule-of-Three, правка доков) | V2 A1/A2/A4 | **ВЫПОЛНЕНО** | `controls.py` + `test_controls.py` в CI + `requirements.lock` |
| **A3** (парный захват) | V2 A3 | **ЧАСТИЧНО** | Реализован локальный парный стенд (`paired.go`, `A/A=0.5597`); **нет** реального Chromium + `netem` + многодневного VPS-захвата на `1000+` пар |
| **R0 / Этап 3** (полевая телеметрия) | Roadmap §3 | **ВЫПОЛНЕНО (заморожено)** | Собрано 3 257 трасс за 4 дня; сбор выключен по умолчанию в v8.2.7+; полевой ML-вывод аннулирован контролем B/B |
| **R1/R2 (Этап 4), B1, B2, B4, B3** (анти-ML шейпинг и SAC) | Roadmap §4, V2 B1–B4 | **ЗАКРЫТО (честно)** | B4: SAC удалён. B2: ACK-оптимизация в проде (`-18.3%` recs/MB). Этап 4 и B3: **отклонены по stop-rule** |
| **C1, C2, C3, C4** (журнал, память, 11-сценарный `censoremu`, `DialBandit`) | V2 C1–C4, Roadmap §7 | **ВЫПОЛНЕНО (опционально)** | В коде и CI (`100%` успех, `-75.7%` лишних попыток); `DialBandit` пока в `off`, не прогнан в полевом `shadow` |
| **C5** (рандомизированный A/B тест `OuterPQ`) | V2 C5 | **НЕ ВЫПОЛНЕНО** | Выбор `OuterPQ=false` по умолчанию сделан по инцидентной форензике, но без 300+ рандомизированных пар на сеть |
| **R3** (CDN `Helix-XHTTP` H2-тестирование) | Roadmap §6, Plan §9 | **НЕ ВЫПОЛНЕНО** | Нет E2E-замера через живой Cloudflare / Nginx / Caddy CDN и проверки `Bearer r4.<b64>` под WAF |
| **R9** (полный локальный DPI-оракул для `circumvolve.py`) | Roadmap §7 | **ЧАСТИЧНО** | Rule-based `pkg/aether/censoremu` (11 сценариев) готов; `circumvolve.py` всё ещё использует mock-оракул |
| **E1** (честное сравнение с VLESS+Reality, Hysteria2, AmneziaWG) | V2 E1 | **НЕ ВЫПОЛНЕНО** | Самый важный пробел для ответа «зачем Helix вместо готовых протоколов» |
| **E6, E7** (24ч стресс-тест утечек, сокращение неиспользуемых транспортов) | V2 E6, E7 | **НЕ ВЫПОЛНЕНО** | `tools/leak_audit` есть, но 24ч прогона не было; `anytls`/`huma` ещё в основном бинарнике без данных C1 |
| **E8 / Этап 8** (заморозка v9.0, внешний криптоаудит, Tamarin Docker, PQ-подписи) | Roadmap §8, V2 E8 | **НЕ ВЫПОЛНЕНО** | Отложено до закрытия E1/E6/E7 и заморозки wire-формата |

---

## 4. Чего ещё не хватает (честный список пробелов по приоритету)

### Приоритет 1 — Доказательства в реальной сети (главная практическая ценность)
1. **Сравнение с аналогами (`V2 E1`):** нет объективных замеров на одном VPS и одних сетях (домашний Wi-Fi + Yota/MegaFon LTE) против **VLESS+Reality/XHTTP**, **Hysteria2** и **AmneziaWG** (доля успешных подключений, TTFB, пропускная способность, стабильность при хэндовере, расход батареи на Android). Пока есть только внутренние loopback-бенчмарки (`docs/BENCHMARKS.md`).
2. **Полевая проверка `DialBandit` (`V2 C4` rollout) и A/B-тест `OuterPQ` (`V2 C5`):** `DialBandit` доказан в 6 отложенных сценариях эмулятора, но ещё не включался даже в теневом режиме (`-dial-bandit=shadow` + `-dial-log`) на реальных устройствах; аналогично, для `OuterPQ` нужен контролируемый A/B-сбор на разных провайдерах.
3. **Реальный CDN-прогон `Helix-XHTTP` (`Roadmap §6 / R3`):** транспорт `xhttp_carrier` + R4 `Bearer r4.<b64>` протестирован на локальных серверах, но ещё не проверен end-to-end через живой Cloudflare / Caddy / Nginx reverse-proxy (прохождение заголовков через WAF, нормализация H2-чанков, поведение под жёсткой блокировкой IP VPS).

### Приоритет 2 — Надёжность, компактность и воспроизводимость
4. **24-часовой стресс-тест памяти/горутин (`V2 E6`):** нужен суточный прогон `aether-server` + клиентов под смешанной нагрузкой (TCP + UDP + XHTTP + смена эпох `AnonPQKeyRing` + отзыв пользователей + частые хэндоверы Wi-Fi↔LTE) с `pprof`-снимками на старте/середине/финише.
5. **Упрощение и обрезка ширины кодовой базы (`V2 E7`):** сейчас в репозитории ~91 тыс. строк Go и 6+ транспортов (`direct`, `h2connect`, `anytls`, `huma`, `xhttp`, `mail`, `udpsidecar`, `ztb`). После сбора локальной статистики C1 невыигрывающие TCP-носители (`anytls`, `huma`) стоит вынести под build-теги, а неактуальный `daita-max` полностью убрать.
6. **Проверка или удаление Olympus RL-CC (`V2 D2–D5`):** в `udpsidecar` (выключен по умолчанию) в симуляторе Olympus всё ещё даёт более высокие остаточные потери, чем `BBRv3+SW-RLNC`, и не проверялся на `netem`/живом VPS + честности с TCP CUBIC. По правилу `V2 §7`: если нет `>= +10%` goodput при сопоставимых потерях в реальной сети — заменить простой эвристикой и удалить веса.
7. **`censoremu` под silent-DROP + `tcp_oob` (сделано):** правила `DropCHWithoutURG` и `FreezeURGAfterBytes` закрепляют кейс Yota LTE и замирание потоков с urgent-байтом сквозными тестами.
8. **Если возвращаться к ML-оценке (`V2 A3`):** текущие парные трассы сняты Go-клиентом на loopback (`n=48..60`). Для научно валидного полевого вывода нужны `>= 1000` пар через **реальный Chromium** + `netem` + живой VPS за 3+ дня (но помня, что базовая структурная утечка `dir_only_auc = 1.0` не лечится дешёвым шейпингом).

### Приоритет 3 — Условия для публичного релиза `v9.0` (если проект выйдет за рамки личного)
9. **Независимый внешний криптоаудит (`V2 E8` / `Roadmap §8`):** заморозка wire-формата `v9.0`, трассируемость 1-к-1 `WIRE_FORMAT.md ↔ Go ↔ test_vectors.json ↔ Verifpal/ProVerif/Tamarin`, автоматизация Tamarin (`helix_v76.spthy`) в Docker-скрипте, оценка перехода подписей манифеста с Ed25519 на постквантовые (ориентир: Dovetail ML-DSA `ePrint 2026/3543`).
10. **Экосистема и платформы:** сейчас нет сборок для Linux desktop, macOS и iOS; внешний 32-байтный Reality `SessionID` при прямом подключении (без отдельного PSK/до синхронизации манифеста) ограничен классическим X25519 (зафиксировано в `THREAT_MODEL.md`).

---

## 5. Упорядоченная структура репозитория

```text
aether-helix/
├── SUMMARY.md                      # Этот документ: полная честная сводка статуса, достижений и пробелов
├── README.md                       # Краткий обзор, команды сборки, честный Tier-1/Tier-2 статус
├── CHANGELOG.md                    # Хронология релизов (v8.2.6 -> v8.3.0+)
├── VERSION                         # Единый источник версии (8.3.0)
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

Если цель — **максимальная практическая надёжность для повседневного использования**, логичный порядок действий дальше такой:
1. Попользоваться текущей сборкой (`v8.3.0+` с `tcp_oob` и персистентной памятью сетей) 2–3 дня на Wi-Fi и мобильном LTE, чтобы подтвердить отсутствие зависаний и корректную работу роуминга.
2. Провести **E1** (сравнительный замер на вашем VPS против VLESS+Reality и Hysteria2) и **R3** (реальная проверка `Helix-XHTTP` за Cloudflare/Caddy на случай блокировки IP VPS).
3. Выполнить **E6** (суточный стресс-тест утечек) и **E7** (вынести неиспользуемые носители под build-теги), а затем зафиксировать релизный тег **`v8.3.1`** (или **`v8.4.0`**).
