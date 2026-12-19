# Aether-Helix — План следующих целей после R6 и R4-wire (v8.2.0+)

Этот документ фиксирует **строго упорядоченную последовательность целей** после завершения:
- **P0** (стабилизация CI, флагов, документации и артефактов v8.1.1),
- **R4 + R4-wire** (`AnonPQKeyRing`, 1-RTT `HLXA`, `Helix-XHTTP` `Authorization: Bearer r4.<b64>`, 6-часовая авторотация с затиранием ключей, доказательство в Verifpal 1.6.9 при `phase[1]` CRQC + `leaks sk_s`),
- **R6** (пакетный Gilbert-Elliott + FIFO эмулятор, эмпирически выведенный `CrossoverLossThreshold = 0.030`, переобученный 6→16→3 `rlcc`, 10s оконный `minRTT` под хэндоверы Wi-Fi ↔ LTE, 2000-кейсовый property-тест Safety Shield).

> **Главный принцип:** каждый этап ниже считается завершённым **только после прохождения обязательного пост-аудита** (раздел «Обязательный чек-лист пост-аудита» в конце документа) и обновления спецификаций/отчётов. Никаких новых «paper-named» модулей без воспроизводимого эксперимента и честных метрик.

---

## Этап 1 (P1). R5 — Hash-Chain и Witness Transparency для `SignedServerStatement` — **ВЫПОЛНЕНО (v8.2.1)**

> **Статус (2026-12-20):** Реализовано и прошло пост-аудит. В `pkg/aether/helix_crypto/manifest.go`, `pkg/aether/core/server.go` и `pkg/aether/core/failover.go` добавлены `prev_hash` (`ManifestPayloadHash`), детектор split-view (`ErrManifestEquivocation`), строгая проверка цепочки (`ErrManifestChainBroken`) и дедуплицированный кворум независимых Ed25519-свидетелей (`<= 16`, `ErrManifestWitnessQuorum`). Пост-аудит пройден: `TestR5*`, golden-вектор `signed_manifest_chain`, `FuzzUnmarshalSignedStatement` (включён в `go-ci.yml`) и обновлённая Verifpal-модель `helix_v81_akem_manifest.vp` с принципалом `Witness` (`6/6 PASS`).

**Цель:** защитить автообновление пула серверов, SNI и `AnonPQEK` (`CmdManifest 0x0E`) от split-view / equivocation и отката со стороны скомпрометированного узла (по мотивам Swell, IACR ePrint 2026/2924).

**Объём работ:**
1. Расширить `ServerManifest` (`pkg/aether/helix_crypto/manifest.go`) опциональными (`omitempty`) полями `prev_manifest_hash` (32B BLAKE3 от канонического `Payload` предыдущей эпохи) и `witness_sigs` (опциональные Ed25519-подписи независимых свидетелей).
2. Сохранять на сервере и клиенте последний подтверждённый `(epoch, manifest_hash)` с персистентной проверкой непрерывности цепочки; отклонять вилки (`epoch` совпал, хэш разный) и откаты.
3. Добавить golden-вектор цепочки манифестов в `docs/spec/test_vectors.json` и unit/интеграционные тесты атак (rollback, equivocation, подмена `AnonPQEK` через ветвление).

**Обязательный пост-аудит 1:**
- Крипто/формальный: обновить `docs/formal/helix_v81_akem_manifest.vp` под hash-chain и прогнать все 6 моделей Verifpal 1.6.9 (`30/30+ PASS`) + ProVerif.
- Парсер/DoS: добавить fuzz-тест `UnmarshalSignedStatement` / `VerifySignedManifest` на граничные размеры и повреждённые цепочки.
- Совместимость: убедиться, что старые клиенты `v8.2.0` без проверки hash-chain не ломаются при плавном обновлении сервера.

---

## Этап 2 (P1). R8 — Матрица `TLSident` / Reality Parity как автоматический CI-гейт — **ВЫПОЛНЕНО (v8.2.1)**

> **Статус (2026-12-20):** Реализовано и прошло пост-аудит. Создана детерминированная 5-стековая матрица (`tlsident_matrix.go`, `tlsident_matrix_test.go`, `tlsident_matrix_v821.json`), в ходе тестирования выявлены и исправлены 2 реальных дефекта паритета в `parity.go` (преждевременный `postCF` при HelloRetryRequest и 34B HRR-утечка `CurvePreferencesForProfile` на P-256-донорах), добавлена авто-отбраковка несовместимых доноров в `DonorPool` (`scanner.go`). Подключены PR-гейт (`go-ci.yml`, `ci_stealth_gate.py --check-tlsident`) и ночной live-гейт (`.github/workflows/tlsident-nightly.yml`). Пост-аудит пройден: `5/5` оффлайн-стеков (`0B` diff, `0` алертов, `0` утечек горутин после 50 пробов) и `5/5` живых публичных доноров `DefaultDonors` PASS.

**Цель:** гарантировать, что активный сканер (TLSident, `arXiv:2612.18289`) не отличает аутентифицированный поток от fallback-потока и не отличает наш сервер от живого донора при смене SNI/доноров.

**Объём работ:**
1. Расширить `pkg/aether/reality/parity.go` и `tlsident_test.go` на матрицу доноров разных TLS-стеков (Cloudflare, BoringSSL, OpenSSL/nginx, Go/Caddy) и проверку расширений (`ALPS 17613`, `X25519MLKEM768`, `ServerHello` diff = `0 B`, `JA4S`, поведение при аномальных ClientHello/ошибках).
2. Добавить в `.github/workflows/` отдельную nightly / `workflow_dispatch` джобу live-паритета (`python tools/ci_stealth_gate.py`) + кэшированный детерминированный набор векторов в обязательном PR-CI.
3. Добавить автоматическое отбраковывание доноров из пула 28 SNI, у которых нарушился 0B `ServerHello` / `JA4S` паритет.

**Обязательный пост-аудит 2:**
- Активный пробинг: `0` локальных TLS-алертов, `0 B` diff `ServerHello`, точное совпадение `JA4S` auth vs fallback на всей матрице.
- Производительность: отсутствие регрессии времени рукопожатия Reality (`docs/BENCHMARKS.md`).
- Утечки: проверка `tools/leak_audit` на утечку горутин/сокетов при массовых probe-отказах и splice-обрывах.

---

## Этап 3 (P1). R0-расширение — Многосетевой и многодневный Open-World DPI-бенчмарк — **СБОР ДАННЫХ (v8.2.2)**

> **Статус (2026-12-20):** Реализованы и развёрнуты модули полевого сбора данных `pkg/aether/telemetry` (zero-payload `TapConn`, ежедневная ротация с лимитом диска, солёный `peer_hash` на VPS, анонимизированный `benign_direct` с `KeepSNI=false`, фоновый `BenignSampler` по Chrome 133 + HTTP/2, трекинг `wifi`/`cellular`/`ethernet` на Android и Windows) + скрипт анализа `tools/dpi_adversary/analyze_field_r0.py` (cross-day, cross-network, open-world PR@0.1%/1% FPR, 500x bootstrap CI, DPI-форензика). Идёт 2–3-дневный полевой сбор данных на VPS, ПК и Android перед выполнением финального анализа и Пост-аудита 3.

**Цель:** устранить главное методическое ограничение текущего отчёта `data_v811` (сбор на `127.0.0.1` за один день) и получить честный baseline перед попытками улучшить anti-ML (опора: `arXiv:2610.17961`, `2611.06290`).

**Объём работ:**
1. Собрать matched-трассы **через реальный VPS** (домашний Wi-Fi + мобильный LTE) минимум за **2–3 разных дня** с открытым фоном (open-world benign HTTPS с реальных сайтов, а не только локальный H2-сервер).
2. Добавить в `tools/dpi_adversary/eval_v811_matched.py` строгие сплиты:
   - train на дне 1 → test на дне 2–3 (cross-day),
   - train на Wi-Fi → test на LTE (cross-network),
   - open-world precision/recall при `FPR <= 0.1%` и `1%`, доверительные интервалы (bootstrap CI).
3. Проверить shortcut-фичи (длина первого рекорда, TTL/MTU-артефакты, IAT) и зафиксировать честные SHA-256 хэши датасета + команды воспроизведения.

**Обязательный пост-аудит 3:**
- Методический аудит утечек данных (нет пересечения сессий/дней между train и test).
- Проверка гигиены репозитория: никаких сырых `.key`, `.tls`, `.rsa`, IP/токенов пользователей в артефактах.

---

## Этап 4 (P1 / R&D). R1 + R2 — Donor-Conditioned Shaper и Causal Classifier-in-the-Loop

**Цель:** проверить на реальных данных (из Этапа 3), можно ли измеримо снизить Tier-2 ML AUC (`RF`, `HistGBDT`, `1D-CNN`, `Local-Order CNN`, `NetLexicon`) при ограниченном оверхеде `BWO <= 25–35%` (опора: CenShaper `2611.31016`, Adaptive Traffic Camouflage `2609.25787`).

**Объём работ:**
1. **R1 (Donor-Conditioned):** собирать реальные эмпирические распределения размеров TLS-рекордов и IAT выбранного донора (а не зашитые константы), профилировать раннее окно `HLX9`/`HLC9` + первые 20 записей.
2. **R2 (Causal Closed-Loop):** заменить эвристический бюджет в `pkg/aether/morph/causal_mobile.go` и `netguise_early.go` на реальную оптимизацию против held-out классификаторов (`RF` + `Local-Order CNN`) с жёстким бюджетом `BWO` и батареи.
3. **Жёсткое правило приёмки:** новый шейпер попадает в продакшн **только если** снижает held-out cross-day/cross-network AUC и WeFDE MI на реальных трассах при приемлемой задержке. Если AUC не падает — зафиксировать отрицательный результат честно в `THREAT_MODEL.md` и не усложнять прод-код.

**Обязательный пост-аудит 4:**
- Честный прогон `eval_v811_matched.py` (включая cross-day и `Local-Order CNN`) + `ci_stealth_gate.py`.
- Аудит производительности: замер throughput, p95 latency и CPU/RAM на Windows и Android (без возврата к `+188%` оверхеду уровня `daita-max`).
- Код-аудит: zero-alloc / bounded-buffer проверка в `pkg/aether/morph` и `helix_crypto/slot_pacer.go`.

---

## Этап 5 (P2). R7 — Устойчивая ротация SNI и эндпоинтов (Block-A-Mole)

**Цель:** уйти от единого статического списка из 28 SNI, уязвимого к массовой переборной блокировке, к per-user / per-epoch подмножествам (опора: Block-A-Mole `arXiv:2606.08886`, Snowflake enumeration `2609.12242`).

**Объём работ:**
1. Построить воспроизводимый симулятор цензора (сканирование + блокировка SNI/IP с параметрами из статьи), сравнить общий пул vs per-user подмножества vs эпохальную ротацию через `SignedServerStatement`.
2. Интегрировать детерминированный вывод per-user подмножеств SNI (привязанный к `UserID` + эпохе манифеста) в `pkg/aether/core/server.go` и `pkg/aether/reality/scanner.go`.

**Обязательный пост-аудит 5:**
- Приватность: убедиться, что размер подмножества SNI достаточен (k-анонимность), чтобы по одному SNI нельзя было однозначно выделить отдельного пользователя.
- Надёжность: проверка плавного fallback при выгорании части пула и отсутствие зависаний при переборе SNI.

---

## Этап 6 (P2). R3 — HTTP/2-Native Shaping для CDN `Helix-XHTTP`

**Цель:** приблизить паттерны DATA-чанков и мультиплексирования `Helix-XHTTP` к реальному браузерному HTTP/2 поверх CDN (опора: `arXiv:2609.05119`).

**Объём работ:**
1. Замерить поведение реального CDN (Cloudflare / Nginx / Caddy) по нормализации H2-фреймов и чанков `packet-up` / `stream-down`.
2. Обновить `pkg/aether/xhttp_carrier/h2wf.go` с опорой на реальные профили H2 DATA-размеров и оценить влияние на MI/TPR/latency/goodput.

**Обязательный пост-аудит 6:**
- E2E-тест через реальный реверс-прокси (Caddy/Nginx/Cloudflare) + проверка R4 Bearer (`r4.<b64>`) на прохождение через WAF/CDN без обрезки заголовков.
- Аудит DoS и буферов (`defaultMaxPostBytes`, `defaultMaxPipeBytes`, `defaultMaxReorderSlots`, отсутствие утечек сессий).

---

## Этап 7 (P2). R9 — Честный локальный DPI-оракул для CircumVolve-lite

**Цель:** заменить старый mock-оракул в `tools/dpi_adversary/circumvolve.py` на версионированный детерминированный эмулятор (rule-based TSPU/GFW правила + обученные ML-модели из Этапа 3), чтобы поиск параметров обхода опирался на реальные сигналы.

**Обязательный пост-аудит 7:**
- Валидация переносимости найденных стратегий на отложенный день/сеть.
- Проверка этических/правовых ограничений: автоматические пробы строго на собственных стендах/VPS.

---

## Этап 8 (P3 / Pre-Release). Подготовка к независимому внешнему криптоаудиту (v9.0 Freeze)

**Цель:** перевести проект из статуса «личный исследовательский протокол» в состояние, пригодное для сторонней профессиональной проверки безопасности.

**Объём работ:**
1. Заморозить wire-формат v9.0 (убрать оставшиеся legacy-совместимости, если они больше не нужны в проде, либо явно изолировать их за версионными флагами).
2. Проверить 100% трассируемость: каждый криптопримитив в `docs/spec/WIRE_FORMAT.md` ↔ конкретная функция в Go ↔ тест-вектор в `docs/spec/test_vectors.json` ↔ запрос в Verifpal/ProVerif/Tamarin.
3. Подключить Tamarin (`helix_v76.spthy`) в воспроизводимый Docker-скрипт аудита.
4. Провести длительный стресс-тест памяти/горутин (`24h` под смешанной нагрузкой TCP+UDP+XHTTP+ротация эпох `AnonPQKeyRing`+ревокация пользователей) с профилями `pprof` и `tools/leak_audit`.
5. Опубликовать reproducibility-пакет (версия Go, Python, Verifpal, ProVerif, чек-суммы артефактов, список открытых допущений в `THREAT_MODEL.md`).

---

## Обязательный чек-лист пост-аудита (выполняется после КАЖДОГО этапа)

Перед любым коммитом, пушем и выкаткой на VPS/смартфон необходимо пройти все 6 пунктов:

1. **Криптография и PQLint (`ePrint 2026/3182`):**
   - Нет ручных примитивов — только `stdlib` / `x/crypto` / `blake3`.
   - Явное length-prefixed связывание всех общих секретов, открытых ключей, шифртекстов и транскрипта.
   - Constant-time проверка нулевых секретов и MAC-тегов; `defer wipe(...)` на промежуточных ключах/масках/сидах.
   - `ReplayCache` обновляется строго **после** успешной аутентификации (`AUD-04`).
   - Обновлены `docs/spec/WIRE_FORMAT.md`, `docs/spec/THREAT_MODEL.md`, `docs/spec/test_vectors.json` (`TestSpecGoldenVectors`).
2. **Формальная верификация:**
   - Прогнаны все 6+ моделей **Verifpal 1.6.9** (`--fail-on-attack --result-code`) и при изменении протокола обновлена соответствующая `.vp`/`.pv` модель + `docs/formal/README.md`.
3. **Код, память, гонки и DoS-поверхность:**
   - `go vet ./pkg/... ./cmd/...` и `go test -run '^$' ./tools/...`.
   - `go test -race -p=1 -count=1 ./pkg/... ./cmd/...`.
   - Проверена очистка всех ресурсов/горутин/ключей на error-путях и в `Close()`.
   - Проверены жёсткие лимиты длины до аллокации памяти на всех pre-auth парсерах + прогон всех fuzz-целей (`FuzzHelixFrameDecode`, `FuzzSPQRShardDecode`, `FuzzPQMaskedIdentityUnmarshal`, `FuzzParseClientHello`, `FuzzVerifySessionID`).
4. **Кросс-сборка и уязвимости зависимостей:**
   - Успешная сборка `linux/amd64` (`aether-server`), `windows/amd64` (`aether-pc`), `linux/arm64` (`-tags with_gvisor`, `aether-android-core`).
   - Проверка `govulncheck` (в CI или локально).
5. **Скрытность и честность метрик:**
   - `python tools/ci_stealth_gate.py --static-only` и `python tools/ci_stealth_gate.py` (Tier-1 PASS; Tier-2 честно отражает реальные замеры без преувеличений).
   - Обновлены разделы статусов в `docs/research/landscape-2026-12.md` и `README.md`.
6. **Гигиена и безопасная выкатка:**
   - В рабочем дереве и коммите `0` секретных/ключевых файлов (`*.key`, `*.pem`, `*.rsa`, `*.tls`, `users.json`, `.env`, live-токены).
   - Перед заменой бинарника на VPS проверены флаги `/etc/systemd/system/aether-server.service`, сделан бэкап предыдущего бинарника, сторонние контейнеры на сервере не затронуты.
