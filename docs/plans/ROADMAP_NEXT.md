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

## Этап 3 (P1). R0-расширение — Многосетевой и многодневный Open-World DPI-бенчмарк — **ВЫПОЛНЕНО (v8.2.6)**

> **Статус (2026-12-24, v8.2.6):** Завершено и прошло пост-аудит. Собрана и проанализирована 4-дневная многосетевая выборка (`telemetry/r0_stage3_clean_v825_20261224.json`, 11 JSONL-файлов, **3 257** дедуплицированных трасс: `2 575` PC/Wi-Fi + `682` Android/LTE, `3 085` DPI-событий, `2026-12-21..24`, **`0` утечек секретов**).
> - **Честная ревизия методики Open-World ML (`v8.3.0`, §A1/A2/A4):** обязательный негативный контроль B/B (`tools/dpi_adversary/controls.py`) показал, что на полевых трассах Этапа 3 два *обычных* источника (`benign_open_world` сэмплер vs `benign_direct`) разделяются тем же RF с **`ROC-AUC = 1.0000`** (при честном A/A `~0.50`), то есть полевые AUC Этапа 3 **смешаны с происхождением данных (`confounded`)** и не годятся как самостоятельная оценка Helix. Кроме того, на 30–58 негативах в тесте оценки `TPR@1%`/`0.1%` не имеют статистической мощности (`< 3/FPR`) и теперь автоматически помечаются `insufficient_negatives`. При этом **лабораторная утечка реальна и структурна**: последовательность *направлений* записей (даже без размеров и после пропуска первых 20 записей) даёт `AUC = 1.0000` из-за доли мелких клиентских записей (`0.30` vs `0.07` на `bulk_download`). Вывод «пост-рукопожатная ML-неотличимость не достигнута» сохранён.
> - **Операционные фиксы v8.2.4–v8.2.8 по форензике:** IP-pinned DoH/DoT против MSK-IX UDP/53 спуфинга; 8-путевой persistent HTTP/2 `BenignSampler` (в v8.2.6 заменена нестабильная `www.cloudflare.com` [42% таймаутов в РФ] на `www.ubuntu.com`); дифференциация `StallBreaker` (`3 × StallTimeout = 6s` для прогретых ног с `acked/rx > 32/64 KB` vs `2s` для ранней TSPU-шторки); в v8.2.6 включался `OuterPQ: true`, однако полевая форензика v8.2.7 показала дроп 2-сегментных ClientHello (`~1715 B`) на ТСПУ, поэтому с v8.2.7+ по умолчанию используется **1-сегментный Chrome 133 X25519 (`OuterPQ: false`, `525 B <= 1440 B` MSS)** при полном внутреннем постквантовом `HLX9`/`HLXA` + `SPQR v2` (`ML-KEM-768`), а `OuterPQ: true` (`outer_pq=1`) оставлен опциональным с авто-откатом после 2 независимых попыток.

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

## Этап 4 (P1 / R&D). R1 + R2 — Donor-Conditioned Shaper и Causal Classifier-in-the-Loop — **ЗАВЕРШЁН: ЧЕСТНЫЙ ОТРИЦАТЕЛЬНЫЙ РЕЗУЛЬТАТ (v8.2.6)**

> **Статус (2026-12-24, v8.2.6):** Реализован прототип доноро-обусловленного раннего шейпера (`C_sz0 <= 64 B` + дробление ранних клиентских TLS-записей в `earlyClientMaxCell=320`) и честно прогнан на полном 449-потоковом стенде (`telemetry/stage4_v826_eval/v826_honest_dpi_report.json` vs `data_v811/v811_honest_dpi_report.json`):
> - `helix_v811_balanced`: `BWO` `+11.43% → +13.80%`, `WeFDE c2s10` `0.6798 → 0.8097 bit`, `WeFDE s2c10` `0.8004 → 0.8337 bit`, `NetLexicon JS` `0.4559 → 0.5886 bit`, `c2s_burst_mean_recs` `2.92 → 4.41`, `TLS-in-TLS TPR` `43.0% → 40.0%` (минимальный выигрыш), при этом **все ML-модели (`RF`, `HistGBDT`, `MLP`, `1D-CNN`, `LOWO`, `Local-Order CNN`) остались на `ROC-AUC = 1.0000` (`TPR@1%FPR = 100%`)**. Аналогично на `adaptive` (`BWO +12.48% → +14.76%`, `AUC = 1.0`) и `daita_max` (`+188.62% → +202.3%`, `AUC = 1.0`).
> - **Решение по жёсткому правилу приёмки (п. 3 ниже):** шейпер **отклонён и откачен из прод-кода**, чтобы не вносить регрессию `BWO`/`WeFDE`/`NetLexicon` без снижения ML AUC. Отрицательный результат честно зафиксирован в `docs/spec/THREAT_MODEL.md` (согласуется с теоретическим пределом `arXiv:2602.14055` и `arXiv:2612.15765`).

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

## Этап 5 (P2). R7 — Устойчивая ротация SNI и эндпоинтов (Block-A-Mole) — **ВЫПОЛНЕНО И ЗАКРЫТО ПОСЛЕ АУДИТА (`v8.2.6` → `v8.2.8`)**

> **Статус (2026-12-24, v8.2.6 → v8.2.8):** Реализовано и доведено до сквозного соответствия в `v8.2.8` (после ревью `docs/IMPROVEMENT_PLAN.md §4.1`, выявившего, что CLI `user add` и клиентский fallback ранее дописывали весь 28-донорный пул).
> - Общий билдер `core.BuildUserClientConfig` / `core.BuildUserURI` используется и в `Server.BuildUserURI`, и в CLI `aether-server user add|uri` (с поддержкой приватного `-donor-pool` и `-epoch`), выдавая строго `k=8` SNI в URI пользователя.
> - В `ClientEngine.dialSNICandidates` для `MultiUserAuth` строго соблюдается ограничение `k=8` без дописывания остальных 20 SNI из `DefaultDonors`; новые подмножества доставляются только через эпохальную ротацию `SignedServerStatement`.
> - Симулятор цензора на **реальной цепочке `BuildUserURI → ParseURI → dialSNICandidates`** (`TestR7BlockAMolePerUserSNISubsetAndEpochRotation`, `200` пользователей, приватный пул `28` SNI, `k=8`) и `TestBlockAMoleCensorSimulation`: компрометация `m=1` пользователя экспонирует строго `8/28` (`28.6%`) пула и сохраняет **`100.0%` выживаемости честных пользователей** (`m=2`: `100%`, `m=3`: `99%`, `min_k = 43` пользователей/SNI); смена эпохи `1 → 2` восстанавливает `6/8` свежих SNI после 100% выгорания эпохи 1. В `THREAT_MODEL.md` явно зафиксировано, что встроенные 28 `DefaultDonors` публичны, и для реальной секретности пула оператор должен задать приватный `-donor-pool`.
> - Дополнительно в v8.2.6 закрыт трек крипто-гигиены `ePrint 2026/3388`: добавлены негативные ACVP-тесты границы модуля FIPS 203 `q=3329` и implicit rejection (`acvp_mlkem_test.go`, вектор `acvp_mlkem768_negative` в `docs/spec/test_vectors.json`, `0` загрязнений `ReplayCache`).

**Цель:** уйти от единого статического списка из 28 SNI, уязвимого к массовой переборной блокировке, к per-user / per-epoch подмножествам (опора: Block-A-Mole `arXiv:2606.08886`, Snowflake enumeration `2609.12242`).

**Объём работ:**
1. Построить воспроизводимый симулятор цензора (сканирование + блокировка SNI/IP с параметрами из статьи), сравнить общий пул vs per-user подмножества vs эпохальную ротацию через `SignedServerStatement`.
2. Интегрировать детерминированный вывод per-user подмножеств SNI (привязанный к `UserID` + эпохе манифеста) в `pkg/aether/core/server.go` и `pkg/aether/reality/scanner.go`.

**Обязательный пост-аудит 5:**
- Приватность: убедиться, что размер подмножества SNI достаточен (k-анонимность), чтобы по одному SNI нельзя было однозначно выделить отдельного пользователя.
- Надёжность: проверка плавного fallback при выгорании части пула и отсутствие зависаний при переборе SNI.

---

## Этап 6 (P2). R3 — HTTP/2-Native Shaping и DoS-аудит для CDN `Helix-XHTTP` — **ВЫПОЛНЕНО (локальный H2 WAF-прокси, 2026-12-26)**

> **Статус (2026-12-26):** Пройден сквозной E2E-тест `HLXA` + `Authorization: Bearer r4.<b64>` (`1546 B` <= 4 KiB WAF) через TLS 1.3 HTTP/2 reverse-proxy с ротацией эпох `AnonPQKeyRing` (`pkg/aether/xhttp_carrier/r3_proxy_e2e_test.go`, `0` утечек `UserID`), закрыты 3 реальных DoS-ограничения в `xhttp.go` (`upOOOBytes <= defaultMaxPipeBytes`, отброс далёких `seq`, адаптивный `gcLoop`) и устранён 88 MiB timer-heap leak `ReadIdleTimeout = 30s` ([R3-2026-12-26.md](../research/experiments/R3-2026-12-26.md)). Живой прогон через внешний Cloudflare CDN остаётся опциональной проверкой при наличии внешнего домена.

**Цель:** приблизить паттерны DATA-чанков и мультиплексирования `Helix-XHTTP` к реальному браузерному HTTP/2 поверх CDN (опора: `arXiv:2609.05119`).

**Объём работ:**
1. Замерить поведение реального CDN (Cloudflare / Nginx / Caddy) по нормализации H2-фреймов и чанков `packet-up` / `stream-down`.
2. Обновить `pkg/aether/xhttp_carrier/h2wf.go` с опорой на реальные профили H2 DATA-размеров и оценить влияние на MI/TPR/latency/goodput.

**Обязательный пост-аудит 6:**
- E2E-тест через реальный реверс-прокси (Caddy/Nginx/Cloudflare) + проверка R4 Bearer (`r4.<b64>`) на прохождение через WAF/CDN без обрезки заголовков.
- Аудит DoS и буферов (`defaultMaxPostBytes`, `defaultMaxPipeBytes`, `defaultMaxReorderSlots`, отсутствие утечек сессий).

---

## Этап 7 (P2). R9 — Честный локальный DPI-оракул для CircumVolve-lite — **ВЫПОЛНЕНО (2026-12-26)**

> **Статус (2026-12-26):** Реализован локальный loopback Go-оракул `tools/censoremu_eval` (6 сценариев на базе реального `pkg/aether/censoremu`, включая Yota LTE `DropCHWithoutURG` и AWS `FreezeURGAfterBytes`) и подключён по умолчанию (`--oracle censoremu`) в `tools/dpi_adversary/circumvolve.py` с автотестами `tools/dpi_adversary/test_circumvolve_oracle.py`. Строго `127.0.0.1`.

**Цель:** заменить старый mock-оракул в `tools/dpi_adversary/circumvolve.py` на версионированный детерминированный эмулятор (rule-based TSPU/GFW правила + обученные ML-модели из Этапа 3), чтобы поиск параметров обхода опирался на реальные сигналы.

**Обязательный пост-аудит 7:**
- Валидация переносимости найденных стратегий на отложенный день/сеть.
- Проверка этических/правовых ограничений: автоматические пробы строго на собственных стендах/VPS.

---

## Этап 8 (P3 / Pre-Release). Подготовка к независимому внешнему криптоаудиту (v9.0 Freeze) — **PRE-AUDIT ПОДГОТОВЛЕН И ОБНОВЛЁН (2026-12-31)**

> **Статус (2026-12-31):** Подготовлены 1-к-1 матрица трассируемости [docs/spec/TRACEABILITY.md](../spec/TRACEABILITY.md), воспроизводимый Docker-скрипт Tamarin [docs/formal/run_tamarin_docker.sh](../formal/run_tamarin_docker.sh) (подключён в CI `.github/workflows/formal-verify.yml`; расширен до `12` целевых лемм с многоэпоховыми `L8–L10` и `Sanity_Executable_SPQR_Retry_And_Epoch3` по `arXiv:2612.42945`) и суточный soak-аудит утечек `tools/leak_audit/soak_e6_test.go` (`-e6-soak=24h`, `1.42M` сессий, `deltaG=+0`, `deltaHeap=+0.20 MiB`, [E6-2026-12-26.md](../research/experiments/E6-2026-12-26.md)).
> - **Обновление плана v9.0 по итогам Week-52 research (24–31 дек 2026):** из-за решения NIST/ODNI/ONCD/NSA/CISA (`2026-12-30`) о немедленной депрекации `<384`-бит ECC (`Ed25519`) с запретом после **`2027-12-31`**, миграция `SignedServerStatement` на композитные **`Ed25519 + ML-DSA`** перенесена на **2027 Q1–Q2**. SNARK-агрегация **`Dovetail` (`ePrint 2026/3543`, ~103–114 KB) отклонена** для кворума `<= 16` свидетелей (превышает лимит `maxCtrlExtManifestPayload = 12 KiB` в `conflux.go:57`); целевые варианты v9.0 — чанкованный `CmdManifestChunk` для 3–5 композитных подписей (`draft-ietf-sshm-composite-sigs-04`) или одноподписной стандартный пороговый FIPS 204 `ML-DSA` (`Sieve`, `ePrint 2026/3562`, `2.4–3.3 KB`, влезает в `12 KiB`), с unsigned hash-only `ChainLinks` под подписанной головой (`arXiv:2612.48789`), hedged-подписью (`ePrint 2026/3504`) и жёсткой заморозкой `HQC v5.1` (`HQCPreFIPS207Frozen = true`).

**Цель:** перевести проект из статуса «личный исследовательский протокол» в состояние, пригодное для сторонней профессиональной проверки безопасности.

**Объём работ:**
1. Заморозить wire-формат v9.0 (убрать оставшиеся legacy-совместимости `HLXA`/`HLR6` grace и `manifestWitnessMessage` v1, если они больше не нужны в проде, либо явно изолировать их за версионными флагами).
2. Проверить 100% трассируемость: каждый криптопримитив в `docs/spec/WIRE_FORMAT.md` ↔ конкретная функция в Go ↔ тест-вектор в `docs/spec/test_vectors.json` ↔ запрос в Verifpal/ProVerif/Tamarin.
3. Перевести подписи `SignedServerStatement` / `WitnessSig` с чистого Ed25519 на композитные `Ed25519 + ML-DSA` (**2027 Q1–Q2**, до дедлайна NIST `2027-12-31`): либо чанкованный `CmdManifest` (`<= 64 KiB`) для 3–5 ко-подписантов, либо пороговый немодифицированный FIPS 204 `ML-DSA` (`Sieve`, `2.4–3.3 KB` в пределах `12 KiB`, см. `WIRE_FORMAT.md` §6). Falcon/FN-DSA (`ePrint 2026/3703`) и `HQC v5.1` (`arXiv:2612.45071`, `ePrint 2026/3689`) остаются под явным запретом.
4. Держать Tamarin (`helix_v76.spthy`, `12` лемм, включая `L8–L10`) в CI (`formal-verify.yml`) и опционально добавить вычислительное доказательство CryptoVerif (`arXiv:2612.41413`) для комбайнера `HLX9`/`HLXB` + `CTX`.
5. Провести длительный стресс-тест памяти/горутин (`24h` — **выполнено в E6 2026-12-26/30**, повторить перед релизным замораживанием v9.0).
6. Опубликовать reproducibility-пакет (версия Go, Python, Verifpal, ProVerif, Tamarin digest, чек-суммы артефактов, список открытых допущений в `THREAT_MODEL.md`).

---

## Этап 9 (P0 + P1 / v8.4). Закрытие лага E1, Chrome 133 H2/uTLS паритет и Week-52 Hardening — **ВЫПОЛНЕНО И ПРОШЛО АУДИТ (2026-12-31)**

> **Статус (2026-12-31):** Реализованы все пункты P0 + P1 по итогам недельного исследования 24–31 декабря 2026, проведена независимая адверсарная верификация (`ver-p0p1`) и закрыты все 9 найденных замечаний (`MF-1..MF-9`):
> - **P0-1 (`pkg/aether/conflux`):** защита `legBBRv3` от app-limited малых ответов и подпороговых пауз пейсинга при сохранении измерения на медленных 2–10 Mbps LTE (`MF-1`) и адаптации вниз при падении канала 100→10 Mbps (`MF-2`); `bbrv3WANInitBulk = 1 MiB`, desktop `defaultStreamReceiveWindow = 4 MiB` (`LowMemoryMode = 2 MiB`); исключение `cmdSYN`/`cmdSYNData` и разнородных носителей из `LW-MTS` (`max(2.5*minRTT, minRTT+50ms)`); фазозависимый `B2` ACK (`64 KiB`/`30 ms` в `BBRStartup` → `clamp(minCwnd/16, 64..256 KiB)`/`90 ms` в steady state); склейка буферизованных `cmdDATA` в `pendingOut` без утечек `PooledBuf`.
> - **P0-2 (`pkg/aether/reality`, `pkg/aether/xhttp_carrier`, `tools/dpi_adversary/capture/handshake.go`):** включён пропущенный `DynamicRecordSizingDisabled: true` в `xhttp.go:1330`; добавлена обёртка `reality.WrapNoCloseNotify` (подавление `alertCloseNotify` на закрытии uTLS-соединений с сохранением `EKM`/`IsOuterPQConn`/`ConnectionState`).
> - **P1-1 (`pkg/aether/h2connect`, `pkg/aether/xhttp_carrier`):** кастомный `chromeH2RoundTripper` в `xhttp_carrier` (Chrome 133 `SETTINGS 1:65536;2:0;4:6291456;6:262144`, `WINDOW_UPDATE 15663105`, отдельный 87B TLS-префейс, порядок `m,a,s,p`, строгая сериализация возрастающих `StreamID`, защита от non-final `HEADERS` DoS и post-`RST_STREAM` `DATA`), плюс Chromium `5 s` буферизация малых `WINDOW_UPDATE` и `prefacePing()` (`10 s`/`10 s`, `0` idle-PING) в обоих H2-носителях.
> - **P1-2 (`cmd/aether-pc`, `tools/package_windows.ps1`):** диагностика внешнего `wintun.dll` + deprecation-предупреждение встроенного `memmod` + скрипт пакетирования с проверкой Authenticode и SHA-256 перед переходом на `sing-tun > v0.9.6`.
> - **P1-4 (`pkg/aether/helix_crypto/kem_agility.go`):** жёсткая заморозка `HQCPreFIPS207Frozen = true` (`ErrHQCFrozenPreFIPS207`) в продакшн-коде без экспортируемых обходных хелперов (`MF-8`).
> - **P1-5 (`docs/formal/helix_v76.spthy`, `run_tamarin_docker.sh`, `README.md`):** ациклические переходы SPQR abort/retry и `ep2 → ep3`, `L8–L10` (`pqn://`) + `Sanity_Executable_SPQR_Retry_And_Epoch3` (`MF-9`, `12` лемм в CI).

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
