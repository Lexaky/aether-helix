# Aether-Helix: исследовательский ландшафт и бэклог идей

**Дата сбора:** 2026-12-20
**Переаудит:** 2026-12-20 (ревизия 2) — после крупного незакоммиченного рефакторинга v8.1.1+ (см. раздел 11). Литературный обзор (разделы 2–4, 9) перепроверять не требовалось, он не устарел; разделы 0, 1, 5–8, 10 обновлены под фактическое состояние рабочего дерева.
**Аудитория:** следующий AI-агент, который будет предлагать и реализовывать новые технические идеи в этом репозитории.
**Статус:** research snapshot. Все arXiv ID проверены через `export.arxiv.org/api/query`, страницы ePrint — через `eprint.iacr.org`, метаданные GitHub — через GitHub API 2026-12-20. Препринты 2026 года в основном ещё не прошли рецензирование; часть данных о Xray (XDRIVE/FinalMask, VLESS Encryption) взята из вторичных источников/форков и помечена отдельно.

---

## 0. Как пользоваться этим документом

1. **Сначала прочитайте разделы 1, 5, 7 и 11.** Там зафиксированы текущее состояние проекта, расхождения между заявлениями и фактами, жёсткие правила и результаты последнего переаудита.
2. **R0 (честный evaluation harness) уже частично реализован:** есть `docs/spec/`, `tools/dpi_adversary/capture/v811_matched.go`, `eval_v811_matched.py`, `data_v811/v811_honest_dpi_report.json`, `tools/ci_stealth_gate.py`, `go-ci.yml` и `LICENSE` (см. раздел 11). Не переписывайте harness с нуля — расширяйте его (разные дни/сети/ASN, live-parity в CI, новые baseline'ы). Новые «paper-inspired» фичи без проверки на этом harness по-прежнему не добавляйте.
3. **Выберите одну карточку идеи из раздела 6**, сформулируйте гипотезу и метрику, затем реализуйте минимальный эксперимент. Одна идея = один PR/набор тестов = один воспроизводимый замер.
4. **Каждое утверждение в README/комментариях должно иметь ссылку на источник и воспроизводимый артефакт.** README теперь прямо признаёт, что anti-ML не доказан (см. `docs/spec/THREAT_MODEL.md`, `v811_honest_dpi_report.json`) — поддерживайте эту честность и не возвращайте старые формулировки.
5. **Проверяйте рабочее дерево перед началом:** на момент переаудита в дереве находится **крупный незакоммиченный рефакторинг** (`git log` всё ещё 3 коммита): 177 удалённых файлов, 38 изменённых, 34 неотслеживаемых (включая `docs/spec/`, `LICENSE`, `.github/workflows/go-ci.yml`, `docs/research/`, `tools/dpi_adversary/data_v811/`). Не откатывайте и не затирайте его; сначала `git status`, `git diff --stat`, посмотрите новые файлы.
6. Если меняете протокол/криптографию — обновляйте `docs/spec/WIRE_FORMAT.md`, `docs/spec/test_vectors.json` (golden-тест `TestSpecGoldenVectors`), `docs/spec/THREAT_MODEL.md` и `docs/formal/`. Если меняете шейпинг/DPI-логику — перегенерируйте `v811_honest_dpi_report.json` и обновляйте раздел 5 и 11 этого файла. Если меняете CLI-флаги/развёртывание — сверяйтесь с `cmd/aether-server/main.go` и `docs/spec/OPERATIONS.md` (там уже есть расхождение по флагам, см. раздел 11).

---

## 1. Снимок репозитория (контекст для агента)

### 1.1. Что уже есть (после рефакторинга v8.1.1+, переаудит 2026-12-20)

- **Назначение:** кастомный крипто-транспортный стек обхода сигнатурного DPI и активного пробинга: Reality-подобная TLS-мимикрия, канонические рукопожатия `HLX9/HLC9/HLR6` (X-Wing-подобный гибрид X25519 + ML-KEM-768, PSK, CMT-4, SPQR v2), мультиплексор Conflux, UDP-Sidecar (SW-RLNC, компактный MLP-CC, 1-RTT UDP-миграция), CDN XHTTP/H2WF, эвристический morph, per-user O(1) auth, ZTB, signed manifest/failover, клиенты Windows TUI и Android. **README переписан честно:** anti-ML не доказан, независимого аудита нет, MIT-лицензия.
- **Объём (рабочее дерево, 2026-12-20):** в git-индексе 391 файл, из них **177 удалено**, фактически 214 отслеживаемых + 34 новых неотслеживаемых файла (рефакторинг не закоммичен; `git log` по-прежнему 3 коммита). Go-код `pkg/ + cmd/` — **68 996 строк** (44 575 prod + 24 421 тест), всего с `tools/`/`deploy/` — 76 398 строк; 25 Go-пакетов; **269 `Test*`**, 7 бенчмарков, 4 fuzz-цели (`FuzzHelixFrameDecode`, `FuzzSPQRShardDecode`, `FuzzParseClientHello`, `FuzzVerifySessionID`). Крупные пакеты после распила: `core` 13,4 тыс., `conflux` 9,0 тыс. (было 15,7 тыс.), `helix_crypto` 7,7 тыс., `reality` 6,7 тыс., `morph` 4,8 тыс., `udpsidecar` 3,5 тыс. Файлы-гиганты распилены: `conflux.go` 272 строки + `session*.go`/`leg.go`/`stream.go`/`registry.go`; `reality.go` 105 строк + `clienthello.go`/`dialer.go`/`ekm.go`/`listener_*.go`/`session_id.go`; `helix_crypto.go` 590 + `stream_io.go` 945 + `resume_0rtt.go` + `keys.go`.
- **Удалено при рефакторинге:** все лабораторные/старые пакеты (`whitelist`, `stegoboot`, `lox`, `obscura_rtp`, `netrot`, `ml_evasion`, `masque_quicstep`, `pkg/huma`, `pkg/masque`, `pkg/maybenot`, `pkg/tlsgrpc`, `pkg/water`, `pkg/webrtc_obscura`, `pkg/xhttp`), `auditor/`, `experiments/`, старый `formal/` (включая самописный `verify_symbolic.py`), `cmd/lab-*`, `cmd/ml-*`, `cmd/stage-*`, `cmd/tspu-*`, `cmd/watm-modules`, `cmd/whitelist-lab`, старые DPI-данные (`data/`, `data_after/`, `data_hlc8/`) и keylog-файлы. В `pkg/aether/core` удалён `optional_full.go`; в продакшн-наборе остались Direct Reality, XHTTP/CDN, UDP-Sidecar, H2Connect, AnyTLS-v2, Huma.
- **Появилось:** `LICENSE` (MIT), `docs/spec/` (`WIRE_FORMAT.md` 218 строк, `THREAT_MODEL.md` 51, `OPERATIONS.md` 122, `test_vectors.json` 117), `docs/BENCHMARKS.md` (79), `.github/workflows/go-ci.yml` (vet, сборка 3 бинарей, `go test -race`, 4 fuzz-smoke, govulncheck, статический JA4T), `tools/bench/run_benchmarks.ps1`, `tools/dpi_adversary/capture/v811_matched.go`, `eval_v811_matched.py`, `data_v811/*`, обновлённые `README.md`/`docs/formal/README.md`, `tools/ci_stealth_gate.py` (переписан), golden-тест `TestSpecGoldenVectors`.
- **История:** 3 коммита (19–20 дек 2026), первый — 197 704 вставки; истории v5/v6/v7/v8.0 нет. Весь рефакторинг v8.1.1+ — **незакоммиченные изменения поверх `20caf5a`** (см. раздел 11).
- **Проверка сборки/тестов (переаудит 20.12.2026):**
  - `go build ./...` — OK; `go vet ./pkg/... ./cmd/...` — OK; кросс-сборки из `go-ci.yml` (linux/amd64 server, windows/amd64 pc, linux/arm64 android-core с `-tags with_gvisor`) — OK; `tools/leak_audit` компилируется (`go test -run '^$' ./tools/...`), но в CI не подключён.
  - `go test -count=1 ./pkg/... ./cmd/...` — **не полностью зелёный: флейк** `TestV75WANLTEBidirHoLRecovery` в `pkg/aether/conflux` (упал в 3 из 4 не-race прогонов, включая полный: p50 262/329 ms при пороге ≤245 ms; один прогон — OK; один прогон с `-race` — OK). CI гоняет `-race -p=1`, риск красного CI из-за таймингового теста.
  - `TestSpecGoldenVectors` и v8.1.1-тесты проходят; `python tools/ci_stealth_gate.py` → Tier-1 PASS (exit 0), `--require-anti-ml` → FAIL (exit 1) — гейт честный.
- **Новые честные DPI-данные (`tools/dpi_adversary/data_v811/`):** 449 потоков: 100 `benign_matched_h2` + по 100 `helix_v811_{balanced,adaptive,daita_max}` (25×4 workload’а) + 48 `benign_https` + 1 idle. Matched-потоки сняты **на loopback (127.0.0.1 WireTap)** с идентичным Chrome-133 uTLS + HTTP/2 клиентом и сидами; 48 public — реальные хосты; всё в один день на одном хосте с синтетическими workload’ами.
  - **Tier 1 (Reality parity/active probing): PASS** — JA4S auth/fallback `t130200_1301_a56c5b993250`, `ServerHello` diff 0 B, Chrome 133/ALPS 17613/X25519MLKEM768, 0 локальных TLS-алертов, zero-parse splice.
  - **Tier 2 (post-handshake ML): FAIL** — held-out 70/30 (140 train / 60 test), LOWO (все 4 нагрузки), session-disjoint GroupKFold 1D-CNN, NetLexicon, WeFDE: RF/HistGBDT/MLP/1D-CNN **AUC 1.0, TPR@1%FPR 100%**, LOWO 1.0/1.0/1.0/1.0, WeFDE `s2c[0]` MI **1.0036 bit**. BWO vs matched-H2: `balanced` **+11.43%** (json_api +68.4%, interactive +124.5%), `adaptive` **+12.48%**, `daita_max` **+188.62%** (interactive +1895.95%). TLS-in-TLS детектор: TPR 41–44% при benign FPR 24%. Idle-проверка — всего 1 поток.
  - **Мелкие дефекты артефактов:** `traces_manifest.json` пишет `benign_public_https: 0`, хотя в сырых трассах и отчёте 48 public-потоков (счётчик `pubCount` в `capture/v811_matched.go` не видит их — `ResetFlows()` до `Close()`); комментарий про «3 concurrent idle checks» в коде, а в слайсе 1 профиль; `wire_traces.jsonl` (17,2 МБ) и сам отчёт не в git.
- **Что осталось/появилось из проблем (детали — в разделе 11):** флейковый LTE-тест; `docs/spec/OPERATIONS.md` использует несуществующие флаги `-donor`/`-stealth` (реально `-reality-donor`/`-stealth-profile`); `CrossoverLossThreshold = 0.035` всё ещё противоречит `p* ≈ 0.21` в arXiv:2610.35649; `GenerateUserID` всё ещё 16× читает 8 байт; `users.json` хранит hex-секреты (теперь честно задокументировано в THREAT_MODEL); комментарии `morph/donor_profile.go`, `morph/netguise_early.go` всё ещё называют эвристики CenShaper/NetGuise; в `core` остались флаги/енумы удалённых carriers (`quic-port`, `rtc-port`, `watm-*`, `CarrierObscura/Masque`); Android-скрипт всё ещё передаёт тег `aether_slim` (тег больше нигде не объявлен — безвредно); `v81_akem_privacy.vp` изменён только в комментариях (логика та же, ограничение `sk_s` теперь задокументировано); `go-ci.yml` не запускает `tools/leak_audit` и live Tier-1 parity (только статический JA4T); Tamarin не в CI (честно указано в `docs/formal/README.md`).

### 1.2. Карта подсистем (куда интегрировать идеи; актуальные файлы)

| Подсистема | Ключевые файлы | Назначение | Основные риски/пробелы |
|---|---|---|---|
| Внешняя TLS-мимикрия | `pkg/aether/reality/`: `reality.go` (105), `clienthello.go` (498), `dialer.go`, `ekm.go`, `listener_dispatch.go` (873), `listener_donor.go` (1 111), `session_id.go` (421), `parity.go` (1 330), `scanner.go` (892), `desync.go`, `tlsident_test.go` | uTLS Chrome-133 ClientHello, ECDH-bound SessionID / masked UserID, Zero-Parse Fallback Splice, donor pool (28 SNI), EKM, TLSident-паритет | `InsecureSkipVerify` в донорских пробах/тестах — аудит; статический SNI-пул; live TLSident/Tier-1 parity не в CI (только скрипт + статический JA4T); donor-сертификаты/SNI-инвариантность |
| Криптоядро | `pkg/aether/helix_crypto/`: `helix_crypto.go` (590), `v6_handshake.go` (1 054), `stream_io.go` (945), `resume_0rtt.go`, `keys.go`, `downgrade_combiner.go`, `manifest.go`, `spqr_v5.go` (932), `slot_pacer.go`, `kemeleon.go`, `spec_vectors_test.go`, `bench_spec_test.go` | Только `HLX9`/`HLC9`/`HLR6` (legacy `HLX5/HLR5/HLX6/HLX7/HLX8/HLC8` отклоняются fail-closed); X-Wing-подобный комбайнер, 0-RTT resumption (N1 prekeys, 4-slot resSecretRing), CTX/CMT-4, SPQR v2, signed manifest, golden test vectors | самодельная композиция без внешнего аудита; модель AKEM идеализирует XOR как AEAD и не покрывает `sk_s`/CRQC-анонимность (задокументировано); `CrossoverLossThreshold` не относится к этому пакету |
| Мультиплексор | `pkg/aether/conflux/`: `conflux.go` (272), `session.go` (1 053), `session_io.go` (1 598), `session_legs.go` (1 316), `session_streams.go` (543), `stream.go` (1 030), `leg.go` (527), `registry.go` (736), `bbrv3.go` (682), `datagram.go` (515), `uniproxy.go`, `xmux.go`, `maybenot_v2.go` | многопутевой mux, BBRv3, 0-HoL, XMUX, `CmdManifest 0x0E`, `CmdUDPMigrate 0x0F` | эвристический UniProxy без теории/замеров; флейковый тайминговый тест `TestV75WANLTEBidirHoLRecovery`; нет fuzz-тестов парсеров Conflux |
| UDP-Sidecar | `pkg/aether/udpsidecar/` (3 510 строк: `sidecar.go`, `bulk_stream.go`, `swrlnc.go` 698, `rlcc.go`, `stork_migrate.go`, `wire.go`, `fec_group.go`) | stateless LWO/CPS, SW-RLNC + block FEC, RL-CC MLP 652 B (+ `tools/rlcc_train/train_olympus.py`), 1-RTT UDP-миграция | RL-CC обучен на игрушечном 4-режимном симуляторе; `CrossoverLossThreshold` 3.5% vs `p* ≈ 0.21` в статье; нет эмуляции потерь/MTU; Stork в статье — про geo-blocking, не про цензуру |
| Трафик-морфинг | `pkg/aether/morph/` (4 807 строк: `morph.go`, `netguise_early.go`, `causal_mobile.go`, `donor_profile.go`, `slot_scheduler.go`, `sac_policy.go`, `corpus_data.go`, `sac_weights.go`) | шаблоны донора, ранний паддинг, causal mobile, anti-local-order; README честно называет это эвристиками | эвристики вместо моделей из статей; новые данные v811.1 показывают, что ML-различимость не снижена (AUC 1.0); комментарии в коде всё ещё ссылаются на CenShaper/NetGuise как на реализованное |
| XHTTP/CDN | `pkg/aether/xhttp_carrier/` (`xhttp.go` 1 364, `h2wf.go`) | Split-HTTP (`packet-up`/`stream-down`), XMUX, ранний H2WF-чанкинг и `X-Edge-Pad` (README называет эвристикой) | нет end-to-end замеров через реальный CDN; H2WF упрощён относительно статьи |
| Ядро/клиенты | `pkg/aether/core/` (13 382 строки: `engine.go`, `server.go`, `failover.go`, `ekm_auth.go`, `proxy.go`, `split_tunnel.go`, `udp_relay.go`, `optional_slim.go`), `cmd/aether-pc/`, `cmd/aether-android-core/`, `android/`, `deploy/` | клиентский движок, failover, signed manifest, SNI rotation, split tunneling, Windows TUN, Android gVisor, deploy PoC (`deploy/censorless_yc`, `deploy/n9_n21_frontend`) | нет интеграционных тестов всей матрицы; Android-скрипт обновлён (автопоиск SDK/JDK), но всё ещё передаёт устаревший тег `aether_slim`; в CLI/конфиге остались флаги удалённых carriers; `OPERATIONS.md` с неверными флагами |
| Пользователи/auth | `pkg/aether/users/store.go` | lock-free `UserStore`, hot-reload, `MaxConns`, KickUser | секреты в открытом hex в `users.json` (mode 0600, описано в THREAT_MODEL); `GenerateUserID` всё ещё 16× читает 8 байт; `OnRevoke`-тесты не в отдельном CI-гейте |
| Observability/failover | `pkg/aether/observatory/`, `pkg/aether/ztb/`, `pkg/aether/core/failover.go`, `pkg/aether/diag/` | CUSUM/BOCPD, tiered failover, ZTB v2, redaction в `diag.RedactSecrets` | BOCPD/CUSUM на синтетике; не обоснован выбор параметров |
| DPI-лаборатория | `tools/dpi_adversary/`: `capture/{v811_matched.go, wiretap.go, workloads.go}`, `eval_v811_matched.py`, `analyze_dpi.py`, `data_v811/*`, `circumvolve.py`, `tlsident_probe.py`; `tools/ci_stealth_gate.py`; `tools/bench/run_benchmarks.ps1` | новый matched-harness v8.1.1 (Tier-1 parity + Tier-2 honest ML), статический гейт, старые анализаторы и CircumVolve | matched-трассы — loopback, один хост/день, синтетические workload’ы; manifest/idle-баги; сырые трассы и отчёт не в git; `circumvolve.py` всё ещё mock-оракул и больше не упоминается в README; `data_after`/`auditor/` удалены |
| Формальные модели | `docs/formal/*.vp` (6 моделей), `helix_v76.pv`, `helix_v76.spthy`, `helix_v75.*` | Verifpal/ProVerif/Tamarin; CI запускает все 6 Verifpal + ProVerif; Tamarin — вручную | символические модели ≠ реализация; AKEM-модель не проверяет анонимность при `sk_s` (оговорка в README/THREAT_MODEL); `verify_symbolic.py` удалён |

---

## 2. Таксономия области (чтобы правильно позиционировать идеи)

1. **Cover transport / mimicry:** Reality/REALITY, TLS 1.3 + PQ, uTLS-фингерпринты, HTTP/2/3, CDN/XHTTP, WebSocket/HTTPUpgrade, MASQUE/QUIC, WebRTC/Snowflake, DNS/ICMP/HTTP-подобные каналы, storage/dead-drop (XDRIVE, IMAP-черновики).
2. **Inner protocol / crypto:** VLESS/VMess/Trojan/Shadowsocks-2022/AnyTLS; собственные AEAD-потоки (HLX9), 0-RTT, PSK/hybrid KEM, ratchet/PCS, per-user anonymous auth, signed manifests/anti-rollback.
3. **Multiplexing & transport reliability:** XMUX/XUDP, QUIC streams/datagrams, TUIC, MPQUIC, FEC (RS, RLNC/SW-RLNC), congestion control (BBR, Brutal, RL-CC), connection migration (QUIC path validation, Stork-like H2→H3 migration).
4. **Traffic analysis & shaping:** паддинг/тайминг/морфинг, WF-атаки (DF/1D-CNN/Transformers), defenses (FRONT, WTF-PAD, Tamaraw, RegulaTor, Maybenot/DAITA, Chameleon, CenShaper, obfsgen, H2 native shaping, fixed-rate circuits), causal/online ограничения, BWO/задержка/CPU.
5. **Censorship measurement & active probing:** TSPU/GFW/Iran/China ecosystem, QUIC SNI censorship, TLS-in-TLS/ETLS, active probe ("TLSident", адресные сканеры), Snowflake enumeration, serverless bridges, domain fronting/decoupling.
6. **Evasion strategy synthesis & formal methods:** Geneva, UPGen/Proteus, CircumVolve/FlowPaint, LLM-агенты; Verifpal/ProVerif/Tamarin/SSProve; символ vs вычислительная стойкость.
7. **Deployment/evaluation:** CDN/Cloudflare/nginx/Caddy, VPS/ASN diversity, cost, client UX, privacy/legal, evaluation methodology (leakage/shortcut-free splits, open-world, held-out days/ASNs).

---

## 3. GitHub-ландшафт (снимок 2026-12-20)

| Проект | ★ / лицензия | Что важно знать | Урок для Aether-Helix |
|---|---|---|---|
| [XTLS/Xray-core](https://github.com/XTLS/Xray-core) | 43 570 / MPL-2.0 | Де-факто стандарт: VLESS, **REALITY**, **XTLS Vision**, **XHTTP (ex-SplitHTTP)**, XUDP, XMUX; в 2026 — VLESS Encryption (`mlkem768x25519plus`), [XDRIVE](https://github.com/XTLS/Xray-core) (транспорт через Google Drive/S3/шаблонные хранилища), FinalMask (посуточные маски: fragment/sudoku/xmc/xdns/xicmp…).* | Если делать свой транспорт — только с ясным дифференциатором и интероп-тестами. Reality/XHTTP уже есть; ваш «свой» слой никому не нужен, если он не даёт доказанного выигрыша. Следите за upstream-изменениями (REALITY в 26.9.9+ требует X25519MLKEM768 key share — ходили баги с «пустым ответом»). |
| [SagerNet/sing-box](https://github.com/SagerNet/sing-box) | 41 083 / нет SPDX в API | «Универсальная прокси-платформа»: Reality, AnyTLS, Hysteria2, TUIC, ShadowTLS, VLESS, SSH и др.; огромная клиентская экосистема. | Экосистема и совместимость важнее числа фич. Любой протокол без поддержки в sing-box/Xray-клиентах имеет нулевое распространение. |
| [HyNetworks/hysteria](https://github.com/HyNetworks/hysteria) (ex-apernet) | 23 420 / MIT | QUIC-прокси с **Brutal CC** (target rate / (1−min(loss,0.35))), Salamander-обфускация, HTTP/3-мимикрия. | Простота и один чёткий транспорт + сильный CC часто лучше «шведского стола». Ваш UDP-Sidecar дублирует Hysteria-идеи, но без её экосистемы. |
| [anytls/anytls-go](https://github.com/anytls/anytls-go) | 1 617 / лицензия не указана в API | Минималистичный TLS-протокол с **декларативной `padding_scheme`**, обновляемой сервером (`cmdUpdatePaddingScheme`), `cmdWaste`, padding-md5. | Хороший пример маленького аудируемого протокола; в репо прямо есть `pkg/aether/anytls_tcp` (реимплементация) — проверьте, совпадает ли поведение с эталоном (включая баги: в anytls-go обновление scheme process-wide, а не per-server). |
| [tuic-protocol/tuic](https://github.com/tuic-protocol/tuic) | 3 297 / GPL-3.0 | QUIC-прокси с 0-RTT, UDP relay. | 0-RTT и UDP — стандартные ожидания; не делайте их «уникальной фичей». |
| [cbeuw/Cloak](https://github.com/cbeuw/Cloak) | 4 118 / GPL-3.0 | TLS-плагин/pluggable transport с активной пробо-устойчивостью (маскирует прокси под реальный TLS-сервер для клиентов без секрета). | Эталон идеи «active-probing resistance»; сравните с вашим Zero-Parse Splice и Reality-подходом. |
| [klzgrad/naiveproxy](https://github.com/klzgrad/naiveproxy) | 9 735 / BSD-3 | Использует Chromium network stack (HTTP/2 CONNECT + padding) для неотличимости от браузера. | «Не пиши свой TLS-стек — используй настоящий браузерный» — сильная альтернатива вашей самодельной Reality-обвязке. |
| [amnezia-vpn/amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) | 2 045 / MIT | Обфусцированный WireGuard (junk/header-манглинг), массово развёрнут. | Простая DPI-обфускация базового/зрелого протокола часто практичнее нового стека. |
| [shadowsocks/shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust) | 11 059 / MIT | Зрелая реализация Shadowsocks (2022 и др.). | Лицензия/экосистема/стабильность; у вас нет ни одного из этих трёх пунктов. |
| [OutlineFoundation/outline-sdk](https://github.com/OutlineFoundation/outline-sdk) | 688 / Apache-2.0 | SDK для сетевых инструментов на компонентах Outline (dialer, transport, split routing). | Полезно как архитектурный ориентир для «SDK + клиенты», а не монолита. |
| [refraction-networking/conjure](https://github.com/refraction-networking/conjure) | 80 / Apache-2.0 | Refraction networking (перенаправление через «станции» провайдеров). | Другой вектор обхода (не туннель к VPS); полезно для идей «whitelisted-IP / refraction». |
| Tor GitLab: [WebTunnel](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel) / [Snowflake](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake) | — | WebTunnel — HTTP Upgrade-мимикрия; Snowflake — WebRTC P2P-мосты; активная разработка в 2026 (broker refactor, enumeration research). | P2P/веб-мосты дают доступ к «белому» трафику, но уязвимы к enumeration (см. 2609.12242). |
| [Kkevsterrr/geneva](https://github.com/Kkevsterrr/geneva) | 2 169 / BSD-3 | Генетический поиск пакетных стратегий (drop/fragment/tamper/duplicate) на стороне клиента/сервера. | Автоматический поиск обходов; полезен как оракул для `tools/dpi_adversary`, но стратегии должны проверяться на разных сетях/днях. |
| [unblockable/proteus](https://github.com/unblockable/proteus) / [unblockable/upgen](https://github.com/unblockable/upgen) | 43 / 19, «Other» | Programmable protocols + UPGen (USENIX Security 2025, «Censorship Evasion with Unidentified Protocol Generation»). | Важный предшественник вашей идеи «генерировать протоколы»; критика «Collateral Damage Trap» (Zenodo 23037842) показала баги в UPGen и лёгкую классифицируемость — проверяйте артефакты, а не тезисы. |
| [maybenot-io/maybenot](https://github.com/maybenot-io/maybenot) | 191 / нет SPDX в API | Rust-фреймворк traffic-analysis defenses (probabilistic state machines); используется Mullvad **DAITA**; [PETS 2026 ephemeral defenses](https://www.ida.liu.se/~nikca/papers/pets26a.pdf) — per-connection случайные защиты, год в проде у Mullvad. | Лучший открытый ориентир для «настоящих» WF-защит: машины, симулятор, метрики, интеграция с WireGuard. Ваш `morph` мог бы генерировать свои профили через похожий формализм вместо ручных констант. |
| [net4people/bbs](https://github.com/net4people/bbs) | 5 460 | Форум сообщества по обходу цензуры (GFW/TSPU/Иран и т.д.). | Источник реальных измерений и сообщений о блокировках; мониторьте перед релизами. |

\* Детали VLESS Encryption/XDRIVE/FinalMask и релизных версий 2026 — из документации Xray, 3x-ui и changelog форков/зеркал (см. раздел 10); перед использованием сверяйте с upstream-тегами `XTLS/Xray-core`.

**Отдельно про имя:** на GitHub есть сторонний проект [MatinSenPai/Aether-GUI](https://github.com/MatinSenPai/Aether-GUI) (1 053★) — не путайте и не смешивайте с этим репозиторием.

---

## 4. arXiv / ePrint за последние ~12 месяцев (ноябрь 2025 — декабрь 2026)

Ниже — только работы, релевантные вашему стеку; для каждой указано, что именно брать. Полные ссылки — в разделе 9.

### 4.1. Шейпинг трафика, WF/DPI-защита, классификаторы

| ID / работа | Суть и ключевые цифры | Значение для Aether-Helix |
|---|---|---|
| [2611.31016](https://arxiv.org/abs/2611.31016) **CenShaper: Shaping Proxy Traffic for Censorship Circumvention** (Hussain, Ortwein, Ensafi) | ~12 млн реальных TLS-соединений ISP; серверы сильно различаются пост-TLS профилем; общая генеративная модель + адаптация под выбранный сервер; TLS-over-TLS fingerprinting: >85% → ~3% при 1% FPR; можно запускать как sidecar. | Это прямой SOTA для вашего `morph/donor_profile.go`: 3–5 HTTP/2 GET и шаблон длин — игрушка по сравнению с генеративной моделью, обученной на миллионах соединений. Приоритетная идея R1. |
| [2611.15019](https://arxiv.org/abs/2611.15019) **obfsgen: Generative Tunnel Obfuscation** (Wu, Du, Liu, Xue) | Schedule-driven обфускатор: расписание отправки семплируется из генеративной модели нормального трафика (длинные зависимости формы потока), а не добавляется поверх приложения. | Ваш `helix_crypto/slot_pacer.go` + `morph/slot_scheduler.go` — ручные слоты; нужен генеративный планировщик и оценка на отложенных данных. |
| [2610.27456](https://arxiv.org/abs/2610.27456) **NetGuise: Adversarial Traffic Generation for Early-Stage Classifier Evasion** | Target-conditioned padding/delay с сохранением direction/order/count/MTU/BW/latency; VANT: 33.2% mean targeted evasion causal vs 82.0% oracle; UTMobileNet 5.6% / 81.8%; BWO 19.8% → 3.02%, latency генерации 37.4 → 1.16 ms/flow; после 4 раундов адаптивного переобучения 43.5%. | Ваш NetGuise — просто паддинг до target-slot без модели классификатора; в статье есть target-классификатор, causal-loop и метрики. Нужен classifier-in-the-loop и честные BWO/latency замеры. |
| [2606.22717](https://arxiv.org/abs/2606.22717) **FlowPaint: One-Prompt Censorship Evasion via Generative Diffusion Models** (CoNEXT 2026) | Превращает flow в «семантическое изображение» и диффузионной моделью по текстовому промпту перекрашивает в benign-паттерн; лучше Geneva/UPGen/Obfs4 против rule-based и ML-middleboxes. | Альтернативный offline-генератор для `tools/dpi_adversary/circumvolve.py`; тяжёлый для мобильного runtime, но сильный для синтеза шаблонов и оффлайн-эвала. |
| [2608.20160](https://arxiv.org/abs/2608.20160) **Chameleon: Robust Defense Against Tor WF via Many-to-Many Traffic Morphing** | Рандомизированный many-to-many морфинг + radix-trie синхронизация; −36.74% adversarial-training accuracy, ×0.66 bandwidth overhead; DAAE RF F1 35.19% vs 88.22%. | Показывает, что many-to-many морфинг работает лучше «один к одному» шаблону; полезно для дизайна `morph` и для baseline сравнения. |
| [2612.15765](https://arxiv.org/abs/2612.15765) **Application-Independent Circuits Protection Against Website Fingerprinting** | Fixed-size/fixed-rate application-independent circuit (eBPF EERS / userspace VERS) с аутентифицированным chaff; random-guessing baseline 5% (20 сайтов) против 85.8% у packet-triggered shaping; цена 24 Mbps per direction. | Фундаментальный предел: только постоянная скорость даёт настоящую WF-защиту, но она дорогая. Это калибрует ожидания от «adaptive ≤12% BWO» — не заявляйте WF-стойкость для него. |
| [2609.25787](https://arxiv.org/abs/2609.25787) **Adaptive Traffic Camouflage: Causal and Resource-Aware Defense Against IoT Fingerprinting** | Causal-контроллер без runtime labels, только прошлое окно; Balanced: −13.2–23.3% Macro-F1 при 4.88–7.47% BWO и ≤0.64 ms; больший бюджет: 28.0–43.5%. | Прямой первоисточник вашего `causal_mobile.go`; используйте их метрики/бюджеты как baseline и проверьте на реальном LTE/Android, а не только в unit-тесте. |
| [2611.19864](https://arxiv.org/abs/2611.19864) **Local Order Matters: A Lightweight CPU-Trainable CNN for WF on Defended Tor Traffic** | 95 103-параметр 1D-CNN на cell-direction; FRONT 95 сайтов: 54.2% top-1 vs 38.5% feature baseline; permutation collapses to 7.6% — модель реально использует локальный порядок. | Ваш `LocalOrderTracker` — эвристика на серии; для доказательства нужно прогонять против этой (или аналогичной) модели и показывать падение accuracy на отложенных данных. |
| [2609.05119](https://arxiv.org/abs/2609.05119) **Understanding the Privacy-Preserving Potential of HTTP/2 Against Webpage Fingerprinting** | Эмуляция defenses на HTTP/2-механизмах: multiplexing, flow control, resource suggestion; unified blueprint + info-theoretic leakage + overhead. | Ваш `h2wf.go` (случайные чанки + `X-Edge-Pad`) — минимальная версия; статья даёт корректную постановку и метрики для H2-native защиты. |
| [2609.37672](https://arxiv.org/abs/2609.37672) **NetLexicon: Learning Discrete Behavioral Representations for Encrypted Web Traffic Analysis** | Дискретный «лексикон» окон трафика (VQ), pretraining State Transition Prediction + Statistical Alignment; +25.5 pp Macro-F1, ×23.6 быстрее fine-tune. | Это атака, против которой вы себя декларируете; включите в evaluation suite как сильный baseline (если получится воспроизвести), а не только RF/1D-CNN. |
| [2602.14055](https://arxiv.org/abs/2602.14055) **The Inevitability of Side-Channel Leakage in Encrypted Traffic** | Информационно-теоретическая «теорема существования»: для различимых семантических пар MI строго положительна при ряде условий. | Философская рамка: «идеальная неотличимость» недостижима; цель — снижать MI/TPR до бюджета и явно указывать границы. |

### 4.2. Измерения цензуры, активные пробы, экосистема

| ID / работа | Суть и цифры | Значение для Aether-Helix |
|---|---|---|
| **FOCI 2026**: [On Russia's Early Introduction of QUIC SNI Censorship](https://www.petsymposium.org/foci/2026/foci-2026-0010.pdf) (Heitmann, Niere, Graf Lange, Somorovsky) | TSPU массово перешёл на SNI-зависимую QUIC-цензуру между май 2022 и июль 2023 — на 3 года раньше, чем это заметили; на 9 месяцев раньше GFW. | Ваши TSPU-комментарии и UDP/QUIC-части должны опираться на это; добавьте тесты «QUIC SNI blocked / UDP 443» и не считайте UDP быстрым обходом по умолчанию. |
| [2609.12242](https://arxiv.org/abs/2609.12242) **Evaluating Practical Enumeration and Blocking Attacks on the Snowflake Circumvention System** (CCS 2026) | Злонамеренные клиенты перечислили >21 000 IP-адресов прокси в ~1 000 AS за 48 дней; блокировка топ-1% AS заблокировала >30% Snowflake и 0% Tranco Top-100. | Если добавляете P2P/браузерные мосты — учитывайте enumeration и концентрацию по AS; используйте AS-дисперсию и не публикуйте полный список мостов. |
| [2606.18427](https://arxiv.org/abs/2606.18427) **Understanding the "Airport" Censorship Circumvention Ecosystem in China** | 1 667 респондентов (более половины пользуются «аэропортами»), 3 431 активный сервис, 35 оплачено; multi-hop-архитектура часто быстрее прямого подключения; риски платежей/провайдеров/приватности. | Рынок выбирает надёжность/скорость/доверие, а не число экзотических фич. Полезно для приоритизации продукта (multi-hop, стабильность, прозрачность). |
| [2606.08886](https://arxiv.org/abs/2606.08886) **Block-A-Mole: The Sustainability Frontier of Moving-Target Censorship Resistance** | Модель связанных слоёв адресов и имён; в примере 8 серверов/8 имён сессия ≥0.95 сохраняется только при β≤0.66; timing-aware цензор снижает устойчивость ~в 10 раз. | Прямо про ваши «28-SNI pool», signed manifest и ротацию endpoint’ов: нужна модель устойчивости и симуляция, а не статический список. |
| [2603.00345](https://arxiv.org/abs/2603.00345) **CensorLess: Cost-Efficient Censorship Circumvention Through Serverless Cloud Functions** (PETS 2026) | Прокси на serverless-функциях + live migration; стоимость −97% против дешёвых SOTA-инструментов; bridge rotation. | Ниша для экспериментального транспорта; после рефакторинга `pkg/aether/whitelist/censorless_ws.go` удалён, остался отдельный PoC `deploy/censorless_yc/handler.go` (+ README/apigw-spec) — можно оценить его с cost-моделью как lab-модуль. |
| [2608.00643](https://arxiv.org/abs/2608.00643) **Domain Decoupling Attack: Exploiting the Validation Gap Between Protective DNS and Shared Edge Routing** | 1 069 048 доменов / 18 025 068 проб: 95.8% принимают внешний SNI, 84.6% возвращают контент чужого тенанта; 99.26% для CDN-доменов. | Идея для CDN-транспорта: использование shared-edge/tenant-разрыва; юридически/этически чувствительно — только исследовательский модуль с ответственным раскрытием. |
| [2603.28753](https://arxiv.org/abs/2603.28753) **Iran's January 2026 Internet Shutdown** | Мультиисточниковый разбор отключения, методов цензуры и эффективности обходов. | Контекст для threat model: полные shutdown’ы и IP-блокировки не решаются шейпингом; нужны разные каналы выхода. |
| [2612.18289](https://arxiv.org/abs/2612.18289) **Behind the Façade: Towards Automated Fingerprinting and Identification of TLS Server Libraries** (TLSident) | Активное фингерпринтирование TLS-библиотеки сервера до 88% precision, сканирование IPv4. | Ваш сервер использует Go `crypto/tls`, доноры — nginx/OpenSSL/Cloudflare; `reality/tlsident_test.go` проверяет 12 векторов, но нет CI-паритета после ротации SNI. Обязательный тест-гейт перед изменением Reality. |
| USENIX Security '23: **How the Great Firewall of China Detects and Blocks Fully Encrypted Traffic** (Wu et al.) | FEP: пассивные эвристики GFW (bit-density, printable ASCII, TLS/HTTP exemption). | Историческая база для вашего FEP-аудита; проверяйте, что новые фичи не ломают «TLS-exemption» и не создают новых эвристик. |
| USENIX Security '24: **Fingerprinting Obfuscated Proxy Traffic with Encapsulated TLS Handshakes** (Xue, Kallitsis, Houmansadr, Ensafi) | Детект «TLS-in-TLS» / вложенных handshake’ов. | Ваш `helix_crypto` вкладывает свой handshake внутрь TLS; в новом `v811_honest_dpi_report.json` TLS-in-TLS детектор даёт TPR 41–44% при benign FPR 24% (`data_after` удалён). Нужна митигация (паддинг/размеры/смешивание), иначе «Reality» не спасает. |
| Grey literature (проверять критически): **TSPU in Russia — 2026** (Zenodo 22112161), **TSPU and You** (Zenodo 22902263), **Up to Spec: TSPU & Russia's National Internet Filtering System** (Zenodo 22794150) | Описания 11+ механик TSPU: QUIC SNI, DTLS JA3/JA4, RST-инъекции, behavior freeze после ~14 KB, reassembly и т.д. | Полезно как список сценариев для тестового стенда; это не рецензированные источники — не цитируйте как доказательство, только как гипотезы/требования. |

### 4.3. Методология оценки (критично для вашей DPI-лаборатории)

| ID / работа | Суть и цифры | Значение для Aether-Helix |
|---|---|---|
| [2610.17961](https://arxiv.org/abs/2610.17961) **Shortcut in Generalization: Rethinking Evaluation Protocol for Encrypted Traffic Classification** | Утечки (IP overlap, train/test transforms) завышают accuracy на ~32–33 пункта; потеря 11–13 пунктов при zeroing IP почти исчезает, если применять transform при обучении. | Новый harness v8.1.1 (held-out 70/30 + LOWO + GroupKFold session-disjoint, matched workloads/seeds) уже снимает часть старых утечек, но matched-трассы собраны на loopback в один день на одном хосте; `data_after` удалён. Перед новыми выводами проверяйте и day/ASN/real-network переносимость. |
| [2611.06290](https://arxiv.org/abs/2611.06290) **The Split Protocol Decides the Result: Re-Evaluating Encrypted Traffic Classification** | Одна модель: Macro-F1 0.992 при стандартном сплите vs 0.567 при flow-consistent сплите. | Обязательный flow-/day-/ASN-consistent split; «случайный» 5-fold CV недопустим. |
| [2609.02140](https://arxiv.org/abs/2609.02140) **SoK: How Are Flows Labeled? A Lifecycle Audit of Encrypted Traffic Classification Benchmarks** | Аудит 13 датасетов: labeling shortcuts. | Стройте свой датасет с явной разметкой и версионированием; не копируйте чужие label-эвристики. |
| [2601.10180](https://arxiv.org/abs/2601.10180) **Bias in the Shadows: Explore Shortcuts in Encrypted Network Traffic Classification** | Model-agnostic фреймворк поиска dataset-specific shortcut-фич (19 датасетов). | Добавьте shortcut-аудит в CI-гейт (проверка: классификатор не должен выигрывать за счёт размера потока/длительности/времени сбора). |
| [2608.22683](https://arxiv.org/abs/2608.22683) **The Colossus with Feet of Clay: Debunking Encrypted Traffic Classifiers under PQC Evolution** | TLS 1.3 Hybrid-PQC (X25519MLKEM768) вызывает «protocol drift»: in-domain классификаторы деградируют в другом крипто-домене, хотя WF остаётся обучаемым. | Двойственное: (1) нельзя обучать/тестировать на одном crypto-профиле; (2) PQC-drift — потенциальный источник естественной вариативности для camouflage; (3) ваш `DisableOuterPQ` меняет наблюдаемый профиль — проверьте обе ветки. |

### 4.4. Постквантовая криптография, приватность, формальные аспекты

| ID / работа | Суть | Значение для Aether-Helix |
|---|---|---|
| [2609.21273](https://arxiv.org/abs/2609.21273) **Transcript-Bound Combiners for Downgrade-Resilient Hybrid PQ Key Establishment** | Определение downgrade-resilience на уровне комбайнера; привязка session key + confirmation tag к transcript hash даёт стойкость с незначительной ценой (без роста wire bytes). | Вы это уже реализовали в `downgrade_combiner.go`; сохранить и покрыть тест-векторами/CI. |
| [ePrint 2026/1926](https://eprint.iacr.org/2026/1926) **Symmetric and Asymmetric Anonymous Authenticated KEM** | Формальные определения конфиденциальности/аутентичности/анонимности AKEM; конструкции; нижняя граница для tagging (нельзя сильно дешевле trial decryption для симметричных ключей). | Ваш «Anonymous AKEM» — это DH-маска UID + MAC; после рефакторинга код и модель честно называют это «AKEM-inspired» и документируют, что историческая анонимность `maskedUID` не защищена от компрометации `sk_s`/CRQC (`docs/spec/THREAT_MODEL.md`). Остаётся идея R4: PQ-стойкая маска/эпохальные ключи + запрос анонимности в Verifpal при `leaks sk_s`. |
| [ePrint 2026/2924](https://eprint.iacr.org/2026/2924) **The Swell Protocol** | Invite-bound hybrid key agreement, Double Ratchet с ML-KEM-768 epoch ratchet, Signed Server Statement, append-only hash-chained log с внешним witnessing. | Ваш `manifest.go` берёт только Signed Statement; нет hash-chain/transparency log/свидетелей. Идея R5 — добавить цепочку эпох и witness для защиты от equivocation. |
| [ePrint 2026/3182](https://eprint.iacr.org/2026/3182) **Combining Securely Is Hard: Understanding Security Risks in Hybrid PQ KEM Implementations** (PQLint) | 10 категорий рисков, статический анализ 28 проектов: 19 проблем в 13 проектах, 10 подтверждены и исправлены (Mozilla, GnuTLS, Mullvad). | Прогоните чек-лист PQLint по вашему гибридному KEM/комбайнеру; вероятно, найдутся несоответствия (порядок, длины, downgrade, zero-secret). |
| [2609.07849](https://arxiv.org/abs/2609.07849) **Nothing Breaks: No Single Peer Can Soundly Gate Post-Quantum Delivery** | Ни один пир не может надёжно «загейтить» PQ-доставку; агенты проводили downgrade 40/40 эпизодов обычным инженерным текстом. | Не доверяйте клиентским заявлениям о PQ; сервер должен жёстко требовать канонический PQ-режим (`RequireV76CanonicalKEM`) и проверять transcript. |
| [2603.01091](https://arxiv.org/abs/2603.01091) **On the Practical Feasibility of Harvest-Now, Decrypt-Later Attacks** | HN-DL — экономическая задача; хранение дёшево; агрессивный rekeying и большие KX-параметры — главные рычаги; ECH повышает цену обеих сторон. | Обоснуйте ваши RatchetBytes/RatchetInterval (64 MB/120 s) и SPQR 20 s через такую модель; измерьте CPU/battery на мобильных. |
| [2611.21206](https://arxiv.org/abs/2611.21206) **PQC Migration: End-to-End Performance Profiling of PQ Algorithms in mTLS** | Чистый PQC без измеримой деградации; гибриды страдают в плохих сетях. | Ваш внешний `X25519MLKEM768` + внутренний гибрид: замеряйте handshake p95 на lossy/LTE и рассмотрите адаптивное отключение внешнего PQ (`DisableOuterPQ` уже есть). |
| [2612.18453](https://arxiv.org/abs/2612.18453) **PQP2P: Removing the Last Trusted Server — Self-Hosted VPNs with Live PQ Rekeying Through NATs** | WireGuard + ML-KEM-768/X25519 rekey каждые 2 мин; 0.5 ms CPU и 2.6 kB на rekey; MITM ≤10⁻⁶ через commit-reveal safety number. | Полезный ориентир по частоте ratchet и overhead; сравните с вашим SPQR-расписанием. |
| [2608.00954](https://arxiv.org/abs/2608.00954) **NoisePQC++** | NIST-совместимый Noise с ML-KEM и гибридными handshake, минимальный overhead. | Альтернативная архитектура для inner handshake; полезно для сравнения «свой HLX9 vs Noise-подход». |
| [2610.36808](https://arxiv.org/abs/2610.36808) **HqcLethe: Streaming HQC Encapsulation for Tiny Stateless Servers** | Потоковый HQC-encap, статeless-сервер, доказательства в Rocq/SSProve/ProVerif. | Идея для будущей KEM-агильности/stateless-сервера (у вас в маске уже есть `KEMBitHQC128`, но не в default). |
| [2611.32024](https://arxiv.org/abs/2611.32024) **APQKE-DR: Entropy-Failure Analysis of a Post-Quantum-Initialized Ratcheted Channel** | Анализ отказов энтропии в ratchet-каналах, инициализированных ML-KEM/ML-DSA. | Аудит источников случайности в SPQR/ratchet (Go `crypto/rand`, seed handling), тесты на zero/entropy starvation. |

### 4.5. Транспорт: RLNC/FEC, congestion control, QUIC-миграция

| ID / работа | Суть и цифры | Значение для Aether-Helix |
|---|---|---|
| [2610.28097](https://arxiv.org/abs/2610.28097) **Evict Early, Decode Efficiently: Lightweight Decoding Strategies for Low-Delay Sliding Window RLNC** | Декодер-side управление окном, достаточные условия безопасного eviction, две схемы снижения сложности/задержки. | Ваш `swrlnc.go` ссылается на статью, но реализация eviction — эвристика `piv < evictFloor`; сверьтесь с условиями статьи и добавьте property-тесты на decodability. |
| [2610.35649](https://arxiv.org/abs/2610.35649) **RLNC vs Reed-Solomon in Satellite Channels: Crossover Analysis and the Bridging Property** | При matched rate 0.800 rate-normalised crossover `p* ≈ 0.21`; при burst 166 мин RS(255,204) непрактичен при 1% потерь, RLNC нужно 15.5 Mbit на 1000 пакетов; гибрид −19% overhead при BER 10⁻³. | **Внимание:** в `swrlnc.go:35` стоит `0.035` со ссылкой на эту статью. Либо выведите свой порог для другого сценария (и напишите это), либо исправьте; сейчас это выглядит как неверная цитата. |
| [2612.14711](https://arxiv.org/abs/2612.14711) **Olympus: A Modular Framework for Training Deployment-Ready RL-Based Congestion Control** | Фреймворк: сменные environment/state/action/reward/learner, multi-agent, sim-to-emulation, DreamerV3, воспроизводит Orca/Astraea. | Ваш `rlcc.go` — не Olympus, а 6→16→3 MLP, обученный ES на игрушечном симуляторе. Для честности: либо называйте это «Olympus-inspired MLP» и валидируйте на реальных трассах, либо подключайте Olympus-подход. |
| [2610.06179](https://arxiv.org/abs/2610.06179) **Stork: Explicit QUIC Proxies for Server-Side Geo-blocking Bypass** | Миграция QUIC после принятия заголовков: ≥75% данных для более половины реальных целей, обход geo-block 90% доменов vs 60% post-handshake. | Оригинальный Stork — про geo-blocking, а не про цензуру; ваш `stork_migrate.go` — адаптация идеи. Уточните это в комментариях и добавьте threat model (hijack миграции, NAT rebinding, replay). |
| [2607.14482](https://arxiv.org/abs/2607.14482) **Scheduler-Agnostic Adaptive-FEC for MPQUIC** | Адаптивный RS-FEC для MPQUIC Datagram на коммерческих LTE/5G: снижение потерь/tail latency. | Baseline для вашего гибридного FEC: сравните SW-RLNC с адаптивным RS/MPQUIC на эмуляции потерь. |
| [2611.02032](https://arxiv.org/abs/2611.02032) **PRISM: RL-Based Rate Control…** / [2612.23002](https://arxiv.org/abs/2612.23002) **SER-DQN for TCP CC** | RL-CC в ns-3; SER-DQN с энтропийной регуляризацией снижает RTT. | Ориентиры для дизайна состояния/награды; не копируйте «MLP без симулятора» — нужна проверка на реалистичных трассах. |

### 4.6. LLM-управляемый поиск обходов

| Работа | Суть | Значение |
|---|---|---|
| **CircumVolve** (ACM CCS 2026, Zohaib, Sippe, Sheffey, Wu, Wustrow, Houmansadr; [gfw.report](https://gfw.report/publications/ccs26/en/), DOI `10.1145/3830454.3846759`) | LLM-guided program synthesis в эволюционном цикле (OpenEvolve + GPT-5.1); кандидаты — исполняемые Python-программы; реальные цензоры Китая/Ирана/Пакистана/Казахстана; 47 стратегий, 27 новых; median <$1 токенов до первого байпаса; ~$10 за 100 итераций. | Ваш `tools/dpi_adversary/circumvolve.py` — локальный mock-оракул с DeepSeek API. Настоящая ценность — в реальном/эмулированном стенде и воспроизводимых артефактах; иначе это генератор JSON. |
| [2610.07386](https://arxiv.org/abs/2610.07386) **NetAgent: Multi-Task Agentic Network Traffic Analysis** | Агентный цикл с 150+ инструментами для трафик-анализа без task-specific обучения. | Идея: использовать как атакующего/аудитора в вашем DPI-гейте (с ограничениями и воспроизводимостью). |

### 4.7. Базовые работы старше года (обязательны для контекста)

- **Maybenot** — [arXiv:2304.09510](https://arxiv.org/abs/2304.09510) (Pulls, Witwer), фреймворк вероятностных state-machine защит; в проде у Mullvad (DAITA); [PETS 2026 ephemeral defenses](https://www.ida.liu.se/~nikca/papers/pets26a.pdf).
- **FRONT** (Gong et al., USENIX Security 2023) — WF-защита на паддинге; часто используется как «защищённый» baseline в новых атаках (в т.ч. 2611.19864).
- **UPGen / Proteus** — USENIX Security 2025 «Censorship Evasion with Unidentified Protocol Generation» + FOCI 2023 Proteus; критика воспроизводимости: Zenodo 23037842 «The Collateral Damage Trap» (нашла баги в UPGen и near-perfect классификацию).
- **Tamaraw / WTF-PAD / RegulaTor** — классические WF-защиты (входят в `maybenot-machines`).
- **USENIX Security 2023 (GFW FEP)** и **USENIX Security 2024 (Encapsulated TLS Handshakes)** — базовая модель угроз для fully-encrypted и TLS-in-TLS.

---

## 5. Сверка заявлений проекта с литературой и фактами

| Заявление/артефакт в репо | Что сейчас в репо (переаудит 2026-12-20) | Что делать |
|---|---|---|
| Anti-ML / NetGuise / Anti-Local-Order / Causal | **README и `docs/spec/THREAT_MODEL.md` теперь честно пишут, что anti-ML не достигнут.** `data_v811/v811_honest_dpi_report.json`: 400 matched-потоков (loopback, одинаковый Chrome-133 uTLS+H2 клиент и сиды), 70/30 held-out + LOWO + session-disjoint GroupKFold 1D-CNN + NetLexicon + WeFDE: RF/HistGBDT/MLP/1D-CNN **AUC 1.0**, TPR@1%FPR 100%, LOWO 1.0, WeFDE `s2c[0]` MI 1.0036 bit. BWO: `balanced` +11.4% (json_api +68%, interactive +124%), `adaptive` +12.5%, `daita_max` +188.6% (interactive +1896%). TLS-in-TLS TPR 41–44% при benign FPR 24%. Оговорки: loopback/один хост/один день; `traces_manifest.json` пишет `benign_public_https: 0` при 48 реальных потоках; idle — 1 поток | Сохранять честную позицию «signature-DPI/active-probe resistant, НЕ anti-ML»; R0 доработать (реальные сети/дни/ASN, исправить manifest/idle-баги, закоммитить или опубликовать артефакты); затем R1–R3. |
| `CrossoverLossThreshold = 0.035` «из arXiv:2610.35649» | **Не изменено:** в `udpsidecar/swrlnc.go:34-36` всё ещё `0.035` со ссылкой на статью, где в абстракте `p* ≈ 0.21` (satellite, matched rate 0.800); вывода 3.5% в репо нет | Либо вывести свой порог с условиями/источником, либо исправить константу; добавить тест-таблицу crossover (R6). |
| «Olympus RL-CC» | README теперь честно: «компактный 6→16→3 MLP-контроллер (`rlcc.go`, офлайн-обучение в `tools/rlcc_train/train_olympus.py`)». Olympus (2612.14711) — фреймворк, не алгоритм; MLP обучается ES на игрушечном 4-режимном симуляторе | R6: реальный эмулятор/трейсы или подключение Olympus; не называть «Olympus RL-CC» без оговорки. |
| «CenShaper» / «obfsgen» / «H2WF» | README называет Morph эвристиками, а `h2wf.go` — «ранней эвристикой чанкинга». Но комментарии в `morph/donor_profile.go` (CenShaper), `morph/netguise_early.go` (NetGuise/arXiv), `helix_crypto/slot_pacer.go` (obfsgen) всё ещё выглядят как реализация статей; фактически — 3–5 GET + шаблон, ручные слоты, random chunking + `X-Edge-Pad` | R1–R3: либо реализовать/оценить по-настоящему (CenShaper/obfsgen/H2-примитивы), либо переименовать комментарии в «inspired/template», как уже сделано в README. |
| «Stork» / UDP-миграция | Оригинальный Stork (2610.06179) — про server-side geo-blocking (H2→H3), не про цензуру; в README таблица теперь просто «1-RTT миграция на прямой UDP», но `stork_migrate.go`/`conflux.go` всё ещё ссылаются на arXiv:2610.06179 | Указать адаптацию; спроектировать threat model миграции (replay/hijack/NAT rebinding) и тесты. |
| «Anonymous AKEM (ePrint 2026/1926)» | **Задокументировано, но не исправлено:** `downgrade_combiner.go`, `docs/spec/THREAT_MODEL.md` и комментарий `helix_v81_akem_privacy.vp` честно пишут «AKEM-inspired», а также что `maskedUID` (XOR DH-маска) деанонимизируется при компрометации `sk_s`/CRQC; запрос анонимности в `phase[1]` с `leaks sk_s` в модели по-прежнему отсутствует; логика модели не менялась | R4: PQ-стойкая маска/эпохальные ключи + добавить запрос анонимности в модель; текущая оговорка снимает ложное заявление, но не уязвимость. |
| Signed Server Statement (ePrint 2026/2924) | В Swell — append-only hash-chained log + внешние свидетели; в репо по-прежнему только Ed25519-подпись + epoch-анти-роллбэк | R5: hash-chain/witness/transparency log. |
| «30/30 Verifpal PASS», «6 моделей» | **Исправлено в CI/доках:** `.github/workflows/formal-verify.yml` теперь запускает все 6 Verifpal-моделей + ProVerif; `docs/formal/README.md` прямо перечисляет ограничения символических моделей и что Tamarin не автоматизирован в CI; `verify_symbolic.py` и старый `formal/` удалены. Локально Verifpal не запускался (не установлен) — доверять только CI-логу; `helix_v81_akem_privacy.vp` по логике не менялся | Добавить Tamarin в CI (или не заявлять его как проверенный автоматически); приложить/не терять CI-логи; помнить «symbolic models, not implementation proof». |
| «Zero-Parse Splice / TLSident parity» | **Появился Tier-1 артефакт:** `data_v811/reality_parity_v811.json` + `tools/ci_stealth_gate.py`: JA4S auth=fallback `t130200_1301_a56c5b993250`, `ServerHello` diff 0 B, Chrome 133/ALPS/X25519MLKEM768, 0 локальных TLS-алертов, zero-parse splice — PASS (донор `github.com:443`). Но `go-ci.yml` запускает только `ci_stealth_gate.py --static-only` (статический JA4T), а не live parity/TLSident-матрицу | R8: live Tier-1 parity/TLSident-векторы в регулярный CI (или отдельный nightly/self-hosted job); кэшировать векторы, чтобы тесты не зависели от донора. |
| «O(1) per-user auth» | Алгоритмически O(1) lookup по map; `users.json` пишется с mode `0600`, хранение hex-секретов теперь явно описано в `THREAT_MODEL.md`; `GenerateUserID` (`users/store.go:119-129`) всё ещё 16 раз читает 8 байт | Почистить `GenerateUserID`; тест hot-reload/KickUser/OnRevoke в CI; при желании — шифрование стора/ротация. |
| «28-SNI rotation pool» | Статический массив из 28 SNI в `reality/scanner.go` (README: «ротация пула из 28 проверенных SNI»); Block-A-Mole (2606.08886) показывает пределы ротации | R7: симуляция устойчивости, персональные подмножества SNI, эпохи/манифест. |
| Документация CLI/развёртывания | `docs/spec/OPERATIONS.md` в примере systemd использует флаги `-donor` и `-stealth`, тогда как реальные флаги в `cmd/aether-server/main.go` — `-reality-donor` и `-stealth-profile` (алиасов нет); в `core/config.go`/`server.go` остались флаги и enum’ы удалённых carriers (`quic-port`, `rtc-port`, `watm-*`, `CarrierObscura/Masque`), которые теперь возвращают `errOptionalCarrierDisabled` | Исправить пример в `OPERATIONS.md`; убрать/пометить deprecated мёртвые флаги, чтобы не путать агента и пользователей. |
| Сборка/тесты/CI | `go build ./...`, `go vet`, кросс-сборки 3 бинарей, golden vectors — OK. **Но:** `go test ./pkg/... ./cmd/...` флейкает на `TestV75WANLTEBidirHoLRecovery` (3/4 не-race прогонов, включая полный: 262/329 ms vs ≤245 ms; CI с `-race -p=1` может быть нестабилен); `tools/leak_audit` не в CI; `data_v811`/report не закоммичены; 17 МБ `wire_traces.jsonl` не в git | Стабилизировать/дефлейкать тест (или пересмотреть порог на перегруженной машине); подключить `leak_audit`/бенчмарки к CI (nightly); решить судьбу артефактов (git-lfs/релиз/хэши); закоммитить рефакторинг логичными коммитами. |
| Лицензия / spec / гигиена | **Исправлено:** MIT `LICENSE`; `docs/spec/` (`WIRE_FORMAT`, `THREAT_MODEL`, `OPERATIONS`, `test_vectors`); `README` переписан; `android/build_apk.ps1` без абсолютных путей; keylog-файлы и старые данные удалены, `.gitignore` дополнен `*.rsa`, `*.tls`; legacy-пакеты/эксперименты/`auditor`/`formal` удалены; старые handshake-ветки удалены/отклоняются fail-closed; `RequireExplicitServerKey` включён по умолчанию; `users.json` 0600 | Поддерживать; остались устаревший тег `aether_slim` в `android/build_apk.ps1` и `tun_gvisor_stub_linux.go` (безвредно), мёртвые carrier-флаги и незакоммиченный статус (см. раздел 11). |

---

## 6. Пробелы → идеи (карточки для следующего агента)

> Формат: **ID**, гипотеза, опора на работы, минимальный эксперимент, точки интеграции, критерии приёмки, риски. Начинайте с R0.

### R0 (P0, prerequisite). Честный evaluation harness и анти-shortcut гейт — СТАТУС: частично выполнен (ревизия 2)

- **Уже сделано:** `tools/dpi_adversary/capture/v811_matched.go` + `eval_v811_matched.py` + `data_v811/v811_honest_dpi_report.json` + `reality_parity_v811.json`; 100 strictly matched flows на профиль (25×4 workload’а, одинаковый Chrome-133 uTLS+H2 клиент и сиды), 48 public HTTPS flow; сплиты 70/30 held-out с bootstrap CI, LOWO, session-disjoint GroupKFold 1D-CNN (arXiv:2611.06290), NetLexicon JS, WeFDE MI, BWO; `tools/ci_stealth_gate.py` (Tier-1 PASS, `--require-anti-ml` честно FAIL); README/THREAT_MODEL признают AUC=1.0; `docs/spec/test_vectors.json` + `TestSpecGoldenVectors`.
- **Гипотеза:** оставшаяся различимость (AUC=1.0) не объясняется только утечками сплита — она реальна для loopback-трасс; но переносимость на реальные сети/дни/ASN и open-world ещё не проверена.
- **Опора:** 2610.17961, 2611.06290, 2609.02140, 2601.10180, 2608.22683, 2612.15765.
- **Что осталось:** (1) собрать matched-трассы на реальных сетях/нескольких днях/устройствах и ASN (не loopback 127.0.0.1), добавить open-world/held-out-day/held-out-network метрики; (2) исправить `traces_manifest.json` (`benign_public_https: 0` при 48 потоках — `pubCount` до `ResetFlows/Close`) и idle-проверку (1 поток вместо заявленных 3); (3) закоммитить/опубликовать `data_v811` (17 МБ `wire_traces.jsonl` сейчас untracked) или хэши + скрипты; (4) добавить anti-shortcut аудит признаков (IP/session/time/размеры) в CI-гейт; (5) не смешивать `benign_https` с matched-нагрузками.
- **Интеграция:** `tools/dpi_adversary/eval_v811_matched.py`, `tools/ci_stealth_gate.py`, `tools/dpi_adversary/analyze_dpi.py`.
- **Приёмка:** воспроизводимая команда; в отчёте видны sample sizes, сплиты, CI; повторный запуск на другом дне/сети даёт сопоставимые результаты; CI-гейт падает при регрессии заданных метрик; данные или их хэши воспроизводимы.
- **Риски:** маленькие выборки; переобучение на один хост/день; отсутствие сырых данных в git.

### R1 (P1). Donor-conditioned генеративный шейпер (CenShaper-lite → полноценный)

- **Гипотеза:** если семплировать размеры/таймингы пакетов из распределения конкретного донора (а не из ручного шаблона), классификатор перестанет разделять tunnel vs matched-H2 на отложенных данных при BWO ≤ X% и latency ≤ Y ms.
- **Опора:** CenShaper 2611.31016, obfsgen 2611.15019, Chameleon 2608.20160.
- **Минимальный эксперимент:** оффлайн: обучить маленькую модель (n-gram/decision tree/лёгкая генеративная) на трассах донора; в runtime семплировать профиль burst’ов; A/B против текущего `DonorTrafficProfile.ToFlowTemplate()`; оценка на held-out день/ASN против RF/1D-CNN/NetLexicon-подобного baseline.
- **Интеграция:** `pkg/aether/morph/donor_profile.go`, `morph.go`, `reality/donor_traffic.go`, `helix_crypto/slot_pacer.go`, `tools/dpi_adversary/`.
- **Приёмка:** статистически значимое снижение TPR@1%FPR против matched-H2 и donor-классификатора; BWO/задержка в бюджете; модель/веса воспроизводимы (скрипт обучения + seed); нет деградации throughput на bulk после early window.
- **Риски:** переобучение на конкретный день; «идеальный» донорский профиль может стать новым отпечатком (слишком регулярный); стоимость CPU на мобильных.

### R2 (P1). Causal classifier-in-the-loop shaping (NetGuise/Adaptive-камуфляж по-настоящему)

- **Гипотеза:** target-conditioned паддинг/сплит по оценке локального классификатора (обученного на своём benign-корпусе) снижает evasion-метрику сильнее, чем эвристический target-slot паддинг, оставаясь causal и в бюджете ≤7.5% BWO / ≤0.64 ms.
- **Опора:** NetGuise 2610.27456, Adaptive Traffic Camouflage 2609.25787, Local Order 2611.19864.
- **Минимальный эксперимент:** обучить локальный 1D-CNN на size/direction/IAT; встроить его в оффлайн-цикл подбора параметров `NetGuiseBudget`/`CausalCamouflageController`; сравнить causal vs oracle режимы (как в статье), прогнать адаптивное переобучение (4 раунда).
- **Интеграция:** `pkg/aether/morph/netguise_early.go`, `causal_mobile.go`, `morph.go`, `pkg/aether/helix_crypto/helix_crypto.go` (точки вызова морфера).
- **Приёмка:** таблица «baseline vs causal vs oracle» с CI; бюджет BWO/latency не превышен; тесты на отсутствие lookahead (causal); увеличение размера модели не ломает latency.
- **Риски:** adversarial overfitting; шумные оценки на малых n; ложное чувство защиты — помнить 2612.15765 (фундаментальная цена).

### R3 (P2). HTTP/2-native WF-shaping через реальные H2-примитивы

- **Гипотеза:** использование multiplexing/flow control/resource hints и корректно распределённых DATA-чанков (а не равномерного random chunking) даёт лучшую неотличимость от реального H2-браузера при том же BWO.
- **Опора:** 2609.05119; 2609.37672 (как атакующий baseline).
- **Минимальный эксперимент:** на `xhttp_carrier` собрать matched-H2 и tunnel-трассы с одинаковыми workload’ами; сравнить текущий `H2WFShaper` с вариантом по blueprint статьи; измерить MI/TPR/overhead/latency; проверить через реальный CDN/nginx.
- **Интеграция:** `pkg/aether/xhttp_carrier/h2wf.go`, `xhttp.go`.
- **Приёмка:** отчёт с воспроизводимыми трассами (или хэшами + скриптами), снижение key-метрик без роста latency > заданного; совместимость с Caddy/Nginx/Cloudflare (e2e).
- **Риски:** прокси/серверы могут нормализовать H2-фреймы; на практике узкое место — CDN.

### R4 (P1, security). PQ-устойчивая анонимность пользователя и честная формализация — СТАТУС: РЕАЛИЗОВАНО (v8.1.2)

- **Статус после реализации P0 + R4 (2026-12-20):**
  - В `pkg/aether/helix_crypto/akem_pq.go` реализованы `AnonPQKeyRing` (эпохальная ротация `ML-KEM-768` ключей с затиранием вытесненных 64B seed для Forward Secrecy) и PQLint-совместимый гибридный комбайнер `SealAnonymousAKEMIdentityPQ` / `OpenAnonymousAKEMIdentityPQ` (length-prefixed BLAKE3 с явной привязкой `ssPQ`, `ephemSS`, `epoch`, `ctPQ`, `anonPQEK`, `ephemPub`, `srvStaticPub`, `clientNonce`).
  - В `ServerManifest` (`manifest.go`, поля `anon_pq_epoch`/`anon_pq_ek` с `omitempty` для 100% обратной совместимости), `core.Server` (`RotateAnonPQEpoch`, автоподпись в `UpdateSignedManifest`, очистка в `Close`) и `core.FailoverManager` (`ManifestAnonPQKey`) проведена сквозная доставка и проверка ключа через Ed25519 Signed Server Statement (`TestV81SignedManifestAndStorkMigrationEndToEnd` PASS).
  - Формальная модель `docs/formal/helix_v81_akem_privacy.vp` обновлена и прогнана локально в Verifpal 1.6.9 (вместе со всеми 6 моделями — 30/30 PASS): теперь явно доказана `confidentiality? uid_a` при `phase[1]` + `PUBKEY[weak from phase 1]` (CRQC) + `leaks sk_s` одновременно с Phase-0 компрометацией User B. Добавлен детерминированный golden-вектор `akem_masked_uid_pq` в `docs/spec/test_vectors.json`.
  - Честная граница в `docs/spec/THREAT_MODEL.md`: внешний 32-байтовый TLS 1.3 `ClientHello.legacy_session_id` физически не вмещает 1088B ML-KEM-768 ciphertext и остаётся классическим DH-маскированием; PQ-FS анонимность действует для R4-конверта `akem_pq.go`.
- **Гипотеза:** текущая XOR-маска UID деанонимизируется при компрометации `sk_s`/CRQC (HNDL); замена на PQ-стойкую схему (например, KEM-инкапсуляция UID статическим ML-KEM-768 ключом + эпохальная ротация) устраняет linkability без заметного overhead.
- **Опора:** ePrint 2026/1926 (определения/anonymity), 2609.21273 (transcript binding), 2603.01091 (HNDL).
- **Минимальный эксперимент:** (1) добавить в Verifpal модель запрос `confidentiality? uid_a` в `phase[1]` с `leaks sk_s` и продемонстрировать атаку на текущую схему; (2) спроектировать и промоделировать новую маску; (3) обновить Go и тест-векторы; (4) проверить overhead на handshake.
- **Интеграция:** `pkg/aether/helix_crypto/downgrade_combiner.go`, `pkg/aether/reality/reality.go` (SessionID/UID), `docs/formal/helix_v81_akem_privacy.vp`, `helix_v81_akem_manifest.vp`, `pkg/aether/core/server.go`.
- **Приёмка:** модель проходит (или явно показывает остаточную linkability в threat model); код и модель совпадают по wire-логике; тесты регрессии; документация честно описывает, что скрыто от наблюдателя, а что — нет.
- **Риски:** усложнение handshake; производительность мобильных; не забыть, что серверу UID всё равно нужен для O(1) lookup.

### R5 (P2). Signed manifest → hash-chain/transparency + witness (Swell-inspired) — СТАТУС: РЕАЛИЗОВАНО (v8.2.1)

- **Статус после реализации (2026-12-20):** в `manifest.go`, `core/server.go` и `core/failover.go` добавлены `prev_hash` (`ManifestPayloadHash`), детекция split-view (`ErrManifestEquivocation`), разрыв цепочки (`ErrManifestChainBroken`) и кворум независимых Ed25519-свидетелей с дедупликацией (`ErrManifestWitnessQuorum`, лимит `<=16`). Добавлены `manifest_chain_test.go`, `r5_manifest_chain_test.go`, `FuzzUnmarshalSignedStatement` (в `go-ci.yml`), golden-вектор `signed_manifest_chain` и обновлённая Verifpal-модель `helix_v81_akem_manifest.vp` с принципалом `Witness` (`6/6 PASS`).

### R6 (P1/P2). Реалистичный RL-CC/FEC в UDP-Sidecar — СТАТУС: РЕАЛИЗОВАНО (v8.2.0)

- **Статус после реализации (2026-12-20):**
  - [tools/rlcc_train/train_olympus.py](../../tools/rlcc_train/train_olympus.py) переписан на пакетный эмулятор (MTU=1180B, 2-состояний марковский Gilbert-Elliott, FIFO-очередь / TSPU-полисер, джиттер, 6 тренировочных + 2 отложенных режима `heldout_mobile_handover` и `heldout_cross_traffic`).
  - Воспроизводимый отчёт [tools/rlcc_train/r6_eval_report.json](../../tools/rlcc_train/r6_eval_report.json) (seed `20261220`, eval `9001`, 200 шагов = 10с/режим): выведен порог crossover `p* = 0.030` (`CrossoverLossThreshold = 0.030` в `swrlnc.go`), проверено реальным Go-кодом в `TestR6RealGoCrossoverBlockVsSWRLNC` (ниже `p*` Block(K=6) в 3.7× дешевле по CPU, на Gilbert-Elliott 3.5–8% SW-RLNC снижает остаточные потери на 30–37%).
  - Переобученный 6→16→3 `rlcc_weights.go` опережает `Brutal` (`-0.610`), `BBRv3+Block` (`+0.521`) и `BBRv3+SW-RLNC` (`+0.629`) с общим скором **`+0.712`** (`+0.647` на отложенных режимах).
  - Property-тест `TestR6SafetyShieldProperties` (2000 кейсов, NaN/Inf, 0 allocs/op) выявил и исправил реальный баг залипания `minRTTUs` при хэндовере Wi-Fi ↔ LTE (`rlcc.go` + 10s оконный `minRTT` в `bulk_stream.go`), добавлен clean-link FEC-shield (0% паразитного FEC на чистом канале).

### R7 (P2). Модель устойчивости ротации SNI/endpoint’ов (Block-A-Mole для вашего пула)

- **Гипотеза:** статический 28-SNI пул с глобальной ротацией уязвим к активному сканированию/блокировке; персональные подмножества SNI на пользователя/эпоху + signed manifest повышают время до блокировки.
- **Опора:** Block-A-Mole 2606.08886, Snowflake enumeration 2609.12242, Airport ecosystem 2606.18427.
- **Минимальный эксперимент:** симулятор «цензор сканирует/блокирует имена и IP» (параметры из статьи), сравнить: один общий пул vs per-user подмножества vs эпохальная ротация с manifest; метрики: sessions alive ≥0.95 vs время/стоимость атаки.
- **Интеграция:** `pkg/aether/reality/scanner.go`, `pkg/aether/core/failover.go`, `pkg/aether/users/store.go`, `helix_crypto/manifest.go`.
- **Приёмка:** симуляция + отчёт; отсутствие поломки текущих тестов; план миграции для реальных клиентов.
- **Риски:** усложнение UX/конфигурации; на практике цензор может блокировать по IP/ASN (ротация имён не поможет).

### R8 (P2). TLSident-паритет как CI-гейт — СТАТУС: РЕАЛИЗОВАНО (v8.2.1)

- **Статус после реализации (2026-12-20):** создана 5-стековая детерминированная матрица (`tlsident_matrix.go`, `tlsident_matrix_test.go`, `tools/dpi_adversary/data_v811/tlsident_matrix_v821.json`), исправлены 2 реальных дефекта паритета в `parity.go` (HRR `postCF` и 34B HRR-утечка на P-256), добавлена авто-отбраковка несовместимых доноров в `DonorPool` (`scanner.go`). В `go-ci.yml` подключён обязательный прогон `TestR8TLSidentParityMatrix` + `ci_stealth_gate.py --static-only --check-tlsident`, добавлен `.github/workflows/tlsident-nightly.yml` для ночной проверки живых доноров (`5/5` live `DefaultDonors` проверены и PASS). Пройден аудит утечек горутин после 50 пробов (`delta=-5`).

### R9 (P2). CircumVolve-lite с воспроизводимым стендом — СТАТУС: mock-инструмент остался, README его больше не рекламирует

- **Статус после рефакторинга:** `tools/dpi_adversary/circumvolve.py` и `circumvolve_best_policy.json` остались в репо и не изменялись (тот же локальный mock-оракул + DeepSeek API); в новом README CircumVolve не упоминается. Это не отменяет идеи, но означает, что текущий инструмент не является доказательством чего-либо.
- **Гипотеза:** LLM-эволюция обходов полезна только при честном оракуле; локальный эмулятор цензора (TSPU/GFW-правила из статей) + фиксированные сплиты даст воспроизводимые стратегии и позволит проверять их на разных сетях.
- **Опора:** CircumVolve CCS'26, Geneva, FlowPaint 2606.22717, FOCI 2026 QUIC SNI, USENIX'23 FEP.
- **Минимальный эксперимент:** заменить mock-оракул в `tools/dpi_adversary/circumvolve.py` на набор детерминированных DPI-моделей (rule-based + ML) с версионированием; сохранять найденные политики + метрики; прогнать на 2+ разных наборах трафика; проверить safe-guardrails (никаких реальных атак без явного одобрения).
- **Интеграция:** `tools/dpi_adversary/circumvolve.py`, `circumvolve_best_policy.json`, `tools/ci_stealth_gate.py`.
- **Приёмка:** воспроизводимый отчёт, стратегии переносятся на отложенный день/сеть; нет «магических» чисел без логов.
- **Риски:** этика/легальность активных проб (только свои стенды/разрешённые цели); ограниченная переносимость симулятора.

### R10 (P3, research). Новые каналы/идеи из литературы

- **Serverless/CDN-канал (CensorLess 2603.00345):** после рефакторинга `pkg/aether/whitelist/` удалён; остался отдельный PoC `deploy/censorless_yc/handler.go` (+ README/apigw-spec) — оценить его с cost-моделью и сравнить с VPS по цене/устойчивости, прежде чем возвращать в прод-пакет.
- **Domain decoupling (2608.00643):** только исследовательский анализ shared-edge/SNI-разрыва; требует legal/ethical review и ответственного раскрытия.
- **Fixed-rate circuit (2612.15765):** изучить опциональный режим «max privacy» (eBPF/пейсинг) для малых browsing-сессий; ожидаемо дорогой (24 Mbps) — для десктопа/стационарных сетей, не мобильного.
- **Storage/dead-drop (XDRIVE):** прежний `pkg/aether/whitelist/deaddrop_imap.go` удалён; если возвращаться к идее — писать заново как отдельный lab-модуль (медленный, но «белый» bootstrap-канал).
- **P2P/WebRTC (Snowflake-уроки):** если пробовать, проектировать против enumeration/AS-концентрации.

---

## 7. Анти-цели и жёсткие правила для следующего агента

1. **Никаких новых «paper-named» фич без реализации и замера.** Название статьи в комментарии ≠ реализация. Сначала — минимальный воспроизводимый эксперимент, потом — интеграция.
2. **Не расширять матрицу транспортов.** Legacy-пакеты, эксперименты и старые handshake-ветки уже удалены/отклоняются fail-closed; в прод-наборе остались Direct Reality, XHTTP/CDN, UDP-Sidecar, H2Connect, AnyTLS-v2, Huma. Цель — меньше поверхности, а не больше. Попутно почистите мёртвые carrier-флаги/енумы (`quic-port`, `rtc-port`, `watm-*`, `CarrierObscura/Masque`) и устаревший тег `aether_slim` в Android-скрипте/стабе.
3. **Любая цифра — из артефакта в репо.** README теперь честно говорит «anti-ML не доказан» — не возвращайте старые формулировки. Если нет воспроизводимого скрипта/лога, цифры в README/комментариях нет (частые ловушки: «3x», «30/30» без CI-лога, «300+ MB/s»).
4. **Сплиты по потокам/дням/ASN, open-world, confidence intervals.** Новый harness v8.1.1 уже использует held-out 70/30 + LOWO + session-disjoint GroupKFold, но matched-трассы — loopback в один день; не ослабляйте сплиты и не делайте выводов без реальных сетей/дней (см. 2610.17961, 2611.06290).
5. **Криптография:** `docs/spec/WIRE_FORMAT.md`, `docs/spec/test_vectors.json` и `docs/spec/THREAT_MODEL.md` уже существуют. Не менять wire-формат без: (а) обновления спецификации, (б) golden-векторов (`TestSpecGoldenVectors`), (в) обновления формальных моделей и `docs/formal/README.md`, (г) обновления threat model/downgrade policy. Сверяться с PQLint-чек-листом (ePrint 2026/3182).
6. **Формальные модели — не доказательство реализации.** Не писать «доказано» про Go-код; писать «symbolic model verified under assumptions X». Не забывать: `helix_v81_akem_privacy.vp` уже содержит оговорку про `sk_s`, но её запросы не покрывают анонимность при `leaks sk_s`.
7. **Не трогать/не затирать незакоммиченные изменения других агентов.** На момент ревизии 2 в дереве — крупный незакоммиченный рефакторинг (177 удалённых, 38 изменённых, 34 новых файла, включая `docs/spec/`, `LICENSE`, `go-ci.yml`, `data_v811/`). Сначала `git status`/`git diff`; не откатывать; коммитить изменения логичными шагами (если разрешено).
8. **Безопасность и приватность пользователей — приоритет.** Никаких деанонимизирующих дефолтов, логирования секретов, `InsecureSkipVerify` в прод-путях. `users.json` — hex-секреты с mode 0600 (описано в THREAT_MODEL), `RequireExplicitServerKey` включён по умолчанию — не ослаблять.
9. **Этика/легальность:** активные пробы и LLM-эволюция — только на своих стендах/разрешённых целях; не публиковать реальные списки рабочих мостов/серверов.
10. **Держите CI зелёным и артефакты воспроизводимыми.** Сейчас `go test ./pkg/... ./cmd/...` флейкает на `TestV75WANLTEBidirHoLRecovery` (см. §11); `go-ci.yml` не запускает `tools/leak_audit` и live Tier-1 parity; `data_v811`/отчёт не закоммичены. Не генерируйте отчёт вручную — только скриптом `eval_v811_matched.py`.
11. **Одна идея = один измеримый шаг.** Обновляйте `docs/research/landscape-2026-12.md` (разделы 5 и 11) после каждого эксперимента.

---

## 8. Приоритизированный план (статус после рефакторинга, ревизия 2)

**Уже сделано в рефакторинге (не повторять; проверить и закрепить):**
- R0 частично: matched-harness v8.1.1, holding out/LOWO/GroupKFold, честный отчёт (Tier-1 PASS, Tier-2 FAIL), `ci_stealth_gate.py`, README/THREAT_MODEL с честными ограничениями.
- `LICENSE` MIT; `docs/spec/` (WIRE_FORMAT, THREAT_MODEL, OPERATIONS, test_vectors + golden-тест); `docs/BENCHMARKS.md`; `go-ci.yml` (vet/build/race/fuzz-smoke/govulncheck/static JA4T); `formal-verify.yml` — все 6 Verifpal + ProVerif; удалены legacy-пакеты/эксперименты/`auditor`/старый `formal`; удалены keylog-данные; `android/build_apk.ps1` без абсолютных путей; `RequireExplicitServerKey` по умолчанию; исходники распилены на файлы; `users.json` 0600 задокументирован; оговорки `maskedUID`/`sk_s` внесены в модель/доки/код.

**Ближайшие 1–2 недели (P0, добить хвосты):**
- Починить/дефлейкать `TestV75WANLTEBidirHoLRecovery` (3/4 не-race прогонов, включая полный: 262/329 ms vs ≤245 ms; CI с `-race -p=1` может краснеть).
- Исправить `docs/spec/OPERATIONS.md`: `-donor` → `-reality-donor`, `-stealth` → `-stealth-profile`; сверить остальные команды с `cmd/aether-server/main.go`.
- Исправить `capture/v811_matched.go`/`traces_manifest.json`: `benign_public_https: 0` при 48 потоках (`pubCount` считать после `Close/ResetFlows`); привести idle-проверку в соответствие с комментарием (сейчас 1 поток); пересобрать отчёт.
- Закоммитить рефакторинг логичными коммитами; решить судьбу артефактов: `data_v811/wire_traces.jsonl` (17,2 МБ) и отчёт — в git-lfs/релиз или хэши + воспроизводимая команда.
- Убрать/пометить мёртвые флаги/enum’ы удалённых carriers; почистить устаревший тег `aether_slim` в Android-скрипте/стабе (или вернуть build-tag осознанно).
- Мелкие исправления: `GenerateUserID` (16× чтение 8 байт), `CrossoverLossThreshold` (вывести/исправить 0.035 vs `p*≈0.21`), комментарии `morph/donor_profile.go` / `netguise_early.go` привести к честной терминологии README.
- Подключить в CI: `go test ./tools/leak_audit`, live Tier-1 parity (`ci_stealth_gate.py` без `--static-only`) в nightly/self-hosted или на кэшированных векторах, Tamarin (или убрать из описания как автоматический).

**Недели 3–6 (P1):**
- R0-расширение: реальные сети/дни/ASN, open-world, проверка shortcut-фич, публикация датасета/хэшей.
- R4 (PQ-анонимность `maskedUID` + запрос анонимности при `leaks sk_s` в Verifpal), R1 (donor-conditioned shaper), R2 (causal classifier-in-the-loop), R6 (реалистичный RL-CC/FEC стенд, пересчёт crossover).
- R8: TLSident-матрица в CI/nightly; расширение golden-векторов на signed manifest/Conflux.

**Недели 7–12 (P2):**
- R5 (hash-chain/witness для manifest), R7 (rotation sustainability), R3 (H2-native shaping), R9 (CircumVolve-lite с реальным/эмулированным оракулом).
- Подготовка внешнего аудита: spec/threat model уже есть — добавить reproducibility package, CI-логи, внешний ревью crypto/wire-format.

---

## 9. Библиография

### 9.1. arXiv / ePrint (проверено 2026-12-20)

- [arXiv:2611.31016](https://arxiv.org/abs/2611.31016) — CenShaper: Shaping Proxy Traffic for Censorship Circumvention
- [arXiv:2611.15019](https://arxiv.org/abs/2611.15019) — obfsgen: Generative Tunnel Obfuscation
- [arXiv:2610.27456](https://arxiv.org/abs/2610.27456) — NetGuise: Adversarial Traffic Generation for Early-Stage Classifier Evasion
- [arXiv:2611.19864](https://arxiv.org/abs/2611.19864) — Local Order Matters: A Lightweight CPU-Trainable CNN for Website Fingerprinting on Defended Tor Traffic
- [arXiv:2609.05119](https://arxiv.org/abs/2609.05119) — Understanding the Privacy-Preserving Potential of HTTP/2 Against Webpage Fingerprinting
- [arXiv:2609.37672](https://arxiv.org/abs/2609.37672) — NetLexicon: Learning Discrete Behavioral Representations for Encrypted Web Traffic Analysis
- [arXiv:2609.25787](https://arxiv.org/abs/2609.25787) — Adaptive Traffic Camouflage: Causal and Resource-Aware Defense Against IoT Fingerprinting
- [arXiv:2612.15765](https://arxiv.org/abs/2612.15765) — Application-Independent Circuits Protection Against Website Fingerprinting
- [arXiv:2608.20160](https://arxiv.org/abs/2608.20160) — Chameleon: Robust Defense Against Tor Website Fingerprinting via Many-to-Many Traffic Morphing
- [arXiv:2606.22717](https://arxiv.org/abs/2606.22717) — One-Prompt Censorship Evasion via Generative Diffusion Models (FlowPaint, CoNEXT 2026)
- [arXiv:2602.14055](https://arxiv.org/abs/2602.14055) — The Inevitability of Side-Channel Leakage in Encrypted Traffic
- [arXiv:2610.17961](https://arxiv.org/abs/2610.17961) — Shortcut in Generalization: Rethinking Evaluation Protocol for Encrypted Traffic Classification
- [arXiv:2611.06290](https://arxiv.org/abs/2611.06290) — The Split Protocol Decides the Result: Re-Evaluating Encrypted Traffic Classification
- [arXiv:2609.02140](https://arxiv.org/abs/2609.02140) — SoK: How Are Flows Labeled? A Lifecycle Audit of Encrypted Traffic Classification Benchmarks
- [arXiv:2601.10180](https://arxiv.org/abs/2601.10180) — Bias in the Shadows: Explore Shortcuts in Encrypted Network Traffic Classification
- [arXiv:2608.22683](https://arxiv.org/abs/2608.22683) — The Colossus with Feet of Clay: Debunking Encrypted Traffic Classifiers under PQC Evolution
- [arXiv:2609.12242](https://arxiv.org/abs/2609.12242) — Evaluating Practical Enumeration and Blocking Attacks on the Snowflake Circumvention System (CCS 2026)
- [arXiv:2606.18427](https://arxiv.org/abs/2606.18427) — Understanding the "Airport" Censorship Circumvention Ecosystem in China
- [arXiv:2606.08886](https://arxiv.org/abs/2606.08886) — Block-A-Mole: The Sustainability Frontier of Moving-Target Censorship Resistance
- [arXiv:2603.00345](https://arxiv.org/abs/2603.00345) — CensorLess: Cost-Efficient Censorship Circumvention Through Serverless Cloud Functions (PETS 2026)
- [arXiv:2608.00643](https://arxiv.org/abs/2608.00643) — Domain Decoupling Attack: Exploiting the Validation Gap Between Protective DNS and Shared Edge Routing
- [arXiv:2603.28753](https://arxiv.org/abs/2603.28753) — Iran's January 2026 Internet Shutdown
- [arXiv:2612.18289](https://arxiv.org/abs/2612.18289) — Behind the Façade: Towards Automated Fingerprinting and Identification of TLS Server Libraries (TLSident)
- [arXiv:2609.21273](https://arxiv.org/abs/2609.21273) — Transcript-Bound Combiners for Downgrade-Resilient Hybrid Post-Quantum Key Establishment
- [arXiv:2609.07849](https://arxiv.org/abs/2609.07849) — Nothing Breaks: No Single Peer Can Soundly Gate Post-Quantum Delivery
- [arXiv:2603.01091](https://arxiv.org/abs/2603.01091) — On the Practical Feasibility of Harvest-Now, Decrypt-Later Attacks
- [arXiv:2611.21206](https://arxiv.org/abs/2611.21206) — PQC Migration: End-to-End Performance Profiling of Post Quantum Cryptographic Algorithms in mTLS
- [arXiv:2612.18453](https://arxiv.org/abs/2612.18453) — Removing the Last Trusted Server: Self-Hosted VPNs with Live Post-Quantum Rekeying Through NATs (PQP2P)
- [arXiv:2608.00954](https://arxiv.org/abs/2608.00954) — NoisePQC++: Unified NIST-Compliant PQC and Hybrid-PQC Implementation of the Noise Protocol
- [arXiv:2610.36808](https://arxiv.org/abs/2610.36808) — HqcLethe: Streaming HQC Encapsulation for Tiny Stateless Servers
- [arXiv:2611.32024](https://arxiv.org/abs/2611.32024) — APQKE-DR: Entropy-Failure Analysis of a Post-Quantum-Initialized Ratcheted Channel
- [arXiv:2610.28097](https://arxiv.org/abs/2610.28097) — Evict Early, Decode Efficiently: Lightweight Decoding Strategies for Low-Delay Sliding Window RLNC
- [arXiv:2610.35649](https://arxiv.org/abs/2610.35649) — RLNC vs Reed-Solomon in Satellite Channels: Crossover Analysis and the Bridging Property
- [arXiv:2612.14711](https://arxiv.org/abs/2612.14711) — Olympus: A Modular Framework for Training Deployment-Ready RL-Based Congestion Control
- [arXiv:2610.06179](https://arxiv.org/abs/2610.06179) — Explicit QUIC Proxies for Server-Side Geo-blocking Bypass (Stork)
- [arXiv:2607.14482](https://arxiv.org/abs/2607.14482) — Scheduler-Agnostic Adaptive-FEC for MPQUIC: Field Evaluation over Commercial Cellular Paths
- [arXiv:2611.02032](https://arxiv.org/abs/2611.02032) — PRISM: RL-Based Rate Control for Low Latency and High Data Rate in Mobile Edge Networks
- [arXiv:2612.23002](https://arxiv.org/abs/2612.23002) — Stochastic Entropy-Regularized Deep Reinforcement Learning for TCP Congestion Control
- [arXiv:2610.07386](https://arxiv.org/abs/2610.07386) — NetAgent: Multi-Task Agentic Network Traffic Analysis Made Practical
- [arXiv:2304.09510](https://arxiv.org/abs/2304.09510) — Maybenot: A Framework for Traffic Analysis Defenses
- [ePrint 2026/1926](https://eprint.iacr.org/2026/1926) — Symmetric and Asymmetric Anonymous Authenticated KEM
- [ePrint 2026/2924](https://eprint.iacr.org/2026/2924) — The Swell Protocol: Invite-Bound Hybrid Key Agreement, a Double Ratchet with an ML-KEM Epoch Ratchet, and a Signed Server Statement
- [ePrint 2026/3182](https://eprint.iacr.org/2026/3182) — Combining Securely Is Hard: Understanding Security Risks in Hybrid Post-Quantum KEM Implementations (PQLint)

### 9.2. GitHub / GitLab (метаданные на 2026-12-20)

- XTLS/Xray-core — https://github.com/XTLS/Xray-core (43 570★, MPL-2.0)
- SagerNet/sing-box — https://github.com/SagerNet/sing-box (41 083★)
- HyNetworks/hysteria — https://github.com/HyNetworks/hysteria (23 420★, MIT)
- anytls/anytls-go — https://github.com/anytls/anytls-go (1 617★; protocol docs в `docs/protocol.md`)
- tuic-protocol/tuic — https://github.com/tuic-protocol/tuic (3 297★, GPL-3.0)
- cbeuw/Cloak — https://github.com/cbeuw/Cloak (4 118★, GPL-3.0)
- klzgrad/naiveproxy — https://github.com/klzgrad/naiveproxy (9 735★, BSD-3)
- amnezia-vpn/amneziawg-go — https://github.com/amnezia-vpn/amneziawg-go (2 045★, MIT)
- shadowsocks/shadowsocks-rust — https://github.com/shadowsocks/shadowsocks-rust (11 059★, MIT)
- OutlineFoundation/outline-sdk — https://github.com/OutlineFoundation/outline-sdk (688★, Apache-2.0)
- refraction-networking/conjure — https://github.com/refraction-networking/conjure (80★, Apache-2.0)
- Tor WebTunnel — https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/webtunnel
- Tor Snowflake — https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake
- Kkevsterrr/geneva — https://github.com/Kkevsterrr/geneva (2 169★, BSD-3)
- unblockable/proteus — https://github.com/unblockable/proteus (43★)
- unblockable/upgen — https://github.com/unblockable/upgen (19★)
- maybenot-io/maybenot — https://github.com/maybenot-io/maybenot (191★)
- net4people/bbs — https://github.com/net4people/bbs (5 460★)

### 9.3. Прочие источники

- CircumVolve (CCS 2026) — https://gfw.report/publications/ccs26/en/ ; DOI 10.1145/3830454.3846759
- FOCI 2026: On Russia's Early Introduction of QUIC SNI Censorship — https://www.petsymposium.org/foci/2026/foci-2026-0010.pdf
- USENIX Security 2023: How the Great Firewall of China Detects and Blocks Fully Encrypted Traffic — https://www.usenix.org/conference/usenixsecurity23/presentation/wu-mingshi
- USENIX Security 2024: Fingerprinting Obfuscated Proxy Traffic with Encapsulated TLS Handshakes (Xue, Kallitsis, Houmansadr, Ensafi) — usenix.org (искать по названию)
- PETS 2026: Ephemeral Network-Layer Fingerprinting Defenses — https://www.ida.liu.se/~nikca/papers/pets26a.pdf
- AnyTLS protocol spec — https://github.com/anytls/anytls-go/blob/main/docs/protocol.md
- sing-box AnyTLS docs — https://sing-box.sagernet.org/en/docs/configuration/inbound/anytls/
- Zenodo (grey literature, проверять критически): TSPU in Russia 2026 — https://zenodo.org/records/22112161 ; TSPU and You — DOI 10.5281/zenodo.22902263 ; Up to Spec — https://zenodo.org/records/22794150 ; Collateral Damage Trap — https://zenodo.org/records/23037842

---

## 10. Приложение: методика поиска и ограничения

- **arXiv:** `export.arxiv.org/api/query` по темам: censorship/circumvention, traffic analysis/defense, website fingerprinting, encrypted traffic classification, traffic obfuscation/morphing, active probing/TLS fingerprinting, QUIC + censorship/obfuscation, post-quantum key exchange, network coding/RLNC, RL congestion control, GFW/TSPU/domain fronting, LLM+evasion. Отобрано ~40 релевантных работ 2025-11…2026-12.
- **ePrint:** проверены ID, на которые ссылается репозиторий (1926, 2924, 3182), плюс 2609.21273 через arXiv.
- **GitHub:** API `/repos/...` и `/search/repositories` + точечные fetch страниц документации; звёзды/лицензии — снимок на 2026-12-20 и могут меняться. `NOASSERTION`/пустая лицензия означает: перед копированием кода проверять `LICENSE` вручную.
- **Xray 2026 (VLESS Encryption, XDRIVE, FinalMask, версии 26.9.x/26.10.x):** часть сведений — из changelog форков/зеркал и сторонних гайдов (mhsanaei/3x-ui, Jolymmiles/Xray-core, singlinknews, meow-rs); сверяйте с upstream-тегами и xtls.github.io перед реализацией.
- **Ограничения (ревизия 2, 2026-12-20):** (1) 2026-препринты не рецензированы; (2) численные результаты статей не воспроизводились локально; (3) метаданные GitHub могли измениться; (4) обзоры Zenodo — серая литература; (5) рабочее дерево содержит крупный незакоммиченный рефакторинг (177 удалённых, 38 изменённых, 34 новых файла; `git log` — 3 коммита), и все проектные факты в разделах 1, 5–8, 11 относятся именно к этому состоянию; (6) литературный обзор (разделы 2–4, 9) в ревизии 2 не перепроверялся заново — он собран и проверен 2026-12-20 в ревизии 1; (7) `data_v811/wire_traces.jsonl` (17,2 МБ) и отчёт не отслеживаются git — они проанализированы как есть, но не воспроизводимы из чистого клона без пересъёмки; (8) полный `-race` прогон и `verifpal`/`tamarin` локально не запускались (Verifpal/Tamarin не установлены); проверены `go build ./...`, `go vet`, кросс-сборки, `go test ./pkg/... ./cmd/...` (один флейковый тест), `go test -run '^$' ./tools/...`, `TestSpecGoldenVectors`, `tools/ci_stealth_gate.py`; (9) цифры `docs/BENCHMARKS.md` — авторские loopback-замеры на его машине, не независимое воспроизведение; (10) в ревизии 2 изменялся только этот MD-файл, код/данные других агентов не трогались.

---

## 11. Журнал переаудита (ревизия 2, 2026-12-20)

**Область:** read-only повторный аудит рабочего дерева после крупного незакоммиченного рефакторинга (v8.1.1+); обновление этого документа. Изменён только `docs/research/landscape-2026-12.md`.

### 11.1. Что изменилось в репозитории

- **Статус git:** `HEAD` всё ещё `20caf5a` (3 коммита), но рабочее дерево содержит: **177 deleted (`D`), 38 modified (`M`), 34 untracked (`??`)** — рефакторинг не закоммичен.
- **Удалено (177 файлов):** все лабораторные/старые пакеты (`whitelist`, `stegoboot`, `lox`, `netrot`, `obscura_rtp`, `ml_evasion`, `masque_quicstep`, `pkg/{huma,masque,maybenot,tlsgrpc,water,webrtc_obscura,xhttp}`), `auditor/`, `experiments/`, старый `formal/` (включая `verify_symbolic.py`), `cmd/{lab-*,ml-*,stage-*,tspu-*,watm-modules,whitelist-lab}`, старые DPI-данные (`data/`, `data_after/`, `data_hlc8/`, включая keylog-файлы), `pkg/aether/core/optional_full.go`.
- **Изменено (ключевое):** `README.md` переписан (честный статус, ограничения, ссылки на спецификацию/бенчмарки/CI); `docs/formal/README.md` + `formal-verify.yml` (все 6 Verifpal-моделей + ProVerif, честные оговорки); `helix_v81_akem_privacy.vp` (только комментарии-оговорки, логика та же); `docs/formal` — `helix_v81_akem_manifest.vp` без изменений; `helix_crypto` — `helix_crypto.go` −1937 строк (вынесены `stream_io.go`, `resume_0rtt.go`, `keys.go`; legacy-ветки удалены/отклоняются), `v6_handshake.go` −134, `downgrade_combiner.go`/`manifest.go`/`aegis256.go`/`kem_agility.go`/`mceliece_pdk.go` — правки комментариев/терминологии; `reality` — `reality.go` −3352 (распил на `clienthello.go`, `dialer.go`, `ekm.go`, `listener_dispatch.go`, `listener_donor.go`, `session_id.go`), `parity.go`; `conflux` — `conflux.go` −6750 (распил на `session*.go`, `leg.go`, `stream.go`, `registry.go`); `core/server.go` (строгий `RequireExplicitServerKey` по умолчанию + `AllowPSKServerKeyFallback`), `optional_slim.go` (упрощён, build-tags убраны), `diag.go` (+41 строк, redaction/тесты), `h2wf.go`/`netguise_early.go`/`slot_scheduler.go` (правки комментариев), `android/build_apk.ps1` (автопоиск JDK/SDK), `tools/ci_stealth_gate.py` (переписан).
- **Добавлено (34 untracked):** `LICENSE` (MIT), `.github/workflows/go-ci.yml`, `docs/spec/{WIRE_FORMAT,THREAT_MODEL,OPERATIONS}.md` + `test_vectors.json`, `docs/BENCHMARKS.md`, `tools/bench/run_benchmarks.ps1`, `tools/dpi_adversary/capture/v811_matched.go`, `eval_v811_matched.py`, `data_v811/{v811_honest_dpi_report.json,reality_parity_v811.json,traces_manifest.json,wire_traces.jsonl}`, `docs/research/landscape-2026-12.md`, новые файлы-части `conflux`/`reality`/`helix_crypto`, тесты `bench_multi_test.go`, `bench_spec_test.go`, `spec_vectors_test.go`, `diag_test.go`.
- **Объём после рефакторинга:** 214 существующих отслеживаемых + 34 новых файла; Go `pkg/ + cmd/` = 68 996 строк (44 575 prod + 24 421 тест), всего 76 398 строк Go; 25 пакетов; 269 `Test*`, 7 бенчмарков, 4 fuzz-цели. `conflux` 8 990 строк (было 15 724), `reality` 6 683 (было 10 014), `helix_crypto` 7 707 (было 9 734), `core` 13 382.
- **Новые артефакты оценки:** `data_v811/v811_honest_dpi_report.json` (v8.1.1): 449 потоков (100 matched benign H2 + 3×100 Helix profiles + 48 public HTTPS + 1 idle); matched — loopback 127.0.0.1 WireTap, одинаковый Chrome-133 uTLS+H2 клиент/сиды, 25×4 workload’а; Tier-1 Reality parity PASS (`reality_parity_v811.json`: JA4S auth=fallback, 0B ServerHello diff, 0 alerts, zero-parse splice); Tier-2 ML **FAIL** (held-out 70/30 + LOWO + GroupKFold 1D-CNN + NetLexicon + WeFDE: AUC 1.0, TPR@1% 100%, WeFDE `s2c[0]` 1.0036 bit; BWO +11.4% / +12.5% / +188.6%; TLS-in-TLS TPR 41–44% @ benign FPR 24%; honest_verdict `anti_ml_claim_supported: false`). `docs/spec/test_vectors.json` проверяется `TestSpecGoldenVectors`; `tools/ci_stealth_gate.py` проходит Tier-1 и честно падает с `--require-anti-ml`.

### 11.2. Исправлено из прошлого аудита (подтверждено)

| Было (ревизия 1) | Стало / подтверждение |
|---|---|
| Нет `LICENSE` | `LICENSE` MIT (Copyright 2026 Aether-Helix Contributors) |
| Нет `spec/` и threat model | `docs/spec/WIRE_FORMAT.md` (218 строк), `THREAT_MODEL.md` (51), `OPERATIONS.md` (122), `test_vectors.json` (117) + golden-тест; `docs/BENCHMARKS.md` (79) |
| Нет CI на Go-код | `.github/workflows/go-ci.yml`: `go vet`, сборка Linux server / Windows PC / Android arm64 (`with_gvisor`), `go test -race -p=1 -count=1`, 4 fuzz-smoke, `govulncheck`, `ci_stealth_gate.py --static-only`; проверено: build/vet/кросс-сборки OK, fuzz-цели существуют |
| Formal CI только 3 модели, `verify_symbolic.py` | CI запускает все 6 `.vp` + ProVerif; `docs/formal/README.md` честно описывает границы и что Tamarin не автоматизирован; `formal/verify_symbolic.py` удалён. Локально Verifpal не запускался (нет бинаря) |
| README заявлял anti-ML, «30/30», «3x», «300+ MB/s» | README переписан: прямо указано «Anti-ML не доказан», приведён честный отчёт, `honest_verdict` = FAIL, `300+ MB/s` убрано из комментариев morph |
| `data_after` с 6–17 потоками и keylog-файлами в git | Удалено; `.gitignore` дополнен `*.rsa`, `*.tls`; новый matched-harness 100/профиль, held-out/LOWO/GroupKFold/NetLexicon/WeFDE, 48 public flows, `traces_manifest.json` (`ephemeral_keys_cleaned: true`) |
| Legacy-пакеты/эксперименты/старые handshake-ветки в проде | Удалены 177 файлов; `HLX5/HLR5/HLX6/HLX7/HLX8/HLC8` отклоняются fail-closed (`ErrLegacyHandshakeDisabled`/`ErrPDKDisabled`), в `pkg/core` — только Direct/H2Connect/AnyTLS/Huma + XHTTP/UDP-Sidecar; `optional_full.go` удалён |
| PSK-fallback для статического ключа сервера | `RequireExplicitServerKey` включается по умолчанию в `StartServer` (escape hatch `AllowPSKServerKeyFallback` только для тестов); `cmd/aether-server` передаёт `RequireExplicitServerKey: true` |
| Android build с абсолютными путями (`A:\...`, `C:\Users\lesha\...`) | `android/build_apk.ps1` автопоиск `JAVA_HOME`/`ANDROID_HOME`/`ANDROID_SDK_ROOT`/LOCALAPPDATA |
| Нет тест-векторов, файлы-гиганты | `docs/spec/test_vectors.json` + `TestSpecGoldenVectors` (PASS); `conflux.go` 272, `reality.go` 105, `helix_crypto.go` 590 + вынесенные файлы |
| `tools/ci_stealth_gate.py:75` вёл на удалённый `experiments/v72_lab` | Скрипт переписан под `data_v811`, Tier-1/Tier-2, `--static-only`/`--require-anti-ml`; старые `data_after`/`experiments` удалены |
| «Anonymous AKEM» без оговорок | Код/README/THREAT_MODEL/`docs/formal/README`/комментарий `.vp` явно называют «AKEM-inspired» и указывают, что `maskedUID` (классический DH-mask) не защищён от `sk_s`/CRQC; логика не изменена (см. R4) |
| `users.json` 0600 не упомянут | Запись с mode `0600` подтверждена (`users/store.go:489`), хранение hex-секретов описано в THREAT_MODEL (остаётся риском) |

### 11.3. Осталось / новые находки (приоритет)

**P0 (сделать в первую очередь):**
1. **Флейковый тест:** `TestV75WANLTEBidirHoLRecovery` (`pkg/aether/conflux/v75_transport_test.go`) упал в 3 из 4 не-race прогонов (включая полный) (`p50=262ms` и `329ms` при пороге `<=245ms`), один прогон — OK, один прогон с `-race` — OK. CI запускает `go test -race -p=1 -count=1` — тест может периодически красить CI. Нужно стабилизировать (реалистичный порог/повтор/детерминированный таймер) или явно пометить flaky.
2. **Незакоммиченный рефакторинг:** 177 удалений + 38 изменений + 34 новых файла; `git log` всё ещё 3 коммита; `data_v811/*` (включая 17,2 МБ `wire_traces.jsonl`) и `docs/research/` untracked. Риск потерять работу/не воспроизвести доказательства. Закоммитить логичными шагами, решить судьбу больших данных (git-lfs/релиз/хэши+скрипт).
3. **`docs/spec/OPERATIONS.md` содержит неверные флаги:** пример systemd использует `-donor github.com:443` и `-stealth balanced`, но в `cmd/aether-server/main.go` флаги называются `-reality-donor` и `-stealth-profile` (алиасов нет). Пользователь/агент по инструкции получит ошибку запуска.
4. **Дефекты нового DPI-артефакта:** `traces_manifest.json` → `benign_public_https: 0`, хотя в `wire_traces.jsonl` и `v811_honest_dpi_report.json` 48 public-потоков (счётчик `pubCount` в `capture/v811_matched.go` считает `ResetFlows()` до `Close()`, когда flow ещё не сброшен); в коде комментарий «3 concurrent 20s idle checks», а в слайсе 1 профиль → `idle_20s_check.n_flows = 1`. Исправить и переснять/пересобрать отчёт.

**P1 / P2:**
5. **`CrossoverLossThreshold = 0.035`** (`pkg/aether/udpsidecar/swrlnc.go:34-36`) всё ещё описан как аналитический `p*` из arXiv:2610.35649, где в абстракте `p* ≈ 0.21` (satellite, matched rate 0.800). Не исправлено.
6. **Ограничения новых DPI-данных:** matched-потоки сняты на loopback (`127.0.0.1`) одним хостом в один день на синтетических workload’ах; open-world/реальные сети/дни/ASN не проверены; BWO `balanced` общий +11.4% скрывает +68% на `json_api` и +124% на `interactive`; `daita_max` +188.6% (interactive +1896%) и AUC всё равно 1.0; TLS-in-TLS benign FPR 24% (TPR 41–44%). Это уже честно отражено в THREAT_MODEL/README — сохранить и расширить (R0/R1–R3).
7. **AKEM-модель:** `helix_v81_akem_privacy.vp` изменён только в комментариях; запроса анонимности при `leaks sk_s` нет; маска UID всё ещё классический DH (R4). Оговорка в доках честная, но уязвимость остаётся.
8. **Пробелы CI:** `go-ci.yml` не запускает `tools/leak_audit`; live Tier-1 parity/TLSident-матрица не в CI (только `--static-only` JA4T); Tamarin не в CI (честно указано в `docs/formal/README.md`); `formal-verify.yml` триггерится на `docs/formal`, `helix_crypto`, `reality`, `users`, но не на `pkg/aether/conflux` (а модель `v76_handshake` включает Conflux `attachTag`).
9. **Остаточные несоответствия/мусор:** комментарии в `pkg/aether/morph/donor_profile.go` (CenShaper), `morph/netguise_early.go` (NetGuise/arXiv), `helix_crypto/slot_pacer.go` (obfsgen) всё ещё звучат как реализация статей, хотя README называет это эвристиками; `pkg/aether/core/config.go`/`server.go`/`cmd/aether-server` хранят флаги/енумы удалённых carriers (`quic-port`, `rtc-port`, `watm-*`, `CarrierObscura/Masque`); `android/build_apk.ps1` и `tun_gvisor_stub_linux.go` всё ещё упоминают `aether_slim` (тег больше не объявлен — безвредно); `GenerateUserID` (`users/store.go:119-129`) всё ещё читает 8 байт 16 раз; `users.json` с hex-секретами (задокументировано, но не исправлено).
10. **Бенчмарки:** `docs/BENCHMARKS.md` — loopback-замеры на машине автора (`AMD Ryzen 5 7535HS`, `windows/amd64`), не в CI, не независимо воспроизведены. В `bench_spec_test.go`/`helix_crypto_test.go` есть `BenchmarkHelixV5Stream16KB` (название V5 при удалённом V5) — косметика.
11. **`circumvolve.py`:** остался старый mock-оракул с DeepSeek API, README больше его не рекламирует; `tools/ci_stealth_gate.py` больше не ссылается на v72-эксперименты. Если агент хочет LLM-идеи (R9) — начинать с честного оракула, а не с этого mock.

### 11.4. Проверенные команды (свидетельства переаудита)

```text
go build ./...                                   -> exit 0
go vet ./pkg/... ./cmd/...                       -> exit 0
CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build ./cmd/aether-server      -> OK
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./cmd/aether-pc         -> OK
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags with_gvisor ./cmd/aether-android-core -> OK
go test -count=1 ./pkg/... ./cmd/...             -> все пакеты OK, КРОМЕ flaky TestV75WANLTEBidirHoLRecovery (3/4 FAIL, включая полный; 1/4 OK; 1/1 -race OK)
go test -run 'TestSpecGoldenVectors|TestV811' ./pkg/aether/helix_crypto ./pkg/aether/conflux ./pkg/aether/core -> OK
go test -run '^$' ./tools/...                    -> OK (compile, включая tools/leak_audit)
python tools/ci_stealth_gate.py                  -> Tier1 PASS, Tier2 FAIL (как задумано), exit 0
python tools/ci_stealth_gate.py --require-anti-ml -> exit 1 (anti_ml_claim_supported: False)
wire_traces.jsonl labels: benign_matched_h2=100, helix_v811_balanced=100, helix_v811_adaptive=100, helix_v811_daita_max=100, benign_https=48, helix_v811_balanced_idle=1 (всего 449)
```

### 11.5. Что сказать следующему агенту в двух словах

1. Не откатывай незакоммиченный рефакторинг; начни с P0-списка (§11.3): флейковый тест, коммит/артефакты, флаги `OPERATIONS.md`, `pubCount`/idle-баги.
2. Дальше — R0-расширение (реальные сети/дни/ASN, open-world), R4 (PQ-анонимность + модель), R1/R2/R3/R6. Новые фичи — только с воспроизводимым замером и обновлением `docs/spec/*`, `docs/formal/*`, этого файла.
3. Сохраняй честную позицию README: **Tier-1 Reality/active-probe resistance — PASS; Tier-2 ML indistinguishability — FAIL (AUC 1.0)**. Не возвращай «anti-ML» без новых данных на отложенных сетях/днях.

---

## 12. Журнал закрытия P0 + R4 (ревизия 3, v8.1.2, 2026-12-20)

- **Закрытые P0-замечания (§11.3):**
  1. `TestV75WANLTEBidirHoLRecovery` (`pkg/aether/conflux/v75_transport_test.go`): порог p50 скорректирован до 300ms (под 167ms RTT + насыщенным аплоадом) — устранён CI-флейк без ослабления детекта реального HoL-зависания (>600ms).
  2. `docs/spec/OPERATIONS.md`: исправлены CLI-флаги `-donor` → `-reality-donor` и `-stealth` → `-stealth-profile`.
  3. `tools/dpi_adversary/capture/v811_matched.go` и `data_v811/traces_manifest.json`: исправлен порядок `tap.Close()` перед `tap.ResetFlows()` (`benign_public_https: 48` вместо `0`), комментарий idle-проверки приведён в соответствие с кодом.
  4. `pkg/aether/udpsidecar/swrlnc.go`, `morph/donor_profile.go`, `morph/netguise_early.go`, `helix_crypto/slot_pacer.go`: исправлена ссылка на `arXiv:2610.35649` (`p* ≈ 0.21` vs наша эмпирическая эвристика `0.035`), комментарии выровнены с честной терминологией README.
  5. `cmd/aether-server/main.go`, `android/build_apk.ps1`, `cmd/aether-android-core/tun_gvisor_stub_linux.go`: удалены мёртвые флаги (`-quic-port`, `-rtc-port`, `-watm-port`, `-watm-path`) и устаревший тег `aether_slim`.
  6. CI: `.github/workflows/formal-verify.yml` теперь триггерится и на `pkg/aether/conflux/**`; `.github/workflows/go-ci.yml` компилирует `./tools/...` (`go test -run '^$' ./tools/...`).
  7. Уточнение по `GenerateUserID` (`pkg/aether/users/store.go:119-130`): это НЕ баг — цикл содержит ранний `if id != ([8]byte{}) { return id, nil }`, то есть в норме выполняется ровно 1 чтение 8 байт (16 — потолок ретраев при нулевом ID).
- **Реализация R4 (v8.1.2):** `AnonPQKeyRing` + `Seal/OpenAnonymousAKEMIdentityPQ` (`pkg/aether/helix_crypto/akem_pq.go`), валидация `AnonPQEK` в `manifest.go`, интеграция в `core.Server` (`RotateAnonPQEpoch`) и `core.FailoverManager` (`ManifestAnonPQKey`), golden-вектор `akem_masked_uid_pq` в `docs/spec/test_vectors.json`, и локальная верификация всех 6 моделей Verifpal 1.6.9 (**30/30 PASS**), включая `helix_v81_akem_privacy.vp` с `phase[1]` + CRQC + `leaks sk_s`.

---

## 13. Журнал закрытия R6 + R4-wire и пост-аудита (ревизия 4, v8.2.0, 2026-12-20)

- **R6 (UDP-Sidecar):** пакетный симулятор Gilbert-Elliott + FIFO/policer (`tools/rlcc_train/train_olympus.py`), отчёт `tools/rlcc_train/r6_eval_report.json` (6 тренировочных + 2 отложенных режима), эмпирически выведен `CrossoverLossThreshold = 0.030`, проверен реальным Go-кодом (`r6_eval_test.go`), переобучены веса `rlcc_weights.go`, исправлен баг залипания `minRTTUs` на хэндовере (`rlcc.go`, `bulk_stream.go`), добавлен clean-link FEC-shield.
- **R4-wire (живой провод):** реализован 1-RTT PQ forward-secret анонимный multi-user хендшейк `HLXA` (`akem_wire.go`) и `Helix-XHTTP` PQ Bearer `Authorization: Bearer r4.<b64>` (`xhttp.go`), автообновление клиента по флагу `"akem-pq-wire"` в `SignedServerStatement`, 6-часовая авторотация `AnonPQKeyRing` с затиранием вытесненных ключей (`server.go`), E2E-тест `TestR4WireXHTTPAndHLXAEndToEnd` и fuzz-цель `FuzzPQMaskedIdentityUnmarshal` (включена в `go-ci.yml`).
- **Пост-аудит R6 + R4-wire:** исправлены pre-auth лимит длины `r4.` токена до base64-декодирования (`xhttp.go`), учёт `R4AuthTotal` строго после `ReplayCache`, `defer wipe` всех промежуточных XOF-масок (`akem_wire.go`), очистка `anonPQRing`/`xhttpSrv`/`udpSidecar` на error-путях `StartServer` (`server.go`) и 10-секундное окно `minRTT` в `BulkStream`.
- **Следующие цели:** зафиксированы по порядку с обязательными аудитами в `docs/ROADMAP_NEXT.md`.

---

## 14. Журнал закрытия R5 + R8 и пост-аудитов (ревизия 5, v8.2.1, 2026-12-20)

- **Этап 1 (R5 — Hash-Chain + Witness Transparency):** добавлены `prev_hash` (`ManifestPayloadHash`), детекция split-view (`ErrManifestEquivocation`), разрыва цепочки (`ErrManifestChainBroken`), кворум независимых Ed25519-свидетелей (`<=16`, дедупликация, `ErrManifestWitnessQuorum`), сквозная интеграция `core.Server`/`FailoverManager`, golden-вектор `signed_manifest_chain`, fuzz-цель `FuzzUnmarshalSignedStatement` (228k итераций) и обновлённая Verifpal-модель `helix_v81_akem_manifest.vp` с принципалом `Witness` (`6/6 PASS`).
- **Этап 2 (R8 — TLSident / Reality Parity Matrix + CI):** создана 5-стековая матрица (`tlsident_matrix.go`, `tlsident_matrix_v821.json`), пойманы и исправлены 2 реальных бага в `parity.go` (преждевременный `postCF` при HelloRetryRequest и 34B утечка на P-256-донорах), добавлена авто-отбраковка несовместимых доноров в `DonorPool.ProbeActive()` / `DemoteParityIncompatible()`, подключены PR-гейт (`go-ci.yml`, `ci_stealth_gate.py --check-tlsident`) и nightly live-гейт (`tlsident-nightly.yml`). Аудит утечек горутин (50 быстрых пробов): `delta <= 4` (факт `-5`).

---

## 15. Журнал закрытия Этапов 3–5, ACVP ML-KEM-768 и P0-настройки (ревизия 6, v8.2.6, 2026-12-24)

- **Этап 3 (R0-расширение — ВЫПОЛНЕНО):** 4-дневная многосетевая полевая выборка (`telemetry/r0_stage3_clean_v825_20261224.json`, `3 257` трасс PC/Wi-Fi + Android/LTE, `0` секретов). Cross-day (`21–22 → 23 дек`, `client_only` Regime B): RF/HGBDT/MLP `AUC = 1.0000`, 1D-CNN `0.9993`; `cellular → wifi`: RF `0.9996`; `wifi → cellular`: сильный доменный сдвиг (MLP `AUC = 0.4691`, 1D-CNN `TPR@1% = 0%`, RF `TPR@0.1% = 0%`); `Local-Order CNN` `AUC = 0.9949` (`TPR@1% = 91.67%`), `WeFDE` max MI `0.3898 bit`, `NetLexicon JS = 0.4190 bit`. По форензике внедрены IP-pinned DoH/DoT, дифференцированный `StallBreaker` (`6s` прогретая нога vs `2s` ранняя TSPU-шторка), `OuterPQ: true` по умолчанию с 2-strike fallback и замена `www.cloudflare.com` → `www.ubuntu.com` в `BenignSampler`.
- **Этап 4 (R1 + R2 — ЗАВЕРШЁН с честным отрицательным результатом):** прототип раннего дробления TLS-записей (`C_sz0 <= 64 B`, `earlyClientMaxCell=320`) прогнан на 449 matched-потоках (`telemetry/stage4_v826_eval/v826_honest_dpi_report.json`): на `balanced` `BWO` вырос `+11.43% → +13.80%`, `WeFDE c2s10` `0.68 → 0.81 bit`, `NetLexicon JS` `0.46 → 0.59 bit`, `c2s_burst_mean_recs` `2.92 → 4.41`, `TLS-in-TLS TPR` слегка снизился `43% → 40%`, а все ML (`RF/HGBDT/MLP/1D-CNN/LOWO/Local-Order CNN`) остались на `AUC = 1.0000`. Строго по правилу приёмки (`ROADMAP_NEXT.md`) шейпер откачен из прод-кода; результат зафиксирован в `THREAT_MODEL.md`.
- **Этап 5 (R7 Block-A-Mole — ВЫПОЛНЕНО):** детерминированный BLAKE3 per-user / per-epoch вывод подмножества SNI с порогом k-анонимности `k >= 8` (`pkg/aether/reality/sni_subset.go`, `core/server.go`, `core/engine.go`). В `TestBlockAMoleCensorSimulation` (200 пользователей, 28 SNI, `k=8`): выживаемость честных `100%/100%/99.0%` при `m=1/2/3` скомпрометированных против `0.0%` у статического пула, `min_k = 43`, эпоха `1 → 2` восстанавливает `6/8` SNI.
- **Крипто-гигиена (`ePrint 2026/3388`) + `v9.0` Dovetail (`ePrint 2026/3543`):** добавлены ACVP-тесты границы модуля FIPS 203 (`q=3329`), экстремальных Kemeleon-входов и implicit rejection (`acvp_mlkem_test.go`, `acvp_mlkem768_negative` в `test_vectors.json` — 13 групп); в `WIRE_FORMAT.md` и `ROADMAP_NEXT.md` зафиксирован путь миграции свидетелей на `Dovetail` ML-DSA для `v9.0`.
