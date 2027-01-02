# Changelog

All notable changes to Aether-Helix are documented in this file.

## [Unreleased]

## [8.4.0] - 2027-01-02

### Changed — Week-52 P0+P1 Closure, Chrome 133 H2/uTLS Parity & Specification Update (2026-12-31)
Implemented all P0 + P1 engineering items from the Week-52 literature review (`24–31 Dec 2026`), audited the full diff with an independent adversarial verifier (`9/9 MUST_FIX` + `3/3` minor advisories + ZTB v2 `TierBridge` / `h2connect` `WrapNoCloseNotify` interface parity guards fixed and re-verified), and synchronized all normative specifications (`WIRE_FORMAT.md`, `THREAT_MODEL.md`, `TRACEABILITY.md`, `OPERATIONS.md`, `ROADMAP_NEXT.md`, `docs/formal/README.md`, `README.md`, `SUMMARY.md`):
- **P0-1 — Conflux E1 WAN Throughput & TTFB Closure (`pkg/aether/conflux`):**
  - Hardened `legBBRv3` against app-limited small-response and pacing-stall startup collapse (`bbrv3WANInitBulk = 1 MiB`, desktop `defaultStreamReceiveWindow = 4 MiB` / `LowMemoryMode = 2 MiB`, slow 2–10 Mbps LTE measurement guard, and 100→10 Mbps down-adaptation guard).
  - Gated `LW-MTS` away from `cmdSYN`/`cmdSYNData` and heterogeneous carriers (`max(2.5*minRTT, minRTT+50ms)`), preventing first-byte TTFB stalls across mixed legs.
  - Made `B2` ACK cadence phase-aware (`64 KiB`/`30 ms` in `BBRStartup` `< 2 MiB` -> `clamp(minCwnd/16, 64..256 KiB)`/`90 ms` in steady state) and added buffered `cmdDATA` coalescing in `pendingOut` with leak-free `PooledBuf` release (emulated 155 ms WAN closure test: `51.2 Mbps` DL in `328 ms`, `TTFB 156 ms`).
- **P0-2 — uTLS `DynamicRecordSizingDisabled` & `alertCloseNotify` Suppression (`pkg/aether/reality`, `pkg/aether/xhttp_carrier`, `tools/dpi_adversary/capture/handshake.go`):**
  - Enabled missing `DynamicRecordSizingDisabled: true` in `xhttp_carrier` TLS dialer (`xhttp.go:1330`).
  - Added `reality.WrapNoCloseNotify` to close the raw TCP socket directly without emitting Go/uTLS's telltale `alertCloseNotify` record on teardown, while preserving `ExportKeyingMaterial`, `IsOuterPQConn`, `ConnectionState`, and keeping both `HelixChannelBinding` and `HelixOuterPQ` strictly opt-in via `WrapEKMConn` (matching raw `*utls.UConn` so ZTB v2 `TierBridge` never binds Hop-1 TLS EKM and `h2connect` stays symmetric on `HLX9`/`HLC9`).
- **P1-1 — Chrome 133 HTTP/2 Wire Parity (`pkg/aether/h2connect`, `pkg/aether/xhttp_carrier`):**
  - Replaced stock `x/net/http2.Transport` in `xhttp_carrier` with custom `chromeH2RoundTripper` (`SETTINGS 1:65536;2:0;4:6291456;6:262144`, `WINDOW_UPDATE 15663105`, standalone 87 B TLS preface record, `m,a,s,p` pseudo-header order, serialized strictly ascending `StreamID` allocation, non-final post-headers `HEADERS` rejection, post-`RST_STREAM` `DATA` suppression, `SETTINGS(MAX_CONCURRENT_STREAMS=0)` -> `doNotReuse`, bounded pipe cancel, HTTP/1.1 fallback).
  - Added Chromium `5 s` small `WINDOW_UPDATE` holdback and one-shot `prefacePing()` (`10 s`/`10 s`, zero periodic idle PINGs preserving `DPI-P0-1`) to both `h2connect` and `xhttp_carrier`.
- **P1-2 — Windows `wintun.dll` Packaging Readiness (`cmd/aether-pc`, `tools/package_windows.ps1`):**
  - Added external signed `wintun.dll` lookup/diagnostics, `sing-tun > v0.9.6` (`memmod` removal) deprecation readiness, and Authenticode + SHA-256 packaging script `tools/package_windows.ps1` (`go.mod` remains pinned at latest tagged `v0.9.6`).
- **P1-3 & P1-4 — PQC Spec Alignment & `HQC v5.1` Hard-Freeze (`pkg/aether/helix_crypto/kem_agility.go`, `docs/spec/*`, `docs/plans/ROADMAP_NEXT.md`):**
  - Hard-froze `KEMSuiteHQC128 (0x03)` and `KEMSuiteHybridMLKEM768HQC128 (0x04)` (`HQCPreFIPS207Frozen = true`, `ErrHQCFrozenPreFIPS207`) pending finalized FIPS 207 (`arXiv:2612.45071`, `ePrint 2026/3689`).
  - Updated `WIRE_FORMAT.md`, `THREAT_MODEL.md`, `TRACEABILITY.md`, `OPERATIONS.md`, and `ROADMAP_NEXT.md` for the `2026-12-30` NIST/ODNI/ONCD/NSA/CISA `<384`-bit ECC (`Ed25519`) deprecation / `2027-12-31` disallow deadline: pulled v9.0 composite `Ed25519 + ML-DSA` manifest migration to **2027 Q1–Q2**, rejected `Dovetail` (`~103–114 KB`) for `<= 16` witnesses, and documented Conflux's `12 KiB` `maxCtrlExtManifestPayload` / `15,750 B` `maxMuxPayload` cap (`CmdManifestChunk` vs `Sieve` 2.4–3.3 KB threshold FIPS 204 `ML-DSA`).
- **P1-5 — Tamarin Multi-Epoch SPQR Model (`docs/formal/helix_v76.spthy`, `docs/formal/run_tamarin_docker.sh`, `docs/formal/README.md`):**
  - Added bounded acyclic SPQR abort/retry + `ep2 -> ep3` continuity, `pqn://`-inspired lemmas `L8–L10` (`L8_SPQR_Unique_Key_Per_Epoch`, `L9_SPQR_Abandoned_Attempt_Never_Commits`, `L10_SPQR_Stolen_SkS_No_Active_Session_Hijack`), and `Sanity_Executable_SPQR_Retry_And_Epoch3` (`12` target lemmas + `Helper_LongTerm_Secrecy`, `run_tamarin_docker.sh` gate raised `11 -> 12`).

### Security — Full Two-Cycle Adversarial Audit & Remediation (2026-12-30)
Completed two full independent audit -> remediation -> adversarial cross-verification cycles across all 312 repository files (**92 unique Cycle-1 findings + 63 new Cycle-2 findings = 155 unique security, cryptographic, concurrency, and ops issues closed; 100% PASS / 0 PARTIAL / 0 FAIL across independent cross-verifiers**):
- **Cryptography & Wire Protocol (`pkg/aether/helix_crypto`, `pkg/fep`, `pkg/aether/users`):**
  - Introduced **`HLXB`** (mixing `ssPQ` into Flight 1/2 masks, `cliAuth`, `padLenMask`, and session keys) and **`HLR7`** (masking `sessionID` + header/body under `(resSecret, ssES0)`, ratcheting `ssES0`+`ssPQ0` into `resSecret`, full PQ leg-master binding, canonical 0-RTT over ZTB/Mail) with zero-downtime server-side `HLXA`/`HLR6` backward-compatibility grace.
  - Enforced strict secret zeroization (`CR-08`), rolling 32-epoch signed R5 `ChainLinks` & manifest pin validation (`ManifestEndpoint.ServerStaticPub`/`ServerCertPin`), scoped replay caches (`CheckAndAddScoped`), `fep` epoch boundary/scope fixes (`msgUnix == prevStartUnix`, `scopePrev`), `users.Store` lock-free hot-reload/revoke/GC cleanup (`OnRevoke` unsubscribe zeroing), end-to-end `TrafficLimit` accounting & eviction (exit server + ZTB bridge), and Tamarin `helix_v76.spthy` `~skS` secrecy fix (wired into `.github/workflows/formal-verify.yml` with 8/8 lemmas).
- **Reality Stealth, Core Server & ZTB (`pkg/aether/reality`, `pkg/aether/core`, `pkg/aether/ztb`):**
  - Eliminated active/passive Reality oracles (non-active pool SNI parity, zero-cred cert-flip oracle, 11.5s `KickUserConns` blind spot), added `http1IdleTracker` bounded idle deadlines on HTTP/1.1 keep-alives while preserving `MEM-P1-1` (`httpSrv.IdleTimeout=0`), wired single-handshake comma-separated dual SPKI cert pinning across `direct`/`h2connect`/`anytls`/`huma`, hardened `/api/v1/{diag,probe}` auth & rate limiting, redacted `*net.OpError` targets, enforced `ValidatePSK` on startup, and propagated per-user auth/`KickUser`/`MaxStreamsPerUser`/`RecordTraffic` across ZTB Hop-1 AnyTLS H2 streams and direct handoffs.
- **Conflux, UDP-Sidecar & Carriers (`conflux`, `udpsidecar`, `xhttp_carrier`, `h2connect`, `mail_carrier`, `anytls_tcp`, `netguise_huma`):**
  - Fixed Conflux `Close()` nil-map panic (`dgramDedup`/`dgramTxSeq`), handover `cmdDATA`-overtaking-`cmdSYN` deadlock, and pre-handshake semaphore/deadline accounting.
  - Fixed `udpsidecar` ChaCha20-Poly1305 nonce uniqueness (per-`Client` 3-byte `instanceSalt` + monotonic `NextUDPTxSeq`), enforced UDP `PATH_CHALLENGE`/`PATH_RESPONSE` on `pktMigrateProbe` (`TR-03`), closed `pktBulkClose` cap bypass & evicted-key resurrection, capped `flowFECMap` (360B/idle expiry) and `pktBulkACK` fast-retx bursts.
  - Closed the HTTP/2 zero-window server-wide deadlock triad (`xhttp_carrier`, `h2connect`, `anytls_tcp`) via lock-free `http.ResponseController.SetWriteDeadline`, added 16-conn `anytls_tcp.ClientPool`, strictly bounded `netguise_huma` uplink memory, and hardened `mail_carrier` (`go-imap/v2` `* SEARCH 0` panic, >4 MiB poison-pill draft eviction without disconnect loop, per-command `budgetedConn`, reorder stall eviction).
- **Clients, CI & Operations (`cmd/aether-pc`, `cmd/aether-android-core`, `android/`, `deploy/`, `.github/workflows/`):**
  - Hardened Windows WFP (`StrictMode` preserved on reconnect errors, scoped ICMPv6/DHCP filters, removed `CLEAR_ACTION_RIGHT`, DPAPI/ACL-protected config/backup) and Android (`strict_mode` enforcement in `VpnService.Builder` & `outer_dialer.go`, RFC 1035 compression-safe `stripDNSIPv6Records`, atomic TUN swap, lock-screen `AetherTileService` guard, clipboard IMAP credential stripping, ephemeral/env-only APK signing).
  - Wired all **26/26** Go `Fuzz*` targets into `.github/workflows/go-ci.yml`, added `with_gvisor` + Java gates to `release.yml`, fixed `deploy/censorless_yc` `/ws` handler, fixed `tools/install_server.sh` fresh-install donor pool & `.gitattributes` `*.sh text eol=lf`, and verified `0` hardcoded infrastructure IPs in git.
- **24-Hour Live VPS E6 Soak Completed (`docs/research/experiments/E6-2026-12-26.md`):** completed `86,400.41s` (`1,424,718` multi-subsystem sessions, `2,879` epoch rotations, `2,879` user revokes) with **zero leaks** (`deltaG=+0`, `deltaHeap=+0.20 MiB`, `PooledBuf=0`, `settle=77.1ms`; `32` / `0.0022%` transient loopback resets under `Nice=15, GOMAXPROCS=1` VPS scheduling contention).

### Changed — Direction D, R3, E6, E7, R9 & Pre-Audit Completion (2026-12-26)
- **Direction D — Olympus RL-CC Replaced with Bounded `BBRv3+SW-RLNC` (`docs/research/experiments/D-2026-12-26.md`):** under fair D1–D3 simulator evaluation and real Go `BulkStream` WAN/TCP-CUBIC benchmarks (`direction_d_eval_test.go`), the 6→16→3 MLP trailed `BBRv3+SW-RLNC` by `-6.29%` mean goodput (`7.04` vs `7.51 Mbps`) and `+8.91 pp` worse held-out handover residual loss. Per pre-committed V2 §7 decision rule, deleted `pkg/aether/udpsidecar/rlcc_weights.go` and `tools/rlcc_train/golden_vectors.json` (`OlympusWeightBytes() == 0`) and replaced `rlcc.go` with the zero-allocation bounded `BBRv3+SW-RLNC` heuristic (Jain fairness vs RFC 9438 TCP CUBIC = `0.989`, `0` queue drops).
- **Stage 6 / R3 — `Helix-XHTTP` Reverse-Proxy E2E & DoS Audit (`docs/research/experiments/R3-2026-12-26.md`):** verified full `HLXA` + `Authorization: Bearer r4.<b64>` (`1,546 B` <= 4 KiB WAF cap) over TLS 1.3 HTTP/2 reverse proxy across multi-user & `AnonPQKeyRing` epoch rotations (`r3_proxy_e2e_test.go`); closed 3 DoS bounds in `pkg/aether/xhttp_carrier/xhttp.go` (`upOOOBytes` strictly capped to `defaultMaxPipeBytes = 2 MiB`, far-future `seq` guard, adaptive `gcLoop` ticker).
- **V2 E6 — Multi-Subsystem Leak Soak, Paced 24h VPS Run & `xhttp` Timer-Heap Fix (`docs/research/experiments/E6-2026-12-26.md`):** added configurable `TestE6MultiSubsystemSoakAudit` (`-e6-soak`, `-e6-pace`, `-e6-report-interval`, `-e6-profile-dir`) in `tools/leak_audit/soak_e6_test.go`. Found and fixed a real `+88.58 MiB` heap-retention bug in `xhttp_carrier` caused by `http2.Transport.ReadIdleTimeout = 30s` pinning closed `ClientConn`/`uTLS`/`ML-KEM-768` state in Go's timer heap (`trackedConn` + `ReadIdleTimeout: 0` cut settled delta to `+0.61 MiB`, `deltaG=+0`, `PooledBuf=0`). Started live 24h soak unit `aether-e6-soak24h.service` on production VPS (30m tick: `29,953` sessions, `0` errors, `HeapAlloc=2.12 MiB`, `RSS=23.6 MB`).
- **V2 E1 — Live 5-Arm Same-VPS Benchmark (`docs/research/experiments/E1-2026-12-26.md`):** executed alternating head-to-head PC Wi-Fi comparisons on the same EU VPS across `direct`, `Aether-Helix v8.3.0`, `VLESS+Reality+Vision` / `VLESS+Reality+XHTTP (H2)` (`Xray 26.12.22`), `Hysteria 2 v2.14.1`, and userspace `AmneziaWG v0.2.12` (then cleaned up all temporary VPS benchmark units). All 5 persistent arms hit `20/20` (`100%`) TTFB and `6/6` DL in the unified run (`XHTTP` led TTFB `345/383 ms`; `Hysteria 2` led mean DL `19.48 Mbps`; `Helix` matched peak `23.12 Mbps` and avoided the ~4.5-min RU TSPU burst blackhole that dropped per-request `VLESS+Reality TCP Vision` to `0/20`, while exposing actionable p50 TTFB/DL variance vs `XHTTP`).
- **V2 E7 — Data-Driven Carrier Pruning (`docs/research/experiments/E7-2026-12-26.md`):** gated empirically unused `anytls` and `huma` carriers (`0 / 14,932` field wins) behind `//go:build full_carriers` (`optional_slim.go` / `optional_full.go`), trimming default slim binaries (`-100 KiB` server, `-148 KiB` pc), eliminating dead fallback probes, cleaning PC/Android UI carrier lists, and testing both slim and `full_carriers` in `go-ci.yml`.
- **Stage 7 / R9 — Real Local `censoremu` Oracle:** added `tools/censoremu_eval` (6 loopback middlebox profiles incl. Yota URG/freeze) and wired `--oracle censoremu` as the default in `tools/dpi_adversary/circumvolve.py` (`test_circumvolve_oracle.py`).
- **Stage 8 Pre-Audit Prep & C5 / E1:** added 1-to-1 audit traceability matrix `docs/spec/TRACEABILITY.md`, reproducible Tamarin Docker runner `docs/formal/run_tamarin_docker.sh`, `-pq-modes` A/B interleaving in `tools/netprobe` with Day-1 PC Wi-Fi report (`docs/research/experiments/C5-2026-12-26.md`), and alternating head-to-head benchmark harness `tools/bench/e1_compare.py` (`docs/research/experiments/E1-2026-12-26.md`).
- **CI & Developer Ergonomics:** added OPAM SHA-256 fallback mirror for ProVerif 2.05 in `.github/workflows/formal-verify.yml`, fixed `telemetry.Collector` `Close()`/`enqueue()` data race and `early_shaping_test.go` flake, and bound `AllowPrivateForTest` test listeners strictly to `127.0.0.1` so `go test` stops triggering Windows Defender Firewall prompts.

### Changed — Faster and safer `tcp_oob` fallback (`docs/research/experiments/LTE-2026-12-26.md`)
- When the first leg gets no ServerHello within 1.8 s on a network without a proven plain ClientHello, the second Happy Eyeballs leg uses `tcp_oob` instead of an identical ClientHello over `h2connect`. Median cold connect on Yota LTE: `2.7 s` (n=24), was `19.8 s` (n=5).
- `DialPolicy` probes `tcp_oob` after 2 silent ClientHello drops instead of 4 (`11.7 s` without the hedge, n=24).
- A failed `tcp_oob` probe disables it for 3 minutes instead of until the next network change.
- Two frozen `tcp_oob` flows within 45 s revert to plain ClientHellos: some LTE paths pass the handshake and then freeze the flow after ~20 KB.
- A successful dial is credited to the desync mode it actually used, not to the mode the policy has moved on to.
- `TestC4DialBanditHeldOutBenchmark` compares means over 30 seeds. On single seeds the old check failed for 33 of 300 seeds with unchanged code.

### Added
- `tools/netprobe`: field probe for ClientHello desync modes, flow freezes, QUIC reachability and cold-connect time of the real engine.
- `censoremu` rules `DropCHWithoutURG` and `FreezeURGAfterBytes`.

## [8.3.0] - 2026-12-25

### Added — Adaptive Censorship Evasion & Reproducible Evaluation (V2 Directions A, C)
- **DPI Negative Controls & Honest FPR Reporting (`A1`, `A2`, `A4`):** added `tools/dpi_adversary/controls.py`, `tools/dpi_adversary/test_controls.py`, and `tools/dpi_adversary/requirements.lock`. Every ML evaluation now gates on B/B negative controls, A/A split sanity, label-shuffle control, group-disjoint CV (`pair_id`/`session_id`/`site`/`day_utc`), explicit TLS-state handshake boundaries, and Rule-of-Three minimum-sample enforcement (`insufficient_negatives` when `n_neg < 3 / alpha`). Re-checking Stage-3 field logs proved `benign_direct` vs `benign_open_world` B/B `AUC = 1.0000` (`gate_status: "confounded"`), invalidating un-paired field ML claims.
- **Paired Interleaved Capture (`A3`):** added `tools/dpi_adversary/capture/paired.go` (`-mode=paired`) capturing Direct HTTP/2 and Reality-backed Helix against the exact same local TLS 1.3 + HTTP/2 server in randomized pair order with build-tag-only ablation toggles (`//go:build ablation`).
- **Reusable 11-Scenario Censor Emulator (`C3`):** extracted `pkg/aether/censoremu` adding probabilistic loss (`DropProb`), time-of-day blocks (`BlockHoursUTC`), `(SNI, IP)` blocks (`BlockSNIIP`), 2nd-segment ClientHello drops, mid-session rule swaps, and 6 held-out censor scenarios.
- **Local Dial Decision Log (`C1`), Persistent Per-Network Profiles (`C2`), and Opt-In Contextual Bandit (`C4`):**
  - Opt-in local `0600` JSONL dial telemetry (`-dial-log`, OFF by default) logging structured `DialArm` / `DialDecisionRecord` including 60s early-drop follow-ups (`pkg/aether/core/dial_log.go`).
  - Atomic `0600` persistence of salted `netProfiles` (`AttachStore`, 32-entry LRU, 24h TTL) across restarts on Windows (`aether-net-profiles.json`) and Android (`-net-profiles` in `getNoBackupFilesDir()`).
  - Opt-in hierarchical discounted Beta Thompson-sampling `DialBandit` (`-dial-bandit=off|shadow|active`, default `off`, `pkg/aether/core/dial_bandit.go`). On 6 held-out censor scenarios (`docs/research/experiments/C4-2026-12-25.md`): `100.0%` success, extra dial attempts `-75.7%` vs `DialPolicy` (`1.033` vs `1.136`), p95 TTFB `-27.8%` (`130 ms` vs `180 ms`), cooled SNIs `-78.3%` (`5` vs `23`).

### Changed — Empirically Driven Transport Simplification & Olympus RL-CC Parity (V2 Directions B, D)
- **Deleted untraceable SAC morpher (`B4`):** 888-flow paired ablation (`docs/research/experiments/B1-B4-2026-12-25.md`) showed `sac_const` matched/beat `balanced` (`client_share_auc 0.8511` vs `0.8594`, `404.3` vs `409.1 recs/MB`, identical `~11.9%` BWO). Removed `pkg/aether/morph/sac_policy.go` and `pkg/aether/morph/sac_weights.go` (-21.3 KB weights + 140 B/stream scratch).
- **Shipped B2 ACK/Control Record Reduction (`B2`):** reduced outer TLS records by `-18.3%` (`409.1 -> 334.3 recs/MB`) and bulk-download `c2s` record share by `-32.6%` (`0.2796 -> 0.1885`) at `+0.73%` p95 latency (`docs/research/experiments/B2-2026-12-25.md`).
- **Honest B3 stop rule:** declined B3 anti-ML morphing because post-handshake `client_share_auc = 0.7897` (`> 0.65`) and `dir_only_auc = 1.0000` remain linearly distinguishable; marked `daita-max` (`+188.6%` BWO) experimental/deprecated in Windows TUI and Android UI (`§8.3`).
- **Olympus RL-CC Go <-> Python Parity (`D`):** unified `burst_score` and canonical `DeliveryRatio = (1 - loss) / (1 + fecOH)` between `pkg/aether/udpsidecar/bulk_stream.go` and `tools/rlcc_train/train_olympus.py`, locked by 8 shared golden vectors (`tools/rlcc_train/golden_vectors.json`, `TestOlympusSharedGoldenVectors`).

### Added — UX, Fail-Closed Strict Mode, Key Rotation & Engineering Hygiene (Plan §4.6, §6.4, §7.1–§7.6, §8.1–§8.4, V2 Direction E)
- **Plain-language diagnostics (`§7.1`):** `core.ExplainConnectError` surfaced in `EngineStatus.LastConnectReason`, Windows TUI, and Android status banner.
- **Zero-downtime server static key rotation & signed update notices (`§7.6`, `§6.4`):** backward-compatible `omitempty` `ServerManifest` fields (`next_spub`, `next_key_grace`, `latest_version`, `release_url` strictly `https://`), dual-key Reality + Helix server acceptance via `-prev-server-seed`, and notice-only update banner in TUI/Android (never auto-executes downloads).
- **Fail-closed Kill Switch / Strict Mode (`E2`, `§7.2`, `§7.3`):** Windows `StrictMode` fails closed (`ErrStrictModeWFPFailed`) instead of downgrading when WFP `StrictRoute` fails; Android adds a direct Always-On VPN / Kill Switch settings shortcut button.
- **QR / Deep-link import (`§7.5`):** Android `MainActivity` registers `aether://` & `aether-pool://` `ACTION_VIEW` + `ACTION_SEND` deep links and adds a QR scanner shortcut button.
- **Hardened 1-command Linux installer (`§7.4`, `§4.6`):** added `tools/install_server.sh` (unprivileged `aether` user, `CAP_NET_BIND_SERVICE`, `NoNewPrivileges`, `ProtectSystem=strict`, `0600` config/users, `systemd` unit).
- **Code health & test coverage (`E3`, `E4`, `E5`, `§8.1`):**
  - `cmd/aether-server` test coverage increased from `16.1%` to `74.7%`.
  - Split `pkg/aether/core/engine.go` (3,199 lines) into 4 cohesive files (`engine.go`, `engine_dial.go`, `engine_streams.go`, `engine_diag.go`) and `pkg/aether/core/server.go` (1,487 lines) into 4 cohesive files (`server.go`, `server_config.go`, `server_listeners.go`, `server_lifecycle.go`).
  - Extracted pure-Java `VpnLifecycleController` + standalone JVM unit test suite (`android/test/com/aether/vpn/VpnLifecycleControllerTest.java`) wired into `.github/workflows/go-ci.yml` alongside `tools/dpi_adversary/test_controls.py`.

---

## [8.2.8] - 2026-12-25

### Fixed — CI, Formal Verification & Supply Chain
- **Fixed test data race** in `pkg/aether/udpsidecar/v811_rotation_test.go` (`boundSrvCh` channel synchronization).
- **Zero known CVEs (`govulncheck`):** upgraded Go toolchain `1.26.1` -> `1.26.12`, `github.com/andybalholm/brotli` `v1.0.6` -> `v1.2.7`, `github.com/klauspost/compress` `v1.17.4` -> `v1.20.2` (eliminated all 34 stdlib/dependency advisories).
- **Fixed Formal Verification CI (`.github/workflows/formal-verify.yml`):** anchored Verifpal 1.6.9 checksum verification, built pinned INRIA ProVerif 2.05 from source with SHA-256 verification, fixed epoch-1 SPQR state-leak separation & public AEAD nonces in `docs/formal/helix_v76.pv`, and grouped shared-saturation ProVerif query blocks.
- **Hardened Go CI (`.github/workflows/go-ci.yml`):** split `build-and-race`, `fuzz-smoke` (including `FuzzRedactSecrets`), `r8-parity`, and `vulncheck` into independent jobs; added `armeabi-v7a` Android core build and weekly Monday 06:00 UTC vulnerability schedule.

### Fixed — Dial State Machine & Per-Network Reliability
- **SNI-burn guard during fragmentation suppression (`§2.1`):** 3-second parallel debounce and 30-second IP-curtain throttle now trigger on "would rotate SNI", preventing 6 rapid curtains during suppression from burning >1 SNI.
- **Typed Reality dial phases (`§2.2`):** `reality.DialPhaseError` (`tcp_connect`, `client_hello_sent`, `server_hello_received`) ensures unreachable servers (`tcp_connect` timeouts) never rotate SNI, escalate desync, or disable OuterPQ.
- **Attempt-ID strike deduplication (`§2.3`):** concurrent Happy Eyeballs legs (`direct` + `h2connect`) share one attempt ID and count as at most 1 strike per connection attempt.
- **Single-mutex `DialPolicy` & salted per-network memory (`§2.4`, `§2.5`, `§2.6`):** extracted dial state into `pkg/aether/core/dial_policy.go` with injectable clock and local salted BLAKE3 per-network working profiles (replacing the 10-minute global suppression timer and preserving working state on Windows same-network route flaps while resetting/restoring on genuine network switches).
- **6-rule Censor Emulator (`§5`):** added loopback TCP censor proxy (`pkg/aether/core/censor_emulator_test.go`) verifying all 6 middlebox scenarios with TTFB/dial/cooled-SNI budgets in CI.

### Security & Privacy
- **R7 Block-A-Mole end-to-end enforcement (`§4.1`):** unified `core.BuildUserClientConfig` / `BuildUserURI` across server and `aether-server user add|uri` (with optional private `-donor-pool`), strictly emitting and dialing only the user's `k=8` SNI subset without appending the rest of the pool; re-verified simulation over real `BuildUserURI -> ParseURI -> dialSNICandidates`.
- **Dual-mode Tier-1 Reality parity evidence (`§4.2`):** captured live parity against `github.com:443` for BOTH shipped 1-segment default (`OuterPQ=false`, `525 B` ClientHello, `0 B` ServerHello diff, `JA4S` match) and opt-in `OuterPQ=true` (`1715 B`, `X25519MLKEM768`), and synced `README.md`, `WIRE_FORMAT.md`, `THREAT_MODEL.md`, `ROADMAP_NEXT.md`, and `OPERATIONS.md`.
- **`ShareableConfig` allowlist & fail-closed URI import (`§4.3`):** `Config.ToURI()` strips `MailPass` (opt-in via `ToURIWithOptions`) and test-only flags (`xhttp_insecure_test`, `mail_plain_test`); `ParseURI` rejects test-only switches fail-closed (`ErrTestOnlyConfigRejected`).
- **No startup credentials in server logs (`§4.4`):** `aether-server` suppresses legacy PSK/URI stdout output by default unless explicit `-print-uri` is passed (and ignores `-print-uri` whenever `-disable-legacy-psk` is active).
- **Android signing & secret redaction (`§4.5`, `§4.7`):** `android/build_apk.ps1` supports `-Release` + environment keystore passwords (`AETHER_KEYSTORE_PASS`, `AETHER_KEY_PASS`) and reads single-source `VERSION`; `pkg/aether/diag.RedactSecrets` now covers `aether-pool://`, `Bearer` tokens, JSON secret fields, identity seeds, nested detail maps, and is fuzzed by `FuzzRedactSecrets`.

### Release Engineering
- Single-source `VERSION` + `pkg/aether/version` (`-ldflags -X`), `.github/workflows/release.yml` with SHA-256 checksums, hardened `systemd` example, compatibility matrix, and server rollback procedure in `docs/spec/OPERATIONS.md`.

---

## [8.2.7] - 2026-12-24
- Reverted default `OuterPQ` to `false` (1-segment `525 B` Chrome 133 ClientHello avoiding RU ISP TSPU drops of 2-segment ClientHellos; inner `HLX9`/`HLXA` + `SPQR v2` retain full ML-KEM-768 PQ confidentiality).
- Added fragmentation death-spiral breaker and wired `NotifyNetworkChange()` into Android `/api/network-change`.
- Disabled field telemetry (`-telemetry-dir`) and disk diagnostic logs (`-diag-log`) by default across PC, Android, and VPS.

## [8.2.6] - 2026-12-24
- Implemented Stage 5 R7 per-user SNI subset primitives, FIPS 203 ACVP negative modulus tests (`ePrint 2026/3388`), and documented honest Stage 3 field benchmark & Stage 4 negative early-shaper result.
