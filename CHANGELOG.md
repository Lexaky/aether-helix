# Changelog

All notable changes to Aether-Helix are documented in this file.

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
