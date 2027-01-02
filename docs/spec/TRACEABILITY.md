# Aether-Helix v8.4 Cryptographic & Wire-Format Traceability Matrix (Stage 8 Pre-Audit Prep)

This document provides a **1-to-1 audit map** linking every cryptographic primitive, wire envelope, and security invariant specified in [WIRE_FORMAT.md](WIRE_FORMAT.md) to its canonical Go implementation, deterministic golden test vector ([test_vectors.json](test_vectors.json)), fuzz target, and formal symbolic verification model ([../formal/README.md](../formal/README.md)).

---

## 1. Primitive & Protocol Traceability Table

| Spec Section (`WIRE_FORMAT.md`) | Mechanism / Primitive | Canonical Go Implementation | Golden Vector (`test_vectors.json`) & Unit Test | Fuzz Target (`go-ci.yml`) | Formal Symbolic Model (`docs/formal/`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| §2.1 | `BLAKE3-LP` length-prefixed keyed KDF/MAC | `pkg/aether/helix_crypto/keys.go` (`blake3KeyedLenPrefixed`) | `blake3_len_prefixed` (`TestSpecGoldenVectors`) | — | All 6 `.vp` models + `helix_v76.pv` |
| §2.2 | `pskKey` derivation | `pkg/aether/helix_crypto/keys.go` (`derivePSKKey`) | `psk_derivation` (`TestSpecGoldenVectors`) | — | `helix_v76_handshake.vp`, `helix_v80_multiuser.vp` |
| §2 | PQ KEM Agility & Pre-FIPS 207 `HQC v5.1` Hard Freeze (`0x03`/`0x04`) | `pkg/aether/helix_crypto/kem_agility.go` (`HQCPreFIPS207Frozen`, `ErrHQCFrozenPreFIPS207`) | `TestKEMSuiteHQC128FailClosedFrozen` (`kem_agility_test.go`) | — | — *(fail-closed registry guard)* |
| §3 | Outer Reality TLS 1.3 Chrome 133 uTLS + ECDH SessionID + 0B Fallback Splice + `WrapNoCloseNotify` + Chrome H2 (`h2connect`/`xhttp_carrier`) | `pkg/aether/reality/{reality,dialer,close_suppress,parity,tlsident_matrix}.go`, `pkg/aether/h2connect/chrome_h2.go`, `pkg/aether/xhttp_carrier/{xhttp,chrome_h2_client}.go` | `tlsident_matrix_v821.json` (`TestR8TLSidentParityMatrix`), `close_suppress_test.go`, `chrome_h2_p1_test.go`, `chrome_h2_client_test.go` | `FuzzParseClientHello`, `FuzzVerifySessionID` | `helix_v76_reality.vp` (`3/3 PASS`), `helix_v76.pv` (`AuthedCert`) |
| §3.4 | RFC 5705 EKM Channel Binding (`cb`) & `outerPQ` fail-closed gate | `pkg/aether/reality/reality.go`, `pkg/aether/helix_crypto/v6_handshake.go` | `hlx9_key_schedule`, `hlc9_key_schedule` | — | `helix_v76_reality.vp`, `helix_v76.pv` |
| §4.1 | Retired legacy handshakes (`HLX5..HLX8`, `HLC8`, `HLR5`) rejected fail-closed | `pkg/aether/helix_crypto/resume_0rtt.go` (`ErrLegacyHandshakeDisabled`) | `TestLegacyHandshakeRejection` (`v76_crypto_hardening_test.go`) | — | `helix_v76_handshake.vp` |
| §4.2 | `HLX9` Full 1-RTT Canonical X-Wing (`X25519` + `ML-KEM-768` + `Kemeleon-768`) | `pkg/aether/helix_crypto/v6_handshake.go`, `kemeleon.go`, `keys.go` | `hlx9_key_schedule` (`TestSpecGoldenVectors`) | — | `helix_v76_handshake.vp` (`7/7 PASS`), `helix_v76.pv`, `helix_v76.spthy` |
| §4.3 | `HLC9` Compact 1-RTT Outer-PQ EKM Handshake | `pkg/aether/helix_crypto/v6_handshake.go`, `keys.go` | `hlc9_key_schedule` (`TestSpecGoldenVectors`) | — | `helix_v76.pv` (PQ-gated compact mode) |
| §4.4 | `HLR7` (canonical) & `HLR6` (grace) 0-RTT Resumption + N1 Prekeys (`AUD-04`/`CR-09`/`XV-CP-05`) | `pkg/aether/helix_crypto/resume_0rtt.go`, `spqr_v5.go` (`PrekeyStore`, `ParsePrekeyEntry`) | `TestSubsystems_HelixCrypto_RatchetsSPQR_And_HLR6InvalidAuthFlood`, `TestCR09HLR7AndXVCP05AnonymousResume` | `FuzzServerHandshakeMulti`, `FuzzParsePrekeyEntry` | `helix_v76.spthy` (`ReplayCache` `Once`) |
| §4.5 | R4 PQ Forward-Secret Anonymous AKEM (`AnonPQKeyRing`, in-place eviction wipe `CR-10`, CT dummy `CR-07`) | `pkg/aether/helix_crypto/akem_pq.go` (`SealAnonymousAKEMIdentityPQWithSS`, `OpenAnonymousAKEMIdentityPQWithSS`) | `akem_masked_uid`, `akem_masked_uid_pq` (`TestSpecGoldenVectors`) | `FuzzPQMaskedIdentityUnmarshal` | `helix_v81_akem_privacy.vp` (`phase[1]` CRQC + `leaks sk_s, sec_a`) |
| §4.6 | R4-wire Live Envelopes (`HLXB` canonical + `HLXA` grace + `XHTTP Bearer r4.<b64>`) | `pkg/aether/helix_crypto/akem_wire.go`, `pkg/aether/xhttp_carrier/xhttp.go` | `TestR4WireHLXAFullHandshakeAndData`, `TestCR01HLXBWrapAndHLXAGrace` | `FuzzPQMaskedIdentityUnmarshal`, `FuzzServerHandshakeMulti` | `helix_v81_akem_privacy.vp` (full Flight 1/2 `hlxb_wrap_key` model) |
| §4.7 | FIPS 203 ACVP `ML-KEM-768` modulus `< 3329` & implicit rejection (`ePrint 2026/3388`) | `pkg/aether/helix_crypto/akem_pq.go`, `kemeleon.go`, stdlib `crypto/mlkem` | `acvp_mlkem768_negative` (`acvp_mlkem_test.go`, `TestSpecGoldenVectors`) | `FuzzParsePrekeyEntry` | — *(implementation-level FIPS 203 check)* |
| §5 | `H14` Record Framing (AES-256-GCM / ChaCha20 / XChaCha20 + AES-HP + 256-bit Bellare-Hoang `CTX`) | `pkg/aether/helix_crypto/stream_io.go`, `helix_crypto.go`, `keys.go` | `h14_wire_frames` (`TestSpecGoldenVectors`) | `FuzzHelixFrameDecode` | `helix_v76_handshake.vp` (CMT-4 confirm) |
| §5 | `SPQR v2` PQ-PCS Ratchet (70B erasure shards + chained `epochMAC` + `CR-02` throttled repair + multi-epoch retry/abort) | `pkg/aether/helix_crypto/spqr_v5.go` (`ratchetKeyWithMAC`) | `spqr_ratchet` (`TestSpecGoldenVectors`), `TestCR02SPQRIdleBurstNoMACMismatch` | `FuzzSPQRShardDecode` | `helix_v76_spqr.vp` (`6/6 PASS`), `helix_v76.spthy` (`L5`, `L8–L10`, `Sanity_Executable_SPQR_Retry_And_Epoch3`) |
| §6 | Conflux Secondary-Leg Attach (`opAttachV2`) & `opAttachExpired` | `pkg/aether/conflux/registry.go`, `session.go` | `conflux_attach_tag` (`TestSpecGoldenVectors`) | — | `helix_v76_handshake.vp`, `helix_v76.spthy` |
| §6 | R5 Signed Server Statement (`CmdManifest 0x0E`: Ed25519 + `prev_hash` + `ChainLinks` + Witness quorum) | `pkg/aether/helix_crypto/manifest.go`, `pkg/aether/core/failover.go` | `signed_manifest`, `signed_manifest_chain` (`manifest_chain_test.go`) | `FuzzUnmarshalSignedStatement` | `helix_v81_akem_manifest.vp` (`ChainLink` + `Witness` primary-sig check) |
| §6 | R7 Per-User / Per-Epoch k-Anonymous SNI Subsets (`k >= 8`) | `pkg/aether/reality/sni_subset.go` (`DeriveUserSNISubset`), `pkg/aether/core/engine_dial.go` | `TestR7BlockAMolePerUserSNISubsetAndEpochRotation` | — | — *(combinatorial anonymity proof in unit test)* |
| §6 | Stork Direct-UDP Migration (`CmdUDPMigrate 0x0F`) & Stateless Packet AEAD (`CMT-4`) | `pkg/aether/udpsidecar/stork_migrate.go`, `pkg/aether/helix_crypto/aegis256.go` | `TestStorkMigrationOfferAndVerify`, `TestStatelessPacketAEAD` | `FuzzOpenStatelessPacket` | `helix_v81_akem_manifest.vp` |
| — | Pre-auth ReplayCache ordering & timestamped/scoped eviction guard (`AUD-04`/`CR-08`) | `pkg/fep/fep.go`, `akem_wire.go`, `xhttp.go`, `h2connect.go` | `TestSubsystems_ReplayCache_300kFlood`, `TestCR08ReplayCacheTimestampedAndScoped` | `FuzzTelemetryTLSParser`, `FuzzRedactSecrets` | `helix_v76.spthy` (`Once`) |

---

## 2. Reproducibility & Verification Commands for External Auditors

```bash
# 1. Exact toolchain & dependency pins
go version
cat go.mod
cat tools/dpi_adversary/requirements.lock

# 2. All golden spec vectors, ACVP ML-KEM checks, and Go race tests (slim + full_carriers)
go vet ./pkg/... ./cmd/...
go test -race -p=1 -count=1 ./pkg/... ./cmd/...
go test -tags full_carriers -race -count=1 -run "TestAnyTLSV2|TestUDPOverHelix" ./pkg/aether/core

# 3. Formal verification (6 Verifpal 1.6.9 models + ProVerif + Tamarin Docker)
verifpal verify --fail-on-attack --result-code docs/formal/helix_v*.vp
proverif docs/formal/helix_v76.pv
bash docs/formal/run_tamarin_docker.sh

# 4. R8 TLSident parity matrix & static stealth checks
go test -v -run TestR8TLSidentParityMatrix ./pkg/aether/reality
python3 tools/ci_stealth_gate.py --static-only --check-tlsident

# 5. Leak & soak audit (configurable to 24h)
go test -race -count=1 ./tools/leak_audit
go test -v -timeout 25h -count=1 -run TestE6MultiSubsystemSoakAudit ./tools/leak_audit -e6-soak=24h
```

---

## 3. Explicit Scope Boundaries (Pre-Audit Checklist)

- **Auditable & proven:** Cryptographic key schedule, hybrid `X25519 + ML-KEM-768` binding, R4 PQ forward-secret `UserID` confidentiality (`HLXA` / `XHTTP r4.<b64>`), R5 hash-chained & witness co-signed manifests, R8 0-byte Reality parity, memory/goroutine bounds, and fail-closed parser fuzzing.
- **Explicitly NOT claimed (see [THREAT_MODEL.md](THREAT_MODEL.md)):**
  - Post-handshake ML traffic-analysis indistinguishability (directional record-sequence classifiers achieve AUC ~1.0 in matched labs; negative result documented).
  - Classical Reality 32-byte `SessionID` post-quantum user-anonymity (only `HLXB`/`HLXA` and `XHTTP r4.<b64>` provide PQ-FS user anonymity).
  - Unaudited PQ lattice signatures for `ServerManifest` (Ed25519 remains active in v8.x; composite `Ed25519 + ML-DSA` migration is scheduled for **2027 Q1–Q2** ahead of NIST's `2027-12-31` `<384`-bit ECC disallow date, via chunked `CmdManifest` or single-sig FIPS 204 threshold `ML-DSA` respecting Conflux's `12 KiB` cell cap — see `WIRE_FORMAT.md` §6).
