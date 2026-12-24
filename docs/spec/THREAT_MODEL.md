# Aether-Helix Threat Model & Known Limitations

This document states **explicitly** what Aether-Helix is designed to defend against, what is empirically or symbolically verified, and **what is NOT guaranteed**.

---

## 1. Adversary Model

We consider three distinct adversaries:

1. **Passive & Active Signature-DPI / Censor (e.g., TSPU / GFW middlebox):**
   - Inspects plaintext TLS `ClientHello` / `ServerHello`, SNI, ALPN, `JA4`/`JA4S`, `JA4T` TCP options, and packet lengths.
   - Performs active probing (replaying captured `ClientHello`s, sending malformed TLS records, or initiating clean HTTPS probes to the server IP:443).
   - Attempts MITM or downgrade attacks against the handshake.
2. **Harvest-Now, Decrypt-Later (HNDL) Cryptanalytically Relevant Quantum Computer (CRQC):**
   - Records encrypted traffic today and breaks classical elliptic-curve discrete logarithms (`X25519`) in the future (`phase[1]`), potentially also obtaining long-term server static keys (`sk_s`) or PSKs after the session ends.
3. **Dedicated Offline / Flow-Level ML Traffic Classifier:**
   - Captures full post-handshake TLS 0x17 record length and inter-arrival timing sequences and trains supervised classifiers (`RandomForest`, `HistGBDT`, `MLP`, `1D-CNN`) to separate proxy flows from raw HTTP/2 flows.

---

## 2. Security Claims & Verification Status

| Property | Status | Evidence & Mechanism |
| :--- | :--- | :--- |
| **Traffic Confidentiality (Classical + HNDL CRQC)** | **Designed & Symbolically Modeled** | `HLX9` canonical length-prefixed X-Wing combiner (`X25519 EE+ES` + FIPS 203 `ML-KEM-768`), `HLC9` strictly gated on `outerPQ && len(cb) >= 32`, `SPQR v2` background PQ-PCS ratchet. Outer Reality defaults to 1-segment Chrome 133 X25519 (~550 B `<= 1440 B` MSS to avoid RU ISP TSPU drops of 2-segment ClientHellos; opt-in `outer_pq=1` supported with 2-strike classical fallback), while inner `HLX9`/`HLXA` + `SPQR v2` always enforce full FIPS 203 `ML-KEM-768` PQ confidentiality. ACVP FIPS 203 modulus-boundary (`q=3329`) and implicit-rejection negative vectors verified (`acvp_mlkem_test.go`, `docs/spec/test_vectors.json`, ref `ePrint 2026/3388`). Modeled in Verifpal (`docs/formal/`). |
| **Downgrade & Legacy Rejection** | **Enforced Fail-Closed** | Legacy handshakes (`HLX5`, `HLR5`, `HLX6`, `HLX7`, `HLX8`, `HLC8`) are unconditionally rejected (`ErrLegacyHandshakeDisabled` / `ErrPDKDisabled`). Strict explicit server static key (`RequireExplicitServerKey`) enabled by default on server. |
| **Per-Frame Key Commitment (`CMT-4`)** | **Implemented & Tested** | 256-bit Bellare-Hoang `CTX` over `(K_ctx, AAD, nonce_tail, aeadTag)` on every stream frame and stateless packet; sticky `rxBroken` latch on any error. |
| **Active-Probing & TLS Handshake Parity (Tier 1 + R8 Matrix)** | **Empirically Verified PASS** | `reality_parity_v811.json` + R8 multi-stack `tlsident_matrix_v821.json` (`5/5` stacks: PQ ECDSA, PQ RSA-2048, classical X25519, classical P-256 HRR, and automatic `0x1303` non-parity demotion in `DonorPool`): exact `JA4S` parity, `0B` `ServerHello` diff, `0` local TLS alerts, replay->donor splice, `0` leaked goroutines across 50 probes; automated in `go-ci.yml` + `tlsident-nightly.yml`. |
| **Manifest Anti-Equivocation & Witness Transparency (R5)** | **Implemented & Symbolically Modeled** | `SignedServerStatement` chains `prev_hash = BLAKE3("helix-manifest-chain-v82:" || prevPayload)`, rejects same-epoch split-view (`ErrManifestEquivocation`) and broken chains (`ErrManifestChainBroken`), supports deduplicated Ed25519 witness quorum (`<=16`, `ErrManifestWitnessQuorum`), fuzzed by `FuzzUnmarshalSignedStatement`, and verified in Verifpal (`helix_v81_akem_manifest.vp`). |
| **Multi-User Isolation & R4-wire PQ Forward-Secret Auth** | **Implemented, Live on Wire & Symbolically Modeled** | Independent 256-bit per-user secrets (`users.json`), lock-free O(1) lookup, `fsnotify`/`SIGHUP` hot-reload, active session kick. R4-wire carries epoch-rotated `ML-KEM-768` `AnonPQKeyRing` (6h auto-rotation, wiped on eviction, advertised via `"akem-pq-wire"` in `SignedServerStatement`) on BOTH `Helix-XHTTP` (`Authorization: Bearer r4.<b64>`) and inner 1-RTT `HLXA` handshakes (`akem_wire.go`, fuzzed by `FuzzPQMaskedIdentityUnmarshal`). `helix_v81_akem_privacy.vp` verifies `confidentiality? uid_a` under Phase-0 User B compromise AND Phase-1 CRQC + `leaks sk_s`. |
| **Per-User / Per-Epoch SNI Subset Resilience (R7 Block-A-Mole)** | **Implemented & Simulated (`v8.2.6`)** | Deterministic BLAKE3 keyed Fisher-Yates subset per `(userID, manifestEpoch)` with `MinUserSNISubsetSize = 8` k-anonymity floor (`pkg/aether/reality/sni_subset.go`, ref `arXiv:2606.08886`). In `TestBlockAMoleCensorSimulation` (200 users, 28 SNIs, `k=8`), compromising `m=1/2/3` users leaves `100%/100%/99%` honest survival (`min_k = 43` users/SNI) vs `0%` for a static global pool; epoch rotation restores `6/8` fresh SNIs after 100% epoch-1 burn. |
| **Post-Handshake ML Indistinguishability (Tier 2)** | **NOT ACHIEVED (Empirically Falsified — Lab & Multi-Day Field)** | **Matched Lab (`data_v811`):** on 400 matched Chrome-133+H2 flows, `RF`, `HistGBDT`, `MLP`, `1D-CNN`, `LOWO`, and session-disjoint `Local-Order CNN` all achieve **ROC-AUC = 1.0000** (`100% TPR @ 1% FPR`) against `balanced` (`+11.4%` BWO), `adaptive` (`+12.5%`), and `daita-max` (`+188.6%`). **Stage-3 Field (`r0_stage3_clean_v825_20261224.json`, 3,257 traces, 4 days, Wi-Fi+LTE):** cross-day (`21–22 → 23 Dec`) RF/HGBDT/MLP `AUC = 1.0000` (`100%`), `Local-Order CNN` `AUC = 0.9949` (`91.67% TPR@1%`), `WeFDE` max MI `0.3898b`, `NetLexicon JS = 0.4190b` (only `wifi → cellular` showed cross-network drop: MLP `0.4691`, 1D-CNN `0% TPR@1%`, RF `0% TPR@0.1%`, while `cellular → wifi` remained `0.9996`). **Stage-4 Early-Window Shaper (`v8.2.6`):** splitting early records (`C_sz0 <= 64B`) worsened `BWO` (`+11.4% → +13.8%`), `WeFDE c2s10` (`0.68b → 0.81b`), and `NetLexicon JS` (`0.46b → 0.59b`) while leaving all ML at `AUC = 1.0000`; rejected and reverted from production per acceptance rule. |

---

## 3. Explicit Limitations & Non-Goals

1. **Not Resistant to Dedicated ML Flow Classifiers:**
   - Because Helix encapsulates tunneled connections inside a 53-byte-overhead AEAD stream (minimum ~70B TLS record vs ~26–62B HTTP/2 control frames) plus an inner handshake burst (`c2s_len_4..9`, `c2s_first_burst_bytes`), supervised ML classifiers reliably separate Helix from raw HTTP/2 both in matched lab captures (`AUC = 1.0`) and in multi-day same-network field traces (`AUC = 0.999–1.000`).
   - Our Stage-4 (`v8.2.6`) low-BWO donor-conditioned early-window shaper experiment empirically confirmed that splitting early encrypted records increases `BWO`, `WeFDE`, and `NetLexicon JS` without moving ML AUC below `1.0` (consistent with `arXiv:2602.14055` and `arXiv:2612.15765`, which show only expensive constant-rate circuits approach random guessing). The shaper was therefore reverted rather than shipped.
   - The `balanced` and `adaptive` shaping profiles should be treated as **best-effort heuristic obfuscation against simple rule-based DPI**, NOT formal traffic-analysis indistinguishability. `daita-max` incurs `+188.6%` bandwidth overhead without reducing ML AUC below `1.0` and is not recommended for normal use.
2. **Historical `UserID` Anonymity Under `sk_s` Compromise or CRQC (R4-wire vs Legacy Reality SessionID):**
   - **R4-wire Live Mode (`HLXA` + `XHTTP Bearer r4.<b64>`, `akem_wire.go` & `xhttp.go`):** Combines an epoch-rotated server `ML-KEM-768` anonymity key (`AnonPQKeyRing`, automatically rotated every 6h with evicted seeds wiped and advertised via Ed25519 `SignedServerStatement` capability `"akem-pq-wire"`) with ephemeral-static `X25519`. CDN edges observing XHTTP headers cannot unmask `UserID`, and once an epoch rotates out, historical R4-wire `maskedUID` values remain confidential even under Phase-1 CRQC + `sk_s` compromise (verified symbolically in `docs/formal/helix_v81_akem_privacy.vp`).
   - **Legacy 32-byte Outer Reality TLS `SessionID` (`reality/session_id.go`):** Because the outer TLS 1.3 `ClientHello.legacy_session_id` field is fixed at 32 bytes and cannot carry a 1088-byte `ML-KEM-768` ciphertext, direct outer-Reality multi-user `SessionID` masking (used when connecting directly to Reality without a separate shared access PSK or on cold-start before manifest sync) still relies on classical `X25519(e_c, spub)`. Compromising another user (Phase 0) does **not** deanonymize honest users, but compromising `sk_s` or breaking `X25519` with a CRQC deanonymizes historical classical outer-Reality `SessionID` masks (while inner `HLX9`/`HLXA` payloads remain PQ-confidential).
3. **No Independent Third-Party Cryptographic Audit:**
   - While underlying primitives come from Go's standard library and `golang.org/x/crypto` / `blake3`, the protocol composition, wire framing, and state machine have **not** undergone an external cryptographic audit.
   - **Do NOT deploy Aether-Helix for users facing life-safety or high-risk targeted nation-state surveillance.** Use mature, externally audited systems for high-risk threat models.
4. **Server-Side `users.json` Secret Storage:**
   - `users.json` stores 256-bit per-user secrets on disk (written with mode `0600`). Because the protocol uses symmetric keyed authentication (`BLAKE3`), read compromise of `users.json` allows impersonating users until secrets are rotated/revoked. Protect `users.json` and `server_identity.key` with strict OS permissions (`0600`, root/service user only) and full-disk encryption where appropriate.
5. **Strict IP/ASN Allowlists ("Whitelists"):**
   - Direct connections to a non-whitelisted foreign VPS IP cannot traverse a hard IP allowlist. Operating under strict allowlists requires either an allowed CDN domain over `Helix-XHTTP` or an allowed domestic bridge (`pkg/aether/ztb`).
6. **Symbolic Verification Boundaries:**
   - The 6 Verifpal models and ProVerif/Tamarin specs verify idealized Dolev-Yao abstractions. They do not prove memory safety, side-channel absence, parser termination (covered separately by Go fuzzing in CI), or equivalence between Go code and `.vp` abstractions.
