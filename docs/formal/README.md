# Aether-Helix v7.6 Formal Verification Suite

This directory contains machine-checkable symbolic security models of the **Aether-Helix v7.6** protocol stack (plus archived v7.5 baseline models) across three complementary formal verification tools:

| File | Tool | Verification Role & Status |
| :--- | :--- | :--- |
| [helix_v76_reality.vp](helix_v76_reality.vp) | **Verifpal 1.6.9** | Outer Reality ECDH-bound SID, `AuthedCert`, `ClientFinished`, and PQ EKM under active attacker + 2 concurrent sessions + phase[1] CRQC (`PUBKEY[weak from phase 1]`) — **VERIFIED PASS `c0a0a0` (3/3 queries, 727 ms)** |
| [helix_v76_handshake.vp](helix_v76_handshake.vp) | **Verifpal 1.6.9** | Canonical `HLX9` X-Wing Combiner (`PQLint` ePrint 2026/3182), 256-bit CMT-4 confirmation, Conflux `attachTag`, and phase[1] CRQC + `leaks psk, sk_s` — **VERIFIED PASS `c0c0c0a0a0a0a0` (7/7 queries, 1.53 s)** |
| [helix_v76_spqr.vp](helix_v76_spqr.vp) | **Verifpal 1.6.9** | `SPQR v2` Post-Compromise Security & chained `epochMAC` after full epoch-0 state compromise (`leaks k_c2s_0, master_0, res_0`) — **VERIFIED PASS `c0c0c0c0a0a0` (6/6 queries, 29 ms)** |
| [helix_v80_multiuser.vp](helix_v80_multiuser.vp) | **Verifpal 1.6.9** | v8.0 Phase A/B/D O(1) Per-User Masked-UserID Cross-User Isolation (User B leaked in Phase 0) + Zero-Trust Bridge / CDN E2E `HLX9` under phase[1] CRQC — **VERIFIED PASS `c0c0c0a0a0` (5/5 queries, 7.87 s)** |
| [helix_v76.pv](helix_v76.pv) | **ProVerif** | Unbounded-session applied pi-calculus proofs of canonical `HLX9` / `HLC9-Compact`, PQ gating (`QuantumBreak`), injective agreement, Forward Secrecy (`phase 1`), KCI resistance, Conflux `attachTag`, and Reality `AuthedCert` |
| [helix_v76.spthy](helix_v76.spthy) | **Tamarin Prover** | Stateful multiset-rewriting proofs covering `HLX9`/`HLC9`, mutable `SPQR v2` epoch braid & `epochMAC` chaining (`epoch i` → `epoch i+2` PCS), `ReplayCache` (`Once`), Conflux multi-leg attachment, and Reality `key_share`-bound SID |

---

## Helix v7.6 Protocol Updates Modeled

1. **Canonical X-Wing Combiner (`HLX9` / `HLC9`, `PQLint` ePrint 2026/3182):**
   - Replaces legacy unframed concatenation with unambiguous length-prefixed `blake3KeyedLenPrefixed` explicitly binding `(ssPQ, ssEE, ssES, ctPQ, ekPQ, cliPubX, srvPubX, spub, cb, th)` for `HLX9` and `(cb, ssEE, ssES, cliPubX, srvPubX, spub, th)` for `HLC9`.
   - Zero-secret rejection (`ErrZeroSharedSecret`) and `defer wipe` on all intermediate key buffers (`k32`, `plainBody`, `srvBody`).
2. **Native Quantum HNDL Adversary in Verifpal 1.6.9:**
   - Every classical X25519 key (`sk_s`, `e_c_outer`, `e_s_outer`, `cli_x`, `srv_x`) is annotated `PUBKEY[weak from phase 1](...)`, giving the adversary a phase-1 CRQC discrete-log oracle alongside `leaks psk, sk_s`, while native `KEM_ENCAP`/`KEM_DECAP` (FIPS 203 ML-KEM / agile PQ KEM) preserves confidentiality of all accepted session keys and payloads.
3. **CI Automation (`.github/workflows/formal-verify.yml`):**
   - Runs `verifpal verify --fail-on-attack --result-code` on all three v7.6 Verifpal models and `proverif docs/formal/helix_v76.pv` automatically on every PR touching `docs/formal/`, `pkg/aether/helix_crypto/`, or `pkg/aether/reality/`.

---

## Running Locally

```bash
# 1. Verifpal 1.6.9 (all 16 queries across 3 models, ~2.3s total)
verifpal verify --fail-on-attack --result-code \
  docs/formal/helix_v76_reality.vp \
  docs/formal/helix_v76_handshake.vp \
  docs/formal/helix_v76_spqr.vp

# 2. ProVerif (unbounded sessions)
proverif docs/formal/helix_v76.pv

# 3. Tamarin Prover (stateful SPQR v2 + ReplayCache Once)
tamarin-prover --prove docs/formal/helix_v76.spthy
```
