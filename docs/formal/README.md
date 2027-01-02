# Aether-Helix Formal Verification Suite

This directory contains symbolic Dolev-Yao security models for core cryptographic sub-protocols of **Aether-Helix**.

> **Scope & Limitations (Important):**
> Symbolic models verify idealized cryptographic message flows (key schedule, authentication, forward secrecy, post-compromise security, and cross-user isolation). They do **not** verify Go implementation bugs, wire framing parsers, replay-cache eviction, side-channel resistance, or traffic-analysis resistance. See [../spec/THREAT_MODEL.md](../spec/THREAT_MODEL.md) for explicit trust boundaries and known limitations (including the distinction between R4 PQ forward-secret `maskedUID` and legacy 32-byte classical Reality `SessionID` masking).

## Models Verified in CI (`.github/workflows/formal-verify.yml`)

| File | Tool | Scope & Verified Properties |
| :--- | :--- | :--- |
| [helix_v76_reality.vp](helix_v76_reality.vp) | **Verifpal 1.6.9** | Outer Reality ECDH-bound SessionID, `AuthedCert`, `ClientFinished`, PQ EKM under active attacker + 2 concurrent sessions + phase[1] CRQC (`3` queries) |
| [helix_v76_handshake.vp](helix_v76_handshake.vp) | **Verifpal 1.6.9** | Canonical `HLX9` length-prefixed X-Wing combiner, 256-bit CMT-4 confirm, Conflux `attachTag`, phase[1] CRQC + `leaks psk, sk_s` (`7` queries) |
| [helix_v76_spqr.vp](helix_v76_spqr.vp) | **Verifpal 1.6.9** | `SPQR v2` Post-Compromise Security & chained `epochMAC` after epoch-0 key compromise (`6` queries) |
| [helix_v80_multiuser.vp](helix_v80_multiuser.vp) | **Verifpal 1.6.9** | Per-user O(1) masked-UserID cross-user isolation (User B compromised in Phase 0) + E2E `HLX9` over ZTB/CDN under phase[1] CRQC (`5` queries) |
| [helix_v81_akem_privacy.vp](helix_v81_akem_privacy.vp) | **Verifpal 1.6.9** | R4 PQ Forward-Secret sender-anonymity of `uid_a` (epoch-rotated `ML-KEM-768` `ek_anon` + `X25519` hybrid PQLint combiner) and injective auth under active attacker + Phase-0 User B compromise + **Phase-1 CRQC (`PUBKEY[weak from phase 1]`) & `leaks sk_s`** (`3` queries; idealized `AEAD_ENC` abstraction of Go's XOR+EtM mask) |
| [helix_v81_akem_manifest.vp](helix_v81_akem_manifest.vp) | **Verifpal 1.6.9** | Transcript-bound combiner + R5 E2E Hash-Chained (`h_ep1 -> manifest_ep2`) & independent `Witness` Ed25519 co-signed Manifest + Stork UDP migration nonce/key binding under Phase 1 CRQC + `leaks sk_s, sec_a` (`6` queries) |
| [helix_v76.pv](helix_v76.pv) | **ProVerif** | Unbounded-session applied pi-calculus model of canonical `HLX9`/`HLC9`, PQ gating, injective agreement, Forward Secrecy, KCI resistance, and Reality `AuthedCert` |
| [helix_v76.spthy](helix_v76.spthy) | **Tamarin Prover 1.10.0** | Stateful multiset-rewriting model verified in CI via digest-pinned Docker ([run_tamarin_docker.sh](run_tamarin_docker.sh)): `Sanity` (`HLC9/HLX9` + `SPQR_Retry_And_Epoch3`) + `L1–L7` (PQ gating, injective agreement, forward secrecy, KCI, `SPQR v2` PCS, Conflux `attachTag`, Reality `AuthedCert`) and `arXiv:2612.42945` `pqn://`-inspired multi-epoch lemmas `L8–L10` (`L8_SPQR_Unique_Key_Per_Epoch`, `L9_SPQR_Abandoned_Attempt_Never_Commits`, `L10_SPQR_Stolen_SkS_No_Active_Session_Hijack`) with bounded SPQR abort/retry and `ep2 -> ep3` epoch continuity (`12` target lemmas + `Helper_LongTerm_Secrecy`) |

### Tamarin Multi-Epoch Lemmas (`helix_v76.spthy`)

| Lemma | Property Verified |
| :--- | :--- |
| `Sanity_Executable_HLC9_And_HLX9` | Executability (`exists-trace`) of honest `HLC9` (`pq='1'`) and `HLX9` (`pq='0'`) handshakes |
| `Sanity_Executable_SPQR_Retry_And_Epoch3` | Executability (`exists-trace`) of honest SPQR `ep1` abort/retry + `ep1` commit + `ep2 -> ep3` continuity (guards `L8–L10` against vacuity) |
| `L1_Secrecy_K_C2S_PQ_Gating` | Session key secrecy with strict PQ gating on compact `HLC9` |
| `L2_Injective_Agreement_Client_Server` | Injective client–server transcript & key agreement |
| `L3_Forward_Secrecy` | Forward secrecy under post-handshake `RevealSkS()` (reused by `L10`) |
| `L4_KCI_Resistance_Pinned_Spub` | Key Compromise Impersonation (KCI) resistance under pinned `spub` |
| `L5_SPQR_v2_Post_Compromise_Security` | Post-compromise healing across `SPQR v2` epoch ratcheting (including retried attempts) |
| `L6_Conflux_AttachTag_Authenticity` | Authenticity & replay protection (`Once`) of secondary-leg `opAttachV2` tags |
| `L7_Reality_AuthedCert_KeyShare_Binding` | Binding of Reality `AuthedCert` to client ephemeral key share and nonce |
| `L8_SPQR_Unique_Key_Per_Epoch` | Unique committed `(ek, k)` per `(leg, ep)` across normal, retried, and `ep2 -> ep3` epochs |
| `L9_SPQR_Abandoned_Attempt_Never_Commits` | An aborted SPQR ephemeral key (`SPQRAbandonedAttempt`) can never be committed in `SPQRCommitEpoch` |
| `L10_SPQR_Stolen_SkS_No_Active_Session_Hijack` | Post-establishment `RevealSkS()` (without `RevealState`) cannot hijack or derive healed SPQR epoch keys (`ep1`/`ep2`) |

## Running Locally

```bash
# All 6 Verifpal 1.6.9 models (matches .github/workflows/formal-verify.yml)
verifpal verify --fail-on-attack --result-code \
  docs/formal/helix_v76_reality.vp \
  docs/formal/helix_v76_handshake.vp \
  docs/formal/helix_v76_spqr.vp \
  docs/formal/helix_v80_multiuser.vp \
  docs/formal/helix_v81_akem_privacy.vp \
  docs/formal/helix_v81_akem_manifest.vp

# ProVerif unbounded-session proof
proverif docs/formal/helix_v76.pv

# Tamarin Prover (digest-pinned container or local tamarin-prover — matches CI)
bash docs/formal/run_tamarin_docker.sh
```
