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

## Additional Reference Model (Not Yet Automated in CI)

| File | Tool | Notes |
| :--- | :--- | :--- |
| [helix_v76.spthy](helix_v76.spthy) | **Tamarin Prover** | Stateful multiset-rewriting model (`SPQR v2`, `ReplayCache` `Once`, Conflux attach); run locally with `tamarin-prover --prove docs/formal/helix_v76.spthy` (not run in GitHub Actions yet) |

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

# Tamarin Prover (local)
tamarin-prover --prove docs/formal/helix_v76.spthy
```
