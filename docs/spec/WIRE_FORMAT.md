# Aether-Helix v8.4 Wire Format & Cryptographic Specification

Status: **Draft v8.4.0 (Wire-Compatible with v8.1–v8.3)**  
Canonical implementation: `pkg/aether/helix_crypto`, `pkg/aether/reality`, `pkg/aether/conflux`, `pkg/aether/h2connect`, `pkg/aether/xhttp_carrier`  
Deterministic test vectors: [test_vectors.json](test_vectors.json) (verified by `pkg/aether/helix_crypto/spec_vectors_test.go`)

---

## 1. Layered Transport Overview

```text
+-------------------------------------------------------------------+
| Layer 4: Conflux Multiplexer / UDP-Sidecar / XHTTP CDN Carrier    |
+-------------------------------------------------------------------+
| Layer 3: Helix H14 Record Framing (AEAD + AES-HP + 256-bit CTX    |
|          + optional SPQR v2 70B PQ-PCS erasure shards)            |
+-------------------------------------------------------------------+
| Layer 2: Canonical Helix Handshake (HLX9 | HLC9 | HLXB | HLR7 0-RTT) |
+-------------------------------------------------------------------+
| Layer 1: Outer Carrier (Reality TLS 1.3 w/ Chrome 133 uTLS + EKM  |
|          OR HTTPS/H2 CDN XHTTP origin)                            |
+-------------------------------------------------------------------+
```

All multi-byte integers are **big-endian** unless explicitly noted.

---

## 2. Cryptographic Primitives & Key Derivation

| Role | Primitive | Standard / Implementation |
| :--- | :--- | :--- |
| Hash / KDF / MAC / XOF | **BLAKE3** (256-bit keyed / XOF) | `lukechampine.com/blake3` |
| Classical DH | **X25519** | Go stdlib `crypto/ecdh` |
| Post-Quantum KEM | **ML-KEM-768** (FIPS 203, default) / **ML-KEM-1024** (`0x02`) | Go stdlib `crypto/mlkem` *(backup code-based `KEMSuiteHQC128 = 0x03` & `0x04` are **hard-frozen fail-closed** via `HQCPreFIPS207Frozen = true` / `ErrHQCFrozenPreFIPS207` pending finalized FIPS 207 fixes for DFR/weak-key breaks in `arXiv:2612.45071`, `ePrint 2026/3689`, `arXiv:2612.32581`, `arXiv:2612.37141`)* |
| PQ EK Obfuscation | **Kemeleon-768** (uniform 1184B) | `pkg/aether/helix_crypto/kemeleon.go` |
| Stream AEAD | **AES-256-GCM** (HW AES) or **ChaCha20-Poly1305** or **XChaCha20-Poly1305** | Go stdlib / `golang.org/x/crypto` |
| Per-Frame Key Commitment | **256-bit Bellare-Hoang CTX** (`CMT-4`, **strictly unconditional**) | `BLAKE3(deriveCTXKey(K), AAD \|\| nonce[12:] \|\| aeadTag)` *(mandatory even on AES-256-GCM per `arXiv:2612.46496` practical $2^{36}$ chosen-key rebound)* |
| Length Header Protection | **AES-256-ECB** (`RFC 9001`-style HP) | `AES_Enc(deriveHPKey(K), epoch \|\| seq \|\| 0x00000000)[0:2]` |
| Manifest Signature | **Ed25519** *(v8.x; migrating to composite `Ed25519 + ML-DSA` in 2027 Q1–Q2 ahead of NIST's `2027-12-31` `<384`-bit ECC disallow date)* | Go stdlib `crypto/ed25519` |

### 2.1 Unambiguous Length-Prefixed Keyed BLAKE3 (`BLAKE3-LP`)

All canonical v8.1 derivations use `blake3KeyedLenPrefixed(key[32], domain, parts...)`:

```text
BLAKE3-LP(key, domain, p_1, ..., p_k) =
  BLAKE3_keyed_256(key,
      u32be(len(domain)) || domain ||
      u32be(k)           ||
      u32be(len(p_1))    || p_1    ||
      ...
      u32be(len(p_k))    || p_k)
```

### 2.2 Pre-Shared Key Derivation

```text
pskKey = BLAKE3_256("aether-helix-psk-v5:" || utf8(psk))
```

In per-user multi-account mode (`pkg/aether/users`), each user has an independent 8-byte `UserID` and independent 32-byte secret `userSecret` (substituted as the per-user PSK material after O(1) lookup).

---

## 3. Layer 1: Outer Reality TLS 1.3 Transport & Channel Binding

1. **ClientHello & TLS Record Hygiene (`v8.4`):** Emits a Chrome 133 `uTLS` fingerprint (`ALPS 0x44cd`, `h2` ALPN) with **`DynamicRecordSizingDisabled: true`** across **both** `pkg/aether/reality/dialer.go` and `pkg/aether/xhttp_carrier/xhttp.go` (eliminating Go's `1186*k+17` initial record-sizing stair-step). Client teardown uses `reality.WrapNoCloseNotify` (`pkg/aether/reality/close_suppress.go`), closing the underlying `NetConn()` directly to suppress Go/uTLS's `alertCloseNotify` alert record (`Xray-core@881d5ab` `#7661`) while preserving `ExportKeyingMaterial` and `IsOuterPQConn`. By default (`OuterPQ = false`, v8.2.7+), the outer ClientHello omits `X25519MLKEM768` so the entire ClientHello fits inside a single TCP segment (`525 B <= 1440 B` MSS, avoiding middlebox drops of multi-segment ClientHellos) while inner Layer-2 `HLX9`/`HLXB` + `SPQR v2` unconditionally provide full FIPS 203 `ML-KEM-768` PQ confidentiality. When opted in (`outer_pq=1`), the ClientHello includes `X25519MLKEM768` (`0x11ec`, `1715 B`, 2 TCP segments).
2. **Authentication:** The 32-byte TLS `SessionID` carries an ECDH-bound authenticator derived from `X25519(client_ephem, server_static_pub)` and either legacy PSK or O(1) masked `UserID`.
3. **Zero-Parse Fallback Splice:** Any connection whose `SessionID` fails authentication is raw-spliced at the TCP level to the live Reality donor (e.g., `github.com:443`) with zero local TLS alerts and 0-byte `ServerHello` / `JA4S` discrepancy.
4. **Channel Binding (`cb`) & Outer PQ Gate (`outerPQ`):**
   - `cb = TLS13_ExportKeyingMaterial("EXPORTER-aether-helix-v72-ekm", "", 32)` (RFC 5705).
   - `outerPQ = true` **only** if the outer TLS 1.3 handshake negotiated a PQ key exchange (`X25519MLKEM768`, `0x11ec`). Otherwise `outerPQ` fails closed to `false`.
5. **Chrome 133 HTTP/2 Wire Parity (`h2connect/chrome_h2.go` & `xhttp_carrier/chrome_h2_client.go`, v8.4):**
   - Both HTTP/2 carriers abandon Go's stock `golang.org/x/net/http2.Transport` wire fingerprint (`1 GiB` initial window, Go `SETTINGS` order, immediate small `WINDOW_UPDATE`) in favor of exact Chrome Desktop 133 framing: standalone `70 B` plaintext (`87 B` TLS 1.3) preface record carrying `SETTINGS (1:65536; 2:0; 4:6291456; 6:262144)` + `WINDOW_UPDATE(stream=0, 15663105)`, pseudo-header order `:method, :authority, :scheme, :path` (`m,a,s,p`), `6 MiB` stream / `15 MiB` connection receive windows with `5 s` small `WINDOW_UPDATE` buffering (`kDefaultTimeToBufferSmallWindowUpdates`), and Chromium `prefacePing()` (`10 s` read silence → piggyback 8B random `PING` on next `HEADERS`/`DATA`, closing if silent `10 s` later, with **zero** periodic idle timers — preserving `DPI-P0-1` and avoiding E6 timer-heap leaks).
   - `chromeH2ClientConn` enforces strict RFC 9113 §5.1.1 ascending `StreamID` `HEADERS` serialization (`wMu -> mu`), RFC 9113 §8.1 rejection (`RST_STREAM(PROTOCOL_ERROR)`) of repeated non-`END_STREAM` trailing `HEADERS`, atomic `rstSent` gating against post-`RST_STREAM` `DATA` writes, and `doNotReuse` eviction on `GOAWAY` or `SETTINGS(MAX_CONCURRENT_STREAMS=0)`.

---

## 4. Layer 2: Canonical Handshakes (`HLX9`, `HLC9`, `HLXB`, `HLR7` + `HLXA`/`HLR6` Grace)

Retired legacy handshakes (`HLX5`, `HLR5`, `HLX6`, `HLX7`, `HLX8`, `HLC8`) are rejected **fail-closed** (`ErrLegacyHandshakeDisabled` / `ErrPDKDisabled`). Servers accept canonical `HLXB` and `HLR7` while retaining rolling-upgrade grace support for `HLXA` and `HLR6` (disableable via `DisableLegacyHLXAGrace` / `DisableLegacyHLR6Grace`).

### 4.1 Common Client Flight-1 Prefix (47 bytes)

```text
[0..31]  cliNonce    (32B CSPRNG)
[32..46] maskedHdr   (15B, PSK-masked "HLX9" | "HLC9" | grace "HLR6"):
           plainHdr XOR BLAKE3_XOF(pskKey, 15, "helix-obfukem-c2s-v5", cliNonce)
         (Note: "HLR7" places 32B maskedCliPubX0 at [32..63], 16B ssES0-masked sessionID at [64..79],
          and 15B (resSecret,ssES0)-masked plainHdr at [80..94]; "HLXB"/"HLXA" places 32B maskedCliPubX at [32..63].)

plainHdr (15B):
  [0..3]   magic      ("HLX9" | "HLC9" | "HLR7" | grace "HLR6")
  [4..11]  unix_ts    (u64be positive seconds; rejected if ts <= 0 or |now - ts| > 60s, overflow-safe)
  [12..13] hsPad      (u16be padding bytes; max 2048B)
  [14]     cipherByte:
             - For HLX9/HLC9: bit 7 = flagHSAppData (0x80), bits 0..6 = cipherID
                              (0x01 AES-256-GCM | 0x02 ChaCha20-Poly1305 | 0x03 XChaCha20-Poly1305)
             - For HLR7/HLR6: bit 0 = hasPQPrekey, bits 1..3 MUST be 0 (reserved), bits 4..7 = cipherID
```

### 4.2 `HLX9` — Full 1-RTT Canonical X-Wing Handshake

Selected whenever `len(cb) < 32`, `!outerPQ`, or `DisableCompactInit == true`.

**Client Flight 1 (`cliMsg`):**
```text
plainBody (47 + 1184 + hsPad bytes):
  [0..14]     plainHdr ("HLX9", unix_ts, hsPad, cipherByte)
  [15..46]    cliPubX      (32B ephemeral X25519 public key)
  [47..1230]  ekWire       (1184B Kemeleon-encoded ML-KEM-768 EK)
  [1231..]    padArea      (hsPad bytes; if flagHSAppData set: [2B appLen][appPayload][rand])

cliMsg = cliNonce (32B) || (plainBody XOR c2sMask) || cliAuth (32B)
  ssES    = X25519(cliX, srvStaticPub)
  c2sMask = BLAKE3_XOF(pskKey, len(plainBody), "helix-obfukem-c2s-v5", cliNonce)
  cliAuth = BLAKE3-LP(pskKey, "helix-cli-auth-v76",
                      ssES, cliPubX, srvStaticPub, ekWire, plainBody, cliNonce, cb)
```

Server verifies `cliAuth` in constant time, checks `ReplayCache(cliNonce[0:16])`, decodes `ekBytes = KemeleonDecodeEK768(ekWire)`, generates ephemeral `srvX`, computes `ssEE = X25519(srvX, cliPubX)`, encapsulates `(ssPQ, ctPQ) = MLKEM768.Encaps(ekBytes)`.

**Server Flight 2 (`srvMsg`):**
```text
srvHdr (34B):
  [0..31]  srvNonce       (32B CSPRNG)
  [32..33] maskedSrvPad   (u16be(srvPad) XOR BLAKE3_XOF(pskKey, 2, "helix-obfukem-s2c-padlen-v5", cliNonce, srvNonce))

srvPlain (32 + 1088 + srvPad bytes):
  [0..31]     srvPubX     (32B ephemeral X25519 public key)
  [32..1119]  ctPQ        (1088B ML-KEM-768 ciphertext)
  [1120..]    srvPadArea  (srvPad bytes; if flagHSAppData: [2B srvAppLen][srvAppPayload][rand])

maskedSrvBody = srvPlain XOR BLAKE3_XOF(pskKey, len(srvPlain), "helix-obfukem-s2c-v5", cliNonce, srvNonce)
srvMsg        = srvHdr (34B) || maskedSrvBody || srvConfirm (32B)
```

**Canonical Key Schedule (`HLX9`):** (fails closed with `ErrZeroSharedSecret` if any of `ssPQ`, `ssEE`, `ssES` is all-zero):
```text
th         = BLAKE3-LP(pskKey, "helix-th-v76", cliMsg, srvHdr, maskedSrvBody, cb)
master     = BLAKE3-LP(pskKey, "helix-xwing-master-v76",
                       ssPQ, ssEE, ssES, ctPQ, ekBytes, cliPubX, srvPubX, srvStaticPub, cb, th)
c2sKey     = BLAKE3-LP(master, "helix-c2s-v76", th)
s2cKey     = BLAKE3-LP(master, "helix-s2c-v76", th)
resSecret  = BLAKE3-LP(master, "helix-resume-v76", th)
srvConfirm = BLAKE3-LP(master, "helix-srv-cmt4-v76", c2sKey, s2cKey, th)
```

### 4.3 `HLC9` — Compact 1-RTT Outer-PQ EKM Handshake

Permitted **strictly** when `len(cb) >= 32 && outerPQ == true && !DisableCompactInit`. Omits inner `ekWire` (1184B) and `ctPQ` (1088B) because outer TLS 1.3 already negotiated `X25519MLKEM768` bound via `cb`, while background `SPQR v2` establishes independent inner ML-KEM-768 PCS.

- `plainBody`: `[0..14] plainHdr("HLC9")` + `[15..46] cliPubX` + `[47..] padArea` (`hsPad`).
- `cliAuth = BLAKE3-LP(pskKey, "helix-cli-auth-hlc9", ssES, cliPubX, srvStaticPub, plainBody, cliNonce, cb)`.
- `srvPlain`: `[0..31] srvPubX` + `[32..] srvPadArea` masked with `"helix-obfukem-s2c-hlc9"`.
- Key schedule:
```text
th         = BLAKE3-LP(pskKey, "helix-th-hlc9", cliMsg, srvHdr, maskedSrvBody, cb)
master     = BLAKE3-LP(pskKey, "helix-master-hlc9", cb, ssEE, ssES, cliPubX, srvPubX, srvStaticPub, th)
c2sKey     = BLAKE3-LP(master, "helix-c2s-hlc9", th)
s2cKey     = BLAKE3-LP(master, "helix-s2c-hlc9", th)
resSecret  = BLAKE3-LP(master, "helix-resume-hlc9", th)
srvConfirm = BLAKE3-LP(master, "helix-srv-cmt4-hlc9", c2sKey, s2cKey, th)
```

### 4.4 `HLR7` (Canonical) & `HLR6` (Grace) — 0-RTT Resumption with N1 One-Time Prekeys

**`HLR7` (v8.3 Canonical, CR-09 + XV-CP-05 + R2-CR-01):** Sends `maskedCliPubX0` first at `[32..63]` (supporting §7.6 `PrevServerStaticSeed` fallback), computes ephemeral-static `ssES0 = X25519(cliX0, srvStaticPub)` before unmasking `sessionID` at `[64..79]`, and derives `hdrKey` from `(resSecret, ssES0, sessionID, ...)` to mask BOTH the 15-byte header (`"HLR7"`, timestamp, `hsPad`, flags) and `bodyPlain` (optional `prekeyID`/`ctPQ0` and `hsPad`). Multi-user `HLXB`/`HLXA` sessions resume cleanly over anonymous transports without outer `AuthenticatedUser` (ZTB v2 Bridge, Mail carrier, `DisableLegacyPSK`), while untrusted Hop-1 relays and active probers holding `srvStaticPub` learn zero metadata and cannot trigger any `HLR7` length/close/key-rotation oracle:

```text
Flight 1 (Client -> Server):
  [0..31]           cliNonce       (32B CSPRNG)
  [32..63]          maskedCliPubX0 = cliPubX0 XOR BLAKE3_XOF(srvStaticPub, 32, "helix-hlr7-pubx-v83", cliNonce)
  [64..79]          maskedSID      = sessionID XOR BLAKE3_XOF(ssES0, 16, "helix-hlr7-sid-v83", cliNonce, cliPubX0, srvStaticPub)
  hdrKey                           = BLAKE3-LP(resSecret, "helix-hlr7-hdrkey-v83", ssES0, sessionID, cliNonce, cliPubX0, srvStaticPub)
  [80..94]          maskedPreHdr   = prePlain("HLR7", unix_ts, hsPad, hasPQPrekey|(cipherID<<4))
                                     XOR BLAKE3_XOF(hdrKey, 15, "helix-hlr7-hdr-v83", cliNonce, cliPubX0, srvStaticPub)
  [95..95+bodyLen)  maskedBody     = bodyPlain([prekeyID(8B) || ctPQ0(1088B)] || pad(hsPad))
                                     XOR BLAKE3_XOF(hdrKey, bodyLen, "helix-hlr7-body-v83", cliNonce, cliPubX0, srvStaticPub)
  [..+32B]          ticketAuth     = BLAKE3-LP(resSecret, "helix-0rtt-auth-v83",
                                       ssES0, ssPQ0, ctPQ0, prekeyID, ekPQ0, cliPubX0, srvStaticPub,
                                       u8(hasPQPrekey), sessionID, prePlain, bodyPlain, cliNonce, cb)

HLR7 Key Schedule (PQLint-bound + FS/PCS ratcheted):
  legMaster = BLAKE3-LP(resSecret, "helix-0rtt-master-v83",
                ssES0, ssPQ0, ctPQ0, prekeyID, ekPQ0, cliPubX0, srvStaticPub,
                u8(hasPQPrekey), sessionID, cliNonce, cb)
  c2sKey    = BLAKE3-LP(legMaster, "helix-0rtt-c2s-v83", cliNonce)
  s2cKey    = BLAKE3-LP(legMaster, "helix-0rtt-s2c-v83", cliNonce)
  nextRes   = BLAKE3-LP(legMaster, "helix-0rtt-next-v83", resSecret, ssES0, ssPQ0, cliNonce)
```

- Reserved bits `0x0E` in `prePlain[14]` MUST be zero; `ParsePrekeyEntry` and `ClientResume0RTT` strictly validate `ML-KEM-768` coefficients `< 3329` via `mlkem.NewEncapsulationKey768` (fail-closed, never silent classical downgrade).
- Server computes `ssES0 = X25519(sk_s, cliPubX0)`, unmasks `sessionID`, looks up up to 4 recent `resSecretRing` candidates, verifies `prePlain` unmasks to `"HLR7"` under `hdrKey(resSecret, ssES0, ...)`, peeks the one-time prekey (`DecapsulatePeekForSessionWithEK`) without consuming it, checks full 256-bit `ticketAuth` in constant time, and **only after authentication succeeds** atomically consumes/zeros the prekey seed and records `(scope="hlr:s:<sid>", cliNonce[0:16], tsSec)` in `ReplayCache.CheckAndAddScoped`.
- Legacy `HLR6` (`plain = [0..14] plainHdr("HLR6") || [15..30] sessionID || [31..62] cliPubX0 || [optional prekeyID+ctPQ0] || pad`) remains accepted during rolling-upgrade grace unless `DisableLegacyHLR6Grace` is set, with §7.6 `PrevServerStaticSeed` fallback and reserved-bit rejection.

### 4.5 R4 PQ Forward-Secret Anonymous AKEM Masked-UserID (`akem_pq.go`)

To protect sender `UserID` confidentiality against both server static key (`sk_s`) compromise and a Phase-1 Harvest-Now-Decrypt-Later CRQC (unlike classical DH-only masking), the server maintains a bounded epoch-rotated `ML-KEM-768` anonymity key ring (`AnonPQKeyRing`, default capacity 2: active + 1 grace epoch) and advertises the active `(anon_pq_epoch, anon_pq_ek)` inside its Ed25519-signed `ServerManifest`. Upon epoch rotation (`RotateAnonPQEpoch`), evicted ML-KEM-768 decapsulation seeds are explicitly wiped from memory.

```text
(ssPQ, ctPQ) = ML-KEM-768.Encapsulate(anonPQEK)
epBuf        = u64be(anonPQEpoch)
maskFull     = BLAKE3-LP(ssPQ, "helix-akem-uid-mask-pq-v82",
                         ephemSS, epBuf, ctPQ, anonPQEK, ephemPub, srvStaticPub, clientNonce)
maskedUID    = userID[0..7] XOR maskFull[0..7]
tagKey       = BLAKE3-LP(userSecret, "helix-akem-tag-key-pq-v82",
                         ssPQ, ephemSS, epBuf, userID, clientNonce)
authTag      = BLAKE3-LP(tagKey, "helix-akem-tag-pq-v82",
                         maskedUID, epBuf, ctPQ, anonPQEK, ephemPub, srvStaticPub, clientNonce)[0..15]
```

- All shared secrets (`ssPQ`, `ephemSS`) are rejected in constant time if all-zero; `anonPQEK` is validated as a canonical 1184-byte FIPS 203 `ML-KEM-768` encapsulation key.
- Golden test vector: `akem_masked_uid_pq` in `docs/spec/test_vectors.json` (`TestSpecGoldenVectors`).
- Wire compatibility: `ServerManifest` fields `anon_pq_epoch` and `anon_pq_ek` use JSON `omitempty`, preserving full backward compatibility with v8.1.x endpoints. Client auto-upgrade is gated on capability `"akem-pq-wire"` in `ServerManifest`.

### 4.6 R4-wire Live Transport Envelopes (`HLXA` & `XHTTP r4.<b64>`, v8.2.0)

1. **Canonical Wire Encodings (`akem_wire.go`, fuzzed by `FuzzPQMaskedIdentityUnmarshal`):**
   - `PQMaskedIdentityWireLen` (1120B): `[epoch(8B BE)][ctPQ(1088B)][maskedUID(8B)][authTag(16B)]`
   - `PQMaskedIdentityWithPubWireLen` (1152B): `[epoch(8B BE)][ephemPubX(32B)][ctPQ(1088B)][maskedUID(8B)][authTag(16B)]`
2. **`HLXB` (v8.3 Canonical, CR-01) & `HLXA` (Legacy Grace) 1-RTT Anonymous PQ Multi-User Handshake:**
   ```text
   Flight 1 (Client -> Server):
     [0..31]             cliNonce       (32B CSPRNG)
     [32..63]            maskedCliPubX  = cliPubX XOR BLAKE3-XOF(srvStaticPub, 32, "helix-hlxa-pubx-v82", cliNonce)
     [64..1183]          maskedPQID     = pqIDWire(1120B) XOR BLAKE3-XOF(ssES, 1120, "helix-hlxa-id-v82", cliNonce, cliPubX, srvStaticPub)
     hlxbWrapKey                        = BLAKE3-LP(userPSKKey, "helix-hlxb-wrap-v83", ssPQ_anon, ssES, cliNonce, pqID.AuthTag)
     [1184..2382+hsPad]  maskedBody     = ("HLXB" || ts(8B) || hsPad(2B) || flags|cipher(1B) || ekWire(1184B) || appData+pad)
                                           XOR BLAKE3-XOF(hlxbWrapKey, len, "helix-hlxb-c2s-v83", cliNonce, pqID.AuthTag)
     [..+32B]            cliAuth        = BLAKE3-LP(hlxbWrapKey, "helix-cli-auth-hlxb",
                                           ssPQ_anon, ssES, cliPubX, srvStaticPub, pqIDWire, ekWire, plainBody, cliNonce, cb)

   Flight 2 (Server -> Client, HLXB):
     padLenMask = BLAKE3-XOF(hlxbWrapKey, 2, "helix-hlxb-s2c-padlen-v83", cliNonce, srvNonce)
     s2cMask    = BLAKE3-XOF(hlxbWrapKey, len(srvPlain), "helix-hlxb-s2c-v83", cliNonce, srvNonce)
     th         = BLAKE3-LP(userPSKKey, "helix-th-hlxb-v83", ssPQ_anon, cliMsg, srvHdr, maskedSrvBody, cb)
     master     = BLAKE3-LP(userPSKKey, "helix-xwing-master-hlxb-v83",
                    ssPQ_anon, ssPQ, ssEE, ssES, ctPQ, ekBytes, cliPubX, srvPubX, srvStaticPub, cb, th)
     c2sKey     = BLAKE3-LP(master, "helix-c2s-hlxb-v83", th)
     s2cKey     = BLAKE3-LP(master, "helix-s2c-hlxb-v83", th)
     resSecret  = BLAKE3-LP(master, "helix-resume-hlxb-v83", th)
     srvConfirm = BLAKE3-LP(master, "helix-srv-cmt4-hlxb-v83", c2sKey, s2cKey, th)
   ```
   Server recovers `(uid, userSecret, ssPQ_anon)` in O(1) via `OpenAnonymousAKEMIdentityPQWithSS` against its epoch-rotated `AnonPQKeyRing` (with §7.6 `PrevServerStaticSeed` dual-key fallback and constant-time dummy verification on unknown UIDs), checks `HLXB` first and accepts legacy `HLXA` during rolling-upgrade grace (unless `DisableLegacyHLXAGrace` is set), verifies `cliAuth` in constant time, records `(cliNonce, tsSec)` in `ReplayCache.CheckAndAddTimestamped` strictly AFTER auth (`AUD-04`), and replies with the `HLXB` ServerHello. Because `hlxbWrapKey` and `master` mix `ssPQ_anon`, historical `UserID` anonymity survives simultaneous VPS seizure (`sk_s` + `users.json`) + CRQC once `dk_anon` rotates out, and Phase-0 Flight-2 observers holding a candidate `userSecret` learn zero bits.
3. **`Helix-XHTTP` R4 PQ Bearer (`xhttp_carrier/xhttp.go`):**
   - `Authorization: Bearer r4.<RawURLEncoding(1152B PQMaskedIdentityWithPub)>` (strict exact length `1539` chars enforced before base64 allocation).
   - `r4Nonce = BLAKE3("helix-xhttp-r4-nonce-v82:" || sidHex || ":" || ts || ":" || nonceHex)` binds session ID, timestamp, and `X-Request-Id` nonce into the PQ-AKEM seal so CDN edges cannot unmask `UserID` even knowing `srvStaticPub`.

### 4.7 ACVP ML-KEM-768 Input Validation & Implicit Rejection (`ePrint 2026/3388`, v8.2.6)

Per FIPS 203 and the ACVP mutation analysis in IACR ePrint 2026/3388:
- **Modulus check (`< q = 3329`):** Every 12-bit polynomial coefficient in an encapsulation key (`ek`, 1184B) MUST satisfy `c < 3329` (`3328` accepted; `3329..4095` rejected fail-closed). Enforced by Go stdlib `crypto/mlkem.NewEncapsulationKey768`, `SealAnonymousAKEMIdentityPQ`, and `KemeleonEncodeEK768Checked`. `KemeleonDecodeEK768` reduces wire bytes modulo `3329^768`, guaranteeing canonical `[0..3328]` coefficients without panic on arbitrary wire inputs.
- **Length checks:** `ek != 1184B` and `ct != 1088B` are rejected fail-closed prior to decapsulation or key derivation.
- **Implicit rejection + AUD-04:** Corrupted ML-KEM-768 ciphertexts trigger FIPS 203 implicit rejection (pseudorandom shared secret), causing constant-time MAC failure (`OpenAnonymousAKEMIdentityPQ` / `cliAuth` / `srvConfirm`) with **zero** `ReplayCache` pollution. Deterministic negative vectors live in `acvp_mlkem768_negative` in `docs/spec/test_vectors.json` (`TestACVPMLKEM768*` & `TestSpecGoldenVectors`).

---

## 5. Layer 3: H14 Encrypted Data Frames & Key Ratcheting

Every post-handshake frame has **53 bytes** of overhead and maximum total wire length `maxCellSize = 16384` bytes (`maxFramePayload = 16331` bytes):

```text
Wire Frame:
  [0..1]               maskedLen  = u16be(cipherLen) XOR AES_HP(hpKey, epoch, seq)
  [2 .. 2+plainLen-1]  ciphertext = AEAD_Enc(k, nonce, plain, AAD)[0..plainLen-1]
  [.. +16B]            aeadTag    = AEAD_Enc(k, nonce, plain, AAD)[plainLen..plainLen+15]
  [.. +32B]            ctxTag     = BLAKE3_keyed_256(ctxKey, AAD || nonce[12:] || aeadTag)

Plaintext (plainLen = 3 + len(payload) + padLen):
  [0]     flags   (0x01 Data | 0x02 Ratchet | 0x04 Cover | 0x08 PrekeyReplenish;
                   OR 0x80 flagSPQRMask when last 70B of pad carry an SPQR shard)
  [1..2]  padLen  (u16be)
  [3..]   payload || zeroPadding [|| 70B SPQR shard]
```

- **Derived per-epoch subkeys:**
  - `hpKey  = BLAKE3_keyed_256(streamKey, "helix-hp-v5")`
  - `ctxKey = BLAKE3_keyed_256(streamKey, "helix-ctx-key-v71")`
- **Nonce:** `[4B BE epoch][8B BE seq]` (12B for AES-256-GCM / ChaCha20-Poly1305; 12B + 12 zero bytes for XChaCha20-Poly1305).
- **AAD (14B):** `nonce[0:12] || u16be(cipherLen)`.
- **Verification order (strict):** Enforce symmetric `rxSeq < 2^28` -> unmask `cipherLen` -> verify bounds `[51 .. 16382]` -> verify 32B `ctxTag` in constant time -> open AEAD -> reject unknown `flags` (anything outside `flagData|flagRatchet|flagCover|flagPrekeyReplenish`) and enforce consecutive cover-cell ceiling (`<= 64`, `ErrTooManyCoverCells`). Any authentication, framing, or partial mid-frame read error permanently latches `rxBroken` (sticky fail-closed), and pooled RX/TX frame buffers are zeroized before reuse.
- **Ratchet limits:** Symmetric/SPQR ratchet triggers every `64 MiB`, `120s`, or before `seq == 2^28 - 1`. `epoch` wrap fails closed with `ErrEpochExhausted`.
- **SPQR v2 PQ-PCS Ratchet:** `ratchetKeyWithMAC(cur, epoch, pqMix, epochMAC) = BLAKE3-LP(cur, "helix-ratchet-spqr-v75", u32be(epoch), pqMix, epochMAC)`.

---

## 6. Layer 4: Conflux Control & Companion Wire Formats

- **Conflux v8.4 Transport & Flow-Control Behavior (`pkg/aether/conflux`, wire-compatible):**
  - Initial stream receive window: `4 MiB` on desktop/server (`2 MiB` in `LowMemoryMode`, auto-tuning up to `16 MiB` / `8 MiB`); client WAN `legBBRv3` initial bulk inflight cap: `1 MiB` (`bbrv3WANInitBulk`).
  - `legBBRv3` excludes small app-limited HTTP responses (`< 64 KiB` with low inflight) and under-filled pacing stalls from prematurely locking `bwMeasured` or exiting `BBRStartup`, while accepting sustained low-BDP cellular bulk rounds (`>= 8 KiB` delivered with `>= 256 KiB` inflight) and adapting downward cleanly on saturated bandwidth drops.
  - `LW-MTS` front-burst splitting (`defaultFrontSplitFrames = 30`) excludes interactive stream openings (`cmdSYN`/`cmdSYNData`), gates strictly on homogeneous carrier classes, and caps secondary leg RTT at `max(2.5*minRTT, minRTT+50ms)`.
  - Phase-aware `B2` ACK cadence (`quic-go@374c9b8` pattern): emits standalone ACKs every `64 KiB` / `30 ms` while any healthy leg is in `BBRStartup` and session RX `< 2 MiB`, then transitions to `clamp(minCwnd/16, 64 KiB, 256 KiB)` / `90 ms` in steady state (preserving `0` idle wakeups / `DPI-P0-1`).
  - Buffered unsent `cmdDATA` frames for the same stream in `pendingOut` coalesce up to `maxMuxPayload = 15,750 B` without `streamSeq` gaps when not yet dispatched (`legID == 0 && !requeued`).
- **Secondary-Leg Attach (`opAttachV2`):** Folded into `HLX9`/`HLC9` `HandshakePayload`. Authenticates attachment to an existing session via:
  ```text
  attachTag = BLAKE3-LP(sessionMaster, "helix-conflux-attach-v75", sessionID, attachNonce, cb)
  ```
- **Session Expiry Signal (`opAttachExpired = 0xA5`):** Returned by server when a client attempts to re-attach to an evicted session ID, forcing an immediate clean client session reset.
- **Signed Server Statement (`CmdManifest = 0x0E`, R5 Hash-Chain + Witness Transparency):**
  - Ed25519-signed JSON manifest (`Epoch` monotonic anti-rollback, mandatory `IssuedAt > 0`, `ExpiresAt > IssuedAt`, bounded TTL `<= 30d`, `IssuedAt <= now + 300s`, fail-closed pinning key length checks, alternate SNI pool, fallback endpoints, optional R4 `(anon_pq_epoch, anon_pq_ek)` epoch-rotated ML-KEM-768 anonymity key, R5 `prev_hash` 32B BLAKE3 commitment to Epoch `N-1`'s canonical payload, and backward-compatible v8.3.0 `omitempty` fields `next_spub` / `next_key_grace` for zero-downtime server static key rotation plus notice-only `latest_version` / `release_url` strictly enforcing `https://`).
  - Payload hash: `ManifestPayloadHash(pay) = BLAKE3_256("helix-manifest-chain-v82:" || pay)`.
  - Offline-safe multi-epoch jumps (`Epoch > LastEpoch + 1`, CR-05): Under strict `RequireHashChain`, arbitrary unlinked 32B `prev_hash` values are rejected (`ErrManifestChainBroken`) unless bridged by contiguous signed intermediate `chain_links` (`ManifestChainLink{epoch, prev_hash, pay_hash, sig}`, capped at `<= 64`) linking `LastPayloadHash -> prev_hash`, OR verified by a configured trusted witness quorum (`MinWitnessQuorum >= 1`).
  - Optional independent witness co-signatures (`witnesses`, capped at `<= 16`, deduplicated by 32B `WitnessPub`): `CoSignManifestWitness` / `CoSignManifestWitnessV2` verify the statement's primary Ed25519 signature BEFORE co-signing; v1 signs `"helix-manifest-witness-v82:" || SignerPub(32B) || Payload`, v2 signs length-prefixed `"helix-manifest-witness-v83:" || u32be(32) || SignerPub || u32be(32) || PayloadHash || u32be(|Payload|) || Payload`.
  - Same-epoch conflicting payload triggers `ErrManifestEquivocation`; broken `prev_hash` triggers `ErrManifestChainBroken`; golden vector: `signed_manifest_chain` in `docs/spec/test_vectors.json`; fuzzed by `FuzzUnmarshalSignedStatement`.
  - **v9.0 Composite `Ed25519 + ML-DSA` Manifest Migration (Pulled Forward to 2027 Q1–Q2):**
    - On `2026-12-30`, NIST/ODNI/ONCD/NSA/CISA deprecated all `<384`-bit elliptic curves (explicitly including `Ed25519`) and scheduled them **disallowed after `2027-12-31`** (calibrated by `arXiv:2612.44965`). Ed25519 remains the v8.x signature algorithm until an audited Go stdlib / `x/crypto` FIPS 204 `ML-DSA` implementation ships, with composite `Ed25519 + ML-DSA` manifest migration pulled forward to **2027 Q1–Q2** (using `draft-ietf-tls-composite-mldsa-01` and `draft-ietf-sshm-composite-sigs-04` as wire/domain-separation templates).
    - **Why SNARK Witness Aggregation (`Dovetail`, `ePrint 2026/3543`) Is Rejected for Helix:** `Dovetail` targets massive committees (32,768 signatures -> `~114 KB` proof; `~103 KB` even for 16 signers), exceeding both `maxSignedStatementWire = 20 KiB` (`5.7×`) and Conflux's hard single-cell `maxCtrlExtManifestPayload = 12 KiB` (`conflux.go:57`, `maxMuxPayload = 15,750 B`; payloads `> 12 KiB` are silently dropped at `session_io.go:1644-1651`) while being `3×–11×` *larger* than `3–16` raw `ML-DSA-44/65` co-signatures. Falcon/FN-DSA is likewise rejected (`ePrint 2026/3703` 100% single-trace fixed-point FFT recovery).
    - **Reconciled v9.0 Wire Architecture (Two Valid Paths Under Conflux's `12 KiB` Cell Limit):**
      1. *Path A — Non-Interactive Composite Co-Signers (`3–5` of `<= 16` witnesses):* Add chunked `CmdManifestChunk` reassembly (`<= 64 KiB` reassembled statement cap, never exceeding `maxMuxPayload = 15,750 B` per cell) carrying plain composite `Ed25519 + ML-DSA-44/65` co-signatures (`~10–17 KiB`).
      2. *Path B — Single-Signature Constant Wire Budget (`<= 12 KiB`, zero chunking required):* Unmodified FIPS 204 threshold `ML-DSA` (`Sieve`, `ePrint 2026/3562`, `2.4–3.3 KB` standard FIPS 204 signature verified by an unmodified verifier) or 2-party operator+VPS signing (`Waltz`, `ePrint 2026/3576`), fitting directly inside the existing `12 KiB` `CmdManifest` frame.
    - **Mandatory v9.0 Invariants:** (i) keep intermediate `ChainLinks` (`<= 64`) as unsigned BLAKE3 hash commitments anchored under a single signed head (`arXiv:2612.48789`, avoiding `64 × 3.3 KB = 211 KB` link bloat); (ii) mandate constant-time **hedged randomized** FIPS 204 `ML-DSA` signing (`ePrint 2026/3504`); (iii) retire legacy non-length-prefixed `manifestWitnessMessage` v1 in favor of `v2` (`ePrint 2026/3488`); (iv) keep `Helix-XHTTP` `Authorization: Bearer r4.<b64>` strictly KEM-based (`1,546 B <= 4,096 B` WAF/cookie ceiling per `arXiv:2612.40065`); and (v) optionally evaluate $\mathsf{SPCA}^+$ (`ePrint 2026/3686`, `+32–64 B` key-committing AEAD) for post-seizure VPS accountability.
- **Per-User / Per-Epoch k-Anonymous SNI Subsets (`R7 Block-A-Mole`, `arXiv:2606.08886`, v8.2.6):**
  - In multi-user mode (`ShortID != 0`), `reality.DeriveUserSNISubset(pool, userID, manifestEpoch, k=8)` and `reality.OrderUserSNIsWithFallback` compute a deterministic keyed Fisher-Yates permutation over the deduplicated donor SNI pool using `permKey = BLAKE3_256("helix-r7-sni-subset-v826" || userID[8] || u64be(epoch))` and per-step `BLAKE3_keyed_256(permKey, u32be(i))`.
  - Enforces a strict `k >= 8` (`MinUserSNISubsetSize = 8`) anonymity floor so every SNI is shared by a broad user anonymity set while limiting single-user enumeration exposure to `8/28` (`28.6%`) per epoch, with smooth fallback across the remaining pool and automatic rotation whenever `SignedServerStatement.Epoch` advances.
- **Stork Direct-UDP Migration (`CmdUDPMigrate = 0x0F`):** Delivers encrypted one-time migration nonce bound to `sessionMaster` for 1-RTT direct UDP path promotion.
- **Stateless Packet AEAD (`SealStatelessPacket` / `OpenStatelessPacket`):**
  ```text
  [24B CSPRNG nonce][32B CMT-4][ciphertext || 16B Poly1305 tag]
  CMT-4 = BLAKE3_keyed_256(key, "helix-cmt4-stateless-v81" || nonce || aad || poly1305Tag)
  ```
