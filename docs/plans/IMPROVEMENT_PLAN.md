# Aether-Helix Improvement Plan (review of v8.2.7, commit `9ca61ec`)

This plan complements `ROADMAP_NEXT.md`. The roadmap covers research stages; this file covers what has to be fixed or built so that the product is more reliable, safer and easier to ship.

**Main conclusion:** the protocol core is ahead of the product around it. The next gains come from a green CI, a correct dial state machine and a repeatable release process, not from another shaping or crypto module.

How each finding was checked:

- **[run]** reproduced by running code, or read from a CI log.
- **[read]** found by reading the code, not executed.
- **[proposal]** a recommendation, not a defect.

---

## 1. Current state

| Area | State |
| :--- | :--- |
| `go vet`, `go test ./pkg/... ./cmd/...` on Windows, without `-race` | Pass [run] |
| `Go CI` workflow | **0 successful push runs out of 12** [run] |
| `Formal Verification` workflow | **0 successful push runs out of 13** [run] |
| Nightly TLSident workflow | Recent runs pass [run] |
| Known vulnerabilities (`govulncheck`, latest CI run) | **34 affecting the code** [run] |
| Test coverage | `helix_crypto` 80.6%, `reality` 75.8%, `core` 69.5%, `aether-pc` 51.4%, `diag` 44.7%, `aether-server` 12.5% [run] |
| Post-handshake ML indistinguishability | Not achieved, and documented honestly in `THREAT_MODEL.md` |

### What the last commit did well

- It identified a real failure loop: timeout, then fragmentation, then more timeouts.
- It turned telemetry and disk diagnostics off by default.
- It moved the duplicated timeout handling into one function, `onRealityDialTimeout`, and added a regression test.

### What the last commit left open

- The new suppression branch bypasses the existing SNI-burn guards (step 2.1).
- The `OuterPQ` default changed to `true` in v8.2.6 and back to `false` in v8.2.7. The documentation still describes both states (step 4.2).

---

## 2. Step 1: fix the dial state machine

These defects affect whether users can connect. All are in `pkg/aether/core`.

### 2.1 Fragmentation suppression burns the SNI pool [run]

`handleStallEscalation` limits SNI rotation only when `prev >= 3` (`engine.go:799` and `engine.go:814`). The v8.2.7 suppression branch (`engine.go:846`) stores `desyncLevel = 0`, so neither guard can fire while suppression is active.

Measured with 6 rapid curtain events and a pool of 8 SNIs:

| State | SNIs put into cooldown |
| :--- | :---: |
| Normal, level 3 | 1 |
| Fragmentation suppressed | **6** |

**Fix:** base the 3-second debounce and the 30-second IP-curtain throttle on "this event would rotate the SNI", not on the desync level.

**Done when:** a test sends 6 rapid curtains during suppression and at most 1 SNI is cooled.

### 2.2 An unreachable server is treated as an SNI block [run]

`dialRealitySpec` (`reality/dialer.go:74`) returns a TCP connect timeout in the same form as a TLS handshake timeout. The engine then blames the SNI even though no ClientHello was sent. Two TCP connect timeouts rotated the SNI twice and disabled `OuterPQ`.

**Fix:** return a typed error that states the phase: `tcp_connect`, `client_hello_sent` or `server_hello_received`. Only a timeout after the ClientHello was sent may change SNI, desync or PQ state. A `tcp_connect` timeout should go to `FailoverManager` as an endpoint failure.

**Done when:** a TCP connect timeout changes no SNI, desync or PQ state.

### 2.3 Two parallel legs count as two consecutive failures [run]

`dialHelixLeg` races `direct` and `h2connect` on the same SNI. Both legs increment the same counters, so one failed connection attempt can reach the "2 strikes" limit. Two timeouts on one SNI set `forceClassicOuterPQ = true`. `desyncTimeoutStreak` uses the same pattern [read].

**Fix:** give each `dialHelixLeg` call an attempt ID and count at most one strike per attempt.

### 2.4 Windows never resets the learned network state [read]

`NotifyNetworkChange()` clears suppression, SNI cooldowns and the PQ fallback. Only Android calls it (`cmd/aether-android-core/control_api.go:252`). Windows calls only `TriggerNetworkHandover()` (`cmd/aether-pc/tun_windows.go:428`), which resets the curtain counters. After a Windows user changes network, `forceClassicOuterPQ` stays set until the engine is replaced.

**Fix:** do not simply add the call on Windows, because route flaps on the same network would erase useful state. Implement step 2.5 instead.

### 2.5 Remember what works on each network [proposal]

Store a small record per network: working SNI, desync mode, PQ on or off, carrier, and expiry. Key it by a salted hash of the network identity, keep it local, and never include it in exports. On a known network, start from the last working combination.

This replaces the global "suppress for 10 minutes" timer. That timer currently expires and lets the client enter the same loop again on the same network.

### 2.6 Extract the policy from `engine.go` [proposal]

`engine.go` has 3,011 lines, and the dial state is spread over about ten atomics and mutex-protected fields. Move it to `dial_policy.go` as one structure with one mutex and one entry point:

```go
func (p *DialPolicy) Observe(ev DialEvent) Decision
```

Pass the clock in as a parameter so that tests can run without sleeping. Do this after 2.1 to 2.3 have regression tests.

---

## 3. Step 2: make CI green and keep it green

The README describes these workflows as if they verify the project. On push they never have.

### 3.1 Data race in a test [run]

`TestV811BindSessionPreservesLiveUDPOnMasterRotation` writes `boundSrvSess` in a hook goroutine (`udpsidecar/v811_rotation_test.go:40`) and reads it in the test goroutine (`:77`) without synchronization. The race is in the test. The CI log shows no race in production code.

**Fix:** pass the session through a buffered channel or protect it with a mutex.

**Side effect of this failure:** the fuzz smoke tests and the R8 parity gate come after this step in the same job, so they were skipped on all 12 push runs.

### 3.2 Vulnerable toolchain and dependencies [run]

`go.mod` pins `go 1.26.1`, and CI takes its toolchain from that file. The highest fixed versions named in the log are:

- Go `1.26.12`
- `github.com/andybalholm/brotli` `v1.2.7`
- `github.com/klauspost/compress` `v1.20.2`

The affected standard library packages include `crypto/tls`, `crypto/x509` and `net/http`, which this project uses on its network paths. Update all three, run `govulncheck` again, then rebuild and redeploy the binaries.

After the update, re-check the `utls` fingerprint and the TLSident matrix, because TLS behavior may change.

### 3.3 Formal verification never reaches the proofs [run]

Both jobs fail during installation:

- **Verifpal:** the `grep` on `checksums.txt` also matches the `.zip.sbom.json` line, so `sha256sum` looks for a file that was never downloaded. Anchor the pattern:

  ```bash
  grep -E ' \*?verifpal_1\.6\.9_linux_amd64\.zip$' checksums.txt
  ```

- **ProVerif:** `apt` reports `Unable to locate package proverif`. Install a pinned version through `opam`, or use a pinned container image.

Until one run passes, change the README to say that the proofs are run locally.

### 3.4 Keep it green [proposal]

1. Split fuzzing and the R8 gate into separate jobs, so one failure cannot hide the others.
2. Protect `main`: require passing checks before merge.
3. Build the full APK and the `armeabi-v7a` core in CI. CI currently builds only the `arm64` core.
4. Run `govulncheck` on a schedule as well, because new advisories appear without a commit.

---

## 4. Step 3: close security and privacy gaps

### 4.1 The documented user command defeats R7 [run]

R7 (Block-A-Mole) should give each user a subset of 8 SNIs. The documented command `aether-server user add` puts **all 28** into every URI: 1 primary and 27 alternates (`cmd/aether-server/main.go:127`). One leaked URI exposes the whole pool. `Server.BuildUserURI` does apply the subset, but no production code calls it.

The client also appends the rest of the pool as a fallback (`OrderUserSNIsWithFallback`), so the 100% survival result from the simulation does not describe the deployed system.

**Fix:**

1. Use one shared function to build URIs in both the CLI and the server.
2. Put only the user's subset in the URI, and deliver new subsets through the signed manifest.
3. Repeat the simulation with the real URI output and the real client fallback order.
4. The 28 default donors are compiled into the source. Let operators supply a private pool, and state in `THREAT_MODEL.md` that the default pool is public.

### 4.2 The default ClientHello no longer matches the documented evidence [read]

With `OuterPQ = false`, the client removes `X25519MLKEM768` from the Chrome 133 fingerprint (`reality/clienthello.go:471`). The README Tier 1 result lists `X25519MLKEM768` as PASS, so it describes a configuration that is no longer the default. A Chrome 133 fingerprint without that key share may itself be a distinguishing feature.

**Do:**

1. Run the Tier 1 parity capture again with the current default and publish both results.
2. Measure connection success for PQ and classical ClientHello on each network, over several days. Choose the default from that data.
3. Prefer the per-network choice from step 2.5 over one global default.
4. Correct the stale text: `ROADMAP_NEXT.md:52` (says `OuterPQ: true` is the default) and `WIRE_FORMAT.md:67` (says the ClientHello always carries `X25519MLKEM768`).

### 4.3 Shared URIs carry secrets and test-only switches [run]

`ToURI` serializes the whole `Config`. A round trip through `ParseURI` preserves:

- `mail_pass`, the mailbox app password;
- `xhttp_insecure_test`, which disables CDN certificate verification;
- `mail_plain_test`, which disables TLS for IMAP.

An imported link can therefore weaken transport security without telling the user. The inner Helix encryption still protects tunnel content, but the CDN request headers or the mailbox credentials could be exposed.

**Fix:** serialize a separate `ShareableConfig` with an explicit list of allowed fields. Reject the two test switches in `ParseURI`; tests can set them directly on the structure. Include the mailbox password only after explicit confirmation.

### 4.4 The server writes credentials to its log [read]

At every start the server prints a full client URI, including the PSK, to standard output (`cmd/aether-server/main.go:530`). Under `systemd` this goes to the journal. An auto-generated PSK is logged as well. With `-disable-legacy-psk` and existing users, the printed URI does not work, because the legacy PSK is rejected.

**Fix:** print the URI only with an explicit `-print-uri` flag, and never when the legacy PSK is disabled.

### 4.5 Android signing [read]

`android/build_apk.ps1` contains the keystore password in plain text and creates a new keystore when none exists. The keystore itself is ignored by git and does not appear in history. Two consequences remain: anyone who obtains the file already has the password, and an APK built on another machine cannot update an existing installation.

**Fix:** read the password from the environment, stop the release build if the keystore is missing, and keep an encrypted offline backup. Rotate the key with APK Signature Scheme v3 if the file was ever shared.

### 4.6 Harden the service [proposal]

The `systemd` example in `OPERATIONS.md` runs as root with no sandboxing. Add a dedicated user, `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes` and explicit `ReadWritePaths`. Test it on a staging host first, because `users.json` and the identity key must stay writable where needed.

### 4.7 Test secret redaction [proposal]

`pkg/aether/diag` decides which secrets are removed from diagnostic bundles, and it has only 41 lines of tests. Add table tests and a fuzz test for every secret type: PSK, `aether://` URI, mailbox password, bearer token and identity seed.

---

## 5. Step 4: build a censor emulator for regression tests

Versions 8.2.4 to 8.2.7 each fixed connection behavior after a field failure. An emulator would find these problems before release. This is a narrower and more useful first version of roadmap Stage 7 (R9).

Write a local TCP proxy in Go that applies one rule at a time:

| Rule | Expected client behavior |
| :--- | :--- |
| Drop the trailing segments of a multi-segment ClientHello | Returns to one segment without exhausting the SNI pool |
| Ignore one SNI silently | Rotates to another SNI once |
| Send RST after the ClientHello | Changes strategy, with no loop |
| Accept no TCP connection to the server IP | Moves to the next endpoint; SNI state is unchanged |
| Freeze the connection after about 16 KB | Replaces the leg |
| Apply several rules, then remove them | Recovers without a restart |

For each scenario, record the time to first byte, the number of dials and the number of cooled SNIs. Set limits and run the scenarios in CI.

**Done when:** the emulator reproduces the v8.2.6 fragmentation loop and the defects in 2.1 to 2.3, and the fixed code passes.

---

## 6. Step 5: make releases repeatable

The repository has no tags, and the version is written by hand in Go, Java, XML, JSON and Markdown files.

1. Keep the version in one place. Inject it with `-ldflags -X` in Go and generate the Android value during the build.
2. Tag every release and keep a `CHANGELOG.md`.
3. Build releases in CI from the tag, and publish SHA-256 checksums and a signature.
4. Add a signed update notice to the clients. Show the notice only; do not install updates automatically at first.
5. Publish a compatibility table: which client versions work with which server versions.
6. Write a rollback procedure for the server and test it once.

---

## 7. Step 6: improve the user experience

All items in this section are proposals.

1. **Explain failures in plain language.** Use the error phases from step 2.2 to show "server unreachable", "this network blocks the site name", "device clock is wrong" or "access revoked".
2. **Show when protection is reduced.** If Windows falls back to non-strict routing, DNS may leak. Offer a strict mode that refuses to connect in that case.
3. **Add a kill switch on Windows, and guide Android users to the system "Always-on VPN" and "Block connections without VPN" settings.**
4. **Add a one-command server installer** that creates the service user, keys, first account and hardened unit.
5. **Add QR code import** for `aether://` links on Android.
6. **Allow server key rotation without reissuing every URI.** Publish the next key in the signed manifest and accept both keys during a transition period.

---

## 8. Step 7: reduce the maintenance load

1. Split `StartServer` (817 lines) into configuration, listeners and lifecycle.
2. Count which carriers win in real use. The default order is `direct`, `h2connect`, `anytls`, `huma`. If the last two never win, move them behind a build tag, as already done for the `full_carriers` group.
3. Mark `daita-max` as experimental or remove it. It costs +188.6% bandwidth and does not reduce ML detection.
4. Raise coverage where failures are expensive: `cmd/aether-server` (12.5%), `diag` (44.7%) and the Java service, which has no tests in the repository.

---

## 9. Changes to the research roadmap

| Roadmap stage | Recommendation | Reason |
| :--- | :--- | :--- |
| Stage 5 (R7) | **Reopen** | The deployed CLI does not apply the subset (step 4.1) |
| Stage 6 (R3, HTTP/2 shaping) | **Defer** | Stage 4 showed that low-overhead shaping did not lower ML AUC. First test real CDN compatibility, which has direct user value |
| Stage 7 (R9, DPI oracle) | **Move forward, smaller scope** | Start with the rule-based emulator from section 5; add ML models later |
| Stage 8 (external audit) | **Keep, with new entry conditions** | Require sections 2 to 4 to be complete, a passing formal CI run and a frozen wire format |

---

## 10. Order of work

| Order | Work | Exit condition |
| :---: | :--- | :--- |
| 1 | 3.1 race, 3.2 toolchain, 3.3 formal CI | All workflows pass on `main` |
| 2 | 2.1, 2.2, 2.3 with regression tests | New tests fail on `9ca61ec` and pass after the fix |
| 3 | 4.1 SNI subset, 4.3 URI fields, 4.4 server log | A user URI holds only that user's subset and no test switches |
| 4 | 4.2 documentation and parity capture | Documents match the shipped default |
| 5 | Release **v8.2.8** with a tag and checksums | Built by CI from the tag |
| 6 | Section 5 emulator, then 2.4, 2.5 and 2.6 | All emulator scenarios run in CI |
| 7 | Sections 6 and 7, then 4.5 to 4.7 | Release **v8.3.0** |
| 8 | Section 8, then the external audit | Release **v9.0** freeze |

CI comes first because the later fixes need it as proof. Do not add protocol features before row 5 is complete.

## 11. Metrics to track

Collect these locally or on test devices. Keep field telemetry opt-in.

- Connection success rate per network type.
- Median and 95th percentile time from "connect" to the first byte.
- Dials and cooled SNIs per successful connection.
- Unplanned disconnects per hour.
- Battery use per hour on Android while idle and under load.
- Share of `main` commits with all checks passing.

## 12. Limits of this review

- The race detector was not run locally; the race result comes from the CI log.
- The Verifpal and ProVerif models were not executed.
- The APK was not built, and no real device, server or censored network was tested.
- The cryptographic design was not audited. The review focused on the last commit, the dial logic, configuration, CI and release process.
- The Tier 2 ML results are quoted from project documents and were not reproduced.
