package waterv2

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func loadTestModule(t *testing.T, name string) []byte {
	t.Helper()
	p := filepath.Join("wasm", name)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	return b
}

// parseTLSRecordStream strictly parses a sequence of RFC 5246/8446 TLS records from wire bytes.
func parseTLSRecordStream(wire []byte) (types []byte, versions [][2]byte, bodies [][]byte, err error) {
	pos := 0
	for pos < len(wire) {
		if pos+5 > len(wire) {
			return nil, nil, nil, fmt.Errorf("truncated TLS record header at %d/%d", pos, len(wire))
		}
		typ := wire[pos]
		ver := [2]byte{wire[pos+1], wire[pos+2]}
		recLen := int(binary.BigEndian.Uint16(wire[pos+3 : pos+5]))
		if pos+5+recLen > len(wire) {
			return nil, nil, nil, fmt.Errorf("TLS record len %d overflows %d at %d", recLen, len(wire), pos)
		}
		types = append(types, typ)
		versions = append(versions, ver)
		bodies = append(bodies, wire[pos+5:pos+5+recLen])
		pos += 5 + recLen
	}
	return types, versions, bodies, nil
}

func TestAllThreeWATMModulesRoundtripAndRFCWireFormat(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tloBytes := loadTestModule(t, "watm_tlo_split_go.wasm")
	quicBytes := loadTestModule(t, "watm_quicstep_go.wasm")
	microBytes := loadTestModule(t, "watm_micro_tlo.wasm")

	// Verify micro-WASM magic & strict < 1 KB requirement!
	if !bytes.HasPrefix(microBytes, []byte{0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00}) {
		t.Fatalf("watm_micro_tlo.wasm missing WebAssembly 1.0 magic/version header")
	}
	if len(microBytes) >= 1024 {
		t.Fatalf("watm_micro_tlo.wasm expected < 1024 bytes, got %d bytes", len(microBytes))
	}
	t.Logf("WASM sizes: tlo_split_go=%d B, quicstep_go=%d B, micro_tlo=%d B (%.1fx smaller!)",
		len(tloBytes), len(quicBytes), len(microBytes), float64(len(tloBytes))/float64(len(microBytes)))

	specs := []struct {
		id    string
		abi   string
		bytes []byte
	}{
		{"watm_tlo_split_go", "wasip1", tloBytes},
		{"watm_quicstep_go", "wasip1", quicBytes},
		{"watm_micro_tlo", "raw_mvp", microBytes},
	}

	lengths := []int{0, 1, 2, 17, 48, 49, 64, 96, 128, 512, 1280, 4096, 16384}
	seqs := []uint32{0, 1, 2, 15, 16, 255, 256, 65535, 65536, 100000}

	for _, mode := range []RuntimeMode{ModeCompiler, ModeInterpreter} {
		t.Run(mode.String(), func(t *testing.T) {
			rt, err := NewRuntimeV2(ctx, pub, mode)
			if err != nil {
				t.Fatalf("NewRuntimeV2: %v", err)
			}
			defer rt.Close(ctx)

			for _, sp := range specs {
				t.Run(sp.id, func(t *testing.T) {
					bundle, err := SignModule(priv, sp.id, 1, sp.abi, sp.bytes)
					if err != nil {
						t.Fatal(err)
					}
					cw, err := rt.VerifyAndCompile(ctx, bundle, 1)
					if err != nil {
						t.Fatalf("VerifyAndCompile: %v", err)
					}
					inst, err := rt.Instantiate(ctx, cw)
					if err != nil {
						t.Fatalf("Instantiate: %v", err)
					}
					defer inst.Close(ctx)

					// Test all length & sequence combinations
					for _, seq := range seqs {
						for _, n := range lengths {
							plain := make([]byte, n)
							for i := range plain {
								plain[i] = byte((i*31 + int(seq)*7 + 0xA5) & 0xFF)
							}
							wire, err := inst.Encode(ctx, plain, seq)
							if err != nil {
								t.Fatalf("encode(len=%d, seq=%d): %v", n, seq, err)
							}
							flen, err := inst.FrameLen(ctx, wire[:16])
							if err != nil || int(flen) != len(wire) {
								t.Fatalf("frame_len(len=%d, seq=%d) = %d (err=%v), want %d", n, seq, flen, err, len(wire))
							}
							dec, err := inst.Decode(ctx, wire, seq)
							if err != nil {
								t.Fatalf("decode(len=%d, seq=%d): %v", n, seq, err)
							}
							if !bytes.Equal(dec, plain) {
								t.Fatalf("roundtrip mismatch (len=%d, seq=%d)", n, seq)
							}
							// Wrong sequence must fail cleanly
							if _, err := inst.Decode(ctx, wire, seq+1); err == nil {
								t.Fatalf("expected wrong seq rejection (len=%d, seq=%d)", n, seq)
							}
						}
					}

					// Module-specific RFC wire-format assertions
					sample := make([]byte, 1280)
					for i := range sample {
						sample[i] = byte(i * 13)
					}
					switch sp.id {
					case "watm_tlo_split_go":
						// seq == 0 must split into 3 RFC TLS Handshake records (0x16 0x03 0x01) + RFC 7685 Padding Ext (0x0015)
						w0, err := inst.Encode(ctx, sample, 0)
						if err != nil {
							t.Fatal(err)
						}
						types, vers, bodies, err := parseTLSRecordStream(w0)
						if err != nil {
							t.Fatalf("TLS record stream parse failed: %v", err)
						}
						if len(types) != 3 {
							t.Fatalf("expected 3 split TLS handshake records, got %d", len(types))
						}
						for i := range types {
							if types[i] != 0x16 || vers[i] != [2]byte{0x03, 0x01} {
								t.Fatalf("record %d bad TLS handshake header: %02x %02x %02x", i, types[i], vers[i][0], vers[i][1])
							}
						}
						// Verify RFC 7685 Padding Extension (0x00 0x15) at end of final split record
						lastBody := bodies[len(bodies)-1]
						// Record 0 had 29 payload bytes, Record 1 had 43, Record 2 has 1208 payload + padding TLV
						extOff := 1280 - 29 - 43
						if binary.BigEndian.Uint16(lastBody[extOff:extOff+2]) != 0x0015 {
							t.Fatalf("expected RFC 7685 Padding Extension 0x0015, got 0x%04x",
								binary.BigEndian.Uint16(lastBody[extOff:extOff+2]))
						}
						// seq == 1 must emit TLS 1.3 Application Data (0x17 0x03 0x03)
						w1, err := inst.Encode(ctx, sample, 1)
						if err != nil {
							t.Fatal(err)
						}
						t1, v1, _, err := parseTLSRecordStream(w1)
						if err != nil || len(t1) != 1 || t1[0] != 0x17 || v1[0] != [2]byte{0x03, 0x03} {
							t.Fatalf("seq=1 expected single 0x17 0x03 0x03 TLS 1.3 AppData record, got types=%x vers=%x err=%v", t1, v1, err)
						}

					case "watm_quicstep_go":
						w0, _ := inst.Encode(ctx, sample, 0)
						w1, _ := inst.Encode(ctx, sample, 1)
						w16, _ := inst.Encode(ctx, sample, 16)
						w256, _ := inst.Encode(ctx, sample, 256)
						for name, w := range map[string][]byte{"seq0": w0, "seq1": w1, "seq16": w16, "seq256": w256} {
							if (w[0]&0xC0) != 0x40 || (w[0]&0x18) != 0 {
								t.Fatalf("%s invalid RFC 9000 §17.3 Short Header byte: 0x%02x", name, w[0])
							}
						}
						// Alternating 2B (code 1) and 4B (code 3) PN length
						if (w0[0]&0x03) != 1 || (w1[0]&0x03) != 3 {
							t.Fatalf("expected alternating 2B/4B PN len codes (1/3), got %d/%d", w0[0]&0x03, w1[0]&0x03)
						}
						// Spin bit rotates at seq 16
						if ((w0[0] >> 5) & 1) == ((w16[0] >> 5) & 1) {
							t.Fatalf("expected Spin Bit flip between seq=0 and seq=16")
						}
						// Key Phase rotates at seq 256
						if ((w0[0] >> 2) & 1) == ((w256[0] >> 2) & 1) {
							t.Fatalf("expected Key Phase flip between seq=0 and seq=256")
						}
						// 8-byte DCID prefix rotates at seq 16
						if bytes.Equal(w0[1:6], w16[1:6]) {
							t.Fatalf("expected rotating 8B DCID prefix to change at seq=16")
						}
						// 16-byte MAC rejects single-bit payload tamper
						tampered := append([]byte(nil), w1...)
						tampered[40] ^= 0x01
						if _, err := inst.Decode(ctx, tampered, 1); err == nil {
							t.Fatalf("quicstep_go failed to reject 1-bit tampered payload")
						}

					case "watm_micro_tlo":
						w0, err := inst.Encode(ctx, sample, 0)
						if err != nil {
							t.Fatal(err)
						}
						types, vers, bodies, err := parseTLSRecordStream(w0)
						if err != nil {
							t.Fatalf("micro_tlo TLS record stream parse failed: %v", err)
						}
						if len(types) != 2 {
							t.Fatalf("micro_tlo seq=0 expected 2 split TLS handshake records, got %d", len(types))
						}
						if types[0] != 0x16 || vers[0] != [2]byte{0x03, 0x01} || types[1] != 0x16 || vers[1] != [2]byte{0x03, 0x01} {
							t.Fatalf("micro_tlo seq=0 bad TLS handshake headers: %x %x", types, vers)
						}
						if len(bodies[0]) != 11+48 || len(bodies[1]) != 1280-48 {
							t.Fatalf("micro_tlo seq=0 unexpected split sizes: %d, %d", len(bodies[0]), len(bodies[1]))
						}
						w1, err := inst.Encode(ctx, sample, 1)
						if err != nil {
							t.Fatal(err)
						}
						t1, v1, _, err := parseTLSRecordStream(w1)
						if err != nil || len(t1) != 1 || t1[0] != 0x17 || v1[0] != [2]byte{0x03, 0x03} {
							t.Fatalf("micro_tlo seq=1 expected single 0x17 0x03 0x03 TLS 1.3 AppData record")
						}
					}
				})
			}
		})
	}
}

func TestEd25519TamperRejection100Percent(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	modules := []struct {
		id, abi, file string
	}{
		{"watm_tlo_split_go", "wasip1", "watm_tlo_split_go.wasm"},
		{"watm_quicstep_go", "wasip1", "watm_quicstep_go.wasm"},
		{"watm_micro_tlo", "raw_mvp", "watm_micro_tlo.wasm"},
	}

	rng := mrand.New(mrand.NewPCG(42, 99))
	totalCases := 0
	rejected := 0

	for _, m := range modules {
		raw := loadTestModule(t, m.file)
		valid, err := SignModule(priv, m.id, 5, m.abi, raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyBundle(pub, valid, 5); err != nil {
			t.Fatalf("valid bundle %s unexpectedly rejected: %v", m.id, err)
		}

		// 1. 30 random single-bit flips in .wasm bytecode
		for i := 0; i < 30; i++ {
			totalCases++
			tampered := &SignedBundle{
				ManifestJSON: append([]byte(nil), valid.ManifestJSON...),
				Signature:    append([]byte(nil), valid.Signature...),
				WasmBytes:    append([]byte(nil), valid.WasmBytes...),
			}
			pos := rng.IntN(len(tampered.WasmBytes))
			tampered.WasmBytes[pos] ^= byte(1 << uint(rng.IntN(8)))
			if _, err := VerifyBundle(pub, tampered, 5); err != nil {
				rejected++
			}
		}

		// 2. Append 1 byte to .wasm
		totalCases++
		appended := &SignedBundle{
			ManifestJSON: append([]byte(nil), valid.ManifestJSON...),
			Signature:    append([]byte(nil), valid.Signature...),
			WasmBytes:    append(append([]byte(nil), valid.WasmBytes...), 0x00),
		}
		if _, err := VerifyBundle(pub, appended, 5); err != nil {
			rejected++
		}

		// 3. Truncate 1 byte from .wasm
		totalCases++
		truncated := &SignedBundle{
			ManifestJSON: append([]byte(nil), valid.ManifestJSON...),
			Signature:    append([]byte(nil), valid.Signature...),
			WasmBytes:    append([]byte(nil), valid.WasmBytes[:len(valid.WasmBytes)-1]...),
		}
		if _, err := VerifyBundle(pub, truncated, 5); err != nil {
			rejected++
		}

		// 4. 10 single-bit flips in ManifestJSON
		for i := 0; i < 10; i++ {
			totalCases++
			tampered := &SignedBundle{
				ManifestJSON: append([]byte(nil), valid.ManifestJSON...),
				Signature:    append([]byte(nil), valid.Signature...),
				WasmBytes:    append([]byte(nil), valid.WasmBytes...),
			}
			pos := rng.IntN(len(tampered.ManifestJSON))
			tampered.ManifestJSON[pos] ^= 0x01
			if _, err := VerifyBundle(pub, tampered, 5); err != nil {
				rejected++
			}
		}

		// 5. 10 single-bit flips in Signature
		for i := 0; i < 10; i++ {
			totalCases++
			tampered := &SignedBundle{
				ManifestJSON: append([]byte(nil), valid.ManifestJSON...),
				Signature:    append([]byte(nil), valid.Signature...),
				WasmBytes:    append([]byte(nil), valid.WasmBytes...),
			}
			pos := rng.IntN(len(tampered.Signature))
			tampered.Signature[pos] ^= 0x01
			if _, err := VerifyBundle(pub, tampered, 5); err != nil {
				rejected++
			}
		}

		// 6. Wrong Ed25519 signing key
		totalCases++
		forged, _ := SignModule(wrongPriv, m.id, 5, m.abi, raw)
		if _, err := VerifyBundle(pub, forged, 5); err != nil {
			rejected++
		}

		// 7. Epoch rollback (epoch=4 when minEpoch=5)
		totalCases++
		oldBundle, _ := SignModule(priv, m.id, 4, m.abi, raw)
		if _, err := VerifyBundle(pub, oldBundle, 5); err != nil {
			rejected++
		}
	}

	if rejected != totalCases {
		t.Fatalf("tamper rejection accuracy < 100%%: rejected %d / %d", rejected, totalCases)
	}
	t.Logf("Ed25519 + SHA-256 tamper rejection: %d / %d (100.0%%)", rejected, totalCases)
}

func TestLiveMidConnectionZeroDowntimeHotSwap(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tloBytes := loadTestModule(t, "watm_tlo_split_go.wasm")
	quicBytes := loadTestModule(t, "watm_quicstep_go.wasm")
	microBytes := loadTestModule(t, "watm_micro_tlo.wasm")

	b0, _ := SignModule(priv, "watm_tlo_split_go", 0, "wasip1", tloBytes)
	b1, _ := SignModule(priv, "watm_quicstep_go", 1, "wasip1", quicBytes)
	b2, _ := SignModule(priv, "watm_micro_tlo", 2, "raw_mvp", microBytes)

	servRT, err := NewRuntimeV2(ctx, pub, ModeCompiler)
	if err != nil {
		t.Fatal(err)
	}
	defer servRT.Close(ctx)
	cliRT, err := NewRuntimeV2(ctx, pub, ModeCompiler)
	if err != nil {
		t.Fatal(err)
	}
	defer cliRT.Close(ctx)

	cwServ0, err := servRT.VerifyAndCompile(ctx, b0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cwServ1, err := servRT.VerifyAndCompile(ctx, b1, 1)
	if err != nil {
		t.Fatal(err)
	}
	cwServ2, err := servRT.VerifyAndCompile(ctx, b2, 2)
	if err != nil {
		t.Fatal(err)
	}
	cwCli0, err := cliRT.VerifyAndCompile(ctx, b0, 0)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	servRawCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			servRawCh <- c
		}
	}()

	cliRaw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	servRaw := <-servRawCh

	servConn, err := NewHotSwapConn(ctx, servRaw, servRT, cwServ0, true)
	if err != nil {
		t.Fatal(err)
	}
	defer servConn.Close()

	cliConn, err := NewHotSwapConn(ctx, cliRaw, cliRT, cwCli0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()

	const totalFrames = 1500
	const cellSize = 1280

	// Client receiver goroutine verifying EVERY single numbered frame + wire format per epoch!
	type rxReport struct {
		received    int
		corrupted   int
		epochCounts map[uint32]int
		wireOK      map[uint32]bool
		err         error
	}
	repCh := make(chan rxReport, 1)
	go func() {
		rep := rxReport{
			epochCounts: make(map[uint32]int),
			wireOK:      make(map[uint32]bool),
		}
		for i := 0; i < totalFrames; i++ {
			select {
			case df, ok := <-cliConn.RecvChan():
				if !ok {
					rep.err = fmt.Errorf("rx channel closed early at frame %d", i)
					repCh <- rep
					return
				}
				rep.received++
				rep.epochCounts[df.Epoch]++

				// Check actual wire header matches epoch's WATM protocol
				switch df.Epoch {
				case 0:
					if df.WireHdr[0] == 0x16 || df.WireHdr[0] == 0x17 {
						rep.wireOK[0] = true
					}
				case 1:
					if (df.WireHdr[0] & 0xC0) == 0x40 {
						rep.wireOK[1] = true
					}
				case 2:
					if df.WireHdr[0] == 0x16 || df.WireHdr[0] == 0x17 {
						rep.wireOK[2] = true
					}
				}

				if len(df.Payload) != cellSize {
					rep.corrupted++
					continue
				}
				gotSeq := binary.BigEndian.Uint32(df.Payload[0:4])
				if int(gotSeq) != i {
					rep.corrupted++
					continue
				}
				// Verify deterministic payload bytes
				bad := false
				for j := 4; j < cellSize; j++ {
					if df.Payload[j] != byte((i*37+j*13)&0xFF) {
						bad = true
						break
					}
				}
				if bad {
					rep.corrupted++
				}
			case err := <-cliConn.ErrChan():
				rep.err = err
				repCh <- rep
				return
			case <-time.After(15 * time.Second):
				rep.err = fmt.Errorf("timeout waiting for frame %d", i)
				repCh <- rep
				return
			}
		}
		repCh <- rep
	}()

	// Server pumps 1500 continuous numbered frames at ~2ms pacing (~5.1 Mbps live stream),
	// initiating hot-swaps mid-flight at frame #500 (tlo_split_go -> quicstep_go) and #1000 (quicstep_go -> micro_tlo)!
	var swap1Done, swap2Done <-chan error
	frame := make([]byte, cellSize)

	for i := 0; i < totalFrames; i++ {
		if i == 500 {
			ch, err := servConn.InitiateHotSwapWithCompiled(b1, cwServ1)
			if err != nil {
				t.Fatalf("InitiateHotSwap(epoch 1): %v", err)
			}
			swap1Done = ch
		}
		if i == 1000 {
			// Ensure epoch 1 completed before staging epoch 2
			if swap1Done != nil {
				if err := <-swap1Done; err != nil {
					t.Fatalf("swap 1 failed: %v", err)
				}
				swap1Done = nil
			}
			ch, err := servConn.InitiateHotSwapWithCompiled(b2, cwServ2)
			if err != nil {
				t.Fatalf("InitiateHotSwap(epoch 2): %v", err)
			}
			swap2Done = ch
		}

		binary.BigEndian.PutUint32(frame[0:4], uint32(i))
		for j := 4; j < cellSize; j++ {
			frame[j] = byte((i*37 + j*13) & 0xFF)
		}
		if _, _, err := servConn.SendData(frame); err != nil {
			t.Fatalf("SendData(%d): %v", i, err)
		}
		time.Sleep(2 * time.Millisecond)
	}

	if swap2Done != nil {
		if err := <-swap2Done; err != nil {
			t.Fatalf("swap 2 failed: %v", err)
		}
	}

	rep := <-repCh
	if rep.err != nil {
		t.Fatalf("client rx error: %v", rep.err)
	}
	if rep.received != totalFrames || rep.corrupted != 0 {
		t.Fatalf("integrity failed: received=%d/%d corrupted=%d", rep.received, totalFrames, rep.corrupted)
	}
	for ep := uint32(0); ep <= 2; ep++ {
		if rep.epochCounts[ep] == 0 {
			t.Fatalf("epoch %d received 0 frames! counts=%v", ep, rep.epochCounts)
		}
		if !rep.wireOK[ep] {
			t.Fatalf("epoch %d wire format not observed!", ep)
		}
	}

	cliEvents := cliConn.SwapEvents()
	servEvents := servConn.SwapEvents()
	t.Logf("Hot-swap complete: %d/%d frames OK, 0 drops, 0 corruptions | epoch frames: ep0=%d ep1=%d ep2=%d",
		rep.received, totalFrames, rep.epochCounts[0], rep.epochCounts[1], rep.epochCounts[2])
	for _, ev := range cliEvents {
		t.Logf("  Client Swap %s(ep%d) -> %s(ep%d): wire=%dB chunks=%d verify=%.1fus bgCompile=%.2fms rxFlip=%.2fus txFlip=%.2fus atFrame=%d",
			ev.FromModule, ev.FromEpoch, ev.ToModule, ev.ToEpoch, ev.WireBundleBytes, ev.Chunks,
			ev.VerifyUs, ev.BgCompileMs, ev.RxFlipLockUs, ev.TxFlipLockUs, ev.FlippedAtRxDataCount)
	}
	for _, ev := range servEvents {
		t.Logf("  Server Swap %s(ep%d) -> %s(ep%d): txFlip=%.2fus atFrame=%d",
			ev.FromModule, ev.FromEpoch, ev.ToModule, ev.ToEpoch, ev.TxFlipLockUs, ev.FlippedAtTxDataCount)
	}
}

func TestLiveInBandTamperedSwapRejectedWithoutDisruption(t *testing.T) {
	ctx := context.Background()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, badPriv, _ := ed25519.GenerateKey(rand.Reader)

	microBytes := loadTestModule(t, "watm_micro_tlo.wasm")
	b0, _ := SignModule(priv, "watm_micro_tlo", 0, "raw_mvp", microBytes)

	// Server uses badPriv's public key ONLY so server-side staging succeeds, while client strictly enforces pub!
	servRT, _ := NewRuntimeV2(ctx, badPriv.Public().(ed25519.PublicKey), ModeCompiler)
	defer servRT.Close(ctx)
	cliRT, _ := NewRuntimeV2(ctx, pub, ModeCompiler)
	defer cliRT.Close(ctx)

	cwServ0, _ := servRT.CompileUnsigned(ctx, "watm_micro_tlo", microBytes)
	cwCli0, _ := cliRT.VerifyAndCompile(ctx, b0, 0)

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	servCh := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); servCh <- c }()
	cliRaw, _ := net.Dial("tcp", ln.Addr().String())
	servRaw := <-servCh

	servConn, _ := NewHotSwapConn(ctx, servRaw, servRT, cwServ0, true)
	defer servConn.Close()
	cliConn, _ := NewHotSwapConn(ctx, cliRaw, cliRT, cwCli0, false)
	defer cliConn.Close()

	// Push an attacker-forged Epoch 1 bundle in-band!
	forged, _ := SignModule(badPriv, "watm_micro_tlo", 1, "raw_mvp", microBytes)
	doneCh, err := servConn.InitiateHotSwap(forged)
	if err != nil {
		t.Fatalf("unexpected server stage err: %v", err)
	}
	// Send live frames concurrently; connection must NOT break!
	for i := 0; i < 20; i++ {
		if _, _, err := servConn.SendData([]byte(fmt.Sprintf("frame-%d", i))); err != nil {
			t.Fatalf("SendData failed during rejected swap: %v", err)
		}
	}
	swapErr := <-doneCh
	if swapErr == nil {
		t.Fatalf("expected client to REJECT forged in-band bundle, but swap succeeded!")
	}
	for i := 0; i < 20; i++ {
		df := <-cliConn.RecvChan()
		if df.Epoch != 0 || string(df.Payload) != fmt.Sprintf("frame-%d", i) {
			t.Fatalf("unexpected frame %d after rejected swap: ep=%d payload=%q", i, df.Epoch, string(df.Payload))
		}
	}
	t.Logf("In-band forged bundle cleanly rejected (%v) with 20/20 live frames unaffected on epoch 0", swapErr)
}
