package helix_crypto

import (
	"bytes"
	"crypto/mlkem"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"proto-lab/pkg/fep"
)

// FuzzHelixFrameDecode fuzzes Helix v7.5 frame decoding, length-unmasking, 256-bit Bellare-Hoang CTX
// verification, AEAD opening, SPQR shard extraction, and flagRatchet parsing.
// Proves 0 panics and sticky rxBroken fail-closed semantics on any malformed/adversarial byte stream.
func FuzzHelixFrameDecode(f *testing.F) {
	var txKey, rxKey, resSec, master [32]byte
	for i := range txKey {
		txKey[i] = byte(i + 1)
		rxKey[i] = byte(i + 1)
		resSec[i] = byte(i + 65)
		master[i] = byte(i + 129)
	}

	// Build valid wire seeds (data frame, cover frame, SPQR-bearing frame, ratchet frame)
	makeValidWire := func(cipherID byte, doRatchet bool) []byte {
		var buf bytes.Buffer
		st, err := newStream(&nopWriteCloser{&buf}, true, cipherID, txKey, rxKey, resSec, Options{
			DisableCellQuantize: true,
		}, HandshakeInfo{})
		if err != nil {
			return nil
		}
		st.setSessionMaster(master)
		st.wMu.Lock()
		_ = st.writeFrameLocked(flagData, []byte("fuzz-seed-payload"), 80)
		_ = st.writeFrameLocked(flagCover, nil, 72)
		if doRatchet {
			st.txEpochBytes = st.opts.RatchetBytes
			_ = st.maybeRatchetLocked()
			_ = st.writeFrameLocked(flagData, []byte("post-ratchet"), 16)
		}
		st.wMu.Unlock()
		return append([]byte(nil), buf.Bytes()...)
	}

	if w := makeValidWire(cipherAES256GCM, false); len(w) > 0 {
		f.Add(w)
		f.Add(w[:len(w)/2])
	}
	if w := makeValidWire(cipherAES256GCM, true); len(w) > 0 {
		f.Add(w)
	}
	if w := makeValidWire(cipherChaCha20Poly1305, false); len(w) > 0 {
		f.Add(w)
	}
	f.Add([]byte{})
	f.Add([]byte{0x00, 0x00})
	f.Add(bytes.Repeat([]byte{0xFF}, 128))

	f.Fuzz(func(t *testing.T, data []byte) {
		for _, cid := range []byte{cipherAES256GCM, cipherChaCha20Poly1305} {
			st, err := newStream(&nopReadCloser{bytes.NewReader(data)}, false, cid, txKey, rxKey, resSec, Options{
				DisableCellQuantize: true,
			}, HandshakeInfo{})
			if err != nil {
				t.Fatalf("newStream: %v", err)
			}
			st.setSessionMaster(master)
			out := make([]byte, 512)
			for i := 0; i < 8; i++ {
				_, rerr := st.Read(out)
				if rerr != nil {
					// If rxBroken latched, subsequent Read MUST also fail closed!
					if st.rxBroken.Load() {
						if _, rerr2 := st.Read(out); rerr2 == nil {
							t.Fatal("sticky rxBroken violated: Read succeeded after auth/framing failure")
						}
					}
					break
				}
			}
			_ = st.Close()
		}
	})
}

type nopReadCloser struct {
	io.Reader
}

func (n *nopReadCloser) Write(p []byte) (int, error) { return len(p), nil }
func (n *nopReadCloser) Close() error                { return nil }

// FuzzSPQRShardDecode fuzzes UnmarshalSPQRShard, SPQRDecoder.Add, and SPQRBraid.OnInboundShardWithMAC
// across arbitrary malformed shard streams, enforcing AUD-12 idx<=127 Cauchy bounds and 0 panics.
func FuzzSPQRShardDecode(f *testing.F) {
	dk, err := mlkem.GenerateKey768()
	if err == nil {
		ek := dk.EncapsulationKey().Bytes()
		sh0 := SPQREncodeShard(1, spqrRoleEK, ek, spqrEKShards, 0).Marshal()
		shP := SPQREncodeShard(1, spqrRoleEK, ek, spqrEKShards, 20).Marshal()
		f.Add(sh0)
		f.Add(shP)
		f.Add(append(append([]byte(nil), sh0...), shP...))
	}
	f.Add([]byte{})
	f.Add(make([]byte, spqrWireSize))
	f.Add(bytes.Repeat([]byte{0xFF}, spqrWireSize*2))

	f.Fuzz(func(t *testing.T, data []byte) {
		if sh, ok := UnmarshalSPQRShard(data); ok {
			if sh.Epoch == 0 || sh.Idx > spqrMaxShardIdx || (sh.Role != spqrRoleEK && sh.Role != spqrRoleCT) {
				t.Fatalf("UnmarshalSPQRShard accepted invalid shard: %+v", sh)
			}
		}

		srvBraid := NewSPQRBraid(false)
		cliBraid := NewSPQRBraid(true)
		var seed [32]byte
		srvBraid.InitEpochChain(seed)
		cliBraid.InitEpochChain(seed)

		decEK := NewSPQRDecoder(1, spqrRoleEK)
		decCT := NewSPQRDecoder(1, spqrRoleCT)

		for off := 0; off+spqrWireSize <= len(data); off += spqrWireSize {
			chunk := data[off : off+spqrWireSize]
			if sh, ok := UnmarshalSPQRShard(chunk); ok {
				_, _ = decEK.Add(sh)
				_, _ = decCT.Add(sh)
			}
			_, _, _, _ = srvBraid.OnInboundShardWithMAC(chunk)
			_, _, _, _ = cliBraid.OnInboundShardWithMAC(chunk)
		}
		srvBraid.Wipe()
		cliBraid.Wipe()
	})
}

// FuzzServerHandshakeMulti exercises ServerHandshakeOrResumeMulti across arbitrary pre-auth
// byte streams targeting HLX9, HLC9, HLXB, HLXA, HLR7, HLR6, and retired legacy paths (CR-16 P0).
func FuzzServerHandshakeMulti(f *testing.F) {
	const psk = "fuzz-helix-server-handshake-multi-psk"
	seed := bytes.Repeat([]byte{0x41}, 32)
	prevSeed := bytes.Repeat([]byte{0x42}, 32)
	spub, _ := DeriveServerStaticPubFromSeed(seed)
	ring, err := NewAnonPQKeyRing(2)
	if err != nil {
		f.Fatalf("NewAnonPQKeyRing: %v", err)
	}
	defer ring.Close()
	ep1, ek1, _ := ring.Active()

	var sid [16]byte
	copy(sid[:], bytes.Repeat([]byte{0x77}, 16))
	var resSec [32]byte
	copy(resSec[:], bytes.Repeat([]byte{0x88}, 32))
	aliceUID := [8]byte{0xA1, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}

	// Seed 1: valid HLR7 wire frame
	{
		var buf bytes.Buffer
		st, cerr := ClientResume0RTT(&nopWriteCloser{&buf}, psk, sid, resSec, Options{
			ServerStaticPub:     spub,
			DisableCellQuantize: true,
			DisableSPQR:         true,
		})
		if cerr == nil {
			_ = st.Close()
			f.Add(append([]byte(nil), buf.Bytes()...))
		}
	}
	// Seed 2: valid HLR6 legacy wire frame
	{
		var buf bytes.Buffer
		st, cerr := ClientResume0RTT(&nopWriteCloser{&buf}, psk, sid, resSec, Options{
			ServerStaticPub:     spub,
			PreferLegacyHLR6:    true,
			DisableCellQuantize: true,
			DisableSPQR:         true,
		})
		if cerr == nil {
			_ = st.Close()
			f.Add(append([]byte(nil), buf.Bytes()...))
		}
	}
	// Seed 3: valid HLXB Flight-1 prefix
	{
		var nonce [32]byte
		var pre [15]byte
		copy(pre[0:4], magicV76XWing)
		binary.BigEndian.PutUint64(pre[4:12], uint64(time.Now().Unix()))
		binary.BigEndian.PutUint16(pre[12:14], 64)
		pre[14] = cipherAES256GCM
		pskKey := derivePSKKey(psk)
		mask := blake3XOF(pskKey[:], 15, []byte("helix-obfukem-c2s-v5"), nonce[:])
		wire := make([]byte, 47)
		copy(wire[:32], nonce[:])
		xorBytes(wire[32:47], pre[:], mask)
		f.Add(wire)
	}
	_ = ep1
	_ = ek1
	f.Add([]byte{})
	f.Add(make([]byte, 47))
	f.Add(bytes.Repeat([]byte{0xFF}, 128))
	f.Add(bytes.Repeat([]byte{0x55}, 1280))

	pkStore := NewPrekeyStore(16)
	lookupRes := func(id [16]byte) ([][32]byte, bool) {
		if id == sid {
			return [][32]byte{resSec}, true
		}
		return nil, false
	}
	lookupUser := func(uid [8]byte) (string, bool) {
		if uid == aliceUID {
			return psk, true
		}
		return "", false
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		rc := fep.NewReplayCacheWithConfig(64, time.Minute)
		st, _, _, err := ServerHandshakeOrResumeMulti(
			&nopReadCloser{bytes.NewReader(data)},
			psk,
			rc,
			lookupRes,
			Options{
				ServerStaticSeed:     seed,
				PrevServerStaticSeed: prevSeed,
				AnonPQRing:           ring,
				AnonUserLookup:       lookupUser,
				PrekeyStore:          pkStore,
				DisableCellQuantize:  true,
				DisableSPQR:          true,
			},
		)
		if err == nil && st != nil {
			_ = st.Close()
		}
	})
}

// FuzzOpenStatelessPacket fuzzes stateless XChaCha20-Poly1305 + 256-bit Bellare-Hoang CMT-4
// packet verification & decryption against arbitrary malformed wire inputs (CR-16 P0).
func FuzzOpenStatelessPacket(f *testing.F) {
	var key [32]byte
	for i := range key {
		key[i] = byte(0x30 + i)
	}
	aad := []byte("helix-fuzz-stateless-aad")
	if wire, err := SealStatelessPacket(key, []byte("hello-stateless-fuzz"), aad); err == nil {
		f.Add(wire, aad)
		mutCMT := append([]byte(nil), wire...)
		mutCMT[StatelessNonceSize] ^= 0x01
		f.Add(mutCMT, aad)
		mutTag := append([]byte(nil), wire...)
		mutTag[len(mutTag)-1] ^= 0x80
		f.Add(mutTag, aad)
	}
	f.Add([]byte{}, []byte{})
	f.Add(make([]byte, StatelessNonceSize+StatelessCMTSize+StatelessTagSize-1), aad)
	f.Add(bytes.Repeat([]byte{0xAA}, 128), aad)

	f.Fuzz(func(t *testing.T, wire, fuzzAAD []byte) {
		_, _ = OpenStatelessPacket(key, wire, fuzzAAD)
	})
}

// FuzzParsePrekeyEntry fuzzes N1 one-time ML-KEM-768 prekey deserialization and FIPS 203
// encapsulation-key modulus validation (CR-09 + CR-16 P0).
func FuzzParsePrekeyEntry(f *testing.F) {
	if dk, err := mlkem.GenerateKey768(); err == nil {
		var id [PrekeyIDSize]byte
		id[0] = 0x42
		valid := SerializePrekeyEntry(PrekeyEntry{ID: id, EK: dk.EncapsulationKey().Bytes()})
		f.Add(valid)
		// Mutate first coefficient to >= 3329 (0xFFF = 4095)
		badMod := append([]byte(nil), valid...)
		badMod[PrekeyIDSize] = 0xFF
		badMod[PrekeyIDSize+1] |= 0x0F
		f.Add(badMod)
	}
	f.Add([]byte{})
	f.Add(make([]byte, PrekeyIDSize+mlkem.EncapsulationKeySize768))
	f.Add(bytes.Repeat([]byte{0xFF}, PrekeyIDSize+mlkem.EncapsulationKeySize768))

	f.Fuzz(func(t *testing.T, data []byte) {
		e, err := ParsePrekeyEntry(data)
		if err != nil {
			return
		}
		if len(e.EK) != mlkem.EncapsulationKeySize768 {
			t.Fatalf("ParsePrekeyEntry returned invalid EK len %d", len(e.EK))
		}
		if _, err := mlkem.NewEncapsulationKey768(e.EK); err != nil {
			t.Fatalf("ParsePrekeyEntry accepted invalid FIPS 203 ML-KEM-768 EK: %v", err)
		}
	})
}
