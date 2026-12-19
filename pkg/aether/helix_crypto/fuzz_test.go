package helix_crypto

import (
	"bytes"
	"crypto/mlkem"
	"io"
	"testing"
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
		st, err := newStream(&nopWriteCloser{&buf}, true, cipherID, false, txKey, rxKey, resSec, Options{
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
			st, err := newStream(&nopReadCloser{bytes.NewReader(data)}, false, cid, false, txKey, rxKey, resSec, Options{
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
