package conflux

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"proto-lab/pkg/aether/carrier"
	"proto-lab/pkg/aether/helix_crypto"
	"time"
)

func (s *Session) AttachClientLeg(raw io.ReadWriteCloser, carrierName string) error {
	return s.attachClientLegMode(raw, carrierName, true, false)
}

func (s *Session) AddClientLeg(raw io.ReadWriteCloser, carrierName string, allowZeroRTT bool) error {
	return s.attachClientLegMode(raw, carrierName, false, allowZeroRTT)
}

// resolveLegCB resolves outer channel binding walking Unwrap/NetConn/UnderlyingConn
// wrappers for full parity with helix_crypto.resolveChannelBinding (CF-15).
func resolveLegCB(raw io.ReadWriteCloser, opts helix_crypto.Options) []byte {
	if len(opts.ChannelBinding) > 0 {
		return opts.ChannelBinding
	}
	if opts.ChannelBindingFunc != nil {
		if cb, err := opts.ChannelBindingFunc(raw); err == nil && len(cb) > 0 {
			return cb
		}
	}
	cur := any(raw)
	for depth := 0; cur != nil && depth < 8; depth++ {
		if p, ok := cur.(helix_crypto.ChannelBindingProvider); ok {
			if cb, err := p.HelixChannelBinding(); err == nil && len(cb) > 0 {
				return cb
			}
		}
		if u, ok := cur.(interface{ Unwrap() io.ReadWriteCloser }); ok {
			nxt := u.Unwrap()
			if nxt == cur {
				break
			}
			cur = nxt
			continue
		}
		if u, ok := cur.(interface{ NetConn() net.Conn }); ok {
			nxt := u.NetConn()
			if nxt == cur {
				break
			}
			cur = nxt
			continue
		}
		if u, ok := cur.(interface{ UnderlyingConn() net.Conn }); ok {
			nxt := u.UnderlyingConn()
			if nxt == cur {
				break
			}
			cur = nxt
			continue
		}
		break
	}
	return nil
}

// isAnonymousOuterCarrier reports carriers where outer per-user AuthenticatedUser() is absent
// (ZTB bridge, Mail, anonymous relays), so HLR6 0-RTT must be skipped for HLXA sessions (XV-CP-05).
func isAnonymousOuterCarrier(name string) bool {
	if isHighLatencyMailCarrier(name) || name == "imap" || name == "censorless" || name == "storage" || name == "ztb" {
		return true
	}
	return len(name) >= 4 && name[:4] == "ztb-"
}

func encodeAttachV2(sid [16]byte, lastRx uint64, rxConsumed uint64, streamWin uint32, sessWin uint32, padLen int) []byte {
	return encodeAttachV2Auth(sid, lastRx, rxConsumed, streamWin, sessWin, padLen, false, [attachNonceLen]byte{}, [attachTagLen]byte{})
}

func encodeAttachV2Auth(
	sid [16]byte,
	lastRx uint64,
	rxConsumed uint64,
	streamWin uint32,
	sessWin uint32,
	padLen int,
	hasAuth bool,
	attachNonce [attachNonceLen]byte,
	attachTag [attachTagLen]byte,
) []byte {
	if padLen < 0 {
		padLen = 0
	}
	if padLen > maxAttachPadBytes {
		padLen = maxAttachPadBytes
	}
	extra := 0
	rawPadField := uint16(padLen)
	if hasAuth {
		extra = attachNonceLen + attachTagLen
		rawPadField |= attachV2FlagAuth
	}
	msg := make([]byte, 43+extra+padLen)
	msg[0] = opAttachV2
	copy(msg[1:17], sid[:])
	binary.BigEndian.PutUint64(msg[17:25], lastRx)
	binary.BigEndian.PutUint64(msg[25:33], rxConsumed)
	binary.BigEndian.PutUint32(msg[33:37], streamWin)
	binary.BigEndian.PutUint32(msg[37:41], sessWin)
	binary.BigEndian.PutUint16(msg[41:43], rawPadField)
	off := 43
	if hasAuth {
		copy(msg[off:off+attachNonceLen], attachNonce[:])
		off += attachNonceLen
		copy(msg[off:off+attachTagLen], attachTag[:])
		off += attachTagLen
	}
	if padLen > 0 {
		_, _ = rand.Read(msg[off:])
	}
	return msg
}

func encodeAttachOKV2(lastRx uint64, rxConsumed uint64, streamWin uint32, sessWin uint32, padLen int) []byte {
	if padLen < 0 {
		padLen = 0
	}
	if padLen > maxAttachPadBytes {
		padLen = maxAttachPadBytes
	}
	rep := make([]byte, 27+padLen)
	rep[0] = opAttachOKV2
	binary.BigEndian.PutUint64(rep[1:9], lastRx)
	binary.BigEndian.PutUint64(rep[9:17], rxConsumed)
	binary.BigEndian.PutUint32(rep[17:21], streamWin)
	binary.BigEndian.PutUint32(rep[21:25], sessWin)
	binary.BigEndian.PutUint16(rep[25:27], uint16(padLen))
	if padLen > 0 {
		_, _ = rand.Read(rep[27:])
	}
	return rep
}

func decodeAttachOKV2Payload(b []byte) (peerAck, peerConsumed uint64, peerStreamWin, peerSessWin uint32, ok bool) {
	if len(b) < 27 || b[0] != opAttachOKV2 {
		return 0, 0, 0, 0, false
	}
	padLen := int(binary.BigEndian.Uint16(b[25:27]))
	if padLen > maxAttachPadBytes || len(b) < 27+padLen {
		return 0, 0, 0, 0, false
	}
	return binary.BigEndian.Uint64(b[1:9]),
		binary.BigEndian.Uint64(b[9:17]),
		binary.BigEndian.Uint32(b[17:21]),
		binary.BigEndian.Uint32(b[21:25]),
		true
}

func decodeAttachV2Payload(b []byte) (
	sid [16]byte,
	lastRx, rxConsumed uint64,
	streamWin, sessWin uint32,
	hasAuth bool,
	attachNonce [attachNonceLen]byte,
	attachTag [attachTagLen]byte,
	ok bool,
) {
	if len(b) < 43 || b[0] != opAttachV2 {
		return sid, 0, 0, 0, 0, false, attachNonce, attachTag, false
	}
	rawPad := binary.BigEndian.Uint16(b[41:43])
	hasAuth = (rawPad & attachV2FlagAuth) != 0
	padLen := int(rawPad &^ attachV2FlagAuth)
	extra := 0
	if hasAuth {
		extra = attachNonceLen + attachTagLen
	}
	if padLen > maxAttachPadBytes || len(b) < 43+extra+padLen {
		return sid, 0, 0, 0, 0, false, attachNonce, attachTag, false
	}
	copy(sid[:], b[1:17])
	if hasAuth {
		copy(attachNonce[:], b[43:43+attachNonceLen])
		copy(attachTag[:], b[43+attachNonceLen:43+attachNonceLen+attachTagLen])
	}
	return sid,
		binary.BigEndian.Uint64(b[17:25]),
		binary.BigEndian.Uint64(b[25:33]),
		binary.BigEndian.Uint32(b[33:37]),
		binary.BigEndian.Uint32(b[37:41]),
		hasAuth,
		attachNonce,
		attachTag,
		true
}

func (s *Session) attachClientLegMode(raw io.ReadWriteCloser, carrierName string, replaceAll bool, allowZeroRTT bool) error {
	if s.IsClosed() {
		_ = raw.Close()
		return io.ErrClosedPipe
	}
	// Serialize client leg attach ratchets so concurrent dials (ensureTargetLegs / ephemRotatorLoop /
	// TriggerNetworkHandover) never race s.resSecret or emit conflicting 0-RTT legs.
	s.dialLegMu.Lock()
	defer s.dialLegMu.Unlock()
	if s.IsClosed() {
		_ = raw.Close()
		return io.ErrClosedPipe
	}

	s.legMu.Lock()
	hasRes := s.hasResSecret
	resSecret := s.resSecret
	legsSoFar := s.totalLegsEver
	hasMaster := s.hasSessionMaster
	masterSecret := s.sessionMaster
	s.legMu.Unlock()

	forceFull := s.forceFullHandshake.Swap(false)
	isHLXA := s.opts.AnonPQUserID != ([8]byte{})
	// XV-CP-05: Canonical HLR7 masks its prefix with srvStaticPub & body with ssES0,
	// so multi-user HLXA/HLXB sessions resume cleanly in 0-RTT over ZTB/Mail without outer AuthenticatedUser!
	// Skip 0-RTT on anonymous outer carriers only when PreferLegacyHLR6 is set (or after a runtime failure).
	skipZeroRTT := isHLXA && ((s.opts.PreferLegacyHLR6 && isAnonymousOuterCarrier(carrierName)) || s.disableZeroRTTForAnonPQ.Load())
	use0RTT := allowZeroRTT && !forceFull && !skipZeroRTT && hasRes && (legsSoFar%uint64(s.cfg.PQRefreshEvery) != 0)
	if use0RTT {
		hs, err := helix_crypto.ClientResume0RTT(raw, s.psk, s.ID, resSecret, s.opts)
		if err != nil {
			// R2-CR-01 / v8.1.1: Force 1-RTT full handshake on the next dial so evicted-session
			// HLR7 early closes immediately recover via 1-RTT HLX9/HLXA and observe opAttachExpired.
			s.forceFullHandshake.Store(true)
			if isHLXA && s.opts.PreferLegacyHLR6 {
				s.disableZeroRTTForAnonPQ.Store(true)
			}
			_ = raw.Close()
			return err
		}
		// v8.1.1: Do NOT optimistically overwrite s.resSecret before the server confirms the 0-RTT leg!
		// Hold nextRes on the activeLeg and commit it in rxLegLoop upon the first authenticated server frame;
		// if this leg dies with 0 RX frames (e.g. TSPU drop or 0-rtt auth/session reject), rxLegLoop sets
		// forceFullHandshake so the very next dial heals immediately in 1-RTT instead of 4x 0-RTT failures!
		pendingRes := hs.GetResumptionSecret()
		s.ZeroRTTResumes.Add(1)
		_ = s.registerLegWithPendingRes(hs, carrierName, true, 0, replaceAll, 60_000, pendingRes)
		return nil
	}

	t0 := time.Now()
	legCB := resolveLegCB(raw, s.opts)
	var attachNonce [attachNonceLen]byte
	var attachTag [attachTagLen]byte
	if hasMaster {
		if _, err := rand.Read(attachNonce[:]); err != nil {
			_ = raw.Close()
			return err
		}
		attachTag = helix_crypto.ComputeAttachTag(masterSecret, s.ID, attachNonce[:], legCB)
	}

	// Fold authenticated opAttachV2 directly into HLX9/HLC9/HLXA ClientHello so secondary legs
	// prove SessionMaster in 1 RTT without a standalone post-handshake attach round-trip.
	hsOpts := s.opts
	var usedAnonPQEpoch uint64
	if hsOpts.AnonPQUserID != ([8]byte{}) {
		// XV-CP-01: Dynamically pull live (epoch, ek) from AnonPQProvider or UpdateAnonPQKey instead of frozen s.opts!
		ep, ek := s.currentAnonPQKey()
		hsOpts.AnonPQEpoch = ep
		hsOpts.AnonPQEK = ek
		usedAnonPQEpoch = ep
	}
	hsOpts.HandshakePayload = encodeAttachV2Auth(
		s.ID,
		s.lastContiguousRx(),
		s.rxSessionConsumed.Load(),
		uint32(s.cfg.StreamReceiveWindow),
		s.rxSessionWindow.Load(),
		0,
		hasMaster,
		attachNonce,
		attachTag,
	)
	hs, err := helix_crypto.ClientHandshake(raw, s.psk, hsOpts)
	if err != nil {
		_ = raw.Close()
		if usedAnonPQEpoch > 0 {
			// XV-CP-01: Clear stale cached epoch on HLXA dial failure (e.g. ErrAnonPQEpochUnknown)
			// and notify caller/FailoverManager so retry falls back cleanly instead of infinite loop!
			s.anonPQMu.Lock()
			if s.anonPQEpoch == usedAnonPQEpoch {
				s.anonPQEpoch = 0
				s.anonPQEK = nil
				s.anonPQCleared = true
			}
			onErr := s.onAnonPQError
			s.anonPQMu.Unlock()
			if onErr != nil {
				onErr(usedAnonPQEpoch, err)
			}
		}
		return err
	}
	if s.IsClosed() {
		_ = hs.Close()
		return io.ErrClosedPipe
	}
	initRTTUs := time.Since(t0).Microseconds()

	var peerAck, peerConsumed uint64
	var peerStreamWin, peerSessWin uint32
	if rep := hs.PeerHandshakePayload(); len(rep) > 0 {
		if rep[0] == opAttachExpired {
			_ = hs.Close()
			s.sessionExpired.Store(true)
			_ = s.Close()
			return ErrSessionExpired
		}
		var ok bool
		peerAck, peerConsumed, peerStreamWin, peerSessWin, ok = decodeAttachOKV2Payload(rep)
		if !ok {
			_ = hs.Close()
			return fmt.Errorf("conflux bad folded attach reply (len=%d)", len(rep))
		}
	} else {
		// Fallback wire opAttachV2 (43B [+ 48B auth] + stochastic pad) when non-HLX8 handshake is used.
		padLen := sampleAttachPadLen(true, s.opts.DisableCellQuantize)
		wireCB := hs.ChannelBinding()
		if len(wireCB) == 0 {
			wireCB = legCB
		}
		if hasMaster {
			if _, err := rand.Read(attachNonce[:]); err != nil {
				_ = hs.Close()
				return err
			}
			attachTag = helix_crypto.ComputeAttachTag(masterSecret, s.ID, attachNonce[:], wireCB)
		}
		attachMsg := encodeAttachV2Auth(
			s.ID,
			s.lastContiguousRx(),
			s.rxSessionConsumed.Load(),
			uint32(s.cfg.StreamReceiveWindow),
			s.rxSessionWindow.Load(),
			padLen,
			hasMaster,
			attachNonce,
			attachTag,
		)
		if _, err := hs.Write(attachMsg); err != nil {
			_ = hs.Close()
			return fmt.Errorf("conflux attach write: %w", err)
		}
		// opAttachOKV2 (27B + pad): [1B op][8B lastRx][8B rxConsumed][4B streamRxWin][4B sessionRxWin][2B padLen][pad]
		// or opAttachExpired (1B): [0xA5]
		var opRep [1]byte
		if _, err := io.ReadFull(hs, opRep[:]); err != nil {
			_ = hs.Close()
			return fmt.Errorf("conflux attach reply: %w", err)
		}
		if opRep[0] == opAttachExpired {
			_ = hs.Close()
			s.sessionExpired.Store(true)
			_ = s.Close()
			return ErrSessionExpired
		}
		if opRep[0] != opAttachOKV2 {
			_ = hs.Close()
			return fmt.Errorf("conflux bad attach reply 0x%x", opRep[0])
		}
		var repHdr [26]byte
		if _, err := io.ReadFull(hs, repHdr[:]); err != nil {
			_ = hs.Close()
			return fmt.Errorf("conflux attach reply body: %w", err)
		}
		repPadLen := int(binary.BigEndian.Uint16(repHdr[24:26]))
		if repPadLen > maxAttachPadBytes {
			_ = hs.Close()
			return fmt.Errorf("conflux attach reply pad too large: %d", repPadLen)
		}
		if repPadLen > 0 {
			var discard [maxAttachPadBytes]byte
			if _, err := io.ReadFull(hs, discard[:repPadLen]); err != nil {
				_ = hs.Close()
				return fmt.Errorf("conflux attach reply pad: %w", err)
			}
		}
		peerAck = binary.BigEndian.Uint64(repHdr[0:8])
		peerConsumed = binary.BigEndian.Uint64(repHdr[8:16])
		peerStreamWin = binary.BigEndian.Uint32(repHdr[16:20])
		peerSessWin = binary.BigEndian.Uint32(repHdr[20:24])
	}
	// v8.1.1 Safety guard for older servers without opAttachExpired: if this returning session
	// already exchanged frames (lastPeerAck>0 or rxNext>0) yet the server reports zero state
	// (peerAck==0 && peerConsumed==0), the server evicted/restarted this SID -> auto-reset
	// immediately instead of entering a permanent sequence-number deadlock!
	if hasMaster && peerAck == 0 && peerConsumed == 0 && (s.lastPeerAck.Load() > 0 || s.rxNextAtomic.Load() > 0) {
		_ = hs.Close()
		s.sessionExpired.Store(true)
		_ = s.Close()
		return ErrSessionExpired
	}
	if peerStreamWin >= minReceiveWindow && peerSessWin >= minReceiveWindow {
		s.onPeerSessionWindowUpdate(peerConsumed, peerSessWin, peerStreamWin)
	}

	newRes := hs.GetResumptionSecret()
	newMaster := hs.GetSessionMaster()
	if newMaster == ([32]byte{}) {
		newMaster = newRes
	}
	s.legMu.Lock()
	s.setResSecretLocked(newRes)
	if newMaster != ([32]byte{}) {
		if s.hasSessionMaster && s.sessionMaster != newMaster {
			s.prevSessionMaster = s.sessionMaster
			s.hasPrevSessionMaster = true
		}
		s.sessionMaster = newMaster
		s.hasSessionMaster = true
	}
	master := s.sessionMaster
	s.legMu.Unlock()

	if s.maybenot != nil && s.maybenotReseeded.CompareAndSwap(false, true) {
		s.maybenot.Reseed(master, s.ID)
	}

	_ = s.registerLeg(hs, carrierName, false, peerAck, replaceAll, initRTTUs)
	return nil
}

func (s *Session) registerLeg(hs *helix_crypto.Stream, carrierName string, zeroRTT bool, peerAck uint64, replaceAll bool, initRTTUs int64) <-chan struct{} {
	return s.registerLegWithPendingRes(hs, carrierName, zeroRTT, peerAck, replaceAll, initRTTUs, [32]byte{})
}

func (s *Session) registerLegWithPendingRes(hs *helix_crypto.Stream, carrierName string, zeroRTT bool, peerAck uint64, replaceAll bool, initRTTUs int64, pendingRes [32]byte) <-chan struct{} {
	if peerAck > 0 {
		s.processAck(peerAck)
	}

	now := time.Now()
	var rotateAt time.Time
	if rotDur := s.xmux.NextRotateInterval(s.cfg.RotateInterval); rotDur > 0 {
		rotateAt = now.Add(rotDur)
	}

	hsMaster := hs.GetSessionMaster()
	s.legMu.Lock()
	// MEM-P0-2: Atomic check under legMu against Session.Close() -> 0 leaked legs/goroutines/sockets!
	if s.legsClosed || s.IsClosed() {
		s.legMu.Unlock()
		_ = hs.Close()
		done := make(chan struct{})
		close(done)
		return done
	}
	s.nextLegID++
	s.totalLegsEver++
	legNum := s.totalLegsEver
	if hsMaster != ([32]byte{}) && !s.hasSessionMaster {
		s.sessionMaster = hsMaster
		s.hasSessionMaster = true
	}
	master := s.sessionMaster

	al := newActiveLeg(s.nextLegID, hs, carrierName, zeroRTT, now, rotateAt, initRTTUs, s.isServer)
	if zeroRTT && pendingRes != ([32]byte{}) {
		al.pendingResSecret = pendingRes
		al.hasPendingRes.Store(true)
	}

	var toClose []*activeLeg
	wasEmpty := len(s.legs) == 0
	if replaceAll && len(s.legs) > 0 {
		toClose = append(toClose, s.legs...)
		s.legs = []*activeLeg{al}
		s.Handovers.Add(1)
	} else {
		if wasEmpty && legNum > 1 {
			s.Handovers.Add(1)
		}
		s.legs = append(s.legs, al)
		if al.bbr.MinRTTMeasured() && al.bbr.MinRTTUs() >= 15_000 {
			s.wanBulkGate.Store(true)
		}
		if s.isServer && len(s.legs) > maxServerLegs {
			toClose = append(toClose, s.legs[0])
			s.legs = s.legs[1:]
		}
	}
	curLegCount := len(s.legs)
	s.lastActiveUnix.Store(now.Unix())
	s.refreshHasLossyLocked()
	s.legCond.Broadcast()
	s.legMu.Unlock()

	// Stage 2: Rotate Ephemeral Maybenot-v2 machine pair deterministically via N27 seed on every new leg rotation!
	if s.maybenot != nil && legNum > 1 {
		s.maybenot.Rotate(master, s.ID)
	}

	for _, old := range toClose {
		s.bandit.Remove(old.id)
		old.closeDone()
		_ = old.hs.Close()
	}
	if len(toClose) > 0 {
		s.txMu.Lock()
		for _, old := range toClose {
			s.clearUnackedLegIDLocked(old.id)
		}
		s.txMu.Unlock()
	}

	if wasEmpty || replaceAll {
		s.txMu.Lock()
		s.requeueUnackedLocked()
		s.txMu.Unlock()
	} else if s.bulkWaiting.Load() {
		s.txMu.Lock()
		s.txCond.Broadcast()
		s.txMu.Unlock()
	}

	go s.txLegLoop(al)
	go s.rxLegLoop(al)

	// v8.1.1: On secondary client 0-RTT legs (when >=1 confirmed leg already exists), send one
	// lightweight cmdPING so the server confirms the 0-RTT leg and we measure real RTT in 1 RTT
	// before UniProxy / LW-MTS steers traffic onto it!
	if zeroRTT && !s.isServer && curLegCount >= 2 {
		_ = s.sendLegPing(al, now)
	}

	// v8.1: Flush any queued CmdManifest / CmdUDPMigrate control extensions pushed during onSessionMaster!
	s.ctrlExtMu.Lock()
	pendingTx := s.pendingTxCtrlExt
	s.pendingTxCtrlExt = nil
	s.ctrlExtMu.Unlock()
	for _, pf := range pendingTx {
		_ = al.tryEnqueueCtrl(pf)
	}

	// Re-announce flow-control windows after handover/new leg so dropped window updates never stall!
	if legNum > 1 {
		if !s.broadcastAllWindowUpdates() {
			s.winSyncNeeded.Store(true)
			s.wakeAckLoop()
		}
	}
	return al.done
}

func (s *Session) publishLegsSnapLocked() {
	if len(s.legs) == 0 {
		s.legsSnap.Store(nil)
		return
	}
	cp := make([]*activeLeg, len(s.legs))
	copy(cp, s.legs)
	s.legsSnap.Store(&cp)
}

func (s *Session) refreshHasLossyLocked() {
	lossy := false
	for _, al := range s.legs {
		if !carrier.IsReliableTransportName(al.carrier) {
			lossy = true
			break
		}
	}
	s.hasLossyLeg.Store(lossy)
	s.publishLegsSnapLocked()
}

func (s *Session) maxLossyLegLossRate() float64 {
	s.legMu.Lock()
	maxRate := 0.0
	for _, al := range s.legs {
		if !carrier.IsReliableTransportName(al.carrier) {
			if r := al.bbr.LossRate(); r > maxRate {
				maxRate = r
			}
		}
	}
	s.legMu.Unlock()
	return maxRate
}

// triggerEnsureTargetLegs is the single-flight entry point replacing raw `go s.ensureTargetLegs()` calls (AUD-14).
func (s *Session) triggerEnsureTargetLegs() {
	if s.isServer || s.dialLeg == nil || s.IsClosed() {
		return
	}
	s.legMu.Lock()
	target := int(s.dynTargetLegs.Load())
	need := len(s.legs) < target && !s.ensuring && !s.IsClosed()
	if need {
		s.ensuring = true
	}
	s.legMu.Unlock()
	if need {
		go s.ensureTargetLegs()
	}
}

// TriggerNetworkHandover proactively dials a fresh physical leg and retires stale sockets
// on mobile Wi-Fi <-> LTE transitions. Single-flight / atomic-coalesced (AUD-14)!
func (s *Session) TriggerNetworkHandover() {
	if s.isServer || s.dialLeg == nil || s.IsClosed() {
		return
	}
	// v8.2.5: Switching network (e.g. LTE whitelist -> Wi-Fi) immediately clears IP-curtain backoff.
	s.xmux.ResetCurtainBackoff()
	select {
	case s.curtainWake <- struct{}{}:
	default:
	}
	if !s.handoverRunning.CompareAndSwap(false, true) {
		s.handoverPending.Store(true)
		return
	}
	go func() {
		for {
			s.handoverPending.Store(false)
			if s.IsClosed() {
				s.handoverRunning.Store(false)
				return
			}
			s.legMu.Lock()
			oldIDs := make([]uint64, 0, len(s.legs))
			for _, al := range s.legs {
				al.retiring.Store(true)
				oldIDs = append(oldIDs, al.id)
			}
			s.legMu.Unlock()

			if err := s.dialAndAddLeg(false, true); err == nil {
				s.Handovers.Add(1)
				// Remove all old legs with broken=false so we requeue unacked EXACTLY ONCE (AUD-14)!
				for _, id := range oldIDs {
					s.removeLegNoRequeue(id)
				}
				s.txMu.Lock()
				s.requeueUnackedLocked()
				s.txMu.Unlock()
				s.triggerEnsureTargetLegs()
			} else {
				s.legMu.Lock()
				for _, id := range oldIDs {
					for _, al := range s.legs {
						if al.id == id {
							al.retiring.Store(false)
							break
						}
					}
				}
				s.legMu.Unlock()
			}

			if !s.handoverPending.Swap(false) {
				s.handoverRunning.Store(false)
				if !s.handoverPending.Load() || !s.handoverRunning.CompareAndSwap(false, true) {
					return
				}
			}
		}
	}()
}

func (s *Session) removeLegNoRequeue(legID uint64) {
	s.legMu.Lock()
	var removed *activeLeg
	for i, al := range s.legs {
		if al.id == legID {
			removed = al
			s.legs = append(s.legs[:i], s.legs[i+1:]...)
			break
		}
	}
	s.refreshHasLossyLocked()
	s.legMu.Unlock()

	if removed != nil {
		s.bandit.Remove(removed.id)
		removed.closeDone()
		_ = removed.hs.Close()
		s.txMu.Lock()
		s.clearUnackedLegIDLocked(removed.id)
		s.txMu.Unlock()
		s.wakeBulkTx()
		if !s.IsClosed() && (s.rxSessionConsumed.Load() > 0 || s.activeStreamCount.Load() > 0) {
			s.winSyncNeeded.Store(true)
			s.wakeAckLoop()
		}
	}
}

func (s *Session) removeLeg(legID uint64, broken bool) {
	s.legMu.Lock()
	var removed *activeLeg
	for i, al := range s.legs {
		if al.id == legID {
			removed = al
			s.legs = append(s.legs[:i], s.legs[i+1:]...)
			break
		}
	}
	s.refreshHasLossyLocked()
	target := int(s.dynTargetLegs.Load())
	needEnsure := !s.isServer && s.dialLeg != nil && len(s.legs) < target && !s.ensuring && !s.IsClosed()
	if needEnsure {
		s.ensuring = true
	}
	s.legMu.Unlock()

	if removed != nil {
		// v8.2.5: Rapid early TCP RST deaths (<12s, low wire-confirmed ACK/RX) also count toward
		// IP-curtain backoff so mobile whitelist RST storms don't hammer 65 reconnects in 5 minutes.
		if !s.isServer && broken && !removed.stalled.Load() &&
			time.Since(removed.createdAt) < 12*time.Second &&
			removed.ackedBytes.Load() <= s.cfg.StallMaxBytes &&
			removed.rxBytes.Load() <= s.cfg.StallMaxBytes*2 {
			s.xmux.OnCurtainStall(time.Now())
		}
		s.bandit.Remove(removed.id)
		removed.closeDone()
		_ = removed.hs.Close()
		if broken {
			s.txMu.Lock()
			s.clearUnackedLegIDLocked(removed.id)
			s.requeueUnackedLocked()
			s.txMu.Unlock()
		} else {
			s.txMu.Lock()
			s.clearUnackedLegIDLocked(removed.id)
			s.txMu.Unlock()
			s.wakeBulkTx()
		}
		// CODE-P0-3: Any cmdWindowUpdate queued on the dying leg may be lost -> trigger window re-sync!
		if !s.IsClosed() && (s.rxSessionConsumed.Load() > 0 || s.activeStreamCount.Load() > 0) {
			s.winSyncNeeded.Store(true)
			s.wakeAckLoop()
		}
	}
	if needEnsure {
		go s.ensureTargetLegs()
	}
}

// drainAndRemoveLeg gracefully drains inflight & queued frames from a retiring leg (up to 2*RTT,
// capped at 500ms) before closing it, falling back to broken=true requeue if still busy (CODE-P2-03).
func (s *Session) drainAndRemoveLeg(al *activeLeg) {
	if al == nil {
		return
	}
	if al.inflightFrames.Load() > 0 || al.txQueueLen.Load() > 0 {
		budget := time.Duration(al.ewmaRTTUs.Load()*2) * time.Microsecond
		if budget < 150*time.Millisecond {
			budget = 150 * time.Millisecond
		}
		if budget > 500*time.Millisecond {
			budget = 500 * time.Millisecond
		}
		deadline := time.Now().Add(budget)
		t := time.NewTicker(20 * time.Millisecond)
		defer t.Stop()
		for al.inflightFrames.Load() > 0 || al.txQueueLen.Load() > 0 {
			if !time.Now().Before(deadline) {
				break
			}
			select {
			case <-s.closed:
				return
			case <-al.done:
				return
			case <-t.C:
			}
		}
	}
	if s.IsClosed() {
		return
	}
	stillBusy := al.inflightFrames.Load() > 0 || al.txQueueLen.Load() > 0
	s.removeLeg(al.id, stillBusy)
}

func (s *Session) dialAndAddLeg(replaceAll bool, allowZeroRTT bool) error {
	// Anti-Siberian XMUX rate-limit check (never bypasses initial Leg 1 if session has 0 legs unless hard-limited)
	for {
		allowed, wait := s.xmux.AllowHandshake(time.Now())
		if allowed {
			break
		}
		select {
		case <-s.closed:
			return io.ErrClosedPipe
		case <-time.After(wait):
		}
	}
	raw, carrierName, err := s.dialLeg()
	if err != nil {
		return err
	}
	if err := s.attachClientLegMode(raw, carrierName, replaceAll, allowZeroRTT); err != nil {
		return err
	}
	s.xmux.OnDialSuccess()
	return nil
}

func (s *Session) ensureTargetLegs() {
	defer func() {
		s.legMu.Lock()
		s.ensuring = false
		s.legMu.Unlock()
	}()
	for !s.IsClosed() {
		target := int(s.dynTargetLegs.Load())
		s.legMu.Lock()
		cur := len(s.legs)
		s.legMu.Unlock()
		if cur >= target {
			return
		}
		// Anti-Siberian XMUX staggered ramp-up: when scaling legs 2..4 (cur >= 1), stagger by 1.5-6 s!
		// Emergency failover when cur == 0 dials IMMEDIATELY (0 delay) for < 3s StallBreaker recovery!
		if cur >= 1 && s.cfg.XMUX.Enabled {
			rampDelay := s.xmux.NextRampDelay()
			if rampDelay > 0 {
				select {
				case <-s.closed:
					return
				case <-time.After(rampDelay):
				}
				// Re-check target after stagger sleep in case load subsided!
				s.legMu.Lock()
				cur2 := len(s.legs)
				s.legMu.Unlock()
				if cur2 >= int(s.dynTargetLegs.Load()) {
					return
				}
			}
		}
		// v8.2.5: Honor exponential IP-curtain backoff during mobile whitelist / IP-level RST storms,
		// while remaining immediately interruptible by session close or LTE <-> Wi-Fi handover.
		if cw := s.xmux.CurtainWait(time.Now()); cw > 0 {
			timer := time.NewTimer(cw)
			select {
			case <-s.closed:
				timer.Stop()
				return
			case <-s.curtainWake:
				timer.Stop()
			case <-timer.C:
			}
			continue
		}
		if err := s.dialAndAddLeg(false, true); err == nil {
			continue
		} else if errors.Is(err, ErrSessionExpired) {
			return
		}
		backoff := s.xmux.OnDialFailure()
		select {
		case <-s.closed:
			return
		case <-time.After(backoff):
		}
	}
}

// ephemRotatorLoop handles:
//  1. Anti-Siberian staggered 1 -> 2 -> 3 -> 4 leg scaling under real throughput demand (>128KB/s)
//  2. AUD-26 active idle contraction (4 -> 1) + frameRing/unackedRing capacity shrinking!
//  3. Proactive Ephem-Legs make-before-break rotation (jittered 90-240s, RotateBytes, XMUX cMaxReuseTimes)
func (s *Session) ephemRotatorLoop() {
	poll := 1 * time.Second
	if s.cfg.RotateInterval > 0 && !s.cfg.XMUX.Enabled && s.cfg.RotateInterval/3 < poll {
		poll = s.cfg.RotateInterval / 3
	}
	if s.cfg.IdleContractAfter > 0 && s.cfg.IdleContractAfter/3 < poll {
		poll = s.cfg.IdleContractAfter / 3
	}
	if poll < 50*time.Millisecond {
		poll = 50 * time.Millisecond
	}
	t := time.NewTicker(poll)
	defer t.Stop()

	var idleDur time.Duration
	for {
		select {
		case <-s.closed:
			return
		case <-t.C:
			rb := s.recentBytes.Swap(0)
			// Normalize throughput demand to bytes/sec so short test poll intervals behave identically
			scaleThreshold := int64(512 * 1024)
			if poll < time.Second {
				scaleThreshold = max(int64(16*1024), int64(512*1024)*int64(poll)/int64(time.Second))
			}

			if rb >= scaleThreshold {
				idleDur = 0
				if s.cfg.MaxLegs > s.cfg.TargetLegs {
					curTarget := int(s.dynTargetLegs.Load())
					if curTarget < s.cfg.MaxLegs {
						// Anti-Siberian incremental step: +1 leg at a time instead of simultaneous 1->4 burst!
						nextTarget := curTarget + 1
						if !s.cfg.XMUX.Enabled {
							nextTarget = s.cfg.MaxLegs
						}
						s.dynTargetLegs.Store(int32(nextTarget))
						s.triggerEnsureTargetLegs()
					}
				}
			} else if rb < 16*1024 {
				idleDur += poll
				if idleDur >= s.cfg.IdleContractAfter {
					// AUD-26: Shrink dynTargetLegs back toward TargetLegs AND actively close excess legs!
					if int(s.dynTargetLegs.Load()) > s.cfg.TargetLegs {
						s.dynTargetLegs.Store(int32(s.cfg.TargetLegs))
					}
					var excessLeg *activeLeg
					s.legMu.Lock()
					target := int(s.dynTargetLegs.Load())
					if len(s.legs) > target {
						// Pick oldest non-retiring excess leg (keep freshest leg alive!)
						for _, al := range s.legs {
							if !al.retiring.Load() {
								al.retiring.Store(true)
								excessLeg = al
								break
							}
						}
					}
					s.legMu.Unlock()
					if excessLeg != nil {
						go s.drainAndRemoveLeg(excessLeg)
					}

					// AUD-26: Shrink idle frameRing & unackedRing capacity to reclaim Android RAM!
					s.txMu.Lock()
					s.pendingP0.shrinkIdle()
					s.pendingOut.shrinkIdle()
					s.unacked.shrinkIdle()
					s.txMu.Unlock()
				}
			} else {
				idleDur = 0
			}

			// Proactive Ephem-Legs rotation (timeUp || bytesUp || XMUX cMaxReuseTimes)
			s.legMu.Lock()
			var aged *activeLeg
			curLegs := len(s.legs)
			dynTarget := int(s.dynTargetLegs.Load())
			now := time.Now()
			for _, al := range s.legs {
				if al.retiring.Load() || isHighLatencyMailCarrier(al.carrier) {
					continue
				}
				timeUp := !al.rotateAt.IsZero() && now.After(al.rotateAt)
				bytesUp := s.cfg.RotateBytes > 0 && al.txBytes.Load() >= s.cfg.RotateBytes
				reuseUp := s.cfg.XMUX.Enabled && s.cfg.XMUX.MaxReuseTimes > 0 && int(al.streamsUsed.Load()) >= s.cfg.XMUX.MaxReuseTimes
				if timeUp || bytesUp || reuseUp {
					aged = al
					al.retiring.Store(true)
					break
				}
			}
			s.legMu.Unlock()
			if aged == nil {
				continue
			}
			// AUD-26: if we already have more legs than dynTarget, retire aged leg gracefully WITHOUT dialing a replacement!
			if curLegs > dynTarget {
				go s.drainAndRemoveLeg(aged)
				continue
			}
			if err := s.dialAndAddLeg(false, true); err == nil {
				s.Rotations.Add(1)
				go s.drainAndRemoveLeg(aged)
			} else {
				aged.retiring.Store(false)
			}
		}
	}
}

// rtoWatchdogLoop implements:
//  1. AUD-05 + M-11: Multipath RTO / RACK-TLP retransmission timer (skips SACKed frames, disables useless
//     same-leg RTO when activeLegs <= 1 on reliable TCP, and sleeps completely when idle for Android battery!).
//  2. Stage 1 Req 5: Per-leg StallBreaker monitor (16 KB TSPU curtain detector, 1.5-2.5 s -> OnStall + failover < 3 s!).
func (s *Session) rtoWatchdogLoop() {
	poll := 100 * time.Millisecond
	if s.cfg.RTOMin/3 < poll {
		poll = s.cfg.RTOMin / 3
	}
	if s.cfg.StallTimeout/4 < poll {
		poll = s.cfg.StallTimeout / 4
	}
	if poll < 25*time.Millisecond {
		poll = 25 * time.Millisecond
	}
	t := time.NewTimer(poll)
	defer t.Stop()

	type lostInfo struct {
		legID  uint64
		payLen int
	}

	for {
		// M-11: Pause 100ms ticker completely when session is idle (0 streams, 0 unacked, 0 datagram flows, 0 blocked writers)!
		if s.unackedLen.Load() == 0 &&
			s.txSessWinBlocked.Load() == 0 &&
			s.txAnyStreamBlocked.Load() == 0 &&
			s.activeStreamCount.Load() == 0 &&
			s.activeDgramFlowCount.Load() == 0 {
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
			select {
			case <-s.closed:
				return
			case <-s.rtoWakeCh:
				t.Reset(poll)
			}
			continue
		}

		select {
		case <-s.closed:
			return
		case <-s.rtoWakeCh:
			continue
		case <-t.C:
			t.Reset(poll)
			s.RTOTickerWakeups.Add(1)
			nowNs := time.Now().UnixNano()

			// Compute current minRTT and healthy leg count across active legs.
			minRTTUs := int64(1 << 60)
			healthyLegs := 0
			s.legMu.Lock()
			legsSnap := make([]*activeLeg, len(s.legs))
			copy(legsSnap, s.legs)
			for _, al := range s.legs {
				if al.retiring.Load() || al.stalled.Load() {
					continue
				}
				healthyLegs++
				if r := al.ewmaRTTUs.Load(); r > 0 && r < minRTTUs {
					minRTTUs = r
				}
			}
			s.legMu.Unlock()

			baseRTO := s.cfg.RTOMin
			if minRTTUs < int64(1<<60) {
				if rtt3 := time.Duration(minRTTUs*3) * time.Microsecond; rtt3 > baseRTO {
					baseRTO = rtt3
				}
			}
			if baseRTO > 1200*time.Millisecond {
				baseRTO = 1200 * time.Millisecond
			}

			// TLP (Tail Loss Probe, RFC 8985): max(2*minRTT, 1.5*minRTT + 15ms), capped at baseRTO.
			tlpDelay := baseRTO
			if minRTTUs < int64(1<<60) {
				d1 := time.Duration(minRTTUs*2) * time.Microsecond
				d2 := time.Duration(minRTTUs*3/2)*time.Microsecond + 15*time.Millisecond
				if d2 > d1 {
					d1 = d2
				}
				if d1 < tlpDelay && d1 >= 50*time.Millisecond {
					tlpDelay = d1
				}
			}

			// 1. AUD-05 + M-11 RTO / TLP Retransmission Scan:
			// Disable useless same-leg RTO when healthyLegs <= 1 on reliable TCP (outer TCP already handles retransmission;
			// StallBreaker / PONG watchdog handle dead/blackholed single legs!).
			allowRTO := healthyLegs >= 2 || s.hasLossyLeg.Load()
			var lostEvents [32]lostInfo
			nLost := 0
			retransmitted := 0
			var headLegID uint64

			s.txMu.Lock()
			if front := s.unacked.front(); front != nil {
				headLegID = front.legID
			}
			if allowRTO {
				scanLimit := s.unacked.len()
				if scanLimit > 32 {
					scanLimit = 32
				}
				tlpSentThisTick := false
				for i := 0; i < scanLimit; i++ {
					e := s.unacked.at(i)
					if e.sentAtNs == 0 || e.sacked {
						continue
					}
					shift := e.retransmits
					if shift > 2 {
						shift = 2
					}
					entryRTO := baseRTO << shift
					if entryRTO > 2500*time.Millisecond {
						entryRTO = 2500 * time.Millisecond
					}
					ageNs := nowNs - e.sentAtNs
					fireRTO := ageNs >= int64(entryRTO)
					fireTLP := !fireRTO && healthyLegs >= 2 && !tlpSentThisTick && !e.tlpSent && e.retransmits == 0 && ageNs >= int64(tlpDelay)
					if fireRTO || fireTLP {
						e.sentAtNs = nowNs
						if fireTLP {
							e.tlpSent = true
							tlpSentThisTick = true
						}
						if e.retransmits < 255 {
							e.retransmits++
						}
						if fireRTO && e.legID != 0 && nLost < len(lostEvents) {
							lostEvents[nLost] = lostInfo{legID: e.legID, payLen: len(e.frame.payload)}
							nLost++
						}
						rf := e.frame
						rf.avoidLegID = e.legID
						rf.retain()
						s.pendingP0.push(rf)
						retransmitted++
					}
				}
				if retransmitted > 0 {
					s.txCond.Broadcast()
				}
			}
			s.txMu.Unlock()

			if retransmitted > 0 {
				s.RTORetransmits.Add(int64(retransmitted))
				s.FramesReplayed.Add(int64(retransmitted))
			}
			if nLost > 0 {
				for i := 0; i < nLost; i++ {
					li := lostEvents[i]
					for _, al := range legsSnap {
						if al.id == li.legID {
							al.onFrameLost(li.payLen, nowNs)
							break
						}
					}
				}
			}

			// 1b. CODE-P0-3: Zero-Window Probe (ZWP) when a writer is blocked waiting for peer credit!
			// Emits 0 frames when idle; recovers dropped cmdWindowUpdate in ~300ms even under 100% control loss.
			if s.txSessWinBlocked.Load() > 0 {
				if prev := s.lastSessZWPProbeNs.Load(); nowNs-prev >= int64(300*time.Millisecond) {
					if s.lastSessZWPProbeNs.CompareAndSwap(prev, nowNs) {
						s.sendSessionZeroWindowProbe()
					}
				}
			}
			if s.txAnyStreamBlocked.Load() > 0 {
				if prev := s.lastStreamZWPProbeNs.Load(); nowNs-prev >= int64(300*time.Millisecond) {
					if s.lastStreamZWPProbeNs.CompareAndSwap(prev, nowNs) {
						var blockedIDs []uint32
						s.stMu.Lock()
						for id, st := range s.streams {
							if st.txWinBlocked.Load() > 0 {
								blockedIDs = append(blockedIDs, id)
							}
						}
						s.stMu.Unlock()
						for _, id := range blockedIDs {
							s.sendStreamZeroWindowProbe(id)
						}
					}
				}
			}

			// 2. Per-Leg StallBreaker Monitor (16 KB TSPU Curtain Detector!)
			if s.cfg.StallTimeout <= 0 {
				continue
			}
			for _, al := range legsSnap {
				if al.retiring.Load() || al.stalled.Load() {
					continue
				}
				inflight := al.inflightFrames.Load()
				if inflight <= 0 {
					continue
				}
				txB := al.txBytes.Load()
				if qb := al.txQueuedBytes.Load(); qb > txB {
					txB = qb
				}
				if txB < s.cfg.StallMinBytes {
					continue
				}
				firstUnacked := al.firstUnackedNs.Load()
				if firstUnacked == 0 {
					continue
				}
				stallSince := firstUnacked
				if prog := al.lastAckProgressNs.Load(); prog > stallSince {
					stallSince = prog
				}
				// CODE-P2-04: Scale StallTimeout with 4*ewmaRTT + queueDrainBudget to prevent
				// false positives on high-RTT/queued paths, and avoid cross-contaminating healthy legs
				// when cumulative ACK is held back by a different leg's missing seq!
				stallThresh := s.cfg.StallTimeout
				rttUs := al.ewmaRTTUs.Load()
				adaptive := time.Duration(rttUs*4) * time.Microsecond
				if qBytes := al.txQueueBytes.Load(); qBytes > 0 && al.txQueueLen.Load() > 4 {
					pacing := al.bbr.PacingBps()
					if pacing > 0 {
						qDrain := time.Duration(float64(qBytes) / float64(pacing) * float64(time.Second))
						if qDrain > 2*time.Second {
							qDrain = 2 * time.Second
						}
						adaptive += qDrain
					}
				}
				if adaptive > stallThresh {
					stallThresh = adaptive
				}
				ackedB := al.ackedBytes.Load()
				rxB := al.rxBytes.Load()
				// v8.2.6: Warmed legs (past the 16-32 KiB TSPU early-curtain zone with wire-confirmed
				// ackedB > StallMaxBytes or rxB > 2*StallMaxBytes) use 3x StallTimeout (6s for default 2s)
				// so transient WAN bufferbloat on saturated 4-leg sessions never causes false teardown churn,
				// while unwarmed legs still detect 16 KiB early curtains in ~2s!
				warmed := ackedB > s.cfg.StallMaxBytes || rxB > s.cfg.StallMaxBytes*2
				if warmed {
					if warmThresh := s.cfg.StallTimeout * 3; warmThresh > stallThresh {
						stallThresh = warmThresh
					}
				}
				if isHighLatencyMailCarrier(al.carrier) && stallThresh < 45*time.Second {
					stallThresh = 45 * time.Second
				}
				stallDur := time.Duration(nowNs - stallSince)
				if stallDur < stallThresh {
					continue
				}
				if len(legsSnap) > 1 && headLegID != 0 && headLegID != al.id && nowNs-al.lastRxNs.Load() < int64(stallThresh) {
					continue
				}
				if !al.stalled.CompareAndSwap(false, true) {
					continue
				}
				al.retiring.Store(true)
				totalStalls := s.StallEvents.Add(1)
				// Re-read counters right before event construction so telemetry reflects final byte counts.
				ackedB = al.ackedBytes.Load()
				rxB = al.rxBytes.Load()
				// Genuine TSPU early curtains stall before substantial bidirectional traffic is
				// wire-confirmed (ackedB <= StallMaxBytes && rxB <= 2*StallMaxBytes).
				// v8.2.5: Do NOT cap txB because Android's local SO_SNDBUF can absorb 300-500 KiB
				// while packets are blackholed in flight; wire-confirmed ackedB/rxB cleanly separate
				// genuine early curtains from megabyte mid-stream congestion stalls!
				curtain := txB >= s.cfg.StallMinBytes &&
					ackedB <= s.cfg.StallMaxBytes &&
					rxB <= s.cfg.StallMaxBytes*2
				if curtain && !s.isServer {
					s.xmux.OnCurtainStall(time.Now())
				}
				ev := StallEvent{
					LegID:           al.id,
					Carrier:         al.carrier,
					TxBytes:         txB,
					AckedBytes:      ackedB,
					RxBytes:         rxB,
					InflightFrames:  int(inflight),
					StallDuration:   stallDur,
					CurtainDetected: curtain,
					TotalStalls:     totalStalls,
				}
				// Call OnStall synchronously (with NO locks held!) BEFORE removeLeg triggers replacement dial,
				// so core-pc-dev's escalation to desync/SNI switch takes effect immediately on the next dial!
				if s.cfg.OnStall != nil {
					s.cfg.OnStall(ev)
				}
				s.removeLeg(al.id, true)
			}
		}
	}
}

func (s *Session) sendLegPing(al *activeLeg, now time.Time) bool {
	padLen := 0
	if !s.opts.DisableCellQuantize {
		padLen = randIntRange(0, 48)
	}
	pay, pb := allocPooledPayload(8 + padLen)
	binary.BigEndian.PutUint64(pay[:8], uint64(now.UnixMicro()))
	if padLen > 0 {
		_, _ = rand.Read(pay[8:])
	}
	f := muxFrame{cmd: cmdPING, payload: pay, pb: pb}
	if !al.tryEnqueueCtrl(f) {
		f.release()
		return false
	}
	return true
}

// rttProbeLoop enforces the PONG watchdog strictly when unacked inflight traffic or an explicit
// active probe is outstanding, measures RTT passively from data/ACK frames during active transfers,
// and stays STRICTLY SILENT during idle periods (DPI-P0-1: zero 2.000s clockwork PING/PONG probes!).
func (s *Session) rttProbeLoop() {
	aggressiveWatchdog := s.cfg.PongTimeout < 4*time.Second
	nextPoll := func() time.Duration {
		if aggressiveWatchdog {
			lo := s.cfg.PongTimeout / 5
			hi := s.cfg.PongTimeout / 3
			if lo < 35*time.Millisecond {
				lo = 35 * time.Millisecond
			}
			if hi < 60*time.Millisecond {
				hi = 60 * time.Millisecond
			}
			return randDurationRange(lo, hi)
		}
		if s.isCompletelyIdle() {
			return randDurationRange(15*time.Second, 25*time.Second)
		}
		return randDurationRange(750*time.Millisecond, 1450*time.Millisecond)
	}

	t := time.NewTimer(nextPoll())
	defer t.Stop()
	nextMaybenotRotNs := time.Now().Add(randDurationRange(150*time.Second, 240*time.Second)).UnixNano()
	var lastRotTrafficNs int64

	for {
		select {
		case <-s.closed:
			return
		case <-t.C:
			t.Reset(nextPoll())
			now := time.Now()
			nowNs := now.UnixNano()

			// Rotate Maybenot-v2 drift machine only after randomized 150-240s intervals AND active traffic.
			if s.maybenot != nil && nowNs >= nextMaybenotRotNs {
				nextMaybenotRotNs = now.Add(randDurationRange(150*time.Second, 240*time.Second)).UnixNano()
				if curTraffic := s.lastUserTrafficNs.Load(); curTraffic > lastRotTrafficNs {
					lastRotTrafficNs = curTraffic
					s.legMu.Lock()
					master := s.sessionMaster
					s.legMu.Unlock()
					s.maybenot.Rotate(master, s.ID)
				}
			}
			if s.isServer {
				continue
			}

			s.legMu.Lock()
			legs := append([]*activeLeg(nil), s.legs...)
			s.legMu.Unlock()
			if len(legs) == 0 {
				continue
			}

			sessUnacked := s.unackedLen.Load()
			activeStreams := s.activeStreamCount.Load()

			for _, al := range legs {
				if al.retiring.Load() || al.stalled.Load() {
					continue
				}
				pongLimit := s.cfg.PongTimeout
				if pongLimit >= 4*time.Second {
					rttTerm := time.Duration(al.ewmaRTTUs.Load()*3)*time.Microsecond + 4*time.Second
					if rttTerm > pongLimit {
						pongLimit = rttTerm
					}
				}

				hasInflight := al.inflightFrames.Load() > 0 || sessUnacked > 0
				lastRx := al.lastRxNs.Load()

				if aggressiveWatchdog {
					// Explicit short PongTimeout (<4s): probe only while streams or inflight frames are active.
					if !hasInflight && activeStreams == 0 {
						al.probeSentNs.Store(0)
						continue
					}
					if sent := al.probeSentNs.Load(); sent > 0 && lastRx < sent && nowNs-sent >= int64(pongLimit) {
						if al.stalled.CompareAndSwap(false, true) {
							al.retiring.Store(true)
							s.removeLeg(al.id, true)
						}
						continue
					}
					probeGap := s.cfg.PongTimeout / 3
					if probeGap < 60*time.Millisecond {
						probeGap = 60 * time.Millisecond
					}
					if nowNs-lastRx >= int64(probeGap) {
						if s.sendLegPing(al, now) {
							al.probeSentNs.CompareAndSwap(0, nowNs)
						}
					}
					continue
				}

				// Production mode (PongTimeout >= 4s):
				// 1. Check watchdog ONLY if an explicit active probe is currently awaiting response!
				if sent := al.probeSentNs.Load(); sent > 0 {
					if lastRx >= sent {
						al.probeSentNs.Store(0)
					} else if nowNs-sent >= int64(pongLimit) {
						if al.stalled.CompareAndSwap(false, true) {
							al.retiring.Store(true)
							s.removeLeg(al.id, true)
						}
						continue
					}
				}

				// 2. When session has ZERO unacked inflight traffic -> STRICTLY IDLE SILENCE (>= 45-75s)!
				// Zero 2.000s clockwork PING/PONG probes (matches real idle browser HTTPS/H2: 0.00 dB FFT SNR!).
				if !hasInflight {
					if al.probeSentNs.Load() == 0 {
						nextKA := al.nextIdleKeepaliveNs.Load()
						if nextKA == 0 {
							al.nextIdleKeepaliveNs.Store(now.Add(randDurationRange(idleKeepaliveMinDelay, idleKeepaliveMaxDelay)).UnixNano())
						} else if activeStreams > 0 && nowNs >= nextKA && nowNs-lastRx >= int64(idleKeepaliveMinDelay) {
							// Optional heavily jittered >=45-75s keepalive strictly when a long-lived stream is open.
							al.nextIdleKeepaliveNs.Store(now.Add(randDurationRange(idleKeepaliveMinDelay, idleKeepaliveMaxDelay)).UnixNano())
							if s.sendLegPing(al, now) {
								al.probeSentNs.CompareAndSwap(0, nowNs)
							}
						}
					}
					continue
				}

				// 3. Unacked inflight traffic exists: measure RTT passively via data/ACK frames;
				// emit ONE active probe ONLY if peer has been silent for >= max(2.5s, 3*ewmaRTT) + jitter!
				activeGap := 2500 * time.Millisecond
				if rtt3 := time.Duration(al.ewmaRTTUs.Load()*3) * time.Microsecond; rtt3 > activeGap {
					activeGap = rtt3
				}
				if al.probeSentNs.Load() == 0 && nowNs-lastRx >= int64(activeGap) {
					if s.sendLegPing(al, now) {
						al.probeSentNs.CompareAndSwap(0, nowNs)
					}
				}
			}
		}
	}
}

// pickLegLWMTSSplitLocked performs Stage 2 LW-MTS probabilistic front-burst splitting across eligible
// active legs for the first K=20..40 frames of each new stream (streamSeq <= FrontSplitFrames).
// Caller MUST hold s.legMu.
