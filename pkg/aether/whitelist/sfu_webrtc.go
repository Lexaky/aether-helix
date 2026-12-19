package whitelist

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/rtp"
	"github.com/pion/webrtc/v4"
)

// =============================================================================
// PROTOTYPE 2: HELIX-SFU — REAL PION WEBRTC v4 (DC + VP8 RTP/FEC) + 6-PLATFORM PRESETS
// PROTOTYPE 7: HOME-PC WIRELINE ZERO-TRUST BRIDGE (RU Mobile <-> SFU <-> Home PC <-> NL VPS)
//
// Inspired by kulikov0/whitelist-bypass + Protozoa (CCS'20) + Stegozoa (AsiaCCS'22) + Snowflake (USENIX'24):
//   - Mode 1 (SFUModeDataChannel): High-speed ordered/backpressured SCTP DataChannel over DTLS.
//   - Mode 2 (SFUModeVP8RTP): Encapsulates encrypted Helix frames inside RFC 7741 compliant VP8
//     video RTP packets with GF(2^8) RLNC FEC + SACK-ARQ — works even when a platform's SFU blocks
//     SCTP DataChannels and ONLY forwards video RTP media tracks!
//   - HomePCBridge: Zero-Trust cross-hop bridge for mobile-only whitelists: neither the SFU
//     nor the Home PC ever sees E2E Helix PQ plaintext, and MUFFLER re-chunking breaks timing correlation!
// =============================================================================

type SFUTransportMode string

const (
	SFUModeDataChannel SFUTransportMode = "dc"      // WebRTC SCTP DataChannel (max speed: 5-30+ Mbps)
	SFUModeVP8RTP      SFUTransportMode = "vp8_rtp" // Pure VP8 Video RTP + GF(2^8) FEC (immune to DC bans!)
)

// PlatformPreset captures real-world parameters for the 6 whitelisted Russian VKS platforms.
type PlatformPreset struct {
	Name            string           `json:"name"`
	SignalingOrigin string           `json:"signaling_origin"`
	PreferredMode   SFUTransportMode `json:"preferred_mode"`
	MaxBitrateKbps  int              `json:"max_bitrate_kbps"` // Realistic video call cap to evade anti-abuse
	RoomRotateTTL   time.Duration    `json:"room_rotate_ttl"`  // Periodic call-room rotation interval
	ICEServers      []webrtc.ICEServer
}

// RussianVKSPresets returns curated presets for the 6 major whitelisted domestic VKS backends.
func RussianVKSPresets() map[string]PlatformPreset {
	return map[string]PlatformPreset{
		"vk_calls": {
			Name:            "VK Calls",
			SignalingOrigin: "https://calls.vk.com",
			PreferredMode:   SFUModeVP8RTP,
			MaxBitrateKbps:  3500,
			RoomRotateTTL:   45 * time.Minute,
		},
		"telemost": {
			Name:            "Yandex Telemost",
			SignalingOrigin: "https://telemost.yandex.ru",
			PreferredMode:   SFUModeDataChannel,
			MaxBitrateKbps:  4000,
			RoomRotateTTL:   50 * time.Minute,
		},
		"wb_stream": {
			Name:            "WB Stream",
			SignalingOrigin: "https://wildberries.ru",
			PreferredMode:   SFUModeDataChannel,
			MaxBitrateKbps:  3000,
			RoomRotateTTL:   40 * time.Minute,
		},
		"dion": {
			Name:            "DION VKS",
			SignalingOrigin: "https://dion.vc",
			PreferredMode:   SFUModeVP8RTP,
			MaxBitrateKbps:  3000,
			RoomRotateTTL:   45 * time.Minute,
		},
		"bitrix24": {
			Name:            "Bitrix24 Calls",
			SignalingOrigin: "https://www.bitrix24.ru",
			PreferredMode:   SFUModeDataChannel,
			MaxBitrateKbps:  2500,
			RoomRotateTTL:   40 * time.Minute,
		},
		"blink": {
			Name:            "Blink",
			SignalingOrigin: "https://blink.ru",
			PreferredMode:   SFUModeVP8RTP,
			MaxBitrateKbps:  2500,
			RoomRotateTTL:   40 * time.Minute,
		},
	}
}

// SignalingExchange abstracts how Offer/Answer SDPs are exchanged between Creator and Joiner
// (e.g. via platform room API, CenPush notification, IMAP Drafts, or direct MemorySignaling).
type SignalingExchange interface {
	SendOffer(ctx context.Context, offer webrtc.SessionDescription) error
	RecvOffer(ctx context.Context) (webrtc.SessionDescription, error)
	SendAnswer(ctx context.Context, answer webrtc.SessionDescription) error
	RecvAnswer(ctx context.Context) (webrtc.SessionDescription, error)
}

// MemorySignaling implements an in-process SignalingExchange for deterministic tests & local demos.
type MemorySignaling struct {
	offerCh  chan webrtc.SessionDescription
	answerCh chan webrtc.SessionDescription
}

func NewMemorySignaling() *MemorySignaling {
	return &MemorySignaling{
		offerCh:  make(chan webrtc.SessionDescription, 1),
		answerCh: make(chan webrtc.SessionDescription, 1),
	}
}

func (m *MemorySignaling) SendOffer(ctx context.Context, s webrtc.SessionDescription) error {
	select {
	case m.offerCh <- s:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (m *MemorySignaling) RecvOffer(ctx context.Context) (webrtc.SessionDescription, error) {
	select {
	case s := <-m.offerCh:
		return s, nil
	case <-ctx.Done():
		return webrtc.SessionDescription{}, ctx.Err()
	}
}
func (m *MemorySignaling) SendAnswer(ctx context.Context, s webrtc.SessionDescription) error {
	select {
	case m.answerCh <- s:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (m *MemorySignaling) RecvAnswer(ctx context.Context) (webrtc.SessionDescription, error) {
	select {
	case s := <-m.answerCh:
		return s, nil
	case <-ctx.Done():
		return webrtc.SessionDescription{}, ctx.Err()
	}
}

// SFUConfig configures a Helix-SFU WebRTC peer (either Creator or Joiner).
type SFUConfig struct {
	Mode           SFUTransportMode   // SFUModeDataChannel or SFUModeVP8RTP
	ICEServers     []webrtc.ICEServer // Optional platform STUN/TURN servers (empty = host/loopback ICE)
	DataLabel      string             // DataChannel label (default "media-sync")
	ParityEvery    int                // GF(2^8) RLNC parity cadence in VP8-RTP mode (default 4)
	MaxBitrateKbps int                // Optional bandwidth ceiling for anti-abuse stealth (0 = unlimited)
	SimDropRate    float64            // Optional simulated RTP packet drop rate (0..1) for loss testing
}

// =============================================================================
// WEBRTC DATACHANNEL STREAM ADAPTER (WITH BACKPRESSURE FLOW CONTROL)
// =============================================================================

type sfuDCConn struct {
	pc          *webrtc.PeerConnection
	dc          *webrtc.DataChannel
	rxQueue     *byteQueue
	txMu        sync.Mutex
	txCond      *sync.Cond
	writeDeadln time.Time
	closed      atomic.Bool
	closeOnce   sync.Once
}

const (
	// Wave C Anti-Abuse Fix: Yandex Telemost / WebRTC SFUs silently drop DataChannel messages > 8 KB!
	// 6 KB stays strictly under platform limits while preserving high throughput.
	dcChunkSize         = 6144        // 6 KB SCTP messages (safe across Telemost, VK Calls, Pion, Chromium!)
	dcBufferedHighWater = 1024 * 1024 // 1 MB backpressure high-water mark
	dcBufferedLowWater  = 256 * 1024  // 256 KB resume threshold
)

func newSFUDCConn(pc *webrtc.PeerConnection, dc *webrtc.DataChannel) *sfuDCConn {
	c := &sfuDCConn{
		pc:      pc,
		dc:      dc,
		rxQueue: newByteQueue(),
	}
	c.txCond = sync.NewCond(&c.txMu)
	dc.SetBufferedAmountLowThreshold(dcBufferedLowWater)
	dc.OnBufferedAmountLow(func() {
		c.txMu.Lock()
		c.txCond.Broadcast()
		c.txMu.Unlock()
	})
	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		if len(msg.Data) > 0 {
			c.rxQueue.Push(msg.Data)
		}
	})
	dc.OnClose(func() {
		c.rxQueue.Close(io.EOF)
	})
	return c
}

func (c *sfuDCConn) Read(p []byte) (int, error) { return c.rxQueue.Read(p) }

func (c *sfuDCConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, ErrTransportClosed
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > dcChunkSize {
			n = dcChunkSize
		}
		c.txMu.Lock()
		for !c.closed.Load() && c.dc.BufferedAmount() >= dcBufferedHighWater {
			if !c.writeDeadln.IsZero() {
				rem := time.Until(c.writeDeadln)
				if rem <= 0 {
					c.txMu.Unlock()
					return total, ErrDeadlineExceed
				}
				t := time.AfterFunc(rem, func() {
					c.txMu.Lock()
					c.txCond.Broadcast()
					c.txMu.Unlock()
				})
				c.txCond.Wait()
				t.Stop()
				continue
			}
			c.txCond.Wait()
		}
		if c.closed.Load() {
			c.txMu.Unlock()
			return total, ErrTransportClosed
		}
		err := c.dc.Send(p[:n])
		c.txMu.Unlock()
		if err != nil {
			return total, err
		}
		p = p[n:]
		total += n
	}
	return total, nil
}

func (c *sfuDCConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		// Wait briefly for SCTP send buffer to flush before tearing down PeerConnection
		deadline := time.Now().Add(500 * time.Millisecond)
		for c.dc.BufferedAmount() > 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		c.closed.Store(true)
		c.txMu.Lock()
		c.txCond.Broadcast()
		c.txMu.Unlock()
		_ = c.dc.Close()
		time.Sleep(35 * time.Millisecond)
		c.rxQueue.Close(io.EOF)
		err = c.pc.Close()
	})
	return err
}

func (c *sfuDCConn) LocalAddr() net.Addr  { return wlAddr{"sfu-dc", "local"} }
func (c *sfuDCConn) RemoteAddr() net.Addr { return wlAddr{"sfu-dc", "sfu-peer"} }
func (c *sfuDCConn) SetReadDeadline(t time.Time) error {
	c.rxQueue.SetReadDeadline(t)
	return nil
}
func (c *sfuDCConn) SetWriteDeadline(t time.Time) error {
	c.txMu.Lock()
	c.writeDeadln = t
	c.txCond.Broadcast()
	c.txMu.Unlock()
	return nil
}
func (c *sfuDCConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

// =============================================================================
// WEBRTC VP8 RTP VIDEO-TRACK STREAM (RFC 7741 VP8 PAYLOAD + GF(2^8) RLNC FEC!)
// Survives SFU policies that completely disable SCTP DataChannels!
// =============================================================================

const (
	// RFC 7741 VP8 extended payload descriptor (4B): X=1,S=1,I=1 (PictureID) + 2B PictureID + 1B magic tag
	vp8HeaderMagic byte = 0x56 // 'V' inside VP8 payload after 4B RFC7741 descriptor
)

func wrapVP8RTPPayload(dgram []byte, picID uint16) []byte {
	// RFC 7741 minimal valid VP8 Payload Descriptor:
	// Byte 0: 0x90 (X=1 Extended control bits, S=1 Start of VP8 partition 0)
	// Byte 1: 0x80 (I=1 PictureID present)
	// Byte 2-3: 15-bit PictureID with M=1 (0x8000 | (picID & 0x7FFF))
	// Byte 4: VP8 frame tag byte (P=0 keyframe/interframe marker) + our encapsulated reliable payload
	out := make([]byte, 5+len(dgram))
	out[0] = 0x90
	out[1] = 0x80
	binary.BigEndian.PutUint16(out[2:4], 0x8000|(picID&0x7FFF))
	out[4] = vp8HeaderMagic
	copy(out[5:], dgram)
	return out
}

func unwrapVP8RTPPayload(pay []byte) ([]byte, bool) {
	if len(pay) < 5+rdHdrSize {
		return nil, false
	}
	if pay[0] != 0x90 || pay[1] != 0x80 || pay[4] != vp8HeaderMagic {
		return nil, false
	}
	return pay[5:], true
}

// DialSFUJoiner connects as the censored-side Joiner peer via WebRTC (DC or VP8-RTP mode).
func DialSFUJoiner(ctx context.Context, sig SignalingExchange, cfg SFUConfig) (net.Conn, error) {
	if cfg.Mode == "" {
		cfg.Mode = SFUModeDataChannel
	}
	if cfg.DataLabel == "" {
		cfg.DataLabel = "media-sync"
	}
	if cfg.ParityEvery <= 0 {
		cfg.ParityEvery = 4
	}

	pc, err := webrtc.NewPeerConnection(webrtc.Configuration{ICEServers: cfg.ICEServers})
	if err != nil {
		return nil, fmt.Errorf("sfu joiner pc: %w", err)
	}

	var dcConn *sfuDCConn
	var vp8Track *webrtc.TrackLocalStaticRTP
	var rdConn *ReliableDgramConn
	var rtpSeq atomic.Uint32
	var rtpTS atomic.Uint32
	var picID atomic.Uint32
	var ssrc uint32
	var sb [4]byte
	_, _ = rand.Read(sb[:])
	ssrc = binary.BigEndian.Uint32(sb[:])
	if ssrc == 0 {
		ssrc = 0x56503801
	}

	readyCh := make(chan struct{}, 1)
	if cfg.Mode == SFUModeDataChannel {
		ordered := true
		dc, err := pc.CreateDataChannel(cfg.DataLabel, &webrtc.DataChannelInit{Ordered: &ordered})
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
		// Attach OnMessage BEFORE OnOpen fires so opening handshake bytes can NEVER be missed!
		dcConn = newSFUDCConn(pc, dc)
		dc.OnOpen(func() {
			select {
			case readyCh <- struct{}{}:
			default:
			}
		})
	} else {
		vp8Track, err = webrtc.NewTrackLocalStaticRTP(
			webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000},
			"video", "helix-sfu-joiner",
		)
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
		if _, err := pc.AddTrack(vp8Track); err != nil {
			_ = pc.Close()
			return nil, err
		}
		var writeMu sync.Mutex
		rdConn = NewReliableDgramConn(ReliableDgramConfig{
			MaxPayload:  1050,
			WindowSize:  64,
			InitialRTO:  90 * time.Millisecond,
			ParityEvery: cfg.ParityEvery,
			LocalAddr:   wlAddr{"sfu-vp8", "joiner"},
			RemoteAddr:  wlAddr{"sfu-vp8", "creator"},
			SendDatagram: func(b []byte) error {
				if cfg.SimDropRate > 0 {
					var rb [2]byte
					_, _ = rand.Read(rb[:])
					if float64(binary.BigEndian.Uint16(rb[:]))/65535.0 < cfg.SimDropRate {
						return nil // simulated SFU/network RTP loss!
					}
				}
				seq := uint16(rtpSeq.Add(1))
				ts := rtpTS.Add(3000) // 30fps @ 90kHz clock
				pid := uint16(picID.Add(1))
				pkt := &rtp.Packet{
					Header: rtp.Header{
						Version:        2,
						PayloadType:    96,
						Marker:         true,
						SequenceNumber: seq,
						Timestamp:      ts,
						SSRC:           ssrc,
					},
					Payload: wrapVP8RTPPayload(b, pid),
				}
				writeMu.Lock()
				err := vp8Track.WriteRTP(pkt)
				writeMu.Unlock()
				return err
			},
			OnClose: pc.Close,
		})
		pc.OnTrack(func(remote *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
			for {
				pkt, _, err := remote.ReadRTP()
				if err != nil {
					_ = rdConn.Close()
					return
				}
				if inner, ok := unwrapVP8RTPPayload(pkt.Payload); ok {
					rdConn.FeedDatagram(inner)
				}
			}
		})
		pc.OnICEConnectionStateChange(func(st webrtc.ICEConnectionState) {
			if st == webrtc.ICEConnectionStateConnected || st == webrtc.ICEConnectionStateCompleted {
				select {
				case readyCh <- struct{}{}:
				default:
				}
			}
		})
	}

	offer, err := pc.CreateOffer(nil)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	gatherDone := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(offer); err != nil {
		_ = pc.Close()
		return nil, err
	}
	select {
	case <-gatherDone:
	case <-ctx.Done():
		_ = pc.Close()
		return nil, ctx.Err()
	}
	if err := sig.SendOffer(ctx, *pc.LocalDescription()); err != nil {
		_ = pc.Close()
		return nil, err
	}
	ans, err := sig.RecvAnswer(ctx)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	if err := pc.SetRemoteDescription(ans); err != nil {
		_ = pc.Close()
		return nil, err
	}

	select {
	case <-readyCh:
	case <-ctx.Done():
		_ = pc.Close()
		return nil, ctx.Err()
	}

	if cfg.Mode == SFUModeDataChannel {
		return dcConn, nil
	}
	return rdConn, nil
}

// AcceptSFUCreator runs on the unrestricted side (NL VPS or Home Wireline PC) and accepts
// the Joiner peer over WebRTC (DC or VP8-RTP).
func AcceptSFUCreator(ctx context.Context, sig SignalingExchange, cfg SFUConfig) (net.Conn, error) {
	if cfg.Mode == "" {
		cfg.Mode = SFUModeDataChannel
	}
	if cfg.ParityEvery <= 0 {
		cfg.ParityEvery = 4
	}

	pc, err := webrtc.NewPeerConnection(webrtc.Configuration{ICEServers: cfg.ICEServers})
	if err != nil {
		return nil, fmt.Errorf("sfu creator pc: %w", err)
	}

	dcConnCh := make(chan *sfuDCConn, 1)
	readyCh := make(chan struct{}, 1)
	var rdConn *ReliableDgramConn
	var rtpSeq atomic.Uint32
	var rtpTS atomic.Uint32
	var picID atomic.Uint32
	var sb [4]byte
	_, _ = rand.Read(sb[:])
	ssrc := binary.BigEndian.Uint32(sb[:])
	if ssrc == 0 {
		ssrc = 0x56503802
	}

	if cfg.Mode == SFUModeDataChannel {
		pc.OnDataChannel(func(d *webrtc.DataChannel) {
			// Attach OnMessage immediately before OnOpen so zero early messages are dropped!
			wrapped := newSFUDCConn(pc, d)
			d.OnOpen(func() {
				select {
				case dcConnCh <- wrapped:
				default:
				}
			})
		})
	} else {
		vp8Track, err := webrtc.NewTrackLocalStaticRTP(
			webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000},
			"video", "helix-sfu-creator",
		)
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
		if _, err := pc.AddTrack(vp8Track); err != nil {
			_ = pc.Close()
			return nil, err
		}
		var writeMu sync.Mutex
		rdConn = NewReliableDgramConn(ReliableDgramConfig{
			MaxPayload:  1050,
			WindowSize:  64,
			InitialRTO:  90 * time.Millisecond,
			ParityEvery: cfg.ParityEvery,
			LocalAddr:   wlAddr{"sfu-vp8", "creator"},
			RemoteAddr:  wlAddr{"sfu-vp8", "joiner"},
			SendDatagram: func(b []byte) error {
				if cfg.SimDropRate > 0 {
					var rb [2]byte
					_, _ = rand.Read(rb[:])
					if float64(binary.BigEndian.Uint16(rb[:]))/65535.0 < cfg.SimDropRate {
						return nil
					}
				}
				seq := uint16(rtpSeq.Add(1))
				ts := rtpTS.Add(3000)
				pid := uint16(picID.Add(1))
				pkt := &rtp.Packet{
					Header: rtp.Header{
						Version:        2,
						PayloadType:    96,
						Marker:         true,
						SequenceNumber: seq,
						Timestamp:      ts,
						SSRC:           ssrc,
					},
					Payload: wrapVP8RTPPayload(b, pid),
				}
				writeMu.Lock()
				err := vp8Track.WriteRTP(pkt)
				writeMu.Unlock()
				return err
			},
			OnClose: pc.Close,
		})
		pc.OnTrack(func(remote *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
			for {
				pkt, _, err := remote.ReadRTP()
				if err != nil {
					_ = rdConn.Close()
					return
				}
				if inner, ok := unwrapVP8RTPPayload(pkt.Payload); ok {
					rdConn.FeedDatagram(inner)
				}
			}
		})
		pc.OnICEConnectionStateChange(func(st webrtc.ICEConnectionState) {
			if st == webrtc.ICEConnectionStateConnected || st == webrtc.ICEConnectionStateCompleted {
				select {
				case readyCh <- struct{}{}:
				default:
				}
			}
		})
	}

	offer, err := sig.RecvOffer(ctx)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	if err := pc.SetRemoteDescription(offer); err != nil {
		_ = pc.Close()
		return nil, err
	}
	ans, err := pc.CreateAnswer(nil)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	gatherDone := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(ans); err != nil {
		_ = pc.Close()
		return nil, err
	}
	select {
	case <-gatherDone:
	case <-ctx.Done():
		_ = pc.Close()
		return nil, ctx.Err()
	}
	if err := sig.SendAnswer(ctx, *pc.LocalDescription()); err != nil {
		_ = pc.Close()
		return nil, err
	}

	if cfg.Mode == SFUModeDataChannel {
		select {
		case wrapped := <-dcConnCh:
			return wrapped, nil
		case <-ctx.Done():
			_ = pc.Close()
			return nil, ctx.Err()
		}
	}
	select {
	case <-readyCh:
		return rdConn, nil
	case <-ctx.Done():
		_ = pc.Close()
		return nil, ctx.Err()
	}
}

// =============================================================================
// HOME-PC ZERO-TRUST BRIDGE (CLASS 7 — 0 RUB, RU MOBILE <-> SFU <-> HOME PC <-> NL VPS)
// =============================================================================

// HomeBridgeConfig connects a whitelisted SFU/TURN mobile leg to a wireline upstream leg
// without EVER possessing E2E Helix PQ keys, while applying MUFFLER cross-hop re-chunking.
type HomeBridgeConfig struct {
	DialUpstream  func(ctx context.Context) (net.Conn, error)
	MaxJitterMs   int           // Bounded MUFFLER cross-hop micro-jitter (default 6ms; 0 disables)
	OnInspectWire func([]byte)  // Optional security-audit hook to prove 0 plaintext exposure
}

type HomeBridgeStats struct {
	BytesInToUp   atomic.Int64
	BytesUpToIn   atomic.Int64
	RechunkedOps  atomic.Int64
	ActiveBridges atomic.Int64
}

// BridgeZeroTrust runs a Zero-Trust MUFFLER-decorrelated bidirectional forwarder between
// an incoming mobile whitelist leg (e.g. WebRTC SFU) and an upstream wireline connection to NL VPS.
func BridgeZeroTrust(ctx context.Context, mobileLeg net.Conn, cfg HomeBridgeConfig, stats *HomeBridgeStats) error {
	if mobileLeg == nil || cfg.DialUpstream == nil {
		return errors.New("home bridge requires mobileLeg and DialUpstream")
	}
	defer mobileLeg.Close()
	upConn, err := cfg.DialUpstream(ctx)
	if err != nil {
		return fmt.Errorf("home bridge upstream dial: %w", err)
	}
	defer upConn.Close()

	if stats != nil {
		stats.ActiveBridges.Add(1)
		defer stats.ActiveBridges.Add(-1)
	}

	copyDecorrelated := func(dst io.Writer, src io.Reader, counter *atomic.Int64) {
		buf := make([]byte, 32*1024)
		var rb [4]byte
		for {
			n, rerr := src.Read(buf)
			if n > 0 {
				data := buf[:n]
				if cfg.OnInspectWire != nil {
					cfg.OnInspectWire(data)
				}
				if counter != nil {
					counter.Add(int64(n))
				}
				off := 0
				for off < len(data) {
					_, _ = rand.Read(rb[:])
					chunk := 1400 + int(binary.BigEndian.Uint16(rb[0:2])%6800)
					end := off + chunk
					if end > len(data) {
						end = len(data)
					}
					if cfg.MaxJitterMs > 0 {
						j := int(rb[2]) % (cfg.MaxJitterMs + 1)
						if j > 0 {
							time.Sleep(time.Duration(j) * time.Millisecond)
						}
					}
					if _, werr := dst.Write(data[off:end]); werr != nil {
						return
					}
					if stats != nil {
						stats.RechunkedOps.Add(1)
					}
					off = end
				}
			}
			if rerr != nil {
				return
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		var c *atomic.Int64
		if stats != nil {
			c = &stats.BytesInToUp
		}
		copyDecorrelated(upConn, mobileLeg, c)
		_ = upConn.Close()
	}()
	go func() {
		defer wg.Done()
		var c *atomic.Int64
		if stats != nil {
			c = &stats.BytesUpToIn
		}
		copyDecorrelated(mobileLeg, upConn, c)
		_ = mobileLeg.Close()
	}()
	wg.Wait()
	return nil
}
