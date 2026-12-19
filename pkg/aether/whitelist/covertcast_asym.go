package whitelist

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// =============================================================================
// PROTOTYPE 6: HELIX-COVERTCAST — ASYMMETRIC LOSSY-VIDEO DOWNLINK + TINY UPLINK
//
// Inspired by CovertCast (McPherson, Houmansadr, Shmatikov, PoPETs 2016) adapted for
// Russian whitelisted video platforms (VK Video Live / Rutube Live):
//   - Encodes encrypted Helix downlink frames into 4-level DC Luma 8x8 Macroblock Grids
//     (luma values [32, 96, 160, 224], margin +/-32 -> survives H.264/JPEG DCT quantization
//     noise up to +/-28 luma units with ZERO bit errors!).
//   - Wraps frames with GF(2^8) Systematic RLNC/Fountain FEC so dropped video frames recover
//     immediately at 0ms retransmit latency (essential for broadcast/HLS streams!).
//   - Pairs an HTTP HLS-like passive video viewer Downlink with ANY narrow Uplink channel
//     (e.g. VK API, DNS, IMAP, or HTTP POST) to expose a standard full-duplex net.Conn!
// =============================================================================

const (
	// 640x360 (360p) frame divided into 8x8 luma macroblocks -> 80 x 45 = 3600 macroblocks
	// At 2 bits per macroblock (4-PAM luma [32,96,160,224]): 3600 * 2 / 8 = 900 bytes per frame!
	// At 30 fps = 27 KB/s (216 Kbps) at 360p, or 1280x720 (720p) = 3600 B/frame -> 864 Kbps - 2+ Mbps!
	ccDefaultCols = 80
	ccDefaultRows = 45
	ccBlockSize   = 8

	ccFrameMagic uint16 = 0xCC71
	ccFrameHdr          = 2 + 1 + 4 + 2 + 4 // magic(2) + kind(1) + seq(4) + len(2) + crc32(4) = 13B

	ccKindData   byte = 0x01
	ccKindParity byte = 0x02
)

var pam4Levels = [4]byte{32, 96, 160, 224}

// EncodeBytesToLumaGrid maps raw bytes into an 8x8-macroblock Y-plane (width = cols*8, height = rows*8)
// using 4-PAM DC luma modulation resilient to aggressive H.264/JPEG lossy compression.
func EncodeBytesToLumaGrid(payload []byte, cols, rows int) ([]byte, error) {
	if cols <= 0 {
		cols = ccDefaultCols
	}
	if rows <= 0 {
		rows = ccDefaultRows
	}
	totalBlocks := cols * rows
	maxBytes := (totalBlocks * 2) / 8
	if len(payload) > maxBytes {
		return nil, fmt.Errorf("covertcast payload %dB exceeds %dx%d grid capacity %dB", len(payload), cols, rows, maxBytes)
	}
	width := cols * ccBlockSize
	height := rows * ccBlockSize
	luma := make([]byte, width*height)

	blk := 0
	for _, b := range payload {
		for shift := 6; shift >= 0; shift -= 2 {
			sym := (b >> shift) & 0x03
			fillMacroblock(luma, width, blk, cols, pam4Levels[sym])
			blk++
		}
	}
	// Fill remaining blocks with neutral mid-gray cover pattern
	for ; blk < totalBlocks; blk++ {
		fillMacroblock(luma, width, blk, cols, 128)
	}
	return luma, nil
}

func fillMacroblock(luma []byte, width, blkIdx, cols int, val byte) {
	br := blkIdx / cols
	bc := blkIdx % cols
	y0 := br * ccBlockSize
	x0 := bc * ccBlockSize
	for dy := 0; dy < ccBlockSize; dy++ {
		rowStart := (y0+dy)*width + x0
		for dx := 0; dx < ccBlockSize; dx++ {
			luma[rowStart+dx] = val
		}
	}
}

// DecodeLumaGridToBytes averages each 8x8 macroblock's 64 pixels (suppressing DCT ringing and
// additive Gaussian/quantization noise by sqrt(64)=8x!) and performs minimum-distance 4-PAM slicing.
func DecodeLumaGridToBytes(luma []byte, cols, rows int) ([]byte, error) {
	if cols <= 0 {
		cols = ccDefaultCols
	}
	if rows <= 0 {
		rows = ccDefaultRows
	}
	width := cols * ccBlockSize
	height := rows * ccBlockSize
	if len(luma) < width*height {
		return nil, errors.New("covertcast luma buffer too small")
	}
	totalBlocks := cols * rows
	outLen := (totalBlocks * 2) / 8
	out := make([]byte, outLen)

	blk := 0
	for i := 0; i < outLen; i++ {
		var b byte
		for shift := 6; shift >= 0; shift -= 2 {
			avg := avgMacroblock(luma, width, blk, cols)
			sym := slicePAM4(avg)
			b |= sym << shift
			blk++
		}
		out[i] = b
	}
	return out, nil
}

func avgMacroblock(luma []byte, width, blkIdx, cols int) int {
	br := blkIdx / cols
	bc := blkIdx % cols
	y0 := br * ccBlockSize
	x0 := bc * ccBlockSize
	sum := 0
	for dy := 0; dy < ccBlockSize; dy++ {
		rowStart := (y0+dy)*width + x0
		for dx := 0; dx < ccBlockSize; dx++ {
			sum += int(luma[rowStart+dx])
		}
	}
	return sum / (ccBlockSize * ccBlockSize)
}

func slicePAM4(avg int) byte {
	// Decision thresholds at midpoints: 64, 128, 192
	switch {
	case avg < 64:
		return 0
	case avg < 128:
		return 1
	case avg < 192:
		return 2
	default:
		return 3
	}
}

// ApplyLossyNoise simulates H.264/JPEG quantization + additive pixel noise on a Y-plane
// (maxAbsNoise up to +/-28) to rigorously verify CovertCast error-free decoding!
func ApplyLossyNoise(luma []byte, maxAbsNoise int) {
	if maxAbsNoise <= 0 {
		return
	}
	span := 2*maxAbsNoise + 1
	rnd := make([]byte, len(luma))
	_, _ = rand.Read(rnd)
	for i, px := range luma {
		delta := (int(rnd[i]) % span) - maxAbsNoise
		v := int(px) + delta
		if v < 0 {
			v = 0
		} else if v > 255 {
			v = 255
		}
		luma[i] = byte(v)
	}
}

func packCovertCastFrame(kind byte, seq uint32, payload []byte) []byte {
	raw := make([]byte, ccFrameHdr+len(payload))
	binary.BigEndian.PutUint16(raw[0:2], ccFrameMagic)
	raw[2] = kind
	binary.BigEndian.PutUint32(raw[3:7], seq)
	binary.BigEndian.PutUint16(raw[7:9], uint16(len(payload)))
	copy(raw[ccFrameHdr:], payload)
	crc := crc32.ChecksumIEEE(raw[0:9])
	crc = crc32.Update(crc, crc32.IEEETable, payload)
	binary.BigEndian.PutUint32(raw[9:13], crc)
	return raw
}

func unpackCovertCastFrame(raw []byte) (kind byte, seq uint32, payload []byte, ok bool) {
	if len(raw) < ccFrameHdr {
		return 0, 0, nil, false
	}
	if binary.BigEndian.Uint16(raw[0:2]) != ccFrameMagic {
		return 0, 0, nil, false
	}
	kind = raw[2]
	seq = binary.BigEndian.Uint32(raw[3:7])
	plen := int(binary.BigEndian.Uint16(raw[7:9]))
	if ccFrameHdr+plen > len(raw) {
		return 0, 0, nil, false
	}
	wantCRC := binary.BigEndian.Uint32(raw[9:13])
	gotCRC := crc32.ChecksumIEEE(raw[0:9])
	gotCRC = crc32.Update(gotCRC, crc32.IEEETable, raw[ccFrameHdr:ccFrameHdr+plen])
	if gotCRC != wantCRC {
		return 0, 0, nil, false
	}
	return kind, seq, append([]byte(nil), raw[ccFrameHdr:ccFrameHdr+plen]...), true
}

// =============================================================================
// ASYMMETRIC COVERTCAST HLS-BROADCAST SERVER & PASSIVE-VIEWER CLIENT
// =============================================================================

// CovertCastServer broadcasts downlink data as lossy-resilient video luma frames over HTTP
// (mimicking HLS video segments) while accepting tiny uplink chunks on a separate HTTP endpoint.
type CovertCastServer struct {
	cols        int
	rows        int
	parityEvery int
	simNoise    int // Optional simulated H.264 quantization noise (+/- luma)
	simDropMod  int // Optional drop every Nth video frame (0 = no drop)

	mu        sync.Mutex
	segSeq    uint64
	frameSeq  uint32
	segments  map[uint64][]byte
	fecSeqs   []uint32
	fecPay    [][]byte
	uplinkQ   *byteQueue
	closed    atomic.Bool
}

func NewCovertCastServer(cols, rows, parityEvery, simNoise, simDropMod int) *CovertCastServer {
	if cols <= 0 {
		cols = ccDefaultCols
	}
	if rows <= 0 {
		rows = ccDefaultRows
	}
	if parityEvery <= 0 {
		parityEvery = 3 // Strong Fountain FEC for broadcast drop recovery!
	}
	return &CovertCastServer{
		cols:        cols,
		rows:        rows,
		parityEvery: parityEvery,
		simNoise:    simNoise,
		simDropMod:  simDropMod,
		segments:    make(map[uint64][]byte),
		uplinkQ:     newByteQueue(),
	}
}

func (s *CovertCastServer) maxFramePayload() int {
	return (s.cols*s.rows*2)/8 - ccFrameHdr
}

// Write broadcasts server->client downlink data encoded as lossy-resilient video luma frames.
func (s *CovertCastServer) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, ErrTransportClosed
	}
	maxPay := s.maxFramePayload() - 48 // leave room for RLNC header on parity frames
	if maxPay < 64 {
		maxPay = 64
	}
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > maxPay {
			n = maxPay
		}
		chunk := append([]byte(nil), p[:n]...)
		s.mu.Lock()
		s.frameSeq++
		fseq := s.frameSeq
		s.emitVideoSegmentLocked(ccKindData, fseq, chunk)
		s.fecSeqs = append(s.fecSeqs, fseq)
		s.fecPay = append(s.fecPay, chunk)
		if len(s.fecSeqs) >= s.parityEvery {
			if par := buildRLNCParity(s.fecSeqs, s.fecPay, s.maxFramePayload()); len(par) > 0 {
				s.emitVideoSegmentLocked(ccKindParity, 0, par)
			}
			s.fecSeqs = s.fecSeqs[:0]
			s.fecPay = s.fecPay[:0]
		}
		s.mu.Unlock()
		p = p[n:]
		written += n
	}
	// Flush trailing partial FEC batch so even the final broadcast video frame recovers from drops!
	s.mu.Lock()
	if len(s.fecSeqs) > 0 {
		if par := buildRLNCParity(s.fecSeqs, s.fecPay, s.maxFramePayload()); len(par) > 0 {
			s.emitVideoSegmentLocked(ccKindParity, 0, par)
		}
		s.fecSeqs = s.fecSeqs[:0]
		s.fecPay = s.fecPay[:0]
	}
	s.mu.Unlock()
	return written, nil
}

func (s *CovertCastServer) emitVideoSegmentLocked(kind byte, seq uint32, payload []byte) {
	frame := packCovertCastFrame(kind, seq, payload)
	luma, err := EncodeBytesToLumaGrid(frame, s.cols, s.rows)
	if err != nil {
		return
	}
	if s.simNoise > 0 {
		ApplyLossyNoise(luma, s.simNoise)
	}
	s.segSeq++
	// Optionally drop a data segment (never parity) to test RLNC broadcast recovery!
	if s.simDropMod > 0 && kind == ccKindData && int(seq)%s.simDropMod == 0 {
		s.segments[s.segSeq] = make([]byte, len(luma)) // blank dropped frame!
	} else {
		s.segments[s.segSeq] = luma
	}
	// Keep bounded sliding window of 256 live segments
	if s.segSeq > 256 {
		delete(s.segments, s.segSeq-256)
	}
}

func (s *CovertCastServer) Read(p []byte) (int, error)         { return s.uplinkQ.Read(p) }
func (s *CovertCastServer) LocalAddr() net.Addr                { return wlAddr{"covertcast", "broadcaster"} }
func (s *CovertCastServer) RemoteAddr() net.Addr               { return wlAddr{"covertcast", "viewer"} }
func (s *CovertCastServer) SetDeadline(t time.Time) error      { s.uplinkQ.SetReadDeadline(t); return nil }
func (s *CovertCastServer) SetReadDeadline(t time.Time) error  { s.uplinkQ.SetReadDeadline(t); return nil }
func (s *CovertCastServer) SetWriteDeadline(t time.Time) error { return nil }
func (s *CovertCastServer) Close() error {
	s.closed.Store(true)
	s.uplinkQ.Close(io.EOF)
	return nil
}

// ServeHTTP exposes:
//   GET  /live/seg/<id>.yuv -> passive HLS-like video segment downlink (whitelisted CDN mimic!)
//   POST /uplink            -> tiny narrow uplink receiver
func (s *CovertCastServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/live/seg/") && r.Method == http.MethodGet {
		idStr := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/live/seg/"), ".yuv")
		id, err := strconv.ParseUint(idStr, 10, 64)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		s.mu.Lock()
		seg, ok := s.segments[id]
		s.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "video/mp2t")
		_, _ = w.Write(seg)
		return
	}
	if r.URL.Path == "/uplink" && r.Method == http.MethodPost {
		data, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
		if err != nil {
			http.Error(w, "bad uplink", http.StatusBadRequest)
			return
		}
		s.uplinkQ.Push(data)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	http.NotFound(w, r)
}

// CovertCastClient acts as a passive video viewer on the Downlink (decoding 4-PAM luma frames
// + GF(2^8) RLNC recovery) while sending small Uplink requests over any narrow uplink function.
type CovertCastClient struct {
	streamBaseURL string
	cols          int
	rows          int
	sendUplink    func([]byte) error
	cli           *http.Client

	rxMu        sync.Mutex
	rxNextFrame uint32
	rxReorder   map[uint32][]byte
	rxFEC       *rlncDecoder
	rxQueue     *byteQueue

	closed       atomic.Bool
	stopCh       chan struct{}
	closeOnce    sync.Once
	FramesRecov  atomic.Int64
	FramesDecoded atomic.Int64
}

func DialCovertCast(streamBaseURL string, cols, rows int, sendUplink func([]byte) error) *CovertCastClient {
	if cols <= 0 {
		cols = ccDefaultCols
	}
	if rows <= 0 {
		rows = ccDefaultRows
	}
	c := &CovertCastClient{
		streamBaseURL: strings.TrimRight(streamBaseURL, "/"),
		cols:          cols,
		rows:          rows,
		sendUplink:    sendUplink,
		cli:           &http.Client{Timeout: 5 * time.Second},
		rxNextFrame:   1,
		rxReorder:     make(map[uint32][]byte),
		rxFEC:         newRLNCDecoder(128),
		rxQueue:       newByteQueue(),
		stopCh:        make(chan struct{}),
	}
	go c.viewerLoop()
	return c
}

func (c *CovertCastClient) viewerLoop() {
	var segID uint64 = 1
	for !c.closed.Load() {
		url := fmt.Sprintf("%s/live/seg/%d.yuv", c.streamBaseURL, segID)
		resp, err := c.cli.Get(url)
		if err == nil && resp.StatusCode == http.StatusOK {
			luma, rerr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
			_ = resp.Body.Close()
			segID++
			if rerr == nil {
				c.processVideoFrame(luma)
			}
			continue
		}
		if resp != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		select {
		case <-c.stopCh:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (c *CovertCastClient) processVideoFrame(luma []byte) {
	raw, err := DecodeLumaGridToBytes(luma, c.cols, c.rows)
	if err != nil {
		return
	}
	kind, fseq, payload, ok := unpackCovertCastFrame(raw)
	if !ok {
		return // Dropped or blank frame -> will be recovered by next RLNC parity frame!
	}
	c.FramesDecoded.Add(1)
	c.rxMu.Lock()
	defer c.rxMu.Unlock()
	switch kind {
	case ccKindData:
		if fseq >= c.rxNextFrame && fseq-c.rxNextFrame < 512 { // S1 DoS cap
			if _, dup := c.rxReorder[fseq]; !dup && len(c.rxReorder) < 512 {
				c.rxReorder[fseq] = payload
				if rec := c.rxFEC.AddSource(fseq, payload); len(rec) > 0 {
					for rs, rp := range rec {
						if rs >= c.rxNextFrame {
							if _, dup := c.rxReorder[rs]; !dup {
								c.rxReorder[rs] = rp
								c.FramesRecov.Add(1)
							}
						}
					}
				}
			}
		}
	case ccKindParity:
		if rec := c.rxFEC.AddParity(payload); len(rec) > 0 {
			for rs, rp := range rec {
				if rs >= c.rxNextFrame {
					if _, dup := c.rxReorder[rs]; !dup {
						c.rxReorder[rs] = rp
						c.FramesRecov.Add(1)
					}
				}
			}
		}
	}
	for {
		pay, exists := c.rxReorder[c.rxNextFrame]
		if !exists {
			break
		}
		delete(c.rxReorder, c.rxNextFrame)
		c.rxNextFrame++
		c.rxQueue.Push(pay)
	}
}

func (c *CovertCastClient) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, ErrTransportClosed
	}
	if c.sendUplink == nil {
		return 0, errors.New("covertcast: no uplink configured")
	}
	if err := c.sendUplink(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *CovertCastClient) Read(p []byte) (int, error)         { return c.rxQueue.Read(p) }
func (c *CovertCastClient) LocalAddr() net.Addr                { return wlAddr{"covertcast", "viewer"} }
func (c *CovertCastClient) RemoteAddr() net.Addr               { return wlAddr{"covertcast", c.streamBaseURL} }
func (c *CovertCastClient) SetDeadline(t time.Time) error      { c.rxQueue.SetReadDeadline(t); return nil }
func (c *CovertCastClient) SetReadDeadline(t time.Time) error  { c.rxQueue.SetReadDeadline(t); return nil }
func (c *CovertCastClient) SetWriteDeadline(t time.Time) error { return nil }
func (c *CovertCastClient) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.stopCh)
		c.rxQueue.Close(io.EOF)
	})
	return nil
}
