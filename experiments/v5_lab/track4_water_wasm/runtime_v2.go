package waterv2

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

// WATER v2: Signed Hot-Swappable WebAssembly Transport Runtime (pure-Go wazero)
//
// Supports BOTH:
//   - Go 1.26 wasip1 WATM reactors (-buildmode=c-shared, _initialize + WASI imports)
//   - Ultra-compact (<1 KB) raw WebAssembly 1.0 MVP modules (zero WASI imports, zero _initialize)
//
// Security:
//   - Ed25519 domain-separated signature over canonical ModuleManifest JSON
//   - SHA-256 commitment over exact raw .wasm bytecode + length check + monotonic epoch enforcement
//
// Zero-Downtime Mid-Connection Hot-Swap:
//   - In-band chunked transfer of gzip-compressed SignedBundle interleaved with live data frames
//   - Non-blocking background verification, wazero compilation, and TX/RX pre-instantiation
//   - Atomic per-direction epoch boundary flip via MSG_EPOCH_FLIP / MSG_EPOCH_FLIP_ACK with
//     sub-millisecond lock duration, zero dropped frames, and zero corrupted bytes.

const (
	SigDomain       = "WATER-V2-WATM-SIG-V1\x00"
	WATMBufSize     = 32768
	MaxWasmDecomp   = 8 * 1024 * 1024
	SwapChunkSize   = 12000
	wasmErrSentinel = uint32(0xFFFFFFFF)
)

var (
	ErrBadSignature     = errors.New("waterv2: invalid Ed25519 signature")
	ErrEpochRollback    = errors.New("waterv2: epoch rollback rejected")
	ErrWasmSizeMismatch = errors.New("waterv2: wasm byte size mismatch")
	ErrWasmHashMismatch = errors.New("waterv2: wasm SHA-256 hash mismatch")
	ErrBadManifest      = errors.New("waterv2: malformed manifest JSON")
	ErrBadWireBundle    = errors.New("waterv2: malformed wire bundle")
)

type ModuleManifest struct {
	ModuleID   string `json:"module_id"`
	Version    uint32 `json:"version"`
	Epoch      uint32 `json:"epoch"`
	ABI        string `json:"abi"`
	WasmSHA256 string `json:"wasm_sha256"`
	WasmSize   int    `json:"wasm_size"`
	IssuedAt   int64  `json:"issued_at"`
}

type SignedBundle struct {
	ManifestJSON []byte
	Signature    []byte
	WasmBytes    []byte
}

func domainSignPayload(manifestJSON []byte) []byte {
	msg := make([]byte, len(SigDomain)+len(manifestJSON))
	copy(msg, SigDomain)
	copy(msg[len(SigDomain):], manifestJSON)
	return msg
}

// SignModule signs a WATM binary into a cryptographically verifiable SignedBundle.
func SignModule(priv ed25519.PrivateKey, moduleID string, epoch uint32, abi string, wasmBytes []byte) (*SignedBundle, error) {
	sum := sha256.Sum256(wasmBytes)
	m := ModuleManifest{
		ModuleID:   moduleID,
		Version:    2,
		Epoch:      epoch,
		ABI:        abi,
		WasmSHA256: hex.EncodeToString(sum[:]),
		WasmSize:   len(wasmBytes),
		IssuedAt:   time.Now().Unix(),
	}
	manifestJSON, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, domainSignPayload(manifestJSON))
	wasmCopy := append([]byte(nil), wasmBytes...)
	return &SignedBundle{
		ManifestJSON: manifestJSON,
		Signature:    sig,
		WasmBytes:    wasmCopy,
	}, nil
}

// VerifyBundle verifies Ed25519 signature, manifest integrity, monotonic epoch, and SHA-256 of raw .wasm bytes.
func VerifyBundle(pub ed25519.PublicKey, bundle *SignedBundle, minEpoch uint32) (*ModuleManifest, error) {
	if bundle == nil || len(bundle.Signature) != ed25519.SignatureSize || len(bundle.ManifestJSON) == 0 {
		return nil, ErrBadSignature
	}
	if !ed25519.Verify(pub, domainSignPayload(bundle.ManifestJSON), bundle.Signature) {
		return nil, ErrBadSignature
	}
	var m ModuleManifest
	if err := json.Unmarshal(bundle.ManifestJSON, &m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadManifest, err)
	}
	if m.Epoch < minEpoch {
		return nil, fmt.Errorf("%w: got %d, want >= %d", ErrEpochRollback, m.Epoch, minEpoch)
	}
	if len(bundle.WasmBytes) != m.WasmSize {
		return nil, fmt.Errorf("%w: got %d, manifest %d", ErrWasmSizeMismatch, len(bundle.WasmBytes), m.WasmSize)
	}
	expectedHash, err := hex.DecodeString(m.WasmSHA256)
	if err != nil || len(expectedHash) != sha256.Size {
		return nil, ErrBadManifest
	}
	actualHash := sha256.Sum256(bundle.WasmBytes)
	if subtle.ConstantTimeCompare(actualHash[:], expectedHash) != 1 {
		return nil, ErrWasmHashMismatch
	}
	return &m, nil
}

// GzipBytes compresses data at BestCompression for wire transfer measurement.
func GzipBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(data); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncodeBundleWire packs a SignedBundle for in-band transfer using gzip-compressed WasmBytes.
// Format: [4B manifestLen][manifestJSON][64B signature][4B gzWasmLen][gzWasmBytes]
func EncodeBundleWire(bundle *SignedBundle) ([]byte, error) {
	if bundle == nil || len(bundle.Signature) != ed25519.SignatureSize {
		return nil, ErrBadWireBundle
	}
	gzWasm, err := GzipBytes(bundle.WasmBytes)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 4+len(bundle.ManifestJSON)+ed25519.SignatureSize+4+len(gzWasm))
	pos := 0
	binary.BigEndian.PutUint32(out[pos:pos+4], uint32(len(bundle.ManifestJSON)))
	pos += 4
	copy(out[pos:], bundle.ManifestJSON)
	pos += len(bundle.ManifestJSON)
	copy(out[pos:], bundle.Signature)
	pos += ed25519.SignatureSize
	binary.BigEndian.PutUint32(out[pos:pos+4], uint32(len(gzWasm)))
	pos += 4
	copy(out[pos:], gzWasm)
	return out, nil
}

// DecodeBundleWire unpacks and decompresses an in-band SignedBundle wire payload.
func DecodeBundleWire(wire []byte) (*SignedBundle, error) {
	if len(wire) < 4+ed25519.SignatureSize+4 {
		return nil, ErrBadWireBundle
	}
	pos := 0
	mLen := int(binary.BigEndian.Uint32(wire[pos : pos+4]))
	pos += 4
	if mLen <= 0 || mLen > 65536 || pos+mLen+ed25519.SignatureSize+4 > len(wire) {
		return nil, ErrBadWireBundle
	}
	manifestJSON := append([]byte(nil), wire[pos:pos+mLen]...)
	pos += mLen
	sig := append([]byte(nil), wire[pos:pos+ed25519.SignatureSize]...)
	pos += ed25519.SignatureSize
	gzLen := int(binary.BigEndian.Uint32(wire[pos : pos+4]))
	pos += 4
	if gzLen <= 0 || pos+gzLen != len(wire) {
		return nil, ErrBadWireBundle
	}
	zr, err := gzip.NewReader(bytes.NewReader(wire[pos : pos+gzLen]))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadWireBundle, err)
	}
	defer zr.Close()
	wasmBytes, err := io.ReadAll(io.LimitReader(zr, MaxWasmDecomp+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadWireBundle, err)
	}
	if len(wasmBytes) > MaxWasmDecomp {
		return nil, ErrBadWireBundle
	}
	return &SignedBundle{
		ManifestJSON: manifestJSON,
		Signature:    sig,
		WasmBytes:    wasmBytes,
	}, nil
}

// =============================================================================
// Dual-Mode wazero Runtime (Go wasip1 + Raw WebAssembly 1.0 MVP)
// =============================================================================

type RuntimeMode int

const (
	ModeCompiler RuntimeMode = iota
	ModeInterpreter
)

func (m RuntimeMode) String() string {
	if m == ModeInterpreter {
		return "interpreter"
	}
	return "compiler"
}

type RuntimeV2 struct {
	rt     wazero.Runtime
	mode   RuntimeMode
	pubKey ed25519.PublicKey
	mu     sync.Mutex
}

func NewRuntimeV2(ctx context.Context, pubKey ed25519.PublicKey, mode RuntimeMode) (*RuntimeV2, error) {
	var cfg wazero.RuntimeConfig
	if mode == ModeInterpreter {
		cfg = wazero.NewRuntimeConfigInterpreter()
	} else {
		cfg = wazero.NewRuntimeConfigCompiler()
	}
	rt := wazero.NewRuntimeWithConfig(ctx, cfg)
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("instantiate wasip1: %w", err)
	}
	return &RuntimeV2{
		rt:     rt,
		mode:   mode,
		pubKey: pubKey,
	}, nil
}

func (r *RuntimeV2) Close(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rt.Close(ctx)
}

type CompiledWATM struct {
	Manifest    ModuleManifest
	Compiled    wazero.CompiledModule
	HasWASIInit bool
	VerifyDur   time.Duration
	CompileDur  time.Duration
}

// VerifyAndCompile cryptographically verifies a SignedBundle and compiles the WASM module.
func (r *RuntimeV2) VerifyAndCompile(ctx context.Context, bundle *SignedBundle, minEpoch uint32) (*CompiledWATM, error) {
	vStart := MonoNow()
	manifest, err := VerifyBundle(r.pubKey, bundle, minEpoch)
	vDur := MonoSince(vStart)
	if err != nil {
		return nil, err
	}

	cStart := MonoNow()
	compiled, err := r.rt.CompileModule(ctx, bundle.WasmBytes)
	cDur := MonoSince(cStart)
	if err != nil {
		return nil, fmt.Errorf("compile watm %s: %w", manifest.ModuleID, err)
	}

	exports := compiled.ExportedFunctions()
	_, hasInit := exports["_initialize"]

	return &CompiledWATM{
		Manifest:    *manifest,
		Compiled:    compiled,
		HasWASIInit: hasInit,
		VerifyDur:   vDur,
		CompileDur:  cDur,
	}, nil
}

// CompileUnsigned compiles raw .wasm bytes without signature checking (for baseline benchmarks like watm/morph_tls.wasm).
func (r *RuntimeV2) CompileUnsigned(ctx context.Context, moduleID string, wasmBytes []byte) (*CompiledWATM, error) {
	cStart := MonoNow()
	compiled, err := r.rt.CompileModule(ctx, wasmBytes)
	cDur := MonoSince(cStart)
	if err != nil {
		return nil, fmt.Errorf("compile %s: %w", moduleID, err)
	}
	exports := compiled.ExportedFunctions()
	_, hasInit := exports["_initialize"]
	abi := "raw_mvp"
	if hasInit {
		abi = "wasip1"
	}
	return &CompiledWATM{
		Manifest:    ModuleManifest{ModuleID: moduleID, ABI: abi, WasmSize: len(wasmBytes)},
		Compiled:    compiled,
		HasWASIInit: hasInit,
		CompileDur:  cDur,
	}, nil
}

type WATMInstance struct {
	mod        api.Module
	mem        api.Memory
	fnAlloc    api.Function
	fnFrameLen api.Function
	fnEncode   api.Function
	fnDecode   api.Function
	inPtr      uint32
	outPtr     uint32
	ModuleID   string
	Epoch      uint32
	ABI        string
	InstDur    time.Duration
}

// Instantiate creates an isolated WATM instance with pre-allocated linear memory scratch buffers.
func (r *RuntimeV2) Instantiate(ctx context.Context, cw *CompiledWATM) (*WATMInstance, error) {
	t0 := MonoNow()
	cfg := wazero.NewModuleConfig().WithName("")
	if cw.HasWASIInit {
		cfg = cfg.WithStartFunctions("_initialize")
	} else {
		cfg = cfg.WithStartFunctions()
	}

	mod, err := r.rt.InstantiateModule(ctx, cw.Compiled, cfg)
	if err != nil {
		return nil, fmt.Errorf("instantiate %s: %w", cw.Manifest.ModuleID, err)
	}
	fnAlloc := mod.ExportedFunction("alloc")
	fnFrameLen := mod.ExportedFunction("frame_len")
	fnEncode := mod.ExportedFunction("encode")
	fnDecode := mod.ExportedFunction("decode")
	if fnAlloc == nil || fnEncode == nil || fnDecode == nil || mod.Memory() == nil {
		_ = mod.Close(ctx)
		return nil, fmt.Errorf("watm %s missing required ABI exports", cw.Manifest.ModuleID)
	}

	resIn, err := fnAlloc.Call(ctx, WATMBufSize)
	if err != nil {
		_ = mod.Close(ctx)
		return nil, fmt.Errorf("watm alloc in: %w", err)
	}
	resOut, err := fnAlloc.Call(ctx, WATMBufSize)
	if err != nil {
		_ = mod.Close(ctx)
		return nil, fmt.Errorf("watm alloc out: %w", err)
	}
	instDur := MonoSince(t0)

	return &WATMInstance{
		mod:        mod,
		mem:        mod.Memory(),
		fnAlloc:    fnAlloc,
		fnFrameLen: fnFrameLen,
		fnEncode:   fnEncode,
		fnDecode:   fnDecode,
		inPtr:      uint32(resIn[0]),
		outPtr:     uint32(resOut[0]),
		ModuleID:   cw.Manifest.ModuleID,
		Epoch:      cw.Manifest.Epoch,
		ABI:        cw.Manifest.ABI,
		InstDur:    instDur,
	}, nil
}

func (w *WATMInstance) Close(ctx context.Context) error {
	if w == nil || w.mod == nil {
		return nil
	}
	return w.mod.Close(ctx)
}

func (w *WATMInstance) FrameLen(ctx context.Context, hdr []byte) (uint32, error) {
	if w.fnFrameLen == nil {
		if len(hdr) < 5 {
			return 0, fmt.Errorf("header too short")
		}
		return uint32(binary.BigEndian.Uint16(hdr[3:5])) + 5, nil
	}
	if !w.mem.Write(w.inPtr, hdr) {
		return 0, fmt.Errorf("wasm mem write failed")
	}
	res, err := w.fnFrameLen.Call(ctx, uint64(w.inPtr), uint64(len(hdr)))
	if err != nil {
		return 0, err
	}
	return uint32(res[0]), nil
}

func (w *WATMInstance) EncodeInto(ctx context.Context, plain []byte, seq uint32, dst []byte) ([]byte, error) {
	if len(plain) > 0 {
		if !w.mem.Write(w.inPtr, plain) {
			return nil, fmt.Errorf("wasm encode mem write failed")
		}
	}
	res, err := w.fnEncode.Call(ctx, uint64(w.inPtr), uint64(len(plain)), uint64(w.outPtr), uint64(seq))
	if err != nil {
		return nil, err
	}
	outLen := uint32(res[0])
	if outLen == wasmErrSentinel || outLen > WATMBufSize {
		return nil, fmt.Errorf("watm encode error: 0x%x", outLen)
	}
	view, ok := w.mem.Read(w.outPtr, outLen)
	if !ok {
		return nil, fmt.Errorf("wasm encode mem read failed")
	}
	if cap(dst) < int(outLen) {
		dst = make([]byte, outLen)
	} else {
		dst = dst[:outLen]
	}
	copy(dst, view)
	return dst, nil
}

func (w *WATMInstance) Encode(ctx context.Context, plain []byte, seq uint32) ([]byte, error) {
	return w.EncodeInto(ctx, plain, seq, nil)
}

func (w *WATMInstance) DecodeInto(ctx context.Context, wire []byte, seq uint32, dst []byte) ([]byte, error) {
	if !w.mem.Write(w.inPtr, wire) {
		return nil, fmt.Errorf("wasm decode mem write failed")
	}
	res, err := w.fnDecode.Call(ctx, uint64(w.inPtr), uint64(len(wire)), uint64(w.outPtr), uint64(seq))
	if err != nil {
		return nil, err
	}
	outLen := uint32(res[0])
	if outLen == wasmErrSentinel || outLen > WATMBufSize {
		return nil, fmt.Errorf("watm decode rejected frame (seq=%d, inLen=%d)", seq, len(wire))
	}
	if outLen == 0 {
		return dst[:0], nil
	}
	view, ok := w.mem.Read(w.outPtr, outLen)
	if !ok {
		return nil, fmt.Errorf("wasm decode mem read failed")
	}
	if cap(dst) < int(outLen) {
		dst = make([]byte, outLen)
	} else {
		dst = dst[:outLen]
	}
	copy(dst, view)
	return dst, nil
}

func (w *WATMInstance) Decode(ctx context.Context, wire []byte, seq uint32) ([]byte, error) {
	return w.DecodeInto(ctx, wire, seq, nil)
}

// =============================================================================
// Zero-Downtime Mid-Connection Epoch Hot-Swap Transport (HotSwapConn)
// =============================================================================

const (
	msgData         byte = 0x01
	msgSwapChunk    byte = 0x02
	msgSwapReady    byte = 0x03
	msgEpochFlip    byte = 0x04
	msgEpochFlipAck byte = 0x05
	msgSwapReject   byte = 0x06
)

type DataFrame struct {
	Epoch      uint32
	ModuleID   string
	WireHdr    [16]byte
	WireLen    int
	Payload    []byte
	RecvTime   time.Time
	RecvMonoNs int64
}

type SwapEvent struct {
	FromModule           string  `json:"from_module"`
	ToModule             string  `json:"to_module"`
	FromEpoch            uint32  `json:"from_epoch"`
	ToEpoch              uint32  `json:"to_epoch"`
	WireBundleBytes      int     `json:"wire_bundle_bytes"`
	Chunks               int     `json:"chunks"`
	VerifyUs             float64 `json:"verify_us"`
	BgCompileMs          float64 `json:"bg_compile_ms"`
	BgInstantiateUs      float64 `json:"bg_instantiate_us"`
	TotalBgPrepMs        float64 `json:"total_bg_prep_ms"`
	TxFlipLockUs         float64 `json:"tx_flip_lock_us"`
	RxFlipLockUs         float64 `json:"rx_flip_lock_us"`
	FlippedAtRxDataCount int64   `json:"flipped_at_rx_data_count"`
	FlippedAtTxDataCount int64   `json:"flipped_at_tx_data_count"`
}

type preparedEpoch struct {
	cw              *CompiledWATM
	txInst          *WATMInstance
	rxInst          *WATMInstance
	wireBundleBytes int
	chunks          int
	bgPrepDur       time.Duration
	instDur         time.Duration
	doneCh          chan error
}

type chunkAssembly struct {
	total    int
	received int
	parts    [][]byte
}

type HotSwapConn struct {
	raw     net.Conn
	rt      *RuntimeV2
	ctx     context.Context
	cancel  context.CancelFunc
	isServ  bool
	rxCh    chan DataFrame
	errCh   chan error
	closed  atomic.Bool
	wg      sync.WaitGroup

	// TX direction (guarded exclusively by txMu)
	txMu        sync.Mutex
	txInst      *WATMInstance
	txEpoch     uint32
	txSeq       uint32
	txDataCount atomic.Int64
	txWireBuf   []byte

	// RX direction (owned exclusively by rxLoop goroutine)
	rxInst      *WATMInstance
	rxEpoch     uint32
	rxSeq       uint32
	rxDataCount atomic.Int64
	rxPlainBuf  []byte

	// Staged epochs & telemetry
	stagedMu   sync.Mutex
	staged     map[uint32]*preparedEpoch
	assembling map[uint32]*chunkAssembly
	events     []SwapEvent
	eventIdx   map[uint32]int

	// Retired instances queued for clean close
	retireMu sync.Mutex
	retired  []*WATMInstance
}

func NewHotSwapConn(ctx context.Context, raw net.Conn, rt *RuntimeV2, initial *CompiledWATM, isServer bool) (*HotSwapConn, error) {
	cctx, cancel := context.WithCancel(ctx)
	txInst, err := rt.Instantiate(cctx, initial)
	if err != nil {
		cancel()
		return nil, err
	}
	rxInst, err := rt.Instantiate(cctx, initial)
	if err != nil {
		_ = txInst.Close(cctx)
		cancel()
		return nil, err
	}

	c := &HotSwapConn{
		raw:        raw,
		rt:         rt,
		ctx:        cctx,
		cancel:     cancel,
		isServ:     isServer,
		rxCh:       make(chan DataFrame, 4096),
		errCh:      make(chan error, 8),
		txInst:     txInst,
		txEpoch:    initial.Manifest.Epoch,
		rxInst:     rxInst,
		rxEpoch:    initial.Manifest.Epoch,
		staged:     make(map[uint32]*preparedEpoch),
		assembling: make(map[uint32]*chunkAssembly),
		eventIdx:   make(map[uint32]int),
	}
	c.wg.Add(1)
	go c.rxLoop()
	return c, nil
}

func (c *HotSwapConn) RecvChan() <-chan DataFrame { return c.rxCh }

func (c *HotSwapConn) ErrChan() <-chan error { return c.errCh }

func (c *HotSwapConn) SwapEvents() []SwapEvent {
	c.stagedMu.Lock()
	defer c.stagedMu.Unlock()
	out := make([]SwapEvent, len(c.events))
	copy(out, c.events)
	return out
}

func (c *HotSwapConn) CurrentTxEpoch() uint32 {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	return c.txEpoch
}

func (c *HotSwapConn) retireInstance(inst *WATMInstance) {
	if inst == nil {
		return
	}
	c.retireMu.Lock()
	c.retired = append(c.retired, inst)
	c.retireMu.Unlock()
}

func (c *HotSwapConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	c.cancel()
	err := c.raw.Close()
	c.wg.Wait()

	// Clean up all WASM instances safely after all goroutines exited
	c.txMu.Lock()
	_ = c.txInst.Close(context.Background())
	c.txInst = nil
	c.txMu.Unlock()

	if c.rxInst != nil {
		_ = c.rxInst.Close(context.Background())
		c.rxInst = nil
	}

	c.stagedMu.Lock()
	for _, p := range c.staged {
		_ = p.txInst.Close(context.Background())
		_ = p.rxInst.Close(context.Background())
	}
	c.staged = nil
	c.stagedMu.Unlock()

	c.retireMu.Lock()
	for _, r := range c.retired {
		_ = r.Close(context.Background())
	}
	c.retired = nil
	c.retireMu.Unlock()

	return err
}

func (c *HotSwapConn) sendEnvelopeLocked(env []byte) error {
	wire, err := c.txInst.EncodeInto(c.ctx, env, c.txSeq, c.txWireBuf)
	if err != nil {
		return err
	}
	c.txWireBuf = wire
	c.txSeq++
	_, err = c.raw.Write(wire)
	return err
}

// SendData transmits an application data frame on the currently active WATM epoch.
// Returns the epoch and module ID under which the frame was encoded.
func (c *HotSwapConn) SendData(payload []byte) (uint32, string, error) {
	env := make([]byte, 1+len(payload))
	env[0] = msgData
	copy(env[1:], payload)

	c.txMu.Lock()
	epoch := c.txEpoch
	modID := c.txInst.ModuleID
	err := c.sendEnvelopeLocked(env)
	if err == nil {
		c.txDataCount.Add(1)
	}
	c.txMu.Unlock()
	return epoch, modID, err
}

func (c *HotSwapConn) sendControl(kind byte, targetEpoch uint32, extra []byte) error {
	env := make([]byte, 5+len(extra))
	env[0] = kind
	binary.BigEndian.PutUint32(env[1:5], targetEpoch)
	copy(env[5:], extra)

	c.txMu.Lock()
	err := c.sendEnvelopeLocked(env)
	c.txMu.Unlock()
	return err
}

// InitiateHotSwap (Server side) stages the signed WATM bundle completely asynchronously off
// the hot SendData path: compiles/instantiates locally (reusing optional precompiled *CompiledWATM
// if non-nil, as a server keeps its WATM catalog compiled) and streams the gzip-compressed
// SignedBundle in-band in interleaved chunks without ever blocking SendData.
func (c *HotSwapConn) InitiateHotSwap(bundle *SignedBundle) (<-chan error, error) {
	return c.InitiateHotSwapWithCompiled(bundle, nil)
}

func (c *HotSwapConn) InitiateHotSwapWithCompiled(bundle *SignedBundle, precompiled *CompiledWATM) (<-chan error, error) {
	if bundle == nil {
		return nil, ErrBadWireBundle
	}
	doneCh := make(chan error, 1)
	curEpoch := c.CurrentTxEpoch()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		tPrep := MonoNow()
		wireBundle, err := EncodeBundleWire(bundle)
		if err != nil {
			doneCh <- err
			return
		}
		cw := precompiled
		if cw == nil {
			cw, err = c.rt.VerifyAndCompile(c.ctx, bundle, curEpoch+1)
			if err != nil {
				doneCh <- err
				return
			}
		}
		txInst, err := c.rt.Instantiate(c.ctx, cw)
		if err != nil {
			doneCh <- err
			return
		}
		rxInst, err := c.rt.Instantiate(c.ctx, cw)
		if err != nil {
			_ = txInst.Close(c.ctx)
			doneCh <- err
			return
		}
		prepDur := MonoSince(tPrep)

		targetEpoch := cw.Manifest.Epoch
		totalChunks := (len(wireBundle) + SwapChunkSize - 1) / SwapChunkSize
		if totalChunks == 0 {
			totalChunks = 1
		}

		c.stagedMu.Lock()
		if c.staged == nil {
			c.stagedMu.Unlock()
			_ = txInst.Close(context.Background())
			_ = rxInst.Close(context.Background())
			doneCh <- net.ErrClosed
			return
		}
		c.staged[targetEpoch] = &preparedEpoch{
			cw:              cw,
			txInst:          txInst,
			rxInst:          rxInst,
			wireBundleBytes: len(wireBundle),
			chunks:          totalChunks,
			bgPrepDur:       prepDur,
			instDur:         txInst.InstDur + rxInst.InstDur,
			doneCh:          doneCh,
		}
		c.stagedMu.Unlock()

		for idx := 0; idx < totalChunks; idx++ {
			start := idx * SwapChunkSize
			end := start + SwapChunkSize
			if end > len(wireBundle) {
				end = len(wireBundle)
			}
			extra := make([]byte, 4+(end-start))
			binary.BigEndian.PutUint16(extra[0:2], uint16(idx))
			binary.BigEndian.PutUint16(extra[2:4], uint16(totalChunks))
			copy(extra[4:], wireBundle[start:end])
			if err := c.sendControl(msgSwapChunk, targetEpoch, extra); err != nil {
				select {
				case doneCh <- err:
				default:
				}
				return
			}
			if totalChunks > 1 {
				runtime.Gosched()
			}
		}
	}()

	return doneCh, nil
}

func (c *HotSwapConn) rxLoop() {
	defer c.wg.Done()
	defer close(c.rxCh)

	var hdr [16]byte
	frameBuf := make([]byte, 0, WATMBufSize)

	for {
		if _, err := io.ReadFull(c.raw, hdr[:]); err != nil {
			if !c.closed.Load() && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				select {
				case c.errCh <- err:
				default:
				}
			}
			return
		}

		totalLen, err := c.rxInst.FrameLen(c.ctx, hdr[:])
		if err != nil || totalLen < 16 || totalLen > WATMBufSize {
			if !c.closed.Load() {
				select {
				case c.errCh <- fmt.Errorf("epoch %d (%s) invalid frame_len=%d err=%v hdr=%x",
					c.rxEpoch, c.rxInst.ModuleID, totalLen, err, hdr[:8]):
				default:
				}
			}
			return
		}

		if cap(frameBuf) < int(totalLen) {
			frameBuf = make([]byte, totalLen)
		} else {
			frameBuf = frameBuf[:totalLen]
		}
		copy(frameBuf[:16], hdr[:])
		if totalLen > 16 {
			if _, err := io.ReadFull(c.raw, frameBuf[16:]); err != nil {
				if !c.closed.Load() {
					select {
					case c.errCh <- err:
					default:
					}
				}
				return
			}
		}

		plain, err := c.rxInst.DecodeInto(c.ctx, frameBuf, c.rxSeq, c.rxPlainBuf)
		if err != nil {
			if !c.closed.Load() {
				select {
				case c.errCh <- fmt.Errorf("epoch %d (%s) decode seq=%d: %w",
					c.rxEpoch, c.rxInst.ModuleID, c.rxSeq, err):
				default:
				}
			}
			return
		}
		c.rxPlainBuf = plain
		c.rxSeq++

		if len(plain) == 0 {
			continue
		}

		switch plain[0] {
		case msgData:
			now := time.Now()
			nowMono := MonoNow()
			payload := append([]byte(nil), plain[1:]...)
			c.rxDataCount.Add(1)
			c.rxCh <- DataFrame{
				Epoch:      c.rxEpoch,
				ModuleID:   c.rxInst.ModuleID,
				WireHdr:    hdr,
				WireLen:    int(totalLen),
				Payload:    payload,
				RecvTime:   now,
				RecvMonoNs: nowMono,
			}

		case msgSwapChunk:
			if len(plain) < 9 {
				continue
			}
			targetEpoch := binary.BigEndian.Uint32(plain[1:5])
			chunkIdx := int(binary.BigEndian.Uint16(plain[5:7]))
			totalChunks := int(binary.BigEndian.Uint16(plain[7:9]))
			chunkData := append([]byte(nil), plain[9:]...)

			c.stagedMu.Lock()
			asm, ok := c.assembling[targetEpoch]
			if !ok {
				asm = &chunkAssembly{total: totalChunks, parts: make([][]byte, totalChunks)}
				c.assembling[targetEpoch] = asm
			}
			var fullWire []byte
			if chunkIdx < len(asm.parts) && asm.parts[chunkIdx] == nil {
				asm.parts[chunkIdx] = chunkData
				asm.received++
				if asm.received == asm.total {
					var totalBytes int
					for _, p := range asm.parts {
						totalBytes += len(p)
					}
					fullWire = make([]byte, 0, totalBytes)
					for _, p := range asm.parts {
						fullWire = append(fullWire, p...)
					}
					delete(c.assembling, targetEpoch)
				}
			}
			c.stagedMu.Unlock()

			if fullWire != nil {
				// Non-blocking background verification + wazero compilation + pre-instantiation!
				minEpoch := c.rxEpoch + 1
				c.wg.Add(1)
				go c.bgPrepareClientEpoch(targetEpoch, minEpoch, fullWire, totalChunks)
			}

		case msgSwapReady:
			// Server received Client's ACK that new epoch is verified, compiled, and pre-instantiated!
			if len(plain) < 5 {
				continue
			}
			targetEpoch := binary.BigEndian.Uint32(plain[1:5])
			c.wg.Add(1)
			go c.commitServerTxFlip(targetEpoch)

		case msgEpochFlip:
			// Client received Server's atomic epoch boundary marker (LAST frame of old epoch on S->C).
			// Flip Client's RX codec RIGHT NOW before reading the next byte from TCP!
			if len(plain) < 5 {
				continue
			}
			targetEpoch := binary.BigEndian.Uint32(plain[1:5])
			c.stagedMu.Lock()
			prep := c.staged[targetEpoch]
			c.stagedMu.Unlock()
			if prep == nil {
				select {
				case c.errCh <- fmt.Errorf("missing staged epoch %d on flip", targetEpoch):
				default:
				}
				return
			}

			tFlip := MonoNow()
			oldRx := c.rxInst
			fromMod := oldRx.ModuleID
			fromEpoch := c.rxEpoch
			c.rxInst = prep.rxInst
			c.rxEpoch = targetEpoch
			c.rxSeq = 0
			rxFlipDur := MonoSince(tFlip)
			rxCount := c.rxDataCount.Load()

			c.retireInstance(oldRx)

			c.stagedMu.Lock()
			c.eventIdx[targetEpoch] = len(c.events)
			c.events = append(c.events, SwapEvent{
				FromModule:           fromMod,
				ToModule:             prep.cw.Manifest.ModuleID,
				FromEpoch:            fromEpoch,
				ToEpoch:              targetEpoch,
				WireBundleBytes:      prep.wireBundleBytes,
				Chunks:               prep.chunks,
				VerifyUs:             float64(prep.cw.VerifyDur.Nanoseconds()) / 1e3,
				BgCompileMs:          float64(prep.cw.CompileDur.Nanoseconds()) / 1e6,
				BgInstantiateUs:      float64(prep.instDur.Nanoseconds()) / 1e3,
				TotalBgPrepMs:        float64(prep.bgPrepDur.Nanoseconds()) / 1e6,
				RxFlipLockUs:         float64(rxFlipDur.Nanoseconds()) / 1e3,
				FlippedAtRxDataCount: rxCount,
			})
			c.stagedMu.Unlock()

			// Flip Client TX off-loop and send MSG_EPOCH_FLIP_ACK as last frame of old epoch on C->S
			c.wg.Add(1)
			go c.commitClientTxFlip(targetEpoch, prep)

		case msgEpochFlipAck:
			// Server received Client's atomic epoch boundary marker (LAST frame of old epoch on C->S).
			if len(plain) < 5 {
				continue
			}
			targetEpoch := binary.BigEndian.Uint32(plain[1:5])
			c.stagedMu.Lock()
			prep := c.staged[targetEpoch]
			delete(c.staged, targetEpoch)
			c.stagedMu.Unlock()
			if prep == nil {
				return
			}

			tFlip := MonoNow()
			oldRx := c.rxInst
			c.rxInst = prep.rxInst
			c.rxEpoch = targetEpoch
			c.rxSeq = 0
			rxFlipDur := MonoSince(tFlip)
			c.retireInstance(oldRx)

			c.stagedMu.Lock()
			if idx, ok := c.eventIdx[targetEpoch]; ok && idx < len(c.events) {
				c.events[idx].RxFlipLockUs = float64(rxFlipDur.Nanoseconds()) / 1e3
				c.events[idx].FlippedAtRxDataCount = c.rxDataCount.Load()
			}
			c.stagedMu.Unlock()

			if prep.doneCh != nil {
				select {
				case prep.doneCh <- nil:
				default:
				}
			}

		case msgSwapReject:
			if len(plain) < 5 {
				continue
			}
			targetEpoch := binary.BigEndian.Uint32(plain[1:5])
			reason := string(plain[5:])
			c.stagedMu.Lock()
			prep := c.staged[targetEpoch]
			delete(c.staged, targetEpoch)
			c.stagedMu.Unlock()
			if prep != nil {
				c.retireInstance(prep.txInst)
				c.retireInstance(prep.rxInst)
				if prep.doneCh != nil {
					select {
					case prep.doneCh <- fmt.Errorf("client rejected epoch %d: %s", targetEpoch, reason):
					default:
					}
				}
			}
		}
	}
}

func (c *HotSwapConn) bgPrepareClientEpoch(targetEpoch, minEpoch uint32, wireBundle []byte, chunks int) {
	defer c.wg.Done()
	tPrep := MonoNow()

	bundle, err := DecodeBundleWire(wireBundle)
	if err != nil {
		_ = c.sendControl(msgSwapReject, targetEpoch, []byte(err.Error()))
		return
	}
	cw, err := c.rt.VerifyAndCompile(c.ctx, bundle, minEpoch)
	if err != nil {
		_ = c.sendControl(msgSwapReject, targetEpoch, []byte(err.Error()))
		return
	}
	if cw.Manifest.Epoch != targetEpoch {
		_ = c.sendControl(msgSwapReject, targetEpoch, []byte("epoch header mismatch"))
		return
	}
	txInst, err := c.rt.Instantiate(c.ctx, cw)
	if err != nil {
		_ = c.sendControl(msgSwapReject, targetEpoch, []byte(err.Error()))
		return
	}
	rxInst, err := c.rt.Instantiate(c.ctx, cw)
	if err != nil {
		_ = txInst.Close(c.ctx)
		_ = c.sendControl(msgSwapReject, targetEpoch, []byte(err.Error()))
		return
	}
	prepDur := MonoSince(tPrep)

	c.stagedMu.Lock()
	if c.staged == nil {
		c.stagedMu.Unlock()
		_ = txInst.Close(context.Background())
		_ = rxInst.Close(context.Background())
		return
	}
	c.staged[targetEpoch] = &preparedEpoch{
		cw:              cw,
		txInst:          txInst,
		rxInst:          rxInst,
		wireBundleBytes: len(wireBundle),
		chunks:          chunks,
		bgPrepDur:       prepDur,
		instDur:         txInst.InstDur + rxInst.InstDur,
	}
	c.stagedMu.Unlock()

	_ = c.sendControl(msgSwapReady, targetEpoch, nil)
}

func (c *HotSwapConn) commitServerTxFlip(targetEpoch uint32) {
	defer c.wg.Done()
	c.stagedMu.Lock()
	prep := c.staged[targetEpoch]
	c.stagedMu.Unlock()
	if prep == nil {
		return
	}

	env := make([]byte, 5)
	env[0] = msgEpochFlip
	binary.BigEndian.PutUint32(env[1:5], targetEpoch)

	c.txMu.Lock()
	tFlip := MonoNow()
	oldTx := c.txInst
	fromMod := oldTx.ModuleID
	fromEpoch := c.txEpoch
	err := c.sendEnvelopeLocked(env)
	if err == nil {
		c.txInst = prep.txInst
		c.txEpoch = targetEpoch
		c.txSeq = 0
	}
	txFlipDur := MonoSince(tFlip)
	txCount := c.txDataCount.Load()
	c.txMu.Unlock()

	if err != nil {
		if prep.doneCh != nil {
			select {
			case prep.doneCh <- err:
			default:
			}
		}
		return
	}
	c.retireInstance(oldTx)

	c.stagedMu.Lock()
	c.eventIdx[targetEpoch] = len(c.events)
	c.events = append(c.events, SwapEvent{
		FromModule:           fromMod,
		ToModule:             prep.cw.Manifest.ModuleID,
		FromEpoch:            fromEpoch,
		ToEpoch:              targetEpoch,
		WireBundleBytes:      prep.wireBundleBytes,
		Chunks:               prep.chunks,
		VerifyUs:             float64(prep.cw.VerifyDur.Nanoseconds()) / 1e3,
		BgCompileMs:          float64(prep.cw.CompileDur.Nanoseconds()) / 1e6,
		BgInstantiateUs:      float64(prep.instDur.Nanoseconds()) / 1e3,
		TotalBgPrepMs:        float64(prep.bgPrepDur.Nanoseconds()) / 1e6,
		TxFlipLockUs:         float64(txFlipDur.Nanoseconds()) / 1e3,
		FlippedAtTxDataCount: txCount,
	})
	c.stagedMu.Unlock()
}

func (c *HotSwapConn) commitClientTxFlip(targetEpoch uint32, prep *preparedEpoch) {
	defer c.wg.Done()
	env := make([]byte, 5)
	env[0] = msgEpochFlipAck
	binary.BigEndian.PutUint32(env[1:5], targetEpoch)

	c.txMu.Lock()
	tFlip := MonoNow()
	oldTx := c.txInst
	err := c.sendEnvelopeLocked(env)
	if err == nil {
		c.txInst = prep.txInst
		c.txEpoch = targetEpoch
		c.txSeq = 0
	}
	txFlipDur := MonoSince(tFlip)
	txCount := c.txDataCount.Load()
	c.txMu.Unlock()

	if err != nil {
		return
	}
	c.retireInstance(oldTx)

	c.stagedMu.Lock()
	delete(c.staged, targetEpoch)
	if idx, ok := c.eventIdx[targetEpoch]; ok && idx < len(c.events) {
		c.events[idx].TxFlipLockUs = float64(txFlipDur.Nanoseconds()) / 1e3
		c.events[idx].FlippedAtTxDataCount = txCount
	}
	c.stagedMu.Unlock()
}

// =============================================================================
// Native Go TLO Baseline (Zero WASM Boundary) for Apples-to-Apples Benchmarking
// =============================================================================

type NativeTLOFramer struct{}

func nativeKeystreamByte(seq, salt, idx uint32) byte {
	x := (seq * 0x9e3779b1) ^ (salt * 0x85ebca6b) ^ ((idx + 1) * 0xc2b2ae35)
	x ^= x >> 16
	x *= 0x7feb352d
	x ^= x >> 15
	x *= 0x846ca68b
	x ^= x >> 16
	return byte(x & 0xff)
}

func (NativeTLOFramer) EncodeInto(in []byte, seq uint32, out []byte) ([]byte, error) {
	inLen := uint32(len(in))
	if inLen > 24576 {
		return nil, fmt.Errorf("payload too large")
	}
	var hint uint32
	if inLen > 0 {
		hint = uint32(in[0])<<8 | uint32(in[inLen-1])
	}
	saltMix := (seq * 0x9e3779b1) ^ (inLen * 0x85ebca6b) ^ (hint * 0xc2b2ae35) ^ 0x5a170031
	saltMix ^= saltMix >> 13
	salt24 := saltMix & 0x00FFFFFF

	var padLen uint32
	if seq == 0 {
		padLen = 32 + ((seq*37 + inLen*13) % 64)
	} else {
		padLen = 16 + ((seq*53 + inLen*17) % 48)
	}
	if cap(out) < WATMBufSize {
		out = make([]byte, WATMBufSize)
	} else {
		out = out[:WATMBufSize]
	}

	const metaKey = uint32(0x544c4f31)
	const padKeyXOR = uint32(0x00007107)

	writeMeta := func(totalWireLen uint32) {
		out[13] = byte(salt24 >> 16)
		out[14] = byte(salt24 >> 8)
		out[15] = byte(salt24)
		var meta [8]byte
		binary.BigEndian.PutUint16(meta[0:2], uint16(totalWireLen))
		binary.BigEndian.PutUint16(meta[2:4], uint16(inLen))
		binary.BigEndian.PutUint32(meta[4:8], seq)
		for i := uint32(0); i < 8; i++ {
			out[5+i] = meta[i] ^ nativeKeystreamByte(metaKey, salt24, i)
		}
	}

	if seq == 0 {
		var split1, split2, split3, totalWireLen uint32
		three := inLen >= 96
		if three {
			split1, split2 = 29, 43
			split3 = inLen - split1 - split2
			totalWireLen = (5 + 11 + split1) + (5 + split2) + (5 + split3 + 4 + padLen)
		} else {
			split1 = inLen / 2
			split2 = inLen - split1
			totalWireLen = (5 + 11 + split1) + (5 + split2 + 4 + padLen)
		}
		out[0], out[1], out[2] = 0x16, 0x03, 0x01
		binary.BigEndian.PutUint16(out[3:5], uint16(11+split1))
		writeMeta(totalWireLen)
		for i := uint32(0); i < split1; i++ {
			out[16+i] = in[i] ^ nativeKeystreamByte(seq, salt24, i)
		}
		pos := 16 + split1
		if three {
			out[pos], out[pos+1], out[pos+2] = 0x16, 0x03, 0x01
			binary.BigEndian.PutUint16(out[pos+3:pos+5], uint16(split2))
			pos += 5
			for i := uint32(0); i < split2; i++ {
				out[pos+i] = in[split1+i] ^ nativeKeystreamByte(seq, salt24, split1+i)
			}
			pos += split2
			out[pos], out[pos+1], out[pos+2] = 0x16, 0x03, 0x01
			binary.BigEndian.PutUint16(out[pos+3:pos+5], uint16(split3+4+padLen))
			pos += 5
			base := split1 + split2
			for i := uint32(0); i < split3; i++ {
				out[pos+i] = in[base+i] ^ nativeKeystreamByte(seq, salt24, base+i)
			}
			pos += split3
		} else {
			out[pos], out[pos+1], out[pos+2] = 0x16, 0x03, 0x01
			binary.BigEndian.PutUint16(out[pos+3:pos+5], uint16(split2+4+padLen))
			pos += 5
			for i := uint32(0); i < split2; i++ {
				out[pos+i] = in[split1+i] ^ nativeKeystreamByte(seq, salt24, split1+i)
			}
			pos += split2
		}
		out[pos], out[pos+1] = 0x00, 0x15
		binary.BigEndian.PutUint16(out[pos+2:pos+4], uint16(padLen))
		pos += 4
		clear(out[pos : pos+padLen])
		return out[:totalWireLen], nil
	}

	totalWireLen := 5 + 11 + inLen + 4 + padLen
	out[0], out[1], out[2] = 0x17, 0x03, 0x03
	binary.BigEndian.PutUint16(out[3:5], uint16(11+inLen+4+padLen))
	writeMeta(totalWireLen)
	for i := uint32(0); i < inLen; i++ {
		out[16+i] = in[i] ^ nativeKeystreamByte(seq, salt24, i)
	}
	pos := 16 + inLen
	var extHdr [4]byte
	extHdr[0], extHdr[1] = 0x00, 0x15
	binary.BigEndian.PutUint16(extHdr[2:4], uint16(padLen))
	for i := uint32(0); i < 4; i++ {
		out[pos+i] = extHdr[i] ^ nativeKeystreamByte(seq^padKeyXOR, salt24, i)
	}
	pos += 4
	for i := uint32(0); i < padLen; i++ {
		out[pos+i] = nativeKeystreamByte(seq^padKeyXOR, salt24, 4+i)
	}
	return out[:totalWireLen], nil
}

func (NativeTLOFramer) DecodeInto(in []byte, seq uint32, out []byte) ([]byte, error) {
	inLen := uint32(len(in))
	if inLen < 20 || inLen > WATMBufSize {
		return nil, fmt.Errorf("bad frame len")
	}
	const metaKey = uint32(0x544c4f31)
	const padKeyXOR = uint32(0x00007107)

	salt24 := uint32(in[13])<<16 | uint32(in[14])<<8 | uint32(in[15])
	var meta [8]byte
	for i := uint32(0); i < 8; i++ {
		meta[i] = in[5+i] ^ nativeKeystreamByte(metaKey, salt24, i)
	}
	totalWireLen := uint32(binary.BigEndian.Uint16(meta[0:2]))
	plainLen := uint32(binary.BigEndian.Uint16(meta[2:4]))
	origSeq := binary.BigEndian.Uint32(meta[4:8])
	if totalWireLen != inLen || origSeq != seq || plainLen > 24576 {
		return nil, fmt.Errorf("meta mismatch")
	}
	if cap(out) < int(plainLen) {
		out = make([]byte, plainLen)
	} else {
		out = out[:plainLen]
	}

	expType, expMinor := byte(0x17), byte(0x03)
	if seq == 0 {
		expType, expMinor = 0x16, 0x01
	}

	pos, recIdx, outIdx := uint32(0), uint32(0), uint32(0)
	padChecked := false
	for pos < inLen {
		if pos+5 > inLen || in[pos] != expType || in[pos+1] != 0x03 || in[pos+2] != expMinor {
			return nil, fmt.Errorf("bad tls record header")
		}
		recLen := uint32(binary.BigEndian.Uint16(in[pos+3 : pos+5]))
		bodyEnd := pos + 5 + recLen
		if bodyEnd > inLen {
			return nil, fmt.Errorf("record overflow")
		}
		bodyStart := pos + 5
		if recIdx == 0 {
			if recLen < 11 {
				return nil, fmt.Errorf("short rec0")
			}
			bodyStart = pos + 16
		}
		avail := bodyEnd - bodyStart
		need := plainLen - outIdx
		take := avail
		if take > need {
			take = need
		}
		for i := uint32(0); i < take; i++ {
			out[outIdx+i] = in[bodyStart+i] ^ nativeKeystreamByte(seq, salt24, outIdx+i)
		}
		outIdx += take
		bodyStart += take
		if bodyStart < bodyEnd {
			if bodyEnd != inLen || bodyEnd-bodyStart < 4 {
				return nil, fmt.Errorf("bad pad ext")
			}
			var extHdr [4]byte
			if seq == 0 {
				copy(extHdr[:], in[bodyStart:bodyStart+4])
			} else {
				for i := uint32(0); i < 4; i++ {
					extHdr[i] = in[bodyStart+i] ^ nativeKeystreamByte(seq^padKeyXOR, salt24, i)
				}
			}
			extType := binary.BigEndian.Uint16(extHdr[0:2])
			extLen := uint32(binary.BigEndian.Uint16(extHdr[2:4]))
			if extType != 0x0015 || 4+extLen != bodyEnd-bodyStart {
				return nil, fmt.Errorf("bad pad tlv")
			}
			padChecked = true
		}
		pos = bodyEnd
		recIdx++
	}
	if pos != inLen || outIdx != plainLen || !padChecked {
		return nil, fmt.Errorf("incomplete decode")
	}
	return out, nil
}
