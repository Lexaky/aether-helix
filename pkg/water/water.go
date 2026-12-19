package water

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

// Direction 2: WATER (WebAssembly Transport Executables Runtime, FOCI 2024) + Proteus (PoPETs 2023)
//
// Executes sandboxed WebAssembly Transport Modules (WATMs) inside pure-Go wazero runtime.
// Any transport framing / obfuscation / protocol polymorphism logic is packaged in a .wasm binary
// and hot-swapped at runtime without rebuilding the core client or server binaries!
//
// WATM ABI exported by each .wasm module:
//   alloc(size uint32) uint32
//   encode(inPtr, inLen, outPtr, seq uint32) uint32   -> returns encoded length
//   decode(inPtr, inLen, outPtr, seq uint32) uint32   -> returns decoded length (or 0xFFFFFFFF on error)

type Runtime struct {
	ctx      context.Context
	rt       wazero.Runtime
	compiled wazero.CompiledModule
	Name     string
}

func LoadWATM(ctx context.Context, wasmPath string) (*Runtime, error) {
	wasmBytes, err := os.ReadFile(wasmPath)
	if err != nil {
		return nil, fmt.Errorf("read watm %s: %w", wasmPath, err)
	}
	rt := wazero.NewRuntime(ctx)
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		_ = rt.Close(ctx)
		return nil, err
	}
	compiled, err := rt.CompileModule(ctx, wasmBytes)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("compile watm %s: %w", wasmPath, err)
	}
	return &Runtime{
		ctx:      ctx,
		rt:       rt,
		compiled: compiled,
		Name:     wasmPath,
	}, nil
}

func (r *Runtime) Close() error {
	return r.rt.Close(r.ctx)
}

type Conn struct {
	net.Conn
	ctx       context.Context
	mod       api.Module
	fnAlloc   api.Function
	fnEncode  api.Function
	fnDecode  api.Function
	inPtr     uint32
	outPtr    uint32
	sendSeq   uint32
	recvSeq   uint32
	readBuf   []byte
	wmu       sync.Mutex
	rmu       sync.Mutex
	wasmMu    sync.Mutex
}

const watmBufSize = 32768

// Wrap wraps a raw net.Conn with a fresh isolated WebAssembly Transport Module instance.
func (r *Runtime) Wrap(raw net.Conn) (*Conn, error) {
	cfg := wazero.NewModuleConfig().WithName("").WithStartFunctions("_initialize") // initialize Go WASI reactor
	mod, err := r.rt.InstantiateModule(r.ctx, r.compiled, cfg)
	if err != nil {
		return nil, fmt.Errorf("instantiate watm: %w", err)
	}
	fnAlloc := mod.ExportedFunction("alloc")
	fnEncode := mod.ExportedFunction("encode")
	fnDecode := mod.ExportedFunction("decode")
	if fnAlloc == nil || fnEncode == nil || fnDecode == nil {
		_ = mod.Close(r.ctx)
		return nil, fmt.Errorf("watm missing required exports (alloc/encode/decode)")
	}
	resIn, err := fnAlloc.Call(r.ctx, watmBufSize)
	if err != nil {
		_ = mod.Close(r.ctx)
		return nil, err
	}
	resOut, err := fnAlloc.Call(r.ctx, watmBufSize)
	if err != nil {
		_ = mod.Close(r.ctx)
		return nil, err
	}
	return &Conn{
		Conn:     raw,
		ctx:      r.ctx,
		mod:      mod,
		fnAlloc:  fnAlloc,
		fnEncode: fnEncode,
		fnDecode: fnDecode,
		inPtr:    uint32(resIn[0]),
		outPtr:   uint32(resOut[0]),
	}, nil
}

func (c *Conn) Close() error {
	c.wasmMu.Lock()
	_ = c.mod.Close(c.ctx)
	c.wasmMu.Unlock()
	return c.Conn.Close()
}

// Write passes chunks through the sandboxed WASM `encode` function before transmitting on the wire.
// Note: The WASM module itself controls the wire-level framing prefix & morphing!
func (c *Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 950 {
			chunk = p[:950]
		}
		c.wasmMu.Lock()
		mem := c.mod.Memory()
		mem.Write(c.inPtr, chunk)
		seq := c.sendSeq
		c.sendSeq++
		res, err := c.fnEncode.Call(c.ctx, uint64(c.inPtr), uint64(len(chunk)), uint64(c.outPtr), uint64(seq))
		if err != nil {
			c.wasmMu.Unlock()
			return total, err
		}
		outLen := uint32(res[0])
		encoded, ok := mem.Read(c.outPtr, outLen)
		wire := append([]byte(nil), encoded...)
		c.wasmMu.Unlock()
		if !ok {
			return total, fmt.Errorf("watm memory read failed")
		}
		// Wire framing is embedded INSIDE the WASM output!
		// We send [4B encodedLen] only as outer length delimiter OR let WASM encode self-delimited frame.
		// To let WATM control even the VERY FIRST wire bytes (crucial for USENIX'23 DPI evasion!),
		// the WATM produces a self-framing packet whose first bytes are pure WATM output,
		// and a 4-byte ASCII/hex or binary length sits inside the WATM's chosen format!
		// Here the WATM returns [self-framed bytes]; we detect frame length via WATM's embedded header!
		if _, err := c.Conn.Write(wire); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

// Read reads a self-framed WATM packet from the wire and passes it through WASM `decode`.
// Both our WATM modules embed a standard 2-byte big-endian body length right after a fixed-length
// WATM-specific wire header (or TLS/HTTP header) so the host runtime can read the exact frame
// without knowing the WATM's internal obfuscation!
// Even cleaner: we let WATM export `frame_len(hdrPtr, hdrLen) -> totalFrameLen`!
func (c *Conn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}

	fnFrameLen := c.mod.ExportedFunction("frame_len")
	var hdr [16]byte
	if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
		return 0, err
	}

	var totalLen uint32
	if fnFrameLen != nil {
		c.wasmMu.Lock()
		c.mod.Memory().Write(c.inPtr, hdr[:])
		res, err := fnFrameLen.Call(c.ctx, uint64(c.inPtr), uint64(len(hdr)))
		c.wasmMu.Unlock()
		if err != nil {
			return 0, err
		}
		totalLen = uint32(res[0])
	} else {
		totalLen = uint32(binary.BigEndian.Uint16(hdr[2:4])) + 4
	}
	if totalLen < uint32(len(hdr)) || totalLen > watmBufSize {
		return 0, fmt.Errorf("invalid watm frame length: %d", totalLen)
	}
	frame := make([]byte, totalLen)
	copy(frame[:len(hdr)], hdr[:])
	if int(totalLen) > len(hdr) {
		if _, err := io.ReadFull(c.Conn, frame[len(hdr):]); err != nil {
			return 0, err
		}
	}

	c.wasmMu.Lock()
	mem := c.mod.Memory()
	mem.Write(c.inPtr, frame)
	seq := c.recvSeq
	c.recvSeq++
	res, err := c.fnDecode.Call(c.ctx, uint64(c.inPtr), uint64(len(frame)), uint64(c.outPtr), uint64(seq))
	if err != nil {
		c.wasmMu.Unlock()
		return 0, err
	}
	decLen := uint32(res[0])
	if decLen == 0xFFFFFFFF {
		c.wasmMu.Unlock()
		return 0, fmt.Errorf("watm decode rejected frame")
	}
	decBytes, ok := mem.Read(c.outPtr, decLen)
	plain := append([]byte(nil), decBytes...)
	c.wasmMu.Unlock()
	if !ok {
		return 0, fmt.Errorf("watm decode memory read failed")
	}
	n := copy(p, plain)
	if n < len(plain) {
		c.readBuf = append(c.readBuf[:0], plain[n:]...)
	}
	return n, nil
}
