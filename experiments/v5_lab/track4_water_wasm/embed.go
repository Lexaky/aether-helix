package waterv2

import "embed"

// EmbeddedWASM embeds the 3 Track 4 WATM modules so cross-compiled standalone binaries
// (e.g. Linux amd64 on a remote VPS) can run directly without needing external .wasm files.
//
//go:embed wasm/watm_tlo_split_go.wasm wasm/watm_quicstep_go.wasm wasm/watm_micro_tlo.wasm
var EmbeddedWASM embed.FS
