# Aether-Helix Reproducible Benchmarks

All numbers below are direct, unedited measurements produced by running:

```powershell
powershell -ExecutionPolicy Bypass -File tools/bench/run_benchmarks.ps1 -Count 3 -BenchTime 1s
```

**Environment:**
- CPU: `AMD Ryzen 5 7535HS with Radeon Graphics` (12 logical threads)
- OS / Arch: `windows/amd64`
- Go: `go1.26.1`
- Date: `2026-12-20`

---

## 1. Summary Table (Median of 3 Runs, Loopback)

| Benchmark | What It Measures | Median Result | Allocs/op |
| :--- | :--- | :---: | :---: |
| `BenchmarkHandshakeHLX9` | Full 1-RTT canonical `HLX9` (`X25519` + Kemeleon `ML-KEM-768`, client+server) | **1.19 ms/op** | 315 |
| `BenchmarkHandshakeHLC9Compact` | Compact 1-RTT `HLC9` (outer-PQ EKM + `X25519`, client+server) | **1.00 ms/op** | 250 |
| `BenchmarkHelixV5Stream16KB` | H14 encrypted stream (16 KiB frames, AES-256-GCM + AES-HP + 256-bit CTX) | **812.5 MB/s** (`733–1085`) | 0 |
| `BenchmarkM03Upload1400BBalancedTCP` | 1400B MTU writes over loopback TCP (`balanced` profile) | **163.0 MB/s** (`156–166`) | 0 |
| `BenchmarkConfluxUpload1400BBalanced` | Conflux + Helix 1400B writes (`balanced` profile, `BeginBatch` corking) | **231.8 MB/s** (`230–232`) | 1 |
| `BenchmarkConfluxHelixV6Throughput` | Conflux + Helix 128 KiB bulk stream over loopback TCP | **203.0 MB/s** (`186–230`) | 18 |
| `BenchmarkConflux16StreamsTCP` | 16 concurrent open/write/close streams over 1 loopback TCP leg | **68.8 MB/s** (`56–91`) | 3389 |
| `BenchmarkSACPolicyEval` | INT8 morph policy evaluation step | **3.26 µs/op** | 0 |

---

## 2. Empirical Wire Bandwidth Overhead (BWO) vs Direct Chrome-133 HTTP/2

Measured on 100 strictly matched HTTP/2 workloads per profile (`25 × web_html`, `25 × json_api`, `25 × bulk_download`, `25 × interactive` with identical RNG seeds; see [v811_honest_dpi_report.json](../tools/dpi_adversary/data_v811/v811_honest_dpi_report.json)):

| Profile | Overall BWO vs Direct H2 | Notes |
| :--- | :---: | :--- |
| `balanced` | **+11.4%** | Default profile; zero artificial bulk delay |
| `adaptive` | **+12.5%** | Mobile-oriented heuristic pacing |
| `daita-max` | **+188.6%** | High padding/delay cost; does **not** reduce held-out ML AUC below `1.0` — not recommended |

---

## 3. Raw Verbatim `go test -bench` Output

```text
goos: windows
goarch: amd64
pkg: proto-lab/pkg/aether/helix_crypto
cpu: AMD Ryzen 5 7535HS with Radeon Graphics
BenchmarkHandshakeHLX9-12                	    1281	   1020270 ns/op	 1014767 B/op	     315 allocs/op
BenchmarkHandshakeHLX9-12                	    1266	   1188311 ns/op	 1015025 B/op	     315 allocs/op
BenchmarkHandshakeHLX9-12                	     676	   1494924 ns/op	 1014980 B/op	     315 allocs/op
BenchmarkHandshakeHLC9Compact-12         	    1506	   1001940 ns/op	  941237 B/op	     250 allocs/op
BenchmarkHandshakeHLC9Compact-12         	    1038	   1007466 ns/op	  941257 B/op	     250 allocs/op
BenchmarkHandshakeHLC9Compact-12         	    1534	    980072 ns/op	  941253 B/op	     250 allocs/op
BenchmarkHelixV5Stream16KB-12            	   49716	     20460 ns/op	 733.14 MB/s	      34 B/op	       0 allocs/op
BenchmarkHelixV5Stream16KB-12            	   81148	     13828 ns/op	1084.73 MB/s	      35 B/op	       0 allocs/op
BenchmarkHelixV5Stream16KB-12            	   89647	     18461 ns/op	 812.50 MB/s	      35 B/op	       0 allocs/op
BenchmarkM03Upload1400BBalancedTCP-12    	   16906	     68710 ns/op	 163.00 MB/s	      19 B/op	       0 allocs/op
BenchmarkM03Upload1400BBalancedTCP-12    	   17427	     67369 ns/op	 166.25 MB/s	      18 B/op	       0 allocs/op
BenchmarkM03Upload1400BBalancedTCP-12    	   17206	     71701 ns/op	 156.20 MB/s	      18 B/op	       0 allocs/op

pkg: proto-lab/pkg/aether/conflux
BenchmarkConflux16StreamsTCP-12           	     100	  15782377 ns/op	  90.84 MB/s	  634317 B/op	    3363 allocs/op
BenchmarkConflux16StreamsTCP-12           	     100	  20853141 ns/op	  68.75 MB/s	  691135 B/op	    3397 allocs/op
BenchmarkConflux16StreamsTCP-12           	     100	  25459540 ns/op	  56.31 MB/s	  678003 B/op	    3389 allocs/op
BenchmarkConfluxHelixV6Throughput-12      	    1760	    569614 ns/op	 230.11 MB/s	    2382 B/op	      18 allocs/op
BenchmarkConfluxHelixV6Throughput-12      	    1548	    704336 ns/op	 186.09 MB/s	    1800 B/op	      15 allocs/op
BenchmarkConfluxHelixV6Throughput-12      	    1692	    645740 ns/op	 202.98 MB/s	    2331 B/op	      18 allocs/op
BenchmarkConfluxUpload1400BBalanced-12    	  264982	      6091 ns/op	 229.83 MB/s	      55 B/op	       1 allocs/op
BenchmarkConfluxUpload1400BBalanced-12    	  294067	      6035 ns/op	 231.99 MB/s	      53 B/op	       1 allocs/op
BenchmarkConfluxUpload1400BBalanced-12    	  321028	      6039 ns/op	 231.83 MB/s	      51 B/op	       1 allocs/op

pkg: proto-lab/pkg/aether/morph
BenchmarkSACPolicyEval-12    	  353449	      3263 ns/op	       0 B/op	       0 allocs/op
BenchmarkSACPolicyEval-12    	  363816	      3241 ns/op	       0 B/op	       0 allocs/op
BenchmarkSACPolicyEval-12    	  365185	      5553 ns/op	       0 B/op	       0 allocs/op
```
