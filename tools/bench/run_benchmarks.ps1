param(
    [int]$Count = 3,
    [string]$BenchTime = "1s"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path))
Push-Location $RepoRoot
try {
    Write-Host "=== Aether-Helix Reproducible Benchmark Suite ==="
    go version
    Write-Host ""
    Write-Host "[1/3] Crypto Handshakes (HLX9, HLC9-Compact) & H14 Stream Throughput:"
    & go test -run=^$ "-bench=BenchmarkHandshakeHLX9|BenchmarkHandshakeHLC9Compact|BenchmarkHelixV5Stream16KB|BenchmarkM03Upload1400BBalancedTCP" -benchmem "-benchtime=$BenchTime" "-count=$Count" ./pkg/aether/helix_crypto
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host ""
    Write-Host "[2/3] Conflux Multiplexer Throughput (Single-Stream 1400B, Bulk, 16 Concurrent Streams):"
    & go test -run=^$ "-bench=BenchmarkConfluxHelixV6Throughput|BenchmarkConfluxUpload1400BBalanced|BenchmarkConflux16StreamsTCP" -benchmem "-benchtime=$BenchTime" "-count=$Count" ./pkg/aether/conflux
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host ""
    Write-Host "[3/3] Morph Policy Evaluation Cost:"
    & go test -run=^$ "-bench=BenchmarkSACPolicyEval" -benchmem "-benchtime=$BenchTime" "-count=$Count" ./pkg/aether/morph
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}
