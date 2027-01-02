<#
.SYNOPSIS
    Builds and packages aether-pc.exe alongside a verified signed wintun.dll.

.DESCRIPTION
    Prepares reproducible Windows distribution artifacts compatible with both
    sing-tun v0.9.6 and sing-tun > v0.9.6 (which removes in-memory memmod DLL
    loading in sing-tun@5db8792 and requires signed wintun.dll beside aether-pc.exe).
    Shipping an external signed wintun.dll also avoids Windows Defender / EDR
    in-memory DLL loading heuristics.

    Steps:
      1. Reads and validates semver from repository VERSION.
      2. Builds cmd/aether-pc with CGO_ENABLED=0 -trimpath and injected version.
      3. Locates wintun.dll (explicit -WintunDll, <OutDir>\wintun.dll, or repo root),
         verifies its Authenticode signature (fail-closed unless -AllowUnsignedWintun)
         and SHA-256 digest (enforcing -ExpectedWintunSha256 if supplied).
      4. Stages aether-pc.exe + wintun.dll + SHA256SUMS.txt and writes a release zip.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\package_windows.ps1 -WintunDll C:\wintun\bin\amd64\wintun.dll

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\package_windows.ps1 -Arch amd64 -WintunDll dist\wintun.dll -ExpectedWintunSha256 <64-hex-sha256>
#>
[CmdletBinding()]
param(
    [ValidateSet('amd64', 'arm64', '386')]
    [string]$Arch = 'amd64',

    [string]$OutDir = 'dist',

    [string]$WintunDll = '',

    [string]$ExpectedWintunSha256 = '',

    [switch]$AllowUnsignedWintun,

    [switch]$SkipZip
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$VersionFile = Join-Path $RepoRoot 'VERSION'
if (-not (Test-Path -LiteralPath $VersionFile -PathType Leaf)) {
    throw "VERSION file not found at '$VersionFile'."
}

$Version = (Get-Content -LiteralPath $VersionFile -Raw).Trim()
if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$') {
    throw "Invalid semver in VERSION: '$Version'."
}

if ([System.IO.Path]::IsPathRooted($OutDir)) {
    $ResolvedOutDir = $OutDir
} else {
    $ResolvedOutDir = Join-Path $RepoRoot $OutDir
}
New-Item -ItemType Directory -Path $ResolvedOutDir -Force | Out-Null

# Resolve wintun.dll candidate path.
$DllPath = ''
if ($WintunDll -ne '') {
    if (-not (Test-Path -LiteralPath $WintunDll -PathType Leaf)) {
        throw "Specified -WintunDll does not exist: '$WintunDll'."
    }
    $DllPath = (Resolve-Path -LiteralPath $WintunDll).Path
} else {
    $Candidates = @(
        (Join-Path $ResolvedOutDir 'wintun.dll'),
        (Join-Path $RepoRoot 'wintun.dll')
    )
    foreach ($Candidate in $Candidates) {
        if (Test-Path -LiteralPath $Candidate -PathType Leaf) {
            $DllPath = (Resolve-Path -LiteralPath $Candidate).Path
            break
        }
    }
}

if ($DllPath -eq '') {
    $WintunBinDir = if ($Arch -eq '386') { 'x86' } else { $Arch }
    throw @(
        "External signed wintun.dll not found (checked '$ResolvedOutDir\wintun.dll' and '$RepoRoot\wintun.dll').",
        "sing-tun > v0.9.6 removes embedded memmod loading and requires wintun.dll beside aether-pc.exe.",
        "Download the official signed release from https://www.wintun.net/, extract wintun/bin/$WintunBinDir/wintun.dll,",
        "and re-run with: -WintunDll <path-to-wintun.dll> [-ExpectedWintunSha256 <sha256>]"
    ) -join [Environment]::NewLine
}

# Verify SHA-256 of wintun.dll.
$WintunHash = (Get-FileHash -LiteralPath $DllPath -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "[package_windows] wintun.dll path   : $DllPath"
Write-Host "[package_windows] wintun.dll SHA-256: $WintunHash"

if ($ExpectedWintunSha256 -ne '') {
    $NormExpected = $ExpectedWintunSha256.Trim().ToLowerInvariant()
    if ($NormExpected -notmatch '^[0-9a-f]{64}$') {
        throw "Invalid -ExpectedWintunSha256 (must be 64 hex chars): '$ExpectedWintunSha256'."
    }
    if ($WintunHash -ne $NormExpected) {
        throw "wintun.dll SHA-256 mismatch! Expected '$NormExpected', got '$WintunHash'."
    }
    Write-Host "[package_windows] wintun.dll SHA-256 pin verified."
}

# Verify Authenticode signature of wintun.dll (fail-closed by default).
$Sig = Get-AuthenticodeSignature -LiteralPath $DllPath
$SignerSubject = if ($null -ne $Sig.SignerCertificate) { $Sig.SignerCertificate.Subject } else { '<none>' }
$SignerThumb = if ($null -ne $Sig.SignerCertificate) { $Sig.SignerCertificate.Thumbprint } else { '<none>' }
Write-Host "[package_windows] wintun.dll Authenticode: Status=$($Sig.Status) Subject=$SignerSubject Thumbprint=$SignerThumb"

if ($Sig.Status -ne 'Valid') {
    if ($AllowUnsignedWintun) {
        Write-Warning "Proceeding with non-Valid wintun.dll signature ($($Sig.Status)) because -AllowUnsignedWintun was set."
    } else {
        throw "Refusing to package wintun.dll with non-Valid Authenticode status '$($Sig.Status)' ($($Sig.StatusMessage)). Obtain an officially signed wintun.dll from https://www.wintun.net/ or pass -AllowUnsignedWintun only for local dev testing."
    }
}

# Prepare clean staging directory.
$BundleName = "aether-pc-v$Version-windows-$Arch"
$StageDir = Join-Path $ResolvedOutDir $BundleName
if (Test-Path -LiteralPath $StageDir) {
    Remove-Item -LiteralPath $StageDir -Recurse -Force
}
New-Item -ItemType Directory -Path $StageDir -Force | Out-Null

# Build aether-pc.exe.
$ExePath = Join-Path $StageDir 'aether-pc.exe'
$LdFlags = "-s -w -X proto-lab/pkg/aether/version.Version=$Version"
Write-Host "[package_windows] Building $ExePath (GOOS=windows GOARCH=$Arch, version=$Version)..."

$PrevCGO = $env:CGO_ENABLED
$PrevGOOS = $env:GOOS
$PrevGOARCH = $env:GOARCH
try {
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'windows'
    $env:GOARCH = $Arch
    Push-Location $RepoRoot
    try {
        & go build -trimpath "-ldflags=$LdFlags" -o $ExePath ./cmd/aether-pc
        if ($LASTEXITCODE -ne 0) {
            throw "go build failed with exit code $LASTEXITCODE."
        }
    } finally {
        Pop-Location
    }
} finally {
    $env:CGO_ENABLED = $PrevCGO
    $env:GOOS = $PrevGOOS
    $env:GOARCH = $PrevGOARCH
}

# Copy verified wintun.dll beside aether-pc.exe.
$StagedDll = Join-Path $StageDir 'wintun.dll'
Copy-Item -LiteralPath $DllPath -Destination $StagedDll -Force

# Emit SHA256SUMS.txt in standard sha256sum format.
$ExeHash = (Get-FileHash -LiteralPath $ExePath -Algorithm SHA256).Hash.ToLowerInvariant()
$StagedDllHash = (Get-FileHash -LiteralPath $StagedDll -Algorithm SHA256).Hash.ToLowerInvariant()
if ($StagedDllHash -ne $WintunHash) {
    throw "Staged wintun.dll SHA-256 changed after copy!"
}

$SumsPath = Join-Path $StageDir 'SHA256SUMS.txt'
$SumsContent = @(
    "$ExeHash  aether-pc.exe",
    "$StagedDllHash  wintun.dll"
) -join "`n"
[System.IO.File]::WriteAllText($SumsPath, "$SumsContent`n", (New-Object System.Text.UTF8Encoding($false)))

Write-Host "[package_windows] Staged bundle directory: $StageDir"
Write-Host "[package_windows]   aether-pc.exe : $ExeHash"
Write-Host "[package_windows]   wintun.dll    : $StagedDllHash"

if (-not $SkipZip) {
    $ZipPath = Join-Path $ResolvedOutDir "$BundleName.zip"
    if (Test-Path -LiteralPath $ZipPath) {
        Remove-Item -LiteralPath $ZipPath -Force
    }
    Compress-Archive -Path (Join-Path $StageDir '*') -DestinationPath $ZipPath -Force
    $ZipHash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "[package_windows] Release archive: $ZipPath"
    Write-Host "[package_windows]   zip SHA-256   : $ZipHash"
}
