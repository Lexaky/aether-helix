param(
    [switch]$SkipGoBuild,
    [switch]$Release
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $Root
$DistDir = Join-Path $RepoRoot "dist"
$BuildDir = Join-Path $Root "build"
$AppDir = Join-Path $Root "app"
$LibsJni = Join-Path $AppDir "libs_jni"
$Version = (Get-Content (Join-Path $RepoRoot "VERSION") -Raw).Trim()
if (-not $Version) { throw "VERSION file at repo root is empty or missing." }
$GoLdflags = "-s -w -X proto-lab/pkg/aether/version.Version=$Version"

# Auto-detect JDK (prefer JAVA_HOME, then javac on PATH, then common Windows locations)
$JdkHome = $env:JAVA_HOME
if (-not $JdkHome -or -not (Test-Path (Join-Path $JdkHome "bin\javac.exe"))) {
    $javacCmd = Get-Command javac -ErrorAction SilentlyContinue
    if ($javacCmd) {
        $JdkHome = Split-Path -Parent (Split-Path -Parent $javacCmd.Source)
    } else {
        $candidates = @(
            (Get-ChildItem -Path "C:\Program Files\Eclipse Adoptium","C:\Program Files\Java","A:\" -Directory -Filter "*jdk*" -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -ExpandProperty FullName)
        )
        foreach ($cand in $candidates) {
            if ($cand -and (Test-Path (Join-Path $cand "bin\javac.exe"))) {
                $JdkHome = $cand
                break
            }
        }
    }
}
if (-not $JdkHome -or -not (Test-Path (Join-Path $JdkHome "bin\javac.exe"))) {
    throw "JDK not found. Set JAVA_HOME or ensure javac is on PATH."
}
$JdkBin = Join-Path $JdkHome "bin"

# Auto-detect Android SDK (prefer ANDROID_HOME / ANDROID_SDK_ROOT, then LOCALAPPDATA)
$SdkDir = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } else { Join-Path $env:LOCALAPPDATA "Android\Sdk" }
if (-not (Test-Path $SdkDir)) {
    throw "Android SDK not found at '$SdkDir'. Set ANDROID_HOME or ANDROID_SDK_ROOT."
}
$BuildToolsRoot = Join-Path $SdkDir "build-tools"
$BuildTools = Get-ChildItem -Path $BuildToolsRoot -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1 -ExpandProperty FullName
if (-not $BuildTools) {
    throw "No Android SDK build-tools found under '$BuildToolsRoot'."
}
$PlatformsRoot = Join-Path $SdkDir "platforms"
$PlatformDir = Get-ChildItem -Path $PlatformsRoot -Directory -Filter "android-*" -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1 -ExpandProperty FullName
if (-not $PlatformDir) {
    throw "No Android SDK platforms found under '$PlatformsRoot'."
}
$AndroidJar = Join-Path $PlatformDir "android.jar"

$Javac = Join-Path $JdkBin "javac.exe"
$Keytool = Join-Path $JdkBin "keytool.exe"
$Aapt2 = Join-Path $BuildTools "aapt2.exe"
$D8 = Join-Path $BuildTools "d8.bat"
$Zipalign = Join-Path $BuildTools "zipalign.exe"
$Apksigner = Join-Path $BuildTools "apksigner.bat"

$env:JAVA_HOME = $JdkHome
$env:PATH = "$JdkBin;$env:PATH"

if (-not $SkipGoBuild) {
    Write-Host "[1/7] Compiling Go native core (arm64-v8a & armeabi-v7a, -tags 'with_gvisor', sing-tun gVisor)..."
    New-Item -ItemType Directory -Force -Path "$LibsJni\arm64-v8a","$LibsJni\armeabi-v7a" | Out-Null

    Push-Location $RepoRoot
    $prevCgo = $env:CGO_ENABLED
    $prevGoos = $env:GOOS
    $prevGoarch = $env:GOARCH
    $prevGoarm = $env:GOARM
    try {
        $env:CGO_ENABLED = "0"
        $env:GOOS = "linux"

        $env:GOARCH = "arm64"
        Remove-Item Env:GOARM -ErrorAction SilentlyContinue
        & go build -tags "with_gvisor" -trimpath -ldflags="$GoLdflags" -o "$LibsJni\arm64-v8a\libaether_core.so" ./cmd/aether-android-core
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        $env:GOARCH = "arm"
        $env:GOARM = "7"
        & go build -tags "with_gvisor" -trimpath -ldflags="$GoLdflags" -o "$LibsJni\armeabi-v7a\libaether_core.so" ./cmd/aether-android-core
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally {
        $env:CGO_ENABLED = $prevCgo
        $env:GOOS = $prevGoos
        $env:GOARCH = $prevGoarch
        if ($null -eq $prevGoarm) { Remove-Item Env:GOARM -ErrorAction SilentlyContinue } else { $env:GOARM = $prevGoarm }
        Pop-Location
    }
    Get-Item "$LibsJni\*\libaether_core.so" | Select-Object FullName,Length | Format-Table -AutoSize
}

if (Test-Path $BuildDir) { Remove-Item -Recurse -Force $BuildDir }
New-Item -ItemType Directory -Force -Path "$BuildDir\gen","$BuildDir\classes","$BuildDir\dex",$DistDir | Out-Null

Write-Host "[2/7] Compiling Android resources with aapt2..."
& $Aapt2 compile --dir "$AppDir\res" -o "$BuildDir\res.zip"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[3/7] Linking resources and generating R.java (versionName=$Version)..."
& $Aapt2 link -I $AndroidJar --manifest "$AppDir\AndroidManifest.xml" --version-name $Version --java "$BuildDir\gen" -o "$BuildDir\base.apk" "$BuildDir\res.zip"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[4/7] Compiling Java sources..."
$JavaFiles = @(
    Get-ChildItem -Recurse -Path "$BuildDir\gen" -Filter "*.java" | ForEach-Object { $_.FullName }
    Get-ChildItem -Recurse -Path "$AppDir\src" -Filter "*.java" | ForEach-Object { $_.FullName }
)
& $Javac -encoding UTF-8 -source 11 -target 11 -Xlint:deprecation -classpath $AndroidJar -d "$BuildDir\classes" @JavaFiles
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[5/7] Converting .class -> classes.dex with d8..."
$ClassFiles = Get-ChildItem -Recurse -Path "$BuildDir\classes" -Filter "*.class" | ForEach-Object { $_.FullName }
& $D8 --min-api 26 --lib $AndroidJar --output "$BuildDir\dex" @ClassFiles
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[6/7] Packaging APK with classes.dex + arm64-v8a & armeabi-v7a libaether_core.so..."
# CL-08: Pass filesystem paths strictly via sys.argv (never string-interpolated into Python source).
$PyPack = @'
import sys, zipfile, os

base_apk, out_apk, dex_path, libs_root = sys.argv[1:5]

with zipfile.ZipFile(base_apk, 'r') as zin, zipfile.ZipFile(out_apk, 'w') as zout:
    for item in zin.infolist():
        data = zin.read(item.filename)
        zi = zipfile.ZipInfo(item.filename)
        zi.compress_type = item.compress_type
        zi.external_attr = item.external_attr
        zout.writestr(zi, data)
    zout.write(dex_path, 'classes.dex', compress_type=zipfile.ZIP_DEFLATED)
    for abi in ('arm64-v8a', 'armeabi-v7a'):
        src = os.path.join(libs_root, abi, 'libaether_core.so')
        if not os.path.exists(src):
            raise RuntimeError(f'Missing native core: {src}')
        zi = zipfile.ZipInfo(f'lib/{abi}/libaether_core.so')
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = 0o100755 << 16
        with open(src, 'rb') as f:
            zout.writestr(zi, f.read())
print('Packed unsigned.apk cleanly.')
'@
& python -c $PyPack "$BuildDir\base.apk" "$BuildDir\unsigned.apk" "$BuildDir\dex\classes.dex" "$AppDir\libs_jni"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[7/7] Zipaligning and signing APK (v2+v3)..."
& $Zipalign -f -p 4 "$BuildDir\unsigned.apk" "$BuildDir\aligned.apk"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# CL-08: Never use hardcoded signing passwords and never pass secrets on CLI argv.
# Release builds fail closed unless AETHER_KEYSTORE_PATH and AETHER_KEYSTORE_PASS are provided.
# Non-release builds use an ephemeral debug keystore inside $BuildDir with a random password.
$KsAlias = if ($env:AETHER_KEY_ALIAS) { $env:AETHER_KEY_ALIAS } else { "aether" }
$KsPass = $env:AETHER_KEYSTORE_PASS
$KeyPass = if ($env:AETHER_KEY_PASS) { $env:AETHER_KEY_PASS } else { $KsPass }
if ($Release) {
    $Keystore = $env:AETHER_KEYSTORE_PATH
    if (-not $Keystore -or -not (Test-Path $Keystore)) {
        throw "Release build aborted: set AETHER_KEYSTORE_PATH to an existing release keystore (never auto-generate a release keystore)."
    }
    if (-not $KsPass) {
        throw "Release build aborted: set AETHER_KEYSTORE_PASS (and optionally AETHER_KEY_PASS) in environment."
    }
} else {
    if ($env:AETHER_KEYSTORE_PATH) {
        $Keystore = $env:AETHER_KEYSTORE_PATH
        if (-not $KsPass) {
            throw "Dev build aborted: AETHER_KEYSTORE_PATH is set, so AETHER_KEYSTORE_PASS must also be set in environment."
        }
    } else {
        $Keystore = Join-Path $BuildDir "debug.jks"
        if (-not $KsPass) {
            $rngBytes = New-Object byte[] 24
            [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rngBytes)
            $KsPass = [Convert]::ToBase64String($rngBytes)
            $KeyPass = $KsPass
        }
    }
}

$OutApk = Join-Path $DistDir "aether-android.apk"
$env:AETHER_TMP_KS_PASS = $KsPass
$env:AETHER_TMP_KEY_PASS = $KeyPass
try {
    if (-not $Release -and -not (Test-Path $Keystore)) {
        & $Keytool -genkeypair -v -keystore $Keystore -storepass:env AETHER_TMP_KS_PASS -keypass:env AETHER_TMP_KEY_PASS `
            -alias $KsAlias -keyalg RSA -keysize 2048 -validity 365 `
            -dname "CN=Aether Debug, OU=Dev, O=Aether, C=NL"
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    & $Apksigner sign --ks $Keystore --ks-pass "env:AETHER_TMP_KS_PASS" --key-pass "env:AETHER_TMP_KEY_PASS" --ks-key-alias $KsAlias --out $OutApk "$BuildDir\aligned.apk"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Remove-Item Env:AETHER_TMP_KS_PASS -ErrorAction SilentlyContinue
    Remove-Item Env:AETHER_TMP_KEY_PASS -ErrorAction SilentlyContinue
}

Write-Host "=== Verifying APK Signature ==="
& $Apksigner verify --verbose $OutApk
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "=== APK Badging ==="
& $Aapt2 dump badging $OutApk | Select-String -Pattern "package:|sdkVersion:|targetSdkVersion:|application-label:|native-code:|launchable-activity:"
Get-Item $OutApk | Select-Object FullName,Length | Format-Table -AutoSize
