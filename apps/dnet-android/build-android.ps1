# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the phone app: the shared Rust library, the page, then the package.
#
#   powershell -File apps/dnet-android/build-android.ps1            # debug
#   powershell -File apps/dnet-android/build-android.ps1 -Release   # release (signed only with keystore.properties)
#
# Needs: the Android SDK and NDK (ANDROID_HOME), a JDK 17+ (JAVA_HOME), Gradle 8.13+, Node with pnpm, and the Rust
# targets aarch64-linux-android and x86_64-linux-android. The connection core is read from apps/dnet-android/app/libs;
# crates/xtask/scripts/build-android-core.sh builds it (once, and again when the pinned core changes).
param([switch]$Release, [string]$Gradle = "")

$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
$root = (Resolve-Path "$here/../..").Path

if (-not $env:ANDROID_HOME) { throw "Set ANDROID_HOME to the Android SDK." }
if (-not $env:JAVA_HOME) { throw "Set JAVA_HOME to a JDK, version 17 or newer." }
$ndk = "$env:ANDROID_HOME/ndk/28.2.13676358"
if (-not (Test-Path $ndk)) { throw "NDK 28.2.13676358 is not installed in the Android SDK." }
$bin = "$ndk/toolchains/llvm/prebuilt/windows-x86_64/bin"

if (-not (Test-Path "$here/app/libs/libbox.aar")) { throw "apps/dnet-android/app/libs/libbox.aar is missing: run crates/xtask/scripts/build-android-core.sh first." }

# 1. The shared logic, one library per processor.
$targets = @(
    @{ rust = "aarch64-linux-android"; abi = "arm64-v8a" },
    @{ rust = "x86_64-linux-android"; abi = "x86_64" }
)
foreach ($target in $targets) {
    $name = $target.rust
    $under = $name.Replace("-", "_")
    Set-Item "env:CC_$under" "$bin/${name}29-clang.cmd"
    Set-Item "env:AR_$under" "$bin/llvm-ar.exe"
    Set-Item "env:CARGO_TARGET_$($under.ToUpper())_LINKER" "$bin/${name}29-clang.cmd"
    cargo build --manifest-path "$root/Cargo.toml" -p dnet-mobile --release --target $name
    if ($LASTEXITCODE -ne 0) { throw "the shared library did not build for $name" }
    $out = "$here/app/src/main/jniLibs/$($target.abi)"
    New-Item -ItemType Directory -Force $out | Out-Null
    Copy-Item "$root/target/$name/release/libdnet_mobile.so" "$out/libdnet_mobile.so" -Force
}

# 2. The scripts the page filter's rules call, built from pinned sources (needs git and Node).
node "$here/scripts/page-scripts.mjs" "$root/target/page-scripts" "$here/app/src/main/assets/page-scripts.json"
if ($LASTEXITCODE -ne 0) { throw "the page scripts did not build" }

# 3. The page.
Push-Location "$root/apps/dnet-tray"
try {
    pnpm install --frozen-lockfile
    if ($LASTEXITCODE -ne 0) { throw "pnpm install failed" }
    pnpm build:mobile
    if ($LASTEXITCODE -ne 0) { throw "the page did not build" }
} finally { Pop-Location }

# 4. The package.
if (-not $Gradle) {
    $found = Get-Command gradle -ErrorAction SilentlyContinue
    if ($found) { $Gradle = $found.Source } else { throw "Gradle is not on PATH; pass -Gradle <path to gradle.bat>." }
}
$task = if ($Release) { "assembleRelease" } else { "assembleDebug" }
& $Gradle -p $here --console=plain $task
if ($LASTEXITCODE -ne 0) { throw "the package did not build" }
Get-ChildItem "$here/app/build/outputs/apk" -Recurse -Filter *.apk | ForEach-Object { "{0:N1} MB  {1}" -f ($_.Length / 1MB), $_.FullName }
