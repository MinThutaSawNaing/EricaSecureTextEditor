param(
    [string[]]$Targets = @("aarch64-linux-android", "x86_64-linux-android", "armv7-linux-androideabi"),
    [int]$ApiLevel = 26
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$manifestPath = Join-Path $repoRoot "native\erica_storage\Cargo.toml"
$jniLibsRoot = Join-Path $PSScriptRoot "app\src\main\jniLibs"

$sdkRoot = $env:ANDROID_HOME
if (-not $sdkRoot) { $sdkRoot = $env:ANDROID_SDK_ROOT }
if (-not $sdkRoot) { $sdkRoot = Join-Path $env:LOCALAPPDATA "Android\Sdk" }

$ndkRoot = $env:ANDROID_NDK_HOME
if (-not $ndkRoot) {
    $ndkDir = Join-Path $sdkRoot "ndk"
    if (Test-Path $ndkDir) {
        $latestNdk = Get-ChildItem $ndkDir -Directory | Sort-Object Name -Descending | Select-Object -First 1
        if ($latestNdk) { $ndkRoot = $latestNdk.FullName }
    }
}
if (-not $ndkRoot -or -not (Test-Path $ndkRoot)) {
    throw "Android NDK not found. Set ANDROID_NDK_HOME or install NDK in $sdkRoot\ndk."
}

$toolchainBin = Join-Path $ndkRoot "toolchains\llvm\prebuilt\windows-x86_64\bin"
$clangExe = Join-Path $toolchainBin "clang.exe"
$arPath = Join-Path $toolchainBin "llvm-ar.exe"
if (-not (Test-Path $clangExe)) {
    throw "NDK clang.exe not found at $clangExe"
}

$targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $repoRoot "native\erica_storage\target" }

$targetMap = @{
    "aarch64-linux-android"   = @{
        Abi         = "arm64-v8a"
        ClangTarget = "aarch64-linux-android$ApiLevel"
        LinkerEnv   = "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"
        FlagsEnv    = "CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS"
    }
    "x86_64-linux-android"    = @{
        Abi         = "x86_64"
        ClangTarget = "x86_64-linux-android$ApiLevel"
        LinkerEnv   = "CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER"
        FlagsEnv    = "CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS"
    }
    "armv7-linux-androideabi" = @{
        Abi         = "armeabi-v7a"
        ClangTarget = "armv7a-linux-androideabi$ApiLevel"
        LinkerEnv   = "CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER"
        FlagsEnv    = "CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_RUSTFLAGS"
    }
}

foreach ($target in $Targets) {
    if (-not $targetMap.ContainsKey($target)) {
        throw "Unsupported target: $target"
    }
    $info = $targetMap[$target]

    Write-Host "Building erica_storage for $target ($($info.Abi))..."
    Set-Item -Path "Env:$($info.LinkerEnv)" -Value $clangExe
    Set-Item -Path "Env:$($info.FlagsEnv)" -Value "-C link-arg=--target=$($info.ClangTarget)"
    $env:AR = $arPath

    & cargo build --manifest-path $manifestPath --release --locked --target $target
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build failed for $target"
    }

    $soSource = Join-Path $targetDir "$target\release\liberica_storage.so"
    if (-not (Test-Path $soSource)) {
        throw "Expected shared library not found: $soSource"
    }

    $abiDir = Join-Path $jniLibsRoot $info.Abi
    New-Item -ItemType Directory -Force -Path $abiDir | Out-Null
    Copy-Item -Force $soSource (Join-Path $abiDir "liberica_storage.so")
    Write-Host "Installed $(Join-Path $abiDir 'liberica_storage.so')"
}

Write-Host "All Android Rust libraries built successfully."
