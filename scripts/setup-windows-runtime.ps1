<#
.SYNOPSIS
  Build Windows x64 `krun-vm.exe`, `krun.exe`, static Linux `krun-guest` (via rust-lld, zero WSL),
  and deterministically seal a Windows native runtime directory with 16 MiB parallel SHA-256 chunks.

.PARAMETER RuntimeDir
  Directory containing `krun.dll`, `libkrunfw.dll`, `rootfs.ext4`, and optional `private-state.ext4`.

.PARAMETER ChunkMiB
  Parallel verification chunk size in MiB (default: 16). Set to 0 to disable chunking.

.PARAMETER RootDiskMode
  Optional `raw` or `overlay` default recorded in `bundle.json`.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$RuntimeDir = "",
    [int]$ChunkMiB = 16,
    [ValidateSet("", "raw", "overlay")]
    [string]$RootDiskMode = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $RepoRoot

try {
    $procArch = ($env:PROCESSOR_ARCHITECTURE).ToUpperInvariant()
    if ($procArch -eq "ARM64") {
        $hostTriple = "aarch64-pc-windows-msvc"
        $guestTriple = "aarch64-unknown-linux-musl"
        $linkerEnvVar = "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER"
    } else {
        $hostTriple = "x86_64-pc-windows-msvc"
        $guestTriple = "x86_64-unknown-linux-musl"
        $linkerEnvVar = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER"
    }

    Write-Host "[1/3] Building Windows ($hostTriple) release binaries (krun-vm, krun)..."
    cargo build --release -p krun-vm --bin krun-vm -p cli --bin krun

    Write-Host "[2/3] Cross-compiling static Linux $guestTriple krun-guest (zero WSL)..."
    $sysroot = (rustc --print sysroot).Trim()
    Set-Item -Path "Env:$linkerEnvVar" -Value "$sysroot\lib\rustlib\$hostTriple\bin\rust-lld.exe"
    $env:RUSTFLAGS = "-C linker-flavor=ld.lld -C link-self-contained=yes -C target-feature=+crt-static"
    cargo build --release --target $guestTriple -p krun-vm --bin krun-guest

    $krunVm = Join-Path $RepoRoot "target\release\krun-vm.exe"
    if ($RuntimeDir -ne "") {
        Write-Host "[3/3] Sealing Windows runtime bundle at $RuntimeDir (chunk=${ChunkMiB}MiB)..."
        $sealArgs = @("bundle", "seal", "--dir", $RuntimeDir, "--chunk-mib", "$ChunkMiB")
        if ($RootDiskMode -ne "") {
            $sealArgs += @("--root-disk-mode", $RootDiskMode)
        }
        & $krunVm @sealArgs
        $env:KRUN_VM_RUNTIME_DIR = (Resolve-Path $RuntimeDir).Path
        Write-Host "Running WHP + bundle verification (`krun-vm native-probe --diagnostics`)..."
        & $krunVm native-probe --diagnostics
    } else {
        Write-Host "[3/3] Skipped bundle sealing (pass -RuntimeDir <path> to seal and probe)."
    }
} finally {
    Pop-Location
}
