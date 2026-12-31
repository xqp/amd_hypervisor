<#
.SYNOPSIS
    Builds the Pulzar UEFI images and optional guest tools.

.DESCRIPTION
    This script builds the images without deploying them to a USB drive.
    Feature switches match the corresponding options of deploy-usb.ps1.

.EXAMPLE
    .\scripts\build.ps1 -Vtpm -WithTools
#>
[CmdletBinding()]
param(
    [switch]$DebugBuild,
    [switch]$Silent,
    [switch]$NoNested,
    [switch]$NoWindowsGuest,
    [switch]$Vtpm,
    [switch]$Xhci,
    [switch]$Overlay,
    [switch]$TrustedGuest,
    [switch]$PmuPassthrough,
    [switch]$PciconfCapture,
    [switch]$PciconfSpoof,
    [switch]$WithTools
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot

try {
    $llvmBin = 'C:\Program Files\LLVM\bin'
    if ((Test-Path $llvmBin) -and ($env:PATH -notlike "*$llvmBin*")) {
        $env:PATH = "$llvmBin;$env:PATH"
    }

    if ($Vtpm) {
        if (-not $env:CC_x86_64_pc_windows_msvc) {
            $env:CC_x86_64_pc_windows_msvc = 'clang-cl'
        }
        if (-not $env:NASM -and -not (Get-Command nasm -ErrorAction SilentlyContinue)) {
            $nasmCandidates = @(
                (Join-Path $env:LOCALAPPDATA 'bin\NASM\nasm.exe'),
                'C:\NASM\nasm.exe',
                (Join-Path $env:ProgramFiles 'NASM\nasm.exe'),
                (Join-Path ${env:ProgramFiles(x86)} 'NASM\nasm.exe')
            )
            $nasm = $nasmCandidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
            if ($nasm) { $env:NASM = $nasm }
        }
    }

    $features = New-Object System.Collections.Generic.List[string]
    if (-not $NoWindowsGuest) { $features.Add('hv-loader/windows-guest') }
    if (-not $NoNested) {
        $features.Add('hv-loader/nested')
        $features.Add('hv-core/nested')
    }
    if ($Silent) {
        $features.Add('hv-loader/quiet')
        $features.Add('hv-core/quiet')
    } else {
        $features.Add('hv-loader/efifb')
        $features.Add('hv-core/efifb')
    }
    if ($Vtpm)            { $features.Add('hv-core/vtpm') }
    if ($Xhci)            { $features.Add('hv-core/xhci') }
    if ($Overlay)         { $features.Add('hv-core/overlay') }
    if ($TrustedGuest)    { $features.Add('hv-core/trusted-guest') }
    if ($PmuPassthrough)  { $features.Add('hv-core/pmu-passthrough') }
    if ($PciconfCapture)  { $features.Add('hv-core/pciconf-capture') }
    if ($PciconfSpoof)    { $features.Add('hv-core/pciconf-spoof') }

    $cargoArgs = @('build')
    if (-not $DebugBuild) { $cargoArgs += '--release' }
    $cargoArgs += @('-p', 'hv-loader', '-p', 'hv-core', '--features', ($features -join ','))

    Write-Host "==> cargo $($cargoArgs -join ' ')" -ForegroundColor DarkGray
    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) { throw "cargo build fehlgeschlagen (Exit-Code $LASTEXITCODE)." }

    if ($WithTools) {
        $toolPackages = @('hv-log', 'kprobe-tool', 'ntos-tool')
        Write-Host "==> Baue Guest-Tools: $($toolPackages -join ', ')" -ForegroundColor Cyan
        $toolArgs = @('build', '--release')
        foreach ($package in $toolPackages) { $toolArgs += @('-p', $package) }
        & cargo @toolArgs
        if ($LASTEXITCODE -ne 0) { throw "Tool-Build fehlgeschlagen (Exit-Code $LASTEXITCODE)." }
    }

    $profile = if ($DebugBuild) { 'debug' } else { 'release' }
    Write-Host "`nFertig. Artefakte liegen unter target\x86_64-unknown-uefi\$profile\ und target\$profile\." -ForegroundColor Green
}
finally {
    Pop-Location
}
