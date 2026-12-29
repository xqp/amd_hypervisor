<#
.SYNOPSIS
    Builds pulzar (hv-loader + hv-core) and deploys the UEFI images to the USB stick.

.DESCRIPTION
    Automatically locates the removable USB drive by volume label (default: PULZARWIN),
    builds hv-loader and hv-core with the selected Cargo features, and copies them to:
      <Drive>:\EFI\BOOT\BOOTX64.EFI
      <Drive>:\pulzar.efi

.EXAMPLE
    .\scripts\deploy-usb.ps1
    Builds release images with nested + efifb + windows-guest and copies them to PULZARWIN.

.EXAMPLE
    .\scripts\deploy-usb.ps1 -Silent
    Builds release images with quiet (no logging) + nested + windows-guest.

.EXAMPLE
    .\scripts\deploy-usb.ps1 -Drive E -Vtpm -WithTools
    Builds with vtpm and also rebuilds & copies hv-log.exe and kprobe.exe to E:.
#>
[CmdletBinding()]
param(
    [string]$Label = 'PULZARWIN',
    [string]$Drive = '',
    [switch]$DebugBuild,
    [switch]$Silent,
    [switch]$NoNested,
    [switch]$NoWindowsGuest,
    [switch]$Vtpm,
    [switch]$Xhci,
    [switch]$Overlay,
    [switch]$TrustedGuest,
    [switch]$WithTools
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot

try {
    # Ensure LLVM tools (clang, lld-link) are on PATH if installed at the standard location.
    $llvmBin = 'C:\Program Files\LLVM\bin'
    if ((Test-Path $llvmBin) -and ($env:PATH -notlike "*$llvmBin*")) {
        $env:PATH = "$llvmBin;$env:PATH"
    }

    # Resolve target USB drive letter.
    if ([string]::IsNullOrWhiteSpace($Drive)) {
        $vol = Get-Volume | Where-Object {
            $_.FileSystemLabel -eq $Label -and $_.DriveLetter -ne $null
        } | Select-Object -First 1
        if (-not $vol) {
            throw "Kein Laufwerk mit Label '$Label' gefunden. Stecke den Stick ein oder gib -Drive <Buchstabe> an."
        }
        $driveLetter = [string]$vol.DriveLetter
    } else {
        $driveLetter = $Drive.TrimEnd(':', '\').ToUpperInvariant()
        if ($driveLetter -eq 'C') {
            throw "Abbruch: Laufwerk C: ist kein USB-Stick."
        }
        if (-not (Test-Path "${driveLetter}:\")) {
            throw "Laufwerk ${driveLetter}:\ existiert nicht."
        }
    }

    $targetRoot = "${driveLetter}:\"
    $efiBootDir = Join-Path $targetRoot 'EFI\BOOT'

    # Assemble Cargo features.
    $features = New-Object System.Collections.Generic.List[string]
    if (-not $NoWindowsGuest) {
        $features.Add('hv-loader/windows-guest')
    }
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
    if ($Vtpm)         { $features.Add('hv-core/vtpm') }
    if ($Xhci)         { $features.Add('hv-core/xhci') }
    if ($Overlay)      { $features.Add('hv-core/overlay') }
    if ($TrustedGuest) { $features.Add('hv-core/trusted-guest') }

    $profileDir = if ($DebugBuild) { 'debug' } else { 'release' }
    $cargoArgs = New-Object System.Collections.Generic.List[string]
    $cargoArgs.Add('build')
    if (-not $DebugBuild) {
        $cargoArgs.Add('--release')
    }
    $cargoArgs.Add('-p'); $cargoArgs.Add('hv-loader')
    $cargoArgs.Add('-p'); $cargoArgs.Add('hv-core')
    if ($features.Count -gt 0) {
        $cargoArgs.Add('--features')
        $cargoArgs.Add(($features -join ','))
    }

    Write-Host "==> Ziel-Stick : $targetRoot" -ForegroundColor Cyan
    Write-Host "==> Profil     : $profileDir" -ForegroundColor Cyan
    Write-Host "==> Features   : $($features -join ', ')" -ForegroundColor Cyan
    Write-Host "==> cargo $($cargoArgs -join ' ')" -ForegroundColor DarkGray

    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build fehlgeschlagen (Exit-Code $LASTEXITCODE)."
    }

    $uefiOut = Join-Path $repoRoot "target\x86_64-unknown-uefi\$profileDir"
    $loaderSrc = Join-Path $uefiOut 'hv-loader.efi'
    $coreSrc   = Join-Path $uefiOut 'hv-core.efi'

    New-Item -ItemType Directory -Force -Path $efiBootDir | Out-Null
    Copy-Item -Force $loaderSrc (Join-Path $efiBootDir 'BOOTX64.EFI')
    Copy-Item -Force $coreSrc   (Join-Path $targetRoot 'pulzar.efi')

    $deployed = @(
        (Join-Path $efiBootDir 'BOOTX64.EFI'),
        (Join-Path $targetRoot 'pulzar.efi')
    )

    if ($WithTools) {
        Write-Host "==> Baue Guest-Tools (hv-log, kprobe)..." -ForegroundColor Cyan
        & cargo build --release -p hv-log -p kprobe-tool
        if ($LASTEXITCODE -ne 0) {
            throw "Tool-Build fehlgeschlagen (Exit-Code $LASTEXITCODE)."
        }
        $toolsOut = Join-Path $repoRoot 'target\release'
        $hvLogSrc = Join-Path $toolsOut 'hv-log.exe'
        if (Test-Path $hvLogSrc) {
            Copy-Item -Force $hvLogSrc (Join-Path $targetRoot 'hv-log.exe')
            $deployed += (Join-Path $targetRoot 'hv-log.exe')
        }
        $kprobeSrc = Join-Path $toolsOut 'kprobe.exe'
        if (Test-Path $kprobeSrc) {
            $toolsDir = Join-Path $targetRoot 'tools'
            New-Item -ItemType Directory -Force -Path $toolsDir | Out-Null
            Copy-Item -Force $kprobeSrc (Join-Path $toolsDir 'kprobe.exe')
            $deployed += (Join-Path $toolsDir 'kprobe.exe')
        }
    }

    Write-Host "`nFertig! Auf $targetRoot aktualisiert:" -ForegroundColor Green
    Get-Item $deployed | Select-Object FullName, Length, LastWriteTime | Format-Table -AutoSize
}
finally {
    Pop-Location
}
