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

.EXAMPLE
    .\scripts\deploy-usb.ps1 -Vtpm -ShutdownTask
    Builds with vtpm, copies tpm-nv.exe to the stick, and (as admin) installs a
    Group Policy shutdown script that saves the vTPM's NV memory to <stick>\pulzar.nv
    on every shutdown, so BitLocker's sealed key survives reboots. Requires an
    elevated PowerShell.

.EXAMPLE
    .\scripts\deploy-usb.ps1 -PciconfCapture
    Builds with the pciconf-capture feature: the guest's legacy PCI config
    accesses (ports 0xCF8/0xCFC) are logged by bus/device/function/offset in the
    hypervisor log (read with hv-log) without being changed. Reconnaissance for
    config-space spoofing; off in every other build.

.EXAMPLE
    .\scripts\deploy-usb.ps1 -PciconfSpoof
    Builds with the pciconf-spoof feature: a read of config offset 0x2C
    (subsystem IDs) through the legacy ports (0xCF8/0xCFC) answers with a
    seed-derived replacement for every type-0 endpoint that is not a display
    controller. The GPU and bridges keep their real identity so their drivers
    still bind. Off in every other build.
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
    [switch]$PmuPassthrough,
    [switch]$PciconfCapture,
    [switch]$PciconfSpoof,
    [switch]$WithTools,
    [switch]$ShutdownTask
)

$ErrorActionPreference = 'Stop'

# Installs a Group Policy machine shutdown script that saves the vTPM's NV memory
# to <boot volume>\pulzar.nv before Windows powers off. A shutdown script is the
# one mechanism that runs while the volume is still mounted during shutdown; a
# scheduled task cannot be relied on to finish before power-off. Needs admin.
function Install-NvShutdownScript {
    param(
        [Parameter(Mandatory)] [string]$Label,
        [Parameter(Mandatory)] [string]$ToolExe
    )

    $isAdmin = ([Security.Principal.WindowsPrincipal] `
        [Security.Principal.WindowsIdentity]::GetCurrent() `
    ).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
    if (-not $isAdmin) {
        throw "-ShutdownTask benoetigt eine administrative PowerShell (Als Administrator ausfuehren)."
    }

    $gpMachine = Join-Path $env:SystemRoot 'System32\GroupPolicy\Machine'
    $shutdown = Join-Path $gpMachine 'Scripts\Shutdown'
    New-Item -ItemType Directory -Force -Path $shutdown | Out-Null

    # The tool and the script that drives it live beside each other in the
    # Shutdown folder, so the shutdown script runs even when nothing else is on
    # a path and needs only the stick present to write its output.
    Copy-Item -Force $ToolExe (Join-Path $shutdown 'pulzar-tpm-nv.exe')
    $ps1 = @"
`$ErrorActionPreference = 'SilentlyContinue'
`$vol = Get-Volume | Where-Object { `$_.FileSystemLabel -eq '$Label' -and `$_.DriveLetter } | Select-Object -First 1
if (`$vol) {
    & "`$PSScriptRoot\pulzar-tpm-nv.exe" -o ("{0}:\pulzar.nv" -f `$vol.DriveLetter)
}
"@
    Set-Content -Encoding UTF8 -Path (Join-Path $shutdown 'pulzar-save-nv.ps1') -Value $ps1
    $cmdLines = @(
        '@echo off',
        'powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0pulzar-save-nv.ps1"'
    )
    Set-Content -Encoding ASCII -Path (Join-Path $shutdown 'pulzar-save-nv.cmd') -Value $cmdLines

    # scripts.ini lists the shutdown scripts, as Unicode. Add ours if it is not
    # there already, under the next free index, leaving any others in place.
    $iniPath = Join-Path $gpMachine 'Scripts\scripts.ini'
    $lines = if (Test-Path $iniPath) { @(Get-Content -Encoding Unicode $iniPath) } else { @() }
    $hasOurs = @($lines | Where-Object { $_ -match 'pulzar-save-nv\.cmd' }).Count -gt 0
    if (-not $hasOurs) {
        $indices = @($lines | ForEach-Object {
            if ($_ -match '^\s*(\d+)CmdLine\s*=') { [int]$Matches[1] }
        })
        $next = if ($indices.Count -gt 0) { ($indices | Measure-Object -Maximum).Maximum + 1 } else { 0 }
        if ($lines -notcontains '[Shutdown]') {
            if ($lines.Count -gt 0) { $lines += '' }
            $lines += '[Shutdown]'
        }
        $lines += "${next}CmdLine=pulzar-save-nv.cmd"
        $lines += "${next}Parameters="
        Set-Content -Encoding Unicode -Path $iniPath -Value $lines
    }

    # gpt.ini records which client-side extensions a refresh must run and a
    # version it bumps to notice a change. The scripts extension's GUID pair must
    # be present and the version incremented, or the shutdown script is ignored.
    $gptPath = Join-Path (Split-Path $gpMachine -Parent) 'gpt.ini'
    $scriptsCse = '[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]'
    $gpt = New-Object System.Collections.Generic.List[string]
    if (Test-Path $gptPath) {
        @(Get-Content -Encoding Ascii $gptPath) | ForEach-Object { $gpt.Add($_) }
    } else {
        $gpt.Add('[General]'); $gpt.Add('Version=0')
    }
    if (-not $gpt.Contains('[General]')) { $gpt.Insert(0, '[General]') }

    $hasCseKey = @($gpt | Where-Object { $_ -match 'gPCMachineExtensionNames=' }).Count -gt 0
    $hasScriptsGuid = @($gpt | Where-Object {
        $_ -match [regex]::Escape('{42B5FAAE-6536-11D2-AE5A-0000F87571E3}')
    }).Count -gt 0
    if (-not $hasCseKey) {
        $gpt.Insert($gpt.IndexOf('[General]') + 1, "gPCMachineExtensionNames=$scriptsCse")
    } elseif (-not $hasScriptsGuid) {
        for ($i = 0; $i -lt $gpt.Count; $i++) {
            if ($gpt[$i] -match '^gPCMachineExtensionNames=(.*)$') {
                $gpt[$i] = "gPCMachineExtensionNames=$scriptsCse$($Matches[1])"
            }
        }
    }

    $hasVersion = $false
    for ($i = 0; $i -lt $gpt.Count; $i++) {
        if ($gpt[$i] -match '^Version=(\d+)$') {
            $gpt[$i] = "Version=$([int]$Matches[1] + 1)"
            $hasVersion = $true
        }
    }
    if (-not $hasVersion) { $gpt.Add('Version=1') }
    Set-Content -Encoding Ascii -Path $gptPath -Value $gpt

    Write-Host "==> Shutdown-Skript installiert: speichert vTPM-NV nach <$Label>\pulzar.nv" -ForegroundColor Cyan
    & gpupdate /target:computer /force | Out-Null
}

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot

try {
    # Ensure LLVM tools (clang, lld-link) are on PATH if installed at the standard location.
    $llvmBin = 'C:\Program Files\LLVM\bin'
    if ((Test-Path $llvmBin) -and ($env:PATH -notlike "*$llvmBin*")) {
        $env:PATH = "$llvmBin;$env:PATH"
    }

    # The vtpm image compiles the TPM's C with clang-cl and NASM; make sure both
    # are reachable so a -Vtpm build does not fail for a missing assembler.
    if ($Vtpm) {
        if (-not $env:CC_x86_64_pc_windows_msvc) {
            $env:CC_x86_64_pc_windows_msvc = 'clang-cl'
        }
        $nasm = Get-Command nasm -ErrorAction SilentlyContinue
        if ($nasm) {
            if (-not $env:NASM) { $env:NASM = $nasm.Source }
        } elseif (-not ($env:NASM -and (Test-Path $env:NASM))) {
            $nasmCandidates = @(
                (Join-Path $env:LOCALAPPDATA 'bin\NASM\nasm.exe'),
                'C:\Program Files\NASM\nasm.exe',
                'C:\Program Files (x86)\NASM\nasm.exe'
            )
            $found = $nasmCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
            if ($found) {
                $env:NASM = $found
                $env:PATH = "$(Split-Path $found -Parent);$env:PATH"
            } else {
                Write-Warning "NASM nicht gefunden - der -Vtpm-Build braucht es (winget install NASM.NASM)."
            }
        }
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
    $features.Add('hv-core/vtpm')
    $features.Add('hv-core/trusted-guest') 
    $features.Add('hv-core/pmu-passthrough')
    $features.Add('hv-core/pciconf-capture')
    $features.Add('hv-core/pciconf-spoof')

    if ($Xhci)         { $features.Add('hv-core/xhci') }
    if ($Overlay)      { $features.Add('hv-core/overlay') }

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

    # NASM-Fallback: tpm-guest/build.rs braucht NASM (Reihenfolge: NASM-Variable ->
    # nasm auf PATH -> C:\NASM). Ist die Variable nicht gesetzt und nasm nicht auf
    # PATH, hier selbst an den ueblichen Stellen suchen und NASM setzen.
    if (-not $env:NASM -and -not (Get-Command nasm -ErrorAction SilentlyContinue)) {
        $nasmCandidates = @(
            (Join-Path $env:LOCALAPPDATA 'bin\NASM\nasm.exe'),
            'C:\NASM\nasm.exe',
            (Join-Path $env:ProgramFiles 'NASM\nasm.exe'),
            (Join-Path ${env:ProgramFiles(x86)} 'NASM\nasm.exe')
        )
        $nasmFound = $nasmCandidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
        if ($nasmFound) {
            $env:NASM = $nasmFound
            Write-Host "==> NASM       : $nasmFound (automatisch gefunden)" -ForegroundColor Cyan
        } else {
            Write-Warning "NASM weder in `$env:NASM noch auf PATH noch an den Standardpfaden gefunden - der Build wird es gleich melden."
        }
    }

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

    $toolsOut = Join-Path $repoRoot 'target\release'

    # tpm-nv saves the vTPM's NV memory so BitLocker's sealed key survives a
    # reboot; it belongs on the stick whenever the TPM is built in, and the
    # shutdown script needs it too.
    $tpmNvSrc = Join-Path $toolsOut 'tpm-nv.exe'
    if ($Vtpm -or $ShutdownTask -or $WithTools) {
        Write-Host "==> Baue Guest-Tool (tpm-nv)..." -ForegroundColor Cyan
        & cargo build --release -p tpm-nv
        if ($LASTEXITCODE -ne 0) {
            throw "tpm-nv-Build fehlgeschlagen (Exit-Code $LASTEXITCODE)."
        }
        if (Test-Path $tpmNvSrc) {
            Copy-Item -Force $tpmNvSrc (Join-Path $targetRoot 'tpm-nv.exe')
            $deployed += (Join-Path $targetRoot 'tpm-nv.exe')
        }

        # tpm-ek reads the EKs and EK certificates straight out of the vTPM's
        # NV over the hypervisor, bypassing the OS TPM stack; it is how you get
        # the RSA EK public key for the EK-certificate two-pass.
        $tpmEkSrc = Join-Path $toolsOut 'tpm-ek.exe'
        Write-Host "==> Baue Guest-Tool (tpm-ek)..." -ForegroundColor Cyan
        & cargo build --release -p tpm-ek
        if ($LASTEXITCODE -ne 0) {
            throw "tpm-ek-Build fehlgeschlagen (Exit-Code $LASTEXITCODE)."
        }
        if (Test-Path $tpmEkSrc) {
            Copy-Item -Force $tpmEkSrc (Join-Path $targetRoot 'tpm-ek.exe')
            $deployed += (Join-Path $targetRoot 'tpm-ek.exe')
        }
    }

    if ($WithTools) {
        Write-Host "==> Baue Guest-Tools (hv-log, kprobe)..." -ForegroundColor Cyan
        & cargo build --release -p hv-log -p kprobe-tool
        if ($LASTEXITCODE -ne 0) {
            throw "Tool-Build fehlgeschlagen (Exit-Code $LASTEXITCODE)."
        }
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

    if ($ShutdownTask) {
        if (-not (Test-Path $tpmNvSrc)) {
            throw "tpm-nv.exe wurde nicht gebaut; Shutdown-Task kann nicht eingerichtet werden."
        }
        Install-NvShutdownScript -Label $Label -ToolExe $tpmNvSrc
    }

    Write-Host "`nFertig! Auf $targetRoot aktualisiert:" -ForegroundColor Green
    Get-Item $deployed | Select-Object FullName, Length, LastWriteTime | Format-Table -AutoSize
}
finally {
    Pop-Location
}
