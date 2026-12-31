# Handover — Boot-Hänger, Weiterarbeit unter Linux/QEMU

Stand: 2026-12-31. Branch: `branch/gpu-sppofing`.

## Lage

Das zuletzt auf den Stick (PULZARWIN, D:) deployte Image **hängt beim Booten**
auf echter Hardware. Weiter geht es unter **Linux mit QEMU**, wo der Hypervisor-
Log direkt sichtbar ist und ein Hänger eingegrenzt werden kann.

**Wichtig:** Der Stick-Deploy (`scripts/deploy-usb.ps1 -Vtpm`) baut nicht nur das
vTPM, sondern erzwingt inzwischen den vollen Feature-Satz:

```
hv-core/vtpm, hv-core/trusted-guest, hv-core/pmu-passthrough,
hv-core/pciconf-capture, hv-core/pciconf-spoof
(+ hv-loader/windows-guest, nested, efifb)
```

Der Hänger kann also an **jedem** dieser Features liegen — nicht nur am vTPM.

## Was diese Session geändert hat (committet)

1. `tpm-guest: collect the vendor identity defines in a config header`
   — TPM-Identität (Manufacturer/Vendor/Firmware/SVN/Type) aus `PlatformVendor.c`
   nach `c/config/TpmConfiguration/TpmPlatformVendor.h`. Reine Umschichtung,
   **kein** Verhaltensänderung.
2. `tpm-guest: add an in-tree VendorInfo.h for the platform version`
   — `c/config/TpmConfiguration/VendorInfo.h` shadowt die Referenz. `PLATFORM_*`
   (die `TPM2_PT_PS_*` / PC-Client-Version) stehen noch auf **0** = wie geerbt,
   also noch **kein** Spoof. Siehe TODO.
3. `vtpm: log each command the guest drives the TPM with`
   — `crates/vtpm/src/crb/device.rs` (`poll()`): pro Command eine `info!`-Zeile
   beim Start (`vtpm: command 0x.. in`) und beim Abschluss
   (`vtpm: command answered, response 0x.., N ticks`). Unter `quiet`/`--silent`
   wegkompiliert. **Das ist das Haupt-Werkzeug zum Eingrenzen des Hängers:**
   die letzte Zeile vor dem Stillstand zeigt den letzten TPM-Command.

Gates grün: `cargo fmt --all --check`, clippy auf dem vtpm-Image, 56 vtpm-Tests.

## QEMU unter Linux

Host-Voraussetzungen (AGENTS.md §4 Linux): `clang`, `llvm-ar`, `lld-link`
(LLVM), **NASM ≥ 2.16.03** (Ubuntu 24.04s 2.16.01 reicht nicht), `qemu`,
`swtpm`. OVMF/Disks/TPM-State legt `xtask` im Per-User-Cache an.

Einmalig eine Gast-Disk provisionieren (interaktiv, einmal pro Maschine):

```sh
cargo xtask disk windows --iso /pfad/zur/win11.iso   # oder: disk linux | disk cachyos
```

Dann hinter dem Hypervisor booten — mit vTPM (zieht in QEMU automatisch ein
`swtpm`-Firmware-TPM hoch):

```sh
cargo xtask run --os windows --vtpm
```

Der Debug-Console-Log (inkl. der `vtpm: command …`-Spur) läuft default nach
**stdio** — man sieht die Commands live mitlaufen.

Nützliche Flags bei einem Hänger:

- `--gdb` — QEMU-GDB-Stub auf `127.0.0.1:1234` (Gast anhalten/inspizieren).
- `--serial-log datei.log` — Log in Datei statt stdio (erste Angabe = Debugcon).
- `--no-hypervisor` — gleicher Gast/Disk **ohne** pulzar: trennt einen
  Hypervisor-Fehler von einem, den der Gast auf dieser HW ohnehin hätte.
- `--boot-menu` — 10 s für Esc ins Firmware-Boot-Menü.

## Eingrenzungs-Strategie für den Hänger

1. `cargo xtask run --os windows --vtpm` bauen und booten. QEMU-`run --vtpm`
   aktiviert **nur** vtpm — **nicht** trusted-guest / pmu-passthrough /
   pciconf-* (die nur der Stick-Deploy erzwingt). Bootet QEMU damit sauber,
   liegt der Hänger an einem der anderen Features oder an echter HW.
2. Letzte `vtpm: command …`-Zeile vor dem Stillstand ansehen — hängt es in einem
   bestimmten TPM-Command (z.B. während der frühen TPM-Nutzung durch die
   Firmware/den Boot-Manager)?
3. Zum Nachstellen der anderen Features in QEMU ggf. das ESP-Staging in
   `crates/xtask/src/esp.rs` erweitern (dort wird derzeit nur `hv-core/vtpm`
   zugeschaltet, `esp.rs:84`).

## Offene TODOs

- **PC-Client-Version eintragen:** `PLATFORM_*` in
  `crates/tpm-guest/c/config/TpmConfiguration/VendorInfo.h` mit den echten
  Werten der Zielmaschine füllen. Unter Linux auf Blech auslesen:
  `tpm2_getcap properties-fixed | grep -i TPM2_PT_PS_`
  (Reihenfolge: PS_FAMILY_INDICATOR, PS_LEVEL, PS_REVISION, PS_YEAR,
  PS_DAY_OF_YEAR), eintragen, vtpm-Image neu bauen. Solange sie 0 sind, ist die
  Plattform-Profil-Version **nicht** gespooft.
- (Das Windows-Hilfsskript `get-tpm-ps.ps1` lag im Scratchpad und ist Windows-
  only; unter Linux `tpm2_getcap` nutzen.)
