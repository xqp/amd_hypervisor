# Übergabe — Branch `branch/gpu-sppofing`

Stand: 2026-12-30. Weiterarbeit auf Linux (AMD) mit der QEMU-Harness.

## Kurzfassung

Zwei Baustellen dieser Sitzung:

1. **CF8/CFC-Config-Space-Spoofing** (Subsystem-IDs, 0x2c) — **fertig & auf dem
   Stick getestet** (Boot lief, Overlay für 14 Funktionen aktiv, GPU-Treiber OK).
   Commits `9119c0c`, `c898cf3`, `fc1181e`, `ecdd128`.
2. **SetupMode=0-Variablen-Shadow** ("zweiter Durchlauf") — gebaut, kompiliert,
   Host-Tests grün. Commit `8983afb`.
3. **Variablen-Shadow in QEMU zur Laufzeit geprüft** — Ergebnis: er funktioniert
   unter OVMF **prinzipiell nicht** und brach dort den Windows-Boot (`0xc000000d`).
   Ursache lokalisiert, Fix gebaut (Feature `no-variable-spoof`); QEMU bootet
   Windows jetzt wieder. Real-Hardware-Verhalten unverändert. Commit `6ed42d9`.
   Siehe unten.

## Testen auf Linux (AMD) — das ist der sichere Prüfstand

Die QEMU-Harness liegt in `crates/xtask` (`cargo xtask`). Sie braucht
`accel=kvm` → **Linux-Host mit KVM**, und für pulzars SVM-Kern eine **AMD-CPU
mit nested SVM**. Auf Windows geht das nicht (kein KVM; WHPX reicht nested SVM
nicht durch). ARM / reine TCG-Emulation scheiden aus (falsche ISA / QEMU-TCG
kann kein SVM).

Einmalig pro Maschine ein Gast-Image bereitstellen, dann booten:

```
cargo xtask disk windows            # einmalig, Windows-Gast-Disk anlegen
cargo xtask run --os windows --vtpm # baut alles und bootet in QEMU
```

Das OVMF dieser Harness hat **Secure Boot** (SMM + authenticated variables),
also existieren `SecureBoot`/`SetupMode` dort — genau der richtige Prüfstand
für #1. Nützliche Flags: `--gdb` (GDB-Stub auf `127.0.0.1:1234`),
`--serial-log <datei>`, `--no-hypervisor` (Gast ohne pulzar, zum Gegentest).

Features zuschalten, so wie das Deploy-Skript es tut (siehe unten) — die
`run`-Subcommand nimmt die relevanten per `--vtpm`/`--overlay`; `pciconf-spoof`
ggf. in `crates/hv-core/Cargo.toml`-Default oder über die xtask-Buildzeile
ergänzen, falls im QEMU-Lauf gewünscht.

**Wichtige Einschränkung (jetzt konkret belegt):** OVMF ist **kein** Prüfstand
für den Variablen-Shadow (SecureBoot/SetupMode). Seine Kopierquelle für
`GetVariable` ist **kein gewöhnliches, beschreibbares Gast-RAM**, das der
Ein-Byte-Shadow ablösen kann — das Ablösen scheitert am Vorab-Check
(„not a distinct writable RAM byte"). Schlimmer: bis dahin ist die Portal-
Ausgabeseite schon getrappt und wieder freigegeben, und genau dieser Trap-
Zyklus um den `GetVariable`-Kopiervorgang bricht den Firmware-Gast
(`winload` → `0xc000000d`). Der Shadow ist eine **Real-Hardware-Sache**; dort
ist die Quelle beschreibbares RAM und das Ablösen gelingt. In QEMU wird der
Shadow deshalb per `no-variable-spoof` abgeschaltet (s.u.). Der finale
Korrektheitsnachweis für #1/#2 bleibt damit **Real-Hardware** (Deploy+Reboot).

### Verifikationsstand von #1 (hier auf Windows)

- `cargo build --release -p hv-loader -p hv-core` mit und ohne `pciconf-spoof`:
  **grün**.
- `cargo test -p portal -p config -p subsys`: **grün** (8/2/0). Besonders
  relevant:
  - `variable_notifications_match_only_their_relocated_instructions` prüft, dass
    **alle vier** relozierten Symbole exakt auf `xor eax,eax` + `vmmcall`
    sitzen → das neue SetupMode-Asm ist korrekt platziert.
  - `blob_layout_leaves_room_for_parameters_and_boot_services` ist die
    No-Padding-Assertion → das erweiterte `Parameters`-Layout ist lückenlos.
- `cargo fmt --all -- --check` und `cargo clippy` (exits/portal/subsys/hv-core
  + pciconf-spoof): **sauber**.
- **Laufzeit in QEMU: geprüft.** Der Shadow greift unter OVMF nicht (s.
  Einschränkung oben) und brach dort den Boot; mit `no-variable-spoof` (Commit
  `6ed42d9`) bootet Windows wieder durch (`exits: ExitBootServices succeeded;
  8 of 8 processors online`). Das belegt die Mechanik **unterhalb** des Shadows,
  nicht den Shadow selbst — der Shadow bleibt **auf Real-Hardware** zu prüfen.
  Das Asm läuft als Firmware-Kontext im Bootstrap-Pfad → Brick-Risiko bleibt.

## #1 — Was gebaut wurde (SetupMode=0-Shadow)

Design laut deiner Wahl „Zweiter Durchlauf": der `SecureBoot`-Leseblock wurde
für `SetupMode` **dupliziert** — eigenes Symbolpaar, eigene Ausgabeseite,
eigene Host-Transaktion; der Ersatzwert ist **pro Instanz** (SecureBoot → `1`,
SetupMode → `0`).

Geänderte Dateien:

- **`crates/exits/src/variable.rs`** — `Variable` bekommt ein Feld
  `replacement: u8`; `Variable::new(replacement)`; `fault()` reicht
  `self.replacement` an `page::replace` weiter. (Modul-Konstante `REPLACEMENT`
  entfällt.)
- **`crates/exits/src/variable/page.rs`** — `replace`/`initialize`/`patch`
  nehmen den Ersatzwert als Argument; `Shadow` speichert ihn und `verify`
  prüft dagegen.
- **`crates/exits/src/firmware.rs`** — zweite Instanz `setupmode:
  Variable::new(0)` neben `variable: Variable::new(1)`. Dispatch in
  `variable_notification` wählt anhand der Notification die richtige Instanz;
  `variable_fault` probiert beide Ausgabeseiten; `cancel_variable` gibt beide
  zurück; die `running()`-Wächter (Loader, `handed`) decken beide ab.
- **`crates/portal/src/lib.rs`** — `SETUPMODE_NAME` (`"SetupMode\0"`);
  `Parameters` bekommt `setupmode_name` (und `variable_reserved` ist jetzt
  `u64`, damit die Struct lückenlos bleibt — per Test abgesichert);
  `Notification::SetupModeArm`/`SetupModeComplete` (`b"SETUPARM"`/`b"SETUPDON"`)
  + `from_bits` + `notification_at`; zwei neue extern-Symbole; Asm-Const-Tabelle
  um `SETUPMODE_NAME`/`SETUPMODE_ARM`/`SETUPMODE_COMPLETE` erweitert; beide
  `Parameters`-Writes und beide betroffenen Tests mitgezogen.
- **`crates/portal/src/portal.s`** — Subroutine `pulzar_portal_modify_setupmode`
  (Kopie von `pulzar_portal_modify_variable`, eigene Symbole
  `pulzar_portal_setupmode_arm`/`_complete`, eigener Name `SETUPMODE_NAME`,
  gleicher Vendor, eigene `.Lsetupmode_*`-Labels); wird direkt nach
  `pulzar_portal_modify_variable` aufgerufen.

Mechanik unverändert: der einmalige Read läuft im Portal vor `StartImage`; der
Host trappt die Ausgabeseite per NPT, rekonstruiert die Kopierquelle und
schattet das eine Byte. Jetzt eben zwei voneinander unabhängige Transaktionen.

## Variablen-Shadow abschaltbar (`no-variable-spoof`, Commit `6ed42d9`)

Der QEMU-Lauf zeigte: unter OVMF scheitert der Shadow und bricht den Boot
(s. „Wichtige Einschränkung" oben). Lokalisiert per Diagnose, dass **nicht** der
Abbruch in `page::replace`/`fault` schuld ist (der ist sauber), sondern der
Output-Page-Trap-Zyklus selbst, der nur läuft, wenn `arm()` erfolgreich ist:
lehnt `arm()` vor dem Trappen ab, bootet Windows durch.

Daraus der Fix, nach dem bestehenden Deaktivier-Muster (`no-avic`, `dimm`):

- **`crates/config`** — neue Konstante `pub const VARIABLE_SPOOF: bool =
  !cfg!(feature = "no-variable-spoof")` und das Feature `no-variable-spoof`.
  Standard = **an** (Shadow aktiv, echte HW unverändert).
- **`crates/exits/src/variable.rs`** — `Variable::arm` lehnt den Read lautlos ab
  (`return Ok(false)` **vor** `protect`/dem Trap), wenn `!config::VARIABLE_SPOOF`.
  Der Portal überspringt dann `GetVariable` und `VariableComplete` und gibt seine
  Seite frei. Nichts wird getrappt, nichts im Gast gestört.
- **`crates/hv-core`** — Feature `no-variable-spoof = ["config/no-variable-spoof"]`.
- **`crates/xtask/src/esp.rs`** — zieht `hv-core/no-variable-spoof` in **jeden**
  QEMU-Build (der Shadow kann unter OVMF ohnehin nie greifen).

Folge: Deploy/Real-HW (Default-Features: windows-guest, nested, efifb) behält den
Shadow **ohne Änderung**; nur QEMU schaltet ihn ab. Gates: fmt, Host-Tests
(config/exits/xtask), Clippy auf beide Images (mit/ohne Feature) **sauber**.

## #4 — Secure Boot (Einordnung)

Die Maschine bootet mit **deaktiviertem Secure Boot**, pulzar ist eine
unsignierte UEFI-App und kettet direkt `bootmgfw.efi` (kein `shimx64.efi` im
Windows-Pfad). Daraus folgt:

- **shim/MokList/SbatLevel sind gegenstandslos** — werden auf dem Windows-Pfad
  nie befüllt. Ein Detektor, der danach sucht, findet schlicht nichts; kein
  Handlungsbedarf.
- **Reale Restexposition** ist die Authenticode-Image-Signaturprüfung plus die
  Konsistenz von `db`/`dbx` gegenüber einem auf `1` gespooften `SecureBoot`.
  Dafür gibt es **keinen kleinen Byte-Shadow-Fix** — es bräuchte entweder eine
  vollständige `GetVariable`-Interception (db/dbx) oder echtes Signieren. Das
  ist ein großer, separater Aufwand (eigener Branch), bewusst nicht Teil von #1.

#1 (SetupMode=0 neben SecureBoot=1) schließt nur die Inkonsistenz, dass ein
gespooftes `SecureBoot=1` ohne passendes `SetupMode=0` auffällt.

## Offene Punkte

- **Variablen-Shadow auf Real-Hardware prüfen** — QEMU scheidet aus (OVMF kann
  den Shadow nicht, s.o.), also Deploy+Reboot. Die *Mechanik unterhalb* des
  Shadows ist in QEMU bereits grün.
- **`clippy --all-targets`** — scheitert aktuell an **vorbestehend** kaputten
  WIP-Tools (`tools/disk-id`, `tools/hwid-check`, `tpm-guest` lib-test;
  dead_code). Unabhängig von obigem Fix (im sauberen Baum identisch). Beim
  Prüfen entweder diese ausklammern (`--exclude disk-id --exclude hwid-check`)
  oder die Images gezielt klippen (`-p hv-loader -p hv-core [--features …]`).
- **subsys-Logging deployen** (`ecdd128`) — die neuen `subsys:`-Zeilen (je
  Funktion `original → replacement`) sind noch nicht auf dem Stick; braucht
  Reboot, um sie im Log zu sehen.
- **NV-Persistenz** — der GP-Shutdown-Task (`-ShutdownTask` im Deploy-Skript)
  ist **nicht** installiert (braucht Admin-PowerShell). Ohne ihn geht der
  vTPM-NV-Stand über Reboots verloren → BitLocker-Key.
- **pciconf-Grenze** — das 0x2c-Overlay deckt nur den CF8/CFC-Pfad ab. Windows-
  PnP liest Subsystem-IDs über ECAM → dort steht weiter die echte ID. Das
  Overlay schlägt nur CF8/CFC-lesende Detektoren.

## Deploy (Windows, zum Vergleich)

`scripts/deploy-usb.ps1` baut `cargo build --release -p hv-loader -p hv-core
--features <…>` und kopiert `BOOTX64.EFI`/`pulzar.efi` auf den Stick. Relevante
Schalter: `-Vtpm`, `-PciconfCapture`, `-PciconfSpoof`, `-WithTools`,
`-ShutdownTask` (Admin). Default-Features: windows-guest, nested, efifb.
