# Detektions-Tests — User-Mode unter pulzar

Stand: 2026-12-30. Zweck: prüfen, was ein User-Mode-Detektor (und lokales
Kernel-Debugging) unter laufendem pulzar tatsächlich sieht. Abhaken und Ausgaben
sammeln; die Auswertung mache ich anhand der reingepasteten Ausgaben.

## Ablauf

1. Windows **unter pulzar** booten (Stick).
2. Je Punkt den Befehl laufen lassen, Ausgabe kopieren.
3. Ausgabe hierher paste(n) → ich ordne „sauber vs. Tell" ein.
4. Als Gegenprobe wo sinnvoll **dasselbe auf Blech** (ohne pulzar) laufen lassen —
   ein Tell ist immer nur ein *Unterschied* zu Blech.

## Schon geprüft & sauber (nicht erneut nötig)

- **KUSER_SHARED_DATA**: `VirtualizationFlags`/`DbgVirtEnabled` = nur die laufende
  VBS (Status 2), `DbgSecureBootEnabled` konsistent mit Registry. Kein Tell.
- **CPUID-Hypervisor-Bit** (`CPUID.1:ECX[31]`) und Leaves `0x4000_00xx`: von pulzar
  gelöscht/geleert (`exits/src/cpuid.rs`). Coreinfo/Pafish bestätigen das aus
  User-Mode.
- **TSC**: RDTSC/RDTSCP nicht abgefangen, `tsc_offset=0`, kein Scaling. QPC-Bypass
  liest den rohen TSC. Einziger Rest: generische VM-Exit-Latenz (Kategorie D).

---

## A — NT-Struktur-Dumps (lokales Kernel-Debugging)

Werkzeug: **LiveKd** (Sysinternals) oder WinDbg mit lokalem Kernel-Debug
(`bcdedit /debug on` ist dafür *nicht* nötig bei LiveKd; LiveKd macht einen
Live-Snapshot). Aufruf: `livekd -w` (öffnet WinDbg) bzw. `livekd -k kd.exe`.

| # | Befehl | Worauf achten (Tell) |
|---|--------|----------------------|
| A1 | `!pcr` / `dt nt!_KPCR @$pcr` | Hypervisor-spezifische Felder, ungewöhnliche Reserved-Werte |
| A2 | `dt nt!_KPRCB` (aus `!prcb`) | `HvThreadCounters`/Hv*-Felder; auf Blech vs. pulzar vergleichen |
| A3 | `!idt` + `r idtr` | IDT-Basis/Limit; Einträge, die auf Hooks deuten (SVM braucht keine) |
| A4 | `r gdtr` + `dg 0 30` | GDT-Basis/Limit, Selektoren — Abweichung zu Blech |
| A5 | `rdmsr c0000080` (EFER) | **SVME-Bit (Bit 12)**: zeigt ein Kernel-Leser, dass SVM an ist? |
| A6 | `rdmsr c0010114` (VM_CR) | SVM-Lock/SVMDIS-Zustand |
| A7 | `rdmsr c0000103` (TSC_AUX) | Prozessor-/Node-ID, Konsistenz mit `RDTSCP` |
| A8 | `dt nt!_KSYSTEM_TIME` + `!timer` | Zeitquelle (HPET/TSC), Sprünge |

> Hinweis zu A5/A6: EFER.SVME und VM_CR verraten SVM auf **Kernel**-Ebene. Das ist
> kein User-Mode-Vektor, aber ein Kernel-Anti-Cheat liest MSRs. Sag Bescheid, wenn
> wir dahin kommen — dann prüfe ich im Code, ob pulzar EFER/VM_CR auf Gast-Reads
> maskiert (MSR-Handler in `exits/src/msr.rs`).

---

## B — Bekannte HV-/VM-Detektoren

Fertige Suiten, die Dutzende Checks bündeln. Jeweils als Admin laufen lassen,
volle Ausgabe/Log sichern.

| # | Tool | Deckt ab | Capture |
|---|------|----------|---------|
| B1 | **Pafish** (`pafish.exe`) | CPUID-HV-Bit, RDTSC-Timing, VM-Artefakte (Registry/Dateien/MAC-OUI/Geräte) | `pafish.log` |
| B2 | **Al-Khaser** (`x64/Release`) | große Anti-VM/Anti-Debug/Timing/Artefakt-Batterie | Konsolen-Log (`> out.txt`) |
| B3 | **InviZzzible** | VM-Detection-Suite, ähnliche Vektoren | Report-Datei |

Erwartung: HV-Bit-Checks = „kein Hypervisor" (gut). Interessant sind
**Timing**-Zeilen und etwaige **Artefakt**-Treffer (OUI der gespooften MAC,
Geräte-/Registry-Reste). Die spannendste Frage bei B1–B3: meldet irgendeine
Zeile „hypervisor present/timing anomaly"?

---

## C — Sysinternals / NT-Tools

| # | Tool | Worauf achten (Tell) |
|---|------|----------------------|
| C1 | `Get-CimInstance Win32_ComputerSystem \| Select HypervisorPresent` (Bordmittel) bzw. `probe.exe` (dumpt HV-Bit + Vendor 0x40000000/1); **Coreinfo -v** falls installiert | Unter VBS erwartet: Present=True, Vendor „Microsoft Hv", Interface „Hv#1" (konsistent). Kein Bit trotz VBS = Widerspruch |
| C2 | **msinfo32** | Zeile „Ein Hyper-V-Hypervisor wurde erkannt…"; „Virtualisierungsbasierte Sicherheit" |
| C3 | **RAMMap** (Total vs. verbaut) | **RAM-Klau**: meldet Windows weniger physischen RAM als DIMMs verbaut sind? `NumberOfPhysicalPages` gegen SPD/BIOS prüfen |
| C4 | **WinObj** (`\Device`, `\Driver`, `\GLOBAL??`) | VM-/HV-benannte Objekte (pulzar sollte keine anlegen) |
| C5 | **Process Explorer** | fremde Treiber/Prozesse mit HV-Bezug; Signaturen |
| C6 | **Autoruns** | Boot-/Treiber-Einträge, die pulzar verraten (sollte nichts) |

> C3 ist ein echter Verdachtspunkt: ein Typ-1-HV reserviert Speicher. Wenn die von
> Windows gesehene RAM-Summe kleiner ist als verbaut, ist das ein Tell. Siehe
> `drivers/dimm` — wir sollten prüfen, ob pulzars Reservierung aus der
> Firmware-Memory-Map verborgen ist.

---

## D — Timing-Proben (User-Mode)

Kompilierfertig unter [`tools/detektion/`](tools/detektion/): `probe.c` (Timing +
`sidt`/`sgdt`), `descriptors.asm` (MASM-Stub für `sldt`/`str`, da MSVC x64 kein
Inline-Asm kann) und `build.cmd`. In einer **„x64 Native Tools Command Prompt for
VS"** bauen:

```
cd tools\detektion
build.cmd
```

Dann `probe.exe` ein paarmal unter pulzar **und** auf Blech laufen lassen und die
Zahlen vergleichen. Die Probe gibt aus: `rdtsc`/`cpuid` Takte je Iteration (Minimum
aus mehreren Runden, auf eine CPU gepinnt) sowie IDT-/GDT-Basis+Limit und LDTR/TR.

Tell-Kriterien:
- **`cpuid` deutlich über Blech** (Blech ~100–300 Takte, `rdtsc` niedrig) → die
  VM-Exit-Latenz ist messbar. Erwartet und inhärent (siehe
  `tsc-handling-is-stealth-clean`); interessant ist der *Betrag* des Deltas.
- **IDT-/GDT-Basis oder LDTR/TR weichen von Blech ab** → Red-Pill/Scoopy-Tell.
  Bei pass-through-SVM sollten sie identisch sein.

---

## Was mir schicken

Pro Punkt: die rohe Ausgabe (Text) plus, wo möglich, denselben Wert von Blech.
Prioritäten für den ersten Durchgang: **C1/C2/C3** (schnell, hohe Aussagekraft),
**B1** (Pafish), **D** (Timing). A kommt, sobald LiveKd läuft.
