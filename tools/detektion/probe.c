/* probe.c — User-Mode-Detektionsproben unter pulzar.
 *
 * Misst RDTSC-Kosten und CPUID-Exit-Latenz und liest die vier
 * Deskriptor-Tabellenregister aus User-Mode (Red Pill / No Pill / Scoopy).
 * Kein Treiber, keine privilegierten Instruktionen.
 *
 * Bauen (in einer "x64 Native Tools Command Prompt for VS"):
 *     ml64 /nologo /c descriptors.asm
 *     cl  /nologo /O2 probe.c descriptors.obj
 * oder einfach:  build.cmd
 */
#include <stdio.h>
#include <string.h>
#include <intrin.h>
#include <windows.h>

/* In descriptors.asm (MASM), weil MSVC im x64-Modus kein Inline-Asm kann. */
extern unsigned short read_ldt(void); /* SLDT */
extern unsigned short read_tr(void);  /* STR  */

#define ITERS 2000
#define ROUNDS 7

static unsigned long long min_rdtsc(void) {
    unsigned long long best = ~0ull;
    for (int r = 0; r < ROUNDS; r++) {
        unsigned long long t0 = __rdtsc();
        for (int i = 0; i < ITERS; i++) {
            volatile unsigned long long t = __rdtsc();
            (void)t;
        }
        unsigned long long d = (__rdtsc() - t0) / ITERS;
        if (d < best) best = d;
    }
    return best;
}

static unsigned long long min_cpuid(void) {
    unsigned long long best = ~0ull;
    int regs[4];
    for (int r = 0; r < ROUNDS; r++) {
        unsigned long long t0 = __rdtsc();
        for (int i = 0; i < ITERS; i++) {
            __cpuid(regs, 1); /* Leaf 1 wird von pulzar abgefangen */
        }
        unsigned long long d = (__rdtsc() - t0) / ITERS;
        if (d < best) best = d;
    }
    return best;
}

/* Was der Gast-Kernel bei CPUID als Hypervisor sieht: Present-Bit und
   Vendor-/Interface-Leaves. Unter VBS sollte hier "Microsoft Hv" / "Hv#1"
   stehen (konsistent mit Hyper-V); leer/kein Bit waere der Widerspruch. */
static void dump_hypervisor(void) {
    int one[4];
    __cpuidex(one, 1, 0);
    int present = (one[2] >> 31) & 1;

    int vend[4];
    __cpuidex(vend, 0x40000000, 0);
    char vendor[13] = {0};
    memcpy(vendor + 0, &vend[1], 4); /* EBX */
    memcpy(vendor + 4, &vend[2], 4); /* ECX */
    memcpy(vendor + 8, &vend[3], 4); /* EDX */

    int iface[4];
    __cpuidex(iface, 0x40000001, 0);
    char sig[5] = {0};
    memcpy(sig, &iface[0], 4); /* EAX, z.B. "Hv#1" */

    printf("== Hypervisor laut CPUID (Gast-Sicht) ==\n");
    printf("  Present-Bit (CPUID.1:ECX[31]) = %d\n", present);
    printf("  Vendor (0x40000000) = \"%s\"  max-leaf=0x%08x\n", vendor, (unsigned)vend[0]);
    printf("  Interface (0x40000001) = \"%s\"\n\n", sig);
}

/* 64-bit-Pseudo-Deskriptor: [limit:2][base:8]. */
static unsigned long long base_of(const unsigned char *desc) {
    unsigned long long base;
    memcpy(&base, desc + 2, sizeof base);
    return base;
}
static unsigned short limit_of(const unsigned char *desc) {
    unsigned short limit;
    memcpy(&limit, desc, sizeof limit);
    return limit;
}

int main(void) {
    /* Timing stabilisieren: eine CPU, hohe Prioritaet. */
    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    SetThreadAffinityMask(GetCurrentThread(), 1);

    dump_hypervisor();

    unsigned char idt[10] = {0}, gdt[10] = {0};
    __sidt(idt);
    _sgdt(gdt);
    unsigned short ldt = read_ldt();
    unsigned short tr = read_tr();

    unsigned long long rd = min_rdtsc();
    unsigned long long cp = min_cpuid();

    printf("== Timing (Takte/Iteration, Minimum aus %d Runden) ==\n", ROUNDS);
    printf("  rdtsc : %llu   (nativ, nicht abgefangen -> niedrig)\n", rd);
    printf("  cpuid : %llu   (Leaf 1 abgefangen; Blech ~100-300, hoch = Exit sichtbar)\n", cp);
    printf("  Verhaeltnis cpuid/rdtsc: %.1f\n", rd ? (double)cp / (double)rd : 0.0);

    printf("\n== Deskriptor-Register (User-Mode; mit Blech vergleichen) ==\n");
    printf("  IDT base=0x%016llx limit=0x%04x\n", base_of(idt), limit_of(idt));
    printf("  GDT base=0x%016llx limit=0x%04x\n", base_of(gdt), limit_of(gdt));
    printf("  LDTR=0x%04x   TR=0x%04x\n", ldt, tr);
    return 0;
}
