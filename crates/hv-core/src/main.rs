//! The pulzar hypervisor image.
//!
//! Firmware never starts this image. `hv-loader` maps it at a randomized
//! high-half address and jumps to its entry point with a [`Handoff`] in the
//! first argument register. The core adopts that address space, establishes
//! host descriptor tables and virtualization state, then drops firmware's
//! identity-mapped half.
//!
//! The boot processor enters a guest initialized from the firmware snapshot.
//! Its first instruction is a two-page portal that starts the already-loaded
//! operating-system boot manager and wraps `ExitBootServices`. Only after the
//! original firmware service returns success does the wrapper notify the host,
//! which is where the other processors are started. Each of them joins the same
//! guest and waits there to be started by it, exactly as a processor still in
//! reset would. The portal pages are the only hypervisor-owned pages the guest
//! is ever given code or data through, and only until it has left them behind —
//! nested paging presents the rest of the reserved chunk as an immutable zero
//! page throughout, and the portal as one too once it has been taken back.
//!
//! One page of the chunk is an exception, on a machine whose processors drive
//! the guest's interrupt controller themselves. The hardware requires the
//! controller's register page to translate to memory the guest may write, and
//! redirects every access away from it, so the page is given a frame of the
//! chunk that nothing ever reads — writable, and never read back by anything.
//! The exception lasts until the machine stops trusting the hardware, when the
//! page is withheld for good and the emulator answers for it. So the rest of
//! the chunk is an immutable page of zeroes to the guest for the whole of its
//! life, and this one page is either that frame or nothing at all.
//!
//! The same entry point is also reachable by starting `pulzar.efi` as an
//! ordinary UEFI application, in which case the first argument is a firmware
//! image handle rather than a handoff. That case is detected and refused, never
//! guessed at.

#![no_main]
#![no_std]

// The heap this image installs is what makes an allocating collection usable,
// and uACPI's host answers for allocations of its own out of the same one.
extern crate alloc;

mod error;
mod heap;
mod memory_identity;
mod smbios;
mod uacpi;

use core::{convert::Infallible, ffi::c_void, hint::black_box, panic::PanicInfo};

use acpi::Acpi;
use apic::Apic;
use clock::{Clock, Wall};
use crash::{Cause, Context};
use descriptors::{Descriptors, Interrupt, Tables, Vector, halt};
use exits::{Boot, Exits};
use handoff::{Handoff, HandoffError, OFFER_SECTION, Offer, Switches};
use log::{error, info, trace, warn};
use nested::Nested;
use npt::{Change, Exposure};
use paging::{AddressSpace, Existing, PagingError, chunk};
use partition::{NestedSupport, Partition};
use pci::Pci;
use portal::Portal;
use processor::SvmFeatures;
use snapshot::FirmwareContext;
use spin::Once;
use svm::{
    intercept::{Intercepts1, Intercepts2Flags},
    permissions::MSRPM_BYTES,
};
use uefi_raw::Status;
use vcpu::Vcpu;
use vlapic::Joining;
use x86_64::{PhysAddr, VirtAddr, structures::paging::PhysFrame};

use crate::{error::CoreError, heap::Heap};

/// Bytes of stack the self check writes and reads back after the transition.
const PROBE_BYTES: usize = 256;

/// Microseconds the clock is asked to wait for once it is up, as a check that
/// the delay it produces is the delay that was asked for.
const CLOCK_PROBE_MICROS: u64 = 1000;

/// Byte the stack probe writes. Any value other than zero would do; this one is
/// recognizable in a memory dump and cannot be confused with the zero a page
/// that was never written to reads as.
const PROBE_PATTERN: u8 = 0xA5;

/// `EFER.SVME`, required in the guest save area even though guest SVM use is
/// intercepted and hidden from CPUID.
const EFER_SVME: u64 = 1 << 12;

/// Stack alignment required at a Microsoft x64 call site.
const CALL_STACK_ALIGN: u64 = 16;

/// The one guest this hypervisor runs.
///
/// Established on the boot processor before any other is started, and reached
/// by all of them afterwards: what it holds — the description of the guest's
/// memory and the tag its cached translations carry — is shared by every
/// processor that runs the guest, and none of them owns it.
static PARTITION: Once<Partition> = Once::new();

/// Every register the guest is answered for, as a permission map.
///
/// Built once, from the same lists every processor's own block is built from,
/// and never edited — unlike a processor's live map, which hands the guest
/// registers while the hardware drives its interrupt controller. It is what
/// the guest's own guests may never reach unless the guest asked for that.
static L0_MSRS: Once<[u8; MSRPM_BYTES]> = Once::new();

/// What the loader can offer to boot this image without, for it to read out of
/// the image's file.
#[used]
#[unsafe(link_section = ".pulzar")]
static OFFER: Offer = Offer::new(config::OFFERED);

const _: () = {
    // The attribute above takes a literal only.
    assert!(
        matches!(OFFER_SECTION.as_bytes(), b".pulzar"),
        "the offer is not in the section the loader looks for it in"
    );
};

/// Entry point, reached either by the loader's jump or by firmware starting
/// this image as an application.
///
/// `rust-lld` makes `efi_main` this target's PE entry point, which is the
/// address the loader reads out of the image's own headers. The first integer
/// argument is a handoff pointer in one case and an image handle in the other,
/// so telling the two apart happens before anything is trusted.
///
/// A status is only ever returned on the refusal path. Once a handoff is
/// accepted there is nowhere to return to: the loader jumped rather than
/// called, and its stack is gone.
#[unsafe(no_mangle)]
extern "efiapi" fn efi_main(argument: *const c_void) -> Status {
    // A machine with no output is one nothing can be reported from, not one that
    // must not boot: `log` discards every record while no logger is installed
    // and `emergency` writes nowhere, so what follows runs silently and
    // correctly. Refusing to start instead meant the machines pulzar would not
    // run on were exactly the ones with no serial header — which is most of
    // them.
    let _ = serial::init();
    // SAFETY: `argument` is the first integer argument register, holding either
    // the handoff pointer the loader put there or the image handle firmware
    // passes to an application. Both are readable, and distinguishing them is
    // exactly what this call is for.
    let handoff = match unsafe { Handoff::from_ptr(argument) } {
        Ok(handoff) => handoff,
        Err(error @ HandoffError::NotAHandoff { .. }) => {
            info!("core: {error}");
            error!(
                "core: pulzar.efi is the hypervisor image; boot hv-loader (BOOTX64.EFI) instead"
            );
            return Status::UNSUPPORTED;
        }
        // The magic matched, so the loader jumped here and the two images
        // disagree about the protocol. There is no caller to return a status to.
        Err(error) => {
            error!("core: {error}");
            halt()
        }
    };
    // First of all, so every record of bring-up obeys the filter this boot
    // chose rather than the built-in default.
    serial::set_filter(handoff.log);
    // Before bring-up, because every step of it may ask what this boot goes with.
    config::choose(Switches::from_bits_truncate(handoff.switches));
    match bring_up(handoff) {
        // `bring_up` only ever returns by failing; its success type is
        // uninhabited.
        Ok(never) => match never {},
        Err(error) => {
            error!("core: bring-up failed: {error}");
            // Last, because this is the one moment a machine that has stopped can
            // still be asked what its interrupt controllers were doing — and what
            // they were doing is what an interrupt storm, a lost wakeup and a
            // stranded acknowledgement all show up as.
            vlapic::describe("core");
            crash::stop(Cause::Stopped(&error), Context::NONE)
        }
    }
}

/// Everything from the address space the loader built to one that needs no
/// firmware.
///
/// # Errors
///
/// The first failure of any step. Nothing is rolled back and nothing is
/// retried: a half-adopted address space cannot be handed back to firmware, and
/// the caller halts.
fn bring_up(handoff: &'static Handoff) -> Result<Infallible, CoreError> {
    // SAFETY: the loader built this address space, activated it and jumped here,
    // so it is the live one; its direct map covers the chunk because the loader
    // sized it from the whole physical address space; and no other
    // `AddressSpace` exists in this image.
    let mut space = unsafe { AddressSpace::adopt(&adopted(handoff)?) }?;
    // Before anything logs, so that what follows lands on the screen where one
    // was offered and taken.
    attach_screen(&mut space, &handoff.framebuffer);
    announce(handoff);

    space.describe("core");

    let heap = Heap::establish(&mut space)?;
    heap.describe("core");

    // What becomes of an unclaimed interrupt is one answer for the machine;
    // descriptor tables are one set per processor. Saying the first is what
    // makes the second allowed.
    descriptors::adopt(unclaimed)?;
    descriptors::adopt_fatal(fatal)?;
    Tables::build(&mut space)?.activate()?.describe("core");
    emulate::install()?;
    // With the tables live and before any guest exists, which is the window this
    // belongs in: it claims a vector, and what it claims it for is a fault the
    // host takes deliberately while answering for a guest.
    probe::install()?;

    // SAFETY: this space is the active one, physical memory is reached through
    // its direct map rather than firmware's identity map, and nothing firmware
    // provided is used by the host after this point. Guest firmware remains in
    // physical memory and is reached only through nested translation; the
    // memory map the hypervisor keeps is the copy in the chunk.
    unsafe { space.drop_lower_half() }?;
    info!("core: dropped the firmware half of the address space");

    // Logged on this side of the transition rather than the other, because that
    // is what proves the capture survived it: nothing firmware left is
    // addressable any more, and these numbers come out of the chunk.
    let firmware = inherited(handoff)?;
    firmware.describe("core");

    let acpi = survey_machine(handoff, &space)?;
    start_clock(&mut space, &acpi, handoff)?;

    // The roster first, because everything below it is sized by how many
    // processors firmware described; then the interrupt controllers, which is
    // where this processor learns what it is called; then a block of its own,
    // which cannot come before its descriptor tables because loading a segment
    // selector into `GS` zeroes the base a block is reached through.
    cpu::survey(acpi.madt().processors())?;
    // From here on, "nobody has been told" stops being a safe assumption the
    // address space may make for itself: it can ask how many processors are
    // running instead. The nested page tables answer the same question for
    // themselves, and for the same reason — a change to a guest's memory that
    // reached nobody is complete only while there is nobody to reach.
    paging::shootdown::watch(cpu::online_count)?;
    npt::coherence::watch(cpu::online_count)?;
    // Brought up in the face firmware was using rather than the best one this
    // processor offers. The guest is that same firmware, and it goes on
    // addressing passed-through interrupts the way it already had — so the real
    // controller has to keep spelling a logical destination the way the emulated
    // one does. A guest that moves to x2APIC later takes its own processor's real
    // controller with it.
    let apic = Apic::install(&mut space, acpi.madt(), host_apic_mode(firmware))?;
    apic.describe("core");
    let here = apic::local()?.id();
    cpu::attach(here)?;
    ipi::install()?;
    // The decision about whether the guest's interrupts stay the host's to
    // deliver, taken once where the roster, this processor's own feature words
    // and the face firmware left its controller in are all known.
    let policy = avic::Policy::of_machine(
        cpu::roster()?,
        matches!(firmware.interrupts.mode(), Some(apic::Mode::X2Apic)),
    );
    policy.describe("core");
    // After the interprocessor interrupts it takes a vector from, and before
    // any other processor is started: a controller has to exist before anything
    // can deliver to it, and before the processor it belongs to does.
    //
    // The policy's answer about the wider controller face goes with it, because
    // this is where the one controller seeded from firmware's own register is
    // built and firmware may have left that register in it. Every processor's
    // register page is allocated with its controller.
    vlapic::install(&mut space, firmware, policy.x2apic_offered())?;
    // Running, because this is the processor the guest is entered on. Every
    // other one joins the guest held, however long it has been executing.
    vlapic::claim_processor(here, Joining::Running)?;
    // Beside the controllers and for the same reason: every processor's
    // counters must have somewhere to be before the first of them is claimed.
    // Not where the counters are left to the guest as they are, and
    // then nothing is ever claimed and every question asked of them is
    // answered with nothing.
    if config::pmu() {
        pmu::install()?;
    }

    // After the block, because enabling virtualization snapshots host state that
    // includes the `GS` base a block is reached through, and before any other
    // processor is started, because each of them joins a guest that has to
    // already exist.
    //
    // The tables hardware delivery runs on are built here when the policy hands
    // delivery to the hardware: before the guest they describe has run.
    let avic_tables = policy
        .enabled()
        .then(|| vlapic::provision(&mut space, policy))
        .transpose()?;
    // Whether the guest may run guests of its own is a property of this image,
    // and the identifiers those guests would be tagged with are set aside with
    // the guest's own or not at all.
    // The controller families determine every port that a later virtual base
    // can decode. Publish that immutable permission map before attaching any
    // vCPU; final bus ownership follows the host's ACPI initialization below.
    let pci = Pci::install(&mut space, &acpi)?;
    pci.describe("core");
    // While the address space is still a value, because finding a screen maps
    // its apertures; and before any other processor runs, because each of
    // them records its guest's entries and exits from the first, and a freeze
    // has to be able to reach every one.
    install_crash_report(&mut space, pci, handoff);
    // Kept here rather than published until the machine's namespace has said
    // which ports enter its idle states, because those are intercepted in the
    // same permission map and the map is fixed once a processor can reach it.
    let mut partition = Partition::establish(&mut space, avic_tables, nested_support())?;
    memory_identity::intercept(&mut partition, pci);
    let portal = Portal::place(space.direct_map(), handoff)?;
    // Every description of the guest's memory made here answers with what it
    // made stricter and one barrier discharges all of them, because a barrier is
    // what makes every processor stop using what a description replaced and
    // there is no processor to reach yet. Coalesced rather than taken one at a
    // time for that reason alone: the calls are legal at any time and each would
    // otherwise pay for its own.
    let mut owed = partition.expose(
        &mut space,
        portal.entry(),
        chunk::FRAME_SIZE,
        Exposure::ReadExecute,
    )?;
    owed = owed.and(partition.expose(
        &mut space,
        portal.parameters(),
        chunk::FRAME_SIZE,
        Exposure::ReadOnly,
    )?);
    // Before the guest has ever run, because the first access it makes to one of
    // these regions has to arrive where the region is answered for. The tables no
    // longer require it: they report what taking a region over made stricter, and
    // discharging that is what makes every processor stop using what it replaced.
    //
    // On a machine whose processors drive the controllers, the register page is
    // given to the hardware as the sink its redirection needs, and withheld for
    // good if the machine stops trusting it. On a machine with no hardware
    // delivery the page is trapped once, by the registration below, and stays
    // that way.
    //
    // Either way the page is a region this hypervisor answers for, because an
    // access the hardware declines to perform is reported rather than
    // performed, and performing one of those means performing it against the
    // same device a fault would have reached.
    if policy.enabled() {
        owed = owed.and(partition.sink(&mut space, vlapic::apic_page())?);
    }
    owed = owed.and(partition.interpose(&mut space, [vlapic::region()?])?);
    // The guest is about to be entered with the identity firmware left it, so
    // the tables that say whose machine it is are rewritten now: in place
    // where their memory takes the write, behind carried frames where it
    // does not. Not fatal — the machine's words are still the machine's, and
    // what made the spoof impossible is worth a record rather than a refusal
    // to boot.
    let smbios_owed = match smbios::spoof(&mut space, &partition, handoff) {
        Ok(owed) => owed,
        Err(refused) => {
            warn!("smbios: skipping the identity spoof: {refused}");
            Change::None
        }
    };
    owed = owed.and(smbios_owed);
    owed = owed.and(dsn::interpose(&mut space, &partition, pci));
    partition.barrier(owed)?;

    // The last use of the address space as a value. From here it belongs to the
    // machine rather than to this function, and every processor reaches the same
    // one through the same lock.
    paging::adopt(space)?;

    // The other half of uACPI, and the last subsystem of the host to come up.
    // Everything it can ask for now exists: the heap, the clock, this processor's
    // interrupt controller, the machine's devices — and the address space is
    // reachable through a lock, which is what lets an operation region outside the
    // direct map be mapped at all.
    //
    // Not fatal. What this adds is the namespace and the values firmware's
    // bytecode computes, and nothing the hypervisor needs to run a guest comes
    // from there — the processors, the interrupt routing, the apertures and the
    // counters were all read from the tables during the survey. So a machine whose
    // definition blocks do not load is one pulzar knows the shape of but not the
    // behaviour of, and that is worth a record rather than a refusal to boot.
    let described = uacpi::initialize();
    if let Err(status) = described {
        error!("core: uacpi could not build the machine's namespace: {status}");
    }
    uacpi::describe("core");

    // The one thing read out of the namespace, and why the guest is published
    // only now: a read of a port that enters one of the machine's idle states
    // must exit, so that the processor sleeps where what its guest is owed can
    // wake it — and the namespace is what names those ports. A machine whose
    // namespace did not load still has its instruction-entered states, which
    // are intercepted whatever firmware says.
    prepare_partition(&mut partition, &acpi, described.is_ok(), pci, handoff)?;
    let partition = PARTITION.call_once(|| partition);
    partition.describe("core");
    let (mut vcpu, nested) = paging::with(virtualize)??;
    seed(&mut vcpu, inherited(handoff)?, portal.entry());
    vcpu.describe("core");
    // On the processor the guest is entered on, before it first runs: the TPM
    // runs in the guest's place, which is free for as long as it likes now.
    #[cfg(feature = "vtpm")]
    paging::with(|space| start_tpm(space, &vcpu, handoff))?;

    // No host firmware method may change the bus after its final snapshot.
    // Both DIMM identity surfaces are published before firmware first resumes.
    paging::with(|space| {
        if let Err(error) = memory_identity::activate(space, partition, handoff, pci) {
            warn!("dimm: original module identities retained: {error}");
        }
    })?;

    heap.describe("core");
    cpu::describe("core");
    ipi::describe("core");
    vlapic::describe("core");
    paging::with(|space| self_check(space, handoff))??;
    // The last thing before the guest, and the only part of the host's own
    // bring-up that is undone: the legacy controllers go back to the masks
    // firmware had left them, because a guest that is firmware drives its own
    // periodic timer through them and cannot program them again. Held masked
    // until here, so that nothing they carry can assert while the host is the
    // only thing running and has nowhere to hand an interrupt to — and taken
    // away again the moment firmware's services stop existing.
    if apic::restore_legacy(inherited(handoff)?.interrupts.legacy_masks)? {
        info!("core: legacy controllers put back as firmware had masked them");
    }
    info!("core: host bring-up complete, entering the firmware guest");
    run_guest(&mut vcpu, nested, partition, portal, handoff)
}

/// Finds the screens a report can be drawn on and arms the stop that draws
/// one; nothing in an image built with `no-crash`, which maps no screen.
///
/// Not fatal: a machine with nowhere to draw a report runs just the same.
fn install_crash_report(space: &mut AddressSpace, pci: &'static Pci, handoff: &Handoff) {
    if !config::CRASH {
        return;
    }
    #[cfg(not(feature = "no-crash"))]
    if let Ok(base) = VirtAddr::try_new(handoff.core_image_base)
        && !crash::watchdog::install(base, handoff.core_image_size)
    {
        warn!("core: the watchdog has no calibrated TSC and stays unarmed");
    }
    let boot_framebuffer = Some(&handoff.framebuffer)
        .filter(|screen| screen.usable())
        .and_then(|screen| PhysAddr::try_new(screen.base).ok());
    let screens = amdgpu::discover(space, pci.topology(), boot_framebuffer);
    if let Err(error) = crash::install(screens) {
        warn!("core: a stop will not be reported: {error}");
    }
}

/// Publishes the machine's idle states and installs the live overlay when
/// enabled.
fn prepare_partition(
    partition: &mut Partition,
    acpi: &Acpi,
    described: bool,
    pci: &'static Pci,
    handoff: &Handoff,
) -> Result<(), CoreError> {
    publish_idle_states(partition, acpi, described);
    exits::pciconf::intercept(partition);
    #[cfg(feature = "pciconf-spoof")]
    arm_pciconf_spoof(pci);
    install_overlay(pci, partition, handoff)
}

/// Builds the subsystem-identity overlay table from the PCI topology and
/// installs it, so a read of config offset `0x2C` over the legacy ports answers
/// with a spoofed board for every type-0 endpoint that is not a display
/// controller.
#[cfg(feature = "pciconf-spoof")]
fn arm_pciconf_spoof(pci: &Pci) {
    let targets: alloc::vec::Vec<(u16, u32)> = subsys::targets(pci)
        .iter()
        .map(|target| (target.key, target.subsystem))
        .collect();
    info!(
        "pciconf: subsystem overlay armed for {} function(s)",
        targets.len()
    );
    exits::pciconf::arm(&targets);
}

/// Publishes the machine's idle states as its namespace describes them — none
/// where `described` says the namespace did not load — and intercepts the
/// ports among them in `partition`'s permission map.
fn publish_idle_states(partition: &mut Partition, acpi: &Acpi, described: bool) {
    let cstates = idle::publish(if described {
        uacpi::cstates(acpi.fadt().map(acpi::Fadt::levels))
    } else {
        idle::Cstates::new()
    });
    cstates.describe("core");
    for ports in cstates.ports() {
        partition.intercept_ports(ports);
    }
}

/// Installs the guest-invisible live hypervisor overlay when built with the
/// `overlay` feature.
#[cfg(feature = "overlay")]
fn install_overlay(
    pci: &'static Pci,
    partition: &mut Partition,
    handoff: &Handoff,
) -> Result<(), CoreError> {
    paging::with(|space| {
        overlay::install(space, pci.topology(), partition, &handoff.framebuffer);
    })?;
    Ok(())
}

/// No-op when the image is built without the `overlay` feature.
#[cfg(not(feature = "overlay"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the `overlay`-enabled signature so `bring_up` stays uniform"
)]
fn install_overlay(
    _pci: &'static Pci,
    _partition: &mut Partition,
    _handoff: &Handoff,
) -> Result<(), CoreError> {
    Ok(())
}

/// Starts the TPM of the hypervisor's own, its guest loaded and its TPM
/// powered on.
///
/// Not fatal. The machine's guest runs without the TPM if it does not start,
/// keeping the machine's own, and why is worth a record rather than a refusal
/// to boot. Nothing in a boot that chose to go without it.
#[cfg(feature = "vtpm")]
fn start_tpm(space: &mut AddressSpace, vcpu: &Vcpu, handoff: &Handoff) {
    // The loader reads the TPM's saved NV memory to a reserved run of RAM and
    // names it in the handoff; it is restored only where it is the size the
    // TPM's NV memory is, and otherwise the TPM is manufactured afresh. It is
    // read here, once, before the TPM is powered on — the one time it is read.
    const NV: usize = vtpm::nv_size();
    if !config::vtpm() {
        return;
    }
    let window = space.direct_map();
    let mut saved = [0u8; NV];
    let restore = (handoff.nv_size == NV as u64)
        .then(|| window.ptr::<[u8; NV]>(PhysAddr::new(handoff.nv_base)).ok())
        .flatten()
        .map(|block| {
            // SAFETY: the loader reserved NV bytes at `nv_base` in RAM the
            // window reaches, as `ptr` checked; nothing else writes them, and
            // they are only read here into a buffer of the same size.
            saved.copy_from_slice(unsafe { &*block.as_ptr() });
            &saved[..]
        });
    if restore.is_some() {
        info!("core: the TPM's saved NV memory is restored from the handoff");
    }
    // SAFETY: `virtualize` enabled extended state on this processor, which it
    // does in every image built with the TPM.
    match unsafe { vtpm::start(space.frames(), window, vcpu, restore) } {
        Ok(_) => info!("core: the TPM is powered on"),
        Err(error) => warn!("core: the TPM did not start, the machine keeps its own: {error}"),
    }
}

/// Maps the handoff's frame buffer and offers it to the logging backend.
///
/// The aperture is device memory, which is why this mapping exists at all: the
/// direct map covers RAM only. It is mapped `UncachedMinus`, which lets
/// firmware's MTRRs keep the type they chose for this range — write-combining
/// where firmware wanted scanout performance, uncached where it did not — and
/// the translation stands for as long as the machine does, because the writer
/// on the other side of [`serial::offer_screen`] holds no reference to it that
/// could go stale.
///
/// A machine with no usable screen in its handoff, or one whose aperture will
/// not map, keeps logging through whatever port answered; neither is worth a
/// boot.
fn attach_screen(space: &mut AddressSpace, screen: &handoff::Framebuffer) {
    #[cfg(feature = "efifb")]
    {
        use paging::{CacheType, Protection};

        if !screen.usable() {
            info!("core: no usable screen in the handoff; logging stays on the ports");
            return;
        }
        let span = u64::from(screen.pitch) * u64::from(screen.height);
        // SAFETY: the range is device memory firmware itself drew through as a
        // linear frame buffer, described by firmware's own console mode and
        // carried verbatim in the handoff; nothing else maps or writes this
        // aperture; read-write non-executable is what drawing needs; and the
        // returned handle is dropped without unmapping, which is deliberate —
        // the translation must outlive every log line.
        match unsafe {
            space.map_physical(
                PhysAddr::new(screen.base),
                span,
                Protection::ReadWrite,
                CacheType::UncachedMinus,
            )
        } {
            Ok(mapping) => {
                let address = mapping.addr().as_u64();
                drop(mapping);
                if serial::offer_screen(screen, address) {
                    info!("core: logging attached to the frame buffer at {address:#x}");
                }
            }
            Err(error) => warn!("core: the frame buffer would not map: {error}"),
        }
    }
    #[cfg(not(feature = "efifb"))]
    {
        let _ = (space, screen);
    }
}

/// Enters the guest on the boot processor and stays in its exits until one of
/// them ends the guest, which stops the machine with a report.
///
/// # Errors
///
/// None: the result is the shape [`bring_up`] returns in, and a guest that
/// cannot go on stops the machine rather than returning
/// [`CoreError::Exit`] with whichever exit it stopped at, or with the rule the
/// processor refused its control block for.
fn run_guest(
    vcpu: &mut Vcpu,
    nested: Option<Nested>,
    partition: &'static Partition,
    portal: Portal,
    handoff: &Handoff,
) -> Result<Infallible, CoreError> {
    // The display stops being ours the moment this guest draws on it, which
    // it does as soon as it runs: every record after this point is discarded
    // rather than written under whatever the guest puts there. Ports are not
    // touched — nothing owns them but us.
    serial::retire_screen();
    let mut exits = Exits::new(
        partition,
        portal,
        Boot {
            trampoline: PhysAddr::new_truncate(handoff.ap_trampoline_base),
            attach: ap_main,
        },
        nested,
    );
    // SAFETY: this VCPU was created on this processor and has stayed on it, its
    // control block has not moved, and its save area holds the captured firmware
    // state with the portal as its first instruction — a guest this hypervisor
    // built and is entitled to run.
    let Err(error) = unsafe { exits.run(vcpu) };
    exits.stop(vcpu, Cause::Stopped(&CoreError::from(error)))
}

/// What every processor other than the boot processor runs, for good.
///
/// Reached from the trampoline with nothing but a stack and this address, so
/// the order is forced. Descriptor tables first, because until they are loaded
/// there is no way for this processor to report anything going wrong — a fault
/// before that point is a triple fault and a reset machine. Then its own
/// interrupt controller, which is what its identifier comes from, and only then
/// a block of its own and the interrupts that reach it.
///
/// Once it is one of the machine's it joins the guest, held: the hypervisor has
/// been running on this processor since `ExitBootServices`, but the *guest* has
/// never started it, and it stays held until the guest does. That is not a
/// contrivance to fill the time — it is what the guest sees on any machine with
/// more than one processor, and starting them is what an operating system does
/// with its own startup messages.
fn ap_main() -> ! {
    let (id, descriptors) = match attach() {
        Ok(attached) => attached,
        Err(error) => {
            error!("core: an application processor could not come up: {error}");
            crash::stop(Cause::Stopped(&error), Context::NONE)
        }
    };
    // SAFETY: nothing can deliver below the first external vector. The boot
    // processor masked the legacy controllers before it started this one, and it
    // did so before anything unmasked; every other source on this machine is one
    // this hypervisor programmed, and a vector for one of those is only ever
    // handed out by `descriptors::claim`, which refuses the architecture's own.
    if let Err(error) = unsafe { descriptors.unmask() } {
        error!("core: an application processor could not take interrupts: {error}");
        crash::stop(Cause::Stopped(&error), Context::NONE)
    }
    info!("core: {id} online");
    match join_guest() {
        // `join_guest` only ever returns by failing; its success type is
        // uninhabited.
        Ok(never) => match never {},
        Err(error) => {
            error!("core: an application processor left the guest: {error}");
            crash::stop(Cause::Stopped(&error), Context::NONE)
        }
    }
}

/// Gives an application processor a place in the guest and leaves it there.
///
/// The guest already exists — the boot processor established it before this
/// processor was started — so there is nothing here but this processor's own
/// side of it: a control block, and the exit loop that holds it until the guest
/// starts it.
///
/// # Errors
///
/// [`CoreError::NoPartition`] if this processor came up before the guest
/// existed, [`CoreError::Paging`] if the machine's address space cannot be
/// reached, or [`CoreError::Vcpu`] or [`CoreError::Partition`] if it cannot be
/// given a control block. Whatever ends the guest once it has one stops the
/// machine with a report instead.
fn join_guest() -> Result<Infallible, CoreError> {
    let partition = PARTITION.get().ok_or(CoreError::NoPartition)?;
    let (mut vcpu, nested) = paging::with(virtualize)??;
    vcpu.describe("core");
    let mut exits = Exits::joining(partition, nested);
    // SAFETY: this VCPU was created on this processor and has stayed on it, its
    // control block has not moved, and it holds no guest state at all — the exit
    // loop will not enter it until a startup message from the guest has put the
    // state of a processor coming out of reset into it.
    let Err(error) = unsafe { exits.run(&mut vcpu) };
    exits.stop(&vcpu, Cause::Stopped(&CoreError::from(error)))
}

/// Everything an application processor does before it is one of the machine's.
///
/// # Errors
///
/// The first failure of any step. There is nothing to roll back: a processor
/// that cannot finish this has nothing to go back to, and the caller stops it.
fn attach() -> Result<(cpu::ApicId, Descriptors), CoreError> {
    // Before anything else this processor does with the address space it was
    // started into. The page attribute table is per-processor state that
    // survives INIT, so the shared page tables mean whatever this processor's
    // own copy says they mean — and two processors reading one mapping as two
    // memory types is an aliasing the architecture leaves undefined. The other
    // two are the refusals the boot processor already made, made again here
    // because they are also per-processor.
    establish_processor_state()?;

    // Built while the address space is locked and switched to after it is
    // unlocked: a processor that fell over between the two would otherwise leave
    // that lock held for every processor after it.
    let descriptors = paging::with(Tables::build)??.activate()?;
    // In the face the machine's controllers were installed in, which is not this
    // processor's to choose: every processor has to spell a logical destination
    // the same way, because the I/O controllers are passed through and hardware
    // matches a passed-through interrupt against whichever real register the
    // destination names. A startup command leaves a controller in whatever face
    // it was already in — `INIT` preserves that — so on a machine firmware left
    // in x2APIC this processor arrives there and stays, and the emulated
    // controller its guest has not started yet catches up when the guest asks.
    let id = apic::LocalApic::enable()?.id();
    // The moment this processor can answer for itself, and not a step later: a
    // startup message the guest sends before this is forwarded to real hardware,
    // and real hardware would reset the host out from under whatever this
    // processor is doing. Held rather than running, because the guest has not
    // started this processor and does not know it exists.
    //
    // Before publishing itself as one of the machine's, deliberately. Whoever
    // started this processor waits for exactly that publication and then carries
    // on — so a processor that published first and claimed afterwards would leave
    // a window in which the rest of the machine believes it is up while a guest
    // start-up aimed at it still reaches real silicon.
    vlapic::claim_processor(id, Joining::WaitingForSipi)?;
    cpu::attach(id)?;
    Ok((id, descriptors))
}

/// Establishes the processor state the address space assumes, on whichever
/// processor is running this.
///
/// The boot processor does this inside `AddressSpace::build` and
/// `AddressSpace::adopt`, at the point where it is about to make the mappings.
/// An application processor arrives into an address space that already exists,
/// so it does it here instead — and it has to, because none of this is machine
/// state. The page attribute table, `EFER.NXE` and `CR4` are each per logical
/// processor, and an application processor that skipped this would walk the
/// same tables under different rules.
///
/// # Errors
///
/// [`CoreError::Paging`] if this processor cannot run what the address space
/// needs: no page attribute table, no no-execute bit, 5-level paging, or
/// process-context identifiers enabled.
fn establish_processor_state() -> Result<(), CoreError> {
    paging::cpu::refuse_five_level_paging()?;
    paging::cpu::refuse_process_context_identifiers()?;
    paging::cpu::enable_no_execute()?;
    // SAFETY: this processor is at its entry point. It has mapped nothing of its
    // own, it has read and written nothing through a mapping whose cache bits
    // select anything but entry zero, and its code and stack are write-back
    // mappings the boot processor made. Whether it had to write the register
    // says nothing worth a line: one that firmware left at its reset layout
    // always does.
    unsafe { paging::cpu::establish_pat() }?;
    Ok(())
}

/// Turns virtualization on for the calling processor and gives it a place in
/// the guest.
///
/// Last of the per-processor steps, and it has to be: enabling the extension
/// takes a snapshot of the host state a world switch does not restore by itself
/// — the task register, the `GS` base — and both of those are established by
/// the two steps before it. A snapshot taken any earlier would be restored on
/// every exit, faithfully, and be wrong.
///
/// The control block this produces holds no guest state at all: no instruction
/// pointer, no stack pointer, no segments, nothing to run. It says where a
/// guest would run rather than describing one, and [`Vcpu::describe`] will say
/// in as many words that it would not be entered. What fills it in is a
/// separate step and a different one on each processor — [`seed`] for the one
/// entered at the portal, and a startup message from the guest for every other.
///
/// Where the image lets the guest run guests of its own, this processor's
/// share of those comes with it: the control blocks they are run with are this
/// virtual processor's, and the address space is only lent here.
///
/// # Errors
///
/// [`CoreError::NoPartition`] if this processor came up before the guest
/// existed, [`CoreError::Vcpu`] if the extension cannot be enabled — a
/// processor without it, or firmware having turned it off —
/// [`CoreError::Partition`] if the chunk cannot back a control block, or
/// [`CoreError::Nested`] if the share of the guest's guests cannot be set up.
fn virtualize(space: &mut AddressSpace) -> Result<(Vcpu, Option<Nested>), CoreError> {
    let partition = PARTITION.get().ok_or(CoreError::NoPartition)?;
    let window = space.direct_map();
    // Before this processor first enters a guest. The TPM's own guest runs on
    // a processor in the guest's place, and the guest's vector state is set
    // aside around it with instructions that fault until this is done.
    if config::vtpm() {
        vcpu::xstate::enable();
    }
    // SAFETY: this processor has installed its descriptor tables and attached,
    // so the task register and the `GS` base hold what it will keep using;
    // nothing in this image changes either afterwards, nor any fast-system-call
    // register. Every processor reaches this once, on its own way up.
    let host = unsafe { vcpu::Host::install(space.frames(), window) }?;
    host.describe("core");

    let mut vcpu = partition.attach(host, space)?;
    #[cfg(not(feature = "no-crash"))]
    crash::watchdog::attach(&mut vcpu);
    // Before the first entry: from here on the counters count only the guest.
    if config::pmu() {
        pmu::claim();
    }
    vcpu.primary_control_mut().intercept_1 |= Intercepts1::CPUID | Intercepts1::INVLPGA;
    // A shutdown and a double fault too, which are the guest stopping: without
    // the first a triple fault in the guest resets the whole machine, with
    // nothing said, and the second is where what led to one can still be
    // seen. Either stops the machine with a report — so not in an image built
    // with `no-crash`, which has none, and where a reset is the better end.
    if config::CRASH {
        vcpu.primary_control_mut().intercept_1 |= Intercepts1::SHUTDOWN;
        vcpu.primary_control_mut().intercept_exceptions = vcpu
            .primary_control()
            .intercept_exceptions
            .with(Vector::DOUBLE_FAULT);
    }
    vcpu.primary_control_mut().intercept_2 = vcpu.primary_control().intercept_2.with_flags(
        Intercepts2Flags::VMMCALL
            | Intercepts2Flags::VMLOAD
            | Intercepts2Flags::VMSAVE
            | Intercepts2Flags::STGI
            | Intercepts2Flags::CLGI
            | Intercepts2Flags::SKINIT,
    );
    vcpu.intercept_msrs(window, answered_msrs())?;
    // A guest that runs guests of its own saves and loads the state a world
    // switch leaves to software around every one of their exits. Where the
    // processor can do that for the guest without an exit it is asked to, and
    // the two instructions stay intercepted for as long as the guest has not
    // enabled the extension — the guest's share of it moves them from there.
    if config::nested()
        && processor::svm()
            .is_some_and(|svm| svm.features.contains(SvmFeatures::VMSAVE_VIRTUALIZATION))
    {
        let control = vcpu.primary_control_mut();
        control.virtualization_control = control.virtualization_control.with_vmsave_vmload(true);
    }
    let nested = config::nested()
        .then(|| {
            let l0_msrs = L0_MSRS.call_once(|| {
                let mut map = [0; MSRPM_BYTES];
                vcpu::guest_permissions(&mut map, answered_msrs());
                map
            });
            Nested::new(
                partition,
                &mut vcpu,
                space.frames(),
                window,
                l0_msrs,
                nested_features(),
            )
        })
        .transpose()?;
    Ok((vcpu, nested))
}

/// What nested virtualization support this boot asks the partition to reserve.
fn nested_support() -> NestedSupport {
    if !config::nested() {
        NestedSupport::Disabled
    } else if config::NESTED_NPT {
        NestedSupport::Composed
    } else {
        NestedSupport::Base
    }
}

/// The nested-SVM extensions compiled into this image.
const fn nested_features() -> SvmFeatures {
    let mut features = SvmFeatures::empty();
    if config::NESTED_NPT {
        features = features.union(SvmFeatures::NESTED_PAGING);
    }
    if config::NESTED_GMET {
        features = features.union(SvmFeatures::GUEST_MODE_EXECUTE_TRAP);
    }
    if config::NESTED_SSS {
        features = features.union(SvmFeatures::SUPERVISOR_SHADOW_STACK);
    }
    if config::NESTED_NEXT_RIP {
        features = features.union(SvmFeatures::NEXT_RIP);
    }
    if config::NESTED_LBR {
        features = features.union(SvmFeatures::LBR_VIRTUALIZATION);
    }
    if config::NESTED_VMCB_CLEAN {
        features = features.union(SvmFeatures::VMCB_CLEAN);
    }
    if config::NESTED_FLUSH_BY_ASID {
        features = features.union(SvmFeatures::FLUSH_BY_ASID);
    }
    if config::NESTED_DECODE_ASSISTS {
        features = features.union(SvmFeatures::DECODE_ASSISTS);
    }
    if config::NESTED_PAUSE_FILTER {
        features = features.union(SvmFeatures::PAUSE_FILTER);
    }
    if config::NESTED_PAUSE_FILTER_THRESHOLD {
        features = features.union(SvmFeatures::PAUSE_FILTER_THRESHOLD);
    }
    if config::NESTED_VGIF {
        features = features.union(SvmFeatures::VGIF);
    }
    if config::NESTED_VNMI {
        features = features.union(SvmFeatures::VNMI);
    }
    features
}

/// The registers the guest is answered for here, which its own block
/// intercepts besides the ones `vcpu` intercepts on its own account.
///
/// The guest's own controller answers for the first kind, so none of them may
/// reach the real one underneath. The guest's own copy of the memory-type
/// ranges and their control fields in `SYSCFG` answers for the second: they
/// decide nothing about a guest's memory while nested paging is on, and
/// everything about the host's — one set per core, shared with the sibling
/// thread — so guest writes must not reach the host's copies. The guest's
/// performance counters answer for the third: their selects must reach the
/// machine qualified so that nothing of this hypervisor's is counted — except
/// in the image that leaves them to the guest as they are, where its accesses
/// reach them directly.
fn answered_msrs() -> impl Iterator<Item = u32> {
    vlapic::intercepted()
        .chain(exits::mtrr::intercepted())
        .chain(config::pmu().then(pmu::intercepted).into_iter().flatten())
}

/// Puts the state firmware was running with into a virtual processor, with the
/// portal as its first instruction.
///
/// The one processor that reaches the guest this way. Every other one is
/// started by the guest itself and gets the state a processor coming out of
/// reset has, which is nothing of firmware's at all.
///
/// Three edits to what was captured, and each of them is required rather than
/// chosen. The instruction pointer becomes the portal's, because that is where
/// the guest is being entered. The stack pointer is realigned, because the
/// capture happened part-way through a call and the portal makes calls of its
/// own. And the virtualization-enable bit is set, without which the processor
/// refuses to enter a guest — guest use of the extension is intercepted and
/// hidden from `CPUID` regardless, so nothing comes of the guest seeing it.
fn seed(vcpu: &mut Vcpu, firmware: &FirmwareContext, entry: PhysAddr) {
    *vcpu.primary_save_mut() = firmware.cpu;
    vcpu.primary_save_mut().rip = entry.as_u64();
    vcpu.primary_save_mut().rsp &= !(CALL_STACK_ALIGN - 1);
    vcpu.primary_save_mut().efer |= EFER_SVME;
}

/// Establishes the timebase from whichever counter the machine turned out to
/// have.
///
/// It comes after the firmware tables because it is built out of them — where
/// the event timer is, and what its fallback would be — and after the lower
/// half is gone because the counter is reached through a mapping of pulzar's
/// own, like everything else from here on.
///
/// The wall-clock reading in the boot protocol is what the clock counts forward
/// from. Zero is how the loader says firmware would not give it one, which is a
/// hypervisor with a monotonic clock and no dates, not a failure.
///
/// # Errors
///
/// [`CoreError::Clock`] if the machine describes no counter of known rate, if
/// nothing here can keep time on it, or if the counter's registers cannot be
/// reached.
fn start_clock(
    space: &mut AddressSpace,
    acpi: &Acpi,
    handoff: &Handoff,
) -> Result<Clock, CoreError> {
    let boot = (handoff.boot_wall_nanos != 0).then(|| Wall::from_nanos(handoff.boot_wall_nanos));
    let clock = Clock::install(space, acpi, boot)?;
    clock.describe("core");

    // A measured delay, because a clock that is out by an order of magnitude
    // still logs a plausible frequency, and the first thing that will depend on
    // this is a bring-up delay that has to be real.
    let before = clock.now();
    clock.sleep_micros(CLOCK_PROBE_MICROS);
    info!(
        "core: clock slept {CLOCK_PROBE_MICROS} us, measured {} ns",
        (clock.now() - before).as_nanos()
    );
    Ok(clock)
}

/// Reads the machine's own description out of firmware's tables.
///
/// Everything the hypervisor will need to know about the hardware that is not
/// discoverable from the processor itself comes from here: how many processors
/// there are, how interrupts reach them, and where PCI Express configuration
/// space is mapped. It is parsed into memory of the hypervisor's own, because
/// the tables themselves stay firmware's and are handed on to whatever boots
/// next.
///
/// uACPI is what finds and checks the tables, so it is brought as far up as it
/// can be here: the root pointer and the direct map are published, and its
/// table subsystem is started on nothing but those and the log. The rest of it
/// — the namespace, and the bytecode that builds it — comes at the end of
/// bring-up, because interpreting bytecode needs a clock, a set of interrupt
/// controllers and the machine's devices, and every one of those is found in
/// the tables read here.
///
/// # Errors
///
/// [`CoreError::Uacpi`] if firmware published no root pointer or its table
/// directory cannot be read, or [`CoreError::Acpi`] if a table pulzar parses
/// does not hold what it should — or if the machine has no MADT, without which
/// its other processors could never be started.
fn survey_machine(handoff: &Handoff, space: &AddressSpace) -> Result<Acpi, CoreError> {
    // The direct map rather than a mapping of its own, because every table a
    // machine has is in memory firmware's memory map described — and the map is a
    // base and a length, so reaching one costs no page table and no lock.
    uacpi::attach(space.direct_map(), handoff.acpi_rsdp);
    uacpi::early_tables()?;
    let acpi = Acpi::collect()?;
    acpi.describe("core");
    Ok(acpi)
}

/// Logs the layout the loader described, so the serial log holds both sides of
/// the protocol rather than only the side that wrote it.
fn announce(handoff: &Handoff) {
    info!(
        "core: handoff v{} accepted, {} bytes",
        handoff.version, handoff.size
    );
    info!(
        "core: image at {:#x}, {:#x} bytes; stack at {:#x}, {:#x} bytes",
        handoff.core_image_base, handoff.core_image_size, handoff.stack_base, handoff.stack_size
    );
    info!(
        "core: chunk at {:#x}, {:#x} bytes; pml4 at {:#x}",
        handoff.chunk_base, handoff.chunk_size, handoff.page_table_root
    );
    info!(
        "core: direct map at {:#x}, {:#x} bytes; window at {:#x}, {:#x} bytes",
        handoff.direct_map_base,
        handoff.direct_map_size,
        handoff.mapping_window_base,
        handoff.mapping_window_size
    );
    info!(
        "core: {} memory descriptors at {:#x}, physical memory ends at {:#x}",
        handoff.memory_map_entries, handoff.memory_map, handoff.top_of_ram
    );
    info!("core: acpi root pointer at {:#x}", handoff.acpi_rsdp);
    info!(
        "core: this boot goes with {:?} of {:?}",
        Switches::from_bits_truncate(handoff.switches) & config::OFFERED,
        config::OFFERED
    );
    match (handoff.boot_wall_nanos != 0).then(|| Wall::from_nanos(handoff.boot_wall_nanos)) {
        Some(wall) => info!("core: firmware's clock read {wall} during the loader"),
        None => info!("core: the loader got no wall-clock time from firmware"),
    }
}

/// The address-space description the paging subsystem adopts, out of the boot
/// protocol.
///
/// Every address is validated rather than assumed. The two images are separate
/// files that can be staged independently, and a handoff whose magic and
/// version both check out can still name an address this processor has no way
/// to form.
///
/// # Errors
///
/// [`CoreError::BadAddress`] for a value that is not a representable physical
/// or canonical virtual address, or [`CoreError::Paging`] if the page table
/// root is not frame-aligned.
fn adopted(handoff: &Handoff) -> Result<Existing, CoreError> {
    let root = phys(handoff.page_table_root)?;
    Ok(Existing {
        layout: handoff.chunk_layout,
        chunk_base: phys(handoff.chunk_base)?,
        chunk_size: handoff.chunk_size,
        root: PhysFrame::from_start_address(root).map_err(|_| PagingError::Misaligned {
            value: root.as_u64(),
            align: chunk::FRAME_SIZE,
        })?,
        direct_map_base: virt(handoff.direct_map_base)?,
        direct_map_size: handoff.direct_map_size,
        mapping_window_base: virt(handoff.mapping_window_base)?,
        mapping_window_size: handoff.mapping_window_size,
    })
}

/// Proves the surviving address space still does the three things everything
/// after this depends on.
///
/// A read through the direct map, a write to the stack, and a walk of our own
/// page tables. Dropping one page table entry too many would have broken at
/// least one of them, and finding that out here — with serial working and a
/// handler installed for every exception — beats finding it out as a fault
/// somewhere with no context left.
///
/// # Errors
///
/// [`CoreError::SelfCheckFailed`] naming whichever check did not hold, or
/// [`CoreError::BadAddress`] if the image base in the handoff is not canonical.
fn self_check(space: &mut AddressSpace, handoff: &Handoff) -> Result<(), CoreError> {
    // `black_box` forces a real load: the magic was already read before the
    // transition, and a cached value would make this check prove nothing.
    if black_box(handoff).magic != Handoff::MAGIC {
        return Err(CoreError::SelfCheckFailed {
            what: "reading the chunk through the direct map",
        });
    }

    let mut probe = [0_u8; PROBE_BYTES];
    probe.fill(PROBE_PATTERN);
    if black_box(&probe).iter().any(|byte| *byte != PROBE_PATTERN) {
        return Err(CoreError::SelfCheckFailed {
            what: "writing to the stack",
        });
    }

    let image = virt(handoff.core_image_base)?;
    let mapped = space
        .translate(image)
        .map_err(|_| CoreError::SelfCheckFailed {
            what: "translating this image's own base",
        })?;
    info!("core: self check passed, {image:#x} still translates to {mapped:#x}");

    Ok(())
}

/// What becomes of an interrupt no handler claimed.
///
/// This is where an interrupt will be handed to a guest, once there is a guest
/// to hand it to. Until then the two kinds go opposite ways, and what separates
/// them is whether returning resolves anything.
///
/// An external interrupt is something the machine was already doing before
/// pulzar existed — firmware's timer is the one that arrives first — and
/// returning from it drops it, which is the whole of what can be done with an
/// interrupt that has no owner yet. It is still reported: an unexpected vector
/// is the hypervisor learning something about the machine it is on.
///
/// An exception cannot be dropped. The processor raised it about the very
/// instruction it would go back to, so returning without changing anything
/// raises it again, and again. At this stage it also means an invariant of the
/// address space or of the descriptor tables is already broken, which is not
/// something to continue past: it stops here, with everything the processor
/// said about it on the record.
///
/// Dropping one also means acknowledging it. The local interrupt controller
/// holds an interrupt in service until it is told otherwise, and goes on
/// refusing everything of that priority or lower until it is — so a processor
/// that ignored one without saying so would quietly stop accepting a whole
/// class of interrupts for the rest of its life. Reinjecting into a guest is
/// what will take this over, and acknowledging is part of that too. The
/// non-maskable interrupt is the one arrival that is not acknowledged: nothing
/// holds it in service, and an acknowledgement it did not need would end
/// whatever interrupt actually is.
///
/// # What this may not do
///
/// It is entered from the interrupt path, so it takes no lock the interrupted
/// code could be holding. For everything masking holds off, [`log`] is such a
/// lock and is safe to take, because the backend masks interrupts for a whole
/// line. For the two kinds that arrive anyway — an exception, and the
/// non-maskable interrupt — it is not, and the report goes straight to the port
/// through [`serial::emergency`] instead.
fn unclaimed(interrupt: &Interrupt) {
    // The non-maskable vector also satisfies `is_exception`, so handle it first.
    // Not acknowledged, because nothing holds a non-maskable interrupt in
    // service and an acknowledgement it did not need would retire whatever
    // really is. Recorded against this processor's emulated controller so that
    // its guest is given one on the way back in, which is where the
    // architecture's blocking rules can be honoured.
    if interrupt.vector() == Vector::NON_MASKABLE {
        if let Err(error) = vlapic::raise_nmi() {
            serial::emergency(format_args!("core: unclaimed {interrupt}: {error}"));
        }
        return;
    }
    if interrupt.vector().is_exception() {
        crash::stop(Cause::Host(interrupt), Context::NONE)
    }
    // Every other unclaimed arrival is the guest's. On a machine whose I/O
    // controllers are passed through, a vector nothing in the hypervisor
    // claimed is one the guest programmed a device to send — and whether real
    // hardware may be acknowledged now depends on how it was triggered, which
    // is what the controller works out.
    trace!("core: unclaimed {interrupt}");
    if consumed(interrupt.vector()) {
        return;
    }
    if let Err(error) = vlapic::arrived(interrupt.vector()) {
        warn!("core: ignoring unclaimed {interrupt}: {error}");
        if let Err(error) = apic::end_of_interrupt() {
            error!(
                "core: could not acknowledge {}: {error}",
                interrupt.vector()
            );
        }
    }
}

/// What stops the machine when the descriptor tables meet an event nothing
/// may return from — a double fault or a machine check in the host — or find
/// themselves in a state nothing can carry on from: halts this processor
/// alone in an image built with `no-crash`.
fn fatal(what: core::fmt::Arguments<'_>) -> ! {
    crash::stop(Cause::Host(&what), Context::NONE)
}

/// Whether an arrival on `vector` was raised by a USB host controller for
/// events the guest is not to see, and has been acknowledged without being
/// given to it.
///
/// The controllers' layer moves the events of every interrupter that can
/// have raised it first, so an arrival the guest is owed finds them in its
/// rings.
#[cfg(feature = "xhci")]
fn consumed(vector: Vector) -> bool {
    if xhci::machine::classify(vector.number()) != xhci::interrupt::Verdict::Suppress {
        return false;
    }
    if let Err(error) = vlapic::suppressed(vector) {
        warn!("core: could not acknowledge {vector}: {error}");
    }
    true
}

/// Never: nothing but the guest raises the interrupts it is given.
#[cfg(not(feature = "xhci"))]
const fn consumed(_: Vector) -> bool {
    false
}

/// A physical address out of the boot protocol.
///
/// # Errors
///
/// [`CoreError::BadAddress`] if the value has bits set above the physical
/// address space.
fn phys(value: u64) -> Result<PhysAddr, CoreError> {
    PhysAddr::try_new(value).map_err(|_| CoreError::BadAddress { value })
}

/// A virtual address out of the boot protocol.
///
/// # Errors
///
/// [`CoreError::BadAddress`] if the value is not canonical.
fn virt(value: u64) -> Result<VirtAddr, CoreError> {
    VirtAddr::try_new(value).map_err(|_| CoreError::BadAddress { value })
}

/// Which face the host's own controllers are brought up in.
///
/// Firmware's, because the guest *is* firmware and it goes on addressing the
/// machine the way it already was. Everything it programmed outside its own
/// controller — every logical destination in an I/O controller's redirection
/// table, every device message — is passed through untouched and matched by
/// hardware against the real controller's logical destination register, which
/// the two faces do not spell the same way. Coming up in the other face would
/// mean every one of those interrupts arriving at the wrong processor or at
/// none.
///
/// A controller firmware had switched off, or a processor that has none, leaves
/// nothing to match: the emulated controller is seeded switched off too, and
/// the only face its guest can switch it on into is the older one. So that is
/// where the real controller waits for it.
fn host_apic_mode(firmware: &FirmwareContext) -> apic::Mode {
    firmware.interrupts.mode().unwrap_or(apic::Mode::XApic)
}

/// The state firmware was running with, out of the chunk.
///
/// The loader captured it before it had modified anything and left it beside
/// the boot protocol, because by now there is nowhere else it could come from:
/// the registers it describes hold pulzar's values, and firmware's own copies
/// of what it does not hold are in memory that is no longer addressable.
///
/// # Errors
///
/// [`CoreError::BadAddress`] if the handoff names an address this processor
/// cannot form.
fn inherited(handoff: &Handoff) -> Result<&'static FirmwareContext, CoreError> {
    let address = virt(handoff.firmware_context)?;
    // SAFETY: the loader wrote a `FirmwareContext` here, into the chunk region
    // set aside for exactly that, which no allocator hands out and nothing ever
    // frees — so the reference cannot dangle and `'static` is honest. The
    // address is a direct-map one, which is what keeps it mapped now that the
    // firmware half of the address space is gone.
    Ok(unsafe { &*address.as_ptr::<FirmwareContext>() })
}

/// Logs a panic and stops.
///
/// Panics are confined to bring-up by design — everything on the eventual guest
/// path returns errors instead — so reaching here means an invariant broke
/// before any guest existed, and there is nothing to hand control back to.
#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    crash::stop(Cause::Panic(info), Context::NONE)
}
