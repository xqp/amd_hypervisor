//! One NVIDIA GPU controller: BAR0 mailbox and doorbell interposition for
//! GSP-RM RPC UUID spoofing.

use alloc::boxed::Box;
use core::{
    hint::spin_loop,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};

use emulate::{Capability, Commit, Data, Device, Hardware, Read, Region, Trap, Width, Write};
use log::{info, warn};
use paging::{AddressSpace, CacheType, Mapping, Protection};
use partition::Partition;
use pci::Function;
use spin::Mutex;
use x86_64::PhysAddr;

use crate::{
    NvidiaError,
    edid::{EdidEvent, EdidState},
    protocol::{
        self, LIBOS_MAX_REGION_ARGS, LIBOS_REGION_ARG_LEN, MSG_ELEMENT_HEADER_LEN,
        MsgElementHeader, QueueLocations,
    },
    regs::{
        self, FUSE_OPT_LOT_CODE_0, FUSE_OPT_LOT_CODE_1, FUSE_OPT_PDI_0, FUSE_OPT_PDI_1,
        FUSE_OPT_WAFER_ID, FUSE_OPT_X_COORDINATE, FUSE_OPT_Y_COORDINATE, FUSE_PAGE, GSP_PAGE,
        KNOWN_GPU_GID, PAGE, PMC_BOOT_0, PMC_BOOT_42, PMGR_AUX_PAGE, PMU_PAGE, PMU_QUEUE_DOORBELL,
        PMU_SECOND_DOORBELL,
    },
};

/// Maximum spin iterations while waiting for the GSP to post a
/// `NV2080_CTRL_CMD_GPU_GET_GID_INFO` reply in `msgq`.
const ANSWER_SPINS: u32 = 20_000_000;

/// Size of the stack staging buffer used to inspect and patch a single GSP
/// message element (1 page = 4096 bytes, ample for `GET_GID_INFO` which is
/// ~400 bytes).
const ELEMENT_BUF_LEN: usize = 4096;

/// Size of the `libos_init_args` table read from guest physical memory.
const INIT_ARGS_BUF_LEN: usize = LIBOS_MAX_REGION_ARGS * LIBOS_REGION_ARG_LEN;

/// Offset of `PGSP_FALCON_MAILBOX0` within [`GSP_PAGE`].
const MAILBOX0_OFFSET: u64 = regs::PGSP_FALCON_MAILBOX0 - GSP_PAGE;

/// Offset of `PGSP_FALCON_MAILBOX1` within [`GSP_PAGE`].
const MAILBOX1_OFFSET: u64 = regs::PGSP_FALCON_MAILBOX1 - GSP_PAGE;

/// Offset of `PGSP_QUEUE_HEAD` within [`GSP_PAGE`].
const QUEUE_HEAD_OFFSET: u64 = regs::PGSP_QUEUE_HEAD - GSP_PAGE;

/// Offset of [`PMU_QUEUE_DOORBELL`] within [`PMU_PAGE`].
const PMU_QUEUE_DOORBELL_OFFSET: u64 = PMU_QUEUE_DOORBELL - PMU_PAGE;

/// Offset of [`PMU_SECOND_DOORBELL`] within [`PMU_PAGE`].
const PMU_SECOND_DOORBELL_OFFSET: u64 = PMU_SECOND_DOORBELL - PMU_PAGE;

/// How many raw PMU register writes the capture-only instrumentation logs
/// before going silent. Bounds the diagnostic output so a continuously-rung
/// doorbell cannot flood the log or slow the guest.
const MAX_PMU_LOG: u32 = 512;

/// How many page-aligned PMU address candidates the instrumentation logs
/// before going silent.
const MAX_PMU_CAND_LOG: u32 = 32;

/// Page size of one guest-RAM read in the full-memory GID scan ("Weg A").
const RAM_SCAN_CHUNK: usize = 4096;

/// How many pages one scan step processes. Linux validated that the raw 16 GID
/// bytes sit in a CPU-resident RM struct (`pGpu->gpuUuid.uuid`); its address
/// does not transfer, so the hypervisor sweeps NPT-backed guest RAM for the
/// known bytes and patches every hit. Bounded per step (here 64 MiB, on the
/// order of tens of milliseconds) so a single VM-exit never runs long enough to
/// trip a guest watchdog. The guest runs and services interrupts between
/// doorbells, so what matters for safety is one step's duration, not the
/// aggregate: even a doorbell burst stays safe. Larger steps shorten the
/// worst-case sweep when the RM cache lands high in RAM (its physical address
/// varies per boot), at the cost of a slightly longer stall per doorbell.
const RAM_SCAN_PAGES_PER_STEP: u64 = 16384;

/// How many full fruitless RAM passes to make before giving up. The GID becomes
/// resident only once the driver constructs the GPU, which may be after the
/// scan starts, so a pass that finds nothing restarts; this caps the retries.
const MAX_RAM_PASSES: u32 = 4;

/// Log a scan-progress line each time the cursor crosses a multiple of this.
const RAM_SCAN_LOG_INTERVAL: u64 = 0x1000_0000;

/// One NVIDIA GPU taken over at `ExitBootServices`.
pub(crate) struct Controller {
    /// The guest whose GSP queues this driver inspects and patches.
    partition: &'static Partition,
    /// Guest physical base of BAR0.
    bar0: PhysAddr,
    /// Extent of BAR0 in bytes.
    extent: u64,
    /// Raw `NV_PMC_BOOT_0` (`BAR0 + 0x0`) read at take-over.
    pmc_boot_0: u32,
    /// Raw `NV_PMC_BOOT_42` (`BAR0 + 0xa00`) read at take-over.
    pmc_boot_42: u32,
    /// Direct uncached mapping of the GSP register page so mailbox and
    /// doorbell writes can be forwarded directly to hardware.
    gsp_page: Mapping,
    /// Direct uncached mapping of the PMU register page so its doorbell writes
    /// can be forwarded directly to hardware.
    pmu_page: Mapping,
    /// Mutable GSP state tracked across mailbox and doorbell writes.
    state: Mutex<GspState>,
    /// Bounded capture state for the PMU register-write instrumentation.
    pmu: Mutex<PmuCapture>,
    /// Set once both PMU log budgets are spent, after which the PMU write path
    /// only forwards to hardware and reads one atomic — no lock, no logging.
    pmu_done: AtomicBool,
    /// Next guest-physical page to inspect in the full-RAM GID scan ("Weg A").
    ram_cursor: AtomicU64,
    /// Set once the scan has patched the GID (or given up), after which no step
    /// runs again.
    ram_done: AtomicBool,
    /// Set the first time a scan step is driven, to log the RAM top once.
    ram_started: AtomicBool,
    /// How many full RAM passes have completed ([`MAX_RAM_PASSES`]).
    ram_passes: AtomicU32,
    /// Total GID occurrences patched by the full-RAM scan so far.
    ram_patched: AtomicU32,
    /// Set once the scan has patched at least one GID occurrence, so a later
    /// full pass that finds none can conclude every copy is now spoofed.
    ram_ever_hit: AtomicBool,
    /// Value of `ram_patched` at the current pass's start, to tell how many
    /// occurrences a just-finished pass patched.
    ram_pass_start_total: AtomicU32,
    /// Set once the BAR0 traps have been dropped (on the first trapped access),
    /// so the guest's hot MMIO accesses stop exiting. A one-shot.
    traps_dropped: AtomicBool,
    /// Per-channel DP-AUX state for deterministic monitor EDID serial spoofing.
    edid: Mutex<EdidState>,
}

/// Bounded capture state for observing the PMU's FBQ setup. Holds only the
/// counters and the previous 32-bit write needed to pair an adjacent low/high
/// register write into a 64-bit address candidate.
struct PmuCapture {
    /// Raw register writes logged so far (capped at [`MAX_PMU_LOG`]).
    logged: u32,
    /// Address candidates logged so far (capped at [`MAX_PMU_CAND_LOG`]).
    cand_logged: u32,
    /// Previous 32-bit write as `(offset, value)`, for low/high pairing.
    last_long: Option<(u64, u32)>,
}

impl PmuCapture {
    /// Creates empty initial capture state.
    const fn new() -> Self {
        Self {
            logged: 0,
            cand_logged: 0,
            last_long: None,
        }
    }
}

/// Shadow state of the GSP boot handoff and ring pointers.
struct GspState {
    /// Low 32 bits written to `NV_PGSP_FALCON_MAILBOX0`.
    mailbox0: u32,
    /// High 32 bits written to `NV_PGSP_FALCON_MAILBOX1`.
    mailbox1: u32,
    /// Discovered `cmdq` and `msgq` physical locations, once `libos_init_args`
    /// has been parsed.
    queues: Option<QueueLocations>,
    /// Last observed `cmdq` write pointer (element index).
    cmdq_head: u32,
    /// Last observed `msgq` read pointer (element index).
    msgq_tail: u32,
}

impl GspState {
    /// Creates an empty initial state before the guest boots the GSP.
    const fn new() -> Self {
        Self {
            mailbox0: 0,
            mailbox1: 0,
            queues: None,
            cmdq_head: 0,
            msgq_tail: 0,
        }
    }
}

impl Controller {
    /// Takes an NVIDIA GPU over: validates BAR0, maps its GSP doorbell page,
    /// and prepares the two BAR0 interposition regions.
    ///
    /// # Errors
    ///
    /// Returns [`NvidiaError::Unaddressed`] if BAR0 decodes nothing,
    /// [`NvidiaError::TooSmall`] if BAR0 does not cover the GSP doorbell page,
    /// [`NvidiaError::Misaligned`] if BAR0 is not page-aligned, or any PCI /
    /// paging error encountered while probing or mapping.
    pub(crate) fn take(
        partition: &'static Partition,
        space: &mut AddressSpace,
        function: &Function,
    ) -> Result<&'static Self, NvidiaError> {
        let base = function.bars()[0]
            .memory_base()
            .ok_or(NvidiaError::Unaddressed)?;
        // SAFETY: `adopt` runs inside `ExitBootServices` on the boot processor
        // while the guest is stopped and no other processors are running, so
        // probing BAR0 size has exclusive access to the device's config space.
        let Some(extent) = unsafe { pci::size(function, 0) }? else {
            return Err(NvidiaError::Unaddressed);
        };
        if extent < regs::MIN_BAR0_EXTENT {
            return Err(NvidiaError::TooSmall { bytes: extent });
        }
        if !base.as_u64().is_multiple_of(PAGE) {
            return Err(NvidiaError::Misaligned {
                base: base.as_u64(),
            });
        }
        // SAFETY: BAR0 page 0 (`NV_PMC`) is a valid 4 KiB MMIO page inside BAR0
        // and is unmapped immediately after reading `BOOT_0` and `BOOT_42`.
        let boot_page = unsafe {
            space.map_physical(base, PAGE, Protection::ReadOnly, CacheType::UncachedMinus)
        }?;
        // SAFETY: `PMC_BOOT_0` (0x0) and `PMC_BOOT_42` (0xa00) are 4-byte
        // aligned registers within the 4 KiB `boot_page` mapping.
        let (pmc_boot_0, pmc_boot_42) = unsafe {
            let boot0 = (boot_page.addr() + PMC_BOOT_0)
                .as_ptr::<u32>()
                .read_volatile();
            let boot42 = (boot_page.addr() + PMC_BOOT_42)
                .as_ptr::<u32>()
                .read_volatile();
            (boot0, boot42)
        };
        // SAFETY: no references into `boot_page` remain.
        let _ = unsafe { space.unmap(boot_page) };

        // One-shot BAR survey: log each memory BAR's base and probed size, plus
        // any resizable-BAR state. This tells us whether BAR1 (the VRAM
        // aperture) is large enough — i.e. ReBAR-sized — to window the PMU FBQ
        // offset found in the Falcon mailbox, which is the prerequisite for
        // reaching the GID in VRAM.
        for slot in 0..6usize {
            let bar = function.bars()[slot];
            if let Some(bar_base) = bar.memory_base() {
                // SAFETY: same `ExitBootServices` exclusivity as the BAR0 probe
                // above — the guest is stopped and no other processor runs, so
                // sizing this BAR has exclusive access to the device's config
                // space.
                let size = unsafe { pci::size(function, slot) }
                    .ok()
                    .flatten()
                    .unwrap_or(0);
                info!(
                    "nvidia: BAR{slot} base={:#x} size={size:#x} ({bar})",
                    bar_base.as_u64()
                );
            }
        }
        if let Some(rebar) = function.resizable() {
            for entry in rebar.entries() {
                info!(
                    "nvidia: ReBAR BAR{} current={:#x} bytes supported-mask={:#x}",
                    entry.bar(),
                    entry.bytes(),
                    entry.supported()
                );
            }
        } else {
            info!("nvidia: no ReBAR capability");
        }

        // SAFETY: `GSP_PAGE` is a 4 KiB MMIO register page inside BAR0
        // and the emulator leaves it `Hardware::Untouched`, so this mapping is
        // the sole host mapping of those registers. Uncached-minus ensures
        // every mailbox and doorbell write reaches the GPU immediately.
        let gsp_page = unsafe {
            space.map_physical(
                base + GSP_PAGE,
                PAGE,
                Protection::ReadWrite,
                CacheType::UncachedMinus,
            )
        }?;
        // SAFETY: `PMU_PAGE` is a 4 KiB MMIO register page inside BAR0 and the
        // emulator leaves it `Hardware::Untouched`, so this is the sole host
        // mapping of those registers. Uncached-minus ensures every doorbell
        // write forwarded here reaches the GPU immediately.
        let pmu_page = unsafe {
            space.map_physical(
                base + PMU_PAGE,
                PAGE,
                Protection::ReadWrite,
                CacheType::UncachedMinus,
            )
        }?;
        Ok(Box::leak(Box::new(Self {
            partition,
            bar0: base,
            extent,
            pmc_boot_0,
            pmc_boot_42,
            gsp_page,
            pmu_page,
            state: Mutex::new(GspState::new()),
            pmu: Mutex::new(PmuCapture::new()),
            pmu_done: AtomicBool::new(false),
            ram_cursor: AtomicU64::new(0),
            ram_done: AtomicBool::new(false),
            ram_started: AtomicBool::new(false),
            ram_passes: AtomicU32::new(0),
            ram_patched: AtomicU32::new(0),
            ram_ever_hit: AtomicBool::new(false),
            ram_pass_start_total: AtomicU32::new(0),
            traps_dropped: AtomicBool::new(false),
            edid: Mutex::new(EdidState::new()),
        })))
    }

    /// The four 4 KiB BAR0 pages this driver traps:
    /// - `GSP_PAGE` (`0x110000`, write-trapped) for GSP-RM mailbox and doorbell
    ///   interposition.
    /// - `PMU_PAGE` (`0x10a000`, write-trapped) for capture-only logging of the
    ///   PMU FBQ setup on CPU-RM (no scanning; writes forwarded to hardware).
    /// - `FUSE_PAGE` (`0x820000`, read/write-trapped) for CPU-RM PDI and ECID
    ///   fuse spoofing.
    /// - `PMGR_AUX_PAGE` (`0x00d000`, read/write-trapped) for `DisplayPort`
    ///   I2C-over-AUX monitor EDID serial spoofing.
    pub(crate) fn regions(controller: &'static Self) -> [Region; 4] {
        [
            Region {
                gpa: controller.bar0 + GSP_PAGE,
                bytes: PAGE,
                trap: Some(Trap::Writes),
                device: Box::new(GspPage(controller)),
            },
            Region {
                gpa: controller.bar0 + PMU_PAGE,
                bytes: PAGE,
                trap: Some(Trap::Writes),
                device: Box::new(PmuPage(controller)),
            },
            Region {
                gpa: controller.bar0 + FUSE_PAGE,
                bytes: PAGE,
                trap: Some(Trap::Everything),
                device: Box::new(FusePage(controller)),
            },
            Region {
                gpa: controller.bar0 + PMGR_AUX_PAGE,
                bytes: PAGE,
                trap: Some(Trap::Everything),
                device: Box::new(PmgrAuxPage(controller)),
            },
        ]
    }

    /// Logs the adopted GPU's BAR0 location, size, and chip ID.
    pub(crate) fn describe(&self) {
        let chip_id = (self.pmc_boot_42 >> 20) & 0x1ff;
        info!(
            "nvidia: GPU at BAR0 {:#x}, {:#x} bytes, chip_id={:#05x} (BOOT_0={:#010x}, BOOT_42={:#010x})",
            self.bar0.as_u64(),
            self.extent,
            chip_id,
            self.pmc_boot_0,
            self.pmc_boot_42
        );
    }

    /// Records writes to `NV_PGSP_FALCON_MAILBOX0/1` and attempts to parse
    /// `libos_init_args` when a plausible 64-bit guest physical address is
    /// formed.
    fn mailbox_write(&self, offset: u64, value: u64) {
        if offset != MAILBOX0_OFFSET && offset != MAILBOX1_OFFSET {
            return;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "PGSP_FALCON_MAILBOX0 and MAILBOX1 are 32-bit MMIO registers"
        )]
        let word = value as u32;
        let candidate = {
            let mut state = self.state.lock();
            if offset == MAILBOX0_OFFSET {
                state.mailbox0 = word;
            } else {
                state.mailbox1 = word;
            }
            (u64::from(state.mailbox1) << 32) | u64::from(state.mailbox0)
        };
        if candidate == 0 || !candidate.is_multiple_of(8) {
            return;
        }
        let mut buf = [0u8; INIT_ARGS_BUF_LEN];
        let read = self
            .partition
            .with_physical(|physical| physical.read(PhysAddr::new(candidate), &mut buf));
        if read.is_err() {
            return;
        }
        if let Some(queues) = protocol::parse_libos_init_args(&buf) {
            let mut state = self.state.lock();
            state.queues = Some(queues);
            state.cmdq_head = 0;
            state.msgq_tail = 0;
            info!(
                "nvidia: discovered GSP queues: cmdq={:#x} ({:#x}B), msgq={:#x} ({:#x}B)",
                queues.cmdq_phys, queues.cmdq_size, queues.msgq_phys, queues.msgq_size
            );
        }
    }

    /// Handles a write to the GSP register page.
    ///
    /// Writes to offsets other than `NV_PGSP_FALCON_MAILBOX0/1` and
    /// `NV_PGSP_QUEUE_HEAD` are forwarded immediately with no lock taken.
    fn page_write(&self, offset: u64, width: Width, value: u64) {
        if offset == MAILBOX0_OFFSET || offset == MAILBOX1_OFFSET {
            self.mailbox_write(offset, value);
            self.write_mmio(offset, width, value);
            return;
        }
        if offset != QUEUE_HEAD_OFFSET {
            self.write_mmio(offset, width, value);
            return;
        }

        #[expect(
            clippy::cast_possible_truncation,
            reason = "NV_PGSP_QUEUE_HEAD is a 32-bit register"
        )]
        let new_head = value as u32;

        let (queues, prev_head) = {
            let mut state = self.state.lock();
            let prev = state.cmdq_head;
            state.cmdq_head = new_head;
            (state.queues, prev)
        };

        let Some(queues) = queues else {
            self.write_mmio(offset, width, value);
            return;
        };

        // Check if the newly submitted command is `GET_GID_INFO`.
        let watched_seq = self.inspect_cmdq(queues, prev_head);

        // Ring the real hardware doorbell so the GSP processes the command.
        self.write_mmio(offset, width, value);

        if let Some(seq_num) = watched_seq {
            self.wait_and_spoof_reply(queues, seq_num);
        }
    }

    /// Reads the `cmdq` slot at `slot_idx` and returns its `seq_num` if it is
    /// a `NV2080_CTRL_CMD_GPU_GET_GID_INFO` request.
    fn inspect_cmdq(&self, queues: QueueLocations, slot_idx: u32) -> Option<u32> {
        let addr = queue_slot_addr(queues.cmdq_phys, queues.cmdq_size, slot_idx)?;
        let mut buf = [0u8; 256];
        let read = self
            .partition
            .with_physical(|physical| physical.read(addr, &mut buf));
        if let Err(error) = read {
            warn!("nvidia: failed to read cmdq slot {slot_idx} at {addr:?}: {error}");
            return None;
        }
        protocol::is_get_gid_info_request(&buf)
    }

    /// Polls `msgq` until the GSP posts a reply matching `expected_seq`, then
    /// spoofs the GPU UUID in place and updates the element checksum.
    fn wait_and_spoof_reply(&self, queues: QueueLocations, expected_seq: u32) {
        let seed = config::serial_seed();
        let mut buf = [0u8; ELEMENT_BUF_LEN];
        let slot = self.state.lock().msgq_tail;

        for _ in 0..ANSWER_SPINS {
            let Some(addr) = queue_slot_addr(queues.msgq_phys, queues.msgq_size, slot) else {
                return;
            };
            let header_ok = self
                .partition
                .with_physical(|physical| physical.read(addr, &mut buf[..MSG_ELEMENT_HEADER_LEN]));
            if header_ok.is_err() {
                return;
            }
            if let Some(hdr) = MsgElementHeader::parse(&buf[..MSG_ELEMENT_HEADER_LEN])
                && hdr.elem_count > 0
                && hdr.seq_num == expected_seq
            {
                let full_ok = self
                    .partition
                    .with_physical(|physical| physical.read(addr, &mut buf));
                if full_ok.is_ok() && protocol::spoof_get_gid_info_reply(&mut buf, &seed) {
                    if let Err(error) = self
                        .partition
                        .with_physical(|physical| physical.write(addr, &buf))
                    {
                        warn!("nvidia: failed to write spoofed msgq reply at {addr:?}: {error}");
                    } else {
                        info!(
                            "nvidia: spoofed GPU UUID in GET_GID_INFO reply (seq={expected_seq})"
                        );
                    }
                }
                let next_slot = slot.wrapping_add(hdr.elem_count);
                self.state.lock().msgq_tail = next_slot;
                return;
            }
            spin_loop();
        }
        warn!(
            "nvidia: timed out waiting for GET_GID_INFO reply (seq={expected_seq}); failing open"
        );
    }

    /// Handles a write to the PMU register page.
    ///
    /// The write is forwarded to hardware unchanged and never altered; this is
    /// capture-only instrumentation. Once both log budgets are spent the hot
    /// path is just the forward plus one relaxed atomic load, so a
    /// continuously-rung doorbell costs almost nothing and cannot hang the
    /// guest.
    fn pmu_write(&self, offset: u64, width: Width, value: u64) {
        self.pmu_write_mmio(offset, width, value);
        // Drive the full-RAM GID scan ("Weg A") off the steady PMU doorbell
        // ring, decoupled from capture state so it runs even when capture never
        // completes. One bounded step per doorbell, stops once it patches.
        if offset == PMU_QUEUE_DOORBELL_OFFSET || offset == PMU_SECOND_DOORBELL_OFFSET {
            self.scan_ram_step();
        }
        if self.pmu_done.load(Ordering::Relaxed) {
            return;
        }
        self.pmu_capture(offset, width, value);
    }

    /// Logs a bounded prefix of the PMU register-write sequence: each raw write
    /// (up to [`MAX_PMU_LOG`]) and every page-aligned 64-bit address candidate
    /// formed by an adjacent low/high register pair (up to
    /// [`MAX_PMU_CAND_LOG`]). Sets [`Controller::pmu_done`] once both
    /// budgets are spent. Logging is done after the lock is released.
    fn pmu_capture(&self, offset: u64, width: Width, value: u64) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "Width::Long carries a 32-bit value; wider writes are not paired"
        )]
        let word = value as u32;

        let (log_raw, candidate, done) = {
            let mut pmu = self.pmu.lock();

            let log_raw = pmu.logged < MAX_PMU_LOG;
            if log_raw {
                pmu.logged += 1;
            }

            let paired = if matches!(width, Width::Long) {
                let paired = pmu.last_long.and_then(|(prev_off, prev_word)| {
                    combine_adjacent(prev_off, prev_word, offset, word)
                });
                pmu.last_long = Some((offset, word));
                paired
            } else {
                pmu.last_long = None;
                if matches!(width, Width::Quad | Width::Vector) {
                    Some(value)
                } else {
                    None
                }
            };
            let candidate = paired.filter(|base| *base != 0 && base.is_multiple_of(PAGE));
            let log_cand = candidate.is_some() && pmu.cand_logged < MAX_PMU_CAND_LOG;
            if log_cand {
                pmu.cand_logged += 1;
            }

            let done = pmu.logged >= MAX_PMU_LOG && pmu.cand_logged >= MAX_PMU_CAND_LOG;
            (log_raw, candidate.filter(|_| log_cand), done)
        };

        if log_raw {
            let doorbell =
                if offset == PMU_QUEUE_DOORBELL_OFFSET || offset == PMU_SECOND_DOORBELL_OFFSET {
                    " DOORBELL"
                } else {
                    ""
                };
            info!(
                "nvidia: pmu wr{doorbell} off={offset:#06x} val={value:#010x} w={}",
                width_bytes(width)
            );
        }
        if let Some(base) = candidate {
            info!("nvidia: pmu addr candidate {base:#x}");
        }
        if done {
            self.pmu_done.store(true, Ordering::Relaxed);
        }
    }

    /// Advances the full-RAM GID scan by one bounded step ("Weg A").
    ///
    /// Linux validation showed the raw 16 GID bytes live in a CPU-resident RM
    /// struct (`pGpu->gpuUuid.uuid`) whose address does not transfer to
    /// Windows; so this sweeps NPT-backed guest RAM page by page for
    /// [`KNOWN_GPU_GID`] and patches every occurrence with the spoofed
    /// identity. One full sweep is spread across many PMU doorbell writes:
    /// each step inspects only [`RAM_SCAN_PAGES_PER_STEP`] pages, so no single
    /// VM-exit stalls the guest and the sweep spreads across the steady PMU
    /// doorbell ring that drives it. Pages that are not readable guest RAM
    /// (holes, MMIO, hypervisor-owned) are skipped cheaply. The GID is resident
    /// only once the driver has constructed the GPU, which may be after the
    /// scan starts, so a pass that finds nothing restarts rather than stopping.
    /// It does not stop on the first hit: RM may cache the GID in more than one
    /// struct (nvidia-smi reads one, other subsystems may read another), so the
    /// sweep patches every occurrence and only stops once a full pass after the
    /// first hit finds none left — or after [`MAX_RAM_PASSES`] passes (a
    /// diagnostic that the bytes are not in reachable RAM in this form).
    fn scan_ram_step(&self) {
        if self.ram_done.load(Ordering::Relaxed) {
            return;
        }
        let top = ram_top();
        if !self.ram_started.swap(true, Ordering::Relaxed) {
            info!("nvidia: RAM scan first step, top={top:#x}");
        }
        if top == 0 {
            return;
        }

        let seed = config::serial_seed();
        let mut buf = [0u8; RAM_SCAN_CHUNK];
        let mut cursor = self.ram_cursor.load(Ordering::Relaxed);
        for _ in 0..RAM_SCAN_PAGES_PER_STEP {
            if cursor >= top {
                let pass = self.ram_passes.fetch_add(1, Ordering::Relaxed) + 1;
                let total = self.ram_patched.load(Ordering::Relaxed);
                let pass_start = self.ram_pass_start_total.swap(total, Ordering::Relaxed);
                let this_pass = total - pass_start;
                let ever_hit = self.ram_ever_hit.load(Ordering::Relaxed);
                if ever_hit && this_pass == 0 {
                    // A full pass after the first hit found no GID left: every
                    // resident copy is now spoofed (not just the one nvidia-smi
                    // happens to read), so the sweep is done.
                    self.ram_done.store(true, Ordering::Relaxed);
                    info!("nvidia: RAM scan complete, all {total} GID copy(ies) spoofed");
                } else if pass >= MAX_RAM_PASSES {
                    self.ram_done.store(true, Ordering::Relaxed);
                    info!(
                        "nvidia: RAM scan gave up after {pass} pass(es), patched {total} GID total"
                    );
                } else {
                    info!(
                        "nvidia: RAM scan pass {pass} complete, patched {this_pass} this pass ({total} total); restarting"
                    );
                }
                cursor = 0;
                break;
            }
            let addr = PhysAddr::new(cursor);
            if self
                .partition
                .with_physical(|physical| physical.read(addr, &mut buf))
                .is_ok()
            {
                // Locate the GID within the page before patching overwrites it,
                // so the diagnostic can report its exact address and form.
                let site = first_gid_offset(&buf);
                let hits = protocol::find_and_spoof_gid(&mut buf, &KNOWN_GPU_GID, &seed);
                if hits > 0 {
                    match self
                        .partition
                        .with_physical(|physical| physical.write(addr, &buf))
                    {
                        Ok(_) => {
                            self.ram_patched.fetch_add(
                                u32::try_from(hits).unwrap_or(u32::MAX),
                                Ordering::Relaxed,
                            );
                            self.ram_ever_hit.store(true, Ordering::Relaxed);
                            // Do not stop here: RM may hold more than one copy of
                            // the GID (nvidia-smi reads one, other subsystems may
                            // read another), so keep sweeping and patch every
                            // occurrence; logging each gpa also shows how many
                            // copies exist and where.
                            info!(
                                "nvidia: RAM scan spoofed {hits} GID occurrence(s) at gpa {cursor:#x}"
                            );
                            if let Some((offset, reversed)) = site {
                                self.log_gid_site(cursor, offset, reversed);
                            }
                        }
                        Err(error) => {
                            warn!(
                                "nvidia: RAM scan failed to write spoofed GID at {addr:?}: {error}"
                            );
                        }
                    }
                }
            }
            let next = cursor + RAM_SCAN_CHUNK as u64;
            if next / RAM_SCAN_LOG_INTERVAL != cursor / RAM_SCAN_LOG_INTERVAL {
                info!("nvidia: RAM scan progress gpa {next:#x} / {top:#x}");
            }
            cursor = next;
        }
        self.ram_cursor.store(cursor, Ordering::Relaxed);
    }

    /// Diagnostic: dumps a window of guest RAM around a patched GID occurrence
    /// (`0x80` bytes before through the GID and `0x40` after) so the owner can
    /// be read off the log — a Windows `POOL_HEADER` tag before the enclosing
    /// allocation, or the surrounding RM struct — and kernel pool told from a
    /// user-space heap. Read-only beyond the GID patch itself; no guest change.
    fn log_gid_site(&self, page_gpa: u64, offset: usize, reversed: bool) {
        let form = if reversed { "reversed" } else { "natural" };
        let exact = page_gpa + u64::try_from(offset).unwrap_or(0);
        let Some(start) = exact.checked_sub(0x80) else {
            return;
        };
        let mut window = [0u8; 0xC0];
        if self
            .partition
            .with_physical(|physical| physical.read(PhysAddr::new(start), &mut window))
            .is_ok()
        {
            info!(
                "nvidia: GID site gpa {exact:#x} (page off {offset:#x}, {form}); ctx {start:#x} (+0x80=GID): {window:02x?}"
            );
        } else {
            info!(
                "nvidia: GID site gpa {exact:#x} (page off {offset:#x}, {form}); context unreadable"
            );
        }
    }

    /// Drops all three BAR0 traps on the first trapped access and never traps
    /// again (a one-shot). The doorbell-driven UUID scan and the fuse spoof are
    /// disabled for now because the per-doorbell VM exits lag the GPU badly
    /// under load; with the traps gone the guest reaches the real PMU, GSP and
    /// `NV_FUSE` registers directly, so nothing is spoofed this boot.
    fn maybe_drop_traps(&self) {
        if self.traps_dropped.swap(true, Ordering::Relaxed) {
            return;
        }
        info!(
            "nvidia: dropping BAR0 traps (doorbell UUID scan disabled to avoid GPU lag under load)"
        );
        self.drop_trap(PMU_PAGE, "PMU");
        self.drop_trap(GSP_PAGE, "GSP");
        self.drop_trap(FUSE_PAGE, "FUSE");
    }

    /// Reveals one trapped BAR0 page to the guest, forwarding its accesses
    /// straight to hardware from now on.
    fn drop_trap(&self, page: u64, name: &str) {
        let gpa = self.bar0 + page;
        match self.partition.reveal(gpa, PAGE) {
            Ok(()) => info!("nvidia: dropped {name} trap at gpa {gpa:#x}"),
            Err(error) => {
                warn!("nvidia: failed to drop {name} trap at gpa {gpa:#x}: {error}");
            }
        }
    }

    /// Performs a volatile MMIO read from the mapped GSP register page at the
    /// guest's exact access width.
    fn read_mmio(&self, offset: u64, width: Width) -> Data {
        mmio_read(&self.gsp_page, offset, width)
    }

    /// Performs a volatile MMIO write to the mapped GSP register page at the
    /// guest's exact access width.
    fn write_mmio(&self, offset: u64, width: Width, value: u64) {
        mmio_write(&self.gsp_page, offset, width, value);
    }

    /// Performs a volatile MMIO read from the mapped PMU register page at the
    /// guest's exact access width.
    fn pmu_read_mmio(&self, offset: u64, width: Width) -> Data {
        mmio_read(&self.pmu_page, offset, width)
    }

    /// Performs a volatile MMIO write to the mapped PMU register page at the
    /// guest's exact access width.
    fn pmu_write_mmio(&self, offset: u64, width: Width, value: u64) {
        mmio_write(&self.pmu_page, offset, width, value);
    }
}

/// Combines two adjacent 32-bit register writes into the 64-bit value they
/// form, trying both low/high orderings, or `None` if their offsets are not
/// four apart.
fn combine_adjacent(prev_off: u64, prev_word: u32, off: u64, word: u32) -> Option<u64> {
    if off == prev_off + 4 {
        Some((u64::from(word) << 32) | u64::from(prev_word))
    } else if prev_off == off + 4 {
        Some((u64::from(prev_word) << 32) | u64::from(word))
    } else {
        None
    }
}

/// The top of guest RAM: the number of bytes the adopted direct map covers,
/// which is the upper bound the full-RAM scan sweeps to. `0` if no direct map
/// is adopted yet, which keeps the scan from running.
fn ram_top() -> u64 {
    paging::direct_walk().map_or(0, |walk| walk.direct_map().size())
}

/// The first offset in `page` where [`KNOWN_GPU_GID`] appears, natural or
/// byte-reversed, with which form it was — for the diagnostic that reports
/// where in its page each patched copy sat. `None` if the page holds neither
/// form (it will not, once `find_and_spoof_gid` has reported a hit).
fn first_gid_offset(page: &[u8]) -> Option<(usize, bool)> {
    let mut reversed = KNOWN_GPU_GID;
    reversed.reverse();
    let len = KNOWN_GPU_GID.len();
    (0..=page.len().saturating_sub(len)).find_map(|start| {
        let window = &page[start..start + len];
        if window == KNOWN_GPU_GID {
            Some((start, false))
        } else if window == reversed {
            Some((start, true))
        } else {
            None
        }
    })
}

/// Byte width of an MMIO access, for diagnostic logging.
const fn width_bytes(width: Width) -> u8 {
    match width {
        Width::Byte => 1,
        Width::Word => 2,
        Width::Long => 4,
        Width::Quad => 8,
        Width::Vector => 16,
    }
}

/// Volatile MMIO read of `width` at `offset` within a mapped 4 KiB BAR0
/// register `page`.
fn mmio_read(page: &Mapping, offset: u64, width: Width) -> Data {
    let addr = page.addr() + offset;
    // SAFETY: `offset` is bounded by the 4 KiB region registered with
    // `emulate`, and `page` maps that exact 4 KiB uncached MMIO page for the
    // lifetime of the controller.
    let value = unsafe {
        match width {
            Width::Byte => u64::from(addr.as_ptr::<u8>().read_volatile()),
            Width::Word => u64::from(addr.as_ptr::<u16>().read_volatile()),
            Width::Long => u64::from(addr.as_ptr::<u32>().read_volatile()),
            Width::Quad | Width::Vector => addr.as_ptr::<u64>().read_volatile(),
        }
    };
    Data::from_u64(value, width)
}

/// Volatile MMIO write of `width` at `offset` within a mapped 4 KiB BAR0
/// register `page`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the value came from a Data of this width, so the bits above it are already clear"
)]
fn mmio_write(page: &Mapping, offset: u64, width: Width, value: u64) {
    let addr = page.addr() + offset;
    // SAFETY: `offset` is bounded by the 4 KiB region registered with
    // `emulate`, and `page` maps that exact 4 KiB uncached MMIO page for the
    // lifetime of the controller.
    unsafe {
        match width {
            Width::Byte => addr.as_mut_ptr::<u8>().write_volatile(value as u8),
            Width::Word => addr.as_mut_ptr::<u16>().write_volatile(value as u16),
            Width::Long => addr.as_mut_ptr::<u32>().write_volatile(value as u32),
            Width::Quad | Width::Vector => addr.as_mut_ptr::<u64>().write_volatile(value),
        }
    }
}

/// Computes the guest physical address of element `slot_idx` inside a GSP
/// queue region (page 0 is the queue header; elements start at page 1).
fn queue_slot_addr(queue_phys: u64, queue_size: u64, slot_idx: u32) -> Option<PhysAddr> {
    if queue_size <= PAGE {
        return None;
    }
    let data_pages = (queue_size - PAGE) / PAGE;
    if data_pages == 0 {
        return None;
    }
    let wrapped = u64::from(slot_idx) % data_pages;
    let offset = PAGE.checked_add(wrapped.checked_mul(PAGE)?)?;
    Some(PhysAddr::new(queue_phys.checked_add(offset)?))
}

/// BAR0 GSP register page (mailbox + queue doorbell), exposed as an
/// `emulate::Device`.
struct GspPage(&'static Controller);

impl Device for GspPage {
    fn capability(&self) -> Capability {
        Capability::scalar()
    }

    fn hardware(&self) -> Hardware {
        Hardware::Untouched
    }

    fn read(&self, access: Read<'_>) -> Data {
        self.0.read_mmio(access.offset(), access.width())
    }

    fn write(&self, access: Write<'_>) -> Commit {
        self.0.maybe_drop_traps();
        self.0
            .page_write(access.offset(), access.width(), access.value().as_u64());
        Commit::Discard
    }
}

/// BAR0 PMU register page (`0x10a000`), exposed as an `emulate::Device` for
/// capture-only instrumentation.
///
/// Reads are left untrapped and pass straight to hardware; writes are forwarded
/// to hardware unchanged and a bounded prefix of them is logged to locate the
/// FBQ buffer. Nothing in the guest is modified.
struct PmuPage(&'static Controller);

impl Device for PmuPage {
    fn capability(&self) -> Capability {
        Capability::scalar()
    }

    fn hardware(&self) -> Hardware {
        Hardware::Untouched
    }

    fn read(&self, access: Read<'_>) -> Data {
        self.0.pmu_read_mmio(access.offset(), access.width())
    }

    fn write(&self, access: Write<'_>) -> Commit {
        self.0
            .pmu_write(access.offset(), access.width(), access.value().as_u64());
        self.0.maybe_drop_traps();
        Commit::Discard
    }
}

/// BAR0 `NV_FUSE` page (`0x820000`), exposed as an `emulate::Device` to spoof
/// PDI and ECID fuse registers read by CPU-RM drivers when deriving the GPU
/// UUID and chip identity.
///
/// Reading `NV_FUSE_OPT_PDI_0` also kicks the full-RAM GID scan: that read
/// coincides with the driver's GID query, a timely and rare trigger.
struct FusePage(&'static Controller);

impl FusePage {
    /// Returns the valid data-bit mask for a spoofed identity fuse register
    /// offset within [`FUSE_PAGE`], or `None` for any other register.
    const fn identity_mask(offset: u64) -> Option<u32> {
        match offset {
            FUSE_OPT_LOT_CODE_0 | FUSE_OPT_PDI_0 | FUSE_OPT_PDI_1 => Some(0xffff_ffff),
            FUSE_OPT_LOT_CODE_1 => Some(0x0fff_ffff),
            FUSE_OPT_WAFER_ID => Some(0x0000_003f),
            FUSE_OPT_X_COORDINATE | FUSE_OPT_Y_COORDINATE => Some(0x0000_01ff),
            _ => None,
        }
    }

    /// Deterministically transforms a 32-bit identity fuse value using
    /// [`config::serial_seed`], modifying only the bits in `mask`.
    fn spoof_fuse(offset: u64, raw: u32, mask: u32) -> u32 {
        Self::spoof_fuse_with_seed(offset, raw, mask, &config::serial_seed())
    }

    /// Deterministically transforms a 32-bit identity fuse value using `seed`,
    /// modifying only the bits in `mask`.
    fn spoof_fuse_with_seed(offset: u64, raw: u32, mask: u32, seed: &spoof::Seed) -> u32 {
        let mut input = [0u8; 12];
        input[..8].copy_from_slice(&offset.to_le_bytes());
        input[8..12].copy_from_slice(&raw.to_le_bytes());
        let derived = spoof::bytes(&input, seed);
        let replacement = u32::from_le_bytes([derived[0], derived[1], derived[2], derived[3]]);
        (raw & !mask) | (replacement & mask)
    }
}

impl Device for FusePage {
    fn capability(&self) -> Capability {
        Capability::scalar()
    }

    fn hardware(&self) -> Hardware {
        Hardware::Reached
    }

    fn read(&self, access: Read<'_>) -> Data {
        self.0.maybe_drop_traps();
        let real = access
            .hardware()
            .unwrap_or_else(|| Data::from_u64(0, access.width()));
        let offset = access.offset();
        // The driver reads PDI_0 as part of a GID query: a rare, well-timed
        // kick for the full-RAM scan (the source poll runs off the doorbell).
        if offset == FUSE_OPT_PDI_0 {
            self.0.scan_ram_step();
        }
        let Some(mask) = Self::identity_mask(offset) else {
            return real;
        };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "NV_FUSE identity registers are 32-bit MMIO registers"
        )]
        let raw_word = real.as_u64() as u32;
        let spoofed = Self::spoof_fuse(offset, raw_word, mask);
        info!("nvidia: fuse {offset:#05x} read {raw_word:#010x} -> {spoofed:#010x}");
        Data::from_u64(u64::from(spoofed), access.width())
    }

    fn write(&self, _access: Write<'_>) -> Commit {
        self.0.maybe_drop_traps();
        Commit::Hardware
    }
}

/// BAR0 `NV_PMGR` DP-AUX page (`0x00d000`), exposed as an `emulate::Device` to
/// deterministically spoof monitor EDID serial numbers on `DisplayPort`
/// I2C-over-AUX reads.
///
/// Unlike `PMU_PAGE` / `GSP_PAGE` / `FUSE_PAGE`, this page is only accessed
/// during display bring-up, hot-plug, and DDC/EDID queries — never on 3D
/// render hot paths — so its trap stays installed for the lifetime of the boot.
struct PmgrAuxPage(&'static Controller);

impl Device for PmgrAuxPage {
    fn capability(&self) -> Capability {
        Capability::scalar()
    }

    fn hardware(&self) -> Hardware {
        Hardware::Reached
    }

    fn read(&self, access: Read<'_>) -> Data {
        let real = access
            .hardware()
            .unwrap_or_else(|| Data::from_u64(0, access.width()));
        if access.width() != Width::Long {
            return real;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "width is verified to be Width::Long (32-bit MMIO register)"
        )]
        let raw_word = real.as_u64() as u32;
        let seed = config::serial_seed();
        let (spoofed, event) = self.0.edid.lock().on_read(access.offset(), raw_word, &seed);
        match event {
            Some(EdidEvent::DpAux { channel, count }) if count <= 4 => {
                info!(
                    "nvidia: spoofed monitor EDID base block on DP-AUX ch{channel} (count={count})"
                );
            }
            Some(EdidEvent::HdmiI2c { port, count }) if count <= 4 => {
                info!(
                    "nvidia: spoofed monitor EDID base block on HDMI I2C port{port} (count={count})"
                );
            }
            _ => {}
        }
        Data::from_u64(u64::from(spoofed), access.width())
    }

    fn write(&self, access: Write<'_>) -> Commit {
        if access.width() == Width::Long {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "width is verified to be Width::Long (32-bit MMIO register)"
            )]
            let word = access.value().as_u64() as u32;
            let seed = config::serial_seed();
            if let Some(EdidEvent::HdmiBitBang { port, count }) =
                self.0.edid.lock().on_write(access.offset(), word, &seed)
                && count <= 4
            {
                info!(
                    "nvidia: spoofed monitor EDID base block on HDMI bit-bang I2C port{port} (count={count})"
                );
            }
        }
        Commit::Hardware
    }
}

#[cfg(test)]
mod tests {
    use spoof::Seed;

    use super::*;

    #[test]
    fn gsp_fuse_pmu_and_pmgr_pages_do_not_collide() {
        assert_ne!(GSP_PAGE, FUSE_PAGE);
        assert_ne!(GSP_PAGE, PMU_PAGE);
        assert_ne!(FUSE_PAGE, PMU_PAGE);
        assert_ne!(PMGR_AUX_PAGE, GSP_PAGE);
        assert_ne!(PMGR_AUX_PAGE, FUSE_PAGE);
        assert_ne!(PMGR_AUX_PAGE, PMU_PAGE);
        assert_eq!(regs::PGSP_FALCON_MAILBOX0 & !(PAGE - 1), GSP_PAGE);
        assert_eq!(regs::PGSP_FALCON_MAILBOX1 & !(PAGE - 1), GSP_PAGE);
        assert_eq!(regs::PGSP_QUEUE_HEAD & !(PAGE - 1), GSP_PAGE);
        assert_eq!(PMU_QUEUE_DOORBELL & !(PAGE - 1), PMU_PAGE);
        assert_eq!(PMU_SECOND_DOORBELL & !(PAGE - 1), PMU_PAGE);
        const {
            assert!(
                regs::DP_AUX_BASE_OFFSET + (regs::DP_AUX_CHANNELS as u64) * regs::DP_AUX_STRIDE
                    <= PAGE
            );
            assert!(GSP_PAGE + PAGE <= regs::MIN_BAR0_EXTENT);
            assert!(FUSE_PAGE + PAGE <= regs::MIN_BAR0_EXTENT);
            assert!(PMU_PAGE + PAGE <= regs::MIN_BAR0_EXTENT);
            assert!(PMGR_AUX_PAGE + PAGE <= regs::MIN_BAR0_EXTENT);
        }
    }

    #[test]
    fn combine_adjacent_pairs_both_orderings() {
        // Low half written first, then the high half four bytes above.
        assert_eq!(
            combine_adjacent(0x100, 0xdead_0000, 0x104, 0x0000_beef),
            Some(0x0000_beef_dead_0000)
        );
        // High half written first, then the low half four bytes below.
        assert_eq!(
            combine_adjacent(0x104, 0x0000_beef, 0x100, 0xdead_0000),
            Some(0x0000_beef_dead_0000)
        );
        // Non-adjacent offsets form no address.
        assert_eq!(combine_adjacent(0x100, 1, 0x200, 2), None);
    }

    #[test]
    fn identity_mask_matches_only_pdi_and_ecid_registers() {
        assert_eq!(
            FusePage::identity_mask(FUSE_OPT_LOT_CODE_0),
            Some(0xffff_ffff)
        );
        assert_eq!(
            FusePage::identity_mask(FUSE_OPT_LOT_CODE_1),
            Some(0x0fff_ffff)
        );
        assert_eq!(
            FusePage::identity_mask(FUSE_OPT_WAFER_ID),
            Some(0x0000_003f)
        );
        assert_eq!(
            FusePage::identity_mask(FUSE_OPT_X_COORDINATE),
            Some(0x0000_01ff)
        );
        assert_eq!(
            FusePage::identity_mask(FUSE_OPT_Y_COORDINATE),
            Some(0x0000_01ff)
        );
        assert_eq!(FusePage::identity_mask(FUSE_OPT_PDI_0), Some(0xffff_ffff));
        assert_eq!(FusePage::identity_mask(FUSE_OPT_PDI_1), Some(0xffff_ffff));
        assert_eq!(FusePage::identity_mask(0x000), None);
        assert_eq!(FusePage::identity_mask(0x25c), None);
        assert_eq!(FusePage::identity_mask(0x260), None);
        assert_eq!(FusePage::identity_mask(0x340), None);
    }

    #[test]
    fn spoof_fuse_preserves_reserved_bits_and_is_deterministic() {
        let seed_a = Seed::new([0x11; 16]);
        let seed_b = Seed::new([0x22; 16]);
        let raw = 0xdead_beef;

        for offset in [
            FUSE_OPT_LOT_CODE_0,
            FUSE_OPT_LOT_CODE_1,
            FUSE_OPT_WAFER_ID,
            FUSE_OPT_X_COORDINATE,
            FUSE_OPT_Y_COORDINATE,
            FUSE_OPT_PDI_0,
            FUSE_OPT_PDI_1,
        ] {
            let mask = FusePage::identity_mask(offset).unwrap();
            let first = FusePage::spoof_fuse_with_seed(offset, raw, mask, &seed_a);
            let second = FusePage::spoof_fuse_with_seed(offset, raw, mask, &seed_a);
            let other_seed = FusePage::spoof_fuse_with_seed(offset, raw, mask, &seed_b);

            assert_eq!(first, second, "spoofing must be deterministic");
            assert_eq!(
                first & !mask,
                raw & !mask,
                "reserved upper bits must be preserved"
            );
            assert_ne!(
                first & mask,
                other_seed & mask,
                "different seeds must produce different fuse values"
            );
        }
    }

    #[test]
    fn spoof_fuse_distinguishes_pdi_and_coordinates() {
        let seed = Seed::new([0x42; 16]);
        let coord_mask = FusePage::identity_mask(FUSE_OPT_X_COORDINATE).unwrap();
        let x = FusePage::spoof_fuse_with_seed(FUSE_OPT_X_COORDINATE, 0x15, coord_mask, &seed);
        let y = FusePage::spoof_fuse_with_seed(FUSE_OPT_Y_COORDINATE, 0x15, coord_mask, &seed);
        assert_ne!(x, y);

        let pdi_mask = FusePage::identity_mask(FUSE_OPT_PDI_0).unwrap();
        let pdi0 = FusePage::spoof_fuse_with_seed(FUSE_OPT_PDI_0, 0x1234, pdi_mask, &seed);
        let pdi1 = FusePage::spoof_fuse_with_seed(FUSE_OPT_PDI_1, 0x1234, pdi_mask, &seed);
        assert_ne!(pdi0, pdi1);
    }
}
