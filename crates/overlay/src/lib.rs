//! Guest-invisible live hypervisor overlay over QEMU Bochs VGA and AMD DCN.
//!
//! Renders a compact translucent Status/Debug HUD in hypervisor-owned memory
//! and presents it without guest cooperation:
//! - On **QEMU Standard VGA (Bochs)**, BAR0 pages covering the HUD band are
//!   backed by hypervisor shadow RAM via NPT so guest reads see only guest
//!   pixels while the hypervisor composites the HUD into real BAR0 VRAM.
//! - On **AMD DCN 3.0.2 (Navi 23)**, an unused hardware display pipe (`HUBP` +
//!   `MPCC`) scans the HUD directly from hypervisor Sysmem and alpha-blends it
//!   above the guest's MPCC chain, with surgical BAR5 NPT interposition on
//!   `MPC_OUT_MUX` keeping the guest driver unaware.

#![no_std]

extern crate alloc;

pub mod amdgpu;
pub mod bochs;
pub mod canvas;
pub mod hud;

use core::sync::atomic::{AtomicU64, Ordering};

use handoff::Framebuffer;
use log::info;
use paging::AddressSpace;
use partition::Partition;
use pci::Topology;
use spin::{Mutex, Once};
use svm::permissions::IoWidth;

use crate::{
    amdgpu::AmdDcnOverlay,
    bochs::BochsOverlay,
    canvas::Canvas,
    hud::{HUD_HEIGHT, HUD_WIDTH, Stats},
};

/// Refresh cadence in nanoseconds (~30 Hz).
const REFRESH_NANOS: u64 = 33_333_333;

/// Active display backend.
enum Backend {
    Bochs(BochsOverlay),
    AmdDcn(AmdDcnOverlay),
}

impl Backend {
    const fn label(&self) -> &'static str {
        match self {
            Self::Bochs(_) => "QEMU",
            Self::AmdDcn(_) => "AMD DCN",
        }
    }

    fn present(&mut self, canvas: &Canvas) {
        match self {
            Self::Bochs(bochs) => bochs.present(canvas),
            Self::AmdDcn(dcn) => dcn.present(canvas),
        }
    }
}

/// Global overlay state protected by a spinlock (acquired only on ~30 Hz
/// ticks).
struct Overlay {
    backend: Backend,
    canvas: Canvas,
    last_stats: Option<Stats>,
}

static OVERLAY: Once<Mutex<Overlay>> = Once::new();
static NEXT_TICK_NANOS: AtomicU64 = AtomicU64::new(0);
static EXIT_COUNT: AtomicU64 = AtomicU64::new(0);

/// Probes for a supported display controller (AMD DCN first, then QEMU Bochs)
/// and installs the live overlay service.
///
/// Not fatal: if no supported controller is present, the hypervisor continues
/// normally without an overlay.
pub fn install(
    space: &mut AddressSpace,
    topology: &'static Topology,
    partition: &mut Partition,
    boot_fb: &Framebuffer,
) {
    let backend = if let Some(dcn) = AmdDcnOverlay::discover(space, topology, partition) {
        Backend::AmdDcn(dcn)
    } else if let Some(bochs) = BochsOverlay::discover(space, topology, partition, boot_fb) {
        Backend::Bochs(bochs)
    } else {
        info!("overlay: no supported display controller found (amdgpu dcn302 or qemu bochs)");
        return;
    };

    let label = backend.label();
    OVERLAY.call_once(|| {
        Mutex::new(Overlay {
            backend,
            canvas: Canvas::new(HUD_WIDTH, HUD_HEIGHT),
            last_stats: None,
        })
    });
    info!("overlay: live HUD armed on {label}");
}

/// Records one guest VM-exit and refreshes the live overlay if the refresh
/// interval has elapsed.
///
/// Designed for the hot exit path: performs a single atomic increment and a
/// lock-free timestamp check, acquiring the overlay lock at most ~30 times per
/// second.
#[inline]
pub fn tick() {
    let exits = EXIT_COUNT.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    let Some(overlay) = OVERLAY.get() else {
        return;
    };
    let now = clock::now().map_or(0, clock::Instant::nanos);
    let due = NEXT_TICK_NANOS.load(Ordering::Relaxed);
    if now < due {
        return;
    }
    if NEXT_TICK_NANOS
        .compare_exchange(
            due,
            now.saturating_add(REFRESH_NANOS),
            Ordering::Relaxed,
            Ordering::Relaxed,
        )
        .is_err()
    {
        return;
    }
    let Some(mut guard) = overlay.try_lock() else {
        return;
    };
    let stats = Stats {
        backend: guard.backend.label(),
        uptime_secs: now / 1_000_000_000,
        cpus: cpu::online_count(),
        exits,
    };
    if guard.last_stats != Some(stats) {
        hud::render(&mut guard.canvas, stats);
        guard.last_stats = Some(stats);
    }
    let Overlay {
        backend, canvas, ..
    } = &mut *guard;
    backend.present(canvas);
}

/// Handles a guest I/O port read for intercepted overlay display ports.
#[must_use]
pub fn io_input(port: u16, width: IoWidth) -> Option<u32> {
    bochs::handle_io_input(port, width)
}

/// Handles a guest I/O port write for intercepted overlay display ports.
#[must_use]
pub fn io_output(port: u16, width: IoWidth, value: u32) -> bool {
    bochs::handle_io_output(port, width, value)
}
