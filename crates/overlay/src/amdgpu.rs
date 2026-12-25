//! AMD DCN 3.0.2 (Navi 23) live hardware overlay plane backend.
//!
//! Claims an unused DCN display pipe (`HUBP` + `MPCC`) and inserts it at the
//! top of the active output's MPCC blending chain with per-pixel alpha. The
//! overlay surface lives in hypervisor-owned system RAM (hidden from the guest
//! by NPT) and is scanned out through the GPU's AGP/system aperture so zero
//! guest VRAM is touched.
//!
//! Surgical BAR5 NPT MMIO interposition on the 4 KiB page containing
//! `MPC_OUT_MUX` keeps the guest's graphics driver unaware of the injected
//! MPCC layer: guest reads see its own shadow value, and guest writes to
//! `MPC_OUT_MUX` re-chain the hypervisor's MPCC cleanly above the new head.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    ptr::NonNull,
    sync::atomic::{AtomicU8, Ordering, fence},
};

use bitfield_struct::bitfield;
use emulate::{Capability, Commit, Data, Device, Hardware, Read, Region, Write};
use log::{info, warn};
use npt::Trap;
use paging::{AddressSpace, CacheType, Mapping, Protection, chunk};
use partition::Partition;
use pci::Topology;
use x86_64::PhysAddr;

use crate::{
    canvas::Canvas,
    hud::{HUD_HEIGHT, HUD_WIDTH},
};

/// AMD PCI vendor ID.
const AMD_VENDOR: u16 = 0x1002;
/// Navi 23 (Radeon RX 6600 family) PCI device IDs.
const NAVI23_DEVICES: &[u16] = &[
    0x73E0, 0x73E1, 0x73E2, 0x73E3, 0x73E8, 0x73E9, 0x73EA, 0x73EB, 0x73EC, 0x73ED, 0x73EF, 0x73FF,
];
/// BAR slot of the MMIO register aperture.
const REGISTER_BAR: usize = 5;
/// Mapped register aperture span (512 KiB).
const REGISTER_SPAN: u32 = 512 * 1024;
/// Number of DCN 3.0.2 pipes / outputs / timing generators on Navi 23.
const PIPES: u8 = 5;
/// Selection value meaning "no unit".
const NONE: u8 = 0xF;

/// DCN 3.0.2 register segments (in doublewords).
const DCN_SEGMENT_2: u32 = 0x0000_34C0;
const DCN_SEGMENT_3: u32 = 0x0000_9000;
const MMHUB_SEGMENT_0: u32 = 0x0001_A000;

/// Byte offset of register `offset` in `segment`.
const fn at(segment: u32, offset: u32) -> u32 {
    (segment + offset) * 4
}

/// Strides in bytes.
const PIPE_STRIDE: u32 = 0xDC * 4;
const MPCC_STRIDE: u32 = 0x20 * 4;
const OUTPUT_STRIDE: u32 = 0x4 * 4;
const OTG_STRIDE: u32 = 0x80 * 4;

/// HUBP register byte offsets (pipe 0).
const HUBP_SURFACE_CONFIG: u32 = at(DCN_SEGMENT_2, 0x05E5);
const HUBP_TILING: u32 = at(DCN_SEGMENT_2, 0x05E7);
const HUBP_VIEWPORT_START: u32 = at(DCN_SEGMENT_2, 0x05E9);
const HUBP_VIEWPORT_SIZE: u32 = at(DCN_SEGMENT_2, 0x05EA);
const HUBP_REQUEST_SIZE: u32 = at(DCN_SEGMENT_2, 0x05F1);
const HUBP_CONTROL: u32 = at(DCN_SEGMENT_2, 0x05F3);
const HUBP_CLOCK: u32 = at(DCN_SEGMENT_2, 0x05F4);
const HUBP_PITCH: u32 = at(DCN_SEGMENT_2, 0x0607);
const HUBP_VMID: u32 = at(DCN_SEGMENT_2, 0x0609);
const HUBP_ADDR_LOW: u32 = at(DCN_SEGMENT_2, 0x060A);
const HUBP_ADDR_HIGH: u32 = at(DCN_SEGMENT_2, 0x060B);
const HUBP_SURFACE_CONTROL: u32 = at(DCN_SEGMENT_2, 0x061A);
const HUBP_FLIP: u32 = at(DCN_SEGMENT_2, 0x061B);

/// MPCC & MPC output multiplexer offsets.
const MPCC_TOP_SEL: u32 = at(DCN_SEGMENT_3, 0x0000);
const MPCC_BOT_SEL: u32 = at(DCN_SEGMENT_3, 0x0001);
const MPCC_CONTROL: u32 = at(DCN_SEGMENT_3, 0x0003);
const MPC_OUT_MUX: u32 = at(DCN_SEGMENT_3, 0x0580);

/// OTG offsets.
const OTG_CONTROL: u32 = at(DCN_SEGMENT_2, 0x1B41);
const OTG_UPDATE_LOCK: u32 = at(DCN_SEGMENT_2, 0x1B8B);

/// MMHUB 2.0 AGP aperture registers (16 MiB granules, shift 24).
const MMMC_VM_AGP_BASE: u32 = at(MMHUB_SEGMENT_0, 0x0868);
const MMMC_VM_AGP_BOT: u32 = at(MMHUB_SEGMENT_0, 0x0869);
const MMMC_VM_AGP_TOP: u32 = at(MMHUB_SEGMENT_0, 0x086A);
const AGP_GRANULE_SHIFT: u32 = 24;

/// `ARGB8888` pixel format code in `DCSURF_SURFACE_CONFIG`.
const FORMAT_ARGB8888: u8 = 8;
/// `MPCC_MODE` = 3 (blend top over bottom).
const MPCC_MODE_TOP_AND_BOTTOM: u8 = 3;
/// `MPCC_ALPHA_BLND_MODE` = 0 (per-pixel alpha).
const MPCC_ALPHA_PER_PIXEL: u8 = 0;

#[bitfield(u32)]
struct Selection {
    #[bits(4)]
    index: u8,
    #[bits(28)]
    __: u32,
}

#[bitfield(u32)]
struct MpccBlend {
    #[bits(2)]
    mode: u8,
    #[bits(2)]
    __: u8,
    #[bits(2)]
    alpha_mode: u8,
    #[bits(10)]
    __: u16,
    global_alpha: u8,
    global_gain: u8,
}

#[bitfield(u32)]
struct Extent {
    #[bits(14)]
    horizontal: u16,
    #[bits(2)]
    __: u8,
    #[bits(14)]
    vertical: u16,
    #[bits(2)]
    __: u8,
}

/// Shared state between [`AmdDcnOverlay`] and its BAR5 `MPC_OUT_MUX` MMIO trap.
struct SharedState {
    /// Base virtual pointer to the BAR5 register mapping.
    regs: NonNull<u32>,
    /// Which pipe/MPCC index the hypervisor claimed (`NONE` when inactive).
    hv_pipe: AtomicU8,
    /// Which output index has the overlay attached (`NONE` when inactive).
    active_output: AtomicU8,
    /// Shadow of what the guest last wrote to each `MPC_OUT_MUX[output]`.
    guest_head: [AtomicU8; PIPES as usize],
}

// SAFETY: `regs` points to a permanent uncached BAR5 mapping; all mutable
// state is atomic.
unsafe impl Send for SharedState {}
// SAFETY: as above.
unsafe impl Sync for SharedState {}

impl SharedState {
    fn read_reg(&self, byte_offset: u32) -> u32 {
        if byte_offset + 4 > REGISTER_SPAN {
            return 0;
        }
        // SAFETY: `byte_offset` is 4-byte aligned and within `REGISTER_SPAN`.
        unsafe {
            self.regs
                .as_ptr()
                .add((byte_offset / 4) as usize)
                .read_volatile()
        }
    }

    fn write_reg(&self, byte_offset: u32, value: u32) {
        if byte_offset + 4 > REGISTER_SPAN {
            return;
        }
        // SAFETY: `byte_offset` is 4-byte aligned and within `REGISTER_SPAN`.
        unsafe {
            self.regs
                .as_ptr()
                .add((byte_offset / 4) as usize)
                .write_volatile(value);
        }
    }
}

/// Surgical BAR5 MMIO interceptor for the 4 KiB page containing `MPC_OUT_MUX`.
struct MuxInterceptor {
    page_offset_in_bar5: u32,
    shared: Arc<SharedState>,
}

impl Device for MuxInterceptor {
    fn capability(&self) -> Capability {
        Capability::default()
    }

    fn hardware(&self) -> Hardware {
        Hardware::Reached
    }

    fn read(&self, access: Read<'_>) -> Data {
        let reg = self
            .page_offset_in_bar5
            .saturating_add(u32::try_from(access.offset()).unwrap_or(0));
        if let Some(output) = output_index(reg) {
            let shadow = self.shared.guest_head[output as usize].load(Ordering::Relaxed);
            if shadow != NONE {
                return Data::from_u64(
                    u64::from(Selection::new().with_index(shadow).into_bits()),
                    access.width(),
                );
            }
        }
        access
            .hardware()
            .unwrap_or_else(|| Data::from_u64(0, access.width()))
    }

    fn write(&self, access: Write<'_>) -> Commit {
        let reg = self
            .page_offset_in_bar5
            .saturating_add(u32::try_from(access.offset()).unwrap_or(0));
        let Some(output) = output_index(reg) else {
            return Commit::Hardware;
        };
        let guest_val = u32::try_from(access.value().as_u64() & 0xFFFF_FFFF).unwrap_or(0);
        let new_head = Selection::from_bits(guest_val).index();
        self.shared.guest_head[output as usize].store(new_head, Ordering::Relaxed);

        let hv_pipe = self.shared.hv_pipe.load(Ordering::Relaxed);
        let active_out = self.shared.active_output.load(Ordering::Relaxed);
        if hv_pipe != NONE && active_out == output {
            if new_head == NONE {
                // Guest turned this output off; let it detach cleanly.
                return Commit::Hardware;
            }
            // Re-chain our overlay MPCC above the guest's new head.
            let mpcc_bot = MPCC_BOT_SEL + u32::from(hv_pipe) * MPCC_STRIDE;
            self.shared
                .write_reg(mpcc_bot, Selection::new().with_index(new_head).into_bits());
            // Keep `MPC_OUT_MUX[output]` pointing at `hv_pipe`.
            self.shared
                .write_reg(reg, Selection::new().with_index(hv_pipe).into_bits());
            return Commit::Discard;
        }
        Commit::Hardware
    }
}

/// Returns the output index if `reg` is one of `MPC_OUT_MUX[0..PIPES]`.
fn output_index(reg: u32) -> Option<u8> {
    let delta = reg.checked_sub(MPC_OUT_MUX)?;
    if !delta.is_multiple_of(OUTPUT_STRIDE) {
        return None;
    }
    let idx = delta / OUTPUT_STRIDE;
    (idx < u32::from(PIPES)).then(|| u8::try_from(idx).unwrap_or(NONE))
}

/// Live AMD DCN 3.0.2 hardware overlay backend.
pub struct AmdDcnOverlay {
    shared: Arc<SharedState>,
    /// Uncached-minus virtual mapping of the contiguous Sysmem pixel buffer.
    buffer_va: NonNull<u8>,
    /// Physical base of the contiguous Sysmem pixel buffer.
    buffer_phys: PhysAddr,
    buffer_bytes: usize,
    /// Kept alive for the lifetime of `regs` and `buffer_va`.
    _mappings: Vec<Mapping>,
}

// SAFETY: `buffer_va` is a permanent mapping accessed only under the overlay's
// outer mutex.
unsafe impl Send for AmdDcnOverlay {}

impl AmdDcnOverlay {
    /// Probes PCI for a supported AMD DCN 3.0.2 controller, allocates a
    /// contiguous Sysmem scanout buffer, and installs the `MPC_OUT_MUX` trap.
    pub fn discover(
        space: &mut AddressSpace,
        topology: &'static Topology,
        partition: &mut Partition,
    ) -> Option<Self> {
        let function = topology
            .functions()
            .iter()
            .find(|f| f.vendor() == AMD_VENDOR && NAVI23_DEVICES.contains(&f.device()))?;

        let bar5 = function.bars()[REGISTER_BAR].memory_base()?;
        // SAFETY: BAR5 is the controller's MMIO register aperture.
        let reg_map = unsafe {
            space.map_physical(
                bar5,
                u64::from(REGISTER_SPAN),
                Protection::ReadWrite,
                CacheType::Uncached,
            )
        }
        .ok()?;
        let regs = NonNull::new(reg_map.addr().as_mut_ptr::<u32>())?;

        let buffer_bytes = (HUD_WIDTH as usize) * (HUD_HEIGHT as usize) * 4;
        let page_size = usize::try_from(chunk::FRAME_SIZE).unwrap_or(4096);
        let pages_needed = buffer_bytes.div_ceil(page_size);
        let order = pages_needed.next_power_of_two().trailing_zeros() as usize;
        let alloc_bytes = (1_u64 << order) * chunk::FRAME_SIZE;

        // Allocate a physically contiguous, naturally aligned block for linear
        // GPU DMA scanout.
        let Ok(first_frame) = space.frames().allocate(order) else {
            warn!("overlay: amdgpu could not allocate order-{order} contiguous block");
            return None;
        };
        let first_phys = first_frame.start_address();

        // SAFETY: `first_phys..first_phys + alloc_bytes` are owned hypervisor
        // frames allocated contiguously above.
        let buf_map = unsafe {
            space.map_physical(
                first_phys,
                alloc_bytes,
                Protection::ReadWrite,
                CacheType::UncachedMinus,
            )
        }
        .ok()?;
        let buffer_va = NonNull::new(buf_map.addr().as_mut_ptr::<u8>())?;

        let shared = Arc::new(SharedState {
            regs,
            hv_pipe: AtomicU8::new(NONE),
            active_output: AtomicU8::new(NONE),
            guest_head: [const { AtomicU8::new(NONE) }; PIPES as usize],
        });

        // Install surgical NPT MMIO trap on the 4 KiB page holding `MPC_OUT_MUX`.
        let page_offset = MPC_OUT_MUX & !0xFFF;
        let trap_gpa = PhysAddr::new(bar5.as_u64() + u64::from(page_offset));
        let interceptor = Box::new(MuxInterceptor {
            page_offset_in_bar5: page_offset,
            shared: Arc::clone(&shared),
        });
        let region = Region {
            gpa: trap_gpa,
            bytes: chunk::FRAME_SIZE,
            trap: Some(Trap::Everything),
            device: interceptor,
        };
        if let Err(error) = partition.interpose(space, [region]) {
            warn!("overlay: amdgpu could not trap MPC_OUT_MUX page at {trap_gpa:#x}: {error}");
        }

        info!(
            "overlay: amdgpu dcn302 at {} (sysmem buffer {:#x}, {} bytes)",
            function.address(),
            first_phys.as_u64(),
            buffer_bytes
        );

        Some(Self {
            shared,
            buffer_va,
            buffer_phys: first_phys,
            buffer_bytes,
            _mappings: alloc::vec![reg_map, buf_map],
        })
    }

    /// Uploads `canvas` to the Sysmem scanout buffer and ensures the hardware
    /// overlay plane is attached to the active display output.
    pub fn present(&mut self, canvas: &Canvas) {
        let src = canvas.pixels();
        let copy_bytes = (src.len() * 4).min(self.buffer_bytes);
        // SAFETY: `buffer_va` is valid for `self.buffer_bytes` and `src` is a
        // valid slice of `u32` pixels.
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.as_ptr().cast::<u8>(),
                self.buffer_va.as_ptr(),
                copy_bytes,
            );
        }
        fence(Ordering::SeqCst);

        if self.shared.hv_pipe.load(Ordering::Relaxed) == NONE {
            self.try_attach();
        }
    }

    /// Attempts to claim a free DCN pipe and chain it above the first active
    /// output's MPCC list using the GPU's AGP/Sysmem aperture.
    fn try_attach(&self) {
        let agp_bot =
            u64::from(self.shared.read_reg(MMMC_VM_AGP_BOT) & 0x00FF_FFFF) << AGP_GRANULE_SHIFT;
        let agp_top =
            u64::from(self.shared.read_reg(MMMC_VM_AGP_TOP) & 0x00FF_FFFF) << AGP_GRANULE_SHIFT;
        if agp_top <= agp_bot {
            return;
        }
        let agp_base =
            u64::from(self.shared.read_reg(MMMC_VM_AGP_BASE) & 0x00FF_FFFF) << AGP_GRANULE_SHIFT;
        let mc_addr = agp_bot.saturating_add(self.buffer_phys.as_u64().saturating_sub(agp_base));
        if mc_addr < agp_bot || mc_addr >= agp_top {
            return;
        }

        // Find the first active output and collect all pipes currently in use.
        let mut used_pipes = 0_u8;
        let mut target_output = None;
        let mut target_head = NONE;
        for out in 0..PIPES {
            let head = Selection::from_bits(
                self.shared
                    .read_reg(MPC_OUT_MUX + u32::from(out) * OUTPUT_STRIDE),
            )
            .index();
            if head >= PIPES {
                continue;
            }
            self.shared.guest_head[out as usize].store(head, Ordering::Relaxed);
            if target_output.is_none() {
                target_output = Some(out);
                target_head = head;
            }
            let mut cur = head;
            for _ in 0..PIPES {
                if cur >= PIPES {
                    break;
                }
                let pipe = Selection::from_bits(
                    self.shared
                        .read_reg(MPCC_TOP_SEL + u32::from(cur) * MPCC_STRIDE),
                )
                .index();
                if pipe < PIPES {
                    used_pipes |= 1 << pipe;
                }
                cur = Selection::from_bits(
                    self.shared
                        .read_reg(MPCC_BOT_SEL + u32::from(cur) * MPCC_STRIDE),
                )
                .index();
            }
        }

        let Some(out) = target_output else {
            return;
        };
        let Some(free_pipe) = (0..PIPES).rev().find(|&p| used_pipes & (1 << p) == 0) else {
            return;
        };

        self.program_pipe(free_pipe, out, target_head, mc_addr);
    }

    /// Programs `free_pipe` for linear `ARGB8888` Sysmem scanout and latches
    /// `MPCC[free_pipe]` above `target_head` on `out`.
    fn program_pipe(&self, free_pipe: u8, out: u8, target_head: u8, mc_addr: u64) {
        let p_off = u32::from(free_pipe) * PIPE_STRIDE;
        let [b0, b1, b2, b3, b4, b5, b6, b7] = mc_addr.to_le_bytes();
        let addr_low = u32::from_le_bytes([b0, b1, b2, b3]);
        let addr_high = u32::from_le_bytes([b4, b5, b6, b7]);

        self.shared.write_reg(HUBP_CLOCK + p_off, 1);
        self.shared.write_reg(HUBP_CONTROL + p_off, 0);
        self.shared
            .write_reg(HUBP_SURFACE_CONFIG + p_off, u32::from(FORMAT_ARGB8888));
        self.shared.write_reg(HUBP_TILING + p_off, 0);
        self.shared.write_reg(HUBP_REQUEST_SIZE + p_off, 0);
        self.shared.write_reg(HUBP_SURFACE_CONTROL + p_off, 0);
        self.shared.write_reg(HUBP_VMID + p_off, 0);
        self.shared
            .write_reg(HUBP_PITCH + p_off, HUD_WIDTH.saturating_sub(1));
        self.shared.write_reg(HUBP_VIEWPORT_START + p_off, 0);
        self.shared.write_reg(
            HUBP_VIEWPORT_SIZE + p_off,
            Extent::new()
                .with_horizontal(u16::try_from(HUD_WIDTH).unwrap_or(288))
                .with_vertical(u16::try_from(HUD_HEIGHT).unwrap_or(104))
                .into_bits(),
        );
        self.shared.write_reg(HUBP_FLIP + p_off, 0b10);
        self.shared.write_reg(HUBP_ADDR_HIGH + p_off, addr_high);
        self.shared.write_reg(HUBP_ADDR_LOW + p_off, addr_low);

        // Configure MPCC[free_pipe] to alpha-blend over `target_head`.
        let m_off = u32::from(free_pipe) * MPCC_STRIDE;
        self.shared.write_reg(
            MPCC_TOP_SEL + m_off,
            Selection::new().with_index(free_pipe).into_bits(),
        );
        self.shared.write_reg(
            MPCC_BOT_SEL + m_off,
            Selection::new().with_index(target_head).into_bits(),
        );
        self.shared.write_reg(
            MPCC_CONTROL + m_off,
            MpccBlend::new()
                .with_mode(MPCC_MODE_TOP_AND_BOTTOM)
                .with_alpha_mode(MPCC_ALPHA_PER_PIXEL)
                .with_global_alpha(0xFF)
                .with_global_gain(0xFF)
                .into_bits(),
        );

        // Atomically latch `MPC_OUT_MUX[out] = free_pipe` under OTG update lock.
        let otg_off = u32::from(out) * OTG_STRIDE;
        let otg_enabled = self.shared.read_reg(OTG_CONTROL + otg_off) & 1 != 0;
        if otg_enabled {
            self.shared.write_reg(OTG_UPDATE_LOCK + otg_off, 1);
        }
        self.shared.write_reg(
            MPC_OUT_MUX + u32::from(out) * OUTPUT_STRIDE,
            Selection::new().with_index(free_pipe).into_bits(),
        );
        if otg_enabled {
            self.shared.write_reg(OTG_UPDATE_LOCK + otg_off, 0);
        }

        self.shared.hv_pipe.store(free_pipe, Ordering::Release);
        self.shared.active_output.store(out, Ordering::Release);
        info!(
            "overlay: amdgpu attached hardware plane on pipe {free_pipe} above output {out} (mc {mc_addr:#x})"
        );
    }
}
