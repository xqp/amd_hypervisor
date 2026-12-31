//! QEMU Standard VGA (Bochs VBE, PCI `1234:1111`) live overlay backend.
//!
//! Bochs VGA scans out a single linear framebuffer in BAR0 with no hardware
//! overlay plane. To keep the overlay completely invisible to the guest while
//! avoiding per-pixel VM-exits, the hypervisor backs the BAR0 pages covering
//! the HUD's vertical band with hypervisor-owned shadow RAM frames via
//! [`Partition::back`]:
//!
//! - Guest writes land in shadow RAM at native speed (zero VM-exits).
//! - Guest reads (screenshots, readback) see only the guest's own shadow RAM.
//! - On each periodic refresh, the hypervisor reads the live Bochs VBE geometry
//!   from BAR2 MMIO (`+0x500`) and composites `shadow + HUD` into the real BAR0
//!   VRAM aperture that QEMU scans out to the host window.

use alloc::vec::Vec;
use core::{
    ptr::NonNull,
    sync::atomic::{AtomicU16, Ordering, fence},
};

use handoff::Framebuffer;
use log::{info, warn};
use paging::{AddressSpace, CacheType, Mapping, Protection, chunk};
use partition::Partition;
use pci::Topology;
use svm::permissions::{IoRange, IoWidth};
use x86_64::instructions::port::Port;

use crate::{
    canvas::{Canvas, blend_over_bgrx},
    hud::{HUD_HEIGHT, HUD_MARGIN, HUD_WIDTH},
};

/// QEMU Bochs VGA PCI vendor ID.
const BOCHS_VENDOR: u16 = 0x1234;
/// QEMU Bochs VGA PCI device ID.
const BOCHS_DEVICE: u16 = 0x1111;
/// Linear framebuffer BAR slot.
const VRAM_BAR: usize = 0;
/// MMIO register BAR slot (Bochs Dispi registers live at `+0x500`).
const MMIO_BAR: usize = 2;
/// Maximum BAR0 aperture mapped by the overlay (16 MiB, QEMU `std` default).
const MAX_VRAM_BYTES: u64 = 16 * 1024 * 1024;
/// Buddy-allocator order for the contiguous shadow buffer (`2^8 * 4 KiB = 1
/// MiB`, covering up to 2048 px wide × 128 rows in a single NPT `backed`
/// entry).
const SHADOW_ORDER: usize = 8;
/// Byte size of the contiguous shadow buffer (1 MiB).
const SHADOW_BYTES: usize = (1 << SHADOW_ORDER) * 4096;

/// Bochs Dispi MMIO base offset inside BAR2.
const DISPI_MMIO_BASE: usize = 0x500;
/// Bochs VBE dispi index I/O port.
pub const VBE_INDEX_PORT: u16 = 0x01CE;
/// Bochs VBE dispi data I/O port.
pub const VBE_DATA_PORT: u16 = 0x01CF;

/// VBE register indices.
const VBE_DISPI_INDEX_XRES: u16 = 1;
const VBE_DISPI_INDEX_YRES: u16 = 2;
const VBE_DISPI_INDEX_BPP: u16 = 3;
const VBE_DISPI_INDEX_ENABLE: u16 = 4;
const VBE_DISPI_INDEX_VIRT_WIDTH: u16 = 6;
const VBE_DISPI_INDEX_Y_OFFSET: u16 = 9;

/// Current VBE index written to port `0x01CE`, tracked lock-free for port I/O.
static VBE_INDEX: AtomicU16 = AtomicU16::new(0);
/// Live mode state updated when the guest writes legacy Bochs VBE I/O ports.
static VBE_XRES: AtomicU16 = AtomicU16::new(0);
static VBE_YRES: AtomicU16 = AtomicU16::new(0);
static VBE_BPP: AtomicU16 = AtomicU16::new(32);
static VBE_VIRT_WIDTH: AtomicU16 = AtomicU16::new(0);
static VBE_Y_OFFSET: AtomicU16 = AtomicU16::new(0);

/// Live QEMU Bochs VGA overlay backend.
pub struct BochsOverlay {
    /// Host mapping of the real BAR0 VRAM aperture (4-byte aligned).
    vram_base: NonNull<u32>,
    vram_words: usize,
    /// Optional host mapping of BAR2 MMIO (`+0x500` = Bochs Dispi registers).
    mmio_base: Option<NonNull<u16>>,
    /// Kept alive for the lifetime of `vram_base` and `mmio_base`.
    _mappings: Vec<Mapping>,
    /// Contiguous 1 MiB shadow RAM backing BAR0 `0..SHADOW_BYTES`.
    shadow_base: NonNull<u32>,
    shadow_words: usize,
    /// Fallback geometry from UEFI before any VBE mode is active.
    boot_width: u32,
    boot_height: u32,
    boot_pitch: u32,
}

// SAFETY: `vram_base` and `mmio_base` point to permanent device mappings and
// are accessed only under the overlay's outer mutex.
unsafe impl Send for BochsOverlay {}

impl BochsOverlay {
    /// Probes PCI for QEMU Bochs VGA (`1234:1111`), maps BAR0 and BAR2,
    /// intercepts legacy VBE ports, and backs the top HUD band with NPT shadow
    /// frames.
    pub fn discover(
        space: &mut AddressSpace,
        topology: &'static Topology,
        partition: &mut Partition,
        boot_fb: &Framebuffer,
    ) -> Option<Self> {
        let function = topology
            .functions()
            .iter()
            .find(|f| f.vendor() == BOCHS_VENDOR && f.device() == BOCHS_DEVICE)?;

        let bar0 = function.bars()[VRAM_BAR].memory_base()?;
        let vram_bytes = usize::try_from(MAX_VRAM_BYTES).ok()?;

        // Write-back, because this adapter exists only emulated and its
        // aperture is ordinary memory of the emulator's, which reads it through
        // the same coherent caches. Uncached, one refresh of the band takes
        // about as long as the refresh interval, all of it time a processor is
        // kept from its guest.
        // SAFETY: BAR0 is the Bochs linear framebuffer aperture, which is
        // memory without side effects, so caching it is sound.
        let vram_mapping = unsafe {
            space.map_physical(
                bar0,
                MAX_VRAM_BYTES,
                Protection::ReadWrite,
                CacheType::WriteBack,
            )
        }
        .ok()?;
        let vram_base = NonNull::new(vram_mapping.addr().as_mut_ptr::<u32>())?;
        let mut mappings = alloc::vec![vram_mapping];

        let mmio_base = function.bars()[MMIO_BAR]
            .memory_base()
            .and_then(|bar2| {
                // SAFETY: BAR2 is the Bochs MMIO register aperture (4 KiB).
                unsafe {
                    space.map_physical(
                        bar2,
                        chunk::FRAME_SIZE,
                        Protection::ReadOnly,
                        CacheType::Uncached,
                    )
                }
                .ok()
            })
            .and_then(|mapping| {
                let ptr = NonNull::new(mapping.addr().as_mut_ptr::<u16>())?;
                mappings.push(mapping);
                Some(ptr)
            });

        let (boot_width, boot_height, boot_pitch) = if boot_fb.usable() {
            (boot_fb.width, boot_fb.height, boot_fb.pitch)
        } else {
            (1024, 768, 1024 * 4)
        };

        let Ok(frame) = space.frames().allocate(SHADOW_ORDER) else {
            warn!("overlay: bochs could not allocate 1 MiB contiguous shadow buffer");
            return None;
        };
        let frame_phys = frame.start_address();
        let shadow_va = space.direct_map().virt(frame_phys)?;
        let shadow_base = NonNull::new(shadow_va.as_mut_ptr::<u32>())?;

        // Seed shadow buffer with whatever firmware currently has in BAR0.
        // SAFETY: both `vram_base` and `shadow_base` are valid for
        // `SHADOW_BYTES` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(
                vram_base.as_ptr().cast::<u8>(),
                shadow_base.as_ptr().cast::<u8>(),
                SHADOW_BYTES,
            );
        }

        if let Err(error) = partition.back_range(space, bar0, frame_phys, SHADOW_BYTES as u64) {
            warn!("overlay: bochs could not back {bar0:#x} ({SHADOW_BYTES} bytes): {error}");
            return None;
        }

        partition.intercept_ports(IoRange::new(VBE_INDEX_PORT, 2)?);

        info!(
            "overlay: qemu bochs vga at {:#x}, {} KiB shadow backed (bar2 mmio: {})",
            bar0.as_u64(),
            SHADOW_BYTES / 1024,
            mmio_base.is_some()
        );

        Some(Self {
            vram_base,
            vram_words: vram_bytes / 4,
            mmio_base,
            _mappings: mappings,
            shadow_base,
            shadow_words: SHADOW_BYTES / 4,
            boot_width,
            boot_height,
            boot_pitch,
        })
    }

    /// Composites `canvas` over the guest's shadow RAM into the real BAR0 VRAM.
    pub fn present(&mut self, canvas: &Canvas) {
        let (width, height, pitch, y_offset) = self.geometry();
        if width < HUD_WIDTH + HUD_MARGIN || height < HUD_HEIGHT + HUD_MARGIN {
            return;
        }

        let shadowed_bytes = self.shadow_words * 4;
        let hud_x = (width - HUD_WIDTH - HUD_MARGIN) as usize;
        let hud_y = HUD_MARGIN as usize;
        let hud_w = canvas.width() as usize;
        let hud_h = canvas.height() as usize;
        let pitch_bytes = pitch as usize;
        let base_row_offset = (y_offset as usize).saturating_mul(pitch_bytes);
        let pixels = canvas.pixels();

        let total_rows = shadowed_bytes.div_ceil(pitch_bytes.max(1));
        for row in 0..total_rows {
            let row_byte = base_row_offset.saturating_add(row.saturating_mul(pitch_bytes));
            if row_byte >= shadowed_bytes || row_byte >= self.vram_words * 4 {
                break;
            }

            let in_hud = row >= hud_y && row < hud_y + hud_h;
            let hud_row = row.saturating_sub(hud_y);

            for col in 0..(width as usize) {
                let word_index = (row_byte + col * 4) / 4;
                if word_index >= self.shadow_words || word_index >= self.vram_words {
                    break;
                }
                let shadow_px = self.read_shadow_u32(word_index);
                let out_px = if in_hud && col >= hud_x && col < hud_x + hud_w {
                    let src = pixels[hud_row * hud_w + (col - hud_x)];
                    blend_over_bgrx(shadow_px, src)
                } else {
                    shadow_px
                };
                self.write_vram_u32(word_index, out_px);
            }
        }
        fence(Ordering::SeqCst);
    }

    /// Reads a 16-bit Bochs Dispi register from BAR2 MMIO if mapped.
    fn read_dispi(&self, index: u16) -> Option<u16> {
        const BAR2_U16_WORDS: usize = 4096 / size_of::<u16>();

        let base = self.mmio_base?;
        let word_offset = DISPI_MMIO_BASE / 2 + usize::from(index);
        if word_offset >= BAR2_U16_WORDS {
            return None;
        }
        // SAFETY: BAR2 is mapped for 4 KiB (`BAR2_U16_WORDS` `u16` words),
        // `base` is 2-byte aligned, and `word_offset < BAR2_U16_WORDS` was
        // just verified above.
        Some(unsafe { base.as_ptr().add(word_offset).read_volatile() })
    }

    /// Current `(width, height, pitch_bytes, y_offset)`.
    fn geometry(&self) -> (u32, u32, u32, u32) {
        // Prefer live BAR2 MMIO registers (covers both `bochs-drm` MMIO and
        // legacy port writes).
        if let Some(enable) = self.read_dispi(VBE_DISPI_INDEX_ENABLE)
            && enable & 1 != 0
        {
            let xres = u32::from(self.read_dispi(VBE_DISPI_INDEX_XRES).unwrap_or(0));
            let yres = u32::from(self.read_dispi(VBE_DISPI_INDEX_YRES).unwrap_or(0));
            let bpp = u32::from(self.read_dispi(VBE_DISPI_INDEX_BPP).unwrap_or(0));
            let virt_w = u32::from(self.read_dispi(VBE_DISPI_INDEX_VIRT_WIDTH).unwrap_or(0));
            let y_off = u32::from(self.read_dispi(VBE_DISPI_INDEX_Y_OFFSET).unwrap_or(0));
            if xres > 0 && yres > 0 && bpp == 32 {
                let stride_px = virt_w.max(xres);
                return (xres, yres, stride_px.saturating_mul(4), y_off);
            }
        }

        let xres = u32::from(VBE_XRES.load(Ordering::Relaxed));
        let yres = u32::from(VBE_YRES.load(Ordering::Relaxed));
        let bpp = u32::from(VBE_BPP.load(Ordering::Relaxed));
        let virt_w = u32::from(VBE_VIRT_WIDTH.load(Ordering::Relaxed));
        let y_off = u32::from(VBE_Y_OFFSET.load(Ordering::Relaxed));

        if xres > 0 && yres > 0 && bpp == 32 {
            let stride_px = virt_w.max(xres);
            (xres, yres, stride_px.saturating_mul(4), y_off)
        } else {
            (self.boot_width, self.boot_height, self.boot_pitch, 0)
        }
    }

    /// Reads a 32-bit pixel from the contiguous shadow buffer at `word_index`.
    #[inline]
    fn read_shadow_u32(&self, word_index: usize) -> u32 {
        if word_index >= self.shadow_words {
            return 0;
        }
        // SAFETY: `word_index < self.shadow_words` was just verified, and
        // `shadow_base` is page-aligned (4-byte aligned) for `shadow_words` words.
        unsafe { self.shadow_base.as_ptr().add(word_index).read_volatile() }
    }

    /// Writes a 32-bit pixel to the real BAR0 VRAM at `word_index`.
    #[inline]
    fn write_vram_u32(&self, word_index: usize, value: u32) {
        if word_index >= self.vram_words {
            return;
        }
        // SAFETY: `word_index < self.vram_words` was just verified, and
        // `vram_base` is page-aligned (4-byte aligned) for `vram_words` words.
        unsafe {
            self.vram_base
                .as_ptr()
                .add(word_index)
                .write_volatile(value);
        }
    }
}

/// Observes a guest read from Bochs VBE ports and forwards it natively.
#[must_use]
pub fn handle_io_input(port: u16, width: IoWidth) -> Option<u32> {
    if port != VBE_INDEX_PORT && port != VBE_DATA_PORT {
        return None;
    }
    // SAFETY: ports `0x01CE` and `0x01CF` are the Bochs VBE registers that
    // the guest itself is reading.
    let value = unsafe {
        match width {
            IoWidth::Byte => u32::from(Port::<u8>::new(port).read()),
            IoWidth::Word => u32::from(Port::<u16>::new(port).read()),
            IoWidth::Dword => Port::<u32>::new(port).read(),
        }
    };
    Some(value)
}

/// Observes a guest write to Bochs VBE ports to track mode changes and
/// forwards it natively.
#[must_use]
pub fn handle_io_output(port: u16, width: IoWidth, value: u32) -> bool {
    if port != VBE_INDEX_PORT && port != VBE_DATA_PORT {
        return false;
    }
    let word = u16::try_from(value & 0xFFFF).unwrap_or(0);
    if port == VBE_INDEX_PORT {
        VBE_INDEX.store(word, Ordering::Relaxed);
    } else {
        match VBE_INDEX.load(Ordering::Relaxed) {
            VBE_DISPI_INDEX_XRES => VBE_XRES.store(word, Ordering::Relaxed),
            VBE_DISPI_INDEX_YRES => VBE_YRES.store(word, Ordering::Relaxed),
            VBE_DISPI_INDEX_BPP => VBE_BPP.store(word, Ordering::Relaxed),
            VBE_DISPI_INDEX_VIRT_WIDTH => VBE_VIRT_WIDTH.store(word, Ordering::Relaxed),
            VBE_DISPI_INDEX_Y_OFFSET => VBE_Y_OFFSET.store(word, Ordering::Relaxed),
            VBE_DISPI_INDEX_ENABLE if word == 0 => {
                VBE_XRES.store(0, Ordering::Relaxed);
                VBE_YRES.store(0, Ordering::Relaxed);
            }
            _ => {}
        }
    }
    // SAFETY: forwarding the guest's own Bochs VBE register write.
    unsafe {
        match width {
            IoWidth::Byte => Port::<u8>::new(port).write(value.to_le_bytes()[0]),
            IoWidth::Word => Port::<u16>::new(port).write(word),
            IoWidth::Dword => Port::<u32>::new(port).write(value),
        }
    }
    true
}
