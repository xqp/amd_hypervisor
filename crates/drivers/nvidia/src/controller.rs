//! One NVIDIA GPU controller: BAR0 mailbox and doorbell interposition for
//! GSP-RM RPC UUID spoofing.

use alloc::boxed::Box;
use core::hint::spin_loop;

use emulate::{Capability, Commit, Data, Device, Hardware, Read, Region, Trap, Width, Write};
use log::{info, warn};
use paging::{AddressSpace, CacheType, Mapping, Protection};
use partition::Partition;
use pci::Function;
use spin::Mutex;
use x86_64::PhysAddr;

use crate::{
    NvidiaError,
    protocol::{
        self, LIBOS_MAX_REGION_ARGS, LIBOS_REGION_ARG_LEN, MSG_ELEMENT_HEADER_LEN,
        MsgElementHeader, QueueLocations,
    },
    regs::{
        self, FUSE_OPT_LOT_CODE_0, FUSE_OPT_LOT_CODE_1, FUSE_OPT_WAFER_ID, FUSE_OPT_X_COORDINATE,
        FUSE_OPT_Y_COORDINATE, FUSE_PAGE, GSP_PAGE, PAGE,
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

/// One NVIDIA GPU taken over at `ExitBootServices`.
pub(crate) struct Controller {
    /// The guest whose GSP queues this driver inspects and patches.
    partition: &'static Partition,
    /// Guest physical base of BAR0.
    bar0: PhysAddr,
    /// Extent of BAR0 in bytes.
    extent: u64,
    /// Direct uncached mapping of the GSP register page so mailbox and
    /// doorbell writes can be forwarded directly to hardware.
    gsp_page: Mapping,
    /// Mutable GSP state tracked across mailbox and doorbell writes.
    state: Mutex<GspState>,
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
        Ok(Box::leak(Box::new(Self {
            partition,
            bar0: base,
            extent,
            gsp_page,
            state: Mutex::new(GspState::new()),
        })))
    }

    /// The two 4 KiB BAR0 pages this driver traps:
    /// - `GSP_PAGE` (`0x110000`, write-trapped) for GSP-RM mailbox and doorbell
    ///   interposition.
    /// - `FUSE_PAGE` (`0x820000`, read/write-trapped) for CPU-RM ECID fuse
    ///   spoofing.
    pub(crate) fn regions(controller: &'static Self) -> [Region; 2] {
        [
            Region {
                gpa: controller.bar0 + GSP_PAGE,
                bytes: PAGE,
                trap: Some(Trap::Writes),
                device: Box::new(GspPage(controller)),
            },
            Region {
                gpa: controller.bar0 + FUSE_PAGE,
                bytes: PAGE,
                trap: Some(Trap::Everything),
                device: Box::new(FusePage),
            },
        ]
    }

    /// Logs the adopted GPU's BAR0 location and size.
    pub(crate) fn describe(&self) {
        info!(
            "nvidia: GPU at BAR0 {:#x}, {:#x} bytes (GSP RPC + FUSE ECID UUID interposition active)",
            self.bar0.as_u64(),
            self.extent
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

    /// Performs a volatile MMIO read from the mapped GSP register page at the
    /// guest's exact access width.
    fn read_mmio(&self, offset: u64, width: Width) -> Data {
        let addr = self.gsp_page.addr() + offset;
        // SAFETY: `offset` is bounded by the 4 KiB GSP register region
        // registered with `emulate`, and `self.gsp_page` maps that exact 4 KiB
        // uncached MMIO page for the lifetime of `self`.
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

    /// Performs a volatile MMIO write to the mapped GSP register page at the
    /// guest's exact access width.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the value came from a Data of this width, so the bits above it are already clear"
    )]
    fn write_mmio(&self, offset: u64, width: Width, value: u64) {
        let addr = self.gsp_page.addr() + offset;
        // SAFETY: `offset` is bounded by the 4 KiB GSP register region
        // registered with `emulate`, and `self.gsp_page` maps that exact 4 KiB
        // uncached MMIO page for the lifetime of `self`.
        unsafe {
            match width {
                Width::Byte => addr.as_mut_ptr::<u8>().write_volatile(value as u8),
                Width::Word => addr.as_mut_ptr::<u16>().write_volatile(value as u16),
                Width::Long => addr.as_mut_ptr::<u32>().write_volatile(value as u32),
                Width::Quad | Width::Vector => addr.as_mut_ptr::<u64>().write_volatile(value),
            }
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
        self.0
            .page_write(access.offset(), access.width(), access.value().as_u64());
        Commit::Discard
    }
}

/// BAR0 `NV_FUSE` page (`0x820000`), exposed as an `emulate::Device` to spoof
/// ECID fuse registers read by CPU-RM drivers when deriving the GPU UUID.
struct FusePage;

impl FusePage {
    /// Returns the valid data-bit mask for an ECID fuse register offset within
    /// [`FUSE_PAGE`], or `None` for any non-ECID register.
    const fn ecid_mask(offset: u64) -> Option<u32> {
        match offset {
            FUSE_OPT_LOT_CODE_0 => Some(0xffff_ffff),
            FUSE_OPT_LOT_CODE_1 => Some(0x0fff_ffff),
            FUSE_OPT_WAFER_ID => Some(0x0000_003f),
            FUSE_OPT_X_COORDINATE | FUSE_OPT_Y_COORDINATE => Some(0x0000_01ff),
            _ => None,
        }
    }

    /// Deterministically transforms a 32-bit ECID fuse value using
    /// [`config::serial_seed`], modifying only the bits in `mask`.
    fn spoof_ecid(offset: u64, raw: u32, mask: u32) -> u32 {
        Self::spoof_ecid_with_seed(offset, raw, mask, &config::serial_seed())
    }

    /// Deterministically transforms a 32-bit ECID fuse value using `seed`,
    /// modifying only the bits in `mask`.
    fn spoof_ecid_with_seed(offset: u64, raw: u32, mask: u32, seed: &spoof::Seed) -> u32 {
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
        let real = access
            .hardware()
            .unwrap_or_else(|| Data::from_u64(0, access.width()));
        let offset = access.offset();
        let Some(mask) = Self::ecid_mask(offset) else {
            return real;
        };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "NV_FUSE ECID registers are 32-bit MMIO registers"
        )]
        let raw = real.as_u64() as u32;
        let spoofed = Self::spoof_ecid(offset, raw, mask);
        info!("nvidia: fuse {offset:#05x} read {raw:#010x} -> {spoofed:#010x}");
        Data::from_u64(u64::from(spoofed), access.width())
    }

    fn write(&self, _access: Write<'_>) -> Commit {
        Commit::Hardware
    }
}

#[cfg(test)]
mod tests {
    use spoof::Seed;

    use super::*;

    #[test]
    fn gsp_and_fuse_pages_do_not_collide() {
        assert_ne!(GSP_PAGE, FUSE_PAGE);
        assert_eq!(regs::PGSP_FALCON_MAILBOX0 & !(PAGE - 1), GSP_PAGE);
        assert_eq!(regs::PGSP_FALCON_MAILBOX1 & !(PAGE - 1), GSP_PAGE);
        assert_eq!(regs::PGSP_QUEUE_HEAD & !(PAGE - 1), GSP_PAGE);
        assert!(GSP_PAGE + PAGE <= regs::MIN_BAR0_EXTENT);
        assert!(FUSE_PAGE + PAGE <= regs::MIN_BAR0_EXTENT);
    }

    #[test]
    fn ecid_mask_matches_only_ecid_registers() {
        assert_eq!(FusePage::ecid_mask(FUSE_OPT_LOT_CODE_0), Some(0xffff_ffff));
        assert_eq!(FusePage::ecid_mask(FUSE_OPT_LOT_CODE_1), Some(0x0fff_ffff));
        assert_eq!(FusePage::ecid_mask(FUSE_OPT_WAFER_ID), Some(0x0000_003f));
        assert_eq!(
            FusePage::ecid_mask(FUSE_OPT_X_COORDINATE),
            Some(0x0000_01ff)
        );
        assert_eq!(
            FusePage::ecid_mask(FUSE_OPT_Y_COORDINATE),
            Some(0x0000_01ff)
        );
        assert_eq!(FusePage::ecid_mask(0x000), None);
        assert_eq!(FusePage::ecid_mask(0x400), None);
        assert_eq!(FusePage::ecid_mask(0x404), None);
        assert_eq!(FusePage::ecid_mask(0x41c), None);
    }

    #[test]
    fn spoof_ecid_preserves_reserved_bits_and_is_deterministic() {
        let seed_a = Seed::new([0x11; 16]);
        let seed_b = Seed::new([0x22; 16]);
        let raw = 0xdead_beef;

        for offset in [
            FUSE_OPT_LOT_CODE_0,
            FUSE_OPT_LOT_CODE_1,
            FUSE_OPT_WAFER_ID,
            FUSE_OPT_X_COORDINATE,
            FUSE_OPT_Y_COORDINATE,
        ] {
            let mask = FusePage::ecid_mask(offset).unwrap();
            let first = FusePage::spoof_ecid_with_seed(offset, raw, mask, &seed_a);
            let second = FusePage::spoof_ecid_with_seed(offset, raw, mask, &seed_a);
            let other_seed = FusePage::spoof_ecid_with_seed(offset, raw, mask, &seed_b);

            assert_eq!(first, second, "spoofing must be deterministic");
            assert_eq!(
                first & !mask,
                raw & !mask,
                "reserved upper bits must be preserved"
            );
            assert_ne!(
                first & mask,
                other_seed & mask,
                "different seeds must produce different ECID values"
            );
        }
    }

    #[test]
    fn spoof_ecid_distinguishes_x_and_y_coordinates() {
        let seed = Seed::new([0x42; 16]);
        let mask = FusePage::ecid_mask(FUSE_OPT_X_COORDINATE).unwrap();
        let x = FusePage::spoof_ecid_with_seed(FUSE_OPT_X_COORDINATE, 0x15, mask, &seed);
        let y = FusePage::spoof_ecid_with_seed(FUSE_OPT_Y_COORDINATE, 0x15, mask, &seed);
        assert_ne!(x, y);
    }
}
