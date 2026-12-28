//! BAR0 register offsets and PCI identification constants for NVIDIA GSP GPUs.

/// One 4 KiB page, the finest granularity the nested page tables can trap.
pub(crate) const PAGE: u64 = 0x1000;

/// NVIDIA's PCI vendor identifier.
pub(crate) const VENDOR_NVIDIA: u16 = 0x10de;

/// PCI base class for display controllers (VGA / 3D / display).
pub(crate) const CLASS_DISPLAY: u8 = 0x03;

/// `NV_PGSP_FALCON_MAILBOX0` offset in BAR0 (low 32 bits of the GSP boot
/// argument physical address).
pub(crate) const PGSP_FALCON_MAILBOX0: u64 = 0x0011_0040;

/// `NV_PGSP_FALCON_MAILBOX1` offset in BAR0 (high 32 bits of the GSP boot
/// argument physical address).
pub(crate) const PGSP_FALCON_MAILBOX1: u64 = 0x0011_0044;

/// Page-aligned base of the GSP register page in BAR0, which holds both
/// `NV_PGSP_FALCON_MAILBOX0/1` (`0x110040`/`0x110044`) and
/// `NV_PGSP_QUEUE_HEAD(0)` (`0x110c00`).
pub(crate) const GSP_PAGE: u64 = PGSP_FALCON_MAILBOX0 & !(PAGE - 1);

/// `NV_PGSP_QUEUE_HEAD(0)` offset in BAR0: the host-to-GSP command queue
/// doorbell register.
pub(crate) const PGSP_QUEUE_HEAD: u64 = 0x0011_0c00;

/// Minimum BAR0 extent required to cover the GSP register page.
pub(crate) const MIN_BAR0_EXTENT: u64 = GSP_PAGE + PAGE;
