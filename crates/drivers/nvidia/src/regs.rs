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

/// `NV_PMC_BOOT_0` offset in BAR0 (legacy chip identification register).
pub(crate) const PMC_BOOT_0: u64 = 0x0000_0000;

/// `NV_PMC_BOOT_42` offset in BAR0 (modern chip ID: arch + impl in bits 28:20).
pub(crate) const PMC_BOOT_42: u64 = 0x0000_0a00;

/// Page-aligned base of the PMU (`NV_PPWR` / `NV_PMU`) Falcon register block in
/// BAR0 (`0x0010_a000..0x0010_b000`).
///
/// On consumer Ada Lovelace under Windows (`nvlddmkm.sys`, CPU-RM) the on-die
/// PMU firmware computes the 16-byte SHA-1 GPU GID from silicon fuses and
/// delivers it to the host driver over a message queue (FBQ) signalled via
/// doorbells on this page. This page is trapped only to *observe* that setup
/// (capture-only instrumentation): its handler forwards every write to
/// hardware and logs a bounded prefix of the register-write sequence so the
/// FBQ buffer base can be located. It performs no memory scanning, because the
/// PMU rings these doorbells continuously and any per-ring work hangs boot.
pub(crate) const PMU_PAGE: u64 = 0x0010_a000;

/// `NV_PPWR_FALCON` command/queue doorbell observed active at driver start
/// (`0x0010_a4cc`).
pub(crate) const PMU_QUEUE_DOORBELL: u64 = 0x0010_a4cc;

/// `NV_PPWR_FALCON` secondary doorbell observed active at driver start
/// (`0x0010_a800`).
pub(crate) const PMU_SECOND_DOORBELL: u64 = 0x0010_a800;

/// The real 16-byte SHA-1 GPU GID of the bring-up card (RTX 4070 Ti SUPER,
/// `GPU-c965b153-1004-952c-86ab-a703e88920de`), used purely as a *locator*
/// pattern to find the PMU-computed GID inside the FBQ DMA buffer.
///
/// Deliberately card-specific: this run proves whether the GID is observable
/// in guest-reachable (SYSMEM) queue memory at all, and where. Once the hit
/// offset is known, a structural parse can replace the locator. The
/// replacement value is always derived deterministically from
/// [`config::serial_seed`], so the locator only decides *where* to write.
pub(crate) const KNOWN_GPU_GID: [u8; 16] = [
    0xc9, 0x65, 0xb1, 0x53, 0x10, 0x04, 0x95, 0x2c, 0x86, 0xab, 0xa7, 0x03, 0xe8, 0x89, 0x20, 0xde,
];

/// Page-aligned base of the `NV_FUSE` register block in BAR0 on Turing,
/// Ampere, and Ada Lovelace GPUs (`0x0082_0000..0x0082_1000`).
pub(crate) const FUSE_PAGE: u64 = 0x0082_0000;

/// `NV_FUSE_OPT_LOT_CODE_0` offset within [`FUSE_PAGE`] (`0x0082_0264`).
pub(crate) const FUSE_OPT_LOT_CODE_0: u64 = 0x264;

/// `NV_FUSE_OPT_LOT_CODE_1` offset within [`FUSE_PAGE`] (`0x0082_0268`).
pub(crate) const FUSE_OPT_LOT_CODE_1: u64 = 0x268;

/// `NV_FUSE_OPT_WAFER_ID` offset within [`FUSE_PAGE`] (`0x0082_026c`).
pub(crate) const FUSE_OPT_WAFER_ID: u64 = 0x26c;

/// `NV_FUSE_OPT_X_COORDINATE` offset within [`FUSE_PAGE`] (`0x0082_0270`).
pub(crate) const FUSE_OPT_X_COORDINATE: u64 = 0x270;

/// `NV_FUSE_OPT_Y_COORDINATE` offset within [`FUSE_PAGE`] (`0x0082_0274`).
pub(crate) const FUSE_OPT_Y_COORDINATE: u64 = 0x274;

/// `NV_FUSE_OPT_PDI_0` offset within [`FUSE_PAGE`] (`0x0082_0344`, low 32 bits
/// of the 64-bit Per-Device Identifier used to derive the GPU UUID).
pub(crate) const FUSE_OPT_PDI_0: u64 = 0x344;

/// `NV_FUSE_OPT_PDI_1` offset within [`FUSE_PAGE`] (`0x0082_0348`, high 32 bits
/// of the 64-bit Per-Device Identifier used to derive the GPU UUID).
pub(crate) const FUSE_OPT_PDI_1: u64 = 0x348;

/// Page-aligned base of the `NV_PMGR` DP-AUX register block in BAR0 on
/// Maxwell through Ada Lovelace GPUs (`0x0000_d000..0x0000_e000`).
///
/// All eight `DisplayPort` AUX channels (`0..8`, stride `0x50`) live inside
/// this single 4 KiB page at offsets `0x930..0xbb0`. Trapping this page lets
/// the hypervisor intercept I2C-over-AUX EDID reads (slave address `0x50`)
/// without touching rendering or command-queue hot paths.
pub(crate) const PMGR_AUX_PAGE: u64 = 0x0000_d000;

/// Number of DP-AUX channels present in the `NV_PMGR` block.
pub(crate) const DP_AUX_CHANNELS: usize = 8;

/// Offset of channel 0 (`NV_PMGR_DP_AUXDATA_WRITE_W0(0)`) within
/// [`PMGR_AUX_PAGE`] (`BAR0 + 0x00d930`).
pub(crate) const DP_AUX_BASE_OFFSET: u64 = 0x930;

/// Byte stride between consecutive DP-AUX channels (`0x50`).
pub(crate) const DP_AUX_STRIDE: u64 = 0x50;

/// Register offset of `AUXDATA_WRITE_W0` within one DP-AUX channel.
pub(crate) const DP_AUX_WRITE_W0: u64 = 0x00;

/// Register offset of `AUXDATA_READ_W0` within one DP-AUX channel.
pub(crate) const DP_AUX_READ_W0: u64 = 0x10;

/// Register offset of `AUXADDR` within one DP-AUX channel (`0x00d950 +
/// ch*0x50`).
pub(crate) const DP_AUX_ADDR: u64 = 0x20;

/// Register offset of `AUXCTL` within one DP-AUX channel (`0x00d954 +
/// ch*0x50`).
pub(crate) const DP_AUX_CTL: u64 = 0x24;

/// Register offset of `AUXSTAT` within one DP-AUX channel (`0x00d958 +
/// ch*0x50`).
pub(crate) const DP_AUX_STAT: u64 = 0x28;

/// Number of `NV_PMGR` I2C master ports inside [`PMGR_AUX_PAGE`] (`0..10`,
/// offsets `0x004..0x144`, stride `0x20`).
pub(crate) const I2C_PORTS: usize = 10;

/// Offset of I2C port 0 (`NV_PMGR_I2C_CNTL(0)`) within [`PMGR_AUX_PAGE`]
/// (`BAR0 + 0x00d004`).
pub(crate) const I2C_BASE_OFFSET: u64 = 0x004;

/// Byte stride between consecutive `NV_PMGR` I2C ports (`0x20`).
pub(crate) const I2C_STRIDE: u64 = 0x20;

/// Register offset of `I2C_CNTL` within one I2C port (`0x00d004 + port*0x20`).
pub(crate) const I2C_CNTL: u64 = 0x00;

/// Register offset of `I2C_ADDR` within one I2C port (`0x00d008 + port*0x20`).
pub(crate) const I2C_ADDR: u64 = 0x04;

/// Register offset of `I2C_DATA` within one I2C port (`0x00d010 + port*0x20`).
pub(crate) const I2C_DATA: u64 = 0x0c;

/// Register offset of `I2C_OVERRIDE` (bit-bang SCL/SDA) within one I2C port
/// (`0x00d014 + port*0x20`).
pub(crate) const I2C_OVERRIDE: u64 = 0x10;

/// Minimum BAR0 extent required to cover both the GSP register page and the
/// `NV_FUSE` page.
pub(crate) const MIN_BAR0_EXTENT: u64 = FUSE_PAGE + PAGE;
