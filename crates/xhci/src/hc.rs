//! A host controller's registers, reached through an uncached mapping.
//!
//! The registers of an xHCI controller occupy one memory BAR: the capability
//! registers at its start, the operational registers `CAPLENGTH` bytes in,
//! and the runtime registers and the doorbell array at the offsets the
//! capability registers give (xHCI §5.2.1, §5.3). Each block is declared here
//! as a struct of its registers, so a register's offset is a field's offset,
//! checked against the specification's table at compile time, and [`Hc`]
//! reaches each register through a method of its own. This is the only place
//! the layer touches a controller's registers.
//!
//! # Invariants
//!
//! - Every register an [`Hc`] reaches lies inside its mapping: the register
//!   sets' offsets and counts are checked against the BAR's size before any
//!   register beyond the capability registers is touched, and an index the
//!   controller does not have is refused.
//! - A 64-bit register is reached with one Qword access if the controller
//!   addresses 64 bits, else through its low Dword alone (xHCI §5.1.1).

use core::{mem::offset_of, ptr::NonNull};

use log::warn;
use paging::{CacheType, Mapping, PagingError, Protection};
use thiserror::Error;
use volatile::{VolatileFieldAccess, VolatilePtr, access::ReadOnly};
use x86_64::PhysAddr;
use zerocopy::little_endian::{U32, U64};

use crate::layout::{
    CapabilityLength, CapabilityParameters1, CapabilityParameters2, CommandRingControl,
    CommandRingControlWrite, Config, ContextStride, DeviceContextBaseAddressArrayPointer,
    DeviceNotificationControl, Doorbell, DoorbellOffset, EventRingDequeuePointer,
    EventRingDequeuePointerWrite, EventRingSegmentTableBaseAddress, EventRingSegmentTableSize,
    InterrupterManagement, InterrupterManagementWrite, InterrupterModeration, InterrupterTarget,
    MicroframeIndex, PageSize, PortStatusControl, RuntimeRegisterSpaceOffset,
    StructuralParameters1, StructuralParameters2, StructuralParameters3, UsbCommand, UsbStatus,
    UsbStatusClear,
};

/// The capability registers: xHCI §5.3, Table 5-9. All read-only.
#[repr(C)]
#[derive(Clone, Copy, VolatileFieldAccess)]
pub struct CapabilityRegisters {
    /// CAPLENGTH, a reserved byte and HCIVERSION, at 00h.
    #[access(ReadOnly)]
    pub caplength: CapabilityLength,
    /// HCSPARAMS1, at 04h.
    #[access(ReadOnly)]
    pub hcsparams1: StructuralParameters1,
    /// HCSPARAMS2, at 08h.
    #[access(ReadOnly)]
    pub hcsparams2: StructuralParameters2,
    /// HCSPARAMS3, at 0Ch.
    #[access(ReadOnly)]
    pub hcsparams3: StructuralParameters3,
    /// HCCPARAMS1, at 10h.
    #[access(ReadOnly)]
    pub hccparams1: CapabilityParameters1,
    /// DBOFF, at 14h.
    #[access(ReadOnly)]
    pub dboff: DoorbellOffset,
    /// RTSOFF, at 18h.
    #[access(ReadOnly)]
    pub rtsoff: RuntimeRegisterSpaceOffset,
    /// HCCPARAMS2, at 1Ch.
    #[access(ReadOnly)]
    pub hccparams2: CapabilityParameters2,
}

const _: () = assert!(offset_of!(CapabilityRegisters, hcsparams1) == 0x04);
const _: () = assert!(offset_of!(CapabilityRegisters, hcsparams2) == 0x08);
const _: () = assert!(offset_of!(CapabilityRegisters, hcsparams3) == 0x0C);
const _: () = assert!(offset_of!(CapabilityRegisters, hccparams1) == 0x10);
const _: () = assert!(offset_of!(CapabilityRegisters, dboff) == 0x14);
const _: () = assert!(offset_of!(CapabilityRegisters, rtsoff) == 0x18);
const _: () = assert!(offset_of!(CapabilityRegisters, hccparams2) == 0x1C);
const _: () = assert!(size_of::<CapabilityRegisters>() == 0x20);

/// The operational registers before the port register sets: xHCI §5.4,
/// Table 5-18.
///
/// USBSTS, CRCR and the reserved ranges are raw: a status register is read
/// and written through different views, and a reserved one is never reached.
#[repr(C)]
#[derive(Clone, Copy, VolatileFieldAccess)]
pub struct OperationalRegisters {
    /// USBCMD, at 00h.
    pub usbcmd: UsbCommand,
    /// USBSTS, at 04h: read as [`UsbStatus`], written as [`UsbStatusClear`].
    pub usbsts: u32,
    /// PAGESIZE, at 08h.
    #[access(ReadOnly)]
    pub pagesize: PageSize,
    /// `RsvdZ`, 0Ch-13h.
    #[access(volatile::access::NoAccess)]
    pub rsvdz0: [u32; 2],
    /// DNCTRL, at 14h.
    pub dnctrl: DeviceNotificationControl,
    /// CRCR, at 18h: read as [`CommandRingControl`], written as
    /// [`CommandRingControlWrite`].
    pub crcr: u64,
    /// `RsvdZ`, 20h-2Fh.
    #[access(volatile::access::NoAccess)]
    pub rsvdz1: [u32; 4],
    /// DCBAAP, at 30h.
    pub dcbaap: DeviceContextBaseAddressArrayPointer,
    /// CONFIG, at 38h.
    pub config: Config,
}

const _: () = assert!(offset_of!(OperationalRegisters, usbsts) == 0x04);
const _: () = assert!(offset_of!(OperationalRegisters, pagesize) == 0x08);
const _: () = assert!(offset_of!(OperationalRegisters, dnctrl) == 0x14);
const _: () = assert!(offset_of!(OperationalRegisters, crcr) == 0x18);
const _: () = assert!(offset_of!(OperationalRegisters, dcbaap) == 0x30);
const _: () = assert!(offset_of!(OperationalRegisters, config) == 0x38);

/// The register set of one root hub port: xHCI §5.4.8-5.4.11, Table 5-19.
///
/// The layer forwards the guest's accesses to these and only ever reads
/// PORTSC itself, so all of them are read-only here.
#[repr(C)]
#[derive(Clone, Copy, VolatileFieldAccess)]
pub struct PortRegisterSet {
    /// PORTSC, at 0h.
    #[access(ReadOnly)]
    pub portsc: PortStatusControl,
    /// PORTPMSC, at 4h, whose layout depends on the port's protocol.
    #[access(ReadOnly)]
    pub portpmsc: u32,
    /// PORTLI, at 8h.
    #[access(ReadOnly)]
    pub portli: u32,
    /// PORTHLPMC, at Ch, whose layout depends on the port's protocol.
    #[access(ReadOnly)]
    pub porthlpmc: u32,
}

const _: () = assert!(offset_of!(PortRegisterSet, portpmsc) == 0x4);
const _: () = assert!(offset_of!(PortRegisterSet, portli) == 0x8);
const _: () = assert!(offset_of!(PortRegisterSet, porthlpmc) == 0xC);
const _: () = assert!(size_of::<PortRegisterSet>() == 0x10);

/// Where port 1's register set lies in the operational registers: xHCI
/// Table 5-18.
const PORT_REGISTER_SETS: u64 = 0x400;

/// The runtime registers before the interrupter register sets: xHCI §5.5,
/// Table 5-35.
#[repr(C)]
#[derive(Clone, Copy, VolatileFieldAccess)]
pub struct RuntimeRegisters {
    /// MFINDEX, at 0000h.
    #[access(ReadOnly)]
    pub mfindex: MicroframeIndex,
    /// `RsvdZ`, 0004h-001Fh.
    #[access(volatile::access::NoAccess)]
    pub rsvdz: [u32; 7],
}

const _: () = assert!(size_of::<RuntimeRegisters>() == 0x20);

/// The register set of one interrupter: xHCI §5.5.2, Table 5-37.
///
/// IMAN and ERDP are raw: each is read and written through different views.
#[repr(C)]
#[derive(Clone, Copy, VolatileFieldAccess)]
pub struct InterrupterRegisterSet {
    /// IMAN, at 00h: read as [`InterrupterManagement`], written as
    /// [`InterrupterManagementWrite`].
    pub iman: u32,
    /// IMOD, at 04h.
    pub imod: InterrupterModeration,
    /// ERSTSZ, at 08h.
    pub erstsz: EventRingSegmentTableSize,
    /// `RsvdP`, at 0Ch.
    #[access(volatile::access::NoAccess)]
    pub rsvdp: u32,
    /// ERSTBA, at 10h.
    pub erstba: EventRingSegmentTableBaseAddress,
    /// ERDP, at 18h: read as [`EventRingDequeuePointer`], written as
    /// [`EventRingDequeuePointerWrite`].
    pub erdp: u64,
}

const _: () = assert!(offset_of!(InterrupterRegisterSet, imod) == 0x04);
const _: () = assert!(offset_of!(InterrupterRegisterSet, erstsz) == 0x08);
const _: () = assert!(offset_of!(InterrupterRegisterSet, erstba) == 0x10);
const _: () = assert!(offset_of!(InterrupterRegisterSet, erdp) == 0x18);
const _: () = assert!(size_of::<InterrupterRegisterSet>() == 0x20);

/// Why a controller's registers cannot be reached.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum HcError {
    /// Mapping the BAR failed.
    #[error("the registers could not be mapped: {0}")]
    Map(#[from] PagingError),
    /// The BAR is too small for what the capability registers describe.
    #[error("the registers need {needed:#x} bytes but the BAR has {bytes:#x}")]
    Truncated {
        /// Bytes the register sets need.
        needed: u64,
        /// Bytes the BAR has.
        bytes: u64,
    },
    /// The registers are reached at an address that is not a multiple of
    /// eight, so a 64-bit register cannot be reached with one access.
    #[error("the registers are reached {0} bytes past an eight-byte boundary")]
    MisalignedWindow(u64),
    /// CAPLENGTH places the operational registers at an offset that is not a
    /// multiple of eight, so CRCR and DCBAAP cannot be reached with one
    /// access.
    #[error("the operational registers begin at {0:#x}, not a multiple of eight")]
    MisalignedOperational(u64),
    /// The controller has no port of this number.
    #[error("there is no port {0}")]
    NoSuchPort(u8),
    /// The controller has no interrupter of this index.
    #[error("there is no interrupter {0}")]
    NoSuchInterrupter(u16),
    /// The controller has no doorbell of this index.
    #[error("there is no doorbell {0}")]
    NoSuchDoorbell(u8),
}

/// The capability registers as read: they are read-only, and constant from
/// one reset to the next (xHCI §5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capabilities {
    /// CAPLENGTH and HCIVERSION.
    pub length: CapabilityLength,
    /// HCSPARAMS1.
    pub structural1: StructuralParameters1,
    /// HCSPARAMS2.
    pub structural2: StructuralParameters2,
    /// HCSPARAMS3.
    pub structural3: StructuralParameters3,
    /// HCCPARAMS1.
    pub parameters1: CapabilityParameters1,
    /// DBOFF.
    pub doorbell_offset: DoorbellOffset,
    /// RTSOFF.
    pub runtime_offset: RuntimeRegisterSpaceOffset,
    /// HCCPARAMS2.
    pub parameters2: CapabilityParameters2,
}

/// Where a controller's register sets lie and how many of each it has, as
/// its capability registers describe them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// Bytes from the BAR's start to the operational registers.
    pub operational: u64,
    /// Bytes from the BAR's start to the runtime registers.
    pub runtime: u64,
    /// Bytes from the BAR's start to the doorbell array.
    pub doorbells: u64,
    /// Device slots (`MaxSlots`), and doorbells besides the command ring's.
    pub max_slots: u8,
    /// Interrupters (`MaxIntrs`).
    pub max_interrupters: u16,
    /// Root hub ports (`MaxPorts`).
    pub max_ports: u8,
    /// Whether the controller addresses 64 bits (AC64).
    pub addressing_64: bool,
    /// How far apart the controller lays its contexts (CSZ).
    pub context_stride: ContextStride,
}

impl Geometry {
    /// The geometry `capabilities` describe, if every register set they
    /// place lies in a BAR of `bytes` and the operational registers lie on an
    /// eight-byte boundary.
    ///
    /// # Errors
    ///
    /// [`HcError::Truncated`] or [`HcError::MisalignedOperational`].
    pub fn new(capabilities: &Capabilities, bytes: u64) -> Result<Self, HcError> {
        let structural = capabilities.structural1;
        let geometry = Self {
            operational: u64::from(capabilities.length.capability_registers_length()),
            runtime: u64::from(capabilities.runtime_offset.runtime_register_space_offset()) * 32,
            doorbells: u64::from(capabilities.doorbell_offset.doorbell_array_offset()) * 4,
            max_slots: structural.max_device_slots(),
            max_interrupters: structural.max_interrupters(),
            max_ports: structural.max_ports(),
            addressing_64: capabilities.parameters1.addressing_64(),
            context_stride: ContextStride::of(capabilities.parameters1.context_size()),
        };
        if !geometry.operational.is_multiple_of(8) {
            return Err(HcError::MisalignedOperational(geometry.operational));
        }
        let ends = [
            size_of::<CapabilityRegisters>() as u64,
            geometry.operational
                + PORT_REGISTER_SETS
                + u64::from(geometry.max_ports) * size_of::<PortRegisterSet>() as u64,
            geometry.runtime
                + size_of::<RuntimeRegisters>() as u64
                + u64::from(geometry.max_interrupters) * size_of::<InterrupterRegisterSet>() as u64,
            geometry.doorbells + (u64::from(geometry.max_slots) + 1) * size_of::<Doorbell>() as u64,
        ];
        let needed = ends.into_iter().max().unwrap_or(0);
        if needed > bytes {
            return Err(HcError::Truncated { needed, bytes });
        }
        Ok(geometry)
    }
}

/// The registers of one host controller.
pub struct Hc {
    /// Where the registers are reached.
    window: Window,
    /// The capability registers, read once.
    capabilities: Capabilities,
    /// Where the register sets lie, proved to be inside the window.
    geometry: Geometry,
}

impl Hc {
    /// Maps the `bytes` of the BAR at `phys` uncached and reads the
    /// controller's capability registers.
    ///
    /// # Errors
    ///
    /// [`HcError::Map`] if the BAR cannot be mapped, or what [`Geometry::new`]
    /// refuses.
    ///
    /// # Safety
    ///
    /// `phys` and `bytes` must be the memory BAR of an xHCI controller, which
    /// nothing else maps for a purpose of its own.
    pub unsafe fn map(phys: PhysAddr, bytes: u64) -> Result<Self, HcError> {
        // SAFETY: the caller vouches that the range is a controller's
        // registers; uncached is what registers need.
        let mapping = paging::with(|space| unsafe {
            space.map_physical(phys, bytes, Protection::ReadWrite, CacheType::UncachedMinus)
        })??;
        let window = Window {
            base: mapping.addr().as_mut_ptr(),
            bytes,
            mapping: Some(mapping),
        };
        // SAFETY: the window is the mapping just made, which the caller
        // vouches is of a controller's registers.
        unsafe { Self::new(window) }
    }

    /// Reads the capability registers at the start of `window` and checks
    /// that the register sets they describe lie inside it.
    ///
    /// # Safety
    ///
    /// `window` must reach its `bytes` bytes of a controller's registers, or
    /// of memory standing in for them, for as long as it lives.
    unsafe fn new(window: Window) -> Result<Self, HcError> {
        let misaligned = window.base.addr() % 8;
        if misaligned != 0 {
            return Err(HcError::MisalignedWindow(misaligned as u64));
        }
        let needed = size_of::<CapabilityRegisters>() as u64;
        if window.bytes < needed {
            return Err(HcError::Truncated {
                needed,
                bytes: window.bytes,
            });
        }
        // SAFETY: the window reaches the capability registers at its start,
        // which is aligned, and is not null because the caller vouches that
        // it reaches memory.
        let registers = unsafe {
            VolatilePtr::new_read_only(
                NonNull::new_unchecked(window.base).cast::<CapabilityRegisters>(),
            )
        };
        let capabilities = Capabilities {
            length: registers.caplength().read(),
            structural1: registers.hcsparams1().read(),
            structural2: registers.hcsparams2().read(),
            structural3: registers.hcsparams3().read(),
            parameters1: registers.hccparams1().read(),
            doorbell_offset: registers.dboff().read(),
            runtime_offset: registers.rtsoff().read(),
            parameters2: registers.hccparams2().read(),
        };
        let geometry = Geometry::new(&capabilities, window.bytes)?;
        Ok(Self {
            window,
            capabilities,
            geometry,
        })
    }

    /// The capability registers, as read when the registers were mapped.
    #[must_use]
    pub const fn capabilities(&self) -> &Capabilities {
        &self.capabilities
    }

    /// Where the register sets lie and how many there are.
    #[must_use]
    pub const fn geometry(&self) -> &Geometry {
        &self.geometry
    }

    /// USBCMD.
    #[must_use]
    pub fn usbcmd(&self) -> UsbCommand {
        self.operational().usbcmd().read()
    }

    /// Writes USBCMD.
    pub fn set_usbcmd(&self, value: UsbCommand) {
        self.operational().usbcmd().write(value);
    }

    /// USBSTS.
    #[must_use]
    pub fn usbsts(&self) -> UsbStatus {
        UsbStatus::from_bits(self.operational().usbsts().read())
    }

    /// Clears the USBSTS bits `value` sets.
    pub fn clear_usbsts(&self, value: UsbStatusClear) {
        self.operational().usbsts().write(value.into_bits());
    }

    /// PAGESIZE.
    #[must_use]
    pub fn pagesize(&self) -> PageSize {
        self.operational().pagesize().read()
    }

    /// DNCTRL.
    #[must_use]
    pub fn dnctrl(&self) -> DeviceNotificationControl {
        self.operational().dnctrl().read()
    }

    /// Writes DNCTRL.
    pub fn set_dnctrl(&self, value: DeviceNotificationControl) {
        self.operational().dnctrl().write(value);
    }

    /// CRCR.
    #[must_use]
    pub fn crcr(&self) -> CommandRingControl {
        CommandRingControl::from_bits(self.read_qword(self.operational().crcr()))
    }

    /// Writes CRCR.
    pub fn set_crcr(&self, value: CommandRingControlWrite) {
        self.write_qword(self.operational().crcr(), value.into_bits());
    }

    /// DCBAAP.
    #[must_use]
    pub fn dcbaap(&self) -> DeviceContextBaseAddressArrayPointer {
        let register = self.operational().dcbaap();
        // SAFETY: the bitfield is a `u64` with the same layout.
        let register = unsafe { register.map(NonNull::cast::<u64>) };
        DeviceContextBaseAddressArrayPointer::from_bits(self.read_qword(register))
    }

    /// Writes DCBAAP.
    pub fn set_dcbaap(&self, value: DeviceContextBaseAddressArrayPointer) {
        let register = self.operational().dcbaap();
        // SAFETY: the bitfield is a `u64` with the same layout.
        let register = unsafe { register.map(NonNull::cast::<u64>) };
        self.write_qword(register, value.into_bits());
    }

    /// CONFIG.
    #[must_use]
    pub fn config(&self) -> Config {
        self.operational().config().read()
    }

    /// Writes CONFIG.
    pub fn set_config(&self, value: Config) {
        self.operational().config().write(value);
    }

    /// PORTSC of port `port`, numbered from 1.
    ///
    /// # Errors
    ///
    /// [`HcError::NoSuchPort`] if the controller has no such port.
    pub fn portsc(&self, port: u8) -> Result<PortStatusControl, HcError> {
        if port == 0 || port > self.geometry.max_ports {
            return Err(HcError::NoSuchPort(port));
        }
        let offset = self.geometry.operational
            + PORT_REGISTER_SETS
            + u64::from(port - 1) * size_of::<PortRegisterSet>() as u64;
        // SAFETY: `port` is within `1..=max_ports` and `Geometry::new` verified
        // the port register set array fits inside the BAR at `PortRegisterSet`
        // alignment.
        Ok(unsafe { self.at::<PortRegisterSet>(offset) }
            .portsc()
            .read())
    }

    /// MFINDEX.
    #[must_use]
    pub fn mfindex(&self) -> MicroframeIndex {
        // SAFETY: `Geometry::new` verified `self.geometry.runtime` lies within
        // the BAR for `RuntimeRegisters` at its required alignment.
        unsafe { self.at::<RuntimeRegisters>(self.geometry.runtime) }
            .mfindex()
            .read()
    }

    /// IMAN of interrupter `index`.
    ///
    /// # Errors
    ///
    /// [`HcError::NoSuchInterrupter`] if the controller has no such
    /// interrupter.
    pub fn iman(&self, index: InterrupterTarget) -> Result<InterrupterManagement, HcError> {
        let read = self.interrupter(index)?.iman().read();
        Ok(InterrupterManagement::from_bits(read))
    }

    /// Writes IMAN of interrupter `index`.
    ///
    /// # Errors
    ///
    /// [`HcError::NoSuchInterrupter`] if the controller has no such
    /// interrupter.
    pub fn set_iman(
        &self,
        index: InterrupterTarget,
        value: InterrupterManagementWrite,
    ) -> Result<(), HcError> {
        self.interrupter(index)?.iman().write(value.into_bits());
        Ok(())
    }

    /// IMOD of interrupter `index`.
    ///
    /// # Errors
    ///
    /// [`HcError::NoSuchInterrupter`] if the controller has no such
    /// interrupter.
    pub fn imod(&self, index: InterrupterTarget) -> Result<InterrupterModeration, HcError> {
        Ok(self.interrupter(index)?.imod().read())
    }

    /// Writes IMOD of interrupter `index`.
    ///
    /// # Errors
    ///
    /// [`HcError::NoSuchInterrupter`] if the controller has no such
    /// interrupter.
    pub fn set_imod(
        &self,
        index: InterrupterTarget,
        value: InterrupterModeration,
    ) -> Result<(), HcError> {
        self.interrupter(index)?.imod().write(value);
        Ok(())
    }

    /// ERSTSZ of interrupter `index`.
    ///
    /// # Errors
    ///
    /// [`HcError::NoSuchInterrupter`] if the controller has no such
    /// interrupter.
    pub fn erstsz(&self, index: InterrupterTarget) -> Result<EventRingSegmentTableSize, HcError> {
        Ok(self.interrupter(index)?.erstsz().read())
    }

    /// Writes ERSTSZ of interrupter `index`.
    ///
    /// # Errors
    ///
    /// [`HcError::NoSuchInterrupter`] if the controller has no such
    /// interrupter.
    pub fn set_erstsz(
        &self,
        index: InterrupterTarget,
        value: EventRingSegmentTableSize,
    ) -> Result<(), HcError> {
        self.interrupter(index)?.erstsz().write(value);
        Ok(())
    }

    /// ERSTBA of interrupter `index`.
    ///
    /// # Errors
    ///
    /// [`HcError::NoSuchInterrupter`] if the controller has no such
    /// interrupter.
    pub fn erstba(
        &self,
        index: InterrupterTarget,
    ) -> Result<EventRingSegmentTableBaseAddress, HcError> {
        let register = self.interrupter(index)?.erstba();
        // SAFETY: the bitfield is a `u64` with the same layout.
        let register = unsafe { register.map(NonNull::cast::<u64>) };
        Ok(EventRingSegmentTableBaseAddress::from_bits(
            self.read_qword(register),
        ))
    }

    /// Writes ERSTBA of interrupter `index`.
    ///
    /// # Errors
    ///
    /// [`HcError::NoSuchInterrupter`] if the controller has no such
    /// interrupter.
    pub fn set_erstba(
        &self,
        index: InterrupterTarget,
        value: EventRingSegmentTableBaseAddress,
    ) -> Result<(), HcError> {
        let register = self.interrupter(index)?.erstba();
        // SAFETY: the bitfield is a `u64` with the same layout.
        let register = unsafe { register.map(NonNull::cast::<u64>) };
        self.write_qword(register, value.into_bits());
        Ok(())
    }

    /// ERDP of interrupter `index`.
    ///
    /// # Errors
    ///
    /// [`HcError::NoSuchInterrupter`] if the controller has no such
    /// interrupter.
    pub fn erdp(&self, index: InterrupterTarget) -> Result<EventRingDequeuePointer, HcError> {
        let register = self.interrupter(index)?.erdp();
        Ok(EventRingDequeuePointer::from_bits(
            self.read_qword(register),
        ))
    }

    /// Writes ERDP of interrupter `index`.
    ///
    /// # Errors
    ///
    /// [`HcError::NoSuchInterrupter`] if the controller has no such
    /// interrupter.
    pub fn set_erdp(
        &self,
        index: InterrupterTarget,
        value: EventRingDequeuePointerWrite,
    ) -> Result<(), HcError> {
        let register = self.interrupter(index)?.erdp();
        self.write_qword(register, value.into_bits());
        Ok(())
    }

    /// Rings doorbell `index`: 0 is the command ring's, `n` slot `n`'s.
    ///
    /// # Errors
    ///
    /// [`HcError::NoSuchDoorbell`] if the controller has no such doorbell.
    pub fn ring(&self, index: u8, doorbell: Doorbell) -> Result<(), HcError> {
        if index > self.geometry.max_slots {
            return Err(HcError::NoSuchDoorbell(index));
        }
        let offset = self.geometry.doorbells + u64::from(index) * size_of::<Doorbell>() as u64;
        // SAFETY: `index <= max_slots` and `Geometry::new` verified the
        // doorbell array fits inside the BAR at `Doorbell` alignment.
        unsafe { self.at::<Doorbell>(offset) }.write(doorbell);
        Ok(())
    }

    /// The operational registers.
    fn operational(&self) -> VolatilePtr<'_, OperationalRegisters> {
        // SAFETY: `Geometry::new` verified `self.geometry.operational` lies
        // within the BAR for `OperationalRegisters` at its required alignment.
        unsafe { self.at(self.geometry.operational) }
    }

    /// The register set of interrupter `index`.
    fn interrupter(
        &self,
        index: InterrupterTarget,
    ) -> Result<VolatilePtr<'_, InterrupterRegisterSet>, HcError> {
        if index.get() >= self.geometry.max_interrupters {
            return Err(HcError::NoSuchInterrupter(index.get()));
        }
        let offset = self.geometry.runtime
            + size_of::<RuntimeRegisters>() as u64
            + u64::from(index.get()) * size_of::<InterrupterRegisterSet>() as u64;
        // SAFETY: `index < max_interrupters` and `Geometry::new` verified the
        // interrupter register sets fit inside the BAR at `InterrupterRegisterSet`
        // alignment.
        Ok(unsafe { self.at(offset) })
    }

    /// The registers `offset` bytes into the BAR.
    ///
    /// # Safety
    ///
    /// `offset` must satisfy `offset + size_of::<T>() <= self.window.bytes` and
    /// `self.window.base.byte_add(offset)` must be properly aligned for `T`.
    unsafe fn at<T>(&self, offset: u64) -> VolatilePtr<'_, T> {
        debug_assert!(
            offset
                .checked_add(size_of::<T>() as u64)
                .is_some_and(|end| end <= self.window.bytes)
        );
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        // SAFETY: the caller guarantees `offset + size_of::<T>() <=
        // self.window.bytes` (so `offset` fits in `usize` and lies inside the
        // live BAR mapping) and proper alignment for `T`.
        unsafe {
            VolatilePtr::new(NonNull::new_unchecked(self.window.base.byte_add(offset)).cast::<T>())
        }
    }

    /// Reads a 64-bit register: with one Qword access if the controller
    /// addresses 64 bits, else its low Dword alone, whose high Dword software
    /// is told to ignore (xHCI §5.1.1, Table 5-13 AC64).
    fn read_qword(&self, register: VolatilePtr<'_, u64>) -> u64 {
        if self.geometry.addressing_64 {
            register.read()
        } else {
            // SAFETY: the low Dword of a register lies at its address, and
            // the processor is little-endian.
            u64::from(unsafe { register.map(NonNull::cast::<u32>) }.read())
        }
    }

    /// Writes a 64-bit register: with one Qword access if the controller
    /// addresses 64 bits, else its low Dword alone, whose high Dword the
    /// controller does not use (xHCI §5.1.1). The high Dword of `value` is
    /// then dropped, so a 32-bit controller must be handed addresses below
    /// 4 GiB.
    fn write_qword(&self, register: VolatilePtr<'_, u64>, value: u64) {
        if self.geometry.addressing_64 {
            register.write(value);
        } else {
            let [low, _]: [U32; 2] = zerocopy::transmute!(U64::new(value));
            // SAFETY: as in `read_qword`.
            unsafe { register.map(NonNull::cast::<u32>) }.write(low.get());
        }
    }
}

/// Reads the `bytes` bytes of a function's MSI-X table at `phys`, a Dword at a
/// time: `each` is given every Dword's offset into the table and its value.
///
/// The table is mapped uncached for as long as this runs and no longer.
///
/// # Errors
///
/// [`HcError::Map`] if the table cannot be mapped, or
/// [`HcError::MisalignedWindow`] if it does not start on a Dword.
///
/// # Safety
///
/// `phys` and `bytes` must be a function's MSI-X table, whose reads have no
/// side effects.
pub unsafe fn read_msix(
    phys: PhysAddr,
    bytes: u64,
    mut each: impl FnMut(u64, u32),
) -> Result<(), HcError> {
    // SAFETY: the caller vouches that the range is a table of registers;
    // uncached is what registers need.
    let mapping = paging::with(|space| unsafe {
        space.map_physical(phys, bytes, Protection::ReadWrite, CacheType::UncachedMinus)
    })??;
    let window = Window {
        base: mapping.addr().as_mut_ptr(),
        bytes,
        mapping: Some(mapping),
    };
    let misaligned = window.base.addr() % 4;
    if misaligned != 0 {
        return Err(HcError::MisalignedWindow(misaligned as u64));
    }
    for offset in (0..bytes / 4).map(|dword| dword * 4) {
        let at = usize::try_from(offset).unwrap_or(usize::MAX);
        // SAFETY: the Dword at `offset` lies inside the mapping just made,
        // which the caller vouches is a table of registers, at an aligned
        // address that is not null.
        let value = unsafe {
            VolatilePtr::new_read_only(
                NonNull::new_unchecked(window.base.byte_add(at)).cast::<u32>(),
            )
        }
        .read();
        each(offset, value);
    }
    Ok(())
}

/// Registers reached through `bytes` bytes of the address space at `base`.
struct Window {
    /// Where the registers start.
    base: *mut u8,
    /// How many bytes from `base` are reachable.
    bytes: u64,
    /// The uncached mapping that reaches them, which dropping this gives back;
    /// none if something else made the window reachable.
    mapping: Option<Mapping>,
}

// SAFETY: a window owns its mapping and reaches device registers through
// volatile accesses alone, holding no state of its own that an access
// changes; every processor reaching the same registers at once is how the
// device is used, and the mapping is the same on every one of them.
unsafe impl Send for Window {}

// SAFETY: as for `Send`: a shared window only ever makes volatile accesses.
unsafe impl Sync for Window {}

impl Drop for Window {
    fn drop(&mut self) {
        let Some(mapping) = self.mapping.take() else {
            return;
        };
        // SAFETY: the mapping is this value's alone, and every pointer into it
        // is taken and used inside one of this value's borrows, none of which
        // outlives it.
        match paging::with(|space| unsafe { space.unmap(mapping) }) {
            Ok(Ok(())) => {}
            Ok(Err(error)) | Err(error) => {
                warn!("xhci: a controller's registers were not unmapped: {error}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! The register accesses, against memory standing in for a BAR: a
    //! controller with 8 slots, 2 interrupters and 4 ports, operational
    //! registers at 20h, runtime registers at 600h and doorbells at 800h.

    use alloc::{vec, vec::Vec};

    use zerocopy::IntoBytes;

    use super::{Geometry, Hc, HcError, Window};
    use crate::{
        Iova,
        layout::{
            CommandRingControlWrite, ContextStride, Doorbell, EventRingDequeuePointerWrite,
            InterrupterTarget, Ptr16, Ptr64,
        },
    };

    /// Bytes of the stand-in BAR.
    const BYTES: usize = 0x1000;

    /// A stand-in BAR whose capability registers describe the controller
    /// above, with 64-bit addressing if `addressing_64`.
    fn bar(addressing_64: bool) -> Vec<u64> {
        let mut bar = vec![0; BYTES / 8];
        poke(&mut bar, 0x00, 0x0110_0020);
        poke(&mut bar, 0x04, 0x0400_0208);
        poke(&mut bar, 0x10, if addressing_64 { 0b101 } else { 0b100 });
        poke(&mut bar, 0x14, 0x800);
        poke(&mut bar, 0x18, 0x600);
        bar
    }

    /// Writes the Dword at `offset`.
    fn poke(bar: &mut [u64], offset: usize, value: u32) {
        bar.as_mut_bytes()[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Reads the Dword at `offset`.
    fn peek(bar: &[u64], offset: usize) -> u32 {
        let mut bytes = [0; 4];
        bytes.copy_from_slice(&bar.as_bytes()[offset..offset + 4]);
        u32::from_le_bytes(bytes)
    }

    /// The registers of `bar`.
    fn hc(bar: &mut [u64]) -> Result<Hc, HcError> {
        let window = Window {
            base: bar.as_mut_ptr().cast(),
            bytes: BYTES as u64,
            mapping: None,
        };
        // SAFETY: the window is `bar`, which outlives every use of the value.
        unsafe { Hc::new(window) }
    }

    /// Interrupter `index`.
    fn interrupter(index: u16) -> InterrupterTarget {
        InterrupterTarget::new(index).expect("below 1024")
    }

    #[test]
    fn the_capability_registers_place_the_register_sets() {
        let mut bar = bar(true);
        let hc = hc(&mut bar).expect("a well-formed controller");
        let geometry = hc.geometry();
        assert_eq!(
            (geometry.operational, geometry.runtime, geometry.doorbells),
            (0x20, 0x600, 0x800)
        );
        assert_eq!(
            (
                geometry.max_slots,
                geometry.max_interrupters,
                geometry.max_ports
            ),
            (8, 2, 4)
        );
        assert!(geometry.addressing_64);
        assert_eq!(geometry.context_stride, ContextStride::Bytes64);
        assert_eq!(hc.capabilities().length.interface_version_number(), 0x0110);
    }

    #[test]
    fn a_64_bit_controller_is_written_a_whole_qword() {
        let mut bar = bar(true);
        let pointer = Ptr64::new(Iova::new(0x1_2345_6740)).expect("aligned");
        {
            let hc = hc(&mut bar).expect("a well-formed controller");
            hc.set_crcr(
                CommandRingControlWrite::new()
                    .with_ring_cycle_state(true)
                    .with_command_ring_pointer(pointer),
            );
        }
        // CRCR is at 18h of the operational registers.
        assert_eq!((peek(&bar, 0x38), peek(&bar, 0x3C)), (0x2345_6741, 1));
    }

    #[test]
    fn a_32_bit_controller_is_written_its_low_dword_alone() {
        let mut bar = bar(false);
        // The high Dword of interrupter 1's ERDP, which must stay untouched.
        poke(&mut bar, 0x65C, 0xAAAA_AAAA);
        let pointer = Ptr16::new(Iova::new(0x7_0000_1230)).expect("aligned");
        {
            let hc = hc(&mut bar).expect("a well-formed controller");
            hc.set_erdp(
                interrupter(1),
                EventRingDequeuePointerWrite::new().with_event_ring_dequeue_pointer(pointer),
            )
            .expect("interrupter 1 exists");
            let read = hc.erdp(interrupter(1)).expect("interrupter 1 exists");
            assert_eq!(read.event_ring_dequeue_pointer().iova(), Iova::new(0x1230));
        }
        assert_eq!(
            (peek(&bar, 0x658), peek(&bar, 0x65C)),
            (0x1230, 0xAAAA_AAAA)
        );
    }

    #[test]
    fn indices_the_controller_lacks_are_refused() {
        let mut bar = bar(true);
        // Port 2's PORTSC, at 400h + 10h of the operational registers.
        poke(&mut bar, 0x430, 0x0000_0203);
        {
            let hc = hc(&mut bar).expect("a well-formed controller");
            assert_eq!(hc.portsc(0), Err(HcError::NoSuchPort(0)));
            assert_eq!(hc.portsc(5), Err(HcError::NoSuchPort(5)));
            let port = hc.portsc(2).expect("port 2 exists");
            assert!(port.current_connect_status() && port.port_power());
            assert_eq!(hc.iman(interrupter(2)), Err(HcError::NoSuchInterrupter(2)));
            assert_eq!(hc.ring(9, Doorbell::new()), Err(HcError::NoSuchDoorbell(9)));
            hc.ring(8, Doorbell::new().with_db_target(3))
                .expect("slot 8 exists");
        }
        assert_eq!(peek(&bar, 0x820), 3);
    }

    #[test]
    fn a_bar_too_small_or_misplaced_registers_are_refused() {
        let mut bar = bar(true);
        let capabilities = hc(&mut bar).expect("a well-formed controller").capabilities;
        // The doorbells end at 800h + 9 x 4.
        assert_eq!(
            Geometry::new(&capabilities, 0x823),
            Err(HcError::Truncated {
                needed: 0x824,
                bytes: 0x823
            })
        );
        assert!(Geometry::new(&capabilities, 0x824).is_ok());
        poke(&mut bar, 0x00, 0x0110_0024);
        assert_eq!(
            hc(&mut bar).err(),
            Some(HcError::MisalignedOperational(0x24))
        );
    }
}
