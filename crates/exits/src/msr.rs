//! The model-specific registers the guest is answered for rather than allowed
//! to reach.
//!
//! Seven kinds are answered here, and they fail differently. The timestamp
//! counter and its adjustment register are backed by the control block's
//! offset, keeping native `RDTSC` and `RDTSCP` reads on the zero-exit path. The
//! two registers that decide whether the virtualization extension may be used
//! are answered out of copies of the guest's own, because a guest allowed at
//! the machine's could turn the extension off underneath the hypervisor
//! running it. The host save address is answered out of a value of the guest's
//! own: the machine's register names the page this processor swaps the
//! hypervisor's state through, and a guest reaching it could find that page or
//! move it. The extended feature register is the guest's own but for one bit:
//! the extension's enable bit is answered out of the guest's copy of it, and
//! forced back on whatever the guest writes. The page-attribute table is the
//! guest's own too, and is answered out of the save area, because that is where
//! the processor reads the guest's memory types from while nested paging is on.
//! The memory-type range registers are answered out of [`crate::mtrr`], for the
//! same reason the page-attribute table is not answered from the register of
//! that name: they are the host's, and shared with the other thread of this
//! core. The interrupt controller's registers are answered by the guest's own
//! emulated controller, and an access the architecture does not allow is a
//! general protection fault the guest is given rather than an error the host
//! reports. The controller's doorbell is refused outright: a read of it faults
//! on the machine anyway, and a write of it would poke whichever physical
//! processor the guest named — which no guest is owed.
//!
//! An eighth kind is not answered at all so much as forwarded. The permission
//! map covers three ranges of the index space and an access outside all three
//! is intercepted whatever the map holds, so those arrive here whether this
//! crate wants them or not; they reach the machine's own register, and a
//! register the machine has none of refuses the access and the guest takes the
//! fault for it.
//!
//! # The page-attribute table is two registers with one name
//!
//! With nested paging on, the memory type of a guest access is decided by the
//! guest's page tables against the guest's table of types — which the processor
//! takes from the save area — and the register called `IA32_PAT` holds the
//! *host's*. There is no sense in which a guest can be allowed at it. Left
//! unintercepted, one guest `WRMSR` reprograms the memory types every mapping
//! the hypervisor itself is using is interpreted through, with none of the
//! cache-flush transition the architecture prescribes for that, while the
//! guest's own types stay exactly as they were. Both halves of that are silent:
//! the guest reads back what it wrote, believes it has write-combining, and
//! gets whatever it had before.
//!
//! # Two personalities, each consistent
//!
//! Where the image does not let the guest run guests of its own, the extension
//! is presented as one firmware turned off. `CPUID` reports it, as it does on
//! such a machine, and [`VmCr`] is where the guest learns it may not be used —
//! firmware does look. It is answered as a machine whose firmware turned
//! virtualization off and locked that decision, which is a state guests already
//! know how to be told about: the lock and the disable both read back set, the
//! key that could lift the lock is answered as one no firmware ever armed, and
//! setting the enable bit faults exactly as the disable makes it fault there.
//!
//! Where the image lets the guest run guests of its own, the four registers are
//! [`nested`]'s model of them instead: an enable bit the guest may set, a
//! `VM_CR` with no lock, a host save address and a key — each answered and
//! checked as the processor would.
//!
//! The extended feature register has to agree with either story. Its
//! virtualization-enable bit is genuinely set, because the processor refuses to
//! enter a guest whose save area has it clear, so a guest reading the register
//! would otherwise find the extension switched on whatever it last wrote. What
//! it reads is its own copy of the bit, and the bit is forced back on the way
//! in, which leaves the guest a consistent view and the processor the bit it
//! insists on.

use log::trace;
use nested::{
    Nested,
    virtual_svm::{self, Register},
};
use svm::{
    CleanBits, Event,
    avic::AVIC_DOORBELL,
    msr::{
        EFER, HostSaveAddress, IA32_PAT, IA32_TSC, IA32_TSC_ADJUST, SVM_KEY, TSC_RATIO, VM_CR,
        VM_HSAVE_PA, VmCr,
    },
    permissions::{MsrAccess, msrpm_position},
};
use vcpu::{BlockId, Flow, Vcpu};
use x86_64::registers::{control::Cr0Flags, model_specific::EferFlags};

use crate::{
    deliver::Deliver,
    instruction::Completion,
    mtrr::{self, Mtrrs},
};

/// What one processor's guest has been told about this machine's virtualization
/// extension, where it may not use it.
///
/// The emulated [`VmCr`] and the guest's host save address need remembering.
/// The extended feature register is the guest's own and lives in its save
/// area, and the key register holds nothing a guest may read back — so this is
/// the whole of the state, and it is per processor because the registers it
/// stands for are. Where the guest may run guests of its own, [`Nested`] holds
/// the registers instead and these two are not consulted.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Virtualization {
    vm_cr: VmCr,
    /// What the guest last wrote to `VM_HSAVE_PA`. Never written to the
    /// machine's register, which holds this processor's own page.
    host_save: u64,
}

impl Virtualization {
    /// A guest that has written none of these registers yet.
    pub(crate) const fn new() -> Self {
        Self {
            vm_cr: DISABLED,
            host_save: NO_HOST_SAVE,
        }
    }

    /// Puts the registers back the way a processor coming out of reset has
    /// them.
    ///
    /// `INIT` clears the three switches that have nothing to do with the
    /// extension and leaves the lock alone, which is what
    /// [`Virtualization::new`] already holds. It does not clear the disable
    /// either, because that too is only clearable while the lock is open — so a
    /// guest whose processor has just been started finds the extension exactly
    /// as unavailable as it was before. The host save address goes back to
    /// zero, which is what a processor that has never been given one holds.
    pub(crate) const fn reset(&mut self) {
        self.vm_cr = DISABLED;
        self.host_save = NO_HOST_SAVE;
    }

    /// Answers one intercepted register access.
    ///
    /// The routing rather than the answering: the five registers this type is
    /// about are answered below, and everything else is handed to whichever
    /// handler owns it. `mtrrs` is this processor's memory-type ranges, which
    /// are its own state rather than this type's — the two kinds of
    /// register have nothing in common but arriving through the same exit.
    /// `nested` is this processor's share of the guest's own guests, which
    /// answers for the extension's registers where the image lets the guest
    /// run any.
    pub(crate) fn exit(
        &mut self,
        vcpu: &mut Vcpu,
        mtrrs: &mut Mtrrs,
        nested: Option<&mut Nested>,
        deliver: &mut impl Deliver,
        completed: Completion,
    ) -> Flow {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a model-specific register index is the low half of RCX; the architecture ignores the rest"
        )]
        let msr = vcpu.registers().rcx as u32;
        if let Some(register) = Timestamp::of(msr) {
            return timestamp(vcpu, register, deliver, completed);
        }
        if let Some(register) = Hidden::of(msr) {
            return self.hidden(vcpu, register, nested, deliver, completed);
        }
        if vlapic::claims(msr) {
            return controller(vcpu, msr, deliver, completed);
        }
        if mtrr::claims(msr) {
            return ranges(vcpu, mtrrs, msr, deliver, completed);
        }
        if pmu::enabled() && pmu::claims(msr) {
            return performance(vcpu, msr, deliver, completed);
        }
        if msr == AVIC_DOORBELL {
            // A write would poke whichever physical processor the guest named,
            // and a read faults on the machine anyway — so both directions
            // are answered with the fault the access earns.
            trace!("exits: refused the guest's access to the interrupt doorbell");
            return refuse(vcpu, deliver);
        }
        if msrpm_position(msr).is_some() {
            // Every bit this hypervisor sets in the permission map is set for
            // one of the registers answered here, so a register the map covers
            // arriving here is the map disagreeing with this handler rather
            // than anything the guest did.
            leaving!("exits: unexpected intercepted MSR {msr:#x}");
            return Flow::Leave;
        }
        passthrough(vcpu, msr, deliver, completed)
    }

    /// Answers a register held in the guest's virtualization shadow.
    fn hidden(
        &mut self,
        vcpu: &mut Vcpu,
        register: Hidden,
        nested: Option<&mut Nested>,
        deliver: &mut impl Deliver,
        completed: Completion,
    ) -> Flow {
        let answered = match MsrAccess::from_exit_info(vcpu.control().exit_info_1) {
            MsrAccess::Read => {
                let value = self.read(vcpu, register, nested.as_deref());
                answer(vcpu, value);
                Ok(())
            }
            MsrAccess::Write => self.write(vcpu, register, written(vcpu), nested),
        };
        match answered {
            Ok(()) => {
                completed.apply(vcpu, deliver);
                Flow::Resume
            }
            Err(Fault) => refuse(vcpu, deliver),
        }
    }

    /// What the guest reads from one of them.
    ///
    /// None of the five can fault a read. Three are the emulated answer and
    /// nothing else — the guest's copies in `nested` where it may run guests
    /// of its own, this type's where it may not; the other two are the
    /// guest's own registers out of its save area, the extended feature
    /// register with its enable bit replaced by the guest's own copy of it —
    /// or by its guest's, where its guest is the one reading.
    fn read(self, vcpu: &Vcpu, register: Hidden, nested: Option<&Nested>) -> u64 {
        if let (Hidden::Efer, Some(efer)) = (
            register,
            nested.and_then(|nested| nested.inner_efer(vcpu.save().efer)),
        ) {
            return efer;
        }
        match (register, nested.map(Nested::svm)) {
            (Hidden::VmCr, Some(svm)) => svm.read(Register::VmCr),
            (Hidden::VmCr, None) => self.vm_cr.into_bits(),
            (Hidden::Key, Some(svm)) => svm.read(Register::Key),
            // Write-only in the strong sense — a read gives zero rather than
            // what firmware stored — so this is both what the guest would see on
            // this machine and the answer that keeps it consistent with a lock
            // nothing can lift.
            (Hidden::Key, None) => NO_KEY,
            (Hidden::HostSave, Some(svm)) => svm.read(Register::HostSave),
            (Hidden::HostSave, None) => self.host_save,
            (Hidden::Efer, Some(svm)) => svm.efer(vcpu.save().efer),
            // The disable reads set for good, so the guest's copy of the enable
            // bit is clear for good.
            (Hidden::Efer, None) => vcpu.save().efer & !SVME,
            // The guest's own table of memory types, which is a field of the save
            // area and not the register of that name. Answering from the register
            // would hand the guest the host's types and contradict its own last
            // write.
            (Hidden::Pat, _) => vcpu.guest_pat(),
        }
    }

    /// What a write of one of them does: to the guest's copies in `nested`
    /// where it may run guests of its own, to this type's where it may not.
    fn write(
        &mut self,
        vcpu: &mut Vcpu,
        register: Hidden,
        value: u64,
        nested: Option<&mut Nested>,
    ) -> Result<(), Fault> {
        let bits = processor::physical_address_bits();
        match (register, nested) {
            (Hidden::VmCr, Some(nested)) => {
                Ok(nested.svm_mut().write(Register::VmCr, value, bits)?)
            }
            (Hidden::VmCr, None) => self.write_vm_cr(value),
            // Dropped, and this is the register where dropping matters most: the
            // guest's write would land on the machine's own key, storing one
            // while the lock is open or lifting the lock while it is shut. Either
            // would put the host's extension at the disposal of the guest running
            // under it.
            (Hidden::Key, _) => {
                trace!("exits: dropped the guest's write of the extension's key register");
                Ok(())
            }
            (Hidden::HostSave, Some(nested)) => {
                Ok(nested.svm_mut().write(Register::HostSave, value, bits)?)
            }
            (Hidden::HostSave, None) => self.write_host_save(value),
            (Hidden::Efer, nested) => self.write_efer(vcpu, value, nested),
            (Hidden::Pat, _) => write_pat(vcpu, value),
        }
    }

    /// Stores what a write of the extended feature register leaves the guest
    /// running with.
    ///
    /// Four things a guest may not do, every one of which really is a fault on
    /// the machine underneath and would otherwise be discovered much later and
    /// much worse. A reserved bit is refused because the processor's own entry
    /// check refuses a save area holding one — the guest would be stopped by a
    /// control block the hypervisor could not enter, rather than by the
    /// exception its own architecture promised it. Long mode cannot be
    /// requested or withdrawn while paging is enabled, because that is the one
    /// transition the processor cannot make while it is translating addresses.
    /// The long-mode-active bit is the processor's report rather than a
    /// request, and a write that disagrees with it is refused rather than
    /// believed. And the extension cannot be enabled while `VM_CR` disables it:
    /// where the guest may run guests of its own, `nested` holds its copies of
    /// both and judges the write; where it may not, the disable reads set for
    /// good.
    ///
    /// What is stored then differs from what was written in one bit: the
    /// virtualization-enable bit is forced on, without which the next entry is
    /// refused outright. The guest cannot tell, because what it reads back is
    /// its own copy of the bit.
    fn write_efer(
        &self,
        vcpu: &mut Vcpu,
        value: u64,
        nested: Option<&mut Nested>,
    ) -> Result<(), Fault> {
        let current = vcpu.save().efer;
        let paging = Cr0Flags::from_bits_retain(vcpu.save().cr0).contains(Cr0Flags::PAGING);
        let implemented = nested
            .as_deref()
            .map_or_else(|| processor::implemented().efer, Nested::efer_mask);
        check_efer(value, current, paging, implemented)?;
        // Last, because the guest's copy of the enable bit is the one thing
        // here that is stored as well as judged. A guest's guest writing it
        // changes only what it reads back.
        match nested {
            Some(nested) => {
                if !nested.write_inner_efer(value) {
                    nested.write_efer(vcpu, value)?;
                }
            }
            None if value & SVME != 0 && self.vm_cr.svm_disabled() => return Err(Fault),
            None => {}
        }
        let efer = value | SVME;
        if efer == current {
            return Ok(());
        }
        vcpu.save_mut().efer = efer;
        vcpu.soil(CleanBits::CONTROL_REGISTERS);
        trace!("exits: the guest's EFER is now {efer:#x}");
        Ok(())
    }

    /// Stores what a write of [`VmCr`] leaves behind.
    ///
    /// The lock is reported set, and a set lock is what makes this emulation
    /// short: writes of the lock itself and of the disable beside it are
    /// discarded, with no fault and no other trace, exactly as they are on a
    /// machine whose firmware locked the register. Reading it back is the only
    /// way a guest can tell, and what it reads back is unchanged.
    ///
    /// The other three switches are the guest's — an external debug port, the
    /// redirection of `INIT` into an exception, and A20 masking — and are
    /// stored so that a guest which sets one reads it back. None of them is
    /// acted on: each describes machine behaviour this hypervisor does not
    /// present to a guest at all, and a guest that could really disable the
    /// debug port would be reaching past its own boundary to do it.
    fn write_vm_cr(&mut self, value: u64) -> Result<(), Fault> {
        if value & VmCr::RESERVED != 0 {
            return Err(Fault);
        }
        self.vm_cr = VmCr::from_bits((value & !VmCr::LOCKED) | VmCr::LOCKED);
        Ok(())
    }

    /// Stores what a write of the host save address leaves behind.
    ///
    /// Refused exactly where the machine's register refuses a write — a value
    /// with any of its low twelve bits set, or one at or above the physical
    /// address width the guest is shown, which is this processor's own — and
    /// stored otherwise, zero included. Nothing else happens: the guest is
    /// told the extension is disabled, so no instruction it can execute ever
    /// consults the value, and the machine's register is never touched.
    fn write_host_save(&mut self, value: u64) -> Result<(), Fault> {
        if !HostSaveAddress::writable(value, processor::physical_address_bits()) {
            return Err(Fault);
        }
        self.host_save = value;
        Ok(())
    }
}

/// One of the registers that defines the guest's timestamp-counter domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Timestamp {
    /// The timestamp counter itself.
    Counter,
    /// The cumulative adjustment made to the counter.
    Adjust,
    /// SVM's guest frequency ratio, which the hidden extension must not expose.
    Ratio,
}

impl Timestamp {
    /// Which timestamp register an address names.
    const fn of(msr: u32) -> Option<Self> {
        match msr {
            IA32_TSC => Some(Self::Counter),
            IA32_TSC_ADJUST => Some(Self::Adjust),
            TSC_RATIO => Some(Self::Ratio),
            _ => None,
        }
    }
}

/// Answers an intercepted access to the guest's timestamp-counter state.
fn timestamp(
    vcpu: &mut Vcpu,
    register: Timestamp,
    deliver: &mut impl Deliver,
    completed: Completion,
) -> Flow {
    let outcome = match MsrAccess::from_exit_info(vcpu.control().exit_info_1) {
        MsrAccess::Read => read_timestamp(vcpu, register).map(|value| answer(vcpu, value)),
        MsrAccess::Write => write_timestamp(vcpu, register, written(vcpu)),
    };
    match outcome {
        Ok(()) => {
            completed.apply(vcpu, deliver);
            Flow::Resume
        }
        Err(TimestampError::Fault) => refuse(vcpu, deliver),
        Err(TimestampError::Controller(error)) => {
            leaving!("exits: the guest's timestamp state could not be updated: {error}");
            Flow::Leave
        }
    }
}

/// What the guest reads from one of its timestamp registers.
///
/// The counter is read through the offset of the block that exited: a guest's
/// guest counts from its guest's counter, plus what the guest added for it.
/// The adjustment register is the guest's whichever level reads it, as on a
/// machine of the guest's own its guest reads the one register there is.
fn read_timestamp(vcpu: &Vcpu, register: Timestamp) -> Result<u64, TimestampError> {
    match register {
        Timestamp::Counter => Ok(processor::timestamp().wrapping_add(vcpu.control().tsc_offset)),
        Timestamp::Adjust if processor::features().contains(processor::Features::TSC_ADJUST) => {
            Ok(vcpu.tsc_adjust())
        }
        Timestamp::Adjust | Timestamp::Ratio => Err(TimestampError::Fault),
    }
}

/// What a guest write to one of its timestamp registers does.
///
/// Either register is the guest's own, whichever level writes it: on a
/// machine of the guest's own there is one counter, and its guest's is that
/// counter plus the offset the guest gave it. So a guest's guest writing the
/// counter moves the guest's by what makes its own read what it wrote, and the
/// offset its block runs with is then the guest's new one plus the guest's
/// unchanged addition.
fn write_timestamp(vcpu: &mut Vcpu, register: Timestamp, value: u64) -> Result<(), TimestampError> {
    // What the guest added for its guest, or nothing where the guest wrote.
    let added = vcpu.control().tsc_offset.wrapping_sub(vcpu.tsc_offset());
    match register {
        Timestamp::Counter => {
            let old_offset = vcpu.tsc_offset();
            let new_offset =
                offset_for_timestamp(value.wrapping_sub(added), processor::timestamp());
            let adjustment = offset_adjustment(old_offset, new_offset);
            rebase_timestamp(vcpu, new_offset, vcpu.tsc_adjust().wrapping_add(adjustment))?;
        }
        Timestamp::Adjust if processor::features().contains(processor::Features::TSC_ADJUST) => {
            let adjustment = offset_adjustment(vcpu.tsc_adjust(), value);
            rebase_timestamp(vcpu, vcpu.tsc_offset().wrapping_add(adjustment), value)?;
        }
        Timestamp::Adjust | Timestamp::Ratio => return Err(TimestampError::Fault),
    }
    if vcpu.selected() != BlockId::Primary {
        vcpu.control_mut().tsc_offset = vcpu.tsc_offset().wrapping_add(added);
        vcpu.soil(CleanBits::INTERCEPTS);
    }
    Ok(())
}

/// Publishes one timestamp-offset change after preserving any armed deadline.
fn rebase_timestamp(
    vcpu: &mut Vcpu,
    new_offset: u64,
    new_adjust: u64,
) -> Result<(), TimestampError> {
    vlapic::adjust_deadline(vcpu.tsc_offset(), new_offset).map_err(TimestampError::Controller)?;
    vcpu.set_tsc_offset(new_offset);
    vcpu.set_tsc_adjust(new_adjust);
    Ok(())
}

/// The offset that makes `physical` read as `timestamp` to the guest.
const fn offset_for_timestamp(timestamp: u64, physical: u64) -> u64 {
    timestamp.wrapping_sub(physical)
}

/// The wrapping amount by which an offset changed.
const fn offset_adjustment(old: u64, new: u64) -> u64 {
    new.wrapping_sub(old)
}

/// Why a timestamp register access could not be answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TimestampError {
    /// The architecture requires the guest to take a general protection fault.
    Fault,
    /// The physical deadline could not be kept coherent with the new offset.
    Controller(vlapic::VlapicError),
}

/// One of the registers answered here rather than the machine's own.
///
/// Named rather than matched on as three addresses at each use site, because
/// the two halves of the answer — what a read gives and what a write does — are
/// written separately and have to agree about which register they are talking
/// about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hidden {
    /// The register saying whether the extension may be used at all.
    VmCr,
    /// The write-only register a lock on it could be lifted through.
    Key,
    /// The register naming the page the processor swaps host state through.
    HostSave,
    /// The extended feature register, which holds the enable bit itself.
    Efer,
    /// The page-attribute table, whose guest copy the processor takes from the
    /// save area while nested paging is on.
    Pat,
}

impl Hidden {
    /// Which of them an address names, or `None` for an address answered
    /// elsewhere.
    const fn of(msr: u32) -> Option<Self> {
        match msr {
            VM_CR => Some(Self::VmCr),
            SVM_KEY => Some(Self::Key),
            VM_HSAVE_PA => Some(Self::HostSave),
            EFER => Some(Self::Efer),
            IA32_PAT => Some(Self::Pat),
            _ => None,
        }
    }
}

/// What the guest reads from [`VmCr`] before it has written anything, and what
/// it reads for the rest of its life through the two bits that matter.
///
/// Firmware disabled the extension and locked that decision. The lock is what
/// makes the answer stable: with it set, the architecture discards writes of
/// both bits, so a guest cannot even attempt to argue.
const DISABLED: VmCr = VmCr::new().with_lock(true).with_svm_disabled(true);

/// What a read of the key register answers, which is what a machine whose
/// firmware armed no key holds.
const NO_KEY: u64 = 0;

/// What the host save address holds before the guest has written it, which is
/// what the register holds on a processor coming out of reset.
const NO_HOST_SAVE: u64 = 0;

/// The bit of the extended feature register that enables the extension, which
/// the processor always runs the guest with and the guest only ever sees its
/// own copy of.
const SVME: u64 = EferFlags::SECURE_VIRTUAL_MACHINE_ENABLE.bits();

/// The bit of the extended feature register that requests long mode, which
/// cannot be changed while paging is on.
const LME: u64 = EferFlags::LONG_MODE_ENABLE.bits();

/// The bit of the extended feature register the processor reports long mode as
/// active through. It is the processor's to set, when paging is enabled with
/// long mode requested, and a write of the register that disagrees with it
/// faults.
const LMA: u64 = EferFlags::LONG_MODE_ACTIVE.bits();

/// A guest access the architecture answers with a general protection fault.
///
/// Carries nothing: every one of them is the same exception with the same error
/// code, and the guest is told no rather than told why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Fault;

/// Checks feature availability and long-mode transitions before a write can
/// change the guest's enable bit or any intercept that follows it.
fn check_efer(value: u64, current: u64, paging: bool, implemented: u64) -> Result<(), Fault> {
    if value & !implemented != 0
        || (paging && (value ^ current) & LME != 0)
        || (value ^ current) & LMA != 0
    {
        return Err(Fault);
    }
    Ok(())
}

impl From<virtual_svm::Fault> for Fault {
    fn from(_: virtual_svm::Fault) -> Self {
        Self
    }
}

/// Stores the table of memory types the guest's own mappings are interpreted
/// through.
///
/// Straight into the save area, which is where the processor reads it from —
/// and, just as importantly, nowhere near the register of the same name, which
/// is the host's and whose meaning every mapping this hypervisor uses depends
/// on.
///
/// A value with a byte that names no memory type is refused rather than stored,
/// for the reason a reserved bit of the extended feature register is: the
/// processor's own entry check reads this field whenever nested paging is on,
/// so storing one would stop the guest with a control block that cannot be
/// entered instead of giving it the fault its architecture promised.
///
/// Nothing is flushed. The transition the architecture prescribes for changing
/// memory types under live mappings is the *guest's* to perform — it is the one
/// whose mappings are being reinterpreted, and `MtrrLib`, Windows and Linux all
/// perform it around their own write — and this hypervisor's own mappings are
/// not affected at all, which is the whole point of the interception.
fn write_pat(vcpu: &mut Vcpu, value: u64) -> Result<(), Fault> {
    match vcpu.set_guest_pat(value) {
        Ok(()) => {
            trace!("exits: the guest's page-attribute table is now {value:#x}");
            Ok(())
        }
        Err(invalid) => {
            trace!("exits: refusing the guest's page-attribute table {value:#x}: {invalid}");
            Err(Fault)
        }
    }
}

/// Answers an access to a register the permission map does not reach.
///
/// The map covers three ranges of the index space and the fourth vector in it
/// covers nothing, so an access to a register outside all three is intercepted
/// whatever the map says: there is no bit to clear for one of those, and a
/// hypervisor that did not answer them could not run a guest that touches one.
///
/// So the machine's own register answers, which is the honest answer in both
/// directions. A guest naming a register this machine really has gets what the
/// machine holds; a guest naming one of the very many indices that are not
/// registers at all gets the general protection fault the access would have
/// raised had no hypervisor been there. Which of the two an index is cannot be
/// decided here — only the processor knows — so the access is attempted and its
/// refusal is caught rather than predicted.
fn passthrough(
    vcpu: &mut Vcpu,
    msr: u32,
    deliver: &mut impl Deliver,
    completed: Completion,
) -> Flow {
    let outcome = match MsrAccess::from_exit_info(vcpu.control().exit_info_1) {
        MsrAccess::Read => probe::read(msr).map(|value| answer(vcpu, value)),
        MsrAccess::Write => probe::write(msr, written(vcpu)),
    };
    match outcome {
        Ok(()) => {
            completed.apply(vcpu, deliver);
            Flow::Resume
        }
        Err(fault) => {
            trace!("exits: {fault}, so the guest takes the exception for it");
            refuse(vcpu, deliver)
        }
    }
}

/// Answers an access to the guest's own interrupt controller.
///
/// The guest is given a general protection fault for anything the architecture
/// refuses — a reserved index, a read of a write-only register, a reserved bit
/// written non-zero — because that is what the access would have raised on real
/// hardware, and a guest probing its controller relies on being told no.
fn controller(
    vcpu: &mut Vcpu,
    msr: u32,
    deliver: &mut impl Deliver,
    completed: Completion,
) -> Flow {
    let outcome = match MsrAccess::from_exit_info(vcpu.control().exit_info_1) {
        MsrAccess::Read => {
            vlapic::read_msr(msr, vcpu.tsc_offset()).map(|value| answer(vcpu, value))
        }
        MsrAccess::Write => vlapic::write_msr(msr, written(vcpu), vcpu.tsc_offset()),
    };
    match outcome {
        Ok(()) => {
            completed.apply(vcpu, deliver);
            Flow::Resume
        }
        Err(vlapic::VlapicError::Fault) => refuse(vcpu, deliver),
        Err(error) => {
            leaving!("exits: the guest's controller could not answer for {msr:#x}: {error}");
            Flow::Leave
        }
    }
}

/// Answers an access to the guest's performance counters' registers.
fn performance(
    vcpu: &mut Vcpu,
    msr: u32,
    deliver: &mut impl Deliver,
    completed: Completion,
) -> Flow {
    let outcome = match MsrAccess::from_exit_info(vcpu.control().exit_info_1) {
        MsrAccess::Read => pmu::read_msr(msr).map(|value| answer(vcpu, value)),
        MsrAccess::Write => pmu::write_msr(vcpu, msr, written(vcpu)),
    };
    if outcome.is_err() {
        trace!("exits: refusing the guest's access to performance register {msr:#x}");
        return refuse(vcpu, deliver);
    }
    completed.apply(vcpu, deliver);
    Flow::Resume
}

/// Answers an access to the guest's own memory-type ranges.
///
/// The guest is given a general protection fault for anything real hardware
/// refuses — a range this machine does not have, a write of the read-only
/// capability register, a reserved bit set, a memory type the architecture does
/// not define — because a guest programming its ranges probes them, and one
/// that silently accepted a range it cannot have would go on to trust it.
///
/// The virtual `SYSCFG` switch for the routing bits is read here, once per
/// access, because a guest may change it between one access and the next.
fn ranges(
    vcpu: &mut Vcpu,
    mtrrs: &mut Mtrrs,
    msr: u32,
    deliver: &mut impl Deliver,
    completed: Completion,
) -> Flow {
    let routing = mtrrs.routing();
    let answered = match MsrAccess::from_exit_info(vcpu.control().exit_info_1) {
        MsrAccess::Read => mtrrs.read(msr, routing).map(|value| answer(vcpu, value)),
        MsrAccess::Write => mtrrs.write(msr, written(vcpu), routing),
    };
    let Ok(()) = answered else {
        trace!("exits: refusing the guest's access to memory-type register {msr:#x}");
        return refuse(vcpu, deliver);
    };
    completed.apply(vcpu, deliver);
    Flow::Resume
}

/// Gives the guest the exception its access earned.
///
/// The instruction pointer is deliberately not advanced: the guest takes the
/// exception at the instruction that caused it, which is where its handler
/// expects to find it.
pub(crate) fn refuse(vcpu: &mut Vcpu, deliver: &mut impl Deliver) -> Flow {
    let general_protection = descriptors::Vector::GENERAL_PROTECTION;
    deliver.exception(
        vcpu,
        Event::exception_with_code(general_protection, 0),
        None,
    );
    Flow::Resume
}

/// Puts a register's value where `RDMSR` leaves it: the low half in the
/// accumulator, the high half in the data register.
fn answer(vcpu: &mut Vcpu, value: u64) {
    vcpu.save_mut().rax = value & u64::from(u32::MAX);
    vcpu.registers_mut().rdx = value >> u32::BITS;
}

/// The value a `WRMSR` is writing, assembled from the same two halves.
fn written(vcpu: &Vcpu) -> u64 {
    (vcpu.registers().rdx << u32::BITS) | (vcpu.save().rax & u64::from(u32::MAX))
}

const _: () = assert!(
    DISABLED.into_bits() & VmCr::LOCKED == VmCr::LOCKED,
    "the answer given for the register must have both bits the lock protects set",
);
#[cfg(test)]
mod tests {
    use processor::registers::{
        AUTOMATIC_IBRS, ENHANCED_TLBI, INTERRUPTIBLE_WBINVD, MCOMMIT, UPPER_ADDRESS_IGNORE,
    };

    use super::{
        AVIC_DOORBELL, EFER, EferFlags, Hidden, IA32_PAT, LMA, LME, SVM_KEY, SVME, Timestamp,
        VM_CR, VM_HSAVE_PA, check_efer, offset_adjustment, offset_for_timestamp,
    };

    #[test]
    fn early_shadow_routes_are_disjoint_from_every_other_owner() {
        for msr in [VM_CR, SVM_KEY, VM_HSAVE_PA, EFER, IA32_PAT] {
            assert!(Hidden::of(msr).is_some());
            assert!(Timestamp::of(msr).is_none());
            assert!(!vlapic::claims(msr));
            assert!(!crate::mtrr::claims(msr));
            // The PMU's cheap negative path must not initialize the machine.
            assert!(!pmu::claims(msr));
            assert_ne!(msr, AVIC_DOORBELL);
        }
    }

    #[test]
    fn efer_feature_bits_follow_the_supplied_processor_profile() {
        let conditional = [
            EferFlags::SYSTEM_CALL_EXTENSIONS.bits(),
            EferFlags::NO_EXECUTE_ENABLE.bits(),
            EferFlags::LONG_MODE_SEGMENT_LIMIT_ENABLE.bits(),
            EferFlags::FAST_FXSAVE_FXRSTOR.bits(),
            EferFlags::TRANSLATION_CACHE_EXTENSION.bits(),
            MCOMMIT,
            INTERRUPTIBLE_WBINVD,
            UPPER_ADDRESS_IGNORE,
            AUTOMATIC_IBRS,
            ENHANCED_TLBI,
        ];
        for feature in conditional {
            assert!(check_efer(feature, SVME, false, SVME).is_err());
            assert!(check_efer(feature, SVME, false, SVME | feature).is_ok());
            assert!(check_efer(0, SVME, false, SVME | feature).is_ok());
        }
        // The nested profile withdraws EnhancedTlbi even on a supporting host.
        let host = SVME | ENHANCED_TLBI;
        assert!(check_efer(ENHANCED_TLBI, SVME, false, host).is_ok());
        assert!(check_efer(ENHANCED_TLBI, SVME, false, host & !ENHANCED_TLBI).is_err());
    }

    #[test]
    fn efer_rejects_unimplemented_bits_even_with_long_mode_enabled() {
        let implemented = SVME | LME | LMA;
        for bit in 0..u64::BITS {
            let value = 1_u64 << bit;
            if value & implemented == 0 {
                assert!(check_efer(implemented | value, implemented, true, implemented).is_err());
            }
        }
        assert!(check_efer(implemented, implemented, true, implemented).is_ok());
        assert!(check_efer(SVME, 0, false, 0).is_err());
        assert!(check_efer(SVME, 0, false, SVME).is_ok());
    }

    #[test]
    fn efer_preserves_long_mode_transition_rules() {
        let implemented = SVME | LME | LMA;
        for (value, current) in [(LME, 0), (0, LME)] {
            assert!(check_efer(value, current, true, implemented).is_err());
            assert!(check_efer(value, current, false, implemented).is_ok());
        }
        for paging in [false, true] {
            assert!(check_efer(LMA, 0, paging, implemented).is_err());
            assert!(check_efer(0, LMA, paging, implemented).is_err());
            assert!(check_efer(LME | LMA, LME | LMA, paging, implemented).is_ok());
        }
    }

    #[test]
    fn timestamp_offsets_use_architectural_wrapping_arithmetic() {
        assert_eq!(offset_for_timestamp(0, 1), u64::MAX);
        assert_eq!(offset_for_timestamp(7, u64::MAX), 8);
    }

    #[test]
    fn offset_adjustments_round_trip_across_wraparound() {
        for (old, new) in [(0, 1), (1, 0), (u64::MAX - 3, 5)] {
            assert_eq!(old.wrapping_add(offset_adjustment(old, new)), new);
        }
    }
}
