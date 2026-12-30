//! The time the exit loop gives the TPM of the hypervisor's own, in the image
//! that has one, and the moment it takes the machine's TPM's place.
//!
//! The TPM runs on a processor in its guest's place, and only where the
//! guest has exited and is parked whole: at the end of answering an exit that
//! resumes the guest, at either level; in the guest's sleeps; and in its
//! monitored waits, for a quantum, where it has work. When to run it is the
//! TPM's scheduler's to decide ([`vtpm::schedule`]); this is where the loop
//! asks it.
//!
//! In an image without the TPM, a sleep is only the sleep the guest asked for
//! and nothing else here does anything.

use hypercall::{VtpmDump, VtpmPresent};
use idle::Wait;
#[cfg(feature = "vtpm")]
use log::warn;
use partition::Partition;
use vcpu::Vcpu;

/// Acts on whatever the TPM's scheduler has for this processor, at the end of
/// answering an exit that resumes its guest — the guest's own or its guest's
/// guest.
///
/// One load and one branch when there is nothing, which is nearly always.
#[cfg(feature = "vtpm")]
pub(crate) fn safe_point(vcpu: &Vcpu) {
    vtpm::schedule::safe_point(vcpu);
}

/// Nothing: no TPM asks for time.
#[cfg(not(feature = "vtpm"))]
pub(crate) const fn safe_point(_: &Vcpu) {}

/// Sleeps as `wait` asks until `wakeable` says the guest that asked on this
/// processor has something to be woken for — giving the TPM the time in
/// between, whenever it has work and the guest lent its time.
#[cfg(feature = "vtpm")]
pub(crate) fn halt(vcpu: &Vcpu, wait: &Wait<'_>, wakeable: &impl Fn() -> bool) {
    vtpm::schedule::halt(vcpu, wait, wakeable);
}

/// Sleeps as `wait` asks until `wakeable` says the guest that asked on this
/// processor has something to be woken for.
#[cfg(not(feature = "vtpm"))]
pub(crate) fn halt(_: &Vcpu, wait: &Wait<'_>, wakeable: &impl Fn() -> bool) {
    while !wakeable() {
        wait.until(wakeable);
    }
}

/// Gives the TPM a monitored wait of the guest's on this processor, if it has
/// work: a short quantum, ended by anything arriving for the guest, after
/// which the wait is complete. Answers whether it did.
#[cfg(feature = "vtpm")]
pub(crate) fn wait(vcpu: &Vcpu) -> bool {
    vtpm::schedule::wait(vcpu)
}

/// Nothing: there is no TPM to give a wait to.
#[cfg(not(feature = "vtpm"))]
pub(crate) const fn wait(_: &Vcpu) -> bool {
    false
}

/// Takes the machine's TPM over and presents the TPM of the hypervisor's own
/// in its place, at the end of firmware's boot services.
///
/// Not fatal to the guest, which keeps the machine's TPM where this fails:
/// a guest that boots measured by the machine's TPM beats one that does not
/// boot. Nothing in a boot that chose to go without the TPM.
#[cfg(feature = "vtpm")]
pub(crate) fn take_over(vcpu: &Vcpu, partition: &'static Partition) {
    if !config::vtpm() {
        return;
    }
    if let Err(error) = vtpm::take_over(partition, vcpu) {
        warn!("exits: the machine keeps its own TPM: {error}");
    }
}

/// Nothing: there is no TPM of the hypervisor's own to present.
#[cfg(not(feature = "vtpm"))]
pub(crate) const fn take_over(_: &Vcpu, _: &'static Partition) {}

/// Writes what the TPM of the hypervisor's own is doing into `dump`, and
/// answers which of its sections it wrote.
#[cfg(feature = "vtpm")]
pub(crate) fn report(dump: &mut VtpmDump) -> VtpmPresent {
    vtpm::report(dump)
}

/// Nothing: there is no TPM of the hypervisor's own to report.
#[cfg(not(feature = "vtpm"))]
pub(crate) const fn report(_: &mut VtpmDump) -> VtpmPresent {
    VtpmPresent::empty()
}

/// Reads the TPM's NV memory out into `block`, for a tool to save. Answers
/// whether it did: it does not while the TPM is running a command.
#[cfg(feature = "vtpm")]
pub(crate) fn read_nv(block: &mut [u8]) -> bool {
    vtpm::export_nv(block)
}

/// Nothing: there is no TPM of the hypervisor's own, so nothing to save.
#[cfg(not(feature = "vtpm"))]
pub(crate) const fn read_nv(_: &mut [u8]) -> bool {
    false
}

/// Says whether this processor is running its guest, which is what makes it
/// one the TPM may ask for a slice of its time — or is held, and may not.
#[cfg(feature = "vtpm")]
pub(crate) fn present(running: bool) {
    vtpm::schedule::present(running);
}

/// Nothing: no TPM asks for time.
#[cfg(not(feature = "vtpm"))]
pub(crate) const fn present(_: bool) {}
