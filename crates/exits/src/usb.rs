//! What the exit loop does for the USB host controllers, in the image that
//! takes them over: the moment they are taken, the tick that serves them at
//! the loop's safe points and in the guest's sleeps, and the processors that
//! can carry it.
//!
//! In an image without the layer, nothing here does anything and a sleep is
//! only the sleep the guest asked for.

use idle::Wait;
use partition::Partition;
use vcpu::Vcpu;

use crate::tpm;

/// Takes the machine's USB host controllers over, at the end of firmware's
/// boot services. Each one that cannot be is left to the guest as it is, and
/// so are all of them in a boot that chose to go without the layer.
#[cfg(feature = "xhci")]
pub(crate) fn take_over(partition: &'static Partition) {
    if config::xhci() {
        xhci::machine::take_over(partition);
    }
}

/// Nothing: the image does not take the controllers over.
#[cfg(not(feature = "xhci"))]
pub(crate) const fn take_over(_: &'static Partition) {}

/// Serves the controllers' tick if it fell due on this processor, at the end
/// of answering an exit that resumes the guest. One load and one branch when
/// there is nothing.
#[cfg(feature = "xhci")]
pub(crate) fn safe_point() {
    xhci::machine::safe_point();
}

/// Nothing: no controller asks for time.
#[cfg(not(feature = "xhci"))]
pub(crate) const fn safe_point() {}

/// Says whether this processor is running its guest, which is what makes it
/// one that can carry the controllers' tick.
#[cfg(feature = "xhci")]
pub(crate) fn present(running: bool) {
    xhci::machine::present(running);
}

/// Nothing: no controller asks for time.
#[cfg(not(feature = "xhci"))]
pub(crate) const fn present(_: bool) {}

/// Sleeps as `wait` asks until `wakeable` says the guest that asked on this
/// processor has something to be woken for — serving the controllers' tick as
/// it falls due, so that a sleeping guest does not stop it, and giving the TPM
/// of the hypervisor's own the time in between.
#[cfg(feature = "xhci")]
pub(crate) fn halt(vcpu: &Vcpu, wait: &Wait<'_>, wakeable: &impl Fn() -> bool) {
    // Whether the tick fell due, as the last look found: a look takes it, so
    // what it found is kept until it is served.
    let due = core::cell::Cell::new(false);
    loop {
        tpm::halt(vcpu, wait, &|| {
            due.set(due.get() || xhci::machine::due());
            due.get() || wakeable()
        });
        if due.take() {
            xhci::machine::tick();
        }
        if wakeable() {
            return;
        }
    }
}

/// Sleeps as `wait` asks until `wakeable` says the guest that asked on this
/// processor has something to be woken for.
#[cfg(not(feature = "xhci"))]
pub(crate) fn halt(vcpu: &Vcpu, wait: &Wait<'_>, wakeable: &impl Fn() -> bool) {
    tpm::halt(vcpu, wait, wakeable);
}
