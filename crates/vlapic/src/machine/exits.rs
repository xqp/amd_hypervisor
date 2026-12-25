//! What each processor's own exit loop asks of its controller.
//!
//! Every one of these is about the processor calling it, and every one of them
//! is a question the exit path has to ask afresh each time: what the guest is
//! owed, what it was actually given, what priority it is running at, and
//! whether it is watching its controller at all. Nothing here decides anything
//! — the decisions are the controller's, in [`crate::registers`] — so what is
//! left is finding this processor's controller and reporting what it says.

use avic::Driver;
use descriptors::Vector;
use log::trace;

use crate::{
    VlapicError,
    delivery::doorbell,
    machine::current,
    priority::Priority,
    registers::{Nomination, Vlapic, cr8_intercepted},
};

/// What this processor's controller has for its guest, left where it is, given
/// who delivers it on the run about to happen.
///
/// Where the hardware delivers, only what it cannot is nominated: a request
/// that came in through the pin that bypasses the controller. Where the
/// software does, and wherever the question is whether the guest has anything
/// to be woken for, it is everything.
///
/// Both answers at once, out of one look at the register file, because the
/// caller needs both and they are two comparisons against the same state: the
/// highest interrupt the guest should take now, and the highest one only the
/// guest's own task priority may be holding back. Asking twice would let a
/// vector be admitted by one question and refused by the other on state that
/// moved in between, and would scan both bitmaps twice on a path every exit
/// takes.
///
/// Nothing is consumed. Whether the guest can actually be given the first of
/// them is not the controller's to know — the processor may already have an
/// event part-way through delivery, or a non-maskable interrupt that goes
/// first, or an interrupt window that is shut — so the caller decides, and
/// reports back through [`committed`]. A controller that moved a vector out of
/// the request register for an injection that then did not happen would have
/// thrown the interrupt away, and for a level-triggered one would have stranded
/// the real acknowledgement owed for it as well.
///
/// # Errors
///
/// As [`crate::read_msr`].
pub fn nominate(driver: Driver) -> Result<Nomination, VlapicError> {
    current().map(|vlapic| vlapic.nominate(driver))
}

/// How many times something has happened that may have given this processor's
/// controller an interrupt its guest would take where it had none: a request
/// accepted from anywhere, a request the hardware put in its register page and
/// was woken for, or one of its registers written on its guest's behalf.
///
/// What lets this processor skip a [`nominate`] it already made: one that found
/// nothing deliverable while this read some value finds nothing again while
/// this still reads it — so long as the guest has not run in between, because
/// a running guest moves its own task priority and retires its own interrupts
/// without this hearing of it, and a running guest the hardware drives is
/// handed requests by the hardware directly.
///
/// The load half of the same handshake [`nominate`]'s scan takes part in: read
/// after [`set_away`] has said this processor stopped looking, a request this
/// misses is one whose sender sees it away and interrupts it.
///
/// # Errors
///
/// As [`crate::read_msr`].
pub fn news() -> Result<u32, VlapicError> {
    current().map(Vlapic::news)
}

/// Records that the guest really has been given `vector`, moving it from
/// requested to in service.
///
/// The other half of [`nominate`], and the only thing that consumes a request.
/// Called once an injection is known to have happened.
///
/// # Errors
///
/// As [`crate::read_msr`].
pub fn committed(vector: Vector) -> Result<(), VlapicError> {
    current().map(|vlapic| {
        if !vlapic.committed(vector) {
            // A consistency check rather than a race this can lose. Only the
            // processor a controller belongs to clears a request bit, and the
            // only thing that clears one wholesale is a reset that processor
            // performs at an exit boundary — never between a nomination and the
            // commitment, both of which happen on the way into the guest with
            // interrupts and the global interrupt flag both off. So the request
            // being gone would mean that invariant has been broken, and the
            // interrupt is not put in service because there is no guest left
            // that was owed it.
            trace!(
                "vlapic: {} was given {vector}, which its controller no longer had requested",
                vlapic.index()
            );
        }
    })
}

/// Whether this processor's guest is owed a non-maskable interrupt, taking it
/// if so.
///
/// # Errors
///
/// As [`crate::read_msr`].
pub fn take_nmi() -> Result<bool, VlapicError> {
    current().map(Vlapic::take_nmi)
}

/// How many messages have arrived for this processor that ask for it back:
/// fixed interrupts other processors of the guest sent it, non-maskable
/// interrupts, INITs and start-up messages it took. Wraps.
///
/// What the host compares before and after running something of its own in
/// the guest's place, to hand the processor back early for exactly these:
/// another processor of the guest is often waiting on the answer to one, where
/// a device's or the timer's interrupt is simply taken when the guest next
/// runs. Read after the count of a message is visible to it, which the sender
/// makes it before the doorbell that interrupts this processor.
///
/// # Errors
///
/// As [`crate::read_msr`].
pub fn summons() -> Result<u32, VlapicError> {
    current().map(Vlapic::summons)
}

/// Whether this processor's guest is owed a non-maskable interrupt, taking
/// nothing.
///
/// What a halted processor asks among the things it is woken for: one wakes a
/// halted processor whatever its interrupt flag says, and the next entry is
/// what takes it.
///
/// # Errors
///
/// As [`crate::read_msr`].
pub fn nmi_owed() -> Result<bool, VlapicError> {
    current().map(Vlapic::nmi_owed)
}

/// Records that this processor's guest is owed a non-maskable interrupt.
///
/// Called from the host's own handler for one that arrived while the host was
/// running — in the window between a world switch restoring host state and the
/// next entry — which the host takes and the guest is still owed.
///
/// The processor may have been about to halt. Its last look found nothing,
/// interrupts are masked from that look until the halt begins, and this
/// handler runs regardless — so it leaves a ring of this processor's own
/// doorbell pending, which the halt is broken by the moment it begins.
///
/// # Errors
///
/// As [`crate::read_msr`], or [`VlapicError::Ipi`] if the ring could not be
/// left; the interrupt is owed either way.
pub fn raise_nmi() -> Result<(), VlapicError> {
    current()?.raise_nmi();
    doorbell::rouse()
}

/// Leaves this processor an interrupt that ends its next run of a guest as
/// soon as it has begun, once whatever the entry injects has been delivered.
///
/// For the caller on its way into a guest, with interrupts masked: the ring
/// stays pending until the entry, and the processor delivers an injected event
/// before it recognizes one.
///
/// # Errors
///
/// [`VlapicError::NotInstalled`] before the doorbell was published, or
/// [`VlapicError::Ipi`] if the ring could not be left, in which case the run
/// goes on until something else ends it.
pub fn end_next_run() -> Result<(), VlapicError> {
    doorbell::rouse()
}

/// The task priority this processor's guest is running at.
///
/// Out of the register page, which the guest writes without an exit while the
/// hardware drives its controller and which every intercepted write updates
/// otherwise — so it is current at every exit either way.
///
/// # Errors
///
/// As [`crate::read_msr`].
pub fn task_priority() -> Result<Priority, VlapicError> {
    current().map(Vlapic::task_priority)
}

/// Sets this processor's guest's task priority to the priority class `class`,
/// as a write of CR8 does: the subclass is cleared even where the class is
/// unchanged.
///
/// # Errors
///
/// As [`crate::read_msr`].
pub fn set_task_priority_class(class: u8) -> Result<(), VlapicError> {
    let vlapic = current()?;
    vlapic.heard();
    vlapic.set_task_priority(u32::from(Priority::of_class(class).get()));
    Ok(())
}

/// Whether this processor's guest has to exit on a write of CR8 on the run
/// `driver` is about to deliver for.
///
/// Only where software delivers and the task priority has a subclass the
/// control block's four-bit copy cannot carry; every other write is taken up
/// from that copy by [`observe_task_priority_class`] at the next exit.
///
/// # Errors
///
/// As [`crate::read_msr`].
pub fn task_priority_intercepted(driver: Driver) -> Result<bool, VlapicError> {
    current().map(|vlapic| cr8_intercepted(driver, vlapic.task_priority()))
}

/// Takes up the task priority class this processor's guest left in its control
/// block's copy, which is what a write of CR8 that did not exit changed.
///
/// The first thing an exit of the guest owes its controller, before anything
/// answering the exit reads the task priority. Where the copy agrees with the
/// controller, nothing happens.
///
/// # Errors
///
/// As [`crate::read_msr`].
pub fn observe_task_priority_class(class: u8) -> Result<(), VlapicError> {
    let vlapic = current()?;
    if vlapic.observe_task_priority_class(class) {
        // A lowered priority may let through what the old one held back.
        vlapic.heard();
    }
    Ok(())
}

/// Records whether this processor has stopped looking at its controller.
///
/// The second half of the protocol that stops an interrupt being lost to a
/// processor that was entering the guest as it arrived. A caller must store
/// `true` and then consult [`nominate`] once more before it actually enters,
/// abandoning the entry if something appeared in between — and store `false` on
/// the way out, because a processor answering an exit will consult its
/// controller again on its own and needs nothing to remind it.
///
/// # Errors
///
/// As [`crate::read_msr`].
pub fn set_away(away: bool) -> Result<(), VlapicError> {
    current().map(|vlapic| vlapic.set_away(away))
}
