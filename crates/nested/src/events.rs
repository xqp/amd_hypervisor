//! What a guest's guest is owed, and what the guest is owed while its guest
//! runs.
//!
//! Two sets of books, kept apart. The guest's — what its own interrupt
//! controller holds, the non-maskable interrupts it is owed, an event of its
//! own whose delivery was interrupted — are [`inject::Pending`]'s and the
//! controller's, and nothing here adds to them. The guest's guest's are kept
//! per slot: the one event of its whose delivery an exit interrupted that this
//! hypervisor answered, put back at its next entry. Events cross between the
//! two only the way the architecture carries them: an exit the guest is told
//! of reports the guest's guest's interrupted event, and the guest's block
//! injects events into its guest.
//!
//! # The guest's own interrupts while its guest runs
//!
//! On a machine of the guest's own, an interrupt for the guest arriving while
//! its guest runs ends the guest's `VMRUN` with an interrupt exit where the
//! guest intercepts interrupts, and is delivered into its guest where it does
//! not. So before every entry of the guest's guest the guest's own controller
//! is asked whether it has anything for the guest. Where the guest intercepts
//! it, the guest's guest is not entered: the guest is told of the exit
//! instead, and takes the interrupt through its own entry once its global
//! interrupt flag allows — the interrupt is not consumed by the exit, it stays
//! requested. Where it does not, the interrupt is injected into the guest's
//! guest, and goes into service in the guest's controller as any delivery
//! puts it there.
//!
//! An injection waits for what holds any injection off: an event of the
//! guest's guest's own going in first, an interrupt shadow, which an injected
//! event would ignore, and the guest's guest's global interrupt flag. While it
//! waits, this hypervisor's window is armed, which opens once the guest's
//! guest can be interrupted. Where the guest masks its own interrupts and its
//! guest's interrupt flag is clear, nothing opens until it is set, and the
//! interrupt goes in at the first exit after that, or the window.
//!
//! An event the entry carries goes in before any of the guest's own is told of
//! as an exit. The processor delivers what a `VMRUN` injects before it
//! recognizes an interrupt, and a hypervisor may count on it: one with more to
//! give its guest than one entry carries sends itself an interrupt and enters,
//! to be back as soon as the first event is in. Told of the interrupt with the
//! event handed back undelivered, it would do the same again, and its guest
//! would never run. So the guest's guest is entered with the event and an
//! interrupt of this hypervisor's waiting, and the guest is told at the entry
//! after it.
//!
//! An `INIT` the guest's processor is sent while its guest runs is taken as
//! the architecture takes one with the global interrupt flag set, which it is
//! while a guest runs: an exit of the guest's guest where the guest intercepts
//! `INIT`, the `INIT` staying pending for the guest to take once its own flag
//! allows; a security exception in the guest's guest where the guest asked for
//! `INIT`s to arrive as one, which consumes it; and otherwise the reset of the
//! guest's processor, which is the guest's own and its guest's with it.
//!
//! A non-maskable interrupt of the guest's own is told of or delivered the
//! same way, first. One delivered into the guest's guest starts that guest's
//! blocking, which only its `IRET` ends — and nothing in the processor keeps
//! that blocking for a guest's guest, so the return is intercepted while it
//! lasts, and the blocking ends once a later exit finds that guest past the
//! instruction, exactly as [`inject::Pending`] keeps the guest's own. The
//! guest's own blocking is the guest's throughout: an interrupt it is still
//! blocked for at its `VMRUN` is not owed until it returns from the handler
//! after its guest exits to it.
//!
//! When a maskable interrupt counts is the [`Gate`], decided at the guest's
//! `VMRUN`. Where the guest virtualizes interrupt masking for its guest, the
//! guest's own interrupt flag masks its interrupts, and the flag stays as it
//! was at the `VMRUN` until the guest runs again: an interrupt counts at once,
//! or not at all. Where it does not, its guest's interrupt flag masks them
//! instead, and the guest's guest's task priority is the guest's own — so an
//! interrupt counts only while the guest's guest could be interrupted, and
//! while it cannot, this hypervisor arms the block's virtual interrupt as a
//! window of its own: an exit the moment it can. The guest's own request for
//! an interrupt in its guest, which that field otherwise holds, waits out of
//! the block meanwhile, as it does while its guest's global interrupt flag is
//! clear.

use avic::Driver;
use bitflags::bitflags;
use descriptors::Vector;
use inject::{Combined, Pending};
use log::warn;
use memory::NestedTables;
use partition::{Addressing, Partition};
use processor::SvmFeatures;
use svm::{
    CleanBits, ControlArea, Event, ExitCode,
    control::InterruptControl,
    intercept::{ErapControl, Intercepts1},
};
use vcpu::{AuxiliarySlot, Vcpu};
use vlapic::VlapicError;
use x86_64::registers::rflags::RFlags;

use crate::{Nested, NestedError, reflect::ExitInfo};

/// An event of the guest's guest whose delivery an exit interrupted, with the
/// address after the instruction that raised it where its delivery needs one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interrupted {
    /// The event.
    pub event: Event,
    /// The address its delivery pushes, for an event an instruction raised.
    pub next_rip: Option<u64>,
}

impl Interrupted {
    /// Captures only valid events, resolving a return address only where the
    /// instruction-raised event needs one. A failed resolution records nothing.
    fn capture(
        event: Event,
        next_rip: impl FnOnce() -> Result<u64, emulate::EmulateError>,
    ) -> Result<Option<Self>, emulate::EmulateError> {
        if !event.valid() {
            return Ok(None);
        }
        let next_rip = inject::raised_by_instruction(event)
            .then(next_rip)
            .transpose()?;
        Ok(Some(Self { event, next_rip }))
    }
}

/// Which level an entry runs, once the guest's own events have been looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entered {
    /// The guest's guest, as the entry was for.
    Inner,
    /// The guest, which was told of an exit of its guest instead and is entered
    /// in its place.
    Guest,
    /// Neither: an `INIT` reset the guest's processor, which waits to be
    /// started again.
    Reset,
}

/// What the guest's processor does about an `INIT` it was sent, at an entry of
/// the guest itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Init {
    /// Holds it pending: the guest's global interrupt flag is clear.
    Hold,
    /// Takes it as a security exception, as the guest asked.
    Redirect,
    /// Resets.
    Reset,
}

/// When a maskable interrupt of the guest's own counts while its guest runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// Not until the guest runs again: its own interrupt flag, which masks its
    /// interrupts, was clear at its `VMRUN`.
    Closed,
    /// At once, whatever its guest's flags say: its own interrupt flag, which
    /// masks its interrupts, was set at its `VMRUN`.
    Static,
    /// Only while its guest could be interrupted — its interrupt flag set and
    /// no interrupt shadow — because the guest lets its guest's flag mask the
    /// guest's own interrupts.
    Dynamic,
}

impl Gate {
    /// The gate of a block that virtualizes interrupt masking for its guest
    /// where `masking` says so, entered by a guest whose own interrupt flag was
    /// set where `interruptible` says so.
    #[must_use]
    pub const fn of(masking: bool, interruptible: bool) -> Self {
        match (masking, interruptible) {
            (false, _) => Self::Dynamic,
            (true, true) => Self::Static,
            (true, false) => Self::Closed,
        }
    }
}

bitflags! {
    /// Which of the guest's own events its block asks to be told of as an
    /// exit of its guest, rather than having them delivered into that guest.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Intercepted: u8 {
        /// Maskable interrupts.
        const INTR = 1 << 0;
        /// Non-maskable interrupts.
        const NMI = 1 << 1;
        /// `INIT`.
        const INIT = 1 << 2;
    }
}

bitflags! {
    /// What the processor keeps for the guest's guest out of its block, where
    /// the guest asked for it and was told it may.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Virtualized: u8 {
        /// Its global interrupt flag, which its `STGI` and `CLGI` set and
        /// clear without an exit, and which holds its virtual interrupts.
        const GIF = 1 << 0;
        /// Its non-maskable-interrupt masking, with a non-maskable interrupt
        /// the guest posts for it.
        const NMI = 1 << 1;
        /// Its branch records, which are its own rather than the guest's: held
        /// in the guest's block instead of shared with the guest.
        const BRANCH_RECORDS = 1 << 2;
    }
}

impl Virtualized {
    /// What `control` asks for of what the guest was told of, `features`: a
    /// feature it was not told of is one a machine without it would have
    /// ignored.
    #[must_use]
    pub fn of(control: &ControlArea, features: SvmFeatures) -> Self {
        let interrupts = control.interrupt_control;
        let mut virtualized = Self::empty();
        virtualized.set(
            Self::GIF,
            interrupts.virtual_gif_enable() && features.contains(SvmFeatures::VGIF),
        );
        virtualized.set(
            Self::NMI,
            interrupts.virtual_nmi_enable() && features.contains(SvmFeatures::VNMI),
        );
        virtualized.set(
            Self::BRANCH_RECORDS,
            control.virtualization_control.last_branch_record()
                && features.contains(SvmFeatures::LBR_VIRTUALIZATION),
        );
        virtualized
    }
}

impl Intercepted {
    /// What a block intercepting `intercepts` asks to be told of.
    #[must_use]
    pub fn of(intercepts: Intercepts1) -> Self {
        let mut intercepted = Self::empty();
        intercepted.set(Self::INTR, intercepts.contains(Intercepts1::INTR));
        intercepted.set(Self::NMI, intercepts.contains(Intercepts1::NMI));
        intercepted.set(Self::INIT, intercepts.contains(Intercepts1::INIT));
        intercepted
    }
}

/// A request for an interrupt in a guest's guest: the fields of its block's
/// virtual interrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    /// Whether an interrupt is requested at all.
    pub pending: bool,
    /// The priority it is judged at against the task priority.
    pub priority: u8,
    /// Whether the task priority is ignored for it.
    pub ignore_tpr: bool,
    /// Its vector.
    pub vector: u8,
}

impl Request {
    /// The request `interrupts` holds.
    #[must_use]
    pub const fn of(interrupts: InterruptControl) -> Self {
        Self {
            pending: interrupts.virtual_irq_pending(),
            priority: interrupts.virtual_priority(),
            ignore_tpr: interrupts.ignore_virtual_tpr(),
            vector: interrupts.virtual_vector(),
        }
    }

    /// `interrupts` holding this request in place of its own.
    #[must_use]
    pub const fn put(self, interrupts: InterruptControl) -> InterruptControl {
        interrupts
            .with_virtual_irq_pending(self.pending)
            .with_virtual_priority(self.priority)
            .with_ignore_virtual_tpr(self.ignore_tpr)
            .with_virtual_vector(self.vector)
    }

    /// Whether a guest's guest running at task priority `tpr`, its interrupt
    /// flag set, would take the requested interrupt.
    #[must_use]
    pub const fn admitted(self, tpr: u8) -> bool {
        self.pending && (self.ignore_tpr || self.priority > tpr)
    }
}

/// This hypervisor's window: an interrupt the guest's guest takes the moment
/// it can be interrupted at all, whatever its task priority, and which never
/// reaches it because its exit is intercepted.
const WINDOW: Request = Request {
    pending: true,
    priority: 0,
    ignore_tpr: true,
    vector: 0,
};

/// What an entry of the guest's guest does about the guest's own events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    /// Ends the guest's run with this exit of its guest's instead.
    Exit(ExitCode),
    /// Injects an event of the guest's into its guest.
    Inject(Kind),
    /// Arms this hypervisor's window: the guest is owed an interrupt its guest
    /// cannot be interrupted for yet, or cannot be given one yet.
    Window,
    /// Nothing: the guest is owed nothing its guest's run has to answer for.
    Nothing,
}

impl Decision {
    /// Whether this is put off until the guest's guest has been given
    /// `injected`, the event its block injects: an exit is, because the
    /// processor delivers an injected event before it takes one.
    const fn waits_for(self, injected: Event) -> bool {
        matches!(self, Self::Exit(_)) && injected.valid()
    }
}

/// Which event of the guest's goes into its guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A non-maskable interrupt it is owed.
    Nmi,
    /// Its highest deliverable maskable interrupt.
    Interrupt,
}

impl Nested {
    /// Prepares the entry of the guest's guest in `slot`: puts its
    /// interrupted event back, and then tells the guest of what it is owed
    /// itself instead, where it is owed something its guest would exit for —
    /// or injects it into its guest, where the guest leaves it to that guest —
    /// with this hypervisor's window armed where the guest is owed an
    /// interrupt its guest cannot take yet, and closed where it is not.
    ///
    /// An `INIT` the guest's processor was sent goes before all of it.
    ///
    /// # Errors
    ///
    /// As [`Nested::reflect`], and [`NestedError::Vlapic`] if the guest's
    /// controller could not be reached for the interrupt it injects or the
    /// `INIT` it redirects.
    pub fn enter_inner(
        &mut self,
        vcpu: &mut Vcpu,
        partition: &Partition,
        pending: &mut Pending,
        slot: AuxiliarySlot,
    ) -> Result<Entered, NestedError> {
        self.reinject(vcpu, slot);
        if !vlapic::running().unwrap_or(true)
            && let Some(entered) = self.init_inner(vcpu, partition, pending, slot)?
        {
            return Ok(entered);
        }
        let decision = self.decide(vcpu, pending, slot, false);
        // Where the interrupt that ends the run cannot be left, the guest is
        // told now: its guest standing still beats its own interrupt waiting
        // for as long as its guest cares to run.
        if decision.waits_for(vcpu.control().event_injection) && vlapic::end_next_run().is_ok() {
            return Ok(Entered::Inner);
        }
        match decision {
            Decision::Exit(code) => {
                let interrupted = self.undelivered(vcpu, slot);
                let exit = ExitInfo::synthesized(code, 0, 0, interrupted);
                self.synthesize(vcpu, partition, slot, exit)?;
                return Ok(Entered::Guest);
            }
            Decision::Inject(Kind::Nmi) => {
                self.close_window(vcpu, slot);
                if pending.hand_nmi_on(vcpu) {
                    vcpu.control_mut().event_injection = Event::nmi();
                    self.slots.slot_mut(slot).block_nmi();
                    self.watch_iret(vcpu, slot);
                }
            }
            Decision::Inject(Kind::Interrupt) => {
                self.close_window(vcpu, slot);
                inject_interrupt(vcpu)?;
            }
            Decision::Window => self.arm_window(vcpu, slot),
            Decision::Nothing => self.close_window(vcpu, slot),
        }
        self.audit(vcpu, decision);
        Ok(Entered::Inner)
    }

    /// Takes an `INIT` the guest's processor was sent while its guest in
    /// `slot` runs, answering which level the entry runs instead — or `None`
    /// where the guest's guest is still entered, with the security exception
    /// the `INIT` became put into it.
    fn init_inner(
        &mut self,
        vcpu: &mut Vcpu,
        partition: &Partition,
        pending: &mut Pending,
        slot: AuxiliarySlot,
    ) -> Result<Option<Entered>, NestedError> {
        if self
            .slots
            .slot(slot)
            .intercepted()
            .contains(Intercepted::INIT)
        {
            let interrupted = self.undelivered(vcpu, slot);
            let exit = ExitInfo::synthesized(ExitCode::INIT, 0, 0, interrupted);
            self.synthesize(vcpu, partition, slot, exit)?;
            return Ok(Some(Entered::Guest));
        }
        if !self.svm.init_redirect() {
            return Ok(Some(Entered::Reset));
        }
        if vlapic::redirect_init()? {
            self.raise_inner(vcpu, partition, pending, slot, redirected(), None)?;
        }
        Ok(self.inner().is_none().then_some(Entered::Guest))
    }

    /// What the guest's processor does at an entry of the guest itself about
    /// an `INIT` it was sent: holds it while the guest's global interrupt flag
    /// is clear, and otherwise takes it as the guest asked, as a reset or as a
    /// security exception.
    #[must_use]
    pub fn guest_init(&self, vcpu: &Vcpu) -> Init {
        if !self.gif(vcpu) {
            Init::Hold
        } else if self.svm.init_redirect() {
            Init::Redirect
        } else {
            Init::Reset
        }
    }

    /// Counts an entry of the guest's guest that was decided to arm this
    /// hypervisor's window and goes in without it: an interrupt the guest is
    /// owed and nothing arranged to deliver it, which would be lost until
    /// something unrelated made the guest's guest exit. It cannot happen,
    /// which is why the count is worth keeping.
    fn audit(&mut self, vcpu: &Vcpu, decision: Decision) {
        let control = vcpu.control();
        let armed = control.interrupt_control.virtual_irq_pending()
            && control.intercept_1.contains(Intercepts1::VINTR);
        if decision == Decision::Window && !armed && self.census.unarmed() {
            warn!(
                "nested: the guest's guest was entered with an interrupt of the guest's owed and \
                 no window armed to say so; counting any others"
            );
        }
    }

    /// Records that the guest's guest goes on running after an exit this
    /// hypervisor answered, which changes no level: the return-address
    /// predictor, emptied for its first entry, is left alone from here on.
    pub fn stay(&self, vcpu: &mut Vcpu) {
        let control = vcpu.control_mut();
        control.erap_control = control.erap_control.difference(ErapControl::CLEAR_RAP);
    }

    /// Takes back the event whose delivery the exit of the guest's guest in
    /// `slot` interrupted, for an exit this hypervisor answers: it goes back in
    /// at that guest's next entry, ahead of anything else.
    ///
    /// # Errors
    ///
    /// [`NestedError::Emulate`] if the instruction that raised the event could
    /// not be decoded for the address after it.
    #[inline]
    pub fn harvest(
        &mut self,
        vcpu: &Vcpu,
        partition: &Partition,
        slot: AuxiliarySlot,
    ) -> Result<(), NestedError> {
        if let Some(interrupted) = Interrupted::capture(vcpu.control().exit_interrupt_info, || {
            if let Some(next_rip) = emulate::supplied(vcpu) {
                return Ok(next_rip);
            }
            decoded_event(vcpu, partition, self.tables(slot))
        })? {
            self.slots.slot_mut(slot).interrupt(interrupted);
        }
        Ok(())
    }

    /// Puts the guest's guest's interrupted event back into its block, unless
    /// the block already injects one.
    pub fn reinject(&mut self, vcpu: &mut Vcpu, slot: AuxiliarySlot) {
        if vcpu.control().event_injection.valid() {
            return;
        }
        let Some(interrupted) = self.slots.slot_mut(slot).take_interrupted() else {
            return;
        };
        let control = vcpu.control_mut();
        control.event_injection = interrupted.event;
        if let Some(next_rip) = interrupted.next_rip {
            control.next_rip = next_rip;
        }
    }

    /// Raises the exception `event` in the guest's guest in `slot`, with
    /// `address` the fault address of a page fault.
    ///
    /// Where the guest's block intercepts the exception, the guest is told of
    /// it as an exit, as the processor would have told it — with the fault
    /// address in the exit's information rather than in its guest's fault
    /// address register, which an intercepted fault leaves alone, and with the
    /// bytes the processor fetched of the instruction where it fetched them
    /// for this exit ([`intercepted_exit`]). Otherwise
    /// the exception goes into the guest's guest, combined with any event it
    /// was already being delivered as the processor combines them; a
    /// combination the processor could not deliver at all is a shutdown,
    /// which the guest is told of where it intercepts that, and which shuts
    /// the guest's own processor down where it does not, as it would on a
    /// machine of its own.
    ///
    /// # Errors
    ///
    /// As [`Nested::reflect`].
    pub fn raise_inner(
        &mut self,
        vcpu: &mut Vcpu,
        partition: &Partition,
        pending: &mut Pending,
        slot: AuxiliarySlot,
        event: Event,
        address: Option<u64>,
    ) -> Result<(), NestedError> {
        if let Some(code) = self.intercepted(slot, event.vector()) {
            let interrupted = self.undelivered(vcpu, slot);
            let exit = intercepted_exit(code, event, address, interrupted, vcpu.control());
            return self.synthesize(vcpu, partition, slot, exit);
        }
        let interrupted = self.undelivered(vcpu, slot);
        let combined = if interrupted.valid() {
            inject::combine_exceptions(interrupted, event)
        } else {
            Combined::Event(event)
        };
        match combined {
            Combined::Event(combined) if combined.vector() == Vector::DOUBLE_FAULT => {
                // A double fault the combination produced is an exception of
                // its own, which the guest may be intercepting.
                if let Some(code) = self.intercepted(slot, Vector::DOUBLE_FAULT) {
                    let exit = ExitInfo::synthesized(code, 0, 0, interrupted);
                    return self.synthesize(vcpu, partition, slot, exit);
                }
                vcpu.control_mut().event_injection = combined;
            }
            Combined::Event(combined) => {
                if combined == event
                    && let Some(address) = address
                {
                    vcpu.save_mut().cr2 = address;
                    vcpu.soil(CleanBits::FAULT_ADDRESS);
                }
                vcpu.control_mut().event_injection = combined;
            }
            Combined::Shutdown => {
                if self.slots.slot(slot).route().reflects(ExitCode::SHUTDOWN) {
                    let exit = ExitInfo::synthesized(ExitCode::SHUTDOWN, 0, 0, Event::none());
                    return self.synthesize(vcpu, partition, slot, exit);
                }
                pending.shut_down();
            }
        }
        Ok(())
    }

    /// Tells the guest of `exit`, which its guest in `slot` never took.
    pub(crate) fn synthesize(
        &mut self,
        vcpu: &mut Vcpu,
        partition: &Partition,
        slot: AuxiliarySlot,
        exit: ExitInfo,
    ) -> Result<(), NestedError> {
        self.census.synthesized();
        self.reflect(vcpu, partition, slot, exit)
    }

    /// What an entry of the guest's guest in `slot` does about what the guest
    /// is owed itself: a non-maskable interrupt first, as the processor takes
    /// one first, and then a maskable one as the slot's gate admits it — each
    /// an exit where the guest intercepts it, an injection where it does not.
    ///
    /// A non-maskable interrupt the guest's guest is still blocked for waits
    /// for the return that ends the blocking, which is intercepted already;
    /// one that waits for anything else waits for this hypervisor's window.
    ///
    /// `halted` asks it of a guest's guest that halted rather than of one about
    /// to be entered, whose interrupt shadow holds nothing off: the
    /// architecture recognizes an interrupt at a halt whatever the shadow says.
    pub(crate) fn decide(
        &self,
        vcpu: &Vcpu,
        pending: &Pending,
        slot: AuxiliarySlot,
        halted: bool,
    ) -> Decision {
        let held = self.slots.slot(slot);
        let mut waiting = false;
        if pending.nmi_owed(vcpu) {
            if held.intercepted().contains(Intercepted::NMI) {
                return Decision::Exit(ExitCode::NMI);
            }
            if !held.nmi_blocked() {
                if self.injectable(vcpu, slot, halted) {
                    return Decision::Inject(Kind::Nmi);
                }
                waiting = true;
            }
        }
        let gate = held.gate();
        if gate == Gate::Closed || !self.interrupt_owed() {
            return if waiting {
                Decision::Window
            } else {
                Decision::Nothing
            };
        }
        let open = gate == Gate::Static || interruptible(vcpu, halted);
        if held.intercepted().contains(Intercepted::INTR) {
            return if open {
                Decision::Exit(ExitCode::INTR)
            } else {
                Decision::Window
            };
        }
        if open && self.injectable(vcpu, slot, halted) {
            Decision::Inject(Kind::Interrupt)
        } else {
            Decision::Window
        }
    }

    /// Whether the guest's controller has a maskable interrupt the guest would
    /// take now, asked of the controller only where something may have given
    /// it one since it last answered no.
    ///
    /// An entry of the guest's guest after an exit this hypervisor answered is
    /// the most frequent entry there is, and almost always finds nothing owed;
    /// one load answers it then, where the look it replaces scans two banks of
    /// the controller.
    fn interrupt_owed(&self) -> bool {
        // Before the look, so that whatever arrives during it moves this past
        // what the look answered.
        let news = vlapic::news().ok();
        if news.is_some() && news == self.quiet.get() {
            return false;
        }
        let owed = interrupt_owed();
        if !owed {
            self.quiet.set(news);
        }
        owed
    }

    /// Intercepts the return of the guest's guest in `slot` from a
    /// non-maskable interrupt's handler, where this hypervisor is waiting for
    /// one to end the blocking it started and has not seen it yet.
    pub(crate) fn watch_iret(&self, vcpu: &mut Vcpu, slot: AuxiliarySlot) {
        let held = self.slots.slot(slot);
        let control = vcpu.control_mut();
        if !held.nmi_blocked()
            || held.iret_awaiting().is_some()
            || control.intercept_1.contains(Intercepts1::IRET)
        {
            return;
        }
        control.intercept_1 |= Intercepts1::IRET;
        vcpu.soil(CleanBits::INTERCEPTS);
    }

    /// Settles what the exit of the guest's guest in `slot` says about its
    /// return from a non-maskable interrupt's handler, before anything else
    /// is done for the exit.
    ///
    /// An exit at a later instruction than the return that was intercepted
    /// proves it retired, which ends the blocking. The intercepted return
    /// itself is let through once: the instruction pointer it was at is
    /// remembered, and the intercept is left only where the guest asked for
    /// it — so whether the return executed is decided by where the next exit
    /// finds the guest's guest, never by the intercept, which an event that
    /// wins first would make look executed.
    pub fn exiting(&mut self, vcpu: &mut Vcpu, slot: AuxiliarySlot) {
        let rip = vcpu.save().rip;
        let held = self.slots.slot_mut(slot);
        if held.iret_awaiting().is_some_and(|awaited| awaited != rip) {
            held.unblock_nmi();
        }
        let control = vcpu.control_mut();
        if control.exit_code != ExitCode::IRET
            || !held.nmi_blocked()
            || held.iret_awaiting().is_some()
        {
            return;
        }
        held.await_iret(rip);
        control
            .intercept_1
            .set(Intercepts1::IRET, held.route().reflects(ExitCode::IRET));
        vcpu.soil(CleanBits::INTERCEPTS);
    }

    /// Whether this hypervisor may inject an event into the guest's guest in
    /// `slot` now: none of that guest's own goes in first, it has its global
    /// interrupt flag set, and — unless it `halted` — it is not in an interrupt
    /// shadow, which an injected event would ignore.
    fn injectable(&self, vcpu: &Vcpu, slot: AuxiliarySlot, halted: bool) -> bool {
        let held = self.slots.slot(slot);
        let control = vcpu.control();
        !control.event_injection.valid()
            && !held.has_interrupted()
            && self.inner_gif(vcpu, slot)
            && (halted || !control.interrupt_state.interrupt_shadow())
    }

    /// The global interrupt flag of the guest's guest in `slot`: the block's
    /// own, where the processor keeps it for that guest, and the one this
    /// hypervisor keeps for it otherwise.
    pub(crate) fn inner_gif(&self, vcpu: &Vcpu, slot: AuxiliarySlot) -> bool {
        let held = self.slots.slot(slot);
        if held.virtualized().contains(Virtualized::GIF) {
            vcpu.control().interrupt_control.virtual_gif()
        } else {
            held.gif()
        }
    }

    /// Arms this hypervisor's window in the block of the guest's guest in
    /// `slot`: the block's virtual interrupt, with its exit intercepted, which
    /// the processor raises the moment that guest can be interrupted. The
    /// guest's own request goes out of the block meanwhile, and back when the
    /// window is closed.
    fn arm_window(&mut self, vcpu: &mut Vcpu, slot: AuxiliarySlot) {
        let held = self.slots.slot_mut(slot);
        if held.window() {
            return;
        }
        let control = vcpu.control_mut();
        if held.request().is_none() {
            held.set_request(Some(Request::of(control.interrupt_control)));
        }
        held.set_window(true);
        control.interrupt_control = WINDOW.put(control.interrupt_control);
        control.intercept_1 |= Intercepts1::VINTR;
        vcpu.soil(CleanBits::INTERRUPT | CleanBits::INTERCEPTS);
    }

    /// Closes this hypervisor's window in the block of the guest's guest in
    /// `slot`, if it is armed: because the window opened, or because the guest
    /// is no longer owed what it was armed for.
    ///
    /// The exit is left intercepted exactly where the guest intercepts it, and
    /// the guest's request goes back into the block — unless the guest's
    /// guest's global interrupt flag still holds it out, in which case the
    /// block requests nothing.
    pub fn close_window(&mut self, vcpu: &mut Vcpu, slot: AuxiliarySlot) {
        let held = self.slots.slot_mut(slot);
        if !held.window() {
            return;
        }
        held.set_window(false);
        let control = vcpu.control_mut();
        control
            .intercept_1
            .set(Intercepts1::VINTR, held.route().reflects(ExitCode::VINTR));
        control.interrupt_control = match held.request() {
            Some(request) if held.gif() => {
                held.set_request(None);
                request.put(control.interrupt_control)
            }
            _ => control.interrupt_control.with_virtual_irq_pending(false),
        };
        vcpu.soil(CleanBits::INTERRUPT | CleanBits::INTERCEPTS);
    }

    /// The exit the guest's block asks to be told of for an exception on
    /// `vector` in its guest, if it asks to be told of one.
    fn intercepted(&self, slot: AuxiliarySlot, vector: Vector) -> Option<ExitCode> {
        ExitCode::exception(vector).filter(|&code| self.slots.slot(slot).route().reflects(code))
    }

    /// Takes the event the guest's guest was to be delivered next out of its
    /// hands — the one an exit interrupted, or the one its block injects — so
    /// that whatever happens instead can report it or combine with it.
    pub(crate) fn undelivered(&mut self, vcpu: &mut Vcpu, slot: AuxiliarySlot) -> Event {
        if let Some(interrupted) = self.slots.slot_mut(slot).take_interrupted() {
            return interrupted.event;
        }
        let control = vcpu.control_mut();
        let injected = control.event_injection;
        control.event_injection = Event::none();
        injected
    }
}

/// Whether the guest's controller has a maskable interrupt the guest would
/// take now, against its own task priority.
///
/// Everything the controller holds counts, whether or not the hardware drives
/// it: the hardware never delivers the guest's interrupts into its guest, so
/// while the guest's guest runs they are this hypervisor's to inject.
fn interrupt_owed() -> bool {
    vlapic::nominate(Driver::Software).is_ok_and(|nomination| nomination.deliverable.is_some())
}

/// The security exception an `INIT` is redirected as.
#[must_use]
pub const fn redirected() -> Event {
    Event::exception_with_code(Vector::SECURITY, REDIRECTED_INIT)
}

/// The error code of a security exception an `INIT` became.
const REDIRECTED_INIT: u32 = 1;

/// The page fault's vector.
const PAGE_FAULT: Vector = Vector::new(14);

/// Keeps faultable addressing capture and decoding out of ordinary harvests.
#[inline(never)]
fn decoded_event(
    vcpu: &Vcpu,
    partition: &Partition,
    nested: Option<NestedTables>,
) -> Result<u64, emulate::EmulateError> {
    let addressing = Addressing::from_vcpu(vcpu);
    partition.with_running_memory(nested, addressing, |guest| emulate::next_rip(vcpu, guest))
}

/// Injects the guest's highest deliverable interrupt into its guest, putting
/// it in service in the guest's controller as a delivery into the guest would.
///
/// The controller's banks are its register page's, so an interrupt taken here
/// is one the hardware finds in service when it next drives the guest's
/// controller, and the guest's acknowledgement retires it wherever that is
/// performed. Nothing goes in where the controller no longer has one to give.
fn inject_interrupt(vcpu: &mut Vcpu) -> Result<(), VlapicError> {
    let Some(vector) = vlapic::nominate(Driver::Software)?.deliverable else {
        return Ok(());
    };
    vlapic::committed(vector)?;
    vcpu.control_mut().event_injection = Event::interrupt(vector);
    Ok(())
}

/// Whether the guest's guest running on `vcpu` could be interrupted: its
/// interrupt flag set, and — unless it `halted` — no interrupt shadow.
fn interruptible(vcpu: &Vcpu, halted: bool) -> bool {
    RFlags::from_bits_retain(vcpu.save().rflags).contains(RFlags::INTERRUPT_FLAG)
        && (halted || !vcpu.control().interrupt_state.interrupt_shadow())
}

/// The exit the guest is told of for the exception `event` it intercepts in
/// its guest as `code`, raised at `address` where it is a page fault, while
/// `interrupted` was being delivered — raised answering the exit `control`
/// reports.
///
/// Nothing of the exit is the processor's, which took a different one, but
/// for a page fault met performing the instruction a nested page fault
/// stopped at: that is the instruction the processor fetched for the nested
/// page fault, and a page fault it intercepts itself reports the bytes it
/// fetched of the instruction, so this one reports those.
fn intercepted_exit(
    code: ExitCode,
    event: Event,
    address: Option<u64>,
    interrupted: Event,
    control: &ControlArea,
) -> ExitInfo {
    let mut exit =
        ExitInfo::synthesized(code, error_code(event), address.unwrap_or(0), interrupted);
    if event.vector() == PAGE_FAULT && control.exit_code == ExitCode::NPF {
        exit.fetched = ExitInfo::reported(control).fetched;
    }
    exit
}

/// The error code an exception's exit reports in its first information field,
/// or zero for an exception that has none.
fn error_code(event: Event) -> u64 {
    if event.error_code_valid() {
        u64::from(event.error_code())
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    //! The gate against every combination it is made from, and a request
    //! taken out of a block and put back.

    use descriptors::Vector;
    use processor::SvmFeatures;
    use svm::{
        ControlArea, Event, ExitCode,
        control::{InterruptControl, VirtualizationControl},
        intercept::Intercepts1,
    };

    use super::{
        Decision, Gate, Intercepted, Interrupted, Kind, PAGE_FAULT, Request, Virtualized, WINDOW,
        intercepted_exit,
    };

    /// The two exceptions whose interrupted delivery needs a sequential RIP.
    const INSTRUCTION_TRAPS: [Vector; 2] = [Vector::new(3), Vector::new(4)];

    /// An exit the processor took for an instruction it fetched four bytes of.
    fn taken(code: ExitCode) -> ControlArea {
        let mut control = ControlArea::zeroed();
        control.exit_code = code;
        control.next_rip = 0x1004;
        control.fetched_bytes = 4;
        control.instruction_bytes[..4].copy_from_slice(&[0x48, 0x89, 0x07, 0x90]);
        control
    }

    #[test]
    fn a_page_fault_met_after_a_nested_page_fault_reports_its_instructions_bytes() {
        let fault = Event::exception_with_code(PAGE_FAULT, 0b10);
        let code = ExitCode::exception(PAGE_FAULT).unwrap();
        let control = taken(ExitCode::NPF);
        let exit = intercepted_exit(code, fault, Some(0xDEAD_0000), Event::none(), &control);
        assert_eq!(
            (exit.code, exit.info1, exit.info2),
            (code, 0b10, 0xDEAD_0000)
        );
        assert_eq!(exit.fetched, (4, control.instruction_bytes));
        assert_eq!(
            exit.next_rip, 0,
            "an exception's exit has no next instruction"
        );
    }

    #[test]
    fn any_other_raised_exception_reports_no_bytes() {
        let fault = Event::exception_with_code(PAGE_FAULT, 0);
        let code = ExitCode::exception(PAGE_FAULT).unwrap();
        let exit = intercepted_exit(code, fault, Some(0), Event::none(), &taken(ExitCode::MSR));
        assert_eq!(exit.fetched.0, 0, "the bytes belong to no page fault");

        let general = Event::exception_with_code(Vector::GENERAL_PROTECTION, 0);
        let code = ExitCode::exception(Vector::GENERAL_PROTECTION).unwrap();
        let exit = intercepted_exit(code, general, None, Event::none(), &taken(ExitCode::NPF));
        assert_eq!(exit.fetched.0, 0, "a general protection fault reports none");
        assert_eq!(exit.next_rip, 0);
    }

    #[test]
    fn invalid_events_never_resolve_a_return_address() {
        for event in [
            Event::none(),
            Event::software(Vector::new(0x80)).with_valid(false),
            Event::exception(INSTRUCTION_TRAPS[0]).with_valid(false),
            Event::exception(INSTRUCTION_TRAPS[1]).with_valid(false),
        ] {
            assert_eq!(
                Interrupted::capture(event, || panic!("no event needs no instruction address")),
                Ok(None)
            );
        }
    }

    #[test]
    fn only_instruction_raised_events_resolve_their_return_address() {
        for vector in 0..=u8::MAX {
            for event in [
                Event::interrupt(Vector::new(vector)),
                Event::exception(Vector::new(vector)),
                Event::software(Vector::new(vector)),
            ] {
                let mut resolved = 0;
                let interrupted = Interrupted::capture(event, || {
                    resolved += 1;
                    Ok(0x1002)
                })
                .unwrap()
                .unwrap();
                let instruction = inject::raised_by_instruction(event);
                assert_eq!(resolved, usize::from(instruction));
                assert_eq!(interrupted.event, event);
                assert_eq!(interrupted.next_rip, instruction.then_some(0x1002));
            }
        }
        let event = Event::nmi();
        assert_eq!(
            Interrupted::capture(event, || panic!("an NMI needs no instruction address")),
            Ok(Some(Interrupted {
                event,
                next_rip: None,
            }))
        );
    }

    #[test]
    fn an_instruction_events_return_address_can_be_zero() {
        for event in [
            Event::software(Vector::new(0x80)),
            Event::exception(INSTRUCTION_TRAPS[0]),
            Event::exception(INSTRUCTION_TRAPS[1]),
        ] {
            assert_eq!(
                Interrupted::capture(event, || Ok(0)),
                Ok(Some(Interrupted {
                    event,
                    next_rip: Some(0),
                }))
            );
        }
    }

    #[test]
    fn a_faultable_return_address_failure_is_preserved_without_recording_an_event() {
        for error in [
            emulate::EmulateError::Memory(memory::MemoryError::NestedRefused { gpa: 0x5000 }),
            emulate::EmulateError::Memory(memory::MemoryError::Untranslated { linear: 0x1000 }),
            emulate::EmulateError::Fault(emulate::Fault::page(0x1000, 0b100)),
        ] {
            let event = Event::software(Vector::new(0x80));
            let mut resolved = 0;
            assert_eq!(
                Interrupted::capture(event, || {
                    resolved += 1;
                    Err(error)
                }),
                Err(error)
            );
            assert_eq!(resolved, 1);
        }
    }

    #[test]
    fn an_exit_waits_for_the_event_the_entry_carries_and_nothing_else_does() {
        let event = Event::interrupt(Vector::new(0xEC));
        for code in [ExitCode::INTR, ExitCode::NMI] {
            assert!(Decision::Exit(code).waits_for(event));
            assert!(!Decision::Exit(code).waits_for(Event::none()));
            assert!(!Decision::Exit(code).waits_for(event.with_valid(false)));
        }
        for decision in [
            Decision::Inject(Kind::Nmi),
            Decision::Inject(Kind::Interrupt),
            Decision::Window,
            Decision::Nothing,
        ] {
            assert!(!decision.waits_for(event));
        }
    }

    #[test]
    fn the_gate_follows_who_masks_the_guests_interrupts() {
        assert_eq!(Gate::of(true, true), Gate::Static);
        assert_eq!(Gate::of(true, false), Gate::Closed);
        assert_eq!(Gate::of(false, true), Gate::Dynamic);
        assert_eq!(Gate::of(false, false), Gate::Dynamic);
    }

    #[test]
    fn what_is_intercepted_is_what_the_block_intercepts() {
        assert_eq!(
            Intercepted::of(Intercepts1::INTR | Intercepts1::HLT),
            Intercepted::INTR
        );
        assert_eq!(
            Intercepted::of(Intercepts1::NMI | Intercepts1::INTR | Intercepts1::INIT),
            Intercepted::all()
        );
        assert_eq!(Intercepted::of(Intercepts1::HLT), Intercepted::empty());
    }

    #[test]
    fn only_what_the_guest_was_told_of_is_kept_for_its_guest() {
        let mut both = ControlArea::zeroed();
        both.interrupt_control = InterruptControl::new()
            .with_virtual_gif_enable(true)
            .with_virtual_nmi_enable(true);
        both.virtualization_control = VirtualizationControl::new().with_last_branch_record(true);
        assert_eq!(
            Virtualized::of(&both, SvmFeatures::VGIF | SvmFeatures::VNMI),
            Virtualized::GIF | Virtualized::NMI
        );
        assert_eq!(Virtualized::of(&both, SvmFeatures::VGIF), Virtualized::GIF);
        assert_eq!(
            Virtualized::of(&both, SvmFeatures::LBR_VIRTUALIZATION),
            Virtualized::BRANCH_RECORDS
        );
        assert_eq!(
            Virtualized::of(&ControlArea::zeroed(), SvmFeatures::all()),
            Virtualized::empty()
        );
    }

    #[test]
    fn a_request_comes_back_as_it_was_taken() {
        let block = InterruptControl::new()
            .with_virtual_tpr(3)
            .with_virtual_irq_pending(true)
            .with_virtual_priority(7)
            .with_virtual_vector(0x41)
            .with_intercept_interrupt_masking(true);
        let request = Request::of(block);
        let windowed = WINDOW.put(block);
        assert!(windowed.virtual_irq_pending() && windowed.ignore_virtual_tpr());
        assert_eq!(
            (
                windowed.virtual_tpr(),
                windowed.intercept_interrupt_masking()
            ),
            (3, true),
            "nothing but the request's own fields is taken"
        );
        assert_eq!(request.put(windowed), block);
    }

    #[test]
    fn a_request_is_admitted_above_the_task_priority_or_ignoring_it() {
        let request = Request {
            pending: true,
            priority: 5,
            ignore_tpr: false,
            vector: 0x50,
        };
        assert!(request.admitted(4));
        assert!(!request.admitted(5));
        assert!(
            Request {
                ignore_tpr: true,
                ..request
            }
            .admitted(15)
        );
        assert!(
            !Request {
                pending: false,
                ..request
            }
            .admitted(0)
        );
        assert!(WINDOW.admitted(15));
    }
}
