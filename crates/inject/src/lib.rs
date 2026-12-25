//! What a guest is owed, and how it comes to take it.
//!
//! Deciding *that* a guest should take an interrupt is the interrupt
//! controller's job. Deciding *whether it can right now*, and putting it where
//! the processor will find it, is this crate's, and the two are kept apart
//! because they fail for unrelated reasons: the first is the Intel
//! architecture's priority rules, the second is what AMD's virtualization
//! extension will accept in a control block.
//!
//! One thing crosses that line, and it has to. The interrupt window armed below
//! carries an interrupt-priority class, and the processor compares it against
//! the class of the guest's own task priority — so half of the controller's
//! deliverability rule is evaluated by hardware against a field written here.
//! [`Priority`] is where that class is computed, in the crate that owns the
//! rule, rather than being a second shift of a byte that would have to be kept
//! in step with it.
//!
//! # Two mechanisms, and why both
//!
//! The extension offers two ways to give a guest an interrupt, and a hypervisor
//! that used only one would be wrong in one direction or the other.
//!
//! `EVENTINJ` delivers unconditionally. The processor takes the event on entry
//! whatever the guest's flags say, so it is only correct once the guest has
//! been established to be willing — flags set, no interrupt shadow, priority
//! low enough. When that holds it is exactly right, and it is what actually
//! delivers every interrupt here.
//!
//! The virtual-interrupt fields deliver *conditionally*: the processor holds
//! the interrupt until the guest becomes willing. That is the wrong mechanism
//! for delivery — the guest would take a vector whose priority the host never
//! re-checked, against a controller whose state moved on — but it is exactly
//! the right mechanism for a *doorbell*. So the interrupt is never actually
//! delivered that way. `V_IRQ` is armed with the `VINTR` intercept purely to be
//! told the moment the window opens, at which point the interrupt is withdrawn
//! and re-decided from the controller's current state and injected properly.
//!
//! # The priority armed with the doorbell is what makes it ring
//!
//! The processor raises that exit when the guest's flag admits an interrupt
//! *and* the armed priority outranks the guest's own task priority. Both halves
//! matter, and the second is the only way the host hears about the register
//! that holds it: with interrupt masking virtualized, the guest's writes to its
//! task priority through the control register go straight into the control
//! block and take no exit at all. A hypervisor that decided for itself that the
//! priority was too high, and armed nothing, would be waiting for an exit that
//! only the guest lowering that priority could cause — and it has just arranged
//! for that not to cause one.
//!
//! So the vector the doorbell carries is the highest one the controller has
//! that is not already outranked by something in service, whether or not the
//! guest's task priority currently admits it, and the priority armed with it is
//! that vector's own. The comparison is then made where the register lives.
//!
//! One kind of interrupt is not compared at all: one that came in through the
//! pin that bypasses the controller, which the task priority does not mask. A
//! window armed for one ignores the task priority, so that only the guest's
//! flag holds it shut.
//!
//! # An interrupted delivery is owed back
//!
//! An intercept can happen part-way through the processor delivering an event —
//! between reading the descriptor and entering the handler. The event is then
//! neither taken nor still pending anywhere the hardware will find it, and a
//! hypervisor that did not put it back would silently lose an interrupt.
//! `EXITINTINFO` describes such an event, and [`Pending::harvest`] must be the
//! first thing any exit path does, before anything can overwrite the injection
//! field.
//!
//! # Non-maskable interrupts
//!
//! A guest's non-maskable interrupts are not intercepted: one that arrives
//! while the guest is running is the guest's to take through its own descriptor
//! table. What this crate handles is the other case — one that arrives while
//! the *host* is running, in the window between a world switch restoring host
//! state and re-entering the guest, which the host takes and the guest is still
//! owed.
//!
//! Giving it back needs the architecture's blocking rule honoured: from taking
//! one until the next `IRET`, a processor takes no further non-maskable
//! interrupt. Where the processor virtualizes that, [`Blocking::Virtual`] hands
//! it the flag and it is tracked in hardware. Where it does not,
//! [`Blocking::Iret`] intercepts `IRET` and tracks the window here, which costs
//! an exit per return from a handler and is why it is the fallback.
//!
//! # The global interrupt flag
//!
//! A guest that runs guests of its own clears its global interrupt flag around
//! every entry into one, and while it is clear the guest takes no interrupt
//! and no non-maskable interrupt at all — they are held until it sets the flag
//! again. [`gif`] is what the flag is: the bit in the guest's block where the
//! block keeps one, which the processor itself holds virtual interrupts
//! against, or the copy kept in software where it does not. Either way nothing
//! is injected past it, because an injected event is delivered whatever the
//! flag says.
//!
//! While the flag is clear a debug exception raised only by breakpoints is
//! discarded, as the processor discards one: [`discard_breakpoints`] drops one
//! the injection field holds, wherever it came from.
//!
//! What lets the guest know the flag has opened differs between the two. Where
//! the block keeps the flag, the interrupt window is armed as ever and the
//! processor does not open it until the flag is set. A non-maskable interrupt
//! is posted rather than injected where the processor virtualizes their masking
//! too, and it delivers it the same way; where it does not, the interrupt stays
//! owed here and the guest's `STGI` is to be intercepted while it does, which
//! is what [`Pending::nmi_held`] says.
//! Where the flag is kept in software the processor cannot see it, so a window
//! armed while it is clear would open at once and exit again at every
//! instruction — so nothing is armed, and the guest's `STGI`, which always
//! exits where the flag is kept in software, is the exit after which the next
//! entry delivers what was held.

#![no_std]

use core::sync::atomic::{AtomicU32, Ordering};

use descriptors::Vector;
use log::{trace, warn};
use processor::SvmFeatures;
use svm::{
    CleanBits, ControlArea, Event, EventKind, control::InterruptControl, intercept::Intercepts1,
};
use vcpu::{BlockId, Vcpu};
use vlapic::{Nomination, Priority};
use x86_64::registers::{
    debug::{BreakpointCondition, DebugAddressRegisterNumber, Dr6Flags, Dr7Value},
    rflags::RFlags,
};

/// What a guest is owed and what has been done about it, for one processor.
///
/// Owned by whatever runs that processor's exit loop and touched by nothing
/// else — every field here is decided and acted on between one exit and the
/// next entry, on the processor the guest runs on. That is why none of it is
/// atomic, and it is the reason the interrupt controller's state is kept
/// somewhere else: that *is* reached from other processors.
#[derive(Clone, Copy, Debug)]
pub struct Pending {
    interrupted: Option<Interrupted>,
    nmi: u8,
    nmi_blocked: bool,
    awaiting_iret: Option<u64>,
    shutdown: bool,
    blocking: Blocking,
}

impl Pending {
    /// Nothing owed, on a processor whose non-maskable interrupts are tracked
    /// whichever way it supports.
    #[must_use]
    pub fn new() -> Self {
        Self {
            interrupted: None,
            nmi: 0,
            nmi_blocked: false,
            awaiting_iret: None,
            shutdown: false,
            blocking: Blocking::of(processor::svm().map(|svm| svm.features)),
        }
    }

    /// Copies the software delivery state at an exit-loop safe point.
    ///
    /// This is not called by an interrupt handler: the caller owns `Pending`
    /// and publishes the result into the vCPU's atomic crash observations.
    #[cfg(not(feature = "no-crash"))]
    #[must_use]
    pub fn watchdog(&self, software_gif: Option<bool>) -> vcpu::watchdog::Injection {
        vcpu::watchdog::Injection {
            nmis: self.nmi,
            nmi_blocked: self.nmi_blocked,
            interrupted: self
                .interrupted
                .map_or(Event::none(), |pending| pending.event),
            software_gif,
        }
    }

    /// Takes back an event whose delivery an intercept interrupted.
    ///
    /// The first thing an exit path does, before the exit is answered and
    /// before anything else can write the injection field. An event read here
    /// goes back in ahead of anything the controller has since decided,
    /// because it is not a new interrupt competing on priority — it is one the
    /// guest had already been given and was part-way through taking.
    pub fn harvest(&mut self, vcpu: &mut Vcpu, next_rip: Option<u64>) {
        self.capture(vcpu.primary_control().exit_interrupt_info, next_rip);
    }

    /// Whether replaying this interrupted event needs its following address.
    #[must_use]
    pub fn needs_next_rip(vcpu: &Vcpu) -> bool {
        raised_by_instruction(vcpu.primary_control().exit_interrupt_info)
    }

    /// Queues an exception raised while answering a guest exit.
    ///
    /// An interrupted event always stays ahead of a newly raised exception: it
    /// was already being delivered when the processor left the guest. A valid
    /// injection field is moved into that slot first, so no event is
    /// overwritten while the exit handler turns an access failure into an
    /// exception.
    pub fn raise_exception(&mut self, vcpu: &mut Vcpu, event: Event) {
        debug_assert!(event.valid() && event.kind() == EventKind::Exception);
        let previous = self
            .interrupted
            .take()
            .map(|interrupted| interrupted.event)
            .or_else(|| {
                let injected = vcpu.primary_control().event_injection;
                injected.valid().then_some(injected)
            });
        if let Some(previous) = previous {
            match combine_exceptions(previous, event) {
                Combined::Event(combined) => Self::inject(vcpu, combined),
                Combined::Shutdown => {
                    self.shutdown = true;
                    vcpu.primary_control_mut().event_injection = Event::none();
                    vcpu.soil_block(BlockId::Primary, CleanBits::INTERRUPT);
                }
            }
            return;
        }
        Self::inject(vcpu, event);
    }

    /// Records that this processor took a non-maskable interrupt the guest is
    /// owed.
    ///
    /// Called from the host's own handler, which runs in interrupt context on
    /// this processor between a world switch and the next entry.
    pub const fn raise_nmi(&mut self) {
        if self.nmi < 2 {
            self.nmi += 1;
        }
    }

    /// Records that an intercepted return is about to execute.
    ///
    /// The intercept is removed for one attempt and the blocking state remains
    /// set until a later exit proves that the instruction pointer advanced.
    /// An event that wins before the return executes therefore cannot open the
    /// NMI window early.
    pub fn intercepted_iret(&mut self, vcpu: &mut Vcpu) {
        self.awaiting_iret = Some(vcpu.primary_save().rip);
        vcpu.primary_control_mut()
            .intercept_1
            .remove(Intercepts1::IRET);
        vcpu.soil_block(BlockId::Primary, CleanBits::INTERCEPTS);
    }

    /// Finishes a return whose execution a later exit has proved.
    pub fn complete_iret(&mut self, vcpu: &Vcpu) {
        if self
            .awaiting_iret
            .is_some_and(|rip| vcpu.primary_save().rip != rip)
        {
            self.awaiting_iret = None;
            self.nmi_blocked = false;
        }
    }

    /// Forgets everything the guest was owed, which is what resetting the
    /// processor means.
    ///
    /// An interrupt owed to a guest that has since been reset is owed to
    /// nobody: the handler that would have taken it belongs to an operating
    /// system this processor is no longer running. So the control block is
    /// cleared as well as the bookkeeping — an injection field left valid
    /// across a reset would deliver, through the reset guest's own
    /// descriptor table, an event that predates it.
    ///
    /// The window and the non-maskable blocking are both withdrawn outright
    /// rather than through [`Pending::arm_window`], because one of them is not
    /// something that function has any business clearing: a processor reset
    /// part-way through a non-maskable interrupt would otherwise carry the
    /// blocking flag into its next life and take no further one, ever.
    pub fn reset(&mut self, vcpu: &mut Vcpu) {
        self.interrupted = None;
        self.nmi = 0;
        self.nmi_blocked = false;
        self.awaiting_iret = None;
        self.shutdown = false;
        let control = vcpu.primary_control_mut();
        control.event_injection = Event::none();
        control.interrupt_control = control
            .interrupt_control
            .with_virtual_irq_pending(false)
            .with_virtual_vector(0)
            .with_virtual_priority(0)
            .with_virtual_nmi_masked(false);
        control
            .intercept_1
            .remove(Intercepts1::VINTR | Intercepts1::IRET);
        vcpu.soil_block(
            BlockId::Primary,
            CleanBits::INTERRUPT | CleanBits::INTERCEPTS,
        );
    }

    /// Whether a non-maskable interrupt is owed and the guest is not inside
    /// the handler of an earlier one, so that one would be taken now were
    /// the guest running with its global interrupt flag set.
    #[must_use]
    pub fn nmi_owed(&self, vcpu: &Vcpu) -> bool {
        self.nmi != 0 && !self.inside_nmi(vcpu)
    }

    /// Whether an owed non-maskable interrupt waits for the guest to set its
    /// global interrupt flag with nothing in the processor to deliver it then:
    /// the guest's `STGI` has to exit for it to be looked at again.
    /// `software_gif` is as [`gif`] takes it.
    #[must_use]
    pub fn nmi_held(&self, vcpu: &Vcpu, software_gif: Option<bool>) -> bool {
        self.awaits_gif(vcpu.primary_control().interrupt_control, software_gif)
    }

    /// [`Pending::nmi_held`], of a block with `interrupts`.
    fn awaits_gif(&self, interrupts: InterruptControl, software_gif: Option<bool>) -> bool {
        self.nmi != 0 && self.blocking == Blocking::Iret && !flag(interrupts, software_gif)
    }

    /// Takes one owed non-maskable interrupt out of the guest's hands, for a
    /// guest of the guest's own that takes it in the guest's place — answering
    /// whether there was one the guest could have taken, as
    /// [`Pending::nmi_owed`] judges it.
    ///
    /// Nothing of the guest's own blocking changes: the interrupt is delivered
    /// through the guest's guest's descriptor table, and the guest's guest's
    /// blocking is what it starts.
    pub fn hand_nmi_on(&mut self, vcpu: &Vcpu) -> bool {
        if !self.nmi_owed(vcpu) {
            return false;
        }
        self.nmi -= 1;
        true
    }

    /// Shuts the guest's processor down, as a processor does that cannot
    /// deliver an exception at all.
    pub const fn shut_down(&mut self) {
        self.shutdown = true;
    }

    /// Whether anything at all is owed, which is what decides whether a guest
    /// that halted should be woken.
    #[must_use]
    pub const fn owed(&self) -> bool {
        self.interrupted.is_some() || self.nmi != 0 || self.shutdown
    }

    /// Whether exception delivery reached the architectural shutdown state.
    #[must_use]
    pub const fn shutdown(&self) -> bool {
        self.shutdown
    }

    /// Decides what the guest takes on its next entry, and puts it there.
    ///
    /// `nomination` is the controller's answer. Its deliverable vector is the
    /// highest-priority one the guest should take now, already checked against
    /// its task priority — or `None` if it should take nothing. The answer says
    /// what was actually injected, because a candidate is only consumed if it
    /// went in: the controller must not move a vector from requested to
    /// in-service for an injection that did not happen.
    ///
    /// Its blocked vector is the highest-priority one the controller has that
    /// only the guest's task priority may be holding back, and is what an
    /// interrupt window is armed for. It is a wider question than the
    /// deliverable one on purpose: the guest changes that priority without
    /// exiting, so a window armed only for what the priority already admits
    /// would leave the guest lowering it and nothing noticing. Where both came
    /// in through the pin that bypasses the controller, the window ignores the
    /// task priority, as the pin does.
    ///
    /// `software_gif` is the guest's global interrupt flag where it is kept in
    /// software, as [`gif`] takes it.
    pub fn commit(
        &mut self,
        vcpu: &mut Vcpu,
        nomination: Nomination,
        software_gif: Option<bool>,
    ) -> Injected {
        let Nomination {
            deliverable,
            blocked,
            external,
        } = nomination;
        let injected = self.choose(vcpu, deliverable, software_gif);
        // Armed whenever the controller is holding something the guest has not
        // been given, whichever of the two things is holding it back — its
        // interrupt flag, or its task priority. Withdrawn as soon as nothing is
        // waiting, because left armed it would exit on every window the guest
        // opens for the rest of its life.
        //
        // An injection of something else — a requeued event, a non-maskable
        // interrupt — leaves the window armed rather than withdrawing it. What
        // is waiting is still waiting, and the guest is about to run a handler
        // for something quite unrelated to it.
        //
        // Not armed at all while a global interrupt flag the processor cannot
        // see is clear: nothing would hold the window shut, so it would exit at
        // every instruction the guest got no further than. The guest's own
        // `STGI` is what exits instead.
        let waiting = blocked
            .filter(|_| !matches!(injected, Injected::Interrupt(_)))
            .filter(|_| gif(vcpu, software_gif) || keeps_gif(vcpu));
        self.arm_window(vcpu, waiting.map(|vector| Window { vector, external }));
        // The one state a guest does not recover from, checked where it would
        // have to arise: something is waiting for the guest and the block says
        // nothing is. It cannot arise now that the window is read back rather
        // than remembered, which is exactly why the count is worth keeping —
        // it is the evidence, on a machine with no serial port, that this has
        // not come back.
        if waiting.is_some() && armed_for(vcpu).is_none() {
            unarmed();
        }
        injected
    }

    /// Records the event whose delivery the processor reported as interrupted.
    fn capture(&mut self, event: Event, next_rip: Option<u64>) {
        if !event.valid() {
            return;
        }
        // An interrupted NMI resumes the same delivery, not a new one. Replay
        // must bypass the blocking that holds new NMIs until the handler's IRET.
        if self.interrupted.is_some() {
            warn!("inject: replacing an interrupted event with a newer interrupted event");
        }
        self.interrupted = Some(Interrupted { event, next_rip });
        trace!("inject: took back an interrupted {event:?}");
    }

    /// Which of the things owed goes in, in the order the architecture
    /// requires, with the guest's global interrupt flag read as [`gif`] reads
    /// it with `software_gif`.
    fn choose(
        &mut self,
        vcpu: &mut Vcpu,
        candidate: Option<Vector>,
        software_gif: Option<bool>,
    ) -> Injected {
        if let Some(injected) = self.replay(vcpu.primary_control_mut()) {
            if injected == Injected::Requeued {
                vcpu.soil_block(BlockId::Primary, CleanBits::INTERRUPT);
            }
            return injected;
        }
        if self.nmi != 0 && !gif(vcpu, software_gif) {
            return self.post_nmi(vcpu);
        }
        if self.nmi != 0 && self.nmi_deliverable(vcpu) {
            self.nmi -= 1;
            self.block_nmi(vcpu);
            Self::inject(vcpu, Event::nmi());
            trace!("inject: injecting the owed non-maskable interrupt");
            return Injected::Nmi;
        }
        match candidate {
            Some(vector) if window_open(vcpu, software_gif) => {
                Self::inject(vcpu, Event::interrupt(vector));
                trace!("inject: injecting {vector}");
                Injected::Interrupt(vector)
            }
            Some(vector) => {
                trace!("inject: declining {vector}; the guest's interrupt window is shut");
                Injected::Nothing
            }
            None => Injected::Nothing,
        }
    }

    /// Keeps a prepared event or restores an interrupted one before selecting
    /// any new event. `None` allows selection to continue.
    fn replay(&mut self, control: &mut ControlArea) -> Option<Injected> {
        // An injection field that still holds a valid event means the last
        // entry never happened — the processor refused the control block, or
        // the exit came before delivery. Overwriting it would lose that event.
        if control.event_injection.valid() {
            trace!("inject: the injection field still holds a valid event; nothing new goes in");
            return Some(Injected::Nothing);
        }
        // Ahead of everything, because this is not a new event: the guest was
        // already taking it.
        let interrupted = self.interrupted.take()?;
        interrupted.inject(control);
        trace!("inject: requeued interrupted {:?}", interrupted.event);
        Some(Injected::Requeued)
    }

    /// Hands an owed non-maskable interrupt to the processor to deliver once
    /// the guest's global interrupt flag is set, where the guest's block keeps
    /// the flag and tracks the interrupt's blocking — or holds it, where it
    /// does not.
    ///
    /// Posted rather than injected, because an injected event is delivered
    /// whatever the flag says. The processor takes a posted one as soon as the
    /// flag and the blocking both allow, and sets the blocking as it does. A
    /// guest whose block keeps neither leaves it held here until its `STGI`
    /// exits, and the entry after that injects it.
    fn post_nmi(&mut self, vcpu: &mut Vcpu) -> Injected {
        let interrupts = vcpu.primary_control().interrupt_control;
        if self.blocking != Blocking::Virtual
            || !keeps_gif(vcpu)
            || interrupts.virtual_nmi_pending()
        {
            return Injected::Nothing;
        }
        self.nmi -= 1;
        vcpu.primary_control_mut().interrupt_control = interrupts.with_virtual_nmi_pending(true);
        vcpu.soil_block(BlockId::Primary, CleanBits::INTERRUPT);
        trace!("inject: posting the owed non-maskable interrupt behind the global interrupt flag");
        Injected::Nmi
    }

    /// Puts an event where the processor will take it on the next entry.
    fn inject(vcpu: &mut Vcpu, event: Event) {
        vcpu.primary_control_mut().event_injection = event;
        vcpu.soil_block(BlockId::Primary, CleanBits::INTERRUPT);
    }

    /// Whether a non-maskable interrupt may go in now.
    ///
    /// Unlike a maskable one this ignores the guest's flags entirely — that is
    /// what makes it non-maskable — and asks only whether the guest is already
    /// inside one, and whether it is in the single-instruction shadow after an
    /// instruction that defers recognition.
    fn nmi_deliverable(&self, vcpu: &Vcpu) -> bool {
        !vcpu.primary_control().interrupt_state.interrupt_shadow() && !self.inside_nmi(vcpu)
    }

    /// Whether the guest is inside the handler of a non-maskable interrupt,
    /// and so takes no further one until it returns.
    fn inside_nmi(&self, vcpu: &Vcpu) -> bool {
        match self.blocking {
            Blocking::Virtual => vcpu
                .primary_control()
                .interrupt_control
                .virtual_nmi_masked(),
            Blocking::Iret => self.nmi_blocked,
        }
    }

    /// Starts the window during which the guest takes no further non-maskable
    /// interrupt.
    fn block_nmi(&mut self, vcpu: &mut Vcpu) {
        match self.blocking {
            // The processor sets the blocking flag as it delivers the injected
            // NMI and clears it on the guest's own `IRET`.
            Blocking::Virtual => {}
            // Nothing tracks it, so the return has to be intercepted to learn
            // when the window closes.
            Blocking::Iret => {
                self.nmi_blocked = true;
                self.awaiting_iret = None;
                let control = vcpu.primary_control_mut();
                control.intercept_1 |= Intercepts1::IRET;
                vcpu.soil_block(BlockId::Primary, CleanBits::INTERCEPTS);
            }
        }
    }

    /// Arms or withdraws the conditional delivery that exists only to say when
    /// the guest becomes willing.
    ///
    /// The vector written here is never the one the guest takes; the interrupt
    /// is re-decided from the controller when the exit arrives. The
    /// *priority* beside it is not decoration, though — it is what the
    /// processor compares against the guest's own task priority to decide
    /// whether the guest is willing, so it has to be the priority of the
    /// vector really waiting. Anything lower arms a window the guest's
    /// priority suppresses; anything higher reports one the guest cannot
    /// take the waiting vector through, and that is an exit which arms
    /// itself again.
    ///
    /// # What is armed is read back, and rewritten whenever anything waits
    ///
    /// The pending bit is not this function's to own. The processor clears it
    /// as it delivers the virtual interrupt, and on a machine where this
    /// hypervisor is itself a guest the one underneath does the same when
    /// it hands an exit up. So a record kept here would be a copy of a
    /// field something else also writes, and one stale copy is fatal rather
    /// than untidy: this would decide the window was already armed, write
    /// nothing, and the processor would enter a guest with an interrupt
    /// waiting and nothing to tell it so. A guest that then halts is never
    /// woken — the interrupt is in software, delivering it needs an exit,
    /// and the only thing that would have produced one was that interrupt.
    ///
    /// The same argument decides what the read-back may be *used* for, and it
    /// is not "nothing needs writing". Only the withdrawal is skipped on
    /// it: with nothing waiting and nothing armed there is no field to
    /// clear and no intercept to remove. Whenever something is waiting the
    /// fields are written afresh, because what is in them is not this
    /// function's record of what it armed — it is whatever the processor,
    /// or a hypervisor underneath, last left there, and taking a pending
    /// bit somebody else set as proof that the vector, its priority and the
    /// intercept beside it are the ones this entry decided on is trusting a
    /// field this crate does not own. It is also what turned a disagreement
    /// between the two halves of the delivery rule into an unbounded exit
    /// loop rather than a bounded one: the window exit fired, the interrupt
    /// was refused, and the entry that followed changed nothing at all.
    fn arm_window(&mut self, vcpu: &mut Vcpu, waiting: Option<Window>) {
        let iret =
            self.blocking == Blocking::Iret && self.nmi_blocked && self.awaiting_iret.is_none();
        let armed = armed_for(vcpu);
        if waiting.is_none() && armed.is_none() && !iret {
            return;
        }
        // The window itself only changed if the answer differs from what the
        // block already says; the `iret` case re-asserts the return intercept
        // without changing it, and a rewrite of what is already there is not
        // worth a line either.
        let changed = armed != waiting;
        if changed {
            match waiting {
                Some(Window {
                    vector,
                    external: false,
                }) => trace!(
                    "inject: arming the interrupt window for {vector} at priority {:#x}",
                    Priority::of(vector).class()
                ),
                Some(Window {
                    vector,
                    external: true,
                }) => trace!("inject: arming the interrupt window for external {vector}"),
                None => trace!("inject: withdrawing the interrupt window"),
            }
        }
        let control = vcpu.primary_control_mut();
        control.interrupt_control = match waiting {
            Some(Window { vector, external }) => control
                .interrupt_control
                .with_virtual_irq_pending(true)
                .with_virtual_vector(vector.number())
                .with_virtual_priority(Priority::of(vector).class())
                .with_ignore_virtual_tpr(external),
            None => control
                .interrupt_control
                .with_virtual_irq_pending(false)
                .with_virtual_vector(0)
                .with_virtual_priority(0)
                .with_ignore_virtual_tpr(false),
        };
        control
            .intercept_1
            .set(Intercepts1::VINTR, waiting.is_some());
        // The return from a handler stays intercepted only while a window that
        // nothing else tracks is open.
        if !iret {
            control.intercept_1.remove(Intercepts1::IRET);
        }
        vcpu.soil_block(
            BlockId::Primary,
            CleanBits::INTERRUPT | CleanBits::INTERCEPTS,
        );
    }
}

/// An event taken back from interrupted delivery, with any state its encoding
/// does not carry itself.
#[derive(Clone, Copy, Debug)]
struct Interrupted {
    event: Event,
    next_rip: Option<u64>,
}

impl Interrupted {
    /// Restores the event and the following address software delivery needs.
    fn inject(self, control: &mut ControlArea) {
        if let Some(next_rip) = self.next_rip {
            control.next_rip = next_rip;
        }
        control.event_injection = self.event;
    }
}

/// Whether `event` is one an instruction raised and is delivered as such: a
/// software interrupt, a breakpoint or an overflow trap, whose delivery pushes
/// the address of the instruction after the one that raised it.
///
/// That address is not in the event, so putting one of these back — or
/// injecting one at all — needs it supplied beside it.
#[must_use]
pub fn raised_by_instruction(event: Event) -> bool {
    event.valid()
        && (event.kind() == EventKind::Software
            || (event.kind() == EventKind::Exception && matches!(event.vector().number(), 3 | 4)))
}

/// Combines two exceptions which arose while the first was being delivered.
///
/// A double fault replaces two contributory faults, or a page fault followed
/// by any non-benign fault. `#DF` followed by another exception is shutdown on
/// real hardware; VMRUN exposes that as a shutdown exit, which this layer does
/// not synthesize because it has no ownership of guest lifecycle policy.
#[must_use]
pub fn combine_exceptions(first: Event, second: Event) -> Combined {
    if first.kind() != EventKind::Exception || second.kind() != EventKind::Exception {
        return Combined::Event(first);
    }
    if first.vector() == Vector::DOUBLE_FAULT {
        return Combined::Shutdown;
    }
    let first_class = exception_class(first.vector());
    let second_class = exception_class(second.vector());
    if (first_class == ExceptionClass::Contributory && second_class == ExceptionClass::Contributory)
        || (first_class == ExceptionClass::PageFault && second_class != ExceptionClass::Benign)
    {
        return Combined::Event(Event::exception_with_code(Vector::DOUBLE_FAULT, 0));
    }
    Combined::Event(second)
}

/// The architectural result of an exception colliding with exception delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Combined {
    /// The event the guest must take next.
    Event(Event),
    /// A fault while delivering `#DF`, which shuts the virtual processor down.
    Shutdown,
}

/// How an exception participates in architectural double-fault combination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExceptionClass {
    /// Never combines into a double fault.
    Benign,
    /// A segment, stack, or protection fault that combines with another one.
    Contributory,
    /// A page fault, which combines with any non-benign following fault.
    PageFault,
}

/// The architectural double-fault class of `vector`.
const fn exception_class(vector: Vector) -> ExceptionClass {
    match vector.number() {
        14 => ExceptionClass::PageFault,
        0 | 10 | 11 | 12 | 13 | 21 | 29 | 30 => ExceptionClass::Contributory,
        _ => ExceptionClass::Benign,
    }
}

impl Default for Pending {
    fn default() -> Self {
        Self::new()
    }
}

/// What went into the control block, and so what the caller must account for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Injected {
    /// The guest takes nothing on its next entry.
    Nothing,
    /// The guest takes this interrupt, which the controller must now move from
    /// requested to in service.
    Interrupt(Vector),
    /// The guest takes the non-maskable interrupt it was owed, now or — where
    /// its global interrupt flag is clear — as soon as it sets it.
    Nmi,
    /// An event whose delivery was interrupted went back in. Nothing of the
    /// controller's was consumed.
    Requeued,
}

/// Whether the guest can take a maskable interrupt on its next entry.
///
/// Its global interrupt flag has to be set, as [`gif`] reads it with
/// `software_gif`, and then the two things [`open`] asks.
#[must_use]
pub fn window_open(vcpu: &Vcpu, software_gif: Option<bool>) -> bool {
    gif(vcpu, software_gif) && open(vcpu)
}

/// The guest's global interrupt flag.
///
/// The bit in the guest's block where the block keeps one, which is the bit
/// the processor holds the guest's virtual interrupts against. Otherwise
/// `software`: the flag kept for a guest that runs guests of its own on a block
/// without one, or `None` for a guest that cannot clear its flag at all and so
/// has it set for good.
#[must_use]
pub fn gif(vcpu: &Vcpu, software: Option<bool>) -> bool {
    flag(vcpu.primary_control().interrupt_control, software)
}

/// The global interrupt flag a block with `interrupts` gives a guest whose
/// flag in software is `software`.
const fn flag(interrupts: InterruptControl, software: Option<bool>) -> bool {
    if interrupts.virtual_gif_enable() {
        interrupts.virtual_gif()
    } else {
        match software {
            Some(gif) => gif,
            None => true,
        }
    }
}

/// Drops a debug exception the guest's injection field holds that only
/// breakpoints raised, where the guest's global interrupt flag — as [`gif`]
/// reads it with `software_gif` — is clear, as the processor discards one.
///
/// What raised it is read from the debug status register, which says so
/// before the exception is delivered: a single step, a task switch's trap or a
/// detected debug-register access alongside the breakpoints keeps it. An
/// instruction breakpoint faults at the instruction rather than after it, so
/// the guest resumes there with its resume flag set, which is what keeps the
/// breakpoint from faulting again for the instruction it was discarded at.
pub fn discard_breakpoints(vcpu: &mut Vcpu, software_gif: Option<bool>) {
    let injected = vcpu.primary_control().event_injection;
    if !injected.valid()
        || injected.kind() != EventKind::Exception
        || injected.vector() != Vector::DEBUG
        || gif(vcpu, software_gif)
    {
        return;
    }
    let save = vcpu.primary_save();
    let status = Dr6Flags::from_bits_truncate(save.dr6);
    let raised = BREAKPOINTS
        .into_iter()
        .filter(|&register| status.contains(Dr6Flags::trap(register)));
    if raised.clone().next().is_none()
        || status.intersects(Dr6Flags::STEP | Dr6Flags::SWITCH | Dr6Flags::ACCESS_DETECTED)
    {
        return;
    }
    let control = Dr7Value::from_bits_truncate(save.dr7);
    let faulted = raised
        .into_iter()
        .any(|register| control.condition(register) == BreakpointCondition::InstructionExecution);
    trace!("inject: discarding a breakpoint's debug exception behind the global interrupt flag");
    vcpu.primary_control_mut().event_injection = Event::none();
    if faulted {
        vcpu.primary_save_mut().rflags |= RFlags::RESUME_FLAG.bits();
    }
    vcpu.soil_block(BlockId::Primary, CleanBits::INTERRUPT);
}

/// The four debug address registers, each a breakpoint.
const BREAKPOINTS: [DebugAddressRegisterNumber; 4] = [
    DebugAddressRegisterNumber::Dr0,
    DebugAddressRegisterNumber::Dr1,
    DebugAddressRegisterNumber::Dr2,
    DebugAddressRegisterNumber::Dr3,
];

/// Whether the guest's block keeps its global interrupt flag, so that the
/// processor itself holds virtual interrupts against it.
fn keeps_gif(vcpu: &Vcpu) -> bool {
    vcpu.primary_control()
        .interrupt_control
        .virtual_gif_enable()
}

/// Whether the guest's own flags let it take a maskable interrupt on its next
/// entry, whatever its global interrupt flag says.
///
/// Two things have to hold, and the first of them is only readable at all
/// because the host does not let the guest's flag mask the host's interrupts:
/// with virtualized interrupt masking the guest's `RFLAGS.IF` governs only what
/// the guest takes, so reading it says exactly what it looks like it says.
fn open(vcpu: &Vcpu) -> bool {
    let state = vcpu.primary_control().interrupt_state;
    // The single-instruction window after `STI` or a move to the stack segment,
    // during which the processor recognizes nothing. Injecting here delivers an
    // interrupt the guest arranged not to take.
    if state.interrupt_shadow() {
        return false;
    }
    vcpu.primary_save().rflags & INTERRUPT_FLAG != 0
}

/// Whether a guest that has halted would take a maskable interrupt.
///
/// Its flags and nothing else — the global one, as [`gif`] reads it with
/// `software_gif`, and its own — which is the difference from
/// [`window_open`]: the single-instruction shadow that one refuses does not
/// apply to a halt. Waiting for an interrupt is written `STI; HLT` precisely
/// because the architecture recognizes one at the halt whatever the shadow
/// says, and a hypervisor that read the shadow here would leave such a guest
/// asleep for good.
#[must_use]
pub fn interrupts_unmasked(vcpu: &Vcpu, software_gif: Option<bool>) -> bool {
    gif(vcpu, software_gif) && vcpu.primary_save().rflags & INTERRUPT_FLAG != 0
}

/// What an interrupt window is armed for: a vector, and whether it came in
/// through the pin that bypasses the controller, which the guest's task
/// priority does not hold back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Window {
    vector: Vector,
    external: bool,
}

/// What this block's interrupt window is armed for, or `None` if it is not.
///
/// Asked of the block rather than remembered beside it, because the field is
/// not only written here: the processor clears the pending bit as it delivers
/// the virtual interrupt, and a hypervisor this one is running under does the
/// same when it hands an exit up. The vector comes back out as well as the
/// fact, because the priority armed beside it is that vector's own — so a
/// window armed for some other vector, or with the other answer about the
/// task priority, is one that has to be rewritten.
fn armed_for(vcpu: &Vcpu) -> Option<Window> {
    let control = vcpu.primary_control().interrupt_control;
    control.virtual_irq_pending().then(|| Window {
        vector: Vector::new(control.virtual_vector()),
        external: control.ignore_virtual_tpr(),
    })
}

/// Records a guest entered with an interrupt waiting for it and no window armed
/// to say so, and says so the first time.
///
/// A processor lost that way is indistinguishable from an idle one — it takes
/// no exit, logs nothing and answers nothing — so the count is what tells the
/// two apart afterwards, from a debugger or a memory dump, on a machine that
/// has no serial port to have said it at the time.
fn unarmed() {
    if UNARMED_ENTRIES.fetch_add(1, Ordering::Relaxed) == 0 {
        warn!(
            "inject: a guest was entered with an interrupt waiting for it and no window armed to \
             say so; counting any others"
        );
    }
}

/// How many times that has happened on this machine. Zero.
static UNARMED_ENTRIES: AtomicU32 = AtomicU32::new(0);

/// Prepares a control block to have interrupts taken away from its guest and
/// given back on the host's terms.
///
/// Two things, and neither is optional. Maskable interrupts are intercepted, so
/// that one arriving while the guest runs leaves the guest rather than being
/// delivered through the guest's own descriptor table to a handler that is not
/// the host's. And interrupt masking is virtualized, so that the guest's own
/// flag stops governing whether the *host* can be interrupted — without which a
/// guest that clears its flag would stop the machine answering its devices.
///
/// Physical non-maskable interrupts are intercepted at the SVM boundary. This
/// is required even with hardware vNMI: the intercept is what lets the host
/// distinguish an NMI taken during guest execution from one arriving while the
/// host is between entries. Hardware vNMI then tracks the guest's NMI-blocking
/// state without the software IRET fallback.
///
/// # Why the halt is intercepted
///
/// A guest that halts is asking to be woken by an interrupt, and the interrupts
/// it is owed are in software: an armed interrupt window is a *field* the
/// processor reads when it enters a guest, so it is only ever evaluated at an
/// entry. On real hardware the halt itself is an evaluation point and an armed
/// window wakes the guest there. Where this hypervisor is itself a guest, the
/// one underneath halts the whole virtual processor at that instruction and
/// decides for itself when there is anything to re-enter for — and a window one
/// of *its* guests armed for one of *its* guests is not something it knows how
/// to count as a reason. The entry never happens, so the field is never read,
/// and a guest with an interrupt waiting for it sleeps until something
/// unrelated happens to wake the processor.
///
/// Intercepting the halt removes the dependency. The guest's halt becomes an
/// exit, whoever answers it re-decides delivery from the controller, and a
/// guest with nothing to do is parked by *halting the host processor* instead —
/// where every wake-up the machine has reaches it. The cost is one exit per
/// idle transition, which is what every hypervisor pays for the same reason.
pub fn arm(vcpu: &mut Vcpu) {
    let features = processor::svm().map(|svm| svm.features);
    let control = vcpu.primary_control_mut();
    control.intercept_1 |= Intercepts1::INTR | Intercepts1::NMI | Intercepts1::HLT;
    control.interrupt_control = control
        .interrupt_control
        .with_intercept_interrupt_masking(true);
    // On its own as well as beside virtual non-maskable interrupts: a guest
    // that runs guests of its own clears and sets the flag around every entry
    // into one, which is two exits each time where the block does not keep it.
    if features.is_some_and(|features| features.contains(SvmFeatures::VGIF)) {
        control.interrupt_control = control
            .interrupt_control
            .with_virtual_gif(true)
            .with_virtual_gif_enable(true)
            .with_virtual_nmi_enable(Blocking::supports_virtual(features));
    }
    vcpu.soil_block(
        BlockId::Primary,
        CleanBits::INTERCEPTS | CleanBits::INTERRUPT,
    );
}

/// How the window during which a guest takes no further non-maskable interrupt
/// is kept track of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blocking {
    /// The processor keeps the flag itself and clears it on the guest's own
    /// return, costing nothing.
    Virtual,
    /// The processor does not, so the return is intercepted and the window is
    /// tracked in software — an exit per return from any handler.
    Iret,
}

impl Blocking {
    /// Whether the processor can track virtual NMI blocking in hardware.
    const fn supports_virtual(features: Option<SvmFeatures>) -> bool {
        matches!(features, Some(features) if features.contains(SvmFeatures::VNMI) && features.contains(SvmFeatures::VGIF))
    }

    /// Which mechanism a processor with these features offers.
    fn of(features: Option<SvmFeatures>) -> Self {
        if Self::supports_virtual(features) {
            Self::Virtual
        } else {
            warn!(
                "inject: this processor does not virtualize non-maskable interrupt masking; intercepting the return from a handler instead"
            );
            Self::Iret
        }
    }
}

/// The bit of the guest's flags that says it is willing to take a maskable
/// interrupt.
const INTERRUPT_FLAG: u64 = 1 << 9;

#[cfg(test)]
mod tests {
    //! Event capture and replay, NMI blocking, and exception-combination
    //! classes.

    use descriptors::Vector;
    use processor::SvmFeatures;
    use svm::{ControlArea, Event, control::InterruptControl, intercept::Intercepts1};

    use super::{
        Blocking, Combined, ExceptionClass, Injected, Pending, combine_exceptions, exception_class,
        flag,
    };

    /// Every exception that contributes to double-fault combination.
    const CONTRIBUTORY: [Vector; 8] = [
        Vector::new(0),
        Vector::new(10),
        Vector::new(11),
        Vector::new(12),
        Vector::GENERAL_PROTECTION,
        Vector::new(21),
        Vector::new(29),
        Vector::SECURITY,
    ];

    /// Page faults have their own asymmetric combination rule.
    const PAGE_FAULT: Vector = Vector::new(14);

    /// The hypervisor injection exception is benign, unlike #VC and #SX.
    const HYPERVISOR_INJECTION: Vector = Vector::new(28);

    #[test]
    fn interrupted_nmi_replays_while_software_blocked() {
        let mut pending = Pending {
            blocking: Blocking::Iret,
            nmi_blocked: true,
            ..Pending::new()
        };
        // A second NMI is owed independently of the delivery being resumed.
        pending.raise_nmi();
        let mut control = ControlArea::zeroed();
        control.intercept_1 = Intercepts1::IRET;
        control.interrupt_state = control.interrupt_state.with_interrupt_shadow(true);
        control.interrupt_control = InterruptControl::new().with_virtual_gif_enable(true);

        pending.capture(Event::nmi(), None);
        assert_eq!(pending.replay(&mut control), Some(Injected::Requeued));
        assert_eq!(control.event_injection, Event::nmi());
        assert!(pending.interrupted.is_none());
        assert_eq!(
            pending.nmi, 1,
            "replay must not consume or duplicate a new NMI"
        );
        assert!(
            pending.nmi_blocked,
            "only the handler's return ends blocking"
        );
        assert!(control.intercept_1.contains(Intercepts1::IRET));
        assert!(control.interrupt_state.interrupt_shadow());
        assert!(!control.interrupt_control.virtual_gif());
    }

    #[test]
    fn interrupted_nmi_survives_repeated_delivery_exits() {
        for blocking in [Blocking::Iret, Blocking::Virtual] {
            let mut pending = Pending {
                blocking,
                nmi_blocked: blocking == Blocking::Iret,
                ..Pending::new()
            };
            pending.raise_nmi();
            let mut control = ControlArea::zeroed();
            control.interrupt_control =
                InterruptControl::new().with_virtual_nmi_enable(blocking == Blocking::Virtual);
            let interrupts = control.interrupt_control;

            for _ in 0..3 {
                // A further exit during delivery clears EVENTINJ and reports
                // the NMI again, with hardware vNMI blocking clear.
                control.event_injection = Event::none();
                control.exit_interrupt_info = Event::nmi();
                pending.capture(control.exit_interrupt_info, None);
                assert_eq!(pending.replay(&mut control), Some(Injected::Requeued));
                assert_eq!(control.event_injection, Event::nmi());
                assert_eq!(pending.nmi, 1);
                assert_eq!(pending.nmi_blocked, blocking == Blocking::Iret);
                assert_eq!(control.interrupt_control, interrupts);
            }

            // A successful delivery leaves no event to replay on the next exit.
            control.event_injection = Event::none();
            control.exit_interrupt_info = Event::none();
            pending.capture(control.exit_interrupt_info, None);
            assert_eq!(pending.replay(&mut control), None);
            assert_eq!(pending.nmi, 1);
            assert_eq!(pending.nmi_blocked, blocking == Blocking::Iret);
        }
    }

    #[test]
    fn prepared_event_defers_interrupted_nmi_without_consuming_it() {
        let mut pending = Pending {
            blocking: Blocking::Iret,
            nmi_blocked: true,
            ..Pending::new()
        };
        let mut control = ControlArea::zeroed();
        let prepared = Event::exception(Vector::GENERAL_PROTECTION);
        control.event_injection = prepared;
        pending.capture(Event::nmi(), None);

        assert_eq!(pending.replay(&mut control), Some(Injected::Nothing));
        assert_eq!(control.event_injection, prepared);
        assert_eq!(
            pending.interrupted.map(|interrupted| interrupted.event),
            Some(Event::nmi())
        );
        assert_eq!(pending.nmi, 0);
        assert!(pending.nmi_blocked);

        control.event_injection = Event::none();
        assert_eq!(pending.replay(&mut control), Some(Injected::Requeued));
        assert_eq!(control.event_injection, Event::nmi());
        assert!(pending.interrupted.is_none());
        assert!(pending.nmi_blocked);
    }

    #[test]
    fn invalid_exit_event_does_not_replace_an_interrupted_nmi() {
        let mut pending = Pending::new();
        let mut control = ControlArea::zeroed();
        pending.capture(Event::nmi(), None);
        pending.capture(Event::exception(PAGE_FAULT).with_valid(false), Some(0));
        assert_eq!(pending.replay(&mut control), Some(Injected::Requeued));
        assert_eq!(control.event_injection, Event::nmi());
        assert_eq!(pending.nmi, 0);
    }

    #[test]
    fn interrupted_event_replay_preserves_event_and_next_rip() {
        let vector = Vector::FIRST_EXTERNAL;
        for (event, next_rip) in [
            (Event::interrupt(vector), None),
            (Event::software(vector), Some(0)),
            (Event::software(vector), Some(0x1002)),
            (Event::exception(Vector::GENERAL_PROTECTION), None),
            (Event::nmi(), None),
        ] {
            let mut pending = Pending::new();
            let mut control = ControlArea::zeroed();
            control.next_rip = 0x2000;
            pending.capture(event, next_rip);
            assert_eq!(pending.replay(&mut control), Some(Injected::Requeued));
            assert_eq!(control.event_injection, event);
            assert_eq!(control.next_rip, next_rip.unwrap_or(0x2000));
            assert!(pending.interrupted.is_none());
            assert_eq!(pending.nmi, 0);
        }
    }

    #[test]
    fn the_global_interrupt_flag_is_the_blocks_wherever_the_block_keeps_one() {
        let kept = InterruptControl::new().with_virtual_gif_enable(true);
        for software in [None, Some(false), Some(true)] {
            assert!(!flag(kept, software));
            assert!(flag(kept.with_virtual_gif(true), software));
        }
        let unkept = InterruptControl::new().with_virtual_gif(true);
        assert!(
            flag(unkept, None),
            "a guest that cannot clear it has it set"
        );
        assert!(!flag(unkept, Some(false)));
        assert!(flag(InterruptControl::new(), Some(true)));
    }

    #[test]
    fn an_nmi_awaits_the_flag_only_where_the_processor_cannot_hold_it() {
        let kept = InterruptControl::new().with_virtual_gif_enable(true);
        let mut pending = Pending {
            blocking: Blocking::Iret,
            ..Pending::new()
        };
        assert!(!pending.awaits_gif(kept, None), "nothing is owed");
        pending.raise_nmi();
        assert!(pending.awaits_gif(kept, None));
        assert!(!pending.awaits_gif(kept.with_virtual_gif(true), None));
        assert!(pending.awaits_gif(InterruptControl::new(), Some(false)));
        assert!(!pending.awaits_gif(InterruptControl::new(), None));
        pending.blocking = Blocking::Virtual;
        assert!(!pending.awaits_gif(kept, None), "the processor holds it");
    }

    #[test]
    fn virtual_nmi_requires_vgif_too() {
        assert!(!Blocking::supports_virtual(Some(SvmFeatures::VNMI)));
        assert!(!Blocking::supports_virtual(Some(SvmFeatures::VGIF)));
        assert!(Blocking::supports_virtual(Some(
            SvmFeatures::VNMI | SvmFeatures::VGIF
        )));
    }

    #[test]
    fn exception_classes_match_double_fault_rules() {
        for (vectors, class) in [
            (CONTRIBUTORY.as_slice(), ExceptionClass::Contributory),
            ([PAGE_FAULT].as_slice(), ExceptionClass::PageFault),
            (
                [
                    Vector::DEBUG,
                    Vector::NON_MASKABLE,
                    Vector::new(3),
                    Vector::new(4),
                    Vector::new(5),
                    Vector::INVALID_OPCODE,
                    Vector::new(7),
                    Vector::new(16),
                    Vector::new(17),
                    Vector::MACHINE_CHECK,
                    Vector::new(19),
                    HYPERVISOR_INJECTION,
                ]
                .as_slice(),
                ExceptionClass::Benign,
            ),
        ] {
            for &vector in vectors {
                assert_eq!(exception_class(vector), class, "{vector:?}");
            }
        }
    }

    #[test]
    fn contributory_faults_combine_into_double_fault() {
        for first in CONTRIBUTORY {
            for second in CONTRIBUTORY {
                assert_eq!(
                    combine_exceptions(Event::exception(first), Event::exception(second)),
                    Combined::Event(Event::exception_with_code(Vector::DOUBLE_FAULT, 0)),
                    "{first:?} followed by {second:?}"
                );
            }
        }
    }

    #[test]
    fn page_fault_followed_by_non_benign_fault_combines_into_double_fault() {
        for second in CONTRIBUTORY.into_iter().chain([PAGE_FAULT]) {
            assert_eq!(
                combine_exceptions(Event::exception(PAGE_FAULT), Event::exception(second)),
                Combined::Event(Event::exception_with_code(Vector::DOUBLE_FAULT, 0)),
                "{second:?}"
            );
        }
    }

    #[test]
    fn contributory_fault_followed_by_page_fault_does_not_combine() {
        let page_fault = Event::exception(PAGE_FAULT);
        for first in CONTRIBUTORY {
            assert_eq!(
                combine_exceptions(Event::exception(first), page_fault),
                Combined::Event(page_fault),
                "{first:?}"
            );
        }
    }

    #[test]
    fn hypervisor_injection_exception_remains_benign() {
        let benign = Event::exception(HYPERVISOR_INJECTION);
        for vector in CONTRIBUTORY.into_iter().chain([PAGE_FAULT]) {
            let exception = Event::exception(vector);
            assert_eq!(
                combine_exceptions(benign, exception),
                Combined::Event(exception),
                "{vector:?}"
            );
            assert_eq!(
                combine_exceptions(exception, benign),
                Combined::Event(benign),
                "{vector:?}"
            );
        }
    }

    #[test]
    fn fault_during_double_fault_shuts_down() {
        assert_eq!(
            combine_exceptions(
                Event::exception(Vector::DOUBLE_FAULT),
                Event::exception(Vector::new(14)),
            ),
            Combined::Shutdown
        );
    }
}
