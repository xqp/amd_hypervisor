//! What a guest's exits mean.
//!
//! [`vcpu`] runs a guest and hands back every exit without interpreting one,
//! deliberately: what an exit means is policy. This is that policy — the loop
//! that answers each exit and decides whether the guest carries on.
//!
//! # What is answered, and how
//!
//! - `CPUID`, answered with the machine's own answer less what would let the
//!   guest discover the hypervisor underneath it, and with the virtualization
//!   extension as the guest is to see it: the machine's where the guest may not
//!   use it, and the view it is told where it may run guests of its own.
//! - The model-specific registers that decide whether that extension may be
//!   used, answered consistently with that — and the extended feature register
//!   whose enable bit would otherwise contradict it, and the host save address,
//!   which the guest is given a value of its own for rather than the machine's
//!   register.
//! - The memory-type range registers, answered out of a copy of this
//!   processor's own. They decide nothing about a guest's memory under nested
//!   paging and everything about the host's, so a guest write must reach the
//!   copy and never the register.
//! - Every other model-specific register the permission map cannot cover, which
//!   the processor intercepts whatever that map says. Those reach the machine's
//!   own register, and one the machine does not have is a fault the guest
//!   takes.
//! - Writes of CR8 while interrupt delivery is in software and the guest's task
//!   priority has a subclass the control block's four-bit copy cannot carry,
//!   which update the controller's whole task-priority byte and the control
//!   block's class. Every other write of CR8 runs without an exit, and the
//!   class it left in the control block is taken up at the next exit.
//! - The two exits a hardware-driven interrupt controller raises: an
//!   inter-processor delivery the hardware could not finish, completed by the
//!   rule its failure names, and a register access it does not implement,
//!   either bookkept — the hardware finished it before it exited — or performed
//!   at whichever of the controller's two faces the guest reached the register
//!   through.
//! - Nested page faults, which are how a guest's memory comes to be described
//!   at all, and how a write to hypervisor memory is stepped over.
//! - Writes of CR3, from the moment a tool in the guest says where its Windows
//!   kernel keeps its processes: performed here, and shown to [`ntos`] so that
//!   each address space the guest loads is tied to the process that owns it.
//!   Where the kernel is the guest's guest, the guest's own interception of
//!   those writes, and its hypercalls that switch address spaces, are looked at
//!   on their way to it.
//! - The [`portal`]'s bootstrap variable-copy and boot-service notifications.
//! - The guest's sleeps — `HLT`, `MONITOR` and `MWAIT` with their extended
//!   forms, and reads of the ports the machine's idle states are entered by —
//!   each answered by the host sleeping in the guest's place as the guest
//!   asked, until something the guest is owed would wake it.
//!
//! Anything else stops the guest. A hypervisor that resumed an exit it did not
//! understand would be resuming a guest whose state it did not fix, and the
//! same exit would arrive again forever.
//!
//! # Firmware's guest passes through three stages
//!
//! The first guest is firmware, entered at the portal, and the host owes it
//! something different at each stage of its life. It starts inside the portal
//! with boot services live and the wrapper installed; it is handed the machine
//! when the wrapper reports `ExitBootServices` succeeded, which is where the
//! other processors are started; and the portal is gone from it at the first
//! exit taken outside those pages, which is where they are taken back and the
//! guest stops being able to see any hypervisor memory at all.
//!
//! # Every other processor waits to be started, and can be stopped again
//!
//! Only one processor is entered at the portal. The rest reach the guest
//! through [`Exits::joining`], and reach it held: the guest has never started
//! them, so their emulated controllers hold them exactly as reset holds a
//! processor that has had no start-up message. They halt rather than spin, and
//! the guest starting one is what releases it — at which point the processor
//! begins in real mode at the page the message named, in the state a processor
//! coming out of reset is in.
//!
//! That is not a one-way door. An operating system may reset a processor it has
//! already started, so the loop below is written for a guest that can stop
//! being runnable at any exit: a startup message takes the processor back out
//! of the guest, back to being held, and back in again when it is started
//! afresh.

#![no_std]

/// Logs why this processor is giving up on its guest, and keeps the same
/// words as its note for a crash report: the one record of it in an image
/// built without logging.
macro_rules! leaving {
    ($($argument:tt)*) => {{
        ::log::error!($($argument)*);
        ::crash::note(format_args!($($argument)*));
    }};
}

mod acceleration;
mod address_space;
mod census;
mod cpuid;
mod deliver;
mod detour;
mod extension;
mod firmware;
mod guest_memory;
mod hidden_svm;
mod hypercall;
mod inner;
mod instruction;
mod io;
mod kprobe;
mod mice;
mod msr;
pub mod mtrr;
mod npf;
pub mod pciconf;
mod sleep;
mod stop;
mod task_priority;
mod tpm;
mod usb;
mod variable;

use core::convert::Infallible;

use ::crash::{Cause, Station};
use ::hypercall::NtosLevel;
use ::idle::{Breaks, Monitor};
use avic::Driver;
use descriptors::Vector;
use inject::{Injected, Pending};
use instruction::Completion;
use log::{error, info, trace};
use nested::{
    Nested,
    events::{self, Entered, Init},
};
use partition::{Addressing, Partition};
use portal::Portal;
use svm::{CleanBits, Event, ExitCode};
use thiserror::Error;
use vcpu::{AuxiliarySlot, BlockId, Flow, RunHandler, Vcpu, VcpuError};
use vlapic::{Resumption, VlapicError};
use x86_64::instructions::interrupts;

pub use crate::firmware::Boot;
use crate::{
    census::Census,
    firmware::{Firmware, Stray},
    msr::Virtualization,
    mtrr::Mtrrs,
    sleep::{Answered, Asleep},
};

/// The guest's exits, and everything the host needs to answer one.
///
/// One of these per processor, holding the things that are one processor's:
/// what its guest is owed, how far it has got out of firmware — which for every
/// processor but one is "there was no firmware" — what it has been told about
/// this machine's virtualization extension, the memory-type ranges it was
/// given in place of this core's own, and — where the image lets the guest run
/// guests of its own — this processor's share of those. The guest itself is
/// held for the machine's lifetime rather than borrowed, because what a
/// processor hands the guest's devices over to at the end of firmware has to
/// reach them for as long as the guest runs, from every processor it runs on.
#[derive(Debug)]
pub struct Exits {
    partition: &'static Partition,
    firmware: Option<Firmware>,
    interrupts: Pending,
    virtualization: Virtualization,
    /// This processor's `CPUID` answers that never change.
    fixed: cpuid::Fixed,
    mtrrs: Mtrrs,
    nested: Option<Nested>,
    /// This processor's share of what is known of the guest's address spaces.
    ntos: ntos::Cpu,
    /// Per-processor hardware-breakpoint kprobe shadow and return state.
    kprobe: ::kprobe::Cpu,
    /// Per-processor NPT execute-trap detour single-step state.
    detour: ::detour::Cpu,
    /// The monitor the guest's `MONITOR` armed, at whichever level ran it.
    monitor: Monitor,
    /// Whether the last entry left an interrupt from the legacy pin for a
    /// deadline of the host's to retry, which the next one has to renew or
    /// take off.
    retrying: bool,
    /// Whether the last entry decided for the guest itself left nothing it
    /// could sleep past, which is what lets its monitored waits run.
    unawaited: bool,
    left: Left,
    census: Census,
    /// Where this processor records its entries and exits for a crash
    /// report, once there is one.
    station: Option<&'static Station>,
}

impl RunHandler for Exits {
    #[inline]
    fn entering(&mut self, vcpu: &mut Vcpu) -> Flow {
        let flow = self.enter(vcpu);
        if flow == Flow::Leave {
            self.cancel_variable();
        } else {
            // No single guest run may outlast the preemption quantum: a
            // deadline on the host's timer regains the processor even when the
            // guest neither halts nor programs a timer of its own, so a
            // compute- or spin-bound guest cannot hold it until the watchdog.
            let bounded = vlapic::preempt().is_ok();
            if vcpu.selected() == BlockId::Primary {
                sleep::intercept(vcpu, &mut self.monitor, self.unawaited, bounded);
            }
        }
        #[cfg(not(feature = "no-crash"))]
        self.record_watchdog(vcpu);
        // Last, after both event commitment and the final block selection.
        if flow == Flow::Resume {
            kprobe::apply_hardware(vcpu, &mut self.kprobe);
        }
        if pmu::enabled() && flow == Flow::Resume {
            let svme = self
                .nested
                .as_ref()
                .is_some_and(|nested| nested.svm().enabled());
            pmu::entering(vcpu, svme, avic::face(vcpu).is_some());
        }
        // Compiled out of an image built with `no-crash`, which records
        // nothing on the guest's path.
        if config::CRASH
            && flow == Flow::Resume
            && let Some(station) = self.station
        {
            station.entering(vcpu);
        }
        flow
    }

    #[inline]
    fn exited(&mut self, vcpu: &mut Vcpu) -> Flow {
        // First, before level dispatch or any exit-specific service work.
        if pmu::enabled() {
            pmu::exited();
        }
        #[cfg(not(feature = "no-crash"))]
        self.record_watchdog(vcpu);
        if config::CRASH
            && let Some(station) = self.station
        {
            station.exited(vcpu);
        }
        let flow = if let Some(nested) = self.nested.as_ref()
            && let Some(slot) = nested.inner()
        {
            self.exit_inner(vcpu, slot)
        } else {
            self.exit(vcpu)
        };
        if flow == Flow::Resume {
            // INS may hold a destination NPT mapping during the port access.
            // Deferred aliases are installed only after those guards are gone.
            if config::DIMM
                && let Err(error) = dimm::service::reconcile(self.partition)
            {
                self.cancel_variable();
                return self.reconfiguration_failed(&error);
            }
            tpm::safe_point(vcpu);
            usb::safe_point();
        }
        if flow == Flow::Leave {
            self.cancel_variable();
        }
        flow
    }
}

impl Exits {
    /// What will answer for a guest that is entered at `portal`.
    ///
    /// `nested` is this processor's share of the guest's own guests, where the
    /// image lets the guest run any. It is built where the processor is given
    /// its place in the guest, because it takes control blocks of its own.
    #[must_use]
    pub fn new(
        partition: &'static Partition,
        portal: Portal,
        boot: Boot,
        nested: Option<Nested>,
    ) -> Self {
        Self {
            partition,
            firmware: Some(Firmware::new(portal, boot)),
            interrupts: Pending::new(),
            virtualization: Virtualization::new(),
            fixed: cpuid::Fixed::default(),
            mtrrs: Mtrrs::seed(),
            nested,
            ntos: ntos::Cpu::new(processor::physical_address_bits()),
            kprobe: ::kprobe::Cpu::new(),
            detour: ::detour::Cpu::new(),
            monitor: Monitor::new(),
            retrying: false,
            unawaited: false,
            left: Left::Stopped,
            census: Census::new(),
            station: crash::station(),
        }
    }

    /// What will answer on a processor joining a guest that already exists.
    ///
    /// No portal, and nothing to do about firmware: the portal is the way
    /// *into* the guest and only one processor goes that way. This one
    /// reaches the same guest by being started by it, which cannot happen
    /// until firmware is long finished.
    ///
    /// The memory-type ranges are read here as they are on the processor that
    /// does go that way, and from this processor's own registers: what makes
    /// the guest's rendezvous over them find every processor agreeing is
    /// each one answering what firmware really left on the core it is
    /// running on.
    ///
    /// `nested` is as for [`Exits::new`].
    #[must_use]
    pub fn joining(partition: &'static Partition, nested: Option<Nested>) -> Self {
        Self {
            partition,
            firmware: None,
            interrupts: Pending::new(),
            virtualization: Virtualization::new(),
            fixed: cpuid::Fixed::default(),
            mtrrs: Mtrrs::seed(),
            nested,
            ntos: ntos::Cpu::new(processor::physical_address_bits()),
            kprobe: ::kprobe::Cpu::new(),
            detour: ::detour::Cpu::new(),
            monitor: Monitor::new(),
            retrying: false,
            unawaited: false,
            left: Left::Stopped,
            census: Census::new(),
            station: crash::station(),
        }
    }

    /// Runs the guest until an exit nothing here answers for.
    ///
    /// Returns only by failing: a processor whose guest is runnable stays in
    /// this, and one whose guest is not waits here for it to become runnable
    /// again rather than returning — there is nothing else for a processor of a
    /// running guest to be doing.
    ///
    /// # Errors
    ///
    /// [`ExitError::Vcpu`] if the processor refuses the control block, naming
    /// the rule it breaks, [`ExitError::Stopped`] if an exit was one this crate
    /// could not answer for, or [`ExitError::Vlapic`] if this processor's
    /// emulated controller cannot be reached — without which nothing can decide
    /// whether the guest should be running at all. Nothing is rolled back: the
    /// guest is not entered again either way.
    ///
    /// # Safety
    ///
    /// As [`Vcpu::run`]: the control block must not have moved or been entered
    /// on another processor since this processor last entered it, and the guest
    /// state in it must describe a guest this hypervisor is entitled to run.
    pub unsafe fn run(&mut self, vcpu: &mut Vcpu) -> Result<Infallible, ExitError> {
        // Interrupts are taken away from the guest before it is ever entered,
        // rather than at the first exit: one arriving during the first
        // instruction the guest runs must already be the host's.
        inject::arm(vcpu);
        sleep::arm(vcpu);
        interrupts::enable();

        loop {
            // Waiting is not idleness: a processor whose guest has been reset
            // has nothing to run until another one starts it, which may never
            // happen, and spinning on that would burn a core for the life of the
            // machine.
            while !self.startable(vcpu)? {
                #[cfg(not(feature = "no-crash"))]
                if let Some(watchdog) = vcpu.watchdog() {
                    watchdog.set_state(vcpu::watchdog::State::Held);
                }
                tpm::present(false);
                usb::present(false);
                vlapic::hold()?;
            }
            tpm::present(true);
            usb::present(true);
            // Deciding what the guest takes can also discover that there is no
            // longer a guest to give it to, because a startup message can arrive
            // at any point up to the entry itself.
            // SAFETY: forwarded to the caller, whose obligations are
            // `Vcpu::run`'s in full.
            let ran = unsafe { vcpu.run(self) };
            // The block a guest's guest runs with is built here from one the
            // guest's own entry check has already judged, so a refusal of it is
            // this hypervisor's mistake and is named as one.
            if let Err(VcpuError::Invalid(invalid)) = ran
                && vcpu.selected() != BlockId::Primary
            {
                leaving!(
                    "exits: the processor refused the block the guest's guest runs with, which is \
                     this hypervisor's mistake rather than the guest's: {invalid}"
                );
            }
            if ran.is_err() {
                // A refused run never entered the guest, so no exit will come
                // to restore the bootstrap trap through; it is given back
                // here instead.
                self.cancel_variable();
            }
            ran?;
            if self.left == Left::Stopped {
                return Err(ExitError::Stopped);
            }
        }
    }

    /// Answers an inner exit without constructing the primary handler's frame.
    #[inline(never)]
    fn exit_inner(&mut self, vcpu: &mut Vcpu, slot: AuxiliarySlot) -> Flow {
        let Some(nested) = self.nested.as_mut() else {
            self.left = Left::Stopped;
            return Flow::Leave;
        };
        let guest = inner::Guest {
            partition: self.partition,
            pending: &mut self.interrupts,
            virtualization: &mut self.virtualization,
            fixed: &mut self.fixed,
            mtrrs: &mut self.mtrrs,
            census: &self.census,
            ntos: &mut self.ntos,
            kprobe: &mut self.kprobe,
            monitor: &mut self.monitor,
        };
        let flow = inner::exit(nested, slot, vcpu, guest);
        if flow == Flow::Leave {
            self.left = Left::Stopped;
        }
        flow
    }

    /// Keeps fatal service diagnostics off continuing exit stack frames.
    #[cold]
    #[inline(never)]
    fn reconfiguration_failed(&mut self, error: &dimm::service::ServiceError) -> Flow {
        leaving!("exits: DIMM alias reconfiguration failed: {error}");
        self.left = Left::Stopped;
        Flow::Leave
    }

    /// Whether this processor's guest may be entered, having applied whatever
    /// startup message arrived for it.
    ///
    /// The one place a virtual processor is built out of nothing. A guest that
    /// has just been told where to start gets the state a real processor has
    /// coming out of reset, and everything the host was holding for the guest
    /// that ran here before is dropped with it — an interrupt owed to a
    /// processor that has since been reset is owed to nobody.
    fn startable(&mut self, vcpu: &mut Vcpu) -> Result<bool, ExitError> {
        // Taken off the hardware before an INIT clears the register file, and
        // kept off for as long as the processor waits to be started. A peer's
        // hardware sets request bits in the page with no regard for the reset
        // count the software path publishes against, so one landing while the
        // banks are cleared would outlive the reset; and a reset guest's
        // controller is software-disabled and takes no fixed interrupt until
        // it is started again. The entry after a start arms it afresh.
        if !vlapic::running()? {
            vlapic::avic_disarm(vcpu)?;
        }
        match vlapic::settle()? {
            Resumption::Carry => Ok(true),
            Resumption::Wait => Ok(false),
            Resumption::StartAt(page) => {
                info!(
                    "exits: the guest started this processor at page {:#x}",
                    page.number()
                );
                pmu::reset(vcpu);
                vcpu.start_at(page.number());
                self.reset(vcpu)?;
                Ok(true)
            }
            // The bootstrap processor's answer to the same message, and the only
            // one that does not wait: it is the processor that sends the start-up
            // messages, so nothing would ever release it.
            Resumption::Restart => {
                info!("exits: the guest reset this processor, which restarts at the reset vector");
                pmu::reset(vcpu);
                vcpu.restart();
                self.reset(vcpu)?;
                Ok(true)
            }
        }
    }

    /// Drops everything held for the guest that ran on this processor before
    /// it was reset, whichever level it was running.
    ///
    /// # Errors
    ///
    /// [`ExitError::Vcpu`] if the guest's own block could not be selected
    /// again.
    fn reset(&mut self, vcpu: &mut Vcpu) -> Result<(), ExitError> {
        // A reset ends anything the guest was doing, a copy the trap was
        // serving included: the page is given back ahead of the state being
        // dropped, since no later exit of this processor would reach it.
        if !self.cancel_variable() {
            return Err(ExitError::Stopped);
        }
        self.interrupts.reset(vcpu);
        self.virtualization.reset();
        self.ntos.reset();
        self.monitor.disarm();
        if let Some(nested) = &mut self.nested {
            nested.reset(vcpu, self.partition)?;
        }
        Ok(())
    }

    /// Answers one exit.
    ///
    /// The order is not a matter of taste. This processor is out of the guest,
    /// so it says so to the guest's memory first, because until it does a
    /// change to that memory made anywhere on the machine waits for this
    /// processor to leave. An event whose delivery this exit interrupted
    /// has to be taken back before anything can overwrite the injection
    /// field, and that has to happen before the exit is answered, because
    /// answering one can send this processor an interrupt.
    ///
    /// The code is matched raw rather than decoded through [`svm::Reason`].
    /// Every exit answered below is one the architecture gives a single code,
    /// so decoding first would turn one dispatch into two — a jump through a
    /// table to reach the reason and a second through another to reach the
    /// answer, both of them indirect branches on the one path every exit takes.
    /// What the decoded form is for is the codes that carry a register number
    /// or a vector, and nothing here answers one of those.
    fn exit(&mut self, vcpu: &mut Vcpu) -> Flow {
        #[cfg(feature = "overlay")]
        overlay::tick();
        let code = vcpu.primary_control().exit_code;
        // Before anything takes the exit apart, so that the report shows the
        // block exactly as the processor left it: the event whose delivery
        // ended in a double fault is still in it, and a shutdown is the guest
        // stopping in a way a machine without this intercept resets for. Only
        // intercepted where a stop is reported, so not even compared in an
        // image built with `no-crash`.
        if config::CRASH {
            match code {
                DOUBLE_FAULT_EXCEPTION => self.stop(vcpu, Cause::GuestDoubleFault),
                ExitCode::SHUTDOWN => self.stop(vcpu, Cause::GuestShutdown),
                _ => {}
            }
        }
        // First, and one relaxed store: a change to the guest's memory makes
        // every processor inside the guest leave it and waits for each of them,
        // so a processor that has left and not said so is one such a change
        // waits out in full.
        self.partition.after_exit();
        self.census.record(vcpu);
        // A write of CR8 the guest made without exiting changed only the
        // control block's copy of its task priority, so the controller takes
        // it up before anything answering this exit can read its own. Where
        // the hardware delivers, it kept the two in step itself and this
        // finds nothing to do.
        let _ = vlapic::observe_task_priority_class(
            vcpu.primary_control().interrupt_control.virtual_tpr(),
        );
        // This processor is out of the guest and consults its controller below
        // before going back in, so nothing needs to interrupt it to make it
        // look.
        let _ = vlapic::set_away(false);
        self.interrupts.complete_iret(vcpu);
        let next_rip = if Pending::needs_next_rip(vcpu) {
            let addressing = Addressing::from_vcpu(vcpu);
            match self
                .partition
                .with_memory(addressing, |guest| emulate::next_rip(vcpu, guest))
            {
                Ok(next_rip) => Some(next_rip),
                Err(error) => {
                    leaving!("exits: could not recover an interrupted software event: {error}");
                    self.left = Left::Stopped;
                    return Flow::Leave;
                }
            }
        } else {
            None
        };
        self.interrupts.harvest(vcpu, next_rip);
        // Before the exit is answered rather than after, because answering one
        // can resume the guest and the portal must be gone by the time it runs
        // again.
        if let Some(firmware) = &mut self.firmware {
            firmware.retire(vcpu, self.partition);
        }
        if self.ntos.retrying() {
            address_space::retry(vcpu, self.partition, None, NtosLevel::Guest, &mut self.ntos);
        }
        let flow = match code {
            ExitCode::IOIO => match sleep::port(vcpu, &mut self.interrupts) {
                Some(asleep) => self.sleep(vcpu, asleep),
                None => io::exit(vcpu, self.partition, None, &mut self.interrupts),
            },
            ExitCode::CPUID
            | ExitCode::MSR
            | ExitCode::VMMCALL
            | ExitCode::HLT
            | ExitCode::MONITOR
            | ExitCode::MWAIT
            | ExitCode::MWAIT_ARMED
            | address_space::WRITE
            | task_priority::WRITE => self.instruction(vcpu, code),
            code if kprobe::dr_access(code).is_some() => self.instruction(vcpu, code),
            ExitCode::NPF => self.nested_page_fault(vcpu),
            ExitCode::AVIC_INCOMPLETE_IPI => acceleration::incomplete_ipi(vcpu, &mut self.census),
            ExitCode::AVIC_NOACCEL => acceleration::unaccelerated_access(
                vcpu,
                self.partition,
                &mut self.interrupts,
                &mut self.census,
            ),
            ExitCode::VMRUN
            | ExitCode::VMLOAD
            | ExitCode::VMSAVE
            | ExitCode::STGI
            | ExitCode::CLGI
            | ExitCode::SKINIT
            | ExitCode::INVLPGA => self.extension(vcpu, code),
            // Two exits that are answered by the fact of having happened.
            //
            // The first says the guest became willing to take an interrupt: the
            // window was armed to produce exactly this exit, and what to inject
            // is decided below for every exit alike. The second says a physical
            // interrupt arrived while the guest was running — it was taken by
            // the host at the world switch and has already been given to
            // whichever controller it was for, and the exit itself carries
            // nothing further.
            ExitCode::VINTR | ExitCode::INTR | ExitCode::NMI => Flow::Resume,
            // The guest left an interrupt handler, which ends the window during
            // which it takes no further non-maskable interrupt.
            ExitCode::IRET => {
                self.interrupts.intercepted_iret(vcpu);
                Flow::Resume
            }
            // Intercepted either while hardware-breakpoint kprobes are armed
            // or while software-emulated `GIF` is clear.
            DEBUG_EXCEPTION => self.debug_exception(vcpu),
            _ => {
                leaving!("exits: unhandled {code:?}");
                Flow::Leave
            }
        };
        if flow == Flow::Leave {
            // Nothing here could answer the exit, whichever handler decided so.
            self.left = Left::Stopped;
            return flow;
        }
        Flow::Resume
    }

    /// Answers an L1 nested page fault, giving bootstrap variable traps and
    /// active NPT execute-trap detours priority ahead of ordinary fault
    /// handling.
    fn nested_page_fault(&mut self, vcpu: &mut Vcpu) -> Flow {
        let variable = self
            .firmware
            .as_mut()
            .and_then(|firmware| firmware.variable_fault(vcpu, self.partition));
        variable
            .or_else(|| detour::fetch_fault(vcpu, self.partition, &mut self.detour))
            .unwrap_or_else(|| {
                npf::exit(
                    vcpu,
                    self.partition,
                    self.nested.as_ref(),
                    &mut self.interrupts,
                )
            })
    }

    /// Consumes L0 detour single-steps and hardware-breakpoint hits on `#DB`
    /// and delivers any remaining guest debug exception (which the next entry
    /// discards where only breakpoints fired while `GIF` is clear).
    fn debug_exception(&mut self, vcpu: &mut Vcpu) -> Flow {
        let gif_needs_debug = self.nested.as_ref().is_some_and(|nested| {
            !vcpu
                .primary_control()
                .interrupt_control
                .virtual_gif_enable()
                && !nested.gif(vcpu)
        });
        let keep_debug = self.kprobe.is_armed() || gif_needs_debug;
        if let Some(deliver_after_step) =
            detour::debug_step(vcpu, self.partition, &mut self.detour, keep_debug)
        {
            let deliver_guest = if self.kprobe.is_armed() {
                kprobe::debug_exit(vcpu, self.partition, None, &mut self.kprobe)
                    || deliver_after_step
            } else {
                deliver_after_step
            };
            if deliver_guest {
                self.interrupts
                    .raise_exception(vcpu, Event::exception(Vector::DEBUG));
            }
            return Flow::Resume;
        }
        let deliver_guest = if self.kprobe.is_armed() {
            kprobe::debug_exit(vcpu, self.partition, None, &mut self.kprobe)
        } else {
            true
        };
        if deliver_guest {
            self.interrupts
                .raise_exception(vcpu, Event::exception(Vector::DEBUG));
        }
        Flow::Resume
    }

    /// Answers one of the extension's instructions: performed for a guest the
    /// image lets run guests of its own, an invalid opcode for any other, which
    /// is told the extension is disabled.
    fn extension(&mut self, vcpu: &mut Vcpu, code: ExitCode) -> Flow {
        let Some(nested) = &mut self.nested else {
            return hidden_svm::refuse(vcpu, &mut self.interrupts);
        };
        // Every processor but the one the guest was entered on joins it after
        // the hand-over, and has no firmware stage of its own.
        let handed = self.firmware.as_ref().is_none_or(Firmware::past_handover);
        extension::exit(
            vcpu,
            self.partition,
            nested,
            code,
            handed,
            &mut self.interrupts,
        )
    }

    /// Computes the complete instruction length before any emulated effects.
    fn instruction(&mut self, vcpu: &mut Vcpu, code: ExitCode) -> Flow {
        let completed = match instruction::completion(vcpu, self.partition, None) {
            Ok(completed) => completed,
            Err(error) => return instruction::failed(vcpu, error, &mut self.interrupts),
        };
        match code {
            ExitCode::CPUID => cpuid::exit(
                vcpu,
                &mut self.fixed,
                self.nested.as_ref().map(Nested::view),
                &mut self.interrupts,
                completed,
            ),
            ExitCode::MSR => self.virtualization.exit(
                vcpu,
                &mut self.mtrrs,
                self.nested.as_mut(),
                &mut self.interrupts,
                completed,
            ),
            ExitCode::VMMCALL => {
                let sources = hypercall::Sources {
                    nested: self.nested.as_ref(),
                    census: &self.census,
                };
                match hypercall::exit(
                    vcpu,
                    self.partition,
                    None,
                    sources,
                    &mut self.interrupts,
                    completed,
                ) {
                    Some(flow) => flow,
                    None => self.notified(vcpu, completed),
                }
            }
            // The halt is stepped over first, because the sleep is what it
            // asked for: coming back to it would halt twice for one request.
            ExitCode::HLT => {
                completed.apply(vcpu, &mut self.interrupts);
                self.sleep(vcpu, Asleep::Halt)
            }
            ExitCode::MONITOR => {
                let transfers = self.transfers();
                sleep::monitor(
                    vcpu,
                    self.partition,
                    None,
                    &mut self.monitor,
                    transfers,
                    &mut self.interrupts,
                    completed,
                )
            }
            ExitCode::MWAIT | ExitCode::MWAIT_ARMED => {
                let transfers = self.transfers();
                match sleep::wait(
                    vcpu,
                    self.partition,
                    None,
                    &mut self.monitor,
                    transfers,
                    &mut self.interrupts,
                    completed,
                ) {
                    Answered::Flow(flow) => flow,
                    Answered::Sleep(asleep) => self.sleep(vcpu, asleep),
                }
            }
            task_priority::WRITE => task_priority::exit(
                vcpu,
                self.partition,
                None,
                true,
                &mut self.interrupts,
                completed,
            ),
            address_space::WRITE => address_space::exit(
                vcpu,
                self.partition,
                None,
                NtosLevel::Guest,
                &mut self.ntos,
                &mut self.interrupts,
                completed,
            ),
            code if kprobe::dr_access(code).is_some() => match kprobe::dr_access(code) {
                Some((register, write)) => kprobe::dr_exit(
                    vcpu,
                    self.partition,
                    None,
                    register,
                    write,
                    &mut self.kprobe,
                    &mut self.interrupts,
                    completed,
                ),
                None => Flow::Leave,
            },
            _ => Flow::Leave,
        }
    }

    /// Acts on one of the portal's notifications, if this processor is the
    /// one that has a portal.
    ///
    /// Reached only for an instruction that is not one of this hypervisor's own
    /// hypercalls: [`hypercall::exit`] decides that, by a selector no
    /// notification marker can be mistaken for, and answers the ones that
    /// are.
    ///
    /// A call that is not a notification the portal could send now is
    /// answered by what the guest is. A guest that may run guests of its own
    /// is a hypervisor, and the instruction is one it may use: one nothing here
    /// answers is the invalid opcode it is on hardware where nothing intercepts
    /// it, so that no instruction such a guest executes stops its own
    /// processor. Any other guest has no business making the call — the
    /// instruction is intercepted for the portal's sake alone — and stops.
    fn notified(&mut self, vcpu: &mut Vcpu, completed: Completion) -> Flow {
        let notified = match &mut self.firmware {
            Some(firmware) => {
                firmware.notified(vcpu, self.partition, &mut self.interrupts, completed)
            }
            None => Err(Stray::NoPortal),
        };
        match notified {
            Ok(flow) => flow,
            Err(stray) if self.nested.is_some() => {
                trace!("exits: {stray}, so it takes an invalid opcode");
                self.interrupts
                    .raise_exception(vcpu, Event::exception(Vector::INVALID_OPCODE));
                Flow::Resume
            }
            Err(stray) => {
                leaving!("exits: {stray}");
                Flow::Leave
            }
        }
    }

    /// Gives the bootstrap variable's temporary page back before a guest is
    /// left.
    ///
    /// Run on every path out of the exit loop, at a point this processor is
    /// out of the guest — which is also one more chance to finish a
    /// restoration the ordinary exit handler could not pay for. What cannot
    /// be given back keeps the guest stopped rather than re-entered, so the
    /// page is never freed with the tables still speaking for it.
    fn cancel_variable(&mut self) -> bool {
        // A rejected VMRUN never reaches the ordinary exit handler. No guest
        // is running here, so its entry post must not make cleanup wait for
        // this same processor to leave.
        self.partition.after_exit();
        // No guest runs here now, so the preemption backstop would only wake
        // the processor for nothing until the next entry sets it again.
        let _ = vlapic::preempt_off();
        let restored = self
            .firmware
            .as_mut()
            .is_none_or(|firmware| firmware.cancel_variable(self.partition));
        if !restored {
            self.left = Left::Stopped;
        }
        restored
    }

    /// Decides what the guest takes on its way back in, or that there is no
    /// longer a guest to enter.
    ///
    /// Everything asked of the controller here is a *last* look — nothing else
    /// will consult it before the guest is running again. So the store saying
    /// this processor has stopped watching comes before all of them, and
    /// that pairing is what stops any being lost to a processor that was
    /// entering the guest as the answer changed: a sender that misses the
    /// flag is one whose message one of these looks finds, and a
    /// look that misses the message is one the sender's doorbell interrupts.
    #[expect(
        clippy::too_many_lines,
        reason = "one sequence of decisions, each of which depends on what the ones before it                   left in the control block and in the controller"
    )]
    #[inline(never)]
    fn enter(&mut self, vcpu: &mut Vcpu) -> Flow {
        if let Err(error) = vlapic::check_timer() {
            self.stop(vcpu, Cause::Stopped(&error));
        }
        if self.interrupts.shutdown() {
            self.stop(vcpu, Cause::DeliveryShutdown);
        }
        let _ = vlapic::set_away(true);
        // Before the guest's guest is built an entry, which composes its
        // intercepts out of what is said here.
        address_space::arm(vcpu, self.nested.as_mut());
        kprobe::arm(
            vcpu,
            self.nested.as_mut(),
            &mut self.kprobe,
            self.detour.is_stepping(),
        );
        if let Some(nested) = self.nested.as_mut()
            && let Some(slot) = nested.inner()
        {
            // Withdrawn before the guest's controller is last asked whether it
            // holds anything that ends its guest's run, because the hardware
            // re-evaluates the register page only on an entry of the guest
            // itself. A peer's hardware that sets a request bit and then finds
            // this processor running sends a doorbell this processor, in the
            // host, ignores — and counts nothing the scan below could notice.
            // So a request that lands before the withdrawal is one the scan
            // finds, and one after it is one whose sender exits and wakes this
            // processor. The guest's own entry, if the scan sends this
            // processor there instead, publishes the bit again.
            let _ = vlapic::avic_absent();
            match Self::enter_inner(
                nested,
                slot,
                vcpu,
                self.partition,
                &mut self.interrupts,
                &mut self.ntos,
            ) {
                // The guest's guest runs, and the guest's own controller is not
                // the one running: a peer delivering to it exits and wakes this
                // processor rather than ringing a guest that is not there. An
                // event delivered on the way in is a far control transfer of
                // the guest's guest's, which ends the monitor it armed.
                Ok(Entered::Inner) => {
                    if vcpu.control().event_injection.valid() {
                        self.monitor.disarm();
                    }
                    return Flow::Resume;
                }
                Ok(Entered::Guest) => {}
                Ok(Entered::Reset) => {
                    self.left = Left::Held;
                    return Flow::Leave;
                }
                Err(left) => {
                    self.left = left;
                    return Flow::Leave;
                }
            }
        }
        // Whether the hardware drives this processor's controller follows the
        // machine's delivery and the guest's own controller at every entry, and
        // an entry that changes nothing pays two comparisons for it.
        match vlapic::avic_reconcile(vcpu, self.partition) {
            Ok(()) => {}
            Err(VlapicError::Unenterable(error)) => {
                leaving!("exits: the guest cannot be entered: {error}");
                self.left = Left::Stopped;
                return Flow::Leave;
            }
            Err(error) => error!("exits: hardware delivery could not be reconciled: {error}"),
        }
        // What the processor is about to be entered with, which is what every
        // decision below serves.
        let driver = vlapic::avic_driver(vcpu);
        // Software delivery has to see a write of CR8 only while the task
        // priority has a subclass the control block's copy cannot carry; every
        // other write is taken up from that copy at the next exit. Hardware
        // delivery performs every write in the register page itself.
        vcpu.intercept_task_priority(
            vlapic::task_priority_intercepted(driver).unwrap_or(driver == Driver::Software),
        );
        // CR8 reads use V_TPR with either delivery mode. A nested guest may
        // have updated the shared controller while the primary block was idle.
        Self::mirror_task_priority(vcpu);
        // A non-maskable interrupt another processor sent this one is held by
        // the controller, because the processor that sent it could not reach
        // what this exit loop owns.
        while vlapic::take_nmi().unwrap_or(false) {
            self.interrupts.raise_nmi();
            trace!("exits: this processor was owed a non-maskable interrupt");
        }
        // The single step of a `VMRUN` the guest's guest has just exited from,
        // which completed the instruction.
        if let Some(nested) = &mut self.nested
            && nested.take_step()
        {
            self.interrupts
                .raise_exception(vcpu, Event::exception(Vector::DEBUG));
        }
        // A startup message is not something an entry can carry: it says this
        // processor's guest no longer exists, so the loop takes the processor
        // back rather than entering a guest that has been reset out from under
        // it — unless the guest runs guests of its own, whose global interrupt
        // flag holds the INIT off while it is clear, and who may have asked
        // for INITs to arrive as an exception instead.
        let init = if vlapic::running().unwrap_or(true) {
            None
        } else {
            Some(
                self.nested
                    .as_ref()
                    .map_or(Init::Reset, |nested| nested.guest_init(vcpu)),
            )
        };
        let nmi_held = self.interrupts.nmi_held(vcpu, self.software_gif());
        if let Some(nested) = &mut self.nested {
            nested.hold_event(vcpu, init == Some(Init::Hold) || nmi_held);
        }
        match init {
            Some(Init::Reset) => {
                self.left = Left::Held;
                return Flow::Leave;
            }
            Some(Init::Redirect) if vlapic::redirect_init().unwrap_or(false) => {
                self.interrupts.raise_exception(vcpu, events::redirected());
            }
            Some(Init::Hold | Init::Redirect) | None => {}
        }
        // Selected and committed as two steps, because only the second knows
        // whether the guest was actually given anything. The controller
        // nominates the highest-priority vector it has and keeps it requested;
        // the injection may then be declined — an event already part-way
        // through delivery goes first, a non-maskable interrupt outranks it, the
        // guest's interrupt window may be shut — and a controller that had
        // already consumed the request would have thrown the interrupt away.
        //
        // Both answers come out of one look at the controller, and the second is
        // the wider one: what an interrupt window is armed for. A guest changes
        // its task priority without exiting, so the vector that priority is
        // holding back has to be armed as well as the one it admits — otherwise
        // the guest lowering it is a change nothing on this machine hears about.
        //
        // Where the hardware drives the controller the window is never armed at
        // all: the pending-interrupt fields are ignored on entry by a processor
        // driving the controller itself, and leaving one armed would exit on
        // every window the guest opens. What is nominated there is only what
        // the hardware cannot deliver — an arrival the legacy pin brought in,
        // which no controller holds in service — and it is injected outright
        // the moment the guest is willing; until then a deadline of the host's
        // is what brings this processor back to try again.
        inject::discard_breakpoints(vcpu, self.software_gif());
        let mut nomination = vlapic::nominate(driver).unwrap_or_default();
        if driver == Driver::Hardware {
            nomination.blocked = None;
        }
        let (candidate, blocked) = (nomination.deliverable, nomination.blocked);
        let injected = self
            .interrupts
            .commit(vcpu, nomination, self.software_gif());
        // Only when there was something to decide about. Every exit reaches
        // here, and a guest with nothing owed would otherwise describe that
        // several thousand times a second — but an entry that had a candidate,
        // or armed a window, or put something in is one of the few that says
        // where an interrupt went.
        if candidate.is_some() || blocked.is_some() || injected != Injected::Nothing {
            trace!(
                "exits: entering with candidate {candidate:?}, blocked {blocked:?}, injected \
                 {injected:?}, virtual tpr {:#x}",
                vcpu.primary_control().interrupt_control.virtual_tpr()
            );
        } else {
            trace!(
                "exits: entering with candidate {candidate:?}, blocked {blocked:?}, injected \
                {injected:?}"
            );
        }
        let owed = self.interrupts.owed() || vcpu.primary_control().event_injection.valid();
        self.unawaited = sleep::nothing_waits(driver, nomination, injected, owed);
        if let Injected::Interrupt(vector) = injected {
            let _ = vlapic::committed(vector);
        }
        // Whatever goes in now is delivered as the guest is entered, which is
        // a far control transfer of the guest's, and one between its
        // `MONITOR` and its `MWAIT` ends the monitor it armed.
        if vcpu.primary_control().event_injection.valid() {
            self.monitor.disarm();
        }
        // Looked at again only where one was nominated, which is rare: the one
        // just injected may not have been the last.
        let external = driver == Driver::Hardware
            && nomination.external
            && vlapic::nominate(driver).is_ok_and(|nomination| nomination.external);
        if external || self.retrying {
            self.retrying = external;
            if let Err(error) = vlapic::retry_external(external) {
                trace!("exits: an interrupt from the legacy pin waits for the next exit: {error}");
            }
        }
        if let Err(error) = vlapic::check_timer() {
            self.stop(vcpu, Cause::Stopped(&error));
        }
        // Where a change to the guest's memory made on another processor is
        // honoured: this processor says it is going into the guest, and is told
        // whether anything has been made stricter since it was last in there — in
        // which case the entry discards what it cached of this guest's
        // translations. The publication, fence and epoch checks deliberately
        // follow acceleration reconciliation: a processor waiting for that
        // transition is not yet in the guest, and one that said it was would
        // be a processor a change
        // to the guest's memory waits for with interrupts already clear.
        self.partition.before_entry(vcpu);
        // Last, when everything the entry prepared is in place: from here on
        // another processor delivering to this one rings it rather than making
        // it exit. It stays published across this processor's ordinary exits,
        // because entering the guest evaluates the register page anyway, and
        // only a stretch out of the guest withdraws it.
        let _ = vlapic::avic_present(vcpu);
        Flow::Resume
    }

    /// Decides the entry of the guest's guest in `slot`, or that the guest is
    /// entered in its place, or that there is no longer a guest to enter.
    ///
    /// What the entry of a guest's guest has in common with the guest's is
    /// what is about the guest's processor: a non-maskable interrupt another
    /// processor sent it, and an `INIT` — which the guest's own block decides
    /// the fate of, and [`Nested::enter_inner`] answers. What it does
    /// not have is everything about the guest's controller, which is not the
    /// one running — the hardware never drives a controller for the guest's
    /// guest, so the acceleration is neither reconciled nor published here,
    /// and the guest's controller is only asked whether the guest is owed
    /// something that ends its guest's run.
    fn enter_inner(
        nested: &mut Nested,
        slot: AuxiliarySlot,
        vcpu: &mut Vcpu,
        partition: &Partition,
        interrupts: &mut Pending,
        tracker: &mut ntos::Cpu,
    ) -> Result<Entered, Left> {
        while vlapic::take_nmi().unwrap_or(false) {
            interrupts.raise_nmi();
        }
        let entered = nested
            .enter_inner(vcpu, partition, interrupts, slot)
            .map_err(|error| {
                leaving!("exits: the guest's guest could not be entered: {error}");
                Left::Stopped
            })?;
        if entered == Entered::Inner {
            // The one thing an entry owes the guest's memory, at either level:
            // this processor says it is going in, and discards what it cached
            // if anything was made stricter meanwhile — and the tree the
            // guest's guest runs on is emptied where it was composed from
            // something made stricter since, which only a processor that has
            // said it is going in can read without missing a barrier.
            partition.before_entry(vcpu);
            nested.entering(partition, slot);
            address_space::entered(vcpu, partition, nested.tables(slot), tracker);
        }
        Ok(entered)
    }

    /// Sleeps in the guest's place as `asleep` asks, until there is something
    /// for the guest to be re-entered for — see [`Asleep::sleep`] for the
    /// order that keeps a wake from being lost — and resumes it with whatever
    /// that was.
    fn sleep(&self, vcpu: &mut Vcpu, asleep: Asleep) -> Flow {
        #[cfg(not(feature = "no-crash"))]
        self.record_watchdog(vcpu);
        asleep.sleep(vcpu, |vcpu, breaks| self.wakeable(vcpu, breaks));
        Flow::Resume
    }

    /// Publishes state owned by this exit loop without exposing it to an NMI.
    #[cfg(not(feature = "no-crash"))]
    fn record_watchdog(&self, vcpu: &Vcpu) {
        if let Some(watchdog) = vcpu.watchdog() {
            watchdog.injection(self.interrupts.watchdog(self.software_gif()));
        }
    }

    /// How many far control transfers of the processor the guest believes it
    /// has have been seen: a change of level, or a reset, as the guest's
    /// share of its guests counts them. Nothing changes level where the image
    /// runs no guest's guests.
    fn transfers(&self) -> u64 {
        self.nested.as_ref().map_or(0, Nested::transfers)
    }

    /// Whether there is anything for this processor's guest to be re-entered
    /// for, where it sleeps woken by the interrupts `breaks` names.
    ///
    /// The exact question a sleeping processor asks, and it is the
    /// architecture's rather than a convenience: an interrupt the guest's own
    /// priority is holding back does not wake a halted processor on real
    /// hardware either, and a guest cannot lower that priority while it is
    /// halted. So a vector that is merely pending is not a reason, and the two
    /// things that reach a guest whatever it has masked are — a non-maskable
    /// interrupt, whether it is already this loop's or still held by the
    /// controller for another processor that sent it, and a startup message
    /// from another processor. A sleep woken by masked interrupts as well —
    /// an `MWAIT` that asked for them, a read entering an idle state — counts
    /// an interrupt the priority admits whatever the guest's interrupt flag
    /// says.
    ///
    /// Every request counts whoever delivers it — a sleeping processor is
    /// woken by what its register page holds, and the hardware delivers out
    /// of the same banks the model scans.
    ///
    /// A guest whose global interrupt flag is clear takes no maskable
    /// interrupt at all, and holds an `INIT` off, so neither is a reason
    /// either: on real hardware such a processor sleeps until something it can
    /// take arrives.
    fn wakeable(&self, vcpu: &Vcpu, breaks: Breaks) -> bool {
        let software_gif = self.software_gif();
        let interruptible = match breaks {
            Breaks::Admitted => inject::interrupts_unmasked(vcpu, software_gif),
            Breaks::Any => inject::gif(vcpu, software_gif),
        };
        // A directly queued exception lives in EVENTINJ rather than Pending.
        vcpu.primary_control().event_injection.valid()
            || self.interrupts.owed()
            || vlapic::nmi_owed().unwrap_or(false)
            || (!vlapic::running().unwrap_or(true) && inject::gif(vcpu, software_gif))
            || (interruptible
                && vlapic::nominate(Driver::Software)
                    .unwrap_or_default()
                    .deliverable
                    .is_some())
    }

    /// The guest's global interrupt flag where it is kept in software, which is
    /// where its block keeps none and the guest may run guests of its own — or
    /// `None` where the guest cannot clear it at all.
    fn software_gif(&self) -> Option<bool> {
        self.nested.as_ref().map(|nested| nested.svm().gif())
    }

    /// Brings the control block's virtual task priority into agreement with the
    /// emulated register.
    ///
    /// The guest's task priority is one register reached through two doors: the
    /// control block's copy, which the processor answers a guest's `CR8` access
    /// from and compares an armed interrupt window against, and the emulated
    /// register the guest writes through the page or a model-specific register.
    /// The register page holds the complete byte whoever delivers once an exit
    /// has taken up the class the guest left in the copy: while software
    /// delivers, a CR8 write either exits — because the byte has a subclass —
    /// or changes only the copy, which every primary exit reads back first;
    /// and the hardware writes the page itself while it delivers (AMD64
    /// Architecture Programmer's Manual, volume 2, section 15.29.3.1). This
    /// mirrors its class before entry, giving native CR8 reads and interrupt
    /// windows the same priority as the controller. The primary block may be
    /// stale after a CR8 write by a nested guest updated only its own selected
    /// block.
    ///
    /// Every primary entry mirrors it, including first entry, reset and return
    /// from a nested guest. An unchanged class leaves the clean group alone.
    ///
    /// Only the class is held in the control block, which is the upper nibble
    /// of the emulated byte — and [`vlapic::Priority::class`] is where that
    /// narrowing is written, because the processor compares this field against
    /// the class the interrupt window is armed with and the two have to be the
    /// same nibble of the same rule.
    fn mirror_task_priority(vcpu: &mut Vcpu) {
        let Ok(priority) = vlapic::task_priority() else {
            return;
        };
        let class = priority.class();
        if vcpu.primary_control().interrupt_control.virtual_tpr() == class {
            return;
        }
        let control = vcpu.primary_control_mut();
        control.interrupt_control = control.interrupt_control.with_virtual_tpr(class);
        vcpu.soil_block(BlockId::Primary, CleanBits::INTERRUPT);
    }
}

/// The exit of a debug exception the guest raised.
const DEBUG_EXCEPTION: ExitCode = match ExitCode::exception(Vector::DEBUG) {
    Some(code) => code,
    None => panic!("a debug exception has an exit code"),
};

/// The exit of a double fault the guest raised.
const DOUBLE_FAULT_EXCEPTION: ExitCode = match ExitCode::exception(Vector::DOUBLE_FAULT) {
    Some(code) => code,
    None => panic!("a double fault has an exit code"),
};

/// Why the exit loop stopped entering the guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Left {
    /// An exit nothing here could answer for, which ends the guest.
    Stopped,
    /// The guest reset this processor. There is nothing wrong and nothing to
    /// report: the processor waits to be started again.
    Held,
}

/// Why the guest stopped.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ExitError {
    /// The processor would not enter the control block, or would not enter it
    /// again.
    #[error(transparent)]
    Vcpu(#[from] VcpuError),
    /// An exit was one nothing here could answer for, so the guest was left
    /// rather than resumed on state the host had not fixed.
    #[error("guest execution stopped after an unhandled VM exit")]
    Stopped,
    /// This processor's emulated controller could not be reached, so nothing
    /// could say whether its guest should be running at all.
    #[error(transparent)]
    Vlapic(#[from] VlapicError),
}
