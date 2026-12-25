//! The local interrupt controller a guest sees, in place of the machine's own.
//!
//! Pulzar passes the platform through. It does not pass the interrupt
//! controller through, and the difference is the point: a guest that reached
//! the real controller would be a guest that could mask the host's interrupts,
//! acknowledge the host's, send the host's processors a reset, and rename the
//! processor an interrupt is addressed by. Every one of those is something a
//! hypervisor has to keep.
//!
//! So the controller is emulated and the hardware behind it stays the host's.
//! Every interrupt on the machine arrives in a host handler first, and reaches
//! the guest only as a decision this crate made.
//!
//! # What is emulated and what is not
//!
//! The register file is emulated in full: the request, in-service and
//! trigger-mode banks, the priorities, the error status and its write-then-read
//! protocol, the interrupt command register, both destination models, and the
//! whole of the base register's state machine.
//!
//! The *sources* are not. The timer is the real timer, programmed with the
//! guest's own divide, count and mode, because there is nothing to be gained by
//! counting the same numbers twice — and the same holds for the rest of the
//! local vector table. Each real entry carries the guest's own vector, so an
//! arrival needs no translation; the vectors the host keeps for itself are
//! refused as a source's vector, and `hardware::sources` is where that is
//! argued. The one time the timer is not the guest's is while the host has a
//! deadline of its own on it; the guest's timer is then counted in software,
//! answering exactly as the real one would.
//!
//! # One page, every processor
//!
//! The memory-mapped face is one page of guest physical memory at the same
//! address on every processor, each seeing its own controller through it. So
//! the device registered for that page is a single device holding one
//! controller per processor, picking out the row belonging to whichever
//! processor took the exit — which is exactly the shape of the hardware it
//! stands for.
//!
//! # The register file is the hardware's as well
//!
//! Each controller keeps its banks, its task priority and its interrupt command
//! in its processor's register page, which is the page the hardware delivers
//! out of where the machine lets it drive the controller. So the model and the
//! hardware share one copy of everything the hardware moves, and turning the
//! hardware on or off for a processor moves nothing: [`avic`] decides who
//! delivers, and [`acceleration`](crate::acceleration) is everything that
//! decision asks of the model.
//!
//! # How to read this crate
//!
//! Six directories and a module, each answering one question about the
//! controller:
//!
//! - `machine` — one controller per processor, and everything true of the
//!   machine rather than of any one of them: installation, the registry, which
//!   processors this hypervisor owns, and what each exit loop asks of its own.
//! - `face` — how a guest reaches its controller: the page, the model-specific
//!   registers, and the one statement of what each register means that both of
//!   them share.
//! - `registers` — the register file itself, one file per register family.
//! - `delivery` — which processors a command names, and how they are told.
//! - `lifecycle` — what becomes of a controller between one guest and the next,
//!   and what real hardware is owed across it.
//! - `hardware` — the surface where the guest's registers become physical ones.
//! - `acceleration` — what hardware delivery asks of the model: the exits it
//!   raises, the logical identities its table is built from, and the processors
//!   it rings.
//!
//! `priority` is on its own because it is the one rule everything else
//! compares against, and it holds no state at all. It is also the one thing
//! here that is not only this crate's: the deliverability rule is evaluated in
//! halves, one of them by the processor against fields another crate writes
//! into a control block, so [`Priority`] is public and is the workspace's
//! single statement of what an interrupt-priority class is.
//!
//! # What is tested, and what cannot be
//!
//! Every decision this crate makes is tested where it can be reached without a
//! machine, which is why so much of it is written as a function of values
//! rather than as a method on a controller: which register an access names,
//! what a command asks for, which processors a destination names, what an entry
//! becomes on real hardware, which writes are ordered against hardware, what a
//! debt becomes, and the whole of the priority arithmetic and the startup state
//! machine. What keeps state across many steps is checked against a model of
//! the hardware over arbitrary sequences of them: both ledgers against a real
//! controller and a guest, the bitmaps against a set, the software timer
//! against the counting a real one does, and the control block's copy of the
//! task priority against the architecture's own register.
//!
//! What has no test is what needs a controller, and no host
//! test can have one: a controller is built from a roster entry,
//! `cpu::CpuIndex` has no public constructor, and construction resets the
//! register file — which holds this processor's interrupts off with an
//! instruction a test process may not execute. So the modules that only pair a
//! controller with the machine behind it — `machine/{install, ownership,
//! registry, exits}`, `face/dispatch`, `delivery/{mod, doorbell, error}`,
//! `hardware/mirror`, `hardware/timer/{mod, host, inherit}`, `lifecycle/{mod,
//! settle}` and the `registers` files that are accessors over its fields — are
//! covered through the pure decisions they call and by inspection of the
//! sequencing, and the module roots hold documentation rather than code. Making
//! the rest reachable needs a constructor for a processor index and a
//! controller that can be built without masking interrupts, neither of which is
//! this crate's to add.

#![no_std]

extern crate alloc;

mod acceleration;
mod delivery;
mod face;
mod hardware;
mod lifecycle;
mod machine;
mod priority;
mod registers;
#[cfg(not(feature = "no-crash"))]
pub mod trace;

use cpu::CpuError;
use descriptors::DescriptorError;
use thiserror::Error;

pub use crate::{
    acceleration::{
        absent as avic_absent, apic_page, disarm as avic_disarm, driver as avic_driver,
        incomplete_ipi as avic_incomplete_ipi, present as avic_present, provision,
        reconcile as avic_reconcile, register_page,
        unaccelerated_refused as avic_unaccelerated_refused,
        unaccelerated_trap as avic_unaccelerated_trap,
    },
    delivery::message::deliver_message,
    face::{
        mmio::region,
        msr::{apic_enabled, claims, intercepted, read_msr, write_msr},
    },
    hardware::timer::{
        HostSource, adjust_deadline, check_timer, host_deadline_due, preempt, preempt_off,
        retry_external, set_host_deadline,
    },
    lifecycle::{
        arrival::{arrived, suppressed},
        hold, redirect_init, running, settle,
        settle::Resumption,
    },
    machine::{
        diagnostics::{Wakes, describe, wakes},
        exits::{
            committed, end_next_run, news, nmi_owed, nominate, observe_task_priority_class,
            raise_nmi, set_away, set_task_priority_class, summons, take_nmi, task_priority,
            task_priority_intercepted,
        },
        install::{install, x2apic_offered},
        ownership::{Joining, bring_up_finished, claim_processor},
        snapshot::{
            Acceleration, Counted, Face, Ledger, Snapshot, StartupPhase, State, Timing,
            read_logical_table, read_physical_table, read_register_page, snapshot,
        },
    },
    priority::Priority,
    registers::{Nomination, StartupPage},
};
#[cfg(not(feature = "no-crash"))]
pub use crate::{
    hardware::timer::{WatchdogDeadlines, WatchdogTimer},
    machine::snapshot::{WatchdogStatus, watchdog_status},
};

/// Why the emulated controllers could not be set up or driven.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum VlapicError {
    /// Nothing has built the controllers yet.
    #[error("the emulated controllers have not been installed")]
    NotInstalled,
    /// They have, and there is one set for the machine.
    #[error("the emulated controllers have already been installed")]
    AlreadyInstalled,
    /// Firmware left the memory-mapped register page somewhere other than the
    /// address this hypervisor traps.
    ///
    /// Refused rather than accommodated. Everything but the one trapped page is
    /// an identity map of machine physical memory, so a guest on such a machine
    /// would reach the real local APIC untrapped at firmware's address — which
    /// is the whole of what this crate exists to prevent.
    #[error("firmware put the apic register page at {page:#x}, which this hypervisor cannot trap")]
    MisplacedPage {
        /// Where firmware put it.
        page: u64,
    },
    /// The roster does not describe the processor asking.
    #[error("this processor has no emulated controller")]
    NoLapic,
    /// This processor's timer cannot keep a deadline of the host's: the image
    /// claimed no vector for one, or the rate of the timer or of the
    /// timestamp counter is not known.
    #[error("this processor's timer cannot keep a deadline of the host's")]
    NoHostDeadline,
    /// The host could not program the timer and must not resume the guest on
    /// state that no longer matches its controller.
    #[error("internal LAPIC timer programming failed; guest execution cannot safely resume")]
    TimerFailed,
    /// The guest should take a general protection fault for what it asked.
    #[error("the guest's access to its controller is not one the architecture allows")]
    Fault,
    /// A device's message is in a format no processor is given an interrupt
    /// through: not the compatibility format, a delivery mode a device may not
    /// send, or a vector no controller may deliver.
    #[error("the message {data:#x} to {address:#x} cannot be delivered")]
    UnsupportedMessage {
        /// The message address.
        address: u64,
        /// The message data.
        data: u32,
    },
    /// The real controller refused something.
    #[error(transparent)]
    Apic(#[from] apic::ApicError),
    /// The processor roster refused something.
    #[error(transparent)]
    Cpu(#[from] CpuError),
    /// No vector was free for a source this crate programs onto real hardware.
    #[error(transparent)]
    Descriptors(#[from] DescriptorError),
    /// A processor inside the guest could not be interrupted.
    #[error(transparent)]
    Ipi(#[from] ipi::IpiError),
    /// The reserved chunk had no frame left for a register page, or the window
    /// did not reach one it just handed out.
    #[error(transparent)]
    Paging(#[from] paging::PagingError),
    /// Hardware delivery could not be provisioned.
    #[error(transparent)]
    Avic(#[from] ::avic::AvicError),
    /// This processor's guest must not be entered: its controller is in the
    /// older face and cannot be armed, and the register page cannot be
    /// withheld from the hardware.
    #[error(transparent)]
    Unenterable(#[from] ::avic::Unenterable),
}
