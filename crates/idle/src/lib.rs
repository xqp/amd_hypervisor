//! How a processor sleeps in its guest's place.
//!
//! A guest idles in one of three ways, and each is a request for a depth of
//! sleep that the machine's firmware decided: `HLT`; `MWAIT` or `MWAITX` on a
//! line of memory `MONITOR` or `MONITORX` armed; and a read of a port the
//! firmware's ACPI namespace names as the way into a deeper idle state. None of
//! them can be left to run while the guest may be owed something. Interrupts
//! are decided by the hypervisor and handed over at an entry, and a processor
//! asleep inside its guest is one no entry reaches: an interrupt that is owed
//! and not yet given is not a reason the hardware knows to wake it for.
//!
//! So each that may be is intercepted, and answered by the host making the same
//! request in the guest's place — halting, waiting on the same line of the
//! machine's memory with the guest's own hint, or reading the same port — with
//! its own interrupts free to reach it. Whatever depth that request takes this
//! processor to is the depth the guest asked for, because it is the guest's own
//! request: a port firmware tied to the deepest core state puts the core in
//! that state, here as it would without a hypervisor. What the host adds is
//! only what makes the wait wake for the guest's reasons as well as its own.
//!
//! # What is here
//!
//! - [`Cstates`]: the machine's idle states, as its firmware describes them,
//!   published once during bring-up. The ports among them are what the guest's
//!   port permissions intercept.
//! - [`Wait`]: the host's half of one sleep — the request made again, armed and
//!   entered with the processor's interrupts held off until the instruction
//!   that sleeps, so that nothing arriving after the last look is lost.
//! - [`Monitor`] and [`Request`]: the guest's half of `MONITOR` and `MWAIT` —
//!   the line a guest armed, what it held when it was armed, and what an
//!   `MWAIT`'s operands ask.
//!
//! # Why a monitored wait is bounded
//!
//! The guest's `MONITOR` is answered by remembering the line and what it held;
//! the host's own monitor is armed on that line only at the guest's `MWAIT`.
//! A store between the two that changes the line is seen by comparing it with
//! what it held. A store that writes back what was already there is a store
//! the hardware would have counted and nothing here can see, so a monitored
//! wait is ended after [`BAIL`] as a wake nothing caused — which the
//! architecture allows of every such wait, and which every waiting loop is
//! written for.

#![no_std]

extern crate alloc;

mod cstate;
mod monitor;
mod native;
mod wait;

pub use crate::{
    cstate::{Cstate, Cstates, Depth, Entry, Malformed, machine, publish},
    monitor::{BAIL, Breaks, Monitor, Request, Watch, bail_ticks, line_bytes},
    wait::Wait,
};
