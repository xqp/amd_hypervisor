//! The interface, served: the frames the guest reaches it in, and the poll
//! that answers what the guest does there.
//!
//! The guest reaches the interface as memory — frames of the hypervisor's,
//! at the addresses firmware described the machine's TPM at — so none of its
//! accesses exits. What it writes is found by [`Device::poll`], once a tick on
//! the processor carrying the tick, which acts on it as the registers'
//! [`Model`] says and rewrites what the guest only reads.
//!
//! # A command's way through
//!
//! The guest writes a command into the command buffer and sets the start
//! register. The poll finds it set, copies the command into the mailbox —
//! the only read of the guest's command, so the TPM never sees a command
//! change under it — and posts it as work for the scheduler. The TPM's guest
//! runs it whenever it is given time, writes the response into the response
//! buffer and clears the start register itself, which is the moment the
//! guest's driver sees the response. The poll after that finds the request
//! answered and the TPM's guest halted, and takes the next command.
//!
//! A cancel the guest asks for while a command runs is passed on through the
//! mailbox, where the TPM looks for it, and taken back once the command ends.
//!
//! Each command found started is logged with its command code, and each one
//! answered with its response code and how long it took, so a boot's log is a
//! trace of the commands the guest drove the TPM with. The `quiet` feature
//! compiles those records out, as it does every other.
//!
//! # Failing
//!
//! A TPM's guest that fails runs no command again, and one that refused a
//! command left its start register set. Either way the command is answered
//! here, with the response of a TPM in failure mode, and so is every command
//! started after the guest failed.
//!
//! # The memory
//!
//! The frames are memory the guest, the TPM's guest and the hypervisor share,
//! and the guest reaches them with whatever accesses it likes. So the
//! hypervisor reaches them only through the window's accessors for such
//! memory, never through a reference.

use alloc::{vec, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use acpi::StartMethod;
use hypercall::{InterfaceFlags, UNKNOWN, VtpmCommands, VtpmInterface};
use log::debug;
use paging::{DirectMap, Frames, as_usize, chunk::FRAME_SIZE};
use spin::Mutex;
use tpm::regs::{Control, Locality, LocalityState};
use x86_64::PhysAddr;

use crate::{
    Enclave, FAILURE_RESPONSE, VtpmError,
    crb::{
        command::Named,
        geometry::Geometry,
        registers::{Model, Registers, Word},
    },
    mailbox::Target,
    schedule,
};

/// The interface, presented and served.
#[derive(Debug)]
pub struct Device {
    /// The TPM's guest, which answers the commands.
    enclave: &'static Enclave,
    /// Where the interface is.
    geometry: Geometry,
    /// The frame behind each of its pages, in the order of the geometry's.
    frames: Vec<PhysAddr>,
    /// The window the frames are reached through.
    window: DirectMap,
    /// Its registers.
    registers: Registers<Shared>,
    /// Where in the TPM's guest's window a command's response goes.
    target: Target,
    /// What the poll keeps between ticks.
    state: Mutex<State>,
    /// What the guest's commands came to, for a dump.
    counts: Counts,
}

/// What the poll keeps between ticks.
#[derive(Debug)]
struct State {
    /// What the registers say.
    model: Model,
    /// The sequence of the command posted and not yet finished, if one is.
    flight: Option<u32>,
    /// When that command was found started.
    since: u64,
    /// Whether a cancel of it was passed on.
    cancelled: bool,
}

/// What the guest's commands came to.
///
/// Written by the poll alone, under its state's lock, and read by a dump on
/// any processor: each count is its own, and none is read against another.
#[derive(Debug, Default)]
struct Counts {
    /// Polls.
    polls: AtomicU64,
    /// Commands found started.
    started: AtomicU64,
    /// Commands finished.
    completed: AtomicU64,
    /// Commands answered with a failure mode's response.
    refused: AtomicU64,
    /// Starts dropped.
    dropped: AtomicU64,
    /// Cancels passed on.
    cancels: AtomicU64,
    /// The command code of the last command started.
    last_command: AtomicU64,
    /// The response code of the last command finished.
    last_response: AtomicU64,
    /// When the last command was found started.
    last_started: AtomicU64,
    /// When the last command was found finished.
    last_completed: AtomicU64,
    /// Ticks every command took, together.
    latency_total: AtomicU64,
    /// The most ticks one command took.
    latency_max: AtomicU64,
}

impl Counts {
    /// Records a command found started at `now`, of `code`.
    fn started(&self, now: u64, code: u32) {
        self.started.fetch_add(1, Ordering::Relaxed);
        self.last_command.store(code.into(), Ordering::Relaxed);
        self.last_started.store(now, Ordering::Relaxed);
    }

    /// Records a command found started at `since` finished now, with
    /// `response`, and answers how many ticks it took.
    fn finished(&self, since: u64, response: u32) -> u64 {
        let now = processor::timestamp();
        let took = now.saturating_sub(since);
        self.completed.fetch_add(1, Ordering::Relaxed);
        self.last_response.store(response.into(), Ordering::Relaxed);
        self.last_completed.store(now, Ordering::Relaxed);
        self.latency_total.fetch_add(took, Ordering::Relaxed);
        self.latency_max.fetch_max(took, Ordering::Relaxed);
        took
    }

    /// The counts, as a dump reports them.
    fn report(&self) -> VtpmCommands {
        let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
        VtpmCommands {
            polls: read(&self.polls),
            started: read(&self.started),
            completed: read(&self.completed),
            refused: read(&self.refused),
            dropped: read(&self.dropped),
            cancels: read(&self.cancels),
            last_command: read(&self.last_command),
            last_response: read(&self.last_response),
            last_started: read(&self.last_started),
            last_completed: read(&self.last_completed),
            latency_total: read(&self.latency_total),
            latency_max: read(&self.latency_max),
        }
    }
}

/// A word of a frame of the interface, reached through the window.
#[derive(Clone, Copy, Debug)]
struct Shared {
    /// The window, which reaches the whole frame the word is in.
    window: DirectMap,
    /// Where the word is.
    at: PhysAddr,
}

impl Device {
    /// The interface `geometry` describes, served by `enclave`, in frames
    /// taken from `frames` and reached through `window`.
    /// `method` selects the guest's control-area protocol independently of
    /// the geometry.
    ///
    /// Each frame starts as what `read` gives for its page — what the
    /// machine's TPM's page holds — and every register in it is then
    /// rewritten as the model says, the model starting from the machine's
    /// TPM's locality state for CRB, or always held for legacy ACPI. So the
    /// guest finds the interface as the machine's TPM left it, less what
    /// this TPM does differently.
    ///
    /// # Errors
    ///
    /// [`VtpmError::OutOfFrames`] if the chunk cannot spare a frame,
    /// [`VtpmError::Unreachable`] if the window does not reach one, or
    /// whatever `read` failed with.
    pub fn new(
        enclave: &'static Enclave,
        geometry: Geometry,
        method: StartMethod,
        frames: &mut Frames,
        window: DirectMap,
        mut read: impl FnMut(PhysAddr, &mut [u8]) -> Result<(), VtpmError>,
    ) -> Result<Self, VtpmError> {
        let mut contents = vec![0; PAGE];
        let mut taken = Vec::with_capacity(geometry.pages().len());
        for page in geometry.pages() {
            let frame = frames
                .allocate(0)
                .map_err(|_| VtpmError::OutOfFrames)?
                .start_address();
            read(*page, &mut contents)?;
            // SAFETY: the frame was just taken from the chunk for this page
            // alone, so it is RAM nothing else reads or writes yet.
            unsafe { window.write(frame, &contents) }.map_err(|_| VtpmError::Unreachable {
                phys: frame.as_u64(),
            })?;
            taken.push(frame);
        }
        let word = |gpa: PhysAddr| -> Option<Shared> {
            let (page, offset) = geometry.place(gpa)?;
            let at = *taken.get(page)? + as_u64(offset);
            (at.is_aligned(4_u64)).then_some(Shared { window, at })
        };
        let unreachable = || VtpmError::Unreachable {
            phys: geometry.control().as_u64(),
        };
        let localities = geometry.localities();
        let held = |register: Locality| {
            localities
                .and_then(|first| word(first + register.offset()))
                .map_or(0, Word::load)
        };
        let state = LocalityState::from(held(Locality::State));
        let interface = [held(Locality::Interface), held(Locality::InterfaceHigh)];
        let registers =
            Registers::new(&geometry, method, interface, word).ok_or_else(unreachable)?;
        let target = Target {
            response: geometry
                .in_window(geometry.response().at)
                .ok_or_else(unreachable)?,
            capacity: geometry.response().size,
            start: geometry
                .in_window(geometry.control() + Control::Start.offset())
                .ok_or_else(unreachable)?,
        };
        let mut model = registers.model(state);
        // What the machine's TPM left in its registers is answered for before
        // the guest first looks. A command it left started is one it never
        // answered, and nothing will now.
        if registers.tick(&mut model, false, false).start {
            registers.end();
        }
        Ok(Self {
            enclave,
            geometry,
            frames: taken,
            window,
            registers,
            target,
            state: Mutex::new(State {
                model,
                flight: None,
                since: 0,
                cancelled: false,
            }),
            counts: Counts::default(),
        })
    }

    /// Where the interface is.
    #[must_use]
    pub const fn geometry(&self) -> &Geometry {
        &self.geometry
    }

    /// The frame behind each page of the interface, in the order of
    /// [`Geometry::pages`].
    #[must_use]
    pub fn frames(&self) -> &[PhysAddr] {
        &self.frames
    }

    /// Answers whatever the guest did at the interface since the last poll.
    ///
    /// On one processor at a time: a poll that finds another running leaves
    /// it to that one.
    pub fn poll(&self) {
        let Some(mut state) = self.state.try_lock() else {
            return;
        };
        self.counts.polls.fetch_add(1, Ordering::Relaxed);
        let mailbox = self.enclave.mailbox();
        let failed = self.enclave.failed();
        let (answer, idle) = completion_snapshot(
            || state.flight.and_then(|sequence| mailbox.answer(sequence)),
            schedule::idle,
        );
        // Answered is not finished until the TPM's guest has halted too:
        // until then it is still on its way from the answer to the halt,
        // and the mailbox is not the hypervisor's to write.
        if state.flight.is_some() && (failed || (idle && answer.is_some())) {
            let response = if answer == Some(TPM_RC_SUCCESS) {
                self.response_code()
            } else {
                self.refuse()
            };
            let took = self.counts.finished(state.since, response);
            debug!("vtpm: command answered, response {response:#06x}, {took} ticks");
            mailbox.cancel(false);
            state.flight = None;
            state.model.finished();
        }
        let busy = state.flight.is_some() || !idle;
        // The answer is published after the response and START clearing but
        // before halt. An answered old flight does not make a new START an
        // executing command while the host is still reclaiming the mailbox.
        let executing = state.flight.is_some() && answer.is_none() && !idle && !failed;
        let tick = self.registers.tick(&mut state.model, busy, executing);
        if tick.dropped {
            self.counts.dropped.fetch_add(1, Ordering::Relaxed);
        }
        if tick.cancel {
            if !state.cancelled {
                state.cancelled = true;
                self.counts.cancels.fetch_add(1, Ordering::Relaxed);
            }
            mailbox.cancel(true);
        }
        if tick.start {
            let now = processor::timestamp();
            let mut code = 0;
            if failed {
                let mut header = [0; HEADER];
                self.copy_out(self.geometry.command().at, &mut header);
                let code = code_of(&header);
                self.counts.started(now, code);
                let response = self.refuse();
                self.counts.finished(now, response);
                debug!(
                    "vtpm: command {} in, refused {response:#06x} (TPM in failure mode)",
                    Named(code)
                );
            } else {
                // SAFETY: the CRB device holds the command lock and no command
                // is in flight while posting the new request to the stopped
                // enclave.
                let sequence = unsafe {
                    mailbox.execute(
                        |room| {
                            let length = self.command(room);
                            code = code_of(room);
                            length
                        },
                        self.target,
                    )
                };
                self.counts.started(now, code);
                debug!("vtpm: command {} in", Named(code));
                state.flight = Some(sequence);
                state.since = now;
                state.cancelled = false;
                schedule::pend();
            }
        }
    }

    /// What a dump reports of the interface: where it is, its registers as
    /// they read now, and what the guest's commands came to.
    pub(crate) fn report(&self) -> (VtpmInterface, VtpmCommands) {
        let flight = self.state.lock().flight;
        let live = self.registers.read();
        let geometry = &self.geometry;
        let mut flags = InterfaceFlags::empty();
        flags.set(InterfaceFlags::LOCALITIES, live.locality_state.is_some());
        flags.set(InterfaceFlags::RUNNING, flight.is_some());
        let interface = VtpmInterface {
            control: geometry.control().as_u64(),
            first_page: geometry.pages().first().map_or(0, |page| page.as_u64()),
            command_at: geometry.command().at.as_u64(),
            response_at: geometry.response().at.as_u64(),
            command_size: geometry.command().size,
            response_size: geometry.response().size,
            pages: u32::try_from(geometry.pages().len()).unwrap_or(UNKNOWN),
            flags,
            interface: live.interface.unwrap_or(UNKNOWN),
            locality_state: live.locality_state.unwrap_or(UNKNOWN),
            locality_status: live.locality_status.unwrap_or(UNKNOWN),
            request: live.request,
            status: live.status,
            cancel: live.cancel,
            start: live.start,
            sequence: flight.unwrap_or(0),
        };
        (interface, self.counts.report())
    }

    /// The response code of the response in the response buffer.
    fn response_code(&self) -> u32 {
        let mut header = [0; HEADER];
        self.copy_out(self.geometry.response().at, &mut header);
        code_of(&header)
    }

    /// Copies the command in the command buffer into `room`, as much of it
    /// as its header says it is and the buffer holds, and answers how much
    /// that is.
    ///
    /// Never less than a header, so the TPM reads a command too short for
    /// what it says it is as one, and answers it as one.
    fn command(&self, room: &mut [u8]) -> usize {
        let buffer = self.geometry.command();
        let capacity = as_usize(buffer.size.into()).min(room.len());
        let mut header = [0; HEADER];
        self.copy_out(buffer.at, &mut header);
        let [_, _, size @ .., _, _, _, _] = header;
        let size = as_usize(u32::from_be_bytes(size).into());
        let length = size.clamp(HEADER, capacity);
        self.copy_out(buffer.at, &mut room[..length]);
        length
    }

    /// Answers the command started with the response of a TPM in failure
    /// mode, and ends it, answering that response's code.
    fn refuse(&self) -> u32 {
        let mut response = [0; FAILURE_WORDS];
        response[..FAILURE_RESPONSE.len()].copy_from_slice(&FAILURE_RESPONSE);
        self.copy_in(self.geometry.response().at, &response);
        self.registers.end();
        self.counts.refused.fetch_add(1, Ordering::Relaxed);
        code_of(&FAILURE_RESPONSE)
    }

    /// Copies the interface's bytes from `at` into `into`, a page's worth at
    /// a time.
    fn copy_out(&self, at: PhysAddr, into: &mut [u8]) {
        let mut done = 0;
        while done < into.len() {
            let Some((frame, room)) = self.reach(at + as_u64(done)) else {
                return;
            };
            let part = room.min(into.len() - done);
            // SAFETY: the frame is RAM the chunk gave this interface's page
            // alone, and `reach` keeps the copy inside it. The guest and the
            // TPM's guest write it too, which is what the window's accessors
            // for shared memory are for: this reads what is there, torn or not,
            // and the TPM is the one to judge it.
            let _ = unsafe { self.window.read(frame, &mut into[done..done + part]) };
            done += part;
        }
    }

    /// Copies `from` into the interface's bytes from `at`, a page's worth at a
    /// time.
    fn copy_in(&self, at: PhysAddr, from: &[u8]) {
        let mut done = 0;
        while done < from.len() {
            let Some((frame, room)) = self.reach(at + as_u64(done)) else {
                return;
            };
            let part = room.min(from.len() - done);
            // SAFETY: as in `copy_out`; the bytes are the response buffer's,
            // which are the TPM's to write.
            let _ = unsafe { self.window.write(frame, &from[done..done + part]) };
            done += part;
        }
    }

    /// Where the frame behind `gpa` holds it, and how many bytes of that frame
    /// there are from there on, or `None` for an address outside the
    /// interface.
    fn reach(&self, gpa: PhysAddr) -> Option<(PhysAddr, usize)> {
        let (page, offset) = self.geometry.place(gpa)?;
        Some((*self.frames.get(page)? + as_u64(offset), PAGE - offset))
    }
}

/// Observes the answer before scheduler idle, refreshing a missing answer
/// after acquiring idle. The enclave publishes its answer before halting;
/// an earlier missing snapshot must not survive that publication barrier.
fn completion_snapshot(
    mut answer: impl FnMut() -> Option<u32>,
    idle: impl FnOnce() -> bool,
) -> (Option<u32>, bool) {
    let observed = answer();
    let idle = idle();
    let observed = if idle && observed.is_none() {
        answer()
    } else {
        observed
    };
    (observed, idle)
}

impl Word for Shared {
    fn load(self) -> u32 {
        let mut bytes = [0; 4];
        // SAFETY: the word is in a frame the chunk gave the interface alone,
        // reached through the window that reached it when the frame was
        // filled, and it is memory shared with the guest, which is what this
        // accessor is for. That reach cannot fail now; were it to, the word
        // would read as clear.
        let _ = unsafe { self.window.read(self.at, &mut bytes) };
        u32::from_le_bytes(bytes)
    }

    fn store(self, value: u32) {
        // The window's assembly write constrains compiler memory ordering,
        // and x86 publishes stores to this cacheable RAM in order. In
        // particular, a response is visible before the store ending it.
        // SAFETY: as in `load`; a store that could not reach the word would
        // leave it as it was.
        let _ = unsafe { self.window.write(self.at, &value.to_le_bytes()) };
    }

    fn replace(self, old: u32, new: u32) -> bool {
        // The window's locked replacement orders earlier status stores
        // before a successful request acknowledgement, including retries.
        // SAFETY: as in `load`. The word is aligned, which is what a
        // replacement needs. One that could not reach the word is answered as
        // done, so a caller retrying until it is gives up rather than spins.
        unsafe { self.window.replace32(self.at, old, new) }.unwrap_or(true)
    }
}

/// The code a command's or response's header carries, after its tag and its
/// size, or zero for bytes too short to be a header.
fn code_of(header: &[u8]) -> u32 {
    header
        .get(6..HEADER)
        .and_then(|code| code.try_into().ok())
        .map_or(0, u32::from_be_bytes)
}

/// The response code of a command the TPM ran.
const TPM_RC_SUCCESS: u32 = 0;

/// Bytes of a command's or response's header: its tag, its size and its code.
const HEADER: usize = 10;

/// Bytes of the failure response written into the buffer, in whole words.
const FAILURE_WORDS: usize = FAILURE_RESPONSE.len().next_multiple_of(4);

/// Bytes in a page, as a length.
const PAGE: usize = as_usize(FRAME_SIZE);

/// A length as an offset in memory.
const fn as_u64(length: usize) -> u64 {
    length as u64
}

#[cfg(test)]
mod tests {
    //! Completion snapshots across the enclave's answer and idle publication.

    use core::cell::Cell;

    use super::completion_snapshot;

    #[test]
    fn an_answer_published_before_idle_is_refreshed_after_observing_idle() {
        let published = Cell::new(None);
        let reads = Cell::new(0);
        let (answer, idle) = completion_snapshot(
            || {
                reads.set(reads.get() + 1);
                published.get()
            },
            || {
                published.set(Some(0));
                true
            },
        );
        assert_eq!((answer, idle), (Some(0), true));
        assert_eq!(reads.get(), 2);
        assert!(
            answer.is_some() && idle,
            "the old flight is reclaimed before classifying the next request"
        );
    }

    #[test]
    fn an_existing_answer_or_busy_scheduler_needs_no_refresh() {
        for (first, idle) in [(Some(0), true), (Some(0), false), (None, false)] {
            let reads = Cell::new(0);
            assert_eq!(
                completion_snapshot(
                    || {
                        reads.set(reads.get() + 1);
                        first
                    },
                    || idle,
                ),
                (first, idle)
            );
            assert_eq!(reads.get(), 1);
        }
    }
}
