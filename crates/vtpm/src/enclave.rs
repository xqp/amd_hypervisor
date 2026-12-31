//! The TPM's guest, run a slice at a time on whichever processor has time for
//! it.
//!
//! There is one guest and it runs on one processor at a time: a processor that
//! wants to run it takes it, and one that finds it taken leaves it to the
//! processor that has it. A slice is one stretch of it on one processor, in
//! the place of the guest that processor was running, which by then has
//! exited and is parked exactly as it left the processor.
//!
//! # What a slice swaps
//!
//! The guest's extended state is set aside for the TPM's around the whole
//! slice, because the cryptography uses the vector registers and the guest's
//! are still in them. The registers `VMLOAD` and `VMSAVE` carry are the TPM's
//! own control block's, so the guest's segments and system-call registers are
//! never touched. Everything else a world switch moves is moved by it.
//!
//! # What ends a slice
//!
//! The guest halting, which is how it says it has answered the request in its
//! mailbox and has nothing left to do; the caller's condition, asked before
//! every entry; or an exit the guest was never meant to make, which is the
//! guest failing. A physical interrupt stops the guest too, and its handler
//! has run by the time the slice asks the caller whether to go on — which is
//! how the caller learns that the processor is wanted back.
//!
//! # A guest that fails is never run again
//!
//! An exit the guest was never meant to make, or a control block the
//! processor refuses, leaves a guest no one can say anything about: it may be
//! anywhere in a command, its state half written. So it is not run again, not
//! even to try. What the machine's guest is answered instead is the TPM's own
//! verdict on a TPM in that state,
//! [`FAILURE_RESPONSE`](crate::FAILURE_RESPONSE) — a TPM in failure mode rather
//! than one that never answers. A failure the TPM itself detects is another
//! matter: the reference implementation's own failure mode handles it inside
//! the guest, which goes on answering as the specification requires.

use core::{
    fmt,
    sync::atomic::{AtomicBool, Ordering},
};

use hypercall::{EnclaveFlags, Generation, VtpmEnclave};
use log::error;
use paging::{DirectMap, Frames};
use spin::{Mutex, Once};
use svm::ExitCode;
use tpm_guest::layout::call;
use vcpu::{
    Flow, RunPhase, Service, Vcpu,
    xstate::{self, Area, Mask},
};
use x86_64::PhysAddr;

use crate::{Memory, VtpmError, block, mailbox::Mailbox, nv::Nv};

/// The TPM's guest, ready to run.
#[derive(Debug)]
pub struct Enclave {
    /// What a processor running the guest holds for as long as it does.
    running: Mutex<Running>,
    /// The mailbox the guest is talked to through.
    mailbox: Mailbox,
    /// The TPM's NV memory, which the hypervisor reads out to save and writes
    /// back to restore across a power cycle.
    nv: Nv,
    /// The guest's memory, whose window is described once the interface it
    /// shows is presented.
    memory: Mutex<Memory>,
    /// Which generation of the vector extensions the guest's extended state
    /// is set aside for.
    generation: Generation,
    /// The exit the guest failed with, where it failed by one.
    fault: Once<Fault>,
    /// Whether the guest has failed, which is for good.
    ///
    /// Written only by the processor running the guest, so the lock orders
    /// every write before the next slice reads it; released and acquired all
    /// the same for anyone asking without the lock.
    failed: AtomicBool,
}

/// What a processor running the TPM's guest holds.
#[derive(Debug)]
struct Running {
    /// The guest's control block and registers.
    service: Service,
    /// Where the extended state of the guest the processor was running is set
    /// aside to for the slice.
    guest: Area,
    /// The TPM's guest's extended state, between slices.
    own: Area,
}

/// How a slice ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// The guest halted: it has answered the request in its mailbox and has
    /// nothing left to do until it is given another.
    Idle,
    /// The caller's condition said to stop before the guest halted.
    Stopped,
    /// Another processor is running the guest.
    Busy,
    /// The guest has failed and is not run again.
    Failed,
}

/// An exit the TPM's guest was never meant to make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fault {
    /// Why it exited.
    code: ExitCode,
    /// What the processor reported with it.
    info: [u64; 2],
    /// Where the guest was.
    rip: u64,
}

impl fmt::Display for Fault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "exit {:#x} ({:#x}, {:#x}) at {:#x}",
            self.code.bits(),
            self.info[0],
            self.info[1],
            self.rip
        )
    }
}

impl Enclave {
    /// Loads the TPM's guest and builds what running it takes: its control
    /// block, tagged with an identifier of the machine's supply, and the areas
    /// extended state is set aside to.
    ///
    /// The areas hold the components of AVX-512 where the processor has them
    /// and of AVX2 otherwise. That is everything the cryptography can touch on
    /// this processor whichever generation of it the guest chooses, since the
    /// guest chooses one only from what the processor has.
    ///
    /// # Errors
    ///
    /// As [`Memory::load`] and [`block::create`], or
    /// [`VtpmError::Partition`] if no identifier is left, or
    /// [`VtpmError::Vcpu`] if the processor cannot set extended state aside.
    pub fn create(frames: &mut Frames, window: DirectMap) -> Result<Self, VtpmError> {
        let memory = Memory::load(frames, window)?;
        let asid = partition::asids()?.take()?;
        let service = block::create(frames, window, &memory, asid)?;
        let own = Area::new(Mask::Avx512).or_else(|_| Area::new(Mask::Avx2))?;
        let guest = Area::new(own.mask())?;
        let generation = match own.mask() {
            Mask::Avx2 => Generation::Avx2,
            Mask::Avx512 => Generation::Avx512,
        };
        Ok(Self {
            running: Mutex::new(Running {
                service,
                guest,
                own,
            }),
            mailbox: Mailbox::at(window, memory.mailbox())?,
            nv: Nv::at(window, memory.nv())?,
            memory: Mutex::new(memory),
            generation,
            fault: Once::new(),
            failed: AtomicBool::new(false),
        })
    }

    /// Gives the guest the pages of the interface it answers commands
    /// through, `pages` in the order of its window.
    ///
    /// Once, while the guest has no work: nothing runs it then, and it reaches
    /// nothing of the window before its first command.
    ///
    /// # Errors
    ///
    /// As [`Memory::window`].
    pub fn reveal(&self, frames: &mut Frames, pages: &[PhysAddr]) -> Result<(), VtpmError> {
        self.memory.lock().window(frames, pages)
    }

    /// What a dump reports of the guest: that its TPM is powered on, which
    /// is what a started guest is, whether it failed and by what exit, and
    /// where the conversation in its mailbox stands.
    pub(crate) fn report(&self) -> VtpmEnclave {
        let mut flags = EnclaveFlags::STARTED;
        flags.set(EnclaveFlags::FAILED, self.failed());
        let fault = self.fault.get();
        flags.set(EnclaveFlags::FAULTED, fault.is_some());
        let [request_sequence, status_sequence, status] = self.mailbox.sequences();
        VtpmEnclave {
            flags,
            generation: self.generation.word(),
            request_sequence,
            status_sequence,
            status,
            fault_code: fault.map_or(0, |fault| fault.code.bits()),
            fault_info: fault.map_or([0; 2], |fault| fault.info),
            fault_rip: fault.map_or(0, |fault| fault.rip),
        }
    }

    /// The mailbox the guest is talked to through.
    pub(crate) const fn mailbox(&self) -> &Mailbox {
        &self.mailbox
    }

    /// Whether the guest has failed and is not run again.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// Powers the guest's TPM on, keeping its time by a counter of
    /// `ticks_per_second`, running the guest on the processor `on` runs on
    /// until it has answered.
    ///
    /// With `restore` — a block of the TPM's NV memory the hypervisor saved,
    /// of [`nv::SIZE`](crate::nv::SIZE) bytes — the TPM resumes from it,
    /// keeping the state it held before, if the block is the right size;
    /// otherwise, and without `restore`, the TPM is manufactured afresh.
    ///
    /// For a guest that has not run yet, which nothing else can be running.
    ///
    /// # Errors
    ///
    /// [`VtpmError::Failed`] if the guest failed, [`VtpmError::Unanswered`]
    /// if it stopped without answering, or [`VtpmError::PowerOn`] with the
    /// TPM's response code if its TPM did not power on, why being in the
    /// guest's log.
    ///
    /// # Safety
    ///
    /// As for [`Enclave::run_slice`].
    pub(crate) unsafe fn power_on(
        &self,
        on: &Vcpu,
        ticks_per_second: u64,
        restore: Option<&[u8]>,
    ) -> Result<(), VtpmError> {
        let restoring = restore.is_some_and(|block| self.nv.import(block));
        let sequence = self.mailbox.init(ticks_per_second, restoring);
        // SAFETY: the caller guarantees what a slice requires.
        match unsafe { self.answer(on, sequence) }? {
            TPM_RC_SUCCESS => Ok(()),
            code => Err(VtpmError::PowerOn { code }),
        }
    }

    /// Reads the TPM's NV memory out into `into`, which must be
    /// [`nv::SIZE`](crate::nv::SIZE) bytes, for the hypervisor to save. Answers
    /// whether it did: it does not while the guest is running a command, which
    /// is when the block changes, so the caller reads it again once it is idle.
    pub fn export_nv(&self, into: &mut [u8]) -> bool {
        // Reading the block while a slice writes it would tear it; the running
        // lock is held by any slice, so taking it keeps the block still.
        let Some(_running) = self.running.try_lock() else {
            return false;
        };
        self.nv.export(into)
    }

    /// Asks the guest for `request`, one of
    /// [`request`](tpm_guest::layout::request)'s other than `INIT` and
    /// `EXECUTE`, on `input`, running it on the processor `on` runs on
    /// until it has answered.
    ///
    /// For a guest that has no work, while nothing else can run it: the
    /// requests that make the TPM the machine's, before it is presented.
    ///
    /// # Errors
    ///
    /// [`VtpmError::TooLarge`] if `input` does not fit the mailbox,
    /// [`VtpmError::Failed`] if the guest failed, [`VtpmError::Unanswered`]
    /// if it stopped without answering, or [`VtpmError::Refused`] with the
    /// TPM's response code if it did not do what it was asked.
    ///
    /// # Safety
    ///
    /// As for [`Enclave::run_slice`].
    pub unsafe fn ask(&self, on: &Vcpu, request: u32, input: &[u8]) -> Result<(), VtpmError> {
        // SAFETY: `ask` is called exclusively while the enclave is stopped.
        let sequence = unsafe { self.mailbox.request(request, input) }?;
        // SAFETY: the caller guarantees what a slice requires.
        match unsafe { self.answer(on, sequence) }? {
            TPM_RC_SUCCESS => Ok(()),
            code => Err(VtpmError::Refused { request, code }),
        }
    }

    /// Runs the guest on the processor `on` runs on until it has nothing left
    /// to do, and answers its response code for the request of `sequence`.
    ///
    /// # Errors
    ///
    /// [`VtpmError::Failed`] if the guest failed, or [`VtpmError::Unanswered`]
    /// if it stopped without answering.
    ///
    /// # Safety
    ///
    /// As for [`Enclave::run_slice`].
    unsafe fn answer(&self, on: &Vcpu, sequence: u32) -> Result<u32, VtpmError> {
        // SAFETY: the caller guarantees what a slice requires.
        if unsafe { self.run_slice(on, || true) } == Ended::Failed {
            return Err(VtpmError::Failed);
        }
        self.mailbox.answer(sequence).ok_or(VtpmError::Unanswered)
    }

    /// Runs the TPM's guest on the processor `on` runs on, for as long as
    /// `go_on` says to and the guest has something to do.
    ///
    /// `go_on` is asked before every entry, the first included, with the
    /// global interrupt flag clear: an interrupt arriving after it answered
    /// stops the guest at once rather than being missed, and `go_on` must not
    /// wait for one. Whether a physical interrupt stops the guest at all is
    /// the ordinary interrupt flag's to say, as the caller has it.
    ///
    /// A guest that makes an exit it was never meant to make, or whose control
    /// block the processor refuses, fails: why is logged, and this and every
    /// later slice end [`Ended::Failed`] without running it.
    ///
    /// # Safety
    ///
    /// [`xstate::enable`] has run on the calling processor.
    pub unsafe fn run_slice(&self, on: &Vcpu, mut go_on: impl FnMut() -> bool) -> Ended {
        let Some(mut running) = self.running.try_lock() else {
            return Ended::Busy;
        };
        if self.failed.load(Ordering::Relaxed) {
            return Ended::Failed;
        }
        let Running {
            service,
            guest,
            own,
        } = &mut *running;
        // What the slice comes to unless the guest's exit says otherwise.
        let mut ended = Ok(Ended::Stopped);
        let mut answer = |service: &mut Service, phase: RunPhase| match phase {
            RunPhase::Enter if go_on() => Flow::Resume,
            RunPhase::Enter => Flow::Leave,
            RunPhase::Exit => match self.exited(service) {
                Ok(None) => Flow::Resume,
                Ok(Some(slice)) => {
                    ended = Ok(slice);
                    Flow::Leave
                }
                Err(fault) => {
                    ended = Err(fault);
                    Flow::Leave
                }
            },
        };
        let run = || {
            let mut run = || {
                // SAFETY: the guest is the TPM's, whose control block this
                // crate built over memory of its own and whose every exit
                // beyond computing is intercepted.
                unsafe { service.run(on, &mut answer) }
            };
            // Only a virtualized PMU excludes service guests. Pass-through
            // leaves physical counting uninterrupted, here as everywhere else.
            if pmu::enabled() {
                pmu::quiet(run)
            } else {
                run()
            }
        };
        // SAFETY: the caller guarantees `enable` ran here. Nothing the slice
        // runs writes `XCR0`: the guest's `XSETBV` exits and is a fault, and
        // the hypervisor never writes it. Nothing on this processor but the
        // guest depends on the vector registers, because this image is built
        // for a target without them, the interrupt handlers that run between
        // the guest's exits included.
        let ran = unsafe { xstate::exchange(guest, own, run) }.and_then(|ran| ran);
        match (ran, ended) {
            (Err(refused), _) => {
                self.fail(format_args!("its control block was refused: {refused}"))
            }
            (Ok(()), Err(fault)) => {
                self.fault.call_once(|| fault);
                self.fail(format_args!("it made an exit it never should: {fault}"))
            }
            (Ok(()), Ok(ended)) => ended,
        }
    }

    /// Records that the guest has failed, for the reason given.
    fn fail(&self, why: fmt::Arguments<'_>) -> Ended {
        error!("vtpm: the TPM's guest failed, and is not run again: {why}");
        self.failed.store(true, Ordering::Release);
        Ended::Failed
    }

    /// Answers an exit of the guest: `None` to enter it again, the way the
    /// slice ended, or the fault the exit was.
    fn exited(&self, service: &mut Service) -> Result<Option<Ended>, Fault> {
        let control = service.control();
        match control.exit_code {
            // The handler has run; the slice's condition says whether the
            // processor is wanted back.
            ExitCode::INTR | ExitCode::NMI | ExitCode::SMI | ExitCode::INIT => Ok(None),
            ExitCode::HLT => {
                service.skip(HLT_BYTES);
                Ok(Some(Ended::Idle))
            }
            ExitCode::VMMCALL if service.save().rax == call::LOG => {
                self.mailbox.log();
                service.skip(VMMCALL_BYTES);
                Ok(None)
            }
            code => Err(Fault {
                code,
                info: [control.exit_info_1, control.exit_info_2],
                rip: service.save().rip,
            }),
        }
    }
}

/// The response code of a request that was done.
const TPM_RC_SUCCESS: u32 = 0;

/// Bytes of `HLT`, as the image's code has it.
const HLT_BYTES: u64 = 1;

/// Bytes of `VMMCALL`, as the image's code has it.
const VMMCALL_BYTES: u64 = 3;
