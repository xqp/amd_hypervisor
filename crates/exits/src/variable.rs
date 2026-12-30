//! One firmware variable copied through a page the host holds back.
//!
//! Only the bootstrap portal may arm this, before any other processor or
//! operating-system code runs, and the attempt is made exactly once. The
//! portal offers its dedicated output page; the host traps it; firmware's
//! `GetVariable` copy then faults writing into it, and that one-byte copy
//! identifies its immediate source, which is taken to be firmware's runtime
//! cache. An unsupported instruction leaves that cache untouched.
//!
//! The source page is moved to persistent private backing, not changed in
//! place: writes to its original machine frame no longer reach the guest's
//! snapshot. This neither changes NVRAM nor synchronizes later cache
//! updates, and the copy itself is never executed by the host — the guest
//! retries it once the memory behind its source belongs to the backing.
//!
//! The output page is given back before the copy resumes and before the
//! portal receives a result, because the portal frees it on the very next
//! step after either. An arm, a remap or a readback that fails is answered as
//! an attempt that did not happen; only a page whose protections cannot be
//! given back stops the guest.

use log::warn;
use memory::{Access, MemoryError};
use paging::chunk;
use partition::{Addressing, Partition, PartitionError, TrappedPage};
use svm::exit::NestedPageFault;
use thiserror::Error;
use vcpu::{Flow, Vcpu};
use x86_64::PhysAddr;

mod page;

use page::Shadow;

/// The bootstrap portal's single variable-copy attempt.
#[derive(Debug)]
pub(crate) struct Variable {
    /// What this attempt's one shadowed byte reads back as — the value the
    /// variable it shadows is made to answer (`SecureBoot` → `1`, `SetupMode`
    /// → `0`).
    replacement: u8,
    /// What the attempt may be asked to do next.
    phase: Phase,
    /// The output page the portal named, from its arm notification on.
    buffer: Option<PhysAddr>,
    /// The trap holding that page back out of the guest's memory while the
    /// copy runs.
    trap: Option<TrappedPage>,
    /// The private backing the faulting copy's source was carried to.
    shadow: Option<Shadow>,
}

/// How far the single attempt has got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// No arm notification has arrived, so one may still.
    Ready,
    /// The output page is trapped and firmware is copying into it, which
    /// leaves a completion notification owed.
    Running,
    /// The attempt is over: it succeeded, it failed, or it never began.
    Finished,
}

impl Variable {
    /// An attempt that has not yet been made, which will shadow its variable's
    /// byte to `replacement`.
    pub(crate) const fn new(replacement: u8) -> Self {
        Self {
            replacement,
            phase: Phase::Ready,
            buffer: None,
            trap: None,
            shadow: None,
        }
    }

    /// Whether an arm notification may still be answered.
    pub(crate) const fn ready(&self) -> bool {
        matches!(self.phase, Phase::Ready)
    }

    /// Whether the portal still owes its copy a reply.
    pub(crate) const fn running(&self) -> bool {
        matches!(self.phase, Phase::Running)
    }

    /// Traps the dedicated output page the arm notification offers.
    ///
    /// Answers `true` when the trap is armed and its barrier paid, which
    /// leaves firmware free to call `GetVariable`, and `false` to send the
    /// portal down its failure path, where it frees the page nothing could
    /// be done with. A rejected arm is still the one attempt, so the phase
    /// is spent whatever this reports and a repeated notification is out of
    /// order rather than a retry.
    pub(crate) fn arm(
        &mut self,
        vcpu: &Vcpu,
        partition: &Partition,
    ) -> Result<bool, PartitionError> {
        self.phase = Phase::Finished;
        // Where this image leaves firmware's variables alone, the read is
        // declined without trapping anything: firmware answers it with its own
        // value and the portal frees its page without ever calling
        // `GetVariable`. Trapping the output page is what disturbs a guest whose
        // firmware keeps its variable cache where the shadow cannot detach it,
        // so declining before the trap is the whole point.
        if !config::VARIABLE_SPOOF {
            return Ok(false);
        }
        match self.protect(vcpu, partition) {
            Ok(()) => {
                self.phase = Phase::Running;
                Ok(true)
            }
            Err(error) => {
                warn!("exits: EFI variable cache modification could not be armed: {error}");
                // Whatever part of the trap came to be is undone here, so the
                // reply never reaches a portal whose page the tables still
                // speak for.
                self.restore(partition)?;
                Ok(false)
            }
        }
    }

    /// Answers only a write fault into the armed output page.
    ///
    /// Any other fault falls through to the ordinary nested-page-fault path.
    /// The instruction pointer and every string register are deliberately
    /// unchanged: once the source page has been carried and the barrier its
    /// rebinding owes has passed, the processor retries the original copy
    /// with the register state it stopped in.
    pub(crate) fn fault(&mut self, vcpu: &Vcpu, partition: &Partition) -> Option<Flow> {
        let page = self.trap.as_ref()?.page();
        let reported = vcpu.primary_control().exit_info_2;
        if reported < page.as_u64() || reported - page.as_u64() >= chunk::FRAME_SIZE {
            return None;
        }
        // The copy's source is recovered while the page is still trapped,
        // because the copy is authenticated against the interposed region
        // the trap is: once it is gone, a fault on this byte is one no
        // instruction could be found for.
        let source = Self::source(vcpu, partition, page);
        // The trap goes back before anything else, so the resumed copy lands
        // in ordinary memory and the portal is only ever answered about a
        // page it already owns.
        if let Err(error) = self.restore(partition) {
            // Stopping is the one response that keeps trying to restore at a
            // safe point and never lets the copy run on while the output page
            // is still owed to this.
            warn!("exits: EFI variable output page could not be restored: {error}");
            return Some(Flow::Leave);
        }
        match source.and_then(|source| page::replace(partition, source, self.replacement)) {
            Ok(shadow) => self.shadow = Some(shadow),
            Err(error) => {
                warn!("exits: EFI variable cache source could not be modified: {error}");
                if matches!(error, VariableError::Published(_)) {
                    // A backing the tables already take, or the barrier it
                    // owes, is not taken back with the trap: copying on would
                    // read memory whose description is only half published,
                    // so the guest stops rather than run against it.
                    return Some(Flow::Leave);
                }
            }
        }
        Some(Flow::Resume)
    }

    /// Restores the page and answers whether the completed read was good.
    ///
    /// True names an attempt whose source was shadowed, that firmware
    /// reported a successful one-byte copy of, and that both sides of can be
    /// read back. False sends the portal down its failure path. A
    /// restoration that cannot be finished is the error here: the reply that
    /// follows lets the portal free its page, and that must not happen while
    /// the tables still hold it.
    pub(crate) fn complete(
        &mut self,
        partition: &Partition,
        status: u64,
        size: u64,
    ) -> Result<bool, PartitionError> {
        self.restore(partition)?;
        self.phase = Phase::Finished;
        let modified = self.shadow.is_some();
        let readback = if completed(modified, status, size) {
            self.readback(partition)
        } else {
            Ok(None)
        };
        match readback {
            Ok(Some(true)) => Ok(true),
            Ok(readback) => {
                warn!(
                    "exits: EFI variable cache modification failed (status {status:#x}, size \
                     {size}, source remapped {modified}, readback {readback:?})"
                );
                Ok(false)
            }
            Err(error) => {
                warn!("exits: EFI variable result could not be verified: {error}");
                Ok(false)
            }
        }
    }

    /// Releases the temporary output trap when the guest is stopped or reset.
    ///
    /// Source backing is not undone: the carried page belongs to the
    /// partition for as long as the guest runs.
    pub(crate) fn cancel(&mut self, partition: &Partition) -> Result<(), PartitionError> {
        self.restore(partition)?;
        self.phase = Phase::Finished;
        Ok(())
    }

    /// Traps the page only once it has been shown to be the one offered.
    ///
    /// The buffer the copy reaches has to be a whole, aligned, kernel-provided
    /// page whose own translation lands on the page being offered; anything
    /// else is a portal the guest is not, and the arm is refused without
    /// trapping anything.
    fn protect(&mut self, vcpu: &Vcpu, partition: &Partition) -> Result<(), VariableError> {
        let address = vcpu.registers().rcx;
        let page = PhysAddr::try_new(address).map_err(|_| VariableError::Buffer { address })?;
        if cpu::online_count() != 1
            || address == 0
            || !address.is_multiple_of(chunk::FRAME_SIZE)
            || vcpu.primary_save().cpl != 0
        {
            return Err(VariableError::Buffer { address });
        }
        let addressing = Addressing::from_vcpu(vcpu);
        let translated = partition.with_memory(addressing, |guest| {
            guest.translate_access(address, Access::Write)
        })?;
        if translated != page {
            return Err(VariableError::Buffer { address });
        }
        let (trap, owed) = paging::with(|space| partition.trap_page(space, page))??;
        self.buffer = Some(page);
        self.trap = Some(trap);
        if let Err(error) = partition.barrier(owed) {
            self.restore(partition)?;
            return Err(error.into());
        }
        Ok(())
    }

    /// Recovers a direct source for precisely the requested output byte.
    fn source(
        vcpu: &Vcpu,
        partition: &Partition,
        page: PhysAddr,
    ) -> Result<PhysAddr, VariableError> {
        // The fault has to name this exact byte, not merely a byte of this
        // page: only the resumed copy is one byte long.
        if vcpu.primary_control().exit_info_2 != page.as_u64() {
            return Err(VariableError::Buffer {
                address: vcpu.primary_control().exit_info_2,
            });
        }
        let cause = NestedPageFault::from_bits(vcpu.primary_control().exit_info_1);
        let addressing = Addressing::from_vcpu(vcpu);
        let source = partition.with_memory(addressing, |guest| {
            emulate::copy_source(vcpu, guest, page, cause)
        })?;
        // A source on the trapped page would leave the copy reading back what
        // it has just written, which the readback could not have read as new.
        if source.align_down(chunk::FRAME_SIZE) == page {
            return Err(VariableError::Source { address: source });
        }
        Ok(source)
    }

    /// Whether both sides of the copy read back once firmware has returned.
    ///
    /// The carried page has to still be carried by this operation's frame,
    /// its shadowed byte read as set, and the byte the copy wrote out read
    /// the same — the guest's own answer for the memory it wrote through.
    fn readback(&self, partition: &Partition) -> Result<Option<bool>, MemoryError> {
        match self.buffer.zip(self.shadow.as_ref()) {
            Some((buffer, shadow)) => shadow.verify(partition, buffer).map(Some),
            None => Ok(None),
        }
    }

    /// Gives the trapped page back, and stays owed nothing only at the end.
    ///
    /// The release answers with the barrier it owes, which is paid before the
    /// token is let go: a page given back without it leaves a processor free
    /// to keep acting on the trap's description.
    fn restore(&mut self, partition: &Partition) -> Result<(), PartitionError> {
        let Some(trap) = &self.trap else {
            return Ok(());
        };
        let owed = partition.release_page(trap)?;
        partition.barrier(owed)?;
        self.trap = None;
        Ok(())
    }
}

/// A successful cache write is not enough without a successful one-byte read.
const fn completed(modified: bool, status: u64, size: u64) -> bool {
    modified && status == 0 && size == 1
}

/// Why the one-shot copy could not safely replace a byte.
#[derive(Debug, Error)]
enum VariableError {
    /// The portal did not supply a dedicated identity-mapped page.
    #[error("invalid EFI variable output buffer {address:#x}")]
    Buffer { address: u64 },
    /// The recovered source is not ordinary writable guest RAM.
    #[error("EFI variable source {address:#x} is not a distinct writable RAM byte")]
    Source { address: PhysAddr },
    /// The instruction does not identify a direct byte-copy source.
    #[error(transparent)]
    Instruction(#[from] emulate::EmulateError),
    /// The source or output page cannot be reached.
    #[error(transparent)]
    Memory(#[from] MemoryError),
    /// The host cannot access its frame allocator.
    #[error(transparent)]
    Paging(#[from] paging::PagingError),
    /// The output page could not be trapped or restored.
    #[error(transparent)]
    Partition(#[from] PartitionError),
    /// NPT may already name the new frame, so execution must not continue.
    #[error("EFI variable source remap could not be completed safely: {0}")]
    Published(PartitionError),
}

#[cfg(test)]
mod tests {
    //! Firmware completion must not turn a failed or partial read into success.

    use super::{Variable, completed};

    #[test]
    fn only_a_modified_successful_one_byte_read_succeeds() {
        for modified in [false, true] {
            for status in [0, 1, 1_u64 << 63, (1_u64 << 63) | 0x0e] {
                for size in [0, 1, 2, 4096, u64::MAX] {
                    assert_eq!(
                        completed(modified, status, size),
                        modified && status == 0 && size == 1
                    );
                }
            }
        }
    }

    #[test]
    fn a_new_attempt_is_neither_running_nor_modified() {
        let variable = Variable::new(1);
        assert!(variable.ready());
        assert!(!variable.running());
        assert!(variable.shadow.is_none());
        assert!(variable.buffer.is_none());
        assert!(variable.trap.is_none());
    }
}
