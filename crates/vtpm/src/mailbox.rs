//! The hypervisor's side of the mailbox the TPM's guest is talked to through.
//!
//! The mailbox is memory of the guest's own, which the hypervisor reaches
//! through the window over its frames. Its fields are where the layout the
//! image was built with puts them, and every one the guest writes is read as
//! the guest left it and trusted no further than that: the guest's input comes
//! from the guest the hypervisor runs for the machine, so what the TPM writes
//! back is bounded before it is used.

use core::{
    slice,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

use log::info;
use paging::{DirectMap, as_usize};
use tpm_guest::layout::{self, mailbox, request};
use x86_64::{PhysAddr, VirtAddr};

use crate::VtpmError;

/// The mailbox, where the window reaches it.
#[derive(Debug)]
pub(crate) struct Mailbox {
    /// Where its first byte is in the window.
    base: VirtAddr,
}

impl Mailbox {
    /// The mailbox whose frames begin at `phys`.
    ///
    /// # Errors
    ///
    /// [`VtpmError::Unreachable`] if the window does not reach all of it.
    pub(crate) fn at(window: DirectMap, phys: PhysAddr) -> Result<Self, VtpmError> {
        let base = window
            .ptr::<[u8; SIZE]>(phys)
            .map_err(|_| VtpmError::Unreachable {
                phys: phys.as_u64(),
            })?;
        Ok(Self {
            base: VirtAddr::from_ptr(base.as_ptr()),
        })
    }

    /// Asks the guest to power its TPM on, keeping its time by a counter of
    /// `ticks_per_second`, and answers the request's sequence. With `restore`,
    /// the TPM resumes from the block of NV memory the hypervisor has written
    /// back; without it, the TPM is manufactured afresh.
    ///
    /// Made only while the guest is not running, as every request is.
    pub(crate) fn init(&self, ticks_per_second: u64, restore: bool) -> u32 {
        self.field::<AtomicU32, { mailbox::REQUEST }>()
            .store(request::INIT, Ordering::Relaxed);
        self.field::<AtomicU64, { mailbox::TICKS_PER_SECOND }>()
            .store(ticks_per_second, Ordering::Relaxed);
        self.field::<AtomicU32, { mailbox::INPUT_SIZE }>()
            .store(0, Ordering::Relaxed);
        self.field::<AtomicU32, { mailbox::RESTORE }>()
            .store(u32::from(restore), Ordering::Relaxed);
        self.post()
    }

    /// Asks the guest for `request`, one of [`request`]'s other than `INIT`
    /// and `EXECUTE`, on `input`, and answers the request's sequence.
    ///
    /// Made only while the guest is not running, as every request is.
    ///
    /// # Errors
    ///
    /// [`VtpmError::TooLarge`] if `input` does not fit the mailbox, which
    /// leaves the mailbox as it was.
    /// # Safety
    ///
    /// The caller must guarantee exclusive access to the mailbox input region
    /// (no concurrent host caller and the enclave guest is not running).
    pub(crate) unsafe fn request(&self, request: u32, input: &[u8]) -> Result<u32, VtpmError> {
        // SAFETY: the caller guarantees exclusive access to the mailbox input
        // region while the enclave is stopped.
        let size = unsafe {
            self.fill(|room| {
                let into = room.get_mut(..input.len())?;
                into.copy_from_slice(input);
                Some(input.len())
            })
        };
        let size = size.ok_or(VtpmError::TooLarge { bytes: input.len() })?;
        self.field::<AtomicU32, { mailbox::REQUEST }>()
            .store(request, Ordering::Relaxed);
        self.field::<AtomicU32, { mailbox::INPUT_SIZE }>()
            .store(size, Ordering::Relaxed);
        Ok(self.post())
    }

    /// Asks the guest to run a command, which `command` writes into the room
    /// it is given and answers the length of, and to answer it into the
    /// window at `target`. Answers the request's sequence.
    ///
    /// Made only while the guest is not running, as every request is.
    /// # Safety
    ///
    /// The caller must guarantee exclusive access to the mailbox input region
    /// (no concurrent host caller and the enclave guest is not running).
    pub(crate) unsafe fn execute(
        &self,
        command: impl FnOnce(&mut [u8]) -> usize,
        target: Target,
    ) -> u32 {
        // SAFETY: the caller guarantees exclusive access to the mailbox input
        // region while the enclave is stopped.
        let size = unsafe { self.fill(|room| Some(command(room).min(room.len()))) };
        self.field::<AtomicU32, { mailbox::REQUEST }>()
            .store(request::EXECUTE, Ordering::Relaxed);
        self.field::<AtomicU32, { mailbox::INPUT_SIZE }>()
            .store(size.unwrap_or_default(), Ordering::Relaxed);
        self.field::<AtomicU32, { mailbox::RESPONSE_OFFSET }>()
            .store(target.response, Ordering::Relaxed);
        self.field::<AtomicU32, { mailbox::RESPONSE_CAPACITY }>()
            .store(target.capacity, Ordering::Relaxed);
        self.field::<AtomicU32, { mailbox::START_OFFSET }>()
            .store(target.start, Ordering::Relaxed);
        self.post()
    }

    /// Asks the guest to stop the command it is running, or, with `false`,
    /// takes the request back before the next command.
    pub(crate) fn cancel(&self, cancel: bool) {
        self.field::<AtomicU32, { mailbox::CANCEL }>()
            .store(u32::from(cancel), Ordering::Release);
    }

    /// What came of the request of `sequence`, the TPM's response code for it,
    /// or `None` if the guest has not answered it.
    pub(crate) fn answer(&self, sequence: u32) -> Option<u32> {
        (self
            .field::<AtomicU32, { mailbox::STATUS_SEQUENCE }>()
            .load(Ordering::Acquire)
            == sequence)
            .then(|| {
                self.field::<AtomicU32, { mailbox::STATUS }>()
                    .load(Ordering::Relaxed)
            })
    }

    /// The sequence of the last request made, the sequence of the last one
    /// answered, and what came of that one, as they stand.
    pub(crate) fn sequences(&self) -> [u32; 3] {
        [
            self.field::<AtomicU32, { mailbox::REQUEST_SEQUENCE }>()
                .load(Ordering::Relaxed),
            self.field::<AtomicU32, { mailbox::STATUS_SEQUENCE }>()
                .load(Ordering::Acquire),
            self.field::<AtomicU32, { mailbox::STATUS }>()
                .load(Ordering::Relaxed),
        ]
    }

    /// Publishes the request written, and answers its sequence.
    ///
    /// Releasing, so the guest that sees the new sequence sees the rest of the
    /// request too.
    fn post(&self) -> u32 {
        self.field::<AtomicU32, { mailbox::REQUEST_SEQUENCE }>()
            .fetch_add(1, Ordering::Release)
            .wrapping_add(1)
    }

    /// Writes a request's input with `write`, which is handed the whole room
    /// for it and answers how much of it the input is, or `None` if it does
    /// not fit. Answers that, as the mailbox holds it.
    /// # Safety
    ///
    /// The caller must guarantee exclusive access to the mailbox input region
    /// (no concurrent host caller and the enclave guest is not running).
    unsafe fn fill(&self, write: impl FnOnce(&mut [u8]) -> Option<usize>) -> Option<u32> {
        // SAFETY: `at` checked that the window reaches the whole mailbox, which
        // the input lies inside with room for its capacity, and the caller
        // guarantees exclusive access while the guest is not running.
        let room = unsafe {
            slice::from_raw_parts_mut(
                self.base.as_mut_ptr::<u8>().add(mailbox::INPUT),
                mailbox::INPUT_CAPACITY,
            )
        };
        write(room).and_then(|size| u32::try_from(size).ok())
    }

    /// Logs the line the guest handed over with its `LOG` call.
    pub(crate) fn log(&self) {
        let size = self
            .field::<AtomicU32, { mailbox::LOG_SIZE }>()
            .load(Ordering::Relaxed);
        let size = as_usize(size.into()).min(mailbox::LOG_CAPACITY);
        // SAFETY: `at` checked that the window reaches the whole mailbox, which
        // the log lies inside with room for its capacity, and the guest that
        // writes it is stopped on this processor for as long as this runs, so
        // the bytes are not written while they are read.
        let line =
            unsafe { slice::from_raw_parts(self.base.as_ptr::<u8>().add(mailbox::LOG), size) };
        info!("vtpm: {}", line.escape_ascii());
    }

    /// The field at `OFFSET`, as a `T`.
    fn field<T: Field, const OFFSET: usize>(&self) -> &T {
        const {
            assert!(
                OFFSET.is_multiple_of(align_of::<T>()) && OFFSET + size_of::<T>() <= SIZE,
                "a field aligned for its size, inside the mailbox"
            );
        }
        // SAFETY: `at` checked that the window reaches the whole mailbox, and
        // the field is inside it and aligned for its type, as asserted above.
        // A `Field` is valid at every bit pattern and may be shared with the
        // guest that writes the same memory.
        unsafe { &*self.base.as_ptr::<T>().byte_add(OFFSET) }
    }
}

/// Where in the window a command's response goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    /// Where the response buffer begins.
    pub(crate) response: u32,
    /// How many bytes it holds.
    pub(crate) capacity: u32,
    /// Where the register is that the guest clears once the response is
    /// there.
    pub(crate) start: u32,
}

/// What a field of the mailbox is reached as: an atomic, which every bit
/// pattern is a value of and which the guest writing the same memory cannot
/// tear out from under a read.
trait Field {}

impl Field for AtomicU32 {}

impl Field for AtomicU64 {}

/// Bytes in the mailbox.
const SIZE: usize = as_usize(layout::MAILBOX.size);
