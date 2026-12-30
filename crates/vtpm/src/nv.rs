//! The hypervisor's side of the TPM's NV memory: the block the TPM keeps its
//! state in, which the hypervisor reads out to save and writes back to restore
//! across a power cycle.
//!
//! The block is the enclave's `.tpmnv` section, loaded into one run of frames
//! the hypervisor reaches through the window over them. Reading and writing it
//! is done only while the guest is not running — before it is powered on, for a
//! block written back, and between its command slices, for a block read out —
//! so a plain copy needs no more than the window reaching every byte.

use paging::{DirectMap, as_usize};
use tpm_guest::image;
use x86_64::{PhysAddr, VirtAddr};

use crate::VtpmError;

/// How many bytes the block is: the `.tpmnv` section's size, which is the
/// TPM's `NV_MEMORY_SIZE`.
pub(crate) const SIZE: usize = as_usize(image::NV.size);

/// The block the hypercall carries whole is held to the same size, so the two
/// sides of [`Command::VTPM_NV_READ`](hypercall::Command::VTPM_NV_READ) agree.
const _: () = assert!(
    SIZE == hypercall::VTPM_NV_BYTES,
    "the TPM's NV memory is not the size the hypercall carries"
);

/// The block of NV memory, where the window reaches it.
#[derive(Debug)]
pub(crate) struct Nv {
    /// Where its first byte is in the window.
    base: VirtAddr,
}

impl Nv {
    /// The block whose run of frames begins at `phys`.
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

    /// Copies the block out into `into`, which must be [`SIZE`] bytes. Answers
    /// whether it did. Made only while the guest is not running.
    pub(crate) fn export(&self, into: &mut [u8]) -> bool {
        if into.len() != SIZE {
            return false;
        }
        // SAFETY: the block is SIZE bytes from `base`, which the window reaches,
        // as `at` checked; the guest is not running, so nothing writes it while
        // this copy reads it, and `into` is a separate buffer of the same size.
        unsafe {
            core::ptr::copy_nonoverlapping(self.base.as_ptr::<u8>(), into.as_mut_ptr(), SIZE);
        }
        true
    }

    /// Writes `block`, which must be [`SIZE`] bytes, into the TPM's NV memory.
    /// Answers whether it did. Made only while the guest is not running.
    pub(crate) fn import(&self, block: &[u8]) -> bool {
        if block.len() != SIZE {
            return false;
        }
        // SAFETY: as `export`, with the copy the other way: the window reaches
        // the SIZE bytes at `base`, the guest is not running, and `block` is a
        // separate buffer of the same size.
        unsafe {
            core::ptr::copy_nonoverlapping(block.as_ptr(), self.base.as_mut_ptr::<u8>(), SIZE);
        }
        true
    }
}
