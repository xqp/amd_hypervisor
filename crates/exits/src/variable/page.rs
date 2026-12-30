//! Private backing for one bootstrap firmware cache page.
//!
//! Only ordinary identity-backed RAM is copied, while the sole guest processor
//! is stopped. The fresh frame is initialized completely before NPT names it.
//! Once recorded, it remains allocated for the partition's lifetime, even if
//! building the hardware translation or discharging its barrier fails.

use log::warn;
use memory::MemoryError;
use paging::{DirectMap, as_usize, chunk};
use partition::Partition;
use x86_64::{PhysAddr, structures::paging::PhysFrame};

use super::VariableError;

/// The complete contents of the one source page being detached.
type Page = [u8; as_usize(chunk::FRAME_SIZE)];

/// The guest byte and private machine frame whose publication succeeded.
#[derive(Debug)]
pub(super) struct Shadow {
    /// The guest physical byte the faulting copy writes to, on the page being
    /// detached.
    source: PhysAddr,
    /// The frame that page is carried by, the copied contents with the one
    /// byte set.
    frame: PhysAddr,
    /// The value the detached byte was set to, read back to confirm the copy.
    replacement: u8,
}

impl Shadow {
    /// Whether the completed copy provably wrote what was wanted.
    ///
    /// Three facts settle it: the source page is still carried by this
    /// operation's frame, the translation the guest's copy reads its byte
    /// through still leads into it, and both the shadowed byte and the byte
    /// the copy wrote out read back as what was installed. Anything less is
    /// logged here and answered as a failed attempt.
    pub(super) fn verify(
        &self,
        partition: &Partition,
        buffer: PhysAddr,
    ) -> Result<bool, MemoryError> {
        let page = self.source.align_down(chunk::FRAME_SIZE);
        if partition.backing(page) != Some(self.frame) {
            return Ok(false);
        }
        partition.with_physical(|physical| {
            let mut source = [0];
            let mut output = [0];
            let translation = physical.translate(self.source)?;
            if translation.spa != self.frame + (self.source.as_u64() % chunk::FRAME_SIZE) {
                return Ok(false);
            }
            // Both reads run against the guest's translations, so each byte
            // is the one the guest's own copy would have reached.
            physical.read(self.source, &mut source)?;
            physical.read(buffer, &mut output)?;
            let verified = source[0] == self.replacement && output[0] == self.replacement;
            if !verified {
                warn!(
                    "exits: EFI variable readback differs (source {:#x}, output {:#x})",
                    source[0], output[0]
                );
            }
            Ok(verified)
        })
    }
}

/// Copies one page, changes only its source byte and publishes private backing.
///
/// The page is detached whole rather than edited in place, so the readback can
/// never confuse a copy that already ran with one that is about to. The
/// failure modes are deliberately lopsided: a frame that failed before the
/// tables named it is given back, and one the tables already name is kept,
/// with [`super::VariableError::Published`] telling the caller that stopping
/// the guest is the only safe answer.
pub(super) fn replace(
    partition: &Partition,
    source: PhysAddr,
    replacement: u8,
) -> Result<Shadow, VariableError> {
    let page = source.align_down(chunk::FRAME_SIZE);
    if cpu::online_count() != 1 {
        return Err(VariableError::Source { address: source });
    }
    // The source has to be plain, writable memory of the guest's own before a
    // byte of it can be carried. `own` fills an absent page in as a guest's
    // read would, which needs the frame allocator, so every check here runs
    // before the address space below takes its lock — and every later read of
    // the page works from the leaf that fill leaves behind.
    partition.with_physical(|physical| {
        // Something other than the hardware answering for the byte, or a page
        // already carried by someone else's frame, is not this attempt's to
        // detach.
        if physical.region(source).is_some() || partition.backing(source).is_some() {
            return Err(VariableError::Source { address: source });
        }
        if physical.own(page)? != Some(true) {
            return Err(VariableError::Source { address: source });
        }
        // A page the guest's guests read through a watched composed entry is
        // not free to be re-backed out from under either of them.
        let watched = partition
            .composing()
            .map(|composing| composing.leaf(source))
            .transpose()?
            .flatten()
            .is_some_and(|leaf| leaf.tracked);
        if watched {
            return Err(VariableError::Source { address: source });
        }
        Ok(())
    })?;
    let (frame, change) = paging::with(|space| {
        let frame = space.frames().allocate(0)?;
        let address = frame.start_address();
        if let Err(error) = initialize(partition, space.direct_map(), frame, source, replacement) {
            space.frames().release(frame, 0)?;
            return Err(error);
        }
        match partition.back(space, page, address) {
            Ok(change) => Ok((address, change)),
            Err(error) => {
                // Recording precedes the table fill. Reusing an already
                // recorded frame would give a later guest someone else's
                // allocation; retain it and stop instead.
                if partition.backing(page) == Some(address) {
                    return Err(VariableError::Published(error));
                }
                space.frames().release(frame, 0)?;
                Err(error.into())
            }
        }
    })??;
    partition
        .barrier(change)
        .map_err(VariableError::Published)?;
    Ok(Shadow {
        source,
        frame,
        replacement,
    })
}

/// Fills an unpublished frame from guest RAM before changing the one byte.
fn initialize(
    partition: &Partition,
    window: DirectMap,
    frame: PhysFrame,
    source: PhysAddr,
    replacement: u8,
) -> Result<(), VariableError> {
    let mut contents = window.ptr::<Page>(frame.start_address())?;
    // SAFETY: the caller just allocated this complete frame and has not
    // published it to NPT or any other owner. The checked direct-map pointer
    // reaches all its bytes. The validated source is identity-backed guest
    // RAM outside the chunk, so the source cannot alias this exclusive frame.
    let contents = unsafe { contents.as_mut() };
    partition
        .with_physical(|physical| physical.read(source.align_down(chunk::FRAME_SIZE), contents))?;
    patch(contents, source, replacement);
    Ok(())
}

/// The physical address contributes only its in-page byte offset.
fn patch(contents: &mut Page, source: PhysAddr, replacement: u8) {
    let offset = as_usize(source.as_u64() % chunk::FRAME_SIZE);
    contents[offset] = replacement;
}

#[cfg(test)]
mod tests {
    //! Byte replacement preserves every neighbor, including page-edge cases.

    use paging::{as_usize, chunk};
    use x86_64::PhysAddr;

    use super::{Page, patch};

    /// A nonzero, non-default byte so the test proves the argument is used.
    const REPLACEMENT: u8 = 0xA5;

    #[test]
    fn only_the_addressed_byte_changes_and_the_original_snapshot_is_untouched() {
        let mut original: Page = [0; as_usize(chunk::FRAME_SIZE)];
        let mut pattern = 0_u8;
        for byte in &mut original {
            *byte = pattern;
            pattern = pattern.wrapping_add(1);
        }
        for offset in [0, 1, chunk::FRAME_SIZE / 2, chunk::FRAME_SIZE - 1] {
            let mut shadow = original;
            let source = PhysAddr::new(chunk::CHUNK_SIZE + offset);
            patch(&mut shadow, source, REPLACEMENT);
            for (index, (&before, &after)) in original.iter().zip(&shadow).enumerate() {
                assert_eq!(
                    after,
                    if index == as_usize(offset) {
                        REPLACEMENT
                    } else {
                        before
                    }
                );
            }
        }
    }
}
