//! Where the TPM is presented: at the addresses the machine's own TPM is at,
//! as firmware described it.
//!
//! The operating system finds the TPM through firmware's tables, which give
//! the control area, and through the control area, which gives the buffers —
//! and it checks the buffers against the resources firmware gave the TPM's
//! device. So the TPM presented in the machine's TPM's place is at exactly
//! those addresses, and every page of them is taken: the locality pages where
//! the TPM is laid out as the profile lays it out, which leaves none of the
//! machine's TPM reachable through any locality, or otherwise the pages
//! holding the control area; and every page either buffer spans.
//!
//! What changes is how large the buffers are said to be: no larger than the
//! TPM presented takes, and a whole number of words, which is how they are
//! read and written. They stay where they are.

use alloc::vec::Vec;

use paging::{as_usize, chunk::FRAME_SIZE};
use thiserror::Error;
use tpm::{
    Extent, Layout,
    regs::{CONTROL_BYTES, CONTROL_IN_PAGE, LOCALITIES, LOCALITY_PAGE},
};
use tpm_guest::layout;
use x86_64::PhysAddr;

/// The interface's place: the pages it occupies and the buffers it offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// Every page it occupies, lowest first, each once.
    pages: Vec<PhysAddr>,
    /// Locality 0's page, where the TPM has localities.
    localities: Option<PhysAddr>,
    /// The control area.
    control: PhysAddr,
    /// The command buffer, as large as it is said to be.
    command: Extent,
    /// The response buffer, as large as it is said to be.
    response: Extent,
}

/// Why the machine's TPM cannot be presented where it is.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum GeometryError {
    /// A buffer or the control area is not on a word boundary.
    #[error("the tpm's interface has a part at {at:#x} that is not four-byte aligned")]
    Misaligned {
        /// Where it is.
        at: u64,
    },
    /// A buffer cannot hold even a response that says the command failed.
    #[error("the tpm's buffer at {at:#x} holds only {size} bytes")]
    Small {
        /// Where it is.
        at: u64,
        /// How many bytes it would be said to hold.
        size: u32,
    },
    /// A buffer runs past the end of the physical address space.
    #[error("the tpm's interface has a part at {at:#x} that runs past the address space")]
    Unaddressable {
        /// Where it begins.
        at: u64,
    },
    /// A buffer overlaps the registers.
    #[error("the tpm's buffer at {at:#x} overlaps its registers")]
    Overlaps {
        /// Where the buffer begins.
        at: u64,
    },
}

impl Geometry {
    /// The place of the TPM laid out as `layout`.
    ///
    /// # Errors
    ///
    /// [`GeometryError::Misaligned`] for a control area or buffer off a word
    /// boundary, [`GeometryError::Small`] for a buffer that cannot hold a
    /// failure's response, [`GeometryError::Unaddressable`] for one past the
    /// address space, or [`GeometryError::Overlaps`] for one over the
    /// registers.
    pub fn of(layout: &Layout) -> Result<Self, GeometryError> {
        let control = layout.control;
        aligned(control)?;
        let command = offered(layout.command, const { as_u32(layout::LARGEST_COMMAND) })?;
        let response = offered(layout.response, const { as_u32(layout::LARGEST_RESPONSE) })?;
        let localities = layout.localities.then(|| control - CONTROL_IN_PAGE);
        let registers = match localities {
            Some(first) => (first, LOCALITIES * LOCALITY_PAGE),
            None => (control, CONTROL_BYTES),
        };
        // The registers of one locality's page, which is where a buffer may
        // not be: the others' are never read for a buffer.
        let live = match localities {
            Some(first) => (first, CONTROL_IN_PAGE + CONTROL_BYTES),
            None => registers,
        };
        for buffer in [command, response] {
            if overlap(live, span(buffer)) {
                return Err(GeometryError::Overlaps {
                    at: buffer.at.as_u64(),
                });
            }
        }
        let mut pages: Vec<PhysAddr> = [registers, span(command), span(response)]
            .into_iter()
            .flat_map(|(at, bytes)| {
                let first = at.align_down(FRAME_SIZE).as_u64();
                (first..at.as_u64() + bytes)
                    .step_by(as_usize(FRAME_SIZE))
                    .map(PhysAddr::new_truncate)
            })
            .collect();
        pages.sort_unstable();
        pages.dedup();
        Ok(Self {
            pages,
            localities,
            control,
            command,
            response,
        })
    }

    /// Every page the interface occupies, lowest first, each once.
    #[must_use]
    pub fn pages(&self) -> &[PhysAddr] {
        &self.pages
    }

    /// Locality 0's page, where the TPM has localities; the others follow it,
    /// a page each.
    #[must_use]
    pub const fn localities(&self) -> Option<PhysAddr> {
        self.localities
    }

    /// The control area.
    #[must_use]
    pub const fn control(&self) -> PhysAddr {
        self.control
    }

    /// The command buffer, as large as it is said to be.
    #[must_use]
    pub const fn command(&self) -> Extent {
        self.command
    }

    /// The response buffer, as large as it is said to be.
    #[must_use]
    pub const fn response(&self) -> Extent {
        self.response
    }

    /// Which of the pages `gpa` is in, and how far into it, or `None` if it is
    /// in none of them.
    #[must_use]
    pub fn place(&self, gpa: PhysAddr) -> Option<(usize, usize)> {
        let page = self.pages.binary_search(&gpa.align_down(FRAME_SIZE)).ok()?;
        Some((page, as_usize(gpa.as_u64() % FRAME_SIZE)))
    }

    /// Where `gpa` is in the window the TPM's guest reaches the pages
    /// through, where they are one after the other in the order of
    /// [`Geometry::pages`].
    #[must_use]
    pub fn in_window(&self, gpa: PhysAddr) -> Option<u32> {
        let (page, offset) = self.place(gpa)?;
        u32::try_from(page * as_usize(FRAME_SIZE) + offset).ok()
    }
}

/// How many pages the TPM's guest reaches the interface through.
pub const WINDOW_PAGES: usize = as_usize(layout::CRB_WINDOW.size / FRAME_SIZE);

/// Bytes of the smallest buffer offered: a response that says the command
/// failed, in whole words.
const SMALLEST: u32 = 12;

/// The buffer `physical` as it is offered: at the same place, no larger than
/// `largest` and a whole number of words.
fn offered(physical: Extent, largest: u32) -> Result<Extent, GeometryError> {
    aligned(physical.at)?;
    let size = physical.size.min(largest) & !3;
    if size < SMALLEST {
        return Err(GeometryError::Small {
            at: physical.at.as_u64(),
            size,
        });
    }
    if PhysAddr::try_new(physical.at.as_u64() + u64::from(size)).is_err() {
        return Err(GeometryError::Unaddressable {
            at: physical.at.as_u64(),
        });
    }
    Ok(Extent {
        at: physical.at,
        size,
    })
}

/// Fails unless `at` is on a word boundary.
const fn aligned(at: PhysAddr) -> Result<(), GeometryError> {
    if at.as_u64().is_multiple_of(4) {
        Ok(())
    } else {
        Err(GeometryError::Misaligned { at: at.as_u64() })
    }
}

/// A buffer as where it begins and how many bytes it spans.
fn span(buffer: Extent) -> (PhysAddr, u64) {
    (buffer.at, u64::from(buffer.size))
}

/// Whether two spans share a byte.
fn overlap((first, bytes): (PhysAddr, u64), (other, other_bytes): (PhysAddr, u64)) -> bool {
    first.as_u64() < other.as_u64() + other_bytes && other.as_u64() < first.as_u64() + bytes
}

/// The most pages a buffer no larger than the TPM takes can span: as many as
/// it fills, and one more where it does not begin on a page.
const BUFFER_PAGES: u64 = {
    let largest = if layout::LARGEST_COMMAND > layout::LARGEST_RESPONSE {
        layout::LARGEST_COMMAND
    } else {
        layout::LARGEST_RESPONSE
    };
    (largest as u64).div_ceil(FRAME_SIZE) + 1
};

const _: () = assert!(
    LOCALITIES + 2 * BUFFER_PAGES <= WINDOW_PAGES as u64
        && CONTROL_BYTES <= LOCALITIES * LOCALITY_PAGE,
    "every page the interface can span fits the window the TPM's guest reaches it through"
);

/// A size of the layout's, which is a buffer's, as the registers hold one.
const fn as_u32(size: usize) -> u32 {
    assert!(
        size <= u32::MAX as usize,
        "a buffer's size fits its register"
    );
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the assertion above caught every size too wide"
    )]
    let size = size as u32;
    size
}

#[cfg(test)]
mod tests {
    //! The two layouts firmware describes, and the ones that cannot be
    //! presented.

    use super::*;

    /// A buffer.
    fn extent(at: u64, size: u32) -> Extent {
        Extent {
            at: PhysAddr::new(at),
            size,
        }
    }

    /// The layout of a TPM as the profile lays it out: QEMU's, with one
    /// buffer for both directions after the registers of locality 0.
    fn profile() -> Layout {
        Layout {
            control: PhysAddr::new(0xFED4_0040),
            localities: true,
            command: extent(0xFED4_0080, 0xF80),
            response: extent(0xFED4_0080, 0xF80),
        }
    }

    /// The layout of a firmware TPM: a control area alone, and its buffers on
    /// pages of their own.
    fn firmware() -> Layout {
        Layout {
            control: PhysAddr::new(0x7EF3_D000),
            localities: false,
            command: extent(0x7EF3_E000, 0x1000),
            response: extent(0x7EF3_F000, 0x1000),
        }
    }

    #[test]
    fn a_profile_tpm_takes_every_locality_page() {
        let geometry = Geometry::of(&profile()).expect("presentable");
        let pages: Vec<u64> = geometry.pages().iter().map(|page| page.as_u64()).collect();
        assert_eq!(
            pages,
            [
                0xFED4_0000,
                0xFED4_1000,
                0xFED4_2000,
                0xFED4_3000,
                0xFED4_4000
            ]
        );
        assert_eq!(geometry.localities(), Some(PhysAddr::new(0xFED4_0000)));
        assert_eq!(geometry.command(), extent(0xFED4_0080, 0xF80));
        assert_eq!(
            geometry.in_window(PhysAddr::new(0xFED4_004C)),
            Some(0x4C),
            "the start register"
        );
        assert_eq!(geometry.in_window(PhysAddr::new(0xFED4_0080)), Some(0x80));
        assert_eq!(geometry.in_window(PhysAddr::new(0xFED4_5000)), None);
    }

    #[test]
    fn a_firmware_tpm_takes_its_control_area_and_buffers_and_is_offered_no_more_than_it_takes() {
        let geometry = Geometry::of(&firmware()).expect("presentable");
        let pages: Vec<u64> = geometry.pages().iter().map(|page| page.as_u64()).collect();
        assert_eq!(pages, [0x7EF3_D000, 0x7EF3_E000, 0x7EF3_F000]);
        assert_eq!(geometry.localities(), None);
        assert_eq!(
            geometry.response(),
            extent(0x7EF3_F000, 0xF80),
            "at the same place, no larger than the TPM answers"
        );
        assert_eq!(
            geometry.in_window(PhysAddr::new(0x7EF3_F000)),
            Some(0x2000),
            "the third page of the window"
        );
        assert_eq!(geometry.place(PhysAddr::new(0x7EF3_D00C)), Some((0, 0xC)));
    }

    #[test]
    fn a_buffer_across_pages_takes_each_of_them() {
        let mut layout = firmware();
        layout.command = extent(0x7EF3_E800, 0x1000);
        let geometry = Geometry::of(&layout).expect("presentable");
        assert_eq!(geometry.pages().len(), 3, "the buffers' pages meet");
        layout.command = extent(0x8000_0800, 0x1000);
        let geometry = Geometry::of(&layout).expect("presentable");
        assert_eq!(
            geometry.pages().len(),
            4,
            "the command buffer's two, as large as it is offered"
        );
        assert_eq!(geometry.command().size, 0xF80);
    }

    #[test]
    fn what_cannot_be_presented_is_refused() {
        let mut layout = firmware();
        layout.response = extent(0x7EF3_F002, 0x1000);
        assert_eq!(
            Geometry::of(&layout),
            Err(GeometryError::Misaligned { at: 0x7EF3_F002 })
        );
        let mut layout = firmware();
        layout.command = extent(0x7EF3_E000, 10);
        assert_eq!(
            Geometry::of(&layout),
            Err(GeometryError::Small {
                at: 0x7EF3_E000,
                size: 8
            }),
            "a buffer offered in whole words"
        );
        let mut layout = firmware();
        layout.command = extent(0x7EF3_D020, 0x100);
        assert_eq!(
            Geometry::of(&layout),
            Err(GeometryError::Overlaps { at: 0x7EF3_D020 })
        );
        let mut layout = profile();
        layout.response = extent(0xFED4_0060, 0xF80);
        assert_eq!(
            Geometry::of(&layout),
            Err(GeometryError::Overlaps { at: 0xFED4_0060 })
        );
        let mut layout = firmware();
        layout.command = extent(0x000F_FFFF_FFFF_F800, 0xF80);
        assert_eq!(
            Geometry::of(&layout),
            Err(GeometryError::Unaddressable {
                at: 0x000F_FFFF_FFFF_F800
            })
        );
    }

    #[test]
    fn a_profile_tpm_with_its_buffers_elsewhere_takes_their_pages_too() {
        let mut layout = profile();
        layout.command = extent(0x1_0000_0800, 0xF80);
        layout.response = extent(0x2_0000_0000, 0xF80);
        let geometry = Geometry::of(&layout).expect("presentable");
        assert_eq!(geometry.pages().len(), 8);
        assert_eq!(
            geometry.in_window(PhysAddr::new(0x2_0000_0000)),
            Some(0x7000),
            "after the localities and the command buffer's two pages"
        );
    }
}
