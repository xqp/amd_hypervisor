//! The TPM's guest in memory: its paging, its mailbox, its stack and its
//! image, each in frames of the chunk, and the nested tables that are the whole
//! of what it can reach.
//!
//! Every piece is at the address the image was built for, the same physical
//! and virtual, because the guest's own paging maps its first gigabyte as
//! itself. What the guest may do with each page is the nested tables' to say,
//! page by page — code run and not written, constants only read, data and
//! stack written and not run — and a page they do not describe is not there:
//! the gaps between the pieces, the image's headers, the window that holds
//! nothing yet. So a stack that runs over, a pointer that strays and code the
//! guest's input has steered somewhere it should not go all stop at their
//! first access, and nothing the guest does can widen what it reaches,
//! because the tables that say so are out of its reach.
//!
//! The window is the one piece not loaded with the rest: its pages are the
//! interface the guest the hypervisor runs for the machine drives the TPM
//! through, which exist only once that interface is presented, and are
//! described then ([`Memory::window`]).
//!
//! The frames are taken once, here, and never given back: the guest exists
//! for as long as the machine does. The chunk hands them out zeroed, which is
//! the image's uninitialized data and everything else that starts empty.

use npt::{Access, Fixed};
use paging::{DirectMap, Frames, as_usize, chunk::FRAME_SIZE};
use processor::Features;
use tpm_guest::{Region, Section, image, layout};
use x86_64::{PhysAddr, structures::paging::PageTableFlags};

use crate::VtpmError;

/// The TPM's guest's memory, loaded.
#[derive(Debug)]
pub struct Memory {
    /// The nested tables describing it.
    tables: Fixed,
    /// Where the mailbox's frames begin, its pages one after the other.
    mailbox: PhysAddr,
    /// Where the TPM's NV memory begins: the `.tpmnv` section's frames, one
    /// run, so the hypervisor reaches the block as a whole to save and restore
    /// it.
    nv: PhysAddr,
}

impl Memory {
    /// Takes frames for every piece of the guest's memory, fills them with
    /// what the guest starts with, and describes each to the nested tables as
    /// what the guest may do there.
    ///
    /// # Errors
    ///
    /// [`VtpmError::NoGibPages`] on a processor the guest's own paging cannot
    /// be built for, [`VtpmError::OutOfFrames`] if the chunk cannot spare the
    /// frames, [`VtpmError::Unreachable`] if the window does not reach one, or
    /// [`VtpmError::Npt`] if the nested tables cannot be built.
    ///
    /// # Panics
    ///
    /// If the image has no `.tpmnv` section for the TPM's NV memory, which the
    /// build always emits, so this cannot happen for an image this is built
    /// with.
    pub fn load(frames: &mut Frames, window: DirectMap) -> Result<Self, VtpmError> {
        if !processor::features().contains(Features::GIB_PAGES) {
            return Err(VtpmError::NoGibPages);
        }
        let mut tables = Fixed::create(frames, window)?;
        run(frames, window, &mut tables, &PAGING)?;
        let mailbox = run(frames, window, &mut tables, &MAILBOX)?;
        run(frames, window, &mut tables, &STACK)?;
        // Every section is loaded into frames taken a page at a time, except
        // the TPM's NV memory, which is loaded into one run so the hypervisor
        // reaches the whole block through the window to save and restore it.
        let mut nv = None;
        for raw in &image::SECTIONS {
            let piece = section(raw);
            if raw.address == image::NV.base {
                nv = Some(run(frames, window, &mut tables, &piece)?);
            } else {
                pages(frames, window, &mut tables, &piece)?;
            }
        }
        let nv = nv.expect("the image has a .tpmnv section for the TPM's NV memory");
        Ok(Self {
            tables,
            mailbox,
            nv,
        })
    }

    /// Describes `pages` as the window's, one after the other from its first
    /// page, written as data.
    ///
    /// Once, while the guest is not running: the window's pages are described
    /// nowhere until then, and a description added to nested tables needs no
    /// processor to forget anything.
    ///
    /// # Errors
    ///
    /// [`VtpmError::WindowFull`] if there are more pages than the window
    /// holds, which describes none of them, or [`VtpmError::Npt`] if a page
    /// cannot be described.
    pub fn window(&mut self, frames: &mut Frames, pages: &[PhysAddr]) -> Result<(), VtpmError> {
        let window = layout::CRB_WINDOW;
        if pages.len() > as_usize(window.size / FRAME_SIZE) {
            return Err(VtpmError::WindowFull { pages: pages.len() });
        }
        for (address, frame) in (window.base..).step_by(PAGE).zip(pages) {
            self.tables
                .map(frames, PhysAddr::new(address), *frame, Access::WRITE)?;
        }
        Ok(())
    }

    /// The value the guest's control block names its nested tables by.
    #[must_use]
    pub const fn nested_cr3(&self) -> PhysAddr {
        self.tables.root()
    }

    /// Where the mailbox's frames begin: [`layout::MAILBOX`]'s pages, one
    /// after the other.
    #[must_use]
    pub const fn mailbox(&self) -> PhysAddr {
        self.mailbox
    }

    /// Where the TPM's NV memory begins: the `.tpmnv` section's frames, one
    /// run, which the hypervisor reads out to save and writes back to restore.
    #[must_use]
    pub const fn nv(&self) -> PhysAddr {
        self.nv
    }

    /// The value the guest's `CR3` holds: where its own paging's top table is.
    #[must_use]
    pub const fn cr3() -> u64 {
        layout::PAGING.base
    }
}

/// What one piece of the guest's memory starts out holding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Contents {
    /// Zeroes.
    Zeroed,
    /// The guest's own paging: the top table naming the next, which maps the
    /// first gigabyte as itself.
    Paging,
    /// These bytes, and zeroes after them.
    Bytes(&'static [u8]),
}

/// One piece of the guest's memory.
#[derive(Clone, Copy, Debug)]
struct Piece {
    /// Where it is and how large.
    region: Region,
    /// What the guest may do there besides read.
    access: Access,
    /// What it starts out holding.
    contents: Contents,
}

/// The guest's own paging. Written as well as read: the processor walking it
/// sets its accessed and dirty bits, and the nested tables take that walk for
/// a write.
const PAGING: Piece = Piece {
    region: layout::PAGING,
    access: Access::WRITE,
    contents: Contents::Paging,
};

/// The mailbox, which the hypervisor reads and writes too.
const MAILBOX: Piece = Piece {
    region: layout::MAILBOX,
    access: Access::WRITE,
    contents: Contents::Zeroed,
};

/// The stack.
const STACK: Piece = Piece {
    region: layout::STACK,
    access: Access::WRITE,
    contents: Contents::Zeroed,
};

/// The piece an image section is.
fn section(section: &Section) -> Piece {
    Piece {
        region: Region {
            base: section.address,
            size: section.size,
        },
        access: match section.access {
            tpm_guest::Access::Execute => Access::EXECUTE,
            tpm_guest::Access::Read => Access::empty(),
            tpm_guest::Access::Write => Access::WRITE,
        },
        contents: Contents::Bytes(section.bytes),
    }
}

/// Loads one of the pieces at a fixed place into frames that are one run, for
/// the hypervisor to reach as a whole as well as the guest, and answers where
/// the run begins.
///
/// Such a piece is a power of two of pages, which is what the chunk hands out
/// in one run.
fn run(
    frames: &mut Frames,
    window: DirectMap,
    tables: &mut Fixed,
    piece: &Piece,
) -> Result<PhysAddr, VtpmError> {
    let pages = piece.region.size / FRAME_SIZE;
    let base = allocate(frames, pages.trailing_zeros())?;
    for offset in (0..pages).map(|page| page * FRAME_SIZE) {
        place(frames, window, tables, piece, offset, base + offset)?;
    }
    Ok(base)
}

/// Loads a piece into frames taken a page at a time.
fn pages(
    frames: &mut Frames,
    window: DirectMap,
    tables: &mut Fixed,
    piece: &Piece,
) -> Result<(), VtpmError> {
    let pages = piece.region.size.div_ceil(FRAME_SIZE);
    for offset in (0..pages).map(|page| page * FRAME_SIZE) {
        let frame = allocate(frames, 0)?;
        place(frames, window, tables, piece, offset, frame)?;
    }
    Ok(())
}

/// Fills `frame` with what the piece holds at `offset` into it, and describes
/// it as the piece's page there.
fn place(
    frames: &mut Frames,
    window: DirectMap,
    tables: &mut Fixed,
    piece: &Piece,
    offset: u64,
    frame: PhysAddr,
) -> Result<(), VtpmError> {
    fill(window, frame, piece.contents, offset)?;
    tables.map(
        frames,
        PhysAddr::new(piece.region.base + offset),
        frame,
        piece.access,
    )?;
    Ok(())
}

/// `1 << order` zeroed frames in one run.
fn allocate(frames: &mut Frames, order: u32) -> Result<PhysAddr, VtpmError> {
    Ok(frames
        .allocate(as_usize(order.into()))
        .map_err(|_| VtpmError::OutOfFrames)?
        .start_address())
}

/// Writes into the zeroed `frame` what a piece holding `contents` starts out
/// holding at `offset` into it.
fn fill(
    window: DirectMap,
    frame: PhysAddr,
    contents: Contents,
    offset: u64,
) -> Result<(), VtpmError> {
    let page = window
        .ptr::<[u8; PAGE]>(frame)
        .map_err(|_| VtpmError::Unreachable {
            phys: frame.as_u64(),
        })?;
    // SAFETY: the window reaches the whole frame, as `ptr` checked, and the
    // frame was just taken from the chunk for this page alone, so nothing else
    // reads or writes it while this reference lives.
    let page = unsafe { &mut *page.as_ptr() };
    match contents {
        Contents::Zeroed => {}
        Contents::Paging => {
            let entry = paging_entry(offset).to_le_bytes();
            page[..entry.len()].copy_from_slice(&entry);
        }
        Contents::Bytes(bytes) => {
            let here = bytes.get(as_usize(offset)..).unwrap_or_default();
            let here = &here[..here.len().min(PAGE)];
            page[..here.len()].copy_from_slice(here);
        }
    }
    Ok(())
}

/// Bytes in a page, as a length.
const PAGE: usize = as_usize(FRAME_SIZE);

/// The first entry of the guest's paging table at `offset` into the paging,
/// which is the only entry either of its tables has.
///
/// The top table's names the next table, and the next table's maps the first
/// gigabyte as itself, write-back. Both are marked accessed and the gigabyte
/// dirty, so the processor never has to write the tables back as it walks
/// them. Neither denies anything: what the guest may do is the nested tables'
/// to say.
fn paging_entry(offset: u64) -> u64 {
    if offset == 0 {
        (layout::PAGING.base + FRAME_SIZE) | TABLE.union(PageTableFlags::ACCESSED).bits()
    } else {
        TABLE
            .union(PageTableFlags::HUGE_PAGE)
            .union(PageTableFlags::ACCESSED)
            .union(PageTableFlags::DIRTY)
            .bits()
    }
}

/// What both entries of the guest's paging permit.
const TABLE: PageTableFlags = PageTableFlags::PRESENT.union(PageTableFlags::WRITABLE);

const _: () = {
    let mut index = 0;
    let runs = [PAGING, MAILBOX, STACK];
    while index < runs.len() {
        let region = runs[index].region;
        assert!(
            region.base.is_multiple_of(FRAME_SIZE)
                && region.size.is_multiple_of(FRAME_SIZE)
                && (region.size / FRAME_SIZE).is_power_of_two(),
            "a piece in one run is a power of two of whole pages"
        );
        index += 1;
    }
};
const _: () = assert!(
    layout::PAGING.size == 2 * FRAME_SIZE,
    "the guest's paging is two tables, the top one and the one it names"
);
const _: () = assert!(
    layout::MAPPED_END == 1 << 30,
    "the guest's paging maps one gigabyte"
);
const _: () = assert!(
    image::NV.base.is_multiple_of(FRAME_SIZE)
        && image::NV.size.is_multiple_of(FRAME_SIZE)
        && (image::NV.size / FRAME_SIZE).is_power_of_two(),
    "the TPM's NV memory is a power of two of whole pages, to load in one run"
);

#[cfg(test)]
mod tests {
    //! The pieces of the guest's memory, as they are laid out and as what they
    //! permit, and its paging.

    extern crate std;

    use std::{
        alloc::{Layout, alloc_zeroed},
        vec::Vec,
    };

    use paging::chunk;
    use x86_64::VirtAddr;

    use super::*;

    /// Every piece of the guest's memory.
    fn pieces() -> Vec<Piece> {
        [PAGING, MAILBOX, STACK]
            .into_iter()
            .chain(image::SECTIONS.iter().map(section))
            .collect()
    }

    /// Whether a piece holds `address`.
    fn holds(piece: &Piece, address: u64) -> bool {
        (piece.region.base..piece.region.base + piece.region.size).contains(&address)
    }

    /// Bits of a paging entry that are the address it names.
    const ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;

    #[test]
    fn the_pieces_are_pages_in_order_below_what_the_paging_maps() {
        let mut end = FRAME_SIZE;
        for piece in pieces() {
            let region = piece.region;
            assert!(region.base.is_multiple_of(FRAME_SIZE), "{region:x?}");
            assert!(region.size > 0, "{region:x?}");
            assert!(region.base >= end, "{region:x?} overlaps what is below it");
            end = region.base + region.size;
        }
        assert!(end <= layout::MAPPED_END);
    }

    #[test]
    fn nothing_is_both_written_and_run() {
        for piece in pieces() {
            assert_ne!(piece.access, Access::all(), "{:x?}", piece.region);
        }
    }

    #[test]
    fn the_guest_starts_in_code() {
        let pieces = pieces();
        let code = pieces
            .iter()
            .find(|piece| holds(piece, image::ENTRY))
            .expect("the entry point is in a piece");
        assert_eq!(code.access, Access::EXECUTE);
    }

    #[test]
    fn nothing_is_described_next_to_the_stack_or_in_the_window() {
        let pieces = pieces();
        let described = |address: u64| pieces.iter().any(|piece| holds(piece, address));
        let stack = layout::STACK;
        assert!(!described(stack.base - 1));
        assert!(!described(stack.base + stack.size));
        let window = layout::CRB_WINDOW;
        assert!(
            (window.base..window.base + window.size)
                .step_by(PAGE)
                .all(|address| !described(address))
        );
        assert!(!described(0), "nothing at zero");
        assert!(!described(layout::IMAGE_BASE), "nor the image's headers");
    }

    #[test]
    fn the_whole_guest_loads_into_a_chunk() {
        let size = as_usize(chunk::CHUNK_SIZE);
        let layout = Layout::from_size_align(size, as_usize(chunk::CHUNK_ALIGN))
            .expect("the chunk describes a layout");
        // SAFETY: the layout is of a non-zero size, which is the whole of what
        // this asks of a caller.
        let base = unsafe { alloc_zeroed(layout) };
        assert!(!base.is_null(), "the test chunk could not be allocated");
        let window = DirectMap::new(VirtAddr::from_ptr(base), chunk::CHUNK_SIZE)
            .expect("a window over the test chunk");
        // SAFETY: the run was just allocated, is a whole chunk long and chunk
        // aligned, is reached through a window that begins at its first byte,
        // and is never freed or handed to anything else, as the chunk on a
        // machine is not.
        let mut frames = unsafe { Frames::create(PhysAddr::new(0), window) }
            .expect("an allocator over the test chunk");
        let mut memory = Memory::load(&mut frames, window).expect("the guest loads");
        assert!(memory.mailbox().is_aligned(FRAME_SIZE * 2));
        assert_ne!(memory.nested_cr3(), memory.mailbox());

        let pages = [PhysAddr::new(0x7000), PhysAddr::new(0x3000)];
        memory
            .window(&mut frames, &pages)
            .expect("the window is described");
        assert_eq!(
            memory.window(&mut frames, &pages[1..]),
            Err(VtpmError::Npt(npt::NptError::Taken {
                gpa: layout::CRB_WINDOW.base
            })),
            "the window's first page is described already"
        );
        let too_many = [PhysAddr::new(0x9000); 17];
        assert_eq!(
            memory.window(&mut frames, &too_many),
            Err(VtpmError::WindowFull { pages: 17 })
        );
    }

    #[test]
    fn the_paging_maps_the_first_gigabyte_as_itself() {
        let top = paging_entry(0);
        let flags = PageTableFlags::from_bits_truncate(top);
        assert_eq!(top & ADDRESS, layout::PAGING.base + FRAME_SIZE);
        assert!(flags.contains(TABLE | PageTableFlags::ACCESSED));
        assert!(!flags.contains(PageTableFlags::HUGE_PAGE));

        let gigabyte = paging_entry(FRAME_SIZE);
        let flags = PageTableFlags::from_bits_truncate(gigabyte);
        assert_eq!(gigabyte & ADDRESS, 0);
        assert!(flags.contains(TABLE | PageTableFlags::HUGE_PAGE | PageTableFlags::DIRTY));
        assert!(!flags.intersects(
            PageTableFlags::NO_EXECUTE | PageTableFlags::NO_CACHE | PageTableFlags::WRITE_THROUGH
        ));
    }
}
