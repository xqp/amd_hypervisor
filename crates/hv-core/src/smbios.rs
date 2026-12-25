//! Rewrites the guest's view of the machine's identity.
//!
//! Firmware names the machine twice over: serial numbers through the
//! identity tables' structures of types 0 to 3, whose strings that are
//! themselves placeholders are left that way, and a UUID through their
//! type-1 structure, which is rewritten whether firmware blanked the
//! field or not. This module spoofs both, keyed by the same seed every
//! other identity of this image answers with, before the guest's first
//! entry — in place where their physical memory takes the write, behind
//! carried frames copied out of them where it does not — and neither
//! path ever exposes pre-spoof bytes to the guest.
//!
//! The entry points arrive in the handoff. Their tables are read either
//! through the direct map, once its own tables are seen to answer for the
//! read's two ends, or through an uncached window this module takes for
//! the read alone and gives back — the only mapping it ever opens.
//! Writes land only where something this image owns can take them: into
//! the table's own RAM through the direct map, or into fresh frames of
//! the chunk, whose pages the guest's own addresses are then pointed at.

use alloc::vec::Vec;

use config::{VTPM, serial_seed};
use handoff::Handoff;
use log::{info, warn};
use npt::{BACKED, Change};
use paging::{AddressSpace, CacheType, DirectMap, PagingError, Protection, as_usize, chunk};
use partition::{Partition, PartitionError};
use smbios::{ENTRY_BYTES, EditPlan, SmbiosError, SmbiosTable, v2_entry, v3_entry};
use thiserror::Error;
use x86_64::PhysAddr;

mod memory;

pub use memory::{MemoryError, MemoryPublication};

/// How much one page of a table spans, as the chunk sizes the frames the
/// carried pages are made of and the direct map reads whole.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the chunk's frame is 4 KiB, far below any pointer width"
)]
const PAGE: usize = chunk::FRAME_SIZE as usize;

/// How many pages the alternative `vtpm` build holds of the same carried
/// registry at its worst — five locality pages and two two-page buffers —
/// so what a carried table's budget knows is what remains for it.
const VTPM_CARRIED: usize = 9;

/// Why a table's identity is the firmware's to keep.
///
/// Every variant is a reason one table is left as firmware wrote it: the
/// edits of a table stand or fall together, being one plan.
#[derive(Debug, Error)]
pub enum Error {
    /// The bytes behind an entry point do not pass validation, or the
    /// table they name cannot be walked and planned.
    #[error("{0}")]
    Entry(#[from] SmbiosError),
    /// A page of the table reaches nowhere through whichever door reads
    /// it, or a fresh frame for a carried page could not be had or
    /// written.
    #[error("a page of the table reaches nowhere: {0}")]
    Reach(#[from] PagingError),
    /// The tables describing the guest would not point a carried page at
    /// the frame its copy lives in.
    #[error("a carried page was refused: {0}")]
    Back(#[from] PartitionError),
    /// A table stated more walked pages than what remains of the carried
    /// registry once the other consumers' worst claim is set aside.
    #[error("{0} pages of the table would not fit what the carried registry has left")]
    Carriage(usize),
}

/// Which encoding an entry point follows.
#[derive(Clone, Copy)]
enum Encoding {
    /// The one the 3.0 encoding writes, whose record names its table by
    /// address and leaves the walk to answer for the table's own end.
    Three,
    /// The one the 2.x encoding writes, whose record names its table by
    /// address and count.
    Legacy,
}

/// Spoofs what the guest reads of the machine's identity, answering with
/// what carrying its edits made stricter — or with why the whole attempt
/// left the tables as firmware wrote them.
///
/// The entry points are read in the handoff's own order, the 3.0 one then
/// the legacy one; entry points naming one table are one plan, so the
/// second's readers see the byte-identical prefix the first's edits took,
/// which is the consistent subset two records naming one table promise
/// (DSP0134 §5.2).
///
/// # Errors
///
/// [`Error::Entry`] for an entry point or the plan behind it that will
/// not stand, [`Error::Reach`] for a page of one that reaches nowhere,
/// [`Error::Back`] for a carried page the guest's tables refuse to point
/// at its frame, [`Error::Carriage`] for a table wider than the carried
/// registry has room for. Each is warned as the entry point it hit, and
/// the rest are still attempted; the call itself fails only when no
/// table was ever handled, which is what makes the caller's skip true
/// for the whole attempt.
pub fn spoof(
    space: &mut AddressSpace,
    partition: &Partition,
    handoff: &Handoff,
) -> Result<Change, Error> {
    let entries = [
        (Encoding::Three, handoff.smbios3_entry),
        (Encoding::Legacy, handoff.smbios_entry),
    ]
    .into_iter()
    .filter(|(_, table)| *table != 0)
    .collect::<Vec<_>>();
    if entries.is_empty() {
        info!("smbios: firmware published no entry points for the identity tables");
        return Ok(Change::None);
    }

    let map = space.direct_map();
    let mut change = Change::None;
    let mut handled = None;
    let mut refused = None;
    for (encoding, table) in entries {
        match apply(space, map, partition, encoding, table, handled) {
            Ok((owed, covered_at)) => {
                change = change.and(owed);
                if let Some(covered_at) = covered_at {
                    handled = Some(covered_at);
                }
            }
            Err(error) => {
                warn!(
                    "smbios: the entry point at {table:#x} is left as firmware wrote it: {error}"
                );
                refused = Some(error);
            }
        }
    }
    if matches!(change, Change::None)
        && let Some(refused) = refused
    {
        return Err(refused);
    }
    Ok(change)
}

/// Applies the plan for one entry point, whether that is an edit applied
/// in place or a carry of the table's walked pages, and answers with what
/// it made stricter and the table it handled — or with why the entry is
/// left alone.
///
/// # Errors
///
/// [`Error::Entry`] for an entry point or a plan that will not stand,
/// [`Error::Reach`] for a page of the table or a fresh frame that reaches
/// nowhere, [`Error::Back`] for a carried page the guest's tables refuse,
/// and [`Error::Carriage`] for a table wider than the carried registry
/// has room for.
fn apply(
    space: &mut AddressSpace,
    map: DirectMap,
    partition: &Partition,
    encoding: Encoding,
    table: u64,
    handled: Option<PhysAddr>,
) -> Result<(Change, Option<PhysAddr>), Error> {
    let entry = PhysAddr::try_new(table)
        .map_err(|_| Error::Entry(SmbiosError::BadEntryPoint { entry_point: table }))?;
    let mut record = [0u8; ENTRY_BYTES];
    read_span(space, map, entry, &mut record)?;
    let named = match encoding {
        Encoding::Three => v3_entry(&record, entry)?,
        Encoding::Legacy => v2_entry(&record, entry)?,
    };
    if handled.is_some_and(|handled| handled == named.table()) {
        info!(
            "smbios: the entry point at {table:#x} names the table at {:#x}, whose plan is handled",
            named.table().as_u64(),
        );
        return Ok((Change::None, None));
    }

    // The plan over the table's own walk, from the same seed every other
    // identity of this image is keyed by.
    let seed = serial_seed();
    let mut bytes = alloc::vec![0u8; named.limit()];
    read_span(space, map, named.table(), &mut bytes)?;
    let plan = named.edits(&bytes, &seed).map_err(Error::Entry)?;
    if plan.edits().is_empty() {
        info!(
            "smbios: the table at {:#x} carries no identity of its own to spoof",
            named.table().as_u64(),
        );
        return Ok((Change::None, Some(named.table())));
    }

    // The plan's walked extent is what a reader reaches and the plan
    // touches, so its reach through the direct map is decided whole: past
    // it sits a pair of ends whose translation the map's own tables are
    // asked to answer for, and anything less is read through this
    // module's own window instead — where nothing deliberate is written.
    if !reached(space, map, named.table(), plan.walked_len()) {
        info!(
            "smbios: the table at {:#x} lies past the direct map, so its pages are carried",
            named.table().as_u64(),
        );
        let owed = carry(space, map, partition, &named, &plan)?;
        return Ok((owed, Some(named.table())));
    }
    let first_page = named.table().align_down(chunk::FRAME_SIZE);
    let within = as_usize(named.table().as_u64() % chunk::FRAME_SIZE);
    let pages = (within + plan.walked_len()).div_ceil(PAGE);
    let mut in_place = true;
    for page in 0..pages {
        let probe = if page == 0 {
            named.table()
        } else {
            page_at(first_page, page)?
        };
        match writable(map, probe) {
            Ok(true) => {}
            Ok(false) => {
                info!(
                    "smbios: the page at {:#x} of the table at {:#x} does not take a write, so its pages are carried",
                    probe.as_u64(),
                    named.table().as_u64(),
                );
                in_place = false;
                break;
            }
            Err(error) => return Err(error),
        }
    }
    if in_place {
        for edit in plan.edits() {
            let at = PhysAddr::new_truncate(named.table().as_u64() + edit.at() as u64);
            // SAFETY: the write's span is bytes of the walked extent, which
            // the direct map's own tables answer for; nothing else in this
            // image references into the table at bring-up, when this is the
            // only processor running and the guest has not been entered,
            // and the read-write-back probe each page just took restored
            // every byte it displaced.
            unsafe { map.write(at, edit.replacement()) }?;
        }
        info!(
            "smbios: the identity of the table at {:#x} is spoofed in place",
            named.table().as_u64(),
        );
        return Ok((Change::None, Some(named.table())));
    }
    let owed = carry(space, map, partition, &named, &plan)?;
    Ok((owed, Some(named.table())))
}

/// Carries the table's walked pages into fresh frames of the chunk, the
/// edits' bytes applied as each page copies, and points the guest's own
/// address of each page at the frame carrying it.
///
/// Each carried page is aligned down to a 4 KiB frame boundary and populated
/// from the full physical page so firmware bytes before an unaligned table
/// start or past its end remain intact.
///
/// The carried registry is the whole budget this and the alternative
/// `vtpm` build's own carried pages share, so the latter's worst claim —
/// [`VTPM_CARRIED`] — is set aside before the table's own count is
/// compared against what remains, and a table wider than that is left as
/// firmware wrote it rather than carried halfway.
///
/// # Errors
///
/// [`Error::Carriage`] when the table is wider than the registry has room
/// for, [`Error::Reach`] when a fresh frame could not be had or written,
/// [`Error::Back`] when the guest's tables would not point a page at its
/// frame — on any of these the pages not yet carried are released, since
/// backing cannot be undone on an address a processor reached.
fn carry(
    space: &mut AddressSpace,
    map: DirectMap,
    partition: &Partition,
    named: &SmbiosTable,
    plan: &EditPlan,
) -> Result<Change, Error> {
    let first_page = named.table().align_down(chunk::FRAME_SIZE);
    let within = as_usize(named.table().as_u64() % chunk::FRAME_SIZE);
    let pages = (within + plan.walked_len()).div_ceil(PAGE);
    let reserved = if VTPM { VTPM_CARRIED } else { 0 };
    if pages + reserved > BACKED {
        return Err(Error::Carriage(pages));
    }

    // Read every full 4 KiB source page before allocating backing frames so a
    // read failure leaves no frames to unwind, and bytes surrounding an
    // unaligned table stay intact.
    let mut copies = Vec::with_capacity(pages);
    let mut needed = 0;
    for page in 0..pages {
        let at = page_at(first_page, page)?;
        let existing = partition.backing(at);
        if existing.is_none() {
            needed += 1;
        }
        let mut copy = alloc::vec![0u8; PAGE];
        read_span(space, map, existing.unwrap_or(at), &mut copy)?;
        apply_page_edits(at, named.table(), plan, &mut copy);
        copies.push((at, existing, copy));
    }

    // One frame per newly carried page: a rounded run larger than a page would
    // own frames the allocator cannot give back page-wise once a later page
    // refuses, and each page's copy and edits are their own unit this way.
    let mut fresh = Vec::with_capacity(needed);
    for _ in 0..needed {
        match space.frames().allocate(0) {
            Ok(frame) => fresh.push(frame),
            Err(error) => {
                for frame in &fresh {
                    if let Err(forgotten) = space.frames().release(*frame, 0) {
                        warn!(
                            "smbios: the frame at {:#x} is left unaccounted for: {forgotten}",
                            frame.start_address().as_u64(),
                        );
                    }
                }
                return Err(Error::Reach(error));
            }
        }
    }

    let mut owed = Change::None;
    let mut next_frame = 0;
    for (at, existing, copy) in &copies {
        if let Some(backing) = *existing {
            // SAFETY: `backing` is an owned chunk frame already backing `at`,
            // written only during single-core BSP bring-up before guest entry.
            unsafe { map.write(backing, copy) }?;
            continue;
        }
        let frame = fresh[next_frame];
        next_frame += 1;
        // SAFETY: the frame is the chunk's own RAM, whose pages the direct
        // map covers, holding a complete 4 KiB page copy with this plan's
        // edits applied; nothing references it until `partition.back` below.
        unsafe { map.write(frame.start_address(), copy) }?;
        match partition.back(space, *at, frame.start_address()) {
            Ok(made_stricter) => owed = owed.and(made_stricter),
            Err(refused) => {
                for (index, frame) in fresh[next_frame - 1..].iter().enumerate() {
                    // A table-fill failure can occur after the backing frame
                    // was recorded; a later NPT fault still refers to it.
                    if index == 0 && partition.backing(*at) == Some(frame.start_address()) {
                        continue;
                    }
                    if let Err(forgotten) = space.frames().release(*frame, 0) {
                        warn!(
                            "smbios: the frame at {:#x} is left unaccounted for: {forgotten}",
                            frame.start_address().as_u64(),
                        );
                    }
                }
                return Err(Error::Back(refused));
            }
        }
    }
    info!(
        "smbios: the identity of the table at {:#x} is carried through {pages} pages from {:#x}",
        named.table().as_u64(),
        first_page.as_u64(),
    );
    Ok(owed)
}

/// Applies every edit from `plan` that intersects the 4 KiB guest page at
/// `page_base` into `copy`.
fn apply_page_edits(page_base: PhysAddr, table_base: PhysAddr, plan: &EditPlan, copy: &mut [u8]) {
    let page_start = page_base.as_u64();
    let page_end = page_start + PAGE as u64;
    for edit in plan.edits() {
        let edit_start = table_base.as_u64() + edit.at() as u64;
        let edit_end = edit_start + edit.replacement().len() as u64;
        let inside = page_start.max(edit_start);
        let until = page_end.min(edit_end);
        if inside < until {
            let src_from = as_usize(inside - edit_start);
            let src_to = as_usize(until - edit_start);
            let dst_from = as_usize(inside - page_start);
            copy[dst_from..dst_from + (src_to - src_from)]
                .copy_from_slice(&edit.replacement()[src_from..src_to]);
        }
    }
}

/// Says whether one byte of the table takes a write this image makes and
/// reads back what it wrote, through the direct map alone, leaving the
/// byte exactly as it was found whatever the answer.
///
/// The probed byte is the walked extent's own first byte of the page. The
/// probe's answer is about the page, not the byte: any byte of it answers
/// for what happens when something this image owns writes into the same
/// pages, where a write can be refused only page-wise, and the byte read
/// is put back whatever the answer is.
///
/// # Errors
///
/// [`Error::Reach`] when the map's read of the byte is refused, which is
/// the same reach the plan's walk proved and not something the probe
/// learns about.
fn writable(map: DirectMap, at: PhysAddr) -> Result<bool, Error> {
    let mut byte = [0u8; 1];
    // SAFETY: the byte is the table's RAM, whose span the direct map's own
    // reach proved translated; this image alone addresses the table at
    // bring-up, when this is the only processor running and the guest has
    // not been entered, and holds no reference into it.
    unsafe { map.read(at, &mut byte) }?;
    let found = byte[0];
    // SAFETY: the same proven byte's one-byte displacement, restored
    // below whatever the re-read says about it.
    unsafe { map.write(at, &[found ^ 0x01]) }?;
    // SAFETY: as the first read, the same proven byte of the same RAM.
    unsafe { map.read(at, &mut byte) }?;
    if byte[0] != (found ^ 0x01) {
        return Ok(false);
    }
    // SAFETY: the restore writes the found byte back to the same proven
    // RAM, and no other addressing of it intervenes.
    unsafe { map.write(at, &[found]) }?;
    // SAFETY: as the first read, the same proven byte of the same RAM.
    unsafe { map.read(at, &mut byte) }?;
    Ok(byte[0] == found)
}

/// The physical address `page` pages past `base`.
///
/// # Errors
///
/// [`Error::Reach`] when `base` and the offset do not resolve to an
/// address physical memory has room for, which is the caller's way of
/// seeing a table whose extent sa id more than the machine can address.
fn page_at(base: PhysAddr, page: usize) -> Result<PhysAddr, Error> {
    let offset = (page as u64) * (PAGE as u64);
    PhysAddr::try_new(base.as_u64().checked_add(offset).ok_or(Error::Reach(
        PagingError::Unreachable {
            phys: base.as_u64(),
            len: PAGE as u64,
        },
    ))?)
    .map_err(|_| {
        Error::Reach(PagingError::Unreachable {
            phys: base.as_u64(),
            len: PAGE as u64,
        })
    })
}

/// Says whether the direct map really translates the span of physical
/// bytes, which is the map's own tables answering for the span's two
/// ends.
///
/// The shape is this image's own uACPI host's: the span's place in the
/// window first, then its first and its last byte through the translation
/// the address space answers. Nothing past the window needs answering
/// before the address space became the machine's, because the tables it
/// reaches are the very ones this image stands on.
fn reached(space: &mut AddressSpace, map: DirectMap, base: PhysAddr, span: usize) -> bool {
    let Ok(at) = map.reach(base, span as u64) else {
        return false;
    };
    if !paging::adopted() {
        return true;
    }
    let last = at + span as u64 - 1;
    space.translate(at).is_ok() && space.translate(last).is_ok()
}

/// Fills `into` with the bytes of `at` and on through the span's length,
/// through whichever door reaches it all — the direct map where its own
/// tables answer for the read's ends, and an uncached window of this
/// module's own where they do not; the window is taken for the read and
/// given back before anything else is mapped.
///
/// # Errors
///
/// [`Error::Reach`] when the window the read needed would not be mapped
/// or would not be given back.
fn read_span(
    space: &mut AddressSpace,
    map: DirectMap,
    at: PhysAddr,
    into: &mut [u8],
) -> Result<(), Error> {
    if into.is_empty() {
        return Ok(());
    }
    if reached(space, map, at, into.len()) {
        // SAFETY: `reached` proved every byte of the span one the direct
        // map translates, so the read of the table's RAM — which nothing
        // else in this image holds a reference into at bring-up, when this
        // is the only processor running — meets the contract the read
        // needs.
        unsafe { map.read(at, into) }?;
        return Ok(());
    }
    // SAFETY: the span is one the direct map does not translate, which
    // firmware left its identity tables in, and which this image reaches
    // nowhere else; the mapping is read-only and uncached, the way a
    // driver would read the same range, and nothing else aliases it.
    let window = unsafe {
        space.map_physical(
            at,
            into.len() as u64,
            Protection::ReadOnly,
            CacheType::Uncached,
        )
    }?;
    let bytes = window.addr().as_ptr::<u8>();
    for (offset, byte) in into.iter_mut().enumerate() {
        // SAFETY: the read stays inside the mapped span. Byte access also
        // permits unaligned firmware tables and never reads past their end.
        unsafe { *byte = bytes.add(offset).read_volatile() };
    }
    // SAFETY: the window was this read's alone, and nothing derived from
    // its address is still in use.
    unsafe { space.unmap(window) }?;
    Ok(())
}
