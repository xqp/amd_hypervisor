//! What the bits of one nested table entry mean.
//!
//! Every value stored into one of these tables comes from [`encode`], and
//! everything anything here needs of a value it read comes from the predicates
//! below. That is what keeps the format from being restated: a second place
//! computing `PRESENT | USER_ACCESSIBLE` would be a second place for it to be
//! wrong, and the two would not have to disagree loudly to be a guest that
//! faults for ever.
//!
//! # Why the bits are the ones they are
//!
//! **Present and user-accessible on every entry, leaf and table alike.** A
//! guest's own page-table walk is a *user* access at the nested level, so a
//! table that is not user-accessible turns every such walk into a fault. The
//! one exception is a leaf of a tree composed for a guest's guest that runs
//! with the guest-mode execute trap, which changes what the bit means: there
//! an entry marked supervisor permits every access, and one marked user
//! denies the guest's guest's supervisor code execution — so such a leaf
//! carries what the guest's own tables say, and nothing else does.
//!
//! **Write-back for everything the guest's own memory is described with**,
//! which is the absence of all three type bits rather than a bit of its own.
//! The effective memory type of a guest access is the guest's own combined
//! with the nested one, and write-back is the identity element of that
//! combination: not a claim that the memory is cacheable, but the only encoding
//! that leaves a guest free to mark its own device apertures uncacheable and be
//! obeyed. A leaf may name any entry of the page attribute table, which is what
//! a table composed for a guest's guest needs: there the nested type is the one
//! the guest chose, and has to be carried rather than replaced.
//!
//! **The type bits where the level puts them.** `PWT` and `PCD` sit in the same
//! two places at every level; the third, `PAT`, is bit 7 of a page table's
//! entry and bit 12 of a large page's, where bit 7 already says the entry is a
//! page. So a large leaf's address starts above bit 12, and is read with the
//! level in hand.
//!
//! **Writable from [`Access::WRITE`], and always on a table**, again because a
//! guest walking its own tables writes at this level.
//!
//! **No-execute from the absence of [`Access::EXECUTE`], and never on a
//! table.** The host has no-execute translation enabled, so the bit on a table
//! would deny execution of everything below it.
//!
//! **The large-page bit from the level, never passed in.** Whether an entry
//! describes memory is what its level already says, and saying it twice is how
//! the two come to disagree.
//!
//! **A page whose writes are watched carries a mark of its own.** It is
//! described as the memory really there, readable and executable and not
//! writable, which is also how a page only reads of are let through would be
//! described — so one of the bits the architecture leaves to software says
//! which of the two it is, and no other entry ever carries it.
//!
//! **Nothing at all is the only encoding that denies a read.** No present entry
//! has a bit that does, which is why a region every access to which must fault
//! — and an address the machine does not have — encode as zero rather than as
//! something merely restrictive.
//!
//! Each of those is asserted at the bottom of this file over every kind an
//! entry can describe, because they are properties of a number that an edit can
//! break while leaving the crate compiling.

use paging::cpu::PatIndex;
use x86_64::{PhysAddr, structures::paging::PageTableFlags};

use crate::{
    map::{Access, Kind, RegionTag, Trap},
    tree::walk::Level,
};

/// What one entry of a nested page table is to say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Entry {
    /// Nothing: the addresses it describes have no translation at all, and
    /// every access to one of them faults.
    Absent,
    /// The table of the level below.
    Table {
        /// Where that table is.
        frame: PhysAddr,
    },
    /// One page of the guest's own memory at `frame` whose writes are watched:
    /// described as the memory it is, but for writes, which fault so that
    /// whatever watches the page sees each of them.
    Tracked {
        /// Where the page really is.
        frame: PhysAddr,
    },
    /// A run of `kind` beginning at `frame`, as much of it as one entry of
    /// `level` describes, of the memory type the page attribute table's entry
    /// `memory` names.
    Leaf {
        /// What a guest finds there.
        kind: Kind,
        /// The level the entry sits at.
        level: Level,
        /// Where the run really is.
        frame: PhysAddr,
        /// The nested memory type.
        memory: PatIndex,
    },
    /// A run of the machine's memory beginning at `frame`, as much of it as
    /// one entry of `level` describes, permitting `access`, of the memory type
    /// the page attribute table's entry `memory` names — and marked
    /// supervisor: a leaf of a tree composed for a guest's guest running with
    /// the guest-mode execute trap, whose supervisor code may execute from it.
    /// Under no other tree does such a leaf permit anything at all.
    Supervisor {
        /// The level the entry sits at.
        level: Level,
        /// Where the run really is.
        frame: PhysAddr,
        /// What the guest's guest may do there.
        access: Access,
        /// The nested memory type.
        memory: PatIndex,
    },
}

/// The quadword the processor's page walker reads for one entry.
pub(crate) const fn encode(entry: Entry) -> u64 {
    match entry {
        Entry::Absent => 0,
        // A table permits everything and denies nothing, because what a guest
        // may do with the memory under it is each leaf's to say and a constraint
        // here would apply to all five hundred and twelve of them at once.
        Entry::Table { frame } => quadword(permissions(Access::all()), frame.as_u64()),
        Entry::Tracked { frame } => {
            leaf_quadword(
                permissions(Access::EXECUTE),
                Level::Page,
                frame.as_u64(),
                PatIndex::WRITE_BACK,
            ) | TRACKED
        }
        Entry::Leaf {
            kind,
            level,
            frame,
            memory,
        } => match permitted(kind) {
            Some(access) => leaf_quadword(permissions(access), level, frame.as_u64(), memory),
            None => 0,
        },
        Entry::Supervisor {
            level,
            frame,
            access,
            memory,
        } => leaf_quadword(
            permissions(access).difference(PageTableFlags::USER_ACCESSIBLE),
            level,
            frame.as_u64(),
            memory,
        ),
    }
}

/// Whether the entry describes anything at all.
pub(crate) const fn present(value: u64) -> bool {
    value & PageTableFlags::PRESENT.bits() != 0
}

/// Whether the entry describes memory rather than the table below it.
///
/// The level is part of the question because every entry of a page table
/// describes memory whether or not it carries the bit that says so.
pub(crate) const fn leaf(value: u64, level: Level) -> bool {
    matches!(level, Level::Page) || value & PageTableFlags::HUGE_PAGE.bits() != 0
}

/// Where the table an entry names begins, or the page a page table's entry
/// describes.
///
/// Not the memory a large page describes, whose address starts above the bit
/// that carries the third of its type bits: that is [`leaf_frame`].
pub(crate) const fn frame(value: u64) -> PhysAddr {
    PhysAddr::new_truncate(value & ADDRESS)
}

/// Where the memory a leaf at `level` describes begins.
pub(crate) const fn leaf_frame(value: u64, level: Level) -> PhysAddr {
    PhysAddr::new_truncate(value & ADDRESS & !offset(level))
}

/// The entry of the page attribute table a leaf at `level` selects.
pub(crate) const fn memory(value: u64, level: Level) -> PatIndex {
    let mut index = 0;
    if value & PageTableFlags::WRITE_THROUGH.bits() != 0 {
        index |= PWT_INDEX;
    }
    if value & PageTableFlags::NO_CACHE.bits() != 0 {
        index |= PCD_INDEX;
    }
    if value & pat(level) != 0 {
        index |= PAT_INDEX;
    }
    PatIndex::new_truncate(index)
}

/// Whether a guest may execute from what a leaf describes.
pub(crate) const fn executable(value: u64) -> bool {
    value & PageTableFlags::NO_EXECUTE.bits() == 0
}

/// Whether the entry marks what it describes user, which every entry does but
/// a [`Entry::Supervisor`] leaf.
pub(crate) const fn user(value: u64) -> bool {
    value & PageTableFlags::USER_ACCESSIBLE.bits() != 0
}

/// Whether the entry describes a page whose writes are watched.
pub(crate) const fn tracked(value: u64) -> bool {
    present(value) && value & TRACKED != 0
}

/// Whether a guest may write what a leaf describes.
pub(crate) const fn writable(value: u64) -> bool {
    value & PageTableFlags::WRITABLE.bits() != 0
}

/// Whether two entries say the same thing.
///
/// The accessed and dirty bits are left out of it, because the processor writes
/// them and software does not: an entry differing only there is the entry this
/// crate wrote, with a note from the hardware about what the guest has done
/// since, and storing over it would discard the note and buy nothing.
pub(crate) const fn unchanged(value: u64, wanted: u64) -> bool {
    let hardware = PageTableFlags::ACCESSED.union(PageTableFlags::DIRTY).bits();
    value & !hardware == wanted & !hardware
}

/// The entry describing the `slot`th slice of what the leaf `value` at `level`
/// describes, at the level `below` it.
///
/// The same memory with the same permissions and the same memory type, which is
/// what makes splitting a large page change no translation. What moves is the
/// bit saying an entry describes memory, which a page table's entries do
/// without, and with it the type bit that shares its place there.
pub(crate) const fn narrowed(value: u64, level: Level, below: Level, slot: u64) -> u64 {
    let memory = memory(value, level);
    let permissions = PageTableFlags::from_bits_retain(value & !type_bits(memory, level))
        .difference(PageTableFlags::HUGE_PAGE);
    leaf_quadword(
        permissions,
        below,
        leaf_frame(value, level).as_u64() + slot * below.span(),
        memory,
    )
}

/// What a guest may do with a run of this kind, or `None` where nothing is
/// described at all.
const fn permitted(kind: Kind) -> Option<Access> {
    Some(match kind {
        // The machine's own memory, as the guest is allowed to use it.
        Kind::Ram { access, .. } => access,
        // What the interrupt acceleration needs of a page whose contents it
        // never reads: memory the guest may write, going nowhere. And a frame
        // the hypervisor shares with the guest, standing in for memory or a
        // device the guest reached there with every access before.
        Kind::Sink { .. } | Kind::Backed { .. } => Access::all(),
        // Readable and executable, so that a guest walking physical memory sees
        // zeroes rather than a fault; never writable, because the one frame it
        // reads as stands in for all of the hypervisor's memory at once and a
        // write there would be a write every other page of it saw.
        Kind::Shadow => Access::EXECUTE,
        // A page of the hypervisor's own memory handed to the guest on purpose,
        // which is a way of giving it something rather than memory it owns. The
        // write is taken away here rather than trusted never to have been asked
        // for: a writable page of the chunk is hypervisor memory under the
        // guest's control.
        Kind::Exposed { access, .. } => access.difference(Access::WRITE),
        // The hardware really behind the region, so that a read costs nothing
        // and a write is the only access that faults — which is the whole of
        // what trapping writes alone means.
        Kind::Interposed {
            trap: Trap::Writes, ..
        } => Access::all().difference(Access::WRITE),
        // Readable and writable at full speed; only instruction fetches fault
        // (`NX = 1`), leaving guest code bytes untouched.
        Kind::Interposed {
            trap: Trap::Execute,
            ..
        } => Access::all().difference(Access::EXECUTE),
        // Not described at all. No present entry has a bit that denies a read,
        // so this is the only encoding that faults on one — and an address the
        // machine does not have must never be described as one it does.
        Kind::Interposed {
            trap: Trap::Everything,
            ..
        }
        | Kind::Unaddressable => return None,
    })
}

/// The bits that say what a guest may do with what an entry describes.
const fn permissions(access: Access) -> PageTableFlags {
    let reachable = PageTableFlags::PRESENT.union(PageTableFlags::USER_ACCESSIBLE);
    let writes = if access.contains(Access::WRITE) {
        PageTableFlags::WRITABLE
    } else {
        PageTableFlags::empty()
    };
    let executes = if access.contains(Access::EXECUTE) {
        PageTableFlags::empty()
    } else {
        PageTableFlags::NO_EXECUTE
    };
    reachable.union(writes).union(executes)
}

/// The bit that says an entry above the page table describes memory rather than
/// the table below it.
const fn large(level: Level) -> PageTableFlags {
    if matches!(level, Level::Page) {
        PageTableFlags::empty()
    } else {
        PageTableFlags::HUGE_PAGE
    }
}

/// A leaf's quadword: `flags`, the bit saying it is a page where `level` needs
/// one, the memory beginning at `frame`, and the type bits selecting `memory`.
///
/// The address is masked to the level's own alignment, which for a large page
/// clears the bit its third type bit is kept in.
const fn leaf_quadword(flags: PageTableFlags, level: Level, frame: u64, memory: PatIndex) -> u64 {
    quadword(flags.union(large(level)), frame & !offset(level)) | type_bits(memory, level)
}

/// The bits of a leaf at `level` that select the page attribute table's entry
/// `memory`.
const fn type_bits(memory: PatIndex, level: Level) -> u64 {
    let index = memory.get() as usize;
    let mut bits = 0;
    if index & PWT_INDEX != 0 {
        bits |= PageTableFlags::WRITE_THROUGH.bits();
    }
    if index & PCD_INDEX != 0 {
        bits |= PageTableFlags::NO_CACHE.bits();
    }
    if index & PAT_INDEX != 0 {
        bits |= pat(level);
    }
    bits
}

/// The bit of a leaf at `level` that is the third of its type bits: bit 7 of a
/// page table's entry, and bit 12 of a large page's.
const fn pat(level: Level) -> u64 {
    if matches!(level, Level::Page) {
        PAGE_PAT
    } else {
        LARGE_PAT
    }
}

/// The bits of an address inside the region one leaf at `level` describes,
/// which a leaf's address never has — and which for a large page include the
/// bit that is its third type bit.
const fn offset(level: Level) -> u64 {
    level.span() - 1
}

/// One entry's quadword: what it says, and where what it names begins.
///
/// The address is masked rather than trusted, because an address that was not a
/// page boundary would otherwise put its low bits where the flags are.
const fn quadword(flags: PageTableFlags, frame: u64) -> u64 {
    (flags.bits() & !ADDRESS) | (frame & ADDRESS)
}

/// The bit of the entry index `PWT` contributes.
const PWT_INDEX: usize = 1 << 0;

/// The bit of the entry index `PCD` contributes.
const PCD_INDEX: usize = 1 << 1;

/// The bit of the entry index `PAT` contributes.
const PAT_INDEX: usize = 1 << 2;

/// `PAT` in a page table's entry, where a large page's entry has the bit that
/// says it is a page.
const PAGE_PAT: u64 = 1 << 7;

/// `PAT` in a large page's entry, the lowest bit a page table's entry spends on
/// the address.
const LARGE_PAT: u64 = 1 << 12;

/// The mark of a page whose writes are watched: the first of the three bits
/// the architecture leaves to software in a present entry.
const TRACKED: u64 = PageTableFlags::BIT_9.bits();

/// The bits of an entry that are the address of what it names: bits 51 down to
/// 12, which is the widest a processor may implement and the width a
/// [`PhysAddr`] holds.
const ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;

/// A frame for the assertions and the tests to name. Where it is matters to
/// none of them, only that it is aligned for every level a leaf can sit at.
const SOMEWHERE: PhysAddr = PhysAddr::new_truncate(1 << 30);

/// A name for the assertions and the tests to give a region.
const NAMED: RegionTag = RegionTag(0);

/// Ordinary memory the guest may do anything with, which is the kind the
/// assertions about a leaf's level name.
const OPEN: Kind = Kind::Ram {
    spa: SOMEWHERE,
    access: Access::all(),
};

/// Every kind of run an entry can describe, which is what the assertions below
/// and the tests quantify over.
const KINDS: [Kind; 10] = [
    OPEN,
    Kind::Shadow,
    Kind::Exposed {
        spa: SOMEWHERE,
        access: Access::EXECUTE,
    },
    Kind::Exposed {
        spa: SOMEWHERE,
        access: Access::empty(),
    },
    Kind::Sink { spa: SOMEWHERE },
    Kind::Backed { spa: SOMEWHERE },
    Kind::Interposed {
        tag: NAMED,
        trap: Trap::Writes,
    },
    Kind::Interposed {
        tag: NAMED,
        trap: Trap::Execute,
    },
    Kind::Interposed {
        tag: NAMED,
        trap: Trap::Everything,
    },
    Kind::Unaddressable,
];

/// Every level a leaf can sit at, which is every level but the root.
const LEVELS: [Level; 3] = [Level::Pointer, Level::Directory, Level::Page];

/// The entry a table gets, which is the same whatever level it sits at.
const TABLE: u64 = encode(Entry::Table { frame: SOMEWHERE });

/// The entry one page of a region only whose writes are trapped gets.
const TRAPPED: u64 = leaf_of(
    Kind::Interposed {
        tag: NAMED,
        trap: Trap::Writes,
    },
    Level::Page,
);

/// The entry a watched page gets.
const WATCHED: u64 = encode(Entry::Tracked { frame: SOMEWHERE });

/// The entry a leaf of `kind` gets at `level`.
const fn leaf_of(kind: Kind, level: Level) -> u64 {
    encode(Entry::Leaf {
        kind,
        level,
        frame: SOMEWHERE,
        memory: PatIndex::WRITE_BACK,
    })
}

/// Whether every kind that is described at all, at every level a leaf can sit
/// at, selects the write-back entry of the page attribute table.
const fn written_back() -> bool {
    let mut level = 0;
    while level < LEVELS.len() {
        let mut kind = 0;
        while kind < KINDS.len() {
            let value = leaf_of(KINDS[kind], LEVELS[level]);
            if value != 0 && memory(value, LEVELS[level]).get() != PatIndex::WRITE_BACK.get() {
                return false;
            }
            kind += 1;
        }
        level += 1;
    }
    true
}

/// Whether `value` carries every one of `flags`.
const fn carries(value: u64, flags: PageTableFlags) -> bool {
    value & flags.bits() == flags.bits()
}

/// The bits every kind that is described at all carries, and the bits any of
/// them carries, over every kind at every level a leaf can sit at.
const fn carried() -> (u64, u64) {
    let mut every = u64::MAX;
    let mut any = 0;
    let mut level = 0;
    while level < LEVELS.len() {
        let mut kind = 0;
        while kind < KINDS.len() {
            let value = leaf_of(KINDS[kind], LEVELS[level]);
            if value != 0 {
                every &= value;
                any |= value;
            }
            kind += 1;
        }
        level += 1;
    }
    (every, any)
}

const _: () = assert!(
    carries(
        carried().0,
        PageTableFlags::PRESENT.union(PageTableFlags::USER_ACCESSIBLE)
    ),
    "every entry that describes anything must be present and user-accessible: a \
     guest's own page-table walk is a user access at this level, so anything \
     less turns every such walk into a fault",
);
const _: () = assert!(
    written_back(),
    "every leaf describing the guest's own memory must be write-back, which is the \
     nested memory type that leaves the guest's own choice in force",
);
const _: () = assert!(
    carries(
        TABLE,
        PageTableFlags::PRESENT
            .union(PageTableFlags::USER_ACCESSIBLE)
            .union(PageTableFlags::WRITABLE)
    ) && TABLE
        & PageTableFlags::NO_EXECUTE
            .union(PageTableFlags::HUGE_PAGE)
            .bits()
        == 0,
    "a table must permit what a guest's own page-table walk needs and deny \
     nothing: no-execute on one would deny execution of everything below it, and \
     the large-page bit would make it memory",
);
const _: () = assert!(
    !writable(leaf_of(Kind::Shadow, Level::Page))
        && !writable(leaf_of(
            Kind::Exposed {
                spa: SOMEWHERE,
                access: Access::all()
            },
            Level::Page
        )),
    "the one frame the hypervisor's own memory reads as must stay zero, and a \
     page shown to the guest is a way of handing it something rather than \
     memory it owns, whatever access is asked for it",
);
const _: () = assert!(
    tracked(WATCHED)
        && !writable(WATCHED)
        && WATCHED & PageTableFlags::NO_EXECUTE.bits() == 0
        && frame(WATCHED).as_u64() == SOMEWHERE.as_u64(),
    "a page whose writes are watched must be the memory it is, readable and executable, \
     with writes faulting",
);
const _: () = assert!(
    carried().1 & TRACKED == 0 && TABLE & TRACKED == 0,
    "no entry but a watched page's may carry its mark, or a page only reads of are let \
     through would be taken for one",
);
const _: () = assert!(
    present(TRAPPED) && !writable(TRAPPED),
    "a region only whose writes are trapped must be present, so a read costs \
     nothing, and not writable, so a write faults",
);
const _: () = assert!(
    leaf_of(
        Kind::Interposed {
            tag: NAMED,
            trap: Trap::Everything
        },
        Level::Page
    ) == 0
        && leaf_of(Kind::Unaddressable, Level::Page) == 0,
    "no present entry has a bit that denies a read, so nothing at all is the \
     only encoding that faults on one",
);
const _: () = assert!(
    !carries(leaf_of(OPEN, Level::Page), PageTableFlags::HUGE_PAGE)
        && carries(leaf_of(OPEN, Level::Directory), PageTableFlags::HUGE_PAGE)
        && carries(leaf_of(OPEN, Level::Pointer), PageTableFlags::HUGE_PAGE),
    "the bit saying an entry describes memory belongs to every leaf above the \
     page table and to no entry in one, where an entry describes memory without \
     it",
);
const _: () = assert!(
    encode(Entry::Supervisor {
        level: Level::Directory,
        frame: SOMEWHERE,
        access: Access::all(),
        memory: PatIndex::WRITE_BACK,
    }) == leaf_of(OPEN, Level::Directory) & !PageTableFlags::USER_ACCESSIBLE.bits()
        && !user(encode(Entry::Supervisor {
            level: Level::Page,
            frame: SOMEWHERE,
            access: Access::empty(),
            memory: PatIndex::WRITE_BACK,
        })),
    "a leaf marked supervisor must say exactly what the same leaf of the machine's \
     memory says, but for the mark",
);
const _: () = assert!(
    ADDRESS.trailing_zeros() == Level::Page.span().trailing_zeros()
        && ADDRESS.leading_zeros() == 12,
    "the address in an entry must be a page number in the fifty-two bits a \
     physical address has",
);

#[cfg(test)]
mod tests {
    //! What every kind of run comes to as bits, at every level an entry can
    //! describe one at.
    //!
    //! The invariants every encoding upholds are asserted above, at compile
    //! time, rather than restated here: what these add is the table of what
    //! each kind in particular permits, written out by hand so that changing
    //! the encoding has to be a change here as well.

    use paging::cpu::PatIndex;
    use x86_64::{PhysAddr, structures::paging::PageTableFlags};

    use super::{
        Access, Entry, KINDS, Kind, LEVELS, Level, NAMED, OPEN, SOMEWHERE, Trap, encode,
        leaf_frame, leaf_of, narrowed, present, unchanged, writable,
    };

    #[test]
    fn each_kind_permits_exactly_what_the_guest_may_do_with_it() {
        // `None` is a kind nothing describes at all; the pair is whether the
        // guest may write it and whether it may execute from it.
        let expected = [
            (OPEN, Some((true, true))),
            (Kind::Shadow, Some((false, true))),
            (
                Kind::Exposed {
                    spa: SOMEWHERE,
                    access: Access::EXECUTE,
                },
                Some((false, true)),
            ),
            (
                Kind::Exposed {
                    spa: SOMEWHERE,
                    access: Access::empty(),
                },
                Some((false, false)),
            ),
            (Kind::Sink { spa: SOMEWHERE }, Some((true, true))),
            (Kind::Backed { spa: SOMEWHERE }, Some((true, true))),
            (
                Kind::Interposed {
                    tag: NAMED,
                    trap: Trap::Writes,
                },
                Some((false, true)),
            ),
            (
                Kind::Interposed {
                    tag: NAMED,
                    trap: Trap::Execute,
                },
                Some((true, false)),
            ),
            (
                Kind::Interposed {
                    tag: NAMED,
                    trap: Trap::Everything,
                },
                None,
            ),
            (Kind::Unaddressable, None),
        ];
        assert_eq!(
            expected.len(),
            KINDS.len(),
            "every kind an entry can describe must be accounted for here"
        );

        for (kind, permits) in expected {
            for level in LEVELS {
                let value = leaf_of(kind, level);
                let Some((writes, executes)) = permits else {
                    assert_eq!(value, 0, "{kind:?} must not be described at all");
                    continue;
                };
                assert!(present(value), "{kind:?} is described, so it is present");
                assert_eq!(
                    writable(value),
                    writes,
                    "whether the guest may write {kind:?}"
                );
                assert_eq!(
                    value & PageTableFlags::NO_EXECUTE.bits() == 0,
                    executes,
                    "whether the guest may execute {kind:?}"
                );
                assert_eq!(
                    leaf_frame(value, level),
                    SOMEWHERE,
                    "where {kind:?} really is"
                );
                assert_eq!(
                    value & PageTableFlags::HUGE_PAGE.bits() != 0,
                    !matches!(level, Level::Page),
                    "whether an entry of {level:?} describing {kind:?} says it is memory"
                );
            }
        }
    }

    #[test]
    fn the_guests_own_memory_is_described_exactly_as_it_always_was() {
        // Written out by hand rather than computed: these are the quadwords the
        // tables held before a leaf could carry a memory type, and the
        // partition's own leaves must still be exactly these.
        for (kind, level, golden) in [
            (OPEN, Level::Page, 0x4000_0007),
            (OPEN, Level::Directory, 0x4000_0087),
            (OPEN, Level::Pointer, 0x4000_0087),
            (Kind::Shadow, Level::Page, 0x4000_0005),
            (Kind::Sink { spa: SOMEWHERE }, Level::Page, 0x4000_0007),
            (
                Kind::Exposed {
                    spa: SOMEWHERE,
                    access: Access::empty(),
                },
                Level::Page,
                0x8000_0000_4000_0005,
            ),
            (
                Kind::Interposed {
                    tag: NAMED,
                    trap: Trap::Writes,
                },
                Level::Page,
                0x4000_0005,
            ),
        ] {
            assert_eq!(
                leaf_of(kind, level),
                golden,
                "{kind:?} at {level:?} must encode as it did before leaves had a type"
            );
        }
    }

    #[test]
    fn a_leaf_carries_its_memory_type_in_the_bits_its_level_puts_it() {
        for index in 0..8 {
            let memory = PatIndex::new_truncate(index);
            for level in LEVELS {
                let value = encode(Entry::Leaf {
                    kind: OPEN,
                    level,
                    frame: SOMEWHERE,
                    memory,
                });
                let pat = if matches!(level, Level::Page) {
                    1 << 7
                } else {
                    1 << 12
                };
                assert_eq!(
                    (
                        value & (1 << 3) != 0,
                        value & (1 << 4) != 0,
                        value & pat != 0
                    ),
                    (index & 1 != 0, index & 2 != 0, index & 4 != 0),
                    "entry {index} at {level:?} is selected by PWT, PCD and PAT in that order"
                );
                assert_eq!(
                    super::memory(value, level),
                    memory,
                    "and reads back as itself"
                );
                assert_eq!(
                    leaf_frame(value, level),
                    SOMEWHERE,
                    "without a large page's PAT bit being taken for part of its address"
                );
                if !matches!(level, Level::Page) {
                    assert_ne!(
                        value & PageTableFlags::HUGE_PAGE.bits(),
                        0,
                        "nor the bit saying a large leaf is a page dropped for it"
                    );
                }
            }
        }
    }

    #[test]
    fn narrowing_a_leaf_keeps_its_memory_type() {
        // Entry five: PAT and PWT, which is the one where the PAT bit moves.
        let memory = PatIndex::new_truncate(5);
        let large = encode(Entry::Leaf {
            kind: OPEN,
            level: Level::Directory,
            frame: SOMEWHERE,
            memory,
        });
        let page = narrowed(large, Level::Directory, Level::Page, 1);
        assert_eq!(super::memory(page, Level::Page), memory);
        assert_eq!(
            leaf_frame(page, Level::Page),
            SOMEWHERE + Level::Page.span(),
            "the large page's PAT bit moves to bit 7, leaving bit 12 to the address"
        );

        let huge = encode(Entry::Leaf {
            kind: OPEN,
            level: Level::Pointer,
            frame: SOMEWHERE,
            memory,
        });
        let kept = narrowed(huge, Level::Pointer, Level::Directory, 2);
        assert_eq!(super::memory(kept, Level::Directory), memory);
        assert_eq!(
            leaf_frame(kept, Level::Directory),
            SOMEWHERE + 2 * Level::Directory.span()
        );
    }

    #[test]
    fn narrowing_a_leaf_describes_the_same_memory_one_level_down() {
        let large = leaf_of(OPEN, Level::Directory);
        for slot in [0, 1, 511] {
            let page = narrowed(large, Level::Directory, Level::Page, slot);
            assert_eq!(
                leaf_frame(page, Level::Page),
                SOMEWHERE + slot * Level::Page.span(),
                "the slice of the region this entry describes"
            );
            assert_eq!(
                writable(page),
                writable(large),
                "with the permissions the entry it replaces gave"
            );
            assert_eq!(
                page & PageTableFlags::HUGE_PAGE.bits(),
                0,
                "and without the bit, a page table's entries being memory anyway"
            );
        }

        let huge = leaf_of(OPEN, Level::Pointer);
        let kept = narrowed(huge, Level::Pointer, Level::Directory, 3);
        assert_eq!(
            leaf_frame(kept, Level::Directory),
            SOMEWHERE + 3 * Level::Directory.span()
        );
        assert_ne!(
            kept & PageTableFlags::HUGE_PAGE.bits(),
            0,
            "a slice of a gigabyte is still memory rather than a table"
        );
    }

    #[test]
    fn an_entry_the_processor_has_written_into_still_says_the_same_thing() {
        let value = leaf_of(OPEN, Level::Page);
        let touched = value | PageTableFlags::ACCESSED.union(PageTableFlags::DIRTY).bits();

        assert!(
            unchanged(touched, value),
            "the accessed and dirty bits are the processor's own note, not a \
             difference worth storing over"
        );
        assert!(
            !unchanged(value & !PageTableFlags::WRITABLE.bits(), value),
            "while a permission that differs is a different entry"
        );
        assert!(
            !unchanged(value, leaf_of(OPEN, Level::Page) + Level::Page.span()),
            "and so is memory somewhere else"
        );
    }

    #[test]
    fn an_address_is_never_mistaken_for_a_permission() {
        // What an entry names is a page, so the bits below one are not part of
        // the address and cannot reach the flags kept there.
        let value = leaf_of(OPEN, Level::Directory);
        let stray = Entry::Leaf {
            kind: OPEN,
            level: Level::Directory,
            frame: PhysAddr::new(SOMEWHERE.as_u64() + Level::Page.span() - 1),
            memory: PatIndex::WRITE_BACK,
        };

        assert_eq!(
            encode(stray),
            value,
            "an address inside a page names that page and nothing else"
        );
    }
}
