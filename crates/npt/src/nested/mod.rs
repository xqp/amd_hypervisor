//! Nested page tables for a guest's guest, composed out of the guest's own and
//! these.
//!
//! A guest that runs a guest of its own with nested paging gives it nested
//! page tables mapping the guest's guest's physical addresses to what the guest
//! calls physical. The processor walks one set of nested tables, not two, and
//! the guest's tables name the guest's addresses, which mean nothing to the
//! machine — handed to the processor as they are, they would reach the
//! hypervisor's own memory and every device it answers for. So the guest's
//! guest runs on tables composed here instead, mapping its physical addresses
//! straight to the machine's: the guest's tables followed by these.
//!
//! This module is the mechanism and none of the policy. What one composed leaf
//! is to say — the guest's walk, what these tables say of the address it
//! arrives at, the size, the permissions and the memory type — is decided by
//! whoever runs the guest's guest, and handed to [`Composer::install`] with the
//! walk it was decided from. What is here is building and keeping the trees
//! that leaf goes into, and keeping them true to the guest's tables as the
//! guest edits them.
//!
//! # Built as it is asked for, shared by every processor
//!
//! A composed tree starts empty, and a leaf is described the first time the
//! guest's guest touches an address. One tree serves every processor running a
//! guest's guest on the same guest's tables ([`RootKey`]), and describing an
//! address takes no lock where the tables on the way to it exist: entries are
//! atomics, a table is linked by a compare-exchange, and the loser of one
//! follows the winner's table — as in these tables themselves.
//!
//! # True to the guest's tables
//!
//! The guest edits its nested tables with ordinary stores, and nothing exits
//! unless something arranges it. So every page of the guest's that a composed
//! table shadows has its writes watched ([`Npt::track`]): a write faults, the
//! caller performs it and reports it to [`Composer::written`], and every
//! composed entry derived from what it overwrote is taken away before the guest
//! goes on. The guest flushing its guest's translations then costs one
//! hardware flush and nothing here, which is the point of the whole design.
//!
//! Watching a page takes write permission away, which a processor still
//! holding the writable translation does not notice until a barrier has
//! passed. Rather than a barrier per page, a page starts out pending, composed
//! entries are derived from it at once, and [`Composer::settle_pending`] passes
//! one barrier for every page pending and then compares each one's composed
//! entries against what the page says now — which catches any write that
//! slipped past before the barrier, and is done before any point at which the
//! guest is entitled to see its edits.
//!
//! A page that cannot be watched — the budget for watching is spent, or the
//! guest writes it without pause — is unsynced instead: its writes go
//! unreported, and at every point the guest flushes its guest's translations
//! every composed entry derived from it is compared against what it says then
//! and taken away where it no longer follows ([`Composer::sync`]) — exactly
//! what the guest is owed of a translation buffer. A page that comes through
//! such a point unchanged is watched again. Only where no more pages can be
//! unsynced does its tree's root go into a mode in which the whole tree is
//! emptied at every such point instead ([`Composer::flush`]), at the price of
//! describing everything again.
//!
//! # Pages held for what they say
//!
//! Something other than a tree may be built out of a page of the guest's — a
//! map of the guest's that the processor is to consult, combined with one of
//! this hypervisor's — and be worth keeping for as long as the page says the
//! same. Such a page is held ([`Composer::hold`]): its writes are watched and
//! reported as a shadowed page's are, and every write reported to it, and
//! watching it given up, moves one count ([`Composer::rewritten`]). What was
//! built out of the page while the count read some value is current for as
//! long as it still does — once watching the page is in force on every
//! processor, which it is not while it is pending.
//!
//! # Describing an address, against a guest writing its tables
//!
//! A description reads the guest's entries and then installs what it derived
//! from them, and a write can land in between. So the leaf goes in withheld —
//! written where it belongs but not present, so that no page walker can use
//! it — and every entry the walk read is read again before a compare-exchange
//! commits it; an entry that has changed means everything this description
//! installed is taken back out, without the leaf ever having been seen. That
//! is enough on its own: a write the second reading misses is one that comes
//! after it, and every composed table the description used was registered for
//! that write's page before the reading — so the write's report finds the
//! composed entry derived from what it overwrote, the leaf itself, withheld or
//! committed, or a table above it, and takes it away. A barrier for what these
//! tables themselves stopped saying ([`Npt::tightened`]) and a tree emptied
//! meanwhile take a description back the same way.
//!
//! Withholding the leaf is what makes taking a description back free. One a
//! page walker could have used for a moment would have to be flushed from
//! every processor that might have cached it, which is a barrier — and taking
//! back is exactly what happens when the guest has just changed its mind and
//! may already have flushed, or when these tables have just been made stricter
//! and the barrier for that has already passed. A table linked on the way is
//! present at once and owes nothing of the kind: it describes nothing but the
//! leaves descriptions commit into it, each checked on its own.
//!
//! # Never reused while it can be read
//!
//! A composed table is taken away by clearing the entry that names it, and
//! retired: every entry of it is replaced by a mark that describes nothing and
//! that no description can install over, and every table below it is retired
//! too. A retired frame is freed only once every processor that was inside a
//! guest has left it — the processor caches entries above a leaf as well as the
//! leaf — and every processor that was describing an address when it was
//! retired has finished, so that nothing still holding the table builds
//! anything on a frame something else is about to be.

mod layout;
mod pool;
mod roots;
mod shadow;
mod tracker;

use core::{
    ops::Range,
    sync::atomic::{AtomicU32, AtomicU64, Ordering, fence},
};

use log::info;
use paging::{DirectMap, Frames, cpu::PatIndex};
use spin::Mutex;
use svm::exit::NestedPageFault;
use x86_64::{
    PhysAddr,
    structures::paging::{PageTableFlags, PageTableIndex},
};

pub use self::{
    layout::{Chain, Link, NptFormat},
    roots::{RootKey, RootRef},
};
use self::{
    layout::{Mapping, Plan, Source, dirty, masked, plan},
    pool::{KEPT, Pool},
    roots::{Root, Roots, WARM},
    shadow::Shadows,
    tracker::{Shadow, Tracker},
};
use crate::{
    Access, Kind, Npt, NptError,
    tree::{
        entry::{self, Entry, encode},
        walk::{self, Level},
    },
};

/// The trees composed for a guest's guests, and everything keeping them true
/// to the guest's tables.
#[derive(Debug)]
pub struct Composer {
    /// The frames the trees are built out of.
    pool: Pool,
    /// What each of those frames is, where it is a table.
    shadows: Shadows,
    /// The guest's pages the trees shadow.
    tracker: Mutex<Tracker>,
    /// The trees.
    roots: Roots,
    /// The first of the tables taken away and not yet retired, threaded
    /// through their records.
    queue: Mutex<u32>,
    /// Held while a barrier is passed for the pages pending, so that two
    /// processors do not pass two for the same pages.
    settling: Mutex<()>,
    /// Held while frames are reclaimed.
    reclaiming: Mutex<()>,
    /// How many of the guest's pages are pending, for a reader without the
    /// tracker's lock.
    pending: AtomicU32,
    /// How many of the guest's pages the list of unsynced pages names, for a
    /// reader without the tracker's lock.
    unsynced: AtomicU32,
    /// How many writes have been reported to pages held for their contents,
    /// and how many times watching one was given up.
    rewritten: AtomicU64,
    /// What has happened to the composed tables, for whoever reports on them.
    counts: Counts,
}

/// Counts of what has happened to the composed tables since they were made,
/// each relaxed and read by nothing but a report.
#[derive(Debug)]
struct Counts {
    /// Leaves put in place.
    placed: AtomicU64,
    /// Descriptions overtaken by a change and taken back.
    raced: AtomicU64,
    /// Tables written too often to watch.
    flooded: AtomicU64,
    /// Pages whose watching was given up on.
    forsaken: AtomicU64,
    /// Times frames were reclaimed.
    reclaimed: AtomicU64,
    /// Times an unsynced page was brought up to date and watched again. Read
    /// against `flooded`: when the two track each other, pages are being
    /// unwatched and rewatched in a loop rather than settling.
    rewatched: AtomicU64,
    /// Calls to [`Composer::written`] and the timestamp ticks spent in them,
    /// which is the cost a guest's writes of its own tables put on its exits.
    written_calls: AtomicU64,
    written_ticks: AtomicU64,
    /// Working calls to [`Composer::sync`] — those a flush point found
    /// anything unsynced — and the timestamp ticks spent in them, which is the
    /// cost the flush points put on bringing unsynced pages up to date.
    sync_calls: AtomicU64,
    sync_ticks: AtomicU64,
    /// The most pages the unsynced list has held at once.
    unsynced_peak: AtomicU32,
}

/// One more of something counted.
fn count(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Adds the timestamp ticks from `start` until now to `counter`, for the time
/// spent in a measured span. Wrapping, because only the difference is read.
fn count_ticks(counter: &AtomicU64, start: u64) {
    counter.fetch_add(
        processor::timestamp().wrapping_sub(start),
        Ordering::Relaxed,
    );
}

/// What a description of one address of a guest's guest is to say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComposedLeaf {
    /// The guest's guest's physical address being described, which the leaf
    /// covers.
    pub l2: PhysAddr,
    /// The level the leaf describes a region at.
    pub level: Level,
    /// Where in the machine's memory the region the leaf describes begins.
    pub frame: PhysAddr,
    /// What the guest's guest may do there.
    pub access: Access,
    /// Its memory type.
    pub memory: PatIndex,
    /// Whether the leaf marks the region supervisor, as the guest's tables
    /// do: what lets the guest's guest's supervisor code execute there under
    /// the guest-mode execute trap. Only a tree whose key has the trap holds
    /// such a leaf, which under any other permits nothing at all.
    pub supervisor: bool,
}

/// When a description began, which is what it is checked against once it has
/// installed what it derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fill {
    /// [`Npt::tightened`] when it began.
    tightened: u64,
    /// How many times the tree had been emptied when it began.
    zaps: u64,
}

/// What became of a description.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Installed {
    /// The leaf is in place. Where `settle` says so, enough of the guest's
    /// pages are pending that the barrier for them should be passed now
    /// rather than at the guest's next flush point.
    Placed {
        /// Whether [`Composer::settle_pending`] is owed now.
        settle: bool,
    },
    /// Something the description was derived from changed while it was being
    /// made, and nothing of it is in place: the address is to be described
    /// again from the start.
    Raced,
}

/// How far watching a page held for its contents has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    /// Every processor writing it faults.
    Everywhere,
    /// Only the processors that entered the guest since watching began:
    /// [`Composer::settle_pending`] is owed before its contents can be built
    /// on.
    Pending,
}

/// What a write the guest made to one of its watched pages came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    /// Whether the page is written so often that a tree composed from it has
    /// given up watching and is emptied at every flush point instead.
    pub flooded: bool,
}

/// One composed leaf derived from one of the guest's pending pages, as the
/// comparison that settles the page sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shadowed {
    /// The tree it is in.
    pub key: RootKey,
    /// The leaf, with the first guest's guest's physical address it describes.
    pub leaf: ComposedLeaf,
    /// The guest's entry it was derived from, as the entry is now.
    pub entry: u64,
}

impl Composer {
    /// The pool and everything kept beside it, carved out of `frames` for a
    /// machine of `processors` processors.
    ///
    /// # Errors
    ///
    /// [`NptError::OutOfFrames`] if the chunk cannot spare the pool and its
    /// records, or [`NptError::Unreachable`] if the window does not reach
    /// them.
    pub fn create(
        frames: &mut Frames,
        window: DirectMap,
        processors: usize,
    ) -> Result<Self, NptError> {
        let pool = Pool::create(frames, window, processors)?;
        let shadows = Shadows::create(frames, window, pool.count())?;
        let tracker = Tracker::create(frames, window, TRACKED, NOTED, UNSYNCED)?;
        // A root for every slot of every processor at once, and the roots kept
        // unheld besides, so that a slot asking for a root always finds room.
        let roots = Roots::create(
            frames,
            window,
            vcpu::AUXILIARY_BLOCKS * processors.max(1) + WARM,
        )?;
        Ok(Self {
            pool,
            shadows,
            tracker: Mutex::new(tracker),
            roots,
            queue: Mutex::new(NONE),
            settling: Mutex::new(()),
            reclaiming: Mutex::new(()),
            pending: AtomicU32::new(0),
            unsynced: AtomicU32::new(0),
            rewritten: AtomicU64::new(0),
            counts: Counts {
                placed: AtomicU64::new(0),
                raced: AtomicU64::new(0),
                flooded: AtomicU64::new(0),
                forsaken: AtomicU64::new(0),
                reclaimed: AtomicU64::new(0),
                rewatched: AtomicU64::new(0),
                written_calls: AtomicU64::new(0),
                written_ticks: AtomicU64::new(0),
                sync_calls: AtomicU64::new(0),
                sync_ticks: AtomicU64::new(0),
                unsynced_peak: AtomicU32::new(0),
            },
        })
    }

    /// Logs what the composed tables hold and have come to: the pool, the
    /// trees, the guest's pages watched for them and what watching has cost
    /// the guest's own tables, and what has happened since they were made.
    pub fn describe(&self, npt: &Npt, who: &str) {
        // Debug, not Info: this periodic description recurs often enough to
        // swamp a ring-buffer log, so it is kept off at the default Info level.
        if !log::log_enabled!(log::Level::Debug) {
            return;
        }
        let (trees, held, flushed) = {
            let clock = self.roots.lock();
            self.roots.census(&clock)
        };
        let watched = self.tracker.lock().used();
        info!(
            "{who}: composed nested tables hold {} of {} pool frames, {} retired; {trees} trees, \
             {held} held and {flushed} emptied at flush points",
            self.pool
                .count()
                .saturating_sub(self.pool.free())
                .saturating_sub(self.pool.retired()),
            self.pool.count(),
            self.pool.retired(),
        );
        info!(
            "{who}: {watched} of the guest's pages are watched for them, {} not yet everywhere, \
             {} unsynced, at {} frames of the guest's own tables",
            self.pending(),
            self.unsynced.load(Ordering::Relaxed),
            npt.tracking(),
        );
        let counts = &self.counts;
        info!(
            "{who}: {} leaves composed, {} descriptions overtaken, {} tables written too often to \
             watch, {} pages given up on, {} reclaims",
            counts.placed.load(Ordering::Relaxed),
            counts.raced.load(Ordering::Relaxed),
            counts.flooded.load(Ordering::Relaxed),
            counts.forsaken.load(Ordering::Relaxed),
            counts.reclaimed.load(Ordering::Relaxed),
        );
        let written_calls = counts.written_calls.load(Ordering::Relaxed);
        let written_ticks = counts.written_ticks.load(Ordering::Relaxed);
        let sync_calls = counts.sync_calls.load(Ordering::Relaxed);
        let sync_ticks = counts.sync_ticks.load(Ordering::Relaxed);
        info!(
            "{who}: {} pages rewatched, unsynced list peaked at {}; {written_calls} writes handled \
             in {written_ticks} ticks ({} each), {sync_calls} flush-point syncs in {sync_ticks} \
             ticks ({} each)",
            counts.rewatched.load(Ordering::Relaxed),
            counts.unsynced_peak.load(Ordering::Relaxed),
            written_ticks.checked_div(written_calls).unwrap_or(0),
            sync_ticks.checked_div(sync_calls).unwrap_or(0),
        );
    }

    /// Holds the tree for `key`, building it where none is built.
    ///
    /// # Errors
    ///
    /// [`NptError::OutOfFrames`] if there is no frame for its root table even
    /// once frames have been reclaimed, or [`NptError::BarrierIncomplete`] if
    /// reclaiming them could not be finished.
    pub fn root(&self, npt: &Npt, key: RootKey) -> Result<RootRef, NptError> {
        self.top_up(npt)?;
        let root = {
            let mut clock = self.roots.lock();
            *clock += 1;
            let now = *clock;
            if let Some(root) = self.roots.find(&clock, key) {
                if let Some(record) = self.roots.get(root) {
                    record.hold(now);
                }
                return Ok(root);
            }
            let root = if let Some(root) = self.roots.vacancy(&clock) {
                root
            } else {
                // Every record is built, so the roots kept unheld fill the room
                // left over: the one let go of longest ago gives way.
                let oldest = self
                    .roots
                    .oldest(&clock, false)
                    .ok_or(NptError::OutOfFrames)?;
                self.demolish(oldest);
                oldest
            };
            let table = self.pool.take().ok_or(NptError::OutOfFrames)?;
            let shadow = self.shadows.get(table).ok_or(NptError::OutOfFrames)?;
            shadow.build_root(root.0);
            let record = self.roots.get(root).ok_or(NptError::OutOfFrames)?;
            record.build(key, table, npt.tightened(), now);
            if key.format == NptFormat::Long4 {
                // What the root shadows is the key's own page, which nothing
                // moves.
                shadow.resource(key.l1_ncr3.align_down(PAGE), 0);
            }
            record.flush_on_flush(!self.watch(npt, record));
            root
        };
        self.retire(npt);
        Ok(root)
    }

    /// Lets go of a tree a slot held.
    ///
    /// A tree no slot holds stays built, for as long as no more than
    /// [`WARM`] are; past that the one let go of longest ago is taken apart.
    pub fn release(&self, npt: &Npt, root: RootRef) {
        {
            let mut clock = self.roots.lock();
            *clock += 1;
            let now = *clock;
            let Some(record) = self.roots.get(root) else {
                return;
            };
            if record.let_go(now) == 0
                && self.roots.warm(&clock) > WARM
                && let Some(oldest) = self.roots.oldest(&clock, false)
            {
                self.demolish(oldest);
            }
        }
        self.retire(npt);
    }

    /// The value a block names the tree by, in its nested table root field,
    /// or `None` for a reference to no tree.
    #[must_use]
    pub fn root_address(&self, root: RootRef) -> Option<PhysAddr> {
        let record = self.roots.get(root)?;
        record.built().then(|| self.pool.frame(record.table()))
    }

    /// Whether the tree already lets the access `cause` describes reach `l2`:
    /// another processor described it since the guest's guest faulted.
    #[must_use]
    pub fn satisfies(&self, root: RootRef, l2: PhysAddr, cause: NestedPageFault) -> bool {
        let Some(record) = self.roots.get(root) else {
            return false;
        };
        let _reading = self.pool.read();
        let mut table = record.table();
        let mut level = Some(Level::Root);
        while let Some(at) = level {
            let Ok(value) = self.load(table, at.index(l2)) else {
                return false;
            };
            if !entry::present(value) {
                return false;
            }
            if entry::leaf(value, at) {
                return permits(value, cause, record.key().gmet);
            }
            let Some(child) = self.child(value, at) else {
                return false;
            };
            table = child;
            level = under(at);
        }
        false
    }

    /// Starts describing an address of the guest's guest under `root`: makes
    /// sure this processor has the frames a description can take, and answers
    /// what the description is checked against once it has installed what it
    /// derived.
    ///
    /// Called before the guest's tables are walked, so that a barrier passed
    /// or a tree emptied while the walk is being made is one the check sees.
    ///
    /// # Errors
    ///
    /// [`NptError::OutOfFrames`] if this processor cannot be given the frames
    /// even once frames have been reclaimed, or [`NptError::BarrierIncomplete`]
    /// if reclaiming them could not be finished.
    pub fn begin(&self, npt: &Npt, root: RootRef) -> Result<Fill, NptError> {
        self.top_up(npt)?;
        let record = self.roots.get(root).ok_or(NptError::OutOfFrames)?;
        Ok(Fill {
            tightened: npt.tightened(),
            zaps: record.zaps(),
        })
    }

    /// Installs `leaf` in the tree `root`, derived from the guest's entries
    /// `chain` in a description that began as `fill`.
    ///
    /// Every table on the way to it that does not exist is built, a shadow of
    /// one of the guest's tables registered for the guest's page before
    /// anything can reach it, and every table on the way that no longer
    /// describes what the walk found is taken away and built afresh. Where
    /// something finer than the leaf is already described, the leaf is
    /// installed at the finer level, which describes the same memory.
    ///
    /// The leaf is written withheld from the page walker, and committed only
    /// once every entry of `chain` has been read again and found unchanged.
    ///
    /// # Errors
    ///
    /// [`NptError::Malformed`] if `chain` is not a walk of the tree's format
    /// to a leaf at `leaf.l2`, or the leaf is not one a composed table can
    /// hold — at the root's level, or for memory not aligned to its size — or
    /// [`NptError::Unreachable`] if the window does not reach a table.
    pub fn install(
        &self,
        npt: &Npt,
        root: RootRef,
        leaf: ComposedLeaf,
        chain: &Chain,
        fill: Fill,
    ) -> Result<Installed, NptError> {
        if leaf.level == Level::Root || !leaf.frame.is_aligned(leaf.level.span()) {
            return Err(NptError::Malformed);
        }
        let record = self.roots.get(root).ok_or(NptError::Malformed)?;
        let key = record.key();
        let plan =
            plan(key.format, key.l1_ncr3, chain, leaf.l2.as_u64()).ok_or(NptError::Malformed)?;
        let mut made = Made::new();
        let placed = {
            let _reading = self.pool.read();
            let placed = self.descend(npt, root, record, &plan, leaf, &mut made);
            // The withheld leaf before the entries are read again, so that a
            // write the reading misses is one whose report finds the leaf or
            // what it hangs from.
            fence(Ordering::SeqCst);
            let placed = placed.map(|placed| {
                placed
                    && self.unchanged(chain, key.format.width())
                    && npt.tightened() == fill.tightened
                    && record.zaps() == fill.zaps
                    && self.commit(&made)
            });
            if !matches!(placed, Ok(true)) {
                self.undo(&made);
            }
            placed
        };
        self.retire(npt);
        Ok(if placed? {
            count(&self.counts.placed);
            Installed::Placed {
                settle: self.pending() > PENDING_LIMIT,
            }
        } else {
            count(&self.counts.raced);
            Installed::Raced
        })
    }

    /// Takes away every composed entry derived from what a write of the bytes
    /// `bytes` of the guest's page `page` overwrote, now that the write has
    /// been performed.
    ///
    /// No translation buffer is flushed: one still holding a translation
    /// derived from what the guest overwrote is exactly what the guest has to
    /// flush itself, and does.
    pub fn written(&self, npt: &Npt, page: PhysAddr, bytes: Range<u16>) -> Written {
        let start = processor::timestamp();
        // The write before the composed entries are read: the other half of
        // what a description does between withholding its leaf and reading
        // the guest's entries again, so that either the description sees the
        // write or this sees the leaf.
        fence(Ordering::SeqCst);
        let mut flooded = false;
        {
            let mut tracker = self.tracker.lock();
            for shadow in tracker.shadows(&self.shadows, page) {
                let Some(record) = self.shadows.get(shadow.table) else {
                    continue;
                };
                let (Some((_, mapping)), Some(form)) =
                    (record.registration(shadow.which), record.form())
                else {
                    continue;
                };
                if let Some(derived) = mapping.derived(bytes.start, bytes.end) {
                    for index in derived {
                        self.zap(shadow.table, index, form.level);
                    }
                }
                flooded |= record.writes.fetch_add(1, Ordering::Relaxed) >= FLOOD;
            }
            // Not worth watching: unsynced, and where it cannot be, every
            // tree composed from it that was written too often gives up
            // watching anything.
            if flooded {
                count(&self.counts.flooded);
                if !tracker.unsync(npt, page) {
                    self.give_up(&tracker, page);
                }
                self.publish(&tracker);
                self.counts
                    .unsynced_peak
                    .fetch_max(self.unsynced.load(Ordering::Relaxed), Ordering::Relaxed);
            }
            // Releasing, after the write: a holder that finds the count moved
            // finds the write in the page.
            if tracker.held(page) {
                self.rewritten.fetch_add(1, Ordering::Release);
            }
        }
        self.retire(npt);
        count(&self.counts.written_calls);
        count_ticks(&self.counts.written_ticks, start);
        Written { flooded }
    }

    /// Stops relying on the guest's page `page` being watched: every tree
    /// composed from it is emptied now and at every flush point from here on,
    /// and once nothing composed from it is left the page's writes are given
    /// back.
    ///
    /// What a write to the page that cannot be reported is answered with: one
    /// the guest makes in a way nothing can perform for it, or one its guest
    /// makes through a leaf the guest gave it onto a page of its own tables.
    /// The trees composed from the page stop counting on being told, and fall
    /// back on what a translation buffer owes the guest: nothing it edited
    /// survives its next flush point. A tree's root shadowing the page, which
    /// emptying leaves where it is, lets go of the page now and is registered
    /// again at the flush point that clears the mode; every other table
    /// composed from it goes with the emptying.
    ///
    /// A page held for its contents has its writes given back now, whatever
    /// still holds it, and its holders are told by [`Composer::rewritten`]:
    /// what they built on it is no longer kept current.
    pub fn forsake(&self, npt: &Npt, page: PhysAddr) {
        count(&self.counts.forsaken);
        {
            let mut tracker = self.tracker.lock();
            for shadow in tracker.shadows(&self.shadows, page) {
                if let Some(tree) = self
                    .shadows
                    .get(shadow.table)
                    .and_then(shadow::Record::form)
                    .and_then(|form| self.roots.get(RootRef(form.root)))
                {
                    tree.flush_on_flush(true);
                    self.empty(tree);
                }
            }
            while let Some(root) = tracker.shadows(&self.shadows, page).find(|shadow| {
                self.shadows
                    .get(shadow.table)
                    .and_then(shadow::Record::form)
                    .is_some_and(|form| form.kind == shadow::Kind::Root)
            }) {
                tracker.unregister(&self.shadows, npt, page, root);
            }
            if tracker.unwatch(npt, page) {
                self.rewritten.fetch_add(1, Ordering::Release);
            }
            self.publish(&tracker);
        }
        self.retire(npt);
    }

    /// Holds the guest's page `page` for its contents: its writes are watched,
    /// from now where they were not, until it is let go of with
    /// [`Composer::unhold`] — and answers how far watching it has come, or
    /// `None` where it cannot be watched at all: it is not the guest's memory,
    /// watching it would take more than the budget has left, or there is no
    /// room to note it. Nothing is held then.
    pub fn hold(&self, npt: &Npt, page: PhysAddr) -> Option<Held> {
        let mut tracker = self.tracker.lock();
        let held = tracker.hold(npt, page).ok();
        self.publish(&tracker);
        held.map(|everywhere| {
            if everywhere {
                Held::Everywhere
            } else {
                Held::Pending
            }
        })
    }

    /// Lets go of one hold of the guest's page `page`, and stops watching its
    /// writes where nothing else holds it and no composed table shadows it.
    pub fn unhold(&self, npt: &Npt, page: PhysAddr) {
        let mut tracker = self.tracker.lock();
        tracker.unhold(npt, page);
        self.publish(&tracker);
    }

    /// How many writes have been reported to pages held for their contents,
    /// and how many times watching one of them was given up.
    ///
    /// Acquiring, so that whoever reads the pages after finding this as it
    /// was finds every write it counted.
    #[must_use]
    pub fn rewritten(&self) -> u64 {
        self.rewritten.load(Ordering::Acquire)
    }

    /// Answers a point at which the guest is entitled to see its edits to its
    /// tables, for the pages unsynced: every composed entry derived from each
    /// is compared against what the page says now, and taken away where
    /// `judge` does not keep it — and a page whose entries were all kept is
    /// watched again, from now.
    ///
    /// Every unsynced page is compared, not only those of the tree the point
    /// is for: a page watched again stops being compared at the points of
    /// every tree composed from it, so each has to have been brought up to
    /// date first. Watching it again takes effect everywhere at the barrier
    /// [`Composer::settle_pending`] passes, which is asked next at the same
    /// point and compares the page once more, against a write that slipped in
    /// between.
    ///
    /// One load where nothing is unsynced. `judge` is asked with the
    /// composer's locks held, and so must ask nothing of the composer itself.
    pub fn sync(&self, npt: &Npt, mut judge: impl FnMut(Shadowed) -> bool) {
        if self.unsynced.load(Ordering::Relaxed) == 0 {
            return;
        }
        let start = processor::timestamp();
        {
            let mut tracker = self.tracker.lock();
            for at in 0..tracker.listed() {
                let Some(page) = tracker.unsynced(at) else {
                    continue;
                };
                let mut kept = true;
                for shadow in tracker.shadows(&self.shadows, page) {
                    kept &= self.resync(page, shadow, &mut judge);
                }
                if kept && tracker.rewatch(npt, page) {
                    count(&self.counts.rewatched);
                    // Counted afresh, now that its writes are reported again.
                    for shadow in tracker.shadows(&self.shadows, page) {
                        if let Some(record) = self.shadows.get(shadow.table) {
                            record.writes.store(0, Ordering::Relaxed);
                        }
                    }
                }
            }
            tracker.prune();
            self.publish(&tracker);
        }
        self.retire(npt);
        count(&self.counts.sync_calls);
        count_ticks(&self.counts.sync_ticks, start);
    }

    /// How many of the guest's pages are pending: watched only on the
    /// processors that entered the guest since watching began.
    #[must_use]
    pub fn pending(&self) -> u32 {
        self.pending.load(Ordering::Relaxed)
    }

    /// Passes one barrier for every page pending, then compares every composed
    /// entry derived from each of them against what the page says now, and
    /// takes away the ones `judge` does not keep.
    ///
    /// Every processor writing one of those pages faults once the barrier has
    /// passed, so a write the comparison does not catch is one that is
    /// reported. A composed entry linking a table below is compared here,
    /// against the entry of the guest's that named the table; `judge` decides
    /// for every leaf, asked with the composer's locks held, and so must ask
    /// nothing of the composer itself.
    ///
    /// # Errors
    ///
    /// [`NptError::BarrierIncomplete`] if a processor did not leave the guest,
    /// which leaves the pages pending.
    pub fn settle_pending(
        &self,
        npt: &Npt,
        mut judge: impl FnMut(Shadowed) -> bool,
    ) -> Result<(), NptError> {
        // Asked first without a lock, because this is asked at every flush
        // point and nearly always finds nothing: a page that becomes pending
        // after this load is one whose watching began after the point, which
        // the next one settles.
        if self.pending() == 0 {
            return Ok(());
        }
        let _one = self.settling.lock();
        if self.pending() == 0 || self.tracker.lock().settle() == 0 {
            return Ok(());
        }
        if let Err(cause) = npt.settle_watching() {
            self.tracker.lock().unsettled();
            return Err(cause);
        }
        {
            let mut tracker = self.tracker.lock();
            for page in tracker.settling() {
                for shadow in tracker.shadows(&self.shadows, page) {
                    self.resync(page, shadow, &mut judge);
                }
            }
            tracker.settled();
            self.publish(&tracker);
        }
        self.retire(npt);
        Ok(())
    }

    /// Answers a point at which the guest is entitled to see its edits to the
    /// tables of tree `root`: a tree in which something could not be watched
    /// is emptied, and starts watching again where its root can be watched.
    ///
    /// Answers whether it was emptied.
    pub fn flush(&self, npt: &Npt, root: RootRef) -> bool {
        let Some(record) = self.roots.get(root) else {
            return false;
        };
        if !self.flush_root(npt, record) {
            return false;
        }
        self.retire(npt);
        true
    }

    /// Answers an all-address-space flush point for this guest: every built
    /// tree whose source could not be watched is emptied, including cached
    /// trees no slot holds. Trees whose sources are watched are left intact.
    ///
    /// The root-record lock keeps cached roots from being released or rebuilt
    /// while they are scanned. Retirement happens only after it is let go.
    pub fn flush_all(&self, npt: &Npt) {
        {
            let held = self.roots.lock();
            for record in self.roots.built(&held) {
                self.flush_root(npt, record);
            }
        }
        self.retire(npt);
    }

    /// Empties tree `root` if these tables have been made stricter since it
    /// was last emptied for that, so that nothing derived from what they used
    /// to say is entered.
    ///
    /// Asked at every entry of a guest's guest, after the processor has said
    /// it is entering: a barrier it was not made to leave for is one it reads
    /// here.
    ///
    /// Which is also why the tables it takes away are only queued, for
    /// whatever the composer does next to retire: a processor that has said
    /// it is entering is one every barrier waits for, so it takes no lock
    /// anything waiting for a barrier could hold, and does nothing that takes
    /// long.
    pub fn refresh(&self, npt: &Npt, root: RootRef) {
        let Some(record) = self.roots.get(root) else {
            return;
        };
        let now = npt.tightened();
        if record.epoch() == now {
            return;
        }
        self.empty(record);
        record.emptied_for(now);
    }

    /// Frees every retired frame, and takes trees apart — those no slot holds
    /// first, then those held longest ago — until enough of the pool is free.
    ///
    /// One barrier for all of it: trees are taken apart until what they give
    /// back and what was retired already is enough, and only then is what is
    /// retired freed.
    ///
    /// # Errors
    ///
    /// [`NptError::BarrierIncomplete`] if a processor did not leave the guest,
    /// in which case the frames stay retired.
    pub fn reclaim(&self, npt: &Npt) -> Result<(), NptError> {
        let _one = self.reclaiming.lock();
        count(&self.counts.reclaimed);
        self.retire(npt);
        let wanted = self.pool.count() / LOW_WATER;
        // Each tree is taken apart or emptied at most once: one emptied is
        // stamped as though just held, so the next oldest is found next.
        'trees: for held in [false, true] {
            for _ in 0..self.roots.capacity() {
                if self.pool.free() + self.pool.retired() >= wanted {
                    break 'trees;
                }
                {
                    let mut clock = self.roots.lock();
                    *clock += 1;
                    let now = *clock;
                    let Some(victim) = self.roots.oldest(&clock, held) else {
                        break;
                    };
                    if !held {
                        self.demolish(victim);
                    } else if let Some(record) = self.roots.get(victim) {
                        record.stamped(now);
                        self.empty(record);
                    }
                }
                self.retire(npt);
            }
        }
        self.recycle(npt)
    }

    /// Empties a fallback tree at a flush point, watching its root again
    /// where possible. The caller keeps the record built with a slot's hold
    /// or the root-record lock.
    fn flush_root(&self, npt: &Npt, record: &Root) -> bool {
        if !record.flushed() {
            return false;
        }
        // The root watched again before it is emptied rather than after: what
        // it held was derived while nothing reported the guest's writes to its
        // table, and only an emptying after the registration leaves nothing of
        // that behind — a page someone else already watches reports a write
        // only to the tables registered for it when the write is made.
        if self.watch(npt, record) {
            record.flush_on_flush(false);
        }
        self.empty(record);
        true
    }

    /// Makes sure this processor has the frames a description can take,
    /// reclaiming where the pool is short.
    fn top_up(&self, npt: &Npt) -> Result<(), NptError> {
        let short = self.pool.free() < self.pool.count() / LOW_WATER
            || self.pool.retired() >= RETIRED_LIMIT;
        if self.pool.top_up() >= KEPT && !short {
            return Ok(());
        }
        self.reclaim(npt)?;
        if self.pool.top_up() >= KEPT - 1 {
            Ok(())
        } else {
            Err(NptError::OutOfFrames)
        }
    }

    /// Walks down the tree to where `leaf` goes, building and replacing tables
    /// on the way, and puts it there withheld; answers whether it was put, or
    /// found there already — committed, or withheld by another description of
    /// exactly the same leaf, whose own check decides whether it stays.
    ///
    /// Gives up — answering `false`, with whatever it did recorded in `made`
    /// to be taken back — where a table on the way is being retired, where this
    /// processor runs out of frames, or where the tree keeps changing under it
    /// for longer than [`ATTEMPTS`] steps.
    fn descend(
        &self,
        npt: &Npt,
        root: RootRef,
        record: &Root,
        plan: &Plan,
        mut leaf: ComposedLeaf,
        made: &mut Made,
    ) -> Result<bool, NptError> {
        let mut table = record.table();
        if !self.sourced(npt, record, table, plan.root) {
            return Ok(false);
        }
        let mut level = Level::Root;
        for _ in 0..ATTEMPTS {
            let index = level.index(leaf.l2);
            let value = self.load(table, index)?;
            if frozen(value) {
                return Ok(false);
            }
            self.passed(table);
            let child = self.child(value, level);
            if level == leaf.level && child.is_none() {
                let wanted = leaf.encoded();
                if entry::unchanged(value, wanted) || value == withheld(wanted) {
                    return Ok(true);
                }
                if self
                    .exchange(table, index, value, withheld(wanted))?
                    .is_none()
                {
                    made.leaf = Some((table, index, wanted));
                    return Ok(true);
                }
                continue;
            }
            // A table is wanted below this entry: on the way to the leaf, or
            // already describing what the leaf would, more finely.
            let Some(below) = under(level) else {
                return Ok(false);
            };
            let source = plan.at(below);
            match child {
                Some(child)
                    if self
                        .shadows
                        .get(child)
                        .is_some_and(|shadow| shadow.describes(source)) =>
                {
                    table = child;
                    if level == leaf.level {
                        leaf = leaf.narrowed(below);
                    }
                    level = below;
                }
                // A table that no longer describes what the walk found, or a
                // leaf where the guest's tables now say something finer: taken
                // away, and the entry read again.
                Some(_) => self.replace(table, index, value, level)?,
                None if entry::present(value) => self.replace(table, index, value, level)?,
                None => {
                    let Some(built) = self.build(npt, root, record, source, below, leaf.l2) else {
                        return Ok(false);
                    };
                    let link = encode(Entry::Table {
                        frame: self.pool.frame(built),
                    });
                    if self.exchange(table, index, value, link)?.is_some() {
                        self.abandon(npt, built);
                        continue;
                    }
                    made.link(table, index, level, built);
                    table = built;
                    level = below;
                }
            }
        }
        Ok(false)
    }

    /// Whether the root table describes `source`, making it do so where it is
    /// a five-level root whose guest's table the first entry names has
    /// changed.
    ///
    /// Every other format's root is fixed by its key. A five-level root
    /// shadows the guest's table the first entry of the key's page names, and
    /// that entry changing — which its report empties the tree for — leaves
    /// the root shadowing a table it no longer describes, until the next
    /// description finds out and moves it.
    fn sourced(&self, npt: &Npt, record: &Root, table: u32, source: Source) -> bool {
        let Source::Shadow { page, parent, .. } = source else {
            return true;
        };
        let Some(shadow) = self.shadows.get(table) else {
            return false;
        };
        if shadow.describes(source) {
            return true;
        }
        let mut tracker = self.tracker.lock();
        // Asked again with the lock held: another processor may have moved it.
        if shadow.describes(source) {
            return true;
        }
        if let Some((old, _)) = shadow.registration(0) {
            tracker.unregister(&self.shadows, npt, old, Shadow { table, which: 0 });
        }
        self.empty(record);
        shadow.resource(page, parent);
        if !record.flushed()
            && tracker
                .register(
                    &self.shadows,
                    npt,
                    page,
                    Shadow { table, which: 0 },
                    Mapping::WHOLE,
                )
                .is_err()
        {
            record.flush_on_flush(true);
        }
        self.publish(&tracker);
        // The tree was emptied for the move, which this description began
        // before: it is described again.
        false
    }

    /// Builds the table at `level` describing `source` on the way to `l2`
    /// under tree `root`, registered for the guest's page it shadows where
    /// the tree watches anything — or `None` where this processor has no
    /// frame left for it.
    fn build(
        &self,
        npt: &Npt,
        root: RootRef,
        record: &Root,
        source: Source,
        level: Level,
        l2: PhysAddr,
    ) -> Option<u32> {
        let table = self.pool.take()?;
        let Some(shadow) = self.shadows.get(table) else {
            self.pool.give(table);
            return None;
        };
        let covered = level.span() * u64::from(ENTRIES);
        shadow.build(source, level, root.0, l2.as_u64() & !(covered - 1));
        if let Source::Shadow { page, mapping, .. } = source
            && !record.flushed()
            && !self.register(npt, page, table, 0, mapping)
        {
            record.flush_on_flush(true);
        }
        Some(table)
    }

    /// Registers whatever the root of tree `record` is derived from of the
    /// guest's pages and is not registered for yet; answers whether all of it
    /// is now.
    ///
    /// A four-level root shadows the key's page. A five-level root depends on
    /// the first entry of the key's page as a whole, and shadows the table
    /// that entry named when a description last moved it — nothing, until
    /// one has. The roots of the two legacy formats are derived from nothing
    /// of the guest's.
    fn watch(&self, npt: &Npt, record: &Root) -> bool {
        let table = record.table();
        let Some(shadow) = self.shadows.get(table) else {
            return false;
        };
        let key = record.key();
        let page = key.l1_ncr3.align_down(PAGE);
        let derived = match key.format {
            NptFormat::Long4 => [Some((0, page, Mapping::WHOLE)), None],
            NptFormat::Long5 => [
                Some((WHOLE, page, Mapping::FIRST)),
                // A root no description has moved still has the parent it was
                // built with, which no present entry of the guest's is.
                (shadow.parent() != 0).then(|| (0, shadow.page(), Mapping::WHOLE)),
            ],
            NptFormat::Pae3 | NptFormat::Legacy2 { .. } => [None, None],
        };
        let mut tracker = self.tracker.lock();
        let mut watched = true;
        for (which, page, mapping) in derived.into_iter().flatten() {
            if shadow.registration(which).is_none() {
                watched &= tracker
                    .register(&self.shadows, npt, page, Shadow { table, which }, mapping)
                    .is_ok();
            }
        }
        self.publish(&tracker);
        watched
    }

    /// Registers the table `table` for the guest's page `page`, which starts
    /// its writes being watched; answers whether that was possible.
    fn register(
        &self,
        npt: &Npt,
        page: PhysAddr,
        table: u32,
        which: usize,
        mapping: Mapping,
    ) -> bool {
        let mut tracker = self.tracker.lock();
        let registered = tracker
            .register(&self.shadows, npt, page, Shadow { table, which }, mapping)
            .is_ok();
        self.publish(&tracker);
        registered
    }

    /// Gives back a table nothing ever linked, because another processor
    /// linked one first.
    fn abandon(&self, npt: &Npt, table: u32) {
        self.unregister(npt, table);
        self.pool.give(table);
    }

    /// Takes away whatever registrations `table` has.
    fn unregister(&self, npt: &Npt, table: u32) {
        let Some(shadow) = self.shadows.get(table) else {
            return;
        };
        let mut tracker = self.tracker.lock();
        for which in [0, 1] {
            if let Some((page, _)) = shadow.registration(which) {
                tracker.unregister(&self.shadows, npt, page, Shadow { table, which });
            }
        }
        self.publish(&tracker);
    }

    /// Makes the leaf a description withheld present, if it is still there to
    /// be; answers whether the description stands — `false` where something
    /// took the leaf away or put something else in its place first.
    fn commit(&self, made: &Made) -> bool {
        let Some((table, index, wanted)) = made.leaf else {
            return true;
        };
        matches!(
            self.exchange(table, index, withheld(wanted), wanted),
            Ok(None)
        )
    }

    /// Takes back everything a description installed: its leaf, which was
    /// never committed, unless something has since taken it away or put
    /// something else in its place, and every table it linked, with
    /// everything below them.
    fn undo(&self, made: &Made) {
        if let Some((table, index, wanted)) = made.leaf {
            // Nothing writes an entry that is not present but software, so one
            // exchange either takes the leaf back or finds it already gone.
            let _ = self.exchange(table, index, withheld(wanted), 0);
        }
        for &(table, index, level, linked) in made.links().iter().rev() {
            while let Ok(value) = self.load(table, index) {
                if self.child(value, level) != Some(linked) {
                    break;
                }
                match self.exchange(table, index, value, 0) {
                    Ok(None) => {
                        self.enqueue(linked);
                        break;
                    }
                    Ok(Some(_)) => {}
                    Err(_) => break,
                }
            }
        }
    }

    /// Whether every entry the walk `chain` read still says what the walk
    /// read, each `width` bytes.
    fn unchanged(&self, chain: &Chain, width: u16) -> bool {
        let width = usize::from(width);
        chain.links().iter().all(|link| {
            let mut bytes = [0; 8];
            // SAFETY: a link's page is a page of ordinary memory the guest owns,
            // reached through the window the composer was built with, which
            // `Chain::push` requires of whoever added the link; one aligned
            // entry, which the guest may be writing meanwhile, read in one
            // access, is what the window's read is for.
            let read = unsafe {
                self.pool
                    .window()
                    .read(link.page + u64::from(link.offset), &mut bytes[..width])
            };
            read.is_ok() && u64::from_le_bytes(bytes) == link.value
        })
    }

    /// Compares every composed entry registration `shadow` derives from the
    /// guest's page `page` against what the page says now, taking away those
    /// that no longer follow from it; answers whether none was taken away.
    ///
    /// Called with the tracker's lock held, which keeps every table it reaches
    /// from being retired meanwhile.
    fn resync(
        &self,
        page: PhysAddr,
        shadow: Shadow,
        judge: &mut impl FnMut(Shadowed) -> bool,
    ) -> bool {
        let Some(record) = self.shadows.get(shadow.table) else {
            return true;
        };
        let (Some((_, mapping)), Some(form)) = (record.registration(shadow.which), record.form())
        else {
            return true;
        };
        let Some(tree) = self.roots.get(RootRef(form.root)) else {
            return true;
        };
        let key = tree.key();
        // A table that depends on one entry of the guest's as a whole — a
        // five-level root on the first entry of its key's page — is compared
        // once, against the entry it was moved to follow.
        if shadow.which == WHOLE {
            if self
                .guests(page, mapping.base, mapping.width)
                .is_some_and(|entry| record.parent() != masked(entry))
            {
                self.empty(tree);
                return false;
            }
            return true;
        }
        let end = mapping.base + mapping.width * mapping.count;
        let Some(indices) = mapping.derived(mapping.base, end) else {
            return true;
        };
        let mut kept = true;
        for index in indices {
            let Some(entry) = self.guests(page, mapping.source(index), mapping.width) else {
                continue;
            };
            let at = PageTableIndex::new_truncate(index);
            let Ok(value) = self.load(shadow.table, at) else {
                continue;
            };
            // A leaf still withheld is taken away rather than judged: the
            // walk it was derived from may have read a page this comparison
            // has already been through.
            let keep = if !entry::present(value) {
                !uncommitted(value)
            } else if let Some(child) = self.child(value, form.level) {
                // A split's leaves are writable only while the guest's large
                // page records a write, which the parent leaves out: one
                // cleaned by a write that slipped past takes them all away,
                // so that the next write through it is the guest's to see.
                self.shadows.get(child).is_some_and(|below| {
                    below.parent() == masked(entry)
                        && (dirty(entry)
                            || below
                                .form()
                                .is_some_and(|form| form.kind != shadow::Kind::Split))
                })
            } else {
                judge(Shadowed {
                    key,
                    leaf: ComposedLeaf::decoded(
                        value,
                        form.level,
                        PhysAddr::new_truncate(
                            record.base() + u64::from(index) * form.level.span(),
                        ),
                    ),
                    entry,
                })
            };
            if !keep {
                self.zap(shadow.table, index, form.level);
                kept = false;
            }
        }
        kept
    }

    /// Makes every tree a table composed from the guest's page `page` that was
    /// written too often is under give up watching anything: emptied now, and
    /// at every flush point from here on.
    fn give_up(&self, tracker: &Tracker, page: PhysAddr) {
        for shadow in tracker.shadows(&self.shadows, page) {
            if let Some(tree) = self
                .shadows
                .get(shadow.table)
                .filter(|record| record.writes.load(Ordering::Relaxed) > FLOOD)
                .and_then(shadow::Record::form)
                .and_then(|form| self.roots.get(RootRef(form.root)))
            {
                tree.flush_on_flush(true);
                self.empty(tree);
            }
        }
    }

    /// Publishes what the tracker counts for readers without its lock.
    fn publish(&self, tracker: &Tracker) {
        self.pending.store(tracker.pending(), Ordering::Relaxed);
        let listed = u32::try_from(tracker.listed()).unwrap_or(u32::MAX);
        self.unsynced.store(listed, Ordering::Relaxed);
    }

    /// The guest's entry of `width` bytes at byte `offset` of its page `page`,
    /// as it is now.
    fn guests(&self, page: PhysAddr, offset: u16, width: u16) -> Option<u64> {
        let mut bytes = [0; 8];
        // SAFETY: `page` is one the tracker holds, which a table was registered
        // for only after a walk read it as ordinary memory the guest owns; it
        // stays the guest's while it is registered, and one aligned entry the
        // guest may be writing meanwhile, read in one access, is what the
        // window's read is for.
        let read = unsafe {
            self.pool
                .window()
                .read(page + u64::from(offset), &mut bytes[..usize::from(width)])
        };
        read.ok().map(|()| u64::from_le_bytes(bytes))
    }

    /// Empties a tree: every entry of its root taken away, and every table
    /// below it retired.
    ///
    /// Counted first, so that a description that began before sees the count
    /// move and takes back whatever it put in.
    fn empty(&self, record: &Root) {
        record.emptying();
        let table = record.table();
        for index in 0..ENTRIES {
            self.zap(table, index, Level::Root);
        }
    }

    /// Takes a tree no slot holds apart: its record freed, and its root table
    /// retired with everything below it.
    fn demolish(&self, root: RootRef) {
        if let Some(record) = self.roots.get(root) {
            record.emptying();
            self.enqueue(record.demolish());
        }
    }

    /// Retires every table taken away since this was last done: each entry of
    /// each replaced by the mark nothing can install over, the tables below
    /// them taken away in turn, and its registrations given up.
    ///
    /// Done outside every other lock, by whoever took the tables away, as soon
    /// as it has let go of what it held — but for an entry of a guest's
    /// guest, which leaves them to whatever comes next: a page whose last
    /// table has gone stops being watched here.
    fn retire(&self, npt: &Npt) {
        while let Some(table) = self.dequeue() {
            let level = self
                .shadows
                .get(table)
                .and_then(shadow::Record::form)
                .map_or(Level::Page, |form| form.level);
            for index in 0..ENTRIES {
                let at = PageTableIndex::new_truncate(index);
                if let Ok(value) = self.swap(table, at, FROZEN)
                    && let Some(child) = self.child(value, level)
                {
                    self.enqueue(child);
                }
            }
            self.unregister(npt, table);
            self.pool.retire(table);
        }
    }

    /// Frees every retired frame, once a barrier has passed and every
    /// processor describing an address when they were retired has finished.
    ///
    /// # Errors
    ///
    /// [`NptError::BarrierIncomplete`] if a processor did not leave the guest,
    /// in which case the frames stay retired.
    fn recycle(&self, npt: &Npt) -> Result<(), NptError> {
        let retired = self.pool.take_retired();
        if retired.len() == 0 {
            return Ok(());
        }
        if let Err(cause) = npt.settle() {
            self.pool.requeue(retired);
            return Err(cause);
        }
        self.pool.synchronize();
        self.pool.recycle(retired);
        Ok(())
    }

    /// Takes the composed entry `index` of `table`, at `level`, away, and
    /// queues the table it named for retirement.
    ///
    /// A leaf still withheld is taken away like any other, so that the
    /// description that wrote it finds it gone and never commits it.
    fn zap(&self, table: u32, index: u16, level: Level) {
        let at = PageTableIndex::new_truncate(index);
        while let Ok(value) = self.load(table, at) {
            if !entry::present(value) && !uncommitted(value) {
                return;
            }
            match self.exchange(table, at, value, 0) {
                Ok(None) => {
                    if let Some(child) = self.child(value, level) {
                        self.enqueue(child);
                    }
                    return;
                }
                Ok(Some(_)) => {}
                Err(_) => return,
            }
        }
    }

    /// Takes the composed entry `index` of `table`, at `level`, away if it
    /// still says `value`, queueing the table it named for retirement.
    fn replace(
        &self,
        table: u32,
        index: PageTableIndex,
        value: u64,
        level: Level,
    ) -> Result<(), NptError> {
        if self.exchange(table, index, value, 0)?.is_none()
            && let Some(child) = self.child(value, level)
        {
            self.enqueue(child);
        }
        Ok(())
    }

    /// Says that a description passed through `table`, which starts its count
    /// of writes to the guest's table afresh.
    fn passed(&self, table: u32) {
        if let Some(shadow) = self.shadows.get(table)
            && shadow.writes.load(Ordering::Relaxed) != 0
        {
            shadow.writes.store(0, Ordering::Relaxed);
        }
    }

    /// The pool's frame of the table a present composed entry `value` at
    /// `level` names, or `None` where it names no table.
    fn child(&self, value: u64, level: Level) -> Option<u32> {
        if !entry::present(value) || entry::leaf(value, level) {
            return None;
        }
        self.pool.index(entry::frame(value))
    }

    /// Adds a table taken away to those to be retired.
    fn enqueue(&self, table: u32) {
        let Some(shadow) = self.shadows.get(table) else {
            return;
        };
        let mut head = self.queue.lock();
        shadow.queued.store(*head, Ordering::Relaxed);
        *head = table;
    }

    /// Takes one table to be retired off the queue.
    fn dequeue(&self) -> Option<u32> {
        let mut head = self.queue.lock();
        let table = *head;
        let shadow = self.shadows.get(table)?;
        *head = shadow.queued.load(Ordering::Relaxed);
        Some(table)
    }

    /// What entry `index` of composed table `table` says.
    fn load(&self, table: u32, index: PageTableIndex) -> Result<u64, NptError> {
        walk::load(self.pool.window(), self.pool.frame(table), index)
    }

    /// Makes entry `index` of composed table `table` say `value` if it still
    /// says `was`, answering what it says instead where it does not.
    fn exchange(
        &self,
        table: u32,
        index: PageTableIndex,
        was: u64,
        value: u64,
    ) -> Result<Option<u64>, NptError> {
        walk::exchange(
            self.pool.window(),
            self.pool.frame(table),
            index,
            was,
            value,
        )
    }

    /// Makes entry `index` of composed table `table` say `value`, answering
    /// what it said.
    fn swap(&self, table: u32, index: PageTableIndex, value: u64) -> Result<u64, NptError> {
        walk::swap(self.pool.window(), self.pool.frame(table), index, value)
    }
}

impl ComposedLeaf {
    /// The quadword the processor's page walker reads for the leaf.
    fn encoded(self) -> u64 {
        encode(if self.supervisor {
            Entry::Supervisor {
                level: self.level,
                frame: self.frame,
                access: self.access,
                memory: self.memory,
            }
        } else {
            Entry::Leaf {
                kind: Kind::Ram {
                    spa: self.frame,
                    access: self.access,
                },
                level: self.level,
                frame: self.frame,
                memory: self.memory,
            }
        })
    }

    /// The slice of the leaf at `level`, below its own, that covers `l2`.
    fn narrowed(self, level: Level) -> Self {
        let within = self.l2.align_down(level.span()) - self.l2.align_down(self.level.span());
        Self {
            level,
            frame: self.frame + within,
            ..self
        }
    }

    /// The leaf a composed entry `value` at `level` describing the region from
    /// `l2` is.
    fn decoded(value: u64, level: Level, l2: PhysAddr) -> Self {
        let mut access = Access::empty();
        access.set(Access::WRITE, entry::writable(value));
        access.set(Access::EXECUTE, entry::executable(value));
        Self {
            l2,
            level,
            frame: entry::leaf_frame(value, level),
            access,
            memory: entry::memory(value, level),
            supervisor: !entry::user(value),
        }
    }
}

/// What one description installed, to be taken back if it has to be.
#[derive(Debug)]
struct Made {
    /// The leaf put in place: the table, the entry and what it was made to
    /// say.
    leaf: Option<(u32, PageTableIndex, u64)>,
    /// The tables linked: the table linked into, the entry, its level, and
    /// the table linked.
    links: [(u32, PageTableIndex, Level, u32); 3],
    /// How many of `links` there are.
    count: usize,
}

impl Made {
    /// Nothing installed yet.
    const fn new() -> Self {
        Self {
            leaf: None,
            links: [(0, PageTableIndex::new_truncate(0), Level::Root, 0); 3],
            count: 0,
        }
    }

    /// Records a table linked.
    fn link(&mut self, table: u32, index: PageTableIndex, level: Level, linked: u32) {
        if let Some(slot) = self.links.get_mut(self.count) {
            *slot = (table, index, level, linked);
            self.count += 1;
        }
    }

    /// The tables linked.
    fn links(&self) -> &[(u32, PageTableIndex, Level, u32)] {
        &self.links[..self.count]
    }
}

/// Whether a composed leaf `value` of a tree with the guest-mode execute trap
/// where `gmet` says so lets the access `cause` describes through.
///
/// A fetch `cause` reports as a supervisor's is one under the guest-mode
/// execute trap, which only a leaf marked supervisor lets through. Without the
/// trap every access is a user's, which a leaf marked supervisor permits none
/// of. And a shadow-stack access, which only a tree with the supervisor
/// shadow-stack check is reported one of, reaches only a leaf marked for one
/// — no-execute and supervisor — and a write through it needs no permission.
fn permits(value: u64, cause: NestedPageFault, gmet: bool) -> bool {
    if cause.shadow_stack() {
        return !entry::executable(value) && !entry::user(value);
    }
    (gmet || entry::user(value))
        && (!cause.write() || entry::writable(value))
        && (!cause.instruction_fetch()
            || (entry::executable(value) && (cause.user() || !entry::user(value))))
}

/// The level of the tables a composed entry at `level` names.
const fn under(level: Level) -> Option<Level> {
    match level {
        Level::Root => Some(Level::Pointer),
        Level::Pointer => Some(Level::Directory),
        Level::Directory => Some(Level::Page),
        Level::Page => None,
    }
}

/// Whether a composed entry is the mark of a table being retired, which
/// describes nothing and which nothing installs over.
const fn frozen(value: u64) -> bool {
    value & FROZEN != 0 && !entry::present(value)
}

/// The mark: a bit the page walker ignores in an entry that is not present.
const FROZEN: u64 = 1 << 62;

/// The leaf `wanted`, written where it belongs but withheld from the page
/// walker until the description writing it commits it.
const fn withheld(wanted: u64) -> u64 {
    (wanted & !PageTableFlags::PRESENT.bits()) | WITHHELD
}

/// Whether a composed entry is a leaf a description has written and not yet
/// committed.
const fn uncommitted(value: u64) -> bool {
    value & WITHHELD != 0 && !entry::present(value)
}

/// What marks a leaf withheld: another bit the page walker ignores in an entry
/// that is not present, and not the one that marks a table being retired.
const WITHHELD: u64 = 1 << 61;

/// The registration a five-level root depends on the first entry of its
/// key's page by, as a whole.
const WHOLE: usize = 1;

/// Entries in one composed table.
const ENTRIES: u16 = 512;

/// Slots in the tracker: twice the pool's frames, so that it is never more
/// than half full while every table shadows a page of its own.
const TRACKED: usize = 16_384;

/// How many of the guest's pages not yet watched everywhere the tracker notes
/// between two barriers for them: one frame of notes, and many times the
/// pages that ask for a barrier without waiting for a flush point.
const NOTED: usize = 512;

/// How many of the guest's pages may be unsynced at once: each costs a
/// comparison of every entry derived from it at every flush point, so the
/// pages past this many give their trees up to being emptied there instead.
const UNSYNCED: usize = 128;

/// How many of the guest's pages may be pending before the barrier for them
/// is passed without waiting for a flush point.
const PENDING_LIMIT: u32 = 64;

/// How many writes to one of the guest's tables, with no description passing
/// through a table composed from it in between, make it written too often to
/// watch.
const FLOOD: u32 = 32;

/// The pool is short when fewer than one frame in this many is free.
const LOW_WATER: u32 = 8;

/// The pool is short when this many frames wait to be freed.
const RETIRED_LIMIT: u32 = 256;

/// How many steps a description takes before giving up on a tree that keeps
/// changing under it.
const ATTEMPTS: usize = 64;

/// Bytes in a page.
const PAGE: u64 = 4096;

/// The end of the queue of tables to retire.
const NONE: u32 = u32::MAX;

const _: () = {
    /// Refuses a type that more than one processor cannot share.
    const fn shared<T: Send + Sync>() {}
    shared::<Composer>();
};

#[cfg(test)]
mod tests {
    //! The composer over a run of host memory: its front standing in for the
    //! reserved chunk, as in these tables' own tests, and the rest for the
    //! guest's memory, where the guest's nested tables are written by hand.
    //!
    //! Two host threads stand in for two processors where a race is the point,
    //! sharing one list of frames kept aside: nothing has surveyed a roster
    //! here.

    extern crate std;

    use alloc::alloc::{Layout, alloc_zeroed};
    use core::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Barrier;

    use paging::{DirectMap, Frames, chunk, cpu::PatIndex};
    use svm::exit::NestedPageFault;
    use x86_64::{PhysAddr, VirtAddr};

    use super::{
        Chain, ComposedLeaf, Composer, FLOOD, Held, Installed, Link, NptFormat, RootKey, RootRef,
        Shadowed, WARM,
    };
    use crate::{Access, Level, Npt, Outcome, tree::entry};

    /// A page.
    const PAGE: u64 = 4096;

    /// Where the guest's nested tables are, in the guest's memory: the root,
    /// then one table of each level below it.
    const TABLES: [u64; 4] = [0, PAGE, 2 * PAGE, 3 * PAGE];

    /// The two pages the guest's leaf alternates between.
    const TARGETS: [u64; 2] = [1 << 20, 2 << 20];

    /// The guest's guest's address the tests describe: entry 5 of the guest's
    /// page table, under entry 0 of every level above.
    const L2: u64 = 5 * PAGE;

    /// Present, writable and user-accessible: what every one of the guest's
    /// entries here carries.
    const OPEN: u64 = 0b111;

    /// The machine a test runs: the window over the chunk and the guest's
    /// memory, these tables, the composer, and where the guest's memory
    /// begins. The allocator over the chunk is answered beside it, because it
    /// is the one part two threads cannot share.
    struct Machine {
        window: DirectMap,
        npt: Npt,
        composer: Composer,
        ram: u64,
    }

    impl Machine {
        /// A machine whose guest's nested tables map `L2` to the first target.
        fn new() -> (Frames, Self) {
            let size = usize::try_from(2 * chunk::CHUNK_SIZE).expect("a host pointer");
            let align = usize::try_from(chunk::CHUNK_ALIGN).expect("a host pointer");
            let layout = Layout::from_size_align(size, align).expect("a layout");
            // SAFETY: the layout has a non-zero size.
            let base = unsafe { alloc_zeroed(layout) };
            assert!(!base.is_null(), "the test machine could not be allocated");
            let window = DirectMap::new(VirtAddr::from_ptr(base), 2 * chunk::CHUNK_SIZE)
                .expect("a window over the test machine");
            // SAFETY: the run was just allocated for this alone, is chunk
            // aligned, never freed, and the window begins at its first byte.
            let mut frames = unsafe { Frames::create(PhysAddr::new(0), window) }
                .expect("an allocator over the test chunk");
            let npt = Npt::create(&mut frames, window).expect("tables over the chunk");
            let composer = Composer::create(&mut frames, window, 1).expect("a composer");
            let machine = Self {
                window,
                npt,
                composer,
                ram: chunk::CHUNK_SIZE,
            };
            machine.put(TABLES[0], 0, TABLES[1]);
            machine.put(TABLES[1], 0, TABLES[2]);
            machine.put(TABLES[2], 0, TABLES[3]);
            machine.put(TABLES[3], 5, TARGETS[0]);
            (frames, machine)
        }

        /// A machine, and the tree for its guest's tables held.
        fn held() -> (Frames, Self, RootRef) {
            let (frames, machine) = Self::new();
            let root = machine
                .composer
                .root(&machine.npt, machine.key())
                .expect("a root");
            (frames, machine, root)
        }

        /// Makes entry `index` of the guest's table at `table` name `target`.
        fn put(&self, table: u64, index: u64, target: u64) {
            self.entry(table, index)
                .store((self.ram + target) | OPEN, Ordering::SeqCst);
        }

        /// Entry `index` of the guest's table at `table`.
        fn entry(&self, table: u64, index: u64) -> &AtomicU64 {
            let at = PhysAddr::new(self.ram + table + 8 * index);
            let pointer = self
                .window
                .ptr::<AtomicU64>(at)
                .expect("the guest's memory");
            // SAFETY: the window reaches the guest's memory, which nothing but
            // these atomics touches.
            unsafe { pointer.as_ref() }
        }

        /// The tree for the guest's tables.
        fn key(&self) -> RootKey {
            RootKey {
                l1_ncr3: PhysAddr::new(self.ram + TABLES[0]),
                format: NptFormat::Long4,
                nxe: true,
                gmet: false,
                shadow_stack: false,
                l1_pat: paging::cpu::PAT_AT_RESET,
            }
        }

        /// The walk to `L2`, as the guest's tables say now.
        fn chain(&self) -> Chain {
            self.chain_from(TABLES)
        }

        /// The walk to `L2` through the guest's tables at `tables`.
        fn chain_from(&self, tables: [u64; 4]) -> Chain {
            let mut chain = Chain::new();
            for (level, &(table, index)) in [
                (tables[0], 0),
                (tables[1], 0),
                (tables[2], 0),
                (tables[3], 5),
            ]
            .iter()
            .enumerate()
            {
                let value = self.entry(table, index).load(Ordering::SeqCst);
                // SAFETY: the guest's memory is reached through the window the
                // composer was built with.
                assert!(unsafe {
                    chain.push(Link {
                        page: PhysAddr::new(self.ram + table),
                        offset: u16::try_from(8 * index).expect("an offset in a page"),
                        value,
                        table: (level < 3).then(|| PhysAddr::new(value & !0xFFF)),
                    })
                });
            }
            chain
        }

        /// The leaf the walk `chain` ends at says to compose.
        fn leaf(chain: &Chain) -> ComposedLeaf {
            let last = chain.links().last().expect("a walk");
            ComposedLeaf {
                l2: PhysAddr::new(L2),
                level: Level::Page,
                frame: PhysAddr::new(last.value & !0xFFF),
                access: Access::all(),
                memory: PatIndex::WRITE_BACK,
                supervisor: false,
            }
        }

        /// Describes `L2` under `root` from what the guest's tables say now.
        ///
        /// The tables watching the guest's pages takes come from the list
        /// these tables were built with, which has room for them: nothing here
        /// can refill it.
        fn describe(&self, root: RootRef) -> Installed {
            let fill = self.composer.begin(&self.npt, root).expect("frames");
            let chain = self.chain();
            self.composer
                .install(&self.npt, root, Self::leaf(&chain), &chain, fill)
                .expect("an install")
        }

        /// Where the composed tree for `root` sends `L2`, if anywhere.
        fn composed(&self, root: RootRef) -> Option<u64> {
            let mut table = self.composer.root_address(root).expect("a root");
            for level in [Level::Root, Level::Pointer, Level::Directory, Level::Page] {
                let index = level.index(PhysAddr::new(L2));
                let value = crate::tree::walk::load(self.window, table, index).ok()?;
                if !entry::present(value) {
                    return None;
                }
                if entry::leaf(value, level) {
                    return Some(entry::leaf_frame(value, level).as_u64());
                }
                table = entry::frame(value);
            }
            None
        }

        /// The guest writes entry `index` of its table at `table`, and the
        /// write is reported.
        fn write(&self, table: u64, index: u64, target: u64) -> super::Written {
            self.put(table, index, target);
            let offset = u16::try_from(8 * index).expect("an offset in a page");
            self.composer.written(
                &self.npt,
                PhysAddr::new(self.ram + table),
                offset..offset + 8,
            )
        }
    }

    /// How far apart, in spins, the two sides of the race are spread.
    const SPREAD: usize = 64;

    /// Waits `spins` spins.
    fn pause(spins: usize) {
        for _ in 0..spins {
            core::hint::spin_loop();
        }
    }

    /// A read of the guest's guest's final address.
    fn read() -> NestedPageFault {
        NestedPageFault::new().with_final_address(true)
    }

    #[test]
    fn a_tree_is_found_by_what_it_is_composed_from_and_kept_once_let_go() {
        let (_frames, machine, root) = Machine::held();
        let (npt, composer) = (&machine.npt, &machine.composer);
        machine.describe(root);
        assert_eq!(
            composer.root(npt, machine.key()),
            Ok(root),
            "the same guest's tables are the same tree"
        );
        let other = composer
            .root(
                npt,
                RootKey {
                    nxe: false,
                    ..machine.key()
                },
            )
            .expect("a root");
        assert_ne!(other, root, "and anything else they depend on is another");
        let trapped = composer
            .root(
                npt,
                RootKey {
                    gmet: true,
                    ..machine.key()
                },
            )
            .expect("a root");
        assert_ne!(
            trapped, root,
            "the guest-mode execute trap among it, which changes what the guest's entries mean"
        );
        composer.release(npt, trapped);
        let checked = composer
            .root(
                npt,
                RootKey {
                    shadow_stack: true,
                    ..machine.key()
                },
            )
            .expect("a root");
        assert_ne!(
            checked, root,
            "and so is the supervisor shadow-stack check, which makes a supervisor no-execute leaf mean a shadow stack"
        );
        assert_eq!(
            machine
                .composer
                .roots
                .get(checked)
                .map(|record| record.key().shadow_stack),
            Some(true),
            "and the tree remembers it"
        );
        composer.release(npt, checked);

        composer.release(npt, root);
        composer.release(npt, root);
        assert_eq!(
            composer.root(npt, machine.key()),
            Ok(root),
            "a tree no slot holds is kept, and found again"
        );
        composer.release(npt, root);
        for pat in 0..=WARM as u64 {
            let warm = composer
                .root(
                    npt,
                    RootKey {
                        l1_pat: pat,
                        ..machine.key()
                    },
                )
                .expect("a root");
            composer.release(npt, warm);
        }
        let again = composer.root(npt, machine.key()).expect("a root");
        assert_eq!(
            machine.composed(again),
            None,
            "past the trees kept, the one let go of longest ago was taken apart, and the \
             tree built for it now is empty"
        );
    }

    #[test]
    fn a_leaf_is_described_under_tables_shadowing_the_guests_and_they_are_watched() {
        let (_frames, machine, root) = Machine::held();
        assert_eq!(machine.composed(root), None, "a tree starts empty");

        assert_eq!(machine.describe(root), Installed::Placed { settle: false });
        assert_eq!(
            machine.composer.counts.placed.load(Ordering::Relaxed),
            1,
            "and is counted"
        );
        machine.composer.describe(&machine.npt, "test");

        assert_eq!(machine.composed(root), Some(machine.ram + TARGETS[0]));
        assert!(machine.composer.satisfies(root, PhysAddr::new(L2), read()));
        assert!(
            !machine
                .composer
                .satisfies(root, PhysAddr::new(L2 + PAGE), read()),
            "and nothing beside it is described"
        );
        assert_eq!(
            machine.composer.pending(),
            4,
            "each of the guest's four tables is watched, none of them everywhere yet"
        );
        for table in TABLES {
            let page = PhysAddr::new(machine.ram + table);
            assert_eq!(
                machine
                    .npt
                    .fault(page, NestedPageFault::new().with_write(true)),
                Ok(Outcome::Tracked { page }),
                "the guest writing its table at {table:#x} is reported"
            );
        }
        assert_eq!(
            machine.describe(root),
            Installed::Placed { settle: false },
            "and describing it again finds it described"
        );
    }

    #[test]
    fn a_leaf_marked_supervisor_lets_through_only_what_the_trap_permits() {
        let (_frames, machine) = Machine::new();
        let root = machine
            .composer
            .root(
                &machine.npt,
                RootKey {
                    gmet: true,
                    ..machine.key()
                },
            )
            .expect("a root");
        let fill = machine.composer.begin(&machine.npt, root).expect("frames");
        let chain = machine.chain();
        let user = Machine::leaf(&chain);
        assert_eq!(
            machine
                .composer
                .install(&machine.npt, root, user, &chain, fill),
            Ok(Installed::Placed { settle: false })
        );
        let l2 = PhysAddr::new(L2);
        let fetch = |user| read().with_instruction_fetch(true).with_user(user);
        assert!(machine.composer.satisfies(root, l2, fetch(true)));
        assert!(
            !machine.composer.satisfies(root, l2, fetch(false)),
            "a leaf marked user is no supervisor's to execute from"
        );

        let supervisor = ComposedLeaf {
            supervisor: true,
            ..user
        };
        let fill = machine.composer.begin(&machine.npt, root).expect("frames");
        assert_eq!(
            machine
                .composer
                .install(&machine.npt, root, supervisor, &chain, fill),
            Ok(Installed::Placed { settle: false })
        );
        assert_eq!(machine.composed(root), Some(machine.ram + TARGETS[0]));
        assert!(machine.composer.satisfies(root, l2, fetch(false)));
        assert!(machine.composer.satisfies(root, l2, fetch(true)));
        assert!(
            machine
                .composer
                .satisfies(root, l2, read().with_write(true)),
            "and every other access too"
        );
        assert_eq!(
            ComposedLeaf::decoded(supervisor.encoded(), Level::Page, l2),
            supervisor,
            "and the mark is read back as it was written"
        );
    }

    #[test]
    fn a_shadow_stack_access_reaches_only_a_leaf_marked_for_one() {
        let (_frames, machine) = Machine::new();
        let l2 = PhysAddr::new(L2);
        let shadow = |write| read().with_shadow_stack(true).with_write(write);
        let installed = |gmet: bool, pat: u64, leaf: fn(ComposedLeaf) -> ComposedLeaf| {
            let root = machine
                .composer
                .root(
                    &machine.npt,
                    RootKey {
                        gmet,
                        shadow_stack: true,
                        l1_pat: pat + u64::from(gmet) * 10,
                        ..machine.key()
                    },
                )
                .expect("a root");
            let fill = machine.composer.begin(&machine.npt, root).expect("frames");
            let chain = machine.chain();
            let installed = machine.composer.install(
                &machine.npt,
                root,
                leaf(Machine::leaf(&chain)),
                &chain,
                fill,
            );
            assert_eq!(installed, Ok(Installed::Placed { settle: false }));
            root
        };
        for gmet in [false, true] {
            // No-execute and supervisor, and read-only as recommended.
            let marked = installed(gmet, 1, |user| ComposedLeaf {
                supervisor: true,
                access: Access::empty(),
                ..user
            });
            for write in [false, true] {
                assert!(
                    machine.composer.satisfies(marked, l2, shadow(write)),
                    "execute trap {gmet}: a shadow-stack access, write {write}, reaches it"
                );
            }
            assert!(
                !machine
                    .composer
                    .satisfies(marked, l2, read().with_write(true)),
                "while an ordinary write to the read-only leaf faults"
            );
            assert_eq!(
                machine.composer.satisfies(marked, l2, read()),
                gmet,
                "and an ordinary read is permitted only where the trap lets a supervisor leaf through"
            );
            let user = installed(gmet, 2, |user| ComposedLeaf {
                access: Access::WRITE,
                ..user
            });
            assert!(
                !machine.composer.satisfies(user, l2, shadow(false)),
                "execute trap {gmet}: a user leaf is no shadow stack"
            );
            let executable = installed(gmet, 3, |user| ComposedLeaf {
                supervisor: true,
                access: Access::EXECUTE,
                ..user
            });
            assert!(
                !machine.composer.satisfies(executable, l2, shadow(false)),
                "execute trap {gmet}: nor is an executable supervisor leaf"
            );
        }
    }

    #[test]
    fn a_write_to_a_watched_table_takes_away_what_was_derived_from_it() {
        let (_frames, machine, root) = Machine::held();
        machine.describe(root);

        let written = machine.write(TABLES[3], 6, TARGETS[1]);
        assert!(!written.flooded);
        assert_eq!(
            machine.composed(root),
            Some(machine.ram + TARGETS[0]),
            "an entry beside the one described takes nothing away"
        );

        machine.write(TABLES[3], 5, TARGETS[1]);
        assert_eq!(
            machine.composed(root),
            None,
            "the entry described is taken away"
        );
        machine.describe(root);
        assert_eq!(
            machine.composed(root),
            Some(machine.ram + TARGETS[1]),
            "and described again as the guest now says"
        );

        machine.write(TABLES[2], 0, TABLES[3]);
        assert_eq!(
            machine.composed(root),
            None,
            "a write to the entry naming a table takes the table away"
        );
        let page = PhysAddr::new(machine.ram + TABLES[3]);
        assert_eq!(
            machine
                .npt
                .fault(page, NestedPageFault::new().with_write(true)),
            Ok(Outcome::Filled),
            "and the guest's table nothing shadows any more is no longer watched"
        );
        assert_eq!(machine.composer.pending(), 3);
    }

    #[test]
    fn a_description_overtaken_by_a_write_is_taken_back() {
        let (_frames, machine, root) = Machine::held();
        machine.describe(root);
        machine.write(TABLES[3], 5, TARGETS[0]);

        let fill = machine.composer.begin(&machine.npt, root).expect("frames");
        let chain = machine.chain();
        // The guest changes its entry after the walk read it.
        machine.put(TABLES[3], 5, TARGETS[1]);
        assert_eq!(
            machine
                .composer
                .install(&machine.npt, root, Machine::leaf(&chain), &chain, fill),
            Ok(Installed::Raced)
        );
        assert_eq!(
            machine.composed(root),
            None,
            "and nothing derived from what it overwrote is left"
        );
    }

    #[test]
    fn a_leaf_is_withheld_from_the_page_walker_until_it_is_committed() {
        let (_frames, machine, root) = Machine::held();
        let composer = &machine.composer;
        let record = composer.roots.get(root).expect("a root");
        let key = record.key();
        let chain = machine.chain();
        let plan = super::plan(key.format, key.l1_ncr3, &chain, L2).expect("a walk");
        let leaf = Machine::leaf(&chain);

        let mut made = super::Made::new();
        assert_eq!(
            composer.descend(&machine.npt, root, record, &plan, leaf, &mut made),
            Ok(true)
        );
        assert_eq!(
            machine.composed(root),
            None,
            "a leaf written and not committed describes nothing"
        );
        let mut again = super::Made::new();
        assert_eq!(
            composer.descend(&machine.npt, root, record, &plan, leaf, &mut again),
            Ok(true),
            "a second description of the same leaf finds it on its way"
        );
        assert!(again.leaf.is_none(), "and writes nothing of its own");

        // The guest rewrites the entry with what it already said, which the
        // report treats as any write: the withheld leaf is taken away, and
        // the description finds it gone when it comes to commit it.
        machine.write(TABLES[3], 5, TARGETS[0]);
        assert!(!composer.commit(&made));
        composer.undo(&made);
        assert_eq!(machine.composed(root), None);

        assert_eq!(machine.describe(root), Installed::Placed { settle: false });
        assert_eq!(
            machine.composed(root),
            Some(machine.ram + TARGETS[0]),
            "a description nothing overtook commits its leaf"
        );
    }

    #[test]
    fn a_leaf_a_composed_table_cannot_hold_is_refused() {
        let (_frames, machine, root) = Machine::held();
        let fill = machine.composer.begin(&machine.npt, root).expect("frames");
        let chain = machine.chain();
        let leaf = Machine::leaf(&chain);
        for refused in [
            ComposedLeaf {
                level: Level::Root,
                ..leaf
            },
            ComposedLeaf {
                level: Level::Directory,
                ..leaf
            },
        ] {
            assert_eq!(
                machine
                    .composer
                    .install(&machine.npt, root, refused, &chain, fill),
                Err(crate::NptError::Malformed),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_description_overtaken_by_a_barrier_or_an_emptying_is_taken_back() {
        let (_frames, machine, root) = Machine::held();
        let record = machine.composer.roots.get(root).expect("a root");
        let fill = machine.composer.begin(&machine.npt, root).expect("frames");
        let chain = machine.chain();
        machine
            .npt
            .barrier(crate::Change::Tightened {
                first: PhysAddr::new(machine.ram),
                bytes: PAGE,
            })
            .expect("a barrier");
        assert_eq!(
            machine
                .composer
                .install(&machine.npt, root, Machine::leaf(&chain), &chain, fill),
            Ok(Installed::Raced),
            "what these tables said when the description began may no longer be so"
        );
        assert_eq!(machine.composed(root), None);

        let fill = machine.composer.begin(&machine.npt, root).expect("frames");
        machine.composer.empty(record);
        assert_eq!(
            machine
                .composer
                .install(&machine.npt, root, Machine::leaf(&chain), &chain, fill),
            Ok(Installed::Raced),
            "and a tree emptied meanwhile stays empty of what was derived before"
        );
        assert_eq!(machine.composed(root), None);
    }

    #[test]
    fn a_description_racing_a_write_never_leaves_a_stale_leaf() {
        /// Rounds of the race, each ended by both threads meeting.
        const ROUNDS: usize = 250_000;
        let (_frames, machine, root) = Machine::held();
        machine.describe(root);
        let meet = Barrier::new(2);
        let mut stale = None;

        std::thread::scope(|scope| {
            scope.spawn(|| {
                for round in 0..ROUNDS {
                    meet.wait();
                    // One description a round, with the write landing at a
                    // different moment of it each time: before the walk,
                    // between the walk and the install, or after.
                    let fill = machine.composer.begin(&machine.npt, root).expect("frames");
                    let chain = machine.chain();
                    pause(round % SPREAD);
                    machine
                        .composer
                        .install(&machine.npt, root, Machine::leaf(&chain), &chain, fill)
                        .expect("an install");
                    meet.wait();
                }
            });
            for round in 0..ROUNDS {
                meet.wait();
                pause(round * 7 % SPREAD);
                machine.write(TABLES[3], 5, TARGETS[round % 2]);
                meet.wait();
                // Recorded rather than asserted here, which would leave the other
                // thread waiting at the next meeting for ever.
                if stale.is_none()
                    && machine
                        .composed(root)
                        .is_some_and(|frame| frame != machine.ram + TARGETS[round % 2])
                {
                    stale = Some(round);
                }
            }
        });
        assert_eq!(
            stale, None,
            "a composed leaf survived the write it was derived from before"
        );
    }

    #[test]
    fn pending_pages_are_settled_by_one_barrier_and_compared_against() {
        let (_frames, machine, root) = Machine::held();
        machine.describe(root);
        let barriers = machine.npt.coherence.own_epoch();
        let epoch = machine.npt.epoch();
        // A write that slipped past before watching was in force everywhere:
        // made, and never reported.
        machine.put(TABLES[3], 5, TARGETS[1]);

        let mut judged = 0;
        machine
            .composer
            .settle_pending(&machine.npt, |shadowed: Shadowed| {
                judged += 1;
                shadowed.leaf.frame.as_u64() == shadowed.entry & !0xFFF
            })
            .expect("a barrier with nobody inside the guest");

        assert_eq!(
            machine.npt.coherence.own_epoch(),
            barriers + 1,
            "one barrier for all four"
        );
        assert_eq!(
            machine.npt.epoch(),
            epoch,
            "owed only by the processors on the guest's own tables"
        );
        assert_eq!(machine.composer.pending(), 0);
        assert_eq!(
            judged, 1,
            "the one leaf derived from the four pages is judged"
        );
        assert_eq!(
            machine.composed(root),
            None,
            "and the one the slipped write made stale is taken away"
        );
        assert_eq!(
            machine.npt.tightened(),
            0,
            "a barrier for watching is no barrier for what an address means"
        );
        machine
            .composer
            .settle_pending(&machine.npt, |_| true)
            .expect("nothing to settle");
        assert_eq!(
            machine.npt.coherence.own_epoch(),
            barriers + 1,
            "with nothing pending, settling passes no barrier"
        );
    }

    #[test]
    fn a_split_of_a_large_page_cleaned_unseen_is_taken_away_when_settled() {
        /// What makes the guest's directory entry describe 2 MiB.
        const LARGE: u64 = 1 << 7;
        /// What records a write through it.
        const DIRTY: u64 = 1 << 6;
        let (_frames, machine, root) = Machine::held();
        let large = machine.ram + (2 << 20);
        let directory = machine.entry(TABLES[2], 0);
        directory.store(large | OPEN | LARGE | DIRTY, Ordering::SeqCst);
        let mut chain = Chain::new();
        for (table, names) in [
            (TABLES[0], Some(TABLES[1])),
            (TABLES[1], Some(TABLES[2])),
            (TABLES[2], None),
        ] {
            // SAFETY: the guest's memory is reached through the window the
            // composer was built with.
            assert!(unsafe {
                chain.push(Link {
                    page: PhysAddr::new(machine.ram + table),
                    offset: 0,
                    value: machine.entry(table, 0).load(Ordering::SeqCst),
                    table: names.map(|names| PhysAddr::new(machine.ram + names)),
                })
            });
        }
        let leaf = ComposedLeaf {
            l2: PhysAddr::new(L2),
            level: Level::Page,
            frame: PhysAddr::new(large + L2),
            access: Access::all(),
            memory: PatIndex::WRITE_BACK,
            supervisor: false,
        };
        let fill = machine.composer.begin(&machine.npt, root).expect("frames");
        assert_eq!(
            machine
                .composer
                .install(&machine.npt, root, leaf, &chain, fill),
            Ok(Installed::Placed { settle: false })
        );
        assert_eq!(machine.composed(root), Some(large + L2));

        // Cleaned by a write made before watching was in force everywhere.
        directory.fetch_and(!DIRTY, Ordering::SeqCst);
        machine
            .composer
            .settle_pending(&machine.npt, |_| true)
            .expect("a barrier with nobody inside the guest");
        assert_eq!(
            machine.composed(root),
            None,
            "the split, whose leaves may be writable, goes"
        );
    }

    #[test]
    fn a_table_written_without_pause_is_unsynced_and_compared_at_flush_points() {
        let (_frames, machine, root) = Machine::held();
        let (npt, composer) = (&machine.npt, &machine.composer);
        let table = PhysAddr::new(machine.ram + TABLES[3]);
        let follows = |shadowed: Shadowed| shadowed.leaf.frame.as_u64() == shadowed.entry & !0xFFF;
        machine.describe(root);
        for write in 1..=FLOOD {
            assert!(
                !machine.write(TABLES[3], 9, TARGETS[0]).flooded,
                "write {write}"
            );
        }
        assert!(machine.write(TABLES[3], 9, TARGETS[0]).flooded);
        assert!(!npt.watching(table), "its writes are given back");
        let record = composer.roots.get(root).expect("a root");
        assert!(!record.flushed(), "and its tree goes on being watched");
        assert_eq!(
            machine.composed(root),
            Some(machine.ram + TARGETS[0]),
            "and keeps what it holds"
        );

        // A write nothing reports, which the next flush point catches.
        machine.put(TABLES[3], 5, TARGETS[1]);
        composer.sync(npt, follows);
        assert_eq!(machine.composed(root), None, "what it made stale is gone");
        assert!(
            !npt.watching(table),
            "and a page that changed stays unsynced"
        );

        composer.sync(npt, follows);
        assert!(npt.watching(table), "one found unchanged is watched again");
        assert_eq!(
            composer.unsynced.load(Ordering::Relaxed),
            0,
            "and is no longer unsynced"
        );
        assert!(
            composer.pending() > 0,
            "from now, which a barrier is owed for"
        );
    }

    #[test]
    fn a_page_is_unsynced_only_where_it_has_no_holder_and_there_is_room() {
        let (mut frames, machine) = Machine::new();
        let (npt, shadows) = (&machine.npt, &machine.composer.shadows);
        let mut tracker =
            super::Tracker::create(&mut frames, machine.window, 16, 4, 1).expect("a tracker");
        let page = |at: u64| PhysAddr::new(machine.ram + (16 + at) * PAGE);
        for at in 0..2 {
            npt.frames.stock(&mut frames);
            tracker
                .register(
                    shadows,
                    npt,
                    page(at),
                    super::Shadow {
                        table: u32::try_from(at).expect("a small index"),
                        which: 0,
                    },
                    super::Mapping::WHOLE,
                )
                .expect("room");
        }
        npt.frames.stock(&mut frames);
        tracker.hold(npt, page(1)).expect("room");
        assert!(!tracker.unsync(npt, page(1)), "a held page stays watched");
        assert!(tracker.unsync(npt, page(0)));
        assert!(!npt.watching(page(0)));
        assert_eq!(tracker.pending(), 1, "only the held page is pending now");
        tracker.unhold(npt, page(1));
        assert!(
            !tracker.unsync(npt, page(1)),
            "and no page is unsynced past the list's room"
        );
        assert_eq!(tracker.unsynced(0), Some(page(0)));
    }

    #[test]
    fn a_root_that_could_not_be_watched_is_watched_from_the_flush_point_on() {
        let (mut frames, machine) = Machine::new();
        let (npt, composer) = (&machine.npt, &machine.composer);
        let table = PhysAddr::new(machine.ram + TABLES[0]);
        // The guest's root table is somewhere these tables trap for a while,
        // which is not the guest's memory and cannot be watched.
        let (_, change) = npt
            .protect(&mut frames, table, PAGE, crate::Trap::Everything)
            .expect("a region");
        npt.barrier(change)
            .expect("a barrier with nobody inside the guest");
        let root = composer.root(npt, machine.key()).expect("a root");
        let record = composer.roots.get(root).expect("a root");
        assert!(record.flushed(), "a tree whose root is not watched");
        let change = npt.release(table, PAGE).expect("the region");
        npt.barrier(change).expect("nothing owed");

        machine.describe(root);
        assert!(composer.flush(npt, root), "a flush point empties it");
        assert!(!record.flushed(), "and finds the root watchable now");
        machine.describe(root);
        assert!(machine.composed(root).is_some());
        machine.write(TABLES[0], 0, TABLES[1]);
        assert_eq!(
            machine.composed(root),
            None,
            "so that a write to the guest's root table takes away what was \
             derived from it"
        );
    }

    #[test]
    fn an_all_asid_flush_at_a_discards_an_unheld_fallback_tree_b() {
        let (_frames, machine, a) = Machine::held();
        let (_other_frames, other, other_root) = Machine::held();
        other.composer.forsake(&other.npt, other.key().l1_ncr3);
        other.describe(other_root);
        let other_zaps = other
            .composer
            .roots
            .get(other_root)
            .expect("other tree")
            .zaps();
        let (npt, composer) = (&machine.npt, &machine.composer);
        let tables_b = TABLES.map(|table| table + 4 * PAGE);
        for tables in tables_b.windows(2) {
            machine.put(tables[0], 0, tables[1]);
        }
        machine.put(tables_b[3], 5, TARGETS[0]);
        let key_b = RootKey {
            l1_ncr3: PhysAddr::new(machine.ram + tables_b[0]),
            ..machine.key()
        };
        let b = composer.root(npt, key_b).expect("tree B");
        composer.forsake(npt, key_b.l1_ncr3);
        let chain_b = machine.chain_from(tables_b);
        let fill_b = composer.begin(npt, b).expect("frames for B");
        composer
            .install(npt, b, Machine::leaf(&chain_b), &chain_b, fill_b)
            .expect("B described");
        machine.describe(a);
        assert_eq!(machine.composed(b), Some(machine.ram + TARGETS[0]));
        assert!(composer.roots.get(b).expect("B").flushed());
        composer.release(npt, b);
        assert_eq!(composer.roots.get(b).expect("cached B").refs(), 0);

        let source_b = PhysAddr::new(machine.ram + tables_b[3]);
        assert!(
            !npt.watching(source_b),
            "B's fallback does not watch its leaf"
        );
        machine.put(tables_b[3], 5, TARGETS[1]);
        let follows = |shadowed: Shadowed| shadowed.leaf.frame.as_u64() == shadowed.entry & !0xFFF;
        composer.sync(npt, follows);
        composer
            .settle_pending(npt, follows)
            .expect("a barrier with nobody inside the guest");
        composer.flush_all(npt);

        assert_eq!(composer.roots.get(b).expect("cached B").refs(), 0);
        assert_eq!(composer.root(npt, key_b), Ok(b), "B is still cached");
        assert_eq!(
            machine.composed(b),
            None,
            "an all-ASID flush while entering A must discard B's stale translation"
        );
        assert_eq!(
            machine.composed(a),
            Some(machine.ram + TARGETS[0]),
            "A's watched, unchanged translation need not be recomposed"
        );
        assert_eq!(
            other.composed(other_root),
            Some(other.ram + TARGETS[0]),
            "another guest's fallback tree is outside the flush scope"
        );
        assert_eq!(
            other
                .composer
                .roots
                .get(other_root)
                .expect("other tree")
                .zaps(),
            other_zaps,
            "another composer was not invalidated"
        );

        let chain_b = machine.chain_from(tables_b);
        let fill_b = composer.begin(npt, b).expect("frames for B");
        composer
            .install(npt, b, Machine::leaf(&chain_b), &chain_b, fill_b)
            .expect("B described again");
        assert_eq!(machine.composed(b), Some(machine.ram + TARGETS[1]));
    }

    #[test]
    fn a_current_root_flush_keeps_other_roots_and_an_all_flush_overtakes_their_fills() {
        let (_frames, machine, a) = Machine::held();
        let (npt, composer) = (&machine.npt, &machine.composer);
        let b = composer
            .root(
                npt,
                RootKey {
                    nxe: false,
                    ..machine.key()
                },
            )
            .expect("another root");
        machine.describe(a);
        machine.describe(b);
        composer.forsake(npt, PhysAddr::new(machine.ram + TABLES[3]));
        machine.describe(a);
        machine.describe(b);
        let record_b = composer.roots.get(b).expect("B");
        assert!(record_b.flushed());
        assert!(composer.flush(npt, a));
        assert_eq!(machine.composed(a), None);
        assert_eq!(
            machine.composed(b),
            Some(machine.ram + TARGETS[0]),
            "a current-root flush does not discard another fallback tree"
        );

        let fill_b = composer.begin(npt, b).expect("frames for B");
        let chain_b = machine.chain();
        let zaps_b = record_b.zaps();
        composer.flush_all(npt);
        assert_eq!(machine.composed(b), None, "the all-root flush covers B");
        assert!(
            record_b.zaps() > zaps_b,
            "in-flight descriptions see the flush"
        );
        assert_eq!(
            composer.install(npt, b, Machine::leaf(&chain_b), &chain_b, fill_b),
            Ok(Installed::Raced),
            "a description begun before the flush cannot restore B's translation"
        );
        assert_eq!(machine.composed(b), None);
        assert_eq!(record_b.refs(), 1, "B's slot still holds its root");
    }

    #[test]
    fn a_page_given_up_on_is_no_longer_watched_and_its_trees_are_flushed() {
        let (_frames, machine, root) = Machine::held();
        let (npt, composer) = (&machine.npt, &machine.composer);
        let record = composer.roots.get(root).expect("a root");
        let write = NestedPageFault::new().with_write(true);
        let watched = |table: u64| {
            let page = PhysAddr::new(machine.ram + table);
            npt.fault(page, write) == Ok(Outcome::Tracked { page })
        };
        for table in [TABLES[3], TABLES[0]] {
            machine.describe(root);
            assert!(watched(table));
            composer.forsake(npt, PhysAddr::new(machine.ram + table));
            assert!(record.flushed(), "the tree is emptied at flush points");
            assert_eq!(machine.composed(root), None, "and emptied now");
            assert!(
                !watched(table),
                "and the guest's table at {table:#x} is no longer watched"
            );
            machine.describe(root);
            assert!(machine.composed(root).is_some(), "though described still");
            assert!(!watched(table), "and watched by nothing described since");
            assert!(composer.flush(npt, root), "until a flush point empties it");
            machine.describe(root);
            assert!(watched(table), "and from there on it is watched again");
        }
    }

    #[test]
    fn a_barrier_for_what_an_address_means_empties_every_tree_built_before_it() {
        let (_frames, machine, root) = Machine::held();
        machine.describe(root);
        machine.composer.refresh(&machine.npt, root);
        assert!(machine.composed(root).is_some(), "nothing has changed yet");

        machine
            .npt
            .barrier(crate::Change::Tightened {
                first: PhysAddr::new(machine.ram),
                bytes: PAGE,
            })
            .expect("a barrier");
        let retired = machine.composer.pool.retired();
        machine.composer.refresh(&machine.npt, root);
        assert_eq!(machine.composed(root), None);
        assert_eq!(
            machine.composer.pool.retired(),
            retired,
            "on the way into the guest's guest, what was taken away is only queued"
        );
        machine.describe(root);
        assert_eq!(
            machine.composer.pool.retired(),
            retired + 3,
            "and retired by whatever comes next"
        );
    }

    #[test]
    fn retired_tables_are_freed_only_by_reclaiming() {
        let (_frames, machine, root) = Machine::held();
        let pool = &machine.composer.pool;
        machine.describe(root);
        let free = pool.free();
        machine.write(TABLES[0], 0, TABLES[1]);
        assert_eq!(
            pool.retired(),
            3,
            "the three tables below the root are retired, not freed"
        );
        assert_eq!(pool.free(), free);

        let barriers = machine.npt.epoch();
        machine.composer.reclaim(&machine.npt).expect("a barrier");
        assert_eq!(machine.npt.epoch(), barriers + 1, "with one barrier");
        assert_eq!(pool.retired(), 0);
        assert_eq!(pool.free(), free + 3, "and freed by reclaiming");
    }

    #[test]
    fn the_tracker_settles_what_it_noted_and_looks_at_every_slot_past_that() {
        let (mut frames, machine) = Machine::new();
        let shadows = &machine.composer.shadows;
        let mut tracker =
            super::Tracker::create(&mut frames, machine.window, 32, 4, 4).expect("a tracker");
        let page = |at: u32| PhysAddr::new(machine.ram + (16 + u64::from(at)) * PAGE);
        let mut register = |tracker: &mut super::Tracker, at: u32| {
            machine.npt.frames.stock(&mut frames);
            tracker
                .register(
                    shadows,
                    &machine.npt,
                    page(at),
                    super::Shadow {
                        table: at,
                        which: 0,
                    },
                    super::Mapping::WHOLE,
                )
                .expect("room");
        };
        let settling = |tracker: &super::Tracker| {
            let mut pages = tracker.settling().collect::<std::vec::Vec<_>>();
            pages.sort();
            pages
        };

        register(&mut tracker, 0);
        register(&mut tracker, 1);
        assert_eq!(tracker.settle(), 2);
        register(&mut tracker, 2);
        assert_eq!(
            settling(&tracker),
            [page(0), page(1)],
            "a page coming in while the barrier is passed is not one it is for"
        );
        tracker.settled();
        assert_eq!(tracker.pending(), 1);

        assert_eq!(tracker.settle(), 1);
        tracker.unsettled();
        assert_eq!(
            tracker.settle(),
            1,
            "a barrier that could not be finished leaves its page for the next"
        );
        tracker.settled();
        assert_eq!(tracker.pending(), 0);
        assert_eq!(tracker.settle(), 0, "and with nothing pending, nothing");

        for at in 3..9 {
            register(&mut tracker, at);
        }
        assert_eq!(
            tracker.settle(),
            6,
            "more than the note holds, and every slot is looked at"
        );
        assert_eq!(
            settling(&tracker),
            (3..9).map(page).collect::<std::vec::Vec<_>>()
        );
        tracker.unsettled();
        register(&mut tracker, 9);
        assert_eq!(
            tracker.settle(),
            7,
            "and looked at again where that barrier was not finished"
        );
        tracker.settled();
        assert_eq!(tracker.pending(), 0);
    }

    #[test]
    fn a_page_these_tables_stopped_watching_is_watched_again_by_its_next_table() {
        let (mut frames, machine) = Machine::new();
        let npt = &machine.npt;
        let shadows = &machine.composer.shadows;
        let mut tracker =
            super::Tracker::create(&mut frames, machine.window, 16, 4, 4).expect("a tracker");
        let page = PhysAddr::new(machine.ram + 16 * PAGE);
        let register = |tracker: &mut super::Tracker, frames: &mut Frames, table: u32| {
            npt.frames.stock(frames);
            tracker
                .register(
                    shadows,
                    npt,
                    page,
                    super::Shadow { table, which: 0 },
                    super::Mapping::WHOLE,
                )
                .expect("room");
        };
        let write = NestedPageFault::new().with_write(true);

        register(&mut tracker, &mut frames, 0);
        assert_eq!(tracker.settle(), 1);
        tracker.settled();
        assert_eq!(npt.fault(page, write), Ok(Outcome::Tracked { page }));

        // The page stops being the guest's memory for a while, and comes back
        // described as it was before anything watched it.
        let (_, change) = npt
            .protect(&mut frames, page, PAGE, crate::Trap::Everything)
            .expect("a region");
        npt.barrier(change).expect("a barrier");
        let change = npt.release(page, PAGE).expect("the region");
        npt.barrier(change).expect("nothing owed");
        assert!(!npt.watching(page));

        register(&mut tracker, &mut frames, 1);
        assert_eq!(
            npt.fault(page, write),
            Ok(Outcome::Tracked { page }),
            "the next table registered for it watches it again"
        );
        assert_eq!(
            (tracker.pending(), tracker.settle()),
            (1, 1),
            "from now, which the barrier passed before is not for"
        );
    }

    #[test]
    fn a_page_held_for_its_contents_is_watched_until_let_go_and_its_writes_counted() {
        let (mut frames, machine) = Machine::new();
        let (npt, composer) = (&machine.npt, &machine.composer);
        let page = PhysAddr::new(machine.ram + 16 * PAGE);
        let write = NestedPageFault::new().with_write(true);

        npt.frames.stock(&mut frames);
        assert_eq!(composer.hold(npt, page), Some(Held::Pending));
        assert_eq!(npt.fault(page, write), Ok(Outcome::Tracked { page }));
        composer
            .settle_pending(npt, |_| true)
            .expect("a barrier with nobody else running");
        assert_eq!(
            composer.hold(npt, page),
            Some(Held::Everywhere),
            "held again, once watching is in force everywhere"
        );

        let before = composer.rewritten();
        let _ = composer.written(npt, page, 0..8);
        assert_eq!(composer.rewritten(), before + 1, "a write is counted");

        composer.unhold(npt, page);
        assert_eq!(
            npt.fault(page, write),
            Ok(Outcome::Tracked { page }),
            "watched while anything holds it"
        );
        composer.unhold(npt, page);
        assert!(!npt.watching(page), "and given back once nothing does");
        let _ = composer.written(npt, page, 0..8);
        assert_eq!(
            composer.rewritten(),
            before + 1,
            "the writes of a page nothing holds are not counted"
        );
    }

    #[test]
    fn a_held_page_given_up_on_is_given_back_and_its_holders_told() {
        let (mut frames, machine) = Machine::new();
        let (npt, composer) = (&machine.npt, &machine.composer);
        let page = PhysAddr::new(machine.ram + 16 * PAGE);

        npt.frames.stock(&mut frames);
        assert_eq!(composer.hold(npt, page), Some(Held::Pending));
        let before = composer.rewritten();
        composer.forsake(npt, page);
        assert!(
            !npt.watching(page),
            "its writes are given back however many hold it"
        );
        assert_eq!(composer.rewritten(), before + 1, "and its holders are told");
        assert_eq!(composer.pending(), 0, "nothing is pending for it any more");

        npt.frames.stock(&mut frames);
        assert_eq!(
            composer.hold(npt, page),
            Some(Held::Pending),
            "the next hold watches it again"
        );
        composer.unhold(npt, page);
        composer.unhold(npt, page);
        assert!(!npt.watching(page));
        assert_eq!(composer.pending(), 0);
    }

    #[test]
    fn the_tracker_finds_every_page_after_others_have_left() {
        let (mut frames, machine) = Machine::new();
        let shadows = &machine.composer.shadows;
        let mut tracker =
            super::Tracker::create(&mut frames, machine.window, 16, 4, 4).expect("a tracker");
        let pages: [u64; 8] = core::array::from_fn(|page| {
            machine.ram + (16 + u64::try_from(page).expect("a small index")) * PAGE
        });
        for (table, &page) in (0..).zip(&pages) {
            machine.npt.frames.stock(&mut frames);
            tracker
                .register(
                    shadows,
                    &machine.npt,
                    PhysAddr::new(page),
                    super::Shadow { table, which: 0 },
                    super::Mapping::WHOLE,
                )
                .expect("room for eight pages in sixteen slots");
        }
        assert_eq!(
            tracker.register(
                shadows,
                &machine.npt,
                PhysAddr::new(machine.ram + 40 * PAGE),
                super::Shadow { table: 8, which: 0 },
                super::Mapping::WHOLE,
            ),
            Err(super::tracker::Refused::Full),
            "the tracker is never more than half full"
        );
        for (table, &page) in (0..).zip(&pages).step_by(2) {
            tracker.unregister(
                shadows,
                &machine.npt,
                PhysAddr::new(page),
                super::Shadow { table, which: 0 },
            );
        }
        for (table, &page) in (0..).zip(&pages).skip(1).step_by(2) {
            assert_eq!(
                tracker
                    .shadows(shadows, PhysAddr::new(page))
                    .collect::<std::vec::Vec<_>>(),
                [super::Shadow { table, which: 0 }],
                "page {page:#x} is still found after its neighbours left"
            );
        }
    }
}
