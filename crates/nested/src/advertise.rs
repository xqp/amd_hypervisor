//! What the guest is told the virtualization extension can do.
//!
//! A guest that runs guests of its own learns what it may put in their control
//! blocks from `CPUID`, and it will use everything it is told of. So the answer
//! is not the machine's: it is the features this hypervisor carries out for the
//! guest's guests in full, of those the machine has. A feature left out is one
//! the guest must be able to live without, which is a far better failure than a
//! feature it was told of and does not get.
//!
//! The same goes for the extension that encrypts guests' memory, which sits
//! beside this one: a guest told of it would build encrypted guests of its own,
//! and none of that is carried out for them. What survives is the one feature
//! that encrypts the guest's own memory rather than its guests'.
//!
//! The answer is computed once, from the machine's own, and depends on nothing
//! that changes while the guest runs.

use processor::{CpuidResult, Svm, SvmFeatures};

/// The features of the extension the guest may be told of, where the machine
/// has them.
///
/// The address of the instruction after an intercepted one, the control block's
/// clean field, flushing one address space at a time, and the decode assists:
/// each describes fields of a control block the processor fills in for the
/// guest's guests exactly as it would for the guest, and that this hypervisor
/// carries across in both directions. The virtual global interrupt flag and
/// virtual non-maskable-interrupt masking, which the processor keeps for the
/// guest's guests out of the same fields of their blocks, carried across the
/// same way. The branch records, which the processor keeps apart for the
/// guest's guests out of their blocks where the guest asks, and which the
/// guest shares with them where it does not ([`crate::branch`]). The spin
/// filter and its cycle threshold, which the processor runs for the guest's
/// guests out of their blocks' own count and threshold. And nested paging,
/// which the guest's guests run with on tables composed for
/// them, the guest-mode execute trap, which the processor enforces on those
/// tables out of what the guest's own say, and the supervisor shadow-stack
/// check, which it enforces on them the same way — all three where anything
/// composes them, which [`Advertised::new`] is told.
pub const ADVERTISABLE: SvmFeatures = SvmFeatures::NEXT_RIP
    .union(SvmFeatures::LBR_VIRTUALIZATION)
    .union(SvmFeatures::VMCB_CLEAN)
    .union(SvmFeatures::FLUSH_BY_ASID)
    .union(SvmFeatures::DECODE_ASSISTS)
    .union(SvmFeatures::PAUSE_FILTER)
    .union(SvmFeatures::PAUSE_FILTER_THRESHOLD)
    .union(SvmFeatures::VGIF)
    .union(SvmFeatures::VNMI)
    .union(SvmFeatures::NESTED_PAGING)
    .union(SvmFeatures::GUEST_MODE_EXECUTE_TRAP)
    .union(SvmFeatures::SUPERVISOR_SHADOW_STACK);

/// The features the guest is told of only where tables are composed for its
/// guests.
const COMPOSED: SvmFeatures = SvmFeatures::NESTED_PAGING
    .union(SvmFeatures::GUEST_MODE_EXECUTE_TRAP)
    .union(SvmFeatures::SUPERVISOR_SHADOW_STACK);

/// The `CPUID` leaf describing the extension.
pub const SVM_LEAF: u32 = 0x8000_000A;

/// The `CPUID` leaf of extended processor features, which announces the
/// extension and the measured launch beside it.
pub const EXTENDED_FEATURES_LEAF: u32 = 0x8000_0001;

/// The measured-launch bit of [`EXTENDED_FEATURES_LEAF`]'s `ECX`, which the
/// guest is never told of: the launch hands the machine to a measured image,
/// which no guest may do.
pub const SKINIT: u32 = 1 << 12;

/// The `CPUID` leaf describing memory encryption.
pub const MEMORY_ENCRYPTION_LEAF: u32 = 0x8000_001F;

/// The bit of [`MEMORY_ENCRYPTION_LEAF`]'s `EAX` announcing encryption of the
/// guest's own memory, which is the only one of that register's features the
/// guest keeps: every other is a feature of encrypted guests, or of the
/// hypervisor that runs them.
pub const SME: u32 = 1 << 0;

/// The fields of [`MEMORY_ENCRYPTION_LEAF`]'s `EBX` the guest keeps: which
/// page-table bit marks a page encrypted, and how much of the physical address
/// width encryption takes away. Both describe the guest's own memory. The
/// fields above them count the privilege levels inside an encrypted guest.
pub const ENCRYPTION_ADDRESSING: u32 = 0xFFF;

/// The guest's view of the extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Advertised {
    revision: u8,
    asids: u32,
    features: SvmFeatures,
}

impl Advertised {
    /// The view of a machine whose extension is `host`, with `asids` address
    /// space identifiers for the guest's guests — the guest's own counted
    /// among them, as the processor counts the host's — and nested paging and
    /// the guest-mode execute trap for them where `composed` says tables are
    /// composed for them.
    #[must_use]
    pub const fn new(host: &Svm, asids: u32, composed: bool) -> Self {
        Self::with_features(host, asids, composed, ADVERTISABLE)
    }

    /// The view of a machine whose extension is `host`, restricted to the
    /// features in `allowed`, with `asids` address space identifiers for the
    /// guest's guests and composed-table features enabled only where
    /// `composed` says tables are composed for them.
    ///
    /// Architectural feature dependencies are enforced after intersecting with
    /// the machine's features and `allowed`: `GUEST_MODE_EXECUTE_TRAP` and
    /// `SUPERVISOR_SHADOW_STACK` are withheld unless `NESTED_PAGING` is both
    /// allowed and backed by composed tables, and `PAUSE_FILTER_THRESHOLD` is
    /// withheld unless `PAUSE_FILTER` is also present.
    #[must_use]
    pub const fn with_features(
        host: &Svm,
        asids: u32,
        composed: bool,
        allowed: SvmFeatures,
    ) -> Self {
        let mut features = host
            .features
            .intersection(ADVERTISABLE)
            .intersection(allowed);
        if !composed || !features.contains(SvmFeatures::NESTED_PAGING) {
            features = features.difference(COMPOSED);
        }
        if !features.contains(SvmFeatures::PAUSE_FILTER) {
            features = features.difference(SvmFeatures::PAUSE_FILTER_THRESHOLD);
        }
        Self {
            revision: host.revision,
            asids,
            features,
        }
    }

    /// The features the guest is told of.
    #[must_use]
    pub const fn features(&self) -> SvmFeatures {
        self.features
    }

    /// How many address space identifiers the guest is told of.
    #[must_use]
    pub const fn asids(&self) -> u32 {
        self.asids
    }

    /// Rewrites the machine's answer to `CPUID` leaf `leaf` into the guest's.
    ///
    /// The extension's own leaf is replaced whole: the machine's revision, the
    /// guest's identifier count, no feature in its count register — the
    /// extended interrupt controller's and the ones that follow it are not
    /// offered — and the guest's features in its feature register. The
    /// extended features lose the measured launch. The memory-encryption leaf
    /// keeps encryption of the guest's own memory and how it is addressed, and
    /// loses encrypted guests altogether: no feature of theirs, no count of
    /// them, and no first identifier they may be given. Every other leaf is
    /// left as the machine answered it.
    pub fn answer(&self, leaf: u32, answer: &mut CpuidResult) {
        match leaf {
            SVM_LEAF => {
                *answer = CpuidResult {
                    eax: u32::from(self.revision),
                    ebx: self.asids,
                    ecx: 0,
                    edx: feature_word(self.features),
                };
            }
            EXTENDED_FEATURES_LEAF => answer.ecx &= !SKINIT,
            MEMORY_ENCRYPTION_LEAF => {
                *answer = CpuidResult {
                    eax: answer.eax & SME,
                    ebx: answer.ebx & ENCRYPTION_ADDRESSING,
                    ecx: 0,
                    edx: 0,
                };
            }
            _ => {}
        }
    }
}

/// The extension leaf's feature register for `features`.
///
/// Every advertisable feature is a bit of that register, below the one feature
/// of the count register the processor's feature set carries above it.
#[expect(
    clippy::cast_possible_truncation,
    reason = "every advertisable feature is in the low half, which is the feature register"
)]
const fn feature_word(features: SvmFeatures) -> u32 {
    features.bits() as u32
}

const _: () = assert!(
    ADVERTISABLE.bits() >> u32::BITS == 0,
    "every feature the guest may be told of is one of the leaf's feature register",
);

#[cfg(test)]
mod tests {
    //! The view against a machine with every feature and one with none, and
    //! the two leaves it rewrites against the ones it leaves alone.

    use processor::{CpuidResult, MemoryEncryption, Svm, SvmFeatures};

    use super::{
        ADVERTISABLE, Advertised, ENCRYPTION_ADDRESSING, EXTENDED_FEATURES_LEAF,
        MEMORY_ENCRYPTION_LEAF, SKINIT, SME, SVM_LEAF,
    };

    /// A machine with revision 1, 32 768 identifiers and these features.
    fn machine(features: SvmFeatures) -> Svm {
        Svm {
            revision: 1,
            asids: 0x8000,
            features,
            encryption: MemoryEncryption::empty(),
        }
    }

    /// A raw answer with every bit set.
    const FULL: CpuidResult = CpuidResult {
        eax: u32::MAX,
        ebx: u32::MAX,
        ecx: u32::MAX,
        edx: u32::MAX,
    };

    #[test]
    fn the_guest_is_told_of_the_advertisable_features_the_machine_has() {
        assert_eq!(
            Advertised::new(&machine(SvmFeatures::all()), 16, true).features(),
            ADVERTISABLE
        );
        assert_eq!(
            Advertised::new(&machine(SvmFeatures::empty()), 16, true).features(),
            SvmFeatures::empty()
        );
        let some = SvmFeatures::NEXT_RIP
            | SvmFeatures::AVIC
            | SvmFeatures::NESTED_PAGING
            | SvmFeatures::GUEST_MODE_EXECUTE_TRAP
            | SvmFeatures::SUPERVISOR_SHADOW_STACK;
        assert_eq!(
            Advertised::new(&machine(some), 16, true).features(),
            SvmFeatures::NEXT_RIP
                | SvmFeatures::NESTED_PAGING
                | SvmFeatures::GUEST_MODE_EXECUTE_TRAP
                | SvmFeatures::SUPERVISOR_SHADOW_STACK
        );
        assert_eq!(
            Advertised::new(&machine(some), 16, false).features(),
            SvmFeatures::NEXT_RIP,
            "nested paging, its execute trap and its shadow-stack check only where tables are \
             composed for the guest's guests"
        );
    }

    #[test]
    fn allowed_features_enforce_dependencies_between_extensions() {
        let full = machine(SvmFeatures::all());
        assert_eq!(
            Advertised::with_features(&full, 16, true, SvmFeatures::empty()).features(),
            SvmFeatures::empty()
        );
        assert_eq!(
            Advertised::with_features(
                &full,
                16,
                true,
                SvmFeatures::GUEST_MODE_EXECUTE_TRAP | SvmFeatures::SUPERVISOR_SHADOW_STACK,
            )
            .features(),
            SvmFeatures::empty(),
            "GMET and SSS require NESTED_PAGING"
        );
        assert_eq!(
            Advertised::with_features(
                &full,
                16,
                true,
                SvmFeatures::NESTED_PAGING | SvmFeatures::GUEST_MODE_EXECUTE_TRAP,
            )
            .features(),
            SvmFeatures::NESTED_PAGING | SvmFeatures::GUEST_MODE_EXECUTE_TRAP
        );
        assert_eq!(
            Advertised::with_features(
                &full,
                16,
                false,
                SvmFeatures::NESTED_PAGING | SvmFeatures::GUEST_MODE_EXECUTE_TRAP,
            )
            .features(),
            SvmFeatures::empty(),
            "NPT-dependent extensions require composed tables"
        );
        assert_eq!(
            Advertised::with_features(&full, 16, true, SvmFeatures::PAUSE_FILTER_THRESHOLD)
                .features(),
            SvmFeatures::empty(),
            "PAUSE_FILTER_THRESHOLD requires PAUSE_FILTER"
        );
        assert_eq!(
            Advertised::with_features(
                &full,
                16,
                true,
                SvmFeatures::PAUSE_FILTER | SvmFeatures::PAUSE_FILTER_THRESHOLD,
            )
            .features(),
            SvmFeatures::PAUSE_FILTER | SvmFeatures::PAUSE_FILTER_THRESHOLD
        );
        assert_eq!(
            Advertised::with_features(&full, 16, true, SvmFeatures::AVIC | SvmFeatures::VGIF)
                .features(),
            SvmFeatures::VGIF,
            "non-advertisable features stay withheld even if listed in allowed"
        );
    }

    #[test]
    fn the_extension_leaf_is_replaced_whole() {
        let advertised = Advertised::new(&machine(SvmFeatures::all()), 16, true);
        let mut answer = FULL;
        advertised.answer(SVM_LEAF, &mut answer);
        assert_eq!(
            answer,
            CpuidResult {
                eax: 1,
                ebx: 16,
                ecx: 0,
                edx: 1
                    | (1 << 1)
                    | (1 << 3)
                    | (1 << 5)
                    | (1 << 6)
                    | (1 << 7)
                    | (1 << 10)
                    | (1 << 12)
                    | (1 << 16)
                    | (1 << 17)
                    | (1 << 19)
                    | (1 << 25),
            }
        );
    }

    #[test]
    fn the_measured_launch_is_withheld_and_other_leaves_are_untouched() {
        let advertised = Advertised::new(&machine(SvmFeatures::all()), 16, true);
        let mut answer = FULL;
        advertised.answer(EXTENDED_FEATURES_LEAF, &mut answer);
        assert_eq!(answer.ecx, !SKINIT);
        assert_eq!(
            (answer.eax, answer.ebx, answer.edx),
            (u32::MAX, u32::MAX, u32::MAX)
        );

        let mut answer = FULL;
        advertised.answer(1, &mut answer);
        assert_eq!(answer, FULL);
    }

    #[test]
    fn only_encryption_of_the_guests_own_memory_survives() {
        let advertised = Advertised::new(&machine(SvmFeatures::all()), 16, true);
        let mut answer = FULL;
        advertised.answer(MEMORY_ENCRYPTION_LEAF, &mut answer);
        assert_eq!(
            answer,
            CpuidResult {
                eax: SME,
                ebx: ENCRYPTION_ADDRESSING,
                ecx: 0,
                edx: 0,
            }
        );
        assert_eq!(answer.eax & 0b1_1110, 0, "no encrypted guest of any kind");
        assert_eq!(answer.ebx & 0xF000, 0, "no privilege levels inside one");

        let mut answer = CpuidResult {
            eax: 0,
            ebx: 0x0000_016F,
            ecx: 0,
            edx: 0,
        };
        advertised.answer(MEMORY_ENCRYPTION_LEAF, &mut answer);
        assert_eq!(
            (answer.eax, answer.ebx),
            (0, 0x16F),
            "a machine without the feature keeps its own answer"
        );
    }
}
