//! What the guest is told about the processor it runs on.

use log::error;
use nested::advertise::Advertised;
use processor::CpuidResult;
use vcpu::{Flow, Vcpu};
use x86_64::registers::control::Cr4Flags;

use crate::{deliver::Deliver, instruction::Completion};

/// The standard feature leaf, whose ECX word advertises hypervisor presence
/// to software that checks before it goes looking for the hypervisor leaves.
const STANDARD_FEATURES: u32 = 0x1;

/// The structured extended feature leaf, whose ECX word reports protection-key
/// support and whether the operating system enabled it.
const STRUCTURED_EXTENDED_FEATURES: u32 = 0x7;

/// The hypervisor-present bit in that word.
const HYPERVISOR_PRESENT: u32 = 1 << 31;

/// `CPUID.01H:ECX[26]`: the static XSAVE capability required by OSXSAVE.
const XSAVE: u32 = 1 << 26;

/// `CPUID.01H:ECX[27]`: the current `CR4.OSXSAVE` state.
const OSXSAVE: u32 = 1 << 27;

/// `CPUID.01H:EDX[9]`: the local APIC's current enablement state.
const APIC: u32 = 1 << 9;

/// `CPUID.01H:ECX[21]`: the controller's wider face, reached through
/// model-specific registers.
const X2APIC: u32 = 1 << 21;

/// `CPUID.07H:ECX[3]`: static protection-key support.
const PKU: u32 = 1 << 3;

/// `CPUID.07H:ECX[4]`: the current `CR4.PKE` state.
const OSPKE: u32 = 1 << 4;

/// The extended feature leaf, whose ECX word advertises the virtualization
/// extension.
const EXTENDED_FEATURES: u32 = 0x8000_0001;

/// The extended APIC register space's bit in the same word.
const EXTENDED_APIC_SPACE: u32 = 1 << 3;

/// The first leaf of the range reserved for hypervisor use. Neither vendor
/// assigns architectural meaning here; it exists so a hypervisor has
/// somewhere to answer without colliding with real leaves.
const HYPERVISOR_LEAF_BASE: u32 = 0x4000_0000;

/// The last leaf of that range a guest might plausibly probe. Nothing
/// requires a hypervisor stop sooner, so the whole block is covered rather
/// than just the one or two leaves any particular hypervisor happens to use.
const HYPERVISOR_LEAF_LIMIT: u32 = 0x4000_00FF;

/// The largest standard leaf, and the vendor.
const VENDOR: u32 = 0x0;

/// The largest extended leaf.
const EXTENDED_VENDOR: u32 = 0x8000_0000;

/// The first-level cache and translation buffer leaf.
const FIRST_LEVEL_CACHE: u32 = 0x8000_0005;

/// The second- and third-level cache leaf.
const OUTER_CACHES: u32 = 0x8000_0006;

/// The leaf describing one cache per subleaf.
const CACHE_TOPOLOGY: u32 = 0x8000_001D;

/// How many answers [`Fixed`] keeps: the four leaves without subleaves, and the
/// caches of [`CACHE_TOPOLOGY`] — two of the first level, the second, the third
/// and the empty one that ends the list.
const FIXED: usize = 9;

/// This processor's answers to the leaves that never change, each kept from the
/// first time the guest asks.
///
/// `CPUID` is slow, and on a virtualized machine an exit of its own. These are
/// the leaves a C library reads again and again as every program starts, to
/// size its copy loops by the caches.
///
/// Only leaves nothing can change while the guest runs, and none that
/// [`exit`] edits. Not the feature leaves, whose words the processor lets
/// software override through model-specific registers; not the power leaf,
/// which follows the boost control; not the extended-state leaf, which follows
/// `XCR0`. Per processor, because the processors of one machine can have
/// third-level caches of different sizes.
#[derive(Debug, Default)]
pub(crate) struct Fixed([Option<CpuidResult>; FIXED]);

impl Fixed {
    /// Where the answer to `leaf` and `subleaf` is kept, or `None` for one that
    /// has to be asked of the processor every time.
    fn slot(leaf: u32, subleaf: u32) -> Option<usize> {
        match leaf {
            VENDOR => Some(0),
            EXTENDED_VENDOR => Some(1),
            FIRST_LEVEL_CACHE => Some(2),
            OUTER_CACHES => Some(3),
            CACHE_TOPOLOGY => usize::try_from(subleaf)
                .ok()
                .and_then(|cache| cache.checked_add(4))
                .filter(|&slot| slot < FIXED),
            _ => None,
        }
    }

    /// The answer to `leaf` and `subleaf` where it is one that never changes,
    /// asking `processor` for it the first time.
    fn answer(
        &mut self,
        leaf: u32,
        subleaf: u32,
        processor: impl FnOnce(u32, u32) -> CpuidResult,
    ) -> Option<CpuidResult> {
        let kept = self.0.get_mut(Self::slot(leaf, subleaf)?)?;
        Some(*kept.get_or_insert_with(|| processor(leaf, subleaf)))
    }
}

/// Answers the guest with the machine's own answer, less the extended APIC
/// register space, the hypervisor-present bit, and anything in the hypervisor
/// leaf range — and with the virtualization extension as `nested` describes
/// it.
///
/// The extension itself is reported either way, because the machine has it.
/// Where the image lets the guest run guests of its own, `nested` is the view
/// the guest is told, and its leaves are rewritten into that: the features
/// carried out for the guest's guests, and none of encrypting them. Where it
/// does not, `nested` is `None` and the leaves are the machine's — which is
/// what a machine whose firmware disabled the extension reports, the disable
/// being `VM_CR`'s to say rather than this leaf's.
///
/// Hiding the rest is not concealment for its own sake. A guest that went
/// looking for a hypervisor to cooperate with would be told a thing it cannot
/// act on, and would fail somewhere further away than here. The hypervisor
/// leaves get the same treatment as the bit that announces them: a guest that
/// skips the check and probes the range directly should find it as empty as
/// one that trusted the bit would have expected.
///
/// The extended APIC register space is hidden for a sharper reason than the
/// other two. Two of its registers are how the hypervisor settles what real
/// hardware is still holding on the guest's behalf: one retires a named vector,
/// and one decides which vectors the controller accepts at all. Both are the
/// host's own bookkeeping, on the real controller rather than the emulated one,
/// so a guest that could reach them could retire an interrupt the host is
/// accounting for or silence a vector the host has just given back. The guest's
/// emulated controller answers the whole range as reserved, and clearing this
/// bit is what stops software looking there in the first place.
pub(crate) fn exit(
    vcpu: &mut Vcpu,
    fixed: &mut Fixed,
    nested: Option<&Advertised>,
    deliver: &mut impl Deliver,
    completed: Completion,
) -> Flow {
    let leaf = low(vcpu.save().rax);
    let subleaf = low(vcpu.registers().rcx);
    if let Some(result) = fixed.answer(leaf, subleaf, processor::cpuid) {
        return answer(vcpu, result, deliver, completed);
    }
    // Leaf 0DH needs this live query, not a cached answer: its enabled-state
    // sizes depend on the current XCR0/IA32_XSS configuration. SVM leaves the
    // guest's XCR0 in place; none of the masking below changes xstate or queries
    // it again.
    let mut result = processor::cpuid(leaf, subleaf);
    control_features(
        leaf,
        subleaf,
        Cr4Flags::from_bits_retain(vcpu.save().cr4),
        &mut result,
    );
    if leaf == STANDARD_FEATURES {
        // The wider controller face is withheld wherever the interrupt
        // acceleration exists but cannot drive it: a guest offered the face
        // would enter a mode whose deliveries fall back to software at the
        // very moments it believes them accelerated, so the machine presents
        // the narrower machine it can actually run. A machine with no
        // acceleration emulates the face as it emulates everything else, and
        // keeps offering it.
        if !vlapic::x2apic_offered() {
            result.ecx &= !X2APIC;
        }
        result.edx &= !APIC;
        if vlapic::apic_enabled().unwrap_or_else(|error| {
            error!("exits: could not read the guest APIC enable state: {error}");
            false
        }) {
            result.edx |= APIC;
        }
    }
    if leaf == EXTENDED_FEATURES {
        result.ecx &= !EXTENDED_APIC_SPACE;
    }
    if leaf == STANDARD_FEATURES {
        result.ecx &= !HYPERVISOR_PRESENT;
    }
    if (HYPERVISOR_LEAF_BASE..=HYPERVISOR_LEAF_LIMIT).contains(&leaf) {
        result.eax = 0;
        result.ebx = 0;
        result.ecx = 0;
        result.edx = 0;
    }
    if let Some(view) = nested {
        view.answer(leaf, &mut result);
    }
    answer(vcpu, result, deliver, completed)
}

/// Completes the `CPUID` the guest is at with `result`.
pub(crate) fn answer(
    vcpu: &mut Vcpu,
    result: CpuidResult,
    deliver: &mut impl Deliver,
    completed: Completion,
) -> Flow {
    vcpu.save_mut().rax = u64::from(result.eax);
    let registers = vcpu.registers_mut();
    registers.rbx = u64::from(result.ebx);
    registers.rcx = u64::from(result.ecx);
    registers.rdx = u64::from(result.edx);
    completed.apply(vcpu, deliver);
    Flow::Resume
}

/// Replaces hardware's current control-register feature bits with the guest's,
/// without changing the live extended-state enumeration answer.
fn control_features(leaf: u32, subleaf: u32, cr4: Cr4Flags, result: &mut CpuidResult) {
    if leaf == STANDARD_FEATURES {
        result.ecx &= !OSXSAVE;
        if cr4.contains(Cr4Flags::OSXSAVE) && result.ecx & XSAVE != 0 {
            result.ecx |= OSXSAVE;
        }
    }
    if leaf == STRUCTURED_EXTENDED_FEATURES && subleaf == 0 {
        result.ecx &= !OSPKE;
        if cr4.contains(Cr4Flags::PROTECTION_KEY_USER) && result.ecx & PKU != 0 {
            result.ecx |= OSPKE;
        }
    }
}

/// The low half of a register, which is the whole of what a leaf number is —
/// and of what an address space identifier is.
///
/// Taken apart into bytes rather than truncated with a cast, so there is
/// nothing to suppress a lint about and no fallback for a case that cannot
/// happen.
pub(crate) fn low(value: u64) -> u32 {
    let [a, b, c, d, ..] = value.to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}

#[cfg(test)]
mod tests {
    //! Control-register feature masking and preservation of live xstate
    //! answers.

    use nested::advertise::Advertised;
    use processor::{CpuidResult, MemoryEncryption, Svm, SvmFeatures};
    use x86_64::registers::control::Cr4Flags;

    use super::{
        CACHE_TOPOLOGY, EXTENDED_FEATURES, FIXED, Fixed, OSPKE, OSXSAVE, PKU, STANDARD_FEATURES,
        STRUCTURED_EXTENDED_FEATURES, XSAVE, control_features, low,
    };

    /// The extended-state enumeration leaf, left live and unmasked.
    const EXTENDED_STATE: u32 = 0xD;

    #[test]
    fn osxsave_and_ospke_require_both_guest_enablement_and_static_support() {
        for (leaf, capability, enabled, flag) in [
            (STANDARD_FEATURES, XSAVE, OSXSAVE, Cr4Flags::OSXSAVE),
            (
                STRUCTURED_EXTENDED_FEATURES,
                PKU,
                OSPKE,
                Cr4Flags::PROTECTION_KEY_USER,
            ),
        ] {
            for supported in [false, true] {
                for guest_enabled in [false, true] {
                    for host_enabled in [false, true] {
                        let original = CpuidResult {
                            eax: u32::MAX,
                            ebx: u32::MAX,
                            ecx: !(capability | enabled)
                                | if supported { capability } else { 0 }
                                | if host_enabled { enabled } else { 0 },
                            edx: u32::MAX,
                        };
                        let mut result = original;
                        control_features(
                            leaf,
                            0,
                            if guest_enabled {
                                flag
                            } else {
                                Cr4Flags::empty()
                            },
                            &mut result,
                        );
                        assert_eq!(result.ecx & enabled != 0, supported && guest_enabled);
                        assert_eq!(
                            result,
                            CpuidResult {
                                ecx: result.ecx & enabled | original.ecx & !enabled,
                                ..original
                            }
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn structured_feature_subleaves_other_than_zero_are_unchanged() {
        let original = CpuidResult {
            eax: u32::MAX,
            ebx: u32::MAX,
            ecx: u32::MAX,
            edx: u32::MAX,
        };
        for subleaf in [1, 2, u32::MAX] {
            let mut result = original;
            control_features(
                STRUCTURED_EXTENDED_FEATURES,
                subleaf,
                Cr4Flags::empty(),
                &mut result,
            );
            assert_eq!(result, original);
        }
    }

    #[test]
    fn live_xstate_sizes_and_component_masks_survive_control_and_nested_policy() {
        let host = Svm {
            revision: 1,
            asids: 32,
            features: SvmFeatures::all(),
            encryption: MemoryEncryption::empty(),
        };
        // EBX is hardware's live XCR0 size on subleaf 0 and its combined
        // XCR0/XSS size on subleaf 1. Disabled components and XSAVES support
        // change the supplied words, never the pass-through policy.
        for subleaf in [0, 1, 2, 63] {
            for original in [
                CpuidResult {
                    eax: 0,
                    ebx: 0,
                    ecx: 0,
                    edx: 0,
                },
                CpuidResult {
                    eax: 3,
                    ebx: 576,
                    ecx: 832,
                    edx: 0,
                },
                CpuidResult {
                    eax: 7,
                    ebx: 832,
                    ecx: 2_688,
                    edx: 0,
                },
                CpuidResult {
                    eax: 15,
                    ebx: 2_688,
                    ecx: 0x100,
                    edx: 1,
                },
                CpuidResult {
                    eax: u32::MAX,
                    ebx: u32::MAX,
                    ecx: u32::MAX,
                    edx: u32::MAX,
                },
            ] {
                for cr4 in [Cr4Flags::empty(), Cr4Flags::OSXSAVE, Cr4Flags::all()] {
                    for composed in [false, true] {
                        let mut result = original;
                        control_features(EXTENDED_STATE, subleaf, cr4, &mut result);
                        Advertised::new(&host, 16, composed).answer(EXTENDED_STATE, &mut result);
                        assert_eq!(result, original);
                    }
                }
            }
        }
    }

    #[test]
    fn a_fixed_leaf_is_asked_of_the_processor_once_per_cache() {
        let mut fixed = Fixed::default();
        let described = |leaf, subleaf| CpuidResult {
            eax: leaf,
            ebx: subleaf,
            ecx: 0,
            edx: 0,
        };
        for cache in 0..5 {
            let first = fixed.answer(CACHE_TOPOLOGY, cache, described);
            assert_eq!(first, Some(described(CACHE_TOPOLOGY, cache)));
            let again = fixed.answer(CACHE_TOPOLOGY, cache, |_, _| {
                panic!("the answer was already kept")
            });
            assert_eq!(again, first);
        }
    }

    #[test]
    fn leaves_that_can_change_or_are_edited_are_never_kept() {
        for leaf in [
            STANDARD_FEATURES,
            0x6,
            STRUCTURED_EXTENDED_FEATURES,
            0xB,
            EXTENDED_STATE,
            EXTENDED_FEATURES,
            0x8000_0007,
            nested::advertise::SVM_LEAF,
            0x8000_001E,
            nested::advertise::MEMORY_ENCRYPTION_LEAF,
        ] {
            assert_eq!(Fixed::slot(leaf, 0), None, "{leaf:#x}");
        }
        for subleaf in [5, u32::MAX] {
            assert_eq!(Fixed::slot(CACHE_TOPOLOGY, subleaf), None);
        }
        assert_eq!(Fixed::slot(CACHE_TOPOLOGY, 4), Some(FIXED - 1));
    }

    #[test]
    fn leaf_and_subleaf_inputs_use_only_the_low_register_half() {
        assert_eq!(low(0xFFFF_FFFF_0000_000D), EXTENDED_STATE);
        assert_eq!(low(0xFFFF_FFFF_0000_0001), 1);
        assert_eq!(low(u64::MAX), u32::MAX);
    }
}
