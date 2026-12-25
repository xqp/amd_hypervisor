//! Whether this machine's processors may deliver the guest's interrupts
//! themselves, decided once at boot.
//!
//! Everything the answer depends on is fixed at reset: whether the extension
//! exists, whether the silicon's errata leave delivery between the guest's
//! processors trustworthy, whether the machine's identifiers fit the tables
//! each mode is built from, whether the encryption extension leaves the host
//! the writes delivery needs, and the face firmware left its controller in.

use cpu::Roster;
use log::info;
use processor::{MemoryEncryption, Svm, SvmFeatures};
use svm::avic::MAX_PHYSICAL_ID;
use vcpu::AvicLimits;

/// How the guest's interrupts are delivered on this machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// The host delivers every interrupt itself.
    Software,
    /// The hardware drives controllers in the older face, with eight-bit
    /// identifiers.
    XAvic,
    /// The hardware drives controllers in both faces, reaching identifiers up
    /// to `limit` in the wider one.
    X2Avic {
        /// The highest table index the wider face can name here.
        limit: u16,
    },
}

/// The boot-time decision about hardware delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    delivery: Delivery,
    ipi_virtual: bool,
    max_index: u16,
    extended_lvt_traps: bool,
}

impl Policy {
    /// The policy for this machine, out of its roster, its processor's feature
    /// words, whether firmware left its controller in x2APIC, and whether the
    /// image and this boot let the hardware deliver at all.
    #[must_use]
    pub fn of_machine(roster: &Roster, firmware_x2apic: bool) -> Self {
        if !config::avic() {
            return Self::software();
        }
        let max_apic_id = roster
            .entries()
            .iter()
            .filter(|entry| entry.startable())
            .map(|entry| entry.apic_id().get())
            .max();
        decide(
            processor::svm().as_ref(),
            processor::identity().family(),
            max_apic_id,
            firmware_x2apic,
        )
    }

    /// The policy of a machine on which the host delivers everything.
    #[must_use]
    pub const fn software() -> Self {
        Self {
            delivery: Delivery::Software,
            ipi_virtual: false,
            max_index: 0,
            extended_lvt_traps: false,
        }
    }

    /// How interrupts are delivered.
    #[must_use]
    pub const fn delivery(self) -> Delivery {
        self.delivery
    }

    /// Whether the hardware may be given the guest's controllers at all.
    #[must_use]
    pub const fn enabled(self) -> bool {
        !matches!(self.delivery, Delivery::Software)
    }

    /// Whether the hardware may deliver between the guest's own processors
    /// without an exit, which erratum #1235 takes away on some silicon.
    ///
    /// Where it may not, no processor is ever published as running, so every
    /// such delivery exits and the host wakes its target.
    #[must_use]
    pub const fn ipi_virtual(self) -> bool {
        self.ipi_virtual
    }

    /// The highest table index the wider face may name, or `None` where the
    /// hardware cannot drive that face.
    #[must_use]
    pub const fn x2avic_limit(self) -> Option<u16> {
        match self.delivery {
            Delivery::X2Avic { limit } => Some(limit),
            Delivery::Software | Delivery::XAvic => None,
        }
    }

    /// Whether a guest may be offered the wider face.
    ///
    /// Everywhere except where the hardware delivers and cannot follow a
    /// guest into that face: there a controller in it would be driven in
    /// software while the rest are driven in hardware.
    #[must_use]
    pub const fn x2apic_offered(self) -> bool {
        !self.enabled() || self.x2avic_limit().is_some()
    }

    /// The highest identifier any startable processor answers to, which is
    /// how far the physical table reaches.
    #[must_use]
    pub const fn max_index(self) -> u16 {
        self.max_index
    }

    /// Whether the hardware completes a write to an extended local vector
    /// table entry and then exits, rather than exiting without performing it.
    #[must_use]
    pub const fn extended_lvt_traps(self) -> bool {
        self.extended_lvt_traps
    }

    /// Logs the decision.
    pub fn describe(self, who: &str) {
        info!(
            "{who}: interrupt delivery {:?}, delivery between processors {}, max index {:#x}",
            self.delivery,
            if self.ipi_virtual {
                "in hardware"
            } else {
                "exits"
            },
            self.max_index
        );
    }
}

/// The decision, as a function of what it is decided from.
///
/// In order: the extension must exist; a processor must be startable; the
/// encryption extension must leave the host the writes delivery makes into a
/// page whose processor is inside its guest; the identifiers must fit the
/// tables of the mode chosen; and a machine that can only drive the older face
/// keeps delivery in software for a guest firmware left in the wider one,
/// rather than withdrawing a face the guest is already using.
pub(crate) fn decide(
    svm: Option<&Svm>,
    family: u8,
    max_apic_id: Option<u32>,
    firmware_x2apic: bool,
) -> Policy {
    let (Some(svm), Some(max_apic_id)) = (svm, max_apic_id) else {
        return Policy::software();
    };
    let limits = AvicLimits::of(svm.features);
    if !limits.avic {
        return Policy::software();
    }
    // Conservative: the extension's being implemented stands in for its being
    // switched on, which only a register this hypervisor never writes says.
    if svm
        .encryption
        .contains(MemoryEncryption::SECURE_NESTED_PAGING)
        && !svm
            .encryption
            .contains(MemoryEncryption::HV_IN_USE_WRITES_ALLOWED)
    {
        return Policy::software();
    }
    let ipi_virtual = family != ZEN_FAMILY && family != DHYANA_FAMILY;
    let extended_lvt_traps = svm
        .features
        .contains(SvmFeatures::EXT_LVT_OFFSET_FAULT_CHANGE);
    let index = u16::try_from(max_apic_id).ok();
    let delivery = if let Some(limit) = limits.x2avic
        && index.is_some_and(|index| index <= limit)
    {
        Delivery::X2Avic { limit }
    } else if !firmware_x2apic && index.is_some_and(|index| index <= MAX_PHYSICAL_ID) {
        Delivery::XAvic
    } else {
        return Policy::software();
    };
    Policy {
        delivery,
        ipi_virtual,
        max_index: index.unwrap_or(0),
        extended_lvt_traps,
    }
}

/// The family of AMD processors erratum #1235 afflicts.
const ZEN_FAMILY: u8 = 0x17;

/// The family of Hygon processors erratum #1235 afflicts.
const DHYANA_FAMILY: u8 = 0x18;

#[cfg(test)]
mod tests {
    //! Every rule of the decision, each on its own.

    use processor::{MemoryEncryption, Svm, SvmFeatures};
    use svm::avic::{MAX_PHYSICAL_ID, X2_EXTENDED_MAX_PHYSICAL_ID, X2_MAX_PHYSICAL_ID};

    use super::{Delivery, Policy, decide};

    /// A family erratum #1235 leaves alone.
    const LATER: u8 = 0x19;

    fn svm(features: SvmFeatures, encryption: MemoryEncryption) -> Svm {
        Svm {
            revision: 1,
            asids: 32_768,
            features,
            encryption,
        }
    }

    fn avic() -> Svm {
        svm(SvmFeatures::AVIC, MemoryEncryption::empty())
    }

    fn x2avic() -> Svm {
        svm(
            SvmFeatures::AVIC | SvmFeatures::X2AVIC,
            MemoryEncryption::empty(),
        )
    }

    #[test]
    fn no_extension_or_no_startable_processor_is_software() {
        assert_eq!(decide(None, LATER, Some(0), false), Policy::software());
        assert_eq!(
            decide(Some(&avic()), LATER, None, false),
            Policy::software()
        );
        let none = svm(SvmFeatures::X2AVIC, MemoryEncryption::empty());
        assert_eq!(
            decide(Some(&none), LATER, Some(0), false),
            Policy::software()
        );
    }

    #[test]
    fn secure_nested_paging_without_in_use_writes_is_software() {
        let refused = svm(SvmFeatures::AVIC, MemoryEncryption::SECURE_NESTED_PAGING);
        assert_eq!(
            decide(Some(&refused), LATER, Some(0), false),
            Policy::software()
        );
        let allowed = svm(
            SvmFeatures::AVIC,
            MemoryEncryption::SECURE_NESTED_PAGING | MemoryEncryption::HV_IN_USE_WRITES_ALLOWED,
        );
        assert!(decide(Some(&allowed), LATER, Some(0), false).enabled());
    }

    #[test]
    fn the_older_face_reaches_identifiers_below_the_broadcast_one() {
        let policy = decide(
            Some(&avic()),
            LATER,
            Some(u32::from(MAX_PHYSICAL_ID)),
            false,
        );
        assert_eq!(policy.delivery(), Delivery::XAvic);
        assert_eq!(policy.max_index(), MAX_PHYSICAL_ID);
        assert!(!policy.x2apic_offered());
        assert_eq!(
            decide(
                Some(&avic()),
                LATER,
                Some(u32::from(MAX_PHYSICAL_ID) + 1),
                false
            ),
            Policy::software()
        );
    }

    #[test]
    fn the_wider_face_reaches_its_own_limit() {
        let policy = decide(Some(&x2avic()), LATER, Some(0x1FF), false);
        assert_eq!(
            policy.delivery(),
            Delivery::X2Avic {
                limit: X2_MAX_PHYSICAL_ID
            }
        );
        assert!(policy.x2apic_offered());
        assert_eq!(
            decide(Some(&x2avic()), LATER, Some(0x200), false),
            Policy::software()
        );
        let extended = svm(
            SvmFeatures::AVIC | SvmFeatures::X2AVIC | SvmFeatures::X2AVIC_EXT,
            MemoryEncryption::empty(),
        );
        assert_eq!(
            decide(Some(&extended), LATER, Some(0xFFF), false).x2avic_limit(),
            Some(X2_EXTENDED_MAX_PHYSICAL_ID)
        );
    }

    #[test]
    fn firmware_in_the_wider_face_keeps_delivery_in_software_without_it() {
        assert_eq!(
            decide(Some(&avic()), LATER, Some(1), true),
            Policy::software()
        );
        assert!(decide(Some(&x2avic()), LATER, Some(1), true).enabled());
    }

    #[test]
    fn the_erratum_families_deliver_between_processors_by_exiting() {
        for family in [0x17, 0x18] {
            let policy = decide(Some(&avic()), family, Some(1), false);
            assert!(policy.enabled() && !policy.ipi_virtual(), "{family:#x}");
        }
        assert!(decide(Some(&avic()), LATER, Some(1), false).ipi_virtual());
    }

    #[test]
    fn a_software_machine_offers_the_wider_face_because_it_emulates_both() {
        assert!(Policy::software().x2apic_offered());
        assert!(!Policy::software().enabled());
    }

    #[test]
    fn the_extended_entries_trap_where_the_processor_says_so() {
        let traps = svm(
            SvmFeatures::AVIC | SvmFeatures::EXT_LVT_OFFSET_FAULT_CHANGE,
            MemoryEncryption::empty(),
        );
        assert!(decide(Some(&traps), LATER, Some(1), false).extended_lvt_traps());
        assert!(!decide(Some(&avic()), LATER, Some(1), false).extended_lvt_traps());
    }
}
