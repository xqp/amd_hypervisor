//! What can be chosen about the hypervisor at each boot, and how an image says
//! which of those choices it offers.
//!
//! A hypervisor image is built with some of its parts and without others, and
//! the loader is a separate image that shares none of its build settings. So
//! the hypervisor image carries an [`Offer`] in a section of its own, the
//! loader reads it out of the file, and what was chosen travels back in the
//! handoff.

use bitflags::bitflags;

bitflags! {
    /// The parts of the hypervisor a boot can go with or without.
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Switches: u32 {
        /// The machine's hardware delivers the guest's interrupts where it
        /// can.
        const AVIC = 1 << 0;
        /// The guest's performance counters are kept for it, rather than left
        /// to it as the machine has them.
        const PMU = 1 << 1;
        /// The guest may run guests of its own.
        const NESTED = 1 << 2;
        /// The guest is given the hypervisor's own TPM.
        const VTPM = 1 << 3;
        /// The machine's USB host controllers are taken over.
        const XHCI = 1 << 4;
    }
}

/// The section of the hypervisor image an [`Offer`] is in.
pub const OFFER_SECTION: &str = ".pulzar";

/// Which switches a hypervisor image was built to offer, as it lies in the
/// image's file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Offer {
    magic: [u8; 8],
    switches: [u8; 4],
}

impl Offer {
    /// What the section starts with.
    const MAGIC: [u8; 8] = *b"PULZARSW";

    /// Bytes an offer takes in the file.
    pub const SIZE: usize = size_of::<Self>();

    /// An offer of `switches`.
    #[must_use]
    pub const fn new(switches: Switches) -> Self {
        Self {
            magic: Self::MAGIC,
            switches: switches.bits().to_le_bytes(),
        }
    }

    /// The switches the offer in `bytes` names, or `None` if it is not one.
    /// Bits this build knows no switch for are left out.
    #[must_use]
    pub fn read(bytes: &[u8; Self::SIZE]) -> Option<Switches> {
        let switches = bytes.strip_prefix(&Self::MAGIC)?.first_chunk()?;
        Some(Switches::from_bits_truncate(u32::from_le_bytes(*switches)))
    }
}

#[cfg(test)]
mod tests {
    //! An offer reads back as what was offered, and nothing else reads as one.

    use super::{Offer, Switches};

    /// The bytes of an offer of `bits`.
    fn bytes(bits: u32) -> [u8; Offer::SIZE] {
        let mut bytes = [0; Offer::SIZE];
        bytes[..8].copy_from_slice(b"PULZARSW");
        bytes[8..].copy_from_slice(&bits.to_le_bytes());
        bytes
    }

    #[test]
    fn an_offer_reads_back_without_the_switches_nobody_knows() {
        let offered = Switches::AVIC | Switches::VTPM;
        assert_eq!(Offer::read(&bytes(offered.bits())), Some(offered));
        assert_eq!(Offer::read(&bytes(u32::MAX)), Some(Switches::all()));
    }

    #[test]
    fn a_section_without_the_magic_is_no_offer() {
        assert_eq!(Offer::read(&[0; Offer::SIZE]), None);
    }
}
