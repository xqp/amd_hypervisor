//! Operand decoding for a CR8 or CR3 access that had no hardware decode assist.
//!
//! The exit names the access direction and the register. A fallback fetch must
//! still name that operation; otherwise the guest retries its changed
//! instruction.

use iced_x86::{Code, Register};
use memory::{GuestPhysical, Linear};
use vcpu::Vcpu;

use crate::{
    EmulateError, gpr,
    machine::{Cpu, Guest},
    mmio,
};

/// The encoded general-purpose register for a CR8 access at the guest's RIP.
///
/// `write` selects moves to CR8. Returns `None` if the bytes now describe a
/// different instruction, control register or direction.
///
/// # Errors
///
/// [`EmulateError::Undecodable`] if the bytes do not encode a whole
/// instruction, [`EmulateError::Memory`] if they cannot be read, or
/// [`EmulateError::Fault`] if the fetch violates the guest's segment or
/// canonical-address rules.
pub fn task_priority_operand<P: GuestPhysical>(
    vcpu: &Vcpu,
    guest: Linear<'_, P>,
    write: bool,
) -> Result<Option<u8>, EmulateError> {
    operand(vcpu, &guest, write)
}

/// The encoded general-purpose register for a write of CR3 at the guest's RIP.
///
/// Returns `None` if the bytes now describe a different instruction or control
/// register.
///
/// # Errors
///
/// As [`task_priority_operand`].
pub fn address_space_operand<P: GuestPhysical>(
    vcpu: &Vcpu,
    guest: Linear<'_, P>,
) -> Result<Option<u8>, EmulateError> {
    register_operand(vcpu, &guest, Register::CR3, true)
}

/// The encoded general-purpose register for a read or write of debug register
/// `dr` (`0..=7`) at the guest's RIP.
///
/// Returns `None` if the bytes now describe a different instruction, debug
/// register, or direction.
///
/// # Errors
///
/// As [`task_priority_operand`].
pub fn debug_register_operand<P: GuestPhysical>(
    vcpu: &Vcpu,
    guest: Linear<'_, P>,
    dr: u8,
    write: bool,
) -> Result<Option<u8>, EmulateError> {
    let Some(target) = debug_register(dr) else {
        return Ok(None);
    };
    let instruction = mmio::decode::instruction(vcpu, &guest)?;
    let register = match (write, instruction.code()) {
        (false, Code::Mov_r32_dr | Code::Mov_r64_dr) if instruction.op1_register() == target => {
            instruction.op0_register()
        }
        (true, Code::Mov_dr_r32 | Code::Mov_dr_r64) if instruction.op0_register() == target => {
            instruction.op1_register()
        }
        _ => return Ok(None),
    };
    gpr::number(register).map(Some)
}

const fn debug_register(dr: u8) -> Option<Register> {
    match dr {
        0 => Some(Register::DR0),
        1 => Some(Register::DR1),
        2 => Some(Register::DR2),
        3 => Some(Register::DR3),
        4 => Some(Register::DR4),
        5 => Some(Register::DR5),
        6 => Some(Register::DR6),
        7 => Some(Register::DR7),
        _ => None,
    }
}

/// The same, against any processor and guest memory.
fn operand(cpu: &impl Cpu, guest: &impl Guest, write: bool) -> Result<Option<u8>, EmulateError> {
    register_operand(cpu, guest, Register::CR8, write)
}

/// The general-purpose register moved to or from the control register
/// `control`, if the instruction is that move.
fn register_operand(
    cpu: &impl Cpu,
    guest: &impl Guest,
    control: Register,
    write: bool,
) -> Result<Option<u8>, EmulateError> {
    let instruction = mmio::decode::instruction(cpu, guest)?;
    let register = match (write, instruction.code()) {
        (false, Code::Mov_r32_cr | Code::Mov_r64_cr) if instruction.op1_register() == control => {
            instruction.op0_register()
        }
        (true, Code::Mov_cr_r32 | Code::Mov_cr_r64) if instruction.op0_register() == control => {
            instruction.op1_register()
        }
        _ => return Ok(None),
    };
    gpr::number(register).map(Some)
}

#[cfg(test)]
mod tests {
    //! Both directions, AMD alternate encodings, and changed instructions.

    use iced_x86::Register;

    use super::{operand, register_operand};
    use crate::{
        machine::{
            Cpu,
            tests::{Machine, Memory},
        },
        mmio,
    };

    /// What decoding `bytes` at 0x1000 in long mode finds.
    fn decode(bytes: &[u8], write: bool) -> Option<u8> {
        let cpu = Machine::long_mode().at(0x1000).with_fetched(bytes);
        operand(&cpu, &Memory::new(&cpu), write).expect("a whole instruction")
    }

    #[test]
    fn the_register_moved_through_is_named_by_its_number() {
        assert_eq!(decode(&[0x44, 0x0F, 0x20, 0xC0], false), Some(0));
        assert_eq!(decode(&[0x44, 0x0F, 0x22, 0xC3], true), Some(3));
        assert_eq!(decode(&[0x4D, 0x0F, 0x22, 0xC7], true), Some(15));
        assert_eq!(decode(&[0x44, 0x0F, 0x22, 0xC4], true), Some(4));
    }

    #[test]
    fn a_write_of_cr3_names_its_register_and_nothing_else_does() {
        let cpu = Machine::long_mode()
            .at(0x1000)
            .with_fetched(&[0x0F, 0x22, 0xD8]);
        let memory = Memory::new(&cpu);
        assert_eq!(
            register_operand(&cpu, &memory, Register::CR3, true).unwrap(),
            Some(0)
        );
        let cpu = Machine::long_mode()
            .at(0x1000)
            .with_fetched(&[0x49, 0x0F, 0x22, 0xDF]);
        let memory = Memory::new(&cpu);
        assert_eq!(
            register_operand(&cpu, &memory, Register::CR3, true).unwrap(),
            Some(15)
        );
        // Not a read of it, and not a write of another register.
        for (bytes, write) in [
            (&[0x0F, 0x20, 0xD8][..], true),
            (&[0x0F, 0x22, 0xE0][..], true),
            (&[0x0F, 0x22, 0xC0][..], true),
        ] {
            let cpu = Machine::long_mode().at(0x1000).with_fetched(bytes);
            let memory = Memory::new(&cpu);
            assert_eq!(
                register_operand(&cpu, &memory, Register::CR3, write).unwrap(),
                None,
                "{bytes:x?}"
            );
        }
    }

    #[test]
    fn amd_lock_cr8_forms_decode_at_every_code_width() {
        let mut compatibility = Machine::long_mode();
        compatibility.save_mut().cs.attributes = compatibility
            .save()
            .cs
            .attributes
            .with_long(false)
            .with_default_size(true);
        let mut protected16 = Machine::protected();
        protected16.save_mut().cs.attributes =
            protected16.save().cs.attributes.with_default_size(false);
        for cpu in [
            Machine::long_mode(),
            compatibility,
            Machine::protected(),
            protected16,
        ] {
            let cpu = cpu.at(0x1000);
            let mut memory = Memory::new(&cpu);
            for (bytes, write) in [
                (&[0xF0, 0x0F, 0x20, 0xC3][..], false),
                (&[0xF0, 0x0F, 0x22, 0xC3][..], true),
                (&[0x66, 0xF0, 0x0F, 0x22, 0xC3][..], true),
            ] {
                memory.fill(0x1000, bytes);
                assert_eq!(
                    operand(&cpu, &memory, write).expect("AMD CR8 move"),
                    Some(3)
                );
                let decoded =
                    mmio::decode::instruction(&cpu, &memory).expect("complete instruction");
                assert_eq!(decoded.len(), bytes.len());
                assert_eq!(
                    crate::decoded_next(&cpu, &memory).expect("fallback completion"),
                    0x1000 + u64::try_from(bytes.len()).expect("short instruction")
                );
            }
        }
    }

    #[test]
    fn changed_registers_and_directions_are_retried_without_an_operand() {
        assert_eq!(decode(&[0x41, 0x0F, 0x20, 0xD9], false), None);
        assert_eq!(decode(&[0x44, 0x0F, 0x20, 0xC0], true), None);
        assert_eq!(decode(&[0x44, 0x0F, 0x22, 0xC3], false), None);
        for bytes in [&[0x90][..], &[0x0F, 0x06][..], &[0x0F, 0x21, 0xC0][..]] {
            assert_eq!(decode(bytes, false), None);
            assert_eq!(decode(bytes, true), None);
        }
    }
}
