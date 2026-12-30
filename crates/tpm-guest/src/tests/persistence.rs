//! The TPM's NV memory survives a power cycle when the hypervisor saves the
//! block and hands it back: an NV index written before the cycle is still there
//! after it, and a TPM manufactured afresh has no such index.

use std::vec::Vec;

use crate::host::{Command, Generation, Reader, SESSIONS, Tpm, handle};

/// `TPM2_NV_DefineSpace`, `TPM2_NV_Write` and `TPM2_NV_Read`.
const NV_DEFINE_SPACE: u32 = 0x12A;
const NV_WRITE: u32 = 0x137;
const NV_READ: u32 = 0x14E;

/// The index defined in the owner's space, and `TPM_ALG_SHA256` as its name
/// algorithm.
const INDEX: u32 = 0x0100_0000;
const SHA256: u16 = 0x000B;

/// The attributes the index is given: the owner may write and read it, and it
/// is not subject to dictionary-attack protection.
const OWNERWRITE: u32 = 1 << 1;
const OWNERREAD: u32 = 1 << 17;
const NO_DA: u32 = 1 << 25;

/// What is written into the index and read back.
const DATA: &[u8] = b"persist!";

/// Defines the index in the owner hierarchy, which has no authorization value.
fn define(tpm: &mut Tpm) {
    let mut public = Vec::new();
    public.extend_from_slice(&INDEX.to_be_bytes());
    public.extend_from_slice(&SHA256.to_be_bytes());
    public.extend_from_slice(&(OWNERWRITE | OWNERREAD | NO_DA).to_be_bytes());
    public.extend_from_slice(&0_u16.to_be_bytes()); // authPolicy: empty
    public.extend_from_slice(&(DATA.len() as u16).to_be_bytes()); // dataSize
    tpm.run(
        Command::new(SESSIONS, NV_DEFINE_SPACE)
            .u32(handle::OWNER)
            .password_session()
            .sized(&[]) // nvAuth: empty
            .sized(&public)
            .build()
            .as_slice(),
    )
    .success();
}

/// Writes `data` into the index with the owner's authorization.
fn write(tpm: &mut Tpm, data: &[u8]) {
    tpm.run(
        Command::new(SESSIONS, NV_WRITE)
            .u32(handle::OWNER)
            .u32(INDEX)
            .password_session()
            .sized(data)
            .u16(0) // offset
            .build()
            .as_slice(),
    )
    .success();
}

/// The response to reading `size` bytes of the index with the owner's
/// authorization.
fn read(tpm: &mut Tpm, size: u16) -> crate::host::Response {
    tpm.run(
        Command::new(SESSIONS, NV_READ)
            .u32(handle::OWNER)
            .u32(INDEX)
            .password_session()
            .u16(size)
            .u16(0) // offset
            .build()
            .as_slice(),
    )
}

#[test]
fn an_nv_index_survives_a_power_cycle_when_the_block_is_restored() {
    for generation in Generation::supported() {
        // A freshly manufactured TPM: define the index, write it, and save the
        // block the hypervisor would carry across the power cycle.
        let saved = {
            let mut tpm = Tpm::power_on(generation);
            define(&mut tpm);
            write(&mut tpm, DATA);
            assert_eq!(
                Reader::new(read(&mut tpm, DATA.len() as u16).parameters(0)).sized(),
                DATA,
                "the index reads back before the cycle"
            );
            tpm.export_nv()
        };

        // A TPM manufactured afresh after the cycle has no such index.
        {
            let mut tpm = Tpm::power_on(generation);
            assert_ne!(
                read(&mut tpm, DATA.len() as u16).code(),
                0,
                "a manufactured TPM has no index at {INDEX:#x}"
            );
        }

        // A TPM resumed from the saved block does, with its data intact.
        {
            let mut tpm = Tpm::power_on_restoring(generation, &saved);
            assert_eq!(
                Reader::new(read(&mut tpm, DATA.len() as u16).parameters(0)).sized(),
                DATA,
                "the index survived the cycle"
            );
        }
    }
}
