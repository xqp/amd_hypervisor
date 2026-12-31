//! Host-library port of the certificate/TPM core of the Vanguard
//! platform-security stack (reference sections 1-3, 51 and 272): the EK
//! record and its wire formats, the TPM 2.0 command builders, response
//! parsers, PCR readers, capability helpers, the X.509/ASN.1 EK-certificate
//! profile validator, the Microsoft AIK root pinning, the PPI registry
//! probe, EK change detection and the VAN-68 evidence emission.
//!
//! Kernel primitives (device open, IOCTL transport, registry queries, QPC
//! timestamps) are shims in `platform` that issue the same WinAPI calls at
//! the same points as the reference's kernel code. Hashing goes through the
//! Windows CNG API in `sha`.
//!
//! Reference gaps carried over and documented at their use sites: the
//! bodies of `emulator_detect`, `detect_ek_change` (head), `tpm2_close`,
//! `parse_read_public_public_area`, `tpm12_build_pcr_read`,
//! `tpm12_build_read_pubek` and `tpm2_parse_activate_credential_response`
//! were never recovered (call sites only); `kManufacturerTable` has no
//! consumer in the reference; the PCR7 whitelist is a dead stub (count 0,
//! check always true).

#![warn(unsafe_op_in_unsafe_fn)]

pub mod cert;
pub mod foundation;
pub mod platform;
pub mod severity;
pub mod sha;
pub mod status;
pub mod tpm_core;
