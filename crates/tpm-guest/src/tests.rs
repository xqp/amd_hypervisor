//! Tests of the TPM, which is the reference implementation on the Intel
//! cryptography primitives, run natively on the host.
//!
//! Every test that runs commands does so on each generation of the
//! cryptography the processor running the tests can run, since each is
//! different code.

mod abi;
mod bench;
mod bignum;
mod ecc;
mod hashing;
mod image;
mod lifecycle;
mod mailbox;
mod pcr;
mod persistence;
mod platform;
mod rsa;
mod support;
mod symmetric;
mod takeover;
mod vectors;
mod vgk;
