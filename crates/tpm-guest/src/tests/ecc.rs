//! Elliptic curves, the NIST curves of 256 and 384 bits.

use std::vec::Vec;

use super::{
    support::{self, attributes, curve},
    vectors,
};
use crate::host::{
    Command, NO_SESSIONS, Reader, SESSIONS, Tpm, algorithm, each_generation, handle, unhex,
};

/// `TPM2_ECDH_ZGen`.
const ECDH_Z_GEN: u32 = 0x154;

/// A curve, and what OpenSSL made on it.
struct Curve {
    id: u16,
    hash: u16,
    digest: &'static str,
    private: &'static str,
    x: &'static str,
    y: &'static str,
    r: &'static str,
    s: &'static str,
    peer_x: &'static str,
    peer_y: &'static str,
    shared: &'static str,
}

const CURVES: [Curve; 2] = [
    Curve {
        id: curve::P256,
        hash: algorithm::SHA256,
        digest: vectors::MESSAGE_SHA256,
        private: vectors::P256_PRIVATE,
        x: vectors::P256_X,
        y: vectors::P256_Y,
        r: vectors::P256_SIGNATURE_R,
        s: vectors::P256_SIGNATURE_S,
        peer_x: vectors::P256_PEER_X,
        peer_y: vectors::P256_PEER_Y,
        shared: vectors::P256_SHARED,
    },
    Curve {
        id: curve::P384,
        hash: algorithm::SHA384,
        digest: vectors::MESSAGE_SHA384,
        private: vectors::P384_PRIVATE,
        x: vectors::P384_X,
        y: vectors::P384_Y,
        r: vectors::P384_SIGNATURE_R,
        s: vectors::P384_SIGNATURE_S,
        peer_x: vectors::P384_PEER_X,
        peer_y: vectors::P384_PEER_Y,
        shared: vectors::P384_SHARED,
    },
];

const USE: u32 = attributes::USER_WITH_AUTH | attributes::SIGN | attributes::DECRYPT;

/// The shared secret of a key the TPM holds and a point, or the response code
/// if the TPM would not make one.
fn shared_secret(tpm: &mut Tpm, key: u32, point: &[u8]) -> Result<Vec<u8>, u32> {
    let response = tpm.run(
        &Command::new(SESSIONS, ECDH_Z_GEN)
            .u32(key)
            .password_session()
            .bytes(point)
            .build(),
    );
    if response.code() != 0 {
        return Err(response.code());
    }
    let mut body = Reader::new(response.parameters(0));
    let mut point = Reader::new(body.sized());
    Ok(point.sized().to_vec())
}

/// Loads the key OpenSSL made on `curve`, with its private part.
fn load_private(tpm: &mut Tpm, curve: &Curve) -> u32 {
    let public = support::ecc_public(USE, curve.id, &unhex(curve.x), &unhex(curve.y));
    let secret = support::sensitive_area(algorithm::ECC, &unhex(curve.private));
    support::load_external(tpm, Some(&secret), &public)
}

#[test]
fn verifies_a_signature_that_openssl_made() {
    each_generation(|tpm| {
        for curve in CURVES {
            let public = support::ecc_public(USE, curve.id, &unhex(curve.x), &unhex(curve.y));
            let object = support::load_external(tpm, None, &public);
            let digest = unhex(curve.digest);
            let signature = support::signature(
                algorithm::ECDSA,
                curve.hash,
                &[&unhex(curve.r), &unhex(curve.s)],
            );
            assert_eq!(
                support::verify(tpm, object, &digest, &signature),
                0,
                "{:#x}",
                curve.id
            );

            let mut other = digest.clone();
            other[0] ^= 1;
            assert_ne!(
                support::verify(tpm, object, &other, &signature),
                0,
                "{:#x}",
                curve.id
            );
            let mut s = unhex(curve.s);
            s[5] ^= 1;
            let signature =
                support::signature(algorithm::ECDSA, curve.hash, &[&unhex(curve.r), &s]);
            assert_ne!(
                support::verify(tpm, object, &digest, &signature),
                0,
                "{:#x}",
                curve.id
            );
            support::flush(tpm, object);
        }
    });
}

#[test]
fn agrees_on_a_secret_as_openssl_does() {
    each_generation(|tpm| {
        for curve in CURVES {
            let object = load_private(tpm, &curve);
            let peer = support::point(&unhex(curve.peer_x), &unhex(curve.peer_y));
            assert_eq!(
                shared_secret(tpm, object, &peer),
                Ok(unhex(curve.shared)),
                "{:#x}",
                curve.id
            );
            support::flush(tpm, object);
        }
    });
}

#[test]
fn refuses_a_point_that_is_not_on_the_curve() {
    each_generation(|tpm| {
        for curve in CURVES {
            let object = load_private(tpm, &curve);
            let mut y = unhex(curve.peer_y);
            y[3] ^= 1;
            let peer = support::point(&unhex(curve.peer_x), &y);
            assert!(
                shared_secret(tpm, object, &peer).is_err(),
                "{:#x}",
                curve.id
            );
            support::flush(tpm, object);
        }
    });
}

#[test]
fn does_not_load_a_key_whose_private_part_is_not_the_public_part() {
    each_generation(|tpm| {
        for curve in CURVES {
            let public = support::ecc_public(USE, curve.id, &unhex(curve.x), &unhex(curve.y));
            // The private part of the other curve's key is not this one's.
            let other = &CURVES[usize::from(curve.id == curve::P256)];
            let secret = support::sensitive_area(algorithm::ECC, &unhex(other.private));
            let response = tpm.run(
                &Command::new(NO_SESSIONS, support::code::LOAD_EXTERNAL)
                    .bytes(&secret)
                    .bytes(&public)
                    .u32(handle::NULL)
                    .build(),
            );
            assert_ne!(response.code(), 0, "{:#x}", curve.id);
        }
    });
}

#[test]
fn makes_keys_of_its_own_that_sign_and_agree() {
    each_generation(|tpm| {
        for curve in CURVES {
            let first = support::create_primary(tpm, &support::ecc_template(curve.id));
            let digest = unhex(curve.digest);
            let signature = support::sign(tpm, first, algorithm::ECDSA, curve.hash, &digest);
            assert_eq!(
                support::verify(tpm, first, &digest, &signature),
                0,
                "{:#x}",
                curve.id
            );
            let mut other = digest.clone();
            other[1] ^= 0x10;
            assert_ne!(
                support::verify(tpm, first, &other, &signature),
                0,
                "{:#x}",
                curve.id
            );

            // A key whose template asks for another unique part is another key.
            let second = support::create_primary(
                tpm,
                &support::ecc_public(
                    attributes::FIXED | attributes::SENSITIVE_DATA_ORIGIN | USE,
                    curve.id,
                    &[1],
                    &[],
                ),
            );

            let (x, y) = support::public_point(tpm, first);
            let (second_x, second_y) = support::public_point(tpm, second);
            assert_ne!(x, second_x);
            let from_first = shared_secret(tpm, first, &support::point(&second_x, &second_y));
            let from_second = shared_secret(tpm, second, &support::point(&x, &y));
            assert!(from_first.is_ok(), "{:#x}", curve.id);
            assert_eq!(from_first, from_second, "{:#x}", curve.id);
            support::flush(tpm, first);
            support::flush(tpm, second);
        }
    });
}

#[test]
fn ecc_ek_is_deterministic_from_seed_and_persisted_at_standard_handle() {
    const ECC_EK_HANDLE: u32 = 0x8101_0002;
    const EXPECTED_ATTRS: u32 = 0x0003_00B2;
    let mut first_point: Option<(Vec<u8>, Vec<u8>)> = None;

    each_generation(|tpm| {
        let raw = support::public_of(tpm, ECC_EK_HANDLE);
        let mut body = Reader::new(&raw);
        let mut area = Reader::new(body.sized());
        assert_eq!(area.u16(), algorithm::ECC);
        assert_eq!(area.u16(), algorithm::SHA256);
        assert_eq!(area.u32(), EXPECTED_ATTRS);
        assert_eq!(area.sized().len(), 32, "TCG EK PolicyA is 32 bytes");
        // TPMS_ECC_PARMS with symmetric = AES-128-CFB (6 bytes) + scheme (2) + curveID
        // (2) + kdf (2).
        area.take(6);
        assert_eq!(area.u16(), algorithm::NULL);
        assert_eq!(area.u16(), curve::P256);
        assert_eq!(area.u16(), algorithm::NULL);
        let x = area.sized().to_vec();
        let y = area.sized().to_vec();

        assert_eq!(x.len(), 32, "ECC NIST P-256 X coordinate must be 32 bytes");
        assert_eq!(y.len(), 32, "ECC NIST P-256 Y coordinate must be 32 bytes");
        assert!(x.iter().any(|&b| b != 0), "ECC EK X must be non-zero");
        assert!(y.iter().any(|&b| b != 0), "ECC EK Y must be non-zero");

        if let Some((ref expected_x, ref expected_y)) = first_point {
            assert_eq!(
                (&x, &y),
                (expected_x, expected_y),
                "ECC EK must be identical across fresh manufactures"
            );
        } else {
            first_point = Some((x, y));
        }
    });
}
