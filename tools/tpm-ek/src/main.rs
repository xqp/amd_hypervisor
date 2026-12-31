//! Reads the pulzar vTPM's endorsement keys and EK certificates out of the
//! hypervisor, without going through any operating-system TPM interface.
//!
//! Windows' `Get-TpmEndorsementKeyInfo` and the `tpm2-tools` only show what the
//! host's TPM stack chooses to expose, and the former reports the RSA EK alone.
//! This tool bypasses them entirely: it asks the hypervisor for the vTPM's whole
//! NV memory over [`hypercall::vtpm_nv_read`] — the same channel `tpm-nv` uses —
//! and then parses the endorsement material straight out of those bytes.
//!
//! The persistent EKs are stored in NV as TPM objects, so their public areas sit
//! in the block. We anchor on the 32-byte TCG EK authorization policy
//! (`PolicyA`), which both EK templates carry, read the object type just before
//! it to tell RSA (`0x81010001`) from ECC (`0x81010002`), and extract the key:
//! - RSA EK: 256-byte modulus, emitted as a PEM public key ready for
//!   `openssl x509 -force_pubkey` when minting the RSA EK cert.
//! - ECC EK: the P-256 public point, printed as hex.
//!
//! When the anchor does not resolve a key, a layout scan reports where `PolicyA`
//! and the persistent-object handles actually sit and hex-dumps a window around
//! each, so the stored format can be read off directly.
//!
//! The EK certificates live in defined NV indices (`0x01C00002` for RSA,
//! `0x01C0000A` for ECC) as raw X.509 DER, so we scan the block for DER
//! certificate structures and report each one's size.
//!
//! Usage:
//! - `tpm-ek` — print a report of the EKs, any EK certificates, and the layout.
//! - `tpm-ek -o <path>` / `--output <path>` — also write the RSA EK public key
//!   PEM to `<path>` (for the EK-certificate two-pass).

use std::{
    env, fmt::Write as _, fs, path::PathBuf, process::ExitCode, thread, time::Duration,
};

use hypercall::{Answer, Dump, Status, VtpmNv, VtpmNvPresent};

/// Guest page size used to fault every page of the buffer before the hypercall.
const PAGE_SIZE: usize = 4096;

/// How many times to ask for the block before giving up: the hypervisor refuses
/// to read it while the TPM is running a command, which never lasts long.
const ATTEMPTS: u32 = 50;

/// How long to wait between attempts while the TPM is busy.
const RETRY: Duration = Duration::from_millis(100);

/// The 32-byte TCG EK authorization policy (`PolicyA`, SHA-256), carried by both
/// the RSA and the ECC EK templates. It anchors each EK's public area in NV.
const POLICY_A: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8, 0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5, 0xD7, 0x24,
    0xFD, 0x52, 0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64, 0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14, 0x69, 0xAA,
];

// Persistent objects are stored as the reference implementation's internal
// `OBJECT` C struct, not in canonical wire form: integers are little-endian and
// the `TPM2B` buffers are fixed-size (padded to their union maximum). Relative
// to the first byte of the 32-byte PolicyA, the surrounding fields sit at:

/// The object type (`TPMI_ALG_PUBLIC`, little-endian), 10 bytes before `PolicyA`.
const TYPE_BEFORE: usize = 10;

/// The persistent handle (`UINT32`, little-endian), 18 bytes before `PolicyA`.
const HANDLE_BEFORE: usize = 18;

/// The `unique` buffer (modulus or point X) begins 88 bytes after `PolicyA`; its
/// little-endian `UINT16` size sits in the two bytes just before it.
const UNIQUE_AFTER: usize = 88;

/// Each ECC coordinate sits in a fixed 48-byte slot (the build's
/// `MAX_ECC_KEY_BYTES`), left-aligned, so point Y's 2-byte size and buffer
/// follow point X's slot.
const ECC_COORD_SLOT: usize = 48;

/// `TPM_ALG_RSA` as the stored little-endian `UINT16`.
const ALG_RSA: [u8; 2] = [0x01, 0x00];

/// `TPM_ALG_ECC` as the stored little-endian `UINT16`.
const ALG_ECC: [u8; 2] = [0x23, 0x00];

/// The persistent EK handles, labelled.
const EK_HANDLES: [(&str, u32); 2] = [("RSA EK", 0x8101_0001), ("ECC EK", 0x8101_0002)];

fn main() -> ExitCode {
    let output_path = match parse_args(env::args().skip(1)) {
        Ok(path) => path,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };

    let nv = match read_nv() {
        Ok(nv) => nv,
        Err(code) => return code,
    };
    let block = &nv.block[..];

    println!("vTPM endorsement keys (read straight from NV, no OS TPM stack):");
    println!();

    let policy_hits = find_all(block, &POLICY_A);
    let mut rsa_pem: Option<String> = None;
    let mut found_ecc = false;

    // Anchor on PolicyA, confirm it is an EK persistent object by its handle,
    // and read the public key out of the internal object layout.
    for &anchor in &policy_hits {
        let (Some(type_at), Some(handle_at)) =
            (anchor.checked_sub(TYPE_BEFORE), anchor.checked_sub(HANDLE_BEFORE))
        else {
            continue;
        };
        let type_bytes = &block[type_at..type_at + 2];
        let handle = u32::from_le_bytes([
            block[handle_at],
            block[handle_at + 1],
            block[handle_at + 2],
            block[handle_at + 3],
        ]);
        let unique_at = anchor + UNIQUE_AFTER;
        if type_bytes == ALG_RSA && handle == 0x8101_0001 && rsa_pem.is_none() {
            if let Some(modulus) = block.get(unique_at..unique_at + 256) {
                println!("  RSA EK  (0x81010001): 2048-bit, modulus at {unique_at:#06x}:");
                print_hex_indented(modulus);
                rsa_pem = Some(rsa_public_key_pem(modulus));
                println!();
            }
        } else if type_bytes == ALG_ECC && handle == 0x8101_0002 && !found_ecc {
            // X fills the first 32 of its 48-byte slot; Y's size and buffer
            // follow that slot.
            let y_at = unique_at + ECC_COORD_SLOT + 2;
            if let (Some(x), Some(y)) =
                (block.get(unique_at..unique_at + 32), block.get(y_at..y_at + 32))
            {
                found_ecc = true;
                println!("  ECC EK  (0x81010002): NIST P-256, public point:");
                println!("    X = {}", hex(x));
                println!("    Y = {}", hex(y));
                println!();
            }
        }
    }

    if rsa_pem.is_none() {
        println!("  RSA EK  (0x81010001): not resolved from a PolicyA anchor");
    }
    if !found_ecc {
        println!("  ECC EK  (0x81010002): not resolved from a PolicyA anchor");
    }
    println!();

    if rsa_pem.is_none() || !found_ecc {
        layout_scan(block, &policy_hits);
    }
    report_certs(block);

    if let Some(pem) = rsa_pem {
        if let Some(path) = output_path {
            if let Err(err) = fs::write(&path, pem.as_bytes()) {
                eprintln!("tpm-ek: failed to write {}: {err}", path.display());
                return ExitCode::FAILURE;
            }
            eprintln!("tpm-ek: wrote the RSA EK public key to {}", path.display());
        } else {
            println!("RSA EK public key (PEM) for the EK-certificate two-pass:");
            println!();
            print!("{pem}");
        }
    } else if output_path.is_some() {
        eprintln!("tpm-ek: no RSA EK resolved, so no PEM was written");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

/// Reports where `PolicyA` and the persistent-object handles sit, then hex-dumps
/// a window around each anchor so the stored object layout can be read off.
fn layout_scan(block: &[u8], policy_hits: &[usize]) {
    println!("Layout scan (to pin the stored object format):");
    println!("  PolicyA anchor: {}", offsets(policy_hits));
    let mut windows: Vec<usize> = policy_hits.to_vec();
    for (label, handle) in EK_HANDLES {
        let be = find_all(block, &handle.to_be_bytes());
        let le = find_all(block, &handle.to_le_bytes());
        println!("  {label} handle {handle:#010x}: big-endian {} / little-endian {}",
            offsets(&be), offsets(&le));
        windows.extend(be);
        windows.extend(le);
    }
    windows.sort_unstable();
    windows.dedup();
    if !windows.is_empty() {
        println!();
        println!("  hex windows (16 bytes before each anchor, 112 after):");
        for &off in windows.iter().take(8) {
            let start = off.saturating_sub(16);
            let end = (off + 112).min(block.len());
            println!("    @ {off:#06x}:");
            for row in (start..end).step_by(32) {
                let row_end = (row + 32).min(end);
                println!("      {row:#06x}  {}", hex(&block[row..row_end]));
            }
        }
    }
    println!();
}

/// Reads the whole NV block out of the hypervisor, retrying while the TPM is
/// busy. Mirrors `tpm-nv`.
fn read_nv() -> Result<Box<VtpmNv>, ExitCode> {
    // SAFETY: `VtpmNv` is `#[repr(C)]` over integer fields and a byte array, so
    // all-zeroes is a valid bit pattern.
    let mut nv: Box<VtpmNv> = unsafe { Box::<VtpmNv>::new_zeroed().assume_init() };
    let mut attempt = 0;
    loop {
        fault_in(&mut nv);
        match hypercall::vtpm_nv_read(&mut nv) {
            Answer::Status(Status::Ok) => {}
            Answer::Status(status) => {
                eprintln!("tpm-ek: hypercall refused with {status}");
                return Err(ExitCode::FAILURE);
            }
            Answer::Unknown(raw) => {
                eprintln!("tpm-ek: unexpected hypercall status {raw:#x}");
                return Err(ExitCode::FAILURE);
            }
        }
        if let Err(err) = nv.validate() {
            eprintln!("tpm-ek: answer validation failed: {err}");
            return Err(ExitCode::FAILURE);
        }
        if nv.header.present.contains(VtpmNvPresent::BLOCK) {
            return Ok(nv);
        }
        attempt += 1;
        if attempt >= ATTEMPTS {
            eprintln!("tpm-ek: the TPM stayed busy for {ATTEMPTS} attempts; its NV was not read");
            return Err(ExitCode::FAILURE);
        }
        thread::sleep(RETRY);
    }
}

/// Scans the NV block for X.509 DER certificates and reports each one.
fn report_certs(block: &[u8]) {
    println!("EK certificates in NV (X.509 DER found in the block):");
    let mut count = 0;
    let mut i = 0;
    while i + 8 < block.len() {
        // A certificate is SEQUENCE { tbsCertificate SEQUENCE, ... }, both long
        // form: 30 82 LL LL 30 82 ...
        if block[i] == 0x30 && block[i + 1] == 0x82 && block[i + 4] == 0x30 && block[i + 5] == 0x82
        {
            let body = (usize::from(block[i + 2]) << 8) | usize::from(block[i + 3]);
            let total = body + 4;
            if total >= 256 && i + total <= block.len() {
                let kind = if total > 820 { "RSA EK cert?" } else { "ECC EK cert?" };
                println!("  offset {i:#06x}: {total} bytes  ({kind})");
                count += 1;
                i += total;
                continue;
            }
        }
        i += 1;
    }
    if count == 0 {
        println!("  none found");
    }
    println!();
}

/// Every offset at which `needle` occurs in `haystack`.
fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut hits = Vec::new();
    if needle.is_empty() || haystack.len() < needle.len() {
        return hits;
    }
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            hits.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    hits
}

/// Formats a list of offsets for the layout report.
fn offsets(hits: &[usize]) -> String {
    if hits.is_empty() {
        return "none".to_owned();
    }
    let mut s = String::new();
    for (n, off) in hits.iter().enumerate() {
        if n > 0 {
            s.push_str(", ");
        }
        let _ = write!(s, "{off:#06x}");
    }
    s
}

/// Lower-case hex of `bytes`, no separators.
fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Prints `bytes` as hex, 32 bytes a line, indented.
fn print_hex_indented(bytes: &[u8]) {
    for chunk in bytes.chunks(32) {
        println!("    {}", hex(chunk));
    }
}

/// Wraps a 2048-bit RSA modulus and the default public exponent (65537) into a
/// `SubjectPublicKeyInfo` and returns it as a PEM public key.
fn rsa_public_key_pem(modulus: &[u8]) -> String {
    let rsa_public_key = der_seq(&[der_integer(modulus), der_integer(&[0x01, 0x00, 0x01])].concat());
    // AlgorithmIdentifier { rsaEncryption, NULL }.
    let alg_id: [u8; 15] = [
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut bit_string_body = vec![0x00];
    bit_string_body.extend_from_slice(&rsa_public_key);
    let bit_string = der_tlv(0x03, &bit_string_body);
    let spki = der_seq(&[alg_id.to_vec(), bit_string].concat());
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for line in base64(&spki).as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    pem
}

/// DER TLV: a tag, a definite-form length, and the content.
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len < 0x100 {
        out.push(0x81);
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        out.push(0x82);
        out.push(u8::try_from(len >> 8).unwrap_or(0));
        out.push(u8::try_from(len & 0xff).unwrap_or(0));
    }
    out.extend_from_slice(content);
    out
}

/// DER SEQUENCE around already-encoded members.
fn der_seq(content: &[u8]) -> Vec<u8> {
    der_tlv(0x30, content)
}

/// DER INTEGER from a big-endian magnitude: strip leading zeros, and prepend a
/// zero byte when the top bit is set so the value stays positive.
fn der_integer(bytes: &[u8]) -> Vec<u8> {
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    let trimmed = &bytes[start..];
    let mut content = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.first().is_some_and(|&b| b & 0x80 != 0) {
        content.push(0x00);
    }
    content.extend_from_slice(trimmed);
    der_tlv(0x02, &content)
}

/// Standard base64 (RFC 4648) of `data`.
fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Parses optional `-o <path>` / `--output <path>` arguments.
fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Option<PathBuf>, String> {
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if first == "-h" || first == "--help" {
        return Err("usage: tpm-ek [-o <file> | --output <file>]".into());
    }
    if first == "-o" || first == "--output" {
        let path = iter
            .next()
            .ok_or_else(|| "tpm-ek: missing file path after -o/--output".to_owned())?;
        if iter.next().is_some() {
            return Err("tpm-ek: unexpected extra arguments".into());
        }
        return Ok(Some(PathBuf::from(path)));
    }
    Err(format!("tpm-ek: unexpected argument {first:?}"))
}

/// Faults every page of `nv` into the guest's page tables with a volatile write,
/// so the hypervisor sees them mapped. Mirrors `tpm-nv`.
fn fault_in(nv: &mut VtpmNv) {
    let base = core::ptr::from_mut(nv).cast::<u8>();
    let len = size_of::<VtpmNv>();
    let mut offset = 0;
    while offset < len {
        // SAFETY: `offset < size_of::<VtpmNv>()`, within the borrowed `VtpmNv`,
        // which is `#[repr(C)]` with no padding, so a zero byte stays valid.
        unsafe { base.add(offset).write_volatile(0) };
        offset += PAGE_SIZE;
    }
    // SAFETY: `len - 1 < size_of::<VtpmNv>()` (it is non-empty).
    unsafe { base.add(len - 1).write_volatile(0) };
}
