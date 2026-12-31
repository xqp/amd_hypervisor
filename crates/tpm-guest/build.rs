//! Compiles the TPM 2.0 reference implementation and the Intel cryptography
//! primitives it computes with, out of their pinned submodules, into the one
//! static library this crate links.
//!
//! Three things are built:
//!
//! - The cryptography primitives, the way their own `MERGED_BLD` configuration
//!   builds them — every source compiled once per processor generation, each
//!   generation's symbols carrying that generation's prefix — except that two
//!   generations are built rather than all of them, and nothing is dispatched
//!   between them by the library. Which generation runs is the caller's
//!   decision, made once from what the processor reports; see [`VARIANTS`].
//! - The reference implementation of the TPM, with the configuration of this
//!   TPM in place of the one the reference ships and this crate's backend in
//!   place of the cryptography libraries it can be built with.
//! - The backend, which is the C in this crate's `c` directory: what makes the
//!   cryptography primitives the reference implementation's cryptography.
//!
//! # Why the target is spelled out
//!
//! The code is compiled for `x86_64-unknown-windows-coff` whatever cargo is
//! building for. That is the triple whose objects both consumers link: the
//! hypervisor loads the library as a freestanding image on its own, and the
//! host build links the very same objects into native tests. A compiler
//! targeting the host's MSVC environment would add default-library directives
//! to every object, and a freestanding image has no libraries to find.

#[path = "build/image.rs"]
mod image;
#[path = "build/layout.rs"]
mod layout;

use std::{
    env,
    fmt::Write,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

/// The Intel cryptography primitives, relative to the workspace root.
const IPP_SUBMODULE: &str = "third_party/cryptography-primitives";

/// A file that only exists if the submodule has actually been checked out, used
/// to tell an uninitialized submodule from a broken one.
const IPP_WITNESS: &str = "include/ippcp.h";

/// The triple the C is compiled for. See the module documentation.
const CLANG_TARGET: &str = "x86_64-unknown-windows-coff";

/// Where the assembler is looked for on Windows when neither `NASM` nor `PATH`
/// names it.
const NASM_DEFAULT: &str = r"C:\NASM\nasm.exe";

/// One processor generation the library is built for.
struct Variant {
    /// What every symbol of this generation is prefixed with, and what the
    /// library calls the generation.
    prefix: &'static str,
    /// What the backend calls the generation, which is the name of its table of
    /// functions.
    table: &'static str,
    /// The macro the library's sources and assembly select the generation by.
    define: &'static str,
    /// What the library's own build passes the compiler for the generation.
    ///
    /// These are the library's flags unchanged, so the instruction set the
    /// compiler may use anywhere in this generation's code is exactly the one
    /// the library's dispatcher requires before it would pick the generation.
    flags: &'static [&'static str],
    /// Whether this generation also defines the library's tables and its
    /// processor detection.
    data: bool,
}

/// The generations built, which are the two the hypervisor chooses between.
///
/// The library's merged build defines its tables of constants, and the code
/// that reads the processor's features, once, in its oldest generation, and
/// leaves every other generation to refer to them. That generation is not
/// built here — it would run on processors this TPM does not — so the
/// definitions are made by the older of the two built instead, which is the
/// only difference from the library's own arrangement. Both generations are
/// linked together, so every reference resolves.
const VARIANTS: [Variant; 2] = [
    Variant {
        prefix: "l9",
        table: "ipp_ops_avx2",
        define: "_L9",
        flags: &[
            "-march=haswell",
            "-mavx2",
            "-maes",
            "-mvaes",
            "-mpclmul",
            "-mvpclmulqdq",
            "-msha",
            "-mrdrnd",
            "-mrdseed",
        ],
        data: true,
    },
    Variant {
        prefix: "k1",
        table: "ipp_ops_avx512",
        define: "_K1",
        flags: &[
            "-march=icelake-server",
            "-maes",
            "-mavx512f",
            "-mavx512cd",
            "-mavx512vl",
            "-mavx512bw",
            "-mavx512dq",
            "-mavx512ifma",
            "-mpclmul",
            "-msha",
            "-mrdrnd",
            "-mrdseed",
            "-madx",
            "-mgfni",
            "-mvaes",
            "-mvpclmulqdq",
            "-mavx512vbmi",
            "-mavx512vbmi2",
        ],
        data: false,
    },
];

/// What both the compiler and the assembler are told, for every generation.
///
/// The first two select the Windows x64 conventions in the library's headers
/// and assembly. The last is [`DEPRECATED`].
const COMMON_DEFINES: [&str; 3] = ["WIN32E", "_ARCH_EM64T", DEPRECATED];

/// Keeps the library's headers from marking as deprecated what the TPM is
/// made of: SHA-1, which the TPM's algorithms include, and the block cipher in
/// its one-block form, which is what the TPM builds its own modes from.
const DEPRECATED: &str = "_NO_IPP_DEPRECATED";

/// The directories under the library's `sources/ippcp` whose sources are
/// built, besides the ones directly in it.
///
/// What is left out — the other symmetric ciphers, the post-quantum and
/// hash-based signature schemes, the random bit generators — is unreachable
/// from the hashes, AES, big numbers and elliptic curves the TPM computes
/// with, and the link of a consumer would say so if it were not.
const SOURCE_DIRECTORIES: [&str; 2] = ["hash", "gfpec"];

/// The reference implementation of the TPM, relative to the workspace root.
const TPM_SUBMODULE: &str = "third_party/ms-tpm-20-ref/TPMCmd";

/// A file that only exists if the submodule has actually been checked out.
const TPM_WITNESS: &str = "tpm/src/main/ExecCommand.c";

/// The sources of the backend, of the platform and of what answers the
/// enclave's mailbox, relative to this crate's `c` directory.
const OWN_SOURCES: [&str; 15] = [
    "backend/BnToIppEcc.c",
    "backend/BnToIppMath.c",
    "backend/IppDispatch.c",
    "backend/TpmToIppHash.c",
    "backend/TpmToIppSupport.c",
    "backend/TpmToIppSym.c",
    "enclave/EnclaveServe.c",
    "platform/Platform.c",
    "platform/PlatformClock.c",
    "platform/PlatformEntropy.c",
    "platform/PlatformJump.c",
    "platform/PlatformNv.c",
    "platform/PlatformPcr.c",
    "platform/PlatformTakeover.c",
    "platform/PlatformVendor.c",
];

/// How the reference implementation is told which cryptography to be built on:
/// the name, under which the backend's headers are, that it includes for each
/// part. The big number arithmetic is the reference's own library over the
/// backend's integer and curve functions.
const LIBRARY_SELECTION: [(&str, &str); 4] = [
    ("HASH_LIB", "Ipp"),
    ("SYM_LIB", "Ipp"),
    ("MATH_LIB", "TpmBigNum"),
    ("BN_MATH_LIB", "Ipp"),
];

fn main() {
    let root = workspace_root();
    let ipp = checked_out(&root, IPP_SUBMODULE, IPP_WITNESS);
    let tpm = checked_out(&root, TPM_SUBMODULE, TPM_WITNESS);
    let own = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"))
        .join("c");
    let out = PathBuf::from(env::var("OUT_DIR").expect("cargo sets OUT_DIR for a build script"));

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=build");
    println!("cargo:rerun-if-changed={}", own.display());
    println!("cargo:rerun-if-changed={}", ipp.join("sources").display());
    println!("cargo:rerun-if-changed={}", ipp.join("include").display());
    println!("cargo:rerun-if-changed={}", tpm.display());
    println!("cargo:rerun-if-env-changed=NASM");

    let headers = out.join("ipp-headers");
    generate_headers(&ipp, &headers);
    let layout = out.join("enclave-layout");
    layout::generate(&layout, &out);
    generate_eps(&layout);
    generate_ek_certs(&root, &layout);

    let sources = c_sources(&ipp);
    let assembly = corrected(&assembly_sources(&ipp), &out.join("ipp-asm"));
    let nasm = nasm();

    let mut objects = Vec::new();
    for variant in &VARIANTS {
        let objects_dir = out.join("ipp").join(variant.prefix);
        objects.extend(compile(
            variant,
            &ipp,
            &own,
            &headers,
            &sources,
            &objects_dir,
        ));
        objects.extend(assemble(&nasm, variant, &ipp, &assembly, &objects_dir));
    }
    objects.extend(compile_reference(&tpm, &own, &out.join("tpm")));
    objects.extend(compile_own(&tpm, &own, &ipp, &layout, &out.join("backend")));
    for variant in &VARIANTS {
        objects.extend(compile_table(
            variant,
            &own,
            &ipp,
            &headers,
            &out.join("backend"),
        ));
    }
    let library = archive(&objects, &out);
    image::link(
        enclave_build(&own, &layout, &out.join("enclave")),
        &own,
        &library,
        &out,
    );
}

/// Derives the 64-byte Endorsement Primary Seed (`PRIMARY_SEED_SIZE` with
/// `USE_SPEC_COMPLIANT_PROOFS`) from pulzar's compile-time
/// [`config::serial_seed`] and writes it as a C header (`PulzarEps.h`) into
/// `dir` for the platform layer to install on fresh TPM manufacture.
fn generate_eps(dir: &Path) {
    const LABEL: &[u8; 64] = b"pulzar-vtpm-endorsement-primary-seed-v1-000000000000000000000001";
    let eps = spoof::bytes(LABEL, &config::serial_seed());
    let mut header = String::from(
        "// Generated by build.rs from config::serial_seed(). Do not edit.\n\
         #ifndef PULZAR_EPS_H\n\
         #define PULZAR_EPS_H\n\
         \n\
         #include <stdint.h>\n\
         \n\
         static const uint8_t PULZAR_EPS[64] = {\n",
    );
    for chunk in eps.chunks(8) {
        header.push_str("    ");
        for (i, byte) in chunk.iter().enumerate() {
            if i > 0 {
                header.push(' ');
            }
            write!(&mut header, "0x{byte:02X},").expect("write to String");
        }
        header.push('\n');
    }
    header.push_str("};\n\n#endif  // PULZAR_EPS_H\n");
    fs::write(dir.join("PulzarEps.h"), header).expect("write PulzarEps.h");
}

/// Embeds the optional DER-encoded EK certificates — ECC NIST P-256 from
/// `.tmp/test-ca/ek_test.cer` and RSA 2048 from `.tmp/test-ca/rsa_ek_test.cer`
/// — into their headers so `Platform.c` can provision the matching NV indices
/// (`0x01C0000A` and `0x01C00002`) on fresh TPM manufacture.
fn generate_ek_certs(root: &Path, dir: &Path) {
    embed_cert(
        root,
        dir,
        ".tmp/test-ca/ek_test.cer",
        "PULZAR_EK_CERT_H",
        "PULZAR_EK_CERT_PRESENT",
        "PULZAR_EK_CERT",
        "PulzarEkCert.h",
    );
    embed_cert(
        root,
        dir,
        ".tmp/test-ca/rsa_ek_test.cer",
        "PULZAR_RSA_EK_CERT_H",
        "PULZAR_RSA_EK_CERT_PRESENT",
        "PULZAR_RSA_EK_CERT",
        "PulzarRsaEkCert.h",
    );
}

/// Writes a C header embedding the DER certificate at `rel_path` (relative to
/// the crate root) as `array`, guarded by `guard` and with `present` set to 1
/// when the file exists and is non-empty, 0 otherwise. A missing file is not an
/// error: provisioning of that certificate is simply compiled out.
#[expect(
    clippy::too_many_arguments,
    reason = "each header is defined by its own file, guard, macro and array name"
)]
fn embed_cert(
    root: &Path,
    dir: &Path,
    rel_path: &str,
    guard: &str,
    present: &str,
    array: &str,
    header_file: &str,
) {
    let cert_path = root.join(rel_path);
    println!("cargo:rerun-if-changed={}", cert_path.display());

    let mut header = format!(
        "// Generated by build.rs from {rel_path} (if present). Do not edit.\n\
         #ifndef {guard}\n\
         #define {guard}\n\
         \n\
         #include <stdint.h>\n\
         \n"
    );
    if let Ok(bytes) = fs::read(&cert_path)
        && !bytes.is_empty()
    {
        assert!(
            u16::try_from(bytes.len()).is_ok(),
            "EK certificate exceeds TPM NV u16 size"
        );
        writeln!(&mut header, "#define {present} 1").expect("write to String");
        writeln!(&mut header, "static const uint8_t {array}[{}] = {{", bytes.len())
            .expect("write to String");
        for chunk in bytes.chunks(12) {
            header.push_str("    ");
            for (i, byte) in chunk.iter().enumerate() {
                if i > 0 {
                    header.push(' ');
                }
                write!(&mut header, "0x{byte:02X},").expect("write to String");
            }
            header.push('\n');
        }
        header.push_str("};\n");
    } else {
        writeln!(&mut header, "#define {present} 0").expect("write to String");
    }
    writeln!(&mut header, "\n#endif  // {guard}").expect("write to String");
    fs::write(dir.join(header_file), header).expect("write EK certificate header");
}

/// A submodule's directory, or a refusal naming what to do about it.
///
/// A missing submodule is by far the most common way this build fails, and it
/// fails in the compiler otherwise — on a source list that came back empty,
/// which says nothing about the cause.
fn checked_out(root: &Path, submodule: &str, witness: &str) -> PathBuf {
    let directory = root.join(submodule);
    assert!(
        directory.join(witness).is_file(),
        "{} is empty; run `git submodule update --init --recursive`",
        directory.display()
    );
    directory
}

/// The workspace this crate is a member of.
fn workspace_root() -> PathBuf {
    let manifest =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .expect("the manifest lives two directories below the workspace root")
        .to_path_buf()
}

/// Writes the headers the library's merged build generates, which are what
/// give each generation's symbols their prefix.
///
/// The library produces them by running a script over its public header, to
/// rename every public function; this reads the same declarations the same
/// way, so that the build needs no interpreter. Two kinds are written:
///
/// - `ippcp_cpuspc.h` renames each function to its prefixed form for whichever
///   generation is being compiled, and is what the library's own sources
///   include.
/// - `single_cpu/ippcp_<prefix>.h` renames them all to the one generation
///   named, and is for a caller that wants the functions of that generation
///   only.
fn generate_headers(ipp: &Path, headers: &Path) {
    let public = fs::read_to_string(ipp.join("include/ippcp.h"))
        .expect("the library's public header is readable");
    let names = public_functions(&public);
    assert!(
        !names.is_empty(),
        "no public function found in the library's header"
    );

    let single_cpu = headers.join("single_cpu");
    fs::create_dir_all(&single_cpu).expect("the output directory is writable");

    let renamed = definitions(&names, |name| format!("OWNAPI({name})"));
    fs::write(headers.join("ippcp_cpuspc.h"), renamed).expect("the output directory is writable");

    for variant in &VARIANTS {
        let prefix = variant.prefix;
        let renamed = definitions(&names, |name| format!("{prefix}_{name}"));
        fs::write(single_cpu.join(format!("ippcp_{prefix}.h")), renamed)
            .expect("the output directory is writable");
    }
}

/// A header that defines each name to the text `replacement` makes of it.
fn definitions(names: &[&str], replacement: impl Fn(&str) -> String) -> String {
    let mut header = String::new();
    for name in names {
        writeln!(header, "#define {name} {}", replacement(name))
            .expect("writing to a string cannot fail");
    }
    header
}

/// The name of every function the library's public header declares.
///
/// Each is declared on a line of the form `IPPAPI( <type>, <name>, ( ... ) )`.
fn public_functions(header: &str) -> Vec<&str> {
    header
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("IPPAPI"))
        .filter_map(|declaration| {
            let mut fields = declaration.trim_start().strip_prefix('(')?.split(',');
            let _type = fields.next()?;
            fields.next().map(str::trim)
        })
        .collect()
}

/// Every C source that is built, in a fixed order.
fn c_sources(ipp: &Path) -> Vec<PathBuf> {
    let base = ipp.join("sources/ippcp");
    let mut sources = c_files_in(&base);
    for directory in SOURCE_DIRECTORIES {
        walk(&base.join(directory), &mut sources);
    }
    assert!(!sources.is_empty(), "{} holds no C sources", base.display());
    // `read_dir` yields in whatever order the filesystem does, and the archive
    // member order follows it. Sorting is what makes the same checkout produce
    // the same static library twice.
    sources.sort();
    sources
}

/// Every NASM source, in a fixed order.
fn assembly_sources(ipp: &Path) -> Vec<PathBuf> {
    let directory = ipp.join("sources/ippcp/asm_intel64");
    let mut sources: Vec<_> = read(&directory)
        .into_iter()
        .filter(|path| extension_is(path, "asm"))
        .collect();
    assert!(
        !sources.is_empty(),
        "{} holds no assembly sources",
        directory.display()
    );
    sources.sort();
    sources
}

/// The assembly sources, with the declarations of the registers they preserve
/// made to say what they mean.
///
/// A kernel says which of the registers it uses with `USES_XMM_AVX`, and the
/// macro saves the ones among them that the Windows convention says a function
/// must leave as it found them: `xmm6` to `xmm15`, or their `ymm` names. The
/// elliptic curve kernel for the processors with AVX-512 lists its registers as
/// `zmm`, which the macro does not know to be those, so it saves none, and
/// every call of it leaves the registers of its caller overwritten. The
/// register is the same one under its `ymm` name, which is what is saved here.
/// The sources of the library are not changed: a corrected copy of the ones
/// that are wrong is what is assembled.
fn corrected(sources: &[PathBuf], directory: &Path) -> Vec<PathBuf> {
    fs::create_dir_all(directory).expect("the output directory is writable");
    sources
        .iter()
        .map(|source| {
            let text = fs::read_to_string(source)
                .unwrap_or_else(|error| panic!("{} is unreadable: {error}", source.display()));
            let wrong =
                |line: &str| line.trim_start().starts_with("USES_XMM_AVX") && line.contains("zmm");
            if !text.lines().any(wrong) {
                return source.clone();
            }
            let mut fixed = String::with_capacity(text.len());
            for line in text.lines() {
                fixed.push_str(&if wrong(line) {
                    line.replace("zmm", "ymm")
                } else {
                    line.to_owned()
                });
                fixed.push('\n');
            }
            let path = directory.join(source.file_name().expect("a file name"));
            fs::write(&path, fixed)
                .unwrap_or_else(|error| panic!("{} is unwritable: {error}", path.display()));
            path
        })
        .collect()
}

/// The C files directly in a directory.
fn c_files_in(directory: &Path) -> Vec<PathBuf> {
    read(directory)
        .into_iter()
        .filter(|path| extension_is(path, "c"))
        .collect()
}

/// Appends every C file in a directory and the ones below it.
fn walk(directory: &Path, sources: &mut Vec<PathBuf>) {
    for path in read(directory) {
        if path.is_dir() {
            walk(&path, sources);
        } else if extension_is(&path, "c") {
            sources.push(path);
        }
    }
}

/// The entries of a directory.
fn read(directory: &Path) -> Vec<PathBuf> {
    fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("{} is not readable: {error}", directory.display()))
        .map(|entry| entry.expect("a directory's entries are readable").path())
        .collect()
}

/// Whether a path has the given extension.
fn extension_is(path: &Path, extension: &str) -> bool {
    path.extension().is_some_and(|found| found == extension)
}

/// Compiles the C sources for one generation and returns the objects.
///
/// The sources are compiled with the library's own definitions and include
/// paths, and, where the library's build has them, its flags. Warnings are off
/// because the library is not this crate's code to fix. What the library
/// includes of the C library is this crate's `libc`, searched last, so that
/// no host's headers are reached for whichever host builds it.
fn compile(
    variant: &Variant,
    ipp: &Path,
    own: &Path,
    headers: &Path,
    sources: &[PathBuf],
    out: &Path,
) -> Vec<PathBuf> {
    let base = ipp.join("sources/ippcp");
    let mut build = c_build(out);
    build
        .files(sources)
        .include(&base)
        .include(ipp.join("sources/include"))
        .include(ipp.join("include"))
        .include(headers)
        // The multi-buffer headers the library's RSA code includes.
        .include(base.join("crypto_mb/include"))
        .include(own.join("libc"))
        .define("_MERGED_BLD", None)
        .define(variant.define, None)
        // The library's release build. Its assertions are the C library's,
        // which a freestanding image does not have.
        .define("NDEBUG", None)
        .warnings(false);
    for define in COMMON_DEFINES {
        build.define(define, None);
    }
    if variant.data {
        build.define("_IPP_DATA", "1");
    }
    build.flags(variant.flags);
    build.compile_intermediates()
}

/// A compiler invocation with what every C source here shares.
fn c_build(out: &Path) -> cc::Build {
    let mut build = cc::Build::new();
    build
        .compiler("clang")
        .archiver("llvm-ar")
        .out_dir(out)
        .cargo_metadata(false)
        // Position independence is what the compiler crate asks for on a host
        // whose own objects are ELF, and has no meaning for these: they are
        // COFF, linked at a fixed base or into a Windows host's tests.
        .pic(false)
        .flag(format!("--target={CLANG_TARGET}"))
        .std("c99")
        // The library reaches for nothing outside the headers the compiler
        // provides itself. Saying so keeps a host build from resolving a
        // header out of the host's sysroot that a freestanding one would not.
        .flag("-ffreestanding")
        .flag("-fno-stack-protector")
        .flag("-mno-red-zone")
        .flag("-ffunction-sections")
        .flag("-fdata-sections")
        // The library declares its alignment with `__declspec`.
        .flag("-fdeclspec")
        // The packing the library's own build gives its structures.
        .flag("-fpack-struct=16");
    build
}

/// The directories the reference implementation and the backend are compiled
/// with, in the order they are searched: the configuration of this TPM, then
/// the reference's, then what the C library would have provided.
fn tpm_includes(tpm: &Path, own: &Path) -> Vec<PathBuf> {
    let reference = tpm.join("tpm");
    vec![
        own.join("config"),
        tpm.join("TpmConfiguration"),
        own.join("libc"),
        reference.join("include"),
        reference.join("include/public"),
        reference.join("include/private"),
        reference.join("include/private/prototypes"),
        reference.join("cryptolibs/common/include"),
        reference.join("cryptolibs/TpmBigNum/include"),
        own.join("backend/include"),
    ]
}

/// A compiler invocation with what the reference implementation and the
/// backend share: the choice of cryptography, and no assertions, which is the
/// only kind of build there is of the TPM.
fn tpm_build(out: &Path) -> cc::Build {
    let mut build = c_build(out);
    // The reference implementation tells compilers apart by what they define,
    // and has a way of building for the one the compiler defines both of when
    // it is not asked to behave like Microsoft's.
    build
        .std("c11")
        .flag("-fno-ms-compatibility")
        .define("NDEBUG", None)
        .define(DEPRECATED, None);
    for (name, value) in LIBRARY_SELECTION {
        build.define(name, value);
    }
    build
}

/// Compiles the reference implementation and returns the objects.
///
/// Its sources are the ones the reference builds a TPM out of, and its big
/// number library. It is not this crate's code to fix, so it is built without
/// warnings.
fn compile_reference(tpm: &Path, own: &Path, out: &Path) -> Vec<PathBuf> {
    let reference = tpm.join("tpm");
    let mut sources = Vec::new();
    walk(&reference.join("src"), &mut sources);
    sources.extend(c_files_in(&reference.join("cryptolibs/TpmBigNum")));
    assert!(
        !sources.is_empty(),
        "{} holds no C sources",
        reference.display()
    );
    sources.sort();

    let mut build = tpm_build(out);
    build
        .files(&sources)
        .includes(tpm_includes(tpm, own))
        .warnings(false);
    build.compile_intermediates()
}

/// Compiles the backend, the platform and what answers the mailbox, and
/// returns the objects.
///
/// This is this crate's own code, so it is built with warnings, as errors. The
/// headers of the reference implementation and of the library are included as
/// system headers, because they are neither this crate's to fix. `layout` is
/// where the header of the enclave's layout was generated.
fn compile_own(tpm: &Path, own: &Path, ipp: &Path, layout: &Path, out: &Path) -> Vec<PathBuf> {
    let mut build = tpm_build(out);
    for source in OWN_SOURCES {
        build.file(own.join(source));
    }
    build
        .include(own.join("platform"))
        .include(own.join("enclave"))
        .include(layout);
    for include in tpm_includes(tpm, own) {
        build.flag("-isystem").flag(include);
    }
    build
        .flag("-isystem")
        .flag(ipp.join("include"))
        .warnings(true)
        .warnings_into_errors(true);
    build.compile_intermediates()
}

/// Compiles the table of functions of one generation and returns the object.
///
/// The compiler is made to include the header that renames every function of
/// the library to that generation's, ahead of the source, which is what makes
/// the same lines reach different code for each generation.
fn compile_table(
    variant: &Variant,
    own: &Path,
    ipp: &Path,
    headers: &Path,
    out: &Path,
) -> Vec<PathBuf> {
    let mut build = c_build(&out.join(variant.prefix));
    build
        .std("c11")
        .flag("-fno-ms-compatibility")
        .file(own.join("backend/IppVariant.c"))
        .include(own.join("backend/include"))
        .include(headers.join("single_cpu"))
        .flag("-isystem")
        .flag(ipp.join("include"))
        .flag("-include")
        .flag(format!("ippcp_{}.h", variant.prefix))
        .define(DEPRECATED, None)
        .define("IPP_TABLE", variant.table)
        .warnings(true)
        .warnings_into_errors(true);
    build.compile_intermediates()
}

/// Assembles the NASM sources for one generation and returns the objects.
fn assemble(
    nasm: &Path,
    variant: &Variant,
    ipp: &Path,
    sources: &[PathBuf],
    out: &Path,
) -> Vec<PathBuf> {
    let include = ipp.join("sources/include");
    let kernels = ipp.join("sources/ippcp/asm_intel64");
    fs::create_dir_all(out).expect("the output directory is writable");

    let assembler = |source: &Path, object: &Path| {
        let mut command = Command::new(nasm);
        command.args(["-f", "win64"]);
        for define in COMMON_DEFINES {
            command.arg(format!("-D{define}"));
        }
        command.arg("-D_MERGED_BLD");
        command.arg(format!("-D{}", variant.define));
        if variant.data {
            command.arg("-D_IPP_DATA=1");
        }
        // Directories are given with a trailing separator because NASM
        // concatenates them with the name an `%include` asks for.
        for directory in [&include, &kernels] {
            command.arg(format!("-I{}/", directory.display()));
        }
        command.arg("-o").arg(object).arg(source);
        command
    };

    let objects: Vec<_> = sources
        .iter()
        .map(|source| {
            out.join(
                source
                    .with_extension("obj")
                    .file_name()
                    .expect("a file name"),
            )
        })
        .collect();
    let next = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..parallelism() {
            scope.spawn(|| {
                while let Some(index) = Some(next.fetch_add(1, Ordering::Relaxed))
                    .filter(|&index| index < sources.len())
                {
                    let mut command = assembler(&sources[index], &objects[index]);
                    let status = command
                        .status()
                        .unwrap_or_else(|error| panic!("{} did not run: {error}", nasm.display()));
                    assert!(status.success(), "assembling failed: {command:?}");
                }
            });
        }
    });
    objects
}

/// How many processes to run at once, being what cargo allows its jobs.
fn parallelism() -> usize {
    env::var("NUM_JOBS")
        .ok()
        .and_then(|jobs| jobs.parse().ok())
        .or_else(|| thread::available_parallelism().ok().map(usize::from))
        .unwrap_or(1)
}

/// The assembler: the `NASM` variable, else `nasm` on the path, else where the
/// build documents installing it.
fn nasm() -> PathBuf {
    if let Some(path) = env::var_os("NASM") {
        return PathBuf::from(path);
    }
    let found = env::var_os("PATH").and_then(|path| {
        env::split_paths(&path)
            .map(|directory| directory.join(format!("nasm{}", env::consts::EXE_SUFFIX)))
            .find(|candidate| candidate.is_file())
    });
    if let Some(found) = found {
        return found;
    }
    let default = PathBuf::from(NASM_DEFAULT);
    assert!(
        default.is_file(),
        "NASM is needed to assemble the cryptography kernels: install it at {NASM_DEFAULT}, \
         put it on PATH, or set NASM to the executable"
    );
    default
}

/// A compiler invocation for the C only the image has: its entry point, and
/// what the image has in place of a C library. `layout` is where the header of
/// the enclave's layout was generated.
fn enclave_build(own: &Path, layout: &Path, out: &Path) -> cc::Build {
    let mut build = c_build(out);
    // The image defines functions a compiler for Windows takes to be its own.
    build
        .std("c11")
        .flag("-fno-ms-compatibility")
        .include(own.join("enclave"))
        .include(layout)
        .warnings(true)
        .warnings_into_errors(true);
    build
}

/// Collects every object into a static library, and returns where it is.
///
/// The library is what the host's tests link, and what the enclave's image is
/// linked out of. The hypervisor, which is built for UEFI, takes the image and
/// never the library, so the library is linked into nothing built for it. Its
/// objects are COFF, which only a Windows host's linker takes, so a build for
/// any other host links it into nothing either.
fn archive(objects: &[PathBuf], out: &Path) -> PathBuf {
    let mut build = c_build(out);
    let windows = env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "windows");
    build.cargo_metadata(windows).objects(objects);
    build.compile("tpm_guest");
    // The name the compiler crate gives a library, whatever the target.
    out.join("libtpm_guest.a")
}
