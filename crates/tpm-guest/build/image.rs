//! The enclave's image: the library linked, with the entry point and the
//! runtime the image has in place of a C library's, into one executable at a
//! fixed address, and its sections written out for the hypervisor to load.
//!
//! The executable is a PE image linked without relocations, so each of its
//! sections runs where it is linked to. The hypervisor needs nothing of the
//! file but those sections: where each goes, how large it is in memory, the
//! bytes it starts with, and whether it is code, constants or data. They are
//! written next to a module that names them, which the crate includes.

use std::{
    fmt::Write,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use object::{
    LittleEndian,
    pe::{
        IMAGE_DIRECTORY_ENTRY_BASERELOC, IMAGE_DIRECTORY_ENTRY_IMPORT, IMAGE_SCN_MEM_DISCARDABLE,
        IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
    },
    read::pe::{ImageNtHeaders, PeFile64},
};

use crate::layout::{IMAGE_BASE, MAPPED_END, hex};

/// The sources of the image that are not in the library, relative to this
/// crate's `c` directory.
const SOURCES: [&str; 2] = ["enclave/EnclaveMain.c", "enclave/EnclaveRuntime.c"];

/// The entry point, which makes the stack and answers the mailbox.
const ENTRY: &str = "EnclaveEntry";

/// What the hypervisor may do with a section.
#[derive(Clone, Copy)]
enum Access {
    Execute,
    Read,
    Write,
}

/// A section, as the module describes it.
struct Section {
    address: u64,
    size: u64,
    access: Access,
    /// The file the bytes it starts with are written to.
    bytes: PathBuf,
}

/// Compiles the entry point and the runtime with `build`, links them with the
/// library at `library` into the image, and writes its sections and `image.rs`
/// into `out`.
pub fn link(mut build: cc::Build, own: &Path, library: &Path, out: &Path) {
    for source in SOURCES {
        build.file(own.join(source));
    }
    let objects = build.compile_intermediates();

    let directory = out.join("enclave");
    fs::create_dir_all(&directory).expect("the output directory is writable");
    let executable = directory.join("enclave.exe");
    let mut command = Command::new("lld-link");
    command
        .args([
            "-nologo",
            // Nothing but what is named here: there is no C library.
            "-nodefaultlib",
            "-subsystem:native",
            // No relocations: the image runs where it is linked.
            "-fixed",
            // Only what the entry point reaches, each function and object on
            // its own, and functions that are the same folded into one.
            "-opt:ref",
            "-opt:icf",
            // The cryptography's kernels keep their constants in a section of
            // this name, which the assembler, not knowing it, gives the
            // attributes of code.
            "-section:.rodata,R",
        ])
        .arg(format!("-entry:{ENTRY}"))
        .arg(format!("-base:{IMAGE_BASE:#x}"))
        .arg(format!("-out:{}", executable.display()))
        .args(&objects)
        .arg(library);
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("lld-link did not run: {error}; it is in LLVM's bin"));
    assert!(
        output.status.success() && output.stdout.is_empty() && output.stderr.is_empty(),
        "linking the enclave failed: {command:?}\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let file = fs::read(&executable).expect("the linker wrote the image");
    let (entry, sections, nv) = sections(&file, &directory);
    let nv = nv.expect("the image has a .tpmnv section for the TPM's NV memory");
    fs::write(out.join("image.rs"), module(entry, &sections, nv))
        .expect("the output directory is writable");
}

/// The image's entry point, its sections, whose bytes are written into
/// `directory`, and where the TPM's NV memory is — the `.tpmnv` section's
/// address and size — if the image has one.
fn sections(file: &[u8], directory: &Path) -> (u64, Vec<Section>, Option<(u64, u64)>) {
    let image = PeFile64::parse(file).expect("the linker wrote a PE image");
    let headers = image.nt_headers();
    let optional = headers.optional_header();
    let base = optional.image_base.get(LittleEndian);
    assert_eq!(
        base, IMAGE_BASE,
        "the image is not where it was linked to be"
    );
    for (directory, what) in [
        (IMAGE_DIRECTORY_ENTRY_IMPORT, "imports"),
        (IMAGE_DIRECTORY_ENTRY_BASERELOC, "relocations"),
    ] {
        assert!(
            image
                .data_directory(directory)
                .is_none_or(|entry| entry.size.get(LittleEndian) == 0),
            "the image has {what}, which nothing would resolve"
        );
    }
    let entry = base + u64::from(optional.address_of_entry_point.get(LittleEndian));

    let mut end = base;
    let mut nv = None;
    let sections = image
        .section_table()
        .iter()
        .enumerate()
        .map(|(index, section)| {
            let name = String::from_utf8_lossy(section.raw_name())
                .trim_end_matches('\0')
                .to_owned();
            let flags = section.characteristics.get(LittleEndian);
            assert!(
                !flags.contains(IMAGE_SCN_MEM_DISCARDABLE),
                "section {name} is discardable, which the image is built to have none of"
            );
            assert!(
                flags.contains(IMAGE_SCN_MEM_READ),
                "section {name} is not readable"
            );
            let access = match (
                flags.contains(IMAGE_SCN_MEM_EXECUTE),
                flags.contains(IMAGE_SCN_MEM_WRITE),
            ) {
                (true, true) => panic!("section {name} is both written and executed"),
                (true, false) => Access::Execute,
                (false, true) => Access::Write,
                (false, false) => Access::Read,
            };
            let address = base + u64::from(section.virtual_address.get(LittleEndian));
            let size = u64::from(section.virtual_size.get(LittleEndian));
            assert!(address >= end, "section {name} overlaps the one before it");
            end = address + size;
            if name == ".tpmnv" {
                assert!(
                    matches!(access, Access::Write),
                    "the .tpmnv section is not writable, which the TPM's NV memory must be"
                );
                nv = Some((address, size));
            }
            let data = section
                .pe_data(file)
                .expect("a section's bytes are in the file");
            // The file rounds a section's bytes up to its alignment, which is
            // not part of the section.
            let length = data
                .len()
                .min(usize::try_from(size).expect("a section fits"));
            let bytes = directory.join(format!("section-{index}.bin"));
            fs::write(&bytes, &data[..length]).expect("the output directory is writable");
            Section {
                address,
                size,
                access,
                bytes,
            }
        })
        .collect::<Vec<_>>();
    assert!(
        end <= MAPPED_END,
        "the image ends at {end:#x}, past what the enclave maps"
    );
    (entry, sections, nv)
}

/// The module that describes the image.
fn module(entry: u64, sections: &[Section], nv: (u64, u64)) -> String {
    let mut text = format!(
        "/// Where the enclave starts: the image's entry point, which makes the stack\n\
         /// and answers the mailbox from then on.\n\
         pub const ENTRY: u64 = {};\n\
         /// The image's sections, in the order of their addresses.\n\
         pub const SECTIONS: [Section; {}] = [\n",
        hex(entry),
        sections.len()
    );
    for section in sections {
        let access = match section.access {
            Access::Execute => "Execute",
            Access::Read => "Read",
            Access::Write => "Write",
        };
        writeln!(
            text,
            "    Section {{ address: {}, size: {}, access: Access::{access}, bytes: include_bytes!({:?}) }},",
            hex(section.address),
            hex(section.size),
            section.bytes.display().to_string()
        )
        .expect("writing to a string cannot fail");
    }
    text.push_str("];\n");
    writeln!(
        text,
        "/// Where the TPM keeps its state: the `.tpmnv` section, which the hypervisor\n\
         /// reads out to save and writes back to restore across a power cycle. Its size\n\
         /// is the block the TPM's `NV_MEMORY_SIZE` asks for.\n\
         pub const NV: crate::Region = crate::Region {{ base: {}, size: {} }};",
        hex(nv.0),
        hex(nv.1)
    )
    .expect("writing to a string cannot fail");
    text
}
