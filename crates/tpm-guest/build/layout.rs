//! Where everything of the enclave is, and what its mailbox holds, written out
//! for both sides of it: a header for the C that runs in the enclave, and a
//! module for the Rust that runs the enclave.
//!
//! The enclave's addresses are the same physical and virtual: its own paging
//! maps its first gigabyte as itself, and the hypervisor decides which of those
//! addresses are backed. Every region but the image's is at a fixed place below
//! it, so the code knows them before it is linked and none of them moves when
//! the image grows. Between the regions nothing is mapped, which is what stops
//! a stack that runs over, or a pointer that strays, at the first access.

use std::{fmt::Write, fs, path::Path};

/// Bytes in a page.
const PAGE: u64 = 0x1000;

/// A region of the enclave's memory at a fixed place.
struct Region {
    /// What both sides call it.
    name: &'static str,
    /// What it holds, for both sides.
    doc: &'static str,
    /// The first address.
    base: u64,
    /// Bytes in it.
    size: u64,
}

/// The fixed regions, in the order of their addresses.
const REGIONS: [Region; 4] = [
    Region {
        name: "PAGING",
        doc: "The enclave's page tables: one table of the top level and one of the \
              next, which maps the first gigabyte as one page. What the enclave may do \
              with each page is decided by the hypervisor's tables of its memory, \
              which nothing in the enclave reaches.",
        base: 0x1000,
        size: 0x2000,
    },
    Region {
        name: "MAILBOX",
        doc: "The pages the hypervisor and the TPM talk through: requests and their \
              input from the hypervisor, the answers and the log from the TPM.",
        base: 0x4000,
        size: 0x2000,
    },
    Region {
        name: "CRB_WINDOW",
        doc: "Where the pages of the command response buffer interface are, the same \
              frames the guest drives the TPM through: the TPM writes a response into \
              its buffer there and ends the command.",
        base: 0x1_0000,
        size: 0x1_0000,
    },
    Region {
        name: "STACK",
        doc: "The TPM's stack, with nothing mapped for a long way below or above it.",
        base: 0x10_0000,
        size: 0x4_0000,
    },
];

/// Where the image is linked to run: its headers, and its sections after them.
pub const IMAGE_BASE: u64 = 0x20_0000;

/// The first address the enclave's paging does not map.
pub const MAPPED_END: u64 = 1 << 30;

/// The largest command the TPM takes and the largest response it gives: its
/// profile's `MAX_COMMAND_SIZE` and `MAX_RESPONSE_SIZE`, which the C asserts
/// against these.
const LARGEST: [(&str, u64, &str); 2] = [
    (
        "LARGEST_COMMAND",
        0xF80,
        "The largest command the TPM takes, in bytes: its MAX_COMMAND_SIZE.",
    ),
    (
        "LARGEST_RESPONSE",
        0xF80,
        "The largest response the TPM gives, in bytes: its MAX_RESPONSE_SIZE.",
    ),
];

/// What a field of the mailbox is.
enum Kind {
    /// A number of four bytes.
    U32,
    /// A number of eight bytes.
    U64,
    /// Bytes, as many as given.
    Bytes(u64),
}

impl Kind {
    fn size(&self) -> u64 {
        match self {
            Self::U32 => 4,
            Self::U64 => 8,
            Self::Bytes(count) => *count,
        }
    }

    fn alignment(&self) -> u64 {
        match self {
            Self::Bytes(_) => 1,
            number => number.size(),
        }
    }
}

/// A field of the mailbox.
struct Field {
    /// Its name, in the snake case the Rust side upper-cases.
    name: &'static str,
    kind: Kind,
    /// Where it is in the mailbox.
    offset: u64,
    doc: &'static str,
}

/// The mailbox's fields, in order.
///
/// The hypervisor writes a request's fields and then bumps `request_sequence`;
/// the TPM answers it, then sets `status_sequence` to the request's sequence.
/// The first page is the conversation; the second is the input of a request,
/// which for a command is the command, and holds the largest the TPM takes.
const MAILBOX: [Field; 15] = [
    Field {
        name: "request_sequence",
        kind: Kind::U32,
        offset: 0x00,
        doc: "Bumped by the hypervisor for each request, once the rest of the \
              request is written.",
    },
    Field {
        name: "request",
        kind: Kind::U32,
        offset: 0x04,
        doc: "What the hypervisor asks for: one of the requests.",
    },
    Field {
        name: "ticks_per_second",
        kind: Kind::U64,
        offset: 0x08,
        doc: "For INIT: the rate of the processor's time-stamp counter, which the TPM \
              keeps its time by.",
    },
    Field {
        name: "input_size",
        kind: Kind::U32,
        offset: 0x10,
        doc: "How many bytes of INPUT the request's input is.",
    },
    Field {
        name: "response_offset",
        kind: Kind::U32,
        offset: 0x14,
        doc: "For EXECUTE: where in the window the response buffer starts.",
    },
    Field {
        name: "response_capacity",
        kind: Kind::U32,
        offset: 0x18,
        doc: "For EXECUTE: how many bytes the response buffer holds.",
    },
    Field {
        name: "start_offset",
        kind: Kind::U32,
        offset: 0x1C,
        doc: "For EXECUTE: where in the window the register that starts a command \
              is, which the TPM clears once the response is in the buffer.",
    },
    Field {
        name: "cancel",
        kind: Kind::U32,
        offset: 0x20,
        doc: "Nonzero while the hypervisor wants the command running stopped. It is \
              the hypervisor's to clear.",
    },
    Field {
        name: "status_sequence",
        kind: Kind::U32,
        offset: 0x24,
        doc: "The sequence of the last request the TPM answered.",
    },
    Field {
        name: "status",
        kind: Kind::U32,
        offset: 0x28,
        doc: "What came of the last request answered: zero if it was done, else the \
              TPM's response code for why not.",
    },
    Field {
        name: "response_size",
        kind: Kind::U32,
        offset: 0x2C,
        doc: "For EXECUTE: how many bytes of the response buffer the response is.",
    },
    Field {
        name: "log_size",
        kind: Kind::U32,
        offset: 0x30,
        doc: "How many bytes of LOG the text the TPM logs is.",
    },
    Field {
        name: "restore",
        kind: Kind::U32,
        offset: 0x34,
        doc: "For INIT: nonzero to resume the TPM from the block of NV memory as \
              it stands, which the hypervisor has written back, rather than erase \
              it and manufacture the TPM afresh.",
    },
    Field {
        name: "log",
        kind: Kind::Bytes(PAGE - 0x40),
        offset: 0x40,
        doc: "The text of a line the TPM logs, which it hands over with the LOG call.",
    },
    Field {
        name: "input",
        kind: Kind::Bytes(PAGE),
        offset: PAGE,
        doc: "The input of a request: for EXECUTE the command, for the others what \
              the request says it is.",
    },
];

/// The requests the hypervisor makes, with their numbers.
const REQUESTS: [(&str, u32, &str); 5] = [
    (
        "INIT",
        1,
        "Powers the TPM on, as a TPM that has just been manufactured: it is \
         initialized and started, with its time kept by the rate given.",
    ),
    (
        "ALLOCATE_PCRS",
        2,
        "Makes the banks of registers the ones the input selects, a \
         TPML_PCR_SELECTION, and restarts the TPM.",
    ),
    (
        "IMPORT_PCRS",
        3,
        "Sets the registers the input reads, the parameters of a response to \
         TPM2_PCR_Read, to the values it has.",
    ),
    (
        "LOCKDOWN",
        4,
        "Gives the platform hierarchy an authorization no one knows, and enables \
         the hierarchies the input says are enabled, a TPMA_STARTUP_CLEAR.",
    ),
    (
        "EXECUTE",
        5,
        "Runs the command that is the input, writes the response into the \
         response buffer in the window, and clears the register that started it.",
    ),
];

/// The calls the TPM makes on the hypervisor, by the number in `rax` of a
/// `VMMCALL`.
const CALLS: [(&str, u32, &str); 1] = [(
    "LOG",
    1,
    "Logs the text the mailbox's LOG holds, which the hypervisor may take as \
     soon as the call returns.",
)];

/// Checks the layout and writes `EnclaveLayout.h` into `include` and
/// `layout.rs` into `out`.
pub fn generate(include: &Path, out: &Path) {
    check();
    fs::create_dir_all(include).expect("the output directory is writable");
    fs::write(include.join("EnclaveLayout.h"), header()).expect("the output directory is writable");
    fs::write(out.join("layout.rs"), module()).expect("the output directory is writable");
}

/// Refuses a layout whose numbers do not say what the documentation does.
fn check() {
    let mut end = 0;
    for region in &REGIONS {
        assert!(
            region.base.is_multiple_of(PAGE) && region.size.is_multiple_of(PAGE),
            "{} is not whole pages",
            region.name
        );
        // A page between each, and none at zero.
        assert!(
            region.base > end,
            "{} is not apart from what is below it",
            region.name
        );
        end = region.base + region.size;
    }
    assert!(end < IMAGE_BASE, "the regions reach the image");
    assert!(
        IMAGE_BASE.is_multiple_of(0x1_0000),
        "an image's base is a multiple of 64 KiB"
    );

    let mut next = 0;
    for field in &MAILBOX {
        assert!(
            field.offset >= next,
            "{} overlaps the field before it",
            field.name
        );
        assert!(
            field.offset.is_multiple_of(field.kind.alignment()),
            "{} is not aligned",
            field.name
        );
        next = field.offset + field.kind.size();
    }
    assert_eq!(
        next,
        region("MAILBOX").size,
        "the mailbox's fields do not fill it"
    );
    let input = MAILBOX
        .iter()
        .find(|field| field.name == "input")
        .expect("the mailbox has an input");
    assert!(
        LARGEST[0].1 <= input.kind.size(),
        "the largest command does not fit the mailbox's input"
    );
}

/// The fixed region of the name given.
fn region(name: &str) -> &'static Region {
    REGIONS
        .iter()
        .find(|region| region.name == name)
        .expect("a region of that name")
}

/// The header for the C.
fn header() -> String {
    let mut text = String::from(
        "// Where everything of the enclave is, and what its mailbox holds. Generated\n\
         // by the crate's build script, which gives the hypervisor the same.\n\n\
         #ifndef ENCLAVE_LAYOUT_H\n#define ENCLAVE_LAYOUT_H\n\n#include <stdint.h>\n\n",
    );
    let stack = region("STACK");
    let mut write = || -> std::fmt::Result {
        for region in &REGIONS {
            writeln!(text, "{}", comment(region.doc))?;
            writeln!(text, "#define ENCLAVE_{} {:#x}", region.name, region.base)?;
            writeln!(
                text,
                "#define ENCLAVE_{}_SIZE {:#x}\n",
                region.name, region.size
            )?;
        }
        writeln!(text, "// The address the stack grows down from.")?;
        writeln!(
            text,
            "#define ENCLAVE_STACK_TOP {:#x}\n",
            stack.base + stack.size
        )?;
        writeln!(text, "// Where the image is linked to run.")?;
        writeln!(text, "#define ENCLAVE_IMAGE_BASE {IMAGE_BASE:#x}\n")?;
        for (name, value, doc) in LARGEST {
            writeln!(
                text,
                "{}\n#define ENCLAVE_{name} {value:#x}\n",
                comment(doc)
            )?;
        }
        for (name, number, doc) in REQUESTS {
            writeln!(
                text,
                "{}\n#define ENCLAVE_REQUEST_{name} {number}",
                comment(doc)
            )?;
        }
        for (name, number, doc) in CALLS {
            writeln!(
                text,
                "\n{}\n#define ENCLAVE_CALL_{name} {number}",
                comment(doc)
            )?;
        }
        writeln!(
            text,
            "\n// The mailbox, at ENCLAVE_MAILBOX.\ntypedef struct\n{{"
        )?;
        let mut next = 0;
        for field in &MAILBOX {
            if field.offset > next {
                writeln!(
                    text,
                    "    uint8_t reserved{next:x}[{}];",
                    field.offset - next
                )?;
            }
            writeln!(text, "{}", wrapped(field.doc, "    // "))?;
            let name = camel(field.name);
            match field.kind {
                Kind::U32 => writeln!(text, "    uint32_t {name};")?,
                Kind::U64 => writeln!(text, "    uint64_t {name};")?,
                Kind::Bytes(count) => writeln!(text, "    uint8_t {name}[{count}];")?,
            }
            next = field.offset + field.kind.size();
        }
        writeln!(text, "}} EnclaveMailbox;\n")?;
        for field in &MAILBOX {
            writeln!(
                text,
                "_Static_assert(__builtin_offsetof(EnclaveMailbox, {}) == {:#x}, \"{}\");",
                camel(field.name),
                field.offset,
                field.name
            )?;
        }
        writeln!(
            text,
            "_Static_assert(sizeof(EnclaveMailbox) == ENCLAVE_MAILBOX_SIZE, \"mailbox\");\n"
        )?;
        writeln!(text, "#endif  // ENCLAVE_LAYOUT_H")
    };
    write().expect("writing to a string cannot fail");
    text
}

/// The module for the Rust.
fn module() -> String {
    let mut text = String::new();
    for region in &REGIONS {
        writeln!(
            text,
            "{}\npub const {}: Region = Region {{ base: {}, size: {} }};",
            doc(region.doc),
            region.name,
            hex(region.base),
            hex(region.size)
        )
        .expect("writing to a string cannot fail");
    }
    writeln!(
        text,
        "/// Where the image is linked to run: its headers, and its sections after them.\n\
         pub const IMAGE_BASE: u64 = {};\n\
         /// The first address the enclave's own paging does not map.\n\
         pub const MAPPED_END: u64 = {};",
        hex(IMAGE_BASE),
        hex(MAPPED_END)
    )
    .expect("writing to a string cannot fail");
    for (name, value, doc_text) in LARGEST {
        writeln!(
            text,
            "{}\npub const {name}: usize = {};",
            doc(doc_text),
            hex(value)
        )
        .expect("writing to a string cannot fail");
    }

    text.push_str(
        "/// Where each field of the mailbox is, as an offset from its start.\n\
         ///\n\
         /// The hypervisor writes a request's fields and then bumps\n\
         /// [`REQUEST_SEQUENCE`](mailbox::REQUEST_SEQUENCE); the TPM answers the request\n\
         /// and then sets [`STATUS_SEQUENCE`](mailbox::STATUS_SEQUENCE) to its sequence.\n\
         pub mod mailbox {\n",
    );
    for field in &MAILBOX {
        let name = field.name.to_uppercase();
        writeln!(
            text,
            "{}\npub const {name}: usize = {};",
            doc(field.doc),
            hex(field.offset)
        )
        .expect("writing to a string cannot fail");
        if let Kind::Bytes(count) = field.kind {
            writeln!(
                text,
                "/// How many bytes [`{name}`] is.\npub const {name}_CAPACITY: usize = {};",
                hex(count)
            )
            .expect("writing to a string cannot fail");
        }
    }
    text.push_str("}\n/// The requests the hypervisor makes of the TPM.\npub mod request {\n");
    for (name, number, doc_text) in REQUESTS {
        writeln!(text, "{}\npub const {name}: u32 = {number};", doc(doc_text))
            .expect("writing to a string cannot fail");
    }
    text.push_str(
        "}\n/// The calls the TPM makes on the hypervisor, by the number in `rax` of a\n\
         /// `VMMCALL`.\npub mod call {\n",
    );
    for (name, number, doc_text) in CALLS {
        writeln!(text, "{}\npub const {name}: u64 = {number};", doc(doc_text))
            .expect("writing to a string cannot fail");
    }
    text.push_str("}\n");
    text
}

/// A C comment of `text`.
fn comment(text: &str) -> String {
    wrapped(text, "// ")
}

/// A Rust documentation comment of `text`, with the names of the TPM's
/// commands and types in it marked as code.
fn doc(text: &str) -> String {
    let marked: Vec<String> = text
        .split_whitespace()
        .map(|word| {
            let name = word.trim_end_matches([',', '.', ':']);
            if name.contains('_') {
                format!("`{name}`{}", &word[name.len()..])
            } else {
                word.to_owned()
            }
        })
        .collect();
    wrapped(&marked.join(" "), "/// ")
}

/// `text` as lines that each start with `prefix`, of no more than eighty
/// columns where its words allow.
fn wrapped(text: &str, prefix: &str) -> String {
    let mut lines = Vec::new();
    let mut current = String::from(prefix);
    for word in text.split_whitespace() {
        if current.len() > prefix.len() && current.len() + 1 + word.len() > 80 {
            lines.push(current);
            current = String::from(prefix);
        }
        if current.len() > prefix.len() {
            current.push(' ');
        }
        current.push_str(word);
    }
    lines.push(current);
    lines.join("\n")
}

/// The C name of a field, which is the camel case the reference implementation
/// writes its names in.
fn camel(name: &str) -> String {
    let mut parts = name.split('_');
    let mut text = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let mut characters = part.chars();
        if let Some(first) = characters.next() {
            text.extend(first.to_uppercase());
            text.push_str(characters.as_str());
        }
    }
    text
}

/// A number as a Rust literal in hexadecimal, with its digits grouped in fours.
pub fn hex(value: u64) -> String {
    let digits = format!("{value:x}");
    let mut grouped = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(4) {
            grouped.push('_');
        }
        grouped.push(digit);
    }
    format!("0x{grouped}")
}
