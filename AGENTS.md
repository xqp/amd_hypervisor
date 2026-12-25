# AGENTS.md — pulzar

The operating manual for AI agents working in this repository. Read all of it
before writing or changing code. Every rule here is binding unless the user
overrides it in the current conversation. `CLAUDE.md` is a symlink to this file.

## 1. What pulzar is

Pulzar is a type-1 hypervisor for AMD (SVM) machines, booted from UEFI. It
slides underneath the firmware and the operating system it boots, and runs
them as its guest:

1. **`hv-loader`**, a UEFI application, maps the hypervisor image at a
   randomized high-half address and jumps to it with a `Handoff`.
2. **`hv-core`**, the hypervisor image, adopts that address space, brings up
   descriptor tables and virtualization, and enters the firmware as a guest
   through a two-page *portal*. The portal starts the OS boot manager and
   wraps `ExitBootServices`; the other processors are started once it returns.
3. From then on every guest exit is answered by the hypervisor. Beyond the
   portal, which it leaves behind, the guest is shown none of the hypervisor's
   memory, and `CPUID` answers as though no hypervisor were there.

With the `nested` feature, the guest may itself run SVM guests: pulzar
virtualizes SVM for it and composes nested page tables for the guest's guests.

## 2. Prime directives

1. **Never resolve ambiguity silently.** If the task, the requirements, or
   your understanding allow more than one reasonable reading, stop and ask.
   Lay out the readings and what each would mean. Picking "the sensible one"
   is a failure even when the guess is right.
2. **Touch only what the task requires.** Every changed line must trace to the
   request. Do not reformat, refactor or "improve" anything else. Report
   unrelated problems (dead code, bugs, awkward APIs) instead of fixing them.
3. **Reuse before you write.** First check whether this workspace already has
   it, then whether a well-maintained crate provides it. Never hand-roll an
   assembly wrapper, bit-manipulation helper or data structure that existing
   code or a dependency already offers, and never add a second function that
   duplicates one. If existing infrastructure looks inadequate, say why and
   ask before replacing it.
4. **No unfinished work in committed code.** No `todo!()`, `unimplemented!()`,
   `// TODO`, stubbed branches or silently omitted cases. Work is complete, or
   its missing part is raised with the user as an explicit open question —
   never buried in the code.
5. **No shortcuts on quality gates.** Never suppress, downgrade or disable a
   warning or lint to get a build through. The only exception is §7's
   procedure for a lint that is genuinely wrong for low-level code.
6. **Work as a senior Rust systems engineer.** Simple, DRY, idiomatic,
   production-ready, performance-conscious. If a senior engineer would call a
   solution overcomplicated, rewrite it before presenting it.

## 3. Repository map

```
pulzar/
├── AGENTS.md              this file (CLAUDE.md links here)
├── Cargo.toml             workspace: members, shared dependencies, lints
├── Cargo.lock             committed
├── rust-toolchain.toml    pinned nightly
├── rustfmt.toml           formatting policy (unstable options)
├── .cargo/config.toml     `cargo xtask` alias, per-package feature resolution
├── crates/                the hypervisor, its loader, and the host task runner
├── tools/                 programs run *inside* a guest to query the hypervisor
└── third_party/uacpi/     uACPI, a git submodule compiled by `uacpi-sys`
```

`.tmp/` and `docs/` are gitignored local working space (plans, design notes).
Nothing in them is part of the project; never cite them from the repository.

### Crates

**The two images** — UEFI PE binaries for `x86_64-unknown-uefi`:

| Crate | Role |
|---|---|
| `hv-loader` | First-stage UEFI application: loads, maps and enters `hv-core` |
| `hv-core` | The hypervisor image: bring-up, processor start, the exit loop |

**Platform and bring-up:**

| Crate | Role |
|---|---|
| `handoff` | The boot protocol between `hv-loader` and `hv-core` |
| `paging` | Address spaces and frame allocation; the reserved memory chunk |
| `snapshot` | Firmware's processor state, read before pulzar overwrites it |
| `acpi`, `uacpi-sys` | Firmware ACPI tables; raw bindings to uACPI |
| `processor` | What the CPU can do (`CPUID`, MSRs), asked once and cached |
| `cpu` | Which processors exist and which one is running |
| `apic`, `ipi` | Local APICs and starting processors; inter-processor interrupts |
| `descriptors` | Host GDT/IDT and interrupt dispatch |
| `clock` | Timebase: wall-clock time, nanoseconds, delays |
| `pci` | PCI Express configuration space |
| `probe` | MSR access that reports a fault instead of taking one |
| `serial` | Log backends: debugcon, 16550 UART, UEFI frame buffer |
| `config` | The build's compile-time choices, and which parts this boot goes without, readable everywhere |
| `menu` | The loader's boot menu: its state, drawing and settings file, with nothing of firmware in it |

**Virtualization:**

| Crate | Role |
|---|---|
| `svm` | SVM structures (VMCB, intercepts, exit codes), exactly as specified |
| `vcpu` | Enabling SVM and running a guest on one processor (world switch) |
| `npt` | Nested page tables, including those composed for a guest's guests |
| `memory` | What a guest address means, and reaching the memory behind it — the machine's own, in a trusted-guest image |
| `partition` | One guest: its memory description and its ASID |
| `portal` | The guest-callable pages that carry firmware into the OS |
| `exits` | The exit loop: what each guest exit means and how it is answered |
| `inject` | Event and interrupt delivery into a guest |
| `idle` | How a processor sleeps in its guest's place: the machine's idle states as ACPI describes them, and the halts, monitored waits and port reads that enter them |
| `emulate` | Decoding and performing a guest instruction on its behalf |
| `vlapic` | The emulated local APIC a guest sees, its banks kept in the register page the hardware delivers from |
| `avic` | Hardware delivery of the guest's interrupts (AVIC): the register pages, the tables, and when a processor drives them |
| `hypercall` | The `VMMCALL` interface a guest uses to query pulzar |
| `nested` | A guest running guests of its own (nested SVM) |
| `pmu` | The guest's performance counters, counted as on a machine of its own |
| `ntos` | Which process owns each address space a Windows kernel loads, found by watching its writes of `CR3` |

**Device identity** — answering a guest's device queries with spoofed values:

| Crate | Role |
|---|---|
| `drivers/nvme` | NVMe identify commands |
| `drivers/ethernet` | Network interfaces' factory addresses |
| `spoof` | The keyed, format-preserving transform both drivers use |

**Virtual TPM** — a TPM 2.0 of pulzar's own, behind the `vtpm` feature:

| Crate | Role |
|---|---|
| `tpm-guest` | The TPM 2.0 itself, as the freestanding image of a guest of its own |
| `vtpm` | Running that guest, and the interface the OS drives it through |
| `drivers/tpm` | The machine's own TPM, read once for the firmware's measurements |

**USB** — the machine's xHCI host controllers, behind the `xhci` feature:

| Crate | Role |
|---|---|
| `usb` | What a USB device says and sends: descriptors, requests, HID reports |
| `xhci` | The host controllers, taken over so input can be injected into what the guest sees |

**Host and guest tools:**

| Crate | Role |
|---|---|
| `xtask` | Host task runner: stages boot media, provisions guest disks, runs QEMU |
| `tools/apic-dump` | Prints a guest's interrupt controllers, via hypercall |
| `tools/debug-dump` | A shell: prints the nested and machine dumps, and reads and writes guest memory to show what the guest's hypervisor does, via hypercall |
| `tools/mouse` | Lists the USB mice the hypervisor speaks for and injects movement into them, via hypercall |
| `tools/ntos` | Reads a Windows kernel's structure offsets from its symbols, tells the hypervisor them and prints what it learned, via hypercall |

### How the targets fit together

There is no workspace-wide default target. The two images pin
`x86_64-unknown-uefi` with `forced-target` (nightly `per-package-target`) and
pull every library in as a UEFI dependency. The libraries are target-agnostic
`no_std` crates, so they also build for the host — which is what lets
`cargo test -p <crate>` run natively. `xtask` and `tools/*` are ordinary host
programs.

## 4. Toolchain and build

These decisions live in the config files. Change them only with the user's
explicit approval:

- **Nightly, pinned to a date** in `rust-toolchain.toml` — never a floating
  `nightly`. Needed for `per-package-target`, per-package feature resolution
  and the unstable rustfmt options. Ask before bumping the pin.
- **Edition 2024**, workspace-wide, via `workspace.package`.
- **Dependencies are declared once**, in `[workspace.dependencies]`, and
  inherited with `{ workspace = true }`.
- **Lints are workspace-wide.** Every member sets `[lints] workspace = true`;
  no crate defines its own lint levels.

### Commands

```sh
cargo build -p hv-loader -p hv-core                     # target/x86_64-unknown-uefi/debug/*.efi
cargo build -p hv-loader -p hv-core \
    --features hv-core/nested,hv-loader/nested          # the nested-capable images
cargo build -p hv-loader -p hv-core \
    --features hv-core/vtpm                             # the image with the virtual TPM
cargo build -p hv-loader -p hv-core \
    --features hv-core/xhci                             # the image with the xHCI takeover
cargo build -p hv-loader -p hv-core \
    --features hv-core/trusted-guest                    # the image that trusts its guest with the machine
cargo clippy --all-targets                              # whole workspace, zero warnings
cargo clippy -p hv-loader -p hv-core \
    --features hv-core/nested,hv-loader/nested          # the nested images, zero warnings
cargo clippy -p hv-loader -p hv-core \
    --features hv-core/vtpm                             # the virtual TPM image, zero warnings
cargo clippy -p hv-loader -p hv-core \
    --features hv-core/xhci                             # the xHCI image, zero warnings
cargo clippy -p hv-loader -p hv-core \
    --features hv-core/trusted-guest                    # the trusted-guest image, zero warnings
cargo fmt --all -- --check                              # must report no diff
cargo test --release -p <crate>                         # host unit tests
cargo xtask --help                                      # build | disk | run
```

### Image features

`hv-core` and `hv-loader` take the same three features, set on each image:

| Feature | Effect |
|---|---|
| `nested` | Lets the guest run guests of its own. **Both images or neither:** it changes the size of the chunk the loader reserves. |
| `quiet` | Compiles every log record out (for real hardware; `xtask --silent`). |
| `efifb` | Adds the UEFI frame-buffer log backend. |

`hv-core` alone takes three more:

| Feature | Effect |
|---|---|
| `vtpm` | Gives the guest a TPM 2.0 of pulzar's own in place of the machine's. Building it compiles C and assembly (see the NASM quirk below). |
| `xhci` | Takes over the machine's xHCI host controllers so input can be injected into what the guest sees of its USB devices. |
| `trusted-guest` | Lets the guest's debugging hypercalls address the physical memory of the guest it runs under, and the machine's own with no tables in between — the hypervisor's included. Off, they reach the caller's own memory only. |

### Boot menu

A key pressed while the loader asks for one opens its menu: which guest to
start, and which of AVIC, the virtual PMU, nested SVM, the virtual TPM and the
xHCI takeover this boot goes without. Only what `hv-core` was built with is
offered. The answer is kept in `pulzar.cfg` beside `pulzar.efi`; `cargo xtask`
clears the staged ESP, and that file with it, on every run.

### Host quirks (Windows)

- `uacpi-sys` compiles C for every target it builds for. MSVC's `cl` cannot
  compile it, so put LLVM's `bin` directory on `PATH` and set
  `CC_x86_64_pc_windows_msvc=clang-cl` for host builds — clippy and tests.
- `tpm-guest` assembles Intel's cryptography kernels with NASM, which is not
  part of the toolchain. Install it (the build expects `C:\NASM`), and either
  put that directory on `PATH` or set `NASM` to the executable.
- `tpm-guest` links the enclave's image with `lld-link`, from LLVM's `bin`
  directory, for every target it builds for — so that directory is on `PATH`
  for UEFI builds of it as well as host ones.
- A debug host build of `descriptors` fails in LLVM ("offset is not a multiple
  of 16"), which is why plain `cargo build` fails and host tests run with
  `--release`. Build the images with `-p hv-loader -p hv-core`.
- No QEMU or WSL may be available. Then no guest boot can be checked: say so,
  rather than implying that one passed.

### Host quirks (Linux)

- `tpm-guest` needs `clang`, `llvm-ar`, `lld-link` (LLVM's `lld`) and NASM
  2.16.03 or later on `PATH`: 2.16.01, which Ubuntu 24.04 ships, cannot
  assemble the SHA-512 and SM3 kernels.
- `tpm-guest`'s own host tests link only on Windows. They run the objects the
  enclave's image is made of, which are COFF for the Microsoft calling
  convention whatever the host. Every build, clippy run and other crate's
  host tests work on Linux.

## 5. Coding rules

Hard rules, not preferences.

**Structure and comments**

- **No section-banner comments** (`// ----- VMCB -----`). Let modules,
  functions, types and ordering carry the structure. Order items top-down:
  public entry points first, helpers after.
- **Every module has a `//!` doc** stating its purpose and, where relevant,
  the invariants it upholds. **Every public item has a `///` doc.** Comment
  whatever a competent reader would otherwise find unclear, and nothing that
  the code already says.
- **Comments are self-contained.** Never cite process artifacts anywhere in
  the repository — code, manifests, docs or commit messages. Prohibited:
  references to AGENTS.md or its sections, reviews, PR threads, plans or
  conversations ("per review", "as discussed", "allowed by AGENTS.md §5").
  State the technical reason instead.
- **No unclean code.** No dead code, commented-out code, debug leftovers or
  orphaned imports. Remove what *your* change made unused; report pre-existing
  dead code rather than deleting it.

**`unsafe`**

- **Every `unsafe` block has a `// SAFETY:` comment directly above it**,
  explaining why the operation is sound *at that call site*: which invariants
  hold and who guarantees them — not a restatement of the code.
- **Every `unsafe fn` documents its contract** in a `# Safety` section.
- **`unsafe` stays confined.** Raw hardware access — MSRs, control registers,
  port I/O, raw pointers into physical memory, privileged instructions —
  belongs in dedicated low-level modules and crates, exposed through safe
  wrappers wherever a sound one is possible. Higher-level code should almost
  never contain `unsafe`.

**Rust style**

- **Idiomatic throughout.** Prefer `Result`/`Option` combinators where they
  read better than a `match`.
- **Newtypes over bare integers** for anything with meaning: physical and
  virtual addresses, register fields, vector numbers.
- **No magic numbers or stringly-typed code.** Use named constants, `enum`s,
  and `bitflags`/`bitfield-struct` types.

**Runtime behaviour**

- **No panics in steady-state hypervisor code.** Anything on the exit/runtime
  path returns `Result` and propagates. `expect` and asserts are allowed only
  during early boot — in `hv-loader` and in bring-up before the first guest
  entry — where aborting is the right response to a broken invariant.
- **Performance is a requirement**, but never at the cost of correctness or
  clarity without measurement. Avoid allocation and copying on hot paths. Any
  trade of clarity for speed carries a comment justifying it.

## 6. Dependencies

- Prefer established ecosystem crates over hand-rolled code: `uefi` (loader)
  and `uefi-raw` (`hv-core`) for UEFI, `x86_64` and `raw-cpuid` for the
  processor, `bitflags` and `bitfield-struct` for register layouts, `spin` for
  locks, `iced-x86` (decoder only) for instructions.
- Before adding a dependency: confirm nothing in the workspace or its existing
  dependency tree covers the need, and that it works `no_std` where firmware
  code uses it. Say in your summary why it was added.
- Add it to `[workspace.dependencies]` with an explicit version, enabling only
  the features actually used.
- Never vendor, fork or copy code out of a crate.

## 7. Lint policy — zero warnings

Enforced in the root `Cargo.toml`:

- All rustc warnings and all of `clippy::all` and `clippy::pedantic` are
  **deny**. A build or clippy run with any warning is a failed build.
- `missing_docs`, `unsafe_op_in_unsafe_fn`, `clippy::undocumented_unsafe_blocks`,
  `clippy::missing_safety_doc` and `clippy::allow_attributes_without_reason`
  are **deny**: the doc and `SAFETY:` rules are checked mechanically.

When a pedantic lint is *actively wrong* for legitimate low-level code — for
example a cast lint firing on an intentional truncation — and no compliant
rewrite exists:

1. Use `#[expect(lint_name, reason = "one-line why")]` on the **narrowest
   possible item**. Never at module or crate level, never a group downgrade.
2. Tell the user in your summary which lint you excepted and why.

Suppressing a lint to hide a real problem, to save time, or because the fix is
inconvenient is prohibited.

## 8. How to work

**Think before coding.** State your assumptions before implementing. When
uncertain, ask. When several interpretations exist, present them (§2.1). If a
simpler approach than the one requested exists, say so before writing code.

**Keep it simple.** The minimum code that solves the stated problem: no
speculative features, no abstraction for single-use code, no unrequested
configurability, no error handling for impossible states.

**Make surgical changes.** Match the existing style even where you would
differ. Do not reformat or restructure untouched code. Clean up only the
orphans your own change created.

**Drive to a verifiable goal.** Turn each task into a checkable goal ("clippy
clean", "host tests pass", "boots in QEMU and prints X") and give a brief
step → verify plan for multi-step work. Loop until the check actually passes.
Never claim success you have not observed; if a gate fails and you cannot fix
it within these rules, report the failure with its output.

## 9. Commits

- **Subject:** `<area>: <imperative summary>` — lowercase, imperative ("add",
  not "added"/"adds"), no trailing period, at most 72 characters. Example:
  `nested: deliver the guest's interrupts into its guest`.
- **Area:** the crate's name without the `hv-` prefix (`nested`, `npt`,
  `vlapic`, `exits`, `debug-dump`, …), with `core` for `hv-core` and `loader`
  for `hv-loader`; `workspace` for root manifests, the toolchain and
  lint/format/config files; `docs` for documentation-only changes.
- **Body:** one blank line after the subject, prose wrapped at 72 columns.
  Explain *what* changed and *why* — motivation and non-obvious consequences —
  not a replay of the diff. Trivial changes may omit it.
- **Self-contained** (§5): never cite AGENTS.md, reviews or conversations.
- **One logical change per commit.** Never mix a refactor with a behaviour
  change, or formatting churn with anything else.
- **Every commit passes the definition of done** (§10). Nothing is committed
  broken to be "fixed in the next commit".
- **`Cargo.lock` goes in the same commit as the manifest change that caused
  it.** Check `git status` for the whole tree before committing.
- **Commit only when the user asks.** Never push, tag, amend or rewrite
  history unprompted.

## 10. Definition of done

A change is finished only when all of these hold:

1. Both images build — with and without `nested`, with and without `vtpm`,
   with and without `xhci`, and with and without `trusted-guest` — with **zero**
   warnings.
2. `cargo clippy --all-targets`, and clippy on the `nested`, `vtpm`, `xhci` and
   `trusted-guest` images, report **zero** warnings.
3. `cargo fmt --all -- --check` reports no diff.
4. Host tests of every touched crate pass (`cargo test --release -p <crate>`).
5. No `unsafe` block lacks a `SAFETY:` comment and no public item or module
   lacks docs — the §7 lints check this; do not rely on memory.
6. No TODOs, stubs, dead code or commented-out code were introduced.
7. Every lint exception is a maximally narrow `#[expect(..., reason = "...")]`
   and is disclosed in your summary.
8. The diff contains nothing unrelated to the request.

If any item fails, the task is not done — say so explicitly.
