//! The TPM linked into the test binary, and a way of talking to it.
//!
//! The TPM keeps its state in globals and runs one command at a time, so every
//! test that uses it holds a [`Tpm`], and only one exists at a time. A test
//! that wants the TPM to run on both generations of the cryptography the
//! processor can run does so through [`each_generation`].

use core::{ffi::c_int, ptr, sync::atomic::AtomicU32};
use std::{
    sync::{Mutex, MutexGuard, OnceLock, PoisonError},
    time::{Duration, Instant},
    vec::Vec,
};

/// Where the TPM's time and entropy come from, and its cancel flag, as the
/// platform takes them.
#[repr(C)]
pub struct Sources {
    /// A counter that never goes backwards, or null for the processor's.
    pub ticks: Option<extern "C" fn() -> u64>,
    /// How fast the counter counts.
    pub ticks_per_second: u64,
    /// A source of entropy, or null for the processor's.
    pub entropy: Option<extern "C" fn(*mut u8, u32) -> i32>,
    /// A flag that is nonzero while the command running is to stop, or null
    /// for none. It is read for as long as the TPM runs.
    pub cancel: *const AtomicU32,
}

unsafe extern "C" {
    fn TpmPlatformConfigure(sources: *const Sources);
    fn TpmPlatformPowerOn() -> c_int;
    fn TpmPlatformExecute(
        request_size: u32,
        request: *mut u8,
        response_size: *mut u32,
        response: *mut *mut u8,
    );
    fn TpmPlatformFailed() -> c_int;
    fn PlatformNvExport(data: *mut u8, size: u32) -> c_int;
    fn PlatformNvImport(data: *const u8, size: u32) -> c_int;
    fn IppNewestGeneration() -> c_int;
    fn IppSelectGeneration(generation: c_int) -> c_int;
}

/// A generation of the cryptography primitives, in the order the TPM prefers
/// them: each runs on every processor that runs the ones before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Generation {
    /// The generation for processors with AVX2.
    Avx2 = 1,
    /// The generation for processors with AVX-512 and its integer multiply-add.
    Avx512 = 2,
}

impl Generation {
    /// Every generation the processor running the tests can run.
    pub fn supported() -> Vec<Self> {
        // SAFETY: the function reads the processor's feature flags and nothing else.
        let newest = unsafe { IppNewestGeneration() };
        [Self::Avx2, Self::Avx512]
            .into_iter()
            .filter(|generation| *generation as c_int <= newest)
            .collect()
    }

    /// Makes this the generation the TPM computes with the next time it is
    /// powered on, which the holder of the TPM does.
    pub fn select(self, _held: &MutexGuard<'static, ()>) {
        // SAFETY: the TPM is held by this thread alone.
        assert_eq!(unsafe { IppSelectGeneration(self as c_int) }, 1);
    }
}

/// The only TPM there is: the lock that keeps tests from sharing it.
static TPM: Mutex<()> = Mutex::new(());

/// Holds the TPM without powering it on, for a test that powers it on its own
/// way.
pub fn exclusive() -> MutexGuard<'static, ()> {
    TPM.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The rate of the processor's time-stamp counter, measured once.
fn counter_rate() -> u64 {
    static RATE: OnceLock<u64> = OnceLock::new();
    *RATE.get_or_init(|| {
        let start = Instant::now();
        // SAFETY: reading the time-stamp counter has no preconditions.
        let first = unsafe { core::arch::x86_64::_rdtsc() };
        while start.elapsed() < Duration::from_millis(50) {
            core::hint::spin_loop();
        }
        // SAFETY: as above.
        let last = unsafe { core::arch::x86_64::_rdtsc() };
        (last - first) * 1_000_000_000 / u64::try_from(start.elapsed().as_nanos()).unwrap_or(1)
    })
}

/// A TPM that is powered on and running, which a test holds for as long as it
/// uses it.
pub struct Tpm {
    _exclusive: MutexGuard<'static, ()>,
}

impl Tpm {
    /// Powers the TPM on, running the generation of the cryptography given, on
    /// the processor's own time and entropy.
    pub fn power_on(generation: Generation) -> Self {
        Self::power_on_from(
            generation,
            &Sources {
                ticks: None,
                ticks_per_second: counter_rate(),
                entropy: None,
                cancel: ptr::null(),
            },
        )
    }

    /// Powers the TPM on with time and entropy from `sources`.
    pub fn power_on_from(generation: Generation, sources: &Sources) -> Self {
        let (tpm, status) = Self::try_power_on_from(generation, sources);
        assert_eq!(
            status, 0,
            "the TPM did not start: 1 no cryptography, 2 not manufactured, 3 not initialized, 4 not started"
        );
        tpm
    }

    /// Powers the TPM on with time and entropy from `sources`, and returns it
    /// along with what came of that, which is zero if the TPM is running.
    pub fn try_power_on_from(generation: Generation, sources: &Sources) -> (Self, c_int) {
        let exclusive = exclusive();
        generation.select(&exclusive);
        // SAFETY: the TPM is held by this thread alone, and `sources` is read
        // before the call returns. The cancel flag it names, if any, is the
        // caller's to keep alive for as long as the TPM runs.
        let status = unsafe {
            TpmPlatformConfigure(sources);
            TpmPlatformPowerOn()
        };
        (
            Self {
                _exclusive: exclusive,
            },
            status,
        )
    }

    /// Powers the TPM on resuming from `nv`, a block saved by
    /// [`Tpm::export_nv`], on the processor's own time and entropy, as the
    /// hypervisor does with a block it carried across a power cycle. The
    /// TPM keeps the state the block holds rather than being manufactured
    /// afresh.
    pub fn power_on_restoring(generation: Generation, nv: &[u8]) -> Self {
        assert_eq!(
            nv.len(),
            crate::image::NV.size as usize,
            "the block is the NV size"
        );
        let sources = Sources {
            ticks: None,
            ticks_per_second: counter_rate(),
            entropy: None,
            cancel: ptr::null(),
        };
        let exclusive = exclusive();
        generation.select(&exclusive);
        // SAFETY: the TPM is held by this thread alone; `nv` is as long as its
        // size says, and `sources` is read before the power-on returns.
        let status = unsafe {
            assert_eq!(
                PlatformNvImport(nv.as_ptr(), u32::try_from(nv.len()).expect("a size")),
                1,
                "the block was imported"
            );
            TpmPlatformConfigure(&sources);
            TpmPlatformPowerOn()
        };
        assert_eq!(status, 0, "the TPM did not resume: status {status}");
        Self {
            _exclusive: exclusive,
        }
    }

    /// The whole block of NV memory, as the hypervisor reads it out to save.
    #[expect(
        clippy::unused_self,
        reason = "holding the TPM is what makes its NV the caller's to read"
    )]
    pub fn export_nv(&self) -> Vec<u8> {
        let mut block = std::vec![0_u8; crate::image::NV.size as usize];
        // SAFETY: the TPM is held by this thread alone; `block` is as long as
        // the size passed.
        assert_eq!(
            unsafe {
                PlatformNvExport(
                    block.as_mut_ptr(),
                    u32::try_from(block.len()).expect("a size"),
                )
            },
            1,
            "the block was exported"
        );
        block
    }

    /// Whether the TPM is in failure mode.
    #[expect(
        clippy::unused_self,
        reason = "holding the TPM is what makes it the caller's to ask"
    )]
    pub fn failed(&self) -> bool {
        // SAFETY: the TPM is held by this thread alone.
        unsafe { TpmPlatformFailed() != 0 }
    }

    /// Runs a command and returns the response.
    #[expect(
        clippy::unused_self,
        reason = "holding the TPM is what makes it the caller's to run"
    )]
    pub fn run(&mut self, command: &[u8]) -> Response {
        let mut request = command.to_vec();
        let mut buffer = std::vec![0_u8; 4096];
        let mut response = buffer.as_mut_ptr();
        let mut size = u32::try_from(buffer.len()).expect("a buffer has a size");
        // SAFETY: the TPM is held by this thread alone, the request and the
        // response buffer are live for the call, and the buffer is as large as
        // the size says.
        unsafe {
            TpmPlatformExecute(
                u32::try_from(request.len()).expect("a command has a size"),
                request.as_mut_ptr(),
                &raw mut size,
                &raw mut response,
            );
        }
        // SAFETY: the TPM wrote `size` bytes at `response`, which is the buffer
        // it was given or a buffer of its own that outlives the call.
        let bytes = unsafe { core::slice::from_raw_parts(response, size as usize) }.to_vec();
        Response { bytes }
    }
}

/// Runs a test on a TPM powered on with each generation the processor can run.
pub fn each_generation(mut test: impl FnMut(&mut Tpm)) {
    for generation in Generation::supported() {
        test(&mut Tpm::power_on(generation));
    }
}

/// What the TPM answered a command with.
#[derive(Debug)]
pub struct Response {
    bytes: Vec<u8>,
}

impl Response {
    /// The complete response frame on the wire, header included.
    pub fn raw(&self) -> &[u8] {
        &self.bytes
    }

    /// The response code, which is zero for success.
    pub fn code(&self) -> u32 {
        u32::from_be_bytes(self.bytes[6..10].try_into().expect("a header has a code"))
    }

    /// The response, which has a code of success, as the bytes after its
    /// header.
    #[track_caller]
    pub fn success(&self) -> &[u8] {
        assert_eq!(
            self.code(),
            0,
            "response code {:#x} in {:02x?}",
            self.code(),
            self.bytes
        );
        &self.bytes[10..]
    }

    /// The parameters of a successful response to a command with sessions,
    /// after the `handles` handles it returns and before the sessions' replies.
    #[track_caller]
    pub fn parameters(&self, handles: usize) -> &[u8] {
        let body = self.success();
        let rest = &body[handles * 4..];
        let size = u32::from_be_bytes(rest[..4].try_into().expect("a size")) as usize;
        &rest[4..4 + size]
    }

    /// The handle a successful response begins with.
    #[track_caller]
    pub fn handle(&self) -> u32 {
        u32::from_be_bytes(self.success()[..4].try_into().expect("a handle"))
    }
}

/// Builds a command: a header and then what the caller adds in order.
pub struct Command {
    bytes: Vec<u8>,
}

impl Command {
    /// Starts a command with the given tag and code.
    pub fn new(tag: u16, code: u32) -> Self {
        let mut command = Self { bytes: Vec::new() };
        command.u16(tag).u32(0).u32(code);
        command
    }

    /// Appends one byte.
    pub fn u8(&mut self, value: u8) -> &mut Self {
        self.bytes.push(value);
        self
    }

    /// Appends two bytes, most significant first, as the TPM expects.
    pub fn u16(&mut self, value: u16) -> &mut Self {
        self.bytes.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// Appends four bytes, most significant first.
    pub fn u32(&mut self, value: u32) -> &mut Self {
        self.bytes.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// Appends bytes as they are.
    pub fn bytes(&mut self, value: &[u8]) -> &mut Self {
        self.bytes.extend_from_slice(value);
        self
    }

    /// Appends the bytes of a `2B`: their count and then themselves.
    pub fn sized(&mut self, value: &[u8]) -> &mut Self {
        self.u16(u16::try_from(value.len()).expect("a 2B has a size"))
            .bytes(value)
    }

    /// Appends the authorization of a command by a password that is empty,
    /// which is how an object or a hierarchy with no authorization value is
    /// used.
    pub fn password_session(&mut self) -> &mut Self {
        self.u32(9)
            .u32(handle::PASSWORD_SESSION)
            .u16(0)
            .u8(0)
            .u16(0)
    }

    /// The command, with its size filled in.
    pub fn build(&self) -> Vec<u8> {
        let mut bytes = self.bytes.clone();
        let size = u32::try_from(bytes.len()).expect("a command has a size");
        bytes[2..6].copy_from_slice(&size.to_be_bytes());
        bytes
    }
}

/// Reads what a response holds, in the order it is written.
pub struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Starts reading at the first of the bytes.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Takes the next `count` bytes.
    pub fn take(&mut self, count: usize) -> &'a [u8] {
        let (taken, rest) = self.bytes.split_at(count);
        self.bytes = rest;
        taken
    }

    /// Takes one byte.
    pub fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }

    /// Takes two bytes as a number.
    pub fn u16(&mut self) -> u16 {
        u16::from_be_bytes(self.take(2).try_into().expect("two bytes"))
    }

    /// Takes four bytes as a number.
    pub fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.take(4).try_into().expect("four bytes"))
    }

    /// Takes the bytes of a `2B`, which is a size and then that many bytes.
    pub fn sized(&mut self) -> &'a [u8] {
        let size = usize::from(self.u16());
        self.take(size)
    }

    /// The bytes that are left.
    pub fn rest(&self) -> &'a [u8] {
        self.bytes
    }
}

/// The tag of a command or response without sessions.
pub const NO_SESSIONS: u16 = 0x8001;

/// The tag of a command or response with sessions.
pub const SESSIONS: u16 = 0x8002;

/// The handles that are fixed.
pub mod handle {
    /// The owner hierarchy.
    pub const OWNER: u32 = 0x4000_0001;
    /// The null hierarchy.
    pub const NULL: u32 = 0x4000_0007;
    /// The session that authorizes with a password.
    pub const PASSWORD_SESSION: u32 = 0x4000_0009;
}

/// Decodes hexadecimal.
pub fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal"))
        .collect()
}

/// The identifiers of algorithms.
pub mod algorithm {
    /// RSA.
    pub const RSA: u16 = 0x0001;
    /// A key to compute MACs with.
    pub const KEYED_HASH: u16 = 0x0008;
    /// A key to encrypt with.
    pub const SYM_CIPHER: u16 = 0x0025;
    /// An elliptic curve.
    pub const ECC: u16 = 0x0023;
    /// AES.
    pub const AES: u16 = 0x0006;
    /// HMAC.
    pub const HMAC: u16 = 0x0005;
    /// Cipher feedback mode.
    pub const CFB: u16 = 0x0043;
    /// No algorithm.
    pub const NULL: u16 = 0x0010;
    /// PKCS#1 v1.5 signatures.
    pub const RSASSA: u16 = 0x0014;
    /// OAEP encryption.
    pub const OAEP: u16 = 0x0017;
    /// ECDSA signatures.
    pub const ECDSA: u16 = 0x0018;
    /// SHA-1.
    pub const SHA1: u16 = 0x0004;
    /// SHA-256.
    pub const SHA256: u16 = 0x000B;
    /// SHA-384.
    pub const SHA384: u16 = 0x000C;
    /// SHA-512.
    pub const SHA512: u16 = 0x000D;
}
