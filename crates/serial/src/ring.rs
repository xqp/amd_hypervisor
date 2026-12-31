//! Fixed-size in-memory ring buffer capturing formatted log lines for later
//! retrieval via hypercall, even after the boot screen has retired.

use core::fmt::{self, Write};

use spin::Mutex;

/// Capacity of the in-memory log ring buffer in bytes (16 MiB).
pub const RING_BYTES: usize = 16 * 1024 * 1024;

/// Global ring buffer holding the most recent formatted log output.
static RING: Mutex<LogRing> = Mutex::new(LogRing::new());

/// Circular byte buffer with monotonic write counter.
struct LogRing {
    /// Backing storage.
    buf: [u8; RING_BYTES],
    /// Next write position inside `buf` (`0..RING_BYTES`).
    head: usize,
    /// Total bytes ever written (used to detect wrap-around).
    total: u64,
}

impl LogRing {
    /// Creates an empty ring buffer.
    #[expect(
        clippy::large_stack_arrays,
        reason = "only used to initialize the static RING in .bss, never on the stack"
    )]
    const fn new() -> Self {
        Self {
            buf: [0; RING_BYTES],
            head: 0,
            total: 0,
        }
    }

    /// Appends raw bytes to the ring, overwriting the oldest bytes on wrap.
    fn push_bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.buf[self.head] = byte;
            self.head = (self.head + 1) % RING_BYTES;
            self.total = self.total.wrapping_add(1);
        }
    }

    /// Copies the chronological contents of the ring into `dst` and returns
    /// `(copied_bytes, total_bytes_written)`.
    fn snapshot(&self, dst: &mut [u8]) -> (usize, u64) {
        let available = usize::try_from(self.total)
            .unwrap_or(RING_BYTES)
            .min(RING_BYTES);
        let to_copy = available.min(dst.len());
        if to_copy == 0 {
            return (0, self.total);
        }
        // Start from the oldest byte that fits inside `to_copy`.
        let start = (self.head + RING_BYTES - to_copy) % RING_BYTES;
        let first_len = (RING_BYTES - start).min(to_copy);
        dst[..first_len].copy_from_slice(&self.buf[start..start + first_len]);
        let rest = to_copy - first_len;
        if rest > 0 {
            dst[first_len..to_copy].copy_from_slice(&self.buf[..rest]);
        }
        (to_copy, self.total)
    }
}

impl Write for LogRing {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_bytes(s.as_bytes());
        Ok(())
    }
}

/// Appends formatted arguments to the global log ring buffer.
///
/// Drops the record if `interrupts_enabled` is `false` and the lock is already
/// held, matching the non-blocking interrupt-time contract of [`crate`].
pub(crate) fn record_fmt(interrupts_enabled: bool, args: fmt::Arguments<'_>) {
    let mut ring = if interrupts_enabled {
        RING.lock()
    } else if let Some(guard) = RING.try_lock() {
        guard
    } else {
        return;
    };
    let _ = ring.write_fmt(args);
}

/// Copies the most recent hypervisor log bytes in chronological order into
/// `dst`, returning `(copied_bytes, total_bytes_written)`.
pub fn snapshot_log(dst: &mut [u8]) -> (usize, u64) {
    RING.lock().snapshot(dst)
}

/// Invokes `f` with the chronological `(first, second, total_written)` slices
/// of the global log ring buffer without allocating or copying into a staging
/// buffer.
pub fn with_snapshot<R>(f: impl FnOnce(&[u8], &[u8], u64) -> R) -> R {
    with_snapshot_since(0, |first, second, total, _lost| f(first, second, total))
}

/// Invokes `f` with the chronological `(first, second, total_written, lost)`
/// slices of the log written after `cursor` — the `total_written` a streaming
/// reader last consumed — without allocating or copying into a staging buffer.
///
/// `lost` is how many bytes written after `cursor` had already been
/// overwritten and so are in neither slice; it is non-zero only when a reader
/// fell far enough behind that the ring wrapped past its cursor. A `cursor` at
/// or beyond `total_written` yields empty slices, so a caller streams by
/// passing back the `total_written` of its previous call.
pub fn with_snapshot_since<R>(cursor: u64, f: impl FnOnce(&[u8], &[u8], u64, u64) -> R) -> R {
    let ring = RING.lock();
    let total = ring.total;
    let in_ring = usize::try_from(total).unwrap_or(RING_BYTES).min(RING_BYTES);
    let since = total.saturating_sub(cursor);
    let want = usize::try_from(since).unwrap_or(RING_BYTES).min(in_ring);
    let lost = since - want as u64;
    if want == 0 {
        return f(&[], &[], total, lost);
    }
    let start = (ring.head + RING_BYTES - want) % RING_BYTES;
    let first_len = (RING_BYTES - start).min(want);
    let first = &ring.buf[start..start + first_len];
    let rest = want - first_len;
    let second = &ring.buf[..rest];
    f(first, second, total, lost)
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::boxed::Box;

    use super::{LogRing, RING_BYTES};

    fn boxed_ring() -> Box<LogRing> {
        // SAFETY: `LogRing` is all-zero-valid (`buf: [u8; RING_BYTES]`,
        // `head: usize`, `total: u64`), and boxing avoids placing 16 MiB on
        // the test thread's stack.
        unsafe { Box::<LogRing>::new_zeroed().assume_init() }
    }

    #[test]
    fn snapshot_without_wrap() {
        let mut ring = boxed_ring();
        ring.push_bytes(b"hello world\n");
        let mut out = [0u8; 32];
        let (len, total) = ring.snapshot(&mut out);
        assert_eq!(len, 12);
        assert_eq!(total, 12);
        assert_eq!(&out[..len], b"hello world\n");
    }

    #[test]
    fn snapshot_after_wrap_preserves_order() {
        let mut ring = boxed_ring();
        let filler = [b'A'; 1024];
        for _ in 0..(RING_BYTES / 1024) {
            ring.push_bytes(&filler);
        }
        ring.push_bytes(b"TAIL");
        let mut out = [0u8; 8];
        let (len, total) = ring.snapshot(&mut out);
        assert_eq!(len, 8);
        assert_eq!(total, (RING_BYTES as u64) + 4);
        assert_eq!(&out[..len], b"AAAATAIL");
    }
}
