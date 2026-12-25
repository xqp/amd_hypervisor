//! Microbenchmarks for `PCIe` Device Serial Number ECAM interposition.
//!
//! They assert nothing and are run explicitly in release mode:
//!
//! ```text
//! cargo test --release -p dsn -- --ignored --nocapture --test-threads=1 bench
//! ```
//!
//! Each measurement times batches of calls inside [`core::hint::black_box`] to
//! report per-operation latency in nanoseconds (quickest, median, p99,
//! slowest). Note that on real hardware each trapped ECAM access also pays the
//! SVM `#VMEXIT`/`VMRUN` + instruction-decode cost on top of the handler
//! itself; these benchmarks isolate the handler and spoofing overhead so
//! regressions show up immediately.

use core::hint::black_box;
use std::{time::Instant, vec::Vec};

use emulate::{Data, Width};
use pci::Offset;
use spoof::Seed;

use crate::{ConfigPage, SERIAL_OFFSET, spoofed};

/// Samples collected per benchmark to compute distribution percentiles.
const SAMPLES: usize = 200;

/// Operations per timed sample so timer granularity never dominates.
const OPS_PER_SAMPLE: usize = 10_000;

const SEED: Seed = Seed::new([
    0x4d, 0x17, 0xc9, 0x83, 0x19, 0xf0, 0x9a, 0x00, 0x0b, 0x76, 0xe1, 0x38, 0xa9, 0x54, 0x2c, 0xdf,
]);

const CAP: Offset = Offset::new(0x140);
const ORIGINAL_DSN: u64 = 0x0123_4567_89ab_cdef;

/// Per-operation latency distribution in nanoseconds.
struct Stats {
    min: f64,
    median: f64,
    p99: f64,
    max: f64,
}

fn measure(ops_per_sample: usize, mut body: impl FnMut()) -> Stats {
    // Warm up caches and branch predictors.
    for _ in 0..10 {
        body();
    }
    let mut per_op: Vec<f64> = (0..SAMPLES)
        .map(|_| {
            let start = Instant::now();
            body();
            let elapsed_ns = start.elapsed().as_secs_f64() * 1e9;
            #[expect(
                clippy::cast_precision_loss,
                reason = "sample counts are small enough to represent exactly in f64"
            )]
            let denom = ops_per_sample as f64;
            elapsed_ns / denom
        })
        .collect();
    per_op.sort_by(f64::total_cmp);
    let len = per_op.len();
    Stats {
        min: per_op[0],
        median: per_op[len / 2],
        p99: per_op[(len * 99) / 100],
        max: per_op[len - 1],
    }
}

fn report(name: &str, stats: &Stats) {
    let ops_per_sec = 1e9 / stats.median.max(0.001);
    std::println!(
        "{name:<32} min {min:6.2} ns | med {med:6.2} ns | p99 {p99:6.2} ns | max {max:6.2} ns ({rate:.1} M ops/s)",
        min = stats.min,
        med = stats.median,
        p99 = stats.p99,
        max = stats.max,
        rate = ops_per_sec / 1e6,
    );
}

#[test]
#[ignore = "a measurement"]
fn bench_dsn_interposition() {
    let page = ConfigPage::new(CAP, ORIGINAL_DSN, &SEED).expect("valid config page");
    let dsn_offset = u64::from(CAP.get() + SERIAL_OFFSET);
    let cap_offset = u64::from(CAP.get());
    let long_word = Data::from_u64(0x10de_2684, Width::Long);
    let quad_word = Data::from_u64(0x1234_5678_0001_0003, Width::Quad);

    let transform = measure(OPS_PER_SAMPLE, || {
        let mut acc = 0_u64;
        for i in 0..OPS_PER_SAMPLE as u64 {
            acc ^= spoofed(black_box(ORIGINAL_DSN.wrapping_add(i)), black_box(&SEED)).unwrap_or(0);
        }
        black_box(acc);
    });
    report("dsn_spoof_transform (boot)", &transform);

    let passthrough = measure(OPS_PER_SAMPLE, || {
        let mut acc = 0_u64;
        for _ in 0..OPS_PER_SAMPLE {
            let data =
                page.read_register(black_box(0x04), Width::Long, || Some(black_box(long_word)));
            acc ^= data.as_u64();
        }
        black_box(acc);
    });
    report("ecam_read_passthrough_u32", &passthrough);

    let dsn_u32 = measure(OPS_PER_SAMPLE, || {
        let mut acc = 0_u64;
        for _ in 0..OPS_PER_SAMPLE {
            let data = page.read_register(black_box(dsn_offset), Width::Long, || {
                Some(black_box(long_word))
            });
            acc ^= data.as_u64();
        }
        black_box(acc);
    });
    report("ecam_read_dsn_low_u32", &dsn_u32);

    let dsn_u64 = measure(OPS_PER_SAMPLE, || {
        let mut acc = 0_u64;
        for _ in 0..OPS_PER_SAMPLE {
            let data = page.read_register(black_box(dsn_offset), Width::Quad, || {
                Some(black_box(quad_word))
            });
            acc ^= data.as_u64();
        }
        black_box(acc);
    });
    report("ecam_read_dsn_u64", &dsn_u64);

    let straddle = measure(OPS_PER_SAMPLE, || {
        let mut acc = 0_u64;
        for _ in 0..OPS_PER_SAMPLE {
            let data = page.read_register(black_box(cap_offset), Width::Quad, || {
                Some(black_box(quad_word))
            });
            acc ^= data.as_u64();
        }
        black_box(acc);
    });
    report("ecam_read_dsn_straddle_u64", &straddle);

    let full_sweep = measure(1024, || {
        let mut acc = 0_u64;
        for dword in 0..1024_u64 {
            let offset = dword * 4;
            let data = page.read_register(black_box(offset), Width::Long, || {
                Some(black_box(long_word))
            });
            acc ^= data.as_u64();
        }
        black_box(acc);
    });
    report("ecam_full_4k_sweep_per_dword", &full_sweep);
}
