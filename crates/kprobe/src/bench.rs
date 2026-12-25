//! Microbenchmarks for the `kprobe` hardware-breakpoint engine and NVIDIA
//! `D3DKMTEscape` UUID spoofing handlers.
//!
//! Run explicitly in release mode:
//!
//! ```text
//! cargo test --release -p kprobe -- --ignored --nocapture --test-threads=1 bench
//! ```
//!
//! These measurements isolate the host-side virtualization, entry-filtering,
//! and return-rewriting costs in nanoseconds. On real hardware, each active
//! `#DB` or `MOV DR` exit additionally pays the SVM `#VMEXIT`/`VMRUN` cost
//! (~1–3 µs); keeping non-UUID escapes off the return breakpoint keeps
//! steady-state rendering overhead minimal.

use core::hint::black_box;
use std::{time::Instant, vec::Vec};

use hypercall::KprobeKind;
use spoof::Seed;

use crate::{
    Cpu, DR6_RESET, DR7_RESET, DebugFrame, DebugOutcome, DrAccess, RETURN_SLOT, dr6_slot_bit,
    nvidia::{
        ASCII_GPU_UUID_LEN, NV2080_CTRL_CMD_GPU_GET_GID_INFO, ReturnTarget, RewriteOutcome,
        format_ascii_gpu_uuid, inspect_entry, rewrite_return,
    },
    tests::MockMemory,
};

const SAMPLES: usize = 200;
const OPS_PER_SAMPLE: usize = 5_000;

const SEED: Seed = Seed::new([
    0x4d, 0x17, 0xc9, 0x83, 0x19, 0xf0, 0x9a, 0x00, 0x0b, 0x76, 0xe1, 0x38, 0xa9, 0x54, 0x2c, 0xdf,
]);

/// Per-operation latency distribution in nanoseconds.
struct Stats {
    min: f64,
    median: f64,
    p99: f64,
    max: f64,
}

fn measure(ops_per_sample: usize, mut body: impl FnMut()) -> Stats {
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
                reason = "sample counts fit exactly in f64"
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
        "{name:<34} min {min:7.2} ns | med {med:7.2} ns | p99 {p99:7.2} ns | max {max:7.2} ns ({rate:.1} M ops/s)",
        min = stats.min,
        med = stats.median,
        p99 = stats.p99,
        max = stats.max,
        rate = ops_per_sec / 1e6,
    );
}

#[test]
#[ignore = "a measurement"]
fn bench_dr_virtualization_and_idle() {
    let mut idle_cpu = Cpu::new();
    let idle = measure(OPS_PER_SAMPLE, || {
        let mut hits = 0_usize;
        for _ in 0..OPS_PER_SAMPLE {
            if black_box(idle_cpu.plan()).is_some() {
                hits += 1;
            }
        }
        black_box(hits);
    });
    report("arm_idle_fast_path", &idle);

    let mut dr_cpu = Cpu::new();
    dr_cpu.set_test_slot(0, 0xffff_f801_0000_1000, KprobeKind::NvidiaDxgkEscapeUuid);
    let dr_read = measure(OPS_PER_SAMPLE, || {
        let mut acc = 0_u64;
        for _ in 0..OPS_PER_SAMPLE {
            if let DrAccess::Ok(v) = dr_cpu.read_dr(black_box(0), 0, true) {
                acc ^= v;
            }
        }
        black_box(acc);
    });
    report("mov_dr0_read_virtualized", &dr_read);

    let dr_write = measure(OPS_PER_SAMPLE, || {
        let mut acc = 0_usize;
        for i in 0..OPS_PER_SAMPLE as u64 {
            if matches!(
                dr_cpu.write_dr(black_box(7), black_box(DR7_RESET | (i & 0xFF)), 0, true),
                DrAccess::Ok(_)
            ) {
                acc += 1;
            }
        }
        black_box(acc);
    });
    report("mov_dr7_write_virtualized", &dr_write);
}

#[test]
#[ignore = "a measurement"]
fn bench_nvidia_escape_handlers() {
    let escape_va = 0x0020_0000_u64;
    let priv_va = 0x0021_0000_u64;
    let params_va = 0x0022_0000_u64;

    let mut non_nv_mem = MockMemory::default();
    let mut non_nv_esc = [0_u8; 0x20];
    non_nv_esc[0x08..0x0C].copy_from_slice(&3_u32.to_le_bytes());
    non_nv_mem.put(escape_va, &non_nv_esc);

    let miss_filter = measure(OPS_PER_SAMPLE, || {
        let mut matched = 0_usize;
        for _ in 0..OPS_PER_SAMPLE {
            if inspect_entry(black_box(escape_va), &non_nv_mem).is_some() {
                matched += 1;
            }
        }
        black_box(matched);
    });
    report("dxgk_entry_filter_miss", &miss_filter);

    let mut nv_mem = MockMemory::default();
    let mut nv_esc = [0_u8; 0x20];
    nv_esc[0x10..0x18].copy_from_slice(&priv_va.to_le_bytes());
    nv_esc[0x18..0x1C].copy_from_slice(&64_u32.to_le_bytes());
    nv_mem.put(escape_va, &nv_esc);

    let mut priv_buf = [0_u8; 64];
    priv_buf[0..4].copy_from_slice(b"NVDA");
    priv_buf[24..28].copy_from_slice(&NV2080_CTRL_CMD_GPU_GET_GID_INFO.to_le_bytes());
    priv_buf[32..40].copy_from_slice(&params_va.to_le_bytes());
    priv_buf[40..44].copy_from_slice(&268_u32.to_le_bytes());
    nv_mem.put(priv_va, &priv_buf);

    let hit_entry = measure(OPS_PER_SAMPLE, || {
        let mut matched = 0_usize;
        for _ in 0..OPS_PER_SAMPLE {
            if inspect_entry(black_box(escape_va), &nv_mem).is_some() {
                matched += 1;
            }
        }
        black_box(matched);
    });
    report("dxgk_entry_match_nvidia_gid", &hit_entry);

    let orig_uuid: [u8; 16] = [
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x4d, 0xef, 0x81, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];
    let mut bin_params = [0_u8; 268];
    bin_params[8..12].copy_from_slice(&16_u32.to_le_bytes());
    bin_params[12..28].copy_from_slice(&orig_uuid);
    nv_mem.put(params_va, &bin_params);

    let target = ReturnTarget::GidParams {
        params_va,
        params_size: 268,
    };
    let ret_bin = measure(OPS_PER_SAMPLE, || {
        let mut count = 0_usize;
        for _ in 0..OPS_PER_SAMPLE {
            if rewrite_return(black_box(target), &mut nv_mem, black_box(&SEED))
                == RewriteOutcome::Rewritten
            {
                count += 1;
            }
        }
        black_box(count);
    });
    report("dxgk_return_rewrite_binary_uuid", &ret_bin);

    let mut ascii_params = [0_u8; 268];
    ascii_params[8..12].copy_from_slice(&41_u32.to_le_bytes());
    format_ascii_gpu_uuid(&orig_uuid, &mut ascii_params[12..12 + ASCII_GPU_UUID_LEN]);
    nv_mem.put(params_va, &ascii_params);

    let ret_ascii = measure(OPS_PER_SAMPLE, || {
        let mut count = 0_usize;
        for _ in 0..OPS_PER_SAMPLE {
            if rewrite_return(black_box(target), &mut nv_mem, black_box(&SEED))
                == RewriteOutcome::Rewritten
            {
                count += 1;
            }
        }
        black_box(count);
    });
    report("dxgk_return_rewrite_ascii_uuid", &ret_ascii);
}

#[test]
#[ignore = "a measurement"]
fn bench_nvidia_full_cycle() {
    let escape_va = 0x0020_0000_u64;
    let priv_va = 0x0021_0000_u64;
    let params_va = 0x0022_0000_u64;
    let entry_va = 0xffff_f801_0000_1000_u64;
    let ret_va = 0xffff_f801_0000_2000_u64;
    let rsp = 0xffff_8000_0001_0000_u64;

    let mut nv_mem = MockMemory::default();
    let mut nv_esc = [0_u8; 0x20];
    nv_esc[0x10..0x18].copy_from_slice(&priv_va.to_le_bytes());
    nv_esc[0x18..0x1C].copy_from_slice(&64_u32.to_le_bytes());
    nv_mem.put(escape_va, &nv_esc);

    let mut priv_buf = [0_u8; 64];
    priv_buf[0..4].copy_from_slice(b"NVDA");
    priv_buf[24..28].copy_from_slice(&NV2080_CTRL_CMD_GPU_GET_GID_INFO.to_le_bytes());
    priv_buf[32..40].copy_from_slice(&params_va.to_le_bytes());
    priv_buf[40..44].copy_from_slice(&268_u32.to_le_bytes());
    nv_mem.put(priv_va, &priv_buf);

    let orig_uuid: [u8; 16] = [
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x4d, 0xef, 0x81, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];
    let mut ascii_params = [0_u8; 268];
    ascii_params[8..12].copy_from_slice(&41_u32.to_le_bytes());
    format_ascii_gpu_uuid(&orig_uuid, &mut ascii_params[12..12 + ASCII_GPU_UUID_LEN]);
    nv_mem.put(params_va, &ascii_params);
    nv_mem.put(rsp, &ret_va.to_le_bytes());

    let mut cycle_cpu = Cpu::new();
    cycle_cpu.set_test_slot(0, entry_va, KprobeKind::NvidiaDxgkEscapeUuid);

    let full_cycle = measure(1_000, || {
        let mut count = 0_usize;
        for _ in 0..1_000 {
            let e = cycle_cpu.debug_exception(
                &DebugFrame {
                    rip: entry_va,
                    rsp,
                    cr3: 0x1000,
                    rcx: escape_va,
                    rax: 0,
                    dr6: DR6_RESET | dr6_slot_bit(0),
                    cpl: 0,
                },
                &mut nv_mem,
                &SEED,
            );
            let plan = cycle_cpu.current_plan();
            cycle_cpu.commit_plan(&plan);
            let r = cycle_cpu.debug_exception(
                &DebugFrame {
                    rip: ret_va,
                    rsp: rsp + 8,
                    cr3: 0x1000,
                    rcx: 0,
                    rax: 0,
                    dr6: DR6_RESET | dr6_slot_bit(RETURN_SLOT),
                    cpl: 0,
                },
                &mut nv_mem,
                &SEED,
            );
            if matches!(e, DebugOutcome::Handled { .. })
                && matches!(r, DebugOutcome::Handled { .. })
            {
                count += 1;
            }
        }
        black_box(count);
    });
    report("full_entry_plus_return_cycle", &full_cycle);
}
