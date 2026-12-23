//! Host test for 1.1 SMP slice 1: the MADT parser / per-CPU
//! table / trampoline image (`kernel/src/common/smp.rs`) and
//! the GEMV row partition (`kernel/src/common/ai/partition.rs`).
//! Both files are dependency-free by design, so this compiles
//! standalone, no cargo / no kernel build:
//!   rustc -O --edition 2021 tests/smp_host_test.rs -o /tmp/smp_host_test
//!   /tmp/smp_host_test
//!
//! Covers: partition exact cover + balance + bit-exact GEMV
//! equivalence for workers 1/2/4/6/8 (boundary row counts,
//! seeded random, workers > rows, degenerate inputs); MADT
//! valid/disabled/duplicate/x2APIC/GICC/override/malformed/
//! hostile tables; trampoline patch fields and GDT.

#[path = "../kernel/src/common/smp.rs"]
mod smp;
#[path = "../kernel/src/common/ai/partition.rs"]
mod partition;

use partition::{gemv_row_partition, gemv_worker_count};
use smp::parse_madt;

static mut CHECKS: usize = 0;
macro_rules! check {
    ($cond:expr, $msg:expr) => {{
        unsafe { CHECKS += 1 }
        if !$cond {
            panic!("CHECK FAILED ({}): {}", unsafe { CHECKS }, $msg);
        }
    }};
}

fn fix_checksum(buf: &mut [u8]) {
    buf[9] = 0;
    let sum = buf.iter().fold(0u8, |s, &b| s.wrapping_add(b));
    buf[9] = buf[9].wrapping_sub(sum);
}

fn madt_header(buf: &mut [u8], len: usize) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    buf[0..4].copy_from_slice(b"APIC");
    buf[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    buf[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
}

fn main() {
    // ---------- GEMV partition: exact cover + balance ----------
    let mut seed = 0x9E37_79B9u32;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    let mut row_cases: Vec<usize> =
        vec![0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 63, 64, 65, 100, 896, 1536, 151_936];
    for _ in 0..60 {
        row_cases.push((rnd() % 200_000) as usize);
    }
    for rows in row_cases {
        for workers in [1usize, 2, 4, 6, 8] {
            // Independent coverage model: a seen-bit per row.
            let mut seen = vec![0u8; rows];
            let mut expect_start = 0usize;
            let (mut min_len, mut max_len) = (usize::MAX, 0usize);
            for w in 0..workers {
                let r = gemv_row_partition(rows, workers, w);
                check!(r.start == expect_start && r.end >= r.start && r.end <= rows,
                       format!("order/bounds rows={rows} workers={workers} w={w} {r:?}"));
                for row in r.clone() {
                    seen[row] += 1;
                }
                expect_start = r.end;
                min_len = min_len.min(r.len());
                max_len = max_len.max(r.len());
            }
            check!(expect_start == rows, format!("cover rows={rows} workers={workers}"));
            check!(seen.iter().all(|&c| c == 1),
                   format!("each row exactly once rows={rows} workers={workers}"));
            if rows > 0 {
                check!(max_len - min_len <= 1,
                       format!("balanced rows={rows} workers={workers} {min_len}..{max_len}"));
            }
        }
    }
    // Degenerate inputs fail closed; workers > rows is legal.
    check!(gemv_row_partition(100, 0, 0).is_empty(), "workers=0 empty");
    check!(gemv_row_partition(100, 4, 4).is_empty(), "worker>=workers empty");
    check!(gemv_row_partition(0, 4, 0).is_empty(), "rows=0 empty");
    check!(gemv_row_partition(3, 8, 2) == (2..3), "workers>rows head");
    check!(gemv_row_partition(3, 8, 7).is_empty(), "workers>rows surplus empty");
    check!(gemv_row_partition(usize::MAX, 8, 7).end == usize::MAX, "no overflow at MAX");
    check!(gemv_worker_count(896, 4) == 4, "worker count capped by cpus");
    check!(gemv_worker_count(3, 8) == 3, "worker count capped by rows");
    check!(gemv_worker_count(0, 8) == 0 && gemv_worker_count(10, 0) == 0,
           "worker count zero cases");

    // ---------- GEMV bit-exactness across worker counts ----------
    // Toy GEMV with the real one's structure: y[r] computed
    // independently per row, in-order accumulation. Partitioned
    // execution must give bit-identical y for every worker
    // count (this is the property slice 2 relies on).
    let (rows, cols) = (517usize, 64usize);
    let w: Vec<f32> = (0..rows * cols).map(|i| ((i * 37 % 101) as f32 - 50.0) / 16.0).collect();
    let x: Vec<f32> = (0..cols).map(|i| (i as f32 - 32.0) / 8.0).collect();
    let gemv_range = |range: std::ops::Range<usize>, y: &mut [f32]| {
        for r in range {
            let mut s = 0.0f32;
            for c in 0..cols {
                s += w[r * cols + c] * x[c];
            }
            y[r] = s;
        }
    };
    let mut y_ref = vec![0.0f32; rows];
    gemv_range(0..rows, &mut y_ref);
    for workers in [1usize, 2, 4, 6, 8] {
        let mut y = vec![f32::NAN; rows];
        for worker in 0..workers {
            gemv_range(gemv_row_partition(rows, workers, worker), &mut y);
        }
        check!(y.iter().zip(&y_ref).all(|(a, b)| a.to_bits() == b.to_bits()),
               format!("bit-identical y workers={workers}"));
    }

    // ---------- MADT parser ----------
    let mut buf = [0u8; 1024];
    let len = smp::synthetic_madt(4, &mut buf);
    let info = parse_madt(&buf[..len]).expect("synthetic MADT parses");
    check!(info.cpu_count == 4 && info.ioapic_count == 1
           && info.lapic_base == 0xFEE0_0000 && info.pcat_compat
           && info.cpus[0].hw_id == 0 && info.cpus[3].hw_id == 3
           && info.disabled == 0 && info.malformed == 0, "synthetic 4cpu");

    // Disabled + online-capable + duplicate + override + x2APIC.
    // Entries: LAPIC id0 enabled; LAPIC id1 disabled (flags 0);
    // LAPIC id2 online-capable only (flags 2); LAPIC id0 again
    // (duplicate); LAPIC addr override; x2APIC id 300 enabled.
    let total = 44 + 8 * 4 + 12 + 16;
    madt_header(&mut buf, total);
    let mut off = 44;
    for (uid, id, flags) in [(0u8, 0u8, 1u32), (1, 1, 0), (2, 2, 2), (3, 0, 1)] {
        buf[off] = 0;
        buf[off + 1] = 8;
        buf[off + 2] = uid;
        buf[off + 3] = id;
        buf[off + 4..off + 8].copy_from_slice(&flags.to_le_bytes());
        off += 8;
    }
    buf[off] = 5;
    buf[off + 1] = 12;
    buf[off + 4..off + 12].copy_from_slice(&0xFEE0_1000u64.to_le_bytes());
    off += 12;
    buf[off] = 9;
    buf[off + 1] = 16;
    buf[off + 4..off + 8].copy_from_slice(&300u32.to_le_bytes());
    buf[off + 8..off + 12].copy_from_slice(&1u32.to_le_bytes());
    buf[off + 12..off + 16].copy_from_slice(&7u32.to_le_bytes());
    fix_checksum(&mut buf[..total]);
    let info = parse_madt(&buf[..total]).expect("mixed MADT parses");
    check!(info.cpu_count == 3, format!("mixed usable {}", info.cpu_count));
    check!(info.disabled == 1 && info.duplicates == 1, "mixed disabled/dup");
    check!(info.lapic_base == 0xFEE0_1000, "lapic override wins");
    check!(info.x2apic && info.cpus[2].hw_id == 300 && info.cpus[2].uid == 7,
           "x2apic entry");
    check!(info.cpus[1].online_capable && !info.cpus[1].enabled,
           "online-capable kept");

    // GICC entry (aarch64 ACPI): uid @8, flags @12, MPIDR @68.
    let total = 44 + 80;
    madt_header(&mut buf, total);
    buf[44] = 11;
    buf[45] = 80;
    buf[44 + 8..44 + 12].copy_from_slice(&5u32.to_le_bytes());
    buf[44 + 12..44 + 16].copy_from_slice(&1u32.to_le_bytes());
    buf[44 + 68..44 + 76].copy_from_slice(&0x8000_0102u64.to_le_bytes());
    fix_checksum(&mut buf[..total]);
    let info = parse_madt(&buf[..total]).expect("GICC MADT parses");
    check!(info.cpu_count == 1 && info.cpus[0].uid == 5
           && info.cpus[0].hw_id == 0x102, "gicc entry");

    // Truncation at MAX_CPUS: 20 enabled LAPICs.
    let len = smp::synthetic_madt(20, &mut buf);
    let info = parse_madt(&buf[..len]).expect("20cpu MADT parses");
    check!(info.cpu_count == smp::MAX_CPUS && info.truncated == 4,
           "truncated at MAX_CPUS");

    // Hostile tables: bad checksum/signature/length, entry
    // length 0/1 (would infinite-loop a naive walk), entry
    // running past the table, length beyond supplied bytes.
    let len = smp::synthetic_madt(2, &mut buf);
    let mut bad = buf;
    bad[9] ^= 0xFF;
    check!(parse_madt(&bad[..len]).is_none(), "bad checksum rejected");
    let mut bad = buf;
    bad[0] = b'X';
    fix_checksum(&mut bad[..len]);
    check!(parse_madt(&bad[..len]).is_none(), "bad signature rejected");
    check!(parse_madt(&buf[..43]).is_none(), "short table rejected");
    check!(parse_madt(&[]).is_none(), "empty rejected");
    let mut bad = buf;
    bad[4..8].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    check!(parse_madt(&bad[..len]).is_none(), "oversize length rejected");
    for entry_len in [0u8, 1, 250] {
        let total = 44 + 8;
        madt_header(&mut buf, total);
        buf[44] = 0;
        buf[45] = entry_len;
        fix_checksum(&mut buf[..total]);
        let info = parse_madt(&buf[..total]).expect("malformed entry still parses header");
        check!(info.malformed == 1 && info.cpu_count == 0,
               format!("entry_len={entry_len} counted malformed, walk stops"));
    }

    // ---------- trampoline image ----------
    let img = smp::build_trampoline(0x8000, 0x1234_5000, 0xFFFF_8001_0000_0000,
                                    0xFFFF_8000_0010_0000, 3);
    let rd32 = |off: usize| u32::from_le_bytes(img[off..off + 4].try_into().unwrap());
    let rd64 = |off: usize| u64::from_le_bytes(img[off..off + 8].try_into().unwrap());
    check!(img[0] == 0xFC, "trampoline starts cli");
    check!(rd32(smp::TRAMP_MAGIC_OFF) == smp::TRAMP_MAGIC, "trampoline magic");
    check!(rd64(smp::TRAMP_CR3_OFF) == 0x1234_5000, "trampoline cr3 patch");
    check!(rd64(smp::TRAMP_STACK_OFF) == 0xFFFF_8001_0000_0000, "trampoline stack patch");
    check!(rd64(smp::TRAMP_ENTRY_OFF) == 0xFFFF_8000_0010_0000, "trampoline entry patch");
    check!(rd32(smp::TRAMP_CPU_OFF) == 3, "trampoline cpu patch");
    // GDT: code32 access 0x9A, code64 granularity L bit (0xAF),
    // ptr16 base = page+GDT, limit = 39.
    check!(img[smp::TRAMP_GDT_OFF + 8 + 5] == 0x9A, "gdt code32");
    check!(img[smp::TRAMP_GDT_OFF + 24 + 6] == 0xAF, "gdt code64 L=1");
    check!(u16::from_le_bytes(img[smp::TRAMP_GDT_PTR16_OFF..smp::TRAMP_GDT_PTR16_OFF + 2]
              .try_into().unwrap()) == 39, "gdt limit");
    check!(rd32(smp::TRAMP_GDT_PTR16_OFF + 2) == 0x8000 + smp::TRAMP_GDT_OFF as u32,
           "gdt ptr16 base");
    // SIPI vector for page 0x8000 is 0x08 (page >> 12).
    check!(0x8000u64 >> 12 == 8, "sipi vector arithmetic");

    // Per-CPU layout: cache-line alignment, state names.
    check!(std::mem::align_of::<smp::PerCpu>() >= 64, "per-cpu aligned");
    check!(smp::state_name(smp::STATE_ONLINE) == "online", "state names");

    println!("smp_host_test: {} checks passed", unsafe { CHECKS });
}
