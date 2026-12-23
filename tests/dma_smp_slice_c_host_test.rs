//! Host test for slice C (1.1): per-mapping VT-d second-level
//! leaf programming, VT-d fault-record decode/clear policy,
//! SMP work-scheduling descriptor + GEMV pool dispatch policy,
//! and the bandwidth-capped GEMV worker count.
//!
//! All three kernel files are dependency-free by design, so
//! this compiles standalone, no cargo / no kernel build:
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/dma_smp_slice_c_host_test.rs -o /tmp/dma_smp_c
//!   /tmp/dma_smp_c
//!
//! Jeff boundary method: limit-1/limit/limit+1 around page,
//! 2 MiB-leaf, GiB and Aw39 boundaries, pool exhaustion at
//! exactly-needed-1 / needed / needed+1 frames, worker caps
//! at 0/1/rows-1/rows/rows+1, seeded random mappings checked
//! against an independent model, type extremes.
//!
//! Pre-fix bugs pinned: decode_vtd_fault_record had the FRCD
//! qwords swapped (lo is FI/IOVA, hi is F/T/FR/SID) and the
//! write flag inverted (T=1 is read); second-level leaves
//! were identity-only with no per-mapping programming API.

#[path = "../kernel/src/common/process/isolation.rs"]
mod isolation;
#[path = "../kernel/src/common/smp.rs"]
mod smp;
#[path = "../kernel/src/common/ai/partition.rs"]
mod partition;

use isolation::*;
use partition::{gemv_row_partition, gemv_worker_cap};

static mut CHECKS: usize = 0;
macro_rules! check {
    ($cond:expr, $msg:expr) => {{
        unsafe { CHECKS += 1 }
        if !$cond {
            panic!("CHECK FAILED ({}): {}", unsafe { CHECKS }, $msg);
        }
    }};
}

fn frames(n: usize, base: u64) -> Vec<SlFrame> {
    (0..n)
        .map(|i| SlFrame::new(base + (i as u64) * 0x1000))
        .collect()
}

fn main() {
    // ---------- VT-d fault record decode (spec layout) ----------
    // lo = FI (page-aligned faulting IOVA), hi = F(63) T(62)
    // AT(61:60) PV(59:40) FR(39:32) SID(15:0). T=1 read, 0 write.
    let r = decode_vtd_fault_record(0xDEAD_0000, (1u64 << 63) | (5u64 << 32) | 0x0018);
    check!(r.present && r.write && r.reason == 5 && r.source_id == 0x18
           && r.iova == 0xDEAD_0000, format!("write fault decode {r:?}"));
    let r = decode_vtd_fault_record(0x1_0000_0000,
        (1u64 << 63) | (1u64 << 62) | (6u64 << 32) | 0x00F8);
    check!(r.present && !r.write && r.reason == 6 && r.source_id == 0xF8
           && r.iova == 0x1_0000_0000, format!("read fault decode {r:?}"));
    let r = decode_vtd_fault_record(0x1234_5000, 0);
    check!(!r.present && r.iova == 0x1234_5000, "no F bit = not present");
    check!(vtd_fault_pending(1 << 1), "FSTS PPF bit1 pending");
    check!(!vtd_fault_pending(1), "FSTS PFO bit0 alone not pending");
    check!(!vtd_fault_pending(1 << 7), "FSTS bit7 not pending");
    check!(!vtd_fault_pending(0), "FSTS clear not pending");
    check!(!vtd_fault_pending(3 << 8), "FRI alone is not pending");

    // ---------- SlBuilder: restricted table (edu shape) ----------
    // One mapping at a 4 GiB+ window IOVA -> low phys; every
    // other IOVA (incl. identity addresses) must not translate.
    let mut pool = frames(8, 0x10_0000);
    let mut b = SlBuilder::new(&mut pool).expect("builder");
    check!(b.top_phys() == 0x10_0000, "top phys");
    check!(b.translate(0x80_0000, false).is_none(), "identity absent pre-map");
    b.map_range(0x1_0000_0000, 0x80_0000, 1, true).expect("map 1 page");
    check!(b.translate(0x1_0000_0000, false) == Some(0x80_0000), "mapped read");
    check!(b.translate(0x1_0000_0ABC, true) == Some(0x80_0ABC), "mapped write+off");
    check!(b.translate(0x1_0000_1000, false).is_none(), "next page faults");
    check!(b.translate(0x80_0000, true).is_none(), "identity addr faults");
    check!(b.translate(0, false).is_none(), "zero faults");
    check!(b.frames_used() == 3, format!("top+pd+pt = 3, got {}", b.frames_used()));
    // Read-only mapping refuses write translation.
    b.map_range(0x1_0000_1000, 0x81_0000, 1, false).expect("map ro");
    check!(b.translate(0x1_0000_1000, false) == Some(0x81_0000), "ro read ok");
    check!(b.translate(0x1_0000_1000, true).is_none(), "ro write faults");
    // Unmap kills translation, remap reuses the PT frame.
    check!(b.unmap_range(0x1_0000_0000, 1) == 1, "unmap 1");
    check!(b.translate(0x1_0000_0000, false).is_none(), "unmapped faults");
    check!(b.unmap_range(0x1_0000_0000, 1) == 0, "double unmap 0");
    let used = b.frames_used();
    b.map_range(0x1_0000_0000, 0x82_0000, 2, true).expect("remap 2");
    check!(b.frames_used() == used, "remap reuses frames");
    check!(b.translate(0x1_0000_1000, true) == Some(0x82_1000),
           "remap replaces ro leaf");

    // ---------- Boundaries: alignment / Aw39 / phys ----------
    let mut pool = frames(16, 0x20_0000);
    let mut b = SlBuilder::new(&mut pool).expect("builder2");
    check!(b.map_range(0x1001, 0x80_0000, 1, true).is_err(), "iova unaligned");
    check!(b.map_range(0x1_0000, 0x80_0001, 1, true).is_err(), "phys unaligned");
    check!(b.map_range(0x1_0000, 0, 1, true).is_err(), "phys zero");
    check!(b.map_range(0x1_0000, 0x80_0000, 0, true).is_err(), "zero pages");
    check!(b.map_range(1 << 39, 0x80_0000, 1, true).is_err(), "iova == 2^39");
    check!(b.map_range((1 << 39) - 0x1000, 0x80_0000, 1, true).is_ok(),
           "iova == 2^39-4K ok");
    check!(b.map_range((1 << 39) - 0x1000, 0x80_0000, 2, true).is_err(),
           "range crossing 2^39");
    check!(b.map_range(0x2_0000, u64::MAX & !0xFFF, 1, true).is_err(),
           "phys reserved bits");
    check!(b.map_range(0x2_0000, 0x80_0000, u64::MAX, true).is_err(),
           "pages overflow");
    check!(SlBuilder::new(&mut []).is_none(), "empty pool refused");
    let mut bad = vec![SlFrame::new(0x1234)];
    check!(SlBuilder::new(&mut bad).is_none(), "unaligned top refused");
    let mut bad = vec![SlFrame::new(0)];
    check!(SlBuilder::new(&mut bad).is_none(), "zero top refused");

    // ---------- Identity top + 2 MiB split preservation ----------
    // Top points at a shared identity PD (preloaded in pool);
    // mapping one page inside a 2 MiB identity leaf splits it
    // and every other page of that 2 MiB keeps identity.
    let mut pool = frames(8, 0x30_0000);
    // pool[1] = identity PD for GiB 4: 2 MiB leaves.
    for i in 0..512 {
        pool[1].entries[i] =
            vtd_sl_pte_2m((4u64 << 30) + ((i as u64) << 21), true, true).unwrap();
    }
    let pd_phys = pool[1].phys;
    let mut b = SlBuilder::with_used(&mut pool, 2).expect("builder3");
    b.set_top_entry(4, pd_phys).expect("install identity pd");
    check!(b.translate(0x1_0000_0000, true) == Some(0x1_0000_0000),
           "identity 2M leaf");
    check!(b.translate(0x1_3FFF_F000, false) == Some(0x1_3FFF_F000),
           "identity last page of GiB");
    b.map_range(0x1_0000_0000, 0x80_0000, 4, true).expect("override 4 pages");
    check!(b.translate(0x1_0000_0000, true) == Some(0x80_0000), "override p0");
    check!(b.translate(0x1_0000_3000, true) == Some(0x80_3000), "override p3");
    check!(b.translate(0x1_0000_4000, true) == Some(0x1_0000_4000),
           "split preserves identity p4");
    check!(b.translate(0x1_001F_F000, true) == Some(0x1_001F_F000),
           "split preserves identity last page of 2M");
    check!(b.translate(0x1_0020_0000, true) == Some(0x1_0020_0000),
           "next 2M leaf untouched");
    check!(b.set_top_entry(512, pd_phys).is_err(), "top index 512 refused");
    check!(b.set_top_entry(5, 0x1234).is_err(), "top unaligned pd refused");

    // ---------- Pool exhaustion: needed-1 / needed / needed+1 ----------
    // Fresh restricted map of 1 page needs top+PD+PT = 3 frames.
    for (n, ok) in [(2usize, false), (3, true), (4, true)] {
        let mut pool = frames(n, 0x40_0000);
        let mut b = SlBuilder::new(&mut pool).expect("builder pool");
        let r = b.map_range(0x1_0000_0000, 0x80_0000, 1, true);
        check!(r.is_ok() == ok, format!("pool {n} map ok={ok}"));
        if !ok {
            // Atomic: no partial leaf left behind.
            check!(b.translate(0x1_0000_0000, false).is_none(),
                   "failed map leaves no leaf");
            check!(b.frames_used() == 1, "failed map consumes no frames");
        }
    }
    // Range spanning two PTs (crossing a 2 MiB boundary):
    // top + PD + 2 PT = 4 frames.
    for (n, ok) in [(3usize, false), (4, true)] {
        let mut pool = frames(n, 0x50_0000);
        let mut b = SlBuilder::new(&mut pool).expect("builder span");
        let r = b.map_range(0x1_001F_F000, 0x80_0000, 2, true);
        check!(r.is_ok() == ok, format!("span pool {n} ok={ok}"));
        if ok {
            check!(b.translate(0x1_0020_0000, true) == Some(0x80_1000),
                   "span second page");
        }
    }

    // ---------- Seeded random mappings vs independent model ----------
    let mut seed = 0x2545_F491u32;
    let mut rnd = move || {
        seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5; seed
    };
    let mut pool = frames(256, 0x60_0000);
    let mut b = SlBuilder::new(&mut pool).expect("builder rnd");
    let mut model: Vec<(u64, u64, bool)> = Vec::new(); // iova, phys, write
    for round in 0..200 {
        // IOVAs in GiB 4..8, page aligned, distinct by construction.
        let iova = 0x1_0000_0000 + ((round as u64) * 0x1_0000)
            + ((rnd() % 8) as u64) * 0x1000;
        let phys = 0x100_0000 + ((rnd() % 0x8000) as u64) * 0x1000;
        let write = rnd() % 2 == 0;
        if model.iter().any(|m| m.0 == iova) { continue; }
        b.map_range(iova, phys, 1, write).expect("rnd map");
        model.push((iova, phys, write));
    }
    for (iova, phys, write) in &model {
        check!(b.translate(*iova, false) == Some(*phys), "rnd read model");
        check!(b.translate(*iova + 0x777, *write) == Some(phys + 0x777),
               "rnd offset model");
        if !write {
            check!(b.translate(*iova, true).is_none(), "rnd ro write faults");
        }
    }
    // Holes between mappings fault.
    for round in 0..50u64 {
        let hole = 0x2_0000_0000 + round * 0x10_0000;
        check!(b.translate(hole, false).is_none(), "hole faults");
    }

    // ---------- add_known_dma (edu class 0x00) ----------
    let mut inv = DmaInventory::new();
    check!(!inv.add(0, 0x30, 0x00, 0x00, 0x6), "class0 heuristic refuses edu");
    check!(inv.add_known_dma(0, 0x30, 0x00, 0x00), "known dma added");
    check!(!inv.add_known_dma(0, 0x30, 0x00, 0x00), "known dma dup refused");
    check!(inv.count == 1 && inv.get(0).unwrap().devfn == 0x30, "inv shape");

    // ---------- Per-device DID assignments certify ----------
    // Regression: assign_all recorded DID 4 for every device
    // while context entries carried per-driver DIDs, so
    // certify refused and VT-d never stayed enabled with
    // more than one DMA device.
    let mut assign = DriverDomainAssignments::new();
    check!(assign.assign_with_did(0, 0x10, 3, 4, 1) == Some(4), "did 4");
    check!(assign.assign_with_did(0, 0x18, 3, 5, 1) == Some(5), "did 5");
    check!(assign.assign_with_did(0, 0x20, 3, 5, 1).is_none(),
           "duplicate did refused");
    check!(assign.assign_with_did(0, 0x20, 3, 0, 1).is_none(),
           "did 0 refused");
    check!(assign.assign_with_did(0, 0x10, 3, 6, 1).is_none(),
           "duplicate device refused");
    check!(assign.note_mappings(0, 0x10, 8192), "note identity leaves");
    check!(assign.note_mappings(0, 0x18, 1), "note restricted leaf");
    let mut root = VtdRootTable::new();
    root.set_bus(0, 0x40_0000).unwrap();
    let mut ctx = VtdContextTable::new();
    ctx.set_device(0x10, 0x50_0000, VtdAddressWidth::Aw39, 4).unwrap();
    ctx.set_device(0x18, 0x51_0000, VtdAddressWidth::Aw39, 5).unwrap();
    let proof = certify_vtd_tables(0x3F_0000, &root, &[ctx], &assign,
                                   false, false);
    check!(proof.is_ok(), format!("per-device did certify {proof:?}"));
    check!(proof.unwrap().sl_mappings() == 8193, "certify mapping count");

    // ---------- GEMV worker cap (bandwidth/work heuristic) ----------
    check!(gemv_worker_cap(0, 896, 4) == 0, "cap rows 0");
    check!(gemv_worker_cap(896, 0, 4) == 0, "cap cols 0");
    check!(gemv_worker_cap(896, 896, 0) == 0, "cap online 0");
    check!(gemv_worker_cap(1, 896, 4) == 1, "cap 1 row");
    check!(gemv_worker_cap(896, 896, 1) == 1, "cap single cpu");
    check!(gemv_worker_cap(896, 896, 4) >= 2, "cap uses APs for real gemv");
    check!(gemv_worker_cap(151_936, 896, 8) == 8, "cap vocab head 8");
    check!(gemv_worker_cap(151_936, 896, 4) == 4, "cap vocab head 4");
    check!(gemv_worker_cap(8, 32, 8) == 1, "tiny gemv stays single");
    for rows in [0usize, 1, 2, 7, 8, 63, 64, 65, 896, 4096, 151_936] {
        for cols in [0usize, 1, 32, 896, 8192] {
            for online in [0usize, 1, 2, 4, 6, 8, 16] {
                let cap = gemv_worker_cap(rows, cols, online);
                check!(cap <= online && cap <= rows.max(1).min(online.max(1))
                       || cap == 0, "cap bounds");
                if rows > 0 && cols > 0 && online > 0 {
                    check!(cap >= 1, "cap at least 1 with work");
                }
                // Monotonic in online CPUs.
                check!(gemv_worker_cap(rows, cols, online + 1) >= cap,
                       "cap monotonic online");
            }
        }
    }
    // Partition under the cap still exact-covers.
    for (rows, cols, online) in [(896usize, 896usize, 4usize),
                                  (151_936, 896, 8), (65, 32, 4)] {
        let w = gemv_worker_cap(rows, cols, online);
        let mut end = 0;
        for worker in 0..w {
            let r = gemv_row_partition(rows, w, worker);
            check!(r.start == end, "cap partition order");
            end = r.end;
        }
        check!(end == rows, "cap partition cover");
    }

    // ---------- SMP job descriptor policy (pure parts) ----------
    check!(smp::job_kind_name(smp::JOB_NONE) == "none", "job kind none");
    check!(smp::job_kind_name(smp::JOB_GEMV) == "gemv", "job kind gemv");
    // Ranges for a dispatch: boot CPU + APs, exact cover,
    // empty ranges for surplus workers refused by planner.
    let plan = smp::plan_dispatch(1000, 4).expect("plan 1000/4");
    check!(plan.workers == 4 && plan.ranges[0] == (0, 250)
           && plan.ranges[3] == (750, 1000), format!("plan {plan:?}"));
    check!(smp::plan_dispatch(0, 4).is_none(), "plan rows 0 refused");
    check!(smp::plan_dispatch(100, 0).is_none(), "plan workers 0 refused");
    let plan = smp::plan_dispatch(3, 8).expect("plan 3/8");
    check!(plan.workers == 3, "plan caps workers at rows");
    let plan = smp::plan_dispatch(1000, 99).expect("plan clamp");
    check!(plan.workers <= smp::MAX_CPUS, "plan clamps to MAX_CPUS");
    for rows in [1usize, 2, 3, 7, 8, 9, 63, 64, 65, 896, 151_936] {
        for workers in [1usize, 2, 4, 6, 8, 16] {
            let p = smp::plan_dispatch(rows, workers).expect("plan sweep");
            let mut end = 0usize;
            for i in 0..p.workers {
                check!(p.ranges[i].0 == end && p.ranges[i].1 > p.ranges[i].0,
                       "plan sweep order/nonempty");
                end = p.ranges[i].1;
            }
            check!(end == rows, "plan sweep cover");
            // Formula-identical to the GEMV partition, so a
            // pooled GEMV splits rows exactly as slice 1
            // proved bit-identical.
            for i in 0..p.workers {
                let r = gemv_row_partition(rows, p.workers, i);
                check!(p.ranges[i] == (r.start, r.end),
                       "plan == gemv partition");
            }
        }
    }

    println!("dma_smp_slice_c_host_test: {} checks PASS",
             unsafe { CHECKS });
}
