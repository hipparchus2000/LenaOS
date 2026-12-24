//! Host test for the VT-d runtime slice (1.1, mirrored=no):
//! runtime map/unmap invalidation planner (QI descriptor +
//! register encodings, ordering, generations, bounded
//! queue), Aw48 address-width planner + generic builder,
//! and multi-bus/multi-DRHD assignment.
//!
//! Standalone, no cargo / no kernel build:
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/vtd_runtime_host_test.rs -o /tmp/vtd_runtime
//!   /tmp/vtd_runtime
//!
//! Jeff boundary method: limit-1/limit/limit+1 around
//! Aw30/39/48/57 limits, level/index edges, pool
//! exhaustion at needed-1/needed/needed+1, queue capacity
//! edges, DID/ND edges, AM/MAMV edges, seeded random
//! mappings vs an independent model (Aw48 builder and
//! Aw39-vs-SlBuilder equivalence), malformed DMAR tables.

// Sibling modules at the crate root, mirroring the
// kernel's process::{isolation, vtd_runtime} shape
// (vtd_runtime reaches isolation via super::).
#[path = "../kernel/src/common/process/isolation.rs"]
mod isolation;
#[path = "../kernel/src/common/process/vtd_runtime.rs"]
mod vtd_runtime;
use isolation::*;
use vtd_runtime::*;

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
    (0..n).map(|i| SlFrame::new(base + (i as u64) * 0x1000)).collect()
}

fn caps_qi() -> InvalCaps {
    InvalCaps {
        queued: true, psi: true, mamv: 9,
        drain_read: true, drain_write: true, nd: 6,
    }
}

/// Build a DMAR table from (segment, base, include_all,
/// scopes) where a scope is (kind, start_bus, path).
fn dmar_table(
    units: &[(u16, u64, bool, &[(u8, u8, &[(u8, u8)])])],
) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    for (segment, base, include_all, scopes) in units {
        let mut unit: Vec<u8> = Vec::new();
        unit.extend_from_slice(&0u16.to_le_bytes()); // type DRHD
        unit.extend_from_slice(&0u16.to_le_bytes()); // len, patched
        unit.push(if *include_all { 1 } else { 0 });
        unit.push(0);
        unit.extend_from_slice(&segment.to_le_bytes());
        unit.extend_from_slice(&base.to_le_bytes());
        for (kind, start_bus, path) in *scopes {
            unit.push(*kind);
            unit.push((6 + path.len() * 2) as u8);
            unit.extend_from_slice(&0u16.to_le_bytes());
            unit.push(0); // enumeration id
            unit.push(*start_bus);
            for (dev, func) in *path {
                unit.push(*dev);
                unit.push(*func);
            }
        }
        let len = unit.len() as u16;
        unit[2..4].copy_from_slice(&len.to_le_bytes());
        body.extend_from_slice(&unit);
    }
    let mut table = vec![0u8; 48];
    table[0..4].copy_from_slice(b"DMAR");
    let total = (48 + body.len()) as u32;
    table[4..8].copy_from_slice(&total.to_le_bytes());
    table[36] = 47; // host address width - 1 = 48
    table.extend_from_slice(&body);
    table
}

fn main() {
    // ---------- selftest wired into process::init ----------
    let (checks, passed) = selftest();
    check!(checks == passed && checks >= 20,
           format!("selftest {passed}/{checks}"));

    // ---------- Aw planner: levels / limits / indices ----------
    for (aw, bits, levels) in [
        (VtdAddressWidth::Aw30, 30, 2),
        (VtdAddressWidth::Aw39, 39, 3),
        (VtdAddressWidth::Aw48, 48, 4),
        (VtdAddressWidth::Aw57, 57, 5),
    ] {
        let p = aw_plan(aw);
        check!(p.bits == bits && p.levels == levels
               && p.limit == (1u64 << bits)
               && p.top_shift == 12 + 9 * (levels - 1),
               format!("aw plan {aw:?}"));
        // Last page: every index 511. First page: every 0.
        let (idx, n) = aw_indices(aw, p.limit - 4096).unwrap();
        check!(n == levels && idx[..n as usize].iter().all(|&i| i == 511),
               "last page indices 511");
        let (idx, _) = aw_indices(aw, 0).unwrap();
        check!(idx.iter().all(|&i| i == 0), "first page indices 0");
        check!(aw_indices(aw, p.limit).is_none(), "limit itself refused");
        check!(aw_index(aw, 0, 0).is_none(), "level 0 refused");
        check!(aw_index(aw, 0, levels + 1).is_none(), "level above top refused");
        check!(aw_index(aw, 0, levels) == Some(0), "top level ok");
        // Range validation at the limit.
        check!(aw_validate_range(aw, p.limit - 4096, 1, 0)
               == Ok(p.limit), "last page range ok");
        check!(aw_validate_range(aw, p.limit - 4096, 2, 0).is_err(),
               "crossing limit refused");
        check!(aw_validate_range(aw, p.limit, 1, 0).is_err(),
               "at limit refused");
        check!(aw_validate_range(aw, 0x1001, 1, 0)
               == Err(AwError::Unaligned), "unaligned refused");
        check!(aw_validate_range(aw, 0, 0, 0)
               == Err(AwError::ZeroPages), "zero pages refused");
        check!(aw_validate_range(aw, 0, MAX_RUNTIME_MAP_PAGES + 1, 0)
               == Err(AwError::TooManyPages), "oversized refused");
        check!(aw_validate_range(aw, 0, u64::MAX, 0).is_err(),
               "pages overflow refused");
    }
    // Index spot values at Aw48: 1 TiB = top index 2.
    check!(aw_index(VtdAddressWidth::Aw48, 1u64 << 40, 4) == Some(2),
           "aw48 top index 1TiB");
    check!(aw_index(VtdAddressWidth::Aw48, 1u64 << 40, 3) == Some(0),
           "aw48 pdpt index 1TiB");
    check!(aw_index(VtdAddressWidth::Aw48, 511u64 << 39, 4) == Some(511),
           "aw48 top index 511");
    check!(aw_index(VtdAddressWidth::Aw39, 511u64 << 30, 3) == Some(511),
           "aw39 top index 511");

    // CAP selection boundaries.
    let cap39 = (1u64 << 9) | (38u64 << 16); // SAGAW39, MGAW39
    check!(plan_aw_for_cap(cap39, 1).map(|p| p.bits) == Some(39), "cap39 small");
    check!(plan_aw_for_cap(cap39, 1u64 << 39).map(|p| p.bits) == Some(39),
           "cap39 exactly limit");
    check!(plan_aw_for_cap(cap39, (1u64 << 39) + 1).is_none(),
           "cap39 beyond limit none");
    let cap48 = (1u64 << 9) | (1u64 << 10) | (47u64 << 16);
    check!(plan_aw_for_cap(cap48, (1u64 << 39) + 4096).map(|p| p.bits)
           == Some(48), "cap48 picks 48 when needed");
    check!(plan_aw_for_cap(cap48, 4096).map(|p| p.bits) == Some(39),
           "cap48 still prefers 39 when it covers");
    // SAGAW48 but MGAW39: fail closed, do not pick 48.
    let cap_bad = (1u64 << 10) | (38u64 << 16);
    check!(plan_aw_for_cap(cap_bad, 1u64 << 40).is_none(),
           "sagaw48/mgaw39 refused");
    check!(plan_aw_for_cap(0, 4096).is_none(), "cap 0 none");
    check!(plan_aw_for_cap(cap48, 0).is_none(), "needed 0 none");
    let cap57 = (1u64 << 11) | (56u64 << 16);
    check!(plan_aw_for_cap(cap57, 1u64 << 56).map(|p| p.bits) == Some(57),
           "cap57 picks 57");
    // Aw30 never selected even if SAGAW bit0 set.
    let cap30 = (1u64 << 8) | (29u64 << 16);
    check!(plan_aw_for_cap(cap30, 4096).is_none(), "aw30 never selected");

    // ---------- Aw48 builder ----------
    // Fresh map above 2^39 needs top+PDPT+PD+PT = 4 frames.
    for (n, ok) in [(3usize, false), (4, true), (5, true)] {
        let mut pool = frames(n, 0x10_0000);
        let mut b = SlBuilderAw::new(&mut pool, VtdAddressWidth::Aw48).unwrap();
        let r = b.map_range(1u64 << 40, 0x80_0000, 1, true);
        check!(r.is_ok() == ok, format!("aw48 pool {n} ok={ok}"));
        if !ok {
            check!(b.translate(1u64 << 40, false).is_none(),
                   "aw48 failed map no leaf");
            check!(b.frames_used() == 1, "aw48 failed map atomic");
        } else {
            check!(b.translate(1u64 << 40, true) == Some(0x80_0000),
                   "aw48 mapped");
            check!(b.translate((1u64 << 40) + 0xABC, true)
                   == Some(0x80_0ABC), "aw48 offset");
            check!(b.translate(0x80_0000, true).is_none(),
                   "aw48 identity absent");
        }
    }
    // Boundaries at the Aw48 limit.
    let mut pool = frames(16, 0x20_0000);
    let mut b = SlBuilderAw::new(&mut pool, VtdAddressWidth::Aw48).unwrap();
    check!(b.map_range((1u64 << 48) - 4096, 0x80_0000, 1, true).is_ok(),
           "aw48 last page");
    check!(b.translate((1u64 << 48) - 4096, true) == Some(0x80_0000),
           "aw48 last page translate");
    check!(b.map_range(1u64 << 48, 0x80_0000, 1, true).is_err(),
           "aw48 at limit refused");
    check!(b.map_range((1u64 << 48) - 4096, 0x80_0000, 2, true).is_err(),
           "aw48 crossing refused");
    check!(b.map_range(0x1001, 0x80_0000, 1, true).is_err(), "aw48 unaligned");
    check!(b.map_range(0x1_0000, 0, 1, true).is_err(), "aw48 phys zero");
    check!(b.map_range(0x1_0000, 0x80_0000, 0, true).is_err(), "aw48 zero pages");
    // Read-only leaf refuses write at every level check.
    b.map_range(0x2_0000, 0x81_0000, 1, false).unwrap();
    check!(b.translate(0x2_0000, false) == Some(0x81_0000), "aw48 ro read");
    check!(b.translate(0x2_0000, true).is_none(), "aw48 ro write faults");
    check!(b.top_phys() == 0x20_0000 && b.aw() == VtdAddressWidth::Aw48
           && b.plan().levels == 4, "aw48 builder accessors");
    check!(b.unmap_range(0x2_0000, 1) == 1, "aw48 unmap");
    check!(b.unmap_range(0x2_0000, 1) == 0, "aw48 double unmap");
    check!(SlBuilderAw::new(&mut [], VtdAddressWidth::Aw48).is_none(),
           "aw48 empty pool refused");
    let mut dup = vec![SlFrame::new(0x30_0000), SlFrame::new(0x30_0000)];
    check!(SlBuilderAw::new(&mut dup, VtdAddressWidth::Aw48).is_none(),
           "aw48 duplicate frame phys refused");

    // 1 GiB identity leaf split (Aw48): mapping one page
    // inside it preserves identity for the rest of the GiB,
    // via a PD of 2 MiB leaves + one PT.
    let mut pool = frames(8, 0x40_0000);
    // pool[1] = PDPT for top index 0: entry 4 = 1 GiB leaf
    // at 4 GiB identity.
    pool[1].entries[4] = (4u64 << 30) | (1 << 7) | 0b11;
    let pdpt_phys = pool[1].phys;
    let mut b = SlBuilderAw::with_used(&mut pool, 2, VtdAddressWidth::Aw48)
        .unwrap();
    b.set_top_entry(0, pdpt_phys).unwrap();
    check!(b.translate(0x1_0000_0000, true) == Some(0x1_0000_0000),
           "1g leaf identity");
    check!(b.translate(0x1_3FFF_F000, true) == Some(0x1_3FFF_F000),
           "1g leaf last page");
    b.map_range(0x1_0000_0000, 0x80_0000, 2, true).unwrap();
    check!(b.translate(0x1_0000_0000, true) == Some(0x80_0000), "1g split p0");
    check!(b.translate(0x1_0000_2000, true) == Some(0x1_0000_2000),
           "1g split preserves p2");
    check!(b.translate(0x1_0020_0000, true) == Some(0x1_0020_0000),
           "1g split preserves next 2m");
    check!(b.translate(0x1_3FFF_F000, true) == Some(0x1_3FFF_F000),
           "1g split preserves last page");
    check!(b.frames_used() == 4, "1g split used pd+pt");
    // Unmap never clears a large leaf.
    check!(b.unmap_range(0x1_0020_0000, 1) == 0, "unmap 2m leaf refused");

    // External table: top entry points outside the pool.
    let mut pool = frames(4, 0x50_0000);
    let mut b = SlBuilderAw::new(&mut pool, VtdAddressWidth::Aw48).unwrap();
    b.set_top_entry(0, 0x60_0000).unwrap();
    check!(b.translate(0x1000, false).is_none(), "external translate none");
    check!(b.map_range(0x1000, 0x80_0000, 1, true)
           == Err(AwSlError::ExternalTable), "external map refused");

    // Aw39 equivalence with isolation SlBuilder (seeded).
    let mut seed = 0x9E37_79B9u32;
    let mut rnd = move || {
        seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5; seed
    };
    let mut pool_a = frames(256, 0x70_0000);
    let mut pool_b = frames(256, 0x70_0000);
    let mut old = SlBuilder::new(&mut pool_a).unwrap();
    let mut new = SlBuilderAw::new(&mut pool_b, VtdAddressWidth::Aw39).unwrap();
    let mut model: Vec<(u64, u64, bool)> = Vec::new();
    for round in 0..200u64 {
        let iova = 0x1_0000_0000 + round * 0x1_0000 + ((rnd() % 8) as u64) * 0x1000;
        let phys = 0x100_0000 + ((rnd() % 0x8000) as u64) * 0x1000;
        let write = rnd() % 2 == 0;
        if model.iter().any(|m| m.0 == iova) { continue; }
        old.map_range(iova, phys, 1, write).unwrap();
        new.map_range(iova, phys, 1, write).unwrap();
        model.push((iova, phys, write));
    }
    check!(old.frames_used() == new.frames_used(),
           "aw39 frames_used equivalence");
    for (iova, phys, write) in &model {
        check!(new.translate(*iova, false) == Some(*phys), "aw39 model read");
        check!(new.translate(*iova, true) == old.translate(*iova, true),
               "aw39 write equivalence");
        if !write {
            check!(new.translate(*iova, true).is_none(), "aw39 ro write");
        }
    }

    // Aw48 seeded random vs model, IOVAs above 2^39.
    let mut pool = frames(512, 0x80_0000);
    let mut b = SlBuilderAw::new(&mut pool, VtdAddressWidth::Aw48).unwrap();
    let mut model: Vec<(u64, u64, bool)> = Vec::new();
    for round in 0..200u64 {
        let iova = (1u64 << 40) + round * 0x10_0000
            + ((rnd() % 16) as u64) * 0x1000;
        let phys = 0x100_0000 + ((rnd() % 0x8000) as u64) * 0x1000;
        let write = rnd() % 2 == 0;
        if model.iter().any(|m| m.0 == iova) { continue; }
        b.map_range(iova, phys, 1, write).unwrap();
        model.push((iova, phys, write));
    }
    for (iova, phys, write) in &model {
        check!(b.translate(*iova + 0x55, *write) == Some(phys + 0x55),
               "aw48 random model");
    }
    for round in 0..50u64 {
        check!(b.translate((1u64 << 44) + round * 0x10_0000, false).is_none(),
               "aw48 hole faults");
    }

    // ---------- Descriptor encodings (spec layouts) ----------
    let caps = caps_qi();
    check!(qi_context_global().lo == 1 | (1 << 4), "qi ctx global");
    check!(qi_context_domain(&caps, 0x1234).unwrap().lo
           == 1 | (2 << 4) | (0x1234 << 16), "qi ctx domain");
    check!(qi_context_domain(&caps, 0).is_err(), "qi ctx did 0 refused");
    check!(qi_context_device(0x0018, 0).unwrap().lo
           == 1 | (3 << 4) | (0x18 << 32), "qi ctx device");
    check!(qi_context_device(0x0018, 3).unwrap().lo
           == 1 | (3 << 4) | (0x18 << 32) | (3u64 << 48), "qi ctx device fm3");
    check!(qi_context_device(0x0018, 4).is_err(), "qi ctx fm4 refused");
    check!(qi_iotlb_global(&caps).lo
           == 2 | (1 << 4) | (1 << 6) | (1 << 7), "qi iotlb global drains");
    let nodrain = InvalCaps { drain_read: false, drain_write: false, ..caps };
    check!(qi_iotlb_global(&nodrain).lo == 2 | (1 << 4),
           "qi iotlb no drain bits without cap");
    check!(qi_iotlb_domain(&caps, 7).unwrap().lo
           == 2 | (2 << 4) | (1 << 6) | (1 << 7) | (7 << 16), "qi iotlb domain");
    let page = qi_iotlb_page(&caps, 7, 0x2_0000, 4, true).unwrap();
    check!(page.lo == 2 | (3 << 4) | (1 << 6) | (1 << 7) | (7 << 16)
           && page.hi == 0x2_0000 | (1 << 6) | 4, "qi iotlb page am4 ih");
    check!(qi_iotlb_page(&caps, 7, 0x2_1000, 4, false).is_err(),
           "qi page misaligned for am refused");
    check!(qi_iotlb_page(&caps, 7, 0, 9, false).is_ok(), "am == mamv ok");
    check!(qi_iotlb_page(&caps, 7, 0, 10, false).is_err(), "am > mamv refused");
    let nopsi = InvalCaps { psi: false, ..caps };
    check!(qi_iotlb_page(&nopsi, 7, 0, 0, false).is_err(),
           "page desc without PSI refused");
    check!(qi_wait(0x20_0004, 0xDEAD).unwrap().lo
           == 5 | (1 << 5) | (1 << 6) | (0xDEADu64 << 32), "qi wait");
    check!(qi_wait(0x20_0002, 1).is_err(), "wait status misaligned refused");
    check!(qi_wait(0, 1).is_err(), "wait status zero refused");
    // ND limits: ND=0 -> 16 domains, DID 15 ok, 16 refused.
    let caps_nd0 = InvalCaps { nd: 0, ..caps };
    check!(caps_nd0.max_did() == 15, "nd0 max did 15");
    check!(qi_context_domain(&caps_nd0, 15).is_ok(), "nd0 did15 ok");
    check!(qi_context_domain(&caps_nd0, 16).is_err(), "nd0 did16 refused");
    check!(InvalCaps { nd: 7, ..caps }.valid() == false, "nd7 invalid");
    check!(qi_context_domain(&InvalCaps { nd: 7, ..caps }, 1).is_err(),
           "nd7 caps refused");
    // CAP/ECAP decode.
    let cap = (1u64 << 39) | (9u64 << 48) | (1u64 << 54) | (1u64 << 55) | 6;
    let decoded = InvalCaps::from_cap_ecap(cap, 1 << 1);
    check!(decoded.queued && decoded.psi && decoded.mamv == 9
           && decoded.drain_read && decoded.drain_write && decoded.nd == 6,
           "cap/ecap decode");
    check!(!InvalCaps::from_cap_ecap(cap, 0).queued, "ecap qis clear");
    // Register encodings.
    check!(ccmd_global() == (1u64 << 63) | (1u64 << 61), "ccmd global");
    check!(ccmd_domain(&caps, 4).unwrap()
           == (1u64 << 63) | (2u64 << 61) | 4, "ccmd domain");
    check!(ccmd_device(0x18, 2, 4).unwrap()
           == (1u64 << 63) | (3u64 << 61) | (2u64 << 32) | (0x18 << 16) | 4,
           "ccmd device");
    let (iva, reg) = iotlb_regs(&caps, 3, 4, 0x2_0000, 4, true).unwrap();
    check!(iva == 0x2_0000 | (1 << 6) | 4
           && reg == (1u64 << 63) | (3u64 << 60) | (1u64 << 49)
               | (1u64 << 48) | (4u64 << 32), "iotlb regs page");
    let (iva, reg) = iotlb_regs(&caps, 1, 0, 0, 0, false).unwrap();
    check!(iva == 0 && reg >> 60 == 0b1000 | 1, "iotlb regs global");
    check!(ecap_iotlb_offset(0x123 << 8) == 0x123 << 4, "ecap iotlb offset");
    // IQA / capacity / IQT / ring.
    check!(iqa_value(0x30_0000, 0, false) == Some(0x30_0000), "iqa qs0");
    check!(iqa_value(0x30_0000, 2, true) == Some(0x30_0000 | 2 | (1 << 11)),
           "iqa dw256");
    check!(iqa_value(0x30_0001, 0, false).is_none(), "iqa unaligned refused");
    check!(iqa_value(0x30_0000, 8, false).is_none(), "iqa qs8 refused");
    check!(iq_capacity(0, false) == Some(256), "iq cap qs0");
    check!(iq_capacity(0, true) == Some(128), "iq cap qs0 dw256");
    check!(iq_capacity(7, false) == Some(32768), "iq cap qs7");
    check!(iqt_value(3, false) == 48 && iqt_value(3, true) == 96, "iqt value");
    check!(ring_reserve(256, 0, 0, 255) == Some((0, 255)), "ring fill-1");
    check!(ring_reserve(256, 0, 0, 256).is_none(), "ring full refused");
    check!(ring_reserve(256, 10, 5, 250).is_none(), "ring wrap full refused");
    check!(ring_reserve(256, 10, 5, 4) == Some((5, 9)), "ring wrap ok");
    check!(ring_reserve(256, 10, 5, 5).is_none(), "ring wrap one-empty refused");
    check!(ring_reserve(1, 0, 0, 1).is_none(), "ring capacity 1 refused");
    check!(ring_reserve(256, 0, 0, 0).is_none(), "ring count 0 refused");

    // Range decomposition.
    let mut chunks = [(0u64, 0u8); MAX_PAGE_DESCS];
    check!(decompose_range(0x1_0000, 1, 9, &mut chunks) == Some(1)
           && chunks[0] == (0x1_0000, 0), "decompose 1 page");
    check!(decompose_range(0x0, 16, 9, &mut chunks) == Some(1)
           && chunks[0] == (0, 4), "decompose 16 aligned");
    let n = decompose_range(0x1000, 15, 9, &mut chunks).unwrap();
    let total: u64 = chunks[..n].iter().map(|c| 1u64 << c.1).sum();
    check!(total == 15, "decompose covers 15");
    for i in 0..n {
        let (addr, am) = chunks[i];
        check!(addr & ((1u64 << (12 + am as u32)) - 1) == 0,
               "decompose chunk aligned");
        if i > 0 {
            let (pa, pam) = chunks[i - 1];
            check!(pa + (1u64 << (12 + pam as u32)) == addr,
                   "decompose chunks contiguous");
        }
    }
    check!(decompose_range(0, 1 << 16, 4, &mut chunks).is_none(),
           "decompose mamv cap -> domain fallback");
    check!(decompose_range(0x1001, 1, 9, &mut chunks).is_none(),
           "decompose unaligned none");
    check!(decompose_range(0, 0, 9, &mut chunks).is_none(),
           "decompose zero none");

    // ---------- Planner: order, generation, queue ----------
    let mut planner = InvalidationPlanner::new(caps, 0x20_0000, 8);
    check!(planner.mode() == PlanMode::Queued, "planner queued mode");
    check!(planner.register_domain(4, 1).is_ok(), "register did4");
    check!(planner.register_domain(4, 1).is_err(), "re-register live refused");
    check!(planner.register_domain(0, 1).is_err(), "register did0 refused");
    check!(planner.register_domain(5, 0).is_err(), "register gen0 refused");
    // Unmap 1 page: [iotlb page, wait], steps clear->inv->wait->reuse.
    let plan = planner.plan_change(
        ChangeKind::Unmap, 4, 1, VtdAddressWidth::Aw48,
        1u64 << 40, 1, true).unwrap();
    check!(plan.desc_count == 2 && plan.page_selective, "unmap plan shape");
    check!(plan.descs[0].kind == DescKind::Iotlb
           && plan.descs[1].kind == DescKind::Wait, "unmap desc order");
    check!(plan.steps[..plan.step_count] == [
        PlanStep::ClearLeaves, PlanStep::InvalidateIotlb,
        PlanStep::WaitComplete, PlanStep::ReuseAllowed], "unmap steps");
    check!(plan.domain_generation == 1 && plan.did == 4, "plan domain fields");
    check!(plan.expected_status == plan.generation as u32
           && plan.expected_status != 0, "wait status = generation");
    // Map: publish only after wait.
    let plan2 = planner.plan_change(
        ChangeKind::Map, 4, 1, VtdAddressWidth::Aw39,
        0x1_0000_0000, 16, false).unwrap();
    check!(plan2.generation == plan.generation + 1, "generation monotonic");
    check!(plan2.steps[plan2.step_count - 1] == PlanStep::PublishToDevice,
           "map publishes last");
    check!(plan2.descs[0].hi & (1 << 6) == 0, "leaf_only=false clears IH");
    // Large range decomposes past the page-desc cap -> domain.
    let plan3 = planner.plan_change(
        ChangeKind::Unmap, 4, 1, VtdAddressWidth::Aw39,
        0x1_0000_1000, 0x8000, false).unwrap();
    check!(!plan3.page_selective && plan3.desc_count == 2,
           "large unmap domain-selective");
    check!((plan3.descs[0].lo >> 4) & 3 == 2, "domain granularity bits");
    // Stale / unknown generation refused.
    check!(planner.plan_change(ChangeKind::Unmap, 4, 2,
           VtdAddressWidth::Aw39, 0x1000, 1, false).is_err(),
           "stale generation refused");
    check!(planner.plan_change(ChangeKind::Unmap, 9, 1,
           VtdAddressWidth::Aw39, 0x1000, 1, false).is_err(),
           "unknown domain refused");
    // Range beyond width refused (Aw39 plan for Aw48 iova).
    check!(planner.plan_change(ChangeKind::Map, 4, 1,
           VtdAddressWidth::Aw39, 1u64 << 40, 1, false).is_err(),
           "range beyond aw39 refused");
    // Queue: capacity 8 descs; enqueue until full, refuse, complete in order.
    let mut qplanner = InvalidationPlanner::new(caps, 0x20_0000, 4);
    qplanner.register_domain(4, 1).unwrap();
    let a = qplanner.plan_change(ChangeKind::Unmap, 4, 1,
        VtdAddressWidth::Aw39, 0x1000, 1, true).unwrap();
    let b = qplanner.plan_change(ChangeKind::Unmap, 4, 1,
        VtdAddressWidth::Aw39, 0x2000, 1, true).unwrap();
    let c = qplanner.plan_change(ChangeKind::Unmap, 4, 1,
        VtdAddressWidth::Aw39, 0x3000, 1, true).unwrap();
    check!(qplanner.queue.enqueue(&a).is_ok(), "queue enqueue a");
    check!(qplanner.queue.enqueue(&b).is_ok(), "queue enqueue b fills");
    check!(qplanner.queue.enqueue(&c).is_err(), "queue full refuses, no drop");
    check!(qplanner.queue.used_descs() == 4
           && qplanner.queue.queued_plans() == 2, "queue used descs/plans");
    check!(qplanner.queue.complete(b.generation).is_err(),
           "out-of-order complete refused");
    check!(qplanner.queue.complete(a.generation) == Ok(4), "complete head");
    check!(qplanner.queue.enqueue(&c).is_ok(), "enqueue after drain");
    check!(qplanner.queue.complete(b.generation) == Ok(4), "complete b");
    check!(qplanner.queue.complete(c.generation) == Ok(4), "complete c");
    check!(qplanner.queue.complete(c.generation).is_err(),
           "double complete refused");
    let plan = planner.plan_change(
        ChangeKind::PermissionDowngrade, 4, 1, VtdAddressWidth::Aw39,
        0x1_0000_0000, 1, true).unwrap();
    check!(plan.steps[0] == PlanStep::ClearLeaves
           && plan.steps[plan.step_count - 1] == PlanStep::ReuseAllowed,
           "downgrade steps like unmap");
    // Context change order: context, iotlb old, iotlb new, wait.
    let mut planner = InvalidationPlanner::new(caps, 0x20_0000, 64);
    planner.register_domain(4, 1).unwrap();
    planner.register_domain(5, 1).unwrap();
    let plan = planner.plan_context_change(0x18, 0, 4, 1, 5, 1).unwrap();
    check!(plan.desc_count == 4, "ctx change desc count");
    check!(plan.descs[0].kind == DescKind::Context
           && plan.descs[1].kind == DescKind::Iotlb
           && plan.descs[2].kind == DescKind::Iotlb
           && plan.descs[3].kind == DescKind::Wait, "ctx change order");
    check!((plan.descs[1].lo >> 16) & 0xFFFF == 4
           && (plan.descs[2].lo >> 16) & 0xFFFF == 5, "ctx change dids");
    let plan = planner.plan_context_change(0x18, 0, 4, 1, 4, 1).unwrap();
    check!(plan.desc_count == 3, "ctx change same did one iotlb");
    check!(planner.plan_context_change(0x18, 0, 4, 1, 4, 2).is_err(),
           "ctx change same did stale generation refused");
    check!(planner.plan_context_change(0x18, 4, 4, 1, 5, 1).is_err(),
           "ctx change fm4 refused");
    // Teardown unregisters; re-register needs newer generation.
    let plan = planner.plan_teardown(4, 1).unwrap();
    check!(plan.descs[0].kind == DescKind::Context
           && plan.descs[1].kind == DescKind::Iotlb, "teardown order");
    check!(planner.plan_change(ChangeKind::Map, 4, 1,
           VtdAddressWidth::Aw39, 0x1000, 1, false).is_err(),
           "plan after teardown refused");
    check!(planner.register_domain(4, 1).is_err(),
           "re-register same generation refused");
    check!(planner.register_domain(4, 2).is_ok(),
           "re-register newer generation ok");
    // Global plan.
    let plan = planner.plan_global().unwrap();
    check!(plan.desc_count == 3
           && plan.descs[0].lo == qi_context_global().lo
           && plan.descs[1].lo == qi_iotlb_global(&caps).lo
           && plan.descs[2].kind == DescKind::Wait, "global plan");
    // Register mode: no QI, and QI-but-no-status-word.
    for (c, status) in [(InvalCaps { queued: false, ..caps }, 0x20_0000),
                        (caps, 0)] {
        let mut planner = InvalidationPlanner::new(c, status, 64);
        check!(planner.mode() == PlanMode::Register, "register mode selected");
        planner.register_domain(4, 1).unwrap();
        let plan = planner.plan_change(ChangeKind::Unmap, 4, 1,
            VtdAddressWidth::Aw39, 0x1_0000, 1, true).unwrap();
        check!(plan.desc_count == 0 && plan.reg_count == 1, "register plan shape");
        match plan.reg_steps[0] {
            RegStep::IvaIotlb { iva, iotlb } => {
                check!(iva == 0x1_0000 | (1 << 6), "register iva");
                check!(iotlb >> 60 == 0b1011, "register iotlb page gran");
            }
            _ => check!(false, "register step kind"),
        }
        check!(planner.queue.enqueue(&plan).is_err(),
               "register plan not queueable");
        let plan = planner.plan_global().unwrap();
        check!(plan.reg_count == 2, "register global steps");
        match plan.reg_steps[0] {
            RegStep::Ccmd(v) => check!(v == ccmd_global(), "register ccmd first"),
            _ => check!(false, "register global ccmd kind"),
        }
    }
    // No PSI: page range falls back to domain-selective.
    let mut planner = InvalidationPlanner::new(
        InvalCaps { psi: false, ..caps }, 0x20_0000, 64);
    planner.register_domain(4, 1).unwrap();
    let plan = planner.plan_change(ChangeKind::Unmap, 4, 1,
        VtdAddressWidth::Aw39, 0x1000, 1, true).unwrap();
    check!(!plan.page_selective && (plan.descs[0].lo >> 4) & 3 == 2,
           "no PSI domain fallback");

    // ---------- DMAR parse + multi-DRHD assignment ----------
    // Unit 0: include_all segment 0. Unit 1: endpoint scope
    // for 02.0 on bus 0 + bridge scope 01.0 (devices behind
    // it). Unit 2: segment 1 endpoint 03.0 bus 5.
    let table = dmar_table(&[
        (0, 0xFED9_0000, true, &[]),
        (0, 0xFED9_1000, false, &[
            (1, 0, &[(2, 0)]),
            (2, 0, &[(1, 0)]),
        ]),
        (1, 0xFED9_2000, false, &[
            (1, 5, &[(3, 0)]),
        ]),
    ]);
    let mut units = [DrhdUnit::EMPTY; MAX_DRHD_UNITS];
    let info = parse_dmar_units(&table, &mut units).unwrap();
    check!(info.unit_count == 3 && info.host_address_width == 48,
           "dmar parse units");
    check!(units[0].include_all && !units[1].include_all
           && units[1].scope_count == 2, "dmar parse scopes");
    check!(units[2].segment == 1 && units[2].scopes[0].start_bus == 5,
           "dmar parse segment/bus");
    // Devices: 02.0 scope->1, 03.0 seg0 include_all->0,
    // behind bridge 01.0 on bus 7 ->1, seg1 bus5 03.0 ->2.
    let behind = {
        let mut d = PciDeviceRef::root(0, 7, 0x00);
        d.path[0] = (0, 1, 0);
        d.path[1] = (7, 0, 0);
        d.path_len = 2;
        d
    };
    let devices = [
        PciDeviceRef::root(0, 0, 0x10),
        PciDeviceRef::root(0, 0, 0x18),
        behind,
        PciDeviceRef::root(1, 5, 0x18),
    ];
    let mut out = [DeviceAssignment::EMPTY; MAX_RUNTIME_DEVICES];
    let summary = assign_devices(&units[..3], &devices, &mut out).unwrap();
    check!(summary.assigned == 4 && summary.via_scope == 3
           && summary.via_include_all == 1, "assign summary counts");
    check!(out[0].unit_index == 1 && out[1].unit_index == 0
           && out[2].unit_index == 1 && out[3].unit_index == 2,
           "assign unit indices");
    check!(summary.units_used == 3, "assign units used");
    // (unit,bus): (1,0) (0,0) (1,7) (2,5) = 4 context tables.
    check!(summary.context_tables == 4, "assign context tables");
    check!(summary.devices_per_unit[..3] == [1, 2, 1], "devices per unit");
    let mut rows = [ContextTablePlan::EMPTY; MAX_RUNTIME_DEVICES];
    let n = plan_context_tables(&out[..4], &mut rows);
    check!(n == 4 && rows[0].unit_index == 0 && rows[3].unit_index == 2,
           "context table plan sorted");
    // DIDs per unit: unit1 devices get 4,5; unit0 gets 4; unit2 gets 4.
    let mut dids = [0u16; MAX_RUNTIME_DEVICES];
    plan_dids(&out[..4], 4, &[15, 15, 15], &mut dids).unwrap();
    check!(dids[..4] == [4, 4, 5, 4], format!("per-unit dids {:?}", &dids[..4]));
    check!(plan_dids(&out[..4], 15, &[15, 15, 15], &mut dids).is_err(),
           "did overflow on unit1 refused");
    check!(plan_dids(&out[..4], 0, &[15, 15, 15], &mut dids).is_err(),
           "first did 0 refused");
    check!(plan_dids(&out[..4], 4, &[15], &mut dids).is_err(),
           "missing unit caps refused");
    // DID 0xFFFF boundary: one device ok, second on same
    // unit exhausted (not a saturating reuse of 0xFFFF).
    let two_same_unit = [out[0], out[2]]; // both unit 1
    check!(plan_dids(&two_same_unit[..1], 0xFFFF, &[0xFFFF, 0xFFFF],
           &mut dids).is_ok() && dids[0] == 0xFFFF, "did ffff ok");
    check!(plan_dids(&two_same_unit, 0xFFFF, &[0xFFFF, 0xFFFF],
           &mut dids).is_err(), "did ffff second exhausted");
    // Unassigned: segment 2 device, no unit at all.
    let stray = [PciDeviceRef::root(2, 0, 0x10)];
    check!(matches!(assign_devices(&units[..3], &stray, &mut out),
                    Err(AssignError::Unassigned { segment: 2, .. })),
           "unassigned refused");
    // No include_all: seg0 device outside scopes unassigned.
    check!(assign_devices(&units[1..3], &devices[1..2], &mut out).is_err(),
           "no include_all unassigned");
    // Conflict: two units scope-claim 02.0.
    let table = dmar_table(&[
        (0, 0xFED9_0000, false, &[(1, 0, &[(2, 0)])]),
        (0, 0xFED9_1000, false, &[(1, 0, &[(2, 0)])]),
    ]);
    let mut units2 = [DrhdUnit::EMPTY; MAX_DRHD_UNITS];
    parse_dmar_units(&table, &mut units2).unwrap();
    check!(matches!(
        assign_devices(&units2[..2], &devices[0..1], &mut out),
        Err(AssignError::Conflict { .. })), "scope conflict refused");
    // Duplicate device / bad device path.
    check!(assign_devices(&units[..3], &[devices[0], devices[0]], &mut out)
           == Err(AssignError::DuplicateDevice), "duplicate device refused");
    let mut bad = PciDeviceRef::root(0, 0, 0x10);
    bad.path_len = 0;
    check!(assign_devices(&units[..3], &[bad], &mut out)
           == Err(AssignError::BadDevice), "bad path refused");
    let mut bad = PciDeviceRef::root(0, 0, 0x10);
    bad.bus = 9; // path tail disagrees
    check!(assign_devices(&units[..3], &[bad], &mut out)
           == Err(AssignError::BadDevice), "path tail mismatch refused");
    // IOAPIC scope does not assign a PCI device.
    let table = dmar_table(&[
        (0, 0xFED9_0000, false, &[(3, 0, &[(2, 0)])]),
    ]);
    let mut units3 = [DrhdUnit::EMPTY; MAX_DRHD_UNITS];
    parse_dmar_units(&table, &mut units3).unwrap();
    check!(assign_devices(&units3[..1], &devices[0..1], &mut out).is_err(),
           "ioapic scope does not assign");

    // Malformed DMAR tables.
    let mut out_units = [DrhdUnit::EMPTY; MAX_DRHD_UNITS];
    check!(parse_dmar_units(&[], &mut out_units) == Err(DmarError::TooShort),
           "dmar empty");
    check!(parse_dmar_units(b"DMAR", &mut out_units) == Err(DmarError::TooShort),
           "dmar short");
    let mut t = dmar_table(&[(0, 0xFED9_0000, true, &[])]);
    t[0] = b'X';
    check!(parse_dmar_units(&t, &mut out_units)
           == Err(DmarError::BadSignature), "dmar signature");
    let mut t = dmar_table(&[(0, 0xFED9_0000, true, &[])]);
    t[4..8].copy_from_slice(&10_000u32.to_le_bytes());
    check!(parse_dmar_units(&t, &mut out_units) == Err(DmarError::BadLength),
           "dmar length beyond buffer");
    // Duplicate unit base / duplicate include_all.
    let t = dmar_table(&[
        (0, 0xFED9_0000, false, &[]),
        (0, 0xFED9_0000, false, &[]),
    ]);
    check!(parse_dmar_units(&t, &mut out_units)
           == Err(DmarError::DuplicateUnit), "dmar duplicate unit");
    let t = dmar_table(&[
        (0, 0xFED9_0000, true, &[]),
        (0, 0xFED9_1000, true, &[]),
    ]);
    check!(parse_dmar_units(&t, &mut out_units)
           == Err(DmarError::DuplicateIncludeAll), "dmar duplicate include_all");
    // Same include_all on different segments is fine.
    let t = dmar_table(&[
        (0, 0xFED9_0000, true, &[]),
        (1, 0xFED9_1000, true, &[]),
    ]);
    check!(parse_dmar_units(&t, &mut out_units).is_ok(),
           "include_all per segment ok");
    // Unaligned base, bad scope dev, truncated scope.
    let t = dmar_table(&[(0, 0xFED9_0001, true, &[])]);
    check!(parse_dmar_units(&t, &mut out_units) == Err(DmarError::BadDrhd),
           "dmar unaligned base");
    let t = dmar_table(&[(0, 0xFED9_0000, false, &[(1, 0, &[(32, 0)])])]);
    check!(parse_dmar_units(&t, &mut out_units) == Err(DmarError::BadScope),
           "dmar scope dev 32");
    let mut t = dmar_table(&[(0, 0xFED9_0000, false, &[(1, 0, &[(2, 0)])])]);
    let last = t.len() - 1;
    t.truncate(last);
    // Fix total length to the truncated size: structure len
    // now overruns the table.
    let total = t.len() as u32;
    t[4..8].copy_from_slice(&total.to_le_bytes());
    check!(parse_dmar_units(&t, &mut out_units).is_err(),
           "dmar truncated scope refused");
    // No DRHD at all (header only).
    let mut t = vec![0u8; 48];
    t[0..4].copy_from_slice(b"DMAR");
    t[4..8].copy_from_slice(&48u32.to_le_bytes());
    check!(parse_dmar_units(&t, &mut out_units) == Err(DmarError::NoUnits),
           "dmar no units");
    // Too many units.
    let many: Vec<(u16, u64, bool, &[(u8, u8, &[(u8, u8)])])> = (0..9)
        .map(|i| (0u16, 0xFED9_0000 + (i as u64) * 0x1000, false, &[][..]))
        .collect();
    let t = dmar_table(&many);
    check!(parse_dmar_units(&t, &mut out_units)
           == Err(DmarError::TooManyUnits), "dmar too many units");
    // Random malformed tables never panic and never Ok with
    // a unit_count past capacity.
    for _ in 0..500 {
        let len = 48 + (rnd() % 200) as usize;
        let mut t = vec![0u8; len];
        for byte in t.iter_mut() {
            *byte = (rnd() & 0xFF) as u8;
        }
        t[0..4].copy_from_slice(b"DMAR");
        t[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        if let Ok(info) = parse_dmar_units(&t, &mut out_units) {
            check!(info.unit_count <= MAX_DRHD_UNITS, "random dmar bounded");
        } else {
            check!(true, "random dmar refused");
        }
    }
    // Random planner changes: descriptors always end in a
    // wait, generations strictly increase, queue accounting
    // never exceeds capacity.
    let mut planner = InvalidationPlanner::new(caps, 0x20_0000, 16);
    planner.register_domain(4, 1).unwrap();
    let mut last_gen = 0u64;
    for _ in 0..200 {
        let pages = 1 + (rnd() % 64) as u64;
        let iova = 0x1_0000_0000 + ((rnd() % 0x1000) as u64) * 0x1000;
        let kind = match rnd() % 3 {
            0 => ChangeKind::Map,
            1 => ChangeKind::Unmap,
            _ => ChangeKind::Remap,
        };
        let plan = planner.plan_change(
            kind, 4, 1, VtdAddressWidth::Aw48, iova, pages,
            rnd() % 2 == 0).unwrap();
        check!(plan.generation > last_gen, "random generation monotonic");
        last_gen = plan.generation;
        check!(plan.descs[plan.desc_count - 1].kind == DescKind::Wait,
               "random plan ends in wait");
        check!(plan.desc_count <= MAX_PLAN_DESCS, "random plan bounded");
        if planner.queue.enqueue(&plan).is_ok() {
            check!(planner.queue.used_descs() <= 16, "queue capacity held");
            // Drain immediately to keep the loop going.
            let gen = plan.generation;
            // Complete in order: this plan may not be head if
            // earlier ones queued; drain all by generation
            // order is not tracked here, so just check the
            // queue never grows past capacity (done above)
            // and complete when it is head.
            let _ = planner.queue.complete(gen);
        }
    }

    println!("vtd_runtime_host_test: {} checks PASS", unsafe { CHECKS });
}
