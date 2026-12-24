// LENAOS-LINK: 2541743d-897e-4364-813d-6bafb95838df component=vtd-runtime area=dma mirrored=no
//! VT-d runtime slice (1.1, mirrored=no, unproved): pure
//! planners for the three things slice C explicitly left out
//! (docs/DMA-SMP-SLICE-C.md "DMA limits, plainly"):
//!
//! 1. Runtime map/unmap invalidation: context-cache + IOTLB
//!    descriptor encoding (queued invalidation, QI) with a
//!    register-based (CCMD / IVA+IOTLB) fallback, ordering,
//!    per-domain generations, and a bounded submission queue
//!    that refuses rather than drops.
//! 2. Address-width planning beyond Aw39: Aw48 (and Aw57 /
//!    legacy Aw30 validation) levels, indices, limits, CAP
//!    SAGAW/MGAW selection, and a generic second-level builder
//!    (`SlBuilderAw`) that generalises isolation.rs `SlBuilder`
//!    (Aw39, untouched) to any width without changing it.
//! 3. Multi-bus / multi-DRHD assignment: full DMAR parse (all
//!    DRHD units + device scopes, not just the first unit),
//!    device -> unit assignment with INCLUDE_PCI_ALL fallback
//!    and conflict refusal, per-unit DID allocation, and the
//!    root/context-table plan that follows from it.
//!
//! Everything here is pure logic: no MMIO, no allocation, no
//! arch code. The mechanism (kernel VT-d driver) copies
//! descriptors into the hardware queue / writes the registers
//! the plan names, in the order the plan names, and only
//! reuses a physical page or publishes a mapping to a device
//! after the plan's wait completes. Hardware execution is
//! gated: nothing in this module enables translation, and
//! QEMU/real-hardware evidence for runtime invalidation,
//! Aw48 trees and multi-DRHD assignment does not exist yet.
//!
//! Descriptor/register encodings are the VT-d spec layouts
//! (cross-checked against the Linux intel-iommu definitions):
//! - QI context-cache descriptor (type 1): granularity bits
//!   5:4 (1 global, 2 domain, 3 device), DID bits 31:16,
//!   SID bits 47:32, function mask bits 49:48, high qword 0.
//! - QI IOTLB descriptor (type 2): granularity bits 5:4
//!   (1 global, 2 domain, 3 page), DW bit 6, DR bit 7, DID
//!   bits 31:16; high qword = page address | IH bit 6 |
//!   address mask AM bits 5:0 (range is 2^AM pages).
//! - QI wait descriptor (type 5): IF bit 4 (unused, 0),
//!   SW bit 5, fence FN bit 6, status data bits 63:32;
//!   high qword = status address (4-byte aligned phys).
//! - CCMD register: ICC bit 63, CIRG bits 62:61 (1 global,
//!   2 domain, 3 device), FM bits 33:32, SID bits 31:16,
//!   DID bits 15:0. (isolation.rs already had the domain
//!   form; this module adds device/global + ordering.)
//! - IVA/IOTLB register pair: IVA = address | IH bit 6 |
//!   AM bits 5:0; IOTLB = IVT bit 63, IIRG bits 61:60
//!   (1 global, 2 domain, 3 page), DR bit 49, DW bit 48,
//!   DID bits 47:32. Write IVA first, then IOTLB, poll IVT.
//! - CAP: ND bits 2:0 (domains = 2^(4+2*ND)), SAGAW bits
//!   12:8, MGAW bits 21:16 (+1), PSI bit 39, MAMV bits
//!   53:48, WD bit 54, RD bit 55. ECAP: QIS bit 1,
//!   IOTLB-register offset bits 17:8 (x16).

use super::isolation::{
    vtd_sl_pte, vtd_sl_pte_2m, SlFrame, VtdAddressWidth, CR3_ADDR_MASK,
    SL_MAX_MAP_PAGES,
};

pub const PAGE_BYTES: u64 = 4096;
/// Runtime mappings are window-sized, same cap as SlBuilder.
pub const MAX_RUNTIME_MAP_PAGES: u64 = SL_MAX_MAP_PAGES;

// ----------------------------------------------------------------
// Address-width planner
// ----------------------------------------------------------------

/// Levels per width. Note: isolation.rs
/// `VtdAddressWidth::levels()` says Aw30 = 3; the spec is
/// 30-bit = 2 levels (9+9+12), 39 = 3, 48 = 4, 57 = 5.
/// That helper is not used here (and Aw30 is never selected
/// by `plan_aw_for_cap`: SAGAW bit 0 is reserved in current
/// spec revisions, so Aw30 is validation-only legacy).
pub fn aw_levels(aw: VtdAddressWidth) -> u32 {
    match aw {
        VtdAddressWidth::Aw30 => 2,
        VtdAddressWidth::Aw39 => 3,
        VtdAddressWidth::Aw48 => 4,
        VtdAddressWidth::Aw57 => 5,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwPlan {
    pub aw: VtdAddressWidth,
    pub bits: u32,
    pub levels: u32,
    /// Exclusive IOVA limit, 2^bits.
    pub limit: u64,
    /// Context-entry AW encoding (0/1/2/3).
    pub encoding: u64,
    /// Shift of the top-level index (12 + 9*(levels-1)).
    pub top_shift: u32,
}

pub fn aw_plan(aw: VtdAddressWidth) -> AwPlan {
    let bits = aw.bits();
    let levels = aw_levels(aw);
    AwPlan {
        aw,
        bits,
        levels,
        limit: 1u64 << bits,
        encoding: aw.encoding(),
        top_shift: 12 + 9 * (levels - 1),
    }
}

/// Index into the table at `level` (1 = leaf PT, levels = top)
/// for `iova`. None when the level does not exist at this
/// width or the IOVA is at/above the width limit: an index
/// computed for an out-of-range IOVA would silently alias a
/// different address, so it is refused, not truncated.
pub fn aw_index(aw: VtdAddressWidth, iova: u64, level: u32) -> Option<usize> {
    let plan = aw_plan(aw);
    if level == 0 || level > plan.levels || iova >= plan.limit {
        return None;
    }
    let shift = 12 + 9 * (level - 1);
    Some(((iova >> shift) & 0x1FF) as usize)
}

/// All indices for `iova`, top level first. Returns the array
/// plus the level count (entries past it are zero).
pub fn aw_indices(aw: VtdAddressWidth, iova: u64) -> Option<([usize; 5], u32)> {
    let plan = aw_plan(aw);
    if iova >= plan.limit {
        return None;
    }
    let mut out = [0usize; 5];
    let mut n = 0usize;
    let mut level = plan.levels;
    while level >= 1 {
        out[n] = aw_index(aw, iova, level)?;
        n += 1;
        level -= 1;
    }
    Some((out, plan.levels))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AwError {
    Unaligned,
    ZeroPages,
    TooManyPages,
    /// Range reaches at/past the width limit (or wraps).
    BeyondLimit,
}

/// Validate a page range at this width; Ok(end) is the
/// exclusive IOVA end. `max_pages` is the caller's cap
/// (window size); 0 means MAX_RUNTIME_MAP_PAGES.
pub fn aw_validate_range(
    aw: VtdAddressWidth,
    iova: u64,
    pages: u64,
    max_pages: u64,
) -> Result<u64, AwError> {
    let cap = if max_pages == 0 { MAX_RUNTIME_MAP_PAGES } else { max_pages };
    if pages == 0 {
        return Err(AwError::ZeroPages);
    }
    if pages > cap {
        return Err(AwError::TooManyPages);
    }
    if iova & (PAGE_BYTES - 1) != 0 {
        return Err(AwError::Unaligned);
    }
    let size = pages.checked_mul(PAGE_BYTES).ok_or(AwError::BeyondLimit)?;
    let end = iova.checked_add(size).ok_or(AwError::BeyondLimit)?;
    if end > aw_plan(aw).limit {
        return Err(AwError::BeyondLimit);
    }
    Ok(end)
}

/// CAP.SAGAW bit for a width (bit position = AW encoding).
pub fn aw_sagaw_bit(aw: VtdAddressWidth) -> u64 {
    1u64 << (8 + aw.encoding())
}

/// CAP.MGAW: maximum guest address width, field + 1.
/// 0 is not a real value (field 0 means 1); callers treat a
/// CAP with MGAW < 30 as malformed via `plan_aw_for_cap`.
pub fn cap_mgaw(cap: u64) -> u32 {
    (((cap >> 16) & 0x3F) as u32) + 1
}

/// True when CAP advertises this width and MGAW covers it.
/// Requiring bits <= MGAW is the fail-closed choice: a wider
/// AGAW than MGAW would fault addresses the table shape
/// claims to cover.
pub fn aw_supported(cap: u64, aw: VtdAddressWidth) -> bool {
    cap & aw_sagaw_bit(aw) != 0 && cap_mgaw(cap) >= aw.bits()
}

/// Pick the narrowest supported width (Aw39 first, matching
/// the existing trees, then Aw48, then Aw57) whose limit
/// covers `needed_end` (exclusive). Aw30 is never picked
/// (see aw_levels). None = no supported width covers it, or
/// needed_end is 0: the caller must not enable translation
/// for that domain, not fall back to a narrower tree.
pub fn plan_aw_for_cap(cap: u64, needed_end: u64) -> Option<AwPlan> {
    if needed_end == 0 {
        return None;
    }
    for aw in [
        VtdAddressWidth::Aw39,
        VtdAddressWidth::Aw48,
        VtdAddressWidth::Aw57,
    ] {
        let plan = aw_plan(aw);
        if needed_end <= plan.limit && aw_supported(cap, aw) {
            return Some(plan);
        }
    }
    None
}

// ----------------------------------------------------------------
// Generic second-level builder (Aw30/39/48/57)
// ----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AwSlError {
    BadAddress,
    PoolExhausted,
    /// Entry points at a table frame outside the pool.
    ExternalTable,
    /// Present-but-invalid entry (R clear with other bits,
    /// PS at a level that has no large page, split base out
    /// of physical range). Refused rather than walked.
    BadEntry,
}

fn sl_phys_ok(phys: u64) -> bool {
    phys != 0 && phys & 0xFFF == 0 && phys & !CR3_ADDR_MASK == 0
}

/// `SlBuilder` generalised to any address width. Same pool
/// contract as isolation.rs: frame 0 is the top table,
/// frames `1..used` may be preloaded live tables, allocation
/// claims and zeroes frames from `used` upward, mapping over
/// a 2 MiB (or 1 GiB, Aw48+) identity leaf splits it while
/// preserving identity + permissions for every other page,
/// and map_range is atomic on pool exhaustion (exact
/// preflight). At Aw39 it is behaviour-equivalent to
/// SlBuilder (host-tested against it); the Aw39 builder and
/// its callers are untouched.
pub struct SlBuilderAw<'a> {
    frames: &'a mut [SlFrame],
    used: usize,
    aw: VtdAddressWidth,
}

impl<'a> SlBuilderAw<'a> {
    pub fn new(frames: &'a mut [SlFrame], aw: VtdAddressWidth) -> Option<Self> {
        Self::with_used(frames, 1, aw)
    }
    pub fn with_used(
        frames: &'a mut [SlFrame],
        used: usize,
        aw: VtdAddressWidth,
    ) -> Option<Self> {
        if used == 0 || used > frames.len() {
            return None;
        }
        for i in 0..frames.len() {
            if !sl_phys_ok(frames[i].phys) {
                return None;
            }
            for j in i + 1..frames.len() {
                if frames[i].phys == frames[j].phys {
                    return None;
                }
            }
        }
        Some(Self { frames, used, aw })
    }
    pub fn top_phys(&self) -> u64 {
        self.frames[0].phys
    }
    pub fn frames_used(&self) -> usize {
        self.used
    }
    pub fn aw(&self) -> VtdAddressWidth {
        self.aw
    }
    pub fn plan(&self) -> AwPlan {
        aw_plan(self.aw)
    }

    fn find(&self, phys: u64) -> Option<usize> {
        self.frames[..self.used].iter().position(|f| f.phys == phys)
    }
    fn alloc(&mut self) -> Option<usize> {
        if self.used >= self.frames.len() {
            return None;
        }
        let i = self.used;
        self.used += 1;
        self.frames[i].entries = [0; 512];
        Some(i)
    }
    /// Install a next-level table pointer in the top table
    /// (identity entries for a legacy driver at this width).
    pub fn set_top_entry(
        &mut self,
        index: usize,
        table_phys: u64,
    ) -> Result<(), AwSlError> {
        if index >= 512 || !sl_phys_ok(table_phys) {
            return Err(AwSlError::BadAddress);
        }
        self.frames[0].entries[index] =
            vtd_sl_pte(table_phys, true, true).ok_or(AwSlError::BadAddress)?;
        Ok(())
    }

    /// Exact frames a map_range would need, without mutating.
    /// Walks 2 MiB spans; a table at level l covers
    /// 2^(12+9l) bytes, so sequential spans share it iff
    /// their span address >> (12+9l) agrees, and only the
    /// last counted key per level needs remembering.
    fn frames_needed(&self, iova: u64, pages: u64) -> Result<usize, AwSlError> {
        let levels = aw_levels(self.aw);
        let end = iova + pages * PAGE_BYTES;
        let mut needed = 0usize;
        let mut counted: [Option<u64>; 6] = [None; 6];
        let mut pos = iova;
        while pos < end {
            let mut frame = 0usize;
            let mut level = levels;
            loop {
                let idx = aw_index(self.aw, pos, level)
                    .ok_or(AwSlError::BadAddress)?;
                let entry = self.frames[frame].entries[idx];
                if entry == 0 {
                    // Tables for levels level-1 ..= 1 missing.
                    let mut l = 1u32;
                    while l < level {
                        let key = pos >> (12 + 9 * l);
                        if counted[l as usize] != Some(key) {
                            counted[l as usize] = Some(key);
                            needed += 1;
                        }
                        l += 1;
                    }
                    break;
                }
                if entry & 1 == 0 {
                    return Err(AwSlError::BadEntry);
                }
                if entry & (1 << 7) != 0 && level > 1 {
                    // Large leaf to split: level 2 -> PT,
                    // level 3 -> PD + PT. PS above level 3
                    // has no large page in VT-d.
                    if level > 3 {
                        return Err(AwSlError::BadEntry);
                    }
                    let span = 1u64 << (12 + 9 * (level - 1));
                    let base = entry & CR3_ADDR_MASK & !(span - 1);
                    if base.checked_add(span - 1).map_or(true, |e| {
                        e & !CR3_ADDR_MASK & !0xFFF != 0
                    }) {
                        return Err(AwSlError::BadEntry);
                    }
                    let mut l = 1u32;
                    while l < level {
                        let key = pos >> (12 + 9 * l);
                        if counted[l as usize] != Some(key) {
                            counted[l as usize] = Some(key);
                            needed += 1;
                        }
                        l += 1;
                    }
                    break;
                }
                if level == 1 {
                    break;
                }
                frame = self
                    .find(entry & CR3_ADDR_MASK)
                    .ok_or(AwSlError::ExternalTable)?;
                level -= 1;
            }
            pos = ((pos >> 21) + 1) << 21;
        }
        Ok(needed)
    }

    /// Program 4 KiB leaves mapping `iova..iova+pages*4K` to
    /// `phys..`, read always, write iff `write`. Atomic on
    /// pool exhaustion; replaces existing leaves.
    pub fn map_range(
        &mut self,
        iova: u64,
        phys: u64,
        pages: u64,
        write: bool,
    ) -> Result<(), AwSlError> {
        if phys & 0xFFF != 0 || phys == 0 {
            return Err(AwSlError::BadAddress);
        }
        let iova_end = aw_validate_range(self.aw, iova, pages, 0)
            .map_err(|_| AwSlError::BadAddress)?;
        let _ = iova_end;
        let size = pages * PAGE_BYTES;
        let phys_end = phys.checked_add(size).ok_or(AwSlError::BadAddress)?;
        if phys_end - 1 & !CR3_ADDR_MASK & !0xFFF != 0 {
            return Err(AwSlError::BadAddress);
        }
        let needed = self.frames_needed(iova, pages)?;
        if self.used + needed > self.frames.len() {
            return Err(AwSlError::PoolExhausted);
        }
        let levels = aw_levels(self.aw);
        for p in 0..pages {
            let va = iova + p * PAGE_BYTES;
            let pa = phys + p * PAGE_BYTES;
            let mut frame = 0usize;
            let mut level = levels;
            loop {
                let idx = aw_index(self.aw, va, level)
                    .ok_or(AwSlError::BadAddress)?;
                if level == 1 {
                    self.frames[frame].entries[idx] =
                        vtd_sl_pte(pa, true, write)
                            .ok_or(AwSlError::BadAddress)?;
                    break;
                }
                let entry = self.frames[frame].entries[idx];
                if entry == 0 {
                    let child = self.alloc().ok_or(AwSlError::PoolExhausted)?;
                    let e = vtd_sl_pte(self.frames[child].phys, true, true)
                        .ok_or(AwSlError::BadAddress)?;
                    self.frames[frame].entries[idx] = e;
                    frame = child;
                    level -= 1;
                    continue;
                }
                if entry & 1 == 0 {
                    return Err(AwSlError::BadEntry);
                }
                if entry & (1 << 7) != 0 {
                    // Split a large leaf, preserving identity
                    // + permissions for every sub-entry.
                    if level > 3 {
                        return Err(AwSlError::BadEntry);
                    }
                    let span = 1u64 << (12 + 9 * (level - 1));
                    let base = entry & CR3_ADDR_MASK & !(span - 1);
                    let (r, w) = (entry & 1 != 0, entry & 2 != 0);
                    let child = self.alloc().ok_or(AwSlError::PoolExhausted)?;
                    let sub_span = span / 512;
                    for s in 0..512u64 {
                        let sub = base + s * sub_span;
                        self.frames[child].entries[s as usize] =
                            if level == 3 {
                                vtd_sl_pte_2m(sub, r, w).unwrap_or(0)
                            } else {
                                vtd_sl_pte(sub, r, w).unwrap_or(0)
                            };
                    }
                    let e = vtd_sl_pte(self.frames[child].phys, true, true)
                        .ok_or(AwSlError::BadAddress)?;
                    self.frames[frame].entries[idx] = e;
                    frame = child;
                    level -= 1;
                    continue;
                }
                frame = self
                    .find(entry & CR3_ADDR_MASK)
                    .ok_or(AwSlError::ExternalTable)?;
                level -= 1;
            }
        }
        Ok(())
    }

    /// Clear 4 KiB leaves; returns how many present leaves
    /// were cleared. Large leaves are never cleared here
    /// (split via map_range first); external tables and
    /// invalid entries are left alone.
    pub fn unmap_range(&mut self, iova: u64, pages: u64) -> u32 {
        if aw_validate_range(self.aw, iova, pages, 0).is_err() {
            return 0;
        }
        let levels = aw_levels(self.aw);
        let mut cleared = 0u32;
        for p in 0..pages {
            let va = iova + p * PAGE_BYTES;
            let mut frame = 0usize;
            let mut level = levels;
            loop {
                let Some(idx) = aw_index(self.aw, va, level) else { break };
                let entry = self.frames[frame].entries[idx];
                if entry & 1 == 0 {
                    break;
                }
                if level == 1 {
                    self.frames[frame].entries[idx] = 0;
                    cleared += 1;
                    break;
                }
                if entry & (1 << 7) != 0 {
                    break;
                }
                match self.find(entry & CR3_ADDR_MASK) {
                    Some(next) => {
                        frame = next;
                        level -= 1;
                    }
                    None => break,
                }
            }
        }
        cleared
    }

    /// Software walk of pool-resident tables.
    pub fn translate(&self, iova: u64, write: bool) -> Option<u64> {
        if iova >= aw_plan(self.aw).limit {
            return None;
        }
        let mut frame = 0usize;
        let mut level = aw_levels(self.aw);
        loop {
            let idx = aw_index(self.aw, iova, level)?;
            let entry = self.frames[frame].entries[idx];
            if entry & 1 == 0 {
                return None;
            }
            if write && entry & 2 == 0 {
                return None;
            }
            if level == 1 {
                return Some((entry & CR3_ADDR_MASK) + (iova & 0xFFF));
            }
            if entry & (1 << 7) != 0 {
                if level > 3 {
                    return None;
                }
                let span = 1u64 << (12 + 9 * (level - 1));
                let base = entry & CR3_ADDR_MASK & !(span - 1);
                return Some(base + (iova & (span - 1)));
            }
            frame = self.find(entry & CR3_ADDR_MASK)?;
            level -= 1;
        }
    }
}

// ----------------------------------------------------------------
// Invalidation descriptor / register encoders
// ----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescKind {
    Context,
    Iotlb,
    Wait,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QiDesc {
    pub lo: u64,
    pub hi: u64,
    pub kind: DescKind,
}
impl QiDesc {
    pub const EMPTY: Self = Self { lo: 0, hi: 0, kind: DescKind::Wait };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalError {
    BadDid,
    BadFunctionMask,
    BadAddress,
    BadMask,
    BadStatusAddress,
    StaleGeneration,
    UnknownDomain,
    QueueFull,
    GenerationExhausted,
    BadCaps,
    RangeBeyondWidth,
}

/// Hardware invalidation capabilities, decoded from CAP/ECAP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalCaps {
    /// ECAP.QIS: queued invalidation supported.
    pub queued: bool,
    /// CAP.PSI: page-selective IOTLB invalidation.
    pub psi: bool,
    /// CAP.MAMV: max address-mask value for page-selective.
    pub mamv: u8,
    /// CAP.RD / CAP.WD drain support.
    pub drain_read: bool,
    pub drain_write: bool,
    /// CAP.ND raw; domains = 2^(4+2*ND), ND > 6 reserved.
    pub nd: u8,
}
impl InvalCaps {
    pub fn from_cap_ecap(cap: u64, ecap: u64) -> Self {
        Self {
            queued: ecap & (1 << 1) != 0,
            psi: cap & (1 << 39) != 0,
            mamv: ((cap >> 48) & 0x3F) as u8,
            drain_read: cap & (1 << 55) != 0,
            drain_write: cap & (1 << 54) != 0,
            nd: (cap & 0x7) as u8,
        }
    }
    pub fn valid(&self) -> bool {
        self.nd <= 6
    }
    /// Largest DID this unit accepts (DID 0 stays reserved
    /// by LenaOS policy even though hardware allows it).
    pub fn max_did(&self) -> u16 {
        if self.nd >= 6 {
            0xFFFF
        } else {
            ((1u32 << (4 + 2 * self.nd as u32)) - 1) as u16
        }
    }
    fn check_did(&self, did: u16) -> Result<(), InvalError> {
        if !self.valid() {
            return Err(InvalError::BadCaps);
        }
        if did == 0 || did > self.max_did() {
            return Err(InvalError::BadDid);
        }
        Ok(())
    }
    fn drain_bits(&self) -> u64 {
        // DW bit 6, DR bit 7, set only when CAP says the
        // unit implements draining (Linux does the same).
        let mut v = 0u64;
        if self.drain_write {
            v |= 1 << 6;
        }
        if self.drain_read {
            v |= 1 << 7;
        }
        v
    }
}

pub fn qi_context_global() -> QiDesc {
    QiDesc { lo: 1 | (1 << 4), hi: 0, kind: DescKind::Context }
}
pub fn qi_context_domain(caps: &InvalCaps, did: u16) -> Result<QiDesc, InvalError> {
    caps.check_did(did)?;
    Ok(QiDesc {
        lo: 1 | (2 << 4) | ((did as u64) << 16),
        hi: 0,
        kind: DescKind::Context,
    })
}
/// Device-selective: SID = bus<<8 | devfn, fm masks low
/// function bits (0..=3). DID field is left zero: the SID
/// selects the entry, a stale DID would only confuse.
pub fn qi_context_device(sid: u16, fm: u8) -> Result<QiDesc, InvalError> {
    if fm > 3 {
        return Err(InvalError::BadFunctionMask);
    }
    Ok(QiDesc {
        lo: 1 | (3 << 4) | ((sid as u64) << 32) | ((fm as u64) << 48),
        hi: 0,
        kind: DescKind::Context,
    })
}
pub fn qi_iotlb_global(caps: &InvalCaps) -> QiDesc {
    QiDesc {
        lo: 2 | (1 << 4) | caps.drain_bits(),
        hi: 0,
        kind: DescKind::Iotlb,
    }
}
pub fn qi_iotlb_domain(caps: &InvalCaps, did: u16) -> Result<QiDesc, InvalError> {
    caps.check_did(did)?;
    Ok(QiDesc {
        lo: 2 | (2 << 4) | caps.drain_bits() | ((did as u64) << 16),
        hi: 0,
        kind: DescKind::Iotlb,
    })
}
/// Page-selective-within-domain: covers 2^am pages at the
/// naturally aligned `iova`. `ih` = invalidation hint (only
/// leaf entries changed; paging-structure caches may stay).
pub fn qi_iotlb_page(
    caps: &InvalCaps,
    did: u16,
    iova: u64,
    am: u8,
    ih: bool,
) -> Result<QiDesc, InvalError> {
    caps.check_did(did)?;
    if !caps.psi || am > caps.mamv || am > 51 {
        return Err(InvalError::BadMask);
    }
    if iova & 0xFFF != 0 || iova & ((1u64 << (12 + am as u32)) - 1) != 0 {
        return Err(InvalError::BadAddress);
    }
    Ok(QiDesc {
        lo: 2 | (3 << 4) | caps.drain_bits() | ((did as u64) << 16),
        hi: iova | if ih { 1 << 6 } else { 0 } | am as u64,
        kind: DescKind::Iotlb,
    })
}
/// Wait descriptor with status write + fence. Hardware
/// writes `status_data` to `status_phys` (4-byte aligned)
/// once every prior descriptor has completed; the caller
/// pre-loads that word with a different sentinel and polls
/// for `status_data` (bounded), never forever.
pub fn qi_wait(status_phys: u64, status_data: u32) -> Result<QiDesc, InvalError> {
    if status_phys == 0
        || status_phys & 0x3 != 0
        || status_phys & !CR3_ADDR_MASK & !0xFFF != 0
    {
        return Err(InvalError::BadStatusAddress);
    }
    Ok(QiDesc {
        lo: 5 | (1 << 5) | (1 << 6) | ((status_data as u64) << 32),
        hi: status_phys,
        kind: DescKind::Wait,
    })
}

/// IQA register value: queue base | QS (2^QS pages) | DW
/// bit 11 for 256-bit descriptors (scalable mode; this
/// planner emits 128-bit legacy descriptors, dw256=false).
pub fn iqa_value(queue_phys: u64, qs: u8, dw256: bool) -> Option<u64> {
    if !sl_phys_ok(queue_phys) || qs > 7 {
        return None;
    }
    Some(queue_phys | qs as u64 | if dw256 { 1 << 11 } else { 0 })
}
/// Descriptors in a queue of 2^qs pages.
pub fn iq_capacity(qs: u8, dw256: bool) -> Option<usize> {
    if qs > 7 {
        return None;
    }
    let n = 256usize << qs;
    Some(if dw256 { n / 2 } else { n })
}
/// IQT register value for a tail descriptor index
/// (byte offset: index x descriptor size).
pub fn iqt_value(tail_index: usize, dw256: bool) -> u64 {
    (tail_index as u64) << if dw256 { 5 } else { 4 }
}

/// Reserve `count` slots in a hardware ring of `capacity`
/// descriptors. One slot always stays empty (head == tail
/// means empty), so a full ring refuses instead of
/// overwriting descriptors hardware has not fetched.
/// Returns (start_index, new_tail).
pub fn ring_reserve(
    capacity: usize,
    head: usize,
    tail: usize,
    count: usize,
) -> Option<(usize, usize)> {
    if capacity < 2 || head >= capacity || tail >= capacity || count == 0 {
        return None;
    }
    let used = (tail + capacity - head) % capacity;
    let free = capacity - used - 1;
    if count > free {
        return None;
    }
    Some((tail, (tail + count) % capacity))
}

// Register-based fallback encoders (no QI support).
pub fn ccmd_global() -> u64 {
    (1u64 << 63) | (1u64 << 61)
}
pub fn ccmd_domain(caps: &InvalCaps, did: u16) -> Result<u64, InvalError> {
    caps.check_did(did)?;
    Ok((1u64 << 63) | (2u64 << 61) | did as u64)
}
pub fn ccmd_device(sid: u16, fm: u8, did: u16) -> Result<u64, InvalError> {
    if fm > 3 {
        return Err(InvalError::BadFunctionMask);
    }
    Ok((1u64 << 63)
        | (3u64 << 61)
        | ((fm as u64) << 32)
        | ((sid as u64) << 16)
        | did as u64)
}
/// (IVA, IOTLB) register pair; write IVA, then IOTLB, then
/// poll IOTLB.IVT clear (bounded). Granularity 1/2/3 =
/// global/domain/page.
pub fn iotlb_regs(
    caps: &InvalCaps,
    gran: u64,
    did: u16,
    iova: u64,
    am: u8,
    ih: bool,
) -> Result<(u64, u64), InvalError> {
    let iva = match gran {
        1 => 0,
        2 => {
            caps.check_did(did)?;
            0
        }
        3 => {
            // Reuse the QI page validation for alignment/AM.
            qi_iotlb_page(caps, did, iova, am, ih)?.hi
        }
        _ => return Err(InvalError::BadMask),
    };
    let mut reg = (1u64 << 63) | (gran << 60) | ((did as u64) << 32);
    if caps.drain_read {
        reg |= 1 << 49;
    }
    if caps.drain_write {
        reg |= 1 << 48;
    }
    Ok((iva, reg))
}
/// ECAP IOTLB register offset (IVA at offset, IOTLB at +8).
pub fn ecap_iotlb_offset(ecap: u64) -> u64 {
    ((ecap >> 8) & 0x3FF) << 4
}

// ----------------------------------------------------------------
// Runtime map/unmap invalidation planner
// ----------------------------------------------------------------

pub const MAX_PLAN_DESCS: usize = 12;
pub const MAX_PLAN_STEPS: usize = 6;
/// Page-selective decomposition is only used when it needs
/// at most this many descriptors; beyond it one
/// domain-selective descriptor is cheaper and still exact
/// in effect (it invalidates a superset).
pub const MAX_PAGE_DESCS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    /// New mapping where none was present. Still invalidated:
    /// paging-structure caches may hold the non-present
    /// entry (CAP caching mode), so "nothing to flush" is
    /// not assumed.
    Map,
    Unmap,
    /// Same IOVA, new phys and/or permissions.
    Remap,
    /// Permissions narrowed (write removed).
    PermissionDowngrade,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanStep {
    WriteLeaves,
    ClearLeaves,
    ReplaceLeaves,
    WriteContextEntry,
    ClearContextEntry,
    InvalidateContext,
    InvalidateIotlb,
    /// Wait descriptor status observed / IVT+ICC polled clear.
    WaitComplete,
    /// Only after WaitComplete: old phys page may be reused.
    ReuseAllowed,
    /// Only after WaitComplete: device may be told to DMA.
    PublishToDevice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanMode {
    Queued,
    Register,
}

/// One register-mode action, in plan order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegStep {
    /// Write CCMD, poll ICC clear.
    Ccmd(u64),
    /// Write IVA, then IOTLB, poll IVT clear.
    IvaIotlb { iva: u64, iotlb: u64 },
}
impl RegStep {
    pub const EMPTY: Self = RegStep::Ccmd(0);
}

#[derive(Debug, Clone, Copy)]
pub struct InvalidationPlan {
    /// Planner-monotonic plan generation (starts at 1,
    /// never wraps: exhaustion refuses new plans).
    pub generation: u64,
    pub did: u16,
    /// Domain generation the plan was made against.
    pub domain_generation: u32,
    pub mode: PlanMode,
    pub descs: [QiDesc; MAX_PLAN_DESCS],
    pub desc_count: usize,
    pub reg_steps: [RegStep; MAX_PLAN_DESCS],
    pub reg_count: usize,
    pub steps: [PlanStep; MAX_PLAN_STEPS],
    pub step_count: usize,
    /// Status word value hardware will write (queued mode).
    pub expected_status: u32,
    /// True when page-selective descriptors were used.
    pub page_selective: bool,
}
impl InvalidationPlan {
    fn empty(generation: u64, did: u16, domain_generation: u32, mode: PlanMode) -> Self {
        Self {
            generation,
            did,
            domain_generation,
            mode,
            descs: [QiDesc::EMPTY; MAX_PLAN_DESCS],
            desc_count: 0,
            reg_steps: [RegStep::EMPTY; MAX_PLAN_DESCS],
            reg_count: 0,
            steps: [PlanStep::WaitComplete; MAX_PLAN_STEPS],
            step_count: 0,
            expected_status: 0,
            page_selective: false,
        }
    }
    fn push_desc(&mut self, d: QiDesc) -> Result<(), InvalError> {
        if self.desc_count >= MAX_PLAN_DESCS {
            return Err(InvalError::QueueFull);
        }
        self.descs[self.desc_count] = d;
        self.desc_count += 1;
        Ok(())
    }
    fn push_reg(&mut self, s: RegStep) -> Result<(), InvalError> {
        if self.reg_count >= MAX_PLAN_DESCS {
            return Err(InvalError::QueueFull);
        }
        self.reg_steps[self.reg_count] = s;
        self.reg_count += 1;
        Ok(())
    }
    fn set_steps(&mut self, steps: &[PlanStep]) {
        self.step_count = steps.len().min(MAX_PLAN_STEPS);
        self.steps[..self.step_count].copy_from_slice(&steps[..self.step_count]);
    }
}

/// Decompose a page range into naturally aligned
/// power-of-two chunks (iova, am). None when more than
/// `out` chunks are needed or am would exceed mamv.
pub fn decompose_range(
    iova: u64,
    pages: u64,
    mamv: u8,
    out: &mut [(u64, u8); MAX_PAGE_DESCS],
) -> Option<usize> {
    if pages == 0 || iova & 0xFFF != 0 || pages > (1u64 << 40) {
        return None;
    }
    // End must not wrap; chunk arithmetic below stays in
    // range because chunk <= pages <= 2^40.
    iova.checked_add(pages.checked_mul(PAGE_BYTES)?)?;
    let mut pos = iova;
    let mut left = pages;
    let mut n = 0usize;
    while left > 0 {
        if n >= out.len() {
            return None;
        }
        // Largest chunk: alignment of pos (in pages) and the
        // largest power of two <= left, capped by mamv.
        let align_pages = if pos == 0 {
            u64::MAX
        } else {
            (pos >> 12) & (!(pos >> 12) + 1)
        };
        let mut chunk = 1u64;
        while chunk * 2 <= left && chunk * 2 <= align_pages {
            chunk *= 2;
        }
        let am = chunk.trailing_zeros() as u8;
        if am > mamv {
            // Split into mamv-sized chunks; alignment holds
            // because chunk was aligned to at least mamv
            // pages or pos is mamv-aligned... verify: if pos
            // is not aligned to 2^mamv pages the encoder
            // will refuse, so check here and give up to
            // domain-selective instead.
            let capped = 1u64 << mamv;
            if (pos >> 12) % capped != 0 {
                return None;
            }
            out[n] = (pos, mamv);
            n += 1;
            pos += capped * PAGE_BYTES;
            left -= capped;
            continue;
        }
        out[n] = (pos, am);
        n += 1;
        pos += chunk * PAGE_BYTES;
        left -= chunk;
    }
    Some(n)
}

pub const MAX_PLANNER_DOMAINS: usize = 32;
pub const MAX_QUEUED_PLANS: usize = 16;

#[derive(Debug, Clone, Copy)]
struct DomainSlot {
    did: u16,
    generation: u32,
    live: bool,
    ever: bool,
}
impl DomainSlot {
    const EMPTY: Self = Self { did: 0, generation: 0, live: false, ever: false };
}

#[derive(Debug, Clone, Copy)]
struct QueuedPlan {
    generation: u64,
    did: u16,
    desc_count: usize,
}
impl QueuedPlan {
    const EMPTY: Self = Self { generation: 0, did: 0, desc_count: 0 };
}

/// Bounded submission queue (descriptor-counted). Enqueue is
/// atomic per plan and refuses when full: an invalidation
/// is never dropped, because a dropped unmap invalidation
/// is a stale translation to a reused page. Completion is
/// in-order only, matching wait-descriptor semantics.
pub struct InvalidationQueue {
    capacity_descs: usize,
    used_descs: usize,
    plans: [QueuedPlan; MAX_QUEUED_PLANS],
    head: usize,
    len: usize,
    pub enqueued: u64,
    pub completed: u64,
    pub refused_full: u64,
}
impl InvalidationQueue {
    pub fn new(capacity_descs: usize) -> Self {
        Self {
            capacity_descs,
            used_descs: 0,
            plans: [QueuedPlan::EMPTY; MAX_QUEUED_PLANS],
            head: 0,
            len: 0,
            enqueued: 0,
            completed: 0,
            refused_full: 0,
        }
    }
    pub fn used_descs(&self) -> usize {
        self.used_descs
    }
    pub fn queued_plans(&self) -> usize {
        self.len
    }
    pub fn enqueue(&mut self, plan: &InvalidationPlan) -> Result<(), InvalError> {
        if plan.mode != PlanMode::Queued
            || plan.desc_count == 0
            || self.len >= MAX_QUEUED_PLANS
            || self.used_descs + plan.desc_count > self.capacity_descs
        {
            self.refused_full = self.refused_full.saturating_add(1);
            return Err(InvalError::QueueFull);
        }
        let tail = (self.head + self.len) % MAX_QUEUED_PLANS;
        self.plans[tail] = QueuedPlan {
            generation: plan.generation,
            did: plan.did,
            desc_count: plan.desc_count,
        };
        self.len += 1;
        self.used_descs += plan.desc_count;
        self.enqueued = self.enqueued.saturating_add(1);
        Ok(())
    }
    /// Mark the head plan complete (its wait status was
    /// observed). Out-of-order completion is refused: a
    /// later wait completing does not prove an earlier
    /// plan's page is reusable unless it is the head... in
    /// hardware it does, but the queue keeps the stricter
    /// order so reuse bookkeeping stays trivially sound.
    pub fn complete(&mut self, generation: u64) -> Result<u16, InvalError> {
        if self.len == 0 || self.plans[self.head].generation != generation {
            return Err(InvalError::StaleGeneration);
        }
        let done = self.plans[self.head];
        self.plans[self.head] = QueuedPlan::EMPTY;
        self.head = (self.head + 1) % MAX_QUEUED_PLANS;
        self.len -= 1;
        self.used_descs -= done.desc_count;
        self.completed = self.completed.saturating_add(1);
        Ok(done.did)
    }
}

/// The planner. One per remapping unit (DIDs and generations
/// are per-unit namespaces). `status_phys` is the wait
/// status word for queued mode; 0 forces register mode
/// even when QI exists (no wait word = no completion proof
/// = no queued plans, fail-closed).
pub struct InvalidationPlanner {
    caps: InvalCaps,
    status_phys: u64,
    next_generation: u64,
    domains: [DomainSlot; MAX_PLANNER_DOMAINS],
    pub queue: InvalidationQueue,
}
impl InvalidationPlanner {
    pub fn new(caps: InvalCaps, status_phys: u64, queue_capacity_descs: usize) -> Self {
        Self {
            caps,
            status_phys,
            next_generation: 1,
            domains: [DomainSlot::EMPTY; MAX_PLANNER_DOMAINS],
            queue: InvalidationQueue::new(queue_capacity_descs),
        }
    }
    pub fn mode(&self) -> PlanMode {
        if self.caps.queued && self.status_phys != 0 {
            PlanMode::Queued
        } else {
            PlanMode::Register
        }
    }
    /// Register a live domain. Re-registering a torn-down
    /// DID requires a strictly newer generation, so a stale
    /// plan from the previous occupant can never validate
    /// against the new one.
    pub fn register_domain(
        &mut self,
        did: u16,
        generation: u32,
    ) -> Result<(), InvalError> {
        self.caps.check_did(did)?;
        if generation == 0 {
            return Err(InvalError::StaleGeneration);
        }
        for slot in self.domains.iter_mut() {
            if slot.ever && slot.did == did {
                if slot.live || generation <= slot.generation {
                    return Err(InvalError::StaleGeneration);
                }
                slot.generation = generation;
                slot.live = true;
                return Ok(());
            }
        }
        for slot in self.domains.iter_mut() {
            if !slot.ever {
                *slot = DomainSlot { did, generation, live: true, ever: true };
                return Ok(());
            }
        }
        Err(InvalError::QueueFull)
    }
    fn check_domain(&self, did: u16, generation: u32) -> Result<(), InvalError> {
        self.caps.check_did(did)?;
        for slot in self.domains.iter() {
            if slot.ever && slot.did == did {
                if slot.live && slot.generation == generation {
                    return Ok(());
                }
                return Err(InvalError::StaleGeneration);
            }
        }
        Err(InvalError::UnknownDomain)
    }
    fn fresh_plan(
        &mut self,
        did: u16,
        domain_generation: u32,
    ) -> Result<InvalidationPlan, InvalError> {
        if !self.caps.valid() {
            return Err(InvalError::BadCaps);
        }
        let generation = self.next_generation;
        self.next_generation = generation
            .checked_add(1)
            .ok_or(InvalError::GenerationExhausted)?;
        Ok(InvalidationPlan::empty(
            generation,
            did,
            domain_generation,
            self.mode(),
        ))
    }
    fn finish_wait(&self, plan: &mut InvalidationPlan) -> Result<(), InvalError> {
        if plan.mode == PlanMode::Queued {
            // Status data = plan generation (low 32 bits);
            // generation 0 never occurs, and the caller
            // pre-loads a sentinel != expected_status.
            plan.expected_status = plan.generation as u32;
            if plan.expected_status == 0 {
                plan.expected_status = u32::MAX;
            }
            let wait = qi_wait(self.status_phys, plan.expected_status)?;
            plan.push_desc(wait)?;
        }
        Ok(())
    }
    /// Append IOTLB invalidation for a range: page-selective
    /// when PSI allows and decomposition is small, else one
    /// domain-selective. `leaf_only` sets IH on page descs.
    fn push_iotlb_range(
        &self,
        plan: &mut InvalidationPlan,
        did: u16,
        iova: u64,
        pages: u64,
        leaf_only: bool,
    ) -> Result<(), InvalError> {
        let mut chunks = [(0u64, 0u8); MAX_PAGE_DESCS];
        let page = if self.caps.psi {
            decompose_range(iova, pages, self.caps.mamv, &mut chunks)
        } else {
            None
        };
        match page {
            Some(n) => {
                plan.page_selective = true;
                for &(addr, am) in chunks.iter().take(n) {
                    match plan.mode {
                        PlanMode::Queued => plan.push_desc(qi_iotlb_page(
                            &self.caps, did, addr, am, leaf_only,
                        )?)?,
                        PlanMode::Register => {
                            let (iva, reg) =
                                iotlb_regs(&self.caps, 3, did, addr, am, leaf_only)?;
                            plan.push_reg(RegStep::IvaIotlb { iva, iotlb: reg })?;
                        }
                    }
                }
            }
            None => match plan.mode {
                PlanMode::Queued => {
                    plan.push_desc(qi_iotlb_domain(&self.caps, did)?)?
                }
                PlanMode::Register => {
                    let (iva, reg) = iotlb_regs(&self.caps, 2, did, 0, 0, false)?;
                    plan.push_reg(RegStep::IvaIotlb { iva, iotlb: reg })?;
                }
            },
        }
        Ok(())
    }
    fn push_context_domain(
        &self,
        plan: &mut InvalidationPlan,
        did: u16,
    ) -> Result<(), InvalError> {
        match plan.mode {
            PlanMode::Queued => plan.push_desc(qi_context_domain(&self.caps, did)?),
            PlanMode::Register => {
                plan.push_reg(RegStep::Ccmd(ccmd_domain(&self.caps, did)?))
            }
        }
    }
    fn push_context_device(
        &self,
        plan: &mut InvalidationPlan,
        sid: u16,
        fm: u8,
        did: u16,
    ) -> Result<(), InvalError> {
        match plan.mode {
            PlanMode::Queued => plan.push_desc(qi_context_device(sid, fm)?),
            PlanMode::Register => {
                plan.push_reg(RegStep::Ccmd(ccmd_device(sid, fm, did)?))
            }
        }
    }

    /// Plan a runtime map/unmap/remap/downgrade. The caller
    /// performs the leaf write named by steps[0], submits
    /// the descriptors/register steps in order, waits, and
    /// only then reuses/publishes. `leaf_only` must be
    /// false when intermediate tables were created, split
    /// or merged (paging-structure caches then need the
    /// full invalidation IH would skip).
    pub fn plan_change(
        &mut self,
        kind: ChangeKind,
        did: u16,
        domain_generation: u32,
        aw: VtdAddressWidth,
        iova: u64,
        pages: u64,
        leaf_only: bool,
    ) -> Result<InvalidationPlan, InvalError> {
        self.check_domain(did, domain_generation)?;
        aw_validate_range(aw, iova, pages, 0)
            .map_err(|_| InvalError::RangeBeyondWidth)?;
        let mut plan = self.fresh_plan(did, domain_generation)?;
        self.push_iotlb_range(&mut plan, did, iova, pages, leaf_only)?;
        self.finish_wait(&mut plan)?;
        plan.set_steps(match kind {
            ChangeKind::Map => &[
                PlanStep::WriteLeaves,
                PlanStep::InvalidateIotlb,
                PlanStep::WaitComplete,
                PlanStep::PublishToDevice,
            ],
            ChangeKind::Unmap | ChangeKind::PermissionDowngrade => &[
                PlanStep::ClearLeaves,
                PlanStep::InvalidateIotlb,
                PlanStep::WaitComplete,
                PlanStep::ReuseAllowed,
            ],
            ChangeKind::Remap => &[
                PlanStep::ReplaceLeaves,
                PlanStep::InvalidateIotlb,
                PlanStep::WaitComplete,
                PlanStep::ReuseAllowed,
                PlanStep::PublishToDevice,
            ],
        });
        Ok(plan)
    }

    /// Plan a context-entry change for one device (new
    /// SLPTPTR/AW/DID). Order is context-cache first, then
    /// IOTLB for the old DID (and the new DID too when it
    /// differs: entries tagged with either may be stale),
    /// then wait. The new DID must already be registered
    /// when it differs.
    pub fn plan_context_change(
        &mut self,
        sid: u16,
        fm: u8,
        old_did: u16,
        old_generation: u32,
        new_did: u16,
        new_generation: u32,
    ) -> Result<InvalidationPlan, InvalError> {
        self.check_domain(old_did, old_generation)?;
        if new_did != old_did {
            self.check_domain(new_did, new_generation)?;
        } else if new_generation != old_generation {
            return Err(InvalError::StaleGeneration);
        }
        if fm > 3 {
            return Err(InvalError::BadFunctionMask);
        }
        let mut plan = self.fresh_plan(old_did, old_generation)?;
        self.push_context_device(&mut plan, sid, fm, old_did)?;
        match plan.mode {
            PlanMode::Queued => {
                plan.push_desc(qi_iotlb_domain(&self.caps, old_did)?)?;
                if new_did != old_did {
                    plan.push_desc(qi_iotlb_domain(&self.caps, new_did)?)?;
                }
            }
            PlanMode::Register => {
                let (iva, reg) = iotlb_regs(&self.caps, 2, old_did, 0, 0, false)?;
                plan.push_reg(RegStep::IvaIotlb { iva, iotlb: reg })?;
                if new_did != old_did {
                    let (iva, reg) =
                        iotlb_regs(&self.caps, 2, new_did, 0, 0, false)?;
                    plan.push_reg(RegStep::IvaIotlb { iva, iotlb: reg })?;
                }
            }
        }
        self.finish_wait(&mut plan)?;
        plan.set_steps(&[
            PlanStep::WriteContextEntry,
            PlanStep::InvalidateContext,
            PlanStep::InvalidateIotlb,
            PlanStep::WaitComplete,
            PlanStep::PublishToDevice,
        ]);
        Ok(plan)
    }

    /// Plan domain teardown and unregister it: context
    /// (domain-selective) then IOTLB (domain) then wait.
    /// After this, plans against the old generation refuse.
    pub fn plan_teardown(
        &mut self,
        did: u16,
        domain_generation: u32,
    ) -> Result<InvalidationPlan, InvalError> {
        self.check_domain(did, domain_generation)?;
        let mut plan = self.fresh_plan(did, domain_generation)?;
        self.push_context_domain(&mut plan, did)?;
        match plan.mode {
            PlanMode::Queued => {
                plan.push_desc(qi_iotlb_domain(&self.caps, did)?)?
            }
            PlanMode::Register => {
                let (iva, reg) = iotlb_regs(&self.caps, 2, did, 0, 0, false)?;
                plan.push_reg(RegStep::IvaIotlb { iva, iotlb: reg })?;
            }
        }
        self.finish_wait(&mut plan)?;
        plan.set_steps(&[
            PlanStep::ClearContextEntry,
            PlanStep::InvalidateContext,
            PlanStep::InvalidateIotlb,
            PlanStep::WaitComplete,
            PlanStep::ReuseAllowed,
        ]);
        for slot in self.domains.iter_mut() {
            if slot.ever && slot.did == did {
                slot.live = false;
            }
        }
        Ok(plan)
    }

    /// Global invalidation (root-table swap, unit reset):
    /// context global, then IOTLB global, then wait.
    pub fn plan_global(&mut self) -> Result<InvalidationPlan, InvalError> {
        let mut plan = self.fresh_plan(0, 0)?;
        match plan.mode {
            PlanMode::Queued => {
                plan.push_desc(qi_context_global())?;
                plan.push_desc(qi_iotlb_global(&self.caps))?;
            }
            PlanMode::Register => {
                plan.push_reg(RegStep::Ccmd(ccmd_global()))?;
                let (iva, reg) = iotlb_regs(&self.caps, 1, 0, 0, 0, false)?;
                plan.push_reg(RegStep::IvaIotlb { iva, iotlb: reg })?;
            }
        }
        self.finish_wait(&mut plan)?;
        plan.set_steps(&[
            PlanStep::InvalidateContext,
            PlanStep::InvalidateIotlb,
            PlanStep::WaitComplete,
        ]);
        Ok(plan)
    }
}

// ----------------------------------------------------------------
// Multi-bus / multi-DRHD assignment planner
// ----------------------------------------------------------------

pub const MAX_DRHD_UNITS: usize = 8;
pub const MAX_SCOPES_PER_UNIT: usize = 16;
pub const MAX_SCOPE_PATH: usize = 8;
pub const MAX_RUNTIME_DEVICES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeKind {
    Endpoint,
    Bridge,
    Ioapic,
    Hpet,
    Namespace,
    Other(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceScope {
    pub kind: ScopeKind,
    pub enumeration_id: u8,
    pub start_bus: u8,
    /// (device, function) path from start_bus downward.
    pub path: [(u8, u8); MAX_SCOPE_PATH],
    pub path_len: usize,
}
impl DeviceScope {
    pub const EMPTY: Self = Self {
        kind: ScopeKind::Other(0),
        enumeration_id: 0,
        start_bus: 0,
        path: [(0, 0); MAX_SCOPE_PATH],
        path_len: 0,
    };
}

#[derive(Debug, Clone, Copy)]
pub struct DrhdUnit {
    pub segment: u16,
    pub register_base: u64,
    pub include_all: bool,
    pub scopes: [DeviceScope; MAX_SCOPES_PER_UNIT],
    pub scope_count: usize,
}
impl DrhdUnit {
    pub const EMPTY: Self = Self {
        segment: 0,
        register_base: 0,
        include_all: false,
        scopes: [DeviceScope::EMPTY; MAX_SCOPES_PER_UNIT],
        scope_count: 0,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarError {
    TooShort,
    BadSignature,
    BadLength,
    BadStructure,
    BadDrhd,
    BadScope,
    TooManyUnits,
    TooManyScopes,
    DuplicateUnit,
    DuplicateIncludeAll,
    NoUnits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmarUnits {
    pub host_address_width: u8,
    pub flags: u8,
    pub unit_count: usize,
}

/// Parse a whole DMAR table: every DRHD unit with its
/// device scopes (isolation.rs `parse_dmar` keeps only the
/// first unit + an include_all OR; that is not enough to
/// assign devices when units differ per bus/segment).
/// Fail-closed: any malformed structure, duplicate unit
/// base, second INCLUDE_PCI_ALL unit on one segment, or
/// capacity overflow refuses the whole table, and `out`
/// is only written on success.
pub fn parse_dmar_units(
    bytes: &[u8],
    out: &mut [DrhdUnit; MAX_DRHD_UNITS],
) -> Result<DmarUnits, DmarError> {
    if bytes.len() < 48 {
        return Err(DmarError::TooShort);
    }
    if &bytes[0..4] != b"DMAR" {
        return Err(DmarError::BadSignature);
    }
    let len = u32::from_le_bytes(
        bytes[4..8].try_into().map_err(|_| DmarError::BadLength)?,
    ) as usize;
    if len < 48 || len > bytes.len() {
        return Err(DmarError::BadLength);
    }
    let mut units = [DrhdUnit::EMPTY; MAX_DRHD_UNITS];
    let mut unit_count = 0usize;
    let mut off = 48usize;
    while off < len {
        if len - off < 4 {
            return Err(DmarError::BadStructure);
        }
        let ty = u16::from_le_bytes(
            bytes[off..off + 2].try_into().map_err(|_| DmarError::BadStructure)?,
        );
        let elen = u16::from_le_bytes(
            bytes[off + 2..off + 4]
                .try_into()
                .map_err(|_| DmarError::BadStructure)?,
        ) as usize;
        if elen < 4 || elen > len - off {
            return Err(DmarError::BadStructure);
        }
        if ty == 0 {
            // DRHD: flags@4, segment u16@6, base u64@8,
            // then device scopes from @16.
            if elen < 16 {
                return Err(DmarError::BadDrhd);
            }
            if unit_count >= MAX_DRHD_UNITS {
                return Err(DmarError::TooManyUnits);
            }
            let flags = bytes[off + 4];
            let segment = u16::from_le_bytes(
                bytes[off + 6..off + 8]
                    .try_into()
                    .map_err(|_| DmarError::BadDrhd)?,
            );
            let base = u64::from_le_bytes(
                bytes[off + 8..off + 16]
                    .try_into()
                    .map_err(|_| DmarError::BadDrhd)?,
            );
            if base == 0 || base & 0xFFF != 0 {
                return Err(DmarError::BadDrhd);
            }
            let include_all = flags & 1 != 0;
            for u in units.iter().take(unit_count) {
                if u.segment == segment && u.register_base == base {
                    return Err(DmarError::DuplicateUnit);
                }
                if include_all && u.segment == segment && u.include_all {
                    return Err(DmarError::DuplicateIncludeAll);
                }
            }
            let mut unit = DrhdUnit {
                segment,
                register_base: base,
                include_all,
                scopes: [DeviceScope::EMPTY; MAX_SCOPES_PER_UNIT],
                scope_count: 0,
            };
            let mut soff = off + 16;
            let send = off + elen;
            while soff < send {
                if send - soff < 6 {
                    return Err(DmarError::BadScope);
                }
                let skind = bytes[soff];
                let slen = bytes[soff + 1] as usize;
                if slen < 6 || slen > send - soff || (slen - 6) % 2 != 0 {
                    return Err(DmarError::BadScope);
                }
                let path_len = (slen - 6) / 2;
                if path_len == 0 || path_len > MAX_SCOPE_PATH {
                    return Err(DmarError::BadScope);
                }
                if unit.scope_count >= MAX_SCOPES_PER_UNIT {
                    return Err(DmarError::TooManyScopes);
                }
                let mut scope = DeviceScope {
                    kind: match skind {
                        1 => ScopeKind::Endpoint,
                        2 => ScopeKind::Bridge,
                        3 => ScopeKind::Ioapic,
                        4 => ScopeKind::Hpet,
                        5 => ScopeKind::Namespace,
                        other => ScopeKind::Other(other),
                    },
                    enumeration_id: bytes[soff + 4],
                    start_bus: bytes[soff + 5],
                    path: [(0, 0); MAX_SCOPE_PATH],
                    path_len,
                };
                for i in 0..path_len {
                    let dev = bytes[soff + 6 + i * 2];
                    let func = bytes[soff + 7 + i * 2];
                    if dev >= 32 || func >= 8 {
                        return Err(DmarError::BadScope);
                    }
                    scope.path[i] = (dev, func);
                }
                unit.scopes[unit.scope_count] = scope;
                unit.scope_count += 1;
                soff += slen;
            }
            if soff != send {
                return Err(DmarError::BadScope);
            }
            units[unit_count] = unit;
            unit_count += 1;
        }
        off += elen;
    }
    if off != len {
        return Err(DmarError::BadStructure);
    }
    if unit_count == 0 {
        return Err(DmarError::NoUnits);
    }
    *out = units;
    Ok(DmarUnits {
        // ACPI stores host address width minus one.
        host_address_width: bytes[36].saturating_add(1),
        flags: bytes[37],
        unit_count,
    })
}

/// A PCI DMA device as enumeration knows it: segment, its
/// own bus/devfn, and the (bus, device, function) path from
/// the root bus down to it (path[0] is on the root bus, the
/// last element is the device itself). The path is what
/// DMAR scopes match against; bus/devfn alone cannot tell
/// which bridge a device sits behind.
#[derive(Debug, Clone, Copy)]
pub struct PciDeviceRef {
    pub segment: u16,
    pub bus: u8,
    pub devfn: u8,
    pub path: [(u8, u8, u8); MAX_SCOPE_PATH],
    pub path_len: usize,
}
impl PciDeviceRef {
    /// Device on a root bus (path of length 1).
    pub fn root(segment: u16, bus: u8, devfn: u8) -> Self {
        let mut path = [(0u8, 0u8, 0u8); MAX_SCOPE_PATH];
        path[0] = (bus, devfn >> 3, devfn & 7);
        Self { segment, bus, devfn, path, path_len: 1 }
    }
    fn valid(&self) -> bool {
        if self.path_len == 0 || self.path_len > MAX_SCOPE_PATH {
            return false;
        }
        for &(bus, dev, func) in self.path.iter().take(self.path_len) {
            let _ = bus;
            if dev >= 32 || func >= 8 {
                return false;
            }
        }
        let (bus, dev, func) = self.path[self.path_len - 1];
        bus == self.bus && ((dev << 3) | func) == self.devfn
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignVia {
    Scope,
    IncludeAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceAssignment {
    pub segment: u16,
    pub bus: u8,
    pub devfn: u8,
    pub unit_index: usize,
    pub via: AssignVia,
}
impl DeviceAssignment {
    pub const EMPTY: Self = Self {
        segment: 0,
        bus: 0,
        devfn: 0,
        unit_index: 0,
        via: AssignVia::Scope,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssignmentSummary {
    pub assigned: usize,
    pub via_scope: usize,
    pub via_include_all: usize,
    pub units_used: usize,
    /// Distinct (unit, bus) pairs = context tables needed
    /// (one root table per used unit on top of that).
    pub context_tables: usize,
    pub devices_per_unit: [u32; MAX_DRHD_UNITS],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignError {
    BadDevice,
    DuplicateDevice,
    BadUnit,
    DuplicateIncludeAll,
    /// Two units claim the device by scope.
    Conflict { segment: u16, bus: u8, devfn: u8 },
    /// No scope and no include_all unit for its segment:
    /// translation must not enable for this device (or the
    /// device must not DMA), never guess a unit.
    Unassigned { segment: u16, bus: u8, devfn: u8 },
    TooManyDevices,
    DidExhausted,
}

fn scope_matches(scope: &DeviceScope, dev: &PciDeviceRef) -> bool {
    // Only endpoint/bridge scopes assign PCI DMA devices;
    // IOAPIC/HPET/namespace scopes name other agents.
    match scope.kind {
        ScopeKind::Endpoint | ScopeKind::Bridge => {}
        _ => return false,
    }
    if scope.path_len == 0 || scope.path_len > MAX_SCOPE_PATH {
        return false;
    }
    if dev.path[0].0 != scope.start_bus {
        return false;
    }
    if scope.kind == ScopeKind::Endpoint && scope.path_len != dev.path_len {
        return false;
    }
    if scope.path_len > dev.path_len {
        return false;
    }
    for i in 0..scope.path_len {
        let (_, d, f) = dev.path[i];
        if scope.path[i] != (d, f) {
            return false;
        }
    }
    true
}

/// Assign every device to exactly one DRHD unit. Scope
/// matches win over INCLUDE_PCI_ALL (the include_all unit
/// is the fallback for its segment, per spec intent);
/// two scope claims from different units, a duplicate
/// device, or an unassigned device refuse the whole plan
/// (`out` is only written on success).
pub fn assign_devices(
    units: &[DrhdUnit],
    devices: &[PciDeviceRef],
    out: &mut [DeviceAssignment; MAX_RUNTIME_DEVICES],
) -> Result<AssignmentSummary, AssignError> {
    if units.len() > MAX_DRHD_UNITS {
        return Err(AssignError::BadUnit);
    }
    if devices.len() > MAX_RUNTIME_DEVICES {
        return Err(AssignError::TooManyDevices);
    }
    // Validate units even when hand-built (not from parse).
    for (i, u) in units.iter().enumerate() {
        if u.register_base == 0 || u.register_base & 0xFFF != 0 {
            return Err(AssignError::BadUnit);
        }
        if u.scope_count > MAX_SCOPES_PER_UNIT {
            return Err(AssignError::BadUnit);
        }
        for v in units.iter().take(i) {
            if v.segment == u.segment && v.register_base == u.register_base {
                return Err(AssignError::BadUnit);
            }
            if u.include_all && v.segment == u.segment && v.include_all {
                return Err(AssignError::DuplicateIncludeAll);
            }
        }
    }
    for (i, d) in devices.iter().enumerate() {
        if !d.valid() {
            return Err(AssignError::BadDevice);
        }
        for e in devices.iter().take(i) {
            if e.segment == d.segment && e.bus == d.bus && e.devfn == d.devfn {
                return Err(AssignError::DuplicateDevice);
            }
        }
    }
    let mut result = [DeviceAssignment::EMPTY; MAX_RUNTIME_DEVICES];
    let mut summary = AssignmentSummary {
        assigned: 0,
        via_scope: 0,
        via_include_all: 0,
        units_used: 0,
        context_tables: 0,
        devices_per_unit: [0; MAX_DRHD_UNITS],
    };
    for (di, dev) in devices.iter().enumerate() {
        let mut scope_unit: Option<usize> = None;
        for (ui, unit) in units.iter().enumerate() {
            if unit.segment != dev.segment {
                continue;
            }
            let claimed = unit
                .scopes
                .iter()
                .take(unit.scope_count)
                .any(|s| scope_matches(s, dev));
            if claimed {
                match scope_unit {
                    None => scope_unit = Some(ui),
                    Some(prev) if prev != ui => {
                        return Err(AssignError::Conflict {
                            segment: dev.segment,
                            bus: dev.bus,
                            devfn: dev.devfn,
                        });
                    }
                    _ => {}
                }
            }
        }
        let (unit_index, via) = match scope_unit {
            Some(ui) => (ui, AssignVia::Scope),
            None => {
                let mut found: Option<usize> = None;
                for (ui, unit) in units.iter().enumerate() {
                    if unit.segment == dev.segment && unit.include_all {
                        if found.is_some() {
                            return Err(AssignError::DuplicateIncludeAll);
                        }
                        found = Some(ui);
                    }
                }
                match found {
                    Some(ui) => (ui, AssignVia::IncludeAll),
                    None => {
                        return Err(AssignError::Unassigned {
                            segment: dev.segment,
                            bus: dev.bus,
                            devfn: dev.devfn,
                        });
                    }
                }
            }
        };
        result[di] = DeviceAssignment {
            segment: dev.segment,
            bus: dev.bus,
            devfn: dev.devfn,
            unit_index,
            via,
        };
        summary.assigned += 1;
        match via {
            AssignVia::Scope => summary.via_scope += 1,
            AssignVia::IncludeAll => summary.via_include_all += 1,
        }
        summary.devices_per_unit[unit_index] += 1;
    }
    summary.units_used =
        summary.devices_per_unit.iter().filter(|&&n| n > 0).count();
    // Distinct (unit, bus) pairs.
    let mut tables = 0usize;
    for i in 0..devices.len() {
        let mut seen = false;
        for j in 0..i {
            if result[j].unit_index == result[i].unit_index
                && result[j].bus == result[i].bus
                && result[j].segment == result[i].segment
            {
                seen = true;
                break;
            }
        }
        if !seen {
            tables += 1;
        }
    }
    summary.context_tables = tables;
    *out = result;
    Ok(summary)
}

/// Per-unit DID allocation: DIDs are a per-unit namespace
/// (IOTLB tags are per remapping unit), so the same DID on
/// two units is fine and the same DID twice on one unit is
/// not. Sequential from `first_did` per unit, refusing
/// overflow past that unit's CAP.ND limit (`max_dids`
/// indexed by unit; missing entry = 0xFFFF... no: missing
/// means unknown caps, treated as the smallest ND=0 limit
/// is wrong too, so a short slice refuses).
pub fn plan_dids(
    assignments: &[DeviceAssignment],
    first_did: u16,
    max_dids: &[u16],
    out: &mut [u16; MAX_RUNTIME_DEVICES],
) -> Result<(), AssignError> {
    if assignments.len() > MAX_RUNTIME_DEVICES || first_did == 0 {
        return Err(AssignError::DidExhausted);
    }
    // u32 so DID 0xFFFF + 1 reads as exhausted, not as a
    // saturating reuse of 0xFFFF on the next device.
    let mut next = [first_did as u32; MAX_DRHD_UNITS];
    let mut result = [0u16; MAX_RUNTIME_DEVICES];
    for (i, a) in assignments.iter().enumerate() {
        if a.unit_index >= MAX_DRHD_UNITS || a.unit_index >= max_dids.len() {
            return Err(AssignError::DidExhausted);
        }
        let did = next[a.unit_index];
        if did == 0 || did > max_dids[a.unit_index] as u32 {
            return Err(AssignError::DidExhausted);
        }
        result[i] = did as u16;
        next[a.unit_index] = did + 1;
    }
    *out = result;
    Ok(())
}

/// Root/context table plan rows: one row per (unit, bus)
/// with its device count, sorted by (unit, bus). One root
/// table per unit in the rows; one context table per row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextTablePlan {
    pub unit_index: usize,
    pub segment: u16,
    pub bus: u8,
    pub devices: u32,
}
impl ContextTablePlan {
    pub const EMPTY: Self =
        Self { unit_index: 0, segment: 0, bus: 0, devices: 0 };
}

pub fn plan_context_tables(
    assignments: &[DeviceAssignment],
    out: &mut [ContextTablePlan; MAX_RUNTIME_DEVICES],
) -> usize {
    let mut rows = [ContextTablePlan::EMPTY; MAX_RUNTIME_DEVICES];
    let mut n = 0usize;
    for a in assignments.iter().take(MAX_RUNTIME_DEVICES) {
        let mut found = None;
        for (i, row) in rows.iter().enumerate().take(n) {
            if row.unit_index == a.unit_index
                && row.segment == a.segment
                && row.bus == a.bus
            {
                found = Some(i);
                break;
            }
        }
        match found {
            Some(i) => rows[i].devices += 1,
            None => {
                rows[n] = ContextTablePlan {
                    unit_index: a.unit_index,
                    segment: a.segment,
                    bus: a.bus,
                    devices: 1,
                };
                n += 1;
            }
        }
    }
    // Insertion sort by (unit, segment, bus); n <= 64.
    for i in 1..n {
        let mut j = i;
        while j > 0 {
            let a = rows[j - 1];
            let b = rows[j];
            if (a.unit_index, a.segment, a.bus) <= (b.unit_index, b.segment, b.bus)
            {
                break;
            }
            rows.swap(j - 1, j);
            j -= 1;
        }
    }
    *out = rows;
    n
}

// ----------------------------------------------------------------
// Boot self-test (pure; wired from process::init)
// ----------------------------------------------------------------

pub fn selftest() -> (u32, u32) {
    let mut checks = 0u32;
    let mut passed = 0u32;
    let mut check = |ok: bool| {
        checks += 1;
        if ok {
            passed += 1;
        }
    };
    // Aw48 shape + indices.
    let p48 = aw_plan(VtdAddressWidth::Aw48);
    check(p48.levels == 4 && p48.limit == (1u64 << 48) && p48.top_shift == 39);
    check(aw_levels(VtdAddressWidth::Aw30) == 2);
    check(aw_index(VtdAddressWidth::Aw48, (1u64 << 48) - 4096, 4) == Some(511));
    check(aw_index(VtdAddressWidth::Aw48, 1u64 << 48, 4).is_none());
    check(aw_index(VtdAddressWidth::Aw39, 0, 4).is_none());
    // CAP selection: SAGAW 39+48, MGAW 48.
    let cap = (1u64 << 9) | (1u64 << 10) | (47u64 << 16);
    check(plan_aw_for_cap(cap, 1u64 << 39).map(|p| p.bits) == Some(39));
    check(plan_aw_for_cap(cap, (1u64 << 39) + 4096).map(|p| p.bits) == Some(48));
    check(plan_aw_for_cap(cap, 1u64 << 49).is_none());
    // Aw48 builder: map above the Aw39 limit.
    let mut frames = [SlFrame::new(0x10_0000), SlFrame::new(0x10_1000),
                      SlFrame::new(0x10_2000), SlFrame::new(0x10_3000),
                      SlFrame::new(0x10_4000)];
    let mut b = SlBuilderAw::new(&mut frames, VtdAddressWidth::Aw48)
        .expect("builder");
    check(b.map_range(1u64 << 40, 0x80_0000, 1, true).is_ok());
    check(b.translate(1u64 << 40, true) == Some(0x80_0000));
    check(b.frames_used() == 4);
    check(b.unmap_range(1u64 << 40, 1) == 1);
    check(b.translate(1u64 << 40, false).is_none());
    // Descriptor encodings.
    let caps = InvalCaps {
        queued: true, psi: true, mamv: 9,
        drain_read: true, drain_write: true, nd: 6,
    };
    check(qi_context_domain(&caps, 4).map(|d| d.lo)
        == Ok(1 | (2 << 4) | (4 << 16)));
    check(qi_iotlb_page(&caps, 4, 0x1_0000_0000, 0, true)
        .map(|d| (d.lo, d.hi))
        == Ok((2 | (3 << 4) | (1 << 6) | (1 << 7) | (4 << 16),
               0x1_0000_0000 | (1 << 6))));
    check(qi_wait(0x20_0000, 7).map(|d| d.lo)
        == Ok(5 | (1 << 5) | (1 << 6) | (7u64 << 32)));
    check(ring_reserve(256, 250, 250, 255) == Some((250, 249)));
    check(ring_reserve(256, 250, 250, 256).is_none());
    // Planner order + generation + queue bound.
    let mut planner = InvalidationPlanner::new(caps, 0x20_0000, 4);
    check(planner.register_domain(4, 1).is_ok());
    let plan = planner.plan_change(
        ChangeKind::Unmap, 4, 1, VtdAddressWidth::Aw48,
        1u64 << 40, 1, true,
    );
    check(plan.as_ref().map(|p| p.desc_count) == Ok(2));
    check(plan.as_ref().map(|p| p.descs[1].kind) == Ok(DescKind::Wait));
    check(planner.plan_change(
        ChangeKind::Unmap, 4, 99, VtdAddressWidth::Aw48,
        1u64 << 40, 1, true,
    ).is_err());
    if let Ok(plan) = plan {
        check(planner.queue.enqueue(&plan).is_ok());
        check(planner.queue.complete(plan.generation) == Ok(4));
    } else {
        check(false);
        check(false);
    }
    // Multi-DRHD assignment: scope beats include_all.
    let mut units = [DrhdUnit::EMPTY; MAX_DRHD_UNITS];
    units[0] = DrhdUnit {
        segment: 0, register_base: 0xFED9_0000, include_all: true,
        scopes: [DeviceScope::EMPTY; MAX_SCOPES_PER_UNIT], scope_count: 0,
    };
    units[1] = DrhdUnit {
        segment: 0, register_base: 0xFED9_1000, include_all: false,
        scopes: [DeviceScope::EMPTY; MAX_SCOPES_PER_UNIT], scope_count: 1,
    };
    let mut scope_path = [(0u8, 0u8); MAX_SCOPE_PATH];
    scope_path[0] = (2, 0);
    units[1].scopes[0] = DeviceScope {
        kind: ScopeKind::Endpoint, enumeration_id: 0, start_bus: 0,
        path: scope_path, path_len: 1,
    };
    let devices = [
        PciDeviceRef::root(0, 0, 0x10), // 02.0: scope unit 1
        PciDeviceRef::root(0, 0, 0x18), // 03.0: include_all unit 0
    ];
    let mut out = [DeviceAssignment::EMPTY; MAX_RUNTIME_DEVICES];
    let summary = assign_devices(&units[..2], &devices, &mut out);
    check(summary.map(|s| (s.via_scope, s.via_include_all)) == Ok((1, 1)));
    check(out[0].unit_index == 1 && out[1].unit_index == 0);
    (checks, passed)
}
