// LENAOS-LINK: 9d22924d-5725-58bc-b74c-57ee071ea8ce component=tlsf-allocator area=tlsf-allocator
//! Kernel heap core — slab-table allocator with boundary
//! coalescing. Pure `core`, no crate dependencies, so the
//! host test (`tests/allocator_host_test.rs`) can include
//! this file directly. `allocator.rs` wraps it in the
//! `GlobalAlloc` + spin lock.
//!
//! Why this replaced TLSF (21 Dec 2026, Jeff's decision):
//! TLSF kept its free lists intrusively in heap memory
//! (header/footer/link words read and written through raw
//! pointers). The Rattle proved build stopped at 48
//! errors, 28 of them "no rule proves this statement:
//! this makes or follows a raw pointer" — the intrusive
//! lists alias user data, so proving them needs
//! separation-logic ownership vocabulary the toolchain
//! does not yet expose. Rather than weaken contracts,
//! the allocator was redesigned so its state is ordinary
//! data: a sorted table of block descriptors (the slab
//! table) in a reserved prefix of the window. No
//! allocator metadata is ever read from, or written to, a
//! user block; the only raw-pointer use left is
//! constructing the table slices at the window base and
//! handing out / taking back user pointers at the API
//! boundary. The LenaOS-Rattle counterpart
//! (components/tlsf-allocator, name kept for GUID/census
//! stability) carries the identical algorithm over a
//! `Vec<Block>` table with contracts over the table
//! state; only the table representation differs (packed
//! parallel arrays here, for scan speed).
//!
//! Design: blocks tile `[start, end)` exactly, each a
//! multiple of 16 bytes, minimum 32, described by table
//! entries sorted by base. The table is three parallel
//! `u32` arrays in the window prefix — block base
//! offsets, sizes with an allocated flag in bit 31, and
//! user-pointer offsets — `cap = window / 384` entries
//! (3.1% of the window; minimum 8). `total()` reports
//! the usable bytes after the table, so at init
//! `largest_free() == total()`. Allocation is best-fit
//! over the size array (smallest free block that fits,
//! lowest base on ties), splitting any remainder ≥ 32
//! unless the table is full, in which case the whole
//! block is handed out — table exhaustion degrades
//! splitting, it never corrupts or fails an allocation a
//! free block could serve. (Measured: roving first-fit
//! and a segregated class-hint cache both fragment the
//! keystroke-churn regression badly — largest free
//! collapses from ~49 MiB to ~1 MiB — best-fit over the
//! whole table is the property that keeps churn
//! reconstituting; the packed size array keeps the scan
//! cheap.) Freeing coalesces with physically adjacent
//! free neighbours (table neighbours, since the table is
//! sorted and tiling), so churn reuses the same memory
//! indefinitely and free space reconstitutes into large
//! blocks — the property whose absence killed the
//! pre-TLSF size-class allocator in the 18 Dec 2026 OOM
//! investigation, preserved here.
//!
//! User pointer: `align_up(base, max(align, 16))`,
//! recorded in the table, so `dealloc` needs neither the
//! layout nor a header word in the block. Block size
//! requested is `round_up_16(size + align)` (minimum
//! 32): alignment slack (≤ align − 16) plus 16 bytes of
//! headroom. Double free / foreign pointer: no allocated
//! entry carries that user pointer, so it is a no-op —
//! including after coalescing, which TLSF could not
//! guarantee. (Freeing a stale pointer that a later
//! allocation has legitimately reissued remains caller
//! UB, as always.)

/// Minimum block size.
const MIN_BLOCK: usize = 32;
/// Histogram buckets: block sizes 2^5 (32 B) to 2^30
/// (1 GiB); the heap is capped at 1280 MiB (x86) /
/// 768 MiB (Pi). Same bucketing as the TLSF histogram.
const BUCKETS: usize = 26;
/// One table entry per this many window bytes. An entry
/// is 20 bytes (five u32 arrays: sizes, bases, users,
/// free sizes, free bases), so the table prefix is
/// window/25.6 ≈ 3.9% of the window.
const BYTES_PER_ENTRY: usize = 512;
/// Allocated flag in the size array (sizes < 2^31).
const ALLOCATED: u32 = 1 << 31;
/// Free-block index (22 Dec 2026, 1.1 only, not
/// mirrored in LenaOS/Rattle — unproved, re-proof not
/// in the pipeline): guest
/// measurement showed JsContext creation alone doing
/// 84k allocs / 59k frees against a table growing to
/// 26k entries, 2.07e9 alloc-scan + 1.38e9
/// dealloc-scan entries, 75 s guest before CSS.
/// Best-fit and dealloc were both O(count) per op.
/// Two accelerations, both preserving the exact
/// best-fit choice (smallest free block that fits,
/// lowest base on ties): a free-block index — two
/// more prefix arrays (free sizes, free bases) kept
/// sorted by (size, base), binary-searched on alloc
/// and maintained on split/coalesce — and dealloc
/// binary-searching the base-sorted table for the
/// containing block. Index insert/delete shifts
/// O(free blocks), not O(table). Main-table
/// split/coalesce shifts remain O(count) memmove.

pub struct Heap {
    origin: *mut u8,
    origin_addr: usize,
    /// Usable window `[start, end)` after the table prefix.
    start: usize,
    end: usize,
    total: usize,
    used: usize,
    /// Cumulative churn counters: allocations, bytes
    /// handed out (block sizes), frees.
    alloc_count: u64,
    alloc_bytes: u64,
    free_count: u64,
    /// Speedup instrumentation (22 Dec 2026): table
    /// entries examined by alloc/dealloc searches and
    /// entries shifted by split/coalesce, cumulative.
    /// Incremented once per op by the scan/shift
    /// length, saturating like churn. Bounds the
    /// O(count) hot paths with real numbers before
    /// any algorithm change is proposed.
    alloc_scan_entries: u64,
    dealloc_scan_entries: u64,
    shift_entries: u64,
    /// Table capacity (entries) and live entry count.
    cap: usize,
    count: usize,
    /// Live entries in the free-block index arrays.
    free_index_count: usize,
}

// SAFETY: Heap is only accessed under the allocator
// Mutex; origin is provenance for the init window, never
// dereferenced outside heap methods holding that lock.
unsafe impl Send for Heap {}

impl Heap {
    pub const fn empty() -> Self {
        Self {
            origin: core::ptr::null_mut(),
            origin_addr: 0,
            start: 0,
            end: 0,
            total: 0,
            used: 0,
            alloc_count: 0,
            alloc_bytes: 0,
            free_count: 0,
            alloc_scan_entries: 0,
            dealloc_scan_entries: 0,
            shift_entries: 0,
            cap: 0,
            count: 0,
            free_index_count: 0,
        }
    }

    /// Table arrays in the window prefix, in order:
    /// (sizes|ALLOCATED, base offsets, user offsets,
    /// free sizes, free bases), offsets relative to
    /// `start`. Only called when `cap > 0`.
    fn arrays(&self) -> (&[u32], &[u32], &[u32], &[u32], &[u32]) {
        // SAFETY: init reserved cap*20 bytes at the
        // 16-aligned window base exclusively for the
        // table; entries [0, count) are initialised, the
        // rest written before read (insert shifts within
        // [0, count] and writes the new entry).
        unsafe {
            let base = self
                .origin
                .byte_add(self.start - self.origin_addr - self.cap * 20)
                as *const u32;
            (
                core::slice::from_raw_parts(base, self.cap),
                core::slice::from_raw_parts(base.add(self.cap), self.cap),
                core::slice::from_raw_parts(base.add(2 * self.cap), self.cap),
                core::slice::from_raw_parts(base.add(3 * self.cap), self.cap),
                core::slice::from_raw_parts(base.add(4 * self.cap), self.cap),
            )
        }
    }

    fn arrays_mut(&mut self) -> (&mut [u32], &mut [u32], &mut [u32], &mut [u32], &mut [u32]) {
        // SAFETY: as arrays(); exclusive via &mut self.
        unsafe {
            let base = self
                .origin
                .byte_add(self.start - self.origin_addr - self.cap * 20)
                as *mut u32;
            (
                core::slice::from_raw_parts_mut(base, self.cap),
                core::slice::from_raw_parts_mut(base.add(self.cap), self.cap),
                core::slice::from_raw_parts_mut(base.add(2 * self.cap), self.cap),
                core::slice::from_raw_parts_mut(base.add(3 * self.cap), self.cap),
                core::slice::from_raw_parts_mut(base.add(4 * self.cap), self.cap),
            )
        }
    }

    /// Hand the allocator the window `[base, base+size)`.
    /// The table prefix is reserved and the rest becomes
    /// one free block.
    ///
    /// # Safety
    /// The window must be writable, exclusively owned by
    /// the heap, and outlive every allocation. Called
    /// once at boot (re-init discards all previous
    /// allocations).
    pub unsafe fn init(&mut self, base: *mut u8, size: usize) {
        self.origin = base;
        self.origin_addr = base as usize;
        let size = size.min((1 << 31) - 16);
        let win = (base as usize + 15) & !15;
        let end = (base as usize + size) & !15;
        self.used = 0;
        self.alloc_count = 0;
        self.alloc_bytes = 0;
        self.free_count = 0;
        self.alloc_scan_entries = 0;
        self.dealloc_scan_entries = 0;
        self.shift_entries = 0;
        self.free_index_count = 0;
        self.count = 0;
        if end < win + MIN_BLOCK {
            self.start = win;
            self.end = win;
            self.total = 0;
            self.cap = 0;
            return;
        }
        let window = end - win;
        let cap = (window / BYTES_PER_ENTRY) & !3;
        if cap < 8 || window < cap * 20 + MIN_BLOCK {
            self.start = win;
            self.end = win;
            self.total = 0;
            self.cap = 0;
            return;
        }
        // arrays() locates the table as start - cap*20, so
        // keep prefix == cap*20 exactly (cap rounded down
        // to a multiple of 4 so cap*20 is 16-aligned and
        // start stays 16-aligned).
        self.cap = cap;
        self.start = win + cap * 20;
        self.end = end;
        self.total = end - self.start;
        self.count = 1;
        let total = self.total as u32;
        self.free_index_count = 1;
        let (sizes, bases, users, fsizes, fbases) = self.arrays_mut();
        sizes[0] = total;
        bases[0] = 0;
        users[0] = 0;
        fsizes[0] = total;
        fbases[0] = 0;
    }

    pub fn used(&self) -> usize {
        self.used
    }

    pub fn total(&self) -> usize {
        self.total
    }

    /// (allocations, cumulative bytes allocated, frees).
    pub fn churn(&self) -> (u64, u64, u64) {
        (self.alloc_count, self.alloc_bytes, self.free_count)
    }

    /// (live table entries, table capacity): bounds
    /// every O(count) scan in this file.
    pub fn table(&self) -> (usize, usize) {
        (self.count, self.cap)
    }

    /// (alloc scan, dealloc scan, shift) cumulative
    /// table entries; see field docs.
    pub fn scan_stats(&self) -> (u64, u64, u64) {
        (
            self.alloc_scan_entries,
            self.dealloc_scan_entries,
            self.shift_entries,
        )
    }

    /// Size of the largest contiguous free block — the
    /// honest "can a big allocation succeed" number.
    pub fn largest_free(&self) -> usize {
        if self.count == 0 {
            return 0;
        }
        let (sizes, _, _, _, _) = self.arrays();
        let mut best = 0u32;
        for i in 0..self.count {
            let s = sizes[i];
            if s & ALLOCATED == 0 && s > best {
                best = s;
            }
        }
        best as usize
    }

    /// Binary search the base-sorted table for the entry
    /// whose base offset is exactly `base`. Returns the
    /// index and the number of entries examined.
    fn index_of_base(&self, base: u32) -> (Option<usize>, u64) {
        let (_, bases, _, _, _) = self.arrays();
        let (mut lo, mut hi) = (0usize, self.count);
        let mut examined = 0u64;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            examined += 1;
            if bases[mid] < base {
                lo = mid + 1;
            } else if bases[mid] > base {
                hi = mid;
            } else {
                return (Some(mid), examined);
            }
        }
        (None, examined)
    }

    /// Binary search for the entry containing offset
    /// `off` (rightmost base <= off; blocks tile, so
    /// that entry contains it iff off < total).
    fn containing(&self, off: u32) -> (Option<usize>, u64) {
        let (_, bases, _, _, _) = self.arrays();
        let (mut lo, mut hi) = (0usize, self.count);
        let mut examined = 0u64;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            examined += 1;
            if bases[mid] <= off {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            (None, examined)
        } else {
            (Some(lo - 1), examined)
        }
    }

    /// Lower bound in the free index for (size, base):
    /// first entry >= the pair. Returns position and
    /// probes examined.
    fn free_lower_bound(&self, size: u32, base: u32) -> (usize, u64) {
        let (_, _, _, fsizes, fbases) = self.arrays();
        let (mut lo, mut hi) = (0usize, self.free_index_count);
        let mut examined = 0u64;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            examined += 1;
            if (fsizes[mid], fbases[mid]) < (size, base) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        (lo, examined)
    }

    /// Insert a free block into the sorted index.
    /// Index capacity is the table capacity and free
    /// blocks are a subset of table entries, so it
    /// cannot overflow while count <= cap.
    fn free_insert(&mut self, size: u32, base: u32) -> u64 {
        let (pos, examined) = self.free_lower_bound(size, base);
        let n = self.free_index_count;
        let (_, _, _, fsizes, fbases) = self.arrays_mut();
        fsizes.copy_within(pos..n, pos + 1);
        fbases.copy_within(pos..n, pos + 1);
        fsizes[pos] = size;
        fbases[pos] = base;
        self.free_index_count += 1;
        examined + (n - pos) as u64
    }

    /// Remove the free block (size, base) from the
    /// index. It must be present (every free block is
    /// indexed); a missing entry is a no-op rather
    /// than corruption, and validate() catches it.
    fn free_remove(&mut self, size: u32, base: u32) -> u64 {
        let (pos, examined) = self.free_lower_bound(size, base);
        let n = self.free_index_count;
        if pos >= n {
            return examined;
        }
        let (_, _, _, fsizes, fbases) = self.arrays_mut();
        if fsizes[pos] != size || fbases[pos] != base {
            return examined;
        }
        fsizes.copy_within(pos + 1..n, pos);
        fbases.copy_within(pos + 1..n, pos);
        self.free_index_count -= 1;
        examined + (n - pos - 1) as u64
    }

    /// Allocate `size` bytes with `align` alignment (the
    /// user pointer is always at least 16-aligned).
    /// Returns null on failure; the heap is left
    /// unchanged in that case. Failure is honest: only
    /// for a non-power-of-two alignment or when no free
    /// block can hold the request.
    ///
    /// # Safety
    /// The heap must have been initialised over writable
    /// memory.
    pub unsafe fn alloc(&mut self, size: usize, align: usize) -> *mut u8 {
        let align = align.max(16);
        if !align.is_power_of_two() {
            return core::ptr::null_mut();
        }
        // Alignment slack (≤ align − 16) + 16 headroom.
        let Some(need_raw) = size.checked_add(align) else {
            return core::ptr::null_mut();
        };
        let Some(need) = need_raw
            .checked_add(15)
            .map(|n| (n & !15).max(MIN_BLOCK))
        else {
            return core::ptr::null_mut();
        };
        if need > self.total {
            return core::ptr::null_mut();
        }
        // Best fit via the sorted free index: first
        // entry with size >= need is the smallest fit,
        // lowest base on ties — the old scan's choice.
        let need32 = need as u32;
        let (fpos, mut scanned) = self.free_lower_bound(need32, 0);
        if fpos >= self.free_index_count {
            self.alloc_scan_entries =
                self.alloc_scan_entries.saturating_add(scanned);
            return core::ptr::null_mut();
        }
        let (best_size, best_base) = {
            let (_, _, _, fsizes, fbases) = self.arrays();
            (fsizes[fpos], fbases[fpos])
        };
        scanned += self.free_remove(best_size, best_base);
        let (idx, examined) = self.index_of_base(best_base);
        scanned += examined;
        self.alloc_scan_entries =
            self.alloc_scan_entries.saturating_add(scanned);
        let Some(i) = idx else {
            // Index/table disagreement: validate() would
            // catch it; fail the alloc rather than hand
            // out a wrong block. The free entry is
            // already removed, so reinsert it.
            self.free_insert(best_size, best_base);
            return core::ptr::null_mut();
        };
        let block_size = best_size as usize;
        let start = self.start;
        let block_base = start + self.arrays().1[i] as usize;
        let alloc_size = if block_size - need >= MIN_BLOCK && self.count < self.cap {
            // Split: remainder stays free, inserted after.
            let count = self.count;
            self.shift_entries = self
                .shift_entries
                .saturating_add((count - (i + 1)) as u64);
            let (sizes, bases, users, _, _) = self.arrays_mut();
            sizes.copy_within(i + 1..count, i + 2);
            bases.copy_within(i + 1..count, i + 2);
            users.copy_within(i + 1..count, i + 2);
            sizes[i + 1] = (block_size - need) as u32;
            bases[i + 1] = (block_base + need - start) as u32;
            users[i + 1] = 0;
            self.count += 1;
            need
        } else {
            block_size
        };
        let user = (block_base + align - 1) & !(align - 1);
        let (sizes, _, users, _, _) = self.arrays_mut();
        sizes[i] = alloc_size as u32 | ALLOCATED;
        users[i] = (user - start) as u32;
        self.used += alloc_size;
        // Saturating: exact churn until u64::MAX, where
        // the old += overflowed (round-37 mirror of the
        // Rattle tlsf-allocator counters).
        self.alloc_count = self.alloc_count.saturating_add(1);
        self.alloc_bytes = self
            .alloc_bytes
            .saturating_add(alloc_size as u64);
        if alloc_size == need && block_size > need {
            // Split remainder is a fresh free block.
            let work = self.free_insert(
                (block_size - need) as u32,
                (block_base + need - start) as u32,
            );
            self.alloc_scan_entries =
                self.alloc_scan_entries.saturating_add(work);
        }
        self.origin.byte_add(user - self.origin_addr)
    }

    /// Both `dealloc` coalesce branches are this one
    /// operation (next: `j = i`; prev: `j = i - 1`), so
    /// they share this helper — mirror of the Rattle
    /// tlsf-allocator `coalesce_pair(blocks, j, merged)`
    /// (tlsf67), adapted to the packed parallel arrays:
    /// `merged` is the caller-built surviving entry
    /// `(base offset, size, user offset)`, written at
    /// `j` with the allocated flag clear (the size
    /// carries no ALLOCATED bit), then entry `j + 1` is
    /// removed by shifting the tail down in all three
    /// arrays. Behaviour identical to the inline code:
    /// the caller builds `merged` exactly as it left
    /// the surviving record (left block's base,
    /// saturating size sum, `user = 0`, free — the prev
    /// branch previously kept the free prev block's
    /// `user`, which is 0 in every reachable state and
    /// is never read for a free block: `alloc`
    /// overwrites the whole entry, `validate` /
    /// `largest_free` / `live_histogram` ignore it, and
    /// the dealloc search requires allocated).
    fn coalesce_pair(&mut self, j: usize, merged: (u32, u32, u32)) {
        let count = self.count;
        self.shift_entries = self
            .shift_entries
            .saturating_add(count.saturating_sub(j + 2) as u64);
        let (sizes, bases, users, _, _) = self.arrays_mut();
        bases[j] = merged.0;
        sizes[j] = merged.1;
        users[j] = merged.2;
        sizes.copy_within(j + 2..count, j + 1);
        bases.copy_within(j + 2..count, j + 1);
        users.copy_within(j + 2..count, j + 1);
        self.count -= 1;
    }

    /// Free a pointer returned by `alloc`. Null, double
    /// free and foreign pointers are no-ops (no allocated
    /// entry carries them). Adjacent free blocks coalesce.
    ///
    /// # Safety
    /// `ptr` must be null or a pointer from this heap
    /// (live or already freed).
    pub unsafe fn dealloc(&mut self, ptr: *mut u8) {
        if ptr.is_null() || self.total == 0 {
            return;
        }
        let user = ptr as usize;
        if user < self.start || user >= self.end {
            return;
        }
        let user_off = (user - self.start) as u32;
        // Binary search the containing block (table is
        // base-sorted and tiling); identical result to
        // the old linear search for an allocated entry
        // carrying this user pointer.
        let (containing, scanned) = self.containing(user_off);
        self.dealloc_scan_entries =
            self.dealloc_scan_entries.saturating_add(scanned);
        let Some(mut i) = containing else {
            return;
        };
        {
            let (sizes, _, users, _, _) = self.arrays();
            if sizes[i] & ALLOCATED == 0 || users[i] != user_off {
                return;
            }
        }
        let size = (self.arrays().0[i] & !ALLOCATED) as usize;
        self.used -= size;
        self.free_count = self.free_count.saturating_add(1);
        {
            let (sizes, _, users, _, _) = self.arrays_mut();
            sizes[i] &= !ALLOCATED;
            users[i] = 0;
        }
        // Coalesce with the next physical block.
        // Saturating size: merged size ≤ total ≤
        // 2^31-16 on a valid heap, so never saturates.
        // The write + remove is coalesce_pair (tlsf67
        // mirror).
        let mut index_work = 0u64;
        if i + 1 < self.count && self.arrays().0[i + 1] & ALLOCATED == 0 {
            let (merged, nsize, nbase) = {
                let (sizes, bases, _, _, _) = self.arrays();
                (
                    (bases[i], sizes[i].saturating_add(sizes[i + 1]), 0),
                    sizes[i + 1],
                    bases[i + 1],
                )
            };
            index_work += self.free_remove(nsize, nbase);
            self.coalesce_pair(i, merged);
        }
        // Coalesce with the previous physical block.
        if i > 0 && self.arrays().0[i - 1] & ALLOCATED == 0 {
            let (merged, psize, pbase) = {
                let (sizes, bases, _, _, _) = self.arrays();
                (
                    (
                        bases[i - 1],
                        sizes[i - 1].saturating_add(sizes[i]),
                        0,
                    ),
                    sizes[i - 1],
                    bases[i - 1],
                )
            };
            index_work += self.free_remove(psize, pbase);
            self.coalesce_pair(i - 1, merged);
            i -= 1;
        }
        let (fsize, fbase) = {
            let (sizes, bases, _, _, _) = self.arrays();
            (sizes[i], bases[i])
        };
        index_work += self.free_insert(fsize, fbase);
        self.dealloc_scan_entries =
            self.dealloc_scan_entries.saturating_add(index_work);
    }

    /// Live blocks by size class (power-of-two upper
    /// bound): (count, bytes) per bucket 0..26 for
    /// bounds 32 B..1 GiB. Same bucketing as TLSF's.
    pub fn live_histogram(&self) -> [(u64, u64); 26] {
        let mut out = [(0u64, 0u64); BUCKETS];
        if self.count == 0 {
            return out;
        }
        let (sizes, _, _, _, _) = self.arrays();
        for i in 0..self.count {
            let s = sizes[i];
            if s & ALLOCATED != 0 {
                let size = (s & !ALLOCATED) as usize;
                let e = 63 - (size as u64).leading_zeros() as usize;
                let idx = if size.is_power_of_two() {
                    e.saturating_sub(5)
                } else {
                    e - 4
                };
                let idx = idx.min(BUCKETS - 1);
                out[idx].0 += 1;
                out[idx].1 += size as u64;
            }
        }
        out
    }

    /// Structural self-check for the host tests: entries
    /// tile `[start, end)` exactly in base order, sizes
    /// ≥ 32 and multiples of 16, no two adjacent free
    /// blocks, `used` matches allocated entries, every
    /// allocated user pointer lies inside its block and
    /// is 16-aligned, count within capacity. O(blocks).
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.total == 0 {
            return if self.used == 0 && self.count == 0 {
                Ok(())
            } else {
                Err("non-empty state in empty heap")
            };
        }
        if self.count == 0 || self.count > self.cap {
            return Err("table count out of capacity");
        }
        // start/end alignment is part of the structural
        // invariant (block bases are 16-aligned and sizes
        // are multiples of 16); without this check
        // validate returned Ok on a misaligned-start
        // table (round-37 mirror of the Rattle
        // tlsf-allocator validate).
        if self.end < self.start
            || self.total != self.end - self.start
            || self.start % 16 != 0
            || self.end % 16 != 0
        {
            return Err("window accounting broken");
        }
        let (sizes, bases, users, _, _) = self.arrays();
        let mut addr = 0usize; // offset from start
        let mut used_sum = 0usize;
        let mut prev_free = false;
        for i in 0..self.count {
            let size = (sizes[i] & !ALLOCATED) as usize;
            if bases[i] as usize != addr {
                return Err("table does not tile the window in order");
            }
            if size < MIN_BLOCK || size % 16 != 0 {
                return Err("bad block size in table");
            }
            if addr + size > self.total {
                return Err("block overruns heap end");
            }
            if sizes[i] & ALLOCATED != 0 {
                used_sum += size;
                let user = users[i] as usize;
                if user < addr || user >= addr + size || (self.start + user) % 16 != 0 {
                    return Err("user pointer outside its block");
                }
                prev_free = false;
            } else {
                if prev_free {
                    return Err("adjacent free blocks not coalesced");
                }
                prev_free = true;
            }
            addr += size;
        }
        if addr != self.total {
            return Err("tiling does not end at heap end");
        }
        if used_sum != self.used {
            return Err("used does not match allocated blocks");
        }
        // Free index: sorted by (size, base), one entry
        // per free block, each naming a real free block
        // of that size.
        let (_, _, _, fsizes, fbases) = self.arrays();
        let free_blocks = (0..self.count)
            .filter(|&i| sizes[i] & ALLOCATED == 0)
            .count();
        if self.free_index_count != free_blocks {
            return Err("free index count mismatch");
        }
        for j in 0..self.free_index_count {
            if j > 0
                && (fsizes[j - 1], fbases[j - 1]) >= (fsizes[j], fbases[j])
            {
                return Err("free index not sorted");
            }
            match self.index_of_base(fbases[j]).0 {
                Some(i) if sizes[i] == fsizes[j] => {}
                _ => return Err("free index entry not a free block"),
            }
        }
        Ok(())
    }
}
