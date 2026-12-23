// LENAOS-LINK: 88d6aebb-6899-494f-8f41-febb7c76fbd5 component=ai-partition area=inference mirrored=no
//! GEMV row partitioning for multi-core inference (1.1 SMP slice 1).
//!
//! `gemv` computes `y[r] = dot(W[r], x)` independently per output
//! row `r`: rows share only the read-only `x` and its per-32-block
//! sums. That makes the row range the natural parallel unit —
//! worker `w` of `workers` owns one contiguous range of rows and
//! writes only `y[range]`, so no row is computed twice, no partial
//! sums are combined, and the per-row summation order inside
//! `dequant_dot_xsums` is untouched. Consequence: for a given
//! matrix and `x`, `y` is **bit-identical for every worker count**
//! (1/2/4/6/8/...), provided the partition is exact — disjoint,
//! order-preserving, and covering every row exactly once. This
//! module is that partition, as a pure function with no kernel
//! dependencies so it host-tests standalone
//! (`tests/smp_host_test.rs`) and the in-guest `smptest` command
//! re-checks the same properties on the target.
//!
//! What this does NOT do yet: `gemv`/`gemv_batch` still run the
//! whole row range on the boot CPU. Wiring workers to ranges
//! needs APs online (see `common/smp.rs` and `docs/SMP-1.1.md`)
//! plus per-worker scratch (`row_buf`/`deq` are `&mut` today) and,
//! for a disk-streamed model, a thread-safe weight source
//! (`GgufStream::read_tensor` is `&mut self`; the RAM-cached
//! `cached_range` path is already shareable read-only).

use core::ops::Range;

/// Rows owned by worker `worker` of `workers` for a GEMV with
/// `rows` output rows: one contiguous, balanced range.
///
/// Contract (all verified in `tests/smp_host_test.rs` and the
/// in-guest `smptest`):
/// - Exact cover: ranges for `worker in 0..workers` are pairwise
///   disjoint, in ascending order, and their union is `0..rows`
///   — every row computed exactly once, so the result is
///   bit-identical to the single-worker run.
/// - Balanced: range lengths differ by at most one row; the
///   first `rows % workers` workers take the extra row.
/// - Degenerate inputs fail closed to an empty range:
///   `workers == 0`, `worker >= workers`, or `rows == 0`.
///   `workers > rows` is legal — surplus workers get empty
///   ranges (they simply have nothing to do this GEMV).
///
/// Contiguous rather than strided/block-cyclic: weight rows are
/// streamed sequentially from the model file / RAM cache, so a
/// contiguous range keeps each worker's reads sequential and
/// prefetch-friendly. The only false sharing is `y` at the
/// `workers - 1` range boundaries (one 64-byte line each) —
/// negligible against a whole row range of dequant-dot work.
pub fn gemv_row_partition(rows: usize, workers: usize, worker: usize) -> Range<usize> {
    if workers == 0 || worker >= workers || rows == 0 {
        return 0..0;
    }
    let base = rows / workers;
    let extra = rows % workers;
    // Workers [0, extra) get base+1 rows, the rest base rows.
    // start = worker*base + min(worker, extra); all terms are
    // bounded by rows, so no overflow for any usize rows.
    let start = worker * base + worker.min(extra);
    let len = base + usize::from(worker < extra);
    start..start + len
}

/// Worker count a GEMV of `rows` rows can actually use, capped
/// at `available` online CPUs: never more workers than rows
/// (surplus workers would own empty ranges), never zero when
/// there is work and at least one CPU. Returns 0 only when
/// `rows == 0` or `available == 0` (nothing to do / nowhere to
/// run it — caller treats that as an error, not a silent skip).
pub fn gemv_worker_count(rows: usize, available: usize) -> usize {
    rows.min(available)
}

/// Minimum GEMV elements (rows*cols) per worker before
/// another CPU is worth waking. A GEMV streams the whole
/// weight matrix once: it is memory-bandwidth bound, not
/// compute bound, so past a few workers the extra cores
/// mostly contend for the same DRAM channels and the
/// dispatch/barrier cost is paid for nothing. 256K elements
/// is ~144 KiB of Q4/Q5 weights per worker — well above
/// barrier cost (a generation publish + poll), small enough
/// that a 896x896 projection (802K elements) still uses
/// 3 workers and the 151936x896 vocab head uses every CPU.
/// This is a labelled heuristic, not a measurement: tune it
/// with `ai dotbench` / `smp gemvtest` numbers on real
/// hardware (QEMU TCG ratios do not transfer).
pub const GEMV_MIN_ELEMS_PER_WORKER: usize = 262_144;

/// Bandwidth/work-capped worker count for a GEMV: at most
/// `available` online CPUs, at most one worker per row, and
/// at most one worker per `GEMV_MIN_ELEMS_PER_WORKER`
/// elements. Returns 0 only when there is no work or no CPU
/// (same contract as `gemv_worker_count`); otherwise at
/// least 1. Monotonic non-decreasing in `available`.
pub fn gemv_worker_cap(rows: usize, cols: usize, available: usize) -> usize {
    if rows == 0 || cols == 0 || available == 0 {
        return 0;
    }
    let elems = rows.saturating_mul(cols);
    let by_work = (elems / GEMV_MIN_ELEMS_PER_WORKER).max(1);
    by_work.min(rows).min(available)
}
