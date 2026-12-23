// LENAOS-LINK: 0de41a08-feaf-5b47-a8ce-eaf8b179eae2 component=matmul area=matmul
//! Streaming matrix-vector products over GGUF tensors (LenaOS M3).
//!
//! `y = W x` where `W` is a GGUF tensor stored row-major (each row is
//! one ggml row: `dims[0]` elements, innermost first). Weights are
//! never held whole: one row at a time is paged in through
//! `GgufStream::read_tensor`, dequantised into a caller scratch
//! buffer, dotted with `x`, and dropped. Heap use is one row of
//! bytes + one row of f32, no matter how big the tensor is.
//!
//! GGUF tensor dims are innermost-first, so for a weight matrix
//! `dims[0]` is the row length (input dim) and `dims[1]` the row
//! count (output dim).

use alloc::vec::Vec;

use super::dequant::{dequant_dot_xsums, dequant_row, row_bytes};
use super::math::f16_to_f32;
use super::stream::{GgufStream, StreamError};

/// GEMV row partition for multi-core inference (1.1 SMP
/// slice 1): pure, exact-cover, bit-identical results for any
/// worker count. `gemv` below still runs all rows on the boot
/// CPU until AP workers land; see `partition` module docs.
pub use super::partition::{gemv_row_partition, gemv_worker_count};

/// Map a dequant error string to a StreamError, keeping
/// the round-31 non-finite rejection distinct from a
/// genuinely unknown tensor type.
fn dequant_err(e: &'static str) -> StreamError {
    if e == "non-finite weight" || e == "non-finite dot result" {
        StreamError::NonFiniteWeight
    } else {
        StreamError::UnknownTensorType
    }
}

/// Scalar reference dot product (single accumulator, in order).
/// Kept as the correctness reference for `dot` (`ai dotbench`
/// compares the two) and as the fallback on arches with no SIMD
/// path below.
pub fn dot_scalar(a: &[f32], b: &[f32]) -> f32 {
    // Mismatched lengths dot the common prefix (round 30;
    // the SIMD paths read b up to a.len(), so this was UB).
    let n = a.len().min(b.len());
    let mut s = 0.0f32;
    for i in 0..n {
        s += a[i] * b[i];
    }
    s
}

/// Dot product, SIMD where the target has it (Stage 72): SSE2 on
/// x86_64 (the qemu64 CPU has SSE2 and the build enables
/// +sse,+sse2; cpu::init turns SSE on), NEON on aarch64 (Pi 3/4/5
/// all have it), 4-accumulator scalar elsewhere. Two vector
/// accumulators break the add dependency chain as well as going
/// 4-wide. Summation order differs from `dot_scalar`, so results
/// agree to float rounding, not bit-exactly.
pub fn dot(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let (a, b) = (&a[..n], &b[..n]);
    #[cfg(target_arch = "x86_64")]
    unsafe {
        dot_sse2(a, b)
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        dot_neon(a, b)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        dot_multiacc(a, b)
    }
}

/// Sum of a slice, same SIMD treatment as `dot` (the dequant-dot
/// paths need sum(x) per block for the min/base terms).
pub fn sum_f32(a: &[f32]) -> f32 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        sum_sse2(a)
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        sum_neon(a)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let mut s = [0.0f32; 4];
        let mut chunks = a.chunks_exact(4);
        for c in &mut chunks {
            for i in 0..4 {
                s[i] += c[i];
            }
        }
        let mut total = (s[0] + s[1]) + (s[2] + s[3]);
        for v in chunks.remainder() {
            total += *v;
        }
        total
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn dot_multiacc(a: &[f32], b: &[f32]) -> f32 {
    let mut s = [0.0f32; 4];
    let mut i = 0;
    while i + 4 <= a.len() {
        for j in 0..4 {
            s[j] += a[i + j] * b[i + j];
        }
        i += 4;
    }
    let mut total = (s[0] + s[1]) + (s[2] + s[3]);
    while i < a.len() {
        total += a[i] * b[i];
        i += 1;
    }
    total
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn dot_sse2(a: &[f32], b: &[f32]) -> f32 {
    use core::arch::x86_64::*;
    let n = a.len();
    let mut acc0 = _mm_setzero_ps();
    let mut acc1 = _mm_setzero_ps();
    let mut i = 0usize;
    while i + 8 <= n {
        let va0 = _mm_loadu_ps(a.as_ptr().add(i));
        let vb0 = _mm_loadu_ps(b.as_ptr().add(i));
        let va1 = _mm_loadu_ps(a.as_ptr().add(i + 4));
        let vb1 = _mm_loadu_ps(b.as_ptr().add(i + 4));
        acc0 = _mm_add_ps(acc0, _mm_mul_ps(va0, vb0));
        acc1 = _mm_add_ps(acc1, _mm_mul_ps(va1, vb1));
        i += 8;
    }
    if i + 4 <= n {
        let va = _mm_loadu_ps(a.as_ptr().add(i));
        let vb = _mm_loadu_ps(b.as_ptr().add(i));
        acc0 = _mm_add_ps(acc0, _mm_mul_ps(va, vb));
        i += 4;
    }
    let acc = _mm_add_ps(acc0, acc1);
    // Horizontal sum: [x0 x1 x2 x3] -> x0+x2, x1+x3 -> total.
    let hi = _mm_movehl_ps(acc, acc);
    let s2 = _mm_add_ps(acc, hi);
    let s1 = _mm_add_ss(s2, _mm_shuffle_ps(s2, s2, 1));
    let mut total = _mm_cvtss_f32(s1);
    while i < n {
        total += a[i] * b[i];
        i += 1;
    }
    total
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn sum_sse2(a: &[f32]) -> f32 {
    use core::arch::x86_64::*;
    let n = a.len();
    let mut acc0 = _mm_setzero_ps();
    let mut acc1 = _mm_setzero_ps();
    let mut i = 0usize;
    while i + 8 <= n {
        acc0 = _mm_add_ps(acc0, _mm_loadu_ps(a.as_ptr().add(i)));
        acc1 = _mm_add_ps(acc1, _mm_loadu_ps(a.as_ptr().add(i + 4)));
        i += 8;
    }
    if i + 4 <= n {
        acc0 = _mm_add_ps(acc0, _mm_loadu_ps(a.as_ptr().add(i)));
        i += 4;
    }
    let acc = _mm_add_ps(acc0, acc1);
    let hi = _mm_movehl_ps(acc, acc);
    let s2 = _mm_add_ps(acc, hi);
    let s1 = _mm_add_ss(s2, _mm_shuffle_ps(s2, s2, 1));
    let mut total = _mm_cvtss_f32(s1);
    while i < n {
        total += a[i];
        i += 1;
    }
    total
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn dot_neon(a: &[f32], b: &[f32]) -> f32 {
    use core::arch::aarch64::*;
    let n = a.len();
    let mut acc0 = vdupq_n_f32(0.0);
    let mut acc1 = vdupq_n_f32(0.0);
    let mut i = 0usize;
    while i + 8 <= n {
        let va0 = vld1q_f32(a.as_ptr().add(i));
        let vb0 = vld1q_f32(b.as_ptr().add(i));
        let va1 = vld1q_f32(a.as_ptr().add(i + 4));
        let vb1 = vld1q_f32(b.as_ptr().add(i + 4));
        acc0 = vaddq_f32(acc0, vmulq_f32(va0, vb0));
        acc1 = vaddq_f32(acc1, vmulq_f32(va1, vb1));
        i += 8;
    }
    if i + 4 <= n {
        let va = vld1q_f32(a.as_ptr().add(i));
        let vb = vld1q_f32(b.as_ptr().add(i));
        acc0 = vaddq_f32(acc0, vmulq_f32(va, vb));
        i += 4;
    }
    let acc = vaddq_f32(acc0, acc1);
    let pair = vpadd_f32(vget_low_f32(acc), vget_high_f32(acc));
    let mut total = vget_lane_f32::<0>(vpadd_f32(pair, pair));
    while i < n {
        total += a[i] * b[i];
        i += 1;
    }
    total
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn sum_neon(a: &[f32]) -> f32 {
    use core::arch::aarch64::*;
    let n = a.len();
    let mut acc0 = vdupq_n_f32(0.0);
    let mut acc1 = vdupq_n_f32(0.0);
    let mut i = 0usize;
    while i + 8 <= n {
        acc0 = vaddq_f32(acc0, vld1q_f32(a.as_ptr().add(i)));
        acc1 = vaddq_f32(acc1, vld1q_f32(a.as_ptr().add(i + 4)));
        i += 8;
    }
    if i + 4 <= n {
        acc0 = vaddq_f32(acc0, vld1q_f32(a.as_ptr().add(i)));
        i += 4;
    }
    let acc = vaddq_f32(acc0, acc1);
    let pair = vpadd_f32(vget_low_f32(acc), vget_high_f32(acc));
    let mut total = vget_lane_f32::<0>(vpadd_f32(pair, pair));
    while i < n {
        total += a[i];
        i += 1;
    }
    total
}

/// `dst[i] += a * src[i]` (Stage 77): the Piper conv inner
/// loop and Whisper's attention weighted-sum, SIMD where
/// the target has it (SSE2 / NEON, 8-wide unrolled), scalar
/// elsewhere. Bit-exact vs the scalar loop (same per-element
/// multiply-add order; no FMA contraction in either path).
pub fn axpy(dst: &mut [f32], a: f32, src: &[f32]) {
    // Round 37: common prefix only -- dst longer than
    // src read out of bounds in the SIMD paths (only a
    // debug_assert guarded it), as dot/sum_f32 already
    // do. Exact float semantics kept in the kernel;
    // the Rattle copy saturates (no Err channel).
    let n = dst.len().min(src.len());
    let dst = &mut dst[..n];
    let src = &src[..n];
    #[cfg(target_arch = "x86_64")]
    unsafe {
        axpy_sse2(dst, a, src)
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        axpy_neon(dst, a, src)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d += a * s;
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn axpy_sse2(dst: &mut [f32], a: f32, src: &[f32]) {
    use core::arch::x86_64::*;
    let n = dst.len();
    let va = _mm_set1_ps(a);
    let mut i = 0usize;
    while i + 8 <= n {
        let d0 = _mm_loadu_ps(dst.as_ptr().add(i));
        let s0 = _mm_loadu_ps(src.as_ptr().add(i));
        _mm_storeu_ps(dst.as_mut_ptr().add(i), _mm_add_ps(d0, _mm_mul_ps(va, s0)));
        let d1 = _mm_loadu_ps(dst.as_ptr().add(i + 4));
        let s1 = _mm_loadu_ps(src.as_ptr().add(i + 4));
        _mm_storeu_ps(
            dst.as_mut_ptr().add(i + 4),
            _mm_add_ps(d1, _mm_mul_ps(va, s1)),
        );
        i += 8;
    }
    while i < n {
        dst[i] += a * src[i];
        i += 1;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn axpy_neon(dst: &mut [f32], a: f32, src: &[f32]) {
    use core::arch::aarch64::*;
    let n = dst.len();
    let va = vdupq_n_f32(a);
    let mut i = 0usize;
    while i + 8 <= n {
        let d0 = vld1q_f32(dst.as_ptr().add(i));
        let s0 = vld1q_f32(src.as_ptr().add(i));
        vst1q_f32(dst.as_mut_ptr().add(i), vaddq_f32(d0, vmulq_f32(va, s0)));
        let d1 = vld1q_f32(dst.as_ptr().add(i + 4));
        let s1 = vld1q_f32(src.as_ptr().add(i + 4));
        vst1q_f32(
            dst.as_mut_ptr().add(i + 4),
            vaddq_f32(d1, vmulq_f32(va, s1)),
        );
        i += 8;
    }
    while i < n {
        dst[i] += a * src[i];
        i += 1;
    }
}

/// Read row `row` of tensor `idx` and dequantise it into `out`
/// (`out.len()` must equal the tensor's row length). `row_buf` is a
/// reusable byte scratch buffer, grown to one row's bytes.
pub fn read_dequant_row(
    stream: &mut GgufStream,
    idx: usize,
    row: usize,
    out: &mut [f32],
    row_buf: &mut Vec<u8>,
) -> Result<(), StreamError> {
    let (cols, ty) = {
        let t = stream
            .parsed
            .tensors
            .get(idx)
            .ok_or(StreamError::BadTensorIndex)?;
        if t.dims.len() < 2 {
            return Err(StreamError::BadTensorIndex);
        }
        (
            usize::try_from(t.dims[0]).map_err(|_| StreamError::BadTensorIndex)?,
            t.ty,
        )
    };
    if out.len() != cols {
        return Err(StreamError::BadTensorIndex);
    }
    let rb = row_bytes(ty, cols).ok_or(StreamError::UnknownTensorType)?;
    // Round 37: checked u64 offset (row * rb wrapped in
    // usize and could alias a low row).
    let off = (row as u64)
        .checked_mul(rb as u64)
        .ok_or(StreamError::TensorTruncated)?;
    if let Some(bytes) = stream.cached_range(idx, off, rb) {
        return dequant_row(ty, bytes, out).map_err(dequant_err);
    }
    if row_buf.len() < rb {
        row_buf.resize(rb, 0);
    }
    let n = stream.read_tensor(idx, off, &mut row_buf[..rb])?;
    if n != rb {
        return Err(StreamError::TensorTruncated);
    }
    dequant_row(ty, &row_buf[..rb], out).map_err(dequant_err)
}

/// Read a whole small tensor (norm weights, biases) as f32. Only F32
/// and F16 tensors are accepted — quantised tensors go through
/// `read_dequant_row` / `gemv` instead.
pub fn read_f32_tensor(
    stream: &mut GgufStream,
    idx: usize,
    out: &mut Vec<f32>,
) -> Result<(), StreamError> {
    let (n64, ty) = {
        let t = stream
            .parsed
            .tensors
            .get(idx)
            .ok_or(StreamError::BadTensorIndex)?;
        (t.n_elements(), t.ty)
    };
    if ty != 0 && ty != 1 {
        return Err(StreamError::UnknownTensorType);
    }
    // Round 37: element cap + checked size (crafted
    // dims wrapped n * elem_bytes / panicked in
    // reserve before the truncated check).
    if n64 > 67_108_864 {
        return Err(StreamError::TensorTruncated);
    }
    let n = usize::try_from(n64).map_err(|_| StreamError::TensorTruncated)?;
    let elem_bytes = if ty == 0 { 4 } else { 2 };
    let size = n
        .checked_mul(elem_bytes)
        .ok_or(StreamError::TensorTruncated)?;
    let mut buf = alloc::vec![0u8; size];
    let got = stream.read_tensor(idx, 0, &mut buf)?;
    if got != size {
        return Err(StreamError::TensorTruncated);
    }
    out.clear();
    out.reserve(n);
    for i in 0..n {
        let v = if ty == 0 {
            let b = buf
                .get(i * 4..i * 4 + 4)
                .ok_or(StreamError::TensorTruncated)?;
            f32::from_le_bytes(b.try_into().unwrap_or([0; 4]))
        } else {
            let b = buf
                .get(i * 2..i * 2 + 2)
                .ok_or(StreamError::TensorTruncated)?;
            f16_to_f32(u16::from_le_bytes(b.try_into().unwrap_or([0; 2])))
        };
        // Round 31: norm/bias weights are rejected at load
        // if non-finite, never clamped to zero.
        if !v.is_finite() {
            out.clear();
            return Err(StreamError::NonFiniteWeight);
        }
        out.push(v);
    }
    Ok(())
}

// LENAOS-LINK: 69b56a5a-fcc2-46b0-bf05-5f054ccb21cf component=smp-pool area=smp mirrored=no
/// Slice 2 inference pool: parallel GEMV over a RAM-cached
/// tensor. Workers own disjoint row ranges (exact cover, so
/// `y` is bit-identical to the single-core loop: same
/// `dequant_dot_xsums` per row, same summation order).
/// Only the cached path is shareable — a disk-streamed
/// tensor goes through `&mut GgufStream` + FAT32, which stay
/// boot-CPU-only. Worker count is bandwidth/work-capped
/// (`gemv_worker_cap`); with one CPU online, a small matrix,
/// or an uncached tensor this returns None and the caller
/// runs the original loop unchanged. On dispatch timeout or
/// a dequant error it also returns None: the caller
/// recomputes single-core (job ranges are idempotent, and
/// the context is leaked in that case so a slow AP never
/// reads freed memory).
struct GemvPoolCtx {
    ty: u32,
    base: *const u8,
    rb: usize,
    x: *const f32,
    cols: usize,
    xsums: *const f32,
    nblocks: usize,
    y: *mut f32,
    error: core::sync::atomic::AtomicU32,
}

extern "C" fn gemv_pool_range(ctx: u64, start: usize, end: usize) {
    // AP-safe: no alloc, no locks, no console. Reads shared
    // weights/x/xsums, writes only y[start..end].
    let c = unsafe { &*(ctx as *const GemvPoolCtx) };
    let x = unsafe { core::slice::from_raw_parts(c.x, c.cols) };
    let xsums = unsafe { core::slice::from_raw_parts(c.xsums, c.nblocks) };
    for r in start..end {
        let bytes = unsafe {
            core::slice::from_raw_parts(c.base.add(r * c.rb), c.rb)
        };
        match dequant_dot_xsums(c.ty, bytes, x, xsums) {
            Ok(v) => unsafe { *c.y.add(r) = v },
            Err(_) => {
                c.error.store(1, core::sync::atomic::Ordering::Relaxed);
            }
        }
    }
}

static POOL_DISPATCHES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
static POOL_AP_ROWS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
static POOL_FALLBACKS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// (dispatches, rows computed by APs, fallbacks to
/// single-core after a pooled attempt) since boot.
pub fn pool_stats() -> (u64, u64, u64) {
    use core::sync::atomic::Ordering::Relaxed;
    (POOL_DISPATCHES.load(Relaxed), POOL_AP_ROWS.load(Relaxed),
     POOL_FALLBACKS.load(Relaxed))
}

fn gemv_pool(stream: &GgufStream, idx: usize, ty: u32, rb: usize,
             rows: usize, cols: usize, x: &[f32], xsums: &[f32],
             y: &mut [f32]) -> Option<()>
{
    use core::sync::atomic::Ordering::Relaxed;
    let online = crate::smp::online_count();
    let workers = super::partition::gemv_worker_cap(rows, cols, online);
    if workers < 2 { return None; }
    let total = rows.checked_mul(rb)?;
    let bytes = stream.cached_range(idx, 0, total)?;
    let ctx = alloc::boxed::Box::new(GemvPoolCtx {
        ty,
        base: bytes.as_ptr(),
        rb,
        x: x.as_ptr(),
        cols,
        xsums: xsums.as_ptr(),
        nblocks: xsums.len(),
        y: y.as_mut_ptr(),
        error: core::sync::atomic::AtomicU32::new(0),
    });
    crate::drivers::timer::watchdog_kick();
    // Bounded ack poll. Generous because QEMU TCG APs are
    // slow and the spinning boot CPU competes for host CPU;
    // a wedged AP costs one stall, then single-core
    // recompute, and the next GEMV retries the pool.
    let outcome = crate::smp::dispatch(
        crate::smp::JOB_GEMV, rows, workers,
        &*ctx as *const GemvPoolCtx as u64,
        gemv_pool_range, 500_000_000)?;
    if outcome.completed && ctx.error.load(Relaxed) == 0 {
        POOL_DISPATCHES.fetch_add(1, Relaxed);
        POOL_AP_ROWS.fetch_add(outcome.ap_rows as u64, Relaxed);
        Some(())
    } else {
        // A slow AP may still read ctx / write identical y
        // values: leak the context, recompute single-core.
        alloc::boxed::Box::leak(ctx);
        POOL_FALLBACKS.fetch_add(1, Relaxed);
        None
    }
}

/// `y = W x` for tensor `idx` (`W` is `[rows, cols]`, `x.len() ==
/// cols`, `y.len() == rows`). Streams one row at a time; `row_buf`
/// and `deq` are reusable scratch buffers.
pub fn gemv(
    stream: &mut GgufStream,
    idx: usize,
    x: &[f32],
    y: &mut [f32],
    row_buf: &mut Vec<u8>,
    deq: &mut Vec<f32>,
) -> Result<(), StreamError> {
    let (cols, rows) = {
        let t = stream
            .parsed
            .tensors
            .get(idx)
            .ok_or(StreamError::BadTensorIndex)?;
        if t.dims.len() < 2 {
            return Err(StreamError::BadTensorIndex);
        }
        (
            usize::try_from(t.dims[0]).map_err(|_| StreamError::BadTensorIndex)?,
            usize::try_from(t.dims[1]).map_err(|_| StreamError::BadTensorIndex)?,
        )
    };
    if x.len() != cols || y.len() != rows {
        return Err(StreamError::BadTensorIndex);
    }
    // Round 37: row_bytes (MAX_COLS) checked before
    // sizing the xsums scratch from cols.
    let ty = stream.parsed.tensors[idx].ty;
    let rb = row_bytes(ty, cols).ok_or(StreamError::UnknownTensorType)?;
    // Per-32-block sums of x, computed once for the whole matrix
    // (the min/base terms need them; per-row recomputation was
    // measurably slower than the scalar path, Stage 72 bench).
    // Stored in the caller's `deq` scratch.
    let nblocks = cols / 32;
    if deq.len() < nblocks {
        deq.resize(nblocks, 0.0);
    }
    for b in 0..nblocks {
        deq[b] = sum_f32(&x[b * 32..(b + 1) * 32]);
    }
    // Slice 2: pooled GEMV when APs are online and the
    // tensor is RAM-cached; None = original loop below.
    if gemv_pool(stream, idx, ty, rb, rows, cols, x,
                 &deq[..nblocks], y).is_some()
    {
        return Ok(());
    }
    if row_buf.len() < rb {
        row_buf.resize(rb, 0);
    }
    for r in 0..rows {
        // Stage 74: a disk-streamed 1.5B forward pass reads
        // ~1.1 GB and can exceed the 120 s watchdog between the
        // per-token kicks in transformer::forward; stamp
        // progress inside the row loop too (cheap atomic store).
        if r % 4096 == 0 {
            crate::drivers::timer::watchdog_kick();
        }
        // Zero-copy row view when RAM-cached (Stage 74): no
        // per-row memcpy of the weights.
        if let Some(bytes) = stream.cached_range(idx, (r as u64).saturating_mul(rb as u64), rb) {
            y[r] = dequant_dot_xsums(ty, bytes, x, &deq[..nblocks])
                .map_err(dequant_err)?;
            continue;
        }
        let n = stream.read_tensor(idx, (r as u64).saturating_mul(rb as u64), &mut row_buf[..rb])?;
        if n != rb {
            return Err(StreamError::TensorTruncated);
        }
        y[r] = dequant_dot_xsums(ty, &row_buf[..rb], x, &deq[..nblocks])
            .map_err(dequant_err)?;
    }
    Ok(())
}

/// Batched GEMV for prefill (Stage 72): `ys[b] = W xs[b]` for
/// `batch` activation vectors sharing one weight matrix. Each
/// weight row is READ once, then the fused dequant-dot runs per
/// activation vector. Measured reasoning: on a disk-streamed
/// model the row-read sharing is a ~5x prefill win (mid toy,
/// `ai dotbench`); on a RAM-cached model, dequantising the row
/// to an f32 buffer and SIMD-dotting it per token was SLOWER
/// than the fused per-token dot (buffer+SIMD Q5_0 measured
/// 0.58x fused), so the unpack is deliberately not shared —
/// batched then costs about the same compute as single-token
/// prefill and never much worse. `xs` is flat `[batch][cols]`,
/// `ys` flat `[batch][rows]`; `deq` is scratch for the
/// per-batch x block sums.
pub fn gemv_batch(
    stream: &mut GgufStream,
    idx: usize,
    xs: &[f32],
    ys: &mut [f32],
    batch: usize,
    row_buf: &mut Vec<u8>,
    deq: &mut Vec<f32>,
) -> Result<(), StreamError> {
    let (cols, rows) = {
        let t = stream
            .parsed
            .tensors
            .get(idx)
            .ok_or(StreamError::BadTensorIndex)?;
        if t.dims.len() < 2 {
            return Err(StreamError::BadTensorIndex);
        }
        (
            usize::try_from(t.dims[0]).map_err(|_| StreamError::BadTensorIndex)?,
            usize::try_from(t.dims[1]).map_err(|_| StreamError::BadTensorIndex)?,
        )
    };
    // Round 37: checked products (batch * cols wrapped
    // to a small length and hung / indexed OOB).
    let xs_need = batch
        .checked_mul(cols)
        .ok_or(StreamError::BadTensorIndex)?;
    let ys_need = batch
        .checked_mul(rows)
        .ok_or(StreamError::BadTensorIndex)?;
    if batch == 0 || xs.len() != xs_need || ys.len() != ys_need {
        return Err(StreamError::BadTensorIndex);
    }
    let ty = stream.parsed.tensors[idx].ty;
    let rb = row_bytes(ty, cols).ok_or(StreamError::UnknownTensorType)?;
    if row_buf.len() < rb {
        row_buf.resize(rb, 0);
    }
    // Per-batch, per-32-block sums of x (min/base terms).
    let nblocks = cols / 32;
    let deq_need = batch
        .checked_mul(nblocks)
        .ok_or(StreamError::BadTensorIndex)?;
    if deq.len() < deq_need {
        deq.resize(deq_need, 0.0);
    }
    for b in 0..batch {
        for blk in 0..nblocks {
            deq[b * nblocks + blk] =
                sum_f32(&xs[b * cols + blk * 32..b * cols + (blk + 1) * 32]);
        }
    }
    for r in 0..rows {
        if r % 4096 == 0 {
            crate::drivers::timer::watchdog_kick();
        }
        // Zero-copy row view when RAM-cached (Stage 74), as in gemv.
        if let Some(bytes) = stream.cached_range(idx, (r as u64).saturating_mul(rb as u64), rb) {
            for b in 0..batch {
                ys[b * rows + r] = dequant_dot_xsums(
                    ty,
                    bytes,
                    &xs[b * cols..(b + 1) * cols],
                    &deq[b * nblocks..(b + 1) * nblocks],
                )
                .map_err(dequant_err)?;
            }
            continue;
        }
        let n = stream.read_tensor(idx, (r as u64).saturating_mul(rb as u64), &mut row_buf[..rb])?;
        if n != rb {
            return Err(StreamError::TensorTruncated);
        }
        for b in 0..batch {
            ys[b * rows + r] = dequant_dot_xsums(
                ty,
                &row_buf[..rb],
                &xs[b * cols..(b + 1) * cols],
                &deq[b * nblocks..(b + 1) * nblocks],
            )
            .map_err(dequant_err)?;
        }
    }
    Ok(())
}

/// Synthetic f32 GEMV pool self-test (`smp gemvtest`):
/// deterministic matrix, single-core reference vs pooled
/// dispatch, bit-exact comparison, repeated dispatches so
/// generation/ack reuse is exercised. Returns
/// (bit_exact, workers, ap_rows_per_dispatch, single_ms,
/// pool_ms) over 20 iterations each. With one CPU online
/// workers=1/ap_rows=0 and the comparison is trivially
/// exact — the caller labels that, it is not pool evidence.
pub fn pool_selftest(rows: usize, cols: usize)
    -> (bool, usize, usize, u64, u64)
{
    struct Ctx {
        w: *const f32,
        cols: usize,
        x: *const f32,
        y: *mut f32,
    }
    extern "C" fn range(ctx: u64, start: usize, end: usize) {
        let c = unsafe { &*(ctx as *const Ctx) };
        let x = unsafe { core::slice::from_raw_parts(c.x, c.cols) };
        for r in start..end {
            let row = unsafe {
                core::slice::from_raw_parts(c.w.add(r * c.cols), c.cols)
            };
            unsafe { *c.y.add(r) = dot(row, x) };
        }
    }
    let mut seed = 0x9E37_79B9u32;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        ((seed % 2001) as f32 - 1000.0) / 256.0
    };
    let w: Vec<f32> = (0..rows * cols).map(|_| rnd()).collect();
    let x: Vec<f32> = (0..cols).map(|_| rnd()).collect();
    let mut y_ref = alloc::vec![0.0f32; rows];
    let t0 = crate::drivers::timer::elapsed_ms();
    for _ in 0..20 {
        for r in 0..rows {
            y_ref[r] = dot(&w[r * cols..(r + 1) * cols], &x);
        }
    }
    let single_ms = crate::drivers::timer::elapsed_ms().saturating_sub(t0);
    let workers = super::partition::gemv_worker_cap(
        rows, cols, crate::smp::online_count());
    let mut y_pool = alloc::vec![f32::NAN; rows];
    // Boxed so a timed-out dispatch can leak it: an AP that
    // has not started yet dereferences ctx when it wakes.
    let ctx = alloc::boxed::Box::new(Ctx {
        w: w.as_ptr(), cols, x: x.as_ptr(), y: y_pool.as_mut_ptr(),
    });
    let t0 = crate::drivers::timer::elapsed_ms();
    let mut outcome = None;
    for _ in 0..20 {
        for v in y_pool.iter_mut() { *v = f32::NAN; }
        outcome = crate::smp::dispatch(
            crate::smp::JOB_GEMV, rows, workers.max(1),
            &*ctx as *const Ctx as u64, range, 500_000_000);
        match outcome {
            Some(o) if o.completed => {}
            _ => break,
        }
    }
    let pool_ms = crate::drivers::timer::elapsed_ms().saturating_sub(t0);
    if !outcome.map(|o| o.completed).unwrap_or(false) && workers > 1 {
        // Timed-out dispatch: a slow AP may still read w/x
        // and write y_pool through ctx. Leak the buffers
        // rather than free memory an AP is touching.
        alloc::boxed::Box::leak(ctx);
        core::mem::forget(w);
        core::mem::forget(x);
        core::mem::forget(y_pool);
        return (false, workers, 0, single_ms, pool_ms);
    }
    let bit_exact = outcome.map(|o| o.completed).unwrap_or(false)
        && y_ref.iter().zip(y_pool.iter())
            .all(|(a, b)| a.to_bits() == b.to_bits());
    let (workers_used, ap_rows) = outcome
        .map(|o| (o.workers, o.ap_rows)).unwrap_or((0, 0));
    (bit_exact, workers_used, ap_rows, single_ms, pool_ms)
}
