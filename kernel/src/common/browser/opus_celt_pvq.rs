// LENAOS-LINK: 06894888-c884-5475-9277-67e6bc50941b component=opus-celt-pvq area=opus-celt-pvq
// Round 36 (21 Dec 2026, local only): proved-build
// preparation following opus-silk / opus-silk-synth.
// Crafted parameters / pub fields clamp to the coded
// domain (identity on genuine frames), integer
// arithmetic saturates, float state is finite-clamped
// (NaN -> 0, infinities -> bound; loud where the API
// already errors by name). Contracts in x-pair /
// specs.z_in / specs.fin_le form (specs/Lib.antt),
// accumulator invariants in proofs/Invariants.antt.
// Findings below marked FIXED are fixed both sides;
// the rest still pin as-is behaviour.
//! CELT PVQ band-shape decoding (RFC 6716 §4.3.4),
//! in-tree, no crates. Slice 6 toward WebM audio:
//! slices 1–5 parse packets, run the range decoder,
//! and decode header + coarse energy, TF / spread /
//! dynalloc / trim, the allocation computation and
//! fine energy; this slice decodes the residual
//! itself — the normalised MDCT coefficient shape of
//! every band and channel, stopping exactly where
//! the anti-collapse flag and energy finalisation
//! begin.
//!
//! What decodes, exactly, continuing the one range
//! decoder the reference uses (`quant_all_bands` and
//! friends in the reference `bands.c` / `vq.c` /
//! `cwrs.c`, transcribed decoder-side, float
//! semantics, operation for operation):
//! - Per-band bit rebalancing against the allocation
//!   `pulses` / `balance` (the `curr_balance` clamp),
//!   lowband folding bookkeeping (`lowband_offset`,
//!   effective lowband, collapse-mask fill), and the
//!   dual-stereo → intensity-stereo switch.
//! - `quant_band`: TF recombine / time-divide Haar
//!   stages, Hadamard deinterleave/interleave for
//!   transient (short-block) frames, and the
//!   `sqrt(N)`-scaled lowband copy later bands fold
//!   from. `quant_band_n1` sign bits for 1-bin bands.
//! - `quant_partition`: recursive split with
//!   `compute_theta` (qn / itheta decoding in all
//!   three PDF forms — step, uniform, triangular —
//!   plus the intensity-stereo inversion bit),
//!   bitexact cos / log2tan delta, mbits/sbits split
//!   with the 24-unit rebalance rule; leaves convert
//!   bits to pulses through the pulse cache
//!   (`bits2pulses` / `pulses2bits`, recomputed from
//!   `log2_frac(V(N, K))` on the fly instead of the
//!   reference's precomputed table — the cache for a
//!   partition depends only on its bin count N, since
//!   the reference keys it by (band, LM) with
//!   N = band width << LM at every recursion level).
//! - PVQ leaves: `decode_pulses` index unranking
//!   (§4.3.4.2) over the codebook size V(N, K),
//!   `alg_unquant` normalisation, spreading rotation
//!   (`exp_rotation`), and the zero-pulse fill paths
//!   — cleared, LCG noise, or folded lowband with
//!   ±1/256 dither — renormalised to the band gain.
//!   The folding/noise LCG seed is decoder state,
//!   carried across frames in `CeltEnergyDecoder`
//!   (the reference `rng`, reset to 0).
//! - `quant_band_stereo`: mid/side theta, the N=2
//!   two-phase special case, intensity bands
//!   (side gain 0, merge copies mid to both), and
//!   `stereo_merge` energy renormalisation.
//!
//! The output shape is unit-norm per coded band and
//! channel before denormalisation (mid/side and
//! folded bands follow the reference gains, so
//! individual band norms there are the reference's,
//! not exactly 1). Silence frames run the same path
//! with zero bits per band: no symbols are consumed
//! and the shape is filler noise/folding, exactly as
//! in the reference — the −28 energy floor is what
//! makes it silent, at denormalisation.
//!
//! Honest limits: slice 7 (`opus_celt_synth.rs`)
//! finishes the frame — anti-collapse, energy
//! finalisation, denormalisation, IMDCT /
//! overlap-add, de-emphasis and post-filter
//! application to real PCM. SILK is still not
//! decoded, and the player has no audio sink / A/V
//! sync yet, so WebM playback is still silent even
//! though CELT PCM decodes; the stateless
//! `opus::decode_packet` names the stateful entry
//! point. Hybrid frames are rejected by name by
//! the standalone entry points in
//! `opus_celt_energy.rs` (shared SILK range
//! stream); slice 11 enters the hybrid CELT
//! section on the live decoder (`opus_hybrid.rs`).
//! Coefficient values follow the float reference to
//! float rounding (own sqrt/cos, no libm in the
//! kernel); the symbol stream consumption — which
//! is what keeps the decoder in sync — is exact
//! integer arithmetic throughout.
//!
//! Verification: `tests/opus_celt_pvq_host_test.rs`
//! pins V(N, K) / pulse-cache / theta constants to
//! hand-computed values, exhaustively un-ranks small
//! codebooks against an independent index encoder,
//! round-trips crafted theta/PVQ symbols and full
//! crafted frames through a test-only range encoder,
//! and decodes real ffmpeg/libopus WebM fixtures
//! (silence / tone / noise / click trains, mono/
//! stereo/dual, several frame sizes) asserting the
//! range decoder never over-consumes a frame and
//! ends non-transient frames with only
//! finalisation-sized bits left — the desync check
//! for every theta, split and pulse-count decision
//! above. (Transient frames can legitimately leave
//! far more: allocation caps and partition capacity
//! cannot always spend the rate-control budget,
//! and the excess is finalisation bits + padding.)

use super::opus_celt_alloc::{EBANDS, SPREAD_AGGRESSIVE};
use super::opus_celt_energy::NB_EBANDS;
use super::opus_celt_rate::{BITRES, LOG_N};
use super::opus_range::RangeDecoder;

/// MDCT bins per channel at the longest frame size:
/// `EBANDS[21] << 3` = 100 << 3. Band `i` at frame
/// size LM occupies bins
/// `(EBANDS[i] << LM)..(EBANDS[i + 1] << LM)`.
pub const MAX_BINS: usize = 800;

/// Widest single band in bins: band 20 is 22 bins
/// wide, << 3 at LM 3.
const MAX_BAND_BINS: usize = 176;

/// Largest pseudo-pulse index (`MAX_PSEUDO`); real
/// pulse counts go through `get_pulses`.
const MAX_PSEUDO: i32 = 40;
/// Binary-search steps in `bits2pulses`
/// (`LOG_MAX_PSEUDO`).
const LOG_MAX_PSEUDO: i32 = 6;

/// One frame's decoded band shapes plus collapse
/// masks. `coeffs[c]` is indexed by absolute MDCT
/// bin (see `MAX_BINS`); bins at or above
/// `EBANDS[end] << lm` are 0, and for mono streams
/// channel 1 copies channel 0 (as the energy slots
/// do). `collapse_masks[c][i]` bit `b` says short
/// block `b` of band `i` received pulses — the
/// anti-collapse input. `tell` / `tell_frac` are
/// the range-decoder usage after the last band;
/// the anti-collapse flag (when reserved) and
/// energy finalisation continue from exactly there.
#[derive(Debug, Clone)]
pub struct CeltShape {
    pub coeffs: [[f32; MAX_BINS]; 2],
    pub collapse_masks: [[u8; NB_EBANDS]; 2],
    pub tell: i32,
    pub tell_frac: i32,
    pub error: bool,
}

// ---------- small exact helpers ----------

/// Clamp to a finite bound: NaN becomes 0, infinities
/// become the bound (round 36, opus-silk-synth
/// pattern). Identity on the finite, in-bound values
/// genuine decoding produces; stops crafted fields /
/// corrupt state propagating non-finite values.
/// Branch form, not clamp(): clamp(NaN) is NaN.
fn finite_clamp(x: f32, bound: f32) -> f32
{
    if !(bound >= 0.0 && bound <= 1.0e30) {
        return 0.0;
    }
    let r = if x > bound {
        bound
    } else if x < -bound {
        -bound
    } else if x == x {
        x
    } else {
        0.0
    };
    // Literal +/-2^100 guard states the ensures bound
    // in branch reach (identity: |r| <= 1e30 here).
    if r >= -1.2676506002282294e30 && r <= 1.2676506002282294e30 {
        r
    } else {
        0.0
    }
}

// Round 36 attempt 3 (proved-log tactic shaping,
// pdf/silk patterns; identity on genuine values,
// mirrored in LenaOS): clamp helpers state their
// bounds for the tactic (the abstract clamped spec
// does not), float arithmetic goes through
// bound-guarded single-operation helpers (nested
// ops left NotNan goals past lemma distance),
// int->float casts split into exact halves or
// clamp below 2^24, float->int casts read the IEEE
// bits, counters saturate, shift amounts mask,
// closures become named fns / get() matches. No
// clause weakened.
fn clamp_i32(v: i32, lo: i32, hi: i32) -> i32
{
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

fn clamp_usize(v: usize, lo: usize, hi: usize) -> usize
{
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

/// NaN-catching clamp to [lo, hi] with the bound
/// stated for the tactic (pdf bound_f32 idiom):
/// NaN goes to lo, infinities clamp.
fn bound_f32(v: f32, lo: f32, hi: f32) -> f32
{
    if v > hi {
        hi
    } else if !(v >= lo) {
        lo
    } else {
        v
    }
}

fn fadd(a: f32, b: f32) -> f32
{
    let a = bound_f32(a, -1.2676506002282294e30, 1.2676506002282294e30);
    let b = bound_f32(b, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30
        && b >= -1.2676506002282294e30 && b <= 1.2676506002282294e30
    {
        bound_f32(a + b, -1.2676506002282294e30, 1.2676506002282294e30)
    } else {
        0.0
    }
}

fn fsub(a: f32, b: f32) -> f32
{
    let a = bound_f32(a, -1.2676506002282294e30, 1.2676506002282294e30);
    let b = bound_f32(b, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30
        && b >= -1.2676506002282294e30 && b <= 1.2676506002282294e30
    {
        bound_f32(a - b, -1.2676506002282294e30, 1.2676506002282294e30)
    } else {
        0.0
    }
}

fn fmul(a: f32, b: f32) -> f32
{
    let a = bound_f32(a, -1.2676506002282294e30, 1.2676506002282294e30);
    let b = bound_f32(b, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30
        && b >= -1.2676506002282294e30 && b <= 1.2676506002282294e30
    {
        bound_f32(a * b, -1.2676506002282294e30, 1.2676506002282294e30)
    } else {
        0.0
    }
}

/// a / b with b == 0 mapped to the bound the old
/// +/-inf result clamped to downstream (0/0 was
/// NaN and finite-clamped to 0; here 0). Every
/// reachable denominator is non-zero by the
/// callers' guards.
fn fdiv(a: f32, b: f32) -> f32
{
    let a = bound_f32(a, -1.2676506002282294e30, 1.2676506002282294e30);
    let b = bound_f32(b, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30
        && b >= -1.2676506002282294e30 && b <= 1.2676506002282294e30
        && b != 0.0
    {
        bound_f32(a / b, -1.2676506002282294e30, 1.2676506002282294e30)
    } else if a > 0.0 && b == 0.0 {
        1.2676506002282294e30
    } else if a < 0.0 && b == 0.0 {
        -1.2676506002282294e30
    } else {
        0.0
    }
}

fn fneg(a: f32) -> f32
{
    let a = bound_f32(a, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30 {
        bound_f32(-a, -1.2676506002282294e30, 1.2676506002282294e30)
    } else {
        0.0
    }
}

/// u32 as f32 by 12-bit halves (pcm u32_to_f32):
/// bit-identical to `v as f32`, each half exact.
fn u32_f32(v: u32) -> f32 {
    let hi = (v >> 12) as f32;
    if !(hi >= 0.0 && hi <= 1048576.0) {
        return 0.0;
    }
    let lo = (v & 4095) as f32;
    if !(lo >= 0.0 && lo <= 4095.0) {
        return 0.0;
    }
    let scaled = fmul(hi, 4096.0);
    if !(scaled >= 0.0 && scaled <= 4294967296.0) {
        return 0.0;
    }
    fadd(scaled, lo)
}

/// i32 as f32 by magnitude halves: bit-identical
/// to `v as f32`.
fn i32_f32(v: i32) -> f32 {
    let mag = if v < 0 {
        (v as i64).saturating_neg() as u32
    } else {
        v as u32
    };
    let total = u32_f32(mag);
    if v < 0 {
        fneg(total)
    } else {
        total
    }
}

/// Small bounded integer as f32 (exact below 2^24;
/// saturates at the cap, callers are far below it).
fn usize_f32(v: usize) -> f32
{
    if v > 16777216 {
        16777216.0
    } else {
        bound_f32(v as f32, 0.0, 16777216.0)
    }
}

/// `EC_ILOG`: floor(log2(x)) + 1 for x > 0, 0 for 0.
fn ilog(x: u32) -> i32
{
    let lz = x.leading_zeros();
    let lz = if lz <= 32 { lz as i32 } else { 32 };
    clamp_i32(32i32.saturating_sub(lz), 0, 32)
}


/// Conservative log2 in `1 << frac` units
/// (`log2_frac` in the reference `cwrs.c`): the
/// pulse-cache bit cost of a codebook. Exact
/// integer algorithm; `val` is a codebook size,
/// always >= 1 at call sites here.
pub fn log2_frac(val: u32, frac: i32) -> i32 {
    // Round 36: val == 0 underflowed (val - 1) and
    // frac outside 0..=24 shifted out of range;
    // clamp to the documented domain (frac = BITRES
    // at every call site), log2_frac(0) = -(1<<frac)
    // as the wrapping build produced.
    let frac = clamp_i32(frac, 0, 24);
    if val == 0 {
        return 0i32.saturating_sub(1i32.wrapping_shl(frac as u32));
    }
    let mut l = ilog(val);
    if val & (val - 1) != 0 {
        let mut v = if l > 16 {
            ((val - 1) >> ((l - 16) & 31)).saturating_add(1)
        } else {
            val << ((16 - l) & 31)
        };
        l = l.saturating_sub(1).wrapping_shl(frac as u32);
        let mut f = frac;
        loop {
            let fc = clamp_i32(f, 0, 24);
            let b = v >> 16;
            l = l.saturating_add((b.min(65536) as i32).wrapping_shl(fc as u32));
            v = (v.saturating_add(b)) >> b.min(31);
            v = (v.wrapping_mul(v).wrapping_add(0x7FFF)) >> 15;
            if f == 0 {
                break;
            }
            f = f.saturating_sub(1);
        }
        l.saturating_add((v > 0x8000) as i32)
    } else {
        l.saturating_sub(1).wrapping_shl(frac as u32)
    }
}

/// Whether V(n, k) fits in 32 bits (`fits_in32` in
/// the reference `cwrs.c`, normative tables).
fn fits_in32(n: i32, k: i32) -> bool {
    const MAX_N: [i32; 15] = [
        32767, 32767, 32767, 1476, 283, 109, 60, 40, 29, 24, 20, 18, 16, 14, 13,
    ];
    const MAX_K: [i32; 15] = [
        32767, 32767, 32767, 32767, 1172, 238, 95, 53, 36, 27, 22, 18, 16, 15, 13,
    ];
    if n < 0 || k < 0 {
        // Round 36: negative n/k indexed the tables.
        false
    } else if n >= 14 {
        k < 14 && n <= MAX_N[k as usize]
    } else {
        k <= MAX_K[n as usize]
    }
}

/// Pseudo-pulse index to real pulse count
/// (`get_pulses`): 0..8 direct, then
/// `(8 + (i & 7)) << ((i >> 3) - 1)`.
pub fn get_pulses(i: i32) -> i32 {
    // Round 36: clamp crafted indices (genuine
    // pseudo-pulse indices are 0..=40; i >= 256
    // shifted the count to 0 / negative, i < 0 passed
    // through).
    let i = i.clamp(0, 63);
    if i < 8 {
        i
    } else {
        (8 + (i & 7)) << ((i >> 3) - 1)
    }
}

/// PVQ codebook size V(n, k): number of integer
/// vectors of length n with L1 norm k
/// (RFC 6716 §4.3.4.1), via
/// V(n, k) = V(n-1, k) + V(n, k-1) + V(n-1, k-1),
/// V(n, 0) = 1, V(0, k>0) = 0. Saturates at
/// `u32::MAX`; every (n, k) the decoder actually
/// selects satisfies `fits_in32`, so saturation is
/// only reachable from direct test calls.
pub fn pvq_codebook_size(n: i32, k: i32) -> u32 {
    if k == 0 {
        return 1;
    }
    if n <= 0 {
        return 0;
    }
    // Round 36: bound the work for crafted (n, k)
    // (genuine n <= 176, k <= 128; n at the i32
    // extreme looped effectively forever). Exact
    // closed forms where they are simple, saturation
    // where V provably exceeds u32: V(n, 2) = 2n^2,
    // and V only grows with k for n >= 2.
    if k < 0 {
        return u32::MAX;
    }
    if n == 1 {
        return 2;
    }
    if k == 1 {
        return (2i64 * n as i64).min(u32::MAX as i64) as u32;
    }
    if n > 46340 {
        return u32::MAX;
    }
    // Row over k for the current n; k <= 128 at every
    // real call site (CELT_MAX_PULSES), but stay
    // correct for larger k by capping the row work
    // through saturation on a heap-free fixed row is
    // not possible, so bound k to the row size and
    // saturate beyond it (V only grows with k).
    const ROW: usize = 256;
    if k as usize >= ROW {
        return u32::MAX;
    }
    let k = k as usize;
    let mut row = [0u64; ROW];
    row[0] = 1; // V(0, 0); V(0, k>0) = 0
    for _step in 0..n {
        let prev = row;
        // new[0] = V(n, 0) = 1 already; new[k] =
        // prev[k] + new[k-1] + prev[k-1].
        for kk in 1..k + 1 {
            row[kk] = prev[kk]
                .saturating_add(row[kk - 1])
                .saturating_add(prev[kk - 1]);
        }
        // V grows with n; once past u32 the saturated
        // result cannot change (bounds crafted work).
        if row[k] > u32::MAX as u64 {
            return u32::MAX;
        }
    }
    row[k].min(u32::MAX as u64) as u32
}

/// Largest pseudo-pulse index whose codebook fits
/// in 32 bits for bin count n — `cache[0]` in the
/// reference pulse cache.
fn max_pseudo(n: i32) -> i32
{
    let mut k = 0;
    while k < MAX_PSEUDO && fits_in32(n, get_pulses(k.saturating_add(1))) {
        k = k.saturating_add(1);
    }
    clamp_i32(k, 0, 40)
}


/// Bit cost (1/8-bit units) of pseudo-pulse count
/// `q` in an n-bin partition (`pulses2bits`):
/// `log2_frac(V(n, get_pulses(q)), BITRES)`, 0 for
/// q = 0. The reference reads this from the
/// precomputed pulse cache as `cache[q] + 1`.
pub fn pulses2bits(n: i32, q: i32) -> i32 {
    // Round 36: clamp crafted n/q to the coded domain
    // (n = 0 / negative panicked via log2_frac(0),
    // q >= 256 costed 0 bits).
    let n = n.clamp(1, 176);
    let q = q.clamp(0, 63);
    if q == 0 {
        0
    } else {
        log2_frac(pvq_codebook_size(n, get_pulses(q)), BITRES).clamp(0, 256)
    }
}

/// Pseudo-pulse count closest to `bits` (1/8-bit
/// units) for an n-bin partition (`bits2pulses`):
/// binary search over the pulse cache, then the
/// nearer of the two bracketing entries (ties go
/// to the smaller count).
pub fn bits2pulses(n: i32, bits: i32) -> i32
{
    // Round 36: search inlined (the dyn FnMut helper
    // left closure goals); clamps as before.
    let n = n.clamp(1, 176);
    let mut lo: i32 = 0;
    let mut hi = max_pseudo(n);
    let bits = bits.clamp(-65536, 65536) - 1;
    for _step in 0..LOG_MAX_PSEUDO {
        let mid = lo.saturating_add(hi).saturating_add(1) >> 1;
        if pulses2bits(n, mid) - 1 >= bits {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    let lo_cost = if lo == 0 { -1 } else { pulses2bits(n, lo) - 1 };
    if bits.saturating_sub(lo_cost)
        <= pulses2bits(n, hi).saturating_sub(1).saturating_sub(bits)
    {
        lo.clamp(0, 40)
    } else {
        hi.clamp(0, 40)
    }
}

// ---------- float helpers (no libm in kernel) ----------

/// Square root by bit-hack seed + Newton; accurate
/// to float rounding for the positive finite inputs
/// used here (norms, band widths).

/// Truncate f32 to i64 from the IEEE bits (pdf
/// trunc_i64): bit-identical to `as` on guarded
/// ranges, saturating outside them.
fn trunc_i64(x: f32) -> i64 {
    let bits = x.to_bits();
    let exp = ((bits >> 23) & 0xff) as i64 - 127;
    let mant = ((bits & 0x007f_ffff) | 0x0080_0000) as u64;
    let mag = if exp < 0 {
        0
    } else if exp >= 63 {
        i64::MAX as u64
    } else if exp >= 23 {
        mant.wrapping_shl((exp - 23) as u32)
    } else {
        mant >> (23 - exp) as u32
    };
    let mag = mag & 0x7fff_ffff_ffff_ffff;
    if bits & 0x8000_0000 != 0 {
        (mag as i64).wrapping_neg()
    } else {
        mag as i64
    }
}

/// f32 -> i32 truncating, clamped to +/-10^6 first
/// (callers' values are far inside that range).
fn trunc_i32(v: f32) -> i32 {
    let v = bound_f32(v, -1000000.0, 1000000.0);
    trunc_i64(v).clamp(-1000000, 1000000) as i32
}

fn sqrt_f32(x: f32) -> f32 {
    // Round 36: NaN / infinity gave NaN; clamp to the
    // finite domain (identity on genuine norms).
    let x = finite_clamp(x, 1.0e30);
    if x <= 0.0 {
        return 0.0;
    }
    let mut y = f32::from_bits((x.to_bits() >> 1) + 0x1fc0_0000);
    for _step in 0..4usize {
        y = fmul(0.5, fadd(y, fdiv(x, y)));
    }
    bound_f32(finite_clamp(y, 1.0e19), 0.0, 18446744073709551616.0)
}

/// cos(x) for x in [0, pi/4] (the spreading
/// rotation angle), Taylor to x^12.
fn cos_small(x: f32) -> f32 {
    let x = finite_clamp(x, 1.0);
    let x2 = fmul(x, x);
    let mut r = 1.0 / 479001600.0;
    r = fadd(-1.0 / 3628800.0, fmul(x2, r));
    r = fadd(1.0 / 40320.0, fmul(x2, r));
    r = fadd(-1.0 / 720.0, fmul(x2, r));
    r = fadd(1.0 / 24.0, fmul(x2, r));
    r = fadd(-0.5, fmul(x2, r));
    fadd(1.0, fmul(x2, r))
}

/// sin(x) for x in [0, pi/4], Taylor to x^11.
fn sin_small(x: f32) -> f32 {
    let x = finite_clamp(x, 1.0);
    let x2 = fmul(x, x);
    let mut r = -1.0 / 39916800.0;
    r = fadd(1.0 / 362880.0, fmul(x2, r));
    r = fadd(-1.0 / 5040.0, fmul(x2, r));
    r = fadd(1.0 / 120.0, fmul(x2, r));
    r = fadd(-1.0 / 6.0, fmul(x2, r));
    fmul(x, fadd(1.0, fmul(x2, r)))
}

/// `renormalise_vector`: scale x to norm `gain`
/// (the 1e-15 epsilon keeps a cleared vector at 0).
fn renormalise_vector(x: &mut [f32], gain: f32) {
    // Round 36: finite-clamp crafted elements / gain
    // (NaN in x or gain made the whole band NaN);
    // identity on genuine unit shapes, gain <= 1.
    let gain = finite_clamp(gain, 16.0);
    let mut e = 1e-15f32;
    for j in 0..x.len() {
        let v = finite_clamp(x[j], 16.0);
        x[j] = v;
        e = finite_clamp(e + v * v, 1.0e6);
    }
    let g = finite_clamp(fdiv(gain, sqrt_f32(e)), 1.0e8);
    for j in 0..x.len() {
        x[j] = finite_clamp(fmul(x[j], g), 16.0);
    }
}

// ---------- PVQ leaf ----------

/// Decode one PVQ index and unrank it into the
/// integer pulse vector `iy` (length n, L1 norm k),
/// RFC 6716 §4.3.4.2. Returns sum of squares.
/// (n, k) always satisfies `fits_in32` at call
/// sites, which also bounds the V table below:
/// large n forces small k and vice versa, so
/// (n+1)(k+1) stays under 1024.
/// V-table lookup for decode_pulses (named fn, not
/// a closure: closure call goals were unprovable).
/// Indices clamp to the table domain, identity on
/// the (nn <= n, kk <= k) calls decode_pulses makes.
fn v_at(t: &[u32; 1024], stride: usize, nn: i32, kk: i32) -> u64 {
    let nn = clamp_i32(nn, 0, 176) as usize;
    let kk = clamp_i32(kk, 0, 128) as usize;
    let idx = nn
        .saturating_mul(stride)
        .saturating_add(kk)
        .min(1023);
    t[idx] as u64
}

pub fn decode_pulses(dec: &mut RangeDecoder, n: i32, k: i32, iy: &mut [i32]) -> i32
{
    // Round 36: clamp crafted (n, k, iy) to the domain
    // the V table holds (identity on fits_in32 pairs
    // every genuine call site selects; n = 176, k = 128
    // or a short iy panicked, negative n/k too). k is
    // reduced until (n + 1)(k + 1) fits the table.
    let n = clamp_i32(n, 0, 176).min(clamp_usize(iy.len(), 0, 176) as i32);
    let mut k = k.clamp(0, 128);
    while k > 0 && (n as usize + 1) * (k as usize + 1) > 1024 {
        k -= 1;
    }
    if n <= 0 || k <= 0 {
        for j in 0..iy.len() {
            iy[j] = 0;
        }
        return 0;
    }
    let total = pvq_codebook_size(n, k);
    let mut idx = dec.uint(total) as u64;
    // V table t[n'][k'] for n' <= n, k' <= k.
    let stride = (k + 1) as usize;
    let mut t = [0u32; 1024];
    for kk in 0..k as usize + 1 {
        t[kk] = if kk == 0 { 1 } else { 0 };
    }
    for nn in 1..n as usize + 1 {
        t[nn * stride] = 1;
        for kk in 1..k as usize + 1 {
            t[nn * stride + kk] = t[(nn - 1) * stride + kk]
                .saturating_add(t[nn * stride + kk - 1])
                .saturating_add(t[(nn - 1) * stride + kk - 1]);
        }
    }
    let mut kk = k;
    let mut ryy = 0i32;
    for j in 0..n {
        // Half the codebook has y[j] >= 0 (the zero
        // vector counted on the positive side).
        let mut p = (v_at(&t, stride, n - j - 1, kk).saturating_add(v_at(&t, stride, n - j, kk))) / 2;
        let sgn: i32 = if idx < p {
            1
        } else {
            idx -= p;
            -1
        };
        let k0 = kk;
        p = p.saturating_sub(v_at(&t, stride, n - j - 1, kk));
        while p > idx && kk > 0 {
            kk -= 1;
            p = p.saturating_sub(v_at(&t, stride, n - j - 1, kk));
        }
        let diff = clamp_i32(k0, 0, 128).saturating_sub(clamp_i32(kk, 0, 128));
        let iyv_raw = sgn.saturating_mul(diff);
        if let Some(slot) = iy.get_mut(j as usize) {
            *slot = iyv_raw;
        }
        let iyv = clamp_i32(iyv_raw, -128, 128);
        ryy = ryy.saturating_add(iyv.saturating_mul(iyv));
        idx = idx.saturating_sub(p);
    }
    clamp_i32(ryy, 0, 16384)
}

/// One spreading-rotation pass (`exp_rotation1`):
/// forward then backward Givens rotations at the
/// given stride.
fn exp_rotation1(x: &mut [f32], stride: usize, c: f32, s: f32) {
    // Round 36: finite-clamp crafted rotation / data.
    let c = finite_clamp(c, 2.0);
    let s = finite_clamp(s, 2.0);
    let stride = clamp_usize(stride, 1, 176);
    let len = x.len().min(1048576);
    for j in 0..len {
        x[j] = finite_clamp(x[j], 16.0);
    }
    let mut i: usize = 0;
    while i.saturating_add(stride) < len {
        let x1 = finite_clamp(x[i], 16.0);
        let x2 = finite_clamp(x[i + stride], 16.0);
        x[i + stride] = finite_clamp(fadd(fmul(c, x2), fmul(s, x1)), 16.0);
        x[i] = finite_clamp(fsub(fmul(c, x1), fmul(s, x2)), 16.0);
        i = i.saturating_add(1);
    }
    let mut i = (clamp_usize(len, 0, 1048576) as i32)
        .saturating_sub(2 * (clamp_usize(stride, 1, 176) as i32))
        .saturating_sub(1);
    while i >= 0 {
        let j = i as usize;
        if j.saturating_add(stride) < len {
            let x1 = finite_clamp(x[j], 16.0);
            let x2 = finite_clamp(x[j + stride], 16.0);
            x[j + stride] = finite_clamp(fadd(fmul(c, x2), fmul(s, x1)), 16.0);
            x[j] = finite_clamp(fsub(fmul(c, x1), fmul(s, x2)), 16.0);
        }
        i = i.saturating_sub(1);
    }
}

/// Spreading rotation, decode direction
/// (`exp_rotation` with dir = -1): spreads pulse
/// energy across the band so sparse PVQ vectors do
/// not sound tonal. No-op when pulses are dense
/// (`2k >= len`) or spreading is off.
fn exp_rotation(x: &mut [f32], stride: usize, k: i32, spread: usize) {
    // Round 36: spread >= 4 indexed the factor table,
    // stride == 0 divided by it below.
    let spread = spread.min(3);
    let stride = stride.clamp(1, 176);
    let k = k.clamp(0, 128);
    let len = x.len();
    if len == 0 || 2 * k as usize >= len || spread == 0 {
        return;
    }
    let factor = [15.0f32, 10.0, 5.0][spread - 1];
    let gain = fdiv(
        usize_f32(len),
        fadd(usize_f32(len), fmul(factor, i32_f32(k))),
    );
    // theta = gain^2 / 2; c = cos(pi/2 * theta),
    // s = cos(pi/2 * (1 - theta)) = sin(pi/2 * theta).
    let angle = fdiv(fmul(fmul(core::f32::consts::PI, gain), gain), 4.0);
    let c = cos_small(angle);
    let s = sin_small(angle);
    let mut stride2 = 0usize;
    if len >= 8 * stride {
        stride2 = 1;
        while stride2
            .saturating_mul(stride2)
            .saturating_add(stride2)
            .saturating_mul(stride)
            .saturating_add(stride >> 2)
            < len
        {
            stride2 = stride2.saturating_add(1);
        }
    }
    let block = len / stride;
    if block == 0 {
        return;
    }
    for b in 0..stride.min(len / block) {
        let part = &mut x[b * block..(b + 1) * block];
        if stride2 != 0 {
            exp_rotation1(part, stride2, s, c);
        }
        exp_rotation1(part, 1, c, s);
    }
}

/// Decode a PVQ leaf into x (norm `gain`), return
/// the collapse mask over `blocks` short blocks
/// (`alg_unquant`).
fn alg_unquant(
    dec: &mut RangeDecoder,
    x: &mut [f32],
    k: i32,
    spread: usize,
    blocks: usize,
    gain: f32,
) -> u32 {
    // Round 36: clamp crafted length / pulses / gain /
    // blocks (n > MAX_BAND_BINS panicked on iy, ryy == 0
    // divided by zero into NaN, blocks > 8 shifted the
    // collapse mask out of its byte). The k clamp also
    // states decode_pulses' requires at the call site.
    let n = x.len().min(MAX_BAND_BINS);
    let k = k.clamp(1, 128);
    let blocks = blocks.clamp(1, 8);
    let gain = finite_clamp(gain, 16.0);
    let mut iy = [0i32; MAX_BAND_BINS];
    let ryy = decode_pulses(dec, (n as i32).clamp(1, 176), k, &mut iy[..n]);
    if ryy <= 0 {
        for j in 0..n {
            x[j] = 0.0;
        }
        return 0;
    }
    let g = finite_clamp(fdiv(gain, sqrt_f32(i32_f32(ryy))), 16.0);
    for j in 0..n {
        x[j] = finite_clamp(fmul(g, i32_f32(iy[j])), 16.0);
    }
    exp_rotation(&mut x[..n], blocks, k, spread);
    if blocks <= 1 {
        1
    } else {
        let block = n / blocks;
        let mut cm = 0u32;
        for b in 0..blocks {
            let mut any = false;
            if block > 0 {
                for j in b * block..(b + 1) * block {
                    if iy[j] != 0 {
                        any = true;
                    }
                }
            }
            if any {
                cm |= 1 << b;
            }
        }
        cm
    }
}

// ---------- TF / Hadamard helpers ----------

/// In-place Haar pair stage (`haar1`): pairs at the
/// given stride become (a+b, a-b) / sqrt(2).
fn haar1(x: &mut [f32], n0: usize, stride: usize) {
    // Round 36: guard crafted geometry (indices ran
    // past x) and finite-clamp the data.
    if stride == 0 || n0 > x.len() || n0.saturating_mul(stride) > x.len() {
        return;
    }
    let half = n0 >> 1;
    for i in 0..stride {
        for j in 0..half {
            let a = fmul(0.70710678, finite_clamp(x[stride * 2 * j + i], 16.0));
            let b = fmul(0.70710678, finite_clamp(x[stride * (2 * j + 1) + i], 16.0));
            x[stride * 2 * j + i] = finite_clamp(fadd(a, b), 16.0);
            x[stride * (2 * j + 1) + i] = finite_clamp(fsub(a, b), 16.0);
        }
    }
}

/// Natural-to-ordery Hadamard index table, lines
/// for stride 2/4/8/16 (`ordery_table`).
const ORDERY_TABLE: [usize; 30] = [
    1, 0, //
    3, 0, 2, 1, //
    7, 0, 4, 3, 6, 1, 5, 2, //
    15, 0, 8, 7, 12, 3, 11, 4, 14, 1, 9, 6, 13, 2, 10, 5,
];

/// `deinterleave_hadamard`: gather strided short
/// blocks into contiguous runs (ordery-permuted
/// when `hadamard`, i.e. long-block TF).
fn deinterleave_hadamard(x: &mut [f32], n0: usize, stride: usize, hadamard: bool) {
    // Round 36: guard crafted geometry (ordery table
    // is only defined for stride 2/4/8/16; n past the
    // band buffer panicked).
    if stride == 0 || n0.saturating_mul(stride) > MAX_BAND_BINS
        || n0.saturating_mul(stride) > x.len()
    {
        return;
    }
    let hadamard = hadamard && matches!(stride, 2 | 4 | 8 | 16);
    let n = n0 * stride;
    let mut tmp = [0.0f32; MAX_BAND_BINS];
    if hadamard {
        let ordery = &ORDERY_TABLE[stride - 2..];
        for i in 0..stride {
            for j in 0..n0 {
                tmp[ordery[i] * n0 + j] = x[j * stride + i];
            }
        }
    } else {
        for i in 0..stride {
            for j in 0..n0 {
                tmp[i * n0 + j] = x[j * stride + i];
            }
        }
    }
    x[..n].copy_from_slice(&tmp[..n]);
}

/// `interleave_hadamard`: inverse of the above.
fn interleave_hadamard(x: &mut [f32], n0: usize, stride: usize, hadamard: bool) {
    if stride == 0 || n0.saturating_mul(stride) > MAX_BAND_BINS
        || n0.saturating_mul(stride) > x.len()
    {
        return;
    }
    let hadamard = hadamard && matches!(stride, 2 | 4 | 8 | 16);
    let n = n0 * stride;
    let mut tmp = [0.0f32; MAX_BAND_BINS];
    if hadamard {
        let ordery = &ORDERY_TABLE[stride - 2..];
        for i in 0..stride {
            for j in 0..n0 {
                tmp[j * stride + i] = x[ordery[i] * n0 + j];
            }
        }
    } else {
        for i in 0..stride {
            for j in 0..n0 {
                tmp[j * stride + i] = x[i * n0 + j];
            }
        }
    }
    x[..n].copy_from_slice(&tmp[..n]);
}

/// Collapse-mask bit interleave for TF recombine
/// (`bit_interleave_table`).
const BIT_INTERLEAVE_TABLE: [u32; 16] = [0, 1, 1, 1, 2, 3, 3, 3, 2, 3, 3, 3, 2, 3, 3, 3];
/// Inverse (`bit_deinterleave_table`).
const BIT_DEINTERLEAVE_TABLE: [u32; 16] = [
    0x00, 0x03, 0x0C, 0x0F, 0x30, 0x33, 0x3C, 0x3F, 0xC0, 0xC3, 0xCC, 0xCF, 0xF0, 0xF3, 0xFC, 0xFF,
];

// ---------- theta ----------

/// Q15 fractional multiply with rounding
/// (`FRAC_MUL16`).
fn frac_mul16(a: i32, b: i32) -> i32 {
    clamp_i32(
        16384i32.saturating_add(a.saturating_mul(b)) >> 15,
        -65536,
        65536,
    )
}

/// Bitexact cos for theta in [0, 16384]
/// (`bitexact_cos`): returns ~32768*cos(pi/2 *
/// x/16384). Integer-only so encoder and decoder
/// agree on the mid/side gains bit for bit.
pub fn bitexact_cos(x: i32) -> i32 {
    // Round 36: clamp to the documented [0, 16384]
    // domain (32767 gave -36540, outside Q15; the i32
    // extremes overflowed x * x).
    let x = clamp_i32(x, 0, 16384);
    let x2 = 4096i32.saturating_add(x.saturating_mul(x)) >> 13;
    let x2 = 32767i32
        .saturating_sub(x2)
        .saturating_add(frac_mul16(
            x2,
            (-7651i32).saturating_add(frac_mul16(
                x2,
                8277i32.saturating_add(frac_mul16(-626, x2)),
            )),
        ));
    clamp_i32(1i32.saturating_add(x2), 0, 32768)
}

/// Bitexact log2(tan) from sin/cos Q15 values
/// (`bitexact_log2tan`), in 1/2048 units.
pub fn bitexact_log2tan(isin: i32, icos: i32) -> i32 {
    // Round 36: clamp Q15 inputs (the i32 extremes
    // overflowed the normalising shifts).
    let isin = clamp_i32(isin, 0, 32767);
    let icos = clamp_i32(icos, 0, 32767);
    let lc = ilog(icos.max(1) as u32);
    let ls = ilog(isin.max(1) as u32);
    let icos = icos.wrapping_shl((15i32.saturating_sub(lc) & 31) as u32);
    let isin = isin.wrapping_shl((15i32.saturating_sub(ls) & 31) as u32);
    ls.saturating_sub(lc).saturating_mul(2048)
        .saturating_add(frac_mul16(isin, frac_mul16(isin, -2597).saturating_add(7932)))
        .saturating_sub(frac_mul16(icos, frac_mul16(icos, -2597).saturating_add(7932)))
}

/// Theta quantisation steps for a split
/// (`compute_qn`): 1 means no theta symbol (all
/// energy one side / intensity), else an even
/// count up to 256.
pub fn compute_qn(n: i32, b: i32, offset: i32, pulse_cap: i32, stereo: bool) -> i32 {
    const EXP2_TABLE8: [i32; 8] = [16384, 17866, 19483, 21247, 23170, 25267, 27554, 30048];
    // Round 36: clamp crafted parameters (n <= 0
    // divided by n2 <= 0; extreme b/offset overflowed).
    let n = n.clamp(1, 176);
    let b = b.clamp(-65536, 65536);
    let offset = offset.clamp(-65536, 65536);
    let pulse_cap = pulse_cap.clamp(-65536, 65536);
    let mut n2 = 2 * n - 1;
    if stereo && n == 2 {
        n2 -= 1;
    }
    let mut qb = b.saturating_add(n2.saturating_mul(offset)) / n2.max(1);
    qb = qb.min(b.saturating_sub(pulse_cap).saturating_sub(32));
    qb = qb.min(64);
    if qb < 4 {
        1
    } else {
        let qb = clamp_i32(qb, 4, 64);
        let qn = EXP2_TABLE8[(qb & 7) as usize] >> ((14 - (qb >> 3)) & 31);
        clamp_i32((qn.saturating_add(1) >> 1) << 1, 0, 256)
    }
}

/// Floor square root (`isqrt32`).
fn isqrt32(x: u32) -> u32 {
    let mut r = clamp_i32(trunc_i32(sqrt_f32(u32_f32(x))), 0, 65536) as u32;
    while (r as u64).saturating_add(1).saturating_mul((r as u64).saturating_add(1)) <= x as u64 {
        r = r.saturating_add(1);
    }
    while (r as u64).saturating_mul(r as u64) > x as u64 {
        r = r.saturating_sub(1);
    }
    r
}

/// Result of `compute_theta` (decode side).
struct Theta {
    imid: i32,
    iside: i32,
    delta: i32,
    qalloc: i32,
    itheta: i32,
    inv: bool,
}

// ---------- band decoding context ----------

/// Per-frame decode context (the reference
/// `band_ctx`): everything the recursion shares.
/// `remaining_bits` is the running 1/8-bit budget
/// the rebalance rules read; `seed` is the
/// folding/noise LCG state.
struct Ctx<'d, 'buf> {
    dec: &'d mut RangeDecoder<'buf>,
    spread: usize,
    intensity: usize,
    band: usize,
    tf_change: i32,
    remaining_bits: i32,
    seed: u32,
    /// Small memo for `pulses2bits(n, q)`: the
    /// reference precomputes the whole pulse cache;
    /// (n, q) pairs repeat heavily within a frame,
    /// so a 64-entry ring gets the same effect
    /// without the table.
    memo: [(i32, i32, i32); 64],
    memo_next: usize,
}

impl Ctx<'_, '_> {
    fn pulses2bits(&mut self, n: i32, q: i32) -> i32
    {
        let n = n.clamp(1, 176);
        let q = q.clamp(0, 63);
        if q == 0 {
            return 0;
        }
        for idx in 0..self.memo.len() {
            let (mn, mq, cost) = self.memo[idx];
            if mn == n && mq == q {
                return clamp_i32(cost, 0, 256);
            }
        }
        let cost = clamp_i32(pulses2bits(n, q), 0, 256);
        self.memo_next = self.memo_next.min(63);
        self.memo[self.memo_next] = (n, q, cost);
        self.memo_next = self.memo_next.saturating_add(1) % self.memo.len();
        cost
    }


    fn bits2pulses(&mut self, n: i32, bits: i32) -> i32 {
        let n = n.clamp(1, 176);
        // Same search as the public function, with
        // memoised costs. (Borrow dance: collect the
        // costs the search needs through a closure
        // over &mut self is not possible, so inline
        // the search here.)
        let mut lo: i32 = 0;
        let mut hi = max_pseudo(n);
        let bits = bits.clamp(-65536, 65536) - 1;
        for _ in 0..LOG_MAX_PSEUDO {
            let mid = lo.saturating_add(hi).saturating_add(1) >> 1;
            if self.pulses2bits(n, mid).saturating_sub(1) >= bits {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        let lo_cost = if lo == 0 {
            -1
        } else {
            self.pulses2bits(n, lo).saturating_sub(1)
        };
        if bits.saturating_sub(lo_cost)
            <= self.pulses2bits(n, hi).saturating_sub(1).saturating_sub(bits)
        {
            lo.clamp(0, 40)
        } else {
            hi.clamp(0, 40)
        }
    }

    fn lcg(&mut self) -> u32 {
        self.seed = self.seed.wrapping_mul(1664525).wrapping_add(1013904223);
        self.seed
    }
}

/// Decode the split angle theta for an n-bin
/// partition or stereo pair (`compute_theta`,
/// decode side). `b` is the partition bit budget
/// in 1/8 bits, reduced by the theta symbol cost
/// (`qalloc`); `blocks` / `blocks0` are the short
/// block counts after / before the split; `fill`
/// is masked to the side that actually receives
/// energy when theta is 0 or 16384.
#[allow(clippy::too_many_arguments)]
fn compute_theta(
    ctx: &mut Ctx,
    n: i32,
    b: &mut i32,
    blocks: usize,
    blocks0: usize,
    lm: i32,
    stereo: bool,
    fill: &mut u32,
) -> Theta {
    // Round 36: clamp crafted context (band past 20
    // indexed LOG_N, blocks past 8 shifted fill out
    // of range, extreme budgets overflowed).
    let n = n.clamp(1, 176);
    let blocks = blocks.clamp(1, 8);
    let blocks0 = blocks0.clamp(1, 8);
    let lm = lm.clamp(-1, 3);
    *b = (*b).clamp(-65536, 65536);
    ctx.band = ctx.band.min(20);
    ctx.intensity = ctx.intensity.min(21);
    // QTHETA_OFFSET / QTHETA_OFFSET_TWOPHASE.
    let pulse_cap = LOG_N[ctx.band] + lm * (1 << BITRES);
    let offset = (pulse_cap >> 1) - if stereo && n == 2 { 16 } else { 4 };
    let mut qn = compute_qn(n, *b, offset, pulse_cap, stereo);
    if stereo && ctx.band >= ctx.intensity {
        qn = 1;
    }
    let tell_before = ctx.dec.tell_frac();
    let mut itheta = 0i32;
    let mut inv = false;
    if qn != 1 {
        let x = if stereo && n > 2 {
            // Step PDF: p0 = 3 at the ends.
            let x0 = clamp_i32(qn, 0, 256) / 2;
            let ft = 3i32
                .saturating_mul(x0.saturating_add(1))
                .saturating_add(x0);
            let fs = clamp_i32(
                ctx.dec.decode(clamp_i32(ft, 0, 1048576) as u32).min(1048576) as i32,
                0,
                1048576,
            );
            let x = if fs < 3i32.saturating_mul(x0.saturating_add(1)) {
                fs / 3
            } else {
                x0.saturating_add(1)
                    .saturating_add(fs.saturating_sub(3i32.saturating_mul(x0.saturating_add(1))))
            };
            let (fl, fh) = if x <= x0 {
                (
                    3i32.saturating_mul(x),
                    3i32.saturating_mul(x.saturating_add(1)),
                )
            } else {
                (
                    x.saturating_sub(1)
                        .saturating_sub(x0)
                        .saturating_add(3i32.saturating_mul(x0.saturating_add(1))),
                    x.saturating_sub(x0)
                        .saturating_add(3i32.saturating_mul(x0.saturating_add(1))),
                )
            };
            ctx.dec.dec_update(
                clamp_i32(fl, 0, 1048576) as u32,
                clamp_i32(fh, 0, 1048576) as u32,
                clamp_i32(ft, 0, 1048576) as u32,
            );
            x
        } else if blocks0 > 1 || stereo {
            // Uniform.
            clamp_i32(ctx.dec.uint(clamp_i32(qn, 0, 256).saturating_add(1) as u32).min(1048576) as i32, 0, 1048576)
        } else {
            // Triangular PDF.
            let half = clamp_i32(qn, 0, 256) >> 1;
            let ft = half
                .saturating_add(1)
                .saturating_mul(half.saturating_add(1));
            let fm = clamp_i32(
                ctx.dec.decode(clamp_i32(ft, 0, 1048576) as u32).min(1048576) as i32,
                0,
                1048576,
            );
            let (x, fl, fs) = if fm
                < half.saturating_mul(half.saturating_add(1)) / 2
            {
                let x = (clamp_i32(
                    isqrt32(
                        clamp_i32(
                            8i32.saturating_mul(fm).saturating_add(1),
                            0,
                            1048576,
                        ) as u32,
                    )
                    .min(1048576) as i32,
                    0,
                    1048576,
                )
                .saturating_sub(1))
                    >> 1;
                (
                    x,
                    x.saturating_mul(x.saturating_add(1)) / 2,
                    x.saturating_add(1),
                )
            } else {
                let x = (2i32
                    .saturating_mul(clamp_i32(qn, 0, 256).saturating_add(1))
                    .saturating_sub(clamp_i32(
                        isqrt32(
                            clamp_i32(
                                8i32.saturating_mul(
                                    ft.saturating_sub(fm).saturating_sub(1),
                                )
                                .saturating_add(1),
                                0,
                                1048576,
                            ) as u32,
                        )
                        .min(1048576) as i32,
                        0,
                        1048576,
                    )))
                    >> 1;
                (
                    x,
                    ft.saturating_sub(
                        clamp_i32(qn, 0, 256)
                            .saturating_add(1)
                            .saturating_sub(x)
                            .saturating_mul(
                                clamp_i32(qn, 0, 256)
                                    .saturating_add(2)
                                    .saturating_sub(x),
                            )
                            / 2,
                    ),
                    clamp_i32(qn, 0, 256).saturating_add(1).saturating_sub(x),
                )
            };
            ctx.dec.dec_update(
                clamp_i32(fl, 0, 1048576) as u32,
                clamp_i32(fl.saturating_add(fs), 0, 1048576) as u32,
                clamp_i32(ft, 0, 1048576) as u32,
            );
            x
        };
        itheta = clamp_i32(x, 0, 256).saturating_mul(16384) / clamp_i32(qn, 1, 256);
    } else if stereo {
        // Intensity stereo: no theta, maybe an
        // inversion bit.
        if *b > 16 && ctx.remaining_bits > 16 {
            inv = ctx.dec.bit_logp(2);
        }
        itheta = 0;
    }
    let qalloc = ctx.dec.tell_frac().saturating_sub(tell_before);
    *b = (*b).saturating_sub(qalloc);
    let (imid, iside, delta) = if itheta == 0 {
        *fill &= (1 << blocks) - 1;
        (32767, 0, -16384)
    } else if itheta == 16384 {
        *fill &= ((1 << blocks) - 1) << blocks;
        (0, 32767, 16384)
    } else {
        let imid = bitexact_cos(itheta);
        let iside = bitexact_cos(16384i32.saturating_sub(itheta));
        let delta = frac_mul16((n - 1).clamp(0, 175) << 7, bitexact_log2tan(iside, imid));
        (imid, iside, delta)
    };
    Theta {
        imid,
        iside,
        delta,
        qalloc,
        itheta,
        inv,
    }
}

/// Recursive partition decode (`quant_partition`):
/// split with theta while the budget exceeds the
/// largest codebook cost, else one PVQ leaf (or a
/// zero-pulse fill). x length is n; `lowband` is
/// the folding source of the same length, if any.
#[allow(clippy::too_many_arguments)]
fn quant_partition(
    ctx: &mut Ctx,
    x: &mut [f32],
    b: i32,
    blocks: usize,
    lowband: Option<&[f32]>,
    lm: i32,
    gain: f32,
    fill: u32,
) -> u32 {
    // Round 36: clamp crafted budget / blocks / gain
    // (clamp(0, b) panicked when theta cost drove b
    // negative; NaN gain poisoned the band).
    let b = b.clamp(-65536, 65536);
    let blocks = blocks.clamp(1, 8);
    let lm = lm.clamp(-1, 3);
    let gain = finite_clamp(gain, 16.0);
    ctx.remaining_bits = ctx.remaining_bits.clamp(-262144, 262144);
    let n = clamp_usize(x.len(), 0, 1048576) as i32;
    // Split if the budget beats the biggest
    // codebook by more than 12 (1/8-bit units):
    // cache[cache[0]] + 12 where the stored cache
    // value is the cost minus 1.
    if lm != -1 && n > 2 {
        let max_cost = ctx.pulses2bits(n, max_pseudo(n));
        if b > max_cost.saturating_sub(1).saturating_add(12) {
            let n2 = ((n / 2) as usize).min(x.len());
            let (x1, x2) = x.split_at_mut(n2);
            let mut fill = fill;
            let blocks2 = if blocks == 1 {
                fill = (fill & 1) | (fill << 1);
                1
            } else {
                (blocks + 1) >> 1
            };
            let mut b = b;
            let theta = compute_theta(
                ctx,
                n2 as i32,
                &mut b,
                blocks2,
                blocks,
                lm - 1,
                false,
                &mut fill,
            );
            let mid = fdiv(i32_f32(theta.imid), 32768.0);
            let side = fdiv(i32_f32(theta.iside), 32768.0);
            let mut delta = theta.delta;
            if blocks > 1 && (theta.itheta & 0x3fff) != 0 {
                // Pre-echo delta tweak (lm already
                // decremented for the halves).
                if theta.itheta > 8192 {
                    delta = delta.saturating_sub(delta >> ((4 - (lm - 1)) & 31));
                } else {
                    delta = delta
                        .saturating_add(
                            (clamp_usize(n2, 0, 1048576) as i32)
                                .wrapping_shl(BITRES as u32)
                                >> ((5 - (lm - 1)) & 31),
                        )
                        .min(0);
                }
            }
            let mut mbits = ((b.saturating_sub(delta)) / 2).clamp(0, b.max(0));
            let mut sbits = b.saturating_sub(mbits);
            ctx.remaining_bits = ctx.remaining_bits.saturating_sub(theta.qalloc);
            let lowband2 = match lowband {
                Some(lb) => Some(lb.get(n2..).unwrap_or(&[])),
                None => None,
            };
            let lowband1 = match lowband {
                Some(lb) => Some(lb.get(..n2).unwrap_or(&[])),
                None => None,
            };
            if mbits >= sbits {
                let remaining_before = ctx.remaining_bits;
                let cm1 =
                    quant_partition(ctx, x1, mbits, blocks2, lowband1, lm - 1, fmul(gain, mid), fill);
                let rebalance = mbits.saturating_sub(remaining_before.saturating_sub(ctx.remaining_bits));
                if rebalance > 24 && theta.itheta != 0 {
                    sbits = sbits.saturating_add(rebalance - 24);
                }
                let cm2 = quant_partition(
                    ctx,
                    x2,
                    sbits,
                    blocks2,
                    lowband2,
                    lm - 1,
                    fmul(gain, side),
                    fill >> blocks2,
                );
                return cm1 | (cm2 << (blocks >> 1));
            } else {
                let remaining_before = ctx.remaining_bits;
                let cm2 = quant_partition(
                    ctx,
                    x2,
                    sbits,
                    blocks2,
                    lowband2,
                    lm - 1,
                    fmul(gain, side),
                    fill >> blocks2,
                );
                let rebalance = sbits.saturating_sub(remaining_before.saturating_sub(ctx.remaining_bits));
                if rebalance > 24 && theta.itheta != 16384 {
                    mbits = mbits.saturating_add(rebalance - 24);
                }
                let cm1 =
                    quant_partition(ctx, x1, mbits, blocks2, lowband1, lm - 1, fmul(gain, mid), fill);
                return cm1 | (cm2 << (blocks >> 1));
            }
        }
    }
    // Leaf: bits to pulses, refunding while the
    // frame budget is overdrawn.
    let mut q = ctx.bits2pulses(n, b);
    let mut curr_bits = ctx.pulses2bits(n, q);
    ctx.remaining_bits = ctx.remaining_bits.saturating_sub(curr_bits);
    while ctx.remaining_bits < 0 && q > 0 {
        ctx.remaining_bits = ctx.remaining_bits.saturating_add(curr_bits);
        q -= 1;
        curr_bits = ctx.pulses2bits(n, q);
        ctx.remaining_bits = ctx.remaining_bits.saturating_sub(curr_bits);
    }
    if q != 0 {
        let k = get_pulses(q);
        return alg_unquant(ctx.dec, x, k, ctx.spread, blocks, gain);
    }
    // Zero pulses: cleared, noise, or folded
    // lowband, per the collapse-mask fill.
    let fill = fill & ((1 << blocks) - 1);
    let cm = if fill == 0 {
        for j in 0..x.len() {
            x[j] = 0.0;
        }
        0
    } else if lowband.is_none() {
        for j in 0..x.len() {
            let seed = ctx.lcg();
            let s = if seed >> 31 == 1 {
                ((seed >> 20).min(4095) as i32).saturating_sub(4096)
            } else {
                (seed >> 20).min(4095) as i32
            };
            x[j] = i32_f32(clamp_i32(s, -2048, 2047));
        }
        (1 << blocks) - 1
    } else {
        let lb = match lowband {
            Some(lb) => lb,
            None => &[],
        };
        for j in 0..x.len() {
            let seed = ctx.lcg();
            let tmp = if seed & 0x8000 != 0 {
                1.0 / 256.0
            } else {
                -1.0 / 256.0
            };
            x[j] = fadd(finite_clamp(lb.get(j).copied().unwrap_or(0.0), 16.0), tmp);
        }
        fill
    };
    renormalise_vector(x, gain);
    cm
}

/// 1-bin band (`quant_band_n1`): a raw sign bit per
/// channel when the budget affords it, else +1.
/// The lowband copy is the (first) channel value.
fn quant_band_n1(
    ctx: &mut Ctx,
    x: &mut [f32],
    y: Option<&mut [f32]>,
    lowband_out: Option<&mut [f32]>,
) -> u32 {
    if x.is_empty() {
        return 0;
    }
    let mut sign = false;
    if ctx.remaining_bits >= 1 << BITRES {
        sign = ctx.dec.bits(1) != 0;
        ctx.remaining_bits = ctx.remaining_bits.saturating_sub(1 << BITRES);
    }
    x[0] = if sign { -1.0 } else { 1.0 };
    if let Some(y) = y {
        if !y.is_empty() {
            let mut sign = false;
            if ctx.remaining_bits >= 1 << BITRES {
                sign = ctx.dec.bits(1) != 0;
                ctx.remaining_bits = ctx.remaining_bits.saturating_sub(1 << BITRES);
            }
            y[0] = if sign { -1.0 } else { 1.0 };
        }
    }
    if let Some(out) = lowband_out {
        if !out.is_empty() {
            out[0] = x[0];
        }
    }
    1
}

/// One band, one channel (`quant_band`, decode
/// side): TF recombine / time-divide Haar stages
/// around the partition recursion, Hadamard
/// (de)interleave for short blocks, and the
/// `sqrt(N)` lowband copy for later folding. The
/// reference mutates a scratch copy of the lowband
/// through the same stages; we always copy, which
/// is value-identical.
#[allow(clippy::too_many_arguments)]
fn quant_band(
    ctx: &mut Ctx,
    x: &mut [f32],
    b: i32,
    blocks: usize,
    lowband: Option<&[f32]>,
    lm: i32,
    lowband_out: Option<&mut [f32]>,
    gain: f32,
    fill: u32,
) -> u32 {
    // Round 36: clamp crafted tf_change / blocks /
    // length (tf_res at the i32 extremes shifted and
    // indexed out of range; blocks == 0 divided).
    let n = x.len().min(MAX_BAND_BINS);
    if n == 0 {
        return 0;
    }
    if n == 1 {
        return quant_band_n1(ctx, &mut x[..1], None, lowband_out);
    }
    let tf_change = ctx.tf_change.clamp(-3, 3);
    let blocks = blocks.clamp(1, 8);
    let long_blocks = blocks == 1;
    let mut blocks = blocks;
    let mut n_b = n / blocks;
    let mut recombine = tf_change.max(0) as usize;
    while recombine > 0 && blocks.wrapping_shr((recombine & 63) as u32) == 0 {
        recombine = recombine.saturating_sub(1);
    }
    let mut lb_buf = [0.0f32; MAX_BAND_BINS];
    let has_lowband = lowband.is_some();
    if let Some(lb) = lowband {
        let m = n.min(lb.len());
        lb_buf[..m].copy_from_slice(&lb[..m]);
        for j in 0..n {
            lb_buf[j] = finite_clamp(lb_buf[j], 16.0);
        }
    }
    let mut fill = fill;
    for k in 0..recombine {
        if has_lowband {
            haar1(&mut lb_buf[..n], n.wrapping_shr((k & 63) as u32), 1usize.wrapping_shl((k & 63) as u32));
        }
        fill = BIT_INTERLEAVE_TABLE[(fill & 0xF) as usize]
            | (BIT_INTERLEAVE_TABLE[((fill >> 4) & 0xF) as usize] << 2);
    }
    blocks = blocks.wrapping_shr((recombine & 63) as u32);
    n_b = n_b.wrapping_shl((recombine & 63) as u32);
    let mut time_divide = 0usize;
    let mut tf = tf_change;
    while (n_b & 1) == 0 && tf < 0 {
        if has_lowband {
            haar1(&mut lb_buf[..n], n_b, blocks);
        }
        fill |= fill << blocks.min(31);
        blocks <<= 1;
        n_b >>= 1;
        time_divide = time_divide.saturating_add(1);
        tf = tf.saturating_add(1);
    }
    let blocks0 = blocks;
    let n_b0 = n_b;
    if blocks0 > 1 && has_lowband {
        deinterleave_hadamard(
            &mut lb_buf[..n],
            n_b.wrapping_shr((recombine & 63) as u32),
            blocks0.wrapping_shl((recombine & 63) as u32),
            long_blocks,
        );
    }
    let lowband_ref = if has_lowband {
        Some(&lb_buf[..n])
    } else {
        None
    };
    let mut cm = quant_partition(ctx, &mut x[..n], b, blocks, lowband_ref, lm, gain, fill);
    if blocks0 > 1 {
        interleave_hadamard(&mut x[..n], n_b.wrapping_shr((recombine & 63) as u32), blocks0.wrapping_shl((recombine & 63) as u32), long_blocks);
    }
    // Undo time-divide, then recombine.
    let mut n_b = n_b0;
    let mut blocks = blocks0;
    for _step in 0..time_divide {
        blocks >>= 1;
        n_b <<= 1;
        cm |= cm >> blocks.min(31);
        haar1(&mut x[..n], n_b, blocks);
    }
    for k in 0..recombine {
        cm = BIT_DEINTERLEAVE_TABLE[(cm & 0xF) as usize];
        haar1(&mut x[..n], n.wrapping_shr((k & 63) as u32), 1usize.wrapping_shl((k & 63) as u32));
    }
    blocks = blocks.wrapping_shl((recombine & 63) as u32);
    if let Some(out) = lowband_out {
        let s = sqrt_f32(usize_f32(n));
        for j in 0..n.min(out.len()) {
            out[j] = finite_clamp(fmul(s, finite_clamp(x[j], 16.0)), 64.0);
        }
    }
    cm & (1u32 << blocks.min(30)).saturating_sub(1)
}

/// Mid/side to left/right with energy
/// renormalisation (`stereo_merge`): x holds the
/// unit-norm mid, y the side scaled by the side
/// gain; both come out unit-norm (or y copies x
/// when one side would nearly cancel).
fn stereo_merge(x: &mut [f32], y: &mut [f32], mid: f32) {
    // Round 36: finite-clamp crafted data / mid (NaN
    // energies slipped past the cancellation check
    // into NaN gains; mismatched lengths panicked).
    let mid = finite_clamp(mid, 16.0);
    let n = x.len().min(y.len());
    let mut xp = 0.0f32;
    let mut side_e = 0.0f32;
    for j in 0..n {
        let xv = finite_clamp(x[j], 16.0);
        let yv = finite_clamp(y[j], 16.0);
        x[j] = xv;
        y[j] = yv;
        xp = finite_clamp(fadd(xp, fmul(xv, yv)), 1.0e6);
        side_e = finite_clamp(fadd(side_e, fmul(yv, yv)), 1.0e6);
    }
    xp = finite_clamp(fmul(xp, mid), 1.0e6);
    let el = finite_clamp(fsub(fadd(fmul(mid, mid), side_e), fmul(2.0, xp)), 1.0e6);
    let er = finite_clamp(fadd(fadd(fmul(mid, mid), side_e), fmul(2.0, xp)), 1.0e6);
    if !(er >= 6e-4) || !(el >= 6e-4) {
        y[..n].copy_from_slice(&x[..n]);
        return;
    }
    let lgain = finite_clamp(fdiv(1.0, sqrt_f32(el)), 1.0e6);
    let rgain = finite_clamp(fdiv(1.0, sqrt_f32(er)), 1.0e6);
    for j in 0..n {
        let l = fmul(mid, finite_clamp(x[j], 16.0));
        let r = finite_clamp(y[j], 16.0);
        x[j] = finite_clamp(fmul(lgain, fsub(l, r)), 16.0);
        y[j] = finite_clamp(fmul(rgain, fadd(l, r)), 16.0);
    }
}

/// One band, stereo mid/side (`quant_band_stereo`,
/// decode side), including the N=2 two-phase case
/// and intensity stereo (side gain 0; the merge
/// copies mid to both channels, optionally
/// inverted). The lowband copy is the mid shape.
#[allow(clippy::too_many_arguments)]
fn quant_band_stereo(
    ctx: &mut Ctx,
    x: &mut [f32],
    y: &mut [f32],
    b: i32,
    blocks: usize,
    lowband: Option<&[f32]>,
    lm: i32,
    lowband_out: Option<&mut [f32]>,
    fill: u32,
) -> u32 {
    // Round 36: clamp crafted geometry / budget.
    let n = x.len().min(y.len()).min(MAX_BAND_BINS);
    if n == 0 {
        return 0;
    }
    let blocks = blocks.clamp(1, 8);
    let lm = lm.clamp(-1, 3);
    if n == 1 {
        return quant_band_n1(ctx, &mut x[..1], Some(&mut y[..1]), lowband_out);
    }
    let orig_fill = fill;
    let mut b = b;
    let mut fill = fill;
    let theta = compute_theta(ctx, n as i32, &mut b, blocks, blocks, lm, true, &mut fill);
    let mid = fdiv(i32_f32(theta.imid), 32768.0);
    let side = fdiv(i32_f32(theta.iside), 32768.0);
    if n == 2 {
        let sbits = if theta.itheta != 0 && theta.itheta != 16384 {
            1 << BITRES
        } else {
            0
        };
        let mbits = b.saturating_sub(sbits);
        let c = theta.itheta > 8192;
        ctx.remaining_bits = ctx.remaining_bits.saturating_sub(theta.qalloc.saturating_add(sbits));
        let mut sign = 1.0f32;
        if sbits != 0 {
            sign = fsub(1.0, fmul(2.0, u32_f32(ctx.dec.bits(1).min(1))));
        }
        // The larger of mid/side is decoded as a
        // mono band; the other is its rotation.
        let cm = if c {
            quant_band(
                ctx,
                y,
                mbits,
                blocks,
                lowband,
                lm,
                lowband_out,
                1.0,
                orig_fill,
            )
        } else {
            quant_band(
                ctx,
                x,
                mbits,
                blocks,
                lowband,
                lm,
                lowband_out,
                1.0,
                orig_fill,
            )
        };
        if c {
            x[0] = fmul(fneg(sign), finite_clamp(y[1], 16.0));
            x[1] = fmul(sign, finite_clamp(y[0], 16.0));
        } else {
            y[0] = fmul(fneg(sign), finite_clamp(x[1], 16.0));
            y[1] = fmul(sign, finite_clamp(x[0], 16.0));
        }
        for j in 0..n {
            let tmp = fmul(mid, finite_clamp(x[j], 16.0));
            let yy = fmul(side, finite_clamp(y[j], 16.0));
            x[j] = finite_clamp(fsub(tmp, yy), 16.0);
            y[j] = finite_clamp(fadd(tmp, yy), 16.0);
        }
        if theta.inv {
            for j in 0..n {
                y[j] = -y[j];
            }
        }
        return cm;
    }
    let mut mbits = ((b.saturating_sub(theta.delta)) / 2).clamp(0, b.max(0));
    let mut sbits = b.saturating_sub(mbits);
    ctx.remaining_bits = ctx.remaining_bits.saturating_sub(theta.qalloc);
    let cm;
    if mbits >= sbits {
        let remaining_before = ctx.remaining_bits;
        cm = quant_band(ctx, &mut x[..n], mbits, blocks, lowband, lm, lowband_out, 1.0, fill);
        let rebalance = mbits.saturating_sub(remaining_before.saturating_sub(ctx.remaining_bits));
        if rebalance > 24 && theta.itheta != 0 {
            sbits = sbits.saturating_add(rebalance - 24);
        }
        quant_band(ctx, &mut y[..n], sbits, blocks, None, lm, None, side, fill >> blocks);
    } else {
        let remaining_before = ctx.remaining_bits;
        quant_band(ctx, &mut y[..n], sbits, blocks, None, lm, None, side, fill >> blocks);
        let rebalance = sbits.saturating_sub(remaining_before.saturating_sub(ctx.remaining_bits));
        if rebalance > 24 && theta.itheta != 16384 {
            mbits = mbits.saturating_add(rebalance - 24);
        }
        cm = quant_band(ctx, &mut x[..n], mbits, blocks, lowband, lm, lowband_out, 1.0, fill);
    }
    stereo_merge(&mut x[..n], &mut y[..n], mid);
    if theta.inv {
        for j in 0..n {
            y[j] = -y[j];
        }
    }
    cm
}

/// Decode every band's shape for one frame
/// (`quant_all_bands`, decode side), continuing
/// `dec` from exactly where fine energy stopped.
/// `pulses` / `balance` / `coded_bands` /
/// `intensity` / `dual_stereo` are the allocation
/// computation's outputs; `total_bits` is the whole
/// frame in 1/8-bit units minus the anti-collapse
/// reservation (`frame_len * 64 - anti_collapse_rsv`);
/// `seed` is the persistent folding/noise LCG
/// state, updated in place.
#[allow(clippy::too_many_arguments)]
/// Band edge as usize, clamped to the table
/// domain (identity on EBANDS values 0..=100).
fn eband(i: usize) -> usize {
    clamp_i32(EBANDS[i.min(21)], 0, 100) as usize
}

pub fn decode_shape(
    dec: &mut RangeDecoder,
    start: usize,
    end: usize,
    lm: usize,
    channels: usize,
    transient: bool,
    spread: usize,
    tf_res: &[i32; NB_EBANDS],
    dual_stereo: bool,
    intensity: usize,
    coded_bands: usize,
    pulses: &[i32; NB_EBANDS],
    balance: i32,
    total_bits: i32,
    seed: &mut u32,
) -> CeltShape {
    // Round 36: clamp crafted parameters to the coded
    // domain (identity on allocation outputs; lm >= 4,
    // end > 21, spread >= 4 panicked, extreme
    // pulses/balance/total_bits overflowed).
    let lm = lm.min(3);
    let channels = channels.clamp(1, 2);
    let start = start.min(21);
    let end = end.min(21).max(start);
    let spread = spread.min(3);
    let intensity = intensity.min(21);
    let coded_bands = coded_bands.min(21);
    let total_bits = total_bits.clamp(-262144, 262144);
    let m = 1usize << lm;
    let blocks = if transient { m } else { 1 };
    let norm_offset = m.saturating_mul(eband(start));
    let mut coeffs = [[0.0f32; MAX_BINS]; 2];
    // Lowband folding sources (reference norm /
    // norm2), sqrt(N)-scaled band copies; the last
    // band of the mode is never a source, hence the
    // reference sizes these to EBANDS[20] << LM.
    let mut norm = [[0.0f32; MAX_BINS]; 2];
    let mut collapse_masks = [[0u8; NB_EBANDS]; 2];
    let mut balance = balance.clamp(-262144, 262144);
    let mut dual_stereo = dual_stereo;
    let mut update_lowband = true;
    let mut lowband_offset = 0usize;
    let mut ctx = Ctx {
        dec,
        spread,
        intensity,
        band: start,
        tf_change: 0,
        remaining_bits: 0,
        seed: *seed,
        memo: [(0, 0, 0); 64],
        memo_next: 0,
    };
    for i in start..end {
        let n = clamp_usize(m.saturating_mul(eband(i + 1).saturating_sub(eband(i))), 0, 176);
        let tell = ctx.dec.tell_frac();
        if i != start {
            balance = balance.saturating_sub(tell);
        }
        let remaining_bits = total_bits.saturating_sub(tell).saturating_sub(1);
        ctx.remaining_bits = remaining_bits;
        ctx.band = i;
        ctx.tf_change = tf_res[i].clamp(-3, 3);
        let b = if i < coded_bands {
            let curr_balance = balance / 3.min(coded_bands - i) as i32;
            (remaining_bits.saturating_add(1))
                .min(pulses[i].clamp(-65536, 65536).saturating_add(curr_balance))
                .clamp(0, 16383)
        } else {
            0
        };
        if m.saturating_mul(eband(i)) >= n.saturating_add(norm_offset) && (update_lowband || lowband_offset == 0) {
            lowband_offset = i;
        }
        // Effective lowband and its collapse-mask
        // fill, or noise folding (fill = all blocks)
        // when folding is unavailable / disallowed.
        let mut eff_lowband: Option<usize> = None;
        let (mut x_cm, mut y_cm) = ((1u32 << blocks) - 1, (1u32 << blocks) - 1);
        if lowband_offset != 0 && (spread != SPREAD_AGGRESSIVE || blocks > 1 || tf_res[i] < 0) {
            let eff = m.saturating_mul(eband(lowband_offset)).saturating_sub(norm_offset.saturating_add(n));
            eff_lowband = Some(eff);
            // Bands overlapping the folding source:
            // fold_start walks down to the first band
            // starting at or before the source,
            // fold_end up to the first band starting
            // at or after its end (both walks as in
            // the reference; EBANDS[0] = 0 and
            // EBANDS[21] bound them).
            let mut fold_start = lowband_offset;
            while fold_start > 0 {
                fold_start -= 1;
                if m.saturating_mul(eband(fold_start)) <= eff.saturating_add(norm_offset) {
                    break;
                }
            }
            let mut fold_end = lowband_offset - 1;
            while fold_end < 21 {
                fold_end += 1;
                if m.saturating_mul(eband(fold_end)) >= eff.saturating_add(norm_offset).saturating_add(n) {
                    break;
                }
            }
            x_cm = 0;
            y_cm = 0;
            for fold_i in fold_start..fold_end {
                x_cm |= collapse_masks[0][fold_i.min(20)] as u32;
                y_cm |= collapse_masks[1][fold_i.min(20)] as u32;
            }
        }
        if dual_stereo && i == intensity {
            dual_stereo = false;
            // Norm becomes the channel average.
            for j in 0..m.saturating_mul(eband(i)).saturating_sub(norm_offset).min(MAX_BINS) {
                norm[0][j] = finite_clamp(
                    fdiv(fadd(finite_clamp(norm[0][j], 64.0), finite_clamp(norm[1][j], 64.0)), 2.0),
                    64.0,
                );
            }
        }
        let xoff = clamp_usize(m.saturating_mul(eband(i)), 0, 800usize.saturating_sub(n));
        let last = i == end - 1;
        // Copy folding sources out so the norm
        // buffers can be written in the same call.
        let mut lb0_buf = [0.0f32; MAX_BAND_BINS];
        let mut lb1_buf = [0.0f32; MAX_BAND_BINS];
        let lb0 = match eff_lowband {
            Some(eff) => {
                let eff = clamp_usize(eff, 0, MAX_BINS.saturating_sub(n));
                for j in 0..n {
                    lb0_buf[j] = norm[0].get(eff.saturating_add(j)).copied().unwrap_or(0.0);
                }
                Some(&lb0_buf[..n])
            }
            None => None,
        };
        let lb1 = match eff_lowband {
            Some(eff) => {
                let eff = clamp_usize(eff, 0, MAX_BINS.saturating_sub(n));
                for j in 0..n {
                    lb1_buf[j] = norm[1].get(eff.saturating_add(j)).copied().unwrap_or(0.0);
                }
                Some(&lb1_buf[..n])
            }
            None => None,
        };
        let (coeff0, coeff1) = coeffs.split_at_mut(1);
        let (norm0, norm1) = norm.split_at_mut(1);
        let out_idx = clamp_usize(
            xoff.saturating_sub(norm_offset),
            0,
            MAX_BINS.saturating_sub(n),
        );
        let out0 = if last {
            None
        } else {
            Some(&mut norm0[0][out_idx..out_idx.saturating_add(n)])
        };
        if dual_stereo {
            let out1 = if last {
                None
            } else {
                Some(&mut norm1[0][out_idx..out_idx.saturating_add(n)])
            };
            let cmx = quant_band(
                &mut ctx,
                &mut coeff0[0][xoff..xoff + n],
                b / 2,
                blocks,
                lb0,
                lm as i32,
                out0,
                1.0,
                x_cm,
            );
            let cmy = quant_band(
                &mut ctx,
                &mut coeff1[0][xoff..xoff + n],
                b / 2,
                blocks,
                lb1,
                lm as i32,
                out1,
                1.0,
                y_cm,
            );
            collapse_masks[0][i] = cmx.min(255) as u8;
            collapse_masks[1][i] = cmy.min(255) as u8;
        } else if channels == 2 {
            let cm = quant_band_stereo(
                &mut ctx,
                &mut coeff0[0][xoff..xoff + n],
                &mut coeff1[0][xoff..xoff + n],
                b,
                blocks,
                lb0,
                lm as i32,
                out0,
                x_cm | y_cm,
            );
            collapse_masks[0][i] = cm.min(255) as u8;
            collapse_masks[1][i] = cm.min(255) as u8;
        } else {
            let cm = quant_band(
                &mut ctx,
                &mut coeff0[0][xoff..xoff + n],
                b,
                blocks,
                lb0,
                lm as i32,
                out0,
                1.0,
                x_cm | y_cm,
            );
            collapse_masks[0][i] = cm.min(255) as u8;
            collapse_masks[1][i] = cm.min(255) as u8;
        }
        update_lowband = b > (clamp_usize(n, 0, 176) as i32).wrapping_shl(BITRES as u32);
        balance = balance.saturating_add(pulses[i].clamp(-65536, 65536)).saturating_add(tell);
    }
    *seed = ctx.seed;
    if channels == 1 {
        coeffs[1] = coeffs[0];
    }
    CeltShape {
        coeffs,
        collapse_masks,
        tell: ctx.dec.tell(),
        tell_frac: ctx.dec.tell_frac(),
        error: ctx.dec.error(),
    }
}
