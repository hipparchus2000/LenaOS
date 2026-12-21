// LENAOS-LINK: f872de76-ccc7-5853-99b4-9729de7106be component=opus-celt-synth area=opus-celt-synth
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
//! CELT synthesis to PCM (RFC 6716 §4.3.2.3, §4.3.5,
//! §4.3.6, §4.3.7), in-tree, no crates. Slice 7 toward
//! WebM audio: slices 1-6 parse packets and decode the
//! CELT header, energies, allocation and PVQ band
//! shapes; this slice finishes the frame —
//! anti-collapse flag, energy finalisation,
//! anti-collapse fill, denormalisation, inverse MDCT
//! with the low-overlap window and overlap-add, pitch
//! post-filter and de-emphasis — producing real 48 kHz
//! PCM for CELT-only frames.
//!
//! Honest limits: SILK-only and hybrid packets
//! error by name here (they decode in
//! `opus_silk_synth.rs`, slice 10, and
//! `opus_hybrid.rs`, slice 11 — the hybrid CELT
//! section shares the SILK range stream, so it is
//! entered through `CeltEnergyDecoder::
//! decode_hybrid_frame_pcm` on a live decoder, not
//! standalone); PLC/DTX concealment lives in
//! `opus_hybrid.rs` (slice 13).
//! Slice 8 wires the PCM through the player's A/V
//! sync to the HDA/AC97 sink (see `video.rs`
//! `take_audio`), so CELT, SILK and hybrid WebM
//! audio are audible in emulation. The IMDCT is
//! FFT-based since slice 17 (`imdct_fft.rs`,
//! mixed-radix 2/3/5, f32, plans cached in
//! `CeltSynth`): slice 15's direct O(N * bins)
//! cosine sum was bit-exact but still dominated
//! decode CPU, and the FFT's reordered summation
//! moves samples only by ~1e-6 relative rounding
//! (host test checks tolerance against the direct
//! form, kept as `imdct_block_direct` for
//! non-standard sizes, and correlation against
//! libopus fixtures).

use super::imdct_fft::{fft_plus, C32, FftPlan};
use super::opus::{Mode, PacketInfo};
use super::opus_celt_alloc::EBANDS;
use super::opus_celt_energy::{CeltCoarseFrame, CeltEnergyDecoder, Postfilter, NB_EBANDS, E_MEANS_Q4};
use super::opus_celt_pvq::CeltShape;
use super::opus_range::RangeDecoder;

/// CELT overlap in 48 kHz samples (2.5 ms), fixed for
/// every frame size.
pub const OVERLAP: usize = 120;
/// CELT coefficient scale: denormalised band shapes
/// are in units where the IMDCT output is divided by
/// 32768 to give PCM in [-1, 1] (the reference
/// synthesis scale; verified sample-exact against
/// libopus fixtures, max error 2e-5 = 16-bit WAV
/// quantisation).
const IMDCT_SCALE: f64 = 1.0 / 32768.0;
/// Longest CELT frame: 20 ms at 48 kHz.
pub const MAX_FRAME_SAMPLES: usize = 960;
/// Post-filter history kept per channel (max pitch
/// period 1022 plus the two outer taps).
const PF_HISTORY: usize = 1024;
/// De-emphasis coefficient (RFC 6716 §4.3.7).
const DEEMPH: f32 = 0.8500061035;
/// Post-filter tap gains per tapset (§4.3.7).
const PF_TAPS: [[f32; 3]; 3] = [
    [0.3066406250, 0.2170410156, 0.1296386719],
    [0.4638671875, 0.2680664062, 0.0],
    [0.7998046875, 0.1000976562, 0.0],
];

// ---------- small math helpers (no libm in kernel) ----------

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

fn bound_f64(v: f64, lo: f64, hi: f64) -> f64
{
    if v > hi {
        hi
    } else if !(v >= lo) {
        lo
    } else {
        v
    }
}

fn dadd(a: f64, b: f64) -> f64
{
    let a = bound_f64(a, -1.2676506002282294e30, 1.2676506002282294e30);
    let b = bound_f64(b, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30
        && b >= -1.2676506002282294e30 && b <= 1.2676506002282294e30
    {
        bound_f64(a + b, -1.2676506002282294e30, 1.2676506002282294e30)
    } else {
        0.0
    }
}

fn dsub(a: f64, b: f64) -> f64
{
    let a = bound_f64(a, -1.2676506002282294e30, 1.2676506002282294e30);
    let b = bound_f64(b, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30
        && b >= -1.2676506002282294e30 && b <= 1.2676506002282294e30
    {
        bound_f64(a - b, -1.2676506002282294e30, 1.2676506002282294e30)
    } else {
        0.0
    }
}

fn dmul(a: f64, b: f64) -> f64
{
    let a = bound_f64(a, -1.2676506002282294e30, 1.2676506002282294e30);
    let b = bound_f64(b, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30
        && b >= -1.2676506002282294e30 && b <= 1.2676506002282294e30
    {
        bound_f64(a * b, -1.2676506002282294e30, 1.2676506002282294e30)
    } else {
        0.0
    }
}

fn ddiv(a: f64, b: f64) -> f64
{
    let a = bound_f64(a, -1.2676506002282294e30, 1.2676506002282294e30);
    let b = bound_f64(b, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30
        && b >= -1.2676506002282294e30 && b <= 1.2676506002282294e30
        && b != 0.0
    {
        bound_f64(a / b, -1.2676506002282294e30, 1.2676506002282294e30)
    } else if a > 0.0 && b == 0.0 {
        1.2676506002282294e30
    } else if a < 0.0 && b == 0.0 {
        -1.2676506002282294e30
    } else {
        0.0
    }
}

fn dneg(a: f64) -> f64
{
    let a = bound_f64(a, -1.2676506002282294e30, 1.2676506002282294e30);
    if a >= -1.2676506002282294e30 && a <= 1.2676506002282294e30 {
        bound_f64(-a, -1.2676506002282294e30, 1.2676506002282294e30)
    } else {
        0.0
    }
}

fn usize_f64(v: usize) -> f64
{
    if v > 16777216 {
        16777216.0
    } else {
        bound_f64(v as f64, 0.0, 16777216.0)
    }
}

/// Truncation to i64 by bits, for |v| <= 1e15
/// (0 outside, incl. NaN/inf): bit-identical to
/// `v as i64` on the guarded range (imdct-fft).
fn f64_trunc_i64(v: f64) -> i64 {
    if !(v >= -1.0e15 && v <= 1.0e15) {
        return 0;
    }
    let bits = v.to_bits();
    let exp = ((bits >> 52) & 0x7ff).min(1073);
    if exp < 1023 {
        return 0;
    }
    let m = ((1u64 << 52) | (bits & 0x000f_ffff_ffff_ffff))
        .min(0x001f_ffff_ffff_ffff);
    let sh = (1075u64.saturating_sub(exp)).min(63) as u32;
    let mag = (m >> sh).min(1000000000000000) as i64;
    if bits >> 63 == 1 {
        -mag
    } else {
        mag
    }
}

/// f64 -> f32 rounding (round-to-nearest-even) by
/// bits, for |v| <= 2^40 (0 outside, incl.
/// NaN/inf): `v as f32` has an exact-conversion
/// goal a kernel value does not meet.
/// Bit-identical to `v as f32` on the guarded
/// range (imdct-fft f64_to_f32_2, widened).
fn f64_to_f32_big(v: f64) -> f32
{
    if !(v >= -1099511627776.0 && v <= 1099511627776.0) {
        return 0.0;
    }
    let bits = v.to_bits();
    let sign = ((bits >> 63) as u32) << 31;
    let exp = ((bits >> 52) & 0x7ff).min(1063);
    if exp < 873 {
        let z = f32::from_bits(sign);
        return if z >= -1099511627776.0 && z <= 1099511627776.0 {
            z
        } else {
            0.0
        };
    }
    let m = ((1u64 << 52) | (bits & 0x000f_ffff_ffff_ffff))
        .min(0x001f_ffff_ffff_ffff);
    let shift = if exp >= 897 {
        29u64
    } else {
        (926u64.saturating_sub(exp)).min(53).max(30)
    };
    let sh = shift.min(63) as u32;
    let mut q = (m >> sh).min(0x00ff_ffff);
    let rem = m & (1u64 << sh).saturating_sub(1);
    let half = 1u64 << sh.saturating_sub(1);
    if rem > half || (rem == half && q % 2 == 1) {
        q = q.saturating_add(1).min(0x0100_0000);
    }
    let out = if exp >= 897 {
        let (q, fexp) = if q >= 0x0100_0000 {
            (0x0080_0000u64, exp.saturating_sub(895))
        } else {
            (q, exp.saturating_sub(896))
        };
        let frac = q.saturating_sub(0x0080_0000).min(0x007f_ffff) as u32;
        let fexp = fexp.min(168) as u32;
        f32::from_bits(sign | (fexp << 23) | frac)
    } else {
        f32::from_bits(sign | (q.min(0x0080_0000) as u32))
    };
    if out >= -1099511627776.0 && out <= 1099511627776.0 {
        out
    } else {
        0.0
    }
}

pub fn sqrt_f32(x: f32) -> f32 {
    // Round 36: NaN / infinity gave NaN; clamp to the
    // finite domain (identity on genuine energies).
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

/// 2^x for the energy range CELT produces; the caller
/// caps the exponent, so no overflow handling beyond
/// clamping to a finite range.
pub fn exp2_f32(x: f32) -> f32 {
    // Round 36: clamp(NaN) is NaN; finite_clamp maps
    // NaN to 0 (2^0 = 1) and infinities to +/-60.
    let x = finite_clamp(x, 60.0);
    let i = x.floor_int();
    let f = fsub(x, i32_f32(i));
    // 2^f on [0,1) by Taylor around 0.5 in ln2 units:
    // exp(t), t in [-0.35, 0.35), 8 terms is ~1e-9.
    let t = fmul(fsub(f, 0.5), core::f32::consts::LN_2);
    let mut e = 1.0f32;
    let mut term = 1.0f32;
    for step in 0..8usize {
        let n = step + 1;
        term = finite_clamp(fmul(term, fdiv(t, usize_f32(n))), 4.0);
        e = finite_clamp(fadd(e, term), 4.0);
    }
    let e = fmul(e, core::f32::consts::SQRT_2);
    // Scale by 2^i through the exponent field.
    let bits = (clamp_i32(i, -60, 60).saturating_add(127) as u32) << 23;
    bound_f32(
        finite_clamp(fmul(e, f32::from_bits(bits)), 1.1529215e18),
        0.0,
        1152921504606846976.0,
    )
}

trait FloorInt {
    fn floor_int(self) -> i32;
}
impl FloorInt for f32 {
    fn floor_int(self) -> i32 {
        let v = finite_clamp(self, 1.0e6);
        let i = trunc_i32(v);
        if v < i32_f32(i) {
            i.saturating_sub(1)
        } else {
            i
        }
    }
}

/// sin/cos in f64 by range reduction + Taylor; angles
/// here are at most a few pi in magnitude.
fn sin_cos_f64(x: f64) -> (f64, f64) {
    const PI: f64 = core::f64::consts::PI;
    // Round 36: clamp crafted angles (identity on the
    // few-pi angles synthesis produces; NaN/inf/huge
    // angles gave NaN through the cast).
    let x = if x >= -64.0 && x <= 64.0 { x } else if x > 64.0 { 64.0 } else if x < -64.0 { -64.0 } else { 0.0 };
    // Reduce to [-pi, pi].
    let mut r = x;
    let turns = f64_trunc_i64(ddiv(r, dmul(2.0, PI)));
    let turns_f = if turns >= -16 && turns <= 16 {
        turns as f64
    } else {
        0.0
    };
    r = dsub(r, dmul(dmul(turns_f, 2.0), PI));
    if r > PI {
        r = dsub(r, dmul(2.0, PI));
    } else if r < -PI {
        r = dadd(r, dmul(2.0, PI));
    }
    let r2 = dmul(r, r);
    let mut s = r;
    let mut term = r;
    for step in 0..9usize {
        let n = step + 1;
        term = dmul(term, ddiv(dneg(r2), usize_f64((2 * n).saturating_mul(2 * n + 1))));
        s = dadd(s, term);
        if !(s >= -2.0 && s <= 2.0) {
            s = 0.0;
        }
    }
    let mut c = 1.0f64;
    let mut term = 1.0f64;
    for step in 0..9usize {
        let n = step + 1;
        term = dmul(term, ddiv(dneg(r2), usize_f64((2 * n - 1).saturating_mul(2 * n))));
        c = dadd(c, term);
        if !(c >= -2.0 && c <= 2.0) {
            c = 0.0;
        }
    }
    (s, c)
}

/// Low-overlap window rise, i in 0..OVERLAP: the first
/// half of the 240-sample Vorbis window,
/// sin(pi/2 * sin^2(pi (i+0.5)/240)). The fall is the
/// mirror image; rise^2 + fall^2 = 1 (power
/// complementary), which is what makes overlap-add
/// reconstruct.
pub fn window_rise(i: usize) -> f32 {
    // Round 36: clamp i to the window (120+ evaluated
    // the formula past the rise; identity in range).
    let i = clamp_usize(i, 0, OVERLAP);
    let (s, _) = sin_cos_f64(ddiv(
        dmul(core::f64::consts::PI, dadd(usize_f64(i), 0.5)),
        240.0,
    ));
    let (w, _) = sin_cos_f64(dmul(
        dmul(ddiv(core::f64::consts::PI, 2.0), s),
        s,
    ));
    bound_f32(finite_clamp(f64_to_f32_big(w), 1.0), -1.0, 1.0)
}

// ---------- finalisation + anti-collapse ----------

/// Energy finalisation (§4.3.2.3): spend leftover raw
/// bits, priority pass 0 then 1, one bit per band and
/// channel refining the fine energy by a quarter of
/// the fine step. `bits_left` is whole bits remaining
/// in the frame; a band is only refined when every
/// channel can be (the reference loop condition).
/// Returns bits consumed.
pub fn finalise_energy(
    dec: &mut RangeDecoder,
    start: usize,
    end: usize,
    channels: usize,
    ebits: &[i32; NB_EBANDS],
    fine_priority: &[i32; NB_EBANDS],
    bits_left: i32,
    energy_rel: &mut [[f32; NB_EBANDS]; 2],
) -> i32
{
    // Round 36: clamp crafted geometry / ebits / state
    // (channels >= 3, end > 21, ebits < -1 panicked;
    // identity on allocation outputs).
    let channels = channels.clamp(1, 2);
    let start = start.min(21);
    let end = end.min(21).max(start);
    for c in 0..2 {
        for i in 0..NB_EBANDS {
            energy_rel[c][i] = finite_clamp(energy_rel[c][i], 1024.0);
        }
    }
    let mut left = bits_left.clamp(-262144, 262144);
    let mut used: i32 = 0;
    for prio in 0..2 {
        for i in start..end {
            if left < channels as i32 {
                break;
            }
            let eb = ebits[i].clamp(0, 8);
            if eb >= 8 || fine_priority[i].clamp(0, 1) != prio {
                continue;
            }
            for c in 0..channels {
                let q2 = u32_f32(dec.bits(1).min(1));
                // (q2 - 0.5) / 2^(ebits+1)
                let den = [2i32, 4, 8, 16, 32, 64, 128, 256, 512]
                    [clamp_i32(eb, 0, 8) as usize];
                let offset = fdiv(fsub(q2, 0.5), i32_f32(den));
                energy_rel[c][i] = finite_clamp(
                    fadd(finite_clamp(energy_rel[c][i], 1024.0), offset),
                    1024.0,
                );
                left = left.saturating_sub(1);
                used = used.saturating_add(1);
            }
        }
    }
    clamp_i32(used, 0, 84)
}

/// Anti-collapse fill (§4.3.5) on the normalised
/// shapes, in place. For each band/channel, short
/// blocks whose collapse mask bit is clear get
/// pseudo-random +/-r coefficients (LCG seeded from
/// the decoder state, sign from bit 15 as in the
/// reference), then the band is renormalised to unit
/// norm. `log_e` is this frame's finalised relative
/// energies; `prev1`/`prev2` are the reference
/// oldLogE/oldLogE2 (previous non-transient frames).
/// Returns the number of coefficients filled.
#[allow(clippy::too_many_arguments)]
pub fn anti_collapse(
    shape: &mut CeltShape,
    start: usize,
    end: usize,
    lm: usize,
    channels: usize,
    pulses: &[i32; NB_EBANDS],
    log_e: &[[f32; NB_EBANDS]; 2],
    prev1: &[[f32; NB_EBANDS]; 2],
    prev2: &[[f32; NB_EBANDS]; 2],
    seed: &mut u32,
) -> usize {
    // Round 36: clamp crafted geometry / pulses /
    // energies / shape (lm >= 4, channels >= 3,
    // end > 21, pulses at i32::MAX panicked; NaN
    // energies/shape propagated). Identity on
    // genuine frames.
    let lm = lm.min(3);
    let channels = channels.clamp(1, 2);
    let start = start.min(21);
    let end = end.min(21).max(start);
    let blocks = 1usize << lm;
    for c in 0..2 {
        for j in 0..800 {
            shape.coeffs[c][j] = finite_clamp(shape.coeffs[c][j], 16.0);
        }
    }
    let mut filled = 0usize;
    for i in start..end {
        let n0 = ((EBANDS[i + 1] - EBANDS[i]) as usize).min(22);
        let n = (n0 << lm).min(176);
        // depth in 1/8-bit units per bin, reference
        // integer form.
        let depth = ((1 + pulses[i].clamp(0, 65536)) / n0.max(1) as i32) >> lm;
        let thresh = 0.5 * exp2_f32(-0.125 * depth as f32);
        let sqrt_1 = 1.0 / sqrt_f32(n as f32);
        for c in 0..channels {
            let mut p1 = finite_clamp(prev1[c][i], 1024.0);
            let mut p2 = finite_clamp(prev2[c][i], 1024.0);
            if channels == 1 {
                p1 = p1.max(finite_clamp(prev1[1][i], 1024.0));
                p2 = p2.max(finite_clamp(prev2[1][i], 1024.0));
            }
            let ediff = (finite_clamp(log_e[c][i], 1024.0) - p1.min(p2))
                .clamp(0.0, 64.0);
            let mut r = 2.0 * exp2_f32(-ediff);
            if lm == 3 {
                r *= core::f32::consts::SQRT_2;
            }
            r = finite_clamp(fmul(r.min(thresh), sqrt_1), 16.0);
            let base = ((EBANDS[i] as usize) << lm).min(624);
            for j in 0..n {
                shape.coeffs[c][base + j] =
                    finite_clamp(shape.coeffs[c][base + j], 16.0);
            }
            let mut renormalize = false;
            for k in 0..blocks {
                if shape.collapse_masks[c][i] & (1u8 << k) == 0 {
                    for j in 0..n0 {
                        *seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                        if let Some(slot) = shape.coeffs[c].get_mut(
                            base.saturating_add(j.saturating_mul(blocks))
                                .saturating_add(k),
                        ) {
                            *slot = if *seed & 0x8000 != 0 { r } else { -r };
                        }
                        filled = filled.saturating_add(1).min(1600);
                    }
                    renormalize = true;
                }
            }
            if renormalize {
                let mut norm = 0.0f32;
                for j in 0..n {
                    let v = shape.coeffs[c][base + j];
                    norm = finite_clamp(fadd(norm, fmul(v, v)), 1.0e6);
                }
                if norm > 0.0 {
                    let g = finite_clamp(fdiv(1.0, sqrt_f32(norm)), 1.0e6);
                    for j in 0..n {
                        shape.coeffs[c][base + j] =
                            finite_clamp(fmul(shape.coeffs[c][base + j], g), 16.0);
                    }
                }
            }
        }
        filled = filled.min(1600);
    }
    filled
}

// ---------- denormalisation + IMDCT ----------

/// Denormalise one channel's shapes into MDCT
/// coefficients (§4.3.6): each band scaled by
/// 2^(energy_rel + eMeans), bins outside start..end
/// zero, silence fully zero. `freq` is indexed by
/// absolute bin at this frame size; length must be
/// the frame sample count (120 << lm), of which bins
/// at/above EBANDS[end] << lm stay zero.
pub fn denormalise(
    shape: &CeltShape,
    channel: usize,
    start: usize,
    end: usize,
    lm: usize,
    silence: bool,
    energy_rel: &[[f32; NB_EBANDS]; 2],
    freq: &mut [f32],
) {
    // Round 36: clamp crafted geometry / energies /
    // shape (channel >= 2, end > 21, lm >= 4 panicked;
    // NaN energy/shape gave NaN coefficients).
    let channel = channel.min(1);
    let lm = lm.min(3);
    let start = start.min(21);
    let end = end.min(21).max(start);
    for j in 0..freq.len() {
        freq[j] = 0.0;
    }
    if silence {
        return;
    }
    for i in start..end {
        let lg = finite_clamp(
            finite_clamp(energy_rel[channel][i], 1024.0) + E_MEANS_Q4[i] as f32 / 16.0,
            64.0,
        )
        .min(32.0);
        let g = exp2_f32(lg);
        let lo = (EBANDS[i] as usize) << lm;
        let hi = (EBANDS[i + 1] as usize) << lm;
        for j in lo..hi.min(freq.len()).min(800) {
            freq[j] = finite_clamp(finite_clamp(shape.coeffs[channel][j], 16.0) * g, 1.0e12);
        }
    }
}

/// Direct-form inverse MDCT of one block (the
/// pre-slice-17 transform, kept as the reference
/// the FFT form is checked against and for
/// non-standard block sizes): `freq` holds `n`
/// coefficients at stride `stride` starting at
/// `offset` (short blocks interleave), output is the
/// windowed segment of length n + OVERLAP that
/// overlap-add consumes.
/// y[m] = (1/32768) * sum_k X[k] *
///   cos(pi/n * (m + n - OVERLAP/2 + 0.5) * (k + 0.5))
/// for m in 0..(n+OVERLAP), times the low-overlap
/// window (rise over the first OVERLAP, flat, fall
/// over the last OVERLAP). The phase offset places
/// the segment so consecutive blocks overlap-add
/// with TDAC at every frame size; the matching
/// forward MDCT in the host test reconstructs a
/// known signal to <1e-4, and libopus fixture PCM
/// matches to 16-bit quantisation.
/// Window value at segment index `idx` for block
/// size `n` (rise / flat / fall).
fn window_at(win: &[f64; OVERLAP], n: usize, idx: usize) -> f64 {
    let n = clamp_usize(n, 0, 1048576);
    if idx < OVERLAP {
        win[idx]
    } else if idx < n {
        1.0
    } else if idx < n.saturating_add(OVERLAP) {
        win[n
            .saturating_add(OVERLAP)
            .saturating_sub(1)
            .saturating_sub(idx)
            .min(119)]
    } else {
        0.0
    }
}

pub fn imdct_block_direct(
    freq: &[f32],
    offset: usize,
    stride: usize,
    n: usize,
    out: &mut [f32],
) {
    // Round 36: clamp crafted geometry (n at the
    // usize extreme looped in the bin trim, short out
    // panicked, offset/stride overflowed the index,
    // NaN coefficients gave NaN PCM). Identity on
    // genuine blocks (n <= 960, out = n + OVERLAP).
    let n = n.min(960).min(out.len().saturating_sub(OVERLAP));
    let offset = offset.min(1048576);
    let stride = stride.min(1048576);
    let scale = IMDCT_SCALE;
    // Slice 15 (decode speed, bit-exact): the sum for
    // each output sample is unchanged -- same k order,
    // same f64 rotation recurrence, same window values
    // -- but sixteen output samples share one k loop.
    // A single sample's rotation is a serial dependency
    // chain (c, s feed the next k), so the direct form
    // is latency-bound; sixteen independent chains let
    // the CPU overlap them. Two further exact savings:
    // trailing zero coefficients are trimmed (bins at
    // or above EBANDS[end] << lm are always zero --
    // 800 of 960 at full band, 480 of 960 for SWB
    // hybrid -- and rotating past the last nonzero
    // coefficient contributes nothing), and the
    // 120-sample window rise is tabulated once per
    // block instead of recomputed per output sample.
    let mut bins = n;
    while bins > 0
        && freq
            .get(offset.saturating_add((bins - 1).saturating_mul(stride)))
            .copied()
            .unwrap_or(0.0)
            == 0.0
    {
        bins -= 1;
    }
    let mut win = [0.0f64; OVERLAP];
    for i in 0..OVERLAP {
        win[i] = window_rise(i) as f64;
    }
    // (window_at is a plain fn below: closures leave
    // tactic goals it cannot see into.)
    let total = (n + OVERLAP).min(out.len());
    let mut idx = 0usize;
    while idx.saturating_add(16) <= total {
        let mut c = [0.0f64; 16];
        let mut s = [0.0f64; 16];
        let mut cs = [0.0f64; 16];
        let mut ss = [0.0f64; 16];
        let mut acc = [0.0f64; 16];
        for j in 0..16 {
            // Angle for k=0 and per-k step, then rotate.
            let base = dmul(
                ddiv(core::f64::consts::PI, usize_f64(n)),
                dsub(
                    dadd(usize_f64(idx.saturating_add(j)), usize_f64(n)),
                    59.5,
                ),
            );
            let (sv, cv) = sin_cos_f64(dmul(base, 0.5));
            s[j] = sv;
            c[j] = cv;
            let (ssv, csv) = sin_cos_f64(base);
            ss[j] = ssv;
            cs[j] = csv;
        }
        for k in 0..bins {
            let x = finite_clamp(freq.get(offset.saturating_add(k.saturating_mul(stride))).copied().unwrap_or(0.0), 1.0e12) as f64;
            if x != 0.0 {
                for j in 0..16 {
                    acc[j] = dadd(acc[j], dmul(x, c[j]));
                }
            }
            // Rotate each (c, s) by its step for k+1.
            for j in 0..16 {
                let nc = dsub(dmul(c[j], cs[j]), dmul(s[j], ss[j]));
                s[j] = dadd(dmul(s[j], cs[j]), dmul(c[j], ss[j]));
                c[j] = nc;
            }
        }
        for j in 0..16 {
            out[idx + j] = finite_clamp(f64_to_f32_big(dmul(dmul(acc[j], scale), window_at(&win, n, idx + j))), 1.0e12);
        }
        idx = idx.saturating_add(16);
    }
    while idx < total {
        let base = dmul(
            ddiv(core::f64::consts::PI, usize_f64(n)),
            dsub(dadd(usize_f64(idx), usize_f64(n)), 59.5),
        );
        let (mut s, mut c) = sin_cos_f64(dmul(base, 0.5));
        let (ss, cs) = sin_cos_f64(base);
        let mut acc = 0.0f64;
        for k in 0..bins {
            let x = finite_clamp(freq.get(offset.saturating_add(k.saturating_mul(stride))).copied().unwrap_or(0.0), 1.0e12) as f64;
            if x != 0.0 {
                acc = dadd(acc, dmul(x, c));
            }
            let nc = dsub(dmul(c, cs), dmul(s, ss));
            s = dadd(dmul(s, cs), dmul(c, ss));
            c = nc;
        }
        out[idx] = finite_clamp(f64_to_f32_big(dmul(dmul(acc, scale), window_at(&win, n, idx))), 1.0e12);
        idx = idx.saturating_add(1);
    }
}

/// FFT form of `imdct_block_direct` (slice 17),
/// same input/output contract. Derivation: with
/// M = 2n, the kernel angle splits as
/// pi/n*(m+n-59.5)*(k+0.5)
///   = 2 pi m k/M + pi k (M-119)/M
///     + pi (2m+M-119)/(2M),
/// so pre-twiddling coefficient k by
/// exp(i pi k (M-119)/M), zero-padding to M,
/// running the +sign DFT of size M (240/480/960/
/// 1920 for the four CELT block sizes, all
/// 2^a*3*5) and taking the real part after the
/// post-twiddle exp(i pi (2m+M-119)/(2M)) gives
/// exactly the direct sum, up to f32 FFT rounding.
/// Every output index m < n+OVERLAP <= M, so one
/// DFT covers the whole windowed segment. `plan`
/// must be for size 2n; `data`/`scratch` are
/// caller-owned buffers of at least 2n samples so
/// the hot path allocates nothing per block.
#[allow(clippy::too_many_arguments)]
fn imdct_block_fft(
    freq: &[f32],
    offset: usize,
    stride: usize,
    n: usize,
    out: &mut [f32],
    _plan: &FftPlan,
    data: &mut [C32],
    scratch: &mut [C32],
    win: &[f32; OVERLAP],
) {
    // Round 36: guard crafted geometry instead of
    // debug_assert-only (plan/buffer mismatch and
    // n < 120 panicked / underflowed).
    if n < OVERLAP || n > 960 || _plan.size() != 2 * n
        || out.len() < n + OVERLAP || data.len() < 2 * n || scratch.len() < 2 * n
    {
        for j in 0..out.len().min(1080) {
            out[j] = 0.0;
        }
        return;
    }
    let offset = offset.min(1048576);
    let stride = stride.min(1048576);
    // Round 36 attempt 3: rebuild the plan per call
    // so FftPlan::new's ensures discharge twiddle /
    // fft_plus requires (a cached plan's twiddle
    // length is unobservable; values identical,
    // twiddle table rebuilt per block -- vorbis
    // precedent, cost noted in the round report).
    let plan = FftPlan::new(2 * n);
    let plan = &plan;
    let m = 2 * n;
    // Pre-twiddle index step 2*(M-119) modulo 4M.
    let step = 2 * (m - 119);
    let mut idx = 0usize;
    for k in 0..n {
        let x = finite_clamp(freq.get(offset.saturating_add(k.saturating_mul(stride))).copied().unwrap_or(0.0), 1.0e12);
        let w = plan.twiddle(idx);
        data[k] = (fmul(x, w.0), fmul(x, w.1));
        idx = idx.saturating_add(step);
        if idx >= 4 * m {
            idx %= 4 * m;
        }
    }
    for d in n..m {
        data[d] = (0.0, 0.0);
    }
    fft_plus(plan, &mut data[..m], &mut scratch[..m]);
    let scale = IMDCT_SCALE as f32;
    for i in 0..n + OVERLAP {
        let w = plan.twiddle(2 * i + m - 119);
        let re = fsub(fmul(data[i].0, w.0), fmul(data[i].1, w.1));
        let window = if i < OVERLAP {
            win[i]
        } else if i < n {
            1.0
        } else {
            win[n + OVERLAP - 1 - i]
        };
        out[i] = finite_clamp(fmul(fmul(finite_clamp(re, 1.0e16), scale), finite_clamp(window, 1.0)), 1.0e12);
    }
}

/// Inverse MDCT of one block, FFT form for the
/// four CELT block sizes (120/240/480/960 — the
/// FFT wins at every one of them with a cached
/// plan; see the slice-17 numbers in TODO.md) and
/// the direct form for anything else. This entry
/// point builds a plan per call, so it is for
/// tests and one-off use; `CeltSynth` calls
/// `imdct_block_fft` with cached plans instead.
pub fn imdct_block(
    freq: &[f32],
    offset: usize,
    stride: usize,
    n: usize,
    out: &mut [f32],
) {
    if matches!(n, 120 | 240 | 480 | 960) {
        let plan = FftPlan::new(2 * n);
        let mut data = alloc::vec![(0.0f32, 0.0f32); 2 * n];
        let mut scratch = alloc::vec![(0.0f32, 0.0f32); 2 * n];
        let mut win = [0.0f32; OVERLAP];
        for i in 0..OVERLAP {
            win[i] = window_rise(i);
        }
        imdct_block_fft(
            freq, offset, stride, n, out, &plan, &mut data, &mut scratch, &win,
        );
    } else {
        imdct_block_direct(freq, offset, stride, n, out);
    }
}

// ---------- stateful synthesis ----------

#[derive(Debug, Clone, Copy)]
struct PfParams {
    period: usize,
    gain: f32,
    tapset: usize,
}

impl PfParams {
    const OFF: PfParams = PfParams {
        period: 15,
        gain: 0.0,
        tapset: 0,
    };
    fn from_postfilter(pf: Option<Postfilter>) -> PfParams {
        match pf {
            Some(p) => PfParams {
                // Round 36: clamp crafted post-filter
                // (pitch past the history underflowed
                // the comb filter; NaN/inf gain gave
                // non-finite PCM).
                period: (p.pitch as usize).clamp(15, 1022),
                gain: finite_clamp(p.gain, 0.75).max(0.0),
                tapset: p.tapset.min(2),
            },
            None => PfParams::OFF,
        }
    }
}

/// Synthesis state carried across frames: overlap
/// tails, post-filter history/parameters, de-emphasis
/// memory, and the anti-collapse previous energies.
#[derive(Debug, Clone)]
pub struct CeltSynth {
    tail: [[f32; OVERLAP]; 2],
    pf_hist: [[f32; PF_HISTORY]; 2],
    pf_old: PfParams,
    pf_cur: PfParams,
    deemph_mem: [f32; 2],
    pub prev_log_e: [[f32; NB_EBANDS]; 2],
    pub prev2_log_e: [[f32; NB_EBANDS]; 2],
    /// Slice 17: cached FFT plans for block sizes
    /// 120/240/480/960 (DFT 240/480/960/1920),
    /// built lazily so a stream only pays for the
    /// sizes it uses, plus reusable FFT buffers
    /// (sized for the largest DFT) and the tabulated
    /// window rise (previously recomputed per block).
    plans: [Option<FftPlan>; 4],
    fft_data: alloc::vec::Vec<C32>,
    fft_scratch: alloc::vec::Vec<C32>,
    win: [f32; OVERLAP],
}

impl Default for CeltSynth {
    fn default() -> Self {
        Self::new()
    }
}

impl CeltSynth {
    pub fn new() -> Self {
        let mut win = [0.0f32; OVERLAP];
        for i in 0..OVERLAP {
            win[i] = window_rise(i);
        }
        CeltSynth {
            tail: [[0.0; OVERLAP]; 2],
            pf_hist: [[0.0; PF_HISTORY]; 2],
            pf_old: PfParams::OFF,
            pf_cur: PfParams::OFF,
            deemph_mem: [0.0; 2],
            prev_log_e: [[-28.0; NB_EBANDS]; 2],
            prev2_log_e: [[-28.0; NB_EBANDS]; 2],
            plans: [None, None, None, None],
            fft_data: alloc::vec![(0.0, 0.0); 2 * MAX_FRAME_SAMPLES],
            fft_scratch: alloc::vec![(0.0, 0.0); 2 * MAX_FRAME_SAMPLES],
            win,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// PLC (slice 13): decay the anti-collapse
    /// band energies by 0.5 (log2 energy) per
    /// concealed call toward the -28 silence
    /// floor, so the next real frame's
    /// anti-collapse fill starts from a faded
    /// envelope. The overlap tail / post-filter /
    /// de-emphasis state is deliberately left
    /// alone: measured on the host test, injecting
    /// concealed PCM there double-counts energy
    /// into the next frame's head (post-PLC
    /// correlation 0.47-0.68) where leaving it
    /// gives 0.999; the reference decoder's PLC
    /// regenerates a true IMDCT tail, which a PCM
    /// approximation does not reproduce.
    pub fn note_concealed(&mut self, pcm: &[f32], channels: usize) {
        // Decay scales with concealed duration
        // (slice 16): 0.5 per 20 ms, as before for
        // the usual 960-sample concealment.
        let frames = (pcm.len() / channels.clamp(1, 2)).min(61440);
        let decay = 0.5 * (frames as f32 / 960.0);
        self.prev2_log_e = self.prev_log_e;
        for c in 0..2 {
            for i in 0..NB_EBANDS {
                self.prev_log_e[c][i] =
                    (finite_clamp(self.prev_log_e[c][i], 1024.0) - decay).max(-28.0);
                self.prev2_log_e[c][i] = finite_clamp(self.prev2_log_e[c][i], 1024.0);
            }
        }
    }

    /// One comb-filter segment over `work[PF_HISTORY..]`
    /// (history in front), transitioning old -> new
    /// over the first OVERLAP samples with the squared
    /// window. In place: past samples read are already
    /// filtered, as in the reference.
    fn comb_segment(work: &mut [f32], len: usize, old: PfParams, new: PfParams) {
        // Round 36: clamp crafted segment / parameters
        // and finite-clamp the work buffer.
        let len = len.min(work.len().saturating_sub(PF_HISTORY));
        if work.len() < PF_HISTORY {
            return;
        }
        for j in 0..work.len() {
            work[j] = finite_clamp(work[j], 1.0e12);
        }
        let old = PfParams {
            period: old.period.clamp(15, 1022),
            gain: finite_clamp(old.gain, 0.75).max(0.0),
            tapset: old.tapset.min(2),
        };
        let new = PfParams {
            period: new.period.clamp(15, 1022),
            gain: finite_clamp(new.gain, 0.75).max(0.0),
            tapset: new.tapset.min(2),
        };
        if old.gain == 0.0 && new.gain == 0.0 {
            return;
        }
        let g0 = PF_TAPS[old.tapset];
        let g1 = PF_TAPS[new.tapset];
        for i in 0..len {
            let f = if i < OVERLAP {
                let w = window_rise(i);
                fmul(w, w)
            } else {
                1.0
            };
            let at = PF_HISTORY + i;
            let mut acc = work[at];
            if f < 1.0 && old.gain != 0.0 {
                let t = old.period;
                acc = fadd(
                    acc,
                    fmul(
                        fmul(fsub(1.0, f), old.gain),
                        fadd(
                            fadd(
                                fmul(g0[0], work[at - t]),
                                fmul(g0[1], fadd(work[at - t - 1], work[at - t + 1])),
                            ),
                            fmul(g0[2], fadd(work[at - t - 2], work[at - t + 2])),
                        ),
                    ),
                );
            }
            if new.gain != 0.0 {
                let t = new.period;
                acc = fadd(
                    acc,
                    fmul(
                        fmul(f, new.gain),
                        fadd(
                            fadd(
                                fmul(g1[0], work[at - t]),
                                fmul(g1[1], fadd(work[at - t - 1], work[at - t + 1])),
                            ),
                            fmul(g1[2], fadd(work[at - t - 2], work[at - t + 2])),
                        ),
                    ),
                );
            }
            work[at] = finite_clamp(acc, 1.0e12);
        }
    }

    /// Synthesise one frame's PCM from its finalised
    /// energies and (anti-collapse-filled) shapes.
    /// `out[c][..samples]` is filled; samples =
    /// 120 << lm. Also updates the anti-collapse
    /// previous-energy state from `energy_rel`.
    #[allow(clippy::too_many_arguments)]
    pub fn synthesise(
        &mut self,
        coarse: &CeltCoarseFrame,
        shape: &CeltShape,
        energy_rel: &[[f32; NB_EBANDS]; 2],
        out: &mut [[f32; MAX_FRAME_SAMPLES]; 2],
    ) -> usize {
        // Round 36: clamp crafted coarse fields / state
        // (lm >= 4, channels >= 3 panicked; NaN shape /
        // energies / post-filter gave non-finite PCM).
        // Identity on decoded frames.
        let lm = coarse.lm.min(3);
        let samples = 120usize << lm;
        let channels = coarse.channels.clamp(1, 2);
        let blocks = if coarse.transient { 1usize << lm } else { 1 };
        let block_n = samples / blocks;
        let new_pf = PfParams::from_postfilter(coarse.postfilter);
        for c in 0..channels {
            let mut freq = [0.0f32; MAX_FRAME_SAMPLES];
            denormalise(
                shape,
                c,
                coarse.start,
                coarse.end,
                lm,
                coarse.silence,
                energy_rel,
                &mut freq[..samples],
            );
            // Overlap-add block by block; the tail
            // carries across short blocks and frames.
            let mut pcm = [0.0f32; MAX_FRAME_SAMPLES];
            for b in 0..blocks {
                let mut seg = [0.0f32; MAX_FRAME_SAMPLES + OVERLAP];
                // Short-block coefficients interleave:
                // block b owns bins b, b+blocks, ...
                // (blocks == 1 is the b=0, stride=1 case).
                let plan_idx = match block_n {
                    120 => Some(0),
                    240 => Some(1),
                    480 => Some(2),
                    960 => Some(3),
                    _ => None,
                };
                match plan_idx {
                    Some(pi) => {
                        if self.plans[pi].is_none() {
                            self.plans[pi] = Some(FftPlan::new(2 * block_n));
                        }
                        match self.plans[pi].as_ref() {
                            Some(plan) => imdct_block_fft(
                                &freq[..samples],
                                b,
                                blocks,
                                block_n,
                                &mut seg,
                                plan,
                                &mut self.fft_data,
                                &mut self.fft_scratch,
                                &self.win,
                            ),
                            None => imdct_block_direct(
                                &freq[..samples],
                                b,
                                blocks,
                                block_n,
                                &mut seg,
                            ),
                        }
                    }
                    None => {
                        imdct_block_direct(&freq[..samples], b, blocks, block_n, &mut seg)
                    }
                }
                for i in 0..OVERLAP.min(block_n) {
                    pcm[b * block_n + i] = finite_clamp(
                        fadd(
                            finite_clamp(self.tail[c][i], 1.0e12),
                            finite_clamp(seg[i], 1.0e12),
                        ),
                        1.0e12,
                    );
                }
                for i in OVERLAP..block_n {
                    pcm[b * block_n + i] = finite_clamp(seg[i], 1.0e12);
                }
                self.tail[c].copy_from_slice(&seg[block_n..block_n + OVERLAP]);
            }
            // Post-filter over history + frame, with
            // the reference parameter lag: first 120
            // samples old -> current, the rest current
            // -> this frame's decoded parameters.
            let mut work = [0.0f32; PF_HISTORY + MAX_FRAME_SAMPLES];
            work[..PF_HISTORY].copy_from_slice(&self.pf_hist[c]);
            work[PF_HISTORY..PF_HISTORY + samples].copy_from_slice(&pcm[..samples]);
            Self::comb_segment(&mut work, OVERLAP.min(samples), self.pf_old, self.pf_cur);
            if lm != 0 {
                // Second segment starts at sample 120;
                // shift the window so its history is in
                // front of it.
                let mut work2 = [0.0f32; PF_HISTORY + MAX_FRAME_SAMPLES];
                // History for segment 2 is the last
                // PF_HISTORY samples before sample 120.
                work2[..PF_HISTORY]
                    .copy_from_slice(&work[OVERLAP..OVERLAP + PF_HISTORY]);
                work2[PF_HISTORY..PF_HISTORY + samples - OVERLAP]
                    .copy_from_slice(&work[PF_HISTORY + OVERLAP..PF_HISTORY + samples]);
                Self::comb_segment(
                    &mut work2,
                    samples - OVERLAP,
                    self.pf_cur,
                    new_pf,
                );
                work[PF_HISTORY + OVERLAP..PF_HISTORY + samples]
                    .copy_from_slice(&work2[PF_HISTORY..PF_HISTORY + samples - OVERLAP]);
            }
            // Keep the last PF_HISTORY filtered samples
            // as history for the next frame.
            let end = PF_HISTORY + samples;
            self.pf_hist[c].copy_from_slice(&work[end - PF_HISTORY..end]);
            // De-emphasis.
            let mut mem = finite_clamp(self.deemph_mem[c], 1.0e12);
            for i in 0..samples {
                let y = finite_clamp(
                    fadd(
                        finite_clamp(work[PF_HISTORY + i], 1.0e12),
                        fmul(DEEMPH, mem),
                    ),
                    1.0e12,
                );
                mem = y;
                out[c][i] = y;
            }
            self.deemph_mem[c] = mem;
        }
        if channels == 1 {
            out[1] = out[0];
            self.tail[1] = self.tail[0];
            self.pf_hist[1] = self.pf_hist[0];
            self.deemph_mem[1] = self.deemph_mem[0];
        }
        // Post-filter parameter state advance (see
        // comb segment lag above).
        self.pf_old = self.pf_cur;
        self.pf_cur = new_pf;
        if lm != 0 {
            self.pf_old = self.pf_cur;
        }
        // Anti-collapse previous energies: only
        // non-transient frames shift the pair; a
        // transient frame lowers prev1 elementwise.
        if !coarse.transient {
            self.prev2_log_e = self.prev_log_e;
            self.prev_log_e = *energy_rel;
        } else {
            for c in 0..2 {
                for i in 0..NB_EBANDS {
                    self.prev_log_e[c][i] = finite_clamp(self.prev_log_e[c][i], 1024.0)
                        .min(finite_clamp(energy_rel[c][i], 1024.0));
                }
            }
        }
        for c in 0..2 {
            for i in 0..NB_EBANDS {
                self.prev_log_e[c][i] = finite_clamp(self.prev_log_e[c][i], 1024.0);
                self.prev2_log_e[c][i] = finite_clamp(self.prev2_log_e[c][i], 1024.0);
            }
        }
        samples
    }
}

/// One decoded CELT frame's PCM.
#[derive(Debug, Clone)]
pub struct CeltPcmFrame {
    /// Planar samples at 48 kHz; `..samples` valid
    /// per channel, channel 1 copies channel 0 for
    /// mono.
    pub pcm: [[f32; MAX_FRAME_SAMPLES]; 2],
    pub samples: usize,
    pub channels: usize,
    pub transient: bool,
    pub silence: bool,
    pub anti_collapse_on: bool,
    /// Coefficients filled by anti-collapse.
    pub anti_collapse_filled: usize,
    /// Finalisation bits consumed.
    pub finalise_bits: i32,
    /// Range-decoder usage at frame end.
    pub tell: i32,
    pub error: bool,
}

/// Stateful CELT-only Opus decoder to PCM: packet
/// framing (opus.rs) + the slice 3-6 entropy chain +
/// slice 7 synthesis, one stream. SILK-only and
/// hybrid packets error by name and produce nothing
/// (use `opus_hybrid::OpusPcmDecoder` for those);
/// the caller decides whether that is fatal or a gap.
#[derive(Debug, Clone)]
pub struct CeltPcmDecoder {
    energy: CeltEnergyDecoder,
    synth: CeltSynth,
}

impl Default for CeltPcmDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl CeltPcmDecoder {
    pub fn new() -> Self {
        CeltPcmDecoder {
            energy: CeltEnergyDecoder::new(),
            synth: CeltSynth::new(),
        }
    }

    pub fn reset(&mut self) {
        self.energy.reset();
        self.synth.reset();
    }

    /// Decode one frame (from `PacketInfo::frame_bytes`).
    pub fn decode_frame(
        &mut self,
        info: &PacketInfo,
        frame: &[u8],
    ) -> Result<CeltPcmFrame, &'static str> {
        self.energy
            .decode_frame_pcm(info, frame, &mut self.synth)
    }

    /// Decode a whole packet, appending interleaved
    /// f32 PCM to `out` (channels as signalled by the
    /// TOC stereo flag). Returns samples per channel
    /// appended. On a SILK/hybrid packet nothing is
    /// appended and the mode is named in the error.
    pub fn decode_packet(
        &mut self,
        packet: &[u8],
        out: &mut alloc::vec::Vec<f32>,
    ) -> Result<usize, &'static str> {
        let info = super::opus::parse_packet(packet)?;
        match info.mode {
            Mode::CeltOnly => {}
            Mode::SilkOnly => {
                return Err("opus: SILK-only packet, use OpusPcmDecoder")
            }
            Mode::Hybrid => {
                return Err("opus: hybrid packet, use OpusPcmDecoder")
            }
        }
        let mut total = 0usize;
        for i in 0..info.frame_count {
            let frame = info.frame_bytes(packet, i);
            // Copy the frame bytes out from under the
            // borrow of `packet` is unnecessary: decode
            // reads them before returning.
            let decoded = self.decode_frame(&info, frame)?;
            let samples = clamp_usize(decoded.samples, 0, 960);
            let channels = clamp_usize(decoded.channels, 0, 2);
            for s in 0..samples {
                for c in 0..channels {
                    out.push(decoded.pcm[c][s]);
                }
            }
            total = total.saturating_add(samples);
        }
        Ok(total)
    }
}
