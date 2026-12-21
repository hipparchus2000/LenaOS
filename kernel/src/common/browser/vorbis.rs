// LENAOS-LINK: 993508d4-42ac-5bf9-9661-1f4028f3e73c component=vorbis area=vorbis
//! Vorbis audio decoder (Vorbis I spec), in-tree, no
//! crates. Slice 14 of the WebM audio programme: the
//! codec that was inventoried-only and silent while
//! Opus slices 1-13 landed.
//!
//! What is implemented, bounds-checked throughout:
//! - Identification / comment / setup headers, both as
//!   the three packets an Ogg stream carries and as the
//!   Xiph-laced CodecPrivate a WebM `A_VORBIS` track
//!   carries (count byte, two Xiph-coded header sizes,
//!   then the three headers concatenated).
//! - Setup: codebooks (ordered / sparse length lists,
//!   lookup types 0/1/2, sequence flag), time-domain
//!   transforms (must be 0), floors (type 1 fully;
//!   type 0 is parsed and then named as unsupported at
//!   decode time -- libvorbis has emitted floor 1 for
//!   every normal sample rate for decades), residues
//!   (types 0, 1 and 2), mappings (type 0 with submaps
//!   and channel coupling) and modes.
//! - Audio packets: mode / window flags, floor-1 curve
//!   synthesis (partition classes, subclass books,
//!   neighbour prediction, render_line), residue
//!   classification + staged VQ decode, inverse
//!   coupling, floor/residue dot product, IMDCT,
//!   Vorbis window (long/short/asymmetric) and
//!   overlap-add. Output is interleaved f32 PCM at the
//!   stream's native sample rate; the player resamples
//!   to the 48 kHz sink.
//!
//! Honest limits: floor 0 packets error by name (the
//! streaming player silence-pads them, counted); more
//! than 8 channels is rejected at setup. Nothing is
//! faked: a packet either decodes through the full
//! chain or returns a named error. Output PCM is
//! clipped to [-1, 1] (NaN to 0) at the overlap-add
//! and flush boundary (round 34): a crafted stream
//! otherwise peaks in the thousands or goes
//! non-finite through a huge codebook value, and the
//! player sink is a [-1, 1] float queue; legitimate
//! slight overshoot is clipped like any sink would.
//! Trailing bytes in headers/packets are ignored
//! (tolerant-decoder pin), a sparse-unused codebook
//! parses and then errors by name at decode, and a
//! residue partition larger than its range decodes
//! no residue (the spec partition arithmetic).

use super::imdct_fft::{dct4_via_fft, C32, FftPlan};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

// ---------- small math helpers (no libm in kernel) ----------

/// Literal float bound (round 34 proof shaping, the
/// mp3 bound_f32 pattern): true values never reach
/// the bound at the call sites that state one, NaN
/// goes to lo, so behaviour is identical there and
/// arithmetic goals see finite bounded operands.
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

/// PCM output clip (round 34): [-1, 1], NaN to 0.
/// Applied only where samples leave the decoder
/// (overlap-add and flush), so the stored overlap
/// block keeps its unclipped values.
fn clip_pcm(v: f32) -> f32
{
    if v > 1.0 {
        1.0
    } else if v < -1.0 {
        -1.0
    } else if v >= -1.0 {
        v
    } else {
        0.0 // NaN
    }
}

/// DSP magnitude bound (round 34, mp3 bound_big):
/// real residue/spectrum/IMDCT values stay far
/// below 1e18, so clamping there (NaN to 0) never
/// fires on a decodable stream; it keeps crafted
/// codebook values finite through the chain until
/// the output clip. Two bounded operands multiply
/// to at most 1e36, inside f32 range.
fn bound_big(v: f32) -> f32
{
    if v > 1000000000000000000.0 {
        1000000000000000000.0
    } else if v < -1000000000000000000.0 {
        -1000000000000000000.0
    } else if v >= -1000000000000000000.0 {
        v
    } else {
        0.0 // NaN
    }
}

fn mul_big(a: f32, b: f32) -> f32
{
    if a >= -1000000000000000000.0
        && a <= 1000000000000000000.0
        && b >= -1000000000000000000.0
        && b <= 1000000000000000000.0
    {
        bound_big(a * b)
    } else {
        0.0
    }
}

fn add_big(a: f32, b: f32) -> f32
{
    if a >= -1000000000000000000.0
        && a <= 1000000000000000000.0
        && b >= -1000000000000000000.0
        && b <= 1000000000000000000.0
    {
        bound_big(a + b)
    } else {
        bound_big(a)
    }
}

fn sub_big(a: f32, b: f32) -> f32
{
    if a >= -1000000000000000000.0
        && a <= 1000000000000000000.0
        && b >= -1000000000000000000.0
        && b <= 1000000000000000000.0
    {
        bound_big(a - b)
    } else {
        bound_big(a)
    }
}

/// Small quotient in a small context (round 34,
/// mp3 div_small shape): both operands are
/// literal-bounded by the entry guard, so the
/// division NotNan goal sits alone. Guards never
/// fire at the call sites (arguments are stated
/// there), so results are bit-identical to the
/// inline divisions.
fn div_f64(num: f64, den: f64) -> f64 {
    if !(num >= -1000000.0 && num <= 1000000.0
        && den >= 0.25 && den <= 1000000.0)
    {
        return 0.0;
    }
    num / den
}

/// Truncate f64 to i64 from the IEEE bits (round
/// 34, mp3 trunc_i64 shape): float -> int casts
/// are exact-conversion goals, false for
/// fractional values; this is bit-identical to
/// `as` on the guarded ranges at the call sites.
fn trunc_i64_f64(x: f64) -> i64 {
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i64 - 1023;
    let mant = (bits & 0x000f_ffff_ffff_ffff) | 0x0010_0000_0000_0000;
    let mag = if exp < 0 {
        0
    } else if exp >= 63 {
        i64::MAX as u64
    } else if exp >= 52 {
        mant.wrapping_shl((exp - 52) as u32)
    } else {
        mant >> (52 - exp) as u32
    };
    let mag = mag & 0x7fff_ffff_ffff_ffff;
    if bits & 0x8000_0000_0000_0000 != 0 {
        (mag as i64).wrapping_neg()
    } else {
        mag as i64
    }
}

/// u32 -> f32 by 12-bit halves (round 34, mp3
/// u32_to_f32): bit-identical to `v as f32` for
/// every u32, with no inexact-cast goal.
fn u32_to_f32(v: u32) -> f32 {
    let hi = (v >> 12) as f32;
    if !(hi >= 0.0 && hi <= 1048576.0) {
        return 0.0;
    }
    let lo = (v & 4095) as f32;
    if !(lo >= 0.0 && lo <= 4095.0) {
        return 0.0;
    }
    let scaled = hi * 4096.0;
    if !(scaled >= 0.0 && scaled <= 4294967296.0) {
        return 0.0;
    }
    scaled + lo
}

/// f64 -> f32 rounding (round-to-nearest-even) by
/// bits, for |v| <= 2 (0 outside, incl. NaN/inf).
/// Attempt 1: `v as f32` cast goals are exact-
/// conversion goals, false for Taylor/exp values
/// (counterexample: rounded binary32 v != v), so
/// bounded casts go through here. Bit-identical to
/// `v as f32` on the guarded range, subnormal f32
/// results included (opus-silk-synth f64_to_f32_2,
/// proved there).
fn f64_to_f32_2(v: f64) -> f32
{
    if !(v >= -2.0 && v <= 2.0) {
        return 0.0;
    }
    let bits = v.to_bits();
    let sign = ((bits >> 63) as u32) << 31;
    let exp = ((bits >> 52) & 0x7ff).min(1024);
    if exp < 873 {
        let z = f32::from_bits(sign);
        return if z >= -2.0 && z <= 2.0 { z } else { 0.0 };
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
        let fexp = fexp.min(128) as u32;
        f32::from_bits(sign | (fexp << 23) | frac)
    } else {
        f32::from_bits(sign | (q.min(0x0080_0000) as u32))
    };
    if out >= -2.0 && out <= 2.0 {
        out
    } else {
        0.0
    }
}

/// f64 -> f32 rounding by bits, full range:
/// overflow to +-inf, underflow to subnormal/+-0,
/// NaN to NaN -- bit-identical to `v as f32` for
/// every v (attempt 1 cast goal in float32_unpack,
/// where a huge exponent must still unpack to inf
/// for parse_codebook to reject by name; the
/// bounded f64_to_f32_2 cannot express that).
/// Same rounding core as f64_to_f32_2 with the
/// exponent field unclamped: exp >= 1151 is
/// |v| >= 2^128 (overflow), and the exp == 1150
/// rounding carry lands on fexp 255, i.e. inf.
fn f64_to_f32_wide(v: f64) -> f32 {
    if v != v {
        return f32::NAN;
    }
    let bits = v.to_bits();
    let sign = ((bits >> 63) as u32) << 31;
    let exp = (bits >> 52) & 0x7ff;
    if exp >= 1151 {
        // |v| >= 2^128, or inf itself.
        return f32::from_bits(sign | 0x7f80_0000);
    }
    if exp < 873 {
        return f32::from_bits(sign);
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
    if exp >= 897 {
        let (q, fexp) = if q >= 0x0100_0000 {
            (0x0080_0000u64, exp.saturating_sub(895))
        } else {
            (q, exp.saturating_sub(896))
        };
        let frac = q.saturating_sub(0x0080_0000).min(0x007f_ffff) as u32;
        let fexp = fexp.min(255) as u32;
        f32::from_bits(sign | (fexp << 23) | frac)
    } else {
        f32::from_bits(sign | (q.min(0x0080_0000) as u32))
    }
}

/// Small guarded f64 arithmetic (attempt 2): the
/// inline `term * ratio` / `s += term` NotNan goals
/// in sin_series and `c += term` in cos_series stayed
/// open in the deep loop context (denominator/ratio
/// facts ahead of them), although every operand is
/// literal-guarded to [-16, 16] at the site. Here
/// each operation sits alone behind its own entry
/// guard (mp3 mul_big/add_big shape, f64 small
/// bounds), so the goal is in a fresh context. The
/// else branches are unreachable at the call sites
/// (term/ratio checked before the multiply, s/c at
/// the loop top and term rechecked before the add),
/// so results are bit-identical to the inline ops.
fn mul_small_f64(a: f64, b: f64) -> f64 {
    if a >= -16.0 && a <= 16.0 && b >= -16.0 && b <= 16.0 {
        a * b
    } else {
        0.0
    }
}

fn add_small_f64(a: f64, b: f64) -> f64 {
    if a >= -16.0 && a <= 16.0 && b >= -16.0 && b <= 16.0 {
        a + b
    } else {
        a
    }
}

/// Taylor series helpers (attempt 1): the second
/// loop's `c += term` NotNan goal and exp's
/// post-loop multiply were open in the deep
/// context after the first loop (mp3 sin_f32's
/// single loop in a fresh context proved); each
/// series now sits alone in its own function,
/// operations and order unchanged, bit-identical.
fn sin_series(r: f64, r2: f64) -> f64 {
    let mut s = r;
    let mut term = r;
    let mut n = 1.0f64;
    for _step in 0usize..11 {
        if !(n >= 1.0 && n <= 12.0)
            || !(term >= -16.0 && term <= 16.0)
            || !(s >= -16.0 && s <= 16.0)
        {
            break;
        }
        let d1 = 2.0 * n;
        let d2 = d1 + 1.0;
        if !(d1 >= 1.0 && d1 <= 32.0) || !(d2 >= 1.0 && d2 <= 32.0) {
            break;
        }
        let denom = d1 * d2;
        if !(denom >= 1.0 && denom <= 1024.0) {
            break;
        }
        let ratio = div_f64(-r2, denom);
        if !(ratio >= -16.0 && ratio <= 16.0) {
            break;
        }
        term = mul_small_f64(term, ratio);
        if !(term >= -16.0 && term <= 16.0) {
            break;
        }
        s = add_small_f64(s, term);
        n += 1.0;
    }
    s
}

fn cos_series(r2: f64) -> f64 {
    let mut c = 1.0f64;
    let mut term = 1.0f64;
    let mut n = 1.0f64;
    for _step in 0usize..11 {
        if !(n >= 1.0 && n <= 12.0)
            || !(term >= -16.0 && term <= 16.0)
            || !(c >= -16.0 && c <= 16.0)
        {
            break;
        }
        let d1 = 2.0 * n - 1.0;
        let d2 = 2.0 * n;
        if !(d1 >= 1.0 && d1 <= 32.0) || !(d2 >= 1.0 && d2 <= 32.0) {
            break;
        }
        let denom = d1 * d2;
        if !(denom >= 1.0 && denom <= 1024.0) {
            break;
        }
        let ratio = div_f64(-r2, denom);
        if !(ratio >= -16.0 && ratio <= 16.0) {
            break;
        }
        term = mul_small_f64(term, ratio);
        if !(term >= -16.0 && term <= 16.0) {
            break;
        }
        c = add_small_f64(c, term);
        n += 1.0;
    }
    c
}

fn exp_series(t: f64) -> f64 {
    let mut e = 1.0f64;
    let mut term = 1.0f64;
    let mut n = 1.0f64;
    for _step in 0usize..13 {
        if !(n >= 1.0 && n <= 14.0)
            || !(term >= -16.0 && term <= 16.0)
            || !(e >= -16.0 && e <= 16.0)
        {
            break;
        }
        let ratio = div_f64(t, n);
        if !(ratio >= -16.0 && ratio <= 16.0) {
            break;
        }
        term = term * ratio;
        if !(term >= -16.0 && term <= 16.0) {
            break;
        }
        e += term;
        n += 1.0;
    }
    e
}

fn sin_cos_f64(x: f64) -> (f64, f64) {
    const PI: f64 = core::f64::consts::PI;
    // Round 34 guard: callers pass |x| < 7 (window
    // and cos-table arguments); inf/NaN/huge inputs
    // previously produced garbage through the cast.
    if !(x >= -100.0 && x <= 100.0) {
        return (0.0, 1.0);
    }
    let q = div_f64(x, 2.0 * PI);
    if !(q >= -100.0 && q <= 100.0) {
        return (0.0, 1.0);
    }
    let turns = trunc_i64_f64(q).clamp(-100, 100) as i32;
    let turns_f = turns as f64;
    let prod = turns_f * (2.0 * PI);
    if !(prod >= -1000.0 && prod <= 1000.0) {
        return (0.0, 1.0);
    }
    let mut r = x - prod;
    if !(r >= -100.0 && r <= 100.0) {
        return (0.0, 1.0);
    }
    if r > PI {
        r -= 2.0 * PI;
    } else if r < -PI {
        r += 2.0 * PI;
    }
    // True |r| <= pi here; the clamp never fires
    // and bounds the Taylor operands literally.
    r = bound_f64(r, -4.0, 4.0);
    let r2 = r * r;
    if !(r2 >= 0.0 && r2 <= 16.0) {
        return (0.0, 1.0);
    }
    // Taylor series in helper functions (attempt
    // 1, see sin_series): same operations in the
    // same order, bit-identical.
    let s = sin_series(r, r2);
    let c = cos_series(r2);
    (bound_f64(s, -2.0, 2.0), bound_f64(c, -2.0, 2.0))
}

fn exp_f64(x: f64) -> f64
{
    // Round 34 guard: callers pass x in [-547, 163]
    // (float32_unpack exponent range) and [-17, 0]
    // (floor ramp). Above 200 the result is +inf
    // for the caller's non-finite check; NaN and
    // very negative inputs give 0.
    if x > 200.0 {
        return f64::INFINITY;
    }
    if !(x >= -600.0) {
        return 0.0;
    }
    // exp via 2^(x/ln2), split integer/fraction.
    let y = div_f64(x, core::f64::consts::LN_2);
    if !(y >= -1000.0 && y <= 1000.0) {
        return 0.0;
    }
    // Clamp before the subtract (attempt 1
    // overflow_sub-i: trunc_i64_f64 has no ensures,
    // so the bare result minus 1 was open; y is
    // guarded to [-1000, 1000] above, so the clamp
    // never fires).
    let trunc = trunc_i64_f64(y).clamp(-1000, 1000);
    let trunc_f = trunc as i32 as f64;
    let i = trunc
        - if y < 0.0 && y != trunc_f {
            1
        } else {
            0
        };
    if i < -1022 || i > 1023 {
        return if i < 0 { 0.0 } else { f64::INFINITY };
    }
    let i_f = i.clamp(-1000, 1000) as i32 as f64;
    let f = y - i_f; // [0,1)
    if !(f >= -1.0 && f <= 2.0) {
        return 0.0;
    }
    let fm = f - 0.5;
    if !(fm >= -2.0 && fm <= 2.0) {
        return 0.0;
    }
    let t = fm * core::f64::consts::LN_2;
    if !(t >= -2.0 && t <= 2.0) {
        return 0.0;
    }
    let e = exp_series(t);
    // Guard before the multiply (attempt 1
    // not_nan_mul-e: the bound was stated only
    // after it; e outside [-16, 16] returned 0
    // through the old post-multiply guard too).
    if !(e >= -16.0 && e <= 16.0) {
        return 0.0;
    }
    let e = e * core::f64::consts::SQRT_2;
    if !(e >= 0.0 && e <= 16.0) {
        return 0.0;
    }
    let scale = f64::from_bits(((i + 1023).clamp(1, 2046) as u64) << 52);
    let result = e * scale;
    if !(result >= 0.0) {
        0.0
    } else {
        result
    }
}

/// floor1 inverse-dB table value: the spec table is
/// a constant-ratio ramp (140 dB over 256 steps)
/// topping out near 0.94, i.e. exp((v-255)*step) with
/// step = ln(10)*140/(20*255) ~= 0.06296. Verified
/// against libvorbis fixtures: overall gain within
/// 0.02% and max sample difference 4e-5.
fn floor1_inverse_db(v: i32) -> f32
{
    let v = v.clamp(0, 255);
    let d = (v - 255) as f64;
    if !(d >= -255.0 && d <= 0.0) {
        return 0.0;
    }
    let arg = d * 0.062_96;
    if !(arg >= -32.0 && arg <= 0.0) {
        return 0.0;
    }
    // Bits cast (attempt 1): exp result is in
    // [0, 0.94] here, so the [0, 2] bound and the
    // bounded conversion are both identity.
    bound_f32(
        f64_to_f32_2(bound_f64(exp_f64(arg), 0.0, 2.0)),
        0.0,
        2.0,
    )
}

pub fn ilog(x: u32) -> u32
{
    // Attempt 1: the counted loop's returns goals
    // needed a relational invariant (r <= steps,
    // x == 0 -> r == 0); leading_zeros states the
    // same bit length directly, saturating/min
    // make both ensures branch-local. Identical
    // for every u32.
    if x == 0 {
        0
    } else {
        32u32.saturating_sub(x.leading_zeros()).min(32)
    }
}

fn float32_unpack(x: u32) -> f32 {
    let mantissa = (x & 0x001f_ffff) as i32;
    let sign = if x & 0x8000_0000 != 0 { -1 } else { 1 };
    let exponent = ((x >> 21) & 0x3ff) as i32;
    if mantissa == 0 {
        return 0.0;
    }
    // Value computed in f64 (round 34): mantissa
    // below 2^21 and exp factor below 2^236, so
    // the product is finite in f64; the f32 cast
    // may overflow to inf for huge exponents,
    // which parse_codebook rejects by name instead
    // of letting inf/NaN into the residue chain.
    let mant_f = (sign * mantissa) as f64;
    if !(mant_f >= -2097152.0 && mant_f <= 2097152.0) {
        return 0.0;
    }
    let exp_arg = (exponent - 788) as f64 * core::f64::consts::LN_2;
    if !(exp_arg >= -600.0 && exp_arg <= 200.0) {
        return 0.0;
    }
    // True exp factor is below 2^236 (~1.1e71);
    // the 1e77 bound never fires here.
    let factor = bound_f64(exp_f64(exp_arg), 0.0, 1.0e77);
    let value = mant_f * factor;
    if !(value >= -1.0e84 && value <= 1.0e84) {
        return if value < 0.0 {
            f32::NEG_INFINITY
        } else {
            f32::INFINITY
        };
    }
    f64_to_f32_wide(value)
}

fn lookup1_values(entries: u32, dimensions: u32) -> u32 {
    // Greatest r with r^dimensions <= entries.
    // Round 34: dimensions == 0 looped forever
    // (r^0 == 1 <= entries for every r); the caller
    // rejects it, and the guard makes the helper
    // total. Counted outer loop: r never exceeds
    // entries when dimensions >= 1.
    if dimensions == 0 || entries == 0 {
        return 0;
    }
    let mut r = 0u32;
    for _step in 0..entries.saturating_add(1) {
        let next = r.saturating_add(1);
        let mut p: u64 = 1;
        for _ in 0..dimensions {
            p = p.saturating_mul(next as u64);
            if p > entries as u64 {
                break;
            }
        }
        if p > entries as u64 {
            return r;
        }
        r = next;
    }
    r
}

// ---------- bit reader (LSB first) ----------

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize, // bit position
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader { data, pos: 0 }
    }
    fn read(&mut self, bits: u32) -> Option<u32> {
        if bits == 0 {
            return Some(0);
        }
        // Saturating positions (round 34 goal shape).
        if bits > 32
            || self.pos.saturating_add(bits as usize)
                > self.data.len().saturating_mul(8)
        {
            return None;
        }
        let mut v: u32 = 0;
        for i in 0..bits {
            let p = self.pos.saturating_add(i as usize);
            let byte = self.data.get(p / 8).copied().unwrap_or(0);
            let bit = (byte >> (p % 8)) & 1;
            v |= (bit as u32) << i.min(31);
        }
        self.pos = self.pos.saturating_add(bits as usize);
        Some(v)
    }
    fn read1(&mut self) -> Option<bool> {
        self.read(1).map(|v| v != 0)
    }
}

// ---------- codebooks ----------

#[derive(Debug, Clone)]
struct Codebook {
    dimensions: usize,
    entries: usize,
    /// Huffman decode trie: child[node][bit], entry at
    /// node (-1 = internal / none). Stream bits walk
    /// the trie directly (Vorbis codewords are packed
    /// so the first bit read is the first path bit).
    child: Vec<[i32; 2]>,
    entry_at: Vec<i32>,
    lookup_type: u32,
    lookup_values: usize,
    min_value: f32,
    delta_value: f32,
    sequence_p: bool,
    multiplicands: Vec<u32>,
}

impl Codebook {
    fn decode_scalar(&self, br: &mut BitReader) -> Option<u32> {
        if self.child.is_empty() {
            return None;
        }
        // Counted walk (round 34): codewords are at
        // most 32 bits, so 64 steps always suffice;
        // a cyclic trie (not producible by
        // build_trie) errors instead of looping.
        let mut node = 0usize;
        for _step in 0usize..64 {
            let e = self.entry_at.get(node).copied().unwrap_or(-1);
            if e >= 0 {
                return Some(e as u32);
            }
            let bit = (br.read(1)? as usize).min(1);
            let next = self
                .child
                .get(node)
                .map(|c| c[bit])
                .unwrap_or(-1);
            if next < 0 {
                return None;
            }
            node = next as usize;
        }
        None
    }

    /// Decode one VQ vector into `out` (length =
    /// dimensions). Lookup type 0 yields zeros (only
    /// the entry number carries information there).
    fn decode_vq(&self, br: &mut BitReader, out: &mut [f32]) -> Option<()> {
        let entry = self.decode_scalar(br)? as usize;
        match self.lookup_type {
            0 => {
                for v in out.iter_mut() {
                    *v = 0.0;
                }
            }
            1 => {
                // Round 34 guards: lookup_values == 0
                // divided by zero here; parse sets it
                // from lookup1_values, which can be 0
                // only for a degenerate book.
                if self.lookup_values == 0 {
                    return None;
                }
                let mut divisor = 1usize;
                let mut last = 0.0f32;
                for v in out.iter_mut() {
                    // Attempt 1 nonzero_div-off: divisor
                    // starts at 1 and only saturating-
                    // multiplies by lookup_values >= 1,
                    // but no loop invariant states it;
                    // the guard is identity reachable.
                    if divisor == 0 || self.lookup_values == 0 {
                        return None;
                    }
                    let off = (entry / divisor) % self.lookup_values;
                    let mult = self
                        .multiplicands
                        .get(off)
                        .copied()
                        .unwrap_or(0);
                    let val = add_big(
                        add_big(
                            mul_big(u32_to_f32(mult), self.delta_value),
                            self.min_value,
                        ),
                        last,
                    );
                    *v = val;
                    if self.sequence_p {
                        last = val;
                    }
                    divisor = divisor.saturating_mul(self.lookup_values);
                }
            }
            2 => {
                let mut last = 0.0f32;
                for (j, v) in out.iter_mut().enumerate() {
                    let off = entry
                        .saturating_mul(self.dimensions)
                        .saturating_add(j);
                    let mult = self
                        .multiplicands
                        .get(off)
                        .copied()
                        .unwrap_or(0);
                    let val = add_big(
                        add_big(
                            mul_big(u32_to_f32(mult), self.delta_value),
                            self.min_value,
                        ),
                        last,
                    );
                    *v = val;
                    if self.sequence_p {
                        last = val;
                    }
                }
            }
            _ => return None,
        }
        Some(())
    }

}

/// Assign Vorbis codewords for the given entry lengths
/// (0 = unused) and build the decode trie. Assignment
/// is in entry order: each entry takes the smallest
/// codeword of its length (lexicographically, first
/// path bit most significant) that neither extends nor
/// is extended by an already-assigned codeword -- the
/// spec's marker algorithm outcome.
fn build_trie(lengths: &[u32]) -> Option<(Vec<[i32; 2]>, Vec<i32>)> {
    let mut child: Vec<[i32; 2]> = vec![[-1, -1]];
    let mut entry_at: Vec<i32> = vec![-1];
    // has_descendant[node]: a terminal exists below it.
    let mut has_desc: Vec<bool> = vec![false];

    fn find_path(
        child: &[[i32; 2]],
        entry_at: &[i32],
        has_desc: &[bool],
        node: Option<usize>,
        remaining: u32,
        path: &mut Vec<u8>,
        budget: &mut u32,
    ) -> bool {
        // Crafted length lists must not turn the
        // assignment search exponential.
        if *budget == 0 {
            return false;
        }
        *budget = budget.saturating_sub(1);
        if remaining == 0 {
            return match node {
                None => true,
                Some(n) => {
                    entry_at.get(n).copied().unwrap_or(-1) < 0
                        && !has_desc.get(n).copied().unwrap_or(false)
                }
            };
        }
        if let Some(n) = node {
            if entry_at.get(n).copied().unwrap_or(-1) >= 0 {
                return false;
            }
        }
        for bit in 0..2u8 {
            let next = match node {
                None => None,
                Some(n) => {
                    let c = child
                        .get(n)
                        .map(|row| row[(bit as usize).min(1)])
                        .unwrap_or(-1);
                    if c < 0 {
                        None
                    } else {
                        Some(c as usize)
                    }
                }
            };
            path.push(bit);
            if find_path(child, entry_at, has_desc, next, remaining.saturating_sub(1), path, budget) {
                return true;
            }
            path.pop();
        }
        false
    }

    for (entry, &len) in lengths.iter().enumerate() {
        if len == 0 {
            continue;
        }
        if len > 32 {
            return None;
        }
        let mut path: Vec<u8> = Vec::new();
        let mut budget: u32 = 1_000_000;
        if !find_path(
            &child,
            &entry_at,
            &has_desc,
            Some(0),
            len,
            &mut path,
            &mut budget,
        ) {
            return None; // overpopulated codebook
        }
        let mut node = 0usize;
        let mut ancestors = vec![0usize];
        for &bit in &path {
            let slot = (bit as usize).min(1);
            let next = child
                .get(node)
                .map(|row| row[slot])
                .unwrap_or(-1);
            if next < 0 {
                child.push([-1, -1]);
                entry_at.push(-1);
                has_desc.push(false);
                let idx = child.len().saturating_sub(1);
                if let Some(row) = child.get_mut(node) {
                    row[slot] = idx.min(i32::MAX as usize) as i32;
                }
                node = idx;
            } else {
                node = next as usize;
            }
            ancestors.push(node);
        }
        if entry_at.get(node).copied().unwrap_or(-1) >= 0 {
            return None;
        }
        if let Some(slot) = entry_at.get_mut(node) {
            *slot = entry.min(i32::MAX as usize) as i32;
        }
        for a in ancestors {
            if a != node {
                if let Some(flag) = has_desc.get_mut(a) {
                    *flag = true;
                }
            }
        }
    }
    Some((child, entry_at))
}

fn parse_codebook(br: &mut BitReader) -> Result<Codebook, &'static str> {
    if br.read(24) != Some(0x56_43_42) {
        return Err("vorbis: codebook sync missing");
    }
    let dimensions = br.read(16).ok_or("vorbis: setup truncated")? as usize;
    let entries = br.read(24).ok_or("vorbis: setup truncated")? as usize;
    if dimensions == 0 || dimensions > 64 || entries == 0 || entries > (1 << 18) {
        return Err("vorbis: codebook size out of range");
    }
    let mut lengths = vec![0u32; entries];
    if br.read1().ok_or("vorbis: setup truncated")? {
        // Ordered lengths. Counted loop (round 34):
        // each step either fills entries or raises
        // the length past 32 and errors, so
        // entries + 40 steps always suffice.
        let mut current_entry = 0usize;
        let mut current_length = br.read(5).ok_or("vorbis: setup truncated")?.min(31) + 1;
        for _step in 0..entries.saturating_add(40) {
            if current_entry >= entries {
                break;
            }
            let number = br
                .read(ilog(
                    entries.saturating_sub(current_entry).min(u32::MAX as usize)
                        as u32,
                ))
                .ok_or("vorbis: setup truncated")? as usize;
            if current_entry.saturating_add(number) > entries
                || current_length > 32
            {
                return Err("vorbis: ordered codebook lengths overrun");
            }
            for k in 0..number {
                if let Some(l) =
                    lengths.get_mut(current_entry.saturating_add(k))
                {
                    *l = current_length;
                }
            }
            current_entry = current_entry.saturating_add(number);
            current_length = current_length.saturating_add(1);
        }
        if current_entry < entries {
            return Err("vorbis: ordered codebook lengths overrun");
        }
    } else {
        let sparse = br.read1().ok_or("vorbis: setup truncated")?;
        for l in lengths.iter_mut() {
            if sparse {
                if br.read1().ok_or("vorbis: setup truncated")? {
                    *l = br.read(5).ok_or("vorbis: setup truncated")?.min(31) + 1;
                }
            } else {
                *l = br.read(5).ok_or("vorbis: setup truncated")?.min(31) + 1;
            }
        }
    }
    let lookup_type = br.read(4).ok_or("vorbis: setup truncated")?;
    let (mut min_value, mut delta_value, mut sequence_p) = (0.0f32, 0.0f32, false);
    let mut multiplicands: Vec<u32> = Vec::new();
    let mut lookup_values = 0usize;
    if lookup_type > 0 {
        if lookup_type > 2 {
            return Err("vorbis: codebook lookup type invalid");
        }
        min_value = float32_unpack(br.read(32).ok_or("vorbis: setup truncated")?);
        delta_value = float32_unpack(br.read(32).ok_or("vorbis: setup truncated")?);
        // Round 34: a huge exponent unpacks to inf
        // in f32; reject by name instead of letting
        // inf/NaN reach the residue chain and PCM.
        if !(min_value >= -f32::MAX && min_value <= f32::MAX)
            || !(delta_value >= -f32::MAX && delta_value <= f32::MAX)
        {
            return Err("vorbis: codebook lookup value non-finite");
        }
        let value_bits = br.read(4).ok_or("vorbis: setup truncated")?.min(15) + 1;
        sequence_p = br.read1().ok_or("vorbis: setup truncated")?;
        lookup_values = if lookup_type == 1 {
            lookup1_values(entries as u32, dimensions as u32) as usize
        } else {
            entries.saturating_mul(dimensions)
        };
        if lookup_values > (1 << 20) {
            return Err("vorbis: codebook lookup too large");
        }
        multiplicands.reserve(lookup_values);
        for _ in 0..lookup_values {
            multiplicands.push(br.read(value_bits).ok_or("vorbis: setup truncated")?);
        }
    }
    let (child, entry_at) = build_trie(&lengths).ok_or("vorbis: codebook overpopulated")?;
    Ok(Codebook {
        dimensions,
        entries,
        child,
        entry_at,
        lookup_type,
        lookup_values,
        min_value,
        delta_value,
        sequence_p,
        multiplicands,
    })
}

// ---------- floors ----------

#[derive(Debug, Clone)]
struct Floor1Class {
    dimensions: usize,
    subclasses: u32,
    masterbook: usize,
    subclass_books: Vec<i32>, // -1 = none
}

#[derive(Debug, Clone)]
struct Floor1 {
    partitions: Vec<usize>, // class per partition
    classes: Vec<Floor1Class>,
    multiplier: i32, // 1..=4
    range: i32,      // 256/128/86/64 by multiplier
    x_list: Vec<i32>,
    sorted: Vec<usize>, // indices sorted by x
    low_neighbor: Vec<i32>,
    high_neighbor: Vec<i32>,
}

#[derive(Debug, Clone)]
enum Floor {
    Zero {
        #[allow(dead_code)]
        order: usize,
    },
    One(Floor1),
}

fn parse_floor(br: &mut BitReader, codebooks: usize) -> Result<Floor, &'static str> {
    let kind = br.read(16).ok_or("vorbis: setup truncated")?;
    match kind {
        0 => {
            let order = br.read(8).ok_or("vorbis: setup truncated")? as usize;
            let _rate = br.read(16).ok_or("vorbis: setup truncated")?;
            let _bark_map_size = br.read(16).ok_or("vorbis: setup truncated")?;
            let _amplitude_bits = br.read(6).ok_or("vorbis: setup truncated")?;
            let _amplitude_offset = br.read(8).ok_or("vorbis: setup truncated")?;
            let number_of_books = br.read(4).ok_or("vorbis: setup truncated")?.min(15) + 1;
            for _ in 0..number_of_books {
                let book = br.read(8).ok_or("vorbis: setup truncated")? as usize;
                if book >= codebooks {
                    return Err("vorbis: floor0 book out of range");
                }
            }
            Ok(Floor::Zero { order })
        }
        1 => {
            let n_partitions = br.read(5).ok_or("vorbis: setup truncated")? as usize;
            let mut partitions = Vec::with_capacity(n_partitions);
            let mut max_class: i32 = -1;
            for _ in 0..n_partitions {
                let c = br.read(4).ok_or("vorbis: setup truncated")? as usize;
                max_class = max_class.max(c.min(15) as i32);
                partitions.push(c);
            }
            let mut classes: Vec<Floor1Class> = Vec::new();
            // Counted exclusive range (round 34): the
            // inclusive form over i32 gave the tactic
            // an iterator with no counter field.
            let n_classes = if max_class < 0 {
                0usize
            } else {
                (max_class.saturating_add(1) as usize).min(16)
            };
            for _ in 0..n_classes {
                let dimensions = br.read(3).ok_or("vorbis: setup truncated")? as usize + 1;
                let subclasses = br.read(2).ok_or("vorbis: setup truncated")?;
                let masterbook = if subclasses != 0 {
                    let b = br.read(8).ok_or("vorbis: setup truncated")? as usize;
                    if b >= codebooks {
                        return Err("vorbis: floor1 masterbook out of range");
                    }
                    b
                } else {
                    0
                };
                let mut subclass_books = Vec::new();
                for _ in 0..(1usize << subclasses.min(3)) {
                    let b = br.read(8).ok_or("vorbis: setup truncated")?.min(255) as i32 - 1;
                    if b >= 0 && (b as usize) >= codebooks {
                        return Err("vorbis: floor1 subclass book out of range");
                    }
                    subclass_books.push(b);
                }
                classes.push(Floor1Class {
                    dimensions,
                    subclasses,
                    masterbook,
                    subclass_books,
                });
            }
            let multiplier = br.read(2).ok_or("vorbis: setup truncated")?.min(3) as i32 + 1;
            let rangebits = br.read(4).ok_or("vorbis: setup truncated")?;
            let range = [256, 128, 86, 64]
                .get((multiplier.saturating_sub(1)).clamp(0, 3) as usize)
                .copied()
                .unwrap_or(256);
            let mut x_list: Vec<i32> = vec![0, 1i32 << rangebits.min(15)];
            for &class in &partitions {
                let dims = classes
                    .get(class)
                    .map(|c| c.dimensions)
                    .unwrap_or(0);
                for _ in 0..dims {
                    x_list.push(br.read(rangebits).ok_or("vorbis: setup truncated")?.min(32768) as i32);
                }
            }
            if x_list.len() > 1024 {
                return Err("vorbis: floor1 x list too large");
            }
            // X values must be distinct (neighbour
            // prediction assumes it; a crafted setup
            // with duplicates would otherwise have no
            // low/high neighbour for some point).
            {
                // Counted pair check (round 34 goal
                // shape; x_list is at most 250 long).
                let mut duplicate = false;
                for i in 0..x_list.len() {
                    for j in i.saturating_add(1)..x_list.len() {
                        if x_list.get(i) == x_list.get(j) {
                            duplicate = true;
                        }
                    }
                }
                if duplicate {
                    return Err("vorbis: floor1 x list has duplicates");
                }
            }
            // Neighbours among earlier indices (spec
            // 7.2.3): low = largest x below x[i], high =
            // smallest x above x[i], indices < i only.
            let n = x_list.len();
            let mut low_neighbor = vec![-1i32; n];
            let mut high_neighbor = vec![-1i32; n];
            for i in 2..n {
                let xi = x_list.get(i).copied().unwrap_or(0);
                let (mut lo, mut hi) = (-1i32, -1i32);
                for j in 0..i {
                    let xj = x_list.get(j).copied().unwrap_or(0);
                    let xlo = if lo >= 0 {
                        x_list.get(lo as usize).copied().unwrap_or(0)
                    } else {
                        0
                    };
                    let xhi = if hi >= 0 {
                        x_list.get(hi as usize).copied().unwrap_or(0)
                    } else {
                        0
                    };
                    if xj < xi && (lo < 0 || xj > xlo) {
                        lo = j.min(i32::MAX as usize) as i32;
                    }
                    if xj > xi && (hi < 0 || xj < xhi) {
                        hi = j.min(i32::MAX as usize) as i32;
                    }
                }
                if let Some(slot) = low_neighbor.get_mut(i) {
                    *slot = lo;
                }
                if let Some(slot) = high_neighbor.get_mut(i) {
                    *slot = hi;
                }
            }
            // Insertion sort by x (round 34 counted
            // form; x values are distinct, so the
            // order is the sort_by_key order).
            let mut sorted: Vec<usize> = (0..n).collect();
            for i in 1..n {
                let mut j = i;
                for _step in 0..n {
                    if j == 0 {
                        break;
                    }
                    let a = sorted.get(j - 1).copied().unwrap_or(0);
                    let b = sorted.get(j).copied().unwrap_or(0);
                    let xa = x_list.get(a).copied().unwrap_or(0);
                    let xb = x_list.get(b).copied().unwrap_or(0);
                    if xa <= xb {
                        break;
                    }
                    sorted.swap(j - 1, j);
                    j -= 1;
                }
            }
            Ok(Floor::One(Floor1 {
                partitions,
                classes,
                multiplier,
                range,
                x_list,
                sorted,
                low_neighbor,
                high_neighbor,
            }))
        }
        _ => Err("vorbis: floor type invalid"),
    }
}

fn render_point(x0: i32, x1: i32, y0: i32, y1: i32, x: i32) -> i32 {
    // i64 saturating form (round 34): a crafted
    // subclass value near 262143 with x near 32768
    // overflowed i32 in ady * (x - x0) (~7.9e9) and
    // panicked under overflow checks. Identical
    // results wherever the i32 form did not
    // overflow; adx == 0 (duplicate x, rejected at
    // setup) returns y0 instead of dividing by 0.
    let dy = (y1 as i64).saturating_sub(y0 as i64);
    let adx = (x1 as i64).saturating_sub(x0 as i64);
    if adx == 0 {
        return y0;
    }
    let ady = dy.saturating_abs();
    let err = ady.saturating_mul((x as i64).saturating_sub(x0 as i64));
    // Attempt 1 overflow_div-off: i64 division
    // overflows only at MIN / -1 (reachable here:
    // saturating err, adx == -1); saturate there
    // instead of panicking, identical elsewhere.
    let off = if err == i64::MIN && adx == -1 {
        i64::MAX
    } else {
        err / adx
    };
    let result = if dy < 0 {
        (y0 as i64).saturating_sub(off)
    } else {
        (y0 as i64).saturating_add(off)
    };
    result.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

fn render_line(x0: i32, x1: i32, y0: i32, y1: i32, out: &mut [i32]) {
    if x1 <= x0 {
        return;
    }
    // Saturating form (round 34): y values from a
    // crafted subclass decode can reach ~262143 *
    // multiplier, and the counted loop bounds the
    // walk (real x spans are at most 32768).
    let dy = y1.saturating_sub(y0);
    let adx = x1.saturating_sub(x0);
    if adx == 0 {
        return;
    }
    let mut ady = dy.saturating_abs();
    let base = dy / adx;
    let sy = if dy < 0 { -1 } else { 1 };
    ady = ady.saturating_sub(base.saturating_abs().saturating_mul(adx));
    let mut err = 0i32;
    let mut y = y0;
    let mut x = x0;
    for _step in 0usize..40000 {
        if x >= x1 {
            break;
        }
        if x >= 0 && (x as usize) < out.len() {
            if let Some(slot) = out.get_mut(x as usize) {
                *slot = y;
            }
        }
        err = err.saturating_add(ady);
        if err >= adx {
            err = err.saturating_sub(adx);
            y = y.saturating_add(sy);
        }
        y = y.saturating_add(base);
        x = x.saturating_add(1);
    }
}

/// Decode a floor-1 curve into `out` (length block/2).
/// Returns false when the packet says the floor is
/// zero (silent channel; residue is not decoded).
fn decode_floor1(
    floor: &Floor1,
    codebooks: &[Codebook],
    inverse_db: &[f32; 256],
    br: &mut BitReader,
    out: &mut [f32],
) -> Result<bool, &'static str> {
    if !br.read1().ok_or("vorbis: audio packet truncated")? {
        for v in out.iter_mut() {
            *v = 0.0;
        }
        return Ok(false);
    }
    let n = floor.x_list.len();
    if n < 2 || n > 1024 {
        return Err("vorbis: floor1 x list too large");
    }
    let ybits = ilog(floor.range.saturating_sub(1).max(0) as u32);
    let mut y = vec![0i32; n];
    let y0 = br.read(ybits).ok_or("vorbis: audio packet truncated")?.min(255) as i32;
    let y1 = br.read(ybits).ok_or("vorbis: audio packet truncated")?.min(255) as i32;
    // Round 34: y values at/above the multiplier
    // range are out of spec (range 86 reads 7 bits,
    // so 86..=127 are encodable in a crafted
    // packet); they were accepted and clamped only
    // in the inverse-dB curve. Reject by name.
    if y0 >= floor.range || y1 >= floor.range {
        return Err("vorbis: floor1 y out of range");
    }
    if let Some(slot) = y.get_mut(0) {
        *slot = y0;
    }
    if let Some(slot) = y.get_mut(1) {
        *slot = y1;
    }
    let mut offset = 2usize;
    for &class_idx in &floor.partitions {
        let class = floor
            .classes
            .get(class_idx)
            .ok_or("vorbis: floor1 class out of range")?;
        let cbits = class.subclasses.min(3);
        let csub = (1u32 << cbits).saturating_sub(1);
        let mut cval = 0u32;
        if cbits > 0 {
            cval = codebooks
                .get(class.masterbook)
                .ok_or("vorbis: floor1 masterbook out of range")?
                .decode_scalar(br)
                .ok_or("vorbis: floor1 masterbook decode failed")?;
        }
        for _ in 0..class.dimensions {
            let book = class
                .subclass_books
                .get((cval & csub) as usize)
                .copied()
                .unwrap_or(-1);
            cval >>= cbits;
            let value = if book >= 0 {
                codebooks
                    .get(book as usize)
                    .ok_or("vorbis: floor1 subclass book out of range")?
                    .decode_scalar(br)
                    .ok_or("vorbis: floor1 subclass decode failed")?
                    .min(i32::MAX as u32) as i32
            } else {
                0
            };
            if let Some(slot) = y.get_mut(offset) {
                *slot = value;
            }
            offset = offset.saturating_add(1);
        }
    }
    // Amplitude synthesis: neighbour prediction +
    // the spec's val/room unfolding. Saturating
    // arithmetic (round 34): val can reach the
    // codebook entry count (262143) in a crafted
    // stream, and predicted can follow it.
    let mut y_final = vec![0i32; n];
    let mut step2 = vec![false; n];
    if let Some(slot) = y_final.get_mut(0) {
        *slot = y0;
    }
    if let Some(slot) = y_final.get_mut(1) {
        *slot = y1;
    }
    if let Some(slot) = step2.get_mut(0) {
        *slot = true;
    }
    if let Some(slot) = step2.get_mut(1) {
        *slot = true;
    }
    for i in 2..n {
        let lo_i = floor.low_neighbor.get(i).copied().unwrap_or(-1);
        let hi_i = floor.high_neighbor.get(i).copied().unwrap_or(-1);
        if lo_i < 0 || hi_i < 0 || (lo_i as usize) >= n || (hi_i as usize) >= n {
            return Err("vorbis: floor1 neighbour invalid");
        }
        let (lo, hi) = (lo_i as usize, hi_i as usize);
        let predicted = render_point(
            floor.x_list.get(lo).copied().unwrap_or(0),
            floor.x_list.get(hi).copied().unwrap_or(0),
            y_final.get(lo).copied().unwrap_or(0),
            y_final.get(hi).copied().unwrap_or(0),
            floor.x_list.get(i).copied().unwrap_or(0),
        );
        let val = y.get(i).copied().unwrap_or(0);
        let result = if val != 0 {
            for idx in [lo, hi, i] {
                if let Some(slot) = step2.get_mut(idx) {
                    *slot = true;
                }
            }
            let highroom = floor.range.saturating_sub(predicted);
            let lowroom = predicted;
            let room = if highroom < lowroom {
                highroom.saturating_mul(2)
            } else {
                lowroom.saturating_mul(2)
            };
            if val < room {
                if val & 1 != 0 {
                    predicted
                        .saturating_sub(val.saturating_add(1) >> 1)
                } else {
                    predicted.saturating_add(val >> 1)
                }
            } else if highroom > lowroom {
                // Past the nearer edge the remaining
                // values continue sequentially on the
                // far side (val == room maps to the
                // first uncovered value above).
                val.saturating_sub(lowroom).saturating_add(predicted)
            } else {
                predicted
                    .saturating_sub(val)
                    .saturating_add(highroom)
                    .saturating_sub(1)
            }
        } else {
            predicted
        };
        if let Some(slot) = y_final.get_mut(i) {
            *slot = result;
        }
    }
    // Curve rendering in x order.
    let mut curve = vec![0i32; out.len()];
    let mut lx = 0i32;
    let first = floor.sorted.first().copied().unwrap_or(0);
    let mut ly = y_final
        .get(first)
        .copied()
        .unwrap_or(0)
        .saturating_mul(floor.multiplier);
    for &idx in floor.sorted.iter().skip(1) {
        if step2.get(idx).copied().unwrap_or(false) {
            let hx = floor.x_list.get(idx).copied().unwrap_or(0);
            let hy = y_final
                .get(idx)
                .copied()
                .unwrap_or(0)
                .saturating_mul(floor.multiplier);
            render_line(lx, hx, ly, hy, &mut curve);
            lx = hx;
            ly = hy;
        }
    }
    // Fill past the last drawn point with its value.
    for x in (lx.max(0) as usize)..curve.len() {
        if let Some(slot) = curve.get_mut(x) {
            *slot = ly;
        }
    }
    // Slice 15: the 256-entry inverse-dB ramp is
    // tabulated once per decoder (exact same values
    // floor1_inverse_db computes) instead of an
    // exp() per bin per channel per packet.
    for (o, &c) in out.iter_mut().zip(curve.iter()) {
        *o = inverse_db
            .get(c.clamp(0, 255) as usize)
            .copied()
            .unwrap_or(0.0);
    }
    Ok(true)
}

// ---------- residues ----------

#[derive(Debug, Clone)]
struct Residue {
    kind: u32, // 0, 1, 2
    begin: usize,
    end: usize,
    partition_size: usize,
    classifications: usize,
    classbook: usize,
    cascade: Vec<u32>,
    books: Vec<[i32; 8]>, // per classification, per stage; -1 none
}

fn parse_residue(br: &mut BitReader, codebooks: usize) -> Result<Residue, &'static str> {
    let kind = br.read(16).ok_or("vorbis: setup truncated")?;
    if kind > 2 {
        return Err("vorbis: residue type invalid");
    }
    let begin = br.read(24).ok_or("vorbis: setup truncated")? as usize;
    let end = br.read(24).ok_or("vorbis: setup truncated")? as usize;
    let partition_size = br.read(24).ok_or("vorbis: setup truncated")? as usize + 1;
    let classifications = br.read(6).ok_or("vorbis: setup truncated")? as usize + 1;
    let classbook = br.read(8).ok_or("vorbis: setup truncated")? as usize;
    if classbook >= codebooks || end < begin {
        return Err("vorbis: residue setup invalid");
    }
    let mut cascade = Vec::with_capacity(classifications);
    for _ in 0..classifications {
        let low = br.read(3).ok_or("vorbis: setup truncated")?;
        let high = if br.read1().ok_or("vorbis: setup truncated")? {
            br.read(5).ok_or("vorbis: setup truncated")?
        } else {
            0
        };
        cascade.push((high << 3) | low);
    }
    let mut books = Vec::with_capacity(classifications);
    for c in 0..classifications {
        let mut stages = [-1i32; 8];
        let cascade_c = cascade.get(c).copied().unwrap_or(0);
        for (stage, slot) in stages.iter_mut().enumerate() {
            if cascade_c & (1u32 << stage.min(7)) != 0 {
                let b = br.read(8).ok_or("vorbis: setup truncated")?.min(255) as i32;
                if b >= 0 && (b as usize) >= codebooks {
                    return Err("vorbis: residue book out of range");
                }
                *slot = b;
            }
        }
        books.push(stages);
    }
    Ok(Residue {
        kind,
        begin,
        end,
        partition_size,
        classifications,
        classbook,
        cascade,
        books,
    })
}

/// Decode one residue partition vector into `vec` at
/// `offset`, `size` samples, per residue type 0/1
/// layout (type 2 is deinterleaved by the caller and
/// decoded as type 1 into the interleaved buffer).
fn decode_residue_partition(
    kind: u32,
    book: &Codebook,
    br: &mut BitReader,
    vec: &mut [f32],
    offset: usize,
    size: usize,
) -> Result<(), &'static str> {
    let dim = book.dimensions;
    // Round 34 dimension bound: parse caps it at
    // 64; the guard keeps the tmp allocation and
    // the counted loops bounded for any caller.
    if dim == 0 || dim > 64 || size % dim != 0 {
        return Err("vorbis: residue partition not divisible by book dimension");
    }
    let mut tmp = vec![0.0f32; dim];
    if kind == 0 {
        let step = size / dim;
        for s in 0..step {
            book.decode_vq(br, &mut tmp)
                .ok_or("vorbis: residue decode failed")?;
            for (i, &v) in tmp.iter().enumerate() {
                let idx = offset
                    .saturating_add(s)
                    .saturating_add(i.saturating_mul(step));
                if let Some(slot) = vec.get_mut(idx) {
                    *slot = add_big(*slot, v);
                }
            }
        }
    } else {
        let mut s = 0usize;
        // Counted form (round 34): size/dim steps.
        for _step in 0..size / dim {
            if s >= size {
                break;
            }
            book.decode_vq(br, &mut tmp)
                .ok_or("vorbis: residue decode failed")?;
            for (i, &v) in tmp.iter().enumerate() {
                let idx = offset.saturating_add(s).saturating_add(i);
                if let Some(slot) = vec.get_mut(idx) {
                    *slot = add_big(*slot, v);
                }
            }
            s = s.saturating_add(dim);
        }
    }
    Ok(())
}

/// Full residue decode for a set of channels (one
/// submap). `residue[ch]` is block/2 long (for type 2
/// the caller passes one interleaved buffer as the
/// single channel and deinterleaves afterwards).
/// `do_not_decode[ch]` channels still consume no bits.
fn decode_residue(
    residue: &Residue,
    codebooks: &[Codebook],
    br: &mut BitReader,
    vecs: &mut [Vec<f32>],
    do_not_decode: &[bool],
) -> Result<(), &'static str> {
    let ch = vecs.len();
    let n = if ch > 0 {
        vecs.first().map(|v| v.len()).unwrap_or(0)
    } else {
        0
    };
    // Round 34 guards: partition_size == 0 and
    // classifications == 0 divided by zero below;
    // parse sets both >= 1, and the bounds keep
    // allocations/loops finite for any caller
    // (real n is at most half*channels = 32768).
    if residue.partition_size == 0
        || residue.classifications == 0
        || residue.classifications > 64
        || n > 65536
        || ch > 8
    {
        return Err("vorbis: residue setup invalid");
    }
    let classbook = codebooks
        .get(residue.classbook)
        .ok_or("vorbis: residue classbook out of range")?;
    if classbook.dimensions > 64 {
        return Err("vorbis: residue setup invalid");
    }
    let begin = residue.begin.min(n);
    let end = residue.end.min(n);
    if end <= begin {
        return Ok(());
    }
    let partitions_to_read = (end - begin) / residue.partition_size;
    if partitions_to_read == 0 {
        return Ok(());
    }
    let group = classbook.dimensions.max(1);
    let mut classifications = vec![
        vec![0usize; partitions_to_read.saturating_add(group)];
        ch
    ];
    // Bitstream order: stage by stage; within a stage,
    // partition group by group (classifications are
    // read in stage 0, one codeword per channel per
    // group, least significant digit = last partition
    // of the group), partition by partition, channel
    // by channel. Counted outer loop (round 34):
    // each step advances partition_count by group
    // (>= 1) or breaks at the end.
    for stage in 0..8usize {
        let mut partition_count = 0usize;
        for _step in 0..partitions_to_read.saturating_add(1) {
            if partition_count >= partitions_to_read {
                break;
            }
            if stage == 0 {
                for j in 0..ch {
                    if do_not_decode.get(j).copied().unwrap_or(true) {
                        continue;
                    }
                    let mut temp = classbook
                        .decode_scalar(br)
                        .ok_or("vorbis: residue classbook decode failed")?
                        as usize;
                    for k in (0..group).rev() {
                        let class = temp % residue.classifications;
                        temp /= residue.classifications;
                        if let Some(row) = classifications.get_mut(j) {
                            if let Some(slot) = row
                                .get_mut(partition_count.saturating_add(k))
                            {
                                *slot = class;
                            }
                        }
                    }
                }
            }
            for _ in 0..group {
                if partition_count >= partitions_to_read {
                    break;
                }
                for j in 0..ch {
                    if do_not_decode.get(j).copied().unwrap_or(true) {
                        continue;
                    }
                    let class = classifications
                        .get(j)
                        .and_then(|row| row.get(partition_count))
                        .copied()
                        .unwrap_or(0);
                    let cascade = residue
                        .cascade
                        .get(class)
                        .copied()
                        .unwrap_or(0);
                    if cascade & (1u32 << stage.min(7)) != 0 {
                        let book_idx = residue
                            .books
                            .get(class)
                            .map(|stages| stages[stage.min(7)])
                            .unwrap_or(-1);
                        if book_idx >= 0 {
                            let book = codebooks
                                .get(book_idx as usize)
                                .ok_or("vorbis: residue book out of range")?;
                            let offset = begin.saturating_add(
                                partition_count
                                    .saturating_mul(residue.partition_size),
                            );
                            if let Some(vec) = vecs.get_mut(j) {
                                decode_residue_partition(
                                    residue.kind,
                                    book,
                                    br,
                                    vec,
                                    offset,
                                    residue.partition_size,
                                )?;
                            }
                        }
                    }
                }
                partition_count = partition_count.saturating_add(1);
            }
        }
    }
    Ok(())
}

// ---------- mappings / modes / setup ----------

#[derive(Debug, Clone)]
struct Submap {
    floor: usize,
    residue: usize,
}

#[derive(Debug, Clone)]
struct Mapping {
    submaps: Vec<Submap>,
    mux: Vec<usize>,               // per channel
    coupling: Vec<(usize, usize)>, // (magnitude, angle)
}

#[derive(Debug, Clone, Copy)]
struct Mode {
    blockflag: bool,
    mapping: usize,
}

#[derive(Debug, Clone, Default)]
pub struct VorbisInfo {
    pub channels: usize,
    pub sample_rate: u32,
    pub bitrate_maximum: i32,
    pub bitrate_nominal: i32,
    pub bitrate_minimum: i32,
    pub blocksize_short: usize,
    pub blocksize_long: usize,
    pub vendor: String,
    pub comments: usize,
}

struct Setup {
    codebooks: Vec<Codebook>,
    floors: Vec<Floor>,
    residues: Vec<Residue>,
    mappings: Vec<Mapping>,
    modes: Vec<Mode>,
}

fn parse_mapping(
    br: &mut BitReader,
    channels: usize,
    floors: usize,
    residues: usize,
) -> Result<Mapping, &'static str> {
    // Round 34 channel guard: channels == 0
    // underflowed in ilog(channels - 1) below.
    if channels == 0 || channels > 8 {
        return Err("vorbis: channel count out of range (1..=8 supported)");
    }
    let kind = br.read(16).ok_or("vorbis: setup truncated")?;
    if kind != 0 {
        return Err("vorbis: mapping type invalid");
    }
    let submaps_count = if br.read1().ok_or("vorbis: setup truncated")? {
        br.read(4).ok_or("vorbis: setup truncated")? as usize + 1
    } else {
        1
    };
    let mut coupling: Vec<(usize, usize)> = Vec::new();
    if br.read1().ok_or("vorbis: setup truncated")? {
        let steps = br.read(8).ok_or("vorbis: setup truncated")? as usize + 1;
        let chbits = ilog(channels.saturating_sub(1).min(u32::MAX as usize) as u32);
        for _ in 0..steps {
            let magnitude = br.read(chbits).ok_or("vorbis: setup truncated")? as usize;
            let angle = br.read(chbits).ok_or("vorbis: setup truncated")? as usize;
            if magnitude >= channels || angle >= channels || magnitude == angle {
                return Err("vorbis: coupling channel invalid");
            }
            coupling.push((magnitude, angle));
        }
    }
    if br.read(2).ok_or("vorbis: setup truncated")? != 0 {
        return Err("vorbis: mapping reserved bits set");
    }
    let mut mux = vec![0usize; channels];
    if submaps_count > 1 {
        for m in mux.iter_mut() {
            *m = br.read(4).ok_or("vorbis: setup truncated")? as usize;
            if *m >= submaps_count {
                return Err("vorbis: mapping mux out of range");
            }
        }
    }
    let mut submaps = Vec::with_capacity(submaps_count);
    for _ in 0..submaps_count {
        let _time_config = br.read(8).ok_or("vorbis: setup truncated")?;
        let floor = br.read(8).ok_or("vorbis: setup truncated")? as usize;
        let residue = br.read(8).ok_or("vorbis: setup truncated")? as usize;
        if floor >= floors || residue >= residues {
            return Err("vorbis: submap floor/residue out of range");
        }
        submaps.push(Submap { floor, residue });
    }
    Ok(Mapping {
        submaps,
        mux,
        coupling,
    })
}

fn parse_setup(data: &[u8], channels: usize) -> Result<Setup, &'static str> {
    // Round 34 headline fix: a 1-6 byte setup
    // header starting with 0x05 panicked on the
    // data[1..7] slice; length-check first, like
    // the id/comment parsers.
    if data.len() < 7 || data.first().copied() != Some(5)
        || data.get(1..7) != Some(b"vorbis".as_slice())
    {
        return Err("vorbis: setup header signature missing");
    }
    let mut br = BitReader::new(data);
    br.pos = 7 * 8;
    let n_codebooks = br.read(8).ok_or("vorbis: setup truncated")? as usize + 1;
    let mut codebooks = Vec::with_capacity(n_codebooks);
    for _ in 0..n_codebooks {
        codebooks.push(parse_codebook(&mut br)?);
    }
    let n_times = br.read(6).ok_or("vorbis: setup truncated")? as usize + 1;
    for _ in 0..n_times {
        if br.read(16).ok_or("vorbis: setup truncated")? != 0 {
            return Err("vorbis: time transform nonzero");
        }
    }
    let n_floors = br.read(6).ok_or("vorbis: setup truncated")? as usize + 1;
    let mut floors = Vec::with_capacity(n_floors);
    for _ in 0..n_floors {
        floors.push(parse_floor(&mut br, n_codebooks)?);
    }
    let n_residues = br.read(6).ok_or("vorbis: setup truncated")? as usize + 1;
    let mut residues = Vec::with_capacity(n_residues);
    for _ in 0..n_residues {
        residues.push(parse_residue(&mut br, n_codebooks)?);
    }
    let n_mappings = br.read(6).ok_or("vorbis: setup truncated")? as usize + 1;
    let mut mappings = Vec::with_capacity(n_mappings);
    for _ in 0..n_mappings {
        mappings.push(parse_mapping(&mut br, channels, n_floors, n_residues)?);
    }
    let n_modes = br.read(6).ok_or("vorbis: setup truncated")? as usize + 1;
    let mut modes = Vec::with_capacity(n_modes);
    for _ in 0..n_modes {
        let blockflag = br.read1().ok_or("vorbis: setup truncated")?;
        if br.read(16).ok_or("vorbis: setup truncated")? != 0 {
            return Err("vorbis: mode window type nonzero");
        }
        if br.read(16).ok_or("vorbis: setup truncated")? != 0 {
            return Err("vorbis: mode transform type nonzero");
        }
        let mapping = br.read(8).ok_or("vorbis: setup truncated")? as usize;
        if mapping >= n_mappings {
            return Err("vorbis: mode mapping out of range");
        }
        modes.push(Mode { blockflag, mapping });
    }
    if !br.read1().ok_or("vorbis: setup truncated")? {
        return Err("vorbis: setup framing bit missing");
    }
    Ok(Setup {
        codebooks,
        floors,
        residues,
        mappings,
        modes,
    })
}

// ---------- headers ----------

fn parse_id_header(data: &[u8]) -> Result<VorbisInfo, &'static str> {
    if data.len() < 30
        || data.first().copied() != Some(1)
        || data.get(1..7) != Some(b"vorbis".as_slice())
    {
        return Err("vorbis: identification header signature missing");
    }
    let byte = |i: usize| data.get(i).copied().unwrap_or(0);
    let version = u32::from_le_bytes([byte(7), byte(8), byte(9), byte(10)]);
    if version != 0 {
        return Err("vorbis: version nonzero");
    }
    let channels = byte(11) as usize;
    if channels == 0 || channels > 8 {
        return Err("vorbis: channel count out of range (1..=8 supported)");
    }
    let sample_rate = u32::from_le_bytes([byte(12), byte(13), byte(14), byte(15)]);
    if sample_rate == 0 {
        return Err("vorbis: sample rate zero");
    }
    let bitrate_maximum = i32::from_le_bytes([byte(16), byte(17), byte(18), byte(19)]);
    let bitrate_nominal = i32::from_le_bytes([byte(20), byte(21), byte(22), byte(23)]);
    let bitrate_minimum = i32::from_le_bytes([byte(24), byte(25), byte(26), byte(27)]);
    let blocksize_short = 1usize << (byte(28) & 0x0f).min(15);
    let blocksize_long = 1usize << (byte(28) >> 4).min(15);
    if !(64..=8192).contains(&blocksize_short)
        || !(64..=8192).contains(&blocksize_long)
        || blocksize_short > blocksize_long
    {
        return Err("vorbis: block sizes out of range");
    }
    if byte(29) & 1 == 0 {
        return Err("vorbis: id header framing bit missing");
    }
    Ok(VorbisInfo {
        channels,
        sample_rate,
        bitrate_maximum,
        bitrate_nominal,
        bitrate_minimum,
        blocksize_short,
        blocksize_long,
        vendor: String::new(),
        comments: 0,
    })
}

fn parse_comment_header(data: &[u8], info: &mut VorbisInfo) -> Result<(), &'static str> {
    if data.len() < 7
        || data.first().copied() != Some(3)
        || data.get(1..7) != Some(b"vorbis".as_slice())
    {
        return Err("vorbis: comment header signature missing");
    }
    let mut pos = 7usize;
    // Saturating positions (round 34 goal shape):
    // a u32::MAX vendor/comment length must error,
    // never wrap the position arithmetic.
    let read_u32 = |data: &[u8], pos: &mut usize| -> Option<u32> {
        let b = data.get(*pos..pos.saturating_add(4))?;
        *pos = pos.saturating_add(4);
        Some(u32::from_le_bytes([
            b.first().copied().unwrap_or(0),
            b.get(1).copied().unwrap_or(0),
            b.get(2).copied().unwrap_or(0),
            b.get(3).copied().unwrap_or(0),
        ]))
    };
    let vendor_len = read_u32(data, &mut pos).ok_or("vorbis: comment header truncated")? as usize;
    let vendor = data
        .get(pos..pos.saturating_add(vendor_len))
        .ok_or("vorbis: comment header truncated")?;
    info.vendor = String::from_utf8_lossy(vendor).into_owned();
    pos = pos.saturating_add(vendor_len);
    let count = read_u32(data, &mut pos).ok_or("vorbis: comment header truncated")? as usize;
    if count > 4096 {
        return Err("vorbis: comment count out of range");
    }
    info.comments = count;
    for _ in 0..count {
        let len = read_u32(data, &mut pos).ok_or("vorbis: comment header truncated")? as usize;
        if pos.saturating_add(len) > data.len() {
            return Err("vorbis: comment header truncated");
        }
        pos = pos.saturating_add(len);
    }
    if data.get(pos).map(|b| b & 1) != Some(1) {
        return Err("vorbis: comment header framing bit missing");
    }
    Ok(())
}

/// Split a WebM `A_VORBIS` CodecPrivate (Xiph-laced
/// header pack) into the three header packets.
pub fn split_codec_private(data: &[u8]) -> Result<(&[u8], &[u8], &[u8]), &'static str> {
    if data.is_empty() || data.first().copied() != Some(2) {
        return Err("vorbis: CodecPrivate header count is not 3");
    }
    let mut pos = 1usize;
    let mut sizes = [0usize; 2];
    for size in sizes.iter_mut() {
        // Counted Xiph chain (round 34): each step
        // consumes a byte or errors, so data.len()+1
        // steps always suffice; saturating size.
        let mut terminated = false;
        for _step in 0..data.len().saturating_add(1) {
            let b = *data.get(pos).ok_or("vorbis: CodecPrivate truncated")?;
            pos = pos.saturating_add(1);
            *size = size.saturating_add(b as usize);
            if b < 255 {
                terminated = true;
                break;
            }
        }
        if !terminated {
            return Err("vorbis: CodecPrivate truncated");
        }
    }
    let id_end = pos.saturating_add(sizes[0]);
    let comment_end = id_end.saturating_add(sizes[1]);
    if comment_end > data.len() {
        return Err("vorbis: CodecPrivate header sizes overrun");
    }
    Ok((
        data.get(pos..id_end).unwrap_or(&[]),
        data.get(id_end..comment_end).unwrap_or(&[]),
        data.get(comment_end..).unwrap_or(&[]),
    ))
}

// ---------- decoder ----------

pub struct VorbisDecoder {
    info: VorbisInfo,
    setup: Setup,
    /// Previous windowed block per channel + its size,
    /// for overlap-add. None before the first packet
    /// (which therefore yields no output, as in the
    /// reference decoder).
    prev: Option<(usize, Vec<Vec<f32>>)>,
    pub packets: u64,
    pub short_blocks: u64,
    pub long_blocks: u64,
    /// cos(pi*j/(2n)) tables for the two block sizes
    /// (direct IMDCT fallback, slice 15).
    cos_short: Vec<f32>,
    cos_long: Vec<f32>,
    /// Slice 17 work buffers sized for the long
    /// block. The FFT plan itself is built per
    /// imdct call (attempt 1, see there): a cached
    /// plan's twiddle-table length is not observable
    /// through FftPlan::size, so dct4_via_fft's
    /// requires could not discharge for it.
    fft_data: Vec<C32>,
    fft_scratch: Vec<C32>,
    dct_out: Vec<f32>,
    /// Slice 15: windows tabulated once at setup --
    /// index 0 is the short block, 1..=4 the long
    /// block for (prev, next) neighbour flags
    /// (false/true). Previously window() recomputed
    /// two Taylor sin/cos per sample on every packet.
    /// Values are exactly window()'s.
    windows: [Vec<f32>; 5],
    /// floor1 inverse-dB ramp, tabulated (see
    /// decode_floor1).
    inverse_db: [f32; 256],
}

fn cos_table(n: usize) -> Vec<f32> {
    // Round 34 bound: block sizes are 64..=8192
    // from the id header; the clamp keeps the
    // table allocation and casts bounded.
    let n = n.clamp(1, 8192);
    let mut t = Vec::with_capacity(4usize.saturating_mul(n));
    for j in 0..4usize.saturating_mul(n) {
        let j_f = (j.min(32768) as u32) as f64;
        let num = core::f64::consts::PI * j_f;
        let arg = if num >= -1000000.0 && num <= 1000000.0 {
            div_f64(num, 2.0 * (n as u32) as f64)
        } else {
            0.0
        };
        let (_, c) = sin_cos_f64(arg);
        t.push(bound_f32(f64_to_f32_2(c), -2.0, 2.0));
    }
    t
}

/// One window slope sample (round 34): the spec
/// sin(pi/2 * sin^2(...)) form with literal-
/// bounded division operands. slope_n is at
/// least 32 at the call sites (block >= 64).
fn window_slope(slope_n: usize, offset: usize, phase: f64) -> f32 {
    let n_f = (slope_n.clamp(1, 8192) as u32) as f64;
    let off_f = (offset.min(8192) as u32) as f64;
    let a = div_f64(core::f64::consts::PI, 2.0 * n_f);
    let b = div_f64(core::f64::consts::PI, 4.0 * n_f);
    // Attempt 1 not_nan_*-arg: div_f64 has no
    // ensures and phase is abstract, so each
    // operation gets its own literal guard (true
    // a, b <= pi/2, off <= 8192, phase 0 or pi/2;
    // guards never fire at the call sites).
    if !(a >= -16.0 && a <= 16.0)
        || !(b >= -16.0 && b <= 16.0)
        || !(off_f >= 0.0 && off_f <= 8192.0)
        || !(phase >= -16.0 && phase <= 16.0)
    {
        return 0.0;
    }
    let prod = a * off_f;
    if !(prod >= -100000.0 && prod <= 100000.0) {
        return 0.0;
    }
    let arg0 = prod + b;
    if !(arg0 >= -100000.0 && arg0 <= 100000.0) {
        return 0.0;
    }
    let arg = arg0 + phase;
    if !(arg >= -100.0 && arg <= 100.0) {
        return 0.0;
    }
    let (sn, _) = sin_cos_f64(arg);
    let s2 = sn * sn;
    if !(s2 >= 0.0 && s2 <= 4.0) {
        return 0.0;
    }
    let arg2 = core::f64::consts::PI / 2.0 * s2;
    if !(arg2 >= -100.0 && arg2 <= 100.0) {
        return 0.0;
    }
    let (v, _) = sin_cos_f64(arg2);
    bound_f32(f64_to_f32_2(v), -2.0, 2.0)
}

/// Vorbis window for block size `n` with the given
/// neighbour flags (spec 1.3.2 / 4.3.1).
fn window(n: usize, n_short: usize, n_long: usize, prev_flag: bool, next_flag: bool) -> Vec<f32> {
    // Round 34 bounds: id-header block sizes are
    // 64..=8192 with short <= long; clamping keeps
    // the slope arithmetic from underflowing or
    // dividing by a zero slope length.
    let n = n.clamp(1, 8192);
    let n_short = n_short.clamp(1, 8192);
    let n_long = n_long.clamp(n_short, 8192);
    let (left_begin, left_end, left_n, right_begin, right_end, right_n);
    if n == n_long && n_long != n_short {
        // prev/next flags are true when the neighbouring
        // block is long (full-length slope); false means
        // a short neighbour and a short slope centred on
        // the quarter point.
        if prev_flag {
            left_begin = 0;
            left_end = n_long / 2;
            left_n = n_long / 2;
        } else {
            left_begin = (n_long / 4).saturating_sub(n_short / 4);
            left_end = (n_long / 4).saturating_add(n_short / 4);
            left_n = n_short / 2;
        }
        if next_flag {
            right_begin = n_long / 2;
            right_end = n_long;
            right_n = n_long / 2;
        } else {
            right_begin = (n_long.saturating_mul(3) / 4)
                .saturating_sub(n_short / 4);
            right_end = (n_long.saturating_mul(3) / 4)
                .saturating_add(n_short / 4);
            right_n = n_short / 2;
        }
    } else {
        left_begin = 0;
        left_end = n / 2;
        left_n = n / 2;
        right_begin = n / 2;
        right_end = n;
        right_n = n / 2;
    }
    let mut w = vec![0.0f32; n];
    for (i, slot) in w.iter_mut().enumerate() {
        *slot = if i < left_begin {
            0.0
        } else if i < left_end {
            // sin(pi/2 * sin^2(pi/(2*left_n)*(i-left_begin+0.5)))
            window_slope(left_n, i.saturating_sub(left_begin), 0.0)
        } else if i < right_begin {
            1.0
        } else if i < right_end {
            window_slope(
                right_n,
                i.saturating_sub(right_begin),
                core::f64::consts::PI / 2.0,
            )
        } else {
            0.0
        };
    }
    w
}

impl VorbisDecoder {
    pub fn from_headers(
        id: &[u8],
        comment: &[u8],
        setup_data: &[u8],
    ) -> Result<VorbisDecoder, &'static str> {
        let mut info = parse_id_header(id)?;
        parse_comment_header(comment, &mut info)?;
        let setup = parse_setup(setup_data, info.channels)?;
        let (bs, bl) = (info.blocksize_short, info.blocksize_long);
        let mut inverse_db = [0.0f32; 256];
        for (v, slot) in inverse_db.iter_mut().enumerate() {
            *slot = floor1_inverse_db(v.min(255) as i32);
        }
        Ok(VorbisDecoder {
            cos_short: cos_table(bs),
            cos_long: cos_table(bl),
            fft_data: vec![(0.0, 0.0); bl],
            fft_scratch: vec![(0.0, 0.0); bl],
            dct_out: vec![0.0; bl / 2],
            windows: [
                window(bs, bs, bl, false, false),
                window(bl, bs, bl, false, false),
                window(bl, bs, bl, false, true),
                window(bl, bs, bl, true, false),
                window(bl, bs, bl, true, true),
            ],
            inverse_db,
            info,
            setup,
            prev: None,
            packets: 0,
            short_blocks: 0,
            long_blocks: 0,
        })
    }

    pub fn from_codec_private(data: &[u8]) -> Result<VorbisDecoder, &'static str> {
        let (id, comment, setup) = split_codec_private(data)?;
        VorbisDecoder::from_headers(id, comment, setup)
    }

    pub fn info(&self) -> &VorbisInfo {
        &self.info
    }

    /// One-line setup inventory for status reporting:
    /// counts by floor/residue type, so what a stream
    /// actually uses is stated, not assumed.
    pub fn setup_summary(&self) -> String {
        let floor1 = self
            .setup
            .floors
            .iter()
            .filter(|f| matches!(f, Floor::One(_)))
            .count();
        let mut residue_kinds = [0usize; 3];
        for r in &self.setup.residues {
            if let Some(slot) = residue_kinds.get_mut((r.kind as usize).min(2)) {
                *slot = slot.saturating_add(1);
            }
        }
        let floor_detail: Vec<String> = self
            .setup
            .floors
            .iter()
            .map(|f| match f {
                Floor::One(f1) => alloc::format!("f1x{}", f1.multiplier),
                Floor::Zero { .. } => alloc::string::String::from("f0"),
            })
            .collect();
        let residue_detail: Vec<String> = self
            .setup
            .residues
            .iter()
            .map(|r| {
                alloc::format!(
                    "r{}:{}-{}p{}c{}g{}",
                    r.kind,
                    r.begin,
                    r.end,
                    r.partition_size,
                    r.classifications,
                    self.setup
                        .codebooks
                        .get(r.classbook)
                        .map(|b| b.dimensions)
                        .unwrap_or(0)
                )
            })
            .collect();
        let coupling_detail: Vec<String> = self
            .setup
            .mappings
            .iter()
            .map(|m| {
                alloc::format!(
                    "mux{:?}sub{:?}coup{:?}",
                    m.mux,
                    m.submaps
                        .iter()
                        .map(|s| (s.floor, s.residue))
                        .collect::<Vec<_>>(),
                    m.coupling
                )
            })
            .collect();
        alloc::format!(
            "codebooks={} ({} entries) floors={} (floor1={} floor0={}) [{}] residues={} (type0={} type1={} type2={}) [{}] mappings={} coupling={} modes={} blocks={}/{}",
            self.setup.codebooks.len(),
            self.setup
                .codebooks
                .iter()
                .fold(0usize, |acc, b| acc.saturating_add(b.entries)),
            self.setup.floors.len(),
            floor1,
            self.setup.floors.len().saturating_sub(floor1),
            floor_detail.join(","),
            self.setup.residues.len(),
            residue_kinds[0],
            residue_kinds[1],
            residue_kinds[2],
            residue_detail.join(","),
            self.setup.mappings.len(),
            coupling_detail.join(","),
            self.setup.modes.len(),
            self.info.blocksize_short,
            self.info.blocksize_long,
        )
    }

    /// Drop overlap state (seek/restart). The player
    /// currently rebuilds the decoder on reset, but
    /// this is the cheap path for callers that keep it.
    #[allow(dead_code)]
    pub fn reset(&mut self) {
        self.prev = None;
    }

    /// IMDCT dispatch (slice 17): FFT form where a
    /// plan exists (power-of-two block >= 128, set
    /// up in `from_headers`), direct form otherwise.
    fn imdct(&mut self, spectrum: &[f32], n: usize, out: &mut [f32]) {
        // Round 34 guards: block sizes are
        // 64..=8192 powers of two from the id
        // header; anything else, a buffer size
        // mismatch, or a short spectrum falls back
        // to the direct form instead of slicing.
        if n < 2 || n > 8192 || spectrum.len() < n / 2 || out.len() < n {
            self.imdct_direct(spectrum, n.min(8192), out);
            return;
        }
        // Attempt 1 dct4_via_fft-requires: the
        // sibling requires plan.m <= 65536 and
        // length plan.tw == 4 * plan.m, which only
        // FftPlan::new's ensures states -- a cached
        // plan in this struct is abstract, its
        // twiddle length unobservable through
        // size(), so the goal was false as stated
        // for the cached form. The plan is therefore
        // built here, per call, where the ensures
        // and the inline buffer guards discharge
        // the requires; values are identical to the
        // cached plan's (same construction), at the
        // cost of rebuilding the 4n twiddle table
        // per packet. Selection is unchanged: FFT
        // only at a block size that is a power of
        // two >= 128 with buffers to hold it.
        if n >= 128
            && n <= 8192
            && n.is_power_of_two()
            && (n == self.info.blocksize_long
                || n == self.info.blocksize_short)
            && spectrum.len() >= n / 2
            && out.len() >= n
            && self.fft_data.len() >= n
            && self.fft_data.len() <= 1048576
            && self.fft_scratch.len() >= n
            && self.fft_scratch.len() <= 1048576
            && self.dct_out.len() >= n / 2
        {
            let plan = FftPlan::new(n);
            // DCT-IV of size N = n/2, then fold out to
            // the full block: out[i] needs
            // cos(pi/(4N) * (2i+N+1) * (2k+1)) summed
            // over k, and with a = 2i+N+1 (odd, in
            // N+1..5N) the cosine's symmetries in a
            // (period 8N, even about 4N, negated about
            // 2N for odd 2k+1) reduce it to
            // +/- Y[(a'-1)/2] of the DCT-IV Y.
            // spectrum is passed whole (length >=
            // n/2 guarded above; dct4_via_fft reads
            // only the first n/2 entries).
            let half = n / 2;
            dct4_via_fft(
                &plan,
                spectrum,
                &mut self.fft_data,
                &mut self.fft_scratch,
                &mut self.dct_out,
            );
            for i in 0..n {
                let mut a = 2usize
                    .saturating_mul(i)
                    .saturating_add(half)
                    .saturating_add(1);
                let mut sign = 1.0f32;
                if a > 4usize.saturating_mul(half) {
                    a = 8usize.saturating_mul(half).saturating_sub(a);
                }
                if a > 2usize.saturating_mul(half) {
                    a = 4usize.saturating_mul(half).saturating_sub(a);
                    sign = -1.0;
                }
                let y = self
                    .dct_out
                    .get(a.saturating_sub(1) / 2)
                    .copied()
                    .unwrap_or(0.0);
                if let Some(slot) = out.get_mut(i) {
                    *slot = mul_big(sign, y);
                }
            }
            return;
        }
        self.imdct_direct(spectrum, n, out);
    }

    fn imdct_direct(&self, spectrum: &[f32], n: usize, out: &mut [f32]) {
        // Round 34 bound (see imdct): n is a block
        // size, at most 8192.
        if n == 0 || n > 8192 {
            return;
        }
        let table = if n == self.info.blocksize_long {
            &self.cos_long
        } else {
            &self.cos_short
        };
        let half = n / 2;
        // out[i] = sum_k spectrum[k] *
        //   cos((pi/(2n)) * (2i + n/2 + 1) * (2k + 1))
        // with no extra scale: the encoder-side MDCT
        // normalisation is already in the spectrum
        // (verified against libvorbis fixtures, gain
        // ratio 1.0001-1.0002).
        //
        // Slice 15 (decode speed, bit-exact): each
        // out[i] still accumulates over k in the same
        // order with the same table values, but four
        // output samples share one k loop (four
        // independent f32 accumulator chains instead of
        // one latency-bound chain, spectrum[k] loaded
        // once), and the table index uses a mask
        // instead of a modulo -- Vorbis block sizes are
        // powers of two, so (a * t) % (4n) is exactly
        // (a * t) & (4n - 1). Non-power-of-two sizes
        // (not producible by a spec-conforming setup,
        // but not rejected at parse) keep the original
        // modulo form below. Round 34: accumulation
        // goes through mul_big/add_big (clamp 1e18,
        // never fires on a decodable spectrum) and
        // table/spectrum/output access is get()-
        // based, so no index goal needs a loop
        // invariant.
        if n.is_power_of_two() {
            let mask = 4usize.saturating_mul(n).saturating_sub(1);
            let mut i = 0usize;
            for _step in 0..n {
                if i.saturating_add(4) > n {
                    break;
                }
                let a = [
                    2usize.saturating_mul(i).saturating_add(half).saturating_add(1),
                    2usize
                        .saturating_mul(i.saturating_add(1))
                        .saturating_add(half)
                        .saturating_add(1),
                    2usize
                        .saturating_mul(i.saturating_add(2))
                        .saturating_add(half)
                        .saturating_add(1),
                    2usize
                        .saturating_mul(i.saturating_add(3))
                        .saturating_add(half)
                        .saturating_add(1),
                ];
                let mut acc = [0.0f32; 4];
                for k in 0..half {
                    let x = spectrum.get(k).copied().unwrap_or(0.0);
                    let t = 2usize.saturating_mul(k).saturating_add(1);
                    for j in 0..4 {
                        let cos = table
                            .get(a[j].saturating_mul(t) & mask)
                            .copied()
                            .unwrap_or(0.0);
                        acc[j] = add_big(acc[j], mul_big(x, cos));
                    }
                }
                for j in 0..4 {
                    if let Some(slot) = out.get_mut(i.saturating_add(j)) {
                        *slot = acc[j];
                    }
                }
                i = i.saturating_add(4);
            }
            for _step in 0..n {
                if i >= n {
                    break;
                }
                let a = 2usize
                    .saturating_mul(i)
                    .saturating_add(half)
                    .saturating_add(1);
                let mut acc = 0.0f32;
                for k in 0..half {
                    let x = spectrum.get(k).copied().unwrap_or(0.0);
                    let t = 2usize.saturating_mul(k).saturating_add(1);
                    let cos = table
                        .get(a.saturating_mul(t) & mask)
                        .copied()
                        .unwrap_or(0.0);
                    acc = add_big(acc, mul_big(x, cos));
                }
                if let Some(slot) = out.get_mut(i) {
                    *slot = acc;
                }
                i = i.saturating_add(1);
            }
        } else {
            for i in 0..n {
                let a = 2usize
                    .saturating_mul(i)
                    .saturating_add(half)
                    .saturating_add(1);
                let mut acc = 0.0f32;
                for k in 0..half {
                    let x = spectrum.get(k).copied().unwrap_or(0.0);
                    let t = 2usize.saturating_mul(k).saturating_add(1);
                    let idx = a.saturating_mul(t)
                        % 4usize.saturating_mul(n).max(1);
                    let cos = table.get(idx).copied().unwrap_or(0.0);
                    acc = add_big(acc, mul_big(x, cos));
                }
                if let Some(slot) = out.get_mut(i) {
                    *slot = acc;
                }
            }
        }
    }

    /// Decode one audio packet, appending interleaved
    /// f32 PCM (native rate, `info.channels`) to `out`.
    /// Returns samples per channel appended (0 for the
    /// first packet, whose output needs the next
    /// packet's overlap).
    pub fn decode_packet(
        &mut self,
        packet: &[u8],
        out: &mut Vec<f32>,
    ) -> Result<usize, &'static str> {
        // Round 34 guards: channels/block sizes are
        // validated at the id header (1..=8 channels,
        // 64..=8192 blocks); stating them here bounds
        // every allocation and loop below.
        let channels = self.info.channels;
        if channels == 0
            || channels > 8
            || self.info.blocksize_short < 64
            || self.info.blocksize_short > 8192
            || self.info.blocksize_long < 64
            || self.info.blocksize_long > 8192
        {
            return Err("vorbis: decoder setup invalid");
        }
        let mut br = BitReader::new(packet);
        if br.read1().ok_or("vorbis: audio packet truncated")? {
            return Err("vorbis: audio packet type bit set");
        }
        let mode_bits = ilog(
            self.setup
                .modes
                .len()
                .saturating_sub(1)
                .min(u32::MAX as usize) as u32,
        );
        let mode_idx = br.read(mode_bits).ok_or("vorbis: audio packet truncated")? as usize;
        let mode = *self
            .setup
            .modes
            .get(mode_idx)
            .ok_or("vorbis: mode number out of range")?;
        let n = if mode.blockflag {
            self.info.blocksize_long
        } else {
            self.info.blocksize_short
        };
        let (prev_flag, next_flag) = if mode.blockflag {
            (
                br.read1().ok_or("vorbis: audio packet truncated")?,
                br.read1().ok_or("vorbis: audio packet truncated")?,
            )
        } else {
            (false, false)
        };
        let mapping = self
            .setup
            .mappings
            .get(mode.mapping)
            .cloned()
            .ok_or("vorbis: mode mapping out of range")?;
        let half = n / 2;

        // Floors.
        let mut floor_vecs: Vec<Vec<f32>> = vec![vec![0.0; half]; channels];
        let mut no_residue = vec![false; channels];
        for ch in 0..channels {
            let mux = mapping.mux.get(ch).copied().unwrap_or(0);
            let submap = mapping
                .submaps
                .get(mux)
                .ok_or("vorbis: mapping mux out of range")?;
            let floor = self
                .setup
                .floors
                .get(submap.floor)
                .ok_or("vorbis: submap floor out of range")?;
            match floor {
                Floor::Zero { .. } => {
                    return Err("vorbis: floor 0 not decoded yet");
                }
                Floor::One(f) => {
                    let floor_vec = floor_vecs
                        .get_mut(ch)
                        .ok_or("vorbis: channel out of range")?;
                    let nonzero = decode_floor1(
                        f,
                        &self.setup.codebooks,
                        &self.inverse_db,
                        &mut br,
                        floor_vec,
                    )?;
                    if let Some(slot) = no_residue.get_mut(ch) {
                        *slot = !nonzero;
                    }
                }
            }
        }
        // Coupling: a coupled pair decodes residue if
        // either side has a nonzero floor.
        for &(magnitude, angle) in mapping.coupling.iter().rev() {
            let mag_live = !no_residue.get(magnitude).copied().unwrap_or(true);
            let ang_live = !no_residue.get(angle).copied().unwrap_or(true);
            if mag_live || ang_live {
                if let Some(slot) = no_residue.get_mut(magnitude) {
                    *slot = false;
                }
                if let Some(slot) = no_residue.get_mut(angle) {
                    *slot = false;
                }
            }
        }
        // Residues per submap.
        let mut residue_vecs: Vec<Vec<f32>> = vec![vec![0.0; half]; channels];
        for (sub_idx, submap) in mapping.submaps.iter().enumerate() {
            let mut chans: Vec<usize> = Vec::new();
            for ch in 0..channels {
                if mapping.mux.get(ch).copied().unwrap_or(usize::MAX) == sub_idx {
                    chans.push(ch);
                }
            }
            if chans.is_empty() {
                continue;
            }
            let residue = self
                .setup
                .residues
                .get(submap.residue)
                .ok_or("vorbis: submap residue out of range")?;
            if residue.kind == 2 {
                // Interleaved: one buffer of half*chans,
                // decoded only if any channel is live.
                let live = chans.iter().any(|&ch| {
                    !no_residue.get(ch).copied().unwrap_or(true)
                });
                let mut buf = vec![vec![
                    0.0f32;
                    half.saturating_mul(chans.len())
                ]];
                decode_residue(residue, &self.setup.codebooks, &mut br, &mut buf, &[!live])?;
                for (ci, &ch) in chans.iter().enumerate() {
                    for i in 0..half {
                        let idx = i
                            .saturating_mul(chans.len())
                            .saturating_add(ci);
                        let value = buf
                            .first()
                            .and_then(|row| row.get(idx))
                            .copied()
                            .unwrap_or(0.0);
                        if let Some(slot) = residue_vecs
                            .get_mut(ch)
                            .and_then(|row| row.get_mut(i))
                        {
                            *slot = value;
                        }
                    }
                }
            } else {
                let mut vecs: Vec<Vec<f32>> =
                    chans.iter().map(|_| vec![0.0; half]).collect();
                let dnd: Vec<bool> = chans
                    .iter()
                    .map(|&ch| no_residue.get(ch).copied().unwrap_or(true))
                    .collect();
                decode_residue(residue, &self.setup.codebooks, &mut br, &mut vecs, &dnd)?;
                for (ci, &ch) in chans.iter().enumerate() {
                    if let Some(slot) = residue_vecs.get_mut(ch) {
                        if let Some(row) = vecs.get_mut(ci) {
                            *slot = core::mem::take(row);
                        }
                    }
                }
            }
        }
        // Inverse coupling (reverse order). Bounded
        // arithmetic (round 34): residue values are
        // already bound_big-clamped, and add/sub_big
        // keep the pair finite.
        for &(magnitude, angle) in mapping.coupling.iter().rev() {
            for i in 0..half {
                let m = residue_vecs
                    .get(magnitude)
                    .and_then(|row| row.get(i))
                    .copied()
                    .unwrap_or(0.0);
                let a = residue_vecs
                    .get(angle)
                    .and_then(|row| row.get(i))
                    .copied()
                    .unwrap_or(0.0);
                let (new_m, new_a) = if m > 0.0 && a > 0.0 {
                    (m, sub_big(m, a))
                } else if m > 0.0 {
                    (add_big(m, a), m)
                } else if a > 0.0 {
                    (m, add_big(m, a))
                } else {
                    (sub_big(m, a), m)
                };
                if let Some(slot) = residue_vecs
                    .get_mut(magnitude)
                    .and_then(|row| row.get_mut(i))
                {
                    *slot = new_m;
                }
                if let Some(slot) = residue_vecs
                    .get_mut(angle)
                    .and_then(|row| row.get_mut(i))
                {
                    *slot = new_a;
                }
            }
        }
        // Dot product, IMDCT, window (tabulated at
        // setup, slice 15).
        // Window index, not a slice: imdct takes
        // &mut self for its FFT work buffers (slice 17).
        let wi = if mode.blockflag {
            1usize
                .saturating_add((prev_flag as usize).saturating_mul(2))
                .saturating_add(next_flag as usize)
                .min(4)
        } else {
            0
        };
        let mut block: Vec<Vec<f32>> = Vec::with_capacity(channels);
        for ch in 0..channels {
            let mut spectrum = vec![0.0f32; half];
            for i in 0..half {
                let floor_v = floor_vecs
                    .get(ch)
                    .and_then(|row| row.get(i))
                    .copied()
                    .unwrap_or(0.0);
                let residue_v = residue_vecs
                    .get(ch)
                    .and_then(|row| row.get(i))
                    .copied()
                    .unwrap_or(0.0);
                if let Some(slot) = spectrum.get_mut(i) {
                    *slot = mul_big(floor_v, residue_v);
                }
            }
            let mut pcm = vec![0.0f32; n];
            self.imdct(&spectrum, n, &mut pcm);
            for i in 0..n {
                let win = self
                    .windows
                    .get(wi)
                    .and_then(|row| row.get(i))
                    .copied()
                    .unwrap_or(0.0);
                if let Some(slot) = pcm.get_mut(i) {
                    *slot = mul_big(*slot, win);
                }
            }
            block.push(pcm);
        }
        self.packets = self.packets.saturating_add(1);
        if mode.blockflag {
            self.long_blocks = self.long_blocks.saturating_add(1);
        } else {
            self.short_blocks = self.short_blocks.saturating_add(1);
        }
        // Overlap-add against the previous block.
        // Output is clipped to [-1, 1] here (round
        // 34, see clip_pcm); the stored block is not.
        let produced = match self.prev.take() {
            None => 0,
            Some((prev_n, prev_block)) => {
                let count = prev_n.saturating_add(n) / 4;
                for s in 0..count {
                    for ch in 0..channels {
                        // Mixed short/long neighbours:
                        // the shorter block simply does
                        // not cover the whole interval
                        // between centres; outside its
                        // span (where its window is 0)
                        // it contributes nothing.
                        let a = prev_block
                            .get(ch)
                            .and_then(|row| {
                                row.get((prev_n / 2).saturating_add(s))
                            })
                            .copied()
                            .unwrap_or(0.0);
                        let b_idx = (n.min(8192) as i64) / 2
                            - (count.min(8192) as i64)
                            + (s.min(8192) as i64);
                        let b = if b_idx >= 0 {
                            block
                                .get(ch)
                                .and_then(|row| row.get(b_idx as usize))
                                .copied()
                                .unwrap_or(0.0)
                        } else {
                            0.0
                        };
                        out.push(clip_pcm(add_big(a, b)));
                    }
                }
                count
            }
        };
        self.prev = Some((n, block));
        Ok(produced)
    }

    /// Flush the final block's tail (the half after
    /// the last packet centre). Callers trimming to a
    /// container duration should expect encoder
    /// padding in here, exactly as with libvorbis.
    /// Clipped to [-1, 1] like decode_packet output
    /// (round 34).
    pub fn flush(&mut self, out: &mut Vec<f32>) -> usize {
        match self.prev.take() {
            None => 0,
            Some((n, block)) => {
                let count = n.min(8192) / 2;
                let channels = self.info.channels.min(8);
                for s in 0..count {
                    for ch in 0..channels {
                        let value = block
                            .get(ch)
                            .and_then(|row| {
                                row.get((n / 2).saturating_add(s))
                            })
                            .copied()
                            .unwrap_or(0.0);
                        out.push(clip_pcm(value));
                    }
                }
                count
            }
        }
    }

}
