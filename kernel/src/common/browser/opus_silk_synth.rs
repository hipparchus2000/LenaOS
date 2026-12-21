// LENAOS-LINK: 0899c5f7-b4be-5369-998a-952be9a7826c component=opus-silk-synth area=opus-silk-synth
//! SILK reconstruction to PCM (RFC 6716 §4.2.7.5.2-
//! §4.2.9), in-tree, no crates. Slice 10 toward WebM
//! audio playback: slice 9 (`opus_silk.rs`) parses the
//! whole SILK bitstream; this slice turns the regular
//! frames' side information and excitation pulses into
//! real 48 kHz PCM for SILK-only packets, mono and
//! stereo, NB/MB/WB, 10/20/40/60 ms.
//!
//! Done here, in RFC order:
//! - NLSF residual dequantization with the prediction
//!   weights (Tables 20-22), stage-1 codebook
//!   reconstruction with IHMW weights (Tables 23/24,
//!   §4.2.7.5.3) and stabilization (Table 25,
//!   §4.2.7.5.4) — exact integer arithmetic.
//! - LSF interpolation for the first half of 20 ms
//!   frames (§4.2.7.5.5), NLSF-to-LPC conversion via
//!   the fixed-point cosine table and P/Q polynomial
//!   recurrence (Tables 27/28, §4.2.7.5.6), LPC
//!   coefficient range limiting (§4.2.7.5.7) and
//!   prediction-gain limiting via the fixed-point
//!   inverse-prediction-gain recurrence (§4.2.7.5.8).
//! - Excitation dequantization: quantization offset
//!   (Table 53) plus the LCG sign dither (§4.2.7.8.6).
//! - LTP synthesis with rewhitening of the previous
//!   output/LPC history (§4.2.7.9.1) and LPC synthesis
//!   with per-subframe gains (§4.2.7.9.2), in float as
//!   the RFC describes that part.
//! - Stereo mid/side unmixing with 8 ms weight
//!   interpolation (§4.2.8); mono gets the same
//!   one-internal-sample delay so mono/stereo
//!   switching stays aligned.
//! - Resampling 8/12/16 kHz to 48 kHz (§4.2.9 is
//!   non-normative): a Hann-windowed sinc polyphase
//!   interpolator, 20 taps, whose fractional centre
//!   shift per bandwidth aligns its group delay to
//!   the reference decoder's (slice 16, measured on
//!   libopus fixtures: before alignment WB output
//!   was 4 samples early at 48 kHz, MB 6 late, NB
//!   32-33 late; after, speech/harmonic correlation
//!   at lag 0 equals the old best-lag correlation —
//!   WB speech 0.890 -> 0.998, MB 0.720 -> 0.996,
//!   NB -0.331 -> 0.986). Every packet still yields
//!   exactly its TOC duration in samples, and all
//!   three modes now share one timeline, which is
//!   what makes mode transitions continuous.
//!
//! Hybrid packets error by name in this
//! single-mode decoder: they decode in
//! `opus_hybrid.rs` (slice 11), which drives this
//! module's `decode_frame_with_decoder` on the
//! shared range decoder and sums the CELT high
//! band on top. LBRR frames are reconstructed
//! for FEC recovery of a lost previous packet
//! (`decode_fec_frame`, slice 12); a DTX (empty)
//! frame still errors by name here; DTX comfort
//! noise and PLC extrapolation for no-LBRR loss
//! live in `opus_hybrid.rs` (slices 13/16), which
//! also advances this module's synthesis state
//! through concealed audio (`note_concealed`).
//! Synthesis state resets on a bandwidth or
//! mono/stereo change and on `reset()`; in a mixed
//! stream the unified decoder resets it on
//! entering SILK/hybrid from CELT-only (§4.5,
//! slice 12). Nothing here fakes samples.
//!
//! Verification: `tests/opus_silk_synth_host_test.rs`
//! — deterministic NLSF/LPC checks (codebook
//! monotonicity, LPC coefficients against the float
//! P/Q construction, stability limiting, excitation
//! dither) plus real libopus packets with the
//! libopus reference decode alongside, asserting
//! exact sample counts and correlation / RMS ratio
//! at the best small lag (since slice 16 the best
//! lag is 0 at every bandwidth on speech/harmonic
//! fixtures; broadband noise still differs near
//! the internal Nyquist, where the two resamplers'
//! responses part company — stated bound).

use alloc::vec::Vec;

use super::opus::{Mode, PacketInfo};
use super::opus_range::RangeDecoder;
use super::opus_silk::{SignalType, SilkBandwidth, SilkDecoder, SilkFrame, SilkPacket};

/// Longest SILK frame in internal-rate samples
/// (20 ms WB).
const MAX_FRAME_SAMPLES: usize = 320;
/// Output/LPC history kept per channel: max pitch
/// lag 288 + LPC order 16 + LTP filter half-width 2,
/// rounded up (§4.2.7.9.1 needs 306).
const HISTORY: usize = 320;
/// Resampler half-width in internal-rate samples;
/// also its fixed delay.
const RESAMPLE_HALF: usize = 10;
const RESAMPLE_TAPS: usize = 2 * RESAMPLE_HALF;

// ---------- Bounded-arithmetic helpers (round 32
// attempt 3) ----------
// The proved build's tactic discharges a float goal
// only from literal bound facts on the operands in
// branch reach (the pcm/imdct-fft pattern), and an
// int->float cast goal only when the conversion is
// exact. These helpers state those bounds once:
// every guard is identity on the values genuine
// synthesis produces (argued at each call site), and
// the conversions are bit-identical to the casts
// they replace.

/// Clamp to a finite bound: NaN becomes 0, infinities
/// become the bound. Identity on the finite, in-bound
/// values genuine synthesis produces; stops crafted
/// gains/pulses/weights propagating non-finite PCM.
/// Branch form, not clamp(): clamp(NaN) is NaN and
/// its spec does not bound the result for the tactic.
fn finite_clamp(x: f32, bound: f32) -> f32 {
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
    // Round 33 iteration 3: literal +/-2^100 guard
    // states the ensures bound in branch reach (the
    // abstract bound <= 1e30 chain hit grind's
    // lemma-distance limit). Identity always: the
    // early return caps bound at 1e30 < 2^100, so
    // |r| <= 1e30 on every path reaching here.
    if r >= -1.2676506002282294e30 && r <= 1.2676506002282294e30 {
        r
    } else {
        0.0
    }
}

/// sum + prod for the resampler kernel build,
/// guarded to the reachable bounds (sum capped to
/// +/-32 by the caller, prod in [-4, 4]); outside
/// them the sum is kept, as the inline form did.
fn bounded_add_f64(sum: f64, prod: f64) -> f64 {
    if sum >= -32.0 && sum <= 32.0 && prod >= -4.0 && prod <= 4.0 {
        sum + prod
    } else {
        sum
    }
}

/// acc + x * coef, capped at +/-2^100 (far above any
/// synthesis accumulator: terms are at most about
/// 2^50 in magnitude at the call sites, and the cap
/// is identity there). A term whose operands are
/// outside +/-2^50 (incl. NaN/inf elements read from
/// state arrays) is skipped instead of propagating
/// NaN; reachable operands are always inside.
fn f32_mac(acc: f32, x: f32, coef: f32) -> f32
{
    let acc0 = if acc > 1.2676506002282294e30 {
        1.2676506002282294e30
    } else if !(acc >= -1.2676506002282294e30) {
        -1.2676506002282294e30
    } else {
        acc
    };
    if x >= -1125899906842624.0 && x <= 1125899906842624.0
        && coef >= -1125899906842624.0 && coef <= 1125899906842624.0
    {
        let p = x * coef;
        if p >= -1.2676506002282294e30 && p <= 1.2676506002282294e30 {
            let s = acc0 + p;
            if s > 1.2676506002282294e30 {
                1.2676506002282294e30
            } else if !(s >= -1.2676506002282294e30) {
                -1.2676506002282294e30
            } else {
                s
            }
        } else {
            acc0
        }
    } else {
        acc0
    }
}

/// acc - x * coef, as f32_mac (rewhitening subtracts
/// the LPC prediction).
fn f32_mac_sub(acc: f32, x: f32, coef: f32) -> f32
{
    let acc0 = if acc > 1.2676506002282294e30 {
        1.2676506002282294e30
    } else if !(acc >= -1.2676506002282294e30) {
        -1.2676506002282294e30
    } else {
        acc
    };
    if x >= -1125899906842624.0 && x <= 1125899906842624.0
        && coef >= -1125899906842624.0 && coef <= 1125899906842624.0
    {
        let p = x * coef;
        if p >= -1.2676506002282294e30 && p <= 1.2676506002282294e30 {
            let s = acc0 - p;
            if s > 1.2676506002282294e30 {
                1.2676506002282294e30
            } else if !(s >= -1.2676506002282294e30) {
                -1.2676506002282294e30
            } else {
                s
            }
        } else {
            acc0
        }
    } else {
        acc0
    }
}

/// i32 -> f32 by 12-bit halves of the magnitude
/// (pcm u32_to_f32 pattern): each half cast is exact
/// and the final add rounds once, bit-identical to
/// `v as f32` for every i32. The direct cast's
/// exact-conversion goal is false for |v| > 2^24
/// (gains reach 1.7e9).
fn i32_to_f32(v: i32) -> f32
{
    let mag = v.unsigned_abs();
    let hi = (mag >> 12) as f32;
    if !(hi >= 0.0 && hi <= 1048576.0) {
        return 0.0;
    }
    let lo = (mag & 4095) as f32;
    if !(lo >= 0.0 && lo <= 4095.0) {
        return 0.0;
    }
    let scaled = hi * 4096.0;
    if !(scaled >= 0.0 && scaled <= 4294967296.0) {
        return 0.0;
    }
    let m = scaled + lo;
    if !(m >= 0.0 && m <= 2147483648.0) {
        return 0.0;
    }
    if v < 0 {
        -m
    } else {
        m
    }
}

/// Q12 LPC coefficient as f32 (value / 4096).
/// lpc_from_nlsf_q15 range-limits coefficients to
/// +/-32767, so the clamp is identity on reachable
/// values; going through i16 makes the cast exact.
fn coef_q12(v: i32) -> f32
{
    let c = v.min(32767).max(-32767);
    let f = c as i16 as f32;
    if !(f >= -32768.0 && f <= 32768.0) {
        return 0.0;
    }
    let r = f / 4096.0;
    if !(r >= -8.0 && r <= 8.0) {
        return 0.0;
    }
    r
}

/// Q7 LTP tap as f32 (value / 128); i8 cast is exact.
fn tap_q7(v: i8) -> f32
{
    let f = v as f32;
    if !(f >= -128.0 && f <= 128.0) {
        return 0.0;
    }
    let r = f / 128.0;
    if !(r >= -1.0 && r <= 1.0) {
        return 0.0;
    }
    r
}

/// Truncation to i64 by bits, for |v| <= 1e15
/// (0 outside, incl. NaN/inf). Neither `v as i64`
/// (exact conversion, needs v whole) nor trunc's
/// spec closes the cast goal; bit-identical to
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
/// bits, for |v| <= 2 (0 outside, incl. NaN/inf):
/// `v as f32` has an exact-conversion goal a kernel
/// value does not meet. Bit-identical to `v as f32`
/// on the guarded range (imdct-fft f64_to_f32_2).
fn f64_to_f32_2(v: f64) -> f32
{
    if !(v >= -2.0 && v <= 2.0) {
        return 0.0;
    }
    let bits = v.to_bits();
    let sign = ((bits >> 63) as u32) << 31;
    let exp = ((bits >> 52) & 0x7ff).min(1024);
    if exp < 873 {
        // Round 33: route the +/-0 through the same
        // literal guard as the main result; from_bits
        // of the abstract sign bits left the ensures
        // goal open. Identity: sign is 0 or 2^31, so
        // the value is +0.0 or -0.0, inside [-2, 2].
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
    if exp >= 897 {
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
    }
}

// ---------- NLSF reconstruction (§4.2.7.5.2-5.4) ----------

/// Table 20 prediction weights Q8: NB/MB lists A/B
/// (coefficients 0..8), WB lists C/D (0..14).
const PRED_NBMB: [[i32; 9]; 2] = [
    [179, 138, 140, 148, 151, 149, 153, 151, 163],
    [116, 67, 82, 59, 92, 72, 100, 89, 92],
];
const PRED_WB: [[i32; 15]; 2] = [
    [175, 148, 160, 176, 178, 173, 174, 164, 177, 174, 196, 182, 198, 192, 182],
    [68, 62, 66, 60, 72, 117, 85, 90, 118, 136, 151, 142, 160, 142, 155],
];

/// Table 21: prediction-weight selection per stage-1
/// index, NB/MB ('A'/'B' per coefficient 0..8).
const PRED_SEL_NBMB: [&str; 32] = [
    "ABAAAAAAA", "BAAAAAAAA", "AAAAAAAAA", "BBBAAAABA", "ABAAAAAAA", "ABAAAAAAA",
    "BABBAAABA", "ABBAABBAA", "AABBABABB", "AABBAABBB", "AAAAAAAAA", "ABABBBBBA",
    "ABABBBBBA", "ABBBBBBBA", "BABBABBBB", "ABBBBAABA", "AABBABABA", "AABBBABBB",
    "ABBABBBAA", "AAABBBABA", "ABBAABABA", "ABBAAABBA", "AAAAABBBB", "AABBAAABB",
    "AAABABBBB", "ABBBBBBBA", "AAAAAAAAA", "AAAAAAAAA", "AABABBABA", "BAABAAAAA",
    "AAABBABAB", "BABBABBBB",
];
/// Table 22: prediction-weight selection, WB
/// ('C'/'D' per coefficient 0..14).
const PRED_SEL_WB: [&str; 32] = [
    "CCCCCCCCCCCCCCD", "CCCCCCCCCCCCCCC", "CCDCCDDDCDDDDCC", "CCCCCCCCCCCCDCC",
    "CDDCDCDDCDDDDDC", "CCDCCCCCCCCCCCC", "DCCCCCCCCCCDCDC", "CDDCCCDCDDDCDCD",
    "CDCDDCDCDCDDDDD", "CCCCCCCCCCCCCCD", "CDCCCCCCCCCCCCC", "CCDCDDDDDDDCDCC",
    "CCDCCDCDCDCCCDC", "CCCCDDCDCDDDDDC", "CDCCCDDCDDCDDDD", "CCDDDCCCCCCCDDC",
    "CDDCDCDDCDDCDDC", "CCDCCCCDCCDDDCC", "CCCCCCCCCCCCCCD", "CCCCCCCCCCCCDCC",
    "CCCCCCCCCCCCCCC", "CDCDCDDCDCDCDDC", "CCDDDDCCDDCCDDC", "CDDCDDCDCDCCDCC",
    "CCCDDCDDDDDDDDD", "CCCCCCCCCCCCCCD", "CDDCCDDCDDDDDDD", "CCCCCDCDDDCDDDD",
    "CCCCCCCCCCCCCCD", "CCCCCCCCCCCCCCD", "DCCCCCCCCCCDCCC", "CCDCCDCDDCCDCDC",
];

/// Table 23: NB/MB stage-1 codebook vectors, Q8.
const CB_NBMB: [[i32; 10]; 32] = [
    [12, 35, 60, 83, 108, 132, 157, 180, 206, 228],
    [15, 32, 55, 77, 101, 125, 151, 175, 201, 225],
    [19, 42, 66, 89, 114, 137, 162, 184, 209, 230],
    [12, 25, 50, 72, 97, 120, 147, 172, 200, 223],
    [26, 44, 69, 90, 114, 135, 159, 180, 205, 225],
    [13, 22, 53, 80, 106, 130, 156, 180, 205, 228],
    [15, 25, 44, 64, 90, 115, 142, 168, 196, 222],
    [19, 24, 62, 82, 100, 120, 145, 168, 190, 214],
    [22, 31, 50, 79, 103, 120, 151, 170, 203, 227],
    [21, 29, 45, 65, 106, 124, 150, 171, 196, 224],
    [30, 49, 75, 97, 121, 142, 165, 186, 209, 229],
    [19, 25, 52, 70, 93, 116, 143, 166, 192, 219],
    [26, 34, 62, 75, 97, 118, 145, 167, 194, 217],
    [25, 33, 56, 70, 91, 113, 143, 165, 196, 223],
    [21, 34, 51, 72, 97, 117, 145, 171, 196, 222],
    [20, 29, 50, 67, 90, 117, 144, 168, 197, 221],
    [22, 31, 48, 66, 95, 117, 146, 168, 196, 222],
    [24, 33, 51, 77, 116, 134, 158, 180, 200, 224],
    [21, 28, 70, 87, 106, 124, 149, 170, 194, 217],
    [26, 33, 53, 64, 83, 117, 152, 173, 204, 225],
    [27, 34, 65, 95, 108, 129, 155, 174, 210, 225],
    [20, 26, 72, 99, 113, 131, 154, 176, 200, 219],
    [34, 43, 61, 78, 93, 114, 155, 177, 205, 229],
    [23, 29, 54, 97, 124, 138, 163, 179, 209, 229],
    [30, 38, 56, 89, 118, 129, 158, 178, 200, 231],
    [21, 29, 49, 63, 85, 111, 142, 163, 193, 222],
    [27, 48, 77, 103, 133, 158, 179, 196, 215, 232],
    [29, 47, 74, 99, 124, 151, 176, 198, 220, 237],
    [33, 42, 61, 76, 93, 121, 155, 174, 207, 225],
    [29, 53, 87, 112, 136, 154, 170, 188, 208, 227],
    [24, 30, 52, 84, 131, 150, 166, 186, 203, 229],
    [37, 48, 64, 84, 104, 118, 156, 177, 201, 230],
];

/// Table 24: WB stage-1 codebook vectors, Q8.
const CB_WB: [[i32; 16]; 32] = [
    [7, 23, 38, 54, 69, 85, 100, 116, 131, 147, 162, 178, 193, 208, 223, 239],
    [13, 25, 41, 55, 69, 83, 98, 112, 127, 142, 157, 171, 187, 203, 220, 236],
    [15, 21, 34, 51, 61, 78, 92, 106, 126, 136, 152, 167, 185, 205, 225, 240],
    [10, 21, 36, 50, 63, 79, 95, 110, 126, 141, 157, 173, 189, 205, 221, 237],
    [17, 20, 37, 51, 59, 78, 89, 107, 123, 134, 150, 164, 184, 205, 224, 240],
    [10, 15, 32, 51, 67, 81, 96, 112, 129, 142, 158, 173, 189, 204, 220, 236],
    [8, 21, 37, 51, 65, 79, 98, 113, 126, 138, 155, 168, 179, 192, 209, 218],
    [12, 15, 34, 55, 63, 78, 87, 108, 118, 131, 148, 167, 185, 203, 219, 236],
    [16, 19, 32, 36, 56, 79, 91, 108, 118, 136, 154, 171, 186, 204, 220, 237],
    [11, 28, 43, 58, 74, 89, 105, 120, 135, 150, 165, 180, 196, 211, 226, 241],
    [6, 16, 33, 46, 60, 75, 92, 107, 123, 137, 156, 169, 185, 199, 214, 225],
    [11, 19, 30, 44, 57, 74, 89, 105, 121, 135, 152, 169, 186, 202, 218, 234],
    [12, 19, 29, 46, 57, 71, 88, 100, 120, 132, 148, 165, 182, 199, 216, 233],
    [17, 23, 35, 46, 56, 77, 92, 106, 123, 134, 152, 167, 185, 204, 222, 237],
    [14, 17, 45, 53, 63, 75, 89, 107, 115, 132, 151, 171, 188, 206, 221, 240],
    [9, 16, 29, 40, 56, 71, 88, 103, 119, 137, 154, 171, 189, 205, 222, 237],
    [16, 19, 36, 48, 57, 76, 87, 105, 118, 132, 150, 167, 185, 202, 218, 236],
    [12, 17, 29, 54, 71, 81, 94, 104, 126, 136, 149, 164, 182, 201, 221, 237],
    [15, 28, 47, 62, 79, 97, 115, 129, 142, 155, 168, 180, 194, 208, 223, 238],
    [8, 14, 30, 45, 62, 78, 94, 111, 127, 143, 159, 175, 192, 207, 223, 239],
    [17, 30, 49, 62, 79, 92, 107, 119, 132, 145, 160, 174, 190, 204, 220, 235],
    [14, 19, 36, 45, 61, 76, 91, 108, 121, 138, 154, 172, 189, 205, 222, 238],
    [12, 18, 31, 45, 60, 76, 91, 107, 123, 138, 154, 171, 187, 204, 221, 236],
    [13, 17, 31, 43, 53, 70, 83, 103, 114, 131, 149, 167, 185, 203, 220, 237],
    [17, 22, 35, 42, 58, 78, 93, 110, 125, 139, 155, 170, 188, 206, 224, 240],
    [8, 15, 34, 50, 67, 83, 99, 115, 131, 146, 162, 178, 193, 209, 224, 239],
    [13, 16, 41, 66, 73, 86, 95, 111, 128, 137, 150, 163, 183, 206, 225, 241],
    [17, 25, 37, 52, 63, 75, 92, 102, 119, 132, 144, 160, 175, 191, 212, 231],
    [19, 31, 49, 65, 83, 100, 117, 133, 147, 161, 174, 187, 200, 213, 227, 242],
    [18, 31, 52, 68, 88, 103, 117, 126, 138, 149, 163, 177, 192, 207, 223, 239],
    [16, 29, 47, 61, 76, 90, 106, 119, 133, 147, 161, 176, 193, 209, 224, 240],
    [15, 21, 35, 50, 61, 73, 86, 97, 110, 119, 129, 141, 175, 198, 218, 237],
];

/// Table 25: minimum NLSF spacings Q15, NB/MB
/// (11 entries, last is the gap to 32768) and WB (17).
const DELTA_MIN_NBMB: [i32; 11] = [250, 3, 6, 3, 3, 3, 4, 3, 3, 3, 461];
const DELTA_MIN_WB: [i32; 17] = [100, 3, 40, 3, 3, 3, 5, 14, 14, 10, 11, 3, 8, 9, 7, 3, 347];

/// `ilog`: bit length (floor(log2(x)) + 1) for x > 0,
/// the sense the §4.2.7.5 formulas use.
fn ilog(x: u32) -> i32 {
    32i32.saturating_sub(x.leading_zeros() as i32)
}

/// Reconstruct and stabilize the normalized LSFs Q15
/// for one frame (§4.2.7.5.2-5.4). First `order`
/// entries valid.
pub fn reconstruct_nlsf_q15(
    bw: SilkBandwidth,
    stage1: usize,
    stage2: &[i32; 16],
) -> [i32; 16] {
    let stage1 = stage1.min(31);
    // Exact order by match: lpc_order()'s ensures is
    // only result <= 16, which left the index goals
    // below open; the values are the same.
    let order: usize = if bw == SilkBandwidth::Wide { 16 } else { 10 };
    let wide = bw == SilkBandwidth::Wide;
    // Stage-2 residual dequantization, backwards
    // through the prediction (§4.2.7.5.2). Counted
    // loop (was (0..order).rev(), whose iterator
    // state carries no bound for the tactic).
    let qstep: i64 = if wide { 9830 } else { 11796 };
    let mut res_q10 = [0i32; 16];
    for kk in 0..order {
        let k = order.saturating_sub(1).saturating_sub(kk);
        let pred = if k + 1 < order {
            let byte = if wide {
                PRED_SEL_WB
                    .get(stage1)
                    .copied()
                    .unwrap_or("")
                    .as_bytes()
                    .get(k)
                    .copied()
                    .unwrap_or(b'C')
            } else {
                PRED_SEL_NBMB
                    .get(stage1)
                    .copied()
                    .unwrap_or("")
                    .as_bytes()
                    .get(k)
                    .copied()
                    .unwrap_or(b'A')
            };
            // Table bytes are 'A'/'B' or 'C'/'D', so
            // sel is 0 or 1; saturating/min are
            // identity there and bound the index.
            let sel = (byte.saturating_sub(if wide { b'C' } else { b'A' }) as usize).min(1);
            let w = if wide {
                PRED_WB.get(sel).copied().unwrap_or([0; 15]).get(k).copied().unwrap_or(0)
            } else {
                PRED_NBMB.get(sel).copied().unwrap_or([0; 9]).get(k).copied().unwrap_or(0)
            };
            res_q10.get(k + 1).copied().unwrap_or(0).saturating_mul(w) >> 8
        } else {
            0
        };
        // Coded residuals are -10..=10 (opus-silk);
        // clamping crafted values is the identity on
        // parser output and stops overflow here.
        let i2 = stage2.get(k).copied().unwrap_or(0).min(10).max(-10) as i64;
        let sign = i2.signum();
        let term = (((i2 << 10).saturating_sub(sign.saturating_mul(102)))
            .saturating_mul(qstep))
            >> 16;
        let term = term.min(i32::MAX as i64).max(i32::MIN as i64) as i32;
        if let Some(slot) = res_q10.get_mut(k) {
            *slot = pred.saturating_add(term);
        }
    }
    // Stage-1 vector + IHMW-weighted residual
    // (§4.2.7.5.3).
    let mut nlsf = [0i32; 16];
    for k in 0..order {
        let cb_row = if wide {
            CB_WB.get(stage1).copied().unwrap_or([0; 16])
        } else {
            let mut row = [0i32; 16];
            let src = CB_NBMB.get(stage1).copied().unwrap_or([0; 10]);
            for t in 0..10 {
                if let Some(slot) = row.get_mut(t) {
                    *slot = src.get(t).copied().unwrap_or(0);
                }
            }
            row
        };
        let cb = cb_row.get(k).copied().unwrap_or(0);
        let cb_prev = if k == 0 {
            0
        } else {
            cb_row.get(k.saturating_sub(1)).copied().unwrap_or(0)
        };
        let cb_next = if k + 1 == order {
            256
        } else {
            cb_row.get(k + 1).copied().unwrap_or(0)
        };
        // Codebook rows strictly increase from > 0 to
        // < 256 (synth_table_check), so both gaps are
        // at least 1; max(1) is identity there and
        // states the denominators' bound.
        let gap_prev = cb.saturating_sub(cb_prev).max(1);
        let gap_next = cb_next.saturating_sub(cb).max(1);
        let w2_sum = (1024 / gap_prev).saturating_add(1024 / gap_next);
        let w2_q18 = (w2_sum.max(0) as u32).saturating_mul(65536);
        let i = ilog(w2_q18).min(32).max(0);
        // w2_q18 >= 8 * 65536 here (gaps <= 256), so
        // i >= 20 and both shift amounts are already
        // in range; the clamps only state it.
        let f = ((w2_q18 >> (i.saturating_sub(8).min(31).max(0) as u32)) & 127) as i32;
        let y_base: i32 = if i & 1 != 0 { 32768 } else { 46214 };
        let y = y_base >> ((32i32.saturating_sub(i) >> 1).min(31).max(0) as u32);
        let w_q9 = y
            .saturating_add((213i32.saturating_mul(f).saturating_mul(y)) >> 16)
            .max(1);
        let v = cb
            .saturating_mul(128)
            .saturating_add(
                res_q10.get(k).copied().unwrap_or(0).saturating_mul(16384) / w_q9,
            )
            .min(32767)
            .max(0);
        if let Some(slot) = nlsf.get_mut(k) {
            *slot = v;
        }
    }
    stabilize_nlsf(&mut nlsf, order, wide);
    nlsf
}

/// Table 25 minimum spacing at position k (0 past
/// the table; callers pass k <= order <= 16, where
/// the entries are the coded spacings).
fn delta_min(wide: bool, k: usize) -> i32 {
    if wide {
        DELTA_MIN_WB.get(k).copied().unwrap_or(0)
    } else {
        DELTA_MIN_NBMB.get(k).copied().unwrap_or(0)
    }
}

/// NLSF value at signed position k with the §4.2.7.5.4
/// boundary values (0 below, 32768 at/above order).
fn nlsf_at(nlsf: &[i32; 16], order: usize, k: i32) -> i32 {
    if k < 0 {
        0
    } else if k as usize >= order {
        32768
    } else {
        nlsf.get(k as usize).copied().unwrap_or(0)
    }
}

/// §4.2.7.5.4 stabilization: up to 20 minimal
/// adjustments, then the sort/forward/backward
/// fallback (identity when already satisfied).
fn stabilize_nlsf(nlsf: &mut [i32; 16], order: usize, wide: bool) {
    // Callers pass 10 or 16; anything else is treated
    // as NB/MB order, as lpc_from_nlsf_q15 does.
    let order: usize = if order == 16 { 16 } else { 10 };
    // Round 33: branch-fact form for the sort slice
    // goal (identity: order is 10 or 16 above).
    let order: usize = if order == 10 || order == 16 { order } else { 10 };
    // Round 33 iteration 3: counted exclusive ranges
    // (0..=order / ..=order are inclusive iterators
    // with no i/t field in the loop record, so the
    // invariants did not typecheck). order_plus is
    // order + 1 as a literal branch fact (11 or 17);
    // the sequences are identical.
    let order_plus: usize = if order == 16 { 17 } else { 11 };
    // Explicit usize: the bare 0..20 infers i32,
    // whose loop variable is signed in the model
    // and does not fit the counter invariant.
    for _step in 0..20usize {
        // Index i with the smallest spacing violation.
        let mut worst_i = 0usize;
        let mut worst = i32::MAX;
        for i in 0..order_plus {
            let v = nlsf_at(nlsf, order, i.min(16) as i32)
                .saturating_sub(nlsf_at(nlsf, order, i.min(16) as i32 - 1))
                .saturating_sub(delta_min(wide, i));
            if v < worst {
                worst = v;
                worst_i = i;
            }
        }
        if worst >= 0 {
            break;
        }
        let i = worst_i.min(order);
        if i == 0 {
            if let Some(slot) = nlsf.get_mut(0) {
                *slot = delta_min(wide, 0);
            }
        } else if i == order {
            if let Some(slot) = nlsf.get_mut(order.saturating_sub(1)) {
                *slot = 32768i32.saturating_sub(delta_min(wide, order));
            }
        } else {
            // Spacing sums by counted loops (was
            // (0..i).map(&delta).sum(), a closure loop
            // with no bound in reach).
            let mut sum_lo = 0i32;
            for t in 0..i {
                sum_lo = sum_lo.saturating_add(delta_min(wide, t));
            }
            let mut sum_hi = 0i32;
            for t in i.saturating_add(1)..order_plus {
                sum_hi = sum_hi.saturating_add(delta_min(wide, t));
            }
            let half = delta_min(wide, i) >> 1;
            let min_center = half.saturating_add(sum_lo);
            let max_center = 32768i32.saturating_sub(half).saturating_sub(sum_hi);
            // Total spacing is under 800, so
            // min_center < max_center and min/max is
            // the clamp it replaces.
            let center = ((nlsf
                .get(i.saturating_sub(1))
                .copied()
                .unwrap_or(0)
                .saturating_add(nlsf.get(i).copied().unwrap_or(0))
                .saturating_add(1))
                >> 1)
                .min(max_center)
                .max(min_center);
            let lo = center.saturating_sub(half);
            if let Some(slot) = nlsf.get_mut(i.saturating_sub(1)) {
                *slot = lo;
            }
            if let Some(slot) = nlsf.get_mut(i) {
                *slot = lo.saturating_add(delta_min(wide, i));
            }
        }
    }
    // Fallback: sort, then enforce spacings forward
    // and backward.
    nlsf[..order].sort_unstable();
    for k in 0..order {
        let lo = nlsf_at(nlsf, order, k.min(16) as i32 - 1)
            .saturating_add(delta_min(wide, k));
        if nlsf.get(k).copied().unwrap_or(0) < lo {
            if let Some(slot) = nlsf.get_mut(k) {
                *slot = lo;
            }
        }
    }
    for kk in 0..order {
        let k = order.saturating_sub(1).saturating_sub(kk);
        let hi = nlsf_at(nlsf, order, k.min(15) as i32 + 1)
            .saturating_sub(delta_min(wide, k + 1));
        if nlsf.get(k).copied().unwrap_or(0) > hi {
            if let Some(slot) = nlsf.get_mut(k) {
                *slot = hi;
            }
        }
    }
}

// ---------- NLSF to LPC (§4.2.7.5.6-5.8) ----------

/// Table 27: LSF ordering for polynomial evaluation.
const ORDER_NBMB: [usize; 10] = [0, 9, 6, 3, 4, 5, 8, 1, 2, 7];
const ORDER_WB: [usize; 16] = [0, 15, 8, 7, 4, 11, 12, 3, 2, 13, 10, 5, 6, 9, 14, 1];

/// Table 28: Q12 cosine table, cos(pi * i / 128).
const COS_Q12: [i32; 129] = [
    4096, 4095, 4091, 4085, 4076, 4065, 4052, 4036, 4017, 3997, 3973, 3948, 3920, 3889, 3857,
    3822, 3784, 3745, 3703, 3659, 3613, 3564, 3513, 3461, 3406, 3349, 3290, 3229, 3166, 3102,
    3035, 2967, 2896, 2824, 2751, 2676, 2599, 2520, 2440, 2359, 2276, 2191, 2106, 2019, 1931,
    1842, 1751, 1660, 1568, 1474, 1380, 1285, 1189, 1093, 995, 897, 799, 700, 601, 501, 401,
    301, 201, 101, 0, -101, -201, -301, -401, -501, -601, -700, -799, -897, -995, -1093,
    -1189, -1285, -1380, -1474, -1568, -1660, -1751, -1842, -1931, -2019, -2106, -2191,
    -2276, -2359, -2440, -2520, -2599, -2676, -2751, -2824, -2896, -2967, -3035, -3102,
    -3166, -3229, -3290, -3349, -3406, -3461, -3513, -3564, -3613, -3659, -3703, -3745,
    -3784, -3822, -3857, -3889, -3920, -3948, -3973, -3997, -4017, -4036, -4052, -4065,
    -4076, -4085, -4091, -4095, -4096,
];

/// One P or Q polynomial (first `d2 + 1` coefficients,
/// Q16) from the reordered cosines of one parity
/// (§4.2.7.5.6 recurrence).
fn find_poly(c_q17: &[i32; 16], parity: usize, d2: usize) -> [i32; 9] {
    // Callers pass parity 0/1 and d2 5 or 8.
    let parity = parity.min(1);
    let d2: usize = if d2 == 8 { 8 } else { 5 };
    let mut prev = [0i32; 9];
    prev[0] = 1 << 16;
    if let Some(slot) = prev.get_mut(1) {
        *slot = c_q17.get(parity).copied().unwrap_or(0).saturating_neg();
    }
    for k in 1..d2 {
        let mut cur = [0i32; 9];
        for j in 0..k.saturating_add(2) {
            // p[k-1][j] with the symmetry extension
            // p[k-1][k+1] = p[k-1][k-1].
            let pj = if j <= k {
                prev.get(j).copied().unwrap_or(0)
            } else {
                prev.get(k.saturating_sub(1)).copied().unwrap_or(0)
            };
            let pj2 = if j >= 2 {
                prev.get(j.saturating_sub(2)).copied().unwrap_or(0)
            } else {
                0
            };
            let pj1 = if j >= 1 {
                prev.get(j.saturating_sub(1)).copied().unwrap_or(0)
            } else {
                0
            };
            let c = c_q17
                .get(k.saturating_mul(2).saturating_add(parity))
                .copied()
                .unwrap_or(0);
            let term = ((c as i64)
                .saturating_mul(pj1 as i64)
                .saturating_add(32768)
                >> 16)
                .min(i32::MAX as i64)
                .max(i32::MIN as i64) as i32;
            if let Some(slot) = cur.get_mut(j) {
                *slot = pj.saturating_add(pj2).saturating_sub(term);
            }
        }
        prev = cur;
    }
    prev
}

/// Bandwidth expansion in place on Q17 coefficients
/// (§4.2.7.5.7): a[k] *= chirp^(k+1), chirp = sc0/65536.
fn bw_expander_32(a_q17: &mut [i32; 16], order: usize, sc0_q16: i32) {
    // Chirp factor is at most 1 in both callers.
    let sc0_q16 = sc0_q16.min(65536).max(0);
    let mut sc = sc0_q16 as i64;
    for k in 0..order.min(16) {
        let a = a_q17.get(k).copied().unwrap_or(0);
        let v = ((a as i64).saturating_mul(sc) >> 16)
            .min(i32::MAX as i64)
            .max(i32::MIN as i64) as i32;
        if let Some(slot) = a_q17.get_mut(k) {
            *slot = v;
        }
        // sc stays within [0, 65536] on reachable
        // values; saturating states the bound the
        // plain multiply's overflow goal needed.
        sc = ((sc0_q16 as i64).saturating_mul(sc).saturating_add(32768)) >> 16;
    }
}

/// Inverse prediction gain Q30, or 0 when the filter
/// is judged unstable (§4.2.7.5.8 fixed-point
/// Levinson recurrence on the Q12 coefficients).
fn lpc_inverse_pred_gain_q30(a_q12: &[i32; 16], order: usize) -> i32 {
    let order = order.min(16);
    let mut dc_resp = 0i32;
    for k in 0..order {
        dc_resp = dc_resp.saturating_add(a_q12.get(k).copied().unwrap_or(0));
    }
    if dc_resp > 4096 {
        return 0;
    }
    let mut a_q24 = [0i64; 16];
    for k in 0..order {
        if let Some(slot) = a_q24.get_mut(k) {
            *slot = (a_q12.get(k).copied().unwrap_or(0) as i64) << 12;
        }
    }
    let mut inv_gain_q30: i64 = 1 << 30;
    for kk in 0..order {
        let k = order.saturating_sub(1).saturating_sub(kk);
        let ak = a_q24.get(k).copied().unwrap_or(0);
        if ak.saturating_abs() > 16_773_022 {
            return 0;
        }
        let rc_q31 = ak.saturating_neg().saturating_mul(128);
        let div_q30: i64 = (1i64 << 30)
            .saturating_sub(rc_q31.saturating_mul(rc_q31) >> 32);
        // Unreachable given the |a_q24| bound above
        // (div_q30 >= 536765 there); stated so the
        // shifts/division below are visibly safe.
        if div_q30 < 32768 {
            return 0;
        }
        inv_gain_q30 = (inv_gain_q30.saturating_mul(div_q30) >> 32) << 2;
        if inv_gain_q30 < 107_374 {
            return 0;
        }
        if k > 0 {
            // div_q30 is in [32768, 2^30] here, so
            // b1 is in [16, 31]; the clamps state the
            // shift bounds and are identity there.
            let b1 = ilog(div_q30.min(u32::MAX as i64).max(0) as u32)
                .min(31)
                .max(16);
            let b2 = b1.saturating_sub(16);
            let inv_qb2: i64 = ((1i64 << 29) - 1)
                / (div_q30 >> ((b2.saturating_add(1)).min(63).max(0) as u32)).max(1);
            let err_q29: i64 = (1i64 << 29).saturating_sub(
                (div_q30 << ((15i32.saturating_sub(b2)).min(63).max(0) as u32))
                    .saturating_mul(inv_qb2)
                    >> 16,
            );
            let gain_qb1: i64 = inv_qb2
                .saturating_mul(65536)
                .saturating_add(err_q29.saturating_mul(inv_qb2) >> 13);
            let mut next = [0i64; 16];
            for n in 0..k {
                let num = a_q24.get(n).copied().unwrap_or(0).saturating_sub(
                    (a_q24
                        .get(k.saturating_sub(n).saturating_sub(1))
                        .copied()
                        .unwrap_or(0)
                        .saturating_mul(rc_q31)
                        .saturating_add(1 << 30))
                        >> 31,
                );
                let v = (num
                    .saturating_mul(gain_qb1)
                    .saturating_add(1i64 << ((b1 - 1).min(63).max(0) as u32)))
                    >> (b1.min(63).max(0) as u32);
                if let Some(slot) = next.get_mut(n) {
                    *slot = v;
                }
            }
            a_q24 = next;
        }
    }
    // inv_gain_q30 only shrinks from 2^30 above;
    // the clamp states the cast bound.
    inv_gain_q30.min(i32::MAX as i64).max(i32::MIN as i64) as i32
}

/// Convert stabilized NLSFs Q15 to LPC coefficients
/// Q12 (§4.2.7.5.6-5.8), including range and
/// prediction-gain limiting. First `order` valid.
pub fn lpc_from_nlsf_q15(nlsf_q15: &[i32; 16], order: usize) -> [i32; 16] {
    let order: usize = if order == 16 { 16 } else { 10 };
    let d2 = order / 2;
    // Reordered, table-approximated cosines Q17.
    let mut c_q17 = [0i32; 16];
    for k in 0..order {
        let pos = if order == 16 {
            ORDER_WB.get(k).copied().unwrap_or(0)
        } else {
            ORDER_NBMB.get(k).copied().unwrap_or(0)
        };
        let nlsf_k = nlsf_q15.get(k).copied().unwrap_or(0);
        let i = (nlsf_k >> 8).min(127).max(0) as usize;
        let f = nlsf_k & 255;
        let cos_i = COS_Q12.get(i).copied().unwrap_or(0);
        let cos_next = COS_Q12.get(i.saturating_add(1)).copied().unwrap_or(0);
        let v = (cos_i
            .saturating_mul(256)
            .saturating_add(cos_next.saturating_sub(cos_i).saturating_mul(f))
            .saturating_add(4))
            >> 3;
        if let Some(slot) = c_q17.get_mut(pos) {
            *slot = v;
        }
    }
    let p = find_poly(&c_q17, 0, d2);
    let q = find_poly(&c_q17, 1, d2);
    let mut a_q17 = [0i32; 16];
    for k in 0..d2 {
        // Saturating: alternating-extreme NLSFs make
        // the exact sum exceed i32 (was a panic with
        // overflow checks); genuine coefficients are
        // far inside the range, so this is identity
        // on parser-derived input.
        let q1 = q.get(k.saturating_add(1)).copied().unwrap_or(0);
        let q0 = q.get(k).copied().unwrap_or(0);
        let p1 = p.get(k.saturating_add(1)).copied().unwrap_or(0);
        let p0 = p.get(k).copied().unwrap_or(0);
        if let Some(slot) = a_q17.get_mut(k) {
            *slot = q1
                .saturating_sub(q0)
                .saturating_neg()
                .saturating_sub(p1.saturating_add(p0));
        }
        if let Some(slot) = a_q17.get_mut(order.saturating_sub(k).saturating_sub(1)) {
            *slot = q1
                .saturating_sub(q0)
                .saturating_sub(p1.saturating_add(p0));
        }
    }
    // Limit coefficient range (§4.2.7.5.7): up to 10
    // rounds of bandwidth expansion, then saturation
    // in the Q12 domain if it still overflows.
    for round in 0..10 {
        let mut maxabs_q17 = 0i32;
        let mut max_k = 0usize;
        for k in 0..order {
            let a = a_q17.get(k).copied().unwrap_or(0).saturating_abs();
            if a > maxabs_q17 {
                maxabs_q17 = a;
                max_k = k;
            }
        }
        let maxabs_q12 = ((maxabs_q17.saturating_add(16)) >> 5).min(163_838);
        if maxabs_q12 <= 32767 {
            break;
        }
        // max_k < order <= 16 on reachable values;
        // the min states the cast/multiply bounds.
        let denom = (maxabs_q12
            .saturating_mul(max_k.min(15) as i32 + 1)
            >> 2)
            .max(1);
        let numer = ((maxabs_q12.saturating_sub(32767)) as i64)
            .saturating_mul(16384)
            .min(i32::MAX as i64)
            .max(i32::MIN as i64) as i32;
        let sc0 = 65470i32.saturating_sub(numer / denom);
        bw_expander_32(&mut a_q17, order, sc0);
        if round == 9 {
            for k in 0..order {
                let a = a_q17.get(k).copied().unwrap_or(0);
                if let Some(slot) = a_q17.get_mut(k) {
                    *slot = ((a.saturating_add(16)) >> 5)
                        .min(32767)
                        .max(-32768)
                        .saturating_mul(32);
                }
            }
        }
    }
    // Limit prediction gain (§4.2.7.5.8): up to 16
    // rounds, chirp approaching 0 (all-zero filter)
    // on the last. Chirp table is 65536 - (2 << i).
    const CHIRP: [i32; 16] = [
        65534, 65532, 65528, 65520, 65504, 65472, 65408, 65280, 65024, 64512, 63488,
        61440, 57344, 49152, 32768, 0,
    ];
    for i in 0..16 {
        let mut a_q12 = [0i32; 16];
        for k in 0..order {
            if let Some(slot) = a_q12.get_mut(k) {
                *slot = a_q17.get(k).copied().unwrap_or(0).saturating_add(16) >> 5;
            }
        }
        if lpc_inverse_pred_gain_q30(&a_q12, order) > 0 {
            return a_q12;
        }
        bw_expander_32(&mut a_q17, order, CHIRP.get(i).copied().unwrap_or(0));
    }
    [0; 16]
}

/// Deterministic table sanity for the host test:
/// (codebook rows strictly increasing, total rows),
/// plus prediction-selection string lengths folded
/// into the same count. Counted loops with get()
/// throughout (the windows/all/iter forms left
/// closure requires goals the tactic cannot see
/// into); saturating counters state the bounds.
pub fn synth_table_check() -> (usize, usize) {
    let mut ok = 0usize;
    let mut total = 0usize;
    for r in 0usize..32 {
        total = total.saturating_add(1);
        let row = CB_NBMB.get(r).copied().unwrap_or([0; 10]);
        let mut good = row.get(0).copied().unwrap_or(0) > 0
            && row.get(9).copied().unwrap_or(0) < 256;
        for w in 0usize..9 {
            if !(row.get(w).copied().unwrap_or(0)
                < row.get(w.saturating_add(1)).copied().unwrap_or(0))
            {
                good = false;
            }
        }
        if good {
            ok = ok.saturating_add(1);
        }
    }
    for r in 0usize..32 {
        total = total.saturating_add(1);
        let row = CB_WB.get(r).copied().unwrap_or([0; 16]);
        let mut good = row.get(0).copied().unwrap_or(0) > 0
            && row.get(15).copied().unwrap_or(0) < 256;
        for w in 0usize..15 {
            if !(row.get(w).copied().unwrap_or(0)
                < row.get(w.saturating_add(1)).copied().unwrap_or(0))
            {
                good = false;
            }
        }
        if good {
            ok = ok.saturating_add(1);
        }
    }
    for r in 0usize..32 {
        total = total.saturating_add(1);
        let s = PRED_SEL_NBMB.get(r).copied().unwrap_or("");
        let mut good = s.len() == 9;
        for w in 0usize..9 {
            let b = s.as_bytes().get(w).copied().unwrap_or(0);
            if !(b == b'A' || b == b'B') {
                good = false;
            }
        }
        if good {
            ok = ok.saturating_add(1);
        }
    }
    for r in 0usize..32 {
        total = total.saturating_add(1);
        let s = PRED_SEL_WB.get(r).copied().unwrap_or("");
        let mut good = s.len() == 15;
        for w in 0usize..15 {
            let b = s.as_bytes().get(w).copied().unwrap_or(0);
            if !(b == b'C' || b == b'D') {
                good = false;
            }
        }
        if good {
            ok = ok.saturating_add(1);
        }
    }
    total = total.saturating_add(1);
    let mut good = COS_Q12.get(0).copied().unwrap_or(0) == 4096
        && COS_Q12.get(64).copied().unwrap_or(0) == 0
        && COS_Q12.get(128).copied().unwrap_or(0) == -4096;
    for w in 0usize..128 {
        if !(COS_Q12.get(w).copied().unwrap_or(0)
            >= COS_Q12.get(w.saturating_add(1)).copied().unwrap_or(0))
        {
            good = false;
        }
    }
    if good {
        ok = ok.saturating_add(1);
    }
    (ok, total)
}

// ---------- Excitation + synthesis (§4.2.7.8.6, §4.2.7.9) ----------

/// Table 53 quantization offset Q23 by signal type
/// and offset type.
fn quant_offset_q23(signal: SignalType, high: bool) -> i32 {
    match (signal, high) {
        (SignalType::Voiced, false) => 8,
        (SignalType::Voiced, true) => 25,
        (_, false) => 25,
        (_, true) => 60,
    }
}

/// Dequantize the excitation pulses to e_Q23 values
/// as f32 (value / 2^23), with the LCG sign dither
/// (§4.2.7.8.6). Only `frame_samples` entries are
/// produced; extra coded pulses (10 ms MB) are
/// discarded as the RFC directs.
fn excitation(frame: &SilkFrame, out: &mut [f32; MAX_FRAME_SAMPLES]) {
    let offset = quant_offset_q23(frame.signal, frame.quant_offset_high);
    let mut seed = frame.lcg_seed as u32;
    for i in 0..frame.frame_samples.min(MAX_FRAME_SAMPLES) {
        let raw = frame.pulses.get(i).copied().unwrap_or(0);
        // Saturating, not wrapping: a corrupt stream
        // can saturate pulses at the i32 extremes in
        // opus-silk; identity for |raw| <= 8388607.
        let mut e = raw
            .saturating_mul(256)
            .saturating_sub(raw.signum().saturating_mul(20))
            .saturating_add(offset);
        seed = seed.wrapping_mul(196_314_165).wrapping_add(907_633_515);
        if seed & 0x8000_0000 != 0 {
            e = e.saturating_neg();
        }
        // Wrapping i32 -> u32 by bytes: the direct
        // cast's FitsUnsigned goal is false for
        // negative pulses; the bits are the same.
        seed = seed.wrapping_add(u32::from_le_bytes(raw.to_le_bytes()));
        let e_f = i32_to_f32(e);
        let v = if e_f >= -2147483648.0 && e_f <= 2147483648.0 {
            e_f / 8388608.0
        } else {
            0.0
        };
        if let Some(slot) = out.get_mut(i) {
            *slot = v;
        }
    }
}

/// Per-channel synthesis state: previous stabilized
/// NLSFs (for interpolation) and the clamped-output /
/// unclamped-LPC histories rewhitening reads.
#[derive(Debug, Clone)]
struct ChanState {
    prev_nlsf_q15: Option<[i32; 16]>,
    out_hist: [f32; HISTORY],
    lpc_hist: [f32; HISTORY],
}

impl Default for ChanState {
    fn default() -> Self {
        ChanState {
            prev_nlsf_q15: None,
            out_hist: [0.0; HISTORY],
            lpc_hist: [0.0; HISTORY],
        }
    }
}

/// Reconstruct one regular SILK frame (one channel,
/// one interval) to internal-rate samples. Returns
/// the sample count (`frame.frame_samples` clamped
/// to the coded domain, so 2..=320).
fn synth_frame(
    state: &mut ChanState,
    bw: SilkBandwidth,
    frame: &SilkFrame,
    out_samples: &mut [f32; MAX_FRAME_SAMPLES],
) -> usize
{
    // Exact order by match (lpc_order()'s ensures is
    // only result <= 16).
    let order: usize = if bw == SilkBandwidth::Wide { 16 } else { 10 };
    // Crafted pub fields are clamped to the coded
    // domain (identity on opus-silk output: lengths
    // 80..=320 by bandwidth, subframes 2 or 4).
    let len = frame.frame_samples.min(MAX_FRAME_SAMPLES).max(2);
    // Round 33: restate the clamp as a branch fact
    // for the slice-copy and ensures goals.
    let len = if len >= 2 && len <= 320 { len } else { 2 };
    let subframes = if frame.subframes == 2 { 2 } else { 4 };
    let sub_len = len / subframes;
    let nlsf = reconstruct_nlsf_q15(bw, frame.nlsf_stage1, &frame.nlsf_stage2);
    // LPC coefficients for the second half (and the
    // whole frame when not interpolating), plus the
    // interpolated set for the first half of a 20 ms
    // frame with factor < 4 (§4.2.7.5.5).
    let a_final = lpc_from_nlsf_q15(&nlsf, order);
    let interp = frame.lsf_interp_effective.unwrap_or(4);
    let a_interp = if subframes == 4 && interp < 4 {
        match state.prev_nlsf_q15 {
            Some(prev) => {
                let mut n1 = [0i32; 16];
                for k in 0..order {
                    let prev_k = prev.get(k).copied().unwrap_or(0);
                    let nlsf_k = nlsf.get(k).copied().unwrap_or(0);
                    let v = prev_k.saturating_add(
                        (interp as i32)
                            .saturating_mul(nlsf_k.saturating_sub(prev_k))
                            >> 2,
                    );
                    if let Some(slot) = n1.get_mut(k) {
                        *slot = v;
                    }
                }
                Some(lpc_from_nlsf_q15(&n1, order))
            }
            None => None,
        }
    } else {
        None
    };

    let mut exc = [0.0f32; MAX_FRAME_SAMPLES];
    excitation(frame, &mut exc);

    // Work arrays with HISTORY samples of history in
    // front: index HISTORY + i is frame sample i.
    // All indices below are in this usize domain
    // (the signed i domain and the `at` closure left
    // closure-requires and cast goals open).
    let mut out = [0.0f32; HISTORY + MAX_FRAME_SAMPLES];
    let mut lpc = [0.0f32; HISTORY + MAX_FRAME_SAMPLES];
    let mut res = [0.0f32; HISTORY + MAX_FRAME_SAMPLES];
    out[..HISTORY].copy_from_slice(&state.out_hist);
    lpc[..HISTORY].copy_from_slice(&state.lpc_hist);

    for s in 0..subframes {
        let j = s.saturating_mul(sub_len);
        let a_q12 = if s < 2 {
            a_interp.as_ref().unwrap_or(&a_final)
        } else {
            &a_final
        };
        // Coded gains are gain_q16(0..=63); a zero or
        // negative crafted gain divided by zero in
        // rewhitening and produced non-finite PCM.
        let gain_i = frame
            .gains_q16
            .get(s)
            .copied()
            .unwrap_or(81920)
            .min(1_686_110_208)
            .max(81920);
        let gain_q16 = i32_to_f32(gain_i);
        let gain_q16 = if gain_q16 >= 81920.0 && gain_q16 <= 1686110208.0 {
            gain_q16
        } else {
            81920.0
        };
        if frame.signal == SignalType::Voiced {
            // Coded lags are clamped per bandwidth to
            // 16..=288 in opus-silk; outside that the
            // history indices below leave the buffers.
            let lag = frame
                .pitch_lags
                .get(s)
                .copied()
                .unwrap_or(16)
                .min(288)
                .max(16) as usize;
            // §4.2.7.9.1: where the rewhitening source
            // switches from clamped output to the
            // unclamped LPC signal, and the LTP scale.
            // out_end is 2*sub_len in the interpolating
            // case (j - (s-2)*sub_len with j = s*sub_len
            // for s in {2, 3}), else 0.
            let (out_end, ltp_scale_q14) = if s >= 2 && interp < 4 {
                (sub_len.saturating_mul(2), 16384)
            } else {
                (0, frame.ltp_scaling_q14.min(16384).max(0))
            };
            // Rewhiten clamped output before out_end:
            // frame indices j-lag-2 .. out_end, i.e.
            // work indices HISTORY+j-lag-2 ..
            // HISTORY+out_end (HISTORY >= lag+2, so
            // the start is a plain usize).
            let start = (HISTORY + j).saturating_sub(lag).saturating_sub(2);
            let end = HISTORY.saturating_add(out_end);
            for idx in start..end.min(HISTORY + MAX_FRAME_SAMPLES) {
                // out history is finite-clamped to
                // [-1, 1] wherever it is written.
                let mut acc = finite_clamp(out.get(idx).copied().unwrap_or(0.0), 1.0);
                for k in 0..order {
                    let x = out
                        .get(idx.saturating_sub(k).saturating_sub(1))
                        .copied()
                        .unwrap_or(0.0);
                    let coef = coef_q12(a_q12.get(k).copied().unwrap_or(0));
                    acc = f32_mac_sub(acc, x, coef);
                }
                // (4 * ltp_scale / gain) * clamp(acc):
                // single operations with literal bounds
                // (ltp_scale in [0, 16384], gain in
                // [81920, 1.7e9], acc clamped to 1, so
                // every guard is identity reachable).
                let scale_f = i32_to_f32(ltp_scale_q14);
                let num = if scale_f >= 0.0 && scale_f <= 16384.0 {
                    4.0 * scale_f
                } else {
                    0.0
                };
                // Gain bounds restated in the guard
                // (identity: gain_q16 is clamped to
                // [81920, 1686110208] above) so the
                // division's NotNan goal has both
                // operands' literal bounds in reach.
                let ratio = if num >= 0.0 && num <= 65536.0
                    && gain_q16 >= 81920.0
                    && gain_q16 <= 1686110208.0
                {
                    num / gain_q16
                } else {
                    0.0
                };
                let acc_c = finite_clamp(acc, 1.0);
                let prod = if ratio >= 0.0 && ratio <= 1.0 && acc_c >= -1.0 && acc_c <= 1.0 {
                    ratio * acc_c
                } else {
                    0.0
                };
                if let Some(slot) = res.get_mut(idx) {
                    *slot = finite_clamp(prod, 1.0e15);
                }
            }
            // Rewhiten unclamped LPC signal from
            // out_end to the subframe start.
            for idx in HISTORY.saturating_add(out_end)..HISTORY.saturating_add(j) {
                // lpc history is finite-clamped to
                // +/-1e12 wherever it is written.
                let mut acc =
                    finite_clamp(lpc.get(idx).copied().unwrap_or(0.0), 1.0e12);
                for k in 0..order {
                    let x = lpc
                        .get(idx.saturating_sub(k).saturating_sub(1))
                        .copied()
                        .unwrap_or(0.0);
                    let coef = coef_q12(a_q12.get(k).copied().unwrap_or(0));
                    acc = f32_mac_sub(acc, x, coef);
                }
                let ratio = if gain_q16 >= 81920.0
                    && gain_q16 <= 1686110208.0
                {
                    65536.0 / gain_q16
                } else {
                    0.0
                };
                let prod = if ratio >= 0.0 && ratio <= 1.0
                    && acc >= -1.2676506002282294e30
                    && acc <= 1.2676506002282294e30
                {
                    ratio * acc
                } else {
                    0.0
                };
                if let Some(slot) = res.get_mut(idx) {
                    *slot = finite_clamp(prod, 1.0e15);
                }
            }
            // LTP filter over the residual history.
            for n in 0..sub_len {
                let idx = HISTORY.saturating_add(j).saturating_add(n);
                // Excitation is e / 2^23 with e an i32,
                // so |exc| <= 256.
                let mut acc = finite_clamp(
                    exc.get(j.saturating_add(n)).copied().unwrap_or(0.0),
                    512.0,
                );
                for k in 0..5 {
                    let x = res
                        .get(
                            idx.saturating_add(2)
                                .saturating_sub(lag)
                                .saturating_sub(k),
                        )
                        .copied()
                        .unwrap_or(0.0);
                    let tap = tap_q7(
                        frame
                            .ltp_taps_q7
                            .get(s)
                            .copied()
                            .unwrap_or([0; 5])
                            .get(k)
                            .copied()
                            .unwrap_or(0),
                    );
                    acc = f32_mac(acc, x, tap);
                }
                if let Some(slot) = res.get_mut(idx) {
                    *slot = finite_clamp(acc, 1.0e15);
                }
            }
        } else {
            for n in 0..sub_len {
                let v = exc.get(j.saturating_add(n)).copied().unwrap_or(0.0);
                if let Some(slot) = res.get_mut(HISTORY.saturating_add(j).saturating_add(n)) {
                    *slot = v;
                }
            }
        }
        // LPC synthesis (§4.2.7.9.2).
        for n in 0..sub_len {
            let idx = HISTORY.saturating_add(j).saturating_add(n);
            let gain_ratio = if gain_q16 >= 81920.0
                && gain_q16 <= 1686110208.0
            {
                gain_q16 / 65536.0
            } else {
                0.0
            };
            let res_v = res.get(idx).copied().unwrap_or(0.0);
            // gain_ratio in [1.25, 25728], res is
            // finite-clamped to +/-1e15 (or excitation,
            // |.| <= 256), so the product guard is
            // identity on reachable values.
            // finite_clamp states the accumulator
            // bound the synthesis loop invariant
            // carries (its ensures is +/-2^100);
            // identity reachable: the guarded
            // product is at most 32768 * 1e15.
            let mut acc = finite_clamp(
                if gain_ratio >= 0.0 && gain_ratio <= 32768.0
                    && res_v >= -1.0e15
                    && res_v <= 1.0e15
                {
                    gain_ratio * res_v
                } else {
                    0.0
                },
                1.0e30,
            );
            for k in 0..order {
                let x = lpc
                    .get(idx.saturating_sub(k).saturating_sub(1))
                    .copied()
                    .unwrap_or(0.0);
                let coef = coef_q12(a_q12.get(k).copied().unwrap_or(0));
                acc = f32_mac(acc, x, coef);
            }
            // Bound the unclamped LPC history far above
            // any genuine level so feedback through it
            // can never reach infinity/NaN.
            if let Some(slot) = lpc.get_mut(idx) {
                *slot = finite_clamp(acc, 1.0e12);
            }
            if let Some(slot) = out.get_mut(idx) {
                *slot = finite_clamp(acc, 1.0);
            }
        }
    }

    out_samples[..len].copy_from_slice(&out[HISTORY..HISTORY.saturating_add(len)]);
    // Save histories for the next frame.
    state
        .out_hist
        .copy_from_slice(&out[len..HISTORY.saturating_add(len)]);
    state
        .lpc_hist
        .copy_from_slice(&lpc[len..HISTORY.saturating_add(len)]);
    state.prev_nlsf_q15 = Some(nlsf);
    len
}

// ---------- Resampling to 48 kHz (§4.2.9) ----------

/// sin/cos in f64 by range reduction + Taylor, for
/// the resampler kernel (angles within a few pi).
/// Bound-guarded single operations throughout (the
/// imdct-fft proved form): the nested form left
/// cast/NotNan goals open, and `turns as f64` /
/// `x as i64` exact-conversion goals are false for
/// fractional values, so the integer part is read
/// from the bits (f64_trunc_i64, identical value).
/// Guards are identity on reachable angles
/// (|x| <= 100 by the entry clamp, |r| <= pi after
/// reduction, Taylor terms within +/-2).
fn sin_cos_f64(x: f64) -> (f64, f64) {
    const PI: f64 = core::f64::consts::PI;
    // Kernel angles only (|x| < 50); guard anyway.
    // Same clamp as before, branch form.
    let x = if x > 100.0 {
        100.0
    } else if x < -100.0 {
        -100.0
    } else if x == x {
        x
    } else {
        0.0
    };
    let denom = 2.0 * PI;
    if !(denom >= 6.0 && denom <= 7.0) {
        return (0.0, 1.0);
    }
    let q = x / denom;
    if !(q >= -100.0 && q <= 100.0) {
        return (0.0, 1.0);
    }
    let turns = f64_trunc_i64(q);
    if turns > 1000 || turns < -1000 {
        return (0.0, 1.0);
    }
    // |turns| <= 16 here, so the cast is exact.
    let turns_f = turns as f64;
    if !(turns_f >= -1000.0 && turns_f <= 1000.0) {
        return (0.0, 1.0);
    }
    let t1 = turns_f * 2.0;
    if !(t1 >= -2000.0 && t1 <= 2000.0) {
        return (0.0, 1.0);
    }
    let t2 = t1 * PI;
    if !(t2 >= -10000.0 && t2 <= 10000.0) {
        return (0.0, 1.0);
    }
    let mut r = x - t2;
    if !(r >= -10000.0 && r <= 10000.0) {
        return (0.0, 1.0);
    }
    if r > PI {
        r -= 2.0 * PI;
    } else if r < -PI {
        r += 2.0 * PI;
    }
    // Reduction lands in [-pi, pi]; the guard never
    // fires there and bounds r2 for the Taylor loops.
    if !(r >= -4.0 && r <= 4.0) {
        return (0.0, 1.0);
    }
    let r2 = r * r;
    if !(r2 >= 0.0 && r2 <= 16.0) {
        return (0.0, 1.0);
    }
    let mut s = r;
    let mut term = r;
    for n in 1usize..10 {
        // Min/max caps instead of guard-reset
        // branches (identity reachable; clamp(NaN)
        // is NaN and does not bound).
        term = term.min(10.0).max(-10.0);
        s = s.min(10.0).max(-10.0);
        let den = (((2 * n) * (2 * n + 1)) as f64).min(1000.0).max(1.0);
        let ratio = (-r2 / den).min(0.0).max(-16.0);
        term = (term * ratio).min(10.0).max(-10.0);
        s = (s + term).min(10.0).max(-10.0);
    }
    let mut c = 1.0f64;
    let mut term = 1.0f64;
    for n in 1usize..10 {
        term = term.min(10.0).max(-10.0);
        c = c.min(10.0).max(-10.0);
        let den = (((2 * n - 1) * (2 * n)) as f64).min(1000.0).max(1.0);
        let ratio = (-r2 / den).min(0.0).max(-16.0);
        term = (term * ratio).min(10.0).max(-10.0);
        c = (c + term).min(10.0).max(-10.0);
    }
    (s, c)
}

/// One channel's 8/12/16 kHz -> 48 kHz interpolator.
/// Integer ratios (6/4/3) with a precomputed
/// Hann-windowed sinc kernel per phase, DC-normalized
/// per phase, fixed delay of RESAMPLE_HALF internal
/// samples. Emits exactly `input * ratio` samples
/// per call, so packet durations are exact.
#[derive(Debug, Clone)]
struct Resampler {
    ratio: usize,
    /// kernel[phase][tap], tap 0 is the oldest input.
    kernel: [[f32; RESAMPLE_TAPS]; 6],
    /// Buffered input samples; `base` is the global
    /// input index of `buf[0]`.
    buf: Vec<f32>,
    base: i64,
    /// Global input index one past the last buffered.
    next_in: i64,
    /// Global output index of the next sample to emit.
    next_out: i64,
}

impl Resampler {
    fn new(ratio: usize) -> Self {
        let ratio = ratio.min(6).max(1);
        // Fractional centre shift (internal samples,
        // positive = more delay) aligning this
        // resampler's group delay to the reference
        // decoder's per-bandwidth delay (slice 16,
        // measured on libopus fixtures: WB output
        // was 4 samples early at 48 kHz, MB 6 late,
        // NB 32-33 late).
        let shift = match ratio {
            3 => 4.0 / 3.0,
            4 => -6.0 / 4.0,
            _ => -32.8 / 6.0,
        };
        let mut kernel = [[0.0f32; RESAMPLE_TAPS]; 6];
        for phase in 0..ratio {
            // phase < ratio <= 6, so both casts are
            // exact; the guards state the bounds the
            // division's NotNan goal needs.
            // Round 33: exact literals by match (the
            // usize -> f64 casts' exact-conversion
            // goals rest on min/max semantics);
            // identity: phase < ratio <= 6.
            let phase_f = match phase {
                0 => 0.0,
                1 => 1.0,
                2 => 2.0,
                3 => 3.0,
                4 => 4.0,
                5 => 5.0,
                _ => 6.0,
            };
            let ratio_f = match ratio {
                1 => 1.0,
                2 => 2.0,
                3 => 3.0,
                4 => 4.0,
                5 => 5.0,
                _ => 6.0,
            };
            let frac = if phase_f >= 0.0 && phase_f <= 6.0
                && ratio_f >= 1.0
                && ratio_f <= 6.0
            {
                phase_f / ratio_f
            } else {
                0.0
            };
            let mut sum = 0.0f64;
            for tap in 0..RESAMPLE_TAPS {
                // Output centre t (input units, before
                // the fixed delay) minus this tap's
                // input index: taps run from
                // floor(t)-HALF+1 to floor(t)+HALF.
                // Single operations with literal bounds:
                // frac in [0, 1), tap in [0, 20), shift
                // in [-5.5, 1.34], so d in (-21, 16).
                let tap_f = tap.min(20) as f64;
                let d0 = if frac >= 0.0 && frac <= 1.0 {
                    frac + 9.0
                } else {
                    9.0
                };
                let d1 = if d0 >= 0.0 && d0 <= 10.0
                    && tap_f >= 0.0
                    && tap_f <= 20.0
                {
                    d0 - tap_f
                } else {
                    0.0
                };
                let d = if d1 >= -20.0 && d1 <= 10.0
                    && shift >= -6.0
                    && shift <= 2.0
                {
                    d1 - shift
                } else {
                    0.0
                };
                let sinc = if d >= -1e-9 && d <= 1e-9 {
                    1.0
                } else if d >= -21.0 && d <= 16.0 {
                    let arg = core::f64::consts::PI * d;
                    let (s, _) = if arg >= -100.0 && arg <= 100.0 {
                        sin_cos_f64(arg)
                    } else {
                        (0.0, 1.0)
                    };
                    let denom = core::f64::consts::PI * d;
                    if s >= -2.0 && s <= 2.0
                        && (denom >= 1e-9 || denom <= -1e-9)
                        && denom >= -100.0
                        && denom <= 100.0
                    {
                        s / denom
                    } else {
                        0.0
                    }
                } else {
                    0.0
                };
                let w = if !(d > -10.0 && d < 10.0) {
                    0.0
                } else {
                    let arg0 = core::f64::consts::PI * d;
                    let arg = if arg0 >= -100.0 && arg0 <= 100.0 {
                        arg0 / 10.0
                    } else {
                        0.0
                    };
                    let (_, cw) = if arg >= -100.0 && arg <= 100.0 {
                        sin_cos_f64(arg)
                    } else {
                        (0.0, 1.0)
                    };
                    let half_cw = if cw >= -2.0 && cw <= 2.0 {
                        0.5 * cw
                    } else {
                        0.0
                    };
                    if half_cw >= -1.0 && half_cw <= 1.0 {
                        0.5 + half_cw
                    } else {
                        0.5
                    }
                };
                // sinc in about [-0.22, 1], w in [0, 1]:
                // the product guard is identity there.
                // f64 -> f32 by bits (exact-conversion
                // goal on the cast).
                let prod = if sinc >= -2.0 && sinc <= 2.0
                    && w >= -2.0
                    && w <= 2.0
                {
                    sinc * w
                } else {
                    0.0
                };
                if let Some(row) = kernel.get_mut(phase) {
                    if let Some(slot) = row.get_mut(tap) {
                        *slot = f64_to_f32_2(prod);
                    }
                }
                // Tiny helper: the bounded add's
                // NotNan goal sat past the tactic's
                // case-split depth in this context
                // (round 33; ai-knowledge idf_ratio
                // pattern). Identity reachable:
                // sum is capped to +/-32 below and
                // prod is in [-4, 4] by its guard.
                sum = bounded_add_f64(sum, prod);
                sum = sum.min(32.0).max(-32.0);
            }
            // DC sum is about 1.0 for every ratio/phase
            // (0.98..1.02 measured); outside [0.5, 2]
            // the unnormalised kernel is the fallback,
            // as the old near-zero guard did.
            let denom = if sum >= 0.5 && sum <= 2.0 {
                f64_to_f32_2(sum)
            } else {
                1.0
            };
            let denom = if denom >= 0.25 && denom <= 4.0 {
                denom
            } else {
                1.0
            };
            for tap in 0..RESAMPLE_TAPS {
                let kv = kernel
                    .get(phase)
                    .copied()
                    .unwrap_or([0.0; RESAMPLE_TAPS])
                    .get(tap)
                    .copied()
                    .unwrap_or(0.0);
                let v = if kv >= -2.0 && kv <= 2.0 {
                    kv / denom
                } else {
                    0.0
                };
                if let Some(row) = kernel.get_mut(phase) {
                    if let Some(slot) = row.get_mut(tap) {
                        *slot = v;
                    }
                }
            }
        }
        Resampler {
            ratio,
            kernel,
            buf: Vec::new(),
            base: 0,
            next_in: 0,
            next_out: 0,
        }
    }

    fn reset(&mut self, ratio: usize) {
        *self = Resampler::new(ratio);
    }

    fn at(&self, idx: i64) -> f32 {
        if idx < self.base || idx >= self.next_in {
            0.0
        } else {
            // idx - base is in [0, buf.len()) here;
            // saturating/max/get state it without the
            // subtraction and index goals.
            let off = idx.saturating_sub(self.base).max(0) as usize;
            self.buf.get(off).copied().unwrap_or(0.0)
        }
    }

    /// Append `input` internal-rate samples, append
    /// exactly `input.len() * ratio` 48 kHz samples
    /// to `out`.
    fn process(&mut self, input: &[f32], out: &mut Vec<f32>) {
        // ratio is clamped to 1..=6 by new/reset (the
        // only constructors); the guard states it for
        // the division/modulo/cast goals and is
        // identity on reachable state.
        if self.ratio == 0 || self.ratio > 6 {
            return;
        }
        let ratio = self.ratio;
        self.buf.extend_from_slice(input);
        self.next_in = self
            .next_in
            .saturating_add(input.len().min(1usize << 62) as i64);
        let emit = input.len().saturating_mul(ratio);
        for _step in 0..emit {
            let n = self.next_out.max(0);
            let phase = (n % ratio as i64).max(0).min(5) as usize;
            // Centre input index (delayed): floor(n /
            // ratio) - HALF; taps cover centre-HALF+1
            // ..= centre+HALF, all already buffered
            // because the newest tap is at most the
            // last input sample of this call.
            let centre = (n / ratio as i64).saturating_sub(RESAMPLE_HALF as i64);
            let first = centre.saturating_sub(RESAMPLE_HALF as i64 - 1);
            let mut acc = 0.0f32;
            for tap in 0..RESAMPLE_TAPS {
                let kv = self
                    .kernel
                    .get(phase)
                    .copied()
                    .unwrap_or([0.0; RESAMPLE_TAPS])
                    .get(tap)
                    .copied()
                    .unwrap_or(0.0);
                let x = self.at(first.saturating_add(tap.min(20) as i64));
                acc = f32_mac(acc, x, kv);
            }
            out.push(finite_clamp(acc, 4.0));
            self.next_out = self.next_out.saturating_add(1);
        }
        // Drop input no future output can reach.
        let keep_from = (self.next_out.max(0) / ratio as i64)
            .saturating_sub(2 * RESAMPLE_HALF as i64);
        if keep_from > self.base {
            let drop = keep_from.saturating_sub(self.base).max(0) as usize;
            let drop = drop.min(self.buf.len());
            self.buf.drain(..drop);
            self.base = self
                .base
                .saturating_add(drop.min(1usize << 62) as i64);
        }
    }
}

/// Box-downsample one channel of interleaved 48 kHz
/// PCM by `ratio` (3/4/6), finite-clamping each
/// input sample to +/-1.5 (NaN to 0), optionally
/// halving the result (prime_from_48k's measured
/// 0.5 scale). Extracted so the accumulation bounds
/// are stated once: acc is a sum of at most 6
/// clamped samples, and f32_mac's cap is identity.
fn downsample_box(
    pcm: &[f32],
    channels: usize,
    src: usize,
    ratio: usize,
    internal: usize,
    half: bool,
) -> Vec<f32>
{
    let channels = channels.min(2).max(1);
    let src = src.min(1);
    let (ratio, ratio_f) = match ratio {
        3 => (3usize, 3.0f32),
        4 => (4usize, 4.0f32),
        _ => (6usize, 6.0f32),
    };
    // Round 33: capacity capped (internal is
    // unbounded to the tactic; with_capacity of a
    // huge count panics). Capacity only -- the
    // pushed length is still exactly internal.
    let mut down: Vec<f32> = Vec::with_capacity(internal.min(1048576));
    for i in 0..internal {
        let mut acc = 0.0f32;
        for k in 0..ratio {
            let idx = i
                .saturating_mul(ratio)
                .saturating_add(k)
                .saturating_mul(channels)
                .saturating_add(src);
            let v = pcm.get(idx).copied().unwrap_or(0.0);
            acc = f32_mac(acc, finite_clamp(v, 1.5), 1.0);
        }
        let mean = if acc >= -32.0 && acc <= 32.0 {
            acc / ratio_f
        } else {
            0.0
        };
        let v = if half {
            if mean >= -32.0 && mean <= 32.0 {
                mean * 0.5
            } else {
                0.0
            }
        } else {
            mean
        };
        down.push(v);
    }
    down
}


/// Mean of the two downsampled channels at i
/// (prime_from_48k unmix memory); values are within
/// +/-0.75 there, guards state the operand bounds.
fn mid_of(down_ch: &[Vec<f32>; 2], i: usize) -> f32 {
    let a = down_ch[0].get(i).copied().unwrap_or(0.0);
    let b = down_ch[1].get(i).copied().unwrap_or(0.0);
    if a >= -2.0 && a <= 2.0 && b >= -2.0 && b <= 2.0 {
        let s = a + b;
        if s >= -4.0 && s <= 4.0 {
            s * 0.5
        } else {
            0.0
        }
    } else {
        0.0
    }
}

// ---------- Packet decoder ----------
/// Stateful SILK PCM decoder: slice-9 bitstream
/// parser plus reconstruction, unmixing and
/// resampling state. `decode_packet` is SILK-only
/// (hybrid errors by name, use
/// `opus_hybrid::OpusPcmDecoder`);
/// `decode_frame_with_decoder` is the hybrid entry
/// point. See module docs for honest limits (DTX
/// errors by name, no LBRR/PLC).
pub struct SilkPcmDecoder {
    bitstream: SilkDecoder,
    chan: [ChanState; 2],
    resampler: [Resampler; 2],
    /// Previous stereo weights Q13 for the 8 ms
    /// interpolation (§4.2.8).
    prev_weights_q13: [i32; 2],
    /// Previous mid/side samples for unmixing (the
    /// one-sample delay): mid[i-2], mid[i-1],
    /// side[i-1] at an interval start.
    prev_mid: [f32; 2],
    prev_side: f32,
    prev_bandwidth: Option<SilkBandwidth>,
    prev_stereo: Option<bool>,
    /// LBRR FEC intervals reconstructed / missing
    /// (silence-padded) / side-missing (slice 12).
    pub fec_intervals: u64,
    pub fec_missing_intervals: u64,
    pub fec_side_missing: u64,
}

impl Default for SilkPcmDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SilkPcmDecoder {
    pub fn new() -> Self {
        SilkPcmDecoder {
            bitstream: SilkDecoder::new(),
            chan: [ChanState::default(), ChanState::default()],
            resampler: [Resampler::new(3), Resampler::new(3)],
            prev_weights_q13: [0, 0],
            prev_mid: [0.0, 0.0],
            prev_side: 0.0,
            prev_bandwidth: None,
            prev_stereo: None,
            fec_intervals: 0,
            fec_missing_intervals: 0,
            fec_side_missing: 0,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Advance synthesis state through concealed
    /// (PLC, slice 13) interleaved 48 kHz PCM: the
    /// concealed signal is box-downsampled to the
    /// SILK internal rate and shifted into the
    /// clamped-output / unclamped-LPC histories
    /// rewhitening reads. No-op before any
    /// SILK frame has set the bandwidth. This is
    /// an approximation of the reference PLC state
    /// advance (which repeats excitation through
    /// the LPC filter); the histories end up
    /// holding the concealed waveform either way.
    pub fn note_concealed(&mut self, pcm: &[f32], channels: usize) {
        let channels = channels.min(2).max(1);
        let frames = pcm.len() / channels;
        let ratio = match self.prev_bandwidth {
            Some(SilkBandwidth::Narrow) => 6,
            Some(SilkBandwidth::Medium) => 4,
            Some(SilkBandwidth::Wide) => 3,
            None => return,
        };
        if frames < ratio {
            return;
        }
        let internal = frames / ratio;
        for c in 0..channels {
            let down = downsample_box(pcm, channels, c, ratio, internal, false);
            let take = internal.min(HISTORY);
            let state = match self.chan.get_mut(c) {
                Some(state) => state,
                None => continue,
            };
            if take < HISTORY {
                state.out_hist.copy_within(take.., 0);
                state.lpc_hist.copy_within(take.., 0);
            }
            for i in 0..take {
                let v = finite_clamp(
                    down.get(internal.saturating_sub(take).saturating_add(i)).copied().unwrap_or(0.0),
                    1.0,
                );
                if let Some(slot) = state.out_hist.get_mut(HISTORY.saturating_sub(take).saturating_add(i)) {
                    *slot = v;
                }
                if let Some(slot) = state.lpc_hist.get_mut(HISTORY.saturating_sub(take).saturating_add(i)) {
                    *slot = v;
                }
            }
        }
        if channels == 1 {
            self.chan[1] = self.chan[0].clone();
        }
    }

    /// Prime the resampler from previous decoded
    /// 48 kHz output on a CELT -> SILK/hybrid
    /// transition (slice 16): the bitstream and
    /// synthesis state have just been reset by the
    /// caller, but the resampler buffer is run
    /// through the downsampled tail of what
    /// actually played before the switch, instead
    /// of silence, so the first frame's head is
    /// interpolated from the real preceding
    /// waveform. The reference evidently carries
    /// waveform across this transition (direct
    /// CELT -> SILK has no redundancy frame);
    /// starting the resampler from silence was the
    /// weakest transition measured. Priming the
    /// LPC/output histories as well measurably
    /// degraded it, so those stay silent.
    ///
    /// Two measured constants, stated plainly: the
    /// priming tail ends 21 samples (48 kHz) before
    /// the switch, and is scaled by 0.5. The
    /// priming signal is full-band output box-
    /// downsampled into the SILK band, so it is
    /// neither the internal signal the resampler
    /// would have seen nor phase-aligned with it;
    /// swept against libopus transition fixtures
    /// (speech/music/stereo), these values improved
    /// the first packet after CELT -> SILK on all
    /// three (0.847 -> 0.854, 0.689 -> 0.958,
    /// 0.885 -> 0.982 correlation) with CELT ->
    /// hybrid unchanged at 0.994. It is an
    /// approximation of the reference carry-over,
    /// not an exact reconstruction. `pcm` is
    /// interleaved 48 kHz, oldest first.
    pub fn prime_from_48k(
        &mut self,
        bw: SilkBandwidth,
        stereo: bool,
        pcm: &[f32],
        channels: usize,
    ) {
        let channels = channels.min(2).max(1);
        // Exact ratio by match: internal_rate_hz()
        // has no ensures, so 48000 / rate left the
        // nonzero-divisor goals open. Values are
        // 48000/8000, /12000, /16000.
        let ratio = match bw {
            SilkBandwidth::Narrow => 6,
            SilkBandwidth::Medium => 4,
            SilkBandwidth::Wide => 3,
        };
        self.reset_synth(ratio);
        self.prev_bandwidth = Some(bw);
        self.prev_stereo = Some(stereo);
        // End the priming tail 21 samples before the
        // switch (measured, see above).
        let tail = 21usize.saturating_mul(channels);
        let pcm = if pcm.len() > tail {
            &pcm[..pcm.len().saturating_sub(tail)]
        } else {
            pcm
        };
        let frames = pcm.len() / channels;
        if frames < ratio {
            return;
        }
        let internal = frames / ratio;
        let mut down_ch: [Vec<f32>; 2] = [Vec::new(), Vec::new()];
        for c in 0..2 {
            let src = c.min(channels.saturating_sub(1));
            let down = downsample_box(pcm, channels, src, ratio, internal, true);
            // histories left silent (measured: priming
            // them degraded the transition)
            // Advance the resampler through the priming
            // signal (output discarded) so its buffer
            // and phase continue into the first frame.
            let mut scratch: Vec<f32> = Vec::new();
            if let Some(rs) = self.resampler.get_mut(c) {
                rs.process(&down, &mut scratch);
            }
            if let Some(slot) = down_ch.get_mut(c) {
                *slot = down;
            }
        }
        if internal >= 2 {
            // Mid/side unmix memory from the priming
            // tail (mid = mean, side = half-difference
            // of the downsampled channels). Downsampled
            // values are within +/-0.75; the guards
            // state the operand bounds and are identity
            // there.
            self.prev_mid = [mid_of(&down_ch, internal.saturating_sub(2)), mid_of(&down_ch, internal.saturating_sub(1))];
            let a = down_ch[0].get(internal.saturating_sub(1)).copied().unwrap_or(0.0);
            let b = down_ch[1].get(internal.saturating_sub(1)).copied().unwrap_or(0.0);
            self.prev_side = if a >= -2.0 && a <= 2.0 && b >= -2.0 && b <= 2.0 {
                let d = a - b;
                if d >= -4.0 && d <= 4.0 {
                    d * 0.5
                } else {
                    0.0
                }
            } else {
                0.0
            };
        }
    }

    fn reset_synth(&mut self, ratio: usize) {
        self.chan = [ChanState::default(), ChanState::default()];
        self.resampler[0].reset(ratio);
        self.resampler[1].reset(ratio);
        self.prev_weights_q13 = [0, 0];
        self.prev_mid = [0.0, 0.0];
        self.prev_side = 0.0;
    }

    /// Decode a whole SILK-only packet, appending
    /// interleaved 48 kHz f32 PCM to `out` (channels
    /// as signalled by the TOC stereo flag). Returns
    /// samples per channel appended. CELT-only,
    /// hybrid and DTX packets append nothing (beyond
    /// any complete frames before a DTX frame) and
    /// error by name.
    pub fn decode_packet(
        &mut self,
        packet: &[u8],
        out: &mut Vec<f32>,
    ) -> Result<usize, &'static str> {
        let info = super::opus::parse_packet(packet)?;
        match info.mode {
            Mode::SilkOnly => {}
            Mode::CeltOnly => {
                return Err("opus silk synth: CELT-only packet, use CeltPcmDecoder")
            }
            Mode::Hybrid => {
                return Err(
                    "opus silk synth: hybrid packet, use OpusPcmDecoder",
                )
            }
        }
        let mut total = 0usize;
        for i in 0..info.frame_count {
            let frame: Vec<u8> = info.frame_bytes(packet, i).to_vec();
            total = total.saturating_add(self.decode_frame(&info, &frame, out)?);
        }
        Ok(total)
    }

    /// Decode one SILK-only Opus frame (from
    /// `PacketInfo::frame_bytes`), appending
    /// interleaved 48 kHz PCM. Returns samples per
    /// channel appended (the frame's TOC duration).
    pub fn decode_frame(
        &mut self,
        info: &PacketInfo,
        frame: &[u8],
        out: &mut Vec<f32>,
    ) -> Result<usize, &'static str> {
        if info.mode != Mode::SilkOnly {
            return Err("opus silk synth: not a SILK-only frame");
        }
        if frame.is_empty() {
            return Err("opus silk synth: empty frame (DTX), no comfort noise generated");
        }
        let mut dec = RangeDecoder::new(frame);
        self.decode_frame_with_decoder(info, &mut dec, out)
    }

    /// Decode the SILK layer of one frame from a live
    /// range decoder and reconstruct it to 48 kHz
    /// PCM, appending interleaved samples to `out`.
    /// This is the hybrid entry point (slice 11): the
    /// caller owns the decoder, so after this returns
    /// it is positioned exactly at the redundancy
    /// flag / CELT section that shares the stream.
    /// SILK-only frames work through here too (the
    /// decoder is then at frame end). The caller is
    /// responsible for rejecting empty (DTX) frames
    /// before constructing the decoder.
    #[inline(never)]
    pub fn decode_frame_with_decoder(
        &mut self,
        info: &PacketInfo,
        dec: &mut RangeDecoder,
        out: &mut Vec<f32>,
    ) -> Result<usize, &'static str> {
        if info.mode == Mode::CeltOnly {
            return Err("opus silk synth: CELT-only frame has no SILK layer");
        }
        let pkt = self.bitstream.decode_silk_layer(info, dec)?;
        self.synth_packet(&pkt, out)
    }

    /// FEC recovery (slice 12): reconstruct the
    /// *previous* (lost) packet from this packet's
    /// LBRR frames, appending interleaved 48 kHz
    /// PCM for exactly this packet's duration
    /// (the lost packet is assumed the same
    /// duration/configuration family, as in the
    /// reference `decode_fec` call). Synthesis
    /// state advances through the recovered frame
    /// so the next regular decode continues from
    /// it; the bitstream state is restored after
    /// parsing (this packet's regular frames must
    /// still be parsed when it is decoded for
    /// real) and then folded with the LBRR frame
    /// as predecessor (see
    /// `SilkDecoder::note_fec_recovery`). Errors
    /// by name, appending nothing and advancing no
    /// synthesis state, when no LBRR is present.
    /// Intervals without LBRR inside a partly
    /// covered 40/60 ms packet are silence-padded
    /// and counted — PLC extrapolation for those
    /// is not built.
    #[inline(never)]
    pub fn decode_fec_frame(
        &mut self,
        info: &PacketInfo,
        frame: &[u8],
        out: &mut Vec<f32>,
    ) -> Result<usize, &'static str> {
        if info.mode == Mode::CeltOnly {
            return Err("opus fec: CELT-only packet carries no LBRR");
        }
        if frame.is_empty() {
            return Err("opus fec: empty frame (DTX) carries no LBRR");
        }
        let saved_bitstream = self.bitstream.clone();
        let mut dec = RangeDecoder::new(frame);
        let pkt = match self.bitstream.decode_silk_layer(info, &mut dec) {
            Ok(pkt) => pkt,
            Err(e) => {
                self.bitstream = saved_bitstream;
                return Err(e);
            }
        };
        if !pkt.has_lbrr() {
            self.bitstream = saved_bitstream;
            return Err("opus fec: no LBRR in next packet");
        }
        let n = self.synth_packet_kind(&pkt, out, true);
        self.bitstream = saved_bitstream;
        match n {
            Ok(n) => {
                self.bitstream.note_fec_recovery(&pkt);
                Ok(n)
            }
            Err(e) => Err(e),
        }
    }

    /// Reconstruct one parsed SILK layer's regular
    /// frames to interleaved 48 kHz PCM appended
    /// to `out`. Returns samples per channel.
    #[inline(never)]
    pub fn synth_packet(
        &mut self,
        pkt: &SilkPacket,
        out: &mut Vec<f32>,
    ) -> Result<usize, &'static str> {
        self.synth_packet_kind(pkt, out, false)
    }

    // inline(never) on this and the two entry
    // points above is load-bearing, not style:
    // with both the regular and LBRR/FEC paths
    // inlined into callers, the pinned nightly
    // (2025-01-15) miscompiles this module in
    // optimised builds — SILK decode output was
    // nondeterministic run to run in the slice-12
    // host test (debug, overflow-checks and
    // codegen-units=1 builds were correct;
    // removing the FEC call also masked it).
    // Per-packet call overhead is negligible.
    #[inline(never)]
    fn synth_packet_kind(
        &mut self,
        pkt: &SilkPacket,
        out: &mut Vec<f32>,
        use_lbrr: bool,
    ) -> Result<usize, &'static str> {
        // Exact ratio by match (internal_rate_hz()
        // has no ensures; values are 48000/8000,
        // /12000, /16000).
        let ratio = match pkt.bandwidth {
            SilkBandwidth::Narrow => 6,
            SilkBandwidth::Medium => 4,
            SilkBandwidth::Wide => 3,
        };
        // Bandwidth / channel-count change: synthesis
        // state from the old configuration is not
        // meaningful at the new rate (§4.5 resets).
        if self.prev_bandwidth != Some(pkt.bandwidth)
            || self.prev_stereo != Some(pkt.stereo)
        {
            if self.prev_bandwidth.is_some() {
                self.reset_synth(ratio);
            } else {
                self.resampler[0].reset(ratio);
                self.resampler[1].reset(ratio);
            }
            self.prev_bandwidth = Some(pkt.bandwidth);
            self.prev_stereo = Some(pkt.stereo);
        }

        let mut total = 0usize;
        // Coded packets carry 1..=3 intervals; clamping
        // crafted counts stops unbounded FEC silence
        // padding (identity on parser output).
        for interval in 0..pkt.intervals.min(3) {
            let mid_frame = if use_lbrr {
                pkt.lbrr(0, interval)
            } else {
                pkt.regular(0, interval)
            };
            let Some(mid_frame) = mid_frame else {
                if !use_lbrr {
                    return Err("opus silk synth: missing mid frame");
                }
                // Partly covered LBRR (40/60 ms):
                // silence this interval exactly,
                // advancing the resampler so the
                // timeline and delay stay aligned.
                self.fec_missing_intervals =
                    self.fec_missing_intervals.saturating_add(1);
                // (subframes) * (internal rate / 200),
                // exact by match: 40/60/80 per subframe.
                let per_sub: usize = match pkt.bandwidth {
                    SilkBandwidth::Narrow => 40,
                    SilkBandwidth::Medium => 60,
                    SilkBandwidth::Wide => 80,
                };
                let len = (if pkt.subframes == 2 { 2usize } else { 4 })
                    .saturating_mul(per_sub)
                    .min(MAX_FRAME_SAMPLES);
                let zeros = [0.0f32; MAX_FRAME_SAMPLES];
                self.prev_mid = [0.0, 0.0];
                self.prev_side = 0.0;
                if pkt.stereo {
                    let mut l48: Vec<f32> = Vec::new();
                    let mut r48: Vec<f32> = Vec::new();
                    self.resampler[0].process(&zeros[..len], &mut l48);
                    self.resampler[1].process(&zeros[..len], &mut r48);
                    for i in 0..l48.len() {
                        out.push(l48.get(i).copied().unwrap_or(0.0));
                        out.push(r48.get(i).copied().unwrap_or(0.0));
                    }
                    total = total.saturating_add(l48.len());
                } else {
                    let before = out.len();
                    self.resampler[0].process(&zeros[..len], out);
                    total = total.saturating_add(out.len().saturating_sub(before));
                }
                continue;
            };
            if use_lbrr {
                self.fec_intervals = self.fec_intervals.saturating_add(1);
            }
            let mut mid = [0.0f32; MAX_FRAME_SAMPLES];
            // synth_frame ensures 2..=320; the min/max
            // restates it in branch reach for the slice
            // and len-2 goals (identity by the ensures).
            let len = synth_frame(&mut self.chan[0], pkt.bandwidth, mid_frame, &mut mid)
                .min(MAX_FRAME_SAMPLES)
                .max(2);
            // Round 33: branch-fact form of the clamp
            // for the slice goals below (identity by
            // synth_frame's ensures).
            let len = if len >= 2 && len <= 320 { len } else { 2 };
            let weights = mid_frame.stereo_weights_q13;
            let mut left = [0.0f32; MAX_FRAME_SAMPLES];
            let mut right = [0.0f32; MAX_FRAME_SAMPLES];
            if pkt.stereo {
                let mut side = [0.0f32; MAX_FRAME_SAMPLES];
                let side_frame = if use_lbrr {
                    pkt.lbrr(1, interval)
                } else {
                    pkt.regular(1, interval)
                };
                match side_frame {
                    Some(side_frame) => {
                        synth_frame(
                            &mut self.chan[1],
                            pkt.bandwidth,
                            side_frame,
                            &mut side,
                        );
                    }
                    None => {
                        // Mid-only interval (or LBRR
                        // side-missing, counted): side
                        // is zero and its synthesis
                        // state clears, so the next
                        // coded side frame starts from
                        // silence (§4.2.7.9).
                        if use_lbrr {
                            self.fec_side_missing =
                                self.fec_side_missing.saturating_add(1);
                        }
                        self.chan[1] = ChanState::default();
                    }
                }
                // Coded weights are within about
                // +/-27464 Q13; clamping crafted values
                // also keeps the interpolation difference
                // inside i32 (it overflowed before).
                // prev_weights_q13 is only ever set from
                // the clamped w below (or 0), so clamping
                // it at read is identity reachable.
                let w_raw = weights.unwrap_or(self.prev_weights_q13);
                let w = [
                    w_raw[0].min(32768).max(-32768),
                    w_raw[1].min(32768).max(-32768),
                ];
                let prev_w = [
                    self.prev_weights_q13[0].min(32768).max(-32768),
                    self.prev_weights_q13[1].min(32768).max(-32768),
                ];
                // 8 ms weight-interpolation phase:
                // internal rate * 8 / 1000, exact by
                // match (64/96/128).
                let (n1, n1_f) = match pkt.bandwidth {
                    SilkBandwidth::Narrow => (64usize, 64.0f32),
                    SilkBandwidth::Medium => (96usize, 96.0f32),
                    SilkBandwidth::Wide => (128usize, 128.0f32),
                };
                for i in 0..len {
                    // t = min(i, n1) / n1 in [0, 1];
                    // numerator via i32_to_f32 (the usize
                    // cast's exact-conversion goal).
                    let t_num = i32_to_f32(i.min(n1).min(128) as i32);
                    let t = if t_num >= 0.0 && t_num <= 128.0 {
                        t_num / n1_f
                    } else {
                        0.0
                    };
                    let t = if t >= 0.0 && t <= 1.0 { t } else { 0.0 };
                    // w0/w1: interpolated weights / 8192,
                    // each in about [-4, 4]. Single
                    // operations with literal bounds;
                    // prev/w are clamped to +/-32768, so
                    // every guard is identity reachable.
                    let mut w_interp = [0.0f32; 2];
                    for c in 0..2 {
                        let prev_c = prev_w.get(c).copied().unwrap_or(0);
                        let w_c = w.get(c).copied().unwrap_or(0);
                        let diff = w_c
                            .saturating_sub(prev_c)
                            .min(65536)
                            .max(-65536);
                        let prev_f = i32_to_f32(prev_c);
                        let diff_f = i32_to_f32(diff);
                        let prod = if diff_f >= -65536.0 && diff_f <= 65536.0 {
                            t * diff_f
                        } else {
                            0.0
                        };
                        let sum = if prev_f >= -32768.0 && prev_f <= 32768.0
                            && prod >= -65536.0
                            && prod <= 65536.0
                        {
                            prev_f + prod
                        } else {
                            0.0
                        };
                        let v = if sum >= -98304.0 && sum <= 98304.0 {
                            sum / 8192.0
                        } else {
                            0.0
                        };
                        if let Some(slot) = w_interp.get_mut(c) {
                            *slot = v;
                        }
                    }
                    let w0 = w_interp[0];
                    let w1 = w_interp[1];
                    // mid/side are finite-clamped to
                    // [-1, 1] by synth_frame, prev_mid/
                    // prev_side likewise (or 0); the
                    // finite_clamp reads state it.
                    let mid_m2 = finite_clamp(
                        if i >= 2 {
                            mid.get(i.saturating_sub(2)).copied().unwrap_or(0.0)
                        } else if i == 1 {
                            self.prev_mid[1]
                        } else {
                            self.prev_mid[0]
                        },
                        1.0,
                    );
                    let mid_m1 = finite_clamp(
                        if i >= 1 {
                            mid.get(i.saturating_sub(1)).copied().unwrap_or(0.0)
                        } else {
                            self.prev_mid[1]
                        },
                        1.0,
                    );
                    let side_m1 = finite_clamp(
                        if i >= 1 {
                            side.get(i.saturating_sub(1)).copied().unwrap_or(0.0)
                        } else {
                            self.prev_side
                        },
                        1.0,
                    );
                    let mid_i = finite_clamp(mid.get(i).copied().unwrap_or(0.0), 1.0);
                    // p0 = (mid_m2 + 2*mid_m1 + mid_i) / 4,
                    // in [-1, 1] on reachable values.
                    let two_m1 = if mid_m1 >= -1.0 && mid_m1 <= 1.0 {
                        2.0 * mid_m1
                    } else {
                        0.0
                    };
                    let p_sum = if mid_m2 >= -1.0 && mid_m2 <= 1.0
                        && two_m1 >= -2.0
                        && two_m1 <= 2.0
                    {
                        mid_m2 + two_m1
                    } else {
                        0.0
                    };
                    let p_sum = if p_sum >= -3.0 && p_sum <= 3.0
                        && mid_i >= -1.0
                        && mid_i <= 1.0
                    {
                        p_sum + mid_i
                    } else {
                        0.0
                    };
                    let p0 = if p_sum >= -4.0 && p_sum <= 4.0 {
                        p_sum / 4.0
                    } else {
                        0.0
                    };
                    // left = (1+w1)*mid_m1 + side_m1 +
                    // w0*p0 (right mirrored), bounded
                    // single operations, then the same
                    // finite clamp to [-1, 1] as before.
                    let mut unmixed = [0.0f32; 2];
                    for c in 0..2 {
                        let sign = if c == 0 { 1.0f32 } else { -1.0f32 };
                        // Single operations: the nested
                        // mul-in-add form left the
                        // NotNan goals open (round 33).
                        // Guards are identity reachable
                        // (sign is +/-1, w1 in [-12, 12]
                        // by its own guard, side_m1
                        // finite-clamped to [-1, 1],
                        // term2 in [-12, 12]).
                        let sign_w1 = if w1 >= -12.0 && w1 <= 12.0
                            && sign >= -1.0
                            && sign <= 1.0
                        {
                            sign * w1
                        } else {
                            0.0
                        };
                        let one_w1 = if sign_w1 >= -12.0 && sign_w1 <= 12.0 {
                            1.0 + sign_w1
                        } else {
                            1.0
                        };
                        let term1 = if one_w1 >= -13.0 && one_w1 <= 13.0
                            && mid_m1 >= -1.0
                            && mid_m1 <= 1.0
                        {
                            one_w1 * mid_m1
                        } else {
                            0.0
                        };
                        let term2 = if w0 >= -12.0 && w0 <= 12.0
                            && p0 >= -1.0
                            && p0 <= 1.0
                        {
                            w0 * p0
                        } else {
                            0.0
                        };
                        let sign_side = if side_m1 >= -1.0
                            && side_m1 <= 1.0
                            && sign >= -1.0
                            && sign <= 1.0
                        {
                            sign * side_m1
                        } else {
                            0.0
                        };
                        let acc = if term1 >= -13.0 && term1 <= 13.0
                            && sign_side >= -1.0
                            && sign_side <= 1.0
                        {
                            term1 + sign_side
                        } else {
                            0.0
                        };
                        let sign_term2 = if term2 >= -12.0
                            && term2 <= 12.0
                            && sign >= -1.0
                            && sign <= 1.0
                        {
                            sign * term2
                        } else {
                            0.0
                        };
                        let acc = if acc >= -14.0 && acc <= 14.0
                            && sign_term2 >= -12.0
                            && sign_term2 <= 12.0
                        {
                            acc + sign_term2
                        } else {
                            0.0
                        };
                        if let Some(slot) = unmixed.get_mut(c) {
                            *slot = finite_clamp(acc, 1.0);
                        }
                    }
                    if let Some(slot) = left.get_mut(i) {
                        *slot = unmixed[0];
                    }
                    if let Some(slot) = right.get_mut(i) {
                        *slot = unmixed[1];
                    }
                }
                self.prev_weights_q13 = w;
                self.prev_side = side.get(len.saturating_sub(1)).copied().unwrap_or(0.0);
                self.prev_mid = [
                    mid.get(len.saturating_sub(2)).copied().unwrap_or(0.0),
                    mid.get(len.saturating_sub(1)).copied().unwrap_or(0.0),
                ];
                // Resample and interleave.
                let mut l48: Vec<f32> = Vec::new();
                let mut r48: Vec<f32> = Vec::new();
                self.resampler[0].process(&left[..len], &mut l48);
                self.resampler[1].process(&right[..len], &mut r48);
                for i in 0..l48.len() {
                    out.push(l48.get(i).copied().unwrap_or(0.0));
                    out.push(r48.get(i).copied().unwrap_or(0.0));
                }
                total = total.saturating_add(l48.len());
            } else {
                // Mono: the same one-sample delay the
                // stereo unmix imposes (§4.2.8).
                for i in 0..len {
                    let v = if i >= 1 {
                        mid.get(i.saturating_sub(1)).copied().unwrap_or(0.0)
                    } else {
                        self.prev_mid[1]
                    };
                    if let Some(slot) = left.get_mut(i) {
                        *slot = v;
                    }
                }
                self.prev_mid = [
                    mid.get(len.saturating_sub(2)).copied().unwrap_or(0.0),
                    mid.get(len.saturating_sub(1)).copied().unwrap_or(0.0),
                ];
                let before = out.len();
                self.resampler[0].process(&left[..len], out);
                total = total.saturating_add(out.len().saturating_sub(before));
            }
        }
        Ok(total)
    }
}
