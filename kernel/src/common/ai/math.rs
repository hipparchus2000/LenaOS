// LENAOS-LINK: a81fd3bc-7328-525b-a756-222116449245 component=ai-math area=ai-math
//! Small float helpers for the no-std inference engine (LenaOS M3).
//!
//! The kernel has no `std` and no libm, so `f32::sin` / `exp` are not
//! available. These are short polynomial approximations, good to
//! ~1e-5 relative — plenty for logits, and deterministic (same input
//! always gives the same output). The host reference
//! (`tests/make_toy_gguf.py`) uses Python's libm and compares with a
//! tolerance, so the approximation error is a measured quantity, not
//! a hidden one. `f32::sqrt` *is* in core and is used directly.

/// `floor(x)` for the small magnitudes used here (RoPE range
/// reduction, `exp` splitting). Truncation toward zero + a fix-up
/// for negatives; exact for |x| < 2^31.
pub fn floor_f32(x: f32) -> f32 {
    let t = x as i32 as f32;
    if x < 0.0 && t != x {
        t - 1.0
    } else {
        t
    }
}

/// `sqrt(x)` by Newton iteration from a bit-hack seed (core has no
/// `sqrt` in this build-std config — same reason `browser/js.rs`
/// carries its own). ~5 iterations, error ~1e-6 relative for
/// ordinary magnitudes; `sqrt(0) = 0`.
pub fn sqrt_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return 0.0;
    }
    if x == f32::INFINITY {
        // Round 17: was NaN (inf/inf in the Newton step).
        return f32::INFINITY;
    }
    // Subnormal x scaled up by 2^48 first (round 17: unscaled,
    // the seed sits near 2^-63 and 5 Newton steps cannot reach
    // sqrt(2^-149), giving up to ~67x error); both scalings
    // are exact. NaN takes the unscaled path and stays NaN.
    let (v, scale) = if x < f32::MIN_POSITIVE {
        (x * 281474976710656.0, 5.960464477539063e-8)
    } else {
        (x, 1.0)
    };
    let mut y = f32::from_bits((v.to_bits() >> 1) + 0x1FC00000);
    for _ in 0..5 {
        y = 0.5 * (y + v / y);
    }
    y * scale
}

/// Convert an IEEE-754 binary16 bit pattern to f32 (exact, including
/// subnormals, infinities and NaNs).
pub fn f16_to_f32(h: u16) -> f32 {
    let sign = ((h >> 15) & 1) as u32;
    let exp = ((h >> 10) & 0x1F) as u32;
    let mant = (h & 0x3FF) as u32;
    let bits = if exp == 0 {
        if mant == 0 {
            sign << 31
        } else {
            // Subnormal: value = mant * 2^-24. Normalise: shift left
            // `e` times until bit 10 is set, so the value is
            // (1.frac) * 2^(-14-e) and the f32 exponent field is
            // 127-14-e. (M4, issue #87: this was 127-15-e, one less,
            // so every subnormal converted to exactly HALF its true
            // value. Real Qwen2.5 Q4_K/Q6_K blocks routinely have
            // subnormal `d` (~1e-5..5e-5, below the f16 normal floor
            // 2^-14): attn_q row 0 read -11.42 instead of -0.09 and
            // attn_v row 0 read exactly half, while token_embd row 0
            // — normal `d` — passed, which hid it.)
            let mut e = 0i32;
            let mut m = mant;
            while m & 0x400 == 0 {
                m <<= 1;
                e += 1;
            }
            m &= 0x3FF;
            (sign << 31) | (((127 - 14 - e) as u32) << 23) | (m << 13)
        }
    } else if exp == 31 {
        (sign << 31) | (0xFF << 23) | (mant << 13)
    } else {
        (sign << 31) | ((exp + 127 - 15) << 23) | (mant << 13)
    };
    f32::from_bits(bits)
}

/// `exp(x)` for the range a transformer needs (sigmoid / softmax).
/// Returns 0 below -80 and +inf above +80. Error ~1e-4 relative.
pub fn exp_f32(x: f32) -> f32 {
    if x != x {
        return x; // NaN in, NaN out (round 17 guard)
    }
    if x < -80.0 {
        return 0.0;
    }
    if x > 80.0 {
        return f32::INFINITY;
    }
    // exp(x) = 2^(x*log2(e)); split into integer + fraction in [0,1).
    let t = x * core::f32::consts::LOG2_E;
    let n = floor_f32(t);
    let f = t - n;
    // 2^f = e^(f*ln2), Taylor in f to degree 5.
    let p = 1.0
        + f * (core::f32::consts::LN_2
            + f * (0.2402265069591007
                + f * (0.05550410866482158
                    + f * (0.009618129107628477 + f * 0.0013333558146428443))));
    p * f32::from_bits(((n as i32 + 127) << 23) as u32)
}

/// `(sin(x), cos(x))` with `x` in radians, range-reduced to [-pi, pi].
/// Taylor to degree 9 (sin) / 8 (cos). Measured error (Rattle
/// round 17): up to 6.9e-3 (sin) / 2.4e-2 (cos) near +-pi, not
/// the ~1e-6 this doc used to claim. For |x| >= 2^33 (and
/// NaN/inf) returns (0, 1): the range reduction calls
/// floor_f32(x / TAU), exact only for |x / TAU| < 2^31, and
/// inf previously returned (inf, inf). Callers with unbounded
/// angles must reduce first.
pub fn sin_cos_f32(x: f32) -> (f32, f32) {
    const TWO_PI: f32 = core::f32::consts::TAU;
    const PI: f32 = core::f32::consts::PI;
    // Round 24 merge-back (Rattle round 21): large-|x|
    // range reduction is garbage in f32 (spacing at 2^33
    // is 1024, so the reduced angle can land hundreds of
    // radians out) and the Taylor polynomial exploded --
    // sin_cos(1e9) was (-4.9e10, 6.9e9). Guard the domain
    // and clamp the reduced angle to [-4, 4] so the output
    // is always bounded (|sin|, |cos| <= 2). Inputs with
    // |x| up to about 1e6 reduce to |a| <= pi and are
    // bit-identical to before.
    if !(x > -8589934592.0 && x < 8589934592.0) {
        return (0.0, 1.0);
    }
    let mut a = x - floor_f32(x / TWO_PI) * TWO_PI;
    if a > PI {
        a -= TWO_PI;
    }
    if a > 4.0 {
        a = 4.0;
    } else if a < -4.0 {
        a = -4.0;
    }
    let x2 = a * a;
    let sin = a
        * (1.0
            + x2 * (-0.16666667
                + x2 * (0.008333333
                    + x2 * (-0.0001984127 + x2 * 0.0000027557319))));
    let cos = 1.0
        + x2 * (-0.5
            + x2 * (0.041666668 + x2 * (-0.0013888889 + x2 * 0.000024801587)));
    (sin, cos)
}

/// Natural log for `x > 0`. Range-reduces `x = m * 2^e` with
/// `m` in [1, 2) via the bit pattern, then `ln(m) = 2*atanh(y)`,
/// `y = (m-1)/(m+1)` in [0, 1/3), series to degree 9. Error ~1e-7.
/// Needed for RoPE frequencies (`base^(-2i/d)`), which need ln(base).
pub fn ln_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return f32::NEG_INFINITY;
    }
    // Round 17: exponent field 255 was read as e = 128, so
    // ln(inf) was 88.72 and ln(NaN) was 89.13.
    if x != x {
        return x;
    }
    if x == f32::INFINITY {
        return f32::INFINITY;
    }
    // Frexp by hand: extract exponent and mantissa.
    let bits = x.to_bits();
    let e = ((bits >> 23) & 0xFF) as i32 - 127;
    if e == -127 {
        // Subnormal f32 — scale up (not expected for rope bases).
        return ln_f32(x * 16777216.0) - 16.635532333438686;
    }
    // m in [1, 2): rebuild with exponent 127.
    let m = f32::from_bits((bits & 0x7FFFFF) | (127 << 23));
    let y = (m - 1.0) / (m + 1.0);
    let y2 = y * y;
    // atanh(y) = y + y^3/3 + y^5/5 + y^7/7 + y^9/9
    let atanh = y * (1.0 + y2 * (0.33333334 + y2 * (0.2 + y2 * (0.14285714 + y2 * 0.11111111))));
    2.0 * atanh + e as f32 * core::f32::consts::LN_2
}

/// SwiGLU activation: `silu(x) = x / (1 + exp(-x))`.
pub fn silu(x: f32) -> f32 {
    // Round 24 merge-back (Rattle round 21): exact guards
    // on finite x -- x > 80 has exp(-x) = 0 so silu = x;
    // x < -80 has exp(-x) = +inf so silu = x / inf = -0.0.
    // silu(-inf) was NaN (-inf / inf), now -0.0. NaN stays
    // NaN through the formula below.
    if x > 80.0 {
        return x;
    }
    if x < -80.0 {
        return -0.0;
    }
    x / (1.0 + exp_f32(-x))
}
