//! Host regression tests for Rattle round 31 dequant
//! non-finite decision (Jeff, 21 Dec 2026): reject
//! non-finite weights at load/dequant with Err, never
//! silent clamp-to-zero. Bug reproduced pre-fix in
//! stripped Rust: Q8_0 scale bits 0x7E00 (NaN) gave
//! out[0]=NaN and dequant_row Ok(()); F32 NaN weight
//! gave dequant_dot Ok(NaN).
//! Real kernel dequant.rs included with host stubs.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round31_dequant_host_test.rs \
//!     -o /tmp/r31_dequant_test && timeout 60 /tmp/r31_dequant_test
//! Boundary method (Jeff): limit-1/limit/limit+1,
//! ~3 seeded-random in the good range, 2 above, 2 below,
//! storage-type extremes and halfway points, plus
//! NaN/+inf/-inf/-0/subnormal.
extern crate alloc;

#[path = "../kernel/src/common/ai"]
pub mod ai {
    pub mod gguf {
        pub fn ggml_block(ty: u32) -> Option<(u64, u64)> {
            Some(match ty {
                0 => (1, 4), 1 => (1, 2), 2 => (32, 18), 3 => (32, 20),
                6 => (32, 22), 7 => (32, 24), 8 => (32, 34), 9 => (32, 36),
                10 => (256, 84), 11 => (256, 110), 12 => (256, 144),
                13 => (256, 176), 14 => (256, 210), 15 => (256, 292),
                30 => (1, 2), _ => return None,
            })
        }
    }
    pub mod math {
        pub fn f16_to_f32(h: u16) -> f32 {
            let sign = ((h >> 15) & 1) as u32;
            let exp = ((h >> 10) & 0x1F) as u32;
            let mant = (h & 0x3FF) as u32;
            let bits = if exp == 0 {
                if mant == 0 { sign << 31 } else {
                    let mut e = 0u32; let mut m = mant;
                    for _ in 0..10 { if m & 0x400 == 0 { m <<= 1; e += 1; } }
                    (sign << 31) | ((127 - 14 - e) << 23) | ((m & 0x3FF) << 13)
                }
            } else if exp == 31 {
                (sign << 31) | (0xFF << 23) | (mant << 13)
            } else {
                (sign << 31) | ((exp + 112) << 23) | (mant << 13)
            };
            f32::from_bits(bits)
        }
    }
    pub mod matmul {
        pub fn dot(a: &[f32], b: &[f32]) -> f32 {
            let n = a.len().min(b.len());
            let mut s = 0.0f32;
            for i in 0..n { s += a[i] * b[i]; }
            s
        }
        pub fn sum_f32(a: &[f32]) -> f32 { a.iter().sum() }
    }
    #[path = "dequant.rs"]
    pub mod dequant;
}

use ai::dequant::*;

fn q8(bits: u16) -> [u8; 34] {
    let mut blk = [0u8; 34];
    blk[0..2].copy_from_slice(&bits.to_le_bytes());
    blk[2] = 1;
    blk
}

fn main() {
    let mut pass = 0;
    let mut check = |name: &str, ok: bool| {
        if !ok { println!("FAIL {name}"); }
        assert!(ok, "FAIL {name}");
        pass += 1;
        println!("PASS {name}");
    };

    // Scale boundary (f16 finite limit 65504 = 0x7BFF):
    // limit-1ulp, limit, limit+1ulp (= +inf) and the
    // negative mirror; halfway 1.0 (0x3C00); storage
    // extremes 0x0000 (+0) and 0xFFFF (NaN); -0 and
    // subnormal scales are finite and accepted.
    check("scale-boundary", {
        let mut ok = true;
        for bits in [0x7bfeu16, 0x7bff, 0xfbfe, 0xfbff, 0x3c00,
                     0x0000, 0x8000, 0x0001, 0x8001, 0x03ff] {
            let mut o = [0.0f32; 32];
            ok &= dequant_q8_0_block(&q8(bits), &mut o).is_ok()
                && o.iter().all(|v| v.is_finite());
        }
        for bits in [0x7c00u16, 0xfc00, 0x7e00, 0xfe00, 0xffff] {
            let mut o = [7.0f32; 32];
            ok &= dequant_q8_0_block(&q8(bits), &mut o)
                == Err("non-finite weight")
                && o.iter().all(|&v| v == 7.0);
        }
        ok
    });

    // Seeded random: 3+ good f16 patterns accepted with
    // finite output, non-finite patterns (exponent all
    // ones) rejected; 2 above / 2 below the finite range
    // are +inf/NaN and -inf/-NaN (checked above too).
    check("scale-seeded-random", {
        let mut s = 0x31C0FFEEu32;
        let (mut good, mut bad, mut ok) = (0, 0, true);
        for _ in 0..512 {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            let bits = (s >> 16) as u16;
            let mut o = [7.0f32; 32];
            let r = dequant_q8_0_block(&q8(bits), &mut o);
            if (bits >> 10) & 0x1f == 0x1f {
                bad += 1;
                ok &= r == Err("non-finite weight")
                    && o.iter().all(|&v| v == 7.0);
            } else {
                good += 1;
                ok &= r.is_ok() && o.iter().all(|v| v.is_finite());
            }
        }
        ok && good >= 3 && bad >= 2
    });

    // F32 weight boundary: MAX and MAX-1ulp accepted,
    // +-inf/NaN rejected, -MAX accepted, halfway MAX/2,
    // extremes +0/-0/subnormal (bits 1) accepted.
    check("f32-weight-boundary", {
        let mut ok = true;
        for w in [f32::MAX, f32::from_bits(f32::MAX.to_bits() - 1),
                  -f32::MAX, f32::MAX / 2.0, 0.0, -0.0,
                  f32::from_bits(1), f32::from_bits(0x8000_0001)] {
            let mut o = [7.0f32; 1];
            ok &= dequant_row(0, &w.to_le_bytes(), &mut o).is_ok()
                && o[0].to_bits() == w.to_bits();
            ok &= dequant_dot(0, &w.to_le_bytes(), &[1.0]) == Ok(w);
        }
        for w in [f32::INFINITY, f32::NEG_INFINITY, f32::NAN,
                  f32::from_bits(0xffc0_0000)] {
            let mut o = [7.0f32; 1];
            ok &= dequant_row(0, &w.to_le_bytes(), &mut o)
                == Err("non-finite weight") && o == [7.0];
            ok &= dequant_dot(0, &w.to_le_bytes(), &[1.0])
                == Err("non-finite weight");
            ok &= dequant_dot_scalar(0, &w.to_le_bytes(), &[1.0])
                == Err("non-finite weight");
            ok &= dequant_dot_xsums(0, &w.to_le_bytes(), &[1.0], &[])
                == Err("non-finite weight");
        }
        // Seeded random finite f32 (exponent masked below
        // 0xFF) accepted; exponent 0xFF rejected.
        let mut s = 0xBADC0DEu32;
        for _ in 0..128 {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            let finite = f32::from_bits(s & 0x807f_ffff | 0x3f80_0000);
            let mut o = [0.0f32; 1];
            ok &= dequant_row(0, &finite.to_le_bytes(), &mut o).is_ok();
            let nonfinite = f32::from_bits(s | 0x7f80_0000);
            ok &= dequant_row(0, &nonfinite.to_le_bytes(), &mut o)
                == Err("non-finite weight");
        }
        ok
    });

    // Every quant type: bad scale in the second block is
    // Err on row + all dot paths, out untouched; bad min
    // likewise for Q4_1/Q5_1/Q4_K.
    check("all-types-nonfinite-err", {
        let mut ok = true;
        for (ty, n, bb, d_off) in [(2u32, 64usize, 18usize, 0usize),
            (3, 64, 20, 0), (6, 64, 22, 0), (7, 64, 24, 0),
            (8, 64, 34, 0), (12, 512, 144, 0), (14, 512, 210, 208)] {
            for bits in [0x7e00u16, 0x7c00, 0xfc00] {
                let mut data = vec![0u8; 2 * bb];
                data[bb + d_off..bb + d_off + 2]
                    .copy_from_slice(&bits.to_le_bytes());
                let mut o = vec![7.0f32; n];
                ok &= dequant_row(ty, &data, &mut o)
                    == Err("non-finite weight")
                    && o.iter().all(|&v| v == 7.0);
                let x = vec![1.0f32; n];
                let xsums = vec![32.0f32; n / 32];
                ok &= dequant_dot(ty, &data, &x)
                    == Err("non-finite weight");
                ok &= dequant_dot_scalar(ty, &data, &x)
                    == Err("non-finite weight");
                ok &= dequant_dot_xsums(ty, &data, &x, &xsums)
                    == Err("non-finite weight");
                ok &= dequant_dot_multiacc(ty, &data, &x, &xsums)
                    == Err("non-finite weight");
            }
            if matches!(ty, 3 | 7 | 12) {
                let mut data = vec![0u8; bb];
                data[2..4].copy_from_slice(&0x7c00u16.to_le_bytes());
                let nn = if ty >= 12 { 256 } else { 32 };
                let mut o = vec![7.0f32; nn];
                ok &= dequant_row(ty, &data, &mut o)
                    == Err("non-finite weight")
                    && o.iter().all(|&v| v == 7.0);
                ok &= dequant_dot(ty, &data, &vec![1.0; nn])
                    == Err("non-finite weight");
            }
        }
        ok
    });

    // Activation side: NaN/+inf/-inf x or xsums, and
    // finite-input overflow, are Err("non-finite dot
    // result") -- including 0 * inf. -0/subnormal x fine.
    check("nonfinite-x-xsums-overflow", {
        let blk = [0u8; 34];
        dequant_dot(8, &blk, &[f32::INFINITY; 32])
            == Err("non-finite dot result")
            && dequant_dot(8, &blk, &[f32::NEG_INFINITY; 32])
                == Err("non-finite dot result")
            && dequant_dot_scalar(8, &blk, &[f32::NAN; 32])
                == Err("non-finite dot result")
            && dequant_dot_xsums(2, &[0; 18], &[1.0; 32], &[f32::NAN])
                == Err("non-finite dot result")
            && dequant_dot_multiacc(12, &[0; 144], &[1.0; 256],
                    &[f32::INFINITY; 8])
                == Err("non-finite dot result")
            && dequant_dot(0, &f32::MAX.to_le_bytes(), &[2.0])
                == Err("non-finite dot result")
            && dequant_dot(0, &f32::MAX.to_le_bytes(), &[-2.0])
                == Err("non-finite dot result")
            && dequant_dot(8, &blk, &[-0.0; 32]) == Ok(0.0)
            && dequant_dot(8, &blk, &[f32::from_bits(1); 32]) == Ok(0.0)
    });

    // Finite regression: ordinary rows/dots unchanged.
    check("finite-unchanged", {
        let mut blk = [0u8; 34];
        blk[0..2].copy_from_slice(&0x3800u16.to_le_bytes()); // d=0.5
        blk[2] = 4;
        blk[3] = (-2i8) as u8;
        let mut o = [0.0f32; 32];
        dequant_row(8, &blk, &mut o).is_ok()
            && o[0] == 2.0 && o[1] == -1.0
            && dequant_dot(8, &blk, &[1.0; 32]) == Ok(1.0)
            && dequant_dot_scalar(8, &blk, &[1.0; 32]) == Ok(1.0)
    });

    println!("{pass} passed");
}
