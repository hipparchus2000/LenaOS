//! Host regression tests, Rattle round 36 opus-celt
//! slice (GUIDs: alloc 39326562, energy 5964d6aa, pvq
//! 06894888, rate 24be7a64, synth f872de76): crafted
//! parameters and pub fields panicked or produced
//! non-finite PCM (postfilter octave shift, clamp(0,
//! negative) in PVQ partition, Laplace probability
//! overflow, geometry indices past the 21-band tables,
//! ebits shift, NaN state propagation). Fixed both sides
//! by clamping crafted input to the coded domain
//! (identity on genuine frames, pinned below), saturating
//! integer arithmetic, and finite-clamping float state
//! (NaN -> 0, infinities -> bound). Jeff boundary method:
//! limit-1/limit/limit+1, seeded random, storage-type
//! extremes. Run:
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round36_opus_celt_host_test.rs \
//!     -o /tmp/r36oc && /tmp/r36oc
extern crate alloc;
#[path = "../kernel/src/common/browser/opus.rs"]
pub mod opus;
#[path = "../kernel/src/common/browser/opus_range.rs"]
pub mod opus_range;
#[path = "../kernel/src/common/browser/imdct_fft.rs"]
pub mod imdct_fft;
#[path = "../kernel/src/common/browser/opus_celt_alloc.rs"]
pub mod opus_celt_alloc;
#[path = "../kernel/src/common/browser/opus_celt_energy.rs"]
pub mod opus_celt_energy;
#[path = "../kernel/src/common/browser/opus_celt_pvq.rs"]
pub mod opus_celt_pvq;
#[path = "../kernel/src/common/browser/opus_celt_rate.rs"]
pub mod opus_celt_rate;
#[path = "../kernel/src/common/browser/opus_celt_synth.rs"]
pub mod opus_celt_synth;
use opus::{Bandwidth, Mode, PacketInfo};
use opus_range::RangeDecoder;
use opus_celt_alloc as calloc;
use opus_celt_energy as energy;
use opus_celt_pvq as pvq;
use opus_celt_rate as rate;
use opus_celt_synth as synth;
static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($name:expr, $cond:expr) => {
        if $cond { unsafe { PASS += 1 } } else {
            unsafe { FAIL += 1 }
            println!("FAIL {}", $name);
        }
    };
}
fn info(mode: Mode, bw: Bandwidth, stereo: bool, spf: u32) -> PacketInfo {
    PacketInfo { config: 0, mode, bandwidth: bw, stereo, code: 0,
        samples_per_frame: spf, frame_count: 1, frames: [(0, 0); 48] }
}
fn finite2(a: &[[f32; 800]; 2]) -> bool { a.iter().flatten().all(|v| v.is_finite()) }
fn main() {
    // ---- alloc: genuine rows + clamped boundaries ----
    check!("band_cap rows", (0..21).map(|b| calloc::band_cap(0, 1, b)).collect::<Vec<_>>()
        == vec![72,72,72,72,72,72,72,72,112,112,112,112,249,249,249,363,363,464,594,562,555]
        && (0..21).map(|b| calloc::band_cap(3, 2, b)).collect::<Vec<_>>()
        == vec![1072,1072,1072,1072,1072,1072,1072,1072,2120,2120,2120,2120,
                4192,4192,4192,6024,6024,7648,9792,9360,9152]);
    check!("band_cap/boost clamp limit-1/limit/limit+1/extremes",
        calloc::band_cap(4, 1, 0) == calloc::band_cap(3, 1, 0)
        && calloc::band_cap(0, 0, 0) == calloc::band_cap(0, 1, 0)
        && calloc::band_cap(0, 3, 0) == calloc::band_cap(0, 2, 0)
        && calloc::band_cap(0, 1, 21) == calloc::band_cap(0, 1, 20)
        && calloc::band_cap(usize::MAX, usize::MAX, usize::MAX) == calloc::band_cap(3, 2, 20)
        && calloc::boost_quanta(usize::MAX, usize::MAX, usize::MAX) == 352
        && calloc::boost_quanta(0, 0, 0) == 8);
    check!("alloc header starved/zero/ff genuine", {
        let mut d = RangeDecoder::new(&[]);
        let h = calloc::decode_alloc_header(&mut d, 0, 0, 21, 0, 1, false);
        let starved = h.spread == calloc::SPREAD_NORMAL && h.alloc_trim == 5
            && h.bits_remaining == -9 && !h.error;
        let mut d = RangeDecoder::new(&[0u8; 100]);
        let h = calloc::decode_alloc_header(&mut d, 800, 0, 21, 3, 2, true);
        let zero = h.tf_res == [3; 21] && h.anti_collapse_rsv == 8;
        let mut d = RangeDecoder::new(&[0xffu8; 100]);
        let h = calloc::decode_alloc_header(&mut d, 800, 0, 21, 3, 2, true);
        starved && zero && h.spread == calloc::SPREAD_AGGRESSIVE
            && h.total_boost == 4800 && h.alloc_trim == 5 && !h.error
    });
    check!("alloc header crafted clamped", {
        [(800,0,22,0,1),(800,0,21,4,1),(800,0,21,0,0),(800,0,21,0,3),
         (i32::MAX,0,21,3,2),(i32::MIN,0,21,3,2),(800,10,5,0,1),
         (800,usize::MAX,usize::MAX,usize::MAX,usize::MAX)].iter().all(|&(tb,s,e,lm,ch)| {
            let mut d = RangeDecoder::new(&[0xffu8; 100]);
            let h = calloc::decode_alloc_header(&mut d, tb, s, e, lm, ch, true);
            h.spread <= 3 && h.alloc_trim <= 10
        })
    });
    // ---- energy ----
    check!("laplace genuine + clamped domain", {
        let mut d = RangeDecoder::new(&[0u8; 50]);
        let a = energy::laplace_decode(&mut d, 72 << 7, 127 << 6);
        let mut d = RangeDecoder::new(&[0xffu8; 50]);
        let b = energy::laplace_decode(&mut d, 72 << 7, 127 << 6);
        a == 0 && b == 30
        && [(0,1),(32767,11456),(32768,1),(1,0),(1,11457),(u32::MAX,i32::MAX),(1,i32::MIN)]
            .iter().all(|&(fs,dec)| {
                let mut d = RangeDecoder::new(&[0xffu8; 10]);
                energy::laplace_decode(&mut d, fs, dec).abs() <= 16384
            })
    });
    check!("coarse starved + crafted finite", {
        let mut d = RangeDecoder::new(&[0u8; 100]);
        let (mut old, mut qi) = ([[0.0f32; 21]; 2], [[0i32; 21]; 2]);
        energy::decode_coarse_energy(&mut d, 0, 0, 21, 3, 1, false, &mut old, &mut qi);
        let starved = qi[0] == [-1; 21] && (old[0][0] + 1.0).abs() < 1e-6;
        [(4,1,21),(0,3,21),(0,0,21),(0,1,22),(usize::MAX,usize::MAX,usize::MAX)]
            .iter().all(|&(lm,ch,e)| {
                let mut d = RangeDecoder::new(&[0xffu8; 100]);
                let (mut old, mut qi) = ([[f32::NAN; 21]; 2], [[0i32; 21]; 2]);
                energy::decode_coarse_energy(&mut d, i32::MAX, 0, e, lm, ch, false, &mut old, &mut qi);
                old.iter().flatten().all(|v| v.is_finite())
            }) && starved
    });
    check!("energy_abs clamped finite", {
        let f = energy::CeltCoarseFrame { silence: false, postfilter: None,
            transient: false, intra: false, lm: 3, start: 0, end: 21, channels: 2,
            qi: [[0; 21]; 2], energy_rel: [[f32::NAN; 21]; 2],
            tell: 0, tell_frac: 0, error: false };
        f.energy_abs(0, 0).is_finite() && f.energy_abs(2, 0) == f.energy_abs(1, 0)
            && f.energy_abs(0, 21) == f.energy_abs(0, 20)
            && f.energy_abs(usize::MAX, usize::MAX).is_finite()
    });
    check!("postfilter octave sweep no panic, pitch in range", {
        (0..=255u8).all(|b0| (0..=255u8).step_by(17).all(|b1| {
            let mut frame = [0u8; 100]; frame[0] = b0; frame[1] = b1;
            let mut dec = energy::CeltEnergyDecoder::new();
            let mut syn = synth::CeltSynth::new();
            match dec.decode_frame_pcm(
                &info(Mode::CeltOnly, Bandwidth::Full, false, 960), &frame, &mut syn) {
                Ok(p) => p.pcm.iter().flatten().all(|v| v.is_finite()),
                Err(_) => true,
            }
        }))
    });
    // ---- pvq helpers ----
    check!("pvq helper boundaries", pvq::log2_frac(0, 3) == -8
        && pvq::log2_frac(1, 3) == 0 && pvq::log2_frac(u32::MAX, 3) == 256
        && pvq::log2_frac(5, -1) == pvq::log2_frac(5, 0)
        && pvq::get_pulses(-5) == 0 && pvq::get_pulses(40) == 128
        && pvq::get_pulses(i32::MAX) == 960 && pvq::get_pulses(i32::MIN) == 0
        && pvq::pvq_codebook_size(1, 100) == 2
        && pvq::pvq_codebook_size(i32::MAX, 1) == u32::MAX - 1
        && pvq::pvq_codebook_size(i32::MAX, 2) == u32::MAX
        && pvq::pvq_codebook_size(0, 1) == 0
        && pvq::pulses2bits(0, 1) >= 0 && pvq::pulses2bits(2, 256) == 256
        && pvq::bits2pulses(0, i32::MAX) <= 40
        && pvq::bitexact_cos(32767) == 0 && pvq::bitexact_cos(i32::MAX) == 0
        && pvq::bitexact_cos(0) == 32768
        && pvq::bitexact_log2tan(i32::MAX, i32::MIN).abs() <= 40000
        && pvq::compute_qn(0, i32::MAX, i32::MAX, i32::MIN, true) <= 256);
    check!("pulses/bits sweep bounds", (1..=176).step_by(7).all(|n|
        (-10..=300).step_by(13).all(|b| {
            let q = pvq::bits2pulses(n, b);
            (0..=40).contains(&q) && (0..=256).contains(&pvq::pulses2bits(n, q))
        })));
    check!("decode_pulses crafted", [(1,1,1),(8,8,8),(0,0,0),(0,1,0),(1,0,1),
        (-1,1,1),(1,-1,1),(176,128,176),(32,32,32),(8,8,4),(i32::MAX,1,1),(1,i32::MAX,1)]
        .iter().all(|&(n,k,len)| {
            let mut d = RangeDecoder::new(&[0xffu8; 100]);
            let mut iy = vec![7i32; len];
            let ryy = pvq::decode_pulses(&mut d, n, k, &mut iy);
            (0..=16384).contains(&ryy)
        }));
    check!("shape genuine + crafted finite", {
        let mut d = RangeDecoder::new(&[0xffu8; 200]);
        let mut seed = 1u32;
        let sh = pvq::decode_shape(&mut d, 0, 21, 3, 2, true, 2, &[3; 21],
            true, 0, 21, &[800; 21], 0, 6400, &mut seed);
        let genuine = finite2(&sh.coeffs) && sh.tell == 799;
        [(0,21,4,2,2),(0,22,3,2,2),(0,21,3,0,9),(0,21,3,3,usize::MAX),
         (10,5,3,2,2),(usize::MAX,usize::MAX,usize::MAX,usize::MAX,usize::MAX)]
            .iter().all(|&(s,e,lm,ch,spread)| {
                let mut d = RangeDecoder::new(&[0xffu8; 200]);
                let mut seed = 1u32;
                let sh = pvq::decode_shape(&mut d, s, e, lm, ch, true, spread,
                    &[i32::MAX; 21], true, usize::MAX, usize::MAX,
                    &[i32::MAX; 21], i32::MAX, i32::MAX, &mut seed);
                finite2(&sh.coeffs)
            }) && genuine
    });
    // ---- rate ----
    check!("allocation genuine + crafted invariants", {
        let mut d = RangeDecoder::new(&[0xffu8; 200]);
        let a = rate::compute_allocation(&mut d, 6400, &[0; 21], &[1000; 21], 5, 0, 21, 3, 2);
        let genuine = a.coded_bands == 18 && a.intensity == 18 && a.ebits[0] == 3;
        [(6400,5,0,21,3,0,0,1000),(6400,usize::MAX,21,21,4,3,0,1000),
         (i32::MAX,5,0,21,3,2,i32::MAX,i32::MAX),
         (i32::MIN,5,10,5,3,2,i32::MIN,i32::MIN),(6400,5,0,22,3,2,0,-100)]
            .iter().all(|&(total,trim,s,e,lm,ch,off,cap)| {
                let mut d = RangeDecoder::new(&[0xffu8; 200]);
                let a = rate::compute_allocation(&mut d, total, &[off; 21], &[cap; 21],
                    trim, s, e, lm, ch);
                a.coded_bands <= 21 && a.intensity <= 21
                    && a.ebits.iter().all(|&v| (0..=8).contains(&v))
                    && a.pvq_bits.iter().all(|&v| v >= 0)
                    && a.fine_priority.iter().all(|&v| (0..=1).contains(&v))
            }) && genuine
    });
    check!("allocation fine-split boundary/seeded/extremes", {
        // Attempt 10 regression: n==2 offset branch,
        // offset corrections, ebits/den and excess
        // extra_fine*c under overflow-checks, at
        // limit-1/limit/limit+1 and type extremes,
        // plus a seeded sweep; genuine pin above.
        let rows = [(0,0,21,0,1,0,0),(8,0,21,0,2,0,0),
            (6400,0,21,0,1,0,1),(6400,0,21,0,2,0,1),
            (262143,0,21,3,2,i32::MAX,0),(262144,0,21,3,2,0,65536),
            (262145,0,21,3,2,0,65537),(i32::MAX,0,21,usize::MAX,usize::MAX,i32::MAX,i32::MAX),
            (i32::MIN,20,21,0,0,i32::MIN,i32::MIN)];
        let inv = |a: &rate::CeltAllocation| a.coded_bands <= 21
            && a.intensity <= 21 && a.ebits.iter().all(|&v| (0..=8).contains(&v))
            && a.pvq_bits.iter().all(|&v| v >= 0)
            && a.fine_priority.iter().all(|&v| (0..=1).contains(&v));
        let boundary = rows.iter().all(|&(total,s,e,lm,ch,off,cap)| {
            let mut d = RangeDecoder::new(&[0xffu8; 200]);
            inv(&rate::compute_allocation(&mut d, total, &[off; 21], &[cap; 21], 5, s, e, lm, ch))
        });
        let mut seed = 0x36f10u32;
        let mut lcg = move || { seed = seed.wrapping_mul(1664525).wrapping_add(1013904223); seed };
        boundary && (0..300).all(|_| {
            let total = (lcg() % 600000) as i32 - 1000;
            let s = (lcg() % 23) as usize;
            let e = (lcg() % 23) as usize;
            let lm = (lcg() % 6) as usize;
            let ch = (lcg() % 4) as usize;
            let off = (lcg() % 200000) as i32 - 100000;
            let cap = (lcg() % 200000) as i32 - 1000;
            let pkt: Vec<u8> = (0..200).map(|_| (lcg() >> 24) as u8).collect();
            let mut d = RangeDecoder::new(&pkt);
            inv(&rate::compute_allocation(&mut d, total, &[off; 21], &[cap; 21], 5, s, e, lm, ch))
        })
    });
    check!("fine energy ebits clamped finite", [-1,0,8,9,30,31,32,33,i32::MAX]
        .iter().all(|&eb| {
            let mut d = RangeDecoder::new(&[0xffu8; 100]);
            let mut er = [[f32::NAN; 21]; 2];
            let f = rate::decode_fine_energy(&mut d, 0, 22, 3, &[eb; 21], &mut er);
            er.iter().flatten().all(|v| v.is_finite()) && f.f[0][0] <= 255
        }));
    // ---- synth ----
    check!("synth helpers NaN/inf loud-clamp", synth::sqrt_f32(f32::NAN) == 0.0
        && synth::sqrt_f32(f32::INFINITY).is_finite()
        && synth::exp2_f32(f32::NAN).is_finite()
        && synth::exp2_f32(f32::INFINITY).is_finite()
        && synth::window_rise(usize::MAX) == synth::window_rise(120)
        && synth::window_rise(0) >= 0.0 && synth::window_rise(119) <= 1.0);
    check!("finalise/anti/denorm crafted finite", {
        let fin_ok = [-2,-1,0,7,8,31,i32::MAX].iter().all(|&eb| {
            let mut d = RangeDecoder::new(&[0xffu8; 100]);
            let mut er = [[f32::NAN; 21]; 2];
            let used = synth::finalise_energy(&mut d, 0, 22, 3, &[eb; 21], &[0; 21],
                i32::MAX, &mut er);
            used <= 84 && er.iter().flatten().all(|v| v.is_finite())
        });
        let mut sh = pvq::CeltShape { coeffs: [[f32::NAN; 800]; 2],
            collapse_masks: [[0; 21]; 2], tell: 0, tell_frac: 0, error: false };
        let mut seed = 1u32;
        let filled = synth::anti_collapse(&mut sh, 0, 22, 4, 3, &[i32::MAX; 21],
            &[[f32::NAN; 21]; 2], &[[f32::INFINITY; 21]; 2],
            &[[f32::NEG_INFINITY; 21]; 2], &mut seed);
        let mut freq = vec![1.0f32; 960];
        synth::denormalise(&sh, 2, 0, 22, usize::MAX, false, &[[f32::NAN; 21]; 2], &mut freq);
        fin_ok && filled <= 1600 && finite2(&sh.coeffs)
            && freq.iter().all(|v| v.is_finite())
    });
    check!("imdct crafted finite", [(120,0,1,240),(0,0,1,120),(7,0,1,127),
        (960,0,1,1080),(120,usize::MAX,usize::MAX,240),(120,0,0,240),
        (120,0,1,10),(usize::MAX,0,1,10),(1,0,1,121)].iter().all(|&(n,off,stride,olen)| {
            let freq = vec![f32::NAN; 960];
            let mut out = vec![0.0f32; olen];
            synth::imdct_block(&freq, off, stride, n, &mut out);
            let ok1 = out.iter().all(|v| v.is_finite());
            let mut out = vec![0.0f32; olen];
            synth::imdct_block_direct(&freq, off, stride, n, &mut out);
            ok1 && out.iter().all(|v| v.is_finite())
        }));
    check!("synthesise crafted finite", {
        [(3,2,0,21),(4,2,0,21),(usize::MAX,2,0,21),(3,0,0,21),(3,3,0,22),(0,1,0,13)]
            .iter().all(|&(lm,ch,s,e)| {
                let coarse = energy::CeltCoarseFrame { silence: false,
                    postfilter: Some(energy::Postfilter { pitch: u32::MAX,
                        gain: f32::INFINITY, tapset: usize::MAX }),
                    transient: true, intra: false, lm, start: s, end: e, channels: ch,
                    qi: [[0; 21]; 2], energy_rel: [[f32::NAN; 21]; 2],
                    tell: 0, tell_frac: 0, error: false };
                let sh = pvq::CeltShape { coeffs: [[f32::NAN; 800]; 2],
                    collapse_masks: [[0; 21]; 2], tell: 0, tell_frac: 0, error: false };
                let mut syn = synth::CeltSynth::new();
                syn.prev_log_e = [[f32::NAN; 21]; 2];
                let mut out = [[0.0f32; 960]; 2];
                // Two frames: the post-filter applies from the second.
                let n1 = syn.synthesise(&coarse, &sh, &[[f32::NAN; 21]; 2], &mut out);
                let n2 = syn.synthesise(&coarse, &sh, &[[f32::NAN; 21]; 2], &mut out);
                (120..=960).contains(&n1) && n1 == n2
                    && out.iter().flatten().all(|v| v.is_finite())
            })
    });
    check!("section crafted + packet sweep finite", {
        let section_ok = [(i32::MAX,17,21,3,2),(i32::MIN,17,21,3,2),
            (1600,17,21,4,3),(1600,22,21,3,2)].iter().all(|&(tb,s,e,lm,ch)| {
                let mut dec = energy::CeltEnergyDecoder::new();
                let mut syn = synth::CeltSynth::new();
                let mut rd = RangeDecoder::new(&[0xffu8; 200]);
                match dec.decode_section_pcm(&mut rd, tb, s, e, lm, ch, &mut syn) {
                    Ok(p) => p.pcm.iter().flatten().all(|v| v.is_finite()),
                    Err(_) => true,
                }
            });
        let mut ok = 0; let mut nonfinite = 0;
        for toc in 0..=255u8 { for byte in [0u8, 0xff, 0x55] {
            let mut pkt = vec![toc]; pkt.extend_from_slice(&[byte; 100]);
            let mut d = synth::CeltPcmDecoder::new();
            let mut out = Vec::new();
            if d.decode_packet(&pkt, &mut out).is_ok() {
                ok += 1;
                if out.iter().any(|v| !v.is_finite()) { nonfinite += 1; }
            }
        }}
        section_ok && ok == 224 && nonfinite == 0
    });
    check!("seeded random packets finite", {
        let mut seed = 0x12345678u32;
        let mut lcg = move || { seed = seed.wrapping_mul(1664525).wrapping_add(1013904223); seed };
        (0..200).all(|_| {
            let len = 2 + (lcg() % 200) as usize;
            let pkt: Vec<u8> = (0..len).map(|_| (lcg() >> 24) as u8).collect();
            let mut d = synth::CeltPcmDecoder::new();
            let mut out = Vec::new();
            match d.decode_packet(&pkt, &mut out) {
                Ok(_) => out.iter().all(|v| v.is_finite()),
                Err(_) => true,
            }
        })
    });
    println!("{}/{} passed", unsafe { PASS }, unsafe { PASS + FAIL });
    if unsafe { FAIL } > 0 { std::process::exit(1); }
}
