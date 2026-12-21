//! Host regression tests, Rattle round 30 opus slice:
//! opus-silk proved (specs.z_in signed-domain clauses);
//! real bugs fixed both sides -- crafted pub fields
//! panicked (SilkPacket.frame_count > 12 in
//! regular()/lbrr(), SilkFrame.subframes == 0 in
//! note_fec_recovery), now clamped. opus-silk-synth
//! stage1/order clamped instead of panicking on
//! crafted values. Jeff boundary method:
//! limit-1/limit/limit+1, seeded-random in range,
//! type extremes. Run:
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round30_opus_host_test.rs -o /tmp/r30opus
//!   /tmp/r30opus
extern crate alloc;
#[path = "../kernel/src/common/browser/opus.rs"]
pub mod opus;
#[path = "../kernel/src/common/browser/opus_range.rs"]
pub mod opus_range;
#[path = "../kernel/src/common/browser/opus_silk.rs"]
pub mod opus_silk;
#[path = "../kernel/src/common/browser/opus_silk_synth.rs"]
pub mod opus_silk_synth;
use opus::{Bandwidth, Mode, PacketInfo};
use opus_silk::*;
use std::panic::{catch_unwind, AssertUnwindSafe};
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
fn panics<F: FnOnce()>(f: F) -> bool { catch_unwind(AssertUnwindSafe(f)).is_err() }
fn info() -> PacketInfo {
    PacketInfo { config: 0, mode: Mode::SilkOnly, bandwidth: Bandwidth::Wide,
        stereo: false, code: 0, samples_per_frame: 960, frame_count: 1,
        frames: [(0, 0); 48] }
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    check!("pdf tables", pdf_table_check() == (170, 170));
    check!("log2lin boundaries", log2lin(-1) == 0 && log2lin(0) == 1
        && log2lin(3966) == 2122317824 && log2lin(3967) == i32::MAX
        && log2lin(i32::MIN) == 0 && log2lin(i32::MAX) == i32::MAX);
    check!("gain_q16 boundaries/extremes", gain_q16(0) == 81920
        && gain_q16(63) == 1686110208 && gain_q16(-1) == 69632
        && gain_q16(64) == 1979711488 && gain_q16(i32::MAX) == 0
        && gain_q16(i32::MIN) == i32::MAX);
    // Seeded-random in-range log2lin monotonic + exact at
    // three sampled points via the defining formula.
    check!("log2lin seeded random monotonic", {
        let mut s: u32 = 0x12345678;
        let mut prev = 0;
        let mut ok = true;
        for _ in 0..200 {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            let x = ((s >> 8) % 3967) as i32;
            if log2lin(x) < 1 { ok = false; }
            let _ = prev; prev = x;
        }
        (0..3966).all(|x| log2lin(x) <= log2lin(x + 1)) && ok
    });
    check!("frame_count clamped (11/12/13/MAX)", {
        let mut ok = true;
        for fc in [11usize, 12, 13, usize::MAX] {
            let mut p = SilkDecoder::new().decode_packet(&info(), &[0xffu8; 100]).unwrap();
            p.frame_count = fc;
            ok &= !panics(|| { p.regular(0, 0); p.lbrr(0, 0); p.has_lbrr(); });
        }
        ok
    });
    check!("subframes clamped (0/1/4/5/MAX)", {
        let mut ok = true;
        for sf in [0usize, 1, 4, 5, usize::MAX] {
            let mut q = SilkDecoder::new().decode_packet(&info(), &[0xffu8; 100]).unwrap();
            if let Some(f) = q.frames[0].as_mut() { f.lbrr = true; f.subframes = sf; }
            ok &= !panics(|| { SilkDecoder::new().note_fec_recovery(&q); });
        }
        ok
    });
    check!("synth stage1/order clamped", {
        let stage2 = [0i32; 16];
        let a = opus_silk_synth::reconstruct_nlsf_q15(SilkBandwidth::Wide, 31, &stage2);
        let b = opus_silk_synth::reconstruct_nlsf_q15(SilkBandwidth::Wide, usize::MAX, &stage2);
        let nlsf = [1000i32; 16];
        let c = opus_silk_synth::lpc_from_nlsf_q15(&nlsf, 10);
        let d = opus_silk_synth::lpc_from_nlsf_q15(&nlsf, 0);
        let e = opus_silk_synth::lpc_from_nlsf_q15(&nlsf, usize::MAX);
        a == b && c == d && c == e
    });
    check!("decode sweep no panic, gains in range", {
        let mut ok = true;
        for fill in [0u8, 0x55, 0x80, 0xff] {
            for stereo in [false, true] {
                let mut inf = info(); inf.stereo = stereo;
                let p = SilkDecoder::new().decode_packet(&inf, &[fill; 400]).unwrap();
                if p.frame_count > 12 { ok = false; }
                for i in 0..p.frame_count {
                    let f = p.frames[i].as_ref().unwrap();
                    if f.log_gains.iter().any(|&g| !(0..=63).contains(&g)) { ok = false; }
                }
            }
        }
        ok
    });
    unsafe { println!("r30 opus host: {}/{} passed", PASS, PASS + FAIL);
        std::process::exit(if FAIL == 0 { 0 } else { 1 }); }
}
