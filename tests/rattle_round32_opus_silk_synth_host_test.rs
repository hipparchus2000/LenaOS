//! Host regression tests, Rattle round 32 opus-silk-synth
//! slice (GUID 0899c5f7-b4be-5369-998a-952be9a7826c):
//! crafted pub SilkPacket/SilkFrame fields panicked or
//! produced non-finite PCM, extreme stage-2 residuals
//! overflowed NLSF reconstruction, and alternating-
//! extreme NLSFs overflowed the LPC combine. Fixed both
//! sides by clamping crafted fields to the coded domain
//! (identity on opus-silk output), saturating integer
//! arithmetic, and finite-clamping synthesis state.
//! Jeff boundary method: limit-1/limit/limit+1, seeded
//! random, storage-type extremes. Run:
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round32_opus_silk_synth_host_test.rs \
//!     -o /tmp/r32oss && /tmp/r32oss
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
use opus_silk::{SignalType, SilkBandwidth, SilkDecoder, SilkFrame, SilkPacket};
use opus_silk_synth::*;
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
fn info() -> PacketInfo {
    PacketInfo { config: 0, mode: Mode::SilkOnly, bandwidth: Bandwidth::Wide,
        stereo: false, code: 0, samples_per_frame: 960, frame_count: 1,
        frames: [(0, 0); 48] }
}
fn good_packet() -> SilkPacket {
    SilkDecoder::new().decode_packet(&info(), &[0xffu8; 100]).unwrap()
}
fn crafted<F: Fn(&mut SilkFrame)>(mutate: F) -> bool {
    let mut bad = good_packet();
    if let Some(f) = bad.frames[1].as_mut() { mutate(f); }
    let mut s = SilkPcmDecoder::new();
    let mut o = Vec::new();
    s.synth_packet(&bad, &mut o).is_ok()
        && o.iter().all(|x| x.is_finite())
}
fn main() {
    check!("tables sane", synth_table_check() == (129, 129));
    check!("stage1 clamped 31/32/33/MAX", {
        let at31 = reconstruct_nlsf_q15(SilkBandwidth::Wide, 31, &[0; 16]);
        [32usize, 33, usize::MAX].iter().all(|&s| {
            reconstruct_nlsf_q15(SilkBandwidth::Wide, s, &[0; 16]) == at31
        })
    });
    check!("stage2 clamped +-10, extremes stabilise", {
        reconstruct_nlsf_q15(SilkBandwidth::Wide, 0, &[i32::MAX; 16])
            == reconstruct_nlsf_q15(SilkBandwidth::Wide, 0, &[10; 16])
            && reconstruct_nlsf_q15(SilkBandwidth::Wide, 0, &[i32::MIN; 16])
                == reconstruct_nlsf_q15(SilkBandwidth::Wide, 0, &[-10; 16])
    });
    check!("LPC order clamped 16 else 10; alt extremes saturate", {
        let n = reconstruct_nlsf_q15(SilkBandwidth::Wide, 0, &[0; 16]);
        let nb = lpc_from_nlsf_q15(&n, 10);
        [0usize, 9, 11, 15, 17, usize::MAX].iter()
            .all(|&o| lpc_from_nlsf_q15(&n, o) == nb)
            && lpc_from_nlsf_q15(&[i32::MAX, i32::MIN].repeat(8).try_into().unwrap(), 16)[..4]
                == [0, -2733, 0, -228]
    });
    check!("crafted lengths/subframes clamped finite", {
        [0usize, 1, 2, 319, 320, 321, usize::MAX].iter()
            .all(|&n| crafted(move |f| f.frame_samples = n))
            && [0usize, 1, 2, 3, 4, 5, usize::MAX].iter()
                .all(|&n| crafted(move |f| f.subframes = n))
    });
    check!("crafted lags/gains/scaling clamped finite", {
        [0i32, 15, 16, 288, 289, i32::MAX, i32::MIN].iter()
            .all(|&lag| crafted(move |f| {
                f.signal = SignalType::Voiced;
                f.pitch_lags = [lag; 4];
            }))
            && [0i32, -1, 81920, 1_686_110_208, i32::MAX, i32::MIN].iter()
                .all(|&g| crafted(move |f| {
                    f.signal = SignalType::Voiced;
                    f.gains_q16 = [g; 4];
                }))
            && crafted(|f| f.ltp_scaling_q14 = i32::MAX)
            && crafted(|f| f.pulses = [i32::MAX; 320])
            && crafted(|f| f.pulses = [i32::MIN; 320])
    });
    check!("intervals clamped: 0 Ok(0), MAX appends then errors", {
        let mut zero = good_packet();
        zero.intervals = 0;
        let mut extra = good_packet();
        extra.intervals = usize::MAX;
        let mut p = SilkPcmDecoder::new();
        let mut o = Vec::new();
        let mut p2 = SilkPcmDecoder::new();
        let mut o2 = Vec::new();
        p.synth_packet(&zero, &mut o) == Ok(0) && o.is_empty()
            && p2.synth_packet(&extra, &mut o2)
                == Err("opus silk synth: missing mid frame")
            && o2.len() == 960 && o2.iter().all(|x| x.is_finite())
    });
    check!("stereo weights extremes finite across packets", {
        let mut pkt = good_packet();
        pkt.stereo = true;
        if let Some(f) = pkt.frames[1].as_mut() {
            f.stereo_weights_q13 = Some([i32::MAX, i32::MIN]);
        }
        let mut s = SilkPcmDecoder::new();
        let mut o = Vec::new();
        let r1 = s.synth_packet(&pkt, &mut o);
        if let Some(f) = pkt.frames[1].as_mut() {
            f.stereo_weights_q13 = Some([i32::MIN, i32::MAX]);
        }
        r1 == Ok(960) && s.synth_packet(&pkt, &mut o) == Ok(960)
            && o.iter().all(|x| x.is_finite())
    });
    check!("genuine packet unchanged shape: 960 finite, overshoot kept", {
        let mut p = SilkPcmDecoder::new();
        let mut o = Vec::new();
        let mut pk = vec![72u8];
        pk.extend_from_slice(&[0xffu8; 100]);
        p.decode_packet(&pk, &mut o) == Ok(960)
            && o.len() == 960
            && o.iter().all(|x| x.is_finite())
            && o.iter().fold(0f32, |a, &x| a.max(x.abs())) > 1.0
    });
    check!("seeded-random crafted packets finite, no panic", {
        let mut s: u32 = 0xdeadbeef;
        let mut dec = SilkPcmDecoder::new();
        let mut ok = true;
        for _ in 0..300 {
            let mut rnd = || {
                s = s.wrapping_mul(1664525).wrapping_add(1013904223);
                s
            };
            let mut pkt = good_packet();
            pkt.stereo = rnd() % 2 == 0;
            pkt.intervals = (rnd() % 6) as usize;
            pkt.subframes = (rnd() % 8) as usize;
            for fr in pkt.frames.iter_mut().flatten() {
                fr.frame_samples = (rnd() % 400) as usize;
                fr.subframes = (rnd() % 9) as usize;
                fr.gains_q16 = [rnd() as i32, 0, i32::MAX, i32::MIN];
                fr.pitch_lags = [rnd() as i32, 0, 16, 288];
                for k in 0..16 { fr.nlsf_stage2[k] = rnd() as i32; }
                fr.stereo_weights_q13 = Some([rnd() as i32, rnd() as i32]);
            }
            let mut o = Vec::new();
            let _ = dec.synth_packet(&pkt, &mut o);
            ok &= o.iter().all(|x| x.is_finite());
        }
        ok
    });
    unsafe {
        println!("r32 opus-silk-synth host: {}/{} passed", PASS, PASS + FAIL);
        if FAIL > 0 { std::process::exit(1); }
    }
}
