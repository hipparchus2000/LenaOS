//! Host regression tests for the Rattle round 33 mp3
//! bug merge-backs (kernel/src/common/drivers/audio/
//! mp3.rs, GUID 354eaa7c-4dbf-5a8d-9266-eb2ce840ee1b).
//! Bugs reproduced pre-fix (differential check pins in
//! components/mp3), fixed both sides:
//!   - probe reported a skipped Xing frame's rate/
//!     channels while decode used the first audio
//!     frame's; duration priced every frame at the
//!     first header's samples/rate; average bitrate
//!     was the plain per-frame mean;
//!   - an ID3v2 tag declared past EOF fell back to
//!     scanning from byte 0, decoding tag payload as
//!     audio; a trailing ID3v1 tag was scanned, so a
//!     sync-like sequence in tag text counted as an
//!     extra frame;
//!   - part2_3_length past the available main data
//!     decoded invented zero bits as loud audio
//!     (now a silent granule);
//!   - the Decoder re-ran the confirming-sync check
//!     on the first audio frame after an info frame
//!     and could reject a stream probe accepted;
//!   - info frames never pruned the bit reservoir
//!     (a stream of them copied the whole file);
//!     the main-data clone copied the whole retained
//!     reservoir (now capped at the 2112 bytes four
//!     granule-channels can consume).
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/rattle_round33_mp3_host_test.rs \
//!     -o /tmp/r33_mp3 && /tmp/r33_mp3
//!
//! Boundary method (Jeff): limit-1/limit/limit+1
//! (ID3v2 sizes, reservoir back-pointer 380/381/382,
//! part2_3 3168/3169), seeded-random mutated streams,
//! storage-type extremes (whole header space).

#[path = "../kernel/src/common/drivers/audio/mp3.rs"]
pub mod mp3;
use mp3::*;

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

fn frame(ver: u32, br: u32, kbps: u32, sr: u32, rate: u32,
         mode: u32) -> Vec<u8> {
    let coeff = if ver == 3 { 144 } else { 72 };
    let len = (coeff * kbps * 1000 / rate) as usize;
    let h: u32 = (0x7ff << 21) | (ver << 19) | (1 << 17)
        | (1 << 16) | (br << 12) | (sr << 10) | (mode << 6);
    let mut f = vec![0u8; len];
    f[..4].copy_from_slice(&h.to_be_bytes());
    f
}
fn st() -> Vec<u8> { frame(3, 9, 128, 0, 44100, 0) }
fn mono() -> Vec<u8> { frame(3, 9, 128, 0, 44100, 3) }
fn nz(s: &[i16]) -> usize { s.iter().filter(|&&x| x != 0).count() }

struct Bw { bytes: Vec<u8>, pos: usize }
impl Bw {
    fn bits(&mut self, v: u32, n: u32) {
        for i in (0..n).rev() {
            if (v >> i) & 1 == 1 {
                self.bytes[self.pos / 8] |= 1 << (7 - self.pos % 8);
            }
            self.pos += 1;
        }
    }
}
// MPEG-1 frame, crafted side info, filled main data.
fn crafted(mode: u32, mdb: u32, part: u32, fill: u8) -> Vec<u8> {
    let ch = if mode == 3 { 1 } else { 2 };
    let side_len = if ch == 1 { 17 } else { 32 };
    let mut f = vec![fill; 417];
    f[..4].copy_from_slice(&st()[..4]);
    f[3] = (mode as u8) << 6;
    let mut bw = Bw { bytes: vec![0; side_len], pos: 0 };
    bw.bits(mdb, 9);
    bw.bits(0, if ch == 1 { 5 } else { 3 });
    for _ in 0..ch { for _ in 0..4 { bw.bits(0, 1); } }
    for _ in 0..2 {
        for _ in 0..ch {
            bw.bits(part, 12);
            bw.bits(100, 9); // big_values
            bw.bits(210, 8); // global_gain
            bw.bits(0, 4);   // scalefac_compress
            bw.bits(0, 1);   // window_switching
            bw.bits(1, 5); bw.bits(1, 5); bw.bits(1, 5);
            bw.bits(7, 4); bw.bits(7, 3);
            bw.bits(0, 1); bw.bits(0, 1); bw.bits(0, 1);
        }
    }
    f[4..4 + side_len].copy_from_slice(&bw.bytes);
    f
}

fn main() {
    let two = [st(), st()].concat();
    // Probe format from first audio frame, not Xing frame.
    let mut xing = st();
    xing[36..40].copy_from_slice(b"Xing");
    let d = [xing.clone(), mono()].concat();
    let p = probe(&d).unwrap();
    let dec = decode(&d).unwrap();
    check!("xing format agrees",
        (p.sample_rate, p.channels, p.duration_ms) == (44100, 1, 26)
        && (dec.1, dec.2) == (44100, 1));
    // Mixed-rate duration per frame: 36 + 24 = 60 ms.
    let mr = [frame(3, 9, 128, 2, 32000, 0),
              frame(3, 9, 128, 1, 48000, 0)].concat();
    let p = probe(&mr).unwrap();
    check!("mixed-rate duration",
        (p.sample_rate, p.bitrate_kbps, p.duration_ms)
            == (32000, 128, 60));
    // Xing + audio + junk believed by both probe and Decoder.
    let mut xaj = xing.clone();
    xaj.extend(&st());
    xaj.extend(b"junkjunk");
    check!("xing+audio+junk",
        probe(&xaj).map(|i| i.duration_ms) == Some(26)
        && decode(&xaj).map(|x| x.0.len()) == Ok(2304));
    // Oversized ID3v2 claims the file.
    let mut big = b"ID3\x04\x00\x00\x7f\x7f\x7f\x7f".to_vec();
    big.extend(&two);
    check!("oversized id3v2", probe(&big).is_none()
        && decode(&big).is_err());
    // ID3v2 size boundaries skip exactly.
    let id3_of = |size: usize| {
        let mut v = b"ID3\x04\x00\x00".to_vec();
        v.push(((size >> 21) & 0x7f) as u8);
        v.push(((size >> 14) & 0x7f) as u8);
        v.push(((size >> 7) & 0x7f) as u8);
        v.push((size & 0x7f) as u8);
        v.extend(vec![0u8; size]);
        v.extend(&two);
        v
    };
    check!("id3v2 boundaries",
        [0usize, 1, 127, 128, 16383].iter().all(|&n| {
            probe(&id3_of(n)).map(|i| i.duration_ms) == Some(52) }));
    // ID3v1 tag containing a small frame is stripped.
    let small = frame(0, 1, 8, 2, 8000, 3);
    let mut tag = two.clone();
    let mut id3v1 = vec![0u8; 128];
    id3v1[..3].copy_from_slice(b"TAG");
    id3v1[3..3 + small.len()].copy_from_slice(&small);
    tag.extend(id3v1);
    check!("id3v1 stripped",
        probe(&tag).map(|i| i.duration_ms) == Some(52)
        && decode(&tag).map(|x| x.0.len()) == Ok(4608));
    // part2_3_length past main data: silent granule.
    let over = crafted(0, 0, 4095, 0xa5);
    check!("part2_3 overrun silent",
        decode(&over).map(|x| (x.0.len(), nz(&x.0)))
            == Ok((2304, 0)));
    let mono_part = |part: u32| {
        decode(&crafted(3, 0, part, 0xa5)).unwrap().0
    };
    check!("part2_3 boundary",
        nz(&mono_part(1584)) > 0 && nz(&mono_part(3168)) > 0
        && nz(&mono_part(3169)) == 0);
    // Reservoir back-pointer boundary (prev main = 381).
    let prev = crafted(0, 0, 0, 0xa5);
    let back_at = |mdb: u32| {
        nz(&decode(&[prev.clone(), crafted(0, mdb, 200, 0)]
            .concat()).unwrap().0)
    };
    check!("reservoir boundary",
        back_at(381) > 0
        && back_at(382) == nz(&decode(&prev).unwrap().0));
    // Whole header space probes/decodes silent exact lengths.
    let m1 = [32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192,
              224, 256, 320];
    let lsf = [8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112,
               128, 144, 160];
    let mut ok = true;
    for &(ver, table) in &[(3u32, &m1[..]), (2, &lsf[..]),
                           (0, &lsf[..])] {
        let rates: [u32; 3] = match ver {
            3 => [44100, 48000, 32000],
            2 => [22050, 24000, 16000],
            _ => [11025, 12000, 8000],
        };
        for (i, &kbps) in table.iter().enumerate() {
            for sr in 0..3u32 {
                for mode in 0..4u32 {
                    let f = frame(ver, i as u32 + 1, kbps, sr,
                                  rates[sr as usize], mode);
                    let spf = if ver == 3 { 1152 } else { 576 };
                    let ch = if mode == 3 { 1u32 } else { 2 };
                    ok &= probe(&f).map(|x| (x.sample_rate,
                        x.channels, x.bitrate_kbps))
                        == Some((rates[sr as usize], ch, kbps))
                        && decode(&f).map(|x| (x.0.len(), nz(&x.0)))
                            == Ok((spf * ch as usize, 0));
                }
            }
        }
    }
    check!("whole header space", ok);
    // Seeded-random mutated streams: no panic, formats agree.
    let mut seed = 0x9e3779b9u32;
    let mut rnd = move || {
        seed ^= seed << 13; seed ^= seed >> 17;
        seed ^= seed << 5; seed
    };
    let mut fuzz_ok = true;
    for trial in 0..2000u32 {
        let mut data = Vec::new();
        for _ in 0..(1 + rnd() % 4) {
            let ver = [0u32, 2, 3][(rnd() % 3) as usize];
            let br = 1 + rnd() % 14;
            let sr = rnd() % 3;
            let kbps = if ver == 3 { m1[(br - 1) as usize] }
                       else { lsf[(br - 1) as usize] };
            let rate = match ver {
                3 => [44100, 48000, 32000][sr as usize],
                2 => [22050, 24000, 16000][sr as usize],
                _ => [11025, 12000, 8000][sr as usize],
            };
            let mut f = frame(ver, br, kbps, sr, rate, rnd() % 4);
            for b in f.iter_mut().skip(4) { *b = rnd() as u8; }
            if trial % 11 == 0 && f.len() > 40 {
                f[36..40].copy_from_slice(b"Xing");
            }
            data.extend_from_slice(&f);
        }
        if let (Some(p), Ok(d)) = (probe(&data), decode(&data)) {
            fuzz_ok &= p.sample_rate == d.1 && p.channels == d.2;
        }
    }
    check!("seeded fuzz agreement", fuzz_ok);
    // Round 33 goal-shape pins (host side): extreme
    // fill decodes deterministically, and a 500-frame
    // stream probes with exact duration/average.
    let extreme = [crafted(0, 0, 1500, 0xff),
                   crafted(3, 0, 1584, 0xa5)].concat();
    let d1 = decode(&extreme).unwrap().0;
    let d2 = decode(&extreme).unwrap().0;
    check!("extreme fill deterministic",
        d1 == d2 && nz(&d1) > 0);
    let long: Vec<u8> = (0..500).flat_map(|_| st()).collect();
    let p = probe(&long).unwrap();
    check!("long stream probe",
        (p.sample_rate, p.channels, p.bitrate_kbps,
         p.duration_ms) == (44100, 2, 128, 13061));

    unsafe {
        println!("mp3 host regression: {}/{} passed",
                 PASS, PASS + FAIL);
        if FAIL > 0 { std::process::exit(1); }
    }
}
