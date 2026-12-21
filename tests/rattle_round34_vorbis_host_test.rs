//! Host regression tests for the Rattle round 34 vorbis
//! bug merge-backs (kernel/src/common/browser/vorbis.rs,
//! GUID 993508d4-42ac-5bf9-9661-1f4028f3e73c).
//! Bugs reproduced pre-fix (differential pins in
//! LenaOS-Rattle components/vorbis: 29/39, the 10
//! failures were these), fixed both sides:
//!   - a 1-6 byte setup header starting 0x05 panicked
//!     on the signature slice instead of erroring;
//!   - PCM output was never clipped (max floor peaks
//!     15.29, a large codebook minimum ~1957, huge
//!     exponents non-finite) -- now clipped to
//!     [-1, 1], NaN to 0, at overlap-add/flush;
//!   - codebook lookup min/delta unpacking to inf in
//!     f32 was accepted -- now rejected by name;
//!   - floor-1 y at/above the multiplier range was
//!     accepted -- now rejected by name;
//!   - neighbour prediction overflowed i32 for a
//!     crafted subclass value (~262143 at x=30000 of
//!     32768) -- now i64 saturating.
//! Full differential (39 checks) in LenaOS-Rattle
//! components/vorbis/tests/differential.rs.
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/rattle_round34_vorbis_host_test.rs \
//!     -o /tmp/r34_vorbis && /tmp/r34_vorbis
//!
//! Boundary method (Jeff): limit-1/limit/limit+1
//! (setup length 6/7, channels 8/9, blocksize
//! exponents 13/14, comment count 4096/4097, codebook
//! entries 262144/262145, floor-1 y 85/86/87, Xiph
//! 254/255/256), seeded-random mutated headers/
//! packets, storage-type extremes and halfway points.

extern crate alloc;

#[path = "../kernel/src/common/browser/imdct_fft.rs"]
mod imdct_fft;
#[path = "../kernel/src/common/browser/vorbis.rs"]
mod vorbis;
use vorbis::*;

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

struct BW { bytes: Vec<u8>, pos: usize }
impl BW {
    fn new() -> Self { BW { bytes: Vec::new(), pos: 0 } }
    fn w(&mut self, val: u32, bits: u32) {
        for i in 0..bits {
            let p = self.pos + i as usize;
            if p / 8 >= self.bytes.len() { self.bytes.push(0); }
            if (val >> i) & 1 == 1 { self.bytes[p / 8] |= 1 << (p % 8); }
        }
        self.pos += bits as usize;
    }
    fn bytes(mut self) -> Vec<u8> {
        if self.bytes.is_empty() { self.bytes.push(0); }
        self.bytes
    }
}
fn id_header(channels: u8, rate: u32, short_exp: u8, long_exp: u8) -> Vec<u8> {
    let mut v = vec![1u8];
    v.extend(b"vorbis");
    v.extend(0u32.to_le_bytes());
    v.push(channels);
    v.extend(rate.to_le_bytes());
    v.extend(128000i32.to_le_bytes());
    v.extend(96000i32.to_le_bytes());
    v.extend((-1i32).to_le_bytes());
    v.push((long_exp << 4) | short_exp);
    v.push(1);
    v
}
fn comment_header(vendor: &[u8], comments: &[&[u8]]) -> Vec<u8> {
    let mut v = vec![3u8];
    v.extend(b"vorbis");
    v.extend((vendor.len() as u32).to_le_bytes());
    v.extend(vendor);
    v.extend((comments.len() as u32).to_le_bytes());
    for c in comments {
        v.extend((c.len() as u32).to_le_bytes());
        v.extend(*c);
    }
    v.push(1);
    v
}
fn f32_pack(exp: u32, mantissa: u32) -> u32 { (exp << 21) | mantissa }

// Minimal setup: 1 codebook (dim 1, len 1, lookup 2 with
// the given minimum, so every residue sample is that
// minimum), floor 1 with no partitions, residue type 1,
// 1 mapping, the given modes.
struct Cfg {
    min_pack: u32,
    delta_pack: u32,
    floor_kind: u32,
    residue_end: u32,
    partition: u32, // written value; actual size is +1
    modes: Vec<bool>,
    multiplier_bits: u32,
    rangebits: u32,
    codebook_entries: u32,
    sparse_unused: bool,
    sparse_used: Option<usize>,
    floor_partitions: usize,
    class_dimensions: u32,
    subclass_book_plus1: u32,
    floor_x: Vec<u32>,
}
impl Default for Cfg {
    fn default() -> Self {
        Cfg { min_pack: f32_pack(788, 1),
              delta_pack: f32_pack(788, 0), floor_kind: 1,
              residue_end: 32, partition: 31, modes: vec![false],
              multiplier_bits: 0, rangebits: 5,
              codebook_entries: 1, sparse_unused: false,
              sparse_used: None, floor_partitions: 0,
              class_dimensions: 1, subclass_book_plus1: 0,
              floor_x: Vec::new() }
    }
}
fn setup(cfg: &Cfg) -> Vec<u8> {
    let mut bw = BW::new();
    bw.w(5, 8);
    for b in b"vorbis" { bw.w(*b as u32, 8); }
    bw.w(0, 8); // 1 codebook
    bw.w(0x56_43_42, 24);
    bw.w(1, 16); // dimensions
    bw.w(cfg.codebook_entries, 24);
    bw.w(0, 1); // not ordered
    if cfg.sparse_unused {
        bw.w(1, 1);
        for _ in 0..cfg.codebook_entries { bw.w(0, 1); }
    } else if let Some(used) = cfg.sparse_used {
        bw.w(1, 1);
        for e in 0..cfg.codebook_entries as usize {
            if e == used { bw.w(1, 1); bw.w(0, 5); } else { bw.w(0, 1); }
        }
    } else {
        bw.w(0, 1); // not sparse
        for _ in 0..cfg.codebook_entries { bw.w(0, 5); } // length 1
    }
    bw.w(2, 4); // lookup type 2
    bw.w(cfg.min_pack, 32);
    bw.w(cfg.delta_pack, 32);
    bw.w(0, 4); // value_bits 1
    bw.w(0, 1); // sequence
    for _ in 0..cfg.codebook_entries { bw.w(0, 1); }
    bw.w(0, 6); // 1 time transform
    bw.w(0, 16);
    bw.w(0, 6); // 1 floor
    if cfg.floor_kind == 0 {
        bw.w(0, 16); bw.w(10, 8); bw.w(8000, 16); bw.w(100, 16);
        bw.w(6, 6); bw.w(0, 8); bw.w(0, 4); bw.w(0, 8);
    } else {
        bw.w(1, 16);
        bw.w(cfg.floor_partitions as u32, 5);
        for _ in 0..cfg.floor_partitions { bw.w(0, 4); } // class 0
        if cfg.floor_partitions > 0 {
            bw.w(cfg.class_dimensions - 1, 3);
            bw.w(0, 2); // 0 subclasses
            bw.w(cfg.subclass_book_plus1, 8);
        }
        bw.w(cfg.multiplier_bits, 2);
        bw.w(cfg.rangebits, 4);
        for &x in &cfg.floor_x { bw.w(x, cfg.rangebits); }
    }
    bw.w(0, 6); // 1 residue
    bw.w(1, 16); // type 1
    bw.w(0, 24); // begin
    bw.w(cfg.residue_end, 24);
    bw.w(cfg.partition, 24);
    bw.w(0, 6); // 1 classification
    bw.w(0, 8); // classbook 0
    bw.w(1, 3); // cascade: stage 0
    bw.w(0, 1);
    bw.w(0, 8); // stage-0 book 0
    bw.w(0, 6); // 1 mapping
    bw.w(0, 16);
    bw.w(0, 1); // 1 submap
    bw.w(0, 1); // no coupling
    bw.w(0, 2); // reserved
    bw.w(0, 8); bw.w(0, 8); bw.w(0, 8);
    bw.w((cfg.modes.len() - 1) as u32, 6);
    for &bf in &cfg.modes {
        bw.w(bf as u32, 1); bw.w(0, 16); bw.w(0, 16); bw.w(0, 8);
    }
    bw.w(1, 1); // framing
    bw.bytes()
}
fn decoder(cfg: &Cfg) -> Result<VorbisDecoder, &'static str> {
    VorbisDecoder::from_headers(&id_header(1, 8000, 6, 6),
        &comment_header(b"testvendor", &[b"title=x"]), &setup(cfg))
}
// type bit, mode, [prev/next flags if long], floor bit,
// y0/y1, then zero tail bytes (residue codewords are 0).
fn packet(mode: u32, mode_bits: u32, long: bool,
          floor_nonzero: bool, y: u32, ybits: u32,
          tail_bytes: usize) -> Vec<u8> {
    let mut bw = BW::new();
    bw.w(0, 1);
    bw.w(mode, mode_bits);
    if long { bw.w(1, 1); bw.w(1, 1); }
    bw.w(floor_nonzero as u32, 1);
    if floor_nonzero { bw.w(y, ybits); bw.w(y, ybits); }
    let mut v = bw.bytes();
    v.extend(vec![0u8; tail_bytes]);
    v
}
fn peak(v: &[f32]) -> f32 { v.iter().map(|x| x.abs()).fold(0.0, f32::max) }

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let cfg = Cfg::default();

    // Sanity: silent stream decodes exact zeros.
    let mut d = decoder(&cfg).unwrap();
    let mut out = Vec::new();
    check!("silent decode sanity",
        d.decode_packet(&[0], &mut out) == Ok(0)
        && d.decode_packet(&[0], &mut out) == Ok(32)
        && peak(&out) == 0.0);

    // Short setup header: lengths 0..=6 error, 7 is
    // the signature and then truncates; no panic.
    let short_ok = (0..=6usize).all(|len| {
        let mut data = b"\x05vorbis".to_vec();
        data.truncate(len);
        std::panic::catch_unwind(|| {
            VorbisDecoder::from_headers(&id_header(1, 8000, 6, 6),
                &comment_header(b"v", &[]), &data).err()
        }).ok() == Some(Some("vorbis: setup header signature missing"))
    });
    check!("short setup header errors, no panic",
        short_ok
        && VorbisDecoder::from_headers(&id_header(1, 8000, 6, 6),
            &comment_header(b"v", &[]), b"\x05vorbis").err()
            == Some("vorbis: setup truncated"));

    // PCM clipping: max floor and large codebook
    // minimum both clip to exactly 1, all finite.
    let p = packet(0, 0, false, true, 255, 8, 8);
    let mut d = decoder(&cfg).unwrap();
    let mut out = Vec::new();
    d.decode_packet(&p, &mut out).unwrap();
    d.decode_packet(&p, &mut out).unwrap();
    let mut tail = Vec::new();
    d.flush(&mut tail);
    check!("PCM clipped to [-1,1] incl flush tail",
        peak(&out) == 1.0 && peak(&tail) <= 1.0
        && out.iter().chain(tail.iter())
            .all(|v| v.is_finite() && *v >= -1.0 && *v <= 1.0));
    let cfg_big = Cfg { min_pack: f32_pack(788 + 7, 1),
                        ..Cfg::default() };
    let mut d = decoder(&cfg_big).unwrap();
    let mut out = Vec::new();
    d.decode_packet(&p, &mut out).unwrap();
    d.decode_packet(&p, &mut out).unwrap();
    check!("large codebook minimum clipped, not ~1957",
        peak(&out) == 1.0);

    // Non-finite codebook lookup values rejected;
    // 2^127 finite accepted, 2^128 infinite rejected.
    let cfg_fin = Cfg { min_pack: f32_pack(788 + 127, 1),
                        ..Cfg::default() };
    let cfg_inf = Cfg { min_pack: f32_pack(788 + 128, 1),
                        ..Cfg::default() };
    let cfg_dinf = Cfg { delta_pack: f32_pack(788 + 128, 1),
                         ..Cfg::default() };
    check!("non-finite codebook min/delta rejected",
        decoder(&cfg_fin).is_ok()
        && decoder(&cfg_inf).err()
            == Some("vorbis: codebook lookup value non-finite")
        && decoder(&cfg_dinf).err()
            == Some("vorbis: codebook lookup value non-finite"));

    // Floor-1 y range (multiplier 3, range 86):
    // 85 decodes, 86/87/127 error and advance nothing.
    let cfg_m3 = Cfg { multiplier_bits: 2, ..Cfg::default() };
    let mut d = decoder(&cfg_m3).unwrap();
    let mut out = Vec::new();
    check!("floor1 y=85 decodes, 86/87/127 error by name",
        d.decode_packet(&packet(0, 0, false, true, 85, 7, 8),
            &mut out) == Ok(0)
        && [86u32, 87, 127].iter().all(|&y| {
            let mut d2 = decoder(&cfg_m3).unwrap();
            let mut o2 = Vec::new();
            d2.decode_packet(&packet(0, 0, false, true, y, 7, 8),
                &mut o2) == Err("vorbis: floor1 y out of range")
                && d2.packets == 0
        }));

    // Neighbour-prediction overflow crafted case.
    let cfg_big_y = Cfg {
        codebook_entries: 262144,
        sparse_used: Some(262143),
        floor_partitions: 2,
        class_dimensions: 2,
        subclass_book_plus1: 1,
        rangebits: 15,
        floor_x: vec![100, 20000, 30000, 31000],
        ..Cfg::default()
    };
    let big_y = std::panic::catch_unwind(|| {
        let mut d = decoder(&cfg_big_y).unwrap();
        let mut bw = BW::new();
        bw.w(0, 1);
        bw.w(1, 1);
        bw.w(0, 8); bw.w(0, 8);
        bw.w(0, 4);
        let mut p = bw.bytes();
        p.extend(vec![0u8; 16]);
        let mut out = Vec::new();
        let r1 = d.decode_packet(&p, &mut out);
        let r2 = d.decode_packet(&p, &mut out);
        (r1, r2, peak(&out))
    });
    check!("floor neighbour prediction overflow case",
        big_y.ok() == Some((Ok(0), Ok(32), 1.0)));

    // Boundaries: channels, blocksize, comment count,
    // codebook size, Xiph sizes, sample rate extremes.
    check!("channel/blocksize/rate boundaries",
        [0u8, 9, 255].iter().all(|&c| VorbisDecoder::from_headers(
            &id_header(c, 8000, 6, 6), &comment_header(b"v", &[]),
            &setup(&cfg)).is_err())
        && [1u8, 4, 8].iter().all(|&c| VorbisDecoder::from_headers(
            &id_header(c, 8000, 6, 6), &comment_header(b"v", &[]),
            &setup(&cfg)).is_ok())
        && VorbisDecoder::from_headers(&id_header(1, 8000, 6, 13),
            &comment_header(b"v", &[]), &setup(&cfg)).is_ok()
        && VorbisDecoder::from_headers(&id_header(1, 8000, 6, 14),
            &comment_header(b"v", &[]), &setup(&cfg)).is_err()
        && VorbisDecoder::from_headers(&id_header(1, 0, 6, 6),
            &comment_header(b"v", &[]), &setup(&cfg)).is_err()
        && VorbisDecoder::from_headers(&id_header(1, u32::MAX, 6, 6),
            &comment_header(b"v", &[]), &setup(&cfg)).is_ok());
    let many: Vec<&[u8]> = vec![b"x".as_slice(); 4096];
    let many_over: Vec<&[u8]> = vec![b"x".as_slice(); 4097];
    check!("comment count 4096/4097 boundary",
        VorbisDecoder::from_headers(&id_header(1, 8000, 6, 6),
            &comment_header(b"v", &many), &setup(&cfg)).is_ok()
        && VorbisDecoder::from_headers(&id_header(1, 8000, 6, 6),
            &comment_header(b"v", &many_over), &setup(&cfg)).is_err());
    let cb_setup = |dim: u32, entries: u32| {
        let mut bw = BW::new();
        bw.w(5, 8);
        for b in b"vorbis" { bw.w(*b as u32, 8); }
        bw.w(0, 8);
        bw.w(0x56_43_42, 24);
        bw.w(dim, 16);
        bw.w(entries, 24);
        bw.bytes()
    };
    let cb_err = |dim: u32, entries: u32| {
        VorbisDecoder::from_headers(&id_header(1, 8000, 6, 6),
            &comment_header(b"v", &[]), &cb_setup(dim, entries)).err()
    };
    check!("codebook dimension/entry boundaries",
        cb_err(0, 1) == Some("vorbis: codebook size out of range")
        && cb_err(65, 1) == Some("vorbis: codebook size out of range")
        && cb_err(64, 1) != Some("vorbis: codebook size out of range")
        && cb_err(1, 262145) == Some("vorbis: codebook size out of range")
        && cb_err(1, 262144) != Some("vorbis: codebook size out of range"));
    let xiph = |id_len: usize| {
        let mut cp = vec![2u8];
        let mut left = id_len;
        loop {
            let b = left.min(255);
            cp.push(b as u8);
            left -= b;
            if b < 255 { break; }
        }
        cp.push(0);
        cp.extend(vec![7u8; id_len]);
        cp.extend([9u8; 3]);
        split_codec_private(&cp).map(|(a, b, c)| (a.len(), b.len(), c.len()))
    };
    check!("Xiph size boundaries 254/255/256",
        xiph(254) == Ok((254, 0, 3)) && xiph(255) == Ok((255, 0, 3))
        && xiph(256) == Ok((256, 0, 3)));

    // Seeded-random mutated headers/packets: never
    // panic, output always finite and clipped.
    let mut rng_state = 0x8765_4321u32;
    let mut rnd = move || {
        rng_state = rng_state.wrapping_mul(1664525).wrapping_add(1013904223);
        (rng_state >> 24) as u8
    };
    let (base_id, base_cm, base_st) = (id_header(1, 8000, 6, 6),
        comment_header(b"v", &[]), setup(&cfg));
    let mut random_ok = true;
    for _ in 0..300 {
        let mut id = base_id.clone();
        let mut cm = base_cm.clone();
        let mut st = base_st.clone();
        for v in [&mut id, &mut cm, &mut st] {
            for _ in 0..3 {
                let i = (rnd() as usize) % v.len();
                v[i] = rnd();
            }
        }
        let pkt: Vec<u8> = (0..24).map(|_| rnd()).collect();
        let r = std::panic::catch_unwind(|| {
            if let Ok(mut d) = VorbisDecoder::from_headers(&id, &cm, &st) {
                let mut out = Vec::new();
                for _ in 0..3 {
                    let _ = d.decode_packet(&pkt, &mut out);
                }
                let _ = d.flush(&mut out);
                out.iter().all(|v| v.is_finite()
                    && *v >= -1.0 && *v <= 1.0)
            } else {
                true
            }
        });
        if r.ok() != Some(true) { random_ok = false; break; }
    }
    check!("seeded-random mutated headers/packets: no panic, clipped",
        random_ok);

    unsafe {
        println!("vorbis round34 host: {}/{} passed", PASS, PASS + FAIL);
        if FAIL > 0 { std::process::exit(1); }
    }
}
