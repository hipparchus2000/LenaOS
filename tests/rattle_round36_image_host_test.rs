//! Host regression tests for Rattle round 36 image-merged
//! KEYSTONE merge-backs (kernel/src/common/browser/image.rs
//! GUID 939b13de-cdf7-5689-a3de-b9c147025f2f + vp8.rs GUID
//! 4fbe157b-02ce-5c3d-be40-5a9f4de38597). Bugs found by
//! seeded mutation fuzzing (overflow-checks on) + audit,
//! fixed identically in LenaOS-Rattle image-merged:
//! VP8 loop-filter index overflow, IDCT/WHT multiply
//! overflow, WebP canvas-change OOB, GIF 65535x65535 LZW
//! 4GiB alloc, JPEG DC x 16-bit quant overflow, SVG
//! #<unicode> char-boundary panic + inf floor/ceil
//! overflow, duplicate SOF/IHDR/still-chunk CPU loops,
//! uncapped palette/tRNS/IDAT, ALPH unchecked w*h.
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round36_image_host_test.rs -o /tmp/r36_image && /tmp/r36_image
extern crate alloc;
pub mod browser {
    #[path = "../../kernel/src/common/browser/image.rs"] pub mod image;
    #[path = "../../kernel/src/common/browser/vp8.rs"] pub mod vp8;
}
use browser::image;
use browser::vp8;
const PNG: &[u8] = &[137,80,78,71,13,10,26,10,0,0,0,13,73,72,68,82,0,0,0,8,0,0,0,6,8,2,0,0,0,113,103,72,172,0,0,0,24,73,68,65,84,120,156,99,100,96,104,144,99,96,192,68,44,12,26,12,88,1,61,36,0,249,242,2,48,23,212,3,122,0,0,0,0,73,69,78,68,174,66,96,130];
const JPEG: &[u8] = &[255,216,255,224,0,16,74,70,73,70,0,1,1,0,0,1,0,1,0,0,255,219,0,67,0,8,6,6,7,6,5,8,7,7,7,9,9,8,10,12,20,13,12,11,11,12,25,18,19,15,20,29,26,31,30,29,26,28,28,32,36,46,39,32,34,44,35,28,28,40,55,41,44,48,49,52,52,52,31,39,57,61,56,50,60,46,51,52,50,255,219,0,67,1,9,9,9,12,11,12,24,13,13,24,50,33,28,33,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,255,192,0,17,8,0,6,0,8,3,1,34,0,2,17,1,3,17,1,255,196,0,31,0,0,1,5,1,1,1,1,1,1,0,0,0,0,0,0,0,0,1,2,3,4,5,6,7,8,9,10,11,255,196,0,181,16,0,2,1,3,3,2,4,3,5,5,4,4,0,0,1,125,1,2,3,0,4,17,5,18,33,49,65,6,19,81,97,7,34,113,20,50,129,145,161,8,35,66,177,193,21,82,209,240,36,51,98,114,130,9,10,22,23,24,25,26,37,38,39,40,41,42,52,53,54,55,56,57,58,67,68,69,70,71,72,73,74,83,84,85,86,87,88,89,90,99,100,101,102,103,104,105,106,115,116,117,118,119,120,121,122,131,132,133,134,135,136,137,138,146,147,148,149,150,151,152,153,154,162,163,164,165,166,167,168,169,170,178,179,180,181,182,183,184,185,186,194,195,196,197,198,199,200,201,202,210,211,212,213,214,215,216,217,218,225,226,227,228,229,230,231,232,233,234,241,242,243,244,245,246,247,248,249,250,255,196,0,31,1,0,3,1,1,1,1,1,1,1,1,1,0,0,0,0,0,0,1,2,3,4,5,6,7,8,9,10,11,255,196,0,181,17,0,2,1,2,4,4,3,4,7,5,4,4,0,1,2,119,0,1,2,3,17,4,5,33,49,6,18,65,81,7,97,113,19,34,50,129,8,20,66,145,161,177,193,9,35,51,82,240,21,98,114,209,10,22,36,52,225,37,241,23,24,25,26,38,39,40,41,42,53,54,55,56,57,58,67,68,69,70,71,72,73,74,83,84,85,86,87,88,89,90,99,100,101,102,103,104,105,106,115,116,117,118,119,120,121,122,130,131,132,133,134,135,136,137,138,146,147,148,149,150,151,152,153,154,162,163,164,165,166,167,168,169,170,178,179,180,181,182,183,184,185,186,194,195,196,197,198,199,200,201,202,210,211,212,213,214,215,216,217,218,226,227,228,229,230,231,232,233,234,242,243,244,245,246,247,248,249,250,255,218,0,12,3,1,0,2,17,3,17,0,63,0,173,162,120,30,211,229,229,63,42,40,162,185,49,56,202,254,209,251,204,215,36,199,226,126,169,31,125,159,255,217];
const PROG: &[u8] = &[255,216,255,224,0,16,74,70,73,70,0,1,1,0,0,1,0,1,0,0,255,219,0,67,0,8,6,6,7,6,5,8,7,7,7,9,9,8,10,12,20,13,12,11,11,12,25,18,19,15,20,29,26,31,30,29,26,28,28,32,36,46,39,32,34,44,35,28,28,40,55,41,44,48,49,52,52,52,31,39,57,61,56,50,60,46,51,52,50,255,219,0,67,1,9,9,9,12,11,12,24,13,13,24,50,33,28,33,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,50,255,194,0,17,8,0,6,0,8,3,1,34,0,2,17,1,3,17,1,255,196,0,21,0,1,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,3,255,196,0,21,1,1,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,3,255,218,0,12,3,1,0,2,16,3,16,0,0,1,144,138,255,196,0,23,16,0,3,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,3,4,255,218,0,8,1,1,0,1,5,2,142,21,63,255,196,0,25,17,0,1,5,0,0,0,0,0,0,0,0,0,0,0,0,0,3,0,1,4,19,33,255,218,0,8,1,3,1,1,63,1,132,114,84,218,191,255,196,0,24,17,0,2,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,3,2,18,49,255,218,0,8,1,2,1,1,63,1,99,167,109,63,255,196,0,20,16,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,255,218,0,8,1,1,0,6,63,2,127,255,196,0,22,16,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,33,49,255,218,0,8,1,1,0,1,63,33,86,31,255,218,0,12,3,1,0,2,0,3,0,0,0,16,255,0,255,196,0,21,17,1,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,49,255,218,0,8,1,3,1,1,63,16,190,191,255,196,0,22,17,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,17,33,255,218,0,8,1,2,1,1,63,16,117,71,255,196,0,22,16,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,65,145,255,218,0,8,1,1,0,1,63,16,117,39,255,217];
const GIF: &[u8] = &[71,73,70,56,57,97,6,0,4,0,129,0,0,0,20,200,0,0,0,0,0,0,0,0,0,33,255,11,78,69,84,83,67,65,80,69,50,46,48,3,1,0,0,0,33,249,4,0,5,0,0,0,44,0,0,0,0,6,0,4,0,0,8,11,0,1,8,28,72,176,160,193,129,1,1,0,33,249,4,1,5,0,1,0,44,0,0,0,0,6,0,4,0,129,80,20,120,0,0,0,0,0,0,0,0,0,8,11,0,1,8,28,72,176,160,193,129,1,1,0,33,249,4,1,5,0,1,0,44,0,0,0,0,6,0,4,0,129,160,20,40,0,0,0,0,0,0,0,0,0,8,11,0,1,8,28,72,176,160,193,129,1,1,0,59];
const WEBPL: &[u8] = &[82,73,70,70,42,0,0,0,87,69,66,80,86,80,56,76,30,0,0,0,47,7,64,1,0,153,140,232,127,108,34,162,255,1,33,1,97,142,255,27,37,11,198,99,0,99,2,144,90,54];
const WEBPV: &[u8] = &[82,73,70,70,86,0,0,0,87,69,66,80,86,80,56,32,74,0,0,0,16,2,0,157,1,42,8,0,6,0,1,0,28,37,176,2,116,76,128,1,213,55,18,58,128,0,254,252,117,239,147,14,216,251,184,213,206,163,6,140,51,167,252,119,56,245,240,131,250,243,71,145,173,255,254,255,252,122,86,183,253,30,126,226,95,254,251,255,188,92,114,114,0,0];
const ANIMW: &[u8] = &[82,73,70,70,184,0,0,0,87,69,66,80,86,80,56,88,10,0,0,0,2,0,0,0,5,0,0,3,0,0,65,78,73,77,6,0,0,0,0,0,0,0,0,0,65,78,77,70,40,0,0,0,0,0,0,0,0,0,5,0,0,3,0,0,50,0,0,2,86,80,56,76,16,0,0,0,47,5,192,0,0,7,80,138,40,114,255,3,17,209,255,0,65,78,77,70,42,0,0,0,0,0,0,0,0,0,5,0,0,3,0,0,50,0,0,0,86,80,56,76,17,0,0,0,47,5,192,0,0,7,80,138,66,21,175,255,129,136,232,127,0,0,65,78,77,70,42,0,0,0,0,0,0,0,0,0,5,0,0,3,0,0,50,0,0,0,86,80,56,76,17,0,0,0,47,5,192,0,0,7,80,138,130,22,165,255,129,136,232,127,0,0];
static mut PASS: u32 = 0; static mut FAIL: u32 = 0;
macro_rules! check { ($n:expr, $c:expr) => { if $c { unsafe { PASS += 1 } } else { unsafe { FAIL += 1 } println!("FAIL {}", $n); } } }
fn chunk(out: &mut Vec<u8>, cc: &[u8;4], body: &[u8]) {
    out.extend_from_slice(cc); out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body); if body.len() % 2 == 1 { out.push(0); }
}
fn main() {
    // Fixtures decode (PNG/JPEG/progressive/GIF-anim/WebP lossless+lossy/anim)
    for (name, f, w, h) in [("png", PNG, 8, 6), ("jpeg", JPEG, 8, 6), ("prog", PROG, 8, 6),
                            ("gif", GIF, 6, 4), ("webpl", WEBPL, 8, 6), ("webpv", WEBPV, 8, 6),
                            ("animw", ANIMW, 6, 4)] {
        let im = image::decode(f);
        check!(name, im.as_ref().map(|i| (i.width, i.height, i.pixels.len()))
            == Ok((w, h, (w * h) as usize)));
    }
    check!("gif anim 3", image::decode_animation(GIF).map(|a| a.frames.len()) == Some(3));
    check!("webp anim 3", image::decode_animation(ANIMW).map(|a| a.frames.len()) == Some(3));
    check!("still no anim", image::decode_animation(PNG).is_none());
    check!("format names", image::format_name(PNG) == "PNG" && image::format_name(JPEG) == "JPEG"
        && image::format_name(GIF) == "GIF" && image::format_name(WEBPL) == "WebP"
        && image::format_name(b"<svg></svg>") == "unknown" && image::format_name(&[]) == "unknown");
    // DEFLATE bodies + max_out boundary limit-1/limit/limit+1
    let zlib: &[u8] = &[120,156,203,72,205,201,201,87,200,64,144,0,58,46,6,125];
    let gzip: &[u8] = &[31,139,8,0,0,0,0,0,2,3,203,72,205,201,201,87,200,64,144,0,128,136,249,229,17,0,0,0];
    check!("unzlib", image::unzlib(zlib, 100).map(|v| v.len()) == Ok(17));
    check!("gunzip", image::gunzip(gzip, 100).map(|v| v.len()) == Ok(17));
    check!("http_deflate zlib", image::http_deflate(zlib, 100).map(|v| v.len()) == Ok(17));
    check!("max_out 16 err", image::unzlib(zlib, 16).is_err());
    check!("max_out 17 ok", image::unzlib(zlib, 17).is_ok());
    check!("max_out 18 ok", image::unzlib(zlib, 18).is_ok());
    check!("max_out 0 err", image::inflate(zlib, 0).is_err());
    check!("gunzip crc err", { let mut g = gzip.to_vec(); let n = g.len(); g[n-5] ^= 0xff; image::gunzip(&g, 100).is_err() });
    // check_dims boundaries (4096 / 1,048,576 px)
    check!("dims 1024x1024 ok", image::check_dims(1024, 1024).is_ok());
    check!("dims 1025x1024 err", image::check_dims(1025, 1024).is_err());
    check!("dims 4096x256 ok", image::check_dims(4096, 256).is_ok());
    check!("dims 4097x1 err", image::check_dims(4097, 1).is_err());
    check!("dims 0 err", image::check_dims(0, 1).is_err() && image::check_dims(1, 0).is_err());
    check!("dims extremes err", image::check_dims(u32::MAX, u32::MAX).is_err());
    // r36 GIF: 65535x65535 frame must error, not allocate ~4GiB in LZW
    let mut gif: Vec<u8> = b"GIF89a".to_vec();
    gif.extend_from_slice(&[10,0,10,0,0x80,0,0]); // screen 10x10, GCT 2
    gif.extend_from_slice(&[0,0,0,255,255,255]);
    gif.push(0x2C); gif.extend_from_slice(&[0,0,0,0,0xff,0xff,0xff,0xff,0]); // iw=ih=65535
    gif.extend_from_slice(&[2, 2, 0x44,0x01, 0, 0x3B]);
    check!("gif huge frame err", image::decode_gif(&gif).is_err());
    // r36 PNG: duplicate IHDR, u32::MAX chunk length
    let mut png = PNG.to_vec();
    let ihdr_len = 8 + 4 + 4 + 13 + 4;
    let dup: Vec<u8> = png[..ihdr_len].iter().chain(png[8..ihdr_len].iter()).chain(png[ihdr_len..].iter()).cloned().collect();
    check!("png dup IHDR err", image::decode_png(&dup).is_err());
    png[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    check!("png huge chunk err", image::decode_png(&png).is_err());
    // r36 JPEG: duplicate SOF; DC category 15 x 16-bit quant 65535 saturates
    let sof = JPEG.windows(2).position(|w| w == [0xFF, 0xC0]).unwrap();
    let seglen = ((JPEG[sof+2] as usize) << 8) | JPEG[sof+3] as usize;
    let dupj: Vec<u8> = JPEG[..sof+2+seglen].iter().chain(JPEG[sof..sof+2+seglen].iter())
        .chain(JPEG[sof+2+seglen..].iter()).cloned().collect();
    check!("jpeg dup SOF err", image::decode_jpeg(&dupj).is_err());
    let mut j: Vec<u8> = vec![0xFF,0xD8];
    let mut seg = |j: &mut Vec<u8>, m: u8, body: &[u8]| {
        j.extend_from_slice(&[0xFF, m]); j.extend_from_slice(&((body.len()+2) as u16).to_be_bytes());
        j.extend_from_slice(body);
    };
    let mut dqt = vec![0x10u8]; for _ in 0..64 { dqt.extend_from_slice(&[0xFF,0xFF]); }
    seg(&mut j, 0xDB, &dqt);
    seg(&mut j, 0xC0, &[8, 0,8, 0,8, 1, 1,0x11,0]);
    let mut dht = vec![0x00u8]; dht.extend_from_slice(&[1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]); dht.push(15);
    dht.push(0x10); dht.extend_from_slice(&[1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]); dht.push(0);
    seg(&mut j, 0xC4, &dht);
    seg(&mut j, 0xDA, &[1, 1,0x00, 0,63,0]);
    j.extend_from_slice(&[0x7F,0xFF,0x00,0x00, 0xFF,0xD9]); // DC cat15 + 15 ones, AC EOB
    check!("jpeg dc*quant saturates", image::decode_jpeg(&j).map(|i| (i.width,i.height)) == Ok((8,8)));
    // r36 WebP: duplicate still chunk, u32::MAX chunk size
    let mut webp = WEBPL.to_vec();
    webp.extend_from_slice(&WEBPL[12..]);
    check!("webp dup still err", image::decode_webp(&webp).is_err());
    let mut webp2 = WEBPL.to_vec(); webp2[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    check!("webp huge chunk err", image::decode_webp(&webp2).is_err());
    // r36 ALPH direct-call extremes
    check!("alpha extremes err", vp8::decode_alpha(&[0], u32::MAX, u32::MAX).is_err());
    check!("alpha 4097 err", vp8::decode_alpha(&[0,1,2,3], 4097, 1).is_err());
    check!("alpha 1x1 ok", vp8::decode_alpha(&[0, 200], 1, 1) == Ok(vec![200]));
    check!("alpha truncated err", vp8::decode_alpha(&[0, 200], 2, 2).is_err());
    // r36 SVG NaN/inf/unicode/shape bounds
    check!("svg hex unicode no panic",
        image::decode("<svg width=\"4\" height=\"4\"><rect width=\"4\" height=\"4\" fill=\"#\u{e9}a\"/></svg>".as_bytes()).is_ok());
    let huge = "9".repeat(400);
    let svg = format!("<svg width=\"{}\" height=\"10\"><rect x=\"-{}\" width=\"{}\" height=\"10\" fill=\"red\"/></svg>", huge, huge, huge);
    let im = image::decode(svg.as_bytes());
    check!("svg inf dims absent", im.as_ref().map(|i| i.intrinsic_width.is_none()) == Ok(true));
    check!("svg viewbox NaN", image::decode(br##"<svg viewBox="NaN 0 10 10" width="10" height="10"><rect width="10" height="10" fill="red"/></svg>"##).is_ok());
    check!("svg viewbox inf", image::decode(br##"<svg viewBox="0 0 inf 10" width="10" height="10"><rect width="10" height="10" fill="red"/></svg>"##).is_ok());
    check!("svg polygon NaN pts", image::decode(br##"<svg width="10" height="10"><polygon points="NaN,0 10,0 0,10" fill="red"/></svg>"##).is_ok());
    check!("svg rgb NaN", image::decode(br##"<svg width="4" height="4"><rect width="4" height="4" fill="rgb(NaN,inf,-5)"/></svg>"##).is_ok());
    check!("svg opacity NaN", image::decode(br##"<svg width="4" height="4"><rect width="4" height="4" fill="red" fill-opacity="NaN"/></svg>"##).is_ok());
    check!("svg pct inf", image::decode(br##"<svg width="10" height="10"><rect width="1e400%" height="10" fill="red"/></svg>"##).is_ok());
    check!("svg basic", image::decode(br##"<svg width="10" height="20"><rect width="10" height="20" fill="#ff0000"/></svg>"##)
        .map(|i| (i.width, i.height, i.pixels[0])) == Ok((10, 20, 0xFFFF0000)));
    // r36 attempt-10: polygon cross add through add_1e9 (NotNan goal
    // on already-capped operands). Filled counts pinned pre-fix:
    // identity at cap boundaries, tiny/zero den, beyond-cap coords.
    for (name, pts, filled) in [
        ("poly tri", "0,0 10,0 0,10", 45usize),
        ("poly huge cap", "-1000000000,-1000000000 1000000000,-1000000000 0,1000000000", 100),
        ("poly tiny den", "0,0 10,1e-30 0,10", 45),
        ("poly neg tiny den", "0,10 10,9.999999 0,0", 55),
        ("poly xi at cap", "1000000000,0 1000000000,10 -1000000000,5", 50),
        ("poly beyond cap", "-3e38,-3e38 3e38,-3e38 0,3e38", 100),
        ("poly den0 edge", "0,5 10,5 10,10 0,10", 50),
    ] {
        let svg = format!(r##"<svg width="10" height="10"><polygon points="{pts}" fill="#ff0000"/></svg>"##);
        check!(name, image::decode(svg.as_bytes())
            .map(|i| i.pixels.iter().filter(|&&p| p != 0).count()) == Ok(filled));
    }
    // Seeded random polygons (coords beyond raster both signs):
    // all decode, exact filled total pinned pre-fix.
    {
        let mut s: u64 = 0xabcd_ef01_2345_6789;
        let mut rnd = move || { s ^= s << 13; s ^= s >> 7; s ^= s << 17; s };
        let (mut ok, mut filled_total) = (0u32, 0usize);
        for _ in 0..500 {
            let mut pts = String::new();
            for _ in 0..3 + (rnd() % 5) {
                pts.push_str(&format!("{},{} ", (rnd() % 4000) as i64 - 2000,
                                      (rnd() % 4000) as i64 - 2000));
            }
            let svg = format!(r##"<svg width="16" height="16"><polygon points="{pts}" fill="#00ff00"/></svg>"##);
            if let Ok(im) = image::decode(svg.as_bytes()) {
                if im.pixels.len() == 256 { ok += 1; }
                filled_total += im.pixels.iter().filter(|&&p| p != 0).count();
            }
        }
        check!("poly seeded random 500", ok == 500 && filled_total == 42199);
    }
    // Empty / extreme inputs fail closed
    for d in [&[][..], &[0xFF][..], &[0xFF,0xD8][..], b"GIF89a", b"RIFF\0\0\0\0WEBP", b"<svg"] {
        check!("empty/extreme err", image::decode(d).is_err());
    }
    // Jeff method: every truncation + seeded mutations, no panic
    let mut state: u64 = 0x36_36_36_36_36_36_36_36;
    let mut rnd = move || { state ^= state << 13; state ^= state >> 7; state ^= state << 17; state };
    let fixtures: [&[u8]; 7] = [PNG, JPEG, PROG, GIF, WEBPL, WEBPV, ANIMW];
    let mut ran = 0u32;
    for f in fixtures {
        for n in 0..=f.len() {
            let _ = image::decode(&f[..n]); let _ = image::decode_animation(&f[..n]); ran += 1;
        }
        for _ in 0..400 {
            let mut d = f.to_vec();
            for _ in 0..1 + rnd() % 8 {
                if !d.is_empty() { let i = (rnd() as usize) % d.len();
                    d[i] = [0, 0x80, 0xFF, (rnd() % 256) as u8][(rnd() % 4) as usize]; }
            }
            let _ = image::decode(&d); let _ = image::decode_animation(&d);
            let _ = image::inflate(&d, 1_000_000); let _ = image::gunzip(&d, 1_000_000);
            ran += 1;
        }
    }
    check!("mutation sweep ran", ran > 3000);
    println!("{}/{} passed", unsafe { PASS }, unsafe { PASS + FAIL });
    if unsafe { FAIL } > 0 { std::process::exit(1); }
}
