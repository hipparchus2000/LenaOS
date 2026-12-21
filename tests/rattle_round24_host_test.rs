//! Host regression tests for the Rattle round 21-23 bug
//! merge-back (round 24 slice A):
//!   1. ai-math sin_cos_f32 large-|x| polynomial explosion,
//!      silu(-inf) = NaN (should be -0.0)
//!   2. webm EBML lacing prev i64 wrap (i128 now) and
//!      n_laces == 1 yielding 2 frames (should be 1)
//!   3. graphics draw_text/draw_char i64 cursor/origin
//!      overflow at huge text/scale (saturating now;
//!      draw_char origins are also covered by the
//!      #[cfg(test)] module in graphics/mod.rs)
//!
//! Compiles standalone, no cargo / no kernel build needed:
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round24_host_test.rs -o /tmp/r24_test
//!   /tmp/r24_test
//!   rustc --test -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round24_host_test.rs -o /tmp/r24_unit
//!   /tmp/r24_unit
//!
//! Boundary method (Jeff): limit-1/limit/limit+1, ~3
//! seeded-random values in the good range, 2 above, 2
//! below, storage-type boundaries and halfway points.

extern crate alloc;
extern crate self as spin;
extern crate self as lazy_static;
pub use spin_stub::Mutex;

// ---- shims for graphics/mod.rs kernel dependencies ----
#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}

pub struct Lazy<T> {
    cell: std::sync::OnceLock<T>,
    init: fn() -> T,
}
impl<T> Lazy<T> {
    pub const fn new(init: fn() -> T) -> Self {
        Self { cell: std::sync::OnceLock::new(), init }
    }
}
impl<T> std::ops::Deref for Lazy<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.cell.get_or_init(self.init)
    }
}

#[macro_export]
macro_rules! lazy_static {
    (static ref $name:ident : $ty:ty = $expr:expr;) => {
        static $name: $crate::Lazy<$ty> = $crate::Lazy::new(|| $expr);
    };
}

mod spin_stub {
    pub struct Mutex<T>(std::sync::Mutex<T>);
    impl<T> Mutex<T> {
        pub const fn new(v: T) -> Self {
            Self(std::sync::Mutex::new(v))
        }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap()
        }
    }
}

pub mod drivers {
    pub mod vesa {
        pub struct Info {
            pub width: u32,
            pub height: u32,
            pub size: usize,
        }
        pub struct Driver;
        impl Driver {
            pub fn is_initialized(&self) -> bool {
                false
            }
            pub fn info(&self) -> Info {
                Info { width: 0, height: 0, size: 0 }
            }
        }
        pub fn driver() -> &'static crate::Mutex<Driver> {
            static D: std::sync::OnceLock<crate::Mutex<Driver>> =
                std::sync::OnceLock::new();
            D.get_or_init(|| crate::Mutex::new(Driver))
        }
    }
}

#[path = "../kernel/src/common/ai/math.rs"]
mod math;
#[path = "../kernel/src/common/browser/webm.rs"]
mod webm;
#[path = "../kernel/src/common/graphics/mod.rs"]
mod graphics;

use math::{silu, sin_cos_f32};

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($name:expr, $cond:expr) => {
        if $cond {
            unsafe { PASS += 1 }
        } else {
            unsafe { FAIL += 1 }
            std::println!("FAIL {}", $name);
        }
    };
}

fn rng(seed: &mut u32) -> u32 {
    let mut s = *seed;
    s ^= s << 13;
    s ^= s >> 17;
    s ^= s << 5;
    *seed = s;
    s
}

// ---- EBML fixture helpers (hand-built, Matroska layout) ----
fn el(id: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut v = id.to_vec();
    assert!(payload.len() < 127);
    v.push(0x80 | payload.len() as u8);
    v.extend(payload);
    v
}
fn el_big(id: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut v = id.to_vec();
    assert!(payload.len() < 16384);
    v.push(0x40 | (payload.len() >> 8) as u8);
    v.push((payload.len() & 0xff) as u8);
    v.extend(payload);
    v
}
fn uint_el(id: &[u8], val: u64) -> Vec<u8> {
    let b = val.to_be_bytes();
    let s = b.iter().position(|&x| x != 0).unwrap_or(7);
    el(id, &b[s..])
}
fn make(blocks: Vec<Vec<u8>>) -> Vec<u8> {
    let mut track = uint_el(&[0xD7], 1);
    track.extend(uint_el(&[0x83], 1));
    track.extend(el(&[0x86], b"V_VP8"));
    let mut vid = uint_el(&[0xB0], 320);
    vid.extend(uint_el(&[0xBA], 240));
    track.extend(el(&[0xE0], &vid));
    let mut seg = el(&[0x16, 0x54, 0xAE, 0x6B], &el(&[0xAE], &track));
    let mut cl = uint_el(&[0xE7], 0);
    for b in blocks {
        cl.extend(b);
    }
    seg.extend(el_big(&[0x1F, 0x43, 0xB6, 0x75], &cl));
    let mut f = el(&[0x1A, 0x45, 0xDF, 0xA3], &el(&[0x42, 0x82], b"webm"));
    f.extend(el_big(&[0x18, 0x53, 0x80, 0x67], &seg));
    f
}
fn frame_lens(f: &[u8]) -> Option<Vec<usize>> {
    webm::demux(f).ok().map(|w| w.frames.iter().map(|fr| fr.len).collect())
}
/// EBML-laced SimpleBlock: lace-count byte, then the given
/// lace header bytes, then payload.
fn ebml_block(n_laces_minus_1: u8, header: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0x81, 0, 0, 0x86, n_laces_minus_1];
    p.extend(header);
    p.extend(payload);
    el_big(&[0xA3], &p)
}

fn main() {
    // ---------- 1a. silu ----------
    // Limit is the exp clamp at |x| = 80.
    check!("silu(-inf) is -0.0", silu(f32::NEG_INFINITY) == 0.0
        && silu(f32::NEG_INFINITY).is_sign_negative());
    check!("silu(inf) is inf", silu(f32::INFINITY) == f32::INFINITY);
    check!("silu(NaN) is NaN", silu(f32::NAN).is_nan());
    for x in [-81.0f32, -80.0, -79.0] {
        // limit-1/limit/limit+1 on the negative side: all
        // -0.0 or within a hair of it, never NaN/positive.
        let y = silu(x);
        check!("silu near -80", y <= 0.0 && y > -1e-30);
    }
    for x in [79.0f32, 80.0, 81.0] {
        check!("silu near +80 is x", (silu(x) - x).abs() < 1e-30);
    }
    // Type boundaries + halfway points.
    check!("silu(f32::MIN) -0", silu(f32::MIN) == 0.0 && silu(f32::MIN).is_sign_negative());
    check!("silu(f32::MAX) MAX", silu(f32::MAX) == f32::MAX);
    check!("silu(MIN/2) -0", silu(f32::MIN / 2.0) == 0.0
        && silu(f32::MIN / 2.0).is_sign_negative());
    check!("silu(MAX/2) MAX/2", silu(f32::MAX / 2.0) == f32::MAX / 2.0);
    check!("silu(0) +0", silu(0.0) == 0.0 && silu(0.0).is_sign_positive());
    check!("silu(1) known", (silu(1.0) - 0.7310586).abs() < 1e-5);
    // Seeded random in the good range vs std reference.
    let mut seed = 0x1234_5678u32;
    for _ in 0..3 {
        let x = (rng(&mut seed) % 16000) as f32 / 100.0 - 80.0;
        let want = x / (1.0 + (-x).exp());
        check!("silu seeded in-range", (silu(x) - want).abs() < 1e-3);
    }
    // 2 above / 2 below the good range.
    for x in [100.0f32, 1.0e30] {
        check!("silu above range", silu(x) == x);
    }
    for x in [-100.0f32, -1.0e30] {
        check!("silu below range", silu(x) == 0.0 && silu(x).is_sign_negative());
    }

    // ---------- 1b. sin_cos_f32 ----------
    check!("sin_cos(0)", sin_cos_f32(0.0) == (0.0, 1.0));
    let (s, c) = sin_cos_f32(core::f32::consts::FRAC_PI_2);
    check!("sin_cos(pi/2)", (s - 1.0).abs() < 1e-4 && c.abs() < 1e-4);
    // Bounded output for large |x| (the explosion bug):
    // Rattle ensures |sin|,|cos| <= 2.
    for x in [1.0e6f32, 1.0e7, 1.0e8, 1.0e9, -1.0e6, -1.0e8, -1.0e9] {
        let (s, c) = sin_cos_f32(x);
        check!("sin_cos large bounded", s.abs() <= 2.0 && c.abs() <= 2.0);
    }
    // Limit 2^33 (floor_f32 contract edge): representable
    // neighbours via bit step, both signs.
    let lim = 8589934592.0f32; // 2^33
    let below = f32::from_bits(lim.to_bits() - 1);
    let above = f32::from_bits(lim.to_bits() + 1);
    for x in [below, -below] {
        let (s, c) = sin_cos_f32(x);
        check!("sin_cos just inside 2^33 bounded", s.abs() <= 2.0 && c.abs() <= 2.0);
    }
    for x in [lim, above, -lim, -above] {
        check!("sin_cos at/above 2^33 is (0,1)", sin_cos_f32(x) == (0.0, 1.0));
    }
    // 2 above / 2 below, type boundaries + halfway, NaN/inf.
    for x in [1.0e12f32, f32::INFINITY, f32::MAX, f32::MAX / 2.0,
              -1.0e12, f32::NEG_INFINITY, f32::MIN, f32::MIN / 2.0, f32::NAN] {
        check!("sin_cos out-of-range is (0,1)", sin_cos_f32(x) == (0.0, 1.0));
    }
    // Seeded random in the good range vs std reference
    // (polynomial error near +-pi is up to ~2.4e-2).
    for _ in 0..3 {
        let x = (rng(&mut seed) % 6283) as f32 / 1000.0 - 3.1415;
        let (s, c) = sin_cos_f32(x);
        check!("sin_cos seeded in-range",
            (s - x.sin()).abs() < 0.03 && (c - x.cos()).abs() < 0.03);
    }
    for _ in 0..3 {
        let x = (rng(&mut seed) % 2000) as f32 / 1000.0 - 1.0;
        let (s, c) = sin_cos_f32(x);
        check!("sin_cos seeded small accurate",
            (s - x.sin()).abs() < 1e-4 && (c - x.cos()).abs() < 1e-4);
    }

    // ---------- 2. webm EBML lacing ----------
    // n_laces == 1 (lace-count byte 0): ONE frame holding
    // the whole payload after the count byte. The 0x83 is
    // payload, not a first lace size (bug: read it as a
    // size and appended a final lace -> 2 frames [3,3]).
    let f = make(vec![ebml_block(0, &[], b"\x83aabbcc")]);
    check!("ebml n_laces=1 one frame", frame_lens(&f) == Some(vec![7]));
    // n_laces == 2: first size 3, final lace is the rest.
    let f = make(vec![ebml_block(1, &[0x83], b"aabbcc")]);
    check!("ebml n_laces=2", frame_lens(&f) == Some(vec![3, 3]));
    // n_laces == 3: first 2, delta +1 (signed vint raw
    // 64 = 0xC0), final lace is the rest (10-2-3=5).
    let f = make(vec![ebml_block(2, &[0x82, 0xC0], b"aabbccddee")]);
    check!("ebml n_laces=3 delta", frame_lens(&f) == Some(vec![2, 3, 5]));
    // Seeded random lace sizes, n_laces 2..=5: sizes are
    // small; encode first as unsigned vint, deltas as
    // 1-byte signed vints (bias 63).
    for _ in 0..3 {
        let n = 2 + (rng(&mut seed) % 4) as usize;
        let sizes: Vec<usize> = (0..n).map(|_| 1 + (rng(&mut seed) % 9) as usize).collect();
        let mut header = vec![0x80 | sizes[0] as u8];
        for i in 1..n - 1 {
            let delta = sizes[i] as i64 - sizes[i - 1] as i64;
            header.push(0x80 | (delta + 63) as u8);
        }
        let payload = vec![b'x'; sizes.iter().sum()];
        let f = make(vec![ebml_block((n - 1) as u8, &header, &payload)]);
        check!("ebml seeded laces", frame_lens(&f) == Some(sizes));
    }
    // prev i128: the widest unsigned vint (8 bytes) caps
    // first at 2^56-1, below i64::MAX, so the old
    // `first as i64` wrap was not reachable through this
    // parser; the i128 merge is parity/defence. What is
    // reachable: delta accumulation past i64 range must
    // drop the block (no frames), never panic or
    // resurrect a small lace. first = 2^56-1, then 254
    // max deltas (+2^55 each) at n_laces = 256.
    let mut header = vec![0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    for _ in 0..254 {
        header.extend([0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    }
    let f = make(vec![ebml_block(255, &header, b"payload")]);
    check!("ebml huge prev accumulation dropped", frame_lens(&f).is_none());
    // Huge first + most-negative delta: second lace would
    // still be huge; block dropped, no panic.
    let mut header = vec![0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    header.extend([0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    let f = make(vec![ebml_block(2, &header, b"payload")]);
    check!("ebml huge first negative delta dropped", frame_lens(&f).is_none());
    // Boundary first sizes around the payload: first ==
    // payload-1 / payload / payload+1 at n_laces = 2.
    for (first, want) in [(5usize, Some(vec![5, 1])), (6, Some(vec![6, 0])), (7, None)] {
        let f = make(vec![ebml_block(1, &[0x80 | first as u8], b"aabbcc")]);
        check!("ebml first-size boundary", frame_lens(&f) == want);
    }

    // ---------- 3. graphics draw_text ----------
    use graphics::GraphicsContext;
    let count = |ctx: &GraphicsContext| ctx.pixels().iter().filter(|&&p| p != 0).count();
    // Normal text still draws; scale 0 draws nothing.
    let mut ctx = GraphicsContext::new(64, 16);
    ctx.draw_text("A", 0, 0, 0xFFFF_FFFF, 1);
    check!("draw_text A scale1 draws", count(&ctx) > 0);
    let mut ctx = GraphicsContext::new(64, 16);
    ctx.draw_text("A", 0, 0, 0xFFFF_FFFF, 0);
    check!("draw_text scale0 nothing", count(&ctx) == 0);
    // Scale boundaries: u32::MAX-1 / u32::MAX at origin
    // fills from the first set bitmap pixel, clipped to
    // the canvas, no overflow (overflow-checks on).
    for scale in [u32::MAX - 1, u32::MAX] {
        let mut ctx = GraphicsContext::new(16, 16);
        ctx.draw_text("\u{1}\u{1}", 0, 0, 0xFFFF_FFFF, scale); // solid-block glyph
        check!("draw_text huge scale clipped", count(&ctx) > 0);
    }
    // x/y type boundaries with huge scale: off-canvas,
    // nothing drawn, no overflow.
    for (x, y) in [(i32::MAX, 0), (i32::MIN, 0), (0, i32::MAX), (0, i32::MIN),
                   (i32::MAX / 2, i32::MIN / 2)] {
        let mut ctx = GraphicsContext::new(16, 16);
        ctx.draw_text("Hello", x, y, 0xFFFF_FFFF, u32::MAX);
        check!("draw_text extreme origin nothing", count(&ctx) == 0);
    }
    // Seeded random small text/scale in the good range:
    // draws something, stays inside the canvas buffer.
    for _ in 0..3 {
        let scale = 1 + rng(&mut seed) % 3;
        let x = (rng(&mut seed) % 32) as i32;
        let mut ctx = GraphicsContext::new(64, 32);
        ctx.draw_text("Hi", x, 0, 0xFFFF_FFFF, scale);
        check!("draw_text seeded in-range", count(&ctx) > 0 && ctx.pixels().len() == 64 * 32);
    }
    // Long text at huge scale: cursor advances far past
    // the canvas; later chars clip, no panic. (True i64
    // cursor overflow needs ~2.7e8 chars at u32::MAX
    // scale; the saturating_add is the same pattern
    // draw_char's origins are unit-tested with at
    // i64::MAX in graphics/mod.rs.)
    let mut ctx = GraphicsContext::new(16, 16);
    ctx.draw_text(&"\u{1}".repeat(100_000), 0, 0, 0xFFFF_FFFF, u32::MAX);
    check!("draw_text long huge scale clipped", count(&ctx) > 0);

    std::println!("{}/{} passed", unsafe { PASS }, unsafe { PASS + FAIL });
    if unsafe { FAIL } > 0 {
        std::process::exit(1);
    }
}
