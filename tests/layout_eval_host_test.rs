//! Host test for alloc-free CSS length evaluation
//! (`browser/css.rs::eval_length`, slice A 22 Dec 2026).
//!
//! Compiles standalone, no cargo / no kernel build:
//!   rustc -O --edition 2021 tests/layout_eval_host_test.rs \
//!       -o /tmp/layout_eval_host_test
//!   /tmp/layout_eval_host_test
//!
//! Why: one Composer layout called eval() ~98k times and
//! each call allocated two Strings (lowercased value +
//! unit) plus a Vec for calc/min/max/clamp args; under the
//! guest allocator that is the layout timeout. The rewrite
//! compares keywords/units case-insensitively in place and
//! streams function arguments. This test pins the exact
//! semantics that rewrite must preserve: keyword rejection,
//! thin/medium/thick, every unit, case-insensitivity,
//! calc/min/max/clamp arity boundaries (limit-1/limit/
//! limit+1 args), seeded random lengths in range, and
//! malformed values above/below the grammar.

extern crate alloc;

macro_rules! println {
    ($($t:tt)*) => {{
        if ::std::env::var_os("LENAOS_JS_LOG").is_some() {
            ::std::println!($($t)*);
        }
    }};
}
pub(crate) use println;

// Minimal spin::Mutex stand-in (css.rs decl cache):
// css.rs writes spin::Mutex, so alias this crate as spin
// and put Mutex at the root.
extern crate self as spin;
pub struct Mutex<T>(std::sync::Mutex<T>);
impl<T> Mutex<T> {
    pub const fn new(v: T) -> Self {
        Mutex(std::sync::Mutex::new(v))
    }
    pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
        self.0.lock().unwrap()
    }
}

pub mod drivers {
    pub mod vesa {
        pub fn prop_advance(_ch: char) -> u32 {
            8
        }
        pub mod font_aa {
            pub struct Glyph {
                pub adv4: u32,
            }
            pub fn aa_glyph(_ch: char) -> Option<Glyph> {
                None
            }
        }
        pub mod ttf {
            pub fn use_vector(
                _cp: u32,
                _font_size: f32,
                _atlas: bool,
            ) -> bool {
                false
            }
            pub fn embedded_advance(
                _cp: u32,
                _font_size: f32,
            ) -> Option<f32> {
                None
            }
        }
    }
}

pub mod browser {
    #[derive(Debug)]
    pub enum BrowserError {
        Parse,
    }
    pub mod image {
        #[derive(Debug, Clone)]
        pub struct Image {
            pub width: u32,
            pub height: u32,
        }
    }
    #[path = "../../kernel/src/common/browser/html.rs"]
    pub mod html;
    #[path = "../../kernel/src/common/browser/css.rs"]
    pub mod css;
}

use browser::css::{eval_length, LengthCtx};

static mut CHECKS: usize = 0;
macro_rules! check {
    ($cond:expr, $msg:expr) => {{
        unsafe { CHECKS += 1 };
        if !$cond {
            panic!("CHECK FAILED ({}): {}", unsafe { CHECKS }, $msg);
        }
    }};
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

fn ctx() -> LengthCtx {
    LengthCtx {
        percent_basis: 200.0,
        font_size: 10.0,
        root_font_size: 20.0,
        viewport_width: 1000.0,
        viewport_height: 500.0,
    }
}

fn near(a: Option<f32>, b: f32) -> bool {
    a.map(|v| (v - b).abs() < 0.001).unwrap_or(false)
}

fn main() {
    let c = ctx();

    // Keywords rejected, any case, surrounding space.
    for kw in [
        "auto", "AUTO", " none ", "Normal", "inherit", "initial",
        "unset", "fit-content", "MAX-CONTENT", "min-content",
    ] {
        check!(eval_length(kw, &c).is_none(), "keyword rejected");
    }
    // Border-width keywords, any case.
    check!(near(eval_length("thin", &c), 1.0), "thin=1");
    check!(near(eval_length("MEDIUM", &c), 3.0), "medium=3");
    check!(near(eval_length(" Thick ", &c), 5.0), "thick=5");
    check!(eval_length("thinn", &c).is_none(), "thinn not thin");
    check!(eval_length("thi", &c).is_none(), "thi not thin");

    // Plain numbers and units (basis 200, font 10, root 20,
    // viewport 1000x500), incl. uppercase units.
    check!(near(eval_length("0", &c), 0.0), "0");
    check!(near(eval_length("12px", &c), 12.0), "px");
    check!(near(eval_length("12PX", &c), 12.0), "PX upper");
    check!(near(eval_length("-3.5px", &c), -3.5), "negative");
    check!(near(eval_length("2em", &c), 20.0), "em");
    check!(near(eval_length("2EM", &c), 20.0), "EM upper");
    check!(near(eval_length("2rem", &c), 40.0), "rem");
    check!(near(eval_length("50%", &c), 100.0), "percent");
    check!(near(eval_length("10vw", &c), 100.0), "vw");
    check!(near(eval_length("10vh", &c), 50.0), "vh");
    check!(near(eval_length("10vmin", &c), 50.0), "vmin");
    check!(near(eval_length("10vmax", &c), 100.0), "vmax");
    check!(near(eval_length("10svw", &c), 100.0), "svw");
    check!(near(eval_length("10dvh", &c), 50.0), "dvh");
    check!(near(eval_length("72pt", &c), 96.0), "pt");
    check!(near(eval_length("1pc", &c), 16.0), "pc");
    check!(near(eval_length("2.54cm", &c), 96.0), "cm");
    check!(near(eval_length("25.4mm", &c), 96.0), "mm");
    check!(near(eval_length("1in", &c), 96.0), "in");
    check!(near(eval_length("101.6q", &c), 96.0), "q");
    // ch with no atlas/vector: prop_advance 8 * font 10 * 0.6/8.
    check!(near(eval_length("1ch", &c), 6.0), "ch fallback");
    check!(near(eval_length("2ex", &c), 10.0), "ex");
    check!(eval_length("12zz", &c).is_none(), "unknown unit");
    check!(eval_length("px", &c).is_none(), "unit alone");
    check!(eval_length("", &c).is_none(), "empty");
    check!(eval_length("12 px", &c).is_none(), "space before unit");

    // Exponent vs em: 3e2px is 300, 3em is 30.
    check!(near(eval_length("3e2px", &c), 300.0), "exponent");
    check!(near(eval_length("3em", &c), 30.0), "em not exponent");

    // calc arity boundaries: 0 args invalid, 1 valid, 2 invalid.
    check!(eval_length("calc()", &c).is_none(), "calc 0 args");
    check!(near(eval_length("calc(10px + 5px)", &c), 15.0), "calc sum");
    check!(near(eval_length("CALC(2 * 3px)", &c), 6.0), "calc upper");
    check!(eval_length("calc(1px, 2px)", &c).is_none(), "calc 2 args");
    check!(near(eval_length("calc(100% - 20px)", &c), 180.0), "calc pct");
    check!(eval_length("calc(10px / 0)", &c).is_none(), "calc div0");

    // min/max: 1..many args, case-insensitive name.
    check!(near(eval_length("min(5px)", &c), 5.0), "min 1 arg");
    check!(near(eval_length("min(5px, 2px, 9px)", &c), 2.0), "min 3");
    check!(near(eval_length("MAX(5px, 2px, 9px)", &c), 9.0), "max 3");
    check!(
        near(eval_length("min(260px, 70vw)", &c), 260.0),
        "min px/vw (Composer title input)"
    );
    check!(eval_length("min()", &c).is_none(), "min 0 args");
    check!(eval_length("foo(1px)", &c).is_none(), "unknown function");

    // clamp arity boundaries: 2 invalid, 3 valid, 4 invalid.
    check!(eval_length("clamp(1px, 2px)", &c).is_none(), "clamp 2");
    check!(near(eval_length("clamp(10px, 5px, 20px)", &c), 10.0), "clamp lo");
    check!(near(eval_length("clamp(10px, 15px, 20px)", &c), 15.0), "clamp mid");
    check!(near(eval_length("clamp(10px, 25px, 20px)", &c), 20.0), "clamp hi");
    check!(
        eval_length("clamp(1px, 2px, 3px, 4px)", &c).is_none(),
        "clamp 4 args"
    );

    // Seeded random px/em/% lengths in range, exact values.
    let mut rng = Rng(0x5EED_2026_1222);
    for _ in 0..64 {
        let n = (rng.next() % 2000) as f32 / 4.0 - 250.0;
        check!(
            near(eval_length(&format!("{}px", n), &c), n),
            "random px"
        );
        check!(
            near(eval_length(&format!("{}em", n), &c), n * 10.0),
            "random em"
        );
        check!(
            near(eval_length(&format!("{}%", n), &c), n * 2.0),
            "random percent"
        );
        let a = (rng.next() % 500) as f32;
        let b = (rng.next() % 500) as f32;
        check!(
            near(
                eval_length(&format!("min({}px, {}px)", a, b), &c),
                a.min(b)
            ),
            "random min"
        );
        check!(
            near(
                eval_length(&format!("max({}px, {}px)", a, b), &c),
                a.max(b)
            ),
            "random max"
        );
    }

    // Above/below the grammar: trailing junk, unbalanced.
    for bad in [
        "10px junk", "10px)", "min(1px", "min(1px,)",
        "5..5px", "calc(1px +)", "1.2.3px",
    ] {
        check!(eval_length(bad, &c).is_none(), "malformed rejected");
    }
    // Pre-existing leniency, pinned so the alloc-free
    // rewrite is not blamed/credited for it: an unclosed
    // paren still yields its value, and double negation
    // parses as -(-5px).
    check!(near(eval_length("(10px", &c), 10.0), "unclosed paren lenient");
    check!(near(eval_length("--5px", &c), 5.0), "double negation");

    std::println!("layout_eval_host_test: {} checks passed", unsafe {
        CHECKS
    });
}
