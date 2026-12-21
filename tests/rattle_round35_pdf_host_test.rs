//! Host regression tests for the Rattle round 35 pdf
//! bug merge-backs (kernel/src/common/platform/pdf.rs,
//! GUID 6dced34e-f96b-51ba-804f-9b34842e7043).
//! Bugs reproduced pre-fix (audit + differential pins in
//! LenaOS-Rattle components/pdf), fixed both sides:
//!   - inline-image unterminated array / ID at EOF and
//!     lone '[' content panicked; nested arrays recursed
//!     uncapped (50,000 deep aborted);
//!   - /Length ignored (endstream in data truncated,
//!     trailing CR/LF data stripped) and inline /L f32
//!     overflowed the data slice;
//!   - ToUnicode bfrange u32 overflow + array
//!     destinations read as contiguous ranges (pinned
//!     directly in the Rattle differential; parse_cmap
//!     is private on this side);
//!   - PNG predictor Columns/Colors/BPC overflow;
//!   - render_page raster unbounded (u32::MAX request)
//!     and framebuffer centring underflowed;
//!   - q cloned the clip mask uncapped, path/fill/
//!     stroke looped on huge/infinite coordinates;
//!   - form-XObject branching, aggregate decoded
//!     streams (4096 x 4 MiB) and contents repetition
//!     unbounded; one string blew through MAX_TEXT;
//!   - Contents array rendered only its first stream;
//!   - substring dict/filter matching (/FilterX,
//!     /PageX counted as a page); NaN/inf numbers.
//! Full differential (48 checks) in LenaOS-Rattle
//! components/pdf/tests/differential.rs. The real
//! image/vp8 and ai-math siblings are linked here; the
//! VESA driver is a configurable stub (full glyph
//! bitmaps, so the in-source selftest is 11/11).
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/rattle_round35_pdf_host_test.rs \
//!     -o /tmp/r35_pdf && /tmp/r35_pdf
//!
//! Boundary method (Jeff): limit-1/limit/limit+1
//! (array depth 16/17, q stack 64/65, contents refs
//! 1024/1025, raster pixels 8,388,608, image dim
//! 4096/4097, aggregate streams 7/8 x 4 MiB, MediaBox
//! coordinate 1,000,000/1,000,001), seeded-random
//! mutated PDFs + token soup, storage-type extremes
//! (u32::MAX raster/framebuffer, 1e30 coordinates).

extern crate alloc;

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
static QUIET: AtomicBool = AtomicBool::new(false);
#[macro_export]
macro_rules! println {
    ($($t:tt)*) => {
        if !$crate::QUIET.load(std::sync::atomic::Ordering::Relaxed) {
            std::println!($($t)*)
        }
    };
}

#[path = "../kernel/src/common/browser/image.rs"]
pub mod image_file;
#[path = "../kernel/src/common/browser/vp8.rs"]
pub mod vp8_file;
#[path = "../kernel/src/common/ai/math.rs"]
pub mod math_file;
#[path = "../kernel/src/common/platform/pdf.rs"]
pub mod pdf_file;
pub mod browser {
    pub use crate::image_file as image;
    pub use crate::vp8_file as vp8;
}
// image.rs/vp8.rs cross-reference via super:: at the
// crate root in this harness layout.
pub use browser::{image, vp8};
pub mod ai {
    pub use crate::math_file as math;
}
pub fn text_scale() -> u32 {
    1
}
pub fn high_contrast() -> bool {
    false
}
pub mod drivers {
    pub mod vesa {
        use std::sync::atomic::{AtomicU32, Ordering};
        pub struct Mutex<T>(std::sync::Mutex<T>);
        impl<T> Mutex<T> {
            pub const fn new(v: T) -> Self {
                Mutex(std::sync::Mutex::new(v))
            }
            pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
                self.0.lock().unwrap()
            }
        }
        #[derive(Clone, Copy)]
        pub struct Info {
            pub width: u32,
            pub height: u32,
        }
        pub struct Driver {
            pub init: bool,
            pub info: Info,
        }
        pub static BLIT_X: AtomicU32 = AtomicU32::new(0);
        pub static BLIT_Y: AtomicU32 = AtomicU32::new(0);
        pub static BLIT_W: AtomicU32 = AtomicU32::new(0);
        pub static BLIT_H: AtomicU32 = AtomicU32::new(0);
        impl Driver {
            pub fn is_initialized(&self) -> bool {
                self.init
            }
            pub fn info(&self) -> &Info {
                &self.info
            }
            pub fn begin_frame(&mut self) {}
            pub fn clear(&mut self, _c: u32) {}
            pub fn draw_text_prop(
                &mut self,
                _t: &str,
                _x: i32,
                _y: i32,
                _c: u32,
                _s: u32,
            ) {
            }
            pub fn blit(&mut self, _b: &[u32], x: u32, y: u32, w: u32, h: u32) {
                BLIT_X.store(x, Ordering::Relaxed);
                BLIT_Y.store(y, Ordering::Relaxed);
                BLIT_W.store(w, Ordering::Relaxed);
                BLIT_H.store(h, Ordering::Relaxed);
            }
            pub fn present(&mut self) {}
        }
        pub fn driver() -> &'static Mutex<Driver> {
            static D: Mutex<Driver> = Mutex::new(Driver {
                init: false,
                info: Info { width: 0, height: 0 },
            });
            &D
        }
        pub fn set_fb(init: bool, width: u32, height: u32) {
            let mut d = driver().lock();
            d.init = init;
            d.info = Info { width, height };
        }
        pub fn get_char_bitmap(_ch: char) -> [u8; 8] {
            [0xFF; 8]
        }
        pub fn prop_advance(ch: char) -> u32 {
            if ch == ' ' { 3 } else { 8 }
        }
    }
}
pub mod platform {
    pub use crate::pdf_file as pdf;
}
use platform::pdf::*;
use std::panic::{catch_unwind, AssertUnwindSafe};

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

fn page(content: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend(b"%PDF-1.4\n1 0 obj << /Type /Page /MediaBox [0 0 100 100] /Contents 2 0 R /Resources << /Font << /F1 3 0 R >> /XObject << /Im1 4 0 R /Fm1 5 0 R >> >> >> endobj\n");
    p.extend(format!("2 0 obj << /Length {} >> stream\n", content.len()).as_bytes());
    p.extend(content);
    p.extend(b"\nendstream endobj\n3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-BoldOblique /Encoding /WinAnsiEncoding >> endobj\n");
    p.extend(extra);
    p.extend(b"%%EOF\n");
    p
}
fn imgobj(dict: &str, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(
        format!(
            "4 0 obj << /Type /XObject /Subtype /Image {} /Length {} >> stream\n",
            dict,
            data.len()
        )
        .as_bytes(),
    );
    v.extend(data);
    v.extend(b"\nendstream endobj\n");
    v
}
fn px(r: &PdfRaster, x: u32, y: u32) -> u32 {
    r.pixels[(y * r.width + x) as usize]
}
fn render(content: &[u8], extra: &[u8]) -> PdfRaster {
    render_page(&page(content, extra), 0, 100, 100).unwrap()
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    QUIET.store(true, Ordering::Relaxed);

    check!("selftest 11/11 (full glyph stub)", selftest() == (11, 0));

    let doc = parse(&page(
        b"BT /F1 24 Tf 72 720 Td (Hello LenaOS) Tj 0 -30 Td [(PDF) -300 (viewer)] TJ ET",
        b"",
    ))
    .unwrap();
    check!(
        "parse basic",
        doc.version == "1.4"
            && doc.page_count == 1
            && doc.text == "Hello LenaOS\nPDF viewer\n"
    );
    // /PageX is not a page (round 35).
    check!(
        "PageX not counted",
        parse(b"%PDF-1.4\n1 0 obj << /Type /PageX >> endobj\n")
            .map(|d| d.page_count)
            == Ok(0)
            && render_page(
                String::from_utf8_lossy(&page(b"0 0 100 100 re f", b""))
                    .replace("/Type /Page", "/Type /PageX")
                    .as_bytes(),
                0, 100, 100,
            )
            .is_err()
    );
    // /Length honoured; exact filter matching.
    let text_of = |c: &[u8]| parse(&page(c, b"")).unwrap().text;
    let filtered = |f: &str| {
        let mut p = Vec::new();
        p.extend(b"%PDF-1.4\n1 0 obj << /Type /Page >> endobj\n");
        p.extend(format!("2 0 obj << {} >> stream\nBT (Hi) Tj ET\nendstream endobj\n", f).as_bytes());
        parse(&p).map(|d| d.text)
    };
    check!(
        "Length honoured, exact filters",
        text_of(b"BT (aendstreamb) Tj ET") == "aendstreamb\n"
            && filtered("/Filter /ASCIIHexDecode") == Ok(String::new())
            && filtered("/FilterX /FlateDecode") == Ok("Hi\n".to_string())
            && filtered("/Info (FlateDecode)") == Ok("Hi\n".to_string())
    );
    // Contents array renders every stream.
    let mut p = Vec::new();
    p.extend(b"%PDF-1.4\n1 0 obj << /Type /Page /MediaBox [0 0 100 100] /Contents [2 0 R 3 0 R] >> endobj\n2 0 obj << >> stream\n1 0 0 rg 0 0 50 100 re f\nendstream endobj\n3 0 obj << >> stream\n0 0 1 rg 50 0 50 100 re f\nendstream endobj\n");
    let r = render_page(&p, 0, 100, 100).unwrap();
    check!(
        "contents array all streams",
        px(&r, 25, 50) == 0xFFFF0000
            && px(&r, 75, 50) == 0xFF0000FF
            && r.stats.paths_filled == 2
    );
    // EOF/lone tokens and nested arrays never panic/abort.
    let eof_cases: Vec<&[u8]> = vec![
        b"[", b"[1 2", b"BI", b"BI /W", b"BI /W [1", b"BI /W 1 ID",
        b"BI /W 1 ID ", b"<<", b"<", b"(", b"BT (abc Tj",
    ];
    let nested = |n: usize| {
        let mut c = vec![b'['; n];
        c.extend(vec![b']'; n]);
        c.extend(b" TJ");
        render_page(&page(&c, b""), 0, 10, 10).map(|r| r.stats.text_runs)
    };
    check!(
        "EOF tokens + nested depth 16/17/50000",
        eof_cases.iter().all(|c| {
            catch_unwind(AssertUnwindSafe(|| {
                render_page(&page(c, b""), 0, 10, 10)
            }))
            .is_ok()
        }) && nested(16) == Ok(0)
            && nested(17) == Ok(0)
            && nested(50_000) == Ok(0)
    );
    // Inline /L overflow/invalid/exact.
    let inline_len = |l: &str| {
        let mut content = Vec::new();
        content.extend(
            format!(
                "q 100 0 0 100 0 0 cm BI /W 1 /H 1 /CS /RGB /BPC 8 /L {} ID ",
                l
            )
            .as_bytes(),
        );
        content.extend([255u8, 0, 0]);
        content.extend(b" EI Q");
        px(&render(&content, b""), 50, 50)
    };
    check!(
        "inline Length overflow/invalid/exact",
        inline_len("1e999") == 0xFFFF0000
            && inline_len("999999999") == 0xFFFF0000
            && inline_len("-1") == 0xFFFF0000
            && inline_len("3") == 0xFFFF0000
    );
    // q cap, path cap, huge coords, inf rejection.
    let qdoc = |n: usize| {
        let mut c = String::from("1 0 0 rg ");
        for _ in 0..n {
            c.push_str("q ");
        }
        c.push_str("0 0 1 rg ");
        for _ in 0..n {
            c.push_str("Q ");
        }
        c.push_str("0 0 100 100 re f");
        render(c.as_bytes(), b"")
    };
    let mut c = String::from("0 0 m ");
    for _ in 0..40_000 {
        c.push_str("1 1 l ");
    }
    c.push_str("f");
    let path_r = render(c.as_bytes(), b"");
    check!(
        "q cap 64/65, path cap, huge/inf coords",
        qdoc(64).stats.unsupported_ops == 0
            && qdoc(65).stats.unsupported_ops == 1
            && px(&qdoc(65), 50, 50) == 0xFFFF0000
            && path_r.stats.unsupported_ops >= 1
            && px(&render(b"1 0 0 rg -1e30 -1e30 2e30 2e30 re f", b""), 50, 50)
                == 0xFFFF0000
            && px(&render(b"0 0 1 RG 5 w -1e30 50 m 1e30 50 l S", b""), 50, 50)
                == 0xFF0000FF
            && render(b"inf 0 0 rg 0 0 100 100 re f", b"")
                .stats
                .unsupported_ops
                >= 1
    );
    // Raster cap and MediaBox fallback.
    let big =
        render_page(&page(b"0 0 100 100 re f", b""), 0, u32::MAX, u32::MAX)
            .unwrap();
    let mb = |box_: &str| {
        let mut p = Vec::new();
        p.extend(format!("%PDF-1.4\n1 0 obj << /Type /Page /MediaBox {} /Contents 2 0 R >> endobj\n2 0 obj << >> stream\n1 0 0 rg 0 0 100 100 re f\nendstream endobj\n", box_).as_bytes());
        render_page(&p, 0, 100, 100).map(|r| (r.width, r.height))
    };
    check!(
        "raster cap, mediabox NaN/inf/extreme",
        big.width <= 8192
            && (big.width as u64) * (big.height as u64) <= 8_388_608
            && mb("[0 0 NaN 100]") == Ok((77, 99))
            && mb("[0 0 inf 100]") == Ok((77, 99))
            && mb("[0 0 1000000 1000000]") == Ok((100, 100))
            && mb("[0 0 1000001 100]") == Ok((77, 99))
    );
    // Predictor/image geometry invalid; trailing LF kept.
    let img = |dict: &str, data: &[u8]| {
        render(b"q 100 0 0 100 0 0 cm /Im1 Do Q", &imgobj(dict, data))
    };
    let pred_bad = |parms: &str| {
        img(
            &format!(
                "/Width 1 /Height 1 /BitsPerComponent 8 /ColorSpace /DeviceRGB /DecodeParms << {} >>",
                parms
            ),
            &[0, 255, 0, 0],
        )
        .stats
        .images
    };
    let nl = img(
        "/Width 1 /Height 1 /BitsPerComponent 8 /ColorSpace /DeviceRGB",
        &[255, 0, 10],
    );
    check!(
        "predictor/image geometry, trailing LF",
        pred_bad("/Predictor 12 /Columns 1e30") == 0
            && pred_bad("/Predictor 12 /Colors 5") == 0
            && pred_bad("/Predictor 16") == 0
            && pred_bad("/Predictor 12 /Columns 1") == 1
            && img("/Width 4097 /Height 1 /BitsPerComponent 8 /ColorSpace /DeviceGray", &[0])
                .stats.images == 0
            && nl.stats.images == 1
            && px(&nl, 50, 50) == 0xFFFF000A
    );
    // MAX_TEXT single string.
    let mut c = vec![b'('];
    c.extend(vec![b'A'; 300_000]);
    c.extend(b") Tj");
    check!(
        "MAX_TEXT single string capped",
        parse(&page(&c, b"")).map(|d| d.text.len()) == Ok(256 * 1024)
    );
    // Contents repetition refs cap.
    let contents_doc = |refs: usize| {
        let mut p = Vec::new();
        p.extend(b"%PDF-1.4\n1 0 obj << /Type /Page /MediaBox [0 0 100 100] /Contents [");
        for _ in 0..refs {
            p.extend(b"2 0 R ");
        }
        p.extend(b"] >> endobj\n2 0 obj << >> stream\n1 0 0 rg 0 0 100 100 re f\nendstream endobj\n%%EOF\n");
        render_page(&p, 0, 100, 100).unwrap()
    };
    check!(
        "contents refs cap 1024/1025",
        contents_doc(1024).stats.paths_filled == 1024
            && contents_doc(1025).stats.paths_filled == 1024
            && contents_doc(100_000).stats.paths_filled == 1024
    );
    // Form branching budget.
    let mut form = Vec::new();
    form.extend(b"5 0 obj << /Type /XObject /Subtype /Form /Matrix [1 0 0 1 0 0] >> stream\n1 0 0 rg 0 0 50 50 re f ");
    for _ in 0..100 {
        form.extend(b"/Fm1 Do ");
    }
    form.extend(b"\nendstream endobj\n");
    let f = render(b"/Fm1 Do", &form);
    check!(
        "form branching budget bounded",
        f.stats.paths_filled > 100
            && f.stats.paths_filled <= 2000
            && f.stats.unsupported_ops >= 1
    );
    // Aggregate decoded streams 7/8 x 4 MiB.
    let junk_hex = "78daedc101010000008220ffaf6e484001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007c1b03c00001";
    let junk: Vec<u8> = (0..junk_hex.len() / 2)
        .map(|i| u8::from_str_radix(&junk_hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    let aggregate_doc = |junk_count: usize| {
        let mut p = Vec::new();
        p.extend(b"%PDF-1.4\n1 0 obj << /Type /Page /MediaBox [0 0 100 100] /Contents 2 0 R >> endobj\n");
        for n in 0..junk_count {
            p.extend(
                format!(
                    "{} 0 obj << /Filter /FlateDecode /Length {} >> stream\n",
                    10 + n,
                    junk.len()
                )
                .as_bytes(),
            );
            p.extend(&junk);
            p.extend(b"\nendstream endobj\n");
        }
        p.extend(b"2 0 obj << >> stream\n1 0 0 rg 0 0 100 100 re f\nendstream endobj\n%%EOF\n");
        render_page(&p, 0, 100, 100)
    };
    check!(
        "aggregate decoded stream budget 7/8 x 4MiB",
        aggregate_doc(7).is_ok() && aggregate_doc(8).is_err()
    );
    // Painting work budget.
    let mut c = String::new();
    for _ in 0..10_000 {
        c.push_str("1 0 0 rg 0 0 100 100 re f ");
    }
    let r = render(c.as_bytes(), b"");
    check!(
        "painting work budget",
        px(&r, 50, 50) == 0xFFFF0000 && r.stats.unsupported_ops > 0
    );
    // Framebuffer centring: 0-size, small, huge.
    drivers::vesa::set_fb(false, 0, 0);
    let uninit = render_page_to_framebuffer(&page(b"0 0 100 100 re f", b""));
    drivers::vesa::set_fb(true, 0, 0);
    let zero = render_page_to_framebuffer(&page(b"0 0 100 100 re f", b""));
    let zero_blit = (
        drivers::vesa::BLIT_X.load(Ordering::Relaxed),
        drivers::vesa::BLIT_W.load(Ordering::Relaxed),
    );
    drivers::vesa::set_fb(true, 50, 40);
    let small = render_page_to_framebuffer(&page(b"0 0 100 100 re f", b""));
    let small_blit = (
        drivers::vesa::BLIT_X.load(Ordering::Relaxed),
        drivers::vesa::BLIT_Y.load(Ordering::Relaxed),
        drivers::vesa::BLIT_W.load(Ordering::Relaxed),
        drivers::vesa::BLIT_H.load(Ordering::Relaxed),
    );
    drivers::vesa::set_fb(true, 800, 600);
    let drawn = render_text_page(
        &["hello".to_string(), "world".to_string()],
        usize::MAX,
    );
    let drawn2 = render_text_page(&["hello".to_string()], 0);
    check!(
        "framebuffer centring 0/small, text page",
        uninit.is_err()
            && zero.is_ok()
            && zero_blit == (0, 1)
            && small.is_ok()
            && small_blit == (5, 0, 40, 40)
            && drawn == 0
            && drawn2 == 1
    );
    // Seeded-random mutation (parse + render) and token
    // soup: no panics.
    let mut seed = 0x2545F491u32;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    let base = page(
        b"BT /F1 24 Tf (Hi) Tj ET 1 0 0 rg 10 10 50 50 re f q 40 0 0 40 0 0 cm /Im1 Do Q BI /W 1 /H 1 ID \xff\x00\x00 EI",
        &imgobj(
            "/Width 2 /Height 2 /BitsPerComponent 8 /ColorSpace /DeviceRGB",
            &[255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255],
        ),
    );
    let mut panics = 0;
    for _ in 0..3000 {
        let mut d = base.clone();
        for _ in 0..(rnd() % 8 + 1) {
            let i = (rnd() as usize) % d.len();
            d[i] = rnd() as u8;
        }
        if catch_unwind(AssertUnwindSafe(|| {
            let _ = parse(&d);
            render_page(&d, 0, 50, 50)
        }))
        .is_err()
        {
            panics += 1;
        }
    }
    let pieces: Vec<&[u8]> = vec![
        b"BT", b"(Hi) Tj", b"[", b"]", b"q", b"Q", b"1e30", b"NaN",
        b"/F1 12 Tf", b"0 0 100 100 re f", b"BI /W 1 ID x EI", b"<<>>",
        b"<4869> Tj", b"/Im1 Do", b"1 0 0 1 0 0 cm", b"TJ", b"'",
        b"inf", b"-1e30 50 m 1e30 50 l S", b"/Fm1 Do",
    ];
    for _ in 0..1000 {
        let mut c = Vec::new();
        for _ in 0..40 {
            c.extend(pieces[(rnd() as usize) % pieces.len()]);
            c.push(b' ');
        }
        if catch_unwind(AssertUnwindSafe(|| {
            render_page(&page(&c, b""), 0, 50, 50)
        }))
        .is_err()
        {
            panics += 1;
        }
    }
    check!("seeded random mutation/token soup no panics", panics == 0);

    QUIET.store(false, Ordering::Relaxed);
    unsafe {
        std::println!("{}/{} passed", PASS, PASS + FAIL);
        if FAIL > 0 {
            std::process::exit(1);
        }
    }
}
