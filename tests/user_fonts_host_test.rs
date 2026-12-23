//! Host tests for the per-user ~/Fonts folder
//! (kernel/src/common/drivers/vesa/ttf.rs): scan and
//! registration by `name`-table family, fallback
//! chain user -> system pack -> embedded, security
//! caps (count / per-file / total, size checked
//! before reading), malformed files rejected
//! individually, home-path validation, logout clear.
//!
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 tests/user_fonts_host_test.rs \
//!     -o /tmp/user_fonts && /tmp/user_fonts
//!
//! Boundary method (Jeff): 32/33 fonts, 32 MiB /
//! 32 MiB+1 per file, valid/invalid homes either
//! side of /home/<user>.

extern crate alloc;
extern crate self as spin;
pub use spin_stub::Mutex;
pub use std::println;

mod spin_stub {
    pub struct Mutex<T>(std::sync::Mutex<T>);
    impl<T> Mutex<T> {
        pub const fn new(v: T) -> Self {
            Mutex(std::sync::Mutex::new(v))
        }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap()
        }
    }
}
mod browser {
    pub mod image {
        pub fn unzlib(_d: &[u8], _cap: usize) -> Result<Vec<u8>, ()> {
            Err(())
        }
    }
}
mod fs {
    pub mod boot_disk {
        use std::collections::BTreeMap;
        use std::sync::Mutex;

        pub struct Entry {
            pub data: Vec<u8>,
            pub size: u64,
        }
        pub static FILES: Mutex<BTreeMap<String, Entry>> =
            Mutex::new(BTreeMap::new());
        pub static DIRS: Mutex<Vec<String>> = Mutex::new(Vec::new());

        pub fn reset() {
            FILES.lock().unwrap().clear();
            DIRS.lock().unwrap().clear();
        }
        pub fn add_file(path: &str, data: Vec<u8>) {
            let size = data.len() as u64;
            FILES.lock().unwrap()
                .insert(path.to_string(), Entry { data, size });
        }
        /// A file whose directory-entry size differs
        /// from its stored bytes (oversize probe: the
        /// loader must reject from size alone).
        pub fn add_file_sized(path: &str, data: Vec<u8>, size: u64) {
            FILES.lock().unwrap()
                .insert(path.to_string(), Entry { data, size });
        }
        pub fn read_file(p: &str) -> Option<Vec<u8>> {
            FILES.lock().unwrap().get(p).map(|e| e.data.clone())
        }
        pub fn list_dir(p: &str) -> Option<Vec<String>> {
            if !is_dir(p) {
                return None;
            }
            let prefix = format!("{}/", p.trim_end_matches('/'));
            let mut out = Vec::new();
            for path in FILES.lock().unwrap().keys() {
                if let Some(rest) = path.strip_prefix(&prefix) {
                    if !rest.contains('/') {
                        out.push(rest.to_string());
                    }
                }
            }
            Some(out)
        }
        pub fn create_dir(p: &str) -> Result<(), ()> {
            let mut dirs = DIRS.lock().unwrap();
            if dirs.iter().any(|d| d == p) {
                return Err(());
            }
            dirs.push(p.to_string());
            Ok(())
        }
        pub fn is_dir(p: &str) -> bool {
            DIRS.lock().unwrap().iter().any(|d| d == p)
        }
        pub struct Reader {
            size: u64,
        }
        impl Reader {
            pub fn size(&self) -> u64 {
                self.size
            }
        }
        pub fn open_reader_quiet(p: &str) -> Option<Reader> {
            FILES.lock().unwrap().get(p).map(|e| Reader { size: e.size })
        }
    }
}
pub mod font_data {
    pub static LATIN_B64: &str = "";
    pub static CJK_B64: &str = "";
    pub static ARABIC_B64: &str = "";
    pub static HEBREW_B64: &str = "";
}
#[path = "../kernel/src/common/drivers/vesa/ttf.rs"]
pub mod ttf;
use ttf::*;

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

// ---- hand-built font builders (as round 32) ----
fn p16(v: &mut Vec<u8>, x: u16) { v.extend(x.to_be_bytes()); }
fn p32(v: &mut Vec<u8>, x: u32) { v.extend(x.to_be_bytes()); }
fn s16(v: &mut Vec<u8>, x: i16) { v.extend(x.to_be_bytes()); }
fn table_font(tables: Vec<(&[u8; 4], Vec<u8>)>) -> Vec<u8> {
    let n = tables.len();
    let mut out = Vec::new();
    p32(&mut out, 0x00010000);
    p16(&mut out, n as u16);
    out.extend([0u8; 6]);
    let mut off = 12 + n * 16;
    for (tag, data) in &tables {
        out.extend(*tag);
        p32(&mut out, 0);
        p32(&mut out, off as u32);
        p32(&mut out, data.len() as u32);
        off += data.len();
    }
    for (_, data) in &tables { out.extend(data); }
    out
}
fn head() -> Vec<u8> {
    let mut v = vec![0u8; 54];
    v[18..20].copy_from_slice(&1000u16.to_be_bytes());
    v
}
fn hhea(num_h: u16) -> Vec<u8> {
    let mut v = vec![0u8; 36];
    v[34..36].copy_from_slice(&num_h.to_be_bytes());
    v
}
fn maxp(n: u16) -> Vec<u8> {
    let mut v = vec![0u8; 6];
    v[4..6].copy_from_slice(&n.to_be_bytes());
    v
}
fn hmtx(advs: &[u16]) -> Vec<u8> {
    let mut v = Vec::new();
    for a in advs { p16(&mut v, *a); s16(&mut v, 0); }
    v
}
fn cmap4(segs: &[(u16, u16, i16)]) -> Vec<u8> {
    let n = segs.len();
    let mut sub = Vec::new();
    p16(&mut sub, 4); p16(&mut sub, 0); p16(&mut sub, 0);
    p16(&mut sub, (n * 2) as u16);
    sub.extend([0u8; 6]);
    for s in segs { p16(&mut sub, s.1); }
    p16(&mut sub, 0);
    for s in segs { p16(&mut sub, s.0); }
    for s in segs { s16(&mut sub, s.2); }
    for _ in segs { p16(&mut sub, 0); }
    let mut v = Vec::new();
    p16(&mut v, 0); p16(&mut v, 1);
    p16(&mut v, 3); p16(&mut v, 1); p32(&mut v, 12);
    v.extend(sub);
    v
}
fn rect(x1: i32, y1: i32) -> Vec<u8> {
    let pts = [(0, 0), (x1, 0), (x1, y1), (0, y1)];
    let mut v = Vec::new();
    s16(&mut v, 1);
    v.extend([0u8; 8]);
    p16(&mut v, 3);
    p16(&mut v, 0);
    for _ in &pts { v.push(1); }
    let mut x = 0;
    for p in &pts { s16(&mut v, (p.0 - x) as i16); x = p.0; }
    let mut y = 0;
    for p in &pts { s16(&mut v, (p.1 - y) as i16); y = p.1; }
    v
}
fn utf16be(s: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for u in s.encode_utf16() { p16(&mut v, u); }
    v
}
/// records: (platform, encoding, language, name_id, bytes)
fn name_table(records: &[(u16, u16, u16, u16, Vec<u8>)]) -> Vec<u8> {
    let mut v = Vec::new();
    p16(&mut v, 0);
    p16(&mut v, records.len() as u16);
    p16(&mut v, (6 + records.len() * 12) as u16);
    let mut off = 0usize;
    for (plat, enc, lang, id, bytes) in records {
        p16(&mut v, *plat); p16(&mut v, *enc); p16(&mut v, *lang);
        p16(&mut v, *id);
        p16(&mut v, bytes.len() as u16);
        p16(&mut v, off as u16);
        off += bytes.len();
    }
    for (_, _, _, _, bytes) in records { v.extend(bytes); }
    v
}

/// Glyphs: 0 .notdef, 1 'A' (advance adv_a),
/// 2 'B' when cover_b. Optional name table.
fn make_font(adv_a: u16, cover_b: bool, name: Option<Vec<u8>>) -> Vec<u8> {
    let glyphs = vec![rect(400, 600), rect(500, 700), rect(300, 700)];
    let mut glyf = Vec::new();
    let mut offs = Vec::new();
    for g in &glyphs {
        offs.push(glyf.len());
        glyf.extend(g);
        if glyf.len() % 2 == 1 { glyf.push(0); }
    }
    offs.push(glyf.len());
    let mut loca = Vec::new();
    for o in &offs { p16(&mut loca, (o / 2) as u16); }
    let cmap = if cover_b {
        cmap4(&[(0x41, 0x42, -64), (0xFFFF, 0xFFFF, 1)])
    } else {
        cmap4(&[(0x41, 0x41, -64), (0xFFFF, 0xFFFF, 1)])
    };
    let mut tables: Vec<(&[u8; 4], Vec<u8>)> = vec![
        (b"head", head()), (b"hhea", hhea(3)), (b"maxp", maxp(3)),
        (b"cmap", cmap), (b"glyf", glyf), (b"loca", loca),
        (b"hmtx", hmtx(&[600, adv_a, 550])),
    ];
    if let Some(name) = name {
        tables.push((b"name", name));
    }
    table_font(tables)
}

fn named_font(family: &str, adv_a: u16, cover_b: bool) -> Vec<u8> {
    make_font(adv_a, cover_b, Some(name_table(&[
        (3, 1, 0x0409, 1, utf16be(family)),
        (3, 1, 0x0409, 4, utf16be(&format!("{} Regular", family))),
    ])))
}

fn main() {
    use fs::boot_disk as disk;

    // Home validation boundaries.
    check!("home validation",
        user_fonts_dir("/home/jeff").as_deref() == Some("/home/jeff/Fonts")
        && user_fonts_dir("/home/jeff/").as_deref() == Some("/home/jeff/Fonts")
        && user_fonts_dir("/home").is_none()
        && user_fonts_dir("/etc").is_none()
        && user_fonts_dir("/home/../etc").is_none()
        && user_fonts_dir("/home/./jeff").is_none()
        && user_fonts_dir("home/jeff").is_none()
        && user_fonts_dir("/system/fonts").is_none());

    // Name-table parsing: typographic family wins,
    // Mac record is the fallback, controls stripped.
    let typo = make_font(600, false, Some(name_table(&[
        (3, 1, 0x0409, 1, utf16be("Legacy Fam")),
        (3, 1, 0x0409, 16, utf16be("Typo Fam")),
    ])));
    let mac = make_font(600, false, Some(name_table(&[
        (1, 0, 0, 1, b"Mac Fam".to_vec()),
    ])));
    let dirty = make_font(600, false, Some(name_table(&[
        (3, 1, 0x0409, 1, utf16be("Evil\u{1b}[31m/Fam")),
    ])));
    check!("family name parsing",
        Face::parse(&typo).unwrap().family_name().as_deref() == Some("Typo Fam")
        && Face::parse(&mac).unwrap().family_name().as_deref() == Some("Mac Fam")
        && Face::parse(&dirty).unwrap().family_name()
            .map(|f| !f.contains('\u{1b}') && !f.contains('/'))
            .unwrap_or(false)
        && Face::parse(&make_font(600, false, None)).unwrap()
            .family_name().is_none());

    // System pack first (advance 600 for A, covers B),
    // then a user font (advance 900, A only): user
    // wins for A, system still covers B.
    disk::reset();
    check!("pack installs",
        install_font_pack(named_font("System Fam", 600, true)) == Ok(3)
        && embedded_advance(0x41, 10.0) == Some(6.0));
    disk::add_file("/home/jeff/Fonts/TestFam.ttf",
        named_font("Test Fam", 900, false));
    disk::add_file("/home/jeff/Fonts/junk.ttf", vec![1, 2, 3, 4]);
    disk::add_file("/home/jeff/Fonts/notes.txt", b"hello".to_vec());
    disk::add_file("/home/jeff/Fonts/ZNoName.otf",
        make_font(700, false, None));
    let scan = scan_user_fonts("/home/jeff");
    check!("scan creates dir, registers, rejects malformed",
        scan.dir == "/home/jeff/Fonts"
        && disk::is_dir("/home/jeff/Fonts")
        && scan.loaded.len() == 2
        && scan.rejected.len() == 1
        && scan.rejected[0].0 == "junk.ttf"
        && user_font_dir().as_deref() == Some("/home/jeff/Fonts"));
    check!("family registration + stem fallback",
        user_fonts().iter().any(|f| f.family == "Test Fam"
            && f.source == FontSource::User)
        && user_fonts().iter().any(|f| f.family == "ZNoName"));
    check!("fallback chain user -> system",
        embedded_advance(0x41, 10.0) == Some(9.0)
        && embedded_advance(0x42, 10.0) == Some(5.5)
        && embedded_has(0x42)
        && family_available("Test Fam, sans-serif")
        && family_available("'test fam'")
        && !family_available("No Such Fam")
        && family_advance("Test Fam", 0x41, 10.0) == Some(9.0)
        && family_advance("System Fam", 0x41, 10.0) == Some(6.0)
        && family_has("Test Fam", 0x42));
    check!("inventory order user first",
        font_inventory().first()
            .map(|f| f.source == FontSource::User).unwrap_or(false)
        && font_inventory().iter()
            .any(|f| f.source == FontSource::SystemPack
                && f.family == "System Fam"));

    // Rescan unchanged: same registry (leak reuse is
    // internal; stability is the observable part).
    let scan2 = scan_user_fonts("/home/jeff");
    check!("rescan stable",
        scan2.loaded.len() == 2 && user_fonts().len() == 2);

    // Logout clear: system faces only again.
    clear_user_fonts();
    check!("clear on logout",
        user_fonts().is_empty()
        && user_font_dir().is_none()
        && embedded_advance(0x41, 10.0) == Some(6.0));

    // Count cap boundary: 32 load, 33rd rejected.
    disk::reset();
    for i in 0..33 {
        disk::add_file(
            &format!("/home/amy/Fonts/f{:02}.ttf", i),
            named_font(&format!("Fam {:02}", i), 600, false));
    }
    let scan = scan_user_fonts("/home/amy");
    check!("count cap 32/33",
        scan.loaded.len() == MAX_USER_FONTS
        && scan.rejected.len() == 1
        && scan.rejected[0].1.contains("32"));

    // Per-file size cap boundary: exactly 32 MiB
    // (valid font, zero-padded) loads; 32 MiB+1 is
    // rejected from the size alone (stored bytes are
    // junk, so a read-then-parse would say malformed).
    disk::reset();
    let mut padded = named_font("Padded Fam", 600, false);
    padded.resize(MAX_USER_FONT_BYTES, 0);
    disk::add_file("/home/amy/Fonts/padded.ttf", padded);
    let scan = scan_user_fonts("/home/amy");
    check!("per-file cap at limit loads",
        scan.loaded.len() == 1 && scan.rejected.is_empty());
    disk::reset();
    disk::add_file_sized("/home/amy/Fonts/huge.ttf", vec![9, 9, 9],
        MAX_USER_FONT_BYTES as u64 + 1);
    disk::add_file("/home/amy/Fonts/good.ttf",
        named_font("Good Fam", 600, false));
    let scan = scan_user_fonts("/home/amy");
    check!("per-file cap limit+1 rejected pre-read",
        scan.loaded.len() == 1
        && scan.rejected.len() == 1
        && scan.rejected[0].1.contains("32 MiB"));

    // Invalid home: registry cleared, nothing created.
    let scan = scan_user_fonts("/etc");
    check!("invalid home clears registry",
        scan.loaded.is_empty() && user_fonts().is_empty()
        && !disk::is_dir("/etc/Fonts"));

    // Real font family name, when present on the host.
    if let Ok(data) = std::fs::read(
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")
    {
        check!("real DejaVu family",
            Face::parse(&data).unwrap().family_name().as_deref()
                == Some("DejaVu Sans"));
    }

    unsafe {
        println!("{}/{} passed", PASS, PASS + FAIL);
        if FAIL > 0 { std::process::exit(1); }
    }
}
