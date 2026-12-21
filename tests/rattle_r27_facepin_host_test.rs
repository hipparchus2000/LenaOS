//! Host regression tests for the Rattle round 27
//! bundle2-facepin bug merge-back. Reproduced pre-fix
//! on contract-stripped Rattle (overflow-checks on):
//!   - features_from_pixels(&px, 65536, 65536) panicked
//!     "attempt to multiply with overflow" (w * h u32;
//!     without checks it wrapped past the length test).
//!   - mean_luma at side 17 was 125.0, true sampled
//!     mean 80.0: divisor (side/4)^2 vs ceil(side/4)^2
//!     samples actually taken by step_by(4).
//!   - liveness with empty templates returned true:
//!     change was NaN (0/0), both band comparisons
//!     false, centroid travel alone passed.
//!   - enrol accepted a NaN template (Ok), a 2-element
//!     template (silently zip-truncated), and a user
//!     containing '\n'/'=' (kv file corrupted,
//!     enrolled_user() then read back None).
//!   - verify with an unknown challenge word silently
//!     meant Centre (now rejected in handle_command;
//!     not directly assertable here, covered by the
//!     Rattle differential).
//!
//! The real kernel module is included with host stubs
//! for its edges (boot disk, vault, RNG, image decode;
//! vault stub is a consistent fake, not cryptography).
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_r27_facepin_host_test.rs -o /tmp/r27_facepin
//!   /tmp/r27_facepin
//!
//! Boundary method (Jeff): limit-1/limit/limit+1, ~3
//! seeded-random values in the good range, 2 above, 2
//! below, storage-type boundaries and halfway points.

extern crate alloc;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}

// ---- super:: helpers (bundle2/mod.rs copies) ----
use alloc::string::String;
use alloc::vec::Vec;

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.trim().as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let nib = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(b.len() / 2);
    for i in (0..b.len()).step_by(2) {
        out.push((nib(b[i])? << 4) | nib(b[i + 1])?);
    }
    Some(out)
}

pub fn read_kv(path: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(data) = fs::boot_disk::read_file(path) {
        let text = String::from_utf8_lossy(&data);
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                out.push((String::from(k.trim()), String::from(v.trim())));
            }
        }
    }
    out
}

pub fn kv_get<'a>(kv: &'a [(String, String)], key: &str) -> Option<&'a str> {
    kv.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

// ---- crate:: edges ----
pub mod fs {
    pub mod boot_disk {
        use alloc::collections::BTreeMap;
        use alloc::string::String;
        use alloc::vec::Vec;
        use std::sync::Mutex;
        static FILES: Mutex<Option<BTreeMap<String, Vec<u8>>>> = Mutex::new(None);
        pub fn reset() {
            *FILES.lock().unwrap() = Some(BTreeMap::new());
        }
        pub fn read_file(path: &str) -> Option<Vec<u8>> {
            FILES.lock().unwrap().as_ref().and_then(|m| m.get(path).cloned())
        }
        pub fn write_file(path: &str, data: &[u8]) -> bool {
            FILES
                .lock()
                .unwrap()
                .get_or_insert_with(BTreeMap::new)
                .insert(path.to_string(), data.to_vec());
            true
        }
        pub fn delete_file(path: &str) -> bool {
            FILES
                .lock()
                .unwrap()
                .get_or_insert_with(BTreeMap::new)
                .remove(path)
                .is_some()
        }
    }
}

pub mod crypto {
    pub mod rng {
        use std::sync::Mutex;
        static STATE: Mutex<u64> = Mutex::new(0x9E37_79B9_7F4A_7C15);
        pub fn fill_bytes(out: &mut [u8]) {
            let mut s = STATE.lock().unwrap();
            for chunk in out.chunks_mut(8) {
                *s ^= *s << 13;
                *s ^= *s >> 7;
                *s ^= *s << 17;
                let v = s.to_le_bytes();
                chunk.copy_from_slice(&v[..chunk.len()]);
            }
        }
    }
}

pub mod platform {
    pub mod vault {
        // Consistent fake, NOT cryptography.
        fn fake_hash(parts: &[&[u8]]) -> [u8; 32] {
            let mut h = [0u8; 32];
            for (pi, part) in parts.iter().enumerate() {
                for (i, &b) in part.iter().enumerate() {
                    let j = (i + pi * 11) % 32;
                    h[j] = h[j].wrapping_add(b).rotate_left(5) ^ (i as u8);
                    h[(j + 7) % 32] ^= h[j].wrapping_mul(37);
                }
            }
            h
        }
        fn fake_xor(key: &[u8; 32], nonce: &[u8; 24], data: &mut [u8]) {
            let mut stream = fake_hash(&[key, nonce]);
            for (i, b) in data.iter_mut().enumerate() {
                if i > 0 && i % 32 == 0 {
                    stream = fake_hash(&[&stream, &(i as u64).to_le_bytes()]);
                }
                *b ^= stream[i % 32];
            }
        }
        pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
            let mut h = fake_hash(&[password, salt]);
            for _ in 1..iterations.min(2000) {
                h = fake_hash(&[&h, password]);
            }
            h
        }
        pub fn xchacha_encrypt(
            key: &[u8; 32],
            nonce: &[u8; 24],
            aad: &[u8],
            data: &mut [u8],
        ) -> [u8; 16] {
            fake_xor(key, nonce, data);
            let h = fake_hash(&[key, nonce, aad, data]);
            let mut tag = [0u8; 16];
            tag.copy_from_slice(&h[..16]);
            tag
        }
        pub fn xchacha_decrypt(
            key: &[u8; 32],
            nonce: &[u8; 24],
            aad: &[u8],
            data: &mut [u8],
            tag: &[u8; 16],
        ) -> bool {
            let h = fake_hash(&[key, nonce, aad, data]);
            if h[..16] != *tag {
                return false;
            }
            fake_xor(key, nonce, data);
            true
        }
    }
}

pub mod browser {
    pub mod image {
        use alloc::string::String;
        use alloc::vec::Vec;
        pub struct Image {
            pub width: u32,
            pub height: u32,
            pub pixels: Vec<u32>,
        }
        pub fn decode(_data: &[u8]) -> Result<Image, String> {
            Err(String::from("stub decode"))
        }
    }
}

#[path = "../kernel/src/common/bundle2/facepin.rs"]
mod facepin;

use facepin::*;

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
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 11
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn frame_of(template: Vec<f32>, cx: f32, cy: f32) -> FrameFeatures {
    FrameFeatures {
        template,
        centroid_x: cx,
        centroid_y: cy,
        mean_luma: 100.0,
    }
}

fn main() {
    let mut rng = Rng(0xFACE_2717);
    let enrolled: Vec<f32> = (0..1024)
        .map(|i| if (i / 32 + i % 32) % 3 == 0 { 0.04 } else { -0.02 })
        .collect();
    let frame = |shift: f32, cx: f32| {
        frame_of(
            enrolled
                .iter()
                .enumerate()
                .map(|(i, v)| v + if i % 2 == 0 { shift } else { -shift })
                .collect(),
            cx,
            0.5,
        )
    };
    let px = vec![0xFF808080u32; 64 * 64];

    // Bug 1: dimension overflow / cap boundaries.
    check!(features_from_pixels(&px, 65536, 65536).is_none(), "65536x65536 none, no panic");
    check!(features_from_pixels(&px, u32::MAX, u32::MAX).is_none(), "u32::MAX dims none");
    check!(features_from_pixels(&px, u32::MAX, 16).is_none(), "u32::MAX x 16 none");
    for dim in [0u32, 1, 8, 14, 15, 16383, 16384, 16385, 32768, u32::MAX / 2, u32::MAX - 1] {
        check!(
            features_from_pixels(&px, dim, 64).is_none() || dim >= 16,
            "dim boundary no panic"
        );
    }
    for dim in [15u32, 16, 17] {
        let mut p = vec![0u32; (dim * dim) as usize];
        for y in 0..dim {
            for x in 0..dim {
                let v = (x * 255) / dim.max(1);
                p[(y * dim + x) as usize] = 0xFF000000 | (v << 16) | (v << 8) | v;
            }
        }
        check!(
            features_from_pixels(&p, dim, dim).is_some() == (dim >= 16),
            "dim 15/16/17"
        );
    }
    // Seeded random in-range dims; 2 above cap.
    for _ in 0..3 {
        let dim = 16 + rng.below(200) as u32;
        let mut p = vec![0u32; (dim * dim) as usize];
        for i in 0..p.len() {
            let v = rng.below(256) as u32;
            p[i] = 0xFF000000 | (v << 16) | (v << 8) | v;
        }
        if let Some(f) = features_from_pixels(&p, dim, dim) {
            check!(f.template.len() == 1024, "random dim template len");
            check!(
                f.centroid_x >= 0.0 && f.centroid_x <= 1.0,
                "random dim centroid in [0,1]"
            );
            check!(f.mean_luma >= 0.0 && f.mean_luma <= 255.0, "random dim mean range");
        }
    }
    for _ in 0..2 {
        let dim = 16385 + rng.below(1_000_000) as u32;
        check!(features_from_pixels(&px, dim, dim).is_none(), "above cap none");
    }

    // Bug 2: sampled mean divisor (side 17 -> 80.0).
    let mut px17 = vec![0u32; 17 * 17];
    for y in 0..17 {
        for x in 0..17 {
            let v = (x * 10) as u32;
            px17[y * 17 + x] = 0xFF000000 | (v << 16) | (v << 8) | v;
        }
    }
    let f17 = features_from_pixels(&px17, 17, 17).unwrap();
    check!((f17.mean_luma - 80.0).abs() < 0.01, "side17 mean_luma 80");

    // Bug 3: liveness empty/short templates, frame cap,
    // centroid boundaries.
    let empty = vec![
        frame_of(vec![], 0.6, 0.5),
        frame_of(vec![], 0.5, 0.5),
        frame_of(vec![], 0.4, 0.5),
    ];
    check!(!liveness(&empty, Challenge::MoveLeft).0, "empty templates denied");
    for n in [1023usize, 1024, 1025] {
        let ls: Vec<FrameFeatures> = (0..3)
            .map(|i| frame_of(vec![0.03 + i as f32 * 0.002; n], 0.56 - i as f32 * 0.06, 0.5))
            .collect();
        check!(
            liveness(&ls, Challenge::MoveLeft).0 == (n == 1024),
            "liveness template len boundary"
        );
    }
    for (n, want) in [(2usize, false), (3, true), (4, true), (63, true), (64, true), (65, false)] {
        let fs: Vec<FrameFeatures> = (0..n)
            .map(|i| {
                let shift = (i % 3) as f32 * 0.002;
                let cx = 0.56 - (i as f32) * (0.12 / (n.max(2) - 1) as f32);
                frame_of(
                    enrolled
                        .iter()
                        .enumerate()
                        .map(|(j, v)| v + if j % 2 == 0 { shift } else { -shift })
                        .collect(),
                    cx,
                    0.5,
                )
            })
            .collect();
        check!(liveness(&fs, Challenge::MoveLeft).0 == want, "liveness frame count boundary");
    }
    for cx in [-2.01f32, 2.01, f32::NAN, f32::INFINITY, f32::MAX, f32::MIN] {
        let fs = vec![frame(0.0, cx), frame(0.002, 0.5), frame(0.004, 0.44)];
        check!(!liveness(&fs, Challenge::MoveLeft).0, "bad centroid denied");
    }
    // dx threshold -0.04 boundaries.
    for (dx, want) in [(-0.039f32, false), (-0.041, true), (0.0, false), (0.12, false)] {
        let fs = vec![frame(0.0, 0.5), frame(0.002, 0.5 + dx / 2.0), frame(0.004, 0.5 + dx)];
        check!(liveness(&fs, Challenge::MoveLeft).0 == want, "dx threshold");
    }

    // Bug 4: enrol validation boundaries.
    let frames = vec![frame_of(enrolled.clone(), 0.5, 0.5)];
    fs::boot_disk::reset();
    check!(enrol("jeff", "1234", &[frame_of(vec![f32::NAN; 1024], 0.5, 0.5)]).is_err(), "NaN template err");
    check!(enrol("jeff", "1234", &[frame_of(vec![f32::INFINITY; 1024], 0.5, 0.5)]).is_err(), "inf template err");
    check!(enrol("jeff", "1234", &[frame_of(vec![1.0, 0.0], 0.5, 0.5)]).is_err(), "short template err");
    check!(enrol("jeff\nsalt=00", "1234", &frames).is_err(), "user newline err");
    check!(enrol("je=ff", "1234", &frames).is_err(), "user equals err");
    for (n, want) in [(0usize, false), (1, true), (2, true), (63, true), (64, true), (65, false)] {
        fs::boot_disk::reset();
        check!(enrol(&"u".repeat(n), "1234", &frames).is_ok() == want, "user len boundary");
    }
    for (pin, want) in [
        ("123", false),
        ("1234", true),
        ("12345", true),
        ("12345678901", true),
        ("123456789012", true),
        ("1234567890123", false),
    ] {
        fs::boot_disk::reset();
        check!(enrol("jeff", pin, &frames).is_ok() == want, "pin len boundary");
    }
    for (n, want) in [(0usize, false), (1, true), (2, true), (63, true), (64, true), (65, false)] {
        fs::boot_disk::reset();
        let fs_: Vec<FrameFeatures> = (0..n).map(|_| frame_of(enrolled.clone(), 0.5, 0.5)).collect();
        check!(enrol("jeff", "1234", &fs_).is_ok() == want, "enrol frame count boundary");
    }
    for (v, want) in [
        (-2.01f32, false),
        (-2.0, true),
        (2.0, true),
        (2.01, false),
        (f32::MAX, false),
        (f32::MIN, false),
    ] {
        fs::boot_disk::reset();
        let mut t = enrolled.clone();
        t[0] = v;
        check!(enrol("jeff", "1234", &[frame_of(t, 0.5, 0.5)]).is_ok() == want, "element boundary");
    }

    // Round-trip still works; decide core unchanged.
    fs::boot_disk::reset();
    check!(enrol("jeff", "1234", &frames).is_ok(), "enrol ok");
    check!(enrolled_user().as_deref() == Some("jeff"), "enrolled user");
    let enr = load_enrolment().unwrap();
    check!(unlock_template(&enr, "1234").map(|t| t.len()) == Some(1024), "unlock right pin");
    check!(unlock_template(&enr, "9999").is_none(), "unlock wrong pin");
    let moving = vec![frame(0.0, 0.56), frame(0.002, 0.50), frame(0.004, 0.44)];
    check!(
        decide(true, Some(&enrolled), &moving, Challenge::MoveLeft) == Decision::Unlock,
        "decide unlock"
    );
    check!(
        decide(false, Some(&enrolled), &moving, Challenge::MoveLeft)
            == Decision::Deny(String::from("PIN incorrect")),
        "decide no pin"
    );

    println!("PASS {} checks", unsafe { CHECKS });
}
