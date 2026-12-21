//! Host regression tests for the Rattle round 32
//! bundle2-selftest bug merge-backs. Real bugs reproduced
//! pre-fix via toggleable stubs (run against the pre-fix
//! selftest.rs: policy-broken deleted the seeded
//! /users.txt, short handshake response and None
//! keysym/sign/identity panicked):
//!   - policy live leg attempted a real delete of
//!     /users.txt as User: a broken write policy would
//!     have destroyed the user config the test exists to
//!     protect. Now sacrificial probe writes, cleaned up
//!     as System if they unexpectedly succeed;
//!   - WireGuard initiator leg sliced resp[12..44] /
//!     resp[44..60] before checking resp.len() == 92: a
//!     short/malformed response panicked the guest
//!     instead of reporting FAIL;
//!   - vnc keysym / ECDSA sign / TLS identity unwraps:
//!     None panicked instead of reporting FAIL;
//!   - Tally pass/fail += 1 overflow at u32::MAX
//!     (prover goal; saturating_add now, not reachable
//!     via run()'s 61 checks in a test);
//!   - dead trailing format!("") + format import removed.
//! Pinned, not changed: run() returns () (pass/fail only
//! as printed lines, shell dispatch ignores a result).
//!
//! Real kernel module included with host stubs for its
//! edges (in-memory FS with a breakable write policy,
//! sibling bundle2 defaults, deterministic fake crypto --
//! NOT cryptography; the Rattle differential checks the
//! real SHA-256/BLAKE2s boundary vectors). Sibling legs
//! FAIL against the default stubs by design; these tests
//! assert run() completes and leaves no damage behind.
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/rattle_round32_selftest_host_test.rs \
//!     -o /tmp/r32_selftest && /tmp/r32_selftest
extern crate alloc;

use std::sync::atomic::{AtomicBool, Ordering};

pub static POLICY_BROKEN: AtomicBool = AtomicBool::new(false);
pub static SHORT_RESP: AtomicBool = AtomicBool::new(false);
pub static KEYSYM_NONE: AtomicBool = AtomicBool::new(false);
pub static SIGN_NONE: AtomicBool = AtomicBool::new(false);
pub static IDENTITY_NONE: AtomicBool = AtomicBool::new(false);

#[macro_export]
macro_rules! println {
    // Swallow the selftest's PASS/FAIL lines; the harness
    // prints its own verdicts with std::println!.
    ($($t:tt)*) => {{}};
}

pub mod fs {
    pub mod boot_disk {
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum WriteCaller { System, User, App }
        pub struct CallerGuard(WriteCaller);
        impl Drop for CallerGuard {
            fn drop(&mut self) { *CALLER.lock().unwrap() = self.0; }
        }
        static FILES: Mutex<Option<BTreeMap<String, Vec<u8>>>> = Mutex::new(None);
        static CALLER: Mutex<WriteCaller> = Mutex::new(WriteCaller::System);
        pub fn reset() {
            *FILES.lock().unwrap() = Some(BTreeMap::new());
            *CALLER.lock().unwrap() = WriteCaller::System;
        }
        pub fn seed(path: &str, data: &[u8]) {
            FILES.lock().unwrap().get_or_insert_with(BTreeMap::new)
                .insert(path.to_string(), data.to_vec());
        }
        pub fn snapshot(path: &str) -> Option<Vec<u8>> {
            FILES.lock().unwrap().as_ref().and_then(|m| m.get(path).cloned())
        }
        pub fn as_caller(c: WriteCaller) -> CallerGuard {
            CallerGuard(std::mem::replace(&mut *CALLER.lock().unwrap(), c))
        }
        pub fn is_system_path(path: &str) -> bool {
            let p = path.replace('\\', "/").to_ascii_lowercase();
            p == "/users.txt" || p == "/settings.cfg" || p == "/bundle2.txt"
                || p.starts_with("/efi/") || p.starts_with("/system/")
                || p.starts_with("/apps/added/") || p.starts_with("/store/")
                || p.starts_with("/linux/etc/")
                || (p.ends_with(".gguf") && !p.contains("/home/"))
        }
        pub fn write_allowed_for(caller: WriteCaller, path: &str) -> bool {
            if crate::POLICY_BROKEN.load(std::sync::atomic::Ordering::SeqCst) {
                return true; // the failure mode under test
            }
            match caller {
                WriteCaller::System => true,
                WriteCaller::User => !is_system_path(path),
                WriteCaller::App => path == "/WEBSTOR.TXT",
            }
        }
        fn allowed(path: &str) -> bool {
            write_allowed_for(*CALLER.lock().unwrap(), path)
        }
        pub fn write_file(path: &str, data: &[u8]) -> bool {
            if !allowed(path) { return false; }
            seed(path, data); true
        }
        pub fn delete_file(path: &str) -> bool {
            if !allowed(path) { return false; }
            FILES.lock().unwrap().get_or_insert_with(BTreeMap::new)
                .remove(path).is_some()
        }
    }
}

pub mod crypto {
    pub(crate) fn fake_hash(parts: &[&[u8]]) -> [u8; 32] {
        let mut h = [0u8; 32];
        for (pi, part) in parts.iter().enumerate() {
            for (i, &b) in part.iter().enumerate() {
                let j = (i + pi * 7) % 32;
                h[j] = h[j].wrapping_add(b).rotate_left(3) ^ (i as u8);
                h[(j + 13) % 32] ^= h[j].wrapping_mul(31);
            }
        }
        h
    }
    pub mod sha256 {
        pub fn hash(data: &[u8]) -> [u8; 32] { super::fake_hash(&[data]) }
        pub fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
            super::fake_hash(&[key, msg])
        }
    }
    pub mod blake2s {
        pub fn hash(data: &[u8]) -> [u8; 32] { super::fake_hash(&[data]) }
        pub fn hash_parts(parts: &[&[u8]]) -> [u8; 32] {
            super::fake_hash(parts)
        }
    }
    pub mod rng {
        use std::sync::Mutex;
        static STATE: Mutex<u64> = Mutex::new(0x9E37_79B9_7F4A_7C15);
        pub fn fill_bytes(out: &mut [u8]) {
            for chunk in out.chunks_mut(8) {
                let mut s = STATE.lock().unwrap();
                *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17;
                chunk.copy_from_slice(&s.to_le_bytes()[..chunk.len()]);
            }
        }
    }
    pub mod x25519 {
        pub fn generate_keypair() -> ([u8; 32], [u8; 32]) {
            let mut priv_key = [0u8; 32];
            super::rng::fill_bytes(&mut priv_key);
            (priv_key, priv_key)
        }
        pub fn shared_secret(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
            if a <= b { super::fake_hash(&[a, b]) } else { super::fake_hash(&[b, a]) }
        }
        pub fn shared_secret_checked(a: &[u8; 32], b: &[u8; 32])
            -> Option<[u8; 32]> {
            if *b == [0u8; 32] { None } else { Some(shared_secret(a, b)) }
        }
    }
    pub mod chacha20 {
        pub struct ChaCha20Poly1305;
        impl ChaCha20Poly1305 {
            pub fn encrypt_in_place(_k: &[u8; 32], _n: &[u8; 12], _a: &[u8],
                                    _d: &mut [u8]) -> [u8; 16] { [0u8; 16] }
            pub fn decrypt_in_place(_k: &[u8; 32], _n: &[u8; 12], _a: &[u8],
                                    _d: &mut [u8], _t: &[u8; 16]) -> bool { false }
        }
    }
    pub mod ecdsa {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Curve { P256 }
        pub fn generate_keypair_p256() -> ([u8; 32], [u8; 32], [u8; 32]) {
            let mut priv_key = [0u8; 32];
            super::rng::fill_bytes(&mut priv_key);
            (priv_key, priv_key, super::fake_hash(&[&priv_key]))
        }
        pub fn sign_p256(priv_key: &[u8; 32], digest: &[u8; 32])
            -> Option<([u8; 32], [u8; 32])> {
            if crate::SIGN_NONE.load(std::sync::atomic::Ordering::SeqCst) {
                return None;
            }
            Some((super::fake_hash(&[priv_key, digest]),
                  super::fake_hash(&[digest, priv_key])))
        }
        pub fn verify(_c: Curve, qx: &[u8; 32], _qy: &[u8; 32],
                      digest: &[u8; 32], r: &[u8; 32], s: &[u8; 32]) -> bool {
            *r == super::fake_hash(&[qx, digest])
                && *s == super::fake_hash(&[digest, qx])
        }
    }
}

pub mod drivers {
    pub mod input {
        pub const MOD_CTRL: u8 = 2;
        pub const KEY_UP: u8 = 0xE4;
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum EventType { KeyPress, KeyRelease }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct InputEvent {
            pub event_type: EventType, pub keycode: u16, pub ascii: u8,
            pub unicode: u32, pub x: i32, pub y: i32, pub button: u8,
            pub scroll: i32, pub modifiers: u8,
        }
    }
}

pub mod tls {
    pub mod server {
        #[derive(Debug, Clone)]
        pub struct ServerIdentity {
            pub cert_der: Vec<u8>, pub private_key: [u8; 32],
            pub spki_pin: String,
        }
        pub fn identity_from_private_key(key: &[u8; 32])
            -> Option<ServerIdentity> {
            if crate::IDENTITY_NONE.load(std::sync::atomic::Ordering::SeqCst) {
                return None;
            }
            Some(ServerIdentity {
                cert_der: crate::crypto::fake_hash(&[key, b"cert"]).to_vec(),
                private_key: *key, spki_pin: String::new(),
            })
        }
        pub fn generate_identity() -> ServerIdentity {
            ServerIdentity { cert_der: vec![1, 2, 3], private_key: [0u8; 32],
                             spki_pin: String::new() }
        }
        pub fn fingerprint(cert_der: &[u8]) -> String {
            let h = crate::crypto::fake_hash(&[cert_der]);
            h.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>().join(":")
        }
        pub struct TlsServerSession { established: bool, alert: Vec<u8> }
        impl TlsServerSession {
            pub fn new(_id: &ServerIdentity) -> Self {
                Self { established: false, alert: Vec::new() }
            }
            pub fn feed(&mut self, raw: &[u8])
                -> Result<(Vec<u8>, Vec<u8>), String> {
                let frag = ((raw.get(3).copied().unwrap_or(0) as usize) << 8)
                    | raw.get(4).copied().unwrap_or(0) as usize;
                let version = ((raw.get(9).copied().unwrap_or(0) as u16) << 8)
                    | raw.get(10).copied().unwrap_or(0) as u16;
                if raw.len() < 5 || frag > 16384
                    || (raw.first() == Some(&22) && version != 0x0303) {
                    self.alert = vec![21, 3, 3, 0, 2, 2, 40];
                    return Err("rejected".to_string());
                }
                self.established = true;
                Ok((Vec::new(), Vec::new()))
            }
            pub fn take_pending_alert(&mut self) -> Vec<u8> {
                std::mem::replace(&mut self.alert, Vec::new())
            }
            pub fn encrypt_app(&mut self, p: &[u8]) -> Vec<u8> {
                if self.established { p.to_vec() } else { Vec::new() }
            }
        }
    }
}

pub mod bundle2 {
    pub fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }
    pub mod notify {
        pub fn verify_inbound(_t: &[u8; 16], _l: u64, _c: u64, _h: &str,
                              _a: &str, _ti: &str, _b: &str)
            -> Result<(), &'static str> { Err("stub") }
    }
    pub mod wallpaper {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum IconTheme { Coastal, DarkGlass, WarmPaper }
        impl IconTheme { pub fn next(self) -> IconTheme { self } }
        pub fn preset_pixel(_n: &str, _x: f32, _y: f32) -> u32 { 0 }
        pub fn scale_cover(_s: &[u32], _a: u32, _b: u32, _c: u32, _d: u32)
            -> Vec<u32> { Vec::new() }
    }
    pub mod facepin {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Challenge { MoveLeft, MoveRight, Centre }
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum Decision { Unlock, Deny(String) }
        #[derive(Debug, Clone)]
        pub struct FrameFeatures {
            pub template: Vec<f32>, pub centroid_x: f32,
            pub centroid_y: f32, pub mean_luma: f32,
        }
        pub fn decide(_p: bool, _t: Option<&[f32]>, _f: &[FrameFeatures],
                      _c: Challenge) -> Decision {
            Decision::Deny("stub".to_string())
        }
    }
    pub mod music {
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum VoiceCommand {
            PlayArtist(String), PlayAlbum(String), PlaySong(String),
            PlayPlaylist(String), PlaySongBy(String, String), Next,
            Shuffle(bool), Unknown(String),
        }
        pub fn parse_id3(_d: &[u8]) -> (String, String, String, u32) {
            (String::new(), String::new(), String::new(), 0)
        }
        pub fn parse_m3u(_t: &str) -> Vec<String> { Vec::new() }
        pub fn parse_voice(t: &str) -> VoiceCommand {
            VoiceCommand::Unknown(t.to_string())
        }
        pub fn match_score(_q: &str, _v: &str) -> u32 { 0 }
    }
    pub mod podcast {
        #[derive(Debug, Clone)]
        pub struct Episode {
            pub title: String, pub guid: String, pub url: String,
            pub duration: String, pub published: String,
        }
        #[derive(Debug, Clone)]
        pub struct Feed {
            pub url: String, pub title: String, pub episodes: Vec<Episode>,
        }
        pub fn parse_feed(_x: &str) -> Feed {
            Feed { url: String::new(), title: String::new(), episodes: Vec::new() }
        }
        pub fn parse_opml(_x: &str) -> Vec<String> { Vec::new() }
        pub fn make_opml(_f: &[Feed]) -> String { String::new() }
    }
    pub mod smb {
        #[derive(Debug, Clone)]
        pub struct ConnState {
            pub buf: Vec<u8>, pub session_id: u64, pub tree_id: u32,
            pub dialect: u16, pub session_stage: u8,
        }
        pub fn resolve_path(_r: &str, _p: &str) -> Option<String> { None }
        pub fn test_conn() -> ConnState {
            ConnState { buf: Vec::new(), session_id: 0, tree_id: 0,
                        dialect: 0, session_stage: 0 }
        }
        pub fn process_message(_c: &mut ConnState, _m: &[u8]) -> Vec<u8> {
            vec![0u8; 72]
        }
    }
    pub mod drive {
        pub fn default_enabled() -> bool { true }
        pub fn derive_key(_p: &str, _s: &[u8; 16]) -> [u8; 32] { [0u8; 32] }
        pub fn encrypt_blob_with_nonce(_k: &[u8; 32], _n: &[u8; 24],
                                       _a: &[u8], p: &[u8]) -> Vec<u8> {
            p.to_vec()
        }
        pub fn decrypt_blob(_k: &[u8; 32], _a: &[u8], _b: &[u8])
            -> Option<Vec<u8>> { None }
        pub fn manifest_json(_e: &[(String, String, usize, String)])
            -> String { String::new() }
        pub fn resume_offset(_r: Option<&str>) -> Option<usize> { None }
        pub fn parse_content_range(_v: Option<&str>)
            -> Option<(usize, usize, usize)> { None }
        pub fn manifest_lookup(_m: &str, _p: &str)
            -> Option<(String, String)> { None }
        pub fn json_string(_j: &str, _f: &str) -> Option<String> { None }
    }
    pub mod wireguard {
        #[derive(Debug, Clone)]
        pub struct SessionKeys {
            pub peer_index: u32, pub local_index: u32,
            pub send_key: [u8; 32], pub recv_key: [u8; 32],
        }
        pub fn replay_check(_m: &mut u64, _w: &mut [u64; 32], _c: u64,
                            _s: bool) -> bool { false }
        pub fn transport_encrypt(_k: &[u8; 32], _r: u32, _c: u64,
                                 inner: &[u8]) -> Vec<u8> { inner.to_vec() }
        pub fn transport_decrypt(_k: &[u8; 32], _m: &[u8])
            -> Option<(u32, u64, Vec<u8>)> { None }
        pub fn handshake_respond(_a: &[u8; 32], _b: &[u8; 32],
                                 _c: &[u8; 32], _d: &[u8; 32],
                                 _t: &mut [u8; 12], _m: &[u8])
            -> Option<(Vec<u8>, SessionKeys)> {
            if crate::SHORT_RESP.load(std::sync::atomic::Ordering::SeqCst) {
                // Malformed short response: pre-fix selftest
                // panicked slicing resp[12..44].
                return Some((vec![0u8; 10], SessionKeys {
                    peer_index: 0, local_index: 0,
                    send_key: [0u8; 32], recv_key: [0u8; 32],
                }));
            }
            None
        }
    }
    pub mod touch {
        #[derive(Debug, Clone, Copy)]
        pub struct Field {
            pub bit_offset: usize, pub bit_size: usize, pub logical_max: i32,
        }
        #[derive(Debug, Clone, Copy)]
        pub struct TouchLayout {
            pub report_id: u8, pub tip: Field, pub x: Field, pub y: Field,
        }
        #[derive(Debug, Clone, Copy)]
        pub struct Calibration {
            pub swap_xy: bool, pub invert_x: bool, pub invert_y: bool,
            pub margin_x: f32, pub margin_y: f32,
        }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Gesture {
            None, Down(i32, i32), Drag(i32, i32), Tap(i32, i32),
            LongPress(i32, i32), Swipe(i32, i32, i32), Up,
        }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum OskKey { Char(char), Backspace, Enter, Space, Shift, Symbols, Hide }
        pub struct GestureTracker;
        impl GestureTracker {
            pub fn new() -> Self { Self }
            pub fn feed(&mut self, _d: bool, _x: i32, _y: i32, _n: u64)
                -> Gesture { Gesture::None }
        }
        pub fn parse_report_descriptor(_d: &[u8]) -> Option<TouchLayout> {
            Some(TouchLayout {
                report_id: 0,
                tip: Field { bit_offset: 0, bit_size: 1, logical_max: 1 },
                x: Field { bit_offset: 0, bit_size: 16, logical_max: 0 },
                y: Field { bit_offset: 0, bit_size: 16, logical_max: 0 },
            })
        }
        pub fn decode_report(_l: &TouchLayout, _r: &[u8])
            -> Option<(bool, u32, u32)> { None }
        pub fn map_point(_c: &Calibration, _x: u32, _y: u32, _xm: u32,
                         _ym: u32, _w: i32, _h: i32) -> (i32, i32) { (0, 0) }
        pub fn osk_rect(_w: i32, _h: i32) -> (i32, i32, i32, i32) {
            (0, 0, 0, 0)
        }
        pub fn osk_hit(_w: i32, _h: i32, _x: i32, _y: i32, _s: bool,
                       _y2: bool) -> Option<OskKey> { None }
    }
    pub mod vnc {
        #[derive(Debug, Clone, Copy)]
        pub struct PixelFormat {
            pub bpp: u8, pub depth: u8, pub big_endian: bool,
            pub true_colour: bool, pub red_max: u16, pub green_max: u16,
            pub blue_max: u16, pub red_shift: u8, pub green_shift: u8,
            pub blue_shift: u8,
        }
        pub fn server_format() -> PixelFormat {
            PixelFormat { bpp: 32, depth: 24, big_endian: false,
                          true_colour: true, red_max: 255, green_max: 255,
                          blue_max: 255, red_shift: 16, green_shift: 8,
                          blue_shift: 0 }
        }
        pub fn des_encrypt_block(_k: &[u8; 8], _b: &[u8; 8]) -> [u8; 8] {
            [0u8; 8]
        }
        pub fn vnc_key(_p: &[u8]) -> [u8; 8] { [0u8; 8] }
        pub fn keysym_to_event(_k: u32, _d: bool, _m: u8)
            -> Option<crate::drivers::input::InputEvent> {
            if crate::KEYSYM_NONE.load(std::sync::atomic::Ordering::SeqCst) {
                return None;
            }
            Some(crate::drivers::input::InputEvent {
                event_type: crate::drivers::input::EventType::KeyPress,
                keycode: 0, ascii: 0, unicode: 0, x: 0, y: 0,
                button: 0, scroll: 0, modifiers: 0,
            })
        }
        pub fn convert_pixels(_p: &[u32], _f: &PixelFormat, _o: &mut Vec<u8>) {}
        pub fn changed_tiles(_a: &[u32], _b: &[u32], _w: u32, _h: u32,
                             _r: (u32, u32, u32, u32))
            -> Vec<(u32, u32, u32, u32)> { Vec::new() }
    }
}
pub use bundle2::{drive, facepin, hex_encode, music, notify, podcast,
                  smb, touch, vnc, wallpaper, wireguard};
#[path = "../kernel/src/common/bundle2/selftest.rs"]
pub mod selftest;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($n:expr, $c:expr) => {
        if $c { unsafe { PASS += 1 } }
        else { unsafe { FAIL += 1 } std::println!("FAIL {}", $n); }
    };
}

fn reset_toggles() {
    for t in [&POLICY_BROKEN, &SHORT_RESP, &KEYSYM_NONE, &SIGN_NONE,
              &IDENTITY_NONE] {
        t.store(false, Ordering::SeqCst);
    }
    fs::boot_disk::reset();
    fs::boot_disk::seed("/users.txt", b"jeff:hash\n");
}

fn main() {
    // Normal run: completes, config intact, no probes left.
    reset_toggles();
    selftest::run();
    check!("normal run users intact",
        fs::boot_disk::snapshot("/users.txt").as_deref()
            == Some(b"jeff:hash\n".as_slice()));
    check!("normal run no probes left",
        fs::boot_disk::snapshot("/system/selftest-probe.txt").is_none()
        && fs::boot_disk::snapshot("/home/user/app.txt").is_none());

    // Broken write policy: the failure mode the policy leg
    // tests. Pre-fix this deleted /users.txt; now the probe
    // writes succeed, are cleaned up, config survives.
    reset_toggles();
    POLICY_BROKEN.store(true, Ordering::SeqCst);
    selftest::run();
    check!("broken policy users intact",
        fs::boot_disk::snapshot("/users.txt").as_deref()
            == Some(b"jeff:hash\n".as_slice()));
    check!("broken policy probes cleaned",
        fs::boot_disk::snapshot("/system/selftest-probe.txt").is_none()
        && fs::boot_disk::snapshot("/home/user/app.txt").is_none());

    // Malformed sibling results: FAIL legs, not panics.
    for (name, toggle) in [("short handshake resp", &SHORT_RESP),
                           ("keysym None", &KEYSYM_NONE),
                           ("sign None", &SIGN_NONE),
                           ("identity None", &IDENTITY_NONE)] {
        reset_toggles();
        toggle.store(true, Ordering::SeqCst);
        selftest::run();
        check!(&format!("{} run completes", name),
            fs::boot_disk::snapshot("/users.txt").is_some());
    }

    // All failure modes at once + repeatability.
    reset_toggles();
    for t in [&POLICY_BROKEN, &SHORT_RESP, &KEYSYM_NONE, &SIGN_NONE,
              &IDENTITY_NONE] {
        t.store(true, Ordering::SeqCst);
    }
    selftest::run();
    selftest::run();
    check!("all-broken twice users intact",
        fs::boot_disk::snapshot("/users.txt").is_some()
        && fs::boot_disk::snapshot("/system/selftest-probe.txt").is_none());

    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 { std::process::exit(1); }
}
