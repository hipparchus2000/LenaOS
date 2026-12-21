//! Host regression tests, Rattle round 34 bundle2-drive slice.
//!
//! Real bugs reproduced pre-fix against the pinned findings
//! (contract-stripped Rust, overflow-checks on), fixed in
//! kernel/src/common/bundle2/drive.rs and mirrored in
//! LenaOS-Rattle components/bundle2-drive:
//!  - client secret persisted in plaintext before first unlock;
//!  - api_base override redirected OAuth/bearer traffic to any
//!    endpoint (now loopback-only, refused at load/command);
//!  - resumable session URI could downgrade/redirect off-origin;
//!  - json_string/json_u64 matched keys inside string values,
//!    rejected \b/\f, split surrogate pairs, accepted 3600.5;
//!  - expires_in u64::MAX overflowed the expiry clock;
//!  - resume_offset accepted any "x-N"; parse_content_range
//!    accepted end<start, end>=total, total=0;
//!  - manifest sha256 unescaped (JSON injection), lookup
//!    accepted malformed sha/remote (path traversal);
//!  - mirrorXYZ config keys became mirrored paths; the drive
//!    config itself could be mirrored/restored over;
//!  - partial credential state (salt, no verifier) silently
//!    re-established under any passphrase;
//!  - re-setup kept the old client's refresh token/folder;
//!  - Drive query literals interpolated folder_id/remote raw.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round34_drive_host_test.rs \
//!     -o /tmp/r34drive && /tmp/r34drive
//! Boundary method (Jeff): limit-1/limit/limit+1, seeded
//! random in range, storage-type boundaries, halfway points.
extern crate alloc;
extern crate self as spin;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}

/// spin::Mutex stand-in (drive.rs `use spin::Mutex`).
pub struct Mutex<T>(std::sync::Mutex<T>);
impl<T> Mutex<T> {
    pub const fn new(v: T) -> Self {
        Self(std::sync::Mutex::new(v))
    }
    pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
        self.0.lock().unwrap()
    }
}

pub mod fs {
    pub mod boot_disk {
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        static FILES: Mutex<Option<BTreeMap<String, Vec<u8>>>> = Mutex::new(None);
        pub fn reset() {
            *FILES.lock().unwrap() = Some(BTreeMap::new());
        }
        pub fn seed(path: &str, data: &[u8]) {
            FILES
                .lock()
                .unwrap()
                .get_or_insert_with(BTreeMap::new)
                .insert(path.to_string(), data.to_vec());
        }
        pub fn snapshot(path: &str) -> Option<Vec<u8>> {
            FILES.lock().unwrap().as_ref().and_then(|m| m.get(path).cloned())
        }
        pub fn read_file(path: &str) -> Option<Vec<u8>> {
            snapshot(path)
        }
        pub fn write_file(path: &str, data: &[u8]) -> bool {
            seed(path, data);
            true
        }
        pub fn is_file(path: &str) -> bool {
            snapshot(path).is_some()
        }
    }
}

pub mod drivers {
    pub mod timer {
        use std::sync::Mutex;
        static NOW: Mutex<u64> = Mutex::new(0);
        pub fn elapsed_ms() -> u64 {
            *NOW.lock().unwrap()
        }
        pub fn set_ms(v: u64) {
            *NOW.lock().unwrap() = v;
        }
    }
}

pub mod crypto {
    pub mod sha256 {
        // Deterministic stand-in (not SHA-256): consistent
        // 32-byte digest so hex/remote-name paths exercise.
        pub fn hash(data: &[u8]) -> [u8; 32] {
            let mut h = [0u8; 32];
            for (i, &b) in data.iter().enumerate() {
                let j = i % 32;
                h[j] = h[j].wrapping_add(b).rotate_left(3) ^ (i as u8);
                h[(j + 13) % 32] ^= h[j].wrapping_mul(31);
            }
            h
        }
    }
    pub mod rng {
        use std::sync::Mutex;
        static STATE: Mutex<u64> = Mutex::new(0x9E37_79B9_7F4A_7C15);
        pub fn fill_bytes(out: &mut [u8]) {
            for slot in out.iter_mut() {
                let mut s = STATE.lock().unwrap();
                *s ^= *s << 13;
                *s ^= *s >> 7;
                *s ^= *s << 17;
                *slot = *s as u8;
            }
        }
    }
}

pub mod platform {
    pub mod vault {
        // Deterministic fake AEAD/PBKDF2: round-trips and
        // tamper rejection, NOT cryptography.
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

pub mod net {
    pub mod http {
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Method {
            Get,
            Post,
            Put,
            Patch,
            Delete,
        }
        #[derive(Debug, Clone)]
        pub struct Request {
            pub method: Method,
            pub url: String,
            pub body: Vec<u8>,
            pub top_level: bool,
            pub no_cookies: bool,
            pub headers: Vec<(String, String)>,
        }
        impl Request {
            pub fn get(url: &str) -> Result<Self, String> {
                if url.is_empty() {
                    return Err("empty url".to_string());
                }
                Ok(Self {
                    method: Method::Get,
                    url: url.to_string(),
                    body: Vec::new(),
                    top_level: true,
                    no_cookies: false,
                    headers: Vec::new(),
                })
            }
            pub fn header(&mut self, k: &str, v: &str) {
                self.headers.push((k.to_string(), v.to_string()));
            }
        }
        #[derive(Debug, Clone)]
        pub struct Response {
            pub status: u16,
            pub headers: BTreeMap<String, String>,
            pub body: Vec<u8>,
        }
        static QUEUE: Mutex<Vec<Result<Response, String>>> = Mutex::new(Vec::new());
        static REQUESTS: Mutex<Vec<Request>> = Mutex::new(Vec::new());
        pub fn reset() {
            QUEUE.lock().unwrap().clear();
            REQUESTS.lock().unwrap().clear();
        }
        pub fn queue(status: u16, headers: &[(&str, &str)], body: &[u8]) {
            QUEUE.lock().unwrap().push(Ok(Response {
                status,
                headers: headers
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                body: body.to_vec(),
            }));
        }
        pub fn requests() -> Vec<Request> {
            REQUESTS.lock().unwrap().clone()
        }
        pub fn request(req: &Request) -> Result<Response, String> {
            REQUESTS.lock().unwrap().push(req.clone());
            let mut q = QUEUE.lock().unwrap();
            if q.is_empty() {
                Err("no queued response".to_string())
            } else {
                q.remove(0)
            }
        }
    }
}

pub mod common {
    pub mod bundle2 {
        pub fn hex_encode(bytes: &[u8]) -> String {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut out = String::new();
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
            let mut out = Vec::new();
            for i in (0..b.len()).step_by(2) {
                out.push((nib(b[i])? << 4) | nib(b[i + 1])?);
            }
            Some(out)
        }
        pub fn read_kv(path: &str) -> Vec<(String, String)> {
            let mut out = Vec::new();
            if let Some(data) = crate::fs::boot_disk::read_file(path) {
                let text = String::from_utf8_lossy(&data);
                for line in text.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    if let Some((k, v)) = line.split_once('=') {
                        out.push((k.trim().to_string(), v.trim().to_string()));
                    }
                }
            }
            out
        }
        pub fn kv_get<'a>(kv: &'a [(String, String)], key: &str) -> Option<&'a str> {
            kv.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
        }
        pub fn write_kv(path: &str, kv: &[(String, String)]) -> bool {
            let mut text = String::new();
            for (k, v) in kv {
                text.push_str(&format!("{}={}\n", k, v));
            }
            crate::fs::boot_disk::write_file(path, text.as_bytes())
        }
        pub fn ensure_network() -> bool {
            true
        }
        pub mod notify {
            pub fn post(_app: &str, _title: &str, _body: &str) {}
        }
        // Absolute path: #[path] inside inline modules
        // resolves through nonexistent directories.
        #[path = "/home/hatch/workspace/lenaos-bugfix/kernel/src/common/bundle2/drive.rs"]
        pub mod drive;
    }
}

use common::bundle2::drive::*;
use common::bundle2::drive::CONFIG;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($n:expr, $c:expr) => {
        if $c {
            unsafe { PASS += 1 }
        } else {
            unsafe { FAIL += 1 }
            std::println!("FAIL {}", $n);
        }
    };
}

fn cfg() -> String {
    String::from_utf8_lossy(&fs::boot_disk::snapshot(CONFIG).unwrap_or_default()).into_owned()
}

fn main() {
    fs::boot_disk::reset();
    net::http::reset();
    drivers::timer::set_ms(0);
    init();
    check!("default off", !default_enabled() && !is_enabled());

    // Pure parsers: boundaries.
    check!("resume strict", resume_offset(Some("anything-41")).is_none()
        && resume_offset(Some("bytes=5-41")).is_none()
        && resume_offset(Some("bytes=0-0")) == Some(1));
    check!("resume max", resume_offset(Some(&format!("bytes=0-{}", usize::MAX - 1)))
        == Some(usize::MAX)
        && resume_offset(Some(&format!("bytes=0-{}", usize::MAX))).is_none());
    check!("range validated", parse_content_range(Some("bytes 9-2/0")).is_none()
        && parse_content_range(Some("bytes 0-10/10")).is_none()
        && parse_content_range(Some("bytes 0-9/10")) == Some((0, 9, 10))
        && parse_content_range(Some("bytes 0-0/1")) == Some((0, 0, 1)));
    check!("json embedded fake", json_string(
        "{\"note\":\"\\\"access_token\\\":\\\"fake\\\"\",\"access_token\":\"real\"}",
        "access_token").as_deref() == Some("real"));
    check!("json escapes", json_string("{\"x\":\"a\\bb\\fc\"}", "x").as_deref()
        == Some("a\u{8}b\u{c}c")
        && json_string("{\"x\":\"\\ud83d\\ude00\"}", "x").as_deref() == Some("\u{1f600}"));
    let sha64 = "a".repeat(64);
    let m = manifest_json(&[("/A".into(), sha64.clone(), 1, "r.lenaenc".into())]);
    check!("manifest lookup", manifest_lookup(&m, "/A") == Some((sha64, "r.lenaenc".into())));
    let inj = manifest_json(&[("/A".into(), "x\",\"remote\":\"evil".into(), 1, "r".into())]);
    check!("manifest sha injection", manifest_lookup(&inj, "/A").is_none()
        && !inj.contains("\"remote\":\"evil\""));
    for (n, ok) in [(63usize, false), (64, true), (65, false)] {
        let mm = manifest_json(&[("/A".into(), "a".repeat(n), 1, "r.lenaenc".into())]);
        check!(&format!("sha len {}", n), manifest_lookup(&mm, "/A").is_some() == ok);
    }
    // Seeded random in range.
    let mut seed = 0x1234_5678u64;
    let mut ok = true;
    for _ in 0..12 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let n = (seed % 500_000) as usize;
        ok &= resume_offset(Some(&format!("bytes=0-{}", n))) == Some(n + 1);
        ok &= parse_content_range(Some(&format!("bytes {}-{}/{}", n, n + 1, n + 2)))
            == Some((n, n + 1, n + 2));
    }
    check!("seeded random", ok);

    // Blob round-trip / tamper.
    let key = derive_key("correct horse", &[9u8; 16]);
    let blob = encrypt_blob_with_nonce(&key, &[3u8; 24], b"/NOTES.TXT", b"secret notes");
    check!("blob roundtrip", decrypt_blob(&key, b"/NOTES.TXT", &blob).as_deref()
        == Some(b"secret notes".as_slice()));
    let mut tampered = blob.clone();
    tampered[45] ^= 1;
    check!("blob tamper", decrypt_blob(&key, b"/NOTES.TXT", &tampered).is_none());

    // Setup: secret never plaintext; apibase loopback only.
    handle_command("on");
    handle_command("setup client123 secret456");
    check!("secret not plaintext", !cfg().contains("secret456"));
    handle_command("apibase https://evil.example");
    check!("apibase evil refused", !cfg().contains("evil.example"));
    handle_command("apibase http://localhost:9000");
    check!("apibase loopback ok", cfg().contains("api_base=http://localhost:9000"));
    handle_command("apibase default");
    check!("apibase reset", !cfg().contains("api_base="));

    // Config-load sanitisation + config-path refusal.
    fs::boot_disk::seed(CONFIG, b"enabled=1\napi_base=https://evil.example\nfolder_id=bad'id\nmirrorXYZ=/SNEAKY.TXT\nmirror0=/DRIVE.TXT\nmirror1=/OK.TXT\n");
    init();
    check!("load sanitised", status_line().contains("files=1")
        && status_line().contains("folder=unset"));
    handle_command("add /./drive.txt");
    handle_command("restore /X/../DRIVE.TXT");
    check!("config path refused", status_line().contains("files=1")
        && net::http::requests().is_empty());

    // Partial credential state refuses re-establishment.
    fs::boot_disk::seed(CONFIG, b"enabled=1\nsalt=00112233445566778899aabbccddeeff\nrefresh_token=0011\n");
    init();
    handle_command("unlock anypass");
    check!("partial unlock refused", status_line().contains("unlocked=false"));

    // Auth flow, hostile expires_in, off-origin session,
    // 308 resume, re-setup invalidation.
    fs::boot_disk::reset();
    net::http::reset();
    init();
    handle_command("on");
    handle_command("setup client123 secret456");
    net::http::queue(200, &[], br#"{"device_code":"dc1","user_code":"UC-1","verification_url":"https://www.google.com/device"}"#);
    handle_command("auth passphrase1");
    net::http::queue(200, &[], br#"{"refresh_token":"rt1","access_token":"at1","expires_in":18446744073709551615}"#);
    handle_command("authpoll");
    check!("configured, expiry capped", status_line().contains("configured=true"));
    fs::boot_disk::seed("/NOTES.TXT", b"hello mirror");
    handle_command("add /NOTES.TXT");
    net::http::queue(200, &[], br#"{"files":[{"id":"folder1"}]}"#);
    net::http::queue(200, &[], br#"{"files":[]}"#);
    net::http::queue(200, &[("location", "https://evil.example/session")], b"{}");
    handle_command("sync");
    check!("off-origin session refused",
        !net::http::requests().iter().any(|r| r.url.contains("evil.example")));
    net::http::queue(200, &[], br#"{"files":[]}"#);
    net::http::queue(200, &[("location", "https://www.googleapis.com/upload/drive/v3/files?upload_id=s1")], b"{}");
    net::http::queue(308, &[("range", "bytes=0-3")], b"");
    net::http::queue(201, &[], br#"{"id":"file1"}"#);
    net::http::queue(200, &[], br#"{"files":[]}"#);
    net::http::queue(200, &[("location", "https://www.googleapis.com/upload/drive/v3/files?upload_id=s2")], b"{}");
    net::http::queue(201, &[], br#"{"id":"manifest1"}"#);
    net::http::queue(404, &[], b"{}");
    handle_command("sync");
    let reqs = net::http::requests();
    let puts: Vec<_> = reqs.iter().filter(|r| r.url.contains("upload_id=s1")).collect();
    check!("308 resume offset", puts.len() == 2
        && puts[1].headers.iter().any(|(k, v)| k == "Content-Range" && v.starts_with("bytes 4-")));
    handle_command("setup otherclient othersecret");
    check!("re-setup invalidates", status_line().contains("configured=false")
        && !cfg().contains("othersecret"));

    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 {
        std::process::exit(1);
    }
}
