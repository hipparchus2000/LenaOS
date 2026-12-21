//! Host regression tests, Rattle round 31 tls-server slice.
//!
//! tls-server proved on the VM (//tls-server/proved:tls_server,
//! attempt 10; baseline 1 specs error, then 22 -> 6 -> 3 -> 2
//! -> 1 -> 0 goals). The Rattle component was re-translated
//! from the current kernel server.rs, which already contained
//! the crypto-batch-2 fixes for the first translation's
//! findings (KeyUpdate answered/validated, encrypt_app
//! phase-guarded, fatal alerts, strict ClientHello, RFC
//! record limits, checked X25519) -- verified in LenaOS
//! before merging, no LenaOS behaviour change needed there.
//! Round-31 LenaOS changes are proof-shape/guard mirrors:
//! counted base64/fingerprint/encrypt/parse loops, masked
//! length casts, inlined bounds checks, rposition padding
//! scan, transcript/certificate length guards. The full
//! protocol differential (71 checks, test-side TLS 1.3
//! client) lives in LenaOS-Rattle
//! components/tls-server/tests/differential.rs; this host
//! test pins the LenaOS side directly.
//!
//! Jeff boundary method: limit-1/limit/limit+1, seeded-random
//! in range, type extremes. Run:
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round31_tlsserver_host_test.rs -o /tmp/r31tls
//!   /tmp/r31tls
extern crate alloc;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}

// Crypto sources declared at crate root (path traversal
// through inline-module directories does not resolve), then
// re-exported under crypto:: as the kernel tree has them.
#[path = "../kernel/src/common/crypto/bignum.rs"]
pub mod bignum;
#[path = "../kernel/src/common/crypto/sha256/mod.rs"]
pub mod sha256;
#[path = "../kernel/src/common/crypto/hkdf/mod.rs"]
pub mod hkdf;
#[path = "../kernel/src/common/crypto/chacha20/mod.rs"]
pub mod chacha20;
#[path = "../kernel/src/common/crypto/ecdsa.rs"]
pub mod ecdsa;
#[path = "../kernel/src/common/crypto/x25519/mod.rs"]
pub mod x25519;
#[path = "../kernel/src/common/tls/server.rs"]
pub mod tls_server;

pub mod crypto {
    pub use crate::{bignum, chacha20, ecdsa, hkdf, sha256, x25519};
    // Deterministic rng double: wiring only, not entropy
    // (the kernel rng needs spin + timer drivers).
    pub mod rng {
        use core::sync::atomic::{AtomicU64, Ordering};
        static S: AtomicU64 = AtomicU64::new(0x1234_5678_9abc_def0);
        pub fn fill_bytes(buf: &mut [u8]) {
            for x in buf.iter_mut() {
                let mut v = S.load(Ordering::SeqCst);
                v ^= v << 13;
                v ^= v >> 7;
                v ^= v << 17;
                S.store(v, Ordering::SeqCst);
                *x = (v >> 32) as u8;
            }
        }
    }
    pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut result = 0u8;
        for i in 0..a.len() {
            result |= a[i] ^ b[i];
        }
        result == 0
    }
}

// Parent-module items server.rs imports from super:: (copied
// from kernel/src/common/tls/mod.rs; that file is the
// tls-client component and is not touched by this slice).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentType {
    ChangeCipherSpec = 20,
    Alert = 21,
    Handshake = 22,
    ApplicationData = 23,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsError {
    Success = 0,
    InvalidMessage = 1,
    UnsupportedCipherSuite = 2,
    DecryptError = 3,
    BadRecordMac = 4,
    HandshakeFailure = 5,
    CertificateError = 6,
    AlertReceived = 7,
    IoError = 8,
    Timeout = 9,
    UnsupportedVersion = 10,
    BadFinished = 11,
    UnsupportedSignatureScheme = 12,
    HelloRetryRequest = 13,
    RecordOverflow = 14,
    IllegalParameter = 15,
    Unknown = 255,
}
pub const MAX_PLAINTEXT_RECORD_LEN: usize = 16384;
pub const MAX_CIPHERTEXT_RECORD_LEN: usize = 16384 + 256;
pub const MAX_HANDSHAKE_MSG_LEN: usize = 128 * 1024;
pub fn alert_description(error: TlsError) -> u8 {
    match error {
        TlsError::BadRecordMac | TlsError::DecryptError => 20,
        TlsError::RecordOverflow => 22,
        TlsError::HandshakeFailure => 40,
        TlsError::CertificateError => 42,
        TlsError::IllegalParameter | TlsError::UnsupportedCipherSuite
        | TlsError::UnsupportedSignatureScheme => 47,
        TlsError::InvalidMessage => 50,
        TlsError::BadFinished => 51,
        TlsError::UnsupportedVersion => 70,
        _ => 80,
    }
}
pub fn u24_len(len: usize) -> [u8; 3] {
    [((len >> 16) & 0xff) as u8, ((len >> 8) & 0xff) as u8, (len & 0xff) as u8]
}
pub fn record_header(ct: ContentType, len: u16) -> [u8; 5] {
    [ct as u8, 0x03, 0x03, (len >> 8) as u8, (len & 0xff) as u8]
}
pub mod tls {
    pub use crate::tls_server as server;
    pub use crate::{alert_description, record_header, u24_len, ContentType, TlsError, MAX_CIPHERTEXT_RECORD_LEN, MAX_HANDSHAKE_MSG_LEN, MAX_PLAINTEXT_RECORD_LEN};
}

pub use crypto::rng;
use tls::server::*;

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

fn identity() -> ServerIdentity {
let mut k = [0u8; 32];
k[31] = 1;
identity_from_private_key(&k).expect("scalar 1 valid")
}
fn record(ct: u8, version: [u8; 2], fragment: &[u8]) -> Vec<u8> {
let mut out = vec![ct, version[0], version[1]];
out.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
out.extend_from_slice(fragment);
out
}
fn ext(t: u16, data: &[u8]) -> Vec<u8> {
let mut out = t.to_be_bytes().to_vec();
out.extend_from_slice(&(data.len() as u16).to_be_bytes());
out.extend_from_slice(data);
out
}
/// Minimal valid ClientHello body; knobs for boundary tests.
fn hello_body(session_id_len: usize, suites: &[u8], compression: &[u8]) -> Vec<u8> {
let mut client_private = [0x11u8; 32];
let client_public = crypto::x25519::public_key_from_private(&mut client_private);
let mut body = 0x0303u16.to_be_bytes().to_vec();
body.extend_from_slice(&[0x42u8; 32]);
body.push(session_id_len as u8);
body.extend_from_slice(&vec![0xABu8; session_id_len]);
body.extend_from_slice(&(suites.len() as u16).to_be_bytes());
body.extend_from_slice(suites);
body.push(compression.len() as u8);
body.extend_from_slice(compression);
let mut exts = Vec::new();
exts.extend_from_slice(&ext(0x002B, &[2, 0x03, 0x04]));
exts.extend_from_slice(&ext(0x000A, &[0, 2, 0x00, 0x1D]));
let mut share = 36u16.to_be_bytes().to_vec();
share.extend_from_slice(&0x001Du16.to_be_bytes());
share.extend_from_slice(&32u16.to_be_bytes());
share.extend_from_slice(&client_public);
exts.extend_from_slice(&ext(0x0033, &share));
exts.extend_from_slice(&ext(0x000D, &[0, 2, 0x04, 0x03]));
body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
body.extend_from_slice(&exts);
body
}
fn hello_record(body: &[u8]) -> Vec<u8> {
let mut msg = vec![1u8, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
msg.extend_from_slice(body);
record(22, [3, 1], &msg)
}

fn main() {
// Certificate identity pins (OpenSSL-verified 20 Dec).
let id = identity();
check!("cert pins", id.cert_der.len() == 363
    && id.spki_pin == "XNJS+wzokyQ2+vjM0QQJgbie5K1rn+niorfnGqyyfNM="
    && fingerprint(&id.cert_der)
        == "7C:37:48:AD:85:1C:11:38:13:F5:28:D8:F2:4F:CA:14:7E:FE:93:C3:C0:84:B5:F6:E1:3A:D2:53:18:64:91:09");
check!("fingerprint shape", fingerprint(&[]).len() == 95
    && fingerprint(&[0u8; 100000]).len() == 95);
check!("invalid scalars", identity_from_private_key(&[0u8; 32]).is_none()
    && identity_from_private_key(&[0xFFu8; 32]).is_none());

// Phase guards: encrypt_app / key_update before handshake.
let mut s = TlsServerSession::new(&id);
check!("encrypt_app phase guard", s.encrypt_app(b"x").is_empty() && !s.is_closed());
check!("key_update phase guard", s.key_update(true).is_empty() && !s.is_closed());
check!("close_notify pre-established", s.close_notify().is_empty() && s.is_closed());
check!("feed after close", s.feed(b"x").unwrap_err() == TlsError::IoError);

// Record limits: 16384/16640 wait, +1 and u16::MAX overflow.
for (ct, len, ok) in [(22u8, 16384u16, true), (22, 16385, false),
                      (23, 16640, true), (23, 16641, false),
                      (22, 65535, false), (23, 65535, false)] {
    let mut s = TlsServerSession::new(&id);
    let mut hdr = vec![ct, 3, 3];
    hdr.extend_from_slice(&len.to_be_bytes());
    if ok {
        check!("record limit waits", s.feed(&hdr).unwrap().0.is_empty());
    } else {
        check!("record overflow alert", s.feed(&hdr).unwrap_err() == TlsError::RecordOverflow
            && s.take_pending_alert() == vec![21, 3, 3, 0, 2, 2, 22]);
    }
}
// Handshake message cap: 131072 waits, 131073 / 0xFFFFFF overflow.
for (len, ok) in [(131072u32, true), (131073, false), (0xFF_FFFF, false)] {
    let mut s = TlsServerSession::new(&id);
    let mut msg = vec![1u8, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    msg.extend_from_slice(&[0u8; 100]);
    if ok {
        check!("hs cap waits", s.feed(&record(22, [3, 1], &msg)).unwrap().0.is_empty());
    } else {
        check!("hs cap overflow", s.feed(&record(22, [3, 1], &msg)).unwrap_err()
            == TlsError::RecordOverflow);
    }
}
// Valid hello -> flight of 3 records; session_id boundaries.
for (n, ok) in [(0usize, true), (31, true), (32, true), (33, false), (255, false)] {
    let mut s = TlsServerSession::new(&id);
    let r = s.feed(&hello_record(&hello_body(n, &[0x13, 0x03], &[0])));
    if ok {
        check!("session_id ok flight", r.map(|(w, _)| w.len()).unwrap_or(0) > 400);
    } else {
        check!("session_id illegal", r.unwrap_err() == TlsError::IllegalParameter);
    }
}
// Strict hello validation + alert descriptions.
let mut s = TlsServerSession::new(&id);
check!("odd suites decode_error",
    s.feed(&hello_record(&hello_body(32, &[0x13], &[0]))).unwrap_err()
        == TlsError::InvalidMessage
    && s.take_pending_alert() == vec![21, 3, 3, 0, 2, 2, 50]);
let mut s = TlsServerSession::new(&id);
check!("no chacha illegal_parameter",
    s.feed(&hello_record(&hello_body(32, &[0x13, 0x01], &[0]))).unwrap_err()
        == TlsError::UnsupportedCipherSuite
    && s.take_pending_alert() == vec![21, 3, 3, 0, 2, 2, 47]);
let mut s = TlsServerSession::new(&id);
check!("compression illegal_parameter",
    s.feed(&hello_record(&hello_body(32, &[0x13, 0x03], &[0x63]))).unwrap_err()
        == TlsError::IllegalParameter);
// CCS exactly [1].
for frag in [&[9u8, 9][..], &[][..], &[0][..]] {
    let mut s = TlsServerSession::new(&id);
    check!("ccs validated", s.feed(&record(20, [3, 3], frag)).unwrap_err()
        == TlsError::InvalidMessage);
}
// Seeded-random malformed input: no panic, errors close
// with an alert (except peer-alert), Ok means waiting.
let mut seed: u32 = 0x3131_3131;
let mut rnd = move || {
    seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
    seed >> 8
};
let mut ok_all = true;
for _ in 0..200 {
    let mut s = TlsServerSession::new(&id);
    let n = (rnd() % 300) as usize;
    let bytes: Vec<u8> = (0..n).map(|_| (rnd() % 256) as u8).collect();
    if let Err(e) = s.feed(&bytes) {
        if !s.is_closed() {
            ok_all = false;
        }
        if e != TlsError::AlertReceived && s.take_pending_alert().is_empty() {
            ok_all = false;
        }
    }
}
check!("seeded random malformed", ok_all);
let mut s = TlsServerSession::new(&id);
check!("empty feed noop", s.feed(&[]).unwrap() == (Vec::new(), Vec::new()));

unsafe {
    std::println!("{} passed, {} failed", PASS, FAIL);
    std::process::exit(if FAIL == 0 { 0 } else { 1 });
}
}
