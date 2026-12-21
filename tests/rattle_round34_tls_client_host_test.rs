//! Host regression tests, Rattle round 34 tls-client slice.
//!
//! The Rattle component was stale: translated 20 Dec from the
//! 1,373-line pre-crypto-batch tls/mod.rs, while LenaOS is now
//! 1,782 lines with the round-20 X.509/TLS fixes (strict
//! ServerHello/EncryptedExtensions, flight order, record
//! limits, KeyUpdate, fatal alerts, checked X25519). Round 34
//! re-translates from current LenaOS and fixes the remaining
//! findings in both copies:
//!   - fallback-RNG warning read last_source() BEFORE the
//!     ClientHello filled the random (stale, could miss);
//!   - SNI sent for IP literals, and name length truncated at
//!     u16 for overlong names (malformed ClientHello);
//!   - RSA PKCS#1 v1.5 offered/accepted for CertificateVerify
//!     (RFC 8446 forbids it there; PSS/ECDSA only);
//!   - stapled OCSP soft-failed when no issuer cert was
//!     presented, and a stapled Unknown verdict proceeded;
//!   - certificate-entry extensions parsed loosely: trailing
//!     bytes ignored, duplicate/malformed status_request
//!     silently dropped (staple downgrade);
//!   - plaintext fatal alert in read() surfaced as clean EOF;
//!     try_read plaintext alert length unchecked;
//!   - socket fd closed twice on some handshake failures and
//!     never on the fatal-alert path (leak / fd-reuse hazard);
//!   - legacy connect() silently defaulted a garbage port to
//!     443, broke on IPv6 literals, and returned a snapshot
//!     carrying live traffic secrets with reset sequence
//!     numbers; parse_ipv4 accepted "+1"/leading zeros;
//!   - process_server_hello/generate_client_hello/
//!     derive_handshake_secrets had no state guard (replay /
//!     downgrade of a live connection);
//!   - post-handshake buffer cap rejected a maximal
//!     NewSessionTicket (128 KiB body + 4-byte header);
//!   - alert level byte unchecked; secrets never wiped;
//!     dead days_from_civil; stale ECDSA doc line.
//!
//! This test includes the real kernel tls/mod.rs (with its
//! real x509/server/roots siblings and real crypto modules)
//! over scripted socket/DNS/timer/revocation edges. A full
//! successful handshake needs a chain to a Mozilla root, so
//! the scripted peer flight stops at CertificateVerify chain
//! failure; the full handshake/app-data/KeyUpdate behaviour
//! is carried by the Rattle differential suite
//! (components/tls-client/tests/differential.rs, host x509
//! double). Jeff boundary method: limit-1/limit/limit+1,
//! seeded-random in range, 2 above, 2 below, type extremes.
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/rattle_round34_tls_client_host_test.rs \
//!     -o /tmp/r34tls && timeout 60 /tmp/r34tls
extern crate alloc;

pub static LOG: std::sync::Mutex<Vec<String>> =
    std::sync::Mutex::new(Vec::new());

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => {{
        let line = std::format!($($t)*);
        $crate::LOG.lock().unwrap().push(line.clone());
        std::println!("{}", line);
    }};
}

// Real crypto sources at crate root, re-exported as crypto::.
#[path = "../kernel/src/common/crypto/bignum.rs"]
pub mod bignum;
#[path = "../kernel/src/common/crypto/sha256/mod.rs"]
pub mod sha256;
#[path = "../kernel/src/common/crypto/sha384/mod.rs"]
pub mod sha384;
#[path = "../kernel/src/common/crypto/hkdf/mod.rs"]
pub mod hkdf;
#[path = "../kernel/src/common/crypto/chacha20/mod.rs"]
pub mod chacha20;
#[path = "../kernel/src/common/crypto/x25519/mod.rs"]
pub mod x25519;
#[path = "../kernel/src/common/crypto/rsa.rs"]
pub mod rsa;
#[path = "../kernel/src/common/crypto/ecdsa.rs"]
pub mod ecdsa;

pub use crypto::rng;
pub mod crypto {
    pub use crate::{bignum, chacha20, ecdsa, hkdf, rsa, sha256, sha384, x25519};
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
    // Deterministic rng double (wiring only, not entropy).
    // fill_bytes marks the source Fallback, so a warning check
    // that runs before the fill misses it (the stale-read bug).
    pub mod rng {
        use std::sync::Mutex;
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum RngSource {
            Rdrand,
            Fallback,
        }
        static COUNTER: Mutex<u64> = Mutex::new(0);
        static SOURCE: Mutex<RngSource> = Mutex::new(RngSource::Rdrand);
        pub fn fill_bytes(buf: &mut [u8]) {
            *SOURCE.lock().unwrap() = RngSource::Fallback;
            let mut c = COUNTER.lock().unwrap();
            for b in buf.iter_mut() {
                *c = c.wrapping_add(1);
                *b = (*c & 0xff) as u8;
            }
        }
        pub fn last_source() -> RngSource {
            *SOURCE.lock().unwrap()
        }
        pub fn reset() {
            *COUNTER.lock().unwrap() = 0;
            *SOURCE.lock().unwrap() = RngSource::Rdrand;
        }
    }
}

pub mod net {
    use std::sync::Mutex;
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Ipv4Address([u8; 4]);
    impl Ipv4Address {
        pub const fn new(bytes: [u8; 4]) -> Self {
            Self(bytes)
        }
        pub const fn from_octets(a: u8, b: u8, c: u8, d: u8) -> Self {
            Self([a, b, c, d])
        }
        pub fn as_bytes(&self) -> &[u8; 4] {
            &self.0
        }
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Port(u16);
    impl Port {
        pub const fn new(num: u16) -> Self {
            Self(num)
        }
        pub fn as_u16(&self) -> u16 {
            self.0
        }
    }
    pub fn poll() -> usize {
        0
    }
    pub mod dns {
        use super::Ipv4Address;
        use std::sync::Mutex;
        static MAP: Mutex<Vec<(String, Ipv4Address)>> = Mutex::new(Vec::new());
        static QUERIES: Mutex<Vec<String>> = Mutex::new(Vec::new());
        pub fn resolve(host: &str) -> Option<Ipv4Address> {
            QUERIES.lock().unwrap().push(host.to_string());
            MAP.lock()
                .unwrap()
                .iter()
                .find(|(h, _)| h == host)
                .map(|(_, ip)| *ip)
        }
        pub fn set(host: &str, ip: Ipv4Address) {
            MAP.lock().unwrap().push((host.to_string(), ip));
        }
        pub fn queries() -> Vec<String> {
            QUERIES.lock().unwrap().clone()
        }
        pub fn reset() {
            MAP.lock().unwrap().clear();
            QUERIES.lock().unwrap().clear();
        }
    }
    pub mod tcp {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct ConnectionId(pub usize);
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum TcpState {
            Closed,
            Listen,
            SynSent,
            Established,
            CloseWait,
            LastAck,
            TimeWait,
        }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct TcpError;
        pub fn receive(_id: ConnectionId, _buf: &mut [u8]) -> Result<usize, TcpError> {
            Ok(0)
        }
        pub fn state(_id: ConnectionId) -> Option<TcpState> {
            Some(TcpState::Established)
        }
    }
    pub mod socket {
        use super::tcp::ConnectionId;
        use super::{Ipv4Address, Port};
        use std::sync::Mutex;
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum SocketDomain {
            Inet = 2,
            Inet6 = 10,
        }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum SocketType {
            Stream = 1,
            Dgram = 2,
        }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum SocketProtocol {
            Default = 0,
            Tcp = 6,
            Udp = 17,
        }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct SocketError;
        struct State {
            recv: Vec<u8>,
            sent: Vec<u8>,
            next_fd: usize,
            connects: Vec<(Ipv4Address, u16)>,
            closes: u32,
            fail_connect: bool,
        }
        static STATE: Mutex<State> = Mutex::new(State {
            recv: Vec::new(),
            sent: Vec::new(),
            next_fd: 3,
            connects: Vec::new(),
            closes: 0,
            fail_connect: false,
        });
        pub fn socket(
            _d: SocketDomain,
            _t: SocketType,
            _p: SocketProtocol,
        ) -> Result<usize, SocketError> {
            let mut s = STATE.lock().unwrap();
            let fd = s.next_fd;
            s.next_fd += 1;
            Ok(fd)
        }
        pub fn connect(_fd: usize, addr: Ipv4Address, port: Port) -> Result<(), SocketError> {
            let mut s = STATE.lock().unwrap();
            s.connects.push((addr, port.as_u16()));
            if s.fail_connect {
                Err(SocketError)
            } else {
                Ok(())
            }
        }
        pub fn send(_fd: usize, data: &[u8], _flags: i32) -> Result<usize, SocketError> {
            STATE.lock().unwrap().sent.extend_from_slice(data);
            Ok(data.len())
        }
        pub fn recv(_fd: usize, buf: &mut [u8], _flags: i32) -> Result<usize, SocketError> {
            let mut s = STATE.lock().unwrap();
            let n = buf.len().min(s.recv.len());
            buf[..n].copy_from_slice(&s.recv[..n]);
            s.recv.drain(..n);
            Ok(n)
        }
        pub fn close(_fd: usize) -> Result<(), SocketError> {
            STATE.lock().unwrap().closes += 1;
            Ok(())
        }
        pub fn tcp_id(_fd: usize) -> Option<ConnectionId> {
            None
        }
        pub fn reset() {
            *STATE.lock().unwrap() = State {
                recv: Vec::new(),
                sent: Vec::new(),
                next_fd: 3,
                connects: Vec::new(),
                closes: 0,
                fail_connect: false,
            };
        }
        pub fn queue_recv(data: &[u8]) {
            STATE.lock().unwrap().recv.extend_from_slice(data);
        }
        pub fn sent() -> Vec<u8> {
            STATE.lock().unwrap().sent.clone()
        }
        pub fn connects() -> Vec<(Ipv4Address, u16)> {
            STATE.lock().unwrap().connects.clone()
        }
        pub fn closes() -> u32 {
            STATE.lock().unwrap().closes
        }
        pub fn set_fail_connect(v: bool) {
            STATE.lock().unwrap().fail_connect = v;
        }
    }
    pub use std::sync::Mutex as _Unused;
    static _X: Mutex<()> = Mutex::new(());
}

pub mod drivers {
    pub mod timer {
        use std::sync::Mutex;
        static ELAPSED: Mutex<u64> = Mutex::new(0);
        static WALL: Mutex<Option<u64>> = Mutex::new(Some(1_700_000_000));
        pub fn elapsed_ms() -> u64 {
            *ELAPSED.lock().unwrap()
        }
        pub fn wall_clock_unix() -> Option<u64> {
            *WALL.lock().unwrap()
        }
        pub fn set_elapsed(v: u64) {
            *ELAPSED.lock().unwrap() = v;
        }
        pub fn reset() {
            *ELAPSED.lock().unwrap() = 0;
            *WALL.lock().unwrap() = Some(1_700_000_000);
        }
    }
}

pub mod platform {
    pub mod revocation {
        use crate::tls::x509::Certificate;
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum RevocationStatus {
            Good,
            Revoked,
            Unknown,
        }
        pub struct OcspVerdict {
            pub status: RevocationStatus,
        }
        pub fn verify_ocsp_response(
            _der: &[u8],
            _leaf: &Certificate,
            _issuer: &Certificate,
            _now: Option<u64>,
        ) -> Result<OcspVerdict, &'static str> {
            Ok(OcspVerdict {
                status: RevocationStatus::Good,
            })
        }
        pub fn check_fetched(
            _leaf: &Certificate,
            _issuer: &Certificate,
            _now: Option<u64>,
        ) -> RevocationStatus {
            RevocationStatus::Unknown
        }
    }
}

#[path = "../kernel/src/common/tls/mod.rs"]
pub mod tls;
use tls::*;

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

fn reset_all() {
    crypto::rng::reset();
    net::socket::reset();
    net::dns::reset();
    drivers::timer::reset();
    LOG.lock().unwrap().clear();
}
fn ip() -> net::Ipv4Address {
    net::Ipv4Address::new([93, 184, 216, 34])
}
fn u24(len: usize) -> [u8; 3] {
    [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
    ]
}
fn hs_msg(t: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![t];
    m.extend_from_slice(&u24(body.len()));
    m.extend_from_slice(body);
    m
}
fn record(ct: u8, frag: &[u8]) -> Vec<u8> {
    let mut r = vec![ct, 0x03, 0x03, (frag.len() >> 8) as u8, frag.len() as u8];
    r.extend_from_slice(frag);
    r
}
fn server_hello_body(share: [u8; 32]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x42u8; 32]);
    body.push(0);
    body.extend_from_slice(&0x1303u16.to_be_bytes());
    body.push(0);
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&0x0304u16.to_be_bytes());
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&36u16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(&share);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    body
}
fn server_share() -> [u8; 32] {
    let mut priv_key = [7u8; 32];
    x25519::public_key_from_private(&mut priv_key)
}
/// Replicate the client's deterministic rng fills (random then
/// X25519 private key) to derive the handshake keys peer-side.
fn client_private() -> [u8; 32] {
    crypto::rng::reset();
    let mut random = [0u8; 32];
    crypto::rng::fill_bytes(&mut random);
    let mut priv_key = [0u8; 32];
    crypto::rng::fill_bytes(&mut priv_key);
    crypto::rng::reset();
    priv_key
}
struct Keys {
    key: [u8; 32],
    iv: [u8; 12],
}
fn expand_keys(secret: &[u8; 32]) -> Keys {
    let k = hkdf::expand_label(secret, hkdf::labels::KEY, &[], 32);
    let v = hkdf::expand_label(secret, hkdf::labels::IV, &[], 12);
    let mut key = [0u8; 32];
    key.copy_from_slice(&k);
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&v);
    Keys { key, iv }
}
fn encrypt_record(keys: &Keys, seq: u64, inner_type: u8, plain: &[u8]) -> Vec<u8> {
    let mut inner = plain.to_vec();
    inner.push(inner_type);
    let mut nonce = keys.iv;
    let sb = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= sb[i];
    }
    let aad = [
        23u8,
        0x03,
        0x03,
        ((inner.len() + 16) >> 8) as u8,
        (inner.len() + 16) as u8,
    ];
    let tag = chacha20::ChaCha20Poly1305::encrypt_in_place(&keys.key, &nonce, &aad, &mut inner);
    inner.extend_from_slice(&tag);
    record(23, &inner)
}
fn cert_message(leaf_exts: &[u8]) -> Vec<u8> {
    let mut entries = Vec::new();
    entries.extend_from_slice(&u24(4));
    entries.extend_from_slice(b"leaf");
    entries.extend_from_slice(&(leaf_exts.len() as u16).to_be_bytes());
    entries.extend_from_slice(leaf_exts);
    entries.extend_from_slice(&u24(10));
    entries.extend_from_slice(b"issuer-der");
    entries.extend_from_slice(&0u16.to_be_bytes());
    let mut body = vec![0u8];
    body.extend_from_slice(&u24(entries.len()));
    body.extend_from_slice(&entries);
    body
}
fn ext(t: u16, data: &[u8]) -> Vec<u8> {
    let mut e = Vec::new();
    e.extend_from_slice(&t.to_be_bytes());
    e.extend_from_slice(&(data.len() as u16).to_be_bytes());
    e.extend_from_slice(data);
    e
}
/// Scripted server flight with real crypto. `flight` selects
/// the encrypted messages after ServerHello; default is
/// EE/Certificate/CertificateVerify/Finished, which the real
/// x509 chain check rejects (fake DER) at CertificateVerify.
fn server_flight(ee_body: &[u8], leaf_exts: &[u8], cv_scheme: u16) -> Vec<u8> {
    // Probe the ClientHello the client will send, then reset.
    crypto::rng::reset();
    let mut probe = TlsConnection::new();
    let ch = probe.generate_client_hello("example.com");
    crypto::rng::reset();

    let sh_body = server_hello_body(server_share());
    let sh = hs_msg(2, &sh_body);
    let mut transcript = ch.clone();
    transcript.extend_from_slice(&sh);

    let shared = x25519::shared_secret(&client_private(), &server_share());
    let early = hkdf::extract(&[0u8; 32], &[0u8; 32]);
    let derived = hkdf::derive_secret(&early, hkdf::labels::DERIVED, &[]);
    let hs_secret = hkdf::extract(&derived, &shared);
    let shts = hkdf::derive_secret(
        &hs_secret,
        hkdf::labels::SERVER_HANDSHAKE_TRAFFIC,
        &transcript,
    );
    let hs_keys = expand_keys(&shts);

    let ee = hs_msg(8, ee_body);
    let cert = hs_msg(11, &cert_message(leaf_exts));
    let mut cv_body = Vec::new();
    cv_body.extend_from_slice(&cv_scheme.to_be_bytes());
    cv_body.extend_from_slice(&4u16.to_be_bytes());
    cv_body.extend_from_slice(b"sig!");
    let cv = hs_msg(15, &cv_body);
    let mut t2 = transcript.clone();
    t2.extend_from_slice(&ee);
    t2.extend_from_slice(&cert);
    t2.extend_from_slice(&cv);
    let fin_key_v = hkdf::expand_label(&shts, hkdf::labels::FINISHED, &[], 32);
    let mut fin_key = [0u8; 32];
    fin_key.copy_from_slice(&fin_key_v);
    let verify = sha256::hmac(&fin_key, &sha256::hash(&t2));
    let fin = hs_msg(20, &verify);

    let mut wire = record(22, &sh);
    wire.extend_from_slice(&record(20, &[1])); // CCS, skipped
    let mut seq = 0u64;
    for msg in [&ee, &cert, &cv, &fin] {
        wire.extend_from_slice(&encrypt_record(&hs_keys, seq, 22, msg));
        seq += 1;
    }
    wire
}
fn connect_err(wire: &[u8]) -> Option<TlsError> {
    reset_all();
    net::socket::queue_recv(wire);
    TlsStream::connect("example.com", ip(), 443).err()
}
fn hello_ext_types(hello: &[u8]) -> Vec<u16> {
    // Parse ClientHello extensions exactly; empty on malformed.
    let body = &hello[4..];
    if body.len() < 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 {
        return Vec::new();
    }
    let mut pos = 2 + 32;
    let sid = body[pos] as usize;
    pos += 1 + sid;
    let suites = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + suites;
    let comp = body[pos] as usize;
    pos += 1 + comp;
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len != body.len() {
        return Vec::new();
    }
    let mut types = Vec::new();
    while pos + 4 <= body.len() {
        let t = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let l = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        types.push(t);
        pos += 4 + l;
    }
    if pos != body.len() {
        return Vec::new();
    }
    types
}
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut v = self.0;
        v ^= v << 13;
        v ^= v >> 7;
        v ^= v << 17;
        self.0 = v;
        v
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 32) as u8
    }
}

fn main() {
    reset_all();
    init();
    check!("now_unix from timer edge", now_unix() == Some(1_700_000_000));

    // ---- ClientHello generation ----
    reset_all();
    let mut conn = TlsConnection::new();
    let hello = conn.generate_client_hello("example.com");
    check!(
        "hello exts exact incl sni",
        hello_ext_types(&hello) == vec![0x0000, 0x0005, 0x000a, 0x000d, 0x002b, 0x0033]
    );
    check!(
        "hello length field exact",
        ((hello[1] as usize) << 16 | (hello[2] as usize) << 8 | hello[3] as usize)
            == hello.len() - 4
    );
    // signature_algorithms: PSS + ECDSA only, no PKCS#1.
    let sig_ext = ext(0x000d, &[0, 12, 0x08, 0x04, 0x04, 0x03, 0x08, 0x05, 0x05, 0x03, 0x08, 0x06, 0x06, 0x03]);
    check!(
        "hello sig_algs pss+ecdsa only",
        hello.windows(sig_ext.len()).any(|w| w == sig_ext.as_slice())
    );
    // (Byte-window search would false-positive on other
    // extension length fields; the exact extension match
    // above is the pin.)
    // Second ClientHello on a live connection: refused.
    let again = conn.generate_client_hello("example.com");
    check!(
        "second clienthello refused",
        again.is_empty() && conn.state() == TlsState::ClientHelloSent
    );
    // SNI omitted for IP literals / empty / overlong / control.
    for (name, label) in [
        ("93.184.216.34", "ipv4 literal"),
        ("", "empty"),
        ("exa mple.com", "space"),
        ("example.com\r\nInjected: x", "crlf"),
        ("exämple.com", "non-ascii"),
    ] {
        reset_all();
        let mut c = TlsConnection::new();
        let h = c.generate_client_hello(name);
        check!(
            &std::format!("sni omitted {}", label),
            !hello_ext_types(&h).contains(&0x0000) && hello_ext_types(&h).len() == 5
        );
    }
    // Name length boundaries: 252/253 in, 254/255 out, and the
    // u16 truncation extremes stay well-formed and small.
    for (len, sni) in [(252usize, true), (253, true), (254, false), (255, false),
                       (65535, false), (65536, false), (70000, false)] {
        reset_all();
        let name = "a".repeat(len);
        let mut c = TlsConnection::new();
        let h = c.generate_client_hello(&name);
        check!(
            &std::format!("sni name len {}", len),
            hello_ext_types(&h).contains(&0x0000) == sni && h.len() < 1000
        );
    }
    // Seeded-random names: hello always parses exactly.
    let mut rng = Rng(0x1234_5678_9abc_def0);
    let mut ok = true;
    for _ in 0..64 {
        let len = (rng.next() % 600) as usize;
        let name: String = (0..len)
            .map(|_| (b'a' + (rng.byte() % 26)) as char)
            .collect();
        reset_all();
        let mut c = TlsConnection::new();
        let h = c.generate_client_hello(&name);
        if hello_ext_types(&h).len() < 5 {
            ok = false;
        }
    }
    check!("seeded random names well-formed", ok);

    // ---- ServerHello strictness (direct API) ----
    let good_sh = server_hello_body(server_share());
    let mut conn = TlsConnection::new();
    check!(
        "serverhello before clienthello refused",
        conn.process_server_hello(&good_sh).err() == Some(TlsError::HandshakeFailure)
    );
    reset_all();
    let mut conn = TlsConnection::new();
    conn.generate_client_hello("example.com");
    check!(
        "serverhello ok",
        conn.process_server_hello(&good_sh) == Ok(server_share())
            && conn.cipher_suite() == Some(CipherSuite::Chacha20Poly1305Sha256)
    );
    check!(
        "serverhello twice refused",
        conn.process_server_hello(&good_sh).err() == Some(TlsError::HandshakeFailure)
            && conn.state() == TlsState::ServerHelloReceived
    );
    // Every truncation errors, never panics.
    let mut all_err = true;
    for n in 0..good_sh.len() {
        reset_all();
        let mut c = TlsConnection::new();
        c.generate_client_hello("example.com");
        if c.process_server_hello(&good_sh[..n]).is_ok() {
            all_err = false;
        }
    }
    check!("serverhello all truncations rejected", all_err);
    // Mutations of structural fields.
    let mutate = |f: &dyn Fn(&mut Vec<u8>)| -> Option<TlsError> {
        reset_all();
        let mut c = TlsConnection::new();
        c.generate_client_hello("example.com");
        let mut b = good_sh.clone();
        f(&mut b);
        let e = c.process_server_hello(&b).err();
        // A failed ServerHello must not leave a cipher suite set.
        if e.is_some() && c.cipher_suite().is_some() {
            return Some(TlsError::Unknown);
        }
        e
    };
    check!("sh legacy version", mutate(&|b| b[1] = 0x01) == Some(TlsError::InvalidMessage));
    check!("sh suite downgrade", mutate(&|b| b[36] = 0x01) == Some(TlsError::UnsupportedCipherSuite));
    check!("sh compression", mutate(&|b| b[37] = 1) == Some(TlsError::IllegalParameter));
    check!("sh trailing byte", mutate(&|b| b.push(0)) == Some(TlsError::InvalidMessage));
    check!("sh version ext value", mutate(&|b| b[45] = 0x03) == Some(TlsError::UnsupportedVersion));
    check!("sh unknown ext", mutate(&|b| b[41] = 0x10) == Some(TlsError::IllegalParameter));
    // Session-id echo: lengths 1/32/33 all rejected (we sent empty).
    for sid_len in [1usize, 32, 33] {
        reset_all();
        let mut c = TlsConnection::new();
        c.generate_client_hello("example.com");
        let mut b = Vec::new();
        b.extend_from_slice(&good_sh[..34]);
        b.push(sid_len as u8);
        b.extend_from_slice(&vec![0u8; sid_len]);
        b.extend_from_slice(&good_sh[35..]);
        check!(
            &std::format!("sh session id len {}", sid_len),
            c.process_server_hello(&b).err() == Some(TlsError::IllegalParameter)
        );
    }
    // HRR sentinel.
    reset_all();
    let mut c = TlsConnection::new();
    c.generate_client_hello("example.com");
    let mut b = good_sh.clone();
    b[2..34].copy_from_slice(&[
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9C, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65,
        0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2,
        0xC8, 0xA8, 0x33, 0x9C,
    ]);
    check!(
        "hrr rejected",
        c.process_server_hello(&b).err() == Some(TlsError::HelloRetryRequest)
    );
    // Seeded-random ServerHello bodies: no panic, none accepted.
    let mut rng = Rng(0x0fed_cba9_8765_4321);
    let mut accepted = 0;
    for _ in 0..256 {
        let len = (rng.next() % 200) as usize;
        let body: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        reset_all();
        let mut c = TlsConnection::new();
        c.generate_client_hello("example.com");
        if c.process_server_hello(&body).is_ok() {
            accepted += 1;
        }
    }
    check!("seeded random serverhello none accepted", accepted == 0);

    // ---- Scripted flights (real crypto, fake cert chain) ----
    let flight = server_flight(&[0, 0], &[], 0x0804);
    check!(
        "flight reaches chain check",
        connect_err(&flight) == Some(TlsError::CertificateError)
    );
    check!("fd closed exactly once on cert failure", net::socket::closes() == 1);
    // Fatal alert sent encrypted with client handshake keys:
    // last sent record is ct23 and decrypts to [2, 42, 21].
    {
        let sent = net::socket::sent();
        // Walk records; last one is the alert.
        let mut pos = 0;
        let mut last: &[u8] = &[];
        while pos + 5 <= sent.len() {
            let len = u16::from_be_bytes([sent[pos + 3], sent[pos + 4]]) as usize;
            last = &sent[pos..pos + 5 + len];
            pos += 5 + len;
        }
        let shared = x25519::shared_secret(&client_private(), &server_share());
        let early = hkdf::extract(&[0u8; 32], &[0u8; 32]);
        let derived = hkdf::derive_secret(&early, hkdf::labels::DERIVED, &[]);
        let hs_secret = hkdf::extract(&derived, &shared);
        crypto::rng::reset();
        let mut probe = TlsConnection::new();
        let ch = probe.generate_client_hello("example.com");
        crypto::rng::reset();
        let mut transcript = ch;
        transcript.extend_from_slice(&hs_msg(2, &server_hello_body(server_share())));
        let chts = hkdf::derive_secret(
            &hs_secret,
            hkdf::labels::CLIENT_HANDSHAKE_TRAFFIC,
            &transcript,
        );
        let keys = expand_keys(&chts);
        let mut frag = last[5..].to_vec();
        let split = frag.len() - 16;
        let (ct, tag) = frag.split_at_mut(split);
        let mut tag_arr = [0u8; 16];
        tag_arr.copy_from_slice(tag);
        let ok = chacha20::ChaCha20Poly1305::decrypt_in_place(
            &keys.key,
            &keys.iv,
            &last[..5],
            ct,
            &tag_arr,
        );
        check!(
            "fatal alert encrypted bad_certificate",
            last[0] == 23 && ok && ct == [2, 42, 21]
        );
    }
    // PKCS#1 CertificateVerify scheme refused before chain check.
    check!(
        "pkcs1 certverify refused",
        connect_err(&server_flight(&[0, 0], &[], 0x0401))
            == Some(TlsError::UnsupportedSignatureScheme)
    );
    check!(
        "unknown certverify scheme refused",
        connect_err(&server_flight(&[0, 0], &[], 0x0807))
            == Some(TlsError::UnsupportedSignatureScheme)
    );
    // EncryptedExtensions: unknown ext / trailing / duplicate.
    check!(
        "ee unknown ext refused",
        connect_err(&server_flight(&[0, 4, 0, 0x10, 0, 0], &[], 0x0804))
            == Some(TlsError::IllegalParameter)
    );
    check!(
        "ee trailing refused",
        connect_err(&server_flight(&[0, 0, 0], &[], 0x0804)) == Some(TlsError::InvalidMessage)
    );
    // Certificate entry extensions: trailing bytes, duplicate
    // status_request, malformed status_request all refused at
    // parse (InvalidMessage), not silently dropped to chain.
    let staple = ext(5, &[1, 0, 0, 4, b'o', b'c', b's', b'p']);
    check!(
        "cert ext trailing bytes refused",
        connect_err(&server_flight(&[0, 0], &[0, 0, 0], 0x0804))
            == Some(TlsError::InvalidMessage)
    );
    let mut dup = staple.clone();
    dup.extend_from_slice(&staple);
    check!(
        "cert ext duplicate staple refused",
        connect_err(&server_flight(&[0, 0], &dup, 0x0804)) == Some(TlsError::InvalidMessage)
    );
    check!(
        "cert ext staple wrong type refused",
        connect_err(&server_flight(&[0, 0], &ext(5, &[2, 0, 0, 0]), 0x0804))
            == Some(TlsError::InvalidMessage)
    );
    check!(
        "cert ext staple length lie refused",
        connect_err(&server_flight(&[0, 0], &ext(5, &[1, 0, 0, 9, b'x']), 0x0804))
            == Some(TlsError::InvalidMessage)
    );
    check!(
        "cert ext staple empty refused",
        connect_err(&server_flight(&[0, 0], &ext(5, &[1, 0, 0, 0]), 0x0804))
            == Some(TlsError::InvalidMessage)
    );
    // Well-formed staple parses and reaches chain check.
    check!(
        "cert ext staple ok reaches chain",
        connect_err(&server_flight(&[0, 0], &staple, 0x0804))
            == Some(TlsError::CertificateError)
    );

    // ---- Record layer / alerts / CCS ----
    check!(
        "plaintext fatal alert",
        connect_err(&record(21, &[2, 40])) == Some(TlsError::AlertReceived)
    );
    check!("fd closed once after alert", net::socket::closes() == 1);
    check!(
        "plaintext close_notify in handshake",
        connect_err(&record(21, &[1, 0])) == Some(TlsError::AlertReceived)
    );
    check!(
        "alert bad level refused",
        connect_err(&record(21, &[3, 40])) == Some(TlsError::InvalidMessage)
    );
    check!(
        "alert bad length refused",
        connect_err(&record(21, &[2])) == Some(TlsError::InvalidMessage)
    );
    check!(
        "ccs not [1] refused",
        connect_err(&record(20, &[2])) == Some(TlsError::InvalidMessage)
    );
    check!(
        "record version refused",
        connect_err(&[22, 0x03, 0x01, 0, 0]) == Some(TlsError::InvalidMessage)
    );
    check!(
        "record unknown type refused",
        connect_err(&record(24, &[0])) == Some(TlsError::InvalidMessage)
    );
    // Record limits: 16384/16385 plaintext, 16640/16641 ciphertext.
    check!(
        "plaintext record 16385 overflow",
        connect_err(&[22, 0x03, 0x03, 0x40, 0x01]) == Some(TlsError::RecordOverflow)
    );
    check!(
        "ciphertext record 16641 overflow",
        connect_err(&[23, 0x03, 0x03, 0x41, 0x01]) == Some(TlsError::RecordOverflow)
    );
    check!(
        "ciphertext record u16 max overflow",
        connect_err(&[23, 0x03, 0x03, 0xff, 0xff]) == Some(TlsError::RecordOverflow)
    );
    // Immediate peer close: IoError, fd closed exactly once
    // (the double-close bug made this 2).
    check!("immediate close ioerror", connect_err(&[]) == Some(TlsError::IoError));
    check!("fd closed exactly once on ioerror", net::socket::closes() == 1);
    // TCP connect failure: fd closed exactly once.
    reset_all();
    net::socket::set_fail_connect(true);
    check!(
        "tcp connect failure ioerror",
        TlsStream::connect("example.com", ip(), 443).err() == Some(TlsError::IoError)
    );
    check!("fd closed exactly once on tcp failure", net::socket::closes() == 1);
    // Low-order server share refused (all-zero share).
    {
        let sh = hs_msg(2, &server_hello_body([0u8; 32]));
        check!(
            "low-order share refused",
            connect_err(&record(22, &sh)) == Some(TlsError::IllegalParameter)
        );
        check!("fd closed once low-order", net::socket::closes() == 1);
    }
    // Fallback-RNG warning: source becomes Fallback during the
    // ClientHello fill; the warning must still fire.
    reset_all();
    net::socket::queue_recv(&record(21, &[2, 40]));
    let _ = TlsStream::connect("example.com", ip(), 443);
    check!(
        "fallback rng warning fires",
        LOG.lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("WARNING: RNG is the non-CSPRNG fallback"))
    );

    // ---- Legacy connect() parsing ----
    reset_all();
    net::dns::set("example.com", ip());
    net::socket::queue_recv(&flight);
    check!(
        "legacy garbage port refused, no connect",
        connect("example.com:notaport").err() == Some(TlsError::IoError)
            && net::socket::connects().is_empty()
    );
    for host in ["example.com:0", "example.com:65536", "example.com:-1",
                 "example.com:", ":443", "[::1]:443", "::1", ""] {
        reset_all();
        net::dns::set("example.com", ip());
        check!(
            &std::format!("legacy bad host {:?}", host),
            connect(host).err() == Some(TlsError::IoError)
                && net::socket::connects().is_empty()
        );
    }
    // Leading-zero / signed IPv4 is a hostname, not an address:
    // DNS is consulted (and misses), no socket connect.
    for host in ["093.184.216.34", "+93.184.216.34", "93.184.216.034"] {
        reset_all();
        check!(
            &std::format!("legacy noncanonical ipv4 {:?}", host),
            connect(host).err() == Some(TlsError::IoError)
                && net::dns::queries() == vec![host.to_string()]
                && net::socket::connects().is_empty()
        );
    }
    // Canonical IPv4 + explicit port reaches the socket.
    reset_all();
    net::socket::queue_recv(&flight);
    let _ = connect("93.184.216.34:8443");
    check!(
        "legacy ipv4 port honoured",
        net::socket::connects() == vec![(ip(), 8443)]
    );
    // Hostname + port honoured; default port 443.
    reset_all();
    net::dns::set("example.com", ip());
    net::socket::queue_recv(&flight);
    let _ = connect("example.com:8443");
    check!(
        "legacy host port honoured",
        net::socket::connects() == vec![(ip(), 8443)]
    );
    reset_all();
    net::dns::set("example.com", ip());
    net::socket::queue_recv(&flight);
    let _ = connect("example.com");
    check!(
        "legacy default port 443",
        net::socket::connects() == vec![(ip(), 443)]
    );
    check!(
        "legacy unknown host",
        {
            reset_all();
            connect("nope.example").err() == Some(TlsError::IoError)
        }
    );

    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 {
        std::process::exit(1);
    }
}
