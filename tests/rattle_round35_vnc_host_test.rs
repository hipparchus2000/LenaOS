//! Host regression tests, Rattle round 35 bundle2-vnc slice.
//!
//! Bugs verified pre-fix against the LenaOS source (this
//! file run before the fix, overflow-checks on), fixed in
//! kernel/src/common/bundle2/vnc.rs and mirrored in
//! LenaOS-Rattle components/bundle2-vnc:
//!  - auth lockout only checked when the client version
//!    arrived: connections already past that point (up to
//!    MAX_CONNS held in parallel) could still try passwords
//!    during the lockout, and a correct one was accepted;
//!  - auth config was not revalidated after subtype choice:
//!    a VeNCrypt X509None handshake started before a
//!    password was set (or none-auth turned off) still got
//!    an unauthenticated desktop, and changing/clearing the
//!    password or toggling none-auth never kicked existing
//!    viewers (Active has no idle timeout);
//!  - modifier aliasing: Shift_L and Shift_R (likewise
//!    Ctrl/Alt/Super sides) shared one bit, so releasing
//!    one side cleared the modifier while the other side
//!    was still held;
//!  - protocol version parse defaulted non-digits to 0:
//!    "RFB 003.00x" was accepted as minor 0;
//!  - PixelFormat depth was unvalidated (depth 0 or 255
//!    with bpp 32 accepted); convert_pixels panicked on a
//!    shift >= 32 in a directly-constructed format;
//!  - changed_tiles overflowed on rx+rw near u32::MAX and
//!    panicked indexing when prev/cur were shorter than
//!    frame_w*frame_h; build_update/commit_prev likewise
//!    trusted rects, and the rect count truncated to u16;
//!  - snapshot allocated width*height unchecked (preflight
//!    alloc-mul): a bogus/huge framebuffer forced a huge
//!    allocation, and ServerInit truncated w/h to u16;
//!  - a FramebufferUpdateRequest with an empty/off-screen
//!    rect was silently dropped, leaving the viewer
//!    waiting for an update that never comes;
//!  - counters (fails/clients/updates) and the lockout
//!    deadline used plain += / + (overflow goals).
//! Pinned policy NOT changed: encrypted-only VeNCrypt,
//! X509None only when explicitly enabled with no password,
//! DES 8-byte password truncation, 256-encoding cap,
//! 60000-byte cut-text cap, one viewer at a time.
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/rattle_round35_vnc_host_test.rs \
//!     -o /tmp/r35vnc && timeout 60 /tmp/r35vnc
//! Boundary method (Jeff): limit-1/limit/limit+1, ~3
//! seeded-random in range, 2 above, 2 below, storage-type
//! extremes + halfway (u8 bpp/depth/shift, u16 coords/
//! counts, u32 keysym/rect/length, u64 timer).
extern crate alloc;
extern crate self as spin;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}
pub struct Mutex<T>(std::sync::Mutex<T>);
impl<T> Mutex<T> {
    pub const fn new(v: T) -> Self { Self(std::sync::Mutex::new(v)) }
    pub fn lock(&self) -> std::sync::MutexGuard<'_, T> { self.0.lock().unwrap() }
}

pub mod net {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Ipv4Address([u8; 4]);
    impl Ipv4Address {
        pub const fn new(b: [u8; 4]) -> Self { Self(b) }
        pub fn as_bytes(&self) -> [u8; 4] { self.0 }
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Port(u16);
    impl Port {
        pub fn new(p: u16) -> Self { Self(p) }
        pub fn as_u16(&self) -> u16 { self.0 }
    }
    pub struct Config { pub ip: Ipv4Address }
    pub fn get_config() -> Config { Config { ip: Ipv4Address([10, 0, 0, 2]) } }
    pub mod tcp {
        use std::sync::Mutex;
        use super::Port;
        use std::collections::BTreeMap;
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct ConnectionId { pub remote_addr: super::Ipv4Address, pub remote_port: super::Port, pub seq: u32 }
        impl ConnectionId {
            pub fn new(seq: u32) -> Self {
                Self { remote_addr: super::Ipv4Address::new([10, 0, 0, 9]),
                       remote_port: super::Port::new(40000u16.wrapping_add(seq as u16)), seq }
            }
        }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum TcpState { Established, Closed }
        static ESTABLISHED: Mutex<Vec<(u16, ConnectionId)>> = Mutex::new(Vec::new());
        static INBOX: Mutex<Option<BTreeMap<ConnectionId, Vec<u8>>>> = Mutex::new(None);
        static SENT: Mutex<Vec<(ConnectionId, Vec<u8>)>> = Mutex::new(Vec::new());
        static STATES: Mutex<Option<BTreeMap<ConnectionId, TcpState>>> = Mutex::new(None);
        static LISTENING: Mutex<Vec<u16>> = Mutex::new(Vec::new());
        pub fn reset() {
            ESTABLISHED.lock().unwrap().clear();
            *INBOX.lock().unwrap() = Some(BTreeMap::new());
            SENT.lock().unwrap().clear();
            *STATES.lock().unwrap() = Some(BTreeMap::new());
            LISTENING.lock().unwrap().clear();
        }
        pub fn inject(port: u16, seq: u32, data: &[u8]) {
            let id = ConnectionId::new(seq);
            if !ESTABLISHED.lock().unwrap().contains(&(port, id)) {
                ESTABLISHED.lock().unwrap().push((port, id));
            }
            INBOX.lock().unwrap().get_or_insert_with(BTreeMap::new)
                .entry(id).or_default().extend_from_slice(data);
            STATES.lock().unwrap().get_or_insert_with(BTreeMap::new)
                .insert(id, TcpState::Established);
        }
        pub fn feed(seq: u32, data: &[u8]) {
            let id = ConnectionId::new(seq);
            INBOX.lock().unwrap().get_or_insert_with(BTreeMap::new)
                .entry(id).or_default().extend_from_slice(data);
        }
        pub fn sent_to(seq: u32) -> Vec<u8> {
            let id = ConnectionId::new(seq);
            SENT.lock().unwrap().iter().filter(|(i, _)| *i == id)
                .flat_map(|(_, d)| d.clone()).collect()
        }
        pub fn clear_sent() { SENT.lock().unwrap().clear(); }
        pub fn listening() -> Vec<u16> { LISTENING.lock().unwrap().clone() }
        pub fn listen(port: Port) -> Result<(), ()> { LISTENING.lock().unwrap().push(port.as_u16()); Ok(()) }
        pub fn unlisten(port: Port) { LISTENING.lock().unwrap().retain(|p| *p != port.as_u16()); }
        pub fn close(id: ConnectionId) -> Result<(), ()> {
            STATES.lock().unwrap().get_or_insert_with(BTreeMap::new).insert(id, TcpState::Closed);
            Ok(())
        }
        pub fn is_closed(seq: u32) -> bool {
            state(ConnectionId::new(seq)) == Some(TcpState::Closed)
        }
        pub fn send(id: ConnectionId, data: &[u8]) -> Result<usize, ()> {
            SENT.lock().unwrap().push((id, data.to_vec()));
            Ok(data.len())
        }
        pub fn receive(id: ConnectionId, buf: &mut [u8]) -> Result<usize, ()> {
            let mut inbox = INBOX.lock().unwrap();
            let q = inbox.get_or_insert_with(BTreeMap::new).entry(id).or_default();
            let n = q.len().min(buf.len());
            buf[..n].copy_from_slice(&q[..n]);
            q.drain(..n);
            Ok(n)
        }
        pub fn established_on(port: Port) -> Vec<ConnectionId> {
            ESTABLISHED.lock().unwrap().iter()
                .filter(|(p, id)| *p == port.as_u16()
                    && state(*id) == Some(TcpState::Established))
                .map(|(_, id)| *id).collect()
        }
        pub fn state(id: ConnectionId) -> Option<TcpState> {
            STATES.lock().unwrap().as_ref().and_then(|m| m.get(&id).copied())
        }
    }
}

pub mod crypto {
    pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() { return false; }
        let mut diff = 0u8;
        for i in 0..a.len() { diff |= a[i] ^ b[i]; }
        diff == 0
    }
    pub mod rng {
        use std::sync::Mutex;
        static SEED: Mutex<u8> = Mutex::new(1);
        pub fn reset() { *SEED.lock().unwrap() = 1; }
        pub fn fill_bytes(out: &mut [u8]) {
            let mut s = SEED.lock().unwrap();
            for (i, b) in out.iter_mut().enumerate() {
                *b = s.wrapping_add(i as u8);
            }
            *s = s.wrapping_add(37);
        }
    }
}

pub mod tls {
    pub mod server {
        #[derive(Debug, Clone)]
        pub struct ServerIdentity { pub cert_der: Vec<u8>, pub private_key: [u8; 32], pub spki_pin: String }
        fn fake_hash(parts: &[&[u8]]) -> [u8; 32] {
            let mut h = [0u8; 32];
            for (pi, part) in parts.iter().enumerate() {
                for (i, &b) in part.iter().enumerate() {
                    let j = (i + pi * 5) % 32;
                    h[j] = h[j].wrapping_add(b).rotate_left(2) ^ (i as u8);
                }
            }
            h
        }
        pub fn identity_from_private_key(key: &[u8; 32]) -> Option<ServerIdentity> {
            Some(ServerIdentity { cert_der: fake_hash(&[key, b"cert"]).to_vec(),
                                  private_key: *key, spki_pin: String::from("pin") })
        }
        pub fn generate_identity() -> ServerIdentity {
            let mut key = [0u8; 32];
            crate::crypto::rng::fill_bytes(&mut key);
            identity_from_private_key(&key).unwrap()
        }
        pub fn fingerprint(cert_der: &[u8]) -> String {
            fake_hash(&[cert_der]).iter().map(|b| format!("{:02X}", b))
                .collect::<Vec<_>>().join(":")
        }
        pub struct TlsServerSession { established: bool, closed: bool }
        impl TlsServerSession {
            pub fn new(_identity: &ServerIdentity) -> Self { Self { established: true, closed: false } }
            pub fn is_established(&self) -> bool { self.established }
            pub fn is_closed(&self) -> bool { self.closed }
            pub fn feed(&mut self, raw: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
                Ok((Vec::new(), raw.to_vec()))
            }
            pub fn take_pending_alert(&mut self) -> Vec<u8> { Vec::new() }
            pub fn encrypt_app(&mut self, plaintext: &[u8]) -> Vec<u8> { plaintext.to_vec() }
            pub fn close_notify(&mut self) -> Vec<u8> { self.closed = true; Vec::new() }
        }
    }
}

pub mod platform {
    use std::sync::Mutex;
    static CLIPBOARD: Mutex<String> = Mutex::new(String::new());
    pub fn clipboard_get() -> String { CLIPBOARD.lock().unwrap().clone() }
    pub fn clipboard_set(text: &str) { *CLIPBOARD.lock().unwrap() = text.to_string(); }
    pub fn reset_clipboard() { clipboard_set(""); }
}

pub mod desktop {
    pub mod ui {
        use std::sync::Mutex;
        static WHEELS: Mutex<Vec<(i32, i32, i32)>> = Mutex::new(Vec::new());
        pub fn handle_wheel(x: i32, y: i32, delta_y: i32) { WHEELS.lock().unwrap().push((x, y, delta_y)); }
        pub fn wheels() -> Vec<(i32, i32, i32)> { WHEELS.lock().unwrap().clone() }
        pub fn reset() { WHEELS.lock().unwrap().clear(); }
    }
}

pub mod drivers {
    pub mod timer {
        use std::sync::Mutex;
        static NOW: Mutex<u64> = Mutex::new(0);
        pub fn elapsed_ms() -> u64 { *NOW.lock().unwrap() }
        pub fn set_ms(v: u64) { *NOW.lock().unwrap() = v; }
        pub fn advance_ms(v: u64) { *NOW.lock().unwrap() += v; }
        pub fn reset() { set_ms(0); }
    }
    pub mod vesa {
        #[derive(Debug, Clone, Copy)]
        pub struct Info { pub width: u32, pub height: u32 }
        pub struct VesaDriver { pub width: u32, pub height: u32, pub initialized: bool, info: Info }
        impl VesaDriver {
            pub fn set_size(&mut self, width: u32, height: u32) {
                self.width = width; self.height = height;
                self.initialized = width > 0 && height > 0;
                self.info = Info { width, height };
            }
            pub fn is_initialized(&self) -> bool { self.initialized }
            pub fn info(&self) -> &Info { &self.info }
            pub fn copy_pixels(&self, _x: u32, _y: u32, _w: u32, _h: u32, out: &mut [u32]) -> bool {
                if !self.initialized { return false; }
                for (i, p) in out.iter_mut().enumerate() { *p = 0xFF00_0000 | (i as u32 & 0xFF_FFFF); }
                true
            }
        }
        pub fn driver() -> &'static crate::Mutex<VesaDriver> {
            static DRIVER: crate::Mutex<VesaDriver> = crate::Mutex::new(VesaDriver {
                width: 0, height: 0, initialized: false, info: Info { width: 0, height: 0 } });
            &DRIVER
        }
        pub fn set_size(w: u32, h: u32) { driver().lock().set_size(w, h); }
    }
    pub mod input {
        use std::sync::Mutex;
        pub const MOD_SHIFT: u8 = 1;
        pub const MOD_CTRL: u8 = 2;
        pub const MOD_ALT: u8 = 4;
        pub const MOD_ALTGR: u8 = 8;
        pub const MOD_CAPS: u8 = 16;
        pub const KEY_HOME: u8 = 0xE0;
        pub const KEY_END: u8 = 0xE1;
        pub const KEY_LEFT: u8 = 0xE2;
        pub const KEY_RIGHT: u8 = 0xE3;
        pub const KEY_UP: u8 = 0xE4;
        pub const KEY_DOWN: u8 = 0xE5;
        pub const KEY_PGUP: u8 = 0xE6;
        pub const KEY_PGDN: u8 = 0xE7;
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum EventType { KeyPress, KeyRelease }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct InputEvent {
            pub event_type: EventType, pub keycode: u16, pub ascii: u8,
            pub unicode: u32, pub x: i32, pub y: i32, pub button: u8,
            pub scroll: i32, pub modifiers: u8,
        }
        static MOUSE: Mutex<Vec<(i32, i32, u8)>> = Mutex::new(Vec::new());
        static KEYS: Mutex<Vec<InputEvent>> = Mutex::new(Vec::new());
        pub fn inject_mouse_state(x: i32, y: i32, buttons: u8) { MOUSE.lock().unwrap().push((x, y, buttons)); }
        pub fn inject_key_event(ev: InputEvent) { KEYS.lock().unwrap().push(ev); }
        pub fn mouse() -> Vec<(i32, i32, u8)> { MOUSE.lock().unwrap().clone() }
        pub fn keys() -> Vec<InputEvent> { KEYS.lock().unwrap().clone() }
        pub fn reset() { MOUSE.lock().unwrap().clear(); KEYS.lock().unwrap().clear(); }
    }
}

pub mod bundle2 {
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    static FILES: Mutex<Option<BTreeMap<String, Vec<u8>>>> = Mutex::new(None);
    pub fn reset_files() { *FILES.lock().unwrap() = Some(BTreeMap::new()); }
    pub fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }
    pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
        let b = s.trim().as_bytes();
        if b.len() % 2 != 0 { return None; }
        let nib = |c: u8| -> Option<u8> {
            match c { b'0'..=b'9' => Some(c - b'0'),
                      b'a'..=b'f' => Some(c - b'a' + 10),
                      b'A'..=b'F' => Some(c - b'A' + 10), _ => None }
        };
        let mut out = Vec::new();
        for i in (0..b.len()).step_by(2) { out.push((nib(b[i])? << 4) | nib(b[i + 1])?); }
        Some(out)
    }
    pub fn read_kv(path: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Some(data) = FILES.lock().unwrap().as_ref().and_then(|m| m.get(path).cloned()) {
            for line in String::from_utf8_lossy(&data).lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') { continue; }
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
        let text: String = kv.iter().map(|(k, v)| format!("{}={}\n", k, v)).collect();
        FILES.lock().unwrap().get_or_insert_with(BTreeMap::new)
            .insert(path.to_string(), text.into_bytes());
        true
    }
    pub fn fmt_ipv4(ip: crate::net::Ipv4Address) -> String {
        let b = ip.as_bytes();
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    }
    pub fn ensure_network() -> bool { true }
    pub fn tcp_recv_available(id: crate::net::tcp::ConnectionId, into: &mut Vec<u8>) -> usize {
        let mut buf = [0u8; 4096];
        let mut total = 0usize;
        for _ in 0..256 {
            match crate::net::tcp::receive(id, &mut buf) {
                Ok(n) if n > 0 => {
                    let n = n.min(buf.len());
                    into.extend_from_slice(&buf[..n]);
                    total = total.saturating_add(n);
                    if n < buf.len() { break; }
                }
                _ => break,
            }
        }
        total
    }
    pub use crate::vnc;
}
pub use bundle2::{ensure_network, fmt_ipv4, hex_decode, hex_encode, kv_get, read_kv, tcp_recv_available, write_kv};
#[path = "../kernel/src/common/bundle2/vnc.rs"]
pub mod vnc;


use drivers::input;
use net::tcp;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($n:expr, $c:expr) => {
        if $c { unsafe { PASS += 1 } }
        else { unsafe { FAIL += 1 } std::println!("FAIL {}", $n); }
    };
}

/// Deterministic seeded RNG (Jeff boundary method).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 { self.next() % n }
}

fn reset_all(now: u64) {
    vnc::handle_command("disable");
    vnc::handle_command("password clear");
    vnc::handle_command("none off");
    vnc::handle_command("kick");
    bundle2::reset_files();
    tcp::reset();
    drivers::timer::set_ms(now);
    drivers::vesa::set_size(128, 64);
    platform::reset_clipboard();
    input::reset();
    desktop::ui::reset();
    crypto::rng::reset();
}

/// Drive one connection to the Auth stage (password mode).
/// Returns the 16-byte challenge the server sent.
fn to_auth(seq: u32) -> Vec<u8> {
    tcp::inject(vnc::PORT, seq, b"RFB 003.008\n");
    vnc::poll();
    tcp::feed(seq, &[19]);
    vnc::poll();
    tcp::feed(seq, &[0, 2]);
    vnc::poll();
    tcp::clear_sent();
    tcp::feed(seq, &261u32.to_be_bytes());
    vnc::poll();
    let sent = tcp::sent_to(seq);
    // ack byte 1, then the 16-byte challenge
    sent.get(1..17).map(|s| s.to_vec()).unwrap_or_default()
}

fn auth_reply(challenge: &[u8], password: &[u8]) -> Vec<u8> {
    let key = vnc::vnc_key(password);
    let mut out = Vec::new();
    for half in 0..2 {
        let block: [u8; 8] = challenge[half * 8..half * 8 + 8].try_into().unwrap();
        out.extend_from_slice(&vnc::des_encrypt_block(&key, &block));
    }
    out
}

/// Drive one connection to Active in none-auth mode.
fn to_active_none(seq: u32) {
    tcp::inject(vnc::PORT, seq, b"RFB 003.008\n");
    vnc::poll();
    tcp::feed(seq, &[19]);
    vnc::poll();
    tcp::feed(seq, &[0, 2]);
    vnc::poll();
    tcp::feed(seq, &260u32.to_be_bytes());
    vnc::poll();
    tcp::feed(seq, &[1]); // ClientInit shared
    vnc::poll();
}

fn key_event(down: bool, keysym: u32) -> Vec<u8> {
    let mut m = vec![4u8, down as u8, 0, 0];
    m.extend_from_slice(&keysym.to_be_bytes());
    m
}

fn main() {
    let mut rng = Rng(0x35_564e_4300_0001);

    // ---------- pure functions ----------
    let cipher = vnc::des_encrypt_block(
        &[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF], b"Now is t");
    check!("des fips vector", bundle2::hex_encode(&cipher) == "3fa40e8a984d4815");
    // vnc_key length boundaries 0/7/8/9 + random + extremes
    check!("vnc_key empty", vnc::vnc_key(b"") == [0; 8]);
    check!("vnc_key 7", vnc::vnc_key(b"1234567")[7] == 0);
    check!("vnc_key 8", vnc::vnc_key(b"12345678")[7] == b'8'.reverse_bits());
    check!("vnc_key 9 truncates", vnc::vnc_key(b"123456789") == vnc::vnc_key(b"12345678"));
    for _ in 0..3 {
        let len = 1 + rng.below(24) as usize;
        let pw: Vec<u8> = (0..len).map(|_| rng.below(256) as u8).collect();
        let key = vnc::vnc_key(&pw);
        let ok = (0..8).all(|i| key[i] == pw.get(i).copied().unwrap_or(0).reverse_bits());
        check!("vnc_key seeded random", ok);
    }
    check!("server format", { let f = vnc::server_format();
        f.bpp == 32 && f.depth == 24 && f.red_shift == 16 && f.bytes_per_pixel() == 4 });

    // convert_pixels: reference model + boundaries + random
    let fmt565 = vnc::PixelFormat { bpp: 16, depth: 16, big_endian: true, true_colour: true,
        red_max: 31, green_max: 63, blue_max: 31, red_shift: 11, green_shift: 5, blue_shift: 0 };
    let mut out = Vec::new();
    vnc::convert_pixels(&[0xFFFF0000, 0xFF00FF00, 0xFF0000FF, 0, 0xFFFFFFFF], &fmt565, &mut out);
    check!("convert 565 extremes", out == vec![0xF8, 0x00, 0x07, 0xE0, 0x00, 0x1F, 0, 0, 0xFF, 0xFF]);
    for _ in 0..3 {
        let px: Vec<u32> = (0..37).map(|_| rng.next() as u32).collect();
        let mut got = Vec::new();
        vnc::convert_pixels(&px, &fmt565, &mut got);
        let mut want = Vec::new();
        for &p in &px {
            let r = ((p >> 16) & 0xFF) * 31 / 255;
            let g = ((p >> 8) & 0xFF) * 63 / 255;
            let b = (p & 0xFF) * 31 / 255;
            want.extend_from_slice(&(((r << 11) | (g << 5) | b) as u16).to_be_bytes());
        }
        check!("convert 565 seeded random", got == want);
    }
    // Invalid direct format: shift 31 ok, 32/255 must not panic
    for shift in [31u8, 32, 128, 255] {
        let bad = vnc::PixelFormat { red_shift: shift, ..vnc::server_format() };
        let r = std::panic::catch_unwind(|| {
            let mut o = Vec::new();
            vnc::convert_pixels(&[0xFF804020], &bad, &mut o);
            o
        });
        check!("convert shift no panic", r.map(|o| o.len() == 4).unwrap_or(false));
    }

    // keysym boundaries
    check!("keysym 0x1f none", vnc::keysym_to_event(0x1F, true, 0).is_none());
    check!("keysym space", vnc::keysym_to_event(0x20, true, 0).unwrap().ascii == b' ');
    check!("keysym tilde", vnc::keysym_to_event(0x7E, true, 0).unwrap().ascii == b'~');
    check!("keysym 0x7f none", vnc::keysym_to_event(0x7F, true, 0).is_none());
    check!("keysym 0xa0", vnc::keysym_to_event(0xA0, true, 0).unwrap().unicode == 0xA0);
    check!("keysym 0xff", vnc::keysym_to_event(0xFF, true, 0).unwrap().unicode == 0xFF);
    check!("keysym 0x100 none", vnc::keysym_to_event(0x100, true, 0).is_none());
    check!("keysym F1", vnc::keysym_to_event(0xFFBE, true, 0).unwrap().keycode == 0x3B);
    check!("keysym F12", vnc::keysym_to_event(0xFFC9, true, 0).unwrap().keycode == 0x58);
    check!("keysym F13 unmapped", vnc::keysym_to_event(0xFFCA, true, 0).is_none());
    check!("keysym KP0", vnc::keysym_to_event(0xFFB0, true, 0).unwrap().ascii == b'0');
    check!("keysym KP9", vnc::keysym_to_event(0xFFB9, true, 0).unwrap().ascii == b'9');
    check!("keysym unicode min", vnc::keysym_to_event(0x0100_0020, true, 0).is_some());
    check!("keysym unicode below min", vnc::keysym_to_event(0x0100_001F, true, 0).is_none());
    check!("keysym unicode surrogate", vnc::keysym_to_event(0x0100_D800, true, 0).is_none());
    check!("keysym unicode max", vnc::keysym_to_event(0x0110_FFFF, true, 0).is_some());
    check!("keysym unicode above max", vnc::keysym_to_event(0x0111_0000, true, 0).is_none());
    check!("keysym u32 max none", vnc::keysym_to_event(u32::MAX, true, 0).is_none());
    check!("keysym 0 none", vnc::keysym_to_event(0, true, 0).is_none());
    for _ in 0..3 {
        let ks = 0x20 + rng.below(0x5F) as u32;
        check!("keysym ascii random", vnc::keysym_to_event(ks, true, 0).unwrap().ascii == ks as u8);
    }

    // changed_tiles: normal, overflow rect, short slices, random
    let prev = vec![0u32; 128 * 64];
    let mut cur = prev.clone(); cur[0] = 1; cur[10 * 128 + 100] = 2; cur[63 * 128 + 127] = 3;
    check!("tiles two", vnc::changed_tiles(&prev, &cur, 128, 64, (0, 0, 128, 64)).len() == 2);
    check!("tiles none", vnc::changed_tiles(&prev, &prev, 128, 64, (0, 0, 128, 64)).is_empty());
    check!("tiles rect clip", vnc::changed_tiles(&prev, &cur, 128, 64, (120, 60, 64, 64))
        == vec![(120, 60, 8, 4)]);
    for rect in [(u32::MAX, 0, 2, 64), (0, u32::MAX, 64, 2),
                 (u32::MAX - 1, u32::MAX - 1, u32::MAX, u32::MAX),
                 (128, 0, 64, 64), (0, 64, 64, 64), (0, 0, 0, 64), (0, 0, 64, 0)] {
        let r = std::panic::catch_unwind(|| vnc::changed_tiles(&prev, &cur, 128, 64, rect));
        check!("tiles extreme rect no panic empty", r.map(|t| t.is_empty()).unwrap_or(false));
    }
    for (p, c) in [(vec![0u32; 10], vec![0u32; 10]), (vec![], vec![0u32; 10]),
                   (vec![0u32; 128 * 64 - 1], vec![0u32; 128 * 64 - 1])] {
        let r = std::panic::catch_unwind(|| vnc::changed_tiles(&p, &c, 128, 64, (0, 0, 128, 64)));
        check!("tiles short slices no panic empty", r.map(|t| t.is_empty()).unwrap_or(false));
    }
    for _ in 0..3 {
        let (w, h) = (130u32, 70u32);
        let p: Vec<u32> = (0..w * h).map(|_| rng.below(3) as u32).collect();
        let mut c = p.clone();
        for _ in 0..20 { let i = rng.below((w * h) as u64) as usize; c[i] ^= 1; }
        let tiles = vnc::changed_tiles(&p, &c, w, h, (0, 0, w, h));
        // brute force: every changed pixel inside some tile,
        // every tile contains a changed pixel
        let mut ok = true;
        for y in 0..h { for x in 0..w {
            if p[(y * w + x) as usize] != c[(y * w + x) as usize]
                && !tiles.iter().any(|&(tx, ty, tw, th)| x >= tx && x < tx + tw && y >= ty && y < ty + th) {
                ok = false;
            }
        } }
        for &(tx, ty, tw, th) in &tiles {
            if !(ty..ty + th).any(|y| (tx..tx + tw).any(|x| p[(y * w + x) as usize] != c[(y * w + x) as usize])) {
                ok = false;
            }
        }
        check!("tiles seeded random brute force", ok);
    }

    // ---------- protocol: version parse ----------
    reset_all(1_000_000);
    vnc::handle_command("none on");
    vnc::handle_command("enable");
    check!("enable none", vnc::enabled());
    for (seq, ver, want_list) in [
        (1u32, &b"RFB 003.008\n"[..], true),
        (2, &b"RFB 003.003\n"[..], false), // 3.3: u32 sec type, not list
        (3, &b"RFB 003.007\n"[..], true),
        (4, &b"RFB 003.00x\n"[..], false), // garbage minor: must drop
        (5, &b"RFB 00x.008\n"[..], false),
        (6, &b"RFB 002.008\n"[..], false),
        (7, &b"RFB 004.008\n"[..], false),
        (8, &b"RFB 003.999\n"[..], true),
        (9, &b"RFB 003.000\n"[..], false),
    ] {
        tcp::clear_sent();
        tcp::inject(vnc::PORT, seq, ver);
        vnc::poll();
        let sent = tcp::sent_to(seq);
        let got_list = sent.windows(2).any(|w| w == [1, 19]);
        check!("version parse", got_list == want_list);
        if seq == 4 || seq == 5 || seq == 6 || seq == 7 {
            check!("version garbage dropped", tcp::is_closed(seq));
        }
        vnc::handle_command("kick");
        tcp::reset();
    }

    // ---------- lockout: held connections cannot bypass ----------
    reset_all(2_000_000);
    vnc::handle_command("password hunter2x");
    vnc::handle_command("enable");
    let mut challenges = Vec::new();
    for seq in 11..15 { challenges.push(to_auth(seq)); }
    check!("challenges issued", challenges.iter().all(|c| c.len() == 16));
    for seq in 11..14 {
        tcp::feed(seq, &[0u8; 16]); // wrong response
        vnc::poll();
    }
    // 4th held connection tries the CORRECT password during lockout
    tcp::clear_sent();
    tcp::feed(14, &auth_reply(&challenges[3], b"hunter2x"));
    vnc::poll();
    let sent = tcp::sent_to(14);
    check!("lockout held conn correct pw rejected",
        sent.starts_with(&1u32.to_be_bytes()) && tcp::is_closed(14));
    // new connection during lockout: failure, no security list
    tcp::clear_sent();
    tcp::inject(vnc::PORT, 15, b"RFB 003.008\n");
    vnc::poll();
    let sent = tcp::sent_to(15);
    check!("lockout new conn refused", !sent.windows(2).any(|w| w == [1, 19]));
    // 29_999 ms later still locked; at exactly +30_000 allowed
    drivers::timer::advance_ms(29_999);
    tcp::clear_sent();
    tcp::inject(vnc::PORT, 16, b"RFB 003.008\n");
    vnc::poll();
    check!("lockout limit-1 still locked",
        !tcp::sent_to(16).windows(2).any(|w| w == [1, 19]));
    drivers::timer::advance_ms(1);
    tcp::clear_sent();
    tcp::inject(vnc::PORT, 17, b"RFB 003.008\n");
    vnc::poll();
    check!("lockout limit expired allowed",
        tcp::sent_to(17).windows(2).any(|w| w == [1, 19]));
    vnc::handle_command("kick");

    // 2 fails do not lock out; correct password then works
    reset_all(3_000_000);
    vnc::handle_command("password hunter2x");
    vnc::handle_command("enable");
    for seq in 21..23 {
        let _ = to_auth(seq);
        tcp::feed(seq, &[0u8; 16]);
        vnc::poll();
    }
    let ch = to_auth(23);
    tcp::clear_sent();
    tcp::feed(23, &auth_reply(&ch, b"hunter2x"));
    vnc::poll();
    check!("two fails then correct ok", tcp::sent_to(23).starts_with(&0u32.to_be_bytes()));

    // ---------- config change: mid-handshake + active viewer ----------
    reset_all(4_000_000);
    vnc::handle_command("none on");
    vnc::handle_command("enable");
    // conn 31 completes none-auth subtype+TLS, stops before ClientInit
    tcp::inject(vnc::PORT, 31, b"RFB 003.008\n");
    vnc::poll();
    tcp::feed(31, &[19]); vnc::poll();
    tcp::feed(31, &[0, 2]); vnc::poll();
    tcp::feed(31, &260u32.to_be_bytes());
    vnc::poll();
    // admin sets a password before ClientInit
    vnc::handle_command("password hunter2x");
    tcp::clear_sent();
    tcp::feed(31, &[1]);
    vnc::poll();
    check!("password set mid-handshake blocks none-auth",
        !tcp::sent_to(31).windows(6).any(|w| w == b"LenaOS\0" || w.windows(6).any(|x| x == b"LenaOS"))
            && tcp::is_closed(31));

    reset_all(5_000_000);
    vnc::handle_command("none on");
    vnc::handle_command("enable");
    to_active_none(32);
    check!("none viewer active", vnc::status_line().contains("viewers=1"));
    vnc::handle_command("password hunter2x");
    check!("password set kicks active viewer",
        vnc::status_line().contains("viewers=0") && tcp::is_closed(32));

    reset_all(6_000_000);
    vnc::handle_command("password hunter2x");
    vnc::handle_command("enable");
    let ch = to_auth(33);
    tcp::feed(33, &auth_reply(&ch, b"hunter2x"));
    vnc::poll();
    tcp::feed(33, &[1]);
    vnc::poll();
    check!("password viewer active", vnc::status_line().contains("viewers=1"));
    vnc::handle_command("password different");
    check!("password rotation kicks viewer", vnc::status_line().contains("viewers=0"));

    // ---------- modifier aliasing ----------
    reset_all(7_000_000);
    vnc::handle_command("none on");
    vnc::handle_command("enable");
    to_active_none(41);
    input::reset();
    tcp::feed(41, &key_event(true, 0xFFE1)); // Shift_L down
    tcp::feed(41, &key_event(true, 0xFFE2)); // Shift_R down
    tcp::feed(41, &key_event(false, 0xFFE1)); // Shift_L up
    tcp::feed(41, &key_event(true, b'A' as u32));
    vnc::poll();
    let keys = input::keys();
    check!("shift still held via other side",
        keys.last().map(|k| k.modifiers & input::MOD_SHIFT != 0).unwrap_or(false));
    tcp::feed(41, &key_event(false, 0xFFE2)); // Shift_R up
    tcp::feed(41, &key_event(true, b'a' as u32));
    vnc::poll();
    let keys = input::keys();
    check!("shift cleared after both released",
        keys.last().map(|k| k.modifiers & input::MOD_SHIFT == 0).unwrap_or(false));
    // Super (MOD_ALT) released while Alt held
    input::reset();
    tcp::feed(41, &key_event(true, 0xFFE9)); // Alt_L
    tcp::feed(41, &key_event(true, 0xFFEB)); // Super_L
    tcp::feed(41, &key_event(false, 0xFFEB));
    tcp::feed(41, &key_event(true, b'x' as u32));
    vnc::poll();
    let keys = input::keys();
    check!("alt still held after super release",
        keys.last().map(|k| k.modifiers & input::MOD_ALT != 0).unwrap_or(false));

    // ---------- empty / off-screen update request ----------
    tcp::clear_sent();
    let mut req = vec![3u8, 0];
    for v in [0u16, 0, 0, 64] { req.extend_from_slice(&v.to_be_bytes()); }
    tcp::feed(41, &req);
    vnc::poll();
    check!("empty rect gets empty update", tcp::sent_to(41) == vec![0, 0, 0, 0]);
    tcp::clear_sent();
    let mut req = vec![3u8, 0];
    for v in [500u16, 500, 10, 10] { req.extend_from_slice(&v.to_be_bytes()); }
    tcp::feed(41, &req);
    vnc::poll();
    check!("off-screen rect gets empty update", tcp::sent_to(41) == vec![0, 0, 0, 0]);
    // normal full request still works afterwards
    tcp::clear_sent();
    let mut req = vec![3u8, 0];
    for v in [0u16, 0, 128, 64] { req.extend_from_slice(&v.to_be_bytes()); }
    tcp::feed(41, &req);
    vnc::poll();
    let sent = tcp::sent_to(41);
    check!("full update after empty", sent.len() == 4 + 12 + 128 * 64 * 4
        && sent[2..4] == [0, 1]);

    // ---------- SetPixelFormat depth validation ----------
    for (seq, depth, want_alive) in [(51u32, 24u8, true), (52, 32, true),
                                     (53, 33, false), (54, 0, false), (55, 255, false)] {
        reset_all(8_000_000 + seq as u64 * 1000);
        vnc::handle_command("none on");
        vnc::handle_command("enable");
        to_active_none(seq);
        let mut m = vec![0u8, 0, 0, 0, 32, depth, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0];
        tcp::feed(seq, &m);
        vnc::poll();
        check!("pixel format depth gate", tcp::is_closed(seq) != want_alive);
        m.clear();
    }

    // ---------- SetEncodings + cut text boundaries ----------
    reset_all(9_000_000);
    vnc::handle_command("none on");
    vnc::handle_command("enable");
    to_active_none(61);
    for count in [255u16, 256] {
        let mut m = vec![2u8, 0];
        m.extend_from_slice(&count.to_be_bytes());
        m.extend(std::iter::repeat(0u8).take(count as usize * 4));
        tcp::feed(61, &m);
        vnc::poll();
        check!("encodings count in range alive", !tcp::is_closed(61));
    }
    let mut m = vec![2u8, 0];
    m.extend_from_slice(&257u16.to_be_bytes());
    m.extend(std::iter::repeat(0u8).take(257 * 4));
    tcp::feed(61, &m);
    vnc::poll();
    check!("encodings 257 dropped", tcp::is_closed(61));

    for (seq, len, want_alive) in [(62u32, 59_999usize, true), (63, 60_000, true),
                                   (64, 60_001, false), (65, u32::MAX as usize, false)] {
        reset_all(10_000_000 + seq as u64 * 1000);
        vnc::handle_command("none on");
        vnc::handle_command("enable");
        to_active_none(seq);
        let mut m = vec![6u8, 0, 0, 0];
        m.extend_from_slice(&(len as u32).to_be_bytes());
        if len <= 60_000 { m.extend(std::iter::repeat(b'x').take(len)); }
        tcp::feed(seq, &m);
        vnc::poll();
        check!("cut text length gate", tcp::is_closed(seq) != want_alive);
        if want_alive {
            check!("cut text clipboard stored", platform::clipboard_get().len() == len);
        }
    }
    // seeded-random cut lengths in range
    for i in 0..3 {
        let seq = 70 + i;
        let len = rng.below(60_001) as usize;
        reset_all(11_000_000 + seq as u64 * 1000);
        vnc::handle_command("none on");
        vnc::handle_command("enable");
        to_active_none(seq);
        let mut m = vec![6u8, 0, 0, 0];
        m.extend_from_slice(&(len as u32).to_be_bytes());
        m.extend(std::iter::repeat(b'y').take(len));
        tcp::feed(seq, &m);
        vnc::poll();
        check!("cut text random in range", !tcp::is_closed(seq)
            && platform::clipboard_get().len() == len);
    }

    // ---------- framebuffer dimension cap ----------
    for (seq, w, h, want_active) in [
        (81u32, 4096u32, 4096u32, true),   // exactly pixel cap
        (82, 4097, 4096, false),           // cap + 4096 pixels
        (83, 16384, 1024, true),           // dim limit, pixel cap
        (84, 16385, 16, false),            // dim limit + 1
        (85, 65536, 16, false),            // u16 truncation case
        (86, 128, 64, true),
    ] {
        reset_all(12_000_000 + seq as u64 * 1000);
        drivers::vesa::set_size(w, h);
        vnc::handle_command("none on");
        vnc::handle_command("enable");
        to_active_none(seq);
        check!("framebuffer dims gate",
            vnc::status_line().contains("viewers=1") == want_active);
    }

    // ---------- shared / non-shared pin ----------
    reset_all(13_000_000);
    vnc::handle_command("none on");
    vnc::handle_command("enable");
    to_active_none(91);
    to_active_none(92); // shared while busy: refused
    check!("shared refused while busy", tcp::is_closed(92)
        && vnc::status_line().contains("viewers=1"));
    // non-shared kicks
    tcp::inject(vnc::PORT, 93, b"RFB 003.008\n");
    vnc::poll();
    tcp::feed(93, &[19]); vnc::poll();
    tcp::feed(93, &[0, 2]); vnc::poll();
    tcp::feed(93, &260u32.to_be_bytes()); vnc::poll();
    tcp::feed(93, &[0]); // ClientInit non-shared
    vnc::poll();
    check!("non-shared kicks previous", tcp::is_closed(91)
        && vnc::status_line().contains("viewers=1"));

    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 { std::process::exit(1); }
}
