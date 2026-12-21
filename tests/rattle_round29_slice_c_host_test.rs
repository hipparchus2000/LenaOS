//! Host regression tests for the Rattle round 29
//! slice C bug merge-backs (opus-hybrid, bundle2-touch,
//! bundle2-notify). Reproduced pre-fix on contract-
//! stripped Rattle with overflow-checks on:
//!   - touch: HID usage range ending at u32::MAX
//!     panicked (u += 1 overflow); report_count =
//!     u32::MAX hung the descriptor parser (untrusted
//!     USB descriptor); gesture feed at i32 extremes
//!     panicked (sub/abs overflow); osk_hit on an 85px
//!     screen divided by zero (key width 0); map_point/
//!     osk_rect/osk_button_rect/draw_osk at i32::MIN
//!     panicked (sub overflow); NaN margin from config
//!     was accepted.
//!   - notify: toast_rects(i32::MIN, ..) panicked;
//!     HTTP Content-Length: u64::MAX panicked in
//!     poll_http (hend + 4 + want overflow).
//!   - opus-hybrid: decode_plc(usize::MAX/2, 2)
//!     panicked on samples * channels capacity
//!     overflow; counters/indexing hardened the same
//!     way (regression: tests/opus_hybrid_host_test.rs
//!     and opus_plc_host_test.rs, run with this slice).
//! GUIDs (LENAOS-LINK): touch
//! 95b4a1bf-a13d-5bb5-8f79-301b8af2381f, notify
//! 9b8cf857-bf3c-5192-8bf0-e194ab8cee8d, opus-hybrid
//! 9ce8f784-a34f-538d-9dd6-565ed085bd5d.
//! The real kernel touch/notify modules are included
//! with host stubs for their edges (in-memory FS,
//! recording net/drivers, real SHA-256/HMAC boundary).
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round29_slice_c_host_test.rs \
//!     -o /tmp/r29c && timeout 60 /tmp/r29c
//! Boundary method (Jeff): limit-1/limit/limit+1,
//! seeded-random in-range, storage extremes, halfway.

extern crate alloc;
extern crate self as spin;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}

pub struct Mutex<T>(std::sync::Mutex<T>);
impl<T> Mutex<T> {
    pub const fn new(v: T) -> Self { Self(std::sync::Mutex::new(v)) }
    pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
        self.0.lock().unwrap()
    }
}

pub mod fs {
    pub mod boot_disk {
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        static FILES: Mutex<BTreeMap<String, Vec<u8>>> = Mutex::new(BTreeMap::new());
        pub fn reset() { FILES.lock().unwrap().clear(); }
        pub fn seed(path: &str, data: &[u8]) {
            FILES.lock().unwrap().insert(path.to_string(), data.to_vec());
        }
        pub fn snapshot(path: &str) -> Option<Vec<u8>> {
            FILES.lock().unwrap().get(path).cloned()
        }
        pub fn read_file(path: &str) -> Option<Vec<u8>> { snapshot(path) }
        pub fn write_file(path: &str, data: &[u8]) -> bool {
            seed(path, data);
            true
        }
    }
}


pub mod net {
    use std::sync::Mutex;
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
    #[derive(Debug, Clone, Copy)]
    pub struct Config { pub ip: Ipv4Address }
    static IP: Mutex<[u8; 4]> = Mutex::new([0, 0, 0, 0]);
    pub fn get_config() -> Config { Config { ip: Ipv4Address(*IP.lock().unwrap()) } }
    pub fn set_ip(b: [u8; 4]) { *IP.lock().unwrap() = b; }
    pub mod tcp {
        use super::Port;
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct ConnectionId { pub remote_addr: super::Ipv4Address, pub remote_port: super::Port, pub seq: u32 }
        impl ConnectionId {
            pub fn new(seq: u32) -> Self {
                Self { remote_addr: super::Ipv4Address::new([10,0,0,9]), remote_port: super::Port::new(40000u16.wrapping_add(seq as u16)), seq }
            }
        }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum TcpState { Established, Closed, LastAck }
        static ESTABLISHED: Mutex<Vec<(u16, ConnectionId)>> = Mutex::new(Vec::new());
        static INBOX: Mutex<BTreeMap<ConnectionId, Vec<u8>>> = Mutex::new(BTreeMap::new());
        static SENT: Mutex<Vec<(ConnectionId, Vec<u8>)>> = Mutex::new(Vec::new());
        static STATES: Mutex<BTreeMap<ConnectionId, TcpState>> = Mutex::new(BTreeMap::new());
        static LISTENING: Mutex<Vec<u16>> = Mutex::new(Vec::new());
        pub fn reset() {
            ESTABLISHED.lock().unwrap().clear(); INBOX.lock().unwrap().clear(); SENT.lock().unwrap().clear();
            STATES.lock().unwrap().clear(); LISTENING.lock().unwrap().clear();
        }
        pub fn inject(port: u16, seq: u32, data: &[u8]) {
            let id = ConnectionId::new(seq);
            ESTABLISHED.lock().unwrap().push((port, id));
            INBOX.lock().unwrap().entry(id).or_default().extend_from_slice(data);
            STATES.lock().unwrap().insert(id, TcpState::Established);
        }
        pub fn sent() -> Vec<(ConnectionId, Vec<u8>)> { SENT.lock().unwrap().clone() }
        pub fn listening() -> Vec<u16> { LISTENING.lock().unwrap().clone() }
        pub fn listen(port: Port) -> Result<(), String> {
            LISTENING.lock().unwrap().push(port.as_u16());
            Ok(())
        }
        pub fn unlisten(port: Port) {
            let mut l = LISTENING.lock().unwrap();
            for _ in 0..l.len() {
                if let Some(pos) = l.iter().position(|p| *p == port.as_u16()) {
                    l.remove(pos);
                } else { break; }
            }
        }
        pub fn close(id: ConnectionId) -> Result<(), String> {
            STATES.lock().unwrap().insert(id, TcpState::Closed);
            Ok(())
        }
        pub fn send(id: ConnectionId, data: &[u8]) -> Result<usize, String> {
            SENT.lock().unwrap().push((id, data.to_vec()));
            Ok(data.len())
        }
        pub fn receive(id: ConnectionId, buf: &mut [u8]) -> Result<usize, String> {
            let mut inbox = INBOX.lock().unwrap();
            let q = inbox.entry(id).or_default();
            let n = q.len().min(buf.len());
            for i in 0..n {
                if let Some(slot) = buf.get_mut(i) {
                    *slot = q.get(i).copied().unwrap_or(0);
                }
            }
            q.drain(..n);
            Ok(n)
        }
        pub fn established_on(port: Port) -> Vec<ConnectionId> {
            let est = ESTABLISHED.lock().unwrap();
            let mut out = Vec::new();
            for i in 0..est.len() {
                if let Some((p, id)) = est.get(i).copied() {
                    if p == port.as_u16() { out.push(id); }
                }
            }
            out
        }
        pub fn state(id: ConnectionId) -> Option<TcpState> {
            STATES.lock().unwrap().get(&id).copied()
        }
    }
    pub mod udp {
        use super::{Ipv4Address, Port};
        use std::sync::Mutex;
        static INBOX: Mutex<Vec<(u16, Ipv4Address, Port, Vec<u8>)>> = Mutex::new(Vec::new());
        static SENT: Mutex<Vec<(u16, Ipv4Address, u16, Vec<u8>)>> = Mutex::new(Vec::new());
        static BOUND: Mutex<Vec<u16>> = Mutex::new(Vec::new());
        pub fn reset() { INBOX.lock().unwrap().clear(); SENT.lock().unwrap().clear(); BOUND.lock().unwrap().clear(); }
        pub fn inject(port: u16, src: [u8; 4], src_port: u16, data: &[u8]) {
            INBOX.lock().unwrap().push((port, Ipv4Address::new(src), Port::new(src_port), data.to_vec()));
        }
        pub fn sent() -> Vec<(u16, Ipv4Address, u16, Vec<u8>)> { SENT.lock().unwrap().clone() }
        pub fn bound() -> Vec<u16> { BOUND.lock().unwrap().clone() }
        pub fn bind(port: Port) -> Result<(), String> {
            BOUND.lock().unwrap().push(port.as_u16());
            Ok(())
        }
        pub fn close(port: Port) {
            let mut b = BOUND.lock().unwrap();
            for _ in 0..b.len() {
                if let Some(pos) = b.iter().position(|p| *p == port.as_u16()) {
                    b.remove(pos);
                } else { break; }
            }
        }
        pub fn receive_from(port: Port, buf: &mut [u8]) -> Option<(Ipv4Address, Port, usize)> {
            let mut inbox = INBOX.lock().unwrap();
            let mut idx = None;
            for i in 0..inbox.len() {
                if let Some((p, _, _, _)) = inbox.get(i) {
                    if *p == port.as_u16() { idx = Some(i); break; }
                }
            }
            let (_, src, src_port, data) = inbox.remove(idx?);
            let n = data.len().min(buf.len());
            for i in 0..n {
                if let Some(slot) = buf.get_mut(i) {
                    *slot = data.get(i).copied().unwrap_or(0);
                }
            }
            Some((src, src_port, n))
        }
        pub fn send_to(port: Port, dst: Ipv4Address, dst_port: Port, data: &[u8]) -> Result<usize, String> {
            SENT.lock().unwrap().push((port.as_u16(), dst, dst_port.as_u16(), data.to_vec()));
            Ok(data.len())
        }
    }
    pub fn reset_all() { set_ip([0, 0, 0, 0]); tcp::reset(); udp::reset(); }
}


pub mod crypto {
    pub mod sha256 {
        // Real SHA-256 (boundary copy; vectors are
        // checked). Vault round 26 proved form
        // verbatim: counted padding/block loops,
        // wrapping bitlen, saturating block guard;
        // loop invariants in proofs/Invariants.antt.
        const K: [u32; 64] = [
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
        pub fn hash(data: &[u8]) -> [u8; 32] {
            let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
            let bitlen = (data.len() as u64).wrapping_mul(8);
            let mut msg = data.to_vec();
            msg.push(0x80);
            for _ in 0..(56 + 64 - msg.len() % 64) % 64 { msg.push(0); }
            msg.extend_from_slice(&bitlen.to_be_bytes());
            // Counted form of chunks_exact(64): the guard
            // base+64 <= len is the index fact the tactic
            // needs (chunk length was not known to it).
            let mut base = 0usize;
            for _block in 0..msg.len() {
                // saturating form: same break condition,
                // no base + 64 overflow goal (round 22).
                if msg.len().saturating_sub(base) < 64 { break; }
                let mut w = [0u32; 64];
                for i in 0..16 { w[i] = u32::from_be_bytes([msg[base+i*4],msg[base+i*4+1],msg[base+i*4+2],msg[base+i*4+3]]); }
                for i in 16..64 {
                    let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
                    let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
                    w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
                }
                let (mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh) = (h[0],h[1],h[2],h[3],h[4],h[5],h[6],h[7]);
                for i in 0..64 {
                    let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                    let ch = (e & f) ^ ((!e) & g);
                    let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
                    let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                    let maj = (a & b) ^ (a & c) ^ (b & c);
                    let t2 = s0.wrapping_add(maj);
                    hh = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2);
                }
                h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
                h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
                h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
                h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
                base += 64;
            }
            let mut out = [0u8; 32];
            for i in 0..8 { out[i*4..i*4+4].copy_from_slice(&h[i].to_be_bytes()); }
            out
        }

        pub fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
            let mut k = [0u8; 64];
            if key.len() > 64 {
                k[..32].copy_from_slice(&hash(key));
            } else {
                for i in 0..key.len() {
                    if let Some(slot) = k.get_mut(i) {
                        *slot = key.get(i).copied().unwrap_or(0);
                    }
                }
            }
            let mut inner: Vec<u8> = Vec::new();
            for i in 0..64 {
                inner.push(k.get(i).copied().unwrap_or(0) ^ 0x36);
            }
            inner.extend_from_slice(msg);
            let ih = hash(&inner);
            let mut outer: Vec<u8> = Vec::new();
            for i in 0..64 {
                outer.push(k.get(i).copied().unwrap_or(0) ^ 0x5c);
            }
            outer.extend_from_slice(&ih);
            hash(&outer)
        }
    }

    pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() { return false; }
        let mut diff = 0u8;
        for i in 0..a.len() {
            diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
        }
        diff == 0
    }
    pub mod rng {
        use std::sync::Mutex;
        static STATE: Mutex<u64> = Mutex::new(0x9E37_79B9_7F4A_7C15);
        pub fn reset() { *STATE.lock().unwrap() = 0x9E37_79B9_7F4A_7C15; }
        pub fn random_u64() -> u64 {
            let mut s = STATE.lock().unwrap();
            *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17;
            *s
        }
        pub fn fill_bytes(out: &mut [u8]) {
            for i in 0..out.len() {
                if i % 8 == 0 {
                    let v = random_u64().to_le_bytes();
                    for j in 0..8 {
                        if let Some(slot) = out.get_mut(i.saturating_add(j)) {
                            *slot = v.get(j).copied().unwrap_or(0);
                        }
                    }
                }
            }
        }
    }
}


pub mod platform {
    pub mod accessibility {
        use std::sync::Mutex;
        static SAID: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
        pub fn announce(kind: &str, text: &str) {
            SAID.lock().unwrap().push((kind.to_string(), text.to_string()));
        }
        pub fn said() -> Vec<(String, String)> { SAID.lock().unwrap().clone() }
        pub fn reset() { SAID.lock().unwrap().clear(); }
    }
}

pub mod drivers {
    pub mod timer {
        use std::sync::Mutex;
        static NOW: Mutex<u64> = Mutex::new(0);
        pub fn elapsed_ms() -> u64 { *NOW.lock().unwrap() }
        pub fn set_ms(v: u64) { *NOW.lock().unwrap() = v; }
        pub fn advance_ms(v: u64) {
            let mut n = NOW.lock().unwrap();
            *n = n.saturating_add(v);
        }
        pub fn reset() { set_ms(0); }
    }
    pub mod vesa {
        #[derive(Debug, Clone)]
        pub struct VesaDriver {
            pub width: u32,
            pub height: u32,
            pub rects: Vec<(i32, i32, u32, u32, u32)>,
            pub texts: Vec<String>,
        }
        impl VesaDriver {
            pub fn new(width: u32, height: u32) -> Self {
                Self { width, height, rects: Vec::new(), texts: Vec::new() }
            }
            pub fn fill_rounded_rect_border(&mut self, x: i32, y: i32, w: u32, h: u32, _r: u32, _border: u32, fill: u32) {
                self.rects.push((x, y, w, h, fill));
            }
            pub fn draw_text_prop(&mut self, text: &str, _x: i32, _y: i32, _colour: u32, _scale: u32) {
                self.texts.push(text.to_string());
            }
        }
    }

    pub mod input {
        use std::sync::Mutex;
        static MOUSE: Mutex<Vec<(i32, i32, u8)>> = Mutex::new(Vec::new());
        pub fn inject_mouse_state(x: i32, y: i32, buttons: u8) {
            MOUSE.lock().unwrap().push((x, y, buttons));
        }
        pub fn mouse() -> Vec<(i32, i32, u8)> { MOUSE.lock().unwrap().clone() }
        pub fn reset() { MOUSE.lock().unwrap().clear(); }
    }
}

    // hex_encode: bundle2-facepin proved form
    // (counted loop, guarded get, mask-before-cast,
    // saturating capacity; invariant in proofs).
    pub fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len().saturating_mul(2));
        for i in 0..bytes.len() {
            let b = bytes.get(i).copied().unwrap_or(0);
            out.push(HEX[((b >> 4) & 0x0f) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }
    pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
        let b = s.trim().as_bytes();
        if b.len() % 2 != 0 { return None; }
        let nib = |c: u8| -> Option<u8> {
            match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                b'A'..=b'F' => Some(c - b'A' + 10),
                _ => None,
            }
        };
        let mut out = Vec::with_capacity(b.len() / 2);
        for i in 0..b.len() / 2 {
            let hi = nib(b.get(i.saturating_mul(2)).copied().unwrap_or(0))?;
            let lo = nib(b.get(i.saturating_mul(2).saturating_add(1)).copied().unwrap_or(0))?;
            out.push((hi << 4) | lo);
        }
        Some(out)
    }
    pub fn read_kv(path: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Some(data) = crate::fs::boot_disk::read_file(path) {
            let text = String::from_utf8_lossy(&data);
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') { continue; }
                if let Some((k, v)) = line.split_once('=') {
                    out.push((String::from(k.trim()), String::from(v.trim())));
                }
            }
        }
        out
    }
    pub fn kv_get<'a>(kv: &'a [(String, String)], key: &str) -> Option<&'a str> {
        for i in 0..kv.len() {
            if let Some((k, v)) = kv.get(i) {
                if k == key { return Some(v.as_str()); }
            }
        }
        None
    }
    pub fn write_kv(path: &str, kv: &[(String, String)]) -> bool {
        let mut text = String::new();
        for i in 0..kv.len() {
            if let Some((k, v)) = kv.get(i) {
                text.push_str(&format!("{}={}\n", k, v));
            }
        }
        crate::fs::boot_disk::write_file(path, text.as_bytes())
    }
    pub fn fmt_ipv4(ip: crate::net::Ipv4Address) -> String {
        let b = ip.as_bytes();
        format!("{}.{}.{}.{}",
            b.get(0).copied().unwrap_or(0), b.get(1).copied().unwrap_or(0),
            b.get(2).copied().unwrap_or(0), b.get(3).copied().unwrap_or(0))
    }
    pub fn tcp_send_all(id: crate::net::tcp::ConnectionId, data: &[u8]) -> bool {
        let chunks = data.len().saturating_add(1199) / 1200;
        for i in 0..chunks {
            let start = i.saturating_mul(1200);
            let end = start.saturating_add(1200).min(data.len());
            let chunk = data.get(start..end).unwrap_or(&[]);
            if crate::net::tcp::send(id, chunk).is_err() { return false; }
        }
        true
    }
    pub fn tcp_recv_available(id: crate::net::tcp::ConnectionId, into: &mut Vec<u8>) -> usize {
        let mut buf = [0u8; 4096];
        let mut total = 0usize;
        // Counted: each full read consumes 4096
        // queued bytes; the queue is finite, and
        // 2^20 reads is far past the 16 KiB HTTP cap
        // the caller enforces.
        for _ in 0..1048576 {
            match crate::net::tcp::receive(id, &mut buf) {
                Ok(n) if n > 0 => {
                    into.extend_from_slice(buf.get(..n).unwrap_or(&[]));
                    total = total.saturating_add(n);
                    if n < buf.len() { break; }
                }
                _ => break,
            }
        }
        total
    }
    static NET_OK: std::sync::Mutex<bool> = std::sync::Mutex::new(true);
    static NET_CALLS: std::sync::Mutex<u32> = std::sync::Mutex::new(0);
    pub fn ensure_network() -> bool {
        let mut c = NET_CALLS.lock().unwrap();
        *c = c.saturating_add(1);
        *NET_OK.lock().unwrap()
    }
    pub fn set_network_ok(v: bool) { *NET_OK.lock().unwrap() = v; }
    pub fn network_calls() -> u32 { *NET_CALLS.lock().unwrap() }



pub fn kv_set(path: &str, key: &str, value: &str) -> bool {
    let mut kv = read_kv(path);
    let mut found = false;
    for i in 0..kv.len() {
        if let Some(slot) = kv.get_mut(i) {
            if slot.0 == key { slot.1 = String::from(value); found = true; break; }
        }
    }
    if !found { kv.push((String::from(key), String::from(value))); }
    write_kv(path, &kv)
}
#[path = "../kernel/src/common/bundle2/touch.rs"]
pub mod touch;
#[path = "../kernel/src/common/bundle2/notify.rs"]
pub mod notify;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check { ($n:expr,$c:expr) => { if $c { unsafe{PASS+=1} } else { unsafe{FAIL+=1} std::println!("FAIL {}",$n); } }; }

fn main() {
    
    // touch regressions
    check!("usage range u32 MAX no panic",
        touch::parse_report_descriptor(&[0x05,0x0D,0x1B,0xFF,0xFF,0xFF,0xFF,0x2B,0xFF,0xFF,0xFF,0xFF]).is_none());
    check!("report_count u32 MAX returns",
        touch::parse_report_descriptor(&[0x75,1,0x97,0xFF,0xFF,0xFF,0xFF,0x81,0x02]).is_none());
    check!("gesture extremes", {
        let mut g = touch::GestureTracker::new();
        g.feed(true, i32::MIN, i32::MIN, 0);
        matches!(g.feed(true, i32::MAX, i32::MAX, 10),
            touch::Gesture::Drag(..) | touch::Gesture::Swipe(..))
    });
    check!("osk_hit kw zero", touch::osk_hit(85, 800, 42, 500, false, false).is_none());
    check!("descriptor round30 identity forms", {
        // long-item overshoot clamps (None, no hang);
        // sign-extend size1/2/4; report_id low byte;
        // margin extremes map in range
        let base: &[u8] = &[0x05,0x0D,0x09,0x04,0xA1,0x01,0x85,0x01,0x09,0x42,0x15,0x00,0x25,0x01,0x75,0x01,0x95,0x01,0x81,0x02,0x75,0x07,0x95,0x01,0x81,0x03,0x05,0x01,0x09,0x30,0x09,0x31,0x15,0x00,0x26,0xFF,0x0F,0x75,0x10,0x95,0x02,0x81,0x02,0xC0];
        let mut ok = touch::parse_report_descriptor(&[0xFE,200,0x00,0x05,0x0D]).is_none()
            && touch::parse_report_descriptor(&[0xFE,255]).is_none();
        let mut d = vec![0xFE,0,0x99]; d.extend_from_slice(base);
        ok = ok && touch::parse_report_descriptor(&d).map(|l| l.x.logical_max) == Some(4095);
        let pos = base.windows(3).position(|w| w == [0x26,0xFF,0x0F]).unwrap();
        let mut d = base.to_vec(); d.splice(pos..pos+3, [0x25,0x80]);
        ok = ok && touch::parse_report_descriptor(&d).map(|l| l.x.logical_max) == Some(-128);
        let mut d = base.to_vec(); d.splice(pos..pos+3, [0x26,0x00,0x80]);
        ok = ok && touch::parse_report_descriptor(&d).map(|l| l.x.logical_max) == Some(-32768);
        let mut d = base.to_vec(); d.splice(pos..pos+3, [0x27,0xFF,0xFF,0xFF,0xFF]);
        ok = ok && touch::parse_report_descriptor(&d).map(|l| l.x.logical_max) == Some(-1);
        let mut d = base.to_vec(); d.splice(pos..pos+3, [0x27,0x00,0x00,0x00,0x80]);
        ok = ok && touch::parse_report_descriptor(&d).map(|l| l.x.logical_max) == Some(i32::MIN);
        let pos = base.windows(2).position(|w| w == [0x85,0x01]).unwrap();
        let mut d = base.to_vec(); d.splice(pos..pos+2, [0x86,0x34,0x12]);
        ok = ok && touch::parse_report_descriptor(&d).map(|l| l.report_id) == Some(0x34);
        for m in [0.4f32,-1.0,1.0,f32::NAN,f32::INFINITY,f32::NEG_INFINITY] {
            let c = touch::Calibration{margin_x:m,margin_y:m,..Default::default()};
            let (px,py) = touch::map_point(&c,2048,2048,4095,4095,1280,800);
            if px<0||px>=1280||py<0||py>=800 { ok=false; }
        }
        ok
    });
    check!("osk_rect width cap boundaries (round30)", {
        // w <= 980, h == 220 (Rattle ensures): cap binds at
        // screen_w = 1060; limit-1/limit/limit+1, extremes,
        // halfway points, seeded random
        let mut ok = touch::osk_rect(1059, 800).2 == 979
            && touch::osk_rect(1060, 800).2 == 980
            && touch::osk_rect(1061, 800).2 == 980
            && touch::osk_rect(i32::MAX, i32::MAX).2 == 980
            && touch::osk_rect(i32::MIN, i32::MIN).2 <= 980
            && touch::osk_rect(i32::MIN, i32::MIN).3 == 220
            && touch::osk_rect(-1073741824, 1073741824).2 <= 980
            && touch::osk_rect(1073741824, -1073741824).2 == 980;
        let mut st = 0x9e3779b9u32;
        for _ in 0..300 {
            st = st.wrapping_mul(1664525).wrapping_add(1013904223);
            let w = (st >> 8) as i32 % 4000 - 1000;
            let r = touch::osk_rect(w, 800);
            if r.2 > 980 || r.3 != 220 { ok = false; }
        }
        ok
    });
    check!("osk/map extremes", {
        touch::osk_button_rect(i32::MIN, i32::MIN).2 == 56
            && touch::map_point(&touch::Calibration::default(), 0, 0, 0, 0, i32::MIN, i32::MIN) == (0, 0)
            && touch::osk_rect(i32::MAX, i32::MAX).2 == 980
    });
    check!("seeded random descriptors no panic", {
        let mut st = 0x2545f491u32; let mut ok = true;
        for _ in 0..300 {
            st = st.wrapping_mul(1664525).wrapping_add(1013904223);
            let len = ((st >> 8) % 80) as usize;
            let mut d = Vec::new();
            for _ in 0..len {
                st = st.wrapping_mul(1664525).wrapping_add(1013904223);
                d.push(((st >> 8) % 256) as u8);
            }
            if let Some(l) = touch::parse_report_descriptor(&d) {
                let _ = touch::decode_report(&l, &d);
            }
            let _ = ok;
        }
        ok
    });
    // notify regressions
    check!("toast rects extremes/boundaries",
        notify::toast_rects(i32::MIN, 1)[0].0 == i32::MIN
            && notify::toast_rects(355, 1)[0].0 == -1
            && notify::toast_rects(356, 1)[0].0 == 0
            && notify::toast_rects(357, 1)[0].0 == 1);
    fs::boot_disk::reset(); net::reset_all(); drivers::timer::reset();
    let token = [7u8; 16];
    fs::boot_disk::seed(notify::CONFIG,
        format!("enabled=1\ntoken={}\ncounter=0\n", crate::hex_encode(&token)).as_bytes());
    notify::init();
    check!("paired from config", notify::paired());
    net::tcp::inject(notify::HTTP_PORT, 77,
        b"POST /notify HTTP/1.1\r\nContent-Length: 18446744073709551615\r\n\r\nx");
    notify::poll();
    check!("content-length u64 MAX poll no panic", true);
    check!("verify counter/field boundaries", {
        let m = "NOTIFY\n1\nA\nT\nB";
        let h = crate::hex_encode(&crypto::sha256::hmac(&token, m.as_bytes()));
        notify::verify_inbound(&token, 0, 1, &h, "A", "T", "B").is_ok()
            && notify::verify_inbound(&token, u64::MAX, u64::MAX, &h, "A", "T", "B").is_err()
    });
    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 { std::process::exit(1); }
}
