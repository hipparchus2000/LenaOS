//! Host regression tests for the Rattle round 31
//! bundle2-wireguard bug merge-backs. Baseline proved
//! build: 1 parse error (result()); after clause syntax
//! fix, 19 errors (goal census in README). Real bugs
//! reproduced here pre-fix where reachable via pub API:
//!   - reserved bytes in handshake initiation /
//!     transport header accepted nonzero (WG type word
//!     is u32 LE 1 / 4, reserved must be zero);
//!   - transport counter >= REJECT_AFTER_MESSAGES
//!     (2^64-2^13-1) accepted; send_counter += 1
//!     overflow / nonce reuse at u64::MAX (prover
//!     goal; send side not reachable without 2^64
//!     sends, recv side tested here);
//!   - allowed_ips prefix > 32 accepted (config and
//!     setpeer), silently treated as /32 for routing
//!     while status/persist show e.g. /99;
//!   - setpeer with invalid allowed-ips / preshared
//!     arg silently kept the old value while changing
//!     the peer key (mismatched psk retained);
//!   - last_timestamp neither persisted (captured
//!     initiation replayed after reboot replaces the
//!     session/endpoint) nor reset on genkey/setpeer
//!     (new peer blocked by old peer's timestamp);
//!   - config port=0 accepted (binds udp/0);
//!   - start_listening ignored udp::bind failure and
//!     marked listening, so a later enable never
//!     retries the bind;
//!   - stat counters (drops/handshakes/rx/tx/hs_count)
//!     += 1 overflow goals from the prover; fixed
//!     with saturating_add (not reachable via pub API
//!     in a test, prover goal is the evidence).
//! Pinned policy limits NOT changed: one peer, no
//! cookie replies, private key in /WG.TXT, no session
//! age/rekey timeout, roaming on authenticated packet.
//!
//! Real kernel module included with host stubs for its
//! edges (in-memory kv FS, recording UDP/IP, timer,
//! deterministic fake DH/AEAD -- NOT cryptography;
//! BLAKE2s stub is a consistent fake hash here, the
//! Rattle differential checks real BLAKE2s vectors).
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/rattle_round31_wireguard_host_test.rs \
//!     -o /tmp/r31_wg && /tmp/r31_wg
//!
//! Boundary method (Jeff): limit-1/limit/limit+1
//! (replay diff 2047/2048/2049, counter limit,
//! prefix 31/32/33, port 0/1), seeded-random
//! in-range + above/below, storage-type extremes
//! (u64::MAX counter, u32 indices) and halfway
//! points (counter 2^63, replay diff 1024).

extern crate alloc;
extern crate self as spin;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}

pub struct Mutex<T>(std::sync::Mutex<T>);
impl<T> Mutex<T> {
    pub const fn new(v: T) -> Self {
        Self(std::sync::Mutex::new(v))
    }
    pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
        self.0.lock().unwrap()
    }
}

pub mod crypto {
    pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
    }
    pub(crate) fn fake_hash(parts: &[&[u8]]) -> [u8; 32] {
        let mut h = [0u8; 32];
        for (pi, part) in parts.iter().enumerate() {
            for (i, &b) in part.iter().enumerate() {
                let j = (i + pi * 7) % 32;
                h[j] = h[j].wrapping_add(b).rotate_left(3) ^ (i as u8);
                h[(j + 13) % 32] ^= h[j].wrapping_mul(31);
            }
        }
        for i in 0..32 {
            h[i] ^= (i as u8).wrapping_mul(17);
        }
        h
    }
    pub(crate) fn fake_xor(key: &[u8], nonce: &[u8], data: &mut [u8]) {
        let mut stream = fake_hash(&[key, nonce]);
        for (i, b) in data.iter_mut().enumerate() {
            if i > 0 && i % 32 == 0 {
                stream = fake_hash(&[&stream, &(i as u64).to_le_bytes()]);
            }
            *b ^= stream[i % 32];
        }
    }
    pub mod blake2s {
        pub fn hash(data: &[u8]) -> [u8; 32] {
            super::fake_hash(&[data])
        }
        pub fn hash_parts(parts: &[&[u8]]) -> [u8; 32] {
            // Concatenate first: real BLAKE2s is boundary-
            // insensitive, and kdf splits prev||i as parts.
            let mut all = alloc::vec::Vec::new();
            for p in parts {
                all.extend_from_slice(p);
            }
            super::fake_hash(&[&all])
        }
    }
    pub mod rng {
        use std::sync::Mutex;
        static STATE: Mutex<u64> = Mutex::new(0x9E37_79B9_7F4A_7C15);
        pub fn reset() {
            *STATE.lock().unwrap() = 0x9E37_79B9_7F4A_7C15;
        }
        pub fn random_u64() -> u64 {
            let mut s = STATE.lock().unwrap();
            *s ^= *s << 13;
            *s ^= *s >> 7;
            *s ^= *s << 17;
            *s
        }
        pub fn fill_bytes(out: &mut [u8]) {
            for chunk in out.chunks_mut(8) {
                let v = random_u64().to_le_bytes();
                chunk.copy_from_slice(&v[..chunk.len()]);
            }
        }
    }
    pub mod x25519 {
        pub fn generate_keypair() -> ([u8; 32], [u8; 32]) {
            let mut priv_key = [0u8; 32];
            super::rng::fill_bytes(&mut priv_key);
            let pub_key = public_key_from_private(&mut priv_key.clone());
            (priv_key, pub_key)
        }
        pub fn public_key_from_private(priv_key: &mut [u8; 32]) -> [u8; 32] {
            *priv_key
        }
        pub fn shared_secret(priv_key: &[u8; 32], peer_pub: &[u8; 32]) -> [u8; 32] {
            if priv_key <= peer_pub {
                super::fake_hash(&[priv_key, peer_pub])
            } else {
                super::fake_hash(&[peer_pub, priv_key])
            }
        }
        pub fn shared_secret_checked(
            priv_key: &[u8; 32],
            peer_pub: &[u8; 32],
        ) -> Option<[u8; 32]> {
            let s = shared_secret(priv_key, peer_pub);
            if s == [0u8; 32] {
                None
            } else {
                Some(s)
            }
        }
    }
    pub mod chacha20 {
        pub struct ChaCha20Poly1305;
        impl ChaCha20Poly1305 {
            pub fn encrypt_in_place(
                key: &[u8; 32],
                nonce: &[u8; 12],
                aad: &[u8],
                data: &mut [u8],
            ) -> [u8; 16] {
                super::fake_xor(key, nonce, data);
                let h = super::fake_hash(&[key, nonce, aad, data]);
                let mut tag = [0u8; 16];
                tag.copy_from_slice(&h[..16]);
                tag
            }
            pub fn decrypt_in_place(
                key: &[u8; 32],
                nonce: &[u8; 12],
                aad: &[u8],
                data: &mut [u8],
                tag: &[u8; 16],
            ) -> bool {
                let h = super::fake_hash(&[key, nonce, aad, data]);
                if h[..16] != *tag {
                    return false;
                }
                super::fake_xor(key, nonce, data);
                true
            }
        }
    }
}

pub mod net {
    use std::sync::Mutex;
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Ipv4Address([u8; 4]);
    impl Ipv4Address {
        pub const fn new(b: [u8; 4]) -> Self {
            Self(b)
        }
        pub fn as_bytes(&self) -> [u8; 4] {
            self.0
        }
        pub const fn from_octets(a: u8, b: u8, c: u8, d: u8) -> Self {
            Self([a, b, c, d])
        }
        pub fn as_u32(&self) -> u32 {
            u32::from_be_bytes(self.0)
        }
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Port(u16);
    impl Port {
        pub fn new(p: u16) -> Self {
            Self(p)
        }
        pub fn as_u16(&self) -> u16 {
            self.0
        }
    }
    pub mod udp {
        use super::{Ipv4Address, Port};
        use std::sync::Mutex;
        static INBOX: Mutex<Vec<(u16, Ipv4Address, Port, Vec<u8>)>> = Mutex::new(Vec::new());
        static SENT: Mutex<Vec<(u16, Ipv4Address, u16, Vec<u8>)>> = Mutex::new(Vec::new());
        static BOUND: Mutex<Vec<u16>> = Mutex::new(Vec::new());
        static BIND_OK: Mutex<bool> = Mutex::new(true);
        pub fn reset() {
            INBOX.lock().unwrap().clear();
            SENT.lock().unwrap().clear();
            BOUND.lock().unwrap().clear();
            *BIND_OK.lock().unwrap() = true;
        }
        pub fn set_bind_ok(v: bool) {
            *BIND_OK.lock().unwrap() = v;
        }
        pub fn inject(port: u16, src: [u8; 4], src_port: u16, data: &[u8]) {
            INBOX
                .lock()
                .unwrap()
                .push((port, Ipv4Address::new(src), Port::new(src_port), data.to_vec()));
        }
        pub fn sent() -> Vec<(u16, Ipv4Address, u16, Vec<u8>)> {
            SENT.lock().unwrap().clone()
        }
        pub fn clear_sent() {
            SENT.lock().unwrap().clear();
        }
        pub fn bound() -> Vec<u16> {
            BOUND.lock().unwrap().clone()
        }
        pub fn bind(port: Port) -> Result<(), ()> {
            if !*BIND_OK.lock().unwrap() {
                return Err(());
            }
            BOUND.lock().unwrap().push(port.as_u16());
            Ok(())
        }
        pub fn close(port: Port) {
            BOUND.lock().unwrap().retain(|p| *p != port.as_u16());
        }
        pub fn receive_from(port: Port, buf: &mut [u8]) -> Option<(Ipv4Address, Port, usize)> {
            let mut inbox = INBOX.lock().unwrap();
            let idx = inbox.iter().position(|(p, _, _, _)| *p == port.as_u16())?;
            let (_, src, src_port, data) = inbox.remove(idx);
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Some((src, src_port, n))
        }
        pub fn send_to(
            port: Port,
            dst: Ipv4Address,
            dst_port: Port,
            data: &[u8],
        ) -> Result<usize, ()> {
            SENT.lock()
                .unwrap()
                .push((port.as_u16(), dst, dst_port.as_u16(), data.to_vec()));
            Ok(data.len())
        }
    }
    pub mod ip {
        use std::sync::Mutex;
        static PACKETS: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
        pub fn process_ipv4_packet(p: &[u8]) {
            PACKETS.lock().unwrap().push(p.to_vec());
        }
        pub fn packets() -> Vec<Vec<u8>> {
            PACKETS.lock().unwrap().clone()
        }
        pub fn reset() {
            PACKETS.lock().unwrap().clear();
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
        pub fn reset() {
            set_ms(0);
        }
    }
}

pub mod bundle2_helpers {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    static FILES: Mutex<Option<BTreeMap<String, Vec<u8>>>> = Mutex::new(None);
    pub fn reset_files() {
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
        FILES
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|m| m.get(path).cloned())
    }

    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    pub fn b64_encode(data: &[u8]) -> String {
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n = chunk.len();
            let v = ((chunk[0] as u32) << 16)
                | if n > 1 { (chunk[1] as u32) << 8 } else { 0 }
                | if n > 2 { chunk[2] as u32 } else { 0 };
            out.push(B64[(v >> 18) as usize & 63] as char);
            out.push(B64[(v >> 12) as usize & 63] as char);
            out.push(if n > 1 { B64[(v >> 6) as usize & 63] as char } else { '=' });
            out.push(if n > 2 { B64[v as usize & 63] as char } else { '=' });
        }
        out
    }
    pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
        let mut vals: Vec<u8> = Vec::new();
        for c in s.trim().bytes() {
            if c == b'=' {
                break;
            }
            vals.push(B64.iter().position(|&x| x == c)? as u8);
        }
        let mut out = Vec::new();
        for chunk in vals.chunks(4) {
            if chunk.len() < 2 {
                return None;
            }
            let v = ((chunk[0] as u32) << 18)
                | ((chunk[1] as u32) << 12)
                | if chunk.len() > 2 { (chunk[2] as u32) << 6 } else { 0 }
                | if chunk.len() > 3 { chunk[3] as u32 } else { 0 };
            out.push((v >> 16) as u8);
            if chunk.len() > 2 {
                out.push((v >> 8) as u8);
            }
            if chunk.len() > 3 {
                out.push(v as u8);
            }
        }
        Some(out)
    }
    pub fn read_kv(path: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Some(data) = snapshot(path) {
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
    pub fn write_kv(path: &str, kv: &[(String, String)]) -> bool {
        let mut text = String::new();
        for (k, v) in kv {
            text.push_str(&format!("{}={}\n", k, v));
        }
        seed(path, text.as_bytes());
        true
    }
    pub fn parse_ipv4(s: &str) -> Option<crate::net::Ipv4Address> {
        let mut parts = [0u8; 4];
        let mut it = s.trim().split('.');
        for p in parts.iter_mut() {
            *p = it.next()?.parse().ok()?;
        }
        if it.next().is_some() {
            return None;
        }
        Some(crate::net::Ipv4Address::new(parts))
    }
    pub fn fmt_ipv4(ip: crate::net::Ipv4Address) -> String {
        let b = ip.as_bytes();
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    }
    pub fn ensure_network() -> bool {
        true
    }

}

pub use bundle2_helpers::{
    b64_decode, b64_encode, ensure_network, fmt_ipv4, kv_get, parse_ipv4, read_kv, write_kv,
};

#[path = "../kernel/src/common/bundle2/wireguard.rs"]
pub mod wireguard;

pub mod bundle2 {
    pub use crate::bundle2_helpers::{b64_encode, reset_files, seed, snapshot};
    pub use crate::wireguard;
}

use bundle2::wireguard::*;
use std::collections::HashSet;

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

fn rng(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

// Independent initiator (adapted from the Rattle
// differential / selftest) against handshake_respond.
fn wg_hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&crypto::blake2s::hash(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5C;
    }
    let inner = crypto::blake2s::hash_parts(&[&ipad, data]);
    crypto::blake2s::hash_parts(&[&opad, &inner])
}
fn wg_kdf(key: &[u8], data: &[u8], n: usize) -> Vec<[u8; 32]> {
    let prk = wg_hmac(key, data);
    let mut out = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    for i in 1..=n {
        let mut input = prev.clone();
        input.push(i as u8);
        let t = wg_hmac(&prk, &input);
        out.push(t);
        prev = t.to_vec();
    }
    out
}
fn wg_enc(key: &[u8; 32], plain: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut ct = plain.to_vec();
    let tag = crypto::chacha20::ChaCha20Poly1305::encrypt_in_place(key, &[0u8; 12], aad, &mut ct);
    ct.extend_from_slice(&tag);
    ct
}

struct Initiation {
    msg: Vec<u8>,
    chaining: [u8; 32],
    hash: [u8; 32],
    eph_priv: [u8; 32],
}
fn make_init(
    server_pub: &[u8; 32],
    client_priv: &[u8; 32],
    client_pub: &[u8; 32],
    ts: [u8; 12],
    reserved: u8,
) -> Initiation {
    let (eph_priv, eph_pub) = crypto::x25519::generate_keypair();
    let mut chaining = crypto::blake2s::hash(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s");
    let mut hash = crypto::blake2s::hash_parts(&[&chaining, b"WireGuard v1 zx2c4 Jason@zx2c4.com"]);
    hash = crypto::blake2s::hash_parts(&[&hash, server_pub]);
    chaining = wg_kdf(&chaining, &eph_pub, 1)[0];
    hash = crypto::blake2s::hash_parts(&[&hash, &eph_pub]);
    let keys = wg_kdf(
        &chaining,
        &crypto::x25519::shared_secret(&eph_priv, server_pub),
        2,
    );
    chaining = keys[0];
    let enc_static = wg_enc(&keys[1], client_pub, &hash);
    hash = crypto::blake2s::hash_parts(&[&hash, &enc_static]);
    let keys = wg_kdf(
        &chaining,
        &crypto::x25519::shared_secret(client_priv, server_pub),
        2,
    );
    chaining = keys[0];
    let enc_ts = wg_enc(&keys[1], &ts, &hash);
    hash = crypto::blake2s::hash_parts(&[&hash, &enc_ts]);
    let mut msg = Vec::new();
    msg.push(1);
    msg.extend_from_slice(&[reserved, 0, 0]);
    msg.extend_from_slice(&0x11223344u32.to_le_bytes());
    msg.extend_from_slice(&eph_pub);
    msg.extend_from_slice(&enc_static);
    msg.extend_from_slice(&enc_ts);
    let mac_key = crypto::blake2s::hash_parts(&[b"mac1----", server_pub]);
    msg.extend_from_slice(&wg_hmac(&mac_key, &msg)[..16]);
    msg.extend_from_slice(&[0u8; 16]);
    Initiation {
        msg,
        chaining,
        hash,
        eph_priv,
    }
}

/// Finish initiator side from a 92-byte response:
/// returns (server_index, initiator_send_key,
/// initiator_recv_key).
fn finish_init(
    init: &Initiation,
    resp: &[u8],
    client_priv: &[u8; 32],
    preshared: &[u8; 32],
) -> (u32, [u8; 32], [u8; 32]) {
    let server_index = u32::from_le_bytes(resp[4..8].try_into().unwrap());
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&resp[12..44]);
    let mut chaining = wg_kdf(&init.chaining, &eph_pub, 1)[0];
    let mut hash = crypto::blake2s::hash_parts(&[&init.hash, &eph_pub]);
    chaining = wg_kdf(
        &chaining,
        &crypto::x25519::shared_secret(&init.eph_priv, &eph_pub),
        1,
    )[0];
    chaining = wg_kdf(
        &chaining,
        &crypto::x25519::shared_secret(client_priv, &eph_pub),
        1,
    )[0];
    let keys = wg_kdf(&chaining, preshared, 3);
    chaining = keys[0];
    hash = crypto::blake2s::hash_parts(&[&hash, &keys[1]]);
    let _ = wg_enc(&keys[2], &[], &hash);
    let transport = wg_kdf(&chaining, &[], 2);
    (server_index, transport[0], transport[1])
}

fn main() {
    bundle2::reset_files();
    net::udp::reset();
    net::ip::reset();
    drivers::timer::reset();
    crypto::rng::reset();

    // ---- replay_check: boundaries + seeded model ----
    {
        let mut max = 0u64;
        let mut window = [0u64; 32];
        check!("replay first counter 0", replay_check(&mut max, &mut window, 0, false));
        check!("replay dup 0 rejected", !replay_check(&mut max, &mut window, 0, true));
        // diff boundaries: jump to 4096, then diff 2047 ok,
        // 2048/2049 too old; halfway diff 1024 ok.
        check!("replay jump 4096", replay_check(&mut max, &mut window, 4096, true));
        check!("replay diff 2047 accepted", replay_check(&mut max, &mut window, 4096 - 2047, true));
        check!("replay diff 2047 dup rejected", !replay_check(&mut max, &mut window, 4096 - 2047, true));
        check!("replay diff 2048 rejected", !replay_check(&mut max, &mut window, 4096 - 2048, true));
        check!("replay diff 2049 rejected", !replay_check(&mut max, &mut window, 4096 - 2049, true));
        check!("replay diff 1024 accepted", replay_check(&mut max, &mut window, 4096 - 1024, true));
        // shift boundaries: +2047 keeps window, +2048 clears.
        check!("replay shift 2047", replay_check(&mut max, &mut window, 4096 + 2047, true));
        check!("replay old after shift2047 in-window dup", !replay_check(&mut max, &mut window, 4096, true));
        check!("replay shift 2048 clears", replay_check(&mut max, &mut window, 4096 + 2047 + 2048, true));
        check!("replay pre-clear counter too old", !replay_check(&mut max, &mut window, 4096 + 2047, true));
        // type extremes / halfway.
        let mut max2 = 0u64;
        let mut win2 = [0u64; 32];
        check!("replay first u64::MAX", replay_check(&mut max2, &mut win2, u64::MAX, false));
        check!("replay u64::MAX dup rejected", !replay_check(&mut max2, &mut win2, u64::MAX, true));
        check!("replay MAX-2047 accepted", replay_check(&mut max2, &mut win2, u64::MAX - 2047, true));
        check!("replay MAX-2048 rejected", !replay_check(&mut max2, &mut win2, u64::MAX - 2048, true));
        let mut max3 = 0u64;
        let mut win3 = [0u64; 32];
        check!("replay first 2^63", replay_check(&mut max3, &mut win3, 1u64 << 63, false));
        check!("replay 2^63-1 accepted", replay_check(&mut max3, &mut win3, (1u64 << 63) - 1, true));

        // Seeded random vs HashSet model (window semantics:
        // accept iff unseen and counter > max-2048, with
        // max advancing; counters drawn around a moving base).
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut max4 = 0u64;
        let mut win4 = [0u64; 32];
        let mut seen: HashSet<u64> = HashSet::new();
        let mut model_max: Option<u64> = None;
        let mut base = 10_000u64;
        let mut model_ok = true;
        for step in 0..4000 {
            if step % 97 == 0 {
                base += rng(&mut seed) % 3000;
            }
            let counter = base + (rng(&mut seed) % 5000);
            let started = model_max.is_some();
            let got = replay_check(&mut max4, &mut win4, counter, started);
            let expect = match model_max {
                None => true,
                Some(m) => {
                    counter > m || (m - counter < 2048 && !seen.contains(&counter))
                }
            };
            if got != expect {
                model_ok = false;
                std::println!("replay model mismatch step {} counter {}", step, counter);
                break;
            }
            if expect {
                seen.insert(counter);
                model_max = Some(model_max.map_or(counter, |m| m.max(counter)));
            }
        }
        check!("replay seeded model 4000 steps", model_ok);
    }

    // ---- transport: lengths, reserved, counter limit ----
    {
        let key = [5u8; 32];
        for (name, len) in [("0", 0usize), ("1", 1), ("15", 15), ("16", 16), ("17", 17), ("31", 31), ("32", 32), ("33", 33), ("100", 100), ("1024", 1024)] {
            let inner = vec![0xABu8; len];
            let pkt = transport_encrypt(&key, 0x1234, 7, &inner);
            let padded = (len + 15) & !15;
            check!(
                &format!("transport len {}", name),
                pkt.len() == 16 + padded + 16
                    && matches!(transport_decrypt(&key, &pkt), Some((0x1234, 7, ref p)) if p[..len] == inner[..])
            );
        }
        let pkt = transport_encrypt(&key, 1, 0, b"hello-inner-packet");
        for byte in 1..4 {
            let mut bad = pkt.clone();
            bad[byte] = 1;
            check!(
                &format!("transport reserved byte {} rejected", byte),
                transport_decrypt(&key, &bad).is_none()
            );
        }
        // Counter limit boundaries: LIMIT-1 ok, LIMIT and
        // above (incl. u64::MAX, halfway 2^63 ok) rejected.
        let limit = u64::MAX - 8191; // 2^64 - 2^13
        for (name, counter, ok) in [
            ("2^63", 1u64 << 63, true),
            ("limit-2", limit - 2, true),
            ("limit-1", limit - 1, true),
            ("limit", limit, false),
            ("limit+1", limit + 1, false),
            ("u64::MAX-1", u64::MAX - 1, false),
            ("u64::MAX", u64::MAX, false),
        ] {
            let p = transport_encrypt(&key, 1, counter, b"x");
            check!(
                &format!("transport counter {} ok={}", name, ok),
                transport_decrypt(&key, &p).is_some() == ok
            );
        }
        // Seeded random counters in-range roundtrip.
        let mut seed = 0xfeed_face_1234_5678u64;
        let mut rt_ok = true;
        for _ in 0..200 {
            let counter = rng(&mut seed) % (1u64 << 62);
            let idx = rng(&mut seed) as u32;
            let p = transport_encrypt(&key, idx, counter, b"seeded");
            if !matches!(transport_decrypt(&key, &p), Some((i, c, _)) if i == idx && c == counter) {
                rt_ok = false;
                break;
            }
        }
        check!("transport seeded roundtrip 200", rt_ok);
    }

    // ---- handshake_respond: valid, reserved, replay ----
    let (server_priv, server_pub) = crypto::x25519::generate_keypair();
    let (client_priv, client_pub) = crypto::x25519::generate_keypair();
    {
        let mut ts = [0u8; 12];
        ts[0] = 0x40;
        ts[7] = 1;
        let init = make_init(&server_pub, &client_priv, &client_pub, ts, 0);
        check!("initiation len 148", init.msg.len() == 148);
        let mut last_ts = [0u8; 12];
        let responded = handshake_respond(
            &server_priv,
            &server_pub,
            &client_pub,
            &[0u8; 32],
            &mut last_ts,
            &init.msg,
        );
        check!("handshake responded", responded.is_some());
        check!("handshake last_ts updated", last_ts == ts);
        let replay = make_init(&server_pub, &client_priv, &client_pub, ts, 0);
        check!(
            "handshake timestamp replay rejected",
            handshake_respond(&server_priv, &server_pub, &client_pub, &[0u8; 32], &mut last_ts, &replay.msg).is_none()
        );
        // Reserved nonzero with valid mac1 must be rejected
        // and must not consume the timestamp.
        let mut ts2 = ts;
        ts2[7] = 2;
        let bad = make_init(&server_pub, &client_priv, &client_pub, ts2, 1);
        check!(
            "handshake reserved nonzero rejected",
            handshake_respond(&server_priv, &server_pub, &client_pub, &[0u8; 32], &mut last_ts, &bad.msg).is_none()
                && last_ts == ts
        );
        let good2 = make_init(&server_pub, &client_priv, &client_pub, ts2, 0);
        check!(
            "handshake after reserved rejection still works",
            handshake_respond(&server_priv, &server_pub, &client_pub, &[0u8; 32], &mut last_ts, &good2.msg).is_some()
        );
    }

    // ---- config: port=0, prefix>32, persisted timestamp ----
    {
        // Seed a full config: enabled, port 0 (invalid),
        // allowed /99 (invalid), last_timestamp = ts_hi.
        let mut ts_hi = [0u8; 12];
        ts_hi[0] = 0x40;
        ts_hi[7] = 9;
        let cfg = format!(
            "enabled=1\nport=0\nprivate_key={}\npeer_public_key={}\nallowed_ips=10.99.0.2/99\ntunnel_ip=10.99.0.1\nlast_timestamp={}\n",
            bundle2::b64_encode(&server_priv),
            bundle2::b64_encode(&client_pub),
            bundle2::b64_encode(&ts_hi),
        );
        bundle2::seed(CONFIG, cfg.as_bytes());
        init();
        check!("config port=0 falls back to default", status_line().contains("udp/51820"));
        check!("config prefix /99 rejected", !status_line().contains("/99"));
        check!("enabled from config", enabled());
        // Captured initiation with older timestamp replayed
        // after "reboot" (init) must be dropped: no response.
        net::udp::clear_sent();
        let mut ts_lo = [0u8; 12];
        ts_lo[0] = 0x40;
        ts_lo[7] = 3;
        let old = make_init(&server_pub, &client_priv, &client_pub, ts_lo, 0);
        net::udp::inject(DEFAULT_PORT, [192, 168, 1, 50], 40000, &old.msg);
        poll();
        check!(
            "replayed initiation after reboot dropped",
            net::udp::sent().is_empty()
        );
        // Newer timestamp handshakes, session established,
        // and the timestamp is persisted to WG.TXT.
        let mut ts_new = [0u8; 12];
        ts_new[0] = 0x40;
        ts_new[7] = 10;
        let fresh = make_init(&server_pub, &client_priv, &client_pub, ts_new, 0);
        net::udp::inject(DEFAULT_PORT, [192, 168, 1, 50], 40000, &fresh.msg);
        poll();
        let sent = net::udp::sent();
        check!(
            "fresh handshake response sent",
            sent.len() == 1 && sent[0].3.len() == 92 && sent[0].3[0] == 2
        );
        let cfg_after =
            String::from_utf8_lossy(&bundle2::snapshot(CONFIG).unwrap()).into_owned();
        check!(
            "last_timestamp persisted after handshake",
            cfg_after.contains(&format!("last_timestamp={}", bundle2::b64_encode(&ts_new)))
        );
        // Transport from peer: inner IPv4 from allowed src
        // reaches the IP stack; replay of same counter and
        // outside-AllowedIPs src are dropped.
        if sent.len() == 1 {
            let (server_index, send_key, recv_key) =
                finish_init(&fresh, &sent[0].3, &client_priv, &[0u8; 32]);
            let mut inner = vec![0u8; 20];
            inner[0] = 0x45;
            inner[2] = 0;
            inner[3] = 20;
            inner[12..16].copy_from_slice(&[10, 99, 0, 2]);
            inner[16..20].copy_from_slice(&[10, 99, 0, 1]);
            let pkt = transport_encrypt(&send_key, server_index, 0, &inner);
            net::udp::inject(DEFAULT_PORT, [192, 168, 1, 50], 40000, &pkt);
            poll();
            check!("inner packet delivered", net::ip::packets().len() == 1);
            net::udp::inject(DEFAULT_PORT, [192, 168, 1, 50], 40000, &pkt);
            poll();
            check!("transport replay dropped", net::ip::packets().len() == 1);
            let mut inner_bad = inner.clone();
            inner_bad[12..16].copy_from_slice(&[10, 99, 0, 99]);
            let pkt_bad = transport_encrypt(&send_key, server_index, 1, &inner_bad);
            net::udp::inject(DEFAULT_PORT, [192, 168, 1, 50], 40000, &pkt_bad);
            poll();
            check!("outside AllowedIPs dropped", net::ip::packets().len() == 1);
            // send_inner encapsulates with counter 0 then 1,
            // decryptable by the initiator.
            net::udp::clear_sent();
            check!("send_inner ok", send_inner(&inner));
            check!("send_inner ok 2", send_inner(&inner));
            let out = net::udp::sent();
            check!(
                "send_inner counters 0,1 decryptable",
                out.len() == 2
                    && matches!(transport_decrypt(&recv_key, &out[0].3), Some((0x11223344, 0, _)))
                    && matches!(transport_decrypt(&recv_key, &out[1].3), Some((0x11223344, 1, _)))
            );
            check!(
                "routes_to_tunnel peer allowed",
                routes_to_tunnel(net::Ipv4Address::new([10, 99, 0, 2]))
            );
            check!(
                "routes_to_tunnel endpoint excluded",
                !routes_to_tunnel(net::Ipv4Address::new([192, 168, 1, 50]))
            );
        }
    }

    // ---- setpeer validation / timestamp reset ----
    {
        handle_command("disable");
        let peer_a = bundle2::b64_encode(&[9u8; 32]);
        handle_command(&format!("setpeer {} 10.99.0.2/32", peer_a));
        check!("setpeer valid", status_line().contains("allowed=10.99.0.2/32"));
        // Prefix boundaries 31 ok, 32 ok, 33 rejected whole.
        handle_command(&format!("setpeer {} 10.99.0.2/31", peer_a));
        check!("setpeer /31 ok", status_line().contains("allowed=10.99.0.2/31"));
        handle_command(&format!("setpeer {} 10.99.0.2/33", peer_a));
        check!("setpeer /33 rejected", status_line().contains("allowed=10.99.0.2/31"));
        handle_command(&format!("setpeer {} 10.99.0.2/255", peer_a));
        check!("setpeer /255 rejected", status_line().contains("allowed=10.99.0.2/31"));
        handle_command(&format!("setpeer {} not-an-ip/32", peer_a));
        check!("setpeer bad ip rejected", status_line().contains("allowed=10.99.0.2/31"));
        // Invalid preshared arg: peer must not change.
        let peer_b = bundle2::b64_encode(&[7u8; 32]);
        let cfg_before = String::from_utf8_lossy(&bundle2::snapshot(CONFIG).unwrap()).into_owned();
        handle_command(&format!("setpeer {} 10.99.0.2/32 notbase64!!", peer_b));
        let cfg_after = String::from_utf8_lossy(&bundle2::snapshot(CONFIG).unwrap()).into_owned();
        check!(
            "setpeer invalid psk rejected whole",
            cfg_after == cfg_before && !cfg_after.contains(&peer_b)
        );
        // Valid psk accepted.
        let psk = bundle2::b64_encode(&[3u8; 32]);
        handle_command(&format!("setpeer {} 10.99.0.2/32 {}", peer_b, psk));
        let cfg_psk = String::from_utf8_lossy(&bundle2::snapshot(CONFIG).unwrap()).into_owned();
        check!(
            "setpeer valid psk persisted",
            cfg_psk.contains(&peer_b) && cfg_psk.contains(&format!("preshared_key={}", psk))
        );
        // setpeer resets last_timestamp: persisted config
        // must no longer carry the old peer's timestamp.
        check!(
            "setpeer resets persisted last_timestamp",
            !cfg_psk.contains("last_timestamp=")
        );
    }

    // ---- bind failure retry ----
    {
        handle_command("genkey");
        let peer = bundle2::b64_encode(&[9u8; 32]);
        handle_command(&format!("setpeer {} 10.99.0.2/32", peer));
        net::udp::reset();
        net::udp::set_bind_ok(false);
        handle_command("enable");
        check!("bind failure leaves unbound", net::udp::bound().is_empty());
        net::udp::set_bind_ok(true);
        handle_command("enable");
        check!(
            "enable retries bind after failure",
            net::udp::bound().contains(&DEFAULT_PORT)
        );
        handle_command("disable");
        check!("disabled at end", !enabled());
    }

    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 {
        std::process::exit(1);
    }
}
