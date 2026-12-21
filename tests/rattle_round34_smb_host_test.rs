//! Host regression tests, Rattle round 34 bundle2-smb slice.
//!
//! Bugs verified pre-fix against the LenaOS source (this
//! file run before the fix, overflow-checks on), fixed in
//! kernel/src/common/bundle2/smb.rs and mirrored in
//! LenaOS-Rattle components/bundle2-smb:
//!  - no session/tree gating: a fresh connection could
//!    tree-connect/create/read/write; header session/tree
//!    ids never checked; CREATE on IPC$ opened share files;
//!    open-file ids were global + sequential, so any
//!    connection could read/write/close another's handle;
//!    logoff/tree-disconnect/disconnect leaked handles
//!    (and delete-on-close never fired);
//!  - parser aliasing: bogus offset/length fields silently
//!    became empty name/path/pattern/buffer (CREATE opened
//!    the share root, QUERY_DIRECTORY listed "*", SET_INFO
//!    EOF truncated the file to 0); odd-length / invalid
//!    UTF-16 was lossy-truncated; StructureSize fields and
//!    SET_INFO InfoType unchecked; buffers could overlap
//!    the fixed request structure;
//!  - WRITE offset+length overflowed (panic/wrap past the
//!    16 MiB cap); zero-length write past EOF extended the
//!    file; filetime_now overflowed on a bogus wall clock;
//!    id/request counters wrapped;
//!  - access checks: read on a write-only handle, truncate/
//!    rename/delete-disposition on a read handle,
//!    FILE_DELETE_ON_CLOSE without DELETE access, supersede
//!    with read-only desired access, rename overwriting an
//!    existing file without ReplaceIfExists, writes still
//!    allowed after the share was made read-only;
//!  - resolve_path accepted trailing dot/space segments
//!    (".. " alias), control/NUL/wildcard/reserved names,
//!    unbounded segment/path lengths, and an empty or
//!    ".."-containing configured root escaped the share;
//!    root=/ leaked system files on read (write policy
//!    only); share name empty/bogus tree paths matched by
//!    last component ("LENAOS$$$", bare "LENAOS");
//!  - wildcard_match was exponential recursion (pattern
//!    DoS / stack); QUERY_DIRECTORY ignored
//!    OutputBufferLength and returned unbounded payloads;
//!    compound chains were executed before validation
//!    (unaligned/overshooting NextCommand, unbounded
//!    count, partial side effects); poll accepted raw
//!    unframed SMB magic and any NetBIOS type byte, with
//!    an unbounded connection buffer; response framing
//!    truncated lengths past 16 MiB;
//!  - negotiate accepted truncated dialect lists and a
//!    signing-required client (silent downgrade), and
//!    re-negotiation / any-token re-auth on an established
//!    session; NTLM message type was one byte, not u32;
//!  - start_listening ignored listen failure (never
//!    retried); FLUSH/CLOSE reported success on unknown
//!    handles and failed flushes; open handles unbounded
//!    (each buffering up to 16 MiB).
//! Pinned policy limits NOT changed: guest session, no
//! signing/encryption (trusted LAN), dialect cap 3.0.2,
//! whole-file buffering, no locking/coherence.
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/rattle_round34_smb_host_test.rs \
//!     -o /tmp/r34smb && timeout 60 /tmp/r34smb
//! Boundary method (Jeff): limit-1/limit/limit+1, seeded
//! random in range + above/below, storage-type extremes
//! (u16 offsets, u32 lengths, u64 offset/session), halfway.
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

pub mod fs {
    pub mod boot_disk {
        use std::collections::{BTreeMap, BTreeSet};
        use std::sync::Mutex;
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum WriteCaller { System, User, App }
        pub struct CallerGuard;
        static FILES: Mutex<Option<BTreeMap<String, Vec<u8>>>> = Mutex::new(None);
        static DIRS: Mutex<Option<BTreeSet<String>>> = Mutex::new(None);
        static CALLER: Mutex<WriteCaller> = Mutex::new(WriteCaller::System);
        static FAIL_WRITES: Mutex<bool> = Mutex::new(false);
        fn files() -> std::sync::MutexGuard<'static, Option<BTreeMap<String, Vec<u8>>>> { FILES.lock().unwrap() }
        fn dirs() -> std::sync::MutexGuard<'static, Option<BTreeSet<String>>> { DIRS.lock().unwrap() }
        pub fn reset() {
            *files() = Some(BTreeMap::new());
            *dirs() = Some(BTreeSet::new());
            *CALLER.lock().unwrap() = WriteCaller::System;
            *FAIL_WRITES.lock().unwrap() = false;
        }
        pub fn set_fail_writes(v: bool) { *FAIL_WRITES.lock().unwrap() = v; }
        pub fn seed(path: &str, data: &[u8]) {
            files().get_or_insert_with(BTreeMap::new).insert(path.to_string(), data.to_vec());
        }
        pub fn seed_dir(path: &str) { dirs().get_or_insert_with(BTreeSet::new).insert(path.to_string()); }
        pub fn snapshot(path: &str) -> Option<Vec<u8>> {
            files().as_ref().and_then(|m| m.get(path).cloned())
        }
        pub fn as_caller(c: WriteCaller) -> CallerGuard { *CALLER.lock().unwrap() = c; CallerGuard }
        pub fn is_system_path(path: &str) -> bool {
            let mut parts: Vec<String> = Vec::new();
            for seg in path.replace('\\', "/").split('/') {
                match seg {
                    "" | "." => {}
                    ".." => { parts.pop(); }
                    s => parts.push(s.to_ascii_uppercase()),
                }
            }
            let norm = format!("/{}", parts.join("/"));
            if norm.starts_with("/DATA/") { return false; }
            for d in ["/EFI", "/BOOT", "/SYSTEM", "/APPS", "/GAMES", "/STORE", "/SYNC", "/KNOWLEDGE", "/DATA", "/LINUX"] {
                if norm == d || norm.starts_with(&format!("{}/", d)) { return true; }
            }
            let rest = norm.strip_prefix('/').unwrap_or(&norm);
            !rest.contains('/') && matches!(rest,
                "USERS.TXT" | "SETTINGS.CFG" | "BUNDLE2.TXT" | "SMB.TXT" | "WG.TXT"
                | "VNC.TXT" | "KERNEL.ELF" | "BOOTX64.EFI")
        }
        pub fn write_allowed_for(caller: WriteCaller, path: &str) -> bool {
            match caller {
                WriteCaller::System => true,
                WriteCaller::User => !is_system_path(path),
                WriteCaller::App => path == "/WEBSTOR.TXT",
            }
        }
        fn allowed(path: &str) -> bool {
            !*FAIL_WRITES.lock().unwrap()
                && write_allowed_for(*CALLER.lock().unwrap(), path)
        }
        pub fn read_file(path: &str) -> Option<Vec<u8>> { snapshot(path) }
        pub fn write_file(path: &str, data: &[u8]) -> bool {
            if !allowed(path) { return false; }
            seed(path, data);
            true
        }
        pub fn delete_file(path: &str) -> bool {
            if !allowed(path) { return false; }
            files().get_or_insert_with(BTreeMap::new).remove(path).is_some()
        }
        pub fn is_file(path: &str) -> bool { snapshot(path).is_some() }
        pub fn is_dir(path: &str) -> bool {
            if path == "/" { return true; }
            if dirs().as_ref().map(|d| d.contains(path)).unwrap_or(false) { return true; }
            let prefix = format!("{}/", path.trim_end_matches('/'));
            files().as_ref().map(|m| m.keys().any(|k| k.starts_with(&prefix))).unwrap_or(false)
                || dirs().as_ref().map(|d| d.iter().any(|k| k.starts_with(&prefix))).unwrap_or(false)
        }
        pub fn list_dir(path: &str) -> Option<Vec<String>> {
            let prefix = if path == "/" { "/".to_string() } else { format!("{}/", path.trim_end_matches('/')) };
            let mut out: Vec<String> = Vec::new();
            if let Some(m) = files().as_ref() {
                for k in m.keys() {
                    if let Some(rest) = k.strip_prefix(&prefix) {
                        let name = rest.split('/').next().unwrap_or(rest).to_string();
                        if !name.is_empty() && !out.contains(&name) { out.push(name); }
                    }
                }
            }
            if let Some(d) = dirs().as_ref() {
                for k in d.iter() {
                    if let Some(rest) = k.strip_prefix(&prefix) {
                        let name = rest.split('/').next().unwrap_or(rest).to_string();
                        if !name.is_empty() && !out.contains(&name) { out.push(name); }
                    }
                }
            }
            if out.is_empty() && !is_dir(path) { None } else { Some(out) }
        }
        pub fn create_dir(path: &str) -> Result<(), String> {
            if is_file(path) { return Err("file exists".to_string()); }
            seed_dir(path);
            Ok(())
        }
        pub fn rename_file(old: &str, new: &str) -> Result<(), String> {
            let data = snapshot(old).ok_or_else(|| "missing".to_string())?;
            if !write_file(new, &data) { return Err("denied".to_string()); }
            files().get_or_insert_with(BTreeMap::new).remove(old);
            Ok(())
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
    static IP: Mutex<[u8; 4]> = Mutex::new([10, 0, 0, 2]);
    pub fn get_config() -> Config { Config { ip: Ipv4Address(*IP.lock().unwrap()) } }
    pub mod tcp {
        use super::Port;
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct ConnectionId {
            pub remote_addr: super::Ipv4Address,
            pub remote_port: super::Port,
            pub seq: u32,
        }
        impl ConnectionId {
            pub fn new(seq: u32) -> Self {
                Self {
                    remote_addr: super::Ipv4Address::new([10, 0, 0, 9]),
                    remote_port: super::Port::new(40000u16.wrapping_add(seq as u16)),
                    seq,
                }
            }
        }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum TcpState { Established, Closed }
        static ESTABLISHED: Mutex<Vec<(u16, ConnectionId)>> = Mutex::new(Vec::new());
        static INBOX: Mutex<Option<BTreeMap<ConnectionId, Vec<u8>>>> = Mutex::new(None);
        static SENT: Mutex<Vec<(ConnectionId, Vec<u8>)>> = Mutex::new(Vec::new());
        static STATES: Mutex<Option<BTreeMap<ConnectionId, TcpState>>> = Mutex::new(None);
        static LISTENING: Mutex<Vec<u16>> = Mutex::new(Vec::new());
        static LISTEN_OK: Mutex<bool> = Mutex::new(true);
        pub fn reset() {
            ESTABLISHED.lock().unwrap().clear();
            *INBOX.lock().unwrap() = Some(BTreeMap::new());
            SENT.lock().unwrap().clear();
            *STATES.lock().unwrap() = Some(BTreeMap::new());
            LISTENING.lock().unwrap().clear();
            *LISTEN_OK.lock().unwrap() = true;
        }
        pub fn set_listen_ok(v: bool) { *LISTEN_OK.lock().unwrap() = v; }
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
        pub fn sent() -> Vec<(ConnectionId, Vec<u8>)> { SENT.lock().unwrap().clone() }
        pub fn clear_sent() { SENT.lock().unwrap().clear(); }
        pub fn listening() -> Vec<u16> { LISTENING.lock().unwrap().clone() }
        pub fn listen(port: Port) -> Result<(), ()> {
            if !*LISTEN_OK.lock().unwrap() { return Err(()); }
            if !LISTENING.lock().unwrap().contains(&port.as_u16()) {
                LISTENING.lock().unwrap().push(port.as_u16());
            }
            Ok(())
        }
        pub fn unlisten(port: Port) { LISTENING.lock().unwrap().retain(|p| *p != port.as_u16()); }
        pub fn close(id: ConnectionId) -> Result<(), ()> {
            STATES.lock().unwrap().get_or_insert_with(BTreeMap::new)
                .insert(id, TcpState::Closed);
            Ok(())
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
    pub mod rng {
        use std::sync::Mutex;
        static STATE: Mutex<u64> = Mutex::new(0x9E37_79B9_7F4A_7C15);
        pub fn fill_bytes(out: &mut [u8]) {
            for chunk in out.chunks_mut(8) {
                let mut s = STATE.lock().unwrap();
                *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17;
                let v = s.to_le_bytes();
                drop(s);
                chunk.copy_from_slice(&v[..chunk.len()]);
            }
        }
    }
}

pub mod drivers {
    pub mod timer {
        use std::sync::Mutex;
        static WALL: Mutex<Option<u64>> = Mutex::new(None);
        pub fn wall_clock_unix() -> Option<u64> { *WALL.lock().unwrap() }
        pub fn set_wall(v: Option<u64>) { *WALL.lock().unwrap() = v; }
        pub fn reset() { set_wall(None); }
    }
}

pub mod bundle2 {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;
    pub fn read_kv(path: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Some(data) = crate::fs::boot_disk::read_file(path) {
            for line in String::from_utf8_lossy(&data).lines() {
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
        kv.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
    pub fn write_kv(path: &str, kv: &[(String, String)]) -> bool {
        let mut text = String::new();
        for (k, v) in kv { text.push_str(&format!("{}={}\n", k, v)); }
        let _sys = crate::fs::boot_disk::as_caller(crate::fs::boot_disk::WriteCaller::System);
        crate::fs::boot_disk::write_file(path, text.as_bytes())
    }
    pub fn fmt_ipv4(ip: crate::net::Ipv4Address) -> String {
        let b = ip.as_bytes();
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    }
    pub fn ensure_network() -> bool { true }
    pub fn tcp_send_all(id: crate::net::tcp::ConnectionId, data: &[u8]) -> bool {
        for chunk in data.chunks(1200) {
            if crate::net::tcp::send(id, chunk).is_err() { return false; }
        }
        true
    }
    pub fn tcp_recv_available(id: crate::net::tcp::ConnectionId, into: &mut Vec<u8>) -> usize {
        let mut buf = [0u8; 4096];
        let mut total = 0;
        loop {
            match crate::net::tcp::receive(id, &mut buf) {
                Ok(n) if n > 0 => {
                    into.extend_from_slice(&buf[..n]);
                    total += n;
                    if n < buf.len() { break; }
                }
                _ => break,
            }
        }
        total
    }
    pub use crate::smb;
}
pub use bundle2::{ensure_network, fmt_ipv4, kv_get, read_kv, tcp_recv_available, tcp_send_all, write_kv};
#[path = "../kernel/src/common/bundle2/smb.rs"]
pub mod smb;

use bundle2::smb::*;
use fs::boot_disk as disk;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($n:expr, $c:expr) => {
        if $c { unsafe { PASS += 1 } } else {
            unsafe { FAIL += 1 }
            std::println!("FAIL {}", $n);
        }
    };
}

const OK: u32 = 0;
const MORE: u32 = 0xC000_0016;
fn status(r: &[u8]) -> u32 {
    if r.len() < 12 { return 0xFFFF_FFFF; }
    u32::from_le_bytes(r[8..12].try_into().unwrap())
}
fn resp_session(r: &[u8]) -> u64 {
    if r.len() < 48 { return 0; }
    u64::from_le_bytes(r[40..48].try_into().unwrap())
}
fn msg(cmd: u16, body: &[u8], sess: u64, tree: u32) -> Vec<u8> {
    msgf(cmd, body, sess, tree, 0, 0)
}
fn msgf(cmd: u16, body: &[u8], sess: u64, tree: u32, flags: u32, next: u32) -> Vec<u8> {
    let mut m = vec![0u8; 64];
    m[0..4].copy_from_slice(b"\xFESMB");
    m[4..6].copy_from_slice(&64u16.to_le_bytes());
    m[12..14].copy_from_slice(&cmd.to_le_bytes());
    m[16..20].copy_from_slice(&flags.to_le_bytes());
    m[20..24].copy_from_slice(&next.to_le_bytes());
    m[36..40].copy_from_slice(&tree.to_le_bytes());
    m[40..48].copy_from_slice(&sess.to_le_bytes());
    m.extend_from_slice(body);
    m
}
fn u16b(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}
fn negotiate_body(dialects: &[u16], sec_mode: u16) -> Vec<u8> {
    let mut b = vec![0u8; 36];
    b[0..2].copy_from_slice(&36u16.to_le_bytes());
    b[2..4].copy_from_slice(&(dialects.len() as u16).to_le_bytes());
    b[4..6].copy_from_slice(&sec_mode.to_le_bytes());
    for d in dialects { b.extend_from_slice(&d.to_le_bytes()); }
    b
}
fn session_body(token: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 24];
    b[0..2].copy_from_slice(&25u16.to_le_bytes());
    b[12..14].copy_from_slice(&88u16.to_le_bytes());
    b[14..16].copy_from_slice(&(token.len() as u16).to_le_bytes());
    b.extend_from_slice(token);
    b
}
fn ntlm(ty: u32, total: usize) -> Vec<u8> {
    let mut t = vec![0u8; total];
    t[0..8].copy_from_slice(b"NTLMSSP\0");
    t[8..12].copy_from_slice(&ty.to_le_bytes());
    t
}
fn establish(conn: &mut ConnState) -> u64 {
    let r = process_message(conn, &msg(0, &negotiate_body(&[0x0210, 0x0302], 1), 0, 0));
    assert_eq!(status(&r), OK, "negotiate");
    let r = process_message(conn, &msg(1, &session_body(&ntlm(1, 32)), 0, 0));
    assert_eq!(status(&r), MORE, "challenge");
    let sess = resp_session(&r);
    let r = process_message(conn, &msg(1, &session_body(&ntlm(3, 64)), sess, 0));
    assert_eq!(status(&r), OK, "session");
    sess
}
fn tree_body(path: &str) -> Vec<u8> {
    let p = u16b(path);
    let mut b = vec![0u8; 8];
    b[0..2].copy_from_slice(&9u16.to_le_bytes());
    b[4..6].copy_from_slice(&72u16.to_le_bytes());
    b[6..8].copy_from_slice(&(p.len() as u16).to_le_bytes());
    b.extend_from_slice(&p);
    b
}
fn tree_connect(conn: &mut ConnState, sess: u64, path: &str) -> Vec<u8> {
    process_message(conn, &msg(3, &tree_body(path), sess, 0))
}
fn create_body(name: &str, access: u32, disposition: u32, options: u32) -> Vec<u8> {
    let n = u16b(name);
    let mut b = vec![0u8; 56];
    b[0..2].copy_from_slice(&57u16.to_le_bytes());
    b[24..28].copy_from_slice(&access.to_le_bytes());
    b[36..40].copy_from_slice(&disposition.to_le_bytes());
    b[40..44].copy_from_slice(&options.to_le_bytes());
    b[44..46].copy_from_slice(&120u16.to_le_bytes());
    b[46..48].copy_from_slice(&(n.len() as u16).to_le_bytes());
    b.extend_from_slice(&n);
    b
}
fn create(conn: &mut ConnState, sess: u64, name: &str, access: u32, disp: u32, opt: u32) -> Vec<u8> {
    process_message(conn, &msg(5, &create_body(name, access, disp, opt), sess, 1))
}
fn file_id(r: &[u8]) -> u64 {
    u64::from_le_bytes(r[128..136].try_into().unwrap())
}
fn id_body(structure: u16, total: usize, id: u64, id_off: usize) -> Vec<u8> {
    let mut b = vec![0u8; total];
    b[0..2].copy_from_slice(&structure.to_le_bytes());
    b[id_off..id_off + 8].copy_from_slice(&id.to_le_bytes());
    b
}
fn read_body(id: u64, len: u32, off: u64) -> Vec<u8> {
    let mut b = id_body(49, 48, id, 16);
    b[4..8].copy_from_slice(&len.to_le_bytes());
    b[8..16].copy_from_slice(&off.to_le_bytes());
    b
}
fn write_body(id: u64, off: u64, data: &[u8]) -> Vec<u8> {
    let mut b = id_body(49, 48, id, 20);
    b[2..4].copy_from_slice(&112u16.to_le_bytes());
    b[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
    b[12..20].copy_from_slice(&off.to_le_bytes());
    b.extend_from_slice(data);
    b
}
fn set_info_body(class: u8, info_type: u8, id: u64, buffer: &[u8]) -> Vec<u8> {
    let mut b = id_body(33, 32, id, 16);
    b[2] = info_type;
    b[3] = class;
    b[4..8].copy_from_slice(&(buffer.len() as u32).to_le_bytes());
    b[8..10].copy_from_slice(&96u16.to_le_bytes());
    b.extend_from_slice(buffer);
    b
}
fn query_dir_body(id: u64, pattern: &str, out_len: u32) -> Vec<u8> {
    let p = u16b(pattern);
    let mut b = id_body(33, 32, id, 8);
    b[2] = 1;
    b[24..26].copy_from_slice(&96u16.to_le_bytes());
    b[26..28].copy_from_slice(&(p.len() as u16).to_le_bytes());
    b[28..32].copy_from_slice(&out_len.to_le_bytes());
    b.extend_from_slice(&p);
    b
}
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17;
        self.0
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    // ---- resolve_path pure boundaries ----
    check!("resolve basic", resolve_path("/SHARE", "docs\\a.txt").as_deref() == Some("/SHARE/docs/a.txt"));
    check!("resolve dotdot", resolve_path("/SHARE", "..\\secret").is_none());
    check!("resolve dotdot-space alias", resolve_path("/SHARE", ".. \\secret").is_none());
    check!("resolve trailing dot alias", resolve_path("/SHARE", "hello.txt.").is_none());
    check!("resolve trailing space alias", resolve_path("/SHARE", "hello.txt ").is_none());
    check!("resolve drive", resolve_path("/SHARE", "C:\\secret").is_none());
    check!("resolve ADS colon", resolve_path("/SHARE", "a.txt:hidden").is_none());
    check!("resolve control", resolve_path("/SHARE", "a\u{1}b").is_none());
    check!("resolve NUL", resolve_path("/SHARE", "a\0b").is_none());
    check!("resolve wildcard star", resolve_path("/SHARE", "*.txt").is_none());
    check!("resolve wildcard q", resolve_path("/SHARE", "a?.txt").is_none());
    check!("resolve reserved CON", resolve_path("/SHARE", "CON").is_none());
    check!("resolve reserved nul.txt", resolve_path("/SHARE", "nul.txt").is_none());
    check!("resolve segment 255 ok", resolve_path("/SHARE", &"a".repeat(255)).is_some());
    check!("resolve segment 256 reject", resolve_path("/SHARE", &"a".repeat(256)).is_none());
    check!("resolve total cap", resolve_path("/SHARE", &format!("{}\\{}\\{}\\{}\\{}",
        "a".repeat(250), "b".repeat(250), "c".repeat(250), "d".repeat(250), "e".repeat(250))).is_none());
    check!("resolve empty root reject", resolve_path("", "a.txt").is_none());
    check!("resolve relative root reject", resolve_path("SHARE", "a.txt").is_none());
    check!("resolve root dotdot reject", resolve_path("/SHARE/../SYSTEM", "a.txt").is_none());
    check!("resolve root slash ok", resolve_path("/", "a.txt").as_deref() == Some("/a.txt"));
    check!("resolve empty is root", resolve_path("/SHARE", "").as_deref() == Some("/SHARE"));
    check!("resolve dot segment", resolve_path("/SHARE", ".\\a.txt").as_deref() == Some("/SHARE/a.txt"));

    // ---- config sanitisation ----
    disk::reset(); net::tcp::reset(); drivers::timer::reset();
    disk::seed("/SHARE/hello.txt", b"hello");
    disk::seed("/SHARE/dir/a.txt", b"aaa");
    disk::seed("/USERS.TXT", b"secret");
    disk::seed("/SMB.TXT", b"enabled=0\nreadonly=1\nroot=\nshare=\n");
    init();
    check!("config empty root/share fallback",
        status_line().contains("root=/SHARE") && status_line().contains("share=LENAOS"));
    disk::seed("/SMB.TXT", b"enabled=0\nreadonly=1\nroot=/SHARE/../SYSTEM\nshare=bad\\name\n");
    init();
    check!("config escaping root/bad share fallback",
        status_line().contains("root=/SHARE") && status_line().contains("share=LENAOS"));
    disk::seed("/SMB.TXT", b"enabled=1\nreadonly=0\nroot=/SHARE\nshare=LENAOS\n");
    init();
    check!("config enabled writable", enabled() && net::tcp::listening().contains(&PORT));

    // ---- unauthenticated / negotiate strictness ----
    let mut fresh = test_conn();
    check!("fresh create denied",
        status(&create(&mut fresh, 0, "hello.txt", 1, 1, 0)) != OK);
    check!("fresh tree denied",
        status(&tree_connect(&mut fresh, 0, "\\\\srv\\LENAOS")) != OK);
    check!("fresh echo denied",
        status(&process_message(&mut fresh, &msg(13, &[4, 0, 0, 0], 0, 0))) != OK);
    let mut c = test_conn();
    check!("negotiate signing-required not downgraded",
        status(&process_message(&mut c, &msg(0, &negotiate_body(&[0x0302], 3), 0, 0))) != OK);
    let mut trunc = negotiate_body(&[0x0302], 1);
    trunc[2..4].copy_from_slice(&2u16.to_le_bytes());
    let mut c = test_conn();
    check!("negotiate truncated dialect list",
        status(&process_message(&mut c, &msg(0, &trunc, 0, 0))) != OK);
    let mut c = test_conn();
    check!("negotiate zero dialects",
        status(&process_message(&mut c, &msg(0, &negotiate_body(&[], 1), 0, 0))) != OK);
    let mut bad_struct = negotiate_body(&[0x0302], 1);
    bad_struct[0..2].copy_from_slice(&35u16.to_le_bytes());
    let mut c = test_conn();
    check!("negotiate bad structure size",
        status(&process_message(&mut c, &msg(0, &bad_struct, 0, 0))) != OK);
    let mut c = test_conn();
    check!("negotiate 3.1.1 only declined",
        status(&process_message(&mut c, &msg(0, &negotiate_body(&[0x0311], 1), 0, 0))) != OK);

    // ---- session / tree strictness ----
    let mut conn = test_conn();
    let r = process_message(&mut conn, &msg(0, &negotiate_body(&[0x0302], 1), 0, 0));
    check!("negotiate ok", status(&r) == OK);
    check!("re-negotiate denied",
        status(&process_message(&mut conn, &msg(0, &negotiate_body(&[0x0302], 1), 0, 0))) != OK);
    let r = process_message(&mut conn, &msg(1, &session_body(&ntlm(1, 32)), 0, 0));
    let sess = resp_session(&r);
    check!("challenge", status(&r) == MORE && sess != 0);
    check!("ntlm type word strict",
        status(&process_message(&mut conn, &msg(1, &session_body(&ntlm(0x0300_0001, 64)), sess, 0))) != OK);
    check!("ntlm type3 truncated",
        status(&process_message(&mut conn, &msg(1, &session_body(&ntlm(3, 16)), sess, 0))) != OK);
    let r = process_message(&mut conn, &msg(1, &session_body(&ntlm(3, 64)), sess, 0));
    check!("guest session", status(&r) == OK);
    check!("any-token reauth not success",
        status(&process_message(&mut conn, &msg(1, &session_body(b"garbage-token"), sess, 0))) != OK);
    check!("tree bare share reject", status(&tree_connect(&mut conn, sess, "LENAOS")) != OK);
    check!("tree trailing slash reject", status(&tree_connect(&mut conn, sess, "\\\\srv\\LENAOS\\")) != OK);
    check!("tree dollar-dollar reject", status(&tree_connect(&mut conn, sess, "\\\\srv\\LENAOS$$$")) != OK);
    check!("tree subdir reject", status(&tree_connect(&mut conn, sess, "\\\\srv\\LENAOS\\dir")) != OK);
    check!("tree IPC ok", status(&tree_connect(&mut conn, sess, "\\\\srv\\IPC$")) == OK);
    check!("create on IPC denied",
        status(&process_message(&mut conn, &msg(5, &create_body("hello.txt", 1, 1, 0), sess, 2))) != OK);
    check!("tree share ok", status(&tree_connect(&mut conn, sess, "\\\\srv\\LENAOS")) == OK);
    check!("echo wrong session denied",
        status(&process_message(&mut conn, &msg(13, &[4, 0, 0, 0], sess + 99, 1))) != OK);
    check!("echo related zero ids ok",
        status(&process_message(&mut conn, &msgf(13, &[4, 0, 0, 0], 0, 0, 4, 0))) == OK);
    check!("create wrong tree denied",
        status(&process_message(&mut conn, &msg(5, &create_body("hello.txt", 1, 1, 0), sess, 7))) != OK);
    let mut resp_flag = msg(13, &[4, 0, 0, 0], sess, 1);
    resp_flag[16] = 1;
    check!("response-flag request rejected", status(&process_message(&mut conn, &resp_flag)) != OK);
    let mut bad_hdr = msg(13, &[4, 0, 0, 0], sess, 1);
    bad_hdr[4..6].copy_from_slice(&63u16.to_le_bytes());
    check!("header structure size strict", status(&process_message(&mut conn, &bad_hdr)) != OK);

    // ---- create/read/write + access checks ----
    let r = create(&mut conn, sess, "hello.txt", 0x3, 1, 0);
    check!("create rw ok", status(&r) == OK);
    let id = file_id(&r);
    let r = process_message(&mut conn, &msg(8, &read_body(id, 5, 0), sess, 1));
    check!("read hello", status(&r) == OK && &r[80..85] == b"hello");
    let r = process_message(&mut conn, &msg(9, &write_body(id, 5, b"!"), sess, 1));
    check!("write append", status(&r) == OK && disk::snapshot("/SHARE/hello.txt").as_deref() == Some(b"hello!".as_slice()));
    check!("close ok", status(&process_message(&mut conn, &msg(6, &id_body(24, 24, id, 8), sess, 1))) == OK);
    check!("flush unknown handle error",
        status(&process_message(&mut conn, &msg(7, &id_body(24, 24, 999_999, 8), sess, 1))) != OK);
    let r = create(&mut conn, sess, "hello.txt", 0x2, 1, 0);
    let wid = file_id(&r);
    check!("read write-only denied",
        status(&process_message(&mut conn, &msg(8, &read_body(wid, 1, 0), sess, 1))) != OK);
    let _ = process_message(&mut conn, &msg(6, &id_body(24, 24, wid, 8), sess, 1));
    let r = create(&mut conn, sess, "hello.txt", 0x1, 1, 0);
    let rid = file_id(&r);
    check!("write read-only handle denied",
        status(&process_message(&mut conn, &msg(9, &write_body(rid, 0, b"X"), sess, 1))) != OK);
    check!("truncate read handle denied",
        status(&process_message(&mut conn, &msg(17, &set_info_body(19, 1, rid, &0u64.to_le_bytes()), sess, 1))) != OK
            && disk::snapshot("/SHARE/hello.txt").map(|d| d.len()) == Some(6));
    check!("delete-disposition read handle denied",
        status(&process_message(&mut conn, &msg(17, &set_info_body(13, 1, rid, &[1]), sess, 1))) != OK);
    let mut rename_buf = vec![0u8; 20];
    let rn = u16b("renamed.txt");
    rename_buf[16..20].copy_from_slice(&(rn.len() as u32).to_le_bytes());
    rename_buf.extend_from_slice(&rn);
    check!("rename read handle denied",
        status(&process_message(&mut conn, &msg(17, &set_info_body(10, 1, rid, &rename_buf), sess, 1))) != OK);
    let _ = process_message(&mut conn, &msg(6, &id_body(24, 24, rid, 8), sess, 1));
    check!("delete-on-close without DELETE denied",
        status(&create(&mut conn, sess, "hello.txt", 0x1, 1, 0x1000)) != OK);
    check!("supersede read-access denied, file intact",
        status(&create(&mut conn, sess, "hello.txt", 0x1, 0, 0)) != OK
            && disk::snapshot("/SHARE/hello.txt").map(|d| d.len()) == Some(6));

    // ---- cross-session handle hijack ----
    let r = create(&mut conn, sess, "hello.txt", 0x3, 1, 0);
    let aid = file_id(&r);
    let mut conn_b = test_conn();
    let sess_b = establish(&mut conn_b);
    check!("B tree ok", status(&tree_connect(&mut conn_b, sess_b, "\\\\srv\\LENAOS")) == OK);
    check!("B read A handle denied",
        status(&process_message(&mut conn_b, &msg(8, &read_body(aid, 1, 0), sess_b, 1))) != OK);
    check!("B write A handle denied",
        status(&process_message(&mut conn_b, &msg(9, &write_body(aid, 0, b"Z"), sess_b, 1))) != OK);
    check!("B close A handle denied",
        status(&process_message(&mut conn_b, &msg(6, &id_body(24, 24, aid, 8), sess_b, 1))) != OK);
    check!("A handle still works",
        status(&process_message(&mut conn, &msg(8, &read_body(aid, 1, 0), sess, 1))) == OK);

    // ---- parser aliasing ----
    let mut bogus = create_body("hello.txt", 1, 1, 0);
    bogus[44..46].copy_from_slice(&60000u16.to_le_bytes());
    check!("create bogus name offset invalid",
        status(&process_message(&mut conn, &msg(5, &bogus, sess, 1))) != OK);
    let mut odd = create_body("hello.txt", 1, 1, 0);
    odd[46..48].copy_from_slice(&19u16.to_le_bytes());
    check!("create odd utf16 name invalid",
        status(&process_message(&mut conn, &msg(5, &odd, sess, 1))) != OK);
    let mut surrogate = create_body("hello.txt", 1, 1, 0);
    surrogate[56..58].copy_from_slice(&0xD800u16.to_le_bytes());
    check!("create unpaired surrogate invalid",
        status(&process_message(&mut conn, &msg(5, &surrogate, sess, 1))) != OK);
    let mut overlap = create_body("hello.txt", 1, 1, 0);
    overlap[44..46].copy_from_slice(&64u16.to_le_bytes());
    check!("create name overlapping fixed invalid",
        status(&process_message(&mut conn, &msg(5, &overlap, sess, 1))) != OK);
    let mut bogus_set = set_info_body(19, 1, aid, &0u64.to_le_bytes());
    bogus_set[8..10].copy_from_slice(&60000u16.to_le_bytes());
    check!("set-info bogus buffer invalid, no truncate",
        status(&process_message(&mut conn, &msg(17, &bogus_set, sess, 1))) != OK
            && disk::snapshot("/SHARE/hello.txt").map(|d| d.len()) == Some(6));
    check!("set-info wrong info-type rejected",
        status(&process_message(&mut conn, &msg(17, &set_info_body(19, 2, aid, &0u64.to_le_bytes()), sess, 1))) != OK
            && disk::snapshot("/SHARE/hello.txt").map(|d| d.len()) == Some(6));
    let r = create(&mut conn, sess, "", 0x1, 1, 0x1);
    check!("create root dir ok", status(&r) == OK);
    let dir_id = file_id(&r);
    let mut bogus_q = query_dir_body(dir_id, "*", 65536);
    bogus_q[24..26].copy_from_slice(&60000u16.to_le_bytes());
    check!("query-dir bogus pattern invalid",
        status(&process_message(&mut conn, &msg(14, &bogus_q, sess, 1))) != OK);

    // ---- write/read boundaries ----
    let overflow = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        process_message(&mut conn, &msg(9, &write_body(aid, u64::MAX - 1, b"abcd"), sess, 1))
    }));
    check!("write offset overflow rejected no panic",
        overflow.map(|r| status(&r) != OK).unwrap_or(false));
    check!("write past 16MiB cap rejected",
        status(&process_message(&mut conn, &msg(9, &write_body(aid, 16 * 1024 * 1024 - 1, b"ab"), sess, 1))) != OK);
    check!("zero write past EOF no extend",
        status(&process_message(&mut conn, &msg(9, &write_body(aid, 1000, b""), sess, 1))) == OK
            && disk::snapshot("/SHARE/hello.txt").map(|d| d.len()) == Some(6));
    check!("read zero at EOF ok",
        status(&process_message(&mut conn, &msg(8, &read_body(aid, 0, 6), sess, 1))) == OK);
    check!("read past EOF status",
        status(&process_message(&mut conn, &msg(8, &read_body(aid, 1, 6), sess, 1))) == 0xC000_0011);
    let big = vec![7u8; 1024 * 1024 + 1];
    check!("write over MaxWrite rejected",
        status(&process_message(&mut conn, &msg(9, &write_body(aid, 0, &big), sess, 1))) != OK);
    let _ = process_message(&mut conn, &msg(6, &id_body(24, 24, aid, 8), sess, 1));

    // ---- readonly toggle enforcement ----
    disk::seed("/SHARE/toggle.txt", b"data");
    let r = create(&mut conn, sess, "toggle.txt", 0x3 | 0x1_0000, 1, 0x1000);
    check!("create delete-on-close with DELETE ok", status(&r) == OK);
    let tid = file_id(&r);
    handle_command("readonly on");
    check!("write after readonly-on denied",
        status(&process_message(&mut conn, &msg(9, &write_body(tid, 0, b"X"), sess, 1))) != OK);
    check!("create new in readonly denied",
        status(&create(&mut conn, sess, "newfile.txt", 0x3, 2, 0)) != OK
            && disk::snapshot("/SHARE/newfile.txt").is_none());
    let _ = process_message(&mut conn, &msg(6, &id_body(24, 24, tid, 8), sess, 1));
    check!("delete-on-close suppressed by readonly",
        disk::snapshot("/SHARE/toggle.txt").is_some());
    handle_command("readonly off");

    // ---- rename rules ----
    disk::seed("/SHARE/src.txt", b"src");
    disk::seed("/SHARE/dst.txt", b"dst");
    let r = create(&mut conn, sess, "src.txt", 0x1 | 0x1_0000, 1, 0);
    let sid = file_id(&r);
    let mut rb = vec![0u8; 20];
    let rn = u16b("dst.txt");
    rb[16..20].copy_from_slice(&(rn.len() as u32).to_le_bytes());
    rb.extend_from_slice(&rn);
    check!("rename over existing without replace denied",
        status(&process_message(&mut conn, &msg(17, &set_info_body(10, 1, sid, &rb), sess, 1))) != OK
            && disk::snapshot("/SHARE/dst.txt").as_deref() == Some(b"dst".as_slice()));
    rb[0] = 1;
    check!("rename with replace ok",
        status(&process_message(&mut conn, &msg(17, &set_info_body(10, 1, sid, &rb), sess, 1))) == OK
            && disk::snapshot("/SHARE/dst.txt").as_deref() == Some(b"src".as_slice()));
    let mut rb2 = vec![0u8; 20];
    rb2[0] = 1;
    let rn2 = u16b("..\\escape.txt");
    rb2[16..20].copy_from_slice(&(rn2.len() as u32).to_le_bytes());
    rb2.extend_from_slice(&rn2);
    check!("rename escape denied",
        status(&process_message(&mut conn, &msg(17, &set_info_body(10, 1, sid, &rb2), sess, 1))) != OK
            && disk::snapshot("/escape.txt").is_none());
    let _ = process_message(&mut conn, &msg(6, &id_body(24, 24, sid, 8), sess, 1));

    // ---- query-directory output cap + pagination ----
    for i in 0..30 {
        disk::seed(&format!("/SHARE/many/file-{:02}-with-a-long-name.txt", i), b"x");
    }
    let r = create(&mut conn, sess, "many", 0x1, 1, 0x1);
    let mid = file_id(&r);
    let r1 = process_message(&mut conn, &msg(14, &query_dir_body(mid, "*", 256), sess, 1));
    check!("query-dir respects output cap", status(&r1) == OK && r1.len() <= 64 + 8 + 256);
    let r2 = process_message(&mut conn, &msg(14, &query_dir_body(mid, "*", 256), sess, 1));
    check!("query-dir second page differs", status(&r2) == OK && r2 != r1);
    check!("query-dir zero output buffer",
        status(&process_message(&mut conn, &msg(14, &query_dir_body(mid, "*", 0), sess, 1))) != OK);
    let _ = process_message(&mut conn, &msg(6, &id_body(24, 24, mid, 8), sess, 1));
    let _ = process_message(&mut conn, &msg(6, &id_body(24, 24, dir_id, 8), sess, 1));

    // ---- compound validation ----
    let echo = msgf(13, &[4, 0, 0, 0], sess, 1, 0, 72);
    let mut compound = echo.clone();
    compound.resize(72, 0);
    compound.extend_from_slice(&msg(13, &[4, 0, 0, 0], sess, 1));
    let r = process_message(&mut conn, &compound);
    check!("compound echo+echo ok",
        status(&r) == OK && r.len() > 72
            && u32::from_le_bytes(r[20..24].try_into().unwrap()) == 72);
    // Malformed second header: first request must not execute.
    disk::seed("/SHARE/compound-victim.txt", b"keep");
    let first = msgf(5, &create_body("compound-victim.txt", 0x3, 0, 0), sess, 1, 0, 0);
    let first_len = (first.len() + 7) & !7;
    let mut bad = first.clone();
    bad[20..24].copy_from_slice(&(first_len as u32).to_le_bytes());
    bad.resize(first_len, 0);
    bad.extend_from_slice(b"GARBAGEGARBAGE");
    let r = process_message(&mut conn, &bad);
    check!("compound malformed tail: no side effect",
        status(&r) != OK
            && disk::snapshot("/SHARE/compound-victim.txt").as_deref() == Some(b"keep".as_slice()));
    let mut unaligned = msgf(13, &[4, 0, 0, 0], sess, 1, 0, 65);
    unaligned.resize(65, 0);
    unaligned.extend_from_slice(&msg(13, &[4, 0, 0, 0], sess, 1));
    check!("compound unaligned next rejected",
        status(&process_message(&mut conn, &unaligned)) != OK);
    let mut chain: Vec<u8> = Vec::new();
    for i in 0..40 {
        let last = i == 39;
        let mut e = msgf(13, &[4, 0, 0, 0], sess, 1, 0, if last { 0 } else { 72 });
        if !last { e.resize(72, 0); }
        chain.extend_from_slice(&e);
    }
    let r = process_message(&mut conn, &chain);
    check!("compound count capped", status(&r) != OK && r.len() < 512);

    // ---- logoff cleanup ----
    disk::seed("/SHARE/logoff.txt", b"bye");
    let r = create(&mut conn_b, sess_b, "logoff.txt", 0x1 | 0x1_0000, 1, 0x1000);
    check!("B create delete-on-close ok", status(&r) == OK);
    let lid = file_id(&r);
    check!("logoff ok", status(&process_message(&mut conn_b, &msg(2, &[4, 0, 0, 0], sess_b, 0))) == OK);
    check!("logoff fired delete-on-close", disk::snapshot("/SHARE/logoff.txt").is_none());
    check!("create after logoff denied",
        status(&create(&mut conn_b, sess_b, "hello.txt", 1, 1, 0)) != OK);
    let _ = lid;

    // ---- system paths with root=/ ----
    handle_command("root /");
    let mut conn_c = test_conn();
    let sess_c = establish(&mut conn_c);
    check!("root=/ tree ok", status(&tree_connect(&mut conn_c, sess_c, "\\\\srv\\LENAOS")) == OK);
    check!("root=/ USERS.TXT denied",
        status(&create(&mut conn_c, sess_c, "USERS.TXT", 0x1, 1, 0)) != OK);
    check!("root=/ SMB.TXT denied",
        status(&create(&mut conn_c, sess_c, "SMB.TXT", 0x1, 1, 0)) != OK);
    let r = create(&mut conn_c, sess_c, "", 0x1, 1, 0x1);
    let root_id = file_id(&r);
    let r = process_message(&mut conn_c, &msg(14, &query_dir_body(root_id, "*", 65536), sess_c, 1));
    let users16 = u16b("USERS.TXT");
    check!("root=/ listing hides system files",
        status(&r) == OK && !r.windows(users16.len()).any(|w| w == users16.as_slice()));
    let _ = process_message(&mut conn_c, &msg(6, &id_body(24, 24, root_id, 8), sess_c, 1));
    handle_command("root /SHARE");
    check!("root with dotdot via command rejected", {
        handle_command("root /SHARE/../SYSTEM");
        status_line().contains("root=/SHARE)") || status_line().contains("root=/SHARE ")
    });
    handle_command("root /SHARE");

    // ---- poll framing ----
    net::tcp::clear_sent();
    let neg = msg(0, &negotiate_body(&[0x0302], 1), 0, 0);
    let mut framed = vec![0u8, 0, 0, neg.len() as u8];
    framed.extend_from_slice(&neg);
    net::tcp::inject(PORT, 1, &framed);
    poll();
    check!("poll framed negotiate answered",
        net::tcp::sent().iter().any(|(_, d)| d.len() > 4 && &d[4..8] == b"\xFESMB"));
    net::tcp::clear_sent();
    net::tcp::inject(PORT, 2, &neg); // raw magic, no length prefix
    poll();
    check!("poll raw unframed magic dropped", net::tcp::sent().is_empty());
    let mut bad_type = vec![0x81u8, 0, 0, neg.len() as u8];
    bad_type.extend_from_slice(&neg);
    net::tcp::inject(PORT, 3, &bad_type);
    poll();
    check!("poll bad netbios type dropped", net::tcp::sent().is_empty());

    // ---- listen failure retry ----
    handle_command("disable");
    net::tcp::set_listen_ok(false);
    handle_command("enable");
    net::tcp::set_listen_ok(true);
    handle_command("enable");
    check!("listen failure retried on re-enable", net::tcp::listening().contains(&PORT));

    // ---- flush failure reported ----
    let r = create(&mut conn, sess, "hello.txt", 0x3, 1, 0);
    let fid = file_id(&r);
    disk::set_fail_writes(true);
    let wr = process_message(&mut conn, &msg(9, &write_body(fid, 0, b"Q"), sess, 1));
    disk::set_fail_writes(false);
    check!("write flush failure reported", status(&wr) != OK);
    let _ = process_message(&mut conn, &msg(6, &id_body(24, 24, fid, 8), sess, 1));

    // ---- open-handle cap ----
    let mut opened = 0;
    let mut denied = false;
    for _ in 0..80 {
        let r = create(&mut conn, sess, "", 0x1, 1, 0x1);
        if status(&r) == OK { opened += 1; } else { denied = true; }
    }
    check!("open handles capped", denied && opened <= 64);
    let _ = process_message(&mut conn, &msg(2, &[4, 0, 0, 0], sess, 0));

    // ---- filetime extreme ----
    drivers::timer::set_wall(Some(u64::MAX));
    let mut c = test_conn();
    let ft = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        process_message(&mut c, &msg(0, &negotiate_body(&[0x0302], 1), 0, 0))
    }));
    check!("filetime extreme no panic",
        ft.map(|r| status(&r) == OK).unwrap_or(false));
    drivers::timer::reset();

    // ---- seeded random: resolve_path confinement + fuzz ----
    let mut rng = Rng(0x1234_5678_9ABC_DEF0);
    let alphabet: Vec<char> = "ab./\\: *?<>\"\u{1}CONtxt".chars().collect();
    let mut confined = true;
    for _ in 0..500 {
        let len = (rng.next() % 40) as usize;
        let s: String = (0..len).map(|_| alphabet[(rng.next() as usize) % alphabet.len()]).collect();
        if let Some(p) = resolve_path("/SHARE", &s) {
            if !(p == "/SHARE" || p.starts_with("/SHARE/")) || p.split('/').any(|seg| seg == "..") {
                confined = false;
            }
        }
    }
    check!("random resolve confinement", confined);
    let mut conn_f = test_conn();
    let sess_f = establish(&mut conn_f);
    let _ = tree_connect(&mut conn_f, sess_f, "\\\\srv\\LENAOS");
    let mut fuzz_ok = true;
    for _ in 0..300 {
        let len = (rng.next() % 300) as usize;
        let mut m: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if len >= 64 && rng.next() % 2 == 0 {
            m[0..4].copy_from_slice(b"\xFESMB");
            m[4..6].copy_from_slice(&64u16.to_le_bytes());
            m[12..14].copy_from_slice(&((rng.next() % 20) as u16).to_le_bytes());
            m[36..40].copy_from_slice(&1u32.to_le_bytes());
            m[40..48].copy_from_slice(&sess_f.to_le_bytes());
        }
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            process_message(&mut conn_f, &m)
        }));
        match r {
            Ok(resp) if resp.len() <= 2 * 1024 * 1024 => {}
            _ => { fuzz_ok = false; break; }
        }
    }
    check!("random message fuzz no panic bounded", fuzz_ok);


    // ---- dialect / compound count boundaries ----
    let mut c = test_conn();
    let mut dialects = vec![0x0202u16; 15];
    dialects.push(0x0302);
    check!("negotiate 16 dialects ok",
        status(&process_message(&mut c, &msg(0, &negotiate_body(&dialects, 1), 0, 0))) == OK);
    let mut c = test_conn();
    dialects.push(0x0300);
    check!("negotiate 17 dialects rejected",
        status(&process_message(&mut c, &msg(0, &negotiate_body(&dialects, 1), 0, 0))) != OK);
    let mut conn_g = test_conn();
    let sess_g = establish(&mut conn_g);
    let _ = tree_connect(&mut conn_g, sess_g, "\\\\srv\\LENAOS");
    for (n, want_ok) in [(16usize, true), (17usize, false)] {
        let mut chain: Vec<u8> = Vec::new();
        for i in 0..n {
            let last = i + 1 == n;
            let mut e = msgf(13, &[4, 0, 0, 0], sess_g, 1, 0, if last { 0 } else { 72 });
            if !last { e.resize(72, 0); }
            chain.extend_from_slice(&e);
        }
        check!(if want_ok { "compound 16 ok" } else { "compound 17 rejected" },
            (status(&process_message(&mut conn_g, &chain)) == OK) == want_ok);
    }

    // ---- wildcard DoS (thread + timeout) ----
    disk::seed(&format!("/SHARE/wild/{}", "a".repeat(40)), b"x");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut conn_w = test_conn();
        let sess_w = establish(&mut conn_w);
        let _ = tree_connect(&mut conn_w, sess_w, "\\\\srv\\LENAOS");
        let r = create(&mut conn_w, sess_w, "wild", 0x1, 1, 0x1);
        let wid2 = file_id(&r);
        let pattern = format!("{}b", "*".repeat(24));
        let r = process_message(&mut conn_w, &msg(14, &query_dir_body(wid2, &pattern, 65536), sess_w, 1));
        let _ = tx.send(status(&r));
    });
    check!("wildcard pattern not exponential",
        rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok());

    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 { std::process::exit(1); }
}
