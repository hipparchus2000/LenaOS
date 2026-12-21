// LENAOS-LINK: 2893322d-361a-5996-b55f-e5d6b308de0d component=bundle2-smb area=bundle2-smb
//! SMB2/3 file share (server), off by default.
//!
//! A bounded SMB2 server over TCP/445 serving one share (default
//! name LENAOS, root /SHARE on the boot disk, read-only unless
//! explicitly made writable). Dialects offered: 2.0.2, 2.1, 3.0,
//! 3.0.2 (3.1.1 is declined — its preauth-integrity requirement
//! is not implemented, and pretending otherwise would break
//! clients worse than negotiating 3.0.2). Guest session setup
//! via SPNEGO/NTLMSSP challenge-response shape; no signing or
//! encryption is required or performed (capabilities = 0), so
//! this is a trusted-LAN share, like the notification companion.
//! Modern Windows disables guest SMB by policy — enable guest
//! access there or use a client that allows it; that is a client
//! policy, stated here rather than worked around.
//!
//! Implemented commands: NEGOTIATE, SESSION_SETUP, LOGOFF,
//! TREE_CONNECT/DISCONNECT, CREATE, CLOSE, FLUSH, READ, WRITE,
//! ECHO, QUERY_DIRECTORY, QUERY_INFO, SET_INFO (rename/delete
//! disposition basics), IOCTL (validate-negotiate-info answered
//! honestly as not-supported). Compound (chained) requests are
//! handled. Paths are normalised and confined to the share root;
//! `..`, absolute and drive paths are rejected. Open files are
//! buffered in memory (16 MiB cap) and written through on
//! WRITE/CLOSE — simple and bounded, not a cache-coherent server.
//! FAT32's 8.3 naming still applies on a FAT32 boot disk; an
//! exFAT disk accepts long names through the same code.
//!
//! Round 34 hardening (Rattle prep, bugs proved pre-fix by
//! tests/rattle_round34_smb_host_test.rs): session/tree
//! gating with header-id checks, per-session handle
//! ownership + cleanup on logoff/disconnect, strict
//! StructureSize/offset/UTF-16 parsing (no silent empty
//! buffers), checked arithmetic, access-mask enforcement
//! (read/write/delete), read-only re-checked on every
//! mutation, system-path reads blocked even at root=/,
//! compound chains validated before any execution, frame
//! and output caps, iterative wildcard matching.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;

use super::{kv_get, read_kv, tcp_recv_available, tcp_send_all, write_kv};
use crate::net::{tcp, Port};
use crate::println;

pub const CONFIG: &str = "/SMB.TXT";
pub const PORT: u16 = 445;
const MAX_FILE: usize = 16 * 1024 * 1024;
const MAX_FRAME: usize = 2 * 1024 * 1024;
const MAX_IO: usize = 1024 * 1024; // advertised MaxRead/MaxWrite
const MAX_OPEN_FILES: usize = 64;
const MAX_BUFFERED: usize = 64 * 1024 * 1024;
const MAX_COMPOUND: usize = 16;
const MAX_PATH: usize = 1024;
const MAX_SEGMENT: usize = 255;

const STATUS_SUCCESS: u32 = 0;
const STATUS_MORE_PROCESSING: u32 = 0xC000_0016;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
const STATUS_OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
const STATUS_OBJECT_NAME_INVALID: u32 = 0xC000_0033;
const STATUS_FILE_IS_A_DIRECTORY: u32 = 0xC000_00BA;
const STATUS_NOT_A_DIRECTORY: u32 = 0xC000_0103;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
const STATUS_INVALID_INFO_CLASS: u32 = 0xC000_0003;
const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
const STATUS_END_OF_FILE: u32 = 0xC000_0011;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
const STATUS_TOO_MANY_OPENED_FILES: u32 = 0xC000_011F;
const STATUS_USER_SESSION_DELETED: u32 = 0xC000_0203;
const STATUS_NETWORK_NAME_DELETED: u32 = 0xC000_00C9;

struct OpenFile {
    id: u64,
    owner_session: u64,
    owner_tree: u32,
    path: String, // absolute boot-disk path
    is_dir: bool,
    readable: bool,
    writable: bool,
    deletable: bool,
    access: u32, // granted desired-access mask
    data: Vec<u8>,
    dirty: bool,
    delete_on_close: bool,
    dir_index: usize,
    dir_pattern: String,
}

pub struct ConnState {
    buf: Vec<u8>,
    session_id: u64,
    tree_id: u32,
    dialect: u16,
    session_stage: u8, // 0 none, 1 challenge sent, 2 established
}

struct State {
    enabled: bool,
    readonly: bool,
    root: String,
    share_name: String,
    listening: bool,
    conns: Vec<(tcp::ConnectionId, ConnState)>,
    files: Vec<OpenFile>,
    next_file_id: u64,
    next_session: u64,
    requests: u64,
}

static STATE: Mutex<State> = Mutex::new(State {
    enabled: false,
    readonly: true,
    root: String::new(),
    share_name: String::new(),
    listening: false,
    conns: Vec::new(),
    files: Vec::new(),
    next_file_id: 1,
    next_session: 0x1000,
    requests: 0,
});

pub fn init() {
    let kv = read_kv(CONFIG);
    let mut st = STATE.lock();
    st.enabled = kv_get(&kv, "enabled") == Some("1");
    st.readonly = kv_get(&kv, "readonly") != Some("0");
    // A bogus configured root/share must not silently widen
    // the share (empty root resolved to the whole disk, a
    // ".." root escaped it): fall back to the defaults.
    let root = kv_get(&kv, "root").unwrap_or("/SHARE");
    st.root = String::from(if valid_root(root) { root } else { "/SHARE" });
    let share = kv_get(&kv, "share").unwrap_or("LENAOS");
    st.share_name = String::from(if valid_share_name(share) { share } else { "LENAOS" });
    let enabled = st.enabled;
    drop(st);
    if enabled {
        start_listening();
        println!("[smb] share enabled from config (\\\\lenaos\\{})", STATE.lock().share_name);
    } else {
        println!("[smb] share off (smb enable to start)");
    }
}

fn persist() {
    let st = STATE.lock();
    let kv = alloc::vec![
        (String::from("enabled"), String::from(if st.enabled { "1" } else { "0" })),
        (String::from("readonly"), String::from(if st.readonly { "1" } else { "0" })),
        (String::from("root"), st.root.clone()),
        (String::from("share"), st.share_name.clone()),
    ];
    drop(st);
    if !write_kv(CONFIG, &kv) {
        println!("[smb] WARNING: could not write {}", CONFIG);
    }
}

fn start_listening() {
    let st = STATE.lock();
    if st.listening {
        return;
    }
    let root = st.root.clone();
    drop(st);
    let _ = crate::fs::boot_disk::create_dir(&root);
    if !crate::fs::boot_disk::is_dir(&root) {
        println!("[smb] share root {} is not a directory; not listening", root);
        return;
    }
    // Only mark listening on success, so a later enable
    // retries a failed bind instead of believing it worked.
    match tcp::listen(Port::new(PORT)) {
        Ok(()) => STATE.lock().listening = true,
        Err(_) => println!("[smb] WARNING: could not listen on {}", PORT),
    }
}

/// Allocate a session/file id. Ids are never 0 and never
/// wrap: at the top of the range allocation fails instead
/// of reissuing an id another handle may still own.
fn alloc_id(next: &mut u64) -> Option<u64> {
    if *next == 0 || *next == u64::MAX {
        return None;
    }
    let id = *next;
    *next += 1;
    Some(id)
}

/// Close every open file owned by a session (tree = None)
/// or by one tree of it: flush dirty data and fire
/// delete-on-close, honouring the current read-only flag.
/// Used on logoff, tree disconnect/switch, disable and
/// connection death so handles cannot leak or outlive the
/// session that opened them.
fn cleanup_files(session_id: u64, tree_id: Option<u32>) {
    let removed: Vec<OpenFile> = {
        let mut st = STATE.lock();
        let mut kept = Vec::new();
        let mut gone = Vec::new();
        for f in st.files.drain(..) {
            if f.owner_session == session_id
                && tree_id.map(|t| t == f.owner_tree).unwrap_or(true)
            {
                gone.push(f);
            } else {
                kept.push(f);
            }
        }
        st.files = kept;
        gone
    };
    let readonly = STATE.lock().readonly;
    for mut f in removed {
        if !readonly {
            let _ = flush_file(&mut f);
            if f.delete_on_close && f.deletable {
                let _ = crate::fs::boot_disk::delete_file(&f.path);
            }
        }
    }
}

fn stop_listening() {
    let conns: Vec<(tcp::ConnectionId, ConnState)> = {
        let mut st = STATE.lock();
        if !st.listening {
            return;
        }
        st.listening = false;
        st.conns.drain(..).collect()
    };
    tcp::unlisten(Port::new(PORT));
    for (id, conn) in conns {
        if conn.session_id != 0 {
            cleanup_files(conn.session_id, None);
        }
        let _ = tcp::close(id);
    }
    // Any handle whose connection already vanished.
    let orphan_sessions: Vec<u64> = {
        let st = STATE.lock();
        st.files.iter().map(|f| f.owner_session).collect()
    };
    for session_id in orphan_sessions {
        cleanup_files(session_id, None);
    }
}

pub fn enabled() -> bool {
    STATE.lock().enabled
}

pub fn status_line() -> String {
    let st = STATE.lock();
    format!(
        "smb {} share={} root={} readonly={} conns={} open={} requests={}",
        if st.enabled { "on" } else { "off" },
        st.share_name, st.root, st.readonly, st.conns.len(), st.files.len(), st.requests
    )
}

// ============================ byte helpers ============================

fn u16le(b: &[u8], off: usize) -> u16 {
    match off.checked_add(2).and_then(|e| b.get(off..e)) {
        Some(v) => u16::from_le_bytes([v[0], v[1]]),
        None => 0,
    }
}
fn u32le(b: &[u8], off: usize) -> u32 {
    match off.checked_add(4).and_then(|e| b.get(off..e)) {
        Some(v) => u32::from_le_bytes([v[0], v[1], v[2], v[3]]),
        None => 0,
    }
}
fn u64le(b: &[u8], off: usize) -> u64 {
    match off.checked_add(8).and_then(|e| b.get(off..e)) {
        Some(v) => u64::from_le_bytes([v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]]),
        None => 0,
    }
}
fn put16(b: &mut [u8], off: usize, v: u16) {
    if let Some(dst) = off.checked_add(2).and_then(|e| b.get_mut(off..e)) {
        dst.copy_from_slice(&v.to_le_bytes());
    }
}
fn put32(b: &mut [u8], off: usize, v: u32) {
    if let Some(dst) = off.checked_add(4).and_then(|e| b.get_mut(off..e)) {
        dst.copy_from_slice(&v.to_le_bytes());
    }
}
fn put64(b: &mut [u8], off: usize, v: u64) {
    if let Some(dst) = off.checked_add(8).and_then(|e| b.get_mut(off..e)) {
        dst.copy_from_slice(&v.to_le_bytes());
    }
}

/// Strict offset/length slice from a request body. Offsets
/// are from the SMB2 header start (body starts at 64) and
/// must point at or past the fixed structure (`min_off`),
/// so a buffer can never alias header/fixed fields. None
/// on any out-of-range field: callers reject the request
/// instead of treating the buffer as empty.
fn body_slice(body: &[u8], off: usize, len: usize, min_off: usize) -> Option<&[u8]> {
    if off < 64 || off < min_off {
        return None;
    }
    let start = off.checked_sub(64)?;
    let end = start.checked_add(len)?;
    body.get(start..end)
}

fn utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}
/// Strict UTF-16LE decode: odd lengths and unpaired
/// surrogates are rejected, never lossy-truncated into a
/// different name than the client asked for.
fn from_utf16le(b: &[u8]) -> Option<String> {
    if b.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c.first().copied().unwrap_or(0), c.get(1).copied().unwrap_or(0)])).collect();
    String::from_utf16(&units).ok()
}

/// FILETIME (100ns since 1601) from the wall clock, or a fixed
/// plausible value when the clock is not set.
fn filetime_now() -> u64 {
    let unix = crate::drivers::timer::wall_clock_unix().unwrap_or(1_767_225_600); // 2026-01-01
    // Saturating: a bogus wall clock must not panic/wrap.
    unix.saturating_add(11_644_473_600).saturating_mul(10_000_000)
}

/// One path segment is safe to hand to the boot filesystem:
/// no controls/NUL, no Windows-reserved characters or
/// device names, no trailing dot/space (Windows strips
/// those, so ".. " and "file.txt." would alias other
/// names), bounded length.
fn valid_segment(seg: &str) -> bool {
    if seg.is_empty() || seg.len() > MAX_SEGMENT {
        return false;
    }
    if seg.ends_with('.') || seg.ends_with(' ') {
        return false;
    }
    if seg.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7F
        || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return false;
    }
    let stem = seg.split('.').next().unwrap_or(seg);
    !matches!(stem.to_ascii_uppercase().as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
        | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
        | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9")
}

/// A configured share root must be an absolute, normalised
/// boot-disk path. Anything else (empty, relative, ".."
/// segments) would silently widen or escape the share.
fn valid_root(root: &str) -> bool {
    if root == "/" {
        return true;
    }
    if !root.starts_with('/') || root.ends_with('/') || root.len() > MAX_PATH {
        return false;
    }
    root.get(1..).unwrap_or("").split('/').all(|seg| seg != "." && seg != ".." && valid_segment(seg))
}

/// Share names go into config, status lines and logs:
/// bounded, no separators, controls or trailing $ tricks.
fn valid_share_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.ends_with('$')
        && !name.ends_with('.')
        && !name.ends_with(' ')
        && name.chars().all(|c| (c as u32) >= 0x20 && c as u32 != 0x7F
            && !matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
}

/// Normalise an SMB path (backslashes, relative to share root)
/// into an absolute boot-disk path, confined to the root.
/// Returns None on traversal/absolute/drive attempts and on
/// any segment the boot filesystem could alias. Pure-ish
/// (root passed in) for the selftest.
pub fn resolve_path(root: &str, smb_path: &str) -> Option<String> {
    if !valid_root(root) || smb_path.len() > MAX_PATH {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in smb_path.split(['\\', '/']) {
        match part {
            "" | "." => {}
            ".." => return None,
            p if valid_segment(p) => parts.push(p),
            _ => return None,
        }
    }
    if parts.is_empty() {
        return Some(String::from(root));
    }
    if root == "/" {
        Some(format!("/{}", parts.join("/")))
    } else {
        Some(format!("{}/{}", root, parts.join("/")))
    }
}

fn wildcard_match(pattern: &str, name: &str) -> bool {
    // Classic * / ? glob, case-insensitive, iterative with
    // single-star backtracking. The recursive form was
    // exponential on patterns like "************b" (a
    // remote CPU/stack DoS); this is O(pattern * name)
    // worst-case with both lengths capped by callers.
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let n: Vec<char> = name.to_ascii_lowercase().chars().collect();
    let mut pi = 0usize;
    let mut ni = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ni = 0usize;
    let mut steps = 0usize;
    let step_cap = p.len().saturating_add(1).saturating_mul(n.len().saturating_add(1)).saturating_add(1);
    while ni < n.len() {
        steps = steps.saturating_add(1);
        if steps > step_cap {
            return false; // unreachable for correct backtracking
        }
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi = pi.saturating_add(1);
            ni = ni.saturating_add(1);
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ni = ni;
            pi = pi.saturating_add(1);
        } else if let Some(sp) = star_pi {
            pi = sp.saturating_add(1);
            star_ni = star_ni.saturating_add(1);
            ni = star_ni;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi = pi.saturating_add(1);
    }
    pi == p.len()
}

// ============================ SPNEGO / NTLM ============================

fn der_len(out: &mut Vec<u8>, len: usize) {
    // DER definite length, exact at every size (the old
    // form truncated lengths past 65535 into a wrong
    // two-byte encoding).
    if len < 128 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len < 256 {
        out.push(0x81);
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len < 65536 {
        out.push(0x82);
        out.push(u8::try_from(len >> 8).unwrap_or(0));
        out.push(u8::try_from(len & 0xFF).unwrap_or(0));
    } else {
        out.push(0x83);
        out.push(u8::try_from(len >> 16).unwrap_or(0));
        out.push(u8::try_from((len >> 8) & 0xFF).unwrap_or(0));
        out.push(u8::try_from(len & 0xFF).unwrap_or(0));
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![tag];
    der_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

/// SPNEGO NegTokenResp wrapping an NTLMSSP token.
fn spnego_response(neg_state: u8, ntlm: &[u8]) -> Vec<u8> {
    // [0] negState ENUMERATED, [1] supportedMech OID (NTLMSSP
    // 1.3.6.1.4.1.311.2.2.10), [2] responseToken OCTET STRING.
    let mut body = Vec::new();
    body.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x0A, &[neg_state])));
    let oid = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A];
    body.extend_from_slice(&der_tlv(0xA1, &der_tlv(0x06, &oid)));
    if !ntlm.is_empty() {
        body.extend_from_slice(&der_tlv(0xA2, &der_tlv(0x04, ntlm)));
    }
    der_tlv(0x30, &body)
}

fn ntlm_challenge() -> Vec<u8> {
    // NTLMSSP type 2, target "LENAOS", guest-friendly flags.
    let target = utf16le("LENAOS");
    let mut msg = Vec::new();
    msg.extend_from_slice(b"NTLMSSP\0");
    msg.extend_from_slice(&2u32.to_le_bytes());
    let target_offset = 56u32;
    msg.extend_from_slice(&u16::try_from(target.len()).unwrap_or(u16::MAX).to_le_bytes());
    msg.extend_from_slice(&u16::try_from(target.len()).unwrap_or(u16::MAX).to_le_bytes());
    msg.extend_from_slice(&target_offset.to_le_bytes());
    // Flags: UNICODE|REQUEST_TARGET|NTLM|ALWAYS_SIGN|
    // TARGET_TYPE_SERVER|EXTENDED_SESSIONSECURITY|TARGET_INFO|
    // VERSION|128|56
    let flags: u32 = 0x0000_0001
        | 0x0000_0004
        | 0x0000_0200
        | 0x0000_8000
        | 0x0002_0000
        | 0x0008_0000
        | 0x0080_0000
        | 0x0200_0000
        | 0x2000_0000
        | 0x8000_0000;
    msg.extend_from_slice(&flags.to_le_bytes());
    let mut challenge = [0u8; 8];
    crate::crypto::rng::fill_bytes(&mut challenge);
    msg.extend_from_slice(&challenge);
    msg.extend_from_slice(&[0u8; 8]); // reserved
    // TargetInfo: NB domain + NB computer + EOL.
    let mut info = Vec::new();
    for (id, val) in [(2u16, "LENAOS"), (1u16, "LENAOS")] {
        let v = utf16le(val);
        info.extend_from_slice(&id.to_le_bytes());
        info.extend_from_slice(&u16::try_from(v.len()).unwrap_or(u16::MAX).to_le_bytes());
        info.extend_from_slice(&v);
    }
    info.extend_from_slice(&0u16.to_le_bytes());
    info.extend_from_slice(&0u16.to_le_bytes());
    let info_offset = target_offset.saturating_add(u32::try_from(target.len()).unwrap_or(u32::MAX));
    msg.extend_from_slice(&u16::try_from(info.len()).unwrap_or(u16::MAX).to_le_bytes());
    msg.extend_from_slice(&u16::try_from(info.len()).unwrap_or(u16::MAX).to_le_bytes());
    msg.extend_from_slice(&info_offset.to_le_bytes());
    msg.extend_from_slice(&[10, 0, 0, 0, 0, 0, 0, 15]); // version
    debug_assert_eq!(msg.len(), 56);
    msg.extend_from_slice(&target);
    msg.extend_from_slice(&info);
    msg
}

// ============================ protocol core ============================

struct Header {
    command: u16,
    flags: u32,
    next_command: u32,
    message_id: u64,
    tree_id: u32,
    session_id: u64,
}

fn parse_header(msg: &[u8]) -> Option<Header> {
    // StructureSize must be 64 and the server-response flag
    // must be clear: a response is not a request.
    if msg.len() < 64 || &msg[0..4] != b"\xFESMB"
        || u16le(msg, 4) != 64
        || u32le(msg, 16) & 0x0000_0001 != 0
    {
        return None;
    }
    Some(Header {
        command: u16le(msg, 12),
        flags: u32le(msg, 16),
        next_command: u32le(msg, 20),
        message_id: u64le(msg, 24),
        tree_id: u32le(msg, 36),
        session_id: u64le(msg, 40),
    })
}

fn response_header(req: &Header, status: u32, session_id: u64, tree_id: u32) -> Vec<u8> {
    let mut h = alloc::vec![0u8; 64];
    h[0..4].copy_from_slice(b"\xFESMB");
    put16(&mut h, 4, 64); // StructureSize
    put16(&mut h, 6, 1); // CreditCharge
    put32(&mut h, 8, status);
    put16(&mut h, 12, req.command);
    put16(&mut h, 14, 32); // CreditResponse
    put32(&mut h, 16, 0x0000_0001); // Flags: server response
    put64(&mut h, 24, req.message_id);
    put32(&mut h, 36, tree_id);
    put64(&mut h, 40, session_id);
    h
}

fn error_response(req: &Header, status: u32, session_id: u64, tree_id: u32) -> Vec<u8> {
    let mut out = response_header(req, status, session_id, tree_id);
    let mut body = alloc::vec![0u8; 9];
    put16(&mut body, 0, 9);
    // ErrorContextCount=0, Reserved=0, ByteCount=0, one pad byte.
    out.extend_from_slice(&body);
    out
}

/// Process one SMB2 message (possibly compounded). Connection
/// state is passed in/out so the selftest can drive the core
/// without sockets. Returns response bytes (unframed).
/// The whole compound chain is validated before any request
/// executes, so a malformed tail cannot leave earlier
/// requests half-applied.
pub fn process_message(conn: &mut ConnState, msg: &[u8]) -> Vec<u8> {
    if msg.len() > MAX_FRAME {
        return match parse_header(msg) {
            Some(req) => error_response(&req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id),
            None => Vec::new(),
        };
    }
    // Pre-validate the chain: headers, 8-byte alignment,
    // NextCommand within the frame, bounded count.
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut offset = 0usize;
    let mut valid = true;
    loop {
        if spans.len() >= MAX_COMPOUND {
            valid = false;
            break;
        }
        let Some(req) = parse_header(msg.get(offset..).unwrap_or(&[])) else {
            valid = false;
            break;
        };
        if req.next_command == 0 {
            spans.push((offset, msg.len()));
            break;
        }
        let next = req.next_command as usize;
        if next < 64 || next % 8 != 0 {
            valid = false;
            break;
        }
        match offset.checked_add(next) {
            Some(end) if end.checked_add(64).map_or(false, |e| e <= msg.len()) => {
                spans.push((offset, end));
                offset = end;
            }
            _ => {
                valid = false;
                break;
            }
        }
    }
    if !valid {
        return match parse_header(msg) {
            Some(req) => error_response(&req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id),
            None => Vec::new(),
        };
    }
    let mut responses: Vec<Vec<u8>> = Vec::new();
    for (start, end) in spans {
        let Some(req) = parse_header(msg.get(start..end).unwrap_or(&[])) else {
            break; // validated above; unreachable
        };
        {
            let mut st = STATE.lock();
            st.requests = st.requests.saturating_add(1);
        }
        responses.push(process_single(conn, &req, msg.get(start..end).unwrap_or(&[])));
    }
    // Join compounded responses with 8-byte alignment + NextCommand.
    let mut out = Vec::new();
    let count = responses.len();
    for (i, mut resp) in responses.into_iter().enumerate() {
        if i.saturating_add(1) < count {
            let padded = (resp.len() + 7) & !7;
            put32(&mut resp, 20, u32::try_from(padded).unwrap_or(u32::MAX));
            resp.resize(padded, 0);
        }
        out.extend_from_slice(&resp);
    }
    out
}

/// Header session id matches the connection's established
/// session. Related-compound requests may carry 0 and
/// inherit; a nonzero mismatch is always rejected.
fn session_ok(conn: &ConnState, req: &Header) -> bool {
    conn.session_stage == 2
        && conn.session_id != 0
        && (req.session_id == conn.session_id
            || (req.session_id == 0 && req.flags & 0x0000_0004 != 0))
}

fn tree_ok(conn: &ConnState, req: &Header) -> bool {
    conn.tree_id != 0
        && (req.tree_id == conn.tree_id
            || (req.tree_id == 0 && req.flags & 0x0000_0004 != 0))
}

fn process_single(conn: &mut ConnState, req: &Header, msg: &[u8]) -> Vec<u8> {
    let body = &msg[64.min(msg.len())..];
    // Gate by command class. Before this, a fresh connection
    // could tree-connect/create/read/write with no session
    // at all, and header ids were never checked.
    match req.command {
        0 => {
            // NEGOTIATE only on a fresh connection: no
            // re-negotiation downgrade mid-session.
            if conn.session_stage != 0 || conn.dialect != 0 || req.session_id != 0 || req.tree_id != 0 {
                return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
            }
            return negotiate(conn, req, body);
        }
        1 => {
            // SESSION_SETUP: before establishment the header
            // id is 0 or the challenge-assigned id; after
            // establishment it must match exactly.
            let id_ok = if conn.session_stage == 2 {
                session_ok(conn, req)
            } else {
                req.session_id == 0 || req.session_id == conn.session_id
            };
            if !id_ok {
                return error_response(req, STATUS_USER_SESSION_DELETED, conn.session_id, conn.tree_id);
            }
            return session_setup(conn, req, body);
        }
        2 | 3 | 13 => {
            if !session_ok(conn, req) {
                return error_response(req, STATUS_USER_SESSION_DELETED, conn.session_id, conn.tree_id);
            }
        }
        4 | 5 | 6 | 7 | 8 | 9 | 11 | 14 | 16 | 17 => {
            if !session_ok(conn, req) {
                return error_response(req, STATUS_USER_SESSION_DELETED, conn.session_id, conn.tree_id);
            }
            if !tree_ok(conn, req) {
                return error_response(req, STATUS_NETWORK_NAME_DELETED, conn.session_id, conn.tree_id);
            }
            // File operations only on the disk share, never
            // IPC$ (QUERY_INFO may probe IPC$ filesystem info).
            if conn.tree_id != 1 && req.command != 16 && req.command != 4 {
                return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
            }
        }
        _ => return error_response(req, STATUS_NOT_SUPPORTED, conn.session_id, conn.tree_id),
    }
    match req.command {
        2 => {
            // LOGOFF: close the session's handles first.
            if body.len() < 4 || u16le(body, 0) != 4 {
                return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
            }
            cleanup_files(conn.session_id, None);
            conn.session_stage = 0;
            conn.session_id = 0;
            conn.tree_id = 0;
            simple_response(req, conn, 4)
        }
        3 => tree_connect(conn, req, body),
        4 => {
            if body.len() < 4 || u16le(body, 0) != 4 {
                return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
            }
            cleanup_files(conn.session_id, Some(conn.tree_id));
            conn.tree_id = 0;
            simple_response(req, conn, 4)
        }
        5 => create(conn, req, body),
        6 => close(conn, req, body),
        7 => flush(conn, req, body),
        8 => read(conn, req, body),
        9 => write(conn, req, body),
        11 => error_response(req, STATUS_NOT_SUPPORTED, conn.session_id, conn.tree_id),
        13 => {
            if body.len() < 4 || u16le(body, 0) != 4 {
                return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
            }
            simple_response(req, conn, 4) // ECHO
        }
        14 => query_directory(conn, req, body),
        16 => query_info(conn, req, body),
        17 => set_info(conn, req, body),
        _ => error_response(req, STATUS_NOT_SUPPORTED, conn.session_id, conn.tree_id),
    }
}

fn simple_response(req: &Header, conn: &ConnState, structure_size: u16) -> Vec<u8> {
    let mut out = response_header(req, STATUS_SUCCESS, conn.session_id, conn.tree_id);
    let mut body = alloc::vec![0u8; structure_size as usize];
    put16(&mut body, 0, structure_size);
    out.extend_from_slice(&body);
    out
}

fn negotiate(conn: &mut ConnState, req: &Header, body: &[u8]) -> Vec<u8> {
    if body.len() < 36 || u16le(body, 0) != 36 {
        return error_response(req, STATUS_INVALID_PARAMETER, 0, 0);
    }
    // Signing-required clients must not be silently
    // downgraded to an unsigned guest session.
    if u16le(body, 4) & 0x0002 != 0 {
        return error_response(req, STATUS_NOT_SUPPORTED, 0, 0);
    }
    let dialect_count = u16le(body, 2) as usize;
    if dialect_count == 0 || dialect_count > 16
        || body.len() < 36 + dialect_count * 2
    {
        return error_response(req, STATUS_INVALID_PARAMETER, 0, 0);
    }
    let mut offered: Vec<u16> = Vec::new();
    for i in 0..dialect_count {
        offered.push(u16le(body, 36 + i * 2));
    }
    // Highest we implement: 3.0.2, then 3.0, 2.1, 2.0.2.
    let dialect = [0x0302u16, 0x0300, 0x0210, 0x0202]
        .iter()
        .copied()
        .find(|d| offered.contains(d));
    let Some(dialect) = dialect else {
        // STATUS_NOT_SUPPORTED with dialect 0xFFFF is the SMB2 way
        // to say "no common dialect" (SMB1-only client).
        let mut out = response_header(req, STATUS_NOT_SUPPORTED, 0, 0);
        let mut b = alloc::vec![0u8; 65];
        put16(&mut b, 0, 65);
        put16(&mut b, 4, 0xFFFF);
        out.extend_from_slice(&b);
        return out;
    };
    conn.dialect = dialect;
    // SPNEGO negTokenInit advertising NTLMSSP.
    let sec = spnego_init();
    let mut out = response_header(req, STATUS_SUCCESS, 0, 0);
    let mut b = alloc::vec![0u8; 64];
    put16(&mut b, 0, 65);
    put16(&mut b, 2, 1); // SecurityMode: signing enabled, not required
    put16(&mut b, 4, dialect);
    // ServerGuid
    b[8..24].copy_from_slice(b"LENAOS-SMB-SRVR!");
    put32(&mut b, 24, 0); // Capabilities: none (no DFS/encryption/large-MTU claims)
    put32(&mut b, 28, 1024 * 1024); // MaxTransact
    put32(&mut b, 32, 1024 * 1024); // MaxRead
    put32(&mut b, 36, 1024 * 1024); // MaxWrite
    put64(&mut b, 40, filetime_now());
    put64(&mut b, 48, filetime_now());
    put16(&mut b, 56, 128); // SecurityBufferOffset
    put16(&mut b, 58, u16::try_from(sec.len()).unwrap_or(u16::MAX));
    out.extend_from_slice(&b);
    out.extend_from_slice(&sec);
    println!("[smb] negotiate dialect {:04x}", dialect);
    out
}

fn spnego_init() -> Vec<u8> {
    // [APPLICATION 0] SEQUENCE { OID SPNEGO, [0] SEQUENCE {
    //   [0] mechTypes SEQUENCE OF OID NTLMSSP } }
    let ntlm_oid = der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A]);
    let mech_list = der_tlv(0x30, &ntlm_oid);
    let neg_token_init = der_tlv(0x30, &der_tlv(0xA0, &mech_list));
    let spnego_oid = der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x02]);
    let mut inner = spnego_oid;
    inner.extend_from_slice(&der_tlv(0xA0, &neg_token_init));
    der_tlv(0x60, &inner)
}

fn session_setup(conn: &mut ConnState, req: &Header, body: &[u8]) -> Vec<u8> {
    if body.len() < 24 || u16le(body, 0) != 25 {
        return error_response(req, STATUS_INVALID_PARAMETER, 0, 0);
    }
    // PreviousSessionId binding to another session is a
    // downgrade/hijack shape we do not support.
    let previous = u64le(body, 16);
    if previous != 0 && previous != conn.session_id {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, 0);
    }
    let sec_off = u16le(body, 12) as usize;
    let sec_len = u16le(body, 14) as usize;
    let sec: &[u8] = if sec_len == 0 {
        &[]
    } else {
        match body_slice(body, sec_off, sec_len, 88) {
            Some(v) => v,
            None => return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, 0),
        }
    };
    // Find the NTLMSSP token inside the SPNEGO blob. The
    // message type is a u32 and each message has a minimum
    // fixed size; a lone type byte is not a token.
    let ntlm = sec.windows(8).position(|w| w == b"NTLMSSP\0").map(|pos| {
        let ty = u32le(sec, pos + 8);
        (ty, sec.len().saturating_sub(pos))
    });
    let ntlm_type = match ntlm {
        Some((1, len)) if len >= 32 => Some(1),
        Some((3, len)) if len >= 64 => Some(3),
        Some(_) => {
            return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, 0);
        }
        None => None,
    };
    match (conn.session_stage, ntlm_type) {
        (0, Some(1)) | (1, Some(1)) | (2, Some(1)) | (_, None) if conn.session_stage != 2 || ntlm_type == Some(1) => {
            // Type 1 (or a mech-list-only first token) ->
            // challenge. On an established session this is a
            // re-authentication restart, not a free pass.
            conn.session_stage = 1;
            if conn.session_id == 0 {
                let mut st = STATE.lock();
                match alloc_id(&mut st.next_session) {
                    Some(id) => conn.session_id = id,
                    None => return error_response(req, STATUS_ACCESS_DENIED, 0, 0),
                }
            }
            let token = spnego_response(1, &ntlm_challenge());
            session_response(req, conn, STATUS_MORE_PROCESSING, 0, &token)
        }
        (1, Some(3)) => {
            // Type 3 -> guest session established. Credentials are
            // not checked: this is a guest share by design.
            conn.session_stage = 2;
            let token = spnego_response(0, &[]);
            println!("[smb] guest session {:#x} established", conn.session_id);
            session_response(req, conn, STATUS_SUCCESS, 0x0001, &token)
        }
        _ => error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, 0),
    }
}

fn session_response(req: &Header, conn: &ConnState, status: u32, flags: u16, token: &[u8]) -> Vec<u8> {
    let mut out = response_header(req, status, conn.session_id, 0);
    let mut b = alloc::vec![0u8; 8];
    put16(&mut b, 0, 9);
    put16(&mut b, 2, flags);
    put16(&mut b, 4, 72);
    put16(&mut b, 6, u16::try_from(token.len()).unwrap_or(u16::MAX));
    out.extend_from_slice(&b);
    out.extend_from_slice(token);
    out
}

fn tree_connect(conn: &mut ConnState, req: &Header, body: &[u8]) -> Vec<u8> {
    if body.len() < 8 || u16le(body, 0) != 9 {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, 0);
    }
    let path_off = u16le(body, 4) as usize;
    let path_len = u16le(body, 6) as usize;
    let Some(path_bytes) = body_slice(body, path_off, path_len, 72) else {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, 0);
    };
    let Some(path) = from_utf16le(path_bytes) else {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, 0);
    };
    // Exactly \\server\\share: a bare share name, a
    // sub-path, a trailing slash or "$$$" suffixes must not
    // alias the share. The raw path is never logged
    // (control characters would forge log lines).
    let share = match path.strip_prefix("\\\\") {
        Some(rest) => match rest.split_once('\\') {
            Some((server, share))
                if !server.is_empty()
                    && !share.is_empty()
                    && !share.contains('\\')
                    && !share.contains('/')
                    && server.chars().all(|c| (c as u32) >= 0x20 && c as u32 != 0x7F)
                    && share.chars().all(|c| (c as u32) >= 0x20 && c as u32 != 0x7F) =>
            {
                share
            }
            _ => "",
        },
        None => "",
    };
    let (share_name, readonly) = {
        let st = STATE.lock();
        (st.share_name.clone(), st.readonly)
    };
    let is_ipc = share.eq_ignore_ascii_case("IPC$");
    if !is_ipc && !share.eq_ignore_ascii_case(&share_name) {
        println!("[smb] tree connect to unknown share ({} chars)", path.chars().count());
        return error_response(req, STATUS_OBJECT_NAME_NOT_FOUND, conn.session_id, 0);
    }
    let new_tree = if is_ipc { 2 } else { 1 };
    if conn.tree_id != 0 && conn.tree_id != new_tree {
        cleanup_files(conn.session_id, Some(conn.tree_id));
    }
    conn.tree_id = new_tree;
    let mut out = response_header(req, STATUS_SUCCESS, conn.session_id, conn.tree_id);
    let mut b = alloc::vec![0u8; 16];
    put16(&mut b, 0, 16);
    b[2] = if is_ipc { 2 } else { 1 }; // ShareType disk/pipe
    put32(&mut b, 4, 0); // ShareFlags
    put32(&mut b, 8, 0); // Capabilities
    // MaximalAccess: read (+write when writable)
    put32(&mut b, 12, if readonly { 0x0012_00A9 } else { 0x001F_01FF });
    out.extend_from_slice(&b);
    println!("[smb] tree connect {} (id {})", if is_ipc { "IPC$" } else { &share_name }, conn.tree_id);
    out
}

fn file_id_bytes(id: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&id.to_le_bytes());
    b[8..16].copy_from_slice(&id.to_le_bytes());
    b
}
fn parse_file_id(body: &[u8], off: usize) -> u64 {
    u64le(body, off)
}

fn create(conn: &mut ConnState, req: &Header, body: &[u8]) -> Vec<u8> {
    if body.len() < 56 || u16le(body, 0) != 57 {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
    }
    let desired_access = u32le(body, 24);
    let disposition = u32le(body, 36);
    let options = u32le(body, 40);
    let name_off = u16le(body, 44) as usize;
    let name_len = u16le(body, 46) as usize;
    let name = if name_len == 0 {
        String::new() // share root
    } else {
        let Some(name_bytes) = body_slice(body, name_off, name_len, 120) else {
            return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
        };
        let Some(name) = from_utf16le(name_bytes) else {
            return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
        };
        name
    };
    let (root, readonly) = {
        let st = STATE.lock();
        (st.root.clone(), st.readonly)
    };
    let Some(path) = resolve_path(&root, &name) else {
        return error_response(req, STATUS_OBJECT_NAME_INVALID, conn.session_id, conn.tree_id);
    };
    // System paths stay blocked on read as well as write,
    // even when the share root is moved to /.
    if crate::fs::boot_disk::is_system_path(&path) {
        return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
    }
    // Granted access from the requested mask. MAXIMUM_ALLOWED
    // grants whatever the share allows; anything else must
    // ask for the specific rights it later exercises.
    let maximum = desired_access & 0x0200_0000 != 0;
    let readable = maximum
        || desired_access & (0x0000_0001 | 0x8000_0000 | 0x2000_0000 | 0x1000_0000) != 0;
    let writable_access = desired_access & (0x0000_0002 | 0x0000_0004 | 0x4000_0000 | 0x1000_0000) != 0;
    let deletable = (maximum && !readonly)
        || desired_access & (0x0001_0000 | 0x1000_0000) != 0;
    let delete_on_close = options & 0x0000_1000 != 0; // FILE_DELETE_ON_CLOSE
    if delete_on_close && !deletable {
        return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
    }
    let want_dir = options & 0x0000_0001 != 0; // FILE_DIRECTORY_FILE
    let is_dir = crate::fs::boot_disk::is_dir(&path);
    let is_file = crate::fs::boot_disk::is_file(&path);
    let exists = is_dir || is_file;
    let is_root = path == root;

    // Disposition handling.
    let mut action: u32 = 1; // FILE_OPENED
    match disposition {
        1 => {
            // OPEN
            if !exists {
                return error_response(req, STATUS_OBJECT_NAME_NOT_FOUND, conn.session_id, conn.tree_id);
            }
        }
        2 => {
            // CREATE: must not exist
            if exists {
                return error_response(req, STATUS_OBJECT_NAME_COLLISION, conn.session_id, conn.tree_id);
            }
            action = 2;
        }
        3 => {
            // OPEN_IF
            if !exists {
                action = 2;
            }
        }
        0 | 4 | 5 => {
            // SUPERSEDE / OVERWRITE / OVERWRITE_IF: truncating
            // requires explicit write access, not merely a
            // writable share.
            if !writable_access {
                return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
            }
            if disposition == 4 && !exists {
                return error_response(req, STATUS_OBJECT_NAME_NOT_FOUND, conn.session_id, conn.tree_id);
            }
            if is_dir {
                return error_response(req, STATUS_FILE_IS_A_DIRECTORY, conn.session_id, conn.tree_id);
            }
            action = if exists { 3 } else { 2 };
        }
        _ => return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id),
    }
    if want_dir && exists && !is_dir {
        return error_response(req, STATUS_NOT_A_DIRECTORY, conn.session_id, conn.tree_id);
    }
    if options & 0x0000_0040 != 0 && is_dir {
        // FILE_NON_DIRECTORY_FILE on a directory
        return error_response(req, STATUS_FILE_IS_A_DIRECTORY, conn.session_id, conn.tree_id);
    }
    if delete_on_close && (is_dir || is_root) {
        return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
    }
    // Creating or truncating is a write operation and needs
    // write access; opening an existing file for write on a
    // read-only share is denied outright.
    if action != 1 && !writable_access && !maximum {
        return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
    }
    if readonly && (writable_access || delete_on_close || action != 1) {
        return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
    }

    let mut data: Vec<u8> = Vec::new();
    if !exists {
        // Parent must exist: never invent intermediate dirs.
        let parent = path.rsplit_once('/').map(|(p, _)| if p.is_empty() { "/" } else { p }).unwrap_or("/");
        if !crate::fs::boot_disk::is_dir(parent) {
            return error_response(req, STATUS_OBJECT_NAME_NOT_FOUND, conn.session_id, conn.tree_id);
        }
        if want_dir {
            if crate::fs::boot_disk::create_dir(&path).is_err() {
                return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
            }
        } else if !crate::fs::boot_disk::write_file(&path, &[]) {
            return error_response(req, STATUS_OBJECT_NAME_INVALID, conn.session_id, conn.tree_id);
        }
    } else if is_file {
        match crate::fs::boot_disk::read_file(&path) {
            Some(d) if d.len() <= MAX_FILE => data = d,
            Some(_) => return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id),
            None => return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id),
        }
        if matches!(disposition, 0 | 4 | 5) {
            // Truncate through immediately: a disconnect
            // after CREATE must not resurrect the old data.
            data.clear();
            if !crate::fs::boot_disk::write_file(&path, &data) {
                return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
            }
        }
    }
    let now_dir = crate::fs::boot_disk::is_dir(&path);
    let id = {
        let mut st = STATE.lock();
        // Bounded handles and bounded buffered bytes: each
        // open file holds its whole contents in RAM.
        let buffered: usize = st.files.iter().map(|f| f.data.len()).sum();
        if st.files.len() >= MAX_OPEN_FILES
            || buffered.saturating_add(data.len()) > MAX_BUFFERED
        {
            return error_response(req, STATUS_TOO_MANY_OPENED_FILES, conn.session_id, conn.tree_id);
        }
        let Some(id) = alloc_id(&mut st.next_file_id) else {
            return error_response(req, STATUS_TOO_MANY_OPENED_FILES, conn.session_id, conn.tree_id);
        };
        st.files.push(OpenFile {
            id,
            owner_session: conn.session_id,
            owner_tree: conn.tree_id,
            path: path.clone(),
            is_dir: now_dir,
            readable,
            writable: (writable_access || maximum) && !readonly,
            deletable: deletable && !readonly,
            access: desired_access,
            data,
            dirty: false,
            delete_on_close,
            dir_index: 0,
            dir_pattern: String::new(),
        });
        id
    };
    let size = STATE.lock().files.iter().find(|f| f.id == id).map(|f| f.data.len()).unwrap_or(0);
    let mut out = response_header(req, STATUS_SUCCESS, conn.session_id, conn.tree_id);
    let mut b = alloc::vec![0u8; 88];
    put16(&mut b, 0, 89);
    put32(&mut b, 4, action);
    let now = filetime_now();
    put64(&mut b, 8, now);
    put64(&mut b, 16, now);
    put64(&mut b, 24, now);
    put64(&mut b, 32, now);
    put64(&mut b, 40, size as u64); // AllocationSize
    put64(&mut b, 48, size as u64); // EndOfFile
    put32(&mut b, 56, if now_dir { 0x10 } else { 0x80 }); // DIRECTORY / NORMAL
    b[64..80].copy_from_slice(&file_id_bytes(id));
    out.extend_from_slice(&b);
    out
}

/// Run `f` on a handle only if this connection's session
/// and tree own it. File ids are sequential, so ownership
/// -- not id secrecy -- is the access check.
fn with_file<T>(conn: &ConnState, id: u64, f: impl FnOnce(&mut OpenFile) -> T) -> Option<T> {
    let mut st = STATE.lock();
    match st.files.iter_mut().find(|x| {
        x.id == id && x.owner_session == conn.session_id && x.owner_tree == conn.tree_id
    }) {
        Some(file) => Some(f(file)),
        None => None,
    }
}

fn flush_file(f: &mut OpenFile) -> bool {
    if f.dirty && !f.is_dir {
        if crate::fs::boot_disk::write_file(&f.path, &f.data) {
            f.dirty = false;
            return true;
        }
        return false;
    }
    true
}

fn close(conn: &mut ConnState, req: &Header, body: &[u8]) -> Vec<u8> {
    if body.len() < 24 || u16le(body, 0) != 24 {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
    }
    let id = parse_file_id(body, 8);
    let removed = {
        let mut st = STATE.lock();
        let pos = st.files.iter().position(|f| {
            f.id == id && f.owner_session == conn.session_id && f.owner_tree == conn.tree_id
        });
        pos.map(|p| st.files.remove(p))
    };
    let Some(mut f) = removed else {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
    };
    let size = f.data.len();
    let readonly = STATE.lock().readonly;
    let mut ok = true;
    if readonly && (f.dirty || f.delete_on_close) {
        // The share was made read-only after this handle
        // opened: report it instead of silently writing or
        // deleting, and instead of silently not doing so.
        ok = false;
    } else {
        if !flush_file(&mut f) {
            ok = false;
        }
        if f.delete_on_close && f.deletable
            && !crate::fs::boot_disk::delete_file(&f.path)
        {
            ok = false;
        }
    }
    if !ok {
        return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
    }
    let mut out = response_header(req, STATUS_SUCCESS, conn.session_id, conn.tree_id);
    let mut b = alloc::vec![0u8; 60];
    put16(&mut b, 0, 60);
    let now = filetime_now();
    put64(&mut b, 8, now);
    put64(&mut b, 16, now);
    put64(&mut b, 24, now);
    put64(&mut b, 32, now);
    put64(&mut b, 40, size as u64);
    put64(&mut b, 48, size as u64);
    put32(&mut b, 56, if f.is_dir { 0x10 } else { 0x80 });
    out.extend_from_slice(&b);
    out
}

fn flush(conn: &mut ConnState, req: &Header, body: &[u8]) -> Vec<u8> {
    if body.len() < 24 || u16le(body, 0) != 24 {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
    }
    let id = parse_file_id(body, 8);
    let readonly = STATE.lock().readonly;
    let result = with_file(conn, id, |f| {
        if readonly && f.dirty {
            false
        } else {
            flush_file(f)
        }
    });
    match result {
        Some(true) => simple_response(req, conn, 4),
        Some(false) => error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id),
        None => error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id),
    }
}

fn read(conn: &mut ConnState, req: &Header, body: &[u8]) -> Vec<u8> {
    if body.len() < 48 || u16le(body, 0) != 49 {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
    }
    let length = u32le(body, 4) as usize;
    let offset = u64le(body, 8);
    let id = parse_file_id(body, 16);
    let result = with_file(conn, id, |f| {
        if f.is_dir {
            return Err(STATUS_FILE_IS_A_DIRECTORY);
        }
        if !f.readable {
            return Err(STATUS_ACCESS_DENIED);
        }
        if offset > f.data.len() as u64 || (offset == f.data.len() as u64 && length > 0) {
            return Err(STATUS_END_OF_FILE);
        }
        let start = offset as usize;
        let end = start
            .saturating_add(length.min(MAX_IO))
            .min(f.data.len());
        Ok(f.data.get(start..end).unwrap_or(&[]).to_vec())
    });
    match result {
        Some(Ok(data)) => {
            let mut out = response_header(req, STATUS_SUCCESS, conn.session_id, conn.tree_id);
            let mut b = alloc::vec![0u8; 16];
            put16(&mut b, 0, 17);
            b[2] = 80; // DataOffset
            put32(&mut b, 4, u32::try_from(data.len()).unwrap_or(u32::MAX));
            out.extend_from_slice(&b);
            out.extend_from_slice(&data);
            out
        }
        Some(Err(status)) => error_response(req, status, conn.session_id, conn.tree_id),
        None => error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id),
    }
}

fn write(conn: &mut ConnState, req: &Header, body: &[u8]) -> Vec<u8> {
    if body.len() < 48 || u16le(body, 0) != 49 {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
    }
    let data_off = u16le(body, 2) as usize;
    let length = u32le(body, 8) as usize;
    let offset = u64le(body, 12);
    let id = parse_file_id(body, 20);
    if length > MAX_IO {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
    }
    let Some(data_slice) = body_slice(body, data_off, length, 112) else {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
    };
    let data = data_slice.to_vec();
    // Checked in u64: offset near u64::MAX used to overflow
    // offset+len past the cap check (panic in debug, wrap
    // in release).
    let Some(end) = offset.checked_add(data.len() as u64) else {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
    };
    if end > MAX_FILE as u64 {
        return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
    }
    let readonly = STATE.lock().readonly;
    let result = with_file(conn, id, |f| {
        if f.is_dir {
            return Err(STATUS_FILE_IS_A_DIRECTORY);
        }
        if !f.writable || readonly {
            return Err(STATUS_ACCESS_DENIED);
        }
        if data.is_empty() {
            return Ok(0); // never extends the file
        }
        // Caller already checked end == offset + data.len()
        // and end <= MAX_FILE; re-checking here keeps this
        // closure total for any captured values (the
        // with_file callback must be unconditional), so the
        // slice copy below cannot panic. Unreachable guard.
        if end > MAX_FILE as u64
            || end < offset
            || end - offset != data.len() as u64
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let start = offset as usize;
        let end = end as usize;
        if f.data.len() < end {
            f.data.resize(end, 0);
        }
        let copied = match f.data.get_mut(start..end) {
            Some(slot) if slot.len() == data.len() => {
                slot.copy_from_slice(&data);
                true
            }
            _ => false,
        };
        if !copied {
            return Err(STATUS_ACCESS_DENIED);
        }
        f.dirty = true;
        // Write through immediately: simple, bounded, and a crash
        // mid-session cannot lose acknowledged writes.
        if flush_file(f) {
            Ok(data.len())
        } else {
            Err(STATUS_ACCESS_DENIED)
        }
    });
    match result {
        Some(Ok(count)) => {
            let mut out = response_header(req, STATUS_SUCCESS, conn.session_id, conn.tree_id);
            let mut b = alloc::vec![0u8; 16];
            put16(&mut b, 0, 17);
            put32(&mut b, 4, u32::try_from(count).unwrap_or(u32::MAX));
            out.extend_from_slice(&b);
            out
        }
        Some(Err(status)) => error_response(req, status, conn.session_id, conn.tree_id),
        None => error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id),
    }
}

fn dir_entry(class: u8, name: &str, is_dir: bool, size: u64, index: u32) -> Vec<u8> {
    let name16 = utf16le(name);
    let now = filetime_now();
    let attrs: u32 = if is_dir { 0x10 } else { 0x80 };
    let fixed = match class {
        1 => 64,
        2 => 68,
        3 => 94,
        12 => 12,
        37 => 104,
        38 => 80,
        _ => 64,
    };
    let mut e = alloc::vec![0u8; fixed + name16.len()];
    // NextEntryOffset filled by caller.
    put32(&mut e, 4, index);
    if class == 12 {
        put32(&mut e, 8, u32::try_from(name16.len()).unwrap_or(u32::MAX));
    } else {
        put64(&mut e, 8, now);
        put64(&mut e, 16, now);
        put64(&mut e, 24, now);
        put64(&mut e, 32, now);
        put64(&mut e, 40, size);
        put64(&mut e, 48, size);
        put32(&mut e, 56, attrs);
        put32(&mut e, 60, u32::try_from(name16.len()).unwrap_or(u32::MAX));
    }
    e[fixed..].copy_from_slice(&name16);
    e
}

fn query_directory(conn: &mut ConnState, req: &Header, body: &[u8]) -> Vec<u8> {
    if body.len() < 32 || u16le(body, 0) != 33 {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
    }
    let class = body[2];
    let flags = body[3];
    if flags & !0x17 != 0 {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
    }
    let file_index = u32le(body, 4) as usize;
    let id = parse_file_id(body, 8);
    let name_off = u16le(body, 24) as usize;
    let name_len = u16le(body, 26) as usize;
    let output_len = u32le(body, 28) as usize;
    if output_len == 0 {
        return error_response(req, STATUS_BUFFER_TOO_SMALL, conn.session_id, conn.tree_id);
    }
    let cap = output_len.min(MAX_IO);
    let pattern = if name_len == 0 {
        String::from("*")
    } else {
        let Some(pattern_bytes) = body_slice(body, name_off, name_len, 96) else {
            return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
        };
        let Some(pattern) = from_utf16le(pattern_bytes) else {
            return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
        };
        if pattern.chars().count() > MAX_SEGMENT
            || pattern.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7F)
        {
            return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
        }
        pattern
    };
    if !matches!(class, 1 | 2 | 3 | 12 | 37 | 38) {
        return error_response(req, STATUS_INVALID_INFO_CLASS, conn.session_id, conn.tree_id);
    }
    // Snapshot handle state, list the directory.
    let (dir_path, start_index) = {
        let mut st = STATE.lock();
        let Some(f) = st.files.iter_mut().find(|x| {
            x.id == id && x.owner_session == conn.session_id && x.owner_tree == conn.tree_id
        }) else {
            return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
        };
        if !f.is_dir {
            return error_response(req, STATUS_NOT_A_DIRECTORY, conn.session_id, conn.tree_id);
        }
        if !f.readable {
            return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
        }
        if flags & 0x11 != 0 || f.dir_pattern != pattern {
            // RESTART_SCANS / REOPEN or a new pattern.
            f.dir_index = 0;
            f.dir_pattern = pattern.clone();
        }
        if flags & 0x04 != 0 {
            // INDEX_SPECIFIED
            f.dir_index = file_index;
        }
        (f.path.clone(), f.dir_index)
    };
    let mut names = crate::fs::boot_disk::list_dir(&dir_path).unwrap_or_default();
    names.truncate(4096);
    let mut entries: Vec<(String, bool, u64)> = Vec::new();
    for dot in [".", ".."] {
        if wildcard_match(&pattern, dot) {
            entries.push((String::from(dot), true, 0));
        }
    }
    for name in names {
        if !wildcard_match(&pattern, &name) {
            continue;
        }
        let full = if dir_path == "/" {
            format!("/{}", name)
        } else {
            format!("{}/{}", dir_path, name)
        };
        // Never even list system paths (root=/ case).
        if crate::fs::boot_disk::is_system_path(&full) {
            continue;
        }
        let is_dir = crate::fs::boot_disk::is_dir(&full);
        let size = if is_dir {
            0
        } else {
            crate::fs::boot_disk::read_file(&full).map(|d| d.len() as u64).unwrap_or(0)
        };
        entries.push((name, is_dir, size));
    }
    if start_index >= entries.len() {
        return error_response(req, STATUS_NO_MORE_FILES, conn.session_id, conn.tree_id);
    }
    // Paginate into the client's output buffer: only entries
    // that fit are returned and only those advance the
    // cursor. (Previously the whole directory was returned
    // regardless of OutputBufferLength.)
    let single = flags & 0x02 != 0;
    let mut out_entries: Vec<Vec<u8>> = Vec::new();
    let mut payload_len = 0usize;
    let mut idx = start_index;
    while idx < entries.len() {
        let (name, is_dir, size) = &entries[idx];
        let entry = dir_entry(class, name, *is_dir, *size, u32::try_from(idx).unwrap_or(u32::MAX));
        let padded = (entry.len() + 7) & !7;
        let needed = if idx.saturating_add(1) < entries.len() && !single { padded } else { entry.len() };
        if payload_len.checked_add(needed).map_or(true, |t| t > cap) {
            break;
        }
        payload_len = payload_len.saturating_add(needed);
        out_entries.push(entry);
        idx = idx.saturating_add(1);
        if single {
            break;
        }
    }
    if out_entries.is_empty() {
        return error_response(req, STATUS_BUFFER_TOO_SMALL, conn.session_id, conn.tree_id);
    }
    {
        let mut st = STATE.lock();
        if let Some(f) = st.files.iter_mut().find(|x| x.id == id) {
            f.dir_index = idx;
        }
    }
    // Join with NextEntryOffset chain (8-byte aligned entries).
    let mut payload = Vec::new();
    let count = out_entries.len();
    for (i, mut e) in out_entries.into_iter().enumerate() {
        if i.saturating_add(1) < count {
            let padded = (e.len() + 7) & !7;
            put32(&mut e, 0, u32::try_from(padded).unwrap_or(u32::MAX));
            e.resize(padded, 0);
        }
        payload.extend_from_slice(&e);
    }
    let mut out = response_header(req, STATUS_SUCCESS, conn.session_id, conn.tree_id);
    let mut b = alloc::vec![0u8; 8];
    put16(&mut b, 0, 9);
    put16(&mut b, 2, 72);
    put32(&mut b, 4, u32::try_from(payload.len()).unwrap_or(u32::MAX));
    out.extend_from_slice(&b);
    out.extend_from_slice(&payload);
    out
}

fn query_info(conn: &mut ConnState, req: &Header, body: &[u8]) -> Vec<u8> {
    if body.len() < 40 || u16le(body, 0) != 41 {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
    }
    let info_type = body[2];
    let class = body[3];
    let output_len = u32le(body, 4) as usize;
    let id = parse_file_id(body, 24);
    let payload: Result<Vec<u8>, u32> = match info_type {
        1 => {
            // File information.
            let info = with_file(conn, id, |f| {
                (f.path.clone(), f.is_dir, f.data.len() as u64, f.access)
            });
            match info {
                Some((path, is_dir, size, access)) => file_info(class, &path, is_dir, size, id, access),
                None => Err(STATUS_INVALID_PARAMETER),
            }
        }
        2 => fs_info(class),
        _ => Err(STATUS_NOT_SUPPORTED),
    };
    match payload {
        Ok(data) => {
            if data.len() > output_len {
                return error_response(req, STATUS_BUFFER_TOO_SMALL, conn.session_id, conn.tree_id);
            }
            let mut out = response_header(req, STATUS_SUCCESS, conn.session_id, conn.tree_id);
            let mut b = alloc::vec![0u8; 8];
            put16(&mut b, 0, 9);
            put16(&mut b, 2, 72);
            put32(&mut b, 4, u32::try_from(data.len()).unwrap_or(u32::MAX));
            out.extend_from_slice(&b);
            out.extend_from_slice(&data);
            out
        }
        Err(status) => error_response(req, status, conn.session_id, conn.tree_id),
    }
}

fn file_info(class: u8, path: &str, is_dir: bool, size: u64, id: u64, access: u32) -> Result<Vec<u8>, u32> {
    let now = filetime_now();
    let attrs: u32 = if is_dir { 0x10 } else { 0x80 };
    let name = path.rsplit('/').next().unwrap_or(path);
    let name16 = utf16le(name);
    let basic = |b: &mut Vec<u8>| {
        put64(b, 0, now);
        put64(b, 8, now);
        put64(b, 16, now);
        put64(b, 24, now);
        put32(b, 32, attrs);
    };
    Ok(match class {
        4 => {
            // FileBasicInformation (40)
            let mut b = alloc::vec![0u8; 40];
            basic(&mut b);
            b
        }
        5 => {
            // FileStandardInformation (24)
            let mut b = alloc::vec![0u8; 24];
            put64(&mut b, 0, size);
            put64(&mut b, 8, size);
            put32(&mut b, 16, 1); // NumberOfLinks
            b[21] = if is_dir { 1 } else { 0 };
            b
        }
        6 => {
            let mut b = alloc::vec![0u8; 8];
            put64(&mut b, 0, id);
            b
        }
        7 | 17 => alloc::vec![0u8; 4],
        8 => {
            // Granted access, not a blanket full-access claim.
            let mut b = alloc::vec![0u8; 4];
            put32(&mut b, 0, access);
            b
        }
        9 => {
            // FileNameInformation
            let mut b = alloc::vec![0u8; 4 + name16.len()];
            put32(&mut b, 0, u32::try_from(name16.len()).unwrap_or(u32::MAX));
            b[4..].copy_from_slice(&name16);
            b
        }
        14 => alloc::vec![0u8; 8],
        16 => alloc::vec![0u8; 4],
        18 => {
            // FileAllInformation: Basic+Standard+Internal+EA+
            // Access+Position+Mode+Alignment+Name
            let mut b = alloc::vec![0u8; 40 + 24 + 8 + 4 + 4 + 8 + 4 + 4 + 4 + name16.len()];
            basic(&mut b);
            put64(&mut b, 40, size);
            put64(&mut b, 48, size);
            put32(&mut b, 56, 1);
            b[61] = if is_dir { 1 } else { 0 };
            put64(&mut b, 64, id);
            put32(&mut b, 76, access);
            let name_off = 40 + 24 + 8 + 4 + 4 + 8 + 4 + 4;
            put32(&mut b, name_off, u32::try_from(name16.len()).unwrap_or(u32::MAX));
            b[name_off + 4..].copy_from_slice(&name16);
            b
        }
        34 => {
            // FileNetworkOpenInformation (56)
            let mut b = alloc::vec![0u8; 56];
            put64(&mut b, 0, now);
            put64(&mut b, 8, now);
            put64(&mut b, 16, now);
            put64(&mut b, 24, now);
            put64(&mut b, 32, size);
            put64(&mut b, 40, size);
            put32(&mut b, 48, attrs);
            b
        }
        35 => {
            let mut b = alloc::vec![0u8; 8];
            put32(&mut b, 0, attrs);
            b
        }
        _ => return Err(STATUS_INVALID_INFO_CLASS),
    })
}

fn fs_info(class: u8) -> Result<Vec<u8>, u32> {
    Ok(match class {
        1 => {
            // FileFsVolumeInformation
            let label = utf16le("LENAOS");
            let mut b = alloc::vec![0u8; 18 + label.len()];
            put64(&mut b, 0, filetime_now());
            put32(&mut b, 8, 0x4C45_4E41); // serial "LENA"
            put32(&mut b, 12, u32::try_from(label.len()).unwrap_or(u32::MAX));
            b[18..].copy_from_slice(&label);
            b
        }
        3 | 7 => {
            // Size / FullSize: total/free units, sectors/unit, bytes/sector
            let mut b = alloc::vec![0u8; if class == 7 { 32 } else { 24 }];
            put64(&mut b, 0, 1_000_000);
            put64(&mut b, 8, 500_000);
            if class == 7 {
                put64(&mut b, 16, 500_000);
                put32(&mut b, 24, 8);
                put32(&mut b, 28, 512);
            } else {
                put32(&mut b, 16, 8);
                put32(&mut b, 20, 512);
            }
            b
        }
        4 => {
            let mut b = alloc::vec![0u8; 8];
            put32(&mut b, 0, 7); // FILE_DEVICE_DISK
            b
        }
        5 => {
            // FileFsAttributeInformation: case-sensitive-ish FAT
            let fs_name = utf16le("FAT32");
            let mut b = alloc::vec![0u8; 12 + fs_name.len()];
            put32(&mut b, 0, 0x0000_0002); // FILE_CASE_PRESERVED_NAMES
            put32(&mut b, 4, 255);
            put32(&mut b, 8, u32::try_from(fs_name.len()).unwrap_or(u32::MAX));
            b[12..].copy_from_slice(&fs_name);
            b
        }
        _ => return Err(STATUS_INVALID_INFO_CLASS),
    })
}

fn set_info(conn: &mut ConnState, req: &Header, body: &[u8]) -> Vec<u8> {
    if body.len() < 32 || u16le(body, 0) != 33 {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
    }
    // InfoType: only file information is implemented; a
    // filesystem/security type must not be reinterpreted
    // as a file operation.
    if body[2] != 1 {
        return error_response(req, STATUS_NOT_SUPPORTED, conn.session_id, conn.tree_id);
    }
    let class = body[3];
    let buf_len = u32le(body, 4) as usize;
    let buf_off = u16le(body, 8) as usize;
    let id = parse_file_id(body, 16);
    if STATE.lock().readonly {
        return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
    }
    // Strict buffer: a bogus offset/length used to become an
    // empty buffer, which for FileEndOfFileInformation
    // truncated the file to zero.
    let Some(buffer) = body_slice(body, buf_off, buf_len, 96) else {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
    };
    let buffer = buffer.to_vec();
    // The handle must exist and be owned for every class,
    // including the no-op ones.
    let Some((old_path, is_dir, writable, deletable)) =
        with_file(conn, id, |f| (f.path.clone(), f.is_dir, f.writable, f.deletable))
    else {
        return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
    };
    let root = STATE.lock().root.clone();
    match class {
        13 => {
            // FileDispositionInformation: delete pending byte.
            if buffer.len() != 1 {
                return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
            }
            if !deletable || is_dir || old_path == root {
                return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
            }
            let del = buffer[0] != 0;
            let _ = with_file(conn, id, |f| f.delete_on_close = del);
            simple_response(req, conn, 2)
        }
        10 => {
            // FileRenameInformation: ReplaceIfExists u8, Reserved
            // 7, RootDirectory u64, FileNameLength u32, name.
            if buffer.len() < 20 || !deletable {
                return error_response(
                    req,
                    if buffer.len() < 20 { STATUS_INVALID_PARAMETER } else { STATUS_ACCESS_DENIED },
                    conn.session_id,
                    conn.tree_id,
                );
            }
            if is_dir || old_path == root {
                return error_response(req, STATUS_NOT_SUPPORTED, conn.session_id, conn.tree_id);
            }
            if u64le(&buffer, 8) != 0 {
                // Rename relative to a root-directory handle
                // is not implemented; do not guess.
                return error_response(req, STATUS_NOT_SUPPORTED, conn.session_id, conn.tree_id);
            }
            let replace = buffer[0] != 0;
            let name_len = u32le(&buffer, 16) as usize;
            if 20usize.checked_add(name_len) != Some(buffer.len()) {
                return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
            }
            let Some(new_name) = from_utf16le(&buffer[20..]) else {
                return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
            };
            if new_name.starts_with('\\') || new_name.starts_with('/') {
                return error_response(req, STATUS_OBJECT_NAME_INVALID, conn.session_id, conn.tree_id);
            }
            // A name with separators is share-relative; a bare
            // name stays in the same directory.
            let target = if new_name.contains('\\') || new_name.contains('/') {
                resolve_path(&root, &new_name)
            } else {
                let parent = old_path.rsplit_once('/').map(|(p, _)| if p.is_empty() { "/" } else { p }).unwrap_or(&root);
                resolve_path(parent, &new_name)
            };
            let Some(target) = target else {
                return error_response(req, STATUS_OBJECT_NAME_INVALID, conn.session_id, conn.tree_id);
            };
            if crate::fs::boot_disk::is_system_path(&target) || target == root {
                return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
            }
            if target == old_path {
                return simple_response(req, conn, 2);
            }
            let target_exists = crate::fs::boot_disk::is_file(&target)
                || crate::fs::boot_disk::is_dir(&target);
            if target_exists && !replace {
                return error_response(req, STATUS_OBJECT_NAME_COLLISION, conn.session_id, conn.tree_id);
            }
            if crate::fs::boot_disk::is_dir(&target) {
                return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
            }
            let parent = target.rsplit_once('/').map(|(p, _)| if p.is_empty() { "/" } else { p }).unwrap_or("/");
            if !crate::fs::boot_disk::is_dir(parent) {
                return error_response(req, STATUS_OBJECT_NAME_NOT_FOUND, conn.session_id, conn.tree_id);
            }
            match crate::fs::boot_disk::rename_file(&old_path, &target) {
                Ok(()) => {
                    let _ = with_file(conn, id, |f| f.path = target);
                    simple_response(req, conn, 2)
                }
                Err(_) => error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id),
            }
        }
        19 => {
            // FileEndOfFileInformation: truncate/extend.
            if buffer.len() != 8 {
                return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
            }
            if !writable || is_dir {
                return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
            }
            let new_size = u64le(&buffer, 0);
            if new_size > MAX_FILE as u64 {
                return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
            }
            let ok = with_file(conn, id, |f| {
                // Caller checked new_size <= MAX_FILE; the
                // re-check keeps the closure total for any
                // captured size (unconditional callback).
                if new_size > MAX_FILE as u64 {
                    return false;
                }
                f.data.resize(new_size as usize, 0);
                f.dirty = true;
                flush_file(f)
            })
            .unwrap_or(false);
            if ok {
                simple_response(req, conn, 2)
            } else {
                error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id)
            }
        }
        // Basic/position/mode sets are accepted as no-ops (times
        // and attributes are not stored by the boot filesystem),
        // with exact buffer sizes and a writable handle.
        4 | 14 | 16 => {
            let want = match class { 4 => 40, 14 => 8, _ => 4 };
            if buffer.len() != want {
                return error_response(req, STATUS_INVALID_PARAMETER, conn.session_id, conn.tree_id);
            }
            if !writable {
                return error_response(req, STATUS_ACCESS_DENIED, conn.session_id, conn.tree_id);
            }
            simple_response(req, conn, 2)
        }
        _ => error_response(req, STATUS_INVALID_INFO_CLASS, conn.session_id, conn.tree_id),
    }
}

// ============================ network pump ============================

pub fn poll() {
    if !enabled() {
        return;
    }
    // Network client writes are normal-user writes: system paths
    // stay blocked even if the share root is moved to /.
    let _user = crate::fs::boot_disk::as_caller(
        crate::fs::boot_disk::WriteCaller::User,
    );
    {
        let mut st = STATE.lock();
        for id in tcp::established_on(Port::new(PORT)) {
            if !st.conns.iter().any(|(c, _)| *c == id) && st.conns.len() < 8 {
                st.conns.push((
                    id,
                    ConnState { buf: Vec::new(), session_id: 0, tree_id: 0, dialect: 0, session_stage: 0 },
                ));
                println!("[smb] connection from {:?}:{}", id.remote_addr.as_bytes(), id.remote_port.as_u16());
            }
        }
    }
    let ids: Vec<tcp::ConnectionId> = STATE.lock().conns.iter().map(|(id, _)| *id).collect();
    let mut dead: Vec<tcp::ConnectionId> = Vec::new();
    for id in ids {
        let mut chunk = Vec::new();
        tcp_recv_available(id, &mut chunk);
        // Extract complete NetBIOS-framed messages.
        let mut messages: Vec<Vec<u8>> = Vec::new();
        {
            let mut st = STATE.lock();
            let Some(slot) = st.conns.iter_mut().find(|(c, _)| *c == id) else {
                continue;
            };
            slot.1.buf.extend_from_slice(&chunk);
            // SMB over direct TCP still uses the 4-byte
            // NetBIOS session header (type 0 + 24-bit
            // length). Raw unframed magic, other type bytes,
            // runt frames and oversize frames kill the
            // connection; the buffer itself is capped so a
            // slow-drip frame cannot grow without bound.
            if slot.1.buf.len() > MAX_FRAME + 4 {
                dead.push(id);
                slot.1.buf.clear();
            }
            loop {
                let buf = &slot.1.buf;
                if buf.len() < 4 {
                    break;
                }
                let len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | buf[3] as usize;
                if buf[0] != 0 || len < 64 || len > MAX_FRAME {
                    dead.push(id);
                    slot.1.buf.clear();
                    break;
                }
                if buf.len() < 4 + len {
                    break;
                }
                messages.push(buf[4..4 + len].to_vec());
                slot.1.buf.drain(..4 + len);
            }
        }
        for msg in messages {
            // SMB1 negotiate probe: answer with an SMB2 negotiate
            // response dialect 0x02FF would be ideal; simpler and
            // honest: drop it, SMB2 clients retry with SMB2.
            if msg.starts_with(b"\xFFSMB") {
                println!("[smb] SMB1 probe ignored (SMB2/3 only)");
                continue;
            }
            let response = {
                let mut st = STATE.lock();
                let Some(slot) = st.conns.iter_mut().find(|(c, _)| *c == id) else {
                    continue;
                };
                // process_message needs STATE for files; it locks
                // internally, so hand it a cloned conn state.
                let mut conn = ConnState {
                    buf: Vec::new(),
                    session_id: slot.1.session_id,
                    tree_id: slot.1.tree_id,
                    dialect: slot.1.dialect,
                    session_stage: slot.1.session_stage,
                };
                drop(st);
                let resp = process_message(&mut conn, &msg);
                let mut st = STATE.lock();
                if let Some(slot) = st.conns.iter_mut().find(|(c, _)| *c == id) {
                    slot.1.session_id = conn.session_id;
                    slot.1.tree_id = conn.tree_id;
                    slot.1.dialect = conn.dialect;
                    slot.1.session_stage = conn.session_stage;
                }
                resp
            };
            if !response.is_empty() {
                // The 24-bit frame length must never truncate:
                // an oversize response drops the connection
                // instead of desynchronising the stream.
                if response.len() > 0x00FF_FFFF {
                    dead.push(id);
                    continue;
                }
                let mut framed = alloc::vec![
                    0u8,
                    u8::try_from(response.len() >> 16).unwrap_or(0),
                    u8::try_from((response.len() >> 8) & 0xFF).unwrap_or(0),
                    u8::try_from(response.len() & 0xFF).unwrap_or(0),
                ];
                framed.extend_from_slice(&response);
                tcp_send_all(id, &framed);
            }
        }
        if matches!(tcp::state(id), None | Some(tcp::TcpState::Closed)) {
            dead.push(id);
        }
    }
    if !dead.is_empty() {
        let gone: Vec<ConnState> = {
            let mut st = STATE.lock();
            let mut gone = Vec::new();
            st.conns.retain(|(id, conn)| {
                if dead.contains(id) {
                    gone.push(ConnState {
                        buf: Vec::new(),
                        session_id: conn.session_id,
                        tree_id: conn.tree_id,
                        dialect: conn.dialect,
                        session_stage: conn.session_stage,
                    });
                    false
                } else {
                    true
                }
            });
            gone
        };
        for (id, conn) in dead.iter().zip(gone.iter()) {
            if conn.session_id != 0 {
                cleanup_files(conn.session_id, None);
            }
            let _ = tcp::close(*id);
        }
    }
}

/// Fresh connection state for the selftest.
pub fn test_conn() -> ConnState {
    ConnState { buf: Vec::new(), session_id: 0, tree_id: 0, dialect: 0, session_stage: 0 }
}

pub fn handle_command(rest: &str) {
    let mut parts = rest.split_whitespace();
    match parts.next() {
        None | Some("status") => println!("[smb] {}", status_line()),
        Some("enable") if parts.next().is_none() => {
            STATE.lock().enabled = true;
            persist();
            super::ensure_network();
            start_listening();
            let ip = crate::net::get_config().ip;
            let (share, root, readonly) = {
                let st = STATE.lock();
                (st.share_name.clone(), st.root.clone(), st.readonly)
            };
            println!(
                "[smb] share on: \\\\{}\\{} (root {}, {})",
                super::fmt_ipv4(ip),
                share,
                root,
                if readonly { "read-only" } else { "writable" }
            );
            println!("[smb] guest access, trusted LAN only; modern Windows needs guest SMB allowed by policy");
        }
        Some("disable") if parts.next().is_none() => {
            STATE.lock().enabled = false;
            persist();
            stop_listening();
            println!("[smb] share off");
        }
        Some("readonly") => match (parts.next(), parts.next()) {
            (Some("on"), None) => {
                STATE.lock().readonly = true;
                persist();
                println!("[smb] readonly on");
            }
            (Some("off"), None) => {
                STATE.lock().readonly = false;
                persist();
                println!("[smb] readonly off (writable)");
            }
            _ => println!("Usage: smb readonly on|off"),
        },
        Some("root") => match (parts.next(), parts.next()) {
            (Some(path), None) if valid_root(path) => {
                STATE.lock().root = String::from(path);
                persist();
                let _ = crate::fs::boot_disk::create_dir(path);
                println!("[smb] root {}", path);
            }
            _ => println!("Usage: smb root </normalised/path>"),
        },
        _ => println!("Usage: smb [status|enable|disable|readonly on|off|root </path>]"),
    }
}
