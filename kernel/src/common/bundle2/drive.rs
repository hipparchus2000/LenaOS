// LENAOS-LINK: 8fcc8596-3c07-52e0-a67e-fc01d225a077 component=bundle2-drive area=bundle2-drive
//! Google Drive encrypted mirror — OFF by default.
//!
//! Only files explicitly added with `drive add` are mirrored, each
//! encrypted locally with XChaCha20-Poly1305 under a key derived
//! from a user passphrase (PBKDF2-HMAC-SHA256). Google receives
//! ciphertext plus an encrypted manifest; plaintext file contents
//! and the passphrase never leave the machine. This is selected-file
//! mirroring, not whole-disk encryption.
//!
//! The Settings toggle and `drive on/off` only change the persisted
//! enabled flag. Sync still refuses unless OAuth is configured and
//! the mirror has been unlocked in RAM for this boot. The refresh
//! token is stored encrypted under the same passphrase-derived key;
//! access tokens and the derived key are RAM-only. The client
//! secret is likewise never persisted in plaintext: before the
//! first unlock vaults it, it is RAM-only (round 34). The
//! api_base test override is loopback-only, so OAuth grants and
//! bearer tokens cannot be redirected to another endpoint.
//!
//! OAuth uses Google's device-code flow with the narrow
//! `drive.file` scope and a user-supplied OAuth client ID (and
//! secret where Google requires one for that client type). LenaOS
//! ships no Google credential of its own. Uploads use the Drive
//! resumable protocol (session initiation, 256 KiB chunks, 308 +
//! Range resume, status query after a failure, one session restart
//! on 404); downloads use ranged GETs resumed from the last byte
//! received, so a dropped connection does not restart a transfer.
//! `drive restore <path>` downloads via the encrypted manifest,
//! decrypts, verifies the SHA-256 and writes the file back.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use spin::Mutex;

use super::{hex_decode, hex_encode, kv_get, read_kv, write_kv};
use crate::crypto::sha256;
use crate::net::http::{Method, Request};
use crate::platform::vault::{pbkdf2_sha256, xchacha_decrypt, xchacha_encrypt};
use crate::println;

pub const CONFIG: &str = "/DRIVE.TXT";
const MAX_FILE: usize = 8 * 1024 * 1024;
const ITERATIONS: u32 = 60_000;
const VERIFIER: &[u8] = b"lenaos-drive-mirror-v1";
const FOLDER_NAME: &str = "LenaOS Mirror";
/// Drive resumable-upload chunk size: Google requires a multiple
/// of 256 KiB for every chunk except the last.
const CHUNK: usize = 256 * 1024;
/// Consecutive failed/stalled transfer attempts before giving up.
/// Progress resets the counter, so a flaky link can still finish.
const MAX_STALLS: u32 = 10;

#[derive(Clone)]
struct State {
    enabled: bool,
    client_id: String,
    client_secret: String, // RAM only once vaulted (see secret_blob)
    secret_blob: Option<Vec<u8>>,
    api_base: String, // empty = real Google endpoints; test override only
    salt: Option<[u8; 16]>,
    verifier_blob: Option<Vec<u8>>,
    refresh_blob: Option<Vec<u8>>,
    folder_id: String,
    mirror: Vec<String>,
    key: Option<[u8; 32]>,
    access_token: String,
    access_expiry_ms: u64,
    pending_device_code: String,
    last_sync: String,
}

impl State {
    const fn new() -> Self {
        Self {
            enabled: false,
            client_id: String::new(),
            client_secret: String::new(),
            secret_blob: None,
            api_base: String::new(),
            salt: None,
            verifier_blob: None,
            refresh_blob: None,
            folder_id: String::new(),
            mirror: Vec::new(),
            key: None,
            access_token: String::new(),
            access_expiry_ms: 0,
            pending_device_code: String::new(),
            last_sync: String::new(),
        }
    }
    fn configured(&self) -> bool {
        !self.client_id.is_empty() && self.refresh_blob.is_some() && self.salt.is_some()
    }
    fn unlocked(&self) -> bool {
        self.key.is_some()
    }
}

static STATE: Mutex<State> = Mutex::new(State::new());

pub fn default_enabled() -> bool {
    false
}

pub fn init() {
    let kv = read_kv(CONFIG);
    let mut st = STATE.lock();
    // Absent config and every value other than exactly "1" mean off.
    st.enabled = kv_get(&kv, "enabled") == Some("1");
    st.client_id = kv_get(&kv, "client_id").unwrap_or("").into();
    st.client_secret = kv_get(&kv, "client_secret").unwrap_or("").into();
    // A non-loopback override in the config is refused, not
    // honoured: it would redirect OAuth/bearer traffic.
    let api_base = kv_get(&kv, "api_base").unwrap_or("");
    st.api_base = if api_base.is_empty() || valid_api_base(api_base) {
        api_base.into()
    } else {
        println!("[drive] refusing non-loopback api_base override in config");
        String::new()
    };
    let folder_id = kv_get(&kv, "folder_id").unwrap_or("");
    st.folder_id = if valid_drive_id(folder_id) {
        folder_id.into()
    } else {
        String::new()
    };
    st.last_sync = kv_get(&kv, "last_sync").unwrap_or("").into();
    // Reloading config re-locks: no stale key/token/device
    // code or salt survives from a previous state.
    st.key = None;
    st.access_token.clear();
    st.access_expiry_ms = 0;
    st.pending_device_code.clear();
    st.salt = None;
    if let Some(salt) = kv_get(&kv, "salt").and_then(hex_decode) {
        if salt.len() == 16 {
            let mut s = [0u8; 16];
            s.copy_from_slice(&salt);
            st.salt = Some(s);
        }
    }
    st.verifier_blob = kv_get(&kv, "verifier").and_then(hex_decode);
    st.refresh_blob = kv_get(&kv, "refresh_token").and_then(hex_decode);
    st.secret_blob = kv_get(&kv, "client_secret_enc").and_then(hex_decode);
    st.mirror.clear();
    for (k, v) in &kv {
        // Only mirror<digits> keys are mirror entries; an
        // unrelated mirrorXYZ key is not a path. The config
        // file itself is never mirrored.
        let is_mirror_key = k
            .strip_prefix("mirror")
            .map(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or(false);
        if is_mirror_key && !v.is_empty() && !is_config_path(v) && !st.mirror.contains(v) {
            st.mirror.push(v.clone());
        }
    }
    let enabled = st.enabled;
    drop(st);
    println!(
        "[drive] encrypted mirror {} (off by default; Settings toggle or drive on)",
        if enabled { "enabled, locked until drive unlock" } else { "off" }
    );
}

fn persist() -> bool {
    let st = STATE.lock().clone();
    let mut kv = alloc::vec![
        (String::from("enabled"), String::from(if st.enabled { "1" } else { "0" })),
    ];
    if !st.client_id.is_empty() {
        kv.push((String::from("client_id"), st.client_id.clone()));
    }
    if let Some(blob) = &st.secret_blob {
        // Vaulted: the client secret is only ever persisted as
        // ciphertext under the passphrase key, like the refresh token.
        kv.push((String::from("client_secret_enc"), hex_encode(blob)));
    }
    // No plaintext fallback (round 34): before the first unlock
    // vaults it, the client secret is RAM-only and is simply
    // not persisted. A legacy plaintext entry loaded by init()
    // therefore disappears at the next persist, and setup
    // must be re-run after a reboot that precedes first unlock.
    if !st.api_base.is_empty() {
        kv.push((String::from("api_base"), st.api_base.clone()));
    }
    if let Some(salt) = st.salt {
        kv.push((String::from("salt"), hex_encode(&salt)));
    }
    if let Some(blob) = &st.verifier_blob {
        kv.push((String::from("verifier"), hex_encode(blob)));
    }
    if let Some(blob) = &st.refresh_blob {
        kv.push((String::from("refresh_token"), hex_encode(blob)));
    }
    if !st.folder_id.is_empty() {
        kv.push((String::from("folder_id"), st.folder_id.clone()));
    }
    if !st.last_sync.is_empty() {
        kv.push((String::from("last_sync"), st.last_sync.clone()));
    }
    for (i, path) in st.mirror.iter().enumerate() {
        kv.push((format!("mirror{}", i), path.clone()));
    }
    write_kv(CONFIG, &kv)
}

/// No background network work: sync is explicit so a locked or
/// offline machine never surprises the user from the desktop loop.
pub fn poll() {}

pub fn is_enabled() -> bool {
    STATE.lock().enabled
}

pub fn set_enabled(enabled: bool) -> bool {
    STATE.lock().enabled = enabled;
    persist()
}

pub fn toggle_enabled() -> bool {
    let now = !is_enabled();
    set_enabled(now);
    now
}

pub fn status_line() -> String {
    let st = STATE.lock();
    format!(
        "drive {} configured={} unlocked={} files={} folder={} last_sync={}",
        if st.enabled { "on" } else { "off" },
        st.configured(),
        st.unlocked(),
        st.mirror.len(),
        if st.folder_id.is_empty() { "unset" } else { "set" },
        if st.last_sync.is_empty() { "never" } else { &st.last_sync }
    )
}

pub fn settings_value() -> &'static str {
    let st = STATE.lock();
    if !st.enabled {
        "Off"
    } else if !st.configured() {
        "On (setup)"
    } else if !st.unlocked() {
        "On (locked)"
    } else {
        "On"
    }
}

// ---- crypto helpers (selftest-covered) ----

pub fn derive_key(passphrase: &str, salt: &[u8; 16]) -> [u8; 32] {
    pbkdf2_sha256(passphrase.as_bytes(), salt, ITERATIONS)
}

/// Blob format: nonce[24] || tag[16] || ciphertext.
pub fn encrypt_blob(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 24];
    crate::crypto::rng::fill_bytes(&mut nonce);
    encrypt_blob_with_nonce(key, &nonce, aad, plaintext)
}

pub fn encrypt_blob_with_nonce(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut ct = plaintext.to_vec();
    let tag = xchacha_encrypt(key, nonce, aad, &mut ct);
    let mut out = Vec::with_capacity(ct.len().saturating_add(40));
    out.extend_from_slice(nonce);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ct);
    out
}

pub fn decrypt_blob(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < 40 {
        return None;
    }
    let nonce: [u8; 24] = blob[..24].try_into().ok()?;
    let tag: [u8; 16] = blob[24..40].try_into().ok()?;
    let mut data = blob[40..].to_vec();
    if xchacha_decrypt(key, &nonce, aad, &mut data, &tag) {
        Some(data)
    } else {
        None
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Manifest entries: (path, plaintext sha256 hex, size, remote name).
pub fn manifest_json(entries: &[(String, String, usize, String)]) -> String {
    let mut out = String::from("{\"version\":1,\"files\":[");
    for (i, (path, hash, size, remote)) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"path\":\"{}\",\"sha256\":\"{}\",\"size\":{},\"remote\":\"{}\"}}",
            json_escape(path),
            json_escape(hash),
            size,
            json_escape(remote)
        ));
    }
    out.push_str("]}");
    out
}

fn remote_name(path: &str) -> String {
    let digest = sha256::hash(path.as_bytes());
    let hex = hex_encode(&digest);
    format!("{}.lenaenc", hex.get(..24).unwrap_or(""))
}


/// API-base override is for a local mock only: loopback host,
/// http or https, no userinfo/query/fragment/whitespace. Any
/// other override would redirect OAuth grants and bearer
/// tokens to an arbitrary endpoint, so it is refused at load
/// and at the `apibase` command (round 34).
fn valid_api_base(s: &str) -> bool {
    let rest = match s.strip_prefix("http://").or_else(|| s.strip_prefix("https://")) {
        Some(r) => r,
        None => return false,
    };
    if rest.is_empty()
        || rest.bytes().any(|b| b <= b' ' || matches!(b, b'@' | b'?' | b'#' | b'\\'))
    {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(v6) = authority.strip_prefix('[') {
        match v6.split_once(']') {
            Some((h, tail)) if tail.is_empty() || tail.starts_with(':') => h,
            _ => return false,
        }
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if let Some(port) = authority.rsplit(':').next() {
        if authority.contains(':') && !authority.ends_with(']')
            && (port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()))
        {
            return false;
        }
    }
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// Drive file/folder IDs: bounded, no whitespace or quote, so
/// an ID from a server response or config cannot break out of
/// a Drive query literal or inject a config line on persist.
fn valid_drive_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Lexically, is this the drive config file itself (any case,
/// `.`/`..`/duplicate separators resolved)? Mirroring or
/// restoring over it would upload/roll back the credential
/// store, so add/restore/load refuse it.
fn is_config_path(path: &str) -> bool {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split(|c| c == '/' || c == '\\') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.len() == 1 && parts[0].eq_ignore_ascii_case("DRIVE.TXT")
}

/// Escape a value for a single-quoted Drive query literal.
fn q_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c == '\\' || c == '\'' {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Access-token expiry: server-supplied `expires_in` is
/// capped at a day and all arithmetic saturates, so a huge
/// or hostile value cannot overflow the millisecond clock.
fn expiry_ms(now: u64, expires_in: u64) -> u64 {
    now.saturating_add(
        expires_in
            .min(86_400)
            .saturating_sub(60)
            .saturating_mul(1000),
    )
}

/// Same scheme+authority check for the resumable session URI:
/// the session URI is a bearer-equivalent capability, so it
/// must stay on the upload endpoint's origin (no downgrade,
/// no redirect to another host).
fn same_origin(base: &str, url: &str) -> bool {
    let origin_end = match base.find("://") {
        Some(scheme_end) => match base[scheme_end + 3..].find('/') {
            Some(p) => scheme_end + 3 + p,
            None => base.len(),
        },
        None => return false,
    };
    let origin = &base[..origin_end];
    url.len() > origin.len()
        && url.starts_with(origin)
        && matches!(url.as_bytes().get(origin.len()), Some(b'/') | Some(b'?'))
}

// ---- HTTP / OAuth / Drive API ----

fn endpoints(api_base: &str) -> (String, String, String) {
    if api_base.is_empty() || !valid_api_base(api_base) {
        (
            String::from("https://oauth2.googleapis.com"),
            String::from("https://www.googleapis.com/drive/v3"),
            String::from("https://www.googleapis.com/upload/drive/v3"),
        )
    } else {
        let base = api_base.trim_end_matches('/');
        (
            String::from(base),
            format!("{}/drive/v3", base),
            format!("{}/upload/drive/v3", base),
        )
    }
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn form(fields: &[(&str, &str)]) -> Vec<u8> {
    fields
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes()
}

struct HttpResp {
    status: u16,
    headers: BTreeMap<String, String>, // names lowercased by the parser
    body: Vec<u8>,
}

fn http(
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
    content_type: Option<&str>,
) -> Option<(u16, Vec<u8>)> {
    http_full(method, url, headers, body, content_type).map(|r| (r.status, r.body))
}

fn http_full(
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
    content_type: Option<&str>,
) -> Option<HttpResp> {
    super::ensure_network();
    let mut req = Request::get(url).ok()?;
    req.method = method;
    req.body = body;
    req.top_level = false;
    req.no_cookies = true;
    for (k, v) in headers {
        req.header(k, v);
    }
    if let Some(ct) = content_type {
        req.header("Content-Type", ct);
    }
    match crate::net::http::request(&req) {
        Ok(resp) => Some(HttpResp {
            status: resp.status,
            headers: resp.headers,
            body: resp.body,
        }),
        Err(_) => None,
    }
}

/// Byte offset of the value for `field`, scanning JSON string
/// tokens properly: a `"field"` sequence inside a string value
/// (escaped quotes) is not a key, and a key must be followed
/// by a colon. Nested objects are still found (Drive search
/// returns files[0].id); the first real key wins.
fn json_field_value(json: &str, field: &str) -> Option<usize> {
    let bytes = json.as_bytes();
    let mut i = 0usize;
    for _ in 0..bytes.len().saturating_add(1) {
        if i >= bytes.len() {
            break;
        }
        if bytes.get(i) != Some(&b'"') {
            i += 1;
            continue;
        }
        // Scan one string token starting at i.
        let start = i.saturating_add(1);
        let mut j = start;
        let mut closed = false;
        for _ in 0..bytes.len().saturating_add(1) {
            match bytes.get(j) {
                None => break,
                Some(b'\\') => j = j.saturating_add(2),
                Some(b'"') => {
                    closed = true;
                    break;
                }
                Some(_) => j += 1,
            }
        }
        if !closed {
            return None;
        }
        let key = json.get(start..j).unwrap_or("");
        let mut k = j.saturating_add(1);
        for _ in 0..bytes.len().saturating_add(1) {
            if matches!(bytes.get(k), Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n')) {
                k += 1;
            } else {
                break;
            }
        }
        if bytes.get(k) == Some(&b':') {
            k += 1;
            for _ in 0..bytes.len().saturating_add(1) {
                if matches!(bytes.get(k), Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n')) {
                    k += 1;
                } else {
                    break;
                }
            }
            if key == field {
                return Some(k);
            }
            i = k;
        } else {
            i = j.saturating_add(1);
        }
    }
    None
}

/// Extract a JSON string field. Deliberately tiny and bounded
/// by the response already in memory; handles the escapes
/// Google and the mock emit for tokens/IDs/URLs, including
/// \b, \f and surrogate pairs (a lone surrogate is '?').
pub fn json_string(json: &str, field: &str) -> Option<String> {
    let bytes = json.as_bytes();
    let mut at = json_field_value(json, field)?;
    if bytes.get(at) != Some(&b'"') {
        return None;
    }
    at += 1;
    let mut out = String::new();
    for _ in 0..bytes.len().saturating_add(1) {
        match bytes.get(at) {
            None => return None,
            Some(b'"') => return Some(out),
            Some(b'\\') => {
                at += 1;
                match bytes.get(at) {
                    Some(b'n') => out.push('\n'),
                    Some(b'r') => out.push('\r'),
                    Some(b't') => out.push('\t'),
                    Some(b'b') => out.push('\u{8}'),
                    Some(b'f') => out.push('\u{c}'),
                    Some(b'/') => out.push('/'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'"') => out.push('"'),
                    Some(b'u') => {
                        let hex = json.get(at + 1..at + 5)?;
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        at += 4;
                        if (0xD800..0xDC00).contains(&code) {
                            // High surrogate: combine a following
                            // \uDC00..\uDFFF if present.
                            let pair = json
                                .get(at + 1..at + 7)
                                .filter(|s| s.starts_with("\\u"))
                                .and_then(|s| u32::from_str_radix(&s[2..6], 16).ok())
                                .filter(|lo| (0xDC00..0xE000).contains(lo));
                            match pair {
                                Some(lo) => {
                                    let c = 0x10000
                                        + ((code - 0xD800) << 10)
                                        + (lo - 0xDC00);
                                    out.push(char::from_u32(c).unwrap_or('?'));
                                    at += 6;
                                }
                                None => out.push('?'),
                            }
                        } else {
                            out.push(char::from_u32(code).unwrap_or('?'));
                        }
                    }
                    _ => return None,
                }
                at += 1;
            }
            Some(_) => {
                // Copy one UTF-8 scalar.
                let rest = json.get(at..)?;
                let c = rest.chars().next()?;
                out.push(c);
                at += c.len_utf8();
            }
        }
    }
    None
}

fn json_u64(json: &str, field: &str) -> Option<u64> {
    let bytes = json.as_bytes();
    let start = json_field_value(json, field)?;
    let mut at = start;
    for _ in 0..bytes.len().saturating_add(1) {
        if matches!(bytes.get(at), Some(b) if b.is_ascii_digit()) {
            at += 1;
        } else {
            break;
        }
    }
    if at == start {
        return None;
    }
    // A number must end at a JSON delimiter: "3600.5",
    // "3600e3" and "3600abc" are not u64 field values.
    if let Some(&next) = bytes.get(at) {
        if !matches!(next, b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']') {
            return None;
        }
    }
    json.get(start..at)?.parse().ok()
}

fn ensure_access_token(st: &State) -> Option<String> {
    let now = crate::drivers::timer::elapsed_ms();
    if !st.access_token.is_empty() && now < st.access_expiry_ms {
        return Some(st.access_token.clone());
    }
    let key = st.key?;
    let refresh = decrypt_blob(&key, b"refresh-token", st.refresh_blob.as_ref()?)?;
    let refresh = String::from_utf8(refresh).ok()?;
    let (oauth, _, _) = endpoints(&st.api_base);
    let mut fields = alloc::vec![
        ("client_id", st.client_id.as_str()),
        ("refresh_token", refresh.as_str()),
        ("grant_type", "refresh_token"),
    ];
    if !st.client_secret.is_empty() {
        fields.push(("client_secret", st.client_secret.as_str()));
    }
    let (status, body) = http(
        Method::Post,
        &format!("{}/token", oauth),
        &[],
        form(&fields),
        Some("application/x-www-form-urlencoded"),
    )?;
    if status != 200 {
        println!("[drive] token refresh failed: HTTP {}", status);
        return None;
    }
    let text = String::from_utf8_lossy(&body);
    let token = match json_string(&text, "access_token") {
        Some(t) if !t.is_empty() => t,
        _ => return None,
    };
    let expires = json_u64(&text, "expires_in").unwrap_or(3600);
    let mut state = STATE.lock();
    state.access_token = token.clone();
    state.access_expiry_ms = expiry_ms(now, expires);
    Some(token)
}

fn drive_search(token: &str, drive_base: &str, query: &str) -> Option<String> {
    let url = format!(
        "{}/files?q={}&fields={}&pageSize=10",
        drive_base,
        url_encode(query),
        url_encode("files(id,name)")
    );
    let auth = format!("Bearer {}", token);
    let (status, body) = match http(Method::Get, &url, &[("Authorization", &auth)], Vec::new(), None) {
        Some(r) => r,
        None => {
            println!("[drive] search failed: network");
            return None;
        }
    };
    if status != 200 {
        println!("[drive] search failed: HTTP {}", status);
        return None;
    }
    let text = String::from_utf8_lossy(&body);
    // Empty result is a successful "not found", distinct from error:
    // represent it with an empty string. A malformed ID (quote,
    // whitespace, oversized) is an error, never persisted or
    // interpolated into a query.
    match json_string(&text, "id") {
        None => Some(String::new()),
        Some(id) if valid_drive_id(&id) => Some(id),
        Some(_) => {
            println!("[drive] search failed: malformed file id in response");
            None
        }
    }
}

/// Next byte offset from a resumable-upload `Range: bytes=0-N`
/// response header (308 Resume Incomplete). Selftest-covered.
pub fn resume_offset(range: Option<&str>) -> Option<usize> {
    // Strictly `bytes=0-N`: any other shape (a range not
    // starting at 0, a bare "x-N") is not a resume offset.
    let last = range?.trim().strip_prefix("bytes=0-")?;
    if last.is_empty() || !last.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    last.parse::<usize>().ok()?.checked_add(1)
}

/// (start, end_inclusive, total) from a download
/// `Content-Range: bytes S-E/T` header. Selftest-covered.
pub fn parse_content_range(value: Option<&str>) -> Option<(usize, usize, usize)> {
    let value = value?.trim().strip_prefix("bytes ")?.trim();
    let (span, total) = value.split_once('/')?;
    let (start, end) = span.split_once('-')?;
    let start: usize = start.trim().parse().ok()?;
    let end: usize = end.trim().parse().ok()?;
    let total: usize = total.trim().parse().ok()?;
    // A span must lie inside the representation.
    if total == 0 || start > end || end >= total {
        return None;
    }
    Some((start, end, total))
}

/// (sha256 hex, remote name) for `path` in a decrypted manifest.
/// Selftest-covered.
pub fn manifest_lookup(manifest: &str, path: &str) -> Option<(String, String)> {
    let needle = format!("\"path\":\"{}\"", json_escape(path));
    let at = manifest.find(&needle)? + needle.len();
    let rest = manifest.get(at..)?;
    let sha = json_string(rest, "sha256")?;
    let remote = json_string(rest, "remote")?;
    // The manifest is decrypted, but validate before use: sha
    // is 64 hex chars; remote is a plain file name (no path
    // separators or query-breaking characters).
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if remote.is_empty()
        || remote.len() > 128
        || remote.contains("..")
        || !remote
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    Some((sha, remote))
}

enum UploadOutcome {
    Done(String),
    /// Status query: server holds this many bytes; resume there.
    Resume(usize),
    /// Session expired (404): caller may restart the session once.
    Restart,
    Failed,
}

/// One resumable-upload session: initiate, then PUT 256 KiB chunks
/// to the session URI, honouring 308 + Range (the server may have
/// stored fewer bytes than were sent) and querying status
/// (`Content-Range: bytes */total`) after a network/5xx failure
/// before resuming from the server's offset.
fn resumable_session(
    token: &str,
    upload_base: &str,
    existing_id: Option<&str>,
    name: &str,
    parent: &str,
    data: &[u8],
) -> UploadOutcome {
    let metadata = if existing_id.is_some() {
        format!(
            "{{\"name\":\"{}\",\"mimeType\":\"application/octet-stream\"}}",
            json_escape(name)
        )
    } else {
        format!(
            "{{\"name\":\"{}\",\"parents\":[\"{}\"],\"mimeType\":\"application/octet-stream\"}}",
            json_escape(name),
            json_escape(parent)
        )
    };
    let (method, url) = match existing_id {
        Some(id) => (
            Method::Patch,
            format!("{}/files/{}?uploadType=resumable", upload_base, url_encode(id)),
        ),
        None => (
            Method::Post,
            format!("{}/files?uploadType=resumable", upload_base),
        ),
    };
    let auth = format!("Bearer {}", token);
    let total = data.len().to_string();
    let init = http_full(
        method,
        &url,
        &[
            ("Authorization", &auth),
            ("X-Upload-Content-Type", "application/octet-stream"),
            ("X-Upload-Content-Length", &total),
        ],
        metadata.into_bytes(),
        Some("application/json; charset=UTF-8"),
    );
    let session = match init {
        Some(r) if (200..300).contains(&r.status) => match r.headers.get("location") {
            Some(loc) if !loc.is_empty() => loc.clone(),
            _ => {
                println!("[drive] resumable initiation for {} returned no session URI", name);
                return UploadOutcome::Failed;
            }
        },
        Some(r) => {
            println!("[drive] resumable initiation for {} failed: HTTP {}", name, r.status);
            return UploadOutcome::Failed;
        }
        None => {
            println!("[drive] resumable initiation for {} failed: network", name);
            return UploadOutcome::Failed;
        }
    };
    // The session URI carries the upload capability: it must
    // stay on the upload endpoint's origin. A downgrade or a
    // redirect to another host would leak ciphertext and the
    // bearer-equivalent session.
    if !same_origin(upload_base, &session) {
        println!("[drive] refusing off-origin resumable session URI for {}", name);
        return UploadOutcome::Failed;
    }

    let mut offset = 0usize;
    let mut stalls = 0u32;
    // Bounded: at most one iteration per chunk plus the stall cap
    // per chunk; the 8 MiB file cap keeps this small.
    for _ in 0..4096 {
        if offset >= data.len() && !data.is_empty() {
            // Server acknowledged every byte via 308 but never sent
            // the final 200/201: query status to collect the result.
            match upload_status_query(&session, data.len()) {
                UploadOutcome::Done(id) => return UploadOutcome::Done(id),
                UploadOutcome::Restart => return UploadOutcome::Restart,
                UploadOutcome::Resume(next) if next < data.len() => {
                    offset = next;
                    stalls = 0;
                    continue;
                }
                _ => {
                    stalls += 1;
                    if stalls > MAX_STALLS {
                        return UploadOutcome::Failed;
                    }
                    continue;
                }
            }
        }
        let end = offset.saturating_add(CHUNK).min(data.len());
        let (range, chunk): (String, Vec<u8>) = if data.is_empty() {
            (String::new(), Vec::new())
        } else {
            (
                format!("bytes {}-{}/{}", offset, end.saturating_sub(1), data.len()),
                data.get(offset..end).map(|c| c.to_vec()).unwrap_or_default(),
            )
        };
        let length = chunk.len().to_string();
        let mut headers: Vec<(&str, &str)> = alloc::vec![("Content-Length", &length)];
        if !range.is_empty() {
            headers.push(("Content-Range", &range));
        }
        let resp = http_full(
            Method::Put,
            &session,
            &headers,
            chunk,
            Some("application/octet-stream"),
        );
        match resp {
            Some(r) if r.status == 200 || r.status == 201 => {
                let text = String::from_utf8_lossy(&r.body);
                return UploadOutcome::Done(
                    json_string(&text, "id")
                        .unwrap_or_else(|| existing_id.unwrap_or("").into()),
                );
            }
            Some(r) if r.status == 308 => {
                // Resume Incomplete: trust the server's Range, which
                // may lag the chunk we just sent.
                let next = resume_offset(r.headers.get("range").map(|v| v.as_str()))
                    .unwrap_or(end);
                if next > offset {
                    offset = next.min(data.len());
                    stalls = 0;
                } else {
                    stalls += 1;
                    if stalls > MAX_STALLS {
                        println!("[drive] upload of {} stalled at {}/{}", name, offset, data.len());
                        return UploadOutcome::Failed;
                    }
                }
            }
            Some(r) if r.status == 404 => return UploadOutcome::Restart,
            Some(r) if matches!(r.status, 500 | 502 | 503 | 504) => {
                // Ask the server how much it holds, then resume there.
                match upload_status_query(&session, data.len()) {
                    UploadOutcome::Done(id) => return UploadOutcome::Done(id),
                    UploadOutcome::Restart => return UploadOutcome::Restart,
                    UploadOutcome::Resume(next) => {
                        if next > offset {
                            offset = next.min(data.len());
                            stalls = 0;
                        } else {
                            stalls += 1;
                        }
                    }
                    _ => stalls += 1,
                }
                if stalls > MAX_STALLS {
                    println!("[drive] upload of {} failed: HTTP {}", name, r.status);
                    return UploadOutcome::Failed;
                }
            }
            Some(r) => {
                println!("[drive] upload of {} failed: HTTP {}", name, r.status);
                return UploadOutcome::Failed;
            }
            None => {
                // Network drop mid-chunk: status query, then resume.
                match upload_status_query(&session, data.len()) {
                    UploadOutcome::Done(id) => return UploadOutcome::Done(id),
                    UploadOutcome::Restart => return UploadOutcome::Restart,
                    UploadOutcome::Resume(next) => {
                        if next > offset {
                            offset = next.min(data.len());
                            stalls = 0;
                        } else {
                            stalls += 1;
                        }
                    }
                    _ => stalls += 1,
                }
                if stalls > MAX_STALLS {
                    println!("[drive] upload of {} failed: network", name);
                    return UploadOutcome::Failed;
                }
            }
        }
        if data.is_empty() {
            // Empty upload answered 308 with nothing to send: one
            // status query decides; do not spin.
            return upload_status_query(&session, 0);
        }
    }
    println!("[drive] upload of {} exceeded iteration bound", name);
    UploadOutcome::Failed
}

/// PUT with `Content-Range: bytes */total` and no body: 308 + Range
/// means "resume at N", 200/201 means the upload already
/// completed, 404 means the session is gone.
fn upload_status_query(session: &str, total: usize) -> UploadOutcome {
    let range = format!("bytes */{}", total);
    let resp = http_full(
        Method::Put,
        session,
        &[("Content-Length", "0"), ("Content-Range", &range)],
        Vec::new(),
        Some("application/octet-stream"),
    );
    match resp {
        Some(r) if r.status == 200 || r.status == 201 => {
            let text = String::from_utf8_lossy(&r.body);
            UploadOutcome::Done(json_string(&text, "id").unwrap_or_default())
        }
        Some(r) if r.status == 308 => UploadOutcome::Resume(
            resume_offset(r.headers.get("range").map(|v| v.as_str())).unwrap_or(0),
        ),
        Some(r) if r.status == 404 => UploadOutcome::Restart,
        _ => UploadOutcome::Failed,
    }
}

/// Resumable upload with one fresh-session restart if the session
/// expires mid-transfer (Google sessions live about a week, but a
/// 404 is also how an interrupted session presents).
fn resumable_upload(
    token: &str,
    upload_base: &str,
    existing_id: Option<&str>,
    name: &str,
    parent: &str,
    data: &[u8],
) -> Option<String> {
    for attempt in 0..2 {
        match resumable_session(token, upload_base, existing_id, name, parent, data) {
            UploadOutcome::Done(id) if valid_drive_id(&id) => return Some(id),
            UploadOutcome::Done(_) => {
                println!("[drive] upload of {} returned no usable file id", name);
                return None;
            }
            UploadOutcome::Restart if attempt == 0 => {
                println!("[drive] upload session for {} expired; restarting session", name);
            }
            _ => return None,
        }
    }
    None
}

/// Ranged download: metadata first for the size, then
/// `Range: bytes=start-end` GETs, resuming from the last byte
/// actually received after a short read, a 5xx or a network drop.
/// A server that ignores Range (200 at offset 0) is accepted once;
/// a 200 mid-transfer restarts cleanly from that body if complete.
fn download(token: &str, drive_base: &str, id: &str) -> Option<Vec<u8>> {
    let auth = format!("Bearer {}", token);
    let meta = http(
        Method::Get,
        &format!("{}/files/{}?fields={}", drive_base, url_encode(id), url_encode("size,name")),
        &[("Authorization", &auth)],
        Vec::new(),
        None,
    )?;
    if meta.0 != 200 {
        println!("[drive] download metadata failed: HTTP {}", meta.0);
        return None;
    }
    let text = String::from_utf8_lossy(&meta.1);
    // Drive reports size as a JSON string; tolerate a bare number too.
    let total: usize = json_string(&text, "size")
        .and_then(|v| v.parse().ok())
        .or_else(|| json_u64(&text, "size").and_then(|v| usize::try_from(v).ok()))?;
    if total > MAX_FILE + 4096 {
        println!("[drive] download refused: {} bytes over mirror cap", total);
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(total);
    let mut stalls = 0u32;
    for _ in 0..4096 {
        if out.len() >= total {
            return Some(out);
        }
        let start = out.len();
        let end = start.saturating_add(CHUNK).min(total).saturating_sub(1);
        let range = format!("bytes={}-{}", start, end);
        let resp = http_full(
            Method::Get,
            &format!("{}/files/{}?alt=media", drive_base, url_encode(id)),
            &[("Authorization", &auth), ("Range", &range)],
            Vec::new(),
            None,
        );
        match resp {
            Some(r) if r.status == 206 => {
                match parse_content_range(r.headers.get("content-range").map(|v| v.as_str())) {
                    Some((s, e, t)) if s == start && t == total && e >= s => {
                        // Never append past the declared total,
                        // however long the body actually is.
                        let want = e
                            .saturating_sub(s)
                            .saturating_add(1)
                            .min(r.body.len())
                            .min(total.saturating_sub(start));
                        if want == 0 {
                            stalls += 1;
                        } else if let Some(chunk) = r.body.get(..want) {
                            out.extend_from_slice(chunk);
                            stalls = 0;
                        } else {
                            stalls += 1;
                        }
                    }
                    _ => {
                        println!("[drive] download failed: bad Content-Range");
                        return None;
                    }
                }
            }
            Some(r) if r.status == 200 => {
                // Range ignored: only usable as the whole file.
                if r.body.len() == total {
                    return Some(r.body);
                }
                println!("[drive] download failed: server ignored Range ({} of {})", r.body.len(), total);
                return None;
            }
            Some(r) if matches!(r.status, 500 | 502 | 503 | 504) => {
                stalls += 1;
                if stalls > MAX_STALLS {
                    println!("[drive] download failed: HTTP {}", r.status);
                    return None;
                }
            }
            Some(r) => {
                println!("[drive] download failed: HTTP {}", r.status);
                return None;
            }
            None => {
                stalls += 1;
                if stalls > MAX_STALLS {
                    println!("[drive] download failed: network at {}/{}", out.len(), total);
                    return None;
                }
            }
        }
    }
    println!("[drive] download exceeded iteration bound");
    None
}

/// With the key in RAM: vault a plaintext client secret left by
/// pre-unlock setup, or unvault the stored one into RAM. Persists
/// only when a migration actually changed the file.
fn vault_secret(key: &[u8; 32]) {
    let mut migrated = false;
    {
        let mut st = STATE.lock();
        if st.secret_blob.is_none() && !st.client_secret.is_empty() {
            st.secret_blob = Some(encrypt_blob(key, b"client-secret", st.client_secret.as_bytes()));
            migrated = true;
        } else if st.client_secret.is_empty() {
            if let Some(blob) = st.secret_blob.clone() {
                if let Some(secret) = decrypt_blob(key, b"client-secret", &blob) {
                    if let Ok(secret) = String::from_utf8(secret) {
                        st.client_secret = secret;
                    }
                }
            }
        }
    }
    if migrated {
        persist();
        println!("[drive] client secret vaulted (encrypted at rest)");
    }
}

fn unlock(passphrase: &str) -> bool {
    let st = STATE.lock().clone();
    if let (Some(salt), Some(verifier)) = (st.salt, st.verifier_blob.as_ref()) {
        let key = derive_key(passphrase, &salt);
        match decrypt_blob(&key, b"verifier", verifier) {
            Some(v) if v == VERIFIER => {
                STATE.lock().key = Some(key);
                vault_secret(&key);
                true
            }
            _ => false,
        }
    } else if st.salt.is_some()
        || st.verifier_blob.is_some()
        || st.refresh_blob.is_some()
        || st.secret_blob.is_some()
    {
        // Partial credential state (e.g. salt without verifier,
        // or blobs without either): refuse rather than
        // re-establish under a new passphrase, which would
        // orphan the stored blobs and accept any passphrase.
        println!("[drive] credential state incomplete; refusing to re-establish");
        false
    } else {
        // First unlock before OAuth completes: establish salt and
        // verifier so auth can encrypt the refresh token.
        let mut salt = [0u8; 16];
        crate::crypto::rng::fill_bytes(&mut salt);
        let key = derive_key(passphrase, &salt);
        {
            let mut state = STATE.lock();
            state.salt = Some(salt);
            state.verifier_blob = Some(encrypt_blob(&key, b"verifier", VERIFIER));
            state.key = Some(key);
        }
        let ok = persist();
        vault_secret(&key);
        ok
    }
}

fn sync() -> bool {
    let st = STATE.lock().clone();
    if !st.enabled {
        println!("[drive] sync refused: mirror is off (drive on or Settings toggle)");
        return false;
    }
    if !st.configured() {
        println!("[drive] sync refused: run drive setup + drive auth first");
        return false;
    }
    let Some(key) = st.key else {
        println!("[drive] sync refused: locked (drive unlock <passphrase>)");
        return false;
    };
    if st.mirror.is_empty() {
        println!("[drive] sync refused: no files added (drive add <path>)");
        return false;
    }
    if !st.api_base.is_empty() {
        println!("[drive] WARNING: using non-Google API base override {}", st.api_base);
    }
    let Some(token) = ensure_access_token(&st) else {
        println!("[drive] sync failed: no access token");
        super::notify::post("Drive", "Mirror sync failed", "OAuth token refresh failed");
        return false;
    };
    let (_, drive_base, upload_base) = endpoints(&st.api_base);

    // Find or create the mirror folder.
    let mut folder_id = st.folder_id.clone();
    if folder_id.is_empty() {
        let q = format!(
            "name = '{}' and mimeType = 'application/vnd.google-apps.folder' and trashed = false",
            FOLDER_NAME
        );
        match drive_search(&token, &drive_base, &q) {
            Some(id) if !id.is_empty() => folder_id = id,
            Some(_) => {
                let auth = format!("Bearer {}", token);
                let metadata = format!(
                    "{{\"name\":\"{}\",\"mimeType\":\"application/vnd.google-apps.folder\"}}",
                    FOLDER_NAME
                );
                match http(
                    Method::Post,
                    &format!("{}/files", drive_base),
                    &[("Authorization", &auth)],
                    metadata.into_bytes(),
                    Some("application/json"),
                ) {
                    Some((status, body)) if (200..300).contains(&status) => {
                        let text = String::from_utf8_lossy(&body);
                        match json_string(&text, "id") {
                            Some(id) if valid_drive_id(&id) => folder_id = id,
                            _ => {
                                println!("[drive] folder create returned no id");
                                return false;
                            }
                        }
                    }
                    _ => {
                        println!("[drive] folder create failed");
                        return false;
                    }
                }
            }
            None => return false,
        }
        STATE.lock().folder_id = folder_id.clone();
        persist();
    }

    let mut entries = Vec::new();
    for path in &st.mirror {
        let Some(data) = crate::fs::boot_disk::read_file(path) else {
            println!("[drive] sync failed: cannot read {}", path);
            super::notify::post("Drive", "Mirror sync failed", path);
            return false;
        };
        if data.len() > MAX_FILE {
            println!("[drive] sync failed: {} exceeds {}-byte mirror cap", path, MAX_FILE);
            return false;
        }
        let hash = hex_encode(&sha256::hash(&data));
        let remote = remote_name(path);
        let blob = encrypt_blob(&key, path.as_bytes(), &data);
        let q = format!(
            "name = '{}' and '{}' in parents and trashed = false",
            q_escape(&remote),
            q_escape(&folder_id)
        );
        let existing = match drive_search(&token, &drive_base, &q) {
            Some(id) if !id.is_empty() => Some(id),
            Some(_) => None,
            None => return false,
        };
        if resumable_upload(&token, &upload_base, existing.as_deref(), &remote, &folder_id, &blob).is_none() {
            super::notify::post("Drive", "Mirror sync failed", path);
            return false;
        }
        println!("[drive] mirrored {} ({} bytes plaintext, {} ciphertext)", path, data.len(), blob.len());
        entries.push((path.clone(), hash, data.len(), remote));
    }

    // Encrypted manifest last, then download and decrypt it as an
    // end-to-end check before claiming success.
    let manifest = manifest_json(&entries);
    let manifest_blob = encrypt_blob(&key, b"manifest", manifest.as_bytes());
    let q = format!(
        "name = 'manifest.lenaenc' and '{}' in parents and trashed = false",
        q_escape(&folder_id)
    );
    let existing = match drive_search(&token, &drive_base, &q) {
        Some(id) if !id.is_empty() => Some(id),
        Some(_) => None,
        None => return false,
    };
    let Some(manifest_id) = resumable_upload(
        &token,
        &upload_base,
        existing.as_deref(),
        "manifest.lenaenc",
        &folder_id,
        &manifest_blob,
    ) else {
        return false;
    };
    match download(&token, &drive_base, &manifest_id)
        .and_then(|blob| decrypt_blob(&key, b"manifest", &blob))
    {
        Some(roundtrip) if roundtrip == manifest.as_bytes() => {}
        _ => {
            println!("[drive] sync failed: manifest download/decrypt verification failed");
            super::notify::post("Drive", "Mirror sync failed", "manifest verification");
            return false;
        }
    }
    {
        let mut state = STATE.lock();
        state.last_sync = format!("{} files", entries.len());
    }
    persist();
    println!("[drive] sync complete: {} encrypted file(s), manifest verified", entries.len());
    super::notify::post("Drive", "Mirror sync complete", &format!("{} encrypted file(s)", entries.len()));
    true
}


/// Download one mirrored file back: encrypted manifest first
/// (ranged), then the file blob (ranged), decrypt, verify the
/// manifest SHA-256, and only then write it over the local path.
fn restore(path: &str) -> bool {
    if is_config_path(path) {
        println!("[drive] restore refused: {} is the drive config itself", path);
        return false;
    }
    let st = STATE.lock().clone();
    if !st.enabled {
        println!("[drive] restore refused: mirror is off (drive on or Settings toggle)");
        return false;
    }
    if !st.configured() {
        println!("[drive] restore refused: run drive setup + drive auth first");
        return false;
    }
    let Some(key) = st.key else {
        println!("[drive] restore refused: locked (drive unlock <passphrase>)");
        return false;
    };
    let Some(token) = ensure_access_token(&st) else {
        println!("[drive] restore failed: no access token");
        return false;
    };
    let (_, drive_base, _) = endpoints(&st.api_base);
    let mut folder_id = st.folder_id.clone();
    if folder_id.is_empty() {
        let q = format!(
            "name = '{}' and mimeType = 'application/vnd.google-apps.folder' and trashed = false",
            FOLDER_NAME
        );
        match drive_search(&token, &drive_base, &q) {
            Some(id) if !id.is_empty() => folder_id = id,
            _ => {
                println!("[drive] restore failed: mirror folder not found");
                return false;
            }
        }
    }
    let find = |name: &str| -> Option<String> {
        let q = format!(
            "name = '{}' and '{}' in parents and trashed = false",
            q_escape(name),
            q_escape(&folder_id)
        );
        match drive_search(&token, &drive_base, &q) {
            Some(id) if !id.is_empty() => Some(id),
            _ => None,
        }
    };
    let Some(manifest_id) = find("manifest.lenaenc") else {
        println!("[drive] restore failed: no manifest in mirror folder");
        return false;
    };
    let manifest = download(&token, &drive_base, &manifest_id)
        .and_then(|blob| decrypt_blob(&key, b"manifest", &blob))
        .and_then(|plain| String::from_utf8(plain).ok());
    let Some(manifest) = manifest else {
        println!("[drive] restore failed: manifest download/decrypt failed");
        return false;
    };
    let Some((want_sha, remote)) = manifest_lookup(&manifest, path) else {
        println!("[drive] restore failed: {} is not in the mirror manifest", path);
        return false;
    };
    let Some(file_id) = find(&remote) else {
        println!("[drive] restore failed: {} missing from mirror folder", remote);
        return false;
    };
    let plain = download(&token, &drive_base, &file_id)
        .and_then(|blob| decrypt_blob(&key, path.as_bytes(), &blob));
    let Some(plain) = plain else {
        println!("[drive] restore failed: download/decrypt failed for {}", path);
        return false;
    };
    if hex_encode(&sha256::hash(&plain)) != want_sha {
        println!("[drive] restore failed: SHA-256 mismatch for {} (not written)", path);
        return false;
    }
    if crate::fs::boot_disk::write_file(path, &plain) {
        println!("[drive] restored {} ({} bytes, SHA-256 verified)", path, plain.len());
        true
    } else {
        println!("[drive] restore failed: cannot write {}", path);
        false
    }
}

pub fn handle_command(rest: &str) {
    let args: Vec<&str> = rest.split_whitespace().collect();
    match args.first().copied() {
        None | Some("status") => println!("[drive] {}", status_line()),
        Some("on") => {
            set_enabled(true);
            println!("[drive] mirror on (still locked/unconfigured until setup+unlock): {}", status_line());
        }
        Some("off") => {
            set_enabled(false);
            println!("[drive] mirror off");
        }
        Some("setup") => {
            // drive setup <client-id> [client-secret]
            let Some(client_id) = args.get(1) else {
                println!("Usage: drive setup <oauth-client-id> [client-secret]");
                println!("[drive] create a Google OAuth client, enable Drive API, scope drive.file");
                return;
            };
            let key = {
                let mut st = STATE.lock();
                st.client_id = String::from(*client_id);
                st.client_secret = args.get(2).copied().unwrap_or("").into();
                st.secret_blob = None; // stale vault for the old secret
                // A new OAuth client invalidates the old grant:
                // refresh token, access token, pending device
                // flow and the old account's folder must not be
                // reused under the new client.
                st.refresh_blob = None;
                st.access_token.clear();
                st.access_expiry_ms = 0;
                st.pending_device_code.clear();
                st.folder_id.clear();
                st.key
            };
            persist();
            if let Some(key) = key {
                vault_secret(&key);
            }
            println!("[drive] OAuth client saved; next: drive auth <passphrase>");
        }
        Some("auth") => {
            let Some(passphrase) = args.get(1) else {
                println!("Usage: drive auth <passphrase>  (starts device-code flow)");
                return;
            };
            if !unlock(passphrase) {
                println!("[drive] wrong passphrase");
                return;
            }
            let st = STATE.lock().clone();
            if st.client_id.is_empty() {
                println!("[drive] run drive setup <client-id> first");
                return;
            }
            let (oauth, _, _) = endpoints(&st.api_base);
            let body = form(&[
                ("client_id", st.client_id.as_str()),
                ("scope", "https://www.googleapis.com/auth/drive.file"),
            ]);
            match http(
                Method::Post,
                &format!("{}/device/code", oauth),
                &[],
                body,
                Some("application/x-www-form-urlencoded"),
            ) {
                Some((200, resp)) => {
                    let text = String::from_utf8_lossy(&resp);
                    let device = json_string(&text, "device_code").unwrap_or_default();
                    let user = json_string(&text, "user_code").unwrap_or_default();
                    if device.is_empty() || user.is_empty() {
                        println!("[drive] device-code response missing code fields");
                        return;
                    }
                    let url = json_string(&text, "verification_url")
                        .or_else(|| json_string(&text, "verification_uri"))
                        .unwrap_or_else(|| String::from("https://www.google.com/device"));
                    STATE.lock().pending_device_code = device;
                    println!("[drive] open {} and enter code {}", url, user);
                    println!("[drive] then run: drive authpoll");
                }
                Some((status, _)) => println!("[drive] device-code request failed: HTTP {}", status),
                None => println!("[drive] device-code request failed: network"),
            }
        }
        Some("authpoll") => {
            let st = STATE.lock().clone();
            if st.pending_device_code.is_empty() {
                println!("[drive] no pending device flow (drive auth <passphrase>)");
                return;
            }
            let Some(key) = st.key else {
                println!("[drive] locked; drive unlock <passphrase> first");
                return;
            };
            let (oauth, _, _) = endpoints(&st.api_base);
            let mut fields = alloc::vec![
                ("client_id", st.client_id.as_str()),
                ("device_code", st.pending_device_code.as_str()),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ];
            if !st.client_secret.is_empty() {
                fields.push(("client_secret", st.client_secret.as_str()));
            }
            match http(
                Method::Post,
                &format!("{}/token", oauth),
                &[],
                form(&fields),
                Some("application/x-www-form-urlencoded"),
            ) {
                Some((200, resp)) => {
                    let text = String::from_utf8_lossy(&resp);
                    match json_string(&text, "refresh_token") {
                        Some(refresh) if !refresh.is_empty() => {
                            {
                                let mut state = STATE.lock();
                                state.refresh_blob =
                                    Some(encrypt_blob(&key, b"refresh-token", refresh.as_bytes()));
                                state.pending_device_code.clear();
                                if let Some(access) = json_string(&text, "access_token")
                                    .filter(|t| !t.is_empty())
                                {
                                    state.access_token = access;
                                    state.access_expiry_ms = expiry_ms(
                                        crate::drivers::timer::elapsed_ms(),
                                        json_u64(&text, "expires_in").unwrap_or(3600),
                                    );
                                }
                            }
                            persist();
                            println!("[drive] authorised; refresh token stored encrypted");
                        }
                        _ => println!("[drive] token response had no refresh_token; revoke prior grant and retry"),
                    }
                }
                Some((status, resp)) => {
                    let text = String::from_utf8_lossy(&resp);
                    let err = json_string(&text, "error").unwrap_or_default();
                    println!("[drive] authorisation pending/failed: HTTP {} {}", status, err);
                }
                None => println!("[drive] token poll failed: network"),
            }
        }
        Some("unlock") => {
            let Some(passphrase) = args.get(1) else {
                println!("Usage: drive unlock <passphrase>");
                return;
            };
            if unlock(passphrase) {
                println!("[drive] unlocked for this boot");
            } else {
                println!("[drive] wrong passphrase");
            }
        }
        Some("lock") => {
            let mut st = STATE.lock();
            st.key = None;
            if st.secret_blob.is_some() {
                st.client_secret.clear(); // re-unvaulted on next unlock
            }
            st.access_token.clear();
            st.access_expiry_ms = 0;
            st.pending_device_code.clear();
            println!("[drive] locked");
        }
        Some("add") => {
            let Some(path) = args.get(1) else {
                println!("Usage: drive add </path>");
                return;
            };
            if is_config_path(path) {
                println!("[drive] refusing to mirror the drive config itself");
                return;
            }
            if !crate::fs::boot_disk::is_file(path) {
                println!("[drive] not a file: {}", path);
                return;
            }
            {
                let mut st = STATE.lock();
                if !st.mirror.iter().any(|p| p == path) {
                    st.mirror.push(String::from(*path));
                }
            }
            persist();
            println!("[drive] added {}", path);
        }
        Some("remove") => {
            let Some(path) = args.get(1) else {
                println!("Usage: drive remove </path>");
                return;
            };
            STATE.lock().mirror.retain(|p| p != path);
            persist();
            println!("[drive] removed {}", path);
        }
        Some("list") => {
            let st = STATE.lock();
            if st.mirror.is_empty() {
                println!("[drive] mirror list empty");
            }
            for path in &st.mirror {
                println!("[drive] {}", path);
            }
        }
        Some("sync") => {
            if !is_enabled() {
                // Refuse before touching the passphrase: a sync
                // attempt while off must not establish the verifier.
                println!("[drive] sync refused: mirror is off (drive on or Settings toggle)");
                return;
            }
            if let Some(passphrase) = args.get(1) {
                if !unlock(passphrase) {
                    println!("[drive] wrong passphrase");
                    return;
                }
            }
            sync();
        }
        Some("verify-local") => {
            if let Some(passphrase) = args.get(1) {
                if !unlock(passphrase) {
                    println!("[drive] wrong passphrase");
                    return;
                }
            }
            let st = STATE.lock().clone();
            let Some(key) = st.key else {
                println!("[drive] locked");
                return;
            };
            let mut ok = true;
            for path in &st.mirror {
                match crate::fs::boot_disk::read_file(path) {
                    Some(data) => {
                        let blob = encrypt_blob(&key, path.as_bytes(), &data);
                        let roundtrip = decrypt_blob(&key, path.as_bytes(), &blob);
                        let good = roundtrip.as_deref() == Some(data.as_slice())
                            && blob.windows(data.len().max(1)).all(|w| data.is_empty() || w != data.as_slice());
                        println!("[drive] verify-local {} {}", path, if good { "PASS" } else { "FAIL" });
                        ok &= good;
                    }
                    None => {
                        println!("[drive] verify-local {} FAIL (unreadable)", path);
                        ok = false;
                    }
                }
            }
            println!("[drive] verify-local {}", if ok { "PASS" } else { "FAIL" });
        }
        Some("restore") => {
            let Some(path) = args.get(1) else {
                println!("Usage: drive restore </path>  (download, decrypt, verify, write back)");
                return;
            };
            restore(path);
        }
        Some("apibase") => {
            // Test-only override for the mock Drive server. Real use
            // must stay on Google's HTTPS endpoints.
            let value = args.get(1).copied().unwrap_or("");
            if !value.is_empty() && value != "default" && !valid_api_base(value) {
                // Loopback mock only: anything else would send
                // OAuth grants/bearer tokens to that endpoint.
                println!("[drive] refusing non-loopback API base override");
                return;
            }
            STATE.lock().api_base = if value == "default" { String::new() } else { String::from(value) };
            persist();
            println!("[drive] API base {}", if value.is_empty() || value == "default" { "reset to Google" } else { value });
            if !value.is_empty() && value != "default" {
                println!("[drive] WARNING: non-Google override is for local mock testing only");
            }
        }
        _ => println!(
            "Usage: drive [status|on|off|setup <client-id> [secret]|auth <passphrase>|authpoll|unlock <passphrase>|lock|add </path>|remove </path>|list|sync [passphrase]|restore </path>|verify-local]"
        ),
    }
}
