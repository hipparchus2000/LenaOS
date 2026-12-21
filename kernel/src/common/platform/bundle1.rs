// LENAOS-LINK: 9a6d4b94-2d01-520c-93b7-041eacc6e8e2 component=bundle1 area=bundle1
//! Bundle 1 (15 Dec 2026, Jeff's go-ahead; Welsh excluded):
//! the parts of eight later-list items that can be built and
//! verified in emulation, with the hardware-gated remainder
//! named honestly rather than stubbed as working.
//!
//! 1. WiFi BCM43455 — proving assessment only (see
//!    `wifi_assessment`): the in-tree driver under
//!    `arch/aarch64/pi5/drivers/wifi/` is not compiled into any
//!    kernel, references modules that do not exist in the
//!    current crate layout, and has never run on hardware.
//!    This module adds the pure-logic pieces a proving run
//!    needs first (chip-id classification, firmware/NVRAM
//!    manifest validation) and a serial report that refuses
//!    to claim a radio.
//! 2. App-store catalog signing — in `appstore.rs` (ECDSA
//!    P-256 over the catalog, `/STOREKEY.TXT` trust root).
//! 3. CalDAV / IMAP local sync — protocol parsers, request
//!    builders, bounded merge into local files
//!    (`/SYNC/CAL.TXT`, `/SYNC/MAIL.TXT`); live CalDAV over
//!    the existing HTTP(S) client, live IMAP over the
//!    existing TLS stream (implicit TLS only, no plaintext
//!    LOGIN, no STARTTLS downgrade path).
//! 4. Offline maps (OSM) — slippy-tile maths plus a bounded
//!    raster tile pack (`LENAMAP1`, built host-side by
//!    `scripts/osm-pack.py` from tiles the user already has;
//!    the builder never bulk-downloads from OSMF servers).
//!    Attribution is carried in the pack and printed on use.
//! 5. Wake-word privacy switch — microphone mute + wake-word
//!    arming state, persisted in `/settings.cfg`, enforced in
//!    the one capture entry point. Beta 1.01: arming runs the
//!    template spotter in `ai::wake` over capture windows
//!    (default phrase "Computer"); background capture is
//!    refused unless wake mode is on, and mute beats all.
//!    Default is explicit-capture-only.
//! 6. Encrypted backup/restore — `LENABAK1` archive:
//!    PBKDF2-HMAC-SHA256 + XChaCha20-Poly1305 in 64 KiB
//!    AEAD chunks (vault primitives), per-file SHA-256 in
//!    the encrypted manifest, verify-everything-before-
//!    writing-anything restore. This is a backup file, not
//!    whole-disk encryption (explicitly out of scope).
//! 7. USB webcam (UVC) — descriptor parsing (MJPEG formats /
//!    frames), probe/commit control structures, payload-
//!    header frame reassembly here; xHCI claim + capture in
//!    `drivers/usb/xhci.rs`. QEMU here has no UVC device
//!    model, so capture is hardware-gated; the parsers and
//!    assembler are fixture-verified.
//! 8. Power/thermal — a deterministic policy over measured
//!    inputs (temperature, Pi throttled bits, idle), Pi
//!    mailbox temperature/throttled/clock readout wired into
//!    `thermal_report`, x86 DTS unchanged. No fan/cpufreq
//!    actuation exists to drive yet; the policy output is
//!    advisory + logged, never faked as applied.
//!
//! Design rules kept: single address space, no third-party
//! apps, every parser bounded and fail-closed, credentials
//! never persisted (sync passwords live only in the command
//! that uses them), no silent plaintext fallback.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::println;

// =====================================================================
// 5. Wake-word / microphone privacy switch
// =====================================================================

/// Microphone muted: every capture path refuses. Persisted.
static MIC_MUTED: AtomicBool = AtomicBool::new(false);
/// Wake word armed by the user. Persisted. Kept in step with
/// the accessibility listen mode; the spotter is `ai::wake`.
static WAKE_ARMED: AtomicBool = AtomicBool::new(false);
/// Capture accounting for the privacy indicator / audit.
static CAPTURES_STARTED: AtomicU64 = AtomicU64::new(0);
static CAPTURES_REFUSED: AtomicU64 = AtomicU64::new(0);
static CAPTURE_ACTIVE: AtomicBool = AtomicBool::new(false);

pub fn mic_muted() -> bool {
    MIC_MUTED.load(Ordering::Relaxed)
}
pub fn wake_armed() -> bool {
    WAKE_ARMED.load(Ordering::Relaxed)
}
pub fn capture_active() -> bool {
    CAPTURE_ACTIVE.load(Ordering::Relaxed)
}

pub fn set_mic_muted(on: bool) {
    MIC_MUTED.store(on, Ordering::Relaxed);
    println!("[privacy] microphone {}", if on { "MUTED (all capture refused)" } else { "unmuted (explicit capture only)" });
    super::save_settings();
}
pub fn set_wake_armed(on: bool) {
    // Keep the accessibility listen mode in step: arming here
    // (Settings General / `privacy wake on`) is the same act
    // as choosing wake-word on the taskbar switch, and mute
    // refuses both.
    use super::accessibility::ListenMode;
    if on {
        if super::accessibility::set_listen_mode(ListenMode::WakeWord).is_err() {
            WAKE_ARMED.store(false, Ordering::Relaxed);
            return;
        }
        // Round 36: store the flag here too. The accessibility
        // layer also sets it back (load_privacy), but arming
        // must not depend on that round-trip: capture_allowed
        // requires wake_armed() AND WakeWord mode, so a setter
        // that only logged ARMED left background capture
        // refused while reporting success.
        WAKE_ARMED.store(true, Ordering::Relaxed);
        println!("[privacy] wake word ARMED: template spotter watches capture windows for the wake phrase (mute wins)");
    } else {
        WAKE_ARMED.store(false, Ordering::Relaxed);
        if super::accessibility::listen_mode() == ListenMode::WakeWord {
            let _ = super::accessibility::set_listen_mode(ListenMode::Off);
        }
        println!("[privacy] wake word off; microphone captures only on an explicit command");
    }
    super::save_settings();
}

/// Load path (no save, no log spam beyond the settings line).
pub(crate) fn load_privacy(muted: bool, wake: bool) {
    MIC_MUTED.store(muted, Ordering::Relaxed);
    WAKE_ARMED.store(wake, Ordering::Relaxed);
}

/// The gate every capture must pass. `explicit` is true for a
/// user command (`audio record`, `ai listen`, F9); the
/// wake-word loop passes false and is refused unless the user
/// armed wake mode. Nothing listens by default, and mute
/// beats everything, including an armed wake word.
pub fn capture_allowed(explicit: bool) -> Result<(), &'static str> {
    if mic_muted() {
        CAPTURES_REFUSED.fetch_add(1, Ordering::Relaxed);
        return Err("microphone muted by privacy switch (privacy mic on to unmute)");
    }
    if !explicit
        && !(wake_armed()
            && super::accessibility::listen_mode()
                == super::accessibility::ListenMode::WakeWord)
    {
        CAPTURES_REFUSED.fetch_add(1, Ordering::Relaxed);
        return Err("background capture refused: wake-word listening is off");
    }
    Ok(())
}

pub fn note_capture_start() {
    CAPTURES_STARTED.fetch_add(1, Ordering::Relaxed);
    CAPTURE_ACTIVE.store(true, Ordering::Relaxed);
    println!("[privacy] microphone CAPTURING (explicit command)");
}
pub fn note_capture_stop() {
    CAPTURE_ACTIVE.store(false, Ordering::Relaxed);
    println!("[privacy] microphone stopped");
}

pub fn privacy_report() -> String {
    format!(
        "microphone {}, wake word {}, capturing now {}, captures started {}, refused {}; background listening: {}",
        if mic_muted() {
            "MUTED"
        } else if wake_armed() {
            "unmuted (wake-word armed)"
        } else {
            "explicit-only"
        },
        if wake_armed() { "armed (template spotter watching capture windows)" } else { "off" },
        capture_active(),
        CAPTURES_STARTED.load(Ordering::Relaxed),
        CAPTURES_REFUSED.load(Ordering::Relaxed),
        if wake_armed() {
            "wake-word windows only (template spotter, mute wins)"
        } else {
            "none"
        },
    )
}

// =====================================================================
// 1. WiFi BCM43455 proving assessment (pure logic)
// =====================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiChip {
    Bcm43430, // Pi 3 (43438 module, 43430 die id)
    Bcm43455, // Pi 4 / Pi 5
    Bcm43456, // Pi 400 / CM4 variants
    Unknown(u32),
}

pub fn wifi_chip_from_id(id: u32) -> WifiChip {
    match id {
        0x43430 => WifiChip::Bcm43430,
        0x43455 => WifiChip::Bcm43455,
        0x43456 => WifiChip::Bcm43456,
        other => WifiChip::Unknown(other),
    }
}

impl WifiChip {
    pub fn name(self) -> &'static str {
        match self {
            WifiChip::Bcm43430 => "BCM43430 (Pi 3)",
            WifiChip::Bcm43455 => "BCM43455 (Pi 4/5)",
            WifiChip::Bcm43456 => "BCM43456 (Pi 400/CM4)",
            WifiChip::Unknown(_) => "unknown Broadcom chip id",
        }
    }
    /// Firmware file stem the brcmfmac family uses for this
    /// die; the proving run must provision all three files
    /// (`.bin`, `.clm_blob`, `.txt` NVRAM) with exactly these
    /// names, from the Raspberry Pi firmware distribution,
    /// with their licence — they are not in this repo and
    /// must not be committed to it.
    pub fn firmware_stem(self) -> Option<&'static str> {
        match self {
            WifiChip::Bcm43430 => Some("brcmfmac43430-sdio"),
            WifiChip::Bcm43455 => Some("brcmfmac43455-sdio"),
            WifiChip::Bcm43456 => Some("brcmfmac43456-sdio"),
            WifiChip::Unknown(_) => None,
        }
    }
}

/// Validate a Broadcom NVRAM text blob before it is ever
/// handed to firmware download: `key=value` lines, a MAC
/// address present, no NULs, bounded size. Returns the
/// number of parameters. This is the check the orphaned
/// driver's loader claimed but never ran in a built kernel.
pub fn validate_nvram(text: &[u8]) -> Result<usize, &'static str> {
    if text.is_empty() || text.len() > 64 * 1024 {
        return Err("nvram size out of bounds");
    }
    if text.contains(&0) {
        return Err("nvram contains NUL");
    }
    let s = core::str::from_utf8(text).map_err(|_| "nvram not UTF-8")?;
    let mut params = 0usize;
    let mut have_mac = false;
    let mut seen: Vec<String> = Vec::new();
    for line in s.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or("nvram line without '='")?;
        let (k, v) = (k.trim(), v.trim());
        if k.is_empty()
            || k.len() > 64
            || v.len() > 256
            || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || v.chars().any(|c| c.is_control())
        {
            return Err("nvram key/value out of bounds");
        }
        // Round 36: duplicate keys are ambiguous (firmware
        // takes first or last unpredictably) and a later
        // invalid macaddr= used to silently clear an earlier
        // valid one. Both refuse now.
        if seen.iter().any(|s| s == k) {
            return Err("nvram duplicate key");
        }
        seen.push(k.to_string());
        if k == "macaddr" {
            if parse_mac(v).is_none() {
                return Err("nvram macaddr invalid");
            }
            have_mac = true;
        }
        params = params.saturating_add(1);
    }
    if params == 0 {
        return Err("nvram has no parameters");
    }
    if !have_mac {
        return Err("nvram has no valid macaddr=");
    }
    Ok(params)
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = s.split(':');
    for slot in out.iter_mut() {
        let p = parts.next()?;
        if p.len() != 2 {
            return None;
        }
        *slot = u8::from_str_radix(p, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    // Round 36: not a usable station address.
    if out == [0; 6] || out == [0xFF; 6] || out[0] & 1 != 0 {
        return None;
    }
    Some(out)
}

/// Firmware manifest sanity: the `.bin` must be plausibly
/// sized and not erased/zeroed flash; CLM blob optional in
/// size but if present must be non-trivial. Returns a
/// human verdict. (Hash pinning belongs in the proving
/// runbook: record the SHA-256 of the exact firmware build
/// proven, per docs/BUNDLE1.md.)
pub fn validate_firmware(bin: &[u8], clm: Option<&[u8]>) -> Result<String, &'static str> {
    if bin.len() < 64 * 1024 || bin.len() > 4 * 1024 * 1024 {
        return Err("firmware .bin size implausible for BCM43455");
    }
    if bin.iter().all(|&b| b == 0) || bin.iter().all(|&b| b == 0xFF) {
        return Err("firmware .bin is all-zero / all-0xFF (erased?)");
    }
    if let Some(clm) = clm {
        if clm.len() < 1024 {
            return Err("clm_blob implausibly small");
        }
    }
    Ok(format!(
        "firmware {} bytes sha256 {} clm {}",
        bin.len(),
        hex(&crate::crypto::sha256::hash(bin)[..8]),
        clm.map(|c| c.len()).unwrap_or(0)
    ))
}

/// The honest assessment, printed by `wifi`. Every line is
/// checkable in the tree at d85f4c2 + this branch.
pub fn wifi_assessment() -> Vec<String> {
    alloc::vec![
        "wifi: NO radio driver is compiled into any LenaOS kernel today".to_string(),
        "wifi: arch/aarch64/pi5/drivers/wifi/ (~4,600 lines) is orphaned: no mod declaration reaches it from kernel or kernel-pi".to_string(),
        "wifi: it references crate::drivers::sdio / crate::crypto::pbkdf2 / a NetworkInterface trait shape that do not exist in the current crate layout, so it cannot compile as-is".to_string(),
        "wifi: its README claims completed items its own code stubs (DHCP TODOs, firmware-load stub, download failure continues as stubbed init)".to_string(),
        "wifi: firmware paths disagree between files (/lib/firmware/... vs /firmware/...) and neither matches the FAT 8.3 boot disk".to_string(),
        "wifi: QEMU here has no BCM43455/SDIO WiFi model (raspi3b max), so nothing about the radio can be proven in emulation".to_string(),
        "wifi: what IS ready: chip-id + firmware/NVRAM validation (bundle1 selftest), WPA2/EAPOL + SDPCM logic to salvage after audit, DHCP/TCP stack to bind to".to_string(),
        "wifi: proving order (docs/BUNDLE1.md): SDIO host on real Pi 4/5 -> chip id readback -> firmware download + NVRAM -> SDPCM ioctl version -> scan -> WPA2 join -> DHCP -> ping; each step logged, none skipped".to_string(),
    ]
}

// =====================================================================
// shared small helpers
// =====================================================================

pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    // Counted loop (invariant in proofs/Invariants.antt,
    // permissions hex shape); saturating capacity hint.
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for i in 0..bytes.len() {
        let b = bytes[i];
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn base64_char(idx: usize) -> &'static str
{
    match idx {
        0 => "A",
        1 => "B",
        2 => "C",
        3 => "D",
        4 => "E",
        5 => "F",
        6 => "G",
        7 => "H",
        8 => "I",
        9 => "J",
        10 => "K",
        11 => "L",
        12 => "M",
        13 => "N",
        14 => "O",
        15 => "P",
        16 => "Q",
        17 => "R",
        18 => "S",
        19 => "T",
        20 => "U",
        21 => "V",
        22 => "W",
        23 => "X",
        24 => "Y",
        25 => "Z",
        26 => "a",
        27 => "b",
        28 => "c",
        29 => "d",
        30 => "e",
        31 => "f",
        32 => "g",
        33 => "h",
        34 => "i",
        35 => "j",
        36 => "k",
        37 => "l",
        38 => "m",
        39 => "n",
        40 => "o",
        41 => "p",
        42 => "q",
        43 => "r",
        44 => "s",
        45 => "t",
        46 => "u",
        47 => "v",
        48 => "w",
        49 => "x",
        50 => "y",
        51 => "z",
        52 => "0",
        53 => "1",
        54 => "2",
        55 => "3",
        56 => "4",
        57 => "5",
        58 => "6",
        59 => "7",
        60 => "8",
        61 => "9",
        62 => "+",
        63 => "/",
        _ => "=",
    }
}

pub fn base64_encode(data: &[u8]) -> String
{
    // Counted loop (tls-server base64 shape): same output
    // as chunks(3), invariant length out = i * 4 stateable.
    // Saturating group count: a data length within 2 of
    // usize::MAX is infeasible, and saturation keeps the
    // arithmetic total there instead of wrapping.
    let n = data.len().saturating_add(2) / 3;
    let mut out = String::new();
    for i in 0..n {
        let start = i.saturating_mul(3);
        let b = [
            *data.get(start).unwrap_or(&0) as u32,
            *data.get(start.saturating_add(1)).unwrap_or(&0) as u32,
            *data.get(start.saturating_add(2)).unwrap_or(&0) as u32,
        ];
        let chunk_len = data.len().saturating_sub(start).min(3);
        let v = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push_str(base64_char((v >> 18) as usize & 63));
        out.push_str(base64_char((v >> 12) as usize & 63));
        if chunk_len > 1 {
            out.push_str(base64_char((v >> 6) as usize & 63));
        } else {
            out.push_str("=");
        }
        if chunk_len > 2 {
            out.push_str(base64_char(v as usize & 63));
        } else {
            out.push_str("=");
        }
    }
    out
}

/// XML entity decode for the bounded subset CalDAV servers
/// emit in calendar-data / href / etag text.
pub fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let Some(semi) = tail.find(';') else {
            out.push_str(tail);
            return out;
        };
        if semi > 10 {
            out.push('&');
            rest = &rest[pos + 1..];
            continue;
        }
        match tail.get(1..semi).unwrap_or("") {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            other => {
                if let Some(num) = other.strip_prefix("#x").or_else(|| other.strip_prefix("#X")) {
                    if let Ok(n) = u32::from_str_radix(num, 16) {
                        // Round 36: no NUL/control injection
                        // via numeric entities (tab/LF/CR ok).
                        if let Some(c) = char::from_u32(n) {
                            if !c.is_control() || matches!(c, '\t' | '\n' | '\r') {
                                out.push(c);
                            }
                        }
                    }
                } else if let Some(num) = other.strip_prefix('#') {
                    if let Ok(n) = num.parse::<u32>() {
                        if let Some(c) = char::from_u32(n) {
                            if !c.is_control() || matches!(c, '\t' | '\n' | '\r') {
                                out.push(c);
                            }
                        }
                    }
                } else {
                    out.push_str(&tail[..=semi]);
                }
            }
        }
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    out
}

// =====================================================================
// 3a. CalDAV local sync
// =====================================================================

pub const SYNC_MAX_ITEMS: usize = 512;
pub const SYNC_MAX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalEvent {
    pub uid: String,
    pub summary: String,
    pub dtstart: String, // as sent: YYYYMMDD or YYYYMMDDTHHMMSS[Z]
    pub dtend: String,
    pub sequence: u32,
    pub etag: String,
    pub href: String,
    /// True when the server reported the resource deleted
    /// (sync-collection 404) or STATUS:CANCELLED.
    pub deleted: bool,
}

/// Unfold iCalendar lines (RFC 5545 §3.1: CRLF + linear
/// whitespace continues the previous line) and split into
/// logical lines. Bounded by caller.
fn ical_lines(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if (line.starts_with(' ') || line.starts_with('\t')) && !out.is_empty() {
            let last = out.last_mut().unwrap();
            last.push_str(line.get(1..).unwrap_or(""));
        } else if !line.is_empty() {
            out.push(line.to_string());
        }
    }
    out
}

fn ical_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse every VEVENT in an iCalendar object. Recurrence
/// (RRULE) is preserved by the server copy; the local index
/// stores the master event only and says so in docs — local
/// expansion is a calendar-app job, not a sync job.
pub fn parse_icalendar(text: &str, href: &str, etag: &str) -> Vec<CalEvent> {
    let mut events = Vec::new();
    let mut cur: Option<CalEvent> = None;
    for line in ical_lines(text) {
        let (name_params, value) = match line.split_once(':') {
            Some((n, v)) => (n, v),
            None => continue,
        };
        let name = name_params.split(';').next().unwrap_or("").to_ascii_uppercase();
        match name.as_str() {
            "BEGIN" if value.trim().eq_ignore_ascii_case("VEVENT") => {
                cur = Some(CalEvent {
                    uid: String::new(),
                    summary: String::new(),
                    dtstart: String::new(),
                    dtend: String::new(),
                    sequence: 0,
                    etag: etag.to_string(),
                    href: href.to_string(),
                    deleted: false,
                });
            }
            "END" if value.trim().eq_ignore_ascii_case("VEVENT") => {
                if let Some(ev) = cur.take() {
                    if !ev.uid.is_empty() && events.len() < SYNC_MAX_ITEMS {
                        events.push(ev);
                    }
                }
            }
            _ => {
                if let Some(ev) = cur.as_mut() {
                    match name.as_str() {
                        "UID" => ev.uid = value.trim().to_string(),
                        "SUMMARY" => ev.summary = ical_unescape(value.trim()),
                        "DTSTART" => ev.dtstart = value.trim().to_string(),
                        "DTEND" => ev.dtend = value.trim().to_string(),
                        "SEQUENCE" => ev.sequence = value.trim().parse().unwrap_or(0),
                        "STATUS" if value.trim().eq_ignore_ascii_case("CANCELLED") => {
                            ev.deleted = true
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    events
}

/// Extract (href, etag, calendar-data) triples from a
/// CalDAV multistatus response. Namespace prefixes vary by
/// server (D:, d:, cal:, none), so matching is on local
/// names. Bounded: at most SYNC_MAX_ITEMS responses, each
/// calendar-data at most 256 KiB.
pub fn parse_caldav_multistatus(xml: &str) -> Vec<(String, String, String)> {
    fn tag_text<'a>(xml: &'a str, local: &str, from: usize) -> Option<(String, usize)> {
        // Find <[prefix:]local ...>text</[prefix:]local> at/after `from`.
        let mut search = from;
        loop {
            let lt = xml.get(search..)?.find('<')?.saturating_add(search);
            let gt = xml.get(lt..)?.find('>')?.saturating_add(lt);
            let inside = xml.get(lt.saturating_add(1)..gt).unwrap_or("");
            let name = inside.split_whitespace().next().unwrap_or("");
            let lname = name.rsplit(':').next().unwrap_or(name);
            if lname == local && !inside.starts_with('/') {
                if inside.ends_with('/') {
                    return Some((String::new(), gt + 1));
                }
                // CDATA?
                let rest = xml.get(gt.saturating_add(1)..).unwrap_or("");
                if let Some(cdata) = rest.strip_prefix("<![CDATA[") {
                    let end = cdata.find("]]>")?;
                    return Some((cdata[..end].to_string(), gt + 1 + 9 + end + 3));
                }
                // Round 36: the close tag must be exactly
                // this name (</D:hrefx> must not close href).
                let close = format!("</{}", name);
                let mut from = 0usize;
                let end = loop {
                    let p = rest.get(from..)?.find(&close)?.saturating_add(from);
                    let after = rest.get(p.saturating_add(close.len())..).unwrap_or("").chars().next();
                    if matches!(after, Some('>') | Some(' ') | Some('\t') | Some('\r') | Some('\n')) {
                        break p;
                    }
                    from = p + close.len();
                };
                return Some((xml_unescape(rest.get(..end).unwrap_or("")), gt.saturating_add(1).saturating_add(end)));
            }
            search = gt + 1;
            if search >= xml.len() {
                return None;
            }
        }
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while out.len() < SYNC_MAX_ITEMS {
        let Some((href, next)) = tag_text(xml, "href", pos) else { break };
        // etag + calendar-data belong to this response; bound
        // the search to before the next href so a response
        // without calendar-data cannot steal the next one's.
        let next_href = tag_text(xml, "href", next).map(|(_, p)| p).unwrap_or(xml.len());
        let etag = tag_text(xml, "getetag", next)
            .filter(|(_, p)| *p <= next_href)
            .map(|(t, _)| t.trim().trim_matches('"').to_string())
            .unwrap_or_default();
        let data = tag_text(xml, "calendar-data", next)
            .filter(|(_, p)| *p <= next_href)
            .map(|(t, _)| t)
            .unwrap_or_default();
        if data.len() <= 256 * 1024 {
            out.push((href.trim().to_string(), etag, data));
        }
        pos = next;
    }
    out
}

/// Escape a value for a double-quoted XML attribute.
/// Round 36: caldav_query_body interpolated start/end raw,
/// so a quote in either broke out of the attribute and
/// injected arbitrary XML into the REPORT body.
fn xml_escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

/// CalDAV calendar-query REPORT body for a time range
/// (UTC iCalendar timestamps). Depth: 1 is set by caller.
pub fn caldav_query_body(start_utc: &str, end_utc: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\n\
         <D:prop><D:getetag/><C:calendar-data/></D:prop>\n\
         <C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\">\n\
         <C:time-range start=\"{}\" end=\"{}\"/>\n\
         </C:comp-filter></C:comp-filter></C:filter></C:calendar-query>\n",
        xml_escape_attr(start_utc),
        xml_escape_attr(end_utc)
    )
}

/// Merge freshly fetched events into the local index by UID.
/// Higher SEQUENCE wins; equal sequence with a different
/// etag is a server-side edit and wins; deletions remove.
/// Returns (added, updated, removed). Pure: the caller owns
/// persistence, so this is fixture-testable.
pub fn merge_cal_events(local: &mut Vec<CalEvent>, fetched: Vec<CalEvent>) -> (usize, usize, usize) {
    let (mut added, mut updated, mut removed) = (0usize, 0usize, 0usize);
    for ev in fetched {
        if ev.deleted {
            let before = local.len();
            local.retain(|e| e.uid != ev.uid);
            removed = removed.saturating_add(before.saturating_sub(local.len()));
            continue;
        }
        match local.iter_mut().find(|e| e.uid == ev.uid) {
            Some(slot) => {
                if ev.sequence > slot.sequence
                    || (ev.sequence == slot.sequence && ev.etag != slot.etag && !ev.etag.is_empty())
                {
                    *slot = ev;
                    updated = updated.saturating_add(1);
                }
            }
            None => {
                if local.len() < SYNC_MAX_ITEMS {
                    local.push(ev);
                    added = added.saturating_add(1);
                }
            }
        }
    }
    local.sort_by(|a, b| a.dtstart.cmp(&b.dtstart).then(a.uid.cmp(&b.uid)));
    (added, updated, removed)
}

/// Local calendar index file format (one event per line,
/// `|` separated with `\` escaping for `|` and newline in
/// summaries — the same audit-file style as the app store
/// registry). This is the local sync target; the calendar
/// app's .jcal remains its own format.
/// Escape one index field. Round 36: every field is
/// escaped, not just summary/subject — a '|' or newline in
/// uid/etag/href/from used to corrupt the line or forge
/// extra index entries on round-trip. CR is escaped too
/// (it was previously passed through raw in mail fields).
fn escape_index_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

pub fn cal_index_serialise(events: &[CalEvent]) -> String {
    let mut out = String::from("# LenaOS CalDAV local index v1 (uid|dtstart|dtend|sequence|etag|href|summary)\n");
    for e in events {
        out.push_str(&format!(
            "{}|{}|{}|{}|{}|{}|{}\n",
            escape_index_field(&e.uid),
            escape_index_field(&e.dtstart),
            escape_index_field(&e.dtend),
            e.sequence,
            escape_index_field(&e.etag),
            escape_index_field(&e.href),
            escape_index_field(&e.summary)
        ));
    }
    out
}

/// Split on unescaped `|`, honouring `\\`, `\|` and `\n`
/// escapes, into at most `max_fields` fields.
fn split_escaped(line: &str, max_fields: usize) -> Vec<String> {
    let mut fields: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('n') => cur.push('\n'),
                Some('r') => cur.push('\r'),
                Some(other) => cur.push(other),
                None => cur.push('\\'),
            },
            '|' if fields.len() + 1 < max_fields => {
                fields.push(core::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    fields.push(cur);
    fields
}

pub fn cal_index_parse(text: &str) -> Vec<CalEvent> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let fields = split_escaped(line, 7);
        if fields.len() == 7 && !fields[0].is_empty() {
            out.push(CalEvent {
                uid: fields[0].clone(),
                dtstart: fields[1].clone(),
                dtend: fields[2].clone(),
                sequence: fields[3].parse().unwrap_or(0),
                etag: fields[4].clone(),
                href: fields[5].clone(),
                summary: fields[6].clone(),
                deleted: false,
            });
        }
        if out.len() >= SYNC_MAX_ITEMS {
            break;
        }
    }
    out
}

// =====================================================================
// 3b. IMAP local sync
// =====================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailHeader {
    pub uid: u32,
    pub flags: String,
    pub size: u32,
    pub from: String,
    pub subject: String,
    pub date: String,
}

/// IMAP quoted-string for LOGIN arguments (RFC 3501:
/// backslash-escape `"` and `\`). Credentials containing
/// CR/LF are refused by the caller — they would be command
/// injection into the session.
pub fn imap_quote(s: &str) -> Option<String> {
    if s.chars().any(|c| c.is_control()) {
        return None;
    }
    let mut out = String::from("\"");
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Some(out)
}

/// Parse UID FETCH responses carrying
/// `(UID n FLAGS (...) RFC822.SIZE n BODY[HEADER.FIELDS (...)] {len}<literal>)`.
/// Handles the literal by byte count, not by line guessing.
/// Header fields From/Subject/Date are unfolded; encoded-
/// words (=?utf-8?...?=) are left as-is and labelled in docs
/// (decoding them is a display job; sync must not lose the
/// original bytes).
pub fn parse_imap_fetch(data: &[u8]) -> Vec<MailHeader> {
    let text = String::from_utf8_lossy(data).into_owned();
    let mut out = Vec::new();
    let mut pos = 0usize;
    while out.len() < SYNC_MAX_ITEMS {
        let Some(rel) = text.get(pos..).unwrap_or("").find("FETCH (") else { break };
        let start = pos + rel;
        // The response runs to the matching close paren at
        // depth 0, skipping over a {n} literal.
        let bytes = text.as_bytes();
        let mut i = start + "FETCH ".len();
        let mut depth = 0i32;
        let mut literal: Option<(usize, usize)> = None; // (start, len)
        let mut truncated = false;
        while i < bytes.len() {
            match bytes[i] {
                b'(' => depth = depth.saturating_add(1),
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        break;
                    }
                }
                b'{' => {
                    // Literal marker {n}: digits only, close
                    // brace within a bounded window (round 36:
                    // an unbounded find('}') could pair with a
                    // brace in a later response).
                    let window_end = (i + 14).min(bytes.len());
                    if let Some(close) = text.get(i..window_end).unwrap_or("").find('}') {
                        let digits = text.get(i.saturating_add(1)..i.saturating_add(close)).unwrap_or("");
                        if !digits.is_empty()
                            && digits.bytes().all(|b| b.is_ascii_digit())
                        {
                            if let Ok(n) = digits.parse::<usize>() {
                                // Literal starts after the CRLF.
                                let mut lit_start = i + close + 1;
                                if text.get(lit_start..).unwrap_or("").starts_with("
") {
                                    lit_start += 2;
                                } else if text.get(lit_start..).unwrap_or("").starts_with('\n') {
                                    lit_start += 1;
                                }
                                // Round 36: a declared literal
                                // running past the data (or past
                                // the sync cap) is a truncated /
                                // oversize response: stop, do
                                // not push a partial header whose
                                // fields were scanned from a
                                // jumped-over span.
                                if n > SYNC_MAX_BYTES
                                    || lit_start.saturating_add(n) > bytes.len()
                                {
                                    truncated = true;
                                    break;
                                }
                                literal = Some((lit_start, n));
                                i = lit_start + n;
                                continue;
                            }
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }
        if truncated {
            break;
        }
        let resp_end = i.min(text.len());
        // Round 36: UID/FLAGS/RFC822.SIZE are searched only
        // outside the header literal. Searching the whole
        // response let a crafted Subject (e.g. "UID 999")
        // spoof the fields of its own message.
        let masked: String = match literal {
            Some((lit_start, lit_len)) if lit_start >= start && lit_start <= resp_end => {
                let mut m = String::with_capacity(resp_end - start);
                m.push_str(text.get(start..lit_start).unwrap_or(""));
                for _ in 0..lit_len.min(resp_end - lit_start) {
                    m.push(' ');
                }
                let after = lit_start.saturating_add(lit_len).min(resp_end);
                m.push_str(text.get(after..resp_end).unwrap_or(""));
                m
            }
            _ => text.get(start..resp_end).unwrap_or("").to_string(),
        };
        let resp = masked.as_str();
        let field_u32 = |key: &str| -> u32 {
            resp.find(key)
                .and_then(|p| {
                    resp[p + key.len()..]
                        .trim_start()
                        .split(|c: char| !c.is_ascii_digit())
                        .next()
                        .and_then(|d| d.parse().ok())
                })
                .unwrap_or(0)
        };
        let flags = resp
            .find("FLAGS (")
            .and_then(|p| {
                let rest = &resp[p + 7..];
                rest.find(')').map(|e| rest[..e].to_string())
            })
            .unwrap_or_default();
        let (mut from, mut subject, mut date) = (String::new(), String::new(), String::new());
        if let Some((lit_start, lit_len)) = literal {
            let lit = text.get(lit_start..lit_start.saturating_add(lit_len).min(text.len())).unwrap_or("");
            for line in ical_lines(lit) {
                if let Some((name, value)) = line.split_once(':') {
                    // First occurrence wins: a duplicated
                    // header later in the literal must not
                    // overwrite the real one.
                    match name.trim().to_ascii_lowercase().as_str() {
                        "from" if from.is_empty() => from = value.trim().to_string(),
                        "subject" if subject.is_empty() => {
                            subject = value.trim().to_string()
                        }
                        "date" if date.is_empty() => date = value.trim().to_string(),
                        _ => {}
                    }
                }
            }
        }
        let uid = field_u32("UID ");
        if uid != 0 {
            out.push(MailHeader {
                uid,
                flags,
                size: field_u32("RFC822.SIZE "),
                from,
                subject,
                date,
            });
        }
        pos = i.saturating_add(1).min(text.len());
        if pos >= text.len() {
            break;
        }
    }
    out
}

/// Merge fetched headers into the local mailbox index.
/// Keyed by UID within one UIDVALIDITY (caller checks: a
/// changed UIDVALIDITY invalidates the whole local index —
/// RFC 3501 — and the caller must resync from empty).
/// Flags are server truth and overwrite; messages absent
/// from a full fetch are NOT deleted here (a partial fetch
/// must never look like an expunge).
pub fn merge_mail_headers(local: &mut Vec<MailHeader>, fetched: Vec<MailHeader>) -> (usize, usize) {
    let (mut added, mut updated) = (0usize, 0usize);
    for m in fetched {
        match local.iter_mut().find(|e| e.uid == m.uid) {
            Some(slot) => {
                if *slot != m {
                    *slot = m;
                    updated = updated.saturating_add(1);
                }
            }
            None => {
                if local.len() < SYNC_MAX_ITEMS {
                    local.push(m);
                    added = added.saturating_add(1);
                }
            }
        }
    }
    local.sort_by_key(|m| m.uid);
    (added, updated)
}

pub fn mail_index_serialise(uidvalidity: u32, mail: &[MailHeader]) -> String {
    let mut out = format!("# LenaOS IMAP local index v1 uidvalidity={}\n", uidvalidity);
    for m in mail {
        out.push_str(&format!(
            "{}|{}|{}|{}|{}|{}\n",
            m.uid,
            escape_index_field(&m.flags),
            m.size,
            escape_index_field(&m.date),
            escape_index_field(&m.from),
            escape_index_field(&m.subject)
        ));
    }
    out
}

pub fn mail_index_parse(text: &str) -> (u32, Vec<MailHeader>) {
    let mut uidvalidity = 0u32;
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# LenaOS IMAP local index v1 uidvalidity=") {
            uidvalidity = rest.trim().parse().unwrap_or(0);
            continue;
        }
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let p = split_escaped(line, 6);
        if p.len() == 6 {
            if let Ok(uid) = p[0].parse::<u32>() {
                if uid == 0 {
                    continue;
                }
                out.push(MailHeader {
                    uid,
                    flags: p[1].clone(),
                    size: p[2].parse().unwrap_or(0),
                    date: p[3].clone(),
                    from: p[4].clone(),
                    subject: p[5].clone(),
                });
            }
        }
        if out.len() >= SYNC_MAX_ITEMS {
            break;
        }
    }
    (uidvalidity, out)
}

// =====================================================================
// 4. Offline maps (OSM raster tile pack)
// =====================================================================

/// Truncating f32 -> i64 from the IEEE bits (pcm /
/// piper trunc_i64 pattern): a float -> int cast is
/// an exact-conversion goal in the model, false for
/// fractional values (attempt-3 cast-x counterexample:
/// whole = false), so `x as i64` cannot be proved
/// however tight the guard. Bit-identical to
/// `x as i64` on the finite guarded ranges below
/// (|value| <= 2097152); NaN/inf patterns saturate in
/// magnitude, unreachable after the alias guards.
fn trunc_i64(x: f32) -> i64 {
    let bits = x.to_bits();
    let exp = ((bits >> 23) & 0xff) as i64 - 127;
    let mant = ((bits & 0x007f_ffff) | 0x0080_0000) as u64;
    let mag = if exp < 0 {
        0
    } else if exp >= 63 {
        i64::MAX as u64
    } else if exp >= 23 {
        mant.wrapping_shl((exp - 23) as u32)
    } else {
        mant >> (23 - exp) as u32
    };
    // mag < 2^63 above, so the mask is a no-op;
    // it states the i64 range for the cast.
    let mag = mag & 0x7fff_ffff_ffff_ffff;
    if bits & 0x8000_0000 != 0 {
        (mag as i64).wrapping_neg()
    } else {
        mag as i64
    }
}

/// Slippy-map tile for a coordinate (OSM wiki formula).
/// Latitude is clamped to the Web-Mercator limit; zoom
/// 0..=19. Returns (x, y) tile indices.
pub fn tile_for(lat_deg: f32, lon_deg: f32, zoom: u8) -> (u32, u32) {
    let z = zoom.min(19);
    let n_tiles = 1u32 << z;
    let n = n_tiles as f32;
    // Round 36: NaN/inf coordinates clamp to 0 degrees
    // rather than flowing through clamp/cast as tile (0, y)
    // by accident of float-to-int conversion.
    // Attempt 3: manual guards, not clamp() (opaque
    // ensures; pcm precedent), and stepwise guarded
    // lets reusing the target name, so each NotNan/
    // cast goal sees one operation (attempt-2 grind
    // hit case-split depth / abstracted 2^z terms).
    let lon = if !lon_deg.is_finite() {
        0.0
    } else if lon_deg < -180.0 {
        -180.0
    } else if lon_deg > 179.99999 {
        179.99999
    } else {
        lon_deg
    };
    let lat = if !lat_deg.is_finite() {
        0.0
    } else if lat_deg < -85.05112878 {
        -85.05112878
    } else if lat_deg > 85.05112878 {
        85.05112878
    } else {
        lat_deg
    };
    let x = lon + 180.0;
    let x = x / 360.0;
    // Attempt 4: operand bounds restated on fresh
    // aliases with negated guards (piper attempt-5
    // shape) so the mul-x answer can grind only
    // those facts; full-context grind hit its step
    // limit. Identity: x in [0, 1], n in [1, 524288]
    // (zoom <= 19) here, so the returns are dead.
    let x_g = x;
    if !(x_g > -1.0 && x_g <= 1.0) {
        return (0, 0);
    }
    let n_g = n;
    if !(n_g >= 1.0 && n_g <= 524288.0) {
        return (0, 0);
    }
    let x = x_g * n_g;
    let x = trunc_i64(x);
    // y = (1 - ln(tan(lat) + sec(lat)) / pi) / 2 * n
    // Attempt 2: host math results are sanitised to
    // finite bounded values before use (a NaN/inf or
    // zero cos from the host edge must not flow into
    // the casts); identity on true sin/cos/ln values
    // for clamped latitudes.
    let lat_rad = lat * core::f32::consts::PI;
    let lat_rad = lat_rad / 180.0;
    let (sin, cos) = crate::ai::math::sin_cos_f32(lat_rad);
    let sin = if sin.is_finite() && sin >= -1.0 && sin <= 1.0 {
        sin
    } else {
        0.0
    };
    // True cos for |lat| <= 85.05112878 is in
    // [0.086, 1]; guarding away from zero (attempt 2
    // only excluded exactly 0) keeps tan/sec finite,
    // so tan + sec cannot be inf + -inf (the one
    // remaining tile_for goal, not_nan_add-lnv).
    let cos = if cos.is_finite() && cos >= 0.08 && cos <= 1.0 {
        cos
    } else {
        1.0
    };
    let tan = sin / cos;
    let sec = 1.0 / cos;
    // Attempt 4 alias guards (see x_g): tan in
    // [-12.5, 12.5], sec in [1, 12.5] for sin in
    // [-1, 1], cos in [0.08, 1]; returns are dead.
    let tan_g = tan;
    if !(tan_g >= -13.0 && tan_g <= 13.0) {
        return (0, 0);
    }
    let sec_g = sec;
    if !(sec_g > -1.0 && sec_g <= 13.0) {
        return (0, 0);
    }
    let ln_arg = tan_g + sec_g;
    let ln_arg = if ln_arg.is_finite() && ln_arg >= 0.001 && ln_arg <= 100.0 {
        ln_arg
    } else {
        1.0
    };
    let lnv = crate::ai::math::ln_f32(ln_arg);
    let lnv = if lnv.is_finite() && lnv >= -20.0 && lnv <= 20.0 {
        lnv
    } else {
        0.0
    };
    let y = lnv / core::f32::consts::PI;
    let y = 1.0 - y;
    let y = y / 2.0;
    // Attempt 4 alias guards: y in [-2.69, 3.69]
    // for lnv in [-20, 20]; returns are dead.
    let y_g = y;
    if !(y_g >= -4.0 && y_g <= 4.0) {
        return (0, 0);
    }
    let ny_g = n;
    if !(ny_g >= 1.0 && ny_g <= 524288.0) {
        return (0, 0);
    }
    let y = y_g * ny_g;
    let y = trunc_i64(y);
    let max = n_tiles.saturating_sub(1) as i64;
    (
        x.clamp(0, max).clamp(0, 524287) as u32,
        y.clamp(0, max).clamp(0, 524287) as u32,
    )
}

/// atan(v) via the half-angle identity
/// atan(v) = 2*atan(v / (1 + sqrt(1+v^2))) applied
/// three times, then Taylor around 0 (|v| now
/// small). Attempt 3: extracted from the
/// tile_nw_corner closure and unrolled (the loop
/// invariant was top, so v/scale were abstract at
/// each step and every NotNan goal hit grind
/// depth); stepwise guarded lets, manual guards,
/// literal scale 8. Identity on true values:
/// each half-angle step lands in (-1, 1).
fn atan_approx(v: f32) -> f32 {
    let v = if v.is_finite() && v >= -1000000.0 && v <= 1000000.0 {
        v
    } else {
        0.0
    };
    let s = v * v;
    let s = 1.0 + s;
    let s = crate::ai::math::sqrt_f32(s);
    let s = if s.is_finite() && s >= 1.0 && s <= 1000000.0 {
        s
    } else {
        1.0
    };
    let s = 1.0 + s;
    // Attempt 4 alias guards (piper shape): v in
    // [-1000000, 1000000], s = 1 + guarded sqrt in
    // [2, 1000001]; the return is dead.
    let v1_g = v;
    if !(v1_g >= -1000000.0 && v1_g <= 1000000.0) {
        return 0.0;
    }
    let s1_g = s;
    if !(s1_g >= 1.0 && s1_g <= 1000001.0) {
        return 0.0;
    }
    let v = v1_g / s1_g;
    let v = if v.is_finite() && v >= -1.0 && v <= 1.0 {
        v
    } else {
        0.0
    };
    let s = v * v;
    let s = 1.0 + s;
    let s = crate::ai::math::sqrt_f32(s);
    let s = if s.is_finite() && s >= 1.0 && s <= 1000000.0 {
        s
    } else {
        1.0
    };
    let s = 1.0 + s;
    // Attempt 4 alias guards: v in [-1, 1] after
    // the previous half-angle step, s in
    // [2, 1000001]; the return is dead.
    let v2_g = v;
    if !(v2_g >= -1.0 && v2_g <= 1.0) {
        return 0.0;
    }
    let s2_g = s;
    if !(s2_g >= 1.0 && s2_g <= 1000001.0) {
        return 0.0;
    }
    let v = v2_g / s2_g;
    let v = if v.is_finite() && v >= -1.0 && v <= 1.0 {
        v
    } else {
        0.0
    };
    let s = v * v;
    let s = 1.0 + s;
    let s = crate::ai::math::sqrt_f32(s);
    let s = if s.is_finite() && s >= 1.0 && s <= 1000000.0 {
        s
    } else {
        1.0
    };
    let s = 1.0 + s;
    // Attempt 4 alias guards: v in [-1, 1] after
    // the previous half-angle step, s in
    // [2, 1000001]; the return is dead.
    let v3_g = v;
    if !(v3_g >= -1.0 && v3_g <= 1.0) {
        return 0.0;
    }
    let s3_g = s;
    if !(s3_g >= 1.0 && s3_g <= 1000001.0) {
        return 0.0;
    }
    let v = v3_g / s3_g;
    let v = if v.is_finite() && v >= -1.0 && v <= 1.0 {
        v
    } else {
        0.0
    };
    let result = v * v;
    let result = result * v;
    let result = result / 3.0;
    let result = v - result;
    let fifth = v * v;
    let fifth = fifth * v;
    let fifth = fifth * v;
    let fifth = fifth * v;
    let fifth = fifth / 5.0;
    // Attempt 4 alias guards: result = v - v^3/3 in
    // [-1.34, 1.34], fifth = v^5/5 in [-0.2, 0.2]
    // for v in [-1, 1]; returns are dead.
    let result_g = result;
    if !(result_g >= -2.0 && result_g <= 2.0) {
        return 0.0;
    }
    let fifth_g = fifth;
    if !(fifth_g >= -1.0 && fifth_g <= 1.0) {
        return 0.0;
    }
    let result = result_g + fifth_g;
    let result2_g = result;
    if !(result2_g >= -2.0 && result2_g <= 2.0) {
        return 0.0;
    }
    let result = 8.0 * result2_g;
    if result.is_finite() && result >= -2.0 && result <= 2.0 {
        result
    } else {
        0.0
    }
}

/// North-west corner coordinate of a tile (inverse, for
/// viewport labelling). Uses atan via the identity
/// atan(sinh(t)) computed with exp/ln from ai::math.
pub fn tile_nw_corner(x: u32, y: u32, zoom: u8) -> (f32, f32) {
    let n_tiles = 1u32 << zoom.min(19);
    let n = n_tiles as f32;
    // Round 36: out-of-range tile indices clamp to the
    // edge tile instead of labelling a corner off the map.
    let x = x.min(n_tiles.saturating_sub(1));
    let y = y.min(n_tiles.saturating_sub(1));
    let lon = x as f32;
    // Attempt 4 alias guards (piper shape), one
    // stepwise op at a time: lon = clamped x in
    // [0, 524287], n in [1, 524288], then lon/n in
    // [0, 1], then *360 in [0, 360]; returns dead.
    let lon_g = lon;
    if !(lon_g > -1.0 && lon_g <= 524288.0) {
        return (0.0, 0.0);
    }
    let nlon_g = n;
    if !(nlon_g >= 1.0 && nlon_g <= 524288.0) {
        return (0.0, 0.0);
    }
    let lon = lon_g / nlon_g;
    let lon2_g = lon;
    if !(lon2_g > -1.0 && lon2_g <= 1.0) {
        return (0.0, 0.0);
    }
    let lon = lon2_g * 360.0;
    let lon3_g = lon;
    if !(lon3_g > -1.0 && lon3_g <= 360.0) {
        return (0.0, 0.0);
    }
    let lon = lon3_g - 180.0;
    // Attempt 6 alias guard: clamped y in
    // [0, 524287], restated on a fresh alias so
    // the cast-t answer can grind only that fact;
    // full-context grind (with all the lon facts
    // in reach) hit its step limit, the sole
    // attempt-5 error. Return is dead.
    let y_g = y;
    if !(y_g <= 524287) {
        return (0.0, 0.0);
    }
    let t = y_g as f32;
    let t = 2.0 * t;
    // Attempt 4 alias guards: t = 2*clamped y in
    // [0, 1048574], n in [1, 524288], t/n in [0, 2],
    // 1 - t/n in [-1, 1]; returns are dead.
    let t_g = t;
    if !(t_g > -1.0 && t_g <= 1048576.0) {
        return (0.0, 0.0);
    }
    let nt_g = n;
    if !(nt_g >= 1.0 && nt_g <= 524288.0) {
        return (0.0, 0.0);
    }
    let t = t_g / nt_g;
    let t2_g = t;
    if !(t2_g > -1.0 && t2_g <= 2.0) {
        return (0.0, 0.0);
    }
    let t = 1.0 - t2_g;
    let t3_g = t;
    if !(t3_g >= -1.0 && t3_g <= 1.0) {
        return (0.0, 0.0);
    }
    let t = core::f32::consts::PI * t3_g;
    // sinh(t) = (e^t - e^-t)/2 ; lat = atan(sinh(t))
    // Attempt 2: sanitise host exp/sqrt results to
    // finite bounded values (identity on true values
    // for in-grid tiles, |t| <= pi).
    let e = crate::ai::math::exp_f32(t);
    let e = if e.is_finite() && e >= 0.000001 && e <= 1000000.0 {
        e
    } else {
        1.0
    };
    let sinh = 1.0 / e;
    let sinh = e - sinh;
    let sinh = sinh / 2.0;
    let lat = atan_approx(sinh);
    // Attempt 4 alias guards: atan_approx returns
    // in [-2, 2] (its own final guard; no ensures
    // clause states it for this caller, so the
    // mul/div goals were abstractly open), then
    // lat*180 in [-360, 360]; returns are dead.
    let lat_g = lat;
    if !(lat_g >= -2.0 && lat_g <= 2.0) {
        return (0.0, 0.0);
    }
    let lat = lat_g * 180.0;
    let lat2_g = lat;
    if !(lat2_g >= -360.0 && lat2_g <= 360.0) {
        return (0.0, 0.0);
    }
    let lat = lat2_g / core::f32::consts::PI;
    (lat, lon)
}

/// `LENAMAP1` tile pack (built by scripts/osm-pack.py):
///   magic 8 bytes "LENAMAP1"
///   attribution_len u16 LE, attribution bytes (OSM credit,
///     required by the ODbL / tile usage policy — a pack
///     without it is refused)
///   count u32 LE
///   index[count]: zoom u8, x u32 LE, y u32 LE,
///     offset u64 LE, len u32 LE, sha256[32]
///   tile bytes (PNG) at the indexed offsets
/// Lookup verifies the tile hash before returning it, so a
/// corrupt pack fails closed per-tile.
pub struct MapPack {
    pub attribution: String,
    entries: Vec<(u8, u32, u32, u64, u32, [u8; 32])>,
    data: Vec<u8>,
}

pub fn map_pack_parse(data: Vec<u8>) -> Result<MapPack, String> {
    if data.len() < 8 + 2 + 4 || &data[..8] != b"LENAMAP1" {
        return Err("not a LENAMAP1 pack".to_string());
    }
    let attr_len = u16::from_le_bytes([data[8], data[9]]) as usize;
    if attr_len == 0 || attr_len > 512 || 10 + attr_len + 4 > data.len() {
        return Err("map pack attribution missing/implausible (OSM credit is required)".to_string());
    }
    // Round 36: attribution must be real UTF-8 text, not
    // lossy-replaced bytes (the credit is printed to the
    // user as the licence notice).
    let attribution = match core::str::from_utf8(&data[10..10 + attr_len]) {
        Ok(s) if !s.trim().is_empty() && !s.chars().any(|c| c.is_control()) => {
            s.to_string()
        }
        _ => {
            return Err(
                "map pack attribution missing/implausible (OSM credit is required)"
                    .to_string(),
            )
        }
    };
    let mut pos = 10 + attr_len;
    let count = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    if count == 0 || count > 200_000 {
        return Err("map pack tile count implausible".to_string());
    }
    // Tile bytes must start after header + index; an offset
    // into the header/index would let index bytes pose as a
    // tile (round 36).
    let index_end = pos.saturating_add(count.saturating_mul(53));
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if pos.saturating_add(53) > data.len() {
            return Err("map pack index truncated".to_string());
        }
        let zoom = data[pos];
        let x = u32::from_le_bytes(data[pos + 1..pos + 5].try_into().unwrap());
        let y = u32::from_le_bytes(data[pos + 5..pos + 9].try_into().unwrap());
        let offset = u64::from_le_bytes(data[pos + 9..pos + 17].try_into().unwrap());
        let len = u32::from_le_bytes(data[pos + 17..pos + 21].try_into().unwrap());
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&data[pos + 21..pos + 53]);
        // Round 36: x/y must lie inside the zoom grid
        // (x,y < 2^zoom), the tile must be non-empty, and
        // its bytes must not overlap header/index.
        let grid = 1u64 << zoom.min(19);
        if zoom > 19
            || x as u64 >= grid
            || y as u64 >= grid
            || len == 0
            || offset < index_end as u64
            || offset.checked_add(len as u64).map_or(true, |end| end > data.len() as u64)
        {
            return Err("map pack entry out of bounds".to_string());
        }
        entries.push((zoom, x, y, offset, len, sha));
        pos += 53;
    }
    entries.sort_by_key(|e| (e.0, e.1, e.2));
    // Round 36: duplicate (zoom,x,y) entries made lookup
    // pick an arbitrary one of the two tiles.
    for w in entries.windows(2) {
        if let (Some(a), Some(b)) = (w.first(), w.get(1)) {
        if (a.0, a.1, a.2) == (b.0, b.1, b.2) {
            return Err("map pack duplicate tile entry".to_string());
        }
        }
    }
    Ok(MapPack { attribution, entries, data })
}

impl MapPack {
    pub fn tile_count(&self) -> usize {
        self.entries.len()
    }
    pub fn zoom_range(&self) -> Option<(u8, u8)> {
        let lo = self.entries.iter().map(|e| e.0).min()?;
        let hi = self.entries.iter().map(|e| e.0).max()?;
        Some((lo, hi))
    }
    /// Verified tile bytes, or None (absent or hash mismatch).
    pub fn tile(&self, zoom: u8, x: u32, y: u32) -> Option<&[u8]> {
        let idx = self
            .entries
            .binary_search_by_key(&(zoom, x, y), |e| (e.0, e.1, e.2))
            .ok()?;
        let (_, _, _, offset, len, sha) = &self.entries[idx];
        let bytes = self.data.get((*offset as usize)..(*offset as usize).saturating_add(*len as usize))?;
        if crate::crypto::sha256::hash(bytes) != *sha {
            println!("[maps] tile {}/{}/{} hash mismatch — refused", zoom, x, y);
            return None;
        }
        Some(bytes)
    }
}

/// PNG IHDR dimensions, for validating a tile is really a
/// 256x256 (or 512 retina) PNG before it reaches the image
/// decoder.
pub fn png_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 24 || &data[..8] != b"\x89PNG\r\n\x1a\n" || &data[12..16] != b"IHDR" {
        return None;
    }
    // Round 36: IHDR chunk length is exactly 13 and a tile
    // dimension of 0 (or an absurd one) is not a tile.
    if u32::from_be_bytes(data[8..12].try_into().unwrap()) != 13 {
        return None;
    }
    let w = u32::from_be_bytes(data[16..20].try_into().unwrap());
    let h = u32::from_be_bytes(data[20..24].try_into().unwrap());
    if w == 0 || h == 0 || w > 8192 || h > 8192 {
        return None;
    }
    Some((w, h))
}

// =====================================================================
// 6. Encrypted backup / restore (LENABAK1)
// =====================================================================

/// Plaintext archive (inside the AEAD chunks):
///   count u32 LE; per file: path_len u16, path, size u64,
///   sha256[32], data.
/// Encrypted container:
///   magic "LENABAK1", salt[16], iterations u32 LE,
///   plain_len u64 LE, verifier: 24-byte XChaCha nonce is
///   derived (chunk u64::MAX), ciphertext+tag of a known
///   string; then 64 KiB chunks, each ciphertext+16 tag,
///   nonce = chunk index, AAD = header hash || index ||
///   final-flag. Truncation, reordering and bit-flips all
///   fail authentication; restore verifies every file hash
///   before writing anything.
pub const BACKUP_MAX_TOTAL: u64 = 64 * 1024 * 1024;
pub const BACKUP_MAX_FILES: usize = 1024;
const BACKUP_CHUNK: usize = 64 * 1024;
const BACKUP_MAGIC: &[u8; 8] = b"LENABAK1";
const BACKUP_VERIFIER: &[u8] = b"lenaos-backup-verifier-v1";

/// Paths a backup may contain / a restore may write. User
/// data and settings yes; trust roots, credentials, kernel
/// and the vault image itself no — restoring those from an
/// archive would be a privilege-escalation path, and the
/// vault is already encrypted at rest.
pub fn backup_path_allowed(path: &str) -> bool {
    // Category allowlist (platform::backup): settings, schedules,
    // sync, installed apps, app data, user files, synthetic
    // manifest/grants, and secret files (gated by --secrets at
    // create/restore time). Everything else — kernel, boot/EFI,
    // trust roots, users/setup, device key, vault, store catalog,
    // anti-rollback state — is refused.
    if !path.starts_with('/') || path.len() > 96 || path.contains("..") || path.contains('\\') {
        return false;
    }
    if super::backup::category_of(path).is_none() {
        return false;
    }
    // 8.3 components, same rule as OTA paths.
    path.get(1..).unwrap_or("").split('/').all(|comp| {
        let (name, ext) = match comp.split_once('.') {
            Some((n, e)) => (n, Some(e)),
            None => (comp, None),
        };
        !name.is_empty()
            && name.len() <= 8
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && ext.map_or(true, |e| {
                !e.is_empty()
                    && e.len() <= 3
                    && e.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            })
    })
}

fn backup_nonce(index: u64) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[..8].copy_from_slice(&index.to_le_bytes());
    nonce[8..16].copy_from_slice(b"lenabak1");
    nonce
}

pub fn backup_create(passphrase: &str, files: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    // Round 36: the minimum is 8 characters, as the message
    // always said — byte length let 3 multibyte characters
    // pass as an 8-"character" passphrase.
    if passphrase.chars().count() < 8 {
        return Err("backup passphrase too short (8+ characters)".to_string());
    }
    if files.is_empty() || files.len() > BACKUP_MAX_FILES {
        return Err("backup file count out of bounds".to_string());
    }
    let total: u64 = files
        .iter()
        .fold(0u64, |acc, (_, d)| acc.saturating_add(d.len() as u64));
    if total > BACKUP_MAX_TOTAL {
        return Err(format!("backup too large ({} bytes, cap {})", total, BACKUP_MAX_TOTAL));
    }
    for (path, _) in files {
        if !backup_path_allowed(path) {
            return Err(format!("path not allowed in backup: {}", path));
        }
    }
    {
        let mut seen: Vec<String> = Vec::new();
        for (path, _) in files {
            let key = path.to_ascii_uppercase();
            if seen.contains(&key) {
                return Err(format!("duplicate path in backup: {}", path));
            }
            seen.push(key);
        }
    }
    // Plaintext archive.
    let mut plain = Vec::new();
    plain.extend_from_slice(&(files.len() as u32).to_le_bytes());
    for (path, data) in files {
        plain.extend_from_slice(&(path.len().min(65535) as u16).to_le_bytes());
        plain.extend_from_slice(path.as_bytes());
        plain.extend_from_slice(&(data.len() as u64).to_le_bytes());
        plain.extend_from_slice(&crate::crypto::sha256::hash(data));
        plain.extend_from_slice(data);
    }
    let mut salt = [0u8; 16];
    crate::crypto::rng::fill_bytes(&mut salt);
    let iterations = super::vault::DEFAULT_ITERATIONS;
    let key = super::vault::pbkdf2_sha256(passphrase.as_bytes(), &salt, iterations);
    let mut out = Vec::new();
    out.extend_from_slice(BACKUP_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&iterations.to_le_bytes());
    out.extend_from_slice(&(plain.len() as u64).to_le_bytes());
    let header_hash = crate::crypto::sha256::hash(&out);
    // Verifier.
    let mut verifier = BACKUP_VERIFIER.to_vec();
    let tag = super::vault::xchacha_encrypt(&key, &backup_nonce(u64::MAX), &header_hash, &mut verifier);
    out.extend_from_slice(&verifier);
    out.extend_from_slice(&tag);
    // Chunks.
    let chunks = plain.len().div_ceil(BACKUP_CHUNK).max(1);
    for i in 0..chunks {
        let start = i * BACKUP_CHUNK;
        let end = (start + BACKUP_CHUNK).min(plain.len());
        let mut chunk = plain[start..end].to_vec();
        let mut aad = Vec::with_capacity(32 + 8 + 1);
        aad.extend_from_slice(&header_hash);
        aad.extend_from_slice(&(i as u64).to_le_bytes());
        aad.push(if i + 1 == chunks { 1 } else { 0 });
        let tag = super::vault::xchacha_encrypt(&key, &backup_nonce(i as u64), &aad, &mut chunk);
        out.extend_from_slice(&chunk);
        out.extend_from_slice(&tag);
    }
    Ok(out)
}

/// Decrypt + verify a backup. Returns the file list only
/// when the passphrase, every chunk tag, the archive
/// structure and every per-file hash check out.
pub fn backup_open(passphrase: &str, data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let header_len = 8 + 16 + 4 + 8;
    if data.len() < header_len + BACKUP_VERIFIER.len() + 16 || &data[..8] != BACKUP_MAGIC {
        return Err("not a LENABAK1 backup".to_string());
    }
    let salt: [u8; 16] = data[8..24].try_into().unwrap();
    let iterations = u32::from_le_bytes(data[24..28].try_into().unwrap());
    // Round 36: a floor as well as a ceiling — a crafted
    // archive with iterations=1 would make the passphrase
    // cheap to brute-force offline. Backups this code
    // writes use DEFAULT_ITERATIONS (20,000).
    if iterations < 10_000 || iterations > 2_000_000 {
        return Err("backup KDF iterations implausible".to_string());
    }
    let plain_len = u64::from_le_bytes(data[28..36].try_into().unwrap());
    if plain_len < 4 || plain_len > BACKUP_MAX_TOTAL + 1024 * 1024 {
        return Err("backup plaintext length implausible".to_string());
    }
    // Exact container length, checked before the KDF runs:
    // header + verifier + chunks(plain + tag each). A
    // truncated or padded file refuses here, not after
    // PBKDF2 has burned the time (round 36).
    {
        let chunks = plain_len.div_ceil(BACKUP_CHUNK as u64).max(1);
        let expected = (header_len + BACKUP_VERIFIER.len() + 16) as u64
            + plain_len
            + chunks * 16;
        if data.len() as u64 != expected {
            return Err("backup length does not match header (truncated or padded)".to_string());
        }
    }
    let key = super::vault::pbkdf2_sha256(passphrase.as_bytes(), &salt, iterations);
    let header_hash = crate::crypto::sha256::hash(&data[..header_len]);
    let mut verifier = data[header_len..header_len + BACKUP_VERIFIER.len()].to_vec();
    let vtag: [u8; 16] = data[header_len + BACKUP_VERIFIER.len()..header_len + BACKUP_VERIFIER.len() + 16]
        .try_into()
        .unwrap();
    if !super::vault::xchacha_decrypt(&key, &backup_nonce(u64::MAX), &header_hash, &mut verifier, &vtag)
        || verifier != BACKUP_VERIFIER
    {
        return Err("wrong backup passphrase (verifier mismatch)".to_string());
    }
    let mut pos = header_len + BACKUP_VERIFIER.len() + 16;
    let chunks = (plain_len as usize).div_ceil(BACKUP_CHUNK).max(1);
    let mut plain = Vec::with_capacity(plain_len as usize);
    for i in 0..chunks {
        let want = ((plain_len as usize) - i * BACKUP_CHUNK).min(BACKUP_CHUNK);
        if pos.saturating_add(want).saturating_add(16) > data.len() {
            return Err("backup truncated".to_string());
        }
        let mut chunk = data[pos..pos + want].to_vec();
        let tag: [u8; 16] = data[pos + want..pos + want + 16].try_into().unwrap();
        let mut aad = Vec::with_capacity(41);
        aad.extend_from_slice(&header_hash);
        aad.extend_from_slice(&(i as u64).to_le_bytes());
        aad.push(if i + 1 == chunks { 1 } else { 0 });
        if !super::vault::xchacha_decrypt(&key, &backup_nonce(i as u64), &aad, &mut chunk, &tag) {
            return Err(format!("backup chunk {} authentication failed (tampered?)", i));
        }
        plain.extend_from_slice(&chunk);
        pos = pos.saturating_add(want).saturating_add(16);
    }
    if pos != data.len() {
        return Err("backup has trailing bytes".to_string());
    }
    // Parse + verify the archive.
    if plain.len() < 4 {
        return Err("backup archive empty".to_string());
    }
    let count = u32::from_le_bytes(plain[..4].try_into().unwrap()) as usize;
    if count == 0 || count > BACKUP_MAX_FILES {
        return Err("backup file count implausible".to_string());
    }
    let mut p = 4usize;
    let mut files = Vec::with_capacity(count);
    for _ in 0..count {
        if p.saturating_add(2) > plain.len() {
            return Err("backup archive truncated (path)".to_string());
        }
        let path_len = u16::from_le_bytes(plain[p..p + 2].try_into().unwrap()) as usize;
        p += 2;
        if p + path_len + 8 + 32 > plain.len() {
            return Err("backup archive truncated (entry)".to_string());
        }
        // Round 36: strict UTF-8 (lossy replacement could
        // make two distinct archive paths collide onto one
        // restore target) and a size checked in u64 before
        // any usize cast truncates it on a 32-bit target.
        let path = match core::str::from_utf8(&plain[p..p + path_len]) {
            Ok(s) => s.to_string(),
            Err(_) => return Err("backup archive path not UTF-8".to_string()),
        };
        p += path_len;
        let size_u64 = u64::from_le_bytes(plain[p..p + 8].try_into().unwrap());
        if size_u64 > (plain.len() - p) as u64 {
            return Err("backup archive truncated (data)".to_string());
        }
        let size = size_u64 as usize;
        p += 8;
        let sha: [u8; 32] = plain[p..p + 32].try_into().unwrap();
        p += 32;
        if p + size > plain.len() {
            return Err("backup archive truncated (data)".to_string());
        }
        let body = plain[p..p + size].to_vec();
        p += size;
        if crate::crypto::sha256::hash(&body) != sha {
            return Err(format!("backup file {} hash mismatch", path));
        }
        if !backup_path_allowed(&path) {
            return Err(format!("backup contains disallowed path {}", path));
        }
        files.push((path, body));
    }
    if p != plain.len() {
        return Err("backup archive has trailing bytes".to_string());
    }
    {
        let mut seen: Vec<String> = Vec::new();
        for (path, _) in &files {
            let key = path.to_ascii_uppercase();
            if seen.contains(&key) {
                return Err(format!("backup contains duplicate path {}", path));
            }
            seen.push(key);
        }
    }
    Ok(files)
}

// =====================================================================
// 7. USB webcam (UVC) pure logic
// =====================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UvcFrameDesc {
    pub format_index: u8,
    pub frame_index: u8,
    pub width: u16,
    pub height: u16,
    pub max_frame_bytes: u32,
    pub default_interval_100ns: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UvcFormats {
    /// MJPEG frames only — the format LenaOS can decode with
    /// its in-tree JPEG decoder. Uncompressed (YUY2) and
    /// frame-based (H.264) formats are counted, not claimed.
    pub mjpeg: Vec<UvcFrameDesc>,
    pub other_formats: u32,
}

/// Parse the class-specific VideoStreaming descriptors out
/// of a full configuration descriptor blob. Interface
/// context is tracked so VS descriptors (subtypes under
/// class 0x0E subclass 0x02) are not confused with VC ones.
pub fn parse_uvc_descriptors(config: &[u8]) -> UvcFormats {
    let mut out = UvcFormats::default();
    let mut in_vs = false;
    let mut cur_format: Option<u8> = None; // MJPEG format index
    let mut offset = 0usize;
    while offset.saturating_add(2) <= config.len() {
        let len = config[offset] as usize;
        let dtype = config[offset + 1];
        if len < 2 || offset + len > config.len() {
            break;
        }
        let d = &config[offset..offset + len];
        match dtype {
            0x04 if len >= 9 => {
                // Interface: class 0x0E, subclass 0x02 = VS.
                in_vs = d[5] == 0x0E && d[6] == 0x02;
                if !in_vs {
                    cur_format = None;
                }
            }
            0x24 if in_vs && len >= 3 => {
                match d[2] {
                    // VS_FORMAT_MJPEG: bFormatIndex at [3].
                    0x06 if len >= 11 => {
                        cur_format = Some(d[3]);
                    }
                    // VS_FRAME_MJPEG: index[3], caps[4],
                    // wWidth[5..7], wHeight[7..9],
                    // dwMinBitRate[9..13], dwMaxBitRate[13..17],
                    // dwMaxVideoFrameBufferSize[17..21],
                    // dwDefaultFrameInterval[21..25].
                    0x07 if len >= 26 => {
                        // Round 36: a 0x0 frame descriptor is
                        // not a usable mode; skip it rather
                        // than offer it to probe/commit.
                        let w = u16::from_le_bytes([d[5], d[6]]);
                        let h = u16::from_le_bytes([d[7], d[8]]);
                        if let Some(fmt) = cur_format {
                            if w == 0 || h == 0 {
                                offset = offset.saturating_add(len);
                                continue;
                            }
                            out.mjpeg.push(UvcFrameDesc {
                                format_index: fmt,
                                frame_index: d[3],
                                width: u16::from_le_bytes([d[5], d[6]]),
                                height: u16::from_le_bytes([d[7], d[8]]),
                                max_frame_bytes: u32::from_le_bytes(d[17..21].try_into().unwrap()),
                                default_interval_100ns: u32::from_le_bytes(d[21..25].try_into().unwrap()),
                            });
                        }
                    }
                    // VS_FORMAT_UNCOMPRESSED / FRAME_BASED /
                    // STREAM_BASED / DV / MPEG2TS: present but
                    // not decodable here.
                    0x04 | 0x10 | 0x12 | 0x0C | 0x0A => {
                        cur_format = None;
                        out.other_formats = out.other_formats.saturating_add(1);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        offset = offset.saturating_add(len);
    }
    out
}

/// UVC VideoStreaming probe/commit control structure
/// (UVC 1.1, 26 bytes; 1.5 appends fields we leave zero —
/// devices accept the shorter form for GET, and for SET we
/// echo back exactly what GET_CUR returned, patched).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UvcProbeCommit {
    pub format_index: u8,
    pub frame_index: u8,
    pub frame_interval_100ns: u32,
    pub max_frame_size: u32,
    pub max_payload_transfer_size: u32,
}

impl UvcProbeCommit {
    pub fn to_bytes(&self) -> [u8; 26] {
        let mut b = [0u8; 26];
        // bmHint: bit0 = frame interval fixed.
        b[0] = 1;
        b[2] = self.format_index;
        b[3] = self.frame_index;
        b[4..8].copy_from_slice(&self.frame_interval_100ns.to_le_bytes());
        // wKeyFrameRate, wPFrameRate, wCompQuality,
        // wCompWindowSize, wDelay: zero (device defaults).
        b[18..22].copy_from_slice(&self.max_frame_size.to_le_bytes());
        b[22..26].copy_from_slice(&self.max_payload_transfer_size.to_le_bytes());
        b
    }
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 26 {
            return None;
        }
        Some(Self {
            format_index: b[2],
            frame_index: b[3],
            frame_interval_100ns: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            max_frame_size: u32::from_le_bytes(b[18..22].try_into().unwrap()),
            max_payload_transfer_size: u32::from_le_bytes(b[22..26].try_into().unwrap()),
        })
    }
}

/// Reassembles MJPEG frames from UVC payload packets.
/// Payload header: bHeaderLength, bmHeaderInfo (bit0 FID,
/// bit1 EOF, bit2 PTS present, bit3 SCR present, bit6 ERR,
/// bit7 EOH). A frame completes on EOF or FID toggle;
/// error-flagged payloads poison the current frame (dropped,
/// counted — never handed up as a good image). Completed
/// frames must start/end with JPEG SOI/EOI markers.
pub struct UvcAssembler {
    cur: Vec<u8>,
    cur_fid: Option<bool>,
    poisoned: bool,
    /// Completed frames waiting to be handed up. Round 36:
    /// one feed can complete two frames (FID toggle ends
    /// the previous frame, EOF ends this one); previously
    /// the second was counted done and discarded.
    ready: Vec<Vec<u8>>,
    pub frames_done: u64,
    pub frames_dropped: u64,
    max_frame_bytes: usize,
}

impl UvcAssembler {
    pub fn new(max_frame_bytes: usize) -> Self {
        Self {
            cur: Vec::new(),
            cur_fid: None,
            poisoned: false,
            ready: Vec::new(),
            frames_done: 0,
            frames_dropped: 0,
            max_frame_bytes: max_frame_bytes.clamp(1024, 8 * 1024 * 1024),
        }
    }

    fn finish(&mut self) {
        let frame = core::mem::take(&mut self.cur);
        let poisoned = core::mem::replace(&mut self.poisoned, false);
        if frame.is_empty() && !poisoned {
            return;
        }
        let jpeg_ok = frame.len() >= 4
            && frame[0] == 0xFF
            && frame[1] == 0xD8
            && frame[frame.len() - 2] == 0xFF
            && frame[frame.len() - 1] == 0xD9;
        if poisoned || !jpeg_ok {
            self.frames_dropped = self.frames_dropped.saturating_add(1);
            return;
        }
        self.frames_done = self.frames_done.saturating_add(1);
        // Bounded queue: a pathological stream completing
        // two frames per feed while the caller takes one
        // drops the oldest, counted, never grows unbounded.
        if self.ready.len() >= 4 {
            self.ready.remove(0);
            self.frames_dropped = self.frames_dropped.saturating_add(1);
        }
        self.ready.push(frame);
    }

    /// Take a completed frame queued by an earlier feed
    /// (see `ready`), if any.
    pub fn take_ready(&mut self) -> Option<Vec<u8>> {
        if self.ready.is_empty() {
            None
        } else {
            Some(self.ready.remove(0))
        }
    }

    /// Feed one payload packet; returns a completed frame
    /// (the oldest queued, so a frame completed by the
    /// previous feed is handed up before newer ones).
    /// Feeding an empty packet just drains the queue.
    pub fn feed(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < 2 {
            return self.take_ready();
        }
        let header_len = packet[0] as usize;
        let info = packet[1];
        // Round 36: the header must actually contain the
        // PTS (4 bytes) / SCR (6 bytes) its flags claim;
        // otherwise payload bytes are header bytes and the
        // frame is garbage either way — poison it.
        let want_header = 2
            + if info & 0x04 != 0 { 4 } else { 0 }
            + if info & 0x08 != 0 { 6 } else { 0 };
        if header_len < want_header || header_len > packet.len() {
            self.poisoned = true;
            return self.take_ready();
        }
        let fid = info & 0x01 != 0;
        let eof = info & 0x02 != 0;
        let err = info & 0x40 != 0;
        if let Some(cur_fid) = self.cur_fid {
            if fid != cur_fid && (!self.cur.is_empty() || self.poisoned) {
                // FID toggled: previous frame ended without EOF.
                self.finish();
            }
        }
        self.cur_fid = Some(fid);
        if err {
            self.poisoned = true;
        }
        let payload = &packet[header_len..];
        // Round 36: once poisoned (error flag, bad header,
        // oversize), later payloads of the same frame are
        // discarded, not appended — previously an oversize
        // payload cleared the buffer and the rest of the
        // frame kept appending to the poisoned frame, which
        // could then finish as a truncated "frame" whose
        // only fault was the poison flag.
        if !self.poisoned {
            if self.cur.len() + payload.len() > self.max_frame_bytes {
                self.poisoned = true;
                self.cur.clear();
            } else {
                self.cur.extend_from_slice(payload);
            }
        }
        if eof {
            self.finish();
        }
        self.take_ready()
    }
}

// =====================================================================
// 8. Power / thermal policy
// =====================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThermalState {
    Unknown,
    Normal,
    Warm,
    Hot,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerAdvice {
    pub state: ThermalState,
    /// Suggested inference concurrency cap (the scheduler's
    /// heavy jobs are the main heat source LenaOS controls).
    pub max_inference_jobs: u32,
    /// Suggest deferring non-urgent scheduled jobs.
    pub defer_background: bool,
    pub reason: &'static str,
}

/// Deterministic policy over measured inputs only.
/// `temp_milli_c` is None when the platform exposes no
/// sensor (QEMU qemu64) — advice is then Unknown, never a
/// fabricated "normal". `throttled` is the Pi mailbox
/// get_throttled bitmask (bit0 under-voltage now, bit1
/// freq capped now, bit2 throttled now, bit3 soft temp
/// limit now; bits 16-19 the "has occurred" latches).
/// Thresholds: Pi soft limit is 80C, hard 85C; x86 DTS is
/// read against TjMax by the caller and passed as absolute.
pub fn power_advice(temp_milli_c: Option<i32>, throttled: u32) -> PowerAdvice {
    if throttled & 0x1 != 0 {
        return PowerAdvice {
            state: ThermalState::Critical,
            max_inference_jobs: 0,
            defer_background: true,
            reason: "under-voltage now (Pi throttled bit0): check PSU/cable before load",
        };
    }
    if throttled & 0x4 != 0 {
        return PowerAdvice {
            state: ThermalState::Critical,
            max_inference_jobs: 0,
            defer_background: true,
            reason: "thermal throttling active now (Pi throttled bit2)",
        };
    }
    // Round 36: soft-temp-limit (bit3) and freq-capped
    // (bit1) on their own used to read as Normal. The
    // firmware is already limiting the SoC in both cases;
    // advice must not add load on top. These bits are
    // measured facts, so they apply even with no sensor.
    if throttled & 0x8 != 0 {
        return PowerAdvice {
            state: ThermalState::Hot,
            max_inference_jobs: 0,
            defer_background: true,
            reason: "soft temperature limit active now (Pi throttled bit3)",
        };
    }
    if throttled & 0x2 != 0 {
        return PowerAdvice {
            state: ThermalState::Warm,
            max_inference_jobs: 1,
            defer_background: false,
            reason: "frequency capped now (Pi throttled bit1): one inference job at a time",
        };
    }
    let Some(t) = temp_milli_c else {
        return PowerAdvice {
            state: ThermalState::Unknown,
            max_inference_jobs: 1,
            defer_background: false,
            reason: "no temperature sensor exposed on this platform",
        };
    };
    // Round 36: an implausible reading (below -40C or
    // above 150C) is a broken/absent sensor, not "normal"
    // and not a fabricated emergency either: Unknown.
    if !(-40_000..=150_000).contains(&t) {
        PowerAdvice { state: ThermalState::Unknown, max_inference_jobs: 1, defer_background: false, reason: "temperature reading implausible (sensor fault?)" }
    } else if t >= 85_000 {
        PowerAdvice { state: ThermalState::Critical, max_inference_jobs: 0, defer_background: true, reason: ">=85C: stop heavy work" }
    } else if t >= 80_000 {
        PowerAdvice { state: ThermalState::Hot, max_inference_jobs: 0, defer_background: true, reason: ">=80C (Pi soft limit): defer background inference" }
    } else if t >= 70_000 {
        PowerAdvice { state: ThermalState::Warm, max_inference_jobs: 1, defer_background: false, reason: ">=70C: one inference job at a time" }
    } else {
        PowerAdvice { state: ThermalState::Normal, max_inference_jobs: 2, defer_background: false, reason: "temperature normal" }
    }
}

/// Decode Pi get_throttled bits into words (current +
/// latched), for `power` output.
pub fn throttled_report(bits: u32) -> String {
    // Counted loop (round 36 attempt 2): i < 4 by
    // construction, so both shifts are in range; the
    // enumerate() form left i abstractly unbounded.
    let mut parts = Vec::new();
    for i in 0..4usize {
        let name = match i {
            0 => "under-voltage",
            1 => "freq-capped",
            2 => "throttled",
            _ => "soft-temp-limit",
        };
        if bits & (1u32 << i) != 0 {
            parts.push(format!("{} NOW", name));
        }
        if bits & (1u32 << (16 + i)) != 0 {
            parts.push(format!("{} occurred", name));
        }
    }
    if parts.is_empty() {
        "none".to_string()
    } else {
        parts.join(", ")
    }
}

/// Idle accounting snapshot for `power`: halts since boot
/// is the existing counter; this formats the honest line
/// (no watts are claimed — no platform here measures them).
pub fn idle_report(halts: u64, uptime_ms: u64) -> String {
    format!(
        "idle HLT count {} over {}s uptime (no power draw measurement on this platform)",
        halts,
        uptime_ms / 1000
    )
}

static LAST_THERMAL_STATE: AtomicU32 = AtomicU32::new(0);

/// Record a thermal sample; log only on state change so a
/// periodic caller cannot spam the serial log.
pub fn note_thermal_sample(temp_milli_c: Option<i32>, throttled: u32) -> PowerAdvice {
    let advice = power_advice(temp_milli_c, throttled);
    let code = advice.state as u32 + 1;
    if LAST_THERMAL_STATE.swap(code, Ordering::Relaxed) != code {
        println!(
            "[power] thermal state {:?}: {} (max inference jobs {}, defer background {})",
            advice.state, advice.reason, advice.max_inference_jobs, advice.defer_background
        );
    }
    advice
}

// =====================================================================
// Live sync (CalDAV over HTTP(S), IMAP over implicit TLS)
// =====================================================================

fn host_is_local(host: &str) -> bool {
    // Round 36: strict dotted-quad only. The old
    // filter_map(parse) counted '127.0.0.1.evil' as local
    // (four numeric parts among five), so Basic auth over
    // plain HTTP would have been sent to that hostname;
    // leading-zero octets are refused too (some resolvers
    // read them as octal, so 0177.0.0.1 is not safely
    // loopback-by-spelling). ::1 is loopback; other IPv6
    // forms are not claimed local here.
    if host.eq_ignore_ascii_case("localhost") || host == "::1" {
        return true;
    }
    let mut parts = [0u16; 4];
    let mut n = 0usize;
    for part in host.split('.') {
        if n >= 4
            || part.is_empty()
            || part.len() > 3
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return false;
        }
        match part.parse::<u16>() {
            Ok(v) if v <= 255 => parts[n] = v,
            _ => return false,
        }
        n += 1;
    }
    if n != 4 {
        return false;
    }
    let [a, b, _, _] = parts;
    a == 127 || a == 10 || (a == 192 && b == 168) || (a == 172 && (16..=31).contains(&b))
}

/// One CalDAV sync: REPORT calendar-query against the
/// collection URL, merge into /SYNC/CAL.TXT. Credentials are
/// used for this request only and never persisted. Basic
/// auth over plain HTTP is refused except to a loopback /
/// RFC1918 host (a home server is the local-sync case; the
/// public internet gets TLS or nothing).
pub fn caldav_sync(url: &str, user: &str, pass: &str, start: &str, end: &str) -> Result<String, String> {
    use crate::net::http::{Method, Request, Url};
    let parsed = Url::parse(url).map_err(|_| "bad CalDAV URL".to_string())?;
    if !user.is_empty() && !parsed.is_https() && !host_is_local(&parsed.host) {
        return Err("refusing Basic auth over plain HTTP to a non-local host (use https)".to_string());
    }
    let mut req = Request::get(url).map_err(|_| "bad CalDAV URL".to_string())?;
    req.method = Method::Report;
    req.body = caldav_query_body(start, end).into_bytes();
    req.top_level = false;
    req.no_cookies = true;
    req.header("Depth", "1");
    req.header("Content-Type", "application/xml; charset=utf-8");
    if !user.is_empty() {
        let cred = base64_encode(format!("{}:{}", user, pass).as_bytes());
        req.header("Authorization", &format!("Basic {}", cred));
    }
    let resp = crate::net::http::request(&req)
        .map_err(|e| format!("CalDAV request failed: {:?}", e))?;
    if resp.status != 207 && resp.status != 200 {
        return Err(format!("CalDAV server returned HTTP {}", resp.status));
    }
    if resp.body.len() > SYNC_MAX_BYTES {
        return Err("CalDAV response over size cap".to_string());
    }
    let xml = String::from_utf8_lossy(&resp.body).into_owned();
    let mut fetched = Vec::new();
    for (href, etag, data) in parse_caldav_multistatus(&xml) {
        if !data.is_empty() {
            fetched.extend(parse_icalendar(&data, &href, &etag));
        }
    }
    let mut local = crate::fs::boot_disk::read_file("/SYNC/CAL.TXT")
        .map(|d| cal_index_parse(&String::from_utf8_lossy(&d)))
        .unwrap_or_default();
    let (added, updated, removed) = merge_cal_events(&mut local, fetched);
    let _ = crate::fs::boot_disk::create_dir("/SYNC");
    if !crate::fs::boot_disk::write_file("/SYNC/CAL.TXT", cal_index_serialise(&local).as_bytes()) {
        return Err("could not write /SYNC/CAL.TXT".to_string());
    }
    Ok(format!(
        "caldav sync: {} events local ({} added, {} updated, {} removed) -> /SYNC/CAL.TXT",
        local.len(), added, updated, removed
    ))
}

/// Is there a complete tagged line for `tag` in `text`,
/// scanning line by line and skipping {n} literals?
/// Round 36: substring search let a header literal
/// containing "\r\nA003 OK ..." end the read early (and
/// the OK check then passed on literal content). A tagged
/// line only counts at a line start outside any literal.
fn imap_tagged_line(text: &str, tag: &str) -> Option<bool> {
    // Returns Some(is_ok) for the tagged line, None if the
    // tagged completion has not fully arrived yet.
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let line_end = match text.get(pos..).unwrap_or("").find("\r\n") {
            Some(p) => pos + p,
            None => return None,
        };
        let line = text.get(pos..line_end).unwrap_or("");
        if let Some(rest) = line.strip_prefix(tag) {
            if let Some(status) = rest.strip_prefix(' ') {
                return Some(status == "OK" || status.starts_with("OK "));
            }
        }
        // Literal at end of line: {n} then n raw bytes,
        // which may contain CRLFs and fake tagged lines.
        let mut next = line_end + 2;
        if line.ends_with('}') {
            if let Some(open) = line.rfind('{') {
                let digits = line.get(open.saturating_add(1)..line.len().saturating_sub(1)).unwrap_or("");
                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(n) = digits.parse::<usize>() {
                        next = next.saturating_add(n);
                        if next > bytes.len() {
                            return None;
                        }
                    }
                }
            }
        }
        pos = next;
    }
    None
}

fn imap_read_until(stream: &mut crate::tls::TlsStream, tag: &str, acc: &mut Vec<u8>) -> Result<String, String> {
    // Read until the tagged completion line for `tag`.
    let mut buf = [0u8; 4096];
    loop {
        let text = String::from_utf8_lossy(acc).into_owned();
        if imap_tagged_line(&text, tag).is_some() {
            return Ok(text);
        }
        if acc.len() > SYNC_MAX_BYTES {
            return Err("IMAP response over size cap".to_string());
        }
        match stream.read(&mut buf) {
            Ok(0) => return Err("IMAP connection closed early".to_string()),
            Ok(n) => acc.extend_from_slice(&buf[..n.min(buf.len())]),
            Err(e) => return Err(format!("IMAP read failed: {:?}", e)),
        }
    }
}

/// One IMAP sync over implicit TLS (port 993 style; no
/// plaintext, no STARTTLS): LOGIN, SELECT, UID FETCH of the
/// most recent `count` messages' headers, merge into
/// /SYNC/MAIL.TXT. Bodies are not fetched (header index
/// sync); credentials are never persisted.
pub fn imap_sync(host: &str, port: u16, user: &str, pass: &str, mailbox: &str, count: u32) -> Result<String, String> {
    let ip = crate::net::dns::resolve(host).ok_or_else(|| format!("cannot resolve {}", host))?;
    let mut stream = crate::tls::TlsStream::connect(host, ip, port)
        .map_err(|e| format!("IMAP TLS connect failed: {:?}", e))?;
    let mut acc = Vec::new();
    // Greeting is untagged; read one chunk-worth via a dummy
    // tag that will not match, bounded by first CRLF.
    {
        // Round 36: the greeting may arrive split across
        // reads; keep reading until its CRLF (bounded),
        // instead of judging a single chunk.
        let mut buf = [0u8; 1024];
        loop {
            if String::from_utf8_lossy(&acc).contains("\r\n") {
                break;
            }
            if acc.len() > 8192 {
                return Err("IMAP greeting over size cap".to_string());
            }
            match stream.read(&mut buf) {
                Ok(n) if n > 0 => acc.extend_from_slice(&buf[..n.min(buf.len())]),
                _ => return Err("no IMAP greeting".to_string()),
            }
        }
        if !String::from_utf8_lossy(&acc).starts_with("* OK") {
            return Err("IMAP greeting is not * OK".to_string());
        }
    }
    let cmd = |stream: &mut crate::tls::TlsStream, tag: &str, line: &str| -> Result<String, String> {
        stream
            .write_all(format!("{} {}\r\n", tag, line).as_bytes())
            .map_err(|e| format!("IMAP write failed: {:?}", e))?;
        let mut acc = Vec::new();
        let text = imap_read_until(stream, tag, &mut acc)?;
        if imap_tagged_line(&text, tag) == Some(true) {
            Ok(text)
        } else {
            Err(format!("IMAP {} refused: {}", tag, text.lines().last().unwrap_or("")))
        }
    };
    let quser = imap_quote(user).ok_or("bad IMAP user")?;
    let qpass = imap_quote(pass).ok_or("bad IMAP password")?;
    let qbox = imap_quote(mailbox).ok_or("bad mailbox name")?;
    cmd(&mut stream, "A001", &format!("LOGIN {} {}", quser, qpass))?;
    let select = cmd(&mut stream, "A002", &format!("SELECT {}", qbox))?;
    let grab = |key: &str| -> u32 {
        select
            .find(key)
            .and_then(|p| {
                select[p + key.len()..]
                    .trim_start()
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .and_then(|d| d.parse().ok())
            })
            .unwrap_or(0)
    };
    let uidvalidity = grab("UIDVALIDITY ");
    if uidvalidity == 0 {
        let _ = cmd(&mut stream, "A003", "LOGOUT");
        return Err("IMAP SELECT gave no UIDVALIDITY".to_string());
    }
    // Round 36: fetch the most recent `count` messages by
    // sequence number from the SELECT EXISTS count. The
    // old UID range (UIDNEXT-count .. *) fetched fewer
    // than count whenever UIDs were sparse (expunged
    // gaps), silently syncing a short mailbox.
    let mut exists = 0u32;
    for line in select.lines() {
        let mut it = line.split_whitespace();
        if it.next() == Some("*") {
            if let Some(n) = it.next().and_then(|s| s.parse::<u32>().ok()) {
                if it.next() == Some("EXISTS") {
                    exists = n;
                }
            }
        }
    }
    let count = count.clamp(1, SYNC_MAX_ITEMS as u32);
    let fetch = if exists == 0 {
        String::new()
    } else {
        let first_seq = exists.saturating_sub(count).saturating_add(1).max(1);
        cmd(
            &mut stream,
            "A003",
            &format!(
                "FETCH {}:{} (UID FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])",
                first_seq, exists
            ),
        )?
    };
    let _ = cmd(&mut stream, "A004", "LOGOUT");
    stream.close();
    let fetched = parse_imap_fetch(fetch.as_bytes());
    let (old_validity, mut local) = crate::fs::boot_disk::read_file("/SYNC/MAIL.TXT")
        .map(|d| mail_index_parse(&String::from_utf8_lossy(&d)))
        .unwrap_or((0, Vec::new()));
    if old_validity != 0 && old_validity != uidvalidity {
        println!("[sync] IMAP UIDVALIDITY changed {} -> {}; local index invalidated, resyncing from empty", old_validity, uidvalidity);
        local.clear();
    }
    let (added, updated) = merge_mail_headers(&mut local, fetched);
    let _ = crate::fs::boot_disk::create_dir("/SYNC");
    if !crate::fs::boot_disk::write_file("/SYNC/MAIL.TXT", mail_index_serialise(uidvalidity, &local).as_bytes()) {
        return Err("could not write /SYNC/MAIL.TXT".to_string());
    }
    Ok(format!(
        "imap sync: {} headers local ({} added, {} updated, uidvalidity {}) -> /SYNC/MAIL.TXT",
        local.len(), added, updated, uidvalidity
    ))
}

// =====================================================================
// Serial commands
// =====================================================================

pub fn handle_wifi_command() {
    for line in wifi_assessment() {
        println!("{}", line);
    }
    // Firmware files, if the user provisioned them on the
    // boot disk under /FW/, get validated (never executed).
    for stem in ["43455", "43430", "43456"] {
        let bin_path = format!("/FW/BRCM{}.BIN", stem);
        if let Some(bin) = crate::fs::boot_disk::read_file(&bin_path) {
            match validate_firmware(&bin, None) {
                Ok(v) => println!("wifi: {} {}", bin_path, v),
                Err(e) => println!("wifi: {} INVALID: {}", bin_path, e),
            }
        }
    }
}

pub fn handle_privacy_command(rest: &str) {
    match rest.trim() {
        "mic off" | "mute" => set_mic_muted(true),
        "mic on" | "unmute" => set_mic_muted(false),
        "wake on" => set_wake_armed(true),
        "wake off" => set_wake_armed(false),
        "" | "status" => {}
        _ => println!("Usage: privacy [status|mic on|mic off|wake on|wake off]"),
    }
    println!("privacy: {}", privacy_report());
}

pub fn handle_sync_command(rest: &str) {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    match parts.first().copied() {
        Some("caldav") if parts.len() >= 4 => {
            let start = parts.get(4).copied().unwrap_or("20200101T000000Z");
            let end = parts.get(5).copied().unwrap_or("20350101T000000Z");
            match caldav_sync(parts[1], parts[2], parts[3], start, end) {
                Ok(m) => println!("[sync] {}", m),
                Err(e) => println!("[sync] {}", e),
            }
        }
        Some("imap") if parts.len() >= 5 => {
            // sync imap <host>[:port] <user> <pass> [mailbox] [count]
            // Round 36: a mistyped port/count is a usage
            // error, not a silent fall back to 993/50
            // (which would sync the wrong endpoint).
            let (host, port) = match parts[1].rsplit_once(':') {
                Some((h, p)) => match p.parse::<u16>() {
                    Ok(port) if port != 0 && !h.is_empty() => (h, port),
                    _ => {
                        println!("Usage: sync imap <host>[:993] <user> <pass> [mailbox] [count]");
                        return;
                    }
                },
                None => (parts[1], 993),
            };
            let mailbox = parts.get(4).copied().unwrap_or("INBOX");
            let count: u32 = match parts.get(5) {
                Some(s) => match s.parse::<u32>() {
                    Ok(c) if c > 0 => c,
                    _ => {
                        println!("Usage: sync imap <host>[:993] <user> <pass> [mailbox] [count]");
                        return;
                    }
                },
                None => 50,
            };
            match imap_sync(host, port, parts[2], parts[3], mailbox, count) {
                Ok(m) => println!("[sync] {}", m),
                Err(e) => println!("[sync] {}", e),
            }
        }
        Some("status") | None => {
            let cal = crate::fs::boot_disk::read_file("/SYNC/CAL.TXT")
                .map(|d| cal_index_parse(&String::from_utf8_lossy(&d)).len())
                .unwrap_or(0);
            let mail = crate::fs::boot_disk::read_file("/SYNC/MAIL.TXT")
                .map(|d| mail_index_parse(&String::from_utf8_lossy(&d)).1.len())
                .unwrap_or(0);
            println!("[sync] local index: {} calendar events, {} mail headers (credentials are never stored)", cal, mail);
        }
        _ => {
            println!("Usage: sync caldav <collection-url> <user> <pass> [startUTC endUTC]");
            println!("       sync imap <host>[:993] <user> <pass> [mailbox] [count]");
            println!("       sync status");
        }
    }
}

pub fn handle_maps_command(rest: &str) {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    let pack_path = "/MAP.PAK";
    let load = || -> Option<MapPack> {
        let data = crate::fs::boot_disk::read_file(pack_path)?;
        match map_pack_parse(data) {
            Ok(p) => Some(p),
            Err(e) => {
                println!("[maps] {}: {}", pack_path, e);
                None
            }
        }
    };
    match parts.first().copied() {
        Some("tile") if parts.len() >= 4 => {
            let (Ok(lat), Ok(lon), Ok(z)) = (
                parts[1].parse::<f32>(),
                parts[2].parse::<f32>(),
                parts[3].parse::<u8>(),
            ) else {
                println!("Usage: maps tile <lat> <lon> <zoom>");
                return;
            };
            let z = z.min(19);
            let (x, y) = tile_for(lat, lon, z);
            let (nw_lat, nw_lon) = tile_nw_corner(x, y, z);
            println!("[maps] lat {} lon {} z{} -> tile {}/{} (NW corner {:.5},{:.5})", lat, lon, z, x, y, nw_lat, nw_lon);
            if let Some(pack) = load() {
                match pack.tile(z, x, y) {
                    Some(bytes) => {
                        let dims = png_dimensions(bytes);
                        println!("[maps] tile in pack: {} bytes, PNG {:?}; credit: {}", bytes.len(), dims, pack.attribution);
                        if crate::fs::boot_disk::write_file("/TILE.PNG", bytes) {
                            println!("[maps] wrote /TILE.PNG (open file:///TILE.PNG in the browser)");
                        }
                    }
                    None => println!("[maps] tile {}/{}/{} not in {} (offline pack has {} tiles)", z, x, y, pack_path, pack.tile_count()),
                }
            } else {
                println!("[maps] no {} pack on disk (build one with scripts/osm-pack.py)", pack_path);
            }
        }
        _ => {
            match load() {
                Some(pack) => println!(
                    "[maps] {}: {} tiles, zoom {:?}; credit: {}",
                    pack_path,
                    pack.tile_count(),
                    pack.zoom_range(),
                    pack.attribution
                ),
                None => println!("[maps] no {} pack on disk (build one with scripts/osm-pack.py from tiles you already have)", pack_path),
            }
            println!("Usage: maps [info|tile <lat> <lon> <zoom>]");
        }
    }
}

pub fn handle_backup_command(rest: &str) {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    match parts.first().copied() {
        Some("create") if parts.len() >= 2 => {
            let pass = parts[1];
            let wanted: Vec<String> = if parts.len() > 2 {
                parts[2..].iter().map(|s| s.to_string()).collect()
            } else {
                ["/settings.cfg", "/JOBS.TXT", "/SYNC/CAL.TXT", "/SYNC/MAIL.TXT", "/APPS/ADDED/REG.TXT"]
                    .iter()
                    .filter(|p| crate::fs::boot_disk::is_file(p))
                    .map(|s| s.to_string())
                    .collect()
            };
            let mut files = Vec::new();
            for path in &wanted {
                match crate::fs::boot_disk::read_file(path) {
                    Some(data) => files.push((path.clone(), data)),
                    None => {
                        println!("[backup] cannot read {} — aborting, no archive written", path);
                        return;
                    }
                }
            }
            match backup_create(pass, &files) {
                Ok(blob) => {
                    if crate::fs::boot_disk::write_file("/BACKUP.BIN", &blob) {
                        println!("[backup] wrote /BACKUP.BIN: {} file(s), {} bytes encrypted (XChaCha20-Poly1305, PBKDF2)", files.len(), blob.len());
                    } else {
                        println!("[backup] could not write /BACKUP.BIN");
                    }
                }
                Err(e) => println!("[backup] {}", e),
            }
        }
        Some("list") if parts.len() >= 2 => {
            let path = parts.get(2).copied().unwrap_or("/BACKUP.BIN");
            match crate::fs::boot_disk::read_file(path) {
                Some(data) => match backup_open(parts[1], &data) {
                    Ok(files) => {
                        for (p, d) in &files {
                            println!("[backup] {} ({} bytes, sha256 {})", p, d.len(), hex(&crate::crypto::sha256::hash(d)[..8]));
                        }
                        println!("[backup] {} file(s), archive verified", files.len());
                    }
                    Err(e) => println!("[backup] {}", e),
                },
                None => println!("[backup] no {} on disk", path),
            }
        }
        Some("restore") if parts.len() >= 2 => {
            let path = parts.get(2).copied().unwrap_or("/BACKUP.BIN");
            match crate::fs::boot_disk::read_file(path) {
                Some(data) => match backup_open(parts[1], &data) {
                    Ok(files) => {
                        // Everything verified above; only now write.
                        let mut written = 0usize;
                        for (p, d) in &files {
                            if let Some(parent) = p.rsplit_once('/').map(|(a, _)| a) {
                                if !parent.is_empty() {
                                    let _ = crate::fs::boot_disk::create_dir(parent);
                                }
                            }
                            if crate::fs::boot_disk::write_file(p, d) {
                                written = written.saturating_add(1);
                                println!("[backup] restored {} ({} bytes)", p, d.len());
                            } else {
                                println!("[backup] FAILED writing {} ({} of {} restored)", p, written, files.len());
                                return;
                            }
                        }
                        println!("[backup] restore complete: {} file(s)", written);
                    }
                    Err(e) => println!("[backup] restore refused: {}", e),
                },
                None => println!("[backup] no {} on disk", path),
            }
        }
        _ => {
            println!("Usage: backup create <passphrase> [path...]  (default: settings/jobs/sync/store registry)");
            println!("       backup list <passphrase> [archive]");
            println!("       backup restore <passphrase> [archive]");
        }
    }
}

// =====================================================================
// Self-test (fixture-verified pure logic; hardware gates are
// reported by the commands, not faked here)
// =====================================================================

pub fn selftest() -> (u32, u32) {
    let mut pass = 0u32;
    let mut fail = 0u32;
    let mut check = |name: &str, ok: bool| {
        if ok {
            pass = pass.saturating_add(1);
            println!("[bundle1test] PASS {}", name);
        } else {
            fail = fail.saturating_add(1);
            println!("[bundle1test] FAIL {}", name);
        }
    };

    // WiFi assessment logic.
    check("wifi chip 43455", wifi_chip_from_id(0x43455) == WifiChip::Bcm43455);
    check("wifi chip unknown", matches!(wifi_chip_from_id(0x12345), WifiChip::Unknown(_)));
    check(
        "wifi firmware stem",
        WifiChip::Bcm43455.firmware_stem() == Some("brcmfmac43455-sdio"),
    );
    check(
        "wifi nvram ok",
        validate_nvram(b"macaddr=00:11:22:33:44:55\nboardtype=0x6e4\n").is_ok(),
    );
    check("wifi nvram no mac refused", validate_nvram(b"boardtype=0x6e4\n").is_err());
    check("wifi nvram junk refused", validate_nvram(b"not a param\n").is_err());
    check(
        "wifi firmware erased refused",
        validate_firmware(&alloc::vec![0xFFu8; 128 * 1024], None).is_err(),
    );
    check(
        "wifi firmware plausible ok",
        validate_firmware(&alloc::vec![0x5Au8; 128 * 1024], Some(&alloc::vec![1u8; 4096])).is_ok(),
    );

    // Privacy switch: mute beats explicit, background always
    // refused today, state restored afterwards.
    let (was_muted, was_wake) = (mic_muted(), wake_armed());
    load_privacy(false, false);
    check("privacy explicit allowed", capture_allowed(true).is_ok());
    check("privacy background refused", capture_allowed(false).is_err());
    load_privacy(true, true);
    check("privacy mute beats wake+explicit", capture_allowed(true).is_err());
    load_privacy(was_muted, was_wake);

    // CalDAV: multistatus + icalendar + merge + index round-trip.
    let xml = concat!(
        "<D:multistatus xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">",
        "<D:response><D:href>/cal/ev1.ics</D:href><D:propstat><D:prop>",
        "<D:getetag>\"abc123\"</D:getetag>",
        "<C:calendar-data>BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:ev1@test\r\n",
        "SUMMARY:Quiz &amp; chips\r\nDTSTART:20261217T200000Z\r\nDTEND:20261217T220000Z\r\n",
        "SEQUENCE:2\r\nEND:VEVENT\r\nEND:VCALENDAR</C:calendar-data>",
        "</D:prop></D:propstat></D:response>",
        "<D:response><D:href>/cal/ev2.ics</D:href><D:propstat><D:prop>",
        "<D:getetag>\"def456\"</D:getetag>",
        "<C:calendar-data><![CDATA[BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:ev2@test\n",
        "SUMMARY:Folded sum\n mary line\nDTSTART:20261218T090000Z\nSEQUENCE:0\n",
        "END:VEVENT\nEND:VCALENDAR]]></C:calendar-data>",
        "</D:prop></D:propstat></D:response></D:multistatus>"
    );
    let triples = parse_caldav_multistatus(xml);
    check("caldav multistatus count", triples.len() == 2);
    let mut fetched = Vec::new();
    for (href, etag, data) in &triples {
        fetched.extend(parse_icalendar(data, href, etag));
    }
    check("caldav events parsed", fetched.len() == 2);
    check(
        "caldav entity + summary",
        fetched.iter().any(|e| e.uid == "ev1@test" && e.summary == "Quiz & chips" && e.sequence == 2),
    );
    check(
        "caldav line folding",
        fetched.iter().any(|e| e.summary == "Folded summary line"),
    );
    let mut local = Vec::new();
    let (a, u, r) = merge_cal_events(&mut local, fetched.clone());
    check("caldav merge add", (a, u, r) == (2, 0, 0) && local.len() == 2);
    let (a, u, r) = merge_cal_events(&mut local, fetched);
    check("caldav merge idempotent", (a, u, r) == (0, 0, 0));
    // first()/get() instead of [0] indexing (attempt 2:
    // the tactic cannot see the lengths established by
    // the checks above).
    let mut u = 0usize;
    if let Some(first) = local.first() {
        let mut newer = first.clone();
        newer.sequence = newer.sequence.saturating_add(1);
        newer.summary = "Moved".to_string();
        let (_, uu, _) = merge_cal_events(&mut local, alloc::vec![newer]);
        u = uu;
    }
    check("caldav merge sequence wins", u == 1 && local.iter().any(|e| e.summary == "Moved"));
    let mut r = 0usize;
    if let Some(first) = local.first() {
        let mut cancelled = first.clone();
        cancelled.deleted = true;
        let (_, _, rr) = merge_cal_events(&mut local, alloc::vec![cancelled]);
        r = rr;
    }
    check("caldav merge cancellation", r == 1 && local.len() == 1);
    let round = cal_index_parse(&cal_index_serialise(&local));
    check("caldav index round-trip", round == local);
    check(
        "caldav query body",
        caldav_query_body("20261201T000000Z", "20270101T000000Z").contains("time-range"),
    );

    // IMAP: fetch parse (literal by byte count) + merge.
    let header = "From: Penny <penny@example.invalid>\r\nSubject: Walk | Sunday\r\nDate: Tue, 15 Dec 2026 10:00:00 +0000\r\n\r\n";
    let fetch = format!(
        "* 3 FETCH (UID 103 FLAGS (\\Seen \\Flagged) RFC822.SIZE 2048 BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {{{}}}\r\n{} )\r\nA003 OK FETCH completed\r\n",
        header.len(),
        header
    );
    let mail = parse_imap_fetch(fetch.as_bytes());
    check("imap fetch parsed", mail.len() == 1 && mail.first().map_or(false, |m| m.uid == 103 && m.size == 2048));
    check(
        "imap header fields",
        mail.first().map_or(false, |m| m.subject == "Walk | Sunday" && m.flags.contains("\\Seen")),
    );
    check("imap quote escapes", imap_quote("a\"b\\c").as_deref() == Some("\"a\\\"b\\\\c\""));
    check("imap quote refuses CRLF", imap_quote("a\r\nA999 LOGOUT").is_none());
    let mut mlocal = Vec::new();
    let (a, _) = merge_mail_headers(&mut mlocal, mail.clone());
    let mut u = 0usize;
    if let Some(first) = mail.first() {
        let mut flagged = first.clone();
        flagged.flags = "\\Seen".to_string();
        let (_, uu) = merge_mail_headers(&mut mlocal, alloc::vec![flagged]);
        u = uu;
    }
    check("imap merge add+flags", a == 1 && u == 1 && mlocal.first().map_or(false, |m| m.flags == "\\Seen"));
    let (validity, mround) = mail_index_parse(&mail_index_serialise(4242, &mlocal));
    check("imap index round-trip", validity == 4242 && mround.len() == 1 && mround[0].uid == 103);

    // Maps: known tile (Aberystwyth 52.414, -4.081, z12 ->
    // x 2001, y 1345 by the OSM formula), NW corner inverse,
    // pack parse + verified lookup + attribution refusal.
    let (x, y) = tile_for(52.414, -4.081, 12);
    check("maps tile aberystwyth z12", (x, y) == (2001, 1345));
    let (nw_lat, nw_lon) = tile_nw_corner(x, y, 12);
    check(
        "maps nw corner brackets point",
        nw_lat >= 52.414 && nw_lat < 52.50 && nw_lon <= -4.081 && nw_lon > -4.17,
    );
    check("maps tile origin z0", tile_for(0.0, 0.0, 0) == (0, 0));
    {
        // Build a one-tile pack in memory (same layout as
        // scripts/osm-pack.py) with a minimal PNG header.
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&256u32.to_be_bytes());
        png.extend_from_slice(&256u32.to_be_bytes());
        png.extend_from_slice(&[8, 2, 0, 0, 0]);
        let attribution = "© OpenStreetMap contributors";
        let index_len = 53usize;
        let offset = 8 + 2 + attribution.len() + 4 + index_len;
        let mut pack = Vec::new();
        pack.extend_from_slice(b"LENAMAP1");
        pack.extend_from_slice(&(attribution.len() as u16).to_le_bytes());
        pack.extend_from_slice(attribution.as_bytes());
        pack.extend_from_slice(&1u32.to_le_bytes());
        pack.push(12u8);
        pack.extend_from_slice(&x.to_le_bytes());
        pack.extend_from_slice(&y.to_le_bytes());
        pack.extend_from_slice(&(offset as u64).to_le_bytes());
        pack.extend_from_slice(&(png.len() as u32).to_le_bytes());
        pack.extend_from_slice(&crate::crypto::sha256::hash(&png));
        pack.extend_from_slice(&png);
        let parsed = map_pack_parse(pack.clone());
        check(
            "maps pack parse+lookup",
            parsed.as_ref().map_or(false, |p| {
                p.tile_count() == 1
                    && p.tile(12, x, y).map_or(false, |t| png_dimensions(t) == Some((256, 256)))
                    && p.tile(12, x.saturating_add(1), y).is_none()
            }),
        );
        let mut tampered = pack.clone();
        let last = tampered.len().saturating_sub(1);
        if let Some(slot) = tampered.get_mut(last) {
            *slot ^= 0xFF;
        }
        check(
            "maps pack tampered tile refused",
            map_pack_parse(tampered).map_or(false, |p| p.tile(12, x, y).is_none()),
        );
        let mut no_attr = pack;
        if let Some(slot) = no_attr.get_mut(8) {
            *slot = 0;
        }
        if let Some(slot) = no_attr.get_mut(9) {
            *slot = 0;
        }
        check("maps pack no attribution refused", map_pack_parse(no_attr).is_err());
    }

    // Backup: round-trip, wrong passphrase, tamper, path policy.
    {
        let files = alloc::vec![
            ("/settings.cfg".to_string(), b"locale=en-GB\n".to_vec()),
            ("/SYNC/CAL.TXT".to_string(), alloc::vec![7u8; 70_000]),
        ];
        let blob = backup_create("correct horse battery", &files).unwrap_or_default();
        check("backup created", blob.len() > 70_000 && blob.get(..8) == Some(&b"LENABAK1"[..]));
        check(
            "backup round-trip",
            backup_open("correct horse battery", &blob).map_or(false, |f| f == files),
        );
        check("backup wrong passphrase refused", backup_open("wrong passphrase!", &blob).is_err());
        let mut tampered = blob.clone();
        let mid = tampered.len() / 2;
        if let Some(slot) = tampered.get_mut(mid) {
            *slot ^= 1;
        }
        check("backup tamper refused", backup_open("correct horse battery", &tampered).is_err());
        check("backup short passphrase refused", backup_create("short", &files).is_err());
        check(
            "backup path policy",
            backup_path_allowed("/SYNC/CAL.TXT")
                && !backup_path_allowed("/OTAKEY.TXT")
                && !backup_path_allowed("/../etc/passwd")
                && !backup_path_allowed("/KERNEL.ELF"),
        );
    }

    // UVC: descriptor parse + probe/commit + assembler.
    {
        // VS interface (alt 1) with MJPEG format + 640x480
        // frame, plus an uncompressed format that must be
        // counted, not claimed.
        let mut cfg = Vec::new();
        cfg.extend_from_slice(&[9, 0x04, 1, 1, 1, 0x0E, 0x02, 0x00, 0]); // VS iface
        cfg.extend_from_slice(&[11, 0x24, 0x06, 1, 1, 0, 1, 0, 0, 0, 0]); // FORMAT_MJPEG idx1
        let mut frame = alloc::vec![26u8, 0x24, 0x07, 1, 0];
        frame.extend_from_slice(&640u16.to_le_bytes());
        frame.extend_from_slice(&480u16.to_le_bytes());
        frame.extend_from_slice(&1_000_000u32.to_le_bytes());
        frame.extend_from_slice(&10_000_000u32.to_le_bytes());
        frame.extend_from_slice(&200_000u32.to_le_bytes());
        frame.extend_from_slice(&333_333u32.to_le_bytes());
        frame.push(0);
        cfg.extend_from_slice(&frame);
        cfg.extend_from_slice(&[27, 0x24, 0x04, 2, 1, b'Y', b'U', b'Y', b'2', 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let formats = parse_uvc_descriptors(&cfg);
        check(
            "uvc mjpeg frame parsed",
            formats.mjpeg.len() == 1
                && formats.mjpeg.first().map_or(false, |f| {
                    f.width == 640 && f.height == 480 && f.max_frame_bytes == 200_000
                }),
        );
        check("uvc uncompressed counted not claimed", formats.other_formats == 1);
        let pc = UvcProbeCommit {
            format_index: 1,
            frame_index: 1,
            frame_interval_100ns: 333_333,
            max_frame_size: 200_000,
            max_payload_transfer_size: 1024,
        };
        check("uvc probe/commit round-trip", UvcProbeCommit::from_bytes(&pc.to_bytes()) == Some(pc));
        // Assembler: two payloads, EOF on the second.
        let mut asm = UvcAssembler::new(200_000);
        let p1 = alloc::vec![2u8, 0x80, 0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3];
        let p2 = alloc::vec![2u8, 0x82, 4, 5, 0xFF, 0xD9];
        check("uvc assembler waits for eof", asm.feed(&p1).is_none());
        check(
            "uvc assembler completes jpeg",
            asm.feed(&p2).map_or(false, |f| f.len() == 11 && f[0] == 0xFF && f[10] == 0xD9),
        );
        // Error-flagged frame is dropped, next good frame ok.
        let bad = alloc::vec![2u8, 0xC3, 0xFF, 0xD8, 0xFF, 0xD9];
        check("uvc assembler drops err frame", asm.feed(&bad).is_none() && asm.frames_dropped == 1);
    }

    // Power/thermal policy.
    check("power unknown without sensor", power_advice(None, 0).state == ThermalState::Unknown);
    check("power normal", power_advice(Some(45_000), 0).state == ThermalState::Normal);
    check("power warm caps jobs", power_advice(Some(72_000), 0).max_inference_jobs == 1);
    check("power hot defers", power_advice(Some(81_000), 0).defer_background);
    check("power undervoltage critical", power_advice(Some(45_000), 0x1).state == ThermalState::Critical);
    check(
        "power throttled report",
        throttled_report(0x50005).contains("throttled NOW"),
    );

    // Shared helpers.
    check("base64", base64_encode(b"user:pass") == "dXNlcjpwYXNz");
    check("xml unescape", xml_unescape("a &amp; b &#65;") == "a & b A");

    println!("[bundle1test] {} passed, {} failed", pass, fail);
    (pass, fail)
}
