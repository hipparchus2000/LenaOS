//! Host regression tests, Rattle round 36 bundle1 slice.
//!
//! Real kernel bundle1.rs + real sha256/chacha20/vault
//! siblings over stub accessibility/backup-category/HTTP/
//! TLS/DNS/disk/RNG edges. The accessibility stub
//! deliberately does NOT set the wake flag back (the real
//! one does via load_privacy), so wake_armed() after
//! set_wake_armed(true) proves the setter itself.
//! Round 36 fixes: wake-arm flag + honest privacy report;
//! strict host_is_local (127.0.0.1.evil, leading zeros);
//! XML-escaped CalDAV query body; all-field index escaping
//! (cal+mail, CR included); IMAP literal field spoofing,
//! truncated literal, split greeting, literal-aware tagged
//! line, EXISTS sequence FETCH (sparse UIDs); MapPack
//! grid/duplicate/offset-into-index/UTF-8 attribution;
//! PNG IHDR strictness; UVC poison-discards-rest, queued
//! second frame, PTS/SCR header length; power bits 1/3 and
//! implausible temperature; NVRAM duplicate keys/invalid
//! or multicast MAC; backup passphrase characters, KDF
//! iteration floor, exact container length before KDF,
//! strict UTF-8 paths; NaN tiles; strict sync port/count.
//! Jeff boundary method: limit-1/limit/limit+1, seeded
//! random, type extremes.
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/rattle_round36_bundle1_host_test.rs \
//!     -o /tmp/r36bundle1 && timeout 60 /tmp/r36bundle1
extern crate alloc;
#[macro_export]
macro_rules! println {
    ($($t:tt)*) => {
        std::println!($($t)*)
    };
}

#[path = "../kernel/src/common/crypto/sha256/mod.rs"]
pub mod sha256_real;
#[path = "../kernel/src/common/crypto/chacha20/mod.rs"]
pub mod chacha20_real;

pub mod crypto {
    pub use crate::chacha20_real as chacha20;
    pub use crate::sha256_real as sha256;
    pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
    pub mod rng {
        use std::sync::Mutex;
        static STATE: Mutex<u64> = Mutex::new(0x9E3779B97F4A7C15);
        pub fn fill_bytes(buf: &mut [u8]) {
            let mut s = STATE.lock().unwrap();
            for b in buf.iter_mut() {
                *s ^= *s << 13;
                *s ^= *s >> 7;
                *s ^= *s << 17;
                *b = (*s >> 32) as u8;
            }
        }
        pub fn set_seed(seed: u64) {
            *STATE.lock().unwrap() = if seed == 0 { 1 } else { seed };
        }
    }
}

pub mod ai {
    pub mod math {
        pub fn sin_cos_f32(x: f32) -> (f32, f32) { x.sin_cos() }
        pub fn ln_f32(x: f32) -> f32 { x.ln() }
        pub fn exp_f32(x: f32) -> f32 { x.exp() }
        pub fn sqrt_f32(x: f32) -> f32 { x.sqrt() }
    }
}

pub mod fs {
    pub mod boot_disk {
        use std::collections::{BTreeMap, BTreeSet};
        use std::sync::Mutex;
        static FILES: Mutex<BTreeMap<String, Vec<u8>>> = Mutex::new(BTreeMap::new());
        static DIRS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
        fn key(p: &str) -> String { p.to_ascii_uppercase() }
        pub fn read_file(path: &str) -> Option<Vec<u8>> {
            FILES.lock().unwrap().get(&key(path)).cloned()
        }
        pub fn write_file(path: &str, data: &[u8]) -> bool {
            FILES.lock().unwrap().insert(key(path), data.to_vec());
            true
        }
        pub fn create_dir(path: &str) -> bool { DIRS.lock().unwrap().insert(key(path)) }
        pub fn is_file(path: &str) -> bool { FILES.lock().unwrap().contains_key(&key(path)) }
        pub fn reset() {
            FILES.lock().unwrap().clear();
            DIRS.lock().unwrap().clear();
        }
        pub fn put(path: &str, data: &[u8]) {
            FILES.lock().unwrap().insert(key(path), data.to_vec());
        }
    }
}

pub mod net {
    pub mod http {
        use std::sync::Mutex;
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Method { Get, Post, Report }
        #[derive(Debug, Clone)]
        pub struct Url { pub host: String, pub https: bool }
        impl Url {
            pub fn parse(url: &str) -> Result<Url, &'static str> {
                let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
                    (true, r)
                } else if let Some(r) = url.strip_prefix("http://") {
                    (false, r)
                } else {
                    return Err("bad url");
                };
                let hostport = rest.split('/').next().unwrap_or("");
                let host = if let Some(after) = hostport.strip_prefix('[') {
                    after.split(']').next().unwrap_or("").to_string()
                } else {
                    hostport.rsplit('@').next().unwrap_or("").split(':').next().unwrap_or("").to_string()
                };
                if host.is_empty() { return Err("bad url"); }
                Ok(Url { host, https })
            }
            pub fn is_https(&self) -> bool { self.https }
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
            pub fn get(url: &str) -> Result<Request, &'static str> {
                Url::parse(url)?;
                Ok(Request { method: Method::Get, url: url.to_string(), body: Vec::new(),
                    top_level: true, no_cookies: false, headers: Vec::new() })
            }
            pub fn header(&mut self, name: &str, value: &str) {
                self.headers.push((name.to_string(), value.to_string()));
            }
        }
        #[derive(Debug, Clone)]
        pub struct Response { pub status: u16, pub body: Vec<u8> }
        static NEXT: Mutex<Option<Response>> = Mutex::new(None);
        static LAST: Mutex<Option<Request>> = Mutex::new(None);
        pub fn request(req: &Request) -> Result<Response, &'static str> {
            *LAST.lock().unwrap() = Some(req.clone());
            NEXT.lock().unwrap().take().ok_or("no host response queued")
        }
        pub fn set_response(status: u16, body: Vec<u8>) {
            *NEXT.lock().unwrap() = Some(Response { status, body });
        }
        pub fn last_request() -> Option<Request> { LAST.lock().unwrap().clone() }
        pub fn reset() {
            *NEXT.lock().unwrap() = None;
            *LAST.lock().unwrap() = None;
        }
    }
    pub mod dns {
        use std::sync::Mutex;
        static RESULT: Mutex<Option<[u8; 4]>> = Mutex::new(None);
        pub fn resolve(_host: &str) -> Option<[u8; 4]> { *RESULT.lock().unwrap() }
        pub fn set_result(v: Option<[u8; 4]>) { *RESULT.lock().unwrap() = v; }
    }
}

pub mod tls {
    use std::sync::Mutex;
    static READS: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
    static WRITES: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    pub struct TlsStream;
    impl TlsStream {
        pub fn connect(_host: &str, _ip: [u8; 4], _port: u16) -> Result<TlsStream, &'static str> {
            Ok(TlsStream)
        }
        pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, &'static str> {
            let mut q = READS.lock().unwrap();
            if q.is_empty() { return Ok(0); }
            let chunk = q.remove(0);
            let n = chunk.len().min(buf.len());
            buf[..n].copy_from_slice(&chunk[..n]);
            if n < chunk.len() { q.insert(0, chunk[n..].to_vec()); }
            Ok(n)
        }
        pub fn write_all(&mut self, data: &[u8]) -> Result<(), &'static str> {
            WRITES.lock().unwrap().extend_from_slice(data);
            Ok(())
        }
        pub fn close(&mut self) {}
    }
    pub fn queue_reads(chunks: Vec<Vec<u8>>) { *READS.lock().unwrap() = chunks; }
    pub fn writes() -> Vec<u8> { WRITES.lock().unwrap().clone() }
    pub fn reset() {
        READS.lock().unwrap().clear();
        WRITES.lock().unwrap().clear();
    }
}

#[path = "../kernel/src/common/platform/vault.rs"]
pub mod vault_real;
#[path = "../kernel/src/common/platform/bundle1.rs"]
pub mod bundle1_real;
// bundle1.rs reaches super::{save_settings, accessibility,
// backup, vault}; at crate root those are these aliases
// (in the kernel, super is platform).
pub use platform::accessibility;
pub use platform::backup;
pub use vault_real as vault;
pub fn save_settings() { platform::save_settings() }

pub mod platform {
    use std::sync::Mutex;
    static SAVES: Mutex<u32> = Mutex::new(0);
    pub fn save_settings() { *SAVES.lock().unwrap() += 1; }

    pub mod accessibility {
        use std::sync::Mutex;
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ListenMode { Off, PushToTalk, WakeWord }
        static MODE: Mutex<ListenMode> = Mutex::new(ListenMode::Off);
        static FAIL: Mutex<bool> = Mutex::new(false);
        pub fn listen_mode() -> ListenMode { *MODE.lock().unwrap() }
        // NOTE: does not set bundle1's wake flag back.
        pub fn set_listen_mode(m: ListenMode) -> Result<(), &'static str> {
            if *FAIL.lock().unwrap() { return Err("listen mode refused"); }
            *MODE.lock().unwrap() = m;
            Ok(())
        }
        pub fn set_fail(v: bool) { *FAIL.lock().unwrap() = v; }
        pub fn reset() {
            *MODE.lock().unwrap() = ListenMode::Off;
            *FAIL.lock().unwrap() = false;
        }
    }

    pub mod backup {
        pub fn category_of(path: &str) -> Option<&'static str> {
            let p = path.to_ascii_uppercase();
            if p == "/BACKUP/MANIFEST.TXT" { return Some("manifest"); }
            if p == "/BACKUP/GRANTS.TXT" { return Some("grants"); }
            if ["/WG.TXT", "/VNC.TXT", "/NOTIFY.TXT", "/DRIVE.TXT", "/FACEPIN.TXT",
                "/SMB.TXT", "/COOKIES.TXT"].contains(&p.as_str()) {
                return Some("secrets");
            }
            match p.as_str() {
                "/SETTINGS.CFG" | "/DISPLAY.CFG" | "/BUNDLE2.TXT" | "/PODCAST.TXT" => {
                    return Some("settings")
                }
                "/JOBS.TXT" | "/JOBS.LOG" => return Some("schedules"),
                "/SYNC/CAL.TXT" | "/SYNC/MAIL.TXT" => return Some("sync"),
                "/WEBSTOR.TXT" => return Some("appdata"),
                "/TODO.TXT" | "/NOTE.TXT" => return Some("userfiles"),
                _ => {}
            }
            if p.starts_with("/APPS/ADDED/") { return Some("apps"); }
            if p.starts_with("/APPDATA/") { return Some("appdata"); }
            if p.starts_with("/HOME/") { return Some("userfiles"); }
            None
        }
    }

    pub use crate::vault_real as vault;
    pub use crate::bundle1_real as bundle1;
}

use platform::bundle1::*;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($n:expr, $c:expr) => {
        if $c { unsafe { PASS += 1 } } else { unsafe { FAIL += 1 } std::println!("FAIL {}", $n); }
    };
}

fn main() {
    fs::boot_disk::reset();
    platform::accessibility::reset();
    net::http::reset();
    tls::reset();
    crypto::rng::set_seed(11);

    // Privacy: setter itself arms (stub does not set flag back).
    set_wake_armed(true);
    check!("wake flag set by setter", wake_armed() && capture_allowed(false).is_ok());
    check!("report honest when armed", privacy_report().contains("wake-word armed"));
    set_mic_muted(true);
    check!("mute beats wake+explicit", capture_allowed(true).is_err() && capture_allowed(false).is_err());
    set_mic_muted(false);
    set_wake_armed(false);
    check!("background refused after disarm", capture_allowed(false).is_err());
    platform::accessibility::set_fail(true);
    set_wake_armed(true);
    check!("arm failure clears flag", !wake_armed());
    platform::accessibility::set_fail(false);
    platform::accessibility::reset();

    // NVRAM / MAC boundaries.
    check!("nvram ok", validate_nvram(b"macaddr=00:11:22:33:44:55\nboardtype=0x6e4\n") == Ok(2));
    check!("nvram dup refused", validate_nvram(b"macaddr=00:11:22:33:44:55\na=1\na=2\n").is_err());
    check!("nvram invalid mac refused", validate_nvram(b"macaddr=zz\n").is_err());
    check!("nvram multicast refused", validate_nvram(b"macaddr=01:11:22:33:44:55\n").is_err());
    check!("mac extremes", parse_mac("00:00:00:00:00:00").is_none()
        && parse_mac("02:00:00:00:00:01") == Some([2, 0, 0, 0, 0, 1]));

    // Helpers + query escaping.
    check!("hex/base64 lengths", hex(&[0xAB, 1]) == "ab01"
        && base64_encode(b"user:pass") == "dXNlcjpwYXNz" && base64_encode(&[]).is_empty());
    check!("query body escaped", !caldav_query_body("x\"/><evil", "y").contains("<evil"));
    check!("xml nul entity dropped", xml_unescape("a&#0;b") == "ab");

    // Index all-field round-trips.
    let e = CalEvent { uid: "u|1\n2\r3\\4".into(), summary: "s|\\\n".into(),
        dtstart: "2026|01".into(), dtend: String::new(), sequence: u32::MAX,
        etag: "e|t".into(), href: "/h|1\n".into(), deleted: false };
    check!("cal index round-trip", cal_index_parse(&cal_index_serialise(&[e.clone()])) == vec![e]);
    let m = MailHeader { uid: 9, flags: "\\Seen|\\Flagged".into(), size: u32::MAX,
        from: "a|b\r\nc".into(), subject: "x\ny|z\\".into(), date: "d|1".into() };
    check!("mail index round-trip",
        mail_index_parse(&mail_index_serialise(u32::MAX, &[m.clone()])) == (u32::MAX, vec![m]));

    // IMAP literal spoof / truncation.
    let hdr = "Subject: UID 999 FLAGS (\\Deleted) RFC822.SIZE 1\r\nFrom: real@example.invalid\r\n\r\n";
    let f = format!("* 1 FETCH (UID 42 FLAGS (\\Seen) RFC822.SIZE 777 BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {{{}}}\r\n{} )\r\nA003 OK done\r\n", hdr.len(), hdr);
    let mail = parse_imap_fetch(f.as_bytes());
    check!("imap literal cannot spoof", mail.len() == 1 && mail[0].uid == 42
        && mail[0].size == 777 && mail[0].flags == "\\Seen");
    check!("imap truncated literal", parse_imap_fetch(
        format!("* 1 FETCH (UID 42 BODY[] {{{}}}\r\nshort", hdr.len() + 100).as_bytes()).is_empty());
    check!("imap quote controls", imap_quote("a\x01b").is_none() && imap_quote("a\r\nb").is_none());

    // Power boundaries + bits.
    check!("power boundaries",
        power_advice(Some(69_999), 0).state == ThermalState::Normal
        && power_advice(Some(70_000), 0).state == ThermalState::Warm
        && power_advice(Some(80_000), 0).state == ThermalState::Hot
        && power_advice(Some(85_000), 0).state == ThermalState::Critical
        && power_advice(Some(-40_001), 0).state == ThermalState::Unknown
        && power_advice(Some(i32::MAX), 0).state == ThermalState::Unknown);
    check!("power bits 1/3", power_advice(Some(45_000), 0x2).state == ThermalState::Warm
        && power_advice(None, 0x8).state == ThermalState::Hot
        && power_advice(Some(45_000), 0xF0000).state == ThermalState::Normal);

    // Tiles / PNG extremes.
    check!("tile nan", tile_for(f32::NAN, f32::INFINITY, 12) == tile_for(0.0, 0.0, 12));
    check!("tile aberystwyth", tile_for(52.414, -4.081, 12) == (2001, 1345));
    check!("png strict", png_dimensions(b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\x01\0\0\0\x01\0") == Some((256, 256))
        && png_dimensions(b"\x89PNG\r\n\x1a\n\0\0\0\x0cIHDR\0\0\x01\0\0\0\x01\0").is_none());

    // MapPack validation.
    {
        let png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\x01\0\0\0\x01\0".to_vec();
        let mk = |entries: &[(u8, u32, u32)], attr: &[u8], delta: i64| -> Vec<u8> {
            let mut pack = Vec::new();
            pack.extend_from_slice(b"LENAMAP1");
            pack.extend_from_slice(&(attr.len() as u16).to_le_bytes());
            pack.extend_from_slice(attr);
            pack.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            let index_end = 8 + 2 + attr.len() + 4 + entries.len() * 53;
            for (z, x, y) in entries {
                pack.push(*z);
                pack.extend_from_slice(&x.to_le_bytes());
                pack.extend_from_slice(&y.to_le_bytes());
                pack.extend_from_slice(&((index_end as i64 + delta) as u64).to_le_bytes());
                pack.extend_from_slice(&(png.len() as u32).to_le_bytes());
                pack.extend_from_slice(&crypto::sha256::hash(&png));
            }
            pack.extend_from_slice(&png);
            pack
        };
        check!("pack ok + lookup", map_pack_parse(mk(&[(0, 0, 0)], b"credit", 0))
            .map(|p| p.tile(0, 0, 0).is_some()).unwrap_or(false));
        check!("pack out-of-grid/dup/offset/utf8 refused",
            map_pack_parse(mk(&[(0, 1, 0)], b"credit", 0)).is_err()
            && map_pack_parse(mk(&[(1, 0, 0), (1, 0, 0)], b"credit", 0)).is_err()
            && map_pack_parse(mk(&[(0, 0, 0)], b"credit", -10)).is_err()
            && map_pack_parse(mk(&[(0, 0, 0)], &[0xFF, 0xFE], 0)).is_err());
    }

    // Backup: real vault round-trip + round-36 refusals.
    let files = vec![("/settings.cfg".to_string(), b"locale=en-GB\n".to_vec()),
                     ("/SYNC/CAL.TXT".to_string(), vec![7u8; 70_000])];
    let blob = backup_create("correct horse battery", &files).expect("create");
    check!("backup round-trip", backup_open("correct horse battery", &blob).map(|f| f == files).unwrap_or(false));
    check!("backup wrong pass", backup_open("wrong passphrase!", &blob).is_err());
    check!("backup passphrase characters", backup_create("ééééééé", &files).is_err()
        && backup_create("éééééééé", &files[..1]).is_ok());
    let mut low = blob.clone();
    low[24..28].copy_from_slice(&1u32.to_le_bytes());
    check!("backup kdf floor", backup_open("correct horse battery", &low).is_err());
    let mut padded = blob.clone();
    padded.push(0);
    check!("backup exact length", backup_open("correct horse battery", &padded).is_err());

    // UVC poison/queue/header.
    {
        let mut a = UvcAssembler::new(1024);
        let big = { let mut v = vec![2u8, 0x80, 0xFF, 0xD8]; v.resize(2000, 1); v };
        check!("uvc oversize+tail dropped", a.feed(&big).is_none()
            && a.feed(&[2, 0x82, 0xFF, 0xD9]).is_none() && a.frames_dropped == 1);
        let mut b = UvcAssembler::new(1024);
        let _ = b.feed(&[2, 0x80, 0xFF, 0xD8, 1, 0xFF, 0xD9]);
        let f1 = b.feed(&[2, 0x83, 0xFF, 0xD8, 2, 0xFF, 0xD9]);
        check!("uvc two frames queued", f1.map(|f| f[2]) == Some(1)
            && b.take_ready().map(|f| f[2]) == Some(2));
        let mut c = UvcAssembler::new(1024);
        check!("uvc short pts header", c.feed(&[2, 0x84, 0xFF, 0xD8, 0xFF, 0xD9]).is_none()
            && c.feed(&[2, 0x82, 0xFF, 0xD9]).is_none() && c.frames_dropped == 1);
    }

    // CalDAV plain-HTTP local-host strictness.
    let xml = "<D:multistatus><D:response><D:href>/cal/ev1.ics</D:href><D:getetag>\"abc\"</D:getetag><C:calendar-data>BEGIN:VEVENT\nUID:ev1\nEND:VEVENT</C:calendar-data></D:response></D:multistatus>";
    net::http::set_response(207, xml.as_bytes().to_vec());
    check!("caldav 127.0.0.1.evil refused",
        caldav_sync("http://127.0.0.1.evil.invalid/cal", "user", "pass", "20260101T000000Z", "20270101T000000Z").is_err());
    net::http::set_response(207, xml.as_bytes().to_vec());
    check!("caldav 0177 leading-zero refused",
        caldav_sync("http://0177.0.0.1/cal", "user", "pass", "20260101T000000Z", "20270101T000000Z").is_err());
    net::http::set_response(207, xml.as_bytes().to_vec());
    check!("caldav loopback allowed",
        caldav_sync("http://127.0.0.1/cal", "user", "pass", "20260101T000000Z", "20270101T000000Z").is_ok());

    // IMAP split greeting, fake tagged OK in literal, seq FETCH.
    {
        net::dns::set_result(Some([93, 184, 216, 34]));
        let hdr = "Subject: hi\r\n\r\nA003 OK fake\r\n";
        let fetch = format!("* 1 FETCH (UID 55 FLAGS (\\Seen) RFC822.SIZE 9 BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {{{}}}\r\n{} )\r\nA003 OK done\r\n", hdr.len(), hdr);
        tls::queue_reads(vec![
            b"* O".to_vec(),
            b"K IMAP ready\r\n".to_vec(),
            b"A001 OK LOGIN done\r\n".to_vec(),
            b"* 3 EXISTS\r\n* OK [UIDVALIDITY 43] ok\r\nA002 OK SELECT done\r\n".to_vec(),
            fetch.into_bytes(),
            b"A004 OK LOGOUT done\r\n".to_vec(),
        ]);
        let msg = imap_sync("mail.example.invalid", 993, "user", "pass", "INBOX", 2);
        check!("imap split greeting + fake ok", msg.map(|m| m.contains("uidvalidity 43")).unwrap_or(false));
        let writes = String::from_utf8(tls::writes()).unwrap();
        check!("imap fetch last 2 by seq", writes.contains("FETCH 2:3") && !writes.contains("UID FETCH"));
    }

    // Seeded random: parsers never panic; index round-trips.
    {
        let mut s: u64 = 0x243F6A8885A308D3;
        let mut rnd = move || { s ^= s << 13; s ^= s >> 7; s ^= s << 17; s };
        let alphabet: Vec<char> = "ab|\\\n\r é09".chars().collect();
        let mut ok = true;
        for _ in 0..200 {
            let data: Vec<u8> = (0..(rnd() % 65) as usize).map(|_| rnd() as u8).collect();
            let _ = parse_imap_fetch(&data);
            let _ = parse_uvc_descriptors(&data);
            let _ = map_pack_parse(data.clone());
            let _ = validate_nvram(&data);
            let _ = backup_open("correct horse battery", &data);
            let n = (rnd() % 24) as usize;
            let subj: String = (0..n).map(|_| alphabet[(rnd() as usize) % alphabet.len()]).collect();
            let m = MailHeader { uid: (rnd() % 100000 + 1) as u32, flags: subj.clone(),
                size: rnd() as u32, from: subj.clone(), subject: subj, date: String::new() };
            if mail_index_parse(&mail_index_serialise(7, &[m.clone()])).1 != vec![m] {
                ok = false;
                break;
            }
        }
        check!("seeded random x200", ok);
    }

    let (pass, fail) = selftest();
    check!("in-source selftest", fail == 0 && pass >= 40);
    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 { std::process::exit(1); }
}
