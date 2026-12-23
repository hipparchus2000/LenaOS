//! HTML app permissions and sandbox (Jeff, 16 Dec 2026).
//!
//! Android-like prompts over a capability broker. Every page gets an
//! immutable principal (user, app id, trust tier, signer, code hash,
//! declared capabilities). JavaScript cannot alter it. The browser,
//! filesystem and network layers consult this module on every
//! operation; a path or URL alone is never authority.
//!
//! Trust tiers:
//! - first-party LenaOS apps/games: reserved ids, least-privilege
//!   grants pre-approved, no prompts, still no system-code writes,
//!   other apps' data, raw sockets or arbitrary LAN access;
//! - curated store apps: signed/pinned catalogue identity, declared
//!   capabilities only, dangerous ones prompt just in time;
//! - sideloaded HTML: untrusted document, temporary private storage;
//! - web pages: origin isolation, no local files or LAN by default.
//!
//! FAT has no ACLs, so enforcement lives here and in the brokers.
//! Grants are HMAC-authenticated with a device key in /APPKEY.TXT
//! (itself a protected system file). Offline modification of the card
//! remains possible without secure boot; tampering is detected and
//! grants fail closed. This is a policy boundary in a
//! single-address-space OS, not hardware process isolation.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use spin::Mutex;

use crate::println;

pub const PRIVATE_QUOTA: usize = 16 * 1024 * 1024;
pub const CACHE_QUOTA: usize = 8 * 1024 * 1024;
pub const STORAGE_QUOTA: usize = 5 * 1024 * 1024;
pub const NETWORK_SESSION_QUOTA: u64 = 64 * 1024 * 1024;
pub const NETWORK_RATE_PER_MIN: u32 = 240;
pub const MAX_WEBSOCKETS: usize = 8;
pub const MAX_NOTIFICATIONS_PER_MIN: u32 = 12;

const GRANTS_FILE: &str = "/APPPERM.TXT";
const KEY_FILE: &str = "/APPKEY.TXT";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tier {
    FirstParty,
    Store,
    Sideloaded,
    Web,
}

impl Tier {
    pub fn name(self) -> &'static str {
        match self {
            Tier::FirstParty => "first-party",
            Tier::Store => "store",
            Tier::Sideloaded => "sideloaded",
            Tier::Web => "web",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Principal {
    pub user: String,
    pub app_id: String,
    pub name: String,
    pub tier: Tier,
    pub signer: String,
    pub code_hash: String,
    pub declared: Vec<String>,
    pub source_url: String,
    pub source_path: String,
}

impl Principal {
    pub fn storage_partition(&self) -> String {
        // Partition by user + app identity, never a shared file://
        // origin. Sideloaded documents also include the boot-session
        // nonce: their storage is temporary by design. ':' and '%'
        // are escaped so (user, app) pairs cannot collide across
        // the separator (round 35).
        let user = self.user.replace('%', "%25").replace(':', "%3a");
        let app = self.app_id.replace('%', "%25").replace(':', "%3a");
        if self.tier == Tier::Sideloaded {
            format!("app:{}:{}:session-{}", user, app, session_nonce())
        } else {
            format!("app:{}:{}", user, app)
        }
    }

    pub fn private_root(&self) -> String {
        format!("/APPDATA/{}/{}", short_hash(&self.user), short_hash(&self.app_id))
    }

    pub fn cache_root(&self) -> String {
        format!("/APPCACHE/{}/{}", short_hash(&self.user), short_hash(&self.app_id))
    }

    pub fn trash_root(&self) -> String {
        format!("/TRASH/{}", short_hash(&self.user))
    }

    pub fn collection_root(&self, collection: &str) -> Option<String> {
        let dir = match collection.to_ascii_lowercase().as_str() {
            "documents" => "DOCS",
            "photos" => "PHOTOS",
            "music" => "MUSIC",
            "downloads" => "DOWNLOAD",
            _ => return None,
        };
        Some(format!("/HOME/{}/{}", short_hash(&self.user), dir))
    }

    pub fn declares(&self, cap: &str) -> bool {
        let cap = normalize_capability(cap);
        self.declared
            .iter()
            .any(|d| capability_matches(&normalize_capability(d), &cap))
    }

    /// Effective grant without consuming an allow-once grant.
    pub fn can(&self, cap: &str) -> bool {
        let cap = normalize_capability(cap);
        if cap == "network.none" {
            return true;
        }
        // Never grantable to HTML, whatever a manifest says.
        if never_grantable(&cap) {
            return false;
        }
        if cap == "mail.send" && self.tier != Tier::FirstParty {
            return false;
        }
        if self.tier == Tier::FirstParty {
            return self.declares(&cap);
        }
        if !is_dangerous(&cap) {
            // Normal permissions still have to be declared by store
            // apps. Web/sideloaded pages get private storage and
            // ordinary audio playback only.
            return match self.tier {
                Tier::Store => self.declares(&cap),
                Tier::Sideloaded | Tier::Web => {
                    matches!(cap.as_str(), "storage.private" | "storage.cache" | "audio.playback" | "clipboard.write")
                }
                Tier::FirstParty => unreachable!(),
            };
        }
        // Picker file grants are not manifest declarations: a
        // remembered grant for one non-protected path authorises
        // that path (check_file_* still gate the actual path).
        // Web pages never hold file grants (round 35).
        if cap.starts_with("file.read:") || cap.starts_with("file.write:") {
            if self.tier == Tier::Web {
                return false;
            }
            let path = cap.split_once(':').map(|(_, p)| p).unwrap_or("");
            if is_protected_path(path) {
                return false;
            }
            return grant_mode(self, &cap).is_some_and(|m| m != GrantMode::Deny);
        }
        // Dangerous: store apps must declare it; web/sideloaded may
        // ask in context. Either way a user grant is required.
        if self.tier == Tier::Store && !self.declares(&cap) {
            return false;
        }
        grant_mode(self, &cap).is_some_and(|m| m != GrantMode::Deny)
    }

    /// Check and consume an allow-once grant if that is what
    /// authorised the operation.
    pub fn authorize(&self, cap: &str) -> bool {
        let cap = normalize_capability(cap);
        if !self.can(&cap) {
            return false;
        }
        if self.tier != Tier::FirstParty && is_dangerous(&cap) {
            if grant_mode(self, &cap) == Some(GrantMode::Once) {
                remove_grant(self, &cap);
            }
        }
        true
    }

    /// Ask for a capability. Returns true if already granted;
    /// otherwise records a just-in-time prompt for Settings/serial
    /// and returns false (fail closed, app degrades gracefully).
    pub fn request(&self, cap: &str) -> bool {
        let cap = normalize_capability(cap);
        if self.can(&cap) {
            return true;
        }
        if self.tier == Tier::FirstParty {
            return false; // pre-granted or not offered; never prompt
        }
        // Never queue a prompt the user could approve into a
        // capability can() will always refuse, and never let the
        // generic request path mint file grants: file access is
        // prompted per-file by prompt_file_access, which refuses
        // protected paths, other apps' data and web pages
        // (round 35).
        if !valid_capability(&cap)
            || never_grantable(&cap)
            || cap == "mail.send"
            || cap.starts_with("file.read:")
            || cap.starts_with("file.write:")
        {
            return false;
        }
        if self.tier == Tier::Store && !self.declares(&cap) {
            println!(
                "[permissions] {} requested undeclared {} — denied",
                self.app_id, cap
            );
            return false;
        }
        if grant_mode(self, &cap) == Some(GrantMode::Deny) {
            return false;
        }
        queue_prompt(self, &cap);
        false
    }

    pub fn effective_capabilities(&self) -> Vec<String> {
        let mut out = Vec::new();
        for cap in &self.declared {
            if self.can(cap) && !out.contains(cap) {
                out.push(cap.clone());
            }
        }
        for g in grants_for(self) {
            // Only list what can() would actually authorise: a
            // stored shell/system.write/mail.send grant must not
            // present as effective (round 35).
            if g.mode != GrantMode::Deny
                && self.can(&g.capability)
                && !out.contains(&g.capability)
            {
                out.push(g.capability);
            }
        }
        out.sort();
        out
    }
}

fn session_nonce() -> String {
    static NONCE: Mutex<String> = Mutex::new(String::new());
    let mut n = NONCE.lock();
    if n.is_empty() {
        let mut b = [0u8; 6];
        crate::crypto::rng::fill_bytes(&mut b);
        *n = hex(&b);
    }
    n.clone()
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    // Counted loop (Rattle round 35 attempt 3 mirror);
    // saturating capacity hint.
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for i in 0..bytes.len() {
        let b = bytes[i];
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// sha256::hash requires its input below 2^61 bytes.
/// No feasible string is that long; past it, hash the
/// first 2^61 - 1 bytes rather than panic
/// (Rattle round 35 attempt 3 mirror).
fn hash_input(s: &str) -> &[u8] {
    let bytes = s.as_bytes();
    if bytes.len() >= 2305843009213693952 {
        &bytes[..2305843009213693951]
    } else {
        bytes
    }
}

pub fn short_hash(s: &str) -> String {
    // 8 chars: a FAT 8.3 directory component.
    hex(&crate::crypto::sha256::hash(hash_input(s))[..4])
}

fn hash12(s: &str) -> String {
    hex(&crate::crypto::sha256::hash(hash_input(s))[..6])
}

// ---------------- capability names ----------------

pub fn normalize_capability(cap: &str) -> String {
    let c = cap.trim().to_ascii_lowercase();
    let c = c.strip_suffix(" (optional)").unwrap_or(&c).trim();
    match c {
        "none" | "offline" => "network.none".to_string(),
        "local storage" | "localstorage" | "storage" => "storage.private".to_string(),
        "audio" => "audio.playback".to_string(),
        "notifications (optional)" => "notifications".to_string(),
        "photo" | "photos" => "photos.read_selected".to_string(),
        "documents" => "documents.read_selected".to_string(),
        "music" => "music.read_library".to_string(),
        "location" => "location.coarse".to_string(),
        "clipboard" => "clipboard.write".to_string(),
        "network" | "internet" => "network.web".to_string(),
        // LenaAI (1.1): manifests declare `ai`; the broker
        // capability is `ai.local` (dangerous: store apps
        // prompt just in time, web/sideloaded never hold it
        // through the bridge — see ai::lenaai).
        "ai" => "ai.local".to_string(),
        other => other.to_string(),
    }
}

/// Capabilities no HTML principal may ever hold.
fn never_grantable(cap: &str) -> bool {
    matches!(
        cap,
        "system.write" | "credentials.raw" | "network.raw" | "shell" | "process.launch"
    )
}

/// A normalised capability safe to store in the pipe-delimited
/// grant file and to print: bounded, no field/line separators,
/// no controls. File paths may contain spaces (FAT names do);
/// other capabilities may not (round 35: a capability carrying
/// '|' or a newline forged extra HMAC-signed grant lines).
fn valid_capability(cap: &str) -> bool {
    if cap.is_empty() || cap.len() > 256 {
        return false;
    }
    if cap.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'|') {
        return false;
    }
    if let Some(path) = cap
        .strip_prefix("file.read:")
        .or_else(|| cap.strip_prefix("file.write:"))
    {
        return canonical_path(path).is_some();
    }
    cap.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

/// A grant-file field (user/app/signer): bounded, no separators.
fn valid_field(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'|')
}

/// Strip controls before a catalogue/principal string reaches
/// the serial log or Settings (terminal-escape injection).
fn sanitize_log(s: &str) -> String {
    s.chars()
        .map(|c| if (c as u32) < 0x20 || c as u32 == 0x7f { '?' } else { c })
        .collect()
}

pub fn normalize_capabilities(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // Bounded: a corrupt catalogue line must not mint an
    // unbounded declared list (round 35).
    for part in raw.split([',', ';']).take(128) {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let n = normalize_capability(p);
        if valid_capability(&n) && !out.contains(&n) && out.len() < 64 {
            out.push(n);
        }
    }
    // storage.private always present; empty split out
    // first (Rattle round 35 attempt 4 mirror). Same
    // result: an empty list does not contain it.
    if out.is_empty() {
        out.push("storage.private".to_string());
    } else if !out.iter().any(|c| c == "storage.private") {
        out.push("storage.private".to_string());
    }
    out
}

fn capability_matches(granted: &str, wanted: &str) -> bool {
    if granted == wanted {
        return true;
    }
    // Collection hierarchy: manage > modify/delete > read_library >
    // read_selected; add is separate (add-only must not imply read).
    for coll in ["documents", "photos", "music", "downloads"] {
        let g = granted.strip_prefix(&format!("{}.", coll));
        let w = wanted.strip_prefix(&format!("{}.", coll));
        if let (Some(g), Some(w)) = (g, w) {
            return match (g, w) {
                ("manage", "manage" | "modify" | "delete" | "read_library" | "read_selected" | "add") => true,
                ("modify", "read_library" | "read_selected" | "add") => true,
                ("delete", "read_library" | "read_selected") => true,
                ("read_library", "read_selected") => true,
                _ => false,
            };
        }
    }
    // A declared origin covers exactly that origin; network.web is
    // handled in check_network, not as a wildcard here.
    false
}

pub fn is_dangerous(cap: &str) -> bool {
    let cap = normalize_capability(cap);
    // A single declared HTTPS origin is a normal install-time
    // permission (shown in the store); general web and LAN are not.
    if cap.starts_with("network.https:") {
        return false;
    }
    !matches!(
        cap.as_str(),
        "storage.private"
            | "storage.cache"
            | "audio.playback"
            | "network.none"
            | "clipboard.write"
    )
}

pub fn describe_capability(cap: &str) -> String {
    let cap = normalize_capability(cap);
    if let Some(host) = cap.strip_prefix("network.https:") {
        return format!("contact {}", host);
    }
    if let Some(host) = cap.strip_prefix("network.lan:") {
        return format!("contact {} on your local network", host);
    }
    if let Some(path) = cap.strip_prefix("file.read:") {
        return format!("read {}", path);
    }
    if let Some(path) = cap.strip_prefix("file.write:") {
        return format!("change {}", path);
    }
    match cap.as_str() {
        "storage.private" => "use its own private storage".into(),
        "storage.cache" => "use temporary cache storage".into(),
        "notifications" => "show notifications".into(),
        "audio.playback" => "play audio".into(),
        "photos.read_selected" => "see photos you select".into(),
        "photos.read_library" => "see your photo library".into(),
        "photos.add" => "add photos (without changing existing ones)".into(),
        "photos.modify" => "change your photos".into(),
        "photos.delete" => "delete your photos".into(),
        "documents.read_selected" => "see documents you select".into(),
        "documents.read_library" => "see your documents".into(),
        "documents.add" => "add documents (without changing existing ones)".into(),
        "documents.modify" => "change your documents".into(),
        "documents.delete" => "delete your documents".into(),
        "music.read_library" => "see your music library".into(),
        "downloads.add" => "save files to Downloads".into(),
        "network.web" => "contact websites on the internet".into(),
        "camera" => "use the camera".into(),
        "microphone" => "use the microphone".into(),
        "location.coarse" => "use approximate location".into(),
        "location.precise" => "use precise location".into(),
        "contacts.read" => "read contacts".into(),
        "contacts.write" => "change contacts".into(),
        "calendar.read" => "read your calendar".into(),
        "calendar.write" => "change your calendar".into(),
        "clipboard.read" => "read the clipboard".into(),
        "clipboard.write" => "copy to the clipboard".into(),
        "print" => "print (through the print dialog)".into(),
        "share" => "share through the system sheet".into(),
        "background" => "run in the background".into(),
        "mail.compose" => "prepare an email draft for you to review".into(),
        "mail.send" => "send email as you".into(),
        "home.control" => "request home-control actions".into(),
        "ai.local" => "use the local AI model".into(),
        "ai.escalate" => {
            "ask a datacentre you configured when local AI is unsure (test feature)".into()
        }
        other => other.replace('.', " "),
    }
}

// ---------------- first-party manifest ----------------

struct FirstParty {
    id: &'static str,
    name: &'static str,
    caps: &'static [&'static str],
}

const OFFICE_CAPS: &[&str] = &[
    "storage.private",
    "storage.cache",
    "documents.read_library",
    "documents.add",
    "documents.modify",
    "downloads.add",
    "clipboard.read",
    "clipboard.write",
    "print",
    "share",
];
const GAME_CAPS: &[&str] = &["storage.private", "audio.playback"];
/// LenaAI (1.1): Writer (summarise/rewrite selection) and
/// Spreadsheet (explain formula) are the first proof apps, so
/// only they are pre-granted `ai.local`. The rest of the
/// office suite is not — least privilege until a real use
/// lands there.
const WRITER_CAPS: &[&str] = &[
    "storage.private",
    "storage.cache",
    "documents.read_library",
    "documents.add",
    "documents.modify",
    "downloads.add",
    "clipboard.read",
    "clipboard.write",
    "print",
    "share",
    "ai.local",
];
const SHEET_CAPS: &[&str] = WRITER_CAPS;

fn first_party_for_file(file: &str) -> Option<FirstParty> {
    let f = file.to_ascii_uppercase();
    let (id, name, caps): (&str, &str, &[&str]) = match f.as_str() {
        "RICHTEXT-EDITOR.HTML" | "RICHTEXT.HTM" | "WRITE.HTM" | "WRITER.HTML" => {
            ("org.lenaos.writer", "Writer", WRITER_CAPS)
        }
        "SHEET.HTML" | "SHEET.HTM" => ("org.lenaos.spreadsheet", "Spreadsheet", SHEET_CAPS),
        "SLIDES.HTML" | "SLIDES.HTM" => ("org.lenaos.slides", "Slides", OFFICE_CAPS),
        "DRAW.HTML" | "DRAW.HTM" => ("org.lenaos.draw", "Draw", OFFICE_CAPS),
        "MATH.HTML" | "MATH.HTM" => ("org.lenaos.math", "Math", OFFICE_CAPS),
        "BASE.HTML" | "BASE.HTM" => ("org.lenaos.base", "Base", OFFICE_CAPS),
        "CALC.HTML" | "CALC.HTM" => (
            "org.lenaos.calculator",
            "Calculator",
            &["storage.private", "clipboard.write"],
        ),
        "CALENDAR.HTML" | "CALENDAR.HTM" | "CALEN.HTM" => (
            "org.lenaos.calendar",
            "Calendar",
            &[
                "storage.private",
                "calendar.read",
                "calendar.write",
                "notifications",
                "downloads.add",
            ],
        ),
        "NOTES.HTML" | "NOTES.HTM" => (
            "org.lenaos.notes",
            "Notes",
            &["storage.private", "clipboard.read", "clipboard.write", "downloads.add"],
        ),
        "WEATHER.HTML" | "WEATHER.HTM" | "WEATH.HTM" => (
            "org.lenaos.weather",
            "Weather",
            &[
                "storage.private",
                "network.https:api.open-meteo.com",
                "downloads.add",
            ],
        ),
        "CLOCK.HTML" | "CLOCK.HTM" => (
            "org.lenaos.clock",
            "Clock",
            &["storage.private", "notifications", "audio.playback"],
        ),
        "PHOTOS.HTML" | "PHOTOS.HTM" | "PHOTO.HTM" => (
            "org.lenaos.photos",
            "Photos",
            &[
                "storage.private",
                "photos.manage",
                "camera",
                "downloads.add",
                "share",
            ],
        ),
        "MUSIC.HTML" | "MUSIC.HTM" => (
            "org.lenaos.music",
            "Music",
            &["storage.private", "music.read_library", "audio.playback"],
        ),
        "EMAIL.HTML" | "EMAIL.HTM" => (
            "org.lenaos.email",
            "Email",
            &[
                "storage.private",
                "mail.send",
                "mail.compose",
                "contacts.read",
                "downloads.add",
                "clipboard.read",
                "clipboard.write",
            ],
        ),
        "COMPOSER.HTML" | "COMPOSER.HTM" => (
            "org.lenaos.composer",
            "Composer",
            &[
                "storage.private",
                "storage.cache",
                "audio.playback",
                "downloads.add",
                "clipboard.write",
                "share",
            ],
        ),
        // Settings system webapp (1.1 slice B): identity is
        // granted in principal_for_url_with_hash only for
        // the signed-manifest hash at the exact system
        // path; this row just names the caps.
        "SETTINGS.HTML" => (
            "org.lenaos.settings",
            "Settings",
            &["settings.read", "settings.write", "notifications"],
        ),
        "COMPANION.HTML" => (
            "org.lenaos.companion",
            "Companion",
            &["storage.private", "notifications"],
        ),
        "STORE.HTM" | "STORE.HTML" => (
            "org.lenaos.store",
            "App Store",
            &["storage.private", "store.manage"],
        ),
        "APPS.HTML" | "APPS.HTM" => (
            "org.lenaos.launcher",
            "Apps",
            &["storage.private"],
        ),
        _ => return None,
    };
    Some(FirstParty { id, name, caps })
}

fn game_id(file: &str) -> Option<(String, String)> {
    let f = file.to_ascii_uppercase();
    let stem = f
        .strip_suffix(".HTML")
        .or_else(|| f.strip_suffix(".HTM"))?
        .to_ascii_lowercase();
    let known = [
        "backgammon", "blocks", "capy-kart", "capybara-castle", "chess",
        "chicken-darts", "decision", "game2048", "invaders", "mahjong",
        "minesweeper", "platform", "snake", "solitaire", "sudoku",
        "backg", "block", "kart", "capy", "darts", "decis", "g2048",
        "backgamm", "capy-kar", "capybara", "chicken-", "mineswee",
        "solitair", "platform", "decision",
        "invad", "mahj", "mines", "platf", "solit", "sudok",
    ];
    if known.contains(&stem.as_str()) {
        Some((format!("org.lenaos.game.{}", stem), stem))
    } else {
        None
    }
}

pub fn first_party_apps() -> Vec<Principal> {
    let user = current_username();
    let files = [
        "richtext-editor.html", "sheet.html", "slides.html", "draw.html",
        "math.html", "base.html", "calc.html", "calendar.html", "notes.html",
        "weather.html", "clock.html", "photos.html", "music.html",
        "email.html", "composer.html", "store.htm",
    ];
    let mut out = Vec::new();
    for f in files {
        if let Some(fp) = first_party_for_file(f) {
            out.push(Principal {
                user: user.clone(),
                app_id: fp.id.to_string(),
                name: fp.name.to_string(),
                tier: Tier::FirstParty,
                signer: "lenaos-system".to_string(),
                code_hash: String::new(),
                declared: fp.caps.iter().map(|c| c.to_string()).collect(),
                source_url: String::new(),
                source_path: String::new(),
            });
        }
    }
    out
}

fn current_username() -> String {
    crate::users::current_user()
        .map(|u| u.username)
        .unwrap_or_else(|| "guest".to_string())
}

// ---------------- principal resolution ----------------

pub struct UrlParts {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_url(url: &str) -> Option<UrlParts> {
    if url.len() > 8192 || url.bytes().any(|b| b < 0x20 || b == 0x7f || b == b' ') {
        return None; // CRLF / control / space injection (round 35)
    }
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme.is_empty()
        || !scheme.as_bytes()[0].is_ascii_alphabetic()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return None; // userinfo: parser-differential risk, reject
    }
    // Port: digits only, in range. An overflowing port used to
    // become 0 and then the scheme default, so :99999 silently
    // meant :443 to the declared-origin check (round 35).
    let parse_port = |p: &str| -> Option<u16> {
        if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse::<u16>().ok()
    };
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        // IPv6 literal: host inside brackets, optional :port after,
        // nothing else.
        let (h, tail) = rest.split_once(']')?;
        let p = if tail.is_empty() {
            0
        } else {
            parse_port(tail.strip_prefix(':')?)?
        };
        (h.to_ascii_lowercase(), p)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_ascii_lowercase(), parse_port(p)?)
    } else {
        (authority.to_ascii_lowercase(), 0)
    };
    let host = host.trim_end_matches('.').to_string();
    if scheme != "file" {
        // Hostname / IPv4 / IPv6-literal characters only, no empty
        // labels: "exa mple.com", "a..b" and friends are not hosts
        // any resolver here should be asked about (round 35).
        let ipv6 = host.contains(':');
        if host.is_empty()
            || host.len() > 253
            || host.starts_with('.')
            || host.contains("..")
            || !host.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'-' | b'.')
                    || (ipv6 && b == b':')
            })
        {
            return None;
        }
    }
    let path = path.split(['?', '#']).next().unwrap_or("/").to_string();
    Some(UrlParts {
        scheme,
        host,
        port,
        path: if path.is_empty() { "/".into() } else { path },
    })
}

fn file_path_of(url: &str) -> Option<String> {
    let p = parse_url(url)?;
    if p.scheme != "file" {
        return None;
    }
    // A file: authority other than empty/localhost is not a local
    // path: file://evil.example/APPS/SHEET.HTML must not resolve
    // as the system copy (round 35).
    if !p.host.is_empty() && p.host != "localhost" && (p.path != "/" && !p.path.is_empty()) {
        return None;
    }
    if (p.path.is_empty() || p.path == "/") && !p.host.is_empty() && p.host != "localhost" {
        Some(format!("/{}", p.host))
    } else {
        Some(percent_decode(&p.path))
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(
                core::str::from_utf8(&b[i + 1..i + 3]).unwrap_or(""),
                16,
            ) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Canonicalise a disk path: absolute, `.`/`..` resolved, no NUL,
/// backslash, drive prefix or FAT 8.3 `~` alias components.
pub fn canonical_path(path: &str) -> Option<String> {
    if path.contains('\0') || path.contains('\\') {
        return None;
    }
    let decoded = percent_decode(path);
    // Percent-decoding must not smuggle what the raw check
    // refused: %00, %5c and other controls (round 35).
    if decoded.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return None;
    }
    if decoded.len() >= 2 && decoded.as_bytes()[1] == b':' {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    for part in decoded.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            p => {
                // Trailing dot/space and all-dot components are
                // FAT/Windows aliases: APPKEY.TXT. must not slip
                // past the protected-path list (round 35).
                if p.contains('~')
                    || p.contains(':')
                    || p.ends_with('.')
                    || p.ends_with(' ')
                    || p.bytes().all(|b| b == b'.')
                {
                    return None;
                }
                parts.push(p.to_string());
            }
        }
    }
    Some(format!("/{}", parts.join("/")))
}

fn path_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn path_under(path: &str, root: &str) -> bool {
    let p = path.to_ascii_uppercase();
    let r = root.trim_end_matches('/').to_ascii_uppercase();
    p == r || p.starts_with(&format!("{}/", r))
}

/// System files no app may read at all, picker grant or not:
/// keys, credentials, grant/settings stores (round 35 split
/// from is_protected_path so first-party code under /APPS etc.
/// stays readable while these never are).
fn is_secret_path(path: &str) -> bool {
    let Some(p) = canonical_path(path) else {
        return true;
    };
    is_secret_canonical(&p)
}

/// Root-level system files no app may read, write, delete
/// or be prompted for — credentials, trust roots, config
/// and state. Slice-D pen test: this list missed the
/// bundle-2 credential files (/WG.TXT WireGuard keys,
/// /VNC.TXT DES key, /SMB.TXT, /DRIVE.TXT, /FACEPIN.TXT),
/// so an app could prompt for — or claim as its own
/// source and read — another service's keys. Keep in step
/// with boot_disk::is_system_path's SYSTEM_FILES.
const SECRET_ROOT_FILES: &[&str] = &[
    "/KERNEL.ELF",
    "/KERNEL.BAK",
    "/SETTINGS.CFG",
    "/DISPLAY.CFG",
    "/BUNDLE2.TXT",
    "/USERS.TXT",
    "/JOBS.TXT",
    "/JOBS.LOG",
    "/WEBSTOR.TXT",
    "/COOKIES.TXT",
    "/APPPERM.TXT",
    "/APPKEY.TXT",
    "/STOREKEY.TXT",
    "/STOREVER.TXT",
    "/OTAKEY.TXT",
    "/OTASTATE.TXT",
    "/SETUP.TXT",
    "/VAULT.IMG",
    "/BACKUP.BIN",
    "/BACKUP.TXT",
    "/BACKUP.TMP",
    "/KNOWLEDG.LKB",
    "/KNOWLEDG.IDX",
    "/KNOWLEDG.CFG",
    "/WG.TXT",
    "/VNC.TXT",
    "/SMB.TXT",
    "/DRIVE.TXT",
    "/FACEPIN.TXT",
    "/NOTIFY.TXT",
    "/PODCAST.TXT",
    "/HANGLOG.TXT",
    "/MANIFEST.TXT",
    "/TOKENS.BIN",
];

fn is_secret_canonical(p: &str) -> bool {
    let upper = p.to_ascii_uppercase();
    if SECRET_ROOT_FILES.contains(&upper.as_str()) {
        return true;
    }
    // Root-level executables / model weights / disk images
    // are system files (mirrors boot_disk policy): an app
    // must not prompt its way into /QWEN.GGUF or a root
    // .IMG/.ELF/.EFI either.
    let rest = upper.strip_prefix('/').unwrap_or(&upper);
    !rest.contains('/')
        && [".EFI", ".GGUF", ".ELF", ".IMG"]
            .iter()
            .any(|ext| rest.ends_with(ext))
}

pub fn is_protected_path(path: &str) -> bool {
    let Some(p) = canonical_path(path) else {
        return true;
    };
    let upper = p.to_ascii_uppercase();
    for root in [
        "/EFI", "/APPS", "/GAMES", "/STORE", "/SYNC", "/KNOWLEDGE",
        "/DATA", // second-drive mount point is not app-writable
        "/LINUX",
    ] {
        if path_under(&upper, root) {
            return true;
        }
    }
    is_secret_canonical(&p)
}

struct InstalledEntry {
    id: String,
    file: String,
    version: String,
    sha256: String,
    permissions: String,
    name: String,
}

fn installed_entries() -> Vec<InstalledEntry> {
    // Registry is the audit trail; catalogue supplies file/name.
    let reg = crate::fs::boot_disk::read_file("/APPS/ADDED/REG.TXT")
        .map(|d| String::from_utf8_lossy(&d).into_owned())
        .unwrap_or_default();
    let catalog = crate::fs::boot_disk::read_file("/STORE/CATALOG.TXT")
        .map(|d| String::from_utf8_lossy(&d).into_owned())
        .unwrap_or_default();
    let mut cat: BTreeMap<String, (String, String)> = BTreeMap::new();
    for line in catalog.lines().take(512) {
        let p: Vec<&str> = line.trim().split('|').collect();
        // File must be a bare leaf name: a catalogue entry naming
        // ../SHEET.HTML must not borrow another app's identity.
        if p.len() >= 6
            && valid_field(p[0])
            && !p[1].contains('/')
            && !p[1].contains('\\')
            && valid_leaf(p[1])
        {
            cat.insert(
                p[0].to_string(),
                (p[1].to_string(), sanitize_log(p[5])),
            );
        }
    }
    let mut out = Vec::new();
    for line in reg.lines().take(512) {
        let p: Vec<&str> = line.trim().split('|').collect();
        if p.len() >= 4 && valid_field(p[0]) && out.len() < 256 {
            if let Some((file, name)) = cat.get(p[0]) {
                out.push(InstalledEntry {
                    id: p[0].to_string(),
                    file: file.clone(),
                    version: p[1].to_string(),
                    sha256: p[2].to_string(),
                    permissions: p[3].to_string(),
                    name: name.clone(),
                });
            }
        }
    }
    out
}

pub fn principal_for_url(url: &str) -> Principal {
    principal_for_url_with_hash(url, "")
}

pub fn principal_for_url_with_hash(url: &str, code_hash: &str) -> Principal {
    let user = current_username();
    if let Some(path) = file_path_of(url) {
        let canon = canonical_path(&path).unwrap_or_else(|| "/".to_string());
        let file = canon.rsplit('/').next().unwrap_or("").to_string();
        let upper = canon.to_ascii_uppercase();

        // Installed store app: identity from registry + catalogue,
        // never from the page itself. Hash mismatch quarantines it
        // to the sideloaded tier.
        if path_under(&upper, "/APPS/ADDED") {
            for e in installed_entries() {
                if file.eq_ignore_ascii_case(&e.file) {
                    // No hash presented = not verified = not store
                    // tier; a mismatch quarantines outright and
                    // must not fall through to first-party by
                    // filename (a tampered SHEET.HTML in ADDED
                    // used to elevate) (round 35).
                    if code_hash.is_empty()
                        || e.sha256.is_empty()
                        || !code_hash.eq_ignore_ascii_case(&e.sha256)
                    {
                        println!(
                            "[permissions] {} hash unverified/mismatch — quarantined to sideloaded",
                            sanitize_log(&e.id)
                        );
                        return Principal {
                            user,
                            app_id: format!("doc-{}", hash12(&upper)),
                            name: file,
                            tier: Tier::Sideloaded,
                            signer: "unsigned".to_string(),
                            code_hash: code_hash.to_string(),
                            declared: alloc::vec!["storage.private".to_string()],
                            source_url: url.to_string(),
                            source_path: canon,
                        };
                    }
                    return Principal {
                        user,
                        app_id: e.id.clone(),
                        name: e.name.clone(),
                        tier: Tier::Store,
                        signer: "lenaos-store".to_string(),
                        code_hash: e.sha256.clone(),
                        declared: normalize_capabilities(&e.permissions),
                        source_url: url.to_string(),
                        source_path: canon,
                    };
                }
            }
        }

        // First-party: only from system locations (or the root 8.3
        // copies the test/gallery images use). A copy in Downloads
        // or private data is sideloaded, not first-party.
        // /APPS/ADDED is the store/sideload area, never a
        // first-party location: an unregistered SHEET.HTML there
        // is sideloaded, not Writer (round 35).
        // Root-level file (no '/' past the leading one).
        // get(), not [1..]: an empty upper must fail
        // closed here, not panic (attempt 3 mirror).
        let root_level = upper.get(1..).is_some_and(|rest| !rest.contains('/'));
        let system_location = (path_under(&upper, "/APPS")
            && !path_under(&upper, "/APPS/ADDED"))
            || path_under(&upper, "/GAMES")
            || path_under(&upper, "/STORE")
            || root_level;
        // Settings system webapp: a page named settings.html
        // is Settings only at the exact bundled path with
        // the signed manifest's code hash. A copy elsewhere
        // (root, Downloads) or a tampered bundle page is
        // sideloaded, never first-party (slice B).
        if file.eq_ignore_ascii_case("settings.html") {
            let exact_path = upper == "/APPS/SETTINGS.HTML";
            if exact_path
                && super::system_webapp::is_verified_settings_code(code_hash)
            {
                return Principal {
                    user,
                    app_id: String::from(super::system_webapp::SETTINGS_ID),
                    name: String::from("Settings"),
                    tier: Tier::FirstParty,
                    signer: "lenaos-system-webapp".to_string(),
                    code_hash: code_hash.to_string(),
                    declared: alloc::vec![
                        "settings.read".to_string(),
                        "settings.write".to_string(),
                        "notifications".to_string(),
                    ],
                    source_url: url.to_string(),
                    source_path: canon,
                };
            }
            println!(
                "[permissions] settings.html at {} hash unverified — quarantined to sideloaded",
                sanitize_log(&canon)
            );
            return Principal {
                user,
                app_id: format!("doc-{}", hash12(&upper)),
                name: file,
                tier: Tier::Sideloaded,
                signer: "unsigned".to_string(),
                code_hash: code_hash.to_string(),
                declared: alloc::vec!["storage.private".to_string()],
                source_url: url.to_string(),
                source_path: canon,
            };
        }
        if system_location {
            if let Some(fp) = first_party_for_file(&file) {
                return Principal {
                    user,
                    app_id: fp.id.to_string(),
                    name: fp.name.to_string(),
                    tier: Tier::FirstParty,
                    signer: "lenaos-system".to_string(),
                    code_hash: code_hash.to_string(),
                    declared: fp.caps.iter().map(|c| c.to_string()).collect(),
                    source_url: url.to_string(),
                    source_path: canon,
                };
            }
            if path_under(&upper, "/GAMES") || root_level {
                if let Some((id, name)) = game_id(&file) {
                    return Principal {
                        user,
                        app_id: id,
                        name,
                        tier: Tier::FirstParty,
                        signer: "lenaos-system".to_string(),
                        code_hash: code_hash.to_string(),
                        declared: GAME_CAPS.iter().map(|c| c.to_string()).collect(),
                        source_url: url.to_string(),
                        source_path: canon,
                    };
                }
            }
        }

        return Principal {
            user,
            app_id: format!("doc-{}", hash12(&upper)),
            name: file,
            tier: Tier::Sideloaded,
            signer: "unsigned".to_string(),
            code_hash: code_hash.to_string(),
            declared: alloc::vec!["storage.private".to_string()],
            source_url: url.to_string(),
            source_path: canon,
        };
    }

    if let Some(p) = parse_url(url) {
        if p.scheme == "http" || p.scheme == "https" {
            // Origin identity includes a non-default port:
            // https://example.com:8443 is a different principal
            // (storage + grants) from :443 (round 35).
            let default_port = if p.scheme == "https" { 443 } else { 80 };
            let host_disp = if p.host.contains(':') {
                format!("[{}]", p.host)
            } else {
                p.host.clone()
            };
            let origin = if p.port == 0 || p.port == default_port {
                format!("{}://{}", p.scheme, host_disp)
            } else {
                format!("{}://{}:{}", p.scheme, host_disp, p.port)
            };
            return Principal {
                user,
                app_id: format!("web-{}", hash12(&origin)),
                name: p.host.clone(),
                tier: Tier::Web,
                signer: "web-origin".to_string(),
                code_hash: String::new(),
                declared: alloc::vec!["storage.private".to_string()],
                source_url: url.to_string(),
                source_path: String::new(),
            };
        }
    }

    Principal {
        user,
        app_id: format!("doc-{}", hash12(url)),
        name: "document".to_string(),
        tier: Tier::Sideloaded,
        signer: "unsigned".to_string(),
        code_hash: String::new(),
        declared: alloc::vec!["storage.private".to_string()],
        source_url: url.to_string(),
        source_path: String::new(),
    }
}

// ---------------- grants ----------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GrantMode {
    Once,
    WhileUsing,
    Always,
    Deny,
}

impl GrantMode {
    pub fn name(self) -> &'static str {
        match self {
            GrantMode::Once => "once",
            GrantMode::WhileUsing => "while",
            GrantMode::Always => "always",
            GrantMode::Deny => "deny",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "once" | "allow-once" => Some(GrantMode::Once),
            "while" | "while-using" | "session" => Some(GrantMode::WhileUsing),
            "always" | "allow" => Some(GrantMode::Always),
            "deny" | "never" => Some(GrantMode::Deny),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct Grant {
    pub user: String,
    pub app_id: String,
    pub signer: String,
    pub capability: String,
    pub mode: GrantMode,
}

static SESSION_GRANTS: Mutex<Vec<Grant>> = Mutex::new(Vec::new());
static PERSISTED: Mutex<Option<Vec<Grant>>> = Mutex::new(None);

fn device_key(create: bool) -> Option<Vec<u8>> {
    if let Some(data) = crate::fs::boot_disk::read_file(KEY_FILE) {
        let text = String::from_utf8_lossy(&data);
        // Exactly 64 hex digits and nothing else: filtering hex
        // out of arbitrary junk accepted a corrupt key file that
        // happened to embed 64 hex characters (round 35).
        let hexs = text.trim();
        if hexs.len() == 64 && hexs.bytes().all(|b| b.is_ascii_hexdigit()) {
            let hexs = hexs.to_string();
            let mut out = Vec::new();
            let b = hexs.as_bytes();
            // Counted loop + get() (attempt 3 mirror).
            // Same pairs, same parse.
            for i in 0..32 {
                let pair = b.get(i * 2..i * 2 + 2)?;
                out.push(u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok()?);
            }
            return Some(out);
        }
        return None; // present but corrupt: fail closed
    }
    if !create {
        return None;
    }
    let mut key = alloc::vec![0u8; 32];
    crate::crypto::rng::fill_bytes(&mut key);
    if with_system_broker(|| {
        crate::fs::boot_disk::write_file(KEY_FILE, format!("{}\n", hex(&key)).as_bytes())
    }) {
        Some(key)
    } else {
        None
    }
}

/// Key for wrapping the scheduled-backup passphrase. Derived
/// from the device key; the device key itself never leaves.
pub fn backup_wrap_key() -> Option<Vec<u8>> {
    let key = device_key(true)?;
    // hmac length bound (attempt 3 mirror): a device
    // key is 32 bytes; anything near 2^61 fails closed.
    if key.len() >= 2305843009213693952 {
        return None;
    }
    Some(crate::crypto::sha256::hmac(&key, b"lenaos-backup-schedule-v1").to_vec())
}

fn grants_body(grants: &[Grant]) -> String {
    let mut body = String::from("# LenaOS app permission grants v1\n");
    for g in grants {
        if g.mode == GrantMode::WhileUsing {
            continue;
        }
        body.push_str(&format!(
            "{}|{}|{}|{}|{}\n",
            g.user,
            g.app_id,
            g.signer,
            g.capability,
            g.mode.name()
        ));
    }
    body
}

/// HMAC comparison without early exit on the first differing
/// byte (the grant file is attacker-modifiable offline).
fn mac_matches(key: &[u8], body: &[u8], mac: &str) -> bool {
    // hmac length bound (attempt 3 mirror): fail
    // closed past 2^61 bytes.
    if key.len() >= 2305843009213693952
        || body.len() >= 2305843009213693952 - 64
    {
        return false;
    }
    let expect = hex(&crate::crypto::sha256::hmac(key, body));
    let mac = mac.to_ascii_lowercase();
    if mac.len() != expect.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in mac.bytes().zip(expect.bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn load_persisted() -> Vec<Grant> {
    let mut slot = PERSISTED.lock();
    if let Some(g) = slot.as_ref() {
        return g.clone();
    }
    let mut out = Vec::new();
    if let Some(data) = crate::fs::boot_disk::read_file(GRANTS_FILE) {
        let text = String::from_utf8_lossy(&data).into_owned();
        let (body, mac) = match text.rsplit_once("#hmac=") {
            Some((b, m)) => (b.to_string(), m.trim().to_string()),
            None => (String::new(), String::new()),
        };
        match device_key(false) {
            Some(key) if mac_matches(&key, body.as_bytes(), &mac) => {
                for line in body.lines().take(4096) {
                    let p: Vec<&str> = line.trim().split('|').collect();
                    if p.len() == 5
                        && valid_field(p[0])
                        && valid_field(p[1])
                        && valid_field(p[2])
                        && valid_capability(&normalize_capability(p[3]))
                        && out.len() < 2048
                    {
                        if let Some(mode) = GrantMode::parse(p[4]) {
                            out.push(Grant {
                                user: p[0].to_string(),
                                app_id: p[1].to_string(),
                                signer: p[2].to_string(),
                                capability: normalize_capability(p[3]),
                                mode,
                            });
                        }
                    }
                }
            }
            _ => {
                println!("[permissions] grant file failed authentication — ignoring all grants");
            }
        }
    }
    *slot = Some(out.clone());
    out
}

fn save_persisted(grants: &[Grant]) {
    let body = grants_body(grants);
    // The in-memory decision applies for this session even when
    // persistence fails (corrupt key / write error): a Deny or a
    // revoke that silently did not take effect until reboot is
    // the dangerous direction (round 35). The old file, if any,
    // still wins on next boot — logged, fail-visible.
    *PERSISTED.lock() = Some(
        grants
            .iter()
            .filter(|g| g.mode != GrantMode::WhileUsing)
            .cloned()
            .collect(),
    );
    let Some(key) = device_key(true) else {
        println!("[permissions] no device key — grants not persisted");
        return;
    };
    // hmac length bound (attempt 3 mirror): session
    // cache above already holds the decision; past
    // 2^61 bytes, log and skip persistence, as on
    // no key.
    if key.len() >= 2305843009213693952
        || body.len() >= 2305843009213693952 - 64
    {
        println!("[permissions] grant body too large — grants not persisted");
        return;
    }
    let mac = hex(&crate::crypto::sha256::hmac(&key, body.as_bytes()));
    let text = format!("{}#hmac={}\n", body, mac);
    if !with_system_broker(|| crate::fs::boot_disk::write_file(GRANTS_FILE, text.as_bytes())) {
        println!("[permissions] grant file write failed — session only");
    }
}

fn grants_for(p: &Principal) -> Vec<Grant> {
    let mut out: Vec<Grant> = load_persisted()
        .into_iter()
        .filter(|g| g.user == p.user && g.app_id == p.app_id && g.signer == p.signer)
        .collect();
    out.extend(
        SESSION_GRANTS
            .lock()
            .iter()
            .filter(|g| g.user == p.user && g.app_id == p.app_id && g.signer == p.signer)
            .cloned(),
    );
    out
}

fn grant_mode(p: &Principal, cap: &str) -> Option<GrantMode> {
    // Session (while-using / deny) decisions win over persisted.
    for g in SESSION_GRANTS.lock().iter().rev() {
        if g.user == p.user && g.app_id == p.app_id && g.signer == p.signer
            && capability_matches(&g.capability, cap)
        {
            return Some(g.mode);
        }
    }
    for g in load_persisted().iter().rev() {
        if g.user == p.user && g.app_id == p.app_id && g.signer == p.signer
            && capability_matches(&g.capability, cap)
        {
            return Some(g.mode);
        }
    }
    None
}

pub fn set_grant(p: &Principal, cap: &str, mode: GrantMode) {
    let cap = normalize_capability(cap);
    // Refuse grants that can never authorise, that would forge
    // grant-file lines, or that hand a web page / any app a
    // protected path (round 35).
    if !valid_capability(&cap)
        || !valid_field(&p.user)
        || !valid_field(&p.app_id)
        || !valid_field(&p.signer)
        || never_grantable(&cap)
        || (cap == "mail.send" && p.tier != Tier::FirstParty)
        || ((cap.starts_with("file.read:") || cap.starts_with("file.write:"))
            && (p.tier == Tier::Web
                || is_protected_path(cap.split_once(':').map(|(_, x)| x).unwrap_or(""))))
    {
        println!(
            "[permissions] refused grant {} {} for {}",
            sanitize_log(&p.app_id),
            sanitize_log(&cap),
            sanitize_log(&p.user)
        );
        return;
    }
    // A fresh decision supersedes a spent allow-once grace entry.
    ONCE_SPENT
        .lock()
        .retain(|(u, a, c, _)| !(u == &p.user && a == &p.app_id && c == &cap));
    let grant = Grant {
        user: p.user.clone(),
        app_id: p.app_id.clone(),
        signer: p.signer.clone(),
        capability: cap.clone(),
        mode,
    };
    if mode == GrantMode::WhileUsing {
        let mut s = SESSION_GRANTS.lock();
        s.retain(|g| {
            !(g.user == p.user && g.app_id == p.app_id && g.signer == p.signer && g.capability == cap)
        });
        s.push(grant);
        return;
    }
    // Latest decision wins across both lists: a persisted
    // Deny/Always must not be shadowed by an earlier session
    // while-using grant for the same capability (round 35).
    SESSION_GRANTS.lock().retain(|g| {
        !(g.user == p.user && g.app_id == p.app_id && g.signer == p.signer && g.capability == cap)
    });
    let mut grants: Vec<Grant> = load_persisted()
        .into_iter()
        .filter(|g| {
            !(g.user == p.user && g.app_id == p.app_id && g.signer == p.signer && g.capability == cap)
        })
        .collect();
    grants.push(grant);
    save_persisted(&grants);
    println!(
        "[permissions] {} {} {} for {}",
        sanitize_log(&p.app_id),
        mode.name(),
        sanitize_log(&cap),
        sanitize_log(&p.user)
    );
}

pub fn remove_grant(p: &Principal, cap: &str) {
    remove_grant_inner(p, cap, true);
}

fn remove_grant_inner(p: &Principal, cap: &str, clear_spent: bool) {
    let cap = normalize_capability(cap);
    SESSION_GRANTS.lock().retain(|g| {
        !(g.user == p.user && g.app_id == p.app_id && g.signer == p.signer && g.capability == cap)
    });
    if clear_spent {
        ONCE_SPENT
            .lock()
            .retain(|(u, a, c, _)| !(u == &p.user && a == &p.app_id && c == &cap));
    }
    let grants: Vec<Grant> = load_persisted()
        .into_iter()
        .filter(|g| {
            !(g.user == p.user && g.app_id == p.app_id && g.signer == p.signer && g.capability == cap)
        })
        .collect();
    save_persisted(&grants);
}

/// Semantic grant export for backup: never the device key or the
/// raw HMAC file. Import re-signs with the target device key and
/// only accepts grants for known apps whose signer matches and
/// whose capability is still declared/grantable.
pub fn export_grants() -> String {
    let mut out = String::from("# LenaOS grants export v1\n");
    for g in load_persisted() {
        out.push_str(&format!(
            "{}|{}|{}|{}|{}\n",
            g.user, g.app_id, g.signer, g.capability, g.mode.name()
        ));
    }
    out
}

pub fn import_grants(text: &str) -> (usize, usize) {
    // Saturating counters (Rattle round 35 attempt 4
    // mirror): at most 1024 lines are read, so
    // saturation never bites.
    let mut imported = 0usize;
    let mut skipped = 0usize;
    for line in text.lines().take(1024) {
        let p: Vec<&str> = line.trim().split('|').collect();
        if p.len() != 5 {
            continue;
        }
        let Some(mode) = GrantMode::parse(p[4]) else {
            skipped = skipped.saturating_add(1);
            continue;
        };
        if mode == GrantMode::WhileUsing {
            skipped = skipped.saturating_add(1);
            continue;
        }
        let Some(mut app) = find_app(p[1]) else {
            skipped = skipped.saturating_add(1);
            continue;
        };
        let cap = normalize_capability(p[3]);
        if app.signer != p[2]
            || !valid_field(p[0])
            || !valid_capability(&cap)
            || never_grantable(&cap)
            || cap == "mail.send"
            || ((cap.starts_with("file.read:") || cap.starts_with("file.write:"))
                && is_protected_path(cap.split_once(':').map(|(_, x)| x).unwrap_or("")))
            || (app.tier == Tier::Store
                && !app.declares(&cap)
                && !cap.starts_with("file.read:")
                && !cap.starts_with("file.write:"))
        {
            skipped = skipped.saturating_add(1);
            continue;
        }
        app.user = p[0].to_string();
        set_grant(&app, &cap, mode);
        imported = imported.saturating_add(1);
    }
    (imported, skipped)
}

pub fn invalidate_grant_cache() {
    *PERSISTED.lock() = None;
    SESSION_GRANTS.lock().clear();
}

pub fn revoke_all(p: &Principal) {
    SESSION_GRANTS
        .lock()
        .retain(|g| !(g.user == p.user && g.app_id == p.app_id && g.signer == p.signer));
    let grants: Vec<Grant> = load_persisted()
        .into_iter()
        .filter(|g| !(g.user == p.user && g.app_id == p.app_id && g.signer == p.signer))
        .collect();
    save_persisted(&grants);
}

// ---------------- prompts ----------------

#[derive(Clone)]
pub struct Prompt {
    pub id: u64,
    pub principal: Principal,
    pub capability: String,
}

static PROMPTS: Mutex<Vec<Prompt>> = Mutex::new(Vec::new());
static NEXT_PROMPT: Mutex<u64> = Mutex::new(1);

fn queue_prompt(p: &Principal, cap: &str) -> u64 {
    let mut prompts = PROMPTS.lock();
    if let Some(q) = prompts.iter().find(|q| {
        q.principal.app_id == p.app_id
            && q.principal.user == p.user
            && q.principal.signer == p.signer
            && q.principal.tier == p.tier
            && q.capability == cap
    }) {
        return q.id;
    }
    // Global cap plus a per-app cap: one page asking for many
    // distinct capabilities must not fill the whole queue and
    // starve every other app's prompts (round 35).
    if prompts.len() >= 32
        || prompts
            .iter()
            .filter(|q| q.principal.app_id == p.app_id && q.principal.user == p.user)
            .count()
            >= 4
    {
        println!(
            "[permissions] prompt queue full — dropping request from {}",
            sanitize_log(&p.app_id)
        );
        return 0;
    }
    let mut next = NEXT_PROMPT.lock();
    let id = *next;
    // Never wrap onto 0, the "no prompt" sentinel.
    *next = next.checked_add(1).unwrap_or(1);
    println!(
        "[permissions] PROMPT #{}: {} ({}) wants to {} — approve in Settings > Apps or serial: permissions approve {} once|while|always|deny",
        id,
        sanitize_log(&p.name),
        sanitize_log(&p.app_id),
        describe_capability(cap),
        id
    );
    prompts.push(Prompt {
        id,
        principal: p.clone(),
        capability: cap.to_string(),
    });
    id
}

pub fn pending_prompts() -> Vec<Prompt> {
    PROMPTS.lock().clone()
}

pub fn resolve_prompt(id: u64, mode: GrantMode) -> Option<String> {
    let prompt = {
        let mut prompts = PROMPTS.lock();
        let pos = prompts.iter().position(|q| q.id == id)?;
        prompts.remove(pos)
    };
    set_grant(&prompt.principal, &prompt.capability, mode);
    Some(format!(
        "{}: {} {}",
        prompt.principal.name,
        mode.name(),
        describe_capability(&prompt.capability)
    ))
}

// ---------------- actor (boot_disk guard) ----------------

static ACTOR: Mutex<Option<Principal>> = Mutex::new(None);
static ACTOR_STACK: Mutex<Vec<Principal>> = Mutex::new(Vec::new());
static SYSTEM_BROKER_DEPTH: Mutex<u32> = Mutex::new(0);

pub fn set_actor(p: Option<Principal>) {
    ACTOR_STACK.lock().clear();
    *ACTOR.lock() = p;
}

pub fn enter_actor(p: &Principal) {
    // A real stack: nested entry for a different principal (JS
    // callback into another page) must guard as the inner
    // principal, not silently keep the outer one's rights
    // (round 35).
    ACTOR_STACK.lock().push(p.clone());
}

pub fn exit_actor() {
    ACTOR_STACK.lock().pop();
}

pub fn actor() -> Option<Principal> {
    if let Some(p) = ACTOR_STACK.lock().last() {
        return Some(p.clone());
    }
    ACTOR.lock().clone()
}

pub fn with_actor<R>(p: &Principal, f: impl FnOnce() -> R) -> R {
    enter_actor(p);
    let r = f();
    exit_actor();
    r
}

/// System services (grant persistence, storage persist, cookie jar,
/// store install) write protected files on behalf of the system,
/// not the app. Nesting-safe.
pub fn with_system_broker<R>(f: impl FnOnce() -> R) -> R {
    {
        let mut d = SYSTEM_BROKER_DEPTH.lock();
        *d = d.saturating_add(1);
    }
    // Broker writes are system-service writes: elevate the
    // boot_disk write-caller too, or the dark-glass policy
    // would block e.g. grant persistence / app private data
    // when invoked from an App or normal-user context.
    let _sys = crate::fs::boot_disk::as_caller(
        crate::fs::boot_disk::WriteCaller::System,
    );
    let r = f();
    {
        let mut d = SYSTEM_BROKER_DEPTH.lock();
        *d = d.saturating_sub(1);
    }
    r
}

fn in_system_broker() -> bool {
    *SYSTEM_BROKER_DEPTH.lock() > 0
}

/// Guard consulted by boot_disk write/delete/rename/create/copy.
/// No actor = native system/desktop code (admin rules are enforced
/// at the terminal/file-manager layer). An app actor may only write
/// inside its granted roots, never protected paths.
pub fn guard_write(path: &str) -> bool {
    if in_system_broker() {
        return true;
    }
    let Some(p) = actor() else {
        return true;
    };
    check_file_write(&p, path, false).is_ok()
}

/// Normal (non-admin) users may not write/delete/rename system
/// files from the shell or file manager. Admins and system
/// services (broker) can. No logged-in user = serial console,
/// which is the admin recovery path.
pub fn guard_user_write(path: &str) -> bool {
    if in_system_broker() {
        return true;
    }
    match crate::users::current_user() {
        Some(u) if !u.is_admin => {
            if is_protected_path(path) {
                return false;
            }
            // App-private/cache/trash trees are broker-only, and
            // another user's home is not writable from the shell
            // (round 35). Own home and ordinary paths stay open.
            let Some(canon) = canonical_path(path) else {
                return false;
            };
            let upper = canon.to_ascii_uppercase();
            if path_under(&upper, "/APPDATA")
                || path_under(&upper, "/APPCACHE")
                || path_under(&upper, "/TRASH")
            {
                return false;
            }
            if path_under(&upper, "/HOME") {
                let own = format!("/HOME/{}", short_hash(&u.username).to_ascii_uppercase());
                return path_under(&upper, &own);
            }
            true
        }
        _ => true,
    }
}

pub fn guard_delete(path: &str) -> bool {
    if in_system_broker() {
        return true;
    }
    let Some(p) = actor() else {
        return true;
    };
    check_file_delete(&p, path).is_ok()
}

// ---------------- filesystem broker ----------------

fn collection_cap(collection: &str, action: &str) -> String {
    format!("{}.{}", collection.to_ascii_lowercase(), action)
}

/// Allow-once file grants already spent, with the tick they were
/// first used: (user, app, capability, first-use tick). The grant
/// stays usable for ONCE_GRACE_MS so the repeated guard checks
/// inside one operation all pass, then it is gone and the next
/// access prompts again — Android's "only this time".
static ONCE_SPENT: Mutex<Vec<(String, String, String, u64)>> = Mutex::new(Vec::new());
const ONCE_GRACE_MS: u64 = 10_000;

fn picker_grant(p: &Principal, path: &str, write: bool) -> bool {
    let canon = match canonical_path(path) {
        Some(c) => c,
        None => return false,
    };
    // Defence in depth, whatever grant rows exist: web pages
    // hold no file grants and protected paths are never
    // picker-reachable (round 35).
    if p.tier == Tier::Web || is_protected_path(&canon) {
        return false;
    }
    // An explicit Deny for this path (or a parent) wins over a
    // broader allow, whatever order the rows are in.
    for g in grants_for(p) {
        if g.mode != GrantMode::Deny {
            continue;
        }
        let prefixes: &[&str] = if write {
            &["file.write:"]
        } else {
            &["file.read:", "file.write:"]
        };
        for prefix in prefixes {
            if let Some(granted) = g.capability.strip_prefix(prefix) {
                if let Some(gc) = canonical_path(granted) {
                    if path_under(&canon, &gc) {
                        return false;
                    }
                }
            }
        }
    }
    for g in grants_for(p) {
        if g.mode == GrantMode::Deny {
            continue;
        }
        for prefix in if write {
            ["file.write:", "file.read:"]
        } else {
            ["file.read:", "file.write:"]
        } {
            if let Some(granted) = g.capability.strip_prefix(prefix) {
                if write && prefix == "file.read:" {
                    continue;
                }
                if let Some(gc) = canonical_path(granted) {
                    if path_under(&canon, &gc) {
                        if g.mode == GrantMode::Once {
                            let now = crate::drivers::timer::ticks();
                            let mut spent = ONCE_SPENT.lock();
                            spent.retain(|(_, _, _, t)| now.saturating_sub(*t) < ONCE_GRACE_MS);
                            if let Some((_, _, _, t)) = spent.iter().find(|(u, a, c, _)| {
                                u == &p.user && a == &p.app_id && c == &g.capability
                            }) {
                                return now.saturating_sub(*t) < ONCE_GRACE_MS;
                            }
                            spent.push((
                                p.user.clone(),
                                p.app_id.clone(),
                                g.capability.clone(),
                                now,
                            ));
                            drop(spent);
                            // Spent: remove the persisted grant so a
                            // reboot cannot resurrect it. The grace
                            // entry above keeps this operation working.
                            remove_grant_inner(p, &g.capability, false);
                        }
                        return true;
                    }
                }
            }
        }
    }
    // Grace window for a just-spent allow-once grant (its persisted
    // grant is already removed above).
    let now = crate::drivers::timer::ticks();
    ONCE_SPENT.lock().iter().any(|(u, a, c, t)| {
        u == &p.user
            && a == &p.app_id
            && now.saturating_sub(*t) < ONCE_GRACE_MS
            && c.strip_prefix(if write { "file.write:" } else { "file.read:" })
                .or_else(|| if write { None } else { c.strip_prefix("file.write:") })
                .and_then(canonical_path)
                .is_some_and(|gc| path_under(&canon, &gc))
    })
}

/// Jeff, 17 Dec 2026: an app is sandboxed to its own folder; if it
/// wants to reach outside, prompt the user like Android instead of
/// silently blocking. Queue a just-in-time prompt for this one file
/// (least privilege: the file, not the whole collection/folder).
/// Never promptable, whatever the user might tap: protected system
/// paths (code, settings, keys, vault), another app's private/cache
/// data, Trash, and web pages reaching for local files (a website
/// must not be able to social-engineer a file grant). A remembered
/// Deny is respected and does not re-prompt. Returns the prompt id,
/// or 0 when no prompt was queued. The access itself still fails
/// closed until the user approves; the app's retry then succeeds.
fn prompt_file_access(p: &Principal, canon: &str, write: bool) -> u64 {
    if p.tier == Tier::Web || is_protected_path(canon) {
        return 0;
    }
    let upper = canon.to_ascii_uppercase();
    if path_under(&upper, "/APPDATA")
        || path_under(&upper, "/APPCACHE")
        || path_under(&upper, "/TRASH")
    {
        return 0;
    }
    // Normalised, as set_grant stores it — grant_mode matches
    // capability strings exactly, so case must agree or a
    // remembered Deny would not be recognised.
    let cap = normalize_capability(&format!(
        "file.{}:{}",
        if write { "write" } else { "read" },
        canon
    ));
    if grant_mode(p, &cap) == Some(GrantMode::Deny) {
        return 0;
    }
    // Anti-spam: a page fetching many outside files must not stack
    // an endless modal queue. Four pending per app is plenty for a
    // human to work through; further accesses fail closed quietly
    // until some are answered.
    if pending_prompts()
        .iter()
        .filter(|q| q.principal.app_id == p.app_id && q.principal.user == p.user)
        .count()
        >= 4
    {
        return 0;
    }
    queue_prompt(p, &cap)
}

pub fn grant_file_access(p: &Principal, path: &str, write: bool, mode: GrantMode) {
    let Some(canon) = canonical_path(path) else {
        return;
    };
    if p.tier == Tier::Web || is_protected_path(&canon) {
        return;
    }
    let upper = canon.to_ascii_uppercase();
    if path_under(&upper, "/APPDATA")
        || path_under(&upper, "/APPCACHE")
        || path_under(&upper, "/TRASH")
    {
        return;
    }
    let cap = format!("file.{}:{}", if write { "write" } else { "read" }, canon);
    set_grant(p, &cap, mode);
}

pub fn check_file_read(p: &Principal, path: &str) -> Result<String, String> {
    let canon = canonical_path(path).ok_or_else(|| "invalid path".to_string())?;
    // Secret system files are never app-readable, own-source
    // claim or picker grant notwithstanding (round 35).
    if is_secret_path(&canon) {
        return Err(format!("{} is a protected system path", canon));
    }
    // Own code and same-directory assets.
    if p.tier != Tier::Web && !p.source_path.is_empty() && path_eq(&canon, &p.source_path) {
        return Ok(canon);
    }
    if p.tier == Tier::FirstParty
        && (path_under(&canon, "/APPS")
            || path_under(&canon, "/GAMES")
            || path_under(&canon, "/STORE"))
        && !path_under(&canon, "/APPS/ADDED")
    {
        return Ok(canon);
    }
    if p.tier == Tier::Store {
        // Own installed file only (checked above); catalogue is
        // public store metadata.
        if path_eq(&canon, "/STORE/CATALOG.TXT") {
            return Ok(canon);
        }
    }
    if is_protected_path(&canon) {
        return Err(format!("{} is a protected system path", canon));
    }
    if path_under(&canon, &p.private_root()) || path_under(&canon, &p.cache_root()) {
        return Ok(canon);
    }
    for coll in ["documents", "photos", "music", "downloads"] {
        if let Some(root) = p.collection_root(coll) {
            if path_under(&canon, &root) {
                if p.can(&collection_cap(coll, "read_library"))
                    || picker_grant(p, &canon, false)
                {
                    return Ok(canon);
                }
                prompt_file_access(p, &canon, false);
                return Err(format!("no {} read permission", coll));
            }
        }
    }
    if picker_grant(p, &canon, false) {
        return Ok(canon);
    }
    prompt_file_access(p, &canon, false);
    Err(format!("{} may not read {}", p.app_id, canon))
}

pub fn check_file_write(p: &Principal, path: &str, add_only: bool) -> Result<String, String> {
    let canon = canonical_path(path).ok_or_else(|| "invalid path".to_string())?;
    if is_protected_path(&canon) {
        return Err(format!("{} is a protected system path", canon));
    }
    if path_under(&canon, &p.private_root()) || path_under(&canon, &p.cache_root()) {
        return Ok(canon);
    }
    for coll in ["documents", "photos", "music", "downloads"] {
        if let Some(root) = p.collection_root(coll) {
            if path_under(&canon, &root) {
                if p.can(&collection_cap(coll, "modify")) || picker_grant(p, &canon, true) {
                    return Ok(canon);
                }
                // Add-only means the file must not exist yet,
                // at check time as well as write time (round 35).
                let _ = add_only;
                if !crate::fs::boot_disk::is_file(&canon)
                    && p.can(&collection_cap(coll, "add"))
                {
                    return Ok(canon);
                }
                prompt_file_access(p, &canon, true);
                return Err(format!("no {} write permission", coll));
            }
        }
    }
    if picker_grant(p, &canon, true) {
        return Ok(canon);
    }
    prompt_file_access(p, &canon, true);
    Err(format!("{} may not write {}", p.app_id, canon))
}

pub fn check_file_delete(p: &Principal, path: &str) -> Result<String, String> {
    let canon = canonical_path(path).ok_or_else(|| "invalid path".to_string())?;
    if is_protected_path(&canon) {
        return Err(format!("{} is a protected system path", canon));
    }
    if path_under(&canon, &p.private_root()) || path_under(&canon, &p.cache_root()) {
        return Ok(canon);
    }
    for coll in ["documents", "photos", "music", "downloads"] {
        if let Some(root) = p.collection_root(coll) {
            if path_under(&canon, &root) {
                if p.can(&collection_cap(coll, "delete")) || picker_grant(p, &canon, true) {
                    return Ok(canon);
                }
                prompt_file_access(p, &canon, true);
                return Err(format!("no {} delete permission", coll));
            }
        }
    }
    if picker_grant(p, &canon, true) {
        return Ok(canon);
    }
    prompt_file_access(p, &canon, true);
    Err(format!("{} may not delete {}", p.app_id, canon))
}

fn ensure_dir(path: &str) {
    // Create each component; existing dirs error harmlessly.
    let mut cur = String::new();
    for part in path.trim_matches('/').split('/') {
        if part.is_empty() {
            continue;
        }
        cur.push('/');
        cur.push_str(part);
        let _ = with_system_broker(|| crate::fs::boot_disk::create_dir(&cur));
    }
}

fn dir_usage(root: &str, depth: u32) -> usize {
    // Depth beyond any broker-created tree: count as over quota
    // (fail closed) rather than undercounting to zero, which
    // let deeply nested files bypass PRIVATE_QUOTA (round 35).
    if depth > 16 {
        return PRIVATE_QUOTA + 1;
    }
    let mut total = 0usize;
    if let Some(names) = crate::fs::boot_disk::list_dir(root) {
        // No entry cap: 257 small files used to count as 256.
        for name in names.iter() {
            if name == "." || name == ".." || name.contains('/') || name.contains('\\') {
                continue;
            }
            let child = format!("{}/{}", root.trim_end_matches('/'), name);
            if crate::fs::boot_disk::is_dir(&child) {
                total = total.saturating_add(dir_usage(&child, depth + 1));
            } else if let Some(data) = crate::fs::boot_disk::read_file(&child) {
                total = total.saturating_add(data.len());
            }
            if total > PRIVATE_QUOTA {
                return total;
            }
        }
    }
    total
}

fn valid_leaf(name: &str) -> bool {
    // FAT 8.3 leaf names for broker-created files.
    let (stem, ext) = match name.split_once('.') {
        Some((s, e)) => (s, Some(e)),
        None => (name, None),
    };
    !stem.is_empty()
        && stem.len() <= 8
        && !matches!(
            stem.to_ascii_uppercase().as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3" | "COM4" | "COM5"
                | "COM6" | "COM7" | "COM8" | "COM9" | "LPT1" | "LPT2" | "LPT3" | "LPT4"
                | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
        )
        && stem.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && ext.map_or(true, |e| {
            !e.is_empty()
                && e.len() <= 3
                && e.bytes().all(|b| b.is_ascii_alphanumeric())
        })
}

fn broker_path(root: &str, leaf: &str) -> Result<String, String> {
    if leaf.contains('/') || !valid_leaf(leaf) {
        return Err("file name must be 8.3 (up to 8 chars, dot, up to 3)".into());
    }
    Ok(format!("{}/{}", root, leaf.to_ascii_uppercase()))
}

pub fn private_read(p: &Principal, leaf: &str) -> Result<Vec<u8>, String> {
    let path = broker_path(&p.private_root(), leaf)?;
    crate::fs::boot_disk::read_file(&path).ok_or_else(|| "not found".to_string())
}

pub fn private_write(p: &Principal, leaf: &str, data: &[u8]) -> Result<(), String> {
    let root = p.private_root();
    let path = broker_path(&root, leaf)?;
    ensure_dir(&root);
    let existing = crate::fs::boot_disk::read_file(&path).map(|d| d.len()).unwrap_or(0);
    let usage = dir_usage(&root, 0);
    if usage
        .saturating_sub(existing.min(usage))
        .saturating_add(data.len())
        > PRIVATE_QUOTA
    {
        return Err("private storage quota exceeded".into());
    }
    if with_system_broker(|| crate::fs::boot_disk::write_file(&path, data)) {
        Ok(())
    } else {
        Err("write failed".into())
    }
}

pub fn private_delete(p: &Principal, leaf: &str) -> Result<(), String> {
    let path = broker_path(&p.private_root(), leaf)?;
    if with_system_broker(|| crate::fs::boot_disk::delete_file(&path)) {
        Ok(())
    } else {
        Err("not found".into())
    }
}

pub fn private_list(p: &Principal) -> Vec<String> {
    crate::fs::boot_disk::list_dir(&p.private_root()).unwrap_or_default()
}

pub fn collection_read(p: &Principal, collection: &str, leaf: &str) -> Result<Vec<u8>, String> {
    let root = p
        .collection_root(collection)
        .ok_or_else(|| "unknown collection".to_string())?;
    let path = broker_path(&root, leaf)?;
    check_file_read(p, &path)?;
    crate::fs::boot_disk::read_file(&path).ok_or_else(|| "not found".to_string())
}

pub fn collection_list(p: &Principal, collection: &str) -> Result<Vec<String>, String> {
    let root = p
        .collection_root(collection)
        .ok_or_else(|| "unknown collection".to_string())?;
    if !p.can(&collection_cap(collection, "read_library")) {
        return Err(format!("no {} read permission", collection));
    }
    Ok(crate::fs::boot_disk::list_dir(&root).unwrap_or_default())
}

fn trash_previous(p: &Principal, path: &str) {
    if let Some(data) = crate::fs::boot_disk::read_file(path) {
        let root = p.trash_root();
        ensure_dir(&root);
        let leaf = path.rsplit('/').next().unwrap_or("FILE");
        let stamp = crate::drivers::timer::ticks() % 100000;
        let hash = short_hash(&format!("{}{}", path, stamp));
        let tag = hash.get(..6).unwrap_or(&hash);
        let dest = format!("{}/{}.{}", root, tag, leaf.rsplit('.').next().unwrap_or("BAK"));
        let _ = with_system_broker(|| crate::fs::boot_disk::write_file(&dest, &data));
    }
}

pub fn collection_write(
    p: &Principal,
    collection: &str,
    leaf: &str,
    data: &[u8],
    add_only: bool,
) -> Result<(), String> {
    let root = p
        .collection_root(collection)
        .ok_or_else(|| "unknown collection".to_string())?;
    let path = broker_path(&root, leaf)?;
    check_file_write(p, &path, add_only)?;
    if add_only && crate::fs::boot_disk::is_file(&path) {
        return Err("file exists (add-only permission)".into());
    }
    ensure_dir(&root);
    // Previous version to Trash before modify (ransomware/accident
    // protection); add-only never overwrites so needs none.
    if !add_only {
        trash_previous(p, &path);
    }
    if with_system_broker(|| crate::fs::boot_disk::write_file(&path, data)) {
        Ok(())
    } else {
        Err("write failed".into())
    }
}

pub fn collection_delete(p: &Principal, collection: &str, leaf: &str) -> Result<(), String> {
    let root = p
        .collection_root(collection)
        .ok_or_else(|| "unknown collection".to_string())?;
    let path = broker_path(&root, leaf)?;
    check_file_delete(p, &path)?;
    trash_previous(p, &path);
    if with_system_broker(|| crate::fs::boot_disk::delete_file(&path)) {
        Ok(())
    } else {
        Err("not found".into())
    }
}

static MAIL_DRAFTS: Mutex<Vec<(String, String, String, String)>> = Mutex::new(Vec::new());

pub fn compose_draft(p: &Principal, to: &str, subject: &str, body: &str) {
    let mut drafts = MAIL_DRAFTS.lock();
    if drafts.len() >= 16 {
        drafts.remove(0);
    }
    println!("[permissions] email draft from {} to {} ({})", p.app_id, to, subject);
    drafts.push((
        p.app_id.clone(),
        to.chars().take(128).collect(),
        subject.chars().take(256).collect(),
        body.chars().take(8192).collect(),
    ));
}

pub fn mail_drafts() -> Vec<(String, String, String, String)> {
    MAIL_DRAFTS.lock().clone()
}

fn clear_tree(root: &str, depth: u32) -> usize {
    if depth > 16 {
        return 0;
    }
    let mut removed = 0usize;
    if let Some(names) = crate::fs::boot_disk::list_dir(root) {
        for name in names {
            if name == "." || name == ".." || name.contains('/') || name.contains('\\') {
                continue;
            }
            let child = format!("{}/{}", root.trim_end_matches('/'), name);
            if crate::fs::boot_disk::is_dir(&child) {
                removed = removed.saturating_add(clear_tree(&child, depth + 1));
            }
            if with_system_broker(|| crate::fs::boot_disk::delete_file(&child)) {
                removed = removed.saturating_add(1);
            }
        }
    }
    removed
}

pub fn clear_app_data(p: &Principal) -> String {
    crate::browser::js::clear_storage_partition(&p.storage_partition());
    // Recursive: nested files are app data too and used to
    // survive a clear/uninstall (round 35).
    let mut removed = 0usize;
    for root in [p.private_root(), p.cache_root()] {
        removed = removed.saturating_add(clear_tree(&root, 0));
    }
    format!("cleared {} file(s) for {}", removed, sanitize_log(&p.name))
}

pub fn app_data_usage(p: &Principal) -> (usize, usize) {
    (dir_usage(&p.private_root(), 0), dir_usage(&p.cache_root(), 0))
}

// ---------------- network broker ----------------

fn is_private_ip(ip: [u8; 4]) -> bool {
    matches!(ip[0], 0 | 10 | 127)
        || (ip[0] == 172 && (16..=31).contains(&ip[1]))
        || (ip[0] == 192 && ip[1] == 168)
        || (ip[0] == 169 && ip[1] == 254)
        || (ip[0] == 100 && (64..=127).contains(&ip[1]))
        // Special-purpose ranges that are never a public origin:
        // 192.0.0/24, TEST-NET-1/2/3, benchmarking 198.18/15.
        || (ip[0] == 192 && ip[1] == 0 && matches!(ip[2], 0 | 2))
        || (ip[0] == 198 && (ip[1] == 18 || ip[1] == 19))
        || (ip[0] == 198 && ip[1] == 51 && ip[2] == 100)
        || (ip[0] == 203 && ip[1] == 0 && ip[2] == 113)
        || ip[0] >= 224
}

fn parse_ipv4(host: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    // Counted loop + get() (attempt 3 mirror).
    for i in 0..4 {
        let Some(part) = parts.get(i) else {
            return None;
        };
        // Digits only (parse() alone accepts a leading '+'), and
        // reject leading-zero forms some resolvers read as octal.
        if part.is_empty()
            || part.len() > 3
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return None;
        }
        out[i] = part.parse().ok()?;
    }
    Some(out)
}

/// Host forms some resolver stacks accept as a local address
/// even though they are not dotted-quad IPv4: a single decimal
/// or hex integer (2130706433, 0x7f000001), dotted parts with
/// leading zeros / hex (0177.0.0.1), short forms (127.1), and
/// IPv6 loopback/link-local/ULA/mapped-private (round 35).
/// The resolved-IP check remains the second net; this stops
/// the name itself being treated as a public origin.
fn is_numeric_local_form(host: &str) -> bool {
    let h = host.trim_end_matches('.');
    if let Some(hex) = h.strip_prefix("0x") {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if !h.is_empty() && h.bytes().all(|b| b.is_ascii_digit()) {
        // A bare integer host is an inet_aton address, never a
        // public DNS name worth contacting from a page.
        return true;
    }
    let parts: Vec<&str> = h.split('.').collect();
    if (2..=4).contains(&parts.len())
        && parts.iter().all(|part| {
            !part.is_empty()
                && (part.bytes().all(|b| b.is_ascii_digit())
                    || part
                        .strip_prefix("0x")
                        .is_some_and(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_hexdigit())))
        })
    {
        // Numeric dotted form that parse_ipv4 did not accept as
        // a public address (leading zeros, hex, short form, or
        // out-of-range parts): treat as local, fail closed.
        return parse_ipv4(h).map_or(true, is_private_ip);
    }
    false
}

fn is_local_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".lan")
        || host.ends_with(".home")
        || host.ends_with(".internal")
        || parse_ipv4(host).is_some_and(is_private_ip)
        || is_numeric_local_form(host)
    {
        return true;
    }
    if host.contains(':') {
        // IPv6 literal: loopback, unspecified, link-local
        // fe80::/10, unique-local fc00::/7, site-local fec0::/10,
        // multicast ff00::/8, and IPv4-mapped/compatible forms
        // whose tail is a private IPv4 address.
        let h = host.to_ascii_lowercase();
        if matches!(h.as_str(), "::1" | "::" | "0:0:0:0:0:0:0:1" | "0:0:0:0:0:0:0:0") {
            return true;
        }
        let first = h.split(':').next().unwrap_or("");
        if let Ok(v) = u16::from_str_radix(first, 16) {
            if (0xfe80..=0xfebf).contains(&v)
                || (0xfc00..=0xfdff).contains(&v)
                || (0xfec0..=0xfeff).contains(&v)
                || v >= 0xff00
            {
                return true;
            }
        }
        if let Some(tail) = h.rsplit(':').next() {
            if tail.contains('.') && parse_ipv4(tail).is_some_and(is_private_ip) {
                return true;
            }
        }
        // ::ffff:7f00:1 style mapped loopback/private.
        if let Some(rest) = h.strip_prefix("::ffff:") {
            let groups: Vec<&str> = rest.split(':').collect();
            if groups.len() == 2 {
                if let (Ok(a), Ok(b)) = (
                    u16::from_str_radix(groups[0], 16),
                    u16::from_str_radix(groups[1], 16),
                ) {
                    return is_private_ip([((a >> 8) & 0xff) as u8, (a & 0xff) as u8, ((b >> 8) & 0xff) as u8, (b & 0xff) as u8]);
                }
            }
        }
    }
    false
}

const MAIL_PORTS: &[u16] = &[22, 23, 25, 53, 110, 111, 135, 136, 137, 138, 139, 143, 389, 445, 465, 587, 631, 993, 995, 1723, 2049, 2525, 3306, 3389, 5432, 5900, 6379, 11211, 27017];

fn effective_port(scheme: &str, port: u16) -> u16 {
    if port != 0 {
        port
    } else {
        match scheme {
            "https" | "wss" => 443,
            _ => 80,
        }
    }
}

fn declared_origin(p: &Principal, host: &str, port: u16) -> bool {
    p.declared.iter().any(|cap| {
        let cap = normalize_capability(cap);
        if let Some(origin) = cap.strip_prefix("network.https:") {
            let (h, po) = match origin.rsplit_once(':') {
                Some((h, po))
                    if !po.is_empty() && po.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    // An out-of-range declared port matches
                    // nothing, not the 443 default (round 35).
                    match po.parse::<u16>() {
                        Ok(v) => (h, v),
                        Err(_) => return false,
                    }
                }
                _ => (origin, 443),
            };
            h.eq_ignore_ascii_case(host) && po == port
        } else {
            false
        }
    })
}

fn lan_grant(p: &Principal, host: &str) -> bool {
    p.can(&format!("network.lan:{}", host))
        || p.declared
            .iter()
            .any(|c| c == &format!("network.lan:{}", host) && p.can(c))
}

/// Check a URL an app/page wants to contact. `user_navigation` is
/// true only for a typed/history top-level navigation in the
/// browser (the user explicitly asked for that address, LAN
/// included); subresources, fetch, XHR and WebSocket pass false.
pub fn check_network(p: &Principal, url: &str, user_navigation: bool) -> Result<(), String> {
    let u = parse_url(url).ok_or_else(|| "invalid URL".to_string())?;
    if !matches!(u.scheme.as_str(), "http" | "https" | "ws" | "wss") {
        return Err(format!("scheme {} is not available to apps", u.scheme));
    }
    let port = effective_port(&u.scheme, u.port);
    // A typed/history top-level navigation is the user asking
    // for that address; the service-port block is for pages and
    // apps, not for the user's own navigation (round 35).
    if user_navigation && p.tier == Tier::Web {
        return Ok(());
    }
    if MAIL_PORTS.contains(&port) {
        return Err("mail/service ports are not available to HTML apps (no silent email)".into());
    }
    let secure = matches!(u.scheme.as_str(), "https" | "wss");
    let local = is_local_host(&u.host);

    match p.tier {
        Tier::Web => {
            if local {
                return Err("web pages may not contact local-network addresses".into());
            }
            Ok(())
        }
        Tier::FirstParty | Tier::Store | Tier::Sideloaded => {
            if local {
                if lan_grant(p, &u.host) {
                    return Ok(());
                }
                return Err(format!(
                    "{} has no local-network permission for {}",
                    p.app_id, u.host
                ));
            }
            if !secure {
                return Err("installed apps must use HTTPS/WSS".into());
            }
            // Declared origin may carry its port
            // (network.https:host:8443): can() must be asked in
            // the declared form or it can never match (round 35).
            if declared_origin(p, &u.host, port)
                && (p.can(&format!("network.https:{}", u.host))
                    || p.can(&format!("network.https:{}:{}", u.host, port)))
            {
                return Ok(());
            }
            if p.can("network.web") {
                return Ok(());
            }
            Err(format!(
                "{} has no network permission for {}",
                p.app_id, u.host
            ))
        }
    }
}

/// DNS-rebinding check: called with the resolved address before
/// connecting, for every hop including redirects.
pub fn check_resolved_ip(
    p: &Principal,
    host: &str,
    ip: [u8; 4],
    user_navigation: bool,
) -> Result<(), String> {
    if user_navigation && p.tier == Tier::Web {
        return Ok(());
    }
    if is_private_ip(ip) && !lan_grant(p, host) {
        return Err(format!(
            "{} resolved to a private address — blocked",
            host
        ));
    }
    Ok(())
}

#[derive(Default, Clone)]
pub struct NetworkStats {
    pub requests: u64,
    pub bytes: u64,
    pub destinations: Vec<String>,
    window_start_ms: u64,
    window_requests: u32,
}

static NETWORK_STATS: Mutex<BTreeMap<String, NetworkStats>> = Mutex::new(BTreeMap::new());
static NOTIFY_STATS: Mutex<BTreeMap<String, (u64, u32)>> = Mutex::new(BTreeMap::new());

/// Stats are per principal, not per app_id alone: two users (or
/// two signers) of the same app must not share a rate/quota
/// counter (round 35).
fn stats_key(p: &Principal) -> String {
    format!("{}\u{1}{}\u{1}{}", p.user, p.signer, p.app_id)
}

pub fn record_network(p: &Principal, host: &str, bytes: u64) -> Result<(), String> {
    let now = crate::drivers::timer::elapsed_ms();
    let mut stats = NETWORK_STATS.lock();
    let s = stats.entry(stats_key(p)).or_default();
    if now.saturating_sub(s.window_start_ms) >= 60_000 {
        s.window_start_ms = now;
        s.window_requests = 0;
    }
    s.window_requests = s.window_requests.saturating_add(1);
    if s.window_requests > NETWORK_RATE_PER_MIN {
        return Err("network rate limit exceeded".into());
    }
    s.requests = s.requests.saturating_add(1);
    s.bytes = s.bytes.saturating_add(bytes);
    if s.bytes > NETWORK_SESSION_QUOTA {
        return Err("network byte quota exceeded".into());
    }
    if !s.destinations.iter().any(|d| d == host) && s.destinations.len() < 16 {
        s.destinations.push(host.to_string());
    }
    Ok(())
}

pub fn record_network_bytes(p: &Principal, bytes: u64) {
    let mut stats = NETWORK_STATS.lock();
    let s = stats.entry(stats_key(p)).or_default();
    s.bytes = s.bytes.saturating_add(bytes);
}

pub fn network_stats(app_id: &str) -> NetworkStats {
    // Aggregate across users/signers for the Settings display;
    // enforcement counters are per principal (stats_key).
    let mut out = NetworkStats::default();
    for (k, v) in NETWORK_STATS.lock().iter() {
        if k.rsplit('\u{1}').next() == Some(app_id) {
            out.requests = out.requests.saturating_add(v.requests);
            out.bytes = out.bytes.saturating_add(v.bytes);
            for d in &v.destinations {
                if !out.destinations.contains(d) && out.destinations.len() < 16 {
                    out.destinations.push(d.clone());
                }
            }
        }
    }
    out
}

pub fn record_notification(p: &Principal) -> bool {
    if !p.can("notifications") {
        return false;
    }
    let now = crate::drivers::timer::elapsed_ms();
    let mut stats = NOTIFY_STATS.lock();
    let e = stats.entry(stats_key(p)).or_insert((now, 0));
    if now.saturating_sub(e.0) >= 60_000 {
        *e = (now, 0);
    }
    e.1 = e.1.saturating_add(1);
    e.1 <= MAX_NOTIFICATIONS_PER_MIN
}

// ---------------- settings / serial surface ----------------

pub fn known_apps() -> Vec<Principal> {
    let mut out = first_party_apps();
    let user = current_username();
    for e in installed_entries() {
        out.push(Principal {
            user: user.clone(),
            app_id: e.id,
            name: e.name,
            tier: Tier::Store,
            signer: "lenaos-store".to_string(),
            code_hash: e.sha256,
            declared: normalize_capabilities(&e.permissions),
            source_url: format!("file:///APPS/ADDED/{}", e.file),
            source_path: format!("/APPS/ADDED/{}", e.file),
        });
    }
    out
}

pub fn find_app(id_or_name: &str) -> Option<Principal> {
    known_apps().into_iter().find(|p| {
        p.app_id.eq_ignore_ascii_case(id_or_name) || p.name.eq_ignore_ascii_case(id_or_name)
    })
}

pub fn settings_lines() -> Vec<String> {
    settings_lines_inner(true)
}

static SETTINGS_CACHE: Mutex<(u64, Vec<String>)> = Mutex::new((0, Vec::new()));

/// GUI variant: no disk-usage walk, refreshed at most once a second.
pub fn settings_lines_cached() -> Vec<String> {
    let now = crate::drivers::timer::elapsed_ms();
    {
        let cache = SETTINGS_CACHE.lock();
        if now.saturating_sub(cache.0) < 1000 && !cache.1.is_empty() {
            return cache.1.clone();
        }
    }
    let lines = settings_lines_inner(false);
    *SETTINGS_CACHE.lock() = (now, lines.clone());
    lines
}

fn settings_lines_inner(with_usage: bool) -> Vec<String> {
    let mut lines = Vec::new();
    for prompt in pending_prompts() {
        lines.push(format!(
            "PROMPT #{}: {} wants to {}",
            prompt.id,
            sanitize_log(&prompt.principal.name),
            describe_capability(&prompt.capability)
        ));
    }
    for p in known_apps() {
        let (data, cache) = if with_usage { app_data_usage(&p) } else { (0, 0) };
        let net = network_stats(&p.app_id);
        lines.push(format!(
            "{} [{}] signer={} data={}KiB cache={}KiB net={}req/{}KiB",
            sanitize_log(&p.name),
            p.tier.name(),
            p.signer,
            data / 1024,
            cache / 1024,
            net.requests,
            net.bytes / 1024
        ));
        for cap in &p.declared {
            lines.push(format!(
                "  {} — {}",
                describe_capability(cap),
                if p.can(cap) { "allowed" } else { "not granted" }
            ));
        }
        if !net.destinations.is_empty() {
            lines.push(format!("  contacted: {}", net.destinations.join(", ")));
        }
    }
    lines
}

pub fn handle_command(rest: &str) {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    match parts.first().copied().unwrap_or("") {
        "" | "list" => {
            for line in settings_lines() {
                println!("[permissions] {}", line);
            }
        }
        "prompts" => {
            let prompts = pending_prompts();
            if prompts.is_empty() {
                println!("[permissions] no pending prompts");
            }
            for q in prompts {
                println!(
                    "[permissions] #{} {} ({}) wants to {}",
                    q.id,
                    q.principal.name,
                    q.principal.app_id,
                    describe_capability(&q.capability)
                );
            }
        }
        "approve" => {
            let id = parts.get(1).and_then(|s| s.parse::<u64>().ok());
            let mode = parts.get(2).and_then(|s| GrantMode::parse(s));
            match (id, mode) {
                (Some(id), Some(mode)) => match resolve_prompt(id, mode) {
                    Some(msg) => println!("[permissions] {}", msg),
                    None => println!("[permissions] no prompt #{}", id),
                },
                _ => println!(
                    "[permissions] usage: permissions approve <id> once|while|always|deny"
                ),
            }
        }
        "grant" | "revoke" => {
            // permissions grant <app> <capability> [mode]
            // permissions revoke <app> <capability>
            let (Some(app), Some(cap)) = (parts.get(1), parts.get(2)) else {
                println!("[permissions] usage: permissions grant|revoke <app> <capability> [mode]");
                return;
            };
            let Some(p) = find_app(app) else {
                println!("[permissions] no such app '{}'", sanitize_log(app));
                return;
            };
            if parts[0] == "revoke" {
                remove_grant(&p, cap);
                println!("[permissions] revoked {} from {}", cap, p.name);
            } else {
                // An unrecognised mode is an error, not a silent
                // Always grant (round 35).
                let mode = match parts.get(3) {
                    None => GrantMode::Always,
                    Some(m) => match GrantMode::parse(m) {
                        Some(mode) => mode,
                        None => {
                            println!(
                                "[permissions] usage: permissions grant <app> <capability> [once|while|always|deny]"
                            );
                            return;
                        }
                    },
                };
                set_grant(&p, cap, mode);
                println!(
                    "[permissions] {} {} {}",
                    sanitize_log(&p.name),
                    mode.name(),
                    sanitize_log(cap)
                );
            }
        }
        "clear-data" => match parts.get(1).and_then(|a| find_app(a)) {
            Some(p) => println!("[permissions] {}", clear_app_data(&p)),
            None => println!("[permissions] usage: permissions clear-data <app>"),
        },
        "check" => {
            // permissions check <app> <capability>
            if let (Some(p), Some(cap)) = (
                parts.get(1).and_then(|a| find_app(a)),
                parts.get(2),
            ) {
                println!(
                    "[permissions] {} {}: {}",
                    p.name,
                    cap,
                    if p.can(cap) { "allowed" } else { "denied" }
                );
            } else {
                println!("[permissions] usage: permissions check <app> <capability>");
            }
        }
        _ => println!(
            "[permissions] usage: permissions [list|prompts|approve <id> once|while|always|deny|grant <app> <cap> [mode]|revoke <app> <cap>|clear-data <app>|check <app> <cap>]"
        ),
    }
}

// ---------------- self-test ----------------

pub fn selftest() -> (u32, u32) {
    // Prompts queued by the checks below are test artefacts:
    // remember what was already pending so they can be dropped
    // (not resolved — no grant/deny is recorded for them).
    let pre_existing: Vec<u64> = pending_prompts().iter().map(|q| q.id).collect();
    let mut pass = 0u32;
    let mut fail = 0u32;
    let mut check = |name: &str, ok: bool| {
        if ok {
            pass = pass.saturating_add(1);
            println!("[permissiontest] PASS {}", name);
        } else {
            fail = fail.saturating_add(1);
            println!("[permissiontest] FAIL {}", name);
        }
    };

    let writer = principal_for_url("file:///APPS/richtext-editor.html");
    check("writer first-party", writer.tier == Tier::FirstParty);
    check("writer documents", writer.can("documents.modify"));
    check("writer no mail send", !writer.can("mail.send"));
    check("writer no system write", check_file_write(&writer, "/KERNEL.ELF", false).is_err());
    check(
        "writer private root",
        check_file_write(&writer, &format!("{}/DOC.TXT", writer.private_root()), false).is_ok(),
    );

    let weather = principal_for_url("file:///WEATH.HTM");
    check(
        "weather declared origin",
        check_network(&weather, "https://api.open-meteo.com/v1/forecast", false).is_ok(),
    );
    check(
        "weather undeclared origin denied",
        check_network(&weather, "https://example.com/", false).is_err(),
    );
    check(
        "weather http denied",
        check_network(&weather, "http://api.open-meteo.com/", false).is_err(),
    );

    let side = principal_for_url("file:///DOWNLOAD/EVIL.HTM");
    check("sideloaded tier", side.tier == Tier::Sideloaded);
    check(
        "sideloaded cannot read photos",
        check_file_read(&side, "/HOME/12345678/PHOTOS/A.JPG").is_err(),
    );
    check(
        "sideloaded cannot fetch LAN",
        check_network(&side, "https://192.168.1.1/", false).is_err(),
    );
    check(
        "sideloaded cannot SMTP",
        check_network(&side, "https://example.com:587/", false).is_err(),
    );
    check(
        "traversal canonicalised",
        canonical_path("/APPDATA/../KERNEL.ELF").as_deref() == Some("/KERNEL.ELF"),
    );
    check(
        "alias rejected",
        canonical_path("/APPS/ADDED/EVIL~1.HTM").is_none(),
    );
    check(
        "dns rebinding blocked",
        check_resolved_ip(&side, "example.com", [192, 168, 1, 1], false).is_err(),
    );

    let web = principal_for_url("https://example.com/page");
    check("web storage partition", web.storage_partition().contains("web-"));
    check(
        "web cannot read file",
        check_file_read(&web, "/APPS/SHEET.HTML").is_err(),
    );
    check(
        "web subresource LAN blocked",
        check_network(&web, "http://192.168.1.1/", false).is_err(),
    );
    check(
        "user navigation LAN allowed",
        check_network(&web, "http://192.168.1.1/", true).is_ok(),
    );

    let photos = principal_for_url("file:///PHOTO.HTM");
    check("photos manage", photos.can("photos.delete"));
    check(
        "partitions differ per app",
        writer.storage_partition() != photos.storage_partition(),
    );
    check(
        "legacy capability normalised",
        normalize_capability("local storage") == "storage.private",
    );
    check("dangerous classification", is_dangerous("photos.read_library")
        && !is_dangerous("storage.private"));

    // LenaAI (1.1): `ai` normalises to the dangerous
    // `ai.local`; only Writer/Spreadsheet are pre-granted.
    // Other first-party apps, sideloaded pages and web pages
    // cannot hold it (the bridge also refuses web/sideloaded
    // tiers outright, without a prompt).
    let sheet = principal_for_url("file:///APPS/sheet.html");
    let slides = principal_for_url("file:///APPS/slides.html");
    let clock = principal_for_url("file:///APPS/clock.html");
    check("ai capability normalised",
          normalize_capability("ai") == "ai.local"
              && is_dangerous("ai.local"));
    check("writer ai.local pre-granted", writer.can("ai.local"));
    check("spreadsheet ai.local pre-granted", sheet.can("ai.local"));
    check("slides ai.local not granted", !slides.can("ai.local"));
    check("clock ai.local not granted", !clock.can("ai.local"));
    check("web ai.local not granted", !web.can("ai.local"));
    // Entropy router (1.1): ai.escalate is dangerous and
    // pre-granted to nobody, Writer included.
    check("ai.escalate dangerous", is_dangerous("ai.escalate"));
    check("writer ai.escalate not granted", !writer.can("ai.escalate"));
    check("sheet ai.escalate not granted", !sheet.can("ai.escalate"));
    check("web ai.escalate not granted", !web.can("ai.escalate"));

    // Sandbox prompt (Jeff, 17 Dec 2026): reaching outside the
    // app's own folder prompts for that one file instead of
    // silently blocking; protected paths, other apps' private
    // data and web pages never prompt. Prompts made here are all
    // resolved, so none is left modal on the desktop.
    let prompt_app = principal_for_url("file:///DOWNLOAD/PROMPT.HTM");
    let prompts_before = pending_prompts().len();
    check(
        "outside-sandbox read blocked pending prompt",
        check_file_read(&prompt_app, "/PROMPTTEST.WBM").is_err(),
    );
    let queued: Vec<Prompt> = pending_prompts()
        .into_iter()
        .filter(|q| q.principal.app_id == prompt_app.app_id)
        .collect();
    check("outside-sandbox read queued one prompt", queued.len() == 1);
    // A second attempt while the prompt is pending does not stack
    // a duplicate prompt.
    let _ = check_file_read(&prompt_app, "/PROMPTTEST.WBM");
    check(
        "pending prompt not duplicated",
        pending_prompts().len() == prompts_before + 1,
    );
    if let Some(q) = queued.first() {
        let _ = resolve_prompt(q.id, GrantMode::Always);
    }
    check(
        "approved file read allowed",
        check_file_read(&prompt_app, "/PROMPTTEST.WBM").is_ok(),
    );
    check(
        "approval is for that file only",
        check_file_read(&prompt_app, "/OTHER.WBM").is_err(),
    );
    for q in pending_prompts()
        .into_iter()
        .filter(|q| q.principal.app_id == prompt_app.app_id)
    {
        let _ = resolve_prompt(q.id, GrantMode::Deny);
    }
    let denied_at = pending_prompts().len();
    check(
        "remembered deny blocks without re-prompting",
        check_file_read(&prompt_app, "/OTHER.WBM").is_err()
            && pending_prompts().len() == denied_at,
    );
    remove_grant(&prompt_app, "file.read:/prompttest.wbm");
    remove_grant(&prompt_app, "file.read:/other.wbm");
    let never_at = pending_prompts().len();
    check(
        "protected path never prompts",
        check_file_read(&prompt_app, "/APPKEY.TXT").is_err()
            && pending_prompts().len() == never_at,
    );
    check(
        "other app private data never prompts",
        check_file_read(&prompt_app, "/APPDATA/12345678/87654321/SECRET.TXT").is_err()
            && pending_prompts().len() == never_at,
    );
    check(
        "web page local file never prompts",
        check_file_read(&web, "/PROMPTTEST.WBM").is_err()
            && pending_prompts().len() == never_at,
    );
    // Allow-once: first use spends the persisted grant; the short
    // grace window keeps the rest of that one operation working.
    grant_file_access(&prompt_app, "/ONCE.TXT", false, GrantMode::Once);
    check(
        "allow-once read allowed then spent",
        check_file_read(&prompt_app, "/ONCE.TXT").is_ok()
            && grant_mode(&prompt_app, "file.read:/once.txt").is_none()
            && check_file_read(&prompt_app, "/ONCE.TXT").is_ok(),
    );

    // Slice-D pen test: bundle-2 credential files and
    // root system extensions are secret/protected — no
    // read, no write, no prompt, own-source claim or not.
    let cred_at = pending_prompts().len();
    for path in [
        "/WG.TXT", "/VNC.TXT", "/SMB.TXT", "/DRIVE.TXT", "/FACEPIN.TXT",
        "/OTASTATE.TXT", "/QWEN.GGUF", "/KERNEL.BAK", "/vault.img",
        "/WG.TXT ", "/./WG.TXT", "/APPDATA/../WG.TXT",
    ] {
        check(
            "credential file never app-readable",
            check_file_read(&prompt_app, path).is_err(),
        );
        check(
            "credential file never app-writable",
            check_file_write(&prompt_app, path, false).is_err(),
        );
    }
    check(
        "credential files never prompt",
        pending_prompts().len() == cred_at,
    );
    let wg_source = principal_for_url("file:///WG.TXT");
    check(
        "own-source claim does not unlock secret",
        check_file_read(&wg_source, "/WG.TXT").is_err(),
    );

    PROMPTS
        .lock()
        .retain(|q| pre_existing.contains(&q.id));
    println!("[permissiontest] {} passed, {} failed", pass, fail);
    (pass, fail)
}
