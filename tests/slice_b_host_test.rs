//! Host tests, LenaOS 1.1 slice B: backup restore on a
//! real disk image (path/manifest/category/rollback legs)
//! and the Settings system webapp (signed manifest
//! verification + broker-gated settings registry).
//!
//! Real kernel modules: platform/backup.rs,
//! platform/system_webapp.rs, platform/sync_manifest.rs,
//! process/folder_model.rs, crypto/sha256, crypto/ecdsa
//! (+bignum). Host stubs only at the edges (disk, timer,
//! users, fonts, power/accessibility backends, LENABAK1
//! container, isolation executor).
//!
//! The ECDSA fixture below is a test-only keypair minted
//! for this file; its private half was discarded and it
//! signs nothing outside these fixtures.
//!
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 tests/slice_b_host_test.rs \
//!     -o /tmp/slice_b && timeout 120 /tmp/slice_b
//!
//! Boundary method (Jeff): limit-1/limit/limit+1 on path
//! and component caps, value bounds either side, tamper
//! legs (signature, entry bytes, manifest fields, caps
//! escalation) must fail closed.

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

#[path = "../kernel/src/common/crypto/bignum.rs"]
pub mod bignum;
#[path = "../kernel/src/common/crypto/ecdsa.rs"]
pub mod ecdsa;
#[path = "../kernel/src/common/crypto/sha256/mod.rs"]
pub mod sha256;
#[path = "../kernel/src/common/process/folder_model.rs"]
pub mod folder_model_real;

pub mod rng {
    pub fn fill_bytes(out: &mut [u8]) {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
    }
}
pub mod crypto {
    pub use crate::{bignum, ecdsa, rng, sha256};
}

pub mod fs {
    pub mod boot_disk {
        use alloc::collections::{BTreeMap, BTreeSet};
        use alloc::string::String;
        use alloc::vec::Vec;
        pub static FILES: std::sync::Mutex<Option<BTreeMap<String, Vec<u8>>>> =
            std::sync::Mutex::new(None);
        pub static DIRS: std::sync::Mutex<Option<BTreeSet<String>>> =
            std::sync::Mutex::new(None);
        pub static WRITE_OK: std::sync::Mutex<bool> = std::sync::Mutex::new(true);
        fn key(p: &str) -> String {
            p.to_ascii_uppercase()
        }
        pub fn seed(path: &str, data: &[u8]) {
            FILES
                .lock()
                .unwrap()
                .get_or_insert_with(BTreeMap::new)
                .insert(key(path), data.to_vec());
        }
        pub fn snapshot(path: &str) -> Option<Vec<u8>> {
            FILES
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|m| m.get(&key(path)).cloned())
        }
        pub fn read_file(path: &str) -> Option<Vec<u8>> {
            snapshot(path)
        }
        pub fn write_file(path: &str, data: &[u8]) -> bool {
            if !*WRITE_OK.lock().unwrap() {
                return false;
            }
            seed(path, data);
            true
        }
        pub fn delete_file(path: &str) -> bool {
            FILES
                .lock()
                .unwrap()
                .get_or_insert_with(BTreeMap::new)
                .remove(&key(path))
                .is_some()
        }
        pub fn create_dir(path: &str) -> bool {
            DIRS.lock()
                .unwrap()
                .get_or_insert_with(BTreeSet::new)
                .insert(key(path))
        }
        pub fn is_file(path: &str) -> bool {
            snapshot(path).is_some()
        }
        pub fn is_dir(path: &str) -> bool {
            if DIRS
                .lock()
                .unwrap()
                .as_ref()
                .map(|d| d.contains(&key(path)))
                .unwrap_or(false)
            {
                return true;
            }
            // Infer directories from seeded file paths.
            let prefix = format!("{}/", key(path).trim_end_matches('/'));
            FILES
                .lock()
                .unwrap()
                .as_ref()
                .map(|m| m.keys().any(|k| k.starts_with(&prefix)))
                .unwrap_or(false)
        }
        pub fn list_dir(path: &str) -> Option<Vec<String>> {
            // Immediate children of `path` from the seeded map.
            let prefix = format!("{}/", key(path).trim_end_matches('/'));
            let files = FILES.lock().unwrap();
            let mut out: Vec<String> = Vec::new();
            if let Some(map) = files.as_ref() {
                for k in map.keys() {
                    if let Some(rest) = k.strip_prefix(&prefix) {
                        let first = rest.split('/').next().unwrap_or("");
                        if !first.is_empty() && !out.iter().any(|x| x == first) {
                            out.push(String::from(first));
                        }
                    }
                }
            }
            if out.is_empty() {
                None
            } else {
                Some(out)
            }
        }
        pub fn rename_file(from: &str, to: &str) -> Result<(), String> {
            let data = snapshot(from).ok_or_else(|| String::from("no source"))?;
            delete_file(from);
            seed(to, &data);
            Ok(())
        }
        pub fn data_origin() -> crate::platform::backup_plan::DataOrigin {
            // This harness's /data is a real second drive.
            crate::platform::backup_plan::DataOrigin::SecondDrive
        }
        pub fn is_system_path(path: &str) -> bool {
            let p = path.to_ascii_uppercase();
            ["/EFI", "/APPS", "/GAMES", "/STORE", "/FONTS"]
                .iter()
                .any(|d| p == *d || p.starts_with(&format!("{}/", d)))
        }
    }
}

pub mod drivers {
    pub mod timer {
        pub fn wall_clock_unix() -> Option<u64> {
            Some(1_797_778_800)
        }
        pub fn elapsed_ms() -> u64 {
            1_000_000
        }
        pub fn elapsed_sec() -> u64 {
            1_000
        }
    }
    pub mod vesa {
        pub mod ttf {
            use alloc::string::String;
            use alloc::vec::Vec;
            pub struct FontSource;
            impl FontSource {
                pub fn label(&self) -> &'static str {
                    "embedded"
                }
            }
            pub struct FontInfo {
                pub family: String,
                pub path: String,
                pub glyphs: u32,
                pub cff: bool,
                pub bytes: usize,
                pub source: FontSource,
            }
            pub struct UserFontScan {
                pub dir: String,
                pub loaded: Vec<FontInfo>,
                pub rejected: Vec<(String, &'static str)>,
            }
            pub fn user_font_dir() -> Option<String> {
                Some(String::from("/HOME/jeff/Fonts"))
            }
            pub fn font_inventory() -> Vec<FontInfo> {
                alloc::vec![FontInfo {
                    family: String::from("Noto Sans"),
                    path: String::from("(embedded)"),
                    glyphs: 1000,
                    cff: false,
                    bytes: 1024,
                    source: FontSource,
                }]
            }
            pub fn scan_user_fonts(_home: &str) -> UserFontScan {
                UserFontScan {
                    dir: String::from("/HOME/jeff/Fonts"),
                    loaded: Vec::new(),
                    rejected: Vec::new(),
                }
            }
        }
    }
}

pub mod users {
    use alloc::string::String;
    use alloc::vec::Vec;
    #[derive(Clone)]
    pub struct User {
        pub username: String,
        pub home_directory: String,
        pub is_admin: bool,
        pub is_active: bool,
    }
    pub static ADMIN: std::sync::Mutex<bool> = std::sync::Mutex::new(true);
    pub fn current_user() -> Option<User> {
        Some(User {
            username: String::from("jeff"),
            home_directory: String::from("/HOME/jeff"),
            is_admin: true,
            is_active: true,
        })
    }
    pub fn list_users() -> Vec<User> {
        alloc::vec![current_user().unwrap()]
    }
    pub fn session_can_administer() -> bool {
        *ADMIN.lock().unwrap()
    }
}

pub mod ai {
    pub mod knowledge {
        pub static ONLINE: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
        pub fn online_enabled() -> bool {
            *ONLINE.lock().unwrap()
        }
        pub fn set_online_enabled(on: bool) {
            *ONLINE.lock().unwrap() = on;
        }
    }
}

pub mod scheduler {
    use alloc::string::String;
    pub fn fmt_time(_t: u64) -> String {
        String::from("2026-12-22 20:00")
    }
    pub fn reload_after_restore() {}
    pub fn civil(_t: u64) -> (u32, u32, u32, u32, u32) {
        (2026, 12, 22, 20, 0)
    }
}

pub mod process {
    pub use crate::folder_model_real as folder_model;
    pub mod isolation {
        pub const MAX_BACKUP_ENTRIES: usize = 64;
        #[derive(Clone, Copy)]
        pub struct BackupEntry {
            pub path_hash: u64,
            pub size: u64,
            pub hash64: u64,
            pub secret: bool,
            pub category: u8,
        }
        pub fn backup_manifest_checksum(entries: &[BackupEntry]) -> u64 {
            entries.iter().fold(0u64, |a, e| {
                a ^ e.path_hash ^ e.size ^ ((e.category as u64) << 1 | e.secret as u64)
            })
        }
        pub struct RestoreExecutor {
            pub applied: usize,
        }
        impl RestoreExecutor {
            pub fn start(
                e: &[BackupEntry],
                c: u64,
                _s: bool,
            ) -> Result<(Self, ()), alloc::string::String> {
                if backup_manifest_checksum(e) != c {
                    return Err(alloc::string::String::from("bad manifest"));
                }
                Ok((Self { applied: 0 }, ()))
            }
            pub fn snapshot_done(&mut self) -> Result<(), ()> {
                Ok(())
            }
            pub fn applied_file(&mut self, _ok: bool) -> Result<(), ()> {
                self.applied += 1;
                Ok(())
            }
            pub fn commit(&mut self) -> Result<(), ()> {
                Ok(())
            }
        }
    }
}

pub mod platform {
    use alloc::string::String;
    use alloc::vec::Vec;

    // ---- settings backends (stub state) ----
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Locale {
        EnGb,
        DeDe,
    }
    impl Locale {
        pub const ALL: [Locale; 2] = [Locale::EnGb, Locale::DeDe];
        pub fn name(self) -> &'static str {
            match self {
                Locale::EnGb => "en-GB",
                Locale::DeDe => "de-DE",
            }
        }
        pub fn native_name(self) -> &'static str {
            match self {
                Locale::EnGb => "English (UK)",
                Locale::DeDe => "Deutsch",
            }
        }
        pub fn from_name(s: &str) -> Option<Self> {
            match s {
                "en-GB" | "en" => Some(Locale::EnGb),
                "de-DE" | "de" => Some(Locale::DeDe),
                _ => None,
            }
        }
    }
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum KeyboardLayout {
        Uk,
        De,
    }
    impl KeyboardLayout {
        pub const ALL: [KeyboardLayout; 2] =
            [KeyboardLayout::Uk, KeyboardLayout::De];
        pub fn name(self) -> &'static str {
            match self {
                KeyboardLayout::Uk => "UK",
                KeyboardLayout::De => "DE",
            }
        }
        pub fn from_name(s: &str) -> Option<Self> {
            match s.to_ascii_uppercase().as_str() {
                "UK" => Some(KeyboardLayout::Uk),
                "DE" => Some(KeyboardLayout::De),
                _ => None,
            }
        }
    }
    pub static LOCALE: std::sync::Mutex<Locale> = std::sync::Mutex::new(Locale::EnGb);
    pub static LAYOUT: std::sync::Mutex<KeyboardLayout> =
        std::sync::Mutex::new(KeyboardLayout::Uk);
    pub static TEXT_SCALE: std::sync::Mutex<u32> = std::sync::Mutex::new(1);
    pub static READER: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
    pub static PIPER: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
    pub static DOCK: std::sync::Mutex<bool> = std::sync::Mutex::new(true);
    pub static LOCK_TIMEOUT: std::sync::Mutex<u32> = std::sync::Mutex::new(0);

    pub fn locale() -> Locale {
        *LOCALE.lock().unwrap()
    }
    pub fn keyboard_layout() -> KeyboardLayout {
        *LAYOUT.lock().unwrap()
    }
    pub fn apply_locale_with_defaults(loc: Locale) {
        *LOCALE.lock().unwrap() = loc;
        *LAYOUT.lock().unwrap() = match loc {
            Locale::DeDe => KeyboardLayout::De,
            Locale::EnGb => KeyboardLayout::Uk,
        };
    }
    pub fn set_keyboard_layout(l: KeyboardLayout) {
        *LAYOUT.lock().unwrap() = l;
    }
    pub fn contrast_theme() -> accessibility11::ContrastTheme {
        *accessibility11::THEME.lock().unwrap()
    }
    pub fn set_contrast_theme(t: accessibility11::ContrastTheme) {
        *accessibility11::THEME.lock().unwrap() = t;
    }
    pub fn text_scale() -> u32 {
        *TEXT_SCALE.lock().unwrap()
    }
    pub fn set_text_scale(n: u32) {
        *TEXT_SCALE.lock().unwrap() = n.clamp(1, 2);
    }
    pub fn screen_reader() -> bool {
        *READER.lock().unwrap()
    }
    pub fn set_screen_reader(on: bool) {
        *READER.lock().unwrap() = on;
    }
    pub fn reader_voice_piper() -> bool {
        *PIPER.lock().unwrap()
    }
    pub fn set_reader_voice_piper(on: bool) {
        *PIPER.lock().unwrap() = on;
    }
    pub fn dock_labels() -> bool {
        *DOCK.lock().unwrap()
    }
    pub fn set_dock_labels(on: bool) {
        *DOCK.lock().unwrap() = on;
    }
    pub fn save_settings_pub() {}
    pub fn load_settings() {}
    pub fn screenlock_timeout_s() -> u32 {
        *LOCK_TIMEOUT.lock().unwrap()
    }
    pub fn screenlock_set_timeout_s(secs: u32) -> bool {
        if secs != 0 && !(screenlock::MIN_TIMEOUT_S..=screenlock::MAX_TIMEOUT_S).contains(&secs) {
            return false;
        }
        *LOCK_TIMEOUT.lock().unwrap() = secs;
        true
    }
    pub struct PowerInhibitGuard;
    pub fn power_inhibit_guard() -> PowerInhibitGuard {
        PowerInhibitGuard
    }
    pub fn power_status_line() -> String {
        String::from("state active")
    }
    pub fn power_policy_snapshot() -> power_policy::Policy {
        *power_policy::POLICY.lock().unwrap()
    }
    pub fn power_policy_apply(p: power_policy::Policy) {
        *power_policy::POLICY.lock().unwrap() = p.normalised();
    }

    pub mod screenlock {
        pub const MIN_TIMEOUT_S: u32 = 10;
        pub const MAX_TIMEOUT_S: u32 = 86_400;
    }

    pub mod accessibility11 {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum ContrastTheme {
            Normal,
            HighDark,
        }
        impl ContrastTheme {
            pub const ALL: [ContrastTheme; 2] =
                [ContrastTheme::Normal, ContrastTheme::HighDark];
            pub fn name(self) -> &'static str {
                match self {
                    ContrastTheme::Normal => "normal",
                    ContrastTheme::HighDark => "high-dark",
                }
            }
            pub fn label(self) -> &'static str {
                self.name()
            }
            pub fn from_name(s: &str) -> Option<Self> {
                match s {
                    "normal" => Some(ContrastTheme::Normal),
                    "high-dark" => Some(ContrastTheme::HighDark),
                    _ => None,
                }
            }
        }
        pub static THEME: std::sync::Mutex<ContrastTheme> =
            std::sync::Mutex::new(ContrastTheme::Normal);
    }

    pub mod accessibility {
        pub static STICKY: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
        pub static VISUAL: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
        pub static MAG: std::sync::Mutex<u32> = std::sync::Mutex::new(10);
        pub static SLOW: std::sync::Mutex<u32> = std::sync::Mutex::new(0);
        pub static DWELL: std::sync::Mutex<u32> = std::sync::Mutex::new(0);
        pub fn sticky_keys() -> bool { *STICKY.lock().unwrap() }
        pub fn set_sticky_keys(on: bool) { *STICKY.lock().unwrap() = on; }
        pub fn visual_alerts() -> bool { *VISUAL.lock().unwrap() }
        pub fn set_visual_alerts(on: bool) { *VISUAL.lock().unwrap() = on; }
        pub fn magnifier_tenths() -> u32 { *MAG.lock().unwrap() }
        pub fn set_magnifier_tenths(n: u32) { *MAG.lock().unwrap() = n.clamp(10, 40); }
        pub fn slow_keys_ms() -> u32 { *SLOW.lock().unwrap() }
        pub fn set_slow_keys_ms(n: u32) { *SLOW.lock().unwrap() = n; }
        pub fn dwell_ms() -> u32 { *DWELL.lock().unwrap() }
        pub fn announce_polite(_kind: &str, _text: &str) {}
        pub fn set_dwell_ms(n: u32) { *DWELL.lock().unwrap() = n; }
    }

    pub mod power_policy {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum CriticalAction {
            WarnOnly,
            Sleep,
            Shutdown,
        }
        impl CriticalAction {
            pub fn name(self) -> &'static str {
                match self {
                    CriticalAction::WarnOnly => "warn",
                    CriticalAction::Sleep => "sleep",
                    CriticalAction::Shutdown => "shutdown",
                }
            }
            pub fn from_name(s: &str) -> Option<Self> {
                match s {
                    "warn" => Some(CriticalAction::WarnOnly),
                    "sleep" => Some(CriticalAction::Sleep),
                    "shutdown" => Some(CriticalAction::Shutdown),
                    _ => None,
                }
            }
        }
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub struct Timeouts {
            pub dim_s: u32,
            pub display_off_s: u32,
            pub sleep_s: u32,
        }
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub struct Policy {
            pub ac: Timeouts,
            pub battery: Timeouts,
            pub battery_low_pct: u8,
            pub battery_critical_pct: u8,
            pub critical_action: CriticalAction,
            pub auto_sleep: bool,
        }
        impl Policy {
            pub fn normalised(mut self) -> Self {
                self.battery_low_pct = self.battery_low_pct.clamp(2, 90);
                self.battery_critical_pct = self
                    .battery_critical_pct
                    .clamp(1, self.battery_low_pct.saturating_sub(1).max(1));
                self
            }
        }
        pub static POLICY: std::sync::Mutex<Policy> = std::sync::Mutex::new(Policy {
            ac: Timeouts { dim_s: 300, display_off_s: 600, sleep_s: 0 },
            battery: Timeouts { dim_s: 120, display_off_s: 300, sleep_s: 900 },
            battery_low_pct: 20,
            battery_critical_pct: 7,
            critical_action: CriticalAction::WarnOnly,
            auto_sleep: false,
        });
    }

    pub mod bundle1 {
        use alloc::string::String;
        use alloc::vec::Vec;
        pub const BACKUP_MAX_TOTAL: u64 = 64 * 1024 * 1024;
        pub const BACKUP_MAX_FILES: usize = 1024;
        pub static MIC: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
        pub static WAKE: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
        pub fn mic_muted() -> bool { *MIC.lock().unwrap() }
        pub fn wake_armed() -> bool { *WAKE.lock().unwrap() }
        pub fn set_mic_muted(on: bool) { *MIC.lock().unwrap() = on; }
        pub fn set_wake_armed(on: bool) { *WAKE.lock().unwrap() = on; }
        // Plain length-prefixed stub container (test only);
        // the real LENABAK1 legs run in QEMU.
        pub fn backup_create(
            passphrase: &str,
            files: &[(String, Vec<u8>)],
        ) -> Result<Vec<u8>, String> {
            if passphrase.chars().count() < 8 {
                return Err(String::from("short"));
            }
            for (p, _) in files {
                if !super::backup::path_allowed(p) {
                    return Err(alloc::format!("path not allowed in backup: {}", p));
                }
            }
            let mut out = Vec::new();
            out.extend_from_slice(&(files.len() as u32).to_le_bytes());
            for (p, d) in files {
                out.extend_from_slice(&(p.len() as u32).to_le_bytes());
                out.extend_from_slice(p.as_bytes());
                out.extend_from_slice(&(d.len() as u64).to_le_bytes());
                out.extend_from_slice(d);
            }
            Ok(out)
        }
        pub fn backup_open(
            _passphrase: &str,
            data: &[u8],
        ) -> Result<Vec<(String, Vec<u8>)>, String> {
            if data.len() < 4 {
                return Err(String::from("empty"));
            }
            let count = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
            let mut p = 4usize;
            let mut files = Vec::new();
            for _ in 0..count {
                let plen = u32::from_le_bytes(
                    data.get(p..p + 4).ok_or("trunc")?.try_into().unwrap(),
                ) as usize;
                p += 4;
                let path = String::from_utf8_lossy(
                    data.get(p..p + plen).ok_or("trunc")?,
                )
                .into_owned();
                p += plen;
                let size = u64::from_le_bytes(
                    data.get(p..p + 8).ok_or("trunc")?.try_into().unwrap(),
                ) as usize;
                p += 8;
                let body = data.get(p..p + size).ok_or("trunc")?.to_vec();
                p += size;
                files.push((path, body));
            }
            Ok(files)
        }
    }

    pub mod permissions {
        use alloc::string::String;
        use alloc::vec::Vec;
        pub fn with_system_broker<R>(f: impl FnOnce() -> R) -> R {
            f()
        }
        pub fn export_grants() -> String {
            String::from("jeff|quiz|camera|always\n")
        }
        pub fn import_grants(text: &str) -> (usize, usize) {
            (text.lines().filter(|l| !l.is_empty()).count(), 0)
        }
        pub fn backup_wrap_key() -> Option<Vec<u8>> {
            Some(alloc::vec![5u8; 32])
        }
        pub fn invalidate_grant_cache() {}
    }

    #[path = "../../kernel/src/common/platform/sync_manifest.rs"]
    pub mod sync_manifest;
    #[path = "../../kernel/src/common/platform/backup_plan.rs"]
    pub mod backup_plan;
    #[path = "../../kernel/src/common/platform/backup.rs"]
    pub mod backup;
    #[path = "../../kernel/src/common/platform/system_webapp.rs"]
    pub mod system_webapp;

    pub fn _unused(_: Vec<String>) {}
}

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($name:expr, $cond:expr) => {{
        if $cond {
            unsafe { PASS += 1 }
        } else {
            unsafe { FAIL += 1 }
            std::println!("FAIL {}", $name);
        }
    }};
}

// Test-only ECDSA fixture (see header).
const FIXTURE_PUB: &str = "ce8b4afffd2d958aa0e84e3137d44e105cbdc55dd4d64a97509d21fe2c942f8ffdd3337fdf0709f6125317b5652e15874d09f12a4b53d75b4ffe3f2f82552dd5";
const FIXTURE_ENTRY: &[u8] = b"<html><title>Settings fixture</title></html>\n";
const FIXTURE_MANIFEST: &str = "# LenaOS system webapp manifest v1\nname=Settings\nid=org.lenaos.settings\nversion=1\nentry=/APPS/settings.html\ncaps=settings.read,settings.write,notify\nsha256=33c8d9625fd025809d085b48f792a1365a15730fb9603e5df91d47bba47001b3\n";
const FIXTURE_SIG: &str = "54d7cc026e7e577a0b9de14879bac10680c0716acff00192d992576c9a7f0e2385a447e3fad36caf5b73270f5059ae29c781cc1377f94f8c35e6e3a66b6b8b05";
const RAWFS_MANIFEST: &str = "# LenaOS system webapp manifest v1\nname=Settings\nid=org.lenaos.settings\nversion=1\nentry=/APPS/settings.html\ncaps=settings.read,raw_fs\nsha256=33c8d9625fd025809d085b48f792a1365a15730fb9603e5df91d47bba47001b3\n";
const RAWFS_SIG: &str = "5de003a7db4303daf006c9e7c740ef63846dc748c9af599bef5dbccc9da3db15830bb3000e5d563b1f823a7c3e760d95420bcf406a86f3fffc4f02fa52597295";
const HOME_MANIFEST: &str = "# LenaOS system webapp manifest v1\nname=Settings\nid=org.lenaos.settings\nversion=1\nentry=/HOME/settings.html\ncaps=settings.read,settings.write,notify\nsha256=33c8d9625fd025809d085b48f792a1365a15730fb9603e5df91d47bba47001b3\n";
const HOME_SIG: &str = "2c7e7c3577d59fa762d75039f8a4a57f8dffbe685238c190f183e40d0a9f67d7308fb5c091cf17ae28c876a7ac024048a3e73e5177609a5540653dca31abc665";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn main() {
    use platform::backup;
    use platform::system_webapp as sw;

    // ---------- backup path rules (LFN fix) ----------
    check!("8.3 user file allowed", backup::path_allowed("/TODO.TXT"));
    check!(
        "long filename under HOME allowed",
        backup::path_allowed("/HOME/jeff/Documents/a-long-file-name.txt")
    );
    check!(
        "username over 8 chars allowed",
        backup::path_allowed("/HOME/alexander-the-great/notes.txt")
    );
    check!(
        "app data long folder allowed",
        backup::path_allowed("/APPDATA/org.example.myapp/state.json")
    );
    check!("kernel refused", !backup::path_allowed("/KERNEL.ELF"));
    check!("users refused", !backup::path_allowed("/USERS.TXT"));
    check!("dotdot refused", !backup::path_allowed("/HOME/../USERS.TXT"));
    check!("backslash refused", !backup::path_allowed("/HOME\\jeff\\x.txt"));
    check!("tilde alias refused", !backup::path_allowed("/HOME/jeff/USER~1.TXT"));
    check!("trailing dot refused", !backup::path_allowed("/HOME/jeff/file.txt."));
    check!("empty component refused", !backup::path_allowed("/HOME//jeff/x.txt"));
    check!("relative refused", !backup::path_allowed("HOME/jeff/x.txt"));
    // Component cap 128: limit-1/limit/limit+1.
    for (n, want) in [(127usize, true), (128, true), (129, false)] {
        let p = format!("/HOME/jeff/{}", "a".repeat(n));
        check!("component cap boundary", backup::path_allowed(&p) == want);
    }
    // Total cap 192: build paths of exact length.
    for (total, want) in [(191usize, true), (192, true), (193, false)] {
        // Two components so the component cap does not
        // confound the total-length boundary.
        let base = "/HOME/jeff/";
        let rest = total - base.len();
        let first = rest / 2;
        let p = format!(
            "{}{}/{}",
            base,
            "a".repeat(first),
            "b".repeat(rest - first - 1)
        );
        check!("total cap boundary", backup::path_allowed(&p) == want);
    }
    // Seeded random in-range names allowed, illegal chars refused.
    let mut rng: u64 = 0x12345678;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    for _ in 0..50 {
        let len = 1 + (next() % 40) as usize;
        let name: String = (0..len)
            .map(|_| (b'a' + (next() % 26) as u8) as char)
            .collect();
        check!(
            "random LFN allowed",
            backup::path_allowed(&format!("/HOME/jeff/{}.txt", name))
        );
    }
    for bad in [':', '*', '?', '"', '<', '>', '|', '~'] {
        check!(
            "FAT-illegal char refused",
            !backup::path_allowed(&format!("/HOME/jeff/a{}b.txt", bad))
        );
    }

    // ---------- categories ----------
    check!("valid category", backup::valid_category("userfiles"));
    check!("bogus category refused", !backup::valid_category("bogus"));
    check!("empty category refused", !backup::valid_category(""));
    check!("manifest not selectable", !backup::valid_category("manifest"));

    // ---------- manifest cross-check ----------
    let todo = b"buy milk\n".to_vec();
    let manifest = format!(
        "# LenaOS backup manifest v1\nsecrets=excluded\nuserfiles|/TODO.TXT|{}|{}\n",
        todo.len(),
        hex(&crypto::sha256::hash(&todo))
    );
    let files = vec![
        ("/TODO.TXT".to_string(), todo.clone()),
        ("/BACKUP/MANIFEST.TXT".to_string(), manifest.clone().into_bytes()),
    ];
    check!("manifest matches", backup::verify_manifest(&files).is_ok());
    check!(
        "legacy no-manifest ok",
        backup::verify_manifest(&files[..1]).is_ok()
    );
    let mut tampered = files.clone();
    tampered[0].1 = b"buy oat milk\n".to_vec();
    check!(
        "manifest size/hash mismatch refused",
        backup::verify_manifest(&tampered).is_err()
    );
    let mut unlisted = files.clone();
    unlisted.push(("/note.txt".to_string(), b"hi".to_vec()));
    check!(
        "unlisted entry refused",
        backup::verify_manifest(&unlisted).is_err()
    );
    let ghost_manifest = format!(
        "{}userfiles|/note.txt|2|{}\n",
        manifest,
        hex(&crypto::sha256::hash(b"hi"))
    );
    let ghost = vec![
        ("/TODO.TXT".to_string(), todo.clone()),
        (
            "/BACKUP/MANIFEST.TXT".to_string(),
            ghost_manifest.into_bytes(),
        ),
    ];
    check!(
        "ghost listing refused",
        backup::verify_manifest(&ghost).is_err()
    );

    // ---------- create -> wipe -> restore over stub disk ----------
    fs::boot_disk::seed("/TODO.TXT", b"buy milk\n");
    fs::boot_disk::seed("/HOME/jeff/Documents/a-long-file-name.txt", b"dear diary\n");
    fs::boot_disk::seed("/settings.cfg", b"locale=de-DE\n");
    backup::handle_command("create correct-horse --to /data/BACKUP.BIN");
    let archive = fs::boot_disk::snapshot("/data/BACKUP.BIN")
        .expect("archive written to /data");
    check!("archive non-empty", archive.len() > 100);
    // Wipe: fresh disk state, only the archive survives.
    fs::boot_disk::seed("/TODO.TXT", b"sentinel\n");
    fs::boot_disk::delete_file("/HOME/jeff/Documents/a-long-file-name.txt");
    fs::boot_disk::seed("/settings.cfg", b"locale=en-GB\n");
    backup::handle_command("restore correct-horse /data/BACKUP.BIN");
    check!(
        "TODO restored",
        fs::boot_disk::snapshot("/TODO.TXT").as_deref() == Some(b"buy milk\n".as_slice())
    );
    check!(
        "LFN file restored",
        fs::boot_disk::snapshot("/HOME/jeff/Documents/a-long-file-name.txt")
            .as_deref()
            == Some(b"dear diary\n".as_slice())
    );
    check!(
        "settings restored",
        fs::boot_disk::snapshot("/settings.cfg").as_deref()
            == Some(b"locale=de-DE\n".as_slice())
    );
    // Bogus category: refused, sentinel untouched.
    fs::boot_disk::seed("/TODO.TXT", b"sentinel\n");
    backup::handle_command("restore correct-horse /data/BACKUP.BIN --category bogus");
    check!(
        "bogus category wrote nothing",
        fs::boot_disk::snapshot("/TODO.TXT").as_deref() == Some(b"sentinel\n".as_slice())
    );
    // Selective restore.
    backup::handle_command(
        "restore correct-horse /data/BACKUP.BIN --category userfiles",
    );
    check!(
        "selective restore wrote TODO",
        fs::boot_disk::snapshot("/TODO.TXT").as_deref() == Some(b"buy milk\n".as_slice())
    );

    // ---------- system webapp bundle verification ----------
    let ok = sw::verify_bundle(
        FIXTURE_MANIFEST.as_bytes(),
        FIXTURE_SIG,
        FIXTURE_ENTRY,
        FIXTURE_PUB,
    );
    check!("signed bundle verifies", ok.is_ok());
    if let Ok(b) = &ok {
        check!("bundle id", b.id == "org.lenaos.settings");
        check!(
            "bundle caps",
            b.caps
                == process::folder_model::syscap::SETTINGS_READ
                    | process::folder_model::syscap::SETTINGS_WRITE
                    | process::folder_model::syscap::NOTIFY
        );
    }
    check!(
        "tampered entry refused",
        sw::verify_bundle(
            FIXTURE_MANIFEST.as_bytes(),
            FIXTURE_SIG,
            b"<html>evil</html>",
            FIXTURE_PUB
        )
        .is_err()
    );
    let mut bad_sig = FIXTURE_SIG.to_string();
    bad_sig.replace_range(0..2, "00");
    check!(
        "tampered signature refused",
        sw::verify_bundle(
            FIXTURE_MANIFEST.as_bytes(),
            &bad_sig,
            FIXTURE_ENTRY,
            FIXTURE_PUB
        )
        .is_err()
    );
    check!(
        "tampered manifest refused",
        sw::verify_bundle(
            FIXTURE_MANIFEST.replace("version=1", "version=2").as_bytes(),
            FIXTURE_SIG,
            FIXTURE_ENTRY,
            FIXTURE_PUB
        )
        .is_err()
    );
    check!(
        "raw_fs cap refused despite valid signature",
        sw::verify_bundle(
            RAWFS_MANIFEST.as_bytes(),
            RAWFS_SIG,
            FIXTURE_ENTRY,
            FIXTURE_PUB
        )
        .is_err()
    );
    check!(
        "entry outside system tree refused despite valid signature",
        sw::verify_bundle(
            HOME_MANIFEST.as_bytes(),
            HOME_SIG,
            FIXTURE_ENTRY,
            FIXTURE_PUB
        )
        .is_err()
    );
    check!(
        "wrong public key refused",
        sw::verify_bundle(
            FIXTURE_MANIFEST.as_bytes(),
            FIXTURE_SIG,
            FIXTURE_ENTRY,
            &"ab".repeat(64)
        )
        .is_err()
    );
    check!(
        "truncated sig refused",
        sw::verify_bundle(
            FIXTURE_MANIFEST.as_bytes(),
            &FIXTURE_SIG[..64],
            FIXTURE_ENTRY,
            FIXTURE_PUB
        )
        .is_err()
    );

    // ---------- settings registry via bridge ----------
    // Seed the real signed bundle from the repo; the
    // compiled-in public key verifies it host-side too.
    fs::boot_disk::seed(
        "/APPS/settings.html",
        include_bytes!("../system/apps/settings.html"),
    );
    fs::boot_disk::seed(
        "/APPS/settings.manifest.txt",
        include_bytes!("../system/apps/settings.manifest.txt"),
    );
    fs::boot_disk::seed(
        "/APPS/settings.manifest.sig",
        include_bytes!("../system/apps/settings.manifest.sig"),
    );
    check!(
        "real bundle verifies",
        sw::verified_settings().is_ok()
    );
    check!(
        "bridge get locale",
        sw::bridge_get("locale").as_deref() == Ok("en-GB")
    );
    check!(
        "bridge set without user activation refused",
        sw::bridge_set("dock_labels", "off", false).is_err()
    );
    check!(
        "bridge set with activation stores",
        sw::bridge_set("dock_labels", "off", true).as_deref() == Ok("off")
            && sw::bridge_get("dock_labels").as_deref() == Ok("off")
    );
    check!(
        "locale set applies layout default",
        sw::bridge_set("locale", "de-DE", true).as_deref() == Ok("de-DE")
            && sw::bridge_get("layout").as_deref() == Ok("DE")
    );
    check!(
        "bogus locale refused, value kept",
        sw::bridge_set("locale", "xx-YY", true).is_err()
            && sw::bridge_get("locale").as_deref() == Ok("de-DE")
    );
    for (key, val) in [
        ("text_scale", "0"),
        ("text_scale", "3"),
        ("power_low_pct", "101"),
        ("power_low_pct", "-1"),
        ("power_ac_dim", "86401"),
        ("screenlock_timeout_s", "5"),
        ("screenlock_timeout_s", "86401"),
        ("magnifier_tenths", "101"),
        ("slow_keys_ms", "5001"),
        ("no_such_key", "x"),
        ("users_list", "x"),
        ("reader_voice", "shout"),
        ("power_critical_action", "explode"),
    ] {
        check!(
            "out-of-bound/unknown set refused",
            sw::bridge_set(key, val, true).is_err()
        );
    }
    check!(
        "power pct normalised and reported",
        sw::bridge_set("power_low_pct", "95", true).as_deref() == Ok("90")
    );
    check!(
        "screenlock 0 and bounds ok",
        sw::bridge_set("screenlock_timeout_s", "0", true).as_deref() == Ok("0")
            && sw::bridge_set("screenlock_timeout_s", "10", true).as_deref()
                == Ok("10")
            && sw::bridge_set("screenlock_timeout_s", "86400", true).as_deref()
                == Ok("86400")
    );
    check!(
        "users list read-only names only",
        sw::bridge_get("users_list")
            .map(|u| u.contains("jeff|admin|active") && !u.contains('$'))
            .unwrap_or(false)
    );
    check!(
        "fonts rescan action",
        sw::bridge_action("fonts_rescan", true).is_ok()
    );
    check!(
        "unknown action refused",
        sw::bridge_action("shell", true).is_err()
    );
    *users::ADMIN.lock().unwrap() = false;
    check!(
        "non-admin set refused",
        sw::bridge_set("dock_labels", "on", true).is_err()
    );
    check!(
        "non-admin get still allowed",
        sw::bridge_get("dock_labels").is_ok()
    );
    *users::ADMIN.lock().unwrap() = true;
    let (sp, sf) = sw::selftest();
    check!("module selftest clean", sf == 0 && sp > 0);

    let (pass, fail) = unsafe { (PASS, FAIL) };
    std::println!("slice-b host: {}/{} passed", pass, pass + fail);
    if fail > 0 {
        std::process::exit(1);
    }
}
