// LENAOS-LINK: dba4fb33-02f4-4bef-832b-8447d972d5f7 component=system-webapp-settings area=system-webapps mirrored=no
//! Real system webapps (1.1 slice B, Jeff 22 Dec 2026:
//! clear the 1.1 list; system webapps read-only signed
//! bundled, Settings first; shell/dock/terminal/login/
//! installer/accessibility/inference stay native).
//!
//! Until now `process::folder_model` held only the policy
//! core (manifest shape, capability broker decisions) and
//! Settings was a native window. This module is the real
//! thing for the first system webapp:
//!
//! - Bundle on the boot disk, read-only by write policy
//!   (/APPS is a system path for User/App callers):
//!   `/APPS/settings.html`, `/APPS/settings.manifest.txt`,
//!   `/APPS/settings.manifest.sig`.
//! - Manifest is ECDSA P-256 signed (same maths and hex
//!   shape as the store catalog, different key/domain);
//!   the public key is compiled into the kernel, the
//!   private key stays off-device and out of the repo
//!   (`scripts/sign-system-webapp.py` keygen/sign/verify).
//!   The manifest pins the entry file's SHA-256, so a
//!   tampered or swapped page fails verification even
//!   though it sits in a system location.
//! - Identity is never the page's say-so: permissions
//!   resolves `org.lenaos.settings` only when the code
//!   hash of the bytes actually loaded equals the signed
//!   manifest hash, and the JS bridge (`lenaosSettings`)
//!   is injected only for that principal.
//! - Every bridge call goes through the folder-model
//!   broker (`decide_intent`): reads need SETTINGS_READ,
//!   writes SETTINGS_WRITE plus user confirmation — here
//!   confirmation means a real click/key activation in
//!   the page (the browser tracks it; a script setting
//!   values on load is refused) and an admin session.
//!   Raw-FS/shell intents do not exist in the bridge.
//! - Settings keys are a fixed registry over the real
//!   backends (platform settings, accessibility, power
//!   policy, fonts registry, users, backup status).
//!   Unknown keys and out-of-bound values are refused
//!   with the reason; sets return the value actually
//!   stored (after normalisation), never an echo.
//!
//! Honest limits: one system webapp (Settings) so far —
//! Paint stays native; the native Settings window remains
//! for Jobs/Bluetooth/wallpaper/face-PIN until those move;
//! users are listed read-only (create/delete/password
//! stay in the native User Manager / serial, deliberately
//! not reachable from a web page); screenlock timeout is
//! not persisted yet (screenlock slice 1 limit).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use spin::Mutex;

use crate::println;
use crate::process::folder_model::{
    decide_intent, syscap, validate_manifest, IntentDecision, Name,
    SystemIntent, SystemWebAppManifest,
};

pub const SETTINGS_ID: &str = "org.lenaos.settings";
pub const SETTINGS_ENTRY: &str = "/APPS/settings.html";
pub const SETTINGS_MANIFEST_PATH: &str = "/APPS/settings.manifest.txt";
pub const SETTINGS_SIG_PATH: &str = "/APPS/settings.manifest.sig";

/// ECDSA P-256 public key (qx||qy, 128 hex chars) for
/// system-webapp bundles. Replaced by
/// scripts/sign-system-webapp.py on keygen; the matching
/// private key is never committed.
pub const SYSTEM_WEBAPP_PUBKEY_HEX: &str =
    "dd682831c5c24151be71b960204ffad536c3cb470dfe0f680d0a3c6979d476ae\
     a82e0d6d6e3fd1506a0d73f25ff93d87486c846d60fdad4be89579d44d2e7ed8";

const SIGN_DOMAIN: &[u8] = b"LenaOS system webapp v1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBundle {
    pub id: String,
    pub name: String,
    pub version: u32,
    pub entry: String,
    pub caps: u32,
    pub entry_sha256: String,
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let b = cleaned.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16)? as u8;
        let lo = (b[i + 1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn cap_bit(name: &str) -> Option<u32> {
    match name {
        "settings.read" => Some(syscap::SETTINGS_READ),
        "settings.write" => Some(syscap::SETTINGS_WRITE),
        "file.pick" => Some(syscap::FILE_PICK),
        "file.save" => Some(syscap::FILE_SAVE),
        "notify" => Some(syscap::NOTIFY),
        "network" => Some(syscap::NETWORK),
        "clipboard" => Some(syscap::CLIPBOARD),
        // Named so a manifest asking for them is refused by
        // the broker validation, not silently dropped.
        "raw_fs" => Some(syscap::RAW_FS),
        "shell" => Some(syscap::SHELL),
        _ => None,
    }
}

/// Parse + verify one bundle. Pure over its inputs so the
/// boundary tests can drive it with tampered fixtures:
/// signature over the manifest bytes, entry hash pinned
/// by the manifest, folder-model manifest validation
/// (signed/bundled/read-only/grantable caps only).
pub fn verify_bundle(
    manifest_bytes: &[u8],
    sig_hex: &str,
    entry_bytes: &[u8],
    pubkey_hex: &str,
) -> Result<VerifiedBundle, String> {
    // Signature first: nothing in an unsigned manifest is
    // even parsed for trust decisions.
    let key = hex_decode(pubkey_hex)
        .filter(|k| k.len() == 64)
        .ok_or_else(|| String::from("system webapp public key malformed"))?;
    let sig = hex_decode(sig_hex)
        .filter(|s| s.len() == 64)
        .ok_or_else(|| String::from("system webapp signature malformed"))?;
    let mut hasher = crate::crypto::sha256::Sha256::new();
    hasher.update(SIGN_DOMAIN);
    hasher.update(manifest_bytes);
    let digest = hasher.finalize();
    if !crate::crypto::ecdsa::verify(
        crate::crypto::ecdsa::Curve::P256,
        &key[..32],
        &key[32..],
        &digest,
        &sig[..32],
        &sig[32..],
    ) {
        return Err(String::from(
            "system webapp manifest signature INVALID — refusing",
        ));
    }

    let text = core::str::from_utf8(manifest_bytes)
        .map_err(|_| String::from("system webapp manifest is not UTF-8"))?;
    let mut name = String::new();
    let mut id = String::new();
    let mut version: u32 = 0;
    let mut entry = String::new();
    let mut caps: u32 = 0;
    let mut sha = String::new();
    let mut seen: Vec<&str> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("system webapp manifest line malformed: {}", line))?;
        if seen.contains(&k) {
            return Err(format!("system webapp manifest repeats {}", k));
        }
        seen.push(k);
        match k {
            "name" => name = v.to_string(),
            "id" => id = v.to_string(),
            "version" => {
                version = v
                    .parse()
                    .map_err(|_| String::from("system webapp version malformed"))?
            }
            "entry" => entry = v.to_string(),
            "caps" => {
                for cap in v.split(',') {
                    let bit = cap_bit(cap.trim()).ok_or_else(|| {
                        format!("system webapp manifest asks for unknown cap {}", cap)
                    })?;
                    if caps & bit != 0 {
                        return Err(format!(
                            "system webapp manifest repeats cap {}",
                            cap
                        ));
                    }
                    caps |= bit;
                }
            }
            "sha256" => sha = v.to_ascii_lowercase(),
            _ => {
                return Err(format!(
                    "system webapp manifest has unknown field {}",
                    k
                ))
            }
        }
    }
    if name.is_empty() || id.is_empty() || entry.is_empty() {
        return Err(String::from("system webapp manifest incomplete"));
    }
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(String::from("system webapp manifest sha256 malformed"));
    }
    // The entry must live in the read-only system tree;
    // a signed manifest pointing into user-writable space
    // is still refused (defence in depth: signing mistakes
    // must not become a writable-code path).
    if !crate::fs::boot_disk::is_system_path(&entry) {
        return Err(format!(
            "system webapp entry {} is not in the read-only system tree",
            entry
        ));
    }
    let actual = hex_encode(&crate::crypto::sha256::hash(entry_bytes));
    if actual != sha {
        return Err(format!(
            "system webapp entry hash mismatch for {} — refusing",
            entry
        ));
    }
    let manifest = SystemWebAppManifest {
        name: Name::from_str(&name).unwrap_or(Name::EMPTY),
        version,
        signed: true,
        bundled: true,
        read_only: true,
        caps,
    };
    validate_manifest(&manifest)
        .map_err(|e| format!("system webapp manifest refused: {:?}", e))?;
    Ok(VerifiedBundle {
        id,
        name,
        version,
        entry,
        caps,
        entry_sha256: sha,
    })
}

/// Cached verification of the bundled Settings webapp.
/// The bundle is read-only, so one verification per boot
/// is enough; failures are cached too and logged once.
static SETTINGS_BUNDLE: Mutex<Option<Result<VerifiedBundle, String>>> =
    Mutex::new(None);

pub fn verified_settings() -> Result<VerifiedBundle, String> {
    let mut slot = SETTINGS_BUNDLE.lock();
    if let Some(result) = slot.as_ref() {
        return result.clone();
    }
    let result = (|| {
        let manifest = crate::fs::boot_disk::read_file(SETTINGS_MANIFEST_PATH)
            .ok_or_else(|| {
                format!("no {} on disk", SETTINGS_MANIFEST_PATH)
            })?;
        let sig = crate::fs::boot_disk::read_file(SETTINGS_SIG_PATH)
            .ok_or_else(|| format!("no {} on disk", SETTINGS_SIG_PATH))?;
        let entry = crate::fs::boot_disk::read_file(SETTINGS_ENTRY)
            .ok_or_else(|| format!("no {} on disk", SETTINGS_ENTRY))?;
        let bundle = verify_bundle(
            &manifest,
            &String::from_utf8_lossy(&sig),
            &entry,
            SYSTEM_WEBAPP_PUBKEY_HEX,
        )?;
        if bundle.id != SETTINGS_ID || bundle.entry != SETTINGS_ENTRY {
            return Err(format!(
                "system webapp bundle is {} at {}, not Settings — refusing",
                bundle.id, bundle.entry
            ));
        }
        Ok(bundle)
    })();
    match &result {
        Ok(b) => println!(
            "[syswebapp] {} v{} verified (signed manifest, entry sha256 {}…)",
            b.id,
            b.version,
            &b.entry_sha256[..12]
        ),
        Err(e) => println!("[syswebapp] Settings bundle refused: {}", e),
    }
    *slot = Some(result.clone());
    result
}

/// True when these exact bytes are the verified Settings
/// entry — the identity test permissions + the JS bridge
/// both use.
pub fn is_verified_settings_code(code_hash_hex: &str) -> bool {
    match verified_settings() {
        Ok(b) => b.entry_sha256.eq_ignore_ascii_case(code_hash_hex),
        Err(_) => false,
    }
}

fn broker(intent: SystemIntent, user_confirmed: bool) -> Result<(), String> {
    let bundle = verified_settings()?;
    let manifest = SystemWebAppManifest {
        name: Name::from_str(&bundle.name).unwrap_or(Name::EMPTY),
        version: bundle.version,
        signed: true,
        bundled: true,
        read_only: true,
        caps: bundle.caps,
    };
    match decide_intent(&manifest, intent, user_confirmed) {
        IntentDecision::Allow => Ok(()),
        other => Err(format!(
            "system webapp intent {:?} refused by broker: {:?}",
            intent, other
        )),
    }
}

// ===================== settings registry =====================

fn on_off(v: &str) -> Option<bool> {
    match v {
        "on" | "true" | "1" => Some(true),
        "off" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn bool_str(on: bool) -> String {
    String::from(if on { "on" } else { "off" })
}

fn bounded_u32(v: &str, lo: u32, hi: u32, key: &str) -> Result<u32, String> {
    let n: u32 = v
        .parse()
        .map_err(|_| format!("{} must be a number {}-{}", key, lo, hi))?;
    if n < lo || n > hi {
        return Err(format!("{} {} out of bounds ({}-{})", key, n, lo, hi));
    }
    Ok(n)
}

/// Read one setting. Broker-gated by the caller-facing
/// `get` below; this is the registry itself.
fn read_key(key: &str) -> Result<String, String> {
    use super::accessibility;
    Ok(match key {
        "locale" => super::locale().name().to_string(),
        "layout" => super::keyboard_layout().name().to_string(),
        "contrast_theme" => super::contrast_theme().name().to_string(),
        "text_scale" => format!("{}", super::text_scale()),
        "screen_reader" => bool_str(super::screen_reader()),
        "reader_voice" => String::from(if super::reader_voice_piper() {
            "piper"
        } else {
            "formant"
        }),
        "dock_labels" => bool_str(super::dock_labels()),
        "mic_muted" => bool_str(super::bundle1::mic_muted()),
        "wake_armed" => bool_str(super::bundle1::wake_armed()),
        "ai_online" => bool_str(crate::ai::knowledge::online_enabled()),
        "sticky_keys" => bool_str(accessibility::sticky_keys()),
        "visual_alerts" => bool_str(accessibility::visual_alerts()),
        "magnifier_tenths" => format!("{}", accessibility::magnifier_tenths()),
        "slow_keys_ms" => format!("{}", accessibility::slow_keys_ms()),
        "dwell_ms" => format!("{}", accessibility::dwell_ms()),
        "screenlock_timeout_s" => format!("{}", super::screenlock_timeout_s()),
        "power_status" => super::power_status_line(),
        "backup_status" => super::backup::status_summary().join("\n"),
        "current_user" => crate::users::current_user()
            .map(|u| {
                format!(
                    "{} ({})",
                    u.username,
                    if u.is_admin { "admin" } else { "user" }
                )
            })
            .unwrap_or_else(|| String::from("(no session)")),
        // Read-only listings. Users: names/role/active
        // only — password hashes never leave the users
        // module, and account changes stay native.
        "users_list" => crate::users::list_users()
            .iter()
            .map(|u| {
                format!(
                    "{}|{}|{}",
                    u.username,
                    if u.is_admin { "admin" } else { "user" },
                    if u.is_active { "active" } else { "inactive" }
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
        "fonts_dir" => crate::drivers::vesa::ttf::user_font_dir()
            .unwrap_or_else(|| String::from("~/Fonts (created on login)")),
        "fonts_list" => crate::drivers::vesa::ttf::font_inventory()
            .iter()
            .map(|f| {
                format!(
                    "{} [{}] {} glyphs, {}, {} bytes, {}",
                    f.family,
                    f.source.label(),
                    f.glyphs,
                    if f.cff { "CFF" } else { "glyf" },
                    f.bytes,
                    f.path
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
        "locales_list" => super::Locale::ALL
            .iter()
            .map(|l| format!("{}|{}", l.name(), l.native_name()))
            .collect::<Vec<_>>()
            .join("\n"),
        "layouts_list" => super::KeyboardLayout::ALL
            .iter()
            .map(|l| l.name())
            .collect::<Vec<_>>()
            .join(","),
        "themes_list" => super::accessibility11::ContrastTheme::ALL
            .iter()
            .map(|t| format!("{}|{}", t.name(), t.label()))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => {
            // Power policy legs share one shape.
            if let Some(v) = power_read(key) {
                v
            } else {
                return Err(format!("unknown settings key {}", key));
            }
        }
    })
}

fn power_read(key: &str) -> Option<String> {
    let p = super::power_policy_snapshot();
    Some(match key {
        "power_ac_dim" => format!("{}", p.ac.dim_s),
        "power_ac_off" => format!("{}", p.ac.display_off_s),
        "power_ac_sleep" => format!("{}", p.ac.sleep_s),
        "power_bat_dim" => format!("{}", p.battery.dim_s),
        "power_bat_off" => format!("{}", p.battery.display_off_s),
        "power_bat_sleep" => format!("{}", p.battery.sleep_s),
        "power_low_pct" => format!("{}", p.battery_low_pct),
        "power_critical_pct" => format!("{}", p.battery_critical_pct),
        "power_critical_action" => p.critical_action.name().to_string(),
        "power_auto_sleep" => bool_str(p.auto_sleep),
        _ => return None,
    })
}

fn power_write(key: &str, value: &str) -> Option<Result<(), String>> {
    let mut p = super::power_policy_snapshot();
    let secs = |v: &str| bounded_u32(v, 0, 86_400, key);
    let result = (|| -> Result<(), String> {
        match key {
            "power_ac_dim" => p.ac.dim_s = secs(value)?,
            "power_ac_off" => p.ac.display_off_s = secs(value)?,
            "power_ac_sleep" => p.ac.sleep_s = secs(value)?,
            "power_bat_dim" => p.battery.dim_s = secs(value)?,
            "power_bat_off" => p.battery.display_off_s = secs(value)?,
            "power_bat_sleep" => p.battery.sleep_s = secs(value)?,
            "power_low_pct" => {
                p.battery_low_pct = bounded_u32(value, 0, 100, key)? as u8
            }
            "power_critical_pct" => {
                p.battery_critical_pct = bounded_u32(value, 0, 100, key)? as u8
            }
            "power_critical_action" => {
                p.critical_action =
                    super::power_policy::CriticalAction::from_name(value)
                        .ok_or_else(|| {
                            String::from(
                                "power_critical_action must be warn|sleep|shutdown",
                            )
                        })?
            }
            "power_auto_sleep" => {
                p.auto_sleep = on_off(value).ok_or_else(|| {
                    String::from("power_auto_sleep must be on|off")
                })?
            }
            _ => return Ok(()),
        }
        super::power_policy_apply(p);
        Ok(())
    })();
    // Distinguish "not a power key" from a refused value.
    if power_read(key).is_none() && result.is_ok() {
        None
    } else {
        Some(result)
    }
}

/// Write one setting; returns the value actually stored.
fn write_key(key: &str, value: &str) -> Result<String, String> {
    use super::accessibility;
    let need_bool = |v: &str| {
        on_off(v).ok_or_else(|| format!("{} must be on|off", key))
    };
    match key {
        "locale" => {
            let loc = super::Locale::from_name(value)
                .ok_or_else(|| format!("unknown locale {}", value))?;
            super::apply_locale_with_defaults(loc);
        }
        "layout" => {
            let layout = super::KeyboardLayout::from_name(value)
                .ok_or_else(|| format!("unknown keyboard layout {}", value))?;
            super::set_keyboard_layout(layout);
        }
        "contrast_theme" => {
            let theme = super::accessibility11::ContrastTheme::from_name(value)
                .ok_or_else(|| format!("unknown contrast theme {}", value))?;
            super::set_contrast_theme(theme);
        }
        "text_scale" => {
            let n = bounded_u32(value, 1, 2, key)?;
            super::set_text_scale(n);
        }
        "screen_reader" => super::set_screen_reader(need_bool(value)?),
        "reader_voice" => match value {
            "formant" => super::set_reader_voice_piper(false),
            "piper" => super::set_reader_voice_piper(true),
            _ => return Err(String::from("reader_voice must be formant|piper")),
        },
        "dock_labels" => super::set_dock_labels(need_bool(value)?),
        "mic_muted" => super::bundle1::set_mic_muted(need_bool(value)?),
        "wake_armed" => super::bundle1::set_wake_armed(need_bool(value)?),
        "ai_online" => {
            crate::ai::knowledge::set_online_enabled(need_bool(value)?);
            super::save_settings_pub();
        }
        "sticky_keys" => accessibility::set_sticky_keys(need_bool(value)?),
        "visual_alerts" => accessibility::set_visual_alerts(need_bool(value)?),
        "magnifier_tenths" => {
            let n = bounded_u32(value, 0, 100, key)?;
            accessibility::set_magnifier_tenths(n);
        }
        "slow_keys_ms" => {
            accessibility::set_slow_keys_ms(bounded_u32(value, 0, 5_000, key)?)
        }
        "dwell_ms" => {
            accessibility::set_dwell_ms(bounded_u32(value, 0, 5_000, key)?)
        }
        "screenlock_timeout_s" => {
            let n = bounded_u32(value, 0, 86_400, key)?;
            if !super::screenlock_set_timeout_s(n) {
                return Err(format!(
                    "screenlock_timeout_s must be 0 (off) or {}-{}",
                    super::screenlock::MIN_TIMEOUT_S,
                    super::screenlock::MAX_TIMEOUT_S
                ));
            }
        }
        _ => match power_write(key, value) {
            Some(result) => result?,
            None => {
                return Err(format!(
                    "settings key {} is read-only or unknown",
                    key
                ))
            }
        },
    }
    read_key(key)
}

// ===================== bridge entry points =====================
// Called only from the JS bridge, which exists only in a
// page whose principal is the verified Settings bundle.
// The broker + session checks live here so no other
// caller can skip them.

pub fn bridge_get(key: &str) -> Result<String, String> {
    broker(SystemIntent::SettingsGet, false)?;
    // Registry reads as system service (see bridge_set):
    // e.g. backup status reads /BACKUP.TXT, outside the
    // Settings principal's folder rights.
    super::permissions::with_system_broker(|| read_key(key))
}

pub fn bridge_set(key: &str, value: &str, user_activated: bool) -> Result<String, String> {
    broker(SystemIntent::SettingsSet, user_activated)?;
    if !crate::users::session_can_administer() {
        return Err(String::from(
            "settings changes need an admin session",
        ));
    }
    // The page runs under the Settings principal, whose
    // folder-model rights do not include /settings.cfg:
    // the broker performs the write as a system service
    // (without this, sets applied in memory but the
    // save was denied and nothing persisted).
    let stored = super::permissions::with_system_broker(|| write_key(key, value))?;
    println!("[syswebapp] settings set {}={}", key, stored);
    Ok(stored)
}

pub fn bridge_action(action: &str, user_activated: bool) -> Result<String, String> {
    broker(SystemIntent::SettingsSet, user_activated)?;
    if !crate::users::session_can_administer() {
        return Err(String::from(
            "settings changes need an admin session",
        ));
    }
    match action {
        "fonts_rescan" => {
            let user = crate::users::current_user()
                .ok_or_else(|| String::from("log in first (fonts are per-user)"))?;
            let scan = super::permissions::with_system_broker(|| {
                crate::drivers::vesa::ttf::scan_user_fonts(&user.home_directory)
            });
            let mut out = format!(
                "{} user font(s) from {} ({} rejected)",
                scan.loaded.len(),
                scan.dir,
                scan.rejected.len()
            );
            for (name, reason) in &scan.rejected {
                out.push_str(&format!("\nrejected {}: {}", name, reason));
            }
            println!("[syswebapp] fonts rescan: {}", out);
            Ok(out)
        }
        _ => Err(format!("unknown settings action {}", action)),
    }
}

/// Serial `syswebapp` command: status + selftest, so the
/// bundle state is checkable without opening the page.
pub fn handle_command(rest: &str) {
    match rest.trim() {
        "" | "status" => match verified_settings() {
            Ok(b) => println!(
                "[syswebapp] {} '{}' v{} entry {} caps {:#x} sha256 {}",
                b.id, b.name, b.version, b.entry, b.caps, b.entry_sha256
            ),
            Err(e) => println!("[syswebapp] {}", e),
        },
        "test" => {
            let (pass, fail) = selftest();
            println!("[syswebapptest] {}/{} passed", pass, pass + fail);
        }
        _ => println!("Usage: syswebapp [status|test]"),
    }
}

/// In-guest boundary checks over the pure parts (manifest
/// parsing refusals that do not need a valid signature,
/// registry bounds). Signature tamper legs live in the
/// host test, which can mint fixture keys.
pub fn selftest() -> (u32, u32) {
    let mut pass = 0u32;
    let mut fail = 0u32;
    let mut check = |name: &str, ok: bool| {
        if ok {
            pass += 1;
        } else {
            fail += 1;
            println!("[syswebapptest] FAIL {}", name);
        }
    };
    // Unsigned/garbage bundles refuse before parsing.
    check(
        "garbage manifest refused",
        verify_bundle(b"junk", "00", b"<html>", SYSTEM_WEBAPP_PUBKEY_HEX).is_err(),
    );
    check(
        "empty sig refused",
        verify_bundle(b"junk", "", b"<html>", SYSTEM_WEBAPP_PUBKEY_HEX).is_err(),
    );
    check(
        "short sig refused",
        verify_bundle(b"junk", &"ab".repeat(31), b"<html>", SYSTEM_WEBAPP_PUBKEY_HEX)
            .is_err(),
    );
    // Registry bounds (read/write round-trip on a harmless
    // key, restored afterwards).
    let before = read_key("dock_labels").unwrap_or_default();
    check(
        "dock_labels round-trip",
        write_key("dock_labels", "off").as_deref() == Ok("off")
            && write_key("dock_labels", "on").as_deref() == Ok("on"),
    );
    let _ = write_key("dock_labels", &before);
    check(
        "text_scale 0 refused",
        write_key("text_scale", "0").is_err(),
    );
    check(
        "text_scale 3 refused",
        write_key("text_scale", "3").is_err(),
    );
    check(
        "unknown key refused",
        write_key("no_such_key", "x").is_err() && read_key("no_such_key").is_err(),
    );
    check(
        "read-only key refused",
        write_key("users_list", "x").is_err(),
    );
    check(
        "power pct 101 refused",
        write_key("power_low_pct", "101").is_err(),
    );
    check(
        "locale bogus refused",
        write_key("locale", "xx-YY").is_err(),
    );
    check(
        "users_list has no hashes",
        read_key("users_list")
            .map(|s| !s.contains('$') && s.len() < 4096)
            .unwrap_or(false),
    );
    (pass, fail)
}
