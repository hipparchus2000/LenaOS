// LENAOS-LINK: 965d0186-46f8-5d04-84f6-b64fa1aec2eb component=backup area=backup
//! OS backup/restore (Jeff, 16 Dec 2026, queued after app
//! permissions). Category/manifest layer over the existing
//! LENABAK1 encrypted container in bundle1 (PBKDF2 +
//! XChaCha20-Poly1305 chunks, per-file SHA-256, verify-first).
//!
//! Default backup: settings, schedules, sync indexes, installed
//! store apps (code + registry), app private data, partitioned
//! web storage, user collections and semantic permission grants.
//! Secrets are opt-in only. The device key, trust roots, kernel,
//! boot files, users/setup raw files and the vault image are
//! never included; grants are exported semantically and re-signed
//! with the target device key on restore.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use spin::Mutex;

use crate::println;
use super::backup_plan::{
    archive_path_warns_unmounted_data, plan_destination, plan_restore,
    restore_action, DestError, DestMount, RestoreAction, RestoreEntry,
    RestoreOpts,
};
use super::bundle1::{backup_create, backup_open};
use super::permissions;

const STATUS_FILE: &str = "/BACKUP.TXT";
const MANIFEST_PATH: &str = "/BACKUP/MANIFEST.TXT";
const GRANTS_PATH: &str = "/BACKUP/GRANTS.TXT";

const SECRET_FILES: &[&str] = &[
    "/WG.TXT",
    "/VNC.TXT",
    "/NOTIFY.TXT",
    "/DRIVE.TXT",
    "/FACEPIN.TXT",
    "/SMB.TXT",
    "/COOKIES.TXT",
];

pub fn category_of(path: &str) -> Option<&'static str> {
    // Round 30: '..' components used to ride the
    // /HOME/ etc prefix rules to arbitrary paths.
    if path.contains("/../") || path.ends_with("/..") || path.contains('\\') {
        return None;
    }
    let p = path.to_ascii_uppercase();
    if p == MANIFEST_PATH {
        return Some("manifest");
    }
    if p == GRANTS_PATH {
        return Some("grants");
    }
    if SECRET_FILES.iter().any(|f| p == *f) {
        return Some("secrets");
    }
    match p.as_str() {
        "/SETTINGS.CFG" | "/DISPLAY.CFG" | "/BUNDLE2.TXT" | "/PODCAST.TXT" => {
            return Some("settings")
        }
        "/JOBS.TXT" | "/JOBS.LOG" => return Some("schedules"),
        "/SYNC/CAL.TXT" | "/SYNC/MAIL.TXT" | "/SYNC/MANIFEST.TXT" => return Some("sync"),
        "/WEBSTOR.TXT" => return Some("appdata"),
        "/TODO.TXT" | "/NOTE.TXT" => return Some("userfiles"),
        _ => {}
    }
    if p.starts_with("/APPS/ADDED/") {
        return Some("apps");
    }
    if p.starts_with("/APPDATA/") {
        return Some("appdata");
    }
    if p.starts_with("/HOME/") {
        return Some("userfiles");
    }
    None
}

/// Categories a selective restore may name. Anything else is
/// refused by name (1.1 slice B: `--category bogus` used to
/// select only the manifest and report "restore complete:
/// 0 file(s)" — a silent no-op dressed as success).
pub const CATEGORIES: &[&str] = &[
    "settings", "schedules", "sync", "apps", "appdata",
    "userfiles", "grants", "secrets",
];

pub fn valid_category(name: &str) -> bool {
    CATEGORIES.contains(&name)
}

/// Stable executor category code (isolation::BackupEntry).
pub fn category_code(name: &str) -> u8 {
    match name {
        "settings" => 1,
        "schedules" => 2,
        "sync" => 3,
        "apps" => 4,
        "appdata" => 5,
        "userfiles" => 6,
        "grants" => 7,
        "secrets" => 8,
        "manifest" => 9,
        _ => 0,
    }
}

/// Paths a backup may contain / a restore may write. User
/// data and settings yes; trust roots, credentials, kernel
/// and the vault image itself no — restoring those from an
/// archive would be a privilege-escalation path, and the
/// vault is already encrypted at rest.
///
/// 1.1 slice B: components may be FAT long names. The old
/// rule demanded 8.3 components, so one long-named file
/// under /HOME (or a username over 8 chars, or an app-data
/// folder named for its app id) made the *whole* default
/// backup fail in backup_create. LFN is bounded instead:
/// total <= 192 bytes, component <= 128 bytes, no FAT-
/// illegal characters, no `~` (8.3 alias smuggling, same
/// rule as permissions::canonical_path), no dot/space
/// component edges (FAT aliases), no `.`/`..`/empty
/// components, and the category allowlist still decides.
pub const BACKUP_PATH_MAX: usize = 192;
pub const BACKUP_COMPONENT_MAX: usize = 128;

pub fn path_allowed(path: &str) -> bool {
    if !path.starts_with('/')
        || path.len() < 2
        || path.len() > BACKUP_PATH_MAX
        || path.contains('\\')
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    if category_of(path).is_none() {
        return false;
    }
    path[1..].split('/').all(|comp| {
        !comp.is_empty()
            && comp.len() <= BACKUP_COMPONENT_MAX
            && comp != "."
            && comp != ".."
            && !comp.starts_with('.')
            && !comp.starts_with(' ')
            && !comp.ends_with('.')
            && !comp.ends_with(' ')
            && !comp.bytes().all(|b| b == b'.')
            && comp.bytes().all(|b| {
                !matches!(b, b':' | b'*' | b'?' | b'"' | b'<' | b'>' | b'|' | b'~')
            })
    })
}

/// Cross-check the synthetic manifest against the archive
/// entries (1.1 slice B). The container AEAD + per-file
/// SHA-256 already prove the bytes are what was written;
/// this proves the manifest a user reads with `backup
/// list` describes exactly those bytes — every non-manifest
/// entry listed once with matching category/size/SHA-256,
/// every listing present, nothing unlisted. Legacy
/// archives without a manifest still pass (documented).
pub fn verify_manifest(files: &[(String, Vec<u8>)]) -> Result<(), String> {
    let Some((_, body)) = files.iter().find(|(p, _)| p == MANIFEST_PATH) else {
        return Ok(());
    };
    let text = core::str::from_utf8(body)
        .map_err(|_| String::from("backup manifest is not UTF-8"))?;
    let mut listed: Vec<(String, String, u64, String)> = Vec::new();
    for line in text.lines() {
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("created=")
            || line.starts_with("secrets=")
            || line.starts_with("vault=")
            || line.starts_with("users=")
        {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() != 4 {
            return Err(format!("backup manifest line malformed: {}", line));
        }
        let (cat, path, size, sha) = (parts[0], parts[1], parts[2], parts[3]);
        if category_of(path) != Some(cat) {
            return Err(format!(
                "backup manifest category mismatch for {}",
                path
            ));
        }
        let size: u64 = size
            .parse()
            .map_err(|_| format!("backup manifest size malformed for {}", path))?;
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("backup manifest hash malformed for {}", path));
        }
        if listed.iter().any(|(_, p, _, _)| p.eq_ignore_ascii_case(path)) {
            return Err(format!("backup manifest lists {} twice", path));
        }
        listed.push((
            cat.to_string(),
            path.to_string(),
            size,
            sha.to_ascii_lowercase(),
        ));
    }
    for (path, data) in files {
        if path == MANIFEST_PATH {
            continue;
        }
        let Some((_, _, size, sha)) = listed
            .iter()
            .find(|(_, p, _, _)| p.eq_ignore_ascii_case(path))
        else {
            return Err(format!(
                "backup entry {} is not in the manifest — refusing",
                path
            ));
        };
        if *size != data.len() as u64 {
            return Err(format!("backup manifest size mismatch for {}", path));
        }
        if hex(&crate::crypto::sha256::hash(data)) != *sha {
            return Err(format!("backup manifest hash mismatch for {}", path));
        }
    }
    for (_, path, _, _) in &listed {
        if !files.iter().any(|(p, _)| p.eq_ignore_ascii_case(path)) {
            return Err(format!(
                "backup manifest lists {} but the archive lacks it — refusing",
                path
            ));
        }
    }
    Ok(())
}

/// Returns true when the walk hit a cap (depth or file
/// count) and may have left files behind. Slice B: the
/// caps used to truncate silently, so a "successful"
/// backup could omit user files; create() now refuses
/// with the reason (docs/BACKUP.md preflight rule).
fn collect_recursive(root: &str, out: &mut Vec<String>, depth: u32) -> bool {
    if depth > 5 {
        // Only a truncation if something actually lives here.
        return crate::fs::boot_disk::list_dir(root)
            .is_some_and(|n| !n.is_empty());
    }
    let mut truncated = false;
    if let Some(names) = crate::fs::boot_disk::list_dir(root) {
        let mut names = names;
        names.sort();
        for name in names {
            if out.len() >= 900 {
                truncated = true;
                break;
            }
            let child = format!("{}/{}", root.trim_end_matches('/'), name);
            if crate::fs::boot_disk::is_dir(&child) {
                truncated |= collect_recursive(&child, out, depth + 1);
            } else if crate::fs::boot_disk::is_file(&child) {
                out.push(child);
            }
        }
    }
    truncated
}

fn default_paths(include_secrets: bool) -> (Vec<String>, bool) {
    let mut paths: Vec<String> = Vec::new();
    for p in [
        "/settings.cfg",
        "/display.cfg",
        "/BUNDLE2.TXT",
        "/PODCAST.TXT",
        "/JOBS.TXT",
        "/JOBS.LOG",
        "/SYNC/CAL.TXT",
        "/SYNC/MAIL.TXT",
        "/APPS/ADDED/REG.TXT",
        "/WEBSTOR.TXT",
        "/TODO.TXT",
        "/note.txt",
    ] {
        if crate::fs::boot_disk::is_file(p) {
            paths.push(p.to_string());
        }
    }
    // Installed app code, verified against the registry on restore.
    let mut truncated = collect_recursive("/APPS/ADDED", &mut paths, 0);
    truncated |= collect_recursive("/APPDATA", &mut paths, 0);
    truncated |= collect_recursive("/HOME", &mut paths, 0);
    if include_secrets {
        for p in SECRET_FILES {
            if crate::fs::boot_disk::is_file(p) {
                paths.push(p.to_string());
            }
        }
    }
    paths.sort_by_key(|p| p.to_ascii_uppercase());
    paths.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    (paths, truncated)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn ensure_parents(path: &str) {
    let mut cur = String::new();
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    for part in parts.iter().take(parts.len().saturating_sub(1)) {
        cur.push('/');
        cur.push_str(part);
        let _ = permissions::with_system_broker(|| crate::fs::boot_disk::create_dir(&cur));
    }
}

fn status_lines() -> Vec<String> {
    crate::fs::boot_disk::read_file(STATUS_FILE)
        .map(|d| {
            String::from_utf8_lossy(&d)
                .lines()
                .map(|l| l.to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn status_get(key: &str) -> Option<String> {
    status_lines().iter().find_map(|l| {
        l.split_once('=')
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v.to_string())
    })
}

fn status_set(pairs: &[(&str, String)]) {
    let mut lines: Vec<String> = status_lines()
        .into_iter()
        .filter(|l| {
            let key = l.split('=').next().unwrap_or("");
            !pairs.iter().any(|(k, _)| *k == key)
        })
        .collect();
    for (k, v) in pairs {
        // Round 30: a value with newline/'=' (e.g. a
        // crafted destination) corrupted status parsing.
        let clean: String = v
            .chars()
            .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
            .collect();
        lines.push(format!("{}={}", k, clean));
    }
    lines.sort();
    let text = format!("{}\n", lines.join("\n"));
    let _ = permissions::with_system_broker(|| {
        crate::fs::boot_disk::write_file(STATUS_FILE, text.as_bytes())
    });
}

pub fn status_summary() -> Vec<String> {
    let mut out = Vec::new();
    match status_get("last_success") {
        Some(t) => out.push(format!(
            "Last backup: {} to {} ({} files, {} bytes)",
            t,
            status_get("destination").unwrap_or_default(),
            status_get("files").unwrap_or_default(),
            status_get("bytes").unwrap_or_default()
        )),
        None => out.push(String::from("No backup yet.")),
    }
    if let Some(s) = status_get("schedule") {
        out.push(format!("Schedule: daily {} (keep {})", s, status_get("keep").unwrap_or_else(|| "3".into())));
    } else {
        out.push(String::from("Schedule: off (backup schedule daily HH:MM)"));
    }
    out.push(String::from(
        "Includes settings, jobs, sync, installed apps, app data, files, grants.",
    ));
    out.push(String::from(
        "Secrets opt-in (--secrets). Vault, users and device key never included.",
    ));
    // 1.1: last computed manifest diff (cached by
    // `backup diff`; computing it hashes every file, so the
    // Settings draw path never does it per frame).
    let cached = DIFF_CACHE.lock().clone();
    if !cached.is_empty() {
        out.push(format!("Since last manifest: {}", cached));
    } else {
        out.push(String::from(
            "Sync diff: run 'backup diff' (serial) to compare against the saved manifest.",
        ));
    }
    out
}

// ==================== 1.1 manifest diff / sync ====================
// Engine is sync_manifest.rs; here is the disk side: build
// the current manifest from the default backup set, compare
// with the saved one at /SYNC/MANIFEST.TXT, and plan a
// three-way sync against a remote manifest file. The saved
// manifest itself is excluded from the diff (it would
// otherwise change itself every time).

pub const SYNC_MANIFEST_PATH: &str = "/SYNC/MANIFEST.TXT";
static DIFF_CACHE: Mutex<String> = Mutex::new(String::new());

pub fn current_manifest() -> super::sync_manifest::Manifest {
    let mut entries = Vec::new();
    for path in default_paths(false).0 {
        if path.eq_ignore_ascii_case(SYNC_MANIFEST_PATH) {
            continue;
        }
        let Some(cat) = category_of(&path) else { continue };
        if let Some(data) = crate::fs::boot_disk::read_file(&path) {
            entries.push(super::sync_manifest::Entry {
                category: cat.to_string(),
                path,
                size: data.len() as u64,
                hash: hex(&crate::crypto::sha256::hash(&data)),
            });
        }
    }
    super::sync_manifest::Manifest::from_entries(entries)
}

fn saved_manifest() -> Option<super::sync_manifest::Manifest> {
    let data = crate::fs::boot_disk::read_file(SYNC_MANIFEST_PATH)?;
    super::sync_manifest::Manifest::parse(&String::from_utf8_lossy(&data)).ok()
}

/// Diff current vs saved manifest; caches the summary for
/// Settings. Returns printable lines.
pub fn diff_lines(save: bool) -> Vec<String> {
    let current = current_manifest();
    let saved = saved_manifest().unwrap_or_default();
    let d = super::sync_manifest::diff(&saved, &current);
    let mut out = alloc::vec![format!(
        "backup diff vs {}: {}",
        SYNC_MANIFEST_PATH,
        d.summary()
    )];
    out.extend(d.lines(40));
    if d.lines(usize::MAX).len() > 40 {
        out.push(String::from("... (truncated; full list via backup manifest)"));
    }
    *DIFF_CACHE.lock() = d.summary();
    if save {
        ensure_parents(SYNC_MANIFEST_PATH);
        let ok = permissions::with_system_broker(|| {
            crate::fs::boot_disk::write_file(
                SYNC_MANIFEST_PATH,
                current.serialise().as_bytes(),
            )
        });
        out.push(if ok {
            format!("saved {} ({} entries) as the new sync base", SYNC_MANIFEST_PATH, current.entries.len())
        } else {
            format!("could not write {}", SYNC_MANIFEST_PATH)
        });
        if ok {
            *DIFF_CACHE.lock() = String::from("0 added, 0 changed, 0 deleted, 0 renamed (just saved)");
        }
    }
    out
}

/// Three-way sync plan: base = saved manifest, local =
/// current, remote = a manifest file (e.g. copied from
/// another machine). Plan only — applying transfers is the
/// transport's job (Drive mirror / SMB / USB), and conflicts
/// are never auto-resolved.
pub fn sync_plan_lines(remote_path: &str) -> Vec<String> {
    let Some(data) = crate::fs::boot_disk::read_file(remote_path) else {
        return alloc::vec![format!("backup sync-plan: no {} on disk", remote_path)];
    };
    let remote = match super::sync_manifest::Manifest::parse(&String::from_utf8_lossy(&data)) {
        Ok(m) => m,
        Err(e) => return alloc::vec![format!("backup sync-plan: {}", e)],
    };
    let base = saved_manifest().unwrap_or_default();
    let local = current_manifest();
    let actions = super::sync_manifest::three_way(&base, &local, &remote);
    let mut out = alloc::vec![format!(
        "sync plan (base {} entries, local {}, remote {}): {}",
        base.entries.len(),
        local.entries.len(),
        remote.entries.len(),
        super::sync_manifest::sync_summary(&actions)
    )];
    for a in actions.iter().filter(|a| !matches!(a, super::sync_manifest::SyncAction::Unchanged(_))).take(40) {
        out.push(a.describe());
    }
    out
}

struct CreateOpts {
    destination: String,
    include_secrets: bool,
    explicit: Vec<String>,
}

fn create(passphrase: &str, opts: &CreateOpts) -> Result<String, String> {
    // Slice C: validate/classify the destination before any
    // work. In particular /data/... with nothing mounted at
    // /data is refused (it used to land silently in a DATA
    // directory on the boot disk with the same-disk warning
    // suppressed), and system/settings/backed-up-tree paths
    // can no longer be overwritten by an archive.
    let dest_plan = plan_destination(
        &opts.destination,
        crate::fs::boot_disk::data_origin(),
    )
    .map_err(|e| format!("{}: {}", opts.destination, e.describe()))?;
    let mut wanted = if opts.explicit.is_empty() {
        let (paths, truncated) = default_paths(opts.include_secrets);
        if truncated {
            return Err(String::from(
                "backup set exceeds the collection caps (900 files / depth 5) —                  refusing rather than silently omitting files; back up a subset by path",
            ));
        }
        paths
    } else {
        opts.explicit.clone()
    };
    // Round 30: duplicate explicit paths were archived
    // twice; the destination must not be an input.
    wanted.sort_by_key(|p| p.to_ascii_uppercase());
    wanted.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    if wanted
        .iter()
        .any(|p| p.eq_ignore_ascii_case(&opts.destination))
    {
        return Err(format!(
            "destination {} is also a backup input",
            opts.destination
        ));
    }
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut manifest = String::from("# LenaOS backup manifest v1\n");
    if let Some(now) = crate::drivers::timer::wall_clock_unix() {
        manifest.push_str(&format!("created={}\n", crate::scheduler::fmt_time(now)));
    }
    manifest.push_str(&format!(
        "secrets={}\n",
        if opts.include_secrets { "included" } else { "excluded" }
    ));
    manifest.push_str("vault=excluded\nusers=excluded (recreate accounts, then restore)\n");
    let mut total: u64 = 0;
    for path in &wanted {
        let Some(cat) = category_of(path) else {
            return Err(format!(
                "path not allowed in backup: {} (categories: settings, schedules, sync, apps, appdata, userfiles{})",
                path,
                if opts.include_secrets { ", secrets" } else { "; secrets need --secrets" }
            ));
        };
        if !path_allowed(path) {
            return Err(format!(
                "path not allowed in backup: {} (name too long or FAT-illegal characters)",
                path
            ));
        }
        if cat == "secrets" && !opts.include_secrets {
            return Err(format!("{} is a secret file — pass --secrets to include it", path));
        }
        let data = crate::fs::boot_disk::read_file(path)
            .ok_or_else(|| format!("cannot read {} — aborting, no archive written", path))?;
        total = total.saturating_add(data.len() as u64);
        manifest.push_str(&format!(
            "{}|{}|{}|{}\n",
            cat,
            path,
            data.len(),
            hex(&crate::crypto::sha256::hash(&data))
        ));
        files.push((path.clone(), data));
    }
    // Semantic grants + manifest as synthetic entries.
    let grants = permissions::export_grants();
    manifest.push_str(&format!(
        "grants|{}|{}|{}\n",
        GRANTS_PATH,
        grants.len(),
        hex(&crate::crypto::sha256::hash(grants.as_bytes()))
    ));
    // Round 30: grants+manifest count toward the cap
    // (they were excluded from `total`).
    total = total
        .saturating_add(grants.len() as u64)
        .saturating_add(manifest.len() as u64);
    files.push((GRANTS_PATH.to_string(), grants.into_bytes()));
    files.push((MANIFEST_PATH.to_string(), manifest.into_bytes()));

    if files.len() > super::bundle1::BACKUP_MAX_FILES {
        return Err(format!(
            "too many files ({} > {} cap) — back up a subset by path",
            files.len(),
            super::bundle1::BACKUP_MAX_FILES
        ));
    }
    if total > super::bundle1::BACKUP_MAX_TOTAL {
        return Err(format!(
            "backup too large ({} bytes, cap {}) — back up a subset by path",
            total,
            super::bundle1::BACKUP_MAX_TOTAL
        ));
    }

    let blob = backup_create(passphrase, &files)?;
    // Write to temp, read back and verify, then replace. The
    // previous backup survives until the new one verifies.
    let tmp = "/BACKUP.TMP";
    ensure_parents(&opts.destination);
    if !permissions::with_system_broker(|| crate::fs::boot_disk::write_file(tmp, &blob)) {
        return Err(format!("could not write {}", tmp));
    }
    let readback = crate::fs::boot_disk::read_file(tmp)
        .ok_or_else(|| "could not read back temp archive".to_string())?;
    if let Err(e) = backup_open(passphrase, &readback) {
        let _ = permissions::with_system_broker(|| crate::fs::boot_disk::delete_file(tmp));
        return Err(format!("read-back verification failed: {}", e));
    }
    if crate::fs::boot_disk::is_file(&opts.destination) {
        let _ = permissions::with_system_broker(|| {
            crate::fs::boot_disk::delete_file(&opts.destination)
        });
    }
    // Cross-mount rename is copy+delete in boot_disk.
    permissions::with_system_broker(|| {
        crate::fs::boot_disk::rename_file(tmp, &opts.destination)
    })
    .map_err(|e| format!("could not move archive to {}: {:?}", opts.destination, e))?;

    let when = crate::drivers::timer::wall_clock_unix()
        .map(crate::scheduler::fmt_time)
        .unwrap_or_else(|| "unknown time".to_string());
    status_set(&[
        ("last_success", when),
        ("destination", opts.destination.clone()),
        ("files", format!("{}", files.len())),
        ("bytes", format!("{}", blob.len())),
        ("sha256", hex(&crate::crypto::sha256::hash(&blob))),
    ]);
    Ok(format!(
        "wrote {}: {} file(s), {} bytes encrypted, verified by read-back{}",
        opts.destination,
        files.len(),
        blob.len(),
        if dest_plan.off_boot_disk {
            " — on the second drive at /data"
        } else if dest_plan.mount == DestMount::Data {
            " — WARNING: /data is a partition on the boot disk, does not protect against disk loss (attach a second drive for that)"
        } else {
            " — WARNING: same disk, does not protect against disk loss (use --to /data/BACKUP.BIN with a second drive attached)"
        }
    ))
}

fn restore(
    passphrase: &str,
    archive: &str,
    category: Option<&str>,
    dry_run: bool,
    include_secrets: bool,
) -> Result<String, String> {
    if let Some(want) = category {
        if !valid_category(want) {
            return Err(format!(
                "unknown backup category '{}' (want one of: {})",
                want,
                CATEGORIES.join(", ")
            ));
        }
    }
    if archive_path_warns_unmounted_data(
        archive,
        crate::fs::boot_disk::data_origin(),
    ) {
        println!("[backup] WARNING: nothing is mounted at /data, so {} is being read from a DATA directory on the boot disk, not a second drive", archive);
    }
    let data = crate::fs::boot_disk::read_file(archive)
        .ok_or_else(|| format!("no {} on disk", archive))?;
    let files = backup_open(passphrase, &data)?;
    // Manifest must describe exactly these entries before
    // anything is selected or written (slice B).
    verify_manifest(&files)?;
    // Slice C: plan the restore (selection, caps, duplicate
    // paths, exact counts) before anything is written.
    // Round 30 rule preserved inside the planner: unknown
    // paths are refused, never written under the broker.
    let plan_entries: Vec<RestoreEntry> = files
        .iter()
        .map(|(path, body)| {
            let on_disk = crate::fs::boot_disk::read_file(path);
            RestoreEntry {
                path,
                size: body.len() as u64,
                category: category_of(path),
                unchanged: on_disk.as_deref() == Some(body.as_slice()),
                exists: on_disk.is_some(),
            }
        })
        .collect();
    let plan_opts = RestoreOpts {
        category,
        include_secrets,
        max_files: super::bundle1::BACKUP_MAX_FILES,
        max_total_bytes: super::bundle1::BACKUP_MAX_TOTAL,
    };
    let plan = plan_restore(&plan_entries, &plan_opts)
        .map_err(|e| e.describe().to_string())?;
    let mut selected: Vec<(String, Vec<u8>)> = Vec::new();
    for ((path, body), entry) in files.iter().zip(plan_entries.iter()) {
        match restore_action(entry, &plan_opts) {
            RestoreAction::Write
            | RestoreAction::Unchanged
            | RestoreAction::Manifest
            | RestoreAction::Grants => {
                selected.push((path.clone(), body.clone()))
            }
            RestoreAction::SkipSecret => println!(
                "[backup] skipping secret {} (pass --secrets to restore it)",
                path
            ),
            RestoreAction::RefuseUncategorised => println!(
                "[backup] skipping uncategorised {} (refused)",
                path
            ),
            RestoreAction::SkipCategory => {}
        }
    }
    if dry_run {
        let mut out = String::new();
        for ((path, body), entry) in files.iter().zip(plan_entries.iter()) {
            let state = match restore_action(entry, &plan_opts) {
                RestoreAction::Write if entry.exists => "overwrite",
                RestoreAction::Write => "new",
                RestoreAction::Unchanged => "unchanged",
                RestoreAction::Manifest => "manifest (verified, not written)",
                RestoreAction::Grants => "grants (imported after files verify)",
                RestoreAction::SkipCategory => continue,
                RestoreAction::SkipSecret => "skipped secret (needs --secrets)",
                RestoreAction::RefuseUncategorised => "refused (uncategorised)",
            };
            out.push_str(&format!("{} {} ({} bytes)\n", state, path, body.len()));
        }
        out.push_str(&format!(
            "dry-run: {} file(s) to write ({} new, {} overwrite, {} bytes), {} unchanged, {} skipped by category, {} secret(s) skipped, nothing written",
            plan.write_files, plan.new_files, plan.overwrite_files,
            plan.write_bytes, plan.unchanged_files,
            plan.skipped_category, plan.skipped_secret
        ));
        return Ok(out);
    }

    // Slice 11: drive the RestoreExecutor state machine over
    // the real selected files (verify -> snapshot -> apply ->
    // commit); a refused plan aborts before any write.
    let entries: Vec<crate::process::isolation::BackupEntry> = selected
        .iter().map(|(path, body)| {
            let mut h: u64 = 0xcbf29ce484222325;
            for b in path.bytes().chain(body.iter().copied()) {
                h ^= b as u64; h = h.wrapping_mul(0x100000001b3);
            }
            let cat = category_of(path).unwrap_or("");
            crate::process::isolation::BackupEntry {
                path_hash: h, size: body.len() as u64, hash64: h,
                secret: cat == "secrets",
                category: category_code(cat) }
        }).collect();
    let checksum =
        crate::process::isolation::backup_manifest_checksum(&entries);
    // Executor plan caps at MAX_BACKUP_ENTRIES; larger archives
    // restore without it (logged) rather than being refused.
    let mut executor = if entries.len()
        <= crate::process::isolation::MAX_BACKUP_ENTRIES {
        Some(crate::process::isolation::RestoreExecutor::start(
            &entries, checksum, include_secrets)
            .map_err(|e| format!("restore plan refused {:?}", e))?.0)
    } else {
        println!("[backup] slice11 executor skipped: {} files > cap",
            entries.len());
        None
    };

    // Rollback snapshot of everything we are about to overwrite.
    let mut rollback: Vec<(String, Option<Vec<u8>>)> = Vec::new();
    for (path, _) in &selected {
        if path != MANIFEST_PATH && path != GRANTS_PATH {
            rollback.push((path.clone(), crate::fs::boot_disk::read_file(path)));
        }
    }

    if let Some(ex) = executor.as_mut() { let _ = ex.snapshot_done(); }
    // One rollback path for both failure legs (slice B:
    // read-back failure used to return with the restored
    // files left in place).
    let rollback_all = |rollback: &[(String, Option<Vec<u8>>)]| {
        for (p, old) in rollback {
            match old {
                Some(old) => {
                    ensure_parents(p);
                    let _ = permissions::with_system_broker(|| {
                        crate::fs::boot_disk::write_file(p, old)
                    });
                }
                None => {
                    let _ = permissions::with_system_broker(|| {
                        crate::fs::boot_disk::delete_file(p)
                    });
                }
            }
        }
    };
    let mut written = 0usize;
    let mut grants_msg = String::new();
    let mut grants_body: Option<Vec<u8>> = None;
    for (path, body) in &selected {
        if path == MANIFEST_PATH {
            continue;
        }
        if path == GRANTS_PATH {
            // Round 30: import only after every file is
            // written and read-back verified -- a later
            // failure rolled back files but not grants.
            grants_body = Some(body.clone());
            continue;
        }
        ensure_parents(path);
        if permissions::with_system_broker(|| crate::fs::boot_disk::write_file(path, body)) {
            written = written.saturating_add(1);
            if let Some(ex) = executor.as_mut() { let _ = ex.applied_file(true); }
            println!("[backup] restored {} ({} bytes)", path, body.len());
        } else {
            rollback_all(&rollback);
            return Err(format!(
                "FAILED writing {} — rolled back to pre-restore state",
                path
            ));
        }
    }
    // Read-back hash verification of restored files.
    for (path, body) in &selected {
        if path == MANIFEST_PATH || path == GRANTS_PATH {
            continue;
        }
        match crate::fs::boot_disk::read_file(path) {
            Some(now) if now == *body => {}
            _ => {
                rollback_all(&rollback);
                return Err(format!(
                    "read-back verification failed for {} — rolled back to pre-restore state",
                    path
                ));
            }
        }
    }
    if let Some(ex) = executor.as_mut() {
        println!("[backup] slice11 executor commit={:?} applied={}",
            ex.commit(), ex.applied);
    }
    if let Some(body) = &grants_body {
        let (imported, skipped) =
            permissions::import_grants(&String::from_utf8_lossy(body));
        grants_msg = format!("; grants imported {} ({} skipped)", imported, skipped);
    }
    // Reload in-memory state so stale RAM cannot clobber the restore.
    super::load_settings();
    crate::scheduler::reload_after_restore();
    permissions::invalidate_grant_cache();
    Ok(format!(
        "restore complete: {} file(s){}. Settings/jobs/grants reloaded; reboot recommended for sync/services. Sync credentials must be re-entered.",
        written, grants_msg
    ))
}

// ---- scheduled backup ----

fn wrap_passphrase(passphrase: &str) -> Option<String> {
    let key = permissions::backup_wrap_key()?;
    let mut nonce = [0u8; 16];
    crate::crypto::rng::fill_bytes(&mut nonce);
    let mut cipher = Vec::new();
    for (i, chunk) in passphrase.as_bytes().chunks(32).enumerate() {
        let mut material = Vec::new();
        material.extend_from_slice(&key);
        material.extend_from_slice(&nonce);
        material.extend_from_slice(&(i as u64).to_le_bytes());
        let stream = crate::crypto::sha256::hash(&material);
        for (j, b) in chunk.iter().enumerate() {
            cipher.push(b ^ stream.get(j).copied().unwrap_or(0));
        }
    }
    let mac = crate::crypto::sha256::hmac(&key, &cipher);
    Some(format!("{}:{}:{}", hex(&nonce), hex(&cipher), hex(&mac)))
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::new();
    for i in 0..b.len() / 2 {
        let pair = b.get(i * 2..i * 2 + 2)?;
        out.push(u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok()?);
    }
    Some(out)
}

fn unwrap_passphrase(wrapped: &str) -> Option<String> {
    let key = permissions::backup_wrap_key()?;
    let parts: Vec<&str> = wrapped.split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let nonce = hex_decode(parts[0])?;
    let cipher = hex_decode(parts[1])?;
    let mac = hex_decode(parts[2])?;
    if crate::crypto::sha256::hmac(&key, &cipher).as_slice() != mac.as_slice() {
        return None;
    }
    let mut plain = Vec::new();
    for (i, chunk) in cipher.chunks(32).enumerate() {
        let mut material = Vec::new();
        material.extend_from_slice(&key);
        material.extend_from_slice(&nonce);
        material.extend_from_slice(&(i as u64).to_le_bytes());
        let stream = crate::crypto::sha256::hash(&material);
        for (j, b) in chunk.iter().enumerate() {
            plain.push(b ^ stream.get(j).copied().unwrap_or(0));
        }
    }
    String::from_utf8(plain).ok()
}

static LAST_TICK_MINUTE: Mutex<u64> = Mutex::new(0);

/// Called from the serial/desktop loops beside scheduler::tick.
/// Scheduled archives rotate BACKUP1..BACKUP<keep> in the
/// destination directory. The passphrase is stored wrapped under
/// the device key: the archive alone stays encrypted, but anyone
/// with both the archive and this disk can decrypt it.
pub fn tick() {
    // Cheap throttle first: status_get hits the disk, and tick()
    // runs every main-loop iteration.
    {
        let mut last = LAST_TICK_MINUTE.lock();
        let now_sec = crate::drivers::timer::elapsed_sec();
        if now_sec < last.saturating_add(30) && *last != 0 {
            return;
        }
        *last = now_sec;
    }
    let Some(schedule) = status_get("schedule") else {
        return;
    };
    let Some(now) = crate::drivers::timer::wall_clock_unix() else {
        return;
    };
    let (_, _, _, hh, mm) = crate::scheduler::civil(now);
    if schedule != format!("{:02}:{:02}", hh, mm) {
        return;
    }
    let today = format!("{}", now / 86400);
    if status_get("schedule_last_day").as_deref() == Some(today.as_str()) {
        return;
    }
    // Round 30: schedule_last_day is recorded only
    // after a successful create (below), so a failed
    // scheduled backup retries instead of consuming
    // the day.
    let Some(passphrase) = status_get("wrapped_passphrase")
        .and_then(|w| unwrap_passphrase(&w))
    else {
        println!("[backup] scheduled backup skipped: no wrapped passphrase");
        return;
    };
    let keep: usize = status_get("keep")
        .and_then(|k| k.parse().ok())
        .unwrap_or(3)
        .clamp(1, 7);
    let dir = status_get("schedule_dir").unwrap_or_else(|| "/data".to_string());
    // Rotate oldest out.
    for i in (1..keep).rev() {
        let src = format!("{}/BACKUP{}.BIN", dir, i);
        let dst = format!("{}/BACKUP{}.BIN", dir, i.saturating_add(1));
        if crate::fs::boot_disk::is_file(&src) {
            let _ = permissions::with_system_broker(|| crate::fs::boot_disk::delete_file(&dst));
            let _ = permissions::with_system_broker(|| {
                crate::fs::boot_disk::rename_file(&src, &dst)
            });
        }
    }
    let opts = CreateOpts {
        destination: format!("{}/BACKUP1.BIN", dir),
        include_secrets: false,
        explicit: Vec::new(),
    };
    match create(&passphrase, &opts) {
        Ok(msg) => {
            status_set(&[("schedule_last_day", today)]);
            println!("[backup] scheduled {}", msg)
        }
        Err(e) => {
            println!("[backup] scheduled backup failed: {}", e);
            status_set(&[("last_failure", e)]);
        }
    }
}

pub fn handle_command(rest: &str) {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    match parts.first().copied() {
        Some("create") if parts.len() >= 2 => {
            let mut opts = CreateOpts {
                destination: String::from("/BACKUP.BIN"),
                include_secrets: false,
                explicit: Vec::new(),
            };
            let mut i = 2;
            while i < parts.len() {
                match parts[i] {
                    "--to" if i + 1 < parts.len() => {
                        opts.destination = parts[i + 1].to_string();
                        i += 2;
                    }
                    "--secrets" => {
                        opts.include_secrets = true;
                        i += 1;
                    }
                    p => {
                        opts.explicit.push(p.to_string());
                        i += 1;
                    }
                }
            }
            match create(parts[1], &opts) {
                Ok(msg) => println!("[backup] {}", msg),
                Err(e) => println!("[backup] {}", e),
            }
        }
        Some("list") if parts.len() >= 2 => {
            let path = parts.get(2).copied().unwrap_or("/BACKUP.BIN");
            if archive_path_warns_unmounted_data(
                path,
                crate::fs::boot_disk::data_origin(),
            ) {
                println!("[backup] WARNING: nothing is mounted at /data, so {} is being read from a DATA directory on the boot disk, not a second drive", path);
            }
            match crate::fs::boot_disk::read_file(path) {
                Some(data) => match backup_open(parts[1], &data)
                    .and_then(|f| verify_manifest(&f).map(|()| f))
                {
                    Ok(files) => {
                        for (p, d) in &files {
                            println!(
                                "[backup] [{}] {} ({} bytes, sha256 {})",
                                category_of(p).unwrap_or("legacy"),
                                p,
                                d.len(),
                                hex(&crate::crypto::sha256::hash(d)[..8])
                            );
                        }
                        println!("[backup] {} file(s), archive verified", files.len());
                    }
                    Err(e) => println!("[backup] {}", e),
                },
                None => println!("[backup] no {} on disk", path),
            }
        }
        Some("verify") if parts.len() >= 2 => {
            let path = parts.get(2).copied().unwrap_or("/BACKUP.BIN");
            if archive_path_warns_unmounted_data(
                path,
                crate::fs::boot_disk::data_origin(),
            ) {
                println!("[backup] WARNING: nothing is mounted at /data, so {} is being read from a DATA directory on the boot disk, not a second drive", path);
            }
            match crate::fs::boot_disk::read_file(path) {
                Some(data) => match backup_open(parts[1], &data)
                    .and_then(|f| verify_manifest(&f).map(|()| f))
                {
                    Ok(files) => println!(
                        "[backup] {} verified: {} file(s), all hashes OK",
                        path,
                        files.len()
                    ),
                    Err(e) => println!("[backup] verify failed: {}", e),
                },
                None => println!("[backup] no {} on disk", path),
            }
        }
        Some("restore") if parts.len() >= 2 => {
            let mut archive = "/BACKUP.BIN";
            let mut category: Option<&str> = None;
            let mut dry_run = false;
            let mut include_secrets = false;
            let mut i = 2;
            while i < parts.len() {
                match parts[i] {
                    "--category" if i + 1 < parts.len() => {
                        category = Some(parts[i + 1]);
                        i += 2;
                    }
                    "--dry-run" => {
                        dry_run = true;
                        i += 1;
                    }
                    "--secrets" => {
                        include_secrets = true;
                        i += 1;
                    }
                    p => {
                        archive = p;
                        i += 1;
                    }
                }
            }
            match restore(parts[1], archive, category, dry_run, include_secrets) {
                Ok(msg) => println!("[backup] {}", msg),
                Err(e) => println!("[backup] restore refused: {}", e),
            }
        }
        Some("manifest") => {
            // backup manifest [--save]
            let current = current_manifest();
            for e in &current.entries {
                println!("[backup] {}|{}|{}|{}", e.category, e.path, e.size, &e.hash[..16]);
            }
            println!("[backup] {} file(s), {} bytes", current.entries.len(), current.total_bytes());
            if parts.get(1).copied() == Some("--save") {
                for line in diff_lines(true) {
                    println!("[backup] {}", line);
                }
            }
        }
        Some("diff") => {
            let save = parts.iter().any(|p| *p == "--save");
            // Diffing hashes the backup set: hold idle sleep.
            let _inhibit = super::power_inhibit_guard();
            for line in diff_lines(save) {
                println!("[backup] {}", line);
            }
            super::accessibility::announce_polite("Backup", "Diff complete");
        }
        Some("sync-plan") => {
            match parts.get(1) {
                Some(path) => {
                    for line in sync_plan_lines(path) {
                        println!("[backup] {}", line);
                    }
                }
                None => println!("Usage: backup sync-plan <remote-manifest-path>"),
            }
        }
        Some("status") => {
            for line in status_summary() {
                println!("[backup] {}", line);
            }
        }
        Some("schedule") => {
            // backup schedule daily HH:MM <passphrase> [--to /data] [--keep N]
            // backup schedule off
            if parts.get(1).copied() == Some("off") {
                status_set(&[("schedule", String::new())]);
                // Empty schedule disables tick via parse mismatch;
                // remove the line properly:
                let lines: Vec<String> = status_lines()
                    .into_iter()
                    .filter(|l| !l.starts_with("schedule=") && !l.starts_with("wrapped_passphrase="))
                    .collect();
                let text = format!("{}\n", lines.join("\n"));
                let _ = permissions::with_system_broker(|| {
                    crate::fs::boot_disk::write_file(STATUS_FILE, text.as_bytes())
                });
                println!("[backup] schedule off");
                return;
            }
            // Round 30: validate HH:MM -- an invalid time
            // was stored and silently never matched tick.
            let valid_hhmm = parts.get(2).map(|s| {
                let mut it = s.split(':');
                matches!(
                    (it.next(), it.next(), it.next()),
                    (Some(h), Some(m), None)
                        if h.len() == 2
                            && m.len() == 2
                            && h.parse::<u32>().map(|v| v < 24).unwrap_or(false)
                            && m.parse::<u32>().map(|v| v < 60).unwrap_or(false)
                )
            }).unwrap_or(false);
            if parts.len() >= 4 && parts[1] == "daily" && valid_hhmm {
                let mut dir = String::from("/data");
                let mut keep = String::from("3");
                let mut i = 4;
                while i < parts.len() {
                    match parts[i] {
                        "--to" if i + 1 < parts.len() => {
                            dir = parts[i + 1].to_string();
                            i += 2;
                        }
                        "--keep" if i + 1 < parts.len() => {
                            keep = parts[i + 1].to_string();
                            i += 2;
                        }
                        _ => i += 1,
                    }
                }
                // Slice C: validate the scheduled destination
                // now, not at 02:00. An unmounted /data only
                // warns (a drive may be attached by then, and
                // create() will refuse rather than write to
                // the boot disk); a reserved//linux destination
                // is refused outright.
                let sched_dest = format!("{}/BACKUP1.BIN", dir.trim_end_matches('/'));
                match plan_destination(
                    &sched_dest,
                    crate::fs::boot_disk::data_origin(),
                ) {
                    Ok(_) => {}
                    Err(DestError::DataNotMounted) => println!(
                        "[backup] WARNING: nothing is mounted at /data now; the scheduled backup will refuse to run until a data partition or second drive is mounted there"
                    ),
                    Err(e) => {
                        println!("[backup] {}: {}", sched_dest, e.describe());
                        return;
                    }
                }
                match wrap_passphrase(parts[3]) {
                    Some(wrapped) => {
                        status_set(&[
                            ("schedule", parts[2].to_string()),
                            ("schedule_dir", dir.clone()),
                            ("keep", keep.clone()),
                            ("wrapped_passphrase", wrapped),
                        ]);
                        println!(
                            "[backup] scheduled daily {} to {}/BACKUP1.BIN (keep {}). Passphrase stored wrapped under the device key.",
                            parts[2], dir, keep
                        );
                    }
                    None => println!("[backup] no device key — cannot wrap passphrase"),
                }
            } else {
                println!("Usage: backup schedule daily HH:MM <passphrase> [--to /data] [--keep N] | backup schedule off");
            }
        }
        _ => {
            println!("Usage: backup create <passphrase> [--to /data/BACKUP.BIN] [--secrets] [path...]");
            println!("       backup list|verify <passphrase> [archive]");
            println!("       backup restore <passphrase> [archive] [--category settings|schedules|sync|apps|appdata|userfiles|grants|secrets] [--dry-run] [--secrets]");
            println!("       backup status");
            println!("       backup manifest [--save] | backup diff [--save] | backup sync-plan <remote-manifest>");
            println!("       backup schedule daily HH:MM <passphrase> [--to /data] [--keep N] | backup schedule off");
        }
    }
}
