// LENAOS-LINK: d95d6cd7-f697-5dd7-8c04-3096cb8619d1 component=appstore area=appstore
//! App store (Jeff, 15 Dec 2026): the store URL lives in
//! Settings; the store itself is a searchable HTML page
//! (https://hipparchus2000.github.io/appstore/ by default,
//! browsable by category and searchable; the same catalog
//! also works offline from a zip or /STORE on the disk image) listing curated single-file PWA apps with icon,
//! description, declared permissions and a pinned sha256.
//!
//! Install copies /STORE/<FILE>.HTM to /APPS/ADDED/<FILE>.HTM
//! (a subfolder, never mixed with vendored system apps) only
//! after the file's sha256 matches the catalog. The registry
//! /APPS/ADDED/REG.TXT is the audit trail: one line per
//! install (id|version|sha256|permissions). Remove deletes the
//! file and its registry line. Offline-first: everything here
//! works from the local /STORE copy with no network.
//!
//! Catalog signing (Bundle 1): if `/STOREKEY.TXT` is
//! provisioned (ECDSA P-256 public key, qx||qy as 128 hex
//! chars, same format as the OTA key but a separate key —
//! store curation and OS updates are different trust
//! domains), `/STORE/CATALOG.TXT` must carry a valid
//! signature in `/STORE/CATALOG.SIG` (r||s as 128 hex chars
//! over SHA-256("LenaOS store catalog v1\0" || catalog
//! bytes)) or listing/installing refuses, fail-closed. An
//! optional first catalog line `#version=N` is inside the
//! signed bytes and is anti-rollback checked against
//! `/STOREVER.TXT` (highest signed version seen). With no
//! key provisioned the catalog is unsigned and curation is
//! the trust root, exactly as before, and `store list`
//! says so. Sign with `scripts/store-sign.py`; the private
//! key never lives on the device or in the repo. Honest
//! limit, same as OTA: without secure boot, whoever can
//! write the disk can replace the key — the signature
//! protects against a tampered catalog arriving over the
//! network or removable media. Removal is deliberately not
//! gated on catalog signature (uninstalling must always
//! work; the file name is still validated and confined to
//! /APPS/ADDED).
//!
//! 1.1 curation hardening (no format change): a catalog with
//! duplicate app ids, duplicate files, or an ambiguous
//! `#version` (not the first line, or repeated) is refused
//! for listing/install — curation must be unambiguous, even
//! when signed. Once a signed catalog version has been seen
//! (`/STOREVER.TXT`), an unversioned signed catalog is also
//! refused, closing the downgrade-to-unversioned bypass;
//! operators should always sign a `#version=N` catalog
//! (`store-sign.py` warns when it is missing). The install
//! gate (catalog hash pin + dangerous-permission approval)
//! is a pure function, and `selftest()` covers signature,
//! tamper, rollback and install-gate cases with an ephemeral
//! keypair (`store selftest`, also run by `platformtest`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use spin::Mutex;

use crate::println;

pub const DEFAULT_STORE_URL: &str = "https://hipparchus2000.github.io/appstore/";
static STORE_URL: Mutex<String> = Mutex::new(String::new());

pub fn store_url() -> String {
    let u = STORE_URL.lock();
    if u.is_empty() {
        DEFAULT_STORE_URL.to_string()
    } else {
        u.clone()
    }
}

pub fn set_store_url(url: &str) {
    *STORE_URL.lock() = url.trim().to_string();
    println!("[store] url {}", store_url());
    super::save_settings();
}

pub(crate) fn load_store_url(url: &str) {
    *STORE_URL.lock() = url.trim().to_string();
}

struct Entry {
    id: String,
    file: String,
    version: String,
    sha256: String,
    permissions: String,
    name: String,
}

fn valid_entry(id: &str, file: &str, sha256: &str) -> bool {
    // File is a strict 8.3 `NAME.HTM` (uppercase, as on the
    // FAT32 store): no path separators, no bare `.HTM`, no
    // lowercase alias that could shadow another entry.
    let file_ok = match file.split_once('.') {
        Some((name, ext)) => {
            !name.is_empty()
                && name.len() <= 8
                && name.bytes().all(|b| {
                    b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
                })
                && ext == "HTM"
        }
        None => false,
    };
    !id.is_empty()
        && id.len() <= 32
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && file_ok
        && sha256.len() == 64
        && sha256.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Catalog lines: id|FILE.HTM|version|sha256|permissions|name
/// Optional first line: #version=N (signed, anti-rollback).
/// Returns (entries, version, ambiguous): `ambiguous` is set
/// by a duplicate id, a duplicate file (two apps installing
/// over each other), or a `#version` that is repeated or not
/// the first non-empty line. Ambiguous catalogs are refused
/// for listing/install by `load_catalog`; removal uses the
/// first matching entry only.
fn parse_catalog(data: &[u8]) -> (Vec<Entry>, Option<u64>, bool) {
    let mut out: Vec<Entry> = Vec::new();
    let mut version = None;
    let mut ambiguous = false;
    let mut seen_line = false;
    for line in String::from_utf8_lossy(data).lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(v) = line.strip_prefix("#version=") {
            if seen_line || version.is_some() {
                ambiguous = true;
            } else {
                version = v.trim().parse::<u64>().ok();
                if version.is_none() {
                    ambiguous = true;
                }
            }
            seen_line = true;
            continue;
        }
        seen_line = true;
        if line.starts_with('#') {
            continue;
        }
        let p: Vec<&str> = line.split('|').collect();
        if p.len() >= 6 && valid_entry(p[0], p[1], p[3]) && out.len() < 256 {
            if out.iter().any(|e| e.id == p[0] || e.file == p[1]) {
                ambiguous = true;
                continue;
            }
            out.push(Entry {
                id: p[0].to_string(),
                file: p[1].to_string(),
                version: p[2].to_string(),
                sha256: p[3].to_ascii_lowercase(),
                permissions: super::permissions::normalize_capabilities(p[4]).join(","),
                name: p[5].to_string(),
            });
        }
    }
    (out, version, ambiguous)
}

/// Pure anti-rollback gate for a signed catalog: the signed
/// version must not go backwards, and once any version has
/// been seen an unversioned catalog is a downgrade bypass
/// and is refused. `seen` is `/STOREVER.TXT` (0 = none yet).
pub fn catalog_version_gate(version: Option<u64>, seen: u64) -> Result<(), String> {
    match version {
        Some(v) if v < seen => Err(format!(
            "catalog version {} is older than highest signed version seen ({}) — rollback refused",
            v, seen
        )),
        None if seen > 0 => Err(format!(
            "unversioned signed catalog refused: signed version {} already seen (downgrade bypass)",
            seen
        )),
        _ => Ok(()),
    }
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

/// Pure signature check (fixture-testable): ECDSA P-256
/// over SHA-256(domain || catalog).
pub fn verify_catalog_signature(catalog: &[u8], key_hex: &str, sig_hex: &str) -> bool {
    let Some(key) = hex_decode(key_hex) else { return false };
    let Some(sig) = hex_decode(sig_hex) else { return false };
    if key.len() != 64 || sig.len() != 64 {
        return false;
    }
    let mut hasher = crate::crypto::sha256::Sha256::new();
    hasher.update(b"LenaOS store catalog v1\0");
    hasher.update(catalog);
    let digest = hasher.finalize();
    crate::crypto::ecdsa::verify(
        crate::crypto::ecdsa::Curve::P256,
        &key[..32],
        &key[32..],
        &digest,
        &sig[..32],
        &sig[32..],
    )
}

pub struct CatalogLoad {
    entries: Vec<Entry>,
    pub status: String,
}

/// Load + (when a key is provisioned) verify the catalog.
/// Err = refuse to list/install.
fn load_catalog() -> Result<CatalogLoad, String> {
    let data = crate::fs::boot_disk::read_file("/STORE/CATALOG.TXT")
        .ok_or_else(|| "no /STORE/CATALOG.TXT on disk".to_string())?;
    let (entries, version, ambiguous) = parse_catalog(&data);
    if ambiguous {
        return Err(
            "catalog is ambiguous (duplicate id/file or misplaced #version) — refusing to list/install"
                .to_string(),
        );
    }
    let Some(key_data) = crate::fs::boot_disk::read_file("/STOREKEY.TXT") else {
        return Ok(CatalogLoad {
            entries,
            status: "unsigned catalog (no /STOREKEY.TXT provisioned; curation is the trust root)".to_string(),
        });
    };
    let key_hex = String::from_utf8_lossy(&key_data).into_owned();
    let sig_data = crate::fs::boot_disk::read_file("/STORE/CATALOG.SIG")
        .ok_or_else(|| "catalog signature required (/STOREKEY.TXT provisioned) but /STORE/CATALOG.SIG is missing — refusing".to_string())?;
    let sig_hex = String::from_utf8_lossy(&sig_data).into_owned();
    if !verify_catalog_signature(&data, &key_hex, &sig_hex) {
        return Err("catalog signature INVALID — refusing to list/install".to_string());
    }
    // Anti-rollback on the signed catalog version.
    let seen: u64 = crate::fs::boot_disk::read_file("/STOREVER.TXT")
        .and_then(|d| String::from_utf8_lossy(&d).trim().parse().ok())
        .unwrap_or(0);
    catalog_version_gate(version, seen)?;
    if let Some(v) = version {
        if v > seen {
            let _sys = crate::fs::boot_disk::as_caller(
        crate::fs::boot_disk::WriteCaller::System,
    );
    let _ = crate::fs::boot_disk::write_file("/STOREVER.TXT", format!("{}\n", v).as_bytes());
        }
    }
    Ok(CatalogLoad {
        entries,
        status: format!(
            "signed catalog verified (ECDSA P-256{})",
            version.map(|v| format!(", version {}", v)).unwrap_or_default()
        ),
    })
}

/// Raw entries without signature gating — removal only.
fn catalog_raw() -> Vec<Entry> {
    match crate::fs::boot_disk::read_file("/STORE/CATALOG.TXT") {
        Some(data) => parse_catalog(&data).0, // ambiguous: first entry wins, removal only
        None => Vec::new(),
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn registry() -> Vec<String> {
    match crate::fs::boot_disk::read_file("/APPS/ADDED/REG.TXT") {
        Some(d) => String::from_utf8_lossy(&d)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.to_string())
            .collect(),
        None => Vec::new(),
    }
}

fn save_registry(lines: &[String]) {
    let text = if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    };
    let _sys = crate::fs::boot_disk::as_caller(
        crate::fs::boot_disk::WriteCaller::System,
    );
    let _ = super::permissions::with_system_broker(|| {
        crate::fs::boot_disk::write_file("/APPS/ADDED/REG.TXT", text.as_bytes())
    });
}

/// Pure install gate: the app file must match the catalog's
/// pinned SHA-256 (constant-time compare), and an update may
/// not silently add a dangerous permission — that needs the
/// explicit `approve` step. `old_permissions` is the registry
/// line's permissions for an already-installed app, if any.
pub fn install_gate(
    id: &str,
    catalog_sha256: &str,
    file_sha256_hex: &str,
    old_permissions: Option<&str>,
    new_permissions: &str,
    approve_new_permissions: bool,
) -> Result<(), String> {
    if !crate::crypto::constant_time_eq(
        catalog_sha256.as_bytes(),
        file_sha256_hex.as_bytes(),
    ) {
        return Err(format!(
            "hash mismatch for {} - not installed (catalog {}, file {})",
            id,
            &catalog_sha256[..12.min(catalog_sha256.len())],
            &file_sha256_hex[..12.min(file_sha256_hex.len())]
        ));
    }
    if let Some(old_perms) = old_permissions {
        let old_caps = super::permissions::normalize_capabilities(old_perms);
        let new_caps = super::permissions::normalize_capabilities(new_permissions);
        let added: Vec<&String> = new_caps
            .iter()
            .filter(|c| {
                super::permissions::is_dangerous(c)
                    && !old_caps.iter().any(|o| o == *c)
            })
            .collect();
        if !added.is_empty() && !approve_new_permissions {
            return Err(format!(
                "update adds permission(s) {} — review, then: store install {} approve",
                added
                    .iter()
                    .map(|c| super::permissions::describe_capability(c))
                    .collect::<Vec<_>>()
                    .join(", "),
                id
            ));
        }
    }
    Ok(())
}

pub fn install(id: &str) -> Result<String, String> {
    install_approved(id, false)
}

pub fn install_approved(id: &str, approve_new_permissions: bool) -> Result<String, String> {
    let cat = load_catalog()?.entries;
    let e = cat
        .iter()
        .find(|e| e.id == id)
        .ok_or_else(|| format!("no such app '{}' in catalog ({} apps)", id, cat.len()))?;
    let src = format!("/STORE/{}", e.file);
    let data = crate::fs::boot_disk::read_file(&src)
        .ok_or_else(|| format!("{} not on disk", src))?;
    let digest = hex(&crate::crypto::sha256::hash(&data));
    // Hash pin + no silently-added dangerous permissions.
    let existing: Vec<String> = registry()
        .into_iter()
        .filter(|l| l.starts_with(&format!("{}|", id)))
        .collect();
    let old_perms = existing
        .first()
        .map(|old| old.split('|').nth(3).unwrap_or("").to_string());
    install_gate(
        id,
        &e.sha256,
        &digest,
        old_perms.as_deref(),
        &e.permissions,
        approve_new_permissions,
    )?;
    let _sys = crate::fs::boot_disk::as_caller(
        crate::fs::boot_disk::WriteCaller::System,
    );
    let _ = super::permissions::with_system_broker(|| {
        crate::fs::boot_disk::create_dir("/APPS/ADDED")
    });
    let dst = format!("/APPS/ADDED/{}", e.file);
    if !super::permissions::with_system_broker(|| {
        crate::fs::boot_disk::write_file(&dst, &data)
    }) {
        return Err(format!("could not write {}", dst));
    }
    let mut reg: Vec<String> = registry()
        .into_iter()
        .filter(|l| !l.starts_with(&format!("{}|", id)))
        .collect();
    reg.push(format!("{}|{}|{}|{}", e.id, e.version, e.sha256, e.permissions));
    save_registry(&reg);
    Ok(format!(
        "installed {} v{} -> {} ({} bytes, permissions: {})",
        e.name,
        e.version,
        dst,
        data.len(),
        e.permissions
    ))
}

pub fn remove(id: &str) -> Result<String, String> {
    let cat = catalog_raw();
    let file = cat
        .iter()
        .find(|e| e.id == id)
        .map(|e| e.file.clone())
        .ok_or_else(|| format!("no such app '{}'", id))?;
    let dst = format!("/APPS/ADDED/{}", file);
    // Uninstall revokes grants and clears private data/cache/storage.
    if let Some(app) = super::permissions::find_app(id) {
        super::permissions::revoke_all(&app);
        let _ = super::permissions::clear_app_data(&app);
    }
    let _sys = crate::fs::boot_disk::as_caller(
        crate::fs::boot_disk::WriteCaller::System,
    );
    let existed = super::permissions::with_system_broker(|| {
        crate::fs::boot_disk::delete_file(&dst)
    });
    let reg: Vec<String> = registry()
        .into_iter()
        .filter(|l| !l.starts_with(&format!("{}|", id)))
        .collect();
    save_registry(&reg);
    if existed {
        Ok(format!("removed {} ({})", id, dst))
    } else {
        Err(format!("{} was not installed", id))
    }
}

/// Serial: store [list|verify|installed|install <id>|remove <id>|url [<url>]]
pub fn handle_command(rest: &str) {
    let mut it = rest.splitn(2, char::is_whitespace);
    let verb = it.next().unwrap_or("");
    let arg = it.next().unwrap_or("").trim();
    match verb {
        "" | "list" => {
            let reg = registry();
            println!("[store] url {}", store_url());
            let loaded = match load_catalog() {
                Ok(l) => l,
                Err(e) => {
                    println!("[store] {}", e);
                    return;
                }
            };
            println!("[store] {}", loaded.status);
            for e in &loaded.entries {
                let mark = if reg.iter().any(|l| l.starts_with(&format!("{}|", e.id))) {
                    "installed"
                } else {
                    "available"
                };
                println!(
                    "[store] {} - {} v{} [{}] permissions: {}",
                    e.id, e.name, e.version, mark, e.permissions
                );
            }
        }
        "verify" => match load_catalog() {
            Ok(l) => println!("[store] {} ({} apps)", l.status, l.entries.len()),
            Err(e) => println!("[store] {}", e),
        },
        "selftest" => {
            let _ = selftest();
        }
        "installed" => {
            let reg = registry();
            if reg.is_empty() {
                println!("[store] nothing installed");
            }
            for l in reg {
                println!("[store] installed {}", l);
            }
        }
        "install" => match {
            let mut it = arg.split_whitespace();
            let id = it.next().unwrap_or("");
            let approve = it.next() == Some("approve");
            install_approved(id, approve)
        } {
            Ok(m) => println!("[store] {}", m),
            Err(m) => println!("[store] {}", m),
        },
        "remove" => match remove(arg) {
            Ok(m) => println!("[store] {}", m),
            Err(m) => println!("[store] {}", m),
        },
        "url" => {
            if arg.is_empty() {
                println!("[store] url {}", store_url());
            } else {
                set_store_url(arg);
            }
        }
        _ => println!("[store] usage: store [list|verify|installed|install <id>|remove <id>|url [<url>]|selftest]"),
    }
}

/// Fixture self-test (1.1): catalog signing, anti-rollback,
/// curation ambiguity and the install gate, against an
/// ephemeral keypair generated in RAM and wiped after use —
/// no key material is stored, provisioned or printed, and
/// `/STOREKEY.TXT` is never touched. Returns (passed, failed).
pub fn selftest() -> (u32, u32) {
    let (mut pass, mut fail) = (0u32, 0u32);
    let mut check = |name: &str, ok: bool, pass: &mut u32, fail: &mut u32| {
        if ok {
            *pass += 1;
        } else {
            *fail += 1;
            println!("[storetest] FAIL {}", name);
        }
    };

    let app_hash = hex(&crate::crypto::sha256::hash(b"<html>demo</html>"));
    let catalog = format!(
        "#version=3\ndemo|DEMO.HTM|1.0.0|{}|storage.private|Demo\n",
        app_hash
    );
    let (mut priv_key, qx, qy) = crate::crypto::ecdsa::generate_keypair_p256();
    let key_hex = format!("{}{}", hex(&qx), hex(&qy));
    let sign_catalog = |data: &[u8], priv_key: &[u8; 32]| -> String {
        let mut hasher = crate::crypto::sha256::Sha256::new();
        hasher.update(b"LenaOS store catalog v1\0");
        hasher.update(data);
        let (r, s) = crate::crypto::ecdsa::sign_p256(priv_key, &hasher.finalize())
            .unwrap_or(([0u8; 32], [0u8; 32]));
        format!("{}{}", hex(&r), hex(&s))
    };
    let sig_hex = sign_catalog(catalog.as_bytes(), &priv_key);
    check(
        "signed catalog verifies",
        verify_catalog_signature(catalog.as_bytes(), &key_hex, &sig_hex),
        &mut pass, &mut fail,
    );
    // Tampered catalog (hash pin swapped) must not verify.
    let tampered = catalog.replace(&app_hash, &"0".repeat(64));
    check(
        "tampered catalog rejected",
        !verify_catalog_signature(tampered.as_bytes(), &key_hex, &sig_hex),
        &mut pass, &mut fail,
    );
    // Bad signature / truncated sig / truncated key / wrong key.
    let mut bad_sig = sig_hex.clone();
    bad_sig.replace_range(0..1, if bad_sig.starts_with('0') { "1" } else { "0" });
    let (mut priv2, qx2, qy2) = crate::crypto::ecdsa::generate_keypair_p256();
    let wrong_key_hex = format!("{}{}", hex(&qx2), hex(&qy2));
    check(
        "bad signature rejected",
        !verify_catalog_signature(catalog.as_bytes(), &key_hex, &bad_sig),
        &mut pass, &mut fail,
    );
    check(
        "truncated signature rejected",
        !verify_catalog_signature(catalog.as_bytes(), &key_hex, &sig_hex[..64]),
        &mut pass, &mut fail,
    );
    check(
        "truncated key rejected",
        !verify_catalog_signature(catalog.as_bytes(), &key_hex[..64], &sig_hex),
        &mut pass, &mut fail,
    );
    check(
        "wrong key rejected",
        !verify_catalog_signature(catalog.as_bytes(), &wrong_key_hex, &sig_hex),
        &mut pass, &mut fail,
    );
    crate::crypto::secure_clear(&mut priv2);
    crate::crypto::secure_clear(&mut priv_key);

    // Anti-rollback gate, including the unversioned bypass.
    check(
        "catalog version gate",
        catalog_version_gate(Some(3), 3).is_ok()
            && catalog_version_gate(Some(4), 3).is_ok()
            && catalog_version_gate(Some(2), 3).is_err()
            && catalog_version_gate(None, 0).is_ok()
            && catalog_version_gate(None, 3).is_err(),
        &mut pass, &mut fail,
    );
    // Curation ambiguity: duplicates and misplaced #version.
    let dup_id = format!(
        "#version=1\ndemo|DEMO.HTM|1|{}|storage.private|Demo\ndemo|OTHER.HTM|1|{}|storage.private|Demo2\n",
        app_hash, app_hash
    );
    let dup_file = format!(
        "#version=1\ndemo|DEMO.HTM|1|{}|storage.private|Demo\nother|DEMO.HTM|1|{}|storage.private|Other\n",
        app_hash, app_hash
    );
    let late_version = format!(
        "demo|DEMO.HTM|1|{}|storage.private|Demo\n#version=9\n",
        app_hash
    );
    let (entries, version, ambiguous) = parse_catalog(catalog.as_bytes());
    check(
        "clean catalog parses unambiguous",
        entries.len() == 1 && version == Some(3) && !ambiguous,
        &mut pass, &mut fail,
    );
    check(
        "duplicate id/file and late #version are ambiguous",
        parse_catalog(dup_id.as_bytes()).2
            && parse_catalog(dup_file.as_bytes()).2
            && parse_catalog(late_version.as_bytes()).2,
        &mut pass, &mut fail,
    );
    // Entry validation: path escapes and non-8.3 files refused.
    check(
        "entry validation refuses escapes/non-8.3",
        valid_entry("demo", "DEMO.HTM", &app_hash)
            && !valid_entry("demo", "../DEMO.HTM", &app_hash)
            && !valid_entry("demo", ".HTM", &app_hash)
            && !valid_entry("demo", "demo.htm", &app_hash)
            && !valid_entry("Demo", "DEMO.HTM", &app_hash)
            && !valid_entry("demo", "DEMO.HTM", "xyz"),
        &mut pass, &mut fail,
    );
    // Install gate: hash pin, dangerous-permission approval.
    check(
        "install gate: matching hash installs",
        install_gate("demo", &app_hash, &app_hash, None, "storage.private", false).is_ok(),
        &mut pass, &mut fail,
    );
    check(
        "install gate: hash mismatch refused",
        install_gate("demo", &app_hash, &"0".repeat(64), None, "storage.private", false)
            .is_err(),
        &mut pass, &mut fail,
    );
    check(
        "install gate: added dangerous permission needs approval",
        install_gate(
            "demo", &app_hash, &app_hash,
            Some("storage.private"), "storage.private,network.web", false,
        )
        .is_err()
            && install_gate(
                "demo", &app_hash, &app_hash,
                Some("storage.private"), "storage.private,network.web", true,
            )
            .is_ok()
            && install_gate(
                "demo", &app_hash, &app_hash,
                Some("storage.private,network.web"), "storage.private,network.web", false,
            )
            .is_ok(),
        &mut pass, &mut fail,
    );

    println!("[storetest] {} passed, {} failed", pass, fail);
    (pass, fail)
}
