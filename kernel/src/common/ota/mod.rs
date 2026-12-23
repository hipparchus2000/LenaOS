// LENAOS-LINK: 82afe438-0231-562b-98db-edadd9390bf0 component=ota area=ota
//! Signed OTA updates (Stage 75 slice B).
//!
//! Package format (`*.PKG`, built by `scripts/ota-tool.py`):
//!
//! ```text
//! magic     8 bytes   "LENAOTA1"
//! version   u32 LE    update version (monotonic; see below)
//! count     u32 LE    number of file entries (1..=16)
//! entries[]:
//!   path_len u16 LE, path bytes (e.g. "/KERNEL.ELF")
//!   size     u64 LE
//!   sha256   32 bytes (of the file data)
//!   data     size bytes
//! signature 64 bytes  ECDSA P-256 r||s over SHA-256(all bytes above)
//! ```
//!
//! Trust root: `/OTAKEY.TXT` on the boot disk holds the update
//! public key as 128 hex chars (qx||qy, P-256). It is provisioned
//! on the install media and copied by the installer; the matching
//! private key never lives on the device (or in this repo — tests
//! generate an ephemeral pair with `ota-tool.py keygen`). If no key
//! is provisioned, updates are refused. Note the honest limit: with
//! no secure boot (explicitly out of scope), anyone who can write
//! the disk can replace the key or the kernel directly; the
//! signature protects against a tampered/mistaken *package* arriving
//! over the network or on removable media, which is the OTA threat.
//!
//! Apply is backup-slot (A/B in spirit, one partition): every file
//! being replaced is first copied to a `.BAK` sibling
//! (`KERNEL.ELF` -> `KERNEL.BAK`), then the new files are written
//! and read back for a SHA-256 check, then `/OTASTATE.TXT` is set
//! to `state=pending attempts=0`. The bootloader increments
//! `attempts` on each boot while pending; the kernel marks
//! `state=good` when it reaches the main loop. If attempts exceed
//! the bootloader's limit (the new kernel never came up), the
//! bootloader restores `KERNEL.BAK` over `kernel.elf` and marks
//! `state=rolled-back` before booting. `ota rollback` does the same
//! restore manually for every backed-up file.
//!
//! Version monotonicity: a package whose version is not greater
//! than the last good version is refused unless `force` is given
//! (recovery installs are a real need; silent downgrades are not).
//!
//! Streaming (Stage 76): the package is never held in heap.
//! Verification is a single sequential pass in 64 KiB chunks
//! (package SHA-256 and per-file SHA-256 computed together, entry
//! data offsets recorded), then the ECDSA check runs over the
//! digest. Apply streams each entry from its recorded offset
//! through the filesystem's streaming writer; backups, read-back
//! hashing and rollback stream too. Heap use is a few 64 KiB
//! buffers plus chain metadata, so caps are now 1 GiB per file /
//! 2 GiB total (a FAT32-hosted package file itself must stay
//! under 4 GiB; free disk space is the practical limit, checked
//! by allocation failure leaving the old files intact).
//!
//! Limits: rollback in the bootloader covers `kernel.elf`
//! (the file whose failure prevents boot); other files roll back
//! via `ota rollback` once a kernel is running.
//!
//! 1.1 hardening (extends the above, no format change): the
//! A/B model is explicit — slot A is the live files, slot B is
//! their `.BAK` siblings — and the transitions are pure
//! functions (`boot_decision`, `on_boot_success`, `can_apply`)
//! mirrored by both bootloaders' attempt counters and covered
//! by `selftest()` (`ota selftest`, also run by
//! `platformtest`). `verify_package_bytes` is the in-memory
//! manifest verifier (same rules as the streaming verifier)
//! for small packages and tests. A package may not target a
//! `.BAK` backup slot, duplicate a path, or overwrite any
//! trust root / state file (OTA and store keys included):
//! a signed package that clobbered its own rollback slot or
//! the store key would defeat rollback/curation even though
//! the signature was valid.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::crypto::{ecdsa, sha256};
use crate::println;

pub const KEY_FILE: &str = "/OTAKEY.TXT";
pub const STATE_FILE: &str = "/OTASTATE.TXT";
const MAGIC: &[u8; 8] = b"LENAOTA1";
const MAX_ENTRIES: usize = 16;
const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Streaming chunk size for verify/apply/backup/read-back.
const CHUNK: usize = 64 * 1024;

/// Paths an update may never overwrite: credentials, setup state,
/// every trust root (OTA + store + app keys) and the OTA/store
/// state files themselves.
const PROTECTED: &[&str] = &[
    "/SETUP.TXT",
    "/USERS.TXT",
    "/OTAKEY.TXT",
    "/OTASTATE.TXT",
    "/STOREKEY.TXT",
    "/STOREVER.TXT",
    "/APPKEY.TXT",
    "/APPPERM.TXT",
    // Slice-D pen test: credential/config files a signed
    // package has no business replacing (the signer is
    // trusted for code, not for silently swapping the
    // user's WireGuard/VNC/SMB/Drive/face-PIN secrets or
    // settings/cookies/vault).
    "/WG.TXT",
    "/VNC.TXT",
    "/SMB.TXT",
    "/DRIVE.TXT",
    "/FACEPIN.TXT",
    "/SETTINGS.CFG",
    "/DISPLAY.CFG",
    "/BUNDLE2.TXT",
    "/COOKIES.TXT",
    "/WEBSTOR.TXT",
    "/VAULT.IMG",
    "/BACKUP.BIN",
    "/JOBS.TXT",
    "/JOBS.LOG",
];

/// Failed boots tolerated while an update is pending before the
/// bootloader rolls back. Both bootloaders (x86 UEFI
/// `bootloader/src/main.rs`, Pi `bootloader-pi/src/ota.rs`)
/// carry the same value — they are separate crates and cannot
/// import this constant; keep all three in step.
pub const MAX_BOOT_ATTEMPTS: u32 = 2;

/// The two slots of the A/B model: `Active` is the live file
/// set, `Backup` is the `.BAK` sibling set a pending update
/// rolls back to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Active,
    Backup,
}

/// What a boot should do with the OTA state, decided purely
/// from the persisted state (the bootloader performs it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootDecision {
    /// No update pending: boot the active slot as-is.
    BootActive,
    /// Update pending within the attempt budget: boot the
    /// (new) active slot and count this attempt.
    TryPending { attempt: u32 },
    /// Attempt budget exhausted: restore the backup slot
    /// over the active slot, mark rolled-back, boot that.
    RollBack,
}

#[derive(Debug, Clone)]
pub struct OtaState {
    pub state: String, // "good" | "pending" | "rolled-back" | "none"
    pub version: u32,
    pub attempts: u32,
    pub files: Vec<String>,
}

impl Default for OtaState {
    fn default() -> Self {
        Self { state: String::from("none"), version: 0, attempts: 0, files: Vec::new() }
    }
}

/// Parse `/OTASTATE.TXT` text. Unknown keys are ignored and
/// unparseable numbers read as 0, so a corrupt state file
/// degrades to "none"/attempt 0 rather than wedging boot;
/// the bootloaders parse the same format the same way.
pub fn parse_state_text(text: &str) -> OtaState {
    let mut st = OtaState::default();
    for line in text.lines() {
        let Some((k, v)) = line.trim().split_once('=') else { continue };
        match k.trim() {
            "state" => st.state = String::from(v.trim()),
            "version" => st.version = v.trim().parse().unwrap_or(0),
            "attempts" => st.attempts = v.trim().parse().unwrap_or(0),
            "files" => {
                st.files = v
                    .trim()
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect()
            }
            _ => {}
        }
    }
    st
}

pub fn load_state() -> OtaState {
    let Some(data) = crate::fs::boot_disk::read_file(STATE_FILE) else {
        return OtaState::default();
    };
    let Ok(text) = core::str::from_utf8(&data) else {
        return OtaState::default();
    };
    parse_state_text(text)
}

/// Serialise the state file (the exact format both
/// bootloaders read back).
pub fn format_state(st: &OtaState) -> String {
    format!(
        "state={}\nversion={}\nattempts={}\nfiles={}\n",
        st.state,
        st.version,
        st.attempts,
        st.files.join(",")
    )
}

fn save_state(st: &OtaState) -> bool {
    crate::fs::boot_disk::write_file(STATE_FILE, format_state(st).as_bytes())
}

/// Pure boot transition, mirroring both bootloaders: while
/// pending, each boot counts one attempt (saturating, so a
/// corrupt `attempts=4294967295` rolls back instead of
/// overflowing); attempts 1..=MAX_BOOT_ATTEMPTS try the new
/// slot, the next boot rolls back to the backup slot.
/// Returns the state to persist plus the decision. On
/// RollBack the returned state is already `rolled-back`
/// with attempts reset; the caller restores the files.
pub fn boot_decision(st: &OtaState) -> (OtaState, BootDecision) {
    if st.state != "pending" {
        return (st.clone(), BootDecision::BootActive);
    }
    let attempt = st.attempts.saturating_add(1);
    let mut next = st.clone();
    if attempt <= MAX_BOOT_ATTEMPTS {
        next.attempts = attempt;
        (next, BootDecision::TryPending { attempt })
    } else {
        next.state = String::from("rolled-back");
        next.attempts = 0;
        (next, BootDecision::RollBack)
    }
}

/// Which slot the next boot runs, per `boot_decision`.
pub fn boot_slot(st: &OtaState) -> Slot {
    match boot_decision(st).1 {
        BootDecision::RollBack => Slot::Backup,
        _ => Slot::Active,
    }
}

/// Pure boot-success transition: a pending update that
/// reached the main loop becomes good (attempts reset).
/// Any other state is unchanged. Returns true if it changed.
pub fn on_boot_success(st: &mut OtaState) -> bool {
    if st.state == "pending" {
        st.state = String::from("good");
        st.attempts = 0;
        true
    } else {
        false
    }
}

/// Pure apply gate: may `pkg_version` be applied over the
/// persisted state? Refuses while an update is pending boot
/// verification, and refuses a non-newer version over a good
/// install unless `force` (explicit recovery/downgrade).
/// After a rollback the failed version may be retried (the
/// state is not `good`), which is deliberate.
pub fn can_apply(st: &OtaState, pkg_version: u32, force: bool) -> Result<(), String> {
    if st.state == "pending" {
        return Err(format!(
            "update v{} is still pending boot verification; reboot first (or 'ota rollback')",
            st.version
        ));
    }
    if !force && pkg_version <= st.version && st.state == "good" {
        return Err(format!(
            "package version {} is not newer than installed v{} (use force to override)",
            pkg_version, st.version
        ));
    }
    Ok(())
}

/// Boot-success hook, called when the kernel reaches its main loop.
/// A pending update that got this far is declared good.
pub fn mark_boot_good() {
    let mut st = load_state();
    let attempts = st.attempts;
    if on_boot_success(&mut st) {
        println!(
            "[ota] Update v{} booted successfully (attempt {}); marking good.",
            st.version,
            attempts
        );
        if !save_state(&st) {
            println!("[ota] WARNING: could not write {}; update stays pending.", STATE_FILE);
        }
    } else if st.state != "none" {
        println!("[ota] state={} version={}", st.state, st.version);
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.trim().as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let nib = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i < b.len() {
        out.push((nib(b[i])? << 4) | nib(b[i + 1])?);
        i += 2;
    }
    Some(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Load the provisioned P-256 public key (qx, qy).
fn load_key() -> Result<([u8; 32], [u8; 32]), String> {
    let data = crate::fs::boot_disk::read_file(KEY_FILE)
        .ok_or_else(|| format!("no update key provisioned ({} missing); refusing update", KEY_FILE))?;
    let text = core::str::from_utf8(&data)
        .map_err(|_| format!("{} is not UTF-8 hex", KEY_FILE))?;
    // Whitespace/newlines in the file are ignored.
    let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = hex_decode(&cleaned)
        .ok_or_else(|| format!("{} is not valid hex", KEY_FILE))?;
    if bytes.len() != 64 {
        return Err(format!(
            "{} must hold 64 bytes (qx||qy) as 128 hex chars; found {} bytes",
            KEY_FILE,
            bytes.len()
        ));
    }
    let mut qx = [0u8; 32];
    let mut qy = [0u8; 32];
    qx.copy_from_slice(&bytes[..32]);
    qy.copy_from_slice(&bytes[32..]);
    Ok((qx, qy))
}


fn valid_update_path(path: &str) -> bool {
    if !path.starts_with('/') || path.len() > 64 || path.contains("..") {
        return false;
    }
    if PROTECTED.contains(&path) {
        return false;
    }
    // Never target the backup slot itself: writing a `.BAK`
    // file would clobber the rollback copy apply just made.
    if path.ends_with(".BAK") {
        return false;
    }
    // 8.3 components only (the FAT32 boot disk's rule): each
    // component is NAME[.EXT], NAME 1-8, EXT 1-3, [A-Z0-9_-].
    path[1..].split('/').all(|comp| {
        let (name, ext) = match comp.split_once('.') {
            Some((n, e)) => (n, Some(e)),
            None => (comp, None),
        };
        !name.is_empty()
            && name.len() <= 8
            && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            && ext.map_or(true, |e| {
                !e.is_empty()
                    && e.len() <= 3
                    && e.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            })
    })
}

/// One verified entry: metadata only. The data stays in the
/// package file at `offset`; apply streams it from there.
pub struct EntryMeta {
    pub path: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub offset: u64,
}

pub struct PackageMeta {
    pub version: u32,
    pub entries: Vec<EntryMeta>,
}

/// Sequential cursor over the package that hashes everything it
/// reads into the package digest (the signed region is all but
/// the trailing 64-byte signature).
struct HashingReader {
    reader: crate::fs::boot_disk::StreamReader,
    pos: u64,
    digest: sha256::Sha256,
}

impl HashingReader {
    fn read_exact_hashed(&mut self, buf: &mut [u8]) -> Result<(), String> {
        self.reader
            .read_exact(buf)
            .map_err(|_| String::from("package truncated (short read)"))?;
        self.digest.update(buf);
        self.pos = self.pos.saturating_add(buf.len() as u64);
        Ok(())
    }
}

/// Stream-verify a package file: structure, per-file SHA-256 and
/// the ECDSA signature, in one sequential pass with 64 KiB
/// buffers. Nothing is written to disk here.
pub fn verify_package_streaming(pkg_path: &str) -> Result<PackageMeta, String> {
    let reader = crate::fs::boot_disk::open_reader(pkg_path)
        .ok_or_else(|| format!("cannot open package {}", pkg_path))?;
    let pkg_len = reader.size();
    if pkg_len < 8 + 4 + 4 + 64 {
        return Err(format!("package too small ({} bytes)", pkg_len));
    }
    let signed_len = pkg_len - 64;
    let mut hr = HashingReader { reader, pos: 0, digest: sha256::Sha256::new() };

    let mut header = [0u8; 16];
    hr.read_exact_hashed(&mut header)?;
    if &header[..8] != MAGIC {
        return Err(String::from("bad magic (not a LENAOTA1 package)"));
    }
    let version = u32::from_le_bytes(header[8..12].try_into().unwrap());
    let count = u32::from_le_bytes(header[12..16].try_into().unwrap()) as usize;
    if count == 0 || count > MAX_ENTRIES {
        return Err(format!("entry count {} out of range 1..={}", count, MAX_ENTRIES));
    }

    let mut entries: Vec<EntryMeta> = Vec::new();
    let mut total: u64 = 0;
    let mut buf = alloc::vec![0u8; CHUNK];
    for _ in 0..count {
        let mut len_buf = [0u8; 2];
        hr.read_exact_hashed(&mut len_buf)?;
        let path_len = u16::from_le_bytes(len_buf) as usize;
        if path_len == 0 || path_len > 128 {
            return Err(format!("entry path length {} implausible", path_len));
        }
        let mut path_buf = alloc::vec![0u8; path_len];
        hr.read_exact_hashed(&mut path_buf)?;
        let path = String::from(
            core::str::from_utf8(&path_buf)
                .map_err(|_| String::from("entry path is not UTF-8"))?,
        );
        let mut meta = [0u8; 8 + 32];
        hr.read_exact_hashed(&mut meta)?;
        let size = u64::from_le_bytes(meta[..8].try_into().unwrap());
        let mut want_sha = [0u8; 32];
        want_sha.copy_from_slice(&meta[8..]);
        if size > MAX_FILE_BYTES {
            return Err(format!(
                "{} is {} bytes, over the {}-byte per-file cap",
                path, size, MAX_FILE_BYTES
            ));
        }
        total = total.saturating_add(size);
        if total > MAX_TOTAL_BYTES {
            return Err(format!("package payload over the {}-byte total cap", MAX_TOTAL_BYTES));
        }
        if !valid_update_path(&path) {
            return Err(format!("refusing update path {} (not 8.3, or protected)", path));
        }
        if entries.iter().any(|e: &EntryMeta| e.path == path) {
            return Err(format!("duplicate entry path {} in package", path));
        }
        // Backup-slot collision (slice-D pen test):
        // /FOO.TXT and /FOO.ELF share /FOO.BAK, so the
        // second backup overwrites the first and rollback
        // restores the wrong bytes over both.
        if entries
            .iter()
            .any(|e: &EntryMeta| backup_path(&e.path) == backup_path(&path))
        {
            return Err(format!(
                "entry {} collides on backup slot {}",
                path,
                backup_path(&path)
            ));
        }
        if hr.pos.checked_add(size).map_or(true, |end| end > signed_len) {
            return Err(format!("truncated data for {}", path));
        }
        let offset = hr.pos;
        // Stream the entry data once, hashing file + package.
        let mut file_digest = sha256::Sha256::new();
        let mut remaining = size;
        let mut first4 = [0u8; 4];
        let mut first4_len = 0usize;
        while remaining > 0 {
            let want = remaining.min(CHUNK as u64) as usize;
            hr.read_exact_hashed(&mut buf[..want])?;
            file_digest.update(&buf[..want]);
            if first4_len < 4 {
                let n = (4 - first4_len).min(want);
                first4[first4_len..first4_len + n].copy_from_slice(&buf[..n]);
                first4_len += n;
            }
            remaining -= want as u64;
        }
        if file_digest.finalize() != want_sha {
            return Err(format!("SHA-256 mismatch for {} (corrupt package)", path));
        }
        if path == "/KERNEL.ELF" && (size < 4 || &first4 != b"\x7fELF") {
            return Err(String::from("/KERNEL.ELF entry is not an ELF file"));
        }
        entries.push(EntryMeta { path, size, sha256: want_sha, offset });
    }
    if hr.pos != signed_len {
        return Err(format!(
            "{} trailing bytes after last entry",
            signed_len.saturating_sub(hr.pos)
        ));
    }
    // Signature: the trailing 64 bytes, read unhashed.
    let mut sig = [0u8; 64];
    hr.reader
        .read_exact(&mut sig)
        .map_err(|_| String::from("package truncated (signature)"))?;
    let (qx, qy) = load_key()?;
    let digest = hr.digest.finalize();
    if !ecdsa::verify(ecdsa::Curve::P256, &qx, &qy, &digest, &sig[..32], &sig[32..]) {
        return Err(String::from(
            "ECDSA P-256 signature verification FAILED (wrong key or tampered package)",
        ));
    }
    Ok(PackageMeta { version, entries })
}

/// In-memory manifest verification: the same rules as
/// `verify_package_streaming` (magic, entry caps, 8.3 +
/// protected + non-`.BAK` paths, no duplicates, per-file
/// SHA-256, ELF check for the kernel, exact length, ECDSA
/// P-256 over SHA-256(signed region)) against an explicit
/// public key. For small packages already in RAM and for
/// tests; the streaming verifier remains the apply path so
/// large packages are never held whole. Entry offsets are
/// byte offsets into `pkg`.
pub fn verify_package_bytes(
    pkg: &[u8],
    qx: &[u8; 32],
    qy: &[u8; 32],
) -> Result<PackageMeta, String> {
    if pkg.len() < 8 + 4 + 4 + 64 {
        return Err(format!("package too small ({} bytes)", pkg.len()));
    }
    let signed_len = pkg.len() - 64;
    if &pkg[..8] != MAGIC {
        return Err(String::from("bad magic (not a LENAOTA1 package)"));
    }
    let version = u32::from_le_bytes(pkg[8..12].try_into().unwrap());
    let count = u32::from_le_bytes(pkg[12..16].try_into().unwrap()) as usize;
    if count == 0 || count > MAX_ENTRIES {
        return Err(format!("entry count {} out of range 1..={}", count, MAX_ENTRIES));
    }
    let mut pos = 16usize;
    let mut entries: Vec<EntryMeta> = Vec::new();
    let mut total: u64 = 0;
    for _ in 0..count {
        let need = |pos: usize, n: usize| -> Result<(), String> {
            if pos.checked_add(n).map_or(true, |end| end > signed_len) {
                Err(String::from("package truncated (short read)"))
            } else {
                Ok(())
            }
        };
        need(pos, 2)?;
        let path_len = u16::from_le_bytes(pkg[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if path_len == 0 || path_len > 128 {
            return Err(format!("entry path length {} implausible", path_len));
        }
        need(pos, path_len + 8 + 32)?;
        let path = String::from(
            core::str::from_utf8(&pkg[pos..pos + path_len])
                .map_err(|_| String::from("entry path is not UTF-8"))?,
        );
        pos += path_len;
        let size = u64::from_le_bytes(pkg[pos..pos + 8].try_into().unwrap());
        let mut want_sha = [0u8; 32];
        want_sha.copy_from_slice(&pkg[pos + 8..pos + 40]);
        pos += 40;
        if size > MAX_FILE_BYTES {
            return Err(format!(
                "{} is {} bytes, over the {}-byte per-file cap",
                path, size, MAX_FILE_BYTES
            ));
        }
        total = total.saturating_add(size);
        if total > MAX_TOTAL_BYTES {
            return Err(format!("package payload over the {}-byte total cap", MAX_TOTAL_BYTES));
        }
        if !valid_update_path(&path) {
            return Err(format!("refusing update path {} (not 8.3, or protected)", path));
        }
        if entries.iter().any(|e: &EntryMeta| e.path == path) {
            return Err(format!("duplicate entry path {} in package", path));
        }
        // Backup-slot collision (slice-D pen test):
        // /FOO.TXT and /FOO.ELF share /FOO.BAK, so the
        // second backup overwrites the first and rollback
        // restores the wrong bytes over both.
        if entries
            .iter()
            .any(|e: &EntryMeta| backup_path(&e.path) == backup_path(&path))
        {
            return Err(format!(
                "entry {} collides on backup slot {}",
                path,
                backup_path(&path)
            ));
        }
        let size_usize = usize::try_from(size)
            .map_err(|_| format!("truncated data for {}", path))?;
        need(pos, size_usize)
            .map_err(|_| format!("truncated data for {}", path))?;
        let data = &pkg[pos..pos + size_usize];
        if sha256::hash(data) != want_sha {
            return Err(format!("SHA-256 mismatch for {} (corrupt package)", path));
        }
        if path == "/KERNEL.ELF" && (size < 4 || &data[..4] != b"\x7fELF") {
            return Err(String::from("/KERNEL.ELF entry is not an ELF file"));
        }
        entries.push(EntryMeta { path, size, sha256: want_sha, offset: pos as u64 });
        pos += size_usize;
    }
    if pos != signed_len {
        return Err(format!("{} trailing bytes after last entry", signed_len - pos));
    }
    let sig = &pkg[signed_len..];
    let digest = sha256::hash(&pkg[..signed_len]);
    if !ecdsa::verify(ecdsa::Curve::P256, qx, qy, &digest, &sig[..32], &sig[32..]) {
        return Err(String::from(
            "ECDSA P-256 signature verification FAILED (wrong key or tampered package)",
        ));
    }
    Ok(PackageMeta { version, entries })
}

/// Stream one package entry onto its destination path and verify
/// the read-back hash, all in 64 KiB chunks.
fn apply_entry(pkg_path: &str, e: &EntryMeta) -> Result<(), String> {
    // Parent directories must exist (e.g. /EFI/BOOT); create
    // them best-effort — create_dir on an existing dir errors,
    // which is fine here.
    let mut dir = String::new();
    let comps: Vec<&str> = e.path[1..].split('/').collect();
    for comp in &comps[..comps.len().saturating_sub(1)] {
        dir.push('/');
        dir.push_str(comp);
        let _ = crate::fs::boot_disk::create_dir(&dir);
    }
    let mut reader = crate::fs::boot_disk::open_reader(pkg_path)
        .ok_or_else(|| format!("cannot reopen package {}", pkg_path))?;
    reader.seek(e.offset);
    let mut writer = crate::fs::boot_disk::create_writer(&e.path, e.size)
        .ok_or_else(|| format!("cannot create {} ({} bytes)", e.path, e.size))?;
    let mut buf = alloc::vec![0u8; CHUNK];
    let mut remaining = e.size;
    let mut next_log: u64 = 16 * 1024 * 1024;
    while remaining > 0 {
        let want = remaining.min(CHUNK as u64) as usize;
        if reader.read_exact(&mut buf[..want]).is_err() {
            writer.abort();
            return Err(format!("short read from package at {}", e.path));
        }
        if writer.write_chunk(&buf[..want]).is_err() {
            writer.abort();
            return Err(format!("write failed for {}", e.path));
        }
        remaining -= want as u64;
        let done = e.size - remaining;
        if done >= next_log && remaining > 0 {
            println!("[ota]   {}: {} / {} bytes streamed", e.path, done, e.size);
            next_log = next_log.saturating_add(16 * 1024 * 1024);
        }
    }
    writer
        .finish()
        .map_err(|err| format!("finishing {} failed: {:?}", e.path, err))?;
    // Read back streaming and hash-check.
    let mut back = crate::fs::boot_disk::open_reader(&e.path)
        .ok_or_else(|| format!("cannot reopen {} for read-back", e.path))?;
    if back.size() != e.size {
        return Err(format!(
            "read-back size mismatch for {} ({} != {})",
            e.path,
            back.size(),
            e.size
        ));
    }
    let mut digest = sha256::Sha256::new();
    let mut remaining = e.size;
    while remaining > 0 {
        let want = remaining.min(CHUNK as u64) as usize;
        back.read_exact(&mut buf[..want])
            .map_err(|_| format!("read-back short read for {}", e.path))?;
        digest.update(&buf[..want]);
        remaining -= want as u64;
    }
    if digest.finalize() != e.sha256 {
        return Err(format!("read-back SHA-256 mismatch for {}", e.path));
    }
    Ok(())
}

/// `.BAK` sibling path: `/KERNEL.ELF` -> `/KERNEL.BAK`,
/// `/EFI/BOOT/BOOTX64.EFI` -> `/EFI/BOOT/BOOTX64.BAK`.
fn backup_path(path: &str) -> String {
    match path.rfind('.') {
        Some(i) if !path[i..].contains('/') => format!("{}.BAK", &path[..i]),
        _ => format!("{}.BAK", path),
    }
}

/// Verify then apply a package file from the boot disk,
/// streaming throughout (Stage 76): the package and the files it
/// carries are never held whole in heap.
pub fn apply(pkg_path: &str, force: bool) -> Result<(), String> {
    // Signed update service: system writes (kernel/EFI) by design.
    let _sys = crate::fs::boot_disk::as_caller(
        crate::fs::boot_disk::WriteCaller::System,
    );
    let heap_before = crate::mm::allocator::free_heap();
    println!("[ota] {}: streaming verify ({} KiB chunks)...", pkg_path, CHUNK / 1024);
    let pkg = verify_package_streaming(pkg_path)?;
    println!(
        "[ota] Signature OK. Package version {}, {} file(s):",
        pkg.version,
        pkg.entries.len()
    );
    for e in &pkg.entries {
        println!("[ota]   {} ({} bytes, sha256 {}...)", e.path, e.size, &hex_encode(&e.sha256)[..16]);
    }

    let st = load_state();
    can_apply(&st, pkg.version, force)
        .map_err(|e| format!("{} (package {})", e, pkg_path))?;

    // Phase 1: back up every file we are about to replace
    // (streaming copy). If any backup fails, nothing has been
    // overwritten yet.
    let mut backed_up: Vec<String> = Vec::new();
    for e in &pkg.entries {
        if crate::fs::boot_disk::is_file(&e.path) {
            let bak = backup_path(&e.path);
            match crate::fs::boot_disk::copy_file_streaming(&e.path, &bak) {
                Some(n) => {
                    println!("[ota] Backed up {} -> {} ({} bytes)", e.path, bak, n);
                    backed_up.push(e.path.clone());
                }
                None => {
                    return Err(format!(
                        "backup of {} to {} failed; nothing applied",
                        e.path, bak
                    ));
                }
            }
        } else {
            println!("[ota] {} does not exist yet; no backup needed", e.path);
        }
    }

    // Phase 2: stream the new files in, read-back hash each.
    // On any failure, restore from backups best-effort and
    // delete files this apply created new (they have no
    // backup; leaving them is a partial apply).
    let created: Vec<String> = pkg
        .entries
        .iter()
        .filter(|e| !backed_up.contains(&e.path))
        .map(|e| e.path.clone())
        .collect();
    for e in &pkg.entries {
        if let Err(err) = apply_entry(pkg_path, e) {
            restore(&backed_up);
            for path in &created {
                let _ = crate::fs::boot_disk::delete_file(path);
            }
            return Err(format!("{}; backups restored", err));
        }
        println!("[ota] Wrote {} ({} bytes, read-back SHA-256 OK)", e.path, e.size);
    }

    // Phase 3: arm boot verification and flush to the device.
    let new_state = OtaState {
        state: String::from("pending"),
        version: pkg.version,
        attempts: 0,
        files: backed_up,
    };
    if !save_state(&new_state) {
        restore(&new_state.files);
        for path in &created {
            let _ = crate::fs::boot_disk::delete_file(path);
        }
        return Err(format!("could not write {}; backups restored", STATE_FILE));
    }
    let _ = crate::storage::flush(0);
    let heap_after = crate::mm::allocator::free_heap();
    println!(
        "[ota] Streaming apply heap: {} KiB free before, {} KiB after (package never held whole)",
        heap_before / 1024,
        heap_after / 1024
    );
    println!(
        "[ota] Update v{} applied, pending boot verification. Reboot to run it; \
         if it fails to boot twice the bootloader restores the backup kernel.",
        pkg.version
    );
    Ok(())
}

/// Restore `.BAK` siblings over their originals (streaming).
/// Returns how many files were restored.
fn restore(files: &[String]) -> usize {
    let mut n = 0;
    for path in files {
        // State-file paths are re-validated: a tampered
        // /OTASTATE.TXT must not aim rollback copies at
        // arbitrary files.
        if !valid_update_path(path) {
            println!("[ota] WARNING: refusing rollback of invalid path {}", path);
            continue;
        }
        let bak = backup_path(path);
        match crate::fs::boot_disk::copy_file_streaming(&bak, path) {
            Some(bytes) => {
                println!("[ota] Restored {} from {} ({} bytes)", path, bak, bytes);
                n += 1;
            }
            None => {
                println!("[ota] WARNING: restoring {} from {} failed (backup missing?)", path, bak);
            }
        }
    }
    n
}

/// Manual rollback: restore every backed-up file and mark state.
pub fn rollback() -> Result<(), String> {
    let mut st = load_state();
    if st.files.is_empty() {
        return Err(String::from("no backed-up files recorded; nothing to roll back"));
    }
    let n = restore(&st.files);
    if n == 0 {
        return Err(String::from("rollback restored nothing (backups missing?)"));
    }
    st.state = String::from("rolled-back");
    st.attempts = 0;
    let _ = save_state(&st);
    let _ = crate::storage::flush(0);
    println!("[ota] Rolled back {} file(s). Reboot to run the restored kernel.", n);
    Ok(())
}

/// `ota` shell command: status / verify / apply / rollback.
pub fn handle_command(rest: &str) {
    let mut parts = rest.split_whitespace();
    match parts.next() {
        None | Some("status") => {
            let st = load_state();
            println!(
                "[ota] state={} version={} attempts={} backed-up={:?}",
                st.state, st.version, st.attempts, st.files
            );
            match load_key() {
                Ok((qx, _)) => println!("[ota] update key provisioned (qx {}...)", &hex_encode(&qx)[..16]),
                Err(e) => println!("[ota] {}", e),
            }
        }
        Some("verify") => match parts.next() {
            Some(path) => match verify_package_streaming(path) {
                Ok(pkg) => {
                    println!("[ota] {}: signature OK, version {}, {} file(s)", path, pkg.version, pkg.entries.len());
                    for e in &pkg.entries {
                        println!("[ota]   {} ({} bytes)", e.path, e.size);
                    }
                }
                Err(e) => println!("[ota] {}: REJECTED: {}", path, e),
            },
            None => println!("Usage: ota verify <package>"),
        },
        Some("apply") => match parts.next() {
            Some(path) => {
                let force = parts.next() == Some("force");
                if let Err(e) = apply(path, force) {
                    println!("[ota] Apply failed: {}", e);
                }
            }
            None => println!("Usage: ota apply <package> [force]"),
        },
        Some("rollback") => {
            if let Err(e) = rollback() {
                println!("[ota] Rollback failed: {}", e);
            }
        }
        Some("selftest") => {
            let _ = selftest();
        }
        _ => println!("Usage: ota [status|verify <pkg>|apply <pkg> [force]|rollback|selftest]"),
    }
}

/// Fixture self-test (1.1): manifest verification and the
/// A/B state machine against an ephemeral keypair generated
/// in RAM and wiped after use — no key material is stored,
/// provisioned or printed, and the provisioned `/OTAKEY.TXT`
/// is never touched. Returns (passed, failed).
pub fn selftest() -> (u32, u32) {
    let (mut pass, mut fail) = (0u32, 0u32);
    let mut check = |name: &str, ok: bool, pass: &mut u32, fail: &mut u32| {
        if ok {
            *pass += 1;
        } else {
            *fail += 1;
            println!("[otatest] FAIL {}", name);
        }
    };

    // Build a signed package in memory with an ephemeral key.
    let (mut priv_key, qx, qy) = ecdsa::generate_keypair_p256();
    let build = |version: u32, entries: &[(&str, &[u8])], priv_key: &[u8; 32]| -> Vec<u8> {
        let mut pkg = Vec::new();
        pkg.extend_from_slice(MAGIC);
        pkg.extend_from_slice(&version.to_le_bytes());
        pkg.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for (path, data) in entries {
            pkg.extend_from_slice(&(path.len() as u16).to_le_bytes());
            pkg.extend_from_slice(path.as_bytes());
            pkg.extend_from_slice(&(data.len() as u64).to_le_bytes());
            pkg.extend_from_slice(&sha256::hash(data));
            pkg.extend_from_slice(data);
        }
        let digest = sha256::hash(&pkg);
        let (r, s) = ecdsa::sign_p256(priv_key, &digest).unwrap_or(([0u8; 32], [0u8; 32]));
        pkg.extend_from_slice(&r);
        pkg.extend_from_slice(&s);
        pkg
    };
    let kernel: &[u8] = b"\x7fELF-fake-kernel-for-selftest";
    let good = build(7, &[("/KERNEL.ELF", kernel), ("/NOTES.TXT", b"hello")], &priv_key);
    let meta = verify_package_bytes(&good, &qx, &qy);
    check(
        "signed package verifies (hash+signature)",
        matches!(&meta, Ok(m) if m.version == 7 && m.entries.len() == 2),
        &mut pass, &mut fail,
    );

    // Bad signature: flip one signature byte.
    let mut bad_sig = good.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0x01;
    check(
        "bad signature rejected",
        verify_package_bytes(&bad_sig, &qx, &qy).is_err(),
        &mut pass, &mut fail,
    );
    // Tampered payload: flip a data byte (hash + signature).
    let mut tampered = good.clone();
    let data_at = tampered.len() - 64 - 5; // inside NOTES.TXT data
    tampered[data_at] ^= 0x01;
    check(
        "tampered payload rejected",
        verify_package_bytes(&tampered, &qx, &qy).is_err(),
        &mut pass, &mut fail,
    );
    // Wrong key: a second ephemeral pair must not verify.
    let (mut priv2, qx2, qy2) = ecdsa::generate_keypair_p256();
    check(
        "wrong key rejected",
        verify_package_bytes(&good, &qx2, &qy2).is_err(),
        &mut pass, &mut fail,
    );
    crate::crypto::secure_clear(&mut priv2);
    let _ = (qx2, qy2);
    // Truncated at several points: header, mid-entry, signature.
    for (name, cut) in [
        ("truncated header rejected", 10usize),
        ("truncated entry rejected", 40usize),
        ("truncated signature rejected", good.len() - 10),
        ("empty package rejected", 0usize),
    ] {
        check(
            name,
            verify_package_bytes(&good[..cut], &qx, &qy).is_err(),
            &mut pass, &mut fail,
        );
    }
    // Trailing garbage after the last entry (before signature
    // the length is exact, so append a byte: signature shifts).
    let mut trailing = good.clone();
    trailing.push(0);
    check(
        "trailing byte rejected",
        verify_package_bytes(&trailing, &qx, &qy).is_err(),
        &mut pass, &mut fail,
    );
    // Signed but forbidden targets: trust roots, backup slot,
    // duplicate paths, non-ELF kernel. Signature is valid in
    // each case; the manifest rules must still refuse.
    for (name, entries) in [
        ("OTA key target refused", alloc::vec![("/OTAKEY.TXT", b"x".as_slice())]),
        ("store key target refused", alloc::vec![("/STOREKEY.TXT", b"x".as_slice())]),
        ("backup-slot target refused", alloc::vec![("/KERNEL.BAK", kernel)]),
        (
            "duplicate path refused",
            alloc::vec![("/NOTES.TXT", b"a".as_slice()), ("/NOTES.TXT", b"b".as_slice())],
        ),
        ("non-ELF kernel refused", alloc::vec![("/KERNEL.ELF", b"not-elf!".as_slice())]),
        ("credential target refused", alloc::vec![("/WG.TXT", b"x".as_slice())]),
        (
            "backup-slot collision refused",
            alloc::vec![("/FOO.TXT", b"a".as_slice()), ("/FOO.ELF", b"b".as_slice())],
        ),
    ] {
        let pkg = build(8, &entries, &priv_key);
        check(
            name,
            verify_package_bytes(&pkg, &qx, &qy).is_err(),
            &mut pass, &mut fail,
        );
    }
    crate::crypto::secure_clear(&mut priv_key);

    // A/B state machine: pending boot counter -> rollback.
    let pending = OtaState {
        state: String::from("pending"),
        version: 7,
        attempts: 0,
        files: alloc::vec![String::from("/KERNEL.ELF")],
    };
    let (s1, d1) = boot_decision(&pending);
    let (s2, d2) = boot_decision(&s1);
    let (s3, d3) = boot_decision(&s2);
    check(
        "boot attempts 1 and 2 try pending slot",
        d1 == BootDecision::TryPending { attempt: 1 }
            && d2 == BootDecision::TryPending { attempt: 2 }
            && s1.attempts == 1
            && s2.attempts == 2,
        &mut pass, &mut fail,
    );
    check(
        "third failed boot rolls back to backup slot",
        d3 == BootDecision::RollBack
            && s3.state == "rolled-back"
            && s3.attempts == 0
            && boot_slot(&s2) == Slot::Backup
            && boot_slot(&pending) == Slot::Active,
        &mut pass, &mut fail,
    );
    // Corrupt attempt counter must roll back, not overflow.
    let corrupt = OtaState { attempts: u32::MAX, ..pending.clone() };
    check(
        "corrupt attempts counter rolls back",
        boot_decision(&corrupt).1 == BootDecision::RollBack,
        &mut pass, &mut fail,
    );
    // Boot success marks pending good; good/none boot active.
    let mut s = s1.clone();
    check(
        "boot success marks pending good",
        on_boot_success(&mut s) && s.state == "good" && s.attempts == 0
            && boot_decision(&s).1 == BootDecision::BootActive
            && !on_boot_success(&mut s),
        &mut pass, &mut fail,
    );
    // Apply gate: downgrade, pending, force, retry-after-rollback.
    let good_state = OtaState { state: String::from("good"), version: 7, attempts: 0, files: Vec::new() };
    check(
        "apply gate: newer ok, downgrade refused, force overrides",
        can_apply(&good_state, 8, false).is_ok()
            && can_apply(&good_state, 7, false).is_err()
            && can_apply(&good_state, 6, false).is_err()
            && can_apply(&good_state, 6, true).is_ok(),
        &mut pass, &mut fail,
    );
    check(
        "apply gate: pending refused, rolled-back retry allowed",
        can_apply(&pending, 8, false).is_err()
            && can_apply(&s3, 7, false).is_ok(),
        &mut pass, &mut fail,
    );
    // State file round-trip (the bootloader contract).
    let rt = parse_state_text(&format_state(&pending));
    check(
        "state file round-trips",
        rt.state == "pending" && rt.version == 7 && rt.attempts == 0
            && rt.files == pending.files,
        &mut pass, &mut fail,
    );

    println!("[otatest] {} passed, {} failed", pass, fail);
    (pass, fail)
}
