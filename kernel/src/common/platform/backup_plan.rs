// LENAOS-LINK: 87662771-898d-47e6-a269-6638e61a8909 component=backup-second-drive-plan area=backup mirrored=no
//! Pure planning/validation for backup destinations, second-
//! drive selection and restore selection (1.1, slice C).
//!
//! Why this exists: the destination logic used to be one
//! prefix test in `backup::create` (`!starts_with("/data/")`
//! meant "same disk, warn"). That had three holes, all of
//! which fail *silently* in the direction of losing the
//! backup exactly when it is needed:
//!
//! 1. `--to /data/BACKUP.BIN` with no /data mount mounted
//!    routed to a `DATA` directory on the boot disk
//!    (`fs::boot_disk::fs_for` falls back to root) and the
//!    prefix test suppressed the same-disk warning — the
//!    user believed the archive was on a second drive.
//! 2. A GPT data partition on the boot disk also mounts at
//!    /data; it protects against filesystem damage, not
//!    disk loss, but was reported as off-disk.
//! 3. The destination was not validated at all: `--to
//!    /settings.cfg` (or `/USERS.TXT`, `/BACKUP.TMP`, a path
//!    under `/HOME` that the next backup would then archive
//!    recursively) deleted and replaced that file.
//!
//! Everything here is dependency-free (core only, no alloc)
//! so `tests/smp_backup_slice_c_host_test.rs` includes it
//! standalone. The kernel glue in `backup.rs` /
//! `fs::boot_disk` supplies the facts (what is mounted,
//! candidate volumes, archive entries); this file decides.

/// Destination path bounds, matching `backup::BACKUP_PATH_MAX`
/// / `BACKUP_COMPONENT_MAX` (FAT long-name limits).
pub const DEST_PATH_MAX: usize = 192;
pub const DEST_COMPONENT_MAX: usize = 128;

/// Smallest volume (512-byte sectors) eligible to mount at
/// /data as a second drive: 4096 sectors = 2 MiB. Below that
/// a FAT32/exFAT volume is not plausible and the device is
/// more likely a stray/placeholder. This was an open-coded
/// literal in `try_mount_second_drive_data`; named here so
/// the boundary is tested in one place.
pub const SECOND_DRIVE_MIN_SECTORS: u64 = 4096;

/// Where the /data mount came from, as tracked by
/// `fs::boot_disk`. The distinction decides the warning:
/// a same-disk partition does not survive disk loss.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataOrigin {
    /// Nothing mounted at /data; /data/... paths would fall
    /// back to a DATA directory on the boot disk.
    NotMounted,
    /// GPT data partition on the boot disk itself.
    SameDiskPartition,
    /// A physically separate device mounted at /data.
    SecondDrive,
}

/// Which mount a destination path lands on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestMount {
    BootDisk,
    Data,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DestinationPlan {
    pub mount: DestMount,
    /// True only when the archive leaves the boot device.
    pub off_boot_disk: bool,
    /// Warn that this does not protect against disk loss.
    pub warn_same_disk: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestError {
    /// Not an absolute path, or just "/".
    NotAbsolute,
    /// Over DEST_PATH_MAX bytes.
    TooLong,
    /// Empty, `.`/`..`, dot/space-edged or FAT-illegal
    /// component, backslash or control character, or a
    /// trailing slash (a directory, not a file).
    BadComponent,
    /// /data/... but nothing is mounted at /data: writing
    /// would silently land on the boot disk. Refused for
    /// create; read paths warn instead (see backup.rs).
    DataNotMounted,
    /// Under /linux: another OS's filesystem when mounted,
    /// a boot-disk directory when not. Never a backup
    /// destination either way; use /data.
    LinuxMount,
    /// A system/settings/secret file, the status/temp file,
    /// or a path inside a tree the backup itself archives
    /// (the archive would contain its predecessor).
    Reserved,
}

impl DestError {
    pub fn describe(self) -> &'static str {
        match self {
            DestError::NotAbsolute => "destination must be an absolute file path",
            DestError::TooLong => "destination path too long (192 bytes max)",
            DestError::BadComponent => {
                "destination has an illegal component (empty, dot, FAT-illegal character or trailing slash)"
            }
            DestError::DataNotMounted => {
                "nothing is mounted at /data (no data partition or second drive) — refusing to write the archive into a DATA directory on the boot disk; attach a second drive or use a boot-disk path"
            }
            DestError::LinuxMount => {
                "/linux is another OS's filesystem, not a backup destination — use /data"
            }
            DestError::Reserved => {
                "destination is a system/settings file or inside a backed-up tree — refusing to overwrite it with an archive"
            }
        }
    }
}

/// Case-insensitive prefix test on a path-component boundary:
/// `path` is `prefix` itself or under `prefix/`. FAT mounts
/// are case-insensitive, so /DATA and /data are one place;
/// /database is a different directory and must not match.
fn under(path: &str, prefix: &str) -> bool {
    let (p, q) = (path.as_bytes(), prefix.as_bytes());
    if p.len() < q.len() || !p[..q.len()].eq_ignore_ascii_case(q) {
        return false;
    }
    p.len() == q.len() || p[q.len()] == b'/'
}

fn eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Files/trees a backup archive must never replace: system
/// and credential files, the backup status/temp files, and
/// every tree the default backup set archives (an archive
/// inside /HOME would be collected by the next backup).
fn is_reserved(path: &str) -> bool {
    const FILES: &[&str] = &[
        "/BACKUP.TMP", "/BACKUP.TXT",
        "/SETTINGS.CFG", "/DISPLAY.CFG", "/BUNDLE2.TXT", "/PODCAST.TXT",
        "/JOBS.TXT", "/JOBS.LOG", "/WEBSTOR.TXT", "/TODO.TXT", "/NOTE.TXT",
        "/USERS.TXT", "/SETUP.TXT", "/APPKEY.TXT", "/KERNEL.ELF",
        "/WG.TXT", "/VNC.TXT", "/NOTIFY.TXT", "/DRIVE.TXT",
        "/FACEPIN.TXT", "/SMB.TXT", "/COOKIES.TXT",
    ];
    const TREES: &[&str] = &[
        "/EFI", "/APPS", "/APPDATA", "/HOME", "/SYNC", "/BACKUP",
        "/GAMES", "/STORE", "/FONTS",
    ];
    FILES.iter().any(|f| eq_ci(path, f))
        || TREES.iter().any(|t| under(path, t))
}

fn components_ok(path: &str) -> bool {
    if path.ends_with('/') || path.contains('\\') {
        return false;
    }
    path[1..].split('/').all(|comp| {
        !comp.is_empty()
            && comp.len() <= DEST_COMPONENT_MAX
            && !comp.starts_with('.')
            && !comp.starts_with(' ')
            && !comp.ends_with('.')
            && !comp.ends_with(' ')
            && comp.bytes().all(|b| {
                b >= 0x20
                    && b != 0x7f
                    && !matches!(b, b':' | b'*' | b'?' | b'"' | b'<' | b'>' | b'|' | b'~')
            })
    })
}

/// Classify and validate a backup destination (create /
/// scheduled create). `data_origin` is the /data mount fact
/// from `fs::boot_disk::data_origin`.
pub fn plan_destination(
    path: &str,
    data_origin: DataOrigin,
) -> Result<DestinationPlan, DestError> {
    if !path.starts_with('/') || path.len() < 2 {
        return Err(DestError::NotAbsolute);
    }
    if path.len() > DEST_PATH_MAX {
        return Err(DestError::TooLong);
    }
    if !components_ok(path) {
        return Err(DestError::BadComponent);
    }
    if under(path, "/linux") {
        return Err(DestError::LinuxMount);
    }
    if under(path, "/data") {
        // "/data" itself is the mount-point directory.
        if eq_ci(path, "/data") {
            return Err(DestError::BadComponent);
        }
        return match data_origin {
            DataOrigin::NotMounted => Err(DestError::DataNotMounted),
            DataOrigin::SameDiskPartition => Ok(DestinationPlan {
                mount: DestMount::Data,
                off_boot_disk: false,
                warn_same_disk: true,
            }),
            DataOrigin::SecondDrive => Ok(DestinationPlan {
                mount: DestMount::Data,
                off_boot_disk: true,
                warn_same_disk: false,
            }),
        };
    }
    if is_reserved(path) {
        return Err(DestError::Reserved);
    }
    Ok(DestinationPlan {
        mount: DestMount::BootDisk,
        off_boot_disk: false,
        warn_same_disk: true,
    })
}

/// Read-side classification (list/verify/restore archive
/// path): same validation of shape, but an unmounted /data
/// is reported, not refused — an archive written there by
/// an older build really is in the boot-disk DATA directory,
/// and refusing to read it would strand it. The caller
/// warns so it is not mistaken for a second-drive copy.
/// Returns Ok(true) when the path is under an unmounted
/// /data (warn), Ok(false) otherwise.
pub fn archive_path_warns_unmounted_data(
    path: &str,
    data_origin: DataOrigin,
) -> bool {
    under(path, "/data") && data_origin == DataOrigin::NotMounted
}

// ==================== second-drive selection ====================

/// One candidate volume for the /data second-drive mount,
/// as probed by `fs::boot_disk`. `mountable` is not known
/// until a mount is attempted, so selection returns an
/// ordered attempt list, not a single winner: the caller
/// tries each in order and the first that mounts wins
/// (the pre-existing behaviour, now with the eligibility
/// rules in one tested place).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VolumeCandidate {
    /// Registered block-device index; 0 is the boot device.
    pub device: usize,
    pub first_lba: u64,
    pub sectors: u64,
    pub is_esp: bool,
    pub is_ext4: bool,
}

/// Eligibility for /data: a non-boot device, not an ESP,
/// not ext4 (that belongs to /linux), at least
/// SECOND_DRIVE_MIN_SECTORS. Bounds are inclusive at the
/// minimum: exactly 4096 sectors is eligible, 4095 is not.
pub fn volume_eligible(c: &VolumeCandidate) -> bool {
    c.device != 0
        && !c.is_esp
        && !c.is_ext4
        && c.sectors >= SECOND_DRIVE_MIN_SECTORS
}

/// Indices into `candidates` that are eligible, in the
/// order given (device order, then partition order — the
/// caller builds the list that way), written into `out`.
/// Returns how many were written (capped at `out.len()`).
pub fn plan_second_drive_attempts(
    candidates: &[VolumeCandidate],
    out: &mut [usize],
) -> usize {
    let mut n = 0;
    for (i, c) in candidates.iter().enumerate() {
        if volume_eligible(c) && n < out.len() {
            out[n] = i;
            n += 1;
        }
    }
    n
}

// ==================== restore planning ====================

/// Archive-entry facts the restore planner needs. The glue
/// fills these from the opened archive plus one disk probe
/// per entry; category is the `backup::category_of` result
/// (`None` = uncategorised, refused as before).
#[derive(Clone, Copy, Debug)]
pub struct RestoreEntry<'a> {
    pub path: &'a str,
    pub size: u64,
    pub category: Option<&'a str>,
    /// Present on disk with identical bytes.
    pub unchanged: bool,
    /// Present on disk (with any bytes).
    pub exists: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreAction {
    /// Write it (new or overwrite).
    Write,
    /// Selected but byte-identical; still read-back checked
    /// by the existing restore path, counted separately.
    Unchanged,
    /// The synthetic manifest: verified, never written.
    Manifest,
    /// Grants: imported after every file verifies.
    Grants,
    SkipCategory,
    SkipSecret,
    /// No category: refused (an archive must not restore
    /// over arbitrary paths).
    RefuseUncategorised,
}

#[derive(Clone, Copy, Debug)]
pub struct RestoreOpts<'a> {
    pub category: Option<&'a str>,
    pub include_secrets: bool,
    /// Caps from the container (bundle1): defence in depth,
    /// the container enforces them too.
    pub max_files: usize,
    pub max_total_bytes: u64,
}

pub fn restore_action(entry: &RestoreEntry, opts: &RestoreOpts) -> RestoreAction {
    let Some(cat) = entry.category else {
        return RestoreAction::RefuseUncategorised;
    };
    if cat == "manifest" {
        return RestoreAction::Manifest;
    }
    if let Some(want) = opts.category {
        if cat != want {
            return RestoreAction::SkipCategory;
        }
    }
    if cat == "secrets" && !opts.include_secrets {
        return RestoreAction::SkipSecret;
    }
    if cat == "grants" {
        return RestoreAction::Grants;
    }
    if entry.unchanged {
        RestoreAction::Unchanged
    } else {
        RestoreAction::Write
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestorePlan {
    pub entries: usize,
    /// Files that will be written (new + overwrite).
    pub write_files: usize,
    pub new_files: usize,
    pub overwrite_files: usize,
    pub unchanged_files: usize,
    pub write_bytes: u64,
    /// Bytes of existing files the rollback snapshot must
    /// hold for the overwrite set (entry sizes; the glue
    /// snapshots actual disk bytes).
    pub overwrite_bytes: u64,
    pub manifest_present: bool,
    pub grants_selected: bool,
    pub skipped_category: usize,
    pub skipped_secret: usize,
    pub refused_uncategorised: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestorePlanError {
    TooManyFiles,
    TooLarge,
    /// Same path twice (case-insensitive: FAT). The
    /// container refuses this too; the planner is the
    /// second line, before anything is written.
    DuplicatePath,
}

impl RestorePlanError {
    pub fn describe(self) -> &'static str {
        match self {
            RestorePlanError::TooManyFiles => "archive has too many files to restore",
            RestorePlanError::TooLarge => "archive is too large to restore",
            RestorePlanError::DuplicatePath => {
                "archive lists the same path twice — refusing"
            }
        }
    }
}

/// Plan a restore before anything is written. Counts are
/// exact (the dry-run summary and the completion message
/// read them from here, so the manifest is never counted
/// as a restored file again). Checked arithmetic: a size
/// sum that overflows u64 is TooLarge, never a wrap.
pub fn plan_restore(
    entries: &[RestoreEntry],
    opts: &RestoreOpts,
) -> Result<RestorePlan, RestorePlanError> {
    if entries.len() > opts.max_files {
        return Err(RestorePlanError::TooManyFiles);
    }
    let mut total: u64 = 0;
    for e in entries {
        total = total
            .checked_add(e.size)
            .ok_or(RestorePlanError::TooLarge)?;
    }
    if total > opts.max_total_bytes {
        return Err(RestorePlanError::TooLarge);
    }
    for i in 0..entries.len() {
        for j in i + 1..entries.len() {
            if entries[i].path.eq_ignore_ascii_case(entries[j].path) {
                return Err(RestorePlanError::DuplicatePath);
            }
        }
    }
    let mut plan = RestorePlan {
        entries: entries.len(),
        ..RestorePlan::default()
    };
    for e in entries {
        match restore_action(e, opts) {
            RestoreAction::Write => {
                plan.write_files += 1;
                plan.write_bytes = plan.write_bytes.saturating_add(e.size);
                if e.exists {
                    plan.overwrite_files += 1;
                    plan.overwrite_bytes =
                        plan.overwrite_bytes.saturating_add(e.size);
                } else {
                    plan.new_files += 1;
                }
            }
            RestoreAction::Unchanged => plan.unchanged_files += 1,
            RestoreAction::Manifest => plan.manifest_present = true,
            RestoreAction::Grants => plan.grants_selected = true,
            RestoreAction::SkipCategory => plan.skipped_category += 1,
            RestoreAction::SkipSecret => plan.skipped_secret += 1,
            RestoreAction::RefuseUncategorised => {
                plan.refused_uncategorised += 1
            }
        }
    }
    Ok(plan)
}
