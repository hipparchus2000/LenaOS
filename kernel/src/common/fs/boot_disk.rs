// LENAOS-LINK: 3f6da6d3-bba4-53c5-983b-1fb32014840b component=fs-boot-disk area=fs-boot-disk
// Boot-disk file access (FAT32 or exFAT, Stage 64).
//
// The boot disk is the first registered block device (usually the ATA
// drive QEMU presents the webbos.img on). We mount it once — FAT32,
// or exFAT when sector 0 carries the "EXFAT   " signature — and keep
// the filesystem in a global, so the browser's file:// fetcher (and
// anything else) can read files off it, e.g. /hello.html.
//
// Previously this was a stub returning None, and the FAT32 mount in
// kernel_entry was disabled because of the ATA 256-sector read bug
// (see kernel/src/storage/ata.rs).

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use spin::Mutex;
use lazy_static::lazy_static;

use crate::fs::fat32::Fat32Fs;
use crate::fs::fat32::PagedFile;
use crate::fs::exfat::ExFatFs;
use crate::fs::ext4::Ext4Fs;
use crate::storage::{BlockDevice, StorageError};
use crate::println;

/// The mounted boot filesystem: FAT32 or exFAT (Stage 64). The
/// FAT32 path is untouched by the exFAT addition — dispatch below
/// keeps each filesystem's own methods, since the two types differ
/// (FAT32 has PagedFile streaming; exFAT does not, in this stage).
#[derive(Clone)]
enum MountedFs {
    Fat32(Arc<Fat32Fs>),
    ExFat(Arc<ExFatFs>),
    /// Second-drive ext4 (Linux NVMe), mounted at /linux.
    Ext4(Arc<Ext4Fs>),
}

impl MountedFs {
    fn read_file(&self, path: &str) -> Result<Vec<u8>, crate::fs::FsError> {
        match self {
            MountedFs::Fat32(fs) => fs.read_file(path),
            MountedFs::ExFat(fs) => fs.read_file(path),
            MountedFs::Ext4(fs) => fs.read_file(path),
        }
    }

    fn write_file(&self, path: &str, data: &[u8]) -> Result<(), crate::fs::FsError> {
        match self {
            MountedFs::Fat32(fs) => fs.write_file(path, data),
            MountedFs::ExFat(fs) => fs.write_file(path, data),
            MountedFs::Ext4(fs) => fs.write_file(path, data),
        }
    }

    fn delete_file(&self, path: &str) -> Result<(), crate::fs::FsError> {
        match self {
            MountedFs::Fat32(fs) => fs.delete_file(path),
            MountedFs::ExFat(fs) => fs.delete_file(path),
            MountedFs::Ext4(fs) => fs.delete_file(path),
        }
    }

    fn rename_file(&self, src: &str, dst: &str) -> Result<(), crate::fs::FsError> {
        match self {
            MountedFs::Fat32(fs) => fs.rename_file(src, dst),
            MountedFs::ExFat(fs) => fs.rename_file(src, dst),
            MountedFs::Ext4(fs) => fs.rename_file(src, dst),
        }
    }

    fn create_dir(&self, path: &str) -> Result<(), crate::fs::FsError> {
        match self {
            MountedFs::Fat32(fs) => fs.create_dir(path),
            MountedFs::ExFat(fs) => fs.create_dir(path),
            MountedFs::Ext4(fs) => fs.create_dir(path),
        }
    }

    fn copy_file(&self, src: &str, dst: &str) -> Result<(), crate::fs::FsError> {
        match self {
            MountedFs::Fat32(fs) => fs.copy_file(src, dst),
            MountedFs::ExFat(fs) => fs.copy_file(src, dst),
            MountedFs::Ext4(fs) => fs.copy_file(src, dst),
        }
    }

    fn list_dir(&self, path: &str) -> Result<Vec<alloc::string::String>, crate::fs::FsError> {
        match self {
            MountedFs::Fat32(fs) => fs.list_dir(path),
            MountedFs::ExFat(fs) => fs.list_dir(path),
            MountedFs::Ext4(fs) => fs.list_dir(path),
        }
    }
}

lazy_static! {
    /// Root mount: the ESP (GPT) or the superfloppy volume.
    static ref MOUNTED_FS: Mutex<Option<MountedFs>> = Mutex::new(None);
    /// Stage 77 multi-mount: the first non-ESP GPT partition
    /// (the installer's exFAT data partition), mounted at
    /// /data alongside the ESP. None on superfloppy images
    /// and single-partition disks.
    static ref DATA_FS: Mutex<Option<MountedFs>> = Mutex::new(None);
    /// Second-drive ext4 mount at /linux (Linux NVMe when booting
    /// from SD/USB). None when no ext4 partition was found.
    static ref LINUX_FS: Mutex<Option<MountedFs>> = Mutex::new(None);
    /// (device, start_lba) of the root and /data partitions, so
    /// the ext4 scan never tries to mount them again.
    static ref BOOT_PARTITIONS: Mutex<Vec<(usize, u64)>> = Mutex::new(Vec::new());
    /// True when /data is a physically separate device
    /// (try_mount_second_drive_data), false when it is a
    /// GPT partition on the boot disk or not mounted.
    /// Backup destination warnings depend on the difference:
    /// a same-disk partition does not survive disk loss.
    static ref DATA_SECOND_DRIVE: Mutex<bool> = Mutex::new(false);
}

/// Start LBA of the root volume on device 0 (0 for a
/// superfloppy, the ESP start on a GPT disk), once
/// mount_boot_disk has run. Used by the panic log to find
/// the FAT32 reserved area without touching the filesystem.
pub fn root_volume_start() -> Option<u64> {
    BOOT_PARTITIONS.lock().first().map(|p| p.1)
}

/// True when a second-drive ext4 filesystem is mounted at /linux.
pub fn linux_mounted() -> bool {
    LINUX_FS.lock().is_some()
}

/// Human-readable mount table for the shell `drives` command.
pub fn drives_report() -> alloc::vec::Vec<alloc::string::String> {
    use alloc::format;
    let mut out = alloc::vec::Vec::new();
    out.push(format!(
        "/        {}",
        if MOUNTED_FS.lock().is_some() { "boot disk (FAT32/exFAT)" } else { "not mounted" }
    ));
    if data_mounted() {
        out.push(alloc::string::String::from("/data    data partition / second drive (FAT32/exFAT)"));
    }
    if let Some(MountedFs::Ext4(fs)) = LINUX_FS.lock().clone() {
        out.push(format!(
            "/linux   ext4 '{}' on {} — {} MiB, {} MiB free, {}",
            fs.label(),
            fs.origin(),
            fs.total_bytes() / (1024 * 1024),
            fs.free_bytes() / (1024 * 1024),
            if fs.write_enabled() {
                "read/write"
            } else {
                "READ-ONLY"
            }
        ));
        if !fs.write_enabled() {
            out.push(format!("         read-only: {}", fs.ro_reason()));
        }
    } else {
        out.push(alloc::string::String::from(
            "/linux   no ext4 second drive found",
        ));
    }
    out
}

/// Flush the ext4 mount and mark it clean (shutdown/reboot/
/// `drives sync`). Write operations already sync themselves;
/// this is belt-and-braces.
pub fn sync_linux() {
    if let Some(MountedFs::Ext4(fs)) = LINUX_FS.lock().clone() {
        match fs.sync() {
            Ok(()) => println!("[ext4] /linux synced clean"),
            Err(e) => println!("[ext4] /linux sync failed: {:?}", e),
        }
    }
}

/// True when a /data partition is mounted (Stage 77).
pub fn data_mounted() -> bool {
    DATA_FS.lock().is_some()
}

/// Where /data came from (slice C): not mounted, a GPT
/// partition on the boot disk, or a second drive. Backup
/// planning refuses an unmounted /data destination and
/// warns on a same-disk partition instead of reporting
/// either as off-disk protection.
pub fn data_origin() -> crate::platform::backup_plan::DataOrigin {
    use crate::platform::backup_plan::DataOrigin;
    if !data_mounted() {
        DataOrigin::NotMounted
    } else if *DATA_SECOND_DRIVE.lock() {
        DataOrigin::SecondDrive
    } else {
        DataOrigin::SameDiskPartition
    }
}

/// Route a path to its mount: `/data` and `/data/...` go to
/// the data partition with the prefix stripped, everything
/// else to the root mount unchanged. Returns the filesystem
/// and the path within it. A `/data` path with no data
/// partition mounted routes to root (where it simply does
/// not exist, unless the ESP really has a DATA directory —
/// pre-Stage-77 behaviour, preserved).
fn fs_for(path: &str) -> Option<(MountedFs, alloc::string::String)> {
    use alloc::string::ToString;
    let trimmed = path.trim_end_matches('/');
    for (mount, slot) in [("/data", &*DATA_FS), ("/linux", &*LINUX_FS)] {
        if trimmed == mount || path.starts_with(&alloc::format!("{}/", mount)) {
            if let Some(fs) = slot.lock().clone() {
                let rel = if trimmed == mount {
                    "/".to_string()
                } else {
                    path.strip_prefix(mount).unwrap_or(path).to_string()
                };
                return Some((fs, rel));
            }
        }
    }
    MOUNTED_FS.lock().clone().map(|fs| (fs, path.to_string()))
}

/// Which mount a path belongs to: 0 root, 1 /data, 2 /linux.
fn mount_id(path: &str) -> u8 {
    let trimmed = path.trim_end_matches('/');
    if data_mounted() && (trimmed == "/data" || path.starts_with("/data/")) {
        return 1;
    }
    if linux_mounted() && (trimmed == "/linux" || path.starts_with("/linux/")) {
        return 2;
    }
    0
}

/// EFI System Partition type GUID, in on-disk (mixed-endian) byte
/// order: C12A7328-F81F-11D2-BA4B-00A0C93EC93B.
const ESP_TYPE_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// If the disk is GPT-partitioned (Stage 75 installer output),
/// return every partition as (first_lba, sector_count,
/// is_esp). A superfloppy FAT32/exFAT volume at sector 0
/// returns an empty vec and mounts as before — every
/// pre-Stage-75 image is that shape.
fn gpt_partitions(
    disk: &Arc<crate::storage::boot_disk::BootDisk>,
) -> Vec<(u64, u64, bool)> {
    let mut out = Vec::new();
    let mut mbr = [0u8; 512];
    if disk.read_blocks(0, 1, &mut mbr).is_err()
        || mbr[446 + 4] != 0xEE
        || mbr[510] != 0x55
        || mbr[511] != 0xAA
    {
        return out;
    }
    let mut hdr = [0u8; 512];
    if disk.read_blocks(1, 1, &mut hdr).is_err() || &hdr[..8] != b"EFI PART" {
        println!("[boot_disk] Protective MBR but no GPT header; not mounting via GPT");
        return out;
    }
    let entries_lba = u64::from_le_bytes(
        hdr[72..80].try_into().unwrap_or([0u8; 8]));
    let num_entries = u32::from_le_bytes(
        hdr[80..84].try_into().unwrap_or([0u8; 4])) as usize;
    let entry_size = u32::from_le_bytes(
        hdr[84..88].try_into().unwrap_or([0u8; 4])) as usize;
    if entry_size < 56 || entry_size > 512 || num_entries == 0
        || num_entries > 1024 || entries_lba < 2
    {
        println!("[boot_disk] GPT geometry implausible (entries={} size={}); refusing", num_entries, entry_size);
        return out;
    }
    let mut sector = [0u8; 512];
    let mut cur_sector = u64::MAX;
    let disk_sectors = disk.block_count();
    for i in 0..num_entries {
        let byte_off = i.saturating_mul(entry_size);
        let Some(lba) = entries_lba.checked_add((byte_off / 512) as u64)
        else {
            break;
        };
        if lba != cur_sector {
            if disk.read_blocks(lba, 1, &mut sector).is_err() {
                break;
            }
            cur_sector = lba;
        }
        let off = byte_off % 512;
        let take = entry_size.min(512usize.saturating_sub(off));
        let e = &sector[off..off + take];
        if e.len() < 56 || e[..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first_lba = u64::from_le_bytes(
            e[32..40].try_into().unwrap_or([0u8; 8]));
        let last_lba = u64::from_le_bytes(
            e[40..48].try_into().unwrap_or([0u8; 8]));
        // Refuse partitions overlapping the protective MBR/GPT
        // header, wrapping the sector count, or running past
        // the end of the disk: a crafted table must not let a
        // filesystem driver write outside its partition.
        let Some(sector_count) = last_lba
            .checked_sub(first_lba)
            .and_then(|n| n.checked_add(1))
        else {
            continue;
        };
        if first_lba == 0
            || first_lba.checked_add(sector_count)
                .map_or(true, |end| end > disk_sectors)
        {
            continue;
        }
        out.push((first_lba, sector_count, e[..16] == ESP_TYPE_GUID));
    }
    out
}

/// Mount one partition/volume (FAT32 or exFAT by signature)
/// and register it in the VFS at `mount_point`.
fn mount_volume(
    disk: &Arc<crate::storage::boot_disk::BootDisk>,
    start_lba: u64,
    sector_count: u64,
    mount_point: &str,
) -> Option<MountedFs> {
    let wrapped = || {
        Box::new(OffsetDiskWrapper {
            disk: disk.clone(),
            start_lba,
            sector_count,
        }) as Box<dyn BlockDevice>
    };
    let mut probe = [0u8; 512];
    let is_exfat = disk.read_blocks(start_lba, 1, &mut probe).is_ok()
        && &probe[3..11] == b"EXFAT   ";
    if is_exfat {
        return match ExFatFs::new(wrapped()) {
            Ok(fs) => {
                println!("[boot_disk] exFAT mounted at {}", mount_point);
                let fs = Arc::new(fs);
                let fs_dyn: Arc<dyn crate::fs::FileSystem> = fs.clone();
                let _ = crate::fs::mount(mount_point, fs_dyn);
                Some(MountedFs::ExFat(fs))
            }
            Err(e) => {
                println!("[boot_disk] exFAT mount at {} failed: {:?}", mount_point, e);
                None
            }
        };
    }
    match Fat32Fs::new(wrapped()) {
        Ok(fs) => {
            println!("[boot_disk] FAT32 mounted at {}", mount_point);
            let fs = Arc::new(fs);
            let _ = crate::fs::mount(mount_point, fs.clone());
            Some(MountedFs::Fat32(fs))
        }
        Err(e) => {
            println!("[boot_disk] FAT32 mount at {} failed: {:?}", mount_point, e);
            None
        }
    }
}


/// 1.1 slice B: a second FAT32/exFAT drive mounts at
/// /data when the boot disk has no GPT data partition.
/// Docs/BACKUP.md always promised `--to /data/...` as
/// the second-drive backup destination, but only a GPT
/// data partition on the boot disk ever mounted there —
/// a backup to a real second drive silently landed in
/// a DATA directory on the boot disk and died with it.
/// ext4 volumes are skipped (they belong to /linux via
/// mount_second_drive); the boot device itself is never
/// rescanned.
fn try_mount_second_drive_data() {
    if data_mounted() {
        return;
    }
    // Collect every candidate volume first (device order,
    // then partition order), let the pure planner in
    // platform::backup_plan decide eligibility/order, then
    // attempt mounts in that order — a volume that fails
    // to mount falls through to the next candidate, as
    // before.
    use crate::platform::backup_plan::{
        plan_second_drive_attempts, VolumeCandidate,
    };
    let count = crate::storage::device_count();
    let mut disks: Vec<Arc<crate::storage::boot_disk::BootDisk>> = Vec::new();
    let mut candidates: Vec<VolumeCandidate> = Vec::new();
    for idx in 1..count {
        let disk = crate::storage::boot_disk::device_disk(idx);
        // GPT: its partitions; superfloppy: the whole device.
        let parts = gpt_partitions(&disk);
        if parts.is_empty() {
            candidates.push(VolumeCandidate {
                device: idx,
                first_lba: 0,
                sectors: disk.block_count(),
                is_esp: false,
                is_ext4: probe_ext4(&disk, 0),
            });
            disks.push(disk);
        } else {
            for p in &parts {
                candidates.push(VolumeCandidate {
                    device: idx,
                    first_lba: p.0,
                    sectors: p.1,
                    is_esp: p.2,
                    is_ext4: !p.2 && probe_ext4(&disk, p.0),
                });
                disks.push(disk.clone());
            }
        }
    }
    let mut attempts = alloc::vec![0usize; candidates.len()];
    let n = plan_second_drive_attempts(&candidates, &mut attempts);
    for &i in &attempts[..n] {
        let c = candidates[i];
        if let Some(fs) =
            mount_volume(&disks[i], c.first_lba, c.sectors, "/data")
        {
            println!(
                "[boot_disk] second drive (device {}) mounted at /data",
                c.device
            );
            *DATA_FS.lock() = Some(fs);
            *DATA_SECOND_DRIVE.lock() = true;
            return;
        }
    }
}

/// Mount the boot disk. Call once, after storage::init().
/// GPT disk (Stage 75 installer): the ESP mounts at / and
/// the first other partition (Stage 76 exFAT data partition)
/// mounts at /data alongside it (Stage 77 multi-mount).
/// Superfloppy volume: mounts at / as before, no /data.
/// Returns true if the root mount succeeded; a data
/// partition that fails to mount logs and is skipped, never
/// blocking the boot.
pub fn mount_boot_disk() -> bool {
    let disk = match crate::storage::boot_disk::get_boot_disk() {
        Some(d) => d,
        None => {
            println!("[boot_disk] No boot disk available, cannot mount");
            return false;
        }
    };
    let parts = gpt_partitions(&disk);
    if parts.is_empty() {
        return match mount_volume(&disk, 0, disk.block_count(), "/") {
            Some(fs) => {
                // Replace, never accumulate: a remount must not
                // leave the previous disk's /data or partition
                // records behind.
                *MOUNTED_FS.lock() = Some(fs);
                *DATA_FS.lock() = None;
                *DATA_SECOND_DRIVE.lock() = false;
                *BOOT_PARTITIONS.lock() = alloc::vec![(0, 0)];
                try_mount_second_drive_data();
                true
            }
            None => false,
        };
    }
    let esp = parts
        .iter()
        .find(|p| p.2)
        .copied()
        .unwrap_or_else(|| {
            println!("[boot_disk] GPT: no ESP-typed partition; using first");
            parts[0]
        });
    println!("[boot_disk] GPT ESP at LBA {} ({} sectors)", esp.0, esp.1);
    let root = match mount_volume(&disk, esp.0, esp.1, "/") {
        Some(fs) => fs,
        None => return false,
    };
    *MOUNTED_FS.lock() = Some(root);
    *DATA_FS.lock() = None;
    *DATA_SECOND_DRIVE.lock() = false;
    let mut records = alloc::vec![(0, esp.0)];
    // Multi-mount: first non-ESP partition at /data that does
    // not overlap the ESP (a crafted table must not alias the
    // root filesystem as user-writable /data).
    let esp_end = esp.0.saturating_add(esp.1);
    let data = parts.iter().find(|p| {
        !p.2 && (p.0 >= esp_end
            || p.0.saturating_add(p.1) <= esp.0)
    }).copied();
    if let Some(data) = data {
        println!(
            "[boot_disk] GPT data partition at LBA {} ({} sectors); mounting at /data",
            data.0, data.1
        );
        records.push((0, data.0));
        if let Some(fs) = mount_volume(&disk, data.0, data.1, "/data") {
            *DATA_FS.lock() = Some(fs);
            println!("[boot_disk] data partition mounted at /data");
        }
    }
    *BOOT_PARTITIONS.lock() = records;
    if !data_mounted() {
        try_mount_second_drive_data();
    }
    true
}

/// Wrapper so Arc<storage::boot_disk::BootDisk> can be used as a
/// Box<dyn BlockDevice> for the FAT32/exFAT drivers, optionally
/// offset to a GPT partition (Stage 75; start_lba=0 for the legacy
/// superfloppy layout). Accesses are bounds-checked against the
/// partition so a corrupt filesystem cannot scribble over the GPT
/// or a neighbouring partition through this wrapper.
pub struct OffsetDiskWrapper {
    pub disk: Arc<crate::storage::boot_disk::BootDisk>,
    pub start_lba: u64,
    pub sector_count: u64,
}

impl OffsetDiskWrapper {
    /// Absolute LBA for a partition-relative access, checked
    /// against the partition, the real disk size and the
    /// buffer length. A crafted start_lba near u64::MAX must
    /// refuse, never wrap onto low sectors (GPT/boot code).
    fn checked_abs(
        &self,
        start: u64,
        count: usize,
        buf_len: usize,
    ) -> Result<u64, StorageError> {
        let end = start
            .checked_add(count as u64)
            .ok_or(StorageError::InvalidArgument)?;
        if end > self.sector_count {
            return Err(StorageError::InvalidArgument);
        }
        let abs = self
            .start_lba
            .checked_add(start)
            .ok_or(StorageError::InvalidArgument)?;
        if self
            .start_lba
            .checked_add(end)
            .map_or(true, |abs_end| abs_end > self.disk.block_count())
        {
            return Err(StorageError::InvalidArgument);
        }
        let need = count
            .checked_mul(self.disk.block_size())
            .ok_or(StorageError::InvalidArgument)?;
        if buf_len < need {
            return Err(StorageError::InvalidArgument);
        }
        Ok(abs)
    }
}

impl BlockDevice for OffsetDiskWrapper {
    fn name(&self) -> &str {
        self.disk.name()
    }

    fn block_size(&self) -> usize {
        self.disk.block_size()
    }

    fn block_count(&self) -> u64 {
        self.sector_count
    }

    fn read_blocks(&self, start: u64, count: usize, buf: &mut [u8]) -> Result<(), StorageError> {
        let abs = self.checked_abs(start, count, buf.len())?;
        self.disk.read_blocks(abs, count, buf)
    }

    fn write_blocks(&self, start: u64, count: usize, buf: &[u8]) -> Result<(), StorageError> {
        let abs = self.checked_abs(start, count, buf.len())?;
        self.disk.write_blocks(abs, count, buf)
    }

    fn flush(&self) -> Result<(), StorageError> {
        self.disk.flush()
    }
}

// ==================== write policy (16 Dec 2026) ====================
//
// Jeff: HTML apps and normal (non-admin) users must not write
// system files. Single address space, so this is a caller-context
// policy enforced at the one choke point every write goes through
// (this module), not a hardware boundary — it stops the realistic
// attacks: a web page / HTML app reaching a file API, a normal
// user deleting /users.txt or the kernel from Files/Terminal, an
// SMB client or Drive restore overwriting config.
//
// Callers:
// - System: kernel services writing their own config/state (they
//   elevate explicitly with `as_caller(WriteCaller::System)`),
//   boot/setup, serial console, admin session.
// - User: a logged-in non-admin session (derived automatically),
//   and network clients (SMB) acting for a user.
// - App: HTML/JS execution (browser wraps script runs). Apps may
//   write only their own storage file; everything else is refused
//   — including ordinary user documents, which an app reaches
//   only through the user's own save actions, not directly.

use core::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WriteCaller {
    System,
    User,
    App,
}

lazy_static! {
    /// Explicit caller overrides as a stack of (guard id,
    /// caller); the top is effective. A stack, not one atomic
    /// restored by value, so dropping guards out of order
    /// cannot leak an override after every guard is gone.
    static ref CALLER_STACK: Mutex<Vec<(u64, WriteCaller)>> =
        Mutex::new(Vec::new());
}
static NEXT_CALLER_GUARD: AtomicU64 = AtomicU64::new(1);

/// RAII caller-context guard; removes its own stack entry.
pub struct CallerGuard(u64);

pub fn as_caller(caller: WriteCaller) -> CallerGuard {
    let id = NEXT_CALLER_GUARD.fetch_add(1, AtomicOrdering::Relaxed);
    CALLER_STACK.lock().push((id, caller));
    CallerGuard(id)
}

impl Drop for CallerGuard {
    fn drop(&mut self) {
        CALLER_STACK.lock().retain(|(id, _)| *id != self.0);
    }
}

pub fn effective_caller() -> WriteCaller {
    if let Some((_, caller)) = CALLER_STACK.lock().last() {
        return *caller;
    }
    // No override: a logged-in non-admin is a normal user;
    // admin session, setup and serial are system.
    if crate::users::session_is_normal_user() {
        WriteCaller::User
    } else {
        WriteCaller::System
    }
}

/// Normalise a path for policy checks: upper-case (FAT is
/// case-insensitive), backslashes to slashes, `.`/`..` resolved
/// lexically so `/home/../users.txt` cannot sneak past.
pub fn normalize_path(path: &str) -> alloc::string::String {
    use alloc::string::String;
    let mut parts: Vec<String> = Vec::new();
    for comp in path.split(|c| c == '/' || c == '\\') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c.to_ascii_uppercase()),
        }
    }
    let mut out = String::from("/");
    out.push_str(&parts.join("/"));
    out
}

/// FAT 8.3 truncation form of a normalised path, mirroring
/// the FAT32 driver's lookup (`to_short_name`: stem to 8
/// chars, extension to 3). `/users.txtx` and `/settingsx.cfg`
/// name USERS.TXT / SETTINGS.CFG on a FAT root, so the policy
/// must judge the truncated form as well as the literal one.
fn fat83_form(p: &str) -> alloc::string::String {
    use alloc::string::String;
    let mut out = String::new();
    for comp in p.split('/') {
        if comp.is_empty() {
            continue;
        }
        out.push('/');
        match comp.rfind('.') {
            Some(dot) => {
                let (stem, ext) = comp.split_at(dot);
                let ext = ext.strip_prefix('.').unwrap_or(ext);
                out.push_str(
                    &stem.chars().take(8).collect::<String>());
                out.push('.');
                out.push_str(
                    &ext.chars().take(3).collect::<String>());
            }
            None => {
                out.push_str(&comp.chars().take(8).collect::<String>());
            }
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// System paths a normal user / app must never write: boot and
/// kernel files, the vendored system tree, installed apps and
/// the store, and every kernel config/state file at the root.
pub fn is_system_path(path: &str) -> bool {
    let p = normalize_path(path);
    is_system_normalized(&p) || is_system_normalized(&fat83_form(&p))
}

fn is_system_normalized(p: &str) -> bool {
    // /data is the user's data partition: not system, except the
    // mount point itself. /linux is a second OS: its system
    // directories are protected the same way.
    if p.starts_with("/DATA/") {
        return false; // user data partition
    }
    let p = if p == "/DATA" {
        return true;
    } else if let Some(rest) = p.strip_prefix("/LINUX/") {
        // Protect Linux system dirs and every root-level file
        // (vmlinuz, initrd, ...); /linux/home stays writable.
        if !rest.contains('/') {
            return true;
        }
        let first = rest.split('/').next().unwrap_or("");
        return matches!(
            first,
            "ETC" | "BOOT" | "USR" | "BIN" | "SBIN" | "LIB" | "LIB64"
                | "VAR" | "ROOT" | "PROC" | "SYS" | "DEV" | "OPT"
                | "SRV" | "LOST+FOUND"
        );
    } else if p == "/LINUX" {
        return true;
    } else {
        p
    };
    // /FONTS is the read-only system font directory
    // (the boot-time font pack); users install fonts
    // in their own ~/Fonts instead, which stays
    // writable under /home.
    for dir in ["/EFI", "/BOOT", "/SYSTEM", "/APPS", "/GAMES", "/STORE", "/SYNC", "/KNOWLEDGE", "/KNOWLEDG", "/FONTS"] {
        if p == dir || p.starts_with(&alloc::format!("{}/", dir)) {
            return true;
        }
    }
    // Root-level system files (config, state, models, keys).
    let rest = p.strip_prefix('/').unwrap_or(p);
    if !rest.contains('/') {
        let name = rest;
        const SYSTEM_FILES: &[&str] = &[
            "USERS.TXT", "SETTINGS.CFG", "BUNDLE2.TXT", "DRIVE.TXT",
            "FACEPIN.TXT", "NOTIFY.TXT", "PODCAST.TXT", "SMB.TXT",
            "VNC.TXT", "WG.TXT", "SETUP.TXT", "JOBS.TXT", "JOBS.LOG",
            "COOKIES.TXT", "WEBSTOR.TXT", "OTAKEY.TXT", "OTASTATE.TXT", "HANGLOG.TXT",
            "STOREKEY.TXT", "STOREVER.TXT", "APPPERM.TXT", "APPKEY.TXT",
            "VAULT.IMG", "KNOWLEDG.LKB",
            "KNOWLEDG.IDX", "KNOWLEDG.CFG", "QWEN.GGUF",
            "PIPER.GGUF", "TOKENS.BIN", "BACKUP.BIN", "MANIFEST.TXT",
            "KERNEL", "KERNEL.ELF", "KERNEL8.IMG", "BOOTX64.EFI",
        ];
        if SYSTEM_FILES.contains(&name) {
            return true;
        }
        // Executables / model weights at the root are system.
        for ext in [".EFI", ".GGUF", ".ELF", ".IMG"] {
            if name.ends_with(ext) {
                return true;
            }
        }
    }
    false
}

/// Pure policy decision (selftest covers this table).
pub fn write_allowed_for(caller: WriteCaller, path: &str) -> bool {
    match caller {
        WriteCaller::System => true,
        WriteCaller::User => !is_system_path(path),
        // HTML apps: only their own web storage (localStorage /
        // cookies persistence, written by the browser on their
        // behalf). No documents, no system files, nothing else.
        WriteCaller::App => {
            matches!(normalize_path(path).as_str(), "/WEBSTOR.TXT" | "/COOKIES.TXT")
        }
    }
}

fn check_write(path: &str) -> bool {
    let caller = effective_caller();
    if write_allowed_for(caller, path) {
        true
    } else {
        println!(
            "[policy] BLOCKED {:?} write to system path {}",
            caller, path
        );
        false
    }
}


/// Read a whole file from the boot disk, e.g. "/hello.html".
/// Returns None if the disk is not mounted or the file is not found.
pub fn read_file(path: &str) -> Option<Vec<u8>> {
    let (fs, rel) = fs_for(path)?;
    match fs.read_file(&rel) {
        Ok(data) => Some(data),
        Err(e) => {
            println!("[boot_disk] read_file {} failed: {:?}", path, e);
            None
        }
    }
}

/// Open a file for paged/streaming reads (LenaOS M2). Unlike
/// `read_file` this never loads the file into the heap — the returned
/// cursor reads one cluster at a time from disk. Returns None if the
/// disk is not mounted or the file cannot be opened. FAT32 only in
/// this stage: exFAT has no PagedFile cursor yet, so it returns None
/// there (callers fall back to `read_file`).
pub fn open_paged(path: &str) -> Option<PagedFile> {
    let (fs, rel) = fs_for(path)?;
    let MountedFs::Fat32(fs) = fs else {
        println!("[boot_disk] open_paged {} failed: paged reads are FAT32-only in this stage", path);
        return None;
    };
    match fs.open_paged(&rel) {
        Ok(f) => Some(f),
        Err(e) => {
            println!("[boot_disk] open_paged {} failed: {:?}", path, e);
            None
        }
    }
}

/// Create or overwrite a whole file on the boot disk.
pub fn write_file(path: &str, data: &[u8]) -> bool {
    if !crate::platform::permissions::guard_write(path) {
        println!("[boot_disk] write_file {} denied by app permissions", path);
        return false;
    }
    if !check_write(path) {
        return false;
    }
    let Some((fs, rel)) = fs_for(path) else {
        println!("[boot_disk] write_file {} failed: disk not mounted", path);
        return false;
    };
    match fs.write_file(&rel, data) {
        Ok(()) => true,
        Err(e) => {
            // TK-16: a rejected filename used to print only the debug
            // `InvalidArgument`, which says nothing to a user. State
            // the 8.3 rule in plain English instead — FAT32 only;
            // exFAT names are UTF-16 and have no 8.3 rule.
            if e == crate::fs::FsError::InvalidArgument && matches!(fs, MountedFs::Fat32(_)) {
                let name = path.trim_matches('/').rsplit('/').next().unwrap_or("");
                match crate::fs::fat32::Fat32Fs::name_error(name) {
                    Some(reason) => println!(
                        "[boot_disk] write_file {} failed: {} (filenames must be 8.3: up to 8 characters, a dot, up to 3 for the extension)",
                        path, reason
                    ),
                    None => println!(
                        "[boot_disk] write_file {} failed: invalid path (filenames must be 8.3: up to 8 characters, a dot, up to 3 for the extension)",
                        path
                    ),
                }
            } else {
                println!("[boot_disk] write_file {} failed: {:?}", path, e);
            }
            false
        }
    }
}

/// Delete a file on the boot disk.
pub fn delete_file(path: &str) -> bool {
    if !crate::platform::permissions::guard_delete(path) {
        println!("[boot_disk] delete_file {} denied by app permissions", path);
        return false;
    }
    if !check_write(path) {
        return false;
    }
    let Some((fs, rel)) = fs_for(path) else {
        println!("[boot_disk] delete_file {} failed: disk not mounted", path);
        return false;
    };
    match fs.delete_file(&rel) {
        Ok(()) => true,
        Err(e) => {
            println!("[boot_disk] delete_file {} failed: {:?}", path, e);
            false
        }
    }
}

/// True when src and dst name the same file on a
/// case-insensitive mount (root /data; not ext4 /linux,
/// where case variants are distinct files).
fn same_path(src: &str, dst: &str) -> bool {
    mount_id(src) == mount_id(dst)
        && mount_id(src) != 2
        && normalize_path(src) == normalize_path(dst)
}

/// Rename or move a file or directory. Cross-mount rename
/// (/ <-> /data) is copy-then-delete for files; directories
/// refuse cross-mount (no recursive copy — honest limit).
pub fn rename_file(src: &str, dst: &str) -> Result<(), crate::fs::FsError> {
    if !crate::platform::permissions::guard_delete(src)
        || !crate::platform::permissions::guard_write(dst)
    {
        println!("[boot_disk] rename {} -> {} denied by app permissions", src, dst);
        return Err(crate::fs::FsError::InvalidArgument);
    }
    if !check_write(src) || !check_write(dst) {
        return Err(crate::fs::FsError::InvalidArgument);
    }
    // Renaming a file onto itself is a no-op, not the FAT
    // driver's AlreadyExists (or a copy-then-delete).
    if same_path(src, dst) && (is_file(src) || is_dir(src)) {
        return Ok(());
    }
    if mount_id(src) != mount_id(dst) {
        if is_dir(src) {
            println!("[boot_disk] rename {} -> {} refused: cross-mount directory", src, dst);
            return Err(crate::fs::FsError::InvalidArgument);
        }
        copy_file(src, dst)?;
        if delete_file(src) {
            return Ok(());
        }
        return Err(crate::fs::FsError::IoError);
    }
    let Some((fs, rel_src)) = fs_for(src) else {
        println!("[boot_disk] rename_file failed: disk not mounted");
        return Err(crate::fs::FsError::IoError);
    };
    let (_, rel_dst) = fs_for(dst).ok_or(crate::fs::FsError::IoError)?;
    match fs.rename_file(&rel_src, &rel_dst) {
        Ok(()) => Ok(()),
        Err(e) => {
            println!("[boot_disk] rename_file {} -> {} failed: {:?}", src, dst, e);
            Err(e)
        }
    }
}

/// Create a directory on the boot disk.
pub fn create_dir(path: &str) -> Result<(), crate::fs::FsError> {
    if !crate::platform::permissions::guard_write(path) || !check_write(path) {
        return Err(crate::fs::FsError::InvalidArgument);
    }
    let Some((fs, rel)) = fs_for(path) else {
        println!("[boot_disk] create_dir failed: disk not mounted");
        return Err(crate::fs::FsError::IoError);
    };
    match fs.create_dir(&rel) {
        Ok(()) => Ok(()),
        Err(e) => {
            println!("[boot_disk] create_dir {} failed: {:?}", path, e);
            Err(e)
        }
    }
}

/// Copy a file. Cross-mount copies stream through the
/// reader/writer pair (Stage 77), so / <-> /data works for
/// files of any size without holding them in heap.
pub fn copy_file(src: &str, dst: &str) -> Result<(), crate::fs::FsError> {
    if !crate::platform::permissions::guard_write(dst) || !check_write(dst) {
        return Err(crate::fs::FsError::InvalidArgument);
    }
    if same_path(src, dst) && is_file(src) {
        return Ok(());
    }
    if mount_id(src) != mount_id(dst) {
        return match copy_file_streaming(src, dst) {
            Some(_) => Ok(()),
            None => Err(crate::fs::FsError::IoError),
        };
    }
    let Some((fs, rel_src)) = fs_for(src) else {
        println!("[boot_disk] copy_file failed: disk not mounted");
        return Err(crate::fs::FsError::IoError);
    };
    let (_, rel_dst) = fs_for(dst).ok_or(crate::fs::FsError::IoError)?;
    match fs.copy_file(&rel_src, &rel_dst) {
        Ok(()) => Ok(()),
        Err(e) => {
            println!("[boot_disk] copy_file {} -> {} failed: {:?}", src, dst, e);
            Err(e)
        }
    }
}

/// List names in a directory on the boot disk ("" or "/" is the root).
/// Quiet on failure (no debug line): TK2-48 — `ls` on a file printed
/// a `[boot_disk] list_dir … failed: NotDirectory` debug line before
/// the shell's own plain error. Callers that need the reason can use
/// `is_dir` / `is_file` to tell a file from a missing path.
pub fn list_dir(path: &str) -> Option<Vec<alloc::string::String>> {
    let (fs, rel) = fs_for(path)?;
    match fs.list_dir(&rel) {
        Ok(mut names) => {
            // The /data mount point shows in the root listing.
            if path.is_empty() || path == "/" {
                if data_mounted()
                    && !names.iter().any(|n| n.eq_ignore_ascii_case("data"))
                {
                    names.push(alloc::string::String::from("data"));
                }
                if linux_mounted()
                    && !names.iter().any(|n| n.eq_ignore_ascii_case("linux"))
                {
                    names.push(alloc::string::String::from("linux"));
                }
            }
            Some(names)
        }
        Err(_) => None,
    }
}

/// True when `path` names a regular file on the boot disk. Quiet on
/// failure (no debug line): TK2-48 — lets the shell tell "not a
/// directory" from "no such file" after a list fails.
pub fn is_file(path: &str) -> bool {
    // Stage 76: probe via the streaming reader, not read_file —
    // is_file on a multi-hundred-MB file must not load it.
    open_reader_quiet(path).is_some()
}

/// True when `path` names a directory on the boot disk. Quiet on
/// failure (no debug line): TK2-32/TK2-33 — lets the shell tell "is
/// a directory" from "no such file" after a read/delete fails, without
/// printing a second debug line of its own.
pub fn is_dir(path: &str) -> bool {
    if path.trim_end_matches('/') == "/data" && data_mounted() {
        return true;
    }
    if path.trim_end_matches('/') == "/linux" && linux_mounted() {
        return true;
    }
    let Some((fs, rel)) = fs_for(path) else {
        return false;
    };
    fs.list_dir(&rel).is_ok()
}

/// Streaming reader over the boot disk (Stage 76): FAT32 or exFAT
/// paged cursor behind one interface. Heap use is one cluster
/// window regardless of file size.
pub enum StreamReader {
    Fat(PagedFile),
    ExFat(crate::fs::exfat::ExFatPagedFile),
    Ext4(crate::fs::ext4::Ext4PagedFile),
}

impl StreamReader {
    pub fn size(&self) -> u64 {
        match self {
            StreamReader::Fat(f) => f.size(),
            StreamReader::ExFat(f) => f.size(),
            StreamReader::Ext4(f) => f.size(),
        }
    }
    pub fn seek(&mut self, offset: u64) {
        match self {
            StreamReader::Fat(f) => f.seek(offset),
            StreamReader::ExFat(f) => f.seek(offset),
            StreamReader::Ext4(f) => f.seek(offset),
        }
    }
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, crate::fs::FsError> {
        match self {
            StreamReader::Fat(f) => f.read(buf),
            StreamReader::ExFat(f) => f.read(buf),
            StreamReader::Ext4(f) => f.read(buf),
        }
    }
    pub fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), crate::fs::FsError> {
        match self {
            StreamReader::Fat(f) => f.read_exact(buf),
            StreamReader::ExFat(f) => f.read_exact(buf),
            StreamReader::Ext4(f) => f.read_exact(buf),
        }
    }
}

/// Streaming writer over the boot disk (Stage 76): known-size
/// file, chain preallocated, chunks written cluster by cluster,
/// directory entry swapped on `finish`. See the per-filesystem
/// `create_stream_writer`.
pub enum StreamWriter {
    Fat(crate::fs::fat32::StreamWriter),
    ExFat(crate::fs::exfat::ExFatStreamWriter),
    Ext4(crate::fs::ext4::Ext4StreamWriter),
}

impl StreamWriter {
    pub fn write_chunk(&mut self, data: &[u8]) -> Result<(), crate::fs::FsError> {
        match self {
            StreamWriter::Fat(w) => w.write_chunk(data),
            StreamWriter::ExFat(w) => w.write_chunk(data),
            StreamWriter::Ext4(w) => w.write_chunk(data),
        }
    }
    pub fn finish(self) -> Result<(), crate::fs::FsError> {
        match self {
            StreamWriter::Fat(w) => w.finish(),
            StreamWriter::ExFat(w) => w.finish(),
            StreamWriter::Ext4(w) => w.finish(),
        }
    }
    pub fn abort(self) {
        match self {
            StreamWriter::Fat(w) => w.abort(),
            StreamWriter::ExFat(w) => w.abort(),
            StreamWriter::Ext4(w) => w.abort(),
        }
    }
}

/// Open a boot-disk file for streaming reads (either filesystem).
pub fn open_reader(path: &str) -> Option<StreamReader> {
    match open_reader_quiet(path) {
        Some(r) => Some(r),
        None => {
            println!("[boot_disk] open_reader {} failed", path);
            None
        }
    }
}

/// Quiet variant for existence probes (`is_file`): no log line.
pub fn open_reader_quiet(path: &str) -> Option<StreamReader> {
    let (fs, rel) = fs_for(path)?;
    match fs {
        MountedFs::Fat32(fs) => fs.open_paged(&rel).ok().map(StreamReader::Fat),
        MountedFs::ExFat(fs) => fs.open_paged(&rel).ok().map(StreamReader::ExFat),
        MountedFs::Ext4(fs) => fs.open_paged(&rel).ok().map(StreamReader::Ext4),
    }
}

/// Create a streaming writer for a known-size boot-disk file.
pub fn create_writer(path: &str, size: u64) -> Option<StreamWriter> {
    if !crate::platform::permissions::guard_write(path) {
        println!("[boot_disk] create_writer {} denied by app permissions", path);
        return None;
    }
    if !check_write(path) {
        return None;
    }
    let (fs, rel) = fs_for(path)?;
    let result = match fs {
        MountedFs::Fat32(fs) => fs.create_stream_writer(&rel, size).map(StreamWriter::Fat),
        MountedFs::ExFat(fs) => fs.create_stream_writer(&rel, size).map(StreamWriter::ExFat),
        MountedFs::Ext4(fs) => fs.create_stream_writer(&rel, size).map(StreamWriter::Ext4),
    };
    match result {
        Ok(w) => Some(w),
        Err(e) => {
            println!("[boot_disk] create_writer {} ({} bytes) failed: {:?}", path, size, e);
            None
        }
    }
}

/// Stream-copy `src` to `dst` on the boot disk in 64 KiB chunks
/// (Stage 76). Returns bytes copied. The destination is replaced
/// atomically-ish (new chain + entry swap) by the writer.
pub fn copy_file_streaming(src: &str, dst: &str) -> Option<u64> {
    let mut reader = open_reader(src)?;
    let size = reader.size();
    let mut writer = create_writer(dst, size)?;
    let mut buf = alloc::vec![0u8; 64 * 1024];
    let mut done: u64 = 0;
    for _ in 0..size.div_ceil(64 * 1024) {
        let want = (size - done).min(64 * 1024) as usize;
        if reader.read_exact(&mut buf[..want]).is_err() {
            writer.abort();
            return None;
        }
        if writer.write_chunk(&buf[..want]).is_err() {
            writer.abort();
            return None;
        }
        done = done.saturating_add(want as u64);
    }
    match writer.finish() {
        Ok(()) => Some(done),
        Err(e) => {
            println!("[boot_disk] copy {} -> {} finish failed: {:?}", src, dst, e);
            None
        }
    }
}

/// MBR partitions of a disk as (first_lba, sector_count).
/// GPT protective MBR (type 0xEE) returns empty — GPT is handled
/// by `gpt_partitions`. Extended partitions are not walked
/// (Linux NVMe installs are GPT or plain MBR primaries).
fn mbr_partitions(
    disk: &Arc<crate::storage::boot_disk::BootDisk>,
) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut mbr = [0u8; 512];
    if disk.read_blocks(0, 1, &mut mbr).is_err()
        || mbr[510] != 0x55
        || mbr[511] != 0xAA
    {
        return out;
    }
    let disk_sectors = disk.block_count();
    for i in 0..4usize {
        let base = 446usize.saturating_add(i.saturating_mul(16));
        let e = &mbr[base..base + 16];
        let ptype = e[4];
        if ptype == 0 || ptype == 0xEE {
            continue;
        }
        let first = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as u64;
        let count = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as u64;
        if first > 0 && count > 0
            && first.checked_add(count)
                .map_or(false, |end| end <= disk_sectors)
        {
            out.push((first, count));
        }
    }
    out
}

/// True when the volume at `start_lba` carries an ext2/3/4
/// superblock magic (offset 1024 + 56).
fn probe_ext4(
    disk: &Arc<crate::storage::boot_disk::BootDisk>,
    start_lba: u64,
) -> bool {
    let mut sector = [0u8; 512];
    // Superblock starts at byte 1024 = sector start+2; magic at +56.
    let Some(sb_lba) = start_lba.checked_add(2) else {
        return false;
    };
    disk.read_blocks(sb_lba, 1, &mut sector).is_ok()
        && sector[56] == 0x53
        && sector[57] == 0xEF
}

/// Scan every registered block device for an ext4 partition and
/// mount the first one found at /linux. Boot partitions (root,
/// /data) are skipped. Non-boot devices are scanned first — the
/// Pi 5 case is SD boot (device 0) + NVMe (device 1); x86 QEMU
/// tests attach the ext4 image as the second drive. GPT and MBR
/// partition tables and whole-device filesystems are recognised.
/// Returns true when /linux is mounted.
pub fn mount_second_drive() -> bool {
    if linux_mounted() {
        return true;
    }
    let count = crate::storage::device_count();
    if count == 0 {
        return false;
    }
    let boot_parts = BOOT_PARTITIONS.lock().clone();
    let mut order: Vec<usize> = (1..count).collect();
    order.push(0);
    for idx in order {
        let disk = crate::storage::boot_disk::device_disk(idx);
        let name = crate::storage::device_name(idx)
            .unwrap_or_else(|| alloc::string::String::from("disk"));
        // Candidate volumes: GPT partitions, else MBR, else whole.
        let mut candidates: Vec<(u64, u64, alloc::string::String)> = Vec::new();
        let gpt = gpt_partitions(&disk);
        if !gpt.is_empty() {
            for (n, (first, sectors, _esp)) in gpt.iter().enumerate() {
                candidates.push((
                    *first,
                    *sectors,
                    alloc::format!("device {} ({}) GPT partition {}", idx, name, n.saturating_add(1)),
                ));
            }
        } else {
            let mbr = mbr_partitions(&disk);
            if !mbr.is_empty() {
                for (n, (first, sectors)) in mbr.iter().enumerate() {
                    candidates.push((
                        *first,
                        *sectors,
                        alloc::format!("device {} ({}) MBR partition {}", idx, name, n.saturating_add(1)),
                    ));
                }
            } else {
                candidates.push((
                    0,
                    disk.block_count(),
                    alloc::format!("device {} ({}) whole disk", idx, name),
                ));
            }
        }
        for (first, sectors, origin) in candidates {
            if boot_parts.contains(&(idx, first)) {
                continue;
            }
            if sectors < 4096 {
                continue; // too small to be a Linux root/data fs
            }
            if !probe_ext4(&disk, first) {
                continue;
            }
            println!("[boot_disk] ext4 candidate: {}", origin);
            let wrapped = Box::new(OffsetDiskWrapper {
                disk: disk.clone(),
                start_lba: first,
                sector_count: sectors,
            }) as Box<dyn BlockDevice>;
            match Ext4Fs::new(wrapped, origin) {
                Ok(fs) => {
                    let fs = Arc::new(fs);
                    let fs_dyn: Arc<dyn crate::fs::FileSystem> = fs.clone();
                    let _ = crate::fs::mount("/linux", fs_dyn);
                    *LINUX_FS.lock() = Some(MountedFs::Ext4(fs));
                    println!("[boot_disk] ext4 mounted at /linux");
                    return true;
                }
                Err(e) => {
                    println!("[boot_disk] ext4 mount failed: {:?}", e);
                }
            }
        }
    }
    println!("[boot_disk] no ext4 second drive found");
    false
}
