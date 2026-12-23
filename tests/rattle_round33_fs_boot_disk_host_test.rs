//! Host regression tests, Rattle round 33 fs-boot-disk slice.
//!
//! Bugs verified pre-fix against the current LenaOS source
//! (this file run before the fix, overflow-checks on), fixed
//! in kernel/src/common/fs/boot_disk.rs and mirrored in
//! LenaOS-Rattle components/fs-boot-disk:
//!  - write policy: FAT 8.3 truncation aliases bypassed it
//!    (/users.txtx, /settingsx.cfg, /knowledgx/x delete or
//!    write through the driver's to_short_name lookup);
//!    /linux root-level files (initrd/vmlinuz) and
//!    /linux/opt, /linux/srv were user-writable.
//!  - caller guard: out-of-order guard drops leaked the
//!    override (single global atomic, restore-by-value).
//!  - OffsetDiskWrapper: start_lba + start unchecked (wrap
//!    to low LBA), bounds against partition count only,
//!    buffer length not validated against count.
//!  - GPT: no protective-MBR signature, entries_lba < 2
//!    accepted, partition first=0/last=u64::MAX overflowed
//!    sector_count, partitions beyond the disk accepted,
//!    /data could be a partition overlapping the ESP.
//!  - MBR: partition extending beyond the disk accepted
//!    (second-drive ext4 candidate with a huge wrapper).
//!  - mount_boot_disk re-run: BOOT_PARTITIONS accumulated
//!    (stale root_volume_start), DATA_FS stayed mounted
//!    from the previous disk.
//! The full differential lives in LenaOS-Rattle
//! components/fs-boot-disk/tests/differential.rs; this host
//! test pins the LenaOS side directly with scripted
//! FAT32/exFAT/ext4/storage/session/permission edges.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round33_fs_boot_disk_host_test.rs \
//!     -o /tmp/r33fsbd && /tmp/r33fsbd
//! Boundary method (Jeff): limit-1/limit/limit+1, seeded
//! random in range, storage-type boundaries, halfway points.
extern crate alloc;
extern crate self as lazy_static;
extern crate self as spin;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}
#[macro_export]
macro_rules! lazy_static {
    ($($(#[$attr:meta])* static ref $name:ident: $ty:ty = $init:expr;)*) => {
        $($(#[$attr])* static $name: $crate::Lazy<$ty> =
            $crate::Lazy::new(|| $init);)*
    };
}
pub struct Lazy<T> {
    cell: std::sync::OnceLock<T>,
    init: fn() -> T,
}
impl<T> Lazy<T> {
    pub const fn new(init: fn() -> T) -> Self {
        Self { cell: std::sync::OnceLock::new(), init }
    }
}
impl<T> std::ops::Deref for Lazy<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.cell.get_or_init(self.init)
    }
}
/// spin::Mutex stand-in.
pub struct Mutex<T>(std::sync::Mutex<T>);
impl<T> Mutex<T> {
    pub const fn new(v: T) -> Self {
        Self(std::sync::Mutex::new(v))
    }
    pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
        self.0.lock().unwrap()
    }
}

pub mod storage {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum StorageError {
        InvalidArgument,
        IoError,
    }
    pub trait BlockDevice: Send + Sync {
        fn name(&self) -> &str;
        fn block_size(&self) -> usize;
        fn block_count(&self) -> u64;
        fn read_blocks(&self, start: u64, count: usize, buf: &mut [u8])
            -> Result<(), StorageError>;
        fn write_blocks(&self, start: u64, count: usize, buf: &[u8])
            -> Result<(), StorageError>;
        fn flush(&self) -> Result<(), StorageError>;
    }
    pub mod boot_disk {
        use super::{BlockDevice, StorageError};
        use std::sync::{Arc, Mutex};
        pub struct BootDisk {
            name: String,
            sectors: Mutex<Vec<u8>>,
        }
        impl BootDisk {
            pub fn new(name: &str, sector_count: usize) -> Self {
                Self {
                    name: name.to_string(),
                    sectors: Mutex::new(vec![0u8; sector_count * 512]),
                }
            }
            pub fn poke(&self, offset: usize, data: &[u8]) {
                let mut s = self.sectors.lock().unwrap();
                s[offset..offset + data.len()].copy_from_slice(data);
            }
        }
        impl BlockDevice for BootDisk {
            fn name(&self) -> &str {
                &self.name
            }
            fn block_size(&self) -> usize {
                512
            }
            fn block_count(&self) -> u64 {
                (self.sectors.lock().unwrap().len() / 512) as u64
            }
            fn read_blocks(&self, start: u64, count: usize, buf: &mut [u8])
                -> Result<(), StorageError> {
                let s = self.sectors.lock().unwrap();
                let off = (start as usize).checked_mul(512)
                    .ok_or(StorageError::IoError)?;
                let len = count.checked_mul(512)
                    .ok_or(StorageError::IoError)?;
                if off.checked_add(len).map_or(true, |e| e > s.len())
                    || buf.len() < len
                {
                    return Err(StorageError::IoError);
                }
                buf[..len].copy_from_slice(&s[off..off + len]);
                Ok(())
            }
            fn write_blocks(&self, start: u64, count: usize, buf: &[u8])
                -> Result<(), StorageError> {
                let mut s = self.sectors.lock().unwrap();
                let off = (start as usize).checked_mul(512)
                    .ok_or(StorageError::IoError)?;
                let len = count.checked_mul(512)
                    .ok_or(StorageError::IoError)?;
                if off.checked_add(len).map_or(true, |e| e > s.len())
                    || buf.len() < len
                {
                    return Err(StorageError::IoError);
                }
                s[off..off + len].copy_from_slice(&buf[..len]);
                Ok(())
            }
            fn flush(&self) -> Result<(), StorageError> {
                Ok(())
            }
        }
        static DEVICES: Mutex<Vec<Arc<BootDisk>>> = Mutex::new(Vec::new());
        pub fn get_boot_disk() -> Option<Arc<BootDisk>> {
            DEVICES.lock().unwrap().first().cloned()
        }
        pub fn device_disk(idx: usize) -> Arc<BootDisk> {
            DEVICES.lock().unwrap()[idx].clone()
        }
        pub fn set_devices(v: Vec<Arc<BootDisk>>) {
            *DEVICES.lock().unwrap() = v;
        }
        pub fn device_count() -> usize {
            DEVICES.lock().unwrap().len()
        }
        pub fn device_name(idx: usize) -> Option<String> {
            DEVICES.lock().unwrap().get(idx).map(|d| d.name.clone())
        }
    }
    pub fn device_count() -> usize {
        boot_disk::device_count()
    }
    pub fn device_name(idx: usize) -> Option<String> {
        boot_disk::device_name(idx)
    }
}

pub mod fs {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Mutex};
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FsError {
        NotFound,
        AlreadyExists,
        NotDirectory,
        IsDirectory,
        InvalidArgument,
        IoError,
        NotImplemented,
    }
    pub trait FileSystem: Send + Sync {
        fn name(&self) -> &str;
    }
    static MOUNTS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
    pub fn mount(path: &str, fs: Arc<dyn FileSystem>) -> Result<(), FsError> {
        MOUNTS.lock().unwrap()
            .push((path.to_string(), fs.name().to_string()));
        Ok(())
    }
    pub fn mounts() -> Vec<(String, String)> {
        MOUNTS.lock().unwrap().clone()
    }
    pub fn reset_mounts() {
        MOUNTS.lock().unwrap().clear();
    }

    pub type FileMap = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;
    pub type DirSet = Arc<Mutex<BTreeSet<String>>>;

    pub fn list_names(files: &FileMap, dirs: &DirSet, path: &str)
        -> Result<Vec<String>, FsError> {
        let prefix = if path.is_empty() || path == "/" {
            "/".to_string()
        } else {
            format!("{}/", path.trim_end_matches('/'))
        };
        let file_keys: Vec<String> =
            files.lock().unwrap().keys().cloned().collect();
        let dir_keys: Vec<String> =
            dirs.lock().unwrap().iter().cloned().collect();
        if prefix != "/"
            && !dir_keys.iter().any(|d| d == path.trim_end_matches('/'))
            && !file_keys.iter().any(|k| k.starts_with(&prefix))
        {
            return Err(FsError::NotDirectory);
        }
        let mut names = BTreeSet::new();
        for k in file_keys.iter().chain(dir_keys.iter()) {
            if let Some(rest) = k.strip_prefix(&prefix) {
                if let Some(first) = rest.split('/').next() {
                    if !first.is_empty() {
                        names.insert(first.to_string());
                    }
                }
            }
        }
        Ok(names.into_iter().collect())
    }

    macro_rules! paged {
        ($name:ident) => {
            pub struct $name {
                data: Vec<u8>,
                cursor: u64,
            }
            impl $name {
                pub fn new(data: Vec<u8>) -> Self {
                    Self { data, cursor: 0 }
                }
                pub fn size(&self) -> u64 {
                    self.data.len() as u64
                }
                pub fn seek(&mut self, offset: u64) {
                    self.cursor = offset;
                }
                pub fn read(&mut self, buf: &mut [u8])
                    -> Result<usize, FsError> {
                    let start = (self.cursor as usize).min(self.data.len());
                    let n = buf.len().min(self.data.len() - start);
                    buf[..n].copy_from_slice(&self.data[start..start + n]);
                    self.cursor = self.cursor.saturating_add(n as u64);
                    Ok(n)
                }
                pub fn read_exact(&mut self, buf: &mut [u8])
                    -> Result<(), FsError> {
                    if self.read(buf)? == buf.len() {
                        Ok(())
                    } else {
                        Err(FsError::IoError)
                    }
                }
            }
        };
    }
    macro_rules! stream_writer {
        ($name:ident) => {
            pub struct $name {
                files: super::FileMap,
                path: String,
                buf: Vec<u8>,
                expected: u64,
            }
            impl $name {
                pub fn new(files: super::FileMap, path: String, size: u64)
                    -> Self {
                    Self { files, path, buf: Vec::new(), expected: size }
                }
                pub fn write_chunk(&mut self, data: &[u8])
                    -> Result<(), FsError> {
                    self.buf.extend_from_slice(data);
                    Ok(())
                }
                pub fn finish(self) -> Result<(), FsError> {
                    if self.buf.len() as u64 != self.expected {
                        return Err(FsError::IoError);
                    }
                    self.files.lock().unwrap().insert(self.path, self.buf);
                    Ok(())
                }
                pub fn abort(self) {}
            }
        };
    }
    macro_rules! fake_fs {
        ($modname:ident, $fs:ident, $paged:ident, $writer:ident, $label:expr) => {
            pub mod $modname {
                use super::{DirSet, FileMap, FsError};
                use std::collections::{BTreeMap, BTreeSet};
                use std::sync::{Arc, Mutex};
                paged!($paged);
                stream_writer!($writer);
                pub struct $fs {
                    files: FileMap,
                    dirs: DirSet,
                    origin: String,
                }
                impl $fs {
                    pub fn from_parts(origin: String) -> Self {
                        Self {
                            files: Arc::new(Mutex::new(BTreeMap::new())),
                            dirs: Arc::new(Mutex::new(BTreeSet::new())),
                            origin,
                        }
                    }
                    pub fn read_file(&self, path: &str)
                        -> Result<Vec<u8>, FsError> {
                        self.files.lock().unwrap().get(path)
                            .cloned().ok_or(FsError::NotFound)
                    }
                    pub fn write_file(&self, path: &str, data: &[u8])
                        -> Result<(), FsError> {
                        self.files.lock().unwrap()
                            .insert(path.to_string(), data.to_vec());
                        Ok(())
                    }
                    pub fn delete_file(&self, path: &str)
                        -> Result<(), FsError> {
                        self.files.lock().unwrap().remove(path)
                            .map(|_| ()).ok_or(FsError::NotFound)
                    }
                    pub fn rename_file(&self, src: &str, dst: &str)
                        -> Result<(), FsError> {
                        let mut files = self.files.lock().unwrap();
                        let data = files.remove(src)
                            .ok_or(FsError::NotFound)?;
                        files.insert(dst.to_string(), data);
                        Ok(())
                    }
                    pub fn create_dir(&self, path: &str)
                        -> Result<(), FsError> {
                        self.dirs.lock().unwrap()
                            .insert(path.trim_end_matches('/').to_string());
                        Ok(())
                    }
                    pub fn copy_file(&self, src: &str, dst: &str)
                        -> Result<(), FsError> {
                        let data = self.read_file(src)?;
                        self.write_file(dst, &data)
                    }
                    pub fn list_dir(&self, path: &str)
                        -> Result<Vec<String>, FsError> {
                        super::list_names(&self.files, &self.dirs, path)
                    }
                    pub fn open_paged(&self, path: &str)
                        -> Result<$paged, FsError> {
                        Ok($paged::new(self.read_file(path)?))
                    }
                    pub fn create_stream_writer(&self, path: &str, size: u64)
                        -> Result<$writer, FsError> {
                        Ok($writer::new(
                            self.files.clone(), path.to_string(), size))
                    }
                    pub fn label(&self) -> &str {
                        $label
                    }
                    pub fn origin(&self) -> &str {
                        &self.origin
                    }
                    pub fn total_bytes(&self) -> u64 {
                        64 * 1024 * 1024
                    }
                    pub fn free_bytes(&self) -> u64 {
                        32 * 1024 * 1024
                    }
                    pub fn write_enabled(&self) -> bool {
                        true
                    }
                    pub fn ro_reason(&self) -> &str {
                        ""
                    }
                    pub fn sync(&self) -> Result<(), FsError> {
                        Ok(())
                    }
                }
                impl super::FileSystem for $fs {
                    fn name(&self) -> &str {
                        $label
                    }
                }
            }
        };
    }
    fake_fs!(fat32, Fat32Fs, PagedFile, StreamWriter, "FAT32");
    fake_fs!(exfat, ExFatFs, ExFatPagedFile, ExFatStreamWriter, "exFAT");
    fake_fs!(ext4, Ext4Fs, Ext4PagedFile, Ext4StreamWriter, "ext4");

    impl fat32::Fat32Fs {
        pub fn new(_dev: Box<dyn super::storage::BlockDevice>)
            -> Result<Self, FsError> {
            Ok(Self::from_parts(String::new()))
        }
        pub fn name_error(name: &str) -> Option<String> {
            let (stem, ext) = match name.split_once('.') {
                Some((s, e)) => (s, e),
                None => (name, ""),
            };
            if stem.len() > 8 || ext.len() > 3 {
                Some("name too long".to_string())
            } else {
                None
            }
        }
    }
    impl exfat::ExFatFs {
        pub fn new(_dev: Box<dyn super::storage::BlockDevice>)
            -> Result<Self, FsError> {
            Ok(Self::from_parts(String::new()))
        }
    }
    impl ext4::Ext4Fs {
        pub fn new(_dev: Box<dyn super::storage::BlockDevice>, origin: String)
            -> Result<Self, FsError> {
            Ok(Self::from_parts(origin))
        }
    }
}

pub mod users {
    use std::sync::Mutex;
    static NORMAL: Mutex<bool> = Mutex::new(false);
    pub fn session_is_normal_user() -> bool {
        *NORMAL.lock().unwrap()
    }
    pub fn set_normal_user(v: bool) {
        *NORMAL.lock().unwrap() = v;
    }
}

pub mod platform {
    pub mod permissions {
        use std::sync::Mutex;
        static GUARD_WRITE: Mutex<bool> = Mutex::new(true);
        static GUARD_DELETE: Mutex<bool> = Mutex::new(true);
        pub fn guard_write(_path: &str) -> bool {
            *GUARD_WRITE.lock().unwrap()
        }
        pub fn guard_delete(_path: &str) -> bool {
            *GUARD_DELETE.lock().unwrap()
        }
        pub fn reset() {
            *GUARD_WRITE.lock().unwrap() = true;
            *GUARD_DELETE.lock().unwrap() = true;
        }
    }
}

#[path = "../kernel/src/common/fs/boot_disk.rs"]
pub mod boot_disk;
use boot_disk::*;
use std::sync::Arc;
use storage::boot_disk::BootDisk;
use storage::BlockDevice;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($n:expr, $c:expr) => {
        if $c {
            unsafe { PASS += 1 }
        } else {
            unsafe { FAIL += 1 }
            std::println!("FAIL {}", $n);
        }
    };
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

const ESP_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];
const DATA_GUID: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
    0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];

/// GPT disk, 1000 sectors: ESP 10..=109, data 200..=299
/// (exFAT signature at 200).
fn gpt_disk() -> Arc<BootDisk> {
    let disk = BootDisk::new("gptdisk", 1000);
    disk.poke(446 + 4, &[0xEE]);
    disk.poke(510, &[0x55, 0xAA]);
    disk.poke(512, b"EFI PART");
    disk.poke(512 + 72, &2u64.to_le_bytes());
    disk.poke(512 + 80, &2u32.to_le_bytes());
    disk.poke(512 + 84, &128u32.to_le_bytes());
    disk.poke(1024, &ESP_GUID);
    disk.poke(1024 + 32, &10u64.to_le_bytes());
    disk.poke(1024 + 40, &109u64.to_le_bytes());
    disk.poke(1024 + 128, &DATA_GUID);
    disk.poke(1024 + 128 + 32, &200u64.to_le_bytes());
    disk.poke(1024 + 128 + 40, &299u64.to_le_bytes());
    disk.poke(200 * 512 + 3, b"EXFAT   ");
    Arc::new(disk)
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));

    // ---- write policy: 8.3 truncation aliases ----
    // FAT lookup truncates stem to 8 / ext to 3, so these all
    // name the protected entry on a FAT32 root.
    check!("alias ext+1 users", is_system_path("/users.txtx"));
    check!("alias ext+space users", is_system_path("/users.txt "));
    check!("alias stem+1 settings", is_system_path("/settingsx.cfg"));
    check!("alias stem+1 storekey", is_system_path("/storekeyx.txt"));
    check!("alias kernel elf", is_system_path("/kernel.elfx"));
    check!("alias vault img", is_system_path("/vault.imgx"));
    check!("alias knowledge dir", is_system_path("/knowledgx/evil.txt"));
    check!("alias knowledge file", is_system_path("/knowledg.lkbx"));
    check!("alias user blocked", !write_allowed_for(
        WriteCaller::User, "/users.txtx"));
    // Non-alias neighbours stay writable.
    check!("near names allowed", !is_system_path("/users2.txt")
        && !is_system_path("/hello.html")
        && !is_system_path("/settings2.txt")
        && !is_system_path("/home/settingsx.cfg"));
    // /linux root-level files and opt/srv are system.
    check!("linux root files system", is_system_path("/linux/vmlinuz")
        && is_system_path("/linux/initrd.img")
        && is_system_path("/linux/anything.txt"));
    check!("linux opt/srv system", is_system_path("/linux/opt/x")
        && is_system_path("/linux/srv/x")
        && is_system_path("/linux/lost+found/x"));
    check!("linux home allowed",
        !is_system_path("/linux/home/jeff/x.txt"));
    // System fonts read-only, per-user ~/Fonts writable.
    check!("system fonts readonly, user fonts writable",
        is_system_path("/fonts/cjk.ttf")
        && is_system_path("/FONTS")
        && !write_allowed_for(WriteCaller::User, "/fonts/evil.ttf")
        && !is_system_path("/home/jeff/Fonts/mine.ttf")
        && write_allowed_for(WriteCaller::User, "/home/jeff/Fonts/mine.ttf"));
    // Seeded random: alias suffixes of protected names are
    // always system; random user names under /home never are.
    let mut rng = Rng(0x33BD_2026);
    let mut alias_ok = true;
    for _ in 0..64 {
        let extra = 1 + (rng.next() % 5) as usize;
        let suffix: String = (0..extra)
            .map(|_| (b'a' + (rng.next() % 26) as u8) as char)
            .collect();
        if !is_system_path(&format!("/users.txt{}", suffix)) {
            alias_ok = false;
        }
        let name: String = (0..6)
            .map(|_| (b'a' + (rng.next() % 26) as u8) as char)
            .collect();
        if is_system_path(&format!("/home/{}.txt", name)) {
            alias_ok = false;
        }
    }
    check!("seeded alias/home random", alias_ok);

    // ---- caller guard out-of-order drop ----
    users::set_normal_user(true);
    let g1 = as_caller(WriteCaller::App);
    let g2 = as_caller(WriteCaller::System);
    check!("nested caller", effective_caller() == WriteCaller::System);
    drop(g1);
    check!("out-of-order drop keeps inner",
        effective_caller() == WriteCaller::System);
    drop(g2);
    check!("out-of-order drop no leak",
        effective_caller() == WriteCaller::User);
    users::set_normal_user(false);

    // ---- OffsetDiskWrapper bounds ----
    let raw = Arc::new(BootDisk::new("raw", 100));
    let mut sector = [0u8; 512];
    let wrap = |start_lba: u64, sector_count: u64| OffsetDiskWrapper {
        disk: raw.clone(),
        start_lba,
        sector_count,
    };
    check!("wrapper in bounds",
        wrap(10, 5).read_blocks(4, 1, &mut sector).is_ok());
    check!("wrapper past partition",
        wrap(10, 5).read_blocks(5, 1, &mut sector).is_err());
    // Partition count lies beyond the disk: end must still be
    // bounded by the real disk (100 sectors).
    check!("wrapper past disk via count",
        wrap(90, 1000).read_blocks(20, 1, &mut sector).is_err());
    check!("wrapper at disk edge ok",
        wrap(90, 1000).read_blocks(9, 1, &mut sector).is_ok());
    check!("wrapper short buf",
        wrap(0, 10).read_blocks(0, 2, &mut sector).is_err());
    check!("wrapper short write buf",
        wrap(0, 10).write_blocks(0, 2, &sector).is_err());
    check!("wrapper zero count",
        wrap(0, 10).read_blocks(10, 0, &mut []).is_ok());
    // start_lba near u64::MAX: checked, no wrap to low LBA.
    for start_lba in [u64::MAX, u64::MAX - 1, u64::MAX / 2, 1 << 63] {
        let w = wrap(start_lba, 10);
        let r = std::panic::catch_unwind(
            std::panic::AssertUnwindSafe(|| {
                let mut s = [0u8; 512];
                w.read_blocks(1, 1, &mut s).is_err()
                    && w.write_blocks(1, 1, &s).is_err()
            }));
        check!("wrapper huge start_lba refused",
            matches!(r, Ok(true)));
    }
    // Seeded random wrapper probes never panic and never read
    // outside partition/disk.
    let mut wrap_ok = true;
    for _ in 0..128 {
        let start_lba = rng.next() % 200;
        let sector_count = rng.next() % 200;
        let start = rng.next() % 200;
        let count = (rng.next() % 4) as usize;
        let w = wrap(start_lba, sector_count);
        let mut buf = vec![0u8; count * 512];
        let ok = w.read_blocks(start, count, &mut buf).is_ok();
        let expect = start + count as u64 <= sector_count
            && start_lba + start + count as u64 <= 100;
        if ok != expect {
            wrap_ok = false;
        }
    }
    check!("seeded wrapper random", wrap_ok);

    // ---- GPT crafted partitions ----
    // first=0, last=u64::MAX overflowed sector_count pre-fix.
    let disk = BootDisk::new("crafted", 1000);
    disk.poke(446 + 4, &[0xEE]);
    disk.poke(510, &[0x55, 0xAA]);
    disk.poke(512, b"EFI PART");
    disk.poke(512 + 72, &2u64.to_le_bytes());
    disk.poke(512 + 80, &1u32.to_le_bytes());
    disk.poke(512 + 84, &128u32.to_le_bytes());
    disk.poke(1024, &ESP_GUID);
    disk.poke(1024 + 32, &0u64.to_le_bytes());
    disk.poke(1024 + 40, &u64::MAX.to_le_bytes());
    storage::boot_disk::set_devices(vec![Arc::new(disk)]);
    fs::reset_mounts();
    platform::permissions::reset();
    let r = std::panic::catch_unwind(mount_boot_disk);
    check!("gpt huge partition no panic", r.is_ok());
    check!("gpt huge partition not root",
        root_volume_start() == Some(0) && !data_mounted());

    // Partition beyond the disk is not mounted as /data.
    let disk = BootDisk::new("beyond", 1000);
    disk.poke(446 + 4, &[0xEE]);
    disk.poke(510, &[0x55, 0xAA]);
    disk.poke(512, b"EFI PART");
    disk.poke(512 + 72, &2u64.to_le_bytes());
    disk.poke(512 + 80, &2u32.to_le_bytes());
    disk.poke(512 + 84, &128u32.to_le_bytes());
    disk.poke(1024, &ESP_GUID);
    disk.poke(1024 + 32, &10u64.to_le_bytes());
    disk.poke(1024 + 40, &109u64.to_le_bytes());
    disk.poke(1024 + 128, &DATA_GUID);
    disk.poke(1024 + 128 + 32, &900u64.to_le_bytes());
    disk.poke(1024 + 128 + 40, &5000u64.to_le_bytes());
    storage::boot_disk::set_devices(vec![Arc::new(disk)]);
    fs::reset_mounts();
    check!("gpt beyond-disk data refused",
        mount_boot_disk() && !data_mounted()
            && root_volume_start() == Some(10));

    // /data must not overlap the ESP: overlapping candidate
    // at 100 (FAT32) skipped for the legit exFAT at 300.
    let disk = BootDisk::new("overlap", 1000);
    disk.poke(446 + 4, &[0xEE]);
    disk.poke(510, &[0x55, 0xAA]);
    disk.poke(512, b"EFI PART");
    disk.poke(512 + 72, &2u64.to_le_bytes());
    disk.poke(512 + 80, &3u32.to_le_bytes());
    disk.poke(512 + 84, &128u32.to_le_bytes());
    disk.poke(1024, &ESP_GUID);
    disk.poke(1024 + 32, &10u64.to_le_bytes());
    disk.poke(1024 + 40, &209u64.to_le_bytes());
    disk.poke(1024 + 128, &DATA_GUID);
    disk.poke(1024 + 128 + 32, &100u64.to_le_bytes());
    disk.poke(1024 + 128 + 40, &299u64.to_le_bytes());
    disk.poke(1024 + 256, &DATA_GUID);
    disk.poke(1024 + 256 + 32, &300u64.to_le_bytes());
    disk.poke(1024 + 256 + 40, &399u64.to_le_bytes());
    disk.poke(300 * 512 + 3, b"EXFAT   ");
    storage::boot_disk::set_devices(vec![Arc::new(disk)]);
    fs::reset_mounts();
    check!("gpt overlapping data skipped", mount_boot_disk()
        && data_mounted()
        && fs::mounts() == vec![
            ("/".to_string(), "FAT32".to_string()),
            ("/data".to_string(), "exFAT".to_string()),
        ]);

    // ---- remount state replaces, never accumulates ----
    storage::boot_disk::set_devices(vec![gpt_disk()]);
    fs::reset_mounts();
    check!("gpt remount root start current",
        mount_boot_disk() && data_mounted()
            && root_volume_start() == Some(10));
    let superfloppy = Arc::new(BootDisk::new("superfloppy", 1000));
    storage::boot_disk::set_devices(vec![superfloppy]);
    fs::reset_mounts();
    check!("superfloppy remount clears data",
        mount_boot_disk() && !data_mounted()
            && root_volume_start() == Some(0));
    check!("write/read after remount",
        write_file("/HELLO.TXT", b"hello")
            && read_file("/HELLO.TXT") == Some(b"hello".to_vec()));
    check!("same-path rename ok",
        rename_file("/HELLO.TXT", "/hello.txt").is_ok()
            && read_file("/HELLO.TXT") == Some(b"hello".to_vec()));
    check!("same-path copy ok",
        copy_file("/HELLO.TXT", "/HELLO.TXT").is_ok());
    check!("same-path missing rename err",
        rename_file("/NOPE.TXT", "/NOPE.TXT").is_err());

    // ---- second drive: MBR partition beyond disk refused ----
    let linux = BootDisk::new("linuxdisk", 8192);
    linux.poke(510, &[0x55, 0xAA]);
    // MBR entry 0: type 0x83, first 100, count 1,000,000.
    linux.poke(446 + 4, &[0x83]);
    linux.poke(446 + 8, &100u32.to_le_bytes());
    linux.poke(446 + 12, &1_000_000u32.to_le_bytes());
    linux.poke(102 * 512 + 56, &[0x53, 0xEF]);
    storage::boot_disk::set_devices(vec![
        Arc::new(BootDisk::new("boot", 1000)),
        Arc::new(linux),
    ]);
    check!("mbr beyond-disk ext4 refused",
        !mount_second_drive() && !linux_mounted());
    // Legit whole-disk ext4 still mounts.
    let linux = BootDisk::new("linuxdisk", 8192);
    linux.poke(2 * 512 + 56, &[0x53, 0xEF]);
    storage::boot_disk::set_devices(vec![
        Arc::new(BootDisk::new("boot", 1000)),
        Arc::new(linux),
    ]);
    check!("whole-disk ext4 mounts",
        mount_second_drive() && linux_mounted());
    check!("linux home write",
        write_file("/linux/home/jeff/x.txt", b"x"));
    users::set_normal_user(true);
    check!("user blocked linux root file",
        !write_file("/linux/vmlinuz", b"x"));
    check!("user blocked alias delete",
        !delete_file("/users.txtx"));
    users::set_normal_user(false);

    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 {
        std::process::exit(1);
    }
}
