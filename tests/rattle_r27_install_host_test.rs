//! Host regression tests for the Rattle round 27
//! install proof merge-back.
//!
//! Real bug reproduced before fixing: `IndexedDisk`
//! (pub struct, pub fields) computed
//! `start_lba + start` unchecked, so a disk with
//! `start_lba` near u64::MAX and a start inside its
//! sector_count panicked on overflow (overflow-checks
//! on) / wrapped to a low LBA in release — a write
//! could land on the wrong sector. Saturating now:
//! the storage layer rejects the saturated LBA.
//! The same saturating/guarded-cast/counted-loop
//! hardening from the proof (GPT name loops, FAT32
//! tiny-partition guard + geometry, exFAT geometry
//! convergence + system-cluster/cluster-size guards,
//! up-case counted scan) is merged in
//! kernel/src/common/install/mod.rs (GUID line
//! preserved) and exercised here through install().
//!
//! The real kernel module is included with host stubs
//! for its edges (storage disks, boot-disk files,
//! FAT32/exFAT drivers, SHA-256), like
//! tests/rattle_round26_host_test.rs.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_r27_install_host_test.rs \
//!     -o /tmp/r27_install_test
//!   /tmp/r27_install_test
//!
//! Boundary method (Jeff): limit-1/limit/limit+1, ~3
//! seeded-random values in the good range, 2 above, 2
//! below, storage-type boundaries and halfway points.
//! Checks run under catch_unwind so one panic does
//! not hide the rest (pre-fix evidence run).

extern crate alloc;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}

pub mod crypto {
    pub mod sha256 {
        // Deterministic stub digest: install only
        // compares equality and prints hex.
        pub fn hash(data: &[u8]) -> [u8; 32] {
            let mut out = [0u8; 32];
            for round in 0..4u64 {
                let mut h: u64 =
                    0xcbf29ce484222325 ^ round.wrapping_mul(0x9E3779B97F4A7C15);
                for &b in data {
                    h ^= b as u64;
                    h = h.wrapping_mul(0x100000001b3);
                }
                out[round as usize * 8..round as usize * 8 + 8]
                    .copy_from_slice(&h.to_be_bytes());
            }
            out
        }
    }
}

pub mod storage {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum StorageError {
        InvalidArgument,
        Io,
        NotFound,
    }

    pub trait BlockDevice {
        fn name(&self) -> &str;
        fn block_size(&self) -> usize;
        fn block_count(&self) -> u64;
        fn read_blocks(
            &self,
            start: u64,
            count: usize,
            buf: &mut [u8],
        ) -> Result<(), StorageError>;
        fn write_blocks(
            &self,
            start: u64,
            count: usize,
            buf: &[u8],
        ) -> Result<(), StorageError>;
        fn flush(&self) -> Result<(), StorageError>;
    }

    static DISKS: Mutex<BTreeMap<usize, Vec<u8>>> =
        Mutex::new(BTreeMap::new());
    static WRITES: Mutex<Vec<(usize, u64, usize)>> =
        Mutex::new(Vec::new());
    static FLUSHES: Mutex<Vec<usize>> = Mutex::new(Vec::new());
    static PRINTS: Mutex<u64> = Mutex::new(0);

    pub fn device_block_count(idx: usize) -> Option<u64> {
        DISKS.lock().unwrap().get(&idx).map(|d| (d.len() / 512) as u64)
    }
    pub fn read(
        idx: usize,
        lba: u64,
        count: usize,
        buf: &mut [u8],
    ) -> Result<(), StorageError> {
        let disks = DISKS.lock().unwrap();
        let disk = disks.get(&idx).ok_or(StorageError::NotFound)?;
        let bytes = count
            .checked_mul(512)
            .ok_or(StorageError::InvalidArgument)?;
        let start = (lba as usize)
            .checked_mul(512)
            .ok_or(StorageError::InvalidArgument)?;
        let end = start
            .checked_add(bytes)
            .ok_or(StorageError::InvalidArgument)?;
        if end > disk.len() || buf.len() < bytes {
            return Err(StorageError::InvalidArgument);
        }
        buf[..bytes].copy_from_slice(&disk[start..end]);
        Ok(())
    }
    pub fn write(
        idx: usize,
        lba: u64,
        count: usize,
        buf: &[u8],
    ) -> Result<(), StorageError> {
        WRITES.lock().unwrap().push((idx, lba, count));
        let mut disks = DISKS.lock().unwrap();
        let disk = disks.get_mut(&idx).ok_or(StorageError::NotFound)?;
        let bytes = count
            .checked_mul(512)
            .ok_or(StorageError::InvalidArgument)?;
        let start = (lba as usize)
            .checked_mul(512)
            .ok_or(StorageError::InvalidArgument)?;
        let end = start
            .checked_add(bytes)
            .ok_or(StorageError::InvalidArgument)?;
        if end > disk.len() || buf.len() < bytes {
            return Err(StorageError::InvalidArgument);
        }
        disk[start..end].copy_from_slice(&buf[..bytes]);
        Ok(())
    }
    pub fn flush(idx: usize) -> Result<(), StorageError> {
        FLUSHES.lock().unwrap().push(idx);
        Ok(())
    }
    pub fn print_devices() {
        *PRINTS.lock().unwrap() += 1;
    }
    pub fn set_device(idx: usize, sectors: usize) {
        DISKS
            .lock()
            .unwrap()
            .insert(idx, vec![0u8; sectors.saturating_mul(512)]);
    }
    pub fn disk_bytes(idx: usize, start: usize, len: usize) -> Vec<u8> {
        DISKS
            .lock()
            .unwrap()
            .get(&idx)
            .and_then(|d| d.get(start..start.saturating_add(len)))
            .map(|s| s.to_vec())
            .unwrap_or_default()
    }
    pub fn writes() -> Vec<(usize, u64, usize)> {
        WRITES.lock().unwrap().clone()
    }
    pub fn flushes() -> Vec<usize> {
        FLUSHES.lock().unwrap().clone()
    }
    pub fn prints() -> u64 {
        *PRINTS.lock().unwrap()
    }
    pub fn reset() {
        DISKS.lock().unwrap().clear();
        WRITES.lock().unwrap().clear();
        FLUSHES.lock().unwrap().clear();
        *PRINTS.lock().unwrap() = 0;
    }
}

pub mod fs {
    pub mod boot_disk {
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        static FILES: Mutex<BTreeMap<String, Vec<u8>>> =
            Mutex::new(BTreeMap::new());
        static LISTING: Mutex<Option<Vec<String>>> = Mutex::new(None);
        pub fn read_file(path: &str) -> Option<Vec<u8>> {
            FILES.lock().unwrap().get(path).cloned()
        }
        pub fn list_dir(_path: &str) -> Option<Vec<String>> {
            LISTING.lock().unwrap().clone()
        }
        pub fn set_file(path: &str, data: Vec<u8>) {
            FILES.lock().unwrap().insert(path.to_string(), data);
        }
        pub fn set_listing(v: Option<Vec<String>>) {
            *LISTING.lock().unwrap() = v;
        }
        pub fn reset() {
            FILES.lock().unwrap().clear();
            set_listing(None);
        }
    }

    #[derive(Debug)]
    pub enum FsError {
        NotFound,
        Exists,
        Io,
    }

    pub mod fat32 {
        use super::FsError;
        use crate::storage::BlockDevice;
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        static FILES: Mutex<BTreeMap<String, Vec<u8>>> =
            Mutex::new(BTreeMap::new());
        static DIRS: Mutex<Vec<String>> = Mutex::new(Vec::new());
        static CORRUPT_READ: Mutex<bool> = Mutex::new(false);
        pub struct Fat32Fs;
        impl Fat32Fs {
            pub fn new(
                _dev: Box<dyn BlockDevice>,
            ) -> Result<Self, FsError> {
                Ok(Self)
            }
            pub fn create_dir(&self, path: &str) -> Result<(), FsError> {
                DIRS.lock().unwrap().push(path.to_string());
                Ok(())
            }
            pub fn write_file(
                &self,
                path: &str,
                data: &[u8],
            ) -> Result<(), FsError> {
                FILES
                    .lock()
                    .unwrap()
                    .insert(path.to_string(), data.to_vec());
                Ok(())
            }
            pub fn read_file(
                &self,
                path: &str,
            ) -> Result<Vec<u8>, FsError> {
                let mut data = FILES
                    .lock()
                    .unwrap()
                    .get(path)
                    .cloned()
                    .ok_or(FsError::NotFound)?;
                if *CORRUPT_READ.lock().unwrap() && !data.is_empty() {
                    data[0] ^= 0xFF;
                }
                Ok(data)
            }
        }
        pub fn files() -> BTreeMap<String, Vec<u8>> {
            FILES.lock().unwrap().clone()
        }
        pub fn dirs() -> Vec<String> {
            DIRS.lock().unwrap().clone()
        }
        pub fn set_corrupt_read(v: bool) {
            *CORRUPT_READ.lock().unwrap() = v;
        }
        pub fn reset() {
            FILES.lock().unwrap().clear();
            DIRS.lock().unwrap().clear();
            set_corrupt_read(false);
        }
    }

    pub mod exfat {
        use super::FsError;
        use crate::storage::BlockDevice;
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        static FILES: Mutex<BTreeMap<String, Vec<u8>>> =
            Mutex::new(BTreeMap::new());
        pub struct ExFatFs;
        impl ExFatFs {
            pub fn new(
                _dev: Box<dyn BlockDevice>,
            ) -> Result<Self, FsError> {
                Ok(Self)
            }
            pub fn write_file(
                &self,
                path: &str,
                data: &[u8],
            ) -> Result<(), FsError> {
                FILES
                    .lock()
                    .unwrap()
                    .insert(path.to_string(), data.to_vec());
                Ok(())
            }
            pub fn read_file(
                &self,
                path: &str,
            ) -> Result<Vec<u8>, FsError> {
                FILES
                    .lock()
                    .unwrap()
                    .get(path)
                    .cloned()
                    .ok_or(FsError::NotFound)
            }
        }
        pub fn files() -> BTreeMap<String, Vec<u8>> {
            FILES.lock().unwrap().clone()
        }
        pub fn reset() {
            FILES.lock().unwrap().clear();
        }
    }
}

#[path = "../kernel/src/common/install/mod.rs"]
pub mod install;

use install::{handle_command, install as do_install, IndexedDisk};
use std::panic::{catch_unwind, AssertUnwindSafe};
use storage::BlockDevice;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($n:expr, $c:expr) => {{
        let ok = catch_unwind(AssertUnwindSafe(|| $c))
            .unwrap_or(false);
        if ok {
            unsafe { PASS += 1 }
        } else {
            unsafe { FAIL += 1 }
            std::println!("FAIL {}", $n);
        }
    }};
}

fn reset_all() {
    storage::reset();
    fs::boot_disk::reset();
    fs::fat32::reset();
    fs::exfat::reset();
}
fn payload() {
    fs::boot_disk::set_file("/EFI/BOOT/BOOTX64.EFI", vec![0x4D, 0x5A, 1, 2, 3]);
    fs::boot_disk::set_file("/KERNEL.ELF", b"\x7fELF kernel bytes".to_vec());
    fs::boot_disk::set_file("/HELLO.HTM", b"<html>hi</html>".to_vec());
    fs::boot_disk::set_listing(Some(vec![
        "MODEL.GGUF".to_string(),
        "OTHER.TXT".to_string(),
        "SMALL.GGU".to_string(),
    ]));
}
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}
// Fixed-seed LCG (Jeff seeded-random method).
fn lcg(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state >> 33
}

fn main() {
    // Silence expected panics in the pre-fix run.
    std::panic::set_hook(Box::new(|_| {}));

    // --- IndexedDisk offset overflow (the bug) ---
    // Boundary: start_lba + start at MAX-1 / MAX / over.
    reset_all();
    storage::set_device(1, 131072);
    payload();
    check!("setup install ok", do_install(1, false).is_ok());
    for (name, start_lba, start) in [
        ("offset MAX-1 ok-err", u64::MAX - 11, 10u64),
        ("offset MAX err", u64::MAX - 10, 10),
        ("offset over MAX err not panic", u64::MAX - 5, 10),
        ("offset MAX start 1 err", u64::MAX, 1),
        ("offset halfway err", u64::MAX / 2, 10),
        ("offset MAX/2+halfway err", u64::MAX / 2 + u64::MAX / 4, 10),
    ] {
        let disk = IndexedDisk { idx: 1, start_lba, sector_count: 100 };
        let mut buf = [0u8; 512];
        check!(name, disk.read_blocks(start, 1, &mut buf).is_err());
        check!(
            name,
            disk.write_blocks(start, 1, &[0u8; 512]).is_err()
        );
    }
    // count type extremes: checked_add guard.
    let disk = IndexedDisk { idx: 1, start_lba: 2048, sector_count: 10 };
    let mut buf = [0u8; 512];
    let mut big = vec![0u8; 10 * 512];
    check!("count 9 ok", disk.read_blocks(0, 9, &mut big).is_ok());
    check!("count 10 boundary err buf", disk.read_blocks(0, 10, &mut buf).is_err());
    check!("count 11 over err", disk.read_blocks(0, 11, &mut buf).is_err());
    check!("count MAX err", disk.read_blocks(0, usize::MAX, &mut buf).is_err());
    check!("count MAX/2 err", disk.read_blocks(0, usize::MAX / 2, &mut buf).is_err());
    check!("start MAX err", disk.read_blocks(u64::MAX, 1, &mut buf).is_err());
    check!("start MAX/2 err", disk.read_blocks(u64::MAX / 2, 1, &mut buf).is_err());
    check!("indexed name/size/count",
        disk.name() == "indexed" && disk.block_size() == 512
            && disk.block_count() == 10);
    check!("indexed read at offset",
        disk.read_blocks(0, 1, &mut buf).is_ok()
            && &buf[71..82] == b"LENAOS     ");

    // --- GPT minimum disk boundary ---
    // write_gpt needs total >= 2048+33+32768 = 34849.
    for (sectors, ok) in [
        (34847usize, false),
        (34848, false),
        (34849, true),
        (34850, true),
        (1000, false),
        (20000, false),
    ] {
        reset_all();
        storage::set_device(1, sectors);
        payload();
        check!(
            "gpt min boundary",
            do_install(1, false).is_ok() == ok
        );
        if ok {
            let hdr = storage::disk_bytes(1, 512, 512);
            check!("gpt sig at min", &hdr[0..8] == b"EFI PART");
            let stored =
                u32::from_le_bytes(hdr[16..20].try_into().unwrap());
            let mut h0 = hdr.clone();
            h0[16..20].copy_from_slice(&[0; 4]);
            check!("gpt crc at min", crc32(&h0[..92]) == stored);
            // Name loops: UTF-16LE LENAOS in entry 0.
            let e = storage::disk_bytes(1, 1024, 512);
            check!("esp name utf16",
                e[56] == b'L' && e[58] == b'E' && e[66] == b'S'
                    && e[57] == 0 && e[67] == 0);
        } else {
            check!("too small wrote nothing",
                storage::writes().is_empty());
        }
    }

    // --- exFAT minimum boundary ---
    // usable = total-2081; esp = max(min(usable/2,2M),
    // 131072); need usable >= esp+32768, so at the
    // floor esp=131072: total >= 165921.
    for (sectors, ok) in [
        (165919usize, false),
        (165920, false),
        (165921, true),
        (165922, true),
    ] {
        reset_all();
        storage::set_device(2, sectors);
        payload();
        check!(
            "exfat min boundary",
            do_install(2, true).is_ok() == ok
        );
        if ok {
            let e = storage::disk_bytes(2, 1024, 1024);
            let data_first =
                u64::from_le_bytes(e[128 + 32..128 + 40].try_into().unwrap());
            let ex =
                storage::disk_bytes(2, data_first as usize * 512, 512);
            check!("exfat oem at min", &ex[3..11] == b"EXFAT   ");
            // Data partition name UTF-16LE LENAOS-DATA.
            check!("data name utf16",
                e[128 + 56] == b'L' && e[128 + 56 + 20] == b'A');
            check!("exfat readme",
                fs::exfat::files().contains_key("/README.TXT"));
        }
    }

    // --- FAT32 spc transition boundary ---
    // esp = total-2081; spc 1 while esp <= 250000.
    for (sectors, spc) in [(252081usize, 1u8), (252082, 2)] {
        reset_all();
        storage::set_device(1, sectors);
        payload();
        check!("spc boundary install", do_install(1, false).is_ok());
        let bs = storage::disk_bytes(1, 2048 * 512, 512);
        check!("spc value", bs[13] == spc && bs[510] == 0x55);
    }

    // --- Seeded random good sizes (3) + payload ---
    let mut seed = 0x27_1A_57_A11u64;
    for _ in 0..3 {
        let sectors = 40000 + (lcg(&mut seed) % 160000) as usize;
        reset_all();
        storage::set_device(1, sectors);
        payload();
        // Random-ish kernel payload, seeded.
        let klen = 1 + (lcg(&mut seed) % 5000) as usize;
        let kernel: Vec<u8> =
            (0..klen).map(|_| (lcg(&mut seed) & 0xFF) as u8).collect();
        fs::boot_disk::set_file("/KERNEL.ELF", kernel.clone());
        check!("random size install ok", do_install(1, false).is_ok());
        check!("random kernel copied",
            fs::fat32::files().get("/KERNEL.ELF") == Some(&kernel));
        let hdr = storage::disk_bytes(1, 512, 512);
        check!("random gpt sig", &hdr[0..8] == b"EFI PART");
        let backup =
            storage::disk_bytes(1, (sectors - 1) * 512, 512);
        check!("random backup gpt", &backup[0..8] == b"EFI PART");
    }
    // Seeded random exFAT sizes (3 good).
    for _ in 0..3 {
        let sectors = 170000 + (lcg(&mut seed) % 120000) as usize;
        reset_all();
        storage::set_device(3, sectors);
        payload();
        check!("random exfat install ok", do_install(3, true).is_ok());
        let manifest = String::from_utf8(
            fs::fat32::files()["/MANIFEST.TXT"].clone(),
        )
        .unwrap();
        check!("random manifest data line",
            manifest.contains("data partition: exFAT"));
        check!("random manifest models",
            manifest.contains("/MODEL.GGUF")
                && !manifest.contains("OTHER.TXT"));
    }

    // --- Command / idx type extremes ---
    reset_all();
    storage::set_device(1, 409600);
    payload();
    check!("device 0 refused", do_install(0, false).is_err());
    check!("idx MAX refused", do_install(usize::MAX, false).is_err());
    check!("idx MAX/2 refused",
        do_install(usize::MAX / 2, false).is_err());
    handle_command("18446744073709551615 confirm");
    handle_command("9223372036854775807 confirm");
    handle_command("18446744073709551616 confirm");
    handle_command("1 confirm exfat junk"); // pinned finding
    check!("fourth word ignored finding",
        fs::fat32::files().contains_key("/KERNEL.ELF"));
    check!("setup pending",
        fs::fat32::files()["/SETUP.TXT"] == b"state=pending\n");
    check!("flushed", storage::flushes() == vec![1]);

    // Corrupt read-back still fails.
    reset_all();
    storage::set_device(1, 131072);
    payload();
    fs::fat32::set_corrupt_read(true);
    check!("readback mismatch",
        do_install(1, false)
            .unwrap_err()
            .contains("SHA-256 mismatch"));

    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 {
        std::process::exit(1);
    }
}
