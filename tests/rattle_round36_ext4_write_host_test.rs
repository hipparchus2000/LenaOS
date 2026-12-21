//! Host regression tests for Rattle round 36
//! ext4-write bug merge-back. Bugs reproduced pre-fix
//! (differential pins in LenaOS-Rattle
//! components/ext4-write, overflow checks on):
//! deleting a fast symlink HUNG (target bytes in
//! i_block read as indirect pointers, commit_free
//! looped forever past blocks_count); symlink-to-dir
//! delete refused (is_dir follows the link);
//! duplicate/overlapping extents double-freed and
//! inflated counts; failed ops left the superblock
//! dirty and in-memory free counts mutated (next op
//! persisted them); sync() marked clean after an
//! IoError mid-commit; allocation into BLOCK_UNINIT /
//! INODE_UNINIT groups; gd bitmap/inode-table
//! pointers aliasing data blocks (root dir);
//! dx count / extent-leaf entries / dir size
//! truncation panics and aliasing; parent link-count
//! overflow; rename of a device lost its dirent type;
//! overwrite kept ENCRYPT/INDEX flags; mount count
//! incremented per op; unbounded path length.
//! Real kernel module included with host stubs.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round36_ext4_write_host_test.rs \
//!     -o /tmp/r36_test && timeout 60 /tmp/r36_test [real.img ...]
//! Optional args: real mkfs.ext4 images containing
//! hello.txt; each is mounted (in-memory copy),
//! written, read back, mkdir'd and deleted from.
//! Boundary method (Jeff): limit-1/limit/limit+1,
//! seeded-random in range, above/below, type
//! extremes and halfway points.
extern crate alloc;
#[macro_export]
macro_rules! println { ($($t:tt)*) => { std::println!($($t)*) }; }

pub mod spin_stub {
    pub struct Mutex<T>(std::sync::Mutex<T>);
    impl<T> Mutex<T> {
        pub const fn new(v: T) -> Self { Self(std::sync::Mutex::new(v)) }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap_or_else(|e| e.into_inner())
        }
    }
}
extern crate self as spin;
pub use spin_stub::Mutex;
pub mod fs {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FsError { Success=0, PermissionDenied=1, NotFound=2, AlreadyExists=3,
        NotDirectory=4, IsDirectory=5, InvalidArgument=6, TooManyOpenFiles=7,
        OutOfMemory=8, IoError=9, NotImplemented=10, InvalidFilesystem=11,
        ReadOnly=12, NoSpace=13, Unknown=255 }
    pub type FsResult<T> = Result<T, FsError>;
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FileType { Regular, Directory, CharDevice, BlockDevice, Fifo, Symlink, Socket, Unknown }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Permissions { pub owner_read: bool, pub owner_write: bool, pub owner_execute: bool,
        pub group_read: bool, pub group_write: bool, pub group_execute: bool,
        pub other_read: bool, pub other_write: bool, pub other_execute: bool }
    #[derive(Debug, Clone)]
    pub struct Metadata { pub file_type: FileType, pub size: u64, pub permissions: Permissions,
        pub created: u64, pub modified: u64, pub accessed: u64, pub uid: u32, pub gid: u32,
        pub nlink: u32, pub block_size: u32, pub blocks: u64 }
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct INode(u64);
    impl INode { pub const fn new(n: u64) -> Self { Self(n) } pub fn as_u64(self) -> u64 { self.0 } }
    pub trait FileSystem: Send + Sync {
        fn name(&self) -> &str;
        fn root(&self) -> INode;
        fn read_metadata(&self, inode: INode) -> FsResult<Metadata>;
        fn write_metadata(&self, inode: INode, metadata: &Metadata) -> FsResult<()>;
        fn read(&self, inode: INode, offset: u64, buf: &mut [u8]) -> FsResult<usize>;
        fn write(&self, inode: INode, offset: u64, buf: &[u8]) -> FsResult<usize>;
        fn lookup(&self, parent: INode, name: &str) -> FsResult<INode>;
        fn create(&self, parent: INode, name: &str, file_type: FileType) -> FsResult<INode>;
        fn remove(&self, parent: INode, name: &str) -> FsResult<()>;
        fn read_dir(&self, inode: INode) -> FsResult<Vec<(String, INode)>>;
    }
}
pub mod storage {
    #[derive(Debug)]
    pub enum StorageError { Io }
    pub trait BlockDevice: Send + Sync {
        fn name(&self) -> &str;
        fn block_size(&self) -> usize;
        fn block_count(&self) -> u64;
        fn read_blocks(&self, start: u64, count: usize, buf: &mut [u8]) -> Result<(), StorageError>;
        fn write_blocks(&self, start: u64, count: usize, buf: &[u8]) -> Result<(), StorageError>;
        fn flush(&self) -> Result<(), StorageError>;
    }
}
pub mod drivers { pub mod timer { pub fn wall_clock_unix() -> Option<u64> { Some(1700000000) } } }

#[path = "../kernel/src/common/fs/ext4/mod.rs"]
pub mod ext4;

use ext4::Ext4Fs;
use fs::{FileSystem, FsError, INode};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex as StdMutex};
use storage::{BlockDevice, StorageError};

struct ImageDev { img: Arc<StdMutex<Vec<u8>>>, bs: usize }
impl BlockDevice for ImageDev {
    fn name(&self) -> &str { "image" }
    fn block_size(&self) -> usize { self.bs }
    fn block_count(&self) -> u64 { (self.img.lock().unwrap().len() / self.bs.max(1)) as u64 }
    fn read_blocks(&self, start: u64, count: usize, buf: &mut [u8]) -> Result<(), StorageError> {
        let img = self.img.lock().unwrap();
        let s = (start as usize).checked_mul(self.bs).ok_or(StorageError::Io)?;
        let n = count.checked_mul(self.bs).ok_or(StorageError::Io)?;
        if buf.len() < n || s.checked_add(n).map_or(true, |e| e > img.len()) {
            return Err(StorageError::Io);
        }
        buf[..n].copy_from_slice(&img[s..s + n]);
        Ok(())
    }
    fn write_blocks(&self, start: u64, count: usize, buf: &[u8]) -> Result<(), StorageError> {
        let mut img = self.img.lock().unwrap();
        let s = (start as usize).checked_mul(self.bs).ok_or(StorageError::Io)?;
        let n = count.checked_mul(self.bs).ok_or(StorageError::Io)?;
        if buf.len() < n || s.checked_add(n).map_or(true, |e| e > img.len()) {
            return Err(StorageError::Io);
        }
        img[s..s + n].copy_from_slice(&buf[..n]);
        Ok(())
    }
    fn flush(&self) -> Result<(), StorageError> { Ok(()) }
}

/// Device that fails writes to a device-block range
/// (commit-phase IoError injection).
struct FailDev { img: Arc<StdMutex<Vec<u8>>>, lo: u64, hi: u64 }
impl BlockDevice for FailDev {
    fn name(&self) -> &str { "fail" }
    fn block_size(&self) -> usize { 512 }
    fn block_count(&self) -> u64 { (self.img.lock().unwrap().len() / 512) as u64 }
    fn read_blocks(&self, start: u64, count: usize, buf: &mut [u8])
        -> Result<(), StorageError> {
        ImageDev { img: self.img.clone(), bs: 512 }.read_blocks(start, count, buf)
    }
    fn write_blocks(&self, start: u64, count: usize, buf: &[u8])
        -> Result<(), StorageError> {
        if start >= self.lo && start < self.hi {
            return Err(StorageError::Io);
        }
        ImageDev { img: self.img.clone(), bs: 512 }.write_blocks(start, count, buf)
    }
    fn flush(&self) -> Result<(), StorageError> { Ok(()) }
}

const BS: usize = 1024;
const EXTENTS_FL: u32 = 0x0008_0000;
fn wr16(img: &mut [u8], off: usize, v: u16) { img[off..off + 2].copy_from_slice(&v.to_le_bytes()); }
fn wr32(img: &mut [u8], off: usize, v: u32) { img[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
fn rd16(img: &[u8], off: usize) -> u16 { u16::from_le_bytes(img[off..off + 2].try_into().unwrap()) }
fn rd32(img: &[u8], off: usize) -> u32 { u32::from_le_bytes(img[off..off + 4].try_into().unwrap()) }
fn sb32(img: &mut [u8], off: usize, v: u32) { wr32(img, 1024 + off, v); }
fn sb16(img: &mut [u8], off: usize, v: u16) { wr16(img, 1024 + off, v); }
fn ioff(num: u32) -> usize { 5 * BS + (num as usize - 1) * 256 }
fn put(img: &mut [u8], blk: usize, data: &[u8]) {
    img[blk * BS..blk * BS + data.len()].copy_from_slice(data);
}
fn inode_ext(img: &mut [u8], num: u32, mode: u16, size: u64, exts: &[(u32, u16, u32)]) {
    let o = ioff(num);
    wr16(img, o, mode);
    wr32(img, o + 4, size as u32);
    wr16(img, o + 26, 1);
    wr32(img, o + 32, EXTENTS_FL);
    wr16(img, o + 40, 0xF30A);
    wr16(img, o + 42, exts.len() as u16);
    wr16(img, o + 44, 4);
    for (i, (logical, len, phys)) in exts.iter().enumerate() {
        let e = o + 52 + i * 12;
        wr32(img, e, *logical); wr16(img, e + 4, *len); wr32(img, e + 8, *phys);
    }
}
fn dir_block(img: &mut [u8], blk: usize, entries: &[(u32, &[u8], u8)]) {
    let mut off = blk * BS;
    let limit = blk * BS + BS - 12;
    for (i, (ino, name, ft)) in entries.iter().enumerate() {
        let rec = if i + 1 == entries.len() { limit - off } else { (8 + name.len() + 3) & !3 };
        wr32(img, off, *ino); wr16(img, off + 4, rec as u16);
        img[off + 6] = name.len() as u8; img[off + 7] = *ft;
        img[off + 8..off + 8 + name.len()].copy_from_slice(name);
        off += rec;
    }
    wr32(img, blk * BS + BS - 12, 0);
    wr16(img, blk * BS + BS - 8, 12);
    img[blk * BS + BS - 5] = 0xDE;
}
fn set_bit(img: &mut [u8], blk: usize, bit: usize) { img[blk * BS + bit / 8] |= 1 << (bit % 8); }
fn bit(img: &[u8], blk: usize, bit: usize) -> bool { img[blk * BS + bit / 8] >> (bit % 8) & 1 != 0 }

/// Same synthetic image as the Rattle differential:
/// 1K blocks, one group, root/hello/sub/link/slowlink.
fn base_image() -> Vec<u8> {
    let mut img = vec![0u8; 160 * BS];
    sb32(&mut img, 0, 64); sb32(&mut img, 4, 160);
    sb32(&mut img, 12, 134); sb32(&mut img, 16, 57);
    sb32(&mut img, 20, 1); sb32(&mut img, 32, 8192); sb32(&mut img, 40, 64);
    sb16(&mut img, 56, 0xEF53); sb16(&mut img, 58, 1);
    sb32(&mut img, 76, 1); sb32(&mut img, 84, 11); sb16(&mut img, 88, 256);
    sb32(&mut img, 92, 0x0020); sb32(&mut img, 96, 0x0002 | 0x0040 | 0x0080);
    sb32(&mut img, 100, 0x0400);
    for i in 0..16 { img[1024 + 104 + i] = (i + 1) as u8; }
    img[1024 + 120..1024 + 128].copy_from_slice(b"LENAEXT4");
    img[1024 + 0xFC] = 1;
    sb16(&mut img, 254, 32);
    wr32(&mut img, 2 * BS, 3); wr32(&mut img, 2 * BS + 4, 4); wr32(&mut img, 2 * BS + 8, 5);
    wr16(&mut img, 2 * BS + 12, 134); wr16(&mut img, 2 * BS + 14, 57);
    wr16(&mut img, 2 * BS + 16, 2);
    for b in 1..=25usize { set_bit(&mut img, 3, b - 1); }
    for i in [1u32, 2, 11, 12, 13, 14, 15] { set_bit(&mut img, 4, (i - 1) as usize); }
    inode_ext(&mut img, 2, 0o40755, 1024, &[(0, 1, 21)]);
    wr16(&mut img, ioff(2) + 26, 3);
    inode_ext(&mut img, 11, 0o100644, 17, &[(0, 1, 22)]);
    wr16(&mut img, ioff(11) + 26, 2);
    inode_ext(&mut img, 12, 0o40755, 1024, &[(0, 1, 23)]);
    wr16(&mut img, ioff(12) + 26, 2);
    inode_ext(&mut img, 13, 0o100644, 7, &[(0, 1, 24)]);
    let o = ioff(14); // fast symlink -> hello.txt
    wr16(&mut img, o, 0o120777); wr32(&mut img, o + 4, 9); wr16(&mut img, o + 26, 1);
    img[o + 40..o + 49].copy_from_slice(b"hello.txt");
    inode_ext(&mut img, 15, 0o120777, 3, &[(0, 1, 25)]); // slow -> sub
    put(&mut img, 25, b"sub");
    dir_block(&mut img, 21, &[(2, b".", 2), (2, b"..", 2), (11, b"hello.txt", 1),
        (12, b"sub", 2), (11, b"hard.txt", 1), (14, b"link.txt", 7), (15, b"slowlink", 7)]);
    dir_block(&mut img, 23, &[(12, b".", 2), (2, b"..", 2), (13, b"nested.txt", 1)]);
    put(&mut img, 22, b"hello ext4 world\n");
    put(&mut img, 24, b"nested\n");
    img
}
fn mount(img: Vec<u8>) -> (Arc<Ext4Fs>, Arc<StdMutex<Vec<u8>>>) {
    let shared = Arc::new(StdMutex::new(img));
    let fs = Ext4Fs::new(
        Box::new(ImageDev { img: shared.clone(), bs: 512 }), "test".into()).unwrap();
    (Arc::new(fs), shared)
}
fn snap(shared: &Arc<StdMutex<Vec<u8>>>) -> Vec<u8> { shared.lock().unwrap().clone() }
fn crc32c(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 { crc = if crc & 1 != 0 { (crc >> 1) ^ 0x82F6_3B78 } else { crc >> 1 }; }
    }
    crc
}
fn sb_state(img: &[u8]) -> u16 { rd16(img, 1024 + 0x3A) }
fn sb_free_blocks(img: &[u8]) -> u32 { rd32(img, 1024 + 12) }
fn sb_free_inodes(img: &[u8]) -> u32 { rd32(img, 1024 + 16) }

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let mut pass = 0;
    macro_rules! check {
        ($name:expr, $ok:expr) => {{
            let ok = $ok;
            if !ok { std::println!("FAIL {}", $name); }
            assert!(ok);
            pass += 1;
            std::println!("PASS {}", $name);
        }};
    }

    // Basic write path + mount count once per mount.
    let (fs, shared) = mount(base_image());
    fs.write_file("/new.txt", b"brand new\n").unwrap();
    fs.create_dir("/newdir").unwrap();
    fs.delete_file("/new.txt").unwrap();
    let img = snap(&shared);
    check!("basic-write-mnt-count-once",
        fs.read_file("/hello.txt").unwrap() == b"hello ext4 world\n"
        && sb_state(&img) == 1 && rd16(&img, 1024 + 0x34) == 1
        && sb_free_blocks(&img) == 133 && sb_free_inodes(&img) == 56);

    // HEADLINE: fast symlink delete terminates, frees
    // only the inode, target intact.
    let (fs, shared) = mount(base_image());
    fs.delete_file("/link.txt").unwrap();
    let img = snap(&shared);
    check!("delete-fast-symlink",
        fs.read_file("/hello.txt").unwrap() == b"hello ext4 world\n"
        && !fs.list_dir("/").unwrap().contains(&"link.txt".to_string())
        && sb_free_blocks(&img) == 134 && sb_free_inodes(&img) == 58
        && sb_state(&img) == 1);
    // Symlink to a directory: the link goes, dir stays.
    fs.delete_file("/slowlink").unwrap();
    let img = snap(&shared);
    check!("delete-symlink-to-dir",
        fs.read_file("/sub/nested.txt").unwrap() == b"nested\n"
        && sb_free_blocks(&img) == 135 && sb_free_inodes(&img) == 59);

    // Device/fifo inodes own no data blocks: i_block
    // device numbers must not be freed as pointers.
    let mut img0 = base_image();
    let o = ioff(16);
    wr16(&mut img0, o, 0o020644); wr16(&mut img0, o + 26, 1);
    wr32(&mut img0, o + 40, 0x6c6c_6568); // "hell" as dev_t-ish
    set_bit(&mut img0, 4, 15);
    sb32(&mut img0, 16, 56); wr16(&mut img0, 2 * BS + 14, 56);
    dir_block(&mut img0, 21, &[(2, b".", 2), (2, b"..", 2), (11, b"hello.txt", 1),
        (16, b"chardev", 3)]);
    let (fs, shared) = mount(img0);
    fs.delete_file("/chardev").unwrap();
    let img = snap(&shared);
    check!("delete-chardev-no-bogus-free",
        sb_free_blocks(&img) == 134 && sb_free_inodes(&img) == 57);

    // Duplicate + overlapping extents freed once.
    let mut img0 = base_image();
    inode_ext(&mut img0, 11, 0o100644, 3072, &[(0, 2, 22), (2, 2, 23), (4, 1, 22)]);
    wr16(&mut img0, ioff(11) + 26, 1);
    let (fs, shared) = mount(img0);
    fs.delete_file("/hello.txt").unwrap();
    check!("duplicate-extent-freed-once",
        sb_free_blocks(&snap(&shared)) == 137); // 22,23,24 once each

    // Extent past blocks_count: clipped, terminates,
    // counts stay within the filesystem.
    let mut img0 = base_image();
    inode_ext(&mut img0, 11, 0o100644, 2048, &[(0, 1, 22), (1, 10, 0x6c6c_6568)]);
    wr16(&mut img0, ioff(11) + 26, 1);
    sb32(&mut img0, 12, 160); // free == blocks_count already
    let (fs, shared) = mount(img0);
    fs.delete_file("/hello.txt").unwrap();
    let img = snap(&shared);
    check!("extent-past-end-clipped",
        sb_free_blocks(&img) <= 160 && sb_state(&img) == 1);

    // Failed ops leave the fs clean, counts untouched.
    let (fs, shared) = mount(base_image());
    let r1 = fs.write_file("/sub", b"nope");
    let r2 = fs.delete_file("/nope.txt");
    let r3 = fs.rename_file("/hello.txt", "/hard.txt");
    let img = snap(&shared);
    check!("failed-ops-clean",
        r1 == Err(FsError::IsDirectory) && r2 == Err(FsError::NotFound)
        && r3 == Err(FsError::AlreadyExists) && sb_state(&img) == 1
        && sb_free_blocks(&img) == 134 && sb_free_inodes(&img) == 57);
    // Failure after commit_alloc staged counts (non-
    // extent parent): in-memory sb must roll back so
    // the next successful op persists exact counts.
    let mut img0 = base_image();
    wr32(&mut img0, ioff(2) + 32, 0);
    wr32(&mut img0, ioff(2) + 40, 21);
    let (fs, shared) = mount(img0);
    let r = fs.write_file("/orphan.txt", b"orphan-data");
    let img = snap(&shared);
    check!("failed-op-rolls-back-counts",
        r == Err(FsError::ReadOnly) && sb_state(&img) == 1
        && sb_free_blocks(&img) == 134 && !bit(&img, 3, 25));
    // Overwrite needs no dir_insert, so it succeeds
    // even with the non-extent root: alloc 1, free 1.
    fs.write_file("/hello.txt", b"replacement\n").unwrap();
    check!("next-op-exact-counts", sb_free_blocks(&snap(&shared)) == 134
        && fs.read_file("/hello.txt").unwrap() == b"replacement\n");

    // Truncated device mounts read-only instead of
    // failing part-way through a write.
    let mut img0 = base_image();
    img0.truncate(26 * BS);
    let (fs, shared) = mount(img0);
    check!("truncated-device-readonly",
        !fs.write_enabled()
        && fs.write_file("/beyond.txt", b"B") == Err(FsError::ReadOnly)
        && sb_state(&snap(&shared)) == 1);
    // IoError mid-commit (bitmap block write fails in
    // phase 2): writes disabled and sync must NOT
    // mark clean.
    let shared = Arc::new(StdMutex::new(base_image()));
    let fs = Ext4Fs::new(
        Box::new(FailDev { img: shared.clone(), lo: 6, hi: 8 }),
        "fail".into()).unwrap();
    let r = fs.write_file("/new.txt", b"data");
    let sync_r = fs.sync();
    check!("ioerror-sync-not-clean",
        r == Err(FsError::IoError) && !fs.write_enabled()
        && sync_r.is_err() && sb_state(&snap(&shared)) == 2);

    // Lazy-init groups: allocation refused, not
    // silently taken from an uninitialised bitmap;
    // overwrite of an existing file still works.
    let mut img0 = base_image();
    wr16(&mut img0, 2 * BS + 18, 0x0002); // BLOCK_UNINIT
    let (fs, shared) = mount(img0);
    check!("block-uninit-no-alloc",
        fs.write_file("/uninit.txt", b"u") == Err(FsError::NoSpace)
        && sb_state(&snap(&shared)) == 1
        && rd16(&snap(&shared), 2 * BS + 18) & 0x0002 != 0);
    let mut img0 = base_image();
    wr16(&mut img0, 2 * BS + 18, 0x0001); // INODE_UNINIT
    let (fs, _s) = mount(img0);
    check!("inode-uninit-no-alloc",
        fs.write_file("/uninit.txt", b"u") == Err(FsError::NoSpace)
        && fs.write_file("/hello.txt", b"overwritten").is_ok()
        && fs.read_file("/hello.txt").unwrap() == b"overwritten");

    // gd pointers aliasing data blocks are refused
    // and the aliased block survives.
    let mut img0 = base_image();
    wr32(&mut img0, 2 * BS, 21); // block bitmap = root dir
    let (fs, shared) = mount(img0);
    let r = fs.write_file("/x.txt", b"x");
    check!("bitmap-alias-root-refused",
        r.is_err() && fs.list_dir("/").unwrap().contains(&"hello.txt".to_string())
        && sb_state(&snap(&shared)) == 1);
    let mut img0 = base_image();
    wr32(&mut img0, 2 * BS + 8, 21); // inode table = root dir
    let (fs, shared) = mount(img0);
    let r = fs.write_file("/x.txt", b"x");
    let img = snap(&shared);
    check!("itable-alias-root-refused",
        r.is_err()
        && img[21 * BS + 32..21 * BS + 41] == *b"hello.txt"
        && sb_state(&img) == 1);

    // Overwrite clears ENCRYPT/INDEX flags.
    let mut img0 = base_image();
    wr32(&mut img0, ioff(11) + 32, EXTENTS_FL | 0x800 | 0x1000);
    let (fs, shared) = mount(img0);
    fs.write_file("/hello.txt", b"plain").unwrap();
    check!("overwrite-clears-flags",
        rd32(&snap(&shared), ioff(11) + 32) & (0x800 | 0x1000) == 0);

    // Rename preserves dirent type for devices.
    let mut img0 = base_image();
    let o = ioff(16);
    wr16(&mut img0, o, 0o020644); wr16(&mut img0, o + 26, 1);
    set_bit(&mut img0, 4, 15);
    dir_block(&mut img0, 21, &[(2, b".", 2), (2, b"..", 2), (16, b"chardev", 3)]);
    let (fs, shared) = mount(img0);
    fs.rename_file("/chardev", "/renamed-dev").unwrap();
    let img = snap(&shared);
    // Find the renamed dirent and check its ftype.
    let mut ftype = 0u8;
    let mut off = 21 * BS;
    while off + 8 <= 22 * BS {
        let rec = rd16(&img, off + 4) as usize;
        if rec < 8 { break; }
        let nl = img[off + 6] as usize;
        if &img[off + 8..off + 8 + nl.min(rec - 8)] == b"renamed-dev" {
            ftype = img[off + 7];
        }
        off += rec;
    }
    check!("rename-device-ftype", ftype == 3);

    // Crafted dx count: no panic, error, clean.
    let mut img0 = base_image();
    inode_ext(&mut img0, 12, 0o40755, 2048, &[(0, 1, 23), (1, 1, 26)]);
    wr32(&mut img0, ioff(12) + 32, EXTENTS_FL | 0x1000);
    set_bit(&mut img0, 3, 25);
    dir_block(&mut img0, 23, &[(12, b".", 2), (2, b"..", 2)]);
    let r = 23 * BS;
    wr16(&mut img0, r + 16, 1012 - 12);
    img0[r + 28] = 1; img0[r + 29] = 8; img0[r + 30] = 0;
    wr16(&mut img0, r + 32, 124); wr16(&mut img0, r + 34, 60000);
    wr32(&mut img0, r + 36, 1);
    dir_block(&mut img0, 26, &[(13, b"nested.txt", 1)]);
    let (fs, shared) = mount(img0);
    let r = catch_unwind(AssertUnwindSafe(|| fs.write_file("/sub/x.txt", b"x")));
    check!("dx-count-crafted", r.is_ok() && sb_state(&snap(&shared)) == 1);

    // Crafted extent-leaf entries in i_block: no panic.
    let mut img0 = base_image();
    let o = ioff(11);
    wr16(&mut img0, o + 42, 100); // entries
    wr16(&mut img0, o + 46, 1); // depth 1
    let (fs, _s) = mount(img0);
    let r = catch_unwind(AssertUnwindSafe(|| fs.delete_file("/hello.txt")));
    check!("extent-leaf-entries-crafted", r.is_ok());

    // Dir size truncation: huge parent size refused.
    let mut img0 = base_image();
    wr32(&mut img0, ioff(2) + 4, 0xFFFF_FC00);
    let (fs, shared) = mount(img0);
    check!("dir-size-huge-refused",
        fs.write_file("/x.txt", b"x").is_err()
        && sb_state(&snap(&shared)) == 1);

    // Parent link count at u16 max: saturates.
    let mut img0 = base_image();
    wr16(&mut img0, ioff(2) + 26, u16::MAX);
    let (fs, _s) = mount(img0);
    let r = catch_unwind(AssertUnwindSafe(|| fs.create_dir("/d")));
    check!("parent-links-saturate", r.map(|v| v.is_ok()).unwrap_or(false));

    // Path length cap (4096): limit-1/limit/limit+1
    // shapes and extremes, no unbounded walk.
    let (fs, _s) = mount(base_image());
    let long = format!("/{}x", "a/".repeat(2100));
    check!("path-cap",
        fs.write_file(&long, b"x") == Err(FsError::InvalidArgument)
        && fs.delete_file(&long) == Err(FsError::InvalidArgument)
        && fs.create_dir(&long) == Err(FsError::InvalidArgument)
        && fs.rename_file("/hello.txt", &long) == Err(FsError::InvalidArgument));

    // Trait stubs: huge INode never aliases (round 31
    // class on the write side).
    check!("trait-inode-no-truncation",
        fs.write(INode::new((1u64 << 32) + 2), 0, b"x")
            == Err(FsError::NotImplemented)
        && fs.create(INode::new(u64::MAX), "x", fs::FileType::Regular)
            == Err(FsError::NotImplemented)
        && fs.remove(INode::new((1u64 << 32) + 2), "hello.txt")
            == Err(FsError::NotImplemented));

    // Attempt 10 (gd_patch closure cast goals):
    // per-group counts must cap at the group size
    // when incremented (commit_runs already caps
    // free blocks at blocks_per_group; free inodes
    // and used_dirs did not, so a crafted gd count
    // at/above inodes_per_group inflated past it).
    // Boundary: halfway, limit-1, limit, limit+1,
    // type extreme. ipg = 64 in the synthetic image.
    let mut gd_caps_ok = true;
    for (before, after) in [(32u16, 33u16), (63, 64),
        (64, 64), (65, 64), (u16::MAX, 64)] {
        let mut img0 = base_image();
        wr16(&mut img0, 2 * BS + 14, before);
        let (fs, shared) = mount(img0);
        let ok = fs.delete_file("/sub/nested.txt").is_ok()
            && rd16(&snap(&shared), 2 * BS + 14) == after;
        if !ok { std::println!("gd free_inodes {before} -> {} want {after}",
            rd16(&snap(&shared), 2 * BS + 14)); }
        gd_caps_ok &= ok;
    }
    check!("gd-free-inodes-capped-ipg", gd_caps_ok);
    let mut gd_caps_ok = true;
    for (before, after) in [(32u16, 33u16), (63, 64),
        (64, 64), (65, 64), (u16::MAX, 64)] {
        let mut img0 = base_image();
        wr16(&mut img0, 2 * BS + 16, before);
        let (fs, shared) = mount(img0);
        let ok = fs.create_dir("/capdir").is_ok()
            && rd16(&snap(&shared), 2 * BS + 16) == after;
        if !ok { std::println!("gd used_dirs {before} -> {} want {after}",
            rd16(&snap(&shared), 2 * BS + 16)); }
        gd_caps_ok &= ok;
    }
    check!("gd-used-dirs-capped-ipg", gd_caps_ok);
    let mut gd_caps_ok = true;
    for (before, after) in [(0u16, 0u16), (1, 0), (2, 1),
        (65, 64), (u16::MAX, 64)] {
        let mut img0 = base_image();
        wr16(&mut img0, 2 * BS + 16, before);
        let (fs, shared) = mount(img0);
        let ok = fs.delete_file("/sub/nested.txt").is_ok()
            && fs.delete_file("/sub").is_ok()
            && rd16(&snap(&shared), 2 * BS + 16) == after;
        if !ok { std::println!("gd used_dirs del {before} -> {} want {after}",
            rd16(&snap(&shared), 2 * BS + 16)); }
        gd_caps_ok &= ok;
    }
    check!("gd-used-dirs-delete-clamped", gd_caps_ok);
    // desc64 split counts at the 16-bit boundary:
    // lo=0,hi=1 (65536) decremented borrows to
    // lo=u16::MAX,hi=0; itable_unused and used_dirs
    // at type extremes clamp to the group size with
    // hi cleared; bitmap checksums land lo+hi.
    let mut img0 = base_image();
    sb16(&mut img0, 254, 64); // desc_size
    wr16(&mut img0, 2 * BS + 12, 0); wr16(&mut img0, 2 * BS + 44, 1);
    wr16(&mut img0, 2 * BS + 14, 0); wr16(&mut img0, 2 * BS + 46, 1);
    wr16(&mut img0, 2 * BS + 16, u16::MAX);
    wr16(&mut img0, 2 * BS + 48, u16::MAX);
    wr16(&mut img0, 2 * BS + 28, u16::MAX);
    wr16(&mut img0, 2 * BS + 50, u16::MAX);
    let (fs, shared) = mount(img0);
    fs.create_dir("/cap64").unwrap();
    let img = snap(&shared);
    let seed = crc32c(0xFFFF_FFFF, &img[1024 + 104..1024 + 120]);
    let bb_csum = crc32c(seed, &img[3 * BS..3 * BS + 1024]);
    let ib_csum = crc32c(seed, &img[4 * BS..4 * BS + 8]);
    if !(rd16(&img, 2 * BS + 12) == u16::MAX && rd16(&img, 2 * BS + 44) == 0
        && rd16(&img, 2 * BS + 14) == u16::MAX && rd16(&img, 2 * BS + 46) == 0
        && rd16(&img, 2 * BS + 16) == 64 && rd16(&img, 2 * BS + 48) == 0
        && rd16(&img, 2 * BS + 28) == 48 && rd16(&img, 2 * BS + 50) == 0) {
        std::println!("desc64 gd free_blk {:#x}/{:#x} free_ino {:#x}/{:#x} used {:#x}/{:#x} unused {:#x}/{:#x} bb_csum {:#x} stored {:#x}/{:#x} ib_csum {:#x} stored {:#x}/{:#x}",
            rd16(&img, 2*BS+12), rd16(&img, 2*BS+44), rd16(&img, 2*BS+14), rd16(&img, 2*BS+46),
            rd16(&img, 2*BS+16), rd16(&img, 2*BS+48), rd16(&img, 2*BS+28), rd16(&img, 2*BS+50),
            bb_csum, rd16(&img, 2*BS+24), rd16(&img, 2*BS+56),
            ib_csum, rd16(&img, 2*BS+26), rd16(&img, 2*BS+58));
    }
    check!("gd-desc64-split-counts-csum",
        rd16(&img, 2 * BS + 12) == u16::MAX && rd16(&img, 2 * BS + 44) == 0
        && rd16(&img, 2 * BS + 14) == u16::MAX && rd16(&img, 2 * BS + 46) == 0
        && rd16(&img, 2 * BS + 16) == 64 && rd16(&img, 2 * BS + 48) == 0
        && rd16(&img, 2 * BS + 28) == 48 && rd16(&img, 2 * BS + 50) == 0
        && rd16(&img, 2 * BS + 24) == (bb_csum & 0xFFFF) as u16
        && rd16(&img, 2 * BS + 56) == (bb_csum >> 16) as u16
        && rd16(&img, 2 * BS + 26) == (ib_csum & 0xFFFF) as u16
        && rd16(&img, 2 * BS + 58) == (ib_csum >> 16) as u16);
    // Free-block count extremes: freeing caps at
    // blocks_per_group (8192), allocating saturates
    // at 0 instead of wrapping.
    let mut img0 = base_image();
    wr16(&mut img0, 2 * BS + 12, u16::MAX);
    let (fs, shared) = mount(img0);
    fs.delete_file("/sub/nested.txt").unwrap();
    let capped = rd16(&snap(&shared), 2 * BS + 12) == 8192;
    let mut img0 = base_image();
    wr16(&mut img0, 2 * BS + 12, 0);
    wr16(&mut img0, 2 * BS + 14, 0);
    let (fs, shared) = mount(img0);
    fs.write_file("/cap.txt", b"c").unwrap();
    let img = snap(&shared);
    check!("gd-free-blocks-extremes", capped
        && rd16(&img, 2 * BS + 12) == 0
        && rd16(&img, 2 * BS + 14) == 0);
    // reserve_inode bounds: inode at inodes_count
    // is allocatable, one past it is not; first_ino
    // at the last inode works, past it refuses.
    let mut img0 = base_image();
    sb32(&mut img0, 0, 16); // inodes_count = next free
    let (fs, shared) = mount(img0);
    let at_limit = fs.write_file("/limit.txt", b"l").is_ok()
        && rd16(&snap(&shared), ioff(16)) == 0o100644;
    let mut img0 = base_image();
    sb32(&mut img0, 0, 15); // inodes_count below next free
    let (fs, shared) = mount(img0);
    let past_limit = fs.write_file("/limit.txt", b"l")
        == Err(FsError::NoSpace)
        && sb_state(&snap(&shared)) == 1;
    let mut img0 = base_image();
    sb32(&mut img0, 84, 64); // first_ino = last inode
    let (fs, shared) = mount(img0);
    let first_at_limit = fs.write_file("/limit.txt", b"l").is_ok()
        && rd16(&snap(&shared), ioff(64)) == 0o100644;
    let mut img0 = base_image();
    sb32(&mut img0, 84, 65); // first_ino past inodes_count
    let (fs, shared) = mount(img0);
    let first_past = fs.write_file("/limit.txt", b"l")
        == Err(FsError::NoSpace)
        && sb_state(&snap(&shared)) == 1;
    check!("reserve-inode-bounds",
        at_limit && past_limit && first_at_limit && first_past);

    // Jeff seeded random: crafted images, write ops
    // never panic or hang (timeout guards the hang).
    let mut seed: u64 = 0x5EED_0036;
    let mut rnd = move || { seed = seed.wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407); (seed >> 33) as u32 };
    let mut fuzz_ok = true;
    for _ in 0..400 {
        let mut img = base_image();
        for _ in 0..8 {
            let region = match rnd() % 5 {
                0 => 1024 + (rnd() % 1024) as usize,
                1 => 2 * BS + (rnd() % 64) as usize,
                2 => ioff(2) + (rnd() % 256) as usize,
                3 => ioff(11) + (rnd() % 256) as usize,
                _ => 21 * BS + (rnd() % BS as u32) as usize,
            };
            img[region] = rnd() as u8;
        }
        let r = catch_unwind(AssertUnwindSafe(|| {
            let shared = Arc::new(StdMutex::new(img));
            if let Ok(f) = Ext4Fs::new(
                Box::new(ImageDev { img: shared, bs: 512 }), "fuzz".into()) {
                let _ = f.write_file("/fuzz.txt", b"fuzz");
                let _ = f.write_file("/hello.txt", b"over");
                let _ = f.delete_file("/hello.txt");
                let _ = f.delete_file("/link.txt");
                let _ = f.create_dir("/fuzzdir");
                let _ = f.rename_file("/hello.txt", "/moved.txt");
                let _ = f.sync();
            }
        }));
        fuzz_ok &= r.is_ok();
    }
    check!("random-crafted-write-ops", fuzz_ok);

    // Real mkfs images passed as args (hello.txt in
    // root; in-memory copy only).
    for path in std::env::args().skip(1) {
        let img = std::fs::read(&path).unwrap();
        let (f, _s) = mount(img);
        if !f.write_enabled() {
            std::println!("real {path}: read-only ({}), skipping writes", f.ro_reason());
            continue;
        }
        f.write_file("/r36.txt", b"round36\n").unwrap();
        f.create_dir("/r36dir").unwrap();
        f.write_file("/r36dir/inner.txt", b"inner\n").unwrap();
        f.delete_file("/r36.txt").unwrap();
        let hello = f.read_file("/hello.txt").unwrap();
        std::println!("real {path}: hello={hello:?} list={:?}", f.list_dir("/").unwrap());
        check!("real-image-write", hello == b"hello ext4 world\n"
            && f.read_file("/r36dir/inner.txt").unwrap() == b"inner\n");
    }
    std::println!("{pass}/{pass} passed");
}
