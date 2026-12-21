//! Host regression tests for Rattle round 31 ext4-read
//! bug merge-back. Bugs reproduced pre-fix (differential
//! pins in LenaOS-Rattle components/ext4-read, overflow
//! checks on): fs_read_metadata panicked on 128-byte
//! inodes (crtime at raw+144, real mkfs -b1024 -I128
//! image), groups subtraction underflowed when
//! first_data_block > blocks_count, INode numbers
//! truncated u64->u32 (2^32+2 aliased root), logical
//! block truncated to u32 (read at 2^42 wrapped to 0),
//! inode in a nonexistent group aliased bytes past the
//! GDT, inode table past blocks_count read anyway,
//! char/block/fifo/socket reported FileType::Unknown,
//! free_bytes overflowed, device block size unbounded
//! (huge allocation), dir/extent walks unbounded on
//! crafted images.
//! Real kernel module included with host stubs.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round31_ext4_host_test.rs \
//!     -o /tmp/r31_test && timeout 60 /tmp/r31_test [real.img ...]
//! Optional args: real mkfs.ext4 images containing
//! hello.txt; each is mounted, listed and read, and
//! root metadata taken (the -I 128 panic case).
//! Boundary method (Jeff): limit-1/limit/limit+1,
//! seeded-random in range, above/below, type extremes
//! and halfway points.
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
use fs::{FileSystem, FileType, FsError, INode};
use std::panic::{catch_unwind, AssertUnwindSafe};
use storage::{BlockDevice, StorageError};

struct ImageDev { img: std::sync::Mutex<Vec<u8>>, bs: usize }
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
fn mount_bs(img: Vec<u8>, bs: usize) -> Result<Ext4Fs, FsError> {
    Ext4Fs::new(Box::new(ImageDev { img: std::sync::Mutex::new(img), bs }), "test".into())
}
fn mount(img: Vec<u8>) -> Ext4Fs { mount_bs(img, 512).unwrap() }

const BS: usize = 1024;
fn wr16(img: &mut [u8], off: usize, v: u16) { img[off..off + 2].copy_from_slice(&v.to_le_bytes()); }
fn wr32(img: &mut [u8], off: usize, v: u32) { img[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
fn sb32(img: &mut [u8], off: usize, v: u32) { wr32(img, 1024 + off, v); }
fn sb16(img: &mut [u8], off: usize, v: u16) { wr16(img, 1024 + off, v); }
fn ioff(num: u32) -> usize { 5 * BS + (num as usize - 1) * 256 }
fn inode_ext(img: &mut [u8], num: u32, mode: u16, size: u64, exts: &[(u32, u16, u32)]) {
    let o = ioff(num);
    wr16(img, o, mode);
    wr32(img, o + 4, size as u32);
    wr32(img, o + 108, (size >> 32) as u32);
    wr16(img, o + 26, 1);
    wr32(img, o + 32, 0x0008_0000);
    wr16(img, o + 40, 0xF30A);
    wr16(img, o + 42, exts.len() as u16);
    wr16(img, o + 44, 4);
    for (i, (logical, len, phys)) in exts.iter().enumerate() {
        let e = o + 52 + i * 12;
        wr32(img, e, *logical); wr16(img, e + 4, *len); wr32(img, e + 8, *phys);
    }
}
fn base_image() -> Vec<u8> {
    let mut img = vec![0u8; 160 * BS];
    sb32(&mut img, 0, 64); sb32(&mut img, 4, 160);
    sb32(&mut img, 12, 50); sb32(&mut img, 16, 10);
    sb32(&mut img, 20, 1); sb32(&mut img, 32, 8192); sb32(&mut img, 40, 64);
    sb16(&mut img, 56, 0xEF53); sb16(&mut img, 58, 1);
    sb32(&mut img, 76, 1); sb16(&mut img, 88, 256);
    sb32(&mut img, 92, 0x24); sb32(&mut img, 96, 0xC2); sb32(&mut img, 100, 0x0400);
    img[1024 + 120..1024 + 128].copy_from_slice(b"LENAEXT4");
    sb16(&mut img, 254, 32);
    wr32(&mut img, 2 * BS, 3); wr32(&mut img, 2 * BS + 4, 4); wr32(&mut img, 2 * BS + 8, 5);
    inode_ext(&mut img, 2, 0o40755, 1024, &[(0, 1, 21)]);
    inode_ext(&mut img, 11, 0o100644, 17, &[(0, 1, 22)]);
    wr32(&mut img, ioff(11) + 144, 444);
    inode_ext(&mut img, 19, 0o020644, 4, &[(0, 1, 26)]);
    inode_ext(&mut img, 20, 0o010644, 4, &[(0, 1, 27)]);
    inode_ext(&mut img, 49, 0o140755, 4, &[(0, 1, 90)]);
    inode_ext(&mut img, 50, 0o100644, (1u64 << 42) + 4, &[(0, 1, 85)]);
    img[22 * BS..22 * BS + 17].copy_from_slice(b"hello ext4 world\n");
    img[85 * BS..85 * BS + 4].copy_from_slice(b"WRAP");
    // Root dir block 21: ., .., hello.txt, chardev, fifo, sock, wrap
    let entries: [(u32, &[u8], u8); 7] = [
        (2, b".", 2), (2, b"..", 2), (11, b"hello.txt", 1),
        (19, b"chardev", 3), (20, b"fifo", 5), (49, b"sock", 6), (50, b"wrap", 1),
    ];
    let mut off = 21 * BS;
    for (i, (ino, name, ft)) in entries.iter().enumerate() {
        let rec = if i + 1 == entries.len() { BS - (off - 21 * BS) } else { (8 + name.len() + 3) & !3 };
        wr32(&mut img, off, *ino); wr16(&mut img, off + 4, rec as u16);
        img[off + 6] = name.len() as u8; img[off + 7] = *ft;
        img[off + 8..off + 8 + name.len()].copy_from_slice(name);
        off += rec;
    }
    img
}
fn read_all(fs: &Ext4Fs, ino: u64, off: u64, n: usize) -> Result<Vec<u8>, FsError> {
    let mut buf = vec![0u8; n];
    let got = fs.read(INode::new(ino), off, &mut buf)?;
    buf.truncate(got);
    Ok(buf)
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let mut pass = 0;
    let mut check = |name: &str, ok: bool| {
        if !ok { std::println!("FAIL {name}"); } assert!(ok); pass += 1;
        std::println!("PASS {name}");
    };
    let fs = mount(base_image());
    check("mount-read-list", fs.label() == "LENAEXT4"
        && fs.read_file("hello.txt").unwrap() == b"hello ext4 world\n"
        && fs.list_dir("").unwrap() == ["hello.txt", "chardev", "fifo", "sock", "wrap"]
        && fs.read_metadata(INode::new(11)).unwrap().created == 444);
    check("metadata-types",
        fs.read_metadata(INode::new(19)).unwrap().file_type == FileType::CharDevice
        && fs.read_metadata(INode::new(20)).unwrap().file_type == FileType::Fifo
        && fs.read_metadata(INode::new(49)).unwrap().file_type == FileType::Socket);
    check("inode-no-truncation",
        matches!(fs.read_metadata(INode::new((1u64 << 32) + 2)), Err(FsError::NotFound))
        && fs.lookup(INode::new((1u64 << 32) + 2), "hello.txt") == Err(FsError::NotFound)
        && fs.read_dir(INode::new(u64::MAX)) == Err(FsError::NotFound)
        && read_all(&fs, (1u64 << 32) + 11, 0, 4) == Err(FsError::NotFound));
    check("logical-no-wrap",
        read_all(&fs, 50, 1u64 << 42, 4).unwrap() == vec![0u8; 4]
        && read_all(&fs, 50, 0, 4).unwrap() == b"WRAP");

    // 128-byte inodes: metadata must not panic, created = 0.
    let mut img = base_image(); sb16(&mut img, 88, 128);
    let fs5 = mount(img);
    let mut img = base_image(); sb32(&mut img, 76, 0);
    let fs6 = mount(img);
    check("inode128-metadata",
        fs5.read_metadata(INode::new(2)).unwrap().created == 0
        && fs6.read_metadata(INode::new(2)).unwrap().created == 0);

    // first_data_block past blocks_count: reject, no underflow.
    let mut img = base_image(); sb32(&mut img, 20, 9999);
    check("first-data-block-rejected",
        matches!(mount_bs(img, 512), Err(FsError::InvalidFilesystem)));
    // Group / table range checks.
    let mut img = base_image(); sb32(&mut img, 0, 100000);
    let fs7 = mount(img);
    let mut img = base_image(); sb32(&mut img, 4, 10); wr32(&mut img, 2 * BS + 8, 21);
    let fs8 = mount(img);
    check("group-table-range",
        matches!(fs7.read_metadata(INode::new(100)), Err(FsError::InvalidFilesystem))
        && matches!(fs8.read_metadata(INode::new(2)), Err(FsError::InvalidFilesystem)));
    // free_bytes saturates.
    let mut img = base_image(); sb32(&mut img, 12, u32::MAX); sb32(&mut img, 344, u32::MAX);
    check("free-bytes-saturates", mount(img).free_bytes() == u64::MAX);
    // Device block size boundaries + extremes.
    check("device-size-boundaries",
        matches!(mount_bs(base_image(), 511), Err(FsError::InvalidFilesystem))
        && mount_bs(base_image(), 512).is_ok()
        && mount_bs(base_image(), 1000).is_ok()
        && matches!(mount_bs(base_image(), 1048577), Err(FsError::InvalidFilesystem))
        && matches!(mount_bs(base_image(), usize::MAX), Err(FsError::InvalidFilesystem)));
    // Geometry boundaries.
    let sb_case = |off: usize, v: u32| { let mut i = base_image(); sb32(&mut i, off, v);
        mount_bs(i, 512).map(|_| ()) };
    check("geometry-boundaries",
        sb_case(24, 3) == Err(FsError::InvalidFilesystem)
        && sb_case(24, u32::MAX) == Err(FsError::InvalidFilesystem)
        && sb_case(32, 8192).is_ok() && sb_case(32, 8193) == Err(FsError::InvalidFilesystem)
        && sb_case(40, 8193) == Err(FsError::InvalidFilesystem)
        && sb_case(76, 2) == Err(FsError::InvalidFilesystem));

    // Jeff seeded random: crafted images never panic.
    let mut seed: u64 = 0x5EED_0031;
    let mut rnd = move || { seed = seed.wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407); (seed >> 33) as u32 };
    let mut fuzz_ok = true;
    for _ in 0..400 {
        let mut img = base_image();
        for _ in 0..8 {
            let region = match rnd() % 4 {
                0 => 1024 + (rnd() % 1024) as usize,
                1 => 2 * BS + (rnd() % 64) as usize,
                2 => ioff(2) + (rnd() % 256) as usize,
                _ => 21 * BS + (rnd() % BS as u32) as usize,
            };
            img[region] = rnd() as u8;
        }
        let r = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(f) = mount_bs(img, 512) {
                let _ = f.read_dir(INode::new(2));
                let _ = f.read_metadata(INode::new(2));
                let mut b = [0u8; 64];
                let _ = f.read(INode::new(2), 0, &mut b);
                let _ = f.list_dir("");
                let _ = f.total_bytes(); let _ = f.free_bytes();
            }
        }));
        fuzz_ok &= r.is_ok();
    }
    check("random-crafted-images", fuzz_ok);

    // Real mkfs images passed as args (hello.txt inside).
    for path in std::env::args().skip(1) {
        let img = std::fs::read(&path).unwrap();
        let f = mount(img);
        let names = f.list_dir("").unwrap();
        let hello = f.read_file("hello.txt").unwrap();
        let md = f.read_metadata(INode::new(2)).unwrap();
        std::println!("real {path}: {names:?} hello={hello:?} root_created={}", md.created);
        check("real-image", names.iter().any(|n| n == "hello.txt")
            && hello == b"hello ext4 world\n");
    }
    std::println!("{pass}/{} passed", pass);
}
