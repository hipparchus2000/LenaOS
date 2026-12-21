//! Host regression tests for Rattle round 31
//! fat-read-path bug merge-back. Bugs reproduced
//! pre-fix: huge INode (>u32::MAX) truncated to a low
//! cluster in trait read/lookup/read_dir (2^32+3 read
//! cluster 3, 2^32+2 was root); read_clusters offset
//! skip count truncated u64->u32 (offset 2^41 read
//! cluster 3 as if offset 0, cyclic chain walked up
//! to 2^32 steps); read_file allocated the raw
//! directory-entry size (up to 4 GiB-1) up front.
//! Real kernel module included with host stubs.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round31_fat_host_test.rs \
//!     -o /tmp/r31_test && timeout 60 /tmp/r31_test
//! Boundary method (Jeff): limit-1/limit/limit+1,
//! ~3 seeded-random in range, 2 above, 2 below, type
//! extremes (0, u64::MAX) and halfway points.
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
pub mod mm { pub mod allocator { pub fn free_heap() -> u64 { 1 << 30 } } }

#[path = "../kernel/src/common/fs/fat32/mod.rs"]
pub mod fat32;

use fs::{FileSystem, FsError, INode};
use std::sync::Arc;

struct MemDev(Vec<u8>);
impl storage::BlockDevice for MemDev {
    fn name(&self) -> &str { "mem" }
    fn block_size(&self) -> usize { 512 }
    fn block_count(&self) -> u64 { (self.0.len() / 512) as u64 }
    fn read_blocks(&self, start: u64, count: usize, buf: &mut [u8])
        -> Result<(), storage::StorageError> {
        let s = (start as usize).checked_mul(512).ok_or(storage::StorageError::Io)?;
        let n = count.checked_mul(512).ok_or(storage::StorageError::Io)?;
        if buf.len() < n || s.checked_add(n).map_or(true, |e| e > self.0.len()) {
            return Err(storage::StorageError::Io);
        }
        buf[..n].copy_from_slice(&self.0[s..s + n]);
        Ok(())
    }
    fn write_blocks(&self, _s: u64, _c: usize, _b: &[u8])
        -> Result<(), storage::StorageError> { Ok(()) }
    fn flush(&self) -> Result<(), storage::StorageError> { Ok(()) }
}

fn wr16(img: &mut [u8], off: usize, v: u16) { img[off..off + 2].copy_from_slice(&v.to_le_bytes()); }
fn wr32(img: &mut [u8], off: usize, v: u32) { img[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
fn coff(c: u32) -> usize { (3 + (c as usize - 2)) * 512 }
fn fat_set(img: &mut [u8], cluster: u32, v: u32) { wr32(img, 512 + cluster as usize * 4, v); }
fn dir_entry(img: &mut [u8], off: usize, name: &[u8; 11], attrs: u8, cluster: u32, size: u32) {
    img[off..off + 11].copy_from_slice(name);
    img[off + 11] = attrs;
    wr16(img, off + 20, (cluster >> 16) as u16);
    wr16(img, off + 26, (cluster & 0xFFFF) as u16);
    wr32(img, off + 28, size);
}
fn lfn_entry(img: &mut [u8], off: usize, order: u8, units: &[u16; 13]) {
    img[off] = order;
    for j in 0..5 { wr16(img, off + 1 + j * 2, units[j]); }
    img[off + 11] = 0x0F;
    for j in 0..6 { wr16(img, off + 14 + j * 2, units[5 + j]); }
    for j in 0..2 { wr16(img, off + 28 + j * 2, units[11 + j]); }
}

// 512 B/sector, 1 sector/cluster, reserved 1, 2 FATs
// of 1 sector, data at sector 3, root cluster 2.
// hello.htm cluster 3->4 (600 B), docs cluster 5,
// docs/inner.txt cluster 6 (3 B), LFN
// "long file name.txt" cluster 7 (3 B).
fn base_image() -> Vec<u8> {
    let mut img = vec![0u8; 64 * 512];
    wr16(&mut img, 11, 512);          // bytes_per_sector
    img[13] = 1;                      // sectors_per_cluster
    wr16(&mut img, 14, 1);            // reserved
    img[16] = 2;                      // fat_count
    wr32(&mut img, 32, 64);           // total_sectors_32
    wr32(&mut img, 36, 1);            // sectors_per_fat_32
    wr32(&mut img, 44, 2);            // root_cluster
    img[66] = 0x29;                   // boot_sig
    fat_set(&mut img, 0, 0x0FFFFFF8);
    fat_set(&mut img, 1, 0x0FFFFFFF);
    fat_set(&mut img, 2, 0x0FFFFFFF);
    fat_set(&mut img, 3, 4);
    fat_set(&mut img, 4, 0x0FFFFFFF);
    fat_set(&mut img, 5, 0x0FFFFFFF);
    fat_set(&mut img, 6, 0x0FFFFFFF);
    fat_set(&mut img, 7, 0x0FFFFFFF);
    let root = coff(2);
    dir_entry(&mut img, root, b"HELLO   HTM", 0x20, 3, 600);
    dir_entry(&mut img, root + 32, b"DOCS       ", 0x10, 5, 0);
    // LFN "long file name.txt" (18 units): last chunk
    // first on disk (order 0x42), then first chunk.
    let mut u2 = [0xFFFFu16; 13];
    for (j, c) in "me.txt".chars().enumerate() { u2[j] = c as u16; }
    u2[6] = 0;
    lfn_entry(&mut img, root + 64, 0x42, &u2);
    let mut u1 = [0xFFFFu16; 13];
    for (j, c) in "long file na".chars().enumerate() { u1[j] = c as u16; }
    lfn_entry(&mut img, root + 96, 0x01, &u1);
    // Round 34: LFN checksum must match LONGFI~1TXT.
    img[root + 64 + 13] = 0xD4;
    img[root + 96 + 13] = 0xD4;
    dir_entry(&mut img, root + 128, b"LONGFI~1TXT", 0x20, 7, 3);
    let docs = coff(5);
    dir_entry(&mut img, docs, b"INNER   TXT", 0x20, 6, 3);
    for b in &mut img[coff(3)..coff(3) + 512] { *b = b'A'; }
    for b in &mut img[coff(4)..coff(4) + 512] { *b = b'B'; }
    img[coff(6)..coff(6) + 3].copy_from_slice(b"xyz");
    img[coff(7)..coff(7) + 3].copy_from_slice(b"lfn");
    img
}
fn mount(img: Vec<u8>) -> Arc<fat32::Fat32Fs> {
    Arc::new(fat32::Fat32Fs::new(Box::new(MemDev(img))).unwrap())
}
fn mount_err(img: Vec<u8>) -> Option<FsError> {
    fat32::Fat32Fs::new(Box::new(MemDev(img))).err()
}

fn main() {
    let mut pass = 0;
    let mut check = |name: &str, ok: bool| {
        if !ok { println!("FAIL {name}"); } assert!(ok); pass += 1; println!("PASS {name}");
    };
    let fs = mount(base_image());
    check("mount-list-read", fs.list_dir("/").unwrap()
            == vec!["hello.htm", "docs", "long file name.txt"]
        && fs.list_dir("docs").unwrap() == vec!["inner.txt"]
        && fs.read_file("/hello.htm").unwrap().len() == 600
        && fs.read_file("/hello.htm").unwrap()[599] == b'B'
        && fs.read_file("docs/inner.txt").unwrap() == b"xyz"
        && fs.read_file("/long file name.txt").unwrap() == b"lfn"
        && fs.read_file("/docs") == Err(FsError::IsDirectory)
        && fs.read_file("/nope.txt") == Err(FsError::NotFound)
        && fs.read_file("/docs/../hello.htm") == Err(FsError::NotFound));
    // Mount refusals at boundaries.
    let mut img = base_image(); img[66] = 0x28;
    let mut img2 = base_image(); wr16(&mut img2, 11, 256);
    let mut img3 = base_image(); img3[13] = 3;
    let mut img4 = base_image(); img4[13] = 0;
    let mut img5 = base_image(); wr32(&mut img5, 36, 32769);
    let mut img6 = base_image(); wr32(&mut img6, 44, 1);
    check("mount-refusals",
        mount_err(img) == Some(FsError::InvalidFilesystem)
        && mount_err(img2) == Some(FsError::InvalidFilesystem)
        && mount_err(img3) == Some(FsError::InvalidFilesystem)
        && mount_err(img4) == Some(FsError::InvalidFilesystem)
        && mount_err(img5) == Some(FsError::InvalidFilesystem)
        && mount_err(img6) == Some(FsError::InvalidFilesystem));
    // Huge INode: limit is u32::MAX. limit-1/limit are
    // ordinary (unreachable) clusters, limit+1 and up
    // must refuse, never truncate to a low cluster.
    let mut buf = [0u8; 16];
    check("huge-inode-refused",
        fs.read(INode::new(4294967296), 0, &mut buf) == Err(FsError::InvalidArgument)
        && fs.read(INode::new(4294967299), 0, &mut buf) == Err(FsError::InvalidArgument)
        && fs.lookup(INode::new(4294967298), "hello.htm") == Err(FsError::InvalidArgument)
        && fs.read_dir(INode::new(4294967298)) == Err(FsError::InvalidArgument)
        && fs.read(INode::new(u64::MAX), 0, &mut buf) == Err(FsError::InvalidArgument)
        && fs.read_dir(INode::new(1u64 << 63)) == Err(FsError::InvalidArgument)
        && fs.lookup(INode::new((u64::MAX / 2) + 2), "hello.htm")
            == Err(FsError::InvalidArgument));
    check("inode-boundaries-below-limit",
        fs.read(INode::new(3), 0, &mut buf) == Ok(16) && buf[0] == b'A'
        && fs.read(INode::new(4294967294), 0, &mut buf) == Err(FsError::IoError)
        && fs.read(INode::new(4294967295), 0, &mut buf) == Err(FsError::IoError)
        && fs.lookup(fs.root(), "hello.htm") == Ok(INode::new(3))
        && fs.read_dir(fs.root()).unwrap().len() == 3
        && fs.read(INode::new(0), 0, &mut buf) == Ok(16));
    // Offset skip: FAT has 128 entries, bound 130
    // clusters. Past that is EOF (Ok 0), including the
    // old truncation point 2^32 clusters (offset 2^41)
    // and type extremes; in-range offsets still read.
    check("offset-skip-boundaries",
        fs.read(INode::new(3), 512, &mut buf) == Ok(16) && buf[0] == b'B'
        && fs.read(INode::new(3), 1024, &mut buf) == Ok(0)
        && fs.read(INode::new(3), 129 * 512, &mut buf) == Ok(0)
        && fs.read(INode::new(3), 130 * 512, &mut buf) == Ok(0)
        && fs.read(INode::new(3), 131 * 512, &mut buf) == Ok(0)
        && fs.read(INode::new(3), 1u64 << 41, &mut buf) == Ok(0)
        && fs.read(INode::new(3), u64::MAX, &mut buf) == Ok(0)
        && fs.read(INode::new(3), 1u64 << 63, &mut buf) == Ok(0));
    // Cyclic chain: bounded, returns buffer of cyclic
    // data in range, EOF past the bound.
    let mut img = base_image(); fat_set(&mut img, 3, 3);
    let cyc = mount(img);
    let mut big = vec![0u8; 2000];
    check("cyclic-chain-bounded",
        cyc.read(INode::new(3), 0, &mut big) == Ok(2000)
        && cyc.read(INode::new(3), 1u64 << 41, &mut buf) == Ok(0)
        && cyc.list_dir("/").unwrap().len() == 3);
    // Corrupt huge size: allocation capped at chain
    // capacity (fat_len * bpc), result is chain bytes.
    let mut img = base_image();
    wr32(&mut img, coff(2) + 28, u32::MAX);
    let huge = mount(img);
    check("huge-size-capped", huge.read_file("/hello.htm").unwrap().len() == 1024);
    // Paged reads across clusters + seek clamp.
    let mut pf = fs.open_paged("/hello.htm").unwrap();
    let mut pbuf = [0u8; 700];
    let n = pf.read(&mut pbuf).unwrap();
    pf.seek(u64::MAX);
    check("paged-read-seek", n == 600 && pbuf[0] == b'A' && pbuf[599] == b'B'
        && pf.pos() == 600 && pf.read(&mut pbuf) == Ok(0));
    // Seeded random: in-range inodes/offsets never
    // panic; above-limit inodes always refuse.
    check("seeded-random", {
        let mut s = 0x9E3779B9u32; let mut ok = true;
        for _ in 0..128 {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            let inode = (s >> 8) as u64 % 16;
            let off = ((s >> 16) as u64) * 37 % 4096;
            let _ = fs.read(INode::new(inode), off, &mut buf);
            let huge = (1u64 << 32) + (s as u64);
            ok &= fs.read(INode::new(huge), 0, &mut buf)
                == Err(FsError::InvalidArgument);
            ok &= fs.read_dir(INode::new(huge)) == Err(FsError::InvalidArgument);
        }
        ok
    });
    println!("ALL {pass} CHECKS PASS");
}
