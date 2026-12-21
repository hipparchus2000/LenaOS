//! Host regression tests for Rattle round 34
//! fat32-write bug merge-back. Bugs reproduced
//! pre-fix (see README round 34): huge INode
//! (>u32::MAX) truncated to a low cluster in trait
//! write/create/remove; write_file over a directory
//! converted it to a file and freed its chain;
//! allocation trusted FAT size over disk size and
//! leaked on error paths; cyclic chain free
//! double-counted, root cluster could be freed;
//! LFN alias duplication / stale LFN / LFN across
//! a cluster boundary inherited; rename case-cycle;
//! fs_write huge-offset/size truncation, stale
//! sparse gaps, empty-write extension.
//! Real kernel module included with host stubs.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round34_fat32_write_host_test.rs \
//!     -o /tmp/r34_test && timeout 60 /tmp/r34_test
//! Boundary method (Jeff): limit-1/limit/limit+1,
//! type extremes (0, u64::MAX) and halfway points.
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

use fat32::Fat32Fs;
use fs::{FileSystem, FileType, FsError, INode};
use std::sync::{Arc, Mutex as StdMutex};

struct MemDev { img: Arc<StdMutex<Vec<u8>>>, blocks: u64 }
impl storage::BlockDevice for MemDev {
    fn name(&self) -> &str { "mem" }
    fn block_size(&self) -> usize { 512 }
    fn block_count(&self) -> u64 { self.blocks }
    fn read_blocks(&self, start: u64, count: usize, buf: &mut [u8])
        -> Result<(), storage::StorageError> {
        let img = self.img.lock().unwrap();
        let s = (start as usize).checked_mul(512).ok_or(storage::StorageError::Io)?;
        let n = count.checked_mul(512).ok_or(storage::StorageError::Io)?;
        if buf.len() < n || s.checked_add(n).map_or(true, |e| e > img.len()) {
            return Err(storage::StorageError::Io);
        }
        buf[..n].copy_from_slice(&img[s..s + n]);
        Ok(())
    }
    fn write_blocks(&self, start: u64, count: usize, buf: &[u8])
        -> Result<(), storage::StorageError> {
        let mut img = self.img.lock().unwrap();
        let s = (start as usize).checked_mul(512).ok_or(storage::StorageError::Io)?;
        let n = count.checked_mul(512).ok_or(storage::StorageError::Io)?;
        if buf.len() < n || s.checked_add(n).map_or(true, |e| e > img.len()) {
            return Err(storage::StorageError::Io);
        }
        img[s..s + n].copy_from_slice(&buf[..n]);
        Ok(())
    }
    fn flush(&self) -> Result<(), storage::StorageError> { Ok(()) }
}

const EOF: u32 = 0x0FFFFFFF;
fn wr16(img: &mut [u8], off: usize, v: u16) { img[off..off + 2].copy_from_slice(&v.to_le_bytes()); }
fn wr32(img: &mut [u8], off: usize, v: u32) { img[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
fn rd32(img: &[u8], off: usize) -> u32 { u32::from_le_bytes(img[off..off + 4].try_into().unwrap()) }
fn coff(c: u32) -> usize { (c as usize + 2) * 512 }
fn set_fat(img: &mut [u8], c: u32, v: u32) {
    wr32(img, 1024 + c as usize * 4, v);
    wr32(img, 1536 + c as usize * 4, v);
}
fn fat_val(img: &[u8], c: u32) -> u32 { rd32(img, 1024 + c as usize * 4) }
fn entry(img: &mut [u8], cluster: u32, slot: usize, name: &[u8; 11], attrs: u8, start: u32, size: u32) {
    let o = coff(cluster) + slot * 32;
    img[o..o + 11].copy_from_slice(name);
    img[o + 11] = attrs;
    wr16(img, o + 20, (start >> 16) as u16);
    wr16(img, o + 26, start as u16);
    wr32(img, o + 28, size);
}
fn slot_start(img: &[u8], cluster: u32, s: usize) -> u32 {
    let b = &img[coff(cluster) + s * 32..coff(cluster) + s * 32 + 32];
    ((u16::from_le_bytes([b[20], b[21]]) as u32) << 16)
        | u16::from_le_bytes([b[26], b[27]]) as u32
}
fn lfn_checksum(short: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for &b in short { sum = ((sum & 1) << 7).wrapping_add(sum >> 1).wrapping_add(b); }
    sum
}
fn lfn_entry(img: &mut [u8], cluster: u32, s: usize, name: &str, short: &[u8; 11]) {
    let o = coff(cluster) + s * 32;
    let chars: Vec<u16> = name.encode_utf16().collect();
    img[o] = 0x41;
    img[o + 11] = 0x0F;
    img[o + 13] = lfn_checksum(short);
    for (i, off) in [(0usize, 1usize), (1, 3), (2, 5), (3, 7), (4, 9),
                     (5, 14), (6, 16), (7, 18), (8, 20), (9, 22), (10, 24),
                     (11, 28), (12, 30)] {
        let v = if i < chars.len() { chars[i] } else if i == chars.len() { 0 } else { 0xFFFF };
        wr16(img, o + off, v);
    }
}
fn fill_dummies(img: &mut [u8], cluster: u32, from: usize, to: usize) {
    for i in from..to {
        let name = format!("DUMMY{:02} TXT", i);
        entry(img, cluster, i, name.as_bytes().try_into().unwrap(), 0x20, 0, 0);
    }
}
// Layout as differential: 512B clusters, reserved 2, 2 FATs
// of 1 sector, data sector 4, cluster c at byte (c+2)*512,
// 64 sectors total (data clusters 2..=61, FAT has 128
// entries), root 2: HELLO.TXT cluster 3, SUB cluster 4
// containing NEST.TXT cluster 5.
fn base_image() -> Vec<u8> {
    let mut img = vec![0u8; 64 * 512];
    wr16(&mut img, 11, 512);
    img[13] = 1;
    wr16(&mut img, 14, 2);
    img[16] = 2;
    wr32(&mut img, 32, 64);
    wr32(&mut img, 36, 1);
    wr32(&mut img, 44, 2);
    wr16(&mut img, 48, 1);
    img[66] = 0x29;
    wr32(&mut img, 512, 0x41615252);
    wr32(&mut img, 512 + 484, 0x61417272);
    wr32(&mut img, 512 + 488, 999);
    wr32(&mut img, 512 + 492, 999);
    img[512 + 510] = 0x55; img[512 + 511] = 0xAA;
    set_fat(&mut img, 0, 0xFFFFFFF8);
    set_fat(&mut img, 1, 0xFFFFFFFF);
    for c in 2..=5 { set_fat(&mut img, c, EOF); }
    entry(&mut img, 2, 0, b"HELLO   TXT", 0x20, 3, 5);
    entry(&mut img, 2, 1, b"SUB        ", 0x10, 4, 0);
    entry(&mut img, 4, 0, b".          ", 0x10, 4, 0);
    entry(&mut img, 4, 1, b"..         ", 0x10, 2, 0);
    entry(&mut img, 4, 2, b"NEST    TXT", 0x20, 5, 4);
    img[coff(3)..coff(3) + 5].copy_from_slice(b"hello");
    img[coff(5)..coff(5) + 4].copy_from_slice(b"nest");
    img
}
fn mount(img: Vec<u8>) -> (Arc<Fat32Fs>, Arc<StdMutex<Vec<u8>>>) {
    let shared = Arc::new(StdMutex::new(img));
    let blocks = (shared.lock().unwrap().len() / 512) as u64;
    let dev = Box::new(MemDev { img: Arc::clone(&shared), blocks });
    (Arc::new(Fat32Fs::new(dev).unwrap()), shared)
}
fn snap(shared: &Arc<StdMutex<Vec<u8>>>) -> Vec<u8> { shared.lock().unwrap().clone() }
fn fsinfo(img: &[u8]) -> (u32, u32) { (rd32(img, 512 + 488), rd32(img, 512 + 492)) }

fn main() {
    let mut pass = 0;
    let mut total = 0;
    let mut check = |name: &str, ok: bool| {
        total += 1;
        if ok { pass += 1; println!("PASS {name}"); } else { println!("FAIL {name}"); }
    };
    const HUGE: u64 = 1 << 32;

    // Huge INode must not alias a low cluster in write/create/remove.
    let (fs, shared) = mount(base_image());
    check("huge-inode-write-create-remove",
        fs.write(INode::new(HUGE + 3), 0, b"XXXXX") == Err(FsError::InvalidArgument)
        && fs.create(INode::new(HUGE + 2), "evil.txt", FileType::Regular)
            == Err(FsError::InvalidArgument)
        && fs.remove(INode::new(HUGE + 2), "hello.txt") == Err(FsError::InvalidArgument)
        && fs.write(INode::new(u64::MAX), 0, b"x") == Err(FsError::InvalidArgument)
        && fs.read_file("hello.txt").unwrap() == b"hello"
        && fs.list_dir("/").unwrap() == ["hello.txt", "sub"]
        && fat_val(&snap(&shared), 6) == 0);

    // write_file over a directory refuses, directory intact.
    let (fs, shared) = mount(base_image());
    check("write-over-directory-refused",
        fs.write_file("sub", b"now a file") == Err(FsError::IsDirectory)
        && fs.read_file("sub/nest.txt").unwrap() == b"nest"
        && fat_val(&snap(&shared), 4) == EOF);

    // Allocation capped at disk data clusters, no leak.
    let mut img = base_image();
    for c in 2..=61 { set_fat(&mut img, c, EOF); }
    let (fs, shared) = mount(img);
    let r = fs.write_file("new.txt", b"0123456789");
    let img = snap(&shared);
    check("alloc-capped-at-disk", r == Err(FsError::NoSpace)
        && fat_val(&img, 62) == 0
        && fs.list_dir("/").unwrap() == ["hello.txt", "sub"]);

    // Cyclic chain free counts each cluster once (free 55 -> 57).
    let mut img = base_image();
    set_fat(&mut img, 3, 6);
    set_fat(&mut img, 6, 3);
    let (fs, shared) = mount(img);
    fs.delete_file("hello.txt").unwrap();
    let img = snap(&shared);
    check("free-cycle-counts-once", fat_val(&img, 3) == 0
        && fat_val(&img, 6) == 0 && fsinfo(&img).0 == 57);

    // Deleting a file pointing at the root must not free root.
    let mut img = base_image();
    entry(&mut img, 2, 0, b"HELLO   TXT", 0x20, 2, 5);
    let (fs, shared) = mount(img);
    fs.delete_file("hello.txt").unwrap();
    check("delete-does-not-free-root", fat_val(&snap(&shared), 2) == EOF
        && fs.list_dir("/").unwrap() == ["sub"]);

    // LFN alias overwrite: no duplicate, stale LFN cleared.
    let mut img = base_image();
    lfn_entry(&mut img, 2, 2, "hello.html", b"HELLO   HTM");
    entry(&mut img, 2, 3, b"HELLO   HTM", 0x20, 6, 4);
    set_fat(&mut img, 6, EOF);
    img[coff(6)..coff(6) + 4].copy_from_slice(b"html");
    let (fs, _s) = mount(img);
    fs.write_file("hello.htm", b"new!").unwrap();
    check("lfn-alias-overwrite-no-duplicate",
        fs.list_dir("/").unwrap() == ["hello.txt", "sub", "hello.htm"]
        && fs.read_file("hello.htm").unwrap() == b"new!");

    // LFN across a cluster boundary cleared on delete.
    let mut img = base_image();
    fill_dummies(&mut img, 2, 2, 15);
    lfn_entry(&mut img, 2, 15, "ghost.txt", b"GHOST   TXT");
    set_fat(&mut img, 2, 6);
    set_fat(&mut img, 6, EOF);
    entry(&mut img, 6, 0, b"GHOST   TXT", 0x20, 7, 5);
    set_fat(&mut img, 7, EOF);
    img[coff(7)..coff(7) + 5].copy_from_slice(b"ghost");
    let (fs, _s) = mount(img);
    fs.delete_file("ghost.txt").unwrap();
    fs.write_file("newfile.txt", b"newdata").unwrap();
    check("lfn-across-cluster-cleared",
        fs.list_dir("/").unwrap().contains(&"newfile.txt".to_string())
        && !fs.list_dir("/").unwrap().contains(&"ghost.txt".to_string())
        && fs.read_file("newfile.txt").unwrap() == b"newdata");

    // LFN with wrong checksum does not attach.
    let mut img = base_image();
    lfn_entry(&mut img, 2, 2, "longfile.txt", b"LONGFI~1TXT");
    img[coff(2) + 2 * 32 + 13] ^= 0xFF;
    entry(&mut img, 2, 3, b"LONGFI~1TXT", 0x20, 6, 4);
    set_fat(&mut img, 6, EOF);
    let (fs, _s) = mount(img);
    check("lfn-bad-checksum-ignored",
        fs.list_dir("/").unwrap() == ["hello.txt", "sub", "longfi~1.txt"]);

    // LFN order 0 after a complete sequence (prove
    // iteration 2): underflowed order_num - 1; now
    // dropped, file lists under its 8.3 name.
    let mut img = base_image();
    lfn_entry(&mut img, 2, 2, "longfile.txt", b"LONGFI~1TXT");
    lfn_entry(&mut img, 2, 3, "longfile.txt", b"LONGFI~1TXT");
    img[coff(2) + 3 * 32] = 0x20;
    entry(&mut img, 2, 4, b"LONGFI~1TXT", 0x20, 6, 4);
    set_fat(&mut img, 6, EOF);
    let (fs, _s) = mount(img);
    check("lfn-order-zero-dropped",
        fs.list_dir("/").unwrap() == ["hello.txt", "sub", "longfi~1.txt"]);

    // Rename: case-variant subtree refused, case-only ok,
    // moved directory's .. updated (0 for root parent).
    let (fs, _shared) = mount(base_image());
    check("rename-case-subtree-refused",
        fs.rename_file("sub", "SUB/inner") == Err(FsError::InvalidArgument)
        && fs.read_file("sub/nest.txt").unwrap() == b"nest");
    check("rename-case-only-ok", fs.rename_file("hello.txt", "HELLO.TXT").is_ok()
        && fs.read_file("hello.txt").unwrap() == b"hello");
    let (fs, shared) = mount(base_image());
    fs.create_dir("sub/inner").unwrap();
    fs.rename_file("sub/inner", "inner").unwrap();
    let img = snap(&shared);
    let inner_cluster = slot_start(&img, 2, 2);
    check("rename-dir-dotdot-updated", slot_start(&img, inner_cluster, 1) == 0
        && fs.list_dir("inner").unwrap().is_empty());

    // create_dir .. is 0 under root, parent cluster under sub.
    let (fs, shared) = mount(base_image());
    fs.create_dir("docs").unwrap();
    fs.create_dir("sub/inner").unwrap();
    let img = snap(&shared);
    check("create-dir-dotdot", slot_start(&img, 6, 1) == 0
        && slot_start(&img, 7, 1) == 4);

    // fs_write guards: huge offset, size overflow, root,
    // freed cluster; empty write does not extend; sparse
    // gap is zeroed, not stale bytes.
    let mut img = base_image();
    for b in &mut img[coff(7)..coff(7) + 512] { *b = 0xAA; }
    let (fs, shared) = mount(img);
    check("fs-write-guards",
        fs.write(INode::new(3), u64::MAX, b"x") == Err(FsError::InvalidArgument)
        && fs.write(INode::new(3), 1 << 32, b"x") == Err(FsError::InvalidArgument)
        && fs.write(INode::new(3), (1 << 32) - 1, b"xx") == Err(FsError::InvalidArgument)
        && fs.write(INode::new(2), 0, b"XXXX") == Err(FsError::InvalidArgument)
        && fs.write(INode::new(6), 0, b"XXXX") == Err(FsError::InvalidArgument)
        && fs.write(INode::new(3), 1024, b"") == Ok(0)
        && fat_val(&snap(&shared), 6) == 0
        && fs.read_file("hello.txt").unwrap() == b"hello");
    let mut img = base_image();
    for b in &mut img[coff(7)..coff(7) + 512] { *b = 0xAA; }
    let (fs, _s) = mount(img);
    let ino = fs.create(INode::new(2), "sparse.bin", FileType::Regular).unwrap();
    fs.write(ino, 600, b"END").unwrap();
    let got = fs.read_file("sparse.bin").unwrap();
    check("fs-write-sparse-zeroed", got.len() == 603
        && got[512..600].iter().all(|b| *b == 0)
        && &got[600..] == b"END");

    // Directory-slot extension failure rolls back the data chain.
    let mut img = base_image();
    fill_dummies(&mut img, 2, 2, 16);
    for c in 2..=61 { if c != 6 { set_fat(&mut img, c, EOF); } }
    let (fs, shared) = mount(img);
    let r = fs.write_file("new.txt", b"data");
    check("dir-extension-failure-rollback", r == Err(FsError::NoSpace)
        && fat_val(&snap(&shared), 6) == 0);

    // Old entry pointing at a free cluster that becomes the
    // new chain: freeing the old chain must not free the new.
    let mut img = base_image();
    entry(&mut img, 2, 0, b"HELLO   TXT", 0x20, 6, 5);
    let (fs, shared) = mount(img);
    fs.write_file("hello.txt", b"newdata").unwrap();
    check("old-chain-alias-new-chain", fs.read_file("hello.txt").unwrap() == b"newdata"
        && fat_val(&snap(&shared), 6) == EOF);

    // Trait create/remove parent validation + name cap.
    let (fs, _s) = mount(base_image());
    check("trait-parent-validation",
        fs.create(INode::new(0), "x.txt", FileType::Regular) == Err(FsError::InvalidArgument)
        && fs.create(INode::new(1), "x.txt", FileType::Regular) == Err(FsError::InvalidArgument)
        && fs.create(INode::new(EOF as u64), "x.txt", FileType::Regular)
            == Err(FsError::InvalidArgument)
        && fs.remove(INode::new(0), "hello.txt") == Err(FsError::InvalidArgument)
        && fs.remove(INode::new(2), &"a".repeat(2000)) == Err(FsError::InvalidArgument)
        && fs.read_file("hello.txt").unwrap() == b"hello");

    // Mount refuses total_sectors past the device and a
    // root cluster past the data area.
    let shared = Arc::new(StdMutex::new(base_image()));
    let dev = Box::new(MemDev { img: Arc::clone(&shared), blocks: 32 });
    check("mount-total-past-device-refused", Fat32Fs::new(dev).is_err());
    let mut img = base_image();
    wr32(&mut img, 44, 100);
    let shared = Arc::new(StdMutex::new(img));
    let dev = Box::new(MemDev { img: shared, blocks: 64 });
    check("mount-root-past-data-refused", Fat32Fs::new(dev).is_err());

    // Stream writer larger than free space refused up front.
    let (fs, shared) = mount(base_image());
    check("stream-over-free-refused",
        matches!(fs.create_stream_writer("big.bin", 60 * 512), Err(FsError::NoSpace))
        && fat_val(&snap(&shared), 6) == 0);

    // Cyclic directory chain: slot search terminates with error.
    let mut img = base_image();
    fill_dummies(&mut img, 2, 2, 16);
    set_fat(&mut img, 2, 6);
    set_fat(&mut img, 6, 2);
    fill_dummies(&mut img, 6, 0, 16);
    let (fs, _s) = mount(img);
    check("cyclic-dir-slot-terminates", fs.write_file("new.txt", b"x").is_err());

    // Cyclic file chain + huge fs_write offset terminates.
    let mut img = base_image();
    set_fat(&mut img, 3, 6);
    set_fat(&mut img, 6, 3);
    let (fs, _s) = mount(img);
    check("fs-write-cyclic-huge-offset",
        fs.write(INode::new(3), 1 << 40, b"x") == Err(FsError::InvalidArgument));

    println!("{pass}/{total} passed");
    assert_eq!(pass, total);
}
