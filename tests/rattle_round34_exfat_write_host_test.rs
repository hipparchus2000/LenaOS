//! Host regression tests for Rattle round 34 exfat-write
//! bug merge-back. Bugs reproduced pre-fix in stripped
//! Rust (overflow-checks on), fixed both sides (LenaOS
//! kernel/src/common/fs/exfat/mod.rs and Rattle
//! components/exfat-write):
//!   fs_write: huge INode alias (round 30, regression),
//!     invalid cluster 999 created FAT[999], root/bitmap
//!     cluster writable, huge offset on a cyclic chain
//!     walked ~2^64/bpc steps (hang), cyclic chain
//!     written round the cycle, extension past the
//!     volume allocated everything then failed.
//!   Directory mutation on cluster 0/invalid parent:
//!     extend_dir_chain wrote FAT[0]/FAT[999], leaked
//!     the extension + fs_create's file cluster.
//!   free_chain on an entry pointing at the root freed
//!     the root chain; alloc with a clear bitmap handed
//!     out the root cluster; bitmap/upcase entries
//!     aliasing root/each other mounted (flush_bitmap
//!     would overwrite the root directory).
//!   NoFatChain: delete/overwrite leaked the tail,
//!     rename stripped the flag (file unreadable).
//!   Rename subtree refusal was case-sensitive
//!     (/sub -> /SUB/inner orphaned the subtree).
//!   Short FAT: alloc marked the bitmap cache then
//!     failed IoError (cache/disk diverge).
//!   Stream/write alloc caps: absurd size allocated
//!     every free cluster before NoSpace rollback.
//!   Oversized SecondaryCount: new file appended past
//!     the set, Ok but invisible to the scan.
//!   Path/name length caps (split_parent/rename/
//!     validate_name/fs_remove allocated unbounded).
//! Spec-validity fixed 26 Dec 2026 both sides
//! (AllocationPossible, up-cased NameHash, directory
//! lengths, bitmap reconciliation, shared-chain free);
//! checks below. Boot sector still untouched.
//! Real kernel module included with host stubs.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round34_exfat_write_host_test.rs \
//!     -o /tmp/r34_test && timeout 60 /tmp/r34_test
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
pub mod mm { pub mod allocator { pub fn free_heap() -> u64 { 1 << 30 } } }

#[path = "../kernel/src/common/fs/exfat/mod.rs"]
pub mod exfat;

use exfat::ExFatFs;
use fs::{FileSystem, FileType, FsError, INode};
use std::sync::Arc;
use storage::{BlockDevice, StorageError};

struct ImageDev(Arc<std::sync::Mutex<Vec<u8>>>);
impl BlockDevice for ImageDev {
    fn name(&self) -> &str { "image" }
    fn block_size(&self) -> usize { 512 }
    fn block_count(&self) -> u64 { (self.0.lock().unwrap().len() / 512) as u64 }
    fn read_blocks(&self, start: u64, count: usize, buf: &mut [u8]) -> Result<(), StorageError> {
        let img = self.0.lock().unwrap();
        let s = (start as usize).checked_mul(512).ok_or(StorageError::Io)?;
        let n = count.checked_mul(512).ok_or(StorageError::Io)?;
        if buf.len() < n || s.checked_add(n).map_or(true, |e| e > img.len()) {
            return Err(StorageError::Io);
        }
        buf[..n].copy_from_slice(&img[s..s + n]);
        Ok(())
    }
    fn write_blocks(&self, start: u64, count: usize, buf: &[u8]) -> Result<(), StorageError> {
        let mut img = self.0.lock().unwrap();
        let s = (start as usize).checked_mul(512).ok_or(StorageError::Io)?;
        let n = count.checked_mul(512).ok_or(StorageError::Io)?;
        if buf.len() < n || s.checked_add(n).map_or(true, |e| e > img.len()) {
            return Err(StorageError::Io);
        }
        img[s..s + n].copy_from_slice(&buf[..n]);
        Ok(())
    }
    fn flush(&self) -> Result<(), StorageError> { Ok(()) }
}
type Shared = Arc<std::sync::Mutex<Vec<u8>>>;
fn mount(img: Vec<u8>) -> (ExFatFs, Shared) {
    let shared: Shared = Arc::new(std::sync::Mutex::new(img));
    let fs = ExFatFs::new(Box::new(ImageDev(shared.clone()))).unwrap();
    (fs, shared)
}
fn mount_err(img: Vec<u8>) -> Option<FsError> {
    let shared: Shared = Arc::new(std::sync::Mutex::new(img));
    ExFatFs::new(Box::new(ImageDev(shared))).err()
}
fn snap(s: &Shared) -> Vec<u8> { s.lock().unwrap().clone() }

const HEAP: usize = 40;
fn coff(c: u32) -> usize { (HEAP + (c as usize - 2)) * 512 }
fn wr32(img: &mut [u8], off: usize, v: u32) { img[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
fn wr64(img: &mut [u8], off: usize, v: u64) { img[off..off + 8].copy_from_slice(&v.to_le_bytes()); }
fn rd32(img: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([img[off], img[off + 1], img[off + 2], img[off + 3]])
}
fn units(s: &str) -> Vec<u16> { s.encode_utf16().collect() }
fn fat(img: &[u8], c: u32) -> u32 { rd32(img, 24 * 512 + c as usize * 4) }
fn fat_set(img: &mut [u8], cluster: u32, v: u32) {
    wr32(img, 24 * 512 + cluster as usize * 4, v);
}
fn bitmap_bit(img: &[u8], c: u32) -> bool {
    img[coff(3) + ((c - 2) as usize) / 8] & (1 << ((c - 2) % 8)) != 0
}
fn write_root(img: &mut [u8], mut off: usize, bytes: &[u8]) {
    for &b in bytes {
        let c = [2u32, 16, 17][off / 512];
        img[coff(c) + off % 512] = b;
        off += 1;
    }
}
fn append_root(img: &mut [u8], bytes: &[u8]) { write_root(img, 992, bytes); }

fn upcase_bytes() -> Vec<u8> {
    let table: Vec<u16> = (0..65536u32).map(|c| {
        if (0x61..=0x7A).contains(&c) { (c - 32) as u16 } else { c as u16 }
    }).collect();
    let mut words: Vec<u16> = Vec::new();
    let mut i = 0usize;
    while i < 65536 {
        if table[i] as usize == i {
            let start = i;
            while i < 65536 && table[i] as usize == i { i += 1; }
            let run = i - start;
            if run >= 3 { words.extend([0xFFFF, run as u16]); }
            else { for k in start..i { words.push(table[k]); } }
        } else { words.push(table[i]); i += 1; }
    }
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}
fn sys_entry(t: u8, first: u32, len: u64) -> Vec<u8> {
    let mut e = vec![0u8; 32];
    e[0] = t;
    e[20..24].copy_from_slice(&first.to_le_bytes());
    e[24..32].copy_from_slice(&len.to_le_bytes());
    e
}
fn file_set(name: &[u16], attrs: u16, flags: u8, first: u32, data_len: u64, valid_len: u64) -> Vec<u8> {
    let name_entries = name.len().div_ceil(15);
    let mut out = vec![0u8; (2 + name_entries) * 32];
    out[0] = 0x85;
    out[1] = (1 + name_entries) as u8;
    out[4..6].copy_from_slice(&attrs.to_le_bytes());
    let s = 32;
    out[s] = 0xC0;
    out[s + 1] = flags;
    out[s + 3] = name.len() as u8;
    out[s + 8..s + 16].copy_from_slice(&valid_len.to_le_bytes());
    out[s + 20..s + 24].copy_from_slice(&first.to_le_bytes());
    out[s + 24..s + 32].copy_from_slice(&data_len.to_le_bytes());
    for (k, chunk) in name.chunks(15).enumerate() {
        let e = 64 + k * 32;
        out[e] = 0xC1;
        for (j, u) in chunk.iter().enumerate() {
            out[e + 2 + j * 2..e + 4 + j * 2].copy_from_slice(&u.to_le_bytes());
        }
    }
    out
}
// Layout as the Rattle differential: 512B sectors/clusters,
// FAT at 24 (8 sectors x2), heap 40, 128 clusters (2..=129),
// root 2->16->17, bitmap 3, upcase 4, hello 5, sub 6,
// nested 7, contig 8-9 NoFatChain, chain 10->11, empty 0,
// valid 13, ghost deleted, long-name 14, cafe 15, top
// 128->129. 111 free, first free 12.
fn base_image() -> Vec<u8> {
    let mut img = vec![0u8; 168 * 512];
    img[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
    img[3..11].copy_from_slice(b"EXFAT   ");
    wr64(&mut img, 72, 168);
    wr32(&mut img, 80, 24);
    wr32(&mut img, 84, 8);
    wr32(&mut img, 88, HEAP as u32);
    wr32(&mut img, 92, 128);
    wr32(&mut img, 96, 2);
    img[108] = 9;
    img[109] = 0;
    img[110] = 2;
    img[112] = 50;
    img[510] = 0x55;
    img[511] = 0xAA;
    for b in &mut img[32 * 512..40 * 512] { *b = 0xFF; }
    for (c, v) in [(0, 0xFFFFFFF8), (1, 0xFFFFFFFF), (2, 16), (3, 0xFFFFFFFF),
                   (4, 0xFFFFFFFF), (5, 0xFFFFFFFF), (6, 0xFFFFFFFF), (7, 0xFFFFFFFF),
                   (8, 0xFFFFFFFF), (9, 0xFFFFFFFF), (10, 11), (11, 0xFFFFFFFF),
                   (13, 0xFFFFFFFF), (14, 0xFFFFFFFF), (15, 0xFFFFFFFF), (16, 17),
                   (17, 0xFFFFFFFF), (128, 129), (129, 0xFFFFFFFF)] {
        fat_set(&mut img, c, v);
    }
    let mut root = Vec::new();
    root.extend(sys_entry(0x81, 3, 16));
    let up = upcase_bytes();
    root.extend(sys_entry(0x82, 4, up.len() as u64));
    let mut label = vec![0u8; 32];
    label[0] = 0x83; label[1] = 4;
    for (k, u) in units("LENA").iter().enumerate() {
        label[2 + k * 2..4 + k * 2].copy_from_slice(&u.to_le_bytes());
    }
    root.extend(label);
    root.extend(file_set(&units("hello.txt"), 0x20, 1, 5, 17, 17));
    root.extend(file_set(&units("sub"), 0x10, 1, 6, 512, 512));
    root.extend(file_set(&units("contig.bin"), 0x20, 3, 8, 700, 700));
    root.extend(file_set(&units("chain.bin"), 0x20, 1, 10, 700, 700));
    root.extend(file_set(&units("empty.txt"), 0x20, 0, 0, 0, 0));
    root.extend(file_set(&units("valid.bin"), 0x20, 1, 13, 10, 3));
    let mut ghost = file_set(&units("ghost.txt"), 0x20, 1, 5, 17, 17);
    ghost[0] = 0x05; ghost[32] = 0x40; ghost[64] = 0x41;
    root.extend(ghost);
    root.extend(file_set(&units("a-very-long-file-name.txt"), 0x20, 1, 14, 4, 4));
    root.extend(file_set(&units("caf\u{e9}.txt"), 0x20, 1, 15, 4, 4));
    assert_eq!(root.len(), 992);
    write_root(&mut img, 0, &root);
    let mut bitmap = [0u8; 16];
    for c in [2u32, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 14, 15, 16, 17, 128, 129] {
        bitmap[((c - 2) as usize) / 8] |= 1 << ((c - 2) % 8);
    }
    img[coff(3)..coff(3) + 16].copy_from_slice(&bitmap);
    img[coff(4)..coff(4) + up.len()].copy_from_slice(&up);
    let sub = file_set(&units("nested.txt"), 0x20, 1, 7, 5, 5);
    img[coff(6)..coff(6) + sub.len()].copy_from_slice(&sub);
    img[coff(5)..coff(5) + 17].copy_from_slice(b"hello exfat world");
    img[coff(7)..coff(7) + 5].copy_from_slice(b"nest\n");
    for (c, b) in [(8, b'A'), (9, b'B'), (10, b'C'), (11, b'D'), (128, b'E'), (129, b'F')] {
        for x in &mut img[coff(c)..coff(c) + 512] { *x = b; }
    }
    img[coff(13)..coff(13) + 10].copy_from_slice(b"0123456789");
    img[coff(14)..coff(14) + 4].copy_from_slice(b"long");
    img[coff(15)..coff(15) + 4].copy_from_slice(b"cafe");
    img
}
fn root_flags(img: &[u8], name: &str) -> Option<u8> {
    // Scan root stream (2,16,17) for a live set by name.
    let mut stream = Vec::new();
    for c in [2u32, 16, 17] { stream.extend_from_slice(&img[coff(c)..coff(c) + 512]); }
    let mut i = 0usize;
    while i + 32 <= stream.len() && stream[i] != 0 {
        if stream[i] == 0x85 {
            let entries = 1 + stream[i + 1] as usize;
            let s = i + 32;
            let name_len = stream[s + 3] as usize;
            let mut got = Vec::new();
            for k in 2..entries {
                let e = i + k * 32;
                if e + 32 > stream.len() || stream[e] != 0xC1 { break; }
                for j in 0..15 {
                    if got.len() < name_len {
                        got.push(u16::from_le_bytes([stream[e + 2 + j * 2], stream[e + 3 + j * 2]]));
                    }
                }
            }
            if got == units(name) { return Some(stream[s + 1]); }
            i += entries * 32;
            continue;
        }
        if stream[i] == 0x05 { i += (1 + stream[i + 1] as usize) * 32; continue; }
        i += 32;
    }
    None
}

fn root_fields(img: &[u8], name: &str) -> Option<(u8, u16, u64, u64)> {
    let mut stream = Vec::new();
    for c in [2u32, 16, 17] { stream.extend_from_slice(&img[coff(c)..coff(c) + 512]); }
    let mut i = 0usize;
    while i + 32 <= stream.len() && stream[i] != 0 {
        if stream[i] == 0x85 {
            let entries = 1 + stream[i + 1] as usize;
            let st = i + 32;
            let name_len = stream[st + 3] as usize;
            let mut got = Vec::new();
            for k in 2..entries {
                let e = i + k * 32;
                if e + 32 > stream.len() || stream[e] != 0xC1 { break; }
                for j in 0..15 {
                    if got.len() < name_len {
                        got.push(u16::from_le_bytes([stream[e + 2 + j * 2], stream[e + 3 + j * 2]]));
                    }
                }
            }
            if got == units(name) {
                let rd64 = |o: usize| u64::from_le_bytes(stream[o..o + 8].try_into().unwrap());
                return Some((stream[st + 1],
                    u16::from_le_bytes([stream[st + 4], stream[st + 5]]),
                    rd64(st + 24), rd64(st + 8)));
            }
            i += entries * 32;
            continue;
        }
        if stream[i] == 0x05 { i += (1 + stream[i + 1] as usize) * 32; continue; }
        i += 32;
    }
    None
}
fn spec_hash(name: &str) -> u16 {
    // Up-cased (a-z table) NameHash, independent.
    units(name).iter().fold(0u16, |h, &u| {
        let up = if (0x61..=0x7A).contains(&u) { u - 32 } else { u };
        (((h & 1) << 15) | (h >> 1)).wrapping_add(up)
    })
}

fn main() {
    let mut pass = 0;
    let mut check = |name: &str, ok: bool| {
        if !ok { println!("FAIL {name}"); } assert!(ok); pass += 1; println!("PASS {name}");
    };

    // Huge INode must not alias a low cluster (round 30
    // regression, write/create/remove sites).
    let (fs, shared) = mount(base_image());
    let before = snap(&shared);
    check("huge-inode-write-create-remove",
        fs.write(INode::new(4294967296 + 5), 0, b"evil") == Err(FsError::InvalidArgument)
        && fs.create(INode::new(4294967296 + 2), "evil.txt", FileType::Regular)
            == Err(FsError::InvalidArgument)
        && fs.remove(INode::new(4294967296 + 2), "hello.txt") == Err(FsError::InvalidArgument)
        && fs.write(INode::new(u64::MAX), 0, b"x") == Err(FsError::InvalidArgument)
        && snap(&shared) == before
        && fs.read_file("/hello.txt").unwrap() == b"hello exfat world");

    // Invalid start cluster: no FAT[999] creation, no alloc.
    let (fs, shared) = mount(base_image());
    let before = snap(&shared);
    check("fs-write-invalid-cluster",
        fs.write(INode::new(999), 512, b"hi") == Err(FsError::InvalidArgument)
        && fs.write(INode::new(130), 0, b"hi") == Err(FsError::InvalidArgument)
        && fs.write(INode::new(0), 0, b"x") == Err(FsError::InvalidArgument)
        && fs.write(INode::new(1), 0, b"x") == Err(FsError::InvalidArgument)
        && snap(&shared) == before);
    // Boundary: cluster_count+1 = 129 is in range (top file
    // cluster), 130 is not (above).
    let (fs, _s) = mount(base_image());
    check("fs-write-top-cluster-ok", fs.write(INode::new(129), 0, b"Z").unwrap() == 1);

    // Root / bitmap / upcase clusters are not writable files.
    let (fs, shared) = mount(base_image());
    let before = snap(&shared);
    check("fs-write-system-cluster-refused",
        fs.write(INode::new(2), 0, b"XXXX") == Err(FsError::InvalidArgument)
        && fs.write(INode::new(3), 0, b"XXXX") == Err(FsError::InvalidArgument)
        && fs.write(INode::new(4), 0, b"XXXX") == Err(FsError::InvalidArgument)
        && snap(&shared) == before
        && fs.list_dir("").unwrap().contains(&"hello.txt".to_string()));

    // Zero / invalid parent: no FAT[0]/FAT[999] clobber, no leak.
    let (fs, shared) = mount(base_image());
    let before = snap(&shared);
    check("fs-create-zero-invalid-parent",
        fs.create(INode::new(0), "x.txt", FileType::Regular) == Err(FsError::InvalidArgument)
        && fs.create(INode::new(999), "x.txt", FileType::Regular) == Err(FsError::InvalidArgument)
        && fs.create(INode::new(3), "x.txt", FileType::Regular) == Err(FsError::InvalidArgument)
        && fs.remove(INode::new(0), "hello.txt") == Err(FsError::InvalidArgument)
        && snap(&shared) == before);
    let mut img0 = base_image();
    append_root(&mut img0, &file_set(&units("zdir"), 0x10, 0, 0, 0, 0));
    let (fs, shared) = mount(img0);
    let before = snap(&shared);
    check("write-into-zero-cluster-dir",
        fs.write_file("/zdir/x.txt", b"x").is_err()
        && snap(&shared) == before
        && fat(&snap(&shared), 0) == 0xFFFFFFF8);

    // Entry pointing at root/bitmap: delete refused, system
    // chain intact, entry still listed.
    let mut img0 = base_image();
    append_root(&mut img0, &file_set(&units("rootptr.bin"), 0x20, 1, 2, 512, 512));
    let (fs, shared) = mount(img0);
    let r = fs.delete_file("/rootptr.bin");
    let img = snap(&shared);
    check("delete-root-pointer-refused", r.is_err()
        && bitmap_bit(&img, 2) && bitmap_bit(&img, 16) && bitmap_bit(&img, 17)
        && fat(&img, 2) == 16 && fat(&img, 16) == 17
        && fs.list_dir("").unwrap().contains(&"rootptr.bin".to_string())
        && fs.read_file("/hello.txt").unwrap() == b"hello exfat world");
    let mut img0 = base_image();
    append_root(&mut img0, &file_set(&units("bmptr.bin"), 0x20, 1, 3, 16, 16));
    let (fs, shared) = mount(img0);
    check("delete-bitmap-pointer-refused", fs.delete_file("/bmptr.bin").is_err()
        && bitmap_bit(&snap(&shared), 3)
        && fs.write_file("/after.txt", b"ok").is_ok()
        && fs.read_file("/after.txt").unwrap() == b"ok");

    // Bitmap/upcase aliasing system clusters refuses mount.
    let mut img0 = base_image();
    write_root(&mut img0, 0, &sys_entry(0x81, 2, 16)); // bitmap = root
    let a = mount_err(img0);
    let mut img0 = base_image();
    write_root(&mut img0, 32, &sys_entry(0x82, 3, 100)); // upcase = bitmap
    let b = mount_err(img0);
    let mut img0 = base_image();
    write_root(&mut img0, 0, &sys_entry(0x81, 0, 16)); // bitmap = 0
    let c = mount_err(img0);
    let mut img0 = base_image();
    write_root(&mut img0, 32, &sys_entry(0x82, 130, 100)); // upcase past end
    let d = mount_err(img0);
    check("bitmap-upcase-alias-mount-refused",
        a == Some(FsError::InvalidFilesystem) && b == Some(FsError::InvalidFilesystem)
        && c == Some(FsError::InvalidFilesystem) && d == Some(FsError::InvalidFilesystem));

    // Clear bitmap: alloc skips root/bitmap/upcase.
    let mut img0 = base_image();
    for b in &mut img0[coff(3)..coff(3) + 16] { *b = 0; }
    let (fs, shared) = mount(img0);
    fs.write_file("/x.txt", b"destroy").unwrap();
    let img = snap(&shared);
    check("alloc-skips-system-clusters",
        &img[coff(2)..coff(2) + 7] != b"destroy"
        && fat(&img, 2) == 16
        && fs.read_file("/x.txt").unwrap() == b"destroy"
        && fs.list_dir("").unwrap().contains(&"hello.txt".to_string()));

    // NoFatChain delete/overwrite frees the whole tail;
    // rename preserves the flag and the file still reads.
    let (fs, shared) = mount(base_image());
    fs.delete_file("/contig.bin").unwrap();
    let img = snap(&shared);
    check("delete-contig-frees-tail", !bitmap_bit(&img, 8) && !bitmap_bit(&img, 9)
        && fat(&img, 8) == 0 && fat(&img, 9) == 0);
    let (fs, shared) = mount(base_image());
    fs.write_file("/contig.bin", b"new").unwrap();
    let img = snap(&shared);
    check("overwrite-contig-frees-tail", !bitmap_bit(&img, 8) && !bitmap_bit(&img, 9)
        && fs.read_file("/contig.bin").unwrap() == b"new");
    let (fs, shared) = mount(base_image());
    fs.rename_file("/contig.bin", "/moved.bin").unwrap();
    let img = snap(&shared);
    check("rename-contig-preserves-flag",
        root_flags(&img, "moved.bin").map_or(false, |f| f & 0x02 != 0)
        && fs.read_file("/moved.bin").unwrap().len() == 700);

    // Rename subtree refusal is case-insensitive.
    let (fs, _s) = mount(base_image());
    check("rename-subtree-case-refused",
        fs.rename_file("/sub", "/SUB/inner") == Err(FsError::InvalidArgument)
        && fs.rename_file("/sub", "/sub/inner") == Err(FsError::InvalidArgument)
        && fs.read_file("/sub/nested.txt").unwrap() == b"nest\n");

    // Short FAT: alloc past the cached FAT is NoSpace with
    // bitmap cache and disk in agreement (remount agrees).
    let mut img0 = base_image();
    wr32(&mut img0, 84, 1); // fat_length 1 sector = 128 entries
    for b in &mut img0[coff(3)..coff(3) + 16] { *b = 0xFF; }
    img0[coff(3) + 15] = 0x7F; // only cluster 129 free
    let (fs, shared) = mount(img0);
    let r = fs.write_file("/x.txt", b"x");
    let img = snap(&shared);
    check("short-fat-alloc-nospace-clean", r == Err(FsError::NoSpace)
        && !bitmap_bit(&img, 129)
        && fs.write_file("/y.txt", b"y") == Err(FsError::NoSpace));

    // Alloc caps upfront: absurd stream size / write size
    // is NoSpace with the image byte-identical (no alloc
    // churn, no mirrored FAT sector).
    let (fs, shared) = mount(base_image());
    let before = snap(&shared);
    let arc_fs = Arc::new(fs);
    let r1 = arc_fs.create_stream_writer("/big.bin", u64::MAX / 2).map(|_| ()).map_err(|e| e);
    let r2 = arc_fs.create_stream_writer("/big.bin", 128 * 512 + 1).map(|_| ()).map_err(|e| e);
    check("stream-absurd-size-upfront", r1 == Err(FsError::NoSpace)
        && r2 == Err(FsError::NoSpace) && snap(&shared) == before);
    // Boundary: exactly the free clusters (111) streams and
    // aborts clean; one cluster more is upfront NoSpace.
    let mut w = arc_fs.create_stream_writer("/full.bin", 111 * 512).unwrap();
    w.write_chunk(&vec![1u8; 111 * 512]).unwrap();
    w.abort();
    check("stream-free-boundary",
        arc_fs.create_stream_writer("/full.bin", 112 * 512).map(|_| ()).map_err(|e| e)
            == Err(FsError::NoSpace)
        && arc_fs.write_file("/after.txt", b"ok").is_ok());

    // Oversized SecondaryCount: writing a new file is
    // refused, not Ok-but-invisible; nothing leaks.
    let mut img0 = base_image();
    let mut swallow = file_set(&units("swallow.txt"), 0x20, 1, 14, 4, 4);
    swallow[1] = 20;
    append_root(&mut img0, &swallow);
    let (fs, shared) = mount(img0);
    let long = "z".repeat(40) + ".txt";
    let r = fs.write_file(&format!("/{long}"), b"z");
    let img = snap(&shared);
    check("oversized-secondary-write-refused", r.is_err()
        && !bitmap_bit(&img, 12)
        && fs.list_dir("").unwrap().contains(&"hello.txt".to_string())
        && !fs.list_dir("").unwrap().contains(&"swallow.txt".to_string()));

    // Path/name caps: limit-1/limit/limit+1 around the
    // 255-unit name and the 4096-byte path.
    let (fs, _s) = mount(base_image());
    check("name-boundaries",
        fs.write_file(&format!("/{}", "y".repeat(254)), b"m").is_ok()
        && fs.write_file(&format!("/{}", "y".repeat(255)), b"m").is_ok()
        && fs.write_file(&format!("/{}", "y".repeat(256)), b"m") == Err(FsError::InvalidArgument)
        && fs.write_file(&format!("/{}", "y".repeat(5000)), b"m") == Err(FsError::InvalidArgument)
        && fs.remove(INode::new(2), &"y".repeat(5000)) == Err(FsError::InvalidArgument)
        && fs.rename_file("/hello.txt", &format!("/{}", "y".repeat(5000)))
            == Err(FsError::InvalidArgument));

    // fs_write offset boundaries on a 1-cluster file
    // (hello, cluster 5): needed clusters vs volume (128)
    // and vs free space (111) checked before mutating.
    let (fs, shared) = mount(base_image());
    let before = snap(&shared);
    check("fs-write-offset-past-volume",
        fs.write(INode::new(5), 128 * 512, b"x") == Err(FsError::NoSpace)
        && fs.write(INode::new(5), u64::MAX - 10, b"0123456789abcdef") == Err(FsError::NoSpace)
        && fs.write(INode::new(5), u64::MAX, b"") == Err(FsError::NoSpace)
        && fs.write(INode::new(5), 112 * 512, b"x") == Err(FsError::NoSpace)
        && snap(&shared) == before);
    let (fs, _s) = mount(base_image());
    check("fs-write-offset-within-free",
        fs.write(INode::new(5), 511, b"xy").unwrap() == 2
        && fs.read_file("/hello.txt").unwrap().len() == 513);

    // Cyclic chain: fs_write refused before mutating, at
    // any offset (pre-fix: walked the cycle; huge offset
    // hung). Keep last: pre-fix this hangs, timeout is
    // the proof.
    let mut img0 = base_image();
    fat_set(&mut img0, 11, 10);
    let (fs, shared) = mount(img0);
    let before = snap(&shared);
    check("fs-write-cyclic-chain-refused",
        fs.write(INode::new(10), u64::MAX - 512, b"x") == Err(FsError::NoSpace)
        && fs.write(INode::new(10), 512 * 5, &vec![9u8; 600]) == Err(FsError::InvalidFilesystem)
        && fs.write(INode::new(10), 512 * 100000, b"x") == Err(FsError::NoSpace)
        && snap(&shared) == before);

    // 26 Dec 2026 metadata: AllocationPossible, up-cased
    // NameHash, directory lengths track the chain.
    let (fs, shared) = mount(base_image());
    fs.write_file("/new.txt", b"abc").unwrap();
    fs.write_file("/zero.txt", b"").unwrap();
    fs.create_dir("/d").unwrap();
    for i in 1..=6 {
        fs.write_file(&format!("/d/f{i}.txt"), b"x").unwrap();
    }
    let img = snap(&shared);
    check("spec-metadata-flags-hash-dirlen",
        root_fields(&img, "new.txt") == Some((1, spec_hash("new.txt"), 3, 3))
        && root_fields(&img, "zero.txt") == Some((0, spec_hash("zero.txt"), 0, 0))
        && root_fields(&img, "d") == Some((1, spec_hash("d"), 1024, 1024)));
    // Shared chain: deleting one set keeps the other's data.
    let mut img0 = base_image();
    append_root(&mut img0, &file_set(&units("alias.txt"), 0x20, 1, 5, 17, 17));
    let (fs, shared) = mount(img0);
    fs.delete_file("/hello.txt").unwrap();
    let kept = bitmap_bit(&snap(&shared), 5)
        && fs.read_file("/alias.txt").unwrap() == b"hello exfat world";
    fs.delete_file("/alias.txt").unwrap();
    check("delete-shared-chain-keeps-data",
        kept && !bitmap_bit(&snap(&shared), 5));
    // Clear bitmap reconciled at mount: live files intact.
    let mut img0 = base_image();
    for b in &mut img0[coff(3)..coff(3) + 16] { *b = 0; }
    let (fs, _s) = mount(img0);
    fs.write_file("/x.txt", b"destroy").unwrap();
    check("bitmap-reconciled-live-intact",
        fs.read_file("/hello.txt").unwrap() == b"hello exfat world"
        && fs.read_file("/contig.bin").unwrap().len() == 700
        && fs.read_file("/x.txt").unwrap() == b"destroy");

    // Seeded-random op sequence against a model, with
    // boundary sizes mixed in (Jeff method).
    let (fs, _s) = mount(base_image());
    let mut model: std::collections::BTreeMap<String, Vec<u8>> = Default::default();
    let mut s = 0x2545F491u32;
    let mut rnd = move || { s = s.wrapping_mul(1664525).wrapping_add(1013904223); s >> 8 };
    let sizes = [0usize, 1, 511, 512, 513, 1024, 1500];
    let mut ok = true;
    for step in 0..120 {
        let name = format!("/r{}.bin", rnd() % 6);
        match rnd() % 3 {
            0 => {
                let n = sizes[(rnd() as usize) % sizes.len()];
                let data: Vec<u8> = (0..n).map(|i| ((i + step) % 251) as u8).collect();
                if fs.write_file(&name, &data).is_ok() { model.insert(name, data); }
            }
            1 => {
                if fs.delete_file(&name).is_ok() { model.remove(&name); }
            }
            _ => {
                let dst = format!("/r{}.bin", rnd() % 6);
                if dst != name && fs.rename_file(&name, &dst).is_ok() {
                    if let Some(v) = model.remove(&name) { model.insert(dst, v); }
                }
            }
        }
        for (n, v) in &model {
            ok &= fs.read_file(n).map_or(false, |got| &got == v);
        }
    }
    check("seeded-random-ops", ok && fs.read_file("/hello.txt").unwrap() == b"hello exfat world");

    println!("ALL {pass} PASS");
}
