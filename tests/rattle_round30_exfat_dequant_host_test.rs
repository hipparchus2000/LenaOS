//! Host regression tests for Rattle round 30
//! exfat-read + dequant bug merge-back. Bugs reproduced
//! pre-fix in stripped Rust (overflow-checks on):
//!   dequant: short xsums panicked, BF16 three messages,
//!     short block panicked, dot order pin failed (SSE2
//!     vs multiacc), row length products unchecked.
//!   exfat: absurd bitmap/upcase DataLength aborted on
//!     Vec::with_capacity(len), fs_read/paged cyclic
//!     walks unbounded, paged index u64->u32 truncation,
//!     nclusters u32 truncation.
//! Real kernel modules included with host stubs.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round30_exfat_dequant_host_test.rs \
//!     -o /tmp/r30_test && timeout 60 /tmp/r30_test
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

#[path = "../kernel/src/common/ai"]
pub mod ai {
    pub mod gguf {
        pub fn ggml_block(ty: u32) -> Option<(u64, u64)> {
            Some(match ty {
                0 => (1, 4), 1 => (1, 2), 2 => (32, 18), 3 => (32, 20),
                6 => (32, 22), 7 => (32, 24), 8 => (32, 34), 9 => (32, 36),
                10 => (256, 84), 11 => (256, 110), 12 => (256, 144),
                13 => (256, 176), 14 => (256, 210), 15 => (256, 292),
                30 => (1, 2), _ => return None,
            })
        }
    }
    pub mod math {
        pub fn f16_to_f32(h: u16) -> f32 {
            let sign = ((h >> 15) & 1) as u32;
            let exp = ((h >> 10) & 0x1F) as u32;
            let mant = (h & 0x3FF) as u32;
            let bits = if exp == 0 {
                if mant == 0 { sign << 31 } else {
                    let mut e = 0u32; let mut m = mant;
                    for _ in 0..10 { if m & 0x400 == 0 { m <<= 1; e += 1; } }
                    (sign << 31) | ((127 - 14 - e) << 23) | ((m & 0x3FF) << 13)
                }
            } else if exp == 31 {
                (sign << 31) | (0xFF << 23) | (mant << 13)
            } else {
                (sign << 31) | ((exp + 112) << 23) | (mant << 13)
            };
            f32::from_bits(bits)
        }
    }
    pub mod matmul {
        pub fn dot(a: &[f32], b: &[f32]) -> f32 {
            let n = a.len().min(b.len());
            let mut s = 0.0f32;
            for i in 0..n { s += a[i] * b[i]; }
            s
        }
        pub fn sum_f32(a: &[f32]) -> f32 { a.iter().sum() }
    }
    #[path = "dequant.rs"]
    pub mod dequant;
}

use exfat::ExFatFs;
use fs::{FileSystem, FsError, INode};
use storage::{BlockDevice, StorageError};

struct ImageDev(std::sync::Mutex<Vec<u8>>);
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
fn mount(img: Vec<u8>) -> ExFatFs {
    ExFatFs::new(Box::new(ImageDev(std::sync::Mutex::new(img)))).unwrap()
}
fn mount_err(img: Vec<u8>) -> Option<FsError> {
    ExFatFs::new(Box::new(ImageDev(std::sync::Mutex::new(img)))).err()
}

const HEAP: usize = 40;
fn coff(c: u32) -> usize { (HEAP + (c as usize - 2)) * 512 }
fn wr16(img: &mut [u8], off: usize, v: u16) { img[off..off + 2].copy_from_slice(&v.to_le_bytes()); }
fn wr32(img: &mut [u8], off: usize, v: u32) { img[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
fn wr64(img: &mut [u8], off: usize, v: u64) { img[off..off + 8].copy_from_slice(&v.to_le_bytes()); }
fn units(s: &str) -> Vec<u16> { s.encode_utf16().collect() }

fn fat_set(img: &mut [u8], cluster: u32, v: u32) {
    wr32(img, 24 * 512 + cluster as usize * 4, v);
}
fn write_root(img: &mut [u8], mut off: usize, bytes: &[u8]) {
    for &b in bytes {
        let c = [2u32, 16, 17][off / 512];
        img[coff(c) + off % 512] = b;
        off += 1;
    }
}
fn append_root(img: &mut [u8], bytes: &[u8]) { write_root(img, 992, bytes); }

fn upcase_bytes(custom: &[(u16, u16)], zero_run_prefix: bool) -> Vec<u8> {
    let mut table: Vec<u16> = (0..65536u32).map(|c| {
        if (0x61..=0x7A).contains(&c) { (c - 32) as u16 } else { c as u16 }
    }).collect();
    for &(cp, up) in custom { table[cp as usize] = up; }
    let mut words: Vec<u16> = Vec::new();
    if zero_run_prefix { words.extend([0xFFFF, 0]); }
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
    e[4..8].copy_from_slice(&0xDEADBEEFu32.to_le_bytes()); // TableChecksum garbage
    e[20..24].copy_from_slice(&first.to_le_bytes());
    e[24..32].copy_from_slice(&len.to_le_bytes());
    e
}
fn label_entry(units: &[u16], count: u8) -> Vec<u8> {
    let mut e = vec![0u8; 32];
    e[0] = 0x83;
    e[1] = count;
    for (k, u) in units.iter().take(11).enumerate() {
        e[2 + k * 2..4 + k * 2].copy_from_slice(&u.to_le_bytes());
    }
    e
}
fn file_set(name: &[u16], attrs: u16, flags: u8, first: u32, data_len: u64, valid_len: u64) -> Vec<u8> {
    let name_entries = name.len().div_ceil(15);
    let mut out = vec![0u8; (2 + name_entries) * 32];
    out[0] = 0x85;
    out[1] = (1 + name_entries) as u8;
    out[2..4].copy_from_slice(&0xBEEFu16.to_le_bytes()); // SetChecksum garbage
    out[4..6].copy_from_slice(&attrs.to_le_bytes());
    out[8..12].copy_from_slice(&0xFFFFFFFFu32.to_le_bytes()); // timestamps garbage
    let s = 32;
    out[s] = 0xC0;
    out[s + 1] = flags;
    out[s + 3] = name.len() as u8;
    out[s + 4..s + 6].copy_from_slice(&0x1234u16.to_le_bytes()); // NameHash garbage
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

fn base_image() -> Vec<u8> {
    let mut img = vec![0u8; 168 * 512];
    img[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
    img[3..11].copy_from_slice(b"EXFAT   ");
    wr64(&mut img, 72, 168); // volume_length
    wr32(&mut img, 80, 24); // fat_offset
    wr32(&mut img, 84, 8); // fat_length
    wr32(&mut img, 88, HEAP as u32); // heap_offset
    wr32(&mut img, 92, 128); // cluster_count
    wr32(&mut img, 96, 2); // root_cluster
    img[108] = 9; // bytes_per_sector_shift
    img[109] = 0; // sectors_per_cluster_shift
    img[110] = 2; // number_of_fats
    img[112] = 50; // percent_in_use
    img[510] = 0x55;
    img[511] = 0xAA;
    for b in &mut img[32 * 512..40 * 512] { *b = 0xFF; } // second FAT garbage
    for (c, v) in [(0, 0xFFFFFFF8), (1, 0xFFFFFFFF), (2, 16), (3, 0xFFFFFFFF),
                   (4, 0xFFFFFFFF), (5, 0xFFFFFFFF), (6, 0xFFFFFFFF), (7, 0xFFFFFFFF),
                   (8, 0xFFFFFFFF), (9, 0xFFFFFFFF), (10, 11), (11, 0xFFFFFFFF),
                   (13, 0xFFFFFFFF), (14, 0xFFFFFFFF), (15, 0xFFFFFFFF), (16, 17),
                   (17, 0xFFFFFFFF), (128, 129), (129, 0xFFFFFFFF)] {
        fat_set(&mut img, c, v);
    }
    // Root directory stream.
    let mut root = Vec::new();
    root.extend(sys_entry(0x81, 3, 16)); // bitmap
    let up = upcase_bytes(&[], false);
    root.extend(sys_entry(0x82, 4, up.len() as u64)); // upcase
    root.extend(label_entry(&units("LENA"), 4));
    root.extend(file_set(&units("hello.txt"), 0x20, 1, 5, 17, 17));
    root.extend(file_set(&units("sub"), 0x10, 1, 6, 512, 512));
    root.extend(file_set(&units("contig.bin"), 0x20, 3, 8, 700, 700)); // NoFatChain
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
    // Bitmap + upcase data.
    img[coff(3)..coff(3) + 16].copy_from_slice(&[0xFF; 16]);
    img[coff(4)..coff(4) + up.len()].copy_from_slice(&up);
    // Subdirectory + file data.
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
fn main() {
    let mut pass = 0;
    let mut check = |name: &str, ok: bool| {
        if !ok { println!("FAIL {name}"); } assert!(ok); pass += 1; println!("PASS {name}");
    };
    use ai::dequant::*;
    // dequant boundaries
    check("row-bytes-max-cols", row_bytes(0, 1048575) == Some(4194300)
        && row_bytes(0, 1048576) == Some(4194304)
        && row_bytes(0, 1048577).is_none() && row_bytes(0, usize::MAX).is_none()
        && row_bytes(0, 524288) == Some(2097152) && row_bytes(u32::MAX, 32).is_none());
    check("xsums-short-err", dequant_dot_xsums(2, &[0; 18], &[1.0; 32], &[]) == Err("xsums too short")
        && dequant_dot_xsums(12, &[0; 144], &[1.0; 256], &[0.0; 7]) == Err("xsums too short")
        && dequant_dot_xsums(12, &[0; 144], &[1.0; 256], &[0.0; 8]).is_ok()
        && dequant_dot_multiacc(3, &[0; 20], &[1.0; 32], &[]) == Err("xsums too short"));
    check("bf16-one-message", dequant_row(30, &[0; 4], &mut [0.0; 2]) == Err("BF16 weights not supported")
        && dequant_dot(30, &[0; 4], &[1.0, 1.0]) == Err("BF16 weights not supported")
        && dequant_dot_scalar(30, &[0; 4], &[1.0, 1.0]) == Err("BF16 weights not supported")
        && dequant_dot_multiacc(30, &[0; 4], &[1.0, 1.0], &[]) == Err("BF16 weights not supported"));
    // Round 31: short block is Err (was round-30 no-op).
    check("block-short-err", {
        let mut o = [7.0f32; 256];
        dequant_q4k_block(&[0; 143], &mut o) == Err("block too short")
            && dequant_q6k_block(&[0; 210], &mut o[..255]) == Err("block too short")
            && dequant_q4_0_block(&[0; 17], &mut o[..32]) == Err("block too short")
            && dequant_q8_0_block(&[0; 34], &mut o[..31]) == Err("block too short")
            && o.iter().all(|&v| v == 7.0)
    });
    check("dequant-seeded-random", {
        let mut s = 0x12345678u32; let mut ok = true;
        for _ in 0..64 {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            let cols = ((s >> 8) as usize) % 1048577;
            ok &= row_bytes(0, cols) == Some(cols * 4);
        }
        ok
    });
    // exfat
    let fs = mount(base_image());
    check("exfat-read-basic", fs.read_file("/hello.txt").unwrap() == b"hello exfat world"
        && fs.list_dir("/").unwrap().len() == 8);
    let mut img = base_image();
    write_root(&mut img, 24, &(1u64 << 62).to_le_bytes());
    let mut img2 = base_image();
    write_root(&mut img2, 24, &529u64.to_le_bytes());
    let mut img3 = base_image();
    write_root(&mut img3, 32 + 24, &u64::MAX.to_le_bytes());
    let mut img4 = base_image();
    write_root(&mut img4, 32 + 24, &262145u64.to_le_bytes());
    check("absurd-system-length-refused",
        mount_err(img) == Some(FsError::InvalidFilesystem)
        && mount_err(img2) == Some(FsError::InvalidFilesystem)
        && mount_err(img3) == Some(FsError::InvalidFilesystem)
        && mount_err(img4) == Some(FsError::InvalidFilesystem));
    let mut buf = [0u8; 16];
    check("path-and-offset-caps",
        fs.read_file(&format!("/{}", "a".repeat(4095))) == Err(FsError::NotFound)
        && fs.read_file(&format!("/{}", "a".repeat(4096))) == Err(FsError::InvalidArgument)
        && fs.read_file(&"/a".repeat(128)) == Err(FsError::NotFound)
        && fs.read_file(&"/a".repeat(129)) == Err(FsError::InvalidArgument)
        && fs.read(INode::new(5), u64::MAX, &mut buf) == Ok(0)
        && fs.read(INode::new(5), 1u64 << 63, &mut buf) == Ok(0)
        && fs.lookup(fs.root(), &"a".repeat(1025)) == Err(FsError::InvalidArgument));
    // Round 30 prove: INode above u32::MAX truncated to
    // a low cluster in every trait op (2^32+5 read/wrote
    // cluster 5, 2^32+2 was the root for lookup/create/
    // remove/read_dir). All must refuse.
    check("huge-inode-refused",
        fs.read(INode::new(4294967301), 0, &mut buf) == Err(FsError::InvalidArgument)
        && fs.write(INode::new(4294967301), 0, b"x") == Err(FsError::InvalidArgument)
        && fs.lookup(INode::new(4294967298), "hello.txt") == Err(FsError::InvalidArgument)
        && fs.create(INode::new(4294967298), "new.txt", fs::FileType::Regular)
            == Err(FsError::InvalidArgument)
        && fs.remove(INode::new(4294967298), "hello.txt") == Err(FsError::InvalidArgument)
        && fs.read_dir(INode::new(4294967298)) == Err(FsError::InvalidArgument)
        && fs.read(INode::new(u64::MAX), 0, &mut buf) == Err(FsError::InvalidArgument));
    check("exfat-seeded-random-no-panic", {
        let mut s = 0x9E3779B9u32;
        for _ in 0..128 {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            let mut img = base_image();
            img[72 + ((s >> 16) % 40) as usize] = (s >> 24) as u8;
            let _ = mount_err(img);
        }
        true
    });
    println!("{pass} passed");
}
