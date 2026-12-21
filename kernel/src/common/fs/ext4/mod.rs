// LENAOS-LINK: 717bd0d4-c8ec-51d6-bf01-257c494b8711 component=ext4-read area=ext4-read
// LENAOS-LINK: 58c23529-6df9-5822-b28b-0acf492c11c6 component=ext4-write area=ext4-write
//! ext4 filesystem — second-drive support (15 Dec 2026).
//!
//! The use case (Jeff): boot LenaOS from SD/USB, mount the Linux
//! NVMe's ext4 filesystem at `/linux`, browse/copy files both ways.
//! This is a from-scratch driver like the FAT32/exFAT ones; no
//! external crates.
//!
//! Read: extents (depth 0/1, deeper trees read recursively),
//! indirect-block files, linear + htree directories (lookup is a
//! linear scan, which is correct for both), symlinks (fast + slow,
//! resolved inside the mount), 64-bit block counts, 1K/2K/4K blocks.
//!
//! Write: create/overwrite/delete files, mkdir/rmdir, rename,
//! including insertion into htree-indexed directories (hash,
//! leaf split, index update) and full metadata_csum maintenance
//! (superblock, group descriptors, bitmaps, inodes, directory
//! blocks, extent-tree blocks, dx nodes) so Linux/e2fsck see a
//! consistent filesystem afterwards.
//!
//! Journal honesty: LenaOS does not replay or write the ext4
//! journal. Therefore:
//!   * If the filesystem needs journal recovery (RECOVER flag or a
//!     non-empty journal), or is not marked clean, it mounts
//!     READ-ONLY. Boot Linux and let it recover first.
//!   * Writes are ordered with flush barriers (data -> bitmaps ->
//!     inode/dir -> freed bitmaps -> superblock clean) and the
//!     superblock state is marked "errors" for the duration of
//!     each write operation, cleared only after the final flush.
//!     A crash/power cut mid-write therefore leaves a filesystem
//!     Linux will fsck on next mount — like ext2 — not a silently
//!     corrupt one. It is NOT crash-atomic like journaled ext4:
//!     the file being written may be lost or truncated.
//!   * Unknown incompat features, encryption, casefold, inline
//!     data, bigalloc and MMP filesystems are refused (mount or
//!     write, as noted in docs/EXT4.md) rather than guessed at.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use spin::Mutex;

use crate::fs::{FileSystem, FileType, FsError, FsResult, INode, Metadata, Permissions};
use crate::storage::BlockDevice;
use crate::println;

const EXT4_MAGIC: u16 = 0xEF53;
const EXTENT_MAGIC: u16 = 0xF30A;
const ROOT_INO: u32 = 2;

// feature_compat
const COMPAT_HAS_JOURNAL: u32 = 0x0004;
const COMPAT_DIR_INDEX: u32 = 0x0020;
// feature_incompat
const INCOMPAT_FILETYPE: u32 = 0x0002;
const INCOMPAT_RECOVER: u32 = 0x0004;
const INCOMPAT_JOURNAL_DEV: u32 = 0x0008;
const INCOMPAT_META_BG: u32 = 0x0010;
const INCOMPAT_EXTENTS: u32 = 0x0040;
const INCOMPAT_64BIT: u32 = 0x0080;
const INCOMPAT_MMP: u32 = 0x0100;
const INCOMPAT_FLEX_BG: u32 = 0x0200;
const INCOMPAT_EA_INODE: u32 = 0x0400;
const INCOMPAT_DIRDATA: u32 = 0x1000;
const INCOMPAT_CSUM_SEED: u32 = 0x2000;
const INCOMPAT_LARGEDIR: u32 = 0x4000;
const INCOMPAT_INLINE_DATA: u32 = 0x8000;
const INCOMPAT_ENCRYPT: u32 = 0x1_0000;
const INCOMPAT_CASEFOLD: u32 = 0x2_0000;
const INCOMPAT_KNOWN: u32 = INCOMPAT_FILETYPE | INCOMPAT_RECOVER
    | INCOMPAT_JOURNAL_DEV | INCOMPAT_META_BG | INCOMPAT_EXTENTS
    | INCOMPAT_64BIT | INCOMPAT_MMP | INCOMPAT_FLEX_BG | INCOMPAT_EA_INODE
    | INCOMPAT_DIRDATA | INCOMPAT_CSUM_SEED | INCOMPAT_LARGEDIR
    | INCOMPAT_INLINE_DATA | INCOMPAT_ENCRYPT | INCOMPAT_CASEFOLD;
// feature_ro_compat
const RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
const RO_COMPAT_ORPHAN_PRESENT: u32 = 0x1_0000;

// inode flags
const EXT4_INDEX_FL: u32 = 0x0000_1000;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_ENCRYPT_FL: u32 = 0x0000_0800;
const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;

const S_IFMT: u16 = 0xF000;
const S_IFREG: u16 = 0x8000;
const S_IFDIR: u16 = 0x4000;
const S_IFLNK: u16 = 0xA000;
const S_IFCHR: u16 = 0x2000;
const S_IFBLK: u16 = 0x6000;
const S_IFIFO: u16 = 0x1000;
const S_IFSOCK: u16 = 0xC000;

/// Caps so a crafted image (cycling extent/dir blocks) cannot
/// make a read walk allocate without bound (Rattle round 31).
const MAX_EXTENTS: usize = 1048576;
const MAX_DIR_ENTRIES: usize = 1048576;

fn valid_block_size(block_size: u32) -> bool {
    block_size == 1024 || block_size == 2048 || block_size == 4096
}

fn valid_inode_size(inode_size: u32) -> bool {
    matches!(inode_size, 128 | 256 | 512 | 1024 | 2048 | 4096)
}

const FT_REG: u8 = 1;
const FT_DIR: u8 = 2;
const FT_CHAR: u8 = 3;
const FT_BLOCK: u8 = 4;
const FT_FIFO: u8 = 5;
const FT_SOCKET: u8 = 6;
const FT_SYMLINK: u8 = 7;
const FT_TAIL: u8 = 0xDE;

// Group descriptor bg_flags (offset 18): lazy-init groups
// whose bitmaps/inode table were never initialised.
// Allocating from them as if the bitmap were valid is
// how a write spills into BLOCK_UNINIT groups and
// e2fsck flags tens of thousands of errors (round 36).
const BG_INODE_UNINIT: u16 = 0x0001;
const BG_BLOCK_UNINIT: u16 = 0x0002;

/// Path length cap for write operations (fat32-write
/// round 34 pattern): no unbounded component walk.
const MAX_PATH: usize = 4096;

/// Whole-file write cap (streaming writer buffers in RAM; the
/// boot-disk FAT/exFAT writers stream, this one honestly does not).
pub const MAX_WRITE_FILE: u64 = 64 * 1024 * 1024;

// ---- little-endian helpers -------------------------------------------
fn rd16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn wr16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn wr32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}

// ---- crc32c (Castagnoli, reflected) ----------------------------------
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0x82F6_3B78 } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

fn crc32c(mut crc: u32, data: &[u8]) -> u32 {
    for _crc_i in 0..data.len() {
        let byte = data[_crc_i];
        crc = CRC32C_TABLE[((crc ^ byte as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

// ---- directory hash (half-MD4 / TEA / legacy) -------------------------
fn rol32(x: u32, s: u32) -> u32 {
    x.rotate_left(s)
}

fn half_md4_transform(buf: &mut [u32; 4], inp: &[u32; 8]) {
    fn f(x: u32, y: u32, z: u32) -> u32 {
        z ^ (x & (y ^ z))
    }
    fn g(x: u32, y: u32, z: u32) -> u32 {
        (x & y).wrapping_add((x ^ y) & z)
    }
    fn h(x: u32, y: u32, z: u32) -> u32 {
        x ^ y ^ z
    }
    let (mut a, mut b, mut c, mut d) = (buf[0], buf[1], buf[2], buf[3]);
    macro_rules! round {
        ($f:ident, $a:ident, $b:ident, $c:ident, $d:ident, $x:expr, $s:expr) => {{
            $a = rol32($a.wrapping_add($f($b, $c, $d)).wrapping_add($x), $s);
        }};
    }
    // Round 1
    round!(f, a, b, c, d, inp[0], 3);
    round!(f, d, a, b, c, inp[1], 7);
    round!(f, c, d, a, b, inp[2], 11);
    round!(f, b, c, d, a, inp[3], 19);
    round!(f, a, b, c, d, inp[4], 3);
    round!(f, d, a, b, c, inp[5], 7);
    round!(f, c, d, a, b, inp[6], 11);
    round!(f, b, c, d, a, inp[7], 19);
    // Round 2
    round!(g, a, b, c, d, inp[1].wrapping_add(0x5A82_7999), 3);
    round!(g, d, a, b, c, inp[3].wrapping_add(0x5A82_7999), 5);
    round!(g, c, d, a, b, inp[5].wrapping_add(0x5A82_7999), 9);
    round!(g, b, c, d, a, inp[7].wrapping_add(0x5A82_7999), 13);
    round!(g, a, b, c, d, inp[0].wrapping_add(0x5A82_7999), 3);
    round!(g, d, a, b, c, inp[2].wrapping_add(0x5A82_7999), 5);
    round!(g, c, d, a, b, inp[4].wrapping_add(0x5A82_7999), 9);
    round!(g, b, c, d, a, inp[6].wrapping_add(0x5A82_7999), 13);
    // Round 3
    round!(h, a, b, c, d, inp[3].wrapping_add(0x6ED9_EBA1), 3);
    round!(h, d, a, b, c, inp[7].wrapping_add(0x6ED9_EBA1), 9);
    round!(h, c, d, a, b, inp[2].wrapping_add(0x6ED9_EBA1), 11);
    round!(h, b, c, d, a, inp[6].wrapping_add(0x6ED9_EBA1), 15);
    round!(h, a, b, c, d, inp[1].wrapping_add(0x6ED9_EBA1), 3);
    round!(h, d, a, b, c, inp[5].wrapping_add(0x6ED9_EBA1), 9);
    round!(h, c, d, a, b, inp[0].wrapping_add(0x6ED9_EBA1), 11);
    round!(h, b, c, d, a, inp[4].wrapping_add(0x6ED9_EBA1), 15);
    buf[0] = buf[0].wrapping_add(a);
    buf[1] = buf[1].wrapping_add(b);
    buf[2] = buf[2].wrapping_add(c);
    buf[3] = buf[3].wrapping_add(d);
}

fn tea_transform(buf: &mut [u32; 4], inp: &[u32; 4]) {
    let (mut b0, mut b1) = (buf[0], buf[1]);
    let mut sum: u32 = 0;
    for _tea_i in 0usize..16 {
        sum = sum.wrapping_add(0x9E37_79B9);
        b0 = b0.wrapping_add(
            ((b1 << 4).wrapping_add(inp[0]))
                ^ b1.wrapping_add(sum)
                ^ ((b1 >> 5).wrapping_add(inp[1])),
        );
        b1 = b1.wrapping_add(
            ((b0 << 4).wrapping_add(inp[2]))
                ^ b0.wrapping_add(sum)
                ^ ((b0 >> 5).wrapping_add(inp[3])),
        );
    }
    buf[0] = buf[0].wrapping_add(b0);
    buf[1] = buf[1].wrapping_add(b1);
}

fn str2hashbuf(msg: &[u8], signed: bool, out: &mut [u32]) {
    let len = msg.len();
    let pad = ((len & 0xFFFF_FFFF) as u32) | (((len & 0xFFFF_FFFF) as u32) << 8);
    let pad = pad | (pad << 16);
    let mut val = pad;
    let n = len.min(out.len().saturating_mul(4));
    let mut idx = 0;
    for _sh_i in 0..n {
        // Signed-byte value by arithmetic: the `as i8`
        // reinterpretation cast's InRange goal is false
        // above 127 (attempt 8). Bit-identical.
        let ch = if signed && msg[_sh_i] >= 128 {
            0xFFFF_FF00 | msg[_sh_i] as u32
        } else {
            msg[_sh_i] as u32
        };
        val = ch.wrapping_add(val << 8);
        if _sh_i % 4 == 3 {
            if idx < out.len() {
                out[idx] = val;
                idx += 1;
            }
            val = pad;
        }
    }
    if idx < out.len() {
        out[idx] = val;
        idx += 1;
        for _sh_step in 0..out.len() + 1 {
            if idx >= out.len() {
                break;
            }
            out[idx] = pad;
            idx += 1;
        }
    }
}

/// ext4 directory hash: returns (major, minor). Major has the low
/// bit cleared by the caller convention (dx hashes are even; the
/// low bit marks continuation entries in the index).
fn dir_hash(version: u8, signed: bool, seed: [u32; 4], name: &[u8]) -> (u32, u32) {
    let mut buf = if seed[0] == 0 && seed[1] == 0 && seed[2] == 0 && seed[3] == 0 {
        [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476]
    } else {
        seed
    };
    match version {
        0 | 3 => {
            // Legacy hash (dx_hack_hash).
            let mut hash0: u32 = 0x12A3_FE2D;
            let mut hash1: u32 = 0x37AB_E8F9;
            for _dh_i in 0..name.len() {
                let ch = name[_dh_i];
                let c = if signed && ch >= 128 {
                    0xFFFF_FF00 | ch as u32
                } else {
                    ch as u32
                };
                let mut hash = hash1
                    .wrapping_add(hash0 ^ c.wrapping_mul(7_152_373));
                if hash & 0x8000_0000 != 0 {
                    hash = hash.wrapping_sub(0x7FFF_FFFF);
                }
                hash1 = hash0;
                hash0 = hash;
            }
            ((hash0 << 1) & !1, 0)
        }
        2 | 5 => {
            let mut p = name;
            for _tea_step in 0..(name.len() / 16 + 1) {
                if p.is_empty() {
                    break;
                }
                let mut inp = [0u32; 4];
                str2hashbuf(p, signed, &mut inp);
                tea_transform(&mut buf, &inp);
                p = if p.len() > 16 { &p[16..] } else { &[] };
            }
            (buf[0] & !1, buf[1])
        }
        _ => {
            // Half-MD4 (1, 4, and anything else sane).
            let mut p = name;
            for _md4_step in 0..(name.len() / 32 + 1) {
                if p.is_empty() {
                    break;
                }
                let mut inp = [0u32; 8];
                str2hashbuf(p, signed, &mut inp);
                half_md4_transform(&mut buf, &inp);
                p = if p.len() > 32 { &p[32..] } else { &[] };
            }
            (buf[1] & !1, buf[2])
        }
    }
}

fn now_unix() -> u64 {
    crate::drivers::timer::wall_clock_unix().unwrap_or(0)
}

/// Set an ext4 timestamp (seconds + extra epoch/ns field).
fn set_time(inode: &mut [u8], sec_off: usize, extra_off: Option<usize>, t: u64) {
    if inode.len() < 4 || sec_off > inode.len() - 4 {
        return;
    }
    wr32(inode, sec_off, (t & 0xFFFF_FFFF) as u32);
    if let Some(off) = extra_off {
        if inode.len() >= 4 && off <= inode.len() - 4 {
            // Low 2 bits: epoch extension (bits 32-33 of seconds).
            wr32(inode, off, ((t >> 32) & 3) as u32);
        }
    }
}

// ---- filesystem state -------------------------------------------------
struct Inner {
    device: Box<dyn BlockDevice>,
    /// Raw superblock (1024 bytes at byte offset 1024), patched and
    /// rewritten on write operations.
    sb: Vec<u8>,
    block_size: u32,
    inode_size: u32,
    desc_size: u32,
    blocks_count: u64,
    inodes_count: u32,
    blocks_per_group: u32,
    inodes_per_group: u32,
    first_data_block: u32,
    groups: u32,
    feature_compat: u32,
    feature_incompat: u32,
    feature_ro_compat: u32,
    label: String,
    uuid: [u8; 16],
    hash_seed: [u32; 4],
    hash_version: u8,
    hash_signed: bool,
    csum_seed: u32,
    metadata_csum: bool,
    /// Write gate + human reason when read-only.
    write_enabled: bool,
    ro_reason: &'static str,
    /// Superblock currently marked dirty on disk (mid-operation).
    dirty: bool,
    /// Mount count already bumped for this mount (it is
    /// a mount count, not a write-operation count).
    mnt_counted: bool,
    /// Where it was found, for `drives` reporting.
    origin: String,
}

#[derive(Clone, Copy, Debug)]
struct Extent {
    logical: u32,
    physical: u64,
    len: u32,
    /// Uninitialised extent (len field > 32768 on disk):
    /// reads as zeroes, but the blocks are owned and
    /// must be freed on delete/overwrite. The physical
    /// start is real; only the read path treats it as
    /// a hole (round 36: it used to be overwritten
    /// with a 0 sentinel, leaking the blocks).
    uninit: bool,
}

#[derive(Clone)]
struct InodeInfo {
    num: u32,
    raw: Vec<u8>,
    mode: u16,
    size: u64,
    links: u16,
    flags: u32,
    generation: u32,
    uid: u32,
    gid: u32,
}

impl InodeInfo {
    fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    fn is_reg(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }
    fn is_link(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }
    fn file_type(&self) -> FileType {
        match self.mode & S_IFMT {
            S_IFREG => FileType::Regular,
            S_IFDIR => FileType::Directory,
            S_IFLNK => FileType::Symlink,
            S_IFCHR => FileType::CharDevice,
            S_IFBLK => FileType::BlockDevice,
            S_IFIFO => FileType::Fifo,
            S_IFSOCK => FileType::Socket,
            _ => FileType::Unknown,
        }
    }
}

pub struct Ext4Fs {
    inner: Mutex<Inner>,
}

impl Inner {
    fn dev_block_size(&self) -> usize {
        self.device.block_size().max(512)
    }

    /// Geometry re-validated per method (mount validated it,
    /// but no method trusts a field combination blindly).
    fn geometry_ok(&self) -> bool {
        valid_block_size(self.block_size)
            && valid_inode_size(self.inode_size)
            && self.inode_size <= self.block_size
            && (self.desc_size == 32 || self.desc_size == 64)
            && self.inodes_per_group != 0
            && self.blocks_per_group != 0
            && self.blocks_per_group <= self.block_size * 8
            && self.inodes_per_group <= self.block_size * 8
            && self.groups != 0
            && self.blocks_count != 0
            && self.first_data_block
                == if self.block_size == 1024 { 1 } else { 0 }
            && (self.first_data_block as u64) < self.blocks_count
            && self.sb.len() >= 1024
    }

    /// Read `buf.len()` bytes at byte offset `off` (device-block
    /// granular read-modify for sub-device-block reads).
    fn read_bytes(&self, off: u64, buf: &mut [u8]) -> FsResult<()> {
        let dbs_raw = self.device.block_size();
        if !(512..=1048576).contains(&dbs_raw) {
            return Err(FsError::InvalidFilesystem);
        }
        let dbs = dbs_raw as u64;
        let mut done = 0usize;
        for _rb_step in 0..=buf.len() {
            if done >= buf.len() {
                break;
            }
            let pos = off.saturating_add(done as u64);
            let dev_block = pos / dbs;
            let within = ((pos % dbs).min(dbs - 1)) as usize;
            let want = (buf.len() - done).min(dbs_raw - within);
            if want == 0 {
                break;
            }
            if within == 0 && want == dbs_raw {
                self.device
                    .read_blocks(dev_block, 1, &mut buf[done..done + want])
                    .map_err(|_| FsError::IoError)?;
            } else {
                let mut tmp = vec![0u8; dbs_raw];
                self.device
                    .read_blocks(dev_block, 1, &mut tmp)
                    .map_err(|_| FsError::IoError)?;
                buf[done..done + want].copy_from_slice(&tmp[within..within + want]);
            }
            done += want;
        }
        Ok(())
    }

    fn write_bytes(&self, off: u64, data: &[u8]) -> FsResult<()> {
        let dbs_raw = self.device.block_size();
        if !(512..=1048576).contains(&dbs_raw) {
            return Err(FsError::InvalidFilesystem);
        }
        let dbs = dbs_raw as u64;
        let mut done = 0usize;
        for _wb_step in 0..=data.len() {
            if done >= data.len() {
                break;
            }
            let pos = off.saturating_add(done as u64);
            let dev_block = pos / dbs;
            let within = ((pos % dbs).min(dbs - 1)) as usize;
            let want = (data.len() - done).min(dbs_raw - within);
            if want == 0 {
                break;
            }
            if within == 0 && want == dbs_raw {
                self.device
                    .write_blocks(dev_block, 1, &data[done..done + want])
                    .map_err(|_| FsError::IoError)?;
            } else {
                let mut tmp = vec![0u8; dbs_raw];
                self.device
                    .read_blocks(dev_block, 1, &mut tmp)
                    .map_err(|_| FsError::IoError)?;
                tmp[within..within + want].copy_from_slice(&data[done..done + want]);
                self.device
                    .write_blocks(dev_block, 1, &tmp)
                    .map_err(|_| FsError::IoError)?;
            }
            done += want;
        }
        Ok(())
    }

    fn read_block(&self, block: u64) -> FsResult<Vec<u8>> {
        if !valid_block_size(self.block_size) {
            return Err(FsError::InvalidFilesystem);
        }
        if block >= self.blocks_count {
            return Err(FsError::IoError);
        }
        let mut buf = vec![0u8; self.block_size as usize];
        self.read_bytes(
            block.saturating_mul(self.block_size as u64),
            &mut buf,
        )?;
        Ok(buf)
    }

    fn write_block(&self, block: u64, data: &[u8]) -> FsResult<()> {
        if !valid_block_size(self.block_size)
            || block >= self.blocks_count
            || data.len() != self.block_size as usize
        {
            return Err(FsError::IoError);
        }
        self.write_bytes(block.saturating_mul(self.block_size as u64), data)
    }

    fn flush(&self) -> FsResult<()> {
        self.device.flush().map_err(|_| FsError::IoError)
    }

    fn free_blocks(&self) -> u64 {
        if self.sb.len() < 348 {
            return 0;
        }
        rd32(&self.sb, 0x0C) as u64 | ((rd32(&self.sb, 0x158) as u64) << 32)
    }
    fn set_free_blocks(&mut self, v: u64) {
        if self.sb.len() < 0x15C {
            return;
        }
        let v = v.min(self.blocks_count);
        wr32(&mut self.sb, 0x0C, (v & 0xFFFF_FFFF) as u32);
        wr32(&mut self.sb, 0x158, (v >> 32) as u32);
    }
    fn free_inodes(&self) -> u32 {
        if self.sb.len() < 0x14 {
            return 0;
        }
        rd32(&self.sb, 0x10)
    }
    fn set_free_inodes(&mut self, v: u32) {
        if self.sb.len() < 0x14 {
            return;
        }
        wr32(&mut self.sb, 0x10, v.min(self.inodes_count));
    }
    fn reserved_blocks(&self) -> u64 {
        if self.sb.len() < 0x158 {
            return 0;
        }
        rd32(&self.sb, 0x08) as u64 | ((rd32(&self.sb, 0x154) as u64) << 32)
    }

    /// Group descriptor table first block.
    fn gdt_block(&self) -> u64 {
        if self.block_size == 1024 {
            2
        } else {
            1
        }
    }

    fn group_desc(&self, group: u32) -> FsResult<Vec<u8>> {
        if !self.geometry_ok() || group >= self.groups {
            return Err(FsError::InvalidFilesystem);
        }
        let byte_off = self
            .gdt_block()
            .saturating_mul(self.block_size as u64)
            .saturating_add(group as u64 * self.desc_size as u64);
        let mut buf = vec![0u8; self.desc_size as usize];
        self.read_bytes(byte_off, &mut buf)?;
        Ok(buf)
    }

    fn gd_block_bitmap(&self, gd: &[u8]) -> u64 {
        if gd.len() < 4 {
            return 0;
        }
        let lo = rd32(gd, 0) as u64;
        let hi = if self.desc_size >= 64 && gd.len() >= 36 {
            rd32(gd, 32) as u64
        } else {
            0
        };
        lo | (hi << 32)
    }
    fn gd_inode_bitmap(&self, gd: &[u8]) -> u64 {
        if gd.len() < 8 {
            return 0;
        }
        let lo = rd32(gd, 4) as u64;
        let hi = if self.desc_size >= 64 && gd.len() >= 40 {
            rd32(gd, 36) as u64
        } else {
            0
        };
        lo | (hi << 32)
    }
    fn gd_inode_table(&self, gd: &[u8]) -> u64 {
        if gd.len() < 12 {
            return 0;
        }
        let lo = rd32(gd, 8) as u64;
        let hi = if self.desc_size >= 64 && gd.len() >= 44 {
            rd32(gd, 40) as u64
        } else {
            0
        };
        lo | (hi << 32)
    }

    fn read_inode(&self, num: u32) -> FsResult<InodeInfo> {
        if !self.geometry_ok() {
            return Err(FsError::InvalidFilesystem);
        }
        if num == 0 || num > self.inodes_count {
            return Err(FsError::NotFound);
        }
        let group = (num - 1) / self.inodes_per_group;
        let index = (num - 1) % self.inodes_per_group;
        if group >= self.groups {
            return Err(FsError::InvalidFilesystem);
        }
        let gd = self.group_desc(group)?;
        let table = self.gd_inode_table(&gd);
        if table >= self.blocks_count {
            return Err(FsError::InvalidFilesystem);
        }
        let off = table
            .saturating_mul(self.block_size as u64)
            .saturating_add(index as u64 * self.inode_size as u64);
        if off.saturating_add(self.inode_size as u64)
            > self.blocks_count.saturating_mul(self.block_size as u64)
        {
            return Err(FsError::InvalidFilesystem);
        }
        let mut raw = vec![0u8; self.inode_size as usize];
        self.read_bytes(off, &mut raw)?;
        if raw.len() < 128 {
            return Err(FsError::InvalidFilesystem);
        }
        let mode = rd16(&raw, 0);
        let size_lo = rd32(&raw, 4) as u64;
        let size = if mode & S_IFMT == S_IFREG {
            size_lo | ((rd32(&raw, 108) as u64) << 32)
        } else {
            size_lo
        };
        Ok(InodeInfo {
            num,
            mode,
            size,
            links: rd16(&raw, 26),
            flags: rd32(&raw, 32),
            generation: rd32(&raw, 100),
            uid: rd16(&raw, 2) as u32 | ((rd16(&raw, 120) as u32) << 16),
            gid: rd16(&raw, 24) as u32 | ((rd16(&raw, 122) as u32) << 16),
            raw,
        })
    }

    /// All data extents of an inode (extent tree or indirect
    /// blocks), sorted by logical block. Holes are simply absent.
    fn extents_of(&self, inode: &InodeInfo) -> FsResult<Vec<Extent>> {
        if !valid_block_size(self.block_size) || inode.raw.len() < 100 {
            return Err(FsError::InvalidFilesystem);
        }
        if inode.flags & EXT4_INLINE_DATA_FL != 0 {
            return Err(FsError::NotImplemented);
        }
        // Only regular files, directories and slow
        // symlinks own data blocks. A fast symlink's
        // i_block is the target text and a device
        // inode's is a device number: reading either
        // as block pointers is the round-36 delete
        // hang / bogus-free class.
        if !inode.is_reg() && !inode.is_dir() && !inode.is_link() {
            return Ok(Vec::new());
        }
        if inode.is_link()
            && inode.flags & EXT4_EXTENTS_FL == 0
            && rd32(&inode.raw, 28) == 0
            && inode.size <= 60
        {
            return Ok(Vec::new());
        }
        if inode.flags & EXT4_EXTENTS_FL != 0 {
            let mut out = Vec::new();
            let mut budget: u32 = 262144;
            self.walk_extent_node(&inode.raw[40..100], inode, 0, &mut out, &mut budget)?;
            out.sort_by_key(|e| e.logical);
            return Ok(out);
        }
        // Indirect-block mapping (ext2-style), read support.
        let mut out = Vec::new();
        let ptrs = self.block_size / 4;
        let blocks_count = self.blocks_count;
        let push = |logical: u32, physical: u32, out: &mut Vec<Extent>| {
            if physical != 0
                && (physical as u64) < blocks_count
                && out.len() < MAX_EXTENTS
            {
                out.push(Extent {
                    logical,
                    physical: physical as u64,
                    len: 1,
                    uninit: false,
                });
            }
        };
        for _ex_direct_i in 0..12u32 {
            push(_ex_direct_i, rd32(&inode.raw, 40 + _ex_direct_i as usize * 4), &mut out);
        }
        let single = rd32(&inode.raw, 40 + 48);
        if single != 0 {
            let blk = self.read_block(single as u64)?;
            for _ex_single_i in 0..ptrs {
                if blk.len() < _ex_single_i as usize * 4 + 4 {
                    return Err(FsError::InvalidFilesystem);
                }
                push(
                    12u32.saturating_add(_ex_single_i),
                    rd32(&blk, _ex_single_i as usize * 4),
                    &mut out,
                );
            }
        }
        let double = rd32(&inode.raw, 40 + 52);
        if double != 0 {
            let blk = self.read_block(double as u64)?;
            for _ex_double_i in 0..ptrs {
                if blk.len() < _ex_double_i as usize * 4 + 4 {
                    return Err(FsError::InvalidFilesystem);
                }
                let inner = rd32(&blk, _ex_double_i as usize * 4);
                if inner == 0 {
                    continue;
                }
                let iblk = self.read_block(inner as u64)?;
                for _ex_inner_j in 0..ptrs {
                    if iblk.len() < _ex_inner_j as usize * 4 + 4 {
                        return Err(FsError::InvalidFilesystem);
                    }
                    push(
                        12u32
                            .saturating_add(ptrs)
                            .saturating_add(_ex_double_i.saturating_mul(ptrs))
                            .saturating_add(_ex_inner_j),
                        rd32(&iblk, _ex_inner_j as usize * 4),
                        &mut out,
                    );
                }
            }
        }
        // Triple indirect: not walked (files that large on a
        // non-extent fs are vanishingly rare; read returns short).
        Ok(out)
    }

    fn walk_extent_node(
        &self,
        node: &[u8],
        inode: &InodeInfo,
        depth_guard: u32,
        out: &mut Vec<Extent>,
        budget: &mut u32,
    ) -> FsResult<()> {
        if depth_guard > 5 || node.len() < 12 || rd16(node, 0) != EXTENT_MAGIC {
            return Err(FsError::InvalidFilesystem);
        }
        if out.len() >= MAX_EXTENTS || *budget == 0 {
            return Err(FsError::InvalidFilesystem);
        }
        *budget -= 1;
        let entries = rd16(node, 2) as usize;
        let depth = rd16(node, 6);
        if 12 + entries * 12 > node.len() {
            return Err(FsError::InvalidFilesystem);
        }
        for _walk_i in 0..entries {
            let e = &node[12 + _walk_i * 12..12 + _walk_i * 12 + 12];
            if depth == 0 {
                let logical = rd32(e, 0);
                let mut len = rd16(e, 4) as u32;
                let physical = rd32(e, 8) as u64 | ((rd16(e, 6) as u64) << 32);
                if out.len() >= MAX_EXTENTS {
                    return Err(FsError::InvalidFilesystem);
                }
                if len > 32768 {
                    // Uninitialized extent: reads as
                    // zeroes (map_block), but the blocks
                    // are owned and freed on delete.
                    len -= 32768;
                    out.push(Extent {
                        logical,
                        physical,
                        len,
                        uninit: true,
                    });
                } else if len > 0 {
                    out.push(Extent {
                        logical,
                        physical,
                        len,
                        uninit: false,
                    });
                }
            } else {
                let leaf = rd32(e, 4) as u64 | ((rd16(e, 8) as u64) << 32);
                let blk = self.read_block(leaf)?;
                self.walk_extent_node(&blk, inode, depth_guard + 1, out, budget)?;
            }
        }
        Ok(())
    }

    /// Physical block for a logical block, or None for a hole.
    fn map_block(extents: &[Extent], logical: u32) -> Option<u64> {
        for _ei in 0..extents.len() {
            let e = &extents[_ei];
            if logical >= e.logical && logical - e.logical < e.len {
                if e.physical == 0 || e.uninit {
                    return None; // hole / uninitialized
                }
                return Some(
                    e.physical
                        .saturating_add((logical - e.logical) as u64),
                );
            }
        }
        None
    }

    fn read_inode_bytes(
        &self,
        inode: &InodeInfo,
        offset: u64,
        buf: &mut [u8],
    ) -> FsResult<usize> {
        if !valid_block_size(self.block_size) || inode.raw.len() < 100 {
            return Err(FsError::InvalidFilesystem);
        }
        if offset >= inode.size || buf.is_empty() {
            return Ok(0);
        }
        // Mask before cast: cap by the buffer first. A logical
        // block past u32 is a hole (zeroes), never a wrap to
        // logical 0.
        let want = ((inode.size - offset).min(buf.len() as u64)) as usize;
        // Fast symlink target lives in i_block.
        if inode.is_link()
            && inode.flags & EXT4_EXTENTS_FL == 0
            && rd32(&inode.raw, 28) == 0
            && inode.size <= 60
        {
            let start = offset.min(59) as usize;
            if 40 + start + want > inode.raw.len() {
                return Err(FsError::InvalidFilesystem);
            }
            buf[..want].copy_from_slice(&inode.raw[40 + start..40 + start + want]);
            return Ok(want);
        }
        let extents = self.extents_of(inode)?;
        let bs = self.block_size as u64;
        let mut done = 0usize;
        for _step in 0..=want {
            if done >= want {
                break;
            }
            let pos = offset.saturating_add(done as u64);
            let logical64 = pos / bs;
            let within = ((pos % bs).min(bs - 1)) as usize;
            let chunk = (want - done).min(self.block_size as usize - within);
            if chunk == 0 {
                break;
            }
            let phys = if logical64 > u32::MAX as u64 {
                None
            } else {
                Self::map_block(&extents, (logical64 & 0xFFFF_FFFF) as u32)
            };
            match phys {
                Some(phys) => {
                    let blk = self.read_block(phys)?;
                    if blk.len() < within + chunk {
                        return Err(FsError::IoError);
                    }
                    buf[done..done + chunk]
                        .copy_from_slice(&blk[within..within + chunk]);
                }
                None => {
                    for _bi in 0..chunk {
                        buf[done + _bi] = 0;
                    }
                }
            }
            done += chunk;
        }
        Ok(done)
    }

    /// Directory entries (name bytes, inode, file_type), linear
    /// scan. Skips ".", "..", deleted entries, the metadata_csum
    /// tail, dx_root index data and dx interior nodes.
    fn dir_entries(&self, dir: &InodeInfo) -> FsResult<Vec<(Vec<u8>, u32, u8)>> {
        if !valid_block_size(self.block_size) {
            return Err(FsError::InvalidFilesystem);
        }
        if !dir.is_dir() {
            return Err(FsError::NotDirectory);
        }
        let extents = self.extents_of(dir)?;
        // A directory cannot have more blocks than the
        // filesystem (cycling extents otherwise walk for the
        // size field's full range); entries are capped too.
        let blocks64 = dir.size / self.block_size as u64;
        if blocks64 > self.blocks_count || blocks64 > 1048576 {
            return Err(FsError::InvalidFilesystem);
        }
        let blocks = (blocks64 & 0xFFFF_FFFF) as u32;
        let indexed = dir.flags & EXT4_INDEX_FL != 0;
        let mut out = Vec::new();
        for logical in 0..blocks {
            if out.len() >= MAX_DIR_ENTRIES {
                return Err(FsError::InvalidFilesystem);
            }
            let Some(phys) = Self::map_block(&extents, logical) else {
                continue;
            };
            let blk = self.read_block(phys)?;
            self.parse_dir_block(&blk, indexed && logical == 0, &mut out)?;
        }
        Ok(out)
    }

    fn parse_dir_block(
        &self,
        blk: &[u8],
        is_dx_root: bool,
        out: &mut Vec<(Vec<u8>, u32, u8)>,
    ) -> FsResult<()> {
        if out.len() > MAX_DIR_ENTRIES {
            return Err(FsError::InvalidFilesystem);
        }
        let bs = blk.len();
        let mut off = 0usize;
        // Counted loop: each entry advances at least 8 bytes.
        for _step in 0..=(bs / 8) {
            if off > bs || bs - off < 8 {
                break;
            }
            let inode = rd32(blk, off);
            let rec_len = rd16(blk, off + 4) as usize;
            let name_len = blk[off + 6] as usize;
            let ftype = blk[off + 7];
            if rec_len < 8 || rec_len % 4 != 0 || off.saturating_add(rec_len) > bs {
                break;
            }
            if inode == 0 && rec_len == bs && off == 0 {
                break; // dx interior node fake entry
            }
            if ftype == FT_TAIL && name_len == 0 {
                break; // checksum tail
            }
            if inode != 0 && name_len > 0 && 8 + name_len <= rec_len {
                if out.len() >= MAX_DIR_ENTRIES {
                    return Err(FsError::InvalidFilesystem);
                }
                let name = &blk[off + 8..off + 8 + name_len];
                if name != b"." && name != b".." {
                    out.push((name.to_vec(), inode, ftype));
                }
            }
            off = off.saturating_add(rec_len).min(bs);
            if is_dx_root && off >= 24 {
                break; // rest of block 0 is the dx index
            }
        }
        Ok(())
    }

    fn lookup_in(&self, dir: &InodeInfo, name: &[u8]) -> FsResult<Option<u32>> {
        let entries = self.dir_entries(dir)?;
        for _lk_i in 0..entries.len() {
            if entries[_lk_i].0 == name {
                return Ok(Some(entries[_lk_i].1));
            }
        }
        Ok(None)
    }

    /// Resolve a path inside the mount. Returns (inode, parent
    /// inode, final name). Symlinks in intermediate components
    /// (and the final one unless `follow_final` is false) are
    /// resolved inside the mount; absolute targets are taken as
    /// mount-relative. ".." cannot escape the mount root.
    fn resolve(
        &self,
        path: &str,
        follow_final: bool,
    ) -> FsResult<(InodeInfo, u32, String)> {
        if path.len() > MAX_PATH {
            return Err(FsError::InvalidArgument);
        }
        let mut stack: Vec<u32> = vec![ROOT_INO];
        let mut components: Vec<String> = path
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .map(String::from)
            .collect();
        let mut hops: u32 = 0;
        let mut i = 0;
        // Counted loop: at most 9 symlink restarts, each
        // walking at most MAX_PATH components.
        for _resolve_step in 0..(MAX_PATH * 10 + 1) {
            if i >= components.len() {
                break;
            }
            let comp = components[i].clone();
            if comp == ".." {
                if stack.len() > 1 {
                    stack.pop();
                }
                i += 1;
                continue;
            }
            let parent_num = *stack.last().unwrap();
            let parent = self.read_inode(parent_num)?;
            if !parent.is_dir() {
                return Err(FsError::NotDirectory);
            }
            let child_num = self
                .lookup_in(&parent, comp.as_bytes())?
                .ok_or(FsError::NotFound)?;
            let child = self.read_inode(child_num)?;
            let is_final = i == components.len() - 1;
            if child.is_link() && (!is_final || follow_final) {
                hops = hops.saturating_add(1);
                if hops > 8 {
                    return Err(FsError::InvalidArgument);
                }
                let mut target = vec![0u8; child.size.min(4096) as usize];
                let n = self.read_inode_bytes(&child, 0, &mut target)?;
                target.truncate(n);
                let target = String::from_utf8_lossy(&target).into_owned();
                if target.starts_with('/') {
                    stack = vec![ROOT_INO];
                }
                let mut rest: Vec<String> = target
                    .split('/')
                    .filter(|c| !c.is_empty() && *c != ".")
                    .map(String::from)
                    .collect();
                for _rs_i in (i + 1)..components.len() {
                    rest.push(components[_rs_i].clone());
                }
                components = rest;
                i = 0;
                continue;
            }
            if is_final {
                return Ok((child, parent_num, comp));
            }
            if !child.is_dir() {
                return Err(FsError::NotDirectory);
            }
            stack.push(child_num);
            i += 1;
        }
        if i < components.len() {
            return Err(FsError::InvalidArgument);
        }
        // Path was "/" or empty or ended in "..".
        let num = *stack.last().unwrap();
        let inode = self.read_inode(num)?;
        let parent = if stack.len() > 1 {
            stack[stack.len() - 2]
        } else {
            ROOT_INO
        };
        Ok((inode, parent, String::new()))
    }

    /// Split path into (parent dir inode, final name).
    fn resolve_parent(&self, path: &str) -> FsResult<(InodeInfo, String)> {
        if path.len() > MAX_PATH {
            return Err(FsError::InvalidArgument);
        }
        let trimmed = path.trim_end_matches('/');
        let (parent_path, name) = match trimmed.rfind('/') {
            Some(idx) => (&trimmed[..idx], &trimmed[idx + 1..]),
            None => ("", trimmed),
        };
        if name.is_empty() || name == "." || name == ".." || name.len() > 255 {
            return Err(FsError::InvalidArgument);
        }
        let (parent, _, _) = self.resolve(parent_path, true)?;
        if !parent.is_dir() {
            return Err(FsError::NotDirectory);
        }
        Ok((parent, String::from(name)))
    }
}

impl Ext4Fs {
    /// Probe and mount. `origin` describes where the partition was
    /// found (device/partition) for reporting.
    pub fn new(device: Box<dyn BlockDevice>, origin: String) -> FsResult<Self> {
        if device.block_size() < 512 || device.block_size() > 1048576 {
            return Err(FsError::InvalidFilesystem);
        }
        let mut sb = vec![0u8; 1024];
        // Superblock at byte 1024; device blocks are >=512.
        let dbs = device.block_size();
        let mut raw = vec![0u8; dbs * 4];
        device
            .read_blocks(1024 / dbs as u64, 4, &mut raw)
            .map_err(|_| FsError::IoError)?;
        sb.copy_from_slice(&raw[1024 % dbs..1024 % dbs + 1024]);
        if rd16(&sb, 0x38) != EXT4_MAGIC {
            return Err(FsError::InvalidFilesystem);
        }
        let log_block_size = rd32(&sb, 0x18);
        if log_block_size > 2 {
            println!("[ext4] {}: log_block_size {} unsupported", origin, log_block_size);
            return Err(FsError::InvalidFilesystem);
        }
        let block_size = 1024u32 << log_block_size;
        let log_cluster = rd32(&sb, 0x1C);
        let feature_compat = rd32(&sb, 0x5C);
        let feature_incompat = rd32(&sb, 0x60);
        let feature_ro_compat = rd32(&sb, 0x64);
        if feature_incompat & !INCOMPAT_KNOWN != 0 {
            println!(
                "[ext4] {}: unknown incompat features {:#x}, refusing",
                origin,
                feature_incompat & !INCOMPAT_KNOWN
            );
            return Err(FsError::InvalidFilesystem);
        }
        if feature_incompat & (INCOMPAT_ENCRYPT | INCOMPAT_CASEFOLD) != 0 {
            println!("[ext4] {}: encrypted/casefold fs, refusing", origin);
            return Err(FsError::InvalidFilesystem);
        }
        if log_cluster != log_block_size {
            println!("[ext4] {}: bigalloc cluster != block, refusing", origin);
            return Err(FsError::InvalidFilesystem);
        }
        let rev = rd32(&sb, 0x4C);
        if rev > 1 {
            return Err(FsError::InvalidFilesystem);
        }
        let inode_size = if rev >= 1 { rd16(&sb, 0x58) as u32 } else { 128 };
        if !valid_inode_size(inode_size) || inode_size > block_size {
            return Err(FsError::InvalidFilesystem);
        }
        let desc_size = if feature_incompat & INCOMPAT_64BIT != 0 {
            let d = rd16(&sb, 0xFE) as u32;
            if d == 0 { 32 } else { d }
        } else {
            32
        };
        if desc_size != 32 && desc_size != 64 {
            return Err(FsError::InvalidFilesystem);
        }
        let blocks_count = rd32(&sb, 0x04) as u64
            | ((rd32(&sb, 0x150) as u64) << 32);
        let inodes_count = rd32(&sb, 0x00);
        let blocks_per_group = rd32(&sb, 0x20);
        let inodes_per_group = rd32(&sb, 0x28);
        let first_data_block = rd32(&sb, 0x14);
        if blocks_count == 0
            || inodes_count == 0
            || blocks_per_group == 0
            || blocks_per_group > block_size * 8
            || inodes_per_group == 0
            || inodes_per_group > block_size * 8
            || first_data_block != if block_size == 1024 { 1 } else { 0 }
            || first_data_block as u64 >= blocks_count
        {
            return Err(FsError::InvalidFilesystem);
        }
        // Checked above: first_data_block < blocks_count, so
        // the subtraction cannot underflow (it panicked with
        // overflow checks on a crafted first_data_block).
        let groups = (blocks_count - first_data_block as u64)
            .div_ceil(blocks_per_group as u64);
        if groups == 0 || groups > 1_000_000 {
            return Err(FsError::InvalidFilesystem);
        }
        let label_bytes = &sb[0x78..0x88];
        let mut label_end = label_bytes.len();
        for _lb_i in 0..label_bytes.len() {
            if label_bytes[_lb_i] == 0 {
                label_end = _lb_i;
                break;
            }
        }
        let label = String::from_utf8_lossy(&label_bytes[..label_end]).into_owned();
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&sb[0x68..0x78]);
        let hash_seed = [
            rd32(&sb, 0xEC),
            rd32(&sb, 0xF0),
            rd32(&sb, 0xF4),
            rd32(&sb, 0xF8),
        ];
        let hash_version = sb[0xFC];
        let flags = rd32(&sb, 0x160);
        let hash_signed = flags & 0x1 != 0;
        let metadata_csum = feature_ro_compat & RO_COMPAT_METADATA_CSUM != 0;
        let csum_seed = if feature_incompat & INCOMPAT_CSUM_SEED != 0 {
            rd32(&sb, 0x270)
        } else {
            crc32c(0xFFFF_FFFF, &uuid)
        };

        // Write gate: journal honesty (see module docs).
        let state = rd16(&sb, 0x3A);
        let mut write_enabled = true;
        let mut ro_reason: &'static str = "";
        if feature_incompat & INCOMPAT_RECOVER != 0 {
            write_enabled = false;
            ro_reason = "journal recovery needed — boot Linux first";
        } else if state != 1 {
            write_enabled = false;
            ro_reason = "filesystem not marked clean — fsck in Linux first";
        } else if feature_incompat & INCOMPAT_MMP != 0 {
            write_enabled = false;
            ro_reason = "MMP (multi-mount protection) filesystem";
        } else if feature_incompat & (INCOMPAT_META_BG | INCOMPAT_DIRDATA) != 0 {
            write_enabled = false;
            ro_reason = "meta_bg/dirdata layout not written by LenaOS";
        } else if feature_ro_compat & RO_COMPAT_ORPHAN_PRESENT != 0 {
            write_enabled = false;
            ro_reason = "orphan file present — boot Linux first";
        } else if !metadata_csum {
            write_enabled = false;
            ro_reason = "no metadata_csum (pre-2012 mkfs) — read-only in LenaOS";
        }

        let device_bytes = device
            .block_count()
            .saturating_mul(device.block_size() as u64);
        let mut inner = Inner {
            device,
            sb,
            block_size,
            inode_size,
            desc_size,
            blocks_count,
            inodes_count,
            blocks_per_group,
            inodes_per_group,
            first_data_block,
            groups: groups as u32,
            feature_compat,
            feature_incompat,
            feature_ro_compat,
            label,
            uuid,
            hash_seed,
            hash_version,
            hash_signed,
            csum_seed,
            metadata_csum,
            write_enabled,
            ro_reason,
            dirty: false,
            mnt_counted: false,
            origin,
        };
        // A device smaller than the filesystem claims
        // (truncated image/partition) mounts read-only:
        // writes would fail part-way and leave the fs
        // marked dirty. block_count 0 = unknown.
        if inner.write_enabled
            && device_bytes != 0
            && device_bytes
                < inner.blocks_count.saturating_mul(inner.block_size as u64)
        {
            inner.write_enabled = false;
            inner.ro_reason = "device smaller than filesystem — read-only";
        }

        // Journal non-empty check: journal superblock s_start != 0
        // means recovery is pending even if RECOVER was cleared.
        if inner.write_enabled && feature_compat & COMPAT_HAS_JOURNAL != 0 {
            let journal_inum = rd32(&inner.sb, 0xE0);
            if journal_inum != 0 {
                if let Ok(jinode) = inner.read_inode(journal_inum) {
                    if let Ok(extents) = inner.extents_of(&jinode) {
                        if let Some(phys) = Inner::map_block(&extents, 0) {
                            if let Ok(blk) = inner.read_block(phys) {
                                if blk.len() >= 32 {
                                // jbd2 superblock: magic BE at 0,
                                // s_start BE at offset 28.
                                let magic = u32::from_be_bytes([
                                    blk[0], blk[1], blk[2], blk[3],
                                ]);
                                let start = u32::from_be_bytes([
                                    blk[28], blk[29], blk[30], blk[31],
                                ]);
                                if magic == 0xC03B_3998 && start != 0 {
                                    inner.write_enabled = false;
                                    inner.ro_reason =
                                        "journal not empty — boot Linux to replay it";
                                }
                                }
                            }
                        }
                    }
                }
            }
        }

        println!(
            "[ext4] {} label='{}' {} MiB, {} groups, block {} inode {}, {}",
            inner.origin,
            inner.label,
            inner.blocks_count.saturating_mul(inner.block_size as u64) / (1024 * 1024),
            inner.groups,
            inner.block_size,
            inner.inode_size,
            if inner.write_enabled {
                "read/write"
            } else {
                "READ-ONLY"
            }
        );
        if !inner.write_enabled {
            println!("[ext4] read-only: {}", inner.ro_reason);
        }
        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    pub fn label(&self) -> String {
        self.inner.lock().label.clone()
    }
    pub fn origin(&self) -> String {
        self.inner.lock().origin.clone()
    }
    pub fn write_enabled(&self) -> bool {
        self.inner.lock().write_enabled
    }
    pub fn ro_reason(&self) -> &'static str {
        self.inner.lock().ro_reason
    }
    pub fn total_bytes(&self) -> u64 {
        let i = self.inner.lock();
        i.blocks_count.saturating_mul(i.block_size as u64)
    }
    pub fn free_bytes(&self) -> u64 {
        let i = self.inner.lock();
        i.free_blocks().saturating_mul(i.block_size as u64)
    }

    pub fn read_file(&self, path: &str) -> FsResult<Vec<u8>> {
        let inner = self.inner.lock();
        let (inode, _, _) = inner.resolve(path, true)?;
        if inode.is_dir() {
            return Err(FsError::IsDirectory);
        }
        if inode.size > 512 * 1024 * 1024 {
            return Err(FsError::OutOfMemory);
        }
        let mut buf = vec![0u8; inode.size as usize];
        let n = inner.read_inode_bytes(&inode, 0, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    pub fn list_dir(&self, path: &str) -> FsResult<Vec<String>> {
        let inner = self.inner.lock();
        let (inode, _, _) = inner.resolve(path, true)?;
        let entries = inner.dir_entries(&inode)?;
        let mut out = Vec::new();
        for _ld_i in 0..entries.len() {
            out.push(
                String::from_utf8_lossy(&entries[_ld_i].0).into_owned(),
            );
        }
        Ok(out)
    }

    pub fn is_dir(&self, path: &str) -> bool {
        let inner = self.inner.lock();
        inner
            .resolve(path, true)
            .map(|(i, _, _)| i.is_dir())
            .unwrap_or(false)
    }

    pub fn is_file(&self, path: &str) -> bool {
        let inner = self.inner.lock();
        inner
            .resolve(path, true)
            .map(|(i, _, _)| i.is_reg())
            .unwrap_or(false)
    }

    /// Flush + mark clean if a write operation left the fs dirty
    /// (normally each op cleans up after itself; this is the
    /// shutdown/`drives sync` belt-and-braces path).
    pub fn sync(&self) -> FsResult<()> {
        let mut inner = self.inner.lock();
        inner.sync_locked()
    }

    pub fn open_paged(self: &Arc<Self>, path: &str) -> FsResult<Ext4PagedFile> {
        let inner = self.inner.lock();
        let (inode, _, _) = inner.resolve(path, true)?;
        if inode.is_dir() {
            return Err(FsError::IsDirectory);
        }
        let extents = inner.extents_of(&inode)?;
        Ok(Ext4PagedFile {
            fs: self.clone(),
            size: inode.size,
            pos: 0,
            extents,
        })
    }

    pub fn create_stream_writer(
        self: &Arc<Self>,
        path: &str,
        size: u64,
    ) -> FsResult<Ext4StreamWriter> {
        if size > MAX_WRITE_FILE {
            return Err(FsError::NoSpace);
        }
        if path.len() > MAX_PATH {
            return Err(FsError::InvalidArgument);
        }
        Ok(Ext4StreamWriter {
            fs: self.clone(),
            path: String::from(path),
            buf: Vec::new(),
            expected: size,
        })
    }
}

pub struct Ext4PagedFile {
    fs: Arc<Ext4Fs>,
    size: u64,
    pos: u64,
    extents: Vec<Extent>,
}

impl Ext4PagedFile {
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn seek(&mut self, offset: u64) {
        self.pos = offset.min(self.size);
    }
    pub fn read(&mut self, buf: &mut [u8]) -> FsResult<usize> {
        if self.pos >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let want = ((self.size - self.pos).min(buf.len() as u64)) as usize;
        let inner = self.fs.inner.lock();
        if !valid_block_size(inner.block_size) {
            return Err(FsError::InvalidFilesystem);
        }
        let bs = inner.block_size as u64;
        let mut done = 0usize;
        for _step in 0..=want {
            if done >= want {
                break;
            }
            let pos = self.pos.saturating_add(done as u64);
            let logical64 = pos / bs;
            let within = ((pos % bs).min(bs - 1)) as usize;
            let chunk = (want - done).min(inner.block_size as usize - within);
            if chunk == 0 {
                break;
            }
            let phys = if logical64 > u32::MAX as u64 {
                None
            } else {
                Inner::map_block(&self.extents, (logical64 & 0xFFFF_FFFF) as u32)
            };
            match phys {
                Some(phys) => {
                    let blk = inner.read_block(phys)?;
                    if blk.len() < within + chunk {
                        return Err(FsError::IoError);
                    }
                    buf[done..done + chunk]
                        .copy_from_slice(&blk[within..within + chunk]);
                }
                None => {
                    for _bi in 0..chunk {
                        buf[done + _bi] = 0;
                    }
                }
            }
            done += chunk;
        }
        self.pos = self.pos.saturating_add(done as u64);
        Ok(done)
    }
    pub fn read_exact(&mut self, buf: &mut [u8]) -> FsResult<()> {
        let mut done = 0;
        for _re_step in 0..=buf.len() {
            if done >= buf.len() {
                break;
            }
            let n = self.read(&mut buf[done..])?;
            if n == 0 {
                return Err(FsError::IoError);
            }
            done += n;
        }
        Ok(())
    }
}

/// Buffered writer: collects the file (cap MAX_WRITE_FILE) and
/// writes it whole on finish, through the ordered write path.
pub struct Ext4StreamWriter {
    fs: Arc<Ext4Fs>,
    path: String,
    buf: Vec<u8>,
    expected: u64,
}

impl Ext4StreamWriter {
    pub fn write_chunk(&mut self, data: &[u8]) -> FsResult<()> {
        if (self.buf.len() as u64).saturating_add(data.len() as u64)
            > MAX_WRITE_FILE
        {
            return Err(FsError::NoSpace);
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }
    pub fn finish(self) -> FsResult<()> {
        if self.buf.len() as u64 != self.expected {
            // Still write what arrived; callers check sizes.
            println!(
                "[ext4] stream writer {}: {} bytes, expected {}",
                self.path,
                self.buf.len(),
                self.expected
            );
        }
        self.fs.write_file(&self.path, &self.buf)
    }
    pub fn abort(self) {}
}

// ---- write transaction ------------------------------------------------
// Staged metadata blocks tagged by commit phase:
//   phase 2: allocation bitmaps + group descriptors
//   phase 3: inode table + directory blocks (+ dir extent leaves)
//   phase 4: freed bitmaps + group descriptors
// File data and file extent-tree leaves are written directly and
// flushed before phase 2. Superblock is marked dirty before
// anything and clean after phase 4 (see module docs).
struct Tx {
    staged: Vec<(u8, u64, Vec<u8>)>,
    /// Reserved (not yet bitmap-committed) block runs.
    reserved: Vec<(u64, u32)>,
    reserved_inodes: Vec<u32>,
    /// Superblock snapshot taken after begin_write.
    /// Planning mutates the in-memory free counts as it
    /// stages bitmap updates; if the operation then
    /// fails before commit, the counts must roll back
    /// or the next successful op persists them against
    /// bitmaps that never changed (round 36).
    sb_snapshot: Vec<u8>,
}

impl Tx {
    fn new(sb_snapshot: Vec<u8>) -> Self {
        Self {
            staged: Vec::new(),
            reserved: Vec::new(),
            reserved_inodes: Vec::new(),
            sb_snapshot,
        }
    }
    fn stage(&mut self, phase: u8, block: u64, data: Vec<u8>) {
        for _st_i in 0..self.staged.len() {
            if self.staged[_st_i].0 == phase && self.staged[_st_i].1 == block {
                self.staged[_st_i].2 = data;
                return;
            }
        }
        self.staged.push((phase, block, data));
    }
    fn staged_block(&self, block: u64) -> Option<&Vec<u8>> {
        // Latest phase wins (planning reads see all staged writes).
        let mut best: Option<usize> = None;
        for _sb_i in 0..self.staged.len() {
            if self.staged[_sb_i].1 == block {
                let better = match best {
                    Some(b) if b < self.staged.len() => self.staged[_sb_i].0 >= self.staged[b].0,
                    _ => true,
                };
                if better {
                    best = Some(_sb_i);
                }
            }
        }
        match best {
            Some(b) if b < self.staged.len() => Some(&self.staged[b].2),
            _ => None,
        }
    }
}

impl Inner {
    fn tx_read_block(&self, tx: &Tx, block: u64) -> FsResult<Vec<u8>> {
        match tx.staged_block(block) {
            Some(data) => Ok(data.clone()),
            None => self.read_block(block),
        }
    }

    fn tx_commit_phase(&self, tx: &mut Tx, phase: u8) -> FsResult<()> {
        let mut i = 0;
        for _tcp_step in 0..=tx.staged.len() {
            if i >= tx.staged.len() {
                break;
            }
            if tx.staged[i].0 == phase {
                let (_, block, data) = tx.staged.remove(i);
                self.write_block(block, &data)?;
            } else {
                i += 1;
            }
        }
        self.flush()
    }

    fn write_superblock(&mut self, state: u16) -> FsResult<()> {
        if self.sb.len() < 1024 {
            return Err(FsError::InvalidFilesystem);
        }
        wr16(&mut self.sb, 0x3A, state);
        wr32(&mut self.sb, 0x30, (now_unix() & 0xFFFF_FFFF) as u32); // wtime
        if self.metadata_csum {
            wr32(&mut self.sb, 0x3FC, 0);
            let csum = crc32c(0xFFFF_FFFF, &self.sb[..0x3FC]);
            wr32(&mut self.sb, 0x3FC, csum);
        }
        let sb = self.sb.clone();
        self.write_bytes(1024, &sb)?;
        self.flush()
    }

    fn begin_write(&mut self) -> FsResult<()> {
        if !self.write_enabled {
            println!("[ext4] write refused: {}", self.ro_reason);
            return Err(FsError::ReadOnly);
        }
        if !self.geometry_ok() {
            return Err(FsError::InvalidFilesystem);
        }
        if !self.dirty {
            if !self.mnt_counted {
                let mnt = rd16(&self.sb, 0x34).wrapping_add(1);
                wr16(&mut self.sb, 0x34, mnt);
                self.mnt_counted = true;
            }
            // last_mounted
            for _lm_i in 0x88..0xC8 {
                if _lm_i < self.sb.len() {
                    self.sb[_lm_i] = 0;
                }
            }
            let path = b"LenaOS /linux";
            if self.sb.len() < 0x88 + path.len() {
                return Err(FsError::InvalidFilesystem);
            }
            self.sb[0x88..0x88 + path.len()].copy_from_slice(path);
            self.write_superblock(2)?; // EXT2_ERROR_FS until sync
            self.dirty = true;
        }
        Ok(())
    }

    fn sync_locked(&mut self) -> FsResult<()> {
        self.flush()?;
        if self.dirty {
            if !self.write_enabled {
                // A write error mid-commit may have
                // partially applied: marking clean here
                // would hide that from fsck (round 36).
                return Err(FsError::IoError);
            }
            self.write_superblock(1)?; // EXT2_VALID_FS
            self.dirty = false;
        }
        Ok(())
    }

    /// Finish a write op: commit phases in order, then
    /// mark clean. A planning failure commits nothing:
    /// staged metadata is discarded, the superblock
    /// counts roll back to the snapshot, and the fs is
    /// marked clean again (direct data writes only ever
    /// landed in still-free blocks). A commit-phase
    /// failure may have partially applied: the fs stays
    /// marked dirty, writes are disabled, and sync()
    /// refuses to mark it clean — fsck is the recovery
    /// path, by design.
    fn finish_write(&mut self, tx: &mut Tx, result: FsResult<()>) -> FsResult<()> {
        let result = match result {
            Ok(()) => self
                .tx_commit_phase(tx, 2)
                .and_then(|()| self.write_superblock(2))
                .and_then(|()| self.tx_commit_phase(tx, 3))
                .and_then(|()| self.tx_commit_phase(tx, 4))
                .and_then(|()| self.sync_locked()),
            Err(e) => {
                self.sb = tx.sb_snapshot.clone();
                tx.staged.clear();
                return match self.sync_locked() {
                    Ok(()) => Err(e),
                    Err(se) => {
                        self.write_enabled = false;
                        self.ro_reason =
                            "write error — fsck in Linux before writing again";
                        Err(se)
                    }
                };
            }
        };
        if let Err(e) = result {
            if e == FsError::IoError {
                self.write_enabled = false;
                self.ro_reason = "write error — fsck in Linux before writing again";
                println!("[ext4] write error; fs left marked dirty for fsck");
            }
            return Err(e);
        }
        Ok(())
    }

    // -- group descriptor patching --
    fn gd_patch<F: FnOnce(&mut [u8])>(
        &self,
        tx: &mut Tx,
        phase: u8,
        group: u32,
        f: F,
    ) -> FsResult<()> {
        if !self.geometry_ok() || group >= self.groups {
            return Err(FsError::InvalidFilesystem);
        }
        let byte_off = self
            .gdt_block()
            .saturating_mul(self.block_size as u64)
            .saturating_add(group as u64 * self.desc_size as u64);
        let block = byte_off / self.block_size as u64;
        let within = (byte_off % self.block_size as u64) as usize;
        let mut blk = self.tx_read_block(tx, block)?;
        if within + self.desc_size as usize > blk.len() {
            return Err(FsError::InvalidFilesystem);
        }
        f(&mut blk[within..within + self.desc_size as usize]);
        if self.metadata_csum {
            let desc = &mut blk[within..within + self.desc_size as usize];
            wr16(desc, 30, 0);
            let mut crc = crc32c(self.csum_seed, &group.to_le_bytes());
            crc = crc32c(crc, desc);
            wr16(desc, 30, (crc & 0xFFFF) as u16);
        }
        tx.stage(phase, block, blk);
        Ok(())
    }

    fn gd_read_tx(&self, tx: &Tx, group: u32) -> FsResult<Vec<u8>> {
        if !self.geometry_ok() || group >= self.groups {
            return Err(FsError::InvalidFilesystem);
        }
        let byte_off = self
            .gdt_block()
            .saturating_mul(self.block_size as u64)
            .saturating_add(group as u64 * self.desc_size as u64);
        let block = byte_off / self.block_size as u64;
        let within = (byte_off % self.block_size as u64) as usize;
        let blk = self.tx_read_block(tx, block)?;
        if within + self.desc_size as usize > blk.len() {
            return Err(FsError::InvalidFilesystem);
        }
        Ok(blk[within..within + self.desc_size as usize].to_vec())
    }

    fn gd_flags(&self, gd: &[u8]) -> u16 {
        if gd.len() < 20 {
            return 0;
        }
        rd16(gd, 18)
    }

    /// First block after the superblock + GDT: no
    /// bitmap or inode table may alias those.
    fn metadata_floor(&self) -> u64 {
        let gdt_bytes = (self.groups as u64).saturating_mul(self.desc_size as u64);
        let gdt_blocks = gdt_bytes.div_ceil(self.block_size.max(1) as u64);
        self.gdt_block().saturating_add(gdt_blocks)
    }

    fn itable_blocks(&self) -> u64 {
        (self.inodes_per_group as u64)
            .saturating_mul(self.inode_size as u64)
            .div_ceil(self.block_size.max(1) as u64)
    }

    /// Validate a group descriptor's metadata pointers
    /// before any write trusts them: in range, past the
    /// superblock/GDT, mutually distinct, inode table
    /// run inside the filesystem. With `strict`, the
    /// blocks must also be marked used in their block
    /// bitmap (a bitmap pointer aliasing a directory
    /// block fails its own self-bit; an inode table
    /// aliasing data fails the all-marked run check).
    /// Returns (block_bitmap, inode_bitmap, table).
    fn validate_gd(
        &self,
        tx: Option<&Tx>,
        group: u32,
        gd: &[u8],
        strict: bool,
    ) -> FsResult<(u64, u64, u64)> {
        if !self.geometry_ok() || group >= self.groups {
            return Err(FsError::InvalidFilesystem);
        }
        let bb = self.gd_block_bitmap(gd);
        let ib = self.gd_inode_bitmap(gd);
        let table = self.gd_inode_table(gd);
        let floor = self.metadata_floor();
        let table_end = table.saturating_add(self.itable_blocks());
        if bb < floor
            || ib < floor
            || table < floor
            || bb >= self.blocks_count
            || ib >= self.blocks_count
            || table_end > self.blocks_count
            || bb == ib
            || bb >= table && bb < table_end
            || ib >= table && ib < table_end
        {
            return Err(FsError::InvalidFilesystem);
        }
        if strict {
            // Block bitmap must mark itself used.
            if !self.block_marked_used(tx, bb, Some(bb))? {
                return Err(FsError::InvalidFilesystem);
            }
            if !self.block_marked_used(tx, ib, None)? {
                return Err(FsError::InvalidFilesystem);
            }
            for _tb_step in 0..self.itable_blocks() {
                let b = table.saturating_add(_tb_step);
                if !self.block_marked_used(tx, b, None)? {
                    return Err(FsError::InvalidFilesystem);
                }
            }
        }
        Ok((bb, ib, table))
    }

    /// Is `block` marked used in its group's block
    /// bitmap? `bitmap_override` reads that block as
    /// the bitmap itself (the self-bit check).
    fn block_marked_used(
        &self,
        tx: Option<&Tx>,
        block: u64,
        bitmap_override: Option<u64>,
    ) -> FsResult<bool> {
        if block < self.first_data_block as u64 || block >= self.blocks_count {
            return Ok(false);
        }
        let group = (((block - self.first_data_block as u64)
            / self.blocks_per_group.max(1) as u64)
            & 0xFFFF_FFFF) as u32;
        if group >= self.groups {
            return Ok(false);
        }
        let (start, _end) = self.group_range(group);
        let bitmap_block = match bitmap_override {
            Some(b) => b,
            None => {
                let gd = match tx {
                    Some(tx) => self.gd_read_tx(tx, group)?,
                    None => self.group_desc(group)?,
                };
                let bb = self.gd_block_bitmap(&gd);
                if bb < self.metadata_floor() || bb >= self.blocks_count {
                    return Err(FsError::InvalidFilesystem);
                }
                bb
            }
        };
        let bitmap = match tx {
            Some(tx) => self.tx_read_block(tx, bitmap_block)?,
            None => self.read_block(bitmap_block)?,
        };
        let bit = block.saturating_sub(start) as usize;
        if bit / 8 >= bitmap.len() {
            return Ok(false);
        }
        Ok(bitmap[bit / 8] >> (bit % 8) & 1 != 0)
    }

    /// Clip runs to [first_data_block, blocks_count),
    /// sort and merge overlaps/duplicates so freeing
    /// (or allocating) counts each block once and a
    /// run past the end terminates instead of looping.
    fn normalize_runs(&self, runs: &[(u64, u32)]) -> Vec<(u64, u32)> {
        let lo = self.first_data_block as u64;
        let hi = self.blocks_count;
        let mut clipped: Vec<(u64, u64)> = Vec::new();
        for _nr_i in 0..runs.len() {
            let (start, len) = runs[_nr_i];
            let end = start.saturating_add(len as u64);
            let s = start.max(lo);
            let e = end.min(hi);
            if s < e {
                clipped.push((s, e));
            }
        }
        clipped.sort_by_key(|r| r.0);
        let mut out: Vec<(u64, u32)> = Vec::new();
        for _nr_j in 0..clipped.len() {
            let (s, e) = clipped[_nr_j];
            if let Some(last) = out.last_mut() {
                let last_end = last.0.saturating_add(last.1 as u64);
                if s <= last_end {
                    let merged_end = last_end.max(e);
                    last.1 = (merged_end.saturating_sub(last.0).min(u32::MAX as u64) & 0xFFFF_FFFF) as u32;
                    continue;
                }
            }
            out.push((s, (e.saturating_sub(s).min(u32::MAX as u64) & 0xFFFF_FFFF) as u32));
        }
        out
    }

    /// After staging a bitmap block, refresh its checksum in the gd.
    fn bitmap_csum_patch(
        &self,
        tx: &mut Tx,
        phase: u8,
        group: u32,
        is_block_bitmap: bool,
        bitmap: &[u8],
    ) -> FsResult<()> {
        if !self.metadata_csum {
            return Ok(());
        }
        let bits = if is_block_bitmap {
            self.blocks_per_group
        } else {
            self.inodes_per_group
        };
        let nbytes = (bits as usize).div_ceil(8);
        if nbytes > bitmap.len() {
            return Err(FsError::InvalidFilesystem);
        }
        let csum = crc32c(self.csum_seed, &bitmap[..nbytes]);
        let desc64 = self.desc_size >= 64;
        self.gd_patch(tx, phase, group, |gd| {
            if gd.len() < 28 {
                return;
            }
            if is_block_bitmap {
                wr16(gd, 24, (csum & 0xFFFF) as u16);
                if desc64 && gd.len() >= 60 {
                    wr16(gd, 56, (csum >> 16) as u16);
                }
            } else {
                wr16(gd, 26, (csum & 0xFFFF) as u16);
                if desc64 && gd.len() >= 60 {
                    wr16(gd, 58, (csum >> 16) as u16);
                }
            }
        })
    }

    fn group_range(&self, group: u32) -> (u64, u64) {
        if group >= self.groups {
            return (self.blocks_count, self.blocks_count);
        }
        let start = (self.first_data_block as u64).saturating_add(
            group as u64 * self.blocks_per_group as u64,
        );
        let end = start
            .saturating_add(self.blocks_per_group as u64)
            .min(self.blocks_count);
        // start.min(end) == start.min(blocks_count) here
        // (end = min(start + bpg, blocks_count)).
        (start.min(end), end)
    }

    /// Reserve `n` blocks as up to `max_runs` contiguous
    /// runs. Bitmaps are not touched until
    /// `commit_alloc`. Groups still marked BLOCK_UNINIT
    /// are skipped: their bitmap was never initialised,
    /// so scanning it would hand out metadata blocks
    /// and leave the group flagged for e2fsck. Known
    /// metadata blocks (superblock/GDT, every group's
    /// bitmaps and inode table) are never handed out
    /// even if a crafted bitmap marks them free.
    fn reserve_blocks(
        &self,
        tx: &mut Tx,
        n: u32,
        max_runs: usize,
        goal_group: u32,
    ) -> FsResult<Vec<(u64, u32)>> {
        if n == 0 {
            return Ok(Vec::new());
        }
        if !self.geometry_ok() || max_runs == 0 {
            return Err(FsError::InvalidFilesystem);
        }
        if self.free_blocks().saturating_sub(self.reserved_blocks()) < n as u64 {
            return Err(FsError::NoSpace);
        }
        // Metadata ranges that must never be allocated.
        let mut metadata: Vec<(u64, u64)> =
            vec![(0, self.metadata_floor())];
        for _mg in 0..self.groups {
            let gd = self.gd_read_tx(tx, _mg)?;
            let bb = self.gd_block_bitmap(&gd);
            let ib = self.gd_inode_bitmap(&gd);
            let table = self.gd_inode_table(&gd);
            metadata.push((bb, bb.saturating_add(1)));
            metadata.push((ib, ib.saturating_add(1)));
            metadata.push((
                table,
                table.saturating_add(self.itable_blocks()),
            ));
        }
        let saved_reserved = tx.reserved.len();
        // First try one contiguous run.
        for gi in 0..self.groups {
            let group = (goal_group.wrapping_add(gi)) % self.groups;
            let gd = self.gd_read_tx(tx, group)?;
            if self.gd_flags(&gd) & BG_BLOCK_UNINIT != 0 {
                continue;
            }
            let (bitmap_block, _, _) =
                self.validate_gd(Some(tx), group, &gd, true)?;
            let bitmap = self.tx_read_block(tx, bitmap_block)?;
            let (start, end) = self.group_range(group);
            let mut local_metadata: Vec<(u64, u64)> = Vec::new();
            for _lm in 0..metadata.len() {
                let (ms, me) = metadata[_lm];
                if ms < end && me > start {
                    local_metadata.push((ms, me));
                }
            }
            let mut run_start: Option<u64> = None;
            let mut run_len = 0u32;
            for block in start..end {
                let bit = (block - start) as usize;
                if bit / 8 >= bitmap.len() {
                    return Err(FsError::InvalidFilesystem);
                }
                let mut used = bitmap[bit / 8] >> (bit % 8) & 1 != 0;
                for _ri in 0..tx.reserved.len() {
                    let (rs, rl) = tx.reserved[_ri];
                    if block >= rs && block < rs.saturating_add(rl as u64) {
                        used = true;
                    }
                }
                for _mi in 0..local_metadata.len() {
                    let (ms, me) = local_metadata[_mi];
                    if block >= ms && block < me {
                        used = true;
                    }
                }
                if used {
                    run_start = None;
                    run_len = 0;
                } else {
                    if run_start.is_none() {
                        run_start = Some(block);
                    }
                    run_len = run_len.saturating_add(1);
                    if run_len >= n {
                        let run = (run_start.unwrap(), n);
                        tx.reserved.push(run);
                        return Ok(vec![run]);
                    }
                }
            }
        }
        // Fragmented: collect runs per group scan.
        let mut runs: Vec<(u64, u32)> = Vec::new();
        let mut remaining = n;
        for gi2 in 0..self.groups {
            if remaining == 0 || runs.len() >= max_runs {
                break;
            }
            let group = (goal_group.wrapping_add(gi2)) % self.groups;
            let gd = self.gd_read_tx(tx, group)?;
            if self.gd_flags(&gd) & BG_BLOCK_UNINIT != 0 {
                continue;
            }
            let (bitmap_block, _, _) =
                self.validate_gd(Some(tx), group, &gd, true)?;
            let bitmap = self.tx_read_block(tx, bitmap_block)?;
            let (start, end) = self.group_range(group);
            let mut local_metadata: Vec<(u64, u64)> = Vec::new();
            for _lm2 in 0..metadata.len() {
                let (ms, me) = metadata[_lm2];
                if ms < end && me > start {
                    local_metadata.push((ms, me));
                }
            }
            let mut block = start;
            for _frag_step in 0..end.saturating_sub(start).saturating_add(1) {
                if block >= end || remaining == 0 || runs.len() >= max_runs {
                    break;
                }
                let bit = block.saturating_sub(start) as usize;
                if bit / 8 >= bitmap.len() {
                    tx.reserved.truncate(saved_reserved);
                    return Err(FsError::InvalidFilesystem);
                }
                let mut used = bitmap[bit / 8] >> (bit % 8) & 1 != 0;
                for _ri2 in 0..tx.reserved.len() {
                    let (rs, rl) = tx.reserved[_ri2];
                    if block >= rs && block < rs.saturating_add(rl as u64) {
                        used = true;
                    }
                }
                for _mi2 in 0..local_metadata.len() {
                    let (ms, me) = local_metadata[_mi2];
                    if block >= ms && block < me {
                        used = true;
                    }
                }
                if used {
                    block = block.saturating_add(1);
                    continue;
                }
                let run_start = block;
                for _run_step in 0..end.saturating_sub(block).saturating_add(1) {
                    if block >= end {
                        break;
                    }
                    let bit = block.saturating_sub(start) as usize;
                    if bit / 8 >= bitmap.len() {
                        break;
                    }
                    let mut u = bitmap[bit / 8] >> (bit % 8) & 1 != 0;
                    for _ri3 in 0..tx.reserved.len() {
                        let (rs, rl) = tx.reserved[_ri3];
                        if block >= rs
                            && block < rs.saturating_add(rl as u64)
                        {
                            u = true;
                        }
                    }
                    for _mi3 in 0..local_metadata.len() {
                        let (ms, me) = local_metadata[_mi3];
                        if block >= ms && block < me {
                            u = true;
                        }
                    }
                    if u {
                        break;
                    }
                    block = block.saturating_add(1);
                }
                let avail = (block.saturating_sub(run_start).min(u32::MAX as u64) & 0xFFFF_FFFF) as u32;
                let take = avail.min(remaining);
                if take == 0 {
                    break;
                }
                runs.push((run_start, take));
                tx.reserved.push((run_start, take));
                remaining -= take;
            }
        }
        if remaining > 0 {
            // Roll back only this call's reservations
            // (retain-by-value also removed identical
            // runs reserved earlier in the transaction).
            tx.reserved.truncate(saved_reserved);
            return Err(FsError::NoSpace);
        }
        Ok(runs)
    }

    /// Stage bitmap/gd/sb updates for reserved runs (phase 2).
    fn commit_alloc(&mut self, tx: &mut Tx, runs: &[(u64, u32)]) -> FsResult<()> {
        self.commit_runs(tx, runs, 2, true)
    }

    /// Stage bitmap/gd/sb updates freeing runs (phase 4).
    /// Runs are clipped to the filesystem and merged
    /// first: a crafted extent past blocks_count used
    /// to loop forever here, and duplicate/overlapping
    /// extents inflated the free counts (round 36).
    fn commit_free(&mut self, tx: &mut Tx, runs: &[(u64, u32)]) -> FsResult<()> {
        self.commit_runs(tx, runs, 4, false)
    }

    fn commit_runs(
        &mut self,
        tx: &mut Tx,
        runs: &[(u64, u32)],
        phase: u8,
        alloc: bool,
    ) -> FsResult<()> {
        if !self.geometry_ok() {
            return Err(FsError::InvalidFilesystem);
        }
        let runs = self.normalize_runs(runs);
        let mut total = 0u64;
        for _cr_i in 0..runs.len() {
            let (start, len) = runs[_cr_i];
            total = total.saturating_add(len as u64);
            let run_end = start.saturating_add(len as u64);
            let mut block = start;
            for _cr_step in 0..len.saturating_add(1) {
                if block >= run_end {
                    break;
                }
                if block < self.first_data_block as u64
                    || self.blocks_per_group == 0
                {
                    return Err(FsError::InvalidFilesystem);
                }
                let group = (((block - self.first_data_block as u64)
                    / self.blocks_per_group as u64)
                    & 0xFFFF_FFFF) as u32;
                let (gstart, gend) = self.group_range(group);
                let chunk_end = run_end.min(gend);
                if chunk_end <= block {
                    return Err(FsError::InvalidFilesystem);
                }
                let gd = self.gd_read_tx(tx, group)?;
                let (bitmap_block, _, _) =
                    self.validate_gd(Some(tx), group, &gd, false)?;
                let mut bitmap = self.tx_read_block(tx, bitmap_block)?;
                for b in block..chunk_end {
                    let bit = b.saturating_sub(gstart) as usize;
                    if bit / 8 >= bitmap.len() {
                        return Err(FsError::InvalidFilesystem);
                    }
                    if alloc {
                        bitmap[bit / 8] |= 1 << (bit % 8);
                    } else {
                        bitmap[bit / 8] &= !(1 << (bit % 8));
                    }
                }
                let count = (chunk_end.saturating_sub(block).min(u32::MAX as u64) & 0xFFFF_FFFF) as u32;
                tx.stage(phase, bitmap_block, bitmap.clone());
                self.bitmap_csum_patch(tx, phase, group, true, &bitmap)?;
                let desc64 = self.desc_size >= 64;
                let bpg = self.blocks_per_group;
                self.gd_patch(tx, phase, group, |gd| {
                    if gd.len() < 14 {
                        return;
                    }
                    let free = rd16(gd, 12) as u32
                        | if desc64 && gd.len() >= 46 {
                            (rd16(gd, 44) as u32) << 16
                        } else {
                            0
                        };
                    let free = if alloc {
                        free.saturating_sub(count)
                    } else {
                        free.saturating_add(count).min(bpg)
                    };
                    wr16(gd, 12, (free & 0xFFFF) as u16);
                    if desc64 && gd.len() >= 46 {
                        wr16(gd, 44, (free >> 16) as u16);
                    }
                })?;
                block = chunk_end;
            }
        }
        let free = if alloc {
            self.free_blocks().saturating_sub(total)
        } else {
            self.free_blocks().saturating_add(total)
        };
        self.set_free_blocks(free);
        Ok(())
    }

    fn reserve_inode(&self, tx: &mut Tx, goal_group: u32) -> FsResult<u32> {
        if !self.geometry_ok() || self.sb.len() < 0x58 {
            return Err(FsError::InvalidFilesystem);
        }
        let first_ino = rd32(&self.sb, 0x54).max(11) as u64;
        for gi in 0..self.groups {
            let group = (goal_group.wrapping_add(gi)) % self.groups;
            let gd = self.gd_read_tx(tx, group)?;
            if self.gd_flags(&gd) & BG_INODE_UNINIT != 0 {
                continue;
            }
            let (_, bitmap_block, _) =
                self.validate_gd(Some(tx), group, &gd, true)?;
            let bitmap = self.tx_read_block(tx, bitmap_block)?;
            for _ri_inode_i in 0..self.inodes_per_group {
                // u64 arithmetic: group * ipg overflowed
                // u32 and aliased a low inode (round 36).
                let num = group as u64 * self.inodes_per_group as u64
                    + _ri_inode_i as u64
                    + 1;
                if num < first_ino || num < 11
                    || num > self.inodes_count as u64
                    || num > u32::MAX as u64
                {
                    continue;
                }
                if _ri_inode_i as usize / 8 >= bitmap.len() {
                    return Err(FsError::InvalidFilesystem);
                }
                let used = bitmap[_ri_inode_i as usize / 8] >> (_ri_inode_i % 8) & 1 != 0;
                // Exact cast: 11 <= num <= inodes_count
                // (a u32) checked above. Masking here hid
                // that bound from the ensures proof
                // (attempt 10); the value is unchanged.
                let num32 = num as u32;
                if !used && !tx.reserved_inodes.contains(&num32) {
                    tx.reserved_inodes.push(num32);
                    return Ok(num32);
                }
            }
        }
        Err(FsError::NoSpace)
    }

    fn commit_alloc_inode(&mut self, tx: &mut Tx, num: u32) -> FsResult<()> {
        if !self.geometry_ok() || num == 0 || num > self.inodes_count {
            return Err(FsError::InvalidFilesystem);
        }
        let group = (num - 1) / self.inodes_per_group;
        let index = (num - 1) % self.inodes_per_group;
        let gd = self.gd_read_tx(tx, group)?;
        let (_, bitmap_block, _) =
            self.validate_gd(Some(tx), group, &gd, false)?;
        let mut bitmap = self.tx_read_block(tx, bitmap_block)?;
        if index as usize / 8 >= bitmap.len() {
            return Err(FsError::InvalidFilesystem);
        }
        bitmap[index as usize / 8] |= 1 << (index % 8);
        tx.stage(2, bitmap_block, bitmap.clone());
        self.bitmap_csum_patch(tx, 2, group, false, &bitmap)?;
        let desc64 = self.desc_size >= 64;
        let ipg = self.inodes_per_group;
        self.gd_patch(tx, 2, group, |gd| {
            if gd.len() < 30 {
                return;
            }
            let free = rd16(gd, 14) as u32
                | if desc64 && gd.len() >= 48 { (rd16(gd, 46) as u32) << 16 } else { 0 };
            let free = free.saturating_sub(1);
            wr16(gd, 14, (free & 0xFFFF) as u16);
            if desc64 && gd.len() >= 48 {
                wr16(gd, 46, (free >> 16) as u16);
            }
            // bg_itable_unused: inodes at the end of the table that
            // have never been used; shrink it if we allocated into
            // that region.
            let unused = rd16(gd, 28) as u32
                | if desc64 && gd.len() >= 52 { (rd16(gd, 50) as u32) << 16 } else { 0 };
            if index >= ipg.saturating_sub(unused) {
                let unused = ipg.saturating_sub(index).saturating_sub(1);
                wr16(gd, 28, (unused & 0xFFFF) as u16);
                if desc64 && gd.len() >= 52 {
                    wr16(gd, 50, (unused >> 16) as u16);
                }
            }
        })?;
        let free = self.free_inodes().saturating_sub(1);
        self.set_free_inodes(free);
        Ok(())
    }

    fn commit_free_inode(&mut self, tx: &mut Tx, num: u32) -> FsResult<()> {
        if !self.geometry_ok() || num == 0 || num > self.inodes_count {
            return Err(FsError::InvalidFilesystem);
        }
        let group = (num - 1) / self.inodes_per_group;
        let index = (num - 1) % self.inodes_per_group;
        let gd = self.gd_read_tx(tx, group)?;
        let (_, bitmap_block, _) =
            self.validate_gd(Some(tx), group, &gd, false)?;
        let mut bitmap = self.tx_read_block(tx, bitmap_block)?;
        if index as usize / 8 >= bitmap.len() {
            return Err(FsError::InvalidFilesystem);
        }
        bitmap[index as usize / 8] &= !(1 << (index % 8));
        tx.stage(4, bitmap_block, bitmap.clone());
        self.bitmap_csum_patch(tx, 4, group, false, &bitmap)?;
        let desc64 = self.desc_size >= 64;
        let ipg = self.inodes_per_group;
        self.gd_patch(tx, 4, group, |gd| {
            if gd.len() < 16 {
                return;
            }
            let free = rd16(gd, 14) as u32
                | if desc64 && gd.len() >= 48 { (rd16(gd, 46) as u32) << 16 } else { 0 };
            // Cap at the group size, as commit_runs caps
            // free blocks at blocks_per_group: a crafted
            // gd count at/above ipg inflated past it and
            // u16::MAX + 1 wrapped to 0 (attempt 10).
            let free = free.saturating_add(1).min(ipg);
            wr16(gd, 14, (free & 0xFFFF) as u16);
            if desc64 && gd.len() >= 48 {
                wr16(gd, 46, (free >> 16) as u16);
            }
        })?;
        let free = self.free_inodes().saturating_add(1);
        self.set_free_inodes(free);
        Ok(())
    }

    fn gd_used_dirs(&self, tx: &mut Tx, group: u32, delta: i32) -> FsResult<()> {
        let desc64 = self.desc_size >= 64;
        let ipg = self.inodes_per_group;
        self.gd_patch(tx, 3, group, |gd| {
            if gd.len() < 18 {
                return;
            }
            let used = rd16(gd, 16) as u32
                | if desc64 && gd.len() >= 50 {
                    ((rd16(gd, 48) as u32) << 16)
                } else {
                    0
                };
            // u32 arithmetic + cap at the group size: the
            // old i32 read sign-flipped a crafted hi
            // half negative (count collapsed to 0) and
            // an at/above-ipg count inflated past ipg
            // (u16::MAX + 1 wrapped to 0; attempt 10).
            let used = if delta >= 0 {
                used.saturating_add(delta as u32)
            } else {
                used.saturating_sub(delta.unsigned_abs())
            }
            .min(ipg);
            wr16(gd, 16, (used & 0xFFFF) as u16);
            if desc64 && gd.len() >= 50 {
                wr16(gd, 48, (used >> 16) as u16);
            }
        })
    }

    /// Stage an inode (phase 3), refreshing its checksum.
    fn stage_inode(&self, tx: &mut Tx, num: u32, raw: &[u8]) -> FsResult<()> {
        if !self.geometry_ok()
            || num == 0
            || num > self.inodes_count
            || raw.len() < 128
            || raw.len() > self.inode_size as usize
        {
            return Err(FsError::InvalidFilesystem);
        }
        let group = (num - 1) / self.inodes_per_group;
        let index = (num - 1) % self.inodes_per_group;
        let gd = self.gd_read_tx(tx, group)?;
        let (_, _, table) = self.validate_gd(Some(tx), group, &gd, true)?;
        let byte_off = table
            .saturating_mul(self.block_size as u64)
            .saturating_add(index as u64 * self.inode_size as u64);
        let block = byte_off / self.block_size as u64;
        let within = (byte_off % self.block_size as u64) as usize;
        let mut blk = self.tx_read_block(tx, block)?;
        if within + raw.len() > blk.len() {
            return Err(FsError::InvalidFilesystem);
        }
        let mut raw = raw.to_vec();
        if self.metadata_csum {
            wr16(&mut raw, 124, 0);
            if raw.len() >= 132 {
                wr16(&mut raw, 130, 0);
            }
            let generation = rd32(&raw, 100);
            let mut crc = crc32c(self.csum_seed, &num.to_le_bytes());
            crc = crc32c(crc, &generation.to_le_bytes());
            crc = crc32c(crc, &raw);
            wr16(&mut raw, 124, (crc & 0xFFFF) as u16);
            if raw.len() >= 132 {
                wr16(&mut raw, 130, (crc >> 16) as u16);
            }
        }
        blk[within..within + raw.len()].copy_from_slice(&raw);
        tx.stage(3, block, blk);
        Ok(())
    }

    fn dir_block_csum(&self, dir: &InodeInfo, blk: &mut [u8]) {
        if !self.metadata_csum || blk.len() < 12 {
            return;
        }
        let bs = blk.len();
        // Tail entry: inode 0, rec_len 12, name_len 0, type 0xDE.
        wr32(blk, bs - 12, 0);
        wr16(blk, bs - 8, 12);
        blk[bs - 6] = 0;
        blk[bs - 5] = FT_TAIL;
        let mut crc = crc32c(self.csum_seed, &dir.num.to_le_bytes());
        crc = crc32c(crc, &dir.generation.to_le_bytes());
        crc = crc32c(crc, &blk[..bs - 12]);
        wr32(blk, bs - 4, crc);
    }

    fn dx_block_csum(&self, dir: &InodeInfo, blk: &mut [u8], entries_off: usize) {
        if !self.metadata_csum || blk.len() < 8 || entries_off > blk.len() {
            return;
        }
        let bs = blk.len();
        // The dx checksum covers the block up to the end of the
        // index entries plus the (zeroed) dx_tail that follows
        // them, and is stored in the tail at the end of the block.
        // Verified against e2fsck-created indexes: crc over
        // blk[..entries_off + (count + 1) * 8].
        let (_, count) = dx_countlimit(blk, entries_off);
        let crc_end = entries_off
            .saturating_add((count as usize).saturating_add(1) * 8)
            .min(bs - 8)
            .max(8);
        for _dxc_i in (crc_end - 8)..crc_end {
            blk[_dxc_i] = 0;
        }
        wr32(blk, bs - 8, 0);
        let mut crc = crc32c(self.csum_seed, &dir.num.to_le_bytes());
        crc = crc32c(crc, &dir.generation.to_le_bytes());
        crc = crc32c(crc, &blk[..crc_end]);
        wr32(blk, bs - 4, crc);
    }

    fn extent_leaf_csum(&self, inode_num: u32, generation: u32, blk: &mut [u8]) {
        if !self.metadata_csum || blk.len() < 4 {
            return;
        }
        let bs = blk.len();
        let mut crc = crc32c(self.csum_seed, &inode_num.to_le_bytes());
        crc = crc32c(crc, &generation.to_le_bytes());
        crc = crc32c(crc, &blk[..bs - 4]);
        wr32(blk, bs - 4, crc);
    }

    /// Build an extent tree for `extents` (sorted, merged).
    /// Returns (i_block bytes, tree leaf blocks). Leaf blocks are
    /// staged at `phase` (2-phase data writes pass phase 0 and
    /// write them directly instead — see write_file).
    fn build_extent_tree(
        &mut self,
        tx: &mut Tx,
        inode_num: u32,
        generation: u32,
        extents: &[Extent],
        goal_group: u32,
        leaf_phase: u8,
    ) -> FsResult<([u8; 60], Vec<u64>)> {
        if !valid_block_size(self.block_size) {
            return Err(FsError::InvalidFilesystem);
        }
        // An extent length field holds at most 32768
        // (above that is the uninitialised flag): split
        // longer runs instead of truncating them.
        let mut split_extents: Vec<Extent> = Vec::new();
        for _be_i in 0..extents.len() {
            let e = &extents[_be_i];
            if e.len == 0 || e.physical >= self.blocks_count {
                return Err(FsError::InvalidFilesystem);
            }
            let mut done = 0u32;
            for _be_step in 0..e.len.saturating_add(1) {
                if done >= e.len {
                    break;
                }
                let take = (e.len - done).min(32768);
                split_extents.push(Extent {
                    logical: e.logical.saturating_add(done),
                    physical: e.physical.saturating_add(done as u64),
                    len: take,
                    uninit: false,
                });
                done = done.saturating_add(take);
            }
        }
        let extents: &[Extent] = &split_extents;
        let mut i_block = [0u8; 60];
        let write_extent = |dst: &mut [u8], e: &Extent| {
            wr32(dst, 0, e.logical);
            wr16(dst, 4, (e.len & 0xFFFF) as u16);
            wr16(dst, 6, ((e.physical >> 32) & 0xFFFF) as u16);
            wr32(dst, 8, (e.physical & 0xFFFF_FFFF) as u32);
        };
        if extents.len() <= 4 {
            wr16(&mut i_block, 0, EXTENT_MAGIC);
            wr16(&mut i_block, 2, extents.len() as u16);
            wr16(&mut i_block, 4, 4);
            wr16(&mut i_block, 6, 0);
            for _be_root_i in 0..extents.len() {
                if 12 + _be_root_i * 12 + 12 > i_block.len() {
                    return Err(FsError::InvalidFilesystem);
                }
                write_extent(
                    &mut i_block
                        [12 + _be_root_i * 12..12 + _be_root_i * 12 + 12],
                    &extents[_be_root_i],
                );
            }
            return Ok((i_block, Vec::new()));
        }
        // Depth 1: up to 4 leaf blocks.
        let per_leaf = ((self.block_size as usize - 12 - 4) / 12).max(1);
        let leaves_needed = extents.len().div_ceil(per_leaf);
        if leaves_needed > 4 {
            return Err(FsError::NoSpace);
        }
        let leaf_runs = self.reserve_blocks(tx, leaves_needed as u32, 4, goal_group)?;
        let mut leaf_blocks: Vec<u64> = Vec::new();
        for _be_lr_i in 0..leaf_runs.len() {
            let (start, len) = leaf_runs[_be_lr_i];
            for _be_lb_i in 0..len {
                leaf_blocks.push(start.saturating_add(_be_lb_i as u64));
            }
        }
        wr16(&mut i_block, 0, EXTENT_MAGIC);
        wr16(&mut i_block, 2, leaves_needed as u16);
        wr16(&mut i_block, 4, 4);
        wr16(&mut i_block, 6, 1);
        for li in 0..leaves_needed {
            let chunk_start = li * per_leaf;
            let chunk_end = (chunk_start + per_leaf).min(extents.len());
            let chunk = &extents[chunk_start..chunk_end];
            if chunk.is_empty() || li >= leaf_blocks.len() {
                return Err(FsError::InvalidFilesystem);
            }
            let leaf = leaf_blocks[li];
            let mut blk = vec![0u8; self.block_size as usize];
            wr16(&mut blk, 0, EXTENT_MAGIC);
            wr16(&mut blk, 2, chunk.len() as u16);
            wr16(&mut blk, 4, per_leaf as u16);
            wr16(&mut blk, 6, 0);
            for _be_leaf_i in 0..chunk.len() {
                if 12 + _be_leaf_i * 12 + 12 > blk.len() {
                    return Err(FsError::InvalidFilesystem);
                }
                write_extent(
                    &mut blk[12 + _be_leaf_i * 12..12 + _be_leaf_i * 12 + 12],
                    &chunk[_be_leaf_i],
                );
            }
            self.extent_leaf_csum(inode_num, generation, &mut blk);
            if leaf_phase == 0 {
                self.write_block(leaf, &blk)?;
            } else {
                tx.stage(leaf_phase, leaf, blk);
            }
            // Index entry in root.
            let e = &mut i_block[12 + li * 12..12 + li * 12 + 12];
            wr32(e, 0, chunk[0].logical);
            wr32(e, 4, (leaf & 0xFFFF_FFFF) as u32);
            wr16(e, 8, ((leaf >> 32) & 0xFFFF) as u16);
            wr16(e, 10, 0);
        }
        self.commit_alloc(tx, &leaf_runs)?;
        Ok((i_block, leaf_blocks))
    }

    /// All blocks owned by an inode: data runs + tree/indirect
    /// blocks, as (start, len) runs for freeing.
    fn collect_blocks(&self, inode: &InodeInfo) -> FsResult<Vec<(u64, u32)>> {
        if inode.raw.len() < 100 {
            return Err(FsError::InvalidFilesystem);
        }
        // Fast symlinks and device/fifo/socket inodes
        // own no blocks; extents_of already returns
        // none for them, and the indirect pointers
        // below must not be read either.
        if !inode.is_reg() && !inode.is_dir() && !inode.is_link() {
            return Ok(Vec::new());
        }
        if inode.is_link()
            && inode.flags & EXT4_EXTENTS_FL == 0
            && rd32(&inode.raw, 28) == 0
            && inode.size <= 60
        {
            return Ok(Vec::new());
        }
        let mut runs: Vec<(u64, u32)> = Vec::new();
        let owned = self.extents_of(inode)?;
        for _cb_i in 0..owned.len() {
            if owned[_cb_i].physical != 0 {
                runs.push((owned[_cb_i].physical, owned[_cb_i].len));
            }
        }
        if inode.flags & EXT4_EXTENTS_FL != 0 {
            let mut leaves = Vec::new();
            let mut budget: u32 = 262144;
            self.collect_extent_leaves(
                &inode.raw[40..100],
                0,
                &mut leaves,
                &mut budget,
            )?;
            for _cb_leaf_i in 0..leaves.len() {
                runs.push((leaves[_cb_leaf_i], 1));
            }
        } else {
            let single = rd32(&inode.raw, 40 + 48);
            if single != 0 {
                runs.push((single as u64, 1));
            }
            let double = rd32(&inode.raw, 40 + 52);
            if double != 0 {
                runs.push((double as u64, 1));
                let blk = self.read_block(double as u64)?;
                for _cb_double_i in 0..(self.block_size / 4) {
                    if _cb_double_i as usize * 4 + 4 > blk.len() {
                        return Err(FsError::InvalidFilesystem);
                    }
                    let inner = rd32(&blk, _cb_double_i as usize * 4);
                    if inner != 0 {
                        runs.push((inner as u64, 1));
                    }
                }
            }
            let triple = rd32(&inode.raw, 40 + 56);
            if triple != 0 {
                // Refuse to free what we cannot fully walk.
                return Err(FsError::NotImplemented);
            }
        }
        Ok(runs)
    }

    fn collect_extent_leaves(
        &self,
        node: &[u8],
        depth_guard: u32,
        out: &mut Vec<u64>,
        budget: &mut u32,
    ) -> FsResult<()> {
        if depth_guard > 5 || node.len() < 12 || rd16(node, 0) != EXTENT_MAGIC {
            return Err(FsError::InvalidFilesystem);
        }
        if *budget == 0 || out.len() >= MAX_EXTENTS {
            return Err(FsError::InvalidFilesystem);
        }
        *budget -= 1;
        let entries = rd16(node, 2) as usize;
        let depth = rd16(node, 6);
        if 12 + entries * 12 > node.len() {
            return Err(FsError::InvalidFilesystem);
        }
        if depth == 0 {
            return Ok(());
        }
        for _cel_i in 0..entries {
            let e = &node[12 + _cel_i * 12..12 + _cel_i * 12 + 12];
            let leaf = rd32(e, 4) as u64 | ((rd16(e, 8) as u64) << 32);
            if leaf >= self.blocks_count {
                return Err(FsError::InvalidFilesystem);
            }
            if out.len() >= MAX_EXTENTS {
                return Err(FsError::InvalidFilesystem);
            }
            out.push(leaf);
            let blk = self.read_block(leaf)?;
            self.collect_extent_leaves(&blk, depth_guard + 1, out, budget)?;
        }
        Ok(())
    }
}

// ---- directory mutation ------------------------------------------------
struct DirEntryRaw {
    off: usize,
    inode: u32,
    rec_len: usize,
    name: Vec<u8>,
    ftype: u8,
}

fn parse_dir_entries_raw(blk: &[u8]) -> Vec<DirEntryRaw> {
    let mut out = Vec::new();
    let mut off = 0usize;
    for _pdr_step in 0..=(blk.len() / 8) {
        if off + 8 > blk.len() {
            break;
        }
        let inode = rd32(blk, off);
        let rec_len = rd16(blk, off + 4) as usize;
        let name_len = blk[off + 6] as usize;
        let ftype = blk[off + 7];
        if rec_len < 8 || rec_len % 4 != 0 || off + rec_len > blk.len() {
            break;
        }
        if ftype == FT_TAIL && name_len == 0 {
            break;
        }
        if inode != 0 && name_len > 0 && 8 + name_len <= rec_len {
            out.push(DirEntryRaw {
                off,
                inode,
                rec_len,
                name: blk[off + 8..off + 8 + name_len].to_vec(),
                ftype,
            });
        }
        off = off.saturating_add(rec_len).min(blk.len());
    }
    out
}

fn entry_needed(name_len: usize) -> usize {
    let needed = 8usize.saturating_add(name_len);
    needed.saturating_add((4 - needed % 4) % 4)
}

/// Try to insert into a directory leaf block image. Returns true
/// if inserted (block modified, csum not yet refreshed).
fn insert_into_leaf(
    blk: &mut [u8],
    name: &[u8],
    inode: u32,
    ftype: u8,
    has_tail: bool,
) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    let bs = blk.len();
    if bs < 12 {
        return false;
    }
    let limit = if has_tail { bs - 12 } else { bs };
    let needed = entry_needed(name.len());
    let mut off = 0usize;
    for _iil_step in 0..=(limit / 8) {
        if off + 8 > limit {
            break;
        }
        let rec_len = rd16(blk, off + 4) as usize;
        let name_len = blk[off + 6] as usize;
        if rec_len < 8 || rec_len % 4 != 0 || off + rec_len > limit {
            return false;
        }
        let cur_needed = if rd32(blk, off) == 0 {
            0
        } else {
            entry_needed(name_len)
        };
        if rec_len >= cur_needed && rec_len - cur_needed >= needed {
            let new_off = off + cur_needed;
            let new_rec = rec_len - cur_needed;
            if cur_needed > 0 {
                wr16(blk, off + 4, cur_needed as u16);
            }
            wr32(blk, new_off, inode);
            wr16(blk, new_off + 4, new_rec as u16);
            blk[new_off + 6] = name.len() as u8;
            blk[new_off + 7] = ftype;
            blk[new_off + 8..new_off + 8 + name.len()].copy_from_slice(name);
            return true;
        }
        off = off.saturating_add(rec_len).min(limit);
    }
    false
}

/// Rewrite a leaf block containing exactly `entries` (compacted,
/// last entry stretches to the tail).
fn build_leaf(
    bs: usize,
    entries: &[(Vec<u8>, u32, u8)],
    has_tail: bool,
) -> Option<Vec<u8>> {
    if bs < 12 || bs > 65535 {
        return None;
    }
    let limit = if has_tail { bs - 12 } else { bs };
    let mut total = 0usize;
    for _bl_i in 0..entries.len() {
        if entries[_bl_i].0.is_empty() || entries[_bl_i].0.len() > 255 {
            return None;
        }
        total = total.saturating_add(entry_needed(entries[_bl_i].0.len()));
    }
    if total > limit {
        return None;
    }
    let mut blk = vec![0u8; bs];
    if blk.len() < 12 {
        return None;
    }
    let mut off = 0usize;
    for _bl_entry_i in 0..entries.len() {
        let (name, inode, ftype) = &entries[_bl_entry_i];
        if name.is_empty()
            || name.len() > 255
            || off + 8 + name.len() > blk.len()
        {
            return None;
        }
        let rec = if _bl_entry_i + 1 == entries.len() {
            limit.saturating_sub(off)
        } else {
            entry_needed(name.len())
        };
        if rec > 65535 {
            return None;
        }
        wr32(&mut blk, off, *inode);
        wr16(&mut blk, off + 4, (rec & 0xFFFF) as u16);
        blk[off + 6] = (name.len() & 0xFF) as u8;
        blk[off + 7] = *ftype;
        blk[off + 8..off + 8 + name.len()].copy_from_slice(name);
        off = off.saturating_add(rec).min(limit);
    }
    if entries.is_empty() {
        if blk.len() < 8 {
            return None;
        }
        // One deleted entry spanning the block.
        wr32(&mut blk, 0, 0);
        wr16(&mut blk, 4, (limit & 0xFFFF) as u16);
        blk[6] = 0;
        blk[7] = 0;
    }
    Some(blk)
}

impl Inner {
    /// Insert (name -> child) into parent dir. Parent inode raw is
    /// updated in place in `parent` (size/extents/times) and staged
    /// by the caller. Allocations are reserved + bitmap-committed
    /// (phase 2); dir blocks staged phase 3.
    fn dir_insert(
        &mut self,
        tx: &mut Tx,
        parent: &mut InodeInfo,
        name: &[u8],
        child: u32,
        ftype: u8,
    ) -> FsResult<()> {
        if parent.flags & EXT4_EXTENTS_FL == 0 {
            return Err(FsError::ReadOnly);
        }
        if name.is_empty() || name.len() > 255 || !self.geometry_ok() {
            return Err(FsError::InvalidArgument);
        }
        if parent.flags & EXT4_INDEX_FL != 0
            && self.feature_compat & COMPAT_DIR_INDEX == 0
        {
            // Indexed inode without the compat feature:
            // a linear insert would write into the dx
            // index area of block 0.
            return Err(FsError::InvalidFilesystem);
        }
        let bs = self.block_size as usize;
        let has_tail = self.metadata_csum;
        let mut extents = self.extents_of(parent)?;
        let blocks64 = parent.size / bs as u64;
        if blocks64 > self.blocks_count || blocks64 > 1048576 {
            return Err(FsError::InvalidFilesystem);
        }
        if parent.num == 0 || self.inodes_per_group == 0 {
            return Err(FsError::InvalidFilesystem);
        }
        let mut blocks = (blocks64 & 0xFFFF_FFFF) as u32;
        let goal = (parent.num - 1) / self.inodes_per_group;

        if parent.flags & EXT4_INDEX_FL != 0
            && self.feature_compat & COMPAT_DIR_INDEX != 0
        {
            return self.dir_insert_indexed(
                tx, parent, name, child, ftype, &mut extents, &mut blocks, goal,
            );
        }

        // Linear directory: any block with slack, else append.
        for logical in 0..blocks {
            let Some(phys) = Self::map_block(&extents, logical) else {
                continue;
            };
            let mut blk = self.tx_read_block(tx, phys)?;
            if insert_into_leaf(&mut blk, name, child, ftype, has_tail) {
                self.dir_block_csum(parent, &mut blk);
                tx.stage(3, phys, blk);
                return Ok(());
            }
        }
        // Append a new block.
        let runs = self.reserve_blocks(tx, 1, 1, goal)?;
        if runs.is_empty() {
            return Err(FsError::NoSpace);
        }
        let phys = runs[0].0;
        self.commit_alloc(tx, &runs)?;
        let mut blk = build_leaf(bs, &[(name.to_vec(), child, ftype)], has_tail)
            .ok_or(FsError::InvalidArgument)?;
        self.dir_block_csum(parent, &mut blk);
        tx.stage(3, phys, blk);
        self.dir_append_block(tx, parent, &mut extents, blocks, phys, goal)?;
        Ok(())
    }

    /// Append logical block `logical` (= old block count) at
    /// physical `phys`, updating parent size/extent tree/i_blocks.
    fn dir_append_block(
        &mut self,
        tx: &mut Tx,
        parent: &mut InodeInfo,
        extents: &mut Vec<Extent>,
        logical: u32,
        phys: u64,
        goal: u32,
    ) -> FsResult<()> {
        if phys >= self.blocks_count
            || parent.raw.len() < 100
            || parent.size.saturating_add(self.block_size as u64)
                > u32::MAX as u64
        {
            return Err(FsError::NoSpace);
        }
        // Merge into extents.
        if let Some(last) = extents.last_mut() {
            if last.logical.saturating_add(last.len) == logical
                && last.physical.saturating_add(last.len as u64) == phys
                && last.len < 32768
            {
                last.len += 1;
            } else {
                extents.push(Extent {
                    logical,
                    physical: phys,
                    len: 1,
                    uninit: false,
                });
            }
        } else {
            extents.push(Extent {
                logical,
                physical: phys,
                len: 1,
                uninit: false,
            });
        }
        let mut old_leaves = Vec::new();
        let mut leaf_budget: u32 = 262144;
        self.collect_extent_leaves(
            &parent.raw[40..100],
            0,
            &mut old_leaves,
            &mut leaf_budget,
        )?;
        let (i_block, tree_leaves) = self.build_extent_tree(
            tx,
            parent.num,
            parent.generation,
            extents,
            goal,
            3,
        )?;
        parent.raw[40..100].copy_from_slice(&i_block);
        parent.size = parent.size.saturating_add(self.block_size as u64);
        wr32(&mut parent.raw, 4, (parent.size & 0xFFFF_FFFF) as u32);
        let mut data_blocks: u64 = 0;
        for _dab_i in 0..extents.len() {
            data_blocks = data_blocks.saturating_add(extents[_dab_i].len as u64);
        }
        self.set_i_blocks(parent, data_blocks.saturating_add(tree_leaves.len() as u64));
        if !old_leaves.is_empty() {
            let mut runs: Vec<(u64, u32)> = Vec::new();
            for _ol_i in 0..old_leaves.len() {
                runs.push((old_leaves[_ol_i], 1));
            }
            self.commit_free(tx, &runs)?;
        }
        Ok(())
    }

    fn set_i_blocks(&self, inode: &mut InodeInfo, fs_blocks: u64) {
        if inode.raw.len() < 118 {
            return;
        }
        let units = fs_blocks.saturating_mul(self.block_size as u64 / 512);
        wr32(&mut inode.raw, 28, (units & 0xFFFF_FFFF) as u32);
        wr16(&mut inode.raw, 116, ((units >> 32) & 0xFFFF) as u16);
    }

    fn dir_insert_indexed(
        &mut self,
        tx: &mut Tx,
        parent: &mut InodeInfo,
        name: &[u8],
        child: u32,
        ftype: u8,
        extents: &mut Vec<Extent>,
        blocks: &mut u32,
        goal: u32,
    ) -> FsResult<()> {
        let bs = self.block_size as usize;
        let has_tail = self.metadata_csum;
        let (hash, _) = dir_hash(
            self.hash_version,
            self.hash_signed,
            self.hash_seed,
            name,
        );
        // Traverse dx root (logical 0) and any interior nodes.
        let root_phys = Self::map_block(extents, 0).ok_or(FsError::IoError)?;
        let root_blk = self.tx_read_block(tx, root_phys)?;
        if root_blk.len() < 40 {
            return Err(FsError::InvalidFilesystem);
        }
        let indirect_levels = root_blk[30];
        if indirect_levels > 5 {
            return Err(FsError::InvalidFilesystem);
        }
        // Path of (physical block, entries offset) index nodes.
        let mut path: Vec<(u64, usize)> = vec![(root_phys, 32)];
        let mut node_blk = root_blk;
        let mut node_off = 32usize;
        for _dx_level in 0..indirect_levels {
            let leaf_logical = dx_lookup(&node_blk, node_off, hash);
            let phys =
                Self::map_block(extents, leaf_logical).ok_or(FsError::IoError)?;
            node_blk = self.tx_read_block(tx, phys)?;
            node_off = 8; // dx_node fake dirent
            path.push((phys, node_off));
        }
        let leaf_logical = dx_lookup(&node_blk, node_off, hash);
        let leaf_phys =
            Self::map_block(extents, leaf_logical).ok_or(FsError::IoError)?;
        let mut leaf_blk = self.tx_read_block(tx, leaf_phys)?;
        if insert_into_leaf(&mut leaf_blk, name, child, ftype, has_tail) {
            self.dir_block_csum(parent, &mut leaf_blk);
            tx.stage(3, leaf_phys, leaf_blk);
            return Ok(());
        }
        // Leaf full: split it. Only when the index parent has room
        // (root/interior node split is refused, honestly).
        let (limit, count) = dx_countlimit(&node_blk, node_off);
        if count >= limit {
            println!("[ext4] indexed dir index node full; refusing insert");
            return Err(FsError::NoSpace);
        }
        let entries = parse_dir_entries_raw(&leaf_blk);
        let mut hashed: Vec<(u32, Vec<u8>, u32, u8)> = Vec::new();
        for _dxh_i in 0..entries.len() {
            let e = &entries[_dxh_i];
            let (h, _) = dir_hash(
                self.hash_version,
                self.hash_signed,
                self.hash_seed,
                &e.name,
            );
            hashed.push((h, e.name.clone(), e.inode, e.ftype));
        }
        hashed.sort_by_key(|(h, _, _, _)| *h);
        if hashed.len() < 2 {
            return Err(FsError::NoSpace);
        }
        // Split near the middle at a hash boundary.
        let mut split = (hashed.len() / 2).max(1);
        for _dxs_step in 0..hashed.len() {
            if split >= hashed.len() || hashed[split].0 != hashed[split - 1].0 {
                break;
            }
            split += 1;
        }
        if split >= hashed.len() {
            // All entries share one hash: cannot split by hash.
            println!("[ext4] indexed dir leaf single-hash; refusing insert");
            return Err(FsError::NoSpace);
        }
        let new_hash = hashed[split].0;
        let (old_entries, new_entries) = hashed.split_at(split);
        let mut old_tuples: Vec<(Vec<u8>, u32, u8)> = Vec::new();
        for _dxt_old_i in 0..old_entries.len() {
            let e = &old_entries[_dxt_old_i];
            old_tuples.push((e.1.clone(), e.2, e.3));
        }
        let mut new_tuples: Vec<(Vec<u8>, u32, u8)> = Vec::new();
        for _dxt_new_i in 0..new_entries.len() {
            let e = &new_entries[_dxt_new_i];
            new_tuples.push((e.1.clone(), e.2, e.3));
        }
        let mut old_blk =
            build_leaf(bs, &old_tuples, has_tail).ok_or(FsError::NoSpace)?;
        let mut new_blk =
            build_leaf(bs, &new_tuples, has_tail).ok_or(FsError::NoSpace)?;
        // Insert the new entry into whichever half its hash wants.
        let target_new = hash >= new_hash;
        let inserted = if target_new {
            insert_into_leaf(&mut new_blk, name, child, ftype, has_tail)
        } else {
            insert_into_leaf(&mut old_blk, name, child, ftype, has_tail)
        };
        if !inserted {
            return Err(FsError::NoSpace);
        }
        // Allocate the new leaf block, append to the directory.
        let runs = self.reserve_blocks(tx, 1, 1, goal)?;
        if runs.is_empty() {
            return Err(FsError::NoSpace);
        }
        let new_phys = runs[0].0;
        self.commit_alloc(tx, &runs)?;
        let new_logical = *blocks;
        self.dir_block_csum(parent, &mut old_blk);
        tx.stage(3, leaf_phys, old_blk);
        self.dir_block_csum(parent, &mut new_blk);
        tx.stage(3, new_phys, new_blk);
        // Index entry into the parent node, keeping hash order.
        let (node_phys, node_entries_off) = *path.last().unwrap();
        let mut node = self.tx_read_block(tx, node_phys)?;
        if !dx_insert(&mut node, node_entries_off, new_hash, new_logical) {
            return Err(FsError::NoSpace);
        }
        self.dx_block_csum(parent, &mut node, node_entries_off);
        tx.stage(3, node_phys, node);
        // Grow the directory (size/extents/i_blocks on parent).
        self.dir_append_block(tx, parent, extents, new_logical, new_phys, goal)?;
        *blocks = blocks.saturating_add(1);
        Ok(())
    }

    /// Remove name from parent dir. Returns (child inode, ftype).
    fn dir_remove(
        &mut self,
        tx: &mut Tx,
        parent: &InodeInfo,
        name: &[u8],
    ) -> FsResult<(u32, u8)> {
        if parent.flags & EXT4_EXTENTS_FL == 0 {
            return Err(FsError::ReadOnly);
        }
        if !self.geometry_ok() {
            return Err(FsError::InvalidFilesystem);
        }
        let extents = self.extents_of(parent)?;
        let blocks64 = parent.size / self.block_size as u64;
        if blocks64 > self.blocks_count || blocks64 > 1048576 {
            return Err(FsError::InvalidFilesystem);
        }
        let blocks = (blocks64 & 0xFFFF_FFFF) as u32;
        for logical in 0..blocks {
            let Some(phys) = Self::map_block(&extents, logical) else {
                continue;
            };
            let mut blk = self.tx_read_block(tx, phys)?;
            let entries = parse_dir_entries_raw(&blk);
            for idx in 0..entries.len() {
                let e = &entries[idx];
                if e.name != name {
                    continue;
                }
                if idx == 0 || entries[idx - 1].off.saturating_add(entries[idx - 1].rec_len) != e.off {
                    if e.off.saturating_add(4) > blk.len() {
                        return Err(FsError::InvalidFilesystem);
                    }
                    // First entry in block (or gap): mark deleted.
                    wr32(&mut blk, e.off, 0);
                } else {
                    let prev = &entries[idx - 1];
                    let merged = prev.rec_len.saturating_add(e.rec_len);
                    if prev.off.saturating_add(6) > blk.len() || merged > u16::MAX as usize {
                        return Err(FsError::InvalidFilesystem);
                    }
                    wr16(&mut blk, prev.off + 4, (merged & 0xFFFF) as u16);
                }
                self.dir_block_csum(parent, &mut blk);
                tx.stage(3, phys, blk);
                return Ok((e.inode, e.ftype));
            }
        }
        Err(FsError::NotFound)
    }
}

/// dx index node: entries at `off`, entry 0 overlays countlimit
/// (limit u16, count u16 in the hash field; block = first leaf).
fn dx_countlimit(blk: &[u8], off: usize) -> (u16, u16) {
    if off.saturating_add(4) > blk.len() {
        return (0, 0);
    }
    (rd16(blk, off), rd16(blk, off + 2))
}

fn dx_lookup(blk: &[u8], off: usize, hash: u32) -> u32 {
    if off.saturating_add(8) > blk.len() {
        return 0;
    }
    let (_, count) = dx_countlimit(blk, off);
    // A crafted count must not walk past the block.
    let max_entries = blk.len().saturating_sub(off) / 8;
    let count = (count as usize).min(max_entries);
    let mut block = rd32(blk, off + 4);
    for _dxl_i in 0..count {
        if _dxl_i == 0 {
            continue;
        }
        let h = rd32(blk, off + _dxl_i * 8) & !1;
        if hash >= h {
            block = rd32(blk, off + _dxl_i * 8 + 4);
        } else {
            break;
        }
    }
    block
}

fn dx_insert(blk: &mut [u8], off: usize, hash: u32, block: u32) -> bool {
    let (limit, count) = dx_countlimit(blk, off);
    if count >= limit
        || off
            .saturating_add((count as usize).saturating_add(1) * 8)
            > blk.len()
    {
        return false;
    }
    let mut pos = count as usize;
    for _dxi_pos_i in 0..count as usize {
        if _dxi_pos_i == 0 {
            continue;
        }
        if hash < (rd32(blk, off + _dxi_pos_i * 8) & !1) {
            pos = _dxi_pos_i;
            break;
        }
    }
    // Shift entries pos..count up by one.
    let mut i = count as usize;
    for _dxi_step in 0..=count {
        if i <= pos {
            break;
        }
        let src = off + (i - 1) * 8;
        let dst = off + i * 8;
        if i - 1 == 0 {
            // Entry 0's hash field is countlimit; its block field
            // moves, hash becomes 0.
            wr32(blk, dst, 0);
            let b = rd32(blk, src + 4);
            wr32(blk, dst + 4, b);
        } else {
            let h = rd32(blk, src);
            let b = rd32(blk, src + 4);
            wr32(blk, dst, h);
            wr32(blk, dst + 4, b);
        }
        i -= 1;
    }
    if pos == 0 {
        // New first leaf: hash 0 implicit, block in entry 0.
        wr32(blk, off + 4, block);
    } else {
        wr32(blk, off + pos * 8, hash);
        wr32(blk, off + pos * 8 + 4, block);
    }
    wr16(blk, off + 2, count.saturating_add(1));
    true
}

// ---- write operations ---------------------------------------------------
impl Inner {
    fn new_inode_raw(&self, mode: u16, uid: u32, gid: u32, links: u16) -> Vec<u8> {
        let mut raw = vec![0u8; self.inode_size as usize];
        if raw.len() < 128 {
            return raw;
        }
        wr16(&mut raw, 0, mode);
        wr16(&mut raw, 2, (uid & 0xFFFF) as u16);
        wr16(&mut raw, 24, (gid & 0xFFFF) as u16);
        wr16(&mut raw, 120, ((uid >> 16) & 0xFFFF) as u16);
        wr16(&mut raw, 122, ((gid >> 16) & 0xFFFF) as u16);
        wr16(&mut raw, 26, links);
        wr32(&mut raw, 32, EXT4_EXTENTS_FL);
        let now = now_unix();
        let extra = if self.inode_size > 128 { Some(132) } else { None };
        set_time(&mut raw, 12, extra.map(|o| o + 4), now); // ctime
        set_time(&mut raw, 8, extra.map(|o| o + 8), now); // atime
        set_time(&mut raw, 16, extra, now); // mtime (extra at 136)
        if self.inode_size > 128 {
            let extra_isize = ((self.inode_size - 128).min(32) & 0xFFFF) as u16;
            if raw.len() >= 130 {
                wr16(&mut raw, 128, extra_isize);
            }
            if self.inode_size >= 152 {
                set_time(&mut raw, 144, Some(148), now); // crtime
            }
        }
        // Generation: time-derived, non-zero.
        let gen = (now as u32) ^ 0x4C45_4E41;
        wr32(&mut raw, 100, if gen == 0 { 1 } else { gen });
        raw
    }

    fn touch(&self, inode: &mut InodeInfo) {
        if inode.raw.len() < 128 {
            return;
        }
        let now = now_unix();
        let extra = if self.inode_size > 128 { Some(132) } else { None };
        set_time(&mut inode.raw, 12, extra.map(|o| o + 4), now);
        set_time(&mut inode.raw, 16, extra, now);
    }

    fn write_file_inner(&mut self, path: &str, data: &[u8]) -> FsResult<()> {
        if path.len() > MAX_PATH {
            return Err(FsError::InvalidArgument);
        }
        if data.len() as u64 > MAX_WRITE_FILE {
            return Err(FsError::NoSpace);
        }
        self.begin_write()?;
        let mut tx = Tx::new(self.sb.clone());
        let result = self.write_file_tx(&mut tx, path, data);
        self.finish_write(&mut tx, result)
    }

    fn write_file_tx(&mut self, tx: &mut Tx, path: &str, data: &[u8]) -> FsResult<()> {
        if !valid_block_size(self.block_size)
            || data.len() as u64 > MAX_WRITE_FILE
        {
            return Err(FsError::InvalidFilesystem);
        }
        let bs = self.block_size as usize;
        let (mut parent, name) = self.resolve_parent(path)?;
        if parent.num == 0 || self.inodes_per_group == 0 {
            return Err(FsError::InvalidFilesystem);
        }
        let existing = self.lookup_in(&parent, name.as_bytes())?;
        let goal = (parent.num - 1) / self.inodes_per_group;
        let nblocks = ((data.len() as u64).div_ceil(bs as u64) & 0xFFFF_FFFF) as u32;

        // Check/collect the existing inode before
        // reserving anything: refusing an overwrite
        // (directory, symlink, inline-data, triple
        // indirect) must not consume reservations.
        let (inode_num, mut inode, old_blocks) = match existing {
            Some(num) => {
                let inode = self.read_inode(num)?;
                if !inode.is_reg() {
                    return Err(if inode.is_dir() {
                        FsError::IsDirectory
                    } else {
                        FsError::InvalidArgument
                    });
                }
                let old = self.collect_blocks(&inode)?;
                (num, inode, old)
            }
            None => {
                let num = self.reserve_inode(tx, goal)?;
                let raw = self.new_inode_raw(0o100_644, parent.uid, parent.gid, 1);
                if raw.len() < 128 {
                    return Err(FsError::InvalidFilesystem);
                }
                let inode = InodeInfo {
                    num,
                    mode: 0o100_644,
                    size: 0,
                    links: 1,
                    flags: EXT4_EXTENTS_FL,
                    generation: rd32(&raw, 100),
                    uid: parent.uid,
                    gid: parent.gid,
                    raw,
                };
                (num, inode, Vec::new())
            }
        };

        if inode.raw.len() < 128 || parent.raw.len() < 128 {
            return Err(FsError::InvalidFilesystem);
        }
        // Reserve data blocks (runs become extents; cap
        // runs so a depth-1 tree can hold them).
        let max_runs = ((bs - 16) / 12) * 4;
        let runs = self.reserve_blocks(tx, nblocks, max_runs, goal)?;

        // Phase 1: write data blocks directly, then flush.
        let mut extents: Vec<Extent> = Vec::new();
        let mut logical = 0u32;
        let mut offset = 0usize;
        for _wf_run_i in 0..runs.len() {
            let (start, len) = runs[_wf_run_i];
            extents.push(Extent {
                logical,
                physical: start,
                len,
                uninit: false,
            });
            for _wf_block_i in 0..len {
                let mut blk = vec![0u8; bs];
                let chunk = data.len().saturating_sub(offset).min(bs);
                if offset + chunk > data.len() || chunk > blk.len() {
                    return Err(FsError::InvalidFilesystem);
                }
                blk[..chunk].copy_from_slice(&data[offset..offset + chunk]);
                self.write_block(start.saturating_add(_wf_block_i as u64), &blk)?;
                offset += chunk;
            }
            logical = logical.saturating_add(len);
        }
        // Extent tree leaves are also phase-1 data (leaf_phase 0),
        // but build_extent_tree commits their bitmap allocation
        // into phase 2 — exactly the ordering we want.
        let (i_block, tree_leaves) = self.build_extent_tree(
            tx,
            inode_num,
            inode.generation,
            &extents,
            goal,
            0,
        )?;
        self.flush()?;

        // Phase 2: bitmaps for data + new inode.
        self.commit_alloc(tx, &runs)?;
        if existing.is_none() {
            self.commit_alloc_inode(tx, inode_num)?;
        }

        // Phase 3: inode + parent dir entry.
        inode.raw[40..100].copy_from_slice(&i_block);
        // Plaintext extent file now: a preserved
        // ENCRYPT_FL would mark the new data encrypted
        // and INDEX_FL belongs only on directories.
        inode.flags = (inode.flags | EXT4_EXTENTS_FL)
            & !EXT4_ENCRYPT_FL
            & !EXT4_INDEX_FL;
        wr32(&mut inode.raw, 32, inode.flags);
        inode.size = data.len() as u64;
        wr32(&mut inode.raw, 4, (inode.size & 0xFFFF_FFFF) as u32);
        wr32(&mut inode.raw, 108, ((inode.size >> 32) & 0xFFFF_FFFF) as u32);
        self.set_i_blocks(&mut inode, nblocks as u64 + tree_leaves.len() as u64);
        self.touch(&mut inode);
        self.stage_inode(tx, inode_num, &inode.raw)?;
        if existing.is_none() {
            self.dir_insert(tx, &mut parent, name.as_bytes(), inode_num, FT_REG)?;
            self.touch(&mut parent);
            self.stage_inode(tx, parent.num, &parent.raw)?;
        }

        // Phase 4: free the overwritten file's old blocks.
        if !old_blocks.is_empty() {
            self.commit_free(tx, &old_blocks)?;
        }
        Ok(())
    }

    fn delete_inner(&mut self, path: &str, want_dir: bool) -> FsResult<()> {
        self.begin_write()?;
        let mut tx = Tx::new(self.sb.clone());
        let result = self.delete_tx(&mut tx, path, want_dir);
        self.finish_write(&mut tx, result)
    }

    /// Delete whatever the final component is, without
    /// following a final symlink: deleting a link
    /// removes the link (fast or slow, to a file or a
    /// directory), never its target.
    fn delete_any_inner(&mut self, path: &str) -> FsResult<()> {
        if path.len() > MAX_PATH {
            return Err(FsError::InvalidArgument);
        }
        self.begin_write()?;
        let mut tx = Tx::new(self.sb.clone());
        let want_dir = match self.resolve_parent(path) {
            Ok((parent, name)) => match self.lookup_in(&parent, name.as_bytes()) {
                Ok(Some(num)) => match self.read_inode(num) {
                    Ok(child) => child.is_dir(),
                    Err(e) => {
                        return self.finish_write(&mut tx, Err(e));
                    }
                },
                Ok(None) => {
                    return self.finish_write(&mut tx, Err(FsError::NotFound));
                }
                Err(e) => {
                    return self.finish_write(&mut tx, Err(e));
                }
            },
            Err(e) => {
                return self.finish_write(&mut tx, Err(e));
            }
        };
        let result = self.delete_tx(&mut tx, path, want_dir);
        self.finish_write(&mut tx, result)
    }

    fn delete_tx(&mut self, tx: &mut Tx, path: &str, want_dir: bool) -> FsResult<()> {
        let (mut parent, name) = self.resolve_parent(path)?;
        let child_num = self
            .lookup_in(&parent, name.as_bytes())?
            .ok_or(FsError::NotFound)?;
        let mut child = self.read_inode(child_num)?;
        if child_num == 0
            || self.inodes_per_group == 0
            || parent.raw.len() < 128
            || child.raw.len() < 128
        {
            return Err(FsError::InvalidFilesystem);
        }
        if want_dir != child.is_dir() {
            return Err(if child.is_dir() {
                FsError::IsDirectory
            } else {
                FsError::NotDirectory
            });
        }
        if child.is_dir() {
            // Must be empty.
            let entries = self.dir_entries(&child)?;
            if !entries.is_empty() {
                return Err(FsError::InvalidArgument);
            }
        }
        let blocks = self.collect_blocks(&child)?;
        self.dir_remove(tx, &parent, name.as_bytes())?;
        if child.is_dir() {
            parent.links = parent.links.saturating_sub(1);
            wr16(&mut parent.raw, 26, parent.links);
            if self.inodes_per_group == 0 {
                return Err(FsError::InvalidFilesystem);
            }
            let group = (child_num - 1) / self.inodes_per_group;
            self.gd_used_dirs(tx, group, -1)?;
        }
        self.touch(&mut parent);
        self.stage_inode(tx, parent.num, &parent.raw)?;

        child.links = child.links.saturating_sub(1);
        if child.is_dir() {
            child.links = 0;
        }
        if child.links == 0 {
            // Zero the inode (mode 0, dtime set) and free everything.
            let mut raw = child.raw.clone();
            if raw.len() < 128 {
                return Err(FsError::InvalidFilesystem);
            }
            wr16(&mut raw, 0, 0);
            wr16(&mut raw, 26, 0);
            wr32(&mut raw, 20, (now_unix() & 0xFFFF_FFFF) as u32); // dtime
            self.stage_inode(tx, child_num, &raw)?;
            self.commit_free(tx, &blocks)?;
            self.commit_free_inode(tx, child_num)?;
        } else {
            wr16(&mut child.raw, 26, child.links);
            self.touch(&mut child);
            self.stage_inode(tx, child_num, &child.raw)?;
        }
        Ok(())
    }

    fn create_dir_inner(&mut self, path: &str) -> FsResult<()> {
        if path.len() > MAX_PATH {
            return Err(FsError::InvalidArgument);
        }
        self.begin_write()?;
        let mut tx = Tx::new(self.sb.clone());
        let result = self.create_dir_tx(&mut tx, path);
        self.finish_write(&mut tx, result)
    }

    fn create_dir_tx(&mut self, tx: &mut Tx, path: &str) -> FsResult<()> {
        if !valid_block_size(self.block_size) {
            return Err(FsError::InvalidFilesystem);
        }
        let bs = self.block_size as usize;
        let (mut parent, name) = self.resolve_parent(path)?;
        if parent.num == 0
            || self.inodes_per_group == 0
            || parent.raw.len() < 128
        {
            return Err(FsError::InvalidFilesystem);
        }
        if self.lookup_in(&parent, name.as_bytes())?.is_some() {
            return Err(FsError::AlreadyExists);
        }
        let goal = (parent.num - 1) / self.inodes_per_group;
        let inode_num = self.reserve_inode(tx, goal)?;
        let runs = self.reserve_blocks(tx, 1, 1, goal)?;
        if runs.is_empty() {
            return Err(FsError::NoSpace);
        }
        let phys = runs[0].0;
        self.commit_alloc(tx, &runs)?;
        self.commit_alloc_inode(tx, inode_num)?;

        let raw = self.new_inode_raw(0o040_755, parent.uid, parent.gid, 2);
        if raw.len() < 128 {
            return Err(FsError::InvalidFilesystem);
        }
        let mut inode = InodeInfo {
            num: inode_num,
            mode: 0o040_755,
            size: bs as u64,
            links: 2,
            flags: EXT4_EXTENTS_FL,
            generation: rd32(&raw, 100),
            uid: parent.uid,
            gid: parent.gid,
            raw,
        };
        let extents = vec![Extent {
            logical: 0,
            physical: phys,
            len: 1,
            uninit: false,
        }];
        let (i_block, _) =
            self.build_extent_tree(tx, inode_num, inode.generation, &extents, goal, 3)?;
        inode.raw[40..100].copy_from_slice(&i_block);
        wr32(&mut inode.raw, 4, (bs as u64 & 0xFFFF_FFFF) as u32);
        self.set_i_blocks(&mut inode, 1);
        self.stage_inode(tx, inode_num, &inode.raw)?;

        // Directory block: "." and ".." plus checksum tail.
        let limit = if self.metadata_csum { bs - 12 } else { bs };
        if limit < 12 || limit > 65535 {
            return Err(FsError::InvalidFilesystem);
        }
        let mut blk = vec![0u8; bs];
        if blk.len() < 22 {
            return Err(FsError::InvalidFilesystem);
        }
        wr32(&mut blk, 0, inode_num);
        wr16(&mut blk, 4, 12);
        blk[6] = 1;
        blk[7] = FT_DIR;
        blk[8] = b'.';
        wr32(&mut blk, 12, parent.num);
        wr16(&mut blk, 16, ((limit - 12) & 0xFFFF) as u16);
        blk[18] = 2;
        blk[19] = FT_DIR;
        blk[20] = b'.';
        blk[21] = b'.';
        self.dir_block_csum(&inode, &mut blk);
        tx.stage(3, phys, blk);

        self.dir_insert(tx, &mut parent, name.as_bytes(), inode_num, FT_DIR)?;
        if parent.raw.len() < 28 || inode_num == 0 || self.inodes_per_group == 0 {
            return Err(FsError::InvalidFilesystem);
        }
        parent.links = parent.links.saturating_add(1);
        wr16(&mut parent.raw, 26, parent.links);
        self.touch(&mut parent);
        self.stage_inode(tx, parent.num, &parent.raw)?;
        let group = (inode_num - 1) / self.inodes_per_group;
        self.gd_used_dirs(tx, group, 1)?;
        Ok(())
    }

    fn rename_inner(&mut self, src: &str, dst: &str) -> FsResult<()> {
        if src.len() > MAX_PATH || dst.len() > MAX_PATH {
            return Err(FsError::InvalidArgument);
        }
        self.begin_write()?;
        let mut tx = Tx::new(self.sb.clone());
        let result = self.rename_tx(&mut tx, src, dst);
        self.finish_write(&mut tx, result)
    }

    fn rename_tx(&mut self, tx: &mut Tx, src: &str, dst: &str) -> FsResult<()> {
        let (mut src_parent, src_name) = self.resolve_parent(src)?;
        let (mut dst_parent, dst_name) = self.resolve_parent(dst)?;
        let child_num = self
            .lookup_in(&src_parent, src_name.as_bytes())?
            .ok_or(FsError::NotFound)?;
        let mut child = self.read_inode(child_num)?;
        if child.is_dir() && src_parent.num != dst_parent.num {
            // Cross-directory dir rename needs ".." + link-count
            // surgery; refused honestly for now.
            return Err(FsError::NotImplemented);
        }
        if self.lookup_in(&dst_parent, dst_name.as_bytes())?.is_some() {
            return Err(FsError::AlreadyExists);
        }
        let ftype = match child.mode & S_IFMT {
            S_IFDIR => FT_DIR,
            S_IFLNK => FT_SYMLINK,
            S_IFCHR => FT_CHAR,
            S_IFBLK => FT_BLOCK,
            S_IFIFO => FT_FIFO,
            S_IFSOCK => FT_SOCKET,
            _ => FT_REG,
        };
        self.dir_remove(tx, &src_parent, src_name.as_bytes())?;
        self.touch(&mut child);
        self.stage_inode(tx, child_num, &child.raw)?;
        // Re-read dst parent if it is the same dir (staged changes
        // are visible through tx_read_block in dir_insert).
        self.dir_insert(tx, &mut dst_parent, dst_name.as_bytes(), child_num, ftype)?;
        self.touch(&mut src_parent);
        self.stage_inode(tx, src_parent.num, &src_parent.raw)?;
        if dst_parent.num != src_parent.num {
            self.touch(&mut dst_parent);
            self.stage_inode(tx, dst_parent.num, &dst_parent.raw)?;
        }
        Ok(())
    }
}

impl Ext4Fs {
    pub fn write_file(&self, path: &str, data: &[u8]) -> FsResult<()> {
        self.inner.lock().write_file_inner(path, data)
    }
    pub fn delete_file(&self, path: &str) -> FsResult<()> {
        // Accept files, empty directories and symlinks
        // (shell `rm`); a final symlink is not followed.
        self.inner.lock().delete_any_inner(path)
    }
    pub fn create_dir(&self, path: &str) -> FsResult<()> {
        self.inner.lock().create_dir_inner(path)
    }
    pub fn rename_file(&self, src: &str, dst: &str) -> FsResult<()> {
        self.inner.lock().rename_inner(src, dst)
    }
    pub fn copy_file(&self, src: &str, dst: &str) -> FsResult<()> {
        let data = self.read_file(src)?;
        self.write_file(dst, &data)
    }
}

fn ext4_inode_num(inode: INode) -> FsResult<u32> {
    // No u64 -> u32 truncation aliasing (2^32+2 was root).
    if inode.as_u64() > u32::MAX as u64 {
        Err(FsError::NotFound)
    } else {
        Ok((inode.as_u64() & 0xFFFF_FFFF) as u32)
    }
}

impl FileSystem for Ext4Fs {
    fn name(&self) -> &str {
        "ext4"
    }
    fn root(&self) -> INode {
        INode::new(ROOT_INO as u64)
    }
    fn read_metadata(&self, inode: INode) -> FsResult<Metadata> {
        let inner = self.inner.lock();
        let info = inner.read_inode(ext4_inode_num(inode)?)?;
        let mode = info.mode;
        Ok(Metadata {
            file_type: info.file_type(),
            size: info.size,
            permissions: Permissions {
                owner_read: mode & 0o400 != 0,
                owner_write: mode & 0o200 != 0,
                owner_execute: mode & 0o100 != 0,
                group_read: mode & 0o040 != 0,
                group_write: mode & 0o020 != 0,
                group_execute: mode & 0o010 != 0,
                other_read: mode & 0o004 != 0,
                other_write: mode & 0o002 != 0,
                other_execute: mode & 0o001 != 0,
            },
            // crtime lives in the rev>=1 extra area; a
            // 128-byte inode (mkfs -I 128, rev 0) has none —
            // reading it panicked. Report 0 there.
            created: if info.raw.len() >= 148 {
                rd32(&info.raw, 144) as u64
            } else {
                0
            },
            modified: if info.raw.len() >= 20 {
                rd32(&info.raw, 16) as u64
            } else {
                0
            },
            accessed: if info.raw.len() >= 12 {
                rd32(&info.raw, 8) as u64
            } else {
                0
            },
            uid: info.uid,
            gid: info.gid,
            nlink: info.links as u32,
            block_size: inner.block_size,
            blocks: info.size.div_ceil(inner.block_size.max(1) as u64),
        })
    }
    fn write_metadata(&self, _inode: INode, _metadata: &Metadata) -> FsResult<()> {
        Err(FsError::NotImplemented)
    }
    fn read(&self, inode: INode, offset: u64, buf: &mut [u8]) -> FsResult<usize> {
        let inner = self.inner.lock();
        let info = inner.read_inode(ext4_inode_num(inode)?)?;
        inner.read_inode_bytes(&info, offset, buf)
    }
    fn write(&self, _inode: INode, _offset: u64, _buf: &[u8]) -> FsResult<usize> {
        // Whole-file write_file is the supported path (see docs).
        Err(FsError::NotImplemented)
    }
    fn lookup(&self, parent: INode, name: &str) -> FsResult<INode> {
        let inner = self.inner.lock();
        let dir = inner.read_inode(ext4_inode_num(parent)?)?;
        inner
            .lookup_in(&dir, name.as_bytes())?
            .map(|n| INode::new(n as u64))
            .ok_or(FsError::NotFound)
    }
    fn create(&self, _parent: INode, _name: &str, _file_type: FileType) -> FsResult<INode> {
        Err(FsError::NotImplemented)
    }
    fn remove(&self, _parent: INode, _name: &str) -> FsResult<()> {
        Err(FsError::NotImplemented)
    }
    fn read_dir(&self, inode: INode) -> FsResult<Vec<(String, INode)>> {
        let inner = self.inner.lock();
        let dir = inner.read_inode(ext4_inode_num(inode)?)?;
        Ok(inner
            .dir_entries(&dir)?
            .into_iter()
            .map(|(name, num, _)| {
                (String::from_utf8_lossy(&name).into_owned(), INode::new(num as u64))
            })
            .collect())
    }
}

pub fn init() {
    println!("[ext4] ext4 second-drive driver initialized");
}
