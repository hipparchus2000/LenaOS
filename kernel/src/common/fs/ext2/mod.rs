// LENAOS-LINK: 82e93beb-9ae9-5ed1-9bb2-654bb0e9dc87 component=ext2 area=ext2
//! EXT2 Filesystem
//!
//! Read-only implementation of the Second Extended Filesystem.
//!
//! Batch 3 hardening (20 Dec 2026, from the Rattle translation
//! findings): the group-descriptor table was read in filesystem
//! blocks passed straight to a device-block API, so a
//! spec-correct image mounted but could not be read (the parsed
//! descriptor was superblock bytes). All on-disk structures are
//! now decoded explicitly little-endian with bounds checks, the
//! superblock is validated beyond the magic (geometry, inode
//! size, incompatible features, device capacity), directory
//! walks validate rec_len/name_len instead of trusting them
//! (rec_len 0 looped forever), sparse holes read as zeroes,
//! fast symlinks read their inline target, triple-indirect is
//! implemented, and mode checks compare the file-type field
//! exactly instead of testing individual bits (which admitted
//! block devices and sockets as directories).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use alloc::boxed::Box;

use crate::fs::{FileSystem, FileType, Metadata, Permissions, INode, FsResult, FsError};
use crate::storage::BlockDevice;
use crate::println;

/// EXT2 magic number
const EXT2_MAGIC: u16 = 0xEF53;

// Feature flags. Only FILETYPE (dirent carries a type byte) is
// understood among the incompatible features; anything else
// (compression, journal recovery, meta block groups, ext4
// extents 0x40, ...) means the on-disk layout is not the one
// this driver reads, so mount refuses instead of misreading.
const FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
const FEATURE_RO_COMPAT_LARGE_FILE: u32 = 0x0002;

/// Cap on entries returned by one read_dir: cycling
/// block pointers in a crafted image must not make the
/// walk allocate without bound.
const MAX_DIR_ENTRIES: usize = 1_048_576;

/// Inode mode file-type field values (mode & 0xF000).
const S_IFREG: u16 = 0x8000;
const S_IFDIR: u16 = 0x4000;
const S_IFCHR: u16 = 0x2000;
const S_IFBLK: u16 = 0x6000;
const S_IFIFO: u16 = 0x1000;
const S_IFLNK: u16 = 0xA000;
const S_IFSOCK: u16 = 0xC000;

fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// EXT2 superblock (located at byte offset 1024), decoded.
#[derive(Debug, Clone, Copy)]
pub struct Superblock {
    pub inodes_count: u32,
    pub blocks_count: u32,
    pub r_blocks_count: u32,
    pub free_blocks_count: u32,
    pub free_inodes_count: u32,
    pub first_data_block: u32,
    pub log_block_size: u32,
    pub log_frag_size: u32,
    pub blocks_per_group: u32,
    pub frags_per_group: u32,
    pub inodes_per_group: u32,
    pub mtime: u32,
    pub wtime: u32,
    pub mnt_count: u16,
    pub max_mnt_count: u16,
    pub magic: u16,
    pub state: u16,
    pub errors: u16,
    pub minor_rev_level: u16,
    pub lastcheck: u32,
    pub checkinterval: u32,
    pub creator_os: u32,
    pub rev_level: u32,
    pub def_resuid: u16,
    pub def_resgid: u16,
    pub first_ino: u32,
    pub inode_size: u16,
    pub block_group_nr: u16,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
}

impl Superblock {
    fn decode(b: &[u8]) -> Self {
        // Caller guarantees at least 1024 bytes (the fields used
        // end at offset 104).
        Self {
            inodes_count: rd_u32(b, 0),
            blocks_count: rd_u32(b, 4),
            r_blocks_count: rd_u32(b, 8),
            free_blocks_count: rd_u32(b, 12),
            free_inodes_count: rd_u32(b, 16),
            first_data_block: rd_u32(b, 20),
            log_block_size: rd_u32(b, 24),
            log_frag_size: rd_u32(b, 28),
            blocks_per_group: rd_u32(b, 32),
            frags_per_group: rd_u32(b, 36),
            inodes_per_group: rd_u32(b, 40),
            mtime: rd_u32(b, 44),
            wtime: rd_u32(b, 48),
            mnt_count: rd_u16(b, 52),
            max_mnt_count: rd_u16(b, 54),
            magic: rd_u16(b, 56),
            state: rd_u16(b, 58),
            errors: rd_u16(b, 60),
            minor_rev_level: rd_u16(b, 62),
            lastcheck: rd_u32(b, 64),
            checkinterval: rd_u32(b, 68),
            creator_os: rd_u32(b, 72),
            rev_level: rd_u32(b, 76),
            def_resuid: rd_u16(b, 80),
            def_resgid: rd_u16(b, 82),
            first_ino: rd_u32(b, 84),
            inode_size: rd_u16(b, 88),
            block_group_nr: rd_u16(b, 90),
            feature_compat: rd_u32(b, 92),
            feature_incompat: rd_u32(b, 96),
            feature_ro_compat: rd_u32(b, 100),
        }
    }
}

/// Block group descriptor, decoded.
#[derive(Debug, Clone, Copy)]
pub struct GroupDescriptor {
    pub block_bitmap: u32,
    pub inode_bitmap: u32,
    pub inode_table: u32,
    pub free_blocks_count: u16,
    pub free_inodes_count: u16,
    pub used_dirs_count: u16,
}

impl GroupDescriptor {
    fn decode(b: &[u8]) -> Self {
        Self {
            block_bitmap: rd_u32(b, 0),
            inode_bitmap: rd_u32(b, 4),
            inode_table: rd_u32(b, 8),
            free_blocks_count: rd_u16(b, 12),
            free_inodes_count: rd_u16(b, 14),
            used_dirs_count: rd_u16(b, 16),
        }
    }
}

/// Inode, decoded from the first 128 bytes of the on-disk inode.
#[derive(Debug, Clone, Copy)]
pub struct Inode {
    pub mode: u16,
    pub uid: u16,
    pub size: u32,
    pub atime: u32,
    pub ctime: u32,
    pub mtime: u32,
    pub dtime: u32,
    pub gid: u16,
    pub links_count: u16,
    pub blocks: u32,
    pub flags: u32,
    pub block: [u32; 15],
    pub generation: u32,
    pub file_acl: u32,
    pub dir_acl: u32,
    pub faddr: u32,
    /// osd2.linux2 uid/gid high halves (rev >= 1).
    pub uid_high: u16,
    pub gid_high: u16,
}

impl Inode {
    fn decode(b: &[u8]) -> Self {
        let mut block = [0u32; 15];
        for (i, p) in block.iter_mut().enumerate() {
            *p = rd_u32(b, 40 + i * 4);
        }
        Self {
            mode: rd_u16(b, 0),
            uid: rd_u16(b, 2),
            size: rd_u32(b, 4),
            atime: rd_u32(b, 8),
            ctime: rd_u32(b, 12),
            mtime: rd_u32(b, 16),
            dtime: rd_u32(b, 20),
            gid: rd_u16(b, 24),
            links_count: rd_u16(b, 26),
            blocks: rd_u32(b, 28),
            flags: rd_u32(b, 32),
            block,
            generation: rd_u32(b, 100),
            file_acl: rd_u32(b, 104),
            dir_acl: rd_u32(b, 108),
            faddr: rd_u32(b, 112),
            uid_high: rd_u16(b, 116 + 4),
            gid_high: rd_u16(b, 116 + 6),
        }
    }

    fn file_type(&self) -> Option<FileType> {
        match self.mode & 0xF000 {
            S_IFREG => Some(FileType::Regular),
            S_IFDIR => Some(FileType::Directory),
            S_IFLNK => Some(FileType::Symlink),
            S_IFCHR => Some(FileType::CharDevice),
            S_IFBLK => Some(FileType::BlockDevice),
            S_IFIFO => Some(FileType::Fifo),
            S_IFSOCK => Some(FileType::Socket),
            _ => None,
        }
    }

    fn is_dir(&self) -> bool {
        self.mode & 0xF000 == S_IFDIR
    }
}

/// EXT2 filesystem instance
pub struct Ext2Fs {
    device: Box<dyn BlockDevice>,
    superblock: Superblock,
    block_size: u32,
    inode_size: u32,
    groups_count: u32,
    group_descriptors: Vec<GroupDescriptor>,
}

impl Ext2Fs {
    /// Create new EXT2 filesystem from block device
    pub fn new(device: Box<dyn BlockDevice>) -> FsResult<Self> {
        let dev_bs = device.block_size();
        if dev_bs == 0 || !dev_bs.is_power_of_two() || dev_bs > 4096 {
            return Err(FsError::InvalidFilesystem);
        }
        // Superblock is at byte offset 1024, 1024 bytes long,
        // whatever the device block size is.
        let mut sb_data = vec![0u8; 1024.max(dev_bs)];
        Self::read_bytes(&*device, 1024, &mut sb_data)?;
        let sb = Superblock::decode(&sb_data);

        if sb.magic != EXT2_MAGIC {
            return Err(FsError::InvalidFilesystem);
        }
        // Only rev 0 (original) and rev 1 (dynamic) layouts
        // are understood; anything newer may differ.
        if sb.rev_level > 1 {
            return Err(FsError::InvalidFilesystem);
        }
        // Geometry: ext2 block sizes are 1024/2048/4096.
        if sb.log_block_size > 2 {
            return Err(FsError::InvalidFilesystem);
        }
        let block_size: u32 = 1024 << sb.log_block_size;
        if (block_size as usize) < dev_bs || sb.log_frag_size > 2 {
            return Err(FsError::InvalidFilesystem);
        }
        let first_data = if block_size == 1024 { 1 } else { 0 };
        if sb.first_data_block != first_data
            || sb.blocks_count <= first_data
            || sb.inodes_count == 0
            || sb.blocks_per_group == 0
            || sb.blocks_per_group > block_size * 8
            || sb.inodes_per_group == 0
            || sb.inodes_per_group > block_size * 8
            || sb.r_blocks_count > sb.blocks_count
            || sb.free_blocks_count > sb.blocks_count
            || sb.free_inodes_count > sb.inodes_count
        {
            return Err(FsError::InvalidFilesystem);
        }
        // The filesystem must fit on the device.
        let fs_bytes = sb.blocks_count as u64 * block_size as u64;
        let dev_bytes = device.block_count() * dev_bs as u64;
        if fs_bytes > dev_bytes {
            return Err(FsError::InvalidFilesystem);
        }
        // Incompatible features we do not implement (incl. ext4
        // extents) must not be read as plain block pointers.
        if sb.feature_incompat & !FEATURE_INCOMPAT_FILETYPE != 0 {
            return Err(FsError::InvalidFilesystem);
        }
        let inode_size: u32 = if sb.rev_level >= 1 {
            sb.inode_size as u32
        } else {
            128
        };
        if !(128..=block_size).contains(&inode_size) || !inode_size.is_power_of_two() {
            return Err(FsError::InvalidFilesystem);
        }
        // Block groups, counted both ways; mkfs keeps them equal.
        let groups_by_blocks = (sb.blocks_count - first_data)
            .div_ceil(sb.blocks_per_group);
        let groups_by_inodes = sb.inodes_count.div_ceil(sb.inodes_per_group);
        if groups_by_blocks == 0 || groups_by_blocks != groups_by_inodes {
            return Err(FsError::InvalidFilesystem);
        }
        let groups_count = groups_by_blocks;

        println!("[ext2] Mounting EXT2 filesystem");
        println!("  Block size: {} bytes", block_size);
        println!("  Total blocks: {}", sb.blocks_count);
        println!("  Total inodes: {}", sb.inodes_count);
        println!("  Block groups: {}", groups_count);

        // Group descriptor table: the filesystem block after the
        // superblock (block 2 for 1K blocks, block 1 otherwise),
        // read in *bytes* and converted to device blocks here —
        // passing the fs block number straight to read_blocks
        // was the unit bug that made spec images unreadable.
        let gd_block: u64 = if block_size == 1024 { 2 } else { 1 };
        let gd_bytes = groups_count as usize * 32;
        let gd_read_len = gd_bytes.div_ceil(block_size as usize) * block_size as usize;
        let mut gd_buffer = vec![0u8; gd_read_len];
        Self::read_bytes(&*device, gd_block * block_size as u64, &mut gd_buffer)?;

        let inode_table_blocks =
            (sb.inodes_per_group as u64 * inode_size as u64).div_ceil(block_size as u64);
        let mut group_descriptors = Vec::with_capacity(groups_count as usize);
        for i in 0..groups_count as usize {
            let gd = GroupDescriptor::decode(&gd_buffer[i * 32..i * 32 + 32]);
            let in_range = |b: u32| b >= first_data && b < sb.blocks_count;
            if !in_range(gd.block_bitmap)
                || !in_range(gd.inode_bitmap)
                || !in_range(gd.inode_table)
                || gd.inode_table as u64 + inode_table_blocks > sb.blocks_count as u64
                || gd.free_blocks_count as u32 > sb.blocks_per_group
                || gd.free_inodes_count as u32 > sb.inodes_per_group
            {
                return Err(FsError::InvalidFilesystem);
            }
            group_descriptors.push(gd);
        }

        Ok(Self {
            device,
            superblock: sb,
            block_size,
            inode_size,
            groups_count,
            group_descriptors,
        })
    }

    /// Read `buf.len()` bytes at byte offset `off` from the
    /// device, converting to device blocks. Unaligned
    /// reads align down (and cover the tail block): the
    /// superblock sits at byte 1024, which is not aligned
    /// on 2048/4096-byte devices, so requiring alignment
    /// made such devices unmountable.
    fn read_bytes(device: &dyn BlockDevice, off: u64, buf: &mut [u8]) -> FsResult<()> {
        let dev_bs = device.block_size() as u64;
        if dev_bs == 0 {
            return Err(FsError::InvalidFilesystem);
        }
        if off % dev_bs == 0 && (buf.len() as u64) % dev_bs == 0 {
            return device
                .read_blocks(off / dev_bs, buf.len() / dev_bs as usize, buf)
                .map_err(|_| FsError::IoError);
        }
        let start = off - off % dev_bs;
        let end = off
            .checked_add(buf.len() as u64)
            .ok_or(FsError::InvalidFilesystem)?;
        let read_end = end
            .div_ceil(dev_bs)
            .checked_mul(dev_bs)
            .ok_or(FsError::InvalidFilesystem)?;
        let read_len = usize::try_from(read_end - start)
            .map_err(|_| FsError::InvalidFilesystem)?;
        let mut tmp = vec![0u8; read_len];
        device
            .read_blocks(start / dev_bs, read_len / dev_bs as usize, &mut tmp)
            .map_err(|_| FsError::IoError)?;
        let skip = (off - start) as usize;
        buf.copy_from_slice(&tmp[skip..skip + buf.len()]);
        Ok(())
    }

    /// Read one filesystem block. Block 0 is never a data block
    /// in ext2 (it holds the boot sector / superblock padding);
    /// sparse holes are handled by the caller as zeroes.
    fn read_block(&self, block_num: u32, buf: &mut [u8]) -> FsResult<()> {
        if block_num == 0 || block_num >= self.superblock.blocks_count {
            return Err(FsError::InvalidFilesystem);
        }
        if buf.len() < self.block_size as usize {
            return Err(FsError::InvalidArgument);
        }
        Self::read_bytes(
            &*self.device,
            block_num as u64 * self.block_size as u64,
            &mut buf[..self.block_size as usize],
        )
    }

    /// Read inode from disk
    fn read_inode(&self, inode_num: u32) -> FsResult<Inode> {
        if inode_num == 0 || inode_num > self.superblock.inodes_count {
            return Err(FsError::NotFound);
        }
        let group = (inode_num - 1) / self.superblock.inodes_per_group;
        let index = (inode_num - 1) % self.superblock.inodes_per_group;
        if group >= self.groups_count {
            return Err(FsError::InvalidFilesystem);
        }
        let gd = &self.group_descriptors[group as usize];
        let byte_in_table = index as u64 * self.inode_size as u64;
        let block_offset = (byte_in_table / self.block_size as u64) as u32;
        let byte_offset = (byte_in_table % self.block_size as u64) as usize;

        let mut block = vec![0u8; self.block_size as usize];
        self.read_block(
            gd.inode_table.checked_add(block_offset).ok_or(FsError::InvalidFilesystem)?,
            &mut block,
        )?;
        // inode_size <= block_size and a power of two, so the
        // inode never straddles a block boundary.
        let inode = Inode::decode(&block[byte_offset..byte_offset + 128]);
        if inode.file_type().is_none() {
            // mode 0 is a deleted/never-allocated inode; any
            // other unknown type field is corruption.
            return Err(if inode.mode == 0 {
                FsError::NotFound
            } else {
                FsError::InvalidFilesystem
            });
        }
        Ok(inode)
    }

    /// File size, honouring the large-file high half in dir_acl
    /// for regular files when the feature is present.
    fn inode_size_bytes(&self, inode: &Inode) -> u64 {
        let mut size = inode.size as u64;
        if inode.file_type() == Some(FileType::Regular)
            && self.superblock.feature_ro_compat & FEATURE_RO_COMPAT_LARGE_FILE != 0
        {
            size |= (inode.dir_acl as u64) << 32;
        }
        size
    }

    /// A fast symlink stores its target inline in block[]
    /// (size < 60, no data blocks allocated).
    fn fast_symlink_target<'a>(&self, inode: &'a Inode, raw: &'a [u8; 60]) -> Option<&'a [u8]> {
        if inode.file_type() == Some(FileType::Symlink)
            && inode.blocks == 0
            && (inode.size as usize) < 60
        {
            Some(&raw[..inode.size as usize])
        } else {
            None
        }
    }

    /// Read data from inode
    fn read_inode_data(&self, inode: &Inode, offset: u64, buf: &mut [u8]) -> FsResult<usize> {
        let file_size = self.inode_size_bytes(inode);
        if offset >= file_size || buf.is_empty() {
            return Ok(0);
        }
        // Fast symlink: target is inline, not block numbers.
        let mut raw = [0u8; 60];
        for (i, p) in inode.block.iter().enumerate() {
            raw[i * 4..i * 4 + 4].copy_from_slice(&p.to_le_bytes());
        }
        if let Some(target) = self.fast_symlink_target(inode, &raw) {
            let start = offset as usize;
            let n = (target.len() - start).min(buf.len());
            buf[..n].copy_from_slice(&target[start..start + n]);
            return Ok(n);
        }

        let to_read = ((file_size - offset) as usize).min(buf.len());
        let block_size = self.block_size as u64;
        let mut done = 0usize;
        while done < to_read {
            let pos = offset + done as u64;
            let index = (pos / block_size) as u32;
            let within = (pos % block_size) as usize;
            let chunk = (self.block_size as usize - within).min(to_read - done);
            match self.get_block_number(inode, index)? {
                // Sparse hole: zeroes, not filesystem block 0.
                None => buf[done..done + chunk].fill(0),
                Some(block_num) => {
                    let mut block_data = vec![0u8; self.block_size as usize];
                    self.read_block(block_num, &mut block_data)?;
                    buf[done..done + chunk]
                        .copy_from_slice(&block_data[within..within + chunk]);
                }
            }
            done += chunk;
        }
        Ok(done)
    }

    /// Physical block for a logical index, or None for a sparse
    /// hole (a zero pointer at any level of indirection).
    fn get_block_number(&self, inode: &Inode, index: u32) -> FsResult<Option<u32>> {
        let ptrs = self.block_size / 4;
        let ptr = |p: u32| -> FsResult<Option<u32>> {
            if p == 0 {
                Ok(None)
            } else if p >= self.superblock.blocks_count {
                Err(FsError::InvalidFilesystem)
            } else {
                Ok(Some(p))
            }
        };
        if index < 12 {
            ptr(inode.block[index as usize])
        } else if index < 12 + ptrs {
            match ptr(inode.block[12])? {
                None => Ok(None),
                Some(ind) => ptr(self.read_indirect_block(ind, index - 12)?),
            }
        } else if index < 12 + ptrs + ptrs * ptrs {
            let idx = index - 12 - ptrs;
            match ptr(inode.block[13])? {
                None => Ok(None),
                Some(ind) => match ptr(self.read_indirect_block(ind, idx / ptrs)?)? {
                    None => Ok(None),
                    Some(second) => ptr(self.read_indirect_block(second, idx % ptrs)?),
                },
            }
        } else {
            let idx = index
                .checked_sub(12 + ptrs + ptrs * ptrs)
                .ok_or(FsError::InvalidArgument)?;
            if idx >= ptrs * ptrs * ptrs {
                return Err(FsError::InvalidArgument);
            }
            match ptr(inode.block[14])? {
                None => Ok(None),
                Some(ind) => {
                    match ptr(self.read_indirect_block(ind, idx / (ptrs * ptrs))?)? {
                        None => Ok(None),
                        Some(second) => {
                            match ptr(self.read_indirect_block(second, (idx / ptrs) % ptrs)?)? {
                                None => Ok(None),
                                Some(third) => {
                                    ptr(self.read_indirect_block(third, idx % ptrs)?)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Read one pointer from an indirect block (0 = hole).
    fn read_indirect_block(&self, block: u32, index: u32) -> FsResult<u32> {
        if index >= self.block_size / 4 {
            return Err(FsError::InvalidArgument);
        }
        let mut data = vec![0u8; self.block_size as usize];
        self.read_block(block, &mut data)?;
        Ok(rd_u32(&data, index as usize * 4))
    }

    /// Walk one directory block's entries, validating every
    /// rec_len/name_len before trusting it. `f` returns
    /// Some(result) to stop early.
    fn walk_dir_block<T, F: FnMut(u32, &[u8]) -> Option<T>>(
        &self,
        block: &[u8],
        mut f: F,
    ) -> FsResult<Option<T>> {
        let filetype = self.superblock.feature_incompat & FEATURE_INCOMPAT_FILETYPE != 0;
        let mut off = 0usize;
        while off < block.len() {
            if block.len() - off < 8 {
                return Err(FsError::InvalidFilesystem);
            }
            let inode_num = rd_u32(block, off);
            let rec_len = rd_u16(block, off + 4) as usize;
            // Without the filetype feature the name length is a
            // full u16; with it, name_len is one byte and the
            // next byte is the type.
            let name_len = if filetype {
                block[off + 6] as usize
            } else {
                rd_u16(block, off + 6) as usize
            };
            if rec_len < 8 || rec_len % 4 != 0 || off + rec_len > block.len() {
                return Err(FsError::InvalidFilesystem);
            }
            if inode_num != 0 {
                if name_len == 0 || 8 + name_len > rec_len {
                    return Err(FsError::InvalidFilesystem);
                }
                if inode_num > self.superblock.inodes_count {
                    return Err(FsError::InvalidFilesystem);
                }
                if let Some(r) = f(inode_num, &block[off + 8..off + 8 + name_len]) {
                    return Ok(Some(r));
                }
            }
            off += rec_len;
        }
        Ok(None)
    }

    /// Directory size must be a whole number of blocks,
    /// and no larger than the whole filesystem: cycling
    /// block pointers in a crafted image otherwise make
    /// the walk run for the size field's full range.
    fn dir_blocks(&self, dir_inode: &Inode) -> FsResult<u32> {
        let size = self.inode_size_bytes(dir_inode);
        if size % self.block_size as u64 != 0
            || size > u32::MAX as u64
            || size
                > self.superblock.blocks_count as u64
                    * self.block_size as u64
        {
            return Err(FsError::InvalidFilesystem);
        }
        Ok((size / self.block_size as u64) as u32)
    }

    /// Find directory entry by name (byte comparison, so a
    /// non-UTF-8 name on disk simply never matches a VFS name).
    fn find_dirent(&self, dir_inode: &Inode, name: &str) -> FsResult<u32> {
        if !dir_inode.is_dir() {
            return Err(FsError::NotDirectory);
        }
        let mut buffer = vec![0u8; self.block_size as usize];
        for b in 0..self.dir_blocks(dir_inode)? {
            let n = self.read_inode_data(
                dir_inode,
                b as u64 * self.block_size as u64,
                &mut buffer,
            )?;
            if n != self.block_size as usize {
                return Err(FsError::InvalidFilesystem);
            }
            if let Some(found) = self.walk_dir_block(&buffer, |ino, entry_name| {
                if entry_name == name.as_bytes() {
                    Some(ino)
                } else {
                    None
                }
            })? {
                return Ok(found);
            }
        }
        Err(FsError::NotFound)
    }

    /// Convert inode mode to Permissions
    fn mode_to_permissions(mode: u16) -> Permissions {
        Permissions {
            owner_read: mode & 0o400 != 0,
            owner_write: mode & 0o200 != 0,
            owner_execute: mode & 0o100 != 0,
            group_read: mode & 0o040 != 0,
            group_write: mode & 0o020 != 0,
            group_execute: mode & 0o010 != 0,
            other_read: mode & 0o004 != 0,
            other_write: mode & 0o002 != 0,
            other_execute: mode & 0o001 != 0,
        }
    }

    fn inode_num(inode: INode) -> FsResult<u32> {
        // No u64 -> u32 truncation aliasing.
        u32::try_from(inode.as_u64()).map_err(|_| FsError::NotFound)
    }
}

impl FileSystem for Ext2Fs {
    fn name(&self) -> &str {
        "ext2"
    }

    fn root(&self) -> INode {
        INode::new(2) // Root inode
    }

    fn read_metadata(&self, inode: INode) -> FsResult<Metadata> {
        let ext_inode = self.read_inode(Self::inode_num(inode)?)?;
        let uid = ext_inode.uid as u32
            | if self.superblock.rev_level >= 1 {
                (ext_inode.uid_high as u32) << 16
            } else {
                0
            };
        let gid = ext_inode.gid as u32
            | if self.superblock.rev_level >= 1 {
                (ext_inode.gid_high as u32) << 16
            } else {
                0
            };
        Ok(Metadata {
            file_type: ext_inode.file_type().unwrap_or(FileType::Unknown),
            size: self.inode_size_bytes(&ext_inode),
            permissions: Self::mode_to_permissions(ext_inode.mode),
            created: ext_inode.ctime as u64,
            modified: ext_inode.mtime as u64,
            accessed: ext_inode.atime as u64,
            uid,
            gid,
            nlink: ext_inode.links_count as u32,
            block_size: self.block_size,
            // inode.blocks counts 512-byte units; report whole
            // filesystem blocks, rounding up.
            blocks: (ext_inode.blocks as u64 * 512).div_ceil(self.block_size as u64),
        })
    }

    fn write_metadata(&self, _inode: INode, _metadata: &Metadata) -> FsResult<()> {
        Err(FsError::ReadOnly)
    }

    fn read(&self, inode: INode, offset: u64, buf: &mut [u8]) -> FsResult<usize> {
        let ext_inode = self.read_inode(Self::inode_num(inode)?)?;
        match ext_inode.file_type() {
            Some(FileType::Regular) | Some(FileType::Symlink) => {
                self.read_inode_data(&ext_inode, offset, buf)
            }
            Some(FileType::Directory) => Err(FsError::IsDirectory),
            _ => Err(FsError::InvalidArgument),
        }
    }

    fn write(&self, _inode: INode, _offset: u64, _buf: &[u8]) -> FsResult<usize> {
        Err(FsError::ReadOnly)
    }

    fn lookup(&self, parent: INode, name: &str) -> FsResult<INode> {
        let parent_inode = self.read_inode(Self::inode_num(parent)?)?;
        let inode_num = self.find_dirent(&parent_inode, name)?;
        Ok(INode::new(inode_num as u64))
    }

    fn create(&self, _parent: INode, _name: &str, _file_type: FileType) -> FsResult<INode> {
        Err(FsError::ReadOnly)
    }

    fn remove(&self, _parent: INode, _name: &str) -> FsResult<()> {
        Err(FsError::ReadOnly)
    }

    fn read_dir(&self, inode: INode) -> FsResult<Vec<(String, INode)>> {
        let dir_inode = self.read_inode(Self::inode_num(inode)?)?;
        if !dir_inode.is_dir() {
            return Err(FsError::NotDirectory);
        }
        let mut entries = Vec::new();
        let mut buffer = vec![0u8; self.block_size as usize];
        for b in 0..self.dir_blocks(&dir_inode)? {
            let n = self.read_inode_data(
                &dir_inode,
                b as u64 * self.block_size as u64,
                &mut buffer,
            )?;
            if n != self.block_size as usize {
                return Err(FsError::InvalidFilesystem);
            }
            let mut cap_exceeded = false;
            self.walk_dir_block(&buffer, |ino, entry_name| {
                // VFS names are Strings; a non-UTF-8 name cannot
                // be represented or looked up, so it is omitted
                // rather than listed lossily under a wrong name.
                if let Ok(name) = core::str::from_utf8(entry_name) {
                    if name != "." && name != ".." {
                        if entries.len() >= MAX_DIR_ENTRIES {
                            cap_exceeded = true;
                            return Some(());
                        }
                        entries.push((String::from(name), INode::new(ino as u64)));
                    }
                }
                None::<()>
            })?;
            if cap_exceeded {
                return Err(FsError::InvalidFilesystem);
            }
        }
        Ok(entries)
    }
}

/// Mount EXT2 filesystem
pub fn mount(device: Box<dyn BlockDevice>) -> FsResult<Box<dyn FileSystem>> {
    let fs = Ext2Fs::new(device)?;
    Ok(Box::new(fs))
}

/// Initialize EXT2 filesystem driver
pub fn init() {
    println!("[ext2] EXT2 filesystem driver initialized");
}
