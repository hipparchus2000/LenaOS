// LENAOS-LINK: 55c65558-f162-5631-b7ca-089dee39b6f4 component=exfat-read area=exfat-read
// LENAOS-LINK: 378a2285-4c4a-590b-8228-e41258161f03 component=exfat-write area=exfat-write
//! exFAT filesystem (Stage 64).
//!
//! Mount/read/write support alongside the existing FAT32 path, for
//! drives where FAT32 gets awkward (over 256 GiB, and past FAT32's
//! 2 TiB hard ceiling). Slice C landed the read side; Slice D adds
//! the write side in this same module.
//!
//! On-disk format (Microsoft exFAT specification rev 1.00):
//! - Boot sector: "EXFAT   " at offset 3, geometry at offsets
//!   64-112 (FatOffset, FatLength, ClusterHeapOffset, ClusterCount,
//!   FirstClusterOfRootDirectory, BytesPerSectorShift,
//!   SectorsPerClusterShift, NumberOfFats), signature 0x55AA.
//! - FAT: 32-bit entries (0 = free, 0xFFFFFFF7 = bad,
//!   0xFFFFFFF8+ = end of chain). No 28-bit masking, unlike FAT32.
//! - Allocation Bitmap (directory entry 0x81) and Up-case Table
//!   (0x82) live in the root directory as ordinary file entries.
//! - Directory entries are 32-byte records in sets: File (0x85) +
//!   Stream Extension (0xC0) + File Name (0xC1) entries. Names are
//!   UTF-16, compared case-insensitively through the volume's own
//!   Up-case Table (compressed on disk: 0xFFFF followed by a count
//!   means that many identity mappings; decompressed to the full
//!   65536-entry BMP table at mount).
//! - A file's data is a FAT chain, unless the stream extension's
//!   NoFatChain flag (bit 1) is set, in which case its clusters are
//!   contiguous.
//!
//! Deliberately NOT verified on mount/read (documented limits):
//! - the boot-sector checksum (sector 11), the Up-case
//!   TableChecksum, NameHash and the entry-set checksum. The builder
//!   (tests/make_exfat_image.py) computes all four, so images it
//!   makes are spec-valid for external readers; this kernel checks
//!   the signature, the geometry and the mandatory first 128
//!   Up-case mappings instead, and reads names by full comparison
//!   rather than trusting NameHash. Verifying the checksums against
//!   a Microsoft-formatted volume is a follow-up, not this stage.
//! - The Up-case Table in this kernel comes from the volume, so a
//!   volume whose table maps ß (U+00DF) to ẞ (U+1E9E) and one whose
//!   table leaves it identity behave differently for that name —
//!   that is the spec's design, not a bug. The builder's table is
//!   generated from Python's Unicode data (4774 bytes, not
//!   Microsoft's 5836-byte recommended table): it decompresses to
//!   exactly 65536 entries and its first 128 mappings match the
//!   spec's mandatory table exactly (verified host-side).
//!
//! Limits (same policy as FAT32): the whole FAT is cached (cap
//! 32,768 sectors, 16 MiB free-heap guard at mount); a volume whose
//! FAT is bigger is refused, not half-mounted. `read_file` loads
//! the whole file (cap 64 MiB); streaming reads of big files want
//! a PagedFile-style cursor, which is FAT32-only in this stage
//! (`boot_disk::open_paged` returns None for exFAT).
//!
//! Write side (Slice D): allocation scans the bitmap from an
//! `alloc_hint`, FAT writes are mirrored to every FAT copy, and
//! directory entry sets are built with correct NameHash and
//! SetChecksum, so external readers accept what this kernel
//! writes. Directories are assumed FAT-chained on write (as the
//! builder and this kernel create them); the read side already
//! reads directories through the FAT chain. PercentInUse in the
//! boot sector is a hint and is not maintained. The trait `write`
//! updates the size only for root-level files (same limit as
//! FAT32's); the trait `read` walks the FAT chain, so contiguous
//! (NoFatChain) files read correctly through `read_file`, not
//! through the trait.
//!
//! Round 34 (Rattle exfat-write prep, bugs reproduced
//! first, host test tests/rattle_round34_exfat_write_
//! host_test.rs): trait write refuses invalid/system
//! start clusters, checked offset span vs volume/free
//! space and cyclic chains before mutating; directory
//! mutation refuses zero/invalid directory clusters
//! (was FAT[0] clobber + leak); allocation never hands
//! out root/bitmap/upcase or past-FAT clusters and
//! rolls back on error; bitmap/upcase entries aliasing
//! system clusters refuse mount; NoFatChain delete/
//! overwrite frees the tail and rename preserves the
//! flag; rename subtree refusal is case-insensitive;
//! oversized SecondaryCount refuses instead of writing
//! an invisible file; path/name/alloc caps upfront.
//! Spec-validity fixed 26 Dec 2026 (mirrored in Rattle
//! exfat-write): NameHash over up-cased units,
//! AllocationPossible set iff FirstCluster allocated,
//! directory lengths created and re-synced to the chain,
//! mount reconciles the bitmap against live chains,
//! shared-chain delete/overwrite keeps the other set's
//! data, delete marks before freeing, rename rolls back
//! on delete failure. Boot sector still never written
//! (PercentInUse hint not maintained).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use alloc::boxed::Box;
use alloc::sync::Arc;
use spin::Mutex;

use crate::fs::{FileSystem, FileType, Metadata, Permissions, INode, FsResult, FsError};
use crate::storage::BlockDevice;
use crate::println;

/// exFAT signature in the boot sector ("EXFAT   ", offset 3).
const EXFAT_SIGNATURE: &[u8; 8] = b"EXFAT   ";

/// FAT entry values.
const FAT_ENTRY_FREE: u32 = 0x00000000;
/// Value written for end-of-chain (spec: 0xFFFFFFF8..0xFFFFFFFF;
/// 0xFFFFFFF7 is a bad cluster and is treated as end-of-chain by
/// `next_cluster`, like any value outside 2..=FAT_ENTRY_NEXT_MAX).
const FAT_ENTRY_EOF: u32 = 0xFFFFFFFF;
/// Highest value that names a next cluster (spec: 0x00000002..0xFFFFFFF6).
const FAT_ENTRY_NEXT_MAX: u32 = 0xFFFFFFF6;

/// Directory entry types (bit 7 set = in use; cleared = deleted).
const ENTRY_TYPE_END: u8 = 0x00;
const ENTRY_TYPE_BITMAP: u8 = 0x81;
const ENTRY_TYPE_UPCASE: u8 = 0x82;
const ENTRY_TYPE_LABEL: u8 = 0x83;
const ENTRY_TYPE_FILE: u8 = 0x85;
const ENTRY_TYPE_STREAM: u8 = 0xC0;
const ENTRY_TYPE_NAME: u8 = 0xC1;
/// Deleted file entry (0x85 with the in-use bit cleared).
const ENTRY_TYPE_FILE_DELETED: u8 = 0x05;

/// File attributes (File entry, offset 4).
const ATTR_DIRECTORY: u16 = 0x0010;
const ATTR_ARCHIVE: u16 = 0x0020;

/// Stream extension flags (offset 1): bit 1 = NoFatChain — the
/// file's clusters are contiguous and the FAT is not used.
const STREAM_FLAG_ALLOCATION_POSSIBLE: u8 = 0x01;
const STREAM_FLAG_NO_FAT_CHAIN: u8 = 0x02;

/// Whole-FAT cache cap, same as FAT32 (32,768 sectors = 16 MiB).
const FAT_CACHE_MAX_SECTORS: u32 = 32_768;
/// Heap reserve kept free at mount, same as FAT32.
const FAT_HEAP_RESERVE_BYTES: u64 = 16 * 1024 * 1024;
/// Biggest file `read_file` will load whole (heap is at most 256 MB).
const MAX_READ_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Biggest directory (in bytes) `scan_dir` will read whole.
const MAX_DIR_BYTES: u64 = 4 * 1024 * 1024;
/// Fixed timestamp written for new files/dirs (and for the trait
/// write path's size updates, which keep the existing timestamp):
/// 2026-12-11 22:00:00, exFAT packed format.
const FIXED_TIMESTAMP: u32 = ((46) << 25) | (12 << 21) | (11 << 16) | (22 << 11);

/// One file (or directory) found by scanning a directory: the
/// parsed entry set, plus where it lives so the write path can
/// find it again on disk.
#[derive(Debug, Clone)]
pub struct ExFatEntry {
    /// File name, decoded from UTF-16.
    pub name: String,
    /// File name as UTF-16 code units (for comparison/rewriting).
    pub name_units: Vec<u16>,
    /// First data cluster (0 for an empty file).
    pub first_cluster: u32,
    /// File size in bytes (DataLength).
    pub data_len: u64,
    /// Valid data length (ValidDataLength; == data_len for our files).
    pub valid_len: u64,
    /// True for directories (attribute 0x10).
    pub is_dir: bool,
    /// True when the stream extension says the clusters are
    /// contiguous (FAT not used).
    pub no_fat_chain: bool,
    /// Byte offset of the File (0x85) entry within the directory's
    /// byte stream (chain order).
    pub set_byte_offset: usize,
    /// Number of 32-byte entries in the set (1 + SecondaryCount).
    pub set_entries: usize,
}

/// exFAT filesystem instance.
pub struct ExFatFs {
    device: Box<dyn BlockDevice>,
    bytes_per_sector: u32,
    sectors_per_cluster: u32,
    bytes_per_cluster: u32,
    fat_offset: u64,
    fat_length: u32,
    fat_count: u8,
    heap_offset: u64,
    cluster_count: u32,
    root_cluster: u32,
    /// First cluster + byte length of the Allocation Bitmap (for
    /// write-back on alloc/free).
    bitmap_first: u32,
    bitmap_len: u64,
    /// First cluster of the Up-case Table (round 34: kept so
    /// allocation/free/trait-write can refuse system clusters).
    upcase_first: u32,
    volume_label: String,
    /// Whole FAT cached in memory (same policy as FAT32).
    fat: Mutex<Vec<u32>>,
    /// Allocation bitmap bytes, cached at mount.
    bitmap: Mutex<Vec<u8>>,
    /// Decompressed Up-case Table: 65536 entries, index = code
    /// point, value = its uppercase. Read-only after mount.
    upcase: Vec<u16>,
    /// Next cluster to start the free-cluster search from.
    alloc_hint: Mutex<u32>,
}

/// 16-bit rotate-right-1 + add (NameHash / SetChecksum, spec).
fn rotr16_add(checksum: u16, value: u16) -> u16 {
    let rotated = ((checksum & 1) << 15) | (checksum >> 1);
    rotated.wrapping_add(value)
}

/// NameHash for a UTF-16 name (spec algorithm; the kernel reads by
/// full comparison and does not trust it, but writes must store a
/// correct one for external readers).
pub fn name_hash(name_units: &[u16]) -> u16 {
    let mut h: u16 = 0;
    for &u in name_units {
        h = rotr16_add(h, u);
    }
    h
}

/// Entry-set checksum over an entry set's bytes, skipping bytes 2-3
/// of the first (file) entry, which hold the checksum itself.
pub fn set_checksum(entry_bytes: &[u8]) -> u16 {
    let mut c: u16 = 0;
    for (i, &b) in entry_bytes.iter().enumerate() {
        if i == 2 || i == 3 {
            continue;
        }
        c = rotr16_add(c, b as u16);
    }
    c
}

/// Decode UTF-16 code units to a Rust String (surrogate pairs
/// handled; lone surrogates / bad values become U+FFFD).
fn utf16_to_string(units: &[u16]) -> String {
    let mut s = String::new();
    let mut i = 0;
    while i < units.len() {
        let u = units[i];
        if (0xD800..0xDC00).contains(&u) && i + 1 < units.len() {
            let lo = units[i + 1];
            if (0xDC00..0xE000).contains(&lo) {
                let cp = 0x10000 + ((u as u32 - 0xD800) * 1024 + (lo as u32 - 0xDC00));
                s.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                i += 2;
                continue;
            }
        }
        s.push(char::from_u32(u as u32).unwrap_or('\u{FFFD}'));
        i += 1;
    }
    s
}

/// Encode a Rust &str to UTF-16 code units.
fn string_to_units(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3],
        b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

impl ExFatFs {
    /// Create a new exFAT filesystem from a block device.
    pub fn new(device: Box<dyn BlockDevice>) -> FsResult<Self> {
        println!("[exfat] Reading boot sector...");

        let mut boot_data = [0u8; 512];
        device.read_blocks(0, 1, &mut boot_data).map_err(|_| FsError::IoError)?;

        // Signature + boot signature (offset 510).
        if &boot_data[3..11] != EXFAT_SIGNATURE {
            return Err(FsError::InvalidFilesystem);
        }
        if boot_data[510] != 0x55 || boot_data[511] != 0xAA {
            println!("[exfat] Boot signature 0x{:02X}{:02X} != 0x55AA; refusing mount",
                     boot_data[510], boot_data[511]);
            return Err(FsError::InvalidFilesystem);
        }

        // Geometry (Stage 60-style hardening: every field comes off
        // the disk; validate before trusting any of it).
        let bytes_per_sector_shift = boot_data[108];
        let sectors_per_cluster_shift = boot_data[109];
        let fat_count = boot_data[110];
        if bytes_per_sector_shift < 9 || bytes_per_sector_shift > 12 {
            println!("[exfat] BytesPerSectorShift {} invalid (want 9..=12); refusing mount",
                     bytes_per_sector_shift);
            return Err(FsError::InvalidFilesystem);
        }
        let bytes_per_sector = 1u32 << bytes_per_sector_shift;
        if bytes_per_sector as usize != device.block_size() {
            println!("[exfat] BPB bytes_per_sector {} != device block size {}; refusing mount",
                     bytes_per_sector, device.block_size());
            return Err(FsError::InvalidFilesystem);
        }
        // Max cluster is 32 MiB (spec): sectors_per_cluster_shift
        // <= 25 - bytes_per_sector_shift.
        if sectors_per_cluster_shift > 25 - bytes_per_sector_shift {
            println!("[exfat] SectorsPerClusterShift {} invalid (max {} for this sector size); refusing mount",
                     sectors_per_cluster_shift, 25 - bytes_per_sector_shift);
            return Err(FsError::InvalidFilesystem);
        }
        let sectors_per_cluster = 1u32 << sectors_per_cluster_shift;
        let bytes_per_cluster = bytes_per_sector
            .checked_mul(sectors_per_cluster)
            .ok_or(FsError::InvalidFilesystem)?;
        if fat_count == 0 || fat_count > 2 {
            println!("[exfat] NumberOfFats {} invalid (want 1 or 2); refusing mount", fat_count);
            return Err(FsError::InvalidFilesystem);
        }
        let volume_length = le_u64(&boot_data, 72);
        let fat_offset = le_u32(&boot_data, 80) as u64;
        let fat_length = le_u32(&boot_data, 84);
        let heap_offset = le_u32(&boot_data, 88) as u64;
        let cluster_count = le_u32(&boot_data, 92);
        let root_cluster = le_u32(&boot_data, 96);
        if volume_length == 0 || fat_offset < 24 || fat_length == 0 {
            println!("[exfat] BPB geometry invalid (volume_length={} fat_offset={} fat_length={}); refusing mount",
                     volume_length, fat_offset, fat_length);
            return Err(FsError::InvalidFilesystem);
        }
        // FAT region must end at or before the heap, in checked u64.
        let fat_end = fat_offset
            .checked_add(fat_count as u64 * fat_length as u64)
            .ok_or(FsError::InvalidFilesystem)?;
        if heap_offset < fat_end {
            println!("[exfat] Cluster heap at {} overlaps the FAT region (ends {}); refusing mount",
                     heap_offset, fat_end);
            return Err(FsError::InvalidFilesystem);
        }
        // Cluster count: at least 1, at most 2^32-11 (spec max).
        if cluster_count == 0 || cluster_count > 0xFFFFFFF5 {
            println!("[exfat] ClusterCount {} invalid; refusing mount", cluster_count);
            return Err(FsError::InvalidFilesystem);
        }
        if root_cluster < 2 || root_cluster > cluster_count + 1 {
            println!("[exfat] Root cluster {} out of range (2..={}); refusing mount",
                     root_cluster, cluster_count + 1);
            return Err(FsError::InvalidFilesystem);
        }
        // Heap must end inside the volume (checked arithmetic).
        let heap_sectors = (cluster_count as u64)
            .checked_mul(sectors_per_cluster as u64)
            .ok_or(FsError::InvalidFilesystem)?;
        let heap_end = heap_offset.checked_add(heap_sectors).ok_or(FsError::InvalidFilesystem)?;
        if heap_end > volume_length {
            println!("[exfat] Cluster heap ends at sector {} but the volume has {}; refusing mount",
                     heap_end, volume_length);
            return Err(FsError::InvalidFilesystem);
        }

        println!("[exfat] Mounting exFAT filesystem");
        println!("  Sectors per cluster: {}", sectors_per_cluster);
        println!("  Total sectors: {}", volume_length);
        println!("  Clusters: {} x {} bytes", cluster_count, bytes_per_cluster);
        println!("  Root cluster: {}", root_cluster);

        // Whole-FAT cache (same cap + heap guard as FAT32).
        if fat_length > FAT_CACHE_MAX_SECTORS {
            println!("[exfat] FAT too large to cache: {} sectors (max {}); refusing mount",
                     fat_length, FAT_CACHE_MAX_SECTORS);
            return Err(FsError::InvalidFilesystem);
        }
        let fat_bytes = fat_length as u64 * bytes_per_sector as u64;
        let free_heap = crate::mm::allocator::free_heap();
        if fat_bytes + FAT_HEAP_RESERVE_BYTES > free_heap {
            println!("[exfat] FAT cache needs {} MB but only {} MB heap is free ({} MB reserve); refusing mount -- this drive needs more RAM",
                     fat_bytes / (1024 * 1024), free_heap / (1024 * 1024),
                     FAT_HEAP_RESERVE_BYTES / (1024 * 1024));
            return Err(FsError::InvalidFilesystem);
        }
        let fat_entries = (fat_length as usize * bytes_per_sector as usize) / 4;
        println!("[exfat] Allocating FAT buffer: {} entries ({} bytes) from {} sectors",
                 fat_entries, fat_entries * 4, fat_length);
        let mut fat = Vec::with_capacity(fat_entries);
        let mut chunk = vec![0u8; 256 * bytes_per_sector as usize];
        let mut sectors_read = 0usize;
        while sectors_read < fat_length as usize {
            let n = (fat_length as usize - sectors_read).min(256);
            let nbytes = n * bytes_per_sector as usize;
            if nbytes > chunk.len() {
                return Err(FsError::IoError);
            }
            device.read_blocks(fat_offset + sectors_read as u64, n, &mut chunk[..nbytes])
                .map_err(|_| FsError::IoError)?;
            for i in 0..nbytes / 4 {
                if i * 4 + 3 >= chunk.len() {
                    return Err(FsError::IoError);
                }
                let entry = u32::from_le_bytes([
                    chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3],
                ]);
                fat.push(entry);
            }
            sectors_read += n;
        }
        println!("[exfat] FAT read OK");

        let mut fs = Self {
            device,
            bytes_per_sector,
            sectors_per_cluster,
            bytes_per_cluster,
            fat_offset,
            fat_length,
            fat_count,
            heap_offset,
            cluster_count,
            root_cluster,
            bitmap_first: 0,
            bitmap_len: 0,
            upcase_first: 0,
            volume_label: String::new(),
            fat: Mutex::new(fat),
            bitmap: Mutex::new(Vec::new()),
            upcase: Vec::new(),
            alloc_hint: Mutex::new(2),
        };

        // Root directory: find the Allocation Bitmap and Up-case
        // Table entries (both mandatory) and the volume label.
        // (scan_dir only returns file sets, so the system entries
        // need a raw pass over the root bytes here.)
        let root_bytes = fs.read_chain_full(fs.root_cluster, MAX_DIR_BYTES)?;
        let mut bitmap_loc: Option<(u32, u64)> = None;
        let mut upcase_loc: Option<(u32, u64)> = None;
        let mut off = 0usize;
        while off + 32 <= root_bytes.len() {
            let t = root_bytes[off];
            if t == ENTRY_TYPE_END {
                break;
            }
            match t {
                // Spec layout for both system entries:
                // FirstCluster at +20, DataLength at +24.
                // (Stage 76: corrected from +8/+12 and +12/+16,
                // which only matched the old test-image builder,
                // not Microsoft-formatted volumes.)
                ENTRY_TYPE_BITMAP => {
                    bitmap_loc = Some((le_u32(&root_bytes, off + 20), le_u64(&root_bytes, off + 24)));
                }
                ENTRY_TYPE_UPCASE => {
                    upcase_loc = Some((le_u32(&root_bytes, off + 20), le_u64(&root_bytes, off + 24)));
                }
                ENTRY_TYPE_LABEL => {
                    let count = root_bytes[off + 1] as usize;
                    let mut units = Vec::with_capacity(count);
                    for k in 0..count.min(11) {
                        units.push(le_u16(&root_bytes, off + 2 + k * 2));
                    }
                    fs.volume_label = utf16_to_string(&units);
                }
                ENTRY_TYPE_FILE => {
                    // Skip the whole set.
                    let sc = root_bytes[off + 1] as usize;
                    off += (1 + sc) * 32;
                    continue;
                }
                _ => {}
            }
            off += 32;
        }
        let (bitmap_first, bitmap_len) = bitmap_loc.ok_or_else(|| {
            println!("[exfat] No Allocation Bitmap entry in the root directory; refusing mount");
            FsError::InvalidFilesystem
        })?;
        let (upcase_first, upcase_len) = upcase_loc.ok_or_else(|| {
            println!("[exfat] No Up-case Table entry in the root directory; refusing mount");
            FsError::InvalidFilesystem
        })?;
        // Round 34: system entries must name distinct,
        // in-range, non-root clusters. A bitmap entry
        // aliasing the root mounted fine and the first
        // flush_bitmap then overwrote the root directory.
        let cc1 = cluster_count.saturating_add(1);
        if bitmap_first < 2 || bitmap_first > cc1
            || upcase_first < 2 || upcase_first > cc1
            || bitmap_first == root_cluster
            || upcase_first == root_cluster
            || bitmap_first == upcase_first
        {
            println!("[exfat] Bitmap/upcase first cluster invalid or aliasing (bitmap {}, upcase {}, root {}); refusing mount",
                     bitmap_first, upcase_first, root_cluster);
            return Err(FsError::InvalidFilesystem);
        }
        // Keep the bitmap's location for write-back on alloc/free.
        fs.bitmap_first = bitmap_first;
        fs.bitmap_len = bitmap_len;
        fs.upcase_first = upcase_first;
        // Bitmap must cover every cluster (one bit per cluster).
        let bitmap_need = (cluster_count as u64 + 7) / 8;
        // Round 30 cap: at most one cluster of padding past
        // the need; an absurd DataLength aborted on
        // Vec::with_capacity(len) before any chain check.
        if bitmap_len < bitmap_need
            || bitmap_len > bitmap_need.saturating_add(fs.bytes_per_cluster as u64)
        {
            println!("[exfat] Allocation Bitmap is {} bytes but {} are needed for {} clusters; refusing mount",
                     bitmap_len, bitmap_need, cluster_count);
            return Err(FsError::InvalidFilesystem);
        }
        let bitmap_bytes = fs.read_chain_bytes(bitmap_first, bitmap_len, false)?;
        *fs.bitmap.lock() = bitmap_bytes;
        // Up-case Table: decompress (0xFFFF + count = identity run)
        // to the full 65536-entry BMP table; the count must land
        // exactly on 65536 (Linux's rule — a short table leaves
        // entries zero and breaks non-ASCII comparison).
        if upcase_len > 262144 {
            println!("[exfat] Up-case Table length {} is absurd; refusing mount", upcase_len);
            return Err(FsError::InvalidFilesystem);
        }
        let upcase_compressed = fs.read_chain_bytes(upcase_first, upcase_len, false)?;
        if upcase_compressed.len() % 2 != 0 {
            println!("[exfat] Up-case Table has an odd byte length; refusing mount");
            return Err(FsError::InvalidFilesystem);
        }
        let mut upcase = Vec::with_capacity(65536);
        let mut idx = 0usize;
        let nwords = upcase_compressed.len() / 2;
        while idx < nwords {
            let v = le_u16(&upcase_compressed, idx * 2);
            idx += 1;
            if v == 0xFFFF {
                if idx >= nwords {
                    println!("[exfat] Up-case Table ends in a dangling 0xFFFF run; refusing mount");
                    return Err(FsError::InvalidFilesystem);
                }
                let count = le_u16(&upcase_compressed, idx * 2) as usize;
                idx += 1;
                let start = upcase.len();
                if start.checked_add(count).map_or(true, |end| end > 65536) {
                    println!("[exfat] Up-case Table identity run overflows the BMP; refusing mount");
                    return Err(FsError::InvalidFilesystem);
                }
                for cp in start..start + count {
                    upcase.push(cp as u16);
                }
            } else {
                if upcase.len() >= 65536 {
                    println!("[exfat] Up-case Table has more than 65536 entries; refusing mount");
                    return Err(FsError::InvalidFilesystem);
                }
                upcase.push(v);
            }
        }
        if upcase.len() != 65536 {
            println!("[exfat] Up-case Table decompresses to {} entries, not 65536; refusing mount",
                     upcase.len());
            return Err(FsError::InvalidFilesystem);
        }
        // Mandatory first 128 mappings (spec): 0x00-0x60 identity,
        // a-z -> A-Z, 0x7B-0x7F identity.
        for cp in 0..128u16 {
            let want = if (0x61..=0x7A).contains(&cp) { cp - 32 } else { cp };
            if upcase[cp as usize] != want {
                println!("[exfat] Up-case Table entry U+{:04X} is U+{:04X}, want U+{:04X}; refusing mount",
                         cp, upcase[cp as usize], want);
                return Err(FsError::InvalidFilesystem);
            }
        }
        fs.upcase = upcase;

        // Never trust a clear bitmap bit for a live
        // cluster (26 Dec 2026): mark every referenced
        // chain, write back if changed.
        fs.reconcile_bitmap()?;

        let free = fs.bitmap.lock().iter().map(|b| b.count_zeros()).sum::<u32>();
        println!("[exfat] Mounted exFAT: {} clusters, {} free, label '{}'",
                 cluster_count, free, fs.volume_label);
        Ok(fs)
    }

    /// Cluster number -> first sector of that cluster.
    fn cluster_to_sector(&self, cluster: u32) -> u64 {
        self.heap_offset.saturating_add(
            (cluster.saturating_sub(2) as u64)
                .saturating_mul(self.sectors_per_cluster as u64),
        )
    }

    /// Read one whole cluster.
    fn read_cluster(&self, cluster: u32, buf: &mut [u8]) -> FsResult<()> {
        if buf.len() != self.bytes_per_cluster as usize {
            return Err(FsError::IoError);
        }
        let sector = self.cluster_to_sector(cluster);
        self.device.read_blocks(sector, self.sectors_per_cluster as usize, buf)
            .map_err(|_| FsError::IoError)
    }

    /// Write one whole cluster (buf must be exactly bytes_per_cluster).
    fn write_cluster(&self, cluster: u32, buf: &[u8]) -> FsResult<()> {
        if buf.len() != self.bytes_per_cluster as usize {
            return Err(FsError::IoError);
        }
        let sector = self.cluster_to_sector(cluster);
        self.device.write_blocks(sector, self.sectors_per_cluster as usize, buf)
            .map_err(|_| FsError::IoError)
    }

    /// Next cluster in a FAT chain, or None at end-of-chain / bad /
    /// out-of-range (a corrupt next pointer ends the chain instead
    /// of following it off the volume).
    fn next_cluster(&self, cluster: u32) -> Option<u32> {
        let entry = *self.fat.lock().get(cluster as usize)?;
        if (2..=FAT_ENTRY_NEXT_MAX).contains(&entry) && entry <= self.cluster_count.saturating_add(1) {
            Some(entry)
        } else {
            None
        }
    }

    /// Read a FAT chain starting at `first` until end-of-chain,
    /// capped at `max_bytes` (cycle-bounded by cluster_count).
    fn read_chain_full(&self, first: u32, max_bytes: u64) -> FsResult<Vec<u8>> {
        if max_bytes > MAX_DIR_BYTES {
            return Err(FsError::InvalidFilesystem);
        }
        let mut out = Vec::new();
        let mut cluster = first;
        let mut seen = 0u32;
        let mut buf = vec![0u8; self.bytes_per_cluster as usize];
        while cluster >= 2 && cluster <= self.cluster_count.saturating_add(1) {
            if seen > self.cluster_count {
                return Err(FsError::InvalidFilesystem);
            }
            seen = seen.saturating_add(1);
            if out.len() as u64 >= max_bytes {
                return Err(FsError::InvalidFilesystem);
            }
            self.read_cluster(cluster, &mut buf)?;
            let n = ((max_bytes - out.len() as u64) as usize).min(buf.len());
            out.extend_from_slice(&buf[..n]);
            match self.next_cluster(cluster) {
                Some(next) => cluster = next,
                None => break,
            }
        }
        Ok(out)
    }

    /// Read exactly `len` bytes from a chain starting at `first`:
    /// FAT-chained unless `no_fat_chain` (contiguous clusters).
    /// A chain that ends early is a truncated file (IoError), not a
    /// short read — silently returning fewer bytes than the size in
    /// the directory entry would corrupt callers.
    fn read_chain_bytes(&self, first: u32, len: u64, no_fat_chain: bool) -> FsResult<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if first < 2 || first > self.cluster_count.saturating_add(1) {
            return Err(FsError::IoError);
        }
        // Round 30: check len against the volume before
        // allocating; cap the initial capacity.
        let volume_bytes = (self.cluster_count as u64)
            .saturating_mul(self.bytes_per_cluster as u64);
        if len > volume_bytes {
            return Err(FsError::IoError);
        }
        let mut out = Vec::with_capacity(len.min(1048576) as usize);
        let mut buf = vec![0u8; self.bytes_per_cluster as usize];
        if no_fat_chain {
            let nclusters = len.div_ceil(self.bytes_per_cluster as u64);
            if nclusters > self.cluster_count as u64 {
                return Err(FsError::IoError);
            }
            let last = (first as u64).saturating_add(nclusters.saturating_sub(1));
            if last > self.cluster_count.saturating_add(1) as u64 {
                return Err(FsError::IoError);
            }
            let mut cluster = first;
            while (out.len() as u64) < len {
                self.read_cluster(cluster, &mut buf)?;
                let n = ((len - out.len() as u64) as usize).min(buf.len());
                out.extend_from_slice(&buf[..n]);
                cluster = cluster.saturating_add(1);
            }
            if (out.len() as u64) != len {
                return Err(FsError::IoError);
            }
            return Ok(out);
        }
        let mut cluster = first;
        let mut seen = 0u32;
        while (out.len() as u64) < len {
            if cluster < 2 || cluster > self.cluster_count + 1 || seen > self.cluster_count {
                return Err(FsError::IoError);
            }
            seen = seen.saturating_add(1);
            self.read_cluster(cluster, &mut buf)?;
            let n = ((len - out.len() as u64) as usize).min(buf.len());
            out.extend_from_slice(&buf[..n]);
            if (out.len() as u64) >= len {
                break;
            }
            match self.next_cluster(cluster) {
                Some(next) => cluster = next,
                None => return Err(FsError::IoError),
            }
        }
        if (out.len() as u64) != len {
            return Err(FsError::IoError);
        }
        Ok(out)
    }

    // ---- Write side (Slice D) ----

    /// Round 34 helpers: cluster range / system clusters /
    /// allocatable counting. A cluster is allocatable only
    /// if its bitmap bit is clear, it is not a system
    /// cluster (root/bitmap/upcase -- a clear bitmap bit
    /// there is corruption, not free space), and the cached
    /// FAT actually has a slot for it (a short FAT mounted
    /// fine; allocating past it used to mark the bitmap
    /// cache and then fail, diverging cache from disk).
    fn valid_cluster(&self, cluster: u32) -> bool {
        cluster >= 2 && cluster <= self.cluster_count.saturating_add(1)
    }
    fn is_system_cluster(&self, cluster: u32) -> bool {
        cluster == self.root_cluster
            || cluster == self.bitmap_first
            || cluster == self.upcase_first
    }
    fn count_allocatable(&self, cap: usize) -> usize {
        if cap == 0 {
            return 0;
        }
        let fat_len = self.fat.lock().len();
        let bitmap = self.bitmap.lock();
        let mut n = 0usize;
        let mut c = 2u32;
        while c <= self.cluster_count.saturating_add(1) {
            let byte = bitmap.get(((c - 2) as usize) / 8).copied().unwrap_or(0xFF);
            if byte & (1 << ((c - 2) % 8)) == 0
                && !self.is_system_cluster(c)
                && (c as usize) < fat_len
            {
                n += 1;
                if n >= cap {
                    return n;
                }
            }
            c = c.saturating_add(1);
            if c == u32::MAX {
                break;
            }
        }
        n
    }

    /// Update one FAT entry in the cache and write its sector to
    /// every FAT copy, so mirrors stay in sync. (Entries 0/1 are
    /// never written by this path; sector 0 is rebuilt from the
    /// cache, which still holds the values read at mount.)
    fn set_fat_entry(&self, cluster: u32, value: u32) -> FsResult<()> {
        // Round 34: reserved entries 0/1 are never written
        // (directory extension from cluster 0 clobbered
        // FAT[0] in both copies).
        if cluster < 2 || self.bytes_per_sector == 0 {
            return Err(FsError::IoError);
        }
        {
            let mut fat = self.fat.lock();
            let slot = fat.get_mut(cluster as usize).ok_or(FsError::IoError)?;
            *slot = value;
        }
        let fat_sector = (cluster as usize * 4) / self.bytes_per_sector as usize;
        self.write_fat_sector(fat_sector)
    }

    /// Rebuild one FAT sector from the cache and write it to every
    /// FAT copy.
    fn write_fat_sector(&self, fat_sector: usize) -> FsResult<()> {
        // Round 34: never write a sector past the FAT
        // region (into the next copy / heap).
        if fat_sector >= self.fat_length as usize || self.bytes_per_sector < 4 {
            return Err(FsError::IoError);
        }
        let entries_per_sector = self.bytes_per_sector as usize / 4;
        let mut sector = vec![0u8; self.bytes_per_sector as usize];
        {
            let fat = self.fat.lock();
            let first = fat_sector.saturating_mul(entries_per_sector);
            for i in 0..entries_per_sector {
                let v = fat.get(first + i).copied().unwrap_or(0);
                sector[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
        for copy in 0..self.fat_count as u64 {
            let start = self.fat_offset
                .saturating_add(copy.saturating_mul(self.fat_length as u64))
                .saturating_add(fat_sector as u64);
            self.device.write_blocks(start, 1, &sector)
                .map_err(|_| FsError::IoError)?;
        }
        Ok(())
    }

    /// Write the cached Allocation Bitmap back through its FAT chain.
    /// (The bitmap has no stream extension, so it is always
    /// FAT-chained; its chain length is fixed at format time.)
    fn flush_bitmap(&self) -> FsResult<()> {
        let bytes = self.bitmap.lock().clone();
        self.write_chain_bytes(self.bitmap_first, &bytes)
    }

    /// Allocate one free cluster: first clear bit from `alloc_hint`,
    /// wrapping once. Marks the bitmap bit, sets the FAT entry to EOF
    /// and writes the bitmap back. The caller links the cluster into
    /// a chain (or leaves it EOF for a single-cluster file/dir).
    fn alloc_cluster(&self) -> FsResult<u32> {
        let start = *self.alloc_hint.lock();
        let mut c = if start < 2 || start > self.cluster_count.saturating_add(1) { 2 } else { start };
        let fat_len = self.fat.lock().len();
        let mut scanned = 0u32;
        loop {
            if scanned > self.cluster_count {
                return Err(FsError::NoSpace);
            }
            scanned = scanned.saturating_add(1);
            // Bitmap bit for a cluster is (cluster - 2): cluster 2
            // is bit 0 of byte 0 (spec). Getting this wrong
            // allocates clusters that already hold data.
            // Round 34: system clusters and clusters past the
            // cached FAT are never handed out, whatever the
            // bitmap says.
            let free = {
                let bitmap = self.bitmap.lock();
                let byte = bitmap.get(((c - 2) as usize) / 8).copied().unwrap_or(0xFF);
                byte & (1 << ((c - 2) % 8)) == 0
            };
            if free && !self.is_system_cluster(c) && (c as usize) < fat_len {
                break;
            }
            c = c.saturating_add(1);
            if c > self.cluster_count.saturating_add(1) {
                c = 2;
            }
        }
        {
            let mut bitmap = self.bitmap.lock();
            if let Some(b) = bitmap.get_mut(((c - 2) as usize) / 8) {
                *b |= 1 << ((c - 2) % 8);
            }
        }
        *self.alloc_hint.lock() = if c >= self.cluster_count.saturating_add(1) { 2 } else { c.saturating_add(1) };
        // Round 34: roll the bitmap bit back on any error so
        // cache and disk cannot diverge and the cluster is
        // not lost for the session.
        if let Err(e) = self.set_fat_entry(c, FAT_ENTRY_EOF).and_then(|()| self.flush_bitmap()) {
            let _ = self.set_fat_entry(c, FAT_ENTRY_FREE);
            {
                let mut bitmap = self.bitmap.lock();
                if let Some(b) = bitmap.get_mut(((c - 2) as usize) / 8) {
                    *b &= !(1 << ((c - 2) % 8));
                }
            }
            let _ = self.flush_bitmap();
            return Err(e);
        }
        Ok(c)
    }

    /// Free a whole FAT chain starting at `first` (0 = nothing):
    /// FAT entries back to 0, bitmap bits cleared, bitmap written
    /// back once at the end. Bounded by the cached FAT size so a
    /// corrupt cyclic chain cannot loop forever.
    fn free_chain(&self, first: u32) -> FsResult<()> {
        let mut cluster = first;
        let mut seen = 0u32;
        let mut freed = 0u32;
        while cluster >= 2 && cluster <= self.cluster_count.saturating_add(1) && seen <= self.cluster_count {
            // Round 34: never free a system cluster. An
            // entry pointing at the root used to free the
            // whole root chain before erroring.
            if self.is_system_cluster(cluster) {
                if freed > 0 {
                    let _ = self.flush_bitmap();
                }
                return Err(FsError::InvalidFilesystem);
            }
            seen = seen.saturating_add(1);
            let next = self.next_cluster(cluster);
            self.set_fat_entry(cluster, FAT_ENTRY_FREE)?;
            {
                let mut bitmap = self.bitmap.lock();
                if let Some(b) = bitmap.get_mut(((cluster - 2) as usize) / 8) {
                    *b &= !(1 << ((cluster - 2) % 8));
                }
            }
            freed = freed.saturating_add(1);
            match next {
                Some(n) => cluster = n,
                None => break,
            }
        }
        if freed > 0 {
            self.flush_bitmap()?;
        }
        Ok(())
    }

    /// Free a contiguous (NoFatChain) allocation: round 34.
    /// Deleting/overwriting one used to free only its first
    /// cluster via the FAT and leak the tail (or free an
    /// unrelated stale chain).
    fn free_contig(&self, first: u32, data_len: u64) -> FsResult<()> {
        if first == 0 {
            return Ok(());
        }
        if !self.valid_cluster(first) || self.bytes_per_cluster == 0 {
            return Err(FsError::InvalidFilesystem);
        }
        let n = data_len
            .div_ceil(self.bytes_per_cluster as u64)
            .max(1);
        if n > self.cluster_count as u64 {
            return Err(FsError::InvalidFilesystem);
        }
        let last = (first as u64).saturating_add(n.saturating_sub(1));
        if last > self.cluster_count.saturating_add(1) as u64 {
            return Err(FsError::InvalidFilesystem);
        }
        // Refuse before freeing anything if the range
        // covers a system cluster.
        for sys in [self.root_cluster, self.bitmap_first, self.upcase_first] {
            if (sys as u64) >= first as u64 && (sys as u64) <= last {
                return Err(FsError::InvalidFilesystem);
            }
        }
        let mut i = 0u64;
        while i < n {
            let cluster = first.saturating_add(i as u32);
            self.set_fat_entry(cluster, FAT_ENTRY_FREE)?;
            {
                let mut bitmap = self.bitmap.lock();
                if let Some(b) = bitmap.get_mut(((cluster - 2) as usize) / 8) {
                    *b &= !(1 << ((cluster - 2) % 8));
                }
            }
            i = i.saturating_add(1);
        }
        self.flush_bitmap()
    }

    /// Free an entry's allocation the way it was allocated.
    fn free_entry_chain(&self, entry: &ExFatEntry) -> FsResult<()> {
        if entry.first_cluster == 0 {
            return Ok(());
        }
        if entry.no_fat_chain {
            self.free_contig(entry.first_cluster, entry.data_len)
        } else {
            self.free_chain(entry.first_cluster)
        }
    }

    /// Mark one cluster allocated in the cached bitmap;
    /// returns true if the bit changed.
    fn mark_bitmap(&self, cluster: u32) -> bool {
        if !self.valid_cluster(cluster) {
            return false;
        }
        let mut bitmap = self.bitmap.lock();
        match bitmap.get_mut(((cluster - 2) as usize) / 8) {
            Some(b) => {
                let bit = 1u8 << ((cluster - 2) % 8);
                let changed = *b & bit == 0;
                *b |= bit;
                changed
            }
            None => false,
        }
    }

    /// Mark a whole allocation (FAT chain, or contiguous
    /// span for NoFatChain) in the bitmap. Cycle-bounded;
    /// returns true if any bit changed.
    fn mark_chain(&self, first: u32, data_len: u64, no_fat_chain: bool) -> bool {
        let mut changed = false;
        if first == 0 || !self.valid_cluster(first) {
            return false;
        }
        if no_fat_chain {
            if self.bytes_per_cluster == 0 {
                return false;
            }
            let n = data_len.div_ceil(self.bytes_per_cluster as u64).max(1);
            let n = n.min(self.cluster_count as u64);
            for mc_i in 0..n as usize {
                let cluster = first.saturating_add(mc_i as u32);
                if !self.valid_cluster(cluster) {
                    break;
                }
                if self.mark_bitmap(cluster) {
                    changed = true;
                }
            }
            return changed;
        }
        let mut cluster = first;
        let cc = self.cluster_count as usize;
        for _mc_step in 0..cc.saturating_add(1) {
            if !self.valid_cluster(cluster) {
                break;
            }
            if self.mark_bitmap(cluster) {
                changed = true;
            }
            match self.next_cluster(cluster) {
                Some(next) => cluster = next,
                None => break,
            }
        }
        changed
    }

    /// Walk the whole directory tree once (visited-set
    /// bounded, so cyclic/shared directory chains cannot
    /// loop), calling `visit(parent_cluster, entry)` for
    /// every live set. Scan errors on a subdirectory are
    /// skipped: a corrupt subtree must not make the rest
    /// of the volume unmountable, and its clusters stay
    /// whatever the bitmap already says.
    fn walk_entries<F: FnMut(u32, &ExFatEntry)>(&self, visit: &mut F) {
        let mut stack: Vec<u32> = Vec::new();
        let mut visited: Vec<u32> = Vec::new();
        stack.push(self.root_cluster);
        let cc = self.cluster_count as usize;
        for _walk_step in 0..cc {
            let dir = match stack.pop() {
                Some(d) => d,
                None => break,
            };
            if visited.contains(&dir) || !self.valid_cluster(dir) {
                continue;
            }
            visited.push(dir);
            let entries = match self.scan_dir(dir) {
                Ok(e) => e,
                Err(_) => continue,
            };
            for walk_i in 0..entries.len() {
                let entry = &entries[walk_i];
                visit(dir, entry);
                if entry.is_dir && self.valid_cluster(entry.first_cluster)
                    && !visited.contains(&entry.first_cluster)
                {
                    stack.push(entry.first_cluster);
                }
            }
        }
    }

    /// Mount-time bitmap reconciliation: every live
    /// chain (root, bitmap, upcase, and every file/dir
    /// set in the tree) is marked allocated, so alloc
    /// can never hand out a cluster a live entry points
    /// at just because its bitmap bit was clear. Bits
    /// are only ever set, never cleared (a set bit for a
    /// dead cluster is a leak, the safe direction).
    fn reconcile_bitmap(&self) -> FsResult<()> {
        let mut changed = false;
        if self.mark_chain(self.root_cluster, 0, false) {
            changed = true;
        }
        if self.mark_chain(self.bitmap_first, self.bitmap_len, false) {
            changed = true;
        }
        if self.mark_chain(self.upcase_first, 0, false) {
            changed = true;
        }
        let mut live: Vec<(u32, u64, bool)> = Vec::new();
        self.walk_entries(&mut |_parent, entry| {
            live.push((entry.first_cluster, entry.data_len, entry.no_fat_chain));
        });
        for rec_i in 0..live.len() {
            let (first, data_len, no_fat_chain) = live[rec_i];
            if self.mark_chain(first, data_len, no_fat_chain) {
                changed = true;
            }
        }
        if changed {
            self.flush_bitmap()?;
        }
        Ok(())
    }

    /// Is `first_cluster` referenced by any live set
    /// other than the one at (exclude_parent,
    /// exclude_offset)? Duplicate/shared-chain sets must
    /// not free each other's data.
    fn chain_referenced_elsewhere(&self, first_cluster: u32, exclude_parent: u32, exclude_offset: usize) -> bool {
        if first_cluster == 0 {
            return false;
        }
        let mut found = false;
        self.walk_entries(&mut |parent, entry| {
            if entry.first_cluster == first_cluster
                && !(parent == exclude_parent && entry.set_byte_offset == exclude_offset)
            {
                found = true;
            }
        });
        found
    }

    /// Refuse, before any mutation, an entry whose chain
    /// could not be freed (system cluster, out of range,
    /// contiguous span covering a system cluster).
    fn check_freeable(&self, entry: &ExFatEntry) -> FsResult<()> {
        if entry.first_cluster == 0 {
            return Ok(());
        }
        if !self.valid_cluster(entry.first_cluster)
            || self.is_system_cluster(entry.first_cluster)
        {
            return Err(FsError::InvalidFilesystem);
        }
        if entry.no_fat_chain {
            if self.bytes_per_cluster == 0 {
                return Err(FsError::InvalidFilesystem);
            }
            let n = entry.data_len
                .div_ceil(self.bytes_per_cluster as u64)
                .max(1);
            if n > self.cluster_count as u64 {
                return Err(FsError::InvalidFilesystem);
            }
            let last = (entry.first_cluster as u64).saturating_add(n.saturating_sub(1));
            if last > self.cluster_count.saturating_add(1) as u64 {
                return Err(FsError::InvalidFilesystem);
            }
            let systems = [self.root_cluster, self.bitmap_first, self.upcase_first];
            for cf_sys in 0..3usize {
                let sys = systems[cf_sys] as u64;
                if sys >= entry.first_cluster as u64 && sys <= last {
                    return Err(FsError::InvalidFilesystem);
                }
            }
        }
        Ok(())
    }

    /// Free an entry's chain unless another live set
    /// still references it (shared-chain duplicate).
    fn free_entry_chain_unshared(&self, parent_cluster: u32, entry: &ExFatEntry) -> FsResult<()> {
        if entry.first_cluster != 0
            && self.chain_referenced_elsewhere(
                entry.first_cluster, parent_cluster, entry.set_byte_offset)
        {
            return Ok(());
        }
        self.free_entry_chain(entry)
    }

    /// Byte length of a FAT chain (cycle = corrupt).
    fn chain_bytes(&self, first: u32) -> FsResult<u64> {
        if !self.valid_cluster(first) || self.bytes_per_cluster == 0 {
            return Err(FsError::InvalidFilesystem);
        }
        let mut cluster = first;
        let mut n = 0u64;
        let cc = self.cluster_count as usize;
        for _cb_step in 0..cc.saturating_add(1) {
            if !self.valid_cluster(cluster) {
                return Err(FsError::InvalidFilesystem);
            }
            n = n.saturating_add(1);
            if n > self.cluster_count as u64 {
                return Err(FsError::InvalidFilesystem);
            }
            match self.next_cluster(cluster) {
                Some(next) => cluster = next,
                None => break,
            }
        }
        Ok(n.saturating_mul(self.bytes_per_cluster as u64))
    }

    /// Re-sync a directory's DataLength/ValidDataLength
    /// to its chain length in every set that references
    /// it (root has no set; nothing to do). Repairs the
    /// legacy 0 lengths and keeps extension honest.
    fn sync_dir_length(&self, dir_cluster: u32) -> FsResult<()> {
        if dir_cluster == self.root_cluster || !self.valid_cluster(dir_cluster) {
            return Ok(());
        }
        let want = self.chain_bytes(dir_cluster)?;
        let mut targets: Vec<(u32, usize, usize)> = Vec::new();
        self.walk_entries(&mut |parent, entry| {
            if entry.is_dir && entry.first_cluster == dir_cluster
                && (entry.data_len != want || entry.valid_len != want)
            {
                targets.push((parent, entry.set_byte_offset, entry.set_entries));
            }
        });
        for sd_i in 0..targets.len() {
            let (parent, offset, entries) = targets[sd_i];
            self.update_set_sizes(parent, offset, entries, want, want)?;
        }
        Ok(())
    }

    /// Write `data` through a FAT chain starting at `first` (the
    /// bitmap, directory streams, file data). Partial last cluster
    /// is read-modify-written; the chain must already be long enough
    /// (directories are extended by `find_free_set_slot` first).
    fn write_chain_bytes(&self, first: u32, data: &[u8]) -> FsResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        if first < 2 || first > self.cluster_count.saturating_add(1) {
            return Err(FsError::IoError);
        }
        let bpc = self.bytes_per_cluster as usize;
        if bpc == 0 {
            return Err(FsError::IoError);
        }
        // Round 34: data longer than the whole volume can
        // never fit a chain; refuse before writing round a
        // cyclic chain.
        if (data.len() as u64).div_ceil(bpc as u64) > self.cluster_count as u64 {
            return Err(FsError::IoError);
        }
        let mut cluster = first;
        let mut off = 0usize;
        let mut seen = 0u32;
        while off < data.len() {
            if cluster < 2 || cluster > self.cluster_count.saturating_add(1) || seen > self.cluster_count {
                return Err(FsError::IoError);
            }
            seen = seen.saturating_add(1);
            let n = (data.len() - off).min(bpc);
            if n == bpc {
                self.write_cluster(cluster, &data[off..off + n])?;
            } else {
                let mut buf = vec![0u8; bpc];
                self.read_cluster(cluster, &mut buf)?;
                buf[..n].copy_from_slice(&data[off..off + n]);
                self.write_cluster(cluster, &buf)?;
            }
            off = off.saturating_add(n);
            if off >= data.len() {
                break;
            }
            cluster = self.next_cluster(cluster).ok_or(FsError::IoError)?;
        }
        Ok(())
    }

    /// Extend a directory chain by `extra` zeroed clusters (linked
    /// via the FAT). Used when a new entry set does not fit in the
    /// directory's current clusters.
    fn extend_dir_chain(&self, dir_cluster: u32, extra: usize) -> FsResult<()> {
        // Round 34: a zero/invalid directory cluster used
        // to allocate an extension and link it by writing
        // FAT[0]/FAT[999], then fail and leak it.
        if !self.valid_cluster(dir_cluster) || extra > self.cluster_count as usize {
            return Err(FsError::IoError);
        }
        let mut last = dir_cluster;
        let mut seen = 0u32;
        while let Some(next) = self.next_cluster(last) {
            last = next;
            seen = seen.saturating_add(1);
            if seen > self.cluster_count {
                return Err(FsError::InvalidFilesystem);
            }
        }
        let mut prev = last;
        for _ in 0..extra {
            let c = self.alloc_cluster()?;
            let zero = vec![0u8; self.bytes_per_cluster as usize];
            if let Err(e) = self.write_cluster(c, &zero)
                .and_then(|()| self.set_fat_entry(prev, c))
            {
                let _ = self.free_chain(c);
                return Err(e);
            }
            prev = c;
        }
        if extra > 0 {
            self.sync_dir_length(dir_cluster)?;
        }
        Ok(())
    }

    /// Find a byte offset in a directory stream for a new entry set
    /// of `set_len` 32-byte entries: a run of deleted entries, or
    /// the end-of-directory marker (extending the chain when the set
    /// does not fit in the remaining clusters).
    fn find_free_set_slot(&self, dir_cluster: u32, set_len: usize) -> FsResult<usize> {
        // Round 34: invalid directory / set size refused
        // before any allocation (see extend_dir_chain).
        if !self.valid_cluster(dir_cluster) || set_len == 0 || set_len > 19 {
            return Err(FsError::IoError);
        }
        let need = set_len * 32;
        let bpc = self.bytes_per_cluster as usize;
        if bpc == 0 {
            return Err(FsError::IoError);
        }
        let bytes = self.read_chain_full(dir_cluster, MAX_DIR_BYTES)?;
        let mut i = 0usize;
        while i + 32 <= bytes.len() {
            let t = bytes[i];
            if t == ENTRY_TYPE_END {
                // Free to the end of the stream; extend the chain
                // when the set does not fit in what is left.
                if i.saturating_add(need) > bytes.len() {
                    let extra = (i.saturating_add(need) - bytes.len()).div_ceil(bpc);
                    self.extend_dir_chain(dir_cluster, extra)?;
                }
                return Ok(i);
            }
            if t & 0x80 == 0 {
                // Deleted entry: count the run of consecutive
                // deleted entries (a stale set's slots are reusable).
                let mut run = 0usize;
                let mut j = i;
                while j + 32 <= bytes.len() && run < set_len {
                    let tj = bytes[j];
                    if tj == ENTRY_TYPE_END || tj & 0x80 != 0 {
                        break;
                    }
                    run += 1;
                    j = j.saturating_add(32);
                }
                if run >= set_len {
                    return Ok(i);
                }
                i = j;
                continue;
            }
            // Live entry: skip the whole set (file sets) or one entry.
            if t == ENTRY_TYPE_FILE {
                let set_bytes = (1 + bytes[i + 1] as usize) * 32;
                // Round 34: a set claiming to run past the
                // directory stream is corrupt; appending
                // past it wrote the new file where the scan
                // could never see it (Ok but invisible).
                if i.saturating_add(set_bytes) > bytes.len() {
                    return Err(FsError::InvalidFilesystem);
                }
                i = i.saturating_add(set_bytes);
            } else {
                i = i.saturating_add(32);
            }
        }
        // No end marker and no deleted run: append past the stream.
        let extra = need.div_ceil(bpc);
        self.extend_dir_chain(dir_cluster, extra)?;
        Ok(bytes.len())
    }

    /// Patch `bytes` into a directory stream at `offset` and write
    /// the stream back through its chain. The chain must already be
    /// long enough (see `find_free_set_slot`).
    fn patch_dir_stream(&self, dir_cluster: u32, offset: usize, bytes: &[u8]) -> FsResult<()> {
        if !self.valid_cluster(dir_cluster) {
            return Err(FsError::IoError);
        }
        let mut stream = self.read_chain_full(dir_cluster, MAX_DIR_BYTES)?;
        let end = offset.checked_add(bytes.len()).ok_or(FsError::IoError)?;
        if end > stream.len() {
            return Err(FsError::IoError);
        }
        stream[offset..end].copy_from_slice(bytes);
        self.write_chain_bytes(dir_cluster, &stream)
    }

    /// Mark an entry set deleted: clear bit 7 of each entry's type
    /// byte (0x85 -> 0x05, 0xC0 -> 0x40, 0xC1 -> 0x41). The data
    /// chain is NOT freed here — callers free it first (or not at
    /// all, for rename, where the chain moves with the new set).
    fn mark_set_deleted(&self, dir_cluster: u32, set_byte_offset: usize, set_entries: usize) -> FsResult<()> {
        if !self.valid_cluster(dir_cluster) || set_entries > 256 {
            return Err(FsError::IoError);
        }
        let mut stream = self.read_chain_full(dir_cluster, MAX_DIR_BYTES)?;
        for k in 0..set_entries {
            let off = set_byte_offset.saturating_add(k.saturating_mul(32));
            if off >= stream.len() {
                return Err(FsError::IoError);
            }
            stream[off] &= 0x7F;
        }
        self.write_chain_bytes(dir_cluster, &stream)
    }

    /// Rewrite DataLength/ValidDataLength in an entry set's stream
    /// extension and recompute the set checksum (the checksum covers
    /// the changed bytes, so it must be refreshed or external
    /// readers will reject the set).
    fn update_set_sizes(&self, dir_cluster: u32, set_byte_offset: usize, set_entries: usize, data_len: u64, valid_len: u64) -> FsResult<()> {
        if !self.valid_cluster(dir_cluster) || set_entries < 2 || set_entries > 256 {
            return Err(FsError::IoError);
        }
        let mut stream = self.read_chain_full(dir_cluster, MAX_DIR_BYTES)?;
        let s = set_byte_offset.saturating_add(32); // stream extension entry
        let end = set_byte_offset.saturating_add(set_entries.saturating_mul(32));
        if s.saturating_add(32) > stream.len() || end > stream.len() {
            return Err(FsError::IoError);
        }
        stream[s + 8..s + 16].copy_from_slice(&valid_len.to_le_bytes());
        stream[s + 24..s + 32].copy_from_slice(&data_len.to_le_bytes());
        // AllocationPossible must match FirstCluster.
        if le_u32(&stream, s + 20) != 0 {
            stream[s + 1] |= STREAM_FLAG_ALLOCATION_POSSIBLE;
        } else {
            stream[s + 1] &= !(STREAM_FLAG_ALLOCATION_POSSIBLE | STREAM_FLAG_NO_FAT_CHAIN);
        }
        let c = set_checksum(&stream[set_byte_offset..end]);
        stream[set_byte_offset + 2..set_byte_offset + 4].copy_from_slice(&c.to_le_bytes());
        self.write_chain_bytes(dir_cluster, &stream)
    }

    /// Build a complete entry set (File + Stream Extension + File
    /// Name entries) with NameHash and SetChecksum filled in, ready
    /// to be written into a directory. New files/dirs get the fixed
    /// timestamp; names are stored as given (comparison is
    /// case-insensitive, storage is case-preserving).
    fn build_entry_set(&self, units: &[u16], is_dir: bool, first_cluster: u32, data_len: u64, valid_len: u64, no_fat_chain: bool) -> FsResult<Vec<u8>> {
        // Round 34: NameLength/SecondaryCount are u8
        // fields; a longer name truncated and aliased.
        // Callers validate, this refuses regardless.
        if units.is_empty() || units.len() > 255 {
            return Err(FsError::InvalidArgument);
        }
        if first_cluster == 0 && (data_len != 0 || valid_len != 0 || no_fat_chain) {
            return Err(FsError::InvalidArgument);
        }
        if first_cluster != 0 && !self.valid_cluster(first_cluster) {
            return Err(FsError::InvalidArgument);
        }
        let name_entries = units.len().div_ceil(15);
        let set_len = 2 + name_entries;
        let mut set = vec![0u8; set_len * 32];
        // File entry (0x85).
        set[0] = ENTRY_TYPE_FILE;
        set[1] = (set_len - 1) as u8; // SecondaryCount
        // Bytes 2-3: SetChecksum, filled in last.
        let attrs: u16 = if is_dir { ATTR_DIRECTORY } else { ATTR_ARCHIVE };
        set[4..6].copy_from_slice(&attrs.to_le_bytes());
        set[8..12].copy_from_slice(&FIXED_TIMESTAMP.to_le_bytes());
        set[12..16].copy_from_slice(&FIXED_TIMESTAMP.to_le_bytes());
        set[16..20].copy_from_slice(&FIXED_TIMESTAMP.to_le_bytes());
        // Stream extension (0xC0).
        let s = 32;
        set[s] = ENTRY_TYPE_STREAM;
        // AllocationPossible iff FirstCluster allocated;
        // NoFatChain preserved on rename (round 34).
        let mut flags = 0u8;
        if first_cluster != 0 {
            flags |= STREAM_FLAG_ALLOCATION_POSSIBLE;
        }
        if no_fat_chain {
            flags |= STREAM_FLAG_NO_FAT_CHAIN;
        }
        set[s + 1] = flags;
        set[s + 3] = units.len() as u8; // NameLength, UTF-16 units
        // Spec NameHash: over the up-cased units.
        let hash = name_hash(&self.upcase_units(units));
        set[s + 4..s + 6].copy_from_slice(&hash.to_le_bytes());
        set[s + 8..s + 16].copy_from_slice(&valid_len.to_le_bytes());
        set[s + 20..s + 24].copy_from_slice(&first_cluster.to_le_bytes());
        set[s + 24..s + 32].copy_from_slice(&data_len.to_le_bytes());
        // File Name entries (0xC1), 15 UTF-16 units each.
        for k in 0..name_entries {
            let e = (2 + k) * 32;
            set[e] = ENTRY_TYPE_NAME;
            for j in 0..15 {
                let u = units.get(k * 15 + j).copied().unwrap_or(0);
                set[e + 2 + j * 2..e + 4 + j * 2].copy_from_slice(&u.to_le_bytes());
            }
        }
        let c = set_checksum(&set);
        set[2..4].copy_from_slice(&c.to_le_bytes());
        Ok(set)
    }

    /// Write a new entry set into a directory; returns its byte
    /// offset in the directory stream.
    fn create_entry_in(&self, dir_cluster: u32, units: &[u16], is_dir: bool, first_cluster: u32, data_len: u64, valid_len: u64, no_fat_chain: bool) -> FsResult<usize> {
        if !self.valid_cluster(dir_cluster) {
            return Err(FsError::IoError);
        }
        let set = self.build_entry_set(units, is_dir, first_cluster, data_len, valid_len, no_fat_chain)?;
        self.sync_dir_length(dir_cluster)?;
        let set_len = set.len() / 32;
        let offset = self.find_free_set_slot(dir_cluster, set_len)?;
        self.patch_dir_stream(dir_cluster, offset, &set)?;
        Ok(offset)
    }

    /// Split a path into (parent directory cluster, file name).
    /// The parent must be an existing directory ("" is the root).
    fn split_parent(&self, path: &str) -> FsResult<(u32, String)> {
        // Round 34: same path cap as resolve.
        if path.len() > 4096 {
            return Err(FsError::InvalidArgument);
        }
        let trimmed = path.trim_matches('/');
        if trimmed.is_empty() {
            return Err(FsError::InvalidArgument);
        }
        let (parent, name) = match trimmed.rfind('/') {
            Some(i) => (&trimmed[..i], &trimmed[i + 1..]),
            None => ("", trimmed),
        };
        if name.is_empty() {
            return Err(FsError::InvalidArgument);
        }
        let parent_cluster = if parent.is_empty() {
            self.root_cluster
        } else {
            let (_, entry) = self.resolve(parent)?;
            let entry = entry.ok_or(FsError::InvalidArgument)?;
            if !entry.is_dir {
                return Err(FsError::NotDirectory);
            }
            if !self.valid_cluster(entry.first_cluster) {
                return Err(FsError::InvalidFilesystem);
            }
            entry.first_cluster
        };
        Ok((parent_cluster, String::from(name)))
    }

    /// Validate a single name component for creation: 1..=255
    /// UTF-16 units, no NUL, no '/', none of the spec-illegal
    /// characters (" * : < > ? \ | and 0x00-0x1F), not "." or "..".
    /// Returns the UTF-16 units.
    fn validate_name(name: &str) -> FsResult<Vec<u16>> {
        // Round 34: a 255-unit name is at most 765 UTF-8
        // bytes; cap before allocating the units.
        if name.len() > 1024 || name.is_empty() || name == "." || name == ".." {
            return Err(FsError::InvalidArgument);
        }
        let units = string_to_units(name);
        if units.is_empty() || units.len() > 255 {
            return Err(FsError::InvalidArgument);
        }
        for &u in &units {
            if u < 0x20
                || matches!(u, 0x22 | 0x2A | 0x2F | 0x3A | 0x3C | 0x3E | 0x3F | 0x5C | 0x7C)
            {
                return Err(FsError::InvalidArgument);
            }
        }
        Ok(units)
    }

    /// Create a directory called `units` inside `parent_cluster`.
    /// Returns the new directory's first cluster. (exFAT has no
    /// "." / ".." entries, unlike FAT32.)
    fn create_dir_in(&self, parent_cluster: u32, units: &[u16]) -> FsResult<u32> {
        if !self.valid_cluster(parent_cluster) {
            return Err(FsError::IoError);
        }
        if self.find_in_dir(parent_cluster, units)?.is_some() {
            return Err(FsError::AlreadyExists);
        }
        let start = self.alloc_cluster()?;
        let zero = vec![0u8; self.bytes_per_cluster as usize];
        if let Err(e) = self.write_cluster(start, &zero) {
            let _ = self.free_chain(start);
            return Err(e);
        }
        let dir_len = self.bytes_per_cluster as u64;
        if let Err(e) = self.create_entry_in(parent_cluster, units, true, start, dir_len, dir_len, false) {
            let _ = self.free_chain(start);
            return Err(e);
        }
        let _ = self.device.flush();
        Ok(start)
    }

    /// Uppercase a UTF-16 name through the volume's Up-case Table
    /// (identity for code points the table leaves alone).
    fn upcase_units(&self, units: &[u16]) -> Vec<u16> {
        units
            .iter()
            .map(|&u| self.upcase.get(u as usize).copied().unwrap_or(u))
            .collect()
    }

    /// Scan a directory chain into parsed file records (system
    /// entries — bitmap, upcase, label — are not files and are
    /// skipped here; `new()` reads them with a raw pass instead).
    fn scan_dir(&self, dir_cluster: u32) -> FsResult<Vec<ExFatEntry>> {
        let bytes = self.read_chain_full(dir_cluster, MAX_DIR_BYTES)?;
        self.scan_dir_bytes(&bytes)
    }

    /// Parse directory bytes into file records (shared by scan_dir;
    /// `new()` uses the raw bytes for the system entries).
    fn scan_dir_bytes(&self, bytes: &[u8]) -> FsResult<Vec<ExFatEntry>> {
        let mut out = Vec::new();
        let mut i = 0usize;
        while i + 32 <= bytes.len() {
            let t = bytes[i];
            if t == ENTRY_TYPE_END {
                break;
            }
            if t == ENTRY_TYPE_FILE {
                let secondary_count = bytes[i + 1] as usize;
                let set_len = 1 + secondary_count;
                if i + set_len * 32 > bytes.len() {
                    // Truncated set at the end of the directory:
                    // stop the scan rather than reading past it.
                    break;
                }
                // The first secondary must be the stream extension.
                if secondary_count < 1 || bytes[i + 32] != ENTRY_TYPE_STREAM {
                    i += set_len * 32;
                    continue;
                }
                let attrs = le_u16(bytes, i + 4);
                let s = i + 32;
                let flags = bytes[s + 1];
                let name_len = bytes[s + 3] as usize;
                let valid_len = le_u64(bytes, s + 8);
                let first_cluster = le_u32(bytes, s + 20);
                let data_len = le_u64(bytes, s + 24);
                // Name units from the File Name entries that follow.
                // (Entry k=1 is the stream extension; names start
                // at k=2.)
                let mut units: Vec<u16> = Vec::with_capacity(name_len);
                let mut taken = 0usize;
                for k in 2..set_len {
                    let e = i + k * 32;
                    if bytes[e] != ENTRY_TYPE_NAME {
                        break;
                    }
                    for j in 0..15 {
                        if taken >= name_len {
                            break;
                        }
                        units.push(le_u16(bytes, e + 2 + j * 2));
                        taken += 1;
                    }
                }
                if taken < name_len {
                    // Name entries missing/short: skip the set.
                    i += set_len * 32;
                    continue;
                }
                if out.len() >= 131072 {
                    return Err(FsError::InvalidFilesystem);
                }
                out.push(ExFatEntry {
                    name: utf16_to_string(&units),
                    name_units: units,
                    first_cluster,
                    data_len,
                    valid_len,
                    is_dir: attrs & ATTR_DIRECTORY != 0,
                    no_fat_chain: flags & STREAM_FLAG_NO_FAT_CHAIN != 0,
                    set_byte_offset: i,
                    set_entries: set_len,
                });
                i += set_len * 32;
                continue;
            }
            if t == ENTRY_TYPE_FILE_DELETED {
                // Deleted file set: SecondaryCount is still valid.
                let sc = bytes[i + 1] as usize;
                i += (1 + sc) * 32;
                continue;
            }
            // System entries (0x81/0x82/0x83/0xA0), deleted
            // secondaries (0x40/0x41), and anything unknown: one entry.
            i += 32;
        }
        Ok(out)
    }

    /// Find a name (UTF-16 units, case-insensitive via the Up-case
    /// Table) in a directory chain.
    fn find_in_dir(&self, dir_cluster: u32, name_units: &[u16]) -> FsResult<Option<ExFatEntry>> {
        let want = self.upcase_units(name_units);
        for entry in self.scan_dir(dir_cluster)? {
            if self.upcase_units(&entry.name_units) == want {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    /// Resolve a path: returns (parent directory cluster, entry for
    /// the final component, or None for the root itself).
    fn resolve(&self, path: &str) -> FsResult<(u32, Option<ExFatEntry>)> {
        // Round 30 caps: each component rescans a directory.
        if path.len() > 4096 {
            return Err(FsError::InvalidArgument);
        }
        let comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
        if comps.len() > 128 {
            return Err(FsError::InvalidArgument);
        }
        if comps.is_empty() {
            return Ok((self.root_cluster, None));
        }
        let mut dir = self.root_cluster;
        for (idx, comp) in comps.iter().enumerate() {
            let units = string_to_units(comp);
            let found = self.find_in_dir(dir, &units)?.ok_or(FsError::NotFound)?;
            if idx + 1 == comps.len() {
                return Ok((dir, Some(found)));
            }
            if !found.is_dir {
                return Err(FsError::NotDirectory);
            }
            dir = found.first_cluster;
        }
        Err(FsError::NotFound)
    }

    /// Read a whole file from the volume, e.g. "/hello.txt".
    pub fn read_file(&self, path: &str) -> FsResult<Vec<u8>> {
        let (_parent, entry) = self.resolve(path)?;
        let entry = entry.ok_or(FsError::IsDirectory)?;
        if entry.is_dir {
            return Err(FsError::IsDirectory);
        }
        if entry.data_len > MAX_READ_FILE_BYTES {
            println!("[exfat] read_file {} refused: {} bytes exceeds the {} MiB whole-file cap (stream it instead)",
                     path, entry.data_len, MAX_READ_FILE_BYTES / (1024 * 1024));
            return Err(FsError::OutOfMemory);
        }
        let data = self.read_file_data(&entry)?;
        if data.len() as u64 > MAX_READ_FILE_BYTES {
            return Err(FsError::OutOfMemory);
        }
        Ok(data)
    }

    /// Read the data of a parsed directory entry.
    fn read_file_data(&self, entry: &ExFatEntry) -> FsResult<Vec<u8>> {
        if entry.data_len == 0 {
            return Ok(Vec::new());
        }
        self.read_chain_bytes(entry.first_cluster, entry.data_len, entry.no_fat_chain)
    }

    /// List names in a directory ("" or "/" is the root).
    pub fn list_dir(&self, path: &str) -> FsResult<Vec<String>> {
        let (_parent, entry) = self.resolve(path)?;
        let dir_cluster = match entry {
            None => self.root_cluster,
            Some(ref e) if e.is_dir => e.first_cluster,
            Some(_) => return Err(FsError::NotDirectory),
        };
        Ok(self.scan_dir(dir_cluster)?.into_iter().map(|e| e.name).collect())
    }

    /// Create or overwrite a whole file on the volume. The new
    /// chain is allocated and written first, so a failure leaves
    /// any existing file intact; the old chain is freed only after
    /// the directory entry points at the new one. An empty file
    /// has first cluster 0 (no allocation).
    pub fn write_file(&self, path: &str, data: &[u8]) -> FsResult<()> {
        let (parent_cluster, name) = self.split_parent(path)?;
        let units = Self::validate_name(&name)?;
        let bpc = self.bytes_per_cluster as usize;
        if bpc == 0 {
            return Err(FsError::InvalidFilesystem);
        }
        let clusters_needed = data.len().div_ceil(bpc);
        // Round 34: refuse upfront when the volume cannot
        // hold it, instead of allocating every free cluster
        // and rolling back.
        if clusters_needed > self.cluster_count as usize
            || self.count_allocatable(clusters_needed) < clusters_needed
        {
            return Err(FsError::NoSpace);
        }
        let mut chain: Vec<u32> = Vec::new();
        for _ in 0..clusters_needed {
            match self.alloc_cluster() {
                Ok(c) => {
                    if let Some(&prev) = chain.last() {
                        if let Err(e) = self.set_fat_entry(prev, c) {
                            // Round 34: c is not linked yet;
                            // freeing the chain alone leaked it.
                            let _ = self.free_chain(chain[0]);
                            let _ = self.free_chain(c);
                            return Err(e);
                        }
                    }
                    chain.push(c);
                }
                Err(e) => {
                    if let Some(&first) = chain.first() {
                        let _ = self.free_chain(first);
                    }
                    return Err(e);
                }
            }
        }
        // Write the data clusters (zero-padded last cluster).
        for (i, &cluster) in chain.iter().enumerate() {
            let mut buf = vec![0u8; bpc];
            let start = i.saturating_mul(bpc);
            let end = start.saturating_add(bpc).min(data.len());
            buf[..end - start].copy_from_slice(&data[start..end]);
            if let Err(e) = self.write_cluster(cluster, &buf) {
                let _ = self.free_chain(chain[0]);
                return Err(e);
            }
        }
        let start_cluster = chain.first().copied().unwrap_or(0);
        let len = data.len() as u64;
        // Round 34: a scan error here used to leak the
        // freshly written chain via `?`.
        let found = match self.find_in_dir(parent_cluster, &units) {
            Ok(f) => f,
            Err(e) => {
                if start_cluster != 0 {
                    let _ = self.free_chain(start_cluster);
                }
                return Err(e);
            }
        };
        match found {
            Some(old) => {
                if old.is_dir {
                    // Do not leak the chain just allocated.
                    if start_cluster != 0 {
                        let _ = self.free_chain(start_cluster);
                    }
                    return Err(FsError::IsDirectory);
                }
                let old_start = old.first_cluster;
                // Same name => same set length, so the set can be
                // rewritten in place.
                let set = match self.build_entry_set(&units, false, start_cluster, len, len, false) {
                    Ok(set) => set,
                    Err(e) => {
                        if start_cluster != 0 {
                            let _ = self.free_chain(start_cluster);
                        }
                        return Err(e);
                    }
                };
                if set.len() != old.set_entries.saturating_mul(32) {
                    if start_cluster != 0 {
                        let _ = self.free_chain(start_cluster);
                    }
                    return Err(FsError::InvalidArgument);
                }
                if let Err(e) = self.check_freeable(&old) {
                    if start_cluster != 0 {
                        let _ = self.free_chain(start_cluster);
                    }
                    return Err(e);
                }
                if let Err(e) = self.patch_dir_stream(parent_cluster, old.set_byte_offset, &set) {
                    if start_cluster != 0 {
                        let _ = self.free_chain(start_cluster);
                    }
                    return Err(e);
                }
                if old_start != 0 && old_start != start_cluster {
                    self.free_entry_chain_unshared(parent_cluster, &old)?;
                }
            }
            None => {
                if let Err(e) = self.create_entry_in(parent_cluster, &units, false, start_cluster, len, len, false) {
                    if start_cluster != 0 {
                        let _ = self.free_chain(start_cluster);
                    }
                    return Err(e);
                }
            }
        }
        let _ = self.device.flush();
        Ok(())
    }


    /// Allocate a whole chain of `count` clusters with batched
    /// metadata writes (Stage 76): bitmap and FAT are updated in
    /// cache and flushed once, instead of per cluster. Returns
    /// the chain in order; on NoSpace nothing is left allocated.
    fn alloc_chain_batched(&self, count: usize) -> FsResult<Vec<u32>> {
        // Round 34: caps upfront. An absurd count used to
        // allocate every free cluster, then roll back;
        // a short-FAT error mid-chain leaked the partial
        // chain with bitmap bits set in cache only.
        if count > self.cluster_count as usize
            || self.count_allocatable(count) < count
        {
            return Err(FsError::NoSpace);
        }
        let fat_len = self.fat.lock().len();
        let mut chain: Vec<u32> = Vec::new();
        let mut hint = *self.alloc_hint.lock();
        for _ in 0..count {
            let mut c = if hint < 2 || hint > self.cluster_count.saturating_add(1) { 2 } else { hint };
            let mut scanned = 0u32;
            loop {
                if scanned > self.cluster_count {
                    self.rollback_batched(&chain);
                    return Err(FsError::NoSpace);
                }
                scanned = scanned.saturating_add(1);
                let free = {
                    let bitmap = self.bitmap.lock();
                    let byte = bitmap.get(((c - 2) as usize) / 8).copied().unwrap_or(0xFF);
                    byte & (1 << ((c - 2) % 8)) == 0
                };
                if free && !self.is_system_cluster(c) && (c as usize) < fat_len {
                    break;
                }
                c = c.saturating_add(1);
                if c > self.cluster_count.saturating_add(1) {
                    c = 2;
                }
            }
            {
                let mut bitmap = self.bitmap.lock();
                if let Some(b) = bitmap.get_mut(((c - 2) as usize) / 8) {
                    *b |= 1 << ((c - 2) % 8);
                }
            }
            chain.push(c);
            let linked = self.set_fat_entry_cached(c, FAT_ENTRY_EOF).and_then(|()| {
                if chain.len() >= 2 {
                    let prev = chain[chain.len() - 2];
                    self.set_fat_entry_cached(prev, c)
                } else {
                    Ok(())
                }
            });
            if let Err(e) = linked {
                self.rollback_batched(&chain);
                return Err(e);
            }
            hint = if c >= self.cluster_count.saturating_add(1) { 2 } else { c.saturating_add(1) };
        }
        *self.alloc_hint.lock() = hint;
        if let Err(e) = self.flush_fat_range(&chain).and_then(|()| self.flush_bitmap()) {
            self.rollback_batched(&chain);
            return Err(e);
        }
        Ok(chain)
    }

    /// Undo a batched allocation: clear bits + FAT entries
    /// in cache, flush best-effort (round 34).
    fn rollback_batched(&self, chain: &[u32]) {
        for &cc in chain {
            let _ = self.set_fat_entry_cached(cc, FAT_ENTRY_FREE);
            // Round 34 prove iteration: cc < 2 underflowed
            // cc - 2; set_fat_entry_cached already refuses
            // those, skip the bitmap clear too.
            if cc >= 2 {
                let mut bitmap = self.bitmap.lock();
                if let Some(b) = bitmap.get_mut(((cc - 2) as usize) / 8) {
                    *b &= !(1 << ((cc - 2) % 8));
                }
            }
        }
        let _ = self.flush_fat_range(chain);
        let _ = self.flush_bitmap();
    }

    /// FAT entry update in cache only (caller flushes).
    fn set_fat_entry_cached(&self, cluster: u32, value: u32) -> FsResult<()> {
        if cluster < 2 {
            return Err(FsError::IoError);
        }
        let mut fat = self.fat.lock();
        let slot = fat.get_mut(cluster as usize).ok_or(FsError::IoError)?;
        *slot = value;
        Ok(())
    }

    /// Write back every FAT sector covering `chain`'s entries.
    fn flush_fat_range(&self, chain: &[u32]) -> FsResult<()> {
        if chain.is_empty() {
            return Ok(());
        }
        if self.bytes_per_sector < 4 {
            return Err(FsError::IoError);
        }
        let entries_per_sector = (self.bytes_per_sector as usize / 4) as u32;
        let mut sectors: Vec<usize> = chain
            .iter()
            .map(|&c| (c / entries_per_sector) as usize)
            .collect();
        sectors.sort_unstable();
        sectors.dedup();
        for sector in sectors {
            self.write_fat_sector(sector)?;
        }
        Ok(())
    }

    /// Open a file for paged/streaming reads (Stage 76; exFAT
    /// previously had whole-file reads only). One cluster window,
    /// chain-walking cursor, same contract as FAT32's PagedFile.
    pub fn open_paged(self: &Arc<Self>, path: &str) -> FsResult<ExFatPagedFile> {
        let (_parent, entry) = self.resolve(path)?;
        let entry = entry.ok_or(FsError::IsDirectory)?;
        if entry.is_dir {
            return Err(FsError::IsDirectory);
        }
        Ok(ExFatPagedFile {
            fs: Arc::clone(self),
            start_cluster: entry.first_cluster,
            size: entry.data_len,
            no_fat_chain: entry.no_fat_chain,
            pos: 0,
            cur_cluster: entry.first_cluster,
            cur_index: 0,
            window: vec![0u8; self.bytes_per_cluster as usize],
            window_index: None,
        })
    }

    /// Create a streaming writer for a file of known `size`
    /// (Stage 76, for OTA): chain allocated up front (batched),
    /// data fed in chunks and written cluster by cluster,
    /// `finish` swaps the entry set onto the new chain before
    /// freeing the old one — same crash ordering as `write_file`.
    pub fn create_stream_writer(
        self: &Arc<Self>,
        path: &str,
        size: u64,
    ) -> FsResult<ExFatStreamWriter> {
        let (parent_cluster, name) = self.split_parent(path)?;
        let units = Self::validate_name(&name)?;
        if let Some(old) = self.find_in_dir(parent_cluster, &units)? {
            if old.is_dir {
                return Err(FsError::IsDirectory);
            }
        }
        let bpc = self.bytes_per_cluster as u64;
        if bpc == 0 {
            return Err(FsError::InvalidFilesystem);
        }
        // Round 34: checked cluster count; an absurd size
        // truncated to usize / churned allocation.
        let clusters_needed_u = size.div_ceil(bpc);
        if clusters_needed_u > self.cluster_count as u64 {
            return Err(FsError::NoSpace);
        }
        let clusters_needed = clusters_needed_u as usize;
        let chain = self.alloc_chain_batched(clusters_needed)?;
        Ok(ExFatStreamWriter {
            fs: Arc::clone(self),
            parent_cluster,
            units,
            size,
            chain,
            buf: vec![0u8; self.bytes_per_cluster as usize],
            buf_len: 0,
            cluster_index: 0,
            written: 0,
            finished: false,
        })
    }

    /// Delete a file by path: free its cluster chain and mark the
    /// directory entry set deleted.
    pub fn delete_file(&self, path: &str) -> FsResult<()> {
        let (parent_cluster, name) = self.split_parent(path)?;
        let units = Self::validate_name(&name)?;
        let entry = self.find_in_dir(parent_cluster, &units)?.ok_or(FsError::NotFound)?;
        if entry.is_dir {
            return Err(FsError::IsDirectory);
        }
        self.check_freeable(&entry)?;
        // Mark deleted first: failure then leaks, rather
        // than leaving a live set on freed clusters.
        self.mark_set_deleted(parent_cluster, entry.set_byte_offset, entry.set_entries)?;
        self.free_entry_chain_unshared(parent_cluster, &entry)?;
        let _ = self.device.flush();
        Ok(())
    }

    /// Rename (same directory) or move (different directory) a file
    /// or directory. The destination must not already exist; moving
    /// a directory into its own subtree is refused. Implemented as
    /// create-new-set + delete-old-set — the cluster chain is
    /// untouched, so this is cheap even for large files.
    pub fn rename_file(&self, src: &str, dst: &str) -> FsResult<()> {
        if src.len() > 4096 || dst.len() > 4096 {
            return Err(FsError::InvalidArgument);
        }
        let src_trim = src.trim_matches('/');
        let dst_trim = dst.trim_matches('/');
        if src_trim.is_empty() || dst_trim.is_empty() {
            return Err(FsError::InvalidArgument);
        }
        // Refuse moving a directory into its own subtree
        // (component-wise, so /a/b -> /a/b2 is still fine).
        let src_parts: Vec<&str> = src_trim.split('/').collect();
        let dst_parts: Vec<&str> = dst_trim.split('/').collect();
        // Round 34: component comparison through the
        // up-case table. Lexical case-sensitive comparison
        // allowed /sub -> /SUB/inner, orphaning the
        // subtree inside itself.
        if dst_parts.len() > src_parts.len()
            && dst_parts[..src_parts.len()]
                .iter()
                .zip(src_parts.iter())
                .all(|(d, s)| {
                    self.upcase_units(&string_to_units(d))
                        == self.upcase_units(&string_to_units(s))
                })
        {
            return Err(FsError::InvalidArgument);
        }
        let (src_parent, src_name) = self.split_parent(src)?;
        let (dst_parent, dst_name) = self.split_parent(dst)?;
        let src_units = Self::validate_name(&src_name)?;
        let dst_units = Self::validate_name(&dst_name)?;
        let entry = self.find_in_dir(src_parent, &src_units)?.ok_or(FsError::NotFound)?;
        if self.find_in_dir(dst_parent, &dst_units)?.is_some() {
            return Err(FsError::AlreadyExists);
        }
        // Directory lengths must describe the chain
        // (legacy sets wrote 0); files keep theirs.
        let (data_len, valid_len) = if entry.is_dir && !entry.no_fat_chain
            && self.valid_cluster(entry.first_cluster)
        {
            let want = self.chain_bytes(entry.first_cluster)?;
            (want, want)
        } else {
            (entry.data_len, entry.valid_len)
        };
        // The old set is still live while the new one is created, so
        // its slots cannot be reused for the new set.
        let new_offset = self.create_entry_in(dst_parent, &dst_units, entry.is_dir, entry.first_cluster, data_len, valid_len, entry.no_fat_chain)?;
        if let Err(e) = self.mark_set_deleted(src_parent, entry.set_byte_offset, entry.set_entries) {
            let set_entries = 2 + dst_units.len().div_ceil(15);
            let _ = self.mark_set_deleted(dst_parent, new_offset, set_entries);
            return Err(e);
        }
        let _ = self.device.flush();
        Ok(())
    }

    /// Create a directory by path.
    pub fn create_dir(&self, path: &str) -> FsResult<()> {
        let (parent_cluster, name) = self.split_parent(path)?;
        let units = Self::validate_name(&name)?;
        self.create_dir_in(parent_cluster, &units)?;
        Ok(())
    }

    /// Copy a file: read the whole source into memory, then write
    /// it to the destination (overwriting it if it exists — `cp`
    /// semantics). Refuses if the destination is a directory. The
    /// source is fully read before anything is written, so copying
    /// a file onto itself is a harmless no-op.
    pub fn copy_file(&self, src: &str, dst: &str) -> FsResult<()> {
        let data = self.read_file(src)?;
        if let Ok((_, Some(e))) = self.resolve(dst) {
            if e.is_dir {
                return Err(FsError::IsDirectory);
            }
        }
        self.write_file(dst, &data)
    }
}

impl FileSystem for ExFatFs {
    fn name(&self) -> &str {
        "exfat"
    }

    fn root(&self) -> INode {
        INode::new(self.root_cluster as u64)
    }

    fn read_metadata(&self, inode: INode) -> FsResult<Metadata> {
        let is_root = inode.as_u64() == self.root_cluster as u64;
        Ok(Metadata {
            file_type: if is_root { FileType::Directory } else { FileType::Regular },
            size: if is_root { 0 } else { self.bytes_per_cluster as u64 },
            permissions: Permissions {
                owner_read: true,
                owner_write: true,
                owner_execute: true,
                group_read: true,
                group_write: true,
                group_execute: true,
                other_read: true,
                other_write: true,
                other_execute: true,
            },
            created: 0,
            modified: 0,
            accessed: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            block_size: self.bytes_per_cluster,
            blocks: if is_root { 0 } else { 1 },
        })
    }

    fn write_metadata(&self, _inode: INode, _metadata: &Metadata) -> FsResult<()> {
        Err(FsError::ReadOnly)
    }

    fn read(&self, inode: INode, offset: u64, buf: &mut [u8]) -> FsResult<usize> {
        // inode is the file's start cluster. The trait has no parent
        // to recover the NoFatChain flag from, so this walks the FAT
        // chain (files this kernel writes always use FAT chains;
        // contiguous files read correctly through `read_file`, not
        // here — documented in the module docs).
        if inode.as_u64() > 4294967295 {
            return Err(FsError::InvalidArgument);
        }
        let cluster = inode.as_u64() as u32;
        if cluster < 2 {
            return Err(FsError::InvalidArgument);
        }
        let bpc = self.bytes_per_cluster as u64;
        if bpc == 0 {
            return Err(FsError::InvalidFilesystem);
        }
        let mut cur = cluster;
        let mut skip = offset / bpc;
        // Round 30: past cluster_count skips is EOF, not a
        // cyclic-chain walk of up to 2^64 steps.
        if skip > self.cluster_count as u64 {
            return Ok(0);
        }
        while skip > 0 {
            match self.next_cluster(cur) {
                Some(next) => cur = next,
                None => return Ok(0),
            }
            skip -= 1;
        }
        let mut cluster_data = vec![0u8; self.bytes_per_cluster as usize];
        self.read_cluster(cur, &mut cluster_data)?;
        let byte_off = (offset % bpc) as usize;
        let n = buf.len().min(cluster_data.len().saturating_sub(byte_off));
        buf[..n].copy_from_slice(&cluster_data[byte_off..byte_off + n]);
        Ok(n)
    }

    fn write(&self, inode: INode, offset: u64, buf: &[u8]) -> FsResult<usize> {
        // inode is the file's start cluster. Files created by
        // `write_file` with 0 bytes have start cluster 0 and cannot
        // be written this way (use `create`, which allocates a
        // cluster, or `write_file`); non-empty files always have a
        // start cluster. The trait has no parent to recover the
        // NoFatChain flag from, so this walks the FAT chain (files
        // this kernel writes always use FAT chains).
        if inode.as_u64() > 4294967295 {
            return Err(FsError::InvalidArgument);
        }
        let start_cluster = inode.as_u64() as u32;
        // Round 34: in-range, non-system start cluster only.
        // Cluster 999 used to create FAT[999] and allocate;
        // the root/bitmap/upcase clusters were writable.
        if !self.valid_cluster(start_cluster) || self.is_system_cluster(start_cluster) {
            return Err(FsError::InvalidArgument);
        }
        let bpc = self.bytes_per_cluster as u64;
        if bpc == 0 {
            return Err(FsError::InvalidFilesystem);
        }
        // Round 34: checked end + cluster span, refused
        // before mutating. A huge offset on a cyclic chain
        // walked up to 2^64/bpc steps (hang); an offset
        // past the volume allocated every free cluster
        // before failing; offset+written could overflow.
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(FsError::NoSpace)?;
        let needed = end
            .div_ceil(bpc)
            .max((offset / bpc).saturating_add(1));
        if needed > self.cluster_count as u64 {
            return Err(FsError::NoSpace);
        }
        // Count the existing chain (bounded: a cycle is
        // corruption, refused before writing round it)
        // and check extension space upfront.
        let mut existing = 0u64;
        let mut cur = start_cluster;
        loop {
            existing += 1;
            if existing > self.cluster_count as u64 {
                return Err(FsError::InvalidFilesystem);
            }
            match self.next_cluster(cur) {
                Some(next) => cur = next,
                None => break,
            }
        }
        if needed > existing {
            let extra = (needed - existing) as usize;
            if self.count_allocatable(extra) < extra {
                return Err(FsError::NoSpace);
            }
        }
        // Walk to the cluster holding `offset`, extending
        // the chain. Steps are bounded by the span check
        // above (needed <= cluster_count).
        let mut cluster = start_cluster;
        let mut remaining = offset / bpc;
        while remaining > 0 {
            match self.next_cluster(cluster) {
                Some(next) => cluster = next,
                None => {
                    let new = self.alloc_cluster()?;
                    if let Err(e) = self.set_fat_entry(cluster, new) {
                        let _ = self.free_chain(new);
                        return Err(e);
                    }
                    cluster = new;
                }
            }
            remaining -= 1;
        }
        // Write, extending the chain as the buffer crosses clusters.
        let mut written = 0usize;
        let mut byte_off = (offset % bpc) as usize;
        while written < buf.len() {
            if byte_off == bpc as usize {
                match self.next_cluster(cluster) {
                    Some(next) => cluster = next,
                    None => {
                        let new = self.alloc_cluster()?;
                        if let Err(e) = self.set_fat_entry(cluster, new) {
                            let _ = self.free_chain(new);
                            return Err(e);
                        }
                        cluster = new;
                    }
                }
                byte_off = 0;
            }
            // Read-modify-write so a partial-cluster write keeps the rest.
            let mut cluster_data = vec![0u8; self.bytes_per_cluster as usize];
            self.read_cluster(cluster, &mut cluster_data)?;
            let n = (buf.len() - written).min(cluster_data.len().saturating_sub(byte_off));
            if n == 0 {
                return Err(FsError::IoError);
            }
            cluster_data[byte_off..byte_off + n].copy_from_slice(&buf[written..written + n]);
            self.write_cluster(cluster, &cluster_data)?;
            written = written.saturating_add(n);
            byte_off = byte_off.saturating_add(n);
        }
        // Update the size in the owning root directory entry, if
        // found. (Root-level files only: the trait has no parent to
        // scan for nested files.) The set checksum is recomputed
        // with the new sizes, so external readers still accept it.
        let new_size = end;
        if let Ok(entries) = self.scan_dir(self.root_cluster) {
            for entry in entries {
                if entry.first_cluster == start_cluster && !entry.is_dir {
                    if entry.data_len < new_size {
                        let _ = self.update_set_sizes(
                            self.root_cluster,
                            entry.set_byte_offset,
                            entry.set_entries,
                            new_size,
                            new_size,
                        );
                    }
                    break;
                }
            }
        }
        let _ = self.device.flush();
        Ok(written)
    }

    fn lookup(&self, parent: INode, name: &str) -> FsResult<INode> {
        if name.len() > 1024 {
            return Err(FsError::InvalidArgument);
        }
        if parent.as_u64() > 4294967295 {
            return Err(FsError::InvalidArgument);
        }
        let parent_cluster = parent.as_u64() as u32;
        let units = string_to_units(name);
        let entry = self.find_in_dir(parent_cluster, &units)?.ok_or(FsError::NotFound)?;
        Ok(INode::new(entry.first_cluster as u64))
    }

    fn create(&self, parent: INode, name: &str, file_type: FileType) -> FsResult<INode> {
        if parent.as_u64() > 4294967295 {
            return Err(FsError::InvalidArgument);
        }
        let parent_cluster = parent.as_u64() as u32;
        // Round 34: parent must be a real directory
        // cluster (root allowed, bitmap/upcase not);
        // cluster 0/999 clobbered FAT[0]/FAT[999].
        if !self.valid_cluster(parent_cluster)
            || parent_cluster == self.bitmap_first
            || parent_cluster == self.upcase_first
        {
            return Err(FsError::InvalidArgument);
        }
        let units = Self::validate_name(name)?;
        if self.find_in_dir(parent_cluster, &units)?.is_some() {
            return Err(FsError::AlreadyExists);
        }
        if file_type == FileType::Directory {
            let start = self.create_dir_in(parent_cluster, &units)?;
            return Ok(INode::new(start as u64));
        }
        // Allocate one cluster up front so trait write() always has a
        // valid start cluster (a 0-byte file with a cluster is valid exFAT).
        let start = self.alloc_cluster()?;
        let zero = vec![0u8; self.bytes_per_cluster as usize];
        // Round 34: roll back on failure (create_dir_in
        // already did; this leaked the cluster).
        if let Err(e) = self.write_cluster(start, &zero).and_then(|()| {
            self.create_entry_in(parent_cluster, &units, false, start, 0, 0, false)
                .map(|_| ())
        }) {
            let _ = self.free_chain(start);
            return Err(e);
        }
        let _ = self.device.flush();
        Ok(INode::new(start as u64))
    }

    fn remove(&self, parent: INode, name: &str) -> FsResult<()> {
        if parent.as_u64() > 4294967295 {
            return Err(FsError::InvalidArgument);
        }
        let parent_cluster = parent.as_u64() as u32;
        if !self.valid_cluster(parent_cluster)
            || parent_cluster == self.bitmap_first
            || parent_cluster == self.upcase_first
            || name.len() > 4096
        {
            return Err(FsError::InvalidArgument);
        }
        let units = string_to_units(name);
        let entry = self.find_in_dir(parent_cluster, &units)?.ok_or(FsError::NotFound)?;
        if entry.is_dir {
            return Err(FsError::IsDirectory);
        }
        self.check_freeable(&entry)?;
        self.mark_set_deleted(parent_cluster, entry.set_byte_offset, entry.set_entries)?;
        self.free_entry_chain_unshared(parent_cluster, &entry)?;
        let _ = self.device.flush();
        Ok(())
    }

    fn read_dir(&self, inode: INode) -> FsResult<Vec<(String, INode)>> {
        if inode.as_u64() > 4294967295 {
            return Err(FsError::InvalidArgument);
        }
        let cluster = inode.as_u64() as u32;
        Ok(self.scan_dir(cluster)?
            .into_iter()
            .map(|e| (e.name, INode::new(e.first_cluster as u64)))
            .collect())
    }
}

/// Initialize exFAT filesystem driver
pub fn init() {
    println!("[exfat] exFAT filesystem driver initialized");
}

/// Paged/streaming reader for one exFAT file (Stage 76).
pub struct ExFatPagedFile {
    fs: Arc<ExFatFs>,
    start_cluster: u32,
    size: u64,
    no_fat_chain: bool,
    pos: u64,
    cur_cluster: u32,
    cur_index: u32,
    window: Vec<u8>,
    window_index: Option<u32>,
}

impl ExFatPagedFile {
    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn seek(&mut self, offset: u64) {
        self.pos = offset.min(self.size);
    }

    fn ensure_window(&mut self, index: u32) -> FsResult<bool> {
        if index > self.fs.cluster_count {
            return Ok(false);
        }
        if self.window_index == Some(index) {
            return Ok(true);
        }
        if self.no_fat_chain {
            let cluster = self.start_cluster.checked_add(index).ok_or(FsError::IoError)?;
            if cluster < 2 || cluster > self.fs.cluster_count.saturating_add(1) {
                return Ok(false);
            }
            self.cur_cluster = cluster;
            self.cur_index = index;
        } else {
            if index < self.cur_index || self.window_index.is_none() && self.cur_index != 0 {
                self.cur_cluster = self.start_cluster;
                self.cur_index = 0;
            }
            while self.cur_index < index {
                match self.fs.next_cluster(self.cur_cluster) {
                    Some(next) => {
                        self.cur_cluster = next;
                        self.cur_index = self.cur_index.saturating_add(1);
                    }
                    None => return Ok(false),
                }
            }
        }
        if self.cur_cluster < 2 || self.cur_cluster > self.fs.cluster_count.saturating_add(1) {
            return Ok(false);
        }
        self.fs.read_cluster(self.cur_cluster, &mut self.window)?;
        self.window_index = Some(index);
        Ok(true)
    }

    pub fn read(&mut self, buf: &mut [u8]) -> FsResult<usize> {
        let bpc = self.window.len() as u64;
        if bpc == 0 || buf.is_empty() || self.pos >= self.size {
            return Ok(0);
        }
        let mut out = 0usize;
        while out < buf.len() && self.pos < self.size {
            if self.pos / bpc > 4294967295 {
                return Err(FsError::IoError);
            }
            let index = (self.pos / bpc) as u32;
            if !self.ensure_window(index)? {
                break;
            }
            let off = (self.pos % bpc) as usize;
            let avail = self.window.len().saturating_sub(off)
                .min(buf.len().saturating_sub(out))
                .min(self.size.saturating_sub(self.pos).min(usize::MAX as u64) as usize);
            if off + avail > self.window.len() {
                return Err(FsError::IoError);
            }
            buf[out..out + avail].copy_from_slice(&self.window[off..off + avail]);
            self.pos += avail as u64;
            out += avail;
        }
        Ok(out)
    }

    pub fn read_exact(&mut self, buf: &mut [u8]) -> FsResult<()> {
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = self.read(&mut buf[filled..])?;
            if n == 0 {
                return Err(FsError::IoError);
            }
            filled += n;
        }
        Ok(())
    }
}

/// Streaming file writer (Stage 76): see
/// `ExFatFs::create_stream_writer`.
pub struct ExFatStreamWriter {
    fs: Arc<ExFatFs>,
    parent_cluster: u32,
    units: Vec<u16>,
    size: u64,
    chain: Vec<u32>,
    buf: Vec<u8>,
    buf_len: usize,
    cluster_index: usize,
    written: u64,
    finished: bool,
}

impl ExFatStreamWriter {
    pub fn write_chunk(&mut self, mut data: &[u8]) -> FsResult<()> {
        // Round 34: checked against the remaining size
        // (written + len could overflow for absurd size).
        if self.written > self.size
            || data.len() as u64 > self.size - self.written
        {
            return Err(FsError::InvalidArgument);
        }
        self.written = self.written.saturating_add(data.len() as u64);
        while !data.is_empty() {
            let n = self.buf.len().saturating_sub(self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + n].copy_from_slice(&data[..n]);
            self.buf_len += n;
            data = &data[n..];
            if self.buf_len == self.buf.len() {
                let cluster = *self.chain.get(self.cluster_index).ok_or(FsError::IoError)?;
                self.fs.write_cluster(cluster, &self.buf)?;
                self.cluster_index = self.cluster_index.saturating_add(1);
                self.buf_len = 0;
                self.buf.fill(0);
            }
        }
        Ok(())
    }

    pub fn finish(mut self) -> FsResult<()> {
        if self.written != self.size {
            self.abort_inner();
            return Err(FsError::InvalidArgument);
        }
        if self.buf_len > 0 {
            let cluster = *self.chain.get(self.cluster_index).ok_or(FsError::IoError)?;
            self.fs.write_cluster(cluster, &self.buf)?;
            self.cluster_index = self.cluster_index.saturating_add(1);
            self.buf_len = 0;
        }
        let _ = self.fs.device.flush();
        let start_cluster = self.chain.first().copied().unwrap_or(0);
        let result = (|| -> FsResult<()> {
            match self.fs.find_in_dir(self.parent_cluster, &self.units)? {
                Some(old) => {
                    if old.is_dir {
                        return Err(FsError::IsDirectory);
                    }
                    let old_start = old.first_cluster;
                    let set = self.fs.build_entry_set(
                        &self.units,
                        false,
                        start_cluster,
                        self.size,
                        self.size,
                        false,
                    )?;
                    if set.len() != old.set_entries.saturating_mul(32) {
                        return Err(FsError::InvalidArgument);
                    }
                    self.fs.check_freeable(&old)?;
                    self.fs.patch_dir_stream(self.parent_cluster, old.set_byte_offset, &set)?;
                    let _ = self.fs.device.flush();
                    if old_start != 0 && old_start != start_cluster {
                        self.fs.free_entry_chain_unshared(self.parent_cluster, &old)?;
                    }
                }
                None => {
                    self.fs.create_entry_in(
                        self.parent_cluster,
                        &self.units,
                        false,
                        start_cluster,
                        self.size,
                        self.size,
                        false,
                    )?;
                }
            }
            Ok(())
        })();
        let _ = self.fs.device.flush();
        if result.is_ok() {
            self.finished = true;
        } else {
            self.abort_inner();
        }
        result
    }

    fn abort_inner(&mut self) {
        if self.finished || self.chain.is_empty() {
            return;
        }
        if let Some(&first) = self.chain.first() {
            let _ = self.fs.free_chain(first);
        }
        self.chain.clear();
    }

    pub fn abort(mut self) {
        self.abort_inner();
    }
}

impl Drop for ExFatStreamWriter {
    fn drop(&mut self) {
        self.abort_inner();
    }
}
