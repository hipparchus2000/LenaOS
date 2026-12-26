// LENAOS-LINK: c6c6b018-0df1-59c9-bd05-ab61d493e2fd component=fs-vfs area=fs-vfs
//! Virtual File System (VFS)
//!
//! Provides a unified interface for different filesystem implementations.

use alloc::sync::Arc;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use spin::Mutex;
use lazy_static::lazy_static;
use crate::println;

/// File permissions
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permissions {
    pub owner_read: bool,
    pub owner_write: bool,
    pub owner_execute: bool,
    pub group_read: bool,
    pub group_write: bool,
    pub group_execute: bool,
    pub other_read: bool,
    pub other_write: bool,
    pub other_execute: bool,
}

impl Permissions {
    /// Default permissions (rw-r--r--)
    pub const fn default() -> Self {
        Self {
            owner_read: true,
            owner_write: true,
            owner_execute: false,
            group_read: true,
            group_write: false,
            group_execute: false,
            other_read: true,
            other_write: false,
            other_execute: false,
        }
    }

    /// Convert to mode bits
    pub fn to_mode(&self) -> u16 {
        let mut mode = 0;
        if self.owner_read { mode |= 0o400; }
        if self.owner_write { mode |= 0o200; }
        if self.owner_execute { mode |= 0o100; }
        if self.group_read { mode |= 0o040; }
        if self.group_write { mode |= 0o020; }
        if self.group_execute { mode |= 0o010; }
        if self.other_read { mode |= 0o004; }
        if self.other_write { mode |= 0o002; }
        if self.other_execute { mode |= 0o001; }
        mode
    }
}

/// File type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    /// Regular file
    Regular,
    /// Directory
    Directory,
    /// Character device
    CharDevice,
    /// Block device
    BlockDevice,
    /// FIFO/Named pipe
    Fifo,
    /// Symbolic link
    Symlink,
    /// Socket
    Socket,
    /// Unknown
    Unknown,
}

/// File metadata
#[derive(Debug, Clone)]
pub struct Metadata {
    /// File type
    pub file_type: FileType,
    /// File size in bytes
    pub size: u64,
    /// Permissions
    pub permissions: Permissions,
    /// Creation time (timestamp)
    pub created: u64,
    /// Modification time (timestamp)
    pub modified: u64,
    /// Access time (timestamp)
    pub accessed: u64,
    /// Owner user ID
    pub uid: u32,
    /// Owner group ID
    pub gid: u32,
    /// Number of hard links
    pub nlink: u32,
    /// Block size
    pub block_size: u32,
    /// Number of blocks
    pub blocks: u64,
}

impl Metadata {
    /// Create metadata for a directory
    pub fn directory() -> Self {
        Self {
            file_type: FileType::Directory,
            size: 0,
            permissions: Permissions::default(),
            created: 0,
            modified: 0,
            accessed: 0,
            uid: 0,
            gid: 0,
            nlink: 2,
            block_size: 4096,
            blocks: 0,
        }
    }

    /// Create metadata for a regular file
    pub fn file(size: u64) -> Self {
        Self {
            file_type: FileType::Regular,
            size,
            permissions: Permissions::default(),
            created: 0,
            modified: 0,
            accessed: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            block_size: 4096,
            blocks: size.saturating_add(4095) / 4096,
        }
    }
}

/// Directory entry
#[derive(Debug, Clone)]
pub struct DirEntry {
    /// Entry name
    pub name: String,
    /// Entry metadata
    pub metadata: Metadata,
    /// Inode number
    pub inode: u64,
}

/// File system error
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsError {
    /// Success
    Success = 0,
    /// Permission denied
    PermissionDenied = 1,
    /// File not found
    NotFound = 2,
    /// File already exists
    AlreadyExists = 3,
    /// Not a directory
    NotDirectory = 4,
    /// Is a directory
    IsDirectory = 5,
    /// Invalid argument
    InvalidArgument = 6,
    /// Too many open files
    TooManyOpenFiles = 7,
    /// Out of memory
    OutOfMemory = 8,
    /// IO error
    IoError = 9,
    /// Not implemented
    NotImplemented = 10,
    /// Invalid filesystem
    InvalidFilesystem = 11,
    /// Read only
    ReadOnly = 12,
    /// No space left on device
    NoSpace = 13,
    /// Unknown error
    Unknown = 255,
}

impl FsError {
    /// Check if error is success
    pub fn is_ok(self) -> bool {
        matches!(self, FsError::Success)
    }

    /// Check if error is an error
    pub fn is_err(self) -> bool {
        !self.is_ok()
    }
}

/// Result type for filesystem operations
pub type FsResult<T> = Result<T, FsError>;

/// File trait - represents an open file
pub trait File: Send + Sync {
    /// Read bytes from file
    fn read(&self, buf: &mut [u8]) -> FsResult<usize>;
    /// Write bytes to file
    fn write(&self, buf: &[u8]) -> FsResult<usize>;
    /// Seek to position
    fn seek(&self, pos: SeekFrom) -> FsResult<u64>;
    /// Get file metadata
    fn metadata(&self) -> FsResult<Metadata>;
    /// Set file metadata
    fn set_metadata(&self, metadata: &Metadata) -> FsResult<()>;
    /// Sync file to disk
    fn sync(&self) -> FsResult<()>;
}

/// Directory trait
pub trait Directory: Send + Sync {
    /// Read directory entries
    fn read_dir(&self) -> FsResult<Vec<DirEntry>>;
    /// Lookup entry by name
    fn lookup(&self, name: &str) -> FsResult<INode>;
    /// Create file
    fn create_file(&self, name: &str, permissions: Permissions) -> FsResult<INode>;
    /// Create directory
    fn create_dir(&self, name: &str, permissions: Permissions) -> FsResult<INode>;
    /// Remove entry
    fn remove(&self, name: &str) -> FsResult<()>;
}

/// Seek position
#[derive(Debug, Clone, Copy)]
pub enum SeekFrom {
    /// Start of file
    Start(u64),
    /// Current position
    Current(i64),
    /// End of file
    End(i64),
}

/// Inode number
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct INode(u64);

impl INode {
    /// Create new inode
    pub const fn new(num: u64) -> Self {
        Self(num)
    }

    /// Get inode number
    pub fn as_u64(self) -> u64 {
        self.0
    }
}

/// Filesystem trait
pub trait FileSystem: Send + Sync {
    /// Get filesystem name
    fn name(&self) -> &str;
    /// Get root inode
    fn root(&self) -> INode;
    /// Read inode metadata
    fn read_metadata(&self, inode: INode) -> FsResult<Metadata>;
    /// Write inode metadata
    fn write_metadata(&self, inode: INode, metadata: &Metadata) -> FsResult<()>;
    /// Read from file
    fn read(&self, inode: INode, offset: u64, buf: &mut [u8]) -> FsResult<usize>;
    /// Write to file
    fn write(&self, inode: INode, offset: u64, buf: &[u8]) -> FsResult<usize>;
    /// Lookup directory entry
    fn lookup(&self, parent: INode, name: &str) -> FsResult<INode>;
    /// Create directory entry
    fn create(&self, parent: INode, name: &str, file_type: FileType) -> FsResult<INode>;
    /// Remove directory entry
    fn remove(&self, parent: INode, name: &str) -> FsResult<()>;
    /// Read directory
    fn read_dir(&self, inode: INode) -> FsResult<Vec<(String, INode)>>;
}

/// Mount point
pub struct MountPoint {
    /// Mount path
    pub path: String,
    /// Filesystem
    pub fs: Arc<dyn FileSystem>,
}

lazy_static! {
    /// Global filesystem table
    static ref MOUNTS: Mutex<Vec<MountPoint>> = Mutex::new(Vec::new());
    /// Open-file table: slot i is fd i + 3 (0/1/2 reserved).
    /// Bounded, so fds cannot wrap or alias a live file.
    static ref OPEN_FILES: Mutex<Vec<Option<OpenFile>>> = Mutex::new(Vec::new());
}

/// Maximum simultaneously open files (fds 3..3 + this).
pub const MAX_OPEN_FILES: usize = 1024;

/// One open file: the filesystem and inode it resolved to,
/// its byte offset and the flags it was opened with.
pub struct OpenFile {
    fs: Arc<dyn FileSystem>,
    inode: INode,
    offset: u64,
    flags: OpenFlags,
}

/// File type
pub mod ext2;
pub mod initrd;
pub mod ext4;
pub mod exfat;
pub mod fat32;
pub mod boot_disk;

/// Initialize VFS
pub fn init() {
    println!("[vfs] Initializing virtual file system...");

    // Initialize filesystem drivers
    ext2::init();
    ext4::init();
    fat32::init();
    exfat::init();

    println!("[vfs] VFS initialized");
}

/// Normalise a mount path: absolute, no trailing slash
/// (root stays "/"), "." components dropped, ".." and
/// relative paths refused. "/data/" and "/data" are the
/// same mount point.
fn normalize_mount_path(path: &str) -> FsResult<String> {
    if path.len() > 4096 || !path.starts_with('/') {
        return Err(FsError::InvalidArgument);
    }
    let mut out = String::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            return Err(FsError::InvalidArgument);
        }
        out.push('/');
        out.push_str(comp);
    }
    if out.is_empty() {
        out.push('/');
    }
    Ok(out)
}

/// Mount a filesystem
pub fn mount(path: &str, fs: Arc<dyn FileSystem>) -> FsResult<()> {
    let path = normalize_mount_path(path)?;
    let mut mounts = MOUNTS.lock();

    // Check if path is already mounted
    for mount in mounts.iter() {
        if mount.path == path {
            return Err(FsError::AlreadyExists);
        }
    }

    let fs_name = fs.name().to_string();
    mounts.push(MountPoint {
        path: path.clone(),
        fs,
    });

    println!("[vfs] Mounted {} at {}", fs_name, path);
    Ok(())
}

/// Unmount a filesystem. Refused while files from it are
/// open (the open-file table holds the filesystem, so an
/// unmount must not strand live fds).
pub fn unmount(path: &str) -> FsResult<()> {
    let path = normalize_mount_path(path)?;
    let mut mounts = MOUNTS.lock();

    let pos = mounts.iter()
        .position(|m| m.path == path)
        .ok_or(FsError::NotFound)?;

    {
        let open_files = OPEN_FILES.lock();
        for slot in open_files.iter() {
            if let Some(open) = slot {
                if Arc::ptr_eq(&open.fs, &mounts[pos].fs) {
                    return Err(FsError::InvalidArgument);
                }
            }
        }
    }

    mounts.remove(pos);
    println!("[vfs] Unmounted {}", path);
    Ok(())
}

/// Open a file. The path must be absolute; the longest
/// mount prefix matching on a path boundary wins ("/data"
/// owns "/data/x" but not "/database"), then each
/// component is resolved through the filesystem's lookup,
/// so a nonexistent path is NotFound, never a fake handle.
/// With `create`, a missing final component (only) is
/// created as a regular file. `truncate` is refused
/// NotImplemented for an existing file: the FileSystem
/// trait has no truncate, and faking it would lose data
/// silently. The fd comes from the bounded open-file
/// table: lowest free slot, never reused while open,
/// TooManyOpenFiles at MAX_OPEN_FILES.
pub fn open(path: &str, flags: OpenFlags) -> FsResult<FileHandle> {
    if path.len() > 4096 || !path.starts_with('/') {
        return Err(FsError::NotFound);
    }
    if !flags.read && !flags.write {
        return Err(FsError::InvalidArgument);
    }
    if flags.append && !flags.write {
        return Err(FsError::InvalidArgument);
    }

    // Longest boundary-matching mount wins, regardless of
    // mount order ("/" mounted early must not shadow
    // "/data"). Clone the Arc and resolve without holding
    // the mount lock across driver calls.
    let (mount_path, fs) = {
        let mounts = MOUNTS.lock();
        let mut best: Option<&MountPoint> = None;
        for mount in mounts.iter() {
            let owns = if mount.path == "/" {
                true
            } else if path == mount.path {
                true
            } else if let Some(rest) = path.strip_prefix(&mount.path) {
                rest.starts_with('/')
            } else {
                false
            };
            if owns {
                let longer = match best {
                    None => true,
                    Some(b) => mount.path.len() > b.path.len(),
                };
                if longer {
                    best = Some(mount);
                }
            }
        }
        match best {
            Some(m) => (m.path.clone(), m.fs.clone()),
            None => return Err(FsError::NotFound),
        }
    };

    let rel = if mount_path == "/" {
        path
    } else {
        &path[mount_path.len()..]
    };
    let mut comps: Vec<&str> = Vec::new();
    for comp in rel.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            return Err(FsError::InvalidArgument);
        }
        if comps.len() >= 128 {
            return Err(FsError::InvalidArgument);
        }
        comps.push(comp);
    }

    // Walk the components. Existence is the lookup chain;
    // intermediate type is not second-guessed from
    // read_metadata because cluster-inode drivers (exFAT,
    // FAT32) report every non-root inode as Regular.
    let mut inode = fs.root();
    let mut created = false;
    for (idx, comp) in comps.iter().enumerate() {
        let last = idx + 1 == comps.len();
        match fs.lookup(inode, comp) {
            Ok(next) => inode = next,
            Err(FsError::NotFound) if last && flags.create => {
                inode = fs.create(inode, comp, FileType::Regular)?;
                created = true;
            }
            Err(e) => return Err(e),
        }
    }

    let metadata = fs.read_metadata(inode)?;
    if metadata.file_type == FileType::Directory && (flags.write || flags.truncate) {
        return Err(FsError::IsDirectory);
    }
    if flags.truncate && !created {
        return Err(FsError::NotImplemented);
    }
    let offset = if flags.append { metadata.size } else { 0 };

    // Insert into the open-file table, rechecking the
    // mount is still the one we resolved against (an
    // unmount racing the walk must not strand the fd).
    let mounts = MOUNTS.lock();
    let still_mounted = mounts.iter()
        .any(|m| m.path == mount_path && Arc::ptr_eq(&m.fs, &fs));
    if !still_mounted {
        return Err(FsError::NotFound);
    }
    let mut open_files = OPEN_FILES.lock();
    let mut slot: Option<usize> = None;
    for (i, entry) in open_files.iter().enumerate() {
        if entry.is_none() {
            slot = Some(i);
            break;
        }
    }
    let idx = match slot {
        Some(i) => i,
        None => {
            if open_files.len() >= MAX_OPEN_FILES {
                return Err(FsError::TooManyOpenFiles);
            }
            open_files.push(None);
            open_files.len() - 1
        }
    };
    open_files[idx] = Some(OpenFile { fs, inode, offset, flags });
    // idx < MAX_OPEN_FILES, so fd is in 3..3+MAX and the
    // cast cannot wrap.
    Ok(FileHandle { fd: (idx + 3) as u32 })
}

/// Look up a live open-file slot by fd.
fn slot_index(fd: u32) -> FsResult<usize> {
    if fd < 3 || fd as usize >= 3 + MAX_OPEN_FILES {
        return Err(FsError::InvalidArgument);
    }
    Ok(fd as usize - 3)
}

/// Close an open file, freeing its fd for reuse. Closing
/// an fd that is not open is InvalidArgument.
pub fn close(fd: u32) -> FsResult<()> {
    let idx = slot_index(fd)?;
    let mut open_files = OPEN_FILES.lock();
    match open_files.get_mut(idx) {
        Some(slot) if slot.is_some() => {
            *slot = None;
            Ok(())
        }
        _ => Err(FsError::InvalidArgument),
    }
}

/// Read from an open file at its offset, advancing the
/// offset by the bytes read. The table lock is held
/// across the driver call so a concurrent close/reopen
/// cannot retarget the offset update; drivers must not
/// call back into the VFS.
pub fn read(fd: u32, buf: &mut [u8]) -> FsResult<usize> {
    let idx = slot_index(fd)?;
    let mut open_files = OPEN_FILES.lock();
    let open = match open_files.get_mut(idx) {
        Some(Some(open)) => open,
        _ => return Err(FsError::InvalidArgument),
    };
    if !open.flags.read {
        return Err(FsError::PermissionDenied);
    }
    let n = open.fs.read(open.inode, open.offset, buf)?;
    if n > buf.len() {
        return Err(FsError::IoError);
    }
    open.offset = open.offset.saturating_add(n as u64);
    Ok(n)
}

/// Write to an open file at its offset (at end-of-file
/// for append opens), advancing the offset.
pub fn write(fd: u32, buf: &[u8]) -> FsResult<usize> {
    let idx = slot_index(fd)?;
    let mut open_files = OPEN_FILES.lock();
    let open = match open_files.get_mut(idx) {
        Some(Some(open)) => open,
        _ => return Err(FsError::InvalidArgument),
    };
    if !open.flags.write {
        return Err(FsError::PermissionDenied);
    }
    if open.flags.append {
        open.offset = open.fs.read_metadata(open.inode)?.size;
    }
    let n = open.fs.write(open.inode, open.offset, buf)?;
    if n > buf.len() {
        return Err(FsError::IoError);
    }
    open.offset = open.offset.saturating_add(n as u64);
    Ok(n)
}

/// Seek an open file; returns the new offset. Seeking
/// before the start is InvalidArgument.
pub fn seek(fd: u32, pos: SeekFrom) -> FsResult<u64> {
    let idx = slot_index(fd)?;
    let mut open_files = OPEN_FILES.lock();
    let open = match open_files.get_mut(idx) {
        Some(Some(open)) => open,
        _ => return Err(FsError::InvalidArgument),
    };
    let base: i128 = match pos {
        SeekFrom::Start(n) => n as i128,
        SeekFrom::Current(n) => open.offset as i128 + n as i128,
        SeekFrom::End(n) => open.fs.read_metadata(open.inode)?.size as i128 + n as i128,
    };
    if base < 0 || base > u64::MAX as i128 {
        return Err(FsError::InvalidArgument);
    }
    open.offset = base as u64;
    Ok(open.offset)
}

/// File handle
#[derive(Debug, Clone, Copy)]
pub struct FileHandle {
    /// File descriptor
    fd: u32,
}

impl FileHandle {
    /// Get file descriptor number
    pub fn fd(&self) -> u32 {
        self.fd
    }
}

/// Open flags
#[derive(Debug, Clone, Copy)]
pub struct OpenFlags {
    /// Read only
    pub read: bool,
    /// Write only
    pub write: bool,
    /// Create if doesn't exist
    pub create: bool,
    /// Truncate if exists
    pub truncate: bool,
    /// Append mode
    pub append: bool,
}

impl OpenFlags {
    /// Read-only mode
    pub const RDONLY: Self = Self {
        read: true,
        write: false,
        create: false,
        truncate: false,
        append: false,
    };

    /// Write-only mode
    pub const WRONLY: Self = Self {
        read: false,
        write: true,
        create: false,
        truncate: false,
        append: false,
    };

    /// Read-write mode
    pub const RDWR: Self = Self {
        read: true,
        write: true,
        create: false,
        truncate: false,
        append: false,
    };
}

/// Print VFS statistics
pub fn print_stats() {
    let mounts = MOUNTS.lock();
    
    println!("VFS Statistics:");
    println!("  Mount points: {}", mounts.len());
    
    for mount in mounts.iter() {
        println!("    {} -> {} ({})", mount.path, mount.fs.name(), mount.fs.root().as_u64());
    }
}
