// LENAOS-LINK: ba42267a-6422-59ae-9782-b078c9deffd7 component=initrd area=initrd
//! Initial RAM Disk (initrd)
//!
//! Simple RAM-based filesystem for early boot.
//!
//! Batch 3 hardening (20 Dec 2026, from the Rattle translation
//! findings): reading past EOF panicked on the slice index,
//! there were no type checks (create under a regular file
//! succeeded, directories could be read/written as files), and
//! no existence checks (creating over a name silently orphaned
//! the old inode, create with a nonexistent parent returned Ok
//! for an inode linked nowhere, removing a non-empty directory
//! orphaned its children). All operations now check type and
//! existence, names are validated, and failed creates leave
//! nothing behind.

use alloc::vec::Vec;
use alloc::string::{String, ToString};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::format;
use spin::Mutex;

use super::{FileSystem, INode, Metadata, FileType, FsResult, FsError};
use crate::println;

/// Largest file the RAM filesystem will hold. Writes past this
/// are InvalidArgument rather than a gigantic resize attempt.
const MAX_FILE_SIZE: u64 = 64 * 1024 * 1024;

/// Inode data
struct InodeData {
    /// Metadata
    metadata: Metadata,
    /// File data (for regular files)
    data: Vec<u8>,
    /// Directory entries (for directories)
    entries: BTreeMap<String, INode>,
}

impl InodeData {
    fn is_dir(&self) -> bool {
        self.metadata.file_type == FileType::Directory
    }
    fn is_file(&self) -> bool {
        self.metadata.file_type == FileType::Regular
    }
}

/// Initial RAM Disk filesystem
pub struct InitRamFs {
    /// Filesystem name
    name: String,
    /// Inode table
    inodes: Mutex<BTreeMap<u64, InodeData>>,
    /// Next inode number
    next_inode: Mutex<u64>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/')
}

impl InitRamFs {
    /// Create a new empty initrd
    pub fn new(name: &str) -> Self {
        let fs = Self {
            name: name.to_string(),
            inodes: Mutex::new(BTreeMap::new()),
            next_inode: Mutex::new(1),
        };

        // Create root directory (inode 0)
        let root = InodeData {
            metadata: Metadata::directory(),
            data: Vec::new(),
            entries: BTreeMap::new(),
        };

        fs.inodes.lock().insert(0, root);

        fs
    }

    /// Allocate a new inode number (never wraps onto a live one)
    fn alloc_inode(&self) -> FsResult<INode> {
        let mut next = self.next_inode.lock();
        let num = *next;
        *next = num.checked_add(1).ok_or(FsError::OutOfMemory)?;
        Ok(INode::new(num))
    }

    /// Resolve parent-path components to a directory inode,
    /// checking every step exists and is a directory.
    fn resolve_parent(&self, parts: &[&str]) -> FsResult<INode> {
        let inodes = self.inodes.lock();
        let mut current = INode::new(0);
        for part in parts {
            if *part == "." {
                continue;
            }
            if !valid_name(part) {
                return Err(FsError::InvalidArgument);
            }
            let data = inodes.get(&current.as_u64()).ok_or(FsError::NotFound)?;
            if !data.is_dir() {
                return Err(FsError::NotDirectory);
            }
            current = *data.entries.get(*part).ok_or(FsError::NotFound)?;
        }
        let data = inodes.get(&current.as_u64()).ok_or(FsError::NotFound)?;
        if !data.is_dir() {
            return Err(FsError::NotDirectory);
        }
        Ok(current)
    }

    /// Shared create path: validates parent and name and that
    /// the name is free *before* allocating, so a failed create
    /// orphans nothing and an existing entry is never replaced.
    fn create_at(&self, parent: INode, name: &str, metadata: Metadata, data: Vec<u8>) -> FsResult<INode> {
        if !valid_name(name) {
            return Err(FsError::InvalidArgument);
        }
        {
            let inodes = self.inodes.lock();
            let parent_data = inodes.get(&parent.as_u64()).ok_or(FsError::NotFound)?;
            if !parent_data.is_dir() {
                return Err(FsError::NotDirectory);
            }
            if parent_data.entries.contains_key(name) {
                return Err(FsError::AlreadyExists);
            }
        }
        let inode = self.alloc_inode()?;
        let mut inodes = self.inodes.lock();
        // Re-check under the write lock: the parent could have
        // been removed or the name taken since the check above.
        match inodes.get(&parent.as_u64()) {
            None => return Err(FsError::NotFound),
            Some(p) if !p.is_dir() => return Err(FsError::NotDirectory),
            Some(p) if p.entries.contains_key(name) => return Err(FsError::AlreadyExists),
            _ => {}
        }
        inodes.insert(inode.as_u64(), InodeData {
            metadata,
            data,
            entries: BTreeMap::new(),
        });
        if let Some(parent_data) = inodes.get_mut(&parent.as_u64()) {
            parent_data.entries.insert(name.to_string(), inode);
        }
        Ok(inode)
    }

    fn create_path(&self, path: &str, metadata: Metadata, data: Vec<u8>) -> FsResult<()> {
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let (name, parent_parts) = parts.split_last().ok_or(FsError::InvalidArgument)?;
        let parent = self.resolve_parent(parent_parts)?;
        self.create_at(parent, name, metadata, data)?;
        Ok(())
    }

    /// Create a file
    pub fn create_file(&self, path: &str, data: Vec<u8>) -> FsResult<()> {
        if data.len() as u64 > MAX_FILE_SIZE {
            return Err(FsError::InvalidArgument);
        }
        let metadata = Metadata::file(data.len() as u64);
        self.create_path(path, metadata, data)
    }

    /// Create a directory
    pub fn create_dir(&self, path: &str) -> FsResult<()> {
        self.create_path(path, Metadata::directory(), Vec::new())
    }

    /// Read file contents
    pub fn read_file(&self, path: &str) -> FsResult<Vec<u8>> {
        let inode = self.lookup_path(path)?;

        let inodes = self.inodes.lock();
        let data = inodes.get(&inode.as_u64())
            .ok_or(FsError::NotFound)?;
        if data.is_dir() {
            return Err(FsError::IsDirectory);
        }
        if !data.is_file() {
            return Err(FsError::InvalidArgument);
        }

        Ok(data.data.clone())
    }

    /// Lookup path
    fn lookup_path(&self, path: &str) -> FsResult<INode> {
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

        let inodes = self.inodes.lock();
        let mut current = INode::new(0); // Start at root

        for part in &parts {
            if *part == "." {
                continue;
            }
            if !valid_name(part) {
                return Err(FsError::InvalidArgument);
            }
            let inode_data = inodes.get(&current.as_u64())
                .ok_or(FsError::NotFound)?;
            if !inode_data.is_dir() {
                return Err(FsError::NotDirectory);
            }
            current = *inode_data.entries.get(*part)
                .ok_or(FsError::NotFound)?;
        }

        Ok(current)
    }
}

impl FileSystem for InitRamFs {
    fn name(&self) -> &str {
        &self.name
    }

    fn root(&self) -> INode {
        INode::new(0)
    }

    fn read_metadata(&self, inode: INode) -> FsResult<Metadata> {
        let inodes = self.inodes.lock();
        let data = inodes.get(&inode.as_u64())
            .ok_or(FsError::NotFound)?;
        Ok(data.metadata.clone())
    }

    fn write_metadata(&self, inode: INode, metadata: &Metadata) -> FsResult<()> {
        let mut inodes = self.inodes.lock();
        let data = inodes.get_mut(&inode.as_u64())
            .ok_or(FsError::NotFound)?;
        // Structural fields (type, size, nlink, blocks) belong
        // to the filesystem and cannot be desynced from the
        // data; the rest is the caller's to set.
        let mut merged = metadata.clone();
        merged.file_type = data.metadata.file_type;
        merged.size = data.data.len() as u64;
        merged.nlink = data.metadata.nlink;
        merged.blocks = data.metadata.blocks;
        merged.block_size = data.metadata.block_size;
        data.metadata = merged;
        Ok(())
    }

    fn read(&self, inode: INode, offset: u64, buf: &mut [u8]) -> FsResult<usize> {
        let inodes = self.inodes.lock();
        let data = inodes.get(&inode.as_u64())
            .ok_or(FsError::NotFound)?;
        if data.is_dir() {
            return Err(FsError::IsDirectory);
        }
        if !data.is_file() {
            return Err(FsError::InvalidArgument);
        }

        // Past EOF is a short (zero) read, never a panic.
        if offset >= data.data.len() as u64 {
            return Ok(0);
        }
        let offset = offset as usize;
        let len = buf.len().min(data.data.len() - offset);

        buf[..len].copy_from_slice(&data.data[offset..offset + len]);
        Ok(len)
    }

    fn write(&self, inode: INode, offset: u64, buf: &[u8]) -> FsResult<usize> {
        let end = offset
            .checked_add(buf.len() as u64)
            .filter(|&e| e <= MAX_FILE_SIZE)
            .ok_or(FsError::InvalidArgument)?;

        let mut inodes = self.inodes.lock();
        let data = inodes.get_mut(&inode.as_u64())
            .ok_or(FsError::NotFound)?;
        if data.is_dir() {
            return Err(FsError::IsDirectory);
        }
        if !data.is_file() {
            return Err(FsError::InvalidArgument);
        }

        let offset = offset as usize;
        let end = end as usize;

        if end > data.data.len() {
            data.data.resize(end, 0);
        }

        data.data[offset..end].copy_from_slice(buf);
        data.metadata.size = data.data.len() as u64;
        data.metadata.blocks = (data.data.len() as u64).div_ceil(4096);

        Ok(buf.len())
    }

    fn lookup(&self, parent: INode, name: &str) -> FsResult<INode> {
        if name == "." {
            // Still require the parent to exist and be a dir.
            let inodes = self.inodes.lock();
            let parent_data = inodes.get(&parent.as_u64())
                .ok_or(FsError::NotFound)?;
            if !parent_data.is_dir() {
                return Err(FsError::NotDirectory);
            }
            return Ok(parent);
        }
        if !valid_name(name) {
            return Err(FsError::InvalidArgument);
        }
        let inodes = self.inodes.lock();
        let parent_data = inodes.get(&parent.as_u64())
            .ok_or(FsError::NotFound)?;
        if !parent_data.is_dir() {
            return Err(FsError::NotDirectory);
        }

        parent_data.entries.get(name)
            .copied()
            .ok_or(FsError::NotFound)
    }

    fn create(&self, parent: INode, name: &str, file_type: FileType) -> FsResult<INode> {
        let metadata = match file_type {
            FileType::Directory => Metadata::directory(),
            FileType::Regular => Metadata::file(0),
            _ => return Err(FsError::NotImplemented),
        };
        self.create_at(parent, name, metadata, Vec::new())
    }

    fn remove(&self, parent: INode, name: &str) -> FsResult<()> {
        if !valid_name(name) {
            return Err(FsError::InvalidArgument);
        }
        let mut inodes = self.inodes.lock();
        let inode = {
            let parent_data = inodes.get(&parent.as_u64())
                .ok_or(FsError::NotFound)?;
            if !parent_data.is_dir() {
                return Err(FsError::NotDirectory);
            }
            *parent_data.entries.get(name).ok_or(FsError::NotFound)?
        };
        // A non-empty directory keeps its children: removing it
        // would orphan them in the inode table.
        if let Some(child) = inodes.get(&inode.as_u64()) {
            if child.is_dir() && !child.entries.is_empty() {
                return Err(FsError::InvalidArgument);
            }
        }
        if let Some(parent_data) = inodes.get_mut(&parent.as_u64()) {
            parent_data.entries.remove(name);
        }
        inodes.remove(&inode.as_u64());
        Ok(())
    }

    fn read_dir(&self, inode: INode) -> FsResult<Vec<(String, INode)>> {
        let inodes = self.inodes.lock();
        let data = inodes.get(&inode.as_u64())
            .ok_or(FsError::NotFound)?;
        if !data.is_dir() {
            return Err(FsError::NotDirectory);
        }

        let entries: Vec<(String, INode)> = data.entries
            .iter()
            .map(|(name, inode)| (name.clone(), *inode))
            .collect();

        Ok(entries)
    }
}

/// Create a basic initrd with essential directories
pub fn create_basic_initrd() -> Arc<InitRamFs> {
    let initrd = Arc::new(InitRamFs::new("initrd"));

    // Create essential directories
    let _ = initrd.create_dir("/bin");
    let _ = initrd.create_dir("/etc");
    let _ = initrd.create_dir("/tmp");
    let _ = initrd.create_dir("/dev");
    let _ = initrd.create_dir("/proc");
    let _ = initrd.create_dir("/var");
    let _ = initrd.create_dir("/home");

    // Create a welcome file
    let welcome = b"Welcome to LenaOS 1.01-beta\n";
    let _ = initrd.create_file("/etc/welcome", welcome.to_vec());

    initrd
}

/// Print initrd contents
pub fn print_initrd(initrd: &InitRamFs) {
    fn print_dir(initrd: &InitRamFs, inode: INode, prefix: &str) {
        if let Ok(entries) = initrd.read_dir(inode) {
            for (name, child_inode) in entries {
                if let Ok(metadata) = initrd.read_metadata(child_inode) {
                    let type_char = match metadata.file_type {
                        FileType::Directory => 'd',
                        FileType::Regular => '-',
                        _ => '?',
                    };

                    println!("{}{}{} {} bytes", prefix, type_char, name, metadata.size);

                    if metadata.file_type == FileType::Directory {
                        print_dir(initrd, child_inode, &format!("{}  ", prefix));
                    }
                }
            }
        }
    }

    println!("Initial RAM Disk contents:");
    print_dir(initrd, INode::new(0), "");
}
