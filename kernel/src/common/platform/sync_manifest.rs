// LENAOS-LINK: 4b7fe112-f9ca-4813-9779-92a4a03e3234 component=sync-manifest-diff area=backup-sync mirrored=no
//! LenaOS 1.1 file-sync / backup manifest diff engine (pure
//! logic, host-tested in `tests/services11_host_test.rs`).
//!
//! The backup archive already carried a manifest
//! (`category|path|size|sha256` per file) but nothing could
//! compare two of them: every backup was a full archive and
//! "what changed since last time?" had no answer. This module
//! parses/serialises that exact format (old archives stay
//! readable), diffs two manifests (added / changed / deleted /
//! renamed-by-hash / unchanged, with byte totals), and does
//! the three-way merge a real sync needs: base vs local vs
//! remote, producing upload / download / delete / conflict
//! actions instead of last-writer-wins data loss.
//!
//! Identity is (path case-insensitively, size, SHA-256): a
//! file whose mtime moved but whose bytes did not is
//! unchanged, which is the whole point of hashing.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub category: String,
    pub path: String,
    pub size: u64,
    /// Lowercase hex SHA-256.
    pub hash: String,
}

impl Entry {
    fn key(&self) -> String {
        self.path.to_ascii_uppercase()
    }
    fn same_content(&self, other: &Entry) -> bool {
        self.size == other.size && self.hash.eq_ignore_ascii_case(&other.hash)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Manifest {
    /// Sorted by uppercased path, deduplicated.
    pub entries: Vec<Entry>,
}

pub const MAX_MANIFEST_ENTRIES: usize = 4096;

impl Manifest {
    pub fn from_entries(mut entries: Vec<Entry>) -> Manifest {
        entries.sort_by_key(|e| e.key());
        entries.dedup_by(|a, b| a.key() == b.key());
        Manifest { entries }
    }

    /// Parse the backup manifest format. `#` comments and
    /// `key=value` metadata lines (created=, secrets=, ...)
    /// are skipped; a malformed entry line is an error with
    /// its line number, never a silent skip — a diff computed
    /// from a half-parsed manifest would plan deletions.
    pub fn parse(text: &str) -> Result<Manifest, String> {
        let mut entries = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !line.contains('|') {
                // Metadata line (created=..., vault=...).
                if line.contains('=') {
                    continue;
                }
                return Err(format!("manifest line {}: not an entry: {:?}", i + 1, line));
            }
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() != 4 {
                return Err(format!(
                    "manifest line {}: expected category|path|size|sha256",
                    i + 1
                ));
            }
            let size: u64 = parts[2]
                .parse()
                .map_err(|_| format!("manifest line {}: bad size {:?}", i + 1, parts[2]))?;
            let hash = parts[3].to_ascii_lowercase();
            if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(format!(
                    "manifest line {}: sha256 must be 64 hex chars",
                    i + 1
                ));
            }
            if parts[1].is_empty() || parts[1].contains("..") {
                return Err(format!("manifest line {}: bad path {:?}", i + 1, parts[1]));
            }
            entries.push(Entry {
                category: parts[0].to_string(),
                path: parts[1].to_string(),
                size,
                hash,
            });
            if entries.len() > MAX_MANIFEST_ENTRIES {
                return Err(format!(
                    "manifest too large (>{} entries)",
                    MAX_MANIFEST_ENTRIES
                ));
            }
        }
        Ok(Manifest::from_entries(entries))
    }

    pub fn serialise(&self) -> String {
        let mut out = String::from("# LenaOS backup manifest v1\n");
        for e in &self.entries {
            out.push_str(&format!("{}|{}|{}|{}\n", e.category, e.path, e.size, e.hash));
        }
        out
    }

    pub fn get(&self, path: &str) -> Option<&Entry> {
        let key = path.to_ascii_uppercase();
        self.entries.iter().find(|e| e.key() == key)
    }

    pub fn total_bytes(&self) -> u64 {
        self.entries.iter().map(|e| e.size).sum()
    }
}

// ============================ two-way diff ============================

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Diff {
    pub added: Vec<Entry>,
    pub deleted: Vec<Entry>,
    /// (old, new) pairs, same path, different content.
    pub changed: Vec<(Entry, Entry)>,
    /// (from, to): deleted+added with identical size+hash,
    /// uniquely matched — a rename, not a delete+upload.
    pub renamed: Vec<(Entry, Entry)>,
    pub unchanged: usize,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.deleted.is_empty()
            && self.changed.is_empty()
            && self.renamed.is_empty()
    }
    /// Bytes a sync/backup must actually transfer.
    pub fn transfer_bytes(&self) -> u64 {
        self.added.iter().map(|e| e.size).sum::<u64>()
            + self.changed.iter().map(|(_, n)| n.size).sum::<u64>()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} added, {} changed, {} deleted, {} renamed, {} unchanged; {} bytes to transfer",
            self.added.len(),
            self.changed.len(),
            self.deleted.len(),
            self.renamed.len(),
            self.unchanged,
            self.transfer_bytes()
        )
    }
    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut out = Vec::new();
        for e in &self.added {
            out.push(format!("+ {} ({} bytes)", e.path, e.size));
        }
        for (o, n) in &self.changed {
            out.push(format!("~ {} ({} -> {} bytes)", n.path, o.size, n.size));
        }
        for (f, t) in &self.renamed {
            out.push(format!("> {} -> {}", f.path, t.path));
        }
        for e in &self.deleted {
            out.push(format!("- {} ({} bytes)", e.path, e.size));
        }
        out.truncate(max);
        out
    }
}

/// Diff `old` -> `new`.
pub fn diff(old: &Manifest, new: &Manifest) -> Diff {
    let mut d = Diff::default();
    for n in &new.entries {
        match old.get(&n.path) {
            None => d.added.push(n.clone()),
            Some(o) if o.same_content(n) => d.unchanged += 1,
            Some(o) => d.changed.push((o.clone(), n.clone())),
        }
    }
    for o in &old.entries {
        if new.get(&o.path).is_none() {
            d.deleted.push(o.clone());
        }
    }
    // Rename detection: a deleted and an added entry with the
    // same size+hash, where that hash is unique on both sides
    // (ambiguous matches stay delete+add — guessing wrong
    // would move the wrong file).
    let mut i = 0;
    while i < d.deleted.len() {
        let del = &d.deleted[i];
        let added_matches: Vec<usize> = d
            .added
            .iter()
            .enumerate()
            .filter(|(_, a)| a.same_content(del))
            .map(|(j, _)| j)
            .collect();
        let deleted_matches = d
            .deleted
            .iter()
            .filter(|x| x.same_content(del))
            .count();
        if added_matches.len() == 1 && deleted_matches == 1 {
            let added = d.added.remove(added_matches[0]);
            let deleted = d.deleted.remove(i);
            d.renamed.push((deleted, added));
        } else {
            i += 1;
        }
    }
    d
}

// ============================ three-way sync ============================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncAction {
    /// Local is new/changed, remote matches base: send local.
    Upload(Entry),
    /// Remote is new/changed, local matches base: take remote.
    Download(Entry),
    /// Deleted locally, remote unchanged: delete remote copy.
    DeleteRemote(String),
    /// Deleted remotely, local unchanged: delete local copy.
    DeleteLocal(String),
    /// Both sides moved (or one deleted, other changed):
    /// never resolved automatically.
    Conflict {
        path: String,
        local: Option<Entry>,
        remote: Option<Entry>,
    },
    Unchanged(String),
}

impl SyncAction {
    pub fn describe(&self) -> String {
        match self {
            SyncAction::Upload(e) => format!("upload {} ({} bytes)", e.path, e.size),
            SyncAction::Download(e) => format!("download {} ({} bytes)", e.path, e.size),
            SyncAction::DeleteRemote(p) => format!("delete remote {}", p),
            SyncAction::DeleteLocal(p) => format!("delete local {}", p),
            SyncAction::Conflict { path, local, remote } => format!(
                "CONFLICT {} (local {}, remote {}) — kept both, resolve by hand",
                path,
                local.as_ref().map(|e| format!("{} bytes", e.size)).unwrap_or_else(|| "deleted".into()),
                remote.as_ref().map(|e| format!("{} bytes", e.size)).unwrap_or_else(|| "deleted".into()),
            ),
            SyncAction::Unchanged(p) => format!("unchanged {}", p),
        }
    }
    pub fn is_conflict(&self) -> bool {
        matches!(self, SyncAction::Conflict { .. })
    }
}

/// Three-way plan. `base` is the manifest at last successful
/// sync; a path absent from base but present on both sides
/// with different content is a conflict, not a coin flip.
pub fn three_way(base: &Manifest, local: &Manifest, remote: &Manifest) -> Vec<SyncAction> {
    let mut paths: Vec<String> = Vec::new();
    for m in [base, local, remote] {
        for e in &m.entries {
            if !paths.iter().any(|p| p.eq_ignore_ascii_case(&e.path)) {
                paths.push(e.path.clone());
            }
        }
    }
    paths.sort_by_key(|p| p.to_ascii_uppercase());
    let mut out = Vec::new();
    for path in paths {
        let b = base.get(&path);
        let l = local.get(&path);
        let r = remote.get(&path);
        let local_moved = !same_opt(b, l);
        let remote_moved = !same_opt(b, r);
        let action = match (local_moved, remote_moved) {
            (false, false) => SyncAction::Unchanged(path),
            (true, false) => match l {
                Some(e) => SyncAction::Upload(e.clone()),
                None => SyncAction::DeleteRemote(path),
            },
            (false, true) => match r {
                Some(e) => SyncAction::Download(e.clone()),
                None => SyncAction::DeleteLocal(path),
            },
            (true, true) => {
                if same_opt(l, r) {
                    // Both made the identical change.
                    SyncAction::Unchanged(path)
                } else {
                    SyncAction::Conflict {
                        path,
                        local: l.cloned(),
                        remote: r.cloned(),
                    }
                }
            }
        };
        out.push(action);
    }
    out
}

fn same_opt(a: Option<&Entry>, b: Option<&Entry>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.same_content(y),
        _ => false,
    }
}

pub fn sync_summary(actions: &[SyncAction]) -> String {
    let count = |pred: fn(&SyncAction) -> bool| actions.iter().filter(|a| pred(a)).count();
    format!(
        "{} upload, {} download, {} delete-remote, {} delete-local, {} conflict, {} unchanged",
        count(|a| matches!(a, SyncAction::Upload(_))),
        count(|a| matches!(a, SyncAction::Download(_))),
        count(|a| matches!(a, SyncAction::DeleteRemote(_))),
        count(|a| matches!(a, SyncAction::DeleteLocal(_))),
        count(|a| a.is_conflict()),
        count(|a| matches!(a, SyncAction::Unchanged(_))),
    )
}

pub fn selftest() -> (u32, u32) {
    let h = |c: char| alloc::string::String::from(c).repeat(64);
    let e = |path: &str, size: u64, hash: String| Entry {
        category: "userfiles".into(),
        path: path.into(),
        size,
        hash,
    };
    let mut pass = 0;
    let mut fail = 0;
    let mut check = |ok: bool| {
        if ok {
            pass += 1;
        } else {
            fail += 1;
        }
    };
    let old = Manifest::from_entries(alloc::vec![
        e("/HOME/A.TXT", 3, h('a')),
        e("/HOME/B.TXT", 3, h('b')),
        e("/HOME/C.TXT", 3, h('c')),
    ]);
    let new = Manifest::from_entries(alloc::vec![
        e("/HOME/A.TXT", 3, h('a')),
        e("/HOME/B.TXT", 4, h('d')),
        e("/HOME/D.TXT", 3, h('c')),
    ]);
    let d = diff(&old, &new);
    check(d.unchanged == 1 && d.changed.len() == 1 && d.renamed.len() == 1
        && d.added.is_empty() && d.deleted.is_empty());
    check(Manifest::parse(&old.serialise()) == Ok(old.clone()));
    check(Manifest::parse("userfiles|/X|1|nothex\n").is_err());
    let plan = three_way(&old, &new, &old);
    check(plan.iter().filter(|a| a.is_conflict()).count() == 0);
    (pass, fail)
}
