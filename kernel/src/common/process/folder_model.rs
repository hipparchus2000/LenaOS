// LENAOS-LINK: 4f1bacd2-7512-51ed-b4a5-00bbadb07275 component=folder-model area=folder-model
//! Folder model / Resources / crash-dump folders / system webapps
//! core (Jeff, 20 Dec 2026 programme).
//!
//! Jeff's model: everything the user owns or the system keeps is a
//! folder. An installed PWA *is* a folder wearing an app icon:
//! primary click launches it, right-click -> "Resources" opens the
//! folder. Documents, trash, backups, app data, the user account,
//! A/B system slots, crash dumps, model files, devices, shares,
//! game saves, albums and projects are all folders too, opened the
//! same way, with the same rules. Web bookmarks/shortcuts live on
//! the desktop and inside folders like any other entry; the service
//! worker stays hidden/integrated, never an entry the user sees.
//!
//! System webapps (Settings first, Paint earlier) are read-only,
//! signed, bundled folders. They never get raw filesystem or shell
//! access: every effect goes through the capability broker as an
//! intent, and raw-FS / shell intents are forbidden outright, even
//! if a manifest asks for them.
//!
//! This module is the pure policy core: no allocation, no arch
//! code, no IPC, fixed-line rendering only. The shell/file manager mechanism
//! calls into it; the differential tests pin it, mirrored in
//! LenaOS-Rattle `components/folder-model` under the standing
//! both-sides rule. GUID above is deterministic UUIDv5
//! (namespace 6f1a2b3c-4d5e-4f60-8a1b-2c3d4e5f6071, name
//! "lenaos-link:component:folder-model", via
//! tools/guid-link/guid_link.py), mirrored on both sides.
//!
//! Rules pinned here:
//! - Launch vs Resources is decided by kind + click, nowhere else.
//! - Read-only kinds refuse writes by actor; only the named
//!   privileged actor (signed update, supervisor, updater) may
//!   write them, and crash dumps are write-once then immutable.
//! - Crash-dump folders have one deterministic name form and carry
//!   a GUID link back to the app that crashed.
//! - A system-webapp manifest is valid only if signed, bundled,
//!   read-only, and asking for no forbidden capability.
//! - Bookmarks are http/https only: no javascript:, data:, file:
//!   or shell: shortcuts on the desktop.

pub const MAX_ENTRIES: usize = 64;
/// 64, not 48: the longest crash-dump name
/// (`crash-<u32>-g<u32>-t<u64>-hang`) is 55 bytes and must
/// fit an entry name (round 28: at 48 it was BadName).
pub const MAX_NAME: usize = 64;
pub const MAX_TITLE: usize = 64;
pub const MAX_URL: usize = 256;

/// What a folder (or folder-like entry) is. Every kind is presented
/// as a folder; launchable kinds additionally wear an app icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    /// Installed PWA: folder with an app icon. Click launches,
    /// right-click -> Resources opens the folder.
    InstalledApp,
    /// Read-only signed bundled system webapp (Settings, Paint).
    SystemWebApp,
    Document,
    Trash,
    Backup,
    AppData,
    UserAccount,
    /// A/B system update slot.
    AbSlot,
    CrashDump,
    /// Local inference model files.
    Model,
    Device,
    Share,
    GameSave,
    Album,
    Project,
    /// Web bookmark/shortcut on desktop or in a folder.
    Bookmark,
    /// Plain user folder.
    Folder,
}

impl ResourceKind {
    /// Primary click launches (or opens the bookmark target)
    /// instead of opening the folder.
    pub fn launchable(self) -> bool {
        matches!(
            self,
            ResourceKind::InstalledApp
                | ResourceKind::SystemWebApp
                | ResourceKind::Bookmark
        )
    }

    /// Right-click offers "Resources" (open as folder) — true for
    /// launchable kinds, whose primary click does something else.
    pub fn has_resources_menu(self) -> bool {
        self.launchable()
    }

    /// Immutable to the user once it exists. Privileged actors are
    /// handled in `may_write`, not here.
    pub fn read_only_to_user(self) -> bool {
        matches!(
            self,
            ResourceKind::SystemWebApp
                | ResourceKind::AbSlot
                | ResourceKind::CrashDump
                | ResourceKind::Backup
                | ResourceKind::Device
        )
    }
}

/// Who is attempting a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    User,
    /// The app that owns the folder (its own AppData/GameSave/...).
    OwningApp,
    /// A different app: never writes another app's resources.
    OtherApp,
    /// Isolation supervisor writing a crash dump at crash time.
    Supervisor,
    /// Signed system update installing/replacing a bundle or slot.
    SignedUpdate,
}

/// May `actor` write inside a folder of `kind`?
///
/// - SystemWebApp bundle: signed update only.
/// - AbSlot: signed update (the updater) only.
/// - CrashDump: supervisor only, and only at creation — callers
///   pass `creating` true for that one write; afterwards nobody.
/// - Backup: signed update / backup service (modelled as
///   SignedUpdate) writes; user restores by reading, never edits.
/// - Device: nobody writes directly; devices are driven by broker
///   intents, so the folder is a view, not a writable directory.
/// - AppData/GameSave: owning app and user (Resources), never
///   another app.
/// - Everything else user-owned: user writes; apps write only
///   their own kinds above.
pub fn may_write(kind: ResourceKind, actor: Actor, creating: bool) -> bool {
    match kind {
        ResourceKind::SystemWebApp | ResourceKind::AbSlot | ResourceKind::Backup => {
            actor == Actor::SignedUpdate
        }
        ResourceKind::CrashDump => actor == Actor::Supervisor && creating,
        ResourceKind::Device => false,
        ResourceKind::AppData | ResourceKind::GameSave => {
            actor == Actor::User || actor == Actor::OwningApp
        }
        ResourceKind::InstalledApp => {
            // User manages Resources; signed update installs;
            // supervisor creates crash-dump folders inside.
            matches!(actor, Actor::User | Actor::SignedUpdate | Actor::Supervisor)
        }
        _ => actor == Actor::User,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderError {
    ReadOnly,
    BadName,
    Duplicate,
    NotFound,
    TableFull,
    BadParent,
    Forbidden,
}

/// Write gate used by every mutating operation.
pub fn check_write(
    kind: ResourceKind,
    actor: Actor,
    creating: bool,
) -> Result<(), FolderError> {
    if may_write(kind, actor, creating) {
        Ok(())
    } else {
        Err(FolderError::ReadOnly)
    }
}

/// Who may create an entry of `kind` at all (round 28).
/// `add` previously gated only writes into a parent, so at
/// the top level (parent 0) any actor could create a fake
/// SystemWebApp/AbSlot/CrashDump, and inside a user folder
/// the user could forge a system webapp or crash dump.
/// Creation is gated by kind here, wherever it is placed:
/// system kinds are signed-update only, crash dumps are
/// supervisor only, other apps create nothing.
pub fn may_create(kind: ResourceKind, actor: Actor) -> bool {
    match kind {
        ResourceKind::SystemWebApp
        | ResourceKind::AbSlot
        | ResourceKind::Backup
        | ResourceKind::Device
        | ResourceKind::UserAccount => actor == Actor::SignedUpdate,
        ResourceKind::CrashDump => actor == Actor::Supervisor,
        ResourceKind::InstalledApp => {
            matches!(actor, Actor::User | Actor::SignedUpdate)
        }
        ResourceKind::AppData | ResourceKind::GameSave => matches!(
            actor,
            Actor::User | Actor::OwningApp | Actor::SignedUpdate
        ),
        _ => matches!(actor, Actor::User | Actor::SignedUpdate),
    }
}

// ---- Names -------------------------------------------------------

/// Fixed-size entry name. No allocation; kernel- and Rattle-safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Name {
    bytes: [u8; MAX_NAME],
    len: u8,
}

impl Name {
    pub const EMPTY: Self = Self {
        bytes: [0; MAX_NAME],
        len: 0,
    };

    pub fn from_str(s: &str) -> Option<Self> {
        if !valid_entry_name(s) {
            return None;
        }
        // Explicit bound (round 28 goal dump): the
        // valid_entry_name result carries no length
        // fact across the call, so state it here; the
        // copy loop is counted over MAX_NAME with a
        // length guard, so both indices are bounded
        // by facts inside the loop itself.
        if s.len() > MAX_NAME {
            return None;
        }
        let mut n = Self::EMPTY;
        let b = s.as_bytes();
        for i in 0..MAX_NAME {
            if i < b.len() {
                n.bytes[i] = b[i];
            }
        }
        n.len = b.len() as u8;
        Some(n)
    }

    pub fn as_str(&self) -> &str {
        // Clamp: a forged len must not slice-panic (round 28).
        let n = (self.len as usize).min(MAX_NAME);
        core::str::from_utf8(&self.bytes[..n]).unwrap_or("")
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Entry names: 1..=MAX_NAME bytes, no path separators, no control
/// characters, never "." or "..", no leading/trailing space, and
/// not a reserved system name (case-insensitive).
pub fn valid_entry_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > MAX_NAME {
        return false;
    }
    if s == "." || s == ".." {
        return false;
    }
    // Counted loop (round 28 proved prep); first/last tracked
    // in the loop so no index arithmetic needs a bound proof.
    let mut first = 0u8;
    let mut last = 0u8;
    for i in 0..b.len() {
        let c = b[i];
        if i == 0 {
            first = c;
        }
        last = c;
        if c < 0x20 || c == 0x7f || c == b'/' || c == b'\\' || c == b':' {
            return false;
        }
    }
    if first == b' ' || last == b' ' {
        return false;
    }
    !is_reserved_name(s)
}

fn is_reserved_name(s: &str) -> bool {
    const RESERVED: [&str; 6] = [
        "system", "resources", "trash", "crash-dumps", "slots", "devices",
    ];
    for r in 0..RESERVED.len() {
        let want = RESERVED[r].as_bytes();
        let got = s.as_bytes();
        if want.len() != got.len() {
            continue;
        }
        let mut same = true;
        for i in 0..want.len() {
            if want[i] != got[i].to_ascii_lowercase() {
                same = false;
            }
        }
        if same {
            return true;
        }
    }
    false
}

// ---- Launch vs Resources -----------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Click {
    Primary,
    /// Right-click / long-press context menu.
    Context,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconAction {
    /// Launch the app / system webapp.
    Launch,
    /// Open the bookmark target in the browser.
    OpenBookmark,
    /// Open as a folder (the "Resources" view for launchables).
    OpenResources,
    /// Plain folder open.
    OpenFolder,
}

/// The one place launch-vs-Resources is decided.
pub fn icon_action(kind: ResourceKind, click: Click) -> IconAction {
    match (kind, click) {
        (ResourceKind::InstalledApp, Click::Primary)
        | (ResourceKind::SystemWebApp, Click::Primary) => IconAction::Launch,
        (ResourceKind::Bookmark, Click::Primary) => IconAction::OpenBookmark,
        (k, Click::Context) if k.has_resources_menu() => IconAction::OpenResources,
        _ => IconAction::OpenFolder,
    }
}

/// Standard sub-folders shown in an app's Resources view, in order.
/// Crash dumps and backups are visible here so the user can inspect
/// or delete them, even though the app cannot rewrite them.
pub const APP_RESOURCES: [ResourceKind; 5] = [
    ResourceKind::AppData,
    ResourceKind::Document,
    ResourceKind::GameSave,
    ResourceKind::CrashDump,
    ResourceKind::Backup,
];

/// Standard top-level folders of a user account.
pub const USER_RESOURCES: [ResourceKind; 9] = [
    ResourceKind::Document,
    ResourceKind::Album,
    ResourceKind::Project,
    ResourceKind::Model,
    ResourceKind::Share,
    ResourceKind::Device,
    ResourceKind::Backup,
    ResourceKind::CrashDump,
    ResourceKind::Trash,
];

// ---- Folder table ------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolderEntry {
    pub id: u32,
    /// 0 = desktop / top level.
    pub parent: u32,
    pub kind: ResourceKind,
    pub name: Name,
    pub present: bool,
}

impl FolderEntry {
    pub const EMPTY: Self = Self {
        id: 0,
        parent: 0,
        kind: ResourceKind::Folder,
        name: Name::EMPTY,
        present: false,
    };
}

/// Bounded table of folder entries (desktop + folders). Mechanism
/// (real filesystem) mirrors this policy; it does not invent its
/// own rules.
#[derive(Debug, Clone)]
pub struct FolderTable {
    entries: [FolderEntry; MAX_ENTRIES],
    next_id: u32,
}

/// Entry count, as a free function so the ensures clause
/// sits on a free function, not an impl method (install
/// round 27: ensures on an impl method was a contract
/// error; same clause, moved, not weakened). Counted loop
/// over the fixed table; invariant in proofs/Invariants.antt.
pub fn folder_count(table: &FolderTable) -> u32
{
    let mut n = 0u32;
    for i in 0..MAX_ENTRIES {
        if table.entries[i].present {
            n += 1;
        }
    }
    n
}

impl FolderTable {
    pub const fn new() -> Self {
        Self {
            entries: [FolderEntry::EMPTY; MAX_ENTRIES],
            next_id: 1,
        }
    }

    pub fn count(&self) -> u32 {
        folder_count(self)
    }

    pub fn get(&self, id: u32) -> Option<FolderEntry> {
        for i in 0..MAX_ENTRIES {
            let e = self.entries[i];
            if e.present && e.id == id {
                return Some(e);
            }
        }
        None
    }

    fn position(&self, id: u32) -> Option<usize> {
        for i in 0..MAX_ENTRIES {
            if self.entries[i].present && self.entries[i].id == id {
                return Some(i);
            }
        }
        None
    }

    /// Add an entry under `parent` (0 = desktop/top). Refuses:
    /// bad names, creation of a kind the actor may not create
    /// (`may_create`, any parent including top level),
    /// duplicates within the same parent, unknown or
    /// non-container parents, writes into a parent the actor
    /// may not write (an existing crash dump is immutable:
    /// `creating` is for the dump itself, not children of
    /// it), and bookmarks inside Trash. Ids are monotonic;
    /// at u32::MAX the next id is 0 = exhausted, never a
    /// wrapped duplicate (round 28).
    pub fn add(
        &mut self,
        parent: u32,
        kind: ResourceKind,
        name: &str,
        actor: Actor,
    ) -> Result<u32, FolderError> {
        let nm = Name::from_str(name).ok_or(FolderError::BadName)?;
        if !may_create(kind, actor) {
            return Err(FolderError::ReadOnly);
        }
        if parent != 0 {
            let p = self.get(parent).ok_or(FolderError::BadParent)?;
            // A bookmark or document is not a container.
            if matches!(p.kind, ResourceKind::Bookmark | ResourceKind::Document) {
                return Err(FolderError::BadParent);
            }
            if p.kind == ResourceKind::Trash && kind == ResourceKind::Bookmark {
                return Err(FolderError::Forbidden);
            }
            // The owning app may create its AppData/GameSave
            // inside its own InstalledApp folder even though
            // it may not write the app folder generally.
            let own_data = matches!(
                kind,
                ResourceKind::AppData | ResourceKind::GameSave
            ) && actor == Actor::OwningApp
                && p.kind == ResourceKind::InstalledApp;
            if !own_data {
                check_write(p.kind, actor, false)?;
            }
        }
        for i in 0..MAX_ENTRIES {
            let e = self.entries[i];
            if e.present && e.parent == parent && e.name == nm {
                return Err(FolderError::Duplicate);
            }
        }
        if self.next_id == 0 {
            return Err(FolderError::TableFull);
        }
        // Insert inside the search loop (round 28
        // goal dump): a slot variable carried past
        // the loop loses its bound; inside, the loop
        // test itself bounds i.
        for i in 0..MAX_ENTRIES {
            if !self.entries[i].present {
                let id = self.next_id;
                self.next_id =
                    self.next_id.checked_add(1).unwrap_or(0);
                self.entries[i] = FolderEntry {
                    id,
                    parent,
                    kind,
                    name: nm,
                    present: true,
                };
                return Ok(id);
            }
        }
        Err(FolderError::TableFull)
    }

    /// Rename: read-only kinds refuse for everyone except the
    /// signed-update actor that owns them; crash dumps never
    /// rename (their name is their identity, see below); the
    /// supervisor may write crash dumps into an app folder
    /// but may not rename the app itself (round 28).
    pub fn rename(
        &mut self,
        id: u32,
        new_name: &str,
        actor: Actor,
    ) -> Result<(), FolderError> {
        let nm = Name::from_str(new_name).ok_or(FolderError::BadName)?;
        let idx = self.position(id).ok_or(FolderError::NotFound)?;
        // Bound stated here (round 28 goal dump):
        // position's Option carries no index bound
        // across the call. Unreachable in practice.
        if idx >= MAX_ENTRIES {
            return Err(FolderError::NotFound);
        }
        let kind = self.entries[idx].kind;
        if kind == ResourceKind::CrashDump {
            return Err(FolderError::ReadOnly);
        }
        if kind == ResourceKind::InstalledApp
            && !matches!(actor, Actor::User | Actor::SignedUpdate)
        {
            return Err(FolderError::ReadOnly);
        }
        check_write(kind, actor, false)?;
        let parent = self.entries[idx].parent;
        for i in 0..MAX_ENTRIES {
            let e = self.entries[i];
            if i != idx && e.present && e.parent == parent && e.name == nm {
                return Err(FolderError::Duplicate);
            }
        }
        if idx >= MAX_ENTRIES {
            return Err(FolderError::NotFound);
        }
        self.entries[idx].name = nm;
        Ok(())
    }

    /// Remove an entry. System webapps and A/B slots are never
    /// user-removable; crash dumps and backups are (inspect/delete
    /// is the point of showing them in Resources), but only by the
    /// user, and only the entry itself — contents policy is the
    /// mechanism's, gated by `may_write` per kind. An entry
    /// with present children refuses (round 28: removal used
    /// to orphan children under a dead parent id); the
    /// supervisor may not remove an installed app.
    pub fn remove(&mut self, id: u32, actor: Actor) -> Result<(), FolderError> {
        let idx = self.position(id).ok_or(FolderError::NotFound)?;
        // Bound stated here (round 28 goal dump), as
        // in rename. Unreachable in practice.
        if idx >= MAX_ENTRIES {
            return Err(FolderError::NotFound);
        }
        match self.entries[idx].kind {
            ResourceKind::SystemWebApp | ResourceKind::AbSlot => {
                if actor != Actor::SignedUpdate {
                    return Err(FolderError::ReadOnly);
                }
            }
            ResourceKind::CrashDump | ResourceKind::Backup => {
                if actor != Actor::User && actor != Actor::SignedUpdate {
                    return Err(FolderError::ReadOnly);
                }
            }
            ResourceKind::InstalledApp => {
                if !matches!(actor, Actor::User | Actor::SignedUpdate) {
                    return Err(FolderError::ReadOnly);
                }
            }
            kind => check_write(kind, actor, false)?,
        }
        for i in 0..MAX_ENTRIES {
            let e = self.entries[i];
            if e.present && e.parent == id {
                return Err(FolderError::Forbidden);
            }
        }
        if idx >= MAX_ENTRIES {
            return Err(FolderError::NotFound);
        }
        self.entries[idx].present = false;
        Ok(())
    }
}

impl Default for FolderTable {
    fn default() -> Self {
        Self::new()
    }
}

// ---- Crash-dump folders ------------------------------------------

/// Crash causes, numeric codes shared with the isolation
/// supervisor's dump ring. Clean exit is never dumped.
pub mod crash_cause {
    pub const PANIC: u32 = 0;
    pub const FAULT: u32 = 1;
    pub const WATCHDOG_HANG: u32 = 2;
    pub const CLEAN_EXIT: u32 = 3;

    pub fn tag(code: u32) -> Option<&'static str> {
        match code {
            PANIC => Some("panic"),
            FAULT => Some("fault"),
            WATCHDOG_HANG => Some("hang"),
            _ => None,
        }
    }
}

/// Deterministic crash-dump folder name:
/// `crash-<app_id>-g<generation>-t<tick>-<cause-tag>`.
/// Returns bytes written into `buf`, or None for a clean exit /
/// unknown cause / too-small buffer. Same crash, same name, on
/// both sides of the mirror — that is what makes dumps findable
/// from Resources and linkable from the supervisor ring.
pub fn crash_dump_name(
    app_id: u32,
    generation: u32,
    tick: u64,
    cause: u32,
    buf: &mut [u8],
) -> Option<usize> {
    let tag = crash_cause::tag(cause)?;
    let mut w = Writer { buf, pos: 0 };
    w.str("crash-")?;
    w.u64(app_id as u64)?;
    w.str("-g")?;
    w.u64(generation as u64)?;
    w.str("-t")?;
    w.u64(tick)?;
    w.str("-")?;
    w.str(tag)?;
    Some(w.pos)
}

/// Parse a crash-dump folder name back to
/// (app_id, generation, tick, cause). Strict: exact form only.
pub fn parse_crash_dump_name(s: &str) -> Option<(u32, u32, u64, u32)> {
    // Byte-level parse (round 28 goal dump): str
    // slicing needs fits/boundary facts a digit
    // count cannot carry across a call, so offsets
    // into the byte slice are threaded instead and
    // every index is guarded in-loop. Same strict
    // form, same rejections.
    let b = s.as_bytes();
    if !bytes_match_at(b, 0, b"crash-") {
        return None;
    }
    let (app, at) = take_u64(b, 6)?;
    if !bytes_match_at(b, at, b"-g") {
        return None;
    }
    let (gen, at) = take_u64(b, at.saturating_add(2))?;
    if !bytes_match_at(b, at, b"-t") {
        return None;
    }
    let (tick, at) = take_u64(b, at.saturating_add(2))?;
    if !bytes_match_at(b, at, b"-") {
        return None;
    }
    let tag_at = at.saturating_add(1);
    let cause = if bytes_eq_tail(b, tag_at, b"panic") {
        crash_cause::PANIC
    } else if bytes_eq_tail(b, tag_at, b"fault") {
        crash_cause::FAULT
    } else if bytes_eq_tail(b, tag_at, b"hang") {
        crash_cause::WATCHDOG_HANG
    } else {
        return None;
    };
    if app > u32::MAX as u64 || gen > u32::MAX as u64 {
        return None;
    }
    Some((app as u32, gen as u32, tick, cause))
}

/// Does `want` occur in `b` starting exactly at `at`?
fn bytes_match_at(b: &[u8], at: usize, want: &[u8]) -> bool {
    if at > b.len() {
        return false;
    }
    for i in 0..want.len() {
        let j = at.saturating_add(i);
        if j >= b.len() || b[j] != want[i] {
            return false;
        }
    }
    true
}

/// Is the tail of `b` from `at` exactly `want`?
fn bytes_eq_tail(b: &[u8], at: usize, want: &[u8]) -> bool {
    if at > b.len() || b.len().saturating_sub(at) != want.len() {
        return false;
    }
    bytes_match_at(b, at, want)
}

fn take_u64(b: &[u8], start: usize) -> Option<(u64, usize)> {
    // Counted digit scan (round 28). 20 digits, not 19:
    // u64::MAX has 20, and crash_dump_name emits it, so a
    // 19-digit cap made generated names unparseable at
    // tick >= 10^19. Checked arithmetic rejects > u64::MAX.
    // The scan counts a 21st digit too, so >20 is
    // rejected by count exactly as before; indices
    // are guarded in-loop and the value loop is
    // counted over 20, so no bound has to survive a
    // loop or a call (round 28 goal dump).
    if start > b.len() {
        return None;
    }
    let mut digits = 0usize;
    for i in 0..21 {
        let j = start.saturating_add(i);
        if digits == i && j < b.len() && b[j].is_ascii_digit() {
            digits = digits.saturating_add(1);
        }
    }
    if digits == 0 || digits > 20 {
        return None;
    }
    // No leading zeros (except the number zero itself): one name
    // per crash, no aliases.
    if digits > 1 && start < b.len() && b[start] == b'0' {
        return None;
    }
    let mut v: u64 = 0;
    for i in 0..20 {
        let j = start.saturating_add(i);
        if i < digits && j < b.len() {
            // saturating_sub: b[j] is a digit by the
            // scan above, so this is exactly
            // b[j] - b'0'; that fact does not survive
            // the scan loop for the prover.
            let d = b[j].saturating_sub(b'0') as u64;
            v = v.checked_mul(10)?.checked_add(d)?;
        }
    }
    Some((v, start.saturating_add(digits)))
}

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl Writer<'_> {
    fn str(&mut self, s: &str) -> Option<()> {
        // Remaining-space guard, no pos+len overflow shape.
        if s.len() > self.buf.len().saturating_sub(self.pos) {
            return None;
        }
        let b = s.as_bytes();
        for i in 0..b.len() {
            self.buf[self.pos + i] = b[i];
        }
        self.pos += b.len();
        Some(())
    }

    fn u64(&mut self, mut v: u64) -> Option<()> {
        let mut tmp = [0u8; 20];
        let mut n = 0usize;
        // Counted with the loop index as the digit
        // count (round 28 goal dump): a separate
        // counter incremented in the loop loses its
        // bound; i < 20 is the loop test itself. At
        // most 20 digits, always at least one.
        for i in 0..20 {
            tmp[i] = b'0' + (v % 10) as u8;
            n = i + 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        // n is 1..=20 by construction; state it, as
        // the bound does not survive the loop.
        if n == 0 || n > 20 {
            return None;
        }
        if n > self.buf.len().saturating_sub(self.pos) {
            return None;
        }
        for i in 0..n {
            self.buf[self.pos + i] = tmp[n - 1 - i];
        }
        self.pos += n;
        Some(())
    }
}

/// GUID link carried inside a crash-dump folder, pointing back to
/// the crashed app's functional-area GUID (LENAOS-LINK). Format is
/// the canonical 36-char lowercase hyphenated form.
pub fn valid_guid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for i in 0..36 {
        let c = b[i];
        let ok = match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        };
        if !ok {
            return false;
        }
    }
    true
}

/// A dump folder links to an app iff its stored GUID is well-formed
/// and equals the app's GUID exactly. No fuzzy matching.
pub fn dump_links_to_app(dump_guid: &str, app_guid: &str) -> bool {
    valid_guid(dump_guid) && dump_guid == app_guid
}

// ---- System webapps ----------------------------------------------

/// Capabilities a system webapp may hold. RAW_FS and SHELL exist as
/// bits only so a manifest asking for them can be refused by name;
/// they are never grantable.
pub mod syscap {
    pub const NONE: u32 = 0;
    pub const SETTINGS_READ: u32 = 1 << 0;
    pub const SETTINGS_WRITE: u32 = 1 << 1;
    pub const FILE_PICK: u32 = 1 << 2;
    pub const FILE_SAVE: u32 = 1 << 3;
    pub const NOTIFY: u32 = 1 << 4;
    pub const NETWORK: u32 = 1 << 5;
    pub const CLIPBOARD: u32 = 1 << 6;
    /// Forbidden: direct filesystem access.
    pub const RAW_FS: u32 = 1 << 30;
    /// Forbidden: shell / process execution.
    pub const SHELL: u32 = 1 << 31;

    pub const ALLOWED: u32 = SETTINGS_READ
        | SETTINGS_WRITE
        | FILE_PICK
        | FILE_SAVE
        | NOTIFY
        | NETWORK
        | CLIPBOARD;
    pub const FORBIDDEN: u32 = RAW_FS | SHELL;
}

/// Bundled system-webapp manifest (the folder's identity card).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemWebAppManifest {
    pub name: Name,
    pub version: u32,
    /// Signature over the bundle verified by the loader.
    pub signed: bool,
    /// Ships in the read-only system image, not user-installed.
    pub bundled: bool,
    /// Bundle folder mounted read-only.
    pub read_only: bool,
    pub caps: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestError {
    BadName,
    Unsigned,
    NotBundled,
    NotReadOnly,
    ForbiddenCap,
    UnknownCap,
    ZeroVersion,
}

/// A system webapp is trusted only as a signed, bundled, read-only
/// folder asking for grantable capabilities. Anything else is not
/// a system webapp and must not launch as one.
pub fn validate_manifest(m: &SystemWebAppManifest) -> Result<(), ManifestError> {
    if m.name.is_empty() {
        return Err(ManifestError::BadName);
    }
    if m.version == 0 {
        return Err(ManifestError::ZeroVersion);
    }
    if !m.signed {
        return Err(ManifestError::Unsigned);
    }
    if !m.bundled {
        return Err(ManifestError::NotBundled);
    }
    if !m.read_only {
        return Err(ManifestError::NotReadOnly);
    }
    if m.caps & syscap::FORBIDDEN != 0 {
        return Err(ManifestError::ForbiddenCap);
    }
    if m.caps & !syscap::ALLOWED != 0 {
        return Err(ManifestError::UnknownCap);
    }
    Ok(())
}

/// Settings: first system webapp. Reads/writes settings through
/// the broker; no file access at all.
pub fn settings_manifest() -> SystemWebAppManifest {
    SystemWebAppManifest {
        name: match Name::from_str("Settings") { Some(n) => n, None => Name::EMPTY },
        version: 1,
        signed: true,
        bundled: true,
        read_only: true,
        caps: syscap::SETTINGS_READ | syscap::SETTINGS_WRITE | syscap::NOTIFY,
    }
}

/// Paint: earlier system webapp. Opens/saves via picker intents
/// only — the broker hands it one granted file at a time.
pub fn paint_manifest() -> SystemWebAppManifest {
    SystemWebAppManifest {
        name: match Name::from_str("Paint") { Some(n) => n, None => Name::EMPTY },
        version: 1,
        signed: true,
        bundled: true,
        read_only: true,
        caps: syscap::FILE_PICK | syscap::FILE_SAVE | syscap::CLIPBOARD,
    }
}

/// Effects a system webapp may request. RawFileAccess and ShellExec
/// are named so the broker can refuse them explicitly and count
/// the attempt; a well-behaved webapp never sends them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemIntent {
    SettingsGet,
    SettingsSet,
    PickFile,
    SaveFile,
    Notify,
    NetworkFetch,
    ClipboardUse,
    RawFileAccess,
    ShellExec,
}

impl SystemIntent {
    fn required_cap(self) -> u32 {
        match self {
            SystemIntent::SettingsGet => syscap::SETTINGS_READ,
            SystemIntent::SettingsSet => syscap::SETTINGS_WRITE,
            SystemIntent::PickFile => syscap::FILE_PICK,
            SystemIntent::SaveFile => syscap::FILE_SAVE,
            SystemIntent::Notify => syscap::NOTIFY,
            SystemIntent::NetworkFetch => syscap::NETWORK,
            SystemIntent::ClipboardUse => syscap::CLIPBOARD,
            SystemIntent::RawFileAccess => syscap::RAW_FS,
            SystemIntent::ShellExec => syscap::SHELL,
        }
    }

    /// Intents that change state beyond the webapp need the user's
    /// confirmation each time, cap or no cap.
    fn needs_confirm(self) -> bool {
        matches!(
            self,
            SystemIntent::SettingsSet | SystemIntent::SaveFile
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentDecision {
    Allow,
    DenyNoCap,
    DenyNeedsConfirm,
    /// Raw FS / shell: forbidden for every system webapp, always.
    DenyForbidden,
    /// Manifest itself invalid: nothing is allowed.
    DenyBadManifest,
}

/// Capability-broker decision for one intent from one system
/// webapp. Order matters: bad manifest first, forbidden intents
/// refused even if the manifest (invalidly) claimed the cap.
pub fn decide_intent(
    m: &SystemWebAppManifest,
    intent: SystemIntent,
    user_confirmed: bool,
) -> IntentDecision {
    if validate_manifest(m).is_err() {
        return IntentDecision::DenyBadManifest;
    }
    if matches!(
        intent,
        SystemIntent::RawFileAccess | SystemIntent::ShellExec
    ) {
        return IntentDecision::DenyForbidden;
    }
    if m.caps & intent.required_cap() == 0 {
        return IntentDecision::DenyNoCap;
    }
    if intent.needs_confirm() && !user_confirmed {
        return IntentDecision::DenyNeedsConfirm;
    }
    IntentDecision::Allow
}

// ---- Bookmarks ---------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BookmarkPlacement {
    Desktop,
    /// Inside the folder with this entry id (non-zero).
    Folder(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BookmarkError {
    BadTitle,
    BadUrl,
    ForbiddenScheme,
    BadPlacement,
}

/// Bookmarks/shortcuts: http/https only, real host, bounded title
/// and URL, placed on the desktop or in a folder. javascript:,
/// data:, file:, shell: and friends are refused by scheme, so a
/// desktop shortcut can never become a code-execution vector. The
/// service worker behind an installed PWA is integrated/hidden —
/// it is never a bookmark or folder entry.
pub fn validate_bookmark(
    title: &str,
    url: &str,
    placement: BookmarkPlacement,
) -> Result<(), BookmarkError> {
    // Counted scans (round 28 proved prep). DEL (0x7f) is
    // refused in the URL too, not just the title; the port,
    // if present, must be 1..=65535 digits; host labels are
    // alphanumerics and interior hyphens. Scheme matching
    // is ASCII case-insensitive (URL schemes are), still
    // http/https only.
    if title.is_empty() || title.len() > MAX_TITLE {
        return Err(BookmarkError::BadTitle);
    }
    let tb = title.as_bytes();
    for i in 0..tb.len() {
        if tb[i] < 0x20 || tb[i] == 0x7f {
            return Err(BookmarkError::BadTitle);
        }
    }
    if url.is_empty() || url.len() > MAX_URL {
        return Err(BookmarkError::BadUrl);
    }
    let ub = url.as_bytes();
    for i in 0..ub.len() {
        if ub[i] <= 0x20 || ub[i] == 0x7f {
            return Err(BookmarkError::BadUrl);
        }
    }
    // Byte-level host/port parse (round 28 goal
    // dump): slicing rest/host/host_no_port needs
    // fits facts a scan cannot carry across its
    // loop, so offsets into ub are threaded and
    // every index is guarded in-loop. The scheme
    // test is boolean; the offset is the literal
    // scheme length. Same accept/reject outcomes.
    let rest_start = if has_scheme_ci(url, "https://") {
        8
    } else if has_scheme_ci(url, "http://") {
        7
    } else if url.contains(':') {
        return Err(BookmarkError::ForbiddenScheme);
    } else {
        return Err(BookmarkError::BadUrl);
    };
    // Host: up to first '/', '?' or '#'; must be non-empty,
    // contain a dot or be localhost, carry no credentials
    // ('@'), and carry a valid port if one is written.
    let mut host_end = ub.len();
    for i in 0..ub.len() {
        if host_end == ub.len() && i >= rest_start
            && matches!(ub[i], b'/' | b'?' | b'#')
        {
            host_end = i;
        }
    }
    if host_end <= rest_start {
        return Err(BookmarkError::BadUrl);
    }
    for i in 0..ub.len() {
        if i >= rest_start && i < host_end && ub[i] == b'@' {
            return Err(BookmarkError::BadUrl);
        }
    }
    let mut colon = host_end;
    for i in 0..ub.len() {
        if colon == host_end && i >= rest_start && i < host_end
            && ub[i] == b':'
        {
            colon = i;
        }
    }
    if colon < host_end {
        // Port: 1..=5 digits, value 1..=65535.
        // Saturating arithmetic changes no outcome
        // (a longer run is rejected by count, a
        // bigger value by range) and avoids overflow
        // goals the digit count cannot discharge
        // across the loop.
        let mut value = 0u32;
        let mut digits = 0usize;
        for i in 0..ub.len() {
            if i > colon && i < host_end {
                if !ub[i].is_ascii_digit() {
                    return Err(BookmarkError::BadUrl);
                }
                digits = digits.saturating_add(1);
                value = value.saturating_mul(10).saturating_add(
                    ub[i].saturating_sub(b'0') as u32,
                );
            }
        }
        if digits == 0 || digits > 5 || value == 0 || value > 65535 {
            return Err(BookmarkError::BadUrl);
        }
    }
    let is_localhost = colon.saturating_sub(rest_start) == 9
        && bytes_match_at(ub, rest_start, b"localhost");
    let mut has_dot = false;
    let mut prev = 0u8;
    for i in 0..ub.len() {
        if i >= rest_start && i < colon {
            let c = ub[i];
            if !(c.is_ascii_alphanumeric() || c == b'-' || c == b'.') {
                return Err(BookmarkError::BadUrl);
            }
            if c == b'.' {
                has_dot = true;
            }
            // No empty label, no label starting/ending '-'.
            if (c == b'.' || c == b'-')
                && (i == rest_start || prev == b'.' || prev == b'-')
            {
                return Err(BookmarkError::BadUrl);
            }
            prev = c;
        }
    }
    if prev == b'.' || prev == b'-' {
        return Err(BookmarkError::BadUrl);
    }
    if !is_localhost && !has_dot {
        return Err(BookmarkError::BadUrl);
    }
    if let BookmarkPlacement::Folder(id) = placement {
        if id == 0 {
            return Err(BookmarkError::BadPlacement);
        }
    }
    Ok(())
}

/// ASCII case-insensitive scheme test. Boolean
/// only (round 28 goal dump): returning the sliced
/// rest needs a fits fact the scan cannot carry;
/// the caller uses the literal scheme length.
fn has_scheme_ci(url: &str, scheme: &str) -> bool {
    let ub = url.as_bytes();
    let sb = scheme.as_bytes();
    if ub.len() < sb.len() {
        return false;
    }
    for i in 0..sb.len() {
        if ub[i].to_ascii_lowercase() != sb[i] {
            return false;
        }
    }
    true
}


// Shell rendering (slice 8): fixed lines, no allocation, mirroring
// isolation::render_isolation_status. Caller array is
// MAX_RESOURCE_LINES x ~136 B on the stack.
pub const RESOURCE_LINE_LEN: usize = 128;
pub const MAX_RESOURCE_LINES: usize = MAX_ENTRIES + 1;
#[derive(Debug, Clone, Copy)]
pub struct ResourceLine { pub buf: [u8; RESOURCE_LINE_LEN], pub len: usize }
impl ResourceLine {
    pub const EMPTY: Self = Self { buf: [0; RESOURCE_LINE_LEN], len: 0 };
    pub fn as_str(&self) -> &str {
        // Clamp: pub len can be forged past the buffer;
        // slicing it used to panic (round 28).
        let n = self.len.min(RESOURCE_LINE_LEN);
        core::str::from_utf8(&self.buf[..n]).unwrap_or("")
    }
    fn push_str(&mut self, s: &str) {
        let b = s.as_bytes();
        for i in 0..b.len() {
            if self.len < RESOURCE_LINE_LEN {
                self.buf[self.len] = b[i];
                self.len += 1;
            }
        }
    }
    fn push_u32(&mut self, mut v: u32) {
        let mut tmp = [0u8; 10];
        let mut n = 0usize;
        // Loop index as digit count, bound restated
        // after the loop (round 28 goal dump), as
        // in Writer::u64.
        for i in 0..10 {
            tmp[i] = b'0' + (v % 10) as u8;
            n = i + 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        if n == 0 || n > 10 {
            return;
        }
        for i in 0..n {
            if self.len < RESOURCE_LINE_LEN {
                self.buf[self.len] = tmp[n - 1 - i];
                self.len += 1;
            }
        }
    }
}
impl core::fmt::Write for ResourceLine {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.push_str(s);
        Ok(())
    }
}

fn kind_name(kind: ResourceKind) -> &'static str {
    match kind {
        ResourceKind::InstalledApp => "InstalledApp",
        ResourceKind::SystemWebApp => "SystemWebApp",
        ResourceKind::Document => "Document",
        ResourceKind::Trash => "Trash",
        ResourceKind::Backup => "Backup",
        ResourceKind::AppData => "AppData",
        ResourceKind::UserAccount => "UserAccount",
        ResourceKind::AbSlot => "AbSlot",
        ResourceKind::CrashDump => "CrashDump",
        ResourceKind::Model => "Model",
        ResourceKind::Device => "Device",
        ResourceKind::Share => "Share",
        ResourceKind::GameSave => "GameSave",
        ResourceKind::Album => "Album",
        ResourceKind::Project => "Project",
        ResourceKind::Bookmark => "Bookmark",
        ResourceKind::Folder => "Folder",
    }
}

/// Render the table, one line per present entry in slot
/// order. Counted over the fixed table (round 28: this
/// used to iterate `1..next_id`, unbounded after many
/// add/remove cycles, and format through `write!`/`{:?}`;
/// output text is unchanged).
pub fn render_resources(table: &FolderTable, out: &mut [ResourceLine; MAX_RESOURCE_LINES]) -> usize {
    for i in 0..MAX_RESOURCE_LINES {
        out[i] = ResourceLine::EMPTY;
    }
    out[0].push_str("resources: ");
    out[0].push_u32(table.count());
    out[0].push_str(" entries guid=4f1bacd2-7512-51ed-b4a5-00bbadb07275");
    let mut n = 1usize;
    for i in 0..MAX_ENTRIES {
        let e = table.entries[i];
        if e.present && n < MAX_RESOURCE_LINES {
            out[n].push_str("  #");
            out[n].push_u32(e.id);
            out[n].push_str(" parent=");
            out[n].push_u32(e.parent);
            out[n].push_str(" kind=");
            out[n].push_str(kind_name(e.kind));
            out[n].push_str(" name=");
            out[n].push_str(e.name.as_str());
            out[n].push_str(" launchable=");
            out[n].push_str(if e.kind.launchable() { "true" } else { "false" });
            out[n].push_str(" read-only=");
            out[n].push_str(if e.kind.read_only_to_user() { "true" } else { "false" });
            n += 1;
        }
    }
    n
}
pub fn seed_resources(table: &mut FolderTable) {
    if let Ok(app) = table.add(0, ResourceKind::InstalledApp, "Notes", Actor::User) {
        let mut buf = [0u8; 64];
        if let Some(n) = crash_dump_name(app, 1, 0, crash_cause::PANIC, &mut buf) {
            // Bound stated here (round 28 goal dump):
            // the returned count carries no bound
            // across the call. Unreachable in practice.
            if n <= 64 {
                let name = core::str::from_utf8(&buf[..n]).unwrap_or("");
                let _ = table.add(app, ResourceKind::CrashDump, name, Actor::Supervisor);
            }
        }
    }
    let _ = table.add(0, ResourceKind::Document, "Documents", Actor::User);
    let _ = table.add(0, ResourceKind::Trash, "Trash Bin", Actor::User);
    let _ = table.add(0, ResourceKind::Backup, "Backups", Actor::SignedUpdate);
    for m in [settings_manifest(), paint_manifest()] {
        if validate_manifest(&m).is_ok() {
            let _ = table.add(0, ResourceKind::SystemWebApp, m.name.as_str(), Actor::SignedUpdate);
        }
    }
}

// ---- Slice 9: file-manager navigation, per-app windows, menus ----
// Folder/Resources in the file manager: double-click launches or
// opens a folder, right-click Resources opens the folder view;
// read-only system entries refuse mutation through the menu too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavAction { Launch(u32), OpenFolder(u32), OpenResources(u32), Deny }
pub struct FileManagerNav { pub current: u32, history: [u32; 16], depth: usize }
impl FileManagerNav {
    pub const fn new() -> Self { Self{current:0, history:[0;16], depth:0} }
    pub fn open(&mut self, table: &FolderTable, id: u32, click: Click) -> NavAction {
        let Some(entry) = table.get(id) else { return NavAction::Deny };
        match icon_action(entry.kind, click) {
            IconAction::Launch => NavAction::Launch(id),
            IconAction::OpenResources => { self.push_history(); self.current = id; NavAction::OpenResources(id) }
            IconAction::OpenFolder => { self.push_history(); self.current = id; NavAction::OpenFolder(id) }
            IconAction::OpenBookmark => NavAction::Launch(id),
        }
    }
    fn push_history(&mut self) {
        if self.depth < 16 { self.history[self.depth] = self.current; self.depth += 1; }
    }
    pub fn back(&mut self) -> Option<u32> {
        // Clamp (round 28 goal dump): depth <= 16 is
        // an invariant of push_history, not a fact
        // the prover has about the field.
        let d = self.depth.min(16);
        if d == 0 { return None; }
        self.depth = d - 1; self.current = self.history[d - 1]; Some(self.current)
    }
}

// Per-app windows: many windows (not one app window), each with
// taskbar presence, minimise/restore, focus stacking by recency.
pub const MAX_APP_WINDOWS: usize = 12;
#[derive(Debug, Clone, Copy)]
struct AppWindow { win: u32, app: u32, minimised: bool, live: bool, focus_seq: u32 }
pub struct WindowSet { wins: [AppWindow; MAX_APP_WINDOWS], next_win: u32, seq: u32 }
impl WindowSet {
    pub const fn new() -> Self { Self{wins:[AppWindow{win:0,app:0,minimised:false,live:false,focus_seq:0};MAX_APP_WINDOWS], next_win:1, seq:0} }
    pub fn open(&mut self, app: u32) -> Option<u32> {
        // next_win 0 = id space exhausted (round 28: was
        // `+= 1`, panicking/wrapping to a duplicate id).
        if app == 0 || self.next_win == 0 { return None; }
        // Insert inside the search loop (round 28
        // goal dump), as in FolderTable::add: a slot
        // carried past the loop loses its bound.
        for i in 0..MAX_APP_WINDOWS {
            if !self.wins[i].live {
                self.seq = self.seq.saturating_add(1);
                let win = self.next_win;
                self.next_win = self.next_win.checked_add(1).unwrap_or(0);
                self.wins[i] = AppWindow{win, app, minimised:false, live:true, focus_seq:self.seq};
                return Some(win);
            }
        }
        None
    }
    fn position(&self, win: u32) -> Option<usize> {
        for i in 0..MAX_APP_WINDOWS {
            if self.wins[i].live && self.wins[i].win == win {
                return Some(i);
            }
        }
        None
    }
    pub fn focus(&mut self, win: u32) -> bool {
        // Only a real focus advances seq (round 28: a miss
        // used to burn a sequence number).
        match self.position(win) {
            Some(i) => {
                // Bound stated here (round 28 goal
                // dump): position's Option carries no
                // index bound across the call.
                if i >= MAX_APP_WINDOWS { return false; }
                self.seq = self.seq.saturating_add(1);
                self.wins[i].minimised = false;
                self.wins[i].focus_seq = self.seq;
                true
            }
            None => false,
        }
    }
    pub fn minimise(&mut self, win: u32) -> bool {
        match self.position(win) {
            Some(i) => {
                if i >= MAX_APP_WINDOWS { return false; }
                self.wins[i].minimised = true; true
            }
            None => false,
        }
    }
    pub fn close(&mut self, win: u32) -> bool {
        match self.position(win) {
            Some(i) => {
                if i >= MAX_APP_WINDOWS { return false; }
                self.wins[i].live = false; true
            }
            None => false,
        }
    }
    pub fn active(&self) -> Option<u32> {
        let mut best: Option<u32> = None;
        let mut best_seq = 0u32;
        for i in 0..MAX_APP_WINDOWS {
            let w = self.wins[i];
            if w.live && !w.minimised && (best.is_none() || w.focus_seq > best_seq) {
                best = Some(w.win);
                best_seq = w.focus_seq;
            }
        }
        best
    }
    pub fn taskbar_count(&self) -> u32 {
        let mut n = 0u32;
        for i in 0..MAX_APP_WINDOWS {
            // Saturating (round 28 goal dump): the
            // n <= i bound does not survive the loop;
            // at most 12 windows, so this never
            // actually saturates.
            if self.wins[i].live { n = n.saturating_add(1); }
        }
        n
    }
    pub fn minimised_count(&self) -> u32 {
        let mut n = 0u32;
        for i in 0..MAX_APP_WINDOWS {
            if self.wins[i].live && self.wins[i].minimised { n = n.saturating_add(1); }
        }
        n
    }
}

// Right-click context menus, same on desktop and file manager.
pub mod menu {
    pub const OPEN: u32 = 1 << 0;
    pub const RESOURCES: u32 = 1 << 1;
    pub const COPY: u32 = 1 << 2;
    pub const RENAME: u32 = 1 << 3;
    pub const DELETE: u32 = 1 << 4;
    pub const PROPERTIES: u32 = 1 << 5;
}
pub fn context_menu_items(kind: ResourceKind) -> u32 {
    let mut items = menu::OPEN | menu::PROPERTIES;
    if kind.has_resources_menu() { items |= menu::RESOURCES; }
    if !kind.read_only_to_user() {
        items |= menu::COPY | menu::RENAME | menu::DELETE;
    } else if matches!(kind, ResourceKind::CrashDump | ResourceKind::Backup) {
        // Inspect/delete is the point of showing these in
        // Resources and `remove` allows the user; the menu
        // used to offer no DELETE for them (round 28).
        // Still no COPY/RENAME: contents are immutable.
        items |= menu::DELETE;
    }
    items
}
pub fn context_menu_choose(kind: ResourceKind, item: u32) -> bool {
    let single = matches!(
        item,
        menu::OPEN | menu::RESOURCES | menu::COPY
            | menu::RENAME | menu::DELETE | menu::PROPERTIES
    );
    single && context_menu_items(kind) & item != 0
}


// ---- Slice 10: desktop click dispatch ----
// One dispatch for desktop icons, file-manager rows and taskbar
// buttons so all three surfaces behave identically (buglist #6):
// primary launches/opens, context opens Resources/menu, taskbar
// click toggles minimise/restore of that app's window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface { Desktop, FileManager, Taskbar }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchAction { Launch(u32), OpenFolder(u32),
    OpenResources(u32), ShowMenu(u32), Restore(u32), Minimise(u32),
    Deny }
pub fn desktop_dispatch(surface: Surface, table: &FolderTable,
                        nav: &mut FileManagerNav, wins: &mut WindowSet,
                        id: u32, click: Click) -> DispatchAction {
    match surface {
        Surface::Taskbar => {
            // id is a window id here.
            if wins.active() == Some(id) {
                if wins.minimise(id) { DispatchAction::Minimise(id) }
                else { DispatchAction::Deny }
            } else if wins.focus(id) { DispatchAction::Restore(id) }
            else { DispatchAction::Deny }
        }
        Surface::Desktop | Surface::FileManager => {
            let Some(entry) = table.get(id) else {
                return DispatchAction::Deny;
            };
            // Right-click: launchable kinds open Resources
            // on the desktop; everything else (and every
            // kind in the file manager) shows the menu,
            // whose Resources item opens the folder. A
            // plain folder used to open on desktop
            // right-click but show a menu in the file
            // manager (round 28).
            if click == Click::Context
                && (surface == Surface::FileManager
                    || !entry.kind.launchable()) {
                return DispatchAction::ShowMenu(id);
            }
            match nav.open(table, id, click) {
                NavAction::Launch(i) => {
                    // No window slot, no launch: report Deny
                    // rather than a phantom Launch with no
                    // taskbar window (round 28).
                    match wins.open(i) {
                        Some(_) => DispatchAction::Launch(i),
                        None => DispatchAction::Deny,
                    }
                }
                NavAction::OpenFolder(i) => DispatchAction::OpenFolder(i),
                NavAction::OpenResources(i) =>
                    DispatchAction::OpenResources(i),
                NavAction::Deny => {
                    let _ = entry;
                    DispatchAction::Deny
                }
            }
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_vs_resources() {
        assert_eq!(
            icon_action(ResourceKind::InstalledApp, Click::Primary),
            IconAction::Launch
        );
        assert_eq!(
            icon_action(ResourceKind::InstalledApp, Click::Context),
            IconAction::OpenResources
        );
        assert_eq!(
            icon_action(ResourceKind::SystemWebApp, Click::Primary),
            IconAction::Launch
        );
        assert_eq!(
            icon_action(ResourceKind::SystemWebApp, Click::Context),
            IconAction::OpenResources
        );
        assert_eq!(
            icon_action(ResourceKind::Bookmark, Click::Primary),
            IconAction::OpenBookmark
        );
        assert_eq!(
            icon_action(ResourceKind::Bookmark, Click::Context),
            IconAction::OpenResources
        );
        for k in [
            ResourceKind::Document,
            ResourceKind::Trash,
            ResourceKind::Backup,
            ResourceKind::AppData,
            ResourceKind::UserAccount,
            ResourceKind::AbSlot,
            ResourceKind::CrashDump,
            ResourceKind::Model,
            ResourceKind::Device,
            ResourceKind::Share,
            ResourceKind::GameSave,
            ResourceKind::Album,
            ResourceKind::Project,
            ResourceKind::Folder,
        ] {
            assert_eq!(icon_action(k, Click::Primary), IconAction::OpenFolder);
            assert_eq!(icon_action(k, Click::Context), IconAction::OpenFolder);
            assert!(!k.launchable());
        }
        assert!(APP_RESOURCES.contains(&ResourceKind::CrashDump));
        assert!(USER_RESOURCES.contains(&ResourceKind::Trash));
        assert!(USER_RESOURCES.contains(&ResourceKind::Model));
    }

    #[test]
    fn read_only_enforcement() {
        // System webapp bundle + A/B slot + backup: signed update only.
        for k in [
            ResourceKind::SystemWebApp,
            ResourceKind::AbSlot,
            ResourceKind::Backup,
        ] {
            assert!(k.read_only_to_user());
            assert_eq!(check_write(k, Actor::User, false), Err(FolderError::ReadOnly));
            assert_eq!(
                check_write(k, Actor::OwningApp, false),
                Err(FolderError::ReadOnly)
            );
            assert_eq!(check_write(k, Actor::SignedUpdate, false), Ok(()));
        }
        // Crash dump: supervisor at creation, then immutable.
        assert_eq!(
            check_write(ResourceKind::CrashDump, Actor::Supervisor, true),
            Ok(())
        );
        assert_eq!(
            check_write(ResourceKind::CrashDump, Actor::Supervisor, false),
            Err(FolderError::ReadOnly)
        );
        assert_eq!(
            check_write(ResourceKind::CrashDump, Actor::User, true),
            Err(FolderError::ReadOnly)
        );
        // Device folder is a view: nobody writes directly.
        for a in [
            Actor::User,
            Actor::OwningApp,
            Actor::Supervisor,
            Actor::SignedUpdate,
        ] {
            assert_eq!(
                check_write(ResourceKind::Device, a, true),
                Err(FolderError::ReadOnly)
            );
        }
        // App data / game saves: owner + user, never another app.
        for k in [ResourceKind::AppData, ResourceKind::GameSave] {
            assert_eq!(check_write(k, Actor::OwningApp, false), Ok(()));
            assert_eq!(check_write(k, Actor::User, false), Ok(()));
            assert_eq!(
                check_write(k, Actor::OtherApp, false),
                Err(FolderError::ReadOnly)
            );
        }
    }

    #[test]
    fn names_and_table() {
        assert!(valid_entry_name("My App"));
        assert!(!valid_entry_name(""));
        assert!(!valid_entry_name("a/b"));
        assert!(!valid_entry_name(".."));
        assert!(!valid_entry_name("Resources"));
        assert!(!valid_entry_name("crash-dumps"));
        assert!(!valid_entry_name(" trailing"));
        let mut t = FolderTable::new();
        let app = t
            .add(0, ResourceKind::InstalledApp, "Notes", Actor::User)
            .unwrap();
        assert_eq!(
            t.add(0, ResourceKind::Folder, "Notes", Actor::User),
            Err(FolderError::Duplicate)
        );
        let data = t
            .add(app, ResourceKind::AppData, "data", Actor::User)
            .unwrap();
        assert_eq!(t.get(data).unwrap().parent, app);
        assert_eq!(
            t.add(999, ResourceKind::Folder, "x", Actor::User),
            Err(FolderError::BadParent)
        );
        // Read-only parent refuses user writes.
        let settings = t
            .add(0, ResourceKind::SystemWebApp, "Settings", Actor::SignedUpdate)
            .unwrap();
        assert_eq!(
            t.add(settings, ResourceKind::Folder, "hack", Actor::User),
            Err(FolderError::ReadOnly)
        );
        // Bookmark cannot live in Trash, nor be a parent.
        let trash = t.add(0, ResourceKind::Trash, "Bin", Actor::User).unwrap();
        assert_eq!(
            t.add(trash, ResourceKind::Bookmark, "site", Actor::User),
            Err(FolderError::Forbidden)
        );
        let bm = t
            .add(0, ResourceKind::Bookmark, "Example", Actor::User)
            .unwrap();
        assert_eq!(
            t.add(bm, ResourceKind::Folder, "x", Actor::User),
            Err(FolderError::BadParent)
        );
        // Rename/remove gates.
        assert_eq!(
            t.rename(settings, "Pwned", Actor::User),
            Err(FolderError::ReadOnly)
        );
        assert_eq!(t.remove(settings, Actor::User), Err(FolderError::ReadOnly));
        let dump = t
            .add(app, ResourceKind::CrashDump, "crash-1-g1-t5-panic", Actor::Supervisor)
            .unwrap();
        assert_eq!(
            t.rename(dump, "renamed", Actor::User),
            Err(FolderError::ReadOnly)
        );
        assert_eq!(t.remove(dump, Actor::OwningApp), Err(FolderError::ReadOnly));
        assert_eq!(t.remove(dump, Actor::User), Ok(()));
        assert!(t.count() >= 4);
    }

    #[test]
    fn crash_dump_naming_and_guid_link() {
        let mut buf = [0u8; 64];
        let n = crash_dump_name(7, 3, 12345, crash_cause::PANIC, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"crash-7-g3-t12345-panic");
        assert_eq!(
            parse_crash_dump_name("crash-7-g3-t12345-panic"),
            Some((7, 3, 12345, crash_cause::PANIC))
        );
        let n = crash_dump_name(0, 1, 0, crash_cause::WATCHDOG_HANG, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"crash-0-g1-t0-hang");
        // Clean exit / unknown cause: no dump folder.
        assert_eq!(crash_dump_name(7, 3, 1, crash_cause::CLEAN_EXIT, &mut buf), None);
        assert_eq!(crash_dump_name(7, 3, 1, 99, &mut buf), None);
        // Strict parse: no aliases, no junk.
        assert_eq!(parse_crash_dump_name("crash-07-g3-t1-panic"), None);
        assert_eq!(parse_crash_dump_name("crash-7-g3-t1-clean"), None);
        assert_eq!(parse_crash_dump_name("crash-7-g3-t1-panic/extra"), None);
        assert_eq!(parse_crash_dump_name("notes"), None);
        // GUID link.
        let g = "4f1bacd2-7512-51ed-b4a5-00bbadb07275";
        assert!(valid_guid(g));
        assert!(dump_links_to_app(g, g));
        assert!(!dump_links_to_app(g, "542ee481-9099-59c5-a5d3-7f77efb7e9e0"));
        assert!(!valid_guid("4F1BACD2-7512-51ED-B4A5-00BBADB07275"));
        assert!(!valid_guid("not-a-guid"));
    }

    #[test]
    fn system_webapp_manifest_and_intents() {
        let settings = settings_manifest();
        let paint = paint_manifest();
        assert_eq!(validate_manifest(&settings), Ok(()));
        assert_eq!(validate_manifest(&paint), Ok(()));
        assert_eq!(settings.name.as_str(), "Settings");
        assert_eq!(paint.name.as_str(), "Paint");

        let mut bad = settings;
        bad.signed = false;
        assert_eq!(validate_manifest(&bad), Err(ManifestError::Unsigned));
        bad = settings;
        bad.bundled = false;
        assert_eq!(validate_manifest(&bad), Err(ManifestError::NotBundled));
        bad = settings;
        bad.read_only = false;
        assert_eq!(validate_manifest(&bad), Err(ManifestError::NotReadOnly));
        bad = settings;
        bad.caps |= syscap::RAW_FS;
        assert_eq!(validate_manifest(&bad), Err(ManifestError::ForbiddenCap));
        bad = settings;
        bad.caps |= syscap::SHELL;
        assert_eq!(validate_manifest(&bad), Err(ManifestError::ForbiddenCap));
        bad = settings;
        bad.caps |= 1 << 12;
        assert_eq!(validate_manifest(&bad), Err(ManifestError::UnknownCap));
        bad = settings;
        bad.version = 0;
        assert_eq!(validate_manifest(&bad), Err(ManifestError::ZeroVersion));

        // Broker: caps, confirmation, forbidden intents.
        assert_eq!(
            decide_intent(&settings, SystemIntent::SettingsGet, false),
            IntentDecision::Allow
        );
        assert_eq!(
            decide_intent(&settings, SystemIntent::SettingsSet, false),
            IntentDecision::DenyNeedsConfirm
        );
        assert_eq!(
            decide_intent(&settings, SystemIntent::SettingsSet, true),
            IntentDecision::Allow
        );
        assert_eq!(
            decide_intent(&settings, SystemIntent::PickFile, true),
            IntentDecision::DenyNoCap
        );
        assert_eq!(
            decide_intent(&paint, SystemIntent::PickFile, false),
            IntentDecision::Allow
        );
        assert_eq!(
            decide_intent(&paint, SystemIntent::SaveFile, false),
            IntentDecision::DenyNeedsConfirm
        );
        for m in [settings, paint] {
            assert_eq!(
                decide_intent(&m, SystemIntent::RawFileAccess, true),
                IntentDecision::DenyForbidden
            );
            assert_eq!(
                decide_intent(&m, SystemIntent::ShellExec, true),
                IntentDecision::DenyForbidden
            );
        }
        bad = settings;
        bad.signed = false;
        assert_eq!(
            decide_intent(&bad, SystemIntent::SettingsGet, true),
            IntentDecision::DenyBadManifest
        );
    }

    #[test]
    fn bookmark_validation() {
        assert_eq!(
            validate_bookmark("Example", "https://example.com/page", BookmarkPlacement::Desktop),
            Ok(())
        );
        assert_eq!(
            validate_bookmark("Local", "http://localhost:8080/", BookmarkPlacement::Folder(3)),
            Ok(())
        );
        for url in [
            "javascript:alert(1)",
            "data:text/html,hi",
            "file:///etc/passwd",
            "shell:rm",
            "ftp://example.com/",
        ] {
            assert_eq!(
                validate_bookmark("x", url, BookmarkPlacement::Desktop),
                Err(BookmarkError::ForbiddenScheme),
                "{url}"
            );
        }
        assert_eq!(
            validate_bookmark("x", "https://user@example.com/", BookmarkPlacement::Desktop),
            Err(BookmarkError::BadUrl)
        );
        assert_eq!(
            validate_bookmark("x", "https://nodot/", BookmarkPlacement::Desktop),
            Err(BookmarkError::BadUrl)
        );
        assert_eq!(
            validate_bookmark("", "https://example.com/", BookmarkPlacement::Desktop),
            Err(BookmarkError::BadTitle)
        );
        assert_eq!(
            validate_bookmark("x", "https://example.com/", BookmarkPlacement::Folder(0)),
            Err(BookmarkError::BadPlacement)
        );
    }
    #[test]
    fn render_seeded_resources() {
        let mut t = FolderTable::new(); seed_resources(&mut t);
        let mut lines = [ResourceLine::EMPTY; MAX_RESOURCE_LINES];
        let n = render_resources(&t, &mut lines);
        assert_eq!(n, 8);
        assert!(lines[0].as_str().starts_with("resources: 7 entries guid=4f1bacd2"));
        assert!(lines[2].as_str().contains("kind=CrashDump"));
        assert!(lines[6].as_str().contains("name=Settings") && lines[6].as_str().contains("read-only=true"));
        assert!(lines[7].as_str().contains("name=Paint"));
    }
    #[test]
    fn slice9_nav_windows_menus() {
        let mut t = FolderTable::new(); seed_resources(&mut t);
        let mut nav = FileManagerNav::new();
        assert_eq!(nav.open(&t, 1, Click::Primary), NavAction::Launch(1));
        assert_eq!(nav.open(&t, 1, Click::Context), NavAction::OpenResources(1));
        assert_eq!(nav.current, 1); assert_eq!(nav.back(), Some(0));
        assert_eq!(nav.open(&t, 999, Click::Primary), NavAction::Deny);
        let mut ws = WindowSet::new();
        let a = ws.open(10).unwrap(); let b = ws.open(10).unwrap(); let c = ws.open(11).unwrap();
        assert_eq!(ws.taskbar_count(), 3); assert_eq!(ws.active(), Some(c));
        assert!(ws.minimise(c)); assert_eq!(ws.active(), Some(b));
        assert!(ws.focus(a)); assert_eq!(ws.active(), Some(a));
        assert!(ws.close(a)); assert_eq!(ws.taskbar_count(), 2);
        let sys = context_menu_items(ResourceKind::SystemWebApp);
        assert!(sys & menu::RESOURCES != 0 && sys & menu::DELETE == 0);
        assert!(context_menu_choose(ResourceKind::Document, menu::RENAME));
        assert!(!context_menu_choose(ResourceKind::SystemWebApp, menu::DELETE));
        assert!(!context_menu_choose(ResourceKind::Document, menu::OPEN|menu::COPY));
    }

    #[test]
    fn slice10_desktop_dispatch() {
        let mut t = FolderTable::new(); seed_resources(&mut t);
        let mut nav = FileManagerNav::new();
        let mut ws = WindowSet::new();
        assert_eq!(desktop_dispatch(Surface::Desktop,&t,&mut nav,&mut ws,1,Click::Primary),DispatchAction::Launch(1));
        assert_eq!(ws.taskbar_count(),1);
        assert_eq!(desktop_dispatch(Surface::Desktop,&t,&mut nav,&mut ws,1,Click::Context),DispatchAction::OpenResources(1));
        assert_eq!(desktop_dispatch(Surface::FileManager,&t,&mut nav,&mut ws,1,Click::Context),DispatchAction::ShowMenu(1));
        assert_eq!(desktop_dispatch(Surface::Desktop,&t,&mut nav,&mut ws,999,Click::Primary),DispatchAction::Deny);
        let win = ws.active().unwrap();
        assert_eq!(desktop_dispatch(Surface::Taskbar,&t,&mut nav,&mut ws,win,Click::Primary),DispatchAction::Minimise(win));
        assert_eq!(desktop_dispatch(Surface::Taskbar,&t,&mut nav,&mut ws,win,Click::Primary),DispatchAction::Restore(win));
    }
}
