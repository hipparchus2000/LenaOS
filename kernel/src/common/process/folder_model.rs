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
pub const MAX_NAME: usize = 48;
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
        let mut n = Self::EMPTY;
        n.bytes[..s.len()].copy_from_slice(s.as_bytes());
        n.len = s.len() as u8;
        Some(n)
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or("")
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
    if b[0] == b' ' || b[b.len() - 1] == b' ' {
        return false;
    }
    for &c in b {
        if c < 0x20 || c == 0x7f || c == b'/' || c == b'\\' || c == b':' {
            return false;
        }
    }
    !is_reserved_name(s)
}

fn is_reserved_name(s: &str) -> bool {
    const RESERVED: [&str; 6] = [
        "system", "resources", "trash", "crash-dumps", "slots", "devices",
    ];
    RESERVED.iter().any(|r| s.eq_ignore_ascii_case(r))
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

impl FolderTable {
    pub const fn new() -> Self {
        Self {
            entries: [FolderEntry::EMPTY; MAX_ENTRIES],
            next_id: 1,
        }
    }

    pub fn count(&self) -> u32 {
        self.entries.iter().filter(|e| e.present).count() as u32
    }

    pub fn get(&self, id: u32) -> Option<FolderEntry> {
        self.entries
            .iter()
            .find(|e| e.present && e.id == id)
            .copied()
    }

    /// Add an entry under `parent` (0 = desktop/top). Refuses:
    /// bad names, duplicates within the same parent, unknown
    /// parents, writes into a read-only parent by an actor who may
    /// not write there, and bookmarks inside Trash.
    pub fn add(
        &mut self,
        parent: u32,
        kind: ResourceKind,
        name: &str,
        actor: Actor,
    ) -> Result<u32, FolderError> {
        let nm = Name::from_str(name).ok_or(FolderError::BadName)?;
        if parent != 0 {
            let p = self.get(parent).ok_or(FolderError::BadParent)?;
            check_write(p.kind, actor, true)?;
            if p.kind == ResourceKind::Trash && kind == ResourceKind::Bookmark {
                return Err(FolderError::Forbidden);
            }
            // A bookmark or document is not a container.
            if matches!(p.kind, ResourceKind::Bookmark | ResourceKind::Document) {
                return Err(FolderError::BadParent);
            }
        }
        if self
            .entries
            .iter()
            .any(|e| e.present && e.parent == parent && e.name == nm)
        {
            return Err(FolderError::Duplicate);
        }
        let slot = self
            .entries
            .iter_mut()
            .find(|e| !e.present)
            .ok_or(FolderError::TableFull)?;
        let id = self.next_id;
        self.next_id += 1;
        *slot = FolderEntry {
            id,
            parent,
            kind,
            name: nm,
            present: true,
        };
        Ok(id)
    }

    /// Rename: read-only kinds refuse for everyone except the
    /// signed-update actor that owns them; crash dumps never
    /// rename (their name is their identity, see below).
    pub fn rename(
        &mut self,
        id: u32,
        new_name: &str,
        actor: Actor,
    ) -> Result<(), FolderError> {
        let nm = Name::from_str(new_name).ok_or(FolderError::BadName)?;
        let idx = self
            .entries
            .iter()
            .position(|e| e.present && e.id == id)
            .ok_or(FolderError::NotFound)?;
        let kind = self.entries[idx].kind;
        if kind == ResourceKind::CrashDump {
            return Err(FolderError::ReadOnly);
        }
        check_write(kind, actor, false)?;
        let parent = self.entries[idx].parent;
        if self.entries.iter().enumerate().any(|(i, e)| {
            i != idx && e.present && e.parent == parent && e.name == nm
        }) {
            return Err(FolderError::Duplicate);
        }
        self.entries[idx].name = nm;
        Ok(())
    }

    /// Remove an entry. System webapps and A/B slots are never
    /// user-removable; crash dumps and backups are (inspect/delete
    /// is the point of showing them in Resources), but only by the
    /// user, and only the entry itself — contents policy is the
    /// mechanism's, gated by `may_write` per kind.
    pub fn remove(&mut self, id: u32, actor: Actor) -> Result<(), FolderError> {
        let idx = self
            .entries
            .iter()
            .position(|e| e.present && e.id == id)
            .ok_or(FolderError::NotFound)?;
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
            kind => check_write(kind, actor, false)?,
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
    let rest = s.strip_prefix("crash-")?;
    let (app, rest) = take_u64(rest)?;
    let rest = rest.strip_prefix("-g")?;
    let (gen, rest) = take_u64(rest)?;
    let rest = rest.strip_prefix("-t")?;
    let (tick, rest) = take_u64(rest)?;
    let tag = rest.strip_prefix('-')?;
    let cause = match tag {
        "panic" => crash_cause::PANIC,
        "fault" => crash_cause::FAULT,
        "hang" => crash_cause::WATCHDOG_HANG,
        _ => return None,
    };
    if app > u32::MAX as u64 || gen > u32::MAX as u64 {
        return None;
    }
    Some((app as u32, gen as u32, tick, cause))
}

fn take_u64(s: &str) -> Option<(u64, &str)> {
    let digits = s.bytes().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 || digits > 19 {
        return None;
    }
    // No leading zeros (except the number zero itself): one name
    // per crash, no aliases.
    if digits > 1 && s.as_bytes()[0] == b'0' {
        return None;
    }
    let mut v: u64 = 0;
    for &c in &s.as_bytes()[..digits] {
        v = v.checked_mul(10)?.checked_add((c - b'0') as u64)?;
    }
    Some((v, &s[digits..]))
}

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl Writer<'_> {
    fn str(&mut self, s: &str) -> Option<()> {
        if self.pos + s.len() > self.buf.len() {
            return None;
        }
        self.buf[self.pos..self.pos + s.len()].copy_from_slice(s.as_bytes());
        self.pos += s.len();
        Some(())
    }

    fn u64(&mut self, mut v: u64) -> Option<()> {
        let mut tmp = [0u8; 20];
        let mut n = 0;
        loop {
            tmp[n] = b'0' + (v % 10) as u8;
            n += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        if self.pos + n > self.buf.len() {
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
    for (i, &c) in b.iter().enumerate() {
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
        name: Name::from_str("Settings").unwrap(),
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
        name: Name::from_str("Paint").unwrap(),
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
    if title.is_empty()
        || title.len() > MAX_TITLE
        || title.bytes().any(|c| c < 0x20 || c == 0x7f)
    {
        return Err(BookmarkError::BadTitle);
    }
    if url.is_empty() || url.len() > MAX_URL || url.bytes().any(|c| c <= 0x20) {
        return Err(BookmarkError::BadUrl);
    }
    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if let Some(r) = url.strip_prefix("http://") {
        r
    } else if url.contains("://") || url.contains(':') {
        return Err(BookmarkError::ForbiddenScheme);
    } else {
        return Err(BookmarkError::BadUrl);
    };
    // Host: up to first '/', '?' or '#'; must be non-empty, contain
    // a dot or be localhost, and carry no credentials ('@').
    let host_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let host = &rest[..host_end];
    if host.is_empty() || host.contains('@') {
        return Err(BookmarkError::BadUrl);
    }
    let host_no_port = host.split(':').next().unwrap_or("");
    if host_no_port != "localhost" && !host_no_port.contains('.') {
        return Err(BookmarkError::BadUrl);
    }
    if host_no_port.starts_with('.') || host_no_port.ends_with('.') {
        return Err(BookmarkError::BadUrl);
    }
    if let BookmarkPlacement::Folder(id) = placement {
        if id == 0 {
            return Err(BookmarkError::BadPlacement);
        }
    }
    Ok(())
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
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}
impl core::fmt::Write for ResourceLine {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &b in s.as_bytes() {
            if self.len >= RESOURCE_LINE_LEN { break; }
            self.buf[self.len] = b; self.len += 1;
        }
        Ok(())
    }
}
pub fn render_resources(table: &FolderTable, out: &mut [ResourceLine; MAX_RESOURCE_LINES]) -> usize {
    use core::fmt::Write as _;
    for l in out.iter_mut() { *l = ResourceLine::EMPTY; }
    let _ = write!(out[0], "resources: {} entries guid=4f1bacd2-7512-51ed-b4a5-00bbadb07275", table.count());
    let mut n = 1usize;
    for id in 1..table.next_id {
        if n >= MAX_RESOURCE_LINES { break; }
        if let Some(e) = table.get(id) {
            let _ = write!(out[n], "  #{} parent={} kind={:?} name={} launchable={} read-only={}",
                e.id, e.parent, e.kind, e.name.as_str(), e.kind.launchable(), e.kind.read_only_to_user());
            n += 1;
        }
    }
    n
}
pub fn seed_resources(table: &mut FolderTable) {
    if let Ok(app) = table.add(0, ResourceKind::InstalledApp, "Notes", Actor::User) {
        let mut buf = [0u8; 64];
        if let Some(n) = crash_dump_name(app, 1, 0, crash_cause::PANIC, &mut buf) {
            let name = core::str::from_utf8(&buf[..n]).unwrap_or("");
            let _ = table.add(app, ResourceKind::CrashDump, name, Actor::Supervisor);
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
        if self.depth == 0 { return None; }
        self.depth -= 1; self.current = self.history[self.depth]; Some(self.current)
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
        if app == 0 { return None; }
        let slot = self.wins.iter_mut().find(|w| !w.live)?;
        self.seq += 1;
        *slot = AppWindow{win:self.next_win, app, minimised:false, live:true, focus_seq:self.seq};
        self.next_win += 1; Some(slot.win)
    }
    pub fn focus(&mut self, win: u32) -> bool {
        self.seq += 1; let seq = self.seq;
        match self.wins.iter_mut().find(|w| w.live && w.win == win) {
            Some(w) => { w.minimised = false; w.focus_seq = seq; true } None => false,
        }
    }
    pub fn minimise(&mut self, win: u32) -> bool {
        match self.wins.iter_mut().find(|w| w.live && w.win == win) {
            Some(w) => { w.minimised = true; true } None => false,
        }
    }
    pub fn close(&mut self, win: u32) -> bool {
        match self.wins.iter_mut().find(|w| w.live && w.win == win) {
            Some(w) => { w.live = false; true } None => false,
        }
    }
    pub fn active(&self) -> Option<u32> {
        self.wins.iter().filter(|w| w.live && !w.minimised)
            .max_by_key(|w| w.focus_seq).map(|w| w.win)
    }
    pub fn taskbar_count(&self) -> u32 { self.wins.iter().filter(|w| w.live).count() as u32 }
    pub fn minimised_count(&self) -> u32 { self.wins.iter().filter(|w| w.live && w.minimised).count() as u32 }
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
    if !kind.read_only_to_user() { items |= menu::COPY | menu::RENAME | menu::DELETE; }
    items
}
pub fn context_menu_choose(kind: ResourceKind, item: u32) -> bool {
    item != 0 && item & (item - 1) == 0 && context_menu_items(kind) & item != 0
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
            if click == Click::Context
                && surface == Surface::FileManager {
                return DispatchAction::ShowMenu(id);
            }
            match nav.open(table, id, click) {
                NavAction::Launch(i) => {
                    let _ = wins.open(i);
                    DispatchAction::Launch(i)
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
