//! Host regression tests for the Rattle round 28
//! folder-model proved-build prep merge-back.
//!
//! Real bugs reproduced before fixing (stripped-Rust
//! probe, overflow-checks on), fixed in both
//! `kernel/src/common/process/folder_model.rs` and
//! LenaOS-Rattle `components/folder-model/src/lib.rt`
//! (GUID 4f1bacd2-7512-51ed-b4a5-00bbadb07275 preserved):
//! - Creation was gated only by the parent: at the top
//!   level any actor could create a SystemWebApp/AbSlot/
//!   CrashDump, and in a user folder the user could forge
//!   a system webapp or crash dump. `may_create` now gates
//!   by kind at any parent.
//! - An existing crash dump accepted children from the
//!   supervisor (`creating=true` was passed for child
//!   adds); dumps are write-once, now immutable.
//! - Context menu offered no DELETE for CrashDump/Backup
//!   although `remove` allows user delete (inspect/delete
//!   in Resources is the point).
//! - Crash-name roundtrip broke at tick >= 10^19
//!   (20-digit u64::MAX rejected by a 19-digit cap) and a
//!   maximal 55-byte crash name exceeded MAX_NAME=48;
//!   cap is 20 digits and MAX_NAME is 64.
//! - Bookmarks accepted DEL in the URL and any port text
//!   (`:abc`, `:99999`, `:`); host labels were unchecked.
//!   Scheme matching is now ASCII case-insensitive,
//!   still http/https only.
//! - Removing a parent orphaned its children; the
//!   supervisor could rename/remove an installed app;
//!   desktop right-click on a plain folder opened it
//!   (file manager showed a menu); launch with a full
//!   window set reported Launch with no window.
//! - Forged `ResourceLine.len` (pub fields) slice-panicked
//!   in `as_str`; counters (`next_id`, `next_win`, `seq`)
//!   overflowed at u32::MAX; `render_resources` iterated
//!   `1..next_id` (unbounded after add/remove cycles).
//!
//! The real kernel module is included directly; it has
//! no host edges.
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/rattle_round28_folder_host_test.rs \
//!     -o /tmp/r28_folder_test && /tmp/r28_folder_test
//!
//! Boundary method (Jeff): limit-1/limit/limit+1,
//! seeded-random in the good range, storage-type
//! extremes and halfway points.

#[path = "../kernel/src/common/process/folder_model.rs"]
mod folder_model;
use folder_model::*;

static mut PASS: u32 = 0;
macro_rules! check {
    ($c:expr) => {{
        assert!($c, "check failed: {}", stringify!($c));
        unsafe { PASS += 1 }
    }};
}

fn main() {
    // Creation gate at top level and in folders.
    let mut t = FolderTable::new();
    check!(t.add(0, ResourceKind::SystemWebApp, "FakeSettings", Actor::User)
        == Err(FolderError::ReadOnly));
    check!(t.add(0, ResourceKind::AbSlot, "SlotB", Actor::OtherApp)
        == Err(FolderError::ReadOnly));
    check!(t.add(0, ResourceKind::CrashDump, "crash-9-g1-t1-panic", Actor::User)
        == Err(FolderError::ReadOnly));
    check!(t.add(0, ResourceKind::Device, "FakeDev", Actor::User)
        == Err(FolderError::ReadOnly));
    let app = t.add(0, ResourceKind::InstalledApp, "Notes", Actor::User).unwrap();
    check!(t.add(app, ResourceKind::CrashDump, "crash-1-g1-t5-panic", Actor::User)
        == Err(FolderError::ReadOnly));
    let fold = t.add(0, ResourceKind::Folder, "Stuff", Actor::User).unwrap();
    check!(t.add(fold, ResourceKind::SystemWebApp, "FakePaint", Actor::User)
        == Err(FolderError::ReadOnly));
    check!(t.add(app, ResourceKind::AppData, "data", Actor::OwningApp).is_ok());
    // Crash dump immutable once created.
    let dump = t
        .add(app, ResourceKind::CrashDump, "crash-1-g1-t9-fault", Actor::Supervisor)
        .unwrap();
    check!(t.add(dump, ResourceKind::Document, "extra", Actor::Supervisor)
        == Err(FolderError::ReadOnly));
    // Supervisor does not rename/remove the app.
    check!(t.rename(app, "Renamed", Actor::Supervisor) == Err(FolderError::ReadOnly));
    check!(t.remove(app, Actor::Supervisor) == Err(FolderError::ReadOnly));
    // Menu delete for crash/backup, not system kinds.
    check!(context_menu_choose(ResourceKind::CrashDump, menu::DELETE));
    check!(context_menu_choose(ResourceKind::Backup, menu::DELETE));
    check!(!context_menu_choose(ResourceKind::CrashDump, menu::RENAME));
    check!(!context_menu_choose(ResourceKind::SystemWebApp, menu::DELETE));
    // No orphaning.
    let mut o = FolderTable::new();
    let op = o.add(0, ResourceKind::Folder, "Parent", Actor::User).unwrap();
    let oc = o.add(op, ResourceKind::Document, "child", Actor::User).unwrap();
    check!(o.remove(op, Actor::User) == Err(FolderError::Forbidden));
    check!(o.remove(oc, Actor::User) == Ok(()));
    check!(o.remove(op, Actor::User) == Ok(()));
    // Capacity boundary 64/65 and slot reuse.
    let mut cap = FolderTable::new();
    for i in 0..64u32 {
        let name = format!("n{i:02}");
        check!(cap.add(0, ResourceKind::Folder, &name, Actor::User).is_ok());
    }
    check!(cap.count() == 64 && folder_count(&cap) == 64);
    check!(cap.add(0, ResourceKind::Folder, "overflow", Actor::User)
        == Err(FolderError::TableFull));
    // Name boundary 63/64/65.
    for (len, ok) in [(63usize, true), (64, true), (65, false)] {
        check!(valid_entry_name(&"a".repeat(len)) == ok);
    }
    // Crash roundtrip: extremes, halfway, 10^19 boundary,
    // seeded-random.
    for (app_id, gen_, tick) in [
        (0u32, 0u32, 0u64),
        (u32::MAX, u32::MAX, u64::MAX),
        (u32::MAX - 1, u32::MAX / 2, u64::MAX - 1),
        (u32::MAX / 2, 7, u64::MAX / 2),
        (7, 3, 9_999_999_999_999_999_999),
        (7, 3, 10_000_000_000_000_000_000),
    ] {
        let mut b = [0u8; 64];
        let n = crash_dump_name(app_id, gen_, tick, crash_cause::WATCHDOG_HANG, &mut b)
            .unwrap();
        let s = core::str::from_utf8(&b[..n]).unwrap();
        check!(parse_crash_dump_name(s)
            == Some((app_id, gen_, tick, crash_cause::WATCHDOG_HANG)));
        check!(valid_entry_name(s));
    }
    let mut rng: u64 = 0x243f6a8885a308d3;
    for _ in 0..3 {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let app_id = (rng >> 32) as u32;
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let mut b = [0u8; 64];
        let n = crash_dump_name(app_id, 3, rng, crash_cause::FAULT, &mut b).unwrap();
        check!(parse_crash_dump_name(core::str::from_utf8(&b[..n]).unwrap())
            == Some((app_id, 3, rng, crash_cause::FAULT)));
    }
    check!(parse_crash_dump_name("crash-1-g1-t18446744073709551616-panic").is_none());
    // Bookmark port/DEL/host/scheme-case.
    for (url, ok) in [
        ("https://example.com:0/", false),
        ("https://example.com:1/", true),
        ("https://example.com:65535/", true),
        ("https://example.com:65536/", false),
        ("https://example.com:abc/", false),
        ("https://example.com:/", false),
        ("HTTPS://example.com/", true),
        ("https://example.com/\u{7f}", false),
        ("https://example..com/", false),
        ("https://exa_mple.com/", false),
        ("javascript:alert(1)", false),
    ] {
        check!(validate_bookmark("x", url, BookmarkPlacement::Desktop).is_ok() == ok);
    }
    // Dispatch: desktop context folder = menu; full
    // window set launch = Deny.
    let mut rt = FolderTable::new();
    seed_resources(&mut rt);
    let mut nav = FileManagerNav::new();
    let mut ws = WindowSet::new();
    check!(desktop_dispatch(Surface::Desktop, &rt, &mut nav, &mut ws, 3, Click::Context)
        == DispatchAction::ShowMenu(3));
    check!(desktop_dispatch(Surface::Desktop, &rt, &mut nav, &mut ws, 1, Click::Context)
        == DispatchAction::OpenResources(1));
    let mut full = WindowSet::new();
    for i in 0..12u32 {
        check!(full.open(10 + i).is_some());
    }
    check!(full.open(99).is_none());
    let mut nav2 = FileManagerNav::new();
    check!(desktop_dispatch(Surface::Desktop, &rt, &mut nav2, &mut full, 1, Click::Primary)
        == DispatchAction::Deny);
    // Forged line length clamps; seeded render unchanged.
    let mut forged = ResourceLine::EMPTY;
    forged.len = usize::MAX;
    check!(forged.as_str().len() == RESOURCE_LINE_LEN);
    let mut lines = [ResourceLine::EMPTY; MAX_RESOURCE_LINES];
    check!(render_resources(&rt, &mut lines) == 8);
    check!(lines[0]
        .as_str()
        .starts_with("resources: 7 entries guid=4f1bacd2"));
    check!(lines[6].as_str().contains("name=Settings")
        && lines[6].as_str().contains("read-only=true"));

    println!("rattle round28 folder host test: {} checks passed", unsafe {
        PASS
    });
}
