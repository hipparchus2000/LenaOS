//! Host regression tests for the Rattle round 30
//! scheduler + backup bug merge-backs. Reproduced
//! pre-fix on contract-stripped Rattle differentials
//! (overflow-checks on) and the round-30 proved-build
//! goal census (scheduler 14 errors, backup 20):
//!   scheduler: spec() panicked on AtTime days bit 7
//!     (DAY_NAMES[7]); add/update/delete/enable/
//!     set-model mutated memory before save, so a
//!     failed write returned Err yet the ghost change
//!     stood and persisted later; id max+1 wrapped
//!     u32::MAX to 0; append_log cap drained to the
//!     first newline, wiping a huge newline-free log
//!     including the new entry; now+secs / next_after /
//!     tick-throttle / runs-counter u64 overflows;
//!     civil() wrapped on crafted u64::MAX.
//!   backup: restore wrote uncategorised ('legacy')
//!     archive paths under the broker; category_of
//!     '..' rode /HOME/ prefix rules; grants imported
//!     before later files, so rollback left them;
//!     total excluded grants+manifest; duplicate
//!     explicit paths archived twice, destination
//!     could be an input; status_set newline injection;
//!     invalid schedule HH:MM stored, never matched;
//!     failed scheduled backup consumed the day;
//!     total/written/tick u64/usize overflows.
//!
//! Real kernel modules included with host stubs for
//! their edges (disk, timer, broker, ask_once, SHA-256
//! deterministic stub digest -- NOT cryptography,
//! bundle1 container stub, isolation executor stub).
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round30_scheduler_backup_host_test.rs \
//!     -o /tmp/r30_sb && /tmp/r30_sb
//!
//! Boundary method (Jeff): limit-1/limit/limit+1,
//! seeded-random in-range, 2 above/2 below, storage-
//! type boundaries and halfway points (u32::MAX id,
//! u64::MAX anchors/elapsed, civil cap).

extern crate alloc;
extern crate self as spin;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}

pub struct Mutex<T>(std::sync::Mutex<T>);
impl<T> Mutex<T> {
    pub const fn new(v: T) -> Self {
        Self(std::sync::Mutex::new(v))
    }
    pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
        self.0.lock().unwrap()
    }
}

pub mod fs {
    pub mod boot_disk {
        use alloc::collections::{BTreeMap, BTreeSet};
        use alloc::string::String;
        use alloc::vec::Vec;
        pub static FILES: std::sync::Mutex<Option<BTreeMap<String, Vec<u8>>>> =
            std::sync::Mutex::new(None);
        pub static DIRS: std::sync::Mutex<Option<BTreeSet<String>>> =
            std::sync::Mutex::new(None);
        pub static WRITE_OK: std::sync::Mutex<bool> = std::sync::Mutex::new(true);
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum WriteCaller {
            System,
            User,
            App,
        }
        pub struct CallerGuard;
        pub fn as_caller(_c: WriteCaller) -> CallerGuard {
            CallerGuard
        }
        fn key(p: &str) -> String {
            p.to_ascii_uppercase()
        }
        pub fn seed(path: &str, data: &[u8]) {
            FILES
                .lock()
                .unwrap()
                .get_or_insert_with(BTreeMap::new)
                .insert(key(path), data.to_vec());
        }
        pub fn snapshot(path: &str) -> Option<Vec<u8>> {
            FILES.lock().unwrap().as_ref().and_then(|m| m.get(&key(path)).cloned())
        }
        pub fn read_file(path: &str) -> Option<Vec<u8>> {
            snapshot(path)
        }
        pub fn write_file(path: &str, data: &[u8]) -> bool {
            if !*WRITE_OK.lock().unwrap() {
                return false;
            }
            seed(path, data);
            true
        }
        pub fn delete_file(path: &str) -> bool {
            FILES
                .lock()
                .unwrap()
                .get_or_insert_with(BTreeMap::new)
                .remove(&key(path))
                .is_some()
        }
        pub fn create_dir(path: &str) -> bool {
            DIRS.lock()
                .unwrap()
                .get_or_insert_with(BTreeSet::new)
                .insert(key(path))
        }
        pub fn is_file(path: &str) -> bool {
            snapshot(path).is_some()
        }
        pub fn is_dir(path: &str) -> bool {
            DIRS.lock()
                .unwrap()
                .as_ref()
                .map(|d| d.contains(&key(path)))
                .unwrap_or(false)
        }
        pub fn list_dir(_path: &str) -> Option<Vec<String>> {
            None
        }
        pub fn data_origin() -> crate::platform::backup_plan::DataOrigin {
            crate::platform::backup_plan::DataOrigin::SecondDrive
        }
        pub fn rename_file(from: &str, to: &str) -> Result<(), String> {
            let data = snapshot(from).ok_or_else(|| String::from("no source"))?;
            delete_file(from);
            seed(to, &data);
            Ok(())
        }
    }
}

pub mod drivers {
    pub mod timer {
        pub static WALL: std::sync::Mutex<Option<u64>> = std::sync::Mutex::new(None);
        pub static ELAPSED_MS: std::sync::Mutex<u64> = std::sync::Mutex::new(0);
        pub fn wall_clock_unix() -> Option<u64> {
            *WALL.lock().unwrap()
        }
        pub fn wall_clock_trusted() -> bool {
            true
        }
        pub fn elapsed_ms() -> u64 {
            *ELAPSED_MS.lock().unwrap()
        }
        pub fn elapsed_sec() -> u64 {
            *ELAPSED_MS.lock().unwrap() / 1000
        }
    }
}

pub mod crypto {
    pub mod sha256 {
        // Deterministic stub digest, NOT cryptography.
        pub fn hash(data: &[u8]) -> [u8; 32] {
            let mut out = [0u8; 32];
            let mut h: u64 = 0xcbf29ce484222325;
            for (i, b) in data.iter().enumerate() {
                h ^= *b as u64;
                h = h.wrapping_mul(0x100000001b3);
                out[i % 32] ^= (h >> 32) as u8;
            }
            out
        }
        pub fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
            let mut v = key.to_vec();
            v.extend_from_slice(data);
            hash(&v)
        }
    }
    pub mod rng {
        pub fn fill_bytes(out: &mut [u8]) {
            for (i, b) in out.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(37).wrapping_add(11);
            }
        }
    }
}

pub mod ai {
    pub mod ask {
        use alloc::string::String;
        pub fn ask_once(
            _m: &str,
            _t: &str,
            _p: &str,
        ) -> Result<String, String> {
            Ok(String::from("answer"))
        }
    }
}

pub mod process {
    pub mod isolation {
        pub const MAX_BACKUP_ENTRIES: usize = 1024;
        pub struct BackupEntry {
            pub path_hash: u64,
            pub size: u64,
            pub hash64: u64,
            pub secret: bool,
            pub category: u8,
        }
        pub fn backup_manifest_checksum(entries: &[BackupEntry]) -> u64 {
            entries.iter().fold(0u64, |a, e| a ^ e.path_hash ^ e.size)
        }
        pub struct RestoreExecutor {
            pub applied: usize,
        }
        impl RestoreExecutor {
            pub fn start(
                _e: &[BackupEntry],
                _c: u64,
                _s: bool,
            ) -> Result<(Self, ()), ()> {
                Ok((Self { applied: 0 }, ()))
            }
            pub fn snapshot_done(&mut self) -> Result<(), ()> {
                Ok(())
            }
            pub fn applied_file(&mut self, _ok: bool) -> Result<(), ()> {
                self.applied += 1;
                Ok(())
            }
            pub fn commit(&mut self) -> Result<(), ()> {
                Ok(())
            }
        }
    }
}

#[path = "../kernel/src/common/scheduler.rs"]
pub mod scheduler;

pub mod platform {
    pub mod permissions {
        use alloc::string::String;
        use alloc::vec::Vec;
        pub static IMPORTED: std::sync::Mutex<Vec<String>> =
            std::sync::Mutex::new(Vec::new());
        pub fn with_system_broker<R>(f: impl FnOnce() -> R) -> R {
            f()
        }
        pub fn export_grants() -> String {
            String::from("jeff|quiz|camera|always\n")
        }
        pub fn import_grants(text: &str) -> (usize, usize) {
            IMPORTED.lock().unwrap().push(text.to_string());
            (text.lines().filter(|l| !l.is_empty()).count(), 0)
        }
        pub fn backup_wrap_key() -> Option<Vec<u8>> {
            Some(alloc::vec![5u8; 32])
        }
        pub fn invalidate_grant_cache() {}
    }
    pub mod bundle1 {
        use alloc::string::String;
        use alloc::vec::Vec;
        pub const BACKUP_MAX_TOTAL: u64 = 64 * 1024 * 1024;
        pub const BACKUP_MAX_FILES: usize = 1024;
        // Plain length-prefixed stub container (test only).
        pub fn backup_create(
            passphrase: &str,
            files: &[(String, Vec<u8>)],
        ) -> Result<Vec<u8>, String> {
            if passphrase.len() < 8 {
                return Err(String::from("short"));
            }
            let mut out = Vec::new();
            out.extend_from_slice(&(files.len() as u32).to_le_bytes());
            for (p, d) in files {
                out.extend_from_slice(&(p.len() as u32).to_le_bytes());
                out.extend_from_slice(p.as_bytes());
                out.extend_from_slice(&(d.len() as u64).to_le_bytes());
                out.extend_from_slice(d);
            }
            Ok(out)
        }
        pub fn backup_open(
            _passphrase: &str,
            data: &[u8],
        ) -> Result<Vec<(String, Vec<u8>)>, String> {
            if data.len() < 4 {
                return Err(String::from("empty"));
            }
            let count =
                u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
            let mut p = 4usize;
            let mut files = Vec::new();
            for _ in 0..count {
                let plen = u32::from_le_bytes(
                    data.get(p..p + 4).ok_or("trunc")?.try_into().unwrap(),
                ) as usize;
                p += 4;
                let path = String::from_utf8_lossy(
                    data.get(p..p + plen).ok_or("trunc")?,
                )
                .into_owned();
                p += plen;
                let size = u64::from_le_bytes(
                    data.get(p..p + 8).ok_or("trunc")?.try_into().unwrap(),
                ) as usize;
                p += 8;
                let body = data.get(p..p + size).ok_or("trunc")?.to_vec();
                p += size;
                files.push((path, body));
            }
            Ok(files)
        }
    }
    pub fn load_settings() {}
    pub fn power_inhibit_guard() {}
    pub mod accessibility {
        pub fn announce_polite(_kind: &str, _text: &str) {}
    }
    #[path = "../../kernel/src/common/platform/sync_manifest.rs"]
    pub mod sync_manifest;
    #[path = "../../kernel/src/common/platform/backup_plan.rs"]
    pub mod backup_plan;
    #[path = "../../kernel/src/common/platform/backup.rs"]
    pub mod backup;
}

// backup.rs reaches the scheduler as crate::scheduler;
// the real module above satisfies it.

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($n:expr, $c:expr) => {
        if $c {
            unsafe { PASS += 1 }
        } else {
            unsafe { FAIL += 1 }
            std::println!("FAIL {}", $n);
        }
    };
}

const NOW: u64 = 1797778800; // Sun 2026-12-20 15:00 UTC

fn main() {
    use platform::backup;
    use scheduler::Schedule;

    // ---- scheduler pure boundaries (Jeff method) ----
    check!("bit7 masked", Schedule::AtTime { days: 0x80, hour: 7, minute: 30 }.spec() == " 07:30");
    check!("bit7+mon", Schedule::AtTime { days: 0x81, hour: 7, minute: 30 }.spec() == "weekly mon 07:30");
    check!("all bits", Schedule::AtTime { days: 0xFF, hour: 7, minute: 30 }.spec() == "daily 07:30");
    check!("once rel saturates", Schedule::parse("once +2h", u64::MAX) == Ok(Schedule::Once(u64::MAX)));
    check!("once rel limit-1", Schedule::parse("once +2h", u64::MAX - 7201) == Ok(Schedule::Once(u64::MAX - 1)));
    check!("once rel half", Schedule::parse("once +2h", u64::MAX / 2) == Ok(Schedule::Once(u64::MAX / 2 + 7200)));
    check!("every next saturates", Schedule::Every(u64::MAX).next_after(NOW) == Some(u64::MAX));
    check!("daily next at max none", Schedule::AtTime { days: 0x7F, hour: 23, minute: 59 }.next_after(u64::MAX).is_none());
    check!("civil max capped", scheduler::civil(u64::MAX).0 <= 10184);
    check!("civil epoch", scheduler::civil(0) == (1970, 1, 1, 0, 0));
    check!("civil now", scheduler::civil(NOW) == (2026, 12, 20, 15, 0));
    // Seeded-random in-range round-trips.
    let mut s: u64 = 0x12345678;
    for _ in 0..3 {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        let secs = 5 + s % (366 * 86400 - 5);
        let spec = Schedule::Every(secs).spec();
        check!("every seeded roundtrip", Schedule::parse(&spec, NOW) == Ok(Schedule::Every(secs)));
    }

    // ---- scheduler store: ghost / id / log ----
    *drivers::timer::WALL.lock().unwrap() = Some(NOW);
    fs::boot_disk::seed(scheduler::JOBS_PATH, b"# lenaos-jobs v1\n");
    scheduler::reload_after_restore();
    let j = scheduler::add_job("a", "every 1h", "hi").unwrap();
    *fs::boot_disk::WRITE_OK.lock().unwrap() = false;
    check!("add save-fail err", scheduler::add_job("ghost", "every 2h", "hi").is_err());
    check!("no ghost", !scheduler::list_jobs().iter().any(|x| x.name == "ghost"));
    check!("delete save-fail keeps", scheduler::delete_job(j.id).is_err()
        && scheduler::list_jobs().iter().any(|x| x.id == j.id));
    check!("disable save-fail keeps", scheduler::set_enabled(j.id, false).is_err()
        && scheduler::list_jobs()[0].enabled);
    *fs::boot_disk::WRITE_OK.lock().unwrap() = true;
    fs::boot_disk::seed(
        scheduler::JOBS_PATH,
        b"4294967295\tmax\t1\tevery 1h\tm\tt\tp\t0\t0\t18446744073709551615\tnever run\t\n",
    );
    scheduler::reload_after_restore();
    check!("id exhausted", scheduler::add_job("wrap", "every 1h", "hi").is_err());
    check!("max intact", scheduler::list_jobs()[0].id == u32::MAX);
    fs::boot_disk::seed(scheduler::DEFAULT_MODEL, b"gguf");
    fs::boot_disk::seed(scheduler::DEFAULT_TABLE, b"tok");
    check!("run max runs", scheduler::run_now(u32::MAX).is_ok()
        && scheduler::list_jobs()[0].runs == u64::MAX);
    // Log cap tail-keep.
    fs::boot_disk::seed(scheduler::JOBS_LOG_PATH, &alloc::vec![b'x'; 70000]);
    scheduler::run_now(u32::MAX).unwrap();
    check!("log tail kept", scheduler::read_log().len() <= 65536
        && scheduler::read_log().contains("max error"));

    // ---- backup category / restore refusal ----
    check!("dotdot refused", backup::category_of("/HOME/../SETTINGS.CFG").is_none());
    check!("dotdot end refused", backup::category_of("/HOME/..").is_none());
    check!("normal home", backup::category_of("/HOME/NOTE.TXT") == Some("userfiles"));
    check!("kernel none", backup::category_of("/KERNEL.ELF").is_none());
    // Crafted archive: kernel path + settings; restore
    // must write settings only, never the kernel path.
    let blob = platform::bundle1::backup_create(
        "correct-horse",
        &[
            (String::from("/KERNEL.ELF"), b"evil".to_vec()),
            (String::from("/HOME/../../KERNEL.ELF"), b"evil2".to_vec()),
            (String::from("/settings.cfg"), b"locale=en-GB\n".to_vec()),
        ],
    )
    .unwrap();
    fs::boot_disk::seed("/EVIL.BIN", &blob);
    backup::handle_command("restore correct-horse /EVIL.BIN");
    check!("legacy kernel not written", fs::boot_disk::snapshot("/KERNEL.ELF").is_none());
    check!("settings restored", fs::boot_disk::snapshot("/settings.cfg").as_deref()
        == Some(&b"locale=en-GB\n"[..]));

    // Duplicate/destination/schedule validation.
    backup::handle_command("create correct-horse --to /data/DUP.BIN /settings.cfg /settings.cfg");
    check!("dup create ok", fs::boot_disk::is_file("/data/DUP.BIN"));
    backup::handle_command("create correct-horse --to /settings.cfg /settings.cfg");
    check!("destination input refused", fs::boot_disk::snapshot("/settings.cfg").as_deref()
        == Some(&b"locale=en-GB\n"[..]));
    backup::handle_command("schedule daily 25:99 correct-horse --to /data");
    check!("invalid hhmm not stored", !backup::status_summary()[1].contains("25:99"));
    backup::handle_command("schedule daily 03:30 correct-horse --to /data --keep 2");
    check!("valid hhmm stored", backup::status_summary()[1].contains("daily 03:30"));
    *drivers::timer::ELAPSED_MS.lock().unwrap() = u64::MAX;
    backup::tick();
    check!("backup tick elapsed max no panic", true);
    scheduler::tick();
    check!("scheduler tick elapsed max no panic", true);

    unsafe { std::println!("round30 scheduler+backup host: {}/{} passed", PASS, PASS + FAIL) };
    if unsafe { FAIL } > 0 {
        std::process::exit(1);
    }
}
