//! Host regression tests, Rattle round 35 permissions slice.
//!
//! The Rattle component body already matched current LenaOS
//! (its README/tests were stale: the protected-read pin failed
//! 71/72 pre-round). Round 35 audit fixes, both copies:
//! session grant shadowing a later deny; web origin port
//! blindness; unusable port-declared network.https origins;
//! leading-zero/decimal/hex/IPv6-local/sub.localhost hosts
//! treated as public; service ports (RDP/VNC) open to pages
//! while typed user navigation was blocked; request() queuing
//! never-grantable/mail/file prompts (file-grant social
//! engineering bypassing prompt_file_access);
//! effective_capabilities listing refused grants; empty or
//! mismatched store code hash trusted / falling through to
//! first-party by filename in /APPS/ADDED; grant-file line
//! forgery via '|'/'\n' in capability/user/app/signer; import
//! accepting shell and protected-file grants; picker grants
//! for web/protected paths and broader allow beating explicit
//! deny; nested actor keeping the outer principal's rights;
//! guard_user_write allowing app-data and other users' homes;
//! add-only check passing for existing files; clear_app_data
//! leaving nested files; stats keyed by app_id alone; URL
//! port overflow becoming the scheme default, space hosts,
//! file:// authority borrowing system locations; canonical
//! path trailing-dot/space and %00/%5c aliases; device key
//! filtered out of junk; deny/revoke not applying when
//! persistence failed; prompt-queue starvation by one app;
//! private quota undercounting >256 files / deep trees;
//! overflow-prone counters. Real kernel permissions.rs and
//! real sha256 over in-memory disk/user/clock/RNG edges.
//! Jeff boundary method: limit-1/limit/limit+1, seeded
//! random, type extremes.
//!   ~/.cargo/bin/rustc -O -C overflow-checks=on \
//!     --edition 2021 \
//!     tests/rattle_round35_permissions_host_test.rs \
//!     -o /tmp/r35perm && timeout 60 /tmp/r35perm
extern crate alloc;
#[macro_export]
macro_rules! println {
    ($($t:tt)*) => {
        std::println!($($t)*)
    };
}
pub mod spin_stub {
    pub struct Mutex<T>(std::sync::Mutex<T>);
    impl<T> Mutex<T> {
        pub const fn new(v: T) -> Self {
            Self(std::sync::Mutex::new(v))
        }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap_or_else(|e| e.into_inner())
        }
    }
}
extern crate self as spin;
pub use spin_stub::Mutex;

#[path = "../kernel/src/common/crypto/sha256/mod.rs"]
pub mod sha256;
pub mod crypto {
    pub use crate::sha256;
    pub mod rng {
        use std::sync::Mutex;
        static STATE: Mutex<u64> = Mutex::new(0x1234_5678_9abc_def0);
        pub fn fill_bytes(buf: &mut [u8]) {
            let mut s = STATE.lock().unwrap();
            for b in buf.iter_mut() {
                *s ^= *s << 13;
                *s ^= *s >> 7;
                *s ^= *s << 17;
                *b = (*s >> 32) as u8;
            }
        }
    }
}
pub mod fs {
    pub mod boot_disk {
        use std::collections::{BTreeMap, BTreeSet};
        use std::sync::Mutex;
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum WriteCaller {
            System,
            User,
            App,
        }
        pub struct CallerGuard(WriteCaller);
        impl Drop for CallerGuard {
            fn drop(&mut self) {
                *CALLER.lock().unwrap() = self.0;
            }
        }
        static FILES: Mutex<BTreeMap<String, Vec<u8>>> = Mutex::new(BTreeMap::new());
        static DIRS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
        static CALLER: Mutex<WriteCaller> = Mutex::new(WriteCaller::User);
        pub fn as_caller(c: WriteCaller) -> CallerGuard {
            let prev = std::mem::replace(&mut *CALLER.lock().unwrap(), c);
            CallerGuard(prev)
        }
        pub fn reset() {
            FILES.lock().unwrap().clear();
            DIRS.lock().unwrap().clear();
            *CALLER.lock().unwrap() = WriteCaller::User;
        }
        pub fn read_file(path: &str) -> Option<Vec<u8>> {
            FILES.lock().unwrap().get(path).cloned()
        }
        pub fn write_file(path: &str, data: &[u8]) -> bool {
            FILES
                .lock()
                .unwrap()
                .insert(path.to_string(), data.to_vec());
            true
        }
        pub fn delete_file(path: &str) -> bool {
            FILES.lock().unwrap().remove(path).is_some()
        }
        pub fn is_file(path: &str) -> bool {
            FILES.lock().unwrap().contains_key(path)
        }
        pub fn is_dir(path: &str) -> bool {
            DIRS.lock().unwrap().contains(path)
        }
        pub fn create_dir(path: &str) -> bool {
            DIRS.lock().unwrap().insert(path.to_string())
        }
        pub fn list_dir(path: &str) -> Option<Vec<String>> {
            let prefix = format!("{}/", path.trim_end_matches('/'));
            let files = FILES.lock().unwrap();
            let mut out: Vec<String> = files
                .keys()
                .filter_map(|k| k.strip_prefix(&prefix))
                .filter(|rest| !rest.contains('/'))
                .map(|rest| rest.to_string())
                .collect();
            let dirs = DIRS.lock().unwrap();
            for d in dirs.iter() {
                if let Some(rest) = d.strip_prefix(&prefix) {
                    if !rest.contains('/') && !out.contains(&rest.to_string()) {
                        out.push(rest.to_string());
                    }
                }
            }
            if out.is_empty() && !dirs.contains(path) {
                None
            } else {
                out.sort();
                Some(out)
            }
        }
    }
}
pub mod users {
    use std::sync::Mutex;
    #[derive(Clone, Debug)]
    pub struct User {
        pub username: String,
        pub is_admin: bool,
    }
    static CURRENT: Mutex<Option<User>> = Mutex::new(None);
    pub fn current_user() -> Option<User> {
        CURRENT.lock().unwrap().clone()
    }
    pub fn set_current_user(u: Option<User>) {
        *CURRENT.lock().unwrap() = u;
    }
}
pub mod drivers {
    pub mod timer {
        use std::sync::Mutex;
        static NOW: Mutex<u64> = Mutex::new(0);
        pub fn ticks() -> u64 {
            *NOW.lock().unwrap()
        }
        pub fn elapsed_ms() -> u64 {
            *NOW.lock().unwrap()
        }
        pub fn set_ms(v: u64) {
            *NOW.lock().unwrap() = v;
        }
    }
}
pub mod browser {
    pub mod js {
        use std::sync::Mutex;
        static CLEARED: Mutex<Vec<String>> = Mutex::new(Vec::new());
        pub fn clear_storage_partition(partition: &str) {
            CLEARED.lock().unwrap().push(partition.to_string());
        }
        pub fn cleared() -> Vec<String> {
            CLEARED.lock().unwrap().clone()
        }
    }
}

#[path = "../kernel/src/common/platform/permissions.rs"]
pub mod permissions;
use permissions::*;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($name:expr, $cond:expr) => {
        if $cond {
            unsafe { PASS += 1 }
        } else {
            unsafe { FAIL += 1 }
            std::println!("FAIL {}", $name);
        }
    };
}

fn mk(tier: Tier, app_id: &str, declared: &[&str]) -> Principal {
    Principal {
        user: "jeff".to_string(),
        app_id: app_id.to_string(),
        name: app_id.to_string(),
        tier,
        signer: "test-signer".to_string(),
        code_hash: String::new(),
        declared: declared.iter().map(|c| c.to_string()).collect(),
        source_url: String::new(),
        source_path: String::new(),
    }
}

fn main() {
    fs::boot_disk::reset();
    users::set_current_user(None);
    drivers::timer::set_ms(1_000);
    check!("selftest 33/33", selftest() == (33, 0));
    fs::boot_disk::reset();
    invalidate_grant_cache();

    let web = mk(Tier::Web, "web1", &[]);
    let store = mk(Tier::Store, "store1", &["camera"]);
    // Latest grant decision wins; never-grantable refused.
    set_grant(&store, "camera", GrantMode::WhileUsing);
    set_grant(&store, "camera", GrantMode::Deny);
    check!("deny beats earlier while-using", !store.can("camera"));
    set_grant(&web, "shell", GrantMode::Always);
    set_grant(&web, "camera", GrantMode::Always);
    check!(
        "effective only authorisable",
        !web.effective_capabilities()
            .contains(&"shell".to_string())
            && web.can("camera") && !web.can("shell")
    );
    revoke_all(&web);
    // Request never queues never/mail/file prompts.
    check!(
        "request gate",
        !web.request("system.write")
            && !web.request("mail.send")
            && !web.request("file.read:/APPKEY.TXT")
            && pending_prompts().is_empty()
    );
    // Injection refused.
    set_grant(&store, "camera|always\nx", GrantMode::Always);
    check!("capability injection refused", !store.can("camera"));
    // Principal resolution.
    fs::boot_disk::write_file(
        "/APPS/ADDED/REG.TXT",
        b"com.example.app|1.0|abc123|camera\ncom.example.sheet|1.0|def456|camera\n",
    );
    fs::boot_disk::write_file(
        "/STORE/CATALOG.TXT",
        b"com.example.app|EXAMPLE.HTM|x|x|x|Example\ncom.example.sheet|SHEET.HTML|x|x|x|Sheet\n",
    );
    check!(
        "store hash verified only",
        principal_for_url_with_hash("file:///APPS/ADDED/EXAMPLE.HTM", "ABC123").tier
            == Tier::Store
            && principal_for_url("file:///APPS/ADDED/EXAMPLE.HTM").tier == Tier::Sideloaded
            && principal_for_url_with_hash("file:///APPS/ADDED/SHEET.HTML", "wrong").tier
                == Tier::Sideloaded
            && principal_for_url("file:///APPS/ADDED/UNREG.HTM").tier == Tier::Sideloaded
    );
    check!(
        "web origin port identity",
        principal_for_url("https://example.com:8443/").app_id
            != principal_for_url("https://example.com/").app_id
            && principal_for_url("https://example.com:443/").app_id
                == principal_for_url("https://example.com/").app_id
    );
    check!(
        "file authority",
        principal_for_url("file://evil.example/APPS/SHEET.HTML").tier == Tier::Sideloaded
    );
    // URL/path boundaries.
    check!(
        "url port boundaries",
        parse_url("https://example.com:65535/").map(|u| u.port) == Some(65535)
            && parse_url("https://example.com:65536/").is_none()
            && parse_url("https://example.com:99999/").is_none()
            && parse_url("https://exa mple.com/").is_none()
            && parse_url("https://[::1]junk/").is_none()
    );
    check!(
        "canonical aliases refused",
        canonical_path("/APPKEY.TXT.").is_none()
            && canonical_path("/a%00b").is_none()
            && canonical_path("/a%5cb").is_none()
            && canonical_path("/a/../b").as_deref() == Some("/b")
    );
    let writer = principal_for_url("file:///APPS/richtext-editor.html");
    check!(
        "protected read split",
        check_file_read(&writer, "/APPKEY.TXT").is_err()
            && check_file_read(&writer, "/APPS/SHEET.HTML").is_ok()
            && check_file_write(&writer, "/KERNEL.ELF", false).is_err()
    );
    // Import refuses shell/protected-file.
    let (imp, sk) = import_grants(
        "guest|org.lenaos.writer|lenaos-system|shell|always\n\
         guest|org.lenaos.writer|lenaos-system|file.read:/APPKEY.TXT|always\n\
         guest|org.lenaos.writer|lenaos-system|camera|always\n",
    );
    check!("import gate", imp == 1 && sk == 2 && !writer.can("shell"));
    // Picker deny wins; web refused.
    let picker = mk(Tier::Sideloaded, "picker1", &[]);
    grant_file_access(&picker, "/SHARED", false, GrantMode::Always);
    set_grant(&picker, "file.read:/shared/secret.txt", GrantMode::Deny);
    grant_file_access(&web, "/SHARED/OK.TXT", false, GrantMode::Always);
    check!(
        "picker deny/web",
        check_file_read(&picker, "/SHARED/OK.TXT").is_ok()
            && check_file_read(&picker, "/SHARED/SECRET.TXT").is_err()
            && check_file_read(&web, "/SHARED/OK.TXT").is_err()
    );
    // Actor stack.
    let side = principal_for_url("file:///DOWNLOAD/EVIL.HTM");
    enter_actor(&side);
    enter_actor(&writer);
    check!(
        "actor stack inner",
        actor().map(|a| a.app_id) == Some(writer.app_id.clone())
    );
    exit_actor();
    check!(
        "actor stack outer",
        actor().map(|a| a.app_id) == Some(side.app_id.clone())
    );
    exit_actor();
    // guard_user_write scope.
    users::set_current_user(Some(users::User {
        username: "jeff".to_string(),
        is_admin: false,
    }));
    check!(
        "guard_user_write",
        !guard_user_write("/APPDATA/aaaaaaaa/bbbbbbbb/X.TXT")
            && !guard_user_write("/HOME/cccccccc/DOCS/X.TXT")
            && guard_user_write(&format!("/HOME/{}/DOCS/X.TXT", short_hash("jeff")))
            && !guard_user_write("/KERNEL.ELF")
    );
    users::set_current_user(None);
    // Add-only + recursive clear + quota counting.
    let adder = mk(Tier::Store, "adder", &["downloads.add"]);
    set_grant(&adder, "downloads.add", GrantMode::Always);
    let dl = format!("{}/EXIST.TXT", adder.collection_root("downloads").unwrap());
    fs::boot_disk::write_file(&dl, b"old");
    check!(
        "add-only existing refused at check",
        check_file_write(&adder, &dl, true).is_err()
            && collection_write(&adder, "downloads", "FRESH.TXT", b"new", true).is_ok()
    );
    private_write(&writer, "TOP.TXT", b"x").unwrap();
    let nested = format!("{}/SUB", writer.private_root());
    fs::boot_disk::create_dir(&nested);
    fs::boot_disk::write_file(&format!("{}/DEEP.TXT", nested), b"y");
    let cleared = clear_app_data(&writer);
    check!(
        "clear recursive",
        cleared.starts_with("cleared 2 file(s)")
            && !fs::boot_disk::is_file(&format!("{}/DEEP.TXT", nested))
    );
    let qapp = mk(Tier::Store, "qapp", &[]);
    for i in 0..300 {
        fs::boot_disk::write_file(
            &format!("{}/F{:03}.TXT", qapp.private_root(), i),
            &vec![0u8; 60_000],
        );
    }
    check!(
        "quota counts all files",
        private_write(&qapp, "NEW.TXT", b"x").is_err()
    );
    check!(
        "reserved leaf",
        private_write(&writer, "CON.TXT", b"x").is_err()
    );
    // Network gates.
    let portapp = mk(Tier::Store, "portapp", &["network.https:api.example.com:8443"]);
    check!(
        "port-declared origin",
        check_network(&portapp, "https://api.example.com:8443/", false).is_ok()
            && check_network(&portapp, "https://api.example.com/", false).is_err()
    );
    check!(
        "local forms blocked for web",
        check_network(&web, "http://0177.0.0.1/", false).is_err()
            && check_network(&web, "http://2130706433/", false).is_err()
            && check_network(&web, "http://[fe80::1]/", false).is_err()
            && check_network(&web, "http://sub.localhost/", false).is_err()
            && check_network(&web, "https://example.com:3389/", false).is_err()
            && check_network(&web, "http://192.168.1.1:587/", true).is_ok()
            && check_network(&web, "https://93.184.216.34/", false).is_ok()
    );
    check!(
        "resolved private blocked",
        check_resolved_ip(&web, "example.com", [127, 0, 0, 1], false).is_err()
            && check_resolved_ip(&web, "example.com", [93, 184, 216, 34], false).is_ok()
    );
    // Stats per principal + extremes.
    drivers::timer::set_ms(1_000_000);
    let huge = mk(Tier::Store, "huge-app", &[]);
    check!(
        "bytes extreme saturates",
        record_network(&huge, "example.com", u64::MAX).is_err()
            && record_network(&huge, "example.com", 0).is_err()
    );
    let mut other_user = huge.clone();
    other_user.user = "penny".to_string();
    check!(
        "stats per user",
        record_network(&other_user, "example.com", 10).is_ok()
    );
    // Prompt per-app cap.
    for q in pending_prompts() {
        let _ = resolve_prompt(q.id, GrantMode::Deny);
    }
    let spam = mk(Tier::Web, "spam1", &[]);
    for cap in [
        "camera",
        "microphone",
        "location.coarse",
        "contacts.read",
        "calendar.read",
    ] {
        let _ = spam.request(cap);
    }
    check!(
        "prompt per-app cap",
        pending_prompts()
            .iter()
            .filter(|q| q.principal.app_id == "spam1")
            .count()
            == 4
    );
    for q in pending_prompts() {
        let _ = resolve_prompt(q.id, GrantMode::Deny);
    }
    // Serial invalid mode / shell.
    handle_command("grant Writer camera bogusmode");
    handle_command("grant Writer shell always");
    check!("serial grant gate", !writer.can("camera") && !writer.can("shell"));
    // Seeded-random invariants.
    let mut rng: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let mut inv = true;
    for _ in 0..2000 {
        let port = next() % 200_000;
        if let Some(u) = parse_url(&format!("https://example.com:{}/", port)) {
            if u.port as u64 != port {
                inv = false;
            }
        } else if port <= 65535 {
            inv = false;
        }
        if check_file_read(&web, "/APPKEY.TXT").is_ok() {
            inv = false;
        }
        if check_network(
            &web,
            &format!("http://10.{}.{}.{}/", next() % 256, next() % 256, next() % 256),
            false,
        )
        .is_ok()
        {
            inv = false;
        }
    }
    for q in pending_prompts() {
        let _ = resolve_prompt(q.id, GrantMode::Deny);
    }
    check!("seeded-random invariants (2000)", inv);
    // Corrupt key: deny still applies in session; junk key rejected.
    fs::boot_disk::write_file("/APPKEY.TXT", b"not a key!!");
    invalidate_grant_cache();
    let gapp = mk(Tier::Store, "gapp", &["camera"]);
    set_grant(&gapp, "camera", GrantMode::Always);
    let session_grant = gapp.can("camera");
    set_grant(&gapp, "camera", GrantMode::Deny);
    check!(
        "corrupt key session decision",
        session_grant && !gapp.can("camera") && backup_wrap_key().is_none()
    );
    fs::boot_disk::write_file(
        "/APPKEY.TXT",
        format!("junk {} junk", "a".repeat(64)).as_bytes(),
    );
    invalidate_grant_cache();
    check!("embedded-hex key rejected", backup_wrap_key().is_none());
    fs::boot_disk::reset();
    invalidate_grant_cache();
    check!(
        "fresh key minted",
        backup_wrap_key().map(|k| k.len()) == Some(32)
    );

    unsafe {
        std::println!("{}/{} passed", PASS, PASS + FAIL);
        if FAIL > 0 {
            std::process::exit(1);
        }
    }
}
