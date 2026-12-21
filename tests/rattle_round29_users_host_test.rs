//! Host regression tests for the round 29 users
//! security slice (Jeff, 21 Dec 2026):
//!   - no built-in default accounts: first-boot setup
//!     asks for the admin details instead of
//!     admin/admin + user/user standing;
//!   - passwords are PBKDF2-HMAC-SHA256 with a
//!     per-password 16-byte random salt and a stored
//!     iteration count (own implementation, no
//!     libraries); legacy single-SHA-256 credentials
//!     still log in and upgrade transparently;
//!   - credential material is private to the users
//!     module and redacted from Debug, so list_users /
//!     current_user no longer hand out hashes;
//!   - 5 failed logins lock the account for 1 hour,
//!     persisted in /users.txt across a reboot
//!     (including with no wall clock known);
//!   - replace_all_with_admin only runs while setup
//!     is armed and is refused outright afterwards.
//! Verify-before-fix: the round 27 differential
//! (128/128) pinned every one of these as insecure
//! as-is behaviour before this slice.
//!
//! The real kernel module is included with host stubs
//! for spin/lazy_static/boot_disk/rng/timer; sha256
//! is the real kernel module. The timer stub is
//! settable so lockout boundaries are exact; the rng
//! stub is a deterministic counter mixer so salts are
//! distinct but reproducible.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round29_users_host_test.rs \
//!     -o /tmp/r29_users_test && /tmp/r29_users_test
//!
//! Boundary method (Jeff): limit-1/limit/limit+1,
//! ~3 seeded-random values in the good range, 2
//! above, 2 below, storage-type boundaries and
//! halfway points. Sequential main: the manager is
//! a global, as in the kernel.

extern crate alloc;
extern crate self as spin;
extern crate self as lazy_static;
pub use spin_stub::Mutex;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}

pub struct Lazy<T> {
    cell: std::sync::OnceLock<T>,
    init: fn() -> T,
}
impl<T> Lazy<T> {
    pub const fn new(init: fn() -> T) -> Self {
        Self { cell: std::sync::OnceLock::new(), init }
    }
}
impl<T> std::ops::Deref for Lazy<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.cell.get_or_init(self.init)
    }
}

#[macro_export]
macro_rules! lazy_static {
    ($(static ref $name:ident : $ty:ty = $expr:expr;)*) => {
        $(static $name: $crate::Lazy<$ty> =
            $crate::Lazy::new(|| $expr);)*
    };
}

mod spin_stub {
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

#[path = "../kernel/src/common/crypto/sha256/mod.rs"]
pub mod sha256_impl;
pub mod crypto {
    pub use crate::sha256_impl as sha256;
    pub mod rng {
        use std::sync::Mutex;
        static STATE: Mutex<u64> = Mutex::new(0x29_2026_1221);
        /// Deterministic distinct salts for tests
        /// (kernel: ChaCha20 DRBG).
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

pub mod drivers {
    pub mod timer {
        use std::sync::Mutex;
        pub static WALL: Mutex<u64> = Mutex::new(0);
        pub static ELAPSED: Mutex<u64> = Mutex::new(0);
        pub fn wall_clock_unix() -> Option<u64> {
            let w = *WALL.lock().unwrap();
            if w == 0 { None } else { Some(w) }
        }
        pub fn elapsed_ms() -> u64 {
            *ELAPSED.lock().unwrap()
        }
        pub fn set(wall: u64, elapsed: u64) {
            *WALL.lock().unwrap() = wall;
            *ELAPSED.lock().unwrap() = elapsed;
        }
        pub fn advance_secs(secs: u64) {
            let mut w = WALL.lock().unwrap();
            if *w != 0 {
                *w += secs;
            }
            *ELAPSED.lock().unwrap() += secs * 1000;
        }
    }
}

pub mod fs {
    pub mod boot_disk {
        use std::collections::BTreeMap;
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

        static FILES: Mutex<BTreeMap<String, Vec<u8>>> =
            Mutex::new(BTreeMap::new());
        static CALLER: Mutex<WriteCaller> =
            Mutex::new(WriteCaller::User);

        pub fn as_caller(c: WriteCaller) -> CallerGuard {
            let prev = std::mem::replace(&mut *CALLER.lock().unwrap(), c);
            CallerGuard(prev)
        }
        pub fn reset() {
            FILES.lock().unwrap().clear();
            *CALLER.lock().unwrap() = WriteCaller::User;
        }
        pub fn read_file(path: &str) -> Option<Vec<u8>> {
            FILES.lock().unwrap().get(path).cloned()
        }
        pub fn write_file(path: &str, data: &[u8]) -> bool {
            FILES.lock().unwrap()
                .insert(path.to_string(), data.to_vec());
            true
        }
    }
}

#[path = "../kernel/src/common/users/mod.rs"]
pub mod users;

use users::*;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($name:expr, $cond:expr) => {
        if $cond { unsafe { PASS += 1 } } else {
            unsafe { FAIL += 1 }
            std::println!("FAIL {}", $name);
        }
    };
}

fn names() -> Vec<String> {
    list_users().iter().map(|u| u.username.clone()).collect()
}
fn disk() -> String {
    String::from_utf8(fs::boot_disk::read_file("/users.txt").unwrap())
        .unwrap()
}
fn cred_field(user: &str) -> String {
    for line in disk().lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 && parts[1] == user {
            return parts[2].to_string();
        }
    }
    String::new()
}
fn lock_fields(user: &str) -> (String, String) {
    for line in disk().lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() == 10 && parts[1] == user {
            return (parts[8].to_string(), parts[9].to_string());
        }
    }
    (String::new(), String::new())
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}
/// Independent PBKDF2-HMAC-SHA256 recomputation, to pin
/// the stored credential format/algorithm from outside.
fn pbkdf2(pw: &[u8], salt: &[u8], iters: u32) -> [u8; 32] {
    fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            k[..32].copy_from_slice(&crypto::sha256::hash(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut ip = [0u8; 64];
        let mut op = [0u8; 64];
        for i in 0..64 {
            ip[i] = k[i] ^ 0x36;
            op[i] = k[i] ^ 0x5c;
        }
        let mut h = crypto::sha256::Sha256::new();
        h.update(&ip);
        h.update(msg);
        let inner = h.finalize();
        let mut h = crypto::sha256::Sha256::new();
        h.update(&op);
        h.update(&inner);
        h.finalize()
    }
    let mut msg = salt.to_vec();
    msg.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac(pw, &msg);
    let mut out = u;
    for _ in 1..iters {
        u = hmac(pw, &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

const T0: u64 = 1_767_000_000; // fixed wall clock for tests

fn main() {
    fs::boot_disk::reset();
    drivers::timer::set(T0, 0);

    // --- No defaults: empty manager, setup required.
    init();
    check!("no-default-accounts", names().is_empty() && !has_users());
    check!("admin-admin-dead", login("admin", "admin").is_none());
    check!("user-user-dead", login("user", "user").is_none());

    // --- replace_all refused until setup is armed,
    // and refused again once setup has completed.
    check!("replace-unarmed-refused",
        replace_all_with_admin("jeff", "jeffpass1")
            == Err(UserError::PermissionDenied));
    check!("still-no-accounts", !has_users());
    check!("begin-setup-no-session", begin_setup());
    check!("replace-armed-ok",
        replace_all_with_admin("jeff", "jeffpass1") == Ok(1000));
    check!("setup-created-admin", names() == vec!["jeff"] && has_users());
    check!("replace-after-setup-refused",
        replace_all_with_admin("mallory", "mallorypass")
            == Err(UserError::PermissionDenied));
    check!("account-unchanged", names() == vec!["jeff"]);
    let s = login("jeff", "jeffpass1").unwrap();
    check!("admin-login", current_user().map(|u| u.is_admin) == Some(true));
    check!("logout", logout(s));

    // --- Stored credential is v2 PBKDF2, verifiable
    // independently; salt 16 bytes, iterations stored.
    let cred = cred_field("jeff");
    let f: Vec<&str> = cred.split('$').collect();
    check!("cred-v2-shape", f.len() == 4 && f[0] == "v2");
    check!("cred-iterations", f[1] == PASSWORD_ITERATIONS.to_string());
    check!("cred-salt-16-bytes", f[2].len() == 32);
    check!("cred-hash-32-bytes", f[3].len() == 64);
    check!("cred-pbkdf2-verifies",
        pbkdf2(b"jeffpass1", &unhex(f[2]), PASSWORD_ITERATIONS)
            .iter().map(|b| format!("{:02x}", b)).collect::<String>()
            == f[3]);
    check!("cred-not-legacy-hash",
        cred != crypto::sha256::hash(b"jeffpass1WebbOS")
            .iter().map(|b| format!("{:02x}", b)).collect::<String>());

    // --- Hashes not exposed: Debug redacts them.
    // (The fields are also private: reading
    // list_users()[0].password_hash no longer compiles
    // outside the users module.)
    let dbg = format!("{:?}", list_users());
    check!("debug-no-hash", !dbg.contains(f[3]));
    check!("debug-no-salt", !dbg.contains(f[2]));
    check!("debug-has-username", dbg.contains("jeff"));

    // --- Same password, different salts/hashes.
    check!("create-twin1", create_user("twin1", "samepass", false).is_ok());
    check!("create-twin2", create_user("twin2", "samepass", false).is_ok());
    check!("salts-differ", cred_field("twin1") != cred_field("twin2"));
    check!("twin1-login",
        login("twin1", "samepass").map(|s| logout(s)) == Some(true));
    check!("twin2-login",
        login("twin2", "samepass").map(|s| logout(s)) == Some(true));

    // --- Normal user cannot arm setup or replace all.
    let s = login("twin1", "samepass").unwrap();
    check!("normal-begin-setup-refused", !begin_setup());
    check!("normal-replace-refused",
        replace_all_with_admin("mallory", "mallorypass")
            == Err(UserError::PermissionDenied));
    check!("normal-create-blocked",
        create_user("mallory", "mallorypass", true)
            == Err(UserError::PermissionDenied));
    check!("logout-twin1", logout(s));

    // --- Lockout boundary: 4 failures (limit-1) still
    // allow the correct password, which resets the count.
    for _ in 0..4 {
        check!("fail-under-limit", login("twin2", "wrongpass").is_none());
    }
    check!("not-locked-at-4", lockout_remaining_secs("twin2") == 0);
    check!("correct-at-4-works",
        login("twin2", "samepass").map(|s| logout(s)) == Some(true));
    check!("count-reset-on-success", lock_fields("twin2").0 == "0");

    // --- 5 failures (limit) lock for one hour; the
    // correct password is refused; a 6th attempt
    // (limit+1) does not extend the lock.
    for _ in 0..5 {
        check!("fail-to-limit", login("twin2", "wrongpass").is_none());
    }
    let remaining = lockout_remaining_secs("twin2");
    check!("locked-at-5", remaining > 0 && remaining <= LOCKOUT_SECS);
    check!("correct-refused-while-locked",
        login("twin2", "samepass").is_none());
    check!("lock-persisted",
        lock_fields("twin2")
            == ("5".to_string(), (T0 + LOCKOUT_SECS).to_string()));
    check!("sixth-attempt-no-extend",
        login("twin2", "wrongpass").is_none()
            && lock_fields("twin2").1 == (T0 + LOCKOUT_SECS).to_string());
    check!("other-account-unaffected",
        login("twin1", "samepass").map(|s| logout(s)) == Some(true));

    // --- Lockout survives a reboot (reload from disk).
    init();
    check!("locked-after-reboot", lockout_remaining_secs("twin2") > 0);
    check!("correct-refused-after-reboot",
        login("twin2", "samepass").is_none());

    // --- Expiry boundary: 3599s still locked, at
    // exactly 3600s the correct password works and the
    // counters clear.
    drivers::timer::advance_secs(LOCKOUT_SECS - 1);
    check!("locked-at-3599", login("twin2", "samepass").is_none());
    drivers::timer::advance_secs(1);
    check!("unlocked-at-3600",
        login("twin2", "samepass").map(|s| logout(s)) == Some(true));
    check!("counters-cleared-at-expiry",
        lock_fields("twin2") == ("0".to_string(), "0".to_string()));

    // --- Failure count persists across reboot too:
    // 3 + reboot + 2 = locked.
    for _ in 0..3 {
        let _ = login("twin2", "wrongpass");
    }
    init();
    for _ in 0..2 {
        let _ = login("twin2", "wrongpass");
    }
    check!("count-persisted-to-lock", lockout_remaining_secs("twin2") > 0);
    drivers::timer::advance_secs(LOCKOUT_SECS + 1);
    check!("unlock-again",
        login("twin2", "samepass").map(|s| logout(s)) == Some(true));

    // --- No wall clock (Pi before NTP): lock runs on
    // monotonic uptime and a reboot re-runs the hour
    // rather than clearing it.
    drivers::timer::set(0, 0);
    for _ in 0..5 {
        let _ = login("twin2", "wrongpass");
    }
    check!("locked-no-clock", lockout_remaining_secs("twin2") > 0);
    check!("correct-refused-no-clock",
        login("twin2", "samepass").is_none());
    drivers::timer::set(0, 0); // reboot: uptime resets
    init();
    check!("locked-after-reboot-no-clock",
        lockout_remaining_secs("twin2") > 0);
    drivers::timer::advance_secs(LOCKOUT_SECS - 1);
    check!("locked-no-clock-3599", login("twin2", "samepass").is_none());
    drivers::timer::advance_secs(1);
    check!("unlocked-no-clock-3600",
        login("twin2", "samepass").map(|s| logout(s)) == Some(true));
    drivers::timer::set(T0 + 100_000, 0);

    // --- Admin password reset clears a lockout.
    for _ in 0..5 {
        let _ = login("twin2", "wrongpass");
    }
    check!("locked-before-reset", lockout_remaining_secs("twin2") > 0);
    let twin2_id = list_users().iter()
        .find(|u| u.username == "twin2").unwrap().id;
    check!("change-password", change_password(twin2_id, "newpass99").is_ok());
    check!("reset-clears-lock", lockout_remaining_secs("twin2") == 0);
    check!("new-password-works",
        login("twin2", "newpass99").map(|s| logout(s)) == Some(true));
    check!("old-password-dead", login("twin2", "samepass").is_none());

    // --- Legacy credential: 8-field line, bare hash.
    // Logs in, upgrades to v2, keeps working.
    let legacy = crypto::sha256::hash(b"legacypassWebbOS")
        .iter().map(|b| format!("{:02x}", b)).collect::<String>();
    let line = format!(
        "2000:legacy:{}:1:1:/home/legacy:/bin/shell:\n", legacy);
    fs::boot_disk::write_file("/users.txt", line.as_bytes());
    init();
    check!("legacy-loaded", names() == vec!["legacy"]);
    check!("legacy-wrong-refused", login("legacy", "nopepass").is_none());
    check!("legacy-login",
        login("legacy", "legacypass").map(|s| logout(s)) == Some(true));
    check!("legacy-upgraded", cred_field("legacy").starts_with("v2$"));
    check!("legacy-login-after-upgrade",
        login("legacy", "legacypass").map(|s| logout(s)) == Some(true));
    let legacy_cred = cred_field("legacy");

    // --- Corrupt v2 lines are skipped, not weakened:
    // iterations 0, absurd, and u32::MAX.
    for (name, iters) in [("zero", "0"), ("absurd", "10000001"),
                          ("max", "4294967295")] {
        let line = format!(
            "2001:{}:v2${}${}${}:0:1:/home/{}:/bin/shell::0:0\n",
            name, iters, "00".repeat(16), "00".repeat(32), name);
        fs::boot_disk::write_file("/users.txt", line.as_bytes());
        init();
        check!(&format!("corrupt-iters-{}-skipped", name),
            names() == vec!["legacy"]);
    }

    // --- Storage-type extremes in persisted lockout
    // state: locked_until = u64::MAX is capped at one
    // hour; failed = u32::MAX with an expired lock
    // resets instead of panicking.
    let line = format!(
        "2000:legacy:{}:1:1:/home/legacy:/bin/shell::5:{}\n",
        legacy_cred, u64::MAX);
    fs::boot_disk::write_file("/users.txt", line.as_bytes());
    init();
    let r = lockout_remaining_secs("legacy");
    check!("locked-until-max-capped", r > 0 && r <= LOCKOUT_SECS);
    drivers::timer::advance_secs(LOCKOUT_SECS);
    check!("locked-until-max-expires",
        login("legacy", "legacypass").map(|s| logout(s)) == Some(true));
    let line = format!(
        "2000:legacy:{}:1:1:/home/legacy:/bin/shell::{}:1\n",
        legacy_cred, u32::MAX);
    fs::boot_disk::write_file("/users.txt", line.as_bytes());
    init();
    check!("failed-max-expired-resets",
        login("legacy", "legacypass").map(|s| logout(s)) == Some(true));

    // --- Username/password boundaries (as round 27),
    // now through the armed setup gate as well.
    check!("username-31", create_user(&"a".repeat(31), "pass1234", false).is_ok());
    check!("username-32", create_user(&"b".repeat(32), "pass1234", false).is_ok());
    check!("username-33",
        create_user(&"c".repeat(33), "pass1234", false)
            == Err(UserError::InvalidUsername));
    check!("password-3",
        create_user("pw3", "abc", false) == Err(UserError::WeakPassword));
    check!("password-4", create_user("pw4", "abcd", false).is_ok());
    check!("password-5", create_user("pw5", "abcde", false).is_ok());

    // --- Seeded random: 3 good, 2 above, 2 below.
    let mut seed: u64 = 0x29_2026_1221;
    let mut rnd = move || {
        seed = seed.wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) as u32
    };
    for i in 0..3 {
        let ulen = 1 + (rnd() % 32) as usize;
        let plen = 4 + (rnd() % 40) as usize;
        let name = format!("r{}{}", i, "u".repeat(ulen.saturating_sub(2)));
        let pw = "q".repeat(plen);
        check!(&format!("random-good-{}", i),
            create_user(&name, &pw, false).is_ok());
        check!(&format!("random-login-{}", i),
            login(&name, &pw).map(|s| logout(s)) == Some(true));
        check!(&format!("random-wrong-{}", i),
            login(&name, "wrongpass").is_none());
    }
    for i in 0..2 {
        let ulen = 33 + (rnd() % 100) as usize;
        check!(&format!("random-above-{}", i),
            create_user(&"z".repeat(ulen), "pass1234", false)
                == Err(UserError::InvalidUsername));
        let plen = (rnd() % 4) as usize;
        check!(&format!("random-below-{}", i),
            create_user(&format!("below{}", i), &"q".repeat(plen), false)
                == Err(UserError::WeakPassword));
    }

    // --- API type extremes.
    check!("delete-0", delete_user(0) == Err(UserError::UserNotFound));
    check!("delete-half",
        delete_user(u32::MAX / 2) == Err(UserError::UserNotFound));
    check!("delete-max",
        delete_user(u32::MAX) == Err(UserError::UserNotFound));
    check!("logout-0", !logout(0));
    check!("logout-half", !logout(u64::MAX / 2));
    check!("logout-max", !logout(u64::MAX));
    check!("lockout-unknown-user", lockout_remaining_secs("ghost") == 0);

    unsafe {
        std::println!("r29 users host test: {}/{} passed",
            PASS, PASS + FAIL);
        if FAIL > 0 { std::process::exit(1) }
    }
}
