//! Host regression tests for the Rattle round 27
//! users bug merge-back:
//!   id counters overflowed: `id == u32::MAX` in
//!   /users.txt panicked init (`next_id = id + 1`),
//!   and a loaded MAX-1 made the next create panic
//!   (`next_user_id += 1`); session counter had the
//!   same shape. All saturating now (at MAX the id
//!   repeats and overwrites that account rather than
//!   wrapping or panicking -- pinned below).
//! Both panics were reproduced pre-fix in stripped
//! Rust with overflow-checks on before fixing.
//!
//! The security findings pinned at round 27
//! (replace_all_with_admin session check, defaults,
//! fast fixed-salt hashing, exposed hashes, no
//! lockout) were fixed in round 29; see
//! tests/rattle_round29_users_host_test.rs. This
//! test now creates its starting accounts through
//! the armed setup gate instead of defaults.
//!
//! The real kernel module is included with host
//! stubs for spin/lazy_static/boot_disk; sha256 is
//! the real kernel module.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_r27_users_host_test.rs \
//!     -o /tmp/r27_users_test && /tmp/r27_users_test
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
        static STATE: Mutex<u64> = Mutex::new(0x27_2026_1221);
        pub fn fill_bytes(buf: &mut [u8]) {
            let mut st = STATE.lock().unwrap();
            for b in buf.iter_mut() {
                *st ^= *st << 13;
                *st ^= *st >> 7;
                *st ^= *st << 17;
                *b = (*st >> 32) as u8;
            }
        }
    }
}

pub mod drivers {
    pub mod timer {
        pub fn wall_clock_unix() -> Option<u64> { Some(1_767_000_000) }
        pub fn elapsed_ms() -> u64 { 0 }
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}
fn names() -> Vec<String> {
    list_users().iter().map(|u| u.username.clone()).collect()
}

fn main() {
    fs::boot_disk::reset();
    init();
    check!("no-defaults-round29", names().is_empty());
    check!("begin-setup", begin_setup());
    check!("setup-admin",
        replace_all_with_admin("admin", "admin").is_ok());
    check!("create-user",
        create_user("user", "user", false).is_ok());
    check!("defaults", names() == vec!["admin", "user"]);
    check!("login-logout",
        login("admin", "admin").map(|s| logout(s)) == Some(true));

    // Username limit 32 / password minimum 4:
    // limit-1, limit, limit+1 and 3/4/5.
    check!("username-31", create_user(&"a".repeat(31), "pass1234", false).is_ok());
    check!("username-32", create_user(&"b".repeat(32), "pass1234", false).is_ok());
    check!("username-33",
        create_user(&"c".repeat(33), "pass1234", false)
            == Err(UserError::InvalidUsername));
    check!("password-3",
        create_user("pw3", "abc", false) == Err(UserError::WeakPassword));
    check!("password-4", create_user("pw4", "abcd", false).is_ok());
    check!("password-5", create_user("pw5", "abcde", false).is_ok());

    // Seeded random: 3 good, 2 above, 2 below.
    let mut seed: u64 = 0x27_2026_1221;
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

    // Storage-type extremes on the API.
    check!("delete-0", delete_user(0) == Err(UserError::UserNotFound));
    check!("delete-half",
        delete_user(u32::MAX / 2) == Err(UserError::UserNotFound));
    check!("delete-max",
        delete_user(u32::MAX) == Err(UserError::UserNotFound));
    check!("logout-0", !logout(0));
    check!("logout-half", !logout(u64::MAX / 2));
    check!("logout-max", !logout(u64::MAX));

    // The round 27 bug: load/create at u32 extremes.
    let max_hash = hex(&crypto::sha256::hash(b"maxpassWebbOS"));
    let load_one = |id: u64, name: &str| {
        let line = format!(
            "{}:{}:{}:1:1:/home/{}:/bin/shell:\n",
            id, name, max_hash, name);
        fs::boot_disk::write_file("/users.txt", line.as_bytes());
        init();
    };
    load_one(u32::MAX as u64, "maxuser");
    check!("load-max-no-panic", names() == vec!["maxuser"]
        && list_users()[0].id == u32::MAX);
    check!("login-maxuser",
        login("maxuser", "maxpass").map(|s| logout(s)) == Some(true));
    check!("create-after-max-repeats",
        create_user("overflow", "overpass", false) == Ok(u32::MAX)
        && names() == vec!["overflow"]);
    load_one((u32::MAX - 1) as u64, "near");
    check!("create-to-max-no-panic",
        create_user("atmax", "atmaxpass", false) == Ok(u32::MAX)
        && names() == vec!["near", "atmax"]);
    check!("create-at-max-repeats",
        create_user("again", "againpass", false) == Ok(u32::MAX)
        && names() == vec!["near", "again"]);
    load_one(0, "zero");
    check!("next-after-0",
        create_user("afterzero", "zeropass", false) == Ok(1000));
    load_one(1, "one");
    check!("load-1", list_users()[0].id == 1);
    load_one((u32::MAX / 2) as u64, "half");
    check!("next-after-half",
        create_user("afterhalf", "halfpass", false)
            == Ok(u32::MAX / 2 + 1));
    let before = names();
    load_one(u32::MAX as u64 + 1, "toobig");
    check!("load-above-max-skipped", names() == before);
    let neg = format!("-1:neg:{}:1:1:/home/neg:/bin/shell:\n", max_hash);
    fs::boot_disk::write_file("/users.txt", neg.as_bytes());
    init();
    check!("load-negative-skipped", names() == before);

    unsafe {
        std::println!("r27 users host test: {}/{} passed",
            PASS, PASS + FAIL);
        if FAIL > 0 { std::process::exit(1); }
    }
}
