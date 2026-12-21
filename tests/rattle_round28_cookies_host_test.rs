//! Host regression tests for the Rattle round 28
//! cookies bug merge-back. Each bug was reproduced
//! pre-fix in stripped Rust with overflow-checks on:
//!   1. Expires with a huge hour (9999999999999999:28:00)
//!      overflowed `hh * 3600` and panicked -- a
//!      server-controlled crash. 99:99:99, a missing day
//!      (taken from the hour) and 31 Feb were accepted.
//!      Now the time fields are range-checked, the time
//!      span is blanked before the day/year scan, and
//!      the day must exist in the month; an invalid date
//!      ignores the attribute (session cookie, RFC
//!      6265bis), never persisted.
//!   2. Domain=com / Domain=co.uk / Domain=github.io
//!      supercookies were accepted and sent to sibling
//!      sites. Public-suffix Domains are rejected now.
//!   3. __Secure- / __Host- name prefixes were not
//!      enforced. They are now (Secure; plus explicit
//!      Path=/ and no Domain for __Host-).
//!   4. Cookie names with spaces/CR/LF and values with
//!      CR/LF were stored and emitted verbatim in the
//!      outgoing Cookie header (injection). Names must
//!      be RFC 7230 tokens, values control-free now.
//!   5. Secure cookies set from http://localhost were
//!      stored but never sent. Localhost/127.0.0.1 are
//!      sent their Secure cookies over http now.
//!   6. load() trusted /COOKIES.TXT: 501 entries loaded
//!      past the 200 cap, duplicates kept, %-escaped
//!      CR/LF names accepted. Cap, dedupe and the same
//!      name/value validation apply at load now.
//!
//! The real kernel module is included with host stubs
//! for spin, the wall clock, the boot disk and the
//! system broker.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round28_cookies_host_test.rs \
//!     -o /tmp/r28_cookies_test && /tmp/r28_cookies_test
//!
//! Boundary method (Jeff): limit-1/limit/limit+1, ~3
//! seeded-random in range, 2 above, 2 below,
//! storage-type boundaries and halfway points.
//! Sequential main: the jar is a global, as in the
//! kernel.

extern crate alloc;
extern crate self as spin;
pub use spin_stub::Mutex;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}

mod spin_stub {
    pub struct Mutex<T>(std::sync::Mutex<T>);
    impl<T> Mutex<T> {
        pub const fn new(v: T) -> Self {
            Self(std::sync::Mutex::new(v))
        }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap()
        }
    }
}

pub mod drivers {
    pub mod timer {
        use std::sync::Mutex;
        static WALL: Mutex<Option<u64>> = Mutex::new(None);
        pub fn wall_clock_unix() -> Option<u64> {
            *WALL.lock().unwrap()
        }
        pub fn set_wall(v: Option<u64>) {
            *WALL.lock().unwrap() = v;
        }
    }
}

pub mod fs {
    pub mod boot_disk {
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        static FILES: Mutex<BTreeMap<String, Vec<u8>>> =
            Mutex::new(BTreeMap::new());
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
        pub fn set_file(path: &str, data: Vec<u8>) {
            FILES.lock().unwrap().insert(path.to_string(), data);
        }
    }
}

pub mod platform {
    pub mod permissions {
        pub fn with_system_broker<F: FnOnce() -> R, R>(f: F) -> R {
            f()
        }
    }
}

pub mod http {
    // Shape/parse as kernel net/http/mod.rs Url.
    #[derive(Debug, Clone)]
    pub struct Url {
        pub scheme: String,
        pub host: String,
        pub port: u16,
        pub path: String,
        pub query: String,
    }
    #[derive(Debug)]
    pub struct InvalidUrl;
    impl Url {
        pub fn parse(url: &str) -> Result<Self, InvalidUrl> {
            let scheme_end = url.find("://").ok_or(InvalidUrl)?;
            let scheme = url[..scheme_end].to_string();
            let rest = &url[scheme_end + 3..];
            let (host_port, path_query) = match rest.find('/') {
                Some(pos) => (&rest[..pos], &rest[pos..]),
                None => (rest, "/"),
            };
            let (host, port) = match host_port.find(':') {
                Some(pos) => (
                    host_port[..pos].to_string(),
                    host_port[pos + 1..].parse().map_err(|_| InvalidUrl)?,
                ),
                None => {
                    let port = match scheme.as_str() {
                        "http" => 80,
                        "https" => 443,
                        _ => return Err(InvalidUrl),
                    };
                    (host_port.to_string(), port)
                }
            };
            let (path, query) = match path_query.find('?') {
                Some(pos) => (
                    path_query[..pos].to_string(),
                    path_query[pos + 1..].to_string(),
                ),
                None => (path_query.to_string(), String::new()),
            };
            Ok(Self { scheme, host, port, path, query })
        }
    }

}

// cookies.rs does `use super::Url`, so Url is re-exported
// at the crate root, its parent module here.
pub use http::Url;
#[path = "../kernel/src/common/net/http/cookies.rs"]
pub mod cookies;

use cookies::*;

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

fn url(s: &str) -> Url {
    Url::parse(s).unwrap()
}
fn ctx<'a>(part: &'a str) -> RequestContext<'a> {
    RequestContext {
        initiator: None,
        top_level: true,
        method_safe: true,
        partition: part,
    }
}
fn header(s: &str) -> String {
    header_for(&url(s), &ctx("browser")).unwrap_or_default()
}
fn doc(s: &str) -> String {
    document_cookie(s, "browser")
}

fn main() {
    drivers::timer::set_wall(Some(1_800_000_000));
    // Bug 6: load cap/dedupe/validation. 500 entries +
    // a duplicate of c0 (evicted by then, so it lands as
    // a fresh entry) + a CR/LF name.
    let mut seed = String::new();
    for i in 0..500 {
        seed.push_str(&format!(
            "c{}\tv\texample.com\t1\t/\t1900000000\t0\t0\tlax\tbrowser\n",
            i
        ));
    }
    seed.push_str(
        "c0\tdupe\texample.com\t1\t/\t1900000000\t0\t0\tlax\tbrowser\n",
    );
    seed.push_str(
        "bad%0D%0AInjected\tv\texample.com\t1\t/\t1900000000\t0\t0\tlax\tbrowser\n",
    );
    fs::boot_disk::set_file("/COOKIES.TXT", seed.into_bytes());
    check!("load capped at 200", count() == 200);
    check!("load kept newest", header("https://example.com/").contains("c499=v"));
    check!("load evicted oldest", !header("https://example.com/").contains("c1=v"));
    check!("load crlf name rejected", !header("https://example.com/").contains("Injected"));

    // Bug 1: Expires. Invalid date -> session cookie,
    // no panic, not persisted.
    for (name, date) in [
        ("hugehour", "Wed, 21 Oct 2099 9999999999999999:28:00 GMT"),
        ("t99", "Wed, 21 Oct 2099 99:99:99 GMT"),
        ("h24", "Wed, 21 Oct 2099 24:00:00 GMT"),
        ("noday", "Oct 2099 07:28:00 GMT"),
        ("feb31", "Mon, 31 Feb 2099 07:28:00 GMT"),
    ] {
        store_from_response(
            &url("https://exp.example/"),
            &[format!("{}=1; Expires={}; Path=/", name, date)],
            "browser",
        );
        check!(&format!("expires {} session", name),
            doc("https://exp.example/").contains(&format!("{}=", name)));
    }
    let persisted =
        String::from_utf8(fs::boot_disk::read_file("/COOKIES.TXT").unwrap())
            .unwrap();
    check!("invalid expires not persisted", !persisted.contains("hugehour\t"));
    // Valid boundaries persist: 23:59:59, leap day.
    store_from_response(
        &url("https://exp.example/"),
        &["leap=1; Expires=Sat, 29 Feb 2096 23:59:59 GMT; Path=/".to_string()],
        "browser",
    );
    let persisted =
        String::from_utf8(fs::boot_disk::read_file("/COOKIES.TXT").unwrap())
            .unwrap();
    check!("leap day persisted", persisted.contains("leap\t"));

    // Bug 2: supercookies.
    store_from_response(&url("https://example.com/"),
        &["tld=1; Domain=com; Path=/".to_string()], "browser");
    check!("Domain=com rejected", !header("https://victim.com/").contains("tld="));
    store_from_response(&url("https://example.co.uk/"),
        &["super=1; Domain=co.uk; Path=/".to_string()], "browser");
    check!("Domain=co.uk rejected", !header("https://victim.co.uk/").contains("super="));
    store_from_response(&url("https://www.example.co.uk/"),
        &["reg=1; Domain=example.co.uk; Path=/".to_string()], "browser");
    check!("Domain=example.co.uk ok",
        header("https://other.example.co.uk/").contains("reg=1"));

    // Bug 3: prefixes.
    store_from_response(&url("http://example.com/"),
        &["__Secure-x=1; Path=/".to_string()], "browser");
    check!("__Secure- insecure rejected", !doc("http://example.com/").contains("__Secure-x="));
    store_from_response(&url("https://example.com/"),
        &["__Host-y=1; Secure; Path=/".to_string()], "browser");
    check!("__Host- compliant ok", doc("https://example.com/").contains("__Host-y=1"));
    store_from_response(&url("https://sub.example.com/"),
        &["__Host-z=1; Secure; Path=/; Domain=example.com".to_string()], "browser");
    check!("__Host- Domain rejected", !doc("https://example.com/").contains("__Host-z="));

    // Bug 4: injection.
    set_document_cookie("https://example.com/", "bad\r\nInjected: 1=v; Path=/", "browser");
    set_document_cookie("https://example.com/", "badval=a\r\nInjected: 1; Path=/", "browser");
    store_from_response(&url("https://example.com/"),
        &["a b=1; Path=/".to_string()], "browser");
    check!("crlf/space rejected",
        !header("https://example.com/").contains("Injected")
            && !doc("https://example.com/").contains("a b="));

    // Bug 5: Secure localhost sent.
    store_from_response(&url("http://localhost/"),
        &["lh=1; Secure; Path=/".to_string()], "browser");
    check!("secure localhost sent", header("http://localhost/").contains("lh=1"));

    // Jeff boundaries: pair total 4095/4096/4097,
    // seeded-random 3 in / 2 above / 2 below, Max-Age
    // i64 extremes and halfway.
    let mut seed: u64 = 0x28_2026_1221;
    let mut rnd = move || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) as usize
    };
    let mut totals: Vec<usize> = vec![4095, 4096, 4097];
    for _ in 0..3 { totals.push(100 + rnd() % 3900); }
    for _ in 0..2 { totals.push(4097 + rnd() % 5000); }
    for _ in 0..2 { totals.push(2 + rnd() % 90); }
    for (idx, total) in totals.iter().enumerate() {
        let name = format!("pair{}", idx);
        store_from_response(
            &url("https://pair.example/"),
            &[format!("{}={}; Path=/", name, "x".repeat(total - name.len()))],
            "browser",
        );
        check!(&format!("pair total {}", total),
            doc("https://pair.example/").contains(&format!("{}=", name))
                == (*total <= 4096));
    }
    store_from_response(&url("https://example.com/"),
        &[format!("mamax=1; Max-Age={}; Path=/", i64::MAX)], "browser");
    check!("max-age i64::MAX", doc("https://example.com/").contains("mamax="));
    store_from_response(&url("https://example.com/"),
        &[format!("mamax=; Max-Age={}; Path=/", i64::MIN)], "browser");
    check!("max-age i64::MIN deletes", !doc("https://example.com/").contains("mamax="));
    store_from_response(&url("https://example.com/"),
        &[format!("mahalf=1; Max-Age={}; Path=/", i64::MAX / 2)], "browser");
    check!("max-age halfway", doc("https://example.com/").contains("mahalf="));
    check!("jar still capped", count() <= 200);

    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 {
        std::process::exit(1);
    }
}
