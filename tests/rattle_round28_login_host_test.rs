//! Host regression tests for the Rattle round 28
//! login-screen bug merge-back:
//!   card-origin subtraction overflowed when the
//!   VESA dims cast to negative i32 (width/height
//!   >= 2^31): `(screen_w - 400) / 2` panicked
//!   under overflow-checks in draw() and
//!   redraw_fields(). Saturating now; in-domain
//!   origins are unchanged. The dead gradient/logo/
//!   input/button helpers got the same saturating
//!   treatment and interpolate_color clamps t to
//!   [0, 1] (NaN -> 0) instead of wrapping garbage
//!   into the alpha byte -- private and unreachable
//!   from here, so those are verified by reading,
//!   not exercised below.
//! The origin panic was reproduced pre-fix in the
//! Rattle component's stripped-Rust differential
//! (overflow-checks on) before fixing.
//!
//! NOT fixed here (authentication policy, Jeff's
//! call, pinned in the Rattle component README/
//! tests and below): no attempt limit/lockout in
//! this file, username+password retained in the
//! global after a successful login until the next
//! show(), Ctrl-X clears the password without
//! copying, selection carries across Enter from
//! username to password, Escape leaves the error
//! standing, ASCII-only 32-char fields, username
//! passed untrimmed. No screenlock added (future
//! work).
//!
//! The real kernel module is included with host
//! stubs for spin/lazy_static/vesa/desktop/
//! wallpaper/platform.
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round28_login_host_test.rs \
//!     -o /tmp/r28_login_test && /tmp/r28_login_test
//!
//! Boundary method (Jeff): limit-1/limit/limit+1,
//! seeded-random lengths, storage-type extremes.
//! Sequential main: the login screen is a global,
//! as in the kernel; show() re-seeds it.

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

pub mod drivers {
    pub mod vesa {
        pub mod colors {
            pub const WHITE: u32 = 0xFFFFFFFF;
        }

        #[derive(Clone, Copy)]
        pub struct VesaInfo {
            pub width: u32,
            pub height: u32,
        }

        pub struct VesaDriver {
            initialized: bool,
            info: VesaInfo,
            log: Vec<String>,
        }

        impl VesaDriver {
            pub fn is_initialized(&self) -> bool {
                self.initialized
            }
            pub fn info(&self) -> VesaInfo {
                self.info
            }
            pub fn begin_frame(&mut self) {
                self.log.push("begin_frame".to_string());
            }
            pub fn present(&mut self) {
                self.log.push("present".to_string());
            }
            pub fn clear(&mut self, color: u32) {
                self.log.push(format!("clear {}", color));
            }
            pub fn fill_rect(&mut self, x: i32, y: i32, w: u32, h: u32, color: u32) {
                self.log.push(format!("fill_rect {} {} {} {} {}", x, y, w, h, color));
            }
            pub fn draw_rect(&mut self, x: i32, y: i32, w: u32, h: u32, color: u32) {
                self.log.push(format!("draw_rect {} {} {} {} {}", x, y, w, h, color));
            }
            pub fn draw_text_prop(&mut self, text: &str, x: i32, y: i32,
                                  color: u32, scale: u32) {
                self.log.push(format!("text {:?} {} {} {} {}", text, x, y, color, scale));
            }
            pub fn hline(&mut self, x: i32, y: i32, w: u32, color: u32) {
                self.log.push(format!("hline {} {} {} {}", x, y, w, color));
            }
            pub fn vline(&mut self, x: i32, y: i32, h: u32, color: u32) {
                self.log.push(format!("vline {} {} {} {}", x, y, h, color));
            }
            pub fn draw_circle(&mut self, cx: i32, cy: i32, r: i32, color: u32) {
                self.log.push(format!("circle {} {} {} {}", cx, cy, r, color));
            }
        }

        static DRIVER: crate::spin_stub::Mutex<VesaDriver> =
            crate::spin_stub::Mutex::new(VesaDriver {
                initialized: false,
                info: VesaInfo { width: 0, height: 0 },
                log: Vec::new(),
            });

        pub fn driver() -> &'static crate::spin_stub::Mutex<VesaDriver> {
            &DRIVER
        }

        pub fn set_mode(initialized: bool, width: u32, height: u32) {
            let mut d = DRIVER.lock();
            d.initialized = initialized;
            d.info = VesaInfo { width, height };
        }
        pub fn take_log() -> Vec<String> {
            std::mem::take(&mut DRIVER.lock().log)
        }
        pub fn reset() {
            let mut d = DRIVER.lock();
            d.initialized = false;
            d.info = VesaInfo { width: 0, height: 0 };
            d.log.clear();
        }
    }
}

pub mod bundle2 {
    pub mod wallpaper {
        use std::sync::Mutex;
        static DRAWS: Mutex<bool> = Mutex::new(false);
        pub fn draw(_driver: &mut crate::drivers::vesa::VesaDriver) -> bool {
            *DRAWS.lock().unwrap()
        }
        pub fn set_draws(v: bool) {
            *DRAWS.lock().unwrap() = v;
        }
    }
}

pub mod platform {
    use std::sync::Mutex;
    pub fn message(key: &str) -> &'static str {
        match key {
            "username" => "username",
            "password" => "password",
            "login" => "login",
            "incorrect_login" => "incorrect_login",
            _ => "unknown_key",
        }
    }
    static CLIPBOARD: Mutex<String> = Mutex::new(String::new());
    pub fn clipboard_set(text: &str) -> usize {
        let mut c = CLIPBOARD.lock().unwrap();
        *c = text.to_string();
        c.len()
    }
    pub fn clipboard_get() -> String {
        CLIPBOARD.lock().unwrap().clone()
    }
    pub fn reset_clipboard() {
        CLIPBOARD.lock().unwrap().clear();
    }
}

pub mod desktop {
    use std::sync::Mutex;
    static VERDICT: Mutex<bool> = Mutex::new(false);
    static ATTEMPTS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
    pub fn login(username: &str, password: &str) -> bool {
        ATTEMPTS.lock().unwrap()
            .push((username.to_string(), password.to_string()));
        *VERDICT.lock().unwrap()
    }
    pub fn set_verdict(v: bool) {
        *VERDICT.lock().unwrap() = v;
    }
    pub fn attempts() -> Vec<(String, String)> {
        ATTEMPTS.lock().unwrap().clone()
    }
    pub fn reset() {
        set_verdict(false);
        ATTEMPTS.lock().unwrap().clear();
    }
}

#[path = "../kernel/src/common/login_screen.rs"]
pub mod login_screen;

use login_screen::*;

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

fn log() -> Vec<String> { drivers::vesa::take_log() }
fn has(log: &[String], needle: &str) -> bool {
    log.iter().any(|l| l.contains(needle))
}
fn type_str(s: &str) {
    for b in s.bytes() { handle_key(b); }
}
fn reset_all() {
    drivers::vesa::reset();
    drivers::vesa::set_mode(true, 800, 600);
    bundle2::wallpaper::set_draws(false);
    platform::reset_clipboard();
    desktop::reset();
    let _ = log();
}

fn main() {
    // Extreme dims: origin saturates, no panic
    // (pre-fix overflow panic at >= 2^31).
    for (w, h, ox, oy) in [(800u32, 600u32, 200, 150),
                            (399, 299, 0, 0), (400, 300, 0, 0),
                            (401, 301, 0, 0), (0, 0, -200, -150),
                            (2147483647, 2147483647, 1073741623, 1073741673),
                            (2147483648, 600, 1073741623, 150),
                            (800, 2147483648, 200, 1073741673),
                            (4294967295, 4294967295, 1073741623, 1073741673),
                            (1073741824, 1073741824, 536870712, 536870762)] {
        reset_all();
        drivers::vesa::set_mode(true, w, h);
        show();
        let l = log();
        check!("card origin dims",
            has(&l, &format!("fill_rect {} {} 400 300 4294967295", ox, oy)));
        // redraw_fields path too (keystroke repaint).
        handle_key(b'a');
        let _ = log();
        hide();
    }

    // Wallpaper branch: clear only when declined.
    reset_all();
    bundle2::wallpaper::set_draws(true);
    show();
    let l = log();
    check!("wallpaper true -> no clear", !has(&l, "clear"));
    bundle2::wallpaper::set_draws(false);
    redraw();
    let l = log();
    check!("wallpaper false -> exactly one clear",
        l.iter().filter(|x| x.starts_with("clear")).count() == 1);
    hide();

    // Field lengths 31/32/33 typing and paste.
    for n in [31usize, 32, 33] {
        reset_all();
        show();
        type_str(&"u".repeat(n));
        handle_key(b'\t');
        type_str(&"p".repeat(n));
        desktop::set_verdict(true);
        check!("submit", handle_key(b'\n') == LoginAction::LoginSuccess);
        let want = n.min(32);
        check!("typing length boundary",
            desktop::attempts().last()
                == Some(&("u".repeat(want), "p".repeat(want))));
        reset_all();
        show();
        platform::clipboard_set(&"v".repeat(n));
        handle_key(22);
        handle_key(b'\t');
        desktop::set_verdict(true);
        handle_key(b'\n');
        check!("paste length boundary",
            desktop::attempts().last().map(|a| a.0.len()) == Some(want));
    }

    // Key-code boundaries.
    reset_all();
    show();
    let _ = log();
    handle_key(31);
    check!("key 31 ignored", log().is_empty());
    handle_key(32);
    handle_key(126);
    handle_key(128);
    handle_key(255);
    let l = log();
    check!("keys 32/126 typed, 128/255 ignored", has(&l, "text \" ~\" 328 282"));
    handle_key(127);
    let l = log();
    check!("key 127 backspace", has(&l, "text \" \" 328 282"));
    hide();

    // Bullets, no plaintext; untrimmed username.
    reset_all();
    show();
    type_str(" jeff ");
    handle_key(b'\t');
    type_str("secret");
    let l = log();
    check!("password bullets", has(&l, "text \"••••••\" 328 322"));
    check!("password plaintext never drawn", !has(&l, "secret"));
    desktop::set_verdict(true);
    check!("login success hides", handle_key(b'\n') == LoginAction::LoginSuccess
        && !is_visible());
    check!("username untrimmed",
        desktop::attempts().last()
            == Some(&(" jeff ".to_string(), "secret".to_string())));

    // Policy pin: no attempt limit in this file.
    reset_all();
    show();
    type_str("jeff");
    handle_key(b'\t');
    desktop::set_verdict(false);
    let mut all_failed = true;
    for _ in 0..20 {
        type_str("guess");
        if handle_key(b'\n') != LoginAction::LoginFailed { all_failed = false; }
    }
    check!("no attempt limit (pinned, Jeff's call)", all_failed);
    check!("every guess reached desktop", desktop::attempts().len() == 20);
    hide();

    std::println!("{}/{} passed", unsafe { PASS }, unsafe { PASS + FAIL });
    if unsafe { FAIL } > 0 { std::process::exit(1); }
}
