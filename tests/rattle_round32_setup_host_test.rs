//! Host regression tests for Rattle round 32 setup.
//! LENAOS-LINK: 340d4d37-eb60-5566-a8a4-520d96b7e239 component=setup area=setup
//! Bugs verified pre-fix against this file (see README):
//!  - hostname/timezone/welcome on an Absent image wrote
//!    state=done with no admin (legacy accounts stayed
//!    live, wizard never ran); mutating setup commands
//!    had no admin-session check for a normal user.
//!  - save() wrote fields verbatim (newline injection
//!    obeyed by load); load() trusted admin/tz_offset,
//!    never recomputed a known zone's offset, missed a
//!    BOM, duplicate state= lines were last-wins, and
//!    state=done with no admin was trusted.
//!  - wizard usernames allowed '/', '..', '=' (home
//!    /home/a/b, /home/..); valid_timezone accepted
//!    "Europe/", "/London", "A//B".
//!  - run_wizard armed replace-all before prompting
//!    (an abort left it armed; no disarm API) and
//!    replaced accounts before proving SETUP.TXT was
//!    writable.
//!  - graphical geometry underflowed on screens <40px
//!    (huge u32 rects) and width as i32 wrapped.
//! Round 29 users security preserved: first-boot with
//! no accounts, begin_setup gate, replace-all only
//! while armed (stub users records the same contract).
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round32_setup_host_test.rs \
//!     -o /tmp/r32_setup && /tmp/r32_setup
//! Boundary method (Jeff): limit-1/limit/limit+1, ~3
//! seeded-random in range, 2 above, 2 below, storage
//! type boundaries (i32/u32 extremes) and halfway.

extern crate alloc;
#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}
#[macro_export]
macro_rules! print {
    ($($t:tt)*) => { std::print!($($t)*) };
}

pub mod fs {
    pub mod boot_disk {
        use std::collections::HashMap;
        use std::sync::Mutex;
        static DISK: Mutex<Option<HashMap<String, Vec<u8>>>> = Mutex::new(None);
        static WRITE_OK: Mutex<bool> = Mutex::new(true);
        pub fn read_file(path: &str) -> Option<Vec<u8>> {
            DISK.lock().unwrap().as_ref()?.get(path).cloned()
        }
        pub fn write_file(path: &str, data: &[u8]) -> bool {
            if !*WRITE_OK.lock().unwrap() { return false; }
            DISK.lock().unwrap().get_or_insert_with(HashMap::new)
                .insert(path.into(), data.to_vec());
            true
        }
        pub fn reset() {
            *DISK.lock().unwrap() = Some(HashMap::new());
            *WRITE_OK.lock().unwrap() = true;
        }
        pub fn set_write_ok(ok: bool) { *WRITE_OK.lock().unwrap() = ok; }
    }
}

pub mod users {
    use std::sync::Mutex;
    #[derive(Debug)]
    pub enum UserError { PermissionDenied, InvalidUsername, WeakPassword }
    static CAN_ADMIN: Mutex<bool> = Mutex::new(true);
    static ARMED: Mutex<bool> = Mutex::new(false);
    static HAS: Mutex<bool> = Mutex::new(true);
    static REPLACED: Mutex<Vec<String>> = Mutex::new(Vec::new());
    pub fn session_can_administer() -> bool { *CAN_ADMIN.lock().unwrap() }
    pub fn has_users() -> bool { *HAS.lock().unwrap() }
    pub fn begin_setup() -> bool {
        if !session_can_administer() { return false; }
        *ARMED.lock().unwrap() = true;
        true
    }
    pub fn replace_all_with_admin(u: &str, p: &str) -> Result<u32, UserError> {
        if !*ARMED.lock().unwrap() { return Err(UserError::PermissionDenied); }
        if u.is_empty() || u.len() > 32 || u.contains(':') {
            return Err(UserError::InvalidUsername);
        }
        if p.len() < 4 { return Err(UserError::WeakPassword); }
        *ARMED.lock().unwrap() = false;
        *HAS.lock().unwrap() = true;
        REPLACED.lock().unwrap().push(u.into());
        Ok(1000)
    }
    pub fn reset(can_admin: bool, has: bool) {
        *CAN_ADMIN.lock().unwrap() = can_admin;
        *ARMED.lock().unwrap() = false;
        *HAS.lock().unwrap() = has;
        REPLACED.lock().unwrap().clear();
    }
    pub fn armed() -> bool { *ARMED.lock().unwrap() }
    pub fn replaced() -> Vec<String> { REPLACED.lock().unwrap().clone() }
}

pub mod platform {
    use std::sync::Mutex;
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Locale { EnGb, DeDe }
    pub struct Layout;
    impl Layout { pub fn name(&self) -> &'static str { "gb" } }
    impl Locale {
        pub const ALL: [Locale; 2] = [Locale::EnGb, Locale::DeDe];
        pub fn from_name(s: &str) -> Option<Locale> {
            match s { "en-GB" | "en" => Some(Locale::EnGb),
                      "de-DE" | "de" => Some(Locale::DeDe), _ => None }
        }
        pub fn name(&self) -> &'static str {
            match self { Locale::EnGb => "en-GB", Locale::DeDe => "de-DE" }
        }
        pub fn native_name(&self) -> &'static str {
            match self { Locale::EnGb => "English", Locale::DeDe => "Deutsch" }
        }
        pub fn index(&self) -> u32 { match self { Locale::EnGb => 0, Locale::DeDe => 1 } }
        pub fn from_index(i: u32) -> Locale {
            if i == 1 { Locale::DeDe } else { Locale::EnGb }
        }
        pub fn default_timezone(&self) -> &'static str {
            match self { Locale::EnGb => "Europe/London", Locale::DeDe => "Europe/Berlin" }
        }
        pub fn default_keyboard_layout(&self) -> Layout { Layout }
    }
    static CURRENT: Mutex<Locale> = Mutex::new(Locale::EnGb);
    static CLIP: Mutex<String> = Mutex::new(String::new());
    pub fn locale() -> Locale { *CURRENT.lock().unwrap() }
    pub fn message(_k: &str) -> &'static str { "msg" }
    pub fn apply_locale_with_defaults(l: Locale) { *CURRENT.lock().unwrap() = l; }
    pub fn clipboard_get() -> String { CLIP.lock().unwrap().clone() }
    pub fn clipboard_set(t: &str) { *CLIP.lock().unwrap() = t.into(); }
    pub fn reset() { *CURRENT.lock().unwrap() = Locale::EnGb; CLIP.lock().unwrap().clear(); }
}

pub mod drivers {
    pub mod timer { pub fn watchdog_kick() {} }
    pub mod vesa {
        use std::sync::Mutex;
        pub mod colors {
            pub const WHITE: u32 = 0xff_ffff;
            pub fn rgb(r: u8, g: u8, b: u8) -> u32 {
                ((r as u32) << 16) | ((g as u32) << 8) | b as u32
            }
        }
        pub struct Info { pub width: u32, pub height: u32 }
        pub struct Driver {
            pub initialized: bool, pub width: u32, pub height: u32,
            pub rects: Vec<(i32, i32, u32, u32)>, pub presents: u64,
        }
        impl Driver {
            const fn new() -> Self {
                Self { initialized: false, width: 1280, height: 800,
                       rects: Vec::new(), presents: 0 }
            }
            pub fn is_initialized(&self) -> bool { self.initialized }
            pub fn info(&self) -> Info { Info { width: self.width, height: self.height } }
            pub fn begin_frame(&mut self) {}
            pub fn clear(&mut self, _c: u32) {}
            pub fn fill_rect(&mut self, x: i32, y: i32, w: u32, h: u32, _c: u32) {
                self.rects.push((x, y, w, h));
            }
            pub fn draw_rect(&mut self, x: i32, y: i32, w: u32, h: u32, _c: u32) {
                self.rects.push((x, y, w, h));
            }
            pub fn draw_text_prop(&mut self, _t: &str, _x: i32, _y: i32, _c: u32, _s: i32) {}
            pub fn prop_text_width(&self, t: &str, s: i32) -> i32 {
                (t.len() as i32).saturating_mul(8).saturating_mul(s)
            }
            pub fn present(&mut self) { self.presents += 1; }
        }
        static DRIVER: Mutex<Driver> = Mutex::new(Driver::new());
        pub struct DriverLock(&'static Mutex<Driver>);
        impl DriverLock {
            pub fn lock(self) -> std::sync::MutexGuard<'static, Driver> {
                self.0.lock().unwrap()
            }
        }
        pub fn driver() -> DriverLock { DriverLock(&DRIVER) }
        pub fn reset() { *DRIVER.lock().unwrap() = Driver::new(); }
        pub fn set(on: bool, w: u32, h: u32) {
            let mut d = DRIVER.lock().unwrap();
            d.initialized = on; d.width = w; d.height = h;
        }
    }
}

pub mod console {
    use std::collections::VecDeque;
    use std::sync::Mutex;
    static Q: Mutex<VecDeque<u8>> = Mutex::new(VecDeque::new());
    pub fn getchar() -> Option<u8> { Q.lock().unwrap().pop_front() }
    pub fn feed(s: &[u8]) { Q.lock().unwrap().extend(s.iter().copied()); }
    pub fn reset() { Q.lock().unwrap().clear(); }
}

pub mod desktop {
    pub mod ui {
        pub fn draw_flag(_d: &mut crate::drivers::vesa::Driver, _x: i32, _y: i32,
                         _l: crate::platform::Locale) {}
    }
}

pub mod bundle2 {
    pub mod wallpaper { pub fn describe() -> &'static str { "off" } }
    pub mod notify { pub fn paired() -> bool { false } }
    pub mod drive { pub fn settings_value() -> &'static str { "off" } }
    pub mod smb { pub fn enabled() -> bool { false } }
    pub mod wireguard { pub fn enabled() -> bool { false } }
    pub mod touch { pub fn osk_on() -> bool { false } }
}

#[path = "../kernel/src/common/setup/mod.rs"]
pub mod setup;
use setup::*;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($n:expr, $c:expr) => {
        if $c { unsafe { PASS += 1 } }
        else { unsafe { FAIL += 1 } std::println!("FAIL {}", $n); }
    };
}

fn reset(can_admin: bool, has: bool) {
    fs::boot_disk::reset();
    users::reset(can_admin, has);
    platform::reset();
    drivers::vesa::reset();
    console::reset();
}
fn write_disk(t: &str) { assert!(fs::boot_disk::write_file(SETUP_FILE, t.as_bytes())); }
fn disk() -> Option<String> {
    fs::boot_disk::read_file(SETUP_FILE).map(|d| String::from_utf8(d).unwrap())
}
fn done_cfg() -> SetupConfig {
    SetupConfig { state: SetupState::Done, hostname: "lenaos".into(),
        locale: "en-GB".into(), timezone: "Europe/London".into(),
        tz_offset_min: 0, admin: "jeff".into(), welcome_done: false }
}
// Seeded xorshift (deterministic; Jeff boundary+random method).
fn rng(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    *state = x; x
}

fn main() {
    // --- Absent: mutating commands must not write done.
    for cmd in ["hostname newhost", "timezone Asia/Tokyo", "welcome"] {
        reset(true, true);
        handle_command(cmd);
        check!(&format!("absent-no-done:{cmd}"),
            disk().is_none() && load().state == SetupState::Absent);
    }
    reset(true, true);
    handle_command("language de");
    check!("absent-language-not-persisted",
        disk().is_none() && platform::locale() == platform::Locale::DeDe);

    // --- Normal user cannot mutate setup config.
    reset(false, true);
    write_disk("state=done\nhostname=box\nlocale=en-GB\ntimezone=UTC\ntz_offset_min=0\nadmin=jeff\nwelcome=pending\n");
    for cmd in ["hostname evil", "timezone Asia/Tokyo", "welcome",
                "language de", "reset", "run"] {
        handle_command(cmd);
        let c = load();
        check!(&format!("normal-refused:{cmd}"),
            c.state == SetupState::Done && c.hostname == "box"
            && c.timezone == "UTC" && !c.welcome_done
            && c.locale == "en-GB"
            && platform::locale() == platform::Locale::EnGb
            && users::replaced().is_empty() && !users::armed());
    }
    handle_command("status"); // read-only still works
    check!("normal-status-ok", load().hostname == "box");

    // --- save() injection / invalid fields refused, file intact.
    reset(true, true);
    write_disk("state=done\nadmin=jeff\n");
    let before = disk();
    for (name, mutate) in [
        ("admin-newline", 0), ("hostname-newline", 1), ("admin-slash", 2),
        ("admin-dotdot", 3), ("admin-eq", 4), ("done-no-admin", 5),
        ("locale-junk", 6), ("tz-junk", 7), ("offset-mismatch", 8),
        ("offset-huge", 9), ("hostname-upper", 10),
    ] {
        let mut c = done_cfg();
        match mutate {
            0 => c.admin = "x\nstate=pending".into(),
            1 => c.hostname = "a\nstate=pending".into(),
            2 => c.admin = "a/b".into(),
            3 => c.admin = "..".into(),
            4 => c.admin = "a=b".into(),
            5 => c.admin = String::new(),
            6 => c.locale = "xx-YY".into(),
            7 => c.timezone = "Europe/".into(),
            8 => { c.timezone = "Asia/Tokyo".into(); c.tz_offset_min = 0; }
            9 => { c.timezone = "Foo/Bar".into(); c.tz_offset_min = 999999; }
            _ => c.hostname = "BAD".into(),
        }
        check!(&format!("save-refused:{name}"), !save(&c) && disk() == before);
    }
    check!("save-valid-done", save(&done_cfg()) && load().admin == "jeff");
    let mut p = done_cfg();
    p.state = SetupState::Pending; p.admin = String::new();
    check!("save-pending-no-admin-ok", save(&p) && load().state == SetupState::Pending);

    // --- load(): fail-safe parsing.
    reset(true, true);
    write_disk("state=done\nhostname=box\nadmin=\n");
    check!("done-no-admin-pending", load().state == SetupState::Pending);
    write_disk("state=pending\nstate=done\nadmin=jeff\n");
    check!("dup-state-pending", load().state == SetupState::Pending);
    write_disk("state=done\nstate=done\nadmin=jeff\n");
    check!("dup-state-same-pending", load().state == SetupState::Pending);
    write_disk("\u{feff}state=done\nadmin=jeff\n");
    check!("bom-done", load().state == SetupState::Done && load().admin == "jeff");
    write_disk("state=done\nadmin=../evil\n");
    let c = load();
    check!("admin-unchecked-cleared", c.admin.is_empty() && c.state == SetupState::Pending);
    write_disk("state=done\nadmin=jeff\ntimezone=Asia/Tokyo\ntz_offset_min=0\n");
    check!("offset-recomputed", load().tz_offset_min == 540);
    write_disk("state=done\nadmin=jeff\ntimezone=Foo/Bar\ntz_offset_min=999999\n");
    check!("offset-out-of-range-zero", load().tz_offset_min == 0);
    write_disk("state=done\nadmin=jeff\ntimezone=Foo/Bar\ntz_offset_min=-720\n");
    check!("offset-min-ok", load().tz_offset_min == -720);
    write_disk("state=done\nadmin=jeff\ntimezone=Foo/Bar\ntz_offset_min=840\n");
    check!("offset-max-ok", load().tz_offset_min == 840);
    write_disk("state=done\nadmin=jeff\ntimezone=Europe/\n");
    check!("tz-trailing-slash-default", load().timezone == "UTC");
    write_disk("state=done\nadmin=jeff\ntimezone=A//B\n");
    check!("tz-double-slash-default", load().timezone == "UTC");

    // --- Jeff boundaries via save(): hostname/admin lengths
    // 0,1,31,32,33 + seeded random + type extremes (offset).
    reset(true, true);
    for (len, ok) in [(0usize, false), (1, true), (31, true), (32, true), (33, false)] {
        let mut c = done_cfg();
        c.hostname = "a".repeat(len);
        check!(&format!("hostname-len-{len}"), save(&c) == ok);
        let mut c = done_cfg();
        c.admin = "a".repeat(len);
        check!(&format!("admin-len-{len}"), save(&c) == ok);
    }
    for (len, ok) in [(47usize, true), (48, true), (49, false)] {
        // "A/" + b*(len-2): total len, unknown zone offset 0.
        let mut c = done_cfg();
        c.timezone = format!("A/{}", "b".repeat(len - 2));
        c.tz_offset_min = 0;
        check!(&format!("tz-len-{len}"), save(&c) == ok);
    }
    for (off, ok) in [(-721, false), (-720, true), (-719, true),
                      (839, true), (840, true), (841, false),
                      (i32::MIN, false), (i32::MAX, false),
                      (-1073741824, false), (1073741823, false)] {
        let mut c = done_cfg();
        c.timezone = "Foo/Bar".into();
        c.tz_offset_min = off;
        check!(&format!("offset-{off}"), save(&c) == ok);
    }
    // Seeded random hostnames/admins vs independent rule.
    let mut seed = 0x1234_5678_9abc_def1u64;
    let charset: &[u8] = b"abcXYZ019-._/= \n";
    for i in 0..60 {
        let len = (rng(&mut seed) % 40) as usize;
        let s: String = (0..len).map(|_| {
            charset[(rng(&mut seed) as usize) % charset.len()] as char
        }).collect();
        let host_ok = !s.is_empty() && s.len() <= 32
            && !s.starts_with('-') && !s.ends_with('-')
            && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        let mut c = done_cfg(); c.hostname = s.clone();
        check!(&format!("rand-host-{i}"), save(&c) == host_ok);
        let admin_ok = !s.is_empty() && s.len() <= 32
            && !s.starts_with('.') && !s.starts_with('-')
            && s != "." && s != ".."
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        let mut c = done_cfg(); c.admin = s;
        check!(&format!("rand-admin-{i}"), save(&c) == admin_ok);
    }

    // --- Wizard: abort does not arm; bad username retried;
    // unwritable disk aborts before replacing accounts.
    reset(true, true);
    write_disk("state=pending\n");
    console::feed(b"\x03");
    check!("wizard-abort-not-armed", !run_wizard() && !users::armed()
        && users::replaced().is_empty());
    reset(true, true);
    write_disk("state=pending\n");
    console::feed(b"\n\n\na/b\n..\njeff\npassword123\npassword123\n");
    check!("wizard-bad-usernames-retried", run_wizard()
        && users::replaced() == vec!["jeff".to_string()]
        && load().state == SetupState::Done && !users::armed());
    reset(true, false);
    write_disk("state=pending\n");
    fs::boot_disk::set_write_ok(false);
    console::feed(b"\n\n\njeff\npassword123\npassword123\n");
    check!("wizard-unwritable-before-replace", !run_wizard()
        && users::replaced().is_empty() && !users::armed()
        && !users::has_users());
    fs::boot_disk::set_write_ok(true);
    console::feed(b"\n\n\njeff\npassword123\npassword123\n");
    check!("wizard-redo-after-unwritable", run_wizard()
        && users::replaced() == vec!["jeff".to_string()]);
    // Normal user wizard refused before prompting/arming.
    reset(false, true);
    write_disk("state=done\nadmin=jeff\n");
    check!("wizard-normal-refused", !run_wizard() && !users::armed());

    // --- Graphical geometry: tiny/huge screens bounded.
    for (w, h) in [(0u32, 0u32), (30, 30), (39, 39), (40, 40), (41, 41),
                   (1280, 800), (u32::MAX, u32::MAX), (u32::MAX / 2, 800)] {
        reset(true, true);
        write_disk("state=pending\n");
        drivers::vesa::set(true, w, h);
        console::feed(b"\x03");
        let _ = run_wizard();
        let rects = drivers::vesa::driver().lock().rects.clone();
        check!(&format!("geometry-{w}x{h}"),
            rects.iter().all(|&(_, _, rw, rh)| rw <= 780 && rh <= 580));
    }

    unsafe {
        std::println!("setup host: {}/{} passed", PASS, PASS + FAIL);
        if FAIL > 0 { std::process::exit(1); }
    }
}
