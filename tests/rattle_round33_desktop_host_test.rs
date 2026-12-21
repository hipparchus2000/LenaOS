//! Host regression tests for the Rattle round 33
//! desktop bug merge-back (proved 80/124 at slice
//! start). GUID 835a23e0-b88b-5270-b149-26ca9c423d6e
//! (component=desktop, kernel/src/common/desktop/mod.rs
//! <-> LenaOS-Rattle components/desktop).
//!
//! Bugs reproduced pre-fix against the real module
//! (overflow-checks on), then fixed identically in
//! LenaOS mod.rs and Rattle src/lib.rt:
//!   1. HTML login page printed default admin/admin
//!      and user/user hints, although round 29 removed
//!      default accounts (first-boot setup instead).
//!   2. Desktop HTML interpolated window titles,
//!      desktop item names/paths and app
//!      names/titles/descriptions unescaped; the
//!      generated page rendered no window elements.
//!   3. Focus left other windows Focused; minimize
//!      left the minimized window active; close
//!      refocused by highest id, not highest z;
//!      maximize from minimized jumped to Maximized;
//!      launch z_index (len+1) duplicated after close.
//!   4. Logout never called users::logout (session id
//!      discarded at login), so the users session and
//!      admin flag survived desktop logout; re-login
//!      leaked the previous session; a login whose
//!      current_user was None still showed desktop.
//!   5. Hosted JS: postMessage('*') (incl. the login
//!      password), message listeners with no source
//!      check, innerHTML rendering of file/process/
//!      user data, browser iframe sandbox
//!      allow-scripts+allow-same-origin, navigation
//!      defaulting to http://, WebbBrowser title.
//!   6. next_app/window/item counters += 1 panicked
//!      (overflow-checks) or wrapped to a duplicate
//!      id at u32::MAX; focus z+1 likewise; cascade
//!      offset windows.len() as i32 * 30 overflowed
//!      for huge window counts. Dead wallpaper /
//!      taskbar_height fields removed.
//!
//! Pinned, not changed: launch_app is a trusted-
//! caller API (serial `launch` and serial `login`,
//! which bypasses desktop::login, must keep working
//! without a desktop session; the graphical
//! logged-out gate lives in desktop/ui.rs). Window
//! content in the generated page is the trusted
//! built-in app HTML, inserted raw by design; all
//! titles/names/paths/descriptions are escaped.
//! generate_html has no kernel caller today (the
//! native ui.rs desktop is what Jeff sees); the
//! page/JS fixes keep the component surface safe
//! if it is wired up again.
//!
//! The real module is included inside a desktop
//! module (tests run in-module, so private
//! DesktopManager state is reachable) with
//! host stubs for spin/lazy_static/users/ui. The
//! ui/apps/embedded_icons sibling declarations are
//! replaced/stripped by the generation recipe:
//!   sed -e 's|^pub mod ui;|pub mod ui { pub fn open_app(name: \&str) { crate::record_open(name); } }|' \
//!       -e '/^pub mod apps;/d' -e '/^pub mod embedded_icons;/d' \
//!       -e '/^\/\/!/d' \
//!       kernel/src/common/desktop/mod.rs \
//!       > tests/r33_desktop_gen.rs
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round33_desktop_host_test.rs \
//!     -o /tmp/r33_desktop_test && /tmp/r33_desktop_test
//!   rm tests/r33_desktop_gen.rs
//!
//! Boundary method (Jeff): limit-1/limit/limit+1,
//! ~3 seeded-random in range, 2 above, 2 below,
//! storage-type boundaries and halfway points.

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

/// Users boundary stub mirroring the real session
/// semantics that matter here: login creates a
/// session and sets current_user; logout removes
/// that session and clears current_user only when
/// no sessions remain.
pub mod users {
    use std::sync::Mutex;
    #[derive(Debug, Clone)]
    pub struct User {
        pub username: String,
        pub is_admin: bool,
    }
    static VERDICT: Mutex<Option<u64>> = Mutex::new(None);
    static CURRENT: Mutex<Option<User>> = Mutex::new(None);
    static SESSIONS: Mutex<Vec<u64>> = Mutex::new(Vec::new());
    static LOGOUTS: Mutex<Vec<u64>> = Mutex::new(Vec::new());
    static ATTEMPTS: Mutex<Vec<(String, String)>> =
        Mutex::new(Vec::new());
    pub fn login(username: &str, password: &str) -> Option<u64> {
        ATTEMPTS.lock().unwrap()
            .push((username.to_string(), password.to_string()));
        let verdict = *VERDICT.lock().unwrap();
        if let Some(session) = verdict {
            SESSIONS.lock().unwrap().push(session);
        }
        verdict
    }
    pub fn logout(session_id: u64) -> bool {
        LOGOUTS.lock().unwrap().push(session_id);
        let mut sessions = SESSIONS.lock().unwrap();
        if let Some(pos) = sessions.iter().position(|s| *s == session_id) {
            sessions.remove(pos);
            if sessions.is_empty() {
                *CURRENT.lock().unwrap() = None;
            }
            true
        } else {
            false
        }
    }
    pub fn current_user() -> Option<User> {
        CURRENT.lock().unwrap().clone()
    }
    pub fn set_verdict(v: Option<u64>) {
        *VERDICT.lock().unwrap() = v;
    }
    pub fn set_current(u: Option<User>) {
        *CURRENT.lock().unwrap() = u;
    }
    pub fn logouts() -> Vec<u64> {
        LOGOUTS.lock().unwrap().clone()
    }
    pub fn attempts() -> Vec<(String, String)> {
        ATTEMPTS.lock().unwrap().clone()
    }
    pub fn reset() {
        set_verdict(None);
        set_current(None);
        SESSIONS.lock().unwrap().clear();
        LOGOUTS.lock().unwrap().clear();
        ATTEMPTS.lock().unwrap().clear();
    }
}

static OPENED: std::sync::Mutex<Vec<String>> =
    std::sync::Mutex::new(Vec::new());
pub fn record_open(name: &str) {
    OPENED.lock().unwrap().push(name.to_string());
}
pub fn opened() -> Vec<String> {
    OPENED.lock().unwrap().clone()
}


static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
#[macro_export]
macro_rules! check {
    ($n:expr, $c:expr) => {
        if $c { unsafe { $crate::PASS += 1 } } else {
            unsafe { $crate::FAIL += 1 }
            std::println!("FAIL {}", $n);
        }
    };
}

pub mod desktop {
    include!("r33_desktop_gen.rs");
fn focused_count(m: &DesktopManager) -> usize {
    m.windows.values()
        .filter(|w| w.state == WindowState::Focused).count()
}
fn state_of(m: &DesktopManager, id: WindowId) -> Option<WindowState> {
    m.windows.get(&id).map(|w| w.state)
}
fn evil_app(name: &str, title: &str, desc: &str) -> Application {
    Application {
        id: 0,
        name: name.to_string(),
        title: title.to_string(),
        icon: '<',
        description: desc.to_string(),
        html_content: "<p>trusted</p>".to_string(),
        css_styles: String::new(),
        js_scripts: String::new(),
        singleton: false,
    }
}

pub fn run_tests() {
    crate::users::reset();

    // --- login page: no default credential hints ---
    let mut m = DesktopManager::new();
    let login_html = m.generate_html();
    check!("login page shown", login_html.contains("Welcome to LenaOS"));
    check!("no admin hint", !login_html.contains("admin</code>"));
    check!("no user hint", !login_html.contains("user</code>"));
    check!("no default accounts text",
        !login_html.contains("Default accounts"));
    check!("no WebbOS subtitle", !login_html.contains("Webb"));
    check!("login postMessage origin",
        login_html.contains(
            "postMessage({ type: 'login', username, password }, window.location.origin)"));
    check!("no postMessage star anywhere in login page",
        !login_html.contains(", '*')"));

    // --- builtin apps / hosted JS strings ---
    let apps = m.list_apps();
    check!("8 builtin apps", apps.len() == 8);
    check!("browser title renamed",
        apps.iter().any(|a| a.name == "browser" && a.title == "Web Browser"));
    check!("no WebbBrowser anywhere",
        apps.iter().all(|a| !a.title.contains("Webb")
            && !a.html_content.contains("Webb")
            && !a.js_scripts.contains("Webb")));
    for app in &apps {
        check!("no postMessage star in app js",
            !app.js_scripts.contains(", '*')"));
        check!("no innerHTML in app js",
            !app.js_scripts.contains("innerHTML"));
    }
    let browser = apps.iter().find(|a| a.name == "browser").unwrap();
    check!("sandbox without same-origin",
        browser.html_content.contains("sandbox=\"allow-scripts\"")
            && !browser.html_content.contains("allow-same-origin"));
    check!("https default navigation",
        browser.js_scripts.contains("'https://' + url")
            && !browser.js_scripts.contains("'http://' + url"));
    for name in ["filemanager", "notepad", "taskmanager",
                 "usermanager", "terminal", "browser"] {
        let app = apps.iter().find(|a| a.name == name).unwrap();
        check!("message listener source check",
            app.js_scripts.contains("e.source !== window.parent"));
    }

    // --- window focus/minimize/maximize/close ---
    let a = m.launch_app_by_name("notepad").unwrap();
    let b = m.launch_app_by_name("paint").unwrap();
    let c = m.launch_app_by_name("terminal").unwrap();
    check!("launch demotes previous focused", focused_count(&m) == 1
        && state_of(&m, c) == Some(WindowState::Focused)
        && state_of(&m, a) == Some(WindowState::Normal));
    check!("active is newest", m.active_window == Some(c));
    let z_a = m.windows[&a].z_index;
    let z_b = m.windows[&b].z_index;
    let z_c = m.windows[&c].z_index;
    check!("z strictly increasing on launch", z_a < z_b && z_b < z_c);
    // Close the middle window, launch again: z must
    // not duplicate the surviving maximum.
    check!("close middle", m.close_window(b));
    let d = m.launch_app_by_name("paint").unwrap();
    check!("z after close+launch exceeds old max",
        m.windows[&d].z_index > z_c);
    check!("still one focused", focused_count(&m) == 1);

    m.focus_window(a);
    check!("focus demotes others", focused_count(&m) == 1
        && state_of(&m, a) == Some(WindowState::Focused)
        && m.active_window == Some(a));
    check!("focus bumps z above all",
        m.windows[&a].z_index > m.windows[&d].z_index);
    m.focus_window(9999);
    check!("focus unknown is no-op", m.active_window == Some(a)
        && focused_count(&m) == 1);
    m.focus_window(0);
    check!("focus zero is no-op", m.active_window == Some(a));
    m.focus_window(u32::MAX);
    check!("focus MAX is no-op", m.active_window == Some(a));

    // Minimize the active window: focus passes to the
    // highest-z remaining non-minimized window.
    m.minimize_window(a);
    check!("minimized state", state_of(&m, a) == Some(WindowState::Minimized));
    check!("minimize moves active off minimized",
        m.active_window == Some(d)
            && state_of(&m, d) == Some(WindowState::Focused)
            && focused_count(&m) == 1);
    m.minimize_window(d);
    check!("minimize again refocuses next",
        m.active_window == Some(c)
            && state_of(&m, c) == Some(WindowState::Focused));
    m.minimize_window(c);
    check!("all minimized: no active, none focused",
        m.active_window.is_none() && focused_count(&m) == 0);
    m.minimize_window(4242);
    check!("minimize unknown no-op", m.active_window.is_none());

    // Singleton relaunch un-minimizes and focuses.
    let t1 = m.launch_app_by_name("taskmanager").unwrap();
    m.minimize_window(t1);
    check!("singleton minimized", state_of(&m, t1)
        == Some(WindowState::Minimized));
    let t2 = m.launch_app_by_name("taskmanager").unwrap();
    check!("singleton relaunch same window, un-minimized",
        t1 == t2 && state_of(&m, t1) == Some(WindowState::Focused)
            && m.active_window == Some(t1) && focused_count(&m) == 1);

    // Maximize cycle: Focused -> Maximized -> Focused;
    // Minimized -> Focused (restore), not Maximized.
    m.maximize_window(t1);
    check!("maximize focused", state_of(&m, t1)
        == Some(WindowState::Maximized) && m.active_window == Some(t1));
    m.focus_window(t1);
    check!("focus maximized keeps maximized",
        state_of(&m, t1) == Some(WindowState::Maximized)
            && m.active_window == Some(t1));
    m.maximize_window(t1);
    check!("maximize toggles back to focused",
        state_of(&m, t1) == Some(WindowState::Focused));
    m.minimize_window(t1);
    m.maximize_window(t1);
    check!("maximize minimized restores to focused",
        state_of(&m, t1) == Some(WindowState::Focused)
            && m.active_window == Some(t1) && focused_count(&m) == 1);
    m.maximize_window(7777);
    check!("maximize unknown no-op", m.active_window == Some(t1));

    // Close active: refocus highest z, not highest id.
    // a has the highest z (focused early, then
    // minimized); c/d/t1 ids are higher. Un-minimize
    // a via focus (z bump), focus t1 (z bump above a),
    // close t1 -> a should win over c and d.
    m.focus_window(a);
    m.focus_window(t1);
    check!("close active", m.close_window(t1));
    check!("close refocuses highest z not highest id",
        m.active_window == Some(a)
            && state_of(&m, a) == Some(WindowState::Focused)
            && focused_count(&m) == 1);
    check!("close again false", !m.close_window(t1));
    check!("close zero false", !m.close_window(0));
    check!("close MAX false", !m.close_window(u32::MAX));
    // Close everything: no active, none focused.
    for id in [a, c, d] { m.close_window(id); }
    check!("all closed clean", m.windows.is_empty()
        && m.active_window.is_none() && focused_count(&m) == 0);

    // --- escaping + window rendering ---
    let mut m2 = DesktopManager::new();
    m2.register_app(evil_app(
        "x\"><script>alert(1)</script>",
        "<b>Title</b> & \"quoted\"",
        "desc <img src=x onerror=alert(2)>"));
    m2.desktop_items.push(DesktopItem {
        id: 900,
        name: "<script>item</script>".to_string(),
        icon: '>',
        x: 1, y: 2, is_folder: false,
        path: "/tmp/\"><svg onload=alert(3)>".to_string(),
    });
    // Log in so the desktop page (not login) renders.
    crate::users::set_verdict(Some(11));
    crate::users::set_current(Some(crate::users::User {
        username: "jeff".to_string(), is_admin: true,
    }));
    check!("login for desktop page", m2.login("jeff", "secret"));
    let evil_id = m2.list_apps().iter()
        .find(|x| x.title.contains("Title")).unwrap().id;
    let w = m2.launch_app(evil_id).unwrap();
    let page = m2.generate_html();
    check!("window element rendered",
        page.contains("class=\"window\"")
            || page.contains("class=\"window "));
    check!("window content rendered (trusted app html)",
        page.contains("<p>trusted</p>"));
    check!("window title escaped",
        page.contains("&lt;b&gt;Title&lt;/b&gt; &amp; &quot;quoted&quot;"));
    check!("no raw script injection",
        !page.contains("<script>alert(1)</script>")
            && !page.contains("<script>item</script>")
            && !page.contains("<svg onload")
            && !page.contains("<img src=x onerror"));
    check!("item name escaped",
        page.contains("&lt;script&gt;item&lt;/script&gt;"));
    check!("item path attr escaped",
        page.contains("/tmp/&quot;&gt;&lt;svg"));
    check!("app name attr escaped",
        page.contains("x&quot;&gt;&lt;script&gt;"));
    check!("description escaped",
        page.contains("desc &lt;img src=x onerror=alert(2)&gt;"));
    check!("icon char escaped", page.contains("&lt;")
        && page.contains("&gt;"));
    check!("desktop page postMessage origin",
        !page.contains(", '*')")
            && page.contains("window.location.origin"));
    let _ = w;

    // --- session lifecycle ---
    // m2 holds session 11. Failed login keeps it.
    crate::users::set_verdict(None);
    check!("failed login returns false", !m2.login("jeff", "wrong"));
    check!("failed login keeps session and desktop",
        m2.current_user().is_some() && m2.showing_desktop()
            && crate::users::logouts().is_empty());
    // Re-login: old session ended, new one stored.
    crate::users::set_verdict(Some(12));
    crate::users::set_current(Some(crate::users::User {
        username: "penny".to_string(), is_admin: false,
    }));
    check!("re-login succeeds", m2.login("penny", "secret2"));
    check!("re-login logged out old session",
        crate::users::logouts() == vec![11]);
    check!("current user updated",
        m2.current_user().map(|u| u.username.as_str())
            == Some("penny"));
    // Logout ends the users session.
    m2.logout();
    check!("logout called users logout with session",
        crate::users::logouts() == vec![11, 12]);
    check!("logout clears desktop state",
        m2.current_user().is_none() && m2.showing_login()
            && m2.windows.is_empty() && m2.active_window.is_none());
    check!("users current cleared after logout",
        crate::users::current_user().is_none());
    m2.logout();
    check!("second logout does not re-logout",
        crate::users::logouts() == vec![11, 12]);
    // Login whose current_user is None fails closed
    // and ends the just-created session.
    crate::users::set_verdict(Some(13));
    crate::users::set_current(None);
    check!("login with no current user fails closed",
        !m2.login("ghost", "secret"));
    check!("ghost session ended", crate::users::logouts() == vec![11, 12, 13]);
    check!("still on login page", m2.showing_login()
        && m2.current_user().is_none());
    crate::users::reset();

    // --- counter boundaries (Jeff method) ---
    // next_app_id: MAX-1 assigns, MAX is the
    // exhausted sentinel (refused, no wrap/dup).
    let mut m3 = DesktopManager::new();
    let before = m3.applications.len();
    m3.next_app_id = u32::MAX - 1;
    m3.register_app(evil_app("last", "Last", "d"));
    check!("app id MAX-1 assigned",
        m3.applications.contains_key(&(u32::MAX - 1))
            && m3.applications.len() == before + 1);
    m3.register_app(evil_app("overflow", "Overflow", "d"));
    check!("app id exhausted refused, no wrap",
        m3.applications.len() == before + 1
            && !m3.applications.contains_key(&0)
            && !m3.applications.contains_key(&u32::MAX));
    m3.next_app_id = u32::MAX;
    m3.register_app(evil_app("overflow2", "Overflow2", "d"));
    check!("app id at MAX refused",
        m3.applications.len() == before + 1);
    // next_window_id likewise.
    m3.next_window_id = u32::MAX - 1;
    let last_w = m3.launch_app_by_name("notepad");
    check!("window id MAX-1 assigned", last_w == Some(u32::MAX - 1));
    check!("window id exhausted refused",
        m3.launch_app_by_name("paint").is_none());
    m3.next_window_id = u32::MAX;
    check!("window id at MAX refused",
        m3.launch_app_by_name("paint").is_none());
    check!("no window id 0 or MAX created",
        !m3.windows.contains_key(&0)
            && !m3.windows.contains_key(&u32::MAX));
    // Halfway / type-extreme values behave normally.
    m3.next_window_id = u32::MAX / 2;
    check!("window id halfway assigned",
        m3.launch_app_by_name("paint") == Some(u32::MAX / 2));
    // Focus z at MAX saturates instead of panicking.
    let wid = u32::MAX / 2;
    if let Some(win) = m3.windows.get_mut(&wid) {
        win.z_index = u32::MAX;
    }
    m3.focus_window(wid);
    check!("focus z saturates at MAX",
        m3.windows[&wid].z_index == u32::MAX
            && m3.active_window == Some(wid));
    // Launch with an existing MAX z saturates too.
    m3.next_window_id = 5000;
    let w2 = m3.launch_app_by_name("terminal").unwrap();
    check!("launch z saturates at MAX",
        m3.windows[&w2].z_index == u32::MAX);

    // --- seeded-random window-op invariants ---
    // Deterministic LCG; ops over a small id pool.
    let mut m4 = DesktopManager::new();
    let names = ["notepad", "paint", "terminal",
                 "taskmanager", "browser", "filemanager"];
    let mut seed: u64 = 0x33DE_5EED;
    let mut ids: Vec<WindowId> = Vec::new();
    for step in 0..300 {
        seed = seed.wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let r = (seed >> 33) as usize;
        match r % 6 {
            0 => {
                if let Some(id) =
                    m4.launch_app_by_name(names[r % names.len()]) {
                    if !ids.contains(&id) { ids.push(id); }
                }
            }
            1 => { if !ids.is_empty() {
                m4.focus_window(ids[r % ids.len()]); } }
            2 => { if !ids.is_empty() {
                m4.minimize_window(ids[r % ids.len()]); } }
            3 => { if !ids.is_empty() {
                m4.maximize_window(ids[r % ids.len()]); } }
            4 => { if !ids.is_empty() {
                let id = ids[r % ids.len()];
                if m4.close_window(id) {
                    ids.retain(|x| *x != id);
                } } }
            _ => { m4.focus_window((r % 20) as u32); }
        }
        let focused = focused_count(&m4);
        let active_ok = match m4.active_window {
            Some(id) => m4.windows.get(&id)
                .map(|w| w.state != WindowState::Minimized)
                .unwrap_or(false),
            None => m4.windows.values()
                .all(|w| w.state == WindowState::Minimized),
        };
        if focused > 1 || !active_ok {
            check!("random invariant", false);
            std::println!("  broke at step {} focused={} active={:?}",
                step, focused, m4.active_window);
            break;
        }
        if step == 299 {
            check!("random invariant 300 ops", true);
        }
    }

    // --- seeded-random escape lengths via page ---
    // Evil titles of boundary/random lengths must
    // never appear raw in the generated page.
    let mut m5 = DesktopManager::new();
    crate::users::set_verdict(Some(21));
    crate::users::set_current(Some(crate::users::User {
        username: "jeff".to_string(), is_admin: true,
    }));
    m5.login("jeff", "secret");
    for (i, len) in [0usize, 1, 2, 17, 64, 255, 1024]
        .iter().enumerate() {
        let title = format!("<x{}>", "A".repeat(*len));
        m5.register_app(evil_app(
            &format!("evil{}", i), &title, "d"));
    }
    let page5 = m5.generate_html();
    check!("random-length evil titles escaped",
        !page5.contains("<x>") && !page5.contains("<xA")
            && page5.contains("&lt;x&gt;")
            && page5.contains("&lt;xAAAA"));
    m5.logout();
    crate::users::reset();

    std::println!("PASS {} FAIL {}", unsafe { crate::PASS }, unsafe { crate::FAIL });
    if unsafe { crate::FAIL } > 0 { std::process::exit(1); }
}
}
fn main() { desktop::run_tests(); }
