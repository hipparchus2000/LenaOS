//! Host regression tests for the Rattle round 32
//! desktop-apps bug merge-back (proved 76/124 at slice
//! start). Each bug was reproduced pre-fix in stripped
//! Rust with overflow-checks on:
//!   1. term_resolve left embedded `x/../y` literal, so
//!      cd/cat/rm acted on a path the FS/write guard
//!      canonicalise differently. Now normalised.
//!   2. kill_selected reported "Killed process N" for a
//!      PID that does not exist. Now refused.
//!   3. Add-user password was retained after validation
//!      failure and counted in bytes, not chars. Now
//!      always cleared, counted in chars.
//!   4. term_history_move/term_scroll_by overflowed on
//!      extreme deltas; scrollbar/owned_bytes could
//!      overflow on extreme pos/buffers. Saturating now.
//!   5. Paint: brush size i32::MAX overflowed dx*dx and
//!      looped ~2^31; line/ellipse endpoints i32 extremes
//!      overflowed subtraction; fill/eyedropper/resize
//!      panicked on a short pixel buffer; stamp text
//!      overflowed cx on long text. Clamped/checked now.
//!   6. encode_png panicked on a short pixel buffer and
//!      overflowed h*(1+w*3) on huge dims; save_paint
//!      wrote a PPM raster shorter than its header.
//!      Padded/refused now. load_paint passed a fresh Vec
//!      to parse_ppm, defeating its buffer-reuse design.
//!   7. Stale user/job selections failed silently; dead
//!      draw_line_px removed.
//!
//! The real kernel module is included with host stubs
//! for platform/fs/users/process/scheduler/mm/drivers
//! (users stub mirrors session_can_administer).
//!   rustc -O -C overflow-checks=on --edition 2021 \
//!     tests/rattle_round32_desktop_apps_host_test.rs \
//!     -o /tmp/r32_apps_test && /tmp/r32_apps_test
//!
//! Boundary method (Jeff): limit-1/limit/limit+1, ~3
//! seeded-random in range, 2 above, 2 below,
//! storage-type boundaries and halfway points.

extern crate alloc;

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => { std::println!($($t)*) };
}

pub mod platform {
    pub fn message(key: &str) -> &'static str {
        match key {
            "notepad" => "notepad", "terminal" => "terminal",
            "task_manager" => "task_manager", "user_manager" => "user_manager",
            "paint" => "paint", "settings" => "settings",
            "brush" => "brush", "eraser" => "eraser", "fill" => "fill",
            "line" => "line", "rect" => "rect", "ellipse" => "ellipse",
            "pick" => "pick", "text" => "text",
            _ => "unknown_key",
        }
    }
    pub mod permissions {
        use std::sync::Mutex;
        static ALLOW: Mutex<bool> = Mutex::new(true);
        pub fn guard_user_write(_path: &str) -> bool { *ALLOW.lock().unwrap() }
        pub fn set_allow(v: bool) { *ALLOW.lock().unwrap() = v; }
        pub fn reset() { set_allow(true); }
    }
}
pub mod fs {
    pub mod boot_disk {
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        static FILES: Mutex<Option<BTreeMap<String, Vec<u8>>>> = Mutex::new(None);
        static DIRS: Mutex<Option<Vec<String>>> = Mutex::new(None);
        fn files() -> std::sync::MutexGuard<'static, Option<BTreeMap<String, Vec<u8>>>> {
            FILES.lock().unwrap()
        }
        pub fn reset() {
            *files() = Some(BTreeMap::new());
            *DIRS.lock().unwrap() = Some(vec!["/".to_string()]);
        }
        pub fn seed(path: &str, data: &[u8]) {
            files().get_or_insert_with(BTreeMap::new)
                .insert(path.to_string(), data.to_vec());
        }
        pub fn read_file(path: &str) -> Option<Vec<u8>> {
            files().as_ref().and_then(|f| f.get(path).cloned())
        }
        pub fn write_file(path: &str, data: &[u8]) -> bool { seed(path, data); true }
        pub fn list_dir(path: &str) -> Option<Vec<String>> {
            if !is_dir(path) { return None; }
            let prefix = if path == "/" { "/".to_string() }
                else { format!("{}/", path.trim_end_matches('/')) };
            let mut out = Vec::new();
            if let Some(f) = files().as_ref() {
                for k in f.keys() {
                    if let Some(rest) = k.strip_prefix(&prefix) {
                        if !rest.contains('/') { out.push(rest.to_string()); }
                    }
                }
            }
            Some(out)
        }
        pub fn is_dir(path: &str) -> bool {
            DIRS.lock().unwrap().as_ref()
                .map(|d| d.iter().any(|x| x == path)).unwrap_or(path == "/")
        }
        pub fn create_dir(path: &str) -> Result<(), String> {
            let mut d = DIRS.lock().unwrap();
            let d = d.get_or_insert_with(|| vec!["/".to_string()]);
            if d.iter().any(|x| x == path) { Err("exists".into()) }
            else { d.push(path.to_string()); Ok(()) }
        }
        pub fn delete_file(path: &str) -> bool {
            files().as_mut().map(|f| f.remove(path).is_some()).unwrap_or(false)
        }
        pub fn copy_file(a: &str, b: &str) -> Result<(), String> {
            match read_file(a) { Some(d) => { seed(b, &d); Ok(()) }
                None => Err("not found".into()) }
        }
        pub fn rename_file(a: &str, b: &str) -> Result<(), String> {
            copy_file(a, b)?; delete_file(a); Ok(())
        }
    }
}
pub mod users {
    use std::sync::Mutex;
    #[derive(Debug, Clone)]
    pub struct User { pub id: u32, pub username: String,
        pub is_admin: bool, pub is_active: bool }
    #[derive(Debug)]
    pub enum UserError { NotFound, Exists, PermissionDenied }
    static USERS: Mutex<Option<Vec<User>>> = Mutex::new(None);
    static CURRENT: Mutex<Option<User>> = Mutex::new(None);
    pub fn reset() {
        *USERS.lock().unwrap() = Some(vec![User { id: 1,
            username: "jeff".into(), is_admin: true, is_active: true }]);
        *CURRENT.lock().unwrap() = Some(User { id: 1,
            username: "jeff".into(), is_admin: true, is_active: true });
    }
    pub fn list_users() -> Vec<User> { USERS.lock().unwrap().clone().unwrap_or_default() }
    pub fn current_user() -> Option<User> { CURRENT.lock().unwrap().clone() }
    pub fn set_current(u: Option<User>) { *CURRENT.lock().unwrap() = u; }
    fn can_administer() -> bool {
        match CURRENT.lock().unwrap().as_ref() { None => true, Some(u) => u.is_admin }
    }
    pub fn create_user(name: &str, _pw: &str, admin: bool) -> Result<u32, UserError> {
        if !can_administer() { return Err(UserError::PermissionDenied); }
        let mut g = USERS.lock().unwrap();
        let v = g.get_or_insert_with(Vec::new);
        if v.iter().any(|u| u.username == name) { return Err(UserError::Exists); }
        let id = v.iter().map(|u| u.id).max().unwrap_or(0) + 1;
        v.push(User { id, username: name.into(), is_admin: admin, is_active: true });
        Ok(id)
    }
    pub fn delete_user(id: u32) -> Result<(), UserError> {
        if !can_administer() { return Err(UserError::PermissionDenied); }
        let mut g = USERS.lock().unwrap();
        let v = g.get_or_insert_with(Vec::new);
        let n = v.len(); v.retain(|u| u.id != id);
        if v.len() == n { Err(UserError::NotFound) } else { Ok(()) }
    }
    pub fn set_user_admin(id: u32, admin: bool) -> Result<(), UserError> {
        if !can_administer() { return Err(UserError::PermissionDenied); }
        let mut g = USERS.lock().unwrap();
        match g.get_or_insert_with(Vec::new).iter_mut().find(|u| u.id == id) {
            Some(u) => { u.is_admin = admin; Ok(()) }
            None => Err(UserError::NotFound),
        }
    }
    pub fn set_user_active(id: u32, active: bool) -> Result<(), UserError> {
        if !can_administer() { return Err(UserError::PermissionDenied); }
        let mut g = USERS.lock().unwrap();
        match g.get_or_insert_with(Vec::new).iter_mut().find(|u| u.id == id) {
            Some(u) => { u.is_active = active; Ok(()) }
            None => Err(UserError::NotFound),
        }
    }
}
pub mod process {
    use std::sync::Mutex;
    #[derive(Debug, Clone)]
    pub struct ProcessInfo { pub pid: u64, pub state: String,
        pub name: String, pub threads: u32 }
    static PROCS: Mutex<Option<Vec<ProcessInfo>>> = Mutex::new(None);
    static KILLED: Mutex<Vec<u64>> = Mutex::new(Vec::new());
    pub fn reset() {
        *PROCS.lock().unwrap() = Some(vec![
            ProcessInfo { pid: 0, state: "run".into(), name: "kernel".into(), threads: 1 },
            ProcessInfo { pid: 2, state: "sleep".into(), name: "browser".into(), threads: 4 },
            ProcessInfo { pid: 1, state: "run".into(), name: "desktop".into(), threads: 2 }]);
        KILLED.lock().unwrap().clear();
    }
    pub fn list_processes() -> Vec<ProcessInfo> {
        PROCS.lock().unwrap().clone().unwrap_or_default()
    }
    pub fn kill_process(pid: u64) { KILLED.lock().unwrap().push(pid); }
    pub fn killed() -> Vec<u64> { KILLED.lock().unwrap().clone() }
}
pub mod scheduler {
    use std::sync::Mutex;
    #[derive(Debug, Clone)]
    pub struct Schedule(pub String);
    impl Schedule {
        pub fn spec(&self) -> String { self.0.clone() }
        pub fn describe(&self) -> String { self.0.clone() }
    }
    #[derive(Debug, Clone)]
    pub struct Job { pub id: u32, pub name: String, pub schedule: Schedule,
        pub prompt: String, pub enabled: bool, pub next_run: u64 }
    static JOBS: Mutex<Option<Vec<Job>>> = Mutex::new(None);
    pub fn reset() {
        *JOBS.lock().unwrap() = Some(vec![Job { id: 1, name: "paper".into(),
            schedule: Schedule("daily 07:30".into()), prompt: "news".into(),
            enabled: true, next_run: 0 }]);
    }
    pub fn list_jobs() -> Vec<Job> { JOBS.lock().unwrap().clone().unwrap_or_default() }
    pub fn clock_status() -> String { "clock ok".into() }
    pub fn fmt_time(_unix: u64) -> String { "07:30".into() }
    pub fn add_job(name: &str, spec: &str, prompt: &str) -> Result<Job, String> {
        if name.is_empty() { return Err("name required".into()); }
        let mut g = JOBS.lock().unwrap();
        let v = g.get_or_insert_with(Vec::new);
        let id = v.iter().map(|j| j.id).max().unwrap_or(0) + 1;
        let j = Job { id, name: name.into(), schedule: Schedule(spec.into()),
            prompt: prompt.into(), enabled: true, next_run: 0 };
        v.push(j.clone()); Ok(j)
    }
    pub fn update_job(id: u32, name: &str, spec: &str, prompt: &str)
        -> Result<Job, String> {
        let mut g = JOBS.lock().unwrap();
        match g.get_or_insert_with(Vec::new).iter_mut().find(|j| j.id == id) {
            Some(j) => { j.name = name.into();
                j.schedule = Schedule(spec.into()); j.prompt = prompt.into();
                Ok(j.clone()) }
            None => Err("not found".into()),
        }
    }
    pub fn set_enabled(id: u32, enabled: bool) -> Result<(), String> {
        let mut g = JOBS.lock().unwrap();
        match g.get_or_insert_with(Vec::new).iter_mut().find(|j| j.id == id) {
            Some(j) => { j.enabled = enabled; Ok(()) }
            None => Err("not found".into()),
        }
    }
    pub fn run_now(id: u32) -> Result<String, String> {
        if list_jobs().iter().any(|j| j.id == id) { Ok("ran".into()) }
        else { Err("not found".into()) }
    }
    pub fn delete_job(id: u32) -> Result<(), String> {
        let mut g = JOBS.lock().unwrap();
        let v = g.get_or_insert_with(Vec::new);
        let n = v.len(); v.retain(|j| j.id != id);
        if v.len() == n { Err("not found".into()) } else { Ok(()) }
    }
}
pub mod mm {
    pub mod allocator {
        pub fn used_heap() -> usize { 1234 }
        pub fn free_heap() -> usize { 5678 }
    }
}
pub mod drivers {
    pub mod timer { pub fn elapsed_sec() -> u64 { 3661 } }
    pub mod vesa {
        pub fn get_char_bitmap(ch: char) -> [u8; 8] {
            if ch == 'A' { [0xFF; 8] } else { [0; 8] }
        }
    }
}

#[path = "../kernel/src/common/desktop/apps.rs"]
pub mod apps;
use apps::*;

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;
macro_rules! check {
    ($n:expr, $c:expr) => {
        if $c { unsafe { PASS += 1 } }
        else { unsafe { FAIL += 1 } std::println!("FAIL {}", $n); }
    };
}
fn reset() {
    fs::boot_disk::reset(); users::reset(); process::reset();
    scheduler::reset(); platform::permissions::reset();
}

fn main() {
    reset();
    let mut seed = 0x9e3779b9u32;
    let mut rnd = move || {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        (seed >> 16) as usize
    };
    // 1. term_resolve normalisation table
    let mut t = AppWindow::new(AppKind::Terminal);
    for (cwd, path, want) in [
        ("/", ".", "/"), ("/", "..", "/"), ("/docs", "x/../y", "/docs/y"),
        ("/docs", "./a", "/docs/a"), ("/docs", "a//b", "/docs/a/b"),
        ("/docs", "/etc/../var", "/var"), ("/a/b", "../../c", "/c"),
        ("/a/b", "../../../c", "/c"), ("/docs", "", "/docs"),
    ] {
        t.term_cwd = cwd.into();
        check!("resolve", t.term_resolve(path) == want);
    }
    // 2. kill absent refused, present killed, PID 0 guarded
    let mut tm = AppWindow::new(AppKind::TaskManager);
    tm.selected_pid = Some(999); tm.kill_selected();
    check!("kill absent", tm.task_status == "Process 999 no longer exists"
        && process::killed().is_empty());
    tm.selected_pid = Some(0); tm.kill_selected();
    check!("kill pid0", process::killed().is_empty());
    tm.selected_pid = Some(2); tm.kill_selected();
    check!("kill present", process::killed() == vec![2]);
    // 3. password chars + cleared; boundary admin gate
    let mut um = AppWindow::new(AppKind::UserManager);
    for (pw, ok) in [("abc", false), ("abcd", true), ("abcde", true),
                     ("ééé", false), ("éééé", true)] {
        reset();
        um.add_username = "u1".into(); um.add_password = pw.into();
        um.finish_add_user();
        check!("password bounds", users::list_users().len() == if ok { 2 } else { 1 }
            && um.add_password.is_empty() && um.add_username.is_empty());
    }
    reset();
    users::set_current(Some(users::User { id: 9, username: "mallory".into(),
        is_admin: false, is_active: true }));
    um.selected_user = Some(1); um.toggle_selected_user();
    check!("non-admin refused", users::list_users()[0].is_active);
    um.selected_user = Some(4242); um.toggle_selected_user();
    check!("stale user", um.user_status == "User no longer exists");
    // 4. history/scroll extremes + caps
    t.term_history = vec!["a".into(), "b".into(), "c".into()];
    for (idx, delta, want) in [(None, -1isize, Some(2usize)),
        (Some(2), 1, None), (Some(1), isize::MAX, None),
        (Some(1), isize::MIN, Some(0)), (Some(999), -1, Some(2))] {
        t.term_hist_idx = idx; t.term_history_move(delta);
        check!("history move", t.term_hist_idx == want);
    }
    for _ in 0..3 {
        t.term_hist_idx = Some(1);
        t.term_history_move((rnd() % 7) as isize - 3);
        check!("history random", t.term_hist_idx.map_or(true, |i| i < 3));
    }
    t.term_lines = vec!["x".into(); 100]; t.term_scroll = 10;
    t.term_scroll_by(isize::MAX);
    check!("scroll max", t.term_scroll == 68);
    t.term_scroll_by(isize::MIN);
    check!("scroll min", t.term_scroll == 0);
    t.pos = (i32::MAX, i32::MIN);
    check!("scrollbar extremes", t.term_scrollbar().2 == 448);
    t.term_history = (0..60).map(|i| format!("h{}", i)).collect();
    t.term_lines = vec!["x".into(); 400];
    t.run_terminal_command("echo cap");
    check!("caps", t.term_history.len() == 50 && t.term_lines.len() == 300);
    // 5. paint extremes / short buffers
    let mut p = AppWindow::new(AppKind::Paint);
    for size in [i32::MIN, -1, 0, 1, 31, 32, i32::MAX] {
        p.paint_pixels = vec![0xFFFFFFFF; 496 * 322];
        p.paint_size = size; p.paint_color = 0xFF000000;
        p.paint_tool = PaintTool::Brush; p.paint_click(100, 100);
        check!("brush bounds", p.paint_pixels[100 * 496 + 100] == 0xFF000000);
    }
    for _ in 0..3 {
        p.paint_pixels = vec![0xFFFFFFFF; 496 * 322];
        let (x, y) = ((rnd() % 496) as i32, (rnd() % 322) as i32);
        p.paint_size = 5; p.paint_click(x, y);
        check!("brush random",
            p.paint_pixels[y as usize * 496 + x as usize] == 0xFF000000);
    }
    p.paint_pixels = vec![0xFFFFFFFF; 496 * 322]; p.paint_size = 1;
    p.paint_tool = PaintTool::Line;
    p.paint_click(i32::MIN, 0); p.paint_click(i32::MAX, 0);
    check!("line extremes", p.paint_pixels[10] == 0xFF000000);
    p.paint_tool = PaintTool::Ellipse;
    p.paint_click(i32::MIN, i32::MIN); p.paint_click(i32::MAX, i32::MAX);
    check!("ellipse extremes", true);
    p.paint_pixels = vec![0xFFFFFFFF];
    p.paint_tool = PaintTool::Fill; p.paint_color = 0; p.paint_click(400, 300);
    check!("fill short", p.paint_pixels == vec![0xFFFFFFFF]);
    p.paint_tool = PaintTool::Eyedropper; p.paint_color = 0xFF123456;
    p.paint_click(400, 300);
    check!("eyedropper short", p.paint_color == 0xFF123456);
    p.paint_w = 496; p.paint_h = 322; p.paint_resize_cycle();
    check!("resize short", p.paint_pixels.len() == 744 * 484);
    p.paint_text_pos = Some((0, 0)); p.paint_text = "A".repeat(100000);
    p.paint_w = 496; p.paint_h = 322;
    p.paint_pixels = vec![0xFFFFFFFF; 496 * 322];
    p.paint_stamp_text();
    check!("stamp long", p.paint_status == "Text stamped");
    // 6. PNG/PPM bounds
    check!("png zero", encode_png(&[0], 0, 1).is_empty()
        && encode_png(&[0], 1, 0).is_empty());
    check!("png over cap", encode_png(&[0], 16385, 1).is_empty()
        && encode_png(&[0], 16384, 1025).is_empty()
        && encode_png(&[0], usize::MAX, usize::MAX).is_empty());
    let png = encode_png(&[0xFF112233], 2, 2);
    check!("png short pad", png.len()
        == encode_png(&[0xFF112233, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF], 2, 2).len());
    reset();
    p.paint_w = 2; p.paint_h = 2; p.paint_pixels = vec![0xFF112233];
    p.save_paint();
    let ppm = fs::boot_disk::read_file("/paint.ppm").unwrap();
    check!("ppm pad", ppm.len() == "P6\n2 2\n255\n".len() + 12
        && ppm.ends_with(&[255, 255, 255]));
    p.paint_w = 4097; p.save_paint();
    check!("ppm oversized", p.paint_status.contains("out of range"));
    let mut p2 = AppWindow::new(AppKind::Paint);
    fs::boot_disk::seed("/paint.ppm", b"P6\n1 1\n255\n\x01\x02\x03");
    p2.load_paint();
    check!("ppm load", p2.paint_pixels == vec![0xFF010203]);
    fs::boot_disk::seed("/paint.ppm", b"P6\n2001 1\n255\n");
    p2.load_paint();
    check!("ppm refused keeps canvas", p2.paint_pixels == vec![0xFF010203]);
    // 7. stale job
    let mut s = AppWindow::new(AppKind::Settings);
    s.set_selected_job = Some(4242); s.settings_toggle_job();
    check!("stale job", s.set_status == "Job no longer exists");

    std::println!("PASS {} FAIL {}", unsafe { PASS }, unsafe { FAIL });
    if unsafe { FAIL } > 0 { std::process::exit(1); }
}
