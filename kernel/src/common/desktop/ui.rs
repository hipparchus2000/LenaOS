// LENAOS-LINK: 3a57198c-d885-58c2-a3c5-de94a9c75fbe component=desktop-ui area=desktop-ui
//! Graphical Desktop UI (macOS-style)
//!
//! Renders a desktop environment with:
//! - Menu bar at top
//! - Dock at bottom
//! - Desktop icons
//! - Mouse click detection

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::vec;
use spin::Mutex;
use lazy_static::lazy_static;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use crate::drivers::vesa::{self, VesaDriver};
use crate::println;

/// macOS-style color palette. Stage 75 accessibility: when high
/// contrast is on, the main surfaces flip to black/yellow/white
/// (WCAG-style maximum contrast); constants become functions so
/// every existing call site follows the setting.
mod palette {
    fn p() -> crate::platform::accessibility11::Palette {
        crate::platform::contrast_theme().palette()
    }
    pub fn menu_bar_bg() -> u32 { p().menu_bar_bg }
    pub fn menu_bar_text() -> u32 { p().menu_bar_text }
    pub fn dock_bg() -> u32 { p().dock_bg }
    pub fn dock_border() -> u32 { p().dock_border }
    pub fn icon_bg() -> u32 { p().icon_bg }
    pub fn desktop_bg() -> u32 { p().desktop_bg }
    pub fn window_bg() -> u32 { p().window_bg }
    pub fn window_title() -> u32 { p().window_title }
    pub fn text_black() -> u32 { p().text }
    pub fn text_white() -> u32 { p().text_on_dark }
}


/// UI-speedup instrumentation (19 Dec 2026): per-frame phase
/// timing for DesktopUI::draw, summarised to serial every 5 s of
/// guest time when frames were drawn. Phases: bg (wallpaper +
/// menu bar + desktop icons), windows (incl. browser page blit),
/// overlay (dock/magnifier/toasts/prompts/cursor), present (bulk
/// flip). Guest-ms (PIT ticks), so QEMU/TCG numbers are guest
/// time, not wall time.
static FRAME_N: AtomicU64 = AtomicU64::new(0);
static FRAME_TOTAL_MS: AtomicU64 = AtomicU64::new(0);
static FRAME_MAX_MS: AtomicU64 = AtomicU64::new(0);
static FRAME_BG_MS: AtomicU64 = AtomicU64::new(0);
static FRAME_WIN_MS: AtomicU64 = AtomicU64::new(0);
static FRAME_OVER_MS: AtomicU64 = AtomicU64::new(0);
static FRAME_PRESENT_MS: AtomicU64 = AtomicU64::new(0);
/// Damage present (1.1): pixels copied to the visible
/// framebuffer and full-present count over the same
/// window, so present_avg_ms can be read against how
/// much of the frame actually moved.
static FRAME_PRESENT_PX: AtomicU64 = AtomicU64::new(0);
static FRAME_PRESENT_FULL: AtomicU64 = AtomicU64::new(0);
static FRAME_LOG_LAST_MS: AtomicU64 = AtomicU64::new(0);
/// Set by LenaOS-menu logout; the global click wrapper shows
/// the login screen once it has dropped the driver lock.
static LOGOUT_PENDING: AtomicBool = AtomicBool::new(false);

fn frame_timing_record(
    screen_w: u32,
    screen_h: u32,
    bg_ms: u64,
    win_ms: u64,
    over_ms: u64,
    present_ms: u64,
    present_stats: crate::drivers::vesa::damage::PresentStats,
) {
    let total = bg_ms + win_ms + over_ms + present_ms;
    FRAME_N.fetch_add(1, Ordering::Relaxed);
    FRAME_TOTAL_MS.fetch_add(total, Ordering::Relaxed);
    FRAME_BG_MS.fetch_add(bg_ms, Ordering::Relaxed);
    FRAME_WIN_MS.fetch_add(win_ms, Ordering::Relaxed);
    FRAME_OVER_MS.fetch_add(over_ms, Ordering::Relaxed);
    FRAME_PRESENT_MS.fetch_add(present_ms, Ordering::Relaxed);
    FRAME_PRESENT_PX.fetch_add(present_stats.pixels, Ordering::Relaxed);
    if present_stats.kind == crate::drivers::vesa::damage::PresentKind::Full {
        FRAME_PRESENT_FULL.fetch_add(1, Ordering::Relaxed);
    }
    let mut max = FRAME_MAX_MS.load(Ordering::Relaxed);
    while total > max {
        match FRAME_MAX_MS.compare_exchange(
            max,
            total,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(m) => max = m,
        }
    }
    let now = crate::drivers::timer::elapsed_ms();
    let last = FRAME_LOG_LAST_MS.load(Ordering::Relaxed);
    if now < last.saturating_add(5000) {
        return;
    }
    let n = FRAME_N.swap(0, Ordering::Relaxed);
    if n == 0 {
        FRAME_LOG_LAST_MS.store(now, Ordering::Relaxed);
        return;
    }
    let total_ms = FRAME_TOTAL_MS.swap(0, Ordering::Relaxed);
    let max_ms = FRAME_MAX_MS.swap(0, Ordering::Relaxed);
    let bg = FRAME_BG_MS.swap(0, Ordering::Relaxed);
    let win = FRAME_WIN_MS.swap(0, Ordering::Relaxed);
    let over = FRAME_OVER_MS.swap(0, Ordering::Relaxed);
    let present = FRAME_PRESENT_MS.swap(0, Ordering::Relaxed);
    let present_px = FRAME_PRESENT_PX.swap(0, Ordering::Relaxed);
    let present_full = FRAME_PRESENT_FULL.swap(0, Ordering::Relaxed);
    FRAME_LOG_LAST_MS.store(now, Ordering::Relaxed);
    println!(
        "[frame] n={} avg_ms={} max_ms={} bg_avg_ms={} windows_avg_ms={} overlay_avg_ms={} present_avg_ms={} present_px_avg={} present_full={} res={}x{} window_guest_ms={}",
        n,
        total_ms / n,
        max_ms,
        bg / n,
        win / n,
        over / n,
        present / n,
        present_px / n,
        present_full,
        screen_w,
        screen_h,
        now.saturating_sub(last)
    );
}

/// Procedural flag for the language picker (24x16): stripes /
/// disc / cross per locale — flag emoji glyphs are not in the
/// embedded font, and drawing them is honest pixels anyway.
pub(crate) fn draw_flag(driver: &mut VesaDriver, x: i32, y: i32, loc: crate::platform::Locale) {
    use crate::platform::Locale::*;
    let (w, h) = (24u32, 16u32);
    let stripe_h = |driver: &mut VesaDriver, colors: &[u32]| {
        let n = colors.len() as u32;
        for (i, c) in colors.iter().enumerate() {
            driver.fill_rect(x, y + (h * i as u32 / n) as i32, w, h / n + 1, *c);
        }
    };
    let stripe_v = |driver: &mut VesaDriver, colors: &[u32]| {
        let n = colors.len() as u32;
        for (i, c) in colors.iter().enumerate() {
            driver.fill_rect(x + (w * i as u32 / n) as i32, y, w / n + 1, h, *c);
        }
    };
    match loc {
        EnGb => {
            driver.fill_rect(x, y, w, h, 0xFF012169);
            driver.fill_rect(x + 10, y, 4, h, 0xFFFFFFFF);
            driver.fill_rect(x, y + 6, w, 4, 0xFFFFFFFF);
            driver.fill_rect(x + 11, y, 2, h, 0xFFC8102E);
            driver.fill_rect(x, y + 7, w, 2, 0xFFC8102E);
        }
        EnUs => {
            stripe_h(driver, &[0xFFB22234, 0xFFFFFFFF, 0xFFB22234, 0xFFFFFFFF,
                              0xFFB22234, 0xFFFFFFFF, 0xFFB22234]);
            driver.fill_rect(x, y, 10, 8, 0xFF3C3B6E);
        }
        EsEs => stripe_h(driver, &[0xFFAA151B, 0xFFF1BF00, 0xFFF1BF00, 0xFFAA151B]),
        DeDe => stripe_h(driver, &[0xFF000000, 0xFFDD0000, 0xFFFFCC00]),
        FrFr => stripe_v(driver, &[0xFF0055A4, 0xFFFFFFFF, 0xFFEF4135]),
        PtPt => stripe_v(driver, &[0xFF046A38, 0xFFDA291C, 0xFFDA291C]),
        ItIt => stripe_v(driver, &[0xFF009246, 0xFFFFFFFF, 0xFFCE2B37]),
        NlNl => stripe_h(driver, &[0xFFAE1C28, 0xFFFFFFFF, 0xFF21468B]),
        PlPl => stripe_h(driver, &[0xFFFFFFFF, 0xFFDC143C]),
        RuRu => stripe_h(driver, &[0xFFFFFFFF, 0xFF0039A6, 0xFFD52B1E]),
        ZhCn => {
            driver.fill_rect(x, y, w, h, 0xFFDE2910);
            driver.fill_rect(x + 3, y + 3, 4, 4, 0xFFFFDE00);
        }
        JaJp => {
            driver.fill_rect(x, y, w, h, 0xFFFFFFFF);
            driver.fill_circle(x + 12, y + 8, 4, 0xFFBC002D);
        }
        ArEg => stripe_h(driver, &[0xFFCE1126, 0xFFFFFFFF, 0xFF000000]),
        HeIl => {
            driver.fill_rect(x, y, w, h, 0xFFFFFFFF);
            driver.fill_rect(x, y + 2, w, 3, 0xFF0038B8);
            driver.fill_rect(x, y + h as i32 - 5, w, 3, 0xFF0038B8);
            // Star of David approximated by a blue diamond.
            driver.fill_rect(x + 11, y + 6, 2, 4, 0xFF0038B8);
            driver.fill_rect(x + 10, y + 7, 4, 2, 0xFF0038B8);
        }
    }
    driver.fill_rect(x, y, w, 1, 0xFF888888);
    driver.fill_rect(x, y + h as i32 - 1, w, 1, 0xFF888888);
}

/// Catalogue lookup for desktop chrome (dock, menus, windows,
/// Settings). Internal labels stay English identifiers; only
/// what is drawn goes through here, so changing locale in
/// Settings re-labels the desktop on the next frame.
fn msg(key: &str) -> &'static str {
    crate::platform::message(key)
}

/// Drawn label for an internal dock/desktop icon label.
fn icon_label(label: &str) -> &str {
    msg(match label {
        "Browser" => "browser",
        "Files" => "files",
        "Notepad" => "notepad",
        "Terminal" => "terminal",
        "Tasks" => "tasks",
        "Users" => "users",
        "Paint" => "paint",
        "Calendar" => "calendar",
        "Settings" => "settings",
        "App Store" => "app_store",
        "Apps" => "apps",
        "Games" => "games",
        "Documents" => "documents",
        "Downloads" => "downloads",
        _ => return label,
    })
}

/// Desktop icon
#[derive(Debug, Clone)]
pub struct Icon {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub label: String,
    pub icon_char: char,
    pub icon_path: Option<String>, // Path to PNG icon file
    pub action: IconAction,
    pub is_folder: bool,           // For desktop icons
}

#[derive(Debug, Clone)]
pub enum IconAction {
    LaunchApp(String),      // Launch application by name
    OpenFolder(String),     // Open folder in file manager
    /// Beta 1.01 slice 2: dock Apps / Games launcher panel
    /// (true = games). Jeff: "dock apps icon + games icon
    /// bringing up list/icons using each app's ico".
    Launcher(bool),
    /// Beta 1.01 slice 2: screen snipping (Jeff, was future,
    /// now in the 1.01 list). Also on F12.
    Snip,
    None,
}

/// Which launcher panel is open (dock Apps / Games icons).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LauncherKind { Apps, Games }

/// One launcher tile. `glyph` + `colour` are the app's own
/// icon identity: the glyph its manifest SVG icon draws and
/// its manifest theme colour (system/apps|games/*.manifest.json),
/// so each tile looks like that app, not a generic square —
/// the design review's complaint about the old Apps & Games
/// page. Emoji glyphs from apps.html are not in the font, so
/// the manifest's letter/symbol glyph is used where it has
/// one, else the app's initial.
struct LauncherItem {
    name: &'static str,
    url: &'static str,
    glyph: &'static str,
    colour: u32,
}

const LAUNCHER_APPS: &[LauncherItem] = &[
    LauncherItem { name: "Writer", url: "file:///APPS/richtext-editor.html", glyph: "W", colour: 0xFF2C3E50 },
    LauncherItem { name: "Spreadsheet", url: "file:///APPS/sheet.html", glyph: "S", colour: 0xFF1E8449 },
    LauncherItem { name: "Slides", url: "file:///APPS/slides.html", glyph: "Sl", colour: 0xFF7D3C98 },
    LauncherItem { name: "Draw", url: "file:///APPS/draw.html", glyph: "D", colour: 0xFFB03A2E },
    LauncherItem { name: "Math", url: "file:///APPS/math.html", glyph: "\u{3c0}", colour: 0xFF2C3E50 },
    LauncherItem { name: "Base", url: "file:///APPS/base.html", glyph: "B", colour: 0xFF5B2C6F },
    LauncherItem { name: "Calculator", url: "file:///APPS/calc.html", glyph: "123", colour: 0xFF2A2A2A },
    LauncherItem { name: "Calendar", url: "file:///APPS/calendar.html", glyph: "C", colour: 0xFF2471A3 },
    LauncherItem { name: "Notes", url: "file:///APPS/notes.html", glyph: "N", colour: 0xFF7D6608 },
    LauncherItem { name: "Weather", url: "file:///APPS/weather.html", glyph: "W", colour: 0xFF117A65 },
    LauncherItem { name: "Clock", url: "file:///APPS/clock.html", glyph: "12", colour: 0xFF212F3D },
    LauncherItem { name: "Photos", url: "file:///APPS/photos.html", glyph: "P", colour: 0xFF7D3C98 },
    LauncherItem { name: "Music", url: "file:///APPS/music.html", glyph: "M", colour: 0xFF1E8449 },
    LauncherItem { name: "Email", url: "file:///APPS/email.html", glyph: "@", colour: 0xFF2471A3 },
    LauncherItem { name: "Composer", url: "file:///APPS/composer.html", glyph: "\u{266a}", colour: 0xFF17122B },
    // Jeff (20 Dec 2026): Paint and Users move off the dock into
    // Apps. They are native app windows, not pages: the
    // "native:<app>" url is intercepted by launch_item and opens
    // the hosted app instead of navigating the browser.
    // 1.1 slice B: Settings is the first system webapp
    // (signed bundle, broker bridge); the native window
    // remains for Jobs/Bluetooth/wallpaper/face unlock.
    LauncherItem { name: "Settings", url: "file:///APPS/settings.html", glyph: "S", colour: 0xFF34495E },
    LauncherItem { name: "Jobs & more", url: "native:settings", glyph: "J", colour: 0xFF7D6608 },
    LauncherItem { name: "Paint", url: "native:paint", glyph: "P", colour: 0xFF8E44AD },
    LauncherItem { name: "Users", url: "native:usermanager", glyph: "U", colour: 0xFF6C5CE7 },
];

const LAUNCHER_GAMES: &[LauncherItem] = &[
    LauncherItem { name: "Chess", url: "file:///GAMES/chess.html", glyph: "\u{265e}", colour: 0xFF5B4636 },
    LauncherItem { name: "Solitaire", url: "file:///GAMES/solitaire.html", glyph: "A", colour: 0xFF2D9F5A },
    LauncherItem { name: "Mahjong", url: "file:///GAMES/mahjong.html", glyph: "M", colour: 0xFF7A8450 },
    LauncherItem { name: "Sudoku", url: "file:///GAMES/sudoku.html", glyph: "9", colour: 0xFF2F4B7C },
    LauncherItem { name: "Minesweeper", url: "file:///GAMES/minesweeper.html", glyph: "*", colour: 0xFF37474F },
    LauncherItem { name: "Blocks", url: "file:///GAMES/blocks.html", glyph: "B", colour: 0xFF263238 },
    LauncherItem { name: "Snake", url: "file:///GAMES/snake.html", glyph: "S", colour: 0xFF1E7A3E },
    LauncherItem { name: "2048", url: "file:///GAMES/game2048.html", glyph: "2048", colour: 0xFF8F7A66 },
    LauncherItem { name: "Backgammon", url: "file:///GAMES/backgammon.html", glyph: "Bg", colour: 0xFF8B4513 },
    LauncherItem { name: "Invaders", url: "file:///GAMES/invaders.html", glyph: "I", colour: 0xFF1A1A2E },
    LauncherItem { name: "Platform", url: "file:///GAMES/platform.html", glyph: "P", colour: 0xFF667EEA },
    LauncherItem { name: "Chicken Darts", url: "file:///GAMES/chicken-darts.html", glyph: "D", colour: 0xFF2C3E50 },
    LauncherItem { name: "Decision", url: "file:///GAMES/decision.html", glyph: "?", colour: 0xFF6366F1 },
    LauncherItem { name: "Capy Kart", url: "file:///GAMES/capy-kart.html", glyph: "K", colour: 0xFF2E7D32 },
    LauncherItem { name: "Capybara Castle", url: "file:///GAMES/capybara-castle.html", glyph: "C", colour: 0xFF1E7A3E },
];

/// Cursor save-under buffer size (must be larger than cursor)
const CURSOR_SIZE: usize = 48;
const SAVE_BUFFER_SIZE: usize = CURSOR_SIZE * CURSOR_SIZE;

/// Which desktop window a point belongs to, for stacking order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WinId {
    Browser,
    FileManager,
    App,
}

impl WinId {
    /// Index into the per-window state arrays (minimised /
    /// maximised, Beta 1.01 slice 2).
    fn idx(self) -> usize {
        match self {
            WinId::Browser => 0,
            WinId::FileManager => 1,
            WinId::App => 2,
        }
    }
    const ALL: [WinId; 3] = [WinId::Browser, WinId::FileManager, WinId::App];
}

/// Slice C: one physical key event from the desktop loop,
/// with modifiers and press/release (the old char batch lost
/// both, so games could not see keyup or Shift/Ctrl state).
#[derive(Debug, Clone, Copy)]
pub struct KeyEvent {
    pub ch: char,
    pub ascii: u8,
    pub keycode: u16,
    /// drivers::input MOD_* bits.
    pub modifiers: u8,
    pub down: bool,
}

/// Desktop UI state
pub struct DesktopUI {
    menu_bar_height: u32,
    dock_height: u32,
    dock_icon_size: u32,
    dock_icons: Vec<Icon>,
    desktop_icons: Vec<Icon>,
    selected_icon: Option<usize>,
    /// Stage 75 keyboard-only navigation: Tab cycles this dock
    /// focus index, Enter activates it. None = no keyboard focus.
    dock_focus: Option<usize>,
    /// Dock icon under the pointer (Beta 1.01 slice 4):
    /// drives the hover tooltip; a change forces one redraw
    /// in update_mouse, plain motion stays cursor-only.
    dock_hover: Option<usize>,
    mouse_x: i32,
    mouse_y: i32,
    old_mouse_x: i32,
    old_mouse_y: i32,
    browser_open: bool,
    /// Text in the browser window's URL bar
    browser_url: String,
    /// TK2-28: whether the over-long-URL warning has already been
    /// printed for the current over-long bar (reset when the bar
    /// shortens again, so it warns once per over-long edit, not once
    /// per keystroke).
    browser_url_warned: bool,
    /// Back/forward history for the browser `<`/`>` buttons (TK2-17):
    /// URLs of pages navigated away from (back) and backtracked from
    /// (forward). The engine's current_url is the page we are on.
    browser_back: Vec<String>,
    browser_forward: Vec<String>,
    /// Whether the URL bar has keyboard focus (typing goes to it)
    browser_url_focused: bool,
    /// Beta 1.01: caret (byte index) in the URL bar, so Left/
    /// Right/Home/End/Delete and mid-URL typing work.
    browser_url_caret: usize,
    /// Beta 1.01: Ctrl-A selected the whole focused text field
    /// (URL bar / Notepad / Terminal / app prompt fields);
    /// typing, Backspace and paste replace it. Drawn highlighted.
    select_all: bool,
    /// Slice C: a pointer press landed in the page area (so the
    /// matching release fires mouseup/click there, not on chrome).
    page_pressed: bool,
    /// Slice C: keys currently held, by keycode, so a release
    /// (which arrives with ascii=0) can be paired with the key
    /// name/code its press produced: (keycode, key, code).
    pressed_keys: Vec<(u16, String, String)>,
    /// File Manager window (lists the boot disk root; see Stage 9).
    filemanager_open: bool,
    /// Root-directory names shown in the File Manager window, loaded
    /// when it is opened.
    /// (name, is_dir) — Beta 1.01: folders must be visibly
    /// distinct from files, so the kind travels with the name.
    filemanager_entries: Vec<(String, bool)>,
    /// TK2-29: rows scrolled past the top of the File Manager
    /// listing (0 = top). Clamped to entries - visible rows.
    fm_scroll: usize,
    /// TK2-30: directory the File Manager is showing ("/" at open).
    fm_path: String,
    /// TK2-30: selected row, as a display-row index (row 0 is ".."
    /// when the path is not "/"). None when nothing is selected.
    fm_selected: Option<usize>,
    /// One native app window (Stage 11: Notepad / Terminal / Task
    /// Manager / User Manager / Paint). `None` when no app is open.
    /// The `DesktopManager` HTML apps are not drawn; see apps.rs.
    app_window: Option<crate::desktop::apps::AppWindow>,
    /// Window stacking order, back to front (TK-10). `draw()` paints
    /// in this order, so the last entry is on top; opening a window
    /// or clicking a visible part of one moves it to the end.
    z_order: Vec<WinId>,
    /// Top-left corner of the browser window (TK-11: windows move).
    browser_pos: (i32, i32),
    /// Top-left corner of the File Manager window (TK-11).
    fm_pos: (i32, i32),
    /// Window being dragged: (window, grab offset from its top-left).
    drag: Option<(WinId, i32, i32)>,
    /// Pointer position where the current drag's grab started (TK2-14).
    drag_start: (i32, i32),
    // Save-under buffer for mouse cursor (stores pixels under cursor)
    save_buffer: [u32; SAVE_BUFFER_SIZE],
    save_buffer_valid: bool,
    save_buffer_x: i32,
    save_buffer_y: i32,
    /// Sandbox permission prompt (Jeff, 17 Dec 2026): id of the
    /// pending prompt the last full draw showed as a modal dialog,
    /// so a prompt queued asynchronously (JS fetch/timer) triggers
    /// one redraw on the next mouse move instead of waiting for an
    /// unrelated repaint.
    prompt_drawn_id: Option<u64>,
    /// Last drawn screen size, for modal hit-testing without
    /// re-locking the driver inside the click handler.
    screen_w: i32,
    screen_h: i32,
    /// Beta 1.01 motor access state.
    /// Beta 1.01 slice 2 window management: minimised windows
    /// are hidden but stay open (taskbar / dock click / Alt-Tab
    /// restores them); maximised windows fill the work area
    /// (below the menu bar, above the dock) and restore to
    /// their previous position, which is kept untouched in
    /// browser_pos / fm_pos / app.pos while maximised.
    minimised: [bool; 3],
    maximised: [bool; 3],
    /// Open Apps/Games launcher panel + keyboard selection.
    launcher: Option<LauncherKind>,
    launcher_sel: usize,
    /// LenaOS menu (menu-bar label) power/session menu open, and
    /// a pending restart/shutdown confirmation (1 = restart,
    /// 2 = shut down). Logout sets `logged_out`: the desktop
    /// stops drawing/handling input and keys route to the login
    /// screen until a successful login clears it.
    power_menu: bool,
    power_confirm: Option<u8>,
    logged_out: bool,
    /// Screen snipping: mode armed (dock Snip / F12), drag
    /// start + current rectangle, and the pixels saved under
    /// the directly-drawn selection border so it can be erased
    /// without a full redraw per mouse move.
    snip_mode: bool,
    snip_start: Option<(i32, i32)>,
    snip_rect: Option<(i32, i32, i32, i32)>,
    snip_saved: Vec<(i32, i32, u32)>,
    /// App pages (file:///APPS|GAMES/...) hide the browser
    /// address bar — it belongs to Browser only (design
    /// review P0). The title-bar Address button sets this to
    /// bring the bar back for the current page.
    browser_chrome_shown: bool,
    /// Draw without the mouse cursor (snip capture frame, so
    /// the pointer is not baked into the saved PNG).
    suppress_cursor: bool,
    dwell: crate::platform::accessibility::Dwell,
    scanner: crate::platform::accessibility::Scanner,
    slow_pending: Option<(KeyEvent, u64)>,
    slow_bypass: bool,
    prompt_announced_id: Option<u64>,
}

/// Browser window dimensions
const BROWSER_WIDTH: u32 = 1000;
const BROWSER_HEIGHT: u32 = 700;
// TK-18: was 140, so the 1000 px window ended at x=1140 and covered
// the first ~24 px of the desktop icon labels ("Documents" /
// "Downloads" labels start at x=1116). At x=100 the window (and its
// +4 shadow) ends at 1104, clear of the labels. A user can still drag
// a window over the icons afterwards — that is normal behaviour.
const BROWSER_X: i32 = 100;
const BROWSER_Y: i32 = 50;
/// Toolbar layout (relative to the window origin; the origin itself
/// is `browser_pos` now that windows move — TK-11).
const BROWSER_URL_H: u32 = 28;
const BROWSER_GO_W: u32 = 60;
const BROWSER_GO_H: u32 = 28;
/// File Manager window dimensions
const FM_WIDTH: u32 = 500;
const FM_HEIGHT: u32 = 400;
const FM_X: i32 = 200;
const FM_Y: i32 = 100;
/// Rounded corners (next step after TK2): windows and the dock bar
/// use a 12 px radius, buttons a 6 px radius. The VESA driver
/// primitives (`fill_rounded_rect`, `fill_rounded_rect_top`,
/// `fill_rounded_rect_border`) share one corner rule, so a window's
/// background, title bar, shadow and border all agree on the curve.
const WINDOW_RADIUS: i32 = 12;
const BUTTON_RADIUS: i32 = 6;

// ---- dock glyph SDF helpers (100x100 glyph box, distances in
// glyph units, negative = inside) ----

fn sdf_sqrt(v: f32) -> f32 {
    if v <= 0.0 {
        return 0.0;
    }
    let mut g = v * 0.5 + 0.5;
    for _ in 0..6 {
        g = 0.5 * (g + v / g);
    }
    g
}

fn sdf_seg(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32, w: f32) -> f32 {
    let (dx, dy) = (bx - ax, by - ay);
    let len2 = dx * dx + dy * dy;
    let t = if len2 > 0.0 {
        (((px - ax) * dx + (py - ay) * dy) / len2).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let (ex, ey) = (px - (ax + dx * t), py - (ay + dy * t));
    sdf_sqrt(ex * ex + ey * ey) - w / 2.0
}

fn sdf_disc(px: f32, py: f32, cx: f32, cy: f32, r: f32) -> f32 {
    sdf_sqrt((px - cx) * (px - cx) + (py - cy) * (py - cy)) - r
}

fn sdf_ring(px: f32, py: f32, cx: f32, cy: f32, r: f32, w: f32) -> f32 {
    let d = sdf_sqrt((px - cx) * (px - cx) + (py - cy) * (py - cy));
    (d - r).abs() - w / 2.0
}

fn sdf_ellipse(px: f32, py: f32, cx: f32, cy: f32, rx: f32, ry: f32) -> f32 {
    let (dx, dy) = ((px - cx) / rx, (py - cy) / ry);
    (sdf_sqrt(dx * dx + dy * dy) - 1.0) * rx.min(ry)
}

fn sdf_ellipse_ring(px: f32, py: f32, cx: f32, cy: f32, rx: f32, ry: f32, w: f32) -> f32 {
    sdf_ellipse(px, py, cx, cy, rx, ry).abs() - w / 2.0
}

fn sdf_rrect(px: f32, py: f32, x: f32, y: f32, w: f32, h: f32, r: f32) -> f32 {
    let (cx, cy) = (x + w / 2.0, y + h / 2.0);
    let qx = (px - cx).abs() - (w / 2.0 - r);
    let qy = (py - cy).abs() - (h / 2.0 - r);
    let ax = qx.max(0.0);
    let ay = qy.max(0.0);
    sdf_sqrt(ax * ax + ay * ay) + qx.max(qy).min(0.0) - r
}

fn sdf_poly(px: f32, py: f32, pts: &[(f32, f32)]) -> f32 {
    let mut d = f32::MAX;
    let mut inside = false;
    let n = pts.len();
    for i in 0..n {
        let (ax, ay) = pts[i];
        let (bx, by) = pts[(i + 1) % n];
        d = d.min(sdf_seg(px, py, ax, ay, bx, by, 0.0));
        if (ay > py) != (by > py) {
            let xint = ax + (py - ay) * (bx - ax) / (by - ay);
            if px < xint {
                inside = !inside;
            }
        }
    }
    if inside { -d } else { d }
}

fn lerp_rgb(a: u32, b: u32, t: f32) -> u32 {
    let t = t.clamp(0.0, 1.0);
    let ch = |sh: u32| -> u32 {
        let av = ((a >> sh) & 0xFF) as f32;
        let bv = ((b >> sh) & 0xFF) as f32;
        (av + (bv - av) * t) as u32
    };
    0xFF00_0000 | (ch(16) << 16) | (ch(8) << 8) | ch(0)
}

/// The nine dock glyphs as SDF shape lists (paint order).
/// `thin` = dark-glass line weight. Returns the shape count.
fn glyph_shapes(
    app: usize,
    px: f32,
    py: f32,
    fg: u32,
    ac: u32,
    thin: bool,
    out: &mut [(f32, u32); 24],
) -> usize {
    let lw = if thin { 5.0 } else { 7.0 };
    let mut n = 0usize;
    let push = |d: f32, c: u32, out: &mut [(f32, u32); 24], n: &mut usize| {
        if *n < out.len() {
            out[*n] = (d, c);
            *n += 1;
        }
    };
    match app {
        0 => {
            // Browser: globe, meridians, parallels.
            push(sdf_ring(px, py, 50.0, 50.0, 32.0, lw), fg, out, &mut n);
            push(sdf_ellipse_ring(px, py, 50.0, 50.0, 12.0, 32.0, lw - 2.0), fg, out, &mut n);
            push(sdf_seg(px, py, 18.0, 50.0, 82.0, 50.0, lw - 2.0), fg, out, &mut n);
            push(sdf_seg(px, py, 25.0, 32.0, 75.0, 32.0, lw - 3.0), fg, out, &mut n);
            push(sdf_seg(px, py, 25.0, 68.0, 75.0, 68.0, lw - 3.0), fg, out, &mut n);
        }
        1 => {
            // Files: folder with tab, front flap in accent.
            push(sdf_poly(px, py, &[(16.0, 30.0), (42.0, 30.0), (50.0, 40.0),
                                    (84.0, 40.0), (84.0, 76.0), (16.0, 76.0)]), fg, out, &mut n);
            push(sdf_poly(px, py, &[(16.0, 46.0), (84.0, 46.0),
                                    (78.0, 76.0), (16.0, 76.0)]), ac, out, &mut n);
        }
        2 => {
            // Notepad: page, ruled lines, pencil.
            push(sdf_rrect(px, py, 28.0, 14.0, 44.0, 72.0, 6.0), fg, out, &mut n);
            push(sdf_seg(px, py, 38.0, 34.0, 62.0, 34.0, 5.0), ac, out, &mut n);
            push(sdf_seg(px, py, 38.0, 48.0, 62.0, 48.0, 5.0), ac, out, &mut n);
            push(sdf_seg(px, py, 38.0, 62.0, 54.0, 62.0, 5.0), ac, out, &mut n);
            push(sdf_seg(px, py, 64.0, 72.0, 84.0, 52.0, 8.0), ac, out, &mut n);
            push(sdf_poly(px, py, &[(84.0, 52.0), (88.0, 44.0), (78.0, 50.0)]), ac, out, &mut n);
        }
        3 => {
            // Terminal: prompt chevron + cursor bar.
            push(sdf_seg(px, py, 28.0, 32.0, 48.0, 50.0, 9.0), fg, out, &mut n);
            push(sdf_seg(px, py, 48.0, 50.0, 28.0, 68.0, 9.0), fg, out, &mut n);
            push(sdf_seg(px, py, 56.0, 68.0, 78.0, 68.0, 9.0), ac, out, &mut n);
        }
        4 => {
            // Tasks: clipboard, clip, one big tick.
            let board = sdf_rrect(px, py, 28.0, 16.0, 44.0, 70.0, 7.0);
            push(board.abs() - lw / 2.0, fg, out, &mut n);
            push(sdf_rrect(px, py, 40.0, 10.0, 20.0, 14.0, 5.0), ac, out, &mut n);
            push(sdf_seg(px, py, 37.0, 52.0, 47.0, 62.0, 8.0), ac, out, &mut n);
            push(sdf_seg(px, py, 47.0, 62.0, 66.0, 38.0, 8.0), ac, out, &mut n);
        }
        5 => {
            // Users: two head-and-shoulders silhouettes.
            push(sdf_disc(px, py, 34.0, 44.0, 14.0), fg, out, &mut n);
            push(sdf_ellipse(px, py, 34.0, 74.0, 20.0, 15.0), fg, out, &mut n);
            push(sdf_disc(px, py, 69.0, 39.0, 15.0), ac, out, &mut n);
            push(sdf_ellipse(px, py, 69.0, 72.0, 21.0, 17.0), ac, out, &mut n);
        }
        6 => {
            // Paint: palette, colour dots, brush.
            push(sdf_ellipse(px, py, 44.0, 50.0, 28.0, 30.0), fg, out, &mut n);
            push(sdf_disc(px, py, 34.0, 38.0, 7.0), ac, out, &mut n);
            push(sdf_disc(px, py, 54.0, 34.0, 7.0), 0xFFFF5A5A, out, &mut n);
            push(sdf_disc(px, py, 30.0, 58.0, 7.0), 0xFFFFBE3C, out, &mut n);
            push(sdf_seg(px, py, 58.0, 66.0, 86.0, 30.0, 9.0), ac, out, &mut n);
            push(sdf_poly(px, py, &[(86.0, 30.0), (90.0, 18.0), (76.0, 26.0)]), ac, out, &mut n);
        }
        7 => {
            // Settings: gear (body + 8 teeth), accent hub.
            let mut gear = sdf_disc(px, py, 50.0, 50.0, 26.0);
            const DIRS: [(f32, f32); 8] = [
                (1.0, 0.0), (0.7071, 0.7071), (0.0, 1.0), (-0.7071, 0.7071),
                (-1.0, 0.0), (-0.7071, -0.7071), (0.0, -1.0), (0.7071, -0.7071),
            ];
            for (dx, dy) in DIRS {
                gear = gear.min(sdf_seg(px, py,
                    50.0 + dx * 18.0, 50.0 + dy * 18.0,
                    50.0 + dx * 34.0, 50.0 + dy * 34.0, 11.0));
            }
            push(gear, fg, out, &mut n);
            push(sdf_disc(px, py, 50.0, 50.0, 12.0), ac, out, &mut n);
        }
        9 => {
            // Apps launcher: 3x3 grid of rounded squares.
            for gy in 0..3 {
                for gx in 0..3 {
                    let c = if (gx + gy) % 2 == 0 { fg } else { ac };
                    push(sdf_rrect(px, py,
                        16.0 + gx as f32 * 24.0, 16.0 + gy as f32 * 24.0,
                        18.0, 18.0, 5.0), c, out, &mut n);
                }
            }
        }
        10 => {
            // Games launcher: gamepad body, d-pad, buttons.
            push(sdf_rrect(px, py, 12.0, 30.0, 76.0, 42.0, 20.0), fg, out, &mut n);
            push(sdf_seg(px, py, 30.0, 42.0, 30.0, 60.0, 7.0), ac, out, &mut n);
            push(sdf_seg(px, py, 21.0, 51.0, 39.0, 51.0, 7.0), ac, out, &mut n);
            push(sdf_disc(px, py, 64.0, 44.0, 6.0), ac, out, &mut n);
            push(sdf_disc(px, py, 76.0, 56.0, 6.0), ac, out, &mut n);
        }
        11 => {
            // Snip: scissors — two finger rings, crossed blades.
            push(sdf_ring(px, py, 28.0, 72.0, 11.0, lw), fg, out, &mut n);
            push(sdf_ring(px, py, 28.0, 28.0, 11.0, lw), fg, out, &mut n);
            push(sdf_seg(px, py, 36.0, 64.0, 82.0, 22.0, 7.0), ac, out, &mut n);
            push(sdf_seg(px, py, 36.0, 36.0, 82.0, 78.0, 7.0), ac, out, &mut n);
            push(sdf_disc(px, py, 50.0, 50.0, 5.0), fg, out, &mut n);
        }
        12 => {
            // Calendar: page, header band, binder rings, day dots.
            push(sdf_rrect(px, py, 18.0, 16.0, 64.0, 68.0, 6.0), fg, out, &mut n);
            push(sdf_rrect(px, py, 18.0, 16.0, 64.0, 20.0, 6.0), ac, out, &mut n);
            push(sdf_seg(px, py, 34.0, 10.0, 34.0, 24.0, 7.0), ac, out, &mut n);
            push(sdf_seg(px, py, 66.0, 10.0, 66.0, 24.0, 7.0), ac, out, &mut n);
            for gy in 0..3 {
                for gx in 0..4 {
                    push(sdf_disc(px, py, 32.0 + gx as f32 * 12.0,
                                  48.0 + gy as f32 * 12.0, 3.5), ac, out, &mut n);
                }
            }
        }
        _ => {
            // App Store: shopping bag, handle, rivets.
            push(sdf_poly(px, py, &[(26.0, 36.0), (74.0, 36.0),
                                    (80.0, 84.0), (20.0, 84.0)]), fg, out, &mut n);
            // Handle: top half of a ring, capped at the bag mouth.
            let ring = sdf_ring(px, py, 50.0, 36.0, 14.0, lw);
            let cap = sdf_seg(px, py, 36.0, 36.0, 36.0, 36.0, lw)
                .min(sdf_seg(px, py, 64.0, 36.0, 64.0, 36.0, lw));
            push(if py <= 36.0 { ring } else { cap }, ac, out, &mut n);
            push(sdf_disc(px, py, 39.0, 49.0, 5.0), ac, out, &mut n);
            push(sdf_disc(px, py, 61.0, 49.0, 5.0), ac, out, &mut n);
        }
    }
    n
}

impl DesktopUI {
    pub fn new() -> Self {
        let mut ui = Self {
            menu_bar_height: 24,
            // Issue #3: 64 px left no room for the label under a
            // 48 px icon (label at icon_y+52, 8 px tall, straddled
            // the dock's bottom edge / screen edge). 80 px holds
            // icon + label with 10 px padding top and bottom.
            dock_height: 80,
            dock_icon_size: 48,
            dock_icons: Vec::new(),
            desktop_icons: Vec::new(),
            selected_icon: None,
            dock_focus: None,
            dock_hover: None,
            mouse_x: 640,
            mouse_y: 400,
            old_mouse_x: 640,
            old_mouse_y: 400,
            browser_open: false,
            browser_url: String::new(),
            browser_url_warned: false,
            browser_back: Vec::new(),
            browser_forward: Vec::new(),
            browser_url_focused: false,
            browser_url_caret: 0,
            select_all: false,
            page_pressed: false,
            pressed_keys: Vec::new(),
            filemanager_open: false,
            filemanager_entries: Vec::new(),
            fm_scroll: 0,
            fm_path: String::from("/"),
            fm_selected: None,
            app_window: None,
            // Same order as the old fixed draw order: browser at the
            // back, File Manager in the middle, app window on top.
            z_order: vec![WinId::Browser, WinId::FileManager, WinId::App],
            browser_pos: (BROWSER_X, BROWSER_Y),
            fm_pos: (FM_X, FM_Y),
            drag: None,
            drag_start: (0, 0),
            save_buffer: [0; SAVE_BUFFER_SIZE],
            save_buffer_valid: false,
            save_buffer_x: 0,
            save_buffer_y: 0,
            prompt_drawn_id: None,
            screen_w: 1280,
            screen_h: 800,
            minimised: [false; 3],
            maximised: [false; 3],
            launcher: None,
            launcher_sel: 0,
            power_menu: false,
            power_confirm: None,
            logged_out: false,
            snip_mode: false,
            snip_start: None,
            snip_rect: None,
            snip_saved: Vec::new(),
            browser_chrome_shown: false,
            suppress_cursor: false,
            dwell: crate::platform::accessibility::Dwell::default(),
            scanner: crate::platform::accessibility::Scanner::default(),
            slow_pending: None,
            slow_bypass: false,
            prompt_announced_id: None,
        };

        // Create dock icons (centered at bottom)
        ui.setup_dock_icons();
        ui.setup_desktop_icons();

        ui
    }

    /// Open a native app window (Stage 11). Returns true if `name`
    /// is one of the 5 hosted apps.
    fn open_app_window(&mut self, name: &str) -> bool {
        match crate::desktop::apps::AppKind::from_name(name) {
            Some(kind) => {
                self.select_all = false;
                println!("[desktop] Opening app window: {}", name);
                crate::hanglog::event("app-open", &alloc::format!("app={}", name));
                crate::platform::accessibility::announce("Window", kind.title());
                self.app_window = Some(crate::desktop::apps::AppWindow::new(kind));
                self.raise(WinId::App);
                true
            }
            None => false,
        }
    }

    /// Issue #2: open the File Manager showing directory `path`
    /// (desktop folder icons, and the dock Files icon with "/").
    /// Raises the window and resets scroll/selection via
    /// `fm_navigate`, exactly like opening it from the dock.
    fn open_file_manager_at(&mut self, path: &str) {
        println!("[desktop] Opening file manager window at {}", path);
        crate::platform::accessibility::announce("Window", &format!("Files, {}", path));
        self.filemanager_open = true;
        // TK-10: a newly opened window comes to the front.
        self.raise(WinId::FileManager);
        self.fm_navigate(path);
    }

    /// Update mouse position
    pub fn update_mouse(&mut self, x: i32, y: i32) {
        if x != self.mouse_x || y != self.mouse_y {
            crate::platform::power_note_activity();
        }
        self.old_mouse_x = self.mouse_x;
        self.old_mouse_y = self.mouse_y;
        // Trust that coordinates from mouse driver are already clamped
        self.mouse_x = x;
        self.mouse_y = y;
    }

    /// Get mouse position
    pub fn mouse_position(&self) -> (i32, i32) {
        (self.mouse_x, self.mouse_y)
    }

    /// Slice C: browser window rect. Fullscreen present mode
    /// (element.requestFullscreen) maximises the window below
    /// the menu bar; the toolbar stays so close/URL still work
    /// and Escape exits fullscreen.
    fn browser_rect(&self) -> (i32, i32, u32, u32) {
        let (x, y, w, h) = self.win_rect(WinId::Browser);
        (x, y, w as u32, h as u32)
    }

    /// Beta 1.01 slice 2: one geometry source for every window.
    /// Maximised = work area (below the 24 px menu bar, above
    /// the 88 px dock zone); browser fullscreen = everything
    /// below the menu bar. Otherwise the stored position and
    /// the window's fixed size — which is also the restore
    /// geometry, untouched while maximised.
    fn win_rect(&self, win: WinId) -> (i32, i32, i32, i32) {
        let sw = self.screen_w.max(640);
        let sh = self.screen_h.max(480);
        if win == WinId::Browser && crate::browser::is_fullscreen() {
            return (0, 24, sw, sh - 24);
        }
        if self.maximised[win.idx()] {
            return (0, 24, sw, sh - 24 - 88);
        }
        match win {
            WinId::Browser => (self.browser_pos.0, self.browser_pos.1,
                               BROWSER_WIDTH as i32, BROWSER_HEIGHT as i32),
            WinId::FileManager => (self.fm_pos.0, self.fm_pos.1,
                                   FM_WIDTH as i32, FM_HEIGHT as i32),
            WinId::App => {
                let (x, y) = self.app_window.as_ref().map(|w| w.pos)
                    .unwrap_or((crate::desktop::apps::APP_X,
                                crate::desktop::apps::APP_Y));
                (x, y, crate::desktop::apps::APP_W,
                 crate::desktop::apps::APP_H)
            }
        }
    }

    fn win_open(&self, win: WinId) -> bool {
        match win {
            WinId::Browser => self.browser_open,
            WinId::FileManager => self.filemanager_open,
            WinId::App => self.app_window.is_some(),
        }
    }

    /// Title shown in the taskbar for a window.
    fn win_title(&self, win: WinId) -> String {
        match win {
            WinId::Browser => {
                let t = crate::browser::get_title();
                if t.is_empty() || t == "New Tab" {
                    String::from("Browser")
                } else {
                    t.chars().take(18).collect()
                }
            }
            WinId::FileManager => String::from("Files"),
            WinId::App => self.app_window.as_ref()
                .map(|a| String::from(a.title()))
                .unwrap_or_else(|| String::from("App")),
        }
    }

    /// Is the browser showing a first-party app/game page?
    /// Those are app windows, not web pages: no address bar
    /// (design review P0), title is the app's name.
    fn browser_app_page(&self) -> bool {
        let u = self.browser_url.to_ascii_uppercase();
        u.contains("/APPS/") || u.contains("/GAMES/")
            || u.ends_with("/APPS.HTML") || u.ends_with("/APPS.HTM")
    }

    /// Browser toolbar height: 80 with the address bar, 32
    /// (title bar only) on app pages unless the user asked
    /// for the address bar back.
    fn browser_toolbar_h(&self) -> i32 {
        if self.browser_app_page() && !self.browser_chrome_shown {
            32
        } else {
            80
        }
    }
    /// Page content rect inside the browser window (below the
    /// 80 px toolbar). Page coordinates are relative to this,
    /// 1:1 with the page viewport (see sync_browser_viewport).
    fn browser_content_rect(&self) -> (i32, i32, u32, u32) {
        let (bx, by, bw, bh) = self.browser_rect();
        let th = self.browser_toolbar_h();
        (bx, by + th, bw, (bh as i32 - th).max(0) as u32)
    }
    /// Keep the page viewport equal to the content area, so
    /// layout, hit-testing and scroll limits match what is
    /// visible (fullscreen included). Returns true if it changed.
    fn sync_browser_viewport(&mut self) -> bool {
        if !self.browser_open {
            return false;
        }
        let (_, _, cw, ch) = self.browser_content_rect();
        if crate::browser::viewport() != (cw, ch) {
            crate::browser::set_viewport(cw, ch);
            return true;
        }
        false
    }
    /// Screen coords -> page coords, if inside the content area
    /// and the browser is the top window there.
    fn page_coords(&self, x: i32, y: i32) -> Option<(f32, f32)> {
        if !self.browser_open || self.top_window_at(x, y) != Some(WinId::Browser) {
            return None;
        }
        let (cx, cy, cw, ch) = self.browser_content_rect();
        if x >= cx && x < cx + cw as i32 && y >= cy && y < cy + ch as i32 {
            Some(((x - cx) as f32, (y - cy) as f32))
        } else {
            None
        }
    }

    fn setup_dock_icons(&mut self) {
        // Calculate dock position (centered at bottom). Stage 11:
        // one icon per hosted app, so the apps are openable by mouse
        // as well as by the serial `launch` command.
        // Positions are placeholders for the default 1280x800
        // screen; `layout_dock_icons` (called from `draw_dock`
        // with the real framebuffer size) is authoritative, so
        // click hit-testing always matches what was drawn.
        // (label, char, icon path, app name)
        // Jeff (20 Dec 2026): Calendar joins the dock; Terminal
        // moves to Settings > Advanced, Users and Paint to the
        // Apps launcher (native: items in LAUNCHER_APPS).
        let defs: [(&str, char, Option<&str>, &str); 10] = [
            ("Browser", 'B', Some("system/icons/globe_icon_64.png"), "browser"),
            ("Files", 'F', Some("system/icons/filemanager_icon_64.png"), "filemanager"),
            ("Notepad", 'N', Some("system/icons/notepad_icon_64.png"), "notepad"),
            ("Calendar", 'C', None, "calendar"),
            ("Tasks", 'K', Some("system/icons/taskmanager_icon_64.png"), "taskmanager"),
            ("Settings", 'S', Some("system/icons/settings_gear.png"), "settings"),
            ("App Store", 'A', Some("system/icons/appstore_icon_64.png"), "appstore"),
            // Beta 1.01 slice 2 (Jeff): Apps + Games launcher
            // panels and the snipping tool, appended so the
            // existing nine keep their positions.
            ("Apps", 'a', None, "launcher-apps"),
            ("Games", 'g', None, "launcher-games"),
            ("Snip", 's', None, "snip"),
        ];
        self.dock_icons = defs
            .iter()
            .map(|(label, ch, path, app)| Icon {
                x: 0,
                y: 0,
                width: self.dock_icon_size,
                height: self.dock_icon_size,
                label: label.to_string(),
                icon_char: *ch,
                icon_path: path.map(|p| p.to_string()),
                action: match *app {
                    "launcher-apps" => IconAction::Launcher(false),
                    "launcher-games" => IconAction::Launcher(true),
                    "snip" => IconAction::Snip,
                    other => IconAction::LaunchApp(other.to_string()),
                },
                is_folder: false,
            })
            .collect();
        self.layout_dock_icons(1280, 800);
    }

    /// Issue #3: place the dock icons for the actual screen size.
    /// The dock bar is `dock_height` (80) px tall, 8 px above the
    /// bottom edge; icons sit 10 px below the bar's top so the
    /// 8 px label under each 48 px icon (at icon_y+52..+60) ends
    /// 10 px above the bar's bottom — fully inside the dock and
    /// on screen at any height, instead of the old fixed-800 px
    /// layout whose labels straddled the bottom edge.
    /// Returns the dock bar's (x, y, width) for `draw_dock`.
    fn layout_dock_icons(&mut self, screen_w: u32, screen_h: u32) -> (i32, i32, u32) {
        let dock_width = (self.dock_icon_size + 16) * self.dock_icons.len() as u32 + 16;
        let dock_x = (screen_w.saturating_sub(dock_width) / 2) as i32;
        let dock_y = screen_h.saturating_sub(self.dock_height + 8) as i32;
        for (i, icon) in self.dock_icons.iter_mut().enumerate() {
            icon.x = dock_x + 16 + (i as i32) * 64;
            icon.y = dock_y + 10;
        }
        (dock_x, dock_y, dock_width)
    }

    fn setup_desktop_icons(&mut self) {
        // Desktop icons: left-hand column (was anchored to old
        // 1024x768-era right-side coordinates, stranded mid-screen
        // at HD). Left margin + fixed grid works at any size and
        // leaves the centre/right clear for windows.
        self.desktop_icons = vec![
            Icon {
                x: 24,
                y: 48,
                width: 64,
                height: 80,
                label: "Documents".to_string(),
                icon_char: 'D',
                icon_path: Some("system/icons/folder_icon_64.png".to_string()),
                action: IconAction::OpenFolder("/home/user/documents".to_string()),
                is_folder: true,
            },
            Icon {
                x: 24,
                y: 148,
                width: 64,
                height: 80,
                label: "Downloads".to_string(),
                icon_char: 'L',
                icon_path: Some("system/icons/folder_icon_64.png".to_string()),
                action: IconAction::OpenFolder("/home/user/downloads".to_string()),
                is_folder: true,
            },
            // Beta 1.01 slice 2 (design review mockup): Pictures,
            // where snips are saved (/PICTURES/SNIPnnn.PNG).
            Icon {
                x: 24,
                y: 248,
                width: 64,
                height: 80,
                label: "Pictures".to_string(),
                icon_char: 'P',
                icon_path: Some("system/icons/folder_icon_64.png".to_string()),
                action: IconAction::OpenFolder("/PICTURES".to_string()),
                is_folder: true,
            },
        ];
    }

    /// Draw the entire desktop
    pub fn draw(&mut self, driver: &mut VesaDriver) {
        // Logged out via the LenaOS menu: the login screen owns
        // the display; desktop redraws (clock, timers, mouse)
        // must not paint over it.
        if self.logged_out {
            return;
        }
        // Resource-monitor history: at most one sample/sec.
        crate::mm::sample_history();
        let frame_t0 = crate::drivers::timer::elapsed_ms();
        // TK-02: render the whole frame into the off-screen backbuffer
        // and flip it in one bulk copy, so a screendump (or a user)
        // never sees the half-drawn / black intermediate state. If the
        // backbuffer could not be allocated, begin_frame() returns
        // false and every primitive below draws direct, as before.
        driver.begin_frame();
        let info = driver.info();
        let screen_w = info.width;
        let screen_h = info.height;
        self.screen_w = screen_w as i32;
        self.screen_h = screen_h as i32;

        // Draw desktop background (wallpaper preset/image, or flat).
        crate::bundle2::touch::set_screen(screen_w as i32, screen_h as i32);
        if !crate::bundle2::wallpaper::draw(driver) {
            driver.clear(palette::desktop_bg());
        }

        // Draw menu bar
        self.draw_menu_bar(driver, screen_w);

        // Draw desktop icons
        for (idx, icon) in self.desktop_icons.iter().enumerate() {
            self.draw_desktop_icon(driver, icon, self.selected_icon == Some(idx));
        }
        let frame_t_bg = crate::drivers::timer::elapsed_ms();

        // Draw windows in stacking order (TK-10): back to front, so
        // the last entry in z_order is on top. Closed windows are
        // skipped; the order list itself always holds all three.
        for win in self.z_order.clone() {
            // Minimised windows stay open but are not drawn
            // (Beta 1.01 slice 2); the taskbar shows them.
            if self.minimised[win.idx()] {
                continue;
            }
            match win {
                WinId::Browser => {
                    if self.browser_open {
                        self.draw_browser_window(driver);
                    }
                }
                WinId::FileManager => {
                    if self.filemanager_open {
                        self.draw_filemanager_window(driver);
                    }
                }
                WinId::App => {
                    if let Some(app) = &self.app_window {
                        self.draw_app_window(driver, app);
                    }
                }
            }
        }

        // Launcher panel above windows, below the dock.
        self.draw_launcher(driver, screen_w, screen_h);
        // Snipping hint / selection border on a full redraw.
        // The saved-under border pixels are stale after a full
        // repaint, so drop them; finish_snip redraws clean
        // before capturing either way.
        if self.snip_mode {
            self.snip_saved.clear();
            if self.snip_start.is_none() {
                let msg = "Snipping: drag a rectangle, click for full screen, Esc cancels";
                let tw = driver.prop_text_width(msg, 1);
                let hx = (screen_w as i32 - tw) / 2 - 16;
                driver.fill_rounded_rect_border(hx, 36, (tw + 32) as u32, 32,
                    8, 0xFF2A3B4D, 0xE60A1119);
                driver.draw_text_prop(msg, hx + 16, 45, 0xFFFFFFFF, 1);
            } else if let Some((x0, y0, x1, y1)) = self.snip_rect {
                Self::draw_snip_border(driver, x0, y0, x1, y1);
            }
        }

        let frame_t_win = crate::drivers::timer::elapsed_ms();
        // Draw dock
        self.draw_dock(driver, screen_w, screen_h);
        // LenaOS power/session menu + confirm dialog, above windows/dock.
        self.draw_power_menu(driver);
        self.draw_magnifier(driver, screen_w, screen_h);
        if crate::platform::accessibility::alert_flash_active() {
            // Visual alert: thick border flash (sound alternative).
            for i in 0..6 {
                driver.draw_rect(i, i, screen_w - 2 * i as u32, screen_h - 2 * i as u32, 0xFFFFFF00);
            }
        }
        if let Some(q) = crate::platform::permissions::pending_prompts().first() {
            if self.prompt_announced_id != Some(q.id) {
                self.prompt_announced_id = Some(q.id);
                crate::platform::accessibility::announce(
                    "Dialog",
                    &format!("Permission request: {} wants to {}", q.principal.name, crate::platform::permissions::describe_capability(&q.capability)),
                );
            }
        }
        crate::bundle2::notify::draw_toasts(driver, screen_w as i32);
        crate::bundle2::touch::draw_osk(driver, screen_w as i32, screen_h as i32);
        self.draw_permission_prompt(driver, screen_w as i32, screen_h as i32);

        // 1.1 power policy overlay: dim halves brightness,
        // display-off/sleep-due blanks. Framebuffer overlay
        // only — no DPMS/backlight actuator in tree (stated
        // in power_policy.rs). Any input wakes (activity).
        match crate::platform::power_state() {
            crate::platform::power_policy::PowerState::Dimmed => {
                driver.fill_rect_blend(0, 0, screen_w, screen_h);
            }
            crate::platform::power_policy::PowerState::DisplayOff
            | crate::platform::power_policy::PowerState::SleepDue => {
                driver.fill_rect(0, 0, screen_w, screen_h, 0xFF000000);
                driver.draw_text_prop(
                    "Display off (power policy) - move mouse or press a key",
                    24, 24, 0xFF666666, 1);
            }
            crate::platform::power_policy::PowerState::Active => {}
        }

        // Issue #79: refresh the cursor save-under buffer from the
        // freshly drawn frame BEFORE drawing the cursor on top.
        // draw() repaints the whole frame (e.g. after a window
        // closes), but the save buffer still held the pixels from
        // before the redraw; the next mouse move then restored that
        // stale 16x16 patch — the dead window's title bar and red
        // close circle — straight onto the visible framebuffer, and
        // nothing ever repainted it. Saving here keeps the buffer
        // in sync with what is actually shown: while a frame is in
        // progress get_pixel reads the backbuffer, i.e. the frame
        // without the cursor, which is exactly what "under the
        // cursor" means.
        self.save_under_cursor(driver);

        // Draw mouse cursor (always on top; suppressed for the
        // snip capture frame).
        if !self.suppress_cursor {
            self.draw_mouse_cursor(driver);
        }

        let frame_t_over = crate::drivers::timer::elapsed_ms();
        // TK-02: flip the finished frame to the visible
        // framebuffer (1.1: damaged rects only when the
        // shadow is valid; stats feed the [frame] log).
        let present_stats = driver.present();
        let frame_t_end = crate::drivers::timer::elapsed_ms();
        frame_timing_record(
            screen_w,
            screen_h,
            frame_t_bg.saturating_sub(frame_t0),
            frame_t_win.saturating_sub(frame_t_bg),
            frame_t_over.saturating_sub(frame_t_win),
            frame_t_end.saturating_sub(frame_t_over),
            present_stats,
        );
    }

    /// Draw mouse cursor
    /// Save the pixels under the cursor to the save buffer
    fn save_under_cursor(&mut self, driver: &VesaDriver) {
        let info = driver.info();
        let screen_w = info.width as i32;
        let screen_h = info.height as i32;
        
        // Validate mouse position is within bounds before saving
        if self.mouse_x < 0 || self.mouse_y < 0 || 
           self.mouse_x >= screen_w || self.mouse_y >= screen_h {
            // Mouse out of bounds - mark buffer as invalid
            self.save_buffer_valid = false;
            return;
        }
        
        self.save_buffer_x = self.mouse_x;
        self.save_buffer_y = self.mouse_y;
        
        let mut idx = 0;
        for y in 0..CURSOR_SIZE as i32 {
            for x in 0..CURSOR_SIZE as i32 {
                let px = self.mouse_x + x;
                let py = self.mouse_y + y;
                
                if px >= 0 && px < screen_w && py >= 0 && py < screen_h {
                    self.save_buffer[idx] = driver.get_pixel(px as u32, py as u32);
                } else {
                    self.save_buffer[idx] = 0;
                }
                idx += 1;
            }
        }
        self.save_buffer_valid = true;
    }
    
    /// Restore the pixels from the save buffer (erase cursor)
    fn restore_under_cursor(&self, driver: &mut VesaDriver) {
        if !self.save_buffer_valid {
            return;
        }
        
        // Validate save buffer position is within bounds
        if self.save_buffer_x < 0 || self.save_buffer_y < 0 {
            return;
        }
        
        let info = driver.info();
        let screen_w = info.width as i32;
        let screen_h = info.height as i32;
        
        if self.save_buffer_x >= screen_w || self.save_buffer_y >= screen_h {
            return;
        }
        
        let mut idx = 0;
        for y in 0..CURSOR_SIZE as i32 {
            for x in 0..CURSOR_SIZE as i32 {
                let px = self.save_buffer_x + x;
                let py = self.save_buffer_y + y;
                
                if px >= 0 && px < screen_w && py >= 0 && py < screen_h {
                    driver.set_pixel(px as u32, py as u32, self.save_buffer[idx]);
                }
                idx += 1;
            }
        }
    }

    fn draw_mouse_cursor(&self, driver: &mut VesaDriver) {
        // Beta 1.01 slice 2 (Jeff: "mouse pointer square ->
        // nice arrow cursor"): the old bitmap was a near-solid
        // 9x11 rectangle — literally the square he saw. This
        // is a proper arrow: tip at the hotspot (0,0), concave
        // tail notch. '#' = black outline, 'W' = white fill.
        const ARROW: &[&str] = &[
            "#",
            "##",
            "#W#",
            "#WW#",
            "#WWW#",
            "#WWWW#",
            "#WWWWW#",
            "#WWWWWW#",
            "#WWWWWWW#",
            "#WWWWWWWW#",
            "#WWWWWWWWWW#",
            "#WWWWWW#####",
            "#WWWW#W#",
            "#WW##W#",
            "#W# ##W#",
            "##   ##W#",
            "#     ##W#",
            "       ##W#",
            "        ###",
        ];
        let (screen_w, screen_h) = {
            let info = driver.info();
            (info.width, info.height)
        };
        // Scaled by the cursor-size accessibility setting (1..3).
        let scale = crate::platform::accessibility::cursor_size() as i32;
        for (oy, row) in ARROW.iter().enumerate() {
            for (ox, cell) in row.chars().enumerate() {
                let colour = match cell {
                    '#' => 0xFF000000,
                    'W' => 0xFFFFFFFF,
                    _ => continue,
                };
                for sy in 0..scale {
                    for sx in 0..scale {
                        let px = self.mouse_x + ox as i32 * scale + sx;
                        let py = self.mouse_y + oy as i32 * scale + sy;
                        if px >= 0 && px < screen_w as i32
                            && py >= 0 && py < screen_h as i32
                        {
                            driver.set_pixel(px as u32, py as u32, colour);
                        }
                    }
                }
            }
        }
    }

    /// Redraw the area where the old cursor was (to erase it)
    fn redraw_cursor_area(&self, driver: &mut VesaDriver, x: i32, y: i32) {
        // Redraw a small 20x20 rectangle where the cursor was
        let cursor_size = 20;

        // Copy values from info before the loop to avoid holding immutable borrow
        let (screen_w, screen_h) = {
            let info = driver.info();
            (info.width, info.height)
        };

        for cy in 0..cursor_size {
            for cx in 0..cursor_size {
                let px = x + cx - 2; // Offset to cover cursor properly
                let py = y + cy - 2;

                if px < 0 || py < 0 || px >= screen_w as i32 || py >= screen_h as i32 {
                    continue;
                }

                // Redraw this pixel based on what should be there
                let color = self.get_background_color(px, py, screen_w, screen_h);
                driver.set_pixel(px as u32, py as u32, color);
            }
        }
    }

    /// Get the color that should be at a given position (based on desktop layout)
    fn get_background_color(&self, x: i32, y: i32, screen_w: u32, screen_h: u32) -> u32 {
        // Bounds check first
        if x < 0 || y < 0 || x >= screen_w as i32 || y >= screen_h as i32 {
            return palette::desktop_bg(); // Return default for out of bounds
        }

        // Menu bar area
        if y < self.menu_bar_height as i32 {
            return palette::menu_bar_bg();
        }

        // Dock area - check for underflow
        if screen_h > self.dock_height + 8 {
            let dock_y = screen_h - self.dock_height - 8;
            if y >= dock_y as i32 {
                let dock_width = (self.dock_icon_size + 16) * self.dock_icons.len() as u32 + 16;

                // Check for underflow in dock_x calculation
                if screen_w > dock_width {
                    let dock_x = (screen_w - dock_width) / 2;

                    if x >= dock_x as i32 && x < (dock_x + dock_width) as i32 {
                        return palette::dock_bg();
                    }
                }
            }
        }

        // Check if inside browser window
        if self.browser_open {
            let (bx, by, bw, bh) = self.browser_rect();
            if x >= bx && x < (bx + bw as i32) &&
               y >= by && y < (by + bh as i32) {
                // Inside browser - would need more detailed check
                return palette::window_bg();
            }
        }

        // Default desktop background
        palette::desktop_bg()
    }

    /// Pixels in the corner cutouts of a rounded rect
    /// (x, y, w, h, r), with the colours currently in the frame —
    /// what is behind the window (desktop, or a window beneath it
    /// in the z-order). A window that blits a rectangular page over
    /// its own corners (the browser) restores these after painting,
    /// so the blit does not square the corners off again.
    /// `fill_rounded_rect` itself never paints the cutouts, so
    /// windows whose content stays inside the rect do not need this.
    fn corner_cutout_pixels(driver: &VesaDriver, x: i32, y: i32, w: i32, h: i32, r: i32) -> Vec<(i32, i32, u32)> {
        let mut out = Vec::new();
        for row in 0..h {
            let inset = VesaDriver::rounded_rect_inset(row, h, r);
            if inset == 0 {
                continue;
            }
            for px in 0..inset {
                let (lx, rx) = (x + px, x + w - 1 - px);
                let py = y + row;
                if lx >= 0 && py >= 0 {
                    out.push((lx, py, driver.get_pixel(lx as u32, py as u32)));
                }
                if rx >= 0 && py >= 0 {
                    out.push((rx, py, driver.get_pixel(rx as u32, py as u32)));
                }
            }
        }
        out
    }

    fn restore_cutout_pixels(driver: &mut VesaDriver, pxs: &[(i32, i32, u32)]) {
        for &(x, y, c) in pxs {
            if x >= 0 && y >= 0 {
                driver.set_pixel(x as u32, y as u32, c);
            }
        }
    }

    /// Beta 1.01 slice 2: close / minimise / maximise controls
    /// on every window (design review P0 — TK2-12 removed the
    /// yellow/green circles because no function sat behind
    /// them; now minimisation + taskbar and maximisation do).
    /// Centres at (x+12, y+16), (x+32, ...), (x+52, ...),
    /// glyphs drawn in dark ink on the traffic-light colours
    /// so the meaning is not colour alone.
    fn draw_window_controls(&self, driver: &mut VesaDriver, x: i32, y: i32, win: WinId) {
        let ink = 0xFF1A1A1A;
        // Close (red, x glyph)
        driver.fill_circle(x + 12, y + 16, 6, 0xFFFF5F56);
        driver.draw_line(x + 9, y + 13, x + 15, y + 19, ink);
        driver.draw_line(x + 15, y + 13, x + 9, y + 19, ink);
        // Minimise (yellow, bar glyph)
        driver.fill_circle(x + 32, y + 16, 6, 0xFFFFBD2E);
        driver.fill_rect(x + 28, y + 15, 8, 2, ink);
        // Maximise / restore (green, square glyph; double
        // square when maximised)
        driver.fill_circle(x + 52, y + 16, 6, 0xFF27C93F);
        if self.maximised[win.idx()] {
            driver.draw_rect(x + 48, y + 14, 6, 6, ink);
            driver.draw_rect(x + 51, y + 11, 6, 6, ink);
        } else {
            driver.draw_rect(x + 48, y + 12, 8, 8, ink);
        }
    }

    /// Which window control (0 close, 1 minimise, 2 maximise)
    /// is at (x, y), if any. Hit radius 10, larger than the
    /// drawn 6 px circle — these are small targets.
    fn window_control_at(&self, win: WinId, x: i32, y: i32) -> Option<usize> {
        let (wx, wy, _, _) = self.win_rect(win);
        for (i, cx) in [wx + 12, wx + 32, wx + 52].iter().enumerate() {
            let dx = x - cx;
            let dy = y - (wy + 16);
            if dx * dx + dy * dy < 100 {
                return Some(i);
            }
        }
        None
    }

    fn minimise_window(&mut self, win: WinId) {
        self.minimised[win.idx()] = true;
        self.drag = None;
        println!("[desktop] Minimised {}", self.win_title(win));
        crate::platform::accessibility::announce(
            "Window", &format!("{} minimised", self.win_title(win)));
    }

    fn toggle_maximise(&mut self, win: WinId) {
        let i = win.idx();
        self.maximised[i] = !self.maximised[i];
        self.minimised[i] = false;
        self.raise(win);
        if win == WinId::Browser {
            self.sync_browser_viewport();
        }
        println!("[desktop] {} {}",
            if self.maximised[i] { "Maximised" } else { "Restored" },
            self.win_title(win));
        crate::platform::accessibility::announce("Window",
            &format!("{} {}", self.win_title(win),
                if self.maximised[i] { "maximised" } else { "restored" }));
    }

    fn close_window(&mut self, win: WinId) {
        match win {
            WinId::Browser => {
                println!("[desktop] Closing browser window");
                crate::platform::accessibility::announce("Window", "Browser closed");
                self.browser_open = false;
                self.browser_url_focused = false;
                self.page_pressed = false;
                crate::browser::set_fullscreen(false);
            }
            WinId::FileManager => {
                println!("[desktop] Closing file manager window");
                crate::platform::accessibility::announce("Window", "Files closed");
                self.filemanager_open = false;
            }
            WinId::App => {
                if let Some(app) = &mut self.app_window {
                    // TK2-40: unsaved Notepad asks first.
                    if app.kind == crate::desktop::apps::AppKind::Notepad
                        && app.note_dirty()
                    {
                        app.confirm_close = true;
                        println!("[desktop] Notepad has unsaved changes — asking before close");
                        return;
                    }
                    println!("[desktop] Closing app window: {}", app.title());
                }
                self.app_window = None;
            }
        }
        self.minimised[win.idx()] = false;
        self.maximised[win.idx()] = false;
        self.drag = None;
    }

    /// Draw browser window
    fn draw_browser_window(&self, driver: &mut VesaDriver) {
        // TK-11: the window moves, so geometry is local, not the constants.
        // Slice C: fullscreen maximises it (browser_rect).
        let (bx, by, bw, bh) = self.browser_rect();
        let url_w = bw - 160;
        let url_x = bx + 80;
        let url_y = by + 40;
        let go_x = bx + bw as i32 - 70;
        let go_y = by + 40;
        let content_x = bx;
        // App pages hide the address bar (toolbar 32, not 80).
        let toolbar_h = self.browser_toolbar_h();
        let content_y = by + toolbar_h;
        // Window shadow (optional, simple darkening)
        // TK-02: blended shadow — the old raw shadow fill was written
        // unblended and read as opaque black, blacking the frame out.
        driver.fill_rounded_rect_blend(bx + 4, by + 4, bw, bh, WINDOW_RADIUS);

        // Rounded corners: the page blit below is rectangular and
        // would paint over the bottom corners. Save what is behind
        // the window *after* the shadow, so the restore puts the
        // shadowed desktop back (the shadow legitimately darkens
        // the bottom-right cutout) instead of erasing the shadow.
        let cutouts = Self::corner_cutout_pixels(driver, bx, by, bw as i32, bh as i32, WINDOW_RADIUS);

        // Window background + 1 px border, both rounded.
        driver.fill_rounded_rect_border(
            bx,
            by,
            bw,
            bh,
            WINDOW_RADIUS,
            0xFF888888,
            palette::window_bg()
        );

        // Title bar: rounded top corners, square bottom edge, inset
        // 1 px so the border ring shows around it.
        driver.fill_rounded_rect_top(
            bx + 1,
            by + 1,
            bw - 2,
            32,
            WINDOW_RADIUS - 1,
            palette::window_title()
        );

        // Title text: the app/document name only. The stale
        // "WebbOS Browser - <title>" prefix went in Beta 1.01
        // slice 2 (design review P0); on app pages the title
        // is the app's name, in Browser it is the page title.
        let title = crate::browser::get_title();
        let title = if title.is_empty() || title == "New Tab" {
            String::from(msg("browser"))
        } else {
            title
        };
        driver.draw_text_prop(&title, bx + 72, by + 10, palette::text_black(), 1);

        // Close / minimise / maximise (Beta 1.01 slice 2).
        self.draw_window_controls(driver, bx, by, WinId::Browser);

        if toolbar_h == 32 {
            // App window: back + Address buttons in the title
            // bar instead of the full browser furniture.
            driver.fill_rounded_rect_border(bx + bw as i32 - 172, by + 4, 30, 24,
                BUTTON_RADIUS, 0xFFCCCCCC, 0xFFE0E0E0);
            driver.draw_text_prop("<", bx + bw as i32 - 162, by + 10,
                palette::text_black(), 1);
            driver.fill_rounded_rect_border(bx + bw as i32 - 132, by + 4, 122, 24,
                BUTTON_RADIUS, 0xFFCCCCCC, 0xFFE0E0E0);
            driver.draw_text_prop("Address bar", bx + bw as i32 - 116, by + 10,
                palette::text_black(), 1);
        } else {
        // Address bar (URL text comes from state; focused bar shows a cursor)
        driver.fill_rect(
            url_x,
            url_y,
            url_w,
            BROWSER_URL_H,
            // Beta 1.01: Ctrl-A / click selection is visible.
            if self.browser_url_focused && self.select_all && !self.browser_url.is_empty() {
                0xFFCCE5FF
            } else {
                0xFFFFFFFF
            }
        );
        driver.draw_rect(
            url_x,
            url_y,
            url_w,
            BROWSER_URL_H,
            if self.browser_url_focused { 0xFF4488FF } else { 0xFFCCCCCC }
        );
        if self.browser_url.is_empty() {
            driver.draw_text_prop("Type an address, e.g. https://example.org", bx + 90, by + 48, 0xFFAAAAAA, 1);
        } else {
            // Show the URL, plus a text cursor when focused.
            // TK2-28: the bar is ~100 chars wide on screen; a longer
            // URL shows its tail (the part being typed) instead of
            // only the head.
            let total = self.browser_url.chars().count();
            let skip = total.saturating_sub(100);
            let shown: String = self.browser_url.chars().skip(skip).collect();
            driver.draw_text_prop(&shown, bx + 90, by + 48, 0xFF333333, 1);
            if self.browser_url_focused {
                // Caret bar at the edit position (Beta 1.01),
                // not just an underscore glued to the end.
                let caret_chars = self.browser_url[..self.browser_url_caret.min(self.browser_url.len())]
                    .chars().count();
                let in_shown = caret_chars.saturating_sub(skip).min(shown.chars().count());
                let prefix: String = shown.chars().take(in_shown).collect();
                let cx = bx + 90 + driver.prop_text_width(&prefix, 1);
                driver.fill_rect(cx, url_y + 5, 2, 18, 0xFF4488FF);
            }
        }

        // Go button (rounded, like the other buttons)
        driver.fill_rounded_rect_border(
            go_x,
            go_y,
            BROWSER_GO_W,
            BROWSER_GO_H,
            BUTTON_RADIUS,
            0xFFCCCCCC,
            0xFFE0E0E0
        );
        driver.draw_text_prop("Go", go_x + 20, go_y + 8, palette::text_black(), 1);

        } // end address-bar toolbar (hidden on app pages)

        // Content area: blit the rendered page if one is loaded,
        // otherwise show the welcome message.

        let page_drawn = crate::browser::with_framebuffer(|w, h, data| {
            driver.blit_clipped(
                data, w, h,
                content_x, content_y,
                bw, (bh as i32 - toolbar_h).max(0) as u32,
            );
        });
        if page_drawn.is_none() {
            driver.draw_text_prop(msg("welcome_browser"), bx + 40, content_y, palette::text_black(), 2);
            driver.draw_text_prop(msg("browser_subtitle"), bx + 40, content_y + 40, 0xFF666666, 1);

            // Some demo content
            driver.draw_text_prop(msg("features"), bx + 40, content_y + 80, palette::text_black(), 1);
            driver.draw_text_prop("- HTML5 parsing engine", bx + 60, content_y + 100, 0xFF666666, 1);
            driver.draw_text_prop("- CSS3 styling support", bx + 60, content_y + 120, 0xFF666666, 1);
            driver.draw_text_prop("- JavaScript with DOM and events", bx + 60, content_y + 140, 0xFF666666, 1);
            driver.draw_text_prop("- WebAssembly parsing only (no execution yet)", bx + 60, content_y + 160, 0xFF666666, 1);
        }

        // Navigation buttons (rounded; address-bar toolbar only)
        if toolbar_h == 80 {
        driver.fill_rounded_rect_border(bx + 10, by + 40, 30, 28, BUTTON_RADIUS, 0xFFCCCCCC, 0xFFE0E0E0);
        driver.draw_text_prop("<", bx + 20, by + 48, palette::text_black(), 1);

        driver.fill_rounded_rect_border(bx + 45, by + 40, 30, 28, BUTTON_RADIUS, 0xFFCCCCCC, 0xFFE0E0E0);
        driver.draw_text_prop(">", bx + 55, by + 48, palette::text_black(), 1);
        }

        // The page blit above is rectangular: restore the corner
        // cutouts so the window keeps its rounded corners.
        Self::restore_cutout_pixels(driver, &cutouts);
    }

    /// TK2-29: rows of the File Manager listing visible at once:
    /// entries start at fy+48, 20 px per row, 8 px bottom margin.
    /// Rows visible at the window's current height (maximised
    /// Files shows more rows; Beta 1.01 slice 2).
    fn fm_visible_rows(&self) -> usize {
        let (_, _, _, h) = self.win_rect(WinId::FileManager);
        ((h - 48 - 28) / 20).max(1) as usize // 28: keyboard hint row
    }

    /// TK2-30: rows shown in the File Manager listing, including
    /// the ".." row when the path is not "/".
    fn fm_display_count(&self) -> usize {
        self.filemanager_entries.len() + usize::from(self.fm_path != "/")
    }

    /// TK2-30: name shown on display row `idx` (".." for row 0
    /// when the path is not "/"), or None when out of range.
    fn fm_row_name(&self, idx: usize) -> Option<String> {
        if self.fm_path != "/" {
            if idx == 0 {
                return Some(String::from(".."));
            }
            return self.filemanager_entries.get(idx - 1).map(|(n, _)| n.clone());
        }
        self.filemanager_entries.get(idx).map(|(n, _)| n.clone())
    }

    /// Beta 1.01: is display row `idx` a folder (".." counts)?
    fn fm_row_is_dir(&self, idx: usize) -> bool {
        if self.fm_path != "/" {
            if idx == 0 {
                return true;
            }
            return self.filemanager_entries.get(idx - 1).map(|(_, d)| *d).unwrap_or(false);
        }
        self.filemanager_entries.get(idx).map(|(_, d)| *d).unwrap_or(false)
    }

    /// Beta 1.01: full path of display row `idx`.
    fn fm_row_path(&self, idx: usize) -> Option<String> {
        let name = self.fm_row_name(idx)?;
        if name == ".." {
            return Some(match self.fm_path.rfind('/') {
                Some(0) | None => String::from("/"),
                Some(i) => self.fm_path[..i].to_string(),
            });
        }
        Some(if self.fm_path == "/" {
            format!("/{}", name)
        } else {
            format!("{}/{}", self.fm_path, name)
        })
    }

    /// TK2-30: display-row index of the point (x, y) in the
    /// listing area, or None when the click is outside it.
    fn fm_row_at(&self, y: i32) -> Option<usize> {
        let (_, fy, _, _) = self.win_rect(WinId::FileManager);
        let rel = y - (fy + 48);
        if rel < 0 || rel >= (self.fm_visible_rows() as i32) * 20 {
            return None;
        }
        let idx = self.fm_scroll + (rel / 20) as usize;
        if idx < self.fm_display_count() {
            Some(idx)
        } else {
            None
        }
    }

    /// TK2-30: show directory `path` in the File Manager: reload
    /// the listing, reset scroll and selection.
    fn fm_navigate(&mut self, path: &str) {
        self.fm_path = String::from(path);
        let names = crate::fs::boot_disk::list_dir(path).unwrap_or_default();
        self.filemanager_entries = names
            .into_iter()
            .map(|name| {
                let child = if path == "/" {
                    format!("/{}", name)
                } else {
                    format!("{}/{}", path, name)
                };
                let is_dir = crate::fs::boot_disk::is_dir(&child);
                (name, is_dir)
            })
            .collect();
        // Folders first, then files, each A-Z (case-insensitive):
        // the listing Jeff saw mixed them as bare names.
        self.filemanager_entries.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()))
        });
        self.fm_scroll = 0;
        // First row selected, so arrow keys have somewhere to
        // start from (Beta 1.01: arrows move the selection).
        self.fm_selected = if self.fm_display_count() > 0 { Some(0) } else { None };
        self.select_all = false;
        println!("[desktop] File Manager navigated to {}", path);
    }

    /// Beta 1.01: move the File Manager selection to row `idx`
    /// (clamped), scrolling so it stays visible.
    fn fm_select(&mut self, idx: usize) {
        let count = self.fm_display_count();
        if count == 0 {
            self.fm_selected = None;
            return;
        }
        let idx = idx.min(count - 1);
        self.fm_selected = Some(idx);
        if idx < self.fm_scroll {
            self.fm_scroll = idx;
        } else if idx >= self.fm_scroll + self.fm_visible_rows() {
            self.fm_scroll = idx + 1 - self.fm_visible_rows();
        }
        if let Some(name) = self.fm_row_name(idx) {
            println!("[desktop] File Manager selected {}", name);
        }
    }

    /// Beta 1.01: open display row `idx` — folder navigates,
    /// .htm/.html opens in the browser (Jeff: double-click did
    /// nothing), .txt/.md/.log opens in Notepad.
    fn fm_open_row(&mut self, idx: usize) -> bool {
        let Some(name) = self.fm_row_name(idx) else { return false };
        let Some(path) = self.fm_row_path(idx) else { return false };
        self.fm_selected = Some(idx);
        if name == ".." || self.fm_row_is_dir(idx) {
            self.fm_navigate(&path);
            return true;
        }
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".htm") || lower.ends_with(".html") {
            println!("[desktop] File Manager opening {} in browser", path);
            self.browser_open = true;
            self.raise(WinId::Browser);
            self.browser_url = format!("file://{}", path);
            self.browser_url_caret = self.browser_url.len();
            self.browser_url_focused = false;
            self.select_all = false;
            self.sync_browser_viewport();
            self.browser_navigate();
            return true;
        }
        if lower.ends_with(".txt") || lower.ends_with(".md") || lower.ends_with(".log") {
            println!("[desktop] File Manager opening {} in Notepad", path);
            if self.open_app_window("notepad") {
                if let Some(app) = &mut self.app_window {
                    app.note_open(&path);
                }
            }
            return true;
        }
        println!("[desktop] File Manager selected {} (no viewer for this type yet)", name);
        true
    }

    /// TK2-29: clamp `fm_scroll` to the entries that exist, and
    /// move it by `delta` rows (negative = up). Always leaves the
    /// last page full when the listing is longer than the window.
    fn fm_scroll_by(&mut self, delta: isize) {
        let max = self.fm_display_count().saturating_sub(self.fm_visible_rows());
        let cur = self.fm_scroll as isize;
        let next = (cur + delta).clamp(0, max as isize);
        self.fm_scroll = next as usize;
        println!("[desktop] File Manager scroll to {}", self.fm_scroll);
    }

    /// TK2-29: scrollbar geometry (track x/y/h, thumb y/h), in
    /// window-relative pixels. The track runs the full height of
    /// the listing area; the thumb is sized by visible/total.
    fn fm_scrollbar(&self) -> (i32, i32, i32, i32, i32) {
        let (fx, fy, fw, fh) = self.win_rect(WinId::FileManager);
        let track_x = fx + fw - 16;
        let track_y = fy + 40;
        let track_h = fh - 48;
        let total = self.fm_display_count();
        let visible = self.fm_visible_rows();
        if total <= visible {
            return (track_x, track_y, track_h, track_y, track_h);
        }
        let max = total - visible;
        let thumb_h = ((track_h as usize * visible) / total).max(20) as i32;
        let thumb_y = track_y + ((track_h - thumb_h) * self.fm_scroll as i32) / max as i32;
        (track_x, track_y, track_h, thumb_y, thumb_h)
    }

    /// Draw the File Manager window: a plain listing of the boot disk
    /// root. TK2-29: the listing scrolls — keyboard Up/Down/PageUp/
    /// PageDown/Home/End when the window is on top, or click the
    /// scrollbar track to page — so every entry is reachable.
    /// Entries are loaded when the window is opened.
    fn draw_filemanager_window(&self, driver: &mut VesaDriver) {
        let (fx, fy, fw, fh) = self.win_rect(WinId::FileManager);
        let (fw_u, fh_u) = (fw as u32, fh as u32);
        // Window shadow + background + border, all rounded.
        // TK-02: blended shadow (see browser window above).
        driver.fill_rounded_rect_blend(fx + 4, fy + 4, fw_u, fh_u, WINDOW_RADIUS);
        driver.fill_rounded_rect_border(fx, fy, fw_u, fh_u, WINDOW_RADIUS, 0xFF888888, palette::window_bg());
        // Title bar: rounded top corners, square bottom edge.
        driver.fill_rounded_rect_top(fx + 1, fy + 1, fw_u - 2, 32, WINDOW_RADIUS - 1, palette::window_title());
        let title = format!(
            "{} - {} ({} {})", msg("file_manager"), self.fm_path,
            self.filemanager_entries.len(), msg("entries"));
        driver.draw_text_prop(&title, fx + 72, fy + 10, palette::text_black(), 1);
        self.draw_window_controls(driver, fx, fy, WinId::FileManager);

        // Entries, one per line, from the scroll offset. Row 0 is
        // ".." when the path is not "/" (TK2-30); the selected row
        // is highlighted.
        let mut y = fy + 48;
        for idx in self.fm_scroll..(self.fm_scroll + self.fm_visible_rows()) {
            let Some(name) = self.fm_row_name(idx) else { break };
            if self.fm_selected == Some(idx) {
                driver.fill_rect(fx + 8, y - 2, (fw - 32) as u32, 18, 0xFFCCE5FF);
            }
            // Beta 1.01: folder icon (amber, with tab) vs file
            // icon (white page, folded corner) — folders were
            // bare names indistinguishable from files. Folder
            // names also get a trailing "/" in the listing.
            if self.fm_row_is_dir(idx) {
                driver.fill_rect(fx + 14, y + 1, 10, 4, 0xFFD9A441);
                driver.fill_rect(fx + 14, y + 4, 20, 13, 0xFFF2C14E);
                driver.draw_rect(fx + 14, y + 4, 20, 13, 0xFFB07F24);
                let shown = if name == ".." { name.clone() } else { format!("{}/", name) };
                driver.draw_text_prop(&shown, fx + 42, y, 0xFF1D4E79, 1);
            } else {
                driver.fill_rect(fx + 17, y + 1, 14, 16, 0xFFFFFFFF);
                driver.draw_rect(fx + 17, y + 1, 14, 16, 0xFF888888);
                driver.fill_rect(fx + 27, y + 1, 4, 4, 0xFFCCCCCC);
                driver.fill_rect(fx + 20, y + 8, 8, 1, 0xFFAAAAAA);
                driver.fill_rect(fx + 20, y + 12, 8, 1, 0xFFAAAAAA);
                driver.draw_text_prop(&name, fx + 42, y, palette::text_black(), 1);
            }
            y += 20;
        }
        if self.fm_display_count() == 0 {
            driver.draw_text_prop(msg("empty_or_not_mounted"), fx + 42, fy + 48, 0xFF666666, 1);
        }
        // Keyboard hint, bottom of the window.
        driver.draw_text_prop(
            "Up/Down: select   Enter: open   type: jump",
            fx + 14, fy + fh - 18, 0xFF888888, 1);

        // Scrollbar (TK2-29): only when the listing is longer
        // than the window. The thumb shows where the visible
        // page sits in the whole listing.
        if self.fm_display_count() > self.fm_visible_rows() {
            let (tx, ty, th, hy, hh) = self.fm_scrollbar();
            driver.fill_rect(tx, ty, 10, th as u32, 0xFFE8E8E8);
            driver.draw_rect(tx, ty, 10, th as u32, 0xFFCCCCCC);
            driver.fill_rect(tx + 1, hy, 8, hh as u32, 0xFF888888);
        }
    }

    /// Draw the native app window (Stage 11). One window, one app;
    /// the toolbar buttons are laid out by `app_toolbar_button` and
    /// hit-tested by `app_button_hit` with the same geometry.
    fn draw_app_window(&self, driver: &mut VesaDriver, app: &crate::desktop::apps::AppWindow) {
        use crate::desktop::apps::AppKind;
        // Current rect (maximised fills the work area; the
        // content layout below is width/height-relative).
        let (x, y, rw, rh) = self.win_rect(WinId::App);
        let w = rw as u32;
        let h = rh as u32;
        // TK-02: blended shadow (see browser window above).
        driver.fill_rounded_rect_blend(x + 4, y + 4, w, h, WINDOW_RADIUS);
        driver.fill_rounded_rect_border(x, y, w, h, WINDOW_RADIUS, 0xFF888888, palette::window_bg());
        driver.fill_rounded_rect_top(x + 1, y + 1, w - 2, 32, WINDOW_RADIUS - 1, palette::window_title());
        driver.draw_text_prop(app.title(), x + 72, y + 10, palette::text_black(), 1);
        self.draw_window_controls(driver, x, y, WinId::App);

        let content_y = y + 68;
        let content_h = h as i32 - 76;
        match app.kind {
            AppKind::Notepad => {
                for (i,key) in ["save","open","save_as","find","replace"].iter().enumerate() {
                    self.app_toolbar_button(driver, x, y, i as i32, msg(key));
                }
                let (words,chars,lines_n) = app.note_counts();
                driver.draw_text_prop(&format!("{} {} {} {} {} {}{}",words,msg("words"),chars,msg("chars"),lines_n,msg("lines"),
                    if app.note_dirty() {" *"} else {""}), x + 462, y + 44, 0xFF666666, 1);
                if app.note_prompt > 0 {
                    let label = match app.note_prompt {1=>"Open file: ",2=>"Save as: ",3=>"Find: ",4=>"Replace: ",_=>"Replace with: "};
                    driver.draw_text_prop(&format!("{}{}_",label,app.note_prompt_text),
                        x+12, y+h as i32-24, palette::text_black(), 1);
                } else {
                    driver.draw_text_prop(&app.note_status, x+12, y+h as i32-24, 0xFF666666, 1);
                }
                // Proportional wrap (#86): the width is in pixels,
                // not characters — a proportional line fits more
                // narrow glyphs than wide ones.
                let scale = crate::platform::text_scale();
                let line_h = 14 * scale as i32;
                let lines = wrap_lines(&app.note_text, (w as i32 - 24) as usize);
                let mut ly = content_y + 8;
                for line in lines.iter().take(((content_h - 16) / line_h) as usize) {
                    if self.select_all && app.note_prompt == 0 && !line.is_empty() {
                        driver.fill_rect(x + 10, ly - 2, w - 20, line_h as u32, 0xFFCCE5FF);
                    }
                    driver.draw_text_prop(line, x + 12, ly, palette::text_black(), scale);
                    ly += line_h;
                }
                // Text cursor at the end of the text
                driver.draw_text_prop("_", x + 12, ly, palette::text_black(), 1);
                // TK2-40: unsaved-changes dialog over the note.
                if app.confirm_close {
                    let px = x + 130;
                    let py = y + 200;
                    driver.fill_rounded_rect_border(px, py, 500, 150, 8, 0xFF888888, 0xFFFFFFFF);
                    driver.draw_text_prop(msg("unsaved_changes"), px + 20, py + 16, palette::text_black(), 1);
                    driver.draw_text_prop(msg("save_before_closing"), px + 20, py + 44, 0xFF666666, 1);
                    for (i, key) in ["save", "discard", "cancel"].iter().enumerate() {
                        let label = msg(key);
                        let (bx, by, bw, bh) = Self::confirm_close_buttons(x, y)[i];
                        driver.fill_rounded_rect_border(bx, by, bw as u32, bh as u32, BUTTON_RADIUS, 0xFFCCCCCC, 0xFFE0E0E0);
                        driver.draw_text_prop(label, bx + 8, by + 8, palette::text_black(), 1);
                    }
                }
            }
            // Terminal stays monospace (#86) but anti-aliased:
            // fixed-width is
            // correct here — columns align and the prompt cursor
            // is placed by `prompt.len() * 8`.
            AppKind::Terminal => {
                self.app_toolbar_button(driver, x, y, 0, msg("clear"));
                let max_lines = ((content_h - 24) / 14) as usize;
                let total = app.term_lines.len();
                // TK2-42: scroll-back. term_scroll = lines hidden
                // below the visible window; 0 = following the tail
                // (as before). The prompt is replaced by a hint
                // while scrolled up, since it lives at the tail.
                let max_scroll = total.saturating_sub(max_lines);
                let scroll = app.term_scroll.min(max_scroll);
                let start = total.saturating_sub(max_lines + scroll);
                let mut ly = content_y + 8;
                for line in app.term_lines.iter().skip(start).take(max_lines) {
                    let shown: String = line.chars().take(((w as i32 - 24) / 8) as usize).collect();
                    driver.draw_text_mono_aa(&shown, x + 12, ly, palette::text_black(), 1);
                    ly += 14;
                }
                if scroll > 0 {
                    driver.draw_text_mono_aa(
                        "^ scrolled back - PgDn to return (Up/Down: history)",
                        x + 12, ly, 0xFF666666, 1);
                } else {
                    if self.select_all && !app.term_input.is_empty() {
                        driver.fill_rect(x + 10, ly - 2, w - 20, 16, 0xFFCCE5FF);
                    }
                    let prompt = format!("{} $ {}", app.term_cwd, app.term_input);
                    driver.draw_text_mono_aa(&prompt, x + 12, ly, palette::text_black(), 1);
                    driver.draw_text_mono_aa("_", x + 12 + (prompt.len() as i32) * 8, ly, palette::text_black(), 1);
                }
                // Scrollbar: only when there is more than a
                // screenful. The thumb shows where the visible
                // page sits in the whole scrollback.
                if total > max_lines {
                    let (tx, ty, th, hy, hh) = app.term_scrollbar();
                    driver.fill_rect(tx, ty, 10, th as u32, 0xFFE8E8E8);
                    driver.draw_rect(tx, ty, 10, th as u32, 0xFFCCCCCC);
                    driver.fill_rect(tx + 1, hy, 8, hh as u32, 0xFF888888);
                }
            }
            AppKind::TaskManager => {
                // Resource monitor (Beta 1.01 slice 4): honest
                // allocator numbers, same snapshot as serial
                // `memory`. Single address space: no per-app
                // allocator tagging exists, so the only
                // per-app figure is this window's own buffers;
                // the rest is labelled unattributed, not
                // invented per process.
                self.app_toolbar_button(driver, x, y, 0, msg("refresh"));
                self.app_toolbar_button(driver, x, y, 1, msg("end_task"));
                self.app_toolbar_button(driver, x, y, 2, msg("sort"));
                driver.draw_text_prop(&app.task_status, x + 290, y + 44, 0xFF666666, 1);
                let procs = app.sorted_processes();
                let s = crate::mm::snapshot();
                let mib = |b: u64| format!("{}.{} MiB", b / 1048576, (b % 1048576) * 10 / 1048576);
                let pct = if s.total > 0 { s.used * 100 / s.total } else { 0 };
                driver.draw_text_prop(
                    &format!("Processes: {}   Heap: {} used / {} total ({}%)",
                        procs.len(), mib(s.used), mib(s.total), pct),
                    x + 12, content_y + 8, palette::text_black(), 1);
                // Heap bar with warn/refuse watermark markers:
                // free below warn = toast, below refuse (and
                // largest block small) = new page loads refused.
                let bar_w = (w - 24).max(60);
                let frac = if s.total > 0 { (s.used * bar_w as u64 / s.total) as u32 } else { 0 };
                driver.fill_rect(x + 12, content_y + 26, bar_w as u32, 10, 0xFFE8E8E8);
                driver.fill_rect(x + 12, content_y + 26, frac.min(bar_w as u32), 10,
                    match s.pressure {
                        crate::mm::HeapPressure::Ok => 0xFF4A90D9,
                        crate::mm::HeapPressure::Warn => 0xFFE0A030,
                        crate::mm::HeapPressure::Refuse => 0xFFD94A4A,
                    });
                for (free_at, colour) in [(s.warn_free, 0xFFE0A030u32), (s.refuse_free, 0xFFD94A4A)] {
                    if s.total > free_at {
                        let mx = x + 12 + ((s.total - free_at) * bar_w as u64 / s.total) as i32;
                        driver.fill_rect(mx, content_y + 24, 2, 14, colour);
                    }
                }
                // History graph: used KiB, 1 sample/sec, last
                // 64 samples (ring in mm). Scale = heap total,
                // so the line's height is the bar's fraction.
                driver.draw_text_prop("Heap used, last 64s (1 sample/s)",
                    x + 12, content_y + 44, 0xFF666666, 1);
                let (hist, n, _peak) = crate::mm::history();
                let (gx, gy, gw, gh) = (x + 12, content_y + 62, 360i32, 72i32);
                driver.fill_rect(gx, gy, gw as u32, gh as u32, 0xFFF4F7FA);
                driver.draw_rect(gx, gy, gw as u32, gh as u32, 0xFFCCCCCC);
                if n >= 2 && s.total > 0 {
                    let total_kib = (s.total / 1024).max(1);
                    let pt = |i: usize| {
                        let px = gx + 2 + (i as i32 * (gw - 4)) / 63;
                        let py = gy + gh - 2
                            - ((hist[i] as u64 * (gh as u64 - 4)) / total_kib).min(gh as u64 - 4) as i32;
                        (px, py)
                    };
                    for i in 1..n {
                        let (x0, y0) = pt(i - 1);
                        let (x1, y1) = pt(i);
                        driver.draw_line(x0, y0, x1, y1, 0xFF4A90D9);
                    }
                } else {
                    driver.draw_text_prop("collecting samples...",
                        gx + 8, gy + 28, 0xFF888888, 1);
                }
                let frag_pct = if s.free > 0 { s.fragmented * 100 / s.free } else { 0 };
                let stats = [
                    format!("Free {}   largest block {}", mib(s.free), mib(s.largest_free)),
                    format!("Fragmented {} ({}% of free)", mib(s.fragmented), frag_pct),
                    format!("Peak used (sampled) {}", mib(s.peak_used)),
                    format!("Warn at free < {} ({} away)", mib(s.warn_free),
                        mib(s.free.saturating_sub(s.warn_free))),
                    format!("Refuse at free < {} + largest < {}", mib(s.refuse_free), mib(s.refuse_largest)),
                    format!("Pressure {:?}   emergency reserve {}", s.pressure,
                        if s.emergency_held { "held 8 MiB" } else { "not held" }),
                ];
                for (i, line) in stats.iter().enumerate() {
                    driver.draw_text_prop(line, x + 388,
                        content_y + 62 + i as i32 * 14, palette::text_black(), 1);
                }
                let dom = crate::browser::resource_counts()
                    .map(|c| format!("{} DOM elements", c))
                    .unwrap_or_else(|| String::from("no page loaded"));
                let (sweeps, swept, since) = crate::browser::js::cycle_sweep_stats();
                driver.draw_text_prop(
                    &format!("Browser: {}   JS cycle sweeps {} ({} cleared, {} since sweep)",
                        dom, sweeps, swept, since),
                    x + 12, content_y + 142, palette::text_black(), 1);
                let owned = app.owned_bytes() as u64;
                driver.draw_text_prop(
                    &format!("This window's own buffers {}   rest of heap unattributed (single address space)   churn {} allocs / {} frees",
                        mib(owned), s.allocs, s.frees),
                    x + 12, content_y + 158, 0xFF666666, 1);
                // Live-block histogram, biggest classes only.
                let histo = crate::mm::allocator::live_histogram();
                let mut hline = String::from("Live blocks by size:");
                for (i, (count, bytes)) in histo.iter().enumerate().rev() {
                    if *count > 0 && hline.len() < 92 {
                        hline.push_str(&format!(" <={}K:{}/{}K",
                            (32usize << i) / 1024, count, bytes / 1024));
                    }
                }
                driver.draw_text_prop(&hline, x + 12, content_y + 174, 0xFF666666, 1);
                driver.draw_text_mono_aa("PID  PPID State Name        Thr Child", x + 12, content_y + 196, palette::text_black(), 1);
                let mut ly = content_y + 216;
                for p in procs.iter().take((((content_h - 216 - 40) / 18).max(1)) as usize) {
                    if app.selected_pid == Some(p.pid) {
                        driver.fill_rect(x + 8, ly - 2, w - 16, 16, 0xFFCCE5FF);
                    }
                    driver.draw_text_mono_aa(
                        &format!("{:>3}  {:>4} {:<5} {:<11} {:>3} {:>5}", p.pid,
                            p.parent.map(|v| format!("{}",v)).unwrap_or_else(|| String::from("-")),
                            p.state, p.name, p.threads, p.children),
                        x + 12, ly, palette::text_black(), 1);
                    ly += 18;
                }
                driver.draw_text_prop(
                    "Desktop + serial shell run on the kernel main thread, not as separate processes.",
                    x + 12, ly + 6, 0xFF666666, 1);
            }
            AppKind::UserManager => {
                self.app_toolbar_button(driver, x, y, 0, msg("add_user"));
                self.app_toolbar_button(driver, x, y, 1, msg("activate"));
                self.app_toolbar_button(driver, x, y, 2, msg("delete"));
                self.app_toolbar_button(driver, x, y, 3, msg("admin"));
                driver.draw_text_prop(&app.user_status, x + 380, y + 44, 0xFF666666, 1);
                let users = crate::users::list_users();
                // User table header/rows stay monospace (#86), AA,
                // same reason as the task table.
                driver.draw_text_mono_aa("ID    Username      Type   Status    Home", x + 12, content_y + 8, palette::text_black(), 1);
                let mut ly = content_y + 28;
                for u in users.iter().take(((content_h - 56) / 20) as usize) {
                    if app.selected_user == Some(u.id) {
                        driver.fill_rect(x + 8, ly - 2, w - 16, 18, 0xFFCCE5FF);
                    }
                    driver.draw_text_mono_aa(
                        &format!("{:<5} {:<13} {:<6} {:<9} {}",
                            u.id, u.username,
                            if u.is_admin { "admin" } else { "user" },
                            if u.is_active { "active" } else { "inactive" },
                            u.home_directory),
                        x + 12, ly, palette::text_black(), 1);
                    ly += 20;
                }
                if app.add_stage > 0 {
                    let label = if app.add_stage == 1 { "New username: " } else { "New password: " };
                    let masked;
                    let value: &str = if app.add_stage == 1 { &app.add_username }
                        else { masked = "*".repeat(app.add_password.len()); &masked };
                    driver.draw_text_prop(
                        &format!("{}{}_  (Enter when done, 4+ chars)", label, value),
                        x + 12, y + h as i32 - 24, palette::text_black(), 1);
                }
            }
            AppKind::Paint => {
                use crate::desktop::apps::PaintTool;
                for (i,key) in ["clear","save","open","PNG","undo","redo"].iter().enumerate() {
                    let label = if *key == "PNG" { "PNG" } else { msg(key) };
                    self.app_toolbar_button(driver, x, y, i as i32, label);
                }
                let swatches: [u32; 8] = [0xFF000000,0xFFFF0000,0xFF0000FF,0xFF00AA00,
                    0xFFFFFF00,0xFFFF00FF,0xFF00CCCC,0xFFFFFFFF];
                for (i,color) in swatches.iter().enumerate() {
                    let sx=x+552+(i as i32)*24; let sy=y+38;
                    driver.fill_rect(sx,sy,20,24,*color);
                    if app.paint_color==*color { driver.draw_rect(sx,sy,20,24,0xFF000000); }
                }
                // Tool row
                for (i,tool) in PaintTool::all().iter().enumerate() {
                    let bx=x+8+(i as i32)*68; let by=y+68;
                    let bg=if app.paint_tool==*tool {0xFFCCE5FF} else {0xFFE0E0E0};
                    driver.fill_rounded_rect_border(bx,by,64,24,BUTTON_RADIUS,0xFFCCCCCC,bg);
                    driver.draw_text_prop(tool.label(),bx+6,by+6,palette::text_black(),1);
                }
                driver.draw_text_prop(&format!("{}:", msg("size")),x+560,y+74,palette::text_black(),1);
                for (bx,label) in [(x+604,"-"),(x+656,"+")] {
                    driver.fill_rounded_rect_border(bx,y+68,24,24,BUTTON_RADIUS,0xFFCCCCCC,0xFFE0E0E0);
                    driver.draw_text_prop(label,bx+8,y+74,palette::text_black(),1);
                }
                driver.draw_text_prop(&format!("{}",app.paint_size),x+632,y+74,palette::text_black(),1);
                driver.fill_rounded_rect_border(x+688,y+68,64,24,BUTTON_RADIUS,0xFFCCCCCC,0xFFE0E0E0);
                driver.draw_text_prop(msg("canvas"),x+694,y+74,palette::text_black(),1);
                // Canvas below tool row
                let cx=x+8; let cy=y+98; let cw=w-16; let ch=(h as i32-106) as u32;
                driver.fill_rect(cx,cy,cw,ch,0xFFFFFFFF);
                driver.blit_scaled(&app.paint_pixels,app.paint_w as u32,app.paint_h as u32,cx,cy,cw,ch);
                driver.draw_rect(cx,cy,cw,ch,0xFF888888);
                if let (Some((sx,sy)),Some((ex,ey)))=(app.shape_start,app.shape_current) {
                    let mx=|v:i32| cx+v*(cw as i32)/app.paint_w as i32;
                    let my=|v:i32| cy+v*(ch as i32)/app.paint_h as i32;
                    match app.paint_tool {
                        PaintTool::Line => driver.draw_line(mx(sx),my(sy),mx(ex),my(ey),app.paint_color),
                        _ => driver.draw_rect(mx(sx.min(ex)),my(sy.min(ey)),
                            ((mx(ex)-mx(sx)).abs()).max(1) as u32,((my(ey)-my(sy)).abs()).max(1) as u32,app.paint_color),
                    }
                }
                if let Some((tx,ty))=app.paint_text_pos {
                    let sx=cx+tx*(cw as i32)/app.paint_w as i32;
                    let sy=cy+ty*(ch as i32)/app.paint_h as i32;
                    driver.draw_text_prop(&format!("{}_",app.paint_text),sx,sy,app.paint_color,2);
                }
                driver.draw_text_prop(&app.paint_status,x+12,y+h as i32-20,0xFF666666,1);
            }
            AppKind::Settings => {
                self.app_toolbar_button(driver, x, y, 0, msg("jobs"));
                self.app_toolbar_button(driver, x, y, 1, msg("general"));
                self.app_toolbar_button(driver, x, y, 2, msg("bluetooth"));
                self.app_toolbar_button(driver, x, y, 3, msg("apps"));
                self.app_toolbar_button(driver, x, y, 4, msg("backup"));
                self.app_toolbar_button(driver, x, y, 5, "Access");
                self.app_toolbar_button(driver, x, y, 6, "Advanced");
                // Clock status right of the tabs, clipped by pixel
                // width to the window edge (it used to paint over
                // the tabs, then past the right edge: draw_text_prop
                // has no clip). Full text is on General + status.
                {
                    let mut clock = crate::scheduler::clock_status();
                    while driver.prop_text_width(&clock, 1) > w as i32 - 654
                        && clock.pop().is_some() {}
                    driver.draw_text_prop(&clock, x + 642, y + 44, 0xFF666666, 1);
                }
                let btn = |driver: &mut VesaDriver, bx: i32, by: i32, bw: i32, label: &str, active: bool| {
                    let bg = if active { 0xFFCCE5FF } else { 0xFFE0E0E0 };
                    driver.fill_rounded_rect_border(bx, by, bw as u32, 24, BUTTON_RADIUS, 0xFFCCCCCC, bg);
                    driver.draw_text_prop(label, bx + 8, by + 6, palette::text_black(), 1);
                };
                if app.set_tab == 0 {
                    driver.draw_text_prop(
                        "Scheduled inference jobs - local model, allowlisted todo tools only, times in system clock",
                        x + 12, y + 76, palette::text_black(), 1);
                    let jobs = crate::scheduler::list_jobs();
                    if jobs.is_empty() {
                        driver.draw_text_prop("No jobs yet. Click New - e.g. schedule 'every 1h', prompt 'Check my todo list and summarise it'.",
                            x + 12, y + 104, 0xFF666666, 1);
                    }
                    let mut ly = y + 98;
                    for j in jobs.iter().take(8) {
                        if app.set_selected_job == Some(j.id) {
                            driver.fill_rect(x + 8, ly - 2, w - 16, 18, 0xFFCCE5FF);
                        }
                        driver.draw_text_prop(
                            &format!("#{} {} [{}] {}  next {}  last {}  runs {}  {}",
                                j.id, j.name, if j.enabled { "on" } else { "off" },
                                j.schedule.describe(),
                                crate::scheduler::fmt_time(j.next_run),
                                crate::scheduler::fmt_time(j.last_run),
                                j.runs, j.last_status),
                            x + 12, ly, palette::text_black(), 1);
                        ly += 20;
                    }
                    if jobs.len() > 8 {
                        driver.draw_text_prop(&format!("... and {} more (jobs list on serial)", jobs.len() - 8),
                            x + 12, ly, 0xFF666666, 1);
                    }
                    // Action buttons (geometry shared with click handler)
                    for (i, key) in ["new", "edit", "on_off", "run_now", "delete"].iter().enumerate() {
                        let label = match *key {
                            "on_off" => "On/Off",
                            "run_now" => "Run Now",
                            k => msg(k),
                        };
                        btn(driver, x + 12 + i as i32 * 120, y + 268, 110, label,
                            *key == "delete" && app.set_confirm_delete);
                    }
                    if app.set_edit_stage > 0 {
                        let fields = [
                            ("Name:", &app.set_name, 1u8),
                            ("Schedule:", &app.set_spec, 2u8),
                            ("Prompt:", &app.set_prompt, 3u8),
                        ];
                        let mut fy = y + 312;
                        for (label, value, stage) in fields {
                            driver.draw_text_prop(label, x + 12, fy + 4, palette::text_black(), 1);
                            let bg = if app.set_edit_stage == stage { 0xFFFFFFFF } else { 0xFFF2F2F2 };
                            driver.fill_rounded_rect_border(x + 110, fy, 630, 24, BUTTON_RADIUS, 0xFFCCCCCC, bg);
                            let shown: String = value.chars().rev().take(95).collect::<String>().chars().rev().collect();
                            driver.draw_text_prop(
                                &format!("{}{}", shown, if app.set_edit_stage == stage { "_" } else { "" }),
                                x + 118, fy + 6, palette::text_black(), 1);
                            fy += 34;
                        }
                        driver.draw_text_prop("Schedules: every 30m / 1h / 2d - daily 07:30 - weekdays 07:30 - weekly mon 07:30 - mon,wed,fri 07:30 - once 2026-12-15 07:30 - once +2h",
                            x + 12, fy + 6, 0xFF666666, 1);
                        driver.draw_text_prop("Enter advances / saves, Esc cancels. Model: /QWEN.GGUF + /TOKENS.BIN unless set via serial 'jobs setmodel'.",
                            x + 12, fy + 24, 0xFF666666, 1);
                    } else if let Some(j) = jobs.iter().find(|j| Some(j.id) == app.set_selected_job) {
                        let mut dy = y + 312;
                        for line in [
                            format!("Prompt: {}", j.prompt),
                            format!("Model: {}  Table: {}", j.model, j.table),
                            format!("Last result ({}): {}", j.last_status, j.last_result),
                        ] {
                            for wrapped in wrap_lines(&line, (w as i32 - 24) as usize).iter().take(3) {
                                driver.draw_text_prop(wrapped, x + 12, dy, palette::text_black(), 1);
                                dy += 16;
                            }
                            dy += 4;
                        }
                    }
                } else if app.set_tab == 1 {
                    // General tab: real platform settings, persisted
                    // by platform::save_settings on every change.
                    let on_off = |on: bool| -> String {
                        String::from(if on { msg("on") } else { msg("off") })
                    };
                    let rows: [(&str, String); 14] = [
                        (msg("high_contrast"), crate::platform::contrast_theme().label().into()),
                        (msg("text_scale"), format!("{}", crate::platform::text_scale())),
                        (msg("screen_reader"), on_off(crate::platform::screen_reader())),
                        (msg("reader_voice"), if crate::platform::reader_voice_piper() { "Piper".into() } else { "formant".into() }),
                        (msg("language"), format!("{} ({})", crate::platform::locale().native_name(), crate::platform::locale().name())),
                        (msg("keyboard_layout"), crate::platform::keyboard_layout().name().into()),
                        (msg("app_store"), crate::platform::appstore::store_url()),
                        (msg("wallpaper"), crate::bundle2::wallpaper::describe()),
                        (msg("dock_icons"), crate::bundle2::wallpaper::icon_theme().label().into()),
                        (msg("drive_mirror"), crate::bundle2::drive::settings_value().into()),
                        (msg("on_screen_keyboard"), on_off(crate::bundle2::touch::osk_on())),
                        (msg("microphone"), if crate::platform::bundle1::mic_muted() { "MUTED".into() } else { "explicit only".into() }),
                        (msg("wake_word"), if crate::platform::bundle1::wake_armed() { format!("armed: say {:?}", crate::platform::accessibility::wake_phrase()) } else { on_off(false) }),
                        ("Dock labels", if crate::platform::dock_labels() { "on".into() } else { "off - tooltip on hover".into() }),
                    ];
                    let mut ry = y + 74;
                    for (i, (label, value)) in rows.iter().enumerate() {
                        driver.draw_text_prop(label, x + 12, ry + 6, palette::text_black(), 1);
                        let shown: String = value.chars().take(38).collect();
                        if i == 4 {
                            draw_flag(driver, x + 300, ry + 6, crate::platform::locale());
                            driver.draw_text_prop(&shown, x + 332, ry + 6, palette::text_black(), 1);
                        } else {
                            driver.draw_text_prop(&shown, x + 300, ry + 6, palette::text_black(), 1);
                        }
                        btn(driver, x + 560, ry, 110, if i == 6 { msg("open") } else { msg("change") }, false);
                        ry += 26;
                    }
                    if app.set_locale_picker {
                        // Language picker grid (flag + native
                        // name, 2 x 7) replacing the old
                        // cycle-one-by-one Change button.
                        driver.fill_rect(x + 8, y + 68, w - 16, 452, palette::window_bg());
                        driver.draw_text_prop(msg("choose_language"),
                            x + 12, y + 74, palette::text_black(), 2);
                        for (i, loc) in crate::platform::Locale::ALL.iter().enumerate() {
                            let (cx, cy, cw, ch) =
                                Self::locale_picker_cell(x, y, i);
                            let selected = *loc == crate::platform::locale();
                            let bg = if selected { 0xFFCCE5FF } else { 0xFFF8F8FA };
                            driver.fill_rounded_rect_border(cx, cy, cw as u32, ch as u32,
                                BUTTON_RADIUS, 0xFFCCCCCC, bg);
                            draw_flag(driver, cx + 12, cy + 14, *loc);
                            driver.draw_text_prop(loc.native_name(),
                                cx + 48, cy + 8, palette::text_black(), 1);
                            driver.draw_text_prop(loc.name(),
                                cx + 48, cy + 26, 0xFF666666, 1);
                        }
                        let (bx, by, bw, bh) = Self::locale_picker_cancel(x, y);
                        driver.fill_rounded_rect_border(bx, by, bw as u32, bh as u32,
                            BUTTON_RADIUS, 0xFFCCCCCC, 0xFFE0E0E0);
                        driver.draw_text_prop(msg("cancel"), bx + 8, by + 6,
                            palette::text_black(), 1);
                    }
                    let modes = crate::platform::display_modes();
                    let cur = crate::platform::display_current_index();
                    let disp = if (cur as usize) < modes.len() {
                        format!("{}x{} (mode {} of {})", modes[cur as usize].width, modes[cur as usize].height, cur, modes.len())
                    } else {
                        format!("{} mode(s) enumerated", modes.len())
                    };
                    let know = if crate::fs::boot_disk::is_file("/KNOWLEDG.LKB") {
                        "indexed store present (/KNOWLEDG.LKB)"
                    } else {
                        "no indexed store (/KNOWLEDG.LKB absent)"
                    };
                    let model = if crate::fs::boot_disk::is_file(crate::scheduler::DEFAULT_MODEL) {
                        "model present (/QWEN.GGUF)"
                    } else {
                        "no model file (/QWEN.GGUF absent) - jobs will log an error"
                    };
                    let mut iy = ry + 10;
                    for line in if app.set_locale_picker {
                        alloc::vec::Vec::new()
                    } else {
                        alloc::vec![

                        format!("Display: {}", disp),
                        format!("Clock: {}", crate::scheduler::clock_status()),
                        format!("Knowledge: {}", know),
                        format!("Inference: {}", model),
                        format!("Network: DHCP {}", if crate::net::dhcp::is_bound() { "bound" } else { "not bound" }),
                        ]
                    } {
                        driver.draw_text_prop(&line, x + 12, iy, 0xFF666666, 1);
                        iy += 18;
                    }
                } else if app.set_tab == 2 {
                    // Bluetooth tab: A2DP speakers/headphones.
                    // Real controller/device state; in QEMU (no
                    // dongle model) this honestly shows absent.
                    let (present, bt_status, devices) =
                        crate::platform::bluetooth::snapshot();
                    driver.draw_text_prop(
                        if present {
                            "Bluetooth controller present (USB dongle)"
                        } else {
                            "No Bluetooth controller - plug in a USB dongle (QEMU has no BT dongle model)"
                        },
                        x + 12, y + 76, palette::text_black(), 1);
                    let shown: String = bt_status.chars().take(94).collect();
                    driver.draw_text_prop(&shown, x + 12, y + 94, 0xFF666666, 1);
                    if devices.is_empty() {
                        driver.draw_text_prop("No devices yet. Put speaker/headphones in pairing mode, then Scan.",
                            x + 12, y + 122, 0xFF666666, 1);
                    }
                    let mut ly = y + 122;
                    for d in devices.iter().take(6) {
                        let shown: String = d.chars().take(94).collect();
                        driver.draw_text_prop(&shown, x + 12, ly, palette::text_black(), 1);
                        ly += 20;
                    }
                    for (i, label) in ["Scan", "Connect", "Test Tone", "Play", "Pause"].iter().enumerate() {
                        btn(driver, x + 12 + i as i32 * 120, y + 268, 110, label, false);
                    }
                    let mut iy = y + 312;
                    for line in [
                        "A2DP source: SBC audio to speakers/headphones, AVRCP play/pause.",
                        "Pairing: Just Works / PIN 0000. Link keys are RAM-only (re-pair after reboot).",
                        "Pi onboard Bluetooth (UART) is not wired yet - use a USB dongle.",
                        "Serial: bluetooth scan | connect [AA:BB:CC:DD:EE:FF] | tone | test",
                    ] {
                        driver.draw_text_prop(line, x + 12, iy, 0xFF666666, 1);
                        iy += 20;
                    }
                } else if app.set_tab == 3 {
                    // Apps tab: permissions, prompts, storage, network.
                    driver.draw_text_prop(
                        "App permissions - first-party apps are pre-granted; other apps ask just in time",
                        x + 12, y + 76, palette::text_black(), 1);
                    let lines = crate::platform::permissions::settings_lines_cached();
                    let mut ly = y + 98;
                    for line in lines.iter().take(8) {
                        let shown: String = line.chars().take(94).collect();
                        driver.draw_text_prop(&shown, x + 12, ly, palette::text_black(), 1);
                        ly += 20;
                    }
                    let prompts = crate::platform::permissions::pending_prompts();
                    if prompts.is_empty() {
                        driver.draw_text_prop("No pending permission requests.",
                            x + 12, y + 240, 0xFF666666, 1);
                    } else {
                        let q = &prompts[0];
                        driver.draw_text_prop(
                            &format!("{} wants to {}", q.principal.name,
                                crate::platform::permissions::describe_capability(&q.capability)),
                            x + 12, y + 240, palette::text_black(), 1);
                        for (i, label) in ["Allow once", "While using", "Always", "Deny"].iter().enumerate() {
                            btn(driver, x + 12 + i as i32 * 120, y + 268, 110, label, false);
                        }
                    }
                    let mut iy = y + 312;
                    for line in [
                        "Revoke / clear data / uninstall: serial 'permissions' and 'store remove <id>'.",
                        "Apps cannot write system files, read other apps' data, use raw sockets,",
                        "contact your local network, or silently send email.",
                    ] {
                        driver.draw_text_prop(line, x + 12, iy, 0xFF666666, 1);
                        iy += 20;
                    }
                } else if app.set_tab == 5 {
                    // Accessibility tab (Beta 1.01): listen switch,
                    // GGUF autoload, motor access, magnifier,
                    // braille. Every row is a real persisted
                    // setting; serial `a11y` mirrors all of it.
                    use crate::platform::accessibility as a11y;
                    let onoff = |b: bool| if b { "on".to_string() } else { "off".to_string() };
                    let rows: [(&str, String); 14] = [
                        ("Listen mode", format!("{} ({})", a11y::listen_mode().name(), a11y::listen_indicator())),
                        ("Wake phrase", format!("{:?} (serial: a11y wake phrase <words>)", a11y::wake_phrase())),
                        ("GGUF autoload", onoff(a11y::gguf_autoload())),
                        ("Resident models", a11y::resident_report()),
                        ("Sticky keys", onoff(a11y::sticky_keys())),
                        ("Slow keys", format!("{} ms", a11y::slow_keys_ms())),
                        ("Dwell click", format!("{} ms", a11y::dwell_ms())),
                        ("Switch access", onoff(a11y::switch_access())),
                        ("Magnifier", a11y::magnifier_label()),
                        ("Cursor size", format!("{}", a11y::cursor_size())),
                        ("Visual alerts", onoff(a11y::visual_alerts())),
                        ("Reduced motion", onoff(a11y::reduced_motion())),
                        ("Braille", a11y::braille_status()),
                        ("Idle unload", format!("{} min", a11y::idle_unload_min())),
                    ];
                    let mut ry = y + 74;
                    for (label, value) in rows.iter() {
                        driver.draw_text_prop(label, x + 12, ry + 4, palette::text_black(), 1);
                        let shown: String = value.chars().take(52).collect();
                        driver.draw_text_prop(&shown, x + 170, ry + 4, palette::text_black(), 1);
                        btn(driver, x + 620, ry, 90, "Change", false);
                        ry += 28;
                    }
                    // Wrapped to the window width: this was one
                    // ~180-char line painting past the right edge.
                    let mut fy = ry + 8;
                    for line in wrap_lines("F9 push-to-talk, F10 listen mode, F8 switch select, F7 magnifier, F6 read window. Wake spotter is a template matcher; a11y waketest prints measured false accepts.", (w as i32 - 24).max(1) as usize) {
                        driver.draw_text_prop(&line, x + 12, fy, 0xFF666666, 1);
                        fy += 16;
                    }
                } else if app.set_tab == 6 {
                    // Advanced tab (Jeff, 20 Dec 2026): Terminal
                    // lives here, off the dock.
                    driver.draw_text_prop("Advanced", x + 12, y + 76, palette::text_black(), 1);
                    driver.draw_text_prop("Terminal: command line for this machine (type 'help' there).",
                        x + 12, y + 104, 0xFF666666, 1);
                    btn(driver, x + 12, y + 132, 180, msg("terminal"), false);
                    // Fonts: user faces from ~/Fonts first
                    // (writable, scanned on login), then
                    // the read-only system pack/embedded
                    // faces. Rescan picks up files copied
                    // in during the session.
                    use crate::drivers::vesa::ttf;
                    driver.draw_text_prop("Fonts", x + 12, y + 176, palette::text_black(), 1);
                    let dir = ttf::user_font_dir()
                        .unwrap_or_else(|| String::from("~/Fonts (log in to create it)"));
                    driver.draw_text_prop(
                        &format!("Your fonts folder: {} - copy .ttf/.otf files in, then Rescan", dir),
                        x + 12, y + 196, 0xFF666666, 1);
                    btn(driver, x + 560, y + 168, 110, "Rescan", false);
                    let inventory = ttf::font_inventory();
                    let user_count = inventory.iter()
                        .filter(|f| f.source == ttf::FontSource::User).count();
                    let mut ly = y + 220;
                    if user_count == 0 {
                        driver.draw_text_prop("No user fonts yet - system fonts below are read-only.",
                            x + 12, ly, 0xFF666666, 1);
                        ly += 18;
                    }
                    for font in inventory.iter().take(12) {
                        let line = format!("{} [{}] {} glyphs, {}, {}",
                            font.family, font.source.label(), font.glyphs,
                            if font.cff { "CFF" } else { "glyf" }, font.path);
                        let shown: String = line.chars().take(94).collect();
                        driver.draw_text_prop(&shown, x + 12, ly, palette::text_black(), 1);
                        ly += 18;
                    }
                    if inventory.len() > 12 {
                        driver.draw_text_prop(
                            &format!("... and {} more (serial: fonts)", inventory.len() - 12),
                            x + 12, ly, 0xFF666666, 1);
                        ly += 18;
                    }
                    // 1.1: power policy + print spool at a glance
                    // (serial: power policy | print discover | print attrs <ip|uri>).
                    let mut ay = ly + 8;
                    for line in [
                        format!("Power: {}", crate::platform::power_status_line()),
                        format!("Print spool: {} job(s); IPP discover/attrs/jobs/poll via serial 'print'", crate::platform::spool_jobs().len()),
                        format!("Contrast: {}; magnifier {}; reader queue {}",
                            crate::platform::contrast_theme().label(),
                            crate::platform::accessibility::magnifier_label(),
                            crate::platform::accessibility::announce_queue_len()),
                    ] {
                        for wrapped in wrap_lines(&line, (w as i32 - 24).max(1) as usize) {
                            driver.draw_text_prop(&wrapped, x + 12, ay, 0xFF666666, 1);
                            ay += 16;
                        }
                        ay += 4;
                    }
                } else {
                    // Backup tab: status + schedule (create/restore
                    // need a passphrase, so they live on serial).
                    driver.draw_text_prop("Encrypted backup / restore",
                        x + 12, y + 76, palette::text_black(), 1);
                    let mut ly = y + 104;
                    for line in crate::platform::backup::status_summary() {
                        let shown: String = line.chars().take(94).collect();
                        driver.draw_text_prop(&shown, x + 12, ly, palette::text_black(), 1);
                        ly += 22;
                    }
                    let mut iy = y + 268;
                    for line in [
                        "Serial: backup create <passphrase> --to /data/BACKUP.BIN",
                        "        backup restore <passphrase> [--category appdata] [--dry-run]",
                        "        backup schedule daily 02:00 <passphrase> --keep 3",
                        "        backup diff [--save]  (what changed since the saved manifest)",
                        "        backup sync-plan <remote-manifest>  (upload/download/conflict plan)",
                    ] {
                        driver.draw_text_prop(line, x + 12, iy, 0xFF666666, 1);
                        iy += 20;
                    }
                }
                let status: String = app.set_status.chars().take(94).collect();
                driver.draw_text_prop(&status, x + 12, y + h as i32 - 24, 0xFF666666, 1);
            }
        }
    }

    /// Draw one toolbar button in the app window (index 0, 1, 2...).
    fn app_toolbar_button(&self, driver: &mut VesaDriver, x: i32, y: i32, idx: i32, label: &str) {

        let bx = x + 12 + idx * 90;
        let by = y + 38;
        driver.fill_rounded_rect_border(bx, by, 80, 24, BUTTON_RADIUS, 0xFFCCCCCC, 0xFFE0E0E0);
        driver.draw_text_prop(label, bx + 8, by + 6, palette::text_black(), 1);
    }

    /// Hit-test one toolbar button (same geometry as the draw above).
    fn app_button_hit(x: i32, y: i32, idx: i32, ox: i32, oy: i32) -> bool {

        let bx = ox + 12 + idx * 90;
        let by = oy + 38;
        x >= bx && x < bx + 80 && y >= by && y < by + 24
    }

    /// TK2-40: geometry of the Notepad unsaved-changes dialog buttons
    /// (Save / Discard / Cancel, in that order) relative to the app
    /// window origin. The panel is 500x150 at (ox+130, oy+200); the
    /// buttons sit on its lower row. Draw and hit-test share this so
    /// they cannot drift apart.
    /// Language picker grid geometry (Settings > General):
    /// 2 columns x 7 rows of flag + native-name cells.
    /// Draw and hit-test share this so they cannot drift.
    fn locale_picker_cell(ox: i32, oy: i32, i: usize) -> (i32, i32, i32, i32) {
        let cx = ox + 12 + (i as i32 % 2) * 368;
        let cy = oy + 104 + (i as i32 / 2) * 52;
        (cx, cy, 356, 44)
    }

    fn locale_picker_cancel(ox: i32, oy: i32) -> (i32, i32, i32, i32) {
        (ox + 12, oy + 476, 110, 24)
    }

    fn confirm_close_buttons(ox: i32, oy: i32) -> [(i32, i32, i32, i32); 3] {
        let by = oy + 200 + 90;
        [
            (ox + 150, by, 130, 32),
            (ox + 310, by, 130, 32),
            (ox + 470, by, 130, 32),
        ]
    }

    /// Sandbox permission prompt geometry (Jeff, 17 Dec 2026):
    /// a centred modal panel with Allow once / While using /
    /// Always / Deny, Android-style. Draw and hit-test share this
    /// so they cannot drift apart. Panel is clamped to the screen
    /// for small displays.
    fn permission_prompt_panel(screen_w: i32, screen_h: i32) -> (i32, i32, i32, i32) {
        let w = 580.min(screen_w - 16).max(280);
        let h = 196;
        ((screen_w - w) / 2, (screen_h - h) / 2, w, h)
    }

    fn permission_prompt_buttons(screen_w: i32, screen_h: i32) -> [(i32, i32, i32, i32); 4] {
        let (px, py, pw, ph) = Self::permission_prompt_panel(screen_w, screen_h);
        let bw = (pw - 40 - 3 * 10) / 4;
        let by = py + ph - 52;
        let mut out = [(0, 0, 0, 0); 4];
        for i in 0..4 {
            out[i] = (px + 20 + i as i32 * (bw + 10), by, bw, 34);
        }
        out
    }

    /// Draw the oldest pending permission prompt as a modal over
    /// everything (below the cursor). The access that triggered it
    /// has already failed closed; approving here records the grant
    /// so the app's retry succeeds. Settings > Apps and the serial
    /// `permissions approve` command resolve the same queue.
    fn draw_permission_prompt(&mut self, driver: &mut VesaDriver, screen_w: i32, screen_h: i32) {
        let prompts = crate::platform::permissions::pending_prompts();
        let Some(q) = prompts.first() else {
            self.prompt_drawn_id = None;
            return;
        };
        self.prompt_drawn_id = Some(q.id);
        let (px, py, pw, ph) = Self::permission_prompt_panel(screen_w, screen_h);
        driver.fill_rounded_rect_blend(px + 4, py + 4, pw as u32, ph as u32, WINDOW_RADIUS);
        driver.fill_rounded_rect_border(
            px, py, pw as u32, ph as u32, WINDOW_RADIUS, 0xFF888888, palette::window_bg(),
        );
        driver.draw_text_prop("Permission request", px + 20, py + 16, palette::text_black(), 1);
        let who: String = format!("{} ({})", q.principal.name, q.principal.tier.name())
            .chars()
            .take(72)
            .collect();
        driver.draw_text_prop(&who, px + 20, py + 42, palette::text_black(), 1);
        let wants: String = format!(
            "wants to {}",
            crate::platform::permissions::describe_capability(&q.capability)
        )
        .chars()
        .take(72)
        .collect();
        driver.draw_text_prop(&wants, px + 20, py + 64, palette::text_black(), 1);
        driver.draw_text_prop(
            "Apps are sandboxed to their own folder. Allow this",
            px + 20, py + 90, 0xFF666666, 1,
        );
        driver.draw_text_prop(
            "only if you expected it. Deny is remembered.",
            px + 20, py + 108, 0xFF666666, 1,
        );
        if prompts.len() > 1 {
            driver.draw_text_prop(
                &format!("{} more request(s) waiting", prompts.len() - 1),
                px + 20, py + 126, 0xFF666666, 1,
            );
        }
        for (i, label) in ["Allow once", "While using", "Always", "Deny"].iter().enumerate() {
            let (bx, by, bw, bh) = Self::permission_prompt_buttons(screen_w, screen_h)[i];
            driver.fill_rounded_rect_border(
                bx, by, bw as u32, bh as u32, BUTTON_RADIUS, 0xFFCCCCCC, 0xFFE0E0E0,
            );
            driver.draw_text_prop(label, bx + 8, by + 10, palette::text_black(), 1);
        }
    }

    /// Magnifier lens (Beta 1.01): nearest-neighbour zoom of
    /// the area around the pointer, parked in the corner away
    /// from the pointer so it never covers what it magnifies.
    fn draw_magnifier(&self, driver: &mut VesaDriver, screen_w: u32, screen_h: u32) {
        let tenths = crate::platform::accessibility::magnifier_tenths();
        if tenths <= 10 {
            return;
        }
        let (lw, lh) = (260i32, 180i32);
        let lx = if self.mouse_x < screen_w as i32 / 2 { screen_w as i32 - lw - 10 } else { 10 };
        let ly = 34;
        let (sw, sh) = (lw * 10 / tenths as i32, lh * 10 / tenths as i32);
        // Snapshot the source first (the lens may overlap it).
        let mut src = alloc::vec![0u32; (sw * sh) as usize];
        for dy in 0..sh {
            for dx in 0..sw {
                let px = self.mouse_x - sw / 2 + dx;
                let py = self.mouse_y - sh / 2 + dy;
                if px >= 0 && py >= 0 && px < screen_w as i32 && py < screen_h as i32 {
                    src[(dy * sw + dx) as usize] = driver.get_pixel(px as u32, py as u32);
                }
            }
        }
        driver.fill_rounded_rect_border(lx - 2, ly - 2, (lw + 4) as u32, (lh + 4) as u32, 8, 0xFFFFFF00, 0xFF000000);
        for dy in 0..lh {
            for dx in 0..lw {
                let c = src[(crate::platform::accessibility11::magnifier_src_index(dy, tenths) * sw
                    + crate::platform::accessibility11::magnifier_src_index(dx, tenths)) as usize];
                driver.set_pixel((lx + dx) as u32, (ly + dy) as u32, c);
            }
        }
        driver.draw_text_prop(&crate::platform::accessibility::magnifier_label(), lx + 6, ly + lh - 16, 0xFFFFFF00, 1);
    }

    /// "Read this window" (voice command / F6 / a11y read-window):
    /// announce the top window and a content summary.
    fn read_current_window(&self) {
        use crate::platform::accessibility::announce;
        match self.effective_top() {
            Some(WinId::App) => {
                let app = self.app_window.as_ref().unwrap();
                let detail = match app.kind {
                    crate::desktop::apps::AppKind::Notepad => {
                        let first: String = app.note_text.chars().take(120).collect();
                        format!("{}. {}", app.note_status, first)
                    }
                    crate::desktop::apps::AppKind::Terminal => {
                        app.term_lines.last().cloned().unwrap_or_default()
                    }
                    crate::desktop::apps::AppKind::Settings => {
                        format!("tab {}. {}", app.set_tab, app.set_status)
                    }
                    _ => String::new(),
                };
                announce("Window", &format!("{}. {}", app.title(), detail));
            }
            Some(WinId::Browser) => {
                let items = crate::browser::a11y_items();
                let first = items
                    .first()
                    .map(|i| format!("{}: {}", i.role, i.text))
                    .unwrap_or_else(|| String::from("no readable content"));
                announce("Window", &format!("Browser, {}. {}", self.browser_url, first));
            }
            Some(WinId::FileManager) => {
                announce(
                    "Window",
                    &format!("Files, {}, {} entries", self.fm_path, self.fm_display_count()),
                );
            }
            _ => {
                let names: Vec<String> = self.dock_icons.iter().map(|i| i.label.clone()).collect();
                announce("Desktop", &format!("Dock: {}. {}", names.join(", "), crate::platform::accessibility::listen_indicator()));
            }
        }
    }

    /// Taskbar buttons in the menu bar (Beta 1.01 slice 2):
    /// one per open window, minimised ones included — that is
    /// where minimised windows live. Geometry shared by draw
    /// and click so they cannot drift apart.
    fn taskbar_rects(&self) -> Vec<(WinId, i32, i32, i32, i32)> {
        let mut out = Vec::new();
        let mut x = 92;
        for win in WinId::ALL {
            if self.win_open(win) {
                out.push((win, x, 2, 140, 20));
                x += 148;
            }
        }
        out
    }

    fn draw_menu_bar(&self, driver: &mut VesaDriver, screen_w: u32) {
        // Menu bar background
        driver.fill_rect(0, 0, screen_w, self.menu_bar_height, palette::menu_bar_bg());

        // Full title (was still "WebbOS" after the rename —
        // design review, 16 Dec 2026).
        driver.draw_text_prop("LenaOS", 10, 6, palette::menu_bar_text(), crate::platform::text_scale());

        // TK-15: show the real time from the CMOS RTC instead of the
        // hardcoded "12:00" placeholder. QEMU's RTC is UTC, which is
        // UK time in winter; no timezone offset is applied. Read
        // twice and use the second reading if the minute changed
        // between reads (a minute boundary mid-read would otherwise
        // mix the old hour with the new minute).
        let rtc = crate::drivers::timer::read_rtc();
        let rtc2 = crate::drivers::timer::read_rtc();
        let rtc = if rtc2.hour != rtc.hour || rtc2.minute != rtc.minute { rtc2 } else { rtc };
        let mut time_buf = [b'0'; 5];
        time_buf[0] = b'0' + rtc.hour / 10;
        time_buf[1] = b'0' + rtc.hour % 10;
        time_buf[2] = b':';
        time_buf[3] = b'0' + rtc.minute / 10;
        time_buf[4] = b'0' + rtc.minute % 10;
        let time_str = core::str::from_utf8(&time_buf).unwrap_or("12:00");
        driver.draw_text_prop(time_str, (screen_w - 60) as i32, 6, palette::menu_bar_text(), 1);
        // Date (design review: top bar was clock only). Weekday
        // by Sakamoto's algorithm; RTC year is full (2026).
        const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
            "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        if rtc.month >= 1 && rtc.month <= 12 && rtc.day >= 1 && rtc.year >= 2000 {
            let (mut y, m, d) = (rtc.year as i32, rtc.month as i32, rtc.day as i32);
            const T: [i32; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
            if m < 3 { y -= 1; }
            let wd = (y + y / 4 - y / 100 + y / 400 + T[(m - 1) as usize] + d)
                .rem_euclid(7) as usize;
            let date = format!("{} {} {}", DAYS[wd], rtc.day,
                MONTHS[(rtc.month - 1) as usize]);
            let dw = driver.prop_text_width(&date, 1);
            driver.draw_text_prop(&date, screen_w as i32 - 292 - dw, 6,
                palette::menu_bar_text(), 1);
        }
        // Taskbar: open-window buttons. Top window highlighted,
        // minimised dimmed with a bar glyph — never colour alone.
        let top = self.effective_top();
        for (win, x, y, w, h) in self.taskbar_rects() {
            let minimised = self.minimised[win.idx()];
            let bg = if top == Some(win) && !minimised {
                0xFF2E5E8C
            } else if minimised {
                0xFF333A42
            } else {
                0xFF22303E
            };
            driver.fill_rounded_rect_border(x, y, w as u32, h as u32, 5,
                palette::dock_border(), bg);
            if minimised {
                driver.fill_rect(x + 8, y + 13, 10, 2, 0xFFAAAAAA);
            } else {
                driver.fill_circle(x + 12, y + 10, 3, 0xFF7ED491);
            }
            let label: String = self.win_title(win).chars().take(16).collect();
            driver.draw_text_prop(&label, x + 22, y + 5,
                if minimised { 0xFFAAAAAA } else { 0xFFFFFFFF }, 1);
        }
        self.draw_listen_switch(driver, screen_w);
    }

    /// Taskbar listen switch (Beta 1.01): always visible in the
    /// menu bar, text + shape + colour (never colour alone),
    /// wired to the capture gate via `listen_indicator`.
    /// Geometry shared with the click handler.
    fn listen_switch_rect(screen_w: u32) -> (i32, i32, i32, i32) {
        (screen_w as i32 - 280, 2, 210, 20)
    }

    fn draw_listen_switch(&self, driver: &mut VesaDriver, screen_w: u32) {
        use crate::platform::accessibility::{self, ListenMode};
        let (x, y, w, h) = Self::listen_switch_rect(screen_w);
        let muted = crate::platform::bundle1::mic_muted();
        let capturing = crate::platform::bundle1::capture_active();
        let bg = if capturing {
            0xFFB00020
        } else if muted {
            0xFF555555
        } else {
            match accessibility::listen_mode() {
                ListenMode::Off => 0xFF2A3B4D,
                ListenMode::PushToTalk => 0xFF0E6B5C,
                ListenMode::WakeWord => 0xFF7A4D00,
            }
        };
        driver.fill_rounded_rect_border(x, y, w as u32, h as u32, 6, 0xFFFFFFFF, bg);
        // Shape: filled dot = may capture, ring = off, slash = muted.
        if muted {
            driver.draw_line(x + 6, y + 16, x + 18, y + 4, 0xFFFFFFFF);
        } else if accessibility::listen_mode() == ListenMode::Off && !capturing {
            driver.draw_rect(x + 8, y + 6, 8, 8, 0xFFFFFFFF);
        } else {
            driver.fill_circle(x + 12, y + 10, 5, 0xFFFFFFFF);
        }
        let label = accessibility::listen_indicator();
        let shown: String = label.chars().take(24).collect();
        driver.draw_text_prop(&shown, x + 24, y + 5, 0xFFFFFFFF, 1);
        // Switch-access scan highlight lands here after the dock.
        if accessibility::switch_access()
            && self.scanner.index == self.dock_icons.len()
        {
            driver.draw_rect(x - 2, y - 1, (w + 4) as u32, (h + 2) as u32, 0xFFFFFF00);
        }
    }

    /// Click on the listen switch: Off -> push-to-talk,
    /// push-to-talk -> talk now, wake -> off. F10 cycles all
    /// three; F9 talks. Announced every change.
    fn listen_switch_click(&mut self) -> bool {
        use crate::platform::accessibility::{self, ListenMode};
        match accessibility::listen_mode() {
            ListenMode::Off => {
                let _ = accessibility::set_listen_mode(ListenMode::PushToTalk);
            }
            ListenMode::PushToTalk => {
                crate::ai::wake::capture_and_act("taskbar push-to-talk");
            }
            ListenMode::WakeWord => {
                let _ = accessibility::set_listen_mode(ListenMode::Off);
            }
        }
        true
    }

    /// LenaOS menu geometry (menu-bar label, top left): panel
    /// under the label, three 36 px rows. Shared draw/click.
    fn power_menu_rect() -> (i32, i32, i32, i32) {
        (8, 28, 220, 16 + 3 * 36)
    }

    /// Restart/shutdown confirm dialog geometry (centred).
    /// (panel x,y,w,h, cancel x, confirm x, buttons y)
    fn power_confirm_rect(&self) -> (i32, i32, i32, i32, i32, i32, i32) {
        let (w, h) = (380, 140);
        let x = (self.screen_w.max(640) - w) / 2;
        let y = (self.screen_h.max(480) - h) / 2;
        (x, y, w, h, x + 30, x + w - 150, y + h - 48)
    }

    fn draw_power_menu(&self, driver: &mut VesaDriver) {
        if let Some(action) = self.power_confirm {
            let (x, y, w, h, cancel_x, confirm_x, by) = self.power_confirm_rect();
            driver.fill_rounded_rect_blend(x + 4, y + 4, w as u32, h as u32, 12);
            driver.fill_rounded_rect_border(x, y, w as u32, h as u32, 12,
                palette::dock_border(), palette::window_bg());
            let label = if action == 1 { msg("restart") } else { msg("shutdown") };
            driver.draw_text_prop(&format!("{}?", label), x + 24, y + 24,
                palette::text_black(), 2);
            driver.draw_text_prop("Unsaved work will be lost. Files are synced first.",
                x + 24, y + 56, 0xFF666666, 1);
            for (bx, text) in [(cancel_x, msg("cancel")), (confirm_x, label)] {
                driver.fill_rounded_rect_border(bx, by, 120, 32, BUTTON_RADIUS,
                    0xFFCCCCCC, 0xFFE0E0E0);
                driver.draw_text_prop(text, bx + 12, by + 10, palette::text_black(), 1);
            }
            return;
        }
        if !self.power_menu {
            return;
        }
        let (x, y, w, h) = Self::power_menu_rect();
        driver.fill_rounded_rect_blend(x + 4, y + 4, w as u32, h as u32, 12);
        driver.fill_rounded_rect_border(x, y, w as u32, h as u32, 12,
            palette::dock_border(), palette::dock_bg());
        for (i, key) in ["logout", "restart", "shutdown"].iter().enumerate() {
            driver.draw_text_prop(msg(key), x + 16, y + 18 + i as i32 * 36,
                0xFFFFFFFF, 1);
        }
    }

    /// Click while the LenaOS menu / confirm dialog is up.
    /// Modal: clicks outside close the menu (confirm: ignored).
    fn power_menu_click(&mut self, x: i32, y: i32) -> bool {
        if let Some(action) = self.power_confirm {
            let (_, _, _, _, cancel_x, confirm_x, by) = self.power_confirm_rect();
            if y >= by && y < by + 32 {
                if x >= cancel_x && x < cancel_x + 120 {
                    self.power_confirm = None;
                    println!("[desktop] Power action cancelled");
                } else if x >= confirm_x && x < confirm_x + 120 {
                    // Same sequence as the serial reboot/shutdown
                    // commands: flush the boot disk, then cpu.
                    println!("[desktop] {} confirmed from LenaOS menu",
                        if action == 1 { "Restart" } else { "Shutdown" });
                    crate::fs::boot_disk::sync_linux();
                    if action == 1 {
                        crate::arch::cpu::reboot();
                    } else {
                        crate::arch::cpu::shutdown();
                    }
                }
            }
            return true;
        }
        let (mx, my, mw, mh) = Self::power_menu_rect();
        self.power_menu = false;
        if x >= mx && x < mx + mw && y >= my + 8 && y < my + mh - 8 {
            let row = (y - my - 8) / 36;
            match row {
                0 => self.logout(),
                1 => self.power_confirm = Some(1),
                _ => self.power_confirm = Some(2),
            }
        }
        true
    }

    /// Log out to the login screen. Closes every window and
    /// clears the DesktopManager session; `logged_out` stops
    /// desktop draw/input and routes keys to the login screen
    /// (global wrappers) until a successful login. The login
    /// screen itself is shown by the global click wrapper after
    /// it drops the driver lock (login_screen::show locks the
    /// driver; showing it here would deadlock).
    /// Residual: users::logout(session_id) is not called - the
    /// session id is discarded at login (desktop/mod.rs), so the
    /// users session/admin flag stays until that is stored.
    fn logout(&mut self) {
        println!("[desktop] Logging out from LenaOS menu");
        crate::desktop::logout();
        self.browser_open = false;
        self.filemanager_open = false;
        self.app_window = None;
        self.launcher = None;
        self.power_menu = false;
        self.power_confirm = None;
        self.logged_out = true;
        LOGOUT_PENDING.store(true, Ordering::Relaxed);
        crate::platform::accessibility::announce("Window", msg("logout"));
    }

    fn draw_dock(&mut self, driver: &mut VesaDriver, screen_w: u32, screen_h: u32) {
        // Issue #3: relayout for the real screen size first, so
        // the bar, icons, labels and click targets all agree.
        let (dock_x, dock_y, dock_width) = self.layout_dock_icons(screen_w, screen_h);

        // Dock background: rounded, as the old comment promised
        // ("rounded rectangle - simplified as rectangle") — the
        // 12 px radius matches the windows above it.
        driver.fill_rounded_rect_border(
            dock_x,
            dock_y,
            dock_width,
            self.dock_height,
            WINDOW_RADIUS,
            palette::dock_border(),
            palette::dock_bg()
        );

        // Draw dock icons
        for (idx, icon) in self.dock_icons.iter().enumerate() {
            self.draw_dock_icon(driver, icon);
            // Running dot (Beta 1.01 slice 2, design review):
            // under the label, lit when that app's window is
            // open (minimised included), hollow when minimised.
            if let Some(win) = self.dock_window(icon) {
                if self.win_open(win) {
                    let cx = icon.x + icon.width as i32 / 2;
                    let cy = icon.y + icon.height as i32 + 20;
                    if self.minimised[win.idx()] {
                        driver.draw_rect(cx - 3, cy - 1, 6, 2, 0xFFAAAAAA);
                    } else {
                        driver.fill_circle(cx, cy, 3, 0xFF7ED491);
                    }
                }
            }
            // Switch-access scan highlight.
            if crate::platform::accessibility::switch_access()
                && self.scanner.index == idx
            {
                driver.draw_rect(icon.x - 6, icon.y - 6, icon.width + 12, icon.height + 12, 0xFF00FF88);
            }
            // Stage 75: keyboard focus ring (Tab navigation).
            if self.dock_focus == Some(idx) {
                driver.draw_rect(icon.x - 3, icon.y - 3, icon.width + 6, icon.height + 6, 0xFFFFFF00);
                driver.draw_rect(icon.x - 4, icon.y - 4, icon.width + 8, icon.height + 8, 0xFFFFFF00);
            }
        }
        // Hover tooltip (Beta 1.01 slice 4): full label above
        // the dock. Always on hover, so a truncated label
        // (Einstellungen) and labels-off mode both read fully.
        if let Some(icon) = self.dock_hover.and_then(|i| self.dock_icons.get(i)) {
            let label = icon_label(&icon.label);
            let tw = driver.prop_text_width(label, 1) + 16;
            let tx = (icon.x + icon.width as i32 / 2 - tw / 2)
                .clamp(4, (screen_w as i32 - tw - 4).max(4));
            let ty = dock_y - 30;
            driver.fill_rounded_rect_border(tx, ty, tw as u32, 24,
                BUTTON_RADIUS, palette::dock_border(), palette::dock_bg());
            driver.draw_text_prop(label, tx + 8, ty + 6,
                palette::text_white(), 1);
        }
    }

    /// Dock icon, drawn procedurally in the user's chosen theme
    /// (Settings → General → Dock icons; coastal gradient by
    /// default, dark glass / warm paper the alternatives — the
    /// three drawn options of 16 Dec 2026). One tile system for
    /// all nine apps: same squircle, padding and optical weight,
    /// bold glyphs defined as signed-distance shapes in a
    /// 100x100 box and anti-aliased per pixel, so they stay
    /// crisp at any dock size with no image files to ship.
    /// High contrast overrides to black tiles, yellow glyphs.
    fn draw_dock_icon(&self, driver: &mut VesaDriver, icon: &Icon) {
        use crate::bundle2::wallpaper::IconTheme;
        let app = match icon.label.as_str() {
            "Browser" => 0,
            "Files" => 1,
            "Notepad" => 2,
            "Terminal" => 3,
            "Tasks" => 4,
            "Users" => 5,
            "Paint" => 6,
            "Settings" => 7,
            "Apps" => 9,
            "Games" => 10,
            "Snip" => 11,
            "Calendar" => 12,
            _ => 8, // App Store
        };
        let theme = crate::bundle2::wallpaper::icon_theme();
        let hc = crate::platform::high_contrast();
        // Per-app colours. Coastal: saturated gradient tile, white
        // glyph, accent = a dark shade of the tile (or a pop colour
        // where white-on-white would vanish). Dark glass: near-black
        // tile, neon glyph + rim, white accent. Warm paper: cream
        // tile, slate glyph, single accent.
        const COASTAL_TILE: [(u32, u32); 13] = [
            (0xFF0F6FD6, 0xFF38C6E8), (0xFFF2A51A, 0xFFF7C948),
            (0xFFE4572E, 0xFFF28C5A), (0xFF12202E, 0xFF274B63),
            (0xFF0E9F8A, 0xFF35D0B2), (0xFF6C5CE7, 0xFF9A7BFF),
            (0xFF8E44AD, 0xFFE05AA0), (0xFF5B6B7C, 0xFF93A5B8),
            (0xFF1463E6, 0xFF4DA3FF),
            // Apps / Games / Snip (Beta 1.01 slice 2)
            (0xFF34495E, 0xFF5D7A94), (0xFF6C3483, 0xFFAF7AC5),
            (0xFFB03A2E, 0xFFE67E6B),
            // Calendar
            (0xFF2471A3, 0xFF5DADE2),
        ];
        const COASTAL_ACCENT: [u32; 13] = [
            0xFFFFFFFF, 0xFF9A6503, 0xFF8F2F0E, 0xFF3DDC84,
            0xFF065F52, 0xFFFFFFFF, 0xFF4A1E5C, 0xFF2E3B47,
            0xFF0B3D91,
            0xFFF7C948, 0xFFF9E79F, 0xFFFFFFFF,
            0xFFB03A2E,
        ];
        const NEON: [u32; 13] = [
            0xFF38C6E8, 0xFFF7C948, 0xFFFF8A5C, 0xFF3DDC84,
            0xFF35D0B2, 0xFF9A7BFF, 0xFFFF5AA0, 0xFFC7D3E0,
            0xFF4DA3FF,
            0xFFAED6F1, 0xFFD2B4DE, 0xFFF5B7B1,
            0xFF5DADE2,
        ];
        const PAPER_ACCENT: [u32; 13] = [
            0xFF0F6FD6, 0xFFD98A06, 0xFFE4572E, 0xFF1D7A4F,
            0xFF0E9F8A, 0xFF6C5CE7, 0xFFC2187A, 0xFF5B6B7C,
            0xFF1463E6,
            0xFF34495E, 0xFF6C3483, 0xFFB03A2E,
            0xFF2471A3,
        ];
        let (tile_top, tile_bot, fg, accent, rim) = if hc {
            (0xFF000000, 0xFF000000, 0xFFFFFF00, 0xFFFFFFFF, 0xFFFFFF00)
        } else {
            match theme {
                IconTheme::Coastal => {
                    let (a, b) = COASTAL_TILE[app];
                    (a, b, 0xFFFFFFFF, COASTAL_ACCENT[app], 0)
                }
                IconTheme::DarkGlass => {
                    (0xFF1A2432, 0xFF0D141F, NEON[app], 0xFFFFFFFF, NEON[app])
                }
                IconTheme::WarmPaper => {
                    (0xFFFBF5E8, 0xFFEFE3CB, 0xFF263242, PAPER_ACCENT[app], 0)
                }
            }
        };
        let (x, y, w, h) = (icon.x, icon.y, icon.width as i32, icon.height as i32);
        let radius = (w as f32) * 0.22;
        // Glyph box: inset like the drawn options (14/128 of tile).
        let inset = w as f32 * 14.0 / 128.0;
        let gscale = (w as f32 - 2.0 * inset) / 100.0; // px per glyph unit
        for py in 0..h {
            for px in 0..w {
                let (sx, sy) = (x + px, y + py);
                if sx < 0 || sy < 0 {
                    continue;
                }
                let fx = px as f32 + 0.5;
                let fy = py as f32 + 0.5;
                // Tile: rounded-rect SDF, vertical gradient, soft
                // top highlight, neon rim on dark glass.
                let d_tile = sdf_rrect(fx, fy, 0.0, 0.0, w as f32, h as f32, radius);
                if d_tile > 1.0 {
                    continue;
                }
                let t = fy / h as f32;
                let mut col = lerp_rgb(tile_top, tile_bot, t);
                // Highlight: pale ellipse bleeding from the top.
                let hl = sdf_ellipse(fx, fy, w as f32 / 2.0, -h as f32 * 0.18,
                                     w as f32 * 0.72, h as f32 * 0.42);
                if hl < 0.0 {
                    let a = if theme == IconTheme::WarmPaper && !hc { 0.10 } else { 0.16 };
                    col = lerp_rgb(col, 0xFFFFFFFF, a * (-hl / (h as f32 * 0.42)).min(1.0));
                }
                if rim != 0 && d_tile > -1.4 {
                    col = lerp_rgb(col, rim, 0.55);
                }
                // Glyph shapes in order; later shapes paint over.
                let gx = (fx - inset) / gscale;
                let gy = (fy - inset) / gscale;
                let mut shapes = [(f32::MAX, 0u32); 24];
                let n = glyph_shapes(app, gx, gy, fg, accent,
                                     theme == IconTheme::DarkGlass && !hc,
                                     &mut shapes);
                for (d, c) in shapes.iter().take(n) {
                    // d is in glyph units; 1 px = 1/gscale units.
                    let cov = (0.5 - d * gscale).clamp(0.0, 1.0);
                    if cov > 0.0 {
                        col = lerp_rgb(col, *c, cov);
                    }
                }
                // Anti-aliased tile edge against the dock.
                let cov = (0.5 - d_tile).clamp(0.0, 1.0);
                if cov < 1.0 {
                    let dst = driver.get_pixel(sx as u32, sy as u32);
                    col = lerp_rgb(dst, col, cov);
                }
                driver.set_pixel(sx as u32, sy as u32, col);
            }
        }
        if crate::platform::dock_labels() {
            self.draw_dock_label(driver, icon);
        }
    }


    /// Which window a dock icon controls, for running dots and
    /// click-to-raise/minimise. Native apps share the one app
    /// window, so only the currently-open kind maps to it.
    fn dock_window(&self, icon: &Icon) -> Option<WinId> {
        match &icon.action {
            IconAction::LaunchApp(name) => match name.as_str() {
                "browser" | "appstore" => Some(WinId::Browser),
                "calendar" => {
                    if self.browser_open
                        && self.browser_url == "file:///APPS/calendar.html" {
                        Some(WinId::Browser)
                    } else {
                        None
                    }
                }
                "settings" => {
                    if self.browser_open
                        && self.browser_url == "file:///APPS/settings.html" {
                        Some(WinId::Browser)
                    } else {
                        None
                    }
                }
                "filemanager" => Some(WinId::FileManager),
                other => {
                    let kind = crate::desktop::apps::AppKind::from_name(other)?;
                    match &self.app_window {
                        Some(app) if app.kind == kind => Some(WinId::App),
                        _ => None,
                    }
                }
            },
            _ => None,
        }
    }

    fn launcher_items(&self) -> &'static [LauncherItem] {
        match self.launcher {
            Some(LauncherKind::Games) => LAUNCHER_GAMES,
            _ => LAUNCHER_APPS,
        }
    }

    /// Launcher panel geometry: 5 columns of 112 px tiles,
    /// centred, sitting above the dock. (x, y, w, h, cols)
    fn launcher_rect(&self, screen_w: i32, screen_h: i32) -> (i32, i32, i32, i32, usize) {
        let cols = 5usize;
        let rows = (self.launcher_items().len() + cols - 1) / cols;
        let w = cols as i32 * 112 + 24;
        let h = 52 + rows as i32 * 112 + 12;
        let x = (screen_w - w) / 2;
        let y = (screen_h - 100 - h).max(32);
        (x, y, w, h, cols)
    }

    fn draw_launcher(&self, driver: &mut VesaDriver, screen_w: u32, screen_h: u32) {
        let Some(kind) = self.launcher else { return };
        let items = self.launcher_items();
        let (x, y, w, h, cols) =
            self.launcher_rect(screen_w as i32, screen_h as i32);
        driver.fill_rounded_rect_blend(x + 4, y + 4, w as u32, h as u32, 16);
        driver.fill_rounded_rect_border(x, y, w as u32, h as u32, 16,
            palette::dock_border(), palette::dock_bg());
        let title = if kind == LauncherKind::Games { "Games" } else { "Apps" };
        driver.draw_text_prop(title, x + 20, y + 14, 0xFFFFFFFF, 2);
        driver.draw_text_prop("click to open - Esc closes",
            x + w - 210, y + 20, 0xFF9FB3C8, 1);
        for (i, item) in items.iter().enumerate() {
            let tx = x + 12 + (i % cols) as i32 * 112;
            let ty = y + 52 + (i / cols) as i32 * 112;
            if i == self.launcher_sel {
                driver.fill_rounded_rect_border(tx + 2, ty + 2, 108, 108, 12,
                    0xFF7ED491, 0xFF1C2B3A);
            }
            // The app's own icon: its manifest colour tile with
            // its glyph, gradient to a lighter shade.
            let ix = tx + 28;
            let iy = ty + 8;
            for row in 0..56 {
                let c = lerp_rgb(item.colour, 0xFFFFFFFF,
                    0.28 * (1.0 - row as f32 / 56.0));
                driver.fill_rect(ix, iy + row, 56, 1, c);
            }
            driver.draw_rect(ix, iy, 56, 56, 0xFF000000);
            let gw = driver.prop_text_width(item.glyph, 2);
            driver.draw_text_prop(item.glyph, ix + (56 - gw) / 2, iy + 18,
                0xFFFFFFFF, 2);
            let nw = driver.prop_text_width(item.name, 1);
            driver.draw_text_prop(item.name, tx + (112 - nw) / 2, ty + 74,
                0xFFFFFFFF, 1);
        }
    }

    /// Open a launcher item in its app window (browser chrome
    /// hidden on app pages) and close the panel.
    fn launch_item(&mut self, idx: usize) -> bool {
        let items = self.launcher_items();
        let Some(item) = items.get(idx) else { return false };
        println!("[desktop] Launcher opening {} ({})", item.name, item.url);
        crate::platform::accessibility::announce("Window", item.name);
        self.launcher = None;
        // Native hosted apps in the launcher (Paint/Users):
        // "native:<app>" opens the app window, not a page.
        if let Some(app) = item.url.strip_prefix("native:") {
            return self.open_app_window(app);
        }
        self.browser_open = true;
        self.browser_chrome_shown = false;
        self.browser_url = String::from(item.url);
        self.browser_url_caret = self.browser_url.len();
        self.browser_url_focused = false;
        self.raise(WinId::Browser);
        self.sync_browser_viewport();
        self.browser_navigate();
        true
    }

    // ---- screen snipping (Beta 1.01 slice 2) ----

    fn start_snip(&mut self) {
        self.launcher = None;
        self.snip_mode = true;
        self.snip_start = None;
        self.snip_rect = None;
        self.snip_saved.clear();
        println!("[desktop] Snipping: drag a rectangle, click for full screen, Esc cancels");
        crate::platform::accessibility::announce(
            "Snipping", "drag a rectangle, click for full screen, Escape cancels");
    }

    fn cancel_snip(&mut self) {
        self.snip_mode = false;
        self.snip_start = None;
        self.snip_rect = None;
        self.snip_saved.clear();
        println!("[desktop] Snipping cancelled");
    }

    fn draw_snip_border(driver: &mut VesaDriver, x0: i32, y0: i32, x1: i32, y1: i32) {
        let (lx, rx) = (x0.min(x1), x0.max(x1));
        let (ty, by) = (y0.min(y1), y0.max(y1));
        let c = 0xFF2ECC71;
        driver.fill_rect(lx, ty, (rx - lx + 1).max(1) as u32, 2, c);
        driver.fill_rect(lx, by - 1, (rx - lx + 1).max(1) as u32, 2, c);
        driver.fill_rect(lx, ty, 2, (by - ty + 1).max(1) as u32, c);
        driver.fill_rect(rx - 1, ty, 2, (by - ty + 1).max(1) as u32, c);
    }

    /// Mouse moved during a snip drag: erase the old border
    /// from saved pixels, save + draw the new one. Direct
    /// framebuffer work, no full redraw per move (a full draw
    /// takes ~a second at 1080p).
    fn update_snip_border(&mut self, driver: &mut VesaDriver, x: i32, y: i32) {
        let Some((sx, sy)) = self.snip_start else { return };
        for (px, py, c) in self.snip_saved.drain(..) {
            driver.set_pixel(px as u32, py as u32, c);
        }
        self.snip_rect = Some((sx, sy, x, y));
        let (lx, rx) = (sx.min(x), sx.max(x));
        let (ty, by) = (sy.min(y), sy.max(y));
        let info = driver.info();
        let (sw, sh) = (info.width as i32, info.height as i32);
        let save = |px: i32, py: i32, saved: &mut Vec<(i32, i32, u32)>| {
            if px >= 0 && py >= 0 && px < sw && py < sh {
                saved.push((px, py, driver.get_pixel(px as u32, py as u32)));
            }
        };
        let mut saved = Vec::new();
        for px in lx..=rx {
            save(px, ty, &mut saved); save(px, ty + 1, &mut saved);
            save(px, by - 1, &mut saved); save(px, by, &mut saved);
        }
        for py in ty..=by {
            save(lx, py, &mut saved); save(lx + 1, py, &mut saved);
            save(rx - 1, py, &mut saved); save(rx, py, &mut saved);
        }
        self.snip_saved = saved;
        Self::draw_snip_border(driver, sx, sy, x, y);
    }

    /// Release during snipping: capture the rectangle (a plain
    /// click = full screen) as a PNG in /PICTURES, next free
    /// SNIPnnn.PNG. The capture frame is drawn clean first —
    /// no hint, no border, no cursor baked in.
    fn finish_snip(&mut self, driver: &mut VesaDriver, x: i32, y: i32) {
        let Some((sx, sy)) = self.snip_start else { return };
        let info = driver.info();
        let (sw, sh) = (info.width as i32, info.height as i32);
        let (mut lx, mut rx) = (sx.min(x), sx.max(x));
        let (mut ty, mut by) = (sy.min(y), sy.max(y));
        if rx - lx < 8 && by - ty < 8 {
            lx = 0; ty = 0; rx = sw - 1; by = sh - 1;
        }
        lx = lx.clamp(0, sw - 1); rx = rx.clamp(0, sw - 1);
        ty = ty.clamp(0, sh - 1); by = by.clamp(0, sh - 1);
        let (w, h) = ((rx - lx + 1) as usize, (by - ty + 1) as usize);
        self.snip_mode = false;
        self.snip_start = None;
        self.snip_rect = None;
        self.snip_saved.clear();
        self.suppress_cursor = true;
        self.draw(driver);
        self.suppress_cursor = false;
        let mut px = Vec::with_capacity(w * h);
        for py in ty..=by {
            for pxx in lx..=rx {
                px.push(driver.get_pixel(pxx as u32, py as u32));
            }
        }
        let png = crate::desktop::apps::encode_png(&px, w, h);
        let _ = crate::fs::boot_disk::create_dir("/PICTURES");
        let mut saved_path = String::new();
        for n in 1..1000 {
            let path = format!("/PICTURES/SNIP{:03}.PNG", n);
            if !crate::fs::boot_disk::is_file(&path) {
                if crate::fs::boot_disk::write_file(&path, &png) {
                    saved_path = path;
                }
                break;
            }
        }
        if saved_path.is_empty() {
            println!("[desktop] Snip FAILED to save {}x{} PNG", w, h);
            crate::bundle2::notify::post("Snipping", "Snip failed",
                "Could not save the screenshot to /PICTURES");
        } else {
            println!("[desktop] Snip saved {} {}x{} ({} bytes)",
                saved_path, w, h, png.len());
            crate::bundle2::notify::post("Snipping", "Screenshot saved",
                &format!("{} ({}x{})", saved_path, w, h));
            crate::platform::accessibility::announce(
                "Snipping", &format!("saved {}", saved_path));
        }
        self.draw(driver);
    }

    fn draw_dock_label(&self, driver: &mut VesaDriver, icon: &Icon) {
        // Label (below icon), AA proportional font, in the
        // current locale (internal label stays the identifier).
        // Long localised labels (Einstellungen) truncate to
        // the 64 px dock spacing instead of overlapping.
        let full = icon_label(&icon.label);
        let mut label = String::from(full);
        while crate::drivers::vesa::prop_text_width(&label, 1) > 60
            && label.chars().count() > 4
        {
            label = label.chars().take(label.chars().count() - 2).collect();
            label.push('…');
        }
        let label_x = icon.x + (icon.width as i32 / 2)
            - (crate::drivers::vesa::prop_text_width(&label, 1) / 2);
        driver.draw_text_prop(&label, label_x,
            icon.y + icon.height as i32 + 4, palette::text_white(), 1);
    }

    /// Draw an RGBA icon scaled down to fit a box (never scaled up),
    /// centred in it. Nearest-neighbour sampling; transparent pixels
    /// (alpha <= 128) are skipped, as in `draw_rgba_icon`.
    fn draw_rgba_icon_fit(&self, driver: &mut VesaDriver, x: i32, y: i32, max_w: u32, max_h: u32, data: &[u8], width: u32, height: u32) {
        let (dw, dh) = if width > max_w || height > max_h {
            // Scale to fit, keeping the aspect ratio.
            let (sw, sh) = if width * max_h > height * max_w {
                (max_w, height * max_w / width.max(1))
            } else {
                (width * max_h / height.max(1), max_h)
            };
            (sw.max(1), sh.max(1))
        } else {
            (width, height)
        };
        let ox = x + ((max_w as i32 - dw as i32) / 2).max(0);
        let oy = y + ((max_h as i32 - dh as i32) / 2).max(0);
        for dy in 0..dh {
            for dx in 0..dw {
                let sx = (dx * width / dw.max(1)) as usize;
                let sy = (dy * height / dh.max(1)) as usize;
                let idx = ((sy * width as usize + sx) * 4) as usize;
                if idx + 3 >= data.len() {
                    continue;
                }
                let (r, g, b, a) = (data[idx], data[idx + 1], data[idx + 2], data[idx + 3]);
                if a > 128 {
                    let color = ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
                    driver.set_pixel((ox + dx as i32) as u32, (oy + dy as i32) as u32, color | 0xFF000000);
                }
            }
        }
    }

    /// Draw an RGBA icon from embedded data
    fn draw_rgba_icon(&self, driver: &mut VesaDriver, x: i32, y: i32, data: &[u8], width: u32, height: u32) {
        // Data is in RGBA format (4 bytes per pixel)
        for py in 0..height {
            for px in 0..width {
                let idx = ((py * width + px) * 4) as usize;
                if idx + 3 >= data.len() {
                    continue;
                }

                let r = data[idx];
                let g = data[idx + 1];
                let b = data[idx + 2];
                let a = data[idx + 3];

                // Simple alpha blending (alpha > 128 = opaque)
                if a > 128 {
                    let color = ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
                    driver.set_pixel((x + px as i32) as u32, (y + py as i32) as u32, color | 0xFF000000);
                }
            }
        }
    }

    fn draw_desktop_icon(&self, driver: &mut VesaDriver, icon: &Icon, selected: bool) {
        use crate::desktop::embedded_icons;

        // Issue #3: no opaque white square behind the icon. The
        // embedded folder artwork is mostly transparent (alpha 0
        // around the folder), so it composites straight onto the
        // desktop background; the old ICON_BG fill_rect is what
        // drew the white squares. Selection (single click) gets a
        // translucent dark rounded highlight instead — it was
        // previously not rendered at all.
        if selected {
            driver.fill_rounded_rect_blend(
                icon.x - 4,
                icon.y - 4,
                icon.width + 8,
                icon.height + 8,
                8,
            );
        }

        // Draw embedded icon if available based on icon_path
        let icon_drawn = if let Some(ref path) = icon.icon_path {
            if path.contains("folder") {
                self.draw_rgba_icon(driver, icon.x, icon.y,
                    embedded_icons::FOLDER_ICON_DATA,
                    embedded_icons::FOLDER_ICON_WIDTH,
                    embedded_icons::FOLDER_ICON_HEIGHT);
                true
            } else {
                false
            }
        } else {
            false
        };

        // Fallback to character display if no icon was drawn
        // (white on the desktop background now that the white
        // square is gone — issue #3).
        if !icon_drawn {
            let label = alloc::string::String::from(icon.icon_char);
            driver.draw_text_px(&label, icon.x + (icon.width as i32 / 2) - 12,
                                icon.y + 10, palette::text_white(), 36.0);
        }

        // Label (below icon), localised like the dock.
        let label = icon_label(&icon.label);
        let label_x = icon.x + (icon.width as i32 / 2) - (crate::drivers::vesa::prop_text_width(label, 1) / 2);
        driver.draw_text_prop(label, label_x, icon.y + icon.height as i32 - 12, palette::text_white(), 1);
    }


    /// Click handling for the native app window. Returns true if the
    /// click was inside the window (so the desktop does not also act
    /// on it). Buttons use the same geometry as `draw_app_window`.
    fn handle_app_click(&mut self, x: i32, y: i32) -> bool {
        use crate::desktop::apps::AppKind;
        // Current rect (maximised-aware); computed before the
        // mutable app borrow.
        let (ox, oy, aw, ah) = self.win_rect(WinId::App);
        let app = match &mut self.app_window {
            Some(a) => a,
            None => return false,
        };
        // Inside the window at all?
        if x < ox || x >= ox + aw || y < oy || y >= oy + ah {
            return false;
        }
        // TK2-40: while the unsaved-changes dialog is up, only its
        // buttons do anything — clicks elsewhere (including the close
        // circle) leave the window open with the dialog up.
        if app.confirm_close {
            for (i, (bx, by, bw, bh)) in Self::confirm_close_buttons(ox, oy).iter().enumerate() {
                if x >= *bx && x < bx + bw && y >= *by && y < by + bh {
                    match i {
                        0 => {
                            app.save_note();
                            self.app_window = None;
                            println!("[desktop] Notepad closed after saving");
                        }
                        1 => {
                            self.app_window = None;
                            println!("[desktop] Notepad closed, unsaved changes discarded");
                        }
                        _ => {
                            app.confirm_close = false;
                            println!("[desktop] Notepad close cancelled");
                        }
                    }
                    return true;
                }
            }
            return true;
        }
        // Close button (red circle, top left)
        let dist_sq = (x - (ox + 12)) * (x - (ox + 12))
            + (y - (oy + 16)) * (y - (oy + 16));
        if dist_sq < 36 {
            // TK2-40: an unsaved Notepad asks first instead of
            // silently discarding the text.
            if app.kind == AppKind::Notepad && app.note_dirty() {
                app.confirm_close = true;
                println!("[desktop] Notepad has unsaved changes — asking before close");
                return true;
            }
            println!("[desktop] Closing app window: {}", app.title());
            crate::hanglog::event("app-close", &alloc::format!("app={}", app.title()));
            self.app_window = None;
            return true;
        }
        let content_y = oy + 68;
        match app.kind {
            AppKind::Notepad => {
                for i in 0..5 {
                    if Self::app_button_hit(x, y, i, ox, oy) {
                        match i {
                            0 => app.save_note(),
                            1 => { app.note_prompt=1; app.note_prompt_text.clear();
                                   app.note_status=String::from("Open file: type path, Enter"); }
                            2 => { app.note_prompt=2; app.note_prompt_text=app.note_file.clone();
                                   app.note_status=String::from("Save as: type path, Enter"); }
                            3 => { app.note_prompt=3; app.note_prompt_text.clear();
                                   app.note_status=String::from("Find: type text, Enter"); }
                            _ => { app.note_prompt=4; app.note_prompt_text.clear();
                                   app.note_status=String::from("Replace: type search text, Enter"); }
                        }
                    }
                }
                true
            }
            AppKind::Terminal => {
                if Self::app_button_hit(x, y, 0, ox, oy) {
                    app.term_lines.clear();
                    app.term_scroll = 0;
                    println!("[apps] Terminal cleared");
                } else if app.term_lines.len() > crate::desktop::apps::AppWindow::term_max_lines() {
                    // TK2-42: scrollbar track — click above the
                    // thumb to page up, below it to page down.
                    let (tx, ty, th, hy, hh) = app.term_scrollbar();
                    if x >= tx && x < tx + 10 && y >= ty && y < ty + th {
                        let page = crate::desktop::apps::AppWindow::term_max_lines() as isize;
                        if y < hy {
                            app.term_scroll_by(page);
                        } else if y >= hy + hh {
                            app.term_scroll_by(-page);
                        }
                    }
                }
                true
            }
            AppKind::TaskManager => {
                if Self::app_button_hit(x, y, 0, ox, oy) {
                    // Refresh: nothing cached — the list is re-read
                    // on every draw, so just note it.
                    app.task_status = String::from("Refreshed");
                    println!("[apps] Task Manager refreshed");
                } else if Self::app_button_hit(x, y, 1, ox, oy) {
                    app.kill_selected();
                } else if Self::app_button_hit(x, y, 2, ox, oy) {
                    app.task_sort = (app.task_sort + 1) % 4;
                    app.task_status = format!("Sorted by {}",
                        ["PID","name","state","threads"][app.task_sort as usize]);
                    println!("[apps] Task Manager sort {}", app.task_sort);
                } else {
                    let row = (y - (content_y + 216)) / 18;
                    if row >= 0 {
                        let procs = app.sorted_processes();
                        if let Some(p) = procs.get(row as usize) {
                            app.selected_pid = Some(p.pid);
                            app.task_status = format!("Selected PID {} ({})", p.pid, p.name);
                            println!("[apps] Task Manager selected PID {} ({})", p.pid, p.name);
                        }
                    }
                }
                true
            }
            AppKind::UserManager => {
                if Self::app_button_hit(x, y, 0, ox, oy) {
                    app.add_stage = 1;
                    app.add_username.clear();
                    app.add_password.clear();
                    app.user_status = String::from("Type a username, Enter, then a password");
                } else if Self::app_button_hit(x, y, 1, ox, oy) {
                    app.toggle_selected_user();
                } else if Self::app_button_hit(x, y, 2, ox, oy) {
                    app.delete_selected_user();
                } else if Self::app_button_hit(x, y, 3, ox, oy) {
                    app.toggle_selected_admin();
                } else {
                    // Row selection: rows start at content_y+28, 20px each
                    let row = (y - (content_y + 28)) / 20;
                    if row >= 0 {
                        let users = crate::users::list_users();
                        if let Some(u) = users.get(row as usize) {
                            app.selected_user = Some(u.id);
                            app.user_confirm_delete = false;
                            app.user_status = format!("Selected user {}", u.username);
                            println!("[apps] User Manager selected user {}", u.username);
                        }
                    }
                }
                true
            }
            AppKind::Paint => {
                use crate::desktop::apps::PaintTool;
                let mut handled = true;
                if Self::app_button_hit(x,y,0,ox,oy) { app.paint_clear(); }
                else if Self::app_button_hit(x,y,1,ox,oy) { app.save_paint(); }
                else if Self::app_button_hit(x,y,2,ox,oy) { app.load_paint(); }
                else if Self::app_button_hit(x,y,3,ox,oy) { app.save_paint_png(); }
                else if Self::app_button_hit(x,y,4,ox,oy) { app.paint_undo(); }
                else if Self::app_button_hit(x,y,5,ox,oy) { app.paint_redo(); }
                else if y>=oy+38 && y<oy+62 && x>=ox+552 {
                    let swatches:[u32;8]=[0xFF000000,0xFFFF0000,0xFF0000FF,0xFF00AA00,0xFFFFFF00,0xFFFF00FF,0xFF00CCCC,0xFFFFFFFF];
                    let i=((x-(ox+552))/24) as usize;
                    if i<8 && x<ox+552+(i as i32)*24+20 {
                        app.paint_color=swatches[i];
                        app.paint_status=format!("Colour #{:06X}",swatches[i]&0xFFFFFF);
                    }
                }
                else if y>=oy+68 && y<oy+92 {
                    if x>=ox+604 && x<ox+628 { app.paint_size=(app.paint_size-2).max(1);
                        app.paint_status=format!("Brush size {}",app.paint_size); }
                    else if x>=ox+656 && x<ox+680 { app.paint_size=(app.paint_size+2).min(31);
                        app.paint_status=format!("Brush size {}",app.paint_size); }
                    else if x>=ox+688 && x<ox+752 { app.paint_resize_cycle(); }
                    else {
                        for (i,tool) in PaintTool::all().iter().enumerate() {
                            let bx=ox+8+(i as i32)*68;
                            if x>=bx && x<bx+64 {
                                app.paint_tool = *tool; app.shape_start=None; app.last_paint=None;
                                app.paint_status=format!("Tool: {}",tool.label());
                                println!("[apps] Paint tool {}",tool.label());
                            }
                        }
                    }
                }
                else if x>=ox+8 && x<ox+aw-8 && y>=oy+98 && y<oy+ah-8 {
                    let cw=aw-16; let ch=ah-106;
                    let px=(x-(ox+8))*app.paint_w as i32/cw;
                    let py=(y-(oy+98))*app.paint_h as i32/ch;
                    app.paint_click(px,py);
                } else { handled=false; }
                let _=handled;
                true
            }
            AppKind::Settings => {
                if app.set_locale_picker && app.set_tab == 1 {
                    let (bx, by, bw, bh) = Self::locale_picker_cancel(ox, oy);
                    if x >= bx && x < bx + bw && y >= by && y < by + bh {
                        app.set_locale_picker = false;
                        app.set_status = String::from(msg("general_saved"));
                    } else {
                        for (i, loc) in crate::platform::Locale::ALL.iter().enumerate() {
                            let (cx, cy, cw, ch) =
                                Self::locale_picker_cell(ox, oy, i);
                            if x >= cx && x < cx + cw && y >= cy && y < cy + ch {
                                crate::platform::set_locale(*loc);
                                app.set_locale_picker = false;
                                app.set_status = format!(
                                    "{}: {} ({})",
                                    msg("language_changed"),
                                    loc.native_name(), loc.name());
                                println!(
                                    "[desktop] Settings language picker: {}",
                                    loc.name());
                                break;
                            }
                        }
                    }
                } else if Self::app_button_hit(x, y, 0, ox, oy) {
                    app.set_tab = 0;
                    app.set_status = format!("{} scheduled job(s). {}", crate::scheduler::list_jobs().len(), crate::scheduler::clock_status());
                } else if Self::app_button_hit(x, y, 1, ox, oy) {
                    app.set_tab = 1;
                    app.set_status = String::from(msg("general_saved"));
                } else if Self::app_button_hit(x, y, 2, ox, oy) {
                    app.set_tab = 2;
                    let (_, bt_status, _) = crate::platform::bluetooth::snapshot();
                    app.set_status = bt_status;
                } else if Self::app_button_hit(x, y, 3, ox, oy) {
                    app.set_tab = 3;
                    app.set_status = String::from("App permissions (prompts appear here)");
                } else if Self::app_button_hit(x, y, 4, ox, oy) {
                    app.set_tab = 4;
                    app.set_status = String::from("Backup status (create/restore on serial)");
                    crate::platform::accessibility::announce("Menu", "Settings, Backup");
                } else if Self::app_button_hit(x, y, 5, ox, oy) {
                    app.set_tab = 5;
                    app.set_status = String::from("Accessibility (saved immediately)");
                    crate::platform::accessibility::announce("Menu", "Settings, Accessibility");
                } else if Self::app_button_hit(x, y, 6, ox, oy) {
                    app.set_tab = 6;
                    app.set_status = String::from("Advanced");
                    crate::platform::accessibility::announce("Menu", "Settings, Advanced");
                } else if app.set_tab == 0 {
                    // Job rows: y+98, 20px each, up to 8.
                    let row = (y - (oy + 98)) / 20;
                    if y >= oy + 96 && row >= 0 && row < 8 {
                        let jobs = crate::scheduler::list_jobs();
                        if let Some(j) = jobs.get(row as usize) {
                            app.set_selected_job = Some(j.id);
                            app.set_confirm_delete = false;
                            app.set_status = format!("Selected #{} '{}' {}", j.id, j.name, j.schedule.describe());
                            println!("[desktop] Settings selected job #{}", j.id);
                        }
                    }
                    // Action buttons: y+268, x+12+i*120, 110x24.
                    if y >= oy + 268 && y < oy + 292 {
                        for i in 0..5 {
                            let bx = ox + 12 + i * 120;
                            if x >= bx && x < bx + 110 {
                                match i {
                                    0 => app.settings_new_job(),
                                    1 => app.settings_edit_job(),
                                    2 => app.settings_toggle_job(),
                                    3 => app.settings_run_job(),
                                    _ => app.settings_delete_job(),
                                }
                            }
                        }
                    }
                    // Edit-form fields: click to focus a field.
                    if app.set_edit_stage > 0 {
                        for stage in 1..=3i32 {
                            let fy = oy + 312 + (stage - 1) * 34;
                            if x >= ox + 110 && x < ox + 740 && y >= fy && y < fy + 24 {
                                app.set_edit_stage = stage as u8;
                            }
                        }
                    }
                } else if app.set_tab == 1 {
                    // General rows: y+74, 26px each, Change at x+560.
                    if x >= ox + 560 && x < ox + 670 {
                        let row = (y - (oy + 74)) / 26;
                        if y >= oy + 74 && (0..14).contains(&row) {
                            match row {
                                0 => { crate::platform::cycle_contrast_theme(); }
                                1 => crate::platform::set_text_scale(if crate::platform::text_scale() == 1 { 2 } else { 1 }),
                                2 => crate::platform::set_screen_reader(!crate::platform::screen_reader()),
                                3 => crate::platform::set_reader_voice_piper(!crate::platform::reader_voice_piper()),
                                4 => app.set_locale_picker = true,
                                5 => crate::platform::set_keyboard_layout(crate::platform::keyboard_layout().next()),
                                6 => {
                                    app.set_status = format!("App store: {} (set via serial: store url <url>)", crate::platform::appstore::store_url());
                                    println!("[desktop] Settings app store {}", crate::platform::appstore::store_url());
                                }
                                7 => crate::bundle2::wallpaper::cycle(),
                                8 => crate::bundle2::wallpaper::cycle_icon_theme(),
                                9 => {
                                    let on = crate::bundle2::drive::toggle_enabled();
                                    app.set_status = format!("Drive mirror {} (off by default; setup/unlock via serial drive commands)", if on { "on" } else { "off" });
                                }
                                10 => crate::bundle2::touch::set_osk(!crate::bundle2::touch::osk_on()),
                                11 => crate::platform::bundle1::set_mic_muted(!crate::platform::bundle1::mic_muted()),
                                12 => crate::platform::bundle1::set_wake_armed(!crate::platform::bundle1::wake_armed()),
                                _ => crate::platform::set_dock_labels(!crate::platform::dock_labels()),
                            }
                            if row == 4 {
                                app.set_status =
                                    String::from(msg("choose_language"));
                            } else if row != 6 && row != 9 {
                                app.set_status =
                                    String::from(msg("setting_saved"));
                            }
                            println!("[desktop] Settings general row {} changed", row);
                        }
                    }
                } else if app.set_tab == 2 {
                    // Bluetooth buttons: y+268, x+12+i*120, 110x24.
                    if y >= oy + 268 && y < oy + 292 {
                        let addr = crate::platform::bluetooth::parse_addr(&app.set_bt_addr);
                        for i in 0..5 {
                            let bx = ox + 12 + i * 120;
                            if x >= bx && x < bx + 110 {
                                let act = ["scan", "connect", "tone", "play", "pause"][i as usize];
                                app.set_status =
                                    crate::platform::bluetooth::action(act, addr);
                                println!("[desktop] Settings bluetooth {}: {}", act, app.set_status);
                            }
                        }
                    }
                    // Device rows: click to select for Connect.
                    let row = (y - (oy + 122)) / 20;
                    if y >= oy + 120 && (0..6).contains(&row) {
                        let (_, _, devices) = crate::platform::bluetooth::snapshot();
                        if let Some(d) = devices.get(row as usize) {
                            if let Some(a) = d.split_whitespace().next() {
                                app.set_bt_addr = String::from(a);
                                app.set_status = format!("Selected {}", d);
                            }
                        }
                    }
                } else if app.set_tab == 5 {
                    // Accessibility rows: y+74, 28px each, Change at x+620.
                    if x >= ox + 620 && x < ox + 710 {
                        let row = (y - (oy + 74)) / 28;
                        if y >= oy + 74 && (0..14).contains(&row) {
                            use crate::platform::accessibility as a11y;
                            match row {
                                0 => { a11y::cycle_listen_mode(); }
                                1 => app.set_status = format!("Wake phrase {:?}: set via serial a11y wake phrase <words>, enrol via a11y wake enrol", a11y::wake_phrase()),
                                2 => a11y::set_gguf_autoload(!a11y::gguf_autoload()),
                                3 => app.set_status = a11y::resident_report(),
                                4 => a11y::set_sticky_keys(!a11y::sticky_keys()),
                                5 => a11y::set_slow_keys_ms(match a11y::slow_keys_ms() { 0 => 300, 300 => 600, _ => 0 }),
                                6 => a11y::set_dwell_ms(match a11y::dwell_ms() { 0 => 900, 900 => 1500, _ => 0 }),
                                7 => a11y::set_switch_access(!a11y::switch_access()),
                                8 => { a11y::cycle_magnifier(); }
                                9 => a11y::set_cursor_size(if a11y::cursor_size() >= 3 { 1 } else { a11y::cursor_size() + 1 }),
                                10 => a11y::set_visual_alerts(!a11y::visual_alerts()),
                                11 => a11y::set_reduced_motion(!a11y::reduced_motion()),
                                12 => a11y::set_braille(!a11y::braille_on()),
                                _ => a11y::set_idle_unload_min(match a11y::idle_unload_min() { 5 => 15, 15 => 30, _ => 5 }),
                            }
                            if row != 1 && row != 3 {
                                app.set_status = String::from("Accessibility setting changed and saved");
                            }
                            println!("[desktop] Settings accessibility row {} changed", row);
                        }
                    }
                } else if app.set_tab == 6 {
                    // Advanced: Terminal button (geometry as drawn).
                    if x >= ox + 12 && x < ox + 192 && y >= oy + 132 && y < oy + 156 {
                        println!("[desktop] Opening app window: terminal (Settings > Advanced)");
                        crate::hanglog::event("app-open", "app=terminal");
                        crate::platform::accessibility::announce("Window", "Terminal");
                        *app = crate::desktop::apps::AppWindow::new(AppKind::Terminal);
                    } else if x >= ox + 560 && x < ox + 670
                        && y >= oy + 168 && y < oy + 192
                    {
                        // Fonts Rescan (geometry as drawn):
                        // re-register ~/Fonts for the
                        // logged-in user.
                        match crate::users::current_user() {
                            Some(user) => {
                                let scan = crate::drivers::vesa::ttf::scan_user_fonts(
                                    &user.home_directory);
                                app.set_status = format!(
                                    "Fonts: {} user font(s) from {} ({} rejected)",
                                    scan.loaded.len(), scan.dir,
                                    scan.rejected.len());
                            }
                            None => {
                                app.set_status = String::from(
                                    "Fonts: log in first (fonts are per-user)");
                            }
                        }
                        println!("[desktop] Settings fonts rescan: {}", app.set_status);
                    }
                } else if app.set_tab == 3 {
                    // Apps prompt buttons: y+268, x+12+i*120, 110x24.
                    if y >= oy + 268 && y < oy + 292 {
                        let modes = [
                            crate::platform::permissions::GrantMode::Once,
                            crate::platform::permissions::GrantMode::WhileUsing,
                            crate::platform::permissions::GrantMode::Always,
                            crate::platform::permissions::GrantMode::Deny,
                        ];
                        for i in 0..4 {
                            let bx = ox + 12 + i * 120;
                            if x >= bx && x < bx + 110 {
                                if let Some(q) = crate::platform::permissions::pending_prompts().first() {
                                    if let Some(msg) = crate::platform::permissions::resolve_prompt(q.id, modes[i as usize]) {
                                        app.set_status = msg;
                                    }
                                }
                            }
                        }
                    }
                }
                true
            }
        }
    }

    /// Move a window to the top of the stacking order (TK-10).
    fn raise(&mut self, win: WinId) {
        // Raising a minimised window restores it (taskbar, dock
        // and Alt-Tab all come through here).
        self.minimised[win.idx()] = false;
        if let Some(pos) = self.z_order.iter().position(|w| *w == win) {
            self.z_order.remove(pos);
        }
        self.z_order.push(win);
    }

    /// Beta 1.01: the topmost *open* window. `z_order` keeps
    /// closed windows in place, so `z_order.last()` alone would
    /// route keys to a closed browser over an open app (one
    /// reason address-bar typing could vanish behind an app
    /// window). Keyboard routing uses this, not the raw order.
    fn effective_top(&self) -> Option<WinId> {
        for win in self.z_order.iter().rev() {
            // Minimised windows take no keys (slice 2).
            if self.win_open(*win) && !self.minimised[win.idx()] {
                return Some(*win);
            }
        }
        None
    }

    /// Current top-left corner of a window (TK-11; maximised
    /// windows report the work-area origin).
    fn win_pos(&self, win: WinId) -> (i32, i32) {
        let (x, y, _, _) = self.win_rect(win);
        (x, y)
    }

    /// Current size of a window (fixed, or work-area when
    /// maximised).
    fn win_size(&self, win: WinId) -> (i32, i32) {
        let (_, _, w, h) = self.win_rect(win);
        (w, h)
    }

    /// Move a window; returns true if the position changed.
    fn set_win_pos(&mut self, win: WinId, x: i32, y: i32) -> bool {
        if self.maximised[win.idx()] {
            return false; // maximised: no dragging
        }
        match win {
            WinId::Browser => {
                if crate::browser::is_fullscreen() {
                    false // maximised: no dragging
                } else if self.browser_pos != (x, y) {
                    self.browser_pos = (x, y);
                    true
                } else {
                    false
                }
            }
            WinId::FileManager => {
                if self.fm_pos != (x, y) {
                    self.fm_pos = (x, y);
                    true
                } else {
                    false
                }
            }
            WinId::App => match &mut self.app_window {
                Some(w) => {
                    if w.pos != (x, y) {
                        w.pos = (x, y);
                        true
                    } else {
                        false
                    }
                }
                None => false,
            },
        }
    }

    /// Is (x, y) on the window's title bar (top 32 px)?
    fn on_title_bar(&self, win: WinId, x: i32, y: i32) -> bool {
        let (wx, wy) = self.win_pos(win);
        let (w, _) = self.win_size(win);
        x >= wx && x < wx + w && y >= wy && y < wy + 32
    }

    /// Is (x, y) on any window control (close/min/max)?
    fn on_close_circle(&self, win: WinId, x: i32, y: i32) -> bool {
        self.window_control_at(win, x, y).is_some()
    }

    /// The topmost open window containing (x, y), if any. Windows
    /// are checked front to back, so a covered window never wins
    /// over the one drawn on top of it.
    fn top_window_at(&self, x: i32, y: i32) -> Option<WinId> {
        for win in self.z_order.iter().rev() {
            if !self.win_open(*win) || self.minimised[win.idx()] {
                continue;
            }
            let (wx, wy, ww, wh) = self.win_rect(*win);
            if x >= wx && x < wx + ww && y >= wy && y < wy + wh {
                return Some(*win);
            }
        }
        None
    }

    /// Click inside the File Manager window: the close circle
    /// closes it; a click on the scrollbar track pages up/down
    /// (TK2-29); a click on a row selects it, and a click on the
    /// ".." row goes up a directory (TK2-30). Double-click on a
    /// directory row navigates into it (see handle_double_click).
    fn handle_fm_click(&mut self, x: i32, y: i32) -> bool {
        let (fmx, fmy, _, _) = self.win_rect(WinId::FileManager);
        let close_x = fmx + 12;
        let close_y = fmy + 16;
        let dist_sq = (x - close_x) * (x - close_x) + (y - close_y) * (y - close_y);
        if dist_sq < 36 {
            // Within 6px radius
            println!("[desktop] Closing file manager window");
            crate::platform::accessibility::announce("Window", "Files closed");
            self.filemanager_open = false;
            return true; // Redraw needed
        }
        // TK2-29: scrollbar track — click above the thumb to page
        // up, below it to page down. Only when the listing is
        // longer than the window.
        if self.fm_display_count() > self.fm_visible_rows() {
            let (tx, ty, th, hy, hh) = self.fm_scrollbar();
            if x >= tx && x < tx + 10 && y >= ty && y < ty + th {
                if y < hy {
                    self.fm_scroll_by(-(self.fm_visible_rows() as isize));
                } else if y >= hy + hh {
                    self.fm_scroll_by(self.fm_visible_rows() as isize);
                }
                return true; // Redraw needed
            }
        }
        // Row click selects (Beta 1.01: ".." too — single click
        // used to navigate up immediately, so it could never be
        // selected; Enter / double-click opens, as for folders).
        if let Some(idx) = self.fm_row_at(y) {
            if self.fm_row_name(idx).is_some() {
                self.fm_select(idx);
                return true; // Redraw needed
            }
        }
        false
    }

    /// Double-click inside the File Manager window opens the row
    /// (Beta 1.01: .htm/.html in the browser, .txt in Notepad,
    /// folders navigate — a file row used to just stay selected).
    fn handle_fm_double_click(&mut self, _x: i32, y: i32) -> bool {
        let Some(idx) = self.fm_row_at(y) else { return false };
        self.raise(WinId::FileManager);
        self.fm_open_row(idx)
    }

    /// Click inside the browser window: close circle, Go button,
    /// URL-bar focus, or drop focus when clicking elsewhere in it.
    fn handle_browser_click(&mut self, x: i32, y: i32) -> bool {
        self.sync_browser_viewport();
        let (bx, by, bw, _bh) = self.browser_rect();
        let go_x = bx + bw as i32 - 70;
        let go_y = by + 40;
        let url_x = bx + 80;
        let url_y = by + 40;
        let close_x = bx + 12;
        let close_y = by + 16;
        let dist_sq = (x - close_x) * (x - close_x) + (y - close_y) * (y - close_y);
        if dist_sq < 36 {
            crate::hanglog::event("app-close", "app=browser");
            self.close_window(WinId::Browser);
            return true; // Redraw needed
        }
        // App page: title-bar back / Address buttons (the
        // address bar itself is hidden; slice 2).
        if self.browser_toolbar_h() == 32 {
            if x >= bx + bw as i32 - 172 && x < bx + bw as i32 - 142
                && y >= by + 4 && y < by + 28
            {
                if let Some(prev) = self.browser_back.pop() {
                    let from = crate::browser::current_url();
                    if !from.is_empty() {
                        self.browser_forward.push(from);
                    }
                    self.browser_navigate_history(&prev);
                }
                return true;
            }
            if x >= bx + bw as i32 - 132 && x < bx + bw as i32 - 10
                && y >= by + 4 && y < by + 28
            {
                self.browser_chrome_shown = true;
                self.browser_url_focused = true;
                self.select_all = !self.browser_url.is_empty();
                self.browser_url_caret = self.browser_url.len();
                self.sync_browser_viewport();
                println!("[desktop] Address bar shown on app page");
                return true;
            }
            // Page press below the title bar.
            if let Some((px, py)) = self.page_coords(x, y) {
                crate::browser::pointer_down(px, py, 0, 0);
                self.page_pressed = true;
                self.browser_url_focused = false;
                self.select_all = false;
                self.sync_browser_viewport();
                return true;
            }
            return false;
        }

        // Go button: navigate to the URL in the bar
        if x >= go_x && x < go_x + BROWSER_GO_W as i32 &&
           y >= go_y && y < go_y + BROWSER_GO_H as i32 {
            self.browser_navigate();
            return true;
        }

        // Back button `<` (drawn at bx+10, by+40, 30x28): return to
        // the previous page (TK2-17). Forward `>` (bx+45, same size)
        // re-enters a page we backed out of. Both move the entry
        // between the stacks and navigate without re-pushing.
        if x >= bx + 10 && x < bx + 40 && y >= by + 40 && y < by + 68 {
            if let Some(prev) = self.browser_back.pop() {
                let from = crate::browser::current_url();
                if !from.is_empty() {
                    self.browser_forward.push(from);
                }
                self.browser_navigate_history(&prev);
            }
            return true;
        }
        if x >= bx + 45 && x < bx + 75 && y >= by + 40 && y < by + 68 {
            if let Some(next) = self.browser_forward.pop() {
                let from = crate::browser::current_url();
                if !from.is_empty() {
                    self.browser_back.push(from);
                }
                self.browser_navigate_history(&next);
            }
            return true;
        }

        // Address bar: focus it for typing. Beta 1.01: the first
        // click selects the whole URL (typing replaces it —
        // before, typed text appended to file:///hello.html and
        // navigation failed, which read as "cannot type an
        // address"); a second click places the caret.
        if x >= url_x && x < url_x + (bw - 160) as i32 &&
           y >= url_y && y < url_y + BROWSER_URL_H as i32 {
            if !self.browser_url_focused {
                self.browser_url_focused = true;
                self.select_all = !self.browser_url.is_empty();
                self.browser_url_caret = self.browser_url.len();
                println!("[desktop] Address bar focused (URL selected, type to replace)");
                return true; // Redraw to show selection/cursor
            }
            // Place caret nearest the click (proportional font:
            // walk char prefixes; account for the 100-char tail).
            self.select_all = false;
            let total = self.browser_url.chars().count();
            let skip = total.saturating_sub(100);
            let shown: String = self.browser_url.chars().skip(skip).collect();
            let rel = x - (bx + 90);
            let mut best = shown.len();
            let mut prefix = String::new();
            // prop widths need the driver; approximate with the
            // free function the layout code uses.
            for (i, ch) in shown.char_indices() {
                if crate::drivers::vesa::prop_text_width(&prefix, 1) >= rel {
                    best = i;
                    break;
                }
                prefix.push(ch);
            }
            let caret_chars = skip + shown[..best].chars().count();
            self.browser_url_caret = self.browser_url
                .char_indices()
                .nth(caret_chars)
                .map(|(i, _)| i)
                .unwrap_or(self.browser_url.len());
            return true;
        }

        // Press inside the page area: pointerdown/mousedown +
        // focus/caret default action (slice C). The matching
        // release (handle_mouse_release) fires mouseup/click/
        // dblclick. Page coordinates are relative to the
        // content rect, 1:1 with the page viewport.
        if let Some((px, py)) = self.page_coords(x, y) {
            crate::browser::pointer_down(px, py, 0, 0);
            self.page_pressed = true;
            self.browser_url_focused = false;
            self.select_all = false;
            self.sync_browser_viewport();
            return true; // Redraw (focus/caret/page may have changed)
        }

        // Click elsewhere inside the browser window: drop URL focus
        if self.browser_url_focused {
            self.browser_url_focused = false;
            return true;
        }
        false
    }

    /// Handle mouse click (now launches apps on single click)
    pub fn handle_click(&mut self, x: i32, y: i32) -> bool {
        if self.logged_out {
            return false; // login screen owns input
        }
        // Sandbox permission prompt is modal (Jeff, 17 Dec 2026):
        // while one is pending, clicks go to its buttons only, so
        // a page cannot trick the user into clicking through it.
        if let Some(q) = crate::platform::permissions::pending_prompts().first() {
            // Screen geometry cached by draw() (the caller holds
            // the driver lock; re-locking here would deadlock).
            let (sw, sh) = (self.screen_w, self.screen_h);
            let modes = [
                crate::platform::permissions::GrantMode::Once,
                crate::platform::permissions::GrantMode::WhileUsing,
                crate::platform::permissions::GrantMode::Always,
                crate::platform::permissions::GrantMode::Deny,
            ];
            for (i, (bx, by, bw, bh)) in
                Self::permission_prompt_buttons(sw, sh).iter().enumerate()
            {
                if x >= *bx && x < bx + bw && y >= *by && y < by + bh {
                    if let Some(msg) =
                        crate::platform::permissions::resolve_prompt(q.id, modes[i])
                    {
                        println!("[desktop] Permission prompt: {}", msg);
                    }
                    self.prompt_drawn_id = None;
                    break;
                }
            }
            return true; // modal: swallow the click, redraw
        }
        // LenaOS power/session menu + confirm dialog are modal.
        if self.power_menu || self.power_confirm.is_some() {
            // Clicking the LenaOS label again closes the menu.
            if self.power_confirm.is_none() && x < 88 && y < 24 {
                self.power_menu = false;
                return true;
            }
            return self.power_menu_click(x, y);
        }
        // Taskbar listen switch (menu bar, above windows).
        {
            let (lx, ly, lw, lh) = Self::listen_switch_rect(self.screen_w.max(0) as u32);
            if x >= lx && x < lx + lw && y >= ly && y < ly + lh {
                return self.listen_switch_click();
            }
        }
        // Snipping press starts the selection anywhere (the
        // release, in handle_mouse_release, captures it).
        if self.snip_mode {
            self.snip_start = Some((x, y));
            self.snip_rect = Some((x, y, x, y));
            self.snip_saved.clear();
            return true;
        }
        // Launcher panel is modal-ish: tile launches, dock
        // Apps/Games toggles, anywhere else closes.
        if self.launcher.is_some() {
            let (px, py, pw, ph, cols) =
                self.launcher_rect(self.screen_w, self.screen_h);
            if x >= px && x < px + pw && y >= py && y < py + ph {
                let col = ((x - px - 12) / 112).max(0) as usize;
                let row = ((y - py - 52) / 112).max(0) as usize;
                if y >= py + 52 && col < cols {
                    let idx = row * cols + col;
                    if idx < self.launcher_items().len() {
                        return self.launch_item(idx);
                    }
                }
                return true;
            }
            // Fall through only for the dock icons, so Apps/
            // Games can toggle the panel shut; other clicks
            // just close it.
            let on_dock = self.dock_icons.iter().any(|icon|
                x >= icon.x && x < icon.x + icon.width as i32
                    && y >= icon.y && y < icon.y + icon.height as i32);
            if !on_dock {
                self.launcher = None;
                return true;
            }
        }
        // LenaOS label (menu bar, top left): power/session menu.
        if x < 88 && y < 24 {
            self.launcher = None;
            self.power_menu = true;
            println!("[desktop] LenaOS menu open");
            crate::platform::accessibility::announce("Menu", "LenaOS");
            return true;
        }
        // Taskbar buttons (menu bar): restore/raise, or
        // minimise when the window is already on top.
        for (win, tx, ty, tw, th) in self.taskbar_rects() {
            if x >= tx && x < tx + tw && y >= ty && y < ty + th {
                if self.minimised[win.idx()] || self.effective_top() != Some(win) {
                    self.raise(win);
                    println!("[desktop] Taskbar raised {}", self.win_title(win));
                } else {
                    self.minimise_window(win);
                }
                return true;
            }
        }
        // Clicking a visible part of a window raises it (TK-10),
        // then the click goes to that window alone: a covered
        // window never receives a click meant for the one on top.
        if let Some(win) = self.top_window_at(x, y) {
            // Window controls first (close/minimise/maximise).
            if let Some(control) = self.window_control_at(win, x, y) {
                match control {
                    0 => self.close_window(win),
                    1 => self.minimise_window(win),
                    _ => self.toggle_maximise(win),
                }
                return true;
            }
            self.raise(win);
            // TK-11: pressing the title bar (anywhere but the
            // controls) grabs the window for dragging; maximised
            // windows do not drag.
            if self.on_title_bar(win, x, y)
                && !self.maximised[win.idx()]
                && !(win == WinId::Browser && crate::browser::is_fullscreen())
            {
                let (wx, wy) = self.win_pos(win);
                self.drag = Some((win, x - wx, y - wy));
                self.drag_start = (x, y);
                // TK2-14: discard any release latched before this grab
                // (e.g. from an earlier plain click — the latch is only
                // consumed by update_drag during a grab, so it would
                // otherwise be mistaken for this drag's own release).
                let _ = crate::drivers::input::take_button_release();
                println!("[desktop] Dragging {:?} from ({},{})", win, x, y);
            }
            return match win {
                WinId::Browser => self.handle_browser_click(x, y),
                WinId::FileManager => self.handle_fm_click(x, y),
                WinId::App => self.handle_app_click(x, y),
            };
        }

        // Check dock icons first (launch on single click).
        // Clone the action first: opening an app window needs
        // &mut self, which cannot coexist with the &self borrow
        // from iterating dock_icons.
        for icon in &self.dock_icons {
            if x >= icon.x && x < icon.x + icon.width as i32 &&
               y >= icon.y && y < icon.y + icon.height as i32 {
                println!("[desktop] Clicked dock icon: {}", icon.label);
                let action = icon.action.clone();
                match action {
                    IconAction::Launcher(games) => {
                        let kind = if games {
                            LauncherKind::Games
                        } else {
                            LauncherKind::Apps
                        };
                        if self.launcher == Some(kind) {
                            self.launcher = None;
                            println!("[desktop] Launcher closed");
                        } else {
                            self.launcher = Some(kind);
                            self.launcher_sel = 0;
                            println!("[desktop] Launcher open: {} ({} items)",
                                if games { "Games" } else { "Apps" },
                                self.launcher_items().len());
                            crate::platform::accessibility::announce(
                                "Launcher",
                                if games { "Games" } else { "Apps" });
                        }
                        return true;
                    }
                    IconAction::Snip => {
                        self.start_snip();
                        return true;
                    }
                    IconAction::LaunchApp(app_name) => {
                        // Running app: dock click raises it, or
                        // minimises it when already on top
                        // (design review P0) instead of
                        // recreating the window and losing state.
                        let running = match app_name.as_str() {
                            "browser" => self.browser_open
                                && !self.browser_app_page(),
                            "appstore" => self.browser_open
                                && self.browser_url
                                    == crate::platform::appstore::store_url(),
                            "calendar" => self.browser_open
                                && self.browser_url
                                    == "file:///APPS/calendar.html",
                            "settings" => self.browser_open
                                && self.browser_url
                                    == "file:///APPS/settings.html",
                            "filemanager" => self.filemanager_open,
                            other => match (
                                crate::desktop::apps::AppKind::from_name(other),
                                &self.app_window,
                            ) {
                                (Some(kind), Some(app)) => app.kind == kind,
                                _ => false,
                            },
                        };
                        if running {
                            let win = match app_name.as_str() {
                                "browser" | "appstore" | "calendar" | "settings" => WinId::Browser,
                                "filemanager" => WinId::FileManager,
                                _ => WinId::App,
                            };
                            if self.minimised[win.idx()]
                                || self.effective_top() != Some(win)
                            {
                                self.raise(win);
                                println!("[desktop] Dock raised {}", app_name);
                            } else {
                                self.minimise_window(win);
                            }
                            return true;
                        }
                        if app_name == "browser" {
                            println!("[desktop] Opening browser window");
                            crate::hanglog::event("app-open", "app=browser");
                            crate::platform::accessibility::announce("Window", "Browser");
                            self.browser_open = true;
                            self.browser_chrome_shown = true;
                            self.sync_browser_viewport();
                            self.raise(WinId::Browser);
                            if self.browser_url.is_empty()
                                || self.browser_app_page()
                            {
                                self.browser_url =
                                    String::from("file:///hello.html");
                                self.browser_navigate();
                            }
                            // Address bar ready to type into.
                            self.browser_url_focused = true;
                            self.select_all = !self.browser_url.is_empty();
                            self.browser_url_caret = self.browser_url.len();
                            return true;
                        } else if app_name == "calendar" {
                            println!("[desktop] Opening calendar");
                            crate::hanglog::event("app-open", "app=calendar");
                            crate::platform::accessibility::announce("Window", "Calendar");
                            self.browser_open = true;
                            self.browser_chrome_shown = false;
                            self.raise(WinId::Browser);
                            self.browser_url =
                                String::from("file:///APPS/calendar.html");
                            self.browser_navigate();
                            return true;
                        } else if app_name == "settings" {
                            // 1.1 slice B: dock Settings opens
                            // the signed Settings system webapp;
                            // native Settings (Jobs/Bluetooth/
                            // wallpaper/face) is in Apps as
                            // "Jobs & more" and serial launch.
                            println!("[desktop] Opening Settings system webapp");
                            crate::hanglog::event("app-open", "app=settings-webapp");
                            crate::platform::accessibility::announce("Window", "Settings");
                            self.browser_open = true;
                            self.browser_chrome_shown = false;
                            self.sync_browser_viewport();
                            self.raise(WinId::Browser);
                            self.browser_url =
                                String::from("file:///APPS/settings.html");
                            self.browser_navigate();
                            return true;
                        } else if app_name == "appstore" {
                            println!("[desktop] Opening app store");
                            crate::hanglog::event("app-open", "app=appstore");
                            crate::platform::accessibility::announce("Window", "App Store");
                            self.browser_open = true;
                            self.sync_browser_viewport();
                            self.raise(WinId::Browser);
                            self.browser_url = crate::platform::appstore::store_url();
                            self.browser_navigate();
                            return true;
                        } else if self.open_app_window(&app_name) {
                            return true;
                        } else if app_name == "filemanager" {
                            self.open_file_manager_at("/");
                            return true;
                        }
                    }
                    IconAction::OpenFolder(path) => {
                        self.open_file_manager_at(&path);
                        return true;
                    }
                    IconAction::None => {}
                }
                return true;
            }
        }

        // Check desktop icons (select on single click)
        for (idx, icon) in self.desktop_icons.iter().enumerate() {
            if x >= icon.x && x < icon.x + icon.width as i32 &&
               y >= icon.y && y < icon.y + icon.height as i32 {
                println!("[desktop] Selected icon: {}", icon.label);
                self.selected_icon = Some(idx);
                return true; // Redraw needed
            }
        }
        
        // Clicked elsewhere - clear selection
        if self.selected_icon.is_some() {
            self.selected_icon = None;
            return true;
        }
        false // No redraw needed
    }
    
    /// Navigate the browser engine to the URL in the URL bar.
    fn browser_navigate(&mut self) {
        if self.browser_url.is_empty() {
            return;
        }
        // New page decides its own chrome (app pages hide the
        // address bar again).
        self.browser_chrome_shown = false;
        let url = self.browser_url.clone();
        // The page we navigate away from (TK2-17). Read before
        // navigating; only recorded on success, and never for a
        // reload of the same URL.
        let from = crate::browser::current_url();
        self.browser_url_focused = false;
        self.select_all = false;
        self.browser_url_caret = self.browser_url.len();
        match crate::browser::navigate(&url) {
            Ok(()) => {
                println!("[desktop] Browser navigated to {}", url);
                if !from.is_empty() && from != url {
                    self.browser_back.push(from);
                    self.browser_forward.clear();
                }
            }
            Err(e) => println!("[desktop] Browser navigate failed: {:?}", e),
        }
    }

    /// Navigate to a URL from the back/forward history (TK2-17): the
    /// caller already moved the entry between the stacks, so this
    /// must not push anything. Also sets the URL bar to the URL.
    fn browser_navigate_history(&mut self, url: &str) {
        self.browser_chrome_shown = false;
        self.browser_url = String::from(url);
        self.browser_url_focused = false;
        self.select_all = false;
        self.browser_url_caret = self.browser_url.len();
        match crate::browser::navigate(url) {
            Ok(()) => println!("[desktop] Browser navigated to {}", url),
            Err(e) => println!("[desktop] Browser navigate failed: {:?}", e),
        }
    }


    /// Keyboard input for the open app window (Stage 11). Notepad
    /// and Terminal take typed text; the User Manager's add-user
    /// flow takes a username then a password. Returns true if the
    /// key was consumed.
    fn handle_app_key(&mut self, ascii: u8) -> bool {
        use crate::desktop::apps::AppKind;
        // Beta 1.01: typing / Backspace replaces a Ctrl-A selection.
        if self.select_all && matches!(ascii, 8 | 127 | 32..=126) {
            self.clear_focused_text();
            self.select_all = false;
        }
        let app = match &mut self.app_window {
            Some(a) => a,
            None => return false,
        };
        // Ctrl shortcuts (control codes from input driver)
        match (app.kind, ascii) {
            (AppKind::Notepad, 19) => { app.save_note(); return true; }
            (AppKind::Notepad, 6) => { app.note_prompt=3; app.note_prompt_text.clear();
                app.note_status=String::from("Find: type text, Enter"); return true; }
            (AppKind::Paint, 26) => { app.paint_undo(); return true; }
            (AppKind::Paint, 25) => { app.paint_redo(); return true; }
            (AppKind::Paint, 19) => { app.save_paint(); return true; }
            _ => {}
        }
        if app.kind == AppKind::Notepad && app.note_prompt > 0 {
            match ascii {
                b'\n' | b'\r' => app.note_prompt_enter(),
                27 => { app.note_prompt=0; app.note_prompt_text.clear();
                        app.note_status=String::from("Cancelled"); }
                8 | 127 => { app.note_prompt_text.pop(); }
                32..=126 => { if app.note_prompt_text.len()<128 { app.note_prompt_text.push(ascii as char); } }
                _ => return false,
            }
            return true;
        }
        if app.kind == AppKind::Settings && app.set_edit_stage > 0 {
            match ascii {
                b'\n' | b'\r' => app.settings_edit_enter(),
                27 => {
                    app.set_edit_stage = 0;
                    app.set_status = String::from("Edit cancelled");
                }
                8 | 127 => {
                    match app.set_edit_stage {
                        1 => { app.set_name.pop(); }
                        2 => { app.set_spec.pop(); }
                        _ => { app.set_prompt.pop(); }
                    }
                }
                32..=126 => {
                    let (field, cap) = match app.set_edit_stage {
                        1 => (&mut app.set_name, 40usize),
                        2 => (&mut app.set_spec, 60usize),
                        _ => (&mut app.set_prompt, 500usize),
                    };
                    if field.len() < cap {
                        field.push(ascii as char);
                    }
                }
                _ => return false,
            }
            return true;
        }
        if app.kind == AppKind::Paint && app.paint_text_pos.is_some() {
            match ascii {
                b'\n' | b'\r' => app.paint_stamp_text(),
                27 => { app.paint_text_pos=None; app.paint_text.clear();
                        app.paint_status=String::from("Text cancelled"); }
                8 | 127 => { app.paint_text.pop(); }
                32..=126 => { if app.paint_text.len()<64 { app.paint_text.push(ascii as char); } }
                _ => return false,
            }
            return true;
        }
        match app.kind {
            AppKind::Notepad => match ascii {
                b'\n' | b'\r' => {
                    if app.note_text.len() < 16000 {
                        app.note_text.push('\n');
                    }
                    true
                }
                8 | 127 => {
                    app.note_text.pop();
                    true
                }
                32..=126 => {
                    if app.note_text.len() < 16000 {
                        app.note_text.push(ascii as char);
                    }
                    true
                }
                _ => false,
            },
            AppKind::Terminal => match ascii {
                b'\n' | b'\r' => {
                    let cmd = app.term_input.clone();
                    app.term_input.clear();
                    app.run_terminal_command(&cmd);
                    true
                }
                8 | 127 => {
                    app.term_input.pop();
                    true
                }
                32..=126 => {
                    if app.term_input.len() < 100 {
                        app.term_input.push(ascii as char);
                    }
                    true
                }
                _ => false,
            },
            AppKind::UserManager if app.add_stage > 0 => match ascii {
                b'\n' | b'\r' => {
                    if app.add_stage == 1 {
                        app.add_stage = 2;
                        app.user_status = String::from("Type a password (4+ chars), Enter to create");
                    } else {
                        app.finish_add_user();
                    }
                    true
                }
                8 | 127 => {
                    if app.add_stage == 1 {
                        app.add_username.pop();
                    } else {
                        app.add_password.pop();
                    }
                    true
                }
                32..=126 => {
                    let field = if app.add_stage == 1 {
                        &mut app.add_username
                    } else {
                        &mut app.add_password
                    };
                    if field.len() < 32 {
                        field.push(ascii as char);
                    }
                    true
                }
                _ => false,
            },
            _ => false,
        }
    }

    /// Stage 77: one typed character, Unicode included.
    /// ASCII/control/navigation chars take the existing
    /// handle_key path; non-ASCII text (£/€/accented from
    /// the IME) inserts into the focused text field.
    pub fn handle_char(&mut self, ch: char) -> bool {
        if (ch as u32) < 0x80 {
            return self.handle_key(ch as u8);
        }
        // Beta 1.01: into the focused field of the top window
        // (any app prompt field / address bar), replacing a
        // Ctrl-A selection.
        if matches!(self.effective_top(), Some(WinId::App))
            || (self.effective_top() == Some(WinId::Browser)
                && self.browser_url_focused)
        {
            let mut buf = [0u8; 4];
            return self.paste_focused(ch.encode_utf8(&mut buf));
        }
        // Slice C: non-ASCII text into the page (focused
        // input/textarea/contentEditable, keydown/input events).
        if self.page_is_key_target() {
            let key = alloc::format!("{}", ch);
            let down = crate::browser::dispatch_key_event(&key, "Unidentified", Some(ch), 0, true, false);
            let up = crate::browser::dispatch_key_event(&key, "Unidentified", Some(ch), 0, false, false);
            return down || up;
        }
        false
    }

    /// Is the page (not URL bar / app / File Manager) the
    /// keyboard target?
    fn page_is_key_target(&self) -> bool {
        // Beta 1.01: the browser must be the top *open* window;
        // an app/FM window behind it must not steal page keys,
        // and one in front must.
        self.browser_open
            && !self.browser_url_focused
            && self.effective_top() == Some(WinId::Browser)
    }

    /// Slice C: rich key event. Page-targeted keys dispatch to
    /// the browser engine (keydown/keypress/keyup, editing, Tab
    /// traversal, scrolling); everything else takes the existing
    /// chrome/app/URL-bar/dock path on press.
    pub fn handle_key_event(&mut self, ev_in: &KeyEvent) -> bool {
        // Beta 1.01 accessibility keys + motor access, before
        // everything else (but after nothing: a modal prompt
        // still wins below for ordinary keys; F-keys are the
        // user's own controls and stay live).
        use crate::platform::accessibility as a11y;
        let mut owned = *ev_in;
        let ev = &mut owned;
        if ev.down {
            crate::platform::power_note_activity();
            match ev.keycode {
                0x40 => { // F6 read window
                    self.read_current_window();
                    return true;
                }
                0x41 => { // F7 magnifier cycle
                    a11y::cycle_magnifier();
                    a11y::announce("Magnifier", &a11y::magnifier_label());
                    return true;
                }
                0x42 if a11y::switch_access() => { // F8 switch select
                    return self.switch_select();
                }
                0x43 => { // F9 push-to-talk (explicit capture)
                    crate::ai::wake::capture_and_act("F9 push-to-talk");
                    return true;
                }
                0x44 => { // F10 cycle listen mode
                    a11y::cycle_listen_mode();
                    return true;
                }
                0x58 => { // F12 snipping tool (slice 2)
                    if self.snip_mode {
                        self.cancel_snip();
                    } else {
                        self.start_snip();
                    }
                    return true;
                }
                _ => {}
            }
            if a11y::switch_access() && ev.ascii == b' '
                && self.app_window.is_none() && !self.browser_url_focused
            {
                return self.switch_select();
            }
            if a11y::sticky_keys() {
                if let Some(bit) = a11y::modifier_bit(ev.keycode) {
                    a11y::sticky_modifier_tap(bit);
                    return true;
                }
                let eff = a11y::sticky_apply(ev.modifiers);
                if eff != ev.modifiers {
                    ev.modifiers = eff;
                    // The driver encodes Ctrl+letter as a control
                    // code and Shift in the ascii; a latched
                    // modifier must produce the same encoding.
                    if eff & crate::drivers::input::MOD_CTRL != 0
                        && ev.ascii.is_ascii_alphabetic()
                    {
                        ev.ascii = ev.ascii.to_ascii_lowercase() - b'a' + 1;
                        ev.ch = ev.ascii as char;
                    } else if eff & crate::drivers::input::MOD_SHIFT != 0
                        && ev.ascii.is_ascii_lowercase()
                    {
                        ev.ascii = ev.ascii.to_ascii_uppercase();
                        ev.ch = ev.ascii as char;
                    }
                }
            }
            if a11y::slow_keys_ms() > 0 && !self.slow_bypass
                && a11y::modifier_bit(ev.keycode).is_none()
            {
                self.slow_pending = Some((*ev, crate::drivers::timer::elapsed_ms()));
                return true; // released early = dropped; held = poll dispatches
            }
        } else if a11y::slow_keys_ms() > 0 {
            if let Some((pending, _)) = self.slow_pending {
                if pending.keycode == ev.keycode {
                    self.slow_pending = None;
                    println!("[a11y] slow keys: key released before {} ms, dropped", a11y::slow_keys_ms());
                    return true;
                }
            }
        }
        let ev = &owned;
        // Alt-Tab cycles open windows (minimised included,
        // restored on raise); Esc cancels snipping / closes
        // the launcher before the page sees it.
        if ev.down && ev.ascii == 9
            && ev.modifiers & crate::drivers::input::MOD_ALT != 0
        {
            let open: Vec<WinId> = self.z_order.iter().copied()
                .filter(|w| self.win_open(*w)).collect();
            if !open.is_empty() {
                let cur = self.effective_top()
                    .and_then(|t| open.iter().position(|w| *w == t));
                let next = match cur {
                    Some(i) => open[(i + open.len() - 1) % open.len()],
                    None => *open.last().unwrap(),
                };
                self.raise(next);
                println!("[desktop] Alt-Tab to {}", self.win_title(next));
                crate::platform::accessibility::announce(
                    "Window", &self.win_title(next));
            }
            return true;
        }
        if ev.down && ev.ascii == 27
            && (self.snip_mode || self.launcher.is_some()
                || self.power_menu || self.power_confirm.is_some())
        {
            if self.power_confirm.is_some() {
                self.power_confirm = None;
                println!("[desktop] Power action cancelled");
            } else if self.power_menu {
                self.power_menu = false;
                println!("[desktop] LenaOS menu closed");
            } else if self.snip_mode {
                self.cancel_snip();
            } else {
                self.launcher = None;
                println!("[desktop] Launcher closed");
            }
            return true;
        }
        // Modal permission prompt swallows rich key events too
        // (Escape denies, via handle_key).
        if !crate::platform::permissions::pending_prompts().is_empty() {
            if ev.down {
                self.handle_key(ev.ascii);
            }
            return true;
        }
        // Tab from the URL bar moves into the page focus order;
        // Ctrl+L from the page focuses the URL bar.
        if ev.down && ev.ascii == 9 && self.browser_open && self.browser_url_focused
            && self.effective_top() == Some(WinId::Browser)
        {
            self.browser_url_focused = false;
            self.select_all = false;
            let shift = ev.modifiers & crate::drivers::input::MOD_SHIFT != 0;
            crate::browser::focus_next(shift);
            return true;
        }
        if ev.down && ev.ascii == 12 && self.page_is_key_target() {
            self.browser_url_focused = true;
            self.select_all = !self.browser_url.is_empty();
            self.browser_url_caret = self.browser_url.len();
            return true;
        }
        if !self.page_is_key_target() {
            if !ev.down {
                return false;
            }
            // Extended keys (arrows etc.) carry ascii 0x81..;
            // their `ch` is that byte as a char (>= 0x80), which
            // used to route them into the Unicode text path and
            // drop them — File Manager / Terminal arrows never
            // arrived (Jeff: "arrow keys don't move up/down").
            if ev.ascii >= 0x81 {
                return self.handle_key(ev.ascii);
            }
            if (ev.ch as u32) >= 0x80 {
                return self.handle_char(ev.ch);
            }
            // Extended keys arrive as ascii 0x81.. (KEY_UP etc.)
            // or ascii 0 with a keycode (Delete/Insert/F-keys/
            // modifiers): route those the old path understands,
            // ignore the rest.
            if ev.ascii != 0 {
                return self.handle_key(ev.ascii);
            }
            return false;
        }
        self.sync_browser_viewport();
        // Screen reader on: Tab walks reading stops (Stage 76)
        // instead of page focus traversal.
        if ev.down && ev.ascii == 9 && crate::platform::screen_reader() {
            return self.handle_key(9);
        }
        let (key, code, text, mods, repeat) = self.map_key_event(ev);
        if key.is_empty() {
            return false;
        }
        let consumed = crate::browser::dispatch_key_event(&key, &code, text, mods, ev.down, repeat);
        // Ctrl+C with no page selection/handler: keep the old
        // behaviour of copying the page URL.
        if ev.down && !consumed && mods & crate::browser::MOD_CTRL != 0 && key == "c" {
            crate::platform::clipboard_set(&crate::browser::current_url());
            return true;
        }
        let geom = self.sync_browser_viewport();
        // Link/form navigation from Enter may change the URL.
        let url = crate::browser::current_url();
        if !url.is_empty() && url != self.browser_url {
            self.browser_url = url;
        }
        consumed || geom
    }

    /// Map a driver key event to DOM key/code/text/modifiers,
    /// pairing releases with their press by keycode.
    fn map_key_event(&mut self, ev: &KeyEvent) -> (String, String, Option<char>, u8, bool) {
        use crate::drivers::input as input;
        let mut mods = 0u8;
        if ev.modifiers & input::MOD_SHIFT != 0 {
            mods |= crate::browser::MOD_SHIFT;
        }
        if ev.modifiers & input::MOD_CTRL != 0 {
            mods |= crate::browser::MOD_CTRL;
        }
        if ev.modifiers & input::MOD_ALT != 0 || ev.modifiers & input::MOD_ALTGR != 0 {
            mods |= crate::browser::MOD_ALT;
        }
        if !ev.down {
            if let Some(pos) = self.pressed_keys.iter().position(|(k, _, _)| *k == ev.keycode) {
                let (_, key, code) = self.pressed_keys.remove(pos);
                let text = if key.chars().count() == 1 { key.chars().next() } else { None };
                return (key, code, text, mods, false);
            }
            // Unpaired release (press went to chrome): map by
            // keycode for modifier/navigation keys only.
            let (key, code) = match ev.keycode {
                0x2A | 0x36 => ("Shift", "ShiftLeft"),
                0x1D => ("Control", "ControlLeft"),
                0x38 => ("Alt", "AltLeft"),
                0x3A => ("CapsLock", "CapsLock"),
                _ => return (String::new(), String::new(), None, mods, false),
            };
            return (String::from(key), String::from(code), None, mods, false);
        }
        let repeat = self.pressed_keys.iter().any(|(k, _, _)| *k == ev.keycode) && ev.keycode != 0;
        let (key, code, text): (String, String, Option<char>) = match ev.ascii {
            input::KEY_UP => (String::from("ArrowUp"), String::from("ArrowUp"), None),
            input::KEY_DOWN => (String::from("ArrowDown"), String::from("ArrowDown"), None),
            input::KEY_LEFT => (String::from("ArrowLeft"), String::from("ArrowLeft"), None),
            input::KEY_RIGHT => (String::from("ArrowRight"), String::from("ArrowRight"), None),
            input::KEY_PGUP => (String::from("PageUp"), String::from("PageUp"), None),
            input::KEY_PGDN => (String::from("PageDown"), String::from("PageDown"), None),
            input::KEY_HOME => (String::from("Home"), String::from("Home"), None),
            input::KEY_END => (String::from("End"), String::from("End"), None),
            input::KEY_DELETE => (String::from("Delete"), String::from("Delete"), None),
            input::KEY_INSERT => (String::from("Insert"), String::from("Insert"), None),
            8 | 127 => (String::from("Backspace"), String::from("Backspace"), None),
            9 => (String::from("Tab"), String::from("Tab"), Some('\t')),
            10 | 13 => (String::from("Enter"), String::from("Enter"), Some('\n')),
            27 => (String::from("Escape"), String::from("Escape"), None),
            1..=26 => {
                // Ctrl+letter arrives as a control code.
                mods |= crate::browser::MOD_CTRL;
                let c = (b'a' + ev.ascii - 1) as char;
                let key = if mods & crate::browser::MOD_SHIFT != 0 {
                    alloc::format!("{}", c.to_ascii_uppercase())
                } else {
                    alloc::format!("{}", c)
                };
                (key, alloc::format!("Key{}", c.to_ascii_uppercase()), Some(c))
            }
            32..=126 => {
                let c = ev.ascii as char;
                let (key, code) = crate::browser::key_name_for_char(c);
                (key, code, Some(c))
            }
            _ => {
                if (ev.ch as u32) >= 0x80 {
                    (alloc::format!("{}", ev.ch), String::from("Unidentified"), Some(ev.ch))
                } else {
                    match ev.keycode {
                        0x2A => (String::from("Shift"), String::from("ShiftLeft"), None),
                        0x36 => (String::from("Shift"), String::from("ShiftRight"), None),
                        0x1D => (String::from("Control"), String::from("ControlLeft"), None),
                        0x38 => (String::from("Alt"), String::from("AltLeft"), None),
                        0x3A => (String::from("CapsLock"), String::from("CapsLock"), None),
                        0x45 => (String::from("NumLock"), String::from("NumLock"), None),
                        0x52 => (String::from("Insert"), String::from("Insert"), None),
                        0x53 => (String::from("Delete"), String::from("Delete"), None),
                        0x5B | 0x5C => {
                            mods |= crate::browser::MOD_META;
                            (String::from("Meta"), String::from("MetaLeft"), None)
                        }
                        0x3B..=0x44 => {
                            let n = ev.keycode - 0x3B + 1;
                            (alloc::format!("F{}", n), alloc::format!("F{}", n), None)
                        }
                        0x57 => (String::from("F11"), String::from("F11"), None),
                        0x58 => (String::from("F12"), String::from("F12"), None),
                        _ => return (String::new(), String::new(), None, mods, false),
                    }
                }
            }
        };
        if ev.keycode != 0 && !repeat {
            self.pressed_keys.push((ev.keycode, key.clone(), code.clone()));
        }
        (key, code, text, mods, repeat)
    }


    /// Beta 1.01: text of the focused field in the top window,
    /// for Ctrl-C. Password fields return None — the clipboard
    /// must not become a password leak.
    fn focused_text(&self) -> Option<String> {
        use crate::desktop::apps::AppKind;
        match self.effective_top() {
            Some(WinId::Browser) if self.browser_url_focused => {
                Some(self.browser_url.clone())
            }
            Some(WinId::Browser) => Some(crate::browser::current_url()),
            Some(WinId::FileManager) => self
                .fm_selected
                .and_then(|idx| self.fm_row_path(idx)),
            Some(WinId::App) => {
                let app = self.app_window.as_ref()?;
                match app.kind {
                    AppKind::Notepad if app.note_prompt > 0 => {
                        Some(app.note_prompt_text.clone())
                    }
                    AppKind::Notepad => Some(app.note_text.clone()),
                    AppKind::Terminal => Some(app.term_input.clone()),
                    AppKind::Settings if app.set_edit_stage > 0 => Some(
                        match app.set_edit_stage {
                            1 => app.set_name.clone(),
                            2 => app.set_spec.clone(),
                            _ => app.set_prompt.clone(),
                        },
                    ),
                    AppKind::UserManager if app.add_stage == 1 => {
                        Some(app.add_username.clone())
                    }
                    AppKind::Paint if app.paint_text_pos.is_some() => {
                        Some(app.paint_text.clone())
                    }
                    _ => None,
                }
            }
            None => None,
        }
    }

    /// Beta 1.01: the mutable focused app field + cap + multiline,
    /// for paste / cut / select-all-replace.
    fn app_field_mut(
        app: &mut crate::desktop::apps::AppWindow,
    ) -> Option<(&mut String, usize, bool)> {
        use crate::desktop::apps::AppKind;
        match app.kind {
            AppKind::Notepad if app.note_prompt > 0 => {
                Some((&mut app.note_prompt_text, 128, false))
            }
            AppKind::Notepad => Some((&mut app.note_text, 16000, true)),
            AppKind::Terminal => Some((&mut app.term_input, 100, false)),
            AppKind::Settings if app.set_edit_stage == 1 => {
                Some((&mut app.set_name, 40, false))
            }
            AppKind::Settings if app.set_edit_stage == 2 => {
                Some((&mut app.set_spec, 60, false))
            }
            AppKind::Settings if app.set_edit_stage > 0 => {
                Some((&mut app.set_prompt, 500, false))
            }
            AppKind::UserManager if app.add_stage == 1 => {
                Some((&mut app.add_username, 32, false))
            }
            AppKind::UserManager if app.add_stage > 0 => {
                Some((&mut app.add_password, 32, false))
            }
            AppKind::Paint if app.paint_text_pos.is_some() => {
                Some((&mut app.paint_text, 64, false))
            }
            _ => None,
        }
    }

    /// Beta 1.01: clear the focused text field (cut, or the
    /// replace half of select-all + typing/paste).
    fn clear_focused_text(&mut self) -> bool {
        match self.effective_top() {
            Some(WinId::Browser) if self.browser_url_focused => {
                self.browser_url.clear();
                self.browser_url_caret = 0;
                true
            }
            Some(WinId::App) => match &mut self.app_window {
                Some(app) => match Self::app_field_mut(app) {
                    Some((field, _, _)) => {
                        field.clear();
                        true
                    }
                    None => false,
                },
                None => false,
            },
            _ => false,
        }
    }

    /// Beta 1.01: paste into the focused field, replacing a
    /// Ctrl-A selection. Single-line fields strip newlines.
    fn paste_focused(&mut self, text: &str) -> bool {
        if self.select_all {
            self.clear_focused_text();
            self.select_all = false;
        }
        match self.effective_top() {
            Some(WinId::Browser) if self.browser_url_focused => {
                for ch in text.chars() {
                    if self.browser_url.len() >= 512 {
                        break;
                    }
                    if (ch as u32) >= 0x20 && ch as u32 != 0x7F {
                        self.browser_url.insert(self.browser_url_caret, ch);
                        self.browser_url_caret += ch.len_utf8();
                    }
                }
                true
            }
            Some(WinId::App) => match &mut self.app_window {
                Some(app) => match Self::app_field_mut(app) {
                    Some((field, cap, multiline)) => {
                        for ch in text.chars() {
                            if field.len() >= cap {
                                break;
                            }
                            if (multiline && ch == '\n')
                                || ((ch as u32) >= 0x20 && ch as u32 != 0x7F)
                            {
                                field.push(ch);
                            }
                        }
                        true
                    }
                    None => false,
                },
                None => false,
            },
            _ => false,
        }
    }

    /// Beta 1.01: does the open app have a Tab-traversable text
    /// field / form right now?
    fn app_tab_field(&self) -> bool {
        use crate::desktop::apps::AppKind;
        match &self.app_window {
            Some(app) => match app.kind {
                AppKind::Settings => app.set_edit_stage > 0,
                AppKind::UserManager => app.add_stage > 0,
                AppKind::Notepad => true,
                AppKind::Paint => app.paint_text_pos.is_some(),
                _ => false,
            },
            None => false,
        }
    }

    /// Route a typed key to the browser URL bar when it has focus.
    /// Returns true if the key was consumed (redraw needed).
    pub fn handle_key(&mut self, ascii: u8) -> bool {
        // Modal permission prompt: Escape denies (remembered),
        // every other key is swallowed so it cannot reach the
        // page underneath. Approving is a deliberate click (or
        // Settings/serial), never a stray Enter.
        if let Some(q) = crate::platform::permissions::pending_prompts().first() {
            if ascii == 27 {
                if let Some(msg) = crate::platform::permissions::resolve_prompt(
                    q.id,
                    crate::platform::permissions::GrantMode::Deny,
                ) {
                    println!("[desktop] Permission prompt: {}", msg);
                }
                self.prompt_drawn_id = None;
            }
            return true;
        }
        if ascii == 27 && (self.power_menu || self.power_confirm.is_some()) {
            self.power_menu = false;
            self.power_confirm = None;
            println!("[desktop] LenaOS menu closed");
            return true;
        }
        // Launcher keyboard: arrows move, Enter opens, Esc
        // closes (slice 2). Before clipboard/dock Tab.
        if self.launcher.is_some() {
            use crate::drivers::input as input;
            let n = self.launcher_items().len();
            match ascii {
                27 => {
                    self.launcher = None;
                    println!("[desktop] Launcher closed");
                    return true;
                }
                input::KEY_RIGHT => {
                    self.launcher_sel = (self.launcher_sel + 1) % n;
                    return true;
                }
                input::KEY_LEFT => {
                    self.launcher_sel = (self.launcher_sel + n - 1) % n;
                    return true;
                }
                input::KEY_DOWN => {
                    self.launcher_sel = (self.launcher_sel + 5) % n;
                    return true;
                }
                input::KEY_UP => {
                    self.launcher_sel = (self.launcher_sel + n - 5) % n;
                    return true;
                }
                9 => {
                    self.launcher_sel = (self.launcher_sel + 1) % n;
                    return true;
                }
                b'\n' | b'\r' => {
                    return self.launch_item(self.launcher_sel);
                }
                _ => return true, // panel is modal for keys
            }
        }
        if self.snip_mode && ascii == 27 {
            self.cancel_snip();
            return true;
        }
        // Stage 75 clipboard (Ctrl+C/X/V/A arrive as control
        // codes 3/24/22/1 from the input driver) + keyboard-only
        // navigation (Tab cycles dock focus, Enter activates).
        match ascii {
            3 | 24 => {
                // Ctrl-C copy / Ctrl-X cut the focused field
                // (Beta 1.01: top-window aware, all app prompt
                // fields included, passwords never copied).
                let text = self.focused_text();
                match text {
                    Some(text) if !text.is_empty() => {
                        crate::platform::clipboard_set(&text);
                        println!("[desktop] Copied {} bytes to clipboard", text.len());
                    }
                    _ => {
                        if ascii == 3 {
                            return false;
                        }
                    }
                }
                if ascii == 24 {
                    self.clear_focused_text();
                    self.select_all = false;
                }
                return true;
            }
            22 => {
                // Ctrl-V paste into the focused field.
                let text = crate::platform::clipboard_get();
                if text.is_empty() {
                    return false;
                }
                return self.paste_focused(&text);
            }
            1 => {
                // Ctrl-A: select all in the focused field
                // (Beta 1.01: a real selection — highlighted,
                // replaced by typing/paste — not copy-all).
                // In Files it selects the first row's path field
                // equivalent: no text field, so just report.
                let has = self.focused_text().map(|t| !t.is_empty()).unwrap_or(false);
                self.select_all = has
                    && matches!(self.effective_top(), Some(WinId::Browser) | Some(WinId::App))
                    && !(self.effective_top() == Some(WinId::Browser)
                        && !self.browser_url_focused);
                if self.browser_url_focused {
                    self.browser_url_caret = self.browser_url.len();
                }
                return self.select_all;
            }
            9 if self.browser_open && self.browser_url_focused
                && self.effective_top() == Some(WinId::Browser) =>
            {
                // Tab out of the address bar into the page.
                self.browser_url_focused = false;
                self.select_all = false;
                crate::browser::focus_next(false);
                return true;
            }
            9 if self.browser_open && !self.browser_url_focused
                && self.effective_top() == Some(WinId::Browser) =>
            {
                // Tab in the browser: cycle screen-reader stops on
                // the page (Stage 76), speaking each when the
                // reader is on. (Rich key events take the page
                // focus-traversal path in handle_key_event.)
                match crate::browser::a11y_focus_next() {
                    Some(desc) => {
                        crate::platform::speak(&desc);
                        return true;
                    }
                    None => return false,
                }
            }
            9 if self.effective_top() == Some(WinId::App)
                && matches!(self.app_window.as_ref().map(|a| a.kind),
                    Some(crate::desktop::apps::AppKind::Terminal)) =>
            {
                if let Some(app) = &mut self.app_window { app.term_complete(); }
                return true;
            }
            9 if self.effective_top() == Some(WinId::App) && self.app_tab_field() => {
                // Beta 1.01 (Jeff): Tab moves between fields in
                // app forms, like Enter but without submitting
                // the last field.
                use crate::desktop::apps::AppKind;
                self.select_all = false;
                if let Some(app) = &mut self.app_window {
                    match app.kind {
                        AppKind::Settings => {
                            app.set_edit_stage = match app.set_edit_stage {
                                1 => 2,
                                2 => 3,
                                _ => 1,
                            };
                            app.set_status = String::from(match app.set_edit_stage {
                                1 => "Name field (Tab: next, Enter on prompt: save)",
                                2 => "Schedule field (Tab: next)",
                                _ => "Prompt field (Tab: back to name, Enter: save)",
                            });
                        }
                        AppKind::UserManager => {
                            app.add_stage = if app.add_stage == 1 { 2 } else { 1 };
                            app.user_status = String::from(if app.add_stage == 1 {
                                "New username (Tab: password)"
                            } else {
                                "New password, 4+ chars (Tab: username, Enter: create)"
                            });
                        }
                        AppKind::Notepad if app.note_prompt == 4 => {
                            app.note_replace_from = app.note_prompt_text.clone();
                            app.note_prompt_text.clear();
                            app.note_prompt = 5;
                            app.note_status =
                                String::from("Replace with: type, Enter");
                        }
                        AppKind::Notepad if app.note_prompt > 0 => {
                            app.note_prompt_enter();
                        }
                        AppKind::Notepad => {
                            if app.note_text.len() < 16000 {
                                app.note_text.push('\t');
                            }
                        }
                        AppKind::Paint => {
                            app.paint_stamp_text();
                        }
                        _ => {}
                    }
                }
                return true;
            }
            9 if self.effective_top() == Some(WinId::FileManager) => {
                // Tab in Files: next row (wraps).
                let count = self.fm_display_count();
                if count == 0 {
                    return false;
                }
                let next = match self.fm_selected {
                    Some(i) if i + 1 < count => i + 1,
                    _ => 0,
                };
                self.fm_select(next);
                return true;
            }
            9 => {
                // Tab: cycle dock focus (keyboard-only navigation).
                let n = self.dock_icons.len();
                if n == 0 {
                    return false;
                }
                self.dock_focus = Some(match self.dock_focus {
                    Some(i) => (i + 1) % n,
                    None => 0,
                });
                println!(
                    "[a11y] dock focus {} ({})",
                    self.dock_focus.unwrap(),
                    self.dock_icons[self.dock_focus.unwrap()].label
                );
                let label = self.dock_icons[self.dock_focus.unwrap()].label.clone();
                crate::platform::speak(&label);
                return true;
            }
            b'\n' | b'\r' if self.browser_open
                && !self.browser_url_focused
                && self.effective_top() == Some(WinId::Browser) =>
            {
                // Enter activates the screen-reader focused
                // link/button on the page (Stage 76).
                crate::browser::a11y_activate();
                return true;
            }
            b'\n' | b'\r' if self.dock_focus.is_some()
                && self.effective_top().is_none()
                && !self.browser_url_focused =>
            {
                // Enter activates the Tab-focused dock icon, via
                // the same click path a mouse press takes.
                let idx = self.dock_focus.unwrap();
                let (cx, cy) = {
                    let icon = &self.dock_icons[idx];
                    (icon.x + icon.width as i32 / 2, icon.y + icon.height as i32 / 2)
                };
                println!("[a11y] activating dock icon {}", self.dock_icons[idx].label);
                return self.handle_click(cx, cy);
            }
            _ => {}
        }
        use crate::drivers::input as input;
        // Beta 1.01: the address bar, when the browser is the top
        // window and the bar is focused, gets keys before any app
        // window behind it (that precedence bug made typing
        // vanish into a covered Notepad/Terminal).
        if self.effective_top() == Some(WinId::Browser) && self.browser_url_focused {
            match ascii {
                b'\n' | b'\r' => {
                    self.browser_navigate();
                    return true;
                }
                8 | 127 => {
                    if self.select_all {
                        self.clear_focused_text();
                        self.select_all = false;
                    } else if self.browser_url_caret > 0 {
                        let prev = self.browser_url[..self.browser_url_caret]
                            .char_indices().last().map(|(i, _)| i).unwrap_or(0);
                        self.browser_url.remove(prev);
                        self.browser_url_caret = prev;
                    }
                    return true;
                }
                input::KEY_DELETE => {
                    if self.select_all {
                        self.clear_focused_text();
                        self.select_all = false;
                    } else if self.browser_url_caret < self.browser_url.len() {
                        self.browser_url.remove(self.browser_url_caret);
                    }
                    return true;
                }
                input::KEY_LEFT => {
                    self.select_all = false;
                    if self.browser_url_caret > 0 {
                        self.browser_url_caret = self.browser_url[..self.browser_url_caret]
                            .char_indices().last().map(|(i, _)| i).unwrap_or(0);
                    }
                    return true;
                }
                input::KEY_RIGHT => {
                    self.select_all = false;
                    if self.browser_url_caret < self.browser_url.len() {
                        let ch_len = self.browser_url[self.browser_url_caret..]
                            .chars().next().map(|c| c.len_utf8()).unwrap_or(0);
                        self.browser_url_caret += ch_len;
                    }
                    return true;
                }
                input::KEY_HOME => {
                    self.select_all = false;
                    self.browser_url_caret = 0;
                    return true;
                }
                input::KEY_END => {
                    self.select_all = false;
                    self.browser_url_caret = self.browser_url.len();
                    return true;
                }
                32..=126 => {
                    if self.select_all {
                        self.clear_focused_text();
                        self.select_all = false;
                    }
                    // TK2-28: 512-char cap with a once-per-edit warning.
                    if self.browser_url.len() < 512 {
                        self.browser_url.insert(self.browser_url_caret, ascii as char);
                        self.browser_url_caret += 1;
                        self.browser_url_warned = false;
                    } else if !self.browser_url_warned {
                        self.browser_url_warned = true;
                        println!("[desktop] URL too long: kept the first 512 characters");
                    }
                    return true;
                }
                _ => return false,
            }
        }
        // An app window gets keys when it is the top window.
        if self.effective_top() == Some(WinId::App) && self.handle_app_key(ascii) {
            return true;
        }
        // TK2-42: Terminal scroll-back / history keys.
        if self.effective_top() == Some(WinId::App) {
            if let Some(app) = &mut self.app_window {
                if app.kind == crate::desktop::apps::AppKind::Terminal {
                    let max_lines = crate::desktop::apps::AppWindow::term_max_lines() as isize;
                    let max_scroll = app.term_max_scroll() as isize;
                    if ascii == input::KEY_UP { app.term_history_move(-1); return true; }
                    if ascii == input::KEY_DOWN { app.term_history_move(1); return true; }
                    let delta: Option<isize> = match ascii {
                        input::KEY_PGDN => Some(-max_lines),
                        input::KEY_PGUP => Some(max_lines),
                        input::KEY_HOME => Some(max_scroll - app.term_scroll as isize),
                        input::KEY_END => Some(-(app.term_scroll as isize)),
                        _ => None,
                    };
                    if let Some(delta) = delta {
                        app.term_scroll_by(delta);
                        return true;
                    }
                }
            }
        }
        // Beta 1.01: File Manager keyboard — arrows move the
        // selection (they only scrolled before, so on a short
        // listing they visibly did nothing), Enter/Right opens,
        // Left goes up, typing jumps to a name (type-ahead).
        if self.effective_top() == Some(WinId::FileManager) {
            let count = self.fm_display_count();
            let cur = self.fm_selected.unwrap_or(0);
            match ascii {
                input::KEY_DOWN => {
                    if count > 0 { self.fm_select((cur + 1).min(count - 1)); }
                    return true;
                }
                input::KEY_UP => {
                    if count > 0 { self.fm_select(cur.saturating_sub(1)); }
                    return true;
                }
                input::KEY_PGDN => {
                    if count > 0 {
                        self.fm_select((cur + self.fm_visible_rows()).min(count - 1));
                    }
                    return true;
                }
                input::KEY_PGUP => {
                    if count > 0 {
                        self.fm_select(cur.saturating_sub(self.fm_visible_rows()));
                    }
                    return true;
                }
                input::KEY_HOME => {
                    if count > 0 { self.fm_select(0); }
                    return true;
                }
                input::KEY_END => {
                    if count > 0 { self.fm_select(count - 1); }
                    return true;
                }
                b'\n' | b'\r' | input::KEY_RIGHT => {
                    if count > 0 {
                        // Right only enters folders; Enter opens anything.
                        if ascii == input::KEY_RIGHT && !self.fm_row_is_dir(cur) {
                            return true;
                        }
                        return self.fm_open_row(cur);
                    }
                    return true;
                }
                input::KEY_LEFT => {
                    if self.fm_path != "/" {
                        let parent = match self.fm_path.rfind('/') {
                            Some(0) | None => String::from("/"),
                            Some(i) => self.fm_path[..i].to_string(),
                        };
                        self.fm_navigate(&parent);
                    }
                    return true;
                }
                32..=126 => {
                    // Type-ahead: next row starting with this
                    // letter, wrapping (repeated presses cycle).
                    if count > 0 {
                        let want = (ascii as char).to_ascii_lowercase();
                        for step in 1..=count {
                            let idx = (cur + step) % count;
                            if let Some(name) = self.fm_row_name(idx) {
                                if name.chars().next()
                                    .map(|c| c.to_ascii_lowercase() == want)
                                    .unwrap_or(false)
                                {
                                    self.fm_select(idx);
                                    break;
                                }
                            }
                        }
                    }
                    return true;
                }
                _ => {}
            }
        }
        // TK2-06: arrow / page keys scroll the browser page when
        // it is the top window and the address bar is not focused.
        if self.effective_top() == Some(WinId::Browser) && !self.browser_url_focused {
            const VISIBLE_H: u32 = BROWSER_HEIGHT - 80;
            let dy: Option<i32> = match ascii {
                input::KEY_DOWN => Some(60),
                input::KEY_UP => Some(-60),
                input::KEY_PGDN => Some(VISIBLE_H as i32 - 60),
                input::KEY_PGUP => Some(-(VISIBLE_H as i32 - 60)),
                _ => None,
            };
            if let Some(dy) = dy {
                return crate::browser::scroll_by(dy, VISIBLE_H);
            }
        }
        false
    }

    /// Switch access: activate the scanned item (dock icon or
    /// the listen switch, which scans last).
    fn switch_select(&mut self) -> bool {
        if self.scanner.index >= self.dock_icons.len() {
            return self.listen_switch_click();
        }
        let idx = self.scanner.index;
        let (cx, cy, label) = {
            let icon = &self.dock_icons[idx];
            (icon.x + icon.width as i32 / 2, icon.y + icon.height as i32 / 2, icon.label.clone())
        };
        crate::platform::accessibility::announce("Switch", &label);
        self.handle_click(cx, cy)
    }

    /// Per-tick accessibility poll: dwell click, switch scan
    /// advance, slow-keys dispatch. Returns redraw-needed.
    fn poll_accessibility(&mut self) -> bool {
        use crate::platform::accessibility as a11y;
        let now = crate::drivers::timer::elapsed_ms();
        let mut redraw = false;
        if let Some((x, y)) = self.dwell.poll(self.mouse_x, self.mouse_y, now, a11y::dwell_ms()) {
            println!("[a11y] dwell click at ({}, {})", x, y);
            a11y::announce("Dwell", "Click");
            self.handle_click(x, y);
            redraw = true;
        }
        if a11y::switch_access()
            && self.scanner.poll(now, a11y::switch_scan_ms(), self.dock_icons.len() + 1)
        {
            let label = if self.scanner.index >= self.dock_icons.len() {
                a11y::listen_indicator()
            } else {
                self.dock_icons[self.scanner.index].label.clone()
            };
            println!("[a11y] switch scan {} ({})", self.scanner.index, label);
            crate::platform::speak(&label);
            redraw = true;
        }
        if let Some((pending, since)) = self.slow_pending {
            if now.saturating_sub(since) >= a11y::slow_keys_ms() as u64 {
                self.slow_pending = None;
                self.slow_bypass = true;
                redraw = self.handle_key_event(&pending) || redraw;
                self.slow_bypass = false;
            }
        }
        redraw
    }

    /// Slice C: pointer move. Dispatches hover/mousemove to the
    /// page when the browser is topmost at the point (or a page
    /// press is in progress, for drags). Returns redraw-needed:
    /// only when the page actually repainted, so plain cursor
    /// motion stays cursor-only (save-under restore + cursor
    /// draw in update_mouse). Beta 1.01 slice 5b: a handler
    /// merely running used to count, so any page with a
    /// mousemove listener (most apps) got a full desktop draw
    /// per mouse packet — 30 frames for 30 packets in QEMU,
    /// vs 2 for a static page. The mutation gate is the same
    /// one the timer path uses: dispatch re-renders (setting
    /// page_dirty) only when a handler mutated the DOM, and
    /// selection drags render directly, so dropping `handled`
    /// loses no repaint — draw() only blits the cached page
    /// framebuffer, which a non-mutating handler cannot have
    /// changed (:hover included: it already waited for the
    /// next render).
    pub fn handle_mouse_move(&mut self, x: i32, y: i32, buttons: u8) -> bool {
        if self.snip_mode || self.launcher.is_some() {
            return false; // selection / panel, not the page
        }
        if !crate::platform::permissions::pending_prompts().is_empty() {
            return false; // modal permission prompt is up
        }
        if !self.browser_open {
            return false;
        }
        if self.browser_url_focused && !self.page_pressed {
            // URL bar is the input target; page hover waits.
            // A page drag in progress continues regardless.
            return false;
        }
        let coords = self.page_coords(x, y).or_else(|| {
            if self.page_pressed {
                let (cx, cy, _, _) = self.browser_content_rect();
                Some(((x - cx) as f32, (y - cy) as f32))
            } else {
                None
            }
        });
        let Some((px, py)) = coords else { return false };
        // DOM button bits: left=1, right=2, middle=4 (same as PS/2).
        let _r = crate::browser::pointer_move(px, py, buttons, 0);
        crate::browser::take_page_dirty() || self.sync_browser_viewport()
    }

    /// Slice C: pointer release. Left release after a page press
    /// fires mouseup/click/dblclick; right release fires
    /// mouseup/contextmenu; middle fires auxclick.
    pub fn handle_mouse_release(&mut self, x: i32, y: i32, button: u8) -> bool {
        if !self.browser_open {
            return false;
        }
        let was_pressed = self.page_pressed;
        if button == 0 {
            self.page_pressed = false;
        }
        let coords = self.page_coords(x, y).or_else(|| {
            if was_pressed {
                let (cx, cy, _, _) = self.browser_content_rect();
                Some(((x - cx) as f32, (y - cy) as f32))
            } else {
                None
            }
        });
        let Some((px, py)) = coords else { return false };
        if button == 0 && !was_pressed {
            return false; // press was on chrome/dock, not the page
        }
        crate::browser::pointer_up(px, py, button, 0);
        self.sync_browser_viewport();
        // Link navigation may have changed the URL.
        let url = crate::browser::current_url();
        if !url.is_empty() && url != self.browser_url {
            self.browser_url = url;
        }
        true
    }

    /// Slice C: right/middle press in the page
    /// (pointerdown/mousedown; contextmenu fires on release).
    pub fn handle_mouse_button_press(&mut self, x: i32, y: i32, button: u8) -> bool {
        let Some((px, py)) = self.page_coords(x, y) else { return false };
        self.raise(WinId::Browser);
        crate::browser::pointer_down(px, py, button, 0);
        self.browser_url_focused = false;
        true
    }

    /// Slice C: wheel over the page. delta_y positive = scroll
    /// down, in px. (No PS/2 wheel source yet — the input driver
    /// is 3-byte; this is ready for IntelliMouse/USB scroll and
    /// is exercised by the serial `browser wheel` hook.)
    pub fn handle_wheel(&mut self, x: i32, y: i32, delta_y: i32) -> bool {
        let Some((px, py)) = self.page_coords(x, y) else { return false };
        crate::browser::wheel_at(px, py, 0.0, delta_y as f32, 0);
        true
    }

    pub fn handle_double_click(&mut self, x: i32, y: i32) -> bool {
        // Double-click a title bar: maximise / restore.
        if let Some(win) = self.top_window_at(x, y) {
            if self.on_title_bar(win, x, y)
                && self.window_control_at(win, x, y).is_none()
            {
                self.toggle_maximise(win);
                return true;
            }
        }
        // Slice C: a double-click press in the page is a normal
        // press; the browser derives detail=2 and fires dblclick
        // after the second click on release.
        if self.page_coords(x, y).is_some() {
            return self.handle_click(x, y);
        }
        // TK2-30: a double-click on a File Manager row navigates
        // into a directory.
        if let Some(WinId::FileManager) = self.top_window_at(x, y) {
            if self.handle_fm_double_click(x, y) {
                return true;
            }
        }
        // Issue #2: a double-click on a desktop folder icon
        // (Documents/Downloads) opens the File Manager at that
        // folder — the same select-then-open pattern as File
        // Manager rows, since a single click on a desktop icon
        // only selects it. Only when no window covers the icon:
        // a covered icon must not steal a click meant for the
        // window on top (handle_click's stacking rule).
        if self.top_window_at(x, y).is_none() {
            for (idx, icon) in self.desktop_icons.iter().enumerate() {
                if x >= icon.x && x < icon.x + icon.width as i32 &&
                   y >= icon.y && y < icon.y + icon.height as i32 {
                    if let IconAction::OpenFolder(path) = icon.action.clone() {
                        println!("[desktop] Opening folder icon: {} ({})", icon.label, path);
                        self.selected_icon = Some(idx);
                        self.open_file_manager_at(&path);
                        return true; // Redraw needed
                    }
                    break;
                }
            }
        }
        // Everywhere else a double-click is still just a single click.
        self.handle_click(x, y)
    }

}


/// Wrap `text` to lines of at most `width` pixels in the
/// proportional font (#86; hard wrap, newlines kept as line breaks).
/// A line breaks before the glyph that would overflow it.
fn wrap_lines(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut out: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        if raw.is_empty() {
            out.push(String::new());
            continue;
        }
        let mut cur = String::new();
        let mut cur_w = 0usize;
        for ch in raw.chars() {
            let adv = crate::drivers::vesa::prop_advance(ch) as usize;
            if !cur.is_empty() && cur_w + adv > width {
                out.push(core::mem::take(&mut cur));
                cur_w = 0;
            }
            cur.push(ch);
            cur_w += adv;
        }
        out.push(cur);
    }
    out
}


/// Slice 12: icon hit-test feeding desktop_dispatch ids.
/// Desktop icons are the left column grid (24,48+100n, 64x80);
/// id = index+1 matches FolderTable seed order. Dock icons
/// (bottom strip, 64px pitch from x=16) get ids 101+index.
/// None = click missed every icon (dispatch Deny).
pub fn icon_hit_id(x: i32, y: i32) -> Option<u32> {
    if (24..88).contains(&x) && y >= 48 {
        let idx = (y - 48) / 100;
        if idx < 8 && (y - 48) % 100 < 80 {
            return Some(idx as u32 + 1);
        }
    }
    if y > 752 && x >= 16 {
        let idx = (x - 16) / 64;
        if idx < 16 { return Some(101 + idx as u32); }
    }
    None
}

// Global desktop UI instance
lazy_static! {
    static ref DESKTOP_UI: Mutex<DesktopUI> = Mutex::new(DesktopUI::new());
}

/// True when desktop input/display is owned by the login
/// screen: logged out, or 1.1 screenlock engaged (session
/// and windows preserved behind the unlock prompt). Every
/// global input wrapper and timer redraw gates on this, so
/// nothing paints over or clicks through the prompt.
fn input_blocked() -> bool {
    DESKTOP_UI.lock().logged_out || crate::platform::screenlock_is_locked()
}

/// TK-15: repaint just the menu bar (one 24 px strip) so the clock
/// can tick without a full desktop redraw — a full draw() takes
/// seconds (TK-02) and would flash the screen every minute. Lock
/// order is driver first, then desktop, as in show()/update_mouse().
/// Note: this can erase the mouse cursor if it happens to sit in
/// the menu bar; the cursor is redrawn on the next mouse move.
pub fn refresh_menu_bar_clock() {
    if input_blocked() {
        return; // login screen owns the display
    }
    crate::mm::sample_history();
    let mut driver = vesa::driver().lock();
    if !driver.is_initialized() {
        return;
    }
    let screen_w = driver.info().width;
    let desktop = DESKTOP_UI.lock();
    desktop.draw_menu_bar(&mut driver, screen_w);
}

/// Show the desktop
pub fn show() {
    if crate::platform::screenlock_is_locked() {
        // Never paint the desktop over the unlock prompt.
        println!("[desktop_ui] show refused while screenlocked");
        return;
    }
    println!("[desktop_ui] Showing graphical desktop");
    let mut driver = vesa::driver().lock();

    if !driver.is_initialized() {
        println!("[desktop_ui] VESA driver not initialized!");
        return;
    }

    {
        let mut desktop = DESKTOP_UI.lock();
        // draw() now refreshes the cursor save-under buffer and
        // draws the cursor itself (issue #79): a separate save here
        // would read the visible framebuffer AFTER present, i.e.
        // with the cursor arrow already in it, and store the cursor
        // as its own "under" pixels.
        desktop.draw(&mut driver);

        println!("[desktop_ui] Desktop drawn, ready for interaction");
    }
}

/// Update mouse position and redraw only the cursor
pub fn update_mouse(x: i32, y: i32) {
    if input_blocked() {
        return; // login screen owns the display (no cursor)
    }
    // Use atomics instead of static mut for thread safety
    static UPDATE_COUNT: AtomicU32 = AtomicU32::new(0);
    static LAST_PRINT: AtomicU64 = AtomicU64::new(0);
    static TRACE_COUNT: AtomicU32 = AtomicU32::new(0);
    
    // Trace first few calls to verify flow
    let trace = TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
    let should_trace = trace < 20;
    
    if should_trace {
        crate::println!("[mouse-trace] update_mouse({},{}) start", x, y);
    }
    
    // CRITICAL: Lock ordering must match show() - driver first, then desktop!
    // This prevents deadlock with the event loop
    if should_trace {
        crate::println!("[mouse-trace] acquiring driver lock...");
    }
    let mut driver = vesa::driver().lock();
    if should_trace {
        crate::println!("[mouse-trace] driver lock acquired");
    }
    
    if !driver.is_initialized() {
        if should_trace {
            crate::println!("[mouse-trace] driver not initialized, returning");
        }
        return;
    }
    
    if should_trace {
        crate::println!("[mouse-trace] acquiring desktop lock...");
    }
    let mut desktop = DESKTOP_UI.lock();
    if should_trace {
        crate::println!("[mouse-trace] desktop lock acquired");
    }
    
    // Only update if mouse actually moved significantly (reduce updates)
    let dx = (x - desktop.mouse_x).abs();
    let dy = (y - desktop.mouse_y).abs();
    if dx < 1 && dy < 1 {
        if should_trace {
            crate::println!("[mouse-trace] movement too small, returning");
        }
        return; // Ignore tiny movements (reduced from 2 to 1)
    }

    // Bounds check to prevent drawing outside screen
    let info = driver.info();
    if x < 0 || y < 0 || x >= info.width as i32 || y >= info.height as i32 {
        if should_trace {
            crate::println!("[mouse-trace] out of bounds, returning");
        }
        return; // Mouse coordinates out of bounds, skip update
    }

    // NOTE (Stage 11): Paint drag was removed because QEMU's HMP
    // mouse_move packets were thought to carry buttons=0. The TK-11
    // probe showed the guest DOES see buttons=001 while moving
    // (with the settle + 1px-wiggle press pattern), so window
    // dragging is implemented in update_drag() instead.
    let count = UPDATE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    let current = crate::arch::interrupts::get_timer_ticks();
    let last = LAST_PRINT.load(Ordering::Relaxed);
    
    if current > last + 500 {
        if count > 0 {
            crate::println!("[desktop] Mouse updates: {}, pos: ({},{})", 
                count, x, y);
        }
        UPDATE_COUNT.store(0, Ordering::Relaxed);
        LAST_PRINT.store(current, Ordering::Relaxed);
    }

    if should_trace {
        crate::println!("[mouse-trace] restoring under cursor...");
    }
    // Restore old position (erase cursor)
    desktop.restore_under_cursor(&mut driver);
    
    if should_trace {
        crate::println!("[mouse-trace] updating position...");
    }
    // Update mouse position
    desktop.update_mouse(x, y);
    
    if should_trace {
        crate::println!("[mouse-trace] saving under cursor...");
    }
    // Save new position and draw cursor
    desktop.save_under_cursor(&mut driver);
    
    if should_trace {
        crate::println!("[mouse-trace] drawing cursor...");
    }
    desktop.draw_mouse_cursor(&mut driver);

    // Snip drag: selection border directly on the framebuffer.
    if desktop.snip_start.is_some() {
        desktop.update_snip_border(&mut driver, x, y);
    }

    // Slice C: page hover/mousemove/drag. Only redraws when
    // the page repainted (mutating handler, games, drags);
    // plain motion — handler or not — stays cursor-only above.
    let buttons = crate::drivers::input::mouse_buttons();
    if desktop.handle_mouse_move(x, y, buttons) {
        desktop.draw(&mut driver);
    }
    // A prompt queued asynchronously (JS fetch/timer) appears on
    // the next mouse move rather than waiting for a repaint.
    let pending = crate::platform::permissions::pending_prompts();
    if pending.first().map(|q| q.id) != desktop.prompt_drawn_id {
        desktop.draw(&mut driver);
    }
    // Dock hover tooltip: redraw once when the hovered icon
    // changes (enter/leave/switch), not per mouse packet.
    let hover = desktop.dock_icons.iter().position(|icon| {
        x >= icon.x && x < icon.x + icon.width as i32
            && y >= icon.y && y < icon.y + icon.height as i32 + 16
    });
    if hover != desktop.dock_hover {
        desktop.dock_hover = hover;
        desktop.draw(&mut driver);
        desktop.save_under_cursor(&mut driver);
        desktop.draw_mouse_cursor(&mut driver);
    }

    if should_trace {
        crate::println!("[mouse-trace] update_mouse done");
    }
}

/// Move the grabbed window with the mouse (TK-11). Called from the
/// desktop event loop every tick with the current button state and
/// mouse position. While the left button is held the window follows
/// the pointer (clamped so at least 100 px stay on screen and the
/// title bar stays below the menu bar); on release the grab ends.
/// No-op when nothing is being dragged.
pub fn update_drag(buttons: u8, x: i32, y: i32) {
    if input_blocked() {
        return;
    }
    // CRITICAL: Lock ordering must match show() - driver first, then desktop!
    let mut driver = vesa::driver().lock();
    if !driver.is_initialized() {
        return;
    }
    let mut desktop = DESKTOP_UI.lock();

    // TK2-09: Paint drag draws. While the left button is held and the
    // pointer is inside the Paint canvas, append a stroke segment from
    // the last point to the current point. The press itself already
    // drew a dot and set last_paint (handle_app_click), so the drag
    // chains segments from the press point. This runs whether or not
    // a window drag is in progress: a title-bar grab puts the pointer
    // outside the canvas, so the two never fire together. last_paint
    // is deliberately NOT cleared on release, so click-to-draw
    // polylines keep working.
    if buttons & 0x01 != 0 {
        use crate::desktop::apps::AppKind;
        let mut drew = false;
        let (ox, oy, aw, ah) = desktop.win_rect(WinId::App);
        if !desktop.minimised[WinId::App.idx()] {
        if let Some(app) = desktop.app_window.as_mut() {
            if app.kind == AppKind::Paint {
                if x >= ox + 8 && x < ox + aw - 8 && y >= oy + 98 && y < oy + ah - 8 {
                    let px = (x-(ox+8))*app.paint_w as i32/(aw-16);
                    let py = (y-(oy+98))*app.paint_h as i32/(ah-106);
                    let before = (app.last_paint, app.shape_current);
                    app.paint_drag(px, py);
                    drew = before != (app.last_paint, app.shape_current);
                }
            }
        }
        if drew { desktop.draw(&mut driver); }
        }
    }
    let Some((win, dx, dy)) = desktop.drag else {
        return;
    };
    let (w, _h) = desktop.win_size(win);
    let (sw, sh) = (desktop.screen_w.max(640), desktop.screen_h.max(480));
    // Keep the window reachable on the real screen size.
    let at = |px: i32, py: i32| -> (i32, i32) {
        (
            (px - dx).clamp(-(w - 100), sw - 100),
            (py - dy).clamp(24, sh - 40),
        )
    };
    if buttons & 0x01 != 0 {
        // Button held: follow the pointer.
        let (nx, ny) = at(x, y);
        if desktop.set_win_pos(win, nx, ny) {
            desktop.draw(&mut driver);
        }
        return;
    }
    // TK2-14: button released (or reading 0). The old code ended the
    // grab on the first buttons==0 level sample — but a click's redraw
    // blocks the loop for ~0.7 s, so a drag's moves and release can
    // both arrive inside one blocked draw, and the grab was cancelled
    // before the window ever moved. End the grab on a LATCHED release
    // instead, landing the window where the pointer was released.
    // A buttons==0 sample with no latched release is spurious (the
    // button may still be held) and leaves the grab alone — except
    // for a plain click: if the pointer never moved from the grab
    // start, it was not a drag, so end the grab with no move.
    if let Some((rx, ry)) = crate::drivers::input::take_button_release() {
        let (nx, ny) = at(rx, ry);
        desktop.drag = None;
        if desktop.set_win_pos(win, nx, ny) {
            desktop.draw(&mut driver);
        }
    } else if (x, y) == desktop.drag_start {
        desktop.drag = None;
    }
    // Otherwise (moved, no latched release): keep the grab — the
    // release edge has not been seen yet, so the button may still be
    // held and the drag continues on the next buttons==1 tick.
}

/// Handle a typed key (from the desktop event loop's keyboard poll).
/// Routes it to the browser URL bar when focused; redraws if consumed.
pub fn handle_key(ascii: u8) {
    if input_blocked() {
        return; // keys route to login via handle_key_events
    }
    // CRITICAL: Lock ordering must match show() - driver first, then desktop!
    let mut driver = vesa::driver().lock();
    if !driver.is_initialized() {
        return;
    }

    let mut desktop = DESKTOP_UI.lock();
    if desktop.handle_key(ascii) {
        desktop.draw(&mut driver);
    }
}

/// Handle a batch of typed keys with a single redraw at the end.
///
/// A full desktop redraw is slow (unoptimized debug build, MMIO
/// framebuffer), so applying one key per redraw caps typing at ~2
/// chars/sec and lets the keyboard queue back up. Draining the queue
/// and drawing once per tick keeps typing responsive.
pub fn handle_keys(keys: &[char]) {
    if input_blocked() {
        return;
    }
    // CRITICAL: Lock ordering must match show() - driver first, then desktop!
    let mut driver = vesa::driver().lock();
    if !driver.is_initialized() {
        return;
    }

    let mut desktop = DESKTOP_UI.lock();
    let mut consumed = false;
    for &ch in keys {
        if desktop.handle_char(ch) {
            consumed = true;
        }
    }
    if consumed {
        desktop.draw(&mut driver);
    }
}

/// Open a native app window by name (Stage 11). State only — no
/// redraw here, so it is safe to call from the serial `launch`
/// command before the desktop is shown; `show()` / the event loop
/// draws it. Returns true if the name is a hosted app.
pub fn open_app(name: &str) -> bool {
    if crate::platform::screenlock_is_locked() {
        return false;
    }
    let mut desktop = DESKTOP_UI.lock();
    desktop.open_app_window(name)
}

/// Handle mouse click (single)
pub fn handle_click(x: i32, y: i32) {
    // Slice-D pen test: this wrapper (and double-click)
    // missed the input_blocked gate every other wrapper
    // has — clicks while screenlocked/logged-out reached
    // the desktop behind the unlock prompt, redrew it over
    // the prompt, and could approve sandbox permission
    // prompts. The login screen owns input while blocked.
    if input_blocked() {
        return;
    }
    // CRITICAL: Lock ordering must match show() - driver first, then desktop!
    let mut driver = vesa::driver().lock();
    if !driver.is_initialized() {
        return;
    }
    
    let mut desktop = DESKTOP_UI.lock();
    let (screen_w, screen_h) = {
        let info = driver.info();
        (info.width as i32, info.height as i32)
    };
    // Sandbox permission prompt is modal above every overlay.
    if !crate::platform::permissions::pending_prompts().is_empty() {
        desktop.handle_click(x, y);
        desktop.draw(&mut driver);
        return;
    }
    // Bundle2 overlays sit above windows: OSK first, then toasts.
    if let Some(chars) = crate::bundle2::touch::osk_click(screen_w, screen_h, x, y) {
        for ch in chars {
            desktop.handle_char(ch);
        }
        desktop.draw(&mut driver);
        return;
    }
    let toast_count = crate::bundle2::notify::toasts().len();
    if crate::bundle2::notify::toast_rects(screen_w, toast_count)
        .iter()
        .any(|&(tx, ty, tw, th)| x >= tx && x < tx + tw && y >= ty && y < ty + th)
    {
        crate::bundle2::notify::dismiss_toasts();
        desktop.draw(&mut driver);
        return;
    }
    let needs_redraw = desktop.handle_click(x, y);

    if needs_redraw {
        desktop.draw(&mut driver);
    }
    drop(desktop);
    drop(driver);
    // LenaOS-menu logout: show the login screen now the driver
    // lock is dropped (login_screen::show locks it itself).
    if LOGOUT_PENDING.swap(false, Ordering::Relaxed) {
        crate::login_screen::show();
    }
}

/// Handle mouse double-click
pub fn handle_double_click(x: i32, y: i32) {
    if input_blocked() {
        return; // see handle_click: login screen owns input
    }
    let mut driver = vesa::driver().lock();
    if !driver.is_initialized() {
        return;
    }
    
    let mut desktop = DESKTOP_UI.lock();
    if !crate::platform::permissions::pending_prompts().is_empty() {
        desktop.handle_click(x, y);
        desktop.draw(&mut driver);
        return;
    }
    let needs_redraw = desktop.handle_double_click(x, y);

    if needs_redraw {
        desktop.draw(&mut driver);
    }
}

/// Is a desktop overlay (launcher panel / snipping) up that
/// should consume Escape instead of the main loop exiting
/// the desktop? (Beta 1.01 slice 2: Esc closes the launcher
/// and cancels snipping; it only exits the desktop when no
/// overlay is open, like fullscreen.)
pub fn overlay_active() -> bool {
    let desktop = DESKTOP_UI.lock();
    desktop.launcher.is_some() || desktop.snip_mode
        || desktop.power_menu || desktop.power_confirm.is_some()
        || desktop.logged_out
        // Screenlocked: Escape must not exit to the shell.
        || crate::platform::screenlock_is_locked()
}

/// Check if desktop is active
pub fn is_active() -> bool {
    true // Desktop is always active after login
}

/// Slice C: batch of rich key events (press/release/modifiers)
/// with a single redraw at the end, like handle_keys.
pub fn handle_key_events(events: &[KeyEvent]) {
    // Logged out via the LenaOS menu: keys go to the login
    // screen (the desktop event loop keeps running; Esc is
    // held by overlay_active). A successful login clears
    // logged_out and redraws the desktop.
    if input_blocked() {
        for ev in events {
            if ev.down && ev.ascii != 0 {
                if crate::login_screen::handle_key(ev.ascii)
                    == crate::login_screen::LoginAction::LoginSuccess
                {
                    DESKTOP_UI.lock().logged_out = false;
                    println!("[desktop] Logged in, back to desktop");
                    show();
                }
            }
        }
        return;
    }
    // 1.1 screenlock manual lock: Ctrl+Alt+L. Checked
    // before desktop dispatch so no app sees the chord.
    for ev in events {
        let mods = ev.modifiers;
        if ev.down
            && mods & crate::drivers::input::MOD_CTRL != 0
            && mods & crate::drivers::input::MOD_ALT != 0
            && matches!(ev.ascii, b'l' | b'L' | 12)
        {
            if let Some(user) = crate::platform::screenlock_lock_now() {
                crate::login_screen::show_unlock(&user);
            }
            return;
        }
    }
    let mut driver = vesa::driver().lock();
    if !driver.is_initialized() {
        return;
    }
    let mut desktop = DESKTOP_UI.lock();
    let mut consumed = false;
    for ev in events {
        if desktop.handle_key_event(ev) {
            consumed = true;
        }
    }
    if consumed {
        desktop.draw(&mut driver);
    }
}

/// Slice C: pointer release (button: 0 left, 1 middle, 2 right).
pub fn handle_mouse_release(x: i32, y: i32, button: u8) {
    if input_blocked() {
        return;
    }
    let mut driver = vesa::driver().lock();
    if !driver.is_initialized() {
        return;
    }
    let mut desktop = DESKTOP_UI.lock();
    // Snip release captures (finish_snip draws clean, saves
    // the PNG, redraws with the toast).
    if button == 0 && desktop.snip_start.is_some() {
        desktop.finish_snip(&mut driver, x, y);
        return;
    }
    if desktop.handle_mouse_release(x, y, button) {
        desktop.draw(&mut driver);
    }
}

/// Slice C: right/middle pointer press in the page.
pub fn handle_mouse_button_press(x: i32, y: i32, button: u8) {
    if input_blocked() {
        return;
    }
    let mut driver = vesa::driver().lock();
    if !driver.is_initialized() {
        return;
    }
    let mut desktop = DESKTOP_UI.lock();
    if desktop.handle_mouse_button_press(x, y, button) {
        desktop.draw(&mut driver);
    }
}

/// Slice C: wheel over the page (delta_y px, positive = down).
pub fn handle_wheel(x: i32, y: i32, delta_y: i32) {
    if input_blocked() {
        return;
    }
    let mut driver = vesa::driver().lock();
    if !driver.is_initialized() {
        return;
    }
    let mut desktop = DESKTOP_UI.lock();
    if desktop.handle_wheel(x, y, delta_y) {
        desktop.draw(&mut driver);
    }
}

/// Slice C: repaint if the browser window is open (JS timer /
/// animation mutations re-render the page framebuffer in
/// poll_timers, but nothing repainted the desktop with it).
pub fn redraw_if_browser_open() {
    if input_blocked() {
        return;
    }
    let mut driver = vesa::driver().lock();
    if !driver.is_initialized() {
        return;
    }
    let mut desktop = DESKTOP_UI.lock();
    if desktop.browser_open && !desktop.minimised[WinId::Browser.idx()] {
        desktop.sync_browser_viewport();
        desktop.draw(&mut driver);
    }
}

/// Slice C: per-tick geometry sync — requestFullscreen from a
/// timer/handler maximises the window and resizes the viewport;
/// exiting restores it. Redraws only on change.
pub fn sync_browser_geometry() {
    if input_blocked() {
        return;
    }
    let mut driver = vesa::driver().lock();
    if !driver.is_initialized() {
        return;
    }
    let mut desktop = DESKTOP_UI.lock();
    if desktop.browser_open && desktop.sync_browser_viewport() {
        desktop.draw(&mut driver);
    }
}

/// Per-tick accessibility poll from the desktop event loop.
/// Cheap no-op unless dwell/switch/slow-keys/listen is active.
pub fn poll_accessibility() {
    if input_blocked() {
        return;
    }
    use crate::platform::accessibility as a11y;
    if a11y::dwell_ms() == 0 && !a11y::switch_access() && a11y::slow_keys_ms() == 0 {
        return;
    }
    let mut driver = vesa::driver().lock();
    if !driver.is_initialized() {
        return;
    }
    let mut desktop = DESKTOP_UI.lock();
    if desktop.poll_accessibility() {
        desktop.draw(&mut driver);
    }
}

/// Per-tick power-policy + announcement-queue poll from the
/// desktop event loop (1.1). Redraws only on a visible
/// power-state transition.
pub fn poll_power() {
    // 1.1 screenlock idle timeout, beside power policy.
    if let Some(user) = crate::platform::screenlock_poll() {
        crate::login_screen::show_unlock(&user);
        return;
    }
    // Polite announcements (notification content) are held
    // while locked/logged-out, not spoken to whoever is at
    // the machine; they drain after unlock.
    if !input_blocked() {
        crate::platform::accessibility::announce_poll();
    }
    if crate::platform::power_poll() {
        let mut driver = vesa::driver().lock();
        if driver.is_initialized() {
            let mut desktop = DESKTOP_UI.lock();
            if !desktop.logged_out
                && !crate::platform::screenlock_is_locked()
            {
                desktop.draw(&mut driver);
            }
        }
    }
}

/// "Read this window" for voice commands / serial.
pub fn read_current_window() {
    // While locked/logged-out the window contents are
    // exactly what the lock protects: do not read them
    // aloud to whoever is standing at the machine.
    if input_blocked() {
        println!("[desktop] read-window refused while locked/logged out");
        return;
    }
    let desktop = DESKTOP_UI.lock();
    desktop.read_current_window();
}

/// Open a named window for voice commands (browser/files/apps).
pub fn open_named(name: &str) -> bool {
    let mut desktop = DESKTOP_UI.lock();
    if desktop.logged_out || crate::platform::screenlock_is_locked() {
        return false;
    }
    match name {
        "browser" => {
            crate::hanglog::event("app-open", "app=browser");
            desktop.browser_open = true;
            desktop.raise(WinId::Browser);
            crate::platform::accessibility::announce("Window", "Browser");
            true
        }
        "files" | "filemanager" | "file manager" => {
            desktop.open_file_manager_at("/");
            true
        }
        other => desktop.open_app_window(other),
    }
}
