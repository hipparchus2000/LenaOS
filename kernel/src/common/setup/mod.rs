// LENAOS-LINK: 340d4d37-eb60-5566-a8a4-520d96b7e239 component=setup area=setup
//! First-boot setup (Stage 75 slice B).
//!
//! A freshly installed system carries `/SETUP.TXT` with
//! `state=pending` (written by the installer, or by
//! `create-image.py --setup-pending` for a first-boot test image).
//! On boot, before the login screen, the kernel runs a wizard
//! like a normal OS setup: language first (flag + native-name
//! grid, sets locale + keyboard layout), then location/timezone
//! (pre-filled from the language), hostname, admin username and
//! password. The answers are persisted back to `/SETUP.TXT` (`state=done`) and the
//! admin account is written to `/users.txt`. Since round 29
//! there are no built-in default accounts at all: the details
//! asked for here are the first credentials the machine ever
//! has, and `replace_all_with_admin` only works while this
//! wizard has armed setup (`users::begin_setup`) -- it is
//! refused outright once setup has completed.
//!
//! A pending wizard cannot be skipped: Ctrl-C/Ctrl-D aborts only the
//! current attempt and the boot hook restarts the wizard, so the
//! login screen (and the network-service pump behind it) is never
//! reached before an admin account exists. The only way past a
//! pending first boot is completing setup.
//!
//! Detection: the `/SETUP.TXT` marker (installer /
//! `--setup-pending`) OR simply having no accounts. Round 29
//! removed the old marker-only rule under which a legacy/dev
//! image with neither file booted straight to a login screen
//! accepting the well-known defaults; now such an image runs
//! the wizard on first boot and asks for the admin details.
//! An image with accounts but no marker boots as before.
//! `setup reset` re-arms the wizard for the next boot;
//! `setup run` runs it immediately (admin/no-session only).
//!
//! Stage 76: the wizard is graphical when a framebuffer is up
//! (language grid, then a form with timezone/hostname/admin/
//! password/confirm, focused field highlighted), with the
//! serial console mirroring the same prompts and input merged from serial/PS/2/USB — so the
//! QEMU serial harness drives the identical path. No framebuffer
//! means serial-only, as before.
//!
//! Limits: timezone is a stored name plus a fixed UTC offset from a small
//! table, with no DST rules and the offset not yet applied to the
//! desktop clock.
//!
//! Round 32: mutating `setup` commands require an admin/no-session
//! caller and never write `state=done` on an absent image; save/load
//! validate fields fail-safe (no newline injection, duplicate state
//! or done-with-no-admin is pending, known-zone offsets recomputed);
//! wizard usernames/timezone segments are validated; the wizard arms
//! replace-all only just before use and proves SETUP.TXT writable
//! before replacing accounts.

use alloc::format;
use alloc::string::String;

use crate::{print, println};

/// Setup state file on the boot disk (8.3 name).
pub const SETUP_FILE: &str = "/SETUP.TXT";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupState {
    /// No SETUP.TXT: legacy/dev image, never set up, boots as before.
    Absent,
    /// Installer prepared this image; wizard must run.
    Pending,
    /// Wizard completed; fields below are the persisted answers.
    Done,
}

#[derive(Debug, Clone)]
pub struct SetupConfig {
    pub state: SetupState,
    pub hostname: String,
    /// Locale chosen on the first setup step (e.g. "de-DE").
    pub locale: String,
    pub timezone: String,
    /// Fixed UTC offset in minutes (no DST; see module docs).
    pub tz_offset_min: i32,
    pub admin: String,
    /// Bundle2 welcome checklist completed (wallpaper, companion,
    /// Drive/SMB/WireGuard defaults, OSK). Pending after first boot
    /// until `setup welcome` runs; never blocks login.
    pub welcome_done: bool,
}

impl Default for SetupConfig {
    fn default() -> Self {
        Self {
            state: SetupState::Absent,
            hostname: String::from("lenaos"),
            locale: String::from("en-GB"),
            timezone: String::from("UTC"),
            tz_offset_min: 0,
            admin: String::new(),
            welcome_done: false,
        }
    }
}

/// Fixed offsets for the zones the wizard knows. Unknown zones are
/// still accepted (the name is stored) with offset 0 and a warning —
/// storing a name we cannot map beats refusing to set the machine up.
fn tz_offset_min(name: &str) -> Option<i32> {
    Some(match name {
        "UTC" | "Etc/UTC" | "Europe/London" | "Europe/Dublin" => 0,
        "Europe/Paris" | "Europe/Berlin" | "Europe/Madrid" | "Europe/Rome"
        | "Europe/Amsterdam" | "Europe/Warsaw" => 60,
        "Europe/Lisbon" => 0,
        "Europe/Moscow" => 180,
        "Africa/Cairo" | "Asia/Jerusalem" => 120,
        "Europe/Athens" | "Europe/Helsinki" => 120,
        "Asia/Dubai" => 240,
        "Asia/Karachi" => 300,
        "Asia/Kolkata" => 330,
        "Asia/Singapore" | "Asia/Shanghai" | "Australia/Perth" => 480,
        "Asia/Tokyo" => 540,
        "Australia/Sydney" => 600,
        "Pacific/Auckland" => 720,
        "America/New_York" | "America/Toronto" => -300,
        "America/Chicago" => -360,
        "America/Denver" => -420,
        "America/Los_Angeles" | "America/Vancouver" => -480,
        _ => return None,
    })
}

fn valid_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_timezone(s: &str) -> bool {
    // Round 32: segments must be non-empty ("Europe/",
    // "/London", "A//B" were accepted and stored).
    !s.is_empty()
        && s.len() <= 48
        && (s == "UTC"
            || (s.contains('/')
                && !s.starts_with('/')
                && !s.ends_with('/')
                && !s.contains("//")))
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'+' | b'-'))
}

/// Admin username the wizard may create (round 32): the
/// name becomes /home/<name> and the SETUP.TXT admin=
/// value, so '/', '..', '=' and friends are refused
/// (previously "a/b" and ".." were accepted).
fn valid_admin_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('.')
        && !s.starts_with('-')
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Load `/SETUP.TXT`. Absent file -> `SetupState::Absent` defaults.
/// A present but unparseable file is treated as pending with a loud
/// log line: a half-written setup file must not silently skip setup
/// and leave default credentials live.
pub fn load() -> SetupConfig {
    let mut cfg = SetupConfig::default();
    let Some(data) = crate::fs::boot_disk::read_file(SETUP_FILE) else {
        return cfg;
    };
    let Ok(text) = core::str::from_utf8(&data) else {
        println!("[setup] WARNING: {} is not UTF-8; treating as pending", SETUP_FILE);
        cfg.state = SetupState::Pending;
        return cfg;
    };
    // Round 32: a BOM (Windows-edited file) must not
    // hide the state= line.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut saw_state = false;
    let mut duplicate_state = false;
    for line in text.lines() {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        match (k.trim(), v.trim()) {
            ("state", "pending") => {
                duplicate_state = duplicate_state || saw_state;
                cfg.state = SetupState::Pending;
                saw_state = true;
            }
            ("state", "done") => {
                duplicate_state = duplicate_state || saw_state;
                cfg.state = SetupState::Done;
                saw_state = true;
            }
            ("hostname", v) if valid_hostname(v) => cfg.hostname = String::from(v),
            ("locale", v) => {
                if let Some(loc) = crate::platform::Locale::from_name(v) {
                    cfg.locale = String::from(loc.name());
                }
            }
            ("timezone", v) if valid_timezone(v) => cfg.timezone = String::from(v),
            ("tz_offset_min", v) => {
                // Real UTC offsets are -12:00..=+14:00;
                // anything else is not trusted (round 32).
                if let Ok(n) = v.parse::<i32>() {
                    if (-720..=840).contains(&n) {
                        cfg.tz_offset_min = n;
                    }
                }
            }
            ("admin", v) if valid_admin_name(v) => {
                cfg.admin = String::from(v)
            }
            ("welcome", "done") => cfg.welcome_done = true,
            ("welcome", "pending") => cfg.welcome_done = false,
            _ => {}
        }
    }
    if !saw_state {
        println!("[setup] WARNING: {} has no state= line; treating as pending", SETUP_FILE);
        cfg.state = SetupState::Pending;
    }
    // Round 32 fail-safe: duplicate state= lines (an
    // appended state=done must not upgrade a pending
    // image) and state=done with no valid admin (the
    // wizard always records one) are treated as pending.
    if duplicate_state
        || (cfg.state == SetupState::Done && cfg.admin.is_empty())
    {
        println!("[setup] WARNING: {} has duplicate state= or done with no admin; treating as pending", SETUP_FILE);
        cfg.state = SetupState::Pending;
    }
    // A known zone's offset comes from the table, not
    // from the file (Tokyo stored with offset 0 loaded
    // as-is before round 32).
    if let Some(off) = tz_offset_min(&cfg.timezone) {
        cfg.tz_offset_min = off;
    }
    cfg
}

/// Persist the config. Returns false if the write failed (the caller
/// must not claim setup completed in that case).
pub fn save(cfg: &SetupConfig) -> bool {
    // Round 32: never write a field verbatim that load()
    // would obey as extra key=value lines (newline
    // injection), and never persist done with no admin.
    // Every field must already be in canonical form.
    let locale_ok = crate::platform::Locale::from_name(&cfg.locale)
        .map(|loc| loc.name() == cfg.locale)
        .unwrap_or(false);
    let offset_ok = (-720..=840).contains(&cfg.tz_offset_min)
        && tz_offset_min(&cfg.timezone)
            .map(|off| off == cfg.tz_offset_min)
            .unwrap_or(true);
    let admin_ok = valid_admin_name(&cfg.admin)
        || (cfg.state == SetupState::Pending && cfg.admin.is_empty());
    if !valid_hostname(&cfg.hostname)
        || !valid_timezone(&cfg.timezone)
        || !locale_ok
        || !offset_ok
        || !admin_ok
    {
        println!("[setup] ERROR: refusing to write invalid setup config");
        return false;
    }
    let state = match cfg.state {
        SetupState::Pending => "pending",
        SetupState::Done => "done",
        // Absent is never written; writing it would turn a legacy
        // image into a pending one. Callers set Pending/Done first.
        SetupState::Absent => return false,
    };
    let text = format!(
        "state={}\nhostname={}\nlocale={}\ntimezone={}\ntz_offset_min={}\nadmin={}\nwelcome={}\n",
        state,
        cfg.hostname,
        cfg.locale,
        cfg.timezone,
        cfg.tz_offset_min,
        cfg.admin,
        if cfg.welcome_done { "done" } else { "pending" }
    );
    crate::fs::boot_disk::write_file(SETUP_FILE, text.as_bytes())
}

/// Graphical first-boot form (Stage 76). The wizard logic and the
/// serial prompt sequence are unchanged — same prompts, same
/// defaults, same validation — but when a framebuffer is up, each
/// prompt also draws a form (hostname / timezone / admin /
/// password / confirm) with the focused field highlighted, and
/// input comes through `console::getchar`, which merges serial,
/// PS/2 and USB HID, so a real keyboard and the QEMU serial
/// harness drive the identical path. Without a framebuffer the
/// wizard is serial-only exactly as before.
struct WizardUi {
    graphical: bool,
    /// timezone, hostname, admin, password, confirm.
    values: [String; 5],
    /// Location step default, from the chosen language.
    tz_default: String,
    error: String,
    /// Beta 1.01: Ctrl-A selected the whole focused field;
    /// typing / Backspace / paste replaces it (drawn highlighted).
    selected_all: bool,
}

/// Form labels in the chosen language (catalogue keys).
fn field_label(i: usize) -> String {
    use crate::platform::message;
    match i {
        0 => format!("{} ({})", message("location"), message("timezone")),
        1 => String::from(message("hostname")),
        2 => String::from(message("admin_username")),
        3 => format!("{} (min 8 chars)", message("admin_password")),
        _ => String::from(message("confirm_password")),
    }
}

impl WizardUi {
    fn new() -> Self {
        let graphical = crate::drivers::vesa::driver().lock().is_initialized();
        if graphical {
            println!("[setup] Graphical setup form (serial console mirrors it).");
        }
        Self {
            graphical,
            values: Default::default(),
            tz_default: String::from("Europe/London"),
            error: String::new(),
            selected_all: false,
        }
    }

    fn set_error(&mut self, msg: &str) {
        self.error = String::from(msg);
        println!("[setup] {}", msg);
        if self.graphical {
            self.draw(usize::MAX);
        }
    }

    fn draw(&self, focus: usize) {
        use crate::drivers::vesa::colors;
        let mut driver = crate::drivers::vesa::driver().lock();
        if !driver.is_initialized() {
            return;
        }
        // Round 32: clamp before casting (width as i32
        // wrapped) and never let card sizes go negative
        // on a <40px screen (huge u32 rects before).
        let (screen_w, screen_h) = {
            let info = driver.info();
            (info.width.min(16384) as i32, info.height.min(16384) as i32)
        };
        driver.begin_frame();
        driver.clear(colors::rgb(38, 44, 66));
        let card_w = 600i32.min(screen_w.saturating_sub(40).max(0));
        let card_h = 520i32.min(screen_h.saturating_sub(40).max(0));
        let card_x = screen_w.saturating_sub(card_w) / 2;
        let card_y = screen_h.saturating_sub(card_h) / 2;
        driver.fill_rect(card_x, card_y, card_w as u32, card_h as u32, colors::WHITE);
        driver.draw_text_prop(crate::platform::message("first_boot_setup"), card_x.saturating_add(32), card_y.saturating_add(24), colors::rgb(30, 30, 40), 3);
        driver.draw_text_prop(
            crate::platform::message("setup_subtitle"),
            card_x.saturating_add(32),
            card_y.saturating_add(62),
            colors::rgb(90, 90, 100),
            1,
        );
        let mut y = card_y.saturating_add(96);
        for i in 0..5 {
            driver.draw_text_prop(&field_label(i), card_x.saturating_add(32), y, colors::rgb(50, 50, 60), 1);
            y = y.saturating_add(18);
            let focused = i == focus;
            let border = if focused {
                colors::rgb(70, 110, 220)
            } else {
                colors::rgb(200, 200, 205)
            };
            let field_bg = if focused && self.selected_all && !self.values[i].is_empty() {
                colors::rgb(204, 229, 255)
            } else {
                colors::rgb(248, 248, 250)
            };
            driver.fill_rect(card_x.saturating_add(32), y, card_w.saturating_sub(64).max(0) as u32, 34, field_bg);
            driver.draw_rect(card_x.saturating_add(32), y, card_w.saturating_sub(64).max(0) as u32, 34, border);
            if focused {
                driver.draw_rect(card_x.saturating_add(33), y.saturating_add(1), card_w.saturating_sub(66).max(0) as u32, 32, border);
            }
            let shown = if i >= 3 {
                // Password fields: stars only, never the text.
                let mut s = String::new();
                for _ in 0..self.values[i].len() {
                    s.push('*');
                }
                s
            } else {
                self.values[i].clone()
            };
            let placeholder = match i {
                0 => self.tz_default.as_str(),
                1 => "lenaos",
                _ => "",
            };
            if shown.is_empty() && !placeholder.is_empty() {
                driver.draw_text_prop(
                    placeholder,
                    card_x.saturating_add(42),
                    y.saturating_add(10),
                    colors::rgb(160, 160, 165),
                    2,
                );
            } else {
                driver.draw_text_prop(&shown, card_x.saturating_add(42), y.saturating_add(10), colors::rgb(20, 20, 25), 2);
            }
            if focused {
                let tw = driver.prop_text_width(&shown, 2);
                driver.fill_rect(card_x.saturating_add(44).saturating_add(tw), y.saturating_add(8), 2, 18, colors::rgb(70, 110, 220));
            }
            y = y.saturating_add(48);
        }
        if !self.error.is_empty() {
            driver.draw_text_prop(&self.error, card_x.saturating_add(32), y.saturating_add(4), colors::rgb(190, 30, 30), 1);
        }
        driver.draw_text_prop(
            "Tab/Enter: next field    Ctrl-A: select all    Ctrl-V: paste    Ctrl-C: restart",
            card_x.saturating_add(32),
            card_y.saturating_add(card_h).saturating_sub(30),
            colors::rgb(110, 110, 120),
            1,
        );
        driver.present();
    }


    /// First step, like a normal OS setup: choose language.
    /// Graphical: flag + native-name grid (2 x 7), current
    /// locale highlighted. Serial mirrors it as a numbered
    /// list. Type a number, a code (de, de-DE) or the native
    /// name; Enter keeps the highlighted language. Choosing
    /// applies locale + default keyboard layout immediately,
    /// so the rest of setup speaks the chosen language, and
    /// pre-fills the location/timezone step.
    fn draw_language(&self, input: &str) {
        use crate::drivers::vesa::colors;
        let mut driver = crate::drivers::vesa::driver().lock();
        if !driver.is_initialized() {
            return;
        }
        let (screen_w, screen_h) = {
            let info = driver.info();
            (info.width.min(16384) as i32, info.height.min(16384) as i32)
        };
        driver.begin_frame();
        driver.clear(colors::rgb(38, 44, 66));
        let card_w = 780i32.min(screen_w.saturating_sub(40).max(0));
        let card_h = 580i32.min(screen_h.saturating_sub(40).max(0));
        let card_x = screen_w.saturating_sub(card_w) / 2;
        let card_y = screen_h.saturating_sub(card_h) / 2;
        driver.fill_rect(card_x, card_y, card_w as u32, card_h as u32, colors::WHITE);
        driver.draw_text_prop(
            crate::platform::message("choose_language"),
            card_x.saturating_add(32), card_y.saturating_add(24), colors::rgb(30, 30, 40), 3);
        driver.draw_text_prop(
            "Language - Sprache - Langue - Idioma - Lingua - Taal - Jezyk",
            card_x.saturating_add(32), card_y.saturating_add(62), colors::rgb(90, 90, 100), 1);
        let current = crate::platform::locale();
        let col_w = card_w.saturating_sub(80).max(0) / 2;
        for (i, loc) in crate::platform::Locale::ALL.iter().enumerate() {
            let cx = card_x.saturating_add(32).saturating_add(
                (i.min(1000) as i32 % 2).saturating_mul(col_w.saturating_add(16)));
            let cy = card_y.saturating_add(92).saturating_add(
                (i.min(1000) as i32 / 2).saturating_mul(52));
            let selected = *loc == current;
            let bg = if selected { colors::rgb(220, 232, 255) } else { colors::rgb(248, 248, 250) };
            let border = if selected { colors::rgb(70, 110, 220) } else { colors::rgb(205, 205, 210) };
            driver.fill_rect(cx, cy, col_w as u32, 44, bg);
            driver.draw_rect(cx, cy, col_w as u32, 44, border);
            if selected {
                driver.draw_rect(cx.saturating_add(1), cy.saturating_add(1), col_w.saturating_sub(2).max(0) as u32, 42, border);
            }
            crate::desktop::ui::draw_flag(&mut driver, cx.saturating_add(12), cy.saturating_add(14), *loc);
            driver.draw_text_prop(
                &format!("{}. {}", i.saturating_add(1), loc.native_name()),
                cx.saturating_add(48), cy.saturating_add(8), colors::rgb(20, 20, 25), 2);
            driver.draw_text_prop(
                loc.name(), cx.saturating_add(col_w).saturating_sub(52), cy.saturating_add(16), colors::rgb(110, 110, 120), 1);
        }
        let iy = card_y.saturating_add(card_h).saturating_sub(76);
        if !self.error.is_empty() {
            driver.draw_text_prop(&self.error, card_x.saturating_add(32), iy.saturating_sub(22),
                colors::rgb(190, 30, 30), 1);
        }
        driver.draw_text_prop(
            &format!("{}: {}_", crate::platform::message("language"), input),
            card_x.saturating_add(32), iy, colors::rgb(20, 20, 25), 2);
        driver.draw_text_prop(
            "Type a number or code, Enter to continue    Ctrl-C: restart setup",
            card_x.saturating_add(32), card_y.saturating_add(card_h).saturating_sub(30), colors::rgb(110, 110, 120), 1);
        driver.present();
    }

    fn prompt_language(&mut self) -> Option<crate::platform::Locale> {
        use crate::platform::Locale;
        loop {
            let current = crate::platform::locale();
            println!("[setup] {}:", crate::platform::message("choose_language"));
            for (i, loc) in Locale::ALL.iter().enumerate() {
                println!("[setup]  {:>2}. {} ({})", i.saturating_add(1), loc.native_name(), loc.name());
            }
            if self.graphical {
                self.draw_language("");
            }
            print!("Language [{} {}]: ", current.index().saturating_add(1), current.native_name());
            let mut input = String::new();
            let line = loop {
                crate::drivers::timer::watchdog_kick();
                match crate::console::getchar() {
                    None => core::hint::spin_loop(),
                    Some(b'\n') | Some(b'\r') | Some(b'\t') => {
                        println!();
                        break Some(input.clone());
                    }
                    Some(3) | Some(4) => {
                        println!();
                        break None;
                    }
                    Some(8) | Some(127) => {
                        if input.pop().is_some() {
                            print!("\x08 \x08");
                            if self.graphical {
                                self.draw_language(&input);
                            }
                        }
                    }
                    Some(c) if (32..=126).contains(&c) && input.len() < 32 => {
                        input.push(c as char);
                        print!("{}", c as char);
                        if self.graphical {
                            self.draw_language(&input);
                        }
                    }
                    Some(_) => {}
                }
            };
            let line = line?;
            let line = line.trim();
            let chosen = if line.is_empty() {
                Some(current)
            } else if let Ok(n) = line.parse::<u32>() {
                if (1..=14).contains(&n) {
                    Some(Locale::from_index(n - 1))
                } else {
                    None
                }
            } else {
                Locale::from_name(line).or_else(|| {
                    Locale::ALL.iter().copied().find(|l| {
                        l.native_name().eq_ignore_ascii_case(line)
                    })
                })
            };
            match chosen {
                Some(loc) => {
                    self.error.clear();
                    crate::platform::apply_locale_with_defaults(loc);
                    self.tz_default = String::from(loc.default_timezone());
                    println!(
                        "[setup] Language: {} ({}), keyboard {}, {} default {}",
                        loc.native_name(), loc.name(),
                        loc.default_keyboard_layout().name(),
                        crate::platform::message("timezone"),
                        loc.default_timezone());
                    return Some(loc);
                }
                None => {
                    self.error = format!(
                        "Choose 1-14 or a code like de, fr, es (got '{}').", line);
                    println!("[setup] {}", self.error);
                }
            }
        }
    }

    /// Prompt for field `idx`, mirroring the serial prompt exactly
    /// (the harness matches on it) and drawing the form when
    /// graphical. Returns None on Ctrl-C/Ctrl-D.
    fn prompt(&mut self, idx: usize, prompt: &str, masked: bool) -> Option<String> {
        if idx >= self.values.len() {
            return None;
        }
        self.values[idx].clear();
        self.selected_all = false;
        if self.graphical {
            self.draw(idx);
        }
        print!("{}", prompt);
        loop {
            crate::drivers::timer::watchdog_kick();
            match crate::console::getchar() {
                None => core::hint::spin_loop(),
                // Beta 1.01 (Jeff): Tab moves to the next field,
                // exactly like Enter — the form is sequential, so
                // both advance; validation still runs per field.
                Some(b'\n') | Some(b'\r') | Some(b'\t') => {
                    println!();
                    self.selected_all = false;
                    return Some(self.values[idx].clone());
                }
                Some(1) => {
                    // Ctrl-A: select all in this field.
                    self.selected_all = !self.values[idx].is_empty();
                    if self.graphical {
                        self.draw(idx);
                    }
                }
                Some(22) => {
                    // Ctrl-V: paste (single line, printable only),
                    // replacing a Ctrl-A selection.
                    let text = crate::platform::clipboard_get();
                    if self.selected_all {
                        self.values[idx].clear();
                        self.selected_all = false;
                    }
                    for ch in text.chars() {
                        if self.values[idx].len() >= 64 {
                            break;
                        }
                        if (' '..='~').contains(&ch) {
                            self.values[idx].push(ch);
                            if masked {
                                print!("*");
                            } else {
                                print!("{}", ch);
                            }
                        }
                    }
                    if self.graphical {
                        self.draw(idx);
                    }
                }
                Some(24) => {
                    // Ctrl-X: cut (never a password field — the
                    // clipboard must not become a password leak;
                    // Ctrl-C stays the documented setup restart).
                    if !masked && !self.values[idx].is_empty() {
                        crate::platform::clipboard_set(&self.values[idx].clone());
                    }
                    self.values[idx].clear();
                    self.selected_all = false;
                    if self.graphical {
                        self.draw(idx);
                    }
                }
                Some(3) | Some(4) => {
                    println!();
                    return None;
                }
                Some(8) | Some(127) => {
                    if self.selected_all {
                        self.values[idx].clear();
                        self.selected_all = false;
                        if self.graphical {
                            self.draw(idx);
                        }
                    } else if self.values[idx].pop().is_some() {
                        print!("\x08 \x08");
                        if self.graphical {
                            self.draw(idx);
                        }
                    }
                }
                Some(c) if (32..=126).contains(&c) && self.values[idx].len() < 64 => {
                    if self.selected_all {
                        self.values[idx].clear();
                        self.selected_all = false;
                    }
                    self.values[idx].push(c as char);
                    if masked {
                        print!("*");
                    } else {
                        print!("{}", c as char);
                    }
                    if self.graphical {
                        self.draw(idx);
                    }
                }
                Some(_) => {}
            }
        }
    }
}

/// Run one attempt of the first-boot wizard. On success the admin
/// account has replaced the default users and `state=done` is
/// persisted; returns true. On abort/failure nothing is persisted
/// as done and it returns false. The boot-time caller
/// (`maybe_run_first_boot`) retries until an attempt succeeds, so
/// an aborted attempt never reaches the login screen with the
/// default accounts live; only the post-login `setup run` shell
/// command may leave an aborted attempt behind (the operator is
/// already authenticated then, and setup stays pending).
pub fn run_wizard() -> bool {
    // Round 29 gate, round 32 timing: a logged-in normal
    // user stops here, but the one-shot replace-all gate
    // is armed only just before use (below) -- arming
    // before prompting left it armed after an abort, and
    // there is no disarm. At boot there is no session yet.
    if !crate::users::session_can_administer() {
        println!("[setup] ERROR: setup requires an admin session.");
        return false;
    }
    println!();
    println!("[setup] First-boot setup.");
    println!("[setup] Ctrl-C restarts setup; it cannot be skipped.");
    let mut ui = WizardUi::new();

    // Step 1: language (flag + native-name grid). Applies
    // locale + keyboard defaults at once, so every step below
    // is in the chosen language.
    let Some(locale) = ui.prompt_language() else {
        println!("[setup] Aborted; setup remains pending.");
        return false;
    };

    // Step 2: location / timezone, pre-filled from the
    // language (Europe/Berlin for Deutsch, and so on); typing
    // another Area/City overrides it.
    let (timezone, tz_offset_min) = loop {
        let prompt = format!(
            "{} [{}]: ",
            crate::platform::message("timezone"),
            locale.default_timezone()
        );
        let Some(line) = ui.prompt(0, &prompt, false) else {
            println!("[setup] Aborted; setup remains pending.");
            return false;
        };
        let line = line.trim();
        let name = if line.is_empty() {
            locale.default_timezone()
        } else {
            line
        };
        if !valid_timezone(name) {
            ui.set_error("Timezone must look like Europe/London, America/New_York, or UTC.");
            continue;
        }
        match tz_offset_min(name) {
            Some(off) => break (String::from(name), off),
            None => {
                println!(
                    "[setup] Note: {} is not in the offset table; storing the name with UTC offset 0 (no DST rules).",
                    name
                );
                break (String::from(name), 0);
            }
        }
    };

    // Hostname, with a default.
    let hostname = loop {
        let prompt = format!("{} [lenaos]: ", crate::platform::message("hostname"));
        let Some(line) = ui.prompt(1, &prompt, false) else {
            println!("[setup] Aborted; setup remains pending.");
            return false;
        };
        let line = line.trim();
        if line.is_empty() {
            break String::from("lenaos");
        }
        if valid_hostname(line) {
            break String::from(line);
        }
        ui.set_error("Hostname must be 1-32 chars of a-z, 0-9, '-' (not leading/trailing '-').");
    };

    // Admin username + password (confirmed, minimum length 8 —
    // stricter than the user manager's 4, this is the account that
    // replaces the well-known defaults).
    let (admin, password) = loop {
        let user_prompt = format!("{}: ", crate::platform::message("admin_username"));
        let Some(user) = ui.prompt(2, &user_prompt, false) else {
            println!("[setup] Aborted; setup remains pending.");
            return false;
        };
        let user = user.trim();
        if !valid_admin_name(user) {
            ui.set_error("Username must be 1-32 chars of a-z, A-Z, 0-9, '.', '_' or '-' (not leading '.'/'-').");
            continue;
        }
        let pw_prompt = format!("{} (min 8 chars): ", crate::platform::message("admin_password"));
        let Some(pw1) = ui.prompt(3, &pw_prompt, true) else {
            println!("[setup] Aborted; setup remains pending.");
            return false;
        };
        if pw1.len() < 8 {
            ui.set_error("Password too short (min 8 chars).");
            continue;
        }
        // Prompt fields cap at 64 chars; refuse anything
        // longer rather than silently truncating it.
        if pw1.len() > 64 {
            ui.set_error("Password too long (max 64 chars).");
            continue;
        }
        let confirm_prompt = format!("{}: ", crate::platform::message("confirm_password"));
        let Some(pw2) = ui.prompt(4, &confirm_prompt, true) else {
            println!("[setup] Aborted; setup remains pending.");
            return false;
        };
        if pw1 != pw2 {
            ui.set_error("Passwords do not match; try again.");
            continue;
        }
        break (String::from(user), pw1);
    };

    ui.error.clear();
    if ui.graphical {
        ui.draw(usize::MAX);
    }
    let mut cfg = SetupConfig {
        state: SetupState::Done,
        hostname,
        locale: String::from(locale.name()),
        timezone,
        tz_offset_min,
        admin: admin.clone(),
        welcome_done: false,
    };
    // Round 32: prove SETUP.TXT is writable (as pending)
    // before replacing any account; previously accounts
    // were replaced first and a failed write left setup
    // pending with the old accounts already gone.
    cfg.state = SetupState::Pending;
    if !save(&cfg) {
        println!("[setup] ERROR: {} could not be written; accounts unchanged, setup remains pending.", SETUP_FILE);
        return false;
    }
    cfg.state = SetupState::Done;
    // Re-check the password bound at the point of use
    // (prompt fields cap at 64; never arm the gate for
    // an out-of-range password).
    if password.len() > 64 {
        println!("[setup] ERROR: password too long (max 64 chars); accounts unchanged, setup remains pending.");
        return false;
    }
    // Arm the one-shot gate only now (round 29/32), then
    // create the admin, replacing ALL existing accounts.
    // This writes /users.txt and disarms the gate.
    if !crate::users::begin_setup() {
        println!("[setup] ERROR: setup requires an admin session.");
        return false;
    }
    if let Err(e) = crate::users::replace_all_with_admin(&admin, &password) {
        println!("[setup] ERROR: could not create admin user: {:?}; setup remains pending.", e);
        return false;
    }
    if !save(&cfg) {
        println!("[setup] ERROR: admin created but {} could not be written; setup remains pending.", SETUP_FILE);
        return false;
    }
    println!(
        "[setup] Setup complete: hostname={} locale={} timezone={} (UTC{:+} min) admin={}",
        cfg.hostname, cfg.locale, cfg.timezone, cfg.tz_offset_min, cfg.admin
    );
    println!("[setup] Log in as {}.", admin);
    println!("[setup] Welcome checklist pending: after login run 'setup welcome' (wallpaper, phone companion, Drive/SMB/WireGuard defaults, on-screen keyboard).");
    true
}

/// Boot-time hook: run the wizard if this image is pending
/// or has no accounts at all. Called from `kernel_main`
/// before the login screen is shown. A pending wizard is not
/// skippable: aborted/failed attempts restart here, so
/// control never returns to `kernel_main` (login screen,
/// then the net/bundle2 service pump) before an admin
/// account exists. Completing setup is the only way through.
pub fn maybe_run_first_boot() {
    let cfg = load();
    if cfg.state == SetupState::Pending || !crate::users::has_users() {
        if cfg.state == SetupState::Pending {
            println!("[setup] First boot detected ({} state=pending).", SETUP_FILE);
        } else {
            println!("[setup] No user accounts; first-boot setup required.");
        }
        while !run_wizard() {
            println!("[setup] Setup not completed; restarting. First-boot setup cannot be skipped.");
        }
        return;
    }
    match cfg.state {
        SetupState::Done => {
            println!(
                "[setup] hostname={} locale={} timezone={} admin={}",
                cfg.hostname, cfg.locale, cfg.timezone, cfg.admin
            );
        }
        SetupState::Absent => {
            println!("[setup] No {} (legacy/dev image with accounts); skipping first-boot setup.", SETUP_FILE);
        }
        // Pending was handled above and returned.
        SetupState::Pending => {}
    }
}

/// `setup` shell command: status / run / reset / hostname / timezone.
pub fn handle_command(rest: &str) {
    let mut parts = rest.split_whitespace();
    match parts.next() {
        None | Some("status") => {
            let cfg = load();
            println!(
                "[setup] state={:?} hostname={} locale={} timezone={} tz_offset_min={} admin={} welcome={}",
                cfg.state,
                cfg.hostname,
                cfg.locale,
                cfg.timezone,
                cfg.tz_offset_min,
                cfg.admin,
                if cfg.welcome_done { "done" } else { "pending" }
            );
        }
        Some("run") => {
            // Re-running setup replaces every account: admin
            // session (or serial console) only, never a
            // logged-in normal user (round 29).
            if !crate::users::session_can_administer() {
                println!("[setup] ERROR: setup requires an admin session.");
                return;
            }
            run_wizard();
        }
        Some("reset") => {
            if !crate::users::session_can_administer() {
                println!("[setup] ERROR: setup requires an admin session.");
                return;
            }
            let mut cfg = load();
            cfg.state = SetupState::Pending;
            if save(&cfg) {
                println!("[setup] Setup re-armed: the wizard will run on next boot (and replace all accounts).");
            } else {
                println!("[setup] ERROR: could not write {}.", SETUP_FILE);
            }
        }
        Some("welcome") => {
            if !crate::users::session_can_administer() {
                println!("[setup] ERROR: setup requires an admin session.");
                return;
            }
            // Optional second phase. Deliberately non-blocking and
            // choice-preserving: it reports current bundle2 state,
            // keeps every network service at its safe default unless
            // the user separately enables it, and marks the
            // checklist done. Specific choices stay in their own
            // commands (wallpaper/notify/drive/smb/wg/osk).
            println!("[setup] Welcome to LenaOS. Current choices:");
            println!("[setup]   wallpaper: {} (wallpaper list|set <preset>|file <path>|off)", crate::bundle2::wallpaper::describe());
            println!("[setup]   phone notifications: {} (notify pair)", if crate::bundle2::notify::paired() { "paired" } else { "not paired" });
            println!("[setup]   Drive mirror: {} (off by default; drive setup/auth/unlock/sync)", crate::bundle2::drive::settings_value());
            println!("[setup]   SMB share: {} (smb enable)", if crate::bundle2::smb::enabled() { "on" } else { "off" });
            println!("[setup]   WireGuard VPN: {} (wg genkey/setpeer/enable)", if crate::bundle2::wireguard::enabled() { "on" } else { "off" });
            println!("[setup]   on-screen keyboard: {} (osk on/off)", if crate::bundle2::touch::osk_on() { "on" } else { "off" });
            println!("[setup]   face+PIN: optional, both required (facepin status); photo-spoof caveat in docs/BUNDLE2.md");
            let mut cfg = load();
            if cfg.state == SetupState::Absent {
                // Round 32: never write state=done with no
                // admin created (legacy accounts would stay
                // live and the wizard would never run).
                println!("[setup] Setup has not run; welcome not persisted. Run 'setup run' first.");
                return;
            }
            cfg.welcome_done = true;
            if save(&cfg) {
                println!("[setup] Welcome checklist done.");
            } else {
                println!("[setup] ERROR: could not write {}.", SETUP_FILE);
            }
        }
        Some("hostname") => match parts.next() {
            Some(name) if valid_hostname(name) => {
            if !crate::users::session_can_administer() {
                println!("[setup] ERROR: setup requires an admin session.");
                return;
            }
                let mut cfg = load();
                if cfg.state == SetupState::Absent {
                    println!("[setup] Setup has not run; hostname not persisted. Run 'setup run' first.");
                    return;
                }
                cfg.hostname = String::from(name);
                if save(&cfg) {
                    println!("[setup] hostname={}", cfg.hostname);
                } else {
                    println!("[setup] ERROR: could not write {}.", SETUP_FILE);
                }
            }
            _ => println!("Usage: setup hostname <name>  (a-z, 0-9, '-')"),
        },
        Some("timezone") => match parts.next() {
            Some(name) if valid_timezone(name) => {
            if !crate::users::session_can_administer() {
                println!("[setup] ERROR: setup requires an admin session.");
                return;
            }
                let mut cfg = load();
                if cfg.state == SetupState::Absent {
                    println!("[setup] Setup has not run; timezone not persisted. Run 'setup run' first.");
                    return;
                }
                cfg.timezone = String::from(name);
                cfg.tz_offset_min = tz_offset_min(name).unwrap_or(0);
                if save(&cfg) {
                    println!("[setup] timezone={} tz_offset_min={}", cfg.timezone, cfg.tz_offset_min);
                } else {
                    println!("[setup] ERROR: could not write {}.", SETUP_FILE);
                }
            }
            _ => println!("Usage: setup timezone <Area/City|UTC>"),
        },
        Some("language") => match parts.next() {
            Some(code) => match crate::platform::Locale::from_name(code) {
                Some(loc) => {
            if !crate::users::session_can_administer() {
                println!("[setup] ERROR: setup requires an admin session.");
                return;
            }
                    crate::platform::apply_locale_with_defaults(loc);
                    let mut cfg = load();
                    if cfg.state != SetupState::Absent {
                        cfg.locale = String::from(loc.name());
                        if !save(&cfg) {
                            println!("[setup] ERROR: could not write {}.", SETUP_FILE);
                        }
                    }
                    println!("[setup] locale={} layout={} timezone-default={}",
                        loc.name(), loc.default_keyboard_layout().name(),
                        loc.default_timezone());
                }
                None => println!("Usage: setup language <en-GB|en-US|es|de|fr|pt|it|nl|pl|ru|zh|ja|ar|he>"),
            },
            None => {
                for (i, loc) in crate::platform::Locale::ALL.iter().enumerate() {
                    println!("[setup]  {:>2}. {} ({})", i.saturating_add(1), loc.native_name(), loc.name());
                }
            }
        },
        _ => {
            println!("Usage: setup [status|run|welcome|reset|hostname <name>|timezone <Area/City>|language <code>]");
        }
    }
}
