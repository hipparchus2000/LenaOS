// LENAOS-LINK: e3e1de52-6ce5-5916-b194-e2c8faa6841d component=login-screen area=login-screen
//! Pixel-Based Login Screen for WebbOS
//!
//! This module implements a graphical login screen using direct pixel drawing
//! to the VESA framebuffer. It appears after the boot triangle animation.

use alloc::string::String;
use spin::Mutex;
use lazy_static::lazy_static;

use crate::println;
use crate::drivers::vesa::{self, VesaDriver, colors};
use crate::desktop;


/// Clamp a blend factor to [0, 1]; NaN maps to 0.
/// Mirror of the Rattle component's unit().
fn unit(v: f32) -> f32 {
    if !(v >= 0.0) {
        0.0
    } else if v > 1.0 {
        1.0
    } else {
        v
    }
}

/// Dimension/coordinate as f32, clamped to
/// [0, 16384] so the cast is exact.
fn dim_f32(v: u32) -> f32 {
    if v > 16384 {
        16384.0
    } else {
        v as f32
    }
}

/// a / b for dimensions, as a unit ratio
/// (0 when b is 0). Round 28 fix iteration:
/// carries the gradient division in a guarded
/// helper (wallpaper ratio_dim shape) so the
/// Rattle NotNan goal is provable; in-domain
/// values are unchanged.
fn ratio_dim(a: u32, b: u32) -> f32 {
    let af = dim_f32(a);
    let bf = dim_f32(b);
    if !(af >= 0.0 && af <= 16384.0) {
        return 0.0;
    }
    if !(bf >= 1.0 && bf <= 16384.0) {
        return 0.0;
    }
    unit(af / bf)
}

/// Color palette for login screen
mod palette {
    use super::vesa::colors;

    pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
        0xFF000000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
    }

    pub const BG_TOP: u32 = rgb(102, 126, 234);      // #667eea - Purple gradient top
    pub const BG_BOTTOM: u32 = rgb(118, 75, 162);    // #764ba2 - Purple gradient bottom
    pub const CARD_BG: u32 = colors::WHITE;
    pub const TEXT_PRIMARY: u32 = rgb(51, 51, 51);   // #333333
    pub const TEXT_SECONDARY: u32 = rgb(102, 102, 102); // #666666
    pub const INPUT_BORDER: u32 = rgb(224, 224, 224); // #e0e0e0
    pub const INPUT_BORDER_FOCUS: u32 = rgb(102, 126, 234); // #667eea
    pub const BUTTON_BG: u32 = rgb(102, 126, 234);   // #667eea
    pub const BUTTON_HOVER: u32 = rgb(70, 90, 200);  // Much darker/brighter for visibility
    pub const BUTTON_TEXT: u32 = colors::WHITE;
    pub const ERROR_TEXT: u32 = rgb(204, 0, 0);      // #cc0000
    pub const HINT_BG: u32 = rgb(245, 245, 245);     // #f5f5f5
    pub const HINT_BORDER: u32 = rgb(224, 224, 224); // #e0e0e0
}

/// Login screen state
pub struct LoginScreen {
    visible: bool,
    username: String,
    password: String,
    focused_field: Field,
    cursor_position: usize,
    show_password: bool,
    /// TK-13: set when the last login attempt failed, so draw() can
    /// show a visible error. Cleared as soon as the user types again.
    login_failed: bool,
    /// Round 29: seconds of account lockout remaining after
    /// the last failed attempt (0 = not locked), so draw()
    /// can say when to retry instead of a bare failure.
    lockout_secs: u64,
    /// Beta 1.01: Ctrl-A selected the whole focused field;
    /// typing / Backspace / paste replaces it.
    selected_all: bool,
    /// 1.1 screenlock: Some(username) while this screen is
    /// the unlock prompt for a locked session. The username
    /// is fixed (Tab never focuses it) and Enter verifies
    /// that user's password only — no new session, windows
    /// and session survive unlock.
    unlock_user: Option<String>,
}

/// Focusable fields
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Username,
    Password,
    Button,
}

impl LoginScreen {
    /// Create new login screen
    const fn new() -> Self {
        Self {
            visible: false,
            username: String::new(),
            password: String::new(),
            focused_field: Field::Username,
            cursor_position: 0,
            show_password: false,
            login_failed: false,
            lockout_secs: 0,
            selected_all: false,
            unlock_user: None,
        }
    }
    
    /// Show the login screen
    pub fn show(&mut self) {
        println!("[login_screen] Showing login screen");
        self.visible = true;
        self.username.clear();
        self.password.clear();
        self.focused_field = Field::Username;
        self.cursor_position = 0;
        self.login_failed = false;
        self.selected_all = false;
        self.unlock_user = None;
        self.draw();
    }

    /// Show as the screenlock unlock prompt for `username`:
    /// username prefilled and fixed, focus on the password.
    pub fn show_unlock(&mut self, username: &str) {
        println!("[login_screen] Showing unlock prompt for {}", username);
        self.visible = true;
        self.username = String::from(username);
        self.password.clear();
        self.focused_field = Field::Password;
        self.cursor_position = 0;
        self.login_failed = false;
        self.selected_all = false;
        self.unlock_user = Some(String::from(username));
        self.draw();
    }
    
    /// Hide the login screen
    pub fn hide(&mut self) {
        self.visible = false;
    }
    
    /// Check if login screen is visible
    pub fn is_visible(&self) -> bool {
        self.visible
    }
    
    /// Draw the entire login screen
    pub fn draw(&self) {
        if !self.visible {
            return;
        }

        println!("[login_screen] Drawing login screen...");

        let mut driver = vesa::driver().lock();

        if !driver.is_initialized() {
            println!("[login_screen] VESA driver not initialized!");
            return;
        }

        let info = driver.info();
        // Round 28 fix iteration: saturate the u32
        // dims at i32::MAX instead of wrapping
        // negative at >= 2^31 (the cast goal was
        // unprovable; min-then-cast is the proved
        // draw_input_field shape). Every real
        // screen (< 2^31) is unchanged.
        let screen_w = info.width.min(2147483647) as i32;
        let screen_h = info.height.min(2147483647) as i32;

        // TK2-15: render into the backbuffer and flip in one bulk copy
        // (TK-02 pattern, as the desktop does). The login screen used
        // to draw direct to the framebuffer, so a screendump could
        // catch a torn frame (blank blue, or top half new / bottom
        // half old) and the per-pixel MMIO writes took seconds under
        // QEMU/TCG, so the display lagged the serial log by seconds.
        driver.begin_frame();

        // Wallpaper behind the login card; flat colour if off.
        // f64 (riscv64-shaped): procedural wallpaper is f32
        // per-sample maths and costs >1B instructions under
        // cg_clif expansion before the login card even appears
        // (19 Dec 2026 emulator run) -- flat background until
        // aligned codegen / the blitter makes it cheap. Flagged
        // for Jeff: visual difference on the f64 variant only.
        #[cfg(target_arch = "riscv64")]
        driver.clear(palette::BG_TOP);
        #[cfg(not(target_arch = "riscv64"))]
        if !crate::bundle2::wallpaper::draw(&mut driver) {
            driver.clear(palette::BG_TOP);
        }

        // Draw a simple white rectangle in center as test
        let rect_w = 400u32;
        let rect_h = 300u32;
        // Saturating: dims >= 2^31 cast to negative i32
        // and the plain subtraction overflowed (Rattle r28).
        let rect_x = screen_w.saturating_sub(rect_w as i32) / 2;
        let rect_y = screen_h.saturating_sub(rect_h as i32) / 2;

        driver.fill_rect(rect_x, rect_y, rect_w, rect_h, palette::CARD_BG);
        driver.draw_rect(rect_x, rect_y, rect_w, rect_h, palette::INPUT_BORDER);

        // Draw title
        let title = if self.unlock_user.is_some() { "LenaOS Locked" } else { "LenaOS Login" };
        let title_x = rect_x + 20;
        let title_y = rect_y + 30;
        driver.draw_text_prop(title, title_x, title_y, palette::TEXT_PRIMARY, 2);

        // TK-21: the old instruction line printed the default
        // credentials in plain text. A login screen must not do that,
        // so the line is gone; the title above says enough.
        // Input field dimensions
        let input_x = rect_x + 120;
        let input_w = 240;
        let input_h = 24;

        // Draw username field
        driver.draw_text_prop(&alloc::format!("{}:", crate::platform::message("username")), rect_x + 20, rect_y + 130, palette::TEXT_PRIMARY, 1);
        let username_bg = if self.focused_field == Field::Username { palette::INPUT_BORDER_FOCUS } else { palette::INPUT_BORDER };
        driver.fill_rect(input_x, rect_y + 125, input_w, input_h,
            if self.selected_all && self.focused_field == Field::Username { palette::rgb(204, 229, 255) } else { colors::WHITE });
        driver.draw_rect(input_x, rect_y + 125, input_w, input_h, username_bg);
        driver.draw_text_prop(&self.username, input_x + 8, rect_y + 132, palette::TEXT_PRIMARY, 1);
        // Draw cursor if focused
        if self.focused_field == Field::Username {
            // Saturating cursor (draw_input_field
            // shape): field cap is 32 chars, so
            // in-domain values are unchanged; the
            // unbounded len cast/mul goals go away.
            let cursor_x = input_x.saturating_add(8)
                .saturating_add((self.username.len().min(1048576) as i32).saturating_mul(8));
            driver.fill_rect(cursor_x, rect_y + 128, 2, 18, palette::TEXT_PRIMARY);
        }

        // Draw password field
        driver.draw_text_prop(&alloc::format!("{}:", crate::platform::message("password")), rect_x + 20, rect_y + 170, palette::TEXT_PRIMARY, 1);
        let password_bg = if self.focused_field == Field::Password { palette::INPUT_BORDER_FOCUS } else { palette::INPUT_BORDER };
        driver.fill_rect(input_x, rect_y + 165, input_w, input_h,
            if self.selected_all && self.focused_field == Field::Password { palette::rgb(204, 229, 255) } else { colors::WHITE });
        driver.draw_rect(input_x, rect_y + 165, input_w, input_h, password_bg);
        // Use bullets for password display
        let bullets: alloc::string::String = (0..self.password.len()).map(|_| '•').collect();
        driver.draw_text_prop(&bullets, input_x + 8, rect_y + 172, palette::TEXT_PRIMARY, 1);
        // Draw cursor if focused
        if self.focused_field == Field::Password {
            let cursor_x = input_x.saturating_add(8)
                .saturating_add((self.password.len().min(1048576) as i32).saturating_mul(8));
            driver.fill_rect(cursor_x, rect_y + 168, 2, 18, palette::TEXT_PRIMARY);
        }

        // Draw Login button
        let btn_x = rect_x + 150;
        let btn_y = rect_y + 210;
        let btn_w = 100;
        let btn_h = 32;
        let btn_color = if self.focused_field == Field::Button { palette::BUTTON_HOVER } else { palette::BUTTON_BG };
        driver.fill_rect(btn_x, btn_y, btn_w, btn_h, btn_color);
        driver.draw_rect(btn_x, btn_y, btn_w, btn_h, palette::INPUT_BORDER);
        driver.draw_text_prop(crate::platform::message("login"), btn_x + 25, btn_y + 10, palette::BUTTON_TEXT, 1);

        // TK-13: visible error after a failed login, in the strip
        // between the button (ends rect_y+242) and the hint box (+260).
        driver.fill_rect(rect_x + 20, rect_y + 244, 360, 14, palette::CARD_BG);
        if self.login_failed && self.lockout_secs > 0 {
            let msg = alloc::format!(
                "Account locked: try again in {} min",
                self.lockout_secs.saturating_add(59) / 60
            );
            driver.draw_text_prop(&msg, rect_x + 20, rect_y + 246, palette::ERROR_TEXT, 1);
        } else if self.login_failed {
            driver.draw_text_prop(crate::platform::message("incorrect_login"), rect_x + 20, rect_y + 246, palette::ERROR_TEXT, 1);
        }

        // Draw hint box
        driver.fill_rect(rect_x + 20, rect_y + 260, 360, 24, palette::HINT_BG);
        driver.draw_rect(rect_x + 20, rect_y + 260, 360, 24, palette::HINT_BORDER);
        driver.draw_text_prop("Tab: switch field  |  Ctrl-A/C/V: select/copy/paste  |  Enter: submit", rect_x + 30, rect_y + 267, palette::TEXT_SECONDARY, 1);

        // TK2-15: flip the finished frame to the visible framebuffer.
        driver.present();

        println!("[login_screen] Drawing complete");
    }

    /// Redraw only the input fields (optimized for keystroke updates)
    fn redraw_fields(&self) {
        if !self.visible {
            return;
        }

        let mut driver = vesa::driver().lock();

        if !driver.is_initialized() {
            return;
        }

        let info = driver.info();
        // Round 28 fix iteration: saturate the u32
        // dims at i32::MAX instead of wrapping
        // negative at >= 2^31 (the cast goal was
        // unprovable; min-then-cast is the proved
        // draw_input_field shape). Every real
        // screen (< 2^31) is unchanged.
        let screen_w = info.width.min(2147483647) as i32;
        let screen_h = info.height.min(2147483647) as i32;

        let rect_w = 400u32;
        let rect_h = 300u32;
        // Saturating: dims >= 2^31 cast to negative i32
        // and the plain subtraction overflowed (Rattle r28).
        let rect_x = screen_w.saturating_sub(rect_w as i32) / 2;
        let rect_y = screen_h.saturating_sub(rect_h as i32) / 2;

        let input_x = rect_x + 120;
        let input_w = 240;
        let input_h = 24;

        // NOTE (TK2-15): redraw_fields() deliberately does NOT use
        // begin_frame()/present() — it repaints only the fields, and
        // the backbuffer starts zero-filled, so a present() here would
        // flip a mostly-black frame over the login screen. The field
        // repaint is small and fast, so direct drawing is fine; the
        // double-buffering above covers the full draw().
        // Redraw username field
        let username_bg = if self.focused_field == Field::Username { palette::INPUT_BORDER_FOCUS } else { palette::INPUT_BORDER };
        driver.fill_rect(input_x, rect_y + 125, input_w, input_h,
            if self.selected_all && self.focused_field == Field::Username { palette::rgb(204, 229, 255) } else { colors::WHITE });
        driver.draw_rect(input_x, rect_y + 125, input_w, input_h, username_bg);
        driver.draw_text_prop(&self.username, input_x + 8, rect_y + 132, palette::TEXT_PRIMARY, 1);
        if self.focused_field == Field::Username {
            // Saturating cursor (draw_input_field
            // shape): field cap is 32 chars, so
            // in-domain values are unchanged; the
            // unbounded len cast/mul goals go away.
            let cursor_x = input_x.saturating_add(8)
                .saturating_add((self.username.len().min(1048576) as i32).saturating_mul(8));
            driver.fill_rect(cursor_x, rect_y + 128, 2, 18, palette::TEXT_PRIMARY);
        }

        // Redraw password field
        let password_bg = if self.focused_field == Field::Password { palette::INPUT_BORDER_FOCUS } else { palette::INPUT_BORDER };
        driver.fill_rect(input_x, rect_y + 165, input_w, input_h,
            if self.selected_all && self.focused_field == Field::Password { palette::rgb(204, 229, 255) } else { colors::WHITE });
        driver.draw_rect(input_x, rect_y + 165, input_w, input_h, password_bg);
        // Use bullets for password display
        let bullets: alloc::string::String = (0..self.password.len()).map(|_| '•').collect();
        driver.draw_text_prop(&bullets, input_x + 8, rect_y + 172, palette::TEXT_PRIMARY, 1);
        if self.focused_field == Field::Password {
            let cursor_x = input_x.saturating_add(8)
                .saturating_add((self.password.len().min(1048576) as i32).saturating_mul(8));
            driver.fill_rect(cursor_x, rect_y + 168, 2, 18, palette::TEXT_PRIMARY);
        }

        // Redraw button
        let btn_x = rect_x + 150;
        let btn_y = rect_y + 210;
        let btn_w = 100;
        let btn_h = 32;
        let btn_color = if self.focused_field == Field::Button { palette::BUTTON_HOVER } else { palette::BUTTON_BG };
        driver.fill_rect(btn_x, btn_y, btn_w, btn_h, btn_color);
        driver.draw_rect(btn_x, btn_y, btn_w, btn_h, palette::INPUT_BORDER);
        driver.draw_text_prop(crate::platform::message("login"), btn_x + 25, btn_y + 10, palette::BUTTON_TEXT, 1);

        // TK-13: repaint the error strip too, so a stale error is
        // cleared as soon as the user starts retyping (redraw_fields
        // is what handle_key calls after every keystroke).
        driver.fill_rect(rect_x + 20, rect_y + 244, 360, 14, palette::CARD_BG);
        if self.login_failed && self.lockout_secs > 0 {
            let msg = alloc::format!(
                "Account locked: try again in {} min",
                self.lockout_secs.saturating_add(59) / 60
            );
            driver.draw_text_prop(&msg, rect_x + 20, rect_y + 246, palette::ERROR_TEXT, 1);
        } else if self.login_failed {
            driver.draw_text_prop(crate::platform::message("incorrect_login"), rect_x + 20, rect_y + 246, palette::ERROR_TEXT, 1);
        }
    }

    /// Draw gradient background (horizontal lines with interpolated colors)
    /// Dead code (never called); arithmetic hardened
    /// round 28 (Rattle proved-build prep) so extreme
    /// arguments saturate instead of overflowing.
    /// In-domain behaviour is unchanged.
    fn draw_gradient_background(&self, driver: &mut VesaDriver, screen_w: i32, screen_h: i32) {
        if screen_w <= 0 || screen_h <= 0 {
            return;
        }
        let rows = screen_h.min(16384) as u32;
        let width = screen_w.min(16384) as u32;
        for y in 0..rows {
            let t = ratio_dim(y, rows);
            let color = self.interpolate_color(palette::BG_TOP, palette::BG_BOTTOM, t);
            driver.hline(0, y as i32, width, color);
        }
    }

    /// Interpolate between two colors. t is clamped
    /// to [0, 1] (NaN -> 0) and each channel to
    /// [0, 255], so out-of-domain t saturates at an
    /// endpoint instead of wrapping into the alpha
    /// byte; in-domain values are unchanged.
    fn interpolate_color(&self, c1: u32, c2: u32, t: f32) -> u32 {
        let t = if !(t >= 0.0) {
            0.0
        } else if t > 1.0 {
            1.0
        } else {
            t
        };
        let chan = |a: u32, b: u32| -> u32 {
            let v = a as f32 + (b as f32 - a as f32) * t;
            if !(v >= 0.0) {
                0
            } else if v > 255.0 {
                255
            } else {
                v as u32
            }
        };
        let r = chan((c1 >> 16) & 0xFF, (c2 >> 16) & 0xFF);
        let g = chan((c1 >> 8) & 0xFF, (c2 >> 8) & 0xFF);
        let b = chan(c1 & 0xFF, c2 & 0xFF);

        0xFF000000 | (r << 16) | (g << 8) | b
    }

    /// Draw logo (simple globe/circle with lines)
    fn draw_logo(&self, driver: &mut VesaDriver, cx: i32, cy: i32) {
        let radius = 20i32;
        let color = palette::BUTTON_BG;

        // Draw circle outline
        driver.draw_circle(cx, cy, radius, color);

        // Draw horizontal line through center
        driver.hline(cx.saturating_sub(radius), cy, (radius * 2) as u32 + 1, color);

        // Draw vertical line through center
        driver.vline(cx, cy.saturating_sub(radius), (radius * 2) as u32 + 1, color);

        // Draw curved lines to represent globe (simplified as smaller circles)
        driver.draw_circle(cx, cy, radius - 7, color);
    }

    /// Draw an input field
    fn draw_input_field(&self, driver: &mut VesaDriver, x: i32, y: i32, w: u32, h: u32,
                        text: &str, focused: bool) {
        // Background
        driver.fill_rect(x, y, w, h, colors::WHITE);

        // Border
        let border_color = if focused { palette::INPUT_BORDER_FOCUS } else { palette::INPUT_BORDER };
        driver.draw_rect(x, y, w, h, border_color);

        // If focused, draw thicker border effect
        if focused {
            driver.draw_rect(x.saturating_sub(1), y.saturating_sub(1),
                w.saturating_add(2), h.saturating_add(2), border_color);
        }

        // Text (with padding)
        let text_x = x.saturating_add(12);
        let text_y = y.saturating_add((h.min(16384) as i32 - 8) / 2); // Vertically centered (8 = char height)
        driver.draw_text_prop(text, text_x, text_y, palette::TEXT_PRIMARY, 1);

        // Draw cursor if focused
        if focused {
            let cursor_x = text_x
                .saturating_add((text.len().min(1048576) as i32).saturating_mul(8))
                .saturating_add(2);
            driver.vline(cursor_x, text_y.saturating_sub(2), 12, palette::TEXT_PRIMARY);
        }
    }

    /// Draw a button
    fn draw_button(&self, driver: &mut VesaDriver, x: i32, y: i32, w: u32, h: u32,
                   text: &str, focused: bool) {
        // Button background
        let bg_color = if focused { palette::BUTTON_HOVER } else { palette::BUTTON_BG };
        driver.fill_rect(x, y, w, h, bg_color);

        // Button text (centered)
        let text_width = (text.len().min(1048576) as i32).saturating_mul(16); // scale 2
        let text_x = x.saturating_add((w.min(16384) as i32).saturating_sub(text_width) / 2);
        let text_y = y.saturating_add((h.min(16384) as i32 - 8 * 2) / 2); // Vertically centered
        driver.draw_text_prop(text, text_x, text_y, palette::BUTTON_TEXT, 2);

        // Focus indicator
        if focused {
            driver.draw_rect(x.saturating_sub(2), y.saturating_sub(2),
                w.saturating_add(4), h.saturating_add(4), palette::BUTTON_BG);
        }
    }

    // TK-21: the old draw_hint_box() printed the default accounts
    // (usernames and passwords) in plain text. It was dead code
    // (never called from draw()), but the credential strings are now
    // removed from the login code entirely, not just hidden.
    /// Handle keyboard input
    pub fn handle_key(&mut self, key: u8) -> LoginAction {
        if !self.visible {
            return LoginAction::None;
        }

        match key {
            b'\t' => {
                // Tab - move to next field
                self.selected_all = false;
                println!("[login_screen] Tab pressed, switching field");
                self.focused_field = match self.focused_field {
                    Field::Username => Field::Password,
                    Field::Password => Field::Button,
                    // Unlock prompt: username is fixed, so
                    // Tab wraps to the password, never to it.
                    Field::Button if self.unlock_user.is_some() => Field::Password,
                    Field::Button => Field::Username,
                };
                self.redraw_fields(); // Only redraw fields, not entire screen
                LoginAction::None
            }
            b'\n' | b'\r' => {
                // Enter - submit or move to next
                println!("[login_screen] Enter pressed, focused: {:?}", self.focused_field);
                match self.focused_field {
                    Field::Username => {
                        self.focused_field = Field::Password;
                        self.redraw_fields();
                        LoginAction::None
                    }
                    Field::Password | Field::Button => {
                        // Both password field Enter and button Enter submit login
                        self.attempt_login()
                    }
                }
            }
            1 => {
                // Ctrl-A: select all in the focused field.
                self.selected_all = match self.focused_field {
                    Field::Username => !self.username.is_empty(),
                    Field::Password => !self.password.is_empty(),
                    Field::Button => false,
                };
                self.redraw_fields();
                LoginAction::None
            }
            3 | 24 => {
                // Ctrl-C copy / Ctrl-X cut. Username only: the
                // password must never reach the clipboard.
                if self.focused_field == Field::Username && !self.username.is_empty() {
                    crate::platform::clipboard_set(&self.username.clone());
                }
                if key == 24 {
                    match self.focused_field {
                        Field::Username => self.username.clear(),
                        Field::Password => self.password.clear(),
                        Field::Button => {}
                    }
                    self.selected_all = false;
                }
                self.redraw_fields();
                LoginAction::None
            }
            22 => {
                // Ctrl-V: paste into the focused field (printable,
                // single line), replacing a Ctrl-A selection.
                let text = crate::platform::clipboard_get();
                let field = match self.focused_field {
                    Field::Username => Some(&mut self.username),
                    Field::Password => Some(&mut self.password),
                    Field::Button => None,
                };
                if let Some(field) = field {
                    if self.selected_all {
                        field.clear();
                    }
                    for ch in text.chars() {
                        if field.len() >= 32 {
                            break;
                        }
                        if (' '..='~').contains(&ch) {
                            field.push(ch);
                        }
                    }
                }
                self.selected_all = false;
                self.login_failed = false;
                self.redraw_fields();
                LoginAction::None
            }
            27 => {
                // Escape - clear current field or cancel
                match self.focused_field {
                    Field::Username => {
                        self.username.clear();
                    }
                    Field::Password => {
                        self.password.clear();
                    }
                    Field::Button => {}
                }
                self.redraw_fields();
                LoginAction::None
            }
            8 | 127 => {
                // Backspace — typing again clears a shown login error.
                self.login_failed = false;
                if self.selected_all {
                    match self.focused_field {
                        Field::Username => self.username.clear(),
                        Field::Password => self.password.clear(),
                        Field::Button => {}
                    }
                    self.selected_all = false;
                } else {
                    match self.focused_field {
                        Field::Username => {
                            if !self.username.is_empty() {
                                self.username.pop();
                            }
                        }
                        Field::Password => {
                            if !self.password.is_empty() {
                                self.password.pop();
                            }
                        }
                        Field::Button => {}
                    }
                }
                self.redraw_fields(); // Only redraw fields
                LoginAction::None
            }
            c if c >= 32 && c <= 126 => {
                // Printable character — typing again clears a shown login error.
                self.login_failed = false;
                if self.selected_all {
                    match self.focused_field {
                        Field::Username => self.username.clear(),
                        Field::Password => self.password.clear(),
                        Field::Button => {}
                    }
                    self.selected_all = false;
                }
                match self.focused_field {
                    Field::Username => {
                        if self.username.len() < 32 {
                            self.username.push(c as char);
                        }
                    }
                    Field::Password => {
                        if self.password.len() < 32 {
                            self.password.push(c as char);
                        }
                    }
                    Field::Button => {}
                }
                self.redraw_fields(); // Only redraw fields
                LoginAction::None
            }
            _ => LoginAction::None
        }
    }
    
    /// Attempt login with current credentials
    fn attempt_login(&mut self) -> LoginAction {
        let username = self.username.clone();
        let password = self.password.clone();

        println!("[login_screen] Attempting login for user: {}", username);

        // Screenlock unlock: verify the locked user's own
        // password; the session and windows are untouched.
        // A username mismatch cannot occur (field fixed),
        // but fail closed if it ever does.
        let ok = if let Some(locked) = &self.unlock_user {
            username == *locked
                && crate::platform::screenlock_try_unlock(&password)
        } else {
            desktop::login(&username, &password)
        };
        if ok {
            println!("[login_screen] Login successful!");
            self.unlock_user = None;
            self.hide();
            LoginAction::LoginSuccess
        } else {
            println!("[login_screen] Login failed!");
            // TK-13: show the failure on screen, not just in the log.
            // Clear password and focus back to it.
            self.password.clear();
            self.focused_field = Field::Password;
            self.login_failed = true;
            self.lockout_secs =
                crate::users::lockout_remaining_secs(&username);
            self.draw();
            LoginAction::LoginFailed
        }
    }
}

/// Actions the login screen can trigger
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginAction {
    None,
    LoginSuccess,
    LoginFailed,
}

// Global login screen instance
lazy_static! {
    static ref LOGIN_SCREEN: Mutex<LoginScreen> = Mutex::new(LoginScreen::new());
}

/// Show the login screen
pub fn show() {
    LOGIN_SCREEN.lock().show();
}

/// Show the screenlock unlock prompt for `username`.
pub fn show_unlock(username: &str) {
    LOGIN_SCREEN.lock().show_unlock(username);
}

/// Hide the login screen
pub fn hide() {
    LOGIN_SCREEN.lock().hide();
}

/// Check if login screen is visible
pub fn is_visible() -> bool {
    LOGIN_SCREEN.lock().is_visible()
}

/// Handle a key press
pub fn handle_key(key: u8) -> LoginAction {
    LOGIN_SCREEN.lock().handle_key(key)
}

/// Redraw the login screen
pub fn redraw() {
    LOGIN_SCREEN.lock().draw();
}

/// Initialize login screen module
pub fn init() {
    println!("[login_screen] Login screen module initialized");
}
