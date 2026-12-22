// LENAOS-LINK: 64f675ce-0ea4-55e8-b396-ade909d2cab6 component=graphics area=graphics
//! Graphics Subsystem
//!
//! Framebuffer and graphics rendering for WebbOS.

use alloc::vec::Vec;
use alloc::vec;
use spin::Mutex;
use lazy_static::lazy_static;

use crate::println;

/// Framebuffer info
#[derive(Debug, Clone, Copy)]
pub struct FramebufferInfo {
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bpp: u8,
    pub red_mask: u32,
    pub green_mask: u32,
    pub blue_mask: u32,
}

/// Framebuffer structure
pub struct Framebuffer {
    info: FramebufferInfo,
    buffer: *mut u8,
    size: usize,
}

/// Graphics context for drawing
pub struct GraphicsContext {
    width: u32,
    height: u32,
    pixels: Vec<u32>,
}

/// Largest canvas that gets a pixel buffer (8192x8192).
const MAX_PIXELS: u64 = 1 << 26;

impl GraphicsContext {
    /// Create new graphics context (lazy allocation)
    pub fn new(width: u32, height: u32) -> Self {
        // Defer pixel allocation to avoid large allocation at init
        Self {
            width,
            height,
            pixels: Vec::new(),
        }
    }

    /// Initialize pixel buffer when needed.
    ///
    /// Round 18 bug fix: width * height was u32 arithmetic --
    /// 65536x65536 wrapped to 0 pixels and set_pixel then
    /// panicked indexing the empty buffer (pinned in the
    /// differential tests); 65537x65536 wrapped to 65536.
    /// The area is now u64 and capped: a canvas over
    /// MAX_PIXELS (8192x8192, 256 MiB of pixels) gets no
    /// buffer and every draw is a no-op / get_pixel 0,
    /// instead of a panic or a multi-gigabyte allocation.
    pub fn init_buffer(&mut self) {
        if self.pixels.is_empty() {
            let n = self.width as u64 * self.height as u64;
            if n > 0 && n <= MAX_PIXELS {
                self.pixels = vec![0; n as usize];
            }
        }
    }

    /// Get width
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Get height
    pub fn height(&self) -> u32 {
        self.height
    }

    /// Clear with color
    pub fn clear(&mut self, color: u32) {
        self.init_buffer();
        self.pixels.fill(color);
    }

    /// Set pixel (i64 coordinates; off-canvas is a no-op).
    fn set_pixel_i64(&mut self, x: i64, y: i64, color: u32) {
        if x >= 0 && y >= 0 && x < self.width as i64 && y < self.height as i64 {
            self.init_buffer();
            let idx = (y as u64 * self.width as u64 + x as u64) as usize;
            if let Some(p) = self.pixels.get_mut(idx) {
                *p = color;
            }
        }
    }

    /// Set pixel
    pub fn set_pixel(&mut self, x: u32, y: u32, color: u32) {
        self.set_pixel_i64(x as i64, y as i64, color);
    }

    /// Get pixel
    pub fn get_pixel(&self, x: u32, y: u32) -> u32 {
        if x < self.width && y < self.height {
            let idx = (y as u64 * self.width as u64 + x as u64) as usize;
            self.pixels.get(idx).copied().unwrap_or(0)
        } else {
            0
        }
    }

    /// Draw filled rectangle (clipped to the canvas first, so
    /// a huge w/h -- previously cast to a negative i32 and
    /// silently drawing nothing, or billions of off-canvas
    /// iterations -- costs only the visible area).
    pub fn fill_rect(&mut self, x: i32, y: i32, w: u32, h: u32, color: u32) {
        let x0 = (x as i64).max(0);
        let y0 = (y as i64).max(0);
        let x1 = (x as i64 + w as i64).min(self.width as i64);
        let y1 = (y as i64 + h as i64).min(self.height as i64);
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        // Speedup slice 1 (22 Dec 2026): row slice fills
        // instead of per-pixel set_pixel_i64 (bounds +
        // init_buffer check + get_mut per pixel). Same
        // clipped pixels, bit-exact; host bench in
        // docs/SPEEDUP-PLAN.md.
        self.init_buffer();
        let stride = self.width as usize;
        for py in y0..y1 {
            let start = py as usize * stride + x0 as usize;
            let end = py as usize * stride + x1 as usize;
            if end <= self.pixels.len() {
                self.pixels[start..end].fill(color);
            }
        }
    }

    /// Draw rectangle outline. The w/h == 0 far-edge quirk
    /// (draws the x-1 / y-1 line too) is preserved; ranges
    /// are clipped to the canvas in i64.
    pub fn draw_rect(&mut self, x: i32, y: i32, w: u32, h: u32, color: u32) {
        let (x, y, w, h) = (x as i64, y as i64, w as i64, h as i64);
        let dx0 = (-x).max(0);
        let dx1 = w.min(self.width as i64 - x);
        for dx in dx0..dx1 {
            self.set_pixel_i64(x + dx, y, color);
            self.set_pixel_i64(x + dx, y + h - 1, color);
        }
        let dy0 = (-y).max(0);
        let dy1 = h.min(self.height as i64 - y);
        for dy in dy0..dy1 {
            self.set_pixel_i64(x, y + dy, color);
            self.set_pixel_i64(x + w - 1, y + dy, color);
        }
    }

    /// Draw line (Bresenham, i64 throughout: (x1 - x0).abs()
    /// panicked for i32::MIN endpoints and 2 * err could
    /// overflow i32; the counted step bound is max(dx, dy)).
    pub fn draw_line(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, color: u32) {
        self.draw_line_i64(x0 as i64, y0 as i64, x1 as i64, y1 as i64, color);
    }

    fn draw_line_i64(&mut self, x0: i64, y0: i64, x1: i64, y1: i64, color: u32) {
        let dx = (x1 - x0).abs();
        let dy = (y1 - y0).abs();
        let sx: i64 = if x0 < x1 { 1 } else { -1 };
        let sy: i64 = if y0 < y1 { 1 } else { -1 };
        let mut err = dx - dy;
        let mut x = x0;
        let mut y = y0;
        for _step in 0..=dx.max(dy) {
            self.set_pixel_i64(x, y, color);
            if x == x1 && y == y1 {
                break;
            }
            let e2 = 2 * err;
            if e2 > -dy {
                err -= dy;
                x += sx;
            }
            if e2 < dx {
                err += dx;
                y += sy;
            }
        }
    }

    /// Draw circle (Bresenham; i64 err/coords, counted by
    /// radius: y rises by 1 each iteration and x only falls).
    pub fn draw_circle(&mut self, cx: i32, cy: i32, radius: i32, color: u32) {
        if radius < 0 {
            return;
        }
        let (cx, cy) = (cx as i64, cy as i64);
        let mut x = radius as i64;
        let mut y: i64 = 0;
        let mut err: i64 = 0;
        for _step in 0..=radius as i64 {
            if x < y {
                break;
            }
            self.set_pixel_i64(cx + x, cy + y, color);
            self.set_pixel_i64(cx + y, cy + x, color);
            self.set_pixel_i64(cx - y, cy + x, color);
            self.set_pixel_i64(cx - x, cy + y, color);
            self.set_pixel_i64(cx - x, cy - y, color);
            self.set_pixel_i64(cx - y, cy - x, color);
            self.set_pixel_i64(cx + y, cy - x, color);
            self.set_pixel_i64(cx + x, cy - y, color);
            y += 1;
            err += 1 + 2 * y;
            if 2 * (err - x) + 1 > 0 {
                x -= 1;
                err += 1 - 2 * x;
            }
        }
    }

    /// Fill circle (using integer sqrt; i64 radius*radius --
    /// i32 overflowed above radius 46340, and -radius
    /// panicked at i32::MIN).
    pub fn fill_circle(&mut self, cx: i32, cy: i32, radius: i32, color: u32) {
        if radius < 0 {
            return;
        }
        let r = radius as i64;
        for dy in -r..=r {
            let dx = integer_sqrt_i64(r * r - dy * dy);
            self.draw_line_i64(
                cx as i64 - dx,
                cy as i64 + dy,
                cx as i64 + dx,
                cy as i64 + dy,
                color,
            );
        }
    }

    /// Blit another graphics context onto this one
    pub fn blit(&mut self, src: &GraphicsContext, x: i32, y: i32) {
        // Speedup slice 1: clipped row copies instead of
        // per-pixel get/set. A source with no buffer
        // (oversize canvas) reads as zeroes via
        // get_pixel, so that case keeps the old path.
        if src.pixels.is_empty() {
            for sy in 0..src.height {
                for sx in 0..src.width {
                    let color = src.get_pixel(sx, sy);
                    self.set_pixel_i64(x as i64 + sx as i64, y as i64 + sy as i64, color);
                }
            }
            return;
        }
        let dx0 = (x as i64).max(0);
        let dy0 = (y as i64).max(0);
        let dx1 = (x as i64 + src.width as i64).min(self.width as i64);
        let dy1 = (y as i64 + src.height as i64).min(self.height as i64);
        if dx1 <= dx0 || dy1 <= dy0 {
            return;
        }
        self.init_buffer();
        let (dstride, sstride) = (self.width as usize, src.width as usize);
        let run = (dx1 - dx0) as usize;
        for dy in dy0..dy1 {
            let sy = (dy - y as i64) as usize;
            let sx = (dx0 - x as i64) as usize;
            let s = sy * sstride + sx;
            let d = dy as usize * dstride + dx0 as usize;
            if s + run <= src.pixels.len() && d + run <= self.pixels.len() {
                self.pixels[d..d + run].copy_from_slice(&src.pixels[s..s + run]);
            }
        }
    }

    /// Draw text (using bitmap font; i64 cursor/advance --
    /// 8 * scale overflowed u32 for a huge scale).
    pub fn draw_text(&mut self, text: &str, x: i32, y: i32, color: u32, scale: u32) {
        let chars: Vec<char> = text.chars().collect();
        let mut cx = x as i64;
        for i in 0..chars.len() {
            self.draw_char(chars[i], cx, y as i64, color, scale);
            // Saturating (round 24 merge-back, Rattle round
            // 22): a huge text/scale overflowed the i64
            // cursor (wrap to negative in the kernel's
            // overflow-checks=off build, drawing again at
            // the left edge); draw_char clips a saturated
            // cursor off-canvas.
            cx = cx.saturating_add(8 * scale as i64);
        }
    }

    /// Draw single character (scale blocks clipped to the
    /// canvas, so a huge scale costs the visible area only).
    fn draw_char(&mut self, ch: char, x: i64, y: i64, color: u32, scale: u32) {
        let bitmap = get_char_bitmap(ch);
        let scale = scale as i64;
        for row in 0..8i64 {
            for col in 0..8i64 {
                if bitmap[row as usize] & (1 << (7 - col)) != 0 {
                    // Saturating origins (round 24 merge-
                    // back, Rattle round 22): x can be a
                    // saturated text cursor near i64::MAX,
                    // where plain addition overflowed.
                    let px0 = x.saturating_add(col * scale);
                    let py0 = y.saturating_add(row * scale);
                    let px1 = px0.saturating_add(scale).min(self.width as i64);
                    let py1 = py0.saturating_add(scale).min(self.height as i64);
                    for py in py0.max(0)..py1 {
                        for px in px0.max(0)..px1 {
                            self.set_pixel_i64(px, py, color);
                        }
                    }
                }
            }
        }
    }

    /// Get raw pixel buffer
    pub fn pixels(&self) -> &[u32] {
        &self.pixels
    }

    /// Get mutable pixel buffer
    pub fn pixels_mut(&mut self) -> &mut [u32] {
        &mut self.pixels
    }
}

/// Get 8x8 bitmap for character
fn get_char_bitmap(ch: char) -> [u8; 8] {
    // Simple 8x8 font bitmaps for common characters
    match ch {
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        '!' => [0x18, 0x18, 0x18, 0x18, 0x18, 0x00, 0x18, 0x00],
        '"' => [0x66, 0x66, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00],
        '#' => [0x66, 0x66, 0xff, 0x66, 0xff, 0x66, 0x66, 0x00],
        '$' => [0x18, 0x3e, 0x60, 0x3c, 0x06, 0x7c, 0x18, 0x00],
        '%' => [0x62, 0x66, 0x0c, 0x18, 0x30, 0x66, 0x46, 0x00],
        '&' => [0x3c, 0x66, 0x3c, 0x38, 0x67, 0x66, 0x3f, 0x00],
        '\'' => [0x06, 0x0c, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00],
        '(' => [0x0c, 0x18, 0x30, 0x30, 0x30, 0x18, 0x0c, 0x00],
        ')' => [0x30, 0x18, 0x0c, 0x0c, 0x0c, 0x18, 0x30, 0x00],
        '*' => [0x00, 0x66, 0x3c, 0xff, 0x3c, 0x66, 0x00, 0x00],
        '+' => [0x00, 0x18, 0x18, 0x7e, 0x18, 0x18, 0x00, 0x00],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x30],
        '-' => [0x00, 0x00, 0x00, 0x7e, 0x00, 0x00, 0x00, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00],
        '/' => [0x00, 0x03, 0x06, 0x0c, 0x18, 0x30, 0x60, 0x00],
        '0' => [0x3c, 0x66, 0x6e, 0x76, 0x66, 0x66, 0x3c, 0x00],
        '1' => [0x18, 0x18, 0x38, 0x18, 0x18, 0x18, 0x7e, 0x00],
        '2' => [0x3c, 0x66, 0x06, 0x0c, 0x30, 0x60, 0x7e, 0x00],
        '3' => [0x3c, 0x66, 0x06, 0x1c, 0x06, 0x66, 0x3c, 0x00],
        '4' => [0x06, 0x0e, 0x1e, 0x66, 0x7f, 0x06, 0x06, 0x00],
        '5' => [0x7e, 0x60, 0x7c, 0x06, 0x06, 0x66, 0x3c, 0x00],
        '6' => [0x3c, 0x66, 0x60, 0x7c, 0x66, 0x66, 0x3c, 0x00],
        '7' => [0x7e, 0x66, 0x0c, 0x18, 0x18, 0x18, 0x18, 0x00],
        '8' => [0x3c, 0x66, 0x66, 0x3c, 0x66, 0x66, 0x3c, 0x00],
        '9' => [0x3c, 0x66, 0x66, 0x3e, 0x06, 0x66, 0x3c, 0x00],
        ':' => [0x00, 0x00, 0x18, 0x00, 0x00, 0x18, 0x00, 0x00],
        ';' => [0x00, 0x00, 0x18, 0x00, 0x00, 0x18, 0x18, 0x30],
        '<' => [0x0e, 0x18, 0x30, 0x60, 0x30, 0x18, 0x0e, 0x00],
        '=' => [0x00, 0x00, 0x7e, 0x00, 0x7e, 0x00, 0x00, 0x00],
        '>' => [0x70, 0x18, 0x0c, 0x06, 0x0c, 0x18, 0x70, 0x00],
        '?' => [0x3c, 0x66, 0x06, 0x0c, 0x18, 0x00, 0x18, 0x00],
        '@' => [0x3c, 0x66, 0x6e, 0x6e, 0x60, 0x62, 0x3c, 0x00],
        'A' => [0x18, 0x3c, 0x66, 0x7e, 0x66, 0x66, 0x66, 0x00],
        'B' => [0x7c, 0x66, 0x66, 0x7c, 0x66, 0x66, 0x7c, 0x00],
        'C' => [0x3c, 0x66, 0x60, 0x60, 0x60, 0x66, 0x3c, 0x00],
        'D' => [0x78, 0x6c, 0x66, 0x66, 0x66, 0x6c, 0x78, 0x00],
        'E' => [0x7e, 0x60, 0x60, 0x78, 0x60, 0x60, 0x7e, 0x00],
        'F' => [0x7e, 0x60, 0x60, 0x78, 0x60, 0x60, 0x60, 0x00],
        'G' => [0x3c, 0x66, 0x60, 0x6e, 0x66, 0x66, 0x3c, 0x00],
        'H' => [0x66, 0x66, 0x66, 0x7e, 0x66, 0x66, 0x66, 0x00],
        'I' => [0x3c, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3c, 0x00],
        'J' => [0x1e, 0x0c, 0x0c, 0x0c, 0x0c, 0x6c, 0x38, 0x00],
        'K' => [0x66, 0x6c, 0x78, 0x70, 0x78, 0x6c, 0x66, 0x00],
        'L' => [0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x7e, 0x00],
        'M' => [0x63, 0x77, 0x7f, 0x6b, 0x63, 0x63, 0x63, 0x00],
        'N' => [0x66, 0x76, 0x7e, 0x7e, 0x6e, 0x66, 0x66, 0x00],
        'O' => [0x3c, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3c, 0x00],
        'P' => [0x7c, 0x66, 0x66, 0x7c, 0x60, 0x60, 0x60, 0x00],
        'Q' => [0x3c, 0x66, 0x66, 0x66, 0x66, 0x3c, 0x0e, 0x00],
        'R' => [0x7c, 0x66, 0x66, 0x7c, 0x78, 0x6c, 0x66, 0x00],
        'S' => [0x3c, 0x66, 0x60, 0x3c, 0x06, 0x66, 0x3c, 0x00],
        'T' => [0x7e, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00],
        'U' => [0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3c, 0x00],
        'V' => [0x66, 0x66, 0x66, 0x66, 0x66, 0x3c, 0x18, 0x00],
        'W' => [0x63, 0x63, 0x63, 0x6b, 0x7f, 0x77, 0x63, 0x00],
        'X' => [0x66, 0x66, 0x3c, 0x18, 0x3c, 0x66, 0x66, 0x00],
        'Y' => [0x66, 0x66, 0x66, 0x3c, 0x18, 0x18, 0x18, 0x00],
        'Z' => [0x7e, 0x06, 0x0c, 0x18, 0x30, 0x60, 0x7e, 0x00],
        '[' => [0x3c, 0x30, 0x30, 0x30, 0x30, 0x30, 0x3c, 0x00],
        '\\' => [0x00, 0x60, 0x30, 0x18, 0x0c, 0x06, 0x03, 0x00],
        ']' => [0x3c, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x3c, 0x00],
        '^' => [0x00, 0x18, 0x3c, 0x7e, 0x18, 0x18, 0x18, 0x18],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff],
        '`' => [0x0c, 0x18, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00],
        'a' => [0x00, 0x00, 0x3c, 0x06, 0x3e, 0x66, 0x3e, 0x00],
        'b' => [0x00, 0x60, 0x60, 0x7c, 0x66, 0x66, 0x7c, 0x00],
        'c' => [0x00, 0x00, 0x3c, 0x60, 0x60, 0x60, 0x3c, 0x00],
        'd' => [0x00, 0x06, 0x06, 0x3e, 0x66, 0x66, 0x3e, 0x00],
        'e' => [0x00, 0x00, 0x3c, 0x66, 0x7e, 0x60, 0x3c, 0x00],
        'f' => [0x00, 0x0e, 0x18, 0x3e, 0x18, 0x18, 0x18, 0x00],
        'g' => [0x00, 0x00, 0x3e, 0x66, 0x66, 0x3e, 0x06, 0x7c],
        'h' => [0x00, 0x60, 0x60, 0x7c, 0x66, 0x66, 0x66, 0x00],
        'i' => [0x00, 0x18, 0x00, 0x38, 0x18, 0x18, 0x3c, 0x00],
        'j' => [0x00, 0x06, 0x00, 0x06, 0x06, 0x06, 0x06, 0x3c],
        'k' => [0x00, 0x60, 0x60, 0x6c, 0x78, 0x6c, 0x66, 0x00],
        'l' => [0x00, 0x38, 0x18, 0x18, 0x18, 0x18, 0x3c, 0x00],
        'm' => [0x00, 0x00, 0x66, 0x7f, 0x7f, 0x6b, 0x63, 0x00],
        'n' => [0x00, 0x00, 0x7c, 0x66, 0x66, 0x66, 0x66, 0x00],
        'o' => [0x00, 0x00, 0x3c, 0x66, 0x66, 0x66, 0x3c, 0x00],
        'p' => [0x00, 0x00, 0x7c, 0x66, 0x66, 0x7c, 0x60, 0x60],
        'q' => [0x00, 0x00, 0x3e, 0x66, 0x66, 0x3e, 0x06, 0x06],
        'r' => [0x00, 0x00, 0x7c, 0x66, 0x60, 0x60, 0x60, 0x00],
        's' => [0x00, 0x00, 0x3e, 0x60, 0x3c, 0x06, 0x7c, 0x00],
        't' => [0x00, 0x18, 0x7e, 0x18, 0x18, 0x18, 0x0e, 0x00],
        'u' => [0x00, 0x00, 0x66, 0x66, 0x66, 0x66, 0x3e, 0x00],
        'v' => [0x00, 0x00, 0x66, 0x66, 0x66, 0x3c, 0x18, 0x00],
        'w' => [0x00, 0x00, 0x63, 0x6b, 0x7f, 0x3e, 0x36, 0x00],
        'x' => [0x00, 0x00, 0x66, 0x3c, 0x18, 0x3c, 0x66, 0x00],
        'y' => [0x00, 0x00, 0x66, 0x66, 0x66, 0x3e, 0x0c, 0x78],
        'z' => [0x00, 0x00, 0x7e, 0x0c, 0x18, 0x30, 0x7e, 0x00],
        '{' => [0x0c, 0x18, 0x18, 0x30, 0x18, 0x18, 0x0c, 0x00],
        '|' => [0x18, 0x18, 0x18, 0x00, 0x18, 0x18, 0x18, 0x00],
        '}' => [0x30, 0x18, 0x18, 0x0c, 0x18, 0x18, 0x30, 0x00],
        '~' => [0x31, 0x6b, 0x46, 0x00, 0x00, 0x00, 0x00, 0x00],
        _ => [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // Block for unknown chars
    }
}

// Global graphics context
lazy_static! {
    static ref GRAPHICS_CONTEXT: Mutex<Option<GraphicsContext>> = Mutex::new(None);
}

/// Initialize graphics subsystem
pub fn init() {
    println!("[graphics] Initializing graphics subsystem...");
    
    // Create default 1024x768 graphics context
    let ctx = GraphicsContext::new(1024, 768);
    *GRAPHICS_CONTEXT.lock() = Some(ctx);
    
    println!("[graphics] Graphics context created: 1024x768");
    println!("[graphics] Ready for rendering");
}

/// Get graphics context
pub fn context() -> Option<GraphicsContext> {
    GRAPHICS_CONTEXT.lock().clone()
}

/// Set graphics context
pub fn set_context(ctx: GraphicsContext) {
    *GRAPHICS_CONTEXT.lock() = Some(ctx);
}

/// Print graphics info
///
/// TK2-38: the context was created at 1024x768 with a deferred
/// (empty) pixel buffer before the VESA driver knew the real mode,
/// so this used to report "1024x768, 0 KB" while `vesa` reported
/// the live 1280x800 mode. Report the live VESA framebuffer when
/// it is up; fall back to the context otherwise.
pub fn print_info() {
    let vesa = crate::drivers::vesa::driver().lock();
    if vesa.is_initialized() {
        let info = vesa.info();
        println!("Graphics Information:");
        println!("  Resolution: {}x{}", info.width, info.height);
        println!("  Buffer size: {} KB", info.size / 1024);
        return;
    }
    drop(vesa);
    if let Some(ref ctx) = *GRAPHICS_CONTEXT.lock() {
        println!("Graphics Information:");
        println!("  Resolution: {}x{}", ctx.width(), ctx.height());
        if ctx.pixels().is_empty() {
            println!("  Buffer size: 0 KB (not allocated yet)");
        } else {
            println!("  Buffer size: {} KB", ctx.pixels().len().saturating_mul(4) / 1024);
        }
    } else {
        println!("Graphics context not initialized");
    }
}

/// Integer square root (no_std compatible). Counted Newton
/// iteration (round 18; was an unbounded while).
fn integer_sqrt(n: i32) -> i32 {
    integer_sqrt_i64(n as i64) as i32
}

fn integer_sqrt_i64(n: i64) -> i64 {
    if n <= 0 {
        return 0;
    }
    let n = n as u64;
    let mut x = n;
    let mut y = (x + 1) / 2;
    for _step in 0..64 {
        if y >= x {
            break;
        }
        x = y;
        y = (x + n / x) / 2;
    }
    x as i64
}

/// Color utilities
pub mod colors {
    /// RGB to u32 color
    pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
        0xFF000000 | ((b as u32) << 16) | ((g as u32) << 8) | (r as u32)
    }
    
    /// RGBA to u32 color
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> u32 {
        ((a as u32) << 24) | ((b as u32) << 16) | ((g as u32) << 8) | (r as u32)
    }
    
    pub const BLACK: u32 = 0xFF000000;
    pub const WHITE: u32 = 0xFFFFFFFF;
    pub const RED: u32 = 0xFF0000FF;
    pub const GREEN: u32 = 0xFF00FF00;
    pub const BLUE: u32 = 0xFFFF0000;
    pub const YELLOW: u32 = 0xFF00FFFF;
    pub const CYAN: u32 = 0xFFFFFF00;
    pub const MAGENTA: u32 = 0xFFFF00FF;
    pub const GRAY: u32 = 0xFF808080;
    pub const DARK_GRAY: u32 = 0xFF404040;
    pub const LIGHT_GRAY: u32 = 0xFFC0C0C0;
}

impl Clone for GraphicsContext {
    fn clone(&self) -> Self {
        Self {
            width: self.width,
            height: self.height,
            pixels: self.pixels.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Round 24 (Rattle round 22 merge-back): draw_char
    // origins saturate. x can be a saturated draw_text
    // cursor near i64::MAX; plain `x + col * scale` and
    // `px0 + scale` overflowed there (panic with overflow
    // checks, wrap to negative -- drawing at the left
    // edge -- in the kernel's overflow-checks=off build).
    // Run via tests/rattle_round24_host_test.rs --test.
    #[test]
    fn draw_char_origin_saturates() {
        // Type boundaries + halfway points, scale limits.
        for (x, y, scale) in [
            (i64::MAX, 0, u32::MAX),
            (i64::MAX - 5, 0, u32::MAX),
            (i64::MAX - 1, i64::MAX - 1, 1),
            (i64::MIN, 0, u32::MAX),
            (0, i64::MAX, u32::MAX),
            (0, i64::MIN, u32::MAX),
            (i64::MAX / 2, i64::MIN / 2, u32::MAX),
        ] {
            let mut ctx = GraphicsContext::new(16, 16);
            ctx.draw_char('A', x, y, 0xFFFF_FFFF, scale);
            assert!(ctx.pixels().iter().all(|&p| p == 0),
                "off-canvas origin ({x},{y}) scale {scale} drew");
        }
        // Limit-1/limit/limit+1 around the canvas edge at
        // scale 1: char at x=15 draws its left column,
        // x=16 and beyond draw nothing.
        for (x, draws) in [(14i64, true), (15, true), (16, false), (17, false)] {
            let mut ctx = GraphicsContext::new(16, 16);
            ctx.draw_char('#', x, 0, 0xFFFF_FFFF, 1);
            assert_eq!(ctx.pixels().iter().any(|&p| p != 0), draws, "x={x}");
        }
        // Speedup slice 1 regression: row fill/blit
        // clipping at limit-1/limit/limit+1 and seeded
        // random rects vs per-pixel reference.
        let mut seed2 = 0x1234_5678u32;
        let mut rnd = move || { seed2 ^= seed2 << 13; seed2 ^= seed2 >> 17; seed2 ^= seed2 << 5; seed2 };
        for _ in 0..40 {
            let (x, y) = ((rnd() % 24) as i32 - 6, (rnd() % 24) as i32 - 6);
            let (w, h) = (rnd() % 20, rnd() % 20);
            let mut a = GraphicsContext::new(16, 16);
            let mut b = GraphicsContext::new(16, 16);
            a.fill_rect(x, y, w, h, 0xAABBCCDD);
            for py in y..y + h as i32 { for px in x..x + w as i32 {
                if px >= 0 && py >= 0 && px < 16 && py < 16 { b.set_pixel(px as u32, py as u32, 0xAABBCCDD); }
            }}
            assert_eq!(a.pixels(), b.pixels(), "fill {x} {y} {w} {h}");
            let mut src = GraphicsContext::new(8, 8);
            src.fill_rect(0, 0, 8, 8, 0x11223344);
            src.set_pixel(3, 3, 0xFF000000);
            let mut c = GraphicsContext::new(16, 16);
            let mut d = GraphicsContext::new(16, 16);
            c.blit(&src, x, y);
            for sy in 0..8 { for sx in 0..8 {
                let (px, py) = (x + sx, y + sy);
                if px >= 0 && py >= 0 && px < 16 && py < 16 { d.set_pixel(px as u32, py as u32, src.get_pixel(sx as u32, sy as u32)); }
            }}
            assert_eq!(c.pixels(), d.pixels(), "blit {x} {y}");
        }
        // Seeded-random in-range origins draw inside.
        let mut seed = 0x9E37_79B9u32;
        for _ in 0..3 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let x = (seed % 8) as i64;
            let mut ctx = GraphicsContext::new(16, 16);
            ctx.draw_char('A', x, 0, 0xFFFF_FFFF, 1);
            assert!(ctx.pixels().iter().any(|&p| p != 0));
        }
    }
}
