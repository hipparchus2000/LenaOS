// LENAOS-LINK: 86415073-17ea-4caf-ad8f-fe74a8842d7f component=vesa-damage area=vesa-damage mirrored=no
//! Damage tracking for the VESA present path (1.1 slice,
//! 22 Dec 2026; speedup plan slice 3 in
//! docs/SPEEDUP-PLAN.md).
//!
//! Why diff-based: the desktop (and login/setup/PDF)
//! repaint the whole frame into the backbuffer on every
//! `draw()` — wallpaper/clear, windows, dock, cursor —
//! so tracking which primitives wrote where would report
//! full-screen damage every frame and present would copy
//! everything, as before. The pixels that actually
//! changed since the last present are the damage that
//! matters, and they are found here by comparing the
//! backbuffer against a shadow copy of the last
//! presented frame (plain RAM, sequential; the copy it
//! avoids is to the visible framebuffer, MMIO/WC on real
//! hardware). Explicit damage rects cover the other
//! direction: direct-to-framebuffer writes between
//! presents (cursor save/restore on mouse move, login
//! field repaints) make the visible frame differ from
//! the shadow, so the driver notes those rects here and
//! the next present copies them from the backbuffer
//! whether or not the diff sees a change there.
//!
//! Invariant the driver maintains: when `shadow_valid`,
//! shadow == visible framebuffer except inside the
//! noted external-damage rects. `apply_present` copies
//! diff(back, shadow) union external damage to the
//! framebuffer and to the shadow, restoring
//! shadow == framebuffer == backbuffer. Fallbacks to a
//! full present: no shadow (allocation failed), shadow
//! invalid (first present, mode change), external
//! full-screen damage, or damaged area at/above
//! FULL_FALLBACK_NUM/FULL_FALLBACK_DEN of the screen
//! (one bulk copy beats many row spans there; the diff
//! scan also stops early once that much damage is
//! known). Rect sets are capped; past the cap they
//! collapse to their bounding box, which is a superset
//! of the damage, so capping can cost pixels copied but
//! never correctness.
//!
//! Pure core+alloc so tests/damage_host_test.rs can
//! include this file directly and differential-test
//! `apply_present` against a full-redraw reference.

use alloc::vec::Vec;

/// Cap on rects in one present. Past this the set
/// collapses to its bounding box (superset, see above).
pub const MAX_DAMAGE_RECTS: usize = 128;
/// Cap on noted external (direct-write) rects between
/// presents; same bounding-box collapse past the cap.
pub const MAX_EXTERNAL_RECTS: usize = 16;
/// Equal-pixel gap within a row above which changed
/// runs are split into separate rects instead of one
/// span covering the unchanged pixels between them.
pub const RUN_GAP_SPLIT: usize = 64;
/// Full-present fallback at/above this fraction of the
/// screen damaged.
pub const FULL_FALLBACK_NUM: u64 = 3;
pub const FULL_FALLBACK_DEN: u64 = 4;

/// Axis-aligned rectangle, exclusive far edges, always
/// non-empty (x0 < x1, y0 < y1) and clipped to the
/// screen by construction at the noting/diff sites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x0: u32,
    pub y0: u32,
    pub x1: u32,
    pub y1: u32,
}

impl Rect {
    /// Clip (x, y, w, h) to a screen_w x screen_h screen.
    /// i64 throughout with saturating far edges, so
    /// negative origins, zero sizes and huge extents
    /// clip instead of wrapping. None when nothing is
    /// on screen.
    pub fn clipped(x: i64, y: i64, w: i64, h: i64, screen_w: u32, screen_h: u32) -> Option<Rect> {
        let x0 = x.clamp(0, screen_w as i64);
        let y0 = y.clamp(0, screen_h as i64);
        let x1 = x.saturating_add(w).clamp(0, screen_w as i64);
        let y1 = y.saturating_add(h).clamp(0, screen_h as i64);
        if x1 <= x0 || y1 <= y0 {
            return None;
        }
        Some(Rect {
            x0: x0 as u32,
            y0: y0 as u32,
            x1: x1 as u32,
            y1: y1 as u32,
        })
    }

    pub fn area(&self) -> u64 {
        (self.x1 - self.x0) as u64 * (self.y1 - self.y0) as u64
    }

    pub fn union(&self, other: Rect) -> Rect {
        Rect {
            x0: self.x0.min(other.x0),
            y0: self.y0.min(other.y0),
            x1: self.x1.max(other.x1),
            y1: self.y1.max(other.y1),
        }
    }

    /// Overlap or share an edge/corner: merging such
    /// rects into their union adds no unchanged pixels
    /// beyond the notch between them, and keeps the set
    /// pairwise disjoint so areas sum exactly.
    pub fn touches(&self, other: Rect) -> bool {
        self.x0 <= other.x1 && other.x0 <= self.x1 && self.y0 <= other.y1 && other.y0 <= self.y1
    }
}

/// A set of damage rects plus a full-screen flag.
/// Rects are pairwise non-touching (adds merge), so
/// `area()` is exact, not an over-count.
#[derive(Debug, Clone)]
pub struct DamageSet {
    rects: Vec<Rect>,
    full: bool,
    cap: usize,
    /// Times the cap forced a bounding-box collapse.
    pub collapses: u64,
}

impl DamageSet {
    pub const fn new(cap: usize) -> Self {
        Self {
            rects: Vec::new(),
            full: false,
            cap: if cap == 0 { 1 } else { cap },
            collapses: 0,
        }
    }

    pub fn clear(&mut self) {
        self.rects.clear();
        self.full = false;
    }

    pub fn is_empty(&self) -> bool {
        !self.full && self.rects.is_empty()
    }

    pub fn is_full(&self) -> bool {
        self.full
    }

    pub fn rects(&self) -> &[Rect] {
        &self.rects
    }

    pub fn area(&self) -> u64 {
        self.rects.iter().map(|r| r.area()).sum()
    }

    pub fn add_full(&mut self) {
        self.full = true;
        self.rects.clear();
    }

    /// Add a rect, merging with every rect it touches
    /// (the union may touch further rects, hence the
    /// loop). At the cap with no merge available, the
    /// whole set plus the new rect collapses to one
    /// bounding box.
    pub fn add(&mut self, rect: Rect) {
        if self.full {
            return;
        }
        let mut merged = rect;
        let mut i = 0;
        while i < self.rects.len() {
            if merged.touches(self.rects[i]) {
                merged = merged.union(self.rects[i]);
                self.rects.swap_remove(i);
            } else {
                i += 1;
            }
        }
        if self.rects.len() >= self.cap {
            for r in self.rects.drain(..) {
                merged = merged.union(r);
            }
            self.collapses = self.collapses.saturating_add(1);
        }
        self.rects.push(merged);
    }

    pub fn add_all(&mut self, other: &DamageSet) {
        if other.full {
            self.add_full();
            return;
        }
        for r in other.rects.iter() {
            self.add(*r);
        }
    }
}

/// What one present did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresentKind {
    /// Nothing differed and no external damage: the
    /// visible frame already equals the backbuffer.
    Empty,
    /// Only the damaged rects were copied.
    Rects,
    /// Whole frame copied (fallback, see module docs).
    Full,
}

#[derive(Debug, Clone, Copy)]
pub struct PresentStats {
    pub kind: PresentKind,
    pub rects: u32,
    pub pixels: u64,
}

impl PresentStats {
    pub const NONE: PresentStats = PresentStats {
        kind: PresentKind::Empty,
        rects: 0,
        pixels: 0,
    };
}

/// Cumulative present counters (saturating). Basis for
/// the [frame] log fields and `vesa` print_info: pixels
/// copied vs the full-frame baseline over the same
/// presents is the measured saving, not a claim.
#[derive(Debug, Clone, Copy, Default)]
pub struct PresentCounters {
    pub presents: u64,
    pub full_presents: u64,
    pub empty_presents: u64,
    pub rect_presents: u64,
    pub rects_copied: u64,
    pub pixels_copied: u64,
    /// width*height summed over presents: what the old
    /// always-full present would have copied.
    pub pixels_baseline: u64,
    /// External (direct-write) rects noted between
    /// presents, and full-screen external notes.
    pub external_noted: u64,
    pub external_full_noted: u64,
    /// Shadow allocation failures (present stayed full).
    pub shadow_alloc_failures: u64,
}

impl PresentCounters {
    pub const ZERO: PresentCounters = PresentCounters {
        presents: 0,
        full_presents: 0,
        empty_presents: 0,
        rect_presents: 0,
        rects_copied: 0,
        pixels_copied: 0,
        pixels_baseline: 0,
        external_noted: 0,
        external_full_noted: 0,
        shadow_alloc_failures: 0,
    };

    fn record(&mut self, stats: PresentStats, screen_pixels: u64) {
        self.presents = self.presents.saturating_add(1);
        match stats.kind {
            PresentKind::Empty => self.empty_presents = self.empty_presents.saturating_add(1),
            PresentKind::Rects => self.rect_presents = self.rect_presents.saturating_add(1),
            PresentKind::Full => self.full_presents = self.full_presents.saturating_add(1),
        }
        self.rects_copied = self.rects_copied.saturating_add(stats.rects as u64);
        self.pixels_copied = self.pixels_copied.saturating_add(stats.pixels);
        self.pixels_baseline = self.pixels_baseline.saturating_add(screen_pixels);
    }
}

/// Changed runs in one row: (x0, x1) spans of differing
/// pixels, split where the equal gap between changes
/// exceeds RUN_GAP_SPLIT. Caller guarantees the row
/// differs somewhere (slice-equality fast path first).
fn row_runs(back_row: &[u32], shadow_row: &[u32], runs: &mut Vec<(u32, u32)>) {
    runs.clear();
    let mut run_start: Option<usize> = None;
    let mut last_diff = 0usize;
    for x in 0..back_row.len() {
        if back_row[x] != shadow_row[x] {
            match run_start {
                None => run_start = Some(x),
                Some(start) => {
                    if x - last_diff - 1 > RUN_GAP_SPLIT {
                        runs.push((start as u32, last_diff as u32 + 1));
                        run_start = Some(x);
                    }
                }
            }
            last_diff = x;
        }
    }
    if let Some(start) = run_start {
        runs.push((start as u32, last_diff as u32 + 1));
    }
}

/// Diff back vs shadow into `out` as merged rects:
/// per-row changed runs, extended vertically while the
/// next row has a run with identical x-span (solid
/// regions — windows, shadows, text blocks — become
/// single rects). Returns false when the damaged area
/// reached the full-present threshold mid-scan, so the
/// caller falls back to a full copy without scanning
/// the rest of the frame; `out` is then incomplete and
/// must not be used for a rect present.
fn diff_into(
    back: &[u32],
    shadow: &[u32],
    width: usize,
    height: usize,
    out: &mut DamageSet,
    open: &mut Vec<Rect>,
    next_open: &mut Vec<Rect>,
    runs: &mut Vec<(u32, u32)>,
) -> bool {
    let screen_pixels = (width as u64).saturating_mul(height as u64);
    let threshold = screen_pixels.saturating_mul(FULL_FALLBACK_NUM) / FULL_FALLBACK_DEN;
    open.clear();
    for y in 0..height {
        let row = y * width;
        let back_row = &back[row..row + width];
        let shadow_row = &shadow[row..row + width];
        if back_row == shadow_row {
            for r in open.drain(..) {
                out.add(r);
            }
            continue;
        }
        row_runs(back_row, shadow_row, runs);
        // Match runs against rects open from the row
        // above with the identical x-span; unmatched
        // opens close, unmatched runs open new rects.
        next_open.clear();
        for &(x0, x1) in runs.iter() {
            if let Some(pos) = open.iter().position(|r| r.x0 == x0 && r.x1 == x1) {
                let mut r = open.swap_remove(pos);
                r.y1 = y as u32 + 1;
                next_open.push(r);
            } else {
                next_open.push(Rect {
                    x0,
                    y0: y as u32,
                    x1,
                    y1: y as u32 + 1,
                });
            }
        }
        for r in open.drain(..) {
            out.add(r);
        }
        core::mem::swap(open, next_open);
        // Open rects count too: a solid full-screen
        // change is one open rect until the last row,
        // and the early exit must still fire.
        let known = out.area() + open.iter().map(|r| r.area()).sum::<u64>();
        if known >= threshold && threshold > 0 {
            return false;
        }
    }
    for r in open.drain(..) {
        out.add(r);
    }
    !(out.area() >= threshold && threshold > 0)
}

/// Copy one rect's rows from back to fb (pitch in u32s)
/// and, when a shadow is present, to the shadow too.
fn copy_rect(
    back: &[u32],
    shadow: Option<&mut [u32]>,
    fb: &mut [u32],
    fb_pitch: usize,
    width: usize,
    rect: Rect,
) {
    let run = (rect.x1 - rect.x0) as usize;
    let mut shadow = shadow;
    for y in rect.y0..rect.y1 {
        let src = y as usize * width + rect.x0 as usize;
        let dst = y as usize * fb_pitch + rect.x0 as usize;
        fb[dst..dst + run].copy_from_slice(&back[src..src + run]);
        if let Some(sh) = shadow.as_deref_mut() {
            sh[src..src + run].copy_from_slice(&back[src..src + run]);
        }
    }
}

/// Present `back` (width*height) to `fb` (fb_pitch u32s
/// per row, at least width), copying only damaged
/// rects when a valid shadow is supplied. `external`
/// holds noted direct-write damage and is cleared.
/// `scratch`/`open`/`runs` are caller-owned work areas
/// reused across presents so the steady state does not
/// allocate. Returns what was copied; counters record
/// it against the full-frame baseline.
///
/// Caller contract: back.len() == width*height;
/// shadow, when Some and valid, equals fb outside the
/// external rects; fb covers fb_pitch*height. A None
/// or invalid shadow is signalled by the caller noting
/// external full damage, which forces the full path
/// and re-syncs the shadow when one exists.
#[allow(clippy::too_many_arguments)]
pub fn apply_present(
    back: &[u32],
    mut shadow: Option<&mut [u32]>,
    fb: &mut [u32],
    fb_pitch: usize,
    width: u32,
    height: u32,
    external: &mut DamageSet,
    scratch: &mut DamageSet,
    open: &mut Vec<Rect>,
    next_open: &mut Vec<Rect>,
    runs: &mut Vec<(u32, u32)>,
    counters: &mut PresentCounters,
) -> PresentStats {
    let (w, h) = (width as usize, height as usize);
    let screen_pixels = (width as u64).saturating_mul(height as u64);
    let shadow_ok = matches!(&shadow, Some(sh) if sh.len() == w * h);
    let mut full = external.is_full() || !shadow_ok || w == 0 || h == 0;

    scratch.clear();
    if !full {
        // shadow_ok checked above; the None arm is
        // unreachable but keeps this panic-free.
        let diff_complete = match shadow.as_deref() {
            Some(sh) => diff_into(back, sh, w, h, scratch, open, next_open, runs),
            None => false,
        };
        if !diff_complete {
            full = true;
        } else {
            scratch.add_all(external);
            let area = scratch.area();
            if area.saturating_mul(FULL_FALLBACK_DEN)
                >= screen_pixels.saturating_mul(FULL_FALLBACK_NUM)
                && screen_pixels > 0
            {
                full = true;
            }
        }
    }
    external.clear();

    let stats = if full {
        if fb_pitch == w {
            fb[..w * h].copy_from_slice(back);
        } else {
            for y in 0..h {
                fb[y * fb_pitch..y * fb_pitch + w].copy_from_slice(&back[y * w..y * w + w]);
            }
        }
        if let Some(sh) = shadow.as_deref_mut() {
            if sh.len() == w * h {
                sh.copy_from_slice(back);
            }
        }
        PresentStats {
            kind: PresentKind::Full,
            rects: 1,
            pixels: screen_pixels,
        }
    } else if scratch.is_empty() {
        PresentStats::NONE
    } else {
        let mut pixels = 0u64;
        let rects = scratch.rects().len() as u32;
        for i in 0..scratch.rects().len() {
            let rect = scratch.rects()[i];
            pixels = pixels.saturating_add(rect.area());
            copy_rect(back, shadow.as_deref_mut(), fb, fb_pitch, w, rect);
        }
        PresentStats {
            kind: PresentKind::Rects,
            rects,
            pixels,
        }
    };
    counters.record(stats, screen_pixels);
    stats
}
