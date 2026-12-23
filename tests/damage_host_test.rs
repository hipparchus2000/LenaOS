//! Host differential test for VESA damage tracking
//! (`kernel/src/common/drivers/vesa/damage.rs`, 1.1
//! slice 22 Dec 2026, speedup plan slice 3).
//!
//! Compiles standalone, no cargo / no kernel build:
//!   rustc -O --edition 2021 tests/damage_host_test.rs -o /tmp/damage_host_test
//!   /tmp/damage_host_test
//!
//! The reference is the old present: copy the whole
//! backbuffer to the framebuffer. Every scenario runs
//! `apply_present` on one framebuffer and the reference
//! on another (same starting contents, including
//! direct-write scribbles between presents) and asserts
//! bit-exact equality, plus the shadow invariant
//! shadow == backbuffer after present. Covers seeded
//! random frame sequences at several sizes/pitches,
//! external damage (noted rects, full, cap collapse),
//! no-shadow and invalid-shadow full fallback, the
//! 3/4-area fallback boundary (limit-1/limit/limit+1),
//! run-gap split boundary, rect clip/union/touch
//! boundaries, and exact counter values on a scripted
//! sequence.

extern crate alloc;

#[path = "../kernel/src/common/drivers/vesa/damage.rs"]
mod damage;

use damage::{
    apply_present, DamageSet, PresentCounters, PresentKind, Rect, MAX_DAMAGE_RECTS,
    MAX_EXTERNAL_RECTS, RUN_GAP_SPLIT,
};

static mut CHECKS: usize = 0;

macro_rules! check {
    ($cond:expr, $msg:expr) => {{
        unsafe { CHECKS += 1 };
        if !$cond {
            panic!("CHECK FAILED ({}): {}", unsafe { CHECKS }, $msg);
        }
    }};
}

/// Deterministic PRNG (xorshift64*) so failures reproduce.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pixel(&mut self) -> u32 {
        0xFF00_0000 | (self.next() as u32 & 0x00FF_FFFF)
    }
}

/// One simulated display: backbuffer, shadow, visible
/// framebuffer with pitch, external damage, counters,
/// and a reference framebuffer presented the old way.
struct Sim {
    w: u32,
    h: u32,
    pitch: usize,
    back: Vec<u32>,
    shadow: Option<Vec<u32>>,
    shadow_valid: bool,
    fb: Vec<u32>,
    fb_ref: Vec<u32>,
    external: DamageSet,
    scratch: DamageSet,
    open: Vec<Rect>,
    next_open: Vec<Rect>,
    runs: Vec<(u32, u32)>,
    counters: PresentCounters,
}

impl Sim {
    fn new(w: u32, h: u32, pitch_pad: usize, with_shadow: bool) -> Self {
        let pitch = w as usize + pitch_pad;
        // Poison padding so pitch handling is visible:
        // present must never write the pad columns.
        let mut fb = vec![0xDEAD_BEEF; pitch * h as usize];
        for y in 0..h as usize {
            for x in 0..w as usize {
                fb[y * pitch + x] = 0xFF10_1010;
            }
        }
        Self {
            w,
            h,
            pitch,
            back: vec![0; (w * h) as usize],
            shadow: if with_shadow {
                Some(vec![0; (w * h) as usize])
            } else {
                None
            },
            shadow_valid: false,
            fb_ref: fb.clone(),
            fb,
            external: DamageSet::new(MAX_EXTERNAL_RECTS),
            scratch: DamageSet::new(MAX_DAMAGE_RECTS),
            open: Vec::new(),
            next_open: Vec::new(),
            runs: Vec::new(),
            counters: PresentCounters::default(),
        }
    }

    /// Mirror of the driver contract: invalid/absent
    /// shadow notes external full damage before present.
    fn present(&mut self) -> damage::PresentStats {
        if self.shadow.is_none() || !self.shadow_valid {
            self.external.add_full();
        }
        let stats = apply_present(
            &self.back,
            self.shadow.as_deref_mut(),
            &mut self.fb,
            self.pitch,
            self.w,
            self.h,
            &mut self.external,
            &mut self.scratch,
            &mut self.open,
            &mut self.next_open,
            &mut self.runs,
            &mut self.counters,
        );
        if self.shadow.is_some() {
            self.shadow_valid = true;
        }
        // Reference: old always-full present.
        for y in 0..self.h as usize {
            let dst = y * self.pitch;
            let src = y * self.w as usize;
            self.fb_ref[dst..dst + self.w as usize]
                .copy_from_slice(&self.back[src..src + self.w as usize]);
        }
        check!(self.fb == self.fb_ref, "fb bit-exact vs full present");
        if let Some(sh) = &self.shadow {
            check!(sh == &self.back, "shadow == backbuffer after present");
        }
        check!(self.external.is_empty(), "external cleared by present");
        stats
    }

    /// Direct-to-framebuffer write between presents,
    /// noted as external damage (cursor restore, login
    /// fields). Scribbles both framebuffers identically.
    fn scribble(&mut self, x: i64, y: i64, w: i64, h: i64, colour: u32, rng: &mut Rng) {
        if let Some(r) = Rect::clipped(x, y, w, h, self.w, self.h) {
            for py in r.y0..r.y1 {
                for px in r.x0..r.x1 {
                    let c = if colour == 0 { rng.pixel() } else { colour };
                    self.fb[py as usize * self.pitch + px as usize] = c;
                    self.fb_ref[py as usize * self.pitch + px as usize] = c;
                }
            }
            self.external.add(r);
            self.counters.external_noted += 1;
        }
    }

    fn fill_back(&mut self, x: i64, y: i64, w: i64, h: i64, colour: u32) {
        if let Some(r) = Rect::clipped(x, y, w, h, self.w, self.h) {
            for py in r.y0..r.y1 {
                for px in r.x0..r.x1 {
                    self.back[py as usize * self.w as usize + px as usize] = colour;
                }
            }
        }
    }
}

fn test_rect_boundaries() {
    // Clip: limit-1 / limit / limit+1 on every edge,
    // zero and negative sizes, huge extents.
    let s = (100u32, 80u32);
    check!(Rect::clipped(0, 0, 100, 80, s.0, s.1).unwrap().area() == 8000, "full clip");
    check!(Rect::clipped(-1, -1, 2, 2, s.0, s.1)
        == Some(Rect { x0: 0, y0: 0, x1: 1, y1: 1 }), "clip top-left 1px");
    check!(Rect::clipped(99, 79, 2, 2, s.0, s.1)
        == Some(Rect { x0: 99, y0: 79, x1: 100, y1: 80 }), "clip bottom-right 1px");
    check!(Rect::clipped(100, 0, 1, 1, s.0, s.1).is_none(), "x == width is off");
    check!(Rect::clipped(0, 80, 1, 1, s.0, s.1).is_none(), "y == height is off");
    check!(Rect::clipped(-5, 0, 5, 5, s.0, s.1).is_none(), "ends exactly at 0 is off");
    check!(Rect::clipped(-5, 0, 6, 5, s.0, s.1).unwrap().area() == 5, "1px sliver in");
    check!(Rect::clipped(10, 10, 0, 5, s.0, s.1).is_none(), "zero width");
    check!(Rect::clipped(10, 10, 5, 0, s.0, s.1).is_none(), "zero height");
    check!(Rect::clipped(10, 10, -3, 5, s.0, s.1).is_none(), "negative width");
    check!(Rect::clipped(i64::MIN / 2, i64::MIN / 2, i64::MAX, i64::MAX, s.0, s.1)
        .unwrap().area() == 8000, "huge extent saturates to screen");
    check!(Rect::clipped(i64::MAX / 2, 0, i64::MAX / 2, 5, s.0, s.1).is_none(),
        "huge origin off screen, no wrap");
    check!(Rect::clipped(0, 0, 1, 1, 0, 0).is_none(), "zero screen");
    check!(Rect::clipped(0, 0, 1, 1, 1, 1).unwrap().area() == 1, "1x1 screen");

    // Touch/union: shared edge and corner touch, 1px
    // gap does not; containment touches.
    let a = Rect { x0: 10, y0: 10, x1: 20, y1: 20 };
    check!(a.touches(Rect { x0: 20, y0: 10, x1: 30, y1: 20 }), "edge touch");
    check!(a.touches(Rect { x0: 20, y0: 20, x1: 30, y1: 30 }), "corner touch");
    check!(!a.touches(Rect { x0: 21, y0: 10, x1: 30, y1: 20 }), "1px gap no touch");
    check!(a.touches(Rect { x0: 12, y0: 12, x1: 15, y1: 15 }), "contained touches");
    check!(a.union(Rect { x0: 5, y0: 25, x1: 15, y1: 30 })
        == Rect { x0: 5, y0: 10, x1: 20, y1: 30 }, "union bbox");

    // Set merging: chain merge through a bridge rect,
    // disjoint rects stay separate, area exact.
    let mut set = DamageSet::new(8);
    set.add(Rect { x0: 0, y0: 0, x1: 10, y1: 10 });
    set.add(Rect { x0: 30, y0: 0, x1: 40, y1: 10 });
    check!(set.rects().len() == 2 && set.area() == 200, "disjoint stay separate");
    set.add(Rect { x0: 10, y0: 0, x1: 30, y1: 10 });
    check!(set.rects().len() == 1 && set.area() == 400, "bridge merges chain");
    set.add(Rect { x0: 5, y0: 5, x1: 6, y1: 6 });
    check!(set.rects().len() == 1 && set.area() == 400, "contained add is absorbed");

    // Cap collapse: cap+1 disjoint rects collapse to
    // one bounding box (superset), counted.
    let mut set = DamageSet::new(4);
    for i in 0..4u32 {
        set.add(Rect { x0: i * 100, y0: 0, x1: i * 100 + 10, y1: 10 });
    }
    check!(set.rects().len() == 4 && set.collapses == 0, "at cap, no collapse yet");
    set.add(Rect { x0: 1000, y0: 50, x1: 1010, y1: 60 });
    check!(set.rects().len() == 1 && set.collapses == 1, "cap+1 collapses to bbox");
    check!(set.rects()[0] == Rect { x0: 0, y0: 0, x1: 1010, y1: 60 }, "bbox covers all");

    // Full flag absorbs adds; clear resets.
    set.add_full();
    check!(set.is_full() && set.rects().is_empty(), "add_full");
    set.add(Rect { x0: 0, y0: 0, x1: 1, y1: 1 });
    check!(set.is_full() && set.rects().is_empty(), "add after full absorbed");
    set.clear();
    check!(set.is_empty(), "clear");
    println!("rect boundaries ok");
}

fn test_scripted_counters() {
    // 100x80, pitch pad 7. Frame 1 full (invalid
    // shadow), frame 2 identical (empty), frame 3 one
    // 10x5 window change (rects, 50 px), frame 4
    // external scribble only (rects, scribble area),
    // frame 5 everything changes (full fallback).
    let mut sim = Sim::new(100, 80, 7, true);
    let mut rng = Rng(0x1234_5678_9ABC_DEF0);
    sim.fill_back(0, 0, 100, 80, 0xFF20_4060);
    let st = sim.present();
    check!(st.kind == PresentKind::Full && st.pixels == 8000, "first present full");
    let st = sim.present();
    check!(st.kind == PresentKind::Empty && st.pixels == 0, "identical frame empty");
    sim.fill_back(10, 10, 10, 5, 0xFFFF_0000);
    let st = sim.present();
    check!(st.kind == PresentKind::Rects && st.rects == 1 && st.pixels == 50,
        "one window rect, exact pixels");
    sim.scribble(50, 50, 8, 8, 0xFF00_FF00, &mut rng);
    let st = sim.present();
    check!(st.kind == PresentKind::Rects && st.pixels == 64,
        "external-only damage copied from backbuffer");
    for p in sim.back.iter_mut() {
        *p = rng.pixel();
    }
    let st = sim.present();
    check!(st.kind == PresentKind::Full && st.pixels == 8000, "all-change full fallback");
    let c = sim.counters;
    check!(c.presents == 5 && c.full_presents == 2 && c.empty_presents == 1
        && c.rect_presents == 2, "counter kinds exact");
    check!(c.pixels_copied == 8000 + 0 + 50 + 64 + 8000, "pixels copied exact");
    check!(c.pixels_baseline == 5 * 8000, "baseline exact");
    check!(c.rects_copied == 1 + 0 + 1 + 1 + 1, "rects copied exact");
    println!("scripted counters ok: copied {} of baseline {} px",
        c.pixels_copied, c.pixels_baseline);
}

fn test_fallback_threshold() {
    // 100x100 = 10000 px, threshold 7500. Changed area
    // limit-1 stays rects, limit and limit+1 go full.
    for (changed_rows, want) in [
        (74u32, PresentKind::Rects), // 7400 < 7500
        (75, PresentKind::Full),     // 7500 == threshold
        (76, PresentKind::Full),     // 7600 > threshold
    ] {
        let mut sim = Sim::new(100, 100, 0, true);
        sim.fill_back(0, 0, 100, 100, 0xFF11_1111);
        sim.present();
        sim.fill_back(0, 0, 100, changed_rows as i64, 0xFF22_2222);
        let st = sim.present();
        check!(st.kind == want, "threshold boundary rows");
        if want == PresentKind::Rects {
            check!(st.pixels == 7400 && st.rects == 1, "74 rows one rect");
        }
    }
    // External damage alone can push past threshold:
    // diff 7000 (rects alone) + external 1000 disjoint
    // rows = 8000 >= 7500 -> full.
    let mut sim = Sim::new(100, 100, 0, true);
    let mut rng = Rng(7);
    sim.fill_back(0, 0, 100, 100, 0xFF11_1111);
    sim.present();
    sim.fill_back(0, 0, 100, 70, 0xFF22_2222);
    sim.scribble(0, 90, 100, 10, 0xFF33_3333, &mut rng);
    let st = sim.present();
    check!(st.kind == PresentKind::Full, "diff+external over threshold full");
    // External full note forces full even with no diff.
    let mut sim = Sim::new(100, 100, 0, true);
    sim.fill_back(0, 0, 100, 100, 0xFF11_1111);
    sim.present();
    sim.external.add_full();
    let st = sim.present();
    check!(st.kind == PresentKind::Full, "external full forces full");
    println!("fallback threshold ok");
}

fn test_run_gap() {
    // Two changed pixels in one row: equal gap ==
    // RUN_GAP_SPLIT stays one span; gap+1 splits.
    for (gap, want_rects, want_px) in [
        (RUN_GAP_SPLIT, 1u32, (RUN_GAP_SPLIT + 2) as u64),
        (RUN_GAP_SPLIT + 1, 2, 2),
    ] {
        let w = (gap + 10) as u32;
        let mut sim = Sim::new(w, 4, 0, true);
        sim.fill_back(0, 0, w as i64, 4, 0xFF11_1111);
        sim.present();
        sim.back[1 * w as usize + 2] = 0xFFFF_FFFF;
        sim.back[1 * w as usize + 2 + gap + 1] = 0xFFFF_FFFF;
        let st = sim.present();
        check!(st.kind == PresentKind::Rects && st.rects == want_rects
            && st.pixels == want_px, "run gap boundary");
    }
    println!("run gap ok");
}

fn test_no_shadow() {
    // No shadow (alloc failed): every present full,
    // still bit-exact, counters honest.
    let mut sim = Sim::new(64, 48, 3, false);
    let mut rng = Rng(99);
    for frame in 0..10 {
        sim.fill_back(0, 0, 64, 48, 0xFF10_0000 + frame);
        sim.scribble(5, 5, 10, 10, 0, &mut rng);
        let st = sim.present();
        check!(st.kind == PresentKind::Full && st.pixels == 64 * 48,
            "no shadow always full");
    }
    check!(sim.counters.full_presents == 10, "no-shadow counters");
    println!("no shadow ok");
}

/// Seeded random frame sequences: full repaint each
/// frame (desktop pattern: background + random windows
/// + text-like speckles + cursor), direct scribbles
/// between presents, occasional full-screen change,
/// mode-change style shadow invalidation. Bit-exact
/// vs full present every frame (asserted in Sim).
fn test_random_sequences() {
    let mut total_rect_px = 0u64;
    let mut total_baseline = 0u64;
    for &(w, h, pad) in &[(1280u32, 800u32, 0usize), (640, 480, 13), (100, 80, 1),
        (17, 11, 0), (1, 1, 0), (2, 3, 5), (333, 257, 64)] {
        let mut sim = Sim::new(w, h, pad, true);
        let mut rng = Rng(0xD15E_A5E0 ^ ((w as u64) << 32) ^ h as u64);
        // Persistent windows that drift, as on a real
        // desktop; background changes only occasionally
        // (wallpaper switch), so most frames damage a
        // fraction of the screen and some damage all.
        let mut windows: Vec<(i64, i64, i64, i64, u32)> = (0..4)
            .map(|_| (
                rng.below(w as usize) as i64 - 10,
                rng.below(h as usize) as i64 - 10,
                rng.below(w as usize / 2 + 2) as i64,
                rng.below(h as usize / 2 + 2) as i64,
                rng.pixel(),
            ))
            .collect();
        for frame in 0..60 {
            // Whole-frame repaint into backbuffer.
            let bg = 0xFF20_0000 + ((frame / 15) as u32 % 3);
            sim.fill_back(0, 0, w as i64, h as i64, bg);
            for win in windows.iter_mut() {
                if rng.below(3) == 0 {
                    win.0 += rng.below(21) as i64 - 10;
                    win.1 += rng.below(21) as i64 - 10;
                }
                if rng.below(10) == 0 {
                    win.4 = rng.pixel();
                }
                sim.fill_back(win.0, win.1, win.2, win.3, win.4);
            }
            // Text-like speckles; frame 20 is a speckle
            // storm past the rect cap (bbox collapse).
            let speckles = if frame == 20 { 2000 } else { rng.below(200) };
            for _ in 0..speckles {
                let x = rng.below(w as usize);
                let y = rng.below(h as usize);
                sim.back[y * w as usize + x] = rng.pixel();
            }
            // Cursor block somewhere.
            let cx = rng.below(w as usize) as i64;
            let cy = rng.below(h as usize) as i64;
            sim.fill_back(cx, cy, 12, 19, 0xFFFF_FFFF);
            // Direct writes between presents.
            for _ in 0..rng.below(3) {
                let x = rng.below(w as usize + 20) as i64 - 10;
                let y = rng.below(h as usize + 20) as i64 - 10;
                sim.scribble(x, y, 16, 16, 0, &mut rng);
            }
            if frame == 30 {
                // Shadow invalidation (mode change):
                // next present must be full.
                sim.shadow_valid = false;
            }
            if frame == 45 {
                for p in sim.back.iter_mut() {
                    *p = rng.pixel();
                }
            }
            sim.present();
        }
        total_rect_px += sim.counters.pixels_copied;
        total_baseline += sim.counters.pixels_baseline;
        println!("random {}x{} pad {}: presents {} full {} rect {} empty {} copied {} / baseline {} px",
            w, h, pad, sim.counters.presents, sim.counters.full_presents,
            sim.counters.rect_presents, sim.counters.empty_presents,
            sim.counters.pixels_copied, sim.counters.pixels_baseline);
    }
    check!(total_rect_px < total_baseline, "random sequences copy less than baseline");
}

/// Desktop-shaped steady state: identical frame except
/// a clock field and cursor move each present; the
/// copied pixels must be a small fraction of the frame.
fn test_desktop_steady_state() {
    let (w, h) = (1280u32, 800u32);
    let mut sim = Sim::new(w, h, 0, true);
    let mut rng = Rng(0xC10C);
    // Static desktop: wallpaper gradient-ish bands,
    // menu bar, window, dock.
    for y in 0..h {
        sim.fill_back(0, y as i64, w as i64, 1, 0xFF20_0000 + y);
    }
    sim.fill_back(0, 0, w as i64, 28, 0xFF16_222F);
    sim.fill_back(140, 60, 1000, 700, 0xFFFF_FFFF);
    sim.fill_back(440, 740, 400, 52, 0xFF0A_1119);
    let base = sim.back.clone();
    sim.present();
    let mut copied = 0u64;
    for frame in 0..30 {
        sim.back.copy_from_slice(&base);
        // Clock digits change in the menu bar.
        sim.fill_back(1150, 6, 90, 16, 0xFF16_222F);
        for _ in 0..40 {
            let x = 1150 + rng.below(90);
            let y = 6 + rng.below(16);
            sim.back[y * w as usize + x] = 0xFFFF_FFFF;
        }
        // Cursor at a new position; old position was
        // restored by direct write + noted (mouse move).
        let cx = 200 + frame * 20;
        sim.fill_back(cx, 300, 12, 19, 0xFF00_0000);
        if frame > 0 {
            sim.scribble(cx - 20, 300, 12, 19, 0xFFFF_FFFF, &mut rng);
        }
        let st = sim.present();
        check!(st.kind == PresentKind::Rects, "steady state rect present");
        copied += st.pixels;
    }
    let per_frame = copied / 30;
    println!("desktop steady state: {} px/frame of {} ({:.2}%)",
        per_frame, w * h, per_frame as f64 * 100.0 / (w * h) as f64);
    check!(per_frame < (w * h) as u64 / 50, "steady state copies <2% of frame");
}

fn main() {
    test_rect_boundaries();
    test_scripted_counters();
    test_fallback_threshold();
    test_run_gap();
    test_no_shadow();
    test_random_sequences();
    test_desktop_steady_state();
    println!("PASS: damage host test ({} checks)", unsafe { CHECKS });
}
