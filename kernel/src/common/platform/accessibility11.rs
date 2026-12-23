// LENAOS-LINK: c1914b7d-43b1-4d36-b633-a27ebff9b96d component=accessibility-queue-theme-magnifier area=accessibility mirrored=no
//! LenaOS 1.1 accessibility core (pure logic, host-tested in
//! `tests/services11_host_test.rs`): the screen-reader
//! announcement queue, contrast themes and fractional
//! magnification. The stateful wiring (statics, settings.cfg,
//! speech/braille output) stays in `accessibility.rs` /
//! `platform::mod`; everything here is deterministic and
//! allocation-bounded so it can be proved/tested off-target.
//!
//! What was here before 1.1: a boolean high-contrast flag, an
//! integer 1-4x magnifier, and announcements spoken the
//! instant they were raised (a burst of notifications talked
//! over window changes, and repeats repeated). This module
//! adds: polite/assertive/alert queueing with coalescing and
//! stale-polite eviction, four contrast themes with a real
//! palette each, and magnification in half steps 1.0-4.0x.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

// ======================= announcement queue =======================

/// ARIA-style live-region politeness. `Polite` waits its turn
/// (notifications, status), `Assertive` interrupts the polite
/// backlog (window/menu focus — stale by the time it would be
/// spoken), `Alert` clears everything (errors the user must
/// hear now).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Priority {
    Polite = 0,
    Assertive = 1,
    Alert = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    pub kind: String,
    pub text: String,
    pub priority: Priority,
    /// How many identical announcements coalesced into this one.
    pub repeat: u32,
    pub seq: u64,
}

impl Announcement {
    pub fn spoken(&self) -> String {
        if self.repeat > 1 {
            format!("{}: {} ({} times)", self.kind, self.text, self.repeat)
        } else {
            format!("{}: {}", self.kind, self.text)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PushOutcome {
    Queued,
    /// Identical announcement already queued; repeat bumped.
    Coalesced,
    /// Queued after evicting `n` stale/lower announcements.
    QueuedEvicting(usize),
    /// Queue full of equal/higher priority; incoming dropped.
    DroppedIncoming,
}

pub const QUEUE_CAP: usize = 16;
pub const ANNOUNCE_TEXT_CAP: usize = 240;
/// Kind ("Window", "Notification", ...) cap. Kind was
/// uncapped: a 100k-char window title allocated 100k in
/// the queue and the spoken line (slice-D pen test).
pub const ANNOUNCE_KIND_CAP: usize = 32;

/// Announcement text/kind reaches the serial log, speech
/// and braille: controls (newline, CR, ESC) become '?'
/// so a window title cannot forge a [reader-announce]
/// log line or inject terminal escapes.
pub fn sanitize_announce(s: &str, cap: usize) -> String {
    s.chars()
        .take(cap)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

#[derive(Clone, Debug, Default)]
pub struct AnnounceQueue {
    items: Vec<Announcement>,
    next_seq: u64,
    pub dropped: u64,
    pub coalesced: u64,
    pub evicted: u64,
}

impl AnnounceQueue {
    pub fn new() -> Self {
        Self::default()
    }
    /// Const empty queue for statics.
    pub const fn empty_const() -> Self {
        AnnounceQueue {
            items: Vec::new(),
            next_seq: 0,
            dropped: 0,
            coalesced: 0,
            evicted: 0,
        }
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn clear(&mut self) -> usize {
        let n = self.items.len();
        self.items.clear();
        n
    }
    pub fn peek(&self) -> Option<&Announcement> {
        self.items.first()
    }
    pub fn snapshot(&self) -> Vec<Announcement> {
        self.items.clone()
    }

    pub fn push(&mut self, kind: &str, text: &str, priority: Priority) -> PushOutcome {
        let kind_owned = sanitize_announce(kind, ANNOUNCE_KIND_CAP);
        let kind = if kind_owned.trim().is_empty() {
            "Announcement"
        } else {
            kind_owned.as_str()
        };
        let text: String = sanitize_announce(text, ANNOUNCE_TEXT_CAP);
        // Coalesce an identical queued announcement (same kind,
        // text and priority): "Notification: mail" x5 is one
        // utterance with a count, not five.
        if let Some(existing) = self
            .items
            .iter_mut()
            .find(|a| a.kind == kind && a.text == text && a.priority == priority)
        {
            existing.repeat = existing.repeat.saturating_add(1);
            self.coalesced = self.coalesced.saturating_add(1);
            return PushOutcome::Coalesced;
        }
        let mut evicted = 0usize;
        match priority {
            Priority::Alert => {
                evicted = self.items.len();
                self.items.clear();
            }
            Priority::Assertive => {
                // Polite items queued before a focus change
                // describe a screen the user has left.
                let before = self.items.len();
                self.items.retain(|a| a.priority != Priority::Polite);
                evicted = before - self.items.len();
            }
            Priority::Polite => {}
        }
        if self.items.len() >= QUEUE_CAP {
            // Evict the oldest strictly-lower-priority item; if
            // there is none and we are assertive/alert, evict
            // the oldest assertive (newest focus wins). A
            // polite arrival to a full assertive queue drops.
            let victim = self
                .items
                .iter()
                .position(|a| a.priority < priority)
                .or_else(|| {
                    if priority == Priority::Polite {
                        None
                    } else {
                        self.items.iter().position(|a| a.priority == priority)
                    }
                });
            match victim {
                Some(i) => {
                    self.items.remove(i);
                    evicted += 1;
                }
                None => {
                    self.dropped = self.dropped.saturating_add(1);
                    self.evicted = self.evicted.saturating_add(evicted as u64);
                    return PushOutcome::DroppedIncoming;
                }
            }
        }
        self.next_seq = self.next_seq.saturating_add(1);
        let ann = Announcement {
            kind: kind.to_string(),
            text,
            priority,
            repeat: 1,
            seq: self.next_seq,
        };
        // Insert behind all queued items of >= priority (FIFO
        // within a priority, assertive ahead of polite).
        let at = self
            .items
            .iter()
            .position(|a| a.priority < priority)
            .unwrap_or(self.items.len());
        self.items.insert(at, ann);
        self.evicted = self.evicted.saturating_add(evicted as u64);
        if evicted > 0 {
            PushOutcome::QueuedEvicting(evicted)
        } else {
            PushOutcome::Queued
        }
    }

    pub fn pop_next(&mut self) -> Option<Announcement> {
        if self.items.is_empty() {
            None
        } else {
            Some(self.items.remove(0))
        }
    }
}

// ======================= contrast themes =======================

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ContrastTheme {
    Normal,
    /// Yellow on black (the pre-1.1 high-contrast palette).
    HighDark,
    /// Black on white/yellow — for users who find light text
    /// on black halates.
    HighLight,
    /// White on black, no yellow (photophobia / OLED).
    Inverted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    pub menu_bar_bg: u32,
    pub menu_bar_text: u32,
    pub dock_bg: u32,
    pub dock_border: u32,
    pub icon_bg: u32,
    pub desktop_bg: u32,
    pub window_bg: u32,
    pub window_title: u32,
    pub text: u32,
    pub text_on_dark: u32,
}

impl ContrastTheme {
    pub const ALL: [ContrastTheme; 4] = [
        ContrastTheme::Normal,
        ContrastTheme::HighDark,
        ContrastTheme::HighLight,
        ContrastTheme::Inverted,
    ];
    pub fn name(self) -> &'static str {
        match self {
            ContrastTheme::Normal => "normal",
            ContrastTheme::HighDark => "high-dark",
            ContrastTheme::HighLight => "high-light",
            ContrastTheme::Inverted => "inverted",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ContrastTheme::Normal => "Normal",
            ContrastTheme::HighDark => "High contrast (yellow on black)",
            ContrastTheme::HighLight => "High contrast (black on white)",
            ContrastTheme::Inverted => "Inverted (white on black)",
        }
    }
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "normal" | "off" => Some(ContrastTheme::Normal),
            "high-dark" | "dark" | "on" => Some(ContrastTheme::HighDark),
            "high-light" | "light" => Some(ContrastTheme::HighLight),
            "inverted" | "invert" => Some(ContrastTheme::Inverted),
            _ => None,
        }
    }
    pub fn next(self) -> Self {
        let i = Self::ALL.iter().position(|t| *t == self).unwrap_or(0);
        Self::ALL[(i + 1) % Self::ALL.len()]
    }
    pub fn is_high_contrast(self) -> bool {
        self != ContrastTheme::Normal
    }
    pub fn palette(self) -> Palette {
        match self {
            ContrastTheme::Normal => Palette {
                menu_bar_bg: 0xFF16222F,
                menu_bar_text: 0xFFF2F6FA,
                dock_bg: 0xE60A1119,
                dock_border: 0xFF2A3B4D,
                icon_bg: 0xFFFFFFFF,
                desktop_bg: 0xFF2B5B84,
                window_bg: 0xFFFFFFFF,
                window_title: 0xFFE0E0E0,
                text: 0xFF000000,
                text_on_dark: 0xFFFFFFFF,
            },
            ContrastTheme::HighDark => Palette {
                menu_bar_bg: 0xFF000000,
                menu_bar_text: 0xFFFFFF00,
                dock_bg: 0xFF000000,
                dock_border: 0xFFFFFF00,
                icon_bg: 0xFF000000,
                desktop_bg: 0xFF000000,
                window_bg: 0xFF000000,
                window_title: 0xFF222222,
                text: 0xFFFFFF00,
                text_on_dark: 0xFFFFFF00,
            },
            ContrastTheme::HighLight => Palette {
                menu_bar_bg: 0xFFFFFFFF,
                menu_bar_text: 0xFF000000,
                dock_bg: 0xFFFFFFFF,
                dock_border: 0xFF000000,
                icon_bg: 0xFFFFFFFF,
                desktop_bg: 0xFFFFFF00,
                window_bg: 0xFFFFFFFF,
                window_title: 0xFFFFFF00,
                text: 0xFF000000,
                text_on_dark: 0xFF000000,
            },
            ContrastTheme::Inverted => Palette {
                menu_bar_bg: 0xFF000000,
                menu_bar_text: 0xFFFFFFFF,
                dock_bg: 0xFF000000,
                dock_border: 0xFFFFFFFF,
                icon_bg: 0xFF000000,
                desktop_bg: 0xFF000000,
                window_bg: 0xFF000000,
                window_title: 0xFF222222,
                text: 0xFFFFFFFF,
                text_on_dark: 0xFFFFFFFF,
            },
        }
    }
}

/// WCAG relative-luminance contrast ratio x100 (integer math,
/// sRGB linearisation via a 16-step approximation is avoided:
/// this uses the exact piecewise formula in f64-free fixed
/// point by table-free pow approximation — good to ~1%, which
/// is all a theme sanity check needs). Used by tests to prove
/// every high-contrast theme's text/background pair clears
/// WCAG AAA (7:1) and Normal clears AA for large text.
pub fn contrast_ratio_x100(fg: u32, bg: u32) -> u32 {
    fn lum(c: u32) -> f32 {
        fn lin(v: u32) -> f32 {
            let s = (v & 0xFF) as f32 / 255.0;
            if s <= 0.03928 {
                s / 12.92
            } else {
                // ((s+0.055)/1.055)^2.4 via exp2/log2-free
                // approximation: powf is in core? No — use a
                // small Newton-free polynomial fit is overkill;
                // f32::powf needs std. Use repeated squaring
                // for 2.4 = 12/5 via fifth-root iteration.
                let x = (s + 0.055) / 1.055;
                // x^2.4 = x^2 * x^0.4; x^0.4 by 4 Newton steps
                // on y^5 = x^2.
                let target = x * x;
                let mut y = x;
                for _ in 0..6 {
                    if y <= 0.0 {
                        break;
                    }
                    let y4 = y * y * y * y;
                    y = (4.0 * y + target / y4) / 5.0;
                }
                target * y
            }
        }
        0.2126 * lin(c >> 16) + 0.7152 * lin(c >> 8) + 0.0722 * lin(c)
    }
    let (l1, l2) = (lum(fg), lum(bg));
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (((hi + 0.05) / (lo + 0.05)) * 100.0) as u32
}

// ======================= magnification =======================

/// Magnification in tenths: 10 = 1.0x (off) .. 40 = 4.0x,
/// half steps. Stored as tenths so settings/UI never touch
/// floats.
pub const MAG_MIN_TENTHS: u32 = 10;
pub const MAG_MAX_TENTHS: u32 = 40;
pub const MAG_STEP_TENTHS: u32 = 5;

pub fn clamp_magnifier_tenths(t: u32) -> u32 {
    let t = t.clamp(MAG_MIN_TENTHS, MAG_MAX_TENTHS);
    // Snap to the nearest half step.
    ((t + MAG_STEP_TENTHS / 2) / MAG_STEP_TENTHS * MAG_STEP_TENTHS)
        .clamp(MAG_MIN_TENTHS, MAG_MAX_TENTHS)
}

pub fn next_magnifier_tenths(t: u32) -> u32 {
    let t = clamp_magnifier_tenths(t);
    if t >= MAG_MAX_TENTHS {
        MAG_MIN_TENTHS
    } else {
        t + MAG_STEP_TENTHS
    }
}

pub fn magnifier_label(tenths: u32) -> String {
    let t = clamp_magnifier_tenths(tenths);
    if t % 10 == 0 {
        format!("{}x", t / 10)
    } else {
        format!("{}.{}x", t / 10, t % 10)
    }
}

/// Parse "2", "2.5", "1.0x" into tenths without floats.
/// Rejects out-of-range and non-half-step values plainly
/// (None) rather than silently snapping user input.
pub fn parse_magnifier(s: &str) -> Option<u32> {
    let s = s.trim().trim_end_matches(['x', 'X']);
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if whole.is_empty() || whole.len() > 2 || frac.len() > 1 {
        return None;
    }
    let whole: u32 = whole.parse().ok()?;
    let frac: u32 = if frac.is_empty() {
        0
    } else {
        frac.parse().ok()?
    };
    let tenths = whole.checked_mul(10)?.checked_add(frac)?;
    if !(MAG_MIN_TENTHS..=MAG_MAX_TENTHS).contains(&tenths)
        || tenths % MAG_STEP_TENTHS != 0
    {
        return None;
    }
    Some(tenths)
}

/// Source-pixel index for a lens destination pixel under a
/// fractional factor: `dst * 10 / tenths` (nearest-neighbour).
pub fn magnifier_src_index(dst: i32, tenths: u32) -> i32 {
    let t = clamp_magnifier_tenths(tenths) as i32;
    // Saturating: dst near i32::MAX wrapped negative
    // (slice-D pen test); screen coords are small, but a
    // pure helper must not wrap on any input.
    dst.saturating_mul(10) / t
}

pub fn selftest() -> (u32, u32) {
    let mut pass = 0;
    let mut fail = 0;
    let mut check = |ok: bool| {
        if ok {
            pass += 1;
        } else {
            fail += 1;
        }
    };
    let mut q = AnnounceQueue::new();
    q.push("Notification", "mail", Priority::Polite);
    q.push("Notification", "mail", Priority::Polite);
    check(q.len() == 1 && q.peek().map(|a| a.repeat) == Some(2));
    q.push("Window", "Files", Priority::Assertive);
    check(q.len() == 1 && q.peek().map(|a| a.kind.as_str()) == Some("Window"));
    q.push("Error", "disk full", Priority::Alert);
    check(q.len() == 1 && q.pop_next().map(|a| a.text) == Some("disk full".into()));
    check(ContrastTheme::ALL.iter().all(|t| {
        let p = t.palette();
        !t.is_high_contrast() || contrast_ratio_x100(p.text, p.window_bg) >= 700
    }));
    check(parse_magnifier("2.5") == Some(25) && parse_magnifier("2.3").is_none());
    check(next_magnifier_tenths(40) == 10 && magnifier_label(15) == "1.5x");
    (pass, fail)
}
