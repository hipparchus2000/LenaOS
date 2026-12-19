//! Hang instrumentation (Beta 1.01, 19 Dec 2026).
//!
//! Jeff: "intermittent hang not good, instrument things and
//! store in log." Soak sessions 4-5 found CLOCK -> SHEET/DRAW
//! navigations that stop mid-load for >120 s with no panic and
//! no serial output after "[browser] script done" — from
//! outside, indistinguishable between "whole OS wedged",
//! "JS still running slowly" and "native layout/render stuck".
//!
//! This module is the evidence trail:
//! - `event()`: lifecycle/timing lines (navigation phases with
//!   per-phase ms, app open/close, JS long runs, heap used /
//!   free / largest free block on every line) appended to a
//!   capped in-RAM ring, printed to serial as `[hang] ...`,
//!   and persisted to /HANGLOG.TXT on every event, so the
//!   last completed phase before a hang is on disk even if
//!   the machine is power-cycled. Events are lifecycle-scale
//!   (a handful per navigation), never per-keystroke, so the
//!   FAT write per event is not a hot-path cost.
//! - `phase()` / `phase_done()`: name the operation currently
//!   in flight and when it started. The timer IRQ path
//!   (`irq_check`, called from the scheduler tick) reports a
//!   phase that has run >10 s with a stale desktop heartbeat
//!   — that line can only appear if interrupts still fire,
//!   which is exactly the OS-vs-app distinction: IRQ lines
//!   continuing + heartbeat frozen + phase named = the main
//!   thread is stuck in that phase, the OS underneath lives.
//! - `heartbeat()`: stamped by the desktop and serial event
//!   loops; its age is reported on every stuck line.
//!
//! Rules: no allocation or blocking locks in `irq_check`
//! (try_lock only, atomics for phase name/start); `event()`
//! is main-thread only and reentrancy-guarded so a log write
//! can never recurse into itself.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use spin::Mutex;

use crate::println;

/// Persisted log on the boot disk (system file, see
/// fs::boot_disk::is_system_path).
pub const LOG_PATH: &str = "/HANGLOG.TXT";
/// Ring cap: ~300 lifecycle lines, roughly 30 KB on disk.
const MAX_LINES: usize = 300;
/// A phase running longer than this with a stale heartbeat
/// is reported from IRQ context, then re-reported every
/// REPORT_EVERY_MS while it stays stuck.
const STUCK_AFTER_MS: u64 = 10_000;
const REPORT_EVERY_MS: u64 = 10_000;

static RING: Mutex<Vec<String>> = Mutex::new(Vec::new());
static IN_EVENT: AtomicBool = AtomicBool::new(false);
static HEARTBEAT_MS: AtomicU64 = AtomicU64::new(0);
static HEARTBEAT_COUNT: AtomicU64 = AtomicU64::new(0);
/// Current phase as an index into PHASE_NAMES, so IRQ
/// context can read it lock-free with no ptr/len pair that
/// could be observed mid-update (mismatched ptr+len would
/// read past the shorter name).
static PHASE_ID: AtomicU64 = AtomicU64::new(0);
const PHASE_NAMES: &[&str] = &[
    "none", "idle", "nav", "nav-fetch", "nav-parse", "nav-css",
    "nav-scripts", "nav-images", "nav-videos", "nav-layout",
    "nav-render", "js-script", "js-load-handlers",
    "js-domcontentloaded", "js-body-onload", "js-window-load",
    "js-microtasks", "js-run", "js-timer", "layout", "render",
    "install-hooks", "other",
];
static PHASE_START_MS: AtomicU64 = AtomicU64::new(0);
static PHASE_SEQ: AtomicU64 = AtomicU64::new(0);
static LAST_REPORT_MS: AtomicU64 = AtomicU64::new(0);
static LAST_REPORT_SEQ: AtomicU64 = AtomicU64::new(0);

fn heap_suffix() -> String {
    // try_stats: never block on the heap lock for a log line.
    match crate::mm::allocator::try_stats() {
        Some((used, total, largest)) => alloc::format!(
            "heap_used_kb={} heap_free_kb={} largest_free_kb={}",
            used / 1024,
            total.saturating_sub(used) / 1024,
            largest / 1024
        ),
        None => String::from("heap=locked"),
    }
}

/// Stamp the main-thread heartbeat (desktop + serial loops).
pub fn heartbeat() {
    HEARTBEAT_MS.store(crate::drivers::timer::elapsed_ms(), Ordering::Relaxed);
    HEARTBEAT_COUNT.fetch_add(1, Ordering::Relaxed);
}

pub fn heartbeat_age_ms() -> u64 {
    crate::drivers::timer::elapsed_ms()
        .saturating_sub(HEARTBEAT_MS.load(Ordering::Relaxed))
}

/// Name the operation now in flight (navigation phase, JS
/// run, layout, render, app open...). Cheap: atomics only,
/// no log line — call `event` at phase boundaries that
/// matter for the persisted trail.
pub fn phase(name: &'static str) {
    let id = PHASE_NAMES.iter().position(|n| *n == name)
        .unwrap_or(PHASE_NAMES.len() - 1) as u64;
    PHASE_ID.store(id, Ordering::Relaxed);
    PHASE_START_MS.store(crate::drivers::timer::elapsed_ms(), Ordering::Relaxed);
    PHASE_SEQ.fetch_add(1, Ordering::Relaxed);
}

/// Name a JS run starting now, unless the caller already
/// named a more specific JS phase (js-window-load, js-timer).
/// A stale non-JS label (layout/render/install-hooks from
/// the last navigation) must not be blamed for a JS hang.
pub fn phase_js_run() {
    if !current_phase().starts_with("js-") {
        phase("js-run");
    }
}

pub fn phase_start_ms() -> u64 {
    PHASE_START_MS.load(Ordering::Relaxed)
}

/// Restore a phase saved before a nested phase (layout/render
/// inside JS), keeping its original start so the stuck-age
/// clock is not reset by every nested call.
pub fn phase_restore(name: &'static str, start_ms: u64) {
    phase(name);
    PHASE_START_MS.store(start_ms, Ordering::Relaxed);
}

/// Clear the in-flight phase (back to idle / event loop).
pub fn phase_done() {
    phase("idle");
}

pub fn current_phase() -> &'static str {
    PHASE_NAMES.get(PHASE_ID.load(Ordering::Relaxed) as usize)
        .copied().unwrap_or("other")
}

/// One persisted lifecycle/timing line. `kind` is a short
/// tag (nav-start, nav-phase, nav-done, app-open, app-close,
/// js-long, js-abort, stuck, boot); `detail` carries the
/// numbers. Timestamp, heartbeat age and heap figures are
/// appended here so every line is self-contained evidence.
pub fn event(kind: &str, detail: &str) {
    if IN_EVENT.swap(true, Ordering::Relaxed) {
        return; // a log write must never recurse
    }
    let now = crate::drivers::timer::elapsed_ms();
    let line = alloc::format!(
        "t_ms={} {} {} hb_age_ms={} phase={} {}",
        now,
        kind,
        detail,
        heartbeat_age_ms(),
        current_phase(),
        heap_suffix()
    );
    println!("[hang] {}", line);
    let snapshot = {
        let mut ring = RING.lock();
        ring.push(line);
        if ring.len() > MAX_LINES {
            let excess = ring.len() - MAX_LINES;
            ring.drain(..excess);
        }
        ring.join("\n")
    };
    // Persist on every event: the point is that the last
    // line before a hang survives a power cycle. System
    // broker so app-context callers cannot be refused.
    let body = alloc::format!("{}\n", snapshot);
    crate::platform::permissions::with_system_broker(|| {
        crate::fs::boot_disk::write_file(LOG_PATH, body.as_bytes())
    });
    IN_EVENT.store(false, Ordering::Relaxed);
}

/// Timer-IRQ check: if a named phase has run too long while
/// the main-thread heartbeat is stale, say so on serial.
/// This line appearing at all proves interrupts still fire
/// (OS alive, main thread stuck in `phase`); its absence
/// during a freeze points below the main thread. No
/// allocation, no blocking locks, throttled.
pub fn irq_check() {
    let now = crate::drivers::timer::elapsed_ms();
    let phase_age = now.saturating_sub(PHASE_START_MS.load(Ordering::Relaxed));
    if phase_age < STUCK_AFTER_MS {
        return;
    }
    if matches!(current_phase(), "idle" | "none") {
        return; // event loops stamp the heartbeat; idle is not a hang
    }
    let hb_age = now.saturating_sub(HEARTBEAT_MS.load(Ordering::Relaxed));
    if hb_age < STUCK_AFTER_MS {
        return; // main thread is looping; phase label is stale, not stuck
    }
    let seq = PHASE_SEQ.load(Ordering::Relaxed);
    let last = LAST_REPORT_MS.load(Ordering::Relaxed);
    if LAST_REPORT_SEQ.load(Ordering::Relaxed) == seq
        && now.saturating_sub(last) < REPORT_EVERY_MS
    {
        return;
    }
    LAST_REPORT_MS.store(now, Ordering::Relaxed);
    LAST_REPORT_SEQ.store(seq, Ordering::Relaxed);
    println!(
        "[hang] STUCK phase={} phase_age_ms={} hb_age_ms={} hb_count={} (timer IRQ alive, main thread not looping)",
        current_phase(),
        phase_age,
        hb_age,
        HEARTBEAT_COUNT.load(Ordering::Relaxed)
    );
}

/// Serial `hanglog` command: print the in-RAM ring (the
/// same content persisted to /HANGLOG.TXT).
pub fn print_log() {
    let ring = RING.lock();
    println!("hanglog: {} line(s), persisted at {}", ring.len(), LOG_PATH);
    for line in ring.iter() {
        println!("  {}", line);
    }
    println!(
        "hanglog: phase={} hb_age_ms={}",
        current_phase(),
        heartbeat_age_ms()
    );
}
