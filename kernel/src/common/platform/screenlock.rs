// LENAOS-LINK: 807c3850-37c6-4755-a294-51afc15fc7ec component=screenlock area=screenlock mirrored=no
//! LenaOS 1.1 screenlock (pure logic, host-tested in
//! `tests/screenlock_host_test.rs`).
//!
//! Before this slice the only way to leave the desktop
//! secured was logout, which clears every window and ends
//! the session. Screenlock keeps the session and windows
//! exactly as they are and puts the login screen in front
//! of them: input routes to the unlock prompt, mouse and
//! desktop redraws are gated, and Escape cannot exit the
//! desktop to the shell while locked. Unlock verifies the
//! locked user's own password through `users` (same
//! PBKDF2 check, same 5-failure / 1-hour account lockout
//! as login) without creating a new session.
//!
//! This module is only the decision layer: who is locked,
//! whether the idle timeout is due, and what an unlock
//! attempt does to the state. Actuation (showing the
//! unlock prompt, gating desktop input) lives in
//! `platform::mod`, `login_screen` and `desktop::ui`.
//!
//! Honest limits, slice 1: the idle timeout defaults to
//! off (0) and is not persisted across reboot; there is
//! no lock entry in the LenaOS menu yet (Ctrl+Alt+L and
//! `screenlock lock` are the manual routes); background
//! work (JS timers, network, scheduler) keeps running
//! while locked, as on other systems — only input and
//! display are gated.

use alloc::format;
use alloc::string::String;

/// Smallest non-zero idle timeout. Shorter values would
/// lock the screen while the user is still reaching for
/// the mouse after setting them, so they are refused
/// rather than clamped (a silently different timeout is
/// a security setting lying to its owner).
pub const MIN_TIMEOUT_S: u32 = 10;
/// Largest idle timeout: one day. Beyond that the setting
/// is indistinguishable from off and probably a typo.
pub const MAX_TIMEOUT_S: u32 = 86_400;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnlockOutcome {
    /// Password verified; the lock is cleared.
    Unlocked,
    /// Password refused; still locked.
    Refused,
    /// No lock was in force; nothing changed. Callers
    /// must not treat this as a successful unlock of a
    /// lock they believed existed.
    NotLocked,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ScreenLock {
    /// Username the screen is locked for; `None` = unlocked.
    /// The first lock wins: re-locking while locked never
    /// changes the owner, so a second account cannot take
    /// over the unlock prompt.
    locked_user: Option<String>,
    locked_since_ms: u64,
    /// Idle seconds before auto-lock; 0 = never (default).
    timeout_s: u32,
    /// Refused unlock attempts since this lock engaged.
    /// Display/diagnostic only — the enforceable limit is
    /// the account lockout inside `users`.
    failed_unlocks: u32,
}

impl ScreenLock {
    pub const fn new() -> Self {
        Self {
            locked_user: None,
            locked_since_ms: 0,
            timeout_s: 0,
            failed_unlocks: 0,
        }
    }

    pub fn is_locked(&self) -> bool {
        self.locked_user.is_some()
    }

    pub fn locked_user(&self) -> Option<&str> {
        self.locked_user.as_deref()
    }

    pub fn timeout_s(&self) -> u32 {
        self.timeout_s
    }

    pub fn failed_unlocks(&self) -> u32 {
        self.failed_unlocks
    }

    /// Set the idle timeout. Accepts 0 (off) or
    /// MIN_TIMEOUT_S..=MAX_TIMEOUT_S; anything else is
    /// refused and the previous value stands.
    pub fn set_timeout_s(&mut self, secs: u32) -> bool {
        if secs != 0 && !(MIN_TIMEOUT_S..=MAX_TIMEOUT_S).contains(&secs) {
            return false;
        }
        self.timeout_s = secs;
        true
    }

    /// Engage the lock for `user`. Refused (false) when
    /// already locked or when `user` is empty — locking
    /// for nobody would strand the machine behind a
    /// prompt no password can open.
    pub fn lock(&mut self, user: &str, now_ms: u64) -> bool {
        if self.is_locked() || user.is_empty() {
            return false;
        }
        self.locked_user = Some(String::from(user));
        self.locked_since_ms = now_ms;
        self.failed_unlocks = 0;
        true
    }

    /// True when the idle timeout has expired and a lock
    /// should engage now. `has_session` is false at the
    /// login screen / first-boot setup, where there is
    /// nothing to lock and auto-lock must never fire.
    pub fn due(&self, idle_ms: u64, has_session: bool) -> bool {
        if self.is_locked() || !has_session || self.timeout_s == 0 {
            return false;
        }
        idle_ms >= (self.timeout_s as u64) * 1000
    }

    /// Apply the result of verifying the locked user's
    /// password. Verification itself (and its lockout)
    /// is `users`' job; this only moves the lock state.
    pub fn attempt_unlock(&mut self, verified: bool) -> UnlockOutcome {
        if !self.is_locked() {
            return UnlockOutcome::NotLocked;
        }
        if verified {
            self.locked_user = None;
            self.locked_since_ms = 0;
            self.failed_unlocks = 0;
            UnlockOutcome::Unlocked
        } else {
            self.failed_unlocks = self.failed_unlocks.saturating_add(1);
            UnlockOutcome::Refused
        }
    }

    pub fn status_line(&self, now_ms: u64, idle_ms: u64) -> String {
        let timeout = if self.timeout_s == 0 {
            String::from("off")
        } else {
            format!("{}s", self.timeout_s)
        };
        match &self.locked_user {
            Some(user) => format!(
                "locked for {} ({}s, {} failed unlock{}), idle timeout {}",
                user,
                now_ms.saturating_sub(self.locked_since_ms) / 1000,
                self.failed_unlocks,
                if self.failed_unlocks == 1 { "" } else { "s" },
                timeout
            ),
            None => format!(
                "unlocked, idle {}s, idle timeout {}",
                idle_ms / 1000,
                timeout
            ),
        }
    }
}

impl Default for ScreenLock {
    fn default() -> Self {
        Self::new()
    }
}
